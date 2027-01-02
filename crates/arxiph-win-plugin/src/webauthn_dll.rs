// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Dynamic loader and FFI wrappers for Windows 11 24H2+ `webauthn.dll` passkey plugin APIs.
//!
//! Microsoft's `webauthnplugin.h` / `pluginauthenticator.h` exports are loaded dynamically
//! from `System32\webauthn.dll` via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` and
//! `GetProcAddress` so the binary compiles cleanly against `windows = "0.62.2"` and degrades
//! gracefully with [`WinPluginError::UnsupportedWindowsBuild`] on pre-24H2 Windows builds
//! instead of failing process startup at load time.

use std::ffi::c_void;
use std::ptr;

use uuid::Uuid;
use windows::Win32::Foundation::{ERROR_CANCELLED, ERROR_NOT_FOUND, FreeLibrary, HMODULE, HWND};
use windows::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CredDeleteW};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_core::{BOOL, GUID, HRESULT, PCWSTR, s, w};

use crate::ctap::encode_authenticator_get_info_cbor;
use crate::handler::{
    AddAuthenticatorConfig, CredentialMetadataEntry, RequestSignatureVerifier,
    normalize_ecdsa_p256_signature, parse_spki_p256_uncompressed,
};
use crate::{PluginAuthenticatorState, WinPluginError};

/// Legacy Windows Credential Manager target cleaned up on `--unregister`.
///
/// `serve_com()` NEVER reads `pbOpSigningPubKey` from user-writable Credential Manager; it queries
/// `WebAuthNPluginGetOperationSigningPublicKey` directly from `System32\webauthn.dll`.
pub const OP_SIGNING_PUBKEY_CRED_TARGET: &str = "Arxiph:WinPasskeyPlugin:OpSigningPubKey:v1";

/// Maximum operation signing public key size accepted from `webauthn.dll` (16 KiB guard).
const MAX_OP_SIGNING_PUBKEY_BYTES: usize = 16 * 1024;

/// Maximum user-verification response size accepted from `webauthn.dll` (64 KiB guard).
const MAX_UV_RESPONSE_BYTES: usize = 64 * 1024;

/// Convert an RFC 4122 [`Uuid`] to a Win32 COM [`GUID`].
#[must_use]
pub const fn uuid_to_guid(uuid: Uuid) -> GUID {
    GUID::from_u128(uuid.as_u128())
}

/// Convert a Win32 COM [`GUID`] to an RFC 4122 [`Uuid`].
#[must_use]
pub const fn guid_to_uuid(guid: GUID) -> Uuid {
    Uuid::from_u128(guid.to_u128())
}

/// `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS` (`webauthnplugin.h`).
#[repr(C)]
pub struct WebAuthnPluginAddAuthenticatorOptions {
    pub pclsid: *const GUID,
    pub pwsz_plugin_name: PCWSTR,
    pub pwsz_plugin_rp_id: PCWSTR,
    pub pwsz_light_theme_logo: PCWSTR,
    pub pwsz_dark_theme_logo: PCWSTR,
    pub cb_authenticator_info: u32,
    pub pb_authenticator_info: *const u8,
    pub f_support_silent_operation: BOOL,
}

/// `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE` (`webauthnplugin.h`).
#[repr(C)]
pub struct WebAuthnPluginAddAuthenticatorResponse {
    pub cb_op_signing_pub_key: u32,
    pub pb_op_signing_pub_key: *const u8,
}

/// `WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS` (`webauthnplugin.h`).
#[repr(C)]
pub struct WebAuthnPluginCredentialDetails {
    pub cb_credential_id: u32,
    pub pb_credential_id: *const u8,
    pub pwsz_rp_id: PCWSTR,
    pub pwsz_rp_name: PCWSTR,
    pub cb_user_id: u32,
    pub pb_user_id: *const u8,
    pub pwsz_user_name: PCWSTR,
    pub pwsz_user_display_name: PCWSTR,
}

/// `WEBAUTHN_PLUGIN_OPERATION_REQUEST` (`pluginauthenticator.h`).
#[repr(C)]
pub struct WebAuthnPluginOperationRequest {
    pub h_wnd: HWND,
    pub transaction_id: GUID,
    pub cb_request_signature: u32,
    pub pb_request_signature: *const u8,
    pub cb_encoded_request: u32,
    pub pb_encoded_request: *const u8,
}

/// `WEBAUTHN_PLUGIN_OPERATION_RESPONSE` (`pluginauthenticator.h`).
#[repr(C)]
pub struct WebAuthnPluginOperationResponse {
    pub cb_encoded_response: u32,
    pub pb_encoded_response: *mut u8,
}

/// `WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST` (`pluginauthenticator.h`).
#[repr(C)]
pub struct WebAuthnPluginCancelOperationRequest {
    pub transaction_id: GUID,
    pub cb_request_signature: u32,
    pub pb_request_signature: *const u8,
}

/// `WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST` (`webauthnplugin.h`).
#[repr(C)]
pub struct WebAuthnPluginUserVerificationRequest {
    pub h_wnd: HWND,
    pub transaction_id: GUID,
    pub pwsz_rp_id: PCWSTR,
    pub pwsz_user_name: PCWSTR,
}

type WebAuthNPluginAddAuthenticatorFn = unsafe extern "system" fn(
    options: *const WebAuthnPluginAddAuthenticatorOptions,
    response: *mut *mut WebAuthnPluginAddAuthenticatorResponse,
) -> HRESULT;

type WebAuthNPluginRemoveAuthenticatorFn = unsafe extern "system" fn(clsid: *const GUID) -> HRESULT;

type WebAuthNPluginGetAuthenticatorStateFn =
    unsafe extern "system" fn(clsid: *const GUID, state: *mut u32) -> HRESULT;

type WebAuthNPluginAuthenticatorAddCredentialsFn = unsafe extern "system" fn(
    clsid: *const GUID,
    credential_count: u32,
    credentials: *const WebAuthnPluginCredentialDetails,
) -> HRESULT;

type WebAuthNPluginAuthenticatorRemoveCredentialsFn = unsafe extern "system" fn(
    clsid: *const GUID,
    credential_count: u32,
    credentials: *const WebAuthnPluginCredentialDetails,
) -> HRESULT;

type WebAuthNPluginAuthenticatorRemoveAllCredentialsFn =
    unsafe extern "system" fn(clsid: *const GUID) -> HRESULT;

type WebAuthNPluginPerformUserVerificationFn = unsafe extern "system" fn(
    request: *const WebAuthnPluginUserVerificationRequest,
    cb_response: *mut u32,
    pb_response: *mut *mut u8,
) -> HRESULT;

type WebAuthNPluginFreeAddAuthenticatorResponseFn =
    unsafe extern "system" fn(response: *mut WebAuthnPluginAddAuthenticatorResponse);

type WebAuthNPluginGetOperationSigningPublicKeyFn = unsafe extern "system" fn(
    clsid: *const GUID,
    pcb_op_sign_pub_key: *mut u32,
    ppb_op_sign_pub_key: *mut *mut u8,
) -> HRESULT;

type WebAuthNPluginFreePublicKeyResponseFn = unsafe extern "system" fn(pb_op_sign_pub_key: *mut u8);

/// Dynamically loaded handle to `System32\webauthn.dll` with all Windows 11 24H2+
/// third-party passkey plugin exports resolved.
pub struct WebAuthnPluginLibrary {
    module: HMODULE,
    add_authenticator: WebAuthNPluginAddAuthenticatorFn,
    remove_authenticator: WebAuthNPluginRemoveAuthenticatorFn,
    get_authenticator_state: WebAuthNPluginGetAuthenticatorStateFn,
    add_credentials: WebAuthNPluginAuthenticatorAddCredentialsFn,
    remove_credentials: WebAuthNPluginAuthenticatorRemoveCredentialsFn,
    remove_all_credentials: WebAuthNPluginAuthenticatorRemoveAllCredentialsFn,
    perform_user_verification: WebAuthNPluginPerformUserVerificationFn,
    free_add_authenticator_response: WebAuthNPluginFreeAddAuthenticatorResponseFn,
    get_operation_signing_public_key: Option<(
        WebAuthNPluginGetOperationSigningPublicKeyFn,
        WebAuthNPluginFreePublicKeyResponseFn,
    )>,
}

// SAFETY: `module` is a process-wide DLL handle whose exported function addresses remain
// immutable until `FreeLibrary` executes exclusively in `Drop` (when no `&self` exists).
#[allow(unsafe_code)]
unsafe impl Send for WebAuthnPluginLibrary {}

// SAFETY: All `WebAuthNPlugin*` exports in `webauthn.dll` are thread-safe RPC wrappers
// callable concurrently while the DLL remains loaded.
#[allow(unsafe_code)]
unsafe impl Sync for WebAuthnPluginLibrary {}

impl Drop for WebAuthnPluginLibrary {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.module.is_invalid() {
            // SAFETY: `self.module` was returned by `LoadLibraryExW` and is freed exactly once.
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

/// RAII guard ensuring `WebAuthNPluginFreeAddAuthenticatorResponse` is always called.
struct AddAuthenticatorResponseGuard {
    ptr: *mut WebAuthnPluginAddAuthenticatorResponse,
    free_fn: WebAuthNPluginFreeAddAuthenticatorResponseFn,
}

impl Drop for AddAuthenticatorResponseGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `WebAuthNPluginAddAuthenticator` and is
            // paired with its matching `WebAuthNPluginFreeAddAuthenticatorResponse` export.
            unsafe {
                (self.free_fn)(self.ptr);
            }
        }
    }
}

/// RAII guard ensuring a `CoTaskMemAlloc`-backed output buffer is always released.
struct CoTaskMemGuard(*mut u8);

impl Drop for CoTaskMemGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by Windows COM / `webauthn.dll` with `CoTaskMemAlloc`.
            unsafe {
                CoTaskMemFree(Some(self.0.cast()));
            }
        }
    }
}

/// Resolve a named procedure from `module` or return [`WinPluginError::UnsupportedWindowsBuild`].
#[allow(unsafe_code)]
fn get_proc_raw(
    module: HMODULE,
    name: windows_core::PCSTR,
) -> Result<unsafe extern "system" fn() -> isize, WinPluginError> {
    // SAFETY: `module` is a live `HMODULE` returned by `LoadLibraryExW`, and `name` is a
    // null-terminated ASCII procedure name from `windows_core::s!`.
    let raw = unsafe { GetProcAddress(module, name) };
    raw.ok_or(WinPluginError::UnsupportedWindowsBuild)
}

impl WebAuthnPluginLibrary {
    /// Load `webauthn.dll` strictly from `System32` and resolve all 8 plugin API exports.
    ///
    /// Returns [`WinPluginError::UnsupportedWindowsBuild`] when `webauthn.dll` is absent or
    /// predates Windows 11 24H2 (missing any `WebAuthNPlugin*` export).
    #[allow(unsafe_code)]
    pub fn load() -> Result<Self, WinPluginError> {
        // SAFETY: Loading `webauthn.dll` with `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts resolution
        // to the OS system directory, preventing DLL planting/hijacking.
        let module =
            unsafe { LoadLibraryExW(w!("webauthn.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .map_err(|_| WinPluginError::UnsupportedWindowsBuild)?;

        let result = (|| -> Result<Self, WinPluginError> {
            let p_add = get_proc_raw(module, s!("WebAuthNPluginAddAuthenticator"))?;
            let p_remove = get_proc_raw(module, s!("WebAuthNPluginRemoveAuthenticator"))?;
            let p_state = get_proc_raw(module, s!("WebAuthNPluginGetAuthenticatorState"))?;
            let p_add_creds =
                get_proc_raw(module, s!("WebAuthNPluginAuthenticatorAddCredentials"))?;
            let p_rem_creds =
                get_proc_raw(module, s!("WebAuthNPluginAuthenticatorRemoveCredentials"))?;
            let p_rem_all = get_proc_raw(
                module,
                s!("WebAuthNPluginAuthenticatorRemoveAllCredentials"),
            )?;
            let p_uv = get_proc_raw(module, s!("WebAuthNPluginPerformUserVerification"))?;
            let p_free = get_proc_raw(module, s!("WebAuthNPluginFreeAddAuthenticatorResponse"))?;
            let p_get_pub =
                get_proc_raw(module, s!("WebAuthNPluginGetOperationSigningPublicKey")).ok();
            let p_free_pub = get_proc_raw(module, s!("WebAuthNPluginFreePublicKeyResponse")).ok();

            // SAFETY: Each procedure address was resolved by exact export name from
            // `System32\webauthn.dll` and matches the documented `extern "system"` ABI.
            let (
                add_authenticator,
                remove_authenticator,
                get_authenticator_state,
                add_credentials,
                remove_credentials,
                remove_all_credentials,
                perform_user_verification,
                free_add_authenticator_response,
                get_operation_signing_public_key,
            ) = unsafe {
                let get_pub_pair = match (p_get_pub, p_free_pub) {
                    (Some(g), Some(f)) => Some((
                        core::mem::transmute::<
                            unsafe extern "system" fn() -> isize,
                            WebAuthNPluginGetOperationSigningPublicKeyFn,
                        >(g),
                        core::mem::transmute::<
                            unsafe extern "system" fn() -> isize,
                            WebAuthNPluginFreePublicKeyResponseFn,
                        >(f),
                    )),
                    _ => None,
                };
                (
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginAddAuthenticatorFn,
                    >(p_add),
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginRemoveAuthenticatorFn,
                    >(p_remove),
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginGetAuthenticatorStateFn,
                    >(p_state),
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginAuthenticatorAddCredentialsFn,
                    >(p_add_creds),
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginAuthenticatorRemoveCredentialsFn,
                    >(p_rem_creds),
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginAuthenticatorRemoveAllCredentialsFn,
                    >(p_rem_all),
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginPerformUserVerificationFn,
                    >(p_uv),
                    core::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        WebAuthNPluginFreeAddAuthenticatorResponseFn,
                    >(p_free),
                    get_pub_pair,
                )
            };

            Ok(Self {
                module,
                add_authenticator,
                remove_authenticator,
                get_authenticator_state,
                add_credentials,
                remove_credentials,
                remove_all_credentials,
                perform_user_verification,
                free_add_authenticator_response,
                get_operation_signing_public_key,
            })
        })();

        if result.is_err() {
            // SAFETY: `module` was just loaded above and will not be stored on error.
            unsafe {
                let _ = FreeLibrary(module);
            }
        }
        result
    }

    /// Register Arxiph as a Windows 11 passkey authenticator plugin via
    /// `WebAuthNPluginAddAuthenticator`.
    ///
    /// Returns the DER SPKI operation-signing public key (`pbOpSigningPubKey`) supplied by
    /// Windows for verifying incoming `WEBAUTHN_PLUGIN_OPERATION_REQUEST` signatures.
    #[allow(unsafe_code)]
    pub fn add_authenticator(
        &self,
        config: &AddAuthenticatorConfig,
    ) -> Result<Vec<u8>, WinPluginError> {
        let clsid = crate::com_server::CLSID_ARXIPH_PLUGIN;
        let get_info_cbor = encode_authenticator_get_info_cbor()?;
        let cb_info = u32::try_from(get_info_cbor.len()).map_err(|_| {
            WinPluginError::InvalidCbor("authenticatorGetInfo CBOR exceeds u32 length".to_owned())
        })?;

        let plugin_name = to_wide_null(&config.plugin_name)?;
        let plugin_rp_id = to_wide_null(&config.plugin_rp_id)?;
        let light_logo = to_wide_null(&config.light_theme_logo)?;
        let dark_logo = to_wide_null(&config.dark_theme_logo)?;

        let options = WebAuthnPluginAddAuthenticatorOptions {
            pclsid: &clsid,
            pwsz_plugin_name: PCWSTR::from_raw(plugin_name.as_ptr()),
            pwsz_plugin_rp_id: PCWSTR::from_raw(plugin_rp_id.as_ptr()),
            pwsz_light_theme_logo: PCWSTR::from_raw(light_logo.as_ptr()),
            pwsz_dark_theme_logo: PCWSTR::from_raw(dark_logo.as_ptr()),
            cb_authenticator_info: cb_info,
            pb_authenticator_info: get_info_cbor.as_ptr(),
            f_support_silent_operation: BOOL::from(config.support_silent_operation),
        };

        let mut response_ptr: *mut WebAuthnPluginAddAuthenticatorResponse = ptr::null_mut();
        // SAFETY: All pointers in `options` borrow live local buffers for the duration of this
        // synchronous call, and `response_ptr` is a valid aligned out-pointer.
        let hr = unsafe { (self.add_authenticator)(&options, &mut response_ptr) };
        check_hresult("WebAuthNPluginAddAuthenticator", hr)?;

        let guard = AddAuthenticatorResponseGuard {
            ptr: response_ptr,
            free_fn: self.free_add_authenticator_response,
        };
        if guard.ptr.is_null() {
            return Ok(Vec::new());
        }

        // SAFETY: `guard.ptr` is non-null and initialized by `WebAuthNPluginAddAuthenticator`
        // (succeeded with `S_OK`), and remains valid until `guard` drops.
        let resp = unsafe { &*guard.ptr };
        let key_len =
            usize::try_from(resp.cb_op_signing_pub_key).map_err(|_| WinPluginError::Win32 {
                hresult: 0x8007_0057,
                detail: "pbOpSigningPubKey length overflow".to_owned(),
            })?;
        if key_len == 0 || resp.pb_op_signing_pub_key.is_null() {
            return Ok(Vec::new());
        }
        if key_len > MAX_OP_SIGNING_PUBKEY_BYTES {
            return Err(WinPluginError::Win32 {
                hresult: 0x8007_0057,
                detail: format!(
                    "pbOpSigningPubKey length {key_len} exceeds safety bound {MAX_OP_SIGNING_PUBKEY_BYTES}"
                ),
            });
        }

        // SAFETY: `resp.pb_op_signing_pub_key` is non-null and valid for `key_len` bytes while
        // `guard` holds the response allocation.
        let key_bytes = unsafe { core::slice::from_raw_parts(resp.pb_op_signing_pub_key, key_len) };
        Ok(key_bytes.to_vec())
    }

    /// Unregister the plugin authenticator (`WebAuthNPluginRemoveAuthenticator`).
    #[allow(unsafe_code)]
    pub fn remove_authenticator(&self, clsid: GUID) -> Result<(), WinPluginError> {
        // SAFETY: `&clsid` points to a valid initialized `GUID` for the synchronous call.
        let hr = unsafe { (self.remove_authenticator)(&clsid) };
        check_hresult("WebAuthNPluginRemoveAuthenticator", hr)
    }

    /// Query whether Windows Settings currently enables the plugin (`WebAuthNPluginGetAuthenticatorState`).
    #[allow(unsafe_code)]
    pub fn get_authenticator_state(
        &self,
        clsid: GUID,
    ) -> Result<PluginAuthenticatorState, WinPluginError> {
        let mut raw_state: u32 = 0;
        // SAFETY: `&clsid` and `&mut raw_state` are valid aligned pointers for the call.
        let hr = unsafe { (self.get_authenticator_state)(&clsid, &mut raw_state) };
        check_hresult("WebAuthNPluginGetAuthenticatorState", hr)?;
        match raw_state {
            1 => Ok(PluginAuthenticatorState::Enabled),
            _ => Ok(PluginAuthenticatorState::Disabled),
        }
    }

    /// Publish non-secret passkey metadata entries to Windows CredUI
    /// (`WebAuthNPluginAuthenticatorAddCredentials`).
    #[allow(unsafe_code)]
    pub fn add_credentials(
        &self,
        clsid: GUID,
        credentials: &[CredentialMetadataEntry],
    ) -> Result<(), WinPluginError> {
        if credentials.is_empty() {
            return Ok(());
        }
        let owned = OwnedCredentialBatch::from_entries(credentials)?;
        let count = u32::try_from(owned.ffi_items.len()).map_err(|_| {
            WinPluginError::InvalidCbor("credential metadata batch exceeds u32::MAX".to_owned())
        })?;
        // SAFETY: `owned` keeps all backing wide strings and byte buffers alive for the call,
        // and `owned.ffi_items` contains `count` valid initialized structs.
        let hr = unsafe { (self.add_credentials)(&clsid, count, owned.ffi_items.as_ptr()) };
        check_hresult("WebAuthNPluginAuthenticatorAddCredentials", hr)
    }

    /// Remove specific passkey metadata entries from Windows CredUI
    /// (`WebAuthNPluginAuthenticatorRemoveCredentials`).
    #[allow(unsafe_code)]
    pub fn remove_credentials(
        &self,
        clsid: GUID,
        credentials: &[CredentialMetadataEntry],
    ) -> Result<(), WinPluginError> {
        if credentials.is_empty() {
            return Ok(());
        }
        let owned = OwnedCredentialBatch::from_entries(credentials)?;
        let count = u32::try_from(owned.ffi_items.len()).map_err(|_| {
            WinPluginError::InvalidCbor("credential metadata batch exceeds u32::MAX".to_owned())
        })?;
        // SAFETY: `owned` keeps all backing buffers alive and `ffi_items` has `count` elements.
        let hr = unsafe { (self.remove_credentials)(&clsid, count, owned.ffi_items.as_ptr()) };
        check_hresult("WebAuthNPluginAuthenticatorRemoveCredentials", hr)
    }

    /// Clear all cached Arxiph passkey metadata from Windows CredUI
    /// (`WebAuthNPluginAuthenticatorRemoveAllCredentials`).
    #[allow(unsafe_code)]
    pub fn remove_all_credentials(&self, clsid: GUID) -> Result<(), WinPluginError> {
        // SAFETY: `&clsid` is a valid aligned pointer for the synchronous call.
        let hr = unsafe { (self.remove_all_credentials)(&clsid) };
        check_hresult("WebAuthNPluginAuthenticatorRemoveAllCredentials", hr)
    }

    /// Invoke Windows Hello user verification scoped to a passkey ceremony
    /// (`WebAuthNPluginPerformUserVerification`).
    #[allow(unsafe_code)]
    pub fn perform_user_verification(
        &self,
        hwnd: HWND,
        transaction_id: Uuid,
        rp_id: &str,
        user_name: &str,
    ) -> Result<Vec<u8>, WinPluginError> {
        let rp_wide = to_wide_null(rp_id)?;
        let user_wide = to_wide_null(user_name)?;
        let req = WebAuthnPluginUserVerificationRequest {
            h_wnd: hwnd,
            transaction_id: uuid_to_guid(transaction_id),
            pwsz_rp_id: PCWSTR::from_raw(rp_wide.as_ptr()),
            pwsz_user_name: PCWSTR::from_raw(user_wide.as_ptr()),
        };

        let mut cb_response: u32 = 0;
        let mut pb_response: *mut u8 = ptr::null_mut();
        // SAFETY: `req` borrows live UTF-16 buffers and out-pointers are valid and aligned.
        let hr =
            unsafe { (self.perform_user_verification)(&req, &mut cb_response, &mut pb_response) };
        let _guard = CoTaskMemGuard(pb_response);
        check_hresult("WebAuthNPluginPerformUserVerification", hr)?;

        let len = usize::try_from(cb_response).map_err(|_| WinPluginError::Win32 {
            hresult: 0x8007_0057,
            detail: "user verification response length overflow".to_owned(),
        })?;
        if len == 0 || pb_response.is_null() {
            return Ok(Vec::new());
        }
        if len > MAX_UV_RESPONSE_BYTES {
            return Err(WinPluginError::Win32 {
                hresult: 0x8007_0057,
                detail: format!(
                    "user verification response length {len} exceeds safety bound {MAX_UV_RESPONSE_BYTES}"
                ),
            });
        }

        // SAFETY: `pb_response` is non-null and valid for `len` bytes while `_guard` is alive.
        let bytes = unsafe { core::slice::from_raw_parts(pb_response, len) };
        Ok(bytes.to_vec())
    }

    /// Query the OS-authoritative operation-signing public key (`pbOpSigningPubKey`) directly
    /// from `System32\webauthn.dll` (`WebAuthNPluginGetOperationSigningPublicKey`) instead of
    /// trusting user-writable Windows Credential Manager storage.
    #[allow(unsafe_code)]
    pub fn get_operation_signing_public_key(&self, clsid: GUID) -> Result<Vec<u8>, WinPluginError> {
        let (get_fn, free_fn) = self
            .get_operation_signing_public_key
            .ok_or(WinPluginError::UnsupportedWindowsBuild)?;

        struct PubKeyGuard {
            ptr: *mut u8,
            free_fn: WebAuthNPluginFreePublicKeyResponseFn,
        }
        impl Drop for PubKeyGuard {
            #[allow(unsafe_code)]
            fn drop(&mut self) {
                if !self.ptr.is_null() {
                    // SAFETY: `self.ptr` was allocated by `WebAuthNPluginGetOperationSigningPublicKey`
                    // and is freed once by its paired `WebAuthNPluginFreePublicKeyResponse` export.
                    unsafe {
                        (self.free_fn)(self.ptr);
                    }
                }
            }
        }

        let mut cb_key: u32 = 0;
        let mut pb_key: *mut u8 = ptr::null_mut();
        // SAFETY: `&clsid` and out-pointers are valid and aligned for the synchronous call.
        let hr = unsafe { get_fn(&clsid, &mut cb_key, &mut pb_key) };
        let guard = PubKeyGuard {
            ptr: pb_key,
            free_fn,
        };
        check_hresult("WebAuthNPluginGetOperationSigningPublicKey", hr)?;

        let key_len = usize::try_from(cb_key).map_err(|_| {
            WinPluginError::InvalidRequestSignature("pbOpSigningPubKey size overflow".to_owned())
        })?;
        if key_len == 0 || guard.ptr.is_null() || key_len > MAX_OP_SIGNING_PUBKEY_BYTES {
            return Err(WinPluginError::InvalidRequestSignature(
                "WebAuthNPluginGetOperationSigningPublicKey returned empty or oversized key"
                    .to_owned(),
            ));
        }

        // SAFETY: `guard.ptr` is non-null and valid for `key_len` bytes while `guard` is alive.
        let bytes = unsafe { core::slice::from_raw_parts(guard.ptr, key_len) }.to_vec();
        let _ = parse_spki_p256_uncompressed(&bytes)?;
        Ok(bytes)
    }
}

/// Owns all UTF-16 strings backing a slice of [`WebAuthnPluginCredentialDetails`] structs
/// so raw `PCWSTR` pointers never dangle during FFI calls.
struct OwnedCredentialBatch {
    _wide_buffers: Vec<Vec<u16>>,
    ffi_items: Vec<WebAuthnPluginCredentialDetails>,
}

impl OwnedCredentialBatch {
    fn from_entries(entries: &[CredentialMetadataEntry]) -> Result<Self, WinPluginError> {
        // Pre-allocate exact capacity so `Vec<Vec<u16>>` never reallocates while pushing,
        // and each inner `Vec<u16>` heap allocation stays at a stable address.
        let mut wide_buffers: Vec<Vec<u16>> = Vec::with_capacity(entries.len().saturating_mul(4));
        let mut ffi_items = Vec::with_capacity(entries.len());

        for entry in entries {
            let cb_cred_id = u32::try_from(entry.credential_id.len()).map_err(|_| {
                WinPluginError::InvalidCbor("credential_id exceeds u32::MAX".to_owned())
            })?;
            let cb_user_id = u32::try_from(entry.user_id.len())
                .map_err(|_| WinPluginError::InvalidCbor("user_id exceeds u32::MAX".to_owned()))?;

            wide_buffers.push(to_wide_null(&entry.rp_id)?);
            let rp_id_ptr = PCWSTR::from_raw(wide_buffers[wide_buffers.len() - 1].as_ptr());

            wide_buffers.push(to_wide_null(&entry.rp_name)?);
            let rp_name_ptr = PCWSTR::from_raw(wide_buffers[wide_buffers.len() - 1].as_ptr());

            wide_buffers.push(to_wide_null(&entry.user_name)?);
            let user_name_ptr = PCWSTR::from_raw(wide_buffers[wide_buffers.len() - 1].as_ptr());

            wide_buffers.push(to_wide_null(&entry.user_display_name)?);
            let user_display_ptr = PCWSTR::from_raw(wide_buffers[wide_buffers.len() - 1].as_ptr());

            ffi_items.push(WebAuthnPluginCredentialDetails {
                cb_credential_id: cb_cred_id,
                pb_credential_id: entry.credential_id.as_ptr(),
                pwsz_rp_id: rp_id_ptr,
                pwsz_rp_name: rp_name_ptr,
                cb_user_id,
                pb_user_id: entry.user_id.as_ptr(),
                pwsz_user_name: user_name_ptr,
                pwsz_user_display_name: user_display_ptr,
            });
        }

        Ok(Self {
            _wide_buffers: wide_buffers,
            ffi_items,
        })
    }
}

/// Remove any legacy persisted `pbOpSigningPubKey` entry from Windows Credential Manager
/// (`CredDeleteW`) during `--unregister`. Idempotent when absent.
#[allow(unsafe_code)]
pub fn delete_persisted_op_signing_pubkey() -> Result<(), WinPluginError> {
    let target_wide = to_wide_null(OP_SIGNING_PUBKEY_CRED_TARGET)?;
    // SAFETY: `target_wide` is NUL-terminated UTF-16.
    match unsafe {
        CredDeleteW(
            PCWSTR::from_raw(target_wide.as_ptr()),
            CRED_TYPE_GENERIC,
            Some(0),
        )
    } {
        Ok(()) => Ok(()),
        Err(err) if err.code() == HRESULT::from_win32(ERROR_NOT_FOUND.0) => Ok(()),
        Err(err) => Err(WinPluginError::Win32 {
            hresult: err.code().0 as u32,
            detail: format!("CredDeleteW(pbOpSigningPubKey) failed: {}", err.message()),
        }),
    }
}

/// Windows CNG (`System32\bcrypt.dll`) ECDSA P-256 [`RequestSignatureVerifier`] validating
/// `pbRequestSignature` against the `pbOpSigningPubKey` issued by `WebAuthNPluginAddAuthenticator`
/// (`G19`).
#[derive(Clone)]
pub struct CngP256SignatureVerifier {
    ecc_public_blob: [u8; 72],
}

impl core::fmt::Debug for CngP256SignatureVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CngP256SignatureVerifier")
            .field("algorithm", &"ECDSA_P256")
            .finish_non_exhaustive()
    }
}

impl CngP256SignatureVerifier {
    /// Construct a CNG ECDSA P-256 verifier from the `pbOpSigningPubKey` bytes returned by
    /// `WebAuthNPluginAddAuthenticator`.
    pub fn from_spki_bytes(pubkey: &[u8]) -> Result<Self, WinPluginError> {
        let (x, y) = parse_spki_p256_uncompressed(pubkey)?;
        let mut blob = [0u8; 72];
        // `BCRYPT_ECCKEY_BLOB { dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC ("ECS1"), cbKey = 32 }`
        blob[0..4].copy_from_slice(b"ECS1");
        blob[4..8].copy_from_slice(&32u32.to_le_bytes());
        blob[8..40].copy_from_slice(&x);
        blob[40..72].copy_from_slice(&y);
        Ok(Self {
            ecc_public_blob: blob,
        })
    }

    #[allow(unsafe_code)]
    fn verify_cng_sha256_ecdsa(
        &self,
        message: &[u8],
        sig_p1363: &[u8; 64],
    ) -> Result<(), WinPluginError> {
        type NtStatus = i32;
        type BCryptAlgHandle = *mut c_void;
        type BCryptKeyHandle = *mut c_void;

        type BCryptOpenAlgorithmProviderFn = unsafe extern "system" fn(
            ph_algorithm: *mut BCryptAlgHandle,
            psz_alg_id: PCWSTR,
            psz_implementation: PCWSTR,
            dw_flags: u32,
        ) -> NtStatus;
        type BCryptCloseAlgorithmProviderFn =
            unsafe extern "system" fn(h_algorithm: BCryptAlgHandle, dw_flags: u32) -> NtStatus;
        type BCryptHashFn = unsafe extern "system" fn(
            h_algorithm: BCryptAlgHandle,
            pb_secret: *mut u8,
            cb_secret: u32,
            pb_input: *mut u8,
            cb_input: u32,
            pb_output: *mut u8,
            cb_output: u32,
        ) -> NtStatus;
        type BCryptImportKeyPairFn = unsafe extern "system" fn(
            h_algorithm: BCryptAlgHandle,
            h_import_key: BCryptKeyHandle,
            psz_blob_type: PCWSTR,
            ph_key: *mut BCryptKeyHandle,
            pb_input: *mut u8,
            cb_input: u32,
            dw_flags: u32,
        ) -> NtStatus;
        type BCryptDestroyKeyFn = unsafe extern "system" fn(h_key: BCryptKeyHandle) -> NtStatus;
        type BCryptVerifySignatureFn = unsafe extern "system" fn(
            h_key: BCryptKeyHandle,
            p_padding_info: *const c_void,
            pb_hash: *mut u8,
            cb_hash: u32,
            pb_signature: *mut u8,
            cb_signature: u32,
            dw_flags: u32,
        ) -> NtStatus;

        // SAFETY: Restrict DLL loading strictly to `System32\bcrypt.dll`.
        let module =
            unsafe { LoadLibraryExW(w!("bcrypt.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .map_err(|err| {
                    WinPluginError::InvalidRequestSignature(format!(
                        "failed to load System32\\bcrypt.dll: {}",
                        err.message()
                    ))
                })?;

        struct ModuleGuard(HMODULE);
        impl Drop for ModuleGuard {
            #[allow(unsafe_code)]
            fn drop(&mut self) {
                if !self.0.is_invalid() {
                    // SAFETY: `self.0` was returned by `LoadLibraryExW` and is freed once.
                    unsafe {
                        let _ = FreeLibrary(self.0);
                    }
                }
            }
        }
        let _mod_guard = ModuleGuard(module);

        let p_open = get_proc_raw(module, s!("BCryptOpenAlgorithmProvider"))?;
        let p_close = get_proc_raw(module, s!("BCryptCloseAlgorithmProvider"))?;
        let p_hash = get_proc_raw(module, s!("BCryptHash"))?;
        let p_import = get_proc_raw(module, s!("BCryptImportKeyPair"))?;
        let p_destroy = get_proc_raw(module, s!("BCryptDestroyKey"))?;
        let p_verify = get_proc_raw(module, s!("BCryptVerifySignature"))?;

        // SAFETY: Export names and calling conventions match Microsoft CNG `bcrypt.h`.
        let (open_alg, close_alg, hash_fn, import_key, destroy_key, verify_sig) = unsafe {
            (
                core::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    BCryptOpenAlgorithmProviderFn,
                >(p_open),
                core::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    BCryptCloseAlgorithmProviderFn,
                >(p_close),
                core::mem::transmute::<unsafe extern "system" fn() -> isize, BCryptHashFn>(p_hash),
                core::mem::transmute::<unsafe extern "system" fn() -> isize, BCryptImportKeyPairFn>(
                    p_import,
                ),
                core::mem::transmute::<unsafe extern "system" fn() -> isize, BCryptDestroyKeyFn>(
                    p_destroy,
                ),
                core::mem::transmute::<unsafe extern "system" fn() -> isize, BCryptVerifySignatureFn>(
                    p_verify,
                ),
            )
        };

        struct AlgGuard(BCryptAlgHandle, BCryptCloseAlgorithmProviderFn);
        impl Drop for AlgGuard {
            #[allow(unsafe_code)]
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: Handle obtained from `BCryptOpenAlgorithmProvider`.
                    unsafe {
                        let _ = (self.1)(self.0, 0);
                    }
                }
            }
        }

        struct KeyGuard(BCryptKeyHandle, BCryptDestroyKeyFn);
        impl Drop for KeyGuard {
            #[allow(unsafe_code)]
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: Handle obtained from `BCryptImportKeyPair`.
                    unsafe {
                        let _ = (self.1)(self.0);
                    }
                }
            }
        }

        // 1. Compute SHA-256 digest of `message` via Windows CNG.
        let mut sha_alg: BCryptAlgHandle = ptr::null_mut();
        // SAFETY: Static UTF-16 algorithm ID `"SHA256"` and valid out-pointer.
        let st = unsafe { open_alg(&mut sha_alg, w!("SHA256"), PCWSTR::null(), 0) };
        if st != 0 || sha_alg.is_null() {
            return Err(WinPluginError::InvalidRequestSignature(format!(
                "BCryptOpenAlgorithmProvider(SHA256) failed (NTSTATUS 0x{:08x})",
                st as u32
            )));
        }
        let _sha_guard = AlgGuard(sha_alg, close_alg);

        let mut msg_copy = message.to_vec();
        let msg_len = u32::try_from(msg_copy.len()).map_err(|_| {
            WinPluginError::InvalidRequestSignature("request payload exceeds u32::MAX".to_owned())
        })?;
        let mut digest = [0u8; 32];
        // SAFETY: `sha_alg` is live; `msg_copy` and `digest` are valid buffers of exact lengths.
        let st = unsafe {
            hash_fn(
                sha_alg,
                ptr::null_mut(),
                0,
                msg_copy.as_mut_ptr(),
                msg_len,
                digest.as_mut_ptr(),
                32,
            )
        };
        if st != 0 {
            return Err(WinPluginError::InvalidRequestSignature(format!(
                "BCryptHash(SHA256) failed (NTSTATUS 0x{:08x})",
                st as u32
            )));
        }

        // 2. Import the P-256 public key blob into `ECDSA_P256`.
        let mut ecdsa_alg: BCryptAlgHandle = ptr::null_mut();
        // SAFETY: Static UTF-16 algorithm ID `"ECDSA_P256"` and valid out-pointer.
        let st = unsafe { open_alg(&mut ecdsa_alg, w!("ECDSA_P256"), PCWSTR::null(), 0) };
        if st != 0 || ecdsa_alg.is_null() {
            return Err(WinPluginError::InvalidRequestSignature(format!(
                "BCryptOpenAlgorithmProvider(ECDSA_P256) failed (NTSTATUS 0x{:08x})",
                st as u32
            )));
        }
        let _ecdsa_guard = AlgGuard(ecdsa_alg, close_alg);

        let mut key_handle: BCryptKeyHandle = ptr::null_mut();
        let mut blob_copy = self.ecc_public_blob;
        // SAFETY: `blob_copy` is a valid 72-byte `BCRYPT_ECCPUBLIC_BLOB` for ECDSA P-256.
        let st = unsafe {
            import_key(
                ecdsa_alg,
                ptr::null_mut(),
                w!("ECCPUBLICBLOB"),
                &mut key_handle,
                blob_copy.as_mut_ptr(),
                blob_copy.len() as u32,
                0,
            )
        };
        if st != 0 || key_handle.is_null() {
            return Err(WinPluginError::InvalidRequestSignature(format!(
                "BCryptImportKeyPair(ECCPUBLICBLOB) failed (NTSTATUS 0x{:08x})",
                st as u32
            )));
        }
        let _key_guard = KeyGuard(key_handle, destroy_key);

        // 3. Verify the ECDSA P-256 signature over `digest`.
        let mut sig_copy = *sig_p1363;
        // SAFETY: `key_handle` is a valid P-256 key, `digest` is 32 bytes, `sig_copy` is 64 bytes.
        let st = unsafe {
            verify_sig(
                key_handle,
                ptr::null(),
                digest.as_mut_ptr(),
                32,
                sig_copy.as_mut_ptr(),
                64,
                0,
            )
        };
        if st == 0 {
            Ok(())
        } else {
            Err(WinPluginError::InvalidRequestSignature(format!(
                "CNG BCryptVerifySignature rejected plugin request signature (NTSTATUS 0x{:08x})",
                st as u32
            )))
        }
    }
}

impl RequestSignatureVerifier for CngP256SignatureVerifier {
    fn verify(
        &self,
        transaction_id: Uuid,
        encoded_request: &[u8],
        signature: &[u8],
    ) -> Result<(), WinPluginError> {
        if transaction_id.is_nil() {
            return Err(WinPluginError::InvalidRequestSignature(
                "nil transaction_id is not permitted".to_owned(),
            ));
        }
        if encoded_request.is_empty() {
            return Err(WinPluginError::InvalidRequestSignature(
                "cannot verify signature over empty request".to_owned(),
            ));
        }
        let sig_p1363 = normalize_ecdsa_p256_signature(signature)?;
        // Prefer transaction-bound signature (`transaction_id (GUID LE) || pbEncodedRequest`),
        // falling back to `pbEncodedRequest` for Windows 11 24H2 `webauthn.dll` compatibility
        // (replay resistance is enforced over both `transaction_id` and `pbEncodedRequest` digest
        // in `PluginAuthenticatorHandler`, and `h_wnd == NULL` is unconditionally refused).
        let mut bound = Vec::with_capacity(16 + encoded_request.len());
        bound.extend_from_slice(&transaction_id.to_bytes_le());
        bound.extend_from_slice(encoded_request);
        if self.verify_cng_sha256_ecdsa(&bound, &sig_p1363).is_ok() {
            return Ok(());
        }
        self.verify_cng_sha256_ecdsa(encoded_request, &sig_p1363)
    }

    fn verify_cancel(&self, transaction_id: Uuid, signature: &[u8]) -> Result<(), WinPluginError> {
        if transaction_id.is_nil() {
            return Err(WinPluginError::InvalidRequestSignature(
                "nil transaction_id is not permitted in CancelOperation".to_owned(),
            ));
        }
        let sig_p1363 = normalize_ecdsa_p256_signature(signature)?;
        let guid_bytes = transaction_id.to_bytes_le();
        self.verify_cng_sha256_ecdsa(&guid_bytes, &sig_p1363)
    }
}

fn to_wide_null(input: &str) -> Result<Vec<u16>, WinPluginError> {
    if input.contains('\0') {
        return Err(WinPluginError::InvalidCbor(
            "Windows UTF-16 string contains interior NUL".to_owned(),
        ));
    }
    Ok(input.encode_utf16().chain(core::iter::once(0)).collect())
}

fn check_hresult(op: &str, hr: HRESULT) -> Result<(), WinPluginError> {
    if hr.is_ok() {
        return Ok(());
    }
    if hr == HRESULT::from_win32(ERROR_CANCELLED.0) {
        return Err(WinPluginError::UserCancelled);
    }
    Err(WinPluginError::Win32 {
        hresult: hr.0 as u32,
        detail: format!("{op}: {}", hr.message()),
    })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use windows_core::GUID;

    use super::{WebAuthnPluginLibrary, guid_to_uuid, to_wide_null, uuid_to_guid};
    use crate::com_server::{CLSID_ARXIPH_PLUGIN, IID_IPLUGIN_AUTHENTICATOR};
    use crate::{ARXIPH_PLUGIN_CLSID_STR, IID_IPLUGIN_AUTHENTICATOR_STR, WinPluginError};

    #[test]
    fn uuid_guid_roundtrip_matches_canonical_plugin_guids() {
        let clsid_uuid = Uuid::parse_str(ARXIPH_PLUGIN_CLSID_STR).unwrap();
        let clsid_guid = uuid_to_guid(clsid_uuid);
        assert_eq!(clsid_guid, CLSID_ARXIPH_PLUGIN);
        assert_eq!(guid_to_uuid(clsid_guid), clsid_uuid);
        assert_eq!(
            guid_to_uuid(clsid_guid).to_string(),
            ARXIPH_PLUGIN_CLSID_STR
        );
        assert_eq!(
            GUID::try_from(ARXIPH_PLUGIN_CLSID_STR).unwrap(),
            CLSID_ARXIPH_PLUGIN
        );

        let iid_uuid = Uuid::parse_str(IID_IPLUGIN_AUTHENTICATOR_STR).unwrap();
        let iid_guid = uuid_to_guid(iid_uuid);
        assert_eq!(iid_guid, IID_IPLUGIN_AUTHENTICATOR);
        assert_eq!(guid_to_uuid(iid_guid), iid_uuid);
        assert_eq!(
            guid_to_uuid(iid_guid).to_string(),
            IID_IPLUGIN_AUTHENTICATOR_STR
        );
        assert_eq!(
            GUID::try_from(IID_IPLUGIN_AUTHENTICATOR_STR).unwrap(),
            IID_IPLUGIN_AUTHENTICATOR
        );
    }

    #[test]
    fn webauthn_plugin_library_load_degrades_gracefully_when_exports_absent() {
        // On Windows 11 24H2+ desktops with plugin API exports, `load()` returns `Ok(_)`.
        // On Windows Server 2025 CI runners or pre-24H2 builds lacking `WebAuthNPlugin*` exports,
        // `load()` must degrade cleanly to `WinPluginError::UnsupportedWindowsBuild` without panicking.
        match WebAuthnPluginLibrary::load() {
            Ok(_lib) => {}
            Err(WinPluginError::UnsupportedWindowsBuild) => {}
            Err(other) => panic!(
                "expected Ok or UnsupportedWindowsBuild from WebAuthnPluginLibrary::load(), got {other:?}"
            ),
        }
    }

    #[test]
    fn to_wide_null_terminates_and_rejects_interior_nul() {
        let wide = to_wide_null("Arxiph").unwrap();
        assert_eq!(wide.last(), Some(&0u16));
        assert_eq!(
            String::from_utf16(&wide[..wide.len() - 1]).unwrap(),
            "Arxiph"
        );
        assert!(matches!(
            to_wide_null("bad\0input"),
            Err(WinPluginError::InvalidCbor(_))
        ));
    }
}
