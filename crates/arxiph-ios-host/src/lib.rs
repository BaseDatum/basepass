// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Thin C/UIKit FFI boundary embedding the full Rune [`arxiph_app`] UI inside `ArxiphApp` on iOS
//! via `rune::ios::view_app` (`ios/RuneView`).
//!
//! `arxiph-app` itself remains `#![forbid(unsafe_code)]`. All `#[unsafe(no_mangle)]` C exports
//! and raw pointer conversions for Apple's native biometric, passkey, Keychain sharing, backup
//! exclusion, and AutoFill sync hooks live strictly inside this boundary crate.

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use arxiph_app::mobile_bridge::{
    AutoFillIdentitySummary, MobileHostHooks, OpenScannerHook, ScanStatusHook,
};
use arxiph_core::invite_qr::decode_qr_data_codewords;
use arxiph_platform::keychain::configure_apple_keychain_group;
use arxiph_store::invite_transfer::{LinkState, ScanPhase, ScanStatus};
use device_keys::{
    BiometricAvailability, BiometricPlatformKind, BiometricPromptOptions, BiometricProvider,
    DeviceKeysError,
};
use privatebase::KeychainSharingRole;
use privatebase::sync_engine::hosted_auth::{
    PasskeyAuthenticator as PbPasskeyAuthenticator, PasskeyCapabilities,
    PasskeyError as PbPasskeyError, PrfSupport,
};
use zeroize::Zeroizing;

/// Function pointer returning a boolean platform capability.
pub type ArxiphIosBoolFn = extern "C" fn() -> bool;

/// Function pointer sealing a 32-byte biometric secret in Apple Keychain.
pub type ArxiphIosBiometricSealFn = extern "C" fn(
    slot_utf8: *const c_char,
    prompt_utf8: *const c_char,
    secret_ptr: *const u8,
    secret_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
    out_err_utf8: *mut *mut c_char,
) -> bool;

/// Function pointer unsealing a 32-byte biometric secret from Apple Keychain via `LAContext`.
pub type ArxiphIosBiometricUnsealFn = extern "C" fn(
    slot_utf8: *const c_char,
    prompt_utf8: *const c_char,
    sealed_ptr: *const u8,
    sealed_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
    out_err_utf8: *mut *mut c_char,
) -> bool;

/// Function pointer deleting a biometric Keychain slot.
pub type ArxiphIosBiometricDeleteFn =
    extern "C" fn(slot_utf8: *const c_char, out_err_utf8: *mut *mut c_char) -> bool;

/// Function pointer executing a WebAuthn/Passkey PRF ceremony on iOS.
pub type ArxiphIosPasskeyJsonFn = extern "C" fn(
    request_json_utf8: *const c_char,
    out_response_json_utf8: *mut *mut c_char,
    out_err_utf8: *mut *mut c_char,
) -> bool;

/// Function pointer notifying Swift of a path or JSON payload.
pub type ArxiphIosNotifyStrFn = extern "C" fn(value_utf8: *const c_char);

/// Function pointer presenting the native full-screen camera QR scanner.
pub type ArxiphIosVoidFn = extern "C" fn();

/// Function pointer updating the native scanner overlay.
///
/// `phase`: 0 scanning, 1 verified (compare SAS; `text` = the 4 words separated by spaces),
/// 2 joining, 3 failed (`text` = message). `link`: 0 connecting, 1 connected, 2 unreachable
/// (`text` = message when phase is 0).
pub type ArxiphIosScanStatusFn =
    extern "C" fn(recovered: u32, total: u32, phase: u32, link: u32, text_utf8: *const c_char);

/// Function pointer releasing a byte buffer allocated by Swift.
pub type ArxiphIosFreeBytesFn = extern "C" fn(ptr: *mut u8, len: usize);

/// Function pointer releasing a NUL-terminated UTF-8 string allocated by Swift.
pub type ArxiphIosFreeCstrFn = extern "C" fn(ptr: *mut c_char);

/// C ABI callback table registered by `ArxiphApp` before mounting `RuneHostView`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArxiphIosNativeCallbacks {
    pub vault_db_path_utf8: *const c_char,
    pub app_data_dir_utf8: *const c_char,
    pub keychain_access_group_utf8: *const c_char,
    pub biometric_label_utf8: *const c_char,
    pub biometric_is_available: Option<ArxiphIosBoolFn>,
    pub biometric_seal: Option<ArxiphIosBiometricSealFn>,
    pub biometric_unseal: Option<ArxiphIosBiometricUnsealFn>,
    pub biometric_delete: Option<ArxiphIosBiometricDeleteFn>,
    pub passkey_supports_prf: Option<ArxiphIosBoolFn>,
    pub passkey_create_json: Option<ArxiphIosPasskeyJsonFn>,
    pub passkey_get_json: Option<ArxiphIosPasskeyJsonFn>,
    pub on_backup_exclude: Option<ArxiphIosNotifyStrFn>,
    pub on_autofill_sync: Option<ArxiphIosNotifyStrFn>,
    pub free_bytes: Option<ArxiphIosFreeBytesFn>,
    pub free_cstr: Option<ArxiphIosFreeCstrFn>,
    pub open_invite_scanner: Option<ArxiphIosVoidFn>,
    pub on_invite_scan_status: Option<ArxiphIosScanStatusFn>,
}

static TRACING_INIT: Once = Once::new();
static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

fn init_tracing_once() {
    TRACING_INIT.call_once(|| {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,arxiph_app=info"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .try_init();
    });
}

/// Convert a nullable C UTF-8 pointer into an owned `Option<String>`.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated C string for the duration of
/// this call.
unsafe fn read_opt_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `ptr` is a valid NUL-terminated C string when non-null.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let text = cstr.to_string_lossy().trim().to_owned();
    if text.is_empty() { None } else { Some(text) }
}

/// Take ownership of a Swift-allocated NUL-terminated UTF-8 string and release it via `free_cstr`.
///
/// # Safety
/// If `ptr` is non-null, it must be a valid NUL-terminated C string allocated compatibly with
/// `free_cstr`.
unsafe fn take_swift_cstr(ptr: *mut c_char, free_cstr: Option<ArxiphIosFreeCstrFn>) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: `ptr` is non-null and NUL-terminated per C ABI contract.
    let owned = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    if let Some(free_fn) = free_cstr {
        free_fn(ptr);
    }
    owned
}

/// Take ownership of a Swift-allocated byte buffer and release it via `free_bytes`.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must point to `len` readable bytes allocated
/// compatibly with `free_bytes`.
unsafe fn take_swift_bytes(
    ptr: *mut u8,
    len: usize,
    free_bytes: Option<ArxiphIosFreeBytesFn>,
) -> Vec<u8> {
    if ptr.is_null() || len == 0 {
        if !ptr.is_null()
            && let Some(free_fn) = free_bytes
        {
            free_fn(ptr, len);
        }
        return Vec::new();
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
    if let Some(free_fn) = free_bytes {
        free_fn(ptr, len);
    }
    bytes
}

struct IosBiometricAdapter {
    is_available_fn: ArxiphIosBoolFn,
    seal_fn: ArxiphIosBiometricSealFn,
    unseal_fn: ArxiphIosBiometricUnsealFn,
    delete_fn: ArxiphIosBiometricDeleteFn,
    free_bytes: Option<ArxiphIosFreeBytesFn>,
    free_cstr: Option<ArxiphIosFreeCstrFn>,
}

impl std::fmt::Debug for IosBiometricAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IosBiometricAdapter")
            .finish_non_exhaustive()
    }
}

fn prompt_reason(prompt: &BiometricPromptOptions) -> String {
    if !prompt.reason.trim().is_empty() {
        prompt.reason.clone()
    } else if !prompt.title.trim().is_empty() {
        prompt.title.clone()
    } else {
        "Authenticate to unlock Arxiph vault".to_owned()
    }
}

impl BiometricProvider for IosBiometricAdapter {
    fn platform_kind(&self) -> BiometricPlatformKind {
        BiometricPlatformKind::IosFaceIdOrTouchId
    }

    fn availability(&self) -> BiometricAvailability {
        if (self.is_available_fn)() {
            BiometricAvailability::Available
        } else {
            BiometricAvailability::HardwareUnavailable
        }
    }

    fn seal_biometric_secret(
        &self,
        slot: &str,
        secret: &[u8; 32],
        prompt: &BiometricPromptOptions,
    ) -> Result<Vec<u8>, DeviceKeysError> {
        let slot_c = CString::new(slot)
            .map_err(|_| DeviceKeysError::BiometricAuthFailed("invalid slot name".to_owned()))?;
        let prompt_c = CString::new(prompt_reason(prompt))
            .map_err(|_| DeviceKeysError::BiometricAuthFailed("invalid prompt".to_owned()))?;
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let ok = (self.seal_fn)(
            slot_c.as_ptr(),
            prompt_c.as_ptr(),
            secret.as_ptr(),
            secret.len(),
            &mut out_ptr,
            &mut out_len,
            &mut err_ptr,
        );
        if ok {
            // SAFETY: Swift callback wrote an owned byte buffer into `out_ptr`/`out_len`.
            let sealed = unsafe { take_swift_bytes(out_ptr, out_len, self.free_bytes) };
            // SAFETY: Release any stray error pointer if populated.
            let _ = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            Ok(sealed)
        } else {
            // SAFETY: Swift callback wrote an owned C error string into `err_ptr`.
            let msg = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            // SAFETY: Release any stray output buffer if populated.
            let _ = unsafe { take_swift_bytes(out_ptr, out_len, self.free_bytes) };
            Err(DeviceKeysError::BiometricAuthFailed(if msg.is_empty() {
                "iOS biometric seal failed".to_owned()
            } else {
                msg
            }))
        }
    }

    fn unseal_biometric_secret(
        &self,
        slot: &str,
        sealed_blob: &[u8],
        prompt: &BiometricPromptOptions,
    ) -> Result<Zeroizing<[u8; 32]>, DeviceKeysError> {
        let slot_c = CString::new(slot)
            .map_err(|_| DeviceKeysError::BiometricAuthFailed("invalid slot name".to_owned()))?;
        let prompt_c = CString::new(prompt_reason(prompt))
            .map_err(|_| DeviceKeysError::BiometricAuthFailed("invalid prompt".to_owned()))?;
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let ok = (self.unseal_fn)(
            slot_c.as_ptr(),
            prompt_c.as_ptr(),
            sealed_blob.as_ptr(),
            sealed_blob.len(),
            &mut out_ptr,
            &mut out_len,
            &mut err_ptr,
        );
        if ok {
            // SAFETY: Swift callback wrote an owned 32-byte buffer into `out_ptr`/`out_len`.
            let raw =
                Zeroizing::new(unsafe { take_swift_bytes(out_ptr, out_len, self.free_bytes) });
            // SAFETY: Release any stray error pointer if populated.
            let _ = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            if raw.len() != 32 {
                return Err(DeviceKeysError::InvalidFactorMaterial(format!(
                    "expected 32-byte biometric secret, got {} bytes",
                    raw.len()
                )));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&raw);
            Ok(key)
        } else {
            // SAFETY: Swift callback wrote an owned C error string into `err_ptr`.
            let msg = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            // SAFETY: Release any stray output buffer if populated.
            let _ = unsafe { take_swift_bytes(out_ptr, out_len, self.free_bytes) };
            Err(DeviceKeysError::BiometricAuthFailed(if msg.is_empty() {
                "iOS biometric unseal failed".to_owned()
            } else {
                msg
            }))
        }
    }

    fn delete_biometric_secret(&self, slot: &str) -> Result<(), DeviceKeysError> {
        let slot_c = CString::new(slot)
            .map_err(|_| DeviceKeysError::BiometricAuthFailed("invalid slot name".to_owned()))?;
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let ok = (self.delete_fn)(slot_c.as_ptr(), &mut err_ptr);
        if ok {
            // SAFETY: Release any stray error pointer if populated.
            let _ = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            Ok(())
        } else {
            // SAFETY: Swift callback wrote an owned C error string into `err_ptr`.
            let msg = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            Err(DeviceKeysError::BiometricAuthFailed(if msg.is_empty() {
                "iOS biometric delete failed".to_owned()
            } else {
                msg
            }))
        }
    }
}

struct IosPasskeyAdapter {
    supports_prf_fn: ArxiphIosBoolFn,
    create_fn: ArxiphIosPasskeyJsonFn,
    get_fn: ArxiphIosPasskeyJsonFn,
    free_cstr: Option<ArxiphIosFreeCstrFn>,
}

impl std::fmt::Debug for IosPasskeyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IosPasskeyAdapter").finish_non_exhaustive()
    }
}

impl PbPasskeyAuthenticator for IosPasskeyAdapter {
    fn capabilities(&self) -> PasskeyCapabilities {
        PasskeyCapabilities {
            available: true,
            prf: if (self.supports_prf_fn)() {
                PrfSupport::Supported
            } else {
                PrfSupport::NotSupported
            },
        }
    }

    fn create(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        let req_c = CString::new(request_json)
            .map_err(|_| PbPasskeyError::Failed("invalid WebAuthn request JSON".to_owned()))?;
        let mut resp_ptr: *mut c_char = std::ptr::null_mut();
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let ok = (self.create_fn)(req_c.as_ptr(), &mut resp_ptr, &mut err_ptr);
        if ok {
            // SAFETY: Swift callback allocated a NUL-terminated response JSON string.
            let json = unsafe { take_swift_cstr(resp_ptr, self.free_cstr) };
            // SAFETY: Release any stray error pointer if populated.
            let _ = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            Ok(json)
        } else {
            // SAFETY: Swift callback allocated a NUL-terminated error string.
            let msg = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            // SAFETY: Release any stray response string if populated.
            let _ = unsafe { take_swift_cstr(resp_ptr, self.free_cstr) };
            if msg.to_ascii_lowercase().contains("cancel") {
                Err(PbPasskeyError::Cancelled)
            } else {
                Err(PbPasskeyError::Failed(msg))
            }
        }
    }

    fn get(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        let req_c = CString::new(request_json)
            .map_err(|_| PbPasskeyError::Failed("invalid WebAuthn request JSON".to_owned()))?;
        let mut resp_ptr: *mut c_char = std::ptr::null_mut();
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let ok = (self.get_fn)(req_c.as_ptr(), &mut resp_ptr, &mut err_ptr);
        if ok {
            // SAFETY: Swift callback allocated a NUL-terminated response JSON string.
            let json = unsafe { take_swift_cstr(resp_ptr, self.free_cstr) };
            // SAFETY: Release any stray error pointer if populated.
            let _ = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            Ok(json)
        } else {
            // SAFETY: Swift callback allocated a NUL-terminated error string.
            let msg = unsafe { take_swift_cstr(err_ptr, self.free_cstr) };
            // SAFETY: Release any stray response string if populated.
            let _ = unsafe { take_swift_cstr(resp_ptr, self.free_cstr) };
            if msg.to_ascii_lowercase().contains("cancel") {
                Err(PbPasskeyError::Cancelled)
            } else {
                Err(PbPasskeyError::Failed(msg))
            }
        }
    }
}

/// Configure iOS App Group paths, Keychain access group, native Face ID / Touch ID biometric
/// provider, Apple Passkey PRF authenticator, backup exclusion callback, and AutoFill identity
/// sync callback before calling [`arxiph_ios_rune_create_view`].
///
/// # Safety
/// `callbacks` must be null or point to a valid [`ArxiphIosNativeCallbacks`] struct whose string
/// pointers are NUL-terminated UTF-8 strings for the duration of this call and whose function
/// pointers remain valid for the process lifetime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arxiph_ios_rune_configure(callbacks: *const ArxiphIosNativeCallbacks) {
    init_tracing_once();
    if callbacks.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `callbacks` is non-null and valid to read.
    let cb = unsafe { *callbacks };

    // SAFETY: Each string pointer is null or valid NUL-terminated UTF-8 per C ABI contract.
    let vault_path = unsafe { read_opt_cstr(cb.vault_db_path_utf8) }.map(PathBuf::from);
    // SAFETY: See above.
    let _app_data_dir = unsafe { read_opt_cstr(cb.app_data_dir_utf8) }.map(PathBuf::from);
    // SAFETY: See above.
    let keychain_group = unsafe { read_opt_cstr(cb.keychain_access_group_utf8) };
    // SAFETY: See above.
    let biometric_label = unsafe { read_opt_cstr(cb.biometric_label_utf8) };

    if let Some(group) = keychain_group
        && let Err(err) = configure_apple_keychain_group(&group, KeychainSharingRole::Owner)
    {
        tracing::warn!(error = %err, "failed to configure Apple Keychain access group in Rune host");
    }

    let biometric: Option<Arc<dyn BiometricProvider>> = match (
        cb.biometric_is_available,
        cb.biometric_seal,
        cb.biometric_unseal,
        cb.biometric_delete,
    ) {
        (Some(is_available_fn), Some(seal_fn), Some(unseal_fn), Some(delete_fn)) => {
            Some(Arc::new(IosBiometricAdapter {
                is_available_fn,
                seal_fn,
                unseal_fn,
                delete_fn,
                free_bytes: cb.free_bytes,
                free_cstr: cb.free_cstr,
            }))
        }
        _ => None,
    };

    let passkey_authenticator: Option<Arc<dyn PbPasskeyAuthenticator>> = match (
        cb.passkey_supports_prf,
        cb.passkey_create_json,
        cb.passkey_get_json,
    ) {
        (Some(supports_prf_fn), Some(create_fn), Some(get_fn)) => {
            Some(Arc::new(IosPasskeyAdapter {
                supports_prf_fn,
                create_fn,
                get_fn,
                free_cstr: cb.free_cstr,
            }))
        }
        _ => None,
    };

    let on_backup_exclude: Option<arxiph_app::mobile_bridge::BackupExcludeHook> = cb
        .on_backup_exclude
        .map(|f| -> arxiph_app::mobile_bridge::BackupExcludeHook {
            Arc::new(move |path: &Path| {
                if let Ok(c) = CString::new(path.to_string_lossy().as_bytes()) {
                    f(c.as_ptr());
                }
            })
        });

    let on_autofill_sync: Option<Arc<dyn Fn(Vec<AutoFillIdentitySummary>) + Send + Sync>> =
        cb.on_autofill_sync.map(
            |f| -> Arc<dyn Fn(Vec<AutoFillIdentitySummary>) + Send + Sync> {
                Arc::new(move |entries: Vec<AutoFillIdentitySummary>| {
                    let payload: Vec<serde_json::Value> = entries
                        .iter()
                        .map(|e| {
                            serde_json::json!({
                                "item_id": e.item_id,
                                "username": e.username,
                                "domain": e.domain,
                            })
                        })
                        .collect();
                    if let Ok(json_str) = serde_json::to_string(&payload)
                        && let Ok(c) = CString::new(json_str)
                    {
                        f(c.as_ptr());
                    }
                })
            },
        );

    let open_invite_scanner: Option<OpenScannerHook> = cb
        .open_invite_scanner
        .map(|f| -> OpenScannerHook { Arc::new(f) });
    let on_invite_scan_status: Option<ScanStatusHook> =
        cb.on_invite_scan_status.map(|f| -> ScanStatusHook {
            Arc::new(move |status: &ScanStatus| {
                let (phase, link, text) = native_scan_status(status);
                let c = CString::new(text).unwrap_or_default();
                f(
                    u32::try_from(status.recovered).unwrap_or(u32::MAX),
                    u32::try_from(status.total).unwrap_or(u32::MAX),
                    phase,
                    link,
                    c.as_ptr(),
                );
            })
        });

    arxiph_app::mobile_bridge::register_hooks(MobileHostHooks {
        vault_path,
        biometric,
        biometric_label,
        passkey_authenticator,
        platform_key_store: None,
        on_backup_exclude,
        on_autofill_sync,
        open_invite_scanner,
        on_invite_scan_status,
        invite_scanner_only: false,
        scanner_available: None,
    });
}

/// Create a `+1` retained `RuneView *` (`UIView *`) hosting the full Rune [`arxiph_app`] UI.
///
/// Must be called on the UIKit main thread. Transfer ownership to ARC via
/// `Unmanaged<UIView>.fromOpaque(ptr).takeRetainedValue()`.
#[unsafe(no_mangle)]
pub extern "C" fn arxiph_ios_rune_create_view() -> *mut c_void {
    init_tracing_once();
    #[cfg(target_os = "ios")]
    {
        let db_path = arxiph_app::resolve_mobile_vault_path();
        let initial = arxiph_app::prepare_mobile_live_state(db_path);
        let app = arxiph_app::build_mobile_app(initial);
        rune::ios::view_app(app)
    }
    #[cfg(not(target_os = "ios"))]
    {
        std::ptr::null_mut()
    }
}

/// Immediately lock the active Rune vault worker (called from Swift on app backgrounding).
#[unsafe(no_mangle)]
pub extern "C" fn arxiph_ios_rune_lock() -> bool {
    arxiph_app::mobile_bridge::request_lock()
}

/// Register an APNs device token with the active Rune Private Base worker.
///
/// # Safety
/// `token_hex_utf8` and `bundle_id_utf8` must be valid NUL-terminated UTF-8 strings when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arxiph_ios_rune_register_apns(
    token_hex_utf8: *const c_char,
    bundle_id_utf8: *const c_char,
    sandbox: bool,
) -> bool {
    // SAFETY: Caller guarantees valid NUL-terminated UTF-8 strings when non-null.
    let Some(token_hex) = (unsafe { read_opt_cstr(token_hex_utf8) }) else {
        return false;
    };
    // SAFETY: See above.
    let bundle_id =
        unsafe { read_opt_cstr(bundle_id_utf8) }.unwrap_or_else(|| "com.arxiph.ios".to_owned());
    arxiph_app::mobile_bridge::request_register_apns(token_hex, bundle_id, sandbox)
}

/// Deliver an APNs silent push wake JSON payload to the active Rune Private Base worker and block
/// until it is handled (up to 25 s; a suspended vault is reopened locked for the wake and closed
/// again). Call off the main thread. Returns `true` when the wake synced changes.
///
/// # Safety
/// `payload_json_utf8` must be a valid NUL-terminated UTF-8 string when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arxiph_ios_rune_handle_push_wake(
    payload_json_utf8: *const c_char,
) -> bool {
    // SAFETY: Caller guarantees valid NUL-terminated UTF-8 string when non-null.
    let Some(payload) = (unsafe { read_opt_cstr(payload_json_utf8) }) else {
        return false;
    };
    arxiph_app::mobile_bridge::request_handle_push_wake(payload, std::time::Duration::from_secs(25))
}

/// Lock the vault, stop all sync, and close its SQLite database before iOS suspends the app
/// (prevents `0xdead10cc` termination for a file lock held in the App Group container).
///
/// Blocks until the worker acknowledges (at most 20 s): call off the main thread inside a
/// `UIApplication.beginBackgroundTask` assertion. Returns `true` once the database is closed.
#[unsafe(no_mangle)]
pub extern "C" fn arxiph_ios_rune_suspend() -> bool {
    arxiph_app::mobile_bridge::request_suspend()
}

/// Reopen a vault closed by [`arxiph_ios_rune_suspend`] when the app returns to the foreground.
/// The vault reopens sealed, so the UI shows the lock screen. Blocks until acknowledged.
#[unsafe(no_mangle)]
pub extern "C" fn arxiph_ios_rune_resume() -> bool {
    arxiph_app::mobile_bridge::request_resume()
}

/// Run a bounded background catch-up sync (`sync_for_at_most`) on the active Rune worker and
/// block until it finishes; a suspended vault is reopened locked and closed again afterwards.
/// Call off the main thread.
#[unsafe(no_mangle)]
pub extern "C" fn arxiph_ios_rune_run_bounded_sync(max_ms: u64) -> bool {
    arxiph_app::mobile_bridge::request_bounded_sync(max_ms)
}

/// Map a scan status onto the C overlay callback's `(phase, link, text)` triple.
fn native_scan_status(status: &ScanStatus) -> (u32, u32, String) {
    let (link, link_text) = match &status.link {
        LinkState::Idle | LinkState::Connecting => (0, String::new()),
        LinkState::Connected => (1, String::new()),
        LinkState::Unavailable(msg) => (2, msg.clone()),
    };
    match &status.phase {
        ScanPhase::Scanning => (0, link, link_text),
        ScanPhase::AwaitingConfirmation { words } => (1, link, words.join(" ")),
        ScanPhase::Ready => (2, link, String::new()),
        ScanPhase::Failed(msg) => (3, link, msg.clone()),
    }
}

/// Scan entry point: deliver one QR payload decoded by the native camera scanner (the exact
/// bytes of the symbol's data segments, or the UTF-8 of its string value).
///
/// # Safety
/// `bytes` must point to `len` readable bytes (or be null with `len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arxiph_ios_rune_submit_scanned_qr(bytes: *const u8, len: usize) -> bool {
    if bytes.is_null() || len == 0 {
        return false;
    }
    // SAFETY: Caller guarantees `bytes` points to `len` readable bytes.
    let payload = unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec();
    arxiph_app::mobile_bridge::submit_scanned_payload(payload)
}

/// Scan entry point for binary QR symbols: deliver the error-corrected data codewords
/// (`CIQRCodeDescriptor.errorCorrectedPayload`) and symbol version; the payload bytes are
/// extracted here so binary invite frames survive intact.
///
/// # Safety
/// `codewords` must point to `len` readable bytes (or be null with `len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn arxiph_ios_rune_submit_scanned_qr_codewords(
    codewords: *const u8,
    len: usize,
    symbol_version: u8,
) -> bool {
    if codewords.is_null() || len == 0 {
        return false;
    }
    // SAFETY: Caller guarantees `codewords` points to `len` readable bytes.
    let raw = unsafe { std::slice::from_raw_parts(codewords, len) };
    match decode_qr_data_codewords(raw, symbol_version) {
        Ok(payload) if !payload.is_empty() => {
            arxiph_app::mobile_bridge::submit_scanned_payload(payload)
        }
        _ => false,
    }
}

/// Cancel the active invite scan (the user closed the native scanner).
#[unsafe(no_mangle)]
pub extern "C" fn arxiph_ios_rune_cancel_invite_scan() -> bool {
    arxiph_app::mobile_bridge::cancel_invite_scan()
}

/// Return a static NUL-terminated crate version string.
#[unsafe(no_mangle)]
pub extern "C" fn arxiph_ios_rune_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}
