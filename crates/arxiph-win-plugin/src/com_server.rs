// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Windows 11 `IPluginAuthenticator` COM LocalServer and `IClassFactory` implementation.
//!
//! Registers [`CLSID_ARXIPH_PLUGIN`] (`6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04`) via
//! `CoRegisterClassObject(CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE)` and implements
//! [`IID_IPLUGIN_AUTHENTICATOR`] (`d26bcf6f-b54c-43ff-9f06-d5bf148625f7`) using
//! explicit `#[repr(C)]` vtables with documented `// SAFETY:` blocks and FFI panic
//! boundaries (`catch_unwind`).

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering, fence};

use windows::Win32::Foundation::{
    CLASS_E_NOAGGREGATION, E_ACCESSDENIED, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL,
    E_OUTOFMEMORY, E_POINTER, ERROR_CANCELLED, S_FALSE, S_OK,
};
use windows::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoInitializeEx, CoRegisterClassObject,
    CoRevokeClassObject, CoTaskMemAlloc, CoUninitialize, IClassFactory, IClassFactory_Vtbl,
    REGCLS_MULTIPLEUSE,
};
use windows_core::{BOOL, GUID, HRESULT, IUnknown, IUnknown_Vtbl, Interface};

use crate::ctap::{
    extract_origin_from_ctap_get_assertion, extract_origin_from_ctap_make_credential,
};
use crate::handler::{CredentialMetadataEntry, PluginAuthenticatorHandler, PluginOperationRequest};
use crate::webauthn_dll::{
    WebAuthnPluginCancelOperationRequest, WebAuthnPluginLibrary, WebAuthnPluginOperationRequest,
    WebAuthnPluginOperationResponse, guid_to_uuid,
};
use crate::{ARXIPH_PLUGIN_RP_ID, DesktopPasskeyBridge, MAX_CTAP_CBOR_BYTES, WinPluginError};

/// Publish non-secret passkey metadata entries to Windows CredUI
/// (`WebAuthNPluginAuthenticatorAddCredentials`; `G19`).
pub fn sync_plugin_credentials(entries: &[CredentialMetadataEntry]) -> Result<(), WinPluginError> {
    let lib = WebAuthnPluginLibrary::load()?;
    lib.add_credentials(CLSID_ARXIPH_PLUGIN, entries)
}

/// Remove specific passkey metadata entries from Windows CredUI
/// (`WebAuthNPluginAuthenticatorRemoveCredentials`; `G19`).
pub fn remove_plugin_credentials(
    entries: &[CredentialMetadataEntry],
) -> Result<(), WinPluginError> {
    let lib = WebAuthnPluginLibrary::load()?;
    lib.remove_credentials(CLSID_ARXIPH_PLUGIN, entries)
}

/// Remove all cached Arxiph passkey metadata entries from Windows CredUI
/// (`WebAuthNPluginAuthenticatorRemoveAllCredentials`; `G19`).
pub fn clear_plugin_credentials() -> Result<(), WinPluginError> {
    let lib = WebAuthnPluginLibrary::load()?;
    lib.remove_all_credentials(CLSID_ARXIPH_PLUGIN)
}

fn rp_id_from_origin(origin: &str) -> &str {
    let without_scheme = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let host_port = without_scheme.split('/').next().unwrap_or(without_scheme);
    let host = host_port.split(':').next().unwrap_or(host_port);
    if host.is_empty() {
        ARXIPH_PLUGIN_RP_ID
    } else {
        host
    }
}

fn perform_windows_hello_uv(
    hwnd: windows::Win32::Foundation::HWND,
    transaction_id: uuid::Uuid,
    origin: &str,
) -> Result<(), WinPluginError> {
    crate::handler::validate_uv_hwnd_non_null(hwnd.0.is_null())?;
    let lib = WebAuthnPluginLibrary::load()?;
    let rp_id = rp_id_from_origin(origin);
    let _uv_response = lib.perform_user_verification(hwnd, transaction_id, rp_id, "")?;
    Ok(())
}

/// Arxiph Windows 11 Passkey Plugin COM CLSID (`6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04`).
pub const CLSID_ARXIPH_PLUGIN: GUID = GUID::from_values(
    0x6e8b_9c42,
    0x4f1a,
    0x4b7d,
    [0x9a, 0x2e, 0x3c, 0x5d, 0x7e, 0x9f, 0x1b, 0x04],
);

/// Microsoft `IPluginAuthenticator` COM Interface ID (`d26bcf6f-b54c-43ff-9f06-d5bf148625f7`).
pub const IID_IPLUGIN_AUTHENTICATOR: GUID = GUID::from_values(
    0xd26b_cf6f,
    0xb54c,
    0x43ff,
    [0x9f, 0x06, 0xd5, 0xbf, 0x14, 0x86, 0x25, 0xf7],
);

/// COM vtable layout matching Microsoft's `IPluginAuthenticator` (`pluginauthenticator.h`).
#[repr(C)]
pub struct IPluginAuthenticatorVtbl {
    pub base: IUnknown_Vtbl,
    pub make_credential: unsafe extern "system" fn(
        this: *mut c_void,
        request: *const WebAuthnPluginOperationRequest,
        response: *mut WebAuthnPluginOperationResponse,
    ) -> HRESULT,
    pub get_assertion: unsafe extern "system" fn(
        this: *mut c_void,
        request: *const WebAuthnPluginOperationRequest,
        response: *mut WebAuthnPluginOperationResponse,
    ) -> HRESULT,
    pub cancel_operation: unsafe extern "system" fn(
        this: *mut c_void,
        request: *const WebAuthnPluginCancelOperationRequest,
    ) -> HRESULT,
    pub get_lock_status:
        unsafe extern "system" fn(this: *mut c_void, lock_status: *mut u32) -> HRESULT,
}

/// Active `CoRegisterClassObject` registration guard for [`CLSID_ARXIPH_PLUGIN`].
///
/// Automatically revokes the class object and uninitializes COM on drop.
pub struct ComServerRegistration {
    cookie: u32,
    com_initialized: bool,
    // Keep the class factory alive for the lifetime of the registration, and drop it
    // explicitly before `CoUninitialize` executes in `Drop`.
    factory: Option<IUnknown>,
}

impl ComServerRegistration {
    /// Initialize COM (`COINIT_MULTITHREADED`) and register Arxiph's `IClassFactory` for
    /// [`CLSID_ARXIPH_PLUGIN`] as an out-of-process LocalServer.
    #[allow(unsafe_code)]
    pub fn register<B: DesktopPasskeyBridge + 'static>(
        handler: Arc<PluginAuthenticatorHandler<B>>,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, WinPluginError> {
        // SAFETY: Initializing COM in MTA mode on the server host thread.
        let init_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let com_initialized = if init_hr == S_OK || init_hr == S_FALSE {
            true
        } else {
            return Err(WinPluginError::Win32 {
                hresult: init_hr.0 as u32,
                detail: format!("CoInitializeEx failed: {}", init_hr.message()),
            });
        };

        let factory_raw = ComClassFactory::into_raw_iunknown(handler, runtime);
        // SAFETY: `factory_raw` is a freshly allocated COM object with initial refcount = 1
        // whose vtable starts with `IUnknown_Vtbl`. Ownership transfers to `factory`.
        let factory = unsafe { IUnknown::from_raw(factory_raw) };

        // SAFETY: `CLSID_ARXIPH_PLUGIN` is a valid static GUID and `factory` is a valid
        // COM `IClassFactory` implementation registered for `CLSCTX_LOCAL_SERVER`.
        let register_res = unsafe {
            CoRegisterClassObject(
                &CLSID_ARXIPH_PLUGIN,
                Some(&factory),
                CLSCTX_LOCAL_SERVER,
                REGCLS_MULTIPLEUSE,
            )
        };

        match register_res {
            Ok(cookie) => Ok(Self {
                cookie,
                com_initialized,
                factory: Some(factory),
            }),
            Err(err) => {
                drop(factory);
                if com_initialized {
                    // SAFETY: Matches the successful `CoInitializeEx` call above.
                    unsafe {
                        CoUninitialize();
                    }
                }
                Err(WinPluginError::Win32 {
                    hresult: err.code().0 as u32,
                    detail: format!("CoRegisterClassObject failed: {}", err.message()),
                })
            }
        }
    }

    /// Return the COM class registration cookie assigned by `CoRegisterClassObject`.
    #[must_use]
    pub const fn cookie(&self) -> u32 {
        self.cookie
    }
}

impl Drop for ComServerRegistration {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.cookie` was returned by `CoRegisterClassObject` and is revoked once.
        unsafe {
            let _ = CoRevokeClassObject(self.cookie);
        }
        // Release our COM interface pointer before tearing down the COM apartment.
        drop(self.factory.take());
        if self.com_initialized {
            // SAFETY: Matches the successful `CoInitializeEx` in `Self::register`.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Heap-allocated COM object implementing `IPluginAuthenticator`.
#[repr(C)]
struct ComPluginAuthenticator<B: DesktopPasskeyBridge + 'static> {
    vtbl: *const IPluginAuthenticatorVtbl,
    ref_count: AtomicU32,
    handler: Arc<PluginAuthenticatorHandler<B>>,
    runtime: tokio::runtime::Handle,
}

impl<B: DesktopPasskeyBridge + 'static> ComPluginAuthenticator<B> {
    const VTABLE: IPluginAuthenticatorVtbl = IPluginAuthenticatorVtbl {
        base: IUnknown_Vtbl {
            QueryInterface: Self::query_interface,
            AddRef: Self::add_ref,
            Release: Self::release,
        },
        make_credential: Self::make_credential,
        get_assertion: Self::get_assertion,
        cancel_operation: Self::cancel_operation,
        get_lock_status: Self::get_lock_status,
    };

    fn into_raw(
        handler: Arc<PluginAuthenticatorHandler<B>>,
        runtime: tokio::runtime::Handle,
    ) -> *mut Self {
        let obj = Box::new(Self {
            vtbl: &Self::VTABLE,
            ref_count: AtomicU32::new(1),
            handler,
            runtime,
        });
        Box::into_raw(obj)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn query_interface(
        this: *mut c_void,
        iid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if this.is_null() || iid.is_null() || ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `iid` and `ppv` were verified non-null by the caller per COM contract.
        let requested_iid = unsafe { *iid };
        if requested_iid == IUnknown::IID || requested_iid == IID_IPLUGIN_AUTHENTICATOR {
            // SAFETY: `this` points to a live `ComPluginAuthenticator<B>` instance.
            let me = unsafe { &*this.cast::<Self>() };
            me.ref_count.fetch_add(1, Ordering::Relaxed);
            // SAFETY: `ppv` is valid for writing an interface pointer.
            unsafe {
                *ppv = this;
            }
            S_OK
        } else {
            // SAFETY: COM requires zeroing `*ppv` when returning `E_NOINTERFACE`.
            unsafe {
                *ppv = ptr::null_mut();
            }
            E_NOINTERFACE
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn add_ref(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` points to a live `ComPluginAuthenticator<B>`.
        let me = unsafe { &*this.cast::<Self>() };
        me.ref_count
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn release(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` points to a live `ComPluginAuthenticator<B>` allocated via `Box::into_raw`.
        let prev = unsafe {
            (*this.cast::<Self>())
                .ref_count
                .fetch_sub(1, Ordering::Release)
        };
        let remaining = prev.saturating_sub(1);
        if remaining == 0 {
            fence(Ordering::Acquire);
            // SAFETY: Reference count reached zero; this is the sole remaining pointer and was
            // allocated with `Box::into_raw` in `Self::into_raw`.
            unsafe {
                drop(Box::from_raw(this.cast::<Self>()));
            }
        }
        remaining
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn make_credential(
        this: *mut c_void,
        request: *const WebAuthnPluginOperationRequest,
        response: *mut WebAuthnPluginOperationResponse,
    ) -> HRESULT {
        if this.is_null() || request.is_null() || response.is_null() {
            return E_POINTER;
        }
        // SAFETY: `response` is non-null and writable per COM out-parameter contract.
        unsafe {
            *response = WebAuthnPluginOperationResponse {
                cb_encoded_response: 0,
                pb_encoded_response: ptr::null_mut(),
            };
        }

        let result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `this` is a valid `ComPluginAuthenticator<B>` and `request` is non-null.
            let (me, hwnd, op_req) = unsafe {
                let me = &*this.cast::<Self>();
                let raw_req = &*request;
                let op_req =
                    decode_operation_request(raw_req, extract_origin_from_ctap_make_credential)?;
                (me, raw_req.h_wnd, op_req)
            };
            me.handler.verify_signature(&op_req)?;
            perform_windows_hello_uv(hwnd, op_req.transaction_id, &op_req.origin)?;
            let op_resp = me.runtime.block_on(me.handler.make_credential(op_req))?;
            // SAFETY: `response` was checked non-null above and is writable per COM contract.
            unsafe { write_operation_response(&op_resp.encoded_response, response) }
        }));

        match result {
            Ok(Ok(())) => S_OK,
            Ok(Err(err)) => error_to_hresult(&err),
            Err(_) => E_FAIL,
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn get_assertion(
        this: *mut c_void,
        request: *const WebAuthnPluginOperationRequest,
        response: *mut WebAuthnPluginOperationResponse,
    ) -> HRESULT {
        if this.is_null() || request.is_null() || response.is_null() {
            return E_POINTER;
        }
        // SAFETY: `response` is non-null and writable per COM out-parameter contract.
        unsafe {
            *response = WebAuthnPluginOperationResponse {
                cb_encoded_response: 0,
                pb_encoded_response: ptr::null_mut(),
            };
        }

        let result = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `this` is a valid `ComPluginAuthenticator<B>` and `request` is non-null.
            let (me, hwnd, op_req) = unsafe {
                let me = &*this.cast::<Self>();
                let raw_req = &*request;
                let op_req =
                    decode_operation_request(raw_req, extract_origin_from_ctap_get_assertion)?;
                (me, raw_req.h_wnd, op_req)
            };
            me.handler.verify_signature(&op_req)?;
            perform_windows_hello_uv(hwnd, op_req.transaction_id, &op_req.origin)?;
            let op_resp = me.runtime.block_on(me.handler.get_assertion(op_req))?;
            // SAFETY: `response` was checked non-null above and is writable per COM contract.
            unsafe { write_operation_response(&op_resp.encoded_response, response) }
        }));

        match result {
            Ok(Ok(())) => S_OK,
            Ok(Err(err)) => error_to_hresult(&err),
            Err(_) => E_FAIL,
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn cancel_operation(
        this: *mut c_void,
        request: *const WebAuthnPluginCancelOperationRequest,
    ) -> HRESULT {
        if this.is_null() || request.is_null() {
            return E_POINTER;
        }
        let res = catch_unwind(AssertUnwindSafe(|| -> Result<(), WinPluginError> {
            // SAFETY: `this` and `request` are valid non-null pointers for this synchronous call.
            let (me, tx_id, signature) = unsafe {
                let me = &*this.cast::<Self>();
                let raw_req = &*request;
                let (tx_id, sig) = decode_cancel_request(raw_req)?;
                (me, tx_id, sig)
            };
            let _ = me.handler.cancel_operation(tx_id, &signature)?;
            Ok(())
        }));
        match res {
            Ok(Ok(())) => S_OK,
            Ok(Err(err)) => error_to_hresult(&err),
            Err(_) => E_FAIL,
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn get_lock_status(this: *mut c_void, lock_status: *mut u32) -> HRESULT {
        if this.is_null() || lock_status.is_null() {
            return E_POINTER;
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `this` is a live `ComPluginAuthenticator<B>`.
            let me = unsafe { &*this.cast::<Self>() };
            let status = me.runtime.block_on(me.handler.get_lock_status());
            // SAFETY: `lock_status` was checked non-null and is writable per COM contract.
            unsafe {
                *lock_status = status as u32;
            }
        }));
        match res {
            Ok(()) => S_OK,
            Err(_) => E_FAIL,
        }
    }
}

/// Heap-allocated COM `IClassFactory` creating [`ComPluginAuthenticator`] instances.
#[repr(C)]
struct ComClassFactory<B: DesktopPasskeyBridge + 'static> {
    vtbl: *const IClassFactory_Vtbl,
    ref_count: AtomicU32,
    server_locks: AtomicU32,
    handler: Arc<PluginAuthenticatorHandler<B>>,
    runtime: tokio::runtime::Handle,
}

impl<B: DesktopPasskeyBridge + 'static> ComClassFactory<B> {
    const VTABLE: IClassFactory_Vtbl = IClassFactory_Vtbl {
        base__: IUnknown_Vtbl {
            QueryInterface: Self::query_interface,
            AddRef: Self::add_ref,
            Release: Self::release,
        },
        CreateInstance: Self::create_instance,
        LockServer: Self::lock_server,
    };

    fn into_raw_iunknown(
        handler: Arc<PluginAuthenticatorHandler<B>>,
        runtime: tokio::runtime::Handle,
    ) -> *mut c_void {
        let factory = Box::new(Self {
            vtbl: &Self::VTABLE,
            ref_count: AtomicU32::new(1),
            server_locks: AtomicU32::new(0),
            handler,
            runtime,
        });
        Box::into_raw(factory).cast()
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn query_interface(
        this: *mut c_void,
        iid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if this.is_null() || iid.is_null() || ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `iid` is non-null per check above.
        let requested_iid = unsafe { *iid };
        if requested_iid == IUnknown::IID || requested_iid == IClassFactory::IID {
            // SAFETY: `this` points to a live `ComClassFactory<B>`.
            let me = unsafe { &*this.cast::<Self>() };
            me.ref_count.fetch_add(1, Ordering::Relaxed);
            // SAFETY: `ppv` is valid for writing an interface pointer.
            unsafe {
                *ppv = this;
            }
            S_OK
        } else {
            // SAFETY: COM requires zeroing `*ppv` on `E_NOINTERFACE`.
            unsafe {
                *ppv = ptr::null_mut();
            }
            E_NOINTERFACE
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn add_ref(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` points to a live `ComClassFactory<B>`.
        let me = unsafe { &*this.cast::<Self>() };
        me.ref_count
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn release(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` points to a live `ComClassFactory<B>` allocated via `Box::into_raw`.
        let prev = unsafe {
            (*this.cast::<Self>())
                .ref_count
                .fetch_sub(1, Ordering::Release)
        };
        let remaining = prev.saturating_sub(1);
        if remaining == 0 {
            fence(Ordering::Acquire);
            // SAFETY: Reference count reached zero; this is the sole remaining pointer.
            unsafe {
                drop(Box::from_raw(this.cast::<Self>()));
            }
        }
        remaining
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn create_instance(
        this: *mut c_void,
        punk_outer: *mut c_void,
        riid: *const GUID,
        ppv_object: *mut *mut c_void,
    ) -> HRESULT {
        if this.is_null() || riid.is_null() || ppv_object.is_null() {
            return E_POINTER;
        }
        // SAFETY: Always initialize out-pointer to null before branching.
        unsafe {
            *ppv_object = ptr::null_mut();
        }
        if !punk_outer.is_null() {
            return CLASS_E_NOAGGREGATION;
        }

        let res = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `this` is a valid `ComClassFactory<B>`, `riid` and `ppv_object` are non-null.
            unsafe {
                let me = &*this.cast::<Self>();
                let raw_auth =
                    ComPluginAuthenticator::into_raw(Arc::clone(&me.handler), me.runtime.clone());
                let hr =
                    ComPluginAuthenticator::<B>::query_interface(raw_auth.cast(), riid, ppv_object);
                // Release the creator's initial reference; if QueryInterface succeeded, caller holds 1.
                ComPluginAuthenticator::<B>::release(raw_auth.cast());
                hr
            }
        }));
        res.unwrap_or(E_FAIL)
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn lock_server(this: *mut c_void, flock: BOOL) -> HRESULT {
        if this.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` points to a live `ComClassFactory<B>`.
        let me = unsafe { &*this.cast::<Self>() };
        if flock.as_bool() {
            me.server_locks.fetch_add(1, Ordering::Relaxed);
        } else {
            let mut current = me.server_locks.load(Ordering::Relaxed);
            while current > 0 {
                match me.server_locks.compare_exchange_weak(
                    current,
                    current - 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
        }
        S_OK
    }
}

/// Copy and validate a Windows `WEBAUTHN_PLUGIN_OPERATION_REQUEST` into an owned Rust struct.
///
/// # Safety
/// `req.pb_encoded_request` must be valid for `req.cb_encoded_request` bytes when non-null, and
/// `req.pb_request_signature` must be valid for `req.cb_request_signature` bytes when non-null.
#[allow(unsafe_code)]
unsafe fn decode_operation_request(
    req: &WebAuthnPluginOperationRequest,
    extract_origin: fn(&[u8]) -> Result<String, WinPluginError>,
) -> Result<PluginOperationRequest, WinPluginError> {
    let encoded_len = usize::try_from(req.cb_encoded_request).map_err(|_| {
        WinPluginError::InvalidCbor("cb_encoded_request overflows usize".to_owned())
    })?;
    if encoded_len == 0 || req.pb_encoded_request.is_null() {
        return Err(WinPluginError::InvalidCbor(
            "WEBAUTHN_PLUGIN_OPERATION_REQUEST.pbEncodedRequest is empty or null".to_owned(),
        ));
    }
    if encoded_len > MAX_CTAP_CBOR_BYTES {
        return Err(WinPluginError::InvalidCbor(format!(
            "cb_encoded_request {encoded_len} exceeds maximum {MAX_CTAP_CBOR_BYTES}"
        )));
    }
    // SAFETY: Caller guarantees `pb_encoded_request` is valid for `encoded_len` bytes.
    let encoded_request =
        unsafe { core::slice::from_raw_parts(req.pb_encoded_request, encoded_len) }.to_vec();

    let sig_len = usize::try_from(req.cb_request_signature).map_err(|_| {
        WinPluginError::InvalidRequestSignature("cb_request_signature overflows usize".to_owned())
    })?;
    let request_signature = if sig_len == 0 {
        Vec::new()
    } else if req.pb_request_signature.is_null() || sig_len > MAX_CTAP_CBOR_BYTES {
        return Err(WinPluginError::InvalidRequestSignature(
            "WEBAUTHN_PLUGIN_OPERATION_REQUEST.pbRequestSignature is null or oversized".to_owned(),
        ));
    } else {
        // SAFETY: Caller guarantees `pb_request_signature` is valid for `sig_len` bytes.
        unsafe { core::slice::from_raw_parts(req.pb_request_signature, sig_len) }.to_vec()
    };

    let origin = extract_origin(&encoded_request)?;
    Ok(PluginOperationRequest {
        transaction_id: guid_to_uuid(req.transaction_id),
        origin,
        encoded_request,
        request_signature,
    })
}

/// Copy and validate a Windows `WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST` into `(transaction_id, signature)`.
///
/// # Safety
/// `req.pb_request_signature` must be valid for `req.cb_request_signature` bytes when non-null.
#[allow(unsafe_code)]
unsafe fn decode_cancel_request(
    req: &WebAuthnPluginCancelOperationRequest,
) -> Result<(uuid::Uuid, Vec<u8>), WinPluginError> {
    let sig_len = usize::try_from(req.cb_request_signature).map_err(|_| {
        WinPluginError::InvalidRequestSignature("cb_request_signature overflows usize".to_owned())
    })?;
    if sig_len == 0 || req.pb_request_signature.is_null() || sig_len > MAX_CTAP_CBOR_BYTES {
        return Err(WinPluginError::InvalidRequestSignature(
            "WEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST.pbRequestSignature is missing, null, or oversized"
                .to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `pb_request_signature` is valid for `sig_len` bytes.
    let signature =
        unsafe { core::slice::from_raw_parts(req.pb_request_signature, sig_len) }.to_vec();
    Ok((guid_to_uuid(req.transaction_id), signature))
}

/// Allocate a COM task-memory buffer (`CoTaskMemAlloc`) and copy `encoded_response` into it.
///
/// # Safety
/// `out` must be a valid, non-null, aligned writable pointer to `WebAuthnPluginOperationResponse`.
#[allow(unsafe_code)]
unsafe fn write_operation_response(
    encoded_response: &[u8],
    out: *mut WebAuthnPluginOperationResponse,
) -> Result<(), WinPluginError> {
    let cb = u32::try_from(encoded_response.len()).map_err(|_| {
        WinPluginError::InvalidCbor("CTAP2 response exceeds u32::MAX bytes".to_owned())
    })?;
    if encoded_response.is_empty() {
        // SAFETY: Caller guarantees `out` is valid and writable.
        unsafe {
            *out = WebAuthnPluginOperationResponse {
                cb_encoded_response: 0,
                pb_encoded_response: ptr::null_mut(),
            };
        }
        return Ok(());
    }

    // SAFETY: `CoTaskMemAlloc` allocates COM-owned memory that Windows frees with `CoTaskMemFree`.
    let dst = unsafe { CoTaskMemAlloc(encoded_response.len()) }.cast::<u8>();
    if dst.is_null() {
        return Err(WinPluginError::Win32 {
            hresult: E_OUTOFMEMORY.0 as u32,
            detail: "CoTaskMemAlloc returned null".to_owned(),
        });
    }

    // SAFETY: `dst` was just allocated with at least `encoded_response.len()` writable bytes
    // and does not overlap `encoded_response`.
    unsafe {
        ptr::copy_nonoverlapping(encoded_response.as_ptr(), dst, encoded_response.len());
        *out = WebAuthnPluginOperationResponse {
            cb_encoded_response: cb,
            pb_encoded_response: dst,
        };
    }
    Ok(())
}

/// Map a [`WinPluginError`] to the corresponding COM [`HRESULT`].
pub fn error_to_hresult(err: &WinPluginError) -> HRESULT {
    match err {
        WinPluginError::UnsupportedPlatform | WinPluginError::UnsupportedWindowsBuild => E_NOTIMPL,
        WinPluginError::Win32 { hresult, .. } => HRESULT(*hresult as i32),
        WinPluginError::InvalidCbor(_) => E_INVALIDARG,
        WinPluginError::InvalidRequestSignature(_)
        | WinPluginError::UserVerificationFailed(_)
        | WinPluginError::VaultUnavailable(_) => E_ACCESSDENIED,
        WinPluginError::UserCancelled => HRESULT::from_win32(ERROR_CANCELLED.0),
        WinPluginError::Ipc(_) => E_FAIL,
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use windows::Win32::Foundation::{
        E_ACCESSDENIED, E_FAIL, E_INVALIDARG, E_NOTIMPL, ERROR_CANCELLED,
    };
    use windows_core::{GUID, HRESULT};

    use super::{
        CLSID_ARXIPH_PLUGIN, IID_IPLUGIN_AUTHENTICATOR, error_to_hresult, perform_windows_hello_uv,
    };
    use crate::webauthn_dll::{guid_to_uuid, uuid_to_guid};
    use crate::{ARXIPH_PLUGIN_CLSID_STR, IID_IPLUGIN_AUTHENTICATOR_STR, WinPluginError};

    #[test]
    fn clsid_and_iid_roundtrip_to_frozen_string_constants() {
        assert_eq!(
            guid_to_uuid(CLSID_ARXIPH_PLUGIN).to_string(),
            ARXIPH_PLUGIN_CLSID_STR
        );
        assert_eq!(
            uuid_to_guid(Uuid::parse_str(ARXIPH_PLUGIN_CLSID_STR).unwrap()),
            CLSID_ARXIPH_PLUGIN
        );
        assert_eq!(
            GUID::try_from(ARXIPH_PLUGIN_CLSID_STR).unwrap(),
            CLSID_ARXIPH_PLUGIN
        );

        assert_eq!(
            guid_to_uuid(IID_IPLUGIN_AUTHENTICATOR).to_string(),
            IID_IPLUGIN_AUTHENTICATOR_STR
        );
        assert_eq!(
            uuid_to_guid(Uuid::parse_str(IID_IPLUGIN_AUTHENTICATOR_STR).unwrap()),
            IID_IPLUGIN_AUTHENTICATOR
        );
        assert_eq!(
            GUID::try_from(IID_IPLUGIN_AUTHENTICATOR_STR).unwrap(),
            IID_IPLUGIN_AUTHENTICATOR
        );
    }

    #[test]
    fn error_to_hresult_maps_all_plugin_error_variants() {
        assert_eq!(
            error_to_hresult(&WinPluginError::UnsupportedPlatform),
            E_NOTIMPL
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::UnsupportedWindowsBuild),
            E_NOTIMPL
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::InvalidCbor("bad".to_owned())),
            E_INVALIDARG
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::InvalidRequestSignature("sig".to_owned())),
            E_ACCESSDENIED
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::UserVerificationFailed(
                "null hwnd".to_owned()
            )),
            E_ACCESSDENIED
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::VaultUnavailable("locked".to_owned())),
            E_ACCESSDENIED
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::UserCancelled),
            HRESULT::from_win32(ERROR_CANCELLED.0)
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::Ipc("pipe".to_owned())),
            E_FAIL
        );
        assert_eq!(
            error_to_hresult(&WinPluginError::Win32 {
                hresult: 0x8007_0057,
                detail: "invalid arg".to_owned(),
            }),
            E_INVALIDARG
        );
    }

    #[test]
    fn null_hwnd_fails_closed_for_windows_hello_uv() {
        let err = perform_windows_hello_uv(
            windows::Win32::Foundation::HWND(std::ptr::null_mut()),
            Uuid::now_v7(),
            "https://example.com",
        )
        .expect_err("null hWnd must fail closed");
        assert!(matches!(err, WinPluginError::UserVerificationFailed(_)));
    }
}
