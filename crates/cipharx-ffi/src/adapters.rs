// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-Rust zero-logic forwarders bridging CiphArx's single-module UniFFI callback traits
//! ([`FfiBiometricProvider`], [`FfiPasskeyAuthenticator`], [`FfiPlatformKeyStore`]) directly into
//! Private Base's `ffi_bindings::host_adapters` converters (`G06`).
//!
//! Inherits `#![deny(unsafe_code)]` from crate root and contains zero `unsafe` blocks, zero
//! hand-rolled label caches, and zero hardcoded `os_backup_eligible()` overrides.

use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};

use device_keys::{
    BiometricAvailability, BiometricPlatformKind, BiometricPromptOptions, BiometricProvider,
    DeviceKeysError,
};
use ffi_bindings::FfiPasskeyError;
use ffi_bindings::auth_types::{
    FfiPasskeyAuthenticator as PbFfiPasskeyAuthenticator, FfiPasskeyCapabilities, FfiPrfSupport,
};
use ffi_bindings::error::{PrivateBaseError, error_codes};
use ffi_bindings::host_adapters::{
    biometric_provider_from_foreign, passkey_authenticator_from_foreign,
    platform_key_store_from_foreign,
};
use ffi_bindings::recovery_platform::{
    FfiPlatformKeyAvailability as PbFfiPlatformKeyAvailability,
    FfiPlatformKeyKind as PbFfiPlatformKeyKind, FfiPlatformKeyStore as PbFfiPlatformKeyStore,
};
use ffi_bindings::secrets_lock::{
    FfiBiometricAvailability, FfiBiometricPlatformKind, FfiBiometricPromptOptions,
    FfiBiometricProvider as PbFfiBiometricProvider,
};
use privatebase::{
    PasskeyAuthenticator as PbPasskeyAuthenticator, PasskeyCapabilities,
    PasskeyError as PbPasskeyError, PlatformKeyAvailability, PlatformKeyKind, PlatformKeyStore,
};
use zeroize::Zeroizing;

use crate::callbacks::{
    FfiBiometricProvider, FfiPasskeyAuthenticator, FfiPlatformKeyAvailability, FfiPlatformKeyKind,
    FfiPlatformKeyStore,
};
use crate::error::FfiError;

fn prompt_reason(prompt: &FfiBiometricPromptOptions) -> String {
    if !prompt.reason.trim().is_empty() {
        prompt.reason.clone()
    } else if !prompt.title.trim().is_empty() {
        prompt.title.clone()
    } else {
        "Authenticate to unlock CiphArx vault".to_owned()
    }
}

fn map_biometric_err_to_pb(err: FfiError) -> PrivateBaseError {
    match err {
        FfiError::Platform { detail } => PrivateBaseError::BiometricUnavailable {
            code: error_codes::BIOMETRIC_UNAVAILABLE,
            message: detail,
        },
        FfiError::InvalidCredentials { detail } => PrivateBaseError::BiometricAuthFailed {
            code: error_codes::BIOMETRIC_AUTH_FAILED,
            message: detail,
        },
        other => PrivateBaseError::BiometricAuthFailed {
            code: error_codes::BIOMETRIC_AUTH_FAILED,
            message: other.to_string(),
        },
    }
}

fn map_platform_store_err_to_pb(err: FfiError) -> PrivateBaseError {
    PrivateBaseError::Keystore {
        code: error_codes::RECOVERY_PLATFORM_KEY_UNAVAILABLE,
        message: err.to_string(),
    }
}

fn map_passkey_err_to_pb(err: FfiError) -> FfiPasskeyError {
    let detail = err.to_string();
    if detail.to_ascii_lowercase().contains("cancel") {
        return FfiPasskeyError::Cancelled;
    }
    match err {
        FfiError::Platform { detail } => FfiPasskeyError::Unsupported { message: detail },
        _ => FfiPasskeyError::Failed { message: detail },
    }
}

/// Zero-logic forwarder implementing `ffi_bindings::secrets_lock::FfiBiometricProvider`.
struct BiometricForwarder {
    inner: Box<dyn FfiBiometricProvider>,
}

impl PbFfiBiometricProvider for BiometricForwarder {
    fn platform_kind(&self) -> FfiBiometricPlatformKind {
        #[cfg(target_os = "ios")]
        {
            FfiBiometricPlatformKind::IosFaceIdOrTouchId
        }
        #[cfg(target_os = "macos")]
        {
            FfiBiometricPlatformKind::MacOsTouchId
        }
        #[cfg(target_os = "android")]
        {
            FfiBiometricPlatformKind::AndroidBiometricPrompt
        }
        #[cfg(target_os = "windows")]
        {
            FfiBiometricPlatformKind::WindowsHello
        }
        #[cfg(not(any(
            target_os = "ios",
            target_os = "macos",
            target_os = "android",
            target_os = "windows"
        )))]
        {
            if self.inner.is_available() {
                FfiBiometricPlatformKind::TestDouble
            } else {
                FfiBiometricPlatformKind::UnsupportedLinux
            }
        }
    }

    fn availability(&self) -> FfiBiometricAvailability {
        if self.inner.is_available() {
            FfiBiometricAvailability::Available
        } else {
            FfiBiometricAvailability::HardwareUnavailable
        }
    }

    fn seal_biometric_secret(
        &self,
        slot: String,
        secret: Vec<u8>,
        prompt: FfiBiometricPromptOptions,
    ) -> Result<Vec<u8>, PrivateBaseError> {
        if !self.inner.is_available() {
            return Err(PrivateBaseError::BiometricUnavailable {
                code: error_codes::BIOMETRIC_UNAVAILABLE,
                message: "platform biometric hardware is unavailable".to_owned(),
            });
        }
        self.inner
            .seal_secret(slot, prompt_reason(&prompt), secret)
            .map_err(map_biometric_err_to_pb)
    }

    fn unseal_biometric_secret(
        &self,
        slot: String,
        sealed_blob: Vec<u8>,
        prompt: FfiBiometricPromptOptions,
    ) -> Result<Vec<u8>, PrivateBaseError> {
        if !self.inner.is_available() {
            return Err(PrivateBaseError::BiometricUnavailable {
                code: error_codes::BIOMETRIC_UNAVAILABLE,
                message: "platform biometric hardware is unavailable".to_owned(),
            });
        }
        self.inner
            .unseal_secret(slot, prompt_reason(&prompt), sealed_blob)
            .map_err(map_biometric_err_to_pb)
    }

    fn delete_biometric_secret(&self, slot: String) -> Result<(), PrivateBaseError> {
        self.inner
            .delete_secret(slot)
            .map_err(map_biometric_err_to_pb)
    }
}

/// Rust [`BiometricProvider`] wrapping a Swift/Kotlin [`FfiBiometricProvider`] via
/// [`ffi_bindings::host_adapters::biometric_provider_from_foreign`].
pub struct ForeignBiometricProvider {
    core: Arc<dyn BiometricProvider>,
}

impl ForeignBiometricProvider {
    /// Wrap a foreign [`FfiBiometricProvider`] implementation using Private Base's host adapter.
    #[must_use]
    pub fn new(inner: Box<dyn FfiBiometricProvider>) -> Self {
        let core = biometric_provider_from_foreign(Arc::new(BiometricForwarder { inner }));
        Self { core }
    }

    /// Borrow the underlying `Arc<dyn BiometricProvider>` created by `ffi_bindings::host_adapters`.
    #[must_use]
    pub fn into_core(self) -> Arc<dyn BiometricProvider> {
        self.core
    }
}

impl fmt::Debug for ForeignBiometricProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForeignBiometricProvider")
            .finish_non_exhaustive()
    }
}

impl BiometricProvider for ForeignBiometricProvider {
    fn platform_kind(&self) -> BiometricPlatformKind {
        self.core.platform_kind()
    }

    fn availability(&self) -> BiometricAvailability {
        self.core.availability()
    }

    fn seal_biometric_secret(
        &self,
        slot: &str,
        secret: &[u8; 32],
        prompt: &BiometricPromptOptions,
    ) -> Result<Vec<u8>, DeviceKeysError> {
        self.core.seal_biometric_secret(slot, secret, prompt)
    }

    fn unseal_biometric_secret(
        &self,
        slot: &str,
        sealed_blob: &[u8],
        prompt: &BiometricPromptOptions,
    ) -> Result<Zeroizing<[u8; 32]>, DeviceKeysError> {
        self.core.unseal_biometric_secret(slot, sealed_blob, prompt)
    }

    fn delete_biometric_secret(&self, slot: &str) -> Result<(), DeviceKeysError> {
        self.core.delete_biometric_secret(slot)
    }
}

/// Zero-logic forwarder implementing `ffi_bindings::auth_types::FfiPasskeyAuthenticator`.
struct PasskeyAuthenticatorForwarder {
    inner: Box<dyn FfiPasskeyAuthenticator>,
}

impl PbFfiPasskeyAuthenticator for PasskeyAuthenticatorForwarder {
    fn capabilities(&self) -> FfiPasskeyCapabilities {
        FfiPasskeyCapabilities {
            available: true,
            prf: if self.inner.supports_prf() {
                FfiPrfSupport::Supported
            } else {
                FfiPrfSupport::NotSupported
            },
        }
    }

    fn create(&self, request_json: String) -> Result<String, FfiPasskeyError> {
        self.inner
            .create_credential_json(request_json)
            .map_err(map_passkey_err_to_pb)
    }

    fn get(&self, request_json: String) -> Result<String, FfiPasskeyError> {
        self.inner
            .get_assertion_json(request_json)
            .map_err(map_passkey_err_to_pb)
    }
}

/// Rust [`privatebase::PasskeyAuthenticator`] wrapping a Swift/Kotlin [`FfiPasskeyAuthenticator`]
/// via [`ffi_bindings::host_adapters::passkey_authenticator_from_foreign`].
pub struct ForeignPasskeyAuthenticator {
    core: Arc<dyn PbPasskeyAuthenticator>,
}

impl ForeignPasskeyAuthenticator {
    /// Wrap a foreign [`FfiPasskeyAuthenticator`] implementation using Private Base's host adapter.
    #[must_use]
    pub fn new(inner: Box<dyn FfiPasskeyAuthenticator>) -> Self {
        let core =
            passkey_authenticator_from_foreign(Arc::new(PasskeyAuthenticatorForwarder { inner }));
        Self { core }
    }

    /// Consume and return the underlying `Arc<dyn PasskeyAuthenticator>`.
    #[must_use]
    pub fn into_core(self) -> Arc<dyn PbPasskeyAuthenticator> {
        self.core
    }
}

impl fmt::Debug for ForeignPasskeyAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForeignPasskeyAuthenticator")
            .finish_non_exhaustive()
    }
}

impl PbPasskeyAuthenticator for ForeignPasskeyAuthenticator {
    fn capabilities(&self) -> PasskeyCapabilities {
        self.core.capabilities()
    }

    fn create(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        self.core.create(request_json)
    }

    fn get(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        self.core.get(request_json)
    }
}

/// Zero-logic forwarder implementing `ffi_bindings::recovery_platform::FfiPlatformKeyStore`.
struct PlatformKeyStoreForwarder {
    inner: Box<dyn FfiPlatformKeyStore>,
}

impl PbFfiPlatformKeyStore for PlatformKeyStoreForwarder {
    fn kind(&self) -> PbFfiPlatformKeyKind {
        match self.inner.kind() {
            FfiPlatformKeyKind::AppleKeychain => PbFfiPlatformKeyKind::AppleKeychain,
            FfiPlatformKeyKind::AndroidBlockStore => PbFfiPlatformKeyKind::AndroidBlockStore,
            FfiPlatformKeyKind::Test => PbFfiPlatformKeyKind::Test,
        }
    }

    fn availability(&self) -> PbFfiPlatformKeyAvailability {
        match self.inner.availability() {
            FfiPlatformKeyAvailability::Available => PbFfiPlatformKeyAvailability::Available,
            FfiPlatformKeyAvailability::NotEndToEndEncrypted => {
                PbFfiPlatformKeyAvailability::NotEndToEndEncrypted
            }
            FfiPlatformKeyAvailability::Unavailable => PbFfiPlatformKeyAvailability::Unavailable,
        }
    }

    fn store_item(&self, label: String, item: Vec<u8>) -> Result<(), PrivateBaseError> {
        self.inner
            .store_item(label, item)
            .map_err(map_platform_store_err_to_pb)
    }

    fn load_item(&self, label: String) -> Result<Option<Vec<u8>>, PrivateBaseError> {
        self.inner
            .load_item(label)
            .map_err(map_platform_store_err_to_pb)
    }

    fn list_labels(&self) -> Result<Vec<String>, PrivateBaseError> {
        self.inner
            .list_labels()
            .map_err(map_platform_store_err_to_pb)
    }

    fn delete_item(&self, label: String) -> Result<(), PrivateBaseError> {
        self.inner
            .delete_item(label)
            .map_err(map_platform_store_err_to_pb)
    }

    fn os_backup_eligible(&self) -> bool {
        self.inner.os_backup_eligible()
    }
}

/// Rust [`privatebase::PlatformKeyStore`] wrapping a Swift/Kotlin [`FfiPlatformKeyStore`] via
/// [`ffi_bindings::host_adapters::platform_key_store_from_foreign`].
pub struct ForeignPlatformKeyStore {
    core: Arc<dyn PlatformKeyStore>,
}

impl ForeignPlatformKeyStore {
    /// Wrap a foreign [`FfiPlatformKeyStore`] implementation using Private Base's host adapter.
    #[must_use]
    pub fn new(inner: Box<dyn FfiPlatformKeyStore>) -> Self {
        let core = platform_key_store_from_foreign(Arc::new(PlatformKeyStoreForwarder { inner }));
        Self { core }
    }

    /// Consume and return the underlying `Arc<dyn PlatformKeyStore>`.
    #[must_use]
    pub fn into_core(self) -> Arc<dyn PlatformKeyStore> {
        self.core
    }
}

impl fmt::Debug for ForeignPlatformKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForeignPlatformKeyStore")
            .finish_non_exhaustive()
    }
}

impl PlatformKeyStore for ForeignPlatformKeyStore {
    fn kind(&self) -> PlatformKeyKind {
        self.core.kind()
    }

    fn availability(&self) -> PlatformKeyAvailability {
        self.core.availability()
    }

    fn store_item(&self, label: &str, item: &[u8]) -> Result<(), String> {
        self.core.store_item(label, item)
    }

    fn load_item(&self, label: &str) -> Result<Option<Vec<u8>>, String> {
        self.core.load_item(label)
    }

    fn list_labels(&self) -> Result<Vec<String>, String> {
        self.core.list_labels()
    }

    fn delete_item(&self, label: &str) -> Result<(), String> {
        self.core.delete_item(label)
    }

    fn os_backup_eligible(&self) -> bool {
        self.core.os_backup_eligible()
    }
}

static REGISTERED_PLATFORM_KEY_STORE: OnceLock<RwLock<Option<Arc<dyn PlatformKeyStore>>>> =
    OnceLock::new();

fn platform_key_store_slot() -> &'static RwLock<Option<Arc<dyn PlatformKeyStore>>> {
    REGISTERED_PLATFORM_KEY_STORE.get_or_init(|| RwLock::new(None))
}

/// Register (or clear with `None`) the process-wide [`PlatformKeyStore`] used by
/// [`crate::FfiVaultHandle::open_mobile`] and [`crate::FfiVaultHandle::open_mobile_synced`].
pub(crate) fn set_registered_platform_key_store(store: Option<Arc<dyn PlatformKeyStore>>) {
    match platform_key_store_slot().write() {
        Ok(mut guard) => *guard = store,
        Err(poisoned) => *poisoned.into_inner() = store,
    }
}

/// Return the currently registered process-wide [`PlatformKeyStore`], if any.
#[must_use]
pub(crate) fn registered_platform_key_store() -> Option<Arc<dyn PlatformKeyStore>> {
    match platform_key_store_slot().read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use privatebase::PrfSupport;

    use super::*;

    struct MockBiometric {
        available: bool,
        corrupt_len: bool,
        sealed: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl MockBiometric {
        fn new(available: bool) -> Self {
            Self {
                available,
                corrupt_len: false,
                sealed: Mutex::new(BTreeMap::new()),
            }
        }
    }

    impl FfiBiometricProvider for MockBiometric {
        fn is_available(&self) -> bool {
            self.available
        }

        fn seal_secret(
            &self,
            label: String,
            _prompt: String,
            secret: Vec<u8>,
        ) -> Result<Vec<u8>, FfiError> {
            let mut blob = b"mock-seal:".to_vec();
            blob.extend_from_slice(&secret);
            self.sealed
                .lock()
                .expect("mock lock")
                .insert(label, blob.clone());
            Ok(blob)
        }

        fn unseal_secret(
            &self,
            label: String,
            _prompt: String,
            sealed: Vec<u8>,
        ) -> Result<Vec<u8>, FfiError> {
            let stored = self.sealed.lock().expect("mock lock").get(&label).cloned();
            if stored.as_deref() != Some(sealed.as_slice()) {
                return Err(FfiError::InvalidCredentials {
                    detail: "sealed blob mismatch".to_owned(),
                });
            }
            if self.corrupt_len {
                return Ok(vec![0xAA; 16]);
            }
            Ok(sealed.strip_prefix(b"mock-seal:").expect("prefix").to_vec())
        }

        fn delete_secret(&self, label: String) -> Result<(), FfiError> {
            self.sealed.lock().expect("mock lock").remove(&label);
            Ok(())
        }
    }

    struct MockPasskeyAuth {
        prf: bool,
        fail_cancelled: bool,
    }

    impl FfiPasskeyAuthenticator for MockPasskeyAuth {
        fn supports_prf(&self) -> bool {
            self.prf
        }

        fn create_credential_json(&self, request_json: String) -> Result<String, FfiError> {
            if self.fail_cancelled {
                return Err(FfiError::Passkey {
                    detail: "User cancelled biometric sheet".to_owned(),
                });
            }
            Ok(format!(r#"{{"created":{request_json}}}"#))
        }

        fn get_assertion_json(&self, request_json: String) -> Result<String, FfiError> {
            if self.fail_cancelled {
                return Err(FfiError::Passkey {
                    detail: "Operation cancelled".to_owned(),
                });
            }
            Ok(format!(r#"{{"asserted":{request_json}}}"#))
        }
    }

    struct MockPlatformStore {
        kind: FfiPlatformKeyKind,
        availability: FfiPlatformKeyAvailability,
        backup_eligible: bool,
        items: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl FfiPlatformKeyStore for MockPlatformStore {
        fn kind(&self) -> FfiPlatformKeyKind {
            self.kind
        }

        fn availability(&self) -> FfiPlatformKeyAvailability {
            self.availability
        }

        fn store_item(&self, label: String, value: Vec<u8>) -> Result<(), FfiError> {
            self.items.lock().expect("lock").insert(label, value);
            Ok(())
        }

        fn load_item(&self, label: String) -> Result<Option<Vec<u8>>, FfiError> {
            Ok(self.items.lock().expect("lock").get(&label).cloned())
        }

        fn list_labels(&self) -> Result<Vec<String>, FfiError> {
            Ok(self.items.lock().expect("lock").keys().cloned().collect())
        }

        fn delete_item(&self, label: String) -> Result<(), FfiError> {
            self.items.lock().expect("lock").remove(&label);
            Ok(())
        }

        fn os_backup_eligible(&self) -> bool {
            self.backup_eligible
        }
    }

    #[test]
    fn biometric_adapter_roundtrips_and_rejects_short_unseal() {
        let adapter = ForeignBiometricProvider::new(Box::new(MockBiometric::new(true)));
        assert_eq!(adapter.availability(), BiometricAvailability::Available);
        assert!(format!("{adapter:?}").contains("ForeignBiometricProvider"));

        let secret = [0x5Au8; 32];
        let prompt = BiometricPromptOptions::default();
        let sealed = adapter
            .seal_biometric_secret("slot-1", &secret, &prompt)
            .expect("seal succeeds");
        let unsealed = adapter
            .unseal_biometric_secret("slot-1", &sealed, &prompt)
            .expect("unseal succeeds");
        assert_eq!(&*unsealed, &secret);

        adapter
            .delete_biometric_secret("slot-1")
            .expect("delete succeeds");
        assert!(
            adapter
                .unseal_biometric_secret("slot-1", &sealed, &prompt)
                .is_err()
        );

        let mut bad = MockBiometric::new(true);
        bad.corrupt_len = true;
        let bad_adapter = ForeignBiometricProvider::new(Box::new(bad));
        let blob = bad_adapter
            .seal_biometric_secret("slot-bad", &secret, &prompt)
            .expect("seal succeeds");
        let err = bad_adapter
            .unseal_biometric_secret("slot-bad", &blob, &prompt)
            .expect_err("16-byte secret must be rejected");
        assert!(matches!(err, DeviceKeysError::InvalidFactorMaterial(_)));
    }

    #[test]
    fn passkey_authenticator_adapter_maps_capabilities_and_cancellation() {
        let ok = ForeignPasskeyAuthenticator::new(Box::new(MockPasskeyAuth {
            prf: true,
            fail_cancelled: false,
        }));
        assert_eq!(
            ok.capabilities(),
            PasskeyCapabilities {
                available: true,
                prf: PrfSupport::Supported,
            }
        );
        assert!(ok.create("{}").expect("create").contains("created"));
        assert!(ok.get("{}").expect("get").contains("asserted"));

        let cancelled = ForeignPasskeyAuthenticator::new(Box::new(MockPasskeyAuth {
            prf: false,
            fail_cancelled: true,
        }));
        assert_eq!(cancelled.capabilities().prf, PrfSupport::NotSupported);
        assert_eq!(cancelled.create("{}"), Err(PbPasskeyError::Cancelled));
        assert_eq!(cancelled.get("{}"), Err(PbPasskeyError::Cancelled));
    }

    #[test]
    fn platform_key_store_forwards_kind_availability_labels_and_backup_eligibility() {
        let mut seeded = BTreeMap::new();
        seeded.insert("preexisting".to_owned(), b"survived-restart".to_vec());
        let store = ForeignPlatformKeyStore::new(Box::new(MockPlatformStore {
            kind: FfiPlatformKeyKind::AppleKeychain,
            availability: FfiPlatformKeyAvailability::Available,
            backup_eligible: true,
            items: Mutex::new(seeded),
        }));
        assert_eq!(store.kind(), PlatformKeyKind::AppleKeychain);
        assert_eq!(store.availability(), PlatformKeyAvailability::Available);
        assert!(store.os_backup_eligible());
        assert_eq!(
            store.list_labels().expect("list preexisting"),
            vec!["preexisting".to_owned()]
        );

        store.store_item("k1", b"opaque-key-1").expect("store k1");
        assert_eq!(
            store.load_item("k1").expect("load k1"),
            Some(b"opaque-key-1".to_vec())
        );
        assert_eq!(
            store.list_labels().expect("list"),
            vec!["k1".to_owned(), "preexisting".to_owned()]
        );

        store.delete_item("k1").expect("delete k1");
        assert_eq!(store.load_item("k1").expect("load deleted"), None);
    }
}
