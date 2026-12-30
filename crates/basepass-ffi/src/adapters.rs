// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-Rust adapters bridging UniFFI foreign callback traits ([`FfiBiometricProvider`],
//! [`FfiPasskeyAuthenticator`], [`FfiPlatformKeyStore`]) to Private Base's core traits.
//!
//! This module inherits `#![deny(unsafe_code)]` from crate root and contains zero `unsafe`
//! blocks. Secret buffers crossing the FFI boundary are wrapped in [`Zeroizing`] immediately
//! on return and never formatted in `Debug` or error strings.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};

use device_keys::{
    BiometricAvailability, BiometricPlatformKind, BiometricPromptOptions, BiometricProvider,
    DeviceKeysError,
};
use privatebase::{
    PasskeyAuthenticator as PbPasskeyAuthenticator, PasskeyCapabilities,
    PasskeyError as PbPasskeyError, PlatformKeyAvailability, PlatformKeyKind, PlatformKeyStore,
    PrfSupport,
};
use zeroize::Zeroizing;

use crate::callbacks::{FfiBiometricProvider, FfiPasskeyAuthenticator, FfiPlatformKeyStore};
use crate::error::FfiError;

/// Expected byte length of a Private Base biometric key-wrapping secret.
const BIOMETRIC_SECRET_LEN: usize = 32;

/// Rust [`BiometricProvider`] wrapping a Swift/Kotlin [`FfiBiometricProvider`] callback.
pub struct ForeignBiometricProvider {
    inner: Box<dyn FfiBiometricProvider>,
}

impl ForeignBiometricProvider {
    /// Wrap a foreign [`FfiBiometricProvider`] implementation.
    #[must_use]
    pub fn new(inner: Box<dyn FfiBiometricProvider>) -> Self {
        Self { inner }
    }
}

impl fmt::Debug for ForeignBiometricProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never invoke foreign callbacks or emit secret bytes in `Debug`.
        f.debug_struct("ForeignBiometricProvider")
            .finish_non_exhaustive()
    }
}

fn prompt_reason(prompt: &BiometricPromptOptions) -> String {
    if !prompt.reason.trim().is_empty() {
        prompt.reason.clone()
    } else if !prompt.title.trim().is_empty() {
        prompt.title.clone()
    } else {
        "Authenticate to unlock BasePass vault".to_owned()
    }
}

fn map_biometric_ffi_error(err: FfiError) -> DeviceKeysError {
    match err {
        FfiError::Platform { detail } => DeviceKeysError::BiometricUnavailable(detail),
        FfiError::InvalidCredentials { detail } => DeviceKeysError::BiometricAuthFailed(detail),
        other => DeviceKeysError::BiometricAuthFailed(other.to_string()),
    }
}

impl BiometricProvider for ForeignBiometricProvider {
    fn platform_kind(&self) -> BiometricPlatformKind {
        #[cfg(target_os = "ios")]
        {
            BiometricPlatformKind::IosFaceIdOrTouchId
        }
        #[cfg(target_os = "macos")]
        {
            BiometricPlatformKind::MacOsTouchId
        }
        #[cfg(target_os = "android")]
        {
            BiometricPlatformKind::AndroidBiometricPrompt
        }
        #[cfg(target_os = "windows")]
        {
            BiometricPlatformKind::WindowsHello
        }
        #[cfg(not(any(
            target_os = "ios",
            target_os = "macos",
            target_os = "android",
            target_os = "windows"
        )))]
        {
            if self.inner.is_available() {
                BiometricPlatformKind::TestDouble
            } else {
                BiometricPlatformKind::UnsupportedLinux
            }
        }
    }

    fn availability(&self) -> BiometricAvailability {
        if self.inner.is_available() {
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
        if !self.inner.is_available() {
            return Err(DeviceKeysError::BiometricUnavailable(
                "biometric provider reported unavailable".to_owned(),
            ));
        }
        self.inner
            .seal_secret(slot.to_owned(), prompt_reason(prompt), secret.to_vec())
            .map_err(map_biometric_ffi_error)
    }

    fn unseal_biometric_secret(
        &self,
        slot: &str,
        sealed_blob: &[u8],
        prompt: &BiometricPromptOptions,
    ) -> Result<Zeroizing<[u8; 32]>, DeviceKeysError> {
        if !self.inner.is_available() {
            return Err(DeviceKeysError::BiometricUnavailable(
                "biometric provider reported unavailable".to_owned(),
            ));
        }
        let raw = Zeroizing::new(
            self.inner
                .unseal_secret(slot.to_owned(), prompt_reason(prompt), sealed_blob.to_vec())
                .map_err(map_biometric_ffi_error)?,
        );
        if raw.len() != BIOMETRIC_SECRET_LEN {
            return Err(DeviceKeysError::BiometricAuthFailed(format!(
                "biometric provider returned {} bytes; expected {BIOMETRIC_SECRET_LEN}",
                raw.len()
            )));
        }
        let mut secret = Zeroizing::new([0u8; BIOMETRIC_SECRET_LEN]);
        secret.copy_from_slice(&raw);
        Ok(secret)
    }

    fn delete_biometric_secret(&self, slot: &str) -> Result<(), DeviceKeysError> {
        self.inner
            .delete_secret(slot.to_owned())
            .map_err(map_biometric_ffi_error)
    }
}

/// Rust [`privatebase::PasskeyAuthenticator`] wrapping a Swift/Kotlin [`FfiPasskeyAuthenticator`].
pub struct ForeignPasskeyAuthenticator {
    inner: Box<dyn FfiPasskeyAuthenticator>,
}

impl ForeignPasskeyAuthenticator {
    /// Wrap a foreign [`FfiPasskeyAuthenticator`] implementation.
    #[must_use]
    pub fn new(inner: Box<dyn FfiPasskeyAuthenticator>) -> Self {
        Self { inner }
    }
}

impl fmt::Debug for ForeignPasskeyAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForeignPasskeyAuthenticator")
            .finish_non_exhaustive()
    }
}

fn map_passkey_ffi_error(err: FfiError) -> PbPasskeyError {
    let detail = err.to_string();
    if detail.to_ascii_lowercase().contains("cancel") {
        return PbPasskeyError::Cancelled;
    }
    match err {
        FfiError::Platform { detail } => PbPasskeyError::Unsupported(detail),
        _ => PbPasskeyError::Failed(detail),
    }
}

impl PbPasskeyAuthenticator for ForeignPasskeyAuthenticator {
    fn capabilities(&self) -> PasskeyCapabilities {
        let prf = if self.inner.supports_prf() {
            PrfSupport::Supported
        } else {
            PrfSupport::NotSupported
        };
        PasskeyCapabilities {
            available: true,
            prf,
        }
    }

    fn create(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        self.inner
            .create_credential_json(request_json.to_owned())
            .map_err(map_passkey_ffi_error)
    }

    fn get(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        self.inner
            .get_assertion_json(request_json.to_owned())
            .map_err(map_passkey_ffi_error)
    }
}

/// Rust [`privatebase::PlatformKeyStore`] wrapping a Swift/Kotlin [`FfiPlatformKeyStore`].
pub struct ForeignPlatformKeyStore {
    inner: Box<dyn FfiPlatformKeyStore>,
    labels: RwLock<BTreeSet<String>>,
}

impl ForeignPlatformKeyStore {
    /// Wrap a foreign [`FfiPlatformKeyStore`] implementation.
    #[must_use]
    pub fn new(inner: Box<dyn FfiPlatformKeyStore>) -> Self {
        Self {
            inner,
            labels: RwLock::new(BTreeSet::new()),
        }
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
        #[cfg(target_vendor = "apple")]
        {
            PlatformKeyKind::AppleKeychain
        }
        #[cfg(target_os = "android")]
        {
            PlatformKeyKind::AndroidBlockStore
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "android")))]
        {
            PlatformKeyKind::Test
        }
    }

    fn availability(&self) -> PlatformKeyAvailability {
        if self.inner.is_available() {
            PlatformKeyAvailability::Available
        } else {
            PlatformKeyAvailability::Unavailable
        }
    }

    fn store_item(&self, label: &str, item: &[u8]) -> Result<(), String> {
        self.inner
            .store_item(label.to_owned(), item.to_vec())
            .map_err(|err| err.to_string())?;
        if let Ok(mut labels) = self.labels.write() {
            labels.insert(label.to_owned());
        }
        Ok(())
    }

    fn load_item(&self, label: &str) -> Result<Option<Vec<u8>>, String> {
        let loaded = self
            .inner
            .load_item(label.to_owned())
            .map_err(|err| err.to_string())?;
        if loaded.is_some()
            && let Ok(mut labels) = self.labels.write()
        {
            labels.insert(label.to_owned());
        }
        Ok(loaded)
    }

    fn list_labels(&self) -> Result<Vec<String>, String> {
        let guard = self
            .labels
            .read()
            .map_err(|_| "platform key store label index lock poisoned".to_owned())?;
        Ok(guard.iter().cloned().collect())
    }

    fn delete_item(&self, label: &str) -> Result<(), String> {
        self.inner
            .delete_item(label.to_owned())
            .map_err(|err| err.to_string())?;
        if let Ok(mut labels) = self.labels.write() {
            labels.remove(label);
        }
        Ok(())
    }

    fn os_backup_eligible(&self) -> bool {
        false
    }
}

static REGISTERED_PLATFORM_KEY_STORE: OnceLock<RwLock<Option<Arc<dyn PlatformKeyStore>>>> =
    OnceLock::new();

fn platform_key_store_slot() -> &'static RwLock<Option<Arc<dyn PlatformKeyStore>>> {
    REGISTERED_PLATFORM_KEY_STORE.get_or_init(|| RwLock::new(None))
}

/// Register (or clear with `None`) the process-wide [`PlatformKeyStore`] used by
/// [`crate::FfiVaultHandle::open_mobile`].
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
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    struct MockBiometric {
        available: bool,
        corrupt_len: bool,
        sealed: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl MockBiometric {
        fn new(available: bool) -> Self {
            Self {
                available,
                corrupt_len: false,
                sealed: Mutex::new(HashMap::new()),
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
        available: bool,
        items: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl FfiPlatformKeyStore for MockPlatformStore {
        fn is_available(&self) -> bool {
            self.available
        }

        fn store_item(&self, label: String, value: Vec<u8>) -> Result<(), FfiError> {
            self.items.lock().expect("lock").insert(label, value);
            Ok(())
        }

        fn load_item(&self, label: String) -> Result<Option<Vec<u8>>, FfiError> {
            Ok(self.items.lock().expect("lock").get(&label).cloned())
        }

        fn delete_item(&self, label: String) -> Result<(), FfiError> {
            self.items.lock().expect("lock").remove(&label);
            Ok(())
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
        assert!(matches!(err, DeviceKeysError::BiometricAuthFailed(_)));
    }

    #[test]
    fn biometric_adapter_reports_unavailable_cleanly() {
        let adapter = ForeignBiometricProvider::new(Box::new(MockBiometric::new(false)));
        assert_eq!(
            adapter.availability(),
            BiometricAvailability::HardwareUnavailable
        );
        let err = adapter
            .seal_biometric_secret("slot", &[1u8; 32], &BiometricPromptOptions::default())
            .expect_err("unavailable biometric must fail");
        assert!(matches!(err, DeviceKeysError::BiometricUnavailable(_)));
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
    fn platform_key_store_adapter_roundtrips_and_tracks_labels() {
        let store = ForeignPlatformKeyStore::new(Box::new(MockPlatformStore {
            available: true,
            items: Mutex::new(HashMap::new()),
        }));
        assert_eq!(store.availability(), PlatformKeyAvailability::Available);
        assert!(!store.os_backup_eligible());

        store.store_item("k1", b"opaque-key-1").expect("store k1");
        store.store_item("k2", b"opaque-key-2").expect("store k2");
        assert_eq!(
            store.load_item("k1").expect("load k1"),
            Some(b"opaque-key-1".to_vec())
        );
        assert_eq!(
            store.list_labels().expect("list"),
            vec!["k1".to_owned(), "k2".to_owned()]
        );

        store.delete_item("k1").expect("delete k1");
        assert_eq!(store.load_item("k1").expect("load deleted"), None);
        assert_eq!(store.list_labels().expect("list"), vec!["k2".to_owned()]);
    }
}
