// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-Rust adapters bridging CiphArx's single-module UniFFI callback traits
//! ([`FfiBiometricProvider`], [`FfiPasskeyAuthenticator`], [`FfiPlatformKeyStore`]) directly onto
//! Private Base's core traits (`device_keys::BiometricProvider`,
//! `sync_engine::hosted_auth::PasskeyAuthenticator`, `privatebase::PlatformKeyStore`).
//!
//! Implementing these thin trait bridges directly avoids pulling Private Base's `ffi-bindings`
//! umbrella crate (which enables full sync, `agent-seat`, and `collab-merge`) into memory-bound
//! mobile AutoFill extensions. Inherits `#![deny(unsafe_code)]` from crate root.

use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};

use device_keys::{
    BiometricAvailability, BiometricPlatformKind, BiometricPromptOptions, BiometricProvider,
    DeviceKeysError,
};
use privatebase::sync_engine::hosted_auth::{
    PasskeyAuthenticator as PbPasskeyAuthenticator, PasskeyCapabilities,
    PasskeyError as PbPasskeyError, PrfSupport,
};
use privatebase::{PlatformKeyAvailability, PlatformKeyKind, PlatformKeyStore};
use zeroize::Zeroizing;

use crate::callbacks::{
    FfiBiometricProvider, FfiPasskeyAuthenticator, FfiPlatformKeyAvailability, FfiPlatformKeyKind,
    FfiPlatformKeyStore,
};
use crate::error::FfiError;

fn prompt_reason(prompt: &BiometricPromptOptions) -> String {
    if !prompt.reason.trim().is_empty() {
        prompt.reason.clone()
    } else if !prompt.title.trim().is_empty() {
        prompt.title.clone()
    } else {
        "Authenticate to unlock CiphArx vault".to_owned()
    }
}

fn map_biometric_err(err: FfiError) -> DeviceKeysError {
    match err {
        FfiError::Platform { detail } => DeviceKeysError::BiometricUnavailable(detail),
        FfiError::InvalidCredentials { detail } => DeviceKeysError::BiometricAuthFailed(detail),
        other => DeviceKeysError::BiometricAuthFailed(other.to_string()),
    }
}

fn map_passkey_err(err: FfiError) -> PbPasskeyError {
    let detail = err.to_string();
    if detail.to_ascii_lowercase().contains("cancel") {
        return PbPasskeyError::Cancelled;
    }
    match err {
        FfiError::Platform { detail } => PbPasskeyError::Unsupported(detail),
        _ => PbPasskeyError::Failed(detail),
    }
}

/// Rust [`BiometricProvider`] wrapping a Swift/Kotlin [`FfiBiometricProvider`].
pub struct ForeignBiometricProvider {
    inner: Box<dyn FfiBiometricProvider>,
}

impl ForeignBiometricProvider {
    /// Wrap a foreign [`FfiBiometricProvider`] implementation.
    #[must_use]
    pub fn new(inner: Box<dyn FfiBiometricProvider>) -> Self {
        Self { inner }
    }

    /// Consume and return the underlying `Arc<dyn BiometricProvider>`.
    #[must_use]
    pub fn into_core(self) -> Arc<dyn BiometricProvider> {
        Arc::new(self)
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
                "platform biometric hardware is unavailable".to_owned(),
            ));
        }
        self.inner
            .seal_secret(slot.to_owned(), prompt_reason(prompt), secret.to_vec())
            .map_err(map_biometric_err)
    }

    fn unseal_biometric_secret(
        &self,
        slot: &str,
        sealed_blob: &[u8],
        prompt: &BiometricPromptOptions,
    ) -> Result<Zeroizing<[u8; 32]>, DeviceKeysError> {
        if !self.inner.is_available() {
            return Err(DeviceKeysError::BiometricUnavailable(
                "platform biometric hardware is unavailable".to_owned(),
            ));
        }
        let raw = Zeroizing::new(
            self.inner
                .unseal_secret(slot.to_owned(), prompt_reason(prompt), sealed_blob.to_vec())
                .map_err(map_biometric_err)?,
        );
        if raw.len() != 32 {
            return Err(DeviceKeysError::InvalidFactorMaterial(format!(
                "expected 32-byte biometric secret, got {} bytes",
                raw.len()
            )));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        Ok(out)
    }

    fn delete_biometric_secret(&self, slot: &str) -> Result<(), DeviceKeysError> {
        self.inner
            .delete_secret(slot.to_owned())
            .map_err(map_biometric_err)
    }
}

/// Rust [`PbPasskeyAuthenticator`] wrapping a Swift/Kotlin [`FfiPasskeyAuthenticator`].
pub struct ForeignPasskeyAuthenticator {
    inner: Box<dyn FfiPasskeyAuthenticator>,
}

impl ForeignPasskeyAuthenticator {
    /// Wrap a foreign [`FfiPasskeyAuthenticator`] implementation.
    #[must_use]
    pub fn new(inner: Box<dyn FfiPasskeyAuthenticator>) -> Self {
        Self { inner }
    }

    /// Consume and return the underlying `Arc<dyn PasskeyAuthenticator>`.
    #[must_use]
    pub fn into_core(self) -> Arc<dyn PbPasskeyAuthenticator> {
        Arc::new(self)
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
        PasskeyCapabilities {
            available: true,
            prf: if self.inner.supports_prf() {
                PrfSupport::Supported
            } else {
                PrfSupport::NotSupported
            },
        }
    }

    fn create(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        self.inner
            .create_credential_json(request_json.to_owned())
            .map_err(map_passkey_err)
    }

    fn get(&self, request_json: &str) -> Result<String, PbPasskeyError> {
        self.inner
            .get_assertion_json(request_json.to_owned())
            .map_err(map_passkey_err)
    }
}

/// Rust [`PlatformKeyStore`] wrapping a Swift/Kotlin [`FfiPlatformKeyStore`].
pub struct ForeignPlatformKeyStore {
    inner: Box<dyn FfiPlatformKeyStore>,
}

impl ForeignPlatformKeyStore {
    /// Wrap a foreign [`FfiPlatformKeyStore`] implementation.
    #[must_use]
    pub fn new(inner: Box<dyn FfiPlatformKeyStore>) -> Self {
        Self { inner }
    }

    /// Consume and return the underlying `Arc<dyn PlatformKeyStore>`.
    #[must_use]
    pub fn into_core(self) -> Arc<dyn PlatformKeyStore> {
        Arc::new(self)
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
        match self.inner.kind() {
            FfiPlatformKeyKind::AppleKeychain => PlatformKeyKind::AppleKeychain,
            FfiPlatformKeyKind::AndroidBlockStore => PlatformKeyKind::AndroidBlockStore,
            FfiPlatformKeyKind::Test => PlatformKeyKind::Test,
        }
    }

    fn availability(&self) -> PlatformKeyAvailability {
        match self.inner.availability() {
            FfiPlatformKeyAvailability::Available => PlatformKeyAvailability::Available,
            FfiPlatformKeyAvailability::NotEndToEndEncrypted => {
                PlatformKeyAvailability::NotEndToEndEncrypted
            }
            FfiPlatformKeyAvailability::Unavailable => PlatformKeyAvailability::Unavailable,
        }
    }

    fn store_item(&self, label: &str, item: &[u8]) -> Result<(), String> {
        self.inner
            .store_item(label.to_owned(), item.to_vec())
            .map_err(|err| err.to_string())
    }

    fn load_item(&self, label: &str) -> Result<Option<Vec<u8>>, String> {
        self.inner
            .load_item(label.to_owned())
            .map_err(|err| err.to_string())
    }

    fn list_labels(&self) -> Result<Vec<String>, String> {
        self.inner.list_labels().map_err(|err| err.to_string())
    }

    fn delete_item(&self, label: &str) -> Result<(), String> {
        self.inner
            .delete_item(label.to_owned())
            .map_err(|err| err.to_string())
    }

    fn os_backup_eligible(&self) -> bool {
        self.inner.os_backup_eligible()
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

    use privatebase::sync_engine::hosted_auth::PrfSupport;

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
