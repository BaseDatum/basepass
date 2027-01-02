// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Argon2id KDF profiles, `ARXIPH_KEYSTORE` throwaway/in-memory keystore switch, desktop OS
//! biometric / platform-key adapters via `privatebase-native`, optional CTAP2 FIDO2 `hmac-secret`
//! PRF authenticator, and real D-Bus Linux Secret Service (`org.freedesktop.secrets`) probing.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use privatebase::{
    BiometricProvider, InMemoryKeystore, KdfProfile, Keystore, PlatformKeyStore,
    QuickstartKeystore, UnsupportedBiometricProvider,
};
#[cfg(feature = "native-adapters")]
use privatebase_native::{
    DEFAULT_BIOMETRIC_SERVICE, DEFAULT_WIN_KEY_PREFIX, NativeBiometricOptions,
    default_biometric_provider, default_platform_key_store,
};

#[cfg(not(feature = "native-adapters"))]
const DEFAULT_BIOMETRIC_SERVICE: &str = "com.basedatum.privatebase.biometric";

/// Environment variable selecting an isolated keystore for tests, headless runs, or macOS
/// throwaway file keychains (Contract §1.1 throwaway keychain invariant).
///
/// Supported values:
/// - `memory` (or `in-memory`): uses [`privatebase::InMemoryKeystore`], disables OS biometric
///   adapters and `ApplePlatformKeyStore`, and reports [`KeystoreBackendStatus::HeadlessPasswordOnly`].
/// - `throwaway:<path>`: on macOS, opens the temporary file keychain at `<path>` via
///   `SecKeychainOpen` (never touching the user's login or iCloud Keychain).
/// - unset / empty / `os`: uses the normal host OS keystore and adapters.
pub const ENV_ARXIPH_KEYSTORE: &str = "ARXIPH_KEYSTORE";

/// Parsed value of [`ENV_ARXIPH_KEYSTORE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeystoreSelection {
    /// Normal production behavior using the host OS keystore and platform adapters.
    OsDefault,
    /// Fully in-memory keystore (`privatebase::InMemoryKeystore`); never touches any OS keychain.
    Memory,
    /// macOS throwaway file-based keychain at the specified filesystem path.
    ThrowawayFile(PathBuf),
}

/// Pure parser for [`ENV_ARXIPH_KEYSTORE`] values.
#[must_use]
pub fn parse_keystore_selection(raw: Option<&str>) -> KeystoreSelection {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return KeystoreSelection::OsDefault;
    };

    if trimmed.eq_ignore_ascii_case("memory")
        || trimmed.eq_ignore_ascii_case("in-memory")
        || trimmed.eq_ignore_ascii_case("in_memory")
    {
        return KeystoreSelection::Memory;
    }

    if let Some(rest) = trimmed
        .strip_prefix("throwaway:")
        .or_else(|| trimmed.strip_prefix("THROWAWAY:"))
    {
        let path = rest.trim();
        if !path.is_empty() {
            return KeystoreSelection::ThrowawayFile(PathBuf::from(path));
        }
    }

    KeystoreSelection::OsDefault
}

/// Read and parse [`ENV_ARXIPH_KEYSTORE`] from the current process environment.
#[must_use]
pub fn keystore_selection_from_env() -> KeystoreSelection {
    let raw = std::env::var(ENV_ARXIPH_KEYSTORE).ok();
    parse_keystore_selection(raw.as_deref())
}

/// Return `true` when `ARXIPH_KEYSTORE=throwaway:<path>` is explicitly configured.
#[must_use]
pub fn is_throwaway_keychain_configured() -> bool {
    matches!(
        keystore_selection_from_env(),
        KeystoreSelection::ThrowawayFile(_)
    )
}

/// Resolve the [`QuickstartKeystore`] matching the current [`ENV_ARXIPH_KEYSTORE`] setting.
///
/// - `memory` -> [`QuickstartKeystore::InMemoryTest`] (zero OS keychain access)
/// - `throwaway:<path>` -> [`QuickstartKeystore::Custom`] backed by [`ThrowawayFileKeystore`]
///   pointing solely at `<path>` (macOS file keychain or cross-platform throwaway file store)
/// - unset / `os` -> [`QuickstartKeystore::OsDefault`]
#[must_use]
pub fn resolve_quickstart_keystore(service: &str) -> QuickstartKeystore {
    resolve_quickstart_keystore_for(service, keystore_selection_from_env())
}

/// Pure helper resolving [`QuickstartKeystore`] for an explicit [`KeystoreSelection`].
#[must_use]
pub fn resolve_quickstart_keystore_for(
    service: &str,
    selection: KeystoreSelection,
) -> QuickstartKeystore {
    match selection {
        KeystoreSelection::OsDefault => QuickstartKeystore::OsDefault,
        KeystoreSelection::Memory => QuickstartKeystore::InMemoryTest,
        KeystoreSelection::ThrowawayFile(path) => {
            QuickstartKeystore::Custom(Arc::new(ThrowawayFileKeystore::new(service, path)))
        }
    }
}

/// Resolve an `Arc<dyn privatebase::Keystore>` honoring [`ENV_ARXIPH_KEYSTORE`].
///
/// Returns `Ok(None)` when [`KeystoreSelection::OsDefault`] is active so callers can select
/// their platform `OsKeystore`, `Ok(Some(InMemoryKeystore))` for `memory`, and
/// `Ok(Some(ThrowawayFileKeystore))` for `throwaway:<path>`.
pub fn resolve_override_keystore(service: &str) -> Result<Option<Arc<dyn Keystore>>, String> {
    match keystore_selection_from_env() {
        KeystoreSelection::OsDefault => Ok(None),
        KeystoreSelection::Memory => Ok(Some(Arc::new(InMemoryKeystore::new()))),
        KeystoreSelection::ThrowawayFile(path) => {
            Ok(Some(Arc::new(ThrowawayFileKeystore::new(service, path))))
        }
    }
}

/// Argon2id memory-hardness target profile for Master Password unlock slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfTargetProfile {
    /// Desktop / server profile: `privatebase::KdfProfile::Standard` (64 MiB, t=3, p=1).
    DesktopStandard,
    /// Mobile / extension profile: `privatebase::KdfProfile::MobileLowMemory` (19 MiB, t=4, p=1).
    MobileLowMemory,
}

impl KdfTargetProfile {
    /// Return [`Self::MobileLowMemory`] on iOS and Android, and [`Self::DesktopStandard`] on all
    /// other targets.
    #[must_use]
    pub const fn platform_default() -> Self {
        #[cfg(any(target_os = "ios", target_os = "android"))]
        {
            Self::MobileLowMemory
        }
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            Self::DesktopStandard
        }
    }

    /// Convert this target profile into the corresponding Private Base [`KdfProfile`].
    #[must_use]
    pub const fn to_privatebase(self) -> KdfProfile {
        match self {
            Self::DesktopStandard => KdfProfile::Standard,
            Self::MobileLowMemory => KdfProfile::MobileLowMemory,
        }
    }
}

/// Availability and security tier of the host OS keystore / biometric backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreBackendStatus {
    /// Hardware-backed native OS security module (macOS Secure Enclave / Keychain, Windows Hello TPM).
    NativeHardware,
    /// Linux desktop D-Bus Secret Service session bus appears reachable.
    LinuxSecretService,
    /// Headless or non-desktop environment without OS Secret Service; password-only unlock applies.
    HeadlessPasswordOnly,
}

/// Bundle of native OS biometric and platform recovery key adapters resolved for the host desktop.
#[derive(Clone)]
pub struct DesktopAdapterBundle {
    /// Platform [`BiometricProvider`] (Touch ID on macOS, Windows Hello on Windows,
    /// [`privatebase::UnsupportedBiometricProvider`] on Linux/headless/other).
    pub biometric: Arc<dyn BiometricProvider>,
    /// Optional platform recovery key store (iCloud Keychain `ApplePlatformKeyStore` on macOS,
    /// `None` elsewhere).
    pub platform_key_store: Option<Arc<dyn PlatformKeyStore>>,
    /// Detected keystore backend tier for the current host environment.
    pub keystore_status: KeystoreBackendStatus,
}

impl fmt::Debug for DesktopAdapterBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopAdapterBundle")
            .field("biometric_platform", &self.biometric.platform_kind())
            .field("biometric_availability", &self.biometric.availability())
            .field("has_platform_key_store", &self.platform_key_store.is_some())
            .field("keystore_status", &self.keystore_status)
            .finish()
    }
}

/// Construct desktop OS adapters via `privatebase-native`, honoring [`ENV_ARXIPH_KEYSTORE`].
///
/// - **`ARXIPH_KEYSTORE=memory` or `throwaway:<path>`:** Never instantiates real login/iCloud
///   Keychain or biometric adapters. Returns [`UnsupportedBiometricProvider`], `None`, and
///   [`KeystoreBackendStatus::HeadlessPasswordOnly`].
/// - **macOS:** Returns `MacSecureEnclaveBiometricProvider` (Touch ID, safe `security-framework`)
///   and `Some(ApplePlatformKeyStore)` (iCloud Keychain) with `KeystoreBackendStatus::NativeHardware`.
/// - **Windows:** Returns `WindowsHelloBiometricProvider` (TPM-attested `KeyCredentialManager`)
///   and `None` platform key store with `KeystoreBackendStatus::NativeHardware`.
/// - **Linux:** Returns `UnsupportedBiometricProvider` (no Linux fingerprint in v1) and queries
///   `org.freedesktop.DBus.NameHasOwner("org.freedesktop.secrets")` over the session bus; on
///   headless Linux or when no Secret Service daemon owns `org.freedesktop.secrets`, returns
///   `KeystoreBackendStatus::HeadlessPasswordOnly`.
/// - **iOS / Android / other:** Returns `UnsupportedBiometricProvider`, `None`, and
///   `KeystoreBackendStatus::HeadlessPasswordOnly` (mobile hosts inject Swift/Kotlin adapters via
///   `arxiph-ffi`).
#[must_use]
pub fn desktop_adapters(service: &str, apple_access_group: Option<String>) -> DesktopAdapterBundle {
    desktop_adapters_for_selection(service, apple_access_group, keystore_selection_from_env())
}

/// Construct desktop OS adapters for an explicit [`KeystoreSelection`].
#[must_use]
pub fn desktop_adapters_for_selection(
    service: &str,
    apple_access_group: Option<String>,
    selection: KeystoreSelection,
) -> DesktopAdapterBundle {
    if !matches!(selection, KeystoreSelection::OsDefault) {
        return DesktopAdapterBundle {
            biometric: Arc::new(UnsupportedBiometricProvider),
            platform_key_store: None,
            keystore_status: KeystoreBackendStatus::HeadlessPasswordOnly,
        };
    }

    #[cfg(feature = "native-adapters")]
    {
        let trimmed = service.trim();
        let mac_service = if trimmed.is_empty() {
            DEFAULT_BIOMETRIC_SERVICE.to_owned()
        } else {
            trimmed.to_owned()
        };
        let win_prefix = if trimmed.is_empty() {
            DEFAULT_WIN_KEY_PREFIX.to_owned()
        } else if trimmed.ends_with('.') {
            trimmed.to_owned()
        } else {
            format!("{trimmed}.")
        };

        let options = NativeBiometricOptions {
            service: mac_service,
            windows_key_prefix: win_prefix,
            windows_require_tpm: true,
        };

        let biometric = default_biometric_provider(options);
        let platform_key_store = default_platform_key_store(apple_access_group);
        let keystore_status = detect_keystore_backend_status();

        DesktopAdapterBundle {
            biometric,
            platform_key_store,
            keystore_status,
        }
    }
    #[cfg(not(feature = "native-adapters"))]
    {
        let _ = (service, apple_access_group);
        DesktopAdapterBundle {
            biometric: Arc::new(UnsupportedBiometricProvider),
            platform_key_store: None,
            keystore_status: KeystoreBackendStatus::HeadlessPasswordOnly,
        }
    }
}

/// Isolated file-based throwaway [`Keystore`] for `ARXIPH_KEYSTORE=throwaway:<path>`.
///
/// On macOS, opens ONLY the explicit file keychain at `path` via `SecKeychainOpen`. On other
/// platforms, persists slot secrets in an isolated throwaway file at `path` so multi-process
/// tests share `.unlock-bind` and `CX_SESSION` keys without touching any host OS keystore.
#[derive(Clone)]
pub struct ThrowawayFileKeystore {
    service: String,
    keychain_path: PathBuf,
}

impl fmt::Debug for ThrowawayFileKeystore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThrowawayFileKeystore")
            .field("service", &self.service)
            .field("keychain_path", &self.keychain_path)
            .finish()
    }
}

impl ThrowawayFileKeystore {
    /// Create a throwaway file-keychain [`Keystore`] scoped to `service` and `keychain_path`.
    #[must_use]
    pub fn new(service: impl Into<String>, keychain_path: impl Into<PathBuf>) -> Self {
        let raw = service.into();
        let trimmed = raw.trim();
        let service = if trimmed.is_empty() {
            DEFAULT_BIOMETRIC_SERVICE.to_owned()
        } else {
            trimmed.to_owned()
        };
        Self {
            service,
            keychain_path: keychain_path.into(),
        }
    }

    /// Return the configured throwaway keychain file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.keychain_path
    }

    fn slot_uuids(slot: &str) -> (uuid::Uuid, uuid::Uuid) {
        let digest = arxiph_crypto::keyed_domain_digest(
            "arxiph.v1.throwaway-keychain.slot-id",
            slot.as_bytes(),
        );
        let mut vault_bytes = [0u8; 16];
        let mut item_bytes = [0u8; 16];
        vault_bytes.copy_from_slice(&digest[..16]);
        item_bytes.copy_from_slice(&digest[16..32]);
        (
            uuid::Uuid::from_bytes(vault_bytes),
            uuid::Uuid::from_bytes(item_bytes),
        )
    }

    fn find_secret(
        &self,
        slot: &str,
    ) -> Result<
        Option<privatebase::sync_engine::LocalDbKey>,
        privatebase::sync_engine::EncryptedSqliteError,
    > {
        use privatebase::sync_engine::{EncryptedSqliteError, LocalDbKey};
        use zeroize::Zeroize;

        if slot.is_empty() {
            return Err(EncryptedSqliteError::InvalidConfig(
                "keystore slot must not be empty".to_owned(),
            ));
        }
        #[cfg(target_os = "macos")]
        let found =
            macos_file_keychain::find_generic_password(&self.keychain_path, &self.service, slot)?;
        #[cfg(not(target_os = "macos"))]
        let found =
            file_throwaway_store::find_generic_password(&self.keychain_path, &self.service, slot)?;
        let Some(raw) = found else {
            return Ok(None);
        };
        let mut bytes = [0u8; 32];
        if raw.len() != 32 {
            return Err(EncryptedSqliteError::Keystore(format!(
                "throwaway keychain secret for slot '{slot}' must be 32 bytes, got {}",
                raw.len()
            )));
        }
        bytes.copy_from_slice(&raw);
        let key = LocalDbKey::from_bytes(bytes);
        bytes.zeroize();
        Ok(Some(key))
    }

    fn store_secret(
        &self,
        slot: &str,
        key: &privatebase::sync_engine::LocalDbKey,
    ) -> Result<(), privatebase::sync_engine::EncryptedSqliteError> {
        use privatebase::sync_engine::EncryptedSqliteError;

        if slot.is_empty() {
            return Err(EncryptedSqliteError::InvalidConfig(
                "keystore slot must not be empty".to_owned(),
            ));
        }
        #[cfg(target_os = "macos")]
        {
            macos_file_keychain::add_generic_password(
                &self.keychain_path,
                &self.service,
                slot,
                key.as_bytes(),
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            file_throwaway_store::add_generic_password(
                &self.keychain_path,
                &self.service,
                slot,
                key.as_bytes(),
            )
        }
    }

    fn throwaway_backend_kind() -> privatebase::sync_engine::KeystoreBackendKind {
        #[cfg(target_os = "macos")]
        {
            privatebase::sync_engine::KeystoreBackendKind::MacOsKeychain
        }
        #[cfg(not(target_os = "macos"))]
        {
            privatebase::sync_engine::KeystoreBackendKind::InMemoryTest
        }
    }
}

impl Keystore for ThrowawayFileKeystore {
    fn wrap_key(
        &self,
        slot: &str,
        key: &privatebase::sync_engine::LocalDbKey,
    ) -> Result<
        privatebase::sync_engine::WrappedLocalKey,
        privatebase::sync_engine::EncryptedSqliteError,
    > {
        use arxiph_crypto::{ItemKey, VaultKey, wrap_item_key};
        use privatebase::sync_engine::{EncryptedSqliteError, WrappedLocalKey};

        let kek = self.get_or_create_key(slot)?;
        let (vault_id, item_id) = Self::slot_uuids(slot);
        let vault_key = VaultKey::from_bytes(*kek.as_bytes());
        let item_key = ItemKey::from_bytes(*key.as_bytes());
        let wrapped =
            wrap_item_key(&vault_key, vault_id, item_id, 1, &item_key).map_err(|err| {
                EncryptedSqliteError::Keystore(format!("throwaway wrap failed: {err}"))
            })?;

        let mut blob = Vec::with_capacity(wrapped.nonce.len() + wrapped.ciphertext.len());
        blob.extend_from_slice(&wrapped.nonce);
        blob.extend_from_slice(&wrapped.ciphertext);

        Ok(WrappedLocalKey {
            version: 1,
            backend: Self::throwaway_backend_kind(),
            key_slot: slot.to_owned(),
            wrapped_bytes: blob,
        })
    }

    fn unwrap_key(
        &self,
        wrapped: &privatebase::sync_engine::WrappedLocalKey,
    ) -> Result<privatebase::sync_engine::LocalDbKey, privatebase::sync_engine::EncryptedSqliteError>
    {
        use arxiph_crypto::{VaultKey, WrappedItemKey, XCHACHA20_NONCE_LEN, unwrap_item_key};
        use privatebase::sync_engine::{EncryptedSqliteError, LocalDbKey};

        if wrapped.version != 1 {
            return Err(EncryptedSqliteError::Keystore(format!(
                "unsupported wrapped key version {}",
                wrapped.version
            )));
        }
        if wrapped.backend != Self::throwaway_backend_kind() {
            return Err(EncryptedSqliteError::Keystore(format!(
                "throwaway keystore backend mismatch: got {:?}",
                wrapped.backend
            )));
        }
        if wrapped.wrapped_bytes.len() <= XCHACHA20_NONCE_LEN {
            return Err(EncryptedSqliteError::Keystore(
                "throwaway wrapped key payload is truncated".to_owned(),
            ));
        }

        let kek = self.find_secret(&wrapped.key_slot)?.ok_or_else(|| {
            EncryptedSqliteError::Keystore(format!(
                "throwaway keychain has no wrapping key for slot '{}'",
                wrapped.key_slot
            ))
        })?;
        let (vault_id, item_id) = Self::slot_uuids(&wrapped.key_slot);
        let vault_key = VaultKey::from_bytes(*kek.as_bytes());
        let mut nonce = [0u8; XCHACHA20_NONCE_LEN];
        nonce.copy_from_slice(&wrapped.wrapped_bytes[..XCHACHA20_NONCE_LEN]);
        let item = WrappedItemKey {
            key_ver: 1,
            nonce,
            ciphertext: wrapped.wrapped_bytes[XCHACHA20_NONCE_LEN..].to_vec(),
        };
        let unwrapped = unwrap_item_key(&vault_key, vault_id, item_id, &item).map_err(|err| {
            EncryptedSqliteError::Keystore(format!("throwaway unwrap failed: {err}"))
        })?;
        Ok(LocalDbKey::from_bytes(*unwrapped.as_bytes()))
    }

    fn get_or_create_key(
        &self,
        slot: &str,
    ) -> Result<privatebase::sync_engine::LocalDbKey, privatebase::sync_engine::EncryptedSqliteError>
    {
        use privatebase::sync_engine::{EncryptedSqliteError, LocalDbKey};
        use zeroize::Zeroize;

        if let Some(existing) = self.find_secret(slot)? {
            return Ok(existing);
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw)
            .map_err(|err| EncryptedSqliteError::Keystore(format!("CSPRNG failed: {err}")))?;
        let key = LocalDbKey::from_bytes(raw);
        raw.zeroize();
        match self.store_secret(slot, &key) {
            Ok(()) => Ok(key),
            Err(EncryptedSqliteError::Keystore(msg)) if msg.contains("errSecDuplicateItem") => {
                self.find_secret(slot)?.ok_or_else(|| {
                    EncryptedSqliteError::Keystore(format!(
                        "throwaway keychain reported duplicate for slot '{slot}' but lookup returned none"
                    ))
                })
            }
            Err(err) => Err(err),
        }
    }

    fn delete_key(&self, slot: &str) -> Result<(), privatebase::sync_engine::EncryptedSqliteError> {
        use privatebase::sync_engine::EncryptedSqliteError;

        if slot.is_empty() {
            return Err(EncryptedSqliteError::InvalidConfig(
                "keystore slot must not be empty".to_owned(),
            ));
        }
        #[cfg(target_os = "macos")]
        {
            macos_file_keychain::delete_generic_password(&self.keychain_path, &self.service, slot)
        }
        #[cfg(not(target_os = "macos"))]
        {
            file_throwaway_store::delete_generic_password(&self.keychain_path, &self.service, slot)
        }
    }

    fn backend_kind(&self) -> privatebase::sync_engine::KeystoreBackendKind {
        Self::throwaway_backend_kind()
    }

    fn is_non_migrating(&self) -> bool {
        true
    }

    fn get_or_create_device_bound_secret(
        &self,
        slot: &str,
    ) -> Result<privatebase::sync_engine::LocalDbKey, privatebase::sync_engine::EncryptedSqliteError>
    {
        self.get_or_create_key(&format!("device-bound.{slot}"))
    }

    fn get_device_bound_secret(
        &self,
        slot: &str,
    ) -> Result<
        Option<privatebase::sync_engine::LocalDbKey>,
        privatebase::sync_engine::EncryptedSqliteError,
    > {
        self.find_secret(&format!("device-bound.{slot}"))
    }
}

/// Pure-Rust throwaway file store for non-macOS `ARXIPH_KEYSTORE=throwaway:<path>`.
#[cfg(not(target_os = "macos"))]
mod file_throwaway_store {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    use privatebase::sync_engine::EncryptedSqliteError;
    use zeroize::Zeroizing;

    fn encode_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn decode_hex(s: &str) -> Result<Vec<u8>, EncryptedSqliteError> {
        let bytes = s.as_bytes();
        if !bytes.len().is_multiple_of(2) {
            return Err(EncryptedSqliteError::Keystore(
                "throwaway keystore entry has odd hex length".to_owned(),
            ));
        }
        let nibble = |b: u8| -> Result<u8, EncryptedSqliteError> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                b'A'..=b'F' => Ok(b - b'A' + 10),
                _ => Err(EncryptedSqliteError::Keystore(
                    "throwaway keystore entry has invalid hex character".to_owned(),
                )),
            }
        };
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
        }
        Ok(out)
    }

    fn load_entries(
        path: &Path,
    ) -> Result<BTreeMap<(String, String), Zeroizing<Vec<u8>>>, EncryptedSqliteError> {
        let raw = match fs::read_to_string(path) {
            Ok(text) => Zeroizing::new(text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => {
                return Err(EncryptedSqliteError::Keystore(format!(
                    "failed to read throwaway keystore '{}': {err}",
                    path.display()
                )));
            }
        };
        let mut entries = BTreeMap::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, '\t');
            let (Some(service), Some(account), Some(hex_secret)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err(EncryptedSqliteError::Keystore(
                    "corrupted throwaway keystore entry".to_owned(),
                ));
            };
            entries.insert(
                (service.to_owned(), account.to_owned()),
                Zeroizing::new(decode_hex(hex_secret.trim())?),
            );
        }
        Ok(entries)
    }

    fn save_entries(
        path: &Path,
        entries: &BTreeMap<(String, String), Zeroizing<Vec<u8>>>,
    ) -> Result<(), EncryptedSqliteError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                EncryptedSqliteError::Keystore(format!(
                    "failed to create throwaway keystore dir '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        let mut body = Zeroizing::new(String::new());
        for ((service, account), secret) in entries {
            body.push_str(service);
            body.push('\t');
            body.push_str(account);
            body.push('\t');
            body.push_str(&encode_hex(secret));
            body.push('\n');
        }
        let mut rand_suffix = [0u8; 8];
        let _ = getrandom::fill(&mut rand_suffix);
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(
            ".tmp-{}-{}",
            std::process::id(),
            encode_hex(&rand_suffix)
        ));
        let tmp_path = std::path::PathBuf::from(tmp_os);
        fs::write(&tmp_path, body.as_bytes()).map_err(|err| {
            EncryptedSqliteError::Keystore(format!(
                "failed to write throwaway keystore temp file '{}': {err}",
                tmp_path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        #[cfg(windows)]
        {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp_path, path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            EncryptedSqliteError::Keystore(format!(
                "failed to replace throwaway keystore '{}': {err}",
                path.display()
            ))
        })?;
        Ok(())
    }

    pub(super) fn find_generic_password(
        path: &Path,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, EncryptedSqliteError> {
        let mut entries = load_entries(path)?;
        Ok(entries.remove(&(service.to_owned(), account.to_owned())))
    }

    pub(super) fn add_generic_password(
        path: &Path,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), EncryptedSqliteError> {
        let mut entries = load_entries(path)?;
        let key = (service.to_owned(), account.to_owned());
        if entries.contains_key(&key) {
            return Err(EncryptedSqliteError::Keystore(
                "throwaway keystore item already exists (errSecDuplicateItem)".to_owned(),
            ));
        }
        entries.insert(key, Zeroizing::new(secret.to_vec()));
        save_entries(path, &entries)
    }

    pub(super) fn delete_generic_password(
        path: &Path,
        service: &str,
        account: &str,
    ) -> Result<(), EncryptedSqliteError> {
        let mut entries = load_entries(path)?;
        entries.remove(&(service.to_owned(), account.to_owned()));
        save_entries(path, &entries)
    }
}

/// Minimal macOS Security.framework bindings scoped exclusively to an explicit file keychain
/// opened via `SecKeychainOpen(path)`. Never queries or mutates the default login or iCloud
/// Keychain.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos_file_keychain {
    use std::ffi::{CString, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use privatebase::sync_engine::EncryptedSqliteError;
    use zeroize::Zeroizing;

    type OSStatus = i32;
    type SecKeychainRef = *mut c_void;
    type SecKeychainItemRef = *mut c_void;
    type SecAccessRef = *mut c_void;
    type SecAclRef = *mut c_void;
    type CfStringRef = *const c_void;
    type CfArrayRef = *const c_void;

    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_SEC_GENERIC_PASSWORD_ITEM_CLASS: u32 = u32::from_be_bytes(*b"genp");
    const K_SEC_SERVICE_ITEM_ATTR: u32 = u32::from_be_bytes(*b"svce");
    const K_SEC_ACCOUNT_ITEM_ATTR: u32 = u32::from_be_bytes(*b"acct");

    #[repr(C)]
    struct SecKeychainAttribute {
        tag: u32,
        length: u32,
        data: *mut c_void,
    }

    #[repr(C)]
    struct SecKeychainAttributeList {
        count: u32,
        attr: *mut SecKeychainAttribute,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> CfStringRef;
        fn CFArrayCreate(
            allocator: *const c_void,
            values: *const *const c_void,
            num_values: isize,
            callbacks: *const c_void,
        ) -> CfArrayRef;
        fn CFArrayGetCount(the_array: CfArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(the_array: CfArrayRef, idx: isize) -> *const c_void;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(state: u8) -> OSStatus;
        fn SecKeychainOpen(path_name: *const c_char, keychain: *mut SecKeychainRef) -> OSStatus;
        fn SecKeychainFindGenericPassword(
            keychain_or_array: *const c_void,
            service_name_length: u32,
            service_name: *const c_char,
            account_name_length: u32,
            account_name: *const c_char,
            password_length: *mut u32,
            password_data: *mut *mut c_void,
            item_ref: *mut SecKeychainItemRef,
        ) -> OSStatus;
        fn SecAccessCreate(
            descriptor: CfStringRef,
            trusted_list: CfArrayRef,
            access_ref: *mut SecAccessRef,
        ) -> OSStatus;
        fn SecAccessCopyACLList(access_ref: SecAccessRef, acl_list: *mut CfArrayRef) -> OSStatus;
        fn SecACLSetContents(
            acl: SecAclRef,
            application_list: CfArrayRef,
            description: CfStringRef,
            prompt_selector: u16,
        ) -> OSStatus;
        fn SecKeychainItemCreateFromContent(
            item_class: u32,
            attr_list: *mut SecKeychainAttributeList,
            length: u32,
            data: *const c_void,
            keychain_ref: SecKeychainRef,
            initial_access: SecAccessRef,
            item_ref: *mut SecKeychainItemRef,
        ) -> OSStatus;
        fn SecKeychainItemDelete(item_ref: SecKeychainItemRef) -> OSStatus;
        fn SecKeychainItemFreeContent(attr_list: *mut c_void, data: *mut c_void) -> OSStatus;
    }

    struct OwnedCfRef(*mut c_void);

    impl Drop for OwnedCfRef {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was retained/created by a Security.framework Create/Copy/Open
                // API and is released exactly once on drop.
                unsafe { CFRelease(self.0.cast_const()) };
            }
        }
    }

    fn open_file_keychain(path: &Path) -> Result<OwnedCfRef, EncryptedSqliteError> {
        if !path.exists() {
            return Err(EncryptedSqliteError::NonMigratingKeystoreUnavailable(
                format!(
                    "throwaway macOS keychain file does not exist: {}",
                    path.display()
                ),
            ));
        }
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig(
                "throwaway macOS keychain path contains NUL byte".to_owned(),
            )
        })?;
        let mut kc: SecKeychainRef = ptr::null_mut();
        // SAFETY: Disabling Security.framework UI prompts on throwaway test keychains prevents
        // headless processes from ever blocking on a modal macOS Keychain Access dialog.
        unsafe {
            let _ = SecKeychainSetUserInteractionAllowed(0);
        }
        // SAFETY: `c_path` is a valid NUL-terminated C string and `kc` is a valid writable
        // out-pointer; `SecKeychainOpen` writes a retained `SecKeychainRef` on `errSecSuccess`.
        let status = unsafe { SecKeychainOpen(c_path.as_ptr(), &mut kc) };
        if status != ERR_SEC_SUCCESS || kc.is_null() {
            return Err(EncryptedSqliteError::NonMigratingKeystoreUnavailable(
                format!(
                    "SecKeychainOpen failed for '{}' (OSStatus {status})",
                    path.display()
                ),
            ));
        }
        Ok(OwnedCfRef(kc))
    }

    pub(super) fn find_generic_password(
        path: &Path,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, EncryptedSqliteError> {
        let kc = open_file_keychain(path)?;
        let svc_len = u32::try_from(service.len()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig("service name exceeds u32 length".to_owned())
        })?;
        let acct_len = u32::try_from(account.len()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig("account slot exceeds u32 length".to_owned())
        })?;

        let mut pw_len: u32 = 0;
        let mut pw_data: *mut c_void = ptr::null_mut();
        // SAFETY: `kc.0` is a valid `SecKeychainRef`, `service`/`account` byte slices match their
        // `u32` lengths, and `pw_len`/`pw_data` are valid writable out-pointers.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                kc.0.cast_const(),
                svc_len,
                service.as_ptr().cast::<c_char>(),
                acct_len,
                account.as_ptr().cast::<c_char>(),
                &mut pw_len,
                &mut pw_data,
                ptr::null_mut(),
            )
        };

        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != ERR_SEC_SUCCESS {
            return Err(EncryptedSqliteError::Keystore(format!(
                "SecKeychainFindGenericPassword failed on throwaway keychain (OSStatus {status})"
            )));
        }

        let mut out = Zeroizing::new(Vec::with_capacity(pw_len as usize));
        if !pw_data.is_null() {
            if pw_len > 0 {
                // SAFETY: `SecKeychainFindGenericPassword` succeeded and populated `pw_data` with
                // `pw_len` readable bytes valid until `SecKeychainItemFreeContent`.
                let slice =
                    unsafe { std::slice::from_raw_parts(pw_data.cast::<u8>(), pw_len as usize) };
                out.extend_from_slice(slice);
            }
            // SAFETY: `pw_data` was allocated by `SecKeychainFindGenericPassword` and is freed
            // exactly once via `SecKeychainItemFreeContent`.
            unsafe {
                let _ = SecKeychainItemFreeContent(ptr::null_mut(), pw_data);
            }
        }
        Ok(Some(out))
    }

    pub(super) fn add_generic_password(
        path: &Path,
        service: &str,
        account: &str,
        secret: &[u8],
    ) -> Result<(), EncryptedSqliteError> {
        let kc = open_file_keychain(path)?;
        let svc_len = u32::try_from(service.len()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig("service name exceeds u32 length".to_owned())
        })?;
        let acct_len = u32::try_from(account.len()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig("account slot exceeds u32 length".to_owned())
        })?;
        let pw_len = u32::try_from(secret.len()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig("secret exceeds u32 length".to_owned())
        })?;

        // Build an open-access ACL scoped strictly to this throwaway file keychain so sibling
        // test/CLI processes (e.g. `arx`) can share the throwaway file keychain without GUI ACL prompts.
        // SAFETY: Static NUL-terminated C string passed to CoreFoundation `CFStringCreateWithCString`
        // returns a retained `CFStringRef` released on drop via `OwnedCfRef`.
        let label_raw = unsafe {
            CFStringCreateWithCString(
                ptr::null(),
                c"Arxiph Throwaway Key".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        let label = OwnedCfRef(label_raw.cast_mut());
        // SAFETY: Creating an empty `CFArrayRef` with 0 elements requires no callbacks.
        let empty_arr_raw = unsafe { CFArrayCreate(ptr::null(), ptr::null(), 0, ptr::null()) };
        let empty_arr = OwnedCfRef(empty_arr_raw.cast_mut());
        let mut access_raw: SecAccessRef = ptr::null_mut();
        // SAFETY: `label.0` and `empty_arr.0` are valid CF references; `access_raw` receives a
        // retained `SecAccessRef` on `errSecSuccess`.
        let access_status = unsafe {
            SecAccessCreate(
                label.0.cast_const(),
                empty_arr.0.cast_const(),
                &mut access_raw,
            )
        };
        let access = if access_status == ERR_SEC_SUCCESS && !access_raw.is_null() {
            let owned = OwnedCfRef(access_raw);
            let mut acl_list_raw: CfArrayRef = ptr::null();
            // SAFETY: `owned.0` is a valid `SecAccessRef`; `acl_list_raw` receives a retained
            // `CFArrayRef` of `SecACLRef` entries on `errSecSuccess`.
            if unsafe { SecAccessCopyACLList(owned.0, &mut acl_list_raw) } == ERR_SEC_SUCCESS
                && !acl_list_raw.is_null()
            {
                let acl_list = OwnedCfRef(acl_list_raw.cast_mut());
                // SAFETY: `acl_list.0` is a valid `CFArrayRef`.
                let count = unsafe { CFArrayGetCount(acl_list.0.cast_const()) };
                for idx in 0..count {
                    // SAFETY: `idx` is in `0..count`; returned `SecACLRef` is owned by `acl_list`.
                    let acl = unsafe { CFArrayGetValueAtIndex(acl_list.0.cast_const(), idx) };
                    if !acl.is_null() {
                        // SAFETY: Setting `application_list = NULL` with prompt selector 0 grants
                        // non-prompting access to this throwaway file keychain item.
                        let _ = unsafe {
                            SecACLSetContents(acl.cast_mut(), ptr::null(), label.0.cast_const(), 0)
                        };
                    }
                }
            }
            Some(owned)
        } else {
            None
        };

        let mut attrs = [
            SecKeychainAttribute {
                tag: K_SEC_SERVICE_ITEM_ATTR,
                length: svc_len,
                data: service.as_ptr().cast_mut().cast::<c_void>(),
            },
            SecKeychainAttribute {
                tag: K_SEC_ACCOUNT_ITEM_ATTR,
                length: acct_len,
                data: account.as_ptr().cast_mut().cast::<c_void>(),
            },
        ];
        let mut attr_list = SecKeychainAttributeList {
            count: attrs.len() as u32,
            attr: attrs.as_mut_ptr(),
        };
        // SAFETY: `kc.0` is an open `SecKeychainRef`, `attr_list` points to live attribute slices,
        // `secret` is a live byte slice of length `pw_len`, and `access` (if present) is a valid
        // `SecAccessRef` alive across the call.
        let status = unsafe {
            SecKeychainItemCreateFromContent(
                K_SEC_GENERIC_PASSWORD_ITEM_CLASS,
                &mut attr_list,
                pw_len,
                secret.as_ptr().cast::<c_void>(),
                kc.0,
                access.as_ref().map_or(ptr::null_mut(), |a| a.0),
                ptr::null_mut(),
            )
        };
        if status == ERR_SEC_SUCCESS {
            return Ok(());
        }
        if status == ERR_SEC_DUPLICATE_ITEM {
            return Err(EncryptedSqliteError::Keystore(
                "throwaway keychain add failed: errSecDuplicateItem (-25299)".to_owned(),
            ));
        }
        Err(EncryptedSqliteError::Keystore(format!(
            "SecKeychainAddGenericPassword failed on throwaway keychain (OSStatus {status})"
        )))
    }

    pub(super) fn delete_generic_password(
        path: &Path,
        service: &str,
        account: &str,
    ) -> Result<(), EncryptedSqliteError> {
        let kc = open_file_keychain(path)?;
        let svc_len = u32::try_from(service.len()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig("service name exceeds u32 length".to_owned())
        })?;
        let acct_len = u32::try_from(account.len()).map_err(|_| {
            EncryptedSqliteError::InvalidConfig("account slot exceeds u32 length".to_owned())
        })?;

        let mut item_ref: SecKeychainItemRef = ptr::null_mut();
        // SAFETY: `kc.0` is a valid `SecKeychainRef`, `service`/`account` slices match their
        // lengths, and `item_ref` receives a retained `SecKeychainItemRef` on `errSecSuccess`.
        let status = unsafe {
            SecKeychainFindGenericPassword(
                kc.0.cast_const(),
                svc_len,
                service.as_ptr().cast::<c_char>(),
                acct_len,
                account.as_ptr().cast::<c_char>(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item_ref,
            )
        };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(());
        }
        if status != ERR_SEC_SUCCESS || item_ref.is_null() {
            return Err(EncryptedSqliteError::Keystore(format!(
                "SecKeychainFindGenericPassword (for delete) failed on throwaway keychain (OSStatus {status})"
            )));
        }
        let owned_item = OwnedCfRef(item_ref);
        // SAFETY: `owned_item.0` is a valid retained `SecKeychainItemRef` inside the throwaway
        // keychain.
        let del_status = unsafe { SecKeychainItemDelete(owned_item.0) };
        if del_status == ERR_SEC_SUCCESS || del_status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(EncryptedSqliteError::Keystore(format!(
                "SecKeychainItemDelete failed on throwaway keychain (OSStatus {del_status})"
            )))
        }
    }
}

/// Build a CTAP2 HID FIDO2 `hmac-secret` PRF authenticator on Linux or macOS when the `fido2`
/// crate feature is enabled.
///
/// Uses `privatebase_native::ctap::CtapPasskeyAuthenticator` backed by `ctap-hid-fido2`.
#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]
#[must_use]
pub fn fido2_prf_authenticator(
    origin: Option<String>,
    interaction: Arc<dyn privatebase_native::ctap::CtapUserInteraction>,
) -> Arc<dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator> {
    Arc::new(privatebase_native::ctap::CtapPasskeyAuthenticator::new(
        origin,
        interaction,
    ))
}

#[cfg(feature = "native-adapters")]
fn detect_keystore_backend_status() -> KeystoreBackendStatus {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        KeystoreBackendStatus::NativeHardware
    }
    #[cfg(target_os = "linux")]
    {
        let headless = std::env::var("ARXIPH_HEADLESS").ok();
        let dbus_addr = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
        classify_linux_secret_service(
            dbus_addr.as_deref(),
            runtime_dir.as_deref(),
            headless.as_deref(),
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        KeystoreBackendStatus::HeadlessPasswordOnly
    }
}

/// Extract a filesystem Unix socket path from a D-Bus address such as
/// `unix:path=/run/user/1000/bus` or `unix:path=/tmp/dbus-1,guid=abc`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn extract_dbus_unix_path(address: &str) -> Option<&str> {
    for entry in address.split(';') {
        let Some(rest) = entry.trim().strip_prefix("unix:") else {
            continue;
        };
        for param in rest.split(',') {
            if let Some(path) = param.strip_prefix("path=")
                && !path.is_empty()
            {
                return Some(path);
            }
        }
    }
    None
}

/// Well-known D-Bus name for the freedesktop.org Secret Service daemon (`G20`).
#[cfg(any(target_os = "linux", test))]
const SECRET_SERVICE_BUS_NAME: &str = "org.freedesktop.secrets";

/// Socket timeout used for the non-blocking D-Bus Secret Service ownership probe.
#[cfg(all(unix, any(target_os = "linux", test)))]
const DBUS_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

/// Probe a D-Bus session bus Unix socket by completing SASL `EXTERNAL` authentication, sending
/// `org.freedesktop.DBus.Hello`, and querying
/// `org.freedesktop.DBus.NameHasOwner("org.freedesktop.secrets")`.
///
/// Returns `true` only when a live D-Bus daemon answers `NameHasOwner("org.freedesktop.secrets") == true`.
/// Any I/O error, timeout, auth rejection, or unowned service degrades cleanly to `false`.
#[cfg(all(unix, any(target_os = "linux", test)))]
fn probe_dbus_secret_service_owner(path: &Path) -> bool {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    if !path.exists() {
        return false;
    }

    let Ok(stream) = UnixStream::connect(path) else {
        return false;
    };
    if stream.set_read_timeout(Some(DBUS_PROBE_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(DBUS_PROBE_TIMEOUT)).is_err()
    {
        return false;
    }

    let uid_ascii = current_unix_uid_string();
    let uid_hex = encode_ascii_hex(uid_ascii.as_bytes());
    let auth_line = format!("\0AUTH EXTERNAL {uid_hex}\r\n");

    let Ok(mut writer) = stream.try_clone() else {
        return false;
    };
    let mut reader = BufReader::new(stream);

    if writer.write_all(auth_line.as_bytes()).is_err() || writer.flush().is_err() {
        return false;
    }

    let mut auth_resp = String::new();
    if reader.read_line(&mut auth_resp).is_err() || !auth_resp.starts_with("OK ") {
        return false;
    }

    if writer.write_all(b"BEGIN\r\n").is_err() || writer.flush().is_err() {
        return false;
    }

    // Serial 1: org.freedesktop.DBus.Hello() -> must succeed before method calls.
    let hello = encode_dbus_method_call(
        1,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        "org.freedesktop.DBus",
        None,
    );
    if writer.write_all(&hello).is_err() || writer.flush().is_err() {
        return false;
    }
    if read_dbus_reply_for_serial(&mut reader, 1).is_none() {
        return false;
    }

    // Serial 2: org.freedesktop.DBus.NameHasOwner("org.freedesktop.secrets") -> boolean (u32).
    let name_has_owner = encode_dbus_method_call(
        2,
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameHasOwner",
        "org.freedesktop.DBus",
        Some(SECRET_SERVICE_BUS_NAME),
    );
    if writer.write_all(&name_has_owner).is_err() || writer.flush().is_err() {
        return false;
    }
    let Some((msg_type, body)) = read_dbus_reply_for_serial(&mut reader, 2) else {
        return false;
    };
    // D-Bus message type 2 = METHOD_RETURN; boolean body is a 4-byte uint32 (0 = false, 1 = true).
    if msg_type != 2 || body.len() < 4 {
        return false;
    }
    let owned = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    owned == 1
}

#[cfg(all(not(unix), test))]
fn probe_dbus_secret_service_owner(_path: &Path) -> bool {
    false
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn current_unix_uid_string() -> String {
    #[cfg(feature = "ipc")]
    {
        nix::unistd::geteuid().as_raw().to_string()
    }
    #[cfg(not(feature = "ipc"))]
    {
        // Safe fallback when `ipc` (and thus `nix`) is disabled: read `$UID` or `/proc/self/status`
        // (zero `unsafe`).
        if let Ok(uid) = std::env::var("UID") {
            let trimmed = uid.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return trimmed.to_owned();
            }
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:")
                    && let Some(euid) = rest.split_whitespace().nth(1)
                {
                    return euid.to_owned();
                }
            }
        }
        "1000".to_owned()
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn encode_ascii_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn align_up(buf: &mut Vec<u8>, alignment: usize) {
    let rem = buf.len() % alignment;
    if rem != 0 {
        buf.resize(buf.len() + (alignment - rem), 0);
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn push_dbus_header_string(fields: &mut Vec<u8>, field_code: u8, sig_byte: u8, value: &str) {
    align_up(fields, 8);
    fields.push(field_code);
    fields.push(1);
    fields.push(sig_byte);
    fields.push(0);
    align_up(fields, 4);
    fields.extend_from_slice(&(value.len() as u32).to_le_bytes());
    fields.extend_from_slice(value.as_bytes());
    fields.push(0);
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn push_dbus_header_signature(fields: &mut Vec<u8>, sig: &str) {
    align_up(fields, 8);
    fields.push(8); // FIELD_SIGNATURE
    fields.push(1);
    fields.push(b'g');
    fields.push(0);
    fields.push(sig.len() as u8);
    fields.extend_from_slice(sig.as_bytes());
    fields.push(0);
}

/// Encode a minimal little-endian D-Bus v1 `METHOD_CALL` message with optional single string arg.
#[cfg(all(unix, any(target_os = "linux", test)))]
fn encode_dbus_method_call(
    serial: u32,
    path: &str,
    interface: &str,
    member: &str,
    destination: &str,
    string_arg: Option<&str>,
) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(arg) = string_arg {
        body.extend_from_slice(&(arg.len() as u32).to_le_bytes());
        body.extend_from_slice(arg.as_bytes());
        body.push(0);
    }

    let mut fields = Vec::new();
    push_dbus_header_string(&mut fields, 1, b'o', path); // PATH
    push_dbus_header_string(&mut fields, 2, b's', interface); // INTERFACE
    push_dbus_header_string(&mut fields, 3, b's', member); // MEMBER
    push_dbus_header_string(&mut fields, 6, b's', destination); // DESTINATION
    if string_arg.is_some() {
        push_dbus_header_signature(&mut fields, "s");
    }

    let mut msg = Vec::with_capacity(16 + fields.len() + 8 + body.len());
    msg.push(b'l'); // Little-endian
    msg.push(1); // METHOD_CALL
    msg.push(0); // Flags
    msg.push(1); // Protocol version 1
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    align_up(&mut msg, 8);
    msg.extend_from_slice(&body);
    msg
}

/// Read D-Bus messages until a reply (`METHOD_RETURN` = 2 or `ERROR` = 3) matching `expected_reply_serial`
/// arrives, skipping interleaved signals (e.g. `NameAcquired`). Bounded to 8 messages and 64 KiB.
#[cfg(all(unix, any(target_os = "linux", test)))]
fn read_dbus_reply_for_serial<R: std::io::Read>(
    reader: &mut R,
    expected_reply_serial: u32,
) -> Option<(u8, Vec<u8>)> {
    const MAX_MESSAGES: usize = 8;
    const MAX_MSG_BYTES: usize = 64 * 1024;

    for _ in 0..MAX_MESSAGES {
        let mut fixed = [0u8; 16];
        reader.read_exact(&mut fixed).ok()?;
        let little_endian = match fixed[0] {
            b'l' => true,
            b'B' => false,
            _ => return None,
        };
        let msg_type = fixed[1];
        let read_u32 = |slice: &[u8]| -> u32 {
            let arr = [slice[0], slice[1], slice[2], slice[3]];
            if little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        };
        let body_len = read_u32(&fixed[4..8]) as usize;
        let fields_len = read_u32(&fixed[12..16]) as usize;
        if body_len > MAX_MSG_BYTES || fields_len > MAX_MSG_BYTES {
            return None;
        }
        let padded_fields_len = (fields_len + 7) & !7;
        let mut fields_buf = vec![0u8; padded_fields_len];
        reader.read_exact(&mut fields_buf).ok()?;
        let mut body = vec![0u8; body_len];
        reader.read_exact(&mut body).ok()?;

        if (msg_type == 2 || msg_type == 3)
            && parse_dbus_reply_serial(&fields_buf[..fields_len], little_endian)
                == Some(expected_reply_serial)
        {
            return Some((msg_type, body));
        }
    }
    None
}

/// Extract header field 5 (`REPLY_SERIAL`: variant signature `u`, uint32) from D-Bus header fields.
#[cfg(all(unix, any(target_os = "linux", test)))]
fn parse_dbus_reply_serial(fields: &[u8], little_endian: bool) -> Option<u32> {
    let mut pos = 0usize;
    while pos < fields.len() {
        pos = (pos + 7) & !7;
        if pos + 2 > fields.len() {
            break;
        }
        let code = fields[pos];
        let sig_len = fields[pos + 1] as usize;
        let sig_start = pos + 2;
        let sig_end = sig_start.checked_add(sig_len)?;
        if sig_end >= fields.len() {
            break;
        }
        let sig = &fields[sig_start..sig_end];
        pos = sig_end + 1; // skip NUL terminator of signature

        match sig {
            b"u" => {
                pos = (pos + 3) & !3;
                if pos + 4 > fields.len() {
                    break;
                }
                let arr = [
                    fields[pos],
                    fields[pos + 1],
                    fields[pos + 2],
                    fields[pos + 3],
                ];
                let val = if little_endian {
                    u32::from_le_bytes(arr)
                } else {
                    u32::from_be_bytes(arr)
                };
                if code == 5 {
                    return Some(val);
                }
                pos += 4;
            }
            b"s" | b"o" => {
                pos = (pos + 3) & !3;
                if pos + 4 > fields.len() {
                    break;
                }
                let arr = [
                    fields[pos],
                    fields[pos + 1],
                    fields[pos + 2],
                    fields[pos + 3],
                ];
                let str_len = if little_endian {
                    u32::from_le_bytes(arr)
                } else {
                    u32::from_be_bytes(arr)
                } as usize;
                pos = pos.checked_add(4)?.checked_add(str_len)?.checked_add(1)?;
            }
            b"g" => {
                if pos >= fields.len() {
                    break;
                }
                let g_len = fields[pos] as usize;
                pos = pos.checked_add(1)?.checked_add(g_len)?.checked_add(1)?;
            }
            _ => return None,
        }
    }
    None
}

/// Pure, non-panicking Linux D-Bus Secret Service availability classifier (`G20`).
///
/// Degrades cleanly to [`KeystoreBackendStatus::HeadlessPasswordOnly`] whenever:
/// - `ARXIPH_HEADLESS` is truthy (`1`, `true`, `yes`),
/// - `DBUS_SESSION_BUS_ADDRESS` is unset/empty and `$XDG_RUNTIME_DIR/bus` has no active
///   `org.freedesktop.secrets` owner, or
/// - `DBUS_SESSION_BUS_ADDRESS` points to a missing, unreachable, or non-Secret-Service socket.
#[cfg(any(target_os = "linux", test))]
#[must_use]
pub(crate) fn classify_linux_secret_service(
    dbus_addr: Option<&str>,
    xdg_runtime_dir: Option<&Path>,
    headless_override: Option<&str>,
) -> KeystoreBackendStatus {
    if let Some(flag) = headless_override {
        let norm = flag.trim().to_ascii_lowercase();
        if matches!(norm.as_str(), "1" | "true" | "yes") {
            return KeystoreBackendStatus::HeadlessPasswordOnly;
        }
    }

    if let Some(raw) = dbus_addr.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(socket_path) = extract_dbus_unix_path(raw) {
            return if probe_dbus_secret_service_owner(Path::new(socket_path)) {
                KeystoreBackendStatus::LinuxSecretService
            } else {
                KeystoreBackendStatus::HeadlessPasswordOnly
            };
        }
        return KeystoreBackendStatus::HeadlessPasswordOnly;
    }

    if let Some(runtime_dir) = xdg_runtime_dir {
        let default_bus = runtime_dir.join("bus");
        if probe_dbus_secret_service_owner(&default_bus) {
            return KeystoreBackendStatus::LinuxSecretService;
        }
    }

    KeystoreBackendStatus::HeadlessPasswordOnly
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_target_profile_maps_to_expected_privatebase_costs() {
        assert_eq!(
            KdfTargetProfile::DesktopStandard.to_privatebase(),
            KdfProfile::Standard
        );
        assert_eq!(
            KdfTargetProfile::MobileLowMemory.to_privatebase(),
            KdfProfile::MobileLowMemory
        );
        assert_eq!(KdfProfile::Standard.cost().memory_kib, 65_536);
        assert_eq!(KdfProfile::Standard.cost().time_cost, 3);
        assert_eq!(KdfProfile::Standard.cost().parallelism, 1);

        assert_eq!(KdfProfile::MobileLowMemory.cost().memory_kib, 19_456);
        assert_eq!(KdfProfile::MobileLowMemory.cost().time_cost, 4);
        assert_eq!(KdfProfile::MobileLowMemory.cost().parallelism, 1);

        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        assert_eq!(
            KdfTargetProfile::platform_default(),
            KdfTargetProfile::DesktopStandard
        );
    }

    #[test]
    fn parse_keystore_selection_handles_memory_throwaway_and_default() {
        assert_eq!(parse_keystore_selection(None), KeystoreSelection::OsDefault);
        assert_eq!(
            parse_keystore_selection(Some("")),
            KeystoreSelection::OsDefault
        );
        assert_eq!(
            parse_keystore_selection(Some("os")),
            KeystoreSelection::OsDefault
        );
        assert_eq!(
            parse_keystore_selection(Some("memory")),
            KeystoreSelection::Memory
        );
        assert_eq!(
            parse_keystore_selection(Some("IN-MEMORY")),
            KeystoreSelection::Memory
        );
        assert_eq!(
            parse_keystore_selection(Some("throwaway:/tmp/arxiph-test.keychain-db")),
            KeystoreSelection::ThrowawayFile(PathBuf::from("/tmp/arxiph-test.keychain-db"))
        );
        assert_eq!(
            parse_keystore_selection(Some("throwaway:")),
            KeystoreSelection::OsDefault
        );
    }

    #[test]
    fn linux_secret_service_classifier_degrades_cleanly_when_headless() {
        assert_eq!(
            classify_linux_secret_service(None, None, None),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        assert_eq!(
            classify_linux_secret_service(Some(""), None, None),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        assert_eq!(
            classify_linux_secret_service(
                Some("unix:path=/nonexistent/arxiph/dbus/bus,guid=1234"),
                None,
                None
            ),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        assert_eq!(
            classify_linux_secret_service(Some("unix:abstract=/tmp/dbus-test"), None, Some("1")),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        assert_eq!(
            classify_linux_secret_service(Some("unix:abstract=/tmp/dbus-test"), None, None),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
    }

    #[cfg(unix)]
    fn encode_test_dbus_reply(reply_serial: u32, body: &[u8]) -> Vec<u8> {
        let mut fields = vec![5, 1, b'u', 0]; // FIELD_REPLY_SERIAL
        align_up(&mut fields, 4);
        fields.extend_from_slice(&reply_serial.to_le_bytes());

        let mut msg = Vec::with_capacity(16 + fields.len() + 8 + body.len());
        msg.push(b'l');
        msg.push(2); // METHOD_RETURN
        msg.push(0);
        msg.push(1);
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&(reply_serial + 100).to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        align_up(&mut msg, 8);
        msg.extend_from_slice(body);
        msg
    }

    #[cfg(unix)]
    fn spawn_mock_dbus_server(
        bus_path: &Path,
        secret_service_owned: bool,
    ) -> std::thread::JoinHandle<()> {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;

        let listener = UnixListener::bind(bus_path).expect("bind mock dbus unix socket");
        std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let Ok(mut writer) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(stream);

            let mut auth_line = String::new();
            if reader.read_line(&mut auth_line).is_err() {
                return;
            }
            let _ = writer.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n");
            let _ = writer.flush();

            let mut begin_line = String::new();
            if reader.read_line(&mut begin_line).is_err() {
                return;
            }

            // Read 2 incoming D-Bus method calls (Hello = 1, NameHasOwner = 2) and reply.
            for expected_serial in [1u32, 2u32] {
                let mut fixed = [0u8; 16];
                if reader.read_exact(&mut fixed).is_err() {
                    return;
                }
                let body_len =
                    u32::from_le_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]) as usize;
                let fields_len =
                    u32::from_le_bytes([fixed[12], fixed[13], fixed[14], fixed[15]]) as usize;
                let padded_fields = (fields_len + 7) & !7;
                let mut discard = vec![0u8; padded_fields + body_len];
                if reader.read_exact(&mut discard).is_err() {
                    return;
                }
                let reply = if expected_serial == 1 {
                    let name = b":1.42";
                    let mut body = Vec::new();
                    body.extend_from_slice(&(name.len() as u32).to_le_bytes());
                    body.extend_from_slice(name);
                    body.push(0);
                    encode_test_dbus_reply(1, &body)
                } else {
                    let val: u32 = u32::from(secret_service_owned);
                    encode_test_dbus_reply(2, &val.to_le_bytes())
                };
                let _ = writer.write_all(&reply);
                let _ = writer.flush();
            }
        })
    }

    #[cfg(unix)]
    #[test]
    fn linux_secret_service_classifier_verifies_dbus_owner_not_just_socket_connect() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");

        // Plain non-D-Bus Unix socket must degrade to HeadlessPasswordOnly (G20).
        let dummy_bus = dir.path().join("dummy-bus");
        let _dummy_listener = UnixListener::bind(&dummy_bus).expect("bind dummy socket");
        let dummy_addr = format!("unix:path={}", dummy_bus.display());
        assert_eq!(
            classify_linux_secret_service(Some(&dummy_addr), None, None),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );

        // Live D-Bus bus where org.freedesktop.secrets has an owner -> LinuxSecretService.
        let owned_bus = dir.path().join("bus-owned");
        let owned_handle = spawn_mock_dbus_server(&owned_bus, true);
        let owned_addr = format!("unix:path={},guid=deadbeef", owned_bus.display());
        assert_eq!(
            classify_linux_secret_service(Some(&owned_addr), None, None),
            KeystoreBackendStatus::LinuxSecretService
        );
        let _ = owned_handle.join();

        // Live D-Bus bus where org.freedesktop.secrets is NOT owned -> HeadlessPasswordOnly.
        let unowned_bus = dir.path().join("bus-unowned");
        let unowned_handle = spawn_mock_dbus_server(&unowned_bus, false);
        let unowned_addr = format!("unix:path={}", unowned_bus.display());
        assert_eq!(
            classify_linux_secret_service(Some(&unowned_addr), None, None),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        let _ = unowned_handle.join();

        // Headless override wins even if a bus exists.
        assert_eq!(
            classify_linux_secret_service(Some(&owned_addr), None, Some("true")),
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
    }

    #[test]
    fn extract_dbus_unix_path_parses_standard_formats() {
        assert_eq!(
            extract_dbus_unix_path("unix:path=/run/user/1000/bus"),
            Some("/run/user/1000/bus")
        );
        assert_eq!(
            extract_dbus_unix_path("unix:path=/tmp/dbus-42,guid=abcd;tcp:host=127.0.0.1"),
            Some("/tmp/dbus-42")
        );
        assert_eq!(extract_dbus_unix_path("unix:abstract=/tmp/dbus-42"), None);
        assert_eq!(extract_dbus_unix_path("autolaunch:"), None);
    }

    #[test]
    fn desktop_adapters_memory_mode_never_touches_os_keychain() {
        let bundle = desktop_adapters_for_selection(
            "com.basedatum.arxiph.vault",
            Some("TEAM123456.com.arxiph.shared".to_owned()),
            KeystoreSelection::Memory,
        );
        let dbg = format!("{bundle:?}");
        assert!(dbg.contains("DesktopAdapterBundle"));
        assert!(dbg.contains("keystore_status"));
        assert_eq!(
            bundle.keystore_status,
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        assert!(bundle.platform_key_store.is_none());
        assert_eq!(
            bundle.biometric.availability(),
            privatebase::BiometricAvailability::UnsupportedPlatform
        );
    }

    #[test]
    #[ignore = "touches real or throwaway OS keychain; run only with ARXIPH_KEYSTORE=throwaway:<path>"]
    fn desktop_adapters_throwaway_keychain_smoke() {
        assert!(
            is_throwaway_keychain_configured(),
            "refusing to touch host OS keychain without ARXIPH_KEYSTORE=throwaway:<path>"
        );
        let bundle = desktop_adapters("com.basedatum.arxiph.test", None);
        assert_eq!(
            bundle.keystore_status,
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        assert!(bundle.platform_key_store.is_none());
    }
}
