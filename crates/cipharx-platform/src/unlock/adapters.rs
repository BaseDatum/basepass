// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Argon2id KDF profiles, desktop OS biometric / platform-key adapters via `privatebase-native`,
//! optional CTAP2 FIDO2 `hmac-secret` PRF authenticator, and headless Linux detection.

use std::fmt;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
use std::sync::Arc;

use privatebase::{BiometricProvider, KdfProfile, PlatformKeyStore};
use privatebase_native::{
    DEFAULT_BIOMETRIC_SERVICE, DEFAULT_WIN_KEY_PREFIX, NativeBiometricOptions,
    default_biometric_provider, default_platform_key_store,
};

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

/// Construct desktop OS adapters via `privatebase-native`.
///
/// - **macOS:** Returns `MacSecureEnclaveBiometricProvider` (Touch ID, safe `security-framework`)
///   and `Some(ApplePlatformKeyStore)` (iCloud Keychain) with `KeystoreBackendStatus::NativeHardware`.
/// - **Windows:** Returns `WindowsHelloBiometricProvider` (TPM-attested `KeyCredentialManager`)
///   and `None` platform key store with `KeystoreBackendStatus::NativeHardware`.
/// - **Linux:** Returns `UnsupportedBiometricProvider` (no Linux fingerprint in v1) and probes
///   whether a D-Bus session bus is reachable without crashing or blocking; on headless Linux
///   without Secret Service, returns `KeystoreBackendStatus::HeadlessPasswordOnly`.
/// - **iOS / Android / other:** Returns `UnsupportedBiometricProvider`, `None`, and
///   `KeystoreBackendStatus::HeadlessPasswordOnly` (mobile hosts inject Swift/Kotlin adapters via
///   `cipharx-ffi`).
#[must_use]
pub fn desktop_adapters(service: &str, apple_access_group: Option<String>) -> DesktopAdapterBundle {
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

/// Build a CTAP2 HID FIDO2 `hmac-secret` PRF authenticator on Linux or macOS when the `fido2`
/// crate feature is enabled.
///
/// Uses `privatebase_native::ctap::CtapPasskeyAuthenticator` backed by `ctap-hid-fido2`.
#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]
#[must_use]
pub fn fido2_prf_authenticator(
    origin: Option<String>,
    interaction: Arc<dyn privatebase_native::ctap::CtapUserInteraction>,
) -> Arc<dyn privatebase::PasskeyAuthenticator> {
    Arc::new(privatebase_native::ctap::CtapPasskeyAuthenticator::new(
        origin,
        interaction,
    ))
}

fn detect_keystore_backend_status() -> KeystoreBackendStatus {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        KeystoreBackendStatus::NativeHardware
    }
    #[cfg(target_os = "linux")]
    {
        let headless = std::env::var("CIPHARX_HEADLESS").ok();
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

/// Probe whether a Unix domain socket at `path` exists and accepts a local connection without
/// panicking.
#[cfg(all(unix, any(target_os = "linux", test)))]
fn probe_unix_socket(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

#[cfg(all(not(unix), test))]
fn probe_unix_socket(_path: &Path) -> bool {
    false
}

/// Pure, non-panicking Linux D-Bus Secret Service availability classifier.
///
/// Degrades cleanly to [`KeystoreBackendStatus::HeadlessPasswordOnly`] whenever:
/// - `CIPHARX_HEADLESS` is truthy (`1`, `true`, `yes`),
/// - `DBUS_SESSION_BUS_ADDRESS` is unset/empty and `$XDG_RUNTIME_DIR/bus` is unreachable, or
/// - `DBUS_SESSION_BUS_ADDRESS` references a missing or unconnectable Unix socket.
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
            return if probe_unix_socket(Path::new(socket_path)) {
                KeystoreBackendStatus::LinuxSecretService
            } else {
                KeystoreBackendStatus::HeadlessPasswordOnly
            };
        }
        // Abstract Unix sockets (`unix:abstract=...`) or explicit D-Bus addresses cannot be
        // checked via `Path::exists`; accept abstract sockets only when non-empty.
        if raw.contains("unix:abstract=") {
            return KeystoreBackendStatus::LinuxSecretService;
        }
        return KeystoreBackendStatus::HeadlessPasswordOnly;
    }

    if let Some(runtime_dir) = xdg_runtime_dir {
        let default_bus = runtime_dir.join("bus");
        if probe_unix_socket(&default_bus) {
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
                Some("unix:path=/nonexistent/cipharx/dbus/bus,guid=1234"),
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
            KeystoreBackendStatus::LinuxSecretService
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_secret_service_classifier_detects_live_unix_socket() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let bus_path = dir.path().join("bus");
        let _listener = UnixListener::bind(&bus_path).expect("bind test unix socket");

        let addr = format!("unix:path={},guid=deadbeef", bus_path.display());
        assert_eq!(
            classify_linux_secret_service(Some(&addr), None, None),
            KeystoreBackendStatus::LinuxSecretService
        );
        assert_eq!(
            classify_linux_secret_service(None, Some(dir.path()), None),
            KeystoreBackendStatus::LinuxSecretService
        );
        assert_eq!(
            classify_linux_secret_service(Some(&addr), Some(dir.path()), Some("true")),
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
    fn desktop_adapters_returns_non_panicking_bundle_with_debug() {
        let bundle = desktop_adapters(
            "com.basedatum.cipharx.vault",
            Some("TEAM123456.com.basedatum.cipharx.shared".to_owned()),
        );
        let dbg = format!("{bundle:?}");
        assert!(dbg.contains("DesktopAdapterBundle"));
        assert!(dbg.contains("keystore_status"));

        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                bundle.keystore_status,
                KeystoreBackendStatus::NativeHardware
            );
            assert!(bundle.platform_key_store.is_some());
        }
        #[cfg(target_os = "windows")]
        {
            assert_eq!(
                bundle.keystore_status,
                KeystoreBackendStatus::NativeHardware
            );
            assert!(bundle.platform_key_store.is_none());
        }
        #[cfg(target_os = "linux")]
        {
            assert!(bundle.platform_key_store.is_none());
            assert_eq!(
                bundle.biometric.availability(),
                privatebase::BiometricAvailability::UnsupportedPlatform
            );
        }
    }
}
