<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-UNLOCK

**Board task(s):** BP-16
**Contract:** `docs/contracts/wave-2.md` (Seam W2-S2)

## 1. Files Written
- `crates/basepass-platform/Cargo.toml` — Added `privatebase`, `privatebase-native`, `basepass-crypto`, `getrandom`, `subtle`, `zeroize`, optional `fido2` feature (`privatebase-native/fido2`), Unix `libc = "0.2.192"`, Windows `Win32_System_Diagnostics_Debug` feature on `windows-sys = "0.61.2"`, and test dev-dependencies (`base64`, `blake3`, `serde_json`), leaving Wave 1 IPC dependencies intact.
- `crates/basepass-platform/src/lib.rs` — Exposed `pub mod hardening`, `pub mod keychain`, `pub mod recovery`, and `pub mod unlock` while keeping Wave 1 `pub mod ipc`, `PlatformKind`, `PlatformError`, `current_platform`, `device_keys`, and `#![deny(unsafe_code)]` intact.
- `crates/basepass-platform/src/unlock/mod.rs` — Public re-export hub for Seam W2-S2 `unlock` API.
- `crates/basepass-platform/src/unlock/error.rs` — `UnlockError` enum and canonical Private Base / `DeviceKeysError` error-code mapping (`E7202`, `E7203`, `E7204`, `E7205`, `E7206`, `E2006`, `E2007`, fallback `PrivateBase { code, message }`) plus unit tests.
- `crates/basepass-platform/src/unlock/adapters.rs` — `KdfTargetProfile`, `KeystoreBackendStatus`, `DesktopAdapterBundle` (manual `Debug` + `Clone`), `desktop_adapters` delegating to `privatebase-native` with crash-free headless Linux Secret Service detection, optional `fido2_prf_authenticator` (`cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))`), plus unit tests.
- `crates/basepass-platform/src/unlock/controller.rs` — `PasskeySelfTestStatus` and `UnlockController` implementing all 9 frozen methods (master password KDF profiles, biometric configure/unlock, Passkey PRF enroll/unlock, M22 sole-factor refusal `E2007` on enroll and `remove_key_gate`, M22 90-day self-test schedule and live double-ceremony `run_passkey_self_test`), plus unit tests.
- `crates/basepass-platform/src/recovery/mod.rs` — `RecoveryKitArtifact` (redacted `Debug`, `zeroize_pdf_bytes` helper) and `RecoveryService` (`prepare_kit`, `confirm_kit`, `reset_lock_with_kit`, `remove_device_delayed`, `object_to_device_removal`), plus redaction unit tests.
- `crates/basepass-platform/src/hardening/mod.rs` — `ProcessHardeningReport` and `harden_current_process` (`RLIMIT_CORE=0` on desktop Unix, `PR_SET_DUMPABLE=0` on Linux, `PT_DENY_ATTACH` on macOS release builds, `SetErrorMode` on Windows, clean no-op notes on mobile/other targets), with locally scoped `#[allow(unsafe_code)]` and `// SAFETY:` comments, plus unit tests.
- `crates/basepass-platform/src/keychain/mod.rs` — `APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX = "io.basepass.shared"`, `configure_apple_keychain_group`, and `current_apple_keychain_sharing` wrapping Private Base's `KeychainAccessGroup` / `configure_apple_keychain_sharing`, plus validation unit tests.
- `crates/basepass-platform/tests/unlock_multi_method.rs` — Hermetic end-to-end integration test suite covering master password profiles, mocked/unsupported biometric providers, Passkey PRF enrollment/unlock, M22 `E2006`/`E2007` rejections, 90-day self-test schedule & live self-test, Recovery Kit prepare/confirm/offline lock reset, delayed removal validation, desktop adapters, process hardening, and keychain validation.

## 2. Public API Exposed
- `basepass_platform::unlock`:
  - `pub enum UnlockError { WrongMasterPassword, RateLimited { retry_after_secs: u64 }, BiometricUnavailable(String), BiometricFailed, PasskeyPrfMismatch, PasskeySoleFactorForbidden, MethodNotConfigured, HeadlessSecretServiceUnavailable, PrivateBase { code: u32, message: String } }`
    - `UnlockError::from_privatebase(err: privatebase::Error) -> Self`
    - `UnlockError::from_device_keys(err: device_keys::DeviceKeysError) -> Self`
    - `UnlockError::privatebase_code(&self) -> Option<u32>`
  - `pub enum KdfTargetProfile { DesktopStandard, MobileLowMemory }`
    - `KdfTargetProfile::platform_default() -> Self`
    - `KdfTargetProfile::to_privatebase(self) -> privatebase::KdfProfile`
  - `pub enum KeystoreBackendStatus { NativeHardware, LinuxSecretService, HeadlessPasswordOnly }`
  - `pub struct DesktopAdapterBundle { pub biometric: Arc<dyn privatebase::BiometricProvider>, pub platform_key_store: Option<Arc<dyn privatebase::PlatformKeyStore>>, pub keystore_status: KeystoreBackendStatus }` (`Clone`, manual `Debug`)
  - `pub fn desktop_adapters(service: &str, apple_access_group: Option<String>) -> DesktopAdapterBundle`
  - `#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))] pub fn fido2_prf_authenticator(origin: Option<String>, interaction: Arc<dyn privatebase_native::ctap::CtapUserInteraction>) -> Arc<dyn privatebase::PasskeyAuthenticator>` *(added required `dyn` keyword for Rust 2024 since `CtapUserInteraction` is a trait)*
  - `pub struct PasskeySelfTestStatus { pub last_tested_unix_secs: Option<u64>, pub next_due_unix_secs: u64, pub is_due: bool }`
  - `pub struct UnlockController`:
    - `configure_master_password(pb: &PrivateBase, password: &SecretString, profile: KdfTargetProfile) -> Result<(), UnlockError>`
    - `unlock_with_password(pb: &PrivateBase, password: &SecretString) -> Result<LockStateEvent, UnlockError>`
    - `configure_biometric(pb: &PrivateBase, current_password: &SecretString, prompt: &BiometricPromptOptions, provider: &dyn BiometricProvider) -> Result<(), UnlockError>`
    - `unlock_with_biometric(pb: &PrivateBase, prompt: &BiometricPromptOptions, provider: &dyn BiometricProvider) -> Result<LockStateEvent, UnlockError>`
    - `enroll_passkey_prf(pb: &PrivateBase, gate: &PasskeyPrfKeyGate, current_password: Option<&SecretString>) -> Result<KeyGateSummary, UnlockError>`
    - `unlock_with_passkey_prf(pb: &PrivateBase, gate: &PasskeyPrfKeyGate) -> Result<LockStateEvent, UnlockError>`
    - `remove_key_gate(pb: &PrivateBase, gate_id: &str, gate: Option<&dyn KeyGate>) -> Result<(), UnlockError>`
    - `passkey_self_test_status(last_tested_unix_secs: Option<u64>, now_unix_secs: u64) -> PasskeySelfTestStatus`
    - `run_passkey_self_test(gate: &PasskeyPrfKeyGate, expected_credential_id: &[u8]) -> Result<(), UnlockError>`
- `basepass_platform::recovery`:
  - `pub struct RecoveryKitArtifact { pub fingerprint: String, pub created_at_unix_secs: u64, pub confirmation_positions: [u8; 3], pub words: SecretString, pub qr_text: SecretString, pub pdf_bytes: Vec<u8> }` (`Clone`, redacted `Debug`, `zeroize_pdf_bytes(&mut self)`)
  - `pub struct RecoveryService`:
    - `prepare_kit(pb: &PrivateBase) -> Result<(RecoveryKit, RecoveryKitArtifact), UnlockError>`
    - `confirm_kit(pb: &PrivateBase, kit: &RecoveryKit, answers: &[(u8, &str)]) -> Result<(), UnlockError>`
    - `reset_lock_with_kit(pb: &PrivateBase, kit_words: &SecretString) -> Result<(), UnlockError>`
    - `remove_device_delayed(pb: &PrivateBase, device_id_hex: &str, authorizing_kit: Option<&SecretString>) -> Result<DeviceRemovalOutcome, UnlockError>`
    - `object_to_device_removal(pb: &PrivateBase, request_id_hex: &str) -> Result<(), UnlockError>`
- `basepass_platform::hardening`:
  - `pub struct ProcessHardeningReport { pub core_dumps_disabled: bool, pub ptrace_denied: bool, pub error_dialogs_suppressed: bool, pub notes: Vec<&'static str> }`
  - `pub fn harden_current_process() -> ProcessHardeningReport`
- `basepass_platform::keychain`:
  - `pub const APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX: &str = "io.basepass.shared";`
  - `pub fn configure_apple_keychain_group(access_group: &str, role: KeychainSharingRole) -> Result<(), UnlockError>`
  - `pub fn current_apple_keychain_sharing() -> Option<AppleKeychainSharing>`

## 3. Dependencies (with Exact Versions)
- `basepass-crypto.workspace = true` — `SecretString`, `ExposeSecret`, `REDACTED`, `secret_string`.
- `basepass-ipc.workspace = true` — Wave 1 IPC (unchanged).
- `device-keys.workspace = true` (Private Base rev `3e12d06799c0dc15796041d88f084756082569e8`) — `DeviceKeysError`, `device_keys::passkey_factor::DEFAULT_RECOVERY_TEST_INTERVAL_SECS`.
- `privatebase.workspace = true` (Private Base rev `3e12d06799c0dc15796041d88f084756082569e8`) — `PrivateBase`, `KdfProfile`, `LockStateEvent`, `KeyGate`, `KeyGateKind`, `KeyGateSummary`, `PasskeyPrfKeyGate`, `BiometricProvider`, `BiometricPromptOptions`, `PlatformKeyStore`, `RecoveryKit`, `DeviceRemovalOutcome`, `KeychainAccessGroup`, `KeychainSharingRole`, `AppleKeychainSharing`, `configure_apple_keychain_sharing`, `error_code`, `error_codes`, `sync_engine::app_lock::passkey_gate_wire`.
- `privatebase-native.workspace = true` (Private Base rev `3e12d06799c0dc15796041d88f084756082569e8`; optional feature `fido2` forwarded via `basepass-platform`'s `fido2` feature) — `NativeBiometricOptions`, `DEFAULT_BIOMETRIC_SERVICE`, `DEFAULT_WIN_KEY_PREFIX`, `default_biometric_provider`, `default_platform_key_store`, `ctap::{CtapPasskeyAuthenticator, CtapUserInteraction}` (feature `fido2`, Linux/macOS).
- `getrandom.workspace = true` (`"0.4.4"`) — fresh CSPRNG 32-byte salt nonce for live M22 passkey self-tests.
- `subtle.workspace = true` (`"2.6.1"`) — constant-time comparison of double-ceremony derived secrets in `run_passkey_self_test`.
- `zeroize.workspace = true` (`"1.9.2"`) — explicit zeroization of `RecoveryKitArtifact::pdf_bytes`.
- `thiserror.workspace = true` (`"2.0.21"`), `tokio.workspace = true` (`"1.54.2"`), `uuid.workspace = true` (`"1.29.3"`), `interprocess = { version = "2.4.11", features = ["tokio"] }` — Wave 1 workspace/IPC dependencies.
- `libc = "0.2.192"` (`#[cfg(unix)]`) — `setrlimit`/`getrlimit`/`RLIMIT_CORE`, Linux `prctl`/`PR_SET_DUMPABLE`, macOS `ptrace`/`PT_DENY_ATTACH`.
- `nix = { version = "0.32.0", features = ["socket", "user"] }` (`#[cfg(unix)]`), `dirs = "7.0.0"` (`#[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]`) — Wave 1 IPC dependencies.
- `windows-sys = { version = "0.61.2", features = [..., "Win32_System_Diagnostics_Debug"] }` (`#[cfg(windows)]`) — added `Win32_System_Diagnostics_Debug` for `SetErrorMode`, `SEM_FAILCRITICALERRORS`, `SEM_NOGPFAULTERRORBOX`, `SEM_NOOPENFILEERRORBOX`.
- `widestring = "1.2.1"` (`#[cfg(windows)]`) — Wave 1 IPC dependency.
- Dev-dependencies: `base64.workspace = true` (`"0.23.1"`), `blake3.workspace = true` (`"1.8.9"`), `serde_json.workspace = true` (`"1.0.157"`), `tempfile = "3.27.0"`.
- Note: Did not add `oo7 = "0.6.0"` because it is absent from the local Cargo cache and Contract §5.3 explicitly makes it optional when crash-free Linux D-Bus Secret Service probing + `UnsupportedBiometricProvider` / `HeadlessPasswordOnly` degradation is handled directly.

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - Private Base `3e12d06799c0dc15796041d88f084756082569e8` via `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>`:
    - `crates/privatebase/Cargo.toml`
    - `crates/privatebase/src/lib.rs`
    - `crates/privatebase/src/secrets_lock.rs`
    - `crates/privatebase/src/kdf_profile.rs`
    - `crates/privatebase/src/recovery.rs`
    - `crates/privatebase/src/recovery/approval.rs`
    - `crates/privatebase/src/diagnostics.rs`
    - `crates/privatebase/src/params.rs`
    - `crates/privatebase/tests/vault_lock_support/lifecycle_tests.rs` & `mod.rs`
    - `crates/privatebase-native/Cargo.toml`
    - `crates/privatebase-native/src/lib.rs`
    - `crates/privatebase-native/src/apple/mod.rs` & `platform_key.rs`
    - `crates/privatebase-native/src/windows/mod.rs` & `hello.rs`
    - `crates/privatebase-native/src/ctap/mod.rs`, `interaction.rs`, `device.rs`
    - `crates/privatebase-native/src/provision.rs`
    - `crates/privatebase-native/tests/engine_gate.rs`
    - `crates/device-keys/src/key_gate.rs`
    - `crates/device-keys/src/biometric.rs` & `biometric/test_provider.rs`
    - `crates/device-keys/src/kdf_profile.rs`
    - `crates/device-keys/src/error.rs`
    - `crates/device-keys/src/unlock_envelope.rs`
    - `crates/device-keys/src/passkey_factor.rs` & `passkey_factor/recovery_test.rs`
    - `crates/sync-engine/src/lib.rs`, `error.rs`, `error_catalogue.rs`, `quickstart.rs`
    - `crates/sync-engine/src/app_lock/mod.rs`, `controller.rs`, `gate.rs`, `passkey_gate.rs`, `passkey_gate_wire.rs`
    - `crates/sync-engine/src/account_recovery/kit.rs`, `runtime_ops.rs`, `types.rs`
    - `crates/encrypted-sqlite/src/keystore.rs`, `keychain_sharing.rs`
  - Third-party crates verified in `~/.cargo/registry/src`:
    - `libc-0.2.192/src/unix/mod.rs`, `unix/bsd/mod.rs`, `unix/bsd/apple/mod.rs`, `unix/linux_like/linux_l4re_shared.rs`, `unix/linux_like/linux/{gnu,musl}/mod.rs` (`rlimit`, `RLIMIT_CORE`, `setrlimit`, `getrlimit`, `PR_SET_DUMPABLE`, `prctl`, `PT_DENY_ATTACH`, `ptrace`).
    - `windows-sys-0.61.2/Cargo.toml` & `src/Windows/Win32/System/Diagnostics/Debug/mod.rs` (`SetErrorMode`, `SEM_FAILCRITICALERRORS`, `SEM_NOGPFAULTERRORBOX`, `SEM_NOOPENFILEERRORBOX`, feature `Win32_System_Diagnostics_Debug`).
  - Workspace Wave 1 crates verified from source:
    - `crates/basepass-crypto/src/lib.rs`, `crates/basepass-crypto/src/secret.rs`
    - `crates/basepass-platform/Cargo.toml`, `src/lib.rs`, `src/ipc/mod.rs`, `src/ipc/peer.rs`
- **Assumed / unverified:** None. All Private Base, `privatebase-native`, `device-keys`, `libc`, `windows-sys`, and Wave 1 symbols were read directly from source.

## 5. Tests Written
- Unit tests in `crates/basepass-platform/src/unlock/error.rs`:
  - `maps_canonical_privatebase_and_device_keys_error_codes` — verifies `E7202`, `E7203` (including `retry_after_ms` ceiling rounding), `E7204`, `E7205`, `E7206`, `E2006`, `E2007`, `E7200`, and `HeadlessSecretServiceUnavailable`.
- Unit tests in `crates/basepass-platform/src/unlock/adapters.rs`:
  - `kdf_target_profile_maps_to_expected_privatebase_costs` — verifies 64 MiB (`65_536 KiB, t=3, p=1`) desktop and 19 MiB (`19_456 KiB, t=4, p=1`) mobile Argon2id profiles.
  - `linux_secret_service_classifier_degrades_cleanly_when_headless`, `linux_secret_service_classifier_detects_live_unix_socket`, `extract_dbus_unix_path_parses_standard_formats`, `desktop_adapters_returns_non_panicking_bundle_with_debug` — proves Done-When #3 (headless Linux without Secret Service degrades cleanly to `HeadlessPasswordOnly` without crashing).
- Unit tests in `crates/basepass-platform/src/unlock/controller.rs`:
  - `passkey_self_test_schedule_uses_90_day_interval` — verifies M22 90-day self-test boundary logic.
- Unit tests in `crates/basepass-platform/src/recovery/mod.rs`:
  - `recovery_kit_artifact_debug_redacts_all_secret_fields` — verifies `Debug` redacts `words`, `qr_text`, and `pdf_bytes` and `zeroize_pdf_bytes` clears buffer.
- Unit tests in `crates/basepass-platform/src/hardening/mod.rs`:
  - `harden_current_process_applies_platform_controls_cleanly` — verifies `RLIMIT_CORE=0` via `libc::getrlimit` on desktop Unix, `PR_SET_DUMPABLE` on Linux, debug-build skip note on macOS, `SetErrorMode` on Windows.
- Unit tests in `crates/basepass-platform/src/keychain/mod.rs`:
  - `canonical_suffix_matches_contract_literal`, `rejects_invalid_and_unexpanded_access_groups`, `non_apple_targets_report_unsupported_cleanly`.
- Integration tests in `crates/basepass-platform/tests/unlock_multi_method.rs`:
  - `master_password_desktop_and_mobile_profiles_lock_unlock_and_wrong_password` — proves Done-When #1 (master password desktop 64 MiB & mobile 19 MiB lock/unlock + `E7202` rejection).
  - `biometric_unlock_roundtrip_and_failure_modes` — proves Done-When #1 (mocked `TestBiometricProvider` and `UnsupportedBiometricProvider` lock/unlock + `E7204`/`E7205`).
  - `passkey_prf_enroll_unlock_and_m22_double_ceremony_rejection` — proves Done-When #1 & #2 (provision + enroll + lock/unlock + rejects non-reproducible and all-zero PRF with `E2006`).
  - `m22_forbids_passkey_as_sole_factor_on_enroll_and_removal` — proves Done-When #2 (refuses enrolling passkey as sole factor and refuses `remove_key_gate("password", None)` / removing final non-passkey gate with `E2007`).
  - `m22_passkey_90_day_self_test_schedule_and_live_verification` — proves M22 90-day self-test schedule and live double-ceremony verification (passing on reproducible authenticator, failing with `E2006`/`E7204`/`E7205` on broken/mismatched/unavailable authenticators).
  - `recovery_kit_prepare_confirm_redaction_and_offline_lock_reset` — proves Done-When #1 (24-word BIP-39 kit, `privatebase-kit:v1:` QR, `%PDF-` bytes, 3-word confirm, `Debug` redaction, offline `reset_lock_with_kit` preserving vault rows, delayed removal input validation).
  - `desktop_adapters_process_hardening_and_keychain_smoke` — proves Done-When #1 & #3 across desktop adapters, process hardening, and Apple Keychain validation.

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - Master Password KDF: 256-bit `Argon2id` (`KdfProfile::Standard` 64 MiB t=3 p=1 on desktop; `KdfProfile::MobileLowMemory` 19 MiB t=4 p=1 on mobile) inside Private Base's unlock envelope.
  - Symmetric envelope wrapping & local key derivation: 256-bit `XChaCha20-Poly1305` and 256-bit `BLAKE3` (`zeroize`) inside Private Base (`device-keys`, `sync-engine`, `privatebase-native`).
  - Account recovery root & factor keypairs: Private Base's hybrid PQ `sealed-envelope` (`X-Wing` + `ML-DSA-65 + Ed25519`) accessed via `PrivateBase::recovery()`.
- **Still classical (with reasons):**
  - Hardware FIDO2 / CTAP2 USB keys (`P-256`, `hmac-secret` via `privatebase-native`'s `ctap-hid-fido2`), macOS Secure Enclave (`P-256` ECIES via `MacSecureEnclaveBiometricProvider`), and Windows Hello TPM (`RSA`/`ECDSA` via `WindowsHelloBiometricProvider`) — mandated by OS hardware security modules and CTAP2 authenticators (per Contract §3.2; local derived wrapping keys and PRF outputs remain 256-bit symmetric).

## 7. Requests for Unowned Files
1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Update pinned Private Base dependencies to rev `3e12d06799c0dc15796041d88f084756082569e8` and add `privatebase-native` per Contract §5.1:
     ```toml
     privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     ```
   - Add `basepass-platform = { path = "crates/basepass-platform" }` to `[workspace.dependencies]` for Wave 2 consumers (`basepass-ffi`, `basepass-app`, `basepass-native-host`, `basepass-cli`).
2. **Integrator note on Seam W2-S2 Rust 2024 ergonomics:**
   - `basepass_platform::unlock::fido2_prf_authenticator` takes `interaction: Arc<dyn privatebase_native::ctap::CtapUserInteraction>` (Contract §7 omitted `dyn`, which is required in Rust 2024 because `CtapUserInteraction` is a trait).
   - `DesktopAdapterBundle` implements `fmt::Debug` manually (rather than `#[derive(Debug)]`) because `privatebase::BiometricProvider` and `privatebase::PlatformKeyStore` do not have `fmt::Debug` supertraits.
3. **Private Base production project coordinates (owner addendum):**
   - Verified `crates/basepass-platform` (lane `W2-UNLOCK`) contains zero placeholder `app_id`, publishable key, auth issuer, or secret key values, and makes zero calls to the Private Base control-plane API. Because `basepass-platform` only wraps local OS unlock adapters, Recovery Kit, process hardening, and Apple Keychain sharing, no project-level default constant is required in this crate; app/store/FFI/agent lanes hold the canonical production defaults (`app_id = 16b298ce987a15b1100107555f7a8ca2`, publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, issuer `https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2`, region `eu-central`).
