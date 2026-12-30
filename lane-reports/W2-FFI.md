<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-FFI

**Board task(s):** BP-31 (T24 — Build Rune-free `basepass-ffi` UniFFI `0.31.0` facade)
**Contract:** `docs/contracts/wave-2.md` (Seam W2-S7)

## 1. Files Written
- `crates/basepass-ffi/Cargo.toml` — Rune-free `cdylib`/`staticlib`/`rlib` crate manifest, `basepass-bindgen` binary (`required-features = ["bindgen-cli"]`), `no-jni-onload` feature forwarding to `encrypted-sqlite/no-jni-onload`, Android-only `jni = "0.21.1"`, and pinned dependency versions.
- `crates/basepass-ffi/uniffi.toml` — UniFFI 0.31 Swift (`BasePassFFI` / `BasePassFFIFFI`) and Kotlin (`io.basepass.ffi`, `android = true`, `"FfiVaultHandle.close" = "shutdown"`) binding configuration.
- `crates/basepass-ffi/src/bin/basepass-bindgen.rs` — `uniffi::uniffi_bindgen_main()` CLI entrypoint for generating Swift and Kotlin bindings with pinned `uniffi = "0.31.0"`.
- `crates/basepass-ffi/src/lib.rs` — `#![deny(unsafe_code)]` crate root, `uniffi::setup_scaffolding!()`, module declarations, and Seam W2-S7 root re-exports.
- `crates/basepass-ffi/src/error.rs` — Compact `FfiError` enum (`Locked`, `InvalidCredentials`, `NotFound`, `Platform`, `Passkey`, `Internal` — using `detail` instead of `message`), `From<uniffi::UnexpectedUniFFICallbackError>`, Private Base error-code mapping (`7200`–`7206`, `2006`–`2009`), and unit tests.
- `crates/basepass-ffi/src/types.rs` — UniFFI records (`FfiCredentialMatch`, `FfiCredentialSecret`, `FfiTotpCode`, `FfiPasskeyCreateRequest`, `FfiPasskeyCreateResponse`, `FfiPasskeyAssertionRequest`, `FfiPasskeyAssertionResponse`) with custom redacted `Debug` on secret-bearing records (`[REDACTED]`) and unit tests.
- `crates/basepass-ffi/src/callbacks.rs` — Foreign-implemented `#[uniffi::export(callback_interface)]` traits: `FfiBiometricProvider`, `FfiPasskeyAuthenticator`, `FfiPlatformKeyStore`.
- `crates/basepass-ffi/src/config.rs` — Canonical BasePass Private Base client project defaults (`app_id`, public publishable key, `eu-central`/`production`, hosted auth issuer + JWKS URL), `FfiClientConfig`, `default_client_config()`, `resolve_client_config()`, `BASEPASS_PRIVATEBASE_*` env overrides, and unit tests.
- `crates/basepass-ffi/src/adapters.rs` — 100% safe-Rust adapters bridging `FfiBiometricProvider` -> `device_keys::BiometricProvider`, `FfiPasskeyAuthenticator` -> `privatebase::PasskeyAuthenticator`, and `FfiPlatformKeyStore` -> `privatebase::PlatformKeyStore`, process-wide platform key store registry, and unit tests.
- `crates/basepass-ffi/src/keychain.rs` — Top-level UniFFI exports (`basepass_ffi_version`, `configure_apple_keychain_sharing`, `register_platform_key_store`), `FfiKeychainSharingRole`, Section 8.2 Apple App Group / Keychain suffix constants, and unit tests.
- `crates/basepass-ffi/src/passkey.rs` — 100% safe-Rust WebAuthn / CTAP2 passkey ceremony engine (`VaultPasskeyStorageAdapter`, canonical W3C WebAuthn §5.8.1.1 `CollectedClientData`, `run_make_credential`, `run_get_assertion`) supporting PQ ML-DSA-65/44 and classical fallback, plus unit tests.
- `crates/basepass-ffi/src/vault.rs` — `FfiVaultHandle` UniFFI object (`async_runtime = "tokio"`) implementing all 12 frozen Seam W2-S7 methods (`open_mobile`, `is_locked`, `lock`, `configure_master_password_mobile`, `unlock_with_password`, `unlock_with_biometric`, `lookup_for_uri`, `reveal_credential`, `generate_totp`, `passkey_make_credential`, `passkey_get_assertion`, `close`) plus mobile biometric/passkey-PRF enrollment helpers (`configure_biometric_mobile`, `enroll_passkey_prf`, `unlock_with_passkey_prf`) and Rust-side `from_vault`/`vault_arc`.
- `crates/basepass-ffi/src/android_jni.rs` — Android-only (`#[cfg(target_os = "android")]`) `encrypted_sqlite::JNI_OnLoad` retention (gated by `not(feature = "no-jni-onload")`), `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit`, and `basepass_android_init_keystore` C-ABI hook with documented `// SAFETY:` invariants.
- `crates/basepass-ffi/tests/ffi_facade.rs` — Hermetic end-to-end integration test suite over `FfiVaultHandle` (19 MiB mobile Argon2id KDF, biometric lock/unlock, eTLD+1 URI lookup, credential reveal redaction, RFC 6238 TOTP vectors, and PQ ML-DSA-65 passkey registration & assertion).

## 2. Public API Exposed
Re-exported at crate root `basepass_ffi::*`:
- `pub enum FfiError { Locked, InvalidCredentials { detail: String }, NotFound { detail: String }, Platform { detail: String }, Passkey { detail: String }, Internal { detail: String } }`
- `pub enum FfiKeychainSharingRole { Owner, Reader }`
- `pub const APPLE_APP_GROUP_ID: &str = "group.io.basepass.vault"`
- `pub const APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX: &str = "io.basepass.shared"`
- `pub const DEFAULT_PRIVATEBASE_APP_ID: &str = "16b298ce987a15b1100107555f7a8ca2"`
- `pub const DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY: &str = "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"`
- `pub const DEFAULT_PRIVATEBASE_REGION: &str = "eu-central"`
- `pub const DEFAULT_PRIVATEBASE_ENVIRONMENT: &str = "production"`
- `pub const DEFAULT_PRIVATEBASE_AUTH_ISSUER: &str = "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2"`
- `pub const DEFAULT_PRIVATEBASE_JWKS_URL: &str = "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2/.well-known/jwks.json"`
- `#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)] pub struct FfiClientConfig`
- `#[uniffi::export] pub fn default_client_config() -> FfiClientConfig`
- `pub fn resolve_client_config(overrides: Option<FfiClientConfig>) -> FfiClientConfig`
- `#[uniffi::export] pub fn basepass_ffi_version() -> String`
- `#[uniffi::export] pub fn configure_apple_keychain_sharing(access_group: String, role: FfiKeychainSharingRole) -> Result<(), FfiError>`
- `#[uniffi::export] pub fn register_platform_key_store(store: Option<Box<dyn FfiPlatformKeyStore>>)`
- `#[uniffi::export(callback_interface)] pub trait FfiBiometricProvider: Send + Sync` (`is_available`, `seal_secret`, `unseal_secret`, `delete_secret`)
- `#[uniffi::export(callback_interface)] pub trait FfiPasskeyAuthenticator: Send + Sync` (`supports_prf`, `create_credential_json`, `get_assertion_json`)
- `#[uniffi::export(callback_interface)] pub trait FfiPlatformKeyStore: Send + Sync` (`is_available`, `store_item`, `load_item`, `delete_item`)
- `pub struct ForeignBiometricProvider`, `pub struct ForeignPasskeyAuthenticator`, `pub struct ForeignPlatformKeyStore` (Rust trait adapters)
- `pub struct FfiCredentialMatch`, `pub struct FfiCredentialSecret`, `pub struct FfiTotpCode`
- `pub struct FfiPasskeyCreateRequest`, `pub struct FfiPasskeyCreateResponse`, `pub struct FfiPasskeyAssertionRequest`, `pub struct FfiPasskeyAssertionResponse`
- `#[derive(uniffi::Object)] pub struct FfiVaultHandle`:
  - `#[uniffi::constructor] pub async fn open_mobile(db_path: String, vault_name: String) -> Result<Arc<Self>, FfiError>`
  - `pub fn is_locked(&self) -> bool`
  - `pub fn lock(&self) -> Result<(), FfiError>`
  - `pub fn configure_master_password_mobile(&self, password: String) -> Result<(), FfiError>`
  - `pub fn unlock_with_password(&self, password: String) -> Result<(), FfiError>`
  - `pub fn configure_biometric_mobile(&self, current_password: String, prompt: String, provider: Box<dyn FfiBiometricProvider>) -> Result<(), FfiError>`
  - `pub fn unlock_with_biometric(&self, prompt: String, provider: Box<dyn FfiBiometricProvider>) -> Result<(), FfiError>`
  - `pub fn enroll_passkey_prf(&self, gate_id: String, display_name: String, rp_id: String, authenticator: Box<dyn FfiPasskeyAuthenticator>, current_password: Option<String>) -> Result<(), FfiError>`
  - `pub fn unlock_with_passkey_prf(&self, gate_id: String, display_name: String, rp_id: String, authenticator: Box<dyn FfiPasskeyAuthenticator>) -> Result<(), FfiError>`
  - `pub async fn lookup_for_uri(&self, uri: String) -> Result<Vec<FfiCredentialMatch>, FfiError>`
  - `pub async fn reveal_credential(&self, item_id: String, now_unix_secs: u64) -> Result<FfiCredentialSecret, FfiError>`
  - `pub async fn generate_totp(&self, item_id: String, now_unix_secs: u64) -> Result<FfiTotpCode, FfiError>`
  - `pub async fn passkey_make_credential(&self, req: FfiPasskeyCreateRequest, now_ms: i64) -> Result<FfiPasskeyCreateResponse, FfiError>`
  - `pub async fn passkey_get_assertion(&self, req: FfiPasskeyAssertionRequest) -> Result<FfiPasskeyAssertionResponse, FfiError>`
  - `pub async fn close(&self)` (Kotlin rename: `shutdown`)
  - Rust-only helpers: `pub fn from_vault(vault: Arc<BasePassVault>) -> Arc<Self>`, `pub fn vault_arc(&self) -> Result<Arc<BasePassVault>, FfiError>`
- `#[cfg(target_os = "android")] pub mod android_jni`: `_reexported_jni_onload` (unless `no-jni-onload`), `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit`, `basepass_android_init_keystore`.

## 3. Dependencies (with Exact Versions)
- `uniffi = "0.31.0"` (`workspace = true`, `features = ["tokio"]`; `cli` behind optional feature `bindgen-cli`) — UniFFI scaffolding, Swift/Kotlin bindgen.
- `basepass-crypto`, `basepass-core`, `basepass-store`, `basepass-platform` (`workspace = true`) — domain model, crypto secrets, encrypted vault store, mobile unlock controller & Apple keychain sharing.
- `privatebase`, `device-keys`, `encrypted-sqlite` (`workspace = true`, pinned to `3e12d06799c0dc15796041d88f084756082569e8`) — lock/unlock/keychain/biometric/passkey/platform-key-store traits and Android `JNI_OnLoad` / keystore init.
- `async-trait = "0.1.92"` — implements `basepass_core::passkey::PasskeyStorage` on `VaultPasskeyStorageAdapter`.
- `passkey-types = "0.6.1"`, `passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }`, `url = "2.5.9"` — WebAuthn `CollectedClientData`, CTAP2 request/response types, SHA-256 `clientDataHash`, origin parsing (exact versions matching `basepass-core`).
- `base64 = "0.23.1"`, `getrandom = "0.4.4"`, `serde_json = "1.0.157"`, `thiserror = "2.0.21"`, `tokio = "1.54.2"`, `zeroize = "1.9.2"` (`workspace = true`).
- `jni = "0.21.1"` (`[target.'cfg(target_os = "android")'.dependencies]`) — Android JNI keystore initialization matching Private Base `ffi-bindings`.
- Dev-dependencies: `tempfile = "3.27.0"`, `uuid = "1.29.3"` (`workspace = true`).
- **Strictly excluded (zero Rune / zero heavy desktop deps):** no `rune`, `rune-kit-core`, `basepass-import`, `basepass-watchtower`, `basepass-agent`, `reqwest`, `dirs`, `oo7`, or `ctap-hid-fido2`.

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - Private Base (`git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:...`):
    - `Cargo.toml`, `crates/privatebase/Cargo.toml`, `crates/privatebase/src/lib.rs`, `crates/privatebase/src/kdf_profile.rs`, `crates/privatebase/src/recovery.rs`, `crates/privatebase/src/diagnostics.rs`, `crates/privatebase/src/secrets_lock.rs`
    - `crates/device-keys/src/lib.rs`, `crates/device-keys/src/biometric.rs`, `crates/device-keys/src/error.rs`, `crates/device-keys/src/kdf_profile.rs`
    - `crates/sync-engine/src/lib.rs`, `crates/sync-engine/src/quickstart.rs`, `crates/sync-engine/src/hosted_auth/types.rs`, `crates/sync-engine/src/account_recovery/types.rs`, `crates/sync-engine/src/app_lock/gate.rs`, `crates/sync-engine/src/app_lock/passkey_gate.rs`, `crates/sync-engine/src/app_lock/controller.rs`
    - `crates/encrypted-sqlite/Cargo.toml`, `crates/encrypted-sqlite/src/lib.rs`, `crates/encrypted-sqlite/src/keystore_android.rs`
    - `crates/ffi-bindings/Cargo.toml`, `crates/ffi-bindings/uniffi.toml`, `crates/ffi-bindings/src/lib.rs`, `crates/ffi-bindings/src/bin/privatebase-bindgen.rs`, `crates/ffi-bindings/src/android_jni.rs`, `crates/ffi-bindings/src/keychain_sharing.rs`, `crates/ffi-bindings/src/host_adapters.rs`, `crates/ffi-bindings/src/native_adapters.rs`, `crates/ffi-bindings/src/secrets_lock.rs`, `crates/ffi-bindings/src/auth_types.rs`, `crates/ffi-bindings/src/auth_types/convert.rs`, `crates/ffi-bindings/src/recovery_platform.rs`
  - BasePass Wave 1 source:
    - `crates/basepass-crypto/src/secret.rs`
    - `crates/basepass-core/Cargo.toml`, `crates/basepass-core/src/lib.rs`, `crates/basepass-core/src/ids.rs`, `crates/basepass-core/src/item/{mod,common,types}.rs`, `crates/basepass-core/src/totp/mod.rs`, `crates/basepass-core/src/passkey/{mod,authenticator,store,stored,tests}.rs`
  - Registry crate sources (`~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`):
    - `uniffi_macros-0.31.0/src/{setup_scaffolding,object,record,export/callback_interface}.rs`
    - `uniffi_core-0.31.0/src/{ffi_converter_traits,ffi_converter_impls,ffi/callbackinterface}.rs`
    - `uniffi_bindgen-0.31.0/src/bindings/{kotlin/gen_kotlin/mod,swift/gen_swift/mod}.rs`
    - `passkey-types-0.6.1/src/ctap2/{make_credential,get_assertion,attestation_fmt}.rs` and `src/webauthn/{attestation,attestation/tests}.rs`
- **Assumed / unverified:**
  - Wave 2 sibling seams written concurrently by `W2-STORE` (`basepass-store`: `BasePassVault`, `VaultStore`, `VaultOpenOptions`, `VaultProfile`, `StoreError`) and `W2-UNLOCK` (`basepass-platform`: `UnlockController`, `KdfTargetProfile`, `UnlockError`, `keychain::configure_apple_keychain_group`) were coded strictly against frozen contract Seams W2-S1 and W2-S2 in `docs/contracts/wave-2.md` (not yet compiled in this writer lane per Swarm Rule 1).
  - None for Private Base, `uniffi 0.31.0`, `passkey-types 0.6.1`, or Wave 1 crates.

## 5. Tests Written
- `crates/basepass-ffi/src/error.rs::tests` — verifies Private Base error-code mapping (`7200`, `7201`, `7202`, `7203`, `7204`, `7205`, `7206`, `2006`, `2007`, `2008`, `2009`, fallback) and `UnexpectedUniFFICallbackError` -> `FfiError::Platform`.
- `crates/basepass-ffi/src/types.rs::tests` — verifies `FfiCredentialSecret` and `FfiTotpCode` `Debug` output emits `[REDACTED]` and never leaks passwords or TOTP codes.
- `crates/basepass-ffi/src/keychain.rs::tests` — verifies `basepass_ffi_version()`, rejection of empty/unexpanded `$(AppIdentifierPrefix)` Apple access groups, and non-Apple platform refusal.
- `crates/basepass-ffi/src/config.rs::tests` — verifies default BasePass Private Base project constants (`16b298ce987a15b1100107555f7a8ca2`, `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, `eu-central`, `production`, issuer & JWKS URL) and verifies `BASEPASS_PRIVATEBASE_*` env and explicit config overrides.
- `crates/basepass-ffi/src/adapters.rs::tests` — verifies `ForeignBiometricProvider` (seal/unseal/delete round-trip, short-secret rejection, unavailable failure), `ForeignPasskeyAuthenticator` (PRF capability reporting, cancellation mapping), and `ForeignPlatformKeyStore` (store/load/delete + label tracking).
- `crates/basepass-ffi/src/passkey.rs::tests` — verifies `run_make_credential` + `run_get_assertion` over `InMemoryPasskeyStorage` for both post-quantum ML-DSA-65 (`-49`) and classical ES256 (`-7`) fallback, canonical W3C `clientDataJSON`, signature verification via `StoredPasskey::verify_assertion`, monotone `sign_count`, single-element `allow_credential_ids`, and PSL/origin RP ID rejection.
- `crates/basepass-ffi/tests/ffi_facade.rs` — full integration tests over `FfiVaultHandle` + `BasePassVault` (`VaultProfile::Mobile`, `QuickstartKeystore::InMemoryTest`, zero network):
  - `mobile_password_kdf_19mib_and_biometric_lock_unlock_lifecycle` — verifies 19 MiB (`19_456 KiB`) mobile Argon2id KDF cost, lock/unlock gating (`FfiError::Locked`), wrong password rejection, `FfiBiometricProvider` enroll/deny/unlock, and `close().await`.
  - `uri_etld_lookup_credential_reveal_and_rfc6238_totp` — verifies eTLD+1 subdomain matching (`news.bbc.co.uk` -> `login.bbc.co.uk`), `FfiCredentialSecret` redaction, RFC 6238 Appendix B TOTP vectors (`t=59`, `t=1_111_111_109`), and `FfiError::NotFound` on non-TOTP items.
  - `passkey_make_credential_and_get_assertion_over_vault_handle` — verifies ML-DSA-65 passkey registration persisted into encrypted SQLite, URI lookup with `has_passkey == true`, two consecutive assertions with verified signatures and monotone `sign_count` (`1 -> 2`), and `register_platform_key_store`.

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - **Symmetric & KDF (quantum-safe):** 256-bit `XChaCha20-Poly1305` / `AES-256-GCM-SIV` at-rest vault encryption (via `basepass-store` / Private Base), 256-bit `BLAKE3`, and `Argon2id` (`KdfTargetProfile::MobileLowMemory`: 19 MiB, t=4, p=1) for mobile master-password unlock.
  - **Stored website passkeys (PQ-preferred):** `basepass-core`'s default `pq-passkeys` feature is enabled; `passkey_make_credential` automatically prefers NIST FIPS 204 `ML_DSA_65 (-49)` and `ML_DSA_44 (-48)` whenever the Relying Party advertises them (or sends an empty `pub_key_cred_params` list).
  - **Transport/Sync (inherited from Private Base):** X-Wing (`X25519 + ML-KEM-768`) + ML-DSA-65 + Ed25519 hybrid signatures inside Private Base.
- **Still classical (with reasons, per Section 3.2):**
  - **Website passkeys (`ES256 / -7`, `EdDSA / -8`, `Ed25519 / -19`):** Fallback only, forced by external W3C WebAuthn Relying Parties that do not yet advertise ML-DSA.
  - **Mobile OS hardware security modules (iOS Secure Enclave `P-256` ECIES / Face ID / Touch ID via `FfiBiometricProvider`, Android KeyStore `AES-256-GCM` + `BiometricPrompt`, iOS `ASAuthorization` / Android `CredentialManager` passkey PRF via `FfiPasskeyAuthenticator`):** Forced by mobile OS hardware security modules and platform WebAuthn APIs; the 32-byte symmetric wrapping/PRF secrets exchanged across the boundary are 256-bit quantum-safe.
  - **TOTP (`HMAC-SHA1` default, `HMAC-SHA256`/`512`, Steam Guard):** Forced by external RFC 6238 / RFC 4226 / Steam Guard relying parties.

## 7. Requests for Unowned Files
1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Bump `privatebase`, `agent-seat`, `sealed-envelope`, `device-keys` to `rev = "3e12d06799c0dc15796041d88f084756082569e8"` per Section 5.1.
   - Add internal workspace crate entries:
     ```toml
     basepass-store = { path = "crates/basepass-store" }
     basepass-platform = { path = "crates/basepass-platform" }
     ```
   - Add `encrypted-sqlite` pinned to the same Private Base `rev` (required by `crates/basepass-ffi/src/android_jni.rs` and the `no-jni-onload` feature because `privatebase` / `sync-engine` do not re-export `JNI_OnLoad`, `init_android_keystore`, or `init_android_keystore_raw`):
     ```toml
     encrypted-sqlite = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8", default-features = false }
     ```
2. **`crates/basepass-platform/Cargo.toml` (owned by `W2-UNLOCK` / integrator check for mobile cross-compilation):**
   - Wave 1 `crates/basepass-platform/Cargo.toml` currently lists `interprocess = { version = "2.4.11", features = ["tokio"] }` unconditionally in `[dependencies]`. For BP-31 Done-When #2 (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-linux-android`, `x86_64-linux-android` cross-compilation), please verify `basepass-platform` gates desktop-only IPC/OS crates (`interprocess`, `dirs`, `oo7`, `ctap-hid-fido2`) behind desktop `#[cfg(...)]` target sections so `basepass-ffi` cross-compiles cleanly to iOS and Android.
3. **Production Private Base project defaults (owner addition 2026-12-30):**
   - `crates/basepass-ffi/src/config.rs` embeds the real BasePass Private Base project constants (`app_id = "16b298ce987a15b1100107555f7a8ca2"`, `publishable_key = "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"`, `region = "eu-central"`, `environment = "production"`, `auth_issuer = "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2"`, `jwks_url = ".../.well-known/jwks.json"`), overridable via `BASEPASS_PRIVATEBASE_*` env vars or `resolve_client_config`. Zero secret keys are embedded and no control-plane API calls are made. (No conflicting placeholder existed in `docs/contracts/wave-2.md` for `basepass-ffi`.)
4. **Integration verification commands for BP-31 Done-When:**
   - Swift & Kotlin bindgen check:
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo build -p basepass-ffi
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p basepass-ffi --features bindgen-cli --bin basepass-bindgen -- generate --library target/debug/libbasepass_ffi.dylib --language swift --config crates/basepass-ffi/uniffi.toml --out-dir target/bindings/swift
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p basepass-ffi --features bindgen-cli --bin basepass-bindgen -- generate --library target/debug/libbasepass_ffi.dylib --language kotlin --config crates/basepass-ffi/uniffi.toml --out-dir target/bindings/kotlin
     ```
   - Confirm `cargo tree -p basepass-ffi` contains zero `rune` / `rune-kit-core` dependencies.
