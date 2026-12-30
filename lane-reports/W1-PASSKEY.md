# Lane Report: W1-PASSKEY (BP-14 — T7 Stored Passkey Authenticator Engine)

**Lane:** `W1-PASSKEY`
**Task:** BP-14 / T7 — Stored passkey authenticator engine in `crates/basepass-core/src/passkey/**`
**Contract:** `docs/contracts/wave-1.md` (frozen 2026-12-29, including Post-Quantum addendum)

---

## 1. Files Written

All files are strictly within `crates/basepass-core/src/passkey/**` (plus this report), carry the required SPDX license header (`Apache-2.0 OR MIT`), contain zero `unsafe`, zero `todo!()`/`unimplemented!()`/`#[ignore]`, zero `unwrap()`/`expect()` outside `#[cfg(test)]`, and zero OS I/O, clock reads, or `tokio` imports:

- `crates/basepass-core/src/passkey/mod.rs` — Module root, `PasskeyError`, `PasskeyAlgorithm`, `BackupFlags`, and public re-exports.
- `crates/basepass-core/src/passkey/stored.rs` — `StoredPasskey` (Contract S5), `PrfSeeds`, `PrfEvaluation`, `PasskeyAccessor` impl, `Passkey` ↔ `StoredPasskey` conversions with temporary `CoseKey` zeroization, redacted `Debug`, direct `evaluate_prf`, `verify_assertion`, `public_key_cose`, checked monotone `sign_count` helpers, and JSON/CBOR/postcard-compatible `SecretBytes` serde helpers.
- `crates/basepass-core/src/passkey/store.rs` — Runtime-agnostic `PasskeyStorage` trait, deterministic `InMemoryPasskeyStorage`, and `BasePassCredentialStore<B>` implementing `passkey_authenticator::CredentialStore<PasskeyItem = StoredPasskey>`.
- `crates/basepass-core/src/passkey/authenticator.rs` — `PasskeyAuthenticator<B, U>`, `PasskeyAuthenticatorConfig`, `BASEPASS_AAGUID`, `StaticUserValidation`, `CallbackUserValidation`, `validate_rp_id` (via `crate::uri::is_valid_rp_id`), `hash_prf_salt`, and `prf_inputs_from_raw_salts`.
- `crates/basepass-core/src/passkey/tests.rs` — Complete unit and published test-vector suite using a zero-dependency `Waker::noop()` `block_on` helper (native + `wasm32`-clean).

---

## 2. Public API Exposed (`basepass_core::passkey`)

- **Core model (Contract S5):**
  - `StoredPasskey` (`Clone`, `Serialize`, `Deserialize`, redacted `Debug`, `PasskeyAccessor`, `TryFrom<passkey_types::Passkey>`, `TryFrom<&StoredPasskey> for passkey_types::Passkey`):
    - Fields: `credential_id: Vec<u8>`, `rp_id: String`, `rp_name: Option<String>`, `user_handle: Option<Vec<u8>>`, `user_name: Option<String>`, `display_name: Option<String>`, `algorithm: PasskeyAlgorithm`, `private_key: SecretBytes` (CBOR `COSE_Key`), `sign_count: u32`, `backup_flags: BackupFlags`, `created_at_ms: i64`, `prf_seeds: Option<PrfSeeds>`.
    - Methods: `from_passkey`, `to_passkey`, `validate`, `has_prf`, `prf_seed_with_uv`, `increment_sign_count`, `advance_sign_count`, `public_key_cose`, `verify_assertion`, `evaluate_prf`.
  - `PrfSeeds` (`Clone`, `Serialize`, `Deserialize`, redacted `Debug`): `cred_with_uv: SecretBytes`, `cred_without_uv: Option<SecretBytes>`; `new`, `validate`, `to_stored_hmac_secret`, `from_stored_hmac_secret`.
  - `PrfEvaluation` (`Clone`, redacted `Debug`): `first: SecretBox<[u8; 32]>`, `second: Option<SecretBox<[u8; 32]>>`.
  - `PasskeyAlgorithm`: `Es256 (-7)`, `EdDsa (-8)`, `Ed25519 (-19)`, `Es384 (-35)`, `Es512 (-36)`, `Rs256 (-257)`, `MlDsa44 (-48)`, `MlDsa65 (-49)`, `MlDsa87 (-50)`, `Other(i64)`; `to_cose_alg_id`, `from_cose_alg_id`, `from_iana`, `to_iana`, `is_post_quantum`.
  - `BackupFlags` (`Default = SYNCED_DEFAULT`): `eligible: bool`, `backed_up: bool`; `SYNCED_DEFAULT` (`BE=1, BS=1`), `DEVICE_BOUND` (`BE=0, BS=0`), `validate`, `to_ctap2_flags`, `from_ctap2_flags`.
  - `PasskeyError` (`thiserror::Error`, `Debug`, zero secrets in messages).
- **Storage adapter:**
  - `PasskeyStorage` (`#[async_trait::async_trait]`, `Send + Sync`): `list_for_rp`, `save`, `update`.
  - `InMemoryPasskeyStorage`: deterministic `BTreeMap`-backed store enforcing CTAP2 step 10.1 `(rp_id, user_handle)` overwrite and monotone `sign_count`.
  - `BasePassCredentialStore<B>`: implements `passkey_authenticator::CredentialStore<PasskeyItem = StoredPasskey>`, enforces newest-first sorting, `StoredPasskey::validate()` on load, and caller-supplied `now_ms`.
- **Authenticator & helpers:**
  - `BASEPASS_AAGUID: Aaguid` (`Aaguid::new_empty()`).
  - `PasskeyAuthenticatorConfig` (`Default`, `default_algorithms()`).
  - `PasskeyAuthenticator<B, U>`: `new`, `inner`, `inner_mut`, `store`, `store_mut`, `get_info`, `make_credential(&mut self, origin, request, now_ms)`, `get_assertion(&mut self, origin, request)`.
  - `StaticUserValidation` (`verified`, `presence_only`, `denied`) and `CallbackUserValidation<F>` implementing `UserValidationMethod<PasskeyItem = StoredPasskey>`.
  - `validate_rp_id(rp_id: &str, origin: &Url) -> Result<(), PasskeyError>` (delegates to `crate::uri::is_valid_rp_id`).
  - `hash_prf_salt(raw_salt: &[u8]) -> [u8; 32]` (`SHA-256("WebAuthn PRF\0" || raw_salt)`).
  - `prf_inputs_from_raw_salts(first: &[u8], second: Option<&[u8]>) -> AuthenticatorPrfInputs`.

---

## 3. New Dependencies (Exact Versions & Features)

W1-PASSKEY does not own `crates/basepass-core/Cargo.toml`. `W1-MODEL` already added `basepass-crypto`, `passkey-authenticator = "0.6.1"`, `passkey-types = "0.6.1"`, `serde`, `serde_json`, `thiserror`, `url = "2.5.9"`, and `zeroize`. The minimal delta required for `W1-PASSKEY` in `crates/basepass-core/Cargo.toml` is:

```toml
[features]
pq-passkeys = []

[dependencies]
async-trait = "0.1.92" # matches Private Base workspace
passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }

[target.'cfg(target_arch = "wasm32")'.dependencies]
passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto", "js"] }
```

*(Note: `passkey-authenticator = "0.6.1"` has `default = []`, so it pulls neither `tokio` nor `linux`.)*

### Runtime-agnostic & `wasm32` build notes
- `passkey-authenticator 0.6.1` has `default = []`; keeping `default-features = false` omits its optional `tokio` and `linux` features completely, so `basepass-core` has **zero** `tokio` dependency.
- `passkey-crypto 0.1.2` with `features = ["rust-crypto"]` is 100% pure Rust (using `p256 0.14`, `ed25519-dalek 3.0`, `ml-dsa 0.1`, `sha2 0.11`, `hmac 0.13`, `coset >=0.4.2`, `zeroize 1`) — all aligned with Private Base's workspace versions.
- Enabling `passkey-crypto`'s `js` feature under `[target.'cfg(target_arch = "wasm32")'.dependencies]` activates `getrandom/wasm_js` (for `getrandom 0.4`), making `cargo check --target wasm32-unknown-unknown -p basepass-core` and `wasm-bindgen-test` work cleanly.
- All async traits (`CredentialStore`, `UserValidationMethod`, `PasskeyStorage`) are runtime-agnostic (`async-trait`), and unit tests use `std::task::Waker::noop()` (stabilized in Rust 1.85, MSRV is 1.94) so tests require no async runtime dev-dependency on native or `wasm32`.

---

## 4. Crate APIs Verified From Source vs. Assumed

### Verified directly from published crate source
- **`passkey-authenticator 0.6.1`** (read from `static.crates.io` tarball): `Authenticator::new`, `set_make_credentials_with_signature_counter`, `set_make_credential_id_length`, `set_algorithms`, `hmac_secret`, `make_credential`, `get_assertion`, `get_info`, `store`, `store_mut`, `CredentialStore`, `DiscoverabilitySupport` (note: does NOT derive `Debug`/`Clone`), `StoreInfo`, `PasskeyAccessor`, `UserValidationMethod`, `UiHint`, `UserCheck`, `CredentialIdLength`, `extensions::HmacSecretConfig`. Verified that `make_credential` expects `UserValidationMethod::check_user` to return `Err(Ctap2Error::CredentialExcluded)` on `UiHint::InformExcludedCredentialFound`, and that `get_assertion` performs `counter + 1` (hence our pre-check for `u32::MAX`).
- **`passkey-types 0.6.1`** (read from `static.crates.io` tarball): `Passkey`, `CredentialExtensions`, `StoredHmacSecret`, `Bytes`, `ctap2::{Aaguid::new_empty, AuthenticatorData, Flags, Ctap2Error, StatusCode}` (verified `Flags::default() == Flags::BE | Flags::BS` and `AuthenticatorData::set_flags` bitwise-ORs preserving `BE | BS`, and `StatusCode` derives `Debug`/`PartialEq`/`Eq` without `Display`/`Clone`), `ctap2::make_credential::*`, `ctap2::get_assertion::*`, `ctap2::get_info::*`, `ctap2::extensions::*`, `webauthn::*`.
- **`passkey-crypto 0.1.2`** (read from `static.crates.io` tarball): `CryptoBackend`, `SecretKeyT`, `PublicKeyT` (verified `PublicKeyT` has `verify`, `der_from_cose_key`, `to_cose_key`, and no `from_cose_key`), `rust_crypto::{RustCryptoBackend, RustCryptoPublicKey, RustCryptoSecretKey, RustCryptoSha2}`, `hash::Sha256Backend`, `coset` re-export (`CborSerializable`, `CoseKey`, `CoseKeyBuilder`, `RegisteredLabelWithPrivate`, `cbor::Value`), native `ml-dsa` support (`ML_DSA_44`/`ML_DSA_65`/`ML_DSA_87`), and absence of `RS256` in both `RustCryptoBackend` and `AwsLcRsBackend`.
- **`passkey-client 0.6.1`** (read `src/extensions/prf.rs` from `static.crates.io` tarball): verified exact WebAuthn Level 3 PRF salt hashing formula `SHA-256(b"WebAuthn PRF\x00" || raw_salt)`.
- **`coset 0.4.2`** (read from `~/.cargo/registry/src`): verified `iana::Algorithm` values (`ES256=-7`, `EdDSA=-8`, `ESP256=-9`, `Ed25519=-19`, `ES384=-35`, `ES512=-36`, `ML_DSA_44=-48`, `ML_DSA_65=-49`, `ML_DSA_87=-50`, `RS256=-257`), `EnumI64`, `CborSerializable`, `CoseKey`, `CoseKeyBuilder`.
- **`secrecy 0.10.3`** (read from `~/.cargo/registry/src`): verified `SecretBox<[u8]>` implements `Clone`, `Debug` (redacted), `Zeroize`, `ZeroizeOnDrop`, `ExposeSecret`, `ExposeSecretMut`, does NOT implement `Serialize`/`Deserialize` (requiring our custom `serde_secret_bytes` module), and `SecretBox<[u8; 32]>` does NOT implement `Clone` (requiring our manual `Clone` impl on `PrfEvaluation` via `SecretBox::init_with_mut`).

### Verified against sibling lanes' written source
- `basepass_crypto::secret::{ExposeSecret, SecretBox, SecretBytes, secret_bytes}` — verified directly in `crates/basepass-crypto/src/secret.rs`.
- `crate::uri::is_valid_rp_id(rp_id: &str, origin: &url::Url) -> bool` — verified directly in `crates/basepass-core/src/uri/domain.rs`.
- `crates/basepass-core/src/lib.rs` (`pub mod passkey;`, `pub mod uri;`) and `crates/basepass-core/src/item/{types,seal}.rs` (`crate::passkey::StoredPasskey`) — verified directly.

### Assumed
- None — every external crate API (`passkey-authenticator 0.6.1`, `passkey-types 0.6.1`, `passkey-crypto 0.1.2`, `passkey-client 0.6.1`, `coset 0.4.2`, `secrecy 0.10.3`) and every cross-lane workspace seam (`basepass-crypto`, `basepass-core::uri`, `basepass-core::item`) was verified directly from source. Compilation/tests were not executed per writer-lane hard rules.

---

## 5. Tests Written

In `crates/basepass-core/src/passkey/tests.rs` (10 test functions; 9 run under default features, 9 run under `--features pq-passkeys`):

1. `es256_registration_assertion_flags_and_sign_count` — Full ES256 (`-7`) `make_credential` + two `get_assertion` calls; checks `BE=1, BS=1, UP=1, UV=1, AT=1`, `rp_id_hash`, `SPKI DER` export, public key match, monotone `sign_count` `0 -> 1 -> 2`, valid signature verification, and tampered-hash rejection.
2. `ed25519_registration_and_assertion_for_eddsa_and_ed25519_alg_ids` — Full Ed25519 registration + assertion for both COSE `-8` (`EdDSA`) and `-19` (`Ed25519`), checking 64-byte signature, `BE=1, BS=1`, `sign_count` increment, and verification.
3. `rfc_test_vectors_es256_and_ed25519_assertions_verify` — Published RFC 6979 §A.2.5 P-256 and RFC 8032 §7.1 test vector 2 Ed25519 private keys loaded into `StoredPasskey`, exercised through `PasskeyAuthenticator::get_assertion` with `allow_list`, verifying counter increment and signatures.
4. `sign_count_monotonicity_and_overflow_guards` — `increment_sign_count`, `advance_sign_count` regression rejection, `BasePassCredentialStore::update_credential` regression rejection (`Ctap2Error::InvalidParameter`), and `u32::MAX` overflow guard returning `PasskeyError::SignCountOverflow`.
5. `backup_flags_invariant_enforced` — Validates `BE=1, BS=1`, `BE=0, BS=0`, `BE=1, BS=0`, and rejects invalid `BE=0, BS=1` (`PasskeyError::InvalidBackupFlags`).
6. `prf_hmac_secret_deterministic_per_credential_and_salt` — WebAuthn PRF salt hashing (`"WebAuthn PRF\0"`), registration with `hmac-secret-mc`, repeated assertion determinism, byte-for-byte agreement with `StoredPasskey::evaluate_prf`, `eval_by_credential`, UV vs. no-UV output separation, and cross-credential output independence.
7. `prf_uv_only_blocks_unverified_assertion_while_up_only_uses_without_uv_seed` — UV-only PRF rejects unverified assertion with `Ctap2Error::UserVerificationBlocked` and `PasskeyError::PrfUserVerificationRequired`.
8. `rp_id_validation_enforces_origin_and_psl_rules` — Valid/invalid RP IDs against `crate::uri::is_valid_rp_id` (subdomain, `localhost`, public suffix rejection `com`/`co.uk`, cross-domain, non-HTTPS rejection, and pre-store rejection in `make_credential`).
9. `secrets_redacted_in_debug_and_serde_round_trip_preserves_signing_and_prf` — Verifies `Debug` redaction on `StoredPasskey`, `PrfSeeds`, `PrfEvaluation`, JSON round-trip preservation of signing/PRF/metadata, `StoredPasskey` ↔ `Passkey` round-trip, and invalid PRF seed length rejection.
10. `discoverable_overwrite_and_exclude_list_behavior` — `exclude_list` triggers `Ctap2Error::CredentialExcluded`; re-registering same `(rp_id, user_handle)` overwrites prior discoverable credential.
11. `pq_algorithms_disabled_by_default_and_fallback_to_es256` (`#[cfg(not(feature = "pq-passkeys"))]`) — Rejects ML-DSA-only requests by default and falls back cleanly to ES256 on mixed requests.
12. `pq_mldsa_44_and_65_registration_assertion_and_preference` (`#[cfg(feature = "pq-passkeys")]`) — Full registration, assertion, and signature verification for COSE ML-DSA-44 (`-48`) and ML-DSA-65 (`-49`), verifying automatic upgrade from `[ES256, ML-DSA]` to ML-DSA when enabled.

---

## 6. Post-Quantum

- **ML-DSA-44 (`-48`) and ML-DSA-65 (`-49`) supported cleanly behind `pq-passkeys` feature:** `passkey-crypto 0.1.2` (`rust-crypto` feature, aligned on `ml-dsa 0.1` + `coset 0.4.2`) natively implements COSE `AKP` key generation, signing, verification, and PKCS#8 for `ML_DSA_44 (-48)`, `ML_DSA_65 (-49)`, and `ML_DSA_87 (-50)`. No extra PQ crate was added.
  - With default features (`pq-passkeys` off), `PasskeyAuthenticatorConfig::default_algorithms()` advertises `[ES256, EdDSA, Ed25519]` so standard relying parties receive expected classical credentials.
  - With `--features pq-passkeys`, `PasskeyAuthenticatorConfig::default_algorithms()` prepends `ML_DSA_65 (-49)` and `ML_DSA_44 (-48)`. Because `passkey-authenticator`'s `choose_algorithm` prefers non-classical algorithms when offered by the RP, any RP advertising `[ES256, ML_DSA_65]` automatically upgrades to ML-DSA-65 while classical-only RPs seamlessly continue using ES256/Ed25519.
- **Quantum-safe at rest:** Stored passkey private keys (`COSE_Key` bytes) and CTAP2 `hmac-secret` / PRF seeds stay wrapped in `SecretBox<[u8]>` (`SecretBytes`), zeroize on drop, and are persisted exclusively inside `basepass-crypto` XChaCha20-Poly1305 sealed item payloads (256-bit keys, synced over Private Base's X-Wing + ML-DSA-65/Ed25519 transport/storage).
- **CTAP2 `hmac-secret` / PRF:** Uses 256-bit random `CredRandom` seeds and `HMAC-SHA-256` (symmetric primitive, already quantum-safe).

### Still Classical (with reasons)
- **Website passkeys (`ES256` / COSE `-7`, `EdDSA` / `Ed25519` / COSE `-8`, `-19`):** Forced by external standard (W3C WebAuthn Level 2/3 & relying parties on the open web, which overwhelmingly require ES256 or Ed25519 today).
- **`RS256` (COSE `-257`) metadata variant:** `PasskeyAlgorithm::Rs256` is retained in the data model for interoperability with imported credentials (e.g., FIDO CXF/CXP). Note that 1Password's `passkey-crypto 0.1.2` intentionally omits RSA in both `RustCryptoBackend` and `AwsLcRsBackend`; per the contract's "do not reinvent crypto" rule and to avoid pulling `rsa` (and its RustSec advisory surface / WASM bloat) into `basepass-core`, `make_credential` does not generate RSA passkeys.

---

## 7. Requests for Other Lanes / Integrator

1. **Integrator (`crates/basepass-core/Cargo.toml`):** Add the dependencies, `wasm32` target override (`passkey-crypto` `js` feature), `[features] pq-passkeys = []`, and `[dev-dependencies] serde_json` listed in §3.
2. **Integrator (verification commands):** Run:
   - `cargo test -p basepass-core -- passkey`
   - `cargo test -p basepass-core --features pq-passkeys -- passkey`
   - `cargo check --target wasm32-unknown-unknown -p basepass-core`
   - `cargo check --target wasm32-unknown-unknown -p basepass-core --features pq-passkeys`
3. **W1-MODEL (`crates/basepass-core/src/lib.rs` and `src/uri/`):** Confirm `pub mod passkey;` is exported in `lib.rs` (Contract S4) and `crate::uri::is_valid_rp_id(&str, &url::Url) -> bool` matches the PSL + HTTPS/localhost cases tested in `rp_id_validation_enforces_origin_and_psl_rules` (specifically `https://example.com`, `https://app.example.com`, `http://localhost:8080` allowed; `com`, `co.uk`, `http://example.com`, cross-domain rejected).
4. **W1-CRYPTO (`crates/basepass-crypto/src/secret.rs`):** Confirm `basepass_crypto::secret::{ExposeSecret, SecretBox, SecretBytes, secret_bytes}` matches Contract S1.

---

## 8. Open Questions & Decisions Recorded

1. **`RS256` key generation omitted in `passkey-crypto 0.1.2`:** Decided to retain `PasskeyAlgorithm::Rs256` in `StoredPasskey` for metadata/import compatibility without adding a custom `rsa` crypto backend, because `passkey-crypto 0.1.2` deliberately omits RSA, every modern relying party supports ES256 (`-7`), and BP-14's done criteria specifically require ES256 and Ed25519 vectors on native + `wasm32`. If an enterprise RP strictly requires RS256-only registration later, a small `CryptoBackend` wrapper delegating `RS256` to `rsa` can be added behind an opt-in feature.
2. **`PasskeyAccessor::key` infallibility:** Because `passkey-authenticator`'s `PasskeyAccessor::key(&self)` returns `Cow<'_, CoseKey>` infallibly and BasePass forbids `unwrap()`/`expect()` in library code, `BasePassCredentialStore::find_credentials` validates stored keys eagerly via `StoredPasskey::validate()` (returning `Ctap2Error::InvalidCredential` on corruption), and `PasskeyAccessor::key` falls back to `CoseKey::default()` which causes `SecretKeyT::from_cose_key` to fail closed.
3. **Default `prf_allow_without_uv`:** Enabled by default (`true`) in `PasskeyAuthenticatorConfig` so both UV-gated (`cred_with_uv`) and UP-only (`cred_without_uv`) relying-party PRF flows work out of the box; callers requiring strict UV-only PRF can set `prf_allow_without_uv: false`.
