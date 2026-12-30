# Lane Report: W1-CRYPTO (BP-12 / T5)

## Files Written
- `crates/basepass-crypto/Cargo.toml`
- `crates/basepass-crypto/src/lib.rs`
- `crates/basepass-crypto/src/error.rs`
- `crates/basepass-crypto/src/secret.rs`
- `crates/basepass-crypto/src/item.rs`
- `crates/basepass-crypto/src/recipient.rs`
- `crates/basepass-crypto/src/signature.rs`
- `crates/basepass-crypto/tests/proptest_crypto.rs`

All library and integration-test files carry `#![forbid(unsafe_code)]`, the SPDX license header, zero `unwrap()`/`expect()` in library code, zero `todo!()`/`unimplemented!()`/`#[ignore]`, and zero clock/thread/filesystem I/O (wasm32-clean).

## Public API Exposed

### Frozen Seam S1 (`basepass_crypto::secret`, also re-exported at crate root)
- `pub use secrecy::{CloneableSecret, ExposeSecret, ExposeSecretMut, SecretBox, SecretSlice, SecretString, SerializableSecret};`
- `pub type SecretBytes = SecretBox<[u8]>;`
- `pub fn secret_bytes(v: Vec<u8>) -> SecretBytes`
- `pub fn secret_string(s: String) -> SecretString`
- `pub const REDACTED: &str = "[REDACTED]";`
- `pub struct Redacted<'a, T: ?Sized>` (`Debug` + `Display` adapter emitting `[REDACTED]`)

### Frozen Seam S2 (`basepass_crypto::item`, also re-exported at crate root)
- `pub struct VaultKey` (32 bytes, `Clone`, `Zeroize`, `ZeroizeOnDrop`, constant-time `PartialEq`/`Eq`/`ConstantTimeEq`, redacted `Debug`/`Display`; `from_bytes`, `try_from_slice`, `try_generate`, `generate`, `as_bytes`, `derive_vault_item_key`)
- `pub struct VaultItemKey` (32 bytes, `Clone`, `Zeroize`, `ZeroizeOnDrop`, constant-time `PartialEq`/`Eq`/`ConstantTimeEq`, redacted `Debug`/`Display`; `from_bytes`, `try_from_slice`, `as_bytes`)
- `pub struct ItemKey` (32 bytes, `Clone`, `Zeroize`, `ZeroizeOnDrop`, constant-time `PartialEq`/`Eq`/`ConstantTimeEq`, redacted `Debug`/`Display`; `from_bytes`, `try_from_slice`, `try_generate`, `generate`, `as_bytes`)
- `pub struct WrappedItemKey { pub key_ver: u32, pub nonce: [u8; 24], pub ciphertext: Vec<u8> }` (`Serialize`/`Deserialize`)
- `pub struct SealedPayload { pub nonce: [u8; 24], pub ciphertext: Vec<u8> }` (`Serialize`/`Deserialize`)
- `pub enum ItemType { Login = 1, SecureNote = 2, Card = 3, Identity = 4, SshKey = 5, ApiCredential = 6, Passkey = 7 }` (`#[repr(u8)]`, `serde(rename_all = "snake_case")`, `ALL`, `as_u8`, `from_u8`, `as_str`, `Display`, `From<ItemType> for u8`, `TryFrom<u8>`)
- `pub fn derive_vault_item_key(vault: &VaultKey, vault_id: uuid::Uuid) -> VaultItemKey`
- `pub fn wrap_item_key(vault: &VaultKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, key_ver: u32, key: &ItemKey) -> Result<WrappedItemKey, CryptoError>`
- `pub fn unwrap_item_key(vault: &VaultKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, w: &WrappedItemKey) -> Result<ItemKey, CryptoError>`
- `pub fn wrap_item_key_with(vault_item_key: &VaultItemKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, key_ver: u32, key: &ItemKey) -> Result<WrappedItemKey, CryptoError>`
- `pub fn unwrap_item_key_with(vault_item_key: &VaultItemKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, w: &WrappedItemKey) -> Result<ItemKey, CryptoError>`
- `pub fn seal_item(key: &ItemKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, item_type: ItemType, rev: u64, plaintext: &[u8]) -> Result<SealedPayload, CryptoError>`
- `pub fn open_item(key: &ItemKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, item_type: ItemType, rev: u64, sealed: &SealedPayload) -> Result<SecretBytes, CryptoError>`
- `pub fn attachment_key(item: &ItemKey, attachment_id: uuid::Uuid) -> ItemKey`
- `pub fn seal_attachment(...) -> Result<SealedPayload, CryptoError>` and `pub fn open_attachment(...) -> Result<SecretBytes, CryptoError>`
- AAD builders and constants: `wrap_item_key_aad` (37 B: `0x01 || vault_id || item_id || key_ver BE`), `item_payload_aad` (42 B: `0x02 || vault_id || item_id || item_type || rev BE`), `attachment_payload_aad` (49 B: `0x03 || vault_id || item_id || attachment_id`), and KDF contexts (`VAULT_ITEM_KEY_CONTEXT = "BasePass 2026 vault item key v1"`, `ITEM_PAYLOAD_KEY_CONTEXT = "BasePass 2026 item payload key v1"`, `ATTACHMENT_KEY_CONTEXT = "BasePass 2026 attachment key v1"`, `ATTACHMENT_PAYLOAD_KEY_CONTEXT = "BasePass 2026 attachment payload key v1"`).

### Post-Quantum Hybrid Recipient Key Wrapping (`basepass_crypto::recipient`, re-exported at root)
- `pub enum RecipientWrapAlgorithm { HpkeXWingChaCha20Poly1305 = 0x01 }` (`#[repr(u8)]`)
- `pub struct RecipientPublicKey { pub alg_id: u8, pub public_key: Vec<u8> }` (`to_bytes`/`from_bytes`, `from_sealed_envelope`/`to_sealed_envelope`)
- `pub struct RecipientSecretKey` (wraps `sealed_envelope::WrappingSecretKey`, zeroizing on drop, redacted `Debug`/`Display`; `generate`, `from_seed_deterministic`, `public_key`, `alg_id`, `as_sealed_envelope`, `from_sealed_envelope`)
- `pub struct RecipientWrappedKey { pub alg_id: u8, pub encapped_key: Vec<u8>, pub ciphertext: Vec<u8> }`
- `pub fn wrap_for_recipient` / `unwrap_from_recipient`
- `pub fn wrap_item_key_for_recipient` / `unwrap_item_key_from_recipient`
- `pub fn wrap_vault_key_for_recipient` / `unwrap_vault_key_from_recipient`

### Post-Quantum Hybrid Signatures (`basepass_crypto::signature`, re-exported at root)
- Direct re-exports from `sealed_envelope`: `COMPOSITE_SIG_STANDARD`, `ClassicalCutoffPolicy`, `EnvelopeVersion`, `HYBRID_KEY_ID_KDF_CONTEXT`, `HYBRID_SEED_BYTES`, `HybridSignature`, `HybridSignerHandle`, `HybridSigningKey`, `HybridVerifyingKey`, `IncomingSignature`, `PqVerifyError`, `SignatureSchemeVersion`, `TrustedSignerKey`, `generate_signing_key`, `hybrid_key_id_v2`, `sign_composite`, `signing_key_from_seeds_deterministic`, `validate_hybrid_verifying_key`, `verify_composite`, `verify_with_downgrade_guard`.
- Algorithm-tagged BasePass wrappers: `SignatureAlgorithm` (`MlDsa65Ed25519 = 0x01`), `TaggedVerifyingKey`, `TaggedSignature`, `sign_tagged`, `verify_tagged` (authenticating `alg_id` inside the RFC 10073 context; canonical `to_concat_bytes`/`from_concat_bytes` in `alg_id || mldsa || ed25519` order).

### Error & Backwards-Compatible Exports (`basepass_crypto::error` and root)
- `pub enum CryptoError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `thiserror::Error`; opaque messages with zero secret bytes).
- Preserved `keyed_domain_digest`, `XChaCha20Poly1305`, and `sealed_envelope` re-exports used by `basepass-wasm`.

## Post-quantum
- **Recipient key wrapping:** Every recipient key-wrap type (`RecipientPublicKey`, `RecipientSecretKey`, `RecipientWrappedKey`) uses Private Base `sealed-envelope`'s RFC 9180 Base HPKE with X-Wing (`X25519 + ML-KEM-768`, `XWingRejectNonContrib`, `HkdfSha256`, `ChaCha20Poly1305`, pinned to `draft-connolly-cfrg-xwing-kem-09`). Zero additional PQ crates were added and no custom crypto was rolled. Every public key and wrapped-key envelope carries a 1-byte `alg_id` (`0x01`) bound into the HPKE AAD so future PQ schemes can rotate cleanly without downgrade.
- **Signatures:** Re-exported `sealed-envelope`'s RFC 10073 `id-MLDSA65-Ed25519-SHA512` strict AND-gate composite signature API for all BasePass lanes, plus `TaggedVerifyingKey` / `TaggedSignature` (`alg_id = 0x01` bound into the RFC 10073 context and prefixed on raw `alg_id || mldsa || ed25519` wire bytes). Never signs with Ed25519 alone.
- **Symmetric AEAD & KDF:** Per-item key wrapping, item payload sealing, and attachment sealing use 256-bit `XChaCha20-Poly1305` (192-bit CSPRNG nonces via `getrandom`) and `BLAKE3::derive_key`, which are already quantum-safe.

## Still classical
- None in `crates/basepass-crypto`. All symmetric primitives are 256-bit (`XChaCha20-Poly1305`, `BLAKE3`) and all asymmetric primitives are post-quantum hybrid (`X-Wing` HPKE for key wrapping; `ML-DSA-65 + Ed25519` composite for signatures).

## New Dependencies (Exact Versions & Features)
Workspace dependencies added to `crates/basepass-crypto/Cargo.toml`:
- `serde.workspace = true` (`1.0.230`, `features = ["derive"]`)
- `uuid.workspace = true` (`1.29.3`, `features = ["v7", "serde"]`; on `wasm32` adds `features = ["js"]`)
- `serde_json.workspace = true` (`1.0.157`, dev-dependency)

Non-workspace third-party dependencies added directly to `crates/basepass-crypto/Cargo.toml` (all versions match Private Base's `Cargo.toml` and `basepass/Cargo.lock`):
- `secrecy = { version = "0.10.3", features = ["serde"] }`
- `getrandom = "0.4.4"` (and on `target_arch = "wasm32"`: `getrandom = { version = "0.4.4", features = ["wasm_js"] }`)
- `subtle = "2.6.1"`
- Dev-dependency: `proptest = { version = "1.12.0", default-features = false, features = ["std", "bit-set"] }` (`fork` and `timeout` disabled so proptest compiles cleanly on `wasm32` without `rusty-fork`/`tempfile`)

## Crate APIs Verified vs. Assumed
### Verified from source
- `sealed-envelope` (`/Users/sky/Develop/BaseDatum/privatebase/crates/sealed-envelope/src/{lib,aead,hpke_wrap,signature,pq_transition,types,error}.rs`, verified via `git diff a829525fa42371256d92f010820d67c9dcf9047a..HEAD` that zero Rust source files changed since pinned rev): `WrappingPublicKey`, `WrappingSecretKey`, `WrappedKey`, `EnvelopeVersion`, `XWING_DRAFT_VERSION_V1`, `generate_wrapping_key`, `wrapping_key_from_seed_deterministic`, `wrap_key`, `unwrap_key`, `HybridSigningKey`, `HybridVerifyingKey`, `HybridSignature`, `HybridSignerHandle`, `sign_composite`, `verify_composite`, `signing_key_from_seeds_deterministic`, `validate_hybrid_verifying_key`, `verify_with_downgrade_guard`, `EnvelopeError`.
- `chacha20poly1305 0.11.0` and `aead 0.6.1` (`~/.cargo/registry/src/...`): `XChaCha20Poly1305`, `Key`, `XNonce`, `aead::{Aead, KeyInit, Payload, array::Array}`.
- `blake3 1.8.9` (`~/.cargo/registry/src/...`): `derive_key`, `Hasher::new_derive_key`, `Hasher::update`, `Hasher::finalize`, `Hash::as_bytes`. Confirmed `zeroize` feature is NOT enabled on workspace `blake3`, so `Hasher` is not zeroized directly.
- `secrecy 0.10.3` (`~/.cargo/registry/src/...`): `SecretBox`, `SecretString`, `SecretSlice`, `ExposeSecret`, `ExposeSecretMut`, `CloneableSecret`, `SerializableSecret` (gated on `serde`), `From<Vec<u8>> for SecretBox<[u8]>`, `From<String> for SecretString`.
- `getrandom 0.4.4` (`~/.cargo/registry/src/...`): `getrandom::fill(&mut [u8])`, `wasm_js` feature automatically selects the `wasm_js` backend on `wasm32-unknown-unknown`.
- `zeroize 1.9.2` (`~/.cargo/registry/src/...`): `Zeroize`, `ZeroizeOnDrop`, `Zeroizing`.
- `subtle 2.6.1` (`~/.cargo/registry/src/...`): `ConstantTimeEq`, `Choice`.
- `uuid 1.29.3` (`~/.cargo/registry/src/...`): `Uuid::as_bytes`, `Uuid::from_bytes`, `Uuid::nil`, `js` feature on `wasm32`.
- `proptest 1.12.0` (`~/.cargo/registry/src/...`): `proptest!`, `ProptestConfig { failure_persistence: None, .. }`, `prelude::*`, `default-features = false, features = ["std", "bit-set"]` avoids `rusty-fork`/`tempfile` for `wasm32` compilation.
- `x-wing 0.1.1` (`~/.cargo/registry/src/...`): verified `ENCAPSULATION_KEY_SIZE = 1216`, `DECAPSULATION_KEY_SIZE = 32`, `CIPHERTEXT_SIZE = 1120`.

### Assumed (not directly compiled due to writer-lane rules)
- None on crate APIs; full compilation and test execution on native and `wasm32-unknown-unknown` remain for the integrator.

## Tests Written
- **Unit tests in `src/error.rs`**: non-empty opaque `Display`/`Debug` for all `CryptoError` variants.
- **Unit tests in `src/secret.rs`**: `SecretBytes`, `SecretString`, `SecretBox<[u8; 8]>` round-trip, `Redacted` `Display`/`Debug`, `Zeroize` wiping, and zero UTF-8/hex secret leakage.
- **Unit tests in `src/item.rs`**: `ItemType` stable codes `1..=7` and `snake_case` serde, exact big-endian AAD byte layout vectors (`37` B wrap, `42` B payload), `wrap_item_key`/`unwrap_item_key` round-trip and `VaultItemKey` equivalence, `seal_item`/`open_item` round-trip, fail-closed negative tests on cross-vault, cross-item, cross-key_ver, cross-type (all 6 other `ItemType`s), cross-revision (`rev-1`, `rev+1`), wrong key, tampered ciphertext/nonce, truncated ciphertext, `attachment_key` exact BLAKE3 vector + `seal_attachment`/`open_attachment` isolation, `VaultKey`/`VaultItemKey`/`ItemKey` `Debug`/`Display` redaction, and `try_from_slice` length rejection.
- **Unit tests in `src/recipient.rs`**: X-Wing HPKE recipient wrap/unwrap round-trip, serde round-trip, `RecipientPublicKey` byte codec, typed `wrap_item_key_for_recipient` / `wrap_vault_key_for_recipient`, wrong recipient, wrong AAD, tampered ciphertext, unknown `alg_id`, truncated `encapped_key`, and `RecipientSecretKey` `Debug`/`Display` redaction.
- **Unit tests in `src/signature.rs`**: tagged RFC 10073 ML-DSA-65 + Ed25519 sign/verify round-trip, `alg_id || mldsa || ed25519` concat codec, corrupted Ed25519-only and ML-DSA-65-only rejections (AND-gate), wrong context/message, unknown `alg_id`, context > 254 B rejection, and `HybridSigningKey` `Debug` redaction.
- **Proptest suite in `tests/proptest_crypto.rs`** (`failure_persistence: None`, native + wasm32 compatible):
  - `prop_wrap_unwrap_item_key_roundtrip_and_transplants` (256 cases)
  - `prop_seal_open_item_roundtrip_and_transplants` (256 cases)
  - `prop_attachment_key_and_payload_roundtrip_and_isolation` (256 cases)
  - `prop_debug_and_display_never_expose_secret_bytes` (256 cases)
  - `prop_pq_xwing_recipient_wrap_roundtrip_and_rejections` (16 cases)
  - `prop_pq_hybrid_signature_roundtrip_and_rejections` (16 cases)

## Design Decisions & Requests for Integrator / Other Lanes
1. **Promote shared dependencies to root `[workspace.dependencies]` (integrator):** Consider hoisting `secrecy = { version = "0.10.3", features = ["serde"] }`, `getrandom = "0.4.4"`, `subtle = "2.6.1"`, and `proptest = { version = "1.12.0", default-features = false, features = ["std", "bit-set"] }` into root `Cargo.toml` so `basepass-core`, `basepass-ipc`, and `basepass-crypto` share one workspace definition.
2. **Optional `blake3` `zeroize` feature (integrator):** Currently root `Cargo.toml` pins `blake3 = "1.8.9"` without `features = ["zeroize"]`. Enabling `features = ["zeroize"]` on `blake3` in a future pass would allow zeroizing transient `blake3::Hasher` state in `derive_vault_item_key` and `attachment_key` as well.
3. **Decision on `ItemKey::generate() -> Self`:** Frozen seam S2 specifies an infallible signature `pub fn generate() -> Self` while global rules prohibit `unwrap()`/`expect()` in library code. Implemented `try_generate() -> Result<Self, CryptoError>` and had `generate()` match on it and `panic!` on CSPRNG failure so it never returns weak/zero key material and contains zero `unwrap()`/`expect()`.
4. **Decision on `ItemPayload` subkey separation:** `seal_item`/`open_item` internally derive a dedicated payload AEAD subkey via `blake3::derive_key("BasePass 2026 item payload key v1", item_key.as_bytes())` so `ItemKey` is never used directly as both an AEAD key and KDF input for `attachment_key`.
5. **Decision on `basepass-wasm` compatibility:** Preserved `keyed_domain_digest`, `XChaCha20Poly1305`, and `sealed_envelope` at crate root because `crates/basepass-wasm/src/lib.rs` already imports `basepass_crypto::keyed_domain_digest`.
6. **Wasm32 verification (integrator):** Verify `cargo check -p basepass-crypto --target wasm32-unknown-unknown --tests` alongside native `cargo test -p basepass-crypto`, `cargo clippy`, and `cargo fmt --check`.

## Open Questions
- None blocking wave 1. Note for wave 2 (`basepass-store`): decide whether `vault_meta` stores a random 256-bit `VaultItemKey` directly or derives it via `derive_vault_item_key(&vault_key, vault_id)` — both paths are supported cleanly via `wrap_item_key` and `wrap_item_key_with`.
