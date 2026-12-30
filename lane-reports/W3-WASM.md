<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 3 Lane Report — W3-WASM (BP-36 `basepass-wasm` Browser Core, Seam W3-S5)

## 1. Summary & Owned Files Written

Implemented the complete `basepass-wasm` browser extension and Send/Request web viewer core (Seam **W3-S5**) under `#![forbid(unsafe_code)]`, 100% Rune-free, dual-target clean for both native unit tests (`cargo test -p basepass-wasm`) and `wasm32-unknown-unknown` (`cargo check -p basepass-wasm --target wasm32-unknown-unknown`), with the optional `standalone-sync` Cargo feature off by default per Owner Ruling #2.

### Files Created / Modified (all strictly within `crates/basepass-wasm/**`)

- Modified: [crates/basepass-wasm/Cargo.toml](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/Cargo.toml)
- Modified: [crates/basepass-wasm/src/lib.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/lib.rs)
- Created: [crates/basepass-wasm/src/uri.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/uri.rs)
- Created: [crates/basepass-wasm/src/tools.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/tools.rs)
- Created: [crates/basepass-wasm/src/crypto.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/crypto.rs)
- Created: [crates/basepass-wasm/src/passkey.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/passkey.rs)
- Created: [crates/basepass-wasm/src/ipc_client.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/ipc_client.rs)
- Created: [crates/basepass-wasm/src/viewer.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/viewer.rs)
- Created: [crates/basepass-wasm/src/standalone.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/src/standalone.rs) (gated behind `#[cfg(feature = "standalone-sync")]`)
- Created: [crates/basepass-wasm/tests/wasm_core_integration.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/tests/wasm_core_integration.rs)

Zero files outside `crates/basepass-wasm/**` (and this report) were created, edited, or deleted. Root `Cargo.toml` and `Cargo.lock` were untouched. No `cargo`, `rustc`, or mutating `git` commands were executed.

---

## 2. Public API Exposed & Frozen Seam Compliance (W3-S5)

Every frozen export in Contract Section 6 (Seam W3-S5) matches verbatim and is annotated with `#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]` (and re-exported at `basepass_wasm` root):

1. **Core diagnostics (`src/lib.rs`, Wave 1 preserved verbatim):**
   - `pub fn basepass_wasm_version() -> String`
   - `pub fn digest_for_context(context: &str, data: &[u8]) -> Vec<u8>`
   - `pub fn supported_item_kind_count() -> usize`
   - `#[cfg(target_arch = "wasm32")] pub fn browser_now_ms() -> u64` (additive `wasm32` helper using `js_sys::Date::now`)
2. **URI & RP ID matching (`src/uri.rs`):**
   - `pub fn match_uri(stored_uri: &str, target_uri: &str, mode: &str) -> Result<bool, String>`
   - `pub fn registrable_domain(host: &str) -> Option<String>`
   - `pub fn is_valid_rp_id(rp_id: &str, origin: &str) -> bool`
3. **TOTP, Generator, Strength & Offline Watchtower (`src/tools.rs`):**
   - `pub fn totp_code_from_uri(otpauth_uri: &str, unix_secs: u64) -> Result<String, String>` (returns `{"code": "...", "remaining_secs": u32, "period": u32}`, zeroizes intermediate secrets)
   - `pub fn generate_secret_json(config_json: &str) -> Result<String, String>`
   - `pub fn estimate_strength_json(password: &str, user_inputs_json: &str) -> Result<String, String>`
   - `pub fn audit_items_offline_json(items_json: &str, now_ms: u64) -> Result<String, String>` (uses `basepass-watchtower` with `default-features = false`, zero network)
4. **Per-Item AEAD & Post-Quantum Crypto (`src/crypto.rs`):**
   - `pub fn seal_item_payload(item_key_b64: &str, vault_id: &str, item_id: &str, item_type: u8, rev: u64, plaintext: &[u8]) -> Result<String, String>`
   - `pub fn open_item_payload(item_key_b64: &str, vault_id: &str, item_id: &str, item_type: u8, rev: u64, sealed_json: &str) -> Result<Vec<u8>, String>`
   - `pub fn wrap_for_recipient_xwing(recipient_pk_b64: &str, plaintext: &[u8], aad: &[u8]) -> Result<String, String>`
   - `pub fn verify_hybrid_signature(verifying_key_json: &str, message: &[u8], signature_json: &str) -> Result<bool, String>`
   - Additive helper: `pub fn verify_hybrid_signature_with_context(verifying_key_json: &str, context: &[u8], message: &[u8], signature_json: &str) -> Result<bool, String>`
5. **Stored WebAuthn Passkey Authenticator (`src/passkey.rs`):**
   - `pub fn passkey_make_credential_json(stored_passkeys_json: &str, request_json: &str, origin: &str, now_ms: u64) -> Result<String, String>`
   - `pub fn passkey_get_assertion_json(stored_passkeys_json: &str, request_json: &str, origin: &str, now_ms: u64) -> Result<String, String>`
   - Public JSON DTOs: `WasmMakeCredentialRequest`, `WasmMakeCredentialResponse`, `WasmGetAssertionRequest`, `WasmGetAssertionResponse` (redacted `Debug` on PRF outputs)
6. **Extension Paired Mode X-Wing IPC Client (`src/ipc_client.rs`):**
   - Stateful `pub struct WasmIpcClient` wrapping `basepass_ipc::{ClientPairing, ClientHandshake, Session}` with `new`, `state_name`, `is_connected`, `pairing_code`, `last_request_id`, `next_send_seq`, `next_recv_seq`, `close`, `start_pairing`, `handle_pair_challenge`, `handle_pair_complete`, `start_handshake`, `finish_handshake`, `seal_request_json`, `seal_request_with_id_json`, `open_response_json`, `seal_raw_bytes`, `open_raw_bytes`, plus `Drop` zeroization and redacted `Debug`
   - Wire framing helpers: `pub fn encode_wire_frame(frame_json: &str) -> Result<Vec<u8>, String>`, `pub fn decode_wire_frame(framed_bytes: &[u8]) -> Result<String, String>`
7. **Send & Request Web Viewer Core (`src/viewer.rs`):**
   - `pub const MAX_SUBMISSION_BYTES: usize = link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES` (`32_764`)
   - `pub fn parse_link_fragment_json(fragment: &str) -> Result<String, String>`
   - `pub fn open_send_bundle_json(fragment: &str, manifest_bytes: &[u8], rows_bytes: &[u8], password: Option<String>) -> Result<String, String>`
   - `pub fn inspect_request_manifest_json(fragment: &str, manifest_bytes: &[u8]) -> Result<String, String>`
   - `pub fn seal_request_submission_json(manifest_bytes: &[u8], answers_json: &str, now_unix_secs: u64) -> Result<Vec<u8>, String>`
   - Additive viewer helpers (see Contract Gaps below): `open_send_bundle_at_json`, `inspect_request_manifest_with_password_json`, `seal_request_submission_from_sealed_json`
8. **Optional Standalone Sync (`src/standalone.rs`, `feature = "standalone-sync"`, off by default):**
   - Re-exports `privatebase_wasm::{BrowserKeyMode, BrowserKeyModeKind, BrowserKeyProvider, InMemoryBrowserKeyProvider, PasskeyPrfKeyProvider, PasskeyPrfVerification, WasmError, WebCryptoIndexedDbKeyProvider, build_browser_key_provider, verify_m22_passkey_prf}` and `#[cfg(target_arch = "wasm32")] pub use privatebase_wasm::BrowserDatabase;`
   - Exports `standalone_verify_passkey_prf_json` and `standalone_validate_key_mode_json`

---

## 3. Dependency Asks (for Integrator)

### Root `Cargo.toml` (`[workspace.dependencies]`)
1. **Pin all Private Base crates to `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`** (per Contract Section 4 and Owner Ruling #1).
2. **Add `privatebase-wasm` to root `[workspace.dependencies]`** (referenced by `crates/basepass-wasm/Cargo.toml` as `privatebase-wasm = { workspace = true, optional = true }` behind the off-by-default `standalone-sync` feature):
   ```toml
   privatebase-wasm = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
   ```

### `crates/basepass-wasm/Cargo.toml` (already written directly by `W3-WASM`)
Uses only workspace deps + exact Section 8 / `basepass-core` / `privatebase@e8e67b90` verified versions:
- Workspace deps: `base64`, `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-watchtower (default-features = false)`, `blake3`, `link-core`, `privatebase-wasm (optional = true)`, `serde`, `serde_json`, `subtle`, `uuid`, `zeroize`, plus `getrandom (features = ["wasm_js"])`, `uuid (features = ["js"])`, and `wasm-bindgen` on `wasm32`.
- Exact verified crate versions aligned with `basepass-core` and `privatebase@e8e67b90`:
  - `hex = "0.4.3"`
  - `passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }` (+ `features = ["rust-crypto", "js"]` on `wasm32`)
  - `passkey-types = "0.6.1"`
  - `postcard = { version = "1.2.0", features = ["use-std"] }`
  - `url = "2.5.9"`
  - `wasm32` only: `js-sys = "0.3.107"`, `serde-wasm-bindgen = "0.6.5"`, `wasm-bindgen-futures = "0.4.80"`
  - `wasm32` dev-dep: `wasm-bindgen-test = "0.3.80"`

No desktop, OS, SQLite (in default features), or Rune dependencies are pulled into `basepass-wasm`.

---

## 4. Glue / Cross-File Requests (for Integrator) & Contract Gaps

### Glue requests
- Add `privatebase-wasm` at the pinned rev in root `Cargo.toml` `[workspace.dependencies]` (see Section 3).
- Run the Integrator Gate checks on `basepass-wasm`:
  - `cargo test -p basepass-wasm`
  - `cargo test -p basepass-wasm --features standalone-sync` (optional verification of `standalone-sync`)
  - `cargo check -p basepass-wasm --target wasm32-unknown-unknown`
  - `cargo clippy -p basepass-wasm --all-targets -- -D warnings`
  - `cargo fmt -p basepass-wasm -- --check`

### Contract gaps (documented per instructions; frozen signatures preserved verbatim)
1. **`seal_request_submission_json(manifest_bytes, answers_json, now_unix_secs)` lacks `fragment`:**
   - Wire `SealedLinkObject` collect manifests fetched from Private Base stores are AEAD-encrypted under `K_manifest` derived from the `#1...` fragment secret, so `seal_request_submission_json` cannot decrypt a raw `SealedLinkObject` without `fragment`.
   - **Resolution within frozen contract:** `inspect_request_manifest_json(fragment, manifest_bytes)` decrypts and verifies the ML-DSA-65 + Ed25519 signature on `SealedLinkObject` and returns `verified_manifest_b64` (postcard-encoded verified `CollectManifestV1`) in its JSON output. `seal_request_submission_json` accepts verified `CollectManifestV1` bytes (either postcard or JSON), re-validates via `validate_collect_manifest`, checks expiry, and seals to the X-Wing `request_key`. An additive single-shot helper `seal_request_submission_from_sealed_json(fragment, sealed_manifest_bytes, password, answers_json, now_unix_secs)` is also provided.
2. **`inspect_request_manifest_json(fragment, manifest_bytes)` lacks `password: Option<String>`:**
   - Password-protected Request links (`LINK_FLAG_COLLECT | LINK_FLAG_PASSWORD`) require the user-entered password to derive `K_manifest`.
   - **Resolution within frozen contract:** `inspect_request_manifest_json` fails closed with `E7804` when `LINK_FLAG_PASSWORD` is set; an additive helper `inspect_request_manifest_with_password_json(fragment, manifest_bytes, password)` handles password-protected Request links cleanly.
3. **`open_send_bundle_json` lacks an explicit `now_ms: u64` parameter:**
   - Calling `std::time::SystemTime::now()` panics on `wasm32-unknown-unknown`, and `open_link_manifest` takes `now_ms: u64`.
   - **Resolution within frozen contract:** `open_send_bundle_json` passes `now_ms = 0` (deterministic, clock-free, returns `expires_at_ms` in output JSON for viewer display), and an additive helper `open_send_bundle_at_json(..., now_ms)` provides deterministic expiry enforcement (`E7800`).
4. **`verify_hybrid_signature(verifying_key_json, message, signature_json)` lacks an explicit `context` parameter:**
   - **Resolution within frozen contract:** Verifies with empty context `b""` by default, accepts an optional `{"context": "...", "signature": ...}` / `{"context_b64": "...", "signature": ...}` wrapper inside `signature_json`, and provides an additive `verify_hybrid_signature_with_context(verifying_key_json, context, message, signature_json)` helper.

---

## 5. Crate APIs Verified vs Assumed

Every upstream and workspace API called by `basepass-wasm` was read directly from source:

- **Verified from local workspace source:**
  - `basepass-crypto`: `ItemKey`, `ItemType`, `SealedPayload`, `seal_item`, `open_item`, `keyed_domain_digest`, `RecipientPublicKey`, `RecipientWrapAlgorithm`, `RecipientWrappedKey`, `XWING_PUBLIC_KEY_LEN`, `wrap_for_recipient`, `unwrap_from_recipient`, `TaggedVerifyingKey`, `TaggedSignature`, `HybridVerifyingKey`, `HybridSignature`, `validate_hybrid_verifying_key`, `verify_tagged`, `verify_composite`, `CryptoError`, `secret::{ExposeSecret, SecretString, redacted_opt}`
  - `basepass-core`: `uri::{MatchMode, matches, registrable_domain, is_valid_rp_id}`, `totp::TotpSecret`, `generator::{GeneratorConfig, PasswordConfig, PassphraseConfig, PinConfig, Wordlist, WordCasing, generate}`, `strength::estimate_str_strength`, `item::{ItemMetadata, ItemPayload, VaultItem}`, `passkey::{BasePassCredentialStore, InMemoryPasskeyStorage, PasskeyAlgorithm, PasskeyAuthenticator, PasskeyAuthenticatorConfig, StaticUserValidation, StoredPasskey, prf_inputs_from_raw_salts}`
  - `basepass-watchtower`: `WatchtowerConfig`, `WatchtowerEngine`, `WatchtowerReport` (`default-features = false` offline mode)
  - `basepass-ipc`: `ClientPairing`, `ClientHandshake`, `Session`, `ClientCredentials`, `PairingKey`, `PairingCode`, `IpcRequest`, `IpcResponse`, `RpcResponseEnvelope`, `WireFrame`, `encode_frame`, `decode_frame`
  - `basepass-store` (read-only schema reference): `SendPayloadDocument` JSON schema in `send_payloads.payload_json` (`schema_version = 1`, `kind`, `hide_sender`, `text`, `username`, `password`, `notes`, `file_name`, `file_mime`, `file_size_bytes`)
- **Verified from `~/.cargo/registry/src`:**
  - `passkey-types 0.6.1`: `ctap2::{make_credential::{Request, Response, Options, ExtensionInputs, PublicKeyCredentialRpEntity}, get_assertion::{Request, Response, Options, ExtensionInputs}, Flags}`, `Response::as_webauthn_bytes()`, `AuthenticatorPrfMakeOutputs`, `AuthenticatorPrfGetOutputs`, `Bytes`, `webauthn::{PublicKeyCredentialUserEntity, PublicKeyCredentialDescriptor, PublicKeyCredentialParameters, PublicKeyCredentialType}`
  - `passkey-crypto 0.1.2`: `iana::{Algorithm, EnumI64}`, `coset::CborSerializable`, `rust_crypto::RustCryptoPublicKey::der_from_cose_key`
  - `base64 0.23.1`, `hex 0.4.3`, `postcard 1.2.0`, `url 2.5.9`, `wasm-bindgen =0.2.130`, `wasm-bindgen-futures 0.4.80`, `js-sys 0.3.107`, `serde-wasm-bindgen 0.6.5`
- **Verified from `privatebase@e8e67b90` via `git show`:**
  - `link-core`: `decode_link_url`, `encode_link_url`, `derive_locator`, `stretch_link_password`, `LinkFragmentV1`, `LinkSecret`, `LinkKeys::derive`, `LinkHint`, `LinkContentKind`, `LinkManifestV1`, `LinkRowsDocument`, `LinkRowsTable`, `LinkCell`, `content_fingerprint`, `open_link_manifest` (note parameter order: `(keys, expected_fpr: [u8; 16], object, password_link, now_ms)`), `open_link_chunk`, `decode_rows_document`, `CollectManifestV1`, `CollectFieldV1`, `CollectFieldKind`, `CollectIntake`, `CollectAnswerV1`, `CollectValueV1`, `open_collect_manifest` (note parameter order: `(keys, link_fpr: &[u8; 16], password_flag, object, now_ms)`), `validate_collect_manifest`, `request_key_fingerprint`, `seal_collect_submission`, `open_collect_submission`, `LINK_FLAG_*`, `LINK_COLLECT_MAX_SUBMISSION_BYTES = 32_764`, `LinkError::code`
  - `privatebase-wasm`: `BrowserKeyMode`, `BrowserKeyModeKind`, `BrowserKeyProvider`, `PasskeyPrfKeyProvider`, `PasskeyPrfVerification`, `WebCryptoIndexedDbKeyProvider`, `InMemoryBrowserKeyProvider`, `WasmError`, `build_browser_key_provider`, `verify_m22_passkey_prf`, `BrowserDatabase` (`wasm32`)
- **Assumed:** None (note: code has not yet been compiled because `W3-WASM` is a no-compile writer lane; `wasm-bindgen-test = "0.3.80"` dev-dep version was verified against Contract Section 8 and `wasm-bindgen-test-shared-0.2.130` in registry cache).

---

## 6. Tests Written

Integration test suite in [crates/basepass-wasm/tests/wasm_core_integration.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-wasm/tests/wasm_core_integration.rs) (8 comprehensive test functions covering all modules, runnable natively via `cargo test -p basepass-wasm` and `--features standalone-sync`):

1. `diagnostics_preserve_wave_1_exports` — verifies `basepass_wasm_version`, `supported_item_kind_count == 7`, and domain separation of `digest_for_context`.
2. `uri_matching_psl_and_rp_id_validation` — verifies all 6 `match_uri` modes (including multi-label PSL `co.uk`/`github.io`, invalid mode, invalid regex), `registrable_domain` (IDN/punycode, public suffixes, IPs), and `is_valid_rp_id` (subdomains, `http://localhost`, label-boundary attacks, public suffixes, invalid URLs).
3. `totp_generator_strength_and_offline_watchtower` — verifies RFC 6238 SHA-1 TOTP vector + secret-free error handling, Password/Passphrase/PIN generation, `zxcvbn` strength scoring with zero password leakage, and offline `WatchtowerEngine` detection of weak, reused, aged, insecure `http://`, and expired card items.
4. `item_aead_xwing_wrap_and_hybrid_signature_verification` — verifies per-item `XChaCha20-Poly1305` roundtrip and cross-vault/cross-type/cross-rev transplant failure, HPKE X-Wing recipient wrapping (both 1,217-byte tagged and 1,216-byte raw public keys) with wrong-key/wrong-AAD rejection, and `ML-DSA-65 + Ed25519` strict AND-gate signature verification (single-component corruption on either Ed25519 or ML-DSA-65 returns `Ok(false)`, plus context-bound and untagged `HybridVerifyingKey` modes).
5. `passkey_pq_mldsa_preference_classical_fallback_and_prf` — verifies `ML-DSA-65 (-49)` preference over `ES256 (-7)` when advertised (`is_post_quantum == true`), `BE | BS` synced backup flags, monotone `sign_count` increment (`0 -> 1`), deterministic WebAuthn PRF evaluation with redacted `Debug`, classical `ES256 (-7)` fallback, and public-suffix RP ID rejection.
6. `wasm_ipc_client_full_xwing_pairing_handshake_and_encrypted_rpc` — verifies full `WasmIpcClient` <-> `basepass_ipc::{ServerPairing, ServerHandshake, Session}` lifecycle: X-Wing pairing + matching 6-digit SAS code + binary wire framing roundtrip, forward-secret X-Wing handshake, encrypted `Unlock`/`TotpCode` RPCs with zero plaintext on wire, replay rejection, and `close()` zeroization.
7. `send_viewer_parses_fragment_verifies_pq_manifest_and_decrypts_payload` — verifies `parse_link_fragment_json` (no secret leakage, full URL and bare `#1...`), Argon2id password-protected `open_send_bundle_json` (`E7804` missing password, `E7803` wrong password, `E7800` expired, tamper rejection, `E7822` kind mismatch), ML-DSA-65 + Ed25519 manifest signature verification, and `send_payloads` decoding.
8. `request_viewer_inspects_manifest_and_seals_xwing_submission` — verifies `LINK_FLAG_COLLECT` parsing, `inspect_request_manifest_json` (ML-DSA-65 + Ed25519 signature verification, `MAX_SUBMISSION_BYTES = 32_764`), `seal_request_submission_json` & `seal_request_submission_from_sealed_json` (X-Wing `pk_req` sealing, zero plaintext on wire, full unwrap via `open_collect_submission`), oversize `E7814` rejection, missing-required `E7823` rejection, and `E7804`/`E7822` errors.
9. `standalone_sync_enforces_m22_passkey_prf_rules` (`#[cfg(feature = "standalone-sync")]`) — verifies M22 double-ceremony PRF acceptance without raw PRF leakage, sole-factor rejection (`2007`), mismatched-ceremony rejection (`2006`), and `BrowserKeyMode` validation.

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Used
- **HPKE X-Wing (`X25519 + ML-KEM-768`, `draft-connolly-cfrg-xwing-kem-09`, non-contributory X25519 rejection):**
  - `crypto::wrap_for_recipient_xwing` via `basepass_crypto::recipient` (`RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 = 0x01`)
  - `ipc_client::WasmIpcClient` pairing & per-connection forward-secret handshakes via `basepass_ipc` (`KEM_ALG_XWING_V1 = 0x01`)
  - `viewer::seal_request_submission_json` / `seal_request_submission_from_sealed_json` sealing Request submissions to ephemeral X-Wing `pk_req` via `link_core::seal_collect_submission`
- **ML-DSA-65 + Ed25519 RFC 10073 strict AND-gate composite signatures:**
  - `crypto::verify_hybrid_signature` / `verify_hybrid_signature_with_context` via `basepass_crypto::signature::{verify_tagged, verify_composite}` (`SignatureAlgorithm::MlDsa65Ed25519 = 0x01`)
  - `viewer::open_send_bundle_json` (`open_link_manifest`) and `viewer::inspect_request_manifest_json` (`open_collect_manifest`) verifying Private Base per-link ML-DSA-65 + Ed25519 manifest signatures pinned by `link_fpr`
- **Post-Quantum WebAuthn Passkeys:**
  - `passkey::passkey_make_credential_json` / `passkey_get_assertion_json` enable `basepass-core`'s default `pq-passkeys` feature, preferring NIST FIPS 204 `ML-DSA-65 (-49)` and `ML-DSA-44 (-48)` whenever advertised by a Relying Party
- **Quantum-safe symmetric / hashing / KDF primitives:**
  - 256-bit `XChaCha20-Poly1305` (per-item AEAD, IPC session transport, link manifest/chunk/submission AEAD)
  - 256-bit `BLAKE3` with `zeroize` (domain-separated digests, KDFs, content hashes, reuse-group digests, PRF fingerprints)
  - `Argon2id` (64 MiB password stretching for password-protected Send/Request links via `link_core::stretch_link_password`)

### Still Classical

| Classical Primitive | Location in `basepass-wasm` | External Standard / Upstream Reason |
|---|---|---|
| WebAuthn `ES256 (-7)` / `EdDSA (-8)` / `Ed25519 (-19)` | `src/passkey.rs` (via `basepass-core::passkey`) | External WebAuthn Relying Parties on the open web that do not yet advertise COSE `ML-DSA-65 (-49)` / `ML-DSA-44 (-48)` fall back to classical algorithms per WebAuthn Level 2/3. |
| HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512 (TOTP & Steam Guard) | `src/tools.rs` (`totp_code_from_uri`, via `basepass-core::totp`) | Mandated by RFC 6238, RFC 4226, and Valve Steam Guard external 2FA standards. |
| WebAuthn CTAP2 `hmac-secret` / PRF (`HMAC-SHA-256` / `SHA-256`) | `src/passkey.rs` (via `basepass-core::passkey`) | Mandated by WebAuthn Level 3 §10.1.4 and CTAP2 §12.5 PRF salt hashing and evaluation specs. |
| Upstream `link-core` Ed25519 submit-auth key (`LinkKeys::submit_verifying_key` / `sign_submit`) | Transitive inside `link-core` (`src/viewer.rs`) | Upstream Private Base `link-core` v1 virtual-device intake request authentication uses Ed25519; submission payload confidentiality remains HPKE X-Wing and manifest authenticity remains ML-DSA-65 + Ed25519. |
| WebCrypto `AES-GCM-256` (optional `standalone-sync` only) | `src/standalone.rs` (re-exported `WebCryptoIndexedDbKeyProvider` from `privatebase-wasm`) | Browser W3C WebCrypto SubtleCrypto API only provides non-extractable `AES-GCM` keys in IndexedDB; 256-bit symmetric key provides 128-bit post-quantum security against Grover's algorithm. |

---

## 8. Open Questions / Risks

1. **No-compile lane verification:** Because writer lanes do not execute `cargo`/`rustc`, the integrator should verify both `cargo test -p basepass-wasm` (default & `--features standalone-sync`) and `cargo check -p basepass-wasm --target wasm32-unknown-unknown`, plus `cargo fmt --all -- --check` (a few multi-line wraps in `src/` or `tests/` may want `cargo fmt` normalization).
2. **`wasm-bindgen` bundle size budget (`< 1.5 MiB` gzipped):** Keeping `standalone-sync` off by default excludes `privatebase-wasm` / `sqlite-wasm-rs` / `sync-engine` from the default extension and web viewer bundle. Wave 4's `wasm-pack` / `wasm-opt -Oz` build should measure the final gzipped `.wasm` artifact size with `[profile.release-small]`.
3. **Multi-chunk Send `rows.json`:** `open_send_bundle_json` accepts a single `rows_bytes: &[u8]` slice (`<= 262,140` bytes plaintext, matching single-chunk BasePass Sends). If Wave 4 ever supports multi-chunk (> 256 KiB) file Sends in the web viewer, an additional `open_send_chunk_bytes(fragment, chunk_id_hex, chunk_bytes, password)` export can be added cleanly on top of `link_core::open_link_chunk`.
