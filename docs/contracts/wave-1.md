# BasePass Wave 1 Contract

Status: frozen for wave 1 (2026-12-29). Base commit: `8318e2c` on `main` of https://github.com/BaseDatum/basepass.
Board: project BasePass. Wave 1 covers BP-10, BP-11, BP-12, BP-13, BP-14 and BP-22.
BP-15 (basepass-store) waits for the Private Base vault-facade and is wave 2.

## How wave 1 works

1. Six writer lanes write code at the same time in this one checkout. Writers never compile, never run cargo, rustc, tests or any build, and never run git commands that change anything (no add, commit, stash, checkout, reset).
2. Each lane writes only the files it owns (table below). If it needs a change in a file it does not own, it writes the request in its lane report.
3. Each lane finishes with `lane-reports/<LANE>.md`: files written, the public API it exposes, new dependencies with exact versions, which crate APIs it read from the source and which it assumed, the tests it wrote, and open questions.
4. Then one integrator wires the workspace, makes everything compile, makes fmt, clippy and tests pass, commits and pushes `main`.

## Global rules

- Do not reinvent the wheel. Anything Private Base does not provide comes from a mature third-party crate. Never hand-roll crypto primitives, encodings, TOTP, password strength, URL/PSL parsing, QR, passkey/CTAP logic or socket transport.
- Private Base crates are not published. Use them as git dependencies on `https://github.com/BaseDatum/privatebase.git`, always through `[workspace.dependencies]` with one exact `rev` for all of them. Lanes do not edit the root `Cargo.toml`.
- Third-party crates: each lane writes them into its own crate's `Cargo.toml` with an explicit version (`foo = "1.2.3"`) and lists them in its report. The integrator moves shared ones into `[workspace.dependencies]`. Before you use a crate API, read it: the source is under `~/.cargo/registry/src/*/<crate>-<version>/` when it is there; otherwise read docs.rs. Say in the report which APIs you could not verify.
- `#![forbid(unsafe_code)]` in every wave-1 crate (basepass-platform may use `#![deny(unsafe_code)]` with local, documented `allow` only if a dependency forces it; prefer zero).
- Secrets: every secret value lives in `secrecy` types, zeroizes on drop, and has a redacted `Debug`/`Display`. Never log, format or serialize a secret in plaintext except into a payload that is about to be encrypted.
- `basepass-core`, `basepass-crypto` and `basepass-ipc` must stay wasm32-clean: no I/O, no threads, no `std::time::SystemTime::now()` (take the time as an argument), `getrandom` with the `wasm_js` backend on wasm32.
- Tests: every module ships unit tests; use published test vectors (RFC 6238/4226, WebAuthn, WCAG formulas) where they exist. No `todo!()`, `unimplemented!()` or `#[ignore]` left behind.
- Edition 2024, rust 1.94. No `unwrap()`/`expect()` in library code outside tests.
- Licence header on every new file: `// SPDX-FileCopyrightText: 2026 BaseDatum` and `// SPDX-License-Identifier: Apache-2.0 OR MIT`.
- Never write the old name `orchidb` anywhere. The platform is "Private Base".

## File ownership

| Lane | Task | Owns |
|---|---|---|
| W1-THEME | BP-10 + BP-11 | `tokens/**`, `xtask/Cargo.toml`, `xtask/src/main.rs` (add a `tokens` subcommand; keep the existing brand subcommand working), `xtask/src/tokens/**`, `xtask/tests/**`, generated `extension/tokens/**`, `web/tokens/**`, `platforms/apple/BasePassTokens/**`, `platforms/android/tokens/**`, `crates/basepass-theme/**` |
| W1-CRYPTO | BP-12 | `crates/basepass-crypto/**` |
| W1-MODEL | BP-13 (models, ids, URI matching) | `crates/basepass-core/Cargo.toml`, `crates/basepass-core/src/lib.rs`, `src/ids.rs`, `src/item/**`, `src/uri/**` |
| W1-GEN | BP-13 (generator, strength, TOTP, QR) | `crates/basepass-core/src/generator/**`, `src/strength/**`, `src/totp/**`, `src/qr/**` |
| W1-PASSKEY | BP-14 | `crates/basepass-core/src/passkey/**` |
| W1-IPC | BP-22 | `crates/basepass-ipc/**`, `crates/basepass-platform/**` |
| integrator | | root `Cargo.toml`, `Cargo.lock`, `deny.toml`, `.github/**`, anything needed to make it build |

W1-GEN and W1-PASSKEY do not own `basepass-core/Cargo.toml`: they list their dependencies in their report and the integrator adds them. W1-MODEL adds to `Cargo.toml` the dependencies it knows the other two need (listed below) so the crate already names them.

## Frozen seams

These names and signatures are fixed. A lane may add more public items, but not rename or change these.

### S1 — secret types (W1-CRYPTO provides, everyone uses)

```rust
// crates/basepass-crypto/src/secret.rs
pub use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString}; // secrecy = "0.10.3"
pub type SecretBytes = SecretBox<[u8]>;
pub fn secret_bytes(v: Vec<u8>) -> SecretBytes; // moves v in, no copy left behind
```
`basepass_crypto::secret` is a public module. `basepass-core` and `basepass-ipc` depend on `basepass-crypto` for these types (and nothing heavier).

### S2 — crypto API shape (W1-CRYPTO)

```rust
pub struct VaultKey(/* 32 bytes, zeroizing */);    // root key of one vault, from the Private Base unlock
pub struct ItemKey(/* 32 bytes, zeroizing */);     // random per item
pub struct WrappedItemKey { pub key_ver: u32, pub nonce: [u8; 24], pub ciphertext: Vec<u8> } // serde
pub struct SealedPayload { pub nonce: [u8; 24], pub ciphertext: Vec<u8> }                    // serde
pub enum ItemType { Login, SecureNote, Card, Identity, SshKey, ApiCredential, Passkey }       // serde, #[repr(u8)] stable codes 1..=7
impl ItemKey { pub fn generate() -> Self; }
pub fn wrap_item_key(vault: &VaultKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, key_ver: u32, key: &ItemKey) -> Result<WrappedItemKey, CryptoError>;
pub fn unwrap_item_key(vault: &VaultKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, w: &WrappedItemKey) -> Result<ItemKey, CryptoError>;
pub fn seal_item(key: &ItemKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, item_type: ItemType, rev: u64, plaintext: &[u8]) -> Result<SealedPayload, CryptoError>;
pub fn open_item(key: &ItemKey, vault_id: uuid::Uuid, item_id: uuid::Uuid, item_type: ItemType, rev: u64, sealed: &SealedPayload) -> Result<SecretBytes, CryptoError>;
pub fn attachment_key(item: &ItemKey, attachment_id: uuid::Uuid) -> ItemKey; // BLAKE3 derive_key, context "BasePass 2026 attachment key v1"
#[derive(thiserror::Error, Debug)] pub enum CryptoError { /* no secret data in messages */ }
```
AAD layouts are exactly as in BP-12 (`vault_id || item_id || key_ver` for wrapping; `vault_id || item_id || item_type || rev` for payloads), big-endian integers, each prefixed by a 1-byte domain tag (`0x01` wrap, `0x02` payload). `basepass-crypto` does not depend on `basepass-core` (core depends on crypto, not the other way). `crate::ItemType` is the canonical type code; `basepass-core` re-uses it.

### S3 — ids (W1-MODEL)

```rust
// crates/basepass-core/src/ids.rs — UUIDv7 newtypes, serde as hyphenated strings
pub struct VaultId(pub uuid::Uuid); pub struct ItemId(pub uuid::Uuid);
pub struct FolderId(pub uuid::Uuid); pub struct AttachmentId(pub uuid::Uuid);
impl ItemId { pub fn new_v7(unix_ms: u64, rand: [u8; 10]) -> Self; } // same for the others; no clock reads inside core
```

### S4 — module layout of basepass-core (W1-MODEL writes lib.rs)

```rust
#![forbid(unsafe_code)]
pub mod ids; pub mod item; pub mod uri;          // W1-MODEL
pub mod generator; pub mod strength; pub mod totp; pub mod qr; // W1-GEN
pub mod passkey;                                 // W1-PASSKEY
pub use basepass_crypto::ItemType;
```
Each module has its own error type (`uri::UriError`, `generator::GeneratorError`, `totp::TotpError`, `passkey::PasskeyError`, `item::ItemError`). There is no crate-wide error enum in wave 1.

### S5 — types other lanes reference

- W1-GEN provides `totp::TotpSecret` (serde, `Clone`, redacted `Debug`; holds the secret as `SecretBox<[u8]>` with a serde helper; algorithm SHA1/SHA256/SHA512/Steam, digits, period, issuer, account) with `TotpSecret::from_otpauth_uri(&str) -> Result<Self, TotpError>`, `to_otpauth_uri(&self) -> SecretString`, `code_at(&self, unix_secs: u64) -> Result<TotpCode, TotpError>` and `TotpCode { pub code: SecretString, pub remaining_secs: u32 }`.
- W1-PASSKEY provides `passkey::StoredPasskey` (serde, `Clone`, redacted `Debug`): credential id, rp id, user handle, user name, display name, algorithm, the private key as secret bytes, sign count, backup flags, creation time, and the PRF/hmac-secret seed as secret bytes.
- W1-MODEL's item model references them as `crate::totp::TotpSecret` (in `Login`) and `crate::passkey::StoredPasskey` (in the passkey item). It must not define its own versions.
- W1-MODEL provides for W1-PASSKEY: `uri::registrable_domain(host: &str) -> Option<String>` (eTLD+1 via `psl`) and `uri::is_valid_rp_id(rp_id: &str, origin: &url::Url) -> bool` (WebAuthn RP ID rules: rp_id equals the origin host or is a registrable suffix of it, never a public suffix, origin must be https except `localhost`).

### S6 — URI match modes (W1-MODEL)

`uri::MatchMode { Domain, Host, StartsWith, Exact, RegularExpression, Never }` — same six modes and meaning as Bitwarden (`Domain` = same eTLD+1, `Host` = same host and port), serde names `domain`, `host`, `starts_with`, `exact`, `regular_expression`, `never`. Regex matching uses `regex` with a size limit and no backtracking blow-up (the `regex` crate is linear-time; also cap pattern length at 1 KiB and compiled size). This mapping is what the Bitwarden importer (BP-20) will rely on.

### S7 — IPC (W1-IPC)

`basepass-ipc` defines the messages; `basepass-platform::ipc` provides the transport. The wire is a 4-byte big-endian length prefix + one serde JSON object, max 1 MiB per frame, versioned with `"v": 1`. Request/response enums are `#[serde(tag = "op")]`. Ids travel as UUID strings; `basepass-ipc` does not depend on `basepass-core`. The session handshake is X25519 (`x25519-dalek`) then XChaCha20-Poly1305 frames with counter nonces; the pairing secret and session keys are zeroizing.

## Dependencies already chosen (use these, not alternatives)

secrecy 0.10.3, zeroize 1.9.2, chacha20poly1305 0.11.0, blake3 1.8.9, getrandom (version Private Base uses; check its Cargo.lock), url 2.5.9, psl 2.1.280, regex (latest 1.x), eff-wordlist 1.0.3, zxcvbn 3.1.2, totp-rs 6.0.0 (features zeroize, otpauth, steam), fast_qr 0.15.0, passkey-authenticator 0.6.1, passkey-types 0.6.1, interprocess 2.4.11, x25519-dalek (version Private Base uses), serde/serde_json/thiserror/uuid from the workspace, rune at the pinned workspace rev (theme only), proptest for property tests.

If a version above does not exist or does not fit, pick the nearest working one and say so in the report.

## Post-quantum (owner ruling 2026-12-29, binding on every lane)

BasePass is post-quantum anywhere it can be. Reuse Private Base's primitives; add no other PQ crates and roll no crypto.

- Wrapping a key to a public key (sharing, agent seats, device enrolment, recovery to a device, browser-extension pairing): X-Wing (X25519 + ML-KEM-768), crate `x-wing = { version = "0.1.1", features = ["zeroize"] }`, or `hpke = { version = "0.15.3", features = ["mlkem", "x25519", "chacha", "hkdfsha2", "alloc", "getrandom"] }`, as in /Users/sky/Develop/BaseDatum/privatebase/Cargo.toml and crates/sealed-envelope. Never bare X25519.
- Signatures BasePass makes (audit log, export signatures, item provenance, agent grants): the ML-DSA-65 + Ed25519 composite in privatebase crates/sealed-envelope/src/signature.rs (pk = mldsaPK || ed25519PK, sig = mldsaSig || ed25519Sig). Never Ed25519 alone.
- Every wrapped-key and signature format carries an algorithm id byte so the scheme can be rotated.
- TLS: rustls 0.23 with `prefer-post-quantum` (X25519MLKEM768). iroh >= 1.7 (hybrid key exchange by default). Any off-machine channel or pairing handshake uses hybrid PQ key exchange.
- Already quantum-safe, unchanged: XChaCha20-Poly1305 with 256-bit keys, BLAKE3, Argon2id, HMAC.
- Stays classical only where an outside standard forces it: website passkeys (ES256/Ed25519; also accept ML-DSA COSE -48/-49 if passkey-types supports it cleanly behind a feature), FIDO2 hardware keys, SSH key types, TOTP. Each lane lists these under "Still classical" with the reason.
- Every lane report has a "Post-quantum" section saying what it did for this.
