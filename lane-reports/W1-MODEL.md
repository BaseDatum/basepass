# Lane Report: W1-MODEL (BP-13 — Core Models, IDs & 6-Mode URI Matching)

**Lane:** `W1-MODEL`  
**Task:** BP-13 / T6 (models, UUIDv7 ids, 6-mode URI matching, `Cargo.toml`, `lib.rs`)  
**Contract:** `docs/contracts/wave-1.md` (frozen 2026-12-29, including Post-Quantum addendum)

---

## 1. Files Written

All files are strictly within `W1-MODEL`'s owned paths, carry SPDX license headers (`Apache-2.0 OR MIT`), enforce `#![forbid(unsafe_code)]`, contain zero `todo!()`/`unimplemented!()`/`#[ignore]`/`dbg!()`, zero `unwrap()`/`expect()` outside `#[cfg(test)]`, and perform zero OS I/O or system clock reads (`wasm32-unknown-unknown`-clean):

- `crates/basepass-core/Cargo.toml` — Dependencies for all three core lanes (`W1-MODEL`, `W1-GEN`, `W1-PASSKEY`), `[features] pq-passkeys`, `wasm32` target overrides, and `proptest` dev-dependency.
- `crates/basepass-core/src/lib.rs` — Frozen Contract S4 module layout (`ids`, `item`, `uri`, `generator`, `strength`, `totp`, `qr`, `passkey`, plus `pub use basepass_crypto::ItemType;`).
- `crates/basepass-core/src/ids.rs` — Frozen Contract S3 UUIDv7 newtypes (`VaultId`, `ItemId`, `FolderId`, `AttachmentId`).
- `crates/basepass-core/src/item/mod.rs` — `ITEM_PAYLOAD_SCHEMA_VERSION`, `ItemError`, `ItemPayload`, `VaultItem`, validation, metadata sync, and item unit tests.
- `crates/basepass-core/src/item/common.rs` — `LoginUri`, `PasswordHistoryEntry`, `LinkedFieldTarget` (full Bitwarden `linkedId` codes), `CustomField`, `CustomFieldValue`, `AttachmentMeta`, `Folder`, `ItemMetadata`.
- `crates/basepass-core/src/item/types.rs` — `LoginItem`, `NoteFormat`, `SecureNoteItem`, `CardItem`, `IdentityItem`, `SshKeyType`, `SshKeyItem`, `ApiCredentialItem`, `PasskeyItem`, `ItemContent`.
- `crates/basepass-core/src/item/seal.rs` — `SealablePayload<'a>` explicit sealing serializer (borrowed zero-allocation proxy types so secret-bearing domain structs never implement `serde::Serialize` directly).
- `crates/basepass-core/src/item/secret_serde.rs` — Internal `secrecy` (`SecretString`, `SecretBytes`) serde helpers and redacted-`Debug` helper with JSON roundtrip tests.
- `crates/basepass-core/src/uri/mod.rs` — URI module root and public re-exports.
- `crates/basepass-core/src/uri/domain.rs` — Frozen Contract S5 `registrable_domain`, `is_valid_rp_id`, `is_public_suffix`, and WHATWG IDNA domain normalization.
- `crates/basepass-core/src/uri/matcher.rs` — Frozen Contract S6 `MatchMode`, `UriError`, bounded `compile_regex`, 6-mode `matches`, `extract_primary_domain`, and unit + property tests.

---

## 2. Public API Exposed

### Crate Root (`basepass_core`) — Contract S4
- `pub mod ids;`
- `pub mod item;`
- `pub mod uri;`
- `pub mod generator;`, `pub mod strength;`, `pub mod totp;`, `pub mod qr;` (`W1-GEN`)
- `pub mod passkey;` (`W1-PASSKEY`)
- `pub use basepass_crypto::ItemType;`

### `basepass_core::ids` — Contract S3
- `pub struct VaultId(pub uuid::Uuid)`
- `pub struct ItemId(pub uuid::Uuid)`
- `pub struct FolderId(pub uuid::Uuid)`
- `pub struct AttachmentId(pub uuid::Uuid)`
- On each ID newtype: `new_v7(unix_ms: u64, rand: [u8; 10]) -> Self` (`const fn`), `from_uuid`, `as_uuid`, `timestamp_ms`, `parse_str`, `Display` (hyphenated lowercase), `FromStr`, `From<Uuid>`, `Into<Uuid>`, `AsRef<Uuid>`, `Ord`, `Hash`, `#[serde(transparent)]` (hyphenated string in JSON).

### `basepass_core::uri` — Contracts S5 & S6
- `pub fn registrable_domain(host: &str) -> Option<String>` (eTLD+1 via `psl`, normalized to lowercase ASCII punycode).
- `pub fn is_public_suffix(host: &str) -> bool`.
- `pub fn is_valid_rp_id(rp_id: &str, origin: &url::Url) -> bool` (WebAuthn Level 2/3 RP ID rules: `https` only except `http://localhost`, no IP literals, never a public suffix, exact or label-aligned suffix match).
- `pub enum MatchMode { Domain, Host, StartsWith, Exact, RegularExpression, Never }` (`serde(rename_all = "snake_case")`, `Default = Domain`, plus `from_bitwarden_code(u8)` / `to_bitwarden_code()`).
- `pub enum UriError { EmptyPattern, RegexTooLong { len, max }, RegexTooLarge { limit }, InvalidRegex(String) }`.
- Constants: `MAX_REGEX_PATTERN_BYTES = 1024`, `MAX_REGEX_COMPILED_BYTES = 256 * 1024`, `MAX_REGEX_DFA_BYTES = 256 * 1024`, `MAX_REGEX_NEST_LIMIT = 64`.
- `pub fn compile_regex(pattern: &str) -> Result<regex::Regex, UriError>`.
- `pub fn matches(stored_uri: &str, target_uri: &str, mode: MatchMode) -> Result<bool, UriError>`.
- `pub fn extract_primary_domain(uri: &str) -> Option<String>`.

### `basepass_core::item`
- `pub const ITEM_PAYLOAD_SCHEMA_VERSION: u16 = 1;`
- `pub enum ItemError` (zero secret data in `Display`/`Debug`; JSON decode/encode errors report only category/line/column).
- Non-secret metadata (`Serialize + Deserialize + Debug + Clone + PartialEq + Eq`):
  - `ItemMetadata` (`id`, `vault_id`, `item_type`, `title`, `subtitle`, `folder_id`, `favorite`, `reprompt`, `tags`, `primary_domain`, `uris`, `attachments`, `created_at_ms`, `updated_at_ms`, `deleted_at_ms`, `rev`, `key_version`; `new`, `is_deleted`, `matches_uri`).
  - `LoginUri` (`uri`, `match_mode: Option<MatchMode>`; `new`, `effective_mode`, `matches`).
  - `AttachmentMeta` (`id: AttachmentId`, `file_name`, `mime_type`, `size_bytes`, `key_ref`).
  - `Folder` (`id: FolderId`, `vault_id`, `name`, `created_at_ms`, `updated_at_ms`).
  - `LinkedFieldTarget` (all Bitwarden `LinkedIdType` codes `100..=101`, `300..=305`, `400..=418` + `Other(String)`).
  - `NoteFormat { PlainText, Markdown }`, `SshKeyType { Ed25519, Rsa, EcdsaP256, EcdsaP384, EcdsaP521, SkEd25519, SkEcdsaP256, Other(String) }`.
- Secret-bearing types (`Clone`, `Deserialize`, redacted `Debug`, intentionally **not** `Serialize`):
  - `LoginItem` (`username`, `password: Option<SecretString>`, `uris`, `totp: Option<crate::totp::TotpSecret>`, `passkeys: Vec<crate::passkey::StoredPasskey>`, `password_history: Vec<PasswordHistoryEntry>`).
  - `SecureNoteItem` (`body: SecretString`, `format: NoteFormat`).
  - `CardItem` (`cardholder_name`, `brand`, `number: Option<SecretString>`, `last_four`, `exp_month`, `exp_year`, `security_code: Option<SecretString>`, `pin: Option<SecretString>`, `billing_address`; `display_last_four`, `has_valid_exp_month`).
  - `IdentityItem` (full Bitwarden fields; `ssn`, `passport_number`, `license_number` in `SecretString`; `full_name`).
  - `SshKeyItem` (`private_key: SecretString`, `public_key`, `fingerprint`, `key_type`, `passphrase: Option<SecretString>`, `comment`).
  - `ApiCredentialItem` (`service`, `endpoint`, `key_id`, `secret: SecretString`, `secondary_secret: Option<SecretString>`, `scopes`, `expires_at_ms`, `uris`).
  - `PasskeyItem` (`passkey: crate::passkey::StoredPasskey`, `uris`).
  - `PasswordHistoryEntry` (`password: SecretString`, `last_used_at_ms`).
  - `CustomField` & `CustomFieldValue { Text(String), Hidden(SecretString), Boolean(bool), Linked(LinkedFieldTarget) }`.
  - `ItemContent` (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey`, `ApiCredential`, `Passkey`; `item_type(&self) -> ItemType`).
  - `ItemPayload` (`schema_version`, `content`, `notes: Option<SecretString>`, `custom_fields`; `new`, `item_type`, `validate`, `as_sealable`, `to_sealable_json`, `from_opened_json`, `from_opened_json_slice`).
  - `VaultItem` (`metadata`, `payload`; `new`, `item_type`, `validate`, `as_sealable_payload`, `to_sealable_json`, `sync_metadata_from_payload`).
  - `SealablePayload<'a>` (`Serialize` + redacted `Debug`, explicit sealing-only entry point).

---

## 3. New Dependencies (Exact Versions & Features)

Added to `crates/basepass-core/Cargo.toml`:

- Workspace dependencies: `basepass-crypto`, `serde`, `serde_json`, `thiserror`, `uuid`, `zeroize`
- Direct crate dependencies:
  - `async-trait = "0.1.92"` (for `W1-PASSKEY`; matches Private Base workspace)
  - `eff-wordlist = "1.0.3"` (per contract; see §7 note regarding `W1-GEN` using `diceware_wordlists`)
  - `fast_qr = "0.15.0"` (for `W1-GEN`)
  - `getrandom = "0.4.4"` (matches Private Base workspace; `wasm_js` feature enabled under `wasm32`)
  - `passkey-authenticator = { version = "0.6.1", default-features = false }` (for `W1-PASSKEY`)
  - `passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }` (for `W1-PASSKEY`; `"js"` added under `wasm32`)
  - `passkey-types = "0.6.1"` (for `W1-PASSKEY`)
  - `psl = "2.1.280"` (default `helpers` feature)
  - `regex = "1.13.2"` (matches Private Base workspace)
  - `secrecy = "0.10.3"`
  - `totp-rs = { version = "6.0.0", features = ["zeroize", "otpauth", "steam"] }` (for `W1-GEN`)
  - `url = "2.5.9"` (matches Private Base workspace)
  - `zxcvbn = "3.1.2"` (for `W1-GEN`)
- `[features]`: `pq-passkeys = []` (requested by `W1-PASSKEY`)
- `[target.'cfg(target_arch = "wasm32")'.dependencies]`:
  - `getrandom = { version = "0.4.4", features = ["wasm_js"] }`
  - `passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto", "js"] }`
  - `uuid = { workspace = true, features = ["js"] }`
- `[dev-dependencies]`:
  - `proptest = "1.12.0"` (matches Private Base workspace)

---

## 4. Crate APIs Verified From Source vs. Assumed

### Verified Directly From Source (`~/.cargo/registry/src` and Sibling Lanes)
- **`uuid 1.29.3`** (`src/builder.rs`, `src/v7.rs`, `src/external/serde_support.rs`, `Cargo.toml`): `Builder::from_unix_timestamp_millis(u64, &[u8; 10]) -> Builder` (`const fn`), `Builder::into_uuid` (`const fn`), `Uuid::get_version`, `Uuid::get_variant`, `Uuid::hyphenated`, `Uuid::parse_str`, `Serialize` emitting lowercase hyphenated string when `is_human_readable() == true`, and `js` feature on `wasm32`.
- **`secrecy 0.10.3`** (`src/lib.rs`, `Cargo.toml`): `SecretBox<T>`, `SecretString = SecretBox<str>` (`From<String>`, `From<&str>`, `Clone`, `Default`, redacted `Debug`, `ExposeSecret<str>`), `SecretSlice<u8> = SecretBox<[u8]>` (`From<Vec<u8>>`, `Clone`, redacted `Debug`, `ExposeSecret<[u8]>`), and absence of `Serialize` on `SecretString`/`SecretBox<[u8]>`.
- **`url 2.5.9`** (`src/lib.rs`, `src/host.rs`, `Cargo.toml`): `Url::parse`, `Url::host`, `Url::scheme`, `Url::is_special`, `Url::port_or_known_default`, `Host::parse`, `Host::{Domain, Ipv4, Ipv6}` (IDNA UTS #46 punycode normalization).
- **`psl 2.1.280` + `psl-types 2.0.11`** (`src/lib.rs`, `src/list.rs`, `Cargo.toml`): `psl::domain`, `psl::suffix`, `Domain::trim`, `Domain::as_bytes`, `Suffix::is_known`, `Suffix::trim`, presence of both punycode (`xn--p1ai`) and private (`github.io`) rules in `list.rs`, and wildcard fallback (`typ: None`) for unknown TLDs.
- **`regex 1.13.2`** (`src/builders.rs`, `src/error.rs`): `RegexBuilder::new`, `size_limit`, `dfa_size_limit`, `nest_limit`, `build`, `Regex::is_match`, `regex::Error::{Syntax, CompiledTooBig}` (`#[non_exhaustive]`).
- **`getrandom 0.4.4`** (`Cargo.toml`): `wasm_js` feature name.
- **`totp-rs 6.0.0`** (`Cargo.toml`, `src/lib.rs`): features `zeroize`, `otpauth`, `steam`; `wasm32`-clean defaults.
- **`zxcvbn 3.1.2`** (`Cargo.toml`) and **`proptest 1.12.0`** (`Cargo.toml`): versions and features.
- **Sibling lane seams verified directly from written workspace files:**
  - `basepass_crypto::{ItemType, secret::{ExposeSecret, SecretBytes, SecretString, secret_bytes}}` (`crates/basepass-crypto/src/{lib.rs,secret.rs}`).
  - `crate::totp::TotpSecret::from_otpauth_uri` (`crates/basepass-core/src/totp/mod.rs`).
  - `crate::passkey::StoredPasskey` (`crates/basepass-core/src/passkey/mod.rs`, `lane-reports/W1-PASSKEY.md`).

### Verified via Docs/Web (Not in Local Cargo Cache)
- `eff-wordlist 1.0.3`, `fast_qr 0.15.0`, `passkey-authenticator 0.6.1`, `passkey-types 0.6.1`, `passkey-crypto 0.1.2` (verified via `W1-PASSKEY`'s source audit and docs.rs).

### Assumed
- None for any API called by `W1-MODEL` code. Compilation and test execution were not run per writer-lane hard rules.

---

## 5. Tests Written

- **`crates/basepass-core/src/ids.rs` (6 tests, incl. 1 `proptest`):**
  - RFC 9562 UUIDv7 version/variant/timestamp verification for all 4 ID types, chronological sort order, JSON hyphenated-string roundtrip, `Display`/`FromStr` roundtrip, invalid UUID rejection, non-v7 `timestamp_ms() == None`, and `prop_v7_timestamp_and_json_roundtrip`.
- **`crates/basepass-core/src/uri/domain.rs` (5 tests):**
  - `registrable_domain` on standard domains, multi-label ICANN (`bbc.co.uk`) and Private (`alice.github.io`) eTLDs, IDN/punycode (`münchen.de` / `xn--mnchen-3ya.de`, `пример.рф` / `xn--e1afmkfd.xn--p1ai`), IP/localhost/malformed rejection, `is_public_suffix`, and full WebAuthn `is_valid_rp_id` coverage (subdomains, multi-label eTLDs, public-suffix rejection, `http://localhost` exception vs `http://example.com` rejection, label-boundary `evil-example.com`, IP rejection, ports/trailing dots).
- **`crates/basepass-core/src/uri/matcher.rs` (8 tests, incl. 2 `proptest`s):**
  - `MatchMode` serde names & Bitwarden `0..=5` codes, all 6 match modes (`Domain`, `Host`, `StartsWith`, `Exact`, `RegularExpression`, `Never`), multi-label eTLDs (`co.uk`, `github.io`), IDN/punycode equivalence, default vs explicit ports, IPv4/IPv6 canonicalization, `androidapp://` scheme isolation, ReDoS bounds (linear-time execution of `^(a+)+$`, 1 KiB pattern-length rejection, compiled NFA size-limit rejection on `a{100000}`, AST nesting-limit rejection, syntax error handling), `extract_primary_domain`, and `proptest` invariants.
- **`crates/basepass-core/src/item/secret_serde.rs` (1 test):**
  - `SecretBytes` required + optional JSON roundtrip.
- **`crates/basepass-core/src/item/mod.rs` (4 tests):**
  - Full `LoginItem` (username, password, multiple URIs, `TotpSecret`, password history, notes, all 4 `CustomFieldValue` variants, attachments, tags, folder, favorite, reprompt) sealing roundtrip + `Debug` redaction check asserting zero secret leakage; `SecureNoteItem`, `CardItem`, `IdentityItem`, `SshKeyItem`, `ApiCredentialItem` sealing roundtrip + `Debug` redaction; `VaultItem` validation (`TypeMismatch`, `EmptyTitle`, `InvalidAttachment`, `InvalidCardExpiryMonth`); Bitwarden `LinkedFieldTarget` roundtrip.

---

## 6. Post-Quantum

- `W1-MODEL` performs no asymmetric cryptography itself; all vault/item AEAD sealing and hybrid post-quantum key wrapping/signing live in `basepass-crypto` and Private Base `sealed-envelope` (256-bit `XChaCha20-Poly1305` + `BLAKE3` for items/attachments, X-Wing `X25519 + ML-KEM-768` for recipient wrapping, `ML-DSA-65 + Ed25519` for signatures).
- **PQ-agile data model design:**
  - `ItemPayload` carries `schema_version: u16` for forward-compatible schema rotation.
  - `ItemMetadata` carries `key_version: u32` and `rev: u64` matching `basepass-crypto`'s quantum-safe AAD layouts (`vault_id || item_id || key_ver` and `vault_id || item_id || item_type || rev`).
  - `AttachmentMeta` stores an opaque `key_ref: String` (no hardcoded classical key format).
  - `SshKeyType` includes `Other(String)` so future standardized post-quantum SSH key types (e.g. OpenSSH ML-DSA / hybrid keys) store cleanly without schema breaks.
  - `crates/basepass-core/Cargo.toml` wires `W1-PASSKEY`'s `pq-passkeys` feature and `passkey-crypto` (`rust-crypto`, ML-DSA `-48`/`-49` capable) without adding any extra PQ crate.

### Still Classical (with reasons)
- **`SshKeyItem` (`SshKeyType` variants `Ed25519`, `Rsa`, `EcdsaP256`/`P384`/`P521`, `SkEd25519`, `SkEcdsaP256`):** Forced by external standard (OpenSSH / RFC 4253 / RFC 8709 servers require classical user authentication key types today; `Other(String)` is provided for future PQ SSH key types).
- **`LoginItem.totp` (`crate::totp::TotpSecret`):** References external website TOTP/HOTP secrets (RFC 6238 / RFC 4226 / Steam), mandated by external relying parties (note: HMAC itself is symmetric and quantum-resistant).
- **`PasskeyItem.passkey` & `LoginItem.passkeys` (`crate::passkey::StoredPasskey`):** Stores external website WebAuthn/FIDO2 passkeys whose algorithms (`ES256`/`Ed25519`, or `ML-DSA` `-48`/`-49` behind `pq-passkeys`) are dictated by external relying parties and W3C WebAuthn.

---

## 7. Requests for Other Lanes / Integrator

1. **Integrator — `eff-wordlist` vs `diceware_wordlists` in `crates/basepass-core/Cargo.toml`:** `W1-GEN`'s `src/generator/passphrase.rs` currently imports `diceware_wordlists::{EFF_LONG_WORDLIST, EFF_SHORT_WORDLIST_1, EFF_SHORT_WORDLIST_2_0}` (`diceware_wordlists = "1.2.3"`), whereas the contract and `W1-MODEL` prompt specified `eff-wordlist = "1.0.3"`. We kept `eff-wordlist = "1.0.3"` in `Cargo.toml` per our contract; please check `lane-reports/W1-GEN.md` and swap to (or add) `diceware_wordlists` when integrating.
2. **Integrator — Promote shared dependencies to root `[workspace.dependencies]`:** Move shared crates (`secrecy`, `url`, `regex`, `getrandom`, `async-trait`, `proptest`, etc.) into root `Cargo.toml` per the contract once all wave-1 lanes land, and verify `cargo check --target wasm32-unknown-unknown -p basepass-core`, `cargo test -p basepass-core`, `cargo clippy --workspace --all-targets`, and `cargo fmt --all -- --check`.
3. **Integrator — `ItemType` derives in `basepass-crypto`:** Verified `ItemMetadata` only requires `Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize` on `basepass_crypto::ItemType` (already satisfied by `W1-CRYPTO`).

---

## 8. Open Questions & Decisions Recorded

1. **Compile-time sealing guard (`SealablePayload`):** Rather than deriving `serde::Serialize` directly on `VaultItem` or `ItemPayload` (which would allow accidental plaintext serialization into logs or IPC messages), secret-bearing structs intentionally omit `Serialize` and serialize exclusively through `SealablePayload<'a>` (`payload.as_sealable()` / `payload.to_sealable_json()`).
2. **Regex case sensitivity:** `MatchMode::RegularExpression` follows standard Rust `regex` semantics (case-sensitive by default; `(?i)` opt-in inside the pattern) with strict bounds (`MAX_REGEX_PATTERN_BYTES = 1024`, `MAX_REGEX_COMPILED_BYTES = 256 KiB`, `MAX_REGEX_DFA_BYTES = 256 KiB`, `MAX_REGEX_NEST_LIMIT = 64`). If Bitwarden import (BP-20) needs case-insensitive matching for imported regexes, it can prefix `(?i)` on import.
3. **Schemeless stored URIs:** In `MatchMode::Domain` and `MatchMode::Host`, schemeless stored URIs (e.g. `example.com` or `example.com:8443`) are parsed with a default `https://` scheme so IDNA normalization and explicit ports work consistently while failing closed against plaintext `http://` under `Host` mode.
4. **Encrypted item notes:** `ItemPayload.notes` is wrapped in `Option<SecretString>` rather than placed in `ItemMetadata`, because users routinely store recovery codes, PINs, and security answers in item notes.
