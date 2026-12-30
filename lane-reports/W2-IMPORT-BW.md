<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-IMPORT-BW

**Board task(s):** BP-20 (Bitwarden complete + generic CSV + shared import model/commit, new crate `basepass-import`)
**Contract:** `docs/contracts/wave-2.md`

## 1. Files Written
- `crates/basepass-import/Cargo.toml` — Crate manifest for `basepass-import` (`#![forbid(unsafe_code)]`, Rune-free), declaring workspace and Section 9 dependencies plus pre-populated `keepass`, `zip`, `csv`, and `privatebase` for lane `W2-IMPORT-OTHER`.
- `crates/basepass-import/src/lib.rs` — Crate root with `#![forbid(unsafe_code)]`, all 12 frozen submodules (`backup`, `bitwarden`, `browser_csv`, `commit`, `csv_generic`, `cxf`, `dashlane`, `error`, `keepass`, `model`, `onepassword`, `proton`), and top-level re-exports.
- `crates/basepass-import/src/error.rs` — Frozen `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE` constant (Section 8.1 verbatim) and `ImportError` enum.
- `crates/basepass-import/src/model.rs` — Frozen shared import/export model (`BrowserFlavor`, `ImportFormat`, `ExportFormat`, `ImportedFolder`, `ImportedCollection`, `ImportedAttachment`, `ImportedItem`, `SkippedItem`, `ImportWarning`, `ImportPreview`, `ImportedVaultBundle::preview`, `ImportReport`, `ImportCommitOptions`) with redacted `Debug` on all secret-bearing containers and UUIDv7 ID generators.
- `crates/basepass-import/src/commit.rs` — Async preview-before-write commit engine (`commit_import`) persisting folders/tags, items, stored passkeys (`VaultStore::save_passkey`), attachments (`VaultStore::put_attachment`), and organization collection descriptors (`collections_requiring_shared_vaults`) into any `VaultStore`.
- `crates/basepass-import/src/bitwarden/mod.rs` — Public Bitwarden module exports.
- `crates/basepass-import/src/bitwarden/crypto.rs` — Bitwarden password-protected encrypted JSON KDF (`kdfType = 0` PBKDF2-SHA256, `kdfType = 1` Argon2id with SHA-256 salt hash and MiB-to-KiB conversion), HKDF-Expand (SHA-256, `"enc"` / `"mac"`), and `EncString` type 2 (`AES-256-CBC` + constant-time `HMAC-SHA256` Encrypt-then-MAC) decryption into `SecretBytes`, with unit tests.
- `crates/basepass-import/src/bitwarden/time.rs` — Dependency-free RFC 3339 / ISO-8601 UTC timestamp parser for Bitwarden `creationDate`, `revisionDate`, `deletedDate`, `passwordHistory.lastUsedDate`, and `fido2Credentials.creationDate`, with unit tests.
- `crates/basepass-import/src/bitwarden/json.rs` — Unencrypted personal & organization JSON, password-protected encrypted JSON, and account-restricted detection; maps all 5 Bitwarden item types (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey`), TOTP (`otpauth://`, `steam://`, raw Base32), URIs with `MatchMode::from_bitwarden_code`, all 4 custom field types (`text`, `hidden`, `boolean`, `linked` via `LinkedFieldTarget::from_bitwarden_linked_id`), `passwordHistory`, notes, favorite, reprompt, `fido2Credentials` (PKCS#8 DER -> canonical CBOR `COSE_Key` `StoredPasskey`), folders (with nested parent extraction), and organization collections.
- `crates/basepass-import/src/bitwarden/csv.rs` — Bitwarden personal (`folder,...`) and organization (`collections,...`) CSV importer with UTF-8 BOM stripping, multiline `Name: Value` custom fields, multi-URI splitting, TOTP parsing, and unsupported-type skipping.
- `crates/basepass-import/src/bitwarden/zip.rs` — Strictly in-memory Bitwarden `.zip` importer (`data.json` unencrypted or password-protected + `attachments/<item_id>/<file>` and `attachments/<item_id>/<att_id>/<file>`) with zip-bomb caps (`MAX_ZIP_ENTRIES = 10_000`, `MAX_ZIP_ENTRY_BYTES = 64 MiB`, `MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES = 256 MiB`) and path-traversal rejection (`enclosed_name()`), with unit test.
- `crates/basepass-import/src/csv_generic/mod.rs` — Generic CSV importer with delimiter auto-detection (`,`, `;`, `\t`), synonym header normalization, extra-column preservation as `CustomField::text`, and notes-only row promotion to `ItemType::SecureNote`.
- `crates/basepass-import/tests/bitwarden_json.rs` — Integration fixture tests for Bitwarden unencrypted personal & org JSON (all 5 item types, TOTP, 6 URI match modes, 4 custom field types, password history, real P-256 & Ed25519 PKCS#8 passkeys, redacted `Debug`), PBKDF2 & Argon2id password-protected encrypted JSON, account-restricted message check, and malformed/truncated inputs.
- `crates/basepass-import/tests/bitwarden_csv_zip_commit.rs` — Integration fixture tests for Bitwarden personal & org CSV, unencrypted & password-protected Bitwarden ZIP with attachments and traversal/truncation guards, generic CSV, and async `commit_import` (folder mode, `folders_as_tags` + `target_folder_id` mode, attachments, collections, locked-store rejection).

## 2. Public API Exposed
- `basepass_import::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, BrowserFlavor, ExportFormat, ImportCommitOptions, ImportError, ImportFormat, ImportPreview, ImportReport, ImportWarning, ImportedAttachment, ImportedCollection, ImportedFolder, ImportedItem, ImportedVaultBundle, SkippedItem, commit_import}` (also at `basepass_import::{error, model, commit}`)
- `basepass_import::model::ImportedVaultBundle::preview(&self) -> ImportPreview`
- `basepass_import::commit::commit_import(store: &dyn basepass_store::VaultStore, bundle: ImportedVaultBundle, options: &ImportCommitOptions, now_ms: u64) -> Result<ImportReport, ImportError>`
- `basepass_import::bitwarden::BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`
- `basepass_import::bitwarden::parse_bitwarden_json(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::bitwarden::parse_bitwarden_encrypted_json(bytes: &[u8], password: &SecretString, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::bitwarden::parse_bitwarden_csv(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::bitwarden::parse_bitwarden_zip(bytes: &[u8], password: Option<&SecretString>, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::csv_generic::parse_generic_csv(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`

## 3. Dependencies (with Exact Versions)
- `basepass-core.workspace = true` (Wave 1 item model, IDs, URI `MatchMode`, `TotpSecret`, `StoredPasskey`)
- `basepass-crypto.workspace = true` (Wave 1 `SecretString`, `SecretBytes`, `REDACTED`, `secret_bytes`)
- `basepass-store = { path = "../basepass-store" }` (Wave 2 `VaultStore`, `StoreError`, `TagRecord`)
- `privatebase.workspace = true` (pre-populated for `W2-IMPORT-OTHER` `backup` module)
- `base64.workspace = true` (`"0.23.1"`, EncString & passkey keyValue/credentialId/userHandle decoding)
- `getrandom.workspace = true` (`"0.4.4"`, CSPRNG bytes for UUIDv7 `ItemId`/`FolderId`/`TagRecord` generation)
- `secrecy.workspace = true` (`"0.10.3"`)
- `serde.workspace = true` (`"1.0.230"`)
- `serde_json.workspace = true` (`"1.0.157"`)
- `thiserror.workspace = true` (`"2.0.21"`)
- `uuid.workspace = true` (`"1.29.3"`, `["v7", "serde"]`)
- `zeroize.workspace = true` (`"1.9.2"`)
- `aes = { version = "0.9.4", features = ["zeroize"] }` (Bitwarden EncString AES-256-CBC)
- `argon2 = { version = "0.6.0", features = ["zeroize"] }` (Bitwarden `kdfType = 1` Argon2id)
- `cbc = { version = "0.2.1", features = ["alloc", "block-padding", "zeroize"] }` (Bitwarden EncString CBC mode + PKCS#7)
- `csv = "1.4.0"` (Bitwarden CSV, generic CSV, and pre-populated for `W2-IMPORT-OTHER`)
- `hkdf = "0.13.0"` (Bitwarden `stretchKey` RFC 5869 HKDF-Expand over SHA-256; already present in workspace `Cargo.lock`)
- `hmac = { version = "0.13.0", features = ["zeroize"] }` (Bitwarden EncString HMAC-SHA256)
- `keepass = { version = "0.18.9", features = ["save_kdbx4"] }` (pre-populated for `W2-IMPORT-OTHER`)
- `passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }` (aligned with `basepass-core`; converts Bitwarden `fido2Credentials` PKCS#8 DER private keys into canonical CBOR `COSE_Key`)
- `pbkdf2 = { version = "0.13.0", default-features = false, features = ["hmac"] }` (Bitwarden `kdfType = 0` PBKDF2-SHA256)
- `sha2 = { version = "0.11.3", features = ["zeroize"] }` (Bitwarden SHA-256 salt hashing, PBKDF2/HKDF/HMAC digest)
- `zip = { version = "9.10.1", default-features = false, features = ["deflate"] }` (Bitwarden ZIP and pre-populated for `W2-IMPORT-OTHER`)
- Dev-dependencies: `async-trait = "0.1.92"`, `tempfile = "3.27.0"`, `tokio.workspace = true`

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - `basepass-crypto`: `crates/basepass-crypto/src/{lib,secret,item}.rs`
  - `basepass-core`: `crates/basepass-core/src/{lib,ids}.rs`, `crates/basepass-core/src/item/{mod,common,types}.rs`, `crates/basepass-core/src/uri/{mod,matcher}.rs`, `crates/basepass-core/src/totp/mod.rs`, `crates/basepass-core/src/passkey/{mod,stored}.rs`
  - `basepass-store`: `crates/basepass-store/src/{lib,traits,tags}.rs` (verified `VaultStore` trait, `StoreError`, `TagRecord`, `ItemFilter`, `SearchQuery`, `SearchHit`, `TrashPurgeReport`, `PasswordHistorySnapshot`, `ActivityEvent`)
  - `aes 0.9.4`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/aes-0.9.4/{Cargo.toml,src/lib.rs}`
  - `cbc 0.2.1`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/cbc-0.2.1/{Cargo.toml,src/lib.rs,src/decrypt.rs,src/encrypt.rs}`
  - `cipher 0.5.3` & `crypto-common 0.2.2`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/cipher-0.5.3/src/{lib,block}.rs`, `crypto-common-0.2.2/src/lib.rs`
  - `hmac 0.13.0` & `digest 0.11.3`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hmac-0.13.0/{Cargo.toml,src/lib.rs}`, `digest-0.11.3/src/mac.rs`
  - `hkdf 0.13.0`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hkdf-0.13.0/{Cargo.toml,src/lib.rs}`
  - `sha2 0.11.3`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/sha2-0.11.3/{Cargo.toml,src/lib.rs}`
  - `pbkdf2 0.13.0`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/pbkdf2-0.13.0/{Cargo.toml,src/lib.rs}`
  - `argon2 0.6.0`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/argon2-0.6.0/{Cargo.toml,src/lib.rs,src/params.rs}`
  - `base64 0.23.1`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/base64-0.23.1/src/lib.rs`
  - `csv 1.4.0`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/csv-1.4.0/src/{lib,reader}.rs`
  - `zip 9.9.0` (local cache matching `9.10.1` API): `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/zip-9.9.0/{Cargo.toml,src/lib.rs,src/compression.rs,src/write.rs,src/write/options.rs,src/read/zip_archive.rs,src/read/zipfile.rs}`
  - `passkey-crypto 0.1.2`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/passkey-crypto-0.1.2/{Cargo.toml,src/lib.rs,src/rust_crypto/mod.rs}`
- **Assumed / unverified:**
  - `zip = "9.10.1"` vs locally cached `zip = "9.9.0"`: all `ZipArchive`, `ZipFile`, `ZipWriter`, `SimpleFileOptions`, and `CompressionMethod` APIs were verified in `zip-9.9.0`; `9.10.1` is semver-compatible per Section 9 (if building offline, `zip = "9.9.0"` can be substituted in `Cargo.toml`). No Private Base symbols are called directly by `W2-IMPORT-BW` (and none are assumed).

## 5. Tests Written
- `crates/basepass-import/src/bitwarden/time.rs` (`mod tests`):
  - `parses_unix_epoch_and_bitwarden_timestamps` — verifies UTC, millisecond, 7-digit `.NET` tick truncation, and `+/-HH:MM` timezone offsets.
  - `rejects_invalid_dates_and_pre_epoch` — verifies leap-year validation and pre-1970 / malformed string rejection.
- `crates/basepass-import/src/bitwarden/crypto.rs` (`mod tests`):
  - `pbkdf2_and_encstring_v2_roundtrip_and_tamper_detection` — verifies Bitwarden PBKDF2-SHA256 + HKDF-Expand + AES-256-CBC/HMAC-SHA256 round-trip, wrong-password rejection, and MAC tamper rejection before decryption.
  - `argon2id_kdf_roundtrip` — verifies Bitwarden Argon2id (`SHA-256(salt)` + `kdfMemory` MiB) round-trip.
  - `rejects_unsupported_kdf_and_encstring_types` — verifies fail-closed `UnsupportedCipher` on unknown KDF / unauthenticated EncString types and zero iterations.
- `crates/basepass-import/src/bitwarden/zip.rs` (`mod tests`):
  - `enforces_decompressed_size_cap_against_zip_bombs` — verifies `ImportError::ArchiveLimitExceeded` when an archive entry exceeds the per-entry decompressed byte cap.
- `crates/basepass-import/tests/bitwarden_json.rs`:
  - `personal_unencrypted_json_maps_all_five_types_totp_uris_fields_history_and_passkeys` — BP-20 Done-When #4: exercises all 5 Bitwarden item types (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey`), TOTP (`otpauth://` and `steam://`), all 6 URI match modes, all 4 custom field types (`text`, `hidden`, `boolean`, `linked`), `passwordHistory`, real P-256 & Ed25519 PKCS#8 `fido2Credentials`, nested folders, unknown item skipping, `ImportPreview`, and zero secret leakage in `Debug`.
  - `organization_unencrypted_json_maps_collections` — BP-20 Done-When #4: verifies organization `collections` and item `collectionIds`.
  - `password_protected_json_pbkdf2_and_argon2id_roundtrip_and_errors` — BP-20 Done-When #4: verifies PBKDF2-SHA256 and Argon2id password-protected JSON decryption, `PasswordRequired` routing from `parse_bitwarden_json`, and `InvalidCredentials` on wrong password.
  - `account_restricted_json_returns_exact_reexport_message` — BP-20 Done-When #4 & Section 8.1: verifies `ImportError::BitwardenAccountRestricted` and exact verbatim `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE` on both `parse_bitwarden_json` and `parse_bitwarden_encrypted_json`.
  - `malformed_and_truncated_json_fail_gracefully` — BP-20 Done-When #3: verifies truncated JSON and unsupported KDF fail cleanly.
- `crates/basepass-import/tests/bitwarden_csv_zip_commit.rs`:
  - `bitwarden_personal_and_org_csv_import` — BP-20 Done-When #4: verifies BOM handling, personal folders/favorite/reprompt/URIs/TOTP/multiline custom fields/notes, org `collections`, and skipped unsupported CSV types.
  - `bitwarden_zip_unencrypted_and_encrypted_with_attachments_and_guards` — BP-20 Done-When #3 & #4: verifies unencrypted and password-protected Bitwarden ZIP exports with attachments, account-restricted ZIP rejection, truncated ZIP, missing `data.json`, path-traversal rejection, and redacted attachment `Debug`.
  - `generic_csv_synonym_headers_delimiters_and_extra_columns` — verifies flexible header mapping, extra-column preservation, notes-only `SecureNote` promotion, semicolon delimiter auto-detection, and unrecognized-header failure.
  - `commit_import_folders_tags_attachments_collections_and_locked_store` — verifies `commit_import` preview-before-write into a mock `VaultStore` for folder creation, `folders_as_tags = true` + `target_folder_id`, attachment upload, organization collection reporting, and locked-store fail-fast.

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - `Argon2id` (`v0x13` via `argon2 0.6.0` with `zeroize`) for Bitwarden `kdfType = 1` exports.
  - 256-bit `HMAC-SHA256`, `HKDF-SHA256`, and `AES-256-CBC` (symmetric 256-bit primitives provide 128-bit post-quantum security margin against Grover's algorithm).
  - `passkey_crypto::rust_crypto::RustCryptoSecretKey::from_pkcs8` also transparently supports importing post-quantum NIST FIPS 204 `ML-DSA-44` (`-48`), `ML-DSA-65` (`-49`), and `ML-DSA-87` (`-50`) PKCS#8 passkey keys into `StoredPasskey` if present in future exports.
  - All imported items are committed into `VaultStore`, where BasePass seals them with 256-bit `XChaCha20-Poly1305` + `BLAKE3` and Private Base PQ-hybrid sync.
- **Still classical (with reasons, Contract Section 3.2):**
  - **Bitwarden `EncString` (`AES-256-CBC` + `HMAC-SHA256`, `PBKDF2-SHA256` / `Argon2id`):** Mandated by external Bitwarden password-protected encrypted JSON format for import compatibility; confined strictly to `crates/basepass-import/src/bitwarden/crypto.rs`.
  - **Website passkeys (`ES256` / `-7`, `EdDSA` / `-8`, `ES384` / `-35`, `ES512` / `-36`):** Forced by external W3C WebAuthn relying parties and existing Bitwarden `fido2Credentials` exports; imported verbatim into `StoredPasskey`.
  - **OpenSSH user keys (`Ed25519`, `RSA`, `ECDSA`, `sk-*`) & TOTP (`HMAC-SHA1` default):** Forced by external OpenSSH servers and RFC 6238 / Steam Guard relying parties when importing existing Bitwarden SSH key and TOTP items.

## 7. Requests for Unowned Files
1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Add `basepass-import = { path = "crates/basepass-import" }` and `basepass-store = { path = "crates/basepass-store" }` (and update Private Base git deps to `rev = "3e12d06799c0dc15796041d88f084756082569e8"` per Section 5.1).
   - Once `basepass-store` is in root `[workspace.dependencies]`, optionally switch `basepass-store = { path = "../basepass-store" }` in `crates/basepass-import/Cargo.toml` to `basepass-store.workspace = true` for stylistic uniformity.
   - If integrating fully offline without `zip 9.10.1` in cache, note `zip = "9.9.0"` is already cached locally (per Section 9) and API-compatible with all code in `basepass-import`.
2. **`deny.toml` (if needed):**
   - Ensure `keepass`, `zip`, `csv`, `hkdf`, `pbkdf2`, `aes`, `cbc`, `hmac`, `sha2`, `argon2`, `passkey-crypto` licenses (`MIT` / `Apache-2.0` / `Unlicense`) remain allowlisted.
3. **Owner Private Base project constants note (2026-12-30 addition):**
   - `W2-IMPORT-BW` operates strictly in memory over byte slices and `&dyn VaultStore`, never initializes a Private Base client, and embeds no `app_id`, publishable key, or auth issuer (zero placeholders exist in `W2-IMPORT-BW` files). No code changes were required in `basepass-import`.
