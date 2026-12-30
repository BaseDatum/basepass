<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-IMPORT-OTHER

**Board task(s):** BP-20 (KDBX, 1PUX, Proton Pass, Dashlane, browser CSV, `.privatebase-backup`, FIDO CXF modules in `basepass-import`)
**Contract:** `docs/contracts/wave-2.md`

## 1. Files Written
- `crates/basepass-import/src/keepass/mod.rs` — KeePass `.kdb` / `.kdbx` v3 & v4 importer (`import_kdbx`) and KDBX 4.1 exporter (`export_kdbx`) built on `keepass 0.18.9` (`save_kdbx4`), preserving nested groups, Recycle Bin skipping, TOTP (`otp`, KeePass 2.x `TimeOtp-*`, TrayTOTP/KP2A `TOTP Seed` + `TOTP Settings` including Steam), extra URLs + `MatchMode`, protected/unprotected/boolean/linked custom fields, entry password history, stored passkeys, tags, timestamps, and binary attachments strictly in memory.
- `crates/basepass-import/src/onepassword/zip_guard.rs` — Shared hardened in-memory ZIP archive reader enforcing entry count (`10_000`), per-entry uncompressed size (`64 MiB`), total uncompressed size (`256 MiB`), actual streaming `Read::take` decompression bounds, and `enclosed_name()` path-traversal rejection.
- `crates/basepass-import/src/onepassword/mod.rs` — 1Password `.1pux` ZIP importer (`import_1pux`) parsing `export.data` and embedded `files/<documentId>__<fileName>` attachments for Login (`001`), Credit Card (`002`), Secure Note (`003`), Identity (`004`), Password (`005`), Document (`006`), API Credential (`112`), SSH Key (`114`), and fallback categories, preserving vaults as folders, TOTP, URLs, password history, custom fields, tags, and attachments.
- `crates/basepass-import/src/proton/mod.rs` — Proton Pass ZIP/JSON importer (`import_proton_zip`) mapping vaults, Login (including TOTP, URLs, stored passkeys, ZIP attachments), Note, Credit Card, Identity, SSH Key, Alias, and extra fields; detects outer ASCII-armored/binary OpenPGP archives, inner `.pgp`/`.gpg` entries, and `"encrypted": true` payloads with an actionable `ImportError::UnsupportedCipher` message.
- `crates/basepass-import/src/dashlane/mod.rs` — Dashlane JSON (`import_dashlane_json`) and CSV (`import_dashlane_csv`) importers covering logins (`AUTHENTIFIANT`, `subdomainOnly` -> `MatchMode::Host`, TOTP, secondary logins, categories), payment cards, secure notes, and identities/personal info with UTF-8 BOM handling.
- `crates/basepass-import/src/browser_csv/mod.rs` — Browser password CSV importer (`import_browser_csv`) for Chrome, Safari (with `OTPAuth` TOTP URIs), Firefox (`httpRealm`, `formActionOrigin`, timestamps, `chrome://FirefoxAccounts` skip), Edge, and `BrowserFlavor::AutoDetect`.
- `crates/basepass-import/src/backup/mod.rs` — Private Base `.privatebase-backup` export (`export_privatebase_backup`, `export_privatebase_backup_with_warnings`) and Recovery Kit restoration (`recover_privatebase_backup`, `recover_privatebase_backup_with_options`, `recover_privatebase_backup_with_warnings`) delegating directly to `privatebase::PrivateBase::recovery().export_backup(...)` and `privatebase::PrivateBase::recover(...)` / `recover_with(...)`, plus the mandatory v1 attachment-exclusion warning (`PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING`, `privatebase_backup_v1_warning`).
- `crates/basepass-import/src/cxf/mod.rs` — FIDO Alliance Credential Exchange Format (CXF) JSON importer (`import_cxf_json`) and exporter (`export_cxf_json`) supporting full lossless round-trip of all 7 BasePass item types including stored WebAuthn/FIDO2 passkeys (COSE private keys, classical and post-quantum ML-DSA algorithm IDs, backup flags, sign counts, PRF seeds), logins, TOTP, URIs, password history, notes, cards, identities, SSH keys, API credentials, custom fields, tags, and collections into zeroizing `SecretBytes`.
- `crates/basepass-import/tests/other_formats_tests.rs` — Comprehensive fixture, round-trip, and malformed/truncated-archive integration test suite covering all 7 modules.

## 2. Public API Exposed
- `basepass_import::keepass::import_kdbx(bytes: &[u8], password: Option<&SecretString>, keyfile: Option<&SecretBytes>, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::keepass::export_kdbx(items: &[VaultItem], attachments: &HashMap<ItemId, Vec<ImportedAttachment>>, password: &SecretString, now_ms: u64) -> Result<SecretBytes, ImportError>`
- `basepass_import::onepassword::import_1pux(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::proton::import_proton_zip(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::dashlane::import_dashlane_json(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::dashlane::import_dashlane_csv(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::browser_csv::import_browser_csv(bytes: &[u8], flavor: BrowserFlavor, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::backup::{PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE, PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING, privatebase_backup_v1_warning}`
- `basepass_import::backup::export_privatebase_backup(pb: &privatebase::PrivateBase, dest: &Path) -> Result<privatebase::BackupExportReport, ImportError>`
- `basepass_import::backup::export_privatebase_backup_with_warnings(pb: &privatebase::PrivateBase, dest: &Path) -> Result<(privatebase::BackupExportReport, Vec<ImportWarning>), ImportError>`
- `basepass_import::backup::recover_privatebase_backup(backup_path: &Path, target_db_path: &Path, kit_words: &SecretString) -> Result<privatebase::PrivateBase, ImportError>` *(async)*
- `basepass_import::backup::recover_privatebase_backup_with_options(backup_path: &Path, target_db_path: &Path, kit_words: &SecretString, options: privatebase::Options) -> Result<(privatebase::PrivateBase, Vec<ImportWarning>), ImportError>` *(async)*
- `basepass_import::backup::recover_privatebase_backup_with_warnings(backup_path: &Path, target_db_path: &Path, kit_words: &SecretString) -> Result<(privatebase::PrivateBase, Vec<ImportWarning>), ImportError>` *(async)*
- `basepass_import::cxf::import_cxf_json(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `basepass_import::cxf::export_cxf_json(items: &[VaultItem], exporter_name: &str, now_ms: u64) -> Result<SecretBytes, ImportError>`

## 3. Dependencies (with Exact Versions)
All dependencies below are already present in `crates/basepass-import/Cargo.toml` (owned by `W2-IMPORT-BW`):
- `keepass = { version = "0.18.9", features = ["save_kdbx4"] }` (KDB/KDBX3/KDBX4 parsing and KDBX4.1 saving)
- `zip = { version = "9.10.1", default-features = false, features = ["deflate"] }` (in-memory 1PUX and Proton Pass ZIP reading; `ZipWriter` in tests)
- `csv = "1.4.0"` (Dashlane CSV and Chrome/Safari/Firefox/Edge browser CSV parsing)
- `base64.workspace = true` (`"0.23.1"`, CXF & Proton passkey Base64/Base64URL encoding and decoding)
- `serde.workspace = true` (`"1.0.230"`) and `serde_json.workspace = true` (`"1.0.157"`) (1PUX, Proton, Dashlane, and FIDO CXF JSON serialization/deserialization)
- `uuid.workspace = true` (`"1.29.3"`, `["v7", "serde"]`) (KeePass recycle bin UUID matching & UUIDv7 IDs)
- `zeroize.workspace = true` (`"1.9.2"`) and `secrecy.workspace = true` (`"0.10.3"`) (secret wiping on error paths and zeroizing secret containers)
- `basepass-core.workspace = true`, `basepass-crypto.workspace = true`, `basepass-store = { path = "../basepass-store" }`, `privatebase.workspace = true`
- Dev-dependencies used in `tests/other_formats_tests.rs`: `passkey-crypto = "0.1.2"` (already a normal dep in `Cargo.toml`), `tempfile = "3.27.0"`, `tokio.workspace = true`

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - `basepass-crypto`: `crates/basepass-crypto/src/{lib,secret}.rs` (`SecretString`, `SecretBytes`, `ExposeSecret`, `REDACTED`, `secret_bytes`, `secret_string`, `keyed_domain_digest`)
  - `basepass-core`: `crates/basepass-core/src/{ids.rs, item/{mod,common,types}.rs, totp/mod.rs, uri/{mod,matcher}.rs, passkey/{mod,stored,tests}.rs}`
  - `basepass-import` (owned by `W2-IMPORT-BW`): `crates/basepass-import/{Cargo.toml, src/{lib,error,model}.rs}`
  - `privatebase` at pinned rev `3e12d06799c0dc15796041d88f084756082569e8`:
    - `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:crates/privatebase/src/lib.rs`
    - `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:crates/privatebase/src/recovery.rs`
    - `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:crates/privatebase/src/recovery/approval.rs`
    - `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:crates/sync-engine/src/account_recovery/types.rs` (`BackupExportReport`)
    - `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:crates/sync-engine/src/account_recovery/kit.rs` (`RecoveryKit::reveal_words`)
    - `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:crates/privatebase/tests/recover_platform_key.rs` (`Options::new().keystore(...).network_enabled(false).lan_discovery(false)`, `PrivateBase::open_with`, `PrivateBase::recover_with`, `QueryResult::rows`, `QueryRowExt::as_str`)
  - `keepass 0.18.9` (exact published crate archive from `crates.io`): `keepass-0.18.9/{Cargo.toml, src/{lib,config,error}.rs, src/key/mod.rs, src/db/{mod,open,save,fields,otp}.rs, src/db/types/{mod,group,entry,value,attachment,history,times,meta}.rs}`
  - `chrono 0.4.46` (transitive dep of `keepass 0.18.9`): `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/chrono-0.4.46/src/naive/datetime/mod.rs` (`NaiveDateTime::and_utc`, `impl Add<std::time::Duration> for NaiveDateTime`)
  - `zip 9.9.0` (semver-compatible local cache for `9.10.1`): `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/zip-9.9.0/src/{lib,write}.rs`, `src/read/{mod,zip_archive,zipfile}.rs` (notably verified `ZipFile::name(&self) -> ZipResult<Cow<'_, str>>`)
  - `csv 1.4.0`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/csv-1.4.0/src/lib.rs`
  - `base64 0.23.1`: `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/base64-0.23.1/src/engine/general_purpose/mod.rs`
- **Assumed / unverified:**
  - `zip = "9.10.1"` vs locally inspected `zip = "9.9.0"`: all used `ZipArchive`, `ZipFile`, `ZipWriter`, and `SimpleFileOptions` APIs were verified in `zip-9.9.0` and remain semver-compatible in `9.10.1` (if building offline, `zip = "9.9.0"` can be substituted). Zero Private Base symbols were assumed.

## 5. Tests Written
- `crates/basepass-import/tests/other_formats_tests.rs`:
  - `keepass_export_and_reimport_roundtrip_all_fields_and_attachments` — BP-20 Done-When #1 & #2: exports all 7 BasePass item types (Login with TOTP, 2 URIs + MatchModes, 4 custom field types, 2 password history entries, ES256 passkey, tags, favorite/reprompt, notes, 2 binary attachments; SecureNote; Card; Identity; SshKey; ApiCredential; standalone Ed25519 Passkey) via `export_kdbx`, verifies wrong password -> `InvalidCredentials`, re-imports via `import_kdbx`, and asserts full field, attachment, and passkey round-trip fidelity.
  - `keepass_groups_totp_variants_keyfile_and_errors` — BP-20 Done-When #1 & #3: verifies nested groups (`Work` -> `Engineering`), Recycle Bin skipping, KeePass 2.x `TimeOtp-Secret-Base32` (`HMAC-SHA-256`, 8 digits), TrayTOTP/KP2A Steam `TOTP Seed` + `TOTP Settings`, XML keyfile + password opening, missing credentials -> `PasswordRequired`, and truncated bytes -> `MalformedInput`.
  - `onepassword_1pux_imports_all_categories_totp_uris_custom_fields_and_attachments` — BP-20 Done-When #1 & #3: imports in-memory `.1pux` ZIP with Login (TOTP, URLs, password history, concealed custom fields, section file attachment), Card (`monthYear`), Document attachment, and archived item skipping; verifies truncated ZIP and `../` path-traversal rejection.
  - `proton_pass_zip_imports_items_totp_passkeys_attachments_and_detects_pgp` — BP-20 Done-When #1 & #3: imports Proton Pass ZIP with Login (TOTP, URLs, extra hidden/text fields, ZIP attachment), Credit Card, and trashed item skip; verifies ASCII-armored PGP, binary OpenPGP packet, ZIP containing `.pgp`, and `"encrypted": true` return actionable `UnsupportedCipher`, and truncated ZIP returns `MalformedInput`.
  - `dashlane_json_and_csv_import_all_types_and_totp` — BP-20 Done-When #1 & #3: imports Dashlane JSON (Logins with `subdomainOnly` -> `MatchMode::Host` & TOTP, Cards, Secure Notes, Identities, Categories) and UTF-8 BOM Dashlane CSV with TOTP, secondary usernames, and blank-row skip; verifies malformed JSON/CSV rejection.
  - `browser_csv_imports_chrome_safari_firefox_edge_and_autodetect` — BP-20 Done-When #1 & #3: imports Chrome, Edge, Safari (with `OTPAuth` TOTP), and Firefox (with timestamps & `chrome://FirefoxAccounts` skip) CSVs plus `BrowserFlavor::AutoDetect`, and empty CSV rejection.
  - `fido_cxf_roundtrips_passkeys_and_all_item_types_without_loss` — BP-20 Done-When #2 & #3: exports all 7 BasePass item types (including ES256 passkey with PRF seeds and standalone Ed25519 passkey) to `SecretBytes` via `export_cxf_json`, verifies redacted `Debug`, re-imports via `import_cxf_json` asserting `StoredPasskey::validate()` and complete field preservation, and verifies empty/schema-invalid JSON returns `MalformedInput`.
  - `privatebase_backup_export_recover_warning_and_errors` — BP-20 Done-When #1 & #3: opens an offline `PrivateBase` DB, creates synced data, exports a `.privatebase-backup` file asserting the v1 attachment-exclusion warning, recovers it into a fresh DB via Recovery Kit words asserting restored rows and warning, and verifies empty kit words (`PasswordRequired`) and empty backup file (`MalformedInput`).

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - `basepass_crypto::keyed_domain_digest` (256-bit `BLAKE3`) for deterministic collision-free UUIDv7 `ItemId` derivation during import.
  - `.privatebase-backup` export and Recovery Kit restoration delegate directly to Private Base's post-quantum signed and encrypted backup engine (`PrivateBase::recovery().export_backup` / `PrivateBase::recover`).
  - FIDO CXF (`cxf/mod.rs`) preserves and round-trips post-quantum NIST FIPS 204 WebAuthn passkey COSE algorithm IDs (`ML-DSA-44` / `-48`, `ML-DSA-65` / `-49`, `ML-DSA-87` / `-50`) alongside `StoredPasskey` COSE private keys and 256-bit PRF seeds.
  - All exported buffers (`export_kdbx`, `export_cxf_json`) and imported secrets are held in zeroize-on-drop `SecretBytes` / `SecretString` containers with redacted `Debug`.
- **Still classical (with reasons, Contract Section 3.2):**
  - **KeePass KDB/KDBX v3/v4 (`AES-256` / `Twofish` / `ChaCha20`, `Salsa20` / `ChaCha20`, `AES-KDF` / `Argon2d` / `Argon2id` via `keepass 0.18.9`):** Mandated by the external KeePass KDB/KDBX3/4 specification for import and KDBX4 export round-trip compatibility (`crates/basepass-import/src/keepass/mod.rs`).
  - **Proton Pass OpenPGP archive detection:** Header/extension detection only (no OpenPGP decryption implemented); mandated by external Proton Pass encrypted export format (`crates/basepass-import/src/proton/mod.rs`).
  - **Website passkeys (`ES256` / `-7`, `EdDSA` / `-8`, `Ed25519` / `-19`, `RS256` / `-257`):** Forced by external W3C WebAuthn relying parties and third-party FIDO CXF / Proton Pass exports (`crates/basepass-import/src/cxf/mod.rs`, `crates/basepass-import/src/proton/mod.rs`).
  - **OpenSSH user keys (`Ed25519`, `RSA`, `ECDSA`, `sk-*`) & TOTP (`HMAC-SHA1` default):** Forced by external OpenSSH servers and RFC 6238 / RFC 4226 / Steam Guard relying parties when importing/exporting existing items.

## 7. Requests for Unowned Files
1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Update all Private Base git dependencies to `rev = "3e12d06799c0dc15796041d88f084756082569e8"` per Section 5.1, and add `basepass-import = { path = "crates/basepass-import" }` and `basepass-store = { path = "crates/basepass-store" }` (already coordinated with `W2-IMPORT-BW`).
2. **`crates/basepass-import/Cargo.toml` (owned by `W2-IMPORT-BW`):**
   - No additions needed — `W2-IMPORT-BW` already included every dependency required by `W2-IMPORT-OTHER` (`keepass 0.18.9` with `save_kdbx4`, `zip 9.10.1` with `deflate`, `csv 1.4.0`, `base64`, `serde`, `serde_json`, `uuid`, `zeroize`, `secrecy`, `passkey-crypto 0.1.2`, `privatebase`, `basepass-store`, plus dev-deps `tempfile 3.27.0` and `tokio`).
   - Note: `backup::recover_privatebase_backup` is `pub async fn` because `privatebase::PrivateBase::recover` is `async fn` at pinned rev `3e12d06799c0dc15796041d88f084756082569e8`.
3. **Owner Private Base project constants note (2026-12-30 addition):**
   - Verified across all `W2-IMPORT-OTHER` modules (`keepass`, `onepassword`, `proton`, `dashlane`, `browser_csv`, `backup`, `cxf`) and `tests/other_formats_tests.rs`: none initialize a hosted Private Base auth/control-plane client or require a default `app_id`, publishable key, or auth issuer (`backup` operates purely on caller-supplied local `&PrivateBase` / `.privatebase-backup` files and Recovery Kit words). Zero placeholder IDs or keys exist in any `W2-IMPORT-OTHER` file, and no code changes were required.
