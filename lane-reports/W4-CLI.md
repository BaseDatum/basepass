<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 4 Lane Report — `W4-CLI` (T17 + S3 CLI Adoption)

**Status:** Complete (NO-COMPILE writer lane; ready for Integrator Gate)
**Owned scope:** `crates/basepass-cli/**` (T17 `bp read`, `bp inject`, `bp run`, `bp health`, full `bp import`/`bp export`, plus S3 adoption of `PairedCredentialFile` and preservation of Wave 3 Ruling #3 ephemeral `BP_SESSION` behavior).

---

## 1. Summary & Owned Files Written

Implemented all Wave 4 CLI subcommands (Seam W4-S2), migrated CLI desktop IPC pairing credential persistence onto the unified `basepass_platform::ipc::PairedCredentialFile` seam (S3), preserved Wave 3 Ruling #3 (`--no-ipc` emits only an ephemeral `BP_SESSION` token and writes zero vault session files to disk), and preserved all Wave 3 subcommands and `tests/cli_core.rs` untouched.

### Files Modified
- `crates/basepass-cli/Cargo.toml` — Added `basepass-import.workspace = true` and `basepass-watchtower.workspace = true` (remains `#![forbid(unsafe_code)]` and 100% Rune-free).
- `crates/basepass-cli/src/session.rs` — Replaced hand-rolled `PersistedIpcCreds` JSON/ACL logic with `basepass_platform::ipc::{CLI_PAIRING_FILENAME, PairedCredentialFile}` (`load_cli_ipc_credentials`, `save_cli_ipc_credentials`, `delete_cli_ipc_credentials`); added shared `prompt_confirm`, `parse_octal_file_mode`, `DEFAULT_SECRET_FILE_MODE`, and atomic owner-only `write_secret_file_atomic`; preserved ephemeral `BP_SESSION` token codec untouched.
- `crates/basepass-cli/src/commands/mod.rs` — Exported `health`, `inject`, `portability`, `run_cmd`, and `secret_ref`.
- `crates/basepass-cli/src/lib.rs` — Re-exported frozen Seam W4-S2 symbols (`SECRET_REF_SCHEME`, `SecretReference`, `parse_secret_reference`, `resolve_field_on_item`, `resolve_secret_reference`); added `Command::{Read, Inject, Run, Health, Import, Export}`; added `run_from_env_exit_code` and `run_cli_exit_code` to preserve exact child exit codes for `bp run` and exact newline semantics for `bp read --no-newline` / `bp inject` while keeping `run_from_env`, `run_cli`, and `dispatch_cli` backwards-compatible.
- `crates/basepass-cli/src/main.rs` — Switched binary entrypoint to `basepass_cli::run_from_env_exit_code().await`.
- `crates/basepass-cli/src/bin/basepass.rs` — Switched compatibility alias entrypoint to `basepass_cli::run_from_env_exit_code().await`.

### Files Created
- `crates/basepass-cli/src/commands/secret_ref.rs` — `bp://` secret reference grammar, field/TOTP/section/custom-field resolver, and `bp read`.
- `crates/basepass-cli/src/commands/inject.rs` — `bp inject` template placeholder scanner (`{{ bp://... }}`), deduplicated resolver, and fail-closed atomic writer.
- `crates/basepass-cli/src/commands/run_cmd.rs` — `bp run` dotenv & process-env `bp://` resolver, env-only child injection, streaming `SecretMasker` (`<concealed by BasePass>` for secrets `len >= 4`), and exit-code propagation.
- `crates/basepass-cli/src/commands/health.rs` — `bp health` offline Watchtower audit and explicit opt-in `--hibp` padded k-anonymity scan.
- `crates/basepass-cli/src/commands/portability.rs` — `bp import` (all 17 formats including `auto` detection and `privatebase-backup` recovery, mandatory preview-before-commit) and `bp export` (`kdbx`, `cxf`, `privatebase-backup`, `0600` on Unix).
- `crates/basepass-cli/tests/cli_wave4.rs` — Comprehensive Wave 4 integration test suite.
- `lane-reports/W4-CLI.md` — This lane report.

### Unmodified
- `crates/basepass-cli/tests/cli_core.rs` — Preserved 100% unmodified.
- `crates/basepass-cli/src/exit.rs`, `clipboard.rs`, `agent.rs`, `browser.rs`, and all Wave 3 command modules — Preserved intact.

---

## 2. Public API Exposed & Frozen Seam Compliance

### Frozen Seam W4-S2 (Section 6.2.1 — Exact Signature Match)
All frozen signatures in `crates/basepass-cli/src/commands/secret_ref.rs` (and re-exported at `basepass_cli` root) match `docs/contracts/wave-4.md` Section 6.2.1 verbatim:

- `pub const SECRET_REF_SCHEME: &str = "bp://";`
- `pub struct SecretReference { pub vault: String, pub item: String, pub section: Option<String>, pub field: String, pub totp_attribute: bool }`
- `pub fn parse_secret_reference(raw: &str) -> Result<SecretReference, CliError>`
- `pub fn resolve_field_on_item(item: &VaultItem, reference: &SecretReference, now_unix_secs: u64) -> Result<SecretString, CliError>`
- `pub async fn resolve_secret_reference(vault: &BasePassVault, reference: &SecretReference, now_unix_secs: u64) -> Result<SecretString, CliError>`

### Frozen CLI Subcommands (Section 6.2.2 — Exact Flags & Behavior)
1. `bp read <REFERENCE> [--vault <PATH>] [--no-newline] [--out-file <PATH>] [--file-mode <OCTAL>]`
2. `bp inject [--in-file <PATH>] [--out-file <PATH>] [--vault <PATH>] [--file-mode <OCTAL>]`
3. `bp run [--env-file <PATH>...] [--vault <PATH>] [--no-masking] -- <COMMAND> [ARGS...]`
4. `bp health [--vault <PATH>] [--hibp] [--aged-days <DAYS>] [--json]`
5. `bp import <FILE> [--format <FORMAT>] [--vault <PATH>] [--password-stdin] [--keyfile <PATH>] [--folders-as-tags] [--dry-run] [--yes] [--json]` (supports all 17 formats: `auto`, `bitwarden-json`, `bitwarden-encrypted-json`, `bitwarden-csv`, `bitwarden-zip`, `kdbx`, `1pux`, `proton-zip`, `dashlane-json`, `dashlane-csv`, `chrome-csv`, `safari-csv`, `firefox-csv`, `edge-csv`, `csv`, `cxf`, `privatebase-backup`)
6. `bp export --format <kdbx|cxf|privatebase-backup> --out <PATH> [--vault <PATH>] [--password-stdin] [--yes]`

### S3 Consumer Compliance (Section 6.1.1)
`crates/basepass-cli/src/session.rs` delegates CLI desktop IPC pairing persistence directly to:
- `basepass_platform::ipc::CLI_PAIRING_FILENAME`
- `basepass_platform::ipc::PairedCredentialFile::default_for(CLI_PAIRING_FILENAME)` (`.load()`, `.save()`, `.delete()`)

### Seam Divergences
**None.** All frozen signatures, constants, CLI flags, exit codes, and S3 consumer calls match `docs/contracts/wave-4.md` verbatim.

---

## 3. Dependency Asks (for Integrator)

1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   Add the workspace member entry for `basepass-import` (which `crates/basepass-cli/Cargo.toml` references as `basepass-import.workspace = true`; `basepass-watchtower` is already present in root `[workspace.dependencies]`):
   ```toml
   basepass-import = { path = "crates/basepass-import" }
   ```
2. **No new third-party crates required** for `basepass-cli`:
   - `bp run` uses `std::process::Command` + `tokio::task::spawn_blocking` + `std::thread::scope` (requires no `tokio/process` feature addition).
   - `bp import` auto-detection uses non-secret JSON structural probing (`serde::de::IgnoredAny`) and `basepass-import`'s existing ZIP/CSV parsers (requires no `zip` or `csv` dependency in `basepass-cli`).
   - `bp import` / `bp export` confirmation prompts reuse existing `inquire = "0.9.5"` (`inquire::Confirm`).

---

## 4. Glue / Cross-File Requests (for Integrator)

None beyond integrating `W4-HARDEN`'s `basepass_platform::ipc::{CLI_PAIRING_FILENAME, PairedCredentialFile}` (Section 6.1.1) and adding `basepass-import` to root `[workspace.dependencies]` (Section 11.1).

---

## 5. Crate APIs Verified vs Assumed

### Verified Directly from Source
- **`crates/basepass-core`:** `VaultItem`, `ItemMetadata`, `ItemPayload`, `ItemContent` (all 7 variants), `CustomField`, `CustomFieldValue`, `LinkedFieldTarget`, `LoginItem`, `CardItem`, `IdentityItem`, `SshKeyItem`, `ApiCredentialItem`, `PasskeyItem`, `TotpSecret::{from_otpauth_uri, from_base32, code_at, to_otpauth_uri}`, `TotpAlgorithm::Sha1`, `DEFAULT_DIGITS`, `DEFAULT_PERIOD_SECS`.
- **`crates/basepass-crypto`:** `SecretString`, `SecretBytes`, `ExposeSecret`, `secret_string`, `secret_bytes`.
- **`crates/basepass-store`:** `BasePassVault::{open, close, vault_id, is_locked, privatebase}`, `VaultStore::{list_items, get_item, put_item, put_attachment, read_attachment}`, `ItemFilter`, `StoreError::Locked`, `VaultOpenOptions`, `VaultProfile`.
- **`crates/basepass-import`:** `commit_import`, `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`, `BrowserFlavor`, `ImportFormat`, `ImportCommitOptions`, `ImportPreview`, `ImportReport`, `ImportWarning`, `ImportedAttachment`, `ImportedVaultBundle`, `ImportError`, `bitwarden::{parse_bitwarden_json, parse_bitwarden_encrypted_json, parse_bitwarden_csv, parse_bitwarden_zip}`, `keepass::{import_kdbx, export_kdbx}`, `onepassword::import_1pux`, `proton::import_proton_zip`, `dashlane::{import_dashlane_json, import_dashlane_csv}`, `browser_csv::import_browser_csv`, `csv_generic::parse_generic_csv`, `cxf::{import_cxf_json, export_cxf_json}`, `backup::{export_privatebase_backup_with_warnings, recover_privatebase_backup_with_warnings, recover_privatebase_backup_with_options, privatebase_backup_v1_warning, PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE}`.
- **`crates/basepass-watchtower`:** `WatchtowerEngine::{new, audit_offline}`, `WatchtowerConfig`, `WatchtowerReport::{summary, findings, merge_findings}`, `WatchtowerFinding`, `WatchtowerIssueKind` (all 7 variants), `IssueSeverity`, `WatchtowerError`, `HibpClient::{new, audit_items}`, `HibpConfig`.
- **`/Users/sky/Develop/BaseDatum/privatebase` (`7cb9c50d`, read-only):** `PrivateBase::{database_name, query, recovery, close}`, `BackupExportReport::{path, bytes, database_name, created_at_unix_secs}`, `QuickstartKeystore::InMemoryTest`, `Options`.
- **`~/.cargo/registry/src/.../inquire-0.9.5` (read-only):** `inquire::Confirm::{new, with_default, prompt}`.
- **`crates/basepass-ipc` / `crates/basepass-platform` (existing):** `ClientCredentials`, `PairingKey::{generate, expose_bytes}`, `generate_client_id`, `AuthenticatedClientChannel`, `IpcConnection`, `IpcEndpoint`, `IpcTransportError`, `default_ipc_endpoint`, `pair_client_over_connection`.

### Consumed from Frozen Wave 4 Contract Seam (Concurrent Lane `W4-HARDEN`)
- **`basepass_platform::ipc::{CLI_PAIRING_FILENAME, PairedCredentialFile}`** (Section 6.1.1): `PairedCredentialFile::{new, default_for, path, load, save, delete}` — written concurrently by `W4-HARDEN` against the frozen signature in Section 6.1.1.

---

## 6. Tests Written

### Unit Tests (in `crates/basepass-cli/src/`)
- `commands::secret_ref::tests::parse_valid_three_and_four_segment_references` — Verifies 3-segment, 4-segment section, percent-decoding, wildcard `*` vault, and `?attribute=otp`.
- `commands::secret_ref::tests::parse_rejects_invalid_schemes_empty_segments_and_traversal` — Verifies `UsageOrValidation` rejection on `op://`, `https://`, missing/extra segments, empty segments, `..`, `%2e%2e`, unknown query params, and `#` fragments.
- `commands::inject::tests::scans_bp_placeholders_and_preserves_other_braces` — Verifies whitespace tolerance and preservation of non-`bp://` template braces.
- `commands::inject::tests::rejects_unclosed_or_malformed_bp_placeholders` — Verifies fail-closed rejection on unclosed or traversal placeholders.
- `commands::run_cmd::tests::streaming_masker_masks_across_single_byte_chunks_and_ignores_short_secrets` — Feeds 1 byte at a time to verify streaming chunk-boundary masking, longest-match preference, and `< 4` byte exclusion.
- `commands::run_cmd::tests::dotenv_parser_handles_comments_exports_and_quotes` — Verifies dotenv parsing (`#` comments, blanks, `export`, single/double quotes, `${bp://...}`).
- `commands::portability::tests::csv_header_auto_detector_distinguishes_dialects` — Verifies header-only CSV auto-detection for Bitwarden, Dashlane, Firefox, Safari, Chrome/Edge, and generic CSV.

### Integration Tests (`crates/basepass-cli/tests/cli_wave4.rs`)
1. `wave4_cli_definition_passes_debug_assert_and_parses_all_subcommands_and_formats` — Runs `Cli::command().debug_assert()`, parses all Wave 4 subcommands and all 17 import / 3 export format flags, and asserts all 5 shell completion scripts include `read`, `inject`, `run`, `health`, `import`, `export`.
2. `secret_ref_read_resolves_all_item_types_totp_sections_and_atomic_out_file` — Tests Login (username, password, notes, custom fields, section fields, linked fields, RFC 6238 Appendix B TOTP vector `94287082` via `totp`/`otp`/`?attribute=otp`), API Credential (`key_id`, `api_secret`, `secret`), SSH Key (`ssh_public_key`, `ssh_private_key`), Card (`cvv`, `expiry`), Identity (`ssn`, `full_name`), vault mismatch (`NotFound`), atomic `--out-file` with `0600` on Unix, zero stderr secrets, and octal `--file-mode` validation.
3. `inject_renders_deduplicated_placeholders_and_fails_closed_with_zero_partial_output` — Verifies deduplicated resolution, non-`bp://` preservation, atomic `0600` `--out-file`, and zero partial file creation when any placeholder fails resolution.
4. `bp_run_injects_env_only_masks_stdout_and_stderr_and_propagates_exit_code` — Executes a real subprocess (`sh -c` on Unix / `cmd /C` on Windows) with `--env-file` and `${bp://...}`, verifying masked stdout & stderr (`<concealed by BasePass>`), preservation of `< 4` byte values, `--no-masking` passthrough, and exact child exit code `42` propagation.
5. `bp_health_runs_offline_and_opt_in_padded_hibp_without_leaking_passwords` — Verifies offline Watchtower audit (weak, reused, aged, insecure HTTP, expiring card, zero plaintext passwords leaked in JSON/human output) AND opt-in `--hibp` against a local loopback mock HIBP TCP server verifying `Add-Padding: true`, `:0` padding filtering, and merged `BreachedPassword` counts.
6. `bp_import_preview_before_write_bitwarden_account_restricted_and_export_roundtrips` — Verifies account-restricted Bitwarden JSON surfaces exact `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`, `--dry-run` no-mutation preview, non-interactive without `--yes` fail-closed with preview warning, `--yes` + `--folders-as-tags` commit, KDBX4 export (`0600`) + attachment re-import round-trip, CXF export refusal without `--yes` + round-trip with `--yes`, and `.privatebase-backup` export (`0600` + mandatory v1 attachment warning on stderr) + Recovery Kit restore round-trip.
7. `s3_paired_credential_file_and_ephemeral_bp_session_invariants` — Verifies `PairedCredentialFile` save/load/delete (`0600` on Unix) and Ruling #3 ephemeral `BP_SESSION` zero-disk-persistence invariant.

---

## 7. Post-Quantum

### Post-Quantum & Grover-Safe Primitives Used
- **Desktop IPC pairing & session transport (`bp unlock`, `bp lock`, `bp status`, S3 `PairedCredentialFile`):** Reuses `basepass-ipc` + `basepass-platform::ipc` **X-Wing (`X25519 + ML-KEM-768`)** hybrid KEM (`KEM_ALG_XWING_V1 = 0x01`) + `XChaCha20-Poly1305` (256-bit) authenticated sessions.
- **Vault storage & `.privatebase-backup` export/recovery (`bp import`/`bp export --format privatebase-backup`):** Delegates directly to `basepass-store` / `privatebase@7cb9c50d` (`AES-256-GCM-SIV`, `XChaCha20-Poly1305`, `BLAKE3`, `Argon2id`, and Private Base's post-quantum signed/encrypted backup envelopes).
- **Watchtower opt-in HIBP TLS (`bp health --hibp`):** Delegates to `basepass-watchtower::HibpClient`, which configures `rustls` with `aws_lc_rs` + `prefer-post-quantum` prioritizing hybrid **`X25519MLKEM768`**.
- **Watchtower local password reuse grouping & concealed clipboard digest (`bp health`, `bp get --copy`):** 256-bit keyed `BLAKE3` with ephemeral per-operation CSPRNG salts and `zeroize`.

### Still Classical (Approved External Standard Exceptions)

| Primitive | Where Touched in `W4-CLI` | Why Still Classical |
|---|---|---|
| **SHA-1** (5-char k-anonymity prefix) | `bp health --hibp` -> `basepass-watchtower::hibp::HibpClient` | Mandated by external Have I Been Pwned Pwned Passwords v3 Range API (`sha1` crate remains strictly confined inside `basepass-watchtower::hibp`; never imported by `basepass-cli`). |
| **HMAC-SHA1** (RFC 6238 / Steam Guard TOTP) | `bp read bp://.../?attribute=otp` -> `basepass-core::totp::TotpSecret` | Mandated by external RFC 6238 / RFC 4226 / Steam Guard authenticator standards (SHA-256 and SHA-512 TOTP also supported when configured). |
| **AES-256-CBC + HMAC-SHA256 / PBKDF2-SHA256** | `bp import` (`bitwarden-encrypted-json`, `bitwarden-zip`) -> `basepass-import::bitwarden` | Mandated by external Bitwarden EncString v2 export specification for migration interoperability. |
| **KeePass KDBX3/KDBX4 outer/inner ciphers** (`AES-256-CBC`, `ChaCha20`, `Twofish`, `Salsa20`, `AES-KDF`/`Argon2d`) | `bp import --format kdbx` & `bp export --format kdbx` -> `basepass-import::keepass` | Mandated by external KeePass KDBX 3.1 / 4.1 file format specification for interoperability. |
| **OpenPGP detection** | `bp import --format proton-zip` -> `basepass-import::proton` | Detection-only for external Proton Pass `.pgp` archives (guides user to decrypt locally; zero custom PGP crypto). |
| **Unencrypted FIDO CXF JSON** | `bp import/export --format cxf` -> `basepass-import::cxf` | Mandated by FIDO Alliance Credential Exchange Format JSON schema; gated behind explicit `--yes` / interactive confirmation and `0600` owner-only file permissions. |

---

## 8. Open Questions / Risks

1. **No local compilation executed (NO-COMPILE writer lane):** All crate APIs were verified against source (`crates/*`, `privatebase@7cb9c50d`, `~/.cargo/registry/src/.../inquire-0.9.5`), except `basepass_platform::ipc::{CLI_PAIRING_FILENAME, PairedCredentialFile}` which is written concurrently by `W4-HARDEN` against the frozen Section 6.1.1 signature. Integrator Gate (`cargo check --workspace --all-targets`, `cargo test -p basepass-cli`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check`) will confirm clean compilation and formatting.
2. **Rustfmt check on Integrator Gate:** Hand-formatted all new files to standard `rustfmt` conventions (edition 2024, 4-space indentation, sorted imports); integrator should run `cargo fmt --all` if any long doc/string line wrapping differs from `rustfmt`'s defaults.
3. **`bp import --format privatebase-backup` with existing target DB:** `recover_privatebase_backup` restores a full Private Base account backup into `--vault <TARGET_DB>`. If a user runs `bp import backup.privatebase-backup --vault existing.db` on an already-populated database, `PrivateBase::recover` behavior (`replace_local: false` by default) fails safely rather than silently clobbering existing data.
4. **Windows `bp run` integration test shell quoting:** The `#[cfg(windows)]` branch in `cli_wave4.rs` uses `cmd /C` with `%API_TOKEN%` expansion; verify on Windows CI if enabled.
