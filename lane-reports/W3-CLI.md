<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W3-CLI (BP-23 — `bp` CLI Core & Concealed Clipboard, Seam W3-S2)

## 1. Summary & Owned Files Written

Implemented the Rune-free `bp` / `basepass` CLI crate (`crates/basepass-cli`), adding `[lib] name = "basepass_cli"` alongside dual `[[bin]]` targets (`bp` and `basepass`), frozen exit codes, concealed OS clipboard with salted BLAKE3 detached auto-clear, ephemeral `BP_SESSION` token unlock (zero session files on disk per Owner Ruling #3), desktop X-Wing IPC integration, full vault item CRUD, Sends, Requests, extended AI agent seat commands (`bp seats` with visible alias `agent` and `--seat-key`), browser manifest `install`/`uninstall`, and shell completions for all 5 shells.

**Owned files created / modified (strictly inside `crates/basepass-cli/**` + this report):**
- Modified: `crates/basepass-cli/Cargo.toml`
- Created: `crates/basepass-cli/src/lib.rs`
- Modified: `crates/basepass-cli/src/main.rs`
- Created: `crates/basepass-cli/src/exit.rs`
- Created: `crates/basepass-cli/src/clipboard.rs`
- Created: `crates/basepass-cli/src/session.rs`
- Created: `crates/basepass-cli/src/commands/mod.rs`
- Created: `crates/basepass-cli/src/commands/vault.rs`
- Created: `crates/basepass-cli/src/commands/items.rs`
- Created: `crates/basepass-cli/src/commands/sends.rs`
- Created: `crates/basepass-cli/src/commands/requests.rs`
- Created: `crates/basepass-cli/src/commands/completions.rs`
- Modified: `crates/basepass-cli/src/agent.rs`
- Modified: `crates/basepass-cli/src/browser.rs`
- Created: `crates/basepass-cli/tests/cli_core.rs`
- Created: `lane-reports/W3-CLI.md`

**Hygiene verified statically (no-compile lane):**
- `#![forbid(unsafe_code)]` on both `src/lib.rs` and `src/main.rs`.
- 100% Rune-free (`rune` / `rune-kit-core` absent from `Cargo.toml`).
- Zero `.unwrap()` / `.expect()` outside `#[cfg(test)]`.
- Zero `todo!()`, `unimplemented!()`, `#[ignore]`, `dbg!()`, or `orchidb`.
- All secret values held in `SecretString` / `SecretBytes` / `Zeroizing<T>` and masked as `••••••••` by default.

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen items in Contract Section 6 (Seam W3-S2) match verbatim:

- **Crate targets (`crates/basepass-cli/Cargo.toml`):**
  - `[lib] name = "basepass_cli" path = "src/lib.rs"`
  - `[[bin]] name = "bp" path = "src/main.rs"`
  - `[[bin]] name = "basepass" path = "src/main.rs"` (preserved Wave 2 alias)
- **Exit codes (`crates/basepass-cli/src/exit.rs`, re-exported at root):**
  - `pub enum CliExitCode` (`#[repr(u8)]`): `Success = 0`, `GeneralError = 1`, `UsageOrValidation = 2`, `VaultLockedOrAuth = 3`, `NotFound = 4`, `ClipboardOrIpcUnavailable = 5`, `PlanOrPolicyDenied = 6`.
  - Maps `StoreError::SendPlanRequired` (`E6012`) and unacknowledged cloud-model grants to `CliExitCode::PlanOrPolicyDenied` (`6`).
- **Concealed clipboard (`crates/basepass-cli/src/clipboard.rs`, re-exported at root):**
  - `pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;`
  - `pub const CLIPBOARD_HASH_DOMAIN: &str = "BasePass 2026 cli clipboard-clear v1";`
  - `pub struct ClipboardCopyReport { pub clear_after_secs: u64, pub concealed_hint_applied: bool, pub detached_clear_scheduled: bool }`
  - `pub trait ClipboardBackend: Send + Sync { fn set_concealed_text(&mut self, text: &SecretString) -> Result<bool, ClipboardError>; fn get_text(&mut self) -> Result<Option<String>, ClipboardError>; fn clear(&mut self) -> Result<(), ClipboardError>; }`
  - `pub fn clipboard_digest(salt: &[u8; 32], text: &str) -> [u8; 32]`
  - `pub fn copy_secret_with_auto_clear(secret: &SecretString, clear_after: Duration) -> Result<ClipboardCopyReport, ClipboardError>`
  - `pub fn clear_if_digest_matches(backend: &mut dyn ClipboardBackend, salt: &[u8; 32], expected_digest: &[u8; 32]) -> Result<bool, ClipboardError>`
  - Hidden `bp __clipboard-clear` subcommand reading `salt_hex digest_hex delay_secs` from stdin (never argv).
- **Mandatory CLI subcommands (`src/lib.rs`, `src/commands/**`, `src/agent.rs`, `src/browser.rs`):**
  - `bp unlock [--vault <PATH>] [--no-ipc] [--raw]` (X-Wing IPC biometric/passphrase, fallback to ephemeral `BP_SESSION` token / `BASEPASS_MASTER_PASSWORD` / `inquire` zero-echo prompt; zero session files written to disk per Owner Ruling #3)
  - `bp lock [--vault <PATH>] [--no-ipc]`
  - `bp status [--vault <PATH>] [--json]`
  - `bp list [--vault <PATH>] [--type ...] [--folder ...] [--tag ...] [--favorites] [--trash] [--search ...] [--json]` (metadata only)
  - `bp get <ID_OR_TITLE> [--vault <PATH>] [--field <NAME>] [--reveal] [--totp] [--copy] [--clear-after <SECS>] [--json]`
  - `bp add [--vault <PATH>] [--type ...] [--title ...] [--username ...] [--password-stdin | --generate] [--uri ...] [--notes ...] [--folder ...] [--tag ...] [--favorite]`
  - `bp edit <ID_OR_TITLE> [--vault <PATH>] [--title ...] [--username ...] [--password-stdin | --generate] [--uri ...] [--notes ...] [--favorite <bool>] [--tag ...]` (preserves password history)
  - `bp sends <create|list|revoke|cleanup>` (wraps `SendService`; maps `E6012` -> exit code `6`)
  - `bp requests <create|list|poll|submissions|import|revoke>` (wraps `RequestService`; displays 32 KiB inline attachment limit on `create`)
  - `bp seats <grant|confirm|list|extend|revoke|proposals|merge|reject|audit>` with `#[command(visible_alias = "agent")]` and `--seat-key <pbseatpk1_...>` calling `BasePassAgentManager::grant_seat_for_key`
  - `bp browser <install|uninstall>` wired to `basepass_native_host::manifest::{install_manifests, uninstall_manifests}`
  - `bp completions <bash|zsh|fish|powershell|elvish>` via `clap_complete`
  - Hidden `bp __clipboard-clear`

---

## 3. Dependency Asks (for Integrator)

All dependencies in `crates/basepass-cli/Cargo.toml` either reference existing root `[workspace.dependencies]` or pin exact Section 8 versions directly. No root `Cargo.toml` edits are strictly required for `basepass-cli` to compile, though the integrator may optionally hoist the shared Section 8 crates into root `[workspace.dependencies]`:

| Crate | Version / Features | Section | Notes |
|---|---|---|---|
| `clap_complete` | `"4.6.12"` | `[dependencies]` | Shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`); not yet in local cargo cache (will fetch during integration) |
| `inquire` | `"0.9.5"` | `[dependencies]` | Interactive zero-echo `Password` and `Text` prompts; not yet in local cargo cache (will fetch during integration) |
| `owo-colors` | `"4.4.0"` | `[dependencies]` | Terminal table/heading styling (verified in local registry cache; TTY + `NO_COLOR` checked via `std::io::IsTerminal`) |
| `dirs` | `"7.0.0"` | `[dependencies]` | Default vault data dir and CLI IPC pairing credential dir (verified in cache) |
| `hex` | `"0.4.3"` | `[dependencies]` | Salt/digest/grant/proposal hex encoding (verified in cache) |
| `arboard` | `{ version = "3.7.0", features = ["wayland-data-control"] }` | `[target.'cfg(any(target_os = "macos", target_os = "windows", all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "android")))))'.dependencies]` | Desktop-gated concealed OS clipboard (verified in cache) |
| `async-trait` | `"0.1.92"` | `[dev-dependencies]` | Used in `tests/cli_core.rs` for mocking `VdShareLinkBackend` |

Existing workspace dependencies added to `crates/basepass-cli/Cargo.toml`: `base64`, `basepass-platform`, `getrandom`, `serde`, `serde_json`, `subtle`, `thiserror`, `uuid`, `zeroize`.

---

## 4. Glue / Cross-File Requests (for Integrator)

None. `crates/basepass-cli` is self-contained inside its owned directory.
- Integrator runs `cargo fmt --all` and the full Integrator Gate (`cargo check --workspace --all-targets`, `cargo test -p basepass-cli`, `cargo clippy -p basepass-cli --all-targets -- -D warnings`) once `privatebase` is re-pinned to `e8e67b90` and `clap_complete` / `inquire` are fetched into `Cargo.lock`.
- Note that `deny.toml` (integrator-owned) should allow the licenses of `clap_complete`, `inquire`, `owo-colors`, and `arboard` (`MIT` / `Apache-2.0`).

---

## 5. Crate APIs Verified vs Assumed

### Verified directly from source / local registry cache / `privatebase@e8e67b90`
- `arboard` `3.7.0` (`~/.cargo/registry/src/.../arboard-3.7.0/src/{lib.rs,common.rs,platform/osx.rs,platform/windows.rs,platform/linux/mod.rs}`): verified `Clipboard::new`, `get_text`, `clear`, `Error::ContentNotAvailable`, `SetExtApple::exclude_from_history`, `SetExtWindows::exclude_from_monitoring`, `SetExtLinux::exclude_from_history`, `Send + Sync` bounds on `Clipboard`.
- `owo-colors` `4.4.0` (`~/.cargo/registry/src/.../owo-colors-4.4.0/src/lib.rs`, `Cargo.toml`): verified `OwoColorize` (`cyan()`, `bold()`, `dimmed()`, `yellow()`).
- `dirs` `7.0.0` (`~/.cargo/registry/src/.../dirs-7.0.0/src/lib.rs`): verified `data_local_dir()` and `config_dir()`.
- `privatebase@e8e67b90`: verified `Expiry::parse`, `Expiry::resolve`, `LinkPassword`, `LinkAvailability`, `ShareLink` struct fields, `RevokeLinkReport`, `RevokeRequestLinkReport`, `ShareId::to_hex`, `ProposalState::as_str`, `SeatProposalRecord` fields.
- Workspace crates read directly from source: `basepass-store` (`BasePassVault`, `VaultStore`, `StoreError`, `SendService`, `VdShareLinkBackend`, `RequestService`, `MAX_REQUEST_SUBMISSION_BYTES`), `basepass-agent` (`BasePassAgentManager`, `grant_seat_for_key`, `confirm_seat`, `extend_seat`, `list_proposals`, `merge_proposal`, `reject_proposal`, `audit_trail`, `AgentSeat`), `basepass-ipc` (`IpcRequest`, `IpcResponse`, `UnlockMethod`, `IpcErrorCode`, `ClientCredentials`, `PairingKey`), `basepass-platform::ipc` (`default_ipc_endpoint`, `IpcConnection`, `AuthenticatedClientChannel`, `pair_client_over_connection`), `basepass-core` (`VaultItem`, `ItemContent`, `StoredPasskey`, `TotpSecret::code_at`, `generator::generate`), `basepass-crypto` (`keyed_domain_digest`, `SecretString`, `SecretBytes`), `basepass-native-host` (`install_manifests`, `uninstall_manifests`).

### Verified via `docs.rs` (not yet present in local `~/.cargo/registry/src`)
- `clap_complete` `4.6.12`: `clap_complete::{Shell, generate}` (`Shell::{Bash, Zsh, Fish, PowerShell, Elvish}` implementing `clap::ValueEnum`, `generate(shell, &mut cmd, "bp", &mut buf)`).
- `inquire` `0.9.5`: `inquire::{Password, PasswordDisplayMode, Text}`, `Password::new(msg).with_display_mode(PasswordDisplayMode::Hidden).without_confirmation().prompt()`, `Text::new(msg).with_default(def).prompt()`.

---

## 6. Tests Written

### Unit tests (inside `crates/basepass-cli/src/`)
- `exit::tests::exit_code_discriminants_match_frozen_contract` — verifies `0..=6` discriminants match Seam W3-S2.
- `exit::tests::store_errors_map_to_expected_exit_codes` — verifies `Locked -> 3`, `NotFound -> 4`, `Validation -> 2`, `SendPlanRequired (E6012) -> 6`.
- `clipboard::tests::clipboard_digest_is_salted_and_deterministic` — verifies domain-separated salted BLAKE3 sensitivity to both salt and text.
- `clipboard::tests::clear_if_digest_matches_clears_matching_secret_only` — verifies matching secret is cleared and repeat calls are safe no-ops.
- `clipboard::tests::clear_if_digest_matches_preserves_user_overwritten_clipboard` — verifies user's newer clipboard content is never overwritten or cleared.
- `clipboard::tests::clear_payload_roundtrip_contains_no_secret_and_rejects_malformed` — verifies stdin wire format carries zero plaintext secret and rejects malformed/excessive payloads.
- `session::tests::bp_session_token_roundtrip_and_expiry` — verifies `bp_sess_v1.` roundtrip, expiry rejection (`VaultLockedOrAuth = 3`), and malformed rejection.
- `session::tests::resolve_vault_path_prefers_explicit_path` — verifies explicit `--vault` override and empty-path rejection.
- `commands::vault::tests::status_report_formats_human_and_json_cleanly` — verifies human & JSON status output.
- `agent::tests::clap_parses_all_seats_and_agent_alias_subcommands` — verifies `bp seats ...` and backward-compatible `basepass agent ...` parsing including `--seat-key`.
- `agent::tests::resolve_model_disclosure_distinguishes_local_unknown_and_remote` — preserved Wave 2 test.
- `agent::tests::formatters_render_cloud_warning_and_empty_states` — preserved Wave 2 test + empty proposals check.
- `agent::tests::cli_grant_cloud_disclosure_seat_key_list_audit_and_revoke_flow` — end-to-end vault test exercising unacknowledged cloud refusal (`PlanOrPolicyDenied = 6`), `--seat-key` PQ grant (`grant_seat_for_key`), `list`, `extend`, `proposals`, `audit`, `revoke`.
- `browser::tests::clap_parses_browser_install_and_uninstall_options` — verifies `install` & `uninstall` parsing.
- `browser::tests::resolve_targets_defaults_to_all_and_deduplicates` — preserved Wave 2 test.
- `browser::tests::resolve_targets_rejects_unknown_browser` — preserved Wave 2 test.
- `browser::tests::run_browser_install_and_uninstall_hermetically` — verifies hermetic install + uninstall roundtrip.

### Integration tests (`crates/basepass-cli/tests/cli_core.rs`)
- `cli_definition_passes_clap_debug_assert_and_parses_all_subcommands` — runs `Cli::command().debug_assert()` and parses every frozen subcommand, alias, and hidden `__clipboard-clear`.
- `completions_generate_non_empty_scripts_for_all_five_shells` — generates completion scripts for Bash, Zsh, Fish, PowerShell, and Elvish.
- `concealed_clipboard_digest_and_conditional_clear_invariants` — end-to-end `ClipboardBackend` verification of `CLIPBOARD_HASH_DOMAIN`, `DEFAULT_CLIPBOARD_CLEAR_SECS`, stdin clear payload secrecy, matching clear, and overwrite preservation.
- `ephemeral_bp_session_token_writes_no_file_and_enforces_ttl` — proves zero files created on disk (Owner Ruling #3) and strict TTL expiry.
- `cli_add_list_get_masking_totp_and_edit_password_history_flow` — end-to-end vault test proving metadata-only `list`, default `••••••••` masking on `get`, `--reveal`, `--field`, `--totp` (RFC 6238 Appendix B vector `94287082` at `t=59`), and `edit` preserving prior password in `password_history`.
- `cli_sends_create_list_revoke_cleanup_and_e6012_exit_code_6` — exercises `SendService` create/list/revoke/cleanup via mock `VdShareLinkBackend` and proves `E6012` maps to `CliExitCode::PlanOrPolicyDenied (6)`.
- `cli_requests_create_note_submissions_masking_import_and_revoke` — proves 32 KiB inline attachment note on `create`, masked vs `--reveal` on `submissions`, `import` to vault item, and `revoke --purge`.
- `browser_install_and_uninstall_roundtrip_via_public_api` — verifies public `browser` API roundtrip.

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Used
- **Desktop IPC pairing & session key exchange (`src/session.rs`):** Post-quantum hybrid **X-Wing (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1 = 0x01`)** via `basepass-ipc` and `basepass-platform::ipc::{pair_client_over_connection, AuthenticatedClientChannel}`. Never bare X25519.
- **Desktop IPC session encryption:** 256-bit **XChaCha20-Poly1305** (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`) with monotonic sequence nonces.
- **Clipboard ownership digest (`src/clipboard.rs`):** 256-bit **BLAKE3** (`basepass_crypto::keyed_domain_digest`) under `CLIPBOARD_HASH_DOMAIN` with per-copy 256-bit OS CSPRNG salt and constant-time comparison (`subtle::ConstantTimeEq`).
- **Vault storage, Sends, Requests & Agent Seats:** Delegates to `basepass-store` and `basepass-agent`, preserving per-item 256-bit XChaCha20-Poly1305, Private Base X-Wing Request Link `pk_req`, and ML-DSA-65 + Ed25519 composite signatures on agent seat grants/audit receipts.

### Still Classical

| Primitive / Format | Where Touched | External Standard / Hardware Reason |
|---|---|---|
| RFC 6238 / RFC 4226 / Steam Guard TOTP (`HMAC-SHA1` default, `SHA256`/`SHA512`) | `src/commands/items.rs` (`bp get --totp` / `--field totp` via `basepass_core::totp`) | Mandated by RFC 6238 / RFC 4226 and external 2FA Relying Parties. |
| OpenSSH user key fields (`Ed25519`, `RSA`, `ECDSA` displayed/stored in `SshKeyItem`) | `src/commands/items.rs` (`bp get` / `bp add` / `bp edit` for `ssh` items) | External OpenSSH server/client key formats; vault storage remains encrypted with 256-bit XChaCha20-Poly1305. |
| OS biometric unlock delegation (Touch ID Secure Enclave `P-256`, Windows Hello TPM) | `src/session.rs` (`UnlockMethod::Biometric` over X-Wing IPC) | Hardware platform authenticators managed by the desktop OS; IPC transport itself is X-Wing PQ-encrypted. |

---

## 8. Open Questions / Risks & Contract Gaps

- **Contract gaps:** None. Every frozen signature, exit code, constant, and subcommand in Section 6 (Seam W3-S2) and Owner Ruling #3 is implemented cleanly against verified APIs.
- **Linux Wayland/X11 clipboard persistence risk:** On Linux without a running desktop clipboard manager, X11/Wayland clipboard selections belong to the writing process and disappear when `bp` exits. Currently `copy_secret_with_auto_clear` uses `arboard` (`wayland-data-control`) with `SetExtLinux::exclude_from_history()` and spawns `bp __clipboard-clear` passing only `(salt_hex, digest_hex, delay_secs)` (zero plaintext secret) so the detached helper never holds the secret in memory. If a headless/minimal Linux WM without a clipboard manager requires the helper to serve paste requests for `clear_after_secs`, a follow-up wave can optionally route `bp get --copy` through desktop IPC (`IpcRequest::ClipboardCopy` handled by `basepass-app`'s persistent `Tx::copy_secret`) when desktop IPC is reachable.
- **Uncached crates to fetch during integration:** `clap_complete = "4.6.12"` and `inquire = "0.9.5"` were not present in `~/.cargo/registry/src` on this host and were verified from `docs.rs`. The integrator should verify exact compilation of `commands/completions.rs` and `session.rs` once Cargo downloads them.
- **IPC pairing credentials storage (`cli-ipc-pairing.json`):** Per Owner Ruling #3, `bp unlock` writes **zero** vault session files (`BP_SESSION` is purely an ephemeral env token). Note that pairing `bp` with a running `basepass-app` desktop process over `basepass-ipc` still stores the long-term X-Wing `ClientCredentials` (`client_id`, `pairing_key`, `server_ek_fingerprint`) in `<config_dir>/basepass/cli-ipc-pairing.json` (`0600` on Unix) so the user does not have to re-approve a 6-digit SAS code on every `bp` invocation (mirroring `basepass-native-host`'s `native-host-pairing.json`). That file contains no vault master password and no unlocked vault key.
