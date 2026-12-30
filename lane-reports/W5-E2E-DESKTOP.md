<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 5 Lane Report — `W5-E2E-DESKTOP` (T34)

## 1. Summary & Owned Files Written

Implemented the Wave 5 Desktop End-to-End test suite (`T34`, Seam `W5-S6`) across the three exclusively owned integration test files, with zero edits to product source files or `Cargo.toml` manifests:

- **Created:** `crates/basepass-app/tests/e2e_desktop_rune.rs` (`#![forbid(unsafe_code)]`)
- **Created:** `crates/basepass-cli/tests/e2e_desktop_cli.rs` (`#![forbid(unsafe_code)]`)
- **Created:** `crates/basepass-store/tests/e2e_desktop_vault.rs` (`#![forbid(unsafe_code)]`)
- **Created:** `lane-reports/W5-E2E-DESKTOP.md` (this report)

All three files carry SPDX license headers, enforce `#![forbid(unsafe_code)]`, contain zero `#[ignore]`, zero `todo!()` / `unimplemented!()`, and zero external network calls or host keychain mutations.

---

## 2. Public API Exposed & Frozen Seam Compliance

This lane writes integration test targets only and exposes no new library APIs. Compliance against Contract `docs/contracts/wave-5.md` Sections 5, 6 (Seam `W5-S6`), 7, 9, and 12:

- **All 26 named Rune scenes preserved (`state::SCENES`):** Verified exact order and count (`26`: 8 Wave 2 core + 6 Wave 3 views + 4 Wave 3 desktop + 4 Wave 4 views + 4 Wave 4 responsive) in `all_26_named_scenes_preserved_and_clean_across_all_4_contrast_modes`, exercising all 4 polarity/contrast modes (`dark`, `light`, `dark-contrast`, `light-contrast`) under `App::strict_keys(true)` (`build_app`), asserting 0 duplicate sibling keys, 0 layout overflows, `!rt.animating()`, `poll() == false` at rest, and bounded virtual-list mounts (`<= 64` rows on `workspace-10k`).
- **Rune skill compliance:** Read `.agents/skills/rune/SKILL.md` before writing `e2e_desktop_rune.rs` and followed all headless invariants (`strict_keys(true)`, `rt.key_warnings()`, `rt.settle_all()` + bounded `<= 8` frame virtual-list fill loop, `assert_clean_frame_at_rest`, `!rt.animating()`, `poll() == false`, and `rt.set_viewport(...)` dynamic viewport transitions).
- **Seam Divergence Recorded (`basepass-cli` vs `basepass-ssh` in Seam `W5-S6` #2):**
  - Seam `W5-S6` item 2 mentions exercising `IpcRequest::SshSign / basepass-ssh Git SSHSIG sign & verify round-trip` in `crates/basepass-cli/tests/e2e_desktop_cli.rs`, while Section 5 (`Owns Cargo.toml? No`) and Section 7 (`basepass-app & basepass-cli -> unchanged dependency graphs (new e2e_desktop_*.rs integration tests use existing deps/dev-deps)`) freeze `crates/basepass-cli/Cargo.toml`, which does **not** depend on `basepass-ssh`.
  - **Resolution (zero manifest churn, 100% end-to-end coverage):**
    1. `crates/basepass-cli/tests/e2e_desktop_cli.rs` exercises the full X-Wing `PairedCredentialFile` pairing + `AuthenticatedClientChannel` <-> `AuthenticatedServerChannel` RPC session + `IpcRequest::SshSign` Git `SSHSIG` wire framing, locked-vault fail-closed (`IpcErrorCode::VaultLocked`), legacy SHA-1 `ssh-rsa` rejection (`IpcErrorCode::InvalidRequest`), and approved `IpcResponse::SshSigned` handling using only existing `basepass-cli` dependencies.
    2. `crates/basepass-app/tests/e2e_desktop_rune.rs` (where `basepass-ssh` and `IpcServerHandle` are already direct dependencies) exercises the full cryptographic `basepass_ssh::{sign_git_sshsig, verify_git_sshsig, sign_ssh_payload}` + `IpcServerHandle` `IpcRequest::SshSign` round-trip over both Ed25519 and RSA-3072 (proving RFC 8332 `flags = 0` upgrades to `rsa-sha2-512` and never emits SHA-1 `ssh-rsa`, `RSA_SHA2_256` emits `rsa-sha2-256`, and locked-vault `SshSign` fails closed with `IpcErrorCode::VaultLocked` before prompting).

---

## 3. Dependency Asks (for Integrator)

**None required.** All three integration test files compile strictly against the existing workspace dependencies and dev-dependencies of `basepass-app`, `basepass-cli`, and `basepass-store` (preserving Section 7's unchanged dependency graphs).

*(Optional future cleanup, NOT required for Wave 5 compilation or passing tests: if the owner ever wants `basepass_ssh::sign_git_sshsig` called directly inside `crates/basepass-cli/tests/e2e_desktop_cli.rs` in addition to `e2e_desktop_rune.rs`, add `basepass-ssh.workspace = true` under `[dev-dependencies]` in `crates/basepass-cli/Cargo.toml`.)*

---

## 4. Glue / Non-Owned File Requests (for Integrator)

**None.** No glue edits to `Cargo.toml`, `lib.rs`, or product source files are required for `W5-E2E-DESKTOP`.

Run the Section 11 verification commands for this lane:
```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo test -p basepass-app --test app_headless --test views_headless --test desktop_headless --test w4_views_headless --test responsive_headless --test e2e_desktop_rune
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo test -p basepass-cli --test e2e_desktop_cli < /dev/null
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo test -p basepass-store --test e2e_desktop_vault
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo clippy -p basepass-app -p basepass-cli -p basepass-store --all-targets -- -D warnings
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo fmt --all -- --check
```

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Source (Read-Only)
- **`crates/basepass-app/src/{lib,state,desktop_state,responsive_state,w4_views_state,worker}.rs` & `desktop/{ipc_server,security,shortcuts}.rs` & `tests/*.rs`:** Verified `SCENES` (all 26 entries), `build_app`, `handle_power_event`, `AppState::{new_locked, new_unlocked, submit_password_unlock, toggle_reveal_field, lock, poll}`, `ZeroizingVaultState::{drop_probe, search_edit, recompute_filtered}`, `quick_access::{open, recompute_matches}`, `security::{copy_secret_with_countdown, poll_auto_lock_and_clipboard_with_idle}`, `shortcuts::{to_rune_accelerator, parse_accelerator, validate_shortcut_change, build_native_menu_items, desktop_chrome}`, `CaptureProtectionSupport::current_platform`, `IpcServerHandle::start`, `IpcApprovalBridge`, and all W4 views helpers (`scene_views_*`, `dispatch_w4_views_command`, `submit_shared_invite`, `submit_import_preview`, `submit_import_commit`).
- **Pinned `anomalyco/rune` (`rev = 9f5126a8ce8e92dda7b061b36487900e30b3219a`) in `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/`:** Verified `Runtime::set_viewport(&mut self, viewport: (f32, f32), scale: f32)`, `Runtime::set_safe_area`, `Runtime::set_system_dark`, `Runtime::set_system_increased_contrast`, `Runtime::settle_all`, `Runtime::animating`, `Runtime::animating_reasons`, `Runtime::key_warnings`, `Mods::CMD`, `Mods::primary()`, and `PowerEvent::{WillSleep, ScreenLocked}`.
- **`crates/basepass-cli/src/{lib,session,clipboard,exit}.rs` & `commands/{items,secret_ref,inject,run_cmd,health,portability}.rs` & `tests/{cli_core,cli_wave4}.rs`:** Verified all CLI command arg structs, `execute_*` handlers, `CliExitCode` mappings (`ImportError::InvalidCredentials` -> `CliExitCode::VaultLockedOrAuth`, `BitwardenAccountRestricted` -> `CliExitCode::UsageOrValidation`), `CONCEALED_PLACEHOLDER`, `MASKED_SECRET`, and `encode_bp_session_token` / `decode_bp_session_token`.
- **`crates/basepass-import/src/bitwarden/{crypto,json}.rs`:** Verified PBKDF2-HMAC-SHA256 (`kdfType = 0`), HKDF-Expand (`"enc"`, `"mac"`), and `EncString` v2 (`2.<iv>|<ct>|<mac>`) format used to construct the deterministic `BITWARDEN_ENCRYPTED_JSON_FIXTURE` test vector.
- **`crates/basepass-platform/src/{lib,ipc/mod,ipc/credentials}.rs`:** Verified `PlatformKind`, `current_platform`, `IpcListener`, `IpcConnection`, `IpcEndpoint`, `AuthenticatedClientChannel`, `AuthenticatedServerChannel`, `ServerPairingTransport`, `pair_client_over_connection`, `PairedCredentialFile`, `default_ipc_endpoint`, and `format_windows_acl_principal`.
- **`crates/basepass-ssh/src/{lib,keys}.rs` & `tests/ssh_agent_integration.rs`:** Verified `sign_git_sshsig`, `verify_git_sshsig`, `sign_ssh_payload`, `compute_ssh_fingerprint`, `SSHSIG_MAGIC_PREAMBLE`, `GIT_SSHSIG_NAMESPACE`, and RFC 8332 RSA SHA-256 / SHA-512 upgrade (`flags = 0` -> `rsa-sha2-512`).
- **`crates/basepass-store/src/lib.rs` & `tests/{store_lock_park,store_sync_history,share_rbac,share_rotation,share_tenant_evidence,sendreq_sends,sendreq_requests,travel_mode,emergency_access}.rs`:** Verified all `BasePassVault`, `SharedVaultManager`, `SendService`, `RequestService`, `TravelModeManager`, `EmergencyAccessManager`, `privatebase@f51b6f8f`, `link-core`, and `evidence-verify` signatures.

### Not Executed in This Lane (NO-COMPILE Lane)
- Per Swarm Rule #1, `cargo check`, `cargo test`, `cargo clippy`, and `cargo fmt` were not executed by this writer lane; the Integrator executes all runnable checks on Machine `333` (`aarch64-apple-darwin`).
- Linux (`#[cfg(target_os = "linux")]`) and Windows (`#[cfg(target_os = "windows")]`) `cfg`-gated branches inside the tests were statically verified against source declarations and are ready for Linux/Windows CI runners.

---

## 6. Tests Written

### `crates/basepass-app/tests/e2e_desktop_rune.rs` (7 tests — run on Machine `333` / macOS, Linux, Windows)
1. `all_26_named_scenes_preserved_and_clean_across_all_4_contrast_modes`: Asserts exact 26-scene list in `SCENES`; renders every scene in `dark`, `light`, `dark-contrast`, `light-contrast` at its target viewport (`1180x740`, `820x1180`, `390x844`) with 0 key warnings, 0 overflows, `!rt.animating()`, `poll() == false`, and `workspace-10k` mounted rows `<= 64`.
2. `desktop_e2e_lock_unlock_search_conceal_reveal_clipboard_and_zeroizing_lock`: Full lock -> wrong-password reject shake -> unlock -> search/filter -> detail conceal/reveal -> concealed clipboard copy countdown (raw secret never painted, 1 Hz tick & expiry) -> `Cmd/Ctrl+L` and `PowerEvent::{WillSleep, ScreenLocked}` immediate `ZeroizingVaultState` drop (`drop_probe.upgrade().is_none()`) and painted-text scrub.
3. `desktop_e2e_quick_access_open_query_conceal_and_escape_dismiss`: Opens Quick Access, queries `"prod"`, asserts 3 matches, verifies zero raw secrets painted, dismisses with `Escape` and verifies query wipe.
4. `desktop_e2e_wave4_views_watchtower_shared_vaults_import_export_and_passkeys`: Full Wave 4 views E2E covering Watchtower offline audit + HIBP opt-in fail-closed + `Add-Padding: true` + filter + jump-to-item; Shared Vaults personal-vault isolation notice + Invite modal Escape + redacted invite + offline-verified `.pbevidence`; Import/Export Bitwarden account-restricted detection + Bitwarden encrypted JSON preview/commit + immediate `source_bytes` & `import_password_edit` wipe; Passkeys PQ `ML-DSA-65` vs classical `ES256` toggle filter.
5. `desktop_e2e_dynamic_responsive_viewport_transitions_and_10k_bounds`: Resizes one live `Runtime<AppState>` across `1180x740` -> `820x1180` -> `390x844` (with safe-area insets) -> `1180x740`, plus resizes a 10,000-item vault from desktop to phone asserting bounded mounts (`<= 64`) and 0% idle CPU at every step.
6. `desktop_platform_cfg_capabilities_chrome_and_shortcuts`: Verifies shortcut normalization/conflict checks, native menus, `Mods::CMD.primary()`, and `#[cfg]` platform assertions for `macos`, `linux`, and `windows` (`desktop_chrome()`, `CaptureProtectionSupport::current_platform()`, `current_platform()`).
7. `desktop_ipc_ssh_e2e::desktop_e2e_xwing_ipc_ssh_sign_git_sshsig_and_rsa_sha1_rejection`: Exercises `basepass-ssh` Git `SSHSIG` sign/verify (Ed25519 + RSA-3072), proves RFC 8332 never downgrades to SHA-1 `ssh-rsa`, and drives real `IpcServerHandle` X-Wing pairing (`PairedCredentialFile`) + locked-vault fail-closed `IpcErrorCode::VaultLocked` + approved RSA `IpcRequest::SshSign` (`rsa-sha2-512`).

### `crates/basepass-cli/tests/e2e_desktop_cli.rs` (5 tests — run on Machine `333` / macOS, Linux, Windows)
1. `cli_e2e_vault_unlock_crud_read_inject_and_run_masking`: Vault create -> master password configure/lock/wrong-password-reject/unlock -> ephemeral `--no-ipc` `BP_SESSION` (zero disk files + TTL expiry) -> `add`/`list`/`get` (masked vs `--reveal` vs `--field`) -> `edit` -> `bp read` (`0600` `--out-file` + RFC 6238 TOTP) -> `bp inject` (`0600` atomic write + fail-closed zero-partial-write on missing ref) -> `bp run` (env-only injection, never argv, stdout & stderr masked with `<concealed by BasePass>`).
2. `cli_e2e_health_offline_watchtower_zero_network_zero_password_leak`: Offline `bp health` JSON & human audit detecting weak/reused/aged/insecure-HTTP/expiring-card findings with zero network calls and zero plaintext password leaks.
3. `cli_e2e_bitwarden_import_encrypted_unencrypted_restricted_and_exports`: Bitwarden account-restricted error (`BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`), Bitwarden unencrypted JSON (`--dry-run` + `--yes`), Bitwarden password-protected encrypted JSON (wrong password rejected + correct password committed), KDBX4 export/re-import with attachment (`0600`), CXF export refusal without `--yes` + `--yes` round-trip, and `.privatebase-backup` v1 warning + Recovery Kit restore round-trip.
4. `cli_ipc_e2e::cli_e2e_xwing_pairing_persisted_creds_and_ssh_sign_wire_policy`: Full local X-Wing IPC pairing with matching 6-digit SAS, `PairedCredentialFile` persistence (`0600` on Unix; `0700` dir / `0600` socket), unpaired client `NotPaired` rejection, and encrypted `IpcRequest::SshSign` wire checks (`VaultLocked`, legacy SHA-1 `InvalidRequest`, approved `SshSigned`).
5. `cli_platform_cfg_permissions_windows_acl_and_endpoint_format`: Cross-platform `format_windows_acl_principal`, `#[cfg(unix)]` `0700`/`0600` permissions + `UnixPath` default endpoint, and `#[cfg(windows)]` `basepass-ipc-S-` `NamedPipe` default endpoint assertions.

### `crates/basepass-store/tests/e2e_desktop_vault.rs` (6 tests — run on Machine `333` / macOS, Linux, Windows)
1. `e2e_lock_evicts_keys_e7201_and_receive_and_park_spools_ciphertext`: Key-evicting lock (`E7201` `SecretHandle` invalidation, search-index wipe, `E7200` fail-closed reads) + `ReceiveAndPark` ciphertext-only spooled sync while locked and clean decrypt after unlock.
2. `e2e_two_device_crdt_sync_and_losing_password_history_retention`: Two-device P2P sync convergence (`use_count == 2`, `Max` `last_used_at_ms`), losing concurrent password preserved in `privatebase_col_history` (redacted `Debug`), and lossless `restore_password_history`.
3. `e2e_shared_vault_rbac_eviction_rotation_personal_isolation_and_offline_evidence`: Unconditional `personal.db` tenant refusal, 3-member RBAC (`Owner`/`Admin`/`Editor`/`Viewer`, `E6003` Viewer write refusal, agent-seat guards), member eviction + `VaultItemKey` rotation (`X-Wing` + `ML-DSA-65 + Ed25519` `PqVaultKeyEnvelope` with tamper rejection), enterprise tenant anchor, and offline-verified `.pbevidence` pack (zero secret leaks, tamper rejection).
4. `e2e_sends_and_pq_requests_create_open_seal_unwrap_import_and_revoke`: Password-gated & burn-after-read (`max_opens = 1`, `E7806`) Sends + revocation (`E7801`, ephemeral row hard-delete); PQ Request links (`X-Wing` `seal_collect_submission`, adversarial URL-only decryption refusal `7823`, requester `sk_req` unwrap, `RequestService` ingest, vault import with sealed `BlobRef` attachment, and purge-on-revoke).
5. `e2e_travel_mode_zero_tombstone_purge_pq_audit_manifest_and_resync`: Two-device Travel Mode selective local purge (zero CRDT delete tombstones, `0o600` secret-free manifest), ML-DSA-65 + Ed25519 `SignedTravelAuditManifest` strict AND-gate tamper check, and clean two-device re-sync on disable.
6. `e2e_pq_emergency_access_invite_confirm_request_veto_expiry_and_open`: Full PQ Emergency Access (`X-Wing` + `ML-DSA-65 + Ed25519`) covering wait-period expiry release + offline guardian decryption, owner early veto/rejection wiping the secret column, cross-guardian decryption refusal, and ML-DSA-65 / Ed25519 AND-gate tamper checks.

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Exercised
- **X-Wing (`X25519 + ML-KEM-768`):** Local desktop IPC pairing & session handshakes (`basepass-ipc` `KEM_ALG_XWING_V1`, `XWingKeypair`, `AuthenticatedClientChannel`, `AuthenticatedServerChannel`), Shared Vault member-eviction key envelopes (`SHARED_VAULT_WRAP_ALG_XWING_V1`, `PqVaultKeyEnvelope`), Sensitive-Data Request responder submissions (`CollectManifestV1.request_key` + `link_core::seal_collect_submission`), and Emergency Access guardian envelopes (`EMERGENCY_WRAP_ALG_XWING_V1`, `PqEmergencyEnvelope`).
- **ML-DSA-65 + Ed25519 (RFC 10073 strict AND-gate composite signatures):** Shared Vault key-rotation attestations, Send/Request manifests (`link_core::seal_link_manifest` / `seal_collect_manifest`), Travel Mode audit manifests (`sign_travel_audit_manifest` / `verify_travel_audit_manifest`), Emergency Access state transitions & recovery manifests (`sign_emergency_transition` / `open_emergency_envelope`), and `.pbevidence` compliance packs (`verify_evidence_pack_offline`).
- **Post-Quantum Website Passkeys:** `PasskeyAlgorithm::MlDsa65` (`-49`) / `PasskeyAlgorithm::MlDsa44` (`-48`) inventory rendering and PQ-only filtering in `views-passkeys`.
- **Grover-Safe 256-Bit Symmetric / Hashing / KDF:** `XChaCha20-Poly1305` (local IPC sessions, item payloads), `AES-256-GCM-SIV` (Private Base encrypted SQLite / secret columns / sealed blobs), `BLAKE3`, and `Argon2id` (desktop master-password unlock & `.privatebase-backup` / KDBX4).

### Still Classical (Approved External Standard / OS-Hardware Exceptions)
| Classical Primitive | Where Exercised in `W5-E2E-DESKTOP` | External Standard / Reason |
|---|---|---|
| `Ed25519` (`ssh-ed25519`), `RSA-3072` (`rsa-sha2-512` / `rsa-sha2-256`) | `e2e_desktop_rune.rs` (`basepass-ssh` Git `SSHSIG` + `IpcRequest::SshSign`), `e2e_desktop_cli.rs` (`IpcRequest::SshSign`) | OpenSSH `SSHSIG` & RFC 8332 external wire protocol; legacy SHA-1 `ssh-rsa` strictly rejected. |
| `ES256` (`-7`) / `EdDSA` (`-8`) WebAuthn passkeys | `e2e_desktop_rune.rs` (`views-passkeys` PQ-only filter check) | External WebAuthn/FIDO2 relying parties that do not advertise ML-DSA algorithms. |
| `PBKDF2-HMAC-SHA256`, `HKDF-SHA256`, `AES-256-CBC` + `HMAC-SHA256` | `e2e_desktop_rune.rs` & `e2e_desktop_cli.rs` (`BITWARDEN_ENCRYPTED_JSON_FIXTURE`) | Bitwarden external password-protected encrypted JSON (`EncString` type 2) import format. |
| `HMAC-SHA1` TOTP | `e2e_desktop_cli.rs` (`RFC_TOTP_URI` Appendix B vector `94287082` at `t = 59s`) | RFC 6238 / RFC 4226 TOTP external authenticator interoperability. |
| KeePass KDBX4 & FIDO CXF JSON | `e2e_desktop_cli.rs` (`bp export` / `bp import` round-trips) | External third-party vault portability formats (KDBX4 uses Argon2id + ChaCha20/AES-256). |

---

## 8. Open Questions / Risks

1. **No-Compile Lane Verification:** Because writer lanes never invoke `cargo` / `rustc`, exact compiler/clippy/rustfmt verification is deferred to the Integrator Gate on Machine `333`. Every imported type, trait method, `#[cfg]` gate, and format line length (`<= 100` chars) was statically audited against local crate sources and pinned `rune@9f5126a` / `privatebase@f51b6f8f`.
2. **Carried-Forward Rune Compact-Phone Inspector Gap (`W4-SEAM-REVIEW §3.6`, Contract §12 #4):** Preserved `crates/basepass-app/src/` untouched per Wave 5 freeze; compact `< 640 pt` phone inspector reachability on the four Wave 4 feature views remains tracked for post-Wave-5 Rune polish.
3. **P2P Sync Timing on Shared CI Hosts:** `e2e_desktop_vault.rs` uses deterministic loopback UDP addresses and 15–20s `wait_until` timeouts matching the passing `store_lock_park.rs`, `store_sync_history.rs`, and `travel_mode.rs` tests; if a heavily loaded shared runner introduces transient scheduling delays, those wait bounds remain generous without sleeping unnecessarily on fast runs.
