<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 3 Integration Report (`W3-INTEGRATION`)

- **Repository:** `/Users/sky/Develop/skymoore/basepass` (`https://github.com/BaseDatum/basepass`)
- **Branch:** `main` (Wave 3 contract base commit: `fa258d7`)
- **Pinned `BaseDatum/privatebase` rev:** `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (single exact rev across all 11 workspace Private Base crates; supersedes `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0` named in contract §2 to pull in the Counter-merge forged-author fix)
- **Pinned `anomalyco/rune` rev:** `9f5126a8ce8e92dda7b061b36487900e30b3219a` (with `"layer-effects"` feature enabled for `BACKDROP_BLUR_HOOK`)
- **Host:** Machine `333` (`aarch64-apple-darwin`, shared host, `CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`)

---

## Gate Summary (Contract §11)

| Step | Command / Scope | Status | Counts / Notes |
|---|---|---|---|
| **Gate 1** | `cargo check --workspace --all-targets` | **PASS** | All workspace packages & targets checked cleanly; **0 errors, 0 warnings** |
| **Mandatory Regression** | `cargo test -p basepass-store --test store_sync_history` | **PASS** | **1 run, 1 passed, 0 failed, 0 ignored** (4.58s) on `privatebase@7cb9c50d` — resolves the Wave 2 `forged author` CRDT Counter-merge failure |
| **Gate 2** | `cargo test --workspace --no-fail-fast` | **PASS** | **395 run, 395 passed, 0 failed, 0 ignored** across 43 test targets (420 total tests passing including Gate 2b + Gate 2c) |
| **Gate 2b** | `cargo test -p basepass-watchtower --no-default-features` | **PASS** | **16 run, 16 passed, 0 failed, 0 ignored** (11 unit + 5 `offline_audit` tests) |
| **Gate 2c** | `cargo test -p basepass-wasm --features standalone-sync` | **PASS** | **9 run, 9 passed, 0 failed, 0 ignored** (includes `verify_m22_passkey_prf` standalone sync test) |
| **Gate 3** | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | **0 errors, 0 warnings** across the entire workspace and all targets |
| **Gate 4 (WASM32)** | `cargo check -p basepass-crypto -p basepass-core -p basepass-ipc -p basepass-wasm --target wasm32-unknown-unknown`, `cargo check -p basepass-watchtower --no-default-features --target wasm32-unknown-unknown`, `cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --lib --no-deps -- -D warnings` (default + `--features standalone-sync`) | **PASS** | All 5 wasm-capable crates checked cleanly for `wasm32-unknown-unknown`; both default and `standalone-sync` `basepass-wasm` clippy passes exited 0 (`standalone-sync` compiled `sqlite-wasm-rs` C shim with Homebrew LLVM `/opt/homebrew/opt/llvm/bin/clang`) |
| **Gate 4b (`fido2`)** | `cargo check -p basepass-app --features fido2` | **PASS** | Opt-in FIDO2 CTAP2 hardware key feature compiled cleanly (`privatebase-native/fido2` + `basepass-platform/fido2`) |
| **Gate 5 (iOS FFI)** | `cargo check -p basepass-ffi --target aarch64-apple-ios` | **PASS** | Compiled cleanly; `cargo tree -p basepass-ffi` verified **0** matches for `rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `ctap-hid-fido2` (see Deviations note on upstream `privatebase` -> `agent-seat` -> `rmcp`) |
| **Gate 5 (Android FFI)** | `cargo check -p basepass-ffi --target aarch64-linux-android` | **BLOCKED (env)** | `aarch64-linux-android` rustup target is installed, but Android NDK (`aarch64-linux-android-clang`) is not installed on Machine 333 |
| **Gate 6 (Rune Scenes)** | `basepass-app --features tooling -- --scene <name> --tree <json> --snap <png>` (all 18 scenes) + `app_headless` (8) + `views_headless` (6) + `desktop_headless` (8) | **PASS** | **18/18 scenes** exited `rc=0`, `anim=0`, `overflows=0`, `stderr_warn=0`, valid PNGs; `workspace-10k` bounded at 325 layout nodes; all 10 Wave 3 PNGs visually inspected (1 vertical callout clip in `views-sends-qr.png` caught, fixed with `.fit()`, and re-verified clean) |
| **Gate 7** | `cargo deny check` | **NOT RUN (env)** | `cargo-deny` binary is not installed on Machine 333 (`PATH` or `~/.cargo/bin`) |
| **Gate 8** | `cargo fmt --all && cargo fmt --all -- --check` | **PASS** | All workspace Rust files formatted cleanly |
| **Static Hygiene** | Non-test `.unwrap()`/`.expect()`, `todo!()`/`unimplemented!()`/`#[ignore]`, `orchidb`, `cargo tree -d` | **PASS** | **0** production non-test `.unwrap()`/`.expect()`, **0** `todo!()`/`unimplemented!()`/`#[ignore]`, **0** `orchidb`; single copies of `privatebase`, `agent-seat`, `rune`, `rmcp`, `wasm-bindgen`, `uniffi` |

### Per-Target Gate 2 Test Counts

| Crate / Target | Run | Passed | Failed | Ignored |
|---|---:|---:|---:|---:|
| `basepass-agent` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-agent` (`seat_lifecycle`) | 4 | 4 | 0 | 0 |
| `basepass-app` (`app_headless`) | 8 | 8 | 0 | 0 |
| `basepass-app` (`desktop_headless`) | 8 | 8 | 0 | 0 |
| `basepass-app` (`views_headless`) | 6 | 6 | 0 | 0 |
| `basepass-cli` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-cli` (`cli_core`) | 8 | 8 | 0 | 0 |
| `basepass-core` (`--lib`) | 69 | 69 | 0 | 0 |
| `basepass-crypto` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-crypto` (`proptest_crypto`) | 6 | 6 | 0 | 0 |
| `basepass-ffi` (`--lib`) | 15 | 15 | 0 | 0 |
| `basepass-ffi` (`ffi_facade`) | 3 | 3 | 0 | 0 |
| `basepass-import` (`--lib`) | 14 | 14 | 0 | 0 |
| `basepass-import` (`bitwarden_csv_zip_commit`) | 4 | 4 | 0 | 0 |
| `basepass-import` (`bitwarden_json`) | 5 | 5 | 0 | 0 |
| `basepass-import` (`other_formats_tests`) | 8 | 8 | 0 | 0 |
| `basepass-ipc` (`--lib`) | 19 | 19 | 0 | 0 |
| `basepass-mcp` (`--lib`) | 14 | 14 | 0 | 0 |
| `basepass-mcp` (`mcp_server`) | 6 | 6 | 0 | 0 |
| `basepass-native-host` (`--lib`) | 25 | 25 | 0 | 0 |
| `basepass-native-host` (`native_host_integration`) | 6 | 6 | 0 | 0 |
| `basepass-platform` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-platform` (`ipc_cross_process`) | 2 | 2 | 0 | 0 |
| `basepass-platform` (`unlock_multi_method`) | 7 | 7 | 0 | 0 |
| `basepass-store` (`--lib`) | 12 | 12 | 0 | 0 |
| `basepass-store` (`sendreq_requests`) | 3 | 3 | 0 | 0 |
| `basepass-store` (`sendreq_sends`) | 7 | 7 | 0 | 0 |
| `basepass-store` (`share_rbac`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`share_rotation`) | 1 | 1 | 0 | 0 |
| `basepass-store` (`share_tenant_evidence`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`share_vault_group`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`store_crud`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`store_lock_park`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`store_schema`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`store_sync_history`) | 1 | 1 | 0 | 0 |
| `basepass-theme` (`headless_smoke`) | 3 | 3 | 0 | 0 |
| `basepass-theme` (`theme_contrast`) | 7 | 7 | 0 | 0 |
| `basepass-wasm` (`wasm_core_integration`) | 8 | 8 | 0 | 0 |
| `basepass-watchtower` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-watchtower` (`hibp_mock`) | 5 | 5 | 0 | 0 |
| `basepass-watchtower` (`offline_audit`) | 5 | 5 | 0 | 0 |
| `xtask` (`contrast`) | 7 | 7 | 0 | 0 |
| `xtask` (`tokens_codegen`) | 2 | 2 | 0 | 0 |
| **Gate 2 Workspace Total** | **395** | **395** | **0** | **0** |
| **Gate 2b (`basepass-watchtower --no-default-features`)** | **16** | **16** | **0** | **0** |
| **Gate 2c (`basepass-wasm --features standalone-sync`)** | **9** | **9** | **0** | **0** |
| **Grand Total Executed** | **420** | **420** | **0** | **0** |

---

## `store_sync_history` Verdict Against `privatebase@7cb9c50d`

- **Command:** `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-store --test store_sync_history`
- **Verdict:** **PASS (`1 passed; 0 failed; 0 ignored` in 4.58s)**
- **Details:** On Wave 2's pin (`3e12d067`), `two_device_concurrent_edits_merge_and_preserve_losing_password_history` failed with `forged author: session signer DeviceId(...) cannot author changes as DeviceId(...) without a valid RelayedAuthorProof` after two devices incremented the `ColumnMergeRule::Counter` column `vault_items.use_count` concurrently while partitioned. Pinning all workspace Private Base crates to `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (`fix(sqlite-change-capture): author merged counter cells locally`) resolves the bug completely: both devices converge to `use_count = 2` while preserving the losing password revision in `item_history`, with zero modifications or weakening of the test.

---

## Seam-Review Items (`W3-SEAM-REVIEW.md`) Disposition

### Blockers B1–B7

| ID | Disposition | Details / Reason |
|---|---|---|
| **B1** | **Applied (with refinement)** | Pinned all 11 `BaseDatum/privatebase.git` workspace dependencies in root `Cargo.toml` to exact rev `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (adding `evidence-verify` and `privatebase-wasm`; removing unused `blob-chunks`). Added `evidence-verify.workspace = true` to `crates/basepass-store/Cargo.toml` and removed 4 truly unused deps (`blob-chunks`, `device-keys`, `blake3`, `secrecy`). **Refinement vs review:** kept `privatebase-crdt-merge` in root `Cargo.toml` and `crates/basepass-store/Cargo.toml` because its library name is `crdt_merge`, which is imported by `crates/basepass-store/src/schema.rs:14` (removing it caused `E0432 unresolved import crdt_merge`). Added opt-in `privatebase-native` + `fido2` feature in `crates/basepass-app/Cargo.toml`. Dropped unused `serde-wasm-bindgen` and `wasm-bindgen-futures` from `crates/basepass-wasm/Cargo.toml` (`privatebase-wasm` already used `{ workspace = true, optional = true }`). |
| **B2** | **Applied** | Fixed `crates/basepass-app/src/desktop/ipc_server.rs` `ItemContent::Passkey(pk)` arm from `Some(pk.user_name.clone())` to `pk.passkey.user_name.clone()`. |
| **B3** | **Already Satisfied (Refined vs review)** | `W3-POLISH` had already wired `pub mod shared;` and all 11 frozen Seam W3-S1 root re-exports (`SharedVaultManager`, `VaultRole`, `VaultGroup`, `VaultGroupLockReport`, `SharedVaultSummary`, `SharedMemberInfo`, `EvictionRotationReport`, `TenantAnchorOptions`, `EvidenceExportReport`, `MAX_SHARED_VAULT_MEMBERS`, `PERSONAL_VAULT_DB_NAME`) into `crates/basepass-store/src/lib.rs`. The seam review's B3 code snippet listed stale/invented symbol names (`EvidenceVerifyReport`, `MemberRotationReceipt`, etc.); frozen contract Seam W3-S1 won and compiled cleanly. |
| **B4** | **Applied (with refinement)** | Updated `crates/basepass-app/src/views/workspace.rs` to pass `layer` to `detail::view(unlocked, k, ext, layer)` and route `NavSection::Sends` / `NavSection::Requests`. **Refinement vs review:** `sends::inspector_view` and `requests::inspector_view` take 3 arguments `(unlocked, k, ext)` rather than 4 (their modals mount from `main_view`). |
| **B5** | **Applied** | Wired `views_state`, `views_worker`, `views::{attachments,generator,requests,sends,totp_well}` across `crates/basepass-app/src/{lib,state,worker}.rs` and `views/{mod,sidebar,workspace}.rs`; added `NavSection::{Sends, Requests}` under a `"Sharing"` sidebar section, `ZeroizingVaultState.views` zeroized on `Drop` and cleared on `select_item`, `select_nav` worker refresh dispatch, `views_state::dismiss_open_overlay` on Escape, and live wall-clock TOTP feeding in `AppState::poll` gated on `self.worker.is_some() && !rune::is_headless()` (preserving deterministic headless snapshots and 0% idle CPU). |
| **B6** | **Applied** | Wired `desktop` and `desktop_state` across `crates/basepass-app/src/{lib,main,state,worker}.rs` and `views/workspace.rs`: `AppState.desktop`, `on_key_capture` (`Cmd/Ctrl+L` first -> `desktop::handle_capture_key` -> `views_state::dismiss_open_overlay`), `configure_app_desktop_shell`, `lock()`, `handle_power_event()`, `copy_secret_value()` -> `copy_secret_with_countdown`, `trigger_passkey_unlock()` -> `tokio::spawn`ed `UnlockPasskeyPrf` (preventing worker loop deadlock during CTAP PIN/account replies), `poll_auto_lock_and_clipboard`, `mount_workspace_overlays`, live-only IPC server + tray + `.keep_running()` in `main.rs`, and all 18 scenes in `state::SCENES`. |
| **B7** | **Applied** | Implemented the dedicated fail-closed single-field agent-disclosure approval protocol end-to-end: added & re-exported `AgentDisclosureField`, `IpcRequest::ApproveAgentDisclosure`, and `IpcResponse::AgentDisclosureApproved` in `crates/basepass-ipc/src/{messages,lib}.rs`; added `cloud_warning: Option<String>` and `IpcApprovalPrompt::for_agent_disclosure(...)` in `crates/basepass-app/src/desktop_state.rs` with prominent `Callout::danger()` cloud-model banner in `desktop/ipc_server.rs`; enforced lock check before & after owner approval and single-field extraction returning **only** the requested field; switched `IpcOwnerApprover::request_approval` in `crates/basepass-mcp/src/approval.rs` from generic `ItemGet { include_secrets: true }` to `ApproveAgentDisclosure`; added end-to-end tests in `crates/basepass-mcp/tests/mcp_server.rs` and `crates/basepass-app/tests/desktop_headless.rs` verifying cloud-model warning, Deny (zero bytes), and single-field Approve. |

### Seam Mismatches S1–S6 & Manifest Audit

| ID | Disposition | Details / Reason |
|---|---|---|
| **S1** | **Deferred (documented)** | `InMemoryPairedClientStore` and ephemeral desktop IPC X-Wing server keypair remain in-memory for Wave 3 (tracked as first post-Wave-3 hardening PR to persist in encrypted vault/keystore). |
| **S2** | **Accepted (documented)** | `WasmIpcClient` (`basepass-wasm`) and `desktop/ipc_server.rs` are wire-compatible at `basepass-ipc` v1; `NativeHostBridge` terminates X-Wing inside the native host binary for Wave 2/3 Native Messaging while `WasmIpcClient` targets direct-tunnel / raw-passthrough relay mode. |
| **S3** | **Deferred (documented)** | Unifying CLI (`basepass-cli/src/session.rs`), native-host, and MCP pairing credential files onto a shared `PairedCredentialFile` helper in `basepass-platform::ipc` is tracked post-Wave-3. |
| **S4** | **Applied** | Added `.body_padded(true)` to all 5 `W3-VIEWS` dialogs (`totp/qr-modal`, `attachments/preview-modal`, `sends/create-modal`, `sends/qr-modal`, `requests/create-modal`). |
| **S5** | **Applied** | Added `.content_key("lock/recovery-dialog")` to `crates/basepass-app/src/views/lock_screen.rs`. |
| **S6** | **Accepted (by design)** | Wave 4 IPC operations (`ClipboardCopy`, `PasskeyCreate`, `PasskeyGet`, `SshSign`) fail closed with `IpcErrorCode::PermissionDenied` in `desktop/ipc_server.rs` until Wave 4 desktop policy handlers land. |
| **Manifest Audit** | **Applied (with B1 refinement)** | Verified `wasm-bindgen = "=0.2.130"` exact match; dropped unused `serde-wasm-bindgen` and `wasm-bindgen-futures` from `basepass-wasm/Cargo.toml`; retained `privatebase-crdt-merge` (`crdt_merge`) in root `Cargo.toml` and `crates/basepass-store/Cargo.toml`. |
| **Upstream Ask #1** | **Open (upstream)** | `agent-seat` cross-process seat persistence (`AgentSeat::open` / `open_or_create`) remains an upstream `BaseDatum/privatebase` ask (`crates/agent-seat` only exposes `AgentSeat::create` at `7cb9c50d`). |

---

## Additional Integration Fixes Discovered During Compile, Test & Visual QA

1. **Compile fixes:**
   - `crates/basepass-wasm/src/passkey.rs`: added missing `use passkey_crypto::PublicKeyT as _;` for `der_from_cose_key`.
   - `crates/basepass-cli/Cargo.toml` + `crates/basepass-cli/src/bin/basepass.rs`: split `[[bin]] name = "basepass"` to a thin `src/bin/basepass.rs` delegating to `basepass_cli::run_main()` to eliminate Cargo's duplicate `src/main.rs` manifest warning.
   - `crates/basepass-native-host/src/bridge.rs`: added `#[cfg_attr(not(windows), allow(dead_code))]` on `format_windows_acl_principal`.
   - `crates/basepass-app/src/views/generator.rs` & `views_state.rs`: renamed Rust 2024 reserved keyword `gen` local variable to `gen_state`; lifted `let now = state.clock;` above `state.unlocked_mut()` borrow in `views_state.rs`.
   - `crates/basepass-import/src/util.rs`: switched unit test field accesses on `TotpSecret` to public getters (`.algorithm()`, `.digits()`, `.issuer()`, `.account()`).
   - `crates/basepass-cli/src/session.rs`: cloned `persisted.label` to avoid moving out of `Drop` type `PersistedIpcCreds`.
   - `crates/basepass-app/tests/desktop_headless.rs` & `crates/basepass-mcp/tests/mcp_server.rs`: used `matches!` for `DesktopEvent` assertions and `.as_ref()` on `structured_content`.
2. **Test fixture fixes (zero tests weakened or skipped):**
   - `crates/basepass-import/src/zip_guard.rs`: `zip 9.10.1` `SimpleFileOptions::unix_permissions(0o120_777)` masks to `0o777` (stripping `S_IFLNK`). Switched test fixture to `ZipWriter::add_symlink("link.txt", "/etc/passwd", SimpleFileOptions::default())` so the symlink-skip guard is genuinely exercised.
   - `crates/basepass-store/tests/share_vault_group.rs`: hydrated the lazy search index via `search(&SearchQuery::default()).await` before asserting `search_index_len()` (matching `store_lock_park.rs`), since `put_item` marks the lazy search index dirty until queried.
3. **Clippy `-D warnings` fixes:** Fixed `clippy::redundant_guards` (`basepass-wasm/src/viewer.rs`), `clippy::explicit_counter_loop` (`basepass-store/src/shared/rotation.rs`), `clippy::derivable_impls` (`desktop_state.rs`, `views_state.rs`), `clippy::large_enum_variant` (`#[allow]` on frozen `DesktopEvent` & `WorkerEvent`), `clippy::needless_lifetimes` (`basepass-cli/src/commands/items.rs`), `clippy::double_must_use` (`basepass-mcp/src/server.rs`), `clippy::redundant_closure` (`desktop_headless.rs`), and `clippy::useless_vec` (`basepass-import/src/zip_guard.rs`).
4. **Rune `layer-effects` & Visual QA fixes:**
   - Root `Cargo.toml`: added `"layer-effects"` to `rune` features so `BACKDROP_BLUR_HOOK` is registered for `PopupBackdrop::frosted()` (fixes panic in `views-generator`).
   - `crates/basepass-app/src/views/{sends,totp_well}.rs`: switched `sends/qr-modal` and `totp/qr-modal` from fixed `.height(490.0)` / `.height(470.0)` to `.fit()` after visual QA caught vertical clipping of the `"End-to-End Encrypted Bearer Link"` callout in `views-sends-qr.png`. Re-snapped and visually verified unclipped with `0` overflows.

---

## Deviations from Frozen Contract (`docs/contracts/wave-3.md`)

1. **Private Base rev bump (`7cb9c50d` superseding `e8e67b90`):** Per integrator directive, all 11 Private Base workspace crates are pinned to `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (1 commit ahead of `e8e67b90`, adding only the `sqlite-change-capture` Counter-merge forged-author fix; all public APIs, features, and wire formats unchanged).
2. **`basepass-ipc` `ApproveAgentDisclosure` wire op (B7 security fix):** Added `AgentDisclosureField`, `IpcRequest::ApproveAgentDisclosure`, and `IpcResponse::AgentDisclosureApproved` to `basepass-ipc` so `basepass-mcp` never requests full `ItemGet { include_secrets: true }` payloads and `basepass-app` displays explicit agent/grant/field/reason + cloud-model warnings.
3. **`rune` `"layer-effects"` feature in root `Cargo.toml`:** Required by `views/generator.rs`'s frosted `Popover` (`PopupBackdrop::frosted()`).
4. **`crates/basepass-cli/src/bin/basepass.rs`:** Added thin entrypoint binary target for `basepass` alongside `src/main.rs` (`bp`) to silence Cargo's duplicate-source warning while preserving both `bp` and `basepass` binaries.
5. **`crates/basepass-wasm/Cargo.toml`:** Dropped unused `serde-wasm-bindgen` and `wasm-bindgen-futures` from `wasm32` dependencies (zero direct imports in `crates/basepass-wasm/src/`).
6. **`rmcp v3.17.0` in `cargo tree -p basepass-ffi` (upstream transitive dependency):** Contract §7 notes `basepass-ffi` should stay free of `rmcp`; however, in upstream `BaseDatum/privatebase@7cb9c50d`, `privatebase` (`crates/privatebase/Cargo.toml:45`) unconditionally depends on `agent-seat` (`crates/agent-seat/Cargo.toml:58`), which unconditionally depends on `rmcp = "=3.17.0"`. Zero BasePass crates pull `rmcp` into `basepass-ffi`, and all other forbidden crates (`rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `ctap-hid-fido2`) have **0** matches.

---

## Post-Quantum

### Post-Quantum & Hybrid Primitives (Active Everywhere BasePass Controls the Protocol)
- **Local IPC Pairing & Forward-Secret Sessions (`basepass-ipc`, `basepass-app`, `basepass-cli`, `basepass-wasm`, `basepass-mcp`, `basepass-native-host`, `basepass-platform`):** **X-Wing** (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1 = 0x01`) hybrid post-quantum KEM + **XChaCha20-Poly1305** (256-bit AEAD) + **BLAKE3** KDF/MACs.
- **Shared Vaults, RBAC, Key Rotation & Tenant Evidence (`basepass-store/src/shared/*`, `evidence-verify`):** **X-Wing** (`0x647a` HPKE) wrapped key envelopes for member grants and eviction rotation (`rotation.rs`), **ML-DSA-65 + Ed25519** composite signatures (RFC 10073) for sync authorship and audit chains, and `evidence_verify::verify_pack_jsonl` for compliance evidence packs.
- **Vault Encryption, Sync, Sends, Data Requests, Recovery Kit & Agent Seats (`basepass-crypto`, `basepass-store`, `basepass-agent`, `basepass-mcp`, `basepass-ffi`, `basepass-wasm`):** **X-Wing** HPKE (`pk_req`/`sk_req` for Sensitive-Data Requests and `wrap_for_recipient_xwing` in `basepass-wasm`), **ML-DSA-65 + Ed25519** composite verification (`verify_hybrid_signature` in `basepass-wasm`, Send/Request manifests, tamper-evident agent seat receipts), **XChaCha20-Poly1305** / **AES-256-GCM-SIV** (256-bit symmetric AEAD, Grover-safe 128-bit PQ security), **BLAKE3** (256-bit keyed KDF/MAC), and **Argon2id** (Desktop 64 MiB / Mobile 19 MiB).
- **Watchtower HIBP TLS (`basepass-watchtower`):** `reqwest` + `rustls` (`aws_lc_rs`, `prefer-post-quantum`) prioritizing **`X25519MLKEM768`** hybrid PQ TLS key exchange (verified by unit test; zero OpenSSL).
- **Stored Website Passkeys (`basepass-core`, `basepass-store`, `basepass-ffi`, `basepass-wasm`):** Supports FIPS 204 **ML-DSA-65 (`-49`)** / **ML-DSA-44 (`-48`)** via `pq-passkeys` whenever requested by Relying Parties.

### Still Classical (All Mandated by External Standards, OS Hardware, or Upstream Wire Specs)
1. **W3C WebAuthn / FIDO2 Passkeys & CTAP2 `hmac-secret` PRF (`passkey-authenticator`, `basepass-wasm::passkey`, `privatebase-native/fido2`):** COSE `-7` (ES256 / P-256), `-8` (EdDSA / Ed25519), and `-257` (RS256) fallback required by existing Relying Parties and shipping FIDO2 hardware tokens (no shipping USB security keys implement PQ COSE algorithms yet).
2. **RFC 6238 / 4226 TOTP (`HMAC-SHA1`, `HMAC-SHA256`, `HMAC-SHA512`):** Mandated by external TOTP verifiers (`HMAC-SHA256`/`SHA512` already provide 128/256-bit PQ security; `HMAC-SHA1` kept strictly for legacy sites).
3. **SHA-1 (`sha1 0.11.0`, confined strictly to `basepass-watchtower::hibp`):** External Have I Been Pwned v3 Range API mandates a 5-char uppercase SHA-1 prefix (`Add-Padding: true`, opt-in only).
4. **Bitwarden & Third-Party Import Formats (`basepass-import`):** `AES-256-CBC`, `HMAC-SHA256`, `PBKDF2-SHA256`/`HKDF-SHA256` (Bitwarden EncString v2, alongside Argon2id), `keepass` KDB/KDBX v3/v4, Proton Pass OpenPGP detection, 1PUX, Dashlane, and CXF — mandated by external password manager export specs.
5. **OpenSSH / Git SSH Keys (`Ed25519`, `ECDSA`, `RSA`):** Mandated by external SSH servers and Git hosts.
6. **OS Hardware Keystores (Apple Secure Enclave `P-256`, Windows Hello TPM, Android StrongBox/KeyStore):** Vendor hardware APIs layered around symmetric/PQ vault root keys as defense-in-depth.
7. **Upstream `privatebase` `link-core` Ed25519 submit-auth key:** Part of pinned `privatebase@7cb9c50d` `link-core` request-link authentication; submission payload confidentiality remains X-Wing HPKE and manifest signing remains ML-DSA-65 + Ed25519.

---

## Headless Rune Scenes Verified (Contract §9 — All 18 Scenes)

All 18 scenes executed with `target/debug/basepass-app --scene <name> --tree <json> --snap <png>` (`--features tooling`):

| # | Scene | Wave | Exit | Anim Frames | Overflows | Stderr Warnings | Visual QA |
|---|---|---|---:|---:|---:|---:|---|
| 1 | `lock-dark` | W2 | 0 | 0 | 0 | 0 | Verified W2 + W3 green |
| 2 | `lock-light` | W2 | 0 | 0 | 0 | 0 | Verified W2 + W3 green |
| 3 | `workspace-dark` | W2 | 0 | 0 | 0 | 0 | Verified W2 + W3 green |
| 4 | `workspace-light` | W2 | 0 | 0 | 0 | 0 | Verified W2 + W3 green |
| 5 | `workspace-contrast` | W2 | 0 | 0 | 0 | 0 | Verified W2 + W3 green |
| 6 | `workspace-10k` | W2 | 0 | 0 | 0 | 0 | Bounded 325 layout nodes for 10,000 items |
| 7 | `workspace-seats` | W2 | 0 | 0 | 0 | 0 | Verified W2 + W3 green |
| 8 | `workspace-audit` | W2 | 0 | 0 | 0 | 0 | Verified W2 + W3 green |
| 9 | `views-totp` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |
| 10 | `views-generator` | W3 | 0 | 0 | 0 | 0 | PASS (frosted popover verified with `layer-effects`) |
| 11 | `views-attachments` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |
| 12 | `views-sends` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |
| 13 | `views-sends-qr` | W3 | 0 | 0 | 0 | 0 | PASS (caught callout clip -> switched to `.fit()` -> re-verified unclipped) |
| 14 | `views-requests` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |
| 15 | `desktop-quick-access` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |
| 16 | `desktop-security` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |
| 17 | `desktop-ctap-prompt` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |
| 18 | `desktop-ipc-approval` | W3 | 0 | 0 | 0 | 0 | PASS (visual inspection) |

Headless Rune test suites: `app_headless` (**8/8**), `views_headless` (**6/6**), `desktop_headless` (**8/8**).

---

## What Was Not Run

1. **`cargo check -p basepass-ffi --target aarch64-linux-android`:** Blocked by environment — `aarch64-linux-android` rustup target is installed, but Android NDK (`aarch64-linux-android-clang`) is not installed on Machine 333 (required by C build scripts such as `blake3`). iOS (`aarch64-apple-ios`) checked cleanly.
2. **`cargo deny check`:** Not run — `cargo-deny` is not installed on Machine 333 (`PATH` or `~/.cargo/bin`). All new Wave 3 direct dependencies were statically audited in `W3-SEAM-REVIEW.md` against `deny.toml` (MIT / Apache-2.0 / BSD / ISC / Unicode-3.0).
3. **`wasm-pack` / browser runtime tests (`#[wasm_bindgen_test]`):** No browser WebDriver / `wasm-pack` harness is installed in this workspace; `basepass-wasm` was verified with native `cargo test -p basepass-wasm` (8/8) + `--features standalone-sync` (9/9) AND `cargo check` / `cargo clippy --lib --no-deps -- -D warnings` on `wasm32-unknown-unknown` (both default and `--features standalone-sync`).
4. **Live Windows / Linux OS hardware tests & physical FIDO2 USB keys:** Executed on `aarch64-apple-darwin` (macOS). Windows Named Pipe / `icacls` / HKCU uninstall / Windows Hello and Linux Secret Service / Wayland / X11 / `libudev` FIDO2 hardware paths were verified by `cfg` compilation, `--features fido2` check, and unit/headless bridge tests.
5. **Live Virtual Device / HIBP network calls:** All tests ran hermetically offline against loopback and in-memory mocks.
