# BasePass Wave 3 — Seam & Upstream Verification Review

**Verdict:** `HOLD — 7 blockers (1 writer compile bug, 5 integrator manifest/wiring seams, 1 critical IPC approval protocol seam).`

- **Contract audited:** `docs/contracts/wave-3.md` (commit `fa258d7`, superseded Private Base pin updated to `7cb9c50d` per integrator directive)
- **Upstream pins audited:**
  - `BaseDatum/privatebase` @ `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (confirmed `origin/main`, single commit on top of `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`: `fix(sqlite-change-capture): author merged counter cells locally`; touches only `crates/sqlite-change-capture/src/{apply.rs,capture.rs,counter_sidecar.rs}` + 2 tests; wire format and all public crate APIs/features are identical to `e8e67b90`)
  - `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Lanes audited:** `W3-SHARE`, `W3-CLI`, `W3-VIEWS`, `W3-DESKTOP`, `W3-WASM`, `W3-MCP`, `W3-POLISH`
- **Mode:** Static source & upstream audit only (no `cargo`, `rustc`, or mutating `git` commands executed).

---

## Lane Readiness Summary

| Lane | Primary Scope | Writer Code Quality | Blocking Seams | Non-Blocking Notes |
| :--- | :--- | :--- | :--- | :--- |
| `W3-SHARE` | `basepass-store/src/shared/**` + 4 tests | Clean; real `evidence-verify` + PQ X-Wing/ML-DSA-65 envelopes | **B1** (`evidence-verify` dep), **B3** (`pub mod shared` in `lib.rs`) | Uses none of the 5 `W3-POLISH` removal candidates (`blake3`, `secrecy`, etc.) |
| `W3-CLI` | `basepass-cli` full UX + 3 test suites | Clean; all subcommands wired in `main.rs`/`lib.rs` | None directly (shares IPC with desktop) | **S3** credential file schema/permissions drift vs `native-host`/`mcp` |
| `W3-VIEWS` | TOTP well, generator, attachments, Sends, Requests + 6 scenes | Clean; strict Rune compliance | **B4** (`detail::view` caller `workspace.rs:41`), **B5** (`basepass-app` wiring + live TOTP clock) | **S4** 5 dialogs omit `.body_padded(true)` |
| `W3-DESKTOP` | Security/auto-lock, tray, shortcuts, Quick Access, IPC server, CTAP2 + 4 scenes | 1 compile bug (`ipc_server.rs:827`); otherwise clean | **B1** (`privatebase-native` `fido2` feature), **B2** (`pk.user_name` field), **B6** (`basepass-app` wiring), **B7** (`ApproveAgentDisclosure` op) | **S1** in-memory paired-client store + ephemeral X-Wing keypair on restart; **S6** Wave 4 policy-gated IPC ops |
| `W3-WASM` | `basepass-wasm` (X-Wing IPC, passkey, TOTP, generator, standalone sync) | Clean; `wasm-bindgen = "=0.2.130"` exact match | **B1** (`privatebase-wasm` workspace dep) | **S2** `WasmIpcClient` vs `NativeHostBridge` topology; drop unused `serde-wasm-bindgen`/`wasm-bindgen-futures` |
| `W3-MCP` | `basepass-mcp` (`stdio` + loopback HTTP, `IpcOwnerApprover`, 7 tools) | Clean; `#![forbid(unsafe_code)]`, real `agent-seat` + `rmcp` | **B7** (`IpcOwnerApprover` must use `ApproveAgentDisclosure`) | **Upstream Ask #1** (`agent-seat` cross-process seat persistence) |
| `W3-POLISH` | `basepass-store` dep audit, `basepass-ffi` Apple keychain sharing + SQ-321, desktop/CLI hygiene | Clean | **B1** (`privatebase@7cb9c50d` bump for `current_apple_keychain_sharing`, SQ-321 & Counter-merge authorship fix) | All 5 `basepass-store` dep removals verified 100% safe |

---

## BLOCKERS (Must Fix Before Running `cargo check` / `cargo test`)

### B1 — Root `Cargo.toml` still pins `privatebase` to Wave 2 rev `3e12d067` and omits `evidence-verify`, `privatebase-wasm`, and opt-in `fido2`

- **Locations:**
  - `Cargo.toml:41-50`
  - `crates/basepass-store/Cargo.toml`
  - `crates/basepass-app/Cargo.toml`
  - `crates/basepass-wasm/Cargo.toml`
- **Why:**
  - All 10 Private Base workspace dependencies in root `Cargo.toml` still point to Wave 2 rev `3e12d06799c0dc15796041d88f084756082569e8`.
  - Upstream verification against `BaseDatum/privatebase` confirms commit `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` is `origin/main` (1 commit ahead of `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`, adding `fix(sqlite-change-capture): author merged counter cells locally` in `apply.rs`/`capture.rs`/`counter_sidecar.rs` with zero wire-format or public API changes) and contains:
    - `crates/evidence-verify` (required by `W3-SHARE`)
    - `crates/privatebase-wasm` (required by `W3-WASM` optional `standalone-sync` feature)
    - `crates/privatebase-native` with `fido2 = ["dep:ctap-hid-fido2"]` plus `ctap::{CtapUserInteraction, CtapAccount, CtapPasskeyAuthenticator}` (required by `W3-DESKTOP`)
    - `privatebase-ffi` Apple keychain sharing (`current_apple_keychain_sharing`) and SQ-321 `resolve_share_row` fixes (used by `W3-POLISH`)
    - `sqlite-change-capture` Counter-merge forged-author fix (resolves the Wave 2 `store_sync_history` failure)
  - Mixing two revisions of `BaseDatum/privatebase.git` violates workspace dependency pinning rules.
- **Exact Fix:**
  1. In root `Cargo.toml:41-50`, bump every `BaseDatum/privatebase.git` `rev` to `"7cb9c50df873b018cdfe46c2f99a5d2838f62b18"` and add the two new crates:
     ```toml
     privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     encrypted-sqlite = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18", default-features = false }
     evidence-verify = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     privatebase-wasm = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
     ```
     *(Optional: also drop `blob-chunks` and `privatebase-crdt-merge` from root `Cargo.toml` once removed from `basepass-store`; see Manifest Audit below.)*
  2. In `crates/basepass-store/Cargo.toml`, add `evidence-verify.workspace = true` (and remove the 5 unused deps verified in Manifest Audit).
  3. In `crates/basepass-app/Cargo.toml`, add under `[dependencies]`:
     ```toml
     privatebase-native = { workspace = true, optional = true }
     ```
     and under `[features]` (opt-in only; do **not** add to `default` so CI without `libudev`/HID headers stays green):
     ```toml
     fido2 = ["basepass-platform/fido2", "dep:privatebase-native", "privatebase-native/fido2"]
     ```
  4. In `crates/basepass-wasm/Cargo.toml`, replace the direct git pin for `privatebase-wasm` with `privatebase-wasm = { workspace = true, optional = true }` so rev pinning has a single source of truth (`7cb9c50df873b018cdfe46c2f99a5d2838f62b18`).

---

### B2 — Writer compile bug in `crates/basepass-app/src/desktop/ipc_server.rs:827` (`PasskeyItem` has no `user_name` field)

- **Location:** `crates/basepass-app/src/desktop/ipc_server.rs:825-828`
- **Why:**
  - `ItemContent::Passkey(pk)` holds `PasskeyItem { pub passkey: StoredPasskey, pub uris: Vec<LoginUri> }` (`crates/basepass-core/src/item/types.rs:370`), and `StoredPasskey.user_name` is `Option<String>` (`crates/basepass-core/src/passkey/stored.rs:168`).
  - Line 827 writes `username = Some(pk.user_name.clone());`, which fails `rustc` with `no field 'user_name' on type '&PasskeyItem'` (and would also double-wrap `Option<String>`). Compare `crates/basepass-app/src/views/detail.rs:507`: `pk.passkey.user_name.as_deref()`.
- **Exact Fix:** Replace lines 825–828 of `crates/basepass-app/src/desktop/ipc_server.rs` with:
  ```rust
  ItemContent::Passkey(pk) => {
      summary.has_passkey = true;
      username = pk.passkey.user_name.clone();
  }
  ```

---

### B3 — `crates/basepass-store/src/lib.rs` does not expose `pub mod shared` (`W3-SHARE`)

- **Location:** `crates/basepass-store/src/lib.rs`
- **Why:**
  - `W3-SHARE` added `crates/basepass-store/src/shared/{mod,rbac,vault_group,rotation,tenant,evidence}.rs` plus 4 integration test files (`tests/share_{rbac,rotation,vault_group,tenant_evidence}.rs`) importing `basepass_store::shared::*`, leaving integrator-owned `lib.rs` untouched.
- **Exact Fix:** In `crates/basepass-store/src/lib.rs`, declare `pub mod shared;` and re-export the Seam W3-S1 public API:
  ```rust
  pub mod shared;

  pub use shared::{
      EvidenceVerifyReport, MemberRotationReceipt, Permission, ShareRotationPlan,
      SharedVaultGroup, TenantShareRecord, TenantShareService, VaultGroupMember,
      VaultGroupService, VaultRole, verify_evidence_pack,
  };
  ```

---

### B4 — `detail::view` signature changed to take `layer: &mut Vec<El>`; caller `views/workspace.rs:41` is stale

- **Location:** `crates/basepass-app/src/views/workspace.rs:41`
- **Why:**
  - `W3-VIEWS` updated `detail::view` (`crates/basepass-app/src/views/detail.rs:77-82`) from `(unlocked, k, ext)` to `(unlocked, k, ext, layer)` so the generator popover, TOTP QR modal, and attachment preview modal mount into the root overlay layer.
  - Repo-wide search confirms `crates/basepass-app/src/views/workspace.rs:41` is the **only** caller of `detail::view` in the entire workspace.
- **Exact Fix:** Update `crates/basepass-app/src/views/workspace.rs:38-42` to pass `layer` (and route `Sends`/`Requests` as part of B5):
  ```rust
  let detail_el = match unlocked.nav {
      NavSection::AgentSeats => seats::inspector_view(unlocked, k, ext),
      NavSection::AuditTrail => audit::inspector_view(unlocked, k, ext),
      NavSection::Sends => sends::inspector_view(unlocked, k, ext, layer),
      NavSection::Requests => requests::inspector_view(unlocked, k, ext, layer),
      _ => detail::view(unlocked, k, ext, layer),
  };
  ```
  *(Verify exact parameter lists of `sends::inspector_view` and `requests::inspector_view` against `crates/basepass-app/src/views/{sends,requests}.rs` when applying B5.)*

---

### B5 — `basepass-app` wiring for `W3-VIEWS` (Seam W3-S3) and live wall-clock TOTP feeding

- **Locations:**
  - `crates/basepass-app/src/lib.rs`
  - `crates/basepass-app/src/state.rs`
  - `crates/basepass-app/src/worker.rs`
  - `crates/basepass-app/src/views/mod.rs`
  - `crates/basepass-app/src/views/sidebar.rs`
  - `crates/basepass-app/src/views/workspace.rs`
- **Why:**
  - `views_state.rs`, `views_worker.rs`, `views/{totp_well,generator,attachments,sends,requests}.rs`, and `tests/views_headless.rs` depend on module declarations, `NavSection::{Sends, Requests}`, `ZeroizingVaultState.views: ViewsState`, `WorkerCommand::Views`, `WorkerEvent::Views`, `VIEWS_SCENES`, and live wall-clock TOTP updates. None of these integrator-owned files are wired yet.
- **Exact Fix:**
  1. `crates/basepass-app/src/lib.rs`:
     - Add `pub mod views_state;` and `pub mod views_worker;`.
     - In `on_key_capture`, on `Key::Escape`, after desktop overlay dismissal (B6) and before `seat_modal` / `detail_draft`, call `if views_state::dismiss_open_overlay(unlocked) { return true; }`.
  2. `crates/basepass-app/src/views/mod.rs`:
     - Add `pub mod attachments; pub mod generator; pub mod requests; pub mod sends; pub mod totp_well;`.
  3. `crates/basepass-app/src/state.rs`:
     - Add `Sends` and `Requests` variants to `NavSection` (`slug()` -> `"sends"`, `"requests"`; `label()` -> `"Sends"`, `"Requests"`; in `recompute_filtered()`, return `false` for `NavSection::Sends | NavSection::Requests`).
     - Add `pub views: crate::views_state::ViewsState` to `ZeroizingVaultState`, initialize via `ViewsState::default()`, call `self.views.clear_and_zeroize()` inside `ZeroizingVaultState::drop`, and call `unlocked.views.attachments.clear_preview()` inside `AppState::select_item`.
     - In `AppState::select_nav`: when `nav` transitions to `NavSection::Sends` or `NavSection::Requests` and `self.worker.is_some()`, dispatch `WorkerCommand::Views(ViewsCommand::RefreshSends)` / `RefreshRequests` directly on `self.worker` (keeps `select_nav(&mut self, nav)` signature unchanged).
     - In `AppState::apply_worker_event`: add `WorkerEvent::Views(ev) => crate::views_state::apply_views_event(self, ev, now, tx)`.
     - Combine Wave 2 scenes + `crate::views_state::VIEWS_SCENES` + `crate::desktop_state::DESKTOP_SCENES` in `state::SCENES` (18 scenes total).
     - **Live wall-clock TOTP feeding in `AppState::poll(now, tx)`:**
       - Headless/workerless scenes MUST keep `totp_now_unix_secs` frozen at `SCENE_UNIX_SECS` and MUST NOT arm `TOTP_WAKE_KEY` (preserves deterministic snapshots and `poll() == false` / `!rt.animating()` in `views_headless.rs`).
       - In live mode (`self.worker.is_some() && !rune::is_headless()`):
         ```rust
         if self.worker.is_some() && !rune::is_headless() {
             if let Some(unlocked) = self.unlocked_mut() {
                 let selected_totp_period = unlocked.selected_item.as_ref().and_then(|item| {
                     match &item.payload.content {
                         basepass_core::ItemContent::Login(login) => {
                             login.totp.as_ref().map(|t| t.period())
                         }
                         _ => None,
                     }
                 });
                 if let Some(period) = selected_totp_period {
                     let now_dur = std::time::SystemTime::now()
                         .duration_since(std::time::UNIX_EPOCH)
                         .unwrap_or_default();
                     let now_secs = now_dur.as_secs();
                     unlocked.totp_now_unix_secs = now_secs;
                     if unlocked.views.poll_live_totp(true, now_secs, period, tx) {
                         changed = true;
                     }
                     // Re-arm to exact next wall-clock second boundary (0% busy-loop).
                     let rem_ms = 1_000_u64.saturating_sub((now_dur.as_millis() % 1_000) as u64).max(50);
                     tx.wake_after_key(
                         crate::views_state::TOTP_WAKE_KEY,
                         std::time::Duration::from_millis(rem_ms),
                     );
                 } else {
                     // Cancels TOTP_WAKE_KEY and returns false -> 0% idle CPU.
                     let _ = unlocked.views.poll_live_totp(false, 0, 0, tx);
                 }
             }
         }
         ```
  4. `crates/basepass-app/src/worker.rs`:
     - Add `WorkerCommand::Views(crate::views_state::ViewsCommand)` and `WorkerEvent::Views(crate::views_state::ViewsEvent)`.
     - Handle `WorkerCommand::Views(cmd)` by awaiting `crate::views_worker::handle_views_command(state.vault.as_ref(), cmd, &inbox).await` and triggering `schedule_refresh` when it returns `true`.
  5. `crates/basepass-app/src/views/sidebar.rs`:
     - Add `NavSection::Sends` (`&icons::raw::SEND`, count `unlocked.views.sends.sends.len()`) and `NavSection::Requests` (`&icons::raw::INBOX`, count `unlocked.views.requests.requests.len()`) under a `"Sharing"` `SidebarSection`.
  6. `crates/basepass-app/src/views/workspace.rs`:
     - Import `attachments`, `requests`, `sends` as needed and route `NavSection::Sends` and `NavSection::Requests` in both `main_pane` and `detail_el` (with B4).

---

### B6 — `basepass-app` wiring for `W3-DESKTOP` (Seam W3-S4)

- **Locations:**
  - `crates/basepass-app/src/lib.rs`
  - `crates/basepass-app/src/main.rs`
  - `crates/basepass-app/src/state.rs`
  - `crates/basepass-app/src/worker.rs`
  - `crates/basepass-app/src/views/workspace.rs`
- **Why:**
  - `desktop_state.rs`, `desktop/{mod,security,tray,shortcuts,quick_access,ipc_server,ctap_prompt}.rs`, `views/lock_screen.rs:198-200` (already calling `crate::desktop::ctap_prompt::dialog_view`), and `tests/desktop_headless.rs` require module declarations, `AppState.desktop: DesktopState`, worker commands/events, overlay mounting, and live-mode shell/tray startup.
- **Exact Fix:**
  1. `crates/basepass-app/src/lib.rs`:
     - Add `pub mod desktop;` and `pub mod desktop_state;`.
     - In `on_key_capture`: keep `Cmd/Ctrl+L` vault lock first (so locking works even over open modals), then call `if crate::desktop::handle_capture_key(state, ev, tx) { return true; }` before `views_state::dismiss_open_overlay` / `seat_modal` / `detail_draft`.
     - In `build_app`: call `crate::desktop::configure_app_desktop_shell(app)` to attach native `Chrome` menus, `on_close_request`, and global shortcuts.
  2. `crates/basepass-app/src/state.rs`:
     - Add `pub desktop: crate::desktop_state::DesktopState` to `AppState` (initialize via `DesktopState::default()` in `new_locked` and `new_unlocked`).
     - In `AppState::lock(tx)`: call `self.desktop.on_vault_locked(tx)` before `tx.clear_secret_clipboard()`.
     - In `AppState::handle_power_event(event, tx)`: gate locking on `self.desktop.security.should_lock_on_power(event)`.
     - In `AppState::copy_secret_value(label, value, tx)`: route through `crate::desktop::security::copy_secret_with_countdown(self, label, value, SECRET_CLIPBOARD_CLEAR_SECS, tx)` (verified: neither `app_headless.rs` nor `views_headless.rs` asserts `unlocked.toast_message` after `copy_secret_value`).
     - In `AppState::trigger_passkey_unlock(tx)`: when `self.worker.is_some()`, set `locked.error_message = None; locked.unlocking = true;` and send `WorkerCommand::UnlockPasskeyPrf { rp_id: crate::desktop::ctap_prompt::BASEPASS_UNLOCK_RP_ID.to_owned() }`.
     - In `AppState::poll(now, tx)`: capture `let prev_clock = self.clock; self.clock = now;` and run `if crate::desktop::security::poll_auto_lock_and_clipboard(self, prev_clock, now, tx) { changed = true; }`.
     - In `AppState::apply_worker_event`: add `WorkerEvent::Desktop(ev) => crate::desktop::apply_desktop_event(self, ev, now, tx)`.
     - Include `crate::desktop_state::DESKTOP_SCENES` in `state::SCENES`.
  3. `crates/basepass-app/src/worker.rs`:
     - Add `WorkerCommand::Desktop(crate::desktop_state::DesktopCommand)`, `WorkerCommand::UnlockPasskeyPrf { rp_id: String }`, and `WorkerEvent::Desktop(crate::desktop_state::DesktopEvent)`.
     - Store `vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>`, `ipc_approvals: Arc<IpcApprovalBridge>`, `ipc_server: Option<IpcServerHandle>`, and `ctap_bridge: Arc<CtapPromptBridge>` in `WorkerState`. Keep `vault_slot` synchronized on `OpenVault` and `Shutdown`; call `ipc_approvals.cancel_all()` on `Lock` and `Shutdown`; call `ctap_bridge.cancel_all()` on `Shutdown`.
     - **Important:** Spawn `UnlockPasskeyPrf` in its own `tokio::spawn` task — do **not** `.await` it inline inside `run_worker_loop`, or the worker loop will deadlock waiting for `DesktopCommand::SubmitCtapPin` / `SelectCtapAccount` / `CancelCtapPrompt`! On `Ok(())`, trigger vault snapshot refresh and emit `WorkerEvent::Unlocked`; on `Err(msg)`, emit `WorkerEvent::UnlockRejected { message: msg, rate_limited: false }`.
  4. `crates/basepass-app/src/views/workspace.rs`:
     - Call `crate::desktop::mount_workspace_overlays(state, unlocked, k, ext, layer);` immediately before returning `SplitView::new(...)`.
  5. `crates/basepass-app/src/main.rs`:
     - In the live (`!rune::is_headless()`) branch: dispatch `WorkerCommand::Desktop(DesktopCommand::StartIpcServer)`, spawn `DesktopTrayHandle::spawn(state.inbox.clone(), false, DEFAULT_QUICK_ACCESS_SHORTCUT, DEFAULT_LOCK_SHORTCUT)`, record `state.desktop.tray_host_shown = tray.host_shown()`, keep `_tray` alive across `build_app(state).keep_running().run()`. Keep `.keep_running()` in `main.rs` (not inside `build_app`) so headless tests using `build_app` are unaffected.

---

### B7 — `basepass-ipc` lacks a dedicated agent-disclosure approval op; `IpcOwnerApprover` (`W3-MCP`) and `desktop/ipc_server.rs` (`W3-DESKTOP`) disagree on fail-closed approval context & least-privilege payload

- **Locations:**
  - `crates/basepass-ipc/src/messages.rs`
  - `crates/basepass-mcp/src/approval.rs:369-433`
  - `crates/basepass-app/src/desktop/ipc_server.rs:650-758`
  - `crates/basepass-app/src/desktop_state.rs` (`IpcApprovalPrompt`)
- **Why (Critical Security & Contract Seam):**
  - `IpcOwnerApprover::request_approval` (`crates/basepass-mcp/src/approval.rs:369-379`) currently piggybacks on generic `IpcRequest::ItemGet { include_secrets: true }` and `IpcRequest::TotpCode`.
  - This creates two concrete security/contract defects:
    1. **Missing cloud-model & agent context on the desktop approval dialog:** Generic `ItemGet` / `TotpCode` carry no `grant_id`, `seat_label`, `field`, `reason`, `is_cloud_model`, or `cloud_warning`. Consequently, `desktop/ipc_server.rs:679-684` renders a generic `"Read decrypted secrets for \"<title>\""` prompt with **zero** warning that an AI agent—potentially backed by a **cloud LLM**—is requesting disclosure of a specific field for a stated reason (violates Contract §5 / BP-48).
    2. **Over-broad secret disclosure over IPC:** `ItemGet { include_secrets: true }` returns the entire `ItemPayload` (password, notes, AND every hidden custom field) to `basepass-mcp` even when the agent requested a single field (e.g., `username` or one custom field), violating least-privilege disclosure.
- **Exact Wire Format & Implementation Fix:**
  1. Add to `crates/basepass-ipc/src/messages.rs` (and re-export from `crates/basepass-ipc/src/lib.rs`):
     ```rust
     /// Single secret field an AI agent seat requests to disclose via owner approval.
     #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
     #[serde(tag = "kind", rename_all = "snake_case")]
     pub enum AgentDisclosureField {
         Username,
         Password,
         Totp,
         ApiSecret,
         SshPublicKey,
         CustomField { label: String },
     }
     ```
     Add to `IpcRequest`:
     ```rust
     /// Request explicit, single-field, fail-closed owner approval for an AI agent seat.
     ApproveAgentDisclosure {
         vault_id: Uuid,
         item_id: Uuid,
         grant_id: String,
         seat_label: String,
         field: AgentDisclosureField,
         reason: String,
         is_cloud_model: bool,
         #[serde(default, skip_serializing_if = "Option::is_none")]
         cloud_warning: Option<String>,
     },
     ```
     Add to `IpcResponse`:
     ```rust
     /// Owner approved single-field agent disclosure; carries ONLY the requested field.
     AgentDisclosureApproved {
         #[serde(with = "crypto_secret_serde::secret_string")]
         value: SecretString,
         /// Remaining validity seconds when `field == AgentDisclosureField::Totp`.
         #[serde(default, skip_serializing_if = "Option::is_none")]
         totp_remaining_secs: Option<u32>,
         /// Period seconds when `field == AgentDisclosureField::Totp`.
         #[serde(default, skip_serializing_if = "Option::is_none")]
         totp_period_secs: Option<u32>,
         /// Single-use disclosure lease TTL in seconds.
         lease_ttl_secs: u64,
     },
     ```
     *(Reuses the existing `crypto_secret_serde::secret_string` helper already in `crates/basepass-ipc/src/messages.rs`.)*
  2. In `crates/basepass-app/src/desktop_state.rs` (`IpcApprovalPrompt`) and `crates/basepass-app/src/desktop/ipc_server.rs`:
     - Add `pub cloud_warning: Option<String>` (and optional `seat_label` / `reason` summary lines) to `IpcApprovalPrompt` so the approval dialog renders a prominent `Callout::danger()` / `Callout::warning()` banner whenever `is_cloud_model == true`.
     - Handle `IpcRequest::ApproveAgentDisclosure { .. }`:
       - Fail closed with `IpcErrorCode::VaultLocked` if vault is closed/locked, `IpcErrorCode::NotFound` if item or requested field does not exist.
       - Present `IpcApprovalPrompt` naming `seat_label`, `grant_id`, `item.metadata.title`, `field`, `reason`, and `cloud_warning`.
       - Timeout (`60s`), Deny, vault lock, or channel close returns `IpcResponse::Error { code: IpcErrorCode::UserDenied | IpcErrorCode::VaultLocked, .. }` with **zero** secret bytes.
       - On Approve, extract **only** the single requested `AgentDisclosureField` (or compute TOTP via `totp_secret.code_at(now_unix_secs())`) and return `IpcResponse::AgentDisclosureApproved { value, totp_remaining_secs, totp_period_secs, lease_ttl_secs: 60 }`.
  3. In `crates/basepass-mcp/src/approval.rs`:
     - Replace lines 369–433 so `IpcOwnerApprover::request_approval` sends `IpcRequest::ApproveAgentDisclosure` populated from `DisclosureApprovalRequest` (`grant_id`, `seat_label`, mapped `AgentDisclosureField`, `reason`, `is_cloud_model`, `cloud_warning`) and handles `IpcResponse::AgentDisclosureApproved` directly—removing `ItemGet { include_secrets: true }` and `extract_field_from_ipc_payload` from the agent approval path.
  4. Update exhaustive matches on `IpcRequest` / `IpcResponse` (only `basepass-ipc`, `basepass-app/src/desktop/ipc_server.rs`, `basepass-native-host`, `basepass-cli`, `basepass-mcp`, `basepass-wasm` — check compiler errors after adding the variants).

---

## Seam Mismatches (Non-Blocking for Wave 3 Build, Actionable Follow-Ups)

### S1 — Desktop IPC server paired-client store & server X-Wing identity are ephemeral in-memory (`W3-DESKTOP`)
- **Location:** `crates/basepass-app/src/desktop/ipc_server.rs` (`InMemoryPairedClientStore`, `IpcServerHandle::start`)
- **Issue:** On every desktop app launch, `IpcServerHandle::start` generates a fresh `XWingKeypair::generate()` and starts with an empty `InMemoryPairedClientStore`. Meanwhile, `bp` CLI (`W3-CLI`), `basepass-mcp` (`W3-MCP`), and `basepass-native-host` all persist their paired client credentials + pinned `server_pk` on disk. Every desktop restart breaks existing pairings and forces re-pairing of CLI, MCP, and browser extension.
- **Recommendation:** Persist the desktop IPC server X-Wing identity keypair and `PairedClientRecord` table inside the encrypted vault / platform keystore (`basepass-store` or `basepass-platform`) as the first post-Wave-3 hardening PR.

### S2 — Browser extension topology: `WasmIpcClient` (`W3-WASM`) vs `NativeHostBridge` (`basepass-native-host`)
- **Locations:** `crates/basepass-wasm/src/ipc.rs`, `crates/basepass-native-host/src/bridge.rs`, `crates/basepass-app/src/desktop/ipc_server.rs`
- **Wire compatibility verified:** `WasmIpcClient` and `desktop/ipc_server.rs` are **100% wire-compatible** at the `basepass-ipc` protocol layer—both use `basepass_ipc::{WireFrame, WirePayload, encode_frame, decode_frame, ClientPairing/ServerPairing, ClientHandshake/ServerHandshake, Session, RpcRequestEnvelope, RpcResponseEnvelope}` with identical `PROTOCOL_VERSION = 1`, `KEM_ALG_XWING_V1 = 0x01`, `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`, and 4-byte BE length prefixes.
- **Topology note:** `basepass-native-host`'s `NativeHostBridge` currently terminates the X-Wing session inside the native host binary itself (holding `native-host-pairing.json` and speaking plaintext `NativeRequestEnvelope` JSON over 4-byte LE Native Messaging stdio frames), whereas `basepass-wasm::WasmIpcClient` runs X-Wing end-to-end inside WASM expecting raw `WireFrame` frames. Do **not** double-wrap `WasmIpcClient` through `NativeHostBridge`; document clearly that `NativeHostBridge` is the Wave 2/3 Native Messaging transport while `WasmIpcClient` targets direct-tunnel / future raw-passthrough native-host relay mode.

### S3 — CLI pairing credential file schema & permission hardening drift (`W3-CLI` vs `basepass-native-host` / `basepass-mcp`)
- **Location:** `crates/basepass-cli/src/session.rs:634-735`
- **Issue:** `basepass-native-host` and `basepass-mcp` both persist pairing files using atomic temp-file creation with `OpenOptionsExt::mode(0o600)`, verify `mode & 0o077 == 0` on load, and serialize `v: u16` + `kem_alg_id: u8`. `basepass-cli` uses `version: u8` (`1`), writes the file before calling `set_permissions(0o600)` (brief umask window), and does not verify `mode & 0o077 == 0` on load.
- **Recommendation:** Unify all three IPC clients onto a single `PairedCredentialFile` helper in `basepass-platform::ipc` post-Wave-3.

### S4 — 5 `W3-VIEWS` `Dialog`s omit `.body_padded(true)` (visual polish)
- **Locations:** `crates/basepass-app/src/views/{totp_well,attachments,sends,requests}.rs`
- **Issue:** Rune `Dialog` defaults `body_padded = false`. `W3-DESKTOP`'s dialogs set `.body_padded(true)`, while `totp/qr-modal`, `attachments/preview-modal`, `sends/create-modal`, `sends/qr-modal`, and `requests/create-modal` omit `.body_padded(true)`, which can leave content flush against the modal border.
- **Recommendation:** Add `.body_padded(true)` to those 5 dialogs during snapshot inspection.

### S5 — Pre-existing Wave 2 `lock/recovery-dialog` omits `.content_key(...)`
- **Location:** `crates/basepass-app/src/views/lock_screen.rs:414`
- **Issue:** Every Wave 3 modal sets `.content_key(...)`, but Wave 2's `Dialog::new("lock/recovery-dialog", ...)` omits `.content_key("lock/recovery-dialog")`.
- **Recommendation:** Add `.content_key("lock/recovery-dialog")` to `lock_screen.rs:414` (verified in `rune-headless/src/dialog.rs:191,267` that reusing the dialog key string is safe under `strict_keys(true)` because scrim/layer use `"{k}-scrim"` and `"{k}-layer"`).

### S6 — Wave 4 policy-gated IPC operations in `desktop/ipc_server.rs:759-765`
- **Location:** `crates/basepass-app/src/desktop/ipc_server.rs:759-765`
- **Status:** `ClipboardCopy`, `PasskeyCreate`, `PasskeyGet`, and `SshSign` explicitly return `IpcErrorCode::PermissionDenied` (`"operation requires an explicit desktop policy handler"`). This is honest fail-closed behavior (not a silent stub), expected to be backed by Wave 4 passkey / SSH-agent approval flows.

---

## Manifest & Dependency Audit

1. **Root `Cargo.toml` (`7cb9c50d` pin):**
   - Confirmed `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` is `BaseDatum/privatebase` `origin/main` (1 commit on top of `e8e67b90`: `fix(sqlite-change-capture): author merged counter cells locally`) and ships `evidence-verify`, `privatebase-wasm`, and `privatebase-native` (`fido2 = ["dep:ctap-hid-fido2"]`) with all public APIs unchanged from `e8e67b90`.
   - `basepass-mcp` is **already** included in workspace members via `members = ["crates/*", "xtask"]` (`Cargo.toml:6-9`).
2. **`W3-POLISH` unused dependency removals in `crates/basepass-store/Cargo.toml` vs `W3-SHARE`:**
   - Exhaustively grepped all of `crates/basepass-store/{src,tests}/` (including `src/shared/**`).
   - **All 5 removals proposed by `W3-POLISH` are 100% SAFE:**
     - `blob-chunks` — **0** references (safe to drop from `basepass-store` and optionally root `Cargo.toml`)
     - `device-keys` — **0** references in `basepass-store` (safe to drop from `basepass-store`; **keep** in root `Cargo.toml` — used by `basepass-agent`, `basepass-ffi`, `basepass-platform`)
     - `privatebase-crdt-merge` — **0** references (safe to drop from `basepass-store` and optionally root `Cargo.toml`)
     - `blake3` — **0** references in `basepass-store` (`W3-SHARE` does **not** use `blake3`; keep in root `Cargo.toml`)
     - `secrecy` — **0** references in `basepass-store` (`W3-SHARE` uses `zeroize`, not `secrecy`; keep in root `Cargo.toml`)
   - **Addition required:** `evidence-verify.workspace = true` in `crates/basepass-store/Cargo.toml`.
3. **`W3-WASM` `wasm-bindgen` pin & unused wasm deps:**
   - Upstream `privatebase@7cb9c50d` pins `wasm-bindgen = "=0.2.130"`, `wasm-bindgen-futures = "0.4.80"`, `js-sys = "0.3.107"`, `serde-wasm-bindgen = "0.6.5"`. BasePass root `Cargo.toml` already pins `wasm-bindgen = "=0.2.130"` — **exact match**.
   - Optional lean cleanup in `crates/basepass-wasm/Cargo.toml`: `serde-wasm-bindgen` and `wasm-bindgen-futures` have **0** direct imports in `crates/basepass-wasm/src/` (only `js-sys`, `blake3`, and `subtle` are imported). Dropping those two unused deps trims the wasm build graph.
   - **Why the wasm32 clippy gate MUST be `--lib --no-deps`:**
     - `cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --lib --no-deps -- -D warnings` (and repeat with `--features standalone-sync`).
     - `crates/basepass-wasm/tests/wasm_core_integration.rs` is a native `#[test]` integration suite exercising `basepass_ipc::ServerPairing` directly without `#[wasm_bindgen_test]`; running `--all-targets` on `wasm32-unknown-unknown` fails to link/compile that host test.
     - Omitting `--no-deps` causes `-D warnings` to trip on upstream/transitive crate lints under `wasm32`.
4. **`deny.toml` check:**
   - New Wave 3 direct dependencies (`clap_complete`, `inquire`, `owo-colors`, `arboard`, `axum`, `tokio-util`, `js-sys`, `postcard`, `evidence-verify`, `privatebase-wasm`) all use MIT / Apache-2.0 / BSD / ISC / Unicode-3.0 licenses already permitted in `deny.toml`. Re-run `cargo deny check` after `Cargo.lock` updates (and also once with `--features fido2` if enabling `ctap-hid-fido2`).

---

## Rune Rules Audit (`.agents/skills/rune/SKILL.md`)

| Rule | Status | Verification Details |
| :--- | :--- | :--- |
| **Overlays out of flow** | **PASS** | All 11 Wave 3 overlays (`totp/qr-modal`, `generator/popover`, `attachments/preview-modal`, `sends/create-modal`, `sends/qr-modal`, `requests/create-modal`, `quick-access/overlay`, `desktop/security-dialog`, `desktop/ipc-approval-dialog`, `lock/ctap-dialog`, `desktop/clipboard-toast`) push into `layer: &mut Vec<El>` passed to `rune_kit_core::root(body, layer)`. |
| **`.content_key(...)` on modals** | **PASS (W3)** / **Note (W2)** | All 8 Wave 3 modals set `.content_key(...)`. Wave 2 `lock/recovery-dialog` (`lock_screen.rs:414`) omits it (see **S5**). |
| **No `Fixed`-height clipping** | **PASS** | Every fixed-height Wave 3 `Dialog` sets `.body_scrollable(true)`; `lock/ctap-dialog` and `desktop/ipc-approval-dialog` use `.fit().body_scrollable(true)`. (See **S4** for `.body_padded(true)` polish.) |
| **Zero-idle-CPU live bindings** | **PASS** | `TotpLiveState::progress` uses `Live<f32>` + `Tx::live_only()` + `.live_range_value` / `.live_w_frac`. `poll_live_totp` cancels `TOTP_WAKE_KEY` when idle. `poll_auto_lock_and_clipboard` skips OS idle polling in headless/workerless mode and returns `false` at rest. Zero hover-state booleans; `attachments.rs` reads `FileHandle::reader()` on a background thread. |
| **`Tx::copy_secret` for secrets** | **PASS** | Verified across `totp_well`, `generator`, `sends`, `requests`, `detail`, `quick_access`, and `security`. |
| **Brand tokens / No raw hex / No UI emojis** | **PASS** | 0 raw hex literals / `Color::rgb*` / `Color::hex`, 0 Unicode UI emojis in `crates/basepass-app/src`. Status/urgency indicators pair Lucide icon + text (WCAG 1.4.1). |
| **Rune isolation boundary** | **PASS** | Zero `rune` dependencies outside `basepass-app` and `basepass-theme`. |
| **Upstream Rune `9f5126a` API check** | **PASS** | Every Rune API invoked by `W3-VIEWS` and `W3-DESKTOP` (`Dialog`, `Popover`, `ProgressCircle`, `El::live_range_value`/`live_w_frac`/`modal_tx`/`on_escape`/`focus_return`, `Tx::copy_secret`/`clear_secret_clipboard`/`wake_after_key`/`cancel_wake`/`focus_window`/`quit`/`pick_file`/`live_only`, `Tray*`, `Chrome`, `MenuItem`, `Shortcut`, `ShortcutRecorder`, `SegmentedControl`, `Slider`, `Switch`, `system_idle_time`, `is_headless`, `PowerEvent`, `CloseResponse`) verified present with matching signatures at rev `9f5126a`. |

---

## Post-Quantum & Platform Audit

### Post-Quantum Coverage (Verified)
- **Local IPC pairing & forward-secret sessions (`basepass-ipc`, `W3-DESKTOP`, `W3-CLI`, `W3-WASM`, `W3-MCP`):** `X-Wing` (`X25519 + ML-KEM-768`) + `XChaCha20-Poly1305` + `BLAKE3`.
- **Shared vault key rotation & RBAC (`W3-SHARE`):** `X-Wing` KEM envelopes + `ML-DSA-65` hybrid signatures (`basepass-store/src/shared/rotation.rs`).
- **Sensitive-Data Requests (`W3-VIEWS` / `basepass-store`):** `X-Wing` (`pk_req`/`sk_req`) + `XChaCha20-Poly1305`.
- **Private Base sync, sharing, tenant anchoring & evidence verification (`privatebase@7cb9c50d`, `evidence-verify`):** Hybrid `ML-KEM-768` + `ML-DSA-65` via `evidence_verify::verify_pack_jsonl`.
- **Symmetric / KDF:** `XChaCha20-Poly1305`, `BLAKE3`, `Argon2id`.

### Confirmed Unavoidable-Classical List (External Standards / OS APIs)
1. **WebAuthn / FIDO2 Passkeys & CTAP2 `hmac-secret` PRF (`passkey-authenticator`, `basepass-wasm::passkey`, `privatebase-native/fido2`):** COSE `-7` (ES256 / P-256) and `-8` (EdDSA / Ed25519) mandated by W3C WebAuthn L2/L3 and FIDO2 CTAP2; no shipping hardware keys support PQ COSE algorithms yet.
2. **RFC 6238 / 4226 TOTP (`HMAC-SHA1/SHA256/SHA512`):** Mandated by third-party relying parties (`HMAC-SHA256/512` already provide 128/256-bit post-quantum security; `HMAC-SHA1` required only for legacy sites).
3. **OpenSSH / Git SSH keys (`Ed25519`, `ECDSA`, `RSA`):** External SSH protocol / server compatibility.
4. **OS Hardware Keystores (Apple Secure Enclave P-256, Windows Hello TPM RSA/ECC, Android StrongBox):** Hardware-enforced classical wrappers layered around symmetric/PQ vault root keys (defense-in-depth).
5. **Already Grover-safe symmetric primitives:** BIP-39 256-bit Recovery Kit, CSPRNG password/passphrase generator, and Private Base `#1` symmetric Share Links (256-bit keys -> 128-bit PQ security).

### Platform Matrix
- Linux, macOS, Windows: full desktop + CLI + MCP + optional `fido2` (`ctap-hid-fido2` gated behind opt-in `fido2` feature).
- iOS / Android: `basepass-ffi` (UniFFI) stays 100% Rune-free and picks up `W3-POLISH` Apple keychain sharing + SQ-321 fixes at `7cb9c50d`.
- Browser (`wasm32-unknown-unknown`): `basepass-wasm` stays 100% Rune-free and `std::fs`-free; `#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen(constructor))]` on `WasmIpcClient::new()` verified supported by `wasm-bindgen-macro-support 0.2.130`.

---

## Stub, Panic & Safety Hygiene Audit

- `todo!()` / `unimplemented!()` / `#[ignore]` across all `crates/`: **0 matches**.
- `orchidb` references across all `crates/`: **0 matches**.
- Non-test `.unwrap()` / `.expect()` across `basepass-app/src`, `basepass-mcp/src`, `basepass-wasm/src`, `basepass-cli/src`, `basepass-store/src/shared`: **0 matches**.
- `#![forbid(unsafe_code)]`: verified present on all pure-Rust crates including new `basepass-mcp` and `basepass-wasm`.
- No server component added (`basepass-mcp` is strictly local `stdio` or loopback `127.0.0.1` HTTP with bearer auth).

---

## Safe-to-Ignore Notes

1. **`DesktopSecurityState` `Eq` vs `f64`:** Already fixed by `W3-DESKTOP` in `crates/basepass-app/src/desktop_state.rs:84` (`#[derive(Debug, Clone, PartialEq)]`, omitting `Eq` with an explicit doc comment). No integrator edit needed.
2. **`"CmdOrCtrl"` -> `"mod"` shortcut normalization:** Already implemented by `W3-DESKTOP` in `crates/basepass-app/src/desktop/shortcuts.rs:19-34` (`to_rune_accelerator`), and all default shortcuts (`"mod+shift+space"`, `"mod+shift+l"`, `"mod+comma"`, `"space"`, `"mod+alt+k"`) verified valid against Rune `9f5126a`'s `shortcuts/parse.rs`.
3. **`bp` CLI subcommand dispatch:** Already fully wired in `crates/basepass-cli/src/{main.rs,lib.rs,commands/mod.rs}` (`unlock`, `lock`, `status`, `list`, `get`, `add`, `edit`, `sends`, `requests`, `completions`, `seats`/`agent`, `browser`).
4. **`basepass-mcp` workspace membership:** Already covered by `members = ["crates/*", "xtask"]` in root `Cargo.toml:6-9`.
5. **`WasmIpcClient::new` `cfg_attr` macro compatibility:** Verified in `wasm-bindgen-macro-support-0.2.130/src/parser.rs` that rustc expands `#[cfg_attr]` prior to outer proc-macro attributes and `BindgenAttrs::find` matches `wasm_bindgen::prelude::wasm_bindgen(constructor)`.

---

## Ordered Integrator Checklist

Execute sequentially (one `cargo` build at a time; always pass `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`):

1. **Apply B1 (Manifests):**
   - Bump all Private Base revs in root `Cargo.toml` to `7cb9c50df873b018cdfe46c2f99a5d2838f62b18`, add `evidence-verify` and `privatebase-wasm` (optionally remove `blob-chunks` and `privatebase-crdt-merge`).
   - Update `crates/basepass-store/Cargo.toml`: add `evidence-verify.workspace = true`; remove `blob-chunks`, `device-keys`, `privatebase-crdt-merge`, `blake3`, `secrecy`.
   - Update `crates/basepass-app/Cargo.toml`: add optional `privatebase-native` + opt-in `fido2` feature.
   - Update `crates/basepass-wasm/Cargo.toml`: switch `privatebase-wasm` to `{ workspace = true, optional = true }` (optionally drop unused `serde-wasm-bindgen`, `wasm-bindgen-futures`).
2. **Apply B7 (IPC Agent Disclosure Protocol):**
   - Add `AgentDisclosureField`, `IpcRequest::ApproveAgentDisclosure`, and `IpcResponse::AgentDisclosureApproved` to `crates/basepass-ipc/src/messages.rs` (and re-export in `lib.rs`).
   - Implement `ApproveAgentDisclosure` in `crates/basepass-app/src/desktop/ipc_server.rs` (with cloud-model warning banner on `IpcApprovalPrompt` and single-field extraction).
   - Switch `crates/basepass-mcp/src/approval.rs` (`IpcOwnerApprover`) to send `ApproveAgentDisclosure` and consume `AgentDisclosureApproved`.
3. **Apply B2 (Writer Bug Fix):**
   - Fix `crates/basepass-app/src/desktop/ipc_server.rs:827` (`pk.passkey.user_name.clone()`).
4. **Apply B3 (`basepass-store` Module Wiring):**
   - Add `pub mod shared;` and Seam W3-S1 re-exports to `crates/basepass-store/src/lib.rs`.
5. **Apply B4 + B5 + B6 (`basepass-app` Module, State, Worker, TOTP Clock, Overlay & Scene Wiring):**
   - Wire `views_state`, `views_worker`, `views::{totp_well,generator,attachments,sends,requests}`, `desktop`, `desktop_state` across `lib.rs`, `main.rs`, `state.rs`, `worker.rs`, `views/{mod,sidebar,workspace}.rs`.
   - Include live wall-clock TOTP feeding in `AppState::poll` gated on `self.worker.is_some() && !rune::is_headless()`.
   - Register combined 18 scenes (Wave 2 + `VIEWS_SCENES` + `DESKTOP_SCENES`) in `state::SCENES`.
   - *(Optional polish while touching these files)*: apply **S4** (`.body_padded(true)` on 5 `W3-VIEWS` dialogs) and **S5** (`.content_key("lock/recovery-dialog")` on `lock_screen.rs:414`).
6. **Verify Counter-Merge Forged-Author Fix (`7cb9c50d` Regression Gate):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-store --test store_sync_history
   ```
   *(Previously failed on Wave 2 pin `3e12d067` with `forged author`; must pass cleanly on `7cb9c50df873b018cdfe46c2f99a5d2838f62b18`.)*
7. **Verify Workspace & Feature Gates:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --all-targets
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test --workspace
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --workspace --all-targets -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --lib --no-deps -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --features standalone-sync --lib --no-deps -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-app --features fido2
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
   ```
8. **Verify License / Advisory Policy & Dependency Duplicates:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo deny check
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -d
   ```

---

## Upstream Private Base Asks

### Upstream Ask #1 — `agent-seat`: Cross-Process Seat Persistence (`AgentSeat::open_or_create` / `AgentSeat::open`)

- **Why this must be solved upstream (not in BasePass):**
  - Audited `BaseDatum/privatebase@7cb9c50d`: `crates/agent-seat/src/seat/handle.rs` exposes only `AgentSeat::create(options)`, which unconditionally generates a fresh `SeatIdentity { signing: generate_signing_key()?, wrapping: generate_wrapping_key()? }` on every invocation.
  - `SeatFileKeystore` (`crates/agent-seat/src/seat/keystore.rs`) only wraps/unwraps `LocalDbKey` slots for SQLite databases; there is no public API to serialize/reload `SeatIdentity` (hybrid signing + wrapping keys), `PendingClaim`, `ActiveSeatGrant`, `SeatScopeBinding`, `ReceiptChain`, or `ProposalBook`.
  - Because `SeatShared` and `SeatState` are private to `agent-seat`, BasePass cannot safely implement cross-process persistence (e.g., `bp seat claim` in one process followed by `basepass-mcp` serving that claimed seat in a separate MCP process) without duplicating or breaking `agent-seat`'s cryptographic invariants.
- **Concrete API Ask for `BaseDatum/privatebase` (`crates/agent-seat`):**
  1. Add `AgentSeat::open(options: SeatOptions) -> Result<Self, SeatError>` and `AgentSeat::open_or_create(options: SeatOptions) -> Result<Self, SeatError>` keyed by `options.state_dir` (and `SeatKeystore`).
  2. Persist inside `SeatFileKeystore` (encrypted at rest with XChaCha20-Poly1305 under the keystore root key, `0600` on Unix / user-only ACL on Windows, zeroized on drop):
     - `SeatIdentity` (`HybridSigningKey` + `WrappingKey`)
     - `PendingClaim` / `ActiveSeatGrant` (including expiry, scopes, and revocation state)
     - `SeatScopeBinding` descriptors (re-opening readonly SQLite snapshots on `open()`)
     - `ReceiptChain` head hash & monotonic sequence counter (preventing sequence reset / replay across restarts)
     - `ProposalBook` pending/applied entries
  3. Enforce single-writer lock (`flock` / `LockFileEx`) or atomic rename-on-commit on the seat state file so concurrent `bp` + `basepass-mcp` processes cannot corrupt the receipt chain.

### Resolved at `7cb9c50d` (No Longer Open)
- **CRDT Counter-Merge Authorship (`store_sync_history` `forged author`):** Fixed in `BaseDatum/privatebase` commit `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (`fix(sqlite-change-capture): author merged counter cells locally`). Verified by Integrator Checklist step 6 (`cargo test -p basepass-store --test store_sync_history`).
