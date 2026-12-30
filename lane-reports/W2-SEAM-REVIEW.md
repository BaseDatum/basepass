<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 2 Seam Review (`W2-SEAM-REVIEW`)

Reviewed all 10 Wave 2 writer lanes (`W2-STORE`, `W2-UNLOCK`, `W2-SEATS`, `W2-SENDREQ`, `W2-IMPORT-BW`, `W2-IMPORT-OTHER`, `W2-WATCH`, `W2-APP`, `W2-FFI`, `W2-NATIVEHOST`) against:
- Frozen contract: `docs/contracts/wave-2.md` and `docs/contracts/wave-2-board.md`
- Pinned Private Base `main` at `/Users/sky/Develop/BaseDatum/privatebase` (`3e12d06799c0dc15796041d88f084756082569e8`)
- Pinned Rune checkout at `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a` and `.agents/skills/rune/SKILL.md`
- Local Cargo registry cache (`~/.cargo/registry/src`) and crates.io / docs.rs

---

## Verdict

**BLOCKED — DO NOT INTEGRATE AS-IS (15 blockers: 7 hard compile errors / workspace prerequisites, 5 guaranteed runtime/test failures, 1 mobile target-gating violation, 1 config duplication, 1 high-risk uncached crate API bug).**

Core architecture and Private Base `3e12d067` API bindings are remarkably solid (every Private Base facade, `sync_engine::share::setup`, `link-core`, `encrypted-sqlite`, `privatebase-native`, and `agent-seat` call was verified against source with zero mismatches). All 15 blockers are localized and can be applied mechanically line-by-line below before running `cargo check --workspace`.

---

## Blockers

### B1. Root `Cargo.toml` still on Wave 1 `privatebase` rev & missing Wave 2 workspace dependencies
- **File:** `Cargo.toml:28-40`
- **Problem:** Root `[workspace.dependencies]` still pins `privatebase`/`agent-seat`/`sealed-envelope`/`device-keys` to Wave 1 rev `a829525fa42371256d92f010820d67c9dcf9047a` instead of `3e12d06799c0dc15796041d88f084756082569e8`, lacks `privatebase-native`, `privatebase-crdt-merge`, `sqlite-change-capture`, `link-core`, `blob-chunks`, and `encrypted-sqlite` (required by `crates/basepass-ffi/Cargo.toml:28,41`, omitted from contract §5.1), and lacks internal workspace entries `basepass-store`, `basepass-platform`, `basepass-watchtower`, `basepass-import`, `basepass-native-host`.
- **Fix:** Replace `[workspace]` and `[workspace.dependencies]` with the complete merged block in **Manifest fixes** below.

### B2. `basepass-cli` does not declare or dispatch `agent.rs` / `browser.rs` and lacks their dependencies
- **File:** `crates/basepass-cli/Cargo.toml:21-23`, `crates/basepass-cli/src/main.rs:1-42`
- **Problem:** `crates/basepass-cli/src/agent.rs` and `crates/basepass-cli/src/browser.rs` are not referenced by `main.rs`, `Command` only has `Status`, `main()` is sync (cannot await `agent::run_agent_command`), and `Cargo.toml` lacks 7 dependencies needed by those modules.
- **Fix:**
  1. Update `crates/basepass-cli/Cargo.toml` per **Manifest fixes** below.
  2. In `crates/basepass-cli/src/main.rs`, add `mod agent;` and `mod browser;`, add `Agent(agent::AgentArgs)` and `Browser(browser::BrowserArgs)` variants to `Command`, mark `#[tokio::main] async fn main()`, and dispatch:
     ```rust
     Some(Command::Agent(args)) => {
         if let Err(err) = agent::run_agent_command(args).await {
             eprintln!("basepass: {err}");
             std::process::exit(1);
         }
     }
     Some(Command::Browser(args)) => {
         if let Err(err) = browser::run_browser_command(args) {
             eprintln!("basepass: {err}");
             std::process::exit(1);
         }
     }
     ```

### B3. `uniffi::setup_scaffolding!()` fails to compile under workspace `unsafe_op_in_unsafe_fn = "deny"`
- **File:** `crates/basepass-ffi/src/lib.rs:23-24`
- **Problem:** Root `Cargo.toml:20` sets `unsafe_op_in_unsafe_fn = "deny"`. Verified in `uniffi_macros-0.31.0/src/setup_scaffolding.rs:178-205` and `uniffi_core-0.31.0/src/ffi/rustfuture/mod.rs:128-179`: `uniffi::setup_scaffolding!()` expands 48 `pub unsafe extern "C" fn ffi_basepass_ffi_rust_future_*` shims that call `unsafe fn ::uniffi::ffi::rust_future_*` without an inner `unsafe { ... }` block. Line 23 only allows `unsafe_code`.
- **Fix:** Change `crates/basepass-ffi/src/lib.rs:23` from `#[allow(unsafe_code)]` to `#[allow(unsafe_code, unsafe_op_in_unsafe_fn)]`. (Also verify during `clippy` whether any UniFFI derive modules need `clippy::undocumented_unsafe_blocks` allowed at module level.)

### B4. Compile error: `ItemContent::Login(login)` unboxed in `basepass-agent` test
- **File:** `crates/basepass-agent/tests/seat_lifecycle.rs:81`
- **Problem:** `crates/basepass-core/src/item/types.rs:380` defines `ItemContent::Login(Box<LoginItem>)`, while line 81 passes an unboxed `LoginItem`.
- **Fix:** Change line 81 to `let payload = ItemPayload::new(ItemContent::Login(Box::new(login)));`.

### B5. Compile error: `&Option<String>` passed as `&str` in `basepass-app` detail view
- **File:** `crates/basepass-app/src/views/detail.rs:482-488`
- **Problem:** `plain_well("user-name", "Account", &pk.passkey.user_name, k, ext)` passes `&Option<String>` where `plain_well` expects `&str` (`StoredPasskey::user_name` is `Option<String>` at `crates/basepass-core/src/passkey/stored.rs:171`).
- **Fix:** Replace lines 482-488 with:
  ```rust
  if let Some(user_name) = pk.passkey.user_name.as_deref() {
      stack = stack.child(plain_well("user-name", "Account", user_name, k, ext));
  }
  ```

### B6. Compile error: `demo_vault_state()` called with 0 arguments in 5 tests
- **File:** `crates/basepass-app/tests/app_headless.rs:98, 193, 246, 357, 395`
- **Problem:** `crates/basepass-app/src/state.rs:1904` defines `pub fn demo_vault_state(vault_name: impl Into<String>) -> ZeroizingVaultState`, taking 1 argument.
- **Fix:** Replace all 5 occurrences of `demo_vault_state()` with `demo_vault_state("Personal")`.

### B7. Compile error: non-existent variant `SeatExecutionPreset::RemoteCloud`
- **File:** `crates/basepass-app/tests/app_headless.rs:427`
- **Problem:** `crates/basepass-app/src/state.rs:469` defines `SeatExecutionPreset::RemoteCloudModel`, not `RemoteCloud`.
- **Fix:** Change line 427 to `u.seat_modal.preset = SeatExecutionPreset::RemoteCloudModel;`.

### B8. High-risk compile hazard: `keepass` `Value::Protected` `ExposeSecret` call
- **File:** `crates/basepass-import/src/keepass/mod.rs:1186-1190`
- **Problem:** Calls `secret_string(secret.expose_secret().clone())` using `basepass_crypto::ExposeSecret` (`secrecy 0.10.3`). `keepass-0.18.9` is not in local cache; if `keepass 0.18.9`'s `Value::Protected` wraps a different `secrecy` version or `SecretBox<str>`, this fails to compile. `Value::get(&self)` is already verified on docs.rs and used at lines 997, 1007, 1174, 1179.
- **Fix:** Change lines 1186-1191 to:
  ```rust
  Value::Protected(_) => {
      out.push(CustomField::hidden(
          key.clone(),
          secret_string(val.get().clone()),
      ));
  }
  ```

### B9. Guaranteed test failure: wrong demo password literal in `app_headless.rs`
- **File:** `crates/basepass-app/tests/app_headless.rs:205, 220`
- **Problem:** Test checks for `"G7#kP2!xQ9mL4$vR0O1lI"` / `"G7#kP2!xQ9"`, whereas `crates/basepass-app/src/state.rs:1956` sets the first demo login's password to `"Faience-9482!Obsidian#77"`. Concealed check passes vacuously and line 220 fails.
- **Fix:** Change line 205 to `let demo_secret = "Faience-9482!Obsidian#77";` and line 220 to `revealed_joined.contains("Faience-9482")`.

### B10. Guaranteed test failure & §8.4 key violation: `seats/grant-modal` missing `.content_key(...)`, fixed height clips form
- **File:** `crates/basepass-app/src/views/seats.rs:489, 628-639`
- **Problem:**
  1. `Dialog::new("seats/grant-modal", ...)` without `.content_key("seats/grant-modal")` keys its panel `"seats/grant-modal-dialog"` (verified in `rune-kit-core/src/overlays/dialog/builder.rs:43-48`), violating §8.4 and causing `rt.find("seats/grant-modal")` at `tests/app_headless.rs:418` to fail.
  2. `Dialog` defaults to `DialogHeight::Fixed(368.0)` and `body_scrollable: false` (`builder.rs:20-21`), clipping the ~600 pt grant form; `seats/preset-row` (`line 489`) places 4 buttons in a non-wrapping `row()` inside 540 pt width.
- **Fix:** Add `.flex_wrap()` to `seats/preset-row` (`line 489`), and on `Dialog::new("seats/grant-modal", ...)` (`lines 628-639`) add `.content_key("seats/grant-modal").height(560.0).body_scrollable(true)`. (Also add `.body_scrollable(true)` to `build_recovery_dialog` at `crates/basepass-app/src/views/lock_screen.rs:412-423`.)

### B11. Guaranteed test failure & broken Secure Notes editing: `notes_edit` marked `.secure()` while hidden/pristine
- **File:** `crates/basepass-app/src/state.rs:385, 1362`, `crates/basepass-app/src/views/detail.rs:535, 647`
- **Problem:** `DetailDraft::notes_edit` is constructed via `TextEdit::new("").secure()` (`state.rs:385`) with `revealed = false` and `replace_text(...)` (`state.rs:1362`) leaving it pristine. In Rune (`rune-edit/src/secure.rs:555-566`, `input.rs:302-307`), a hidden multiline secure `TextEdit` renders only `"••••••••••••"` with no reveal toggle and replaces the entire pristine text on first keypress — so `Key::Enter` in `tests/app_headless.rs:368-388` wipes the 2-line demo note to `"\n"` (`1` newline instead of `2`) and fails line 385.
- **Fix:** Change `state.rs:385` from `TextEdit::new("").secure()` to `TextEdit::new("")` (already inside `ZeroizingVaultState`, whose `Drop` wipes and drops all buffers on lock; call `self.detail_draft.notes_edit.clear()` in `ZeroizingVaultState::drop`), and remove `.secure()` on `TextArea` at `views/detail.rs:535, 647` (or set `.read_only(true)` when `!unlocked.detail_draft.editing` if you only want edits in edit mode — note `tests/app_headless.rs:368` clicks `"detail/notes"` in non-editing view, so either keep it editable or toggle edit mode in the test).

### B12. Toast overlay placed in-flow in `rune_kit_core::root` flex row (pushes offscreen / fails overflow check)
- **File:** `crates/basepass-app/src/views/workspace.rs:111-140`
- **Problem:** `rune_kit_core::root(body, layer)` (`rune-headless/src/lib.rs:720`) places `body.w_full().h_full()` and `layer` children in a flex `row`. `workspace/toast-overlay` is a non-absolute `row().w_full().h_full()`, so active toasts (e.g. after grant/revoke in `tests/app_headless.rs:499`) lay out beside `body` at `x >= win_w` instead of floating over it.
- **Fix:** Add `.absolute(0.0, 0.0)` to `workspace/toast-overlay` (`line 113`) — or position only the toast pill itself at bottom-center with `.absolute(...)` so it never intercepts clicks across the window.

### B13. `basepass-app` worker unlocks `&PrivateBase` directly, bypassing `BasePassVault::on_unlocked()`
- **File:** `crates/basepass-app/src/worker.rs:832-847, 887-891, 917-925`, `crates/basepass-store/src/vault.rs:373-407, 507`
- **Problem:** When a vault opens locked, `BasePassVault::build_from_privatebase` skips `initialize_unlocked()`. Calling `UnlockController::unlock_with_password(vault.privatebase(), ...)`, `unlock_with_biometric(vault.privatebase(), ...)`, or `RecoveryService::reset_lock_with_kit(vault.privatebase(), ...)` directly never runs `BasePassVault::on_unlocked()` (`schema::initialize_schema`, secret-column / merge-rule / blob-policy registration, and `vault_id` hydration from `vault_meta`).
- **Fix:** Make `BasePassVault::on_unlocked(&self) -> Result<(), StoreError>` `pub` in `crates/basepass-store/src/vault.rs:507`, and call `vault.on_unlocked()` immediately upon `Ok(_)` in `worker.rs:850`, `worker.rs:892`, and `worker.rs:920`.

### B14. Private Base project defaults duplicated 4 times with conflicting env prefixes and types
- **File:** `crates/basepass-store/src/vault.rs:53-142`, `crates/basepass-ffi/src/config.rs:17-152`, `crates/basepass-agent/src/lib.rs:39-119`, `crates/basepass-app/src/config.rs:11-156`
- **Problem:** Four separate copies define the same production constants with 3 env prefixes (`BASEPASS_PB_*`, `BASEPASS_PRIVATEBASE_*`, `PRIVATEBASE_*`), mismatched `ENVIRONMENT` vs `ENV` names, and conflicting `DEFAULT_PRIVATEBASE_APP_ID` type (`&str` vs `[u8; 16]`).
- **Fix:** Apply the exact consolidation in **Config consolidation** below.

### B15. Mobile target violation: `basepass-platform` pulls `interprocess`/`nix`/`basepass-ipc` unconditionally into iOS/Android FFI
- **File:** `crates/basepass-platform/Cargo.toml:24, 27, 39-41`, `crates/basepass-platform/src/lib.rs:19`
- **Problem:** `basepass-ffi` depends on `basepass-platform`, which unconditionally compiles `interprocess = { version = "2.4.11", features = ["tokio"] }`, `basepass-ipc`, and `nix` on iOS/Android (`cfg(unix)` includes iOS & Android). This violates Global Rule 2 (`docs/contracts/wave-2.md:28`) and inflates the `<25 MiB` mobile autofill extension RSS budget. Additionally, `crates/basepass-platform/src/ipc/mod.rs:626` panics if unit tests run on iOS/Android because `default_ipc_endpoint()` returns `Err(UnsupportedPlatform)`.
- **Fix:** Add an opt-out feature in `crates/basepass-platform/Cargo.toml` (`default = ["ipc"]`, `ipc = ["dep:basepass-ipc", "dep:interprocess", "dep:nix"]` with `basepass-ipc`, `interprocess`, and unix `nix` marked `optional = true`), gate `#[cfg(feature = "ipc")] pub mod ipc;` in `crates/basepass-platform/src/lib.rs:19`, and have `crates/basepass-ffi/Cargo.toml:38` depend on `basepass-platform = { workspace = true, default-features = false }`.

---

## Seam mismatches

1. **Contract vs code (`async` mismatch) — `backup::recover_privatebase_backup`:**
   - `docs/contracts/wave-2.md:1279` specifies sync `fn recover_privatebase_backup(...)`, whereas `crates/basepass-import/src/backup/mod.rs:78` defines `pub async fn recover_privatebase_backup(...)`.
   - Verified at `privatebase` `3e12d067` (`crates/privatebase/src/recovery.rs:166,171`): `PrivateBase::recover` and `recover_with` are `pub async fn`. **Keep `async fn` in `backup/mod.rs` and update the contract doc.**
2. **Cross-lane seam (`W2-IMPORT-OTHER` -> `W2-IMPORT-BW`) — nested KeePass folder duplication in `commit_import`:**
   - `crates/basepass-import/src/keepass/mod.rs:470-476, 609` emits `ImportedFolder { name: "Engineering", parent_name: Some("Work") }` and `ImportedItem.folder_name = Some("Engineering")` (leaf only).
   - `crates/basepass-import/src/commit.rs:95-108, 148-153` indexes `bundle.folders` by `"Work/Engineering"` and then looks up `imported.folder_name` (`"Engineering"`) verbatim, creating a duplicate flat `"Engineering"` folder and putting items there.
   - **Fix:** In `keepass/mod.rs:462-477`, store the full `/`-joined path (`"Work/Engineering"`) in both `ImportedFolder.name` and `ImportedItem.folder_name` (matching `bitwarden/json.rs:382-390`).
3. **Cross-lane seam (`W2-APP` -> `W2-AGENT`) — `AppState::client_config` never passed to worker / `BasePassAgentManager`:**
   - `crates/basepass-app/src/main.rs:75` loads `client_config` into `AppState`, but `crates/basepass-app/src/worker.rs:635, 652, 666, 686, 1000` creates `BasePassAgentManager::new(vault)` without `.with_project_config(...)`. Pass `PrivateBaseProjectConfig` in `WorkerCommand::OpenVault` and store it in `WorkerState`.
4. **Cross-lane seam (`W2-APP` -> `W2-AGENT`) — mismatched BLAKE3 domain context for `provider_label_hash`:**
   - `crates/basepass-app/src/state.rs:494-497` hashes with `"basepass.v1.agent.provider-label"` (raw bytes), whereas `crates/basepass-agent/src/disclosure.rs:16, 22-41` exports `provider_label_hash`, `remote_model_disclosure`, and `hosted_placement` using `"BasePass 2026 agent provider label v1"` + `.trim().to_ascii_lowercase()`.
   - **Fix:** Replace `state.rs:494-497` with `basepass_agent::disclosure::{remote_model_disclosure, hosted_placement}`.
5. **Cross-lane seam (`W2-SEATS` -> `W2-STORE`) — `LockConfig::default()` overrides `VaultOpenOptions` lock policy:**
   - `crates/basepass-cli/src/agent.rs:139` and `crates/basepass-agent/tests/seat_lifecycle.rs:53` pass `lock_config: privatebase::LockConfig::default()` (`enabled: false`, `Stop`) instead of `VaultOpenOptions::new(...)` (`WholeDatabase` + `ReceiveAndPark`). Use `VaultOpenOptions::new(vault_name).with_privatebase_options(...)`.
6. **Cross-lane seam (`W2-SEATS`) — `BasePassAgentManager::grant_seat` discards ephemeral keypair:**
   - `crates/basepass-agent/src/manager.rs:133-138` and `crates/basepass-cli/src/agent.rs:223` generate and drop an ephemeral `AgentSeat` because frozen `GrantSeatRequest` omits `seat_public_key`. Invites from `grant_seat()` cannot be claimed by an external `BasePassAgentRuntime`; real MCP pairing must use `grant_seat_for_key(req, seat_pk)` (consider adding optional `--seat-key` to `bp agent grant`).
7. **Cross-lane seam (`W2-FFI` -> `W2-UNLOCK`) — `configure_apple_keychain_sharing` maps code `1000` to `FfiError::Internal` instead of `FfiError::Platform`:**
   - `crates/basepass-ffi/src/keychain.rs:59-73` documents returning `FfiError::Platform`, but `basepass_platform::keychain::configure_apple_keychain_group` returns `UnlockError::PrivateBase { code: 1000, .. }` on invalid format/non-Apple OS, which `crates/basepass-ffi/src/error.rs:113-123` maps to `FfiError::Internal`. Map `configure_apple_keychain_group` errors explicitly to `FfiError::Platform { detail: err.to_string() }` in `keychain.rs:73`.
8. **Store internal logic bugs (`crates/basepass-store/`):**
   - `items.rs:368-370`: `if !item.metadata.tags.is_empty()` prevents clearing all tags via `put_item`. Always call `sync_item_tags_by_name` on updates.
   - `items.rs:184-187, 313-321`: if `unwrap_stored_item_key` fails on update, a fresh `ItemKey` is generated to seal `payload_secret` while `if !is_update` skips updating `wrapped_item_key` — silently corrupting the item. Propagate the unwrap error (`?`) instead of generating a fresh key.
   - `sends/mod.rs:413-416`: if `INSERT INTO sends` fails after `create_vd_stored_link` succeeded, revoke the created link (matching `requests/mod.rs:323-327`).
   - `requests/mod.rs:456`: `pb_sub.received_at_ms.max(now_ms)` overwrites actual arrival time with poll time; use `if pb_sub.received_at_ms > 0 { pb_sub.received_at_ms } else { now_ms }`.
   - `requests/mod.rs:986`: downcast `SyncEngineError::DatabaseLocked` inside `io::Error` to `StoreError::Locked` (matching `attachments.rs:161-167`).
9. **Importer password fidelity (`W2-IMPORT-OTHER`):**
   - `dashlane/mod.rs:411, 686`, `browser_csv/mod.rs:106`, `proton/mod.rs:586`, and `cxf/mod.rs:1221` `.trim()` passwords, silently stripping leading/trailing whitespace. Remove `.trim()` on password fields (only test `.is_empty()`).
10. **Contract typos already fixed cleanly in code (update contract doc only):**
    - `crates/basepass-platform/src/unlock/adapters.rs:143`: `Arc<dyn CtapUserInteraction>` (contract §7 L630 omitted `dyn`, required in Rust 2024).
    - `crates/basepass-platform/src/unlock/adapters.rs:64-85`: manual `fmt::Debug` on `DesktopAdapterBundle` (`BiometricProvider`/`PlatformKeyStore` are not `Debug`).
    - `crates/basepass-agent/src/manager.rs:82-100`: redacted manual `fmt::Debug` on `GrantedSeatInvite` (protects `invite_url`).
    - `docs/contracts/wave-2.md:1635`: invite URL prefix is `privatebase://agent/v1/`, not `pbseat://...`.
11. **App UI/Worker non-compile defects (`crates/basepass-app/`):**
    - `state.rs:629, 777` & `views/detail.rs:316`: `totp_now_unix_secs` stays frozen at `SCENE_UNIX_SECS` (`1_776_000_000`) in live runs; update it in `poll()` / worker when live.
    - `views/detail.rs:297-314`: runs synchronous `zxcvbn` (`estimate_password_strength`) inside `view()` on every commit; cache on `selected_item` change.
    - `views/detail.rs:555-563`: tag key `format!("detail/tag/{tag}")` will panic under `strict_keys(true)` if an item has duplicate tag strings; key as `detail/tag/{idx}/{tag}`.
    - `worker.rs:514-565, 922-960`: single save/trash/restore triggers 3 concurrent `RefreshVault` snapshots (each decrypting up to 200 items + running Watchtower); coalesce refreshes.
    - `state.rs:804, 808`: `&ev.actor_device_id[..ev.actor_device_id.len().min(12)]` slices by byte index; use `.chars().take(12).collect::<String>()`.
    - `state.rs:1158-1175`: `trigger_passkey_unlock` never dispatches a worker command when `self.worker.is_some()`; wire to `UnlockController::unlock_with_passkey_prf` or document as Wave 3.

---

## Config consolidation

### Dependency graph decision
All three consumers of the project config **already depend directly on `basepass-store`**:
- `crates/basepass-agent/Cargo.toml:21` -> `basepass-store.workspace = true`
- `crates/basepass-ffi/Cargo.toml:39` -> `basepass-store.workspace = true`
- `crates/basepass-app/Cargo.toml:32` -> `basepass-store.workspace = true`
- `crates/basepass-store/tests/sendreq_{sends,requests}.rs` -> already import `basepass_store::DEFAULT_PRIVATEBASE_APP_ID`

**Decision:** Keep the **single canonical definition in `basepass-store`**. Do **not** move it down to `basepass-core`.

### Value agreement check across all 4 copies
| Field | Expected canonical value | `store` | `ffi` | `agent` | `app` |
|---|---|---|---|---|---|
| `app_id` | `16b298ce987a15b1100107555f7a8ca2` | match | match | match (hex + `[u8;16]`) | match (hex + `[u8;16]`) |
| `publishable_key` | `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e` | match | match | match | match |
| `region` | `eu-central` | match | match | match | match |
| `environment` | `production` | match | match | *field omitted* | match |
| `auth_issuer` | `https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2` | match | match | match | match |
| `jwks_url` | `https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2/.well-known/jwks.json` | match | match | *field omitted* | match |

All populated values agree 100%.

### Exact edits

1. **`crates/basepass-store/src/vault.rs:52-142` (canonical owner):**
   - Keep `DEFAULT_PRIVATEBASE_APP_ID: &str`, `DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY: &str`, `DEFAULT_PRIVATEBASE_REGION: &str`, `DEFAULT_PRIVATEBASE_ENVIRONMENT: &str`, `DEFAULT_PRIVATEBASE_AUTH_ISSUER: &str`, `DEFAULT_PRIVATEBASE_JWKS_URL: &str`.
   - Add:
     ```rust
     pub const DEFAULT_PRIVATEBASE_APP_ID_BYTES: [u8; 16] = [
         0x16, 0xb2, 0x98, 0xce, 0x98, 0x7a, 0x15, 0xb1,
         0x10, 0x01, 0x07, 0x55, 0x5f, 0x7a, 0x8c, 0xa2,
     ];
     pub const ENV_PRIVATEBASE_APP_ID: &str = "BASEPASS_PRIVATEBASE_APP_ID";
     pub const ENV_PRIVATEBASE_PUBLISHABLE_KEY: &str = "BASEPASS_PRIVATEBASE_PUBLISHABLE_KEY";
     pub const ENV_PRIVATEBASE_REGION: &str = "BASEPASS_PRIVATEBASE_REGION";
     pub const ENV_PRIVATEBASE_ENVIRONMENT: &str = "BASEPASS_PRIVATEBASE_ENVIRONMENT";
     pub const ENV_PRIVATEBASE_AUTH_ISSUER: &str = "BASEPASS_PRIVATEBASE_AUTH_ISSUER";
     pub const ENV_PRIVATEBASE_JWKS_URL: &str = "BASEPASS_PRIVATEBASE_JWKS_URL";
     ```
   - Derive `serde::Serialize, serde::Deserialize` on `PrivateBaseProjectConfig`.
   - Replace `BASEPASS_PB_*` in `PrivateBaseProjectConfig::from_env()` with `from_env_with<F: FnMut(&str) -> Option<String>>(mut lookup: F) -> Self` reading **only** `ENV_PRIVATEBASE_*` (`BASEPASS_PRIVATEBASE_*`):
     - If `BASEPASS_PRIVATEBASE_APP_ID` is overridden and `BASEPASS_PRIVATEBASE_AUTH_ISSUER` is unset, derive `auth_issuer = format!("https://api.privatebase.io/v1/auth/apps/{}", cfg.app_id)` and `jwks_url = format!("{}/.well-known/jwks.json", cfg.auth_issuer)`.
     - If `BASEPASS_PRIVATEBASE_AUTH_ISSUER` is overridden, trim trailing `/`, set `auth_issuer`, and derive `jwks_url` unless `BASEPASS_PRIVATEBASE_JWKS_URL` is also explicitly set.
   - Add `pub fn app_id_bytes(&self) -> Result<[u8; 16], StoreError>` using `hex::decode_to_slice` (keeping `hex = "0.4.3"` in `basepass-store/Cargo.toml` `[dependencies]`).
   - Re-export `DEFAULT_PRIVATEBASE_APP_ID_BYTES` and all 6 `ENV_PRIVATEBASE_*` constants in `crates/basepass-store/src/lib.rs:40-45`.

2. **`crates/basepass-ffi/src/config.rs` (thin UniFFI wrapper over `basepass_store`):**
   - Delete lines 16-50 (duplicate constants) and replace with:
     ```rust
     pub use basepass_store::{
         DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
         DEFAULT_PRIVATEBASE_AUTH_ISSUER, DEFAULT_PRIVATEBASE_ENVIRONMENT,
         DEFAULT_PRIVATEBASE_JWKS_URL, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
         DEFAULT_PRIVATEBASE_REGION, ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_AUTH_ISSUER,
         ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_JWKS_URL,
         ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, PrivateBaseProjectConfig,
     };
     ```
   - Keep `#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)] pub struct FfiClientConfig` as the UniFFI-facing record, implement `From<PrivateBaseProjectConfig> for FfiClientConfig`, and implement `Default` as `Self::from(PrivateBaseProjectConfig::default())`.
   - Implement `resolve_client_config_with` as `FfiClientConfig::from(PrivateBaseProjectConfig::from_env_with(env_lookup))` and `default_client_config()` as `FfiClientConfig::from(PrivateBaseProjectConfig::from_env())`. Keep `resolve_client_config(overrides: Option<FfiClientConfig>)`.

3. **`crates/basepass-agent/src/lib.rs` & `crates/basepass-agent/src/manager.rs`:**
   - Delete lines 38-119 of `crates/basepass-agent/src/lib.rs` and replace with:
     ```rust
     pub use basepass_store::{
         DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
         DEFAULT_PRIVATEBASE_AUTH_ISSUER, DEFAULT_PRIVATEBASE_ENVIRONMENT,
         DEFAULT_PRIVATEBASE_JWKS_URL, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
         DEFAULT_PRIVATEBASE_REGION, ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_AUTH_ISSUER,
         ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_JWKS_URL,
         ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, PrivateBaseProjectConfig,
     };
     pub type BasePassProjectConfig = PrivateBaseProjectConfig;
     ```
   - In `crates/basepass-agent/src/manager.rs:34, 105, 119, 122, 427`: use `PrivateBaseProjectConfig` (or alias `BasePassProjectConfig`) and `config.app_id_bytes()?` (automatically converts `StoreError` -> `AgentError::Store` via `#[from]`).

4. **`crates/basepass-app/src/config.rs`, `src/lib.rs`, `src/state.rs`, `src/main.rs`:**
   - Replace the entire body of `crates/basepass-app/src/config.rs` with re-exports from `basepass_store`:
     ```rust
     pub use basepass_store::{
         DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
         DEFAULT_PRIVATEBASE_AUTH_ISSUER, DEFAULT_PRIVATEBASE_ENVIRONMENT,
         DEFAULT_PRIVATEBASE_JWKS_URL, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
         DEFAULT_PRIVATEBASE_REGION, ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_AUTH_ISSUER,
         ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_JWKS_URL,
         ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, PrivateBaseProjectConfig,
     };
     pub type PrivateBaseClientConfig = PrivateBaseProjectConfig;
     ```
   - Removes `PRIVATEBASE_*` fallback prefix, `BASEPASS_PRIVATEBASE_ENV` alias, `PrivateBaseProjectDefaults`, `DEFAULT_PRIVATEBASE_PROJECT`, and the hand-rolled `parse_hex_16`/`hex_nibble` helper.
   - Update `crates/basepass-app/src/lib.rs:23-25` to re-export `DEFAULT_PRIVATEBASE_APP_ID`, `DEFAULT_PRIVATEBASE_APP_ID_BYTES`, `DEFAULT_PRIVATEBASE_AUTH_ISSUER`, `DEFAULT_PRIVATEBASE_ENVIRONMENT`, `DEFAULT_PRIVATEBASE_JWKS_URL`, `DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`, `DEFAULT_PRIVATEBASE_REGION`, `PrivateBaseClientConfig`, `PrivateBaseProjectConfig`.
   - `crates/basepass-app/src/main.rs:75` and `src/state.rs:37,923,964,987,1005` continue working via `PrivateBaseClientConfig` alias (or switch directly to `PrivateBaseProjectConfig`).

### Every test that must change
1. `crates/basepass-store/src/vault.rs:1079-1096` — keep default assertions and add a `from_env_with` test covering all 6 `BASEPASS_PRIVATEBASE_*` vars, `app_id_bytes()`, and derived `jwks_url`.
2. `crates/basepass-agent/src/lib.rs:188-204` — change `cfg.app_id_hex` -> `cfg.app_id` and `DEFAULT_PRIVATEBASE_APP_ID` -> `DEFAULT_PRIVATEBASE_APP_ID_BYTES`.
3. `crates/basepass-agent/tests/seat_lifecycle.rs:27, 164` — import and assert against `DEFAULT_PRIVATEBASE_APP_ID_BYTES` (since `DEFAULT_PRIVATEBASE_APP_ID` is now `&str`).
4. `crates/basepass-ffi/src/config.rs:159-213` — update `env_and_explicit_overrides_replace_defaults_and_derive_jwks` if `auth_issuer` trailing `/` is normalized by `PrivateBaseProjectConfig::from_env_with` (`"https://staging.example.test/auth"` vs trailing `/`).
5. `crates/basepass-app/tests/app_headless.rs:19-20, 530-577` — replace `DEFAULT_PRIVATEBASE_PROJECT.*` with `DEFAULT_PRIVATEBASE_*` / `DEFAULT_PRIVATEBASE_APP_ID_BYTES`, change `.app_id_hex` -> `.app_id`, replace `"PRIVATEBASE_PUBLISHABLE_KEY"` -> `"BASEPASS_PRIVATEBASE_PUBLISHABLE_KEY"` and `"BASEPASS_PRIVATEBASE_ENV"` -> `"BASEPASS_PRIVATEBASE_ENVIRONMENT"`, and assert `cfg.app_id_bytes().ok() == Some(DEFAULT_PRIVATEBASE_APP_ID_BYTES)`.
6. *Unchanged (verified compatible):* `crates/basepass-store/tests/sendreq_sends.rs:33,58`, `crates/basepass-store/tests/sendreq_requests.rs:35,53`, and `crates/basepass-ffi/tests/ffi_facade.rs:21-25,473-487` continue compiling unchanged.

---

## Duplicates

| Duplicate area | Locations | Winner & consolidation action |
|---|---|---|
| Private Base project config (4 copies) | `store/src/vault.rs`, `ffi/src/config.rs`, `agent/src/lib.rs`, `app/src/config.rs` | **`basepass-store`** wins (see **Config consolidation**). |
| `PasskeyStorage` vault adapter | `crates/basepass-ffi/src/passkey.rs:48-143` (`VaultPasskeyStorageAdapter`) vs `crates/basepass-store/src/vault.rs:855-968` (`VaultPasskeyStorage`) | **`basepass_store::VaultPasskeyStorage`** wins (frozen in W2-S1). Add optional `origin: Option<String>` setter to `VaultPasskeyStorage` and delete `VaultPasskeyStorageAdapter`. |
| Provider label BLAKE3 hash | `crates/basepass-app/src/state.rs:494-497` vs `crates/basepass-agent/src/disclosure.rs:16-41` | **`basepass_agent::disclosure`** wins (`state.rs` uses a different domain string and skips lowercasing — bug!). |
| Apple Group / Keychain suffix constants | `crates/basepass-ffi/src/keychain.rs:22,25` vs `crates/basepass-platform/src/{ipc/mod.rs:38, keychain/mod.rs:18}` | **`basepass-platform`** wins; re-export in `basepass-ffi/src/keychain.rs`. |
| Hardened in-memory ZIP reader | `crates/basepass-import/src/bitwarden/zip.rs` vs `crates/basepass-import/src/onepassword/zip_guard.rs` | Extract one shared `pub(crate) mod zip_guard` in `basepass-import` (keep `bitwarden/zip.rs`'s `is_symlink()` skip + `onepassword/zip_guard.rs`'s streaming `Read::take` cap). |
| Importer utility helpers (in `basepass-import`) | `strip_utf8_bom` (7 copies), `derive_item_id` (6 copies vs `model::new_item_id`), `parse_totp` (6 copies), `decode_base64_flexible` (3 copies), `infer_mime_type` (4 copies), `parse_ssh_key_type` (3 copies), `parse_card_expiry` (3 copies) | Extract `crates/basepass-import/src/util.rs` (`pub(crate)`) owned by `basepass-import`; **`bitwarden/json.rs`** versions win for TOTP/Base64/SSH parsing. |
| Store internal helpers (`W2-STORE` vs `W2-SENDREQ`) | `vault.rs:993` (`new_uuid_v7`) vs `sends/mod.rs:778` (`generate_uuid_v7`); `vault.rs:1001` (`u64_to_i64`) vs `sends/mod.rs:785` (`to_sql_i64`); `activity.rs:103` vs `sends/mod.rs:789` (`local_device_id_string`); `vault.rs:456` (`ensure_unlocked`) vs 11 inline checks in `sends/`+`requests/` | **`crates/basepass-store/src/{vault,activity}.rs`** win (`pub(crate)`). |
| Hex 16-byte ID parsing | `crates/basepass-agent/src/manager.rs:570-578` vs `crates/basepass-agent/src/audit.rs:119-121` vs `crates/basepass-app/src/config.rs:135-156` | Use `hex::decode_to_slice` (`manager::parse_hex_id16` in `agent`; `PrivateBaseProjectConfig::app_id_bytes` in `store`). |
| Private Base error-code mapping | `crates/basepass-ffi/src/error.rs:113-123` (raw ints) vs `crates/basepass-platform/src/unlock/error.rs:69-77` (`privatebase::error_codes::*`) | Replace raw ints in `basepass-ffi/src/error.rs` with `privatebase::error_codes::*`. |
| Wall-clock `now_ms` / `now_secs` helpers | `store/src/vault.rs:1012`, `ffi/src/vault.rs:80`, `agent/src/manager.rs:580` | Low-priority; acceptable per crate, or share `basepass_store::vault::system_now_ms`. |
| CLI test temp dirs | `crates/basepass-cli/src/agent.rs:526` (`TempTestDir`) vs `crates/basepass-cli/src/browser.rs:176` (`TestTempDir`) | Replace both with `tempfile::TempDir` once `tempfile = "3.27.0"` is in `basepass-cli` `[dev-dependencies]`. |

---

## Manifest fixes

### 1. Merged root `Cargo.toml` `[workspace]` and `[workspace.dependencies]` (ready to paste)

All crates under `crates/*` (including new `crates/basepass-watchtower` and `crates/basepass-import`) are already workspace members via `"crates/*"`. Replace lines 4–92 of root `Cargo.toml` with:

```toml
[workspace]
resolver = "3"
members = [
    "crates/*",
    "xtask",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.94"
license = "Apache-2.0 OR MIT"
repository = "https://github.com/BaseDatum/basepass"
homepage = "https://basepass.app"

[workspace.lints.rust]
unsafe_op_in_unsafe_fn = "deny"
unused_must_use = "deny"

[workspace.lints.clippy]
dbg_macro = "deny"
todo = "warn"
undocumented_unsafe_blocks = "deny"

[workspace.dependencies]
# Internal BasePass workspace crates
basepass-core = { path = "crates/basepass-core" }
basepass-crypto = { path = "crates/basepass-crypto" }
basepass-ipc = { path = "crates/basepass-ipc" }
basepass-theme = { path = "crates/basepass-theme" }
basepass-store = { path = "crates/basepass-store" }
basepass-platform = { path = "crates/basepass-platform" }
basepass-watchtower = { path = "crates/basepass-watchtower" }
basepass-import = { path = "crates/basepass-import" }
basepass-agent = { path = "crates/basepass-agent" }
basepass-native-host = { path = "crates/basepass-native-host" }

# Pinned Private Base crates (single exact rev from BaseDatum/privatebase main)
privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
privatebase-crdt-merge = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
blob-chunks = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
encrypted-sqlite = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8", default-features = false }

# Pinned Rune GUI crate (single exact rev from anomalyco/rune dev HEAD)
rune = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a", default-features = false, features = [
    "full-runtime",
    "accessibility",
    "a11y-tree",
    "css-grid",
    "dbus",
    "desktop-shell",
    "direct-vulkan",
    "dx12-backend",
    "icons",
    "json",
    "metal-backend",
    "partial-damage",
    "retained-paint",
    "text-edit",
    "text-full",
    "text-selection",
    "virtual-list",
    "woff2",
    "x11",
] }
rune-kit-core = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a", default-features = false }
rune-headless = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a" }

# MCP stack (exact version match with Private Base's agent-seat)
rmcp = { version = "=3.17.0", default-features = false, features = ["server", "transport-io", "transport-streamable-http-server"] }

# Core / serialization / CLI / async (aligned with Private Base versions)
base64 = "0.23.1"
clap = { version = "4.6.10", features = ["derive"] }
getrandom = "0.4.4"
proptest = { version = "1.12.0", default-features = false, features = ["std", "bit-set"] }
secrecy = { version = "0.10.3", features = ["serde"] }
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
subtle = "2.6.1"
thiserror = "2.0.21"
tokio = { version = "1.54.2", features = ["rt-multi-thread", "macros", "net", "sync", "time", "io-util", "fs", "signal"] }
uuid = { version = "1.29.3", features = ["v7", "serde"] }
zeroize = { version = "1.9.2", features = ["derive"] }

# Audited cryptographic primitives (aligned with Private Base versions)
blake3 = { version = "1.8.9", features = ["zeroize"] }
chacha20poly1305 = { version = "0.11.0", features = ["zeroize"] }
x-wing = { version = "0.1.1", features = ["zeroize"] }

# Mobile FFI & browser WASM bindings (aligned with Private Base versions)
uniffi = { version = "0.31.0", features = ["tokio"] }
wasm-bindgen = "=0.2.130"
```

### 2. Per-crate `Cargo.toml` edits
- **`crates/basepass-cli/Cargo.toml`:** Add under `[dependencies]`:
  ```toml
  basepass-agent.workspace = true
  basepass-core.workspace = true
  basepass-crypto.workspace = true
  basepass-native-host.workspace = true
  basepass-store.workspace = true
  privatebase.workspace = true
  tokio.workspace = true
  ```
  And add `[dev-dependencies] tempfile = "3.27.0"`.
- **`crates/basepass-platform/Cargo.toml` (B15):** Gate IPC stack behind default feature `ipc` so `basepass-ffi` excludes it on iOS/Android:
  ```toml
  [features]
  default = ["ipc"]
  ipc = ["dep:basepass-ipc", "dep:interprocess", "dep:nix"]
  fido2 = ["privatebase-native/fido2"]
  ```
  Mark `basepass-ipc = { workspace = true, optional = true }`, `interprocess = { version = "2.4.11", features = ["tokio"], optional = true }`, and under `[target.'cfg(unix)'.dependencies]` mark `nix = { version = "0.32.0", features = ["socket", "user"], optional = true }`.
- **`crates/basepass-ffi/Cargo.toml` (B15):** Change line 38 to `basepass-platform = { workspace = true, default-features = false }`.
- **`crates/basepass-import/Cargo.toml`:** Switch line 20 from `basepass-store = { path = "../basepass-store" }` to `basepass-store.workspace = true`. *(Note: if integrating offline without crates.io access, `zip = "9.9.0"` is cached locally while `zip = "9.10.1"` and `keepass = "0.18.9"` require online fetch.)*
- **`crates/basepass-native-host/Cargo.toml`:** Switch line 29 from `basepass-platform = { path = "../basepass-platform" }` to `basepass-platform.workspace = true`.
- **`crates/basepass-store/Cargo.toml`:** Optional cleanup — `blob-chunks`, `device-keys`, `blake3`, and `secrecy` currently have zero direct references in `basepass-store/src` or `tests` (keep `hex = "0.4.3"` in `[dependencies]` once `PrivateBaseProjectConfig::app_id_bytes` uses it).
- **`crates/basepass-watchtower/Cargo.toml`:** Valid as-is (`dep:rustls` with target-specific `optional = true` is supported by Cargo since 1.60; optionally move `subtle` behind `hibp`).
- **`deny.toml`:** Verified all new direct crates' licenses against `deny.toml:17-31`: `keepass 0.18.9` (`MIT`), `zip 9.10.1` (`MIT`), `csv 1.4.0` (`Unlicense/MIT` -> satisfies `MIT`), `interprocess 2.4.11` (`0BSD OR Apache-2.0` -> satisfies `Apache-2.0`), `uniffi 0.31.0` (`MPL-2.0` -> allowed), `jni 0.21.1` (`MIT/Apache-2.0`), `reqwest 0.13.5` / `rustls 0.23.49` / `sha1 0.11.0` / `argon2 0.6.0` / `pbkdf2 0.13.0` / `hkdf 0.13.0` / `hmac 0.13.0` / `sha2 0.11.3` / `aes 0.9.4` / `cbc 0.2.1` / `hex 0.4.3` / `libc 0.2.192` / `dirs 7.0.0` / `nix 0.32.0` / `windows-sys 0.61.2` / `widestring 1.2.1` (`MIT`/`Apache-2.0`/`ISC`). Run `cargo deny check licenses` after fetching `keepass 0.18.9` and `zip 9.10.1` to confirm their transitive trees.

---

## Post-quantum gaps

**No unjustified classical-only primitives introduced in Wave 2.** All BasePass-controlled key wrapping, signing, TLS, and symmetric primitives comply with §3.1:
- **Native host / browser pairing (`W2-NATIVEHOST`):** Uses Wave 1 `basepass-ipc` **X-Wing** (`KEM_ALG_XWING_V1 = 0x01`) + **XChaCha20-Poly1305** + **BLAKE3** (overrides BP-37 board brief's classical X25519 mention per §3.1).
- **Vault, Sends, Requests, Agent Seats (`W2-STORE`, `W2-SENDREQ`, `W2-SEATS`, `W2-UNLOCK`):** Use **X-Wing** (`0x647a` HPKE), **ML-DSA-65 + Ed25519** composite signatures (RFC 10073), 256-bit `XChaCha20-Poly1305` / `AES-256-GCM-SIV`, `BLAKE3`, and `Argon2id`.
- **HIBP HTTPS (`W2-WATCH`):** Uses `reqwest 0.13.5` + `rustls 0.23.49` (`aws_lc_rs` + `prefer-post-quantum`, `X25519MLKEM768` first, zero OpenSSL).
- **Website passkeys (`W2-FFI`, `W2-STORE`, `W2-IMPORT-*`):** Default to FIPS 204 `ML_DSA_65 (-49)` / `ML_DSA_44 (-48)` via `basepass-core`'s `pq-passkeys`.

**Classical primitives present (all within §3.2 approved exceptions or upstream Private Base wire protocol):**
1. **SHA-1 k-anonymity 5-char prefix** (`sha1 0.11.0`, confined strictly to `crates/basepass-watchtower/src/hibp/mod.rs:29`) — external HIBP v3 Range API.
2. **Bitwarden EncString (`AES-256-CBC` + `HMAC-SHA256`, `PBKDF2-SHA256` / `Argon2id`)** (`crates/basepass-import/src/bitwarden/crypto.rs`) — external Bitwarden export compatibility.
3. **KeePass KDB/KDBX v3/v4 (`keepass 0.18.9`) & Proton Pass OpenPGP detection** (`crates/basepass-import/src/{keepass,proton}/mod.rs`) — external export formats.
4. **Classical WebAuthn fallback (`ES256`/`EdDSA`/`Ed25519`/`RS256`), OpenSSH user keys, TOTP `HMAC-SHA1`** (`store`, `ffi`, `import`, `app`) — external RPs/servers.
5. **OS HSMs & CTAP2 FIDO2 (`P-256` Secure Enclave, Windows Hello TPM, Android KeyStore, FIDO2 `hmac-secret`)** (`platform`, `ffi`) — OS hardware APIs.
6. **Private Base `link-core` Ed25519 submit-auth key (`LinkKeys::submit_verifying_key`)** (upstream in `privatebase` `link-core`, not added by BasePass; submission confidentiality is still X-Wing HPKE and manifest signing is ML-DSA-65 + Ed25519).

---

## Platform gaps

1. **`basepass-platform` mobile bloat (B15):** Unconditionally compiles `ipc/` + `interprocess` + `nix` + `basepass-ipc` on iOS and Android (`crates/basepass-platform/Cargo.toml:24,27,39-41`). Fix via default-on `ipc` feature disabled by `basepass-ffi`.
2. **`basepass-app` desktop-only assumptions (OK for Wave 2 desktop scope; gate before Wave 3 mobile/wasm BP-30):**
   - `crates/basepass-app/src/worker.rs:199-203, 703` spawns `std::thread::Builder` + Tokio runtime and calls `basepass_platform::unlock::desktop_adapters` unconditionally.
3. **`basepass-native-host` Windows cleanup gaps (non-blocking):**
   - `crates/basepass-native-host/src/manifest.rs:402-429` (`uninstall_manifests`) deletes JSON files but leaves Windows HKCU registry keys behind.
   - `crates/basepass-native-host/src/bridge.rs:492-504` (`apply_windows_user_only_acl`) ignores `icacls.exe` exit status and passes `%USERNAME%` without `%USERDOMAIN%\`.
4. **Verified clean across Linux, macOS, Windows, iOS, Android, and `wasm32`:**
   - `privatebase-native` (`3e12d067`) strictly gates `security-framework`/`core-foundation` (`macos`), `windows`/`webauthn-*` (`windows`), and `ctap-hid-fido2` (`fido2` on `linux`/`macos`); returns clean fallbacks on iOS/Android.
   - `basepass-platform/src/hardening/mod.rs` properly gates `RLIMIT_CORE`, `PR_SET_DUMPABLE`, `PT_DENY_ATTACH`, `SetErrorMode`, and returns clean no-op notes on iOS/Android.
   - `basepass-ffi/src/android_jni.rs` is gated to `#[cfg(target_os = "android")]` with `not(feature = "no-jni-onload")`.
   - `basepass-watchtower --no-default-features` is `wasm32-unknown-unknown`-clean (`getrandom/wasm_js`, zero OS I/O, zero `SystemTime`, zero threads).
   - `basepass-native-host` gates `dirs`, Unix `0600`, and Windows `reg.exe`/`icacls.exe` cleanly.

---

## Rule violations

- **Owner rule (a) Post-quantum everywhere:** **PASS** (zero unjustified classical-only primitives).
- **Owner rule (b) No server component / no secret keys / no control-plane calls:** **PASS** (zero backend crates, zero secret keys, zero control-plane calls; HIBP is the sole opt-in external HTTP call using 5-char SHA-1 prefixes + `Add-Padding: true`; zero `offline_shares_entitled` calls).
- **Owner rule (c) Linux, macOS, Windows, iOS, Android `cfg` gates:** **1 VIOLATION** — `basepass-platform` pulls desktop `interprocess`/`nix`/`basepass-ipc` unconditionally on iOS/Android (see **B15**).
- **Owner rule (d) `#![forbid(unsafe_code)]`, minimal FFI/JNI unsafe, zero `unwrap()`/`expect()` outside tests:**
  - `#![forbid(unsafe_code)]` present on all pure-Rust crates (`store`, `agent`, `app`, `import`, `watchtower`, `native-host`, `cli`).
  - `#![deny(unsafe_code)]` present on `platform` and `ffi`, with documented `// SAFETY:` comments — **1 VIOLATION**: `crates/basepass-ffi/src/lib.rs:23` misses `unsafe_op_in_unsafe_fn` allow for UniFFI macro expansion (**B3**).
  - Zero `.unwrap()` or `.expect()` outside `#[cfg(test)]` across all 9 Wave 2 crates: **PASS**.
  - Zero `todo!()`, `unimplemented!()`, `#[ignore]`, `orchidb`, raw hex colors in UI, or Unicode UI emojis: **PASS**.
  - SPDX headers present on all Wave 2 `.rs` files: **PASS**.
  - Minor secret hygiene gap: `crates/basepass-import/src/proton/mod.rs:59-83` holds intermediate plaintext `data.json` in plain `Vec<u8>` instead of `Zeroizing<Vec<u8>>`; `crates/basepass-store/src/sends/mod.rs:252` holds transient `payload_json` in plain `String`.
- **Owner rule (e) Complete Bitwarden import (unencrypted JSON/CSV, PBKDF2 & Argon2id encrypted JSON, account-restricted detection, ZIP with attachments, zero disk writes):** **PASS** (verified line-by-line in `crates/basepass-import/src/bitwarden/{crypto,json,csv,zip,time}.rs`).
- **Rune skill rules (`crates/basepass-app`):** **3 VIOLATIONS** — `seats/grant-modal` missing `.content_key` + fixed-height clipping (**B10**), hidden pristine `TextEdit::secure()` breaking `detail/notes` (**B11**), non-absolute `workspace/toast-overlay` in `root` row (**B12**). Layout `.min_h(0.0)` scroll chains, zero hover booleans, zero UI-thread I/O, `poll() == false` at rest, `strict_keys(true)`, and zero phantom Rune APIs all **PASS**.

---

## Unverified claims

### Private Base (`3e12d06799c0dc15796041d88f084756082569e8`) — ALL VERIFIED AGAINST SOURCE
Every Private Base API called across Wave 2 was verified directly in `/Users/sky/Develop/BaseDatum/privatebase` (HEAD = `3e12d06799c0dc15796041d88f084756082569e8`):
- **VERIFIED:** `privatebase` vault facade (`PrivateBase`, `Options`, `LockConfig`, `LockScope`, `LockedSyncMode`, `SecretValue`, `SecretHandle`, `ColumnHistory*`, `KdfProfile`, `Blob*`, `Watch*`, `Recovery*`, `Keychain*`, `share_link*`, `request_link*`, `agents()`)
- **VERIFIED:** `privatebase::sync_engine::share::setup` (`ShareSetupConfig`, `share_setup_config`, `configure_share_setup`), `sync_engine::app_lock::passkey_gate_wire`, `sync_engine::links::*`, `sync_engine::agent::decision::DecisionAttribution`
- **VERIFIED:** `privatebase-crdt-merge` (`crdt_merge::*`), `sqlite-change-capture` (`validate_table_for_sync`, `COLUMN_HISTORY_TABLE`), `link-core` (`LINK_COLLECT_*`, `LINK_FLAG_*`, `CollectManifestV1`, `CollectSubmissionV1`, `seal_*/open_*`), `blob-chunks` (`BlobRef`), `sealed-envelope`, `device-keys` (`agent_types`, `passkey_factor`, `BiometricProvider`, `KeyGate`), `privatebase-native` (`NativeBiometricOptions`, `default_biometric_provider`, `default_platform_key_store`, `ctap::*`), `encrypted-sqlite` (`JNI_OnLoad`, `init_android_keystore*`, `no-jni-onload`), `agent-seat` (`AgentSeat`, `SeatMcpHandler`, `SeatError`, `mcp::*`)
- **Open upstream dependency (by contract §5.3):** `PrivateBaseVdShareLinkBackend` concrete VD-stored share-link calls in `crates/basepass-store/src/sends/backend.rs` remain pending Private Base **SQ-321** (conformance case 220) merging to `privatebase` `main`.

### Third-party crates — Verified vs Unverified
- **VERIFIED from local `~/.cargo/registry/src` source:** `async-trait 0.1.92`, `zxcvbn 3.1.2`, `reqwest 0.13.5`, `rustls 0.23.49`, `sha1 0.11.0`, `csv 1.4.0`, `argon2 0.6.0`, `pbkdf2 0.13.0`, `sha2 0.11.3`, `hmac 0.13.0`, `hkdf 0.13.0`, `aes 0.9.4`, `cbc 0.2.1`, `hex 0.4.3`, `libc 0.2.192`, `dirs 7.0.0`, `jni 0.21.1`, `tempfile 3.27.0`, `passkey-crypto 0.1.2`, `passkey-types 0.6.1`, `url 2.5.9`, `windows-sys 0.61.2`, `interprocess 2.4.11`, `nix 0.32.0`, `widestring 1.2.1`, `uniffi 0.31.0`, `base64 0.23.1`, `blake3 1.8.9`, `uuid 1.29.3`, `getrandom 0.4.4`, `zeroize 1.9.2`, `subtle 2.6.1`, `clap 4.6.10`, `tokio 1.54.2`, `proptest 1.12.0`, plus pinned `rune` / `rune-kit-core` / `rune-headless` (`9f5126a`).
- **VERIFIED on crates.io / docs.rs (NOT cached locally):**
  - `keepass 0.18.9` — version, `MIT` license, `save_kdbx4` feature, `Database`, `DatabaseKey`, `Value::get()` verified on crates.io/docs.rs. **UNVERIFIED from full local source:** remaining detailed `keepass 0.18.9` struct field/method signatures in `crates/basepass-import/src/keepass/mod.rs` and `tests/other_formats_tests.rs:489-548` (`Group`, `Entry`, `Times`, `Attachment`, `Database::new`, `DatabaseKey::with_keyfile`), plus `keepass 0.18.9`'s transitive dependency licenses (`deny.toml`).
  - `zip 9.10.1` — version, `MIT` license, `deflate` feature verified on crates.io; APIs verified against locally cached `zip 9.9.0`. **UNVERIFIED:** exact `9.9.0 -> 9.10.1` patch diff and transitive dependency licenses (expected semver-compatible).
- **UNVERIFIED (by review rule — no builds run):** Actual `rustc`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `cargo check --target wasm32-unknown-unknown`, `uniffi-bindgen` Swift/Kotlin output, mobile cross-compilation (`aarch64-apple-ios`, `aarch64-linux-android`, `x86_64-linux-android`), `<25 MiB` mobile RSS benchmark, and `cargo deny check`.
