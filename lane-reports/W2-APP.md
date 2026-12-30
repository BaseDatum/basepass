<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-APP

**Board task(s):** BP-26 (Rune App Shell, Lock Screen & 3-Pane Vault Workspace), BP-48 (Agent Seats GUI & Unified Audit Trail)
**Contract:** `docs/contracts/wave-2.md`

## 1. Files Written
- `crates/basepass-app/Cargo.toml` — Crate manifest defining `[lib]` (`basepass_app`) and `[[bin]]` (`basepass-app`), pinned lean `rune` + `rune-kit-core` feature set (`extra-widgets`, `markdown`, `menu`, `number-pad`, `shell-layout`, `swipe-row`, `table`), Wave 2 internal crate dependencies, and headless test dev-dependencies (`rune` with `cpu-boot` + `headless`, `rune-headless`, `tempfile`).
- `crates/basepass-app/src/config.rs` — Single crate-level canonical constant `DEFAULT_PRIVATEBASE_PROJECT` embedding BasePass's real production Private Base project coordinates (`app_id = 16b298ce987a15b1100107555f7a8ca2`, public `publishable_key = pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, `region = eu-central`, `environment = production`, `auth_issuer = https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2`, and JWKS URL), plus `PrivateBaseClientConfig` with runtime & env (`BASEPASS_PRIVATEBASE_*` / `PRIVATEBASE_*`) overrides. Strictly client-side; embeds zero secret keys and never calls Private Base control-plane APIs.
- `crates/basepass-app/src/lib.rs` — `#![forbid(unsafe_code)]` library root implementing frozen Seam W2-S6 (`view`, `build_app_spec`, `build_app`, `handle_power_event`), re-exporting `config::{DEFAULT_PRIVATEBASE_PROJECT, PrivateBaseClientConfig, PrivateBaseProjectDefaults}`, capture-phase global shortcuts (`Cmd/Ctrl+L` immediate zeroizing lock, `Cmd/Ctrl+F` search focus, `Escape` modal/edit dismissal), `strict_keys(true)`, `exclude_from_capture(true)`, `on_power`, and JetBrains Mono OpenType `SECRET_FEATURES`.
- `crates/basepass-app/src/main.rs` — `#![forbid(unsafe_code)]` desktop executable calling `basepass_platform::hardening::harden_current_process()`, spawning `VaultWorkerHandle` and opening `personal.db` only when `!rune::is_headless()` (keeping `--scene ... --tree ... --snap ...` runs deterministic and disk-free), and invoking `basepass_app::build_app(state).run()`.
- `crates/basepass-app/src/worker.rs` — Dedicated off-UI-thread Tokio worker (`VaultWorkerHandle`, `WorkerInbox`, `WorkerCommand`, `WorkerEvent`, `UnlockedVaultSnapshot`) bridging `BasePassVault`, `UnlockController`, `RecoveryService`, `BasePassAgentManager`, `WatchtowerEngine`, Private Base `Watch::on_event` (`watch_items_query`), and `subscribe_changes` to the UI via `rune::Waker`. Zero SQLite, filesystem, KDF, or crypto I/O on the UI thread.
- `crates/basepass-app/src/state.rs` — Single owned `AppState` with strict `VaultSession::{Locked(LockedState), Unlocked(Box<ZeroizingVaultState>)}` state machine, explicit `Drop` zeroization + `Weak<()>` `drop_probe()`, precomputed `"list/item/{uuid}"` virtual row keys, damped lock-screen rejection shake (`motion::AUTH_REJECT_SECS = 0.28s`), Recovery Kit onboarding/reset modal state, BP-48 Agent Seats modal (`basepass_agent::cloud_model_warning`) and metadata-only `AuditRow` projection, `SCENES` registry (`lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`, `workspace-seats`, `workspace-audit`), deterministic `demo_vault_state()` / `large_vault_state(n)`, and `poll()` returning `false` at rest.
- `crates/basepass-app/src/views/mod.rs` — Root `views::view` wrapping the UI in `cx.with_kit(&state.theme, ..)`, reading `BasePassExt`, and mounting modal/toast overlays via `rune_kit_core::root(body, layer)`.
- `crates/basepass-app/src/views/lock_screen.rs` — Faience Eclipse lock screen (`"lock/root"`, `"lock/password"`, `"lock/unlock-btn"`, `"lock/biometric-btn"`, `"lock/passkey-btn"`, `"lock/recovery-btn"`), `radial_gradient` corona glow, specular rim card (`El::border_gradient`), damped rejected shake, and Recovery Kit `Dialog` (24-word offline lock reset & 3-word onboarding verification).
- `crates/basepass-app/src/views/sidebar.rs` — `Sidebar` with collapsible `SidebarSection`s and `SidebarRow`s keyed `"sidebar/nav/{slug}"`, `"sidebar/folder/{uuid}"`, `"sidebar/tag/{uuid}"` covering Vault, Categories (all 7 `ItemType`s), Folders, Tags, Agent Seats, and Audit Trail.
- `crates/basepass-app/src/views/workspace.rs` — 3-pane `SplitView` (`"workspace/split"` with `"workspace/sidebar"`, `"workspace/list"`, `"workspace/detail"`), `Toolbar` with search + Watchtower health badge + quick Lock/Grant Seat actions, virtualized 10,000+ row `El::virtual_rows` list with `.min_h(0.0)` on every intermediate flex column, `.truncate().grow(1.0).min_w(0.0)` on text, `.hover_fill`/`.press_fill`, and non-blocking toast overlay.
- `crates/basepass-app/src/views/detail.rs` — Inspector & editor pane featuring Resend-style Secret Wells (`"detail/field/{name}"`, `El::border_gradient`), character-class password syntax coloring (`build_password_spans` via `rune::rich` + `Span` with `ext.secret_alpha`/`secret_digit`/`secret_symbol`/`secret_mono`), hero TOTP well (`"detail/totp"`), multi-line `TextArea` secure notes (`"detail/notes"`, `.return_inserts_newline(true)`), `Tx::copy_secret(..., Duration::from_secs(30))`, offline `estimate_password_strength`, and all 7 `ItemContent` variants.
- `crates/basepass-app/src/views/seats.rs` — BP-48 Agent Seats management panel (`"seats/list"`, `"seats/row/{grant_id}"`, `"seats/grant-modal"`, `"seats/cloud-warning"`), pending `SeatProposalRecord` merge/reject actions, and Grant Agent Seat `Dialog` displaying `basepass_agent::cloud_model_warning(...)` and gating submission on explicit acknowledgment whenever placement/model is remote/hosted/unknown.
- `crates/basepass-app/src/views/audit.rs` — BP-48 unified metadata-only Audit Trail built on `rune_kit_core::Table::new_opt` (`"audit/table"`) combining `BasePassAgentManager::audit_trail` and `VaultStore::list_activity`.
- `crates/basepass-app/tests/app_headless.rs` — `#![forbid(unsafe_code)]` headless Rune test suite (`App::headless_runtime` with `strict_keys(true)`).
- `lane-reports/W2-APP.md` — This lane report.

## 2. Public API Exposed
- Frozen Seam W2-S6 in `crates/basepass-app/src/lib.rs`:
  - `pub mod state;`
  - `pub mod views;`
  - `pub mod worker;`
  - `pub use state::{AppState, LockedState, NavSection, VaultSession, ZeroizingVaultState};`
  - `pub const DEFAULT_WINDOW_SIZE: (f32, f32) = (1180.0, 740.0);`
  - `pub const MIN_WINDOW_SIZE: (f32, f32) = (720.0, 480.0);`
  - `pub fn view(state: &AppState, cx: &mut rune::Cx<AppState>) -> rune::El`
  - `pub fn build_app_spec(initial: AppState) -> rune::AppSpec<AppState>`
  - `pub fn build_app(initial: AppState) -> rune::App<AppState>`
  - `pub fn handle_power_event(state: &mut AppState, event: rune::PowerEvent, tx: &mut rune::Tx)`
- Supporting public APIs:
  - `basepass_app::config::{DEFAULT_PRIVATEBASE_PROJECT, PrivateBaseClientConfig, PrivateBaseProjectDefaults}` (also re-exported at crate root; overridable via `PrivateBaseClientConfig::from_env()` / `from_env_with(...)` and `AppState::with_client_config(...)`)
  - `basepass_app::state::{AuditRow, DetailDraft, RecoveryModalMode, RecoveryOnboardingState, SCENES, SECRET_CLIPBOARD_CLEAR_SECS, SeatExecutionPreset, SeatGrantModalState, ThemeOverride, VaultListEntry, app_kit_theme, app_kit_theme_override, build_app_kit, demo_vault_state, item_type_short_label, large_vault_state}`
  - `basepass_app::worker::{BASEPASS_SERVICE_NAME, UnlockedVaultSnapshot, VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox, biometric_platform_label}`
  - `basepass_app::views::detail::{CONCEALED_MASK, build_password_spans}`
  - `basepass_app::views::workspace::ITEM_ROW_HEIGHT`
  - `basepass_app::views::sidebar::icon_for_item_type`

## 3. Dependencies (with Exact Versions)
All declared in `crates/basepass-app/Cargo.toml` (all platforms; no target-specific overrides needed in `basepass-app`):
- `basepass-agent` (workspace path `crates/basepass-agent` — BP-48 seat management, `cloud_model_warning`, audit trail)
- `basepass-core` (workspace path `crates/basepass-core` — domain models, IDs, TOTP generation, offline strength estimator)
- `basepass-crypto` (workspace path `crates/basepass-crypto` — `SecretString`, `ExposeSecret`, `REDACTED`)
- `basepass-import` (workspace path `crates/basepass-import` — per Seam W2-S6 dependency contract)
- `basepass-ipc` (workspace path `crates/basepass-ipc` — per Seam W2-S6 dependency contract)
- `basepass-platform` (workspace path `crates/basepass-platform` — `UnlockController`, `RecoveryService`, `desktop_adapters`, `harden_current_process`)
- `basepass-store` (workspace path `crates/basepass-store` — `BasePassVault`, `VaultStore`, `VaultOpenOptions`, `VaultProfile`, `ItemChangeEvent`, `ActivityEvent`)
- `basepass-theme` (workspace path `crates/basepass-theme` — `BasePassExt`, `kit_for_env`, `fonts`, `icons`, `motion`)
- `basepass-watchtower` (workspace path `crates/basepass-watchtower` — `WatchtowerEngine`, `WatchtowerConfig`, `WatchtowerSummary`)
- `privatebase` (workspace git `BaseDatum/privatebase` pinned rev `3e12d06799c0dc15796041d88f084756082569e8` — `Options`, `LockConfig`, `BiometricPromptOptions`, `BiometricAvailability`, `BiometricPlatformKind`, `RecoveryKit`, `WatchEvent`, `WatchGuard`)
- `rune` (workspace git `anomalyco/rune` pinned rev `9f5126a8ce8e92dda7b061b36487900e30b3219a` — core GUI runtime, virtual rows, rich text, clipboard `Tx::copy_secret`, `App::strict_keys`, `exclude_from_capture`, `on_power`, `on_key_capture`, `family_features`)
- `rune-kit-core` (workspace git `anomalyco/rune` pinned rev `9f5126a8ce8e92dda7b061b36487900e30b3219a`, features `["extra-widgets", "markdown", "menu", "number-pad", "shell-layout", "swipe-row", "table"]` — `SplitView`, `Sidebar`, `Toolbar`, `Table`, `Dialog`, `TextInput`, `TextArea`, `Field`, `Button`, `IconButton`, `Badge`, `Callout`, `Checkbox`, `Switch`, `Divider`, `PopupBackdrop`, `root`)
- `tokio` (workspace `"1.54.2"` — off-UI-thread worker runtime & channels)
- `uuid` (workspace `"1.29.3"`, features `["v7", "serde"]` — deterministic demo/audit row UUIDs)
- `zeroize` (workspace `"1.9.2"`, features `["derive"]` — explicit memory zeroization support)
- Dev-dependencies:
  - `rune` (workspace git `9f5126a8ce8e92dda7b061b36487900e30b3219a`, extra features `["cpu-boot", "headless"]` — headless runtime & semantic `SnapshotFrame` verification)
  - `rune-headless` (workspace git `9f5126a8ce8e92dda7b061b36487900e30b3219a` — per Seam W2-S6 dev-dependencies)
  - `tempfile = "3.27.0"` (temp directories for worker/vault tests)

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - **Pinned Rune (`~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/`):**
    - `docs/api-index.md`, `docs/kit-api-index.md`, `crates/rune/src/lib.rs` (`is_headless`, re-exports)
    - `crates/rune-host/src/app/{spec.rs,headless.rs,options.rs,options/window_policy.rs,hooks.rs,shell_hooks.rs,config.rs}` (`AppSpec`, `App::with_state`, `strict_keys`, `exclude_from_capture`, `on_power`, `PowerEvent`, `on_key_capture`, `family_features`, `headless_runtime`)
    - `crates/rune-runtime/src/runtime.rs`, `runtime/api/{elements.rs,frame.rs,settings.rs,motion.rs,update.rs}`, `runtime/input/api.rs`, `runtime/paint.rs`, `crates/rune/src/runtime/input/field_menu_selection_tests.rs` (`Runtime::state`, `frame`, `frame_snapshot`, `SnapshotFrame`, `PaintCommand::Text`, `elements`, `find`, `click`, `wheel`, `key`, `update`, `settle_all`, `animating`, `clock`, `key_warnings`, `set_system_dark`, `set_system_increased_contrast`)
    - `crates/rune-el/src/el/{tx.rs,tx/focus.rs,tx/keys.rs,tx/window.rs,tx/commit.rs,scroll.rs,focus.rs,a11y/proxy.rs,virtual_rows/builders.rs,visuals/paint.rs,visuals/interaction.rs,runtime/cx.rs}`, `crates/rune-el/src/clipboard/tx.rs`, `crates/rune-el/src/runtime/elements.rs` (`Tx::{copy_secret, clear_secret_clipboard, wake_after, instant, blur, focus, announce, text_focused}`, `Cx::{is_reduced_motion}`, `ScrollSpec::default`, `El::{virtual_rows, virtual_rows_version, radial_gradient, border_gradient, border_sides, hover_fill, press_fill, a11y_selected, focusable, press_on_return}`, `ElementInfo`)
    - `crates/rune-core/src/{keys.rs,latest.rs}` (`Key::Enter`, `Key::Escape`, `Key::Text`, `KeyEvent`, `Mods`, `Latest`)
    - `crates/rune-edit/src/{lib.rs,document.rs,secret.rs}` (`TextEdit::{new, secure, replace_text, clear, text}`)
    - `crates/rune-text-types/src/span/mod.rs` (`Span::{new, color, weight, start, end}`)
    - `crates/rune-kit-core/src/{lib.rs,shell/{split.rs,sidebar.rs,pane.rs,toolbar.rs},controls/{actions.rs,actions/icon_button.rs,text_input/mod.rs,text_input/input.rs,text_input/area.rs,checkbox.rs,switch.rs,field.rs},overlays/dialog/builder.rs,containers/{badge.rs,callout.rs,table.rs,table/state.rs,table/view/builder.rs},tokens/{kit.rs,theme.rs,metrics/overlays.rs}}` (`SplitView`, `PaneState`, `Sidebar`, `SidebarSection`, `SidebarRow`, `Toolbar`, `Table::new_opt`, `TableColumn`, `Cell`, `Dialog`, `TextInput::{new, secure, large, placeholder, label, width, invalid, leading_icon, clear_button, on_edit_opt, on_change, on_submit, on_action}`, `TextArea::{new, secure, rows, width, label, placeholder, return_inserts_newline, on_edit_opt, on_submit}`, `Field::{new, label, control, error_opt}`, `Button`, `IconButton`, `Badge`, `Divider`, `Callout`, `Checkbox`, `Switch`, `PopupBackdrop::frosted`, `KitCx`, `KitTheme`, `root`)
  - **Pinned Private Base (`git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>`):**
    - `crates/privatebase/src/lib.rs` (`Options`, `WatchGuard`, `LockConfig`, `BiometricPromptOptions`, `BiometricAvailability`, `BiometricPlatformKind`, `RecoveryKit`)
    - `crates/privatebase/src/watch.rs` and `crates/sync-engine/src/live/types.rs` (`Watch::on_event`, `WatchEvent::{Rows, Locked, Failed}`, `WatchFailure { code, message }`)
    - `crates/sync-engine/src/quickstart.rs` (`QuickstartOptions::default`, `QuickstartOptions::platform_key_store`)
    - `crates/device-keys/src/agent_types.rs` (`AgentPlacement::{OnDevice, Hosted { operator_label_hash }}`, `AgentModelDisclosure::{Local, Remote { provider_label_hash }, Unknown}`)
    - `crates/device-keys/src/biometric.rs` (`BiometricProvider`, `BiometricAvailability`, `BiometricPlatformKind`, `BiometricPromptOptions`)
    - `crates/agent-seat/src/{lib.rs,propose.rs}` (`SeatProposalRecord { proposal_id: [u8; 16], share_id, seat_seq, created_at_unix_secs, state, op_results }`)
  - **Wave 1 BasePass crates (read directly in checkout):**
    - `crates/basepass-theme/src/{lib.rs,tokens.rs,fonts.rs,icons.rs}`
    - `crates/basepass-core/src/{ids.rs,totp/mod.rs,strength/mod.rs,item/mod.rs,item/types.rs,item/common.rs}`
    - `crates/basepass-crypto/src/secret.rs`
  - **Wave 2 sibling crates (frozen Seams W2-S1, W2-S2, W2-S4, W2-S9 in `docs/contracts/wave-2.md` §7):**
    - `basepass-store`, `basepass-platform`, `basepass-watchtower`, `basepass-agent` (all called strictly against their frozen Section 7 public signatures).
- **Assumed / unverified:** None for Private Base (`3e12d067`) or pinned Rune / `rune-kit-core` (`9f5126a`). (Sibling Wave 2 crates `basepass-store`, `basepass-platform`, `basepass-watchtower`, and `basepass-agent` are written concurrently in parallel lanes and consumed strictly via frozen Section 7 signatures.)

## 5. Tests Written
- `crates/basepass-app/tests/app_headless.rs` (`#![forbid(unsafe_code)]`, all run with `strict_keys(true)`):
  1. `all_scenes_render_cleanly_in_light_dark_and_increased_contrast` — Exercises all 8 named `SCENES` (`lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`, `workspace-seats`, `workspace-audit`) plus live OS Dark/Light + Increased Contrast transitions (`set_system_dark`, `set_system_increased_contrast`), asserting zero Rune duplicate-key warnings and zero window-edge overflow violations.
  2. `lock_screen_has_contract_keys_and_rejected_shake_settles` — Verifies all 6 required §8.4 lock-screen keys (`"lock/root"`, `"lock/password"`, `"lock/unlock-btn"`, `"lock/biometric-btn"`, `"lock/passkey-btn"`, `"lock/recovery-btn"`), rejected password damped shake (`reject_shake_until` arms then settles to `None`), `poll() == false` at rest, and Recovery Kit dialog open + `Escape` close.
  3. `locking_drops_and_zeroizes_vault_state_and_blanks_secret_views` — Proves password plaintext is absent from `SnapshotFrame` `PaintCommand::Text` while concealed, present only when explicitly revealed, and that both `Cmd/Ctrl+L` and `PowerEvent::{ScreenLocked, WillSleep}` immediately lock, drop/zeroize `ZeroizingVaultState` (`drop_probe.upgrade().is_none()`), and blank all secret views from `PaintCommand::Text`.
  4. `virtualized_10k_vault_bounds_mounted_rows_and_idles_at_zero_cpu` — Loads `large_vault_state(10_000)`, verifies all 4 §8.4 workspace keys (`"workspace/split"`, `"workspace/sidebar"`, `"workspace/list"`, `"workspace/detail"`), confirms mounted `"list/item/"` rows remain bounded (`1..=64` vs `10,000` total) before and after `rt.wheel(..)` scrolling, and proves `poll() == false` + `!rt.animating()` at rest (0% idle CPU).
  5. `detail_secret_wells_and_password_syntax_coloring` — Verifies `build_password_spans` maps Alpha/Digit/Symbol runs to `BasePassExt::{secret_alpha, secret_digit, secret_symbol}`, confirms `"detail/field/password"`, `"detail/totp"`, and `"detail/notes"` mount cleanly, and proves `Key::Enter` inside `"detail/notes"` inserts a newline (`return_inserts_newline(true)`).
  6. `agent_seats_cloud_warning_gates_grant_and_updates_audit_trail` — Verifies `"seats/list"`, `"seats/row/seat-001"`, `"seats/row/seat-002"`, opens `"seats/grant-modal"`, selects `SeatExecutionPreset::RemoteCloud`, proves `"seats/cloud-warning"` displays `CLOUD_MODEL_DISCLOSURE_PREFIX` (`"CLOUD MODEL WARNING:"`), proves submit is blocked until `cloud_warning_acknowledged == true`, grants and revokes the seat, and verifies `"audit/table"` renders the unified audit trail cleanly.
  7. `build_app_spec_configures_fonts_scenes_and_initial_state` — Verifies `build_app_spec(initial)` wires `FONTS`, `FAMILIES`, `SCENES`, `setup`, `poll`, and preserves the provided `AppState`.
  8. `privatebase_project_defaults_and_env_overrides` — Asserts `DEFAULT_PRIVATEBASE_PROJECT` and `PrivateBaseClientConfig::default()` expose BasePass's exact production Private Base coordinates (`16b298ce987a15b1100107555f7a8ca2`, `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, `eu-central`, `production`, issuer & JWKS URL) and verifies `from_env_with` overrides cleanly.

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:** All vault encryption, KDF (`Argon2id`), sync envelopes (`X-Wing` ML-KEM-768 + X25519, `ML-DSA-65 + Ed25519` hybrid signatures), and agent-seat capability proofs are delegated directly to Private Base (`3e12d067`) via `basepass-store`, `basepass-platform`, and `basepass-agent`. Local UI secret hygiene uses `secrecy`/`zeroize` (`SecretString`), volatile-wiped `TextEdit::secure()`, immediate `ZeroizingVaultState` drop on lock/sleep/screen-lock, `App::exclude_from_capture(true)`, `Tx::copy_secret(..., 30s)`, and `Tx::clear_secret_clipboard()` on lock.
- **Still classical (with reasons):**
  - TOTP display in `views/detail.rs` invokes `basepass_core::totp` (`HMAC-SHA1` / `SHA-256` / `SHA-512` per RFC 6238 — mandatory for compatibility with existing authenticator sites; classical symmetric MAC, not quantum-broken at 128-bit security for SHA-256/512 and interoperability-mandated for SHA-1).
  - OpenSSH key detail rendering in `views/detail.rs` displays `SshKeyItem` metadata/public keys (`Ed25519` / legacy SSH formats) for interoperability with existing OpenSSH servers. No asymmetric cryptography is implemented or chosen in `basepass-app`.

## 7. Requests for Unowned Files
1. **Shared Private Base Project Config (owner addendum):** `crates/basepass-app/src/config.rs` now holds the single crate-level constant `DEFAULT_PRIVATEBASE_PROJECT` for BasePass's real production Private Base project (`app_id = 16b298ce987a15b1100107555f7a8ca2`, `publishable_key = pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, `region = eu-central`, `environment = production`, `auth_issuer = https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2`, JWKS at `.../.well-known/jwks.json`), overridable via config/env and strictly client-side. If the integrator later consolidates these public defaults into `basepass-core` (or root `privatebase.json`), `basepass-app/src/config.rs` can re-export that shared constant.
2. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Update pinned Private Base git revision on `privatebase`, `agent-seat`, `sealed-envelope`, `device-keys` (and add `privatebase-native` / `link-core` as needed by other lanes) to `rev = "3e12d06799c0dc15796041d88f084756082569e8"`.
   - Add the four missing internal Wave 2 workspace crates referenced via `.workspace = true` in `crates/basepass-app/Cargo.toml`:
     ```toml
     basepass-store = { path = "crates/basepass-store" }
     basepass-platform = { path = "crates/basepass-platform" }
     basepass-watchtower = { path = "crates/basepass-watchtower" }
     basepass-import = { path = "crates/basepass-import" }
     ```
3. **Integrator verification command (once all Wave 2 lanes are merged and root `Cargo.toml` updated):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-app --test app_headless
   ```
   And visual scene dump checks:
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p basepass-app -- --scene workspace-dark --tree /tmp/bp-ws-dark.json
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p basepass-app -- --scene workspace-10k --tree /tmp/bp-ws-10k.json
   ```
