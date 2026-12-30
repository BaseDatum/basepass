<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 4 Lane Report — `W4-APP-RESPONSIVE` (T23)

## 1. Summary & Owned Files Written

Implemented T23 responsive phone (`LayoutClass::Compact`, `< 640 pt`) and tablet (`LayoutClass::Medium`, `640..1024 pt`) workspace layouts for `basepass-app` over `anomalyco/rune` (`9f5126a`), preserving the desktop 3-pane `SplitView` (`LayoutClass::Expanded`, `>= 1024 pt`) byte-for-byte identically.

### Files Created (Exclusive Owned Paths — Contract §5)
- `crates/basepass-app/src/responsive_state.rs` — Responsive breakpoint constants (`COMPACT_MAX_WIDTH`, `MEDIUM_MAX_WIDTH`, `MOBILE_TOUCH_TARGET_PT`, `PHONE_VIEWPORT_SIZE`, `TABLET_VIEWPORT_SIZE`), `LayoutClass`, `MobilePane`, `MobileTab`, `ResponsiveState` (wrapping `DrawerState`, `SheetState`, `SwipeState<ItemId>`), pure classifiers (`layout_class`, `effective_layout_class`, `adapt_lock_screen_width`), deterministic named headless scenes (`RESPONSIVE_SCENES`), and unit tests.
- `crates/basepass-app/src/views/responsive.rs` — Pure Rune responsive workspace shell (`workspace_shell`), `SwipeRow` mobile item wrapper (`wrap_mobile_swipe_row`) + companion `swipe_context_menu`, phone top bar / collapsible search / bottom navigation tab bar / push-stack detail view with Resend-style Secret Wells & compact TOTP well / bottom Item Actions `Sheet`, tablet 2-pane split with slide-over navigation `Drawer` + edge swipe (`attach_edge_swipe`), safe-area inset handling (`Cx::safe_area()`), and `>= 44 pt` touch targets.
- `crates/basepass-app/tests/responsive_headless.rs` — Headless Rune verification suite covering all 4 named scenes at both target `--size` (`390x844`, `820x1180`) and `DEFAULT_WINDOW_SIZE` (`1180x740`) across Dark/Light/Increased Contrast, `>= 44 pt` touch target + safe-area geometry assertions, push-stack navigation, `Drawer`/`Sheet`/`Escape` dismissal, `SwipeRow` quick actions, tablet 2-pane split (`820x1180` and `640x960` floor), phone lock-screen adaptation + lock zeroization, and 10k-row virtualization with 0% idle CPU at rest.
- `lane-reports/W4-APP-RESPONSIVE.md` — This lane report.

### Files Modified Outside Owned Paths
- **None.** Strictly respected NO-COMPILE and disjoint file ownership rules.

---

## 2. Public API Exposed & Frozen Seam Compliance

Every constant, enum, struct, field, method, and function signature frozen in Contract §6.6 (`Seam W4-S6`) and §9.2 (`RESPONSIVE_SCENES`) is implemented verbatim with **zero divergences**:

- **Constants (`responsive_state.rs`, re-exported from `views::responsive`):**
  - `pub const COMPACT_MAX_WIDTH: f32 = 640.0;`
  - `pub const MEDIUM_MAX_WIDTH: f32 = 1024.0;`
  - `pub const MOBILE_TOUCH_TARGET_PT: f32 = 44.0;`
  - `pub const PHONE_VIEWPORT_SIZE: (f32, f32) = (390.0, 844.0);`
  - `pub const TABLET_VIEWPORT_SIZE: (f32, f32) = (820.0, 1180.0);`
  - `pub const RESPONSIVE_SCENES: &[SceneEntry]` (4 scenes: `responsive-phone-list`, `responsive-phone-detail`, `responsive-phone-drawer`, `responsive-tablet-split`).
- **Types (`responsive_state.rs`, re-exported from `views::responsive`):**
  - `pub enum LayoutClass { Compact, Medium, Expanded }`
  - `pub enum MobilePane { #[default] List, Detail }`
  - `pub enum MobileTab { #[default] Vault, Watchtower, Sharing, Security }`
  - `pub struct ResponsiveState { pub nav_drawer: DrawerState, pub actions_sheet: SheetState, pub swipe_state: SwipeState<ItemId>, pub mobile_pane: MobilePane, pub mobile_tab: MobileTab, pub mobile_search_open: bool, pub forced_class: Option<LayoutClass> }`
- **Methods on `ResponsiveState`:**
  - Frozen: `open_nav_drawer`, `close_nav_drawer`, `open_detail`, `back_to_list`, `dismiss_overlays -> bool`, `reset_on_lock`.
  - Additive helpers: `open_actions_sheet`, `close_actions_sheet`, `on_nav_selected(nav: NavSection)`.
- **Pure Functions (defined in `responsive_state.rs` and `pub use` re-exported from `views::responsive` so both module paths work):**
  - `pub fn layout_class(window_width: f32) -> LayoutClass`
  - `pub fn effective_layout_class(window_width: f32, forced: Option<LayoutClass>) -> LayoutClass`
  - `pub fn adapt_lock_screen_width(window_width: f32, safe_area: [f32; 4]) -> f32`
- **View Functions (`views/responsive.rs`):**
  - `pub fn workspace_shell(state: &AppState, unlocked: &ZeroizingVaultState, cx: &mut Cx<AppState>, k: &Rc<Kit>, ext: &BasePassExt, sidebar_el: El, main_pane: El, detail_el: El, layer: &mut Vec<El>) -> Option<El>`
  - `pub fn wrap_mobile_swipe_row(state: &AppState, item_id: ItemId, is_favorite: bool, row_el: El, cx: &Cx<AppState>, k: &Kit) -> El`
  - Additional constant: `pub const MOBILE_ITEM_ROW_HEIGHT: f32 = 64.0;`
- **Seam Divergences:** None. Note: `#[derive(Debug, Default)]` was placed on `ResponsiveState` (superset of `#[derive(Default)]`) so `AppState`'s `Debug` impl can include `responsive` cleanly; `#[allow(clippy::too_many_arguments)]` was placed on `workspace_shell` to keep the frozen 9-argument signature clean under `cargo clippy -- -D warnings`.

---

## 3. Dependency Asks (for Integrator)

**Zero new Cargo dependencies required for `W4-APP-RESPONSIVE`.**

`crates/basepass-app/Cargo.toml` already enables all needed `rune-kit-core` features:
- `"extra-widgets"` (`Drawer`, `DrawerState`, `Sheet`, `SheetState`, `SheetDesktopPresentation`)
- `"shell-layout"` (`SplitView`, `Sidebar`, `Toolbar`)
- `"swipe-row"` (`SwipeRow`, `SwipeAction`, `SwipeActions`, `SwipeActionTone`, `SwipeState`, `SwipeEvent`, `SwipeSide`, `swipe_context_menu`)
- `"menu"` (companion `Menu` used by `swipe_context_menu`)

---

## 4. Glue / Cross-File Requests (for Integrator)

Per Contract §6.5 & §6.6, please apply the following exact integrator-owned edits in `crates/basepass-app/src/`:

1. **`crates/basepass-app/src/lib.rs`:**
   - Declare module:
     ```rust
     pub mod responsive_state;
     ```
   - Lower `MIN_WINDOW_SIZE` from `(720.0, 480.0)` to `(320.0, 480.0)`:
     ```rust
     pub const MIN_WINDOW_SIZE: (f32, f32) = (320.0, 480.0);
     ```
   - In `on_key_capture`, inside `if ev.key == Key::Escape { ... }`, call `dismiss_overlays()` before falling through:
     ```rust
     if state.responsive.dismiss_overlays() {
         return true;
     }
     ```

2. **`crates/basepass-app/src/state.rs`:**
   - Ensure W4-S5 `NavSection` variants (`Watchtower`, `SharedVaults`, `ImportExport`, `Passkeys`) are present on `NavSection` (referenced by `MobileTab::default_nav` and `MobileTab::for_nav`).
   - Add field to `AppState`:
     ```rust
     pub responsive: crate::responsive_state::ResponsiveState,
     ```
     Initialize with `responsive: crate::responsive_state::ResponsiveState::default()` in both `AppState::new_locked` and `AppState::new_unlocked`.
   - In `AppState::lock(&mut self, tx: &mut Tx)`:
     ```rust
     self.responsive.reset_on_lock();
     ```
   - In `AppState::select_nav(&mut self, nav: NavSection)`:
     ```rust
     self.responsive.on_nav_selected(nav);
     ```
     *(Ensures selecting a `SidebarRow` inside the slide-over `Drawer` automatically closes the drawer, synchronizes `mobile_tab`, and returns to `MobilePane::List`.)*
   - Append all 4 responsive scenes to `pub const SCENES: &[SceneEntry]`:
     ```rust
     (
         "responsive-phone-list",
         crate::responsive_state::scene_responsive_phone_list,
     ),
     (
         "responsive-phone-detail",
         crate::responsive_state::scene_responsive_phone_detail,
     ),
     (
         "responsive-phone-drawer",
         crate::responsive_state::scene_responsive_phone_drawer,
     ),
     (
         "responsive-tablet-split",
         crate::responsive_state::scene_responsive_tablet_split,
     ),
     ```

3. **`crates/basepass-app/src/views/mod.rs`:**
   - Declare module:
     ```rust
     pub mod responsive;
     ```

4. **`crates/basepass-app/src/views/workspace.rs`:**
   - After mounting the toast overlay and `crate::desktop::mount_workspace_overlays(state, unlocked, k, ext, layer);` and immediately before returning `SplitView::new(main_pane)...`:
     ```rust
     if let Some(el) = crate::views::responsive::workspace_shell(
         state, unlocked, cx, k, ext, sidebar_el, main_pane, detail_el, layer,
     ) {
         return el;
     }
     ```

5. **`crates/basepass-app/src/views/lock_screen.rs`:**
   - Change `_cx: &mut Cx<AppState>` to `cx: &mut Cx<AppState>`, and on `"lock/card"` replace `.w(420.0)` with:
     ```rust
     .w(crate::views::responsive::adapt_lock_screen_width(
         cx.window_width(),
         cx.safe_area(),
     ))
     ```

---

## 5. Crate APIs Verified vs Assumed

Every external and workspace API used by this lane was **verified directly from source** (zero guessed APIs):

| Crate / Source | Verified APIs | Verification Method |
|---|---|---|
| `rune@9f5126a` (`~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a`) | `Cx::{window_width, window_size, safe_area, is_reduced_motion}`, `El::{min_w, min_h, max_w, max_w_full, pt, pb, pl, pr, border_sides, border_gradient, press_on_return, a11y_selected, virtual_rows, virtual_rows_version}`, `SwipeEdge::Left`, `Runtime::{set_safe_area, elements, find, click, key, frame, settle_all, frame_snapshot, key_warnings, animating}`, `ElementInfo::{key, path, rect, visible, exiting, virtual_extent}` | Direct source inspection (`docs/api-index.md`, `crates/rune/src/lib.rs`, `crates/rune-el/src/runtime/elements.rs`, `crates/rune-runtime/src/runtime/input/api/surfaces.rs`, `crates/rune-runtime/src/runtime/commit/measure/virtuals.rs`) |
| `rune-kit-core@9f5126a` & `rune-headless@9f5126a` | `Drawer` / `DrawerState` / `drawer_key` (`edge`, `width`, `max_fraction`, `padding`, `title`, `label`, `close_button`, `close_label`, `focus_return`, `reduced_motion`, `bind`, `child`, `attach_edge_swipe`, `build`), `Sheet` / `SheetState` / `SheetDesktopPresentation::Sheet`, `SwipeRow` / `SwipeActions` / `SwipeAction` / `SwipeActionTone` / `SwipeState` / `SwipeEvent` / `SwipeSide` / `swipe_context_menu` / `swipe_row::swipe_action_key`, `Divider::vertical`, `Button`, `Badge`, `Field`, `TextInput`, `TextArea` | Direct source inspection (`crates/rune-kit-core/src/{lib.rs,swipe_row.rs,overlays/drawer.rs,overlays/drawer/build.rs,overlays/sheet.rs,shell/sidebar.rs,containers/badge.rs}`, `crates/rune-headless/src/{drawer.rs,sheet.rs,swipe_row.rs}`) |
| `basepass-theme` | `Kit`, `BasePassExt`, `icons::raw::{BOT, CHECK, COPY, ELLIPSIS, EYE, EYE_OFF, FOLDER, INFO, LOCK, PENCIL, SEARCH, SHIELD, SHIELD_CHECK, STAR, TAG, TRASH, TRIANGLE_ALERT, USERS, X}`, `icons::{chevron_left, chevron_right, inbox, render, shield, star}` | Direct source inspection (`crates/basepass-theme/src/{lib.rs,tokens.rs,icons.rs}`) |
| `basepass-app` | `AppState`, `ZeroizingVaultState`, `VaultListEntry`, `NavSection`, `SceneEntry`, `ThemeOverride`, `VaultSession`, `demo_vault_state`, `large_vault_state`, `item_type_short_label`, `views::detail::{CONCEALED_MASK, build_password_spans}`, `views::sidebar::icon_for_item_type`, `views::totp_well::{TOTP_URGENT_SECS, format_totp_code}`, `WorkerCommand::{SaveItem, TrashItem, RestoreItem}` | Direct source inspection (`crates/basepass-app/src/{lib.rs,state.rs,worker.rs,views/{workspace.rs,detail.rs,sidebar.rs,totp_well.rs,lock_screen.rs}}`) |
| `basepass-app` (Wave 4 frozen glue) | `AppState.responsive`, `NavSection::{Watchtower, SharedVaults, ImportExport, Passkeys}` | Verified against frozen Contract §6.5 & §6.6 (to be wired by Integrator) |

---

## 6. Tests Written

### Unit Tests (`crates/basepass-app/src/responsive_state.rs`)
1. `layout_class_thresholds_match_frozen_contract` — Verifies `< 640 -> Compact`, `640..1024 -> Medium`, `>= 1024 -> Expanded`, and non-finite fallback (`NaN`/`INFINITY -> Expanded`).
2. `effective_layout_class_honors_forced_override` — Verifies `forced_class` override precedence over `window_width`.
3. `adapt_lock_screen_width_clamps_for_phones_and_safe_areas` — Verifies desktop `420 pt`, phone `342 pt` (`390 - 48`), landscape notched `254 pt`, `320 pt` minimum (`272 pt`), and `NaN`/negative safe-area sanitization.
4. `responsive_state_overlay_dismiss_priority_and_lock_reset` — Verifies `Escape` dismiss priority (`Sheet > Drawer > swipe context menu > swipe row > search bar`) and full state cleanup on `reset_on_lock()`.
5. `mobile_tab_nav_mapping_is_consistent` — Verifies every `MobileTab` round-trips cleanly through `default_nav()` and `for_nav()`.

### Headless Rune Integration Tests (`crates/basepass-app/tests/responsive_headless.rs`)
1. `all_responsive_scenes_render_cleanly_at_target_and_desktop_sizes` — Renders all 4 `RESPONSIVE_SCENES` at both their target viewport (`390x844` / `820x1180`) AND `DEFAULT_WINDOW_SIZE` (`1180x740`) across Dark, Light, Dark Increased Contrast, and Light Increased Contrast; asserts 0 key warnings, 0 layout overflows, and `!rt.animating()` at rest.
2. `phone_stack_navigation_touch_targets_and_safe_area_insets` — Mounts `390x844` with iOS safe-area insets `[59.0, 0.0, 34.0, 0.0]`; asserts `>= 44 pt` dimensions and safe-area clearance on topbar buttons and bottom tabs; taps item row to push `MobilePane::Detail`; asserts concealed Secret Wells by default, syntax-colored reveal, Item Actions `Sheet` open + `Escape` dismiss, Back button pop to `List`, and bottom tab switching (`Watchtower` <-> `Vault`).
3. `phone_navigation_drawer_open_close_and_escape_dismissal` — Opens slide-over `Drawer` via `responsive/nav-drawer-btn`, asserts sidebar nav mounts with 0 overflow, and verifies `Escape` closes it.
4. `phone_swipe_row_actions_copy_favorite_and_trash` — Exercises `SwipeEvent::Open` on leading (`Copy` -> concealed clipboard countdown with zero plaintext painted) and trailing (`Favorite` toggle + `Trash` soft-delete) trays on `390x844`.
5. `tablet_medium_split_and_drawer_behavior` — Verifies 2-pane split (`responsive/tablet-main` + `responsive/tablet-detail`, no desktop `workspace/split`) at both `820x1180` and the `640x960` lower `Medium` boundary, plus slide-over `Drawer` open and `Escape` close.
6. `lock_screen_adapts_width_on_phone_and_lock_resets_responsive_state` — Verifies phone lock screen renders with `[59.0, 0.0, 34.0, 0.0]` safe areas and 0 overflows, and `Cmd+L` from phone `Detail` + open `Sheet` immediately drops `ZeroizingVaultState` (`drop_probe`), resets responsive overlays/pane, and blanks all secrets.
7. `responsive_phone_10k_vault_bounds_mounted_rows_and_idles_at_zero_cpu` — Mounts `large_vault_state(10_000)` on `390x844`, verifies `virtual_rows` + `SwipeRow` mounts `<= 64` rows with 0 overflows, `poll()` returns `false` at rest, and `!rt.animating()`.

---

## 7. Post-Quantum

This lane implements pure Rune UI layout chrome in `basepass-app` and introduces zero new cryptographic primitives, keeping BasePass's post-quantum vault, IPC, and passkey stack intact:

### PQ / Hybrid Primitives Preserved
- All vault item encryption/storage continues to run off-UI-thread in `basepass-store` / `basepass-crypto` / Private Base (`X-Wing` recipient wrapping, `ML-DSA-65 + Ed25519` composite signatures, 256-bit `XChaCha20-Poly1305` / `AES-256-GCM-SIV` / `BLAKE3` / `Argon2id`).
- Secret display and clipboard hygiene strictly preserve default concealment (`CONCEALED_MASK`), concealed auto-clearing clipboard (`Tx::copy_secret` via `AppState::copy_secret_value`), and immediate `ZeroizingVaultState` drop + responsive overlay reset on lock.

### Still Classical (Approved Exceptions Touched by UI Display)

| Primitive | Where Touched | External Standard / Hardware Reason |
|---|---|---|
| RFC 6238 / 4226 TOTP (`HMAC-SHA1` / `SHA-256` / `SHA-512`) | `views/responsive.rs` (`compact_totp_well` calling `TotpSecret::code_at`) | External authenticator websites mandate RFC 6238/4226 TOTP tokens; underlying TOTP seed remains encrypted at rest inside BasePass's 256-bit/PQ vault hierarchy. |

---

## 8. Open Questions / Risks

1. **Phone-width overflow in non-list feature views (`Watchtower`, `SharedVaults`, `ImportExport`, `Passkeys`, `AgentSeats`, `AuditTrail`, `Sends`, `Requests`):** `W4-APP-RESPONSIVE` renders a phone-native detail & virtualized `SwipeRow` list for all vault item sections (where desktop `detail/header`'s 4-control horizontal row would otherwise exceed 390 pt), and mounts non-list feature views (`main_pane` / `detail_el`) inside `.min_h(0.0)` scrollable slots. If any Wave 3/4 desktop feature view has fixed-width horizontal rows `> 390 pt`, the Integrator should audit those scenes at `390x844` if phone navigation into those tabs is tested visually.
2. **Minimum 320 pt lock-screen badge row:** `adapt_lock_screen_width(320.0, [0.0; 4])` clamps `lock/card` cleanly to `272.0 pt` (zero window overflow), and `390x844` (`342.0 pt` card) fits `lock/vault-meta` (`Personal Vault` + `PQ X-Wing + ML-DSA-65` badge) comfortably; at exact `320 pt` width, `lock_screen.rs`'s `lock/vault-meta` row (integrator-owned) may be slightly tight unless the vault name text has `.truncate().shrink()`.
3. **No-compile lane reminder:** Code has been statically verified against `rune@9f5126a`, `rune-kit-core@9f5126a`, `rune-headless@9f5126a`, `basepass-theme`, and `basepass-app` sources, and `cargo check` / `cargo test` / `cargo clippy` / `cargo fmt --check` / `--snap` visual checks remain for the Integrator Gate (Contract §11).
