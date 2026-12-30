# BasePass Wave 8 Lane Report — `UI-2F` (Responsive Phone/Tablet Shells & iOS Simulator Binary)

## 1. Lane & Base SHA

- **Lane ID:** `UI-2F` (NO-COMPILE writer lane — Wave 8 Phase 2)
- **Base commit SHA:** `7da8970` (`main`; Phase 1 uncommitted changes from `UI-1A` and `UI-1B` preserved untouched)
- **Owned files touched (exact 4 files per Contract §3):**
  1. `crates/basepass-app/src/responsive_state.rs` (modified)
  2. `crates/basepass-app/src/views/responsive.rs` (modified)
  3. `crates/basepass-app/src/bin/basepass-ios-sim.rs` (modified)
  4. `lane-reports/W8-UI-2F.md` (created)
- **Verification mode:** Static audit only (no `cargo` / compiler invocations per NO-COMPILE lane rules). Verified balanced Rust delimiters across all 3 source files, zero raw `#rrggbb` hex literals, zero Unicode UI emojis, zero `todo!()`/`unimplemented!()`/`dbg!()`/`unsafe`, zero invalid Rune APIs, and `<= 100`-char lines.

---

## 2. Seam Items Consumed & Implemented

### 2.1 Consumed from `W8-S1` (`basepass-theme`, implemented by `UI-1A`)

- `basepass_theme::metrics::{ROW_H, TOUCH_TARGET_MIN, AVATAR_SM, AVATAR_LG, LOCK_INPUT_W}`
- `basepass_theme::brand::mark_l(dark: bool, size: f32) -> El`
- `basepass_theme::brand::lockup(k: &Kit, ext: &BasePassExt, mark_size: f32, compact: bool, key: &str) -> El`
- `basepass_theme::BasePassExt` fields: `primary_soft`, `primary_glow`, `surface_well`, `secret_alpha`, `totp_urgent`, `display_h1`, `display_h2`, `phone_title`, `item_title`, `item_subtitle`, `secret_mono`, `totp_hero`, `generator_mono`, `section_label`
- `basepass_theme::fonts::{DISPLAY, FONTS, FAMILIES, MONO_FAMILY, SECRET_FEATURES}`
- `basepass_theme::icons::raw::{SHIELD, SHIELD_CHECK, SPARKLES, SEND, SETTINGS, LOCK, LOCK_OPEN, FOLDER, SEARCH, X, COPY, STAR, TRASH, PENCIL, CHECK, EYE, EYE_OFF, CLOCK, TRIANGLE_ALERT, ELLIPSIS, CHEVRON_LEFT, CHEVRON_RIGHT, REFRESH_CW, INFO}`

### 2.2 Consumed from `W8-S2` (`crates/basepass-app/src/views/components`, implemented by `UI-1B`)

- `crate::views::components::{AvatarSize, monogram_avatar}`:
  `pub fn monogram_avatar(key: impl Into<String>, title: &str, size: AvatarSize, k: &Kit, ext: &BasePassExt) -> El`
- `crate::views::components::{FieldCard, FieldRow, tag_chips_row}`:
  `FieldCard::new(key).title(...).well().gap(...).child(...).build(k, ext) -> El`,
  `FieldRow::new(key, label, value).stacked(true).trailing(...).build(k) -> El`,
  `pub fn tag_chips_row(key: impl Into<String>, tags: &[String], k: &Kit) -> El`
- `crate::views::components::{PillTone, status_pill}`:
  `pub fn status_pill(key: impl Into<String>, label: impl Into<String>, icon_glyph: Option<&'static Icon>, tone: PillTone, k: &Kit, ext: &BasePassExt) -> El`
- `crate::views::components::drag_strip`:
  `pub fn drag_strip(key: impl Into<String>, leading_inset: f32) -> El`

### 2.3 Consumed from Frozen `W8-S3` (`state.rs`, `views/generator.rs`, `views/settings.rs` — integrated by `UI-3`)

- `NavSection::Generator`, `NavSection::Settings`, `NavSection::SharedVault(String)` (plus all 14 existing `NavSection` variants)
- `crate::views::generator::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
- `crate::views::settings::compact_main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`

### 2.4 Implemented / Updated by `UI-2F`

- **`crates/basepass-app/src/responsive_state.rs`:**
  - `pub enum MobileTab { Vault, Generator, Sends, Settings }`
  - `pub const MobileTab::ALL: [Self; 4]`
  - `pub const fn MobileTab::slug(self) -> &'static str`
  - `pub const fn MobileTab::label(self) -> &'static str`
  - `pub const fn MobileTab::default_nav(self) -> NavSection`
  - `pub fn MobileTab::for_nav(nav: &NavSection) -> Self` *(changed from `const fn(NavSection)` to `fn(&NavSection)` because `NavSection::SharedVault(String)` makes `NavSection` non-`Copy`)*
  - `pub ResponsiveState.mobile_kind_filter: Option<basepass_core::ItemType>`
  - `pub fn ResponsiveState::on_nav_selected(&mut self, nav: &NavSection)` *(borrows `&NavSection` and resets `mobile_kind_filter = None`)*
  - `pub fn ResponsiveState::reset_on_lock(&mut self)` *(also resets `mobile_kind_filter = None`)*
  - `pub const RESPONSIVE_SCENES: &[SceneEntry]` (10 entries: preserves indices `0..8` and appends `responsive-phone-generator` and `responsive-phone-settings`)
  - `pub fn scene_responsive_phone_generator(state: &mut AppState)`
  - `pub fn scene_responsive_phone_settings(state: &mut AppState)`
- **`crates/basepass-app/src/views/responsive.rs`:**
  - Preserved all public & crate-internal signatures: `MOBILE_ITEM_ROW_HEIGHT`, `workspace_shell(...)`, `wrap_mobile_swipe_row(...)`, `compact_inspector_button(...)`, `compact_button(...)`, `compact_icon_button(...)`, `compact_switch_row(...)`, and all `pub use crate::responsive_state::*` re-exports.
- **`crates/basepass-app/src/bin/basepass-ios-sim.rs`:**
  - Standalone `aarch64-apple-ios-sim` binary depending strictly on `basepass-theme`, `rune`, and `rune_kit_core` (zero `basepass_app` or desktop-only crate imports).

---

## 3. Rune Guidance Rules Applied (Cited by Document & Section)

- **`/Users/sky/.theuth/skills/rune.md`:**
  - **Layout invariants (`min_h(0.0)` / `min_w(0.0)`):** Applied `.min_h(0.0)` on every flex column ancestor of `.scroll(...)` (`responsive/phone-shell`, `responsive/phone-list-container`, `responsive/phone-list-scroll`, `responsive/detail-scroll`, `responsive/tablet-shell`, `responsive/tablet-split`, `responsive/tablet-detail`, `detail/root`, `detail/scroll`, and all `ios-sim/*` scroll containers), and `.min_w(0.0)` on all growing text/row children and horizontal `scroll_x()` chip strips.
  - **Text wrapping vs flex wrapping:** Used `.flex_wrap()` exclusively on flex rows (`detail/meta-badges`, `header`, `totp/header`, `detail/actions`, `responsive/edit-actions`) and `.wrap()` / `.truncate()` / `.nowrap()` exclusively on text elements. Never called non-existent `El::no_wrap()`.
  - **Stable keys (`strict_keys(true)`):** Assigned stable unique string keys to every dynamic and static element (`responsive/phone-safe-top`, `responsive/phone-titlebar-drag`, `responsive/phone-brand`, `responsive/phone-spacer`, `responsive/phone-large-title`, `responsive/kind-chips`, `responsive/chip/{slug}`, `list/avatar/{item_id}`, `detail/avatar`, `ios-sim/*`).
  - **Virtualization (`El::virtual_rows` + `.virtual_rows_version`):** Preserved zero-alloc `s.virtual_row_key(i)` on the unfiltered `None` path for 10,000-row vaults and expanded `version_key` to include `k.is_increased_contrast()`, `k.text_scale().to_bits()`, and `active_kind` (fixing Review Violation R11).
- **`/Users/sky/Develop/misc/rune/REACT.md`:**
  - **Pure `view(&State, &mut Cx<State>) -> El` & single state owner:** Stored `mobile_kind_filter` in `ResponsiveState` on `AppState` and `kind_filter` / `generator_*` on `IosSimState`; zero hidden widget-local state or side effects during render; all mutations flow through `on_press` / `Tx` announcements (`LiveRegion::Polite`).
- **`/Users/sky/Develop/misc/rune/docs/api-index.md`:**
  - Verified `El::scroll_x()`, `El::scroll_x_wheel(true)`, `El::window_drag()`, `El::radial_gradient(...)`, `El::virtual_rows(...)`, `El::virtual_rows_version(...)`, `El::nowrap()`, `El::flex_wrap()`, `El::selectable(...)`, `Cx::safe_area()`, `Cx::titlebar_inset()`, and `Cx::is_reduced_motion()`.
- **`/Users/sky/Develop/misc/rune/docs/kit-api-index.md`:**
  - Verified `Drawer`, `Sheet`, `SwipeRow`, `Button` / `ButtonVariant` (using `ButtonVariant::Contrast` — `ButtonVariant::Primary` does not exist in `rune@9f5126a`), `Radius` (`.xs`/`.sm`/`.md`/`.lg`/`.xl` — no `.full`, so chip pills use `.radius(999.0)`), `TextInput`, `TextArea`, `Switch`, and `Divider`.
- **`/Users/sky/Develop/misc/rune/docs/memory.md`:**
  - **Zero-alloc unfiltered virtual rows & idle CPU hygiene:** Kept O(1) borrowed `Cow<'_, str>` row keys on both unfiltered and kind-filtered virtual row paths; mounted zero continuous animations at rest; ensured `ResponsiveState::reset_on_lock()` clears overlays, search, and `mobile_kind_filter` immediately on lock; kept `SecretString` plaintext concealed until explicitly toggled via `revealed_fields` (including never leaking `SecureNote` body into the read-only notes card).
- **`/Users/sky/Develop/misc/rune/docs/rust-best-practices.md`:**
  - **`#![forbid(unsafe_code)]`:** Maintained across all crates and `basepass-ios-sim.rs`.
  - **Borrowing over cloning:** Changed `MobileTab::for_nav` and `ResponsiveState::on_nav_selected` to borrow `&NavSection` so `NavSection::SharedVault(String)` never forces per-frame allocations; kept exhaustive `match` arms without catch-all wildcards on `NavSection` and `MobileTab` so future variants fail to compile if unhandled.

---

## 4. Summary of Changes & Mockup / Ruling Alignment

- **Phone topbar (`views/responsive.rs`):**
  - Replaced plain title + count badge with `responsive/nav-drawer-btn` (`>= 44×44 pt`), `brand::lockup(k, ext, 18.0, true, "responsive/phone-brand")` (`18 pt` P2 mark + `15 pt` Space Grotesk `wordmark_sm`, matching `basepass-ui-mock.html:103`), empty growing `responsive/phone-spacer` (`.window_drag()`), `responsive/search-toggle-btn`, and `responsive/lock-btn`.
- **Phone vault list (`views/responsive.rs`):**
  - Added large `26/32` Space Grotesk title (`responsive/phone-large-title`, `ext.phone_title`, showing `"Personal"` for `NavSection::All`, shared vault name for `NavSection::SharedVault(id)`, or section name).
  - Added quiet horizontal scrollable filter chips (`responsive/kind-chips`: `All`, `Logins`, `Passkeys`, `Cards`, `Notes`) backed by `ResponsiveState::mobile_kind_filter`, each wrapped in a `>= 44×44 pt` hit target (`min_w(44.0).min_h(44.0)`) with sleek `radius(999.0)` visual pills and `scroll_x().scroll_x_wheel(true)` so narrow `320 pt` viewports and `2.0x` text scale never overflow.
  - Upgraded mobile item rows to `monogram_avatar("list/avatar/{item_id}", ..., AvatarSize::Sm, k, ext)` (`32×32 pt`), `ext.item_title`, `ext.item_subtitle`, `k.c.layer_01` (`--surf`) surface fill, `SwipeRow::surface_fill(k.c.layer_01)`, and `k.text_size(metrics::ROW_H).max(MOBILE_ITEM_ROW_HEIGHT)` height (`>= 64 pt`).
- **Phone 4-tab bottom bar & secondary routing (`responsive_state.rs`, `views/responsive.rs`):**
  - Updated `MobileTab` to the 4 frozen Wave 8 tabs: `Vault`, `Generator`, `Sends`, `Settings` (with Lucide `SHIELD`, `SPARKLES`, `SEND`, `SETTINGS` icons and Faience active indicator).
  - Wired `NavSection::Generator` -> `views::generator::compact_main_view(unlocked, k, ext)` and `NavSection::Settings` -> `views::settings::compact_main_view(state, unlocked, k, ext, layer)`.
  - Appended `responsive-phone-generator` and `responsive-phone-settings` to `RESPONSIVE_SCENES`.
- **Phone & tablet detail inspector (`views/responsive.rs`):**
  - Applied `--surf` (`k.c.layer_01`) detail canvas with recessed `--bg` `FieldCard` / stacked `FieldRow` for plain fields and recessed `--well` (`ext.surface_well`) `FieldCard::well()` for secret & TOTP wells.
  - Replaced generic type-icon boxes with `monogram_avatar("detail/avatar", ..., AvatarSize::Lg, k, ext)` (`44×44 pt`) and replaced noisy `Badge`s with `status_pill` and `tag_chips_row`.
  - Fixed Review Violation R8: `detail/notes` renders as read-only wrapped selectable text inside a recessed `FieldCard` in inspector mode, keeping `TextArea` strictly inside `compact_editor_body`.
  - Removed the noisy `Health 100` badge from `responsive/tablet-topbar`.
- **Standalone iOS Simulator binary (`crates/basepass-app/src/bin/basepass-ios-sim.rs`):**
  - Locked view: frameless centered hero on `k.c.bg_base` with `ext.primary_glow` radial gradient, `brand::mark_l(k.dark, 56.0)`, `ext.display_h1` `"BasePass"`, quiet subtitle, subtle muted PQ pill (`"X-Wing + ML-DSA-65"`, Ruling #4), and Faience `"Unlock"` CTA (`ButtonVariant::Contrast`, `min_h(44.0)`).
  - Unlocked view: `brand::lockup(k, ext, 18.0, true, "ios-sim/brand")` topbar clearing `safe[0]`, `"Personal"` `ext.phone_title` large header, quiet `All/Logins/Passkeys/Cards/Notes` filter chips (`>= 44 pt` targets), rounded-12pt `k.c.layer_01` grouped list card with hairline dividers and deterministic token-only `32×32` monogram avatars, `44×44` detail avatar + recessed `--bg` / `--well` cards, working `Generator` / `Sends` / `Settings` tab views, and 4-tab bottom nav clearing `safe[2]`.

---

## 5. Window-Drag, Safe-Area, Touch Target & Accessibility Verification

- **Contract §2.3 `.window_drag()` discipline:**
  - Verified every `.window_drag()` call in `views/responsive.rs`: ONLY on `responsive/phone-spacer` (empty growing spacer), `responsive/detail-header-title` (bare non-interactive title text), `responsive/tablet-spacer` (empty growing spacer), and `drag_strip("responsive/phone-titlebar-drag", titlebar_inset)` when `safe[0] == 0.0 && titlebar_inset > 0.0`. Zero `.window_drag()` calls on scroll containers, list rows, or full topbar rows.
- **Phone safe-area & `titlebar_inset` clearance (`wave-8.md` §5.8 & §8.2):**
  - When `safe[0] > 0.0` (e.g., iPhone Dynamic Island `59.0 pt`), mounts `responsive/phone-safe-top` (`h(safe[0])`, `fill(k.c.layer_01)`) directly above `responsive/phone-topbar` / `responsive/detail-header`, guaranteeing `responsive/phone-topbar` has `y == 59.0 >= 59.0` and all topbar buttons clear `safe[0]`.
  - When `safe[0] == 0.0 && titlebar_inset > 0.0` (narrow macOS desktop window), mounts `drag_strip("responsive/phone-titlebar-drag", titlebar_inset)` (`38 pt`) above `responsive/phone-topbar` / `responsive/detail-header`, keeping macOS traffic lights clear of `responsive/nav-drawer-btn` and `responsive/back-btn` without squeezing horizontal width at `320 pt`.
  - Bottom tabs reserve `pb(safe[2] + 4.0)` so all 4 tabs clear the `34 pt` home indicator.
- **Tablet `titlebar_inset` clearance:**
  - `responsive/tablet-topbar` uses `leading_pad = safe[3].max(titlebar_inset + 8.0)` when `safe[0] == 0.0 && titlebar_inset > 0.0` (and mounts `responsive/tablet-safe-top` when `safe[0] > 0.0`).
- **Touch targets (`>= 44 pt`):**
  - All topbar buttons (`nav-drawer-btn`, `search-toggle-btn`, `lock-btn`, `back-btn`, `actions-btn`), bottom tabs (`responsive/tab/*`), kind filter chips (`responsive/chip/*`), detail field action buttons (`reveal-btn`, `copy-btn`, `totp/copy-btn`), sheet buttons, and `ios-sim/*` interactive controls enforce `min_h(MOBILE_TOUCH_TARGET_PT)` (`44.0 pt`).
- **WCAG 1.4.1 & Increased Contrast:**
  - Active tabs and chips pair Faience accent color with weight change (`small_medium` vs `small`), `a11y_selected(true)`, and explicit `1 pt` `k.c.text_accent` border under `k.is_increased_contrast()`. Hairline borders upgrade from `border_muted` to `border_base` under Increased Contrast. Zero raw hex colors.

---

## 6. Post-Quantum Cryptography Attestation

Zero post-quantum cryptographic primitives (`X-Wing` / `X25519 + ML-KEM-768`, `ML-DSA-65`), vault encryption (`XChaCha20-Poly1305`, `SQLCipher`, `Argon2id`), key zeroization (`ZeroizingVaultState`, `ExposeSecret`), Private Base client sync boundaries, or server-free invariants were modified or weakened by this lane. All secret values remain concealed by default on both phone/tablet shells and `basepass-ios-sim`.

---

## 7. Deviations & Handoff Notes for `UI-3`

### 7.1 Deviations / Contract Reconciliations

1. **`MobileTab::for_nav(&NavSection)` & `ResponsiveState::on_nav_selected(&mut self, &NavSection)` borrow `&NavSection`:**
   - Once `UI-3` adds `NavSection::SharedVault(String)` per Seam `W8-S3`, `NavSection` can no longer derive `Copy` and cannot be passed by value into a `const fn`. Borrowing `&NavSection` avoids cloning `unlocked.nav` on every frame and matches idiomatic Rust.
2. **`ButtonVariant::Contrast` used instead of `ButtonVariant::Primary`:**
   - Verified against `rune@9f5126a` (`kit-api-index.md:5213-5223`): `ButtonVariant::Primary` does not exist; `ButtonVariant::Contrast` is mapped to BasePass Faience `primary` / `primary_fg` in `basepass-theme`.
3. **`Radius` has no `.full` field in `rune@9f5126a`:**
   - Used `.radius(999.0)` on pill-shaped filter chips (`responsive/chip/*`, `ios-sim/chip/*`), matching `basepass-ui-mock.html`'s `border-radius: 999px`.

### 7.2 Action Items & Open Questions for `UI-3`

1. **`crates/basepass-app/src/state.rs:1375` (`AppState::select_nav`):**
   - Update `self.responsive.on_nav_selected(nav);` -> `self.responsive.on_nav_selected(&nav);` when making `NavSection` non-`Copy` for `NavSection::SharedVault(String)`.
2. **`crates/basepass-app/src/state.rs` (`SCENES`):**
   - Register the 2 new scenes already exported in `RESPONSIVE_SCENES`: `"responsive-phone-generator"` (`scene_responsive_phone_generator`) and `"responsive-phone-settings"` (`scene_responsive_phone_settings`).
3. **`crates/basepass-app/src/views/mod.rs`:**
   - Export `pub mod components;` and `pub mod settings;` (and verify `views::generator::compact_main_view` & `views::settings::compact_main_view` match frozen §4.3 signatures).
4. **`crates/basepass-app/tests/responsive_headless.rs`:**
   - Update `all_responsive_scenes_render_cleanly_at_target_and_desktop_sizes` (`L97-109`) to expect all 10 `RESPONSIVE_SCENES` (adding `responsive-phone-generator` and `responsive-phone-settings`).
   - Update `phone_stack_navigation_touch_targets_and_safe_area_insets` (`L284-296`) to click `"responsive/tab/generator"` (or `"responsive/tab/settings"` / `"responsive/tab/sends"`) instead of removed `"responsive/tab/watchtower"`.
   - Update `L663` `MobileTab::for_nav(nav)` -> `MobileTab::for_nav(&nav)` and `L673` `rt.state.unlocked().map(|u| u.nav.clone())` (since `NavSection` is no longer `Copy`).
5. **SharedVault identifier convention (`NavSection::SharedVault(String)`):**
   - `views/responsive.rs::section_title` intentionally matches **both** `v.share_id == id.as_str()` and `v.vault_id.to_string() == id.as_str()` so it displays the vault's human name regardless of which ID string `UI-2B` / `UI-3` stores in `NavSection::SharedVault(String)`.
