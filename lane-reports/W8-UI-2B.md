<!--
SPDX-FileCopyrightText: 2026 BaseDatum
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# Wave 8 Lane Report — `UI-2B` (Desktop 3-Pane Workspace, Sidebar & Item List)

> Read the rune skill, REACT.md, api-index.md, kit-api-index.md, memory.md and rust-best-practices.md in full before writing code; cite the rules you applied in your lane report.

---

## 1. Lane, Base SHA & Owned Files Touched

- **Lane:** `UI-2B` (Phase 2 — NO-COMPILE writer; compiled and verified by `UI-3`)
- **Base Commit SHA (`main`):** `7da8970` (`docs(contracts): add frozen Wave 8 UI remediation contract, UI review and rulings`)
- **Owned Files Touched (3 / 3, zero out-of-scope edits):**
  1. `crates/basepass-app/src/views/sidebar.rs` *(modified)* — replaced `rune_kit_core::Sidebar` with bespoke Rune flex sidebar (`sidebar::view` and `sidebar::compact_drawer_view`), `38 pt` drag strip clearing `titlebar_inset`, P2 Diamond Ring + `"BasePass"` lockup, exact 3-group IA (`VAULTS` / `KINDS` / `SECURITY`), quiet optional `FOLDERS` / `TAGS` filter chips, tabular right-aligned counts, Faience `primary_soft` active wash, and E2EE sync status footer with Settings gear & Lock buttons.
  2. `crates/basepass-app/src/views/workspace.rs` *(modified)* — updated desktop 3-pane `SplitView` (`200 pt` sidebar | `300 pt` fixed item list | `1fr` `680 pt` detail pane at `1180×740`), removed the `48 pt` `Toolbar` and `SplitView` titlebar band, moved recessed `workspace/search` + OS-aware `<kbd>` hint + `workspace/new-item-btn` into the top of `workspace/list` below a `38 pt` `list/titlebar-drag` strip, upgraded virtualized rows with `32×32` `monogram_avatar` + `ext.item_title`/`ext.item_subtitle` + quiet `status_pill` (`PK` / `TOTP` / star) + `2 pt` Faience left selection bar, routed `NavSection::{Generator, Settings, SharedVault}`, and pinned `workspace/toast` cleanly to bottom-right with `.wheel_passes_below()`.
  3. `lane-reports/W8-UI-2B.md` *(NEW)* — this lane report.

Zero files outside `UI-2B`'s §3 ownership table were modified (`state.rs`, `views/mod.rs`, `Cargo.toml`, `xtask/`, `assets/`, `platforms/`, `crates/basepass-theme/`, and all sibling Phase-1/Phase-2 files left untouched).

---

## 2. Seam Items Consumed & Implemented

### Implemented (`Seam W8-S3`, `docs/contracts/wave-8.md` §4.3)
- **`crates/basepass-app/src/views/sidebar.rs`:**
  ```rust
  pub fn icon_for_item_type(kind: ItemType) -> &'static Icon;
  pub fn view(
      unlocked: &ZeroizingVaultState,
      titlebar_inset: f32,
      k: &Kit,
      ext: &BasePassExt,
  ) -> El;
  pub fn compact_drawer_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
  ```
- **`crates/basepass-app/src/views/workspace.rs`:**
  ```rust
  pub const ITEM_ROW_HEIGHT: f32 = basepass_theme::metrics::ROW_H; // 56.0
  pub fn view(
      state: &AppState,
      unlocked: &ZeroizingVaultState,
      cx: &mut Cx<AppState>,
      k: &Rc<Kit>,
      ext: &BasePassExt,
      layer: &mut Vec<El>,
  ) -> El;
  ```

### Consumed (`Seam W8-S1`, `UI-1A` — `basepass-theme`)
- `basepass_theme::metrics::{LIST_W, ROW_H}`
- `basepass_theme::brand::{lockup, mark_mono}`
- `basepass_theme::BasePassExt::{primary_soft, section_label, item_title, item_subtitle}`
- `basepass_theme::icons::{raw::{GLOBE, FILE_TEXT, CREDIT_CARD, USER, TERMINAL, KEY, KEY_ROUND, SEARCH, PLUS, SETTINGS, LOCK}, circle_check, star}`

### Consumed (`Seam W8-S2`, `UI-1B` — `views/components` & `desktop/shortcuts`)
- `crate::views::components::drag_strip(key: impl Into<String>, leading_inset: f32) -> El`
- `crate::views::components::{AvatarSize, monogram_avatar(key, title, size, k, ext) -> El}`
- `crate::views::components::{PillTone, status_pill(key, label, icon_glyph, tone, k, ext) -> El}`
- `crate::desktop::shortcuts::format_shortcut_hint(key: &str) -> String`

### Consumed (`Seam W8-S3`, frozen §4.3 — wired by `UI-3`, `UI-2C`, `UI-2E`)
- `NavSection::{Generator, Settings, SharedVault(String)}` (coded defensively with `match &unlocked.nav` and `.clone()` inside `Fn` handlers so `!Copy` `NavSection` compiles cleanly on the first pass)
- `crate::views::generator::{main_view(unlocked, k, ext) -> El, compact_main_view(unlocked, k, ext) -> El}`
- `crate::views::settings::{main_view(state, unlocked, k, ext, layer) -> El, compact_main_view(state, unlocked, k, ext, layer) -> El}`

---

## 3. Rune Guidance Rules Applied (Cited by Doc & Section)

1. **`rune` skill (`/Users/sky/.theuth/skills/rune.md`):**
   - **§2.4 #1–#2 (Scoped unique sibling keys & `strict_keys`):** Every container, section header, nav row, filter chip, search accessory, toast node, and virtualized row child carries an explicit deterministic scoped `.key(...)` (`sidebar/nav/*`, `sidebar/section/*`, `sidebar/folder/{fid}`, `sidebar/tag/{tid}`, `sidebar/titlebar-drag`, `sidebar/brand`, `sidebar/settings-btn`, `sidebar/lock-btn`, `list/titlebar-drag`, `workspace/search`, `workspace/new-item-btn`, `list/avatar/{item_id}`, `workspace/toast`).
   - **§2.4 #4 (No default flex-shrink & single-line truncation):** Applied `.truncate().grow(1.0).min_w(0.0)` to flexible text labels inside rows (`sidebar` nav labels, sync status text, search input wrapper, item row title/subtitle column) and `.nowrap()` on section headers, tabular counts, and `<kbd>` chips. Put `.px(6.0)` on `list/virtual-rows` rather than `.mx(6.0)` on `.w_full()` rows so inset cards never overflow `300 pt`.
   - **§2.4 #5 (Bounded scroll viewports):** Enforced `.min_h(0.0)` on every intermediate flex column between the window root and `.scroll(ScrollSpec::default())` (`sidebar/root` -> `sidebar/scroll`; `workspace/list` -> `list/root` -> `list/scroll-viewport`) so scroll containers never collapse to `0 pt`.
   - **§2.4 #7 (Strict `.window_drag()` placement):** Never placed `.window_drag()` on interactive rows, brand headers, search bars, or scroll viewports; all window dragging runs exclusively through `components::drag_strip("sidebar/titlebar-drag", titlebar_inset)` and `components::drag_strip("list/titlebar-drag", 0.0)`.
   - **§2.4 #9 (Zero-commit hover/press styling):** Used `.hover_fill(...)` and `.press_fill(...)` on all sidebar nav rows, filter chips, and virtualized list rows so pointer movement triggers zero view rebuilds.
   - **§2.4 #12 (Keyboard activation & roving focus):** Added `.focus_group().focus_follows()` on both `sidebar/nav-list` and `list/virtual-rows`, plus `.role("listitem").a11y_selected(...).focus_selected(...).focusable(true).press_on_return()` on every row so Up/Down arrows and Return work natively without mouse clicks.
   - **§2.4 #13 (Cross-platform shortcut glyphs):** Used `shortcuts::format_shortcut_hint("K")` instead of hardcoding `"⌘K"` across Linux/Windows, and omitted desktop shortcut symbols from `compact_drawer_view`.
2. **`REACT.md`:**
   - **Mental model & "React habits that bite" #1, #2, #4, #6, #8, #10:** Pure view builders over `&ZeroizingVaultState` / `&AppState`; virtual row handlers capture stable `ItemId` (never shifting `Vec` indices); declarative `.hover_fill`/`.press_fill`; explicit `.press_on_return()` on keyboard-focusable rows and buttons; explicit `.min_h(0.0)` and `.wrap()`/`.truncate()`.
3. **`docs/api-index.md`:**
   - Verified `El::pin(left, top, right, bottom)` argument order (line 1015) and `El::wheel_passes_below()` (line 1230) for bottom-right toast pinning (`pin(None, None, Some(20.0), Some(20.0)).wheel_passes_below()`).
   - Verified `El::flex_wrap()` (line 262) for folder/tag filter chip rows, `El::nowrap()` (line 1007), `El::text_case(TextCase::Uppercase)`, `El::border_sides([top, right, bottom, left], color)` (line 92), `El::align(Align::Center)` (line 41), `El::focus_group()` / `El::focus_follows()` / `El::focus_selected()` (lines 265–279), `El::virtual_rows` / `El::virtual_rows_version` (lines 1210, 1216), `Cx::titlebar_inset()` (line 1346), and `Tx::unix_ms()` (line 1754).
4. **`docs/kit-api-index.md` & `rune-kit-core@9f5126a`:**
   - Verified `SplitView::new`, `.key`, `.pane_keys`, `.sidebar`, `.titlebar(false)`, `.titlebar_inset`, `.hide_sidebar_toggle()`, `.flat_main(true)`, `.background(Option<Color>)`, `.reduced_motion` directly against `crates/rune-kit-core/src/shell/split.rs`.
   - Verified `TextInput::leading_icon_size`, `.height`, `.width(None)`, `.trailing`, `.clear_button`, `.clear_button_label` directly against `crates/rune-kit-core/src/controls/text_input/input.rs` (avoiding simultaneous `.clear_button()` + `.trailing(kbd_chip)` crowding by toggling cleanly on `search_edit.text.is_empty()` while preserving inner `"value"` editor focus).
   - Verified `IconButton::side`, `.pressed`, `.press_on_return`, `.control_size`, `.variant(IconButtonVariant::{GhostMuted, Outline})` and `Button::pressed` against `crates/rune-kit-core/src/controls/actions.rs`.
5. **`docs/memory.md`:**
   - **Zero work at rest & `VirtualList` cache hygiene (`memory.md` §Runtime, `PaintKeep`, `VirtualList`):** Kept `list/virtual-rows` virtualized with `virtual_rows_version((unlocked.list_rev, selected_id, k.c.bg_base.r.to_bits(), k.is_increased_contrast(), k.text_scale().to_bits()))` (fixing Review Violation R11) and scaled `row_height = k.text_size(ITEM_ROW_HEIGHT)`. Zero animations or background timers armed at rest; zero file I/O in view functions.
6. **`docs/rust-best-practices.md`:**
   - **§3 (Bypass `format!` in hot paths):** Pre-sized `String::with_capacity` + `push_str` for scoped sidebar sub-keys (`section_header`, `build_nav_row`, `build_filter_chip`, shared vault row keys) instead of `format!`.
   - **§2 (Lazy fallbacks & pre-sized `Vec`):** Used `Vec::with_capacity` for folder/tag chip lists and `map_or_else` / `unwrap_or_else` on allocating fallbacks in `create_new_vault_item`.
   - **§6 (`#![forbid(unsafe_code)]`):** Zero `unsafe` code; zero raw hex literals; zero stubs or `todo!()`.

---

## 4. Summary of Changes & Mockup / Ruling Alignment

- **Desktop 3-Pane Proportions (`200 / 300 / 1fr`, `basepass-ui-mock.html:15`, §5.4, §8.2):**
  - `workspace/sidebar`: `200 pt` resizable (`state.sidebar_pane`, clamped `180..=280` by `UI-3`), `k.c.bg_base` fill (`#12100e` dark / `#e8dcc8` light).
  - `workspace/list`: fixed `w(metrics::LIST_W)` (`300 pt`) for vault/kind item lists, `k.c.layer_01` fill (`#1a1612` dark / `#f2eadb` light), `1 pt` right hairline divider `k.c.border_muted`.
  - `workspace/detail`: `grow(1.0).min_w(0.0)` (`680 pt` at `1180×740`), `k.c.layer_01` fill.
  - Secondary views with inspectors (`AgentSeats`, `AuditTrail`, `Sends`, `Requests`, `Watchtower`, `SharedVaults`, `ImportExport`, `Passkeys`) use a responsive `1.15 : 1.0` split (`524 pt` `workspace/list` + `456 pt` `workspace/detail` at `1180 pt`) so tables and wizards never overflow; `Generator` and `Settings` render full-width (`980 pt`).
- **Sidebar Information Architecture (Owner Rulings #1 & #2):**
  - Top: `38 pt` `sidebar/titlebar-drag` clearing `cx.titlebar_inset()` + `brand::lockup(k, ext, 20.0, false, "sidebar/brand")` (no Lucide shield placeholder; `sidebar/brand/mark` = `20×20 pt`).
  - `VAULTS`: `Personal` (`sidebar/nav/all`) -> each shared vault in `unlocked.w4_views.shared_vaults.vaults` (`sidebar/nav/shared-vault/{vault_id}`) -> `Trash` (`sidebar/nav/trash`).
  - `KINDS`: `Logins`, `Passkeys`, `Cards`, `Notes`, `Identities`, `SSH Keys`, `API Keys`, `Sends`, `Requests` (with `Requests` directly below `Sends`).
  - `SECURITY`: `Watchtower` (amber warning count when `> 0`), `Generator`, `Agent seats`, `Audit trail`. `Import & Export` removed from top-level sidebar (lives inside `Settings`).
  - `FOLDERS` & `TAGS`: hidden completely when empty; rendered as compact wrapping filter chips (`sidebar/folder/{fid}`, `sidebar/tag/{tid}`) when populated.
  - Footer: green `6 pt` dot + `"Synced · Private Base · E2EE"` + `sidebar/settings-btn` (Settings gear) + `sidebar/lock-btn` (quiet ghost Lock button on desktop; full `>= 44 pt` buttons in `compact_drawer_view`).
- **Item List & Search (`basepass-ui-mock.html:22-28`, §5.4):**
  - Removed the `48 pt` `Toolbar` and redundant `"All Items [N]"` header + divider.
  - Top `38 pt` `list/titlebar-drag` + recessed `34 pt` `workspace/search` input (`14 pt` `SEARCH` icon, `"Search vault..."`, quiet `11 pt` mono `⌘K`/`Ctrl+K` `<kbd>` border-only chip when empty, clear button when non-empty) + `34×34` `+` `New Item` button (`workspace/new-item-btn`) wired to create an editable item matching the active section.
  - Virtualized `56 pt` rows (`El::virtual_rows` + `virtual_rows_version`), `6 pt` horizontal inset, `8 pt` radius, zero bottom hairlines, `32×32` `monogram_avatar`, `ext.item_title`/`ext.item_subtitle`, `ext.primary_soft` + `2 pt` Faience left bar on selected rows, and at most one quiet trailing cue (`PK` / `TOTP` `status_pill` or favorite star).
- **Toast Overlay (`workspace/toast`, §2.1 & §5.4, fixes Review Violation R6):**
  - Replaced full-viewport `absolute(0,0).w_full().h_full()` overlay wrapper with tight bottom-right `.pin(None, None, Some(20.0), Some(20.0)).wheel_passes_below()`.

---

## 5. Window-Drag & Platform Hygiene Verification

- **38 pt Titlebar Strips (§2.3):** `sidebar/titlebar-drag` clears `cx.titlebar_inset()` (`74 pt` on macOS, `0 pt` on Linux/Windows) and `list/titlebar-drag` clears `0.0 pt`; both mount `metrics::TITLEBAR_H` (`38.0 pt`) via `components::drag_strip`.
- **Strict `.window_drag()` Isolation (§2.3):** Zero `.window_drag()` calls anywhere on `sidebar/brand-wrap`, `sidebar/scroll`, `list/search-row`, `list/scroll-viewport`, `list/virtual-rows`, or any interactive button/row.
- **SplitView Chrome:** Passes `.titlebar(false)`, `.titlebar_inset(cx.titlebar_inset())`, and `.hide_sidebar_toggle()` so `SplitView` never paints a 48 pt band or colliding toggle over macOS traffic lights (fixes Review Violation R1).
- **Mobile & Accessibility Hygiene (§2.2):** `compact_drawer_view` enforces `>= 44 pt` (`MOBILE_TOUCH_TARGET_PT`) on every `sidebar/nav/*` row, folder/tag chip, `sidebar/settings-btn`, and `sidebar/lock-btn`, omits all `⌘` glyphs, announces navigation changes via `LiveRegion::Polite`, pairs color with text/border cues under `k.is_increased_contrast()`, and scales row heights with `k.text_size(...)`.

---

## 6. Deviations from Contract & Why

1. **Sidebar & list surface tokens reconciled with `tokens/basepass.tokens.json` and `W8-UI-1A.md` §4 #4:**
   - `wave-8.md` §5.4 prose suggested `ext.surface_well` for the sidebar and `k.c.bg_base` for the list (based on §5.1 prose assuming `--well` was darker than `--bg`), whereas `UI-1A` preserved `tokens/basepass.tokens.json`'s canonical mockup palette (`bg = #12100e` dark-ink / `#e8dcc8` bone; `surface = #1a1612` ink / `#f2eadb` parchment; `surface-well = #2a241d` char / `#d6c6ac` papyrus — which is lighter than `bg` and `surface` in dark mode!).
   - Using `k.c.bg_base` on the sidebar (`SplitView::background(Some(k.c.bg_base))` + `sidebar/root`) and `k.c.layer_01` on `workspace/list` and `workspace/detail` matches `design/ui-mock/basepass-ui-mock.html` (`--bg` `.side`, `--surf` `.list`/`.det`, `--bg` `.field` cards) and `mock-dark.png`/`mock-light.png` hex-for-hex while keeping all contrast checks 100% WCAG AA/AAA green.
2. **Existing `NavSection` variant names (`AgentSeats` & `AuditTrail`):**
   - `wave-8.md` §5.4 lines 843–844 wrote shorthand `NavSection::Seats` / `NavSection::Audit`, whereas `crates/basepass-app/src/state.rs:92-93` defines `NavSection::AgentSeats` and `NavSection::AuditTrail` (and §4.3 freezes all existing variants unchanged). `UI-2B` uses the real `NavSection::AgentSeats` and `NavSection::AuditTrail` variants with exact existing keys `"sidebar/nav/seats"` and `"sidebar/nav/audit"`.
3. **`SharedVaultSummary::vault_id` type (`VaultId` -> `String`):**
   - `wave-8.md` §5.4 line 836 wrote `NavSection::SharedVault(vault.vault_id.clone())`, whereas `basepass_store::SharedVaultSummary.vault_id` has type `basepass_core::ids::VaultId` (UUIDv7) and frozen §4.3 defines `NavSection::SharedVault(String)`. `sidebar.rs` converts via `vault.vault_id.to_string()` (hyphenated UUIDv7 string) and `workspace.rs` parses via `VaultId::parse_str(vid)` when creating an item inside a shared vault.
4. **Verified Rune APIs (`El::nowrap()`, `El::flex_wrap()`):**
   - Used `rune@9f5126a`'s actual methods `El::nowrap()` (instead of non-existent `.no_wrap()`) and `El::flex_wrap()` (for wrapping chip rows).
5. **Secondary split views width ratio (`SecondarySplit`):**
   - Preserved `workspace/list` and `workspace/detail` keys for all 8 inspector-bearing secondary views (`AgentSeats`, `AuditTrail`, `Sends`, `Requests`, `Watchtower`, `SharedVaults`, `ImportExport`, `Passkeys`) at a `1.15 : 1.0` ratio (`524 pt` / `456 pt` at `1180 pt`) so `Table`, `Watchtower`, `ImportExport`, and `SharedVaults` never suffer horizontal overflow in a `300 pt` column, while all vault/kind item lists keep the exact `200 / 300 / 680` (`1fr`) mockup proportions.

---

## 7. Post-Quantum Cryptography Attestation

**Attested:** Zero cryptographic primitives, key derivation, vault encryption (`XChaCha20-Poly1305` / `SQLCipher` / `Argon2id`), post-quantum key exchange (`X-Wing`), signatures (`ML-DSA-65`), `ZeroizingVaultState` drop zeroization, concealed clipboard handling, or server-free Private Base client boundaries were altered by Lane `UI-2B`.

---

## 8. Open Questions & Handoff Notes for `UI-3`

1. **`NavSection` becomes `!Copy` once `NavSection::SharedVault(String)` is added (`state.rs`):**
   - Both `sidebar.rs` and `workspace.rs` already borrow `&unlocked.nav` in all `match` / `if let` expressions and `.clone()` owned `NavSection` values in closures. Please ensure `NavSection::slug(&self)` / `NavSection::label(&self)` take `&self` and `AppState::select_nav(&mut self, nav: NavSection)` + `ResponsiveState::on_nav_selected` handle `NavSection` without requiring `Copy`.
2. **`NavSection::SharedVault(String)` filtering in `ZeroizingVaultState::recompute_filtered` (`state.rs`):**
   - `sidebar.rs` passes `vault.vault_id.to_string()` (hyphenated UUIDv7) into `NavSection::SharedVault(String)`. In `recompute_filtered()`, compare `VaultId::parse_str(vid).ok() == Some(meta.vault_id)` (or `meta.vault_id.to_string() == *vid`) so selecting a shared vault filters its items accurately.
3. **`sidebar_pane` default width (`state.rs`):**
   - Update `AppState::new_locked` and `AppState::new_unlocked` `sidebar_pane` from `PaneState::new(220.0).range(180.0, 320.0)` to `PaneState::new(basepass_theme::metrics::SIDEBAR_W).range(basepass_theme::metrics::SIDEBAR_MIN_W, basepass_theme::metrics::SIDEBAR_MAX_W)` (`200.0`, `180.0..=280.0`) so `workspace/sidebar` measures `200.0 pt` in `wave8_visual_gate.rs` (§8.2 #1).
4. **Module exports (`views/mod.rs`):**
   - Export `pub mod components;` and `pub mod settings;` so `workspace.rs` and `sidebar.rs` resolve `crate::views::components` and `crate::views::settings`.
5. **Keyboard shortcuts (`lib.rs`):**
   - Bind `Cmd/Ctrl+K` alongside `Cmd/Ctrl+F` to focus `"workspace/search"`, and `Cmd/Ctrl+,` to navigate to `NavSection::Settings` (matching the `<kbd>` hint in `workspace/search` and the footer Settings gear).
6. **Existing test note (`views_headless.rs` / `app_headless.rs` / `e2e_desktop_rune.rs`):**
   - `workspace/toolbar-lock-btn`, `workspace/health-badge`, and `workspace/grant-seat-btn` were removed along with the heavy `48 pt` `Toolbar` per §5.4 and `UI-REVIEW.md` §1 #6 (Lock remains at `sidebar/lock-btn` + `Cmd/Ctrl+L`; Watchtower & Agent seats remain in the sidebar under `SECURITY`). If any legacy test clicks those old toolbar keys, update them to use `sidebar/lock-btn` or `sidebar/nav/seats`.
   - `sidebar/nav/all`, `workspace/split`, `workspace/sidebar`, `workspace/list`, `workspace/detail`, `workspace/search`, `list/item/*`, and `sidebar/lock-btn` (`>= 44 pt` in compact Drawer) are all preserved verbatim.
7. **No-compile reminder:** Per hard lane rules, no `cargo` commands were run by `UI-2B`. Please run the full §8.1 `fmt` / `check` / `clippy -D warnings` / `RUNE_STRICT_KEYS=1 test` and §8.2–§8.3 `--tree` / `--snap` gates during integration.
