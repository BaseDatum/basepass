# Wave 8 Read-Only Seam Review (`W8-SEAM-REVIEW`)

**Reviewer:** Read-Only Seam Reviewer  
**Base commit:** `main` @ `7da8970`  
**Pinned Rune source verified:** `/Users/sky/Develop/misc/rune` (`rev 9f5126a`)  
**Authority order applied:** `lane-reports/UI-REVIEW-RULINGS.md` > `docs/contracts/wave-8.md` > `lane-reports/UI-REVIEW.md` > `design/ui-mock/basepass-ui-mock.html` & `assets/brand/`

---

## 1. Verdict

**BLOCKED BEFORE BUILD — 8 blockers (2 guaranteed Rust compile errors in writer lanes, 4 cross-lane runtime/seam defects, 1 shortcut conflict, 1 toast overlap collision) plus mandatory `UI-3` integrator glue.**

The eight writer lanes (`UI-1A`, `UI-1B`, `UI-2A`–`UI-2F`) stayed cleanly inside §3 file ownership, avoided every forbidden pattern (zero raw hex colours, zero emojis, zero `unsafe`, zero `todo!()`/`unimplemented!()`, zero `Family::Display`/`El::no_wrap()`/`ButtonVariant::Primary`, zero nested scroll viewports, zero `.window_drag()` on interactive controls), and maintained honest post-quantum wording and secret-zeroization discipline.

However, **the tree will not compile cleanly and has 4 live cross-lane UI/routing bugs** even after `UI-3` wires `views/mod.rs`, `state.rs`, `lib.rs`, and `Cargo.toml`. All 8 blockers below must be fixed by `UI-3` (or the owning lane) before running `cargo check` / `cargo test` / visual verification.

---

## 2. BLOCKERS (Must Fix Before Build)

### Blocker B1 — Guaranteed Compile Error: `k.increased_contrast` field does not exist on `rune_kit_core::Kit` (15 sites across all 8 `UI-2D` files)
- **Callee (Rune source):** `/Users/sky/Develop/misc/rune/crates/rune-kit-core/src/tokens/kit.rs:519-563` defines `pub struct Kit` with **no** `increased_contrast` field. The real API is the method `pub fn is_increased_contrast(&self) -> bool` at `/Users/sky/Develop/misc/rune/crates/rune-kit-core/src/tokens/contrast.rs:311`.
- **Callers (all 8 `UI-2D` files):**
  - `crates/basepass-app/src/views/audit.rs:451` (`if k.increased_contrast`)
  - `crates/basepass-app/src/views/import_export.rs:1854, 1863`
  - `crates/basepass-app/src/views/passkeys.rs:1106, 1111`
  - `crates/basepass-app/src/views/requests.rs:1119, 1128`
  - `crates/basepass-app/src/views/seats.rs:828, 837`
  - `crates/basepass-app/src/views/sends.rs:1106, 1115`
  - `crates/basepass-app/src/views/shared_vaults.rs:1302, 1311`
  - `crates/basepass-app/src/views/watchtower.rs:1476, 1485`
- **Exact fix:** Replace `k.increased_contrast` with `k.is_increased_contrast()` at all 15 lines above.

---

### Blocker B2 — Guaranteed Compile Error: `El::clip()` does not exist in `rune` (`UI-2F` iOS sim binary)
- **Callee (Rune source):** `/Users/sky/Develop/misc/rune/crates/rune-el/src/el/visuals/paint.rs:542-564` exposes `clip_rounded(radius: f32)`, `clip_corners([f32; 4])`, and `clip_fade_x(width: f32)` — there is **no** `El::clip()` method.
- **Caller:** `crates/basepass-app/src/bin/basepass-ios-sim.rs:605-611`:
  ```rust
  let mut card = col()
      .key("ios-sim/list/card")
      .w_full()
      .radius(12.0)
      .fill(k.c.layer_01)
      .border(1.0, border_col)
      .clip();
  ```
- **Exact fix:** Replace `.clip()` at `crates/basepass-app/src/bin/basepass-ios-sim.rs:611` with `.clip_rounded(12.0)`.

---

### Blocker B3 — Cross-Lane Seam Mismatch (`UI-2E` -> `UI-2D`): Duplicate `38 pt` `.window_drag()` Strip Inside `Settings -> Import & Export`
- **Callee (`UI-2D`):** `crates/basepass-app/src/views/import_export.rs:59-67` defines `pub fn embedded_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` specifically to omit `drag_strip("import-export/titlebar-drag", 0.0)` when embedded in Settings (Contract §5.6 item 4).
- **Caller (`UI-2E`):** `crates/basepass-app/src/views/settings.rs:783-785` calls `crate::views::import_export::main_view(unlocked, k, ext, layer)` instead of `embedded_view(...)`.
- **Impact:** Mounts a second `38 pt` `.window_drag()` band (`import-export/titlebar-drag`) mid-page below `settings/titlebar-drag` and `settings/header`.
- **Exact fix:** In `crates/basepass-app/src/views/settings.rs:783`, change `crate::views::import_export::main_view(` to `crate::views::import_export::embedded_view(`.

---

### Blocker B4 — Cross-Lane Double-Build & Double-Overlay-Mount Risk (`UI-2B` + `UI-2F`, `RUNE_STRICT_KEYS=1` Panic Risk)
- **Sites:**
  - `crates/basepass-app/src/views/workspace.rs:137-150`: When `!is_expanded` (including Compact phones), `workspace.rs` calls `generator::compact_main_view(unlocked, k, ext)` and `settings::compact_main_view(state, unlocked, k, ext, layer)` (which can push overlays into `layer`).
  - `crates/basepass-app/src/views/responsive.rs:239-247`: Inside `compact_phone_shell`, `responsive.rs` **ignores `main_pane`** for `NavSection::Generator` and `NavSection::Settings` and calls `generator::compact_main_view` and `settings::compact_main_view(state, unlocked, k, ext, layer)` a **second time**.
- **Impact:** Every Compact frame on Generator or Settings builds the full view twice, and if `settings::compact_main_view` (or embedded `import_export`) mounts any overlay into `layer`, it mounts **twice** with identical keys and panics under `RUNE_STRICT_KEYS=1`.
- **Exact fix:** Remove the redundant match in `crates/basepass-app/src/views/responsive.rs:239-247` and simply pass `main_pane` directly as `feature_child` (matching every other non-list section), **OR** return `el().key("workspace/compact-feature-placeholder")` in `workspace.rs:137-150` when `is_compact`. Simplifying `responsive.rs:239-247` to `let feature_child = main_pane;` is cleaner and keeps single ownership of view construction in `workspace.rs`.

---

### Blocker B5 — Broken Compact Phone Export Vault Navigation (`UI-2B` + `UI-2E` + `UI-2F`)
- **Sites:**
  - `crates/basepass-app/src/views/settings.rs:757-767`: On Compact phones with `SettingsSection::ImportExport`, embeds `import_export::compact_main_view`, which renders the `"Export Vault"` button (`key("responsive/open-inspector-btn")` at `import_export.rs:243-249`) that calls `s.responsive.open_detail()` (`MobilePane::Detail`).
  - `crates/basepass-app/src/views/responsive.rs:298-308`: When `MobilePane::Detail` is active for non-list sections, renders `detail_el`.
  - `crates/basepass-app/src/views/workspace.rs:175`: Hardcodes `NavSection::Generator | NavSection::Settings => el().key("workspace/single-pane-sentinel")`.
- **Impact:** Tapping `"Export Vault"` inside `Settings -> Import & Export` on phones navigates to an **empty blank detail screen** (`SEC-10` Export Vault broken on mobile).
- **Exact fix:** In `crates/basepass-app/src/views/workspace.rs:175`, split `NavSection::Generator` and `NavSection::Settings`:
  ```rust
  NavSection::Generator => el().key("workspace/single-pane-sentinel"),
  NavSection::Settings => {
      if state.settings_section() == crate::state::SettingsSection::ImportExport {
          import_export::inspector_view(unlocked, k, ext)
      } else {
          el().key("workspace/single-pane-sentinel")
      }
  }
  ```

---

### Blocker B6 — Broken Medium Tablet Split for `Generator` & `Settings` (`UI-2B` + `UI-2F`)
- **Sites:**
  - `crates/basepass-app/src/views/workspace.rs:137-150, 175`: For Medium tablets (`640..1024 pt`, `is_expanded == false`), `workspace.rs` puts `compact_main_view` into `main_pane` and an empty `workspace/single-pane-sentinel` into `detail_el`.
  - `crates/basepass-app/src/views/responsive.rs:2010-2042`: `tablet_shell` unconditionally renders `responsive/tablet-main` at `list_w = (window_w * 0.36).clamp(210.0, 320.0)` beside `responsive/tablet-detail` (`grow(1.0)`).
- **Impact:** On `640..1024 pt` tablets, `Generator` and `Settings` are squeezed into a `210..320 pt` left strip while the remaining `430..700 pt` right pane is completely blank.
- **Exact fix:** In `crates/basepass-app/src/views/responsive.rs:2010-2042`, when `matches!(unlocked.nav, NavSection::Generator | NavSection::Settings)` (and for Settings, either render full-width `settings::main_view` or render `main_pane` full-width when `settings_section != ImportExport`, and split `main_pane` + `import_export::inspector_view` when `ImportExport`), let `responsive/tablet-split` render a single `grow(1.0)` full-width column instead of a `320 pt` list + empty detail sentinel.

---

### Blocker B7 — `Cmd/Ctrl+,` Shortcut & Native Menu Conflict (`desktop/mod.rs` + `desktop/shortcuts.rs` vs `Settings` / Contract §5.9)
- **Sites:**
  - `crates/basepass-app/src/desktop/mod.rs:213-226`: `handle_capture_key` intercepts `Cmd/Ctrl+,` and toggles `security::open_settings_modal(state)` (the legacy modal). `crates/basepass-app/src/lib.rs:84` runs `desktop::handle_capture_key` **before** any `lib.rs` key handler.
  - `crates/basepass-app/src/desktop/shortcuts.rs:157-169`: Native menu item `"Desktop Security & Shortcuts..."` (`mod+comma`) also calls `security::open_settings_modal(s)`.
  - `crates/basepass-app/src/views/settings.rs:595` & Contract §5.9 item 4: Advertise `Cmd/Ctrl+,` as `"Open Settings"` (`NavSection::Settings`).
- **Impact:** Pressing `Cmd/Ctrl+,` or choosing Settings from the native menu opens the old Security modal instead of `NavSection::Settings`.
- **Exact fix:**
  1. In `crates/basepass-app/src/desktop/mod.rs:213-226`, change `Cmd/Ctrl+,` to navigate to `state.select_nav(crate::state::NavSection::Settings)` (and close `settings_modal_open` if open).
  2. In `crates/basepass-app/src/desktop/shortcuts.rs:157-169`, update the native menu item label to `"Settings..."` (keeping `.id("basepass.menu.security-settings")` or updating menu test if renamed) and route its callback to `s.select_nav(crate::state::NavSection::Settings)` when unlocked. Keep `security::settings_modal_view` mounted when `state.desktop.security.settings_modal_open` is explicitly set (so `desktop-security` scene and `desktop_headless.rs:300-310` continue to pass).

---

### Blocker B8 — Bottom-Right Toast Overlap on `Open & fill` (`UI-2B` + `UI-2E` + `UI-3`)
- **Sites:**
  - `crates/basepass-app/src/views/workspace.rs:315`: `workspace/toast` uses `.pin(None, None, Some(20.0), Some(20.0))`.
  - `crates/basepass-app/src/desktop/security.rs:596`: `desktop/clipboard-toast-overlay` also uses `.pin(None, None, Some(20.0), Some(20.0))`.
- **Impact:** Owner Ruling #3 (`open_and_fill_selected`) both copies the password via `copy_secret_with_countdown` (spawning `desktop/clipboard-toast-overlay`) AND shows a toast (`workspace/toast`), causing both overlays to paint directly on top of each other at `(right: 20, bottom: 20)`.
- **Exact fix:** Either:
  - **(Recommended)** Offset `workspace/toast` upward (`bottom: Some(92.0)`) in `workspace.rs:197, 315` whenever `state.desktop.clipboard_countdown.is_some()`, **or**
  - Let `open_and_fill_selected` surface a descriptive label in `copy_secret_with_countdown` (e.g. `"Opened github.com · password"`) so only one bottom-right toast renders for the combined action while still offsetting `workspace/toast` if any unrelated toast fires during a countdown.

---

## 3. Ordered Integrator Glue Checklist (`UI-3`)

This checklist consolidates every integrator-only change and every handoff note from `W8-UI-1A.md` through `W8-UI-2F.md` in safe dependency order.

### Step 1 — Workspace Dependencies (`Cargo.toml`)
- [ ] **`Cargo.toml:57-78` (`[workspace.dependencies] rune`):** Add `"png"` to `rune`'s feature list. Without `"png"`, `default-features = false` disables `rune-host/png` on non-`tooling` desktop builds so `rune::set_app_icon_choice(AppIcon::Image(APP_ICON_PNG.to_vec()))` (`crates/basepass-app/src/main.rs:105-107`) fails on Linux/Windows.
- [ ] **`crates/basepass-app/Cargo.toml:30`:** Optionally keep `"rune/png"` in `tooling` (harmless once enabled on workspace `rune`).

### Step 2 — Fix Writer-Lane Compile & Seam Blockers (B1–B8)
- [ ] **B1 (`UI-2D` x 8 files):** Replace all 15 `k.increased_contrast` field accesses with `k.is_increased_contrast()` (`audit.rs:451`, `import_export.rs:1854,1863`, `passkeys.rs:1106,1111`, `requests.rs:1119,1128`, `seats.rs:828,837`, `sends.rs:1106,1115`, `shared_vaults.rs:1302,1311`, `watchtower.rs:1476,1485`).
- [ ] **B2 (`UI-2F`):** Replace `.clip()` with `.clip_rounded(12.0)` in `crates/basepass-app/src/bin/basepass-ios-sim.rs:611`.
- [ ] **B3 (`UI-2E`):** Replace `import_export::main_view` with `import_export::embedded_view` in `crates/basepass-app/src/views/settings.rs:783`.
- [ ] **B4 (`UI-2F`):** Simplify `crates/basepass-app/src/views/responsive.rs:239-247` to use `main_pane` directly instead of re-invoking `generator::compact_main_view` / `settings::compact_main_view`.
- [ ] **B5 (`UI-2B`):** Route `NavSection::Settings` `detail_el` in `crates/basepass-app/src/views/workspace.rs:175` to `import_export::inspector_view` when `state.settings_section() == SettingsSection::ImportExport`.
- [ ] **B6 (`UI-2F`):** Render `NavSection::Generator` and non-ImportExport `NavSection::Settings` full-width inside `tablet_shell` (`crates/basepass-app/src/views/responsive.rs:2010-2042`).
- [ ] **B7 (`UI-1B`):** Route `Cmd/Ctrl+,` in `crates/basepass-app/src/desktop/mod.rs:213-226` and native menu `"Settings..."` in `crates/basepass-app/src/desktop/shortcuts.rs:157-169` to `NavSection::Settings`.
- [ ] **B8 (`UI-2B`):** Offset `workspace/toast` in `crates/basepass-app/src/views/workspace.rs:197, 315` when `state.desktop.clipboard_countdown.is_some()`.

### Step 3 — Module Exports (`crates/basepass-app/src/views/mod.rs`)
- [ ] Add `pub mod components;` and `pub mod settings;` to `crates/basepass-app/src/views/mod.rs` (currently absent).

### Step 4 — State Model, Actions, Theme Preference & Scenes (`crates/basepass-app/src/state.rs`)
- [ ] **Update `NavSection` (`state.rs:84-156`):**
  - Remove `Copy` from `#[derive(Debug, Clone, PartialEq, Eq, Hash)]` (required because `SharedVault(String)` owns a `String`).
  - Add variants: `SharedVault(String)`, `Generator`, `Settings`.
  - Change `pub const fn slug(self) -> &'static str` to `pub fn slug(&self) -> &'static str` (matching `"shared-vault"`, `"generator"`, `"settings"`).
  - Change `pub const fn label(self) -> &'static str` to `pub fn label(&self) -> &'static str` (matching `"Shared Vault"`, `"Generator"`, `"Settings"`).
- [ ] **Fix every `NavSection` borrow/move site across `state.rs`:**
  - `state.rs:796, 808` (`recompute_filtered`): `match &self.nav { ... }` — handle `NavSection::SharedVault(vid) => !meta.is_deleted() && meta.vault_id.to_string() == *vid` (or parse `VaultId::parse_str(vid)`), `NavSection::Generator | NavSection::Settings => false`.
  - `state.rs:1374-1410` (`select_nav`): pass `&nav` to `self.responsive.on_nav_selected(&nav)`, match `&nav` for worker commands (or set `unlocked.nav = nav;` after reading `&nav`). Note: `NavSection::SharedVault(_)` should also trigger `RefreshSharedVaults` if `shared_vaults.vaults` is empty, and `NavSection::Generator` should seed a preview if `unlocked.views.generator.preview.is_none()`.
- [ ] **Add `ThemePreference` & `SettingsSection` (`state.rs`, exact API required by `views/settings.rs:30, 93, 107, 207-216, 1100-1127`):**
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum ThemePreference { #[default] System, Dark, Light }` with:
    - `pub const ALL: [Self; 3] = [Self::System, Self::Dark, Self::Light];`
    - `pub const fn index(self) -> usize` (`0 | 1 | 2`)
    - `pub const fn from_index(idx: usize) -> Self` (`1 => Dark, 2 => Light, _ => System`)
    - `pub const fn label(self) -> &'static str` (`"System" | "Dark" | "Light"`)
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum SettingsSection { #[default] Appearance, Security, ImportExport, About }`
  - Fields on `AppState`: `pub theme_preference: ThemePreference` (default `System`) and `pub settings_section: SettingsSection` (default `Appearance`).
  - Methods on `AppState`:
    - `pub const fn theme_preference(&self) -> ThemePreference`
    - `pub fn set_theme_preference(&mut self, pref: ThemePreference, tx: &mut Tx)` — sets `self.theme_preference = pref;` and updates `self.theme_override` / `self.theme` (`System => None`, `Dark => Some(ThemeOverride { dark: true, increased_contrast: ... })`, `Light => Some(ThemeOverride { dark: false, increased_contrast: ... })`, preserving OS Increased Contrast if active via `tx` or a `ThemePreference`-aware `KitTheme` builder so Dark/Light override polarity without dropping OS `cx.system_increased_contrast`).
    - `pub const fn settings_section(&self) -> SettingsSection`
    - `pub fn set_settings_section(&mut self, section: SettingsSection)`
  - Verify `set_theme_override` (used by `--scene` fixtures) also synchronizes `self.theme_preference` (or takes precedence cleanly when set).
- [ ] **Add `AppState::open_and_fill_selected(&mut self, tx: &mut Tx)` (`state.rs`, called by `detail.rs:291`, Owner Ruling #3):**
  - Extract selected `Login` item's first `https://` URL (and reject non-`https` / `javascript:` / `file:` URLs safely — allow `http://` only if desired or strictly `https://` per Ruling #3) and its password (`ExposeSecret`).
  - Call `tx.open_url(&url)` (verified at `/Users/sky/Develop/misc/rune/crates/rune-el/src/el/tx/window.rs:341`), and call `crate::desktop::security::copy_secret_with_countdown(self, ..., password, SECRET_CLIPBOARD_CLEAR_SECS, tx)`.
  - Announce via `tx.announce(..., LiveRegion::Polite)` and show a toast (respecting Blocker B8).
  - Never log or persist the password; keep all copies in `SecretString`/stack borrow only.
- [ ] **Update default sidebar width (`state.rs:1051, 1076`):**
  - Change `sidebar_pane: PaneState::new(220.0).range(180.0, 320.0)` to `PaneState::new(basepass_theme::metrics::SIDEBAR_W).range(180.0, 320.0)` (`200.0 pt` default matching mockup & `UI-1A` / `UI-2B` handoffs).
- [ ] **Re-export new types in `crates/basepass-app/src/lib.rs:39`:**
  - Export `SettingsSection, ThemePreference` alongside `AppState, LockedState, NavSection, VaultSession, ZeroizingVaultState`.
- [ ] **Update `state::SCENES` (`state.rs:2010-2092`) from 30 -> 34 scenes:**
  - Add `"workspace-generator"` (`scene_workspace_generator`: dark unlocked on `NavSection::Generator` with generated preview populated).
  - Add `"workspace-settings"` (`scene_workspace_settings`: dark unlocked on `NavSection::Settings`, `SettingsSection::Appearance`).
  - Register the two new `UI-2F` scenes from `responsive_state.rs`:
    - `("responsive-phone-generator", crate::responsive_state::scene_responsive_phone_generator)`
    - `("responsive-phone-settings", crate::responsive_state::scene_responsive_phone_settings)`
  - Optionally add `"workspace-settings-about"` or cover all 4 Settings tabs in `wave8_visual_gate.rs`.
- [ ] **Audit `demo_vault_state` (`state.rs:2175`):**
  - Confirm demo vault populates shared vaults (`unlocked.w4_views.shared_vaults.vaults`) if desired so the `VAULTS` section shows `Personal`, shared vaults (e.g. `Family`, `BaseDatum ops`), and `Trash` in `workspace-dark` / `workspace-light` just like the mockup (Owner Ruling #2).

### Step 5 — Root App Routing & Shortcuts (`crates/basepass-app/src/lib.rs`)
- [ ] Confirm `lib.rs` exports `SettingsSection` / `ThemePreference` and calls `views::lock_screen::view(state, locked, cx.titlebar_inset(), k, &ext, &mut layer)` (verify signature match: `lock_screen::view` takes `(state, locked, titlebar_inset, k, ext, layer)` — `lib.rs:107` ALREADY passes `cx.titlebar_inset()`).
- [ ] Add `Cmd/Ctrl+G` -> `NavSection::Generator` (when unlocked, no modal open) if desired alongside `Cmd/Ctrl+,` -> `NavSection::Settings` (from Blocker B7).
- [ ] Verify `lib.rs` theme resolution respects `ThemePreference::System` (follows OS `cx.dark`), `ThemePreference::Dark`, and `ThemePreference::Light` while still honoring OS `cx.system_increased_contrast`!

### Step 6 — Regenerate Multi-Target Token Files (`xtask`)
- [ ] Run `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo xtask tokens` (and verify with `cargo xtask tokens --check`). `UI-1A` added 4 numeric tokens (`titlebar-h`, `sidebar-w`, `list-w`, `detail-label-w`) to `tokens/basepass.tokens.json`, so the 4 generated files (`extension/tokens/basepass.css`, `web/tokens/basepass.css`, `platforms/apple/BasePassTokens/BasePassTokens.swift`, `platforms/android/tokens/BasePassTokens.kt`) will otherwise fail `xtask tokens --check` drift checks.

### Step 7 — Update Existing Tests & Add Wave 8 Visual Gate
- [ ] **`crates/basepass-app/tests/app_headless.rs:371-397`:** `detail/notes` in read mode is now static wrapped text (`detail.rs:517`); click `"detail/edit-btn"` (and advance 1 frame) before clicking `"detail/notes"` and testing `Key::Enter` newline insertion on the `TextArea`.
- [ ] **`crates/basepass-app/tests/responsive_headless.rs`:**
  - Lines `97-109`: Add `"responsive-phone-generator"` and `"responsive-phone-settings"` (8 -> 10 scenes in `RESPONSIVE_SCENES`).
  - Lines `284-292`: Replace `"responsive/tab/watchtower"` / `MobileTab::Watchtower` with `"responsive/tab/generator"` (`MobileTab::Generator`) and `"responsive/tab/settings"` (`MobileTab::Settings`).
  - Lines `659-674`: Borrow `sections` (`for &(slug, ref nav, setup, inspector_key) in &sections`) and pass `nav` by reference to `MobileTab::for_nav(nav)` and `rt.state.unlocked().map(|u| &u.nav) == Some(nav)` because `NavSection` is no longer `Copy`.
  - Verify lines `759-763` (`lock/card`, `lock/vault-meta`, `lock/vault-name`, `lock/pq-badge`) still pass (all 4 keys were preserved by `UI-2A`).
- [ ] **`crates/basepass-app/tests/e2e_desktop_rune.rs:252-254`:** Update `expected_scene_names` and scene count from `30` to `34` (adding `workspace-generator`, `workspace-settings`, `responsive-phone-generator`, `responsive-phone-settings`).
- [ ] **`crates/basepass-app/tests/desktop_headless.rs:307-309, 444-455`:** Verify `desktop/security-dialog`, `desktop/capture-support-badge`, `desktop/capture-linux-callout`, and `traffic_lights` (`Some((14.0, 12.0))` on macOS, `None` on Linux/Windows) still pass. If any test tests `Cmd/Ctrl+,`, update it to assert navigation to `NavSection::Settings`.
- [ ] **`crates/basepass-app/tests/views_headless.rs` & `w4_views_headless.rs`:** Verify all TOTP, Generator, Attachments, Sends, Requests, Watchtower, Shared Vaults, Import/Export, and Passkeys assertions pass (all required widget keys and `"Expiring"` text were preserved).
- [ ] **`crates/basepass-theme/tests/theme_contrast.rs` & `headless_smoke.rs`:** Run `cargo test -p basepass-theme` (already updated by `UI-1A` for P2 brand marks, `APP_ICON_PNG`, and 4 surface tokens).
- [ ] **New `crates/basepass-app/tests/wave8_visual_gate.rs` (Contract §5.9 / §7):** Add headless assertions covering:
  - Sidebar IA (`VAULTS` / `KINDS` / `SECURITY`, `sidebar/settings-btn`, `sidebar/lock-btn`, zero removed toolbar chrome keys).
  - `detail/open-fill-btn` action (URL open + concealed clipboard countdown + no overlapping toasts).
  - `NavSection::Generator` standalone view & `NavSection::Settings` all 4 tabs (`Appearance` theme switcher `System`/`Dark`/`Light`, `Security`, `Import & Export` without duplicate drag strip, `About` with P2 mark & PQ summary).
  - Window-drag geometry audit: zero `.window_drag()` on interactive buttons/inputs/rows.
  - Visual screenshot captures (`--snap`) for dark/light/contrast across desktop, tablet, and phone + `basepass-ios-sim` (`--features ios-sim`).

---

## 4. Non-Blocking Notes & Audits

### 4.1 Cross-Lane Seam Matrix (Verified Clean)
All other cross-lane signatures were verified against their exact definitions on disk:
- **`basepass_theme::brand` (`UI-1A`)**: `APP_ICON_PNG`, `mark_l`, `mark_xs`, `mark_mono`, `mark_mono_l`, `wordmark`, `wordmark_compact`, `lockup` — all signatures match callers in `main.rs`, `sidebar.rs`, `workspace.rs`, `detail.rs`, `lock_screen.rs`, `settings.rs`, and `basepass-ios-sim.rs`.
- **`basepass_theme::metrics` & `BasePassExt` (`UI-1A`)**: `TITLEBAR_H` (`38.0`), `SIDEBAR_W` (`200.0`), `LIST_W` (`300.0`), `DETAIL_LABEL_W` / `FIELD_LABEL_W` (`92.0`), `ROW_H` (`52.0`), `LOCK_INPUT_W` (`280.0`), `LOCK_INPUT_H` (`40.0`), `TOUCH_TARGET_MIN` (`44.0`), plus all `BasePassExt` fields (`surface_muted`, `surface_well`, `border_control`, `primary_soft`, `primary_glow`, `display_h1`, `display_h2`, `wordmark`, `wordmark_compact`, `section_label`, `item_title`, `item_subtitle`, `secret_mono`, `totp_code`, `secret_alpha`, `secret_digit`, `secret_symbol`, `totp_urgent`, `auth_reject_secs`) — all match callers.
- **`views::components` (`UI-1B`)**: `AvatarSize::{Sm, Lg}`, `monogram_avatar`, `FieldCard`, `FieldRow`, `field_card`, `field_row`, `tag_chips_row`, `PillTone`, `status_pill`, `drag_strip`, `titlebar_row` — all signatures match callers across `UI-2A`–`UI-2F`.
- **Rune API verification (`/Users/sky/Develop/misc/rune` @ `9f5126a`)**: All other Rune/Kit APIs used across the 8 lanes were verified directly in source (`Kit::{dark, is_increased_contrast, touch_controls, with_touch_controls}`, `Popover::backdrop_blur`, `Switch::{key, hide_label, track_on_color}`, `Slider::hide_label`, `SegmentedControl::{new, key, label, as_tabs, fit, controls, width, on_pick}`, `ShortcutRecorder::{new, label, width, on_change}`, `SplitView::{flat_main, titlebar, titlebar_inset, hide_sidebar_toggle, pane_keys, reduced_motion}`, `SwipeRow::surface_fill`, `Button::{skin_with, label_with, press_on_return, help, pressed}`, `IconButton::{side, press_on_return, help, pressed}`, `TextStyle::features`, `El::{nowrap, flex_wrap, radial_gradient, pin, wheel_passes_below, text_case, window_drag, no_window_drag, press_on_return, a11y_selected, min_h_frac, max_w_full, scroll_x_wheel, focus_follows, focus_selected, on_focus_group_move, offset_motion, default_button, live_range_value, live_w_frac, border_sides, clip_rounded}`, `Tx::{open_url, unix_ms}`, `Cx::{titlebar_inset, safe_area, is_reduced_motion}`).

### 4.2 `.window_drag()` Audit (Contract §2.3)
Every `.window_drag()` call in `crates/basepass-app/src`:
1. `crates/basepass-app/src/views/components/titlebar.rs:47` — empty `drag_strip` spacer (clean).
2. `crates/basepass-app/src/views/components/titlebar.rs:104, 113` — `titlebar_row` bare title text + empty flexible drag spacer (permitted by §2.3 #2; note `titlebar_row` has no current callers and may trigger a `dead_code` warning unless `#[allow(dead_code)]` or used).
3. `crates/basepass-app/src/views/responsive.rs:391, 479, 1999` — `phone-spacer` (empty spacer), `detail-header-title` (bare title text, permitted by §2.3 #2), and `tablet-spacer` (empty spacer).
- **Zero** buttons, inputs, rows, tabs, or interactive controls carry `.window_drag()`.
- **Note:** If you want strict adherence to "empty drag strip only", remove `.window_drag()` from the bare title `text(...)` nodes at `titlebar.rs:104` and `responsive.rs:479` (leaving the adjacent flexible empty spacers draggable).

### 4.3 Rule & Mockup Parity Notes
- **Surface token polarity (`--well`):** `tokens/basepass.tokens.json` and `design/ui-mock/basepass-ui-mock.html:4-5` both define `--bg: #12100e`, `--surf: #1a1612`, `--mut: #211c17`, `--well: #2a241d` (dark) and `#e8dcc8 / #f2eadb / #dfd2bc / #d6c6ac` (light). Note that Contract §5.1 prose erroneously described `--well` as `#0c0a08` — `UI-1A` correctly followed the canonical `basepass.tokens.json` and HTML mockup (`#2a241d` dark / `#d6c6ac` light).
- **Lock screen minor wording/sizing vs mockup:** `lock_screen.rs:65` renders `"BasePass"` with a `56 pt` P2 mark (per Contract §5.3), whereas `basepass-ui-mock.html:92` shows `"Unlock BasePass"` with a `76 pt` mark. Both are clean; flag only if owner prefers the exact `"Unlock BasePass"` headline.
- **Phone bottom tab count:** `responsive_state.rs` & `responsive.rs` implement 4 bottom tabs (`Vault | Generator | Sends | Settings`) per Contract §5.8 (vs 5 tabs in `basepass-ui-mock.html:106` which included Watchtower). Matches Contract §5.8.
- **Owner Rulings #1–#5 compliance:**
  - Ruling #1 (Sidebar IA: `VAULTS / KINDS / SECURITY`, Agent seats & Audit trail under `SECURITY`, Requests below Sends, Import & Export inside Settings, Folders/Tags hidden when empty or quiet chips, Settings gear in footer): **Implemented** in `sidebar.rs` & `settings.rs`.
  - Ruling #2 (`VAULTS`: Personal, each shared vault, Trash): **Implemented** in `sidebar.rs:119-175`.
  - Ruling #3 (`Open & fill` opens primary `https` URL + copies password to auto-clearing concealed clipboard with toast): UI button wired at `detail.rs:285-294`; behavior implementation is in `UI-3` Step 4 (`AppState::open_and_fill_selected`).
  - Ruling #4 (Keep subtle muted PQ badge under lock-screen vault line + full PQ summary in `Settings -> About`): **Implemented** in `lock_screen.rs:99-108` (`"X-Wing + ML-DSA-65"`, `PillTone::Muted`) and `settings.rs:801-975`.
  - Ruling #5 (Follow OS theme by default; `System / Dark / Light` segmented control in `Settings -> Appearance`): UI wired at `settings.rs:209-218`; state/theme wiring is in `UI-3` Step 4–5.
- **Potential unused-symbol warnings to check on first `cargo check`:**
  - `components::titlebar::titlebar_row` (`titlebar.rs:73`) has no current callers in `basepass-app`.
  - `views/generator.rs:27` (`Align`, `Color`, `Icon` — check during `cargo check` whether all 3 are used).
- **Security, Post-Quantum Honesty & Secret Hygiene (Verified Clean):**
  - No new disk writes of secrets anywhere in the diff (`FileDialogOptions::new().add_to_recent(false)` preserved in `import_export.rs:1878, 1957` and `attachments.rs`).
  - Secret buffers remain wrapped in `Zeroizing` / `SecretString` / `SecretBytes`; lock-screen zeroization and vault drop probe are intact.
  - Post-quantum wording is strictly honest across `lock_screen.rs`, `settings.rs` (`About` & `Security`), `passkeys.rs` (explicitly distinguishes `ML-DSA-65`/`ML-DSA-44` from classical `ES256`/`EdDSA` RP fallbacks), `audit.rs` (`ML-DSA-65 + Ed25519` metadata-only), and `import_export.rs` (explicitly warns on unencrypted FIDO CXF and `.privatebase-backup` v1 attachment exclusion).
  - Linux screen-capture protection remains honestly reported as `UnsupportedLinux` with warning callout in both `settings.rs` and `desktop/security.rs`.
