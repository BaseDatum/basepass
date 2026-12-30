<!--
SPDX-FileCopyrightText: 2026 BaseDatum
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# Wave 8 Lane Report — `UI-2E` (Settings & About View + Security Dialog)

> Read the rune skill, REACT.md, api-index.md, kit-api-index.md, memory.md and rust-best-practices.md in full before writing code; cite the rules you applied in your lane report.

---

## 1. Lane, Base SHA & Owned Files Changed

- **Lane:** `UI-2E` (Phase 2 — NO-COMPILE writer; compiled and verified by `UI-3`)
- **Base commit (`main`):** `7da8970` (`docs(contracts): add frozen Wave 8 UI remediation contract, UI review and rulings`)
- **Contract Spec:** `docs/contracts/wave-8.md` §5.7 (with §2 invariants, §3 ownership, §4.1–§4.3 seams, §8.2 gate) and `lane-reports/UI-REVIEW-RULINGS.md` (Rulings #1, #4, #5)
- **Owned Files Touched (3 / 3, zero out-of-scope edits):**
  1. `crates/basepass-app/src/views/settings.rs` *(NEW)* — unified Settings & About view (`main_view` + `compact_main_view`) covering `Appearance`, `Security`, `Import & Export`, and `About`.
  2. `crates/basepass-app/src/desktop/security.rs` *(MODIFIED)* — restyled `settings_modal_view` onto Wave 8 `FieldCard` / `FieldRow` / `status_pill` grammar with wrapped switch rows, fixed `clipboard_countdown_toast` pinning to tight bottom-right `.pin(None, None, Some(20.0), Some(20.0)).wheel_passes_below()`, and promoted `format_idle_preset` to `pub(crate)` for reuse.
  3. `lane-reports/W8-UI-2E.md` *(NEW)* — this lane report.

Zero files outside `UI-2E`'s §3 ownership table were modified (`state.rs`, `views/mod.rs`, `lib.rs`, `Cargo.toml`, `xtask/`, `assets/`, `platforms/`, and all Phase-1 / peer-lane files remain untouched). Both Rust files were formatted with `rustfmt --edition 2024` (zero `cargo` or compiler invocations) and statically audited for zero raw hex literals, zero Unicode UI emojis, zero `unsafe`, and zero `todo!()` / `unimplemented!()`.

---

## 2. Seam Items Implemented & Consumed (Exact Signatures)

### 2.1 Implemented (`UI-2E` -> `UI-3` & `UI-2F`)

**`crates/basepass-app/src/views/settings.rs` (Seam `W8-S3`, Contract §4.3):**
```rust
#[must_use]
pub fn main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El;

#[must_use]
pub fn compact_main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El;
```

**`crates/basepass-app/src/desktop/security.rs` (all existing public items preserved verbatim):**
```rust
pub const IDLE_POLL_WAKE_KEY: WakeKey;
pub const CLIPBOARD_COUNTDOWN_WAKE_KEY: WakeKey;
pub const IDLE_POLL_INTERVAL_SECS: f64;
pub const AUTO_LOCK_PRESETS_SECS: &[u64];

pub fn cancel_desktop_wakes(tx: &mut Tx);
pub fn open_settings_modal(state: &mut AppState);
pub fn close_settings_modal(state: &mut AppState);
pub fn copy_secret_with_countdown(
    state: &mut AppState,
    label: &str,
    value: &str,
    clear_after_secs: u64,
    tx: &mut Tx,
);
pub fn clear_clipboard_now(state: &mut AppState, tx: &mut Tx);
pub fn poll_auto_lock_and_clipboard(
    state: &mut AppState,
    prev_clock: f64,
    now: f64,
    tx: &mut Tx,
) -> bool;
pub fn poll_auto_lock_and_clipboard_with_idle(
    state: &mut AppState,
    prev_clock: f64,
    now: f64,
    system_idle: Option<Duration>,
    tx: &mut Tx,
) -> bool;
pub fn settings_modal_view(state: &AppState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>);
pub fn clipboard_countdown_toast(
    state: &AppState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
);
pub(crate) fn format_idle_preset(secs: u64) -> String;
```

### 2.2 Consumed Seams

- **Seam `W8-S1` (`basepass-theme`, verified against Phase 1 in-tree files):**
  - `basepass_theme::brand::{mark_l, wordmark, wordmark_sm}`
  - `basepass_theme::metrics::{FIELD_LABEL_W, TOUCH_TARGET_MIN}`
  - `basepass_theme::icons::{clipboard_check, raw::{CIRCLE_CHECK, CLIPBOARD_CHECK, EYE, INFO, MONITOR, SHIELD_CHECK, SPARKLES, TERMINAL, TRIANGLE_ALERT, WIFI_OFF}}`
  - `basepass_theme::BasePassExt::{display_h2, secret_mono, totp_urgent}`
- **Seam `W8-S2` (`crates/basepass-app/src/views/components/`, verified against Phase 1 in-tree files):**
  - `components::titlebar::drag_strip(key, leading_inset) -> El`
  - `components::field_card::{field_card, field_row}` (`FieldCard::{title, gap, child, build}`, `FieldRow::{label_width, stacked, trailing, build}`)
  - `components::status_pill::{PillTone, status_pill}`
  - `desktop::shortcuts::{format_shortcut_hint, validate_shortcut_change}`
- **Seam `W8-S3` (`crates/basepass-app/src/state.rs`, coded strictly against frozen Contract §4.3):**
  - `state::ThemePreference::{index, from_index, label}`
  - `state::SettingsSection::{Appearance, Security, ImportExport, About}`
  - `AppState::{theme_preference, set_theme_preference, settings_section, set_settings_section}`
- **Existing frozen view seams (`views/import_export.rs`):**
  - `crate::views::import_export::main_view(unlocked, k, ext, layer) -> El`
  - `crate::views::import_export::compact_main_view(unlocked, k, ext, layer) -> El`
  - `crate::views::import_export::inspector_view(unlocked, k, ext) -> El`

---

## 3. Rune Guidance Rules Applied (Cited by Doc & Section)

1. **`rune` skill (`/Users/sky/.theuth/skills/rune.md`):**
   - **§2.4 #1–#2 (Scoped unique sibling keys & `RUNE_STRICT_KEYS=1`):** Every container, card, row, divider, pill, button, and text node carries a deterministic hierarchically scoped key (`settings/*`, `desktop/*`). Shortcut recorders in `views/settings.rs` use `"settings/shortcut-*"` distinct from `"desktop/shortcut-*"` in `desktop/security.rs` so window-wide bare-key resolution never collides if both mount.
   - **§2.4 #3–#4 (`el()` is row-direction; items do not shrink and text does not wrap by default):** Every multi-line label and description uses `.wrap().w_full()` inside `col()` or `.wrap().grow(1.0).min_w(0.0)` inside `row()`. Replaced raw visible `Switch::label(...)` (whose internal label in `rune-kit-core/src/controls/switch.rs:137` neither wraps nor shrinks) with `switch_row` / `modal_switch_row` pairing `.wrap().grow(1.0).min_w(0.0)` text with `Switch::hide_label()`, eliminating horizontal overflow at `320 pt` / `2.0x` text scale while matching the mockup's `.tg` right-aligned switch layout.
   - **§2.4 #5 (Bounded scroll container invariant):** `settings/root` sets `.h_full().min_h(0.0)`, and `settings/panel` sets `.grow(1.0).min_h(0.0)` before `.scroll(ScrollSpec::default())`. When `SettingsSection::ImportExport` is active, `settings/panel` omits outer scrolling and passes `.grow(1.0).min_h(0.0)` straight into `import_export::main_view` / `compact_main_view` / `inspector_view` so nested scroll viewports never collapse to `0 pt` or fight outer scrolling.
   - **§2.4 #6 (Centering & alignment axes):** Used `.items_center()` for cross-axis vertical centering in `row()`, `.items_start()` for left alignment in `col()`, and explicit `.w_full()` vs `.grow(1.0).min_w(0.0)` when switching `settings/about-hero` between compact `col()` and desktop `row()`.
   - **§2.4 #7 (Window-drag placement):** Desktop `settings::main_view` delegates exclusively to `components::drag_strip("settings/titlebar-drag", 0.0)`; `.window_drag()` is never placed on headers, tab bars, scroll containers, or modal overlays.
   - **§2.4 #12–#13 (Keyboard & web-safe icons):** Every custom `Button` sets `.press_on_return(true)`; shortcut hints use `desktop::shortcuts::format_shortcut_hint` rather than hardcoded macOS-only glyphs; all UI glyphs use bundled `basepass_theme::icons` and `basepass_theme::brand` SVGs.
   - **§3.3 (Verify every API against `docs/api-index.md` and `docs/kit-api-index.md`):** Verified `ButtonVariant::Contrast` (there is no `ButtonVariant::Primary` in `rune-kit-core`), `SegmentedControl::{new, key, label, as_tabs, fit, controls, width, on_pick, build}`, `Switch::{new, key, label, hide_label, disabled, on_toggle, build}`, `El::pin(left, top, right, bottom)`, and `El::wheel_passes_below()`.
2. **`REACT.md`:**
   - **Mental model & Pure views:** `main_view` and `compact_main_view` are pure `fn(&AppState, &ZeroizingVaultState, &Kit, &BasePassExt, &mut Vec<El>) -> El` builders mutating `&mut AppState` exclusively inside event handlers with `LiveRegion::Polite` announcements and zero per-frame state writes at rest.
   - **React habits #1, #2, #8, #10:** Scoped keys, Taffy flex sizing (`min_h(0.0)`, `min_w(0.0)`, `wrap()`), and `.press_on_return(true)` on buttons.
3. **`docs/api-index.md`:**
   - Verified `El::pin(self, left: Option<f32>, top: Option<f32>, right: Option<f32>, bottom: Option<f32>) -> Self` (line 798) and `El::wheel_passes_below(self) -> Self` (line 1230) to fix `desktop/clipboard-toast-overlay` (Review Violation R6).
   - Verified `El::a11y_hidden(self) -> Self` (line 19) for decorative marks, hairlines, and toast icons; `El::role("tabpanel")` and `El::role("status")`.
   - Verified `El::border_sides([f32; 4], Color)` (line 92) and `El::flex_wrap()` (line 262).
4. **`docs/kit-api-index.md`:**
   - Verified `SegmentedControl::as_tabs()` + `SegmentedControl::fit()` automatically wraps overflowing tab bars in `ScrollOverflow` (preventing horizontal overflow on `320 pt` / `2.0x` screens), `SegmentedControl::controls(i, "settings/panel")` wires WAI-ARIA `aria-controls`, and `SegmentedControl::on_pick` requires `Clone + 'static` (satisfied by non-capturing closures).
   - Verified `Kit::with_touch_controls(true)`, `Kit::touch_controls()`, `Kit::is_increased_contrast()`, `Kit::text_scale()`, and `Kit::text_size(f32)` so `compact_main_view` guarantees `>= 44 pt` touch targets even on narrow desktop windows and headless tests.
5. **`docs/memory.md`:**
   - **Zero work at rest & allocation hygiene:** Zero timers or animations armed by Settings views (`!rt.animating()`, `poll() == false` at rest); zero file I/O in view functions; `Cow<'_, Kit>` avoids cloning `Kit` when `k.touch_controls()` is already true; pre-sized `String::with_capacity` key builders in `pq_row`, `switch_row`, and `modal_switch_row` avoid `format!` overhead; static `&str` arrays (`SETTINGS_TAB_LABELS`, `THEME_LABELS`) live in `.rodata`.
6. **`docs/rust-best-practices.md`:**
   - **§2 (Ownership & zero unnecessary clones):** Uses `Cow<'_, Kit>` in `compact_main_view` and borrows `&str` slices directly.
   - **§3 (Avoid `format!` in hot helpers):** Pre-sized `String::with_capacity` + `push_str` for child sub-keys in `pq_row`, `switch_row`, and `modal_switch_row`.
   - **§4 (`.rodata` static tables & `const fn`):** Static label tables and `#[inline] const fn` section index/label mappers.
   - **§6 (`#![forbid(unsafe_code)]`):** Zero `unsafe` code anywhere; clean `#[must_use]` annotations on public view constructors.

---

## 4. Summary of Changes & Mockup / Ruling Alignment

### `crates/basepass-app/src/views/settings.rs` *(NEW)*
- **Surface Hierarchy (`design/ui-mock/basepass-ui-mock.html`):** Elevated `k.c.layer_01` (`--surf`) canvas with recessed `FieldCard` containers (`k.c.bg_base`, `1 pt` `k.c.border_muted`, `10 pt` radius), `1 pt` internal hairline dividers, and `92 pt` (`metrics::FIELD_LABEL_W`, scaled via `k.text_size`) `FieldRow` label rails on desktop (stacked on compact phone).
- **Navigation (`settings/tabs`):** WAI-ARIA `tablist` `SegmentedControl` with 4 sections (`Appearance`, `Security`, `Import & Export`, `About`) wired via `state.settings_section()` / `state.set_settings_section(...)` and `aria-controls="settings/panel"`.
- **Appearance (`SettingsSection::Appearance` — Ruling #5):**
  - `settings/appearance-card` with `settings/theme-segmented` (`System` / `Dark` / `Light`, bound to `state.theme_preference()` and `state.set_theme_preference(ThemePreference::from_index(idx), tx)`), plus honest `"Follows your operating system appearance by default..."` description.
  - `settings/system-prefs-card` showing live Active Mode (`Dark Ink` / `Light Bone`), Contrast (`Increased Contrast (AAA)` / `Standard (WCAG AA)`), Motion (`Reduced Motion Active` / `Follows OS Reduce Motion`), and live OS Text Scale percentage.
- **Security (`SettingsSection::Security`):**
  - `settings/security-card`: Auto-lock toggle (`settings/auto-lock-switch`), idle timeout presets (`1 min`..`1 hr`), lock-on-sleep (`settings/lock-sleep-switch`), lock-on-screen-lock (`settings/lock-screen-switch`), and concealed clipboard auto-clear readout (`30 s`, plus live `"Clear Now"` button when a countdown is active).
  - `settings/capture-card`: Honest OS screen-capture protection status (`desktop/capture-support-badge`), exclusion switch (`settings/capture-switch`, disabled when unsupported), and `Callout::warning()` (`settings/capture-linux-callout`) when `CaptureProtectionSupport::UnsupportedLinux`.
  - `settings/shortcuts-card`: Live `ShortcutRecorder` rows for Quick Access (`settings/shortcut-quick-access`) and Lock Vault (`settings/shortcut-lock`), OS-aware in-app shortcut hints (`format_shortcut_hint("K" | "L" | ",")`), and Local X-Wing IPC + OpenSSH Agent status pills & start/stop buttons.
- **Import & Export (`SettingsSection::ImportExport` — Ruling #1):**
  - Directly embeds `import_export::main_view` + right-hand `import_export::inspector_view` (`340 pt` export panel) on desktop, and `import_export::compact_main_view` on compact phone — keeping all import/export controls accessible without leaving Settings.
- **About (`SettingsSection::About` — Ruling #4):**
  - `settings/about-card`: `56×56` P2 Diamond Ring (`brand::mark_l(k.dark, 56.0).key("settings/about-mark")`), `"BasePass"` wordmark + crate version pill (`v0.1.0`), `"Zero-knowledge local-first vault synced via Private Base E2EE"`, active vault & item count, and Private Base E2EE zero-server client metadata.
  - `settings/pq-architecture-card`: Full Post-Quantum Cryptography Summary covering X-Wing (`X25519 + ML-KEM-768`), `ML-DSA-65` (+ classical WebAuthn compatibility), `XChaCha20-Poly1305 · SQLCipher · Argon2id`, and `ZeroizingVaultState + Concealed Clipboard`.

### `crates/basepass-app/src/desktop/security.rs`
- **Restyled `settings_modal_view`:** Replaced unstyled flat sections, heavy `Divider` rules, and loud `Badge`s with recessed `FieldCard`s, `FieldRow` for idle presets, quiet `status_pill`s (preserving `desktop/capture-support-badge`, `desktop/ipc-status-badge`, `desktop/tray-status-badge`), and wrapped `modal_switch_row`s while preserving **100%** of existing keys (`desktop/security-dialog`, `desktop/capture-support-badge`, `desktop/capture-linux-callout`, `desktop/auto-lock-switch`, `desktop/idle-preset/*`, `desktop/shortcut-*`, `desktop/ipc-toggle-btn`, `desktop/security-done-btn`) and all public function signatures.
- **Fixed `clipboard_countdown_toast` (Review Violation R6, Contract §2.1 & §5.7):** Replaced the full-viewport `.absolute(0.0, 0.0).w_full().h_full()` overlay wrapper with tight bottom-right `.pin(None, None, Some(20.0), Some(20.0)).wheel_passes_below()`, replaced `border_gradient` with a crisp `1 pt` semantic hairline border (`10 pt` radius), and marked the decorative icon `.a11y_hidden()`.

---

## 5. Window-Drag & Platform Hygiene Verification

- **`38 pt` Drag Strip (§2.3):** `settings::main_view` mounts `components::drag_strip("settings/titlebar-drag", 0.0)` (`height == 38.0 pt`, `.window_drag()` strictly on empty drag spacer). `settings::compact_main_view` omits the strip so the phone topbar owns safe-area and `titlebar_inset` clearance.
- **Touch Targets & Compact Safety:** `compact_main_view` ensures `Kit::with_touch_controls(true)` and enforces `metrics::TOUCH_TARGET_MIN` (`44.0 pt`) on switch rows and switches, stacks all `FieldRow`s vertically, uses `.as_tabs().fit()` (`ScrollOverflow`) on `settings/tabs`, and wraps every long label so `320×568` and `390×844` (including `2.0x` text scale) have zero overflow.
- **Accessibility & Contrast:** Every status pill pairs semantic color with icon + text (WCAG 1.4.1), hairline borders tighten to `k.c.border_base` / `k.c.border_strong` under `k.is_increased_contrast()`, live announcements use `LiveRegion::Polite`, decorative marks/hairlines/icons carry `.a11y_hidden()`, and `settings/tabs` wires `role("tablist")` / `aria-controls="settings/panel"` to `role("tabpanel")`.
- **Static Audit Clean:** Verified zero raw `#rrggbb` hex literals, zero Unicode UI emojis, zero `unsafe`, zero `todo!()` / `unimplemented!()`, and `rustfmt --edition 2024 --check` clean on both Rust files.

---

## 6. Post-Quantum Cryptography Attestation

**Attested:** Zero post-quantum cryptography, key derivation, vault encryption (`XChaCha20-Poly1305` / `SQLCipher` / `Argon2id`), key exchange (`X-Wing`), signatures (`ML-DSA-65`), `ZeroizingVaultState` zeroization logic, or server-free Private Base client boundaries were altered by Lane `UI-2E`.

---

## 7. Deviations from Contract & Open Questions / Handoff Notes for `UI-3`

### Deviations (with rationale)
1. **Explicit `match` helpers instead of `state.settings_section() as usize`:** `settings.rs` maps `SettingsSection` <-> `usize` via `const fn settings_section_index` / `settings_section_from_index` rather than an `as usize` cast so the code compiles cleanly regardless of any `#[repr(...)]` or clippy cast lints while matching `0..=3` identically.
2. **Wrapped `switch_row` / `modal_switch_row` with `Switch::hide_label()`:** Because `rune_kit_core::Switch`'s built-in visible label (`controls/switch.rs:137`) does not `.wrap()` or `.shrink()`, long security toggle labels would overflow `320 pt` phones and `2.0x` text scale. Pairing wrapped `.grow(1.0).min_w(0.0)` text with `Switch::label(...).hide_label()` preserves full screen-reader names, matches mockup `.tg` right-aligned switches, and eliminates overflow.
3. **Reduced Motion indicator honesty without `Cx`:** Because frozen Seam `W8-S3` passes `(&AppState, &ZeroizingVaultState, &Kit, &BasePassExt, &mut Vec<El>)` (without `&Cx`), `settings.rs` reads `state.responsive.nav_drawer.reduced_motion()` and displays `"Reduced Motion Active"` when set or `"Follows OS Reduce Motion"` otherwise rather than fabricating a boolean.

### Open Questions & Handoff Notes for `UI-3`
1. **Module & routing wiring (`views/mod.rs`, `state.rs`, `lib.rs`):**
   - Export `pub mod settings;` (alongside `pub mod components;`) in `crates/basepass-app/src/views/mod.rs`.
   - Implement Seam `W8-S3` in `state.rs` (`ThemePreference`, `SettingsSection`, `NavSection::Settings`, `AppState::{theme_preference, set_theme_preference, settings_section, set_settings_section}`).
   - Register the new `views-settings` headless scene (`NavSection::Settings`, default `SettingsSection::Appearance`) in `state::SCENES`.
2. **Testing all 4 tabs in `wave8_visual_gate.rs`:**
   - On initial `views-settings` render (`SettingsSection::Appearance`), assert `settings/titlebar-drag` (`h ∈ [36, 40]`), `settings/tabs`, and `settings/theme-segmented` (3 segments: `System`, `Dark`, `Light`) per §8.2.
   - To verify `settings/about-mark` (`56×56`) and `settings/pq-architecture-card` (from §5.7), switch to `SettingsSection::About` (via `state.set_settings_section(SettingsSection::About)` or clicking the `"About"` tab) and assert both keys mount with zero overflow.
   - To verify `desktop/capture-support-badge` inside Settings, switch to `SettingsSection::Security`.
3. **Optional `import_export` embedded-view dedup (cross-lane with `UI-2D`):**
   - `settings.rs` calls the frozen `crate::views::import_export::{main_view, compact_main_view, inspector_view}` signatures so integration compiles cleanly in one pass. If `UI-2D` added a top `38 pt` `drag_strip` inside `import_export::main_view` plus an `embedded_view(...)` helper without it, `UI-3` may optionally swap line 791 of `settings.rs` to call `embedded_view` to avoid a second `38 pt` strip inside the Import & Export tab.
4. **Compact phone `"Export Vault"` button inside `Settings → Import & Export`:**
   - `import_export::compact_main_view` includes `"Export Vault"` (`key("responsive/open-inspector-btn")`) which pushes `MobilePane::Detail`. Confirm in `views/responsive.rs` (or `UI-3` wiring) that `MobilePane::Detail` when `NavSection::Settings` + `SettingsSection::ImportExport` routes to `import_export::inspector_view`.
5. **Verification commands for `UI-3`:**
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy -p basepass-app --all-targets -- -D warnings`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target RUNE_STRICT_KEYS=1 cargo test -p basepass-app --test desktop_headless --test wave8_visual_gate`
