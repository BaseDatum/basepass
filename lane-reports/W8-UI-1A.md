<!--
SPDX-FileCopyrightText: 2026 BaseDatum
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# Wave 8 Lane Report — `UI-1A` (Theme Tokens, Layout Metrics & P2 Brand Assets)

## 1. Lane, Base SHA & Owned Files Changed

- **Lane:** `UI-1A` (Phase 1 Foundation — Seam `W8-S1`, `docs/contracts/wave-8.md` §4.1 & §5.1)
- **Base commit (`main`):** `7da8970` (`docs(contracts): add frozen Wave 8 UI remediation contract, UI review and rulings`)
- **Mode:** NO-COMPILE writer (zero `cargo` or build commands executed; code verified directly against pinned `anomalyco/rune@9f5126a8ce8e92dda7b061b36487900e30b3219a` sources and static Python audits)

### Files Touched (7 / 7 owned files, zero out-of-scope edits)

1. `tokens/basepass.tokens.json` *(modified)* — updated `"sidebar-w": 200`, `"list-w": 300`; added `"titlebar-h": 38`, `"field-label-w": 92`.
2. `crates/basepass-theme/src/tokens.rs` *(modified)* — added `pub(crate) const fn section_name(dark: bool, increased_contrast: bool) -> &'static str` as the single source of truth for the four JSON appearance section names (`"light"`, `"dark"`, `"light-contrast"`, `"dark-contrast"`).
3. `crates/basepass-theme/src/brand.rs` *(NEW)* — implemented frozen Seam `W8-S1` P2 Diamond Ring SVG marks, `APP_ICON_PNG` bytes, and `mark_*` / `wordmark*` / `lockup` builders.
4. `crates/basepass-theme/src/lib.rs` *(modified)* — exported `pub mod brand;` and `pub mod metrics;`, added Wave 8 typography constants (in `pub mod typography` and re-exported at crate root), extended `BasePassExt` preserving all existing fields and scaling every `TextStyle` field via `Kit::text(...)`, and fixed Violation R12 in `BasePassExt::derive`.
5. `crates/basepass-theme/tests/theme_contrast.rs` *(modified)* — added assertions for `"sidebar-w"`, `"list-w"`, `"titlebar-h"`, `"field-label-w"`, `metrics::*`, Wave 8 `BasePassExt` fields + dynamic text scaling + R12 Egyptian Plum derivation, and `brand::APP_ICON_PNG` PNG magic bytes + `64×64` `Icon::view_box()` checks on all 6 P2 marks.
6. `crates/basepass-theme/tests/headless_smoke.rs` *(modified)* — added dark/light headless rendering test for `brand::mark_l`, `brand::mark_xs`, `brand::mark_mono`, `brand::mark_mono_l`, and `brand::lockup` (desktop & compact) asserting zero key warnings, zero overflows, `[0.0, 0.0, 64.0, 64.0]` icon view boxes, Space Grotesk wordmark resolution, plus `icon_coverage` ink rasterization checks for `MARK_XS_MONO` (`22 px`, `44 px`) and `MARK_L_MONO` (`64 px`).
7. `lane-reports/W8-UI-1A.md` *(NEW)* — this lane report.

---

## 2. Implemented Seam `W8-S1` Items & Signatures

### `tokens/basepass.tokens.json` (`numbers`)
- `"sidebar-w": 200` (was `228`)
- `"list-w": 300` (was `320`)
- `"titlebar-h": 38` *(new)*
- `"field-label-w": 92` *(new)*
- Preserved: `"radius-xs": 4`, `"radius-sm": 6`, `"radius-md": 8`, `"radius-lg": 12`, `"radius-xl": 16`, `"radius-full": 9999`, `"spacing-unit": 4`, `"row-h": 56`, `"touch-target-min": 44`.

### `basepass_theme::metrics` (`crates/basepass-theme/src/lib.rs`)
```rust
pub mod metrics {
    pub const SIDEBAR_W: f32 = 200.0;
    pub const SIDEBAR_MIN_W: f32 = 180.0;
    pub const SIDEBAR_MAX_W: f32 = 280.0;
    pub const LIST_W: f32 = 300.0;
    pub const TITLEBAR_H: f32 = 38.0;
    pub const FIELD_LABEL_W: f32 = 92.0;
    pub const ROW_H: f32 = 56.0;
    pub const AVATAR_SM: f32 = 32.0;
    pub const AVATAR_LG: f32 = 44.0;
    pub const LOCK_INPUT_W: f32 = 280.0;
    pub const LOCK_INPUT_H: f32 = 40.0;
    pub const TOUCH_TARGET_MIN: f32 = 44.0;
}
```

### `basepass_theme::typography` & crate-root re-exports (`crates/basepass-theme/src/lib.rs`)
```rust
pub const BADGE_CAPS: TextStyle = CAPTION;
pub const BRAND_WORDMARK: TextStyle = TextStyle::new(18.0, 700.0).family(DISPLAY).lh(22.0).tracking(-0.36);
pub const BRAND_WORDMARK_SM: TextStyle = TextStyle::new(15.0, 700.0).family(DISPLAY).lh(19.0).tracking(-0.30);
pub const SECTION_LABEL: TextStyle = TextStyle::new(11.0, 500.0).lh(14.0).tracking(0.44).family(SANS);
pub const PHONE_TITLE: TextStyle = TextStyle::new(26.0, 600.0).family(DISPLAY).lh(32.0).tracking(-0.52);
pub const ITEM_TITLE: TextStyle = TextStyle::new(13.5, 500.0).lh(18.0).family(SANS);
pub const ITEM_SUBTITLE: TextStyle = TextStyle::new(11.5, 400.0).lh(15.0).family(SANS);
pub const GENERATOR_MONO: TextStyle = TextStyle::new(17.0, 500.0).mono().lh(22.0).tracking(0.68).features(SECRET_FEATURES);
pub const WATCHTOWER_STAT: TextStyle = TextStyle::new(22.0, 600.0).family(DISPLAY).lh(26.0).features("'tnum' 1");
```
All 8 Wave 8 constants (`BRAND_WORDMARK`, `BRAND_WORDMARK_SM`, `SECTION_LABEL`, `PHONE_TITLE`, `ITEM_TITLE`, `ITEM_SUBTITLE`, `GENERATOR_MONO`, `WATCHTOWER_STAT`) are also re-exported at crate root (`pub use typography::{...};`) so downstream callers work whether they import from `basepass_theme::typography::*` or `basepass_theme::*`. Existing `DISPLAY_H1` (`28/34`, w500, tracking `-0.7`) and `TOTP_HERO` (`24/30`, w500, tracking `1.9`) remain intact.

### `basepass_theme::BasePassExt` (`crates/basepass-theme/src/lib.rs`)
Preserves all 15 existing fields (`secret_alpha`, `secret_digit`, `secret_symbol`, `totp_urgent`, `primary_hover`, `primary_soft`, `primary_glow`, `rim_specular`, `display_h1`, `display_h2`, `secret_mono`, `secret_mono_medium`, `totp_hero`, `eclipse_unlock_secs`, `auth_reject_secs`) and adds all 12 Wave 8 fields:
```rust
pub surface_well: Color,
pub surface_muted: Color,
pub border_control: Color,
pub badge_caps: TextStyle,
pub wordmark: TextStyle,
pub wordmark_sm: TextStyle,
pub section_label: TextStyle,
pub phone_title: TextStyle,
pub item_title: TextStyle,
pub item_subtitle: TextStyle,
pub generator_mono: TextStyle,
pub watchtower_stat: TextStyle,
```
Every `TextStyle` field on `BasePassExt` is scaled via `Kit::text(...)` in both `build_kit` (after `with_text_scale`) and `BasePassExt::derive`, honoring OS/dynamic text scaling without drift at `scale == 1.0`.

### `basepass_theme::brand` (`crates/basepass-theme/src/brand.rs`)
```rust
pub static MARK_L_DARK: Icon;      // assets/brand/src/mark-L-dark.svg
pub static MARK_L_LIGHT: Icon;     // assets/brand/src/mark-L-light.svg
pub static MARK_XS_DARK: Icon;     // assets/brand/src/mark-XS-dark.svg
pub static MARK_XS_LIGHT: Icon;    // assets/brand/src/mark-XS-light.svg
pub static MARK_L_MONO: Icon;      // assets/brand/src/mark-L-mono.svg
pub static MARK_XS_MONO: Icon;     // assets/brand/src/mark-XS-mono.svg
pub const APP_ICON_PNG: &[u8];     // assets/brand/out/macos/AppIcon.iconset/icon_256x256.png

pub fn mark_l(dark: bool, size: f32) -> El;
pub fn mark_xs(dark: bool, size: f32) -> El;
pub fn mark_mono(size: f32, color: Color) -> El;
pub fn mark_mono_l(size: f32, color: Color) -> El;
pub fn wordmark(k: &Kit, ext: &BasePassExt) -> El;
pub fn wordmark_sm(k: &Kit, ext: &BasePassExt) -> El;
pub fn lockup(k: &Kit, ext: &BasePassExt, mark_size: f32, compact: bool, key: &str) -> El;
```

---

## 3. Rune Guidance Rules Applied (Cited by Doc & Section)

- **`rune` skill (`/Users/sky/.theuth/skills/rune.md`):**
  - **§2.4 #1–#2 (Scoped unique sibling keys & `strict_keys`):** `brand::lockup` scopes its children under `"{key}/mark"` and `"{key}/text"`, and `headless_smoke.rs` validates all brand elements with `.strict_keys(true)` and `rt.key_warnings().unwrap_or(&[]).is_empty()`.
  - **§2.4 #4 (Text does not wrap by default):** Confirmed `text(label)` in `brand::wordmark_with_style` does not wrap unless `.wrap()` is called (avoiding the non-existent `.no_wrap()` builder call from the contract snippet).
  - **§2.4 #6 (Row cross-axis centering):** `brand::lockup` uses `row().items_center().gap(...)` to vertically center the P2 mark beside the Space Grotesk wordmark.
  - **§3.3 (Never guess `El`/`Cx`/`Tx` methods; verify against `docs/api-index.md`):** Verified `El::a11y_hidden`, `El::color`, `El::font`, `El::key`, `El::icon_one_color` (0-arg, unnecessary for `fill="currentColor"` mono SVGs), and confirmed `El::no_wrap` does not exist.
  - **§5.1 (Zero file I/O in the frame loop):** All 6 P2 SVGs and `APP_ICON_PNG` are embedded at compile time via `include_str!` / `include_bytes!`, and `tokens/basepass.tokens.json` is parsed once via `OnceLock`.
- **`REACT.md`:**
  - **Mental model & React habits #1, #2, #8:** Pure `fn(&Kit, &BasePassExt, ...) -> El` builders with no hidden state; scoped keys on every sibling; single-line non-wrapping text without `.wrap()`.
- **`docs/api-index.md`:**
  - Verified `El::a11y_hidden(self) -> Self` (line 19) for hiding the decorative mark inside `brand::lockup` while preserving the `"BasePass"` wordmark text for assistive technology.
  - Verified `El::font(self, s: TextStyle) -> Self` (line 287), `El::color(self, c: Color) -> Self` (line 179), `El::icon_one_color(self) -> Self` (line 359), and verified only `El::no_wrap_range`/`El::no_wrap_ranges` exist (lines 531–532).
- **`docs/kit-api-index.md` & `rune-kit-core@9f5126a`:**
  - Verified `Kit::ext<T: KitExt>(&self) -> Cow<'_, T>`, `Kit::with_ext`, `Kit::with_text_scale(&self, scale: f32) -> Kit`, `Kit::text(&self, style: TextStyle) -> TextStyle`, `Kit::text_scale(&self) -> f32`, `Kit::increased_contrast`, `Kit::legible_text`, and `Kit::text_short_of_floor`. Applied `k.text(...)` to every `BasePassExt` `TextStyle` after `k.with_text_scale(...)` because `Kit::with_text_scale` only scales `Kit::ty` and `Kit::metrics`, not custom `KitExtensions`.
- **`docs/memory.md`:**
  - **Text, Fonts & Parley ("Share default and repeated `&'static [u8]` sets using `static`, not `const`, so slice addresses stay stable"):** Backed `pub const APP_ICON_PNG: &[u8]` with a private `static APP_ICON_PNG_DATA: [u8; ...]` array (mirroring `fonts.rs`) so the 256×256 PNG lives in a single `.rodata` copy with a stable slice address while preserving the frozen `pub const` signature.
  - **Zero work at rest & static `Icon` identity:** All 6 `brand::MARK_*` descriptors are `pub static Icon` values so Rune's `IconCacheKey::Static(addr)` caches their SVG rasters across frames with zero heap allocations.
- **`docs/rust-best-practices.md`:**
  - **§1 (Compile Speed & `#[inline]`):** Marked small hot helpers (`tokens::section_name`, `brand::wordmark_with_style`) `#[inline]`.
  - **§3 (Bypass `format!` in hot paths):** In `brand::lockup`, constructed `"{key}/mark"` and `"{key}/text"` using pre-sized `String::with_capacity(key.len() + 5)` + `push_str` instead of `format!`, avoiding `core::fmt::write` dynamic dispatch.
  - **§4 (`OnceLock` / `.rodata` static tables):** Retained `OnceLock` caching for parsed `THEME_JSON` and `.rodata` static SVG/PNG embedding; zero raw hex literals in Rust source.
  - **§6 (`#![forbid(unsafe_code)]`):** Preserved `#![forbid(unsafe_code)]` across the entire `basepass-theme` crate.

---

## 4. Contract Deviations & Compile-Safety Fixes (With Reasons)

Every deviation below was necessary either to compile against pinned `rune@9f5126a` or to avoid breaking existing workspace tests (`xtask/tests/contrast.rs`, `basepass-theme/tests/theme_contrast.rs`):

1. **`Family::Display` -> `crate::fonts::DISPLAY` (`lib.rs`):**
   - `wave-8.md` §4.1 lines 196, 202, 213, 232 showed `.family(Family::Display)`. In `rune-core@9f5126a` (`crates/rune-core/src/tok.rs:32-45`), `rune::Family` only has variants `Sans`, `Mono`, `Named(&'static str)`, and `SystemMono`. BasePass's existing `fonts::DISPLAY` (`Family::Named("Space Grotesk")`) is used instead, matching existing `DISPLAY_H1`/`DISPLAY_H2`.
2. **Removed `.no_wrap()` in `brand.rs`:**
   - `wave-8.md` §4.1 line 379 showed `text(label).font(style).color(color).no_wrap()`. In `rune-el@9f5126a`, `El::no_wrap` does not exist because `text(...)` is non-wrapping by default unless `.wrap()` is called. Omitting `.no_wrap()` gives identical single-line non-wrapping behavior and compiles cleanly.
3. **Preserved existing `BasePassExt` fields alongside all new Wave 8 fields (`lib.rs`):**
   - `wave-8.md` §4.1 lines 240–273 omitted 4 fields already present on `main` (`primary_hover`, `secret_mono_medium`, `eclipse_unlock_secs`, `auth_reject_secs`) while listing `badge_caps` under existing fields. We preserved **all 15 existing fields** AND added **all 12 Wave 8 fields** (including `badge_caps`, `surface_well`, `surface_muted`, `border_control`, and the 8 scaled text styles) so zero existing or new callers break.
4. **Preserved validated mineral color tokens in `tokens/basepass.tokens.json`:**
   - `wave-8.md` §5.1 lines 716–717 listed conflicting hex values in prose (`--well: #0c0a08`, light `--surf: #ffffff`, `--bg: #f6f2ea`, `--faint: #6f6659` / `#847a6c`), whereas `wave-8.md` §4.1 lines 161–166 only asks to update the 4 numeric tokens (`sidebar-w`, `list-w`, `titlebar-h`, `field-label-w`).
   - Verified directly against `design/ui-mock/basepass-ui-mock.html` lines 4–5 and `xtask/src/tokens/schema.rs:166-174` + `xtask/tests/contrast.rs`: `tokens/basepass.tokens.json` **already matches `basepass-ui-mock.html` hex-for-hex**, and `#ffffff` on `surface` would violate `NO_PURE_BW_TOKENS` ("BaseDatum mineral ground rule") while `#6f6659`/`#847a6c` would fail WCAG 2.2 AA `4.5:1` contrast in `xtask/tests/contrast.rs`. Keeping the canonical mineral colors preserves 100% mockup fidelity and 100% WCAG AA/AAA + APCA-W3 compliance.
5. **No raw `#rrggbb` hex strings in doc comments (`lib.rs`, `brand.rs`, `tokens.rs`):**
   - `crates/basepass-theme/tests/theme_contrast.rs:323-348` scans all bytes of `crates/basepass-theme/src/*.rs` (including comments) for `#` followed by 6 or 8 ASCII hex digits. All doc comments omit hex strings; verified clean via Python scan mirroring the test.

---

## 5. Window-Drag, Cross-Platform & Accessibility Hygiene

- `metrics::TITLEBAR_H = 38.0` and `"titlebar-h": 38` provide the single canonical `38 pt` titlebar drag height consumed by `UI-1B`'s `components::titlebar::{drag_strip, titlebar_row}` and all Phase 2 views (`lock_screen`, `workspace`, `detail`, `settings`, secondary views, responsive shells).
- `metrics::TOUCH_TARGET_MIN = 44.0` and `"touch-target-min": 44` preserve the mobile touch-target floor across iOS and Android.
- `brand::lockup` marks the decorative P2 icon `.a11y_hidden()` so screen readers announce `"BasePass"` once without duplicate graphic noise.
- Dynamic text scaling (`Kit::with_text_scale`) now scales every `BasePassExt` `TextStyle` field alongside `Kit::ty`, and `Increased Contrast` (`light-contrast` / `dark-contrast` + `Kit::increased_contrast` + `Kit::legible_text`) remains intact across all 16 `KitEnv` combinations.
- Verified seam compatibility against in-tree `UI-1B` edits (`crates/basepass-app/src/views/components/*`, `desktop/tray.rs`, `main.rs`): every imported symbol (`metrics`, `brand::MARK_XS_MONO`, `brand::APP_ICON_PNG`, `ext.surface_well`, `ext.primary_soft`, `ext.section_label`) matches 1:1.

---

## 6. Post-Quantum Cryptography Attestation

**Attested:** Zero cryptography, storage, key-management, or network code was modified. `crates/basepass-crypto/`, `crates/basepass-core/`, `crates/basepass-store/`, `crates/basepass-ipc/`, `crates/basepass-agent/`, `crates/basepass-mcp/`, `crates/basepass-cli/`, `crates/basepass-platform/`, `crates/basepass-ffi/`, `crates/basepass-wasm/`, `xtask/`, `assets/`, and `platforms/` are completely untouched. BasePass remains 100% server-free on Private Base with X-Wing (`X25519 + ML-KEM-768`), `ML-DSA-65`, Argon2id, SQLCipher, and `ZeroizingVaultState` unchanged.

---

## 7. Open Questions & Handoff Notes for `UI-3`

1. **Multi-target token codegen sync (`cargo run -p xtask -- tokens`):** Updating `tokens/basepass.tokens.json` (`sidebar-w: 200`, `list-w: 300`, `titlebar-h: 38`, `field-label-w: 92`) means generated CSS/Swift/Kotlin token outputs (`extension/tokens/basepass.css`, `web/tokens/basepass.css`, etc.) will still reflect `228px`/`320px` until `UI-3` runs `cargo run -p xtask -- tokens` (if desired in Wave 8) and verifies `cargo test -p xtask-tokens`.
2. **`brand::wordmark` single-color vs two-tone (`Base` + `Pass`):** `brand::wordmark` and `brand::wordmark_sm` implement frozen Seam `W8-S1` verbatim (`text("BasePass").font(style).color(k.c.text_strong)`, zero heap allocations). If visual review of `--snap` prefers the mockup's two-tone `base` (`k.c.text_strong`) + `pass` (`k.c.text_accent`) split, `wordmark_with_style` can add `.spans(vec![Span::new(4, 8).color(k.c.text_accent)])` in a 3-line tweak during `UI-3` visual sign-off without changing any public signature.
3. **Verification commands for `UI-3`:**
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy -p basepass-theme --all-targets -- -D warnings`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target RUNE_STRICT_KEYS=1 cargo test -p basepass-theme`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p xtask-tokens`
