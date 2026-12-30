<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W1-THEME (BP-10 & BP-11)

## Summary

Completed **BP-10** (canonical Faience design tokens, multi-target CSS/Swift/Kotlin codegen, and CI WCAG 2.2 / APCA-W3 0.1.9 contrast assertions) and **BP-11** (`#![forbid(unsafe_code)]` `basepass-theme` Rune crate with `kit_theme()`, `BasePassExt`, bundled SIL OFL 1.1 variable WOFF2 fonts, critically damped springs, and a 59-icon code-generated Lucide `rune::Icon` vector subset).

All non-token Rust sources contain **zero raw hex literals**, **zero Unicode UI emojis**, **zero `.unwrap()`/`.expect()` in library code**, and **zero Carnelian brand tokens**.

---

## Files Written / Owned

### Canonical Tokens & `xtask` Generator (BP-10)
- `tokens/basepass.tokens.json` — Verified & retained canonical Rune-compatible JSON (`light`, `dark`, `light-contrast`, `dark-contrast`, `palette`, `blend`, `numbers`) using BaseDatum mineral grounds (`#12100e`, `#1a1612`, `#e8dcc8`, `#f2eadb`), Faience turquoise (`#0b5d63` / `#44c4c0`), Report 04 status colors, and secret syntax tints.
- `xtask/Cargo.toml` — Added `[lib] name = "xtask_tokens" path = "src/tokens/mod.rs"`, `[[bin]] name = "xtask" path = "src/main.rs"`, and `serde`/`serde_json` workspace dependencies (keeping `brand` intact).
- `xtask/src/main.rs` — Added `tokens` and `tokens --check` subcommands alongside existing `brand`.
- `xtask/src/tokens/mod.rs` — `#![forbid(unsafe_code)]` library root orchestrating token/icon generation (`run`, `build_all`, `generate`, `check`).
- `xtask/src/tokens/schema.rs` — `Rgba`, `TokenDocument`, `ResolvedTokens` parser and schema/brand/no-Carnelian/no-pure-BW validator.
- `xtask/src/tokens/contrast.rs` — Full cited WCAG 2.2 relative luminance & contrast ratio + APCA-W3 0.1.9 (SA98G 0.0.98G-4g) `Lc` implementation and `audit_tokens()`.
- `xtask/src/tokens/emit.rs` — Deterministic sorted-key emitters for CSS custom properties, Swift (`BasePassTokens.swift`), and Kotlin (`BasePassTokens.kt`).
- `xtask/src/tokens/icons.rs` — Deterministic Lucide SVG-to-`rune::Icon` Rust codegen via `roxmltree`.
- `xtask/tests/contrast.rs` — CI WCAG 2.2 AA (4.5:1), AAA increased-contrast (7.0:1), SC 1.4.11 border (3.0:1), and APCA-W3 0.1.9 reference vector & full-surface contrast tests.
- `xtask/tests/tokens_codegen.rs` — Determinism and zero-drift byte-for-byte codegen verification test (`xtask_tokens::check`).

### Generated Multi-Target Token Artifacts (BP-10)
- `extension/tokens/basepass.css` — Browser extension CSS custom properties (`:root`, `.dark`, `[data-theme]`, `prefers-color-scheme`, `prefers-contrast: more`, `[data-contrast="more"]`).
- `web/tokens/basepass.css` — Web Send & Request portal CSS custom properties.
- `platforms/apple/BasePassTokens/BasePassTokens.swift` — Sendable Swift 5.9+/SwiftUI token struct & palette enum (`light`, `dark`, `lightContrast`, `darkContrast`, `Metrics`).
- `platforms/apple/BasePassTokens/Package.swift` — SwiftPM manifest exposing the `BasePassTokens` library target.
- `platforms/android/tokens/BasePassTokens.kt` — Kotlin `app.basepass.tokens` package with `0xAARRGGBBL` ARGB longs compatible with Jetpack Compose `Color(value)` and Android `ColorInt`.

### `basepass-theme` Rune Crate (BP-11)
- `crates/basepass-theme/Cargo.toml` — Wired `rune` (`icons`, `json`, `text-full`, `woff2`), `rune-kit-core` (`default-features = false`, exact workspace rev), `serde`, plus dev-deps `rune` (`cpu-boot`, `headless`) and `rune-headless`.
- `crates/basepass-theme/src/lib.rs` — `#![forbid(unsafe_code)]` crate root exposing `kit_theme()`, `kit_for_env()`, `BasePassExt` (implementing `KitExt`), `motion` (critically damped springs), `typography`, and re-exports.
- `crates/basepass-theme/src/tokens.rs` — `THEME_JSON`, `try_theme()`, `theme()`, backward-compatible `ThemeMode`, `Palette`, and `palette(mode)` borrowing zero-copy `&'static str` slices directly from `THEME_JSON` via `rune_json::Document<'static>` (keeping `crates/basepass-app/src/main.rs` compiling untouched).
- `crates/basepass-theme/src/fonts.rs` — Bundled SIL OFL 1.1 variable WOFF2 font bytes (`InterVariable.woff2`, `SpaceGrotesk-Variable.woff2`, `JetBrainsMono-Variable.woff2`), OpenType family constants (`FAMILIES = ("Inter Variable, Inter", "JetBrains Mono")`), `SECRET_FEATURES = "'zero' 1, 'tnum' 1"`, `font_config()`, and `isolated_font_config()`.
- `crates/basepass-theme/fonts/{InterVariable.woff2,Inter-OFL.txt,SpaceGrotesk-Variable.woff2,SpaceGrotesk-OFL.txt,JetBrainsMono-Variable.woff2,JetBrainsMono-OFL.txt}` — Verified valid WOFF2 binaries + SIL OFL 1.1 licenses (reused from prior run after magic-byte & `name`-table verification).
- `crates/basepass-theme/icons/lucide/*.svg` (59 icons) + `crates/basepass-theme/icons/lucide/LICENSE` — Checked-in Lucide 1.47.0 SVG sources and ISC + Feather MIT license.
- `crates/basepass-theme/src/icons.rs` — Code-generated Lucide `rune::Icon` subset (`raw::*`, `GLYPHS`, `ALL`, `named()`, `render()`, and typed `fn <name>(size, color) -> El` helpers including aliases `unlock`, `fingerprint`, `alert_triangle`, `more_horizontal`, `trash_2`).
- `crates/basepass-theme/tests/theme_contrast.rs` — Tests `Theme::from_json`, `kit.text_short_of_floor().is_empty()` across all `(dark, increased_contrast, srgb_blend, touch_controls)` combinations + `text_scale`, `BasePassExt`, critically damped springs, `palette()` parity, WOFF2 magic bytes, required icon presence, and static source audit (zero raw hex literals, zero Unicode emojis).
- `crates/basepass-theme/tests/headless_smoke.rs` — Verifies WOFF2 decoding via `rune::text::decode_woff2`, renders an isolated `TextSystem::with_config(isolated_font_config())` frame through `rune::Runtime::with_text` + `rune_headless::root` asserting resolved Inter Variable, Space Grotesk, JetBrains Mono (with `'zero' 1, 'tnum' 1`), and Lucide `PaintCommand::Icon` entries, live appearance switching, and `rune::text::icon_coverage(_, 32)` ink coverage across all 59 bundled Lucide icons.

---

## Public API Exposed

### `basepass_theme`
- `pub const THEME_JSON: &str`
- `pub fn kit_theme() -> KitTheme`
- `pub fn kit_for_env(env: &KitEnv) -> Kit`
- `pub fn try_theme(dark: bool) -> Result<rune::Theme, String>`
- `pub fn theme(dark: bool) -> &'static rune::Theme`
- `pub enum ThemeMode { Dark, Light }`, `pub struct Palette { ... }`, `pub fn palette(mode: ThemeMode) -> &'static Palette`
- `pub struct BasePassExt` (`impl KitExt` — secret syntax colors, `totp_urgent`, `primary_hover`, `primary_soft`, `primary_glow`, `rim_specular`, `display_h1`, `display_h2`, `secret_mono`, `secret_mono_medium`, `totp_hero`, `eclipse_unlock_secs`, `auth_reject_secs`)
- `pub mod fonts`: `INTER_VARIABLE`, `SPACE_GROTESK_VARIABLE`, `JETBRAINS_MONO_VARIABLE`, `FONTS`, `SANS_FAMILY`, `DISPLAY_FAMILY`, `MONO_FAMILY`, `FAMILIES`, `SANS`, `DISPLAY`, `MONO`, `SECRET_FEATURES`, `font_config()`, `isolated_font_config()`
- `pub mod motion`: `CONTROL`, `OVERLAY`, `DISCLOSURE` (all `bounce: 0.0`), `ECLIPSE_UNLOCK_SECS`, `AUTH_REJECT_SECS`, `kit_motion()`
- `pub mod typography`: `DISPLAY_H1`, `DISPLAY_H2`, `CARD_HEADING`, `BODY`, `BODY_MEDIUM`, `COMPACT`, `METADATA`, `CAPTION`, `SECRET_MONO`, `SECRET_MONO_MEDIUM`, `TOTP_HERO`
- `pub mod icons`: `raw::*`, `GLYPHS`, `ALL`, `named(&str)`, `render(&Icon, f32, Color) -> El`, plus 64 typed helper functions (59 canonical + 5 aliases)
- Re-exports from `rune_kit_core`: `Kit`, `KitCx`, `KitEnv`, `KitExt`, `KitTheme`, `Motion`, `Radius`, `StateColors`, `TextShortfall`, `Type`

### `xtask_tokens` (library target of `xtask`)
- `xtask_tokens::run(&[String])`, `build_all(&Path)`, `generate(&Path)`, `check(&Path)`, `repo_root()`
- `xtask_tokens::schema::{Rgba, TokenDocument, ResolvedTokens, BlendConfig, REQUIRED_SEMANTIC_TOKENS}`
- `xtask_tokens::contrast::{wcag_relative_luminance, wcag_contrast_ratio, apca_luminance, apca_lc, audit_tokens, ContrastViolation, ...}`
- `xtask_tokens::emit::{emit_css, emit_swift, emit_kotlin, to_camel_case}`
- `xtask_tokens::icons::{load_lucide_dir, emit_rust_icons, LucideIcon, ICON_ALIASES}`

---

## New Dependencies (Exact Versions & Features)

### `crates/basepass-theme/Cargo.toml`
- `rune = { workspace = true, features = ["icons", "json", "text-full", "woff2"] }` (pinned workspace rev `9f5126a8ce8e92dda7b061b36487900e30b3219a`)
- `rune-kit-core = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a", default-features = false }`
- `serde.workspace = true` (`1.0.230`, `features = ["derive"]`)
- `[dev-dependencies]`:
  - `rune = { workspace = true, features = ["cpu-boot", "headless", "icons", "json", "text-full", "woff2"] }`
  - `rune-headless = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a" }`

### `xtask/Cargo.toml`
- `serde.workspace = true` (`1.0.230`, `features = ["derive"]`)
- `serde_json.workspace = true` (`1.0.157`)
- Reused existing `roxmltree = "0.21"`.

---

## Crate APIs Verified vs. Assumed

### Verified Directly from Source (`~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a`)
- `rune_core::theme::{Theme::from_json, Theme::try_color, Theme::authored, Theme::num, for_blend, with_blend}` (`crates/rune-core/src/theme.rs`)
- `rune::rune_json::{parse, Document, Node::get, Node::as_str}` (`crates/rune-json/src/{lib,cursor,tape}.rs`)
- `rune_core::tok::{Family, TextStyle}` including `const fn` `.lh()`, `.tracking()`, `.family()`, `.features()` (`crates/rune-core/src/tok.rs`)
- `rune::Spring::new` (`const fn`) (`crates/rune-core/src/tok.rs`)
- `rune_kit_core::{Kit, KitEnv, KitTheme, KitCx, KitExt, Motion, Radius, StateColors, TextShortfall, Type, Glyphs, glyphs::DEFAULT}` and `Kit::{neutral, increased_contrast, legible_text, text_short_of_floor, with_ext, ext, with_text_scale, is_increased_contrast, touch_controls, alpha}` (`crates/rune-kit-core/src/tokens/{theme,kit,kit/helpers,contrast,ext,glyphs,text_scale}.rs`)
- `rune::text::{FontConfig, TextSystem::with_config, is_woff2, decode_woff2, icon_coverage}` (`crates/rune-text/src/{exports,system/config}.rs`, `crates/rune-text-fonts/src/fonts/woff2/mod.rs`, `crates/rune-text-raster/src/icon.rs`)
- `rune::{Icon, Runtime::with_text, Runtime::strict_keys, Runtime::frame_snapshot, Runtime::set_system_dark, Runtime::set_system_increased_contrast, PaintCommand, PaintTextRun, El::border_gradient}` (`crates/rune/src/lib.rs`, `crates/rune-runtime/src/runtime/{api/motion,paint/build/snapshot/types}.rs`, `crates/rune-el/src/el/visuals/paint.rs`)
- `rune_headless::root` (`crates/rune-headless/src/lib.rs`)
- `roxmltree::Document::parse`, `root_element`, `has_tag_name`, `attribute`, `children`, `attributes` (verified against `xtask/src/brand/svg.rs`)
- Embedded WOFF2 OpenType `name` tables decoded directly to verify exact registered family names: `"Inter Variable"` (ID 1), `"Space Grotesk"` (ID 16), `"JetBrains Mono"` (ID 1).

### Assumed (None in Rust crates; syntax checked manually)
- Swift (`BasePassTokens.swift`, `Package.swift`) and Kotlin (`BasePassTokens.kt`) emitted files were checked manually against Swift 5.9+ and Kotlin 1.9+ syntax without running `swiftc` or `kotlinc`.

---

## Tests Written

1. `xtask/tests/contrast.rs`:
   - `wcag_2_2_reference_vectors`
   - `apca_w3_0_1_9_reference_vectors`
   - `all_surfaces_meet_wcag_aa_aaa_control_borders_and_apca`
   - `explicit_aa_on_light_and_dark_surfaces`
   - `explicit_aaa_under_increased_contrast`
   - `control_borders_clear_wcag_1_4_11_on_every_surface`
   - `apca_floors_and_polarities_hold_across_all_modes`
2. `xtask/tests/tokens_codegen.rs`:
   - `generated_token_and_icon_files_are_up_to_date`
   - `codegen_is_deterministic_across_repeated_runs`
3. `crates/basepass-theme/tests/theme_contrast.rs`:
   - `rune_theme_from_json_parses_light_and_dark`
   - `kit_text_short_of_floor_is_empty_across_all_kit_envs`
   - `kit_ext_and_motion_springs_match_design_contract`
   - `kit_respects_dynamic_text_scaling`
   - `string_palette_matches_rune_theme_tokens`
   - `bundled_fonts_and_required_icons_are_present`
   - `crate_sources_contain_zero_raw_hex_literals_and_zero_unicode_emojis`
4. `crates/basepass-theme/tests/headless_smoke.rs`:
   - `woff2_fonts_decode_cleanly`
   - `headless_smoke_renders_bundled_fonts_slashed_zero_and_lucide_icons`
   - `every_bundled_lucide_icon_rasterizes_with_ink`

---

## Decisions Made

1. **`xtask` library target path:** Because W1-THEME owns `xtask/Cargo.toml` and `xtask/src/tokens/**` (not `xtask/src/lib.rs`), declared `[lib] name = "xtask_tokens" path = "src/tokens/mod.rs"` so `xtask/tests/*.rs` and `xtask/src/main.rs` share the token & contrast code cleanly with zero files outside owned paths.
2. **Inter Variable OpenType family name:** Direct WOFF2 `name`-table inspection showed `InterVariable.woff2` registers under Name ID 1 `"Inter Variable"` (no Name ID 16). Set `FAMILIES = ("Inter Variable, Inter", "JetBrains Mono")` so bundled Inter Variable always resolves first even with system fonts disabled.
3. **Backward compatibility for `basepass-app`:** Preserved `ThemeMode`, `Palette`, and `palette(ThemeMode) -> &'static Palette` backed by zero-copy slices of `THEME_JSON` via `OnceLock<Option<rune_json::Document<'static>>>` so `crates/basepass-app/src/main.rs` continues compiling without any raw hex literals in `basepass-theme`.
4. **Lucide v1.47.0 canonical names & aliases:** Extracted 59 canonical SVGs (including `lock-open`, `fingerprint-pattern`, `triangle-alert`, `ellipsis`) and emitted alias functions & static `Icon` descriptors for `unlock`, `fingerprint`, `alert_triangle`, `more_horizontal`, and `trash_2`.

---

## Requests for Integrator / Other Lanes

1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Add `"json"` and `"woff2"` to workspace `rune` features so `basepass-app` and `basepass-theme` share unified WOFF2 decoding and JSON theme parsing.
   - Move `rune-kit-core` (`default-features = false`) and `rune-headless` (both pinned to the exact workspace `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"`) into `[workspace.dependencies]` and switch `crates/basepass-theme/Cargo.toml` to `.workspace = true`.
2. **Verification commands for integrator:**
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p xtask -p basepass-theme`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p xtask -- tokens --check`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p xtask -- brand --check`
   - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check`
3. **`basepass-app` (Wave 2):** Migrate `crates/basepass-app/src/main.rs` from `palette(ThemeMode)` + `rune::tok::theme` to `basepass_theme::kit_theme()`, `fonts::FONTS`, and `fonts::FAMILIES` (`AppSpec::fonts` / `AppSpec::families`).

---

## Post-quantum

W1-THEME is a pure design-token, typography, icon, and code-generation lane (`basepass-theme`, `xtask` token generator, static CSS/Swift/Kotlin token assets). It performs no key exchange, encryption, signing, or network TLS operations, adds no classical or post-quantum cryptographic crates, and touches no cryptographic seams. No cryptographic algorithms are introduced or modified by this lane.

### Still classical
- None (this lane contains no cryptographic primitives).

---

## Open Questions

- None blocking wave-1 integration. In wave 2, confirm whether `basepass-app` should keep `#[rustfmt::skip]` on `pub mod icons;` or have `cargo xtask tokens` emit multi-line formatted `Icon` literals if `rustfmt` enforcement without skip attributes is preferred.
