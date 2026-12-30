# Wave 8 Lane Report — `UI-1B` (Shared Components, Window Chrome, Tray P2 Mark & App Icon)

## 1. Lane & Base SHA

- **Lane:** `UI-1B` (Phase 1 — NO-COMPILE writer; compiled and verified by `UI-3`)
- **Base Commit SHA:** `7da8970` (`main`)
- **Seam Implemented:** `W8-S2` (`docs/contracts/wave-8.md` §4.2, §5.2) coded strictly against frozen Seam `W8-S1` (`§4.1`)
- **Owned Files Touched (10 / 10):**
  1. `crates/basepass-app/src/views/components/mod.rs` *(NEW)*
  2. `crates/basepass-app/src/views/components/avatar.rs` *(NEW)*
  3. `crates/basepass-app/src/views/components/field_card.rs` *(NEW)*
  4. `crates/basepass-app/src/views/components/status_pill.rs` *(NEW)*
  5. `crates/basepass-app/src/views/components/titlebar.rs` *(NEW)*
  6. `crates/basepass-app/src/desktop/shortcuts.rs` *(MODIFIED)*
  7. `crates/basepass-app/src/desktop/tray.rs` *(MODIFIED)*
  8. `crates/basepass-app/src/desktop/mod.rs` *(MODIFIED)*
  9. `crates/basepass-app/src/main.rs` *(MODIFIED)*
  10. `lane-reports/W8-UI-1B.md` *(NEW)*

Zero files outside `UI-1B`'s §3 ownership table were created or modified (`xtask/`, `assets/`, `platforms/`, `Cargo.toml`, `crates/basepass-theme/`, and `crates/basepass-app/src/views/mod.rs` untouched).

---

## 2. Seam `W8-S2` Items Implemented (Exact Signatures)

### `crates/basepass-app/src/views/components/mod.rs`
```rust
pub mod avatar;
pub mod field_card;
pub mod status_pill;
pub mod titlebar;

pub use avatar::{AvatarSize, monogram_avatar};
pub use field_card::{FieldCard, FieldRow, field_card, field_row, tag_chips_row};
pub use status_pill::{PillTone, status_pill};
pub use titlebar::{drag_strip, titlebar_row};
```

### `crates/basepass-app/src/views/components/avatar.rs`
```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarSize { Sm, Lg }

#[must_use]
pub fn monogram_initials(title: &str) -> String;

#[must_use]
#[inline]
pub fn monogram_avatar(
    key: impl Into<String>,
    title: &str,
    size: AvatarSize,
    k: &Kit,
    ext: &BasePassExt,
) -> El;
```

### `crates/basepass-app/src/views/components/field_card.rs`
```rust
pub struct FieldCard { /* private */ }
impl FieldCard {
    #[must_use] pub fn new(key: impl Into<String>) -> Self;
    #[must_use] pub fn title(mut self, title: impl Into<String>) -> Self;
    #[must_use] pub fn gap(mut self, points: f32) -> Self;
    #[must_use] pub fn child(mut self, child: El) -> Self;
    #[must_use] pub fn children(mut self, children: impl IntoIterator<Item = El>) -> Self;
    #[must_use] pub fn well(mut self) -> Self;
    #[must_use] pub fn build(self, k: &Kit, ext: &BasePassExt) -> El;
}
#[must_use] pub fn field_card(key: impl Into<String>) -> FieldCard;

pub struct FieldRow { /* private */ }
impl FieldRow {
    #[must_use] pub fn new(key: impl Into<String>, label: impl Into<String>, value: El) -> Self;
    #[must_use] pub fn label_width(mut self, width: f32) -> Self;
    #[must_use] pub fn stacked(mut self, stacked: bool) -> Self;
    #[must_use] pub fn trailing(mut self, trailing: El) -> Self;
    #[must_use] pub fn build(self, k: &Kit) -> El;
}
#[must_use] pub fn field_row(key: impl Into<String>, label: impl Into<String>, value: El) -> FieldRow;

#[must_use]
pub fn tag_chips_row(key: impl Into<String>, tags: &[String], k: &Kit) -> El;
```

### `crates/basepass-app/src/views/components/status_pill.rs`
```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PillTone { Muted, Accent, Success, Warning, Danger }

#[must_use]
#[inline]
pub fn status_pill(
    key: impl Into<String>,
    label: impl Into<String>,
    icon_glyph: Option<&'static Icon>,
    tone: PillTone,
    k: &Kit,
    ext: &BasePassExt,
) -> El;
```

### `crates/basepass-app/src/views/components/titlebar.rs`
```rust
#[must_use]
#[inline]
pub fn drag_strip(key: impl Into<String>, leading_inset: f32) -> El;

#[must_use]
#[inline]
pub fn titlebar_row(
    key: impl Into<String>,
    leading_inset: f32,
    title: Option<&str>,
    trailing: Option<El>,
    k: &Kit,
) -> El;
```

### `crates/basepass-app/src/desktop/shortcuts.rs`
```rust
#[must_use]
pub const fn desktop_chrome() -> Chrome; // macOS traffic_lights updated to Some((14.0, 12.0))

#[must_use]
pub fn format_shortcut_hint(key: &str) -> String; // "⌘{key}" on macOS, "Ctrl+{key}" elsewhere
```

### `crates/basepass-app/src/desktop/tray.rs`
```rust
#[must_use]
pub fn build_tray_icon() -> TrayIcon; // 1x 22x22 + 2x 44x44 MARK_XS_MONO template bitmaps
```

### `crates/basepass-app/src/desktop/mod.rs` & `crates/basepass-app/src/main.rs`
- `configure_app_desktop_shell(app)` and `is_headless_cli_invocation()` guard against `rune::is_headless()` and all Rune tooling CLI flags (`--scene`, `--list-scenes`, `--list-keys`, `--tree`, `--snap`, `--script`, `--trace`, `--strip`, `--video`, `--help`, `-h`, plus `=` variants).
- `main.rs` sets the native OS app icon via `rune::set_app_icon_choice(rune::AppIcon::Image(basepass_theme::brand::APP_ICON_PNG.to_vec()))` only on non-headless launches (`!rune::is_headless() && !is_headless_cli_invocation()`).

---

## 3. Rune Guidance Rules Cited & Applied

1. **`rune` skill (`rune.md`):**
   - **Rule §1 / §3 (Keys & structural stability):** Every element and sub-element across `avatar`, `field_card`, `status_pill`, and `titlebar` carries an explicit, deterministic, hierarchically scoped `.key(...)` (`{key}/initials`, `{key}/title`, `{key}/label`, `{key}/value`, `{key}/trailing`, `{key}/tag-{idx}`, `{key}/icon`, `{key}/inset`, `{key}/drag`) so `RUNE_STRICT_KEYS=1` reports zero warnings.
   - **Rule §2 (Centering & flex sizing):** `monogram_avatar` uses `.w(dim).h(dim).min_w(dim).min_h(dim).center()` to avoid flex squashing; `FieldRow` wraps its growing value in `.grow(1.0).min_w(0.0)` and constrains the label column with `.truncate().w(self.label_width).min_w(self.label_width)`.
   - **Rule §5 (Window chrome & drag regions):** `titlebar::drag_strip` and `titlebar::titlebar_row` apply `.window_drag()` strictly to empty drag spacers and bare non-interactive titles, leave `leading_inset` spacers undecorated, and isolate trailing interactive clusters inside `.no_window_drag()`.
   - **Rule §6 (Accessibility):** Decorative elements (monogram tiles, pill glyphs, titlebar drag/inset spacers) are marked `.a11y_hidden()`; status pills always pair semantic color with text and optional glyph (WCAG 1.4.1).
2. **`REACT.md`:**
   - **Pure view builders & no side-effectful view construction:** All components in `views/components/` are pure functions/builders taking `(&Kit, &BasePassExt)` with zero runtime I/O, zero stateful hidden hooks, and zero idle animations.
   - **Composition via `El` children:** `FieldCard`, `FieldRow`, and `titlebar_row` accept caller-provided `El` slots so downstream lanes compose native `rune-kit-core` controls without coupling shared chrome to `AppState`.
3. **`api-index.md`:**
   - **`El::flex_wrap` vs `El::wrap` (`api-index.md` El Layout / Text Wrap):** `tag_chips_row` uses `row().flex_wrap().gap(6.0)` because `El::wrap()` only wraps text elements and emits a debug perf warning on non-text containers.
   - **`El::nowrap` (`api-index.md` Text Wrap):** Used on avatar initials, card uppercase headers, tag chips, and status pill labels (verified exact method name in `crates/rune-el/src/el/text/wrap.rs`).
   - **`El::truncate` (`api-index.md` Text Wrap):** Used on `FieldRow` labels and `titlebar_row` titles; explicit `.min_w(...)` follows `.truncate()` where a fixed column floor (`92 pt`) must be preserved.
   - **`El::text_case(TextCase::Uppercase)` (`api-index.md` Text):** Used on optional `FieldCard` section titles while preserving authored source text for accessibility/copy.
   - **`rune::text::icon_coverage(&Icon, u32) -> Vec<u8>` & `TrayIcon::rgba().with_rgba().point_size(22.0, 22.0).template(true)`:** Used in `tray.rs` for crisp 1×/2× P2 Diamond Ring template tray icons.
   - **`rune::set_app_icon_choice(rune::AppIcon::Image(...))` & `rune::is_headless()`:** Used in `main.rs` and `desktop/mod.rs`.
4. **`kit-api-index.md`:**
   - **Semantic token discipline (`Kit::c`, `Kit::ty`, `Kit::alpha`, `Kit::text`, `Kit::text_size`, `Kit::is_increased_contrast`):** Zero raw hex literals; all surfaces, borders, inks, and semantic tones read `Kit` / `BasePassExt`, scale typography via `k.text(...)` / `k.text_size(...)`, and upgrade translucent hairline borders to solid semantic borders under `k.is_increased_contrast()`.
5. **`memory.md`:**
   - **Zero persistent heap caches or leaked handles in views:** Component builders allocate only the immediate `El` tree; conditional sub-keys (`inset_key`, `title_key`, `trailing_key`, `icon_key`) avoid unnecessary per-frame `String` allocations when optional slots are `None` or empty.
   - **Headless isolation:** Guarding tray, worker, IPC/SSH sockets, and OS app-icon calls behind `!rune::is_headless() && !is_headless_cli_invocation()` prevents background threads or OS handles from leaking during headless `--tree`/`--snap`/`--script` runs.
6. **`rust-best-practices.md`:**
   - **§1 (De-monomorphization / `momo` split):** Public generic constructors (`monogram_avatar`, `tag_chips_row`, `status_pill`, `drag_strip`, `titlebar_row`) are thin `#[inline]` wrappers delegating immediately to private non-generic `*_inner` functions.
   - **§4 (Slice iteration / bounds-check elimination):** `tray::rasterize_brand_mark_rgba` uses `rgba.chunks_exact_mut(4).zip(&coverage)` instead of indexed pixel writes.
   - **§5 (Zero `unsafe`, zero stubs, `#[must_use]` hygiene):** Every pure constructor carries `#[must_use]`, `#![forbid(unsafe_code)]` holds across all files, and unit tests cover pure helpers (`monogram_initials`, palette determinism, `desktop_chrome`, `format_shortcut_hint`, `rasterize_brand_mark_rgba`, `is_headless_cli_arg`).

---

## 4. Summary of Changes & Mockup / Ruling Alignment

- **`views/components/avatar.rs`:** Matches `design/ui-mock/basepass-ui-mock.html` `.ico` (`32×32`, `radius: 8`, `13 pt` Space Grotesk 600) and `.ico-lg` (`44×44`, `radius: 12`, `17 pt` Space Grotesk 600). Extracts deterministic 1–2 char monograms (handling multi-word titles, camelCase like `GitHub -> GH` / `BasePass -> BP`, bare domains/URLs, and empty fallback `"?"`) and hashes case-insensitively with FNV-1a across 5 harmonious `Kit`/`BasePassExt` semantic palettes (Faience soft, Success soft, Info soft, Warning soft, Neutral `layer_02`).
- **`views/components/field_card.rs`:** Matches mockup `.field` (`k.c.bg_base` or `ext.surface_well` via `.well()`, `1 pt` `k.c.border_muted`, `radius(10.0)`, `px(12.0).py(10.0)`, default `gap(8.0)`) and `.frow` (`92 pt` `metrics::FIELD_LABEL_W` label in `11.5 pt` `k.c.text_faint`, growing value, trailing compact actions, plus `.stacked(true)` for narrow mobile viewports). `tag_chips_row` renders wrapping `11 pt` quiet tag pills (`px(8.0).py(3.0).radius(6.0)`).
- **`views/components/status_pill.rs`:** Implements compact `px(7.0).py(2.0).radius(6.0)` pills (`11 pt` Inter 500 + optional `11 pt` icon) for `Muted` (e.g., Ruling #4 subtle lock-screen PQ badge), `Accent`, `Success`, `Warning`, and `Danger`.
- **`views/components/titlebar.rs`:** Implements `38 pt` (`metrics::TITLEBAR_H`) `drag_strip` and `titlebar_row` shared across lock screen, 3-pane workspace, and secondary views.
- **`desktop/shortcuts.rs`:** Updates macOS `desktop_chrome()` `traffic_lights` from `(14.0, 14.0)` to `(14.0, 12.0)` so `14 pt` macOS traffic lights center vertically inside the `38 pt` titlebar (`(38 - 14) / 2 = 12 pt`). Adds OS-aware `format_shortcut_hint(key)` (`"⌘K"` on macOS, `"Ctrl+K"` on Linux/Windows).
- **`desktop/tray.rs`:** Replaces hand-drawn `rasterize_shield_mask` with `rune::text::icon_coverage(&basepass_theme::brand::MARK_XS_MONO, px)` rasterized at `22×22` (1×) and `44×44` (2×) white-RGB + coverage-alpha template bitmaps (`point_size(22.0, 22.0).template(true)`).
- **`desktop/mod.rs` & `main.rs`:** Expands `is_headless_cli_invocation()` to catch all Rune tooling flags (`--list-keys`, `--script`, `--trace`, `--strip`, `--video`, and `=` forms; fixes Review Violation R9), reinforces `rune::is_headless()` guards in `configure_app_desktop_shell` and `main.rs`, and sets the OS app icon to `basepass_theme::brand::APP_ICON_PNG` on interactive launches.

---

## 5. Window-Drag & Platform Hygiene Verification

- **38 pt Titlebar & Traffic Lights:** `drag_strip` and `titlebar_row` lock height to `metrics::TITLEBAR_H` (`38.0 pt`); macOS `desktop_chrome()` sets `traffic_lights: Some((14.0, 12.0))`, while non-macOS keeps `Chrome { full_size_content: false, traffic_lights: None, drag_regions: false }`.
- **Drag Region Isolation (§2.3):** `.window_drag()` appears ONLY on the empty growing drag spacer and optional bare non-interactive title. The `leading_inset` spacer never carries `.window_drag()`, and trailing interactive controls are wrapped in `.no_window_drag()`.
- **Accessibility & Contrast:** Decorative avatars, pill icons, and titlebar spacers are `.a11y_hidden()`; pills always pair color with text/icon (WCAG 1.4.1); all borders tighten to solid semantic tokens under `k.is_increased_contrast()`; all typography/icon sizes scale via `k.text(...)` / `k.text_size(...)`.
- **Zero Forbidden Patterns:** Static regex verification confirmed zero raw hex literals (`#rrggbb`), zero Unicode UI emojis, zero `unsafe`, zero `todo!()` / `unimplemented!()`, and zero `dbg!()` across all 9 touched Rust files.

---

## 6. Post-Quantum Cryptography Attestation

Zero cryptographic primitives, key derivation, vault encryption (`XChaCha20-Poly1305` / `SQLCipher` / `Argon2id`), post-quantum key exchange (`X-Wing`), signatures (`ML-DSA-65`), memory zeroization (`ZeroizingVaultState`), or server-free client architecture boundaries were modified by Lane `UI-1B`.

---

## 7. Deviations from Contract & Why

1. **`El::flex_wrap()` in `tag_chips_row` (vs prose `row().wrap()` in §5.2 item 2):** In `anomalyco/rune` (rev `9f5126a8`), `El::wrap()` only applies to text elements and logs a debug performance warning when called on a flex row (`crates/rune-el/src/el/text/wrap.rs:24-39`). `El::flex_wrap()` (`crates/rune-el/src/el/layout/spacing.rs:43`) is the correct Rune API for wrapping flex children onto multiple lines. Public signature `tag_chips_row` is 100% unchanged.
2. **`El::nowrap()` (vs prose `.no_wrap()`):** Used Rune's actual method name `El::nowrap()` (`crates/rune-el/src/el/text/wrap.rs:78`) across all component text nodes.

---

## 8. Open Questions & Handoff Notes for `UI-3`

1. **`crates/basepass-app/src/views/mod.rs`:** Add `pub mod components;` so `UI-2A`..`UI-2F` can import `crate::views::components::*` (per §3, `views/mod.rs` is owned by `UI-3`).
2. **Root `Cargo.toml`:** Add `"png"` to `[workspace.dependencies] rune.features` so `rune::set_app_icon_choice(AppIcon::Image(basepass_theme::brand::APP_ICON_PNG.to_vec()))` decodes PNG on Linux and Windows without `--features tooling` (per §5.9).
3. **`crates/basepass-app/tests/desktop_headless.rs`:** Update the macOS `desktop_chrome().traffic_lights` expectation from `Some((14.0, 14.0))` to `Some((14.0, 12.0))` (already planned in §5.9).
4. **Cross-lane note (`UI-1A`):** Contract §4.1 line 379 showed `.no_wrap()` in the `brand.rs` reference snippet; confirm `crates/basepass-theme/src/brand.rs` uses Rune's actual `.nowrap()` method when compiling `UI-1A` + `UI-1B`.
5. **No-compile reminder:** Per hard lane rules, no `cargo` commands were run by `UI-1B`. Please run the full §8.1 `fmt` / `check` / `clippy -D warnings` / `RUNE_STRICT_KEYS=1 test` gate during integration.
