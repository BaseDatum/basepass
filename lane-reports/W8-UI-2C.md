<!--
SPDX-FileCopyrightText: 2026 BaseDatum
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# Wave 8 Lane Report — `UI-2C` (Item Detail Inspector, TOTP Well, Generator & Attachments)

> Mandatory lane preamble (`docs/contracts/wave-8.md` §1.1):
> Read the rune skill, REACT.md, api-index.md, kit-api-index.md, memory.md and rust-best-practices.md in full before writing code; cite the rules you applied in your lane report.

---

## 1. Lane, Base SHA & Owned Files Changed

- **Lane:** `UI-2C` (Phase 2 — NO-COMPILE writer; compiled and gated by `UI-3`)
- **Base commit (`main`):** `7da8970` (`docs(contracts): add frozen Wave 8 UI remediation contract, UI review and rulings`)
- **Mode:** NO-COMPILE writer (zero `cargo` or build commands executed; every Rune, `rune-kit-core`, `basepass-theme`, and `basepass-core` API verified directly against pinned `anomalyco/rune@9f5126a8ce8e92dda7b061b36487900e30b3219a` and in-tree Phase 1 sources, plus static Python hygiene audits).

### Owned Files Touched (5 / 5 assigned in Contract §3, zero out-of-scope edits)

1. `crates/basepass-app/src/views/detail.rs` *(modified)*
2. `crates/basepass-app/src/views/totp_well.rs` *(modified)*
3. `crates/basepass-app/src/views/generator.rs` *(modified)*
4. `crates/basepass-app/src/views/attachments.rs` *(modified)*
5. `lane-reports/W8-UI-2C.md` *(NEW — this report)*

Zero files outside `UI-2C`'s §3 ownership table were created or modified (`xtask/`, `assets/`, `platforms/`, `Cargo.toml`, `state.rs`, `views/mod.rs`, `crates/basepass-theme/`, and uncommitted Phase 1/sibling lane files untouched).

---

## 2. Seams Consumed & Implemented (Exact Signatures)

### Consumed from Seam `W8-S1` (`crates/basepass-theme`, `UI-1A`)
- `basepass_theme::brand::mark_mono_l(size: f32, color: Color) -> El` (empty detail placeholder mark)
- `basepass_theme::metrics::TOUCH_TARGET_MIN: f32` (`44.0 pt` compact mobile floor in `generator::compact_main_view`)
- `basepass_theme::BasePassExt` fields:
  - `secret_alpha: Color`, `secret_digit: Color`, `secret_symbol: Color`, `totp_urgent: Color`
  - `primary_glow: Color`, `surface_well: Color`
  - `display_h2: TextStyle`, `secret_mono: TextStyle`, `totp_hero: TextStyle`, `section_label: TextStyle`, `phone_title: TextStyle`, `item_title: TextStyle`, `item_subtitle: TextStyle`, `generator_mono: TextStyle`
- `basepass_theme::icons::{raw::*, file, paperclip, clock}`

### Consumed from Seam `W8-S2` (`crates/basepass-app/src/views/components/`, `UI-1B`)
- `components::titlebar::drag_strip(key: impl Into<String>, leading_inset: f32) -> El` (`detail/titlebar-drag`, `generator/titlebar-drag`)
- `components::avatar::{AvatarSize, monogram_avatar(key: impl Into<String>, title: &str, size: AvatarSize, k: &Kit, ext: &BasePassExt) -> El}` (`detail/avatar` at `AvatarSize::Lg` = `44x44 pt`)
- `components::field_card::{FieldCard, FieldRow, tag_chips_row}`:
  - `FieldCard::new(key).title(...).gap(...).child(...).children(...).well().build(k, ext)`
  - `FieldRow::new(key, label, value).trailing(...).build(k)`
  - `tag_chips_row(key: impl Into<String>, tags: &[String], k: &Kit) -> El`
- `components::status_pill::{PillTone, status_pill(key, label, icon_glyph, tone, k, ext) -> El}`

### Consumed from Frozen Seam `W8-S3` (`crates/basepass-app/src/state.rs`, `UI-3`)
- `AppState::open_and_fill_selected(&mut self, tx: &mut Tx)` — wired on `detail/open-fill-btn` for `ItemType::Login` per Owner Ruling #3.

### Implemented / Preserved Public Exports by `UI-2C`
- `crates/basepass-app/src/views/detail.rs`:
  - `pub const CONCEALED_MASK: &str = "••••••••••••";`
  - `pub fn build_password_spans(secret: &str, ext: &BasePassExt) -> Vec<Span>`
  - `pub fn view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
- `crates/basepass-app/src/views/totp_well.rs`:
  - `pub const TOTP_URGENT_SECS: u32 = 5;`
  - `pub fn qr_canvas(matrix: &QrMatrix, target_size_pt: f32, accessible_label: &str, k: &Kit) -> El`
  - `pub fn format_totp_code(code: &str) -> String`
  - `pub fn view(unlocked: &ZeroizingVaultState, totp: &TotpSecret, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
- `crates/basepass-app/src/views/generator.rs`:
  - `pub fn popover_trigger_and_overlay(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
  - `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` *(NEW — Seam W8-S3)*
  - `pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` *(NEW — Seam W8-S3)*
- `crates/basepass-app/src/views/attachments.rs`:
  - `pub fn section_view(unlocked: &ZeroizingVaultState, attachments: &[AttachmentMeta], k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`

**Phase 1 Seam Verification:** All Phase 1 (`W8-S1` / `W8-S2`) signatures in `crates/basepass-theme/src/lib.rs`, `brand.rs`, and `crates/basepass-app/src/views/components/*.rs` match Contract §4.1 and §4.2 (with Phase 1's documented `Family::Display -> fonts::DISPLAY` and `El::no_wrap -> El::nowrap` / omission fixes). No mismatches found against `UI-2C`.

---

## 3. Rune Guidance Rules Applied (Cited by Doc & Section)

1. **`rune` skill (`/Users/sky/.theuth/skills/rune.md`):**
   - **§2.4 #1–#2 (Scoped unique sibling keys & `strict_keys`):** Every element, divider, strength segment, switch row, passkey row, and attachment row carries a deterministic, hierarchically scoped `.key(...)` (e.g., `detail/field/{slug}/copy-btn`, `detail/credentials-card/div-{idx}`, `attachments/row/{att_id}/preview-btn`). Mutually exclusive branches (`detail/notes` in read-only vs edit mode; `detail/titlebar-drag` in active vs empty state) never collide as siblings.
   - **§2.4 #3–#4 (`el()` is a flex row; `flex-shrink: 0` default; text does not wrap unless `.wrap()` is set):** Children placed inside `FieldRow`'s `el().grow(1.0).min_w(0.0)` wrapper explicitly set `.grow(1.0).min_w(0.0)` / `.w_full()` with `.truncate()` (single-line values) or `.wrap()` (multi-line notes and revealed passwords) so no row overflows horizontally.
   - **§2.4 #5 (Bounded scroll viewport `.min_h(0.0)`):** Every flex ancestor chain above `.scroll(ScrollSpec::default())` (`detail/root -> detail/scroll`, `generator/root -> generator/scroll`, `generator/compact-root`, `generator/body`) carries `.min_h(0.0)` so scroll viewports never collapse or overflow.
   - **§2.4 #6 (Centering & `El::align` applies only to text):** Used `.align(Align::Center)` on centered generator preview `text`/`rich` elements, `.self_center()` on centered column cards (`generator/content`, `totp/qr-account`), and `.items_center()` / `.justify_between()` on flex rows.
   - **§2.4 #7 (Window drag discipline):** Mounted `38 pt` `drag_strip` exclusively at the top of `detail/root`, `detail/empty`, and `generator/root`; wrapped `detail/actions` in `.no_window_drag()`; never placed `.window_drag()` on scroll containers or interactive rows.
   - **§2.4 #12 (`.press_on_return(true)` & `.return_inserts_newline(true)`):** All buttons/icon-buttons set `.press_on_return(true)`; `TextArea` (`detail/notes` in edit mode) keeps `.return_inserts_newline(true)`.
   - **§5.1 (Zero file I/O in the frame loop):** Preserved `attachments::spawn_handle_upload` background reader thread (`FileDialogOptions::add_to_recent(false)`, 64 MiB upload cap, 2 MiB RAM preview cap).
2. **`REACT.md`:**
   - **Mental model & React habits #6, #8, #10, #11:** Pure `fn(&ZeroizingVaultState, &Kit, &BasePassExt, ...) -> El` builders with zero hover state in `AppState`, zero hidden hooks, and read-only selectable `text(...)` for `detail/notes` when `!editing` (fixes Review Violation R8 where mounting `TextArea` in read-only mode stole keyboard focus and blocked `/` search shortcuts).
3. **`docs/api-index.md`:**
   - Verified `El::radial_gradient([f32; 2], impl Into<RadialRadius>, impl AsRef<[(f32, Color)]>)` (`crates/rune-el/src/el/visuals/paint.rs:156`, `crates/rune-shape/src/gradient.rs:15`) for the subtle top-right Faience glow on `detail/root`.
   - Verified `El::nowrap`, `El::wrap`, `El::flex_wrap`, `El::truncate`, `El::selectable`, `El::align`, `El::no_window_drag`, `El::a11y_hidden`, `El::live_range_value`, `El::live_w_frac`, and `Tx::open_url(&str)`.
4. **`docs/kit-api-index.md` & `rune-kit-core@9f5126a`:**
   - Verified `ButtonVariant` (`crates/rune-kit-core/src/controls/actions/skin.rs:6-18`) has `Contrast` (not `Primary`) for BasePass's Faience primary fill (`k.c.bg_contrast` / `k.c.text_contrast`).
   - Verified `Switch::hide_label()`, `Switch::track_on_color(Color)`, `Slider::hide_label()`, `ProgressCircle::{size, thickness, color, track_color, label, value_text}`, `IconButton::{control_size, help, label, pressed}`, and `SegmentedControl::new`.
5. **`docs/memory.md`:**
   - **Zero work at rest (`Live<f32>` TOTP updates):** Preserved `.live_range_value(&unlocked.views.totp.progress)` on `totp/ring` and `.live_w_frac(&unlocked.views.totp.progress)` on `totp/live-bar-fill` so countdown ticks paint without view rebuilds until the second boundary / urgency transition.
   - **Zero UI-thread I/O & zeroization:** Preserved `Zeroizing` buffers and volatile RAM-only attachment previews (`clear_preview` on close/lock).
6. **`docs/rust-best-practices.md`:**
   - **§2 (Allocation reuse):** Used `target.clone_into(&mut p.separator)` in `generator::separator_button` and pre-sized `Vec::with_capacity` / `String::with_capacity` in `build_divided_card` and `metadata_footer`.
   - **§3 (Zero-alloc ASCII case folding):** Replaced `mime.to_ascii_lowercase()` allocation in `attachments::is_text_like_mime` with zero-allocation `eq_ignore_ascii_case` byte prefix & MIME checks.
   - **§6 (`#![forbid(unsafe_code)]`):** Zero `unsafe` across all 4 files; zero raw hex color literals; zero Unicode emojis.

---

## 4. Summary of Changes & Mockup / Ruling Alignment

- **`views/detail.rs`:**
  - Surface polarity matches `basepass-ui-mock.html` `.det`: `k.c.layer_01` (`--surf`) outer pane with subtle top-right Faience radial glow (`ext.primary_glow`), `38 pt` `detail/titlebar-drag`, and recessed `FieldCard` groups (`k.c.bg_base`, `1 pt` `k.c.border_muted`, `radius: 10 pt`) with `1 pt` internal hairlines and `92 pt` `FieldRow` labels (`11.5 pt` `k.c.text_faint`).
  - Header (`detail/header`, `px(24).pt(4).pb(16)`): `44x44 pt` `monogram_avatar("detail/avatar", ..., AvatarSize::Lg)`, `20/26` Space Grotesk 600 title (`ext.display_h2`), quiet `"{item_type} · {vault_name} · rev {rev}"` subtitle, and `.no_window_drag()` action cluster featuring **`Open & fill`** (`key("detail/open-fill-btn")`, `ButtonVariant::Contrast`, `EXTERNAL_LINK`, calls `s.open_and_fill_selected(tx)` per Ruling #3), **`Edit`** (`Outline`), favorite star, trash/restore, and generator popover trigger.
  - Credentials card groups Username, Password (concealed `CONCEALED_MASK` / syntax-colored `rich` + inline 4-segment `26x3 pt` strength bar paired with WCAG 1.4.1 text label + compact `Show`/`Hide` and `Copy` micro-buttons), and Website URLs (with `passkey too` `status_pill`, browser `Open` button via `tx.open_url`, and `Copy`).
  - Added dedicated `detail/passkeys-card` when a Login has attached passkeys (displaying `ML-DSA-*` PQ vs classical algorithm `status_pill`).
  - Replaced read-only `TextArea` with calm selectable wrapped `text(...)` (`key("detail/notes")`) inside `detail/notes-card`; `TextArea` with `.return_inserts_newline(true)` now mounts exclusively in `editor_body` (`editing == true`).
  - Replaced noisy stacked tag badges with `components::tag_chips_row("detail/tags", ...)` inside `detail/tags-card` plus quiet civil-date metadata footer (`Created DD Mon YYYY · ... · rev N`).
- **`views/totp_well.rs`:**
  - Rebuilt `"detail/totp"` on `FieldCard::new("detail/totp").well()` (`ext.surface_well`, `radius: 10 pt`, `px(14).py(12)`), uppercase `"ONE-TIME PASSWORD"` (`ext.section_label`) + issuer/account caption, `24/30` JetBrains Mono `ext.totp_hero` grouped code (`totp_urgent` when `<= 5 s`), `32 pt` `ProgressCircle` (`totp/ring`) + `status_pill("totp/countdown", ...)` (retaining `"Expiring"` urgency text + `TRIANGLE_ALERT` icon per WCAG 1.4.1 & `views_headless.rs`), QR & Copy icon buttons, and subtle `2 pt` `Live<f32>` bottom bar.
  - Restyled `totp/qr-modal` using `FieldCard` while preserving `qr-canvas` and all `totp/*` keys.
- **`views/generator.rs`:**
  - Styled `.gen` preview well (`key("generator/preview-well")`) with `ext.surface_well`, `1 pt` border, `radius(12.0)`, `padding(12.0)`, and centered syntax-colored `ext.generator_mono` (`17/22`, `+0.68 pt` tracking).
  - Full-width `justify_between` native `Switch` toggle rows (`.hide_label()`, Faience `.track_on_color(k.c.bg_accent)`) matching mockup `.tg`, native `Slider` controls (`8..=64` password length, `3..=10` passphrase words, `4..=16` PIN digits) with concise tabular readout (`Length N · ~X bits`), Passphrase `Capitalize words` switch + compact separator selector (`-`, `Space`, `.`, `_`) + wordlist selector, and quiet `status_pill` strength meter + sleek `4 pt` `Progress` bar.
  - Implemented standalone `pub fn main_view` (desktop, with `38 pt` `generator/titlebar-drag`, centered `max_w(540)` card) and `pub fn compact_main_view` (mobile, `ext.phone_title`, `>= 44 pt` touch targets) for `NavSection::Generator`.
- **`views/attachments.rs`:**
  - Wrapped attachments inside recessed `FieldCard::new("attachments/section")` with quiet uppercase header, `status_pill` count, and `1 pt` hairline row dividers (`attachments/div-{idx}`) replacing nested bordered sub-cards and `border_gradient` rims.
  - Restyled `attachments/preview-modal` with quiet `status_pill` metadata and `FieldCard::well()` RAM preview wells.

---

## 5. Window-Drag & Platform Hygiene Verification

- **`38 pt` drag strips:** Mounted via `components::titlebar::drag_strip("detail/titlebar-drag", 0.0)` on both `detail/root` and `detail/empty`, and `drag_strip("generator/titlebar-drag", 0.0)` on `generator/root`.
- **Strict `.window_drag()` isolation (§2.3):** Zero `.window_drag()` calls inside any scroll view, field card, or interactive row; `detail/actions` explicitly opts out with `.no_window_drag()`.
- **Mobile touch targets (`>= 44 pt`):** Every switch row, separator/wordlist button, and action button in `generator::compact_main_view` enforces `.min_h(metrics::TOUCH_TARGET_MIN)` (`44.0 pt`).
- **Accessibility & Contrast (WCAG 1.4.1):** Password strength bar, TOTP countdown urgency (`<= 5 s`), passkey algorithm tags, generator strength meter, and RAM preview badge all pair color with explicit text labels and/or Lucide icons; hairline borders tighten from `k.c.border_muted` to `k.c.border_base` under `k.is_increased_contrast()`.
- **Static hygiene audit:** Verified zero raw hex literals (`#rrggbb` / `#rrggbbaa`), zero Unicode UI emojis, zero `unsafe`, zero `todo!()` / `unimplemented!()`, and balanced delimiters across all 4 owned Rust files.

---

## 6. Post-Quantum Cryptography Attestation

**Attested:** Zero cryptography, vault encryption, key derivation, storage, or network boundaries were modified. X-Wing (`X25519 + ML-KEM-768`), `ML-DSA-65`, XChaCha20-Poly1305, Argon2id, SQLCipher, `ZeroizingVaultState`, concealed clipboard zeroization, and the server-free Private Base client architecture remain 100% untouched.

---

## 7. Deviations from Contract & Why

1. **`ButtonVariant::Primary` -> `ButtonVariant::Contrast` (`detail.rs:274`):**
   - Contract §5.5 line 870 references `ButtonVariant::Primary` for `detail/open-fill-btn`. Verified directly against pinned `rune@9f5126a` (`crates/rune-kit-core/src/controls/actions/skin.rs:6-18`) that `ButtonVariant::Primary` does not exist; `ButtonVariant::Contrast` is BasePass's canonical Faience primary button (`k.c.bg_contrast = primary`, `k.c.text_contrast = primary_fg`).
2. **Kept 3-way `"Password" / "Passphrase" / "PIN"` in `generator/mode` (`generator.rs`):**
   - Contract §5.5 line 889 showed `&["Password", "Passphrase"]`, while existing `views_state::switch_generator_mode` and `tests/views_headless.rs:257-271` exercise mode index `2` (`PIN`). Retaining all 3 segments preserves existing PIN generation functionality and keeps `views_headless.rs` green without regressions.
3. **Icon-only Sparkles trigger for `generator/trigger-btn` (`generator.rs`):**
   - Rendered `"generator/trigger-btn"` as a quiet `IconButton` (`SPARKLES`, `.label("Password Generator")`, `.help(...)`, `.press_on_return(true)`) instead of a wide text button so `detail/header` keeps the mockup's serene `Edit` + `Open & fill` button hierarchy and generous `detail/title` width (`>= 250 pt` even on tablet splits), while preserving `"generator/trigger-btn"` for `views-generator` and `views_headless.rs`.

---

## 8. Open Questions & Handoff Notes for `UI-3`

1. **`crates/basepass-app/src/views/mod.rs`:** Add `pub mod components;` so `detail.rs`, `totp_well.rs`, `generator.rs`, and `attachments.rs` resolve `crate::views::components::*`.
2. **`crates/basepass-app/src/state.rs` (Seam `W8-S3`):** Implement `AppState::open_and_fill_selected(&mut self, tx: &mut Tx)` per §4.3 / §5.9 (called by `detail/open-fill-btn` in `detail.rs`).
3. **`crates/basepass-app/src/lib.rs` / `views/workspace.rs`:** Route `NavSection::Generator` to `views::generator::main_view(unlocked, k, ext)` on desktop (and `views::generator::compact_main_view(unlocked, k, ext)` on phone via `UI-2F`). When switching into `NavSection::Generator` for the first time, consider ensuring `unlocked.views.generator.preview` is pre-populated (e.g., `if u.views.generator.preview.is_none() { u.views.generator.regenerate(); }`) so the `.gen` preview well opens immediately with a live generated secret rather than the `"Press Regenerate"` empty prompt.
4. **`crates/basepass-app/tests/app_headless.rs`:** As planned in Contract §5.9 item 5, update `detail_secret_wells_and_password_syntax_coloring` (`L371-397`) to click `"detail/edit-btn"` before sending `Key::Enter` to `"detail/notes"`, since `"detail/notes"` is now read-only selectable text in inspector mode and a `TextArea` in edit mode.
5. **No-compile reminder:** Per hard lane rules, no `cargo` commands were run by `UI-2C`. Please run the full §8.1 `fmt` / `check` / `clippy -D warnings` / `RUNE_STRICT_KEYS=1 test` and §8.2–§8.3 `--tree` / `--snap` gates during `UI-3` integration.
