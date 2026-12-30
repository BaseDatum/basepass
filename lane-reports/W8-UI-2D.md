# Wave 8 Lane Report — `UI-2D` (Eight Secondary Views)

> **Mandatory Lane Preamble (`docs/contracts/wave-8.md` §1.1):**
> Read the rune skill, REACT.md, api-index.md, kit-api-index.md, memory.md and rust-best-practices.md in full before writing code; cite the rules you applied in your lane report.

- **Lane:** `UI-2D` (Writer — Eight Secondary Views, NO-COMPILE)
- **Base commit:** `7da8970` (with Phase 1 `UI-1A` / `UI-1B` uncommitted in working tree)
- **Authority followed:**
  1. `lane-reports/UI-REVIEW-RULINGS.md`
  2. `docs/contracts/wave-8.md` (§1.1, §1.4, §2, §3, §4, §5.6, §7)
  3. `lane-reports/UI-REVIEW.md` (Violations R5, R14; §3.7–§3.9)
  4. `design/ui-mock/basepass-ui-mock.html` & `assets/brand/`

---

## 1. Files Changed / Created (Exact §3 Ownership — 9 Files)

1. `crates/basepass-app/src/views/watchtower.rs` *(modified)*
2. `crates/basepass-app/src/views/sends.rs` *(modified)*
3. `crates/basepass-app/src/views/requests.rs` *(modified)*
4. `crates/basepass-app/src/views/shared_vaults.rs` *(modified)*
5. `crates/basepass-app/src/views/import_export.rs` *(modified)*
6. `crates/basepass-app/src/views/passkeys.rs` *(modified)*
7. `crates/basepass-app/src/views/seats.rs` *(modified)*
8. `crates/basepass-app/src/views/audit.rs` *(modified)*
9. `lane-reports/W8-UI-2D.md` *(created)*

Zero files outside UI-2D's §3 ownership were modified or created. Zero `cargo` builds and zero mutating `git` commands were executed.

---

## 2. Seams Consumed & Exported (Exact Rust Signatures)

### 2.1 Consumed from Seam `W8-S1` (`crates/basepass-theme`)

- `basepass_theme::metrics::TOUCH_TARGET_MIN: f32` (`44.0`)
- `basepass_theme::BasePassExt` fields:
  - `ext.display_h2: TextStyle` (`20/26`, Space Grotesk 600 — view headers & inspector titles)
  - `ext.item_title: TextStyle` (`13.5/18`, w500 — row/card titles)
  - `ext.item_subtitle: TextStyle` (`11.5/15`, w400 — row/card metadata subtitles)
  - `ext.section_label: TextStyle` (`11/14`, w500, `+0.44 pt` tracking — uppercase section labels)
  - `ext.watchtower_stat: TextStyle` (`22/26`, Space Grotesk 600 `'tnum' 1` — Watchtower `.wt` summary stats)
  - `ext.secret_mono: TextStyle` (JetBrains Mono — link IDs, credentials, proposal IDs, invite URLs)
  - `ext.primary_soft: Color`, `ext.surface_well: Color`, `ext.secret_digit: Color`
- `basepass_theme::Kit` tokens: `k.c.layer_01` (outer canvas `--surf`), `k.c.bg_base` (recessed cards `--bg`), `k.c.border_muted` / `k.c.border_base` (IC-aware hairline borders), `k.c.text_strong` / `text_base` / `text_muted` / `text_faint` / `text_accent`, `k.c.hover` / `k.c.pressed`, `k.c.success.*` / `warning.*` / `danger.*`, `k.increased_contrast`, `k.alpha(...)`.

### 2.2 Consumed from Seam `W8-S2` (`crates/basepass-app/src/views/components/`)

- `crate::views::components::titlebar::drag_strip`:
  ```rust
  pub fn drag_strip(key: impl Into<String>, leading_inset: f32) -> El
  ```
- `crate::views::components::field_card::{field_card, field_row}`:
  ```rust
  pub fn field_card(key: impl Into<String>) -> FieldCard
  // FieldCard::title(impl Into<String>), ::gap(f32), ::child(El), ::build(&Kit, &BasePassExt) -> El
  pub fn field_row(key: impl Into<String>, label: impl Into<String>, value: El) -> FieldRow
  // FieldRow::build(&Kit) -> El
  ```
- `crate::views::components::status_pill::{PillTone, status_pill}`:
  ```rust
  pub enum PillTone { Muted, Accent, Success, Warning, Danger }
  pub fn status_pill(
      key: impl Into<String>,
      label: impl Into<String>,
      icon_glyph: Option<&'static Icon>,
      tone: PillTone,
      k: &Kit,
      ext: &BasePassExt,
  ) -> El
  ```
- `crate::views::components::avatar::{AvatarSize, monogram_avatar}`:
  ```rust
  pub enum AvatarSize { Sm, Lg }
  pub fn monogram_avatar(
      key: impl Into<String>,
      title: &str,
      size: AvatarSize,
      k: &Kit,
      ext: &BasePassExt,
  ) -> El
  ```

### 2.3 Public Functions Exported by `UI-2D` (All Existing Frozen Signatures Preserved)

| Module | Exported Signatures |
| :--- | :--- |
| `views::watchtower` | `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`<br>`pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |
| `views::sends` | `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |
| `views::requests` | `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |
| `views::shared_vaults` | `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |
| `views::import_export` | `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn embedded_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` *(NEW §5.6 helper without duplicate `38 pt` titlebar drag strip)*<br>`pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |
| `views::passkeys` | `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`<br>`pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |
| `views::seats` | `pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |
| `views::audit` | `pub fn view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`<br>`pub fn compact_view(_state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`<br>`pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` |

---

## 3. Summary of Changes per View

### Common Across All 8 Views
- **Titlebar Drag Strip (§2.3, §5.6):** Every desktop `main_view` / `view` begins with `components::titlebar::drag_strip("<view>/titlebar-drag", 0.0)` (`38 pt`, `metrics::TITLEBAR_H`). Zero `.window_drag()` calls appear on scroll containers, list rows, toolbars, cards, or modals.
- **Surface Polarity (`basepass-ui-mock.html`):** All outer main and inspector canvases fill `k.c.layer_01` (`--surf`), while grouped inner sections and cards sit in recessed `k.c.bg_base` (`--bg`) via `components::field_card` (`1 pt` hairline `k.c.border_muted` / `k.c.border_base` under Increased Contrast, `radius(10.0)`). Removed all noisy `border_gradient(1.0, ext.rim_specular, ...)` specular rims on inner boxes.
- **Quiet Headers & Status Pills:** Replaced small `ui_medium` headers with `ext.display_h2` (`20/26` Space Grotesk 600) + muted `12 pt` subtitle + at most one primary `ButtonVariant::Contrast` CTA; replaced stacked `Badge` chrome across all 8 views with `components::status_pill` (`PillTone::Muted` for neutral metadata, semantic tones only for real status/alerts, paired with icons + text per WCAG 1.4.1).
- **Keyboard & Accessibility Remediation (`UI-REVIEW.md` Violations R5 & R14):**
  - **R5 fixed:** Added `.role("button").label(...).a11y_selected(selected).focusable(true).press_on_return()` on desktop clickable cards in `sends.rs` (`sends/row/{id}`), `requests.rs` (`requests/row/{id}`), `seats.rs` (`seats/row/{id}`), `watchtower.rs` (`watchtower/finding/{i}`), `shared_vaults.rs` (`shared-vaults/vault/{id}`), `import_export.rs` (`import-export/format/{slug}`), and `passkeys.rs` (`passkeys/row/{cred_hex}`).
  - **R14 fixed:** Eliminated nested interactive buttons inside clickable list rows in `watchtower.rs` (removed nested `"Open"` button inside `watchtower/finding/{i}`; `"Open Affected Vault Item"` stays in inspector), `import_export.rs` (removed nested `"Select"` button inside `import-export/format/{slug}`), `sends.rs` (removed nested `"Revoke"` button inside `sends/row/{id}`; `"Revoke Send & Shred Payload"` stays in inspector), `requests.rs` (removed nested `"Revoke"` button inside `requests/row/{id}`; `"Revoke Link"` stays in inspector), and `seats.rs` (removed nested `"Revoke"` button inside `seats/row/{id}` and added `"Revoke Seat"` `seats/inspector-revoke-btn` in the inspector pane).

### View-Specific Refinements
1. **`watchtower.rs`:** Implemented the recessed `.wt` summary metric card (`--bg`, `radius(12.0)`, `padding(16.0)`) inside `watchtower/hero-card` with hairline-separated `.wt` rows (`gap(12.0).py(8.0)`, `w(36.0)` stat column in `ext.watchtower_stat` `22/26` Space Grotesk 600 `'tnum' 1` for Breached, Reused, Weak, Missing 2FA) paired with the compact `ProgressCircle` (`watchtower/score-ring`). Kept `watchtower/hibp-privacy-callout` (`"Add-Padding: true"`), `watchtower/hibp-opt-in-switch`, `watchtower/hibp-scan-btn`, `watchtower/filters` (`tablist`), `watchtower/finding/{i}`, `watchtower/inspector-open-item-btn`, and `watchtower/breakdown-card` intact.
2. **`sends.rs`:** Recessed list cards + mockup-aligned `"SHAREABLE LINK"` inspector card (`sends/created-card`) with an `ext.surface_well` masked bearer link preview (`basepass.link/s/<id>#••••••••` in `ext.secret_mono` / `k.c.text_accent`) and `#1` fragment privacy copy, `field_row` metadata (`Link ID`, `Opens`, `Expires`), and preserved `sends/create-modal`, `sends/qr-modal` (`qr_canvas`), `sends/plan-callout` (`E6012`), and `sends/inspector-revoke-btn`.
3. **`requests.rs`:** Recessed list cards + `field_card` inspector (`requests/created-card`, `requests/fields-card`, `requests/submission/{id}` with `ext.surface_well` concealed answer rows using `CONCEALED_MASK`), preserving X-Wing (`X25519 + ML-KEM-768`) PQ wording, `requests/create-modal`, and `requests/submissions-section`.
4. **`shared_vaults.rs`:** Recessed vault rows + single `field_card("shared-vaults/members-card")` with hairline dividers between member RBAC rows (`Owner`/`Admin`/`Editor`/`Viewer`), `field_card` + `field_row` rotation card (`v{n} · X-Wing + ML-DSA-65`) and `.pbevidence` compliance export card, preserving `shared-vaults/personal-isolation-callout` (`"Personal vault is never tenant-escrowed"`), `shared-vaults/invite-modal`, and `shared-vaults/export-evidence-btn`.
5. **`import_export.rs`:** Added `pub fn embedded_view(...)` backed by shared `desktop_view_inner(..., include_titlebar: bool)` so `Settings -> Import & Export` can embed the wizard without a duplicate `38 pt` titlebar drag strip while `main_view` keeps its frozen signature and `import-export/titlebar-drag`. Preserved Bitwarden spotlight, `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`, dry-run preview metrics/types/commit, Export Vault inspector (`KDBX4`, `CXF`, `.privatebase-backup` with `PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING`), and all worker/file-dialog handlers untouched.
6. **`passkeys.rs`:** Added `monogram_avatar(..., AvatarSize::Sm, k, ext)` (`32×32`) on every RP passkey row (desktop and compact) and `AvatarSize::Lg` (`44×44`) in the inspector header, `status_pill` distinguishing `"PQ · ML-DSA-65"` / `"PQ · ML-DSA-44"` (`PillTone::Success`) from `"Classical · ES256"` / `"Classical · Ed25519"` (`PillTone::Muted`), and `field_card` + `field_row` metadata (`Relying Party`, `Account`, `Algorithm`, `Sign count`, `Eligibility`, `Backup`, `Credential ID`). Preserved `"BE=1"`, `"BS=1"`, `"PRF Enabled"`, `passkeys/rp-filter-input`, `passkeys/pq-only-switch`, and `passkeys/open-item-btn`.
7. **`seats.rs`:** Recessed agent seat rows + `field_card` pending proposal cards, `field_card` + `field_row` inspector (`Grant ID`, `Scope`, `ext.surface_well` invite URL box, `seats/inspector-revoke-btn`), and added `.body_padded(true)` to `seats/grant-modal` while preserving BP-48 `seats/cloud-warning` (`Callout::warning()`), `seats/cloud-ack` gate, and item-scoped picker.
8. **`audit.rs`:** Desktop `view` wraps `audit/table` (`rune_kit_core::Table`) inside a recessed `--bg` hairline-bordered card (`audit/table-card`) on `k.c.layer_01` with `audit/titlebar-drag`; Compact phone `compact_view` never mounts `audit/table` and renders recessed `>= 44 pt` `audit/list` cards; `inspector_view` groups Audit Integrity metadata (`ML-DSA-65 + Ed25519`, metadata-only policy, agent/device counts) in `field_card` + `field_row`.

---

## 4. Rune Rules Applied (Cited by Document & Section)

- **`/Users/sky/.theuth/skills/rune.md`:**
  - *Keys (`RUNE_STRICT_KEYS=1`):* Every sibling element, dynamic row, badge/pill, icon, and section has a stable, scoped `.key(...)` (e.g., `watchtower/summary/{slug}`, `passkeys/avatar/{cred_hex}`, `shared-vaults/member/{hex}`, `import-export/format/{slug}`).
  - *Layout & Scroll discipline:* Every intermediate `col()` between a full-height root and a `.scroll(ScrollSpec::default())` viewport carries `.min_h(0.0)`; every growing text/copy column carries `.grow(1.0).min_w(0.0)` with `.truncate()` or `.wrap().w_full()` so zero text overflows narrow or 2.0x-scaled panes; wrapping button/pill rows use `.flex_wrap()` (never `.wrap()`, which is text-only).
  - *Window Drag hygiene:* `.window_drag()` is strictly delegated to `components::titlebar::drag_strip("<view>/titlebar-drag", 0.0)` on desktop views only — never on scroll containers, rows, buttons, inputs, or dialogs.
  - *Zero hover state in `AppState`:* Hover/press feedback uses `.hover_fill(...)` and `.press_fill(...)` directly on interactive `El` builders rather than storing hover flags in state.
  - *Dialog discipline:* All modals (`sends/create-modal`, `sends/qr-modal`, `requests/create-modal`, `shared-vaults/invite-modal`, `seats/grant-modal`) mount into `layer: &mut Vec<El>` with `.content_key(...)`, `.body_padded(true)`, and `.body_scrollable(true)`.
- **`/Users/sky/Develop/misc/rune/REACT.md`:**
  - *Pure render from state (`&ZeroizingVaultState`, `&Kit`, `&BasePassExt`):* All 8 view modules compute `El` trees purely from immutable state with zero I/O or mutation during render; mutations happen solely inside `.on_press` / `.on_toggle` / `.on_edit_opt` closures via `AppState` & `Tx`.
- **`/Users/sky/Develop/misc/rune/docs/api-index.md`:**
  - Verified `El` methods (`border`, `border_sides`, `fill`, `hover_fill`, `press_fill`, `radius`, `min_h`, `min_w`, `grow`, `flex_wrap`, `wrap`, `truncate`, `role`, `label`, `a11y_selected`, `focusable`, `press_on_return`, `live_region`, `scroll`). Avoided non-existent `El::no_wrap()` and `Family::Display`.
- **`/Users/sky/Develop/misc/rune/docs/kit-api-index.md`:**
  - Verified `ButtonVariant` enum variants (`Contrast`, `Outline`, `Danger`, `GhostMuted`) against `crates/rune-kit-core/src/controls/actions/skin.rs` — confirmed there is no `ButtonVariant::Primary`; used `ButtonVariant::Contrast` (wired to Faience accent in `basepass-theme`). Verified `Palette` fields (`bg_base`, `layer_01`, `border_muted`, `border_base`, `text_accent`, `hover`, `pressed`, `success`/`warning`/`danger`) and avoided non-existent `k.c.border_accent`.
- **`/Users/sky/Develop/misc/rune/docs/memory.md`:**
  - *Zero idle animations / retained buffers:* Zero perpetual `Animation` / `Live` loops introduced in any secondary view; `QrMatrix::encode_secret` and `Zeroizing<Vec<u8>>` import buffers remain zeroized and short-lived; masked bearer preview in `sends.rs` never exposes the `#1` fragment secret key in UI text.
- **`/Users/sky/Develop/misc/rune/docs/rust-best-practices.md`:**
  - `#![forbid(unsafe_code)]` compliance across all 8 files, `#[must_use]` on all public view functions, zero `todo!()` / `unimplemented!()` / `dbg!()`, zero raw hex color literals, zero Unicode UI emojis, and zero unused imports (verified statically).

---

## 5. Static Verification Performed (NO-COMPILE Writer)

Ran read-only Python static checks across all 8 modified view files:
- **Banned-pattern scan (0 matches):** zero raw hex (`#[0-9a-fA-F]{6}`), zero `unsafe`, zero `todo!()`/`unimplemented!()`/`dbg!()`, zero `.no_wrap()`, zero `Family::Display`, zero `ButtonVariant::Primary`, zero direct `.window_drag()` outside `drag_strip(...)`, zero `.border_gradient()`, zero `k.c.border_accent`, zero `BadgeVariant`, zero Unicode UI emojis.
- **Lexical delimiter balance (8/8 OK):** proper Rust lexer handling comments, multiline strings, raw strings, and char literals confirmed balanced `()`, `{}`, `[]` in all 8 files.
- **Unused import scan (8/8 clean):** every imported symbol is referenced in its file (trait `ExposeSecret` used via `.expose_secret()` in `sends.rs`, `requests.rs`, `shared_vaults.rs`, `import_export.rs`).
- **Headless test key & copy audit (84/84 present):** every key and required string asserted by `views_headless.rs`, `w4_views_headless.rs`, `app_headless.rs`, `e2e_desktop_rune.rs`, and `responsive_headless.rs` is preserved verbatim.
- **Git status boundary:** verified via `git status --short` inside `/Users/sky/Develop/skymoore/basepass` that only UI-2D's 8 view files (+ this report) were touched by this lane.

---

## 6. Post-Quantum Cryptography Attestation

`UI-2D` made **zero** changes to cryptographic primitives, key storage, sync transport, or server-free architecture. All PQ flows and user-facing disclosures are preserved intact:
- HIBP opt-in k-anonymity + `Add-Padding: true` + PQ rustls TLS (`X25519MLKEM768`) in `watchtower.rs`.
- Client-side `#1` fragment bearer links and concealed clipboard copy (`copy_secret_value`) in `sends.rs`.
- One-way X-Wing (`X25519 + ML-KEM-768`) Request Links (`sk_req` never leaves vault) in `requests.rs`.
- PQ X-Wing + ML-DSA-65 eviction key rotation, personal-vault isolation notice, and offline-verified `.pbevidence` packs in `shared_vaults.rs`.
- In-RAM decryption and `PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING` in `import_export.rs`.
- NIST FIPS 204 `ML-DSA-65` / `ML-DSA-44` vs classical `ES256` / `Ed25519` passkey labeling without exposing private COSE bytes in `passkeys.rs`.
- BP-48 Cloud Model Disclosure gate (`seats/cloud-warning`) in `seats.rs` and `ML-DSA-65 + Ed25519` metadata-only audit trail in `audit.rs`.

---

## 7. Deviations & Open Questions / Handoff Notes for `UI-3`

1. **`ButtonVariant::Primary` does not exist in pinned `rune@9f5126a`:** Contract §5.5/§5.6 prose mentions primary CTAs; verified against `docs/kit-api-index.md` that `rune-kit-core` uses `ButtonVariant::Contrast` (which `basepass-theme` binds to Faience). All primary CTAs in `UI-2D` use `ButtonVariant::Contrast`.
2. **Optional `Settings -> Import & Export` titlebar deduplication (`settings.rs:783`):** `UI-2E`'s newly written `crates/basepass-app/src/views/settings.rs:783` currently invokes `crate::views::import_export::main_view(...)`. `UI-2D` implemented `pub fn embedded_view(...)` (identical signature, omitting the `38 pt` `import-export/titlebar-drag` strip) per contract §5.6 item 4. `UI-3` may switch `settings.rs:783` to `crate::views::import_export::embedded_view(...)` to prevent a nested `38 pt` drag strip inside Settings (or keep `main_view` if desired — `embedded_view` is `#[must_use]` public, so if unused `UI-3` won't see a `dead_code` warning on a `pub fn`, or can wire it directly).
3. **`views/mod.rs` module wiring:** `UI-2D` imports `crate::views::components::{avatar, field_card, status_pill, titlebar}` against frozen Seam `W8-S2`; `UI-3` owns adding `pub mod components;` to `crates/basepass-app/src/views/mod.rs`.
4. **Formatting & compilation:** As a NO-COMPILE lane, `cargo check --workspace`, `cargo fmt --all -- --check`, and the 9 secondary headless scenes (`views-watchtower`, `views-sends`, `views-sends-qr`, `views-requests`, `views-shared-vaults`, `views-import-export`, `views-passkeys`, `workspace-seats`, `workspace-audit`, plus responsive phone tests) are deferred to `UI-3`.
