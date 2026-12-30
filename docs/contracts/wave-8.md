<!--
SPDX-FileCopyrightText: 2026 BaseDatum
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# BasePass Wave 8 — Frozen Contract (UI Remediation Wave)

**Status:** Frozen
**Base commit (`main`):** `d4bbbd911aa3b0c2b5346637e138434e01003944` (`docs(contracts): add frozen Wave 7 contract`)
*(Note: If an in-flight Wave 7 integrator commits to `main` after this contract is frozen, `UI-3` records the updated parent SHA in `lane-reports/W8-UI-3.md` and rebases/merges cleanly onto it without altering the frozen seams below.)*
**Pinned dependencies (single exact rev each in root `[workspace.dependencies]`):**
- `https://github.com/BaseDatum/privatebase.git` @ `9ad18789e12e7ff8739926d3b8c96e4a4879fa7e`
- `https://github.com/anomalyco/rune.git` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
**Inputs reconciled:**
- `lane-reports/UI-REVIEW.md` (9-lane remediation plan)
- `lane-reports/UI-REVIEW-RULINGS.md` (owner rulings #1–#5 — **override `UI-REVIEW.md` wherever they differ**)
- `design/ui-mock/basepass-ui-mock.html` (authoritative visual & CSS target values)
- `assets/brand/**` and `design/logo-round2/p2-diamond-ring-{dark,light}.svg` (canonical P2 Diamond Ring mark & PNG icons)
- Rune documentation (`rune` skill / `/Users/sky/.theuth/skills/rune.md`, `REACT.md`, `docs/api-index.md`, `docs/kit-api-index.md`, `docs/memory.md`, `docs/rust-best-practices.md`), verified directly against pinned `rune@9f5126a8ce8e92dda7b061b36487900e30b3219a`.

---

## 1. Execution Phases, Mandatory Preamble & Swarm Rules

### 1.1 Mandatory Lane Brief Preamble (Verbatim)

Every Wave 8 lane brief (`UI-1A`, `UI-1B`, `UI-2A`..`UI-2F`, `UI-3`) **MUST** copy the following preamble verbatim at the top of its instructions:

> Read the rune skill, REACT.md, api-index.md, kit-api-index.md, memory.md and rust-best-practices.md in full before writing code; cite the rules you applied in your lane report.

### 1.2 Phase Dependency Order

Wave 8 executes in three phases:

```text
Phase 1 (Foundations):
  UI-1A (Theme tokens, layout metrics, P2 brand assets)
    └── UI-1B (Shared UI components, titlebar strip, window chrome, tray P2 mark, app icon)
          [UI-1B codes against frozen Seam W8-S1; may run in parallel with UI-1A
           in writer-only mode or sequentially after UI-1A.]

Phase 2 (Parallel View Remediation — all 6 lanes run in parallel):
  ├── UI-2A (Lock screen & FIDO2 CTAP prompt)          — depends on W8-S1 + W8-S2
  ├── UI-2B (Desktop 3-pane shell, sidebar, item list) — depends on W8-S1 + W8-S2 + W8-S3
  ├── UI-2C (Detail inspector, TOTP, generator, files) — depends on W8-S1 + W8-S2 + W8-S3
  ├── UI-2D (8 secondary views)                        — depends on W8-S1 + W8-S2
  ├── UI-2E (Settings/About view & security dialog)    — depends on W8-S1 + W8-S2 + W8-S3
  └── UI-2F (Responsive phone/tablet & iOS sim binary) — responsive.rs/state: W8-S1 + W8-S2 + W8-S3;
                                                         basepass-ios-sim.rs: ONLY W8-S1 (basepass-theme)

Phase 3 (Integration & Visual Acceptance Gate):
  └── UI-3 (State/nav/routing wiring, Cargo.toml rune/png feature, test updates,
            --tree geometry gate, --snap mockup comparison, full workspace verify)
```

**Lane dependency summary for Phase 2 (`2x`):**
- **Depends ONLY on `UI-1A` (`W8-S1`):** `crates/basepass-app/src/bin/basepass-ios-sim.rs` inside `UI-2F` (standalone binary with no `basepass_app` library imports).
- **Depends on `UI-1A` + `UI-1B` (`W8-S1` + `W8-S2`):** `UI-2A`, `UI-2D` (zero `state.rs` enum changes needed).
- **Depends on `UI-1A` + `UI-1B` + frozen `W8-S3` state seam:** `UI-2B`, `UI-2C`, `UI-2E`, and `UI-2F` (`responsive.rs`, `responsive_state.rs`). Because writer lanes (`UI-1A`..`UI-2F`) do not run whole-workspace builds against unmerged seams, coding strictly against the frozen Rust signatures in §4 ensures clean single-pass integration by `UI-3`.

### 1.3 Owner Rulings Summary (`lane-reports/UI-REVIEW-RULINGS.md`)

Where `UI-REVIEW.md` and `UI-REVIEW-RULINGS.md` differ, **these 5 rulings govern**:

1. **Sidebar IA & Settings entry:** Keep groups `VAULTS` / `KINDS` / `SECURITY`. Place `Agent seats` and `Audit trail` under `SECURITY`. Place `Requests` directly below `Sends` in `KINDS`. Move `Import & Export` inside `Settings` (remove from top-level sidebar; preserve `NavSection::ImportExport` and scene `views-import-export`). Hide `Folders` and `Tags` when empty, or render as quiet filter chips. Put a `Settings` gear icon button (`key("sidebar/settings-btn")`) in the desktop sidebar footer beside `"Synced · Private Base · E2EE"`.
2. **Vaults group:** Show `Personal` (`NavSection::All`), then each shared vault from `w4_views.shared_vaults.vaults` (e.g., `Family`, `BaseDatum ops`), then `Trash` (`NavSection::Trash`).
3. **`Open & fill` (desktop):** Open the selected login's primary `https://` URL in the OS default browser via `tx.open_url(&url)` AND copy the password to the auto-clearing concealed clipboard via `copy_secret_with_countdown`, emitting a toast confirmation.
4. **Lock-screen PQ badge:** **KEEP** a subtle PQ badge (`key("lock/pq-badge")`) on the lock screen — small, quiet, muted tokens, placed under the account/vault subtitle line. Also include the full post-quantum architecture summary in `Settings → About`.
5. **Theme default & switch:** Follow the OS appearance by default (`ThemePreference::System`). Add a `System / Dark / Light` `SegmentedControl` in `Settings → Appearance`.

### 1.4 Machine, Build & Git Discipline

- **Build ownership:** Writer lanes (`UI-1A`, `UI-1B`, `UI-2A`..`UI-2F`) write code and lane reports only (or if explicitly permitted by the coordinator, never run parallel `cargo` builds). `UI-3` owns the final build, test, `--tree`, and `--snap` gate with `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`. Never run whole-workspace `--release` builds on shared host `333`.
- **Forbidden touches:** Never touch `xtask/`, `assets/`, `crates/basepass-crypto/`, `crates/basepass-core/`, `crates/basepass-store/`, `crates/basepass-ipc/`, `crates/basepass-agent/`, `crates/basepass-mcp/`, `crates/basepass-cli/`, `crates/basepass-platform/`, `crates/basepass-ffi/`, `crates/basepass-wasm/`, or `platforms/`. Wave 8 is strictly UI remediation inside `tokens/`, `crates/basepass-theme/`, `crates/basepass-app/`, and root `Cargo.toml` (`rune` `"png"` feature only).
- **Git boundary:** Never run git commands touching `/Users/sky`, never push to remotes, never create PRs/repos.

---

## 2. Global Invariants, Platform Constraints & Window-Drag Rules

### 2.1 Non-Negotiable Architecture & Security Constraints

- **UI-only wave — Post-Quantum cryptography unchanged:** Do not alter X-Wing (`X25519 + ML-KEM-768`), `ML-DSA-65`, Argon2id, SQLCipher, `ZeroizingVaultState`, concealed clipboard zeroization, or `basepass-crypto` / `privatebase` protocol paths. Every lane report must attest that PQ crypto is untouched.
- **No server component:** BasePass ships zero server crates, relays, or hosted backends. All sync/storage/sharing remains strictly via Private Base client SDK crates.
- **Rune isolation:** `rune` and `rune-kit-core` remain strictly confined to `basepass-app` and `basepass-theme`.
- **`#![forbid(unsafe_code)]`:** Mandatory on every file in `basepass-theme` and `basepass-app`.
- **Zero raw hex literals & zero Unicode UI emojis:** Enforced by `crates/basepass-theme/tests/theme_contrast.rs`. `brand.rs` MUST load SVGs/PNGs via `include_str!` / `include_bytes!` from `assets/brand/` (never inline `#rrggbb` strings in `.rs` source).
- **Brand palette:** Canonical Faience turquoise (`#44c4c0` dark / `#0b5d63` light), Dark Ink (`#12100e`), Obsidian Ink (`#1a1612`), Bone (`#e8dcc8`). Zero Carnelian brand accents.
- **Zero `todo!()` / silent stubs:** Every button, switch, slider, tab, and link must be wired or cleanly disabled with an honest explanation.
- **Rune engineering hygiene (verified against `rune@9f5126a`):**
  - Keep `El` trees shallow, keyed, and allocation-light; zero per-frame allocations at rest; `!rt.animating()` and `poll() == false` at rest.
  - Use `El::virtual_rows` + `.virtual_rows_version(...)` on the main item list (`workspace-10k` stays virtualized).
  - Never create `El::text_area` in read-only inspector mode; use read-only `text(...)` + `.selectable(true)` when not editing.
  - **CRITICAL `El::pin` argument order:** `El::pin(left, top, right, bottom)` (NOT CSS `top, right, bottom, left`!).
    - Bottom-right toast: `.pin(None, None, Some(20.0), Some(20.0)).wheel_passes_below()`
    - Bottom-centered lock-screen toast: `row().pin(Some(0.0), None, Some(0.0), Some(20.0)).justify_center().wheel_passes_below()`
  - **CRITICAL `El::icon_one_color` signature:** `El::icon_one_color(self) -> Self` takes **zero arguments** and tints the icon using `.color(c)`. Because `mark-XS-mono.svg` and `mark-L-mono.svg` already use `fill="currentColor"`, `rune::icon(&MARK_XS_MONO, size).color(color)` tints them directly (call `.icon_one_color()` only if rendering a multi-color `Icon` as a monochrome silhouette).
  - **CRITICAL `TextStyle::tracking` units:** `TextStyle::tracking(f32)` takes **points** (`pt`), NOT CSS `em`! Always multiply `em * font_size_pt` (e.g. `-0.02em` at `18 pt` = `-0.36`, `0.04em` at `11 pt` = `0.44`, `0.08em` at `24 pt` = `1.92`).
  - **CRITICAL `TrayIcon::point_size` arity:** `TrayIcon::point_size(width: f32, height: f32)` takes **two** `f32` arguments (e.g., `.point_size(22.0, 22.0)`).
  - **CRITICAL `rune` `"png"` feature:** On Linux and Windows, `rune::set_app_icon_choice(AppIcon::Image(...))` requires `rune`'s `"png"` Cargo feature (`rune-host/src/platform/app_icon.rs:121,150`). `UI-3` adds `"png"` to root `[workspace.dependencies] rune.features`.
  - **CRITICAL keyboard shortcut labels:** Never hardcode macOS-only `"⌘K"` unconditionally across OSes; use `shortcuts::format_shortcut_hint("K")` (`"⌘K"` on `#[cfg(target_os = "macos")]`, `"Ctrl+K"` on Linux/Windows) and verify glyph coverage in the bundled font.
  - **Strict keys & zero warnings:** Every scene must pass `RUNE_STRICT_KEYS=1` with `rt.key_warnings().unwrap_or(&[]).is_empty()`.

### 2.2 Cross-Platform Constraints (Linux, macOS, Windows, iOS, Android)

- **macOS:** `Chrome { full_size_content: true, traffic_lights: Some((14.0, 12.0)), drag_regions: true }`. Traffic lights (`14 pt` diameter, `23 pt` pitch) sit vertically centered in the `38 pt` titlebar (`(38 - 14) / 2 = 12 pt`); `cx.titlebar_inset()` evaluates to `74.0 pt` (`14 + 2*23 + 14`). Dock/app-switcher icon set via `rune::set_app_icon_choice(AppIcon::Image(APP_ICON_PNG.to_vec()))`. Tray icon uses 1×/2× template monochrome P2 mark.
- **Linux (Wayland & X11):** `Chrome { full_size_content: false, traffic_lights: None, drag_regions: false }` (keeps native SSD / compositor frame; `cx.titlebar_inset() == 0.0`). `.window_drag()` on empty titlebar strips still works on every platform. Window icon set via `set_app_icon_choice` (requires `rune/png`). Linux capture-protection warning callout and SNI tray-absence close guard MUST remain intact.
- **Windows:** `Chrome { full_size_content: false, traffic_lights: None, drag_regions: false }` (keeps native Win32 frame; `cx.titlebar_inset() == 0.0`). Window/taskbar icon set via `set_app_icon_choice` (requires `rune/png`). Tray icon template auto-tints for light/dark taskbar.
- **iOS & Android (Phone `< 640 pt` & Tablet `640..1024 pt`):**
  - Do **not** regress phone or tablet layouts.
  - Respect `cx.safe_area()` (`[top, right, bottom, left]`) on every topbar, drawer, sheet, and bottom tab bar (`top_inset = safe[0].max(titlebar_inset_when_applicable)`).
  - Maintain `>= 44.0 pt` minimum touch targets (`MOBILE_TOUCH_TARGET_PT`) on every interactive control in `Compact` and `Medium` viewports (including `responsive/nav-drawer-btn`, `responsive/search-toggle-btn`, `responsive/lock-btn`, `sidebar/lock-btn` inside the compact drawer, bottom tab items, and detail action buttons).
  - Maintain WCAG 1.4.1 non-color cues (icons + text labels, never color-only state), `LiveRegion::Polite` announcements, `Increased Contrast` (`Kit::is_increased_contrast()`), dynamic text scale (`Kit::text_scale()`), and `Reduce Motion` (`cx.is_reduced_motion()`).

### 2.3 Window-Drag Rules (Mandatory Across All Views)

1. **Standard `38 pt` titlebar drag strip (`basepass_theme::metrics::TITLEBAR_H = 38.0`):**
   - Every desktop top-level surface — **lock screen**, **desktop 3-pane workspace** (sidebar top, list top, detail top), and **secondary views** — mounts a `38 pt` titlebar drag strip built via `components::titlebar::drag_strip(...)` (or an explicit `h(38.0)` bar with `.window_drag()` on the empty drag spacer only).
2. **Strict placement of `.window_drag()`:**
   - Apply `.window_drag()` **ONLY** on empty horizontal spacer strips (`el().grow(1.0).h_full().window_drag()`) or bare, non-interactive title labels.
   - **NEVER** apply `.window_drag()` to a scroll container, a `SplitView` content column, a clickable list/sidebar row, an interactive toolbar row containing buttons/inputs, or a modal backdrop.
   - When an interactive control sits inside or adjacent to a drag band, wrap button-group gaps in `.no_window_drag()` where needed so a misclick between buttons never grabs the window.
3. **`titlebar_inset` clearance everywhere:**
   - Pass `.titlebar_inset(cx.titlebar_inset())` to `SplitView` in `workspace.rs` (with `.titlebar(false)` so `SplitView` does not paint a conflicting 48 pt band above BasePass's 38 pt strip).
   - Clear `cx.titlebar_inset()` at the leading edge of the desktop sidebar's `38 pt` titlebar strip (`pl(titlebar_inset)` when `titlebar_inset > 0.0`, placing traffic lights cleanly in the empty top-left strip above the brand header).
   - Clear `cx.titlebar_inset()` on the lock screen's top `38 pt` drag strip.
   - Clear `cx.titlebar_inset()` on responsive phone (`responsive/phone-topbar`) and tablet (`responsive/tablet-topbar`) top bars when `cx.titlebar_inset() > 0.0` (e.g., macOS narrow-window resize into `Compact` or `Medium` layout class: leading padding uses `safe[3].max(if safe[0] == 0.0 { cx.titlebar_inset() + 8.0 } else { 0.0 })` or reserves a top drag strip above the controls when `titlebar_inset > 0.0` and `safe[0] == 0.0`).
4. **Lock screen MUST be movable:**
   - The lock screen (`views/lock_screen.rs`) mounts a full-width `38 pt` `.window_drag()` strip (`key("lock/titlebar-drag")`) pinned/placed at the very top of `lock/root` (above the centered lock hero), clearing `cx.titlebar_inset()` on macOS and spanning the full width on Linux/Windows so the user can drag and double-click-zoom the locked window on every desktop OS.

---

## 3. Strict Disjoint File Ownership

Every modified and newly created file in Wave 8 has **exactly one** owner. **Zero files overlap across lanes.**

| Lane | Phase | File Count | Owned Files (exact workspace-relative paths) |
| :--- | :--- | :---: | :--- |
| **UI-1A** | 1 | 7 | `tokens/basepass.tokens.json`<br>`crates/basepass-theme/src/tokens.rs`<br>`crates/basepass-theme/src/brand.rs` *(NEW)*<br>`crates/basepass-theme/src/lib.rs`<br>`crates/basepass-theme/tests/theme_contrast.rs`<br>`crates/basepass-theme/tests/headless_smoke.rs`<br>`lane-reports/W8-UI-1A.md` *(NEW)* |
| **UI-1B** | 1 | 10 | `crates/basepass-app/src/views/components/mod.rs` *(NEW)*<br>`crates/basepass-app/src/views/components/avatar.rs` *(NEW)*<br>`crates/basepass-app/src/views/components/field_card.rs` *(NEW)*<br>`crates/basepass-app/src/views/components/status_pill.rs` *(NEW)*<br>`crates/basepass-app/src/views/components/titlebar.rs` *(NEW)*<br>`crates/basepass-app/src/desktop/shortcuts.rs`<br>`crates/basepass-app/src/desktop/tray.rs`<br>`crates/basepass-app/src/desktop/mod.rs`<br>`crates/basepass-app/src/main.rs`<br>`lane-reports/W8-UI-1B.md` *(NEW)* |
| **UI-2A** | 2 | 3 | `crates/basepass-app/src/views/lock_screen.rs`<br>`crates/basepass-app/src/desktop/ctap_prompt.rs`<br>`lane-reports/W8-UI-2A.md` *(NEW)* |
| **UI-2B** | 2 | 3 | `crates/basepass-app/src/views/workspace.rs`<br>`crates/basepass-app/src/views/sidebar.rs`<br>`lane-reports/W8-UI-2B.md` *(NEW)* |
| **UI-2C** | 2 | 5 | `crates/basepass-app/src/views/detail.rs`<br>`crates/basepass-app/src/views/totp_well.rs`<br>`crates/basepass-app/src/views/generator.rs`<br>`crates/basepass-app/src/views/attachments.rs`<br>`lane-reports/W8-UI-2C.md` *(NEW)* |
| **UI-2D** | 2 | 9 | `crates/basepass-app/src/views/watchtower.rs`<br>`crates/basepass-app/src/views/sends.rs`<br>`crates/basepass-app/src/views/requests.rs`<br>`crates/basepass-app/src/views/shared_vaults.rs`<br>`crates/basepass-app/src/views/import_export.rs`<br>`crates/basepass-app/src/views/passkeys.rs`<br>`crates/basepass-app/src/views/seats.rs`<br>`crates/basepass-app/src/views/audit.rs`<br>`lane-reports/W8-UI-2D.md` *(NEW)* |
| **UI-2E** | 2 | 3 | `crates/basepass-app/src/views/settings.rs` *(NEW)*<br>`crates/basepass-app/src/desktop/security.rs`<br>`lane-reports/W8-UI-2E.md` *(NEW)* |
| **UI-2F** | 2 | 4 | `crates/basepass-app/src/responsive_state.rs`<br>`crates/basepass-app/src/views/responsive.rs`<br>`crates/basepass-app/src/bin/basepass-ios-sim.rs`<br>`lane-reports/W8-UI-2F.md` *(NEW)* |
| **UI-3** | 3 | 13 | `Cargo.toml`<br>`crates/basepass-app/src/state.rs`<br>`crates/basepass-app/src/views/mod.rs`<br>`crates/basepass-app/src/lib.rs`<br>`crates/basepass-app/tests/app_headless.rs`<br>`crates/basepass-app/tests/desktop_headless.rs`<br>`crates/basepass-app/tests/views_headless.rs`<br>`crates/basepass-app/tests/w4_views_headless.rs`<br>`crates/basepass-app/tests/responsive_headless.rs`<br>`crates/basepass-app/tests/e2e_desktop_rune.rs`<br>`crates/basepass-app/tests/apple_rune_launch.rs`<br>`crates/basepass-app/tests/wave8_visual_gate.rs` *(NEW)*<br>`lane-reports/W8-UI-3.md` *(NEW)* |

**Total:** 9 lanes, **57 owned files** (16 new, 41 modified), **0 overlaps**.

---

## 4. Frozen Cross-Lane Seams

All Rust signatures below are **frozen** and verified against `rune@9f5126a8ce8e92dda7b061b36487900e30b3219a`. Phase 2 lanes write directly against these exact signatures.

### 4.1 Seam `W8-S1` — Theme Tokens, Metrics & Brand Assets (`UI-1A`)

#### `tokens/basepass.tokens.json` & `basepass_theme::metrics`

Update `tokens/basepass.tokens.json` numeric tokens (preserving existing hyphenated keys asserted by `theme_contrast.rs`):
- `"sidebar-w": 200` (was `228`)
- `"list-w": 300` (was `320`)
- `"titlebar-h": 38` *(new)*
- `"field-label-w": 92` *(new)*
- Keep `"row-h": 56`, `"touch-target-min": 44`, `"radius-xs": 4`, `"radius-sm": 6`, `"radius-md": 8`, `"radius-lg": 12`, `"radius-xl": 16`, `"radius-full": 9999`, `"spacing-unit": 4`.

Expose in `crates/basepass-theme/src/lib.rs`:

```rust
/// Canonical Wave 8 layout metrics matching `design/ui-mock/basepass-ui-mock.html`
/// and `tokens/basepass.tokens.json`.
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

#### Typography constants & `BasePassExt` additions (`crates/basepass-theme/src/lib.rs`)

All `TextStyle::tracking(...)` values are in **points (`pt`)** (`em * size_pt`), verified against `rune_core::tok::TextStyle::tracking(f32)`:

```rust
/// Brand wordmark ("BasePass") for desktop sidebar & lock screen (`18/22`, Space Grotesk 700, `-0.02em`).
pub const BRAND_WORDMARK: TextStyle = TextStyle::new(18.0, 700.0)
    .family(Family::Display)
    .lh(22.0)
    .tracking(-0.36);

/// Compact brand wordmark for phone topbar (`15/19`, Space Grotesk 700, `-0.02em`).
pub const BRAND_WORDMARK_SM: TextStyle = TextStyle::new(15.0, 700.0)
    .family(Family::Display)
    .lh(19.0)
    .tracking(-0.30);

/// Sidebar / settings uppercase section label (`11/14`, Inter 500, `+0.04em`).
pub const SECTION_LABEL: TextStyle = TextStyle::new(11.0, 500.0)
    .lh(14.0)
    .tracking(0.44);

/// Phone large page title (`26/32`, Space Grotesk 600, `-0.02em`).
pub const PHONE_TITLE: TextStyle = TextStyle::new(26.0, 600.0)
    .family(Family::Display)
    .lh(32.0)
    .tracking(-0.52);

/// List item primary title (`13.5/18`, Inter 500).
pub const ITEM_TITLE: TextStyle = TextStyle::new(13.5, 500.0).lh(18.0);

/// List item secondary subtitle (`11.5/15`, Inter 400).
pub const ITEM_SUBTITLE: TextStyle = TextStyle::new(11.5, 400.0).lh(15.0);

/// Generator centered preview monospace (`17/22`, JetBrains Mono 500, `+0.04em`).
pub const GENERATOR_MONO: TextStyle = TextStyle::new(17.0, 500.0)
    .mono()
    .lh(22.0)
    .tracking(0.68)
    .features("'tnum' 1, 'zero' 1");

/// Watchtower summary metric count (`22/26`, Space Grotesk 600, `tnum`).
pub const WATCHTOWER_STAT: TextStyle = TextStyle::new(22.0, 600.0)
    .family(Family::Display)
    .lh(26.0)
    .features("'tnum' 1");
```

Extend existing `BasePassExt` (keeping **every existing field** intact so nothing breaks):

```rust
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BasePassExt {
    // --- Existing fields (UNCHANGED) ---
    pub secret_alpha: Color,
    pub secret_digit: Color,
    pub secret_symbol: Color,
    pub totp_urgent: Color,
    pub rim_specular: Color,
    pub display_h1: TextStyle,
    pub display_h2: TextStyle,
    pub secret_mono: TextStyle,
    pub totp_hero: TextStyle,
    pub badge_caps: TextStyle,
    // --- New Wave 8 fields ---
    /// Recessed sidebar & TOTP/generator well fill (`--well`: `#0c0a08` dark / `#ebe5da` light).
    pub surface_well: Color,
    /// Subtle muted surface (`--surf2` / `surface-muted`).
    pub surface_muted: Color,
    /// Control border (`--bdc` / `border-control`).
    pub border_control: Color,
    /// Active selection soft Faience wash (`--prs` / `primary-soft`).
    pub primary_soft: Color,
    /// Lock screen radial ambient glow tint (`primary-glow`).
    pub primary_glow: Color,
    /// Scaled Wave 8 text styles (honoring `Kit::text_scale()`).
    pub wordmark: TextStyle,
    pub wordmark_sm: TextStyle,
    pub section_label: TextStyle,
    pub phone_title: TextStyle,
    pub item_title: TextStyle,
    pub item_subtitle: TextStyle,
    pub generator_mono: TextStyle,
    pub watchtower_stat: TextStyle,
}
```

#### `crates/basepass-theme/src/brand.rs` (`basepass_theme::brand`)

All SVGs and PNGs are embedded via `include_str!` / `include_bytes!` directly from `assets/brand/` (zero raw hex literals in `.rs` source):

```rust
// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical BasePass P2 Diamond Ring brand marks, wordmark helpers, and OS app icon bytes.

use rune::{Color, El, Icon, TextStyle, icon, row, text};

use crate::{BasePassExt, Kit};

/// Full-detail P2 Diamond Ring mark for dark surfaces (`>= 32 pt`).
pub static MARK_L_DARK: Icon = Icon::svg(
    "basepass-mark-l-dark",
    include_str!("../../../assets/brand/src/mark-L-dark.svg"),
);

/// Full-detail P2 Diamond Ring mark for light surfaces (`>= 32 pt`).
pub static MARK_L_LIGHT: Icon = Icon::svg(
    "basepass-mark-l-light",
    include_str!("../../../assets/brand/src/mark-L-light.svg"),
);

/// Simplified P2 Diamond Ring mark for small dark surfaces (`16..32 pt`).
pub static MARK_XS_DARK: Icon = Icon::svg(
    "basepass-mark-xs-dark",
    include_str!("../../../assets/brand/src/mark-XS-dark.svg"),
);

/// Simplified P2 Diamond Ring mark for small light surfaces (`16..32 pt`).
pub static MARK_XS_LIGHT: Icon = Icon::svg(
    "basepass-mark-xs-light",
    include_str!("../../../assets/brand/src/mark-XS-light.svg"),
);

/// Single-color monochrome P2 Diamond Ring mark (`fill="currentColor"`, full detail).
pub static MARK_L_MONO: Icon = Icon::svg(
    "basepass-mark-l-mono",
    include_str!("../../../assets/brand/src/mark-L-mono.svg"),
);

/// Single-color monochrome P2 Diamond Ring mark (`fill="currentColor"`, small/tray).
pub static MARK_XS_MONO: Icon = Icon::svg(
    "basepass-mark-xs-mono",
    include_str!("../../../assets/brand/src/mark-XS-mono.svg"),
);

/// Canonical 256x256 Dark Ink squircle PNG for `rune::set_app_icon_choice(AppIcon::Image(...))`.
pub const APP_ICON_PNG: &[u8] =
    include_bytes!("../../../assets/brand/out/macos/AppIcon.iconset/icon_256x256.png");

/// Render the full-detail P2 Diamond Ring mark (`>= 32 pt`), selecting dark/light palette.
#[must_use]
pub fn mark_l(dark: bool, size: f32) -> El {
    icon(if dark { &MARK_L_DARK } else { &MARK_L_LIGHT }, size)
}

/// Render the simplified P2 Diamond Ring mark (`16..32 pt`), selecting dark/light palette.
#[must_use]
pub fn mark_xs(dark: bool, size: f32) -> El {
    icon(if dark { &MARK_XS_DARK } else { &MARK_XS_LIGHT }, size)
}

/// Render the small monochrome P2 mark tinted with `color`.
#[must_use]
pub fn mark_mono(size: f32, color: Color) -> El {
    icon(&MARK_XS_MONO, size).color(color)
}

/// Render the full-detail monochrome P2 mark tinted with `color`.
#[must_use]
pub fn mark_mono_l(size: f32, color: Color) -> El {
    icon(&MARK_L_MONO, size).color(color)
}

/// Render the desktop `"BasePass"` wordmark (`18/22`, Space Grotesk 700, `-0.36 pt` tracking).
#[must_use]
pub fn wordmark(k: &Kit, ext: &BasePassExt) -> El {
    wordmark_with_style("BasePass", ext.wordmark, k.c.text_strong)
}

/// Render the compact phone `"BasePass"` wordmark (`15/19`, Space Grotesk 700, `-0.30 pt` tracking).
#[must_use]
pub fn wordmark_sm(k: &Kit, ext: &BasePassExt) -> El {
    wordmark_with_style("BasePass", ext.wordmark_sm, k.c.text_strong)
}

/// Render a horizontal P2 mark + `"BasePass"` lockup (e.g. desktop sidebar header or phone topbar).
#[must_use]
pub fn lockup(k: &Kit, ext: &BasePassExt, mark_size: f32, compact: bool, key: &str) -> El {
    let label = if compact { wordmark_sm(k, ext) } else { wordmark(k, ext) };
    row()
        .key(key)
        .items_center()
        .gap(if compact { 7.0 } else { 8.0 })
        .child(mark_xs(k.dark, mark_size).key(format!("{key}/mark")).a11y_hidden())
        .child(label.key(format!("{key}/text")))
}

fn wordmark_with_style(label: &'static str, style: TextStyle, color: Color) -> El {
    text(label).font(style).color(color).no_wrap()
}
```

---

### 4.2 Seam `W8-S2` — Shared UI Components & Desktop Shell Utilities (`UI-1B`)

#### `crates/basepass-app/src/views/components/mod.rs`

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

#### `crates/basepass-app/src/views/components/avatar.rs`

Matches mockup `.ico` (`32×32`, `radius: 8`, `font: 600 13px Space Grotesk`) and `.ico-lg` (`44×44`, `radius: 12`, `font: 600 17px Space Grotesk`), with deterministic domain/title-derived tint from canonical `Kit` / `BasePassExt` tokens (zero raw hex literals; guaranteed `>= 4.5:1` contrast in both dark and light modes):

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarSize {
    /// List row squircle: `32 x 32 pt`, `radius: 8.0`, `13 pt` Space Grotesk 600.
    Sm,
    /// Detail header squircle: `44 x 44 pt`, `radius: 12.0`, `17 pt` Space Grotesk 600.
    Lg,
}

/// Deterministic 1-2 letter uppercase monogram extracted from an item title or domain.
#[must_use]
pub fn monogram_initials(title: &str) -> String;

/// Render a rounded-square monogram avatar tile (a11y-hidden; parent row provides accessible name).
#[must_use]
pub fn monogram_avatar(
    key: impl Into<String>,
    title: &str,
    size: AvatarSize,
    k: &Kit,
    ext: &BasePassExt,
) -> El;
```

#### `crates/basepass-app/src/views/components/field_card.rs`

Matches mockup `.field` (`background: var(--bg)`, `border: 1px solid var(--bd)`, `border-radius: 10px`, `padding: 10px 12px`, `margin-bottom: 10px`) and `.frow` (`92 pt` `--faint` `11.5 pt` label column + growing value + trailing compact actions):

```rust
/// Builder for a recessed `.field` card container (`--bg` fill inside `--surf` detail/secondary panes,
/// `1 pt` `k.c.border_muted`, `10 pt` radius, `10×12 pt` padding).
pub struct FieldCard { /* private */ }

impl FieldCard {
    #[must_use]
    pub fn new(key: impl Into<String>) -> Self;
    #[must_use]
    pub fn title(self, title: impl Into<String>) -> Self;
    #[must_use]
    pub fn gap(self, points: f32) -> Self;
    #[must_use]
    pub fn child(self, child: El) -> Self;
    #[must_use]
    pub fn children(self, children: impl IntoIterator<Item = El>) -> Self;
    #[must_use]
    pub fn well(self) -> Self; // uses `ext.surface_well` instead of `k.c.bg_base` (TOTP / Generator)
    #[must_use]
    pub fn build(self, k: &Kit, ext: &BasePassExt) -> El;
}

/// Shorthand constructor for `FieldCard::new(key)`.
#[must_use]
pub fn field_card(key: impl Into<String>) -> FieldCard;

/// One labeled inspector row (`92 pt` label on desktop, stacked on narrow viewports) with value `El`
/// and optional trailing action `El`s.
pub struct FieldRow { /* private */ }

impl FieldRow {
    #[must_use]
    pub fn new(key: impl Into<String>, label: impl Into<String>, value: El) -> Self;
    #[must_use]
    pub fn label_width(self, width: f32) -> Self;
    #[must_use]
    pub fn stacked(self, stacked: bool) -> Self;
    #[must_use]
    pub fn trailing(self, trailing: El) -> Self;
    #[must_use]
    pub fn build(self, k: &Kit) -> El;
}

/// Shorthand constructor for `FieldRow::new(key, label, value)`.
#[must_use]
pub fn field_row(key: impl Into<String>, label: impl Into<String>, value: El) -> FieldRow;

/// Horizontal wrapping row of quiet tag/metadata chips (`11 pt`, `radius: 6`, `k.c.border_muted`).
#[must_use]
pub fn tag_chips_row(key: impl Into<String>, tags: &[String], k: &Kit) -> El;
```

#### `crates/basepass-app/src/views/components/status_pill.rs`

Quiet pill component replacing noisy `BadgeVariant::Info`/`Primary` spam (used for lock-screen subtle `PQ`, list-row `TOTP`/`PK`, Watchtower severity, `Synced`, etc.):

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PillTone {
    /// Quiet neutral/muted pill (default for PQ badge on lock screen, metadata tags).
    Muted,
    /// Subtle Faience accent pill (TOTP / Passkey / Active sync).
    Accent,
    /// Success pill (Healthy / Verified / Online).
    Success,
    /// Warning pill (Reused / Weak / Expiring).
    Warning,
    /// Danger pill (Compromised / Revoked / Error).
    Danger,
}

#[must_use]
pub fn status_pill(
    key: impl Into<String>,
    label: impl Into<String>,
    icon_glyph: Option<&'static rune::Icon>,
    tone: PillTone,
    k: &Kit,
    ext: &BasePassExt,
) -> El;
```

#### `crates/basepass-app/src/views/components/titlebar.rs`

Enforces §2.3 Window-Drag Rules across every pane and view:

```rust
/// Empty `38 pt` (`metrics::TITLEBAR_H`) window-drag strip.
/// Leading padding clears `leading_inset` (pass `cx.titlebar_inset()` for the leftmost pane
/// and `0.0` for inner/right panes). Only the empty strip itself carries `.window_drag()`.
#[must_use]
pub fn drag_strip(key: impl Into<String>, leading_inset: f32) -> El;

/// `38 pt` titlebar row with optional leading inset, optional bare non-interactive title
/// (which carries `.window_drag()`), a growing empty `.window_drag()` spacer, and optional
/// trailing interactive controls wrapped in `.no_window_drag()`.
#[must_use]
pub fn titlebar_row(
    key: impl Into<String>,
    leading_inset: f32,
    title: Option<&str>,
    trailing: Option<El>,
    k: &Kit,
) -> El;
```

#### `crates/basepass-app/src/desktop/shortcuts.rs` addition

```rust
/// OS-appropriate keyboard shortcut hint (`"⌘K"` on macOS, `"Ctrl+K"` on Linux/Windows).
#[must_use]
pub fn format_shortcut_hint(key: &str) -> String;
```

And `desktop_chrome()` on macOS updates `traffic_lights: Some((14.0, 12.0))` (vertically centered in `38 pt` titlebar: `(38 - 14) / 2 = 12 pt`); non-macOS remains `Chrome { full_size_content: false, traffic_lights: None, drag_regions: false }`.

---

### 4.3 Seam `W8-S3` — State, Navigation, Theme & Action Glue (`UI-3`)

`UI-3` owns `crates/basepass-app/src/state.rs`, `crates/basepass-app/src/views/mod.rs`, `crates/basepass-app/src/lib.rs`, and root `Cargo.toml`. Phase 2 lanes (`UI-2B`, `UI-2C`, `UI-2E`, `UI-2F`) code directly against these frozen additions:

```rust
// --- In `crates/basepass-app/src/state.rs` ---

/// User theme preference exposed in `Settings -> Appearance` (Ruling #5).
/// Defaults to `ThemePreference::System` (follows OS dark/light appearance).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemePreference {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemePreference {
    pub const ALL: [Self; 3] = [Self::System, Self::Dark, Self::Light];

    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::System => 0,
            Self::Dark => 1,
            Self::Light => 2,
        }
    }

    #[must_use]
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Dark,
            2 => Self::Light,
            _ => Self::System,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

/// Active Settings sub-section (Settings view in `UI-2E`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SettingsSection {
    #[default]
    Appearance,
    Security,
    ImportExport,
    About,
}

// Add 3 variants to existing `NavSection` enum (keeping ALL existing variants unchanged):
pub enum NavSection {
    // ... all existing variants preserved ...
    /// Dedicated password & passphrase generator view (`SECURITY -> Generator`, phone `Generator` tab).
    Generator,
    /// Unified Settings & About view (sidebar footer gear button, `Cmd/Ctrl+,`, phone `Settings` tab).
    Settings,
    /// Focused shared vault selected under `VAULTS` in the sidebar (Ruling #2).
    SharedVault(String), // vault_id hex/slug matching `SharedVaultSummary::vault_id`
}

// New fields & methods on `AppState` (existing fields/methods preserved):
impl AppState {
    /// Current Appearance preference (`System` default per Ruling #5).
    #[must_use]
    pub fn theme_preference(&self) -> ThemePreference;

    /// Update Appearance preference (`System` clears dark/light override; `Dark`/`Light` forces it).
    pub fn set_theme_preference(&mut self, pref: ThemePreference, tx: &mut Tx);

    /// Active Settings sub-section.
    #[must_use]
    pub fn settings_section(&self) -> SettingsSection;

    /// Switch Settings sub-section (and navigate to `NavSection::Settings` if unlocked).
    pub fn set_settings_section(&mut self, section: SettingsSection);

    /// Desktop "Open & fill" action (Ruling #3):
    /// 1. Validates and opens the selected login's primary `https://` URL via `tx.open_url(&url)`.
    /// 2. Copies the login password to the auto-clearing concealed clipboard via
    ///    `crate::desktop::security::copy_secret_with_countdown`.
    /// 3. Emits a toast summarizing both actions (or an honest error if no `https://` URL / password).
    pub fn open_and_fill_selected(&mut self, tx: &mut Tx);
}

// Update `ZeroizingVaultState::sidebar_pane` default width from `228.0` -> `basepass_theme::metrics::SIDEBAR_W` (`200.0`),
// clamped to `SIDEBAR_MIN_W..=SIDEBAR_MAX_W` (`180.0..=280.0`).
```

```rust
// --- In `crates/basepass-app/src/views/settings.rs` (owned by `UI-2E`, called by `UI-3` & `UI-2F`) ---
pub fn main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El;

pub fn compact_main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El;

// --- In `crates/basepass-app/src/views/generator.rs` (owned by `UI-2C`, called by `UI-3` & `UI-2F`) ---
pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
```

```rust
// --- In `crates/basepass-app/src/views/sidebar.rs` (owned by `UI-2B`, called by `UI-2C`, `UI-2F`, `UI-3`) ---
// Preserve existing public exports AND add `titlebar_inset: f32` (or keep `view` taking `titlebar_inset`):
pub fn icon_for_item_type(kind: ItemType) -> &'static Icon;
pub fn view(
    unlocked: &ZeroizingVaultState,
    titlebar_inset: f32,
    k: &Kit,
    ext: &BasePassExt,
) -> El;
pub fn compact_drawer_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
```

```rust
// --- In `crates/basepass-app/src/views/workspace.rs` (owned by `UI-2B`, called by `UI-3`) ---
// Preserve existing `view(...)` signature or pass `titlebar_inset: f32` cleanly via `cx: &mut Cx<AppState>`!
// `workspace::view` already receives `cx: &mut Cx<AppState>`, so `cx.titlebar_inset()` is read directly inside `workspace::view` without changing its signature!
```

```rust
// --- In `crates/basepass-app/src/views/lock_screen.rs` (owned by `UI-2A`, called by `UI-3`) ---
// Add `titlebar_inset: f32` parameter (passed `cx.titlebar_inset()` by `lib.rs` in `UI-3`):
pub fn view(
    state: &AppState,
    locked: &LockedState,
    titlebar_inset: f32,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El;
```

---

## 5. Detailed Per-Lane Specifications

### 5.1 Lane `UI-1A` — Theme Tokens, Metrics & Brand Assets

**Owned files (7):** `tokens/basepass.tokens.json`, `crates/basepass-theme/src/{tokens,brand,lib}.rs`, `crates/basepass-theme/tests/{theme_contrast,headless_smoke}.rs`, `lane-reports/W8-UI-1A.md`.
**Depends on:** None (Phase 1 root).

**Concrete changes & mockup target values (`design/ui-mock/basepass-ui-mock.html`):**
1. **`tokens/basepass.tokens.json` & `src/tokens.rs`:**
   - Update `"sidebar-w": 200`, `"list-w": 300`; add `"titlebar-h": 38`, `"field-label-w": 92`.
   - Verify color tokens match mockup CSS variables:
     - Dark: `--bg: #12100e`, `--surf: #1a1612`, `--surf2: #221d18`, `--well: #0c0a08`, `--tx: #e8dcc8`, `--mut: #9e9384`, `--faint: #6f6659`, `--pr: #44c4c0`, `--prfg: #0b1615`.
     - Light: `--bg: #f6f2ea`, `--surf: #ffffff`, `--surf2: #f1ece2`, `--well: #ebe5da`, `--tx: #1a1612`, `--mut: #5c5347`, `--faint: #847a6c`, `--pr: #0b5d63`, `--prfg: #f8f5ef`.
   - Ensure `kit.text_short_of_floor().is_empty()` across all 16 `(dark, increased_contrast, srgb_blend, touch_controls)` combinations.
2. **`crates/basepass-theme/src/brand.rs` (NEW):**
   - Implement Seam `W8-S1` verbatim (`MARK_L_DARK`, `MARK_L_LIGHT`, `MARK_XS_DARK`, `MARK_XS_LIGHT`, `MARK_L_MONO`, `MARK_XS_MONO`, `APP_ICON_PNG`, `mark_l`, `mark_xs`, `mark_mono`, `mark_mono_l`, `wordmark`, `wordmark_sm`, `lockup`).
   - Load SVGs/PNG strictly with `include_str!` / `include_bytes!` from `assets/brand/src/*.svg` and `assets/brand/out/macos/AppIcon.iconset/icon_256x256.png`. Zero raw `#rrggbb` literals in `.rs` source.
3. **`crates/basepass-theme/src/lib.rs`:**
   - Export `pub mod brand;` and `pub mod metrics;`.
   - Add the typography constants and extend `BasePassExt` per Seam `W8-S1` (all `TextStyle::tracking(...)` in points, scaled appropriately with `Kit::text_scale()`).
   - Keep `DISPLAY_H1` (`28/34`, w500, tracking `-0.7`) and `TOTP_HERO` (`24/30`, w500, tracking `1.9`) intact.
4. **Tests (`theme_contrast.rs`, `headless_smoke.rs`):**
   - Assert `"sidebar-w" == 200.0`, `"list-w" == 300.0`, `"titlebar-h" == 38.0`, `"field-label-w" == 92.0`.
   - Assert `brand::APP_ICON_PNG` begins with PNG magic bytes `\x89PNG\r\n\x1a\n` and every `brand::MARK_*` has a valid `view_box()`.
   - Render `brand::mark_l`, `brand::mark_xs`, `brand::mark_mono`, and `brand::lockup` in `headless_smoke.rs` across dark and light modes with zero key warnings and zero overflows.

**Acceptance checks:** `cargo test -p basepass-theme` (run by `UI-3`) passes 100%, including zero raw hex literals and empty `text_short_of_floor()`.

---

### 5.2 Lane `UI-1B` — Shared Components, Window Chrome, Tray P2 Mark & App Icon

**Owned files (10):** `crates/basepass-app/src/views/components/{mod,avatar,field_card,status_pill,titlebar}.rs`, `crates/basepass-app/src/desktop/{shortcuts,tray,mod}.rs`, `crates/basepass-app/src/main.rs`, `lane-reports/W8-UI-1B.md`.
**Depends on:** `UI-1A` (`W8-S1`).

**Concrete changes & mockup target values:**
1. **`views/components/avatar.rs` (NEW):**
   - `AvatarSize::Sm`: `32×32 pt`, `radius(8.0)`, `13 pt` Space Grotesk 600.
   - `AvatarSize::Lg`: `44×44 pt`, `radius(12.0)`, `17 pt` Space Grotesk 600.
   - Deterministic hash of `title` selects from 5 harmonious semantic surface/ink pairs derived purely from `Kit` / `BasePassExt` tokens (Faience soft, Success soft, Info soft, Warning soft, Muted neutral), guaranteeing WCAG AA contrast without raw hex literals.
2. **`views/components/field_card.rs` (NEW):**
   - `FieldCard`: `fill(k.c.bg_base)` (or `ext.surface_well` when `.well()`), `border(1.0, k.c.border_muted)`, `radius(10.0)`, `px(12.0).py(10.0)`, `gap(8.0)`.
   - `FieldRow`: horizontal row (`gap(12.0)`, `items_center()`) with fixed `metrics::FIELD_LABEL_W` (`92.0 pt`) label in `11.5 pt` `k.c.text_faint`, growing value (`grow(1.0).min_w(0.0)`), and optional trailing actions (`gap(4.0)`). Supports `.stacked(true)` for narrow phone layouts.
   - `tag_chips_row`: `row().wrap().gap(6.0)` of quiet `11 pt` pills (`px(8.0).py(3.0).radius(6.0).fill(k.c.layer_01).border(1.0, k.c.border_muted)`).
3. **`views/components/status_pill.rs` (NEW):**
   - Quiet pill (`px(7.0).py(2.0).radius(6.0)`, `11 pt` Inter 500, optional `11 pt` Lucide icon) supporting `Muted`, `Accent`, `Success`, `Warning`, `Danger` tones from `Kit` tokens (always paired with text/icon per WCAG 1.4.1).
4. **`views/components/titlebar.rs` (NEW):**
   - `drag_strip(key, leading_inset)`: `row().key(key).w_full().h(metrics::TITLEBAR_H)` with leading spacer `w(leading_inset)` (when `> 0.0`, `a11y_hidden()`) + `el().key(format!("{key}/drag")).grow(1.0).h_full().window_drag().a11y_hidden()`.
   - `titlebar_row(key, leading_inset, title, trailing, k)`: `row().key(key).w_full().h(metrics::TITLEBAR_H).items_center()` where ONLY the optional bare title and the growing empty spacer carry `.window_drag()`; any `trailing` interactive cluster is wrapped in `.no_window_drag()`.
5. **`desktop/shortcuts.rs`:**
   - Update macOS `desktop_chrome()` to `traffic_lights: Some((14.0, 12.0))` (vertically centered in `38 pt` titlebar). Non-macOS stays `Chrome { full_size_content: false, traffic_lights: None, drag_regions: false }`.
   - Implement `format_shortcut_hint(key: &str) -> String`: `"⌘{key}"` on macOS, `"Ctrl+{key}"` on Linux/Windows.
6. **`desktop/tray.rs`:**
   - Rasterize `&basepass_theme::brand::MARK_XS_MONO` via `rune::text::icon_coverage(&MARK_XS_MONO, px)` into RGBA bitmaps (`22×22` 1× and `44×44` 2×) with white RGB + rasterized coverage alpha, building `TrayIcon::rgba(22, 22, rgba_1x).with_rgba(44, 44, rgba_2x).point_size(22.0, 22.0).template(true)`.
7. **`desktop/mod.rs` & `main.rs`:**
   - Guard background IPC / tray spawning in `desktop/mod.rs` with `if rune::is_headless() { return; }` so `--tree` / `--snap` runs never touch OS tray/sockets.
   - In `main.rs`, before `app.run()`, when `!rune::is_headless()`, call `let _ = rune::set_app_icon_choice(rune::AppIcon::Image(basepass_theme::brand::APP_ICON_PNG.to_vec()));`.

**Acceptance checks:** Shared components compile cleanly against `W8-S1`, obey `#![forbid(unsafe_code)]`, zero raw hex literals, zero Unicode emojis, and `tray::build_tray_icon()` produces a non-empty P2 bitmap with 2 representations (1× + 2×).

---

### 5.3 Lane `UI-2A` — Lock Screen & FIDO2 CTAP Prompt

**Owned files (3):** `crates/basepass-app/src/views/lock_screen.rs`, `crates/basepass-app/src/desktop/ctap_prompt.rs`, `lane-reports/W8-UI-2A.md`.
**Depends on:** `UI-1A` (`W8-S1`) + `UI-1B` (`W8-S2`).

**Concrete changes & mockup target values (`basepass-ui-mock.html:47-50, 88-96`):**
1. **Movable lock screen (`lock_screen.rs`):**
   - Root `col().key("lock/root").w_full().h_full().fill(k.c.bg_base)` with subtle radial ambient glow (`El::radial_gradient([0.5, 0.36], 340.0, &[(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)])`).
   - Top child: `components::titlebar::drag_strip("lock/titlebar-drag", titlebar_inset)` (`38 pt` height) so the locked window is draggable and double-click-zoomable on macOS, Linux, and Windows while clearing macOS traffic lights!
2. **Frameless centered lock hero (`.lock` / `key("lock/card")`):**
   - Keep key `"lock/card"` (asserted by `apple_rune_launch.rs:167` and `responsive_headless.rs`) on the centered column (`max_w(340.0).px(24.0).gap(12.0).items_center()`), **removing** the heavy outer bordered elevated box so it sits directly on the glowing canvas like the mockup.
   - Brand mark: `basepass_theme::brand::mark_l(k.dark, 56.0).key("lock/brand-mark")` (replaces Lucide `LOCK` icon).
   - Title: `"BasePass"` (`28/34`, Space Grotesk 700, `-0.56 pt` tracking, `k.c.text_strong`, `key("lock/title")`).
   - Subtitle: `"{vault_name} · {account_email}"` (`12/16`, `k.c.text_faint`, `key("lock/subtitle")`).
   - **Subtle PQ badge (Ruling #4 — MANDATORY):** Directly beneath the subtitle, render `components::status_pill("lock/pq-badge", "X-Wing + ML-DSA-65", Some(&icons::raw::SHIELD_CHECK), PillTone::Muted, k, ext)` — small (`11 pt`), quiet, muted tokens (preserving `responsive_headless.rs:762`'s assertion `rt.find("lock/pq-badge").is_some()`).
   - Password field (`key("lock/password")`): `w(metrics::LOCK_INPUT_W.min(avail))` (`280 pt` on desktop, full width on narrow phone), `h(metrics::LOCK_INPUT_H)` (`40 pt`), `radius(10.0)`, `1 pt` `ext.border_control`, Faience focus ring, Enter submits unlock.
   - Primary CTA (`key("lock/unlock-btn")`): full `280 pt` width, `40 pt` height (`>= 44 pt` on touch/compact), `ButtonVariant::Primary` (Faience turquoise fill, `primary-fg` ink), label `"Unlock"`.
   - Secondary unlock row (`gap(8.0)`, quiet `ButtonVariant::GhostMuted` / `Outline` buttons): `"Touch ID"` / `"Biometric"`, `"Passkey"`, `"Recovery Kit"` (only showing hardware/biometric triggers honestly supported, preserving existing keys `lock/passkey-btn`, `lock/recovery-btn`, `lock/fido2-btn` where present).
   - Error banner (when `locked.error.is_some()`): quiet `PillTone::Danger` / `Callout` below input, `LiveRegion::Assertive`.
   - **Toast pin bug fix:** Bottom-centered lock-screen toast MUST use `.pin(Some(0.0), None, Some(0.0), Some(20.0)).justify_center().wheel_passes_below()` (fixing `UI-REVIEW.md`'s inverted `pin` arg order).
3. **`desktop/ctap_prompt.rs`:**
   - Replace generic icon header with `brand::mark_xs(k.dark, 20.0)` + `Dialog` hairline border (`k.c.border_muted`), clean `FieldCard` for PIN/account selection, preserving all `desktop/ctap-*` keys (`desktop-ctap-prompt` scene).

**Headless scenes updated:** `lock-dark`, `lock-light`, `desktop-ctap-prompt`.
**Acceptance checks:** Lock screen has `lock/titlebar-drag` (`h == 38.0`), `lock/brand-mark` (`56×56`), `lock/pq-badge` present and quiet, `lock/card` centered, zero overflows at `1180×740` and `390×844` (with safe area `[59, 0, 34, 0]`).

---

### 5.4 Lane `UI-2B` — Desktop 3-Pane Workspace, Sidebar & Item List

**Owned files (3):** `crates/basepass-app/src/views/workspace.rs`, `crates/basepass-app/src/views/sidebar.rs`, `lane-reports/W8-UI-2B.md`.
**Depends on:** `UI-1A` (`W8-S1`) + `UI-1B` (`W8-S2`) + `UI-3` (`W8-S3`).

**Concrete changes & mockup target values (`basepass-ui-mock.html:12-31, 74-86` & Rulings #1, #2):**
1. **Desktop 3-pane shell (`views/workspace.rs`):**
   - Use `SplitView::new(main_panes)` with:
     - `.key("workspace/split")`
     - `.sidebar(&state.sidebar_pane, |s: &mut AppState| &mut s.sidebar_pane, sidebar_el)` (width default `200.0 pt`, min `180.0`, max `280.0`)
     - `.titlebar(false)` (omits `SplitView`'s default 48 pt band so BasePass's 38 pt drag strips own the top edge)
     - `.titlebar_inset(cx.titlebar_inset())`
     - `.hide_sidebar_toggle()`
     - `.flat_main(true)` (zero outer frame inset, zero rounded card, 1 pt hairline divider)
     - `.background(Some(ext.surface_well))`
     - `.pane_keys("workspace/sidebar", "workspace/main", "workspace/inspector")`
   - **3-column proportions (`200px 300px 1fr`):**
     - `sidebar` pane (`workspace/sidebar`): `200 pt` default, `--well` (`ext.surface_well`) fill, `1 pt` right border (`k.c.border_muted`).
     - `main_panes` = `row().w_full().h_full()`:
       - **When `unlocked.nav` is a vault/kind item list:**
         - Middle column (`key("workspace/list")`): fixed `w(metrics::LIST_W)` (`300.0 pt`), `h_full()`, `fill(k.c.bg_base)`, `border_sides([0.0, 1.0, 0.0, 0.0], k.c.border_muted)`.
         - Right column (`key("workspace/detail")`): `grow(1.0).min_w(0.0).h_full().fill(k.c.layer_01)` (`680 pt` at `1180 pt` wide!).
       - **When `unlocked.nav` is a full-width secondary/settings/generator view:**
         - Single `grow(1.0)` surface (or list + inspector split where the secondary view provides an inspector, keeping `workspace/list` / `workspace/detail` keys consistent with existing `views_headless.rs` and `w4_views_headless.rs`).
   - **List pane top (`workspace/list`):**
     - Top `38 pt` drag strip (`components::titlebar::drag_strip("list/titlebar-drag", 0.0)`), OR `38 pt` header row with `.window_drag()` strictly on empty spacer.
     - Search bar (`key("workspace/search")`, `px(10.0).pb(8.0)`): recessed `TextInput` with leading `SEARCH` icon (`14 pt`), placeholder `"Search vault..."`, trailing quiet `<kbd>` hint using `shortcuts::format_shortcut_hint("K")` (`px(5.0)`, `11 pt` mono, `k.c.text_faint`, `1 pt` `k.c.border_muted`, `radius(4.0)` — no heavy background fill per mockup `.search kbd`), plus `+` `New Item` icon button (`key("workspace/new-item-btn")`).
   - **Item rows (virtualized via `El::virtual_rows` + `.virtual_rows_version(...)`):**
     - Fixed row height `metrics::ROW_H` (`56.0 pt`), `px(10.0)`, `py(6.0)`, `radius(8.0)`, `gap(10.0)`.
     - Selected row fill: `ext.primary_soft` (`rgba(68,196,192,0.12)` dark / `rgba(11,93,99,0.10)` light) + `1 pt` subtle accent border or clean highlight (WCAG AA contrast + `a11y_selected(true)`).
     - Leading: `components::monogram_avatar(format!("list/avatar/{id}"), &title, AvatarSize::Sm, k, ext)` (`32×32 pt`).
     - Center (`grow(1.0).min_w(0.0)`): title in `ext.item_title` (`13.5/18`, w500, `k.c.text_strong`, truncated) + subtitle (username / domain / masked card) in `ext.item_subtitle` (`11.5/15`, `k.c.text_muted`, truncated).
     - Trailing: quiet `StatusPill` (`TOTP` / `PK` / star icon) only when applicable; never clutter every row.
     - **NEVER put `.window_drag()` on the scroll list or any item row.**
   - **Toast pin fix:** Bottom-right clipboard/status toast uses `.pin(None, None, Some(20.0), Some(20.0)).wheel_passes_below()`.

2. **Sidebar (`views/sidebar.rs` — Rulings #1 & #2):**
   - **Top chrome:** `components::titlebar::drag_strip("sidebar/titlebar-drag", titlebar_inset)` (`38 pt`, clearing `74 pt` macOS traffic lights), followed by `basepass_theme::brand::lockup(k, ext, 20.0, false, "sidebar/brand")` (`px(12.0).pb(8.0)`).
   - **Three exact sections (section headers in `ext.section_label` `11 pt` uppercase `k.c.text_faint`, `pt(10.0).pb(4.0).px(10.0)`):**
     1. **`VAULTS`** (Ruling #2):
        - `Personal` (`NavSection::All`, count badge)
        - Each shared vault from `unlocked.w4_views.shared_vaults.vaults` (`NavSection::SharedVault(vault.vault_id.clone())`, e.g., `Family`, `BaseDatum ops`, with member/item count)
        - `Trash` (`NavSection::Trash`, count badge when `> 0`)
     2. **`KINDS`** (Ruling #1):
        - `Logins`, `Passkeys`, `Cards`, `Notes`, `Identities`, `SSH Keys`, `API Keys`, `Sends`, `Requests` *(Requests placed directly below Sends!)*
     3. **`SECURITY`** (Ruling #1):
        - `Watchtower` (with quiet issue count badge when `> 0`)
        - `Generator` (`NavSection::Generator`)
        - `Agent seats` (`NavSection::Seats`)
        - `Audit trail` (`NavSection::Audit`)
   - **Removed from top-level sidebar (Ruling #1):** `Import & Export` moves inside `Settings`.
   - **Folders & Tags (Ruling #1):** Hide both sections completely when empty; when non-empty, render as compact, quiet filter chips under a collapsible or subtle section (never noisy empty placeholders).
   - **Sidebar footer (Ruling #1):**
     - **Desktop (`sidebar::view`):** `border_sides([1.0, 0.0, 0.0, 0.0], k.c.border_muted)`, `px(10.0).py(8.0)`, horizontal row with green/Faience `6 pt` status dot + `"Synced · Private Base · E2EE"` (`11 pt` `k.c.text_faint`, truncated) + trailing `IconButton::new(&icons::raw::SETTINGS)` (`key("sidebar/settings-btn")`, navigates to `NavSection::Settings`) and lock icon button (`key("sidebar/lock-btn")` — compact ghost icon button on desktop, tooltip `"Lock Vault"`).
     - **Compact Drawer (`sidebar::compact_drawer_view`):** Retain full `>= 44 pt` `key("sidebar/lock-btn")` + `key("sidebar/settings-btn")` so `responsive_headless.rs:824` stays green.
   - Preserve `pub fn icon_for_item_type(kind: ItemType) -> &'static Icon`.

**Headless scenes updated:** `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`.
**Acceptance checks:** At `1180×740`, `workspace/sidebar` width `== 200 ± 2 pt`, `workspace/list` width `== 300 ± 2 pt`, `workspace/detail` width `>= 660 pt`; `sidebar/titlebar-drag` height `== 38 pt`; `workspace-10k` mounts `< 40` virtualized row widgets.

---

### 5.5 Lane `UI-2C` — Item Detail Inspector, TOTP Well, Generator & Attachments

**Owned files (5):** `crates/basepass-app/src/views/{detail,totp_well,generator,attachments}.rs`, `lane-reports/W8-UI-2C.md`.
**Depends on:** `UI-1A` (`W8-S1`) + `UI-1B` (`W8-S2`) + `UI-3` (`W8-S3`).

**Concrete changes & mockup target values (`basepass-ui-mock.html:32-46, 62-66` & Ruling #3):**
1. **`views/detail.rs`:**
   - Surface fill: `k.c.layer_01` (`--surf`).
   - Top `38 pt` drag strip: `components::titlebar::drag_strip("detail/titlebar-drag", 0.0)` at top of `detail/root`.
   - **Header (`key("detail/header")`, `px(24.0).pt(4.0).pb(16.0)`):**
     - Leading: `components::monogram_avatar("detail/avatar", &item.metadata.title, AvatarSize::Lg, k, ext)` (`44×44 pt`, `radius(12.0)`).
     - Title stack: item title (`20/26`, Space Grotesk 600, `k.c.text_strong`, `key("detail/title")`) + item type & vault subtitle (`12/16`, `k.c.text_muted`).
     - Action row (`key("detail/actions")`, `gap(8.0)`, `.no_window_drag()`):
       - For `ItemType::Login` in inspector mode: primary Faience CTA `Button::new("Open & fill").variant(ButtonVariant::Primary).icon(&icons::raw::EXTERNAL_LINK)` (`key("detail/open-fill-btn")`, `radius(8.0)`, calls `s.open_and_fill_selected(tx)` per Ruling #3).
       - `Edit` (`ButtonVariant::Outline`, `key("detail/edit-btn")`), Favorite star (`key("detail/fav-btn")`), Trash/Restore (`key("detail/trash-btn")`). In edit mode: `Cancel` (`key("detail/cancel-edit-btn")`) + `Save` (`key("detail/save-btn")`).
   - **Inspector body (`px(24.0).py(16.0).gap(12.0)`):**
     - Group related fields inside recessed `components::FieldCard`s (`--bg` fill, `1 pt` `k.c.border_muted`, `radius(10.0)`) using `92 pt` `FieldRow`s:
       - Credentials card: Username (selectable + copy button), Password (concealed `CONCEALED_MASK` or syntax-colored `build_password_spans` via `rich` + reveal/copy/generator buttons), Website URL (selectable + open-url button).
       - TOTP well (`totp_well::view` when present).
       - Passkeys card (if login has passkeys).
       - **Notes card (`key("detail/notes-card")`):** In **inspector mode**, render read-only wrapped selectable text (`text(notes).wrap().selectable(true).key("detail/notes")`) inside a `FieldCard` — NO editable `TextArea` chrome until `Edit` is clicked! In **editor mode**, render `TextArea::new(...).return_inserts_newline(true).key("detail/notes")`.
       - Metadata & tags card: `components::tag_chips_row("detail/tags", ...)` + quiet created/updated timestamps (`11.5 pt` `k.c.text_faint`).
   - Preserve `pub const CONCEALED_MASK`, `pub fn build_password_spans`, and `pub fn view`.

2. **`views/totp_well.rs`:**
   - Recessed `FieldCard::new("detail/totp").well()` (`ext.surface_well` fill, `radius(10.0)`, `px(14.0).py(12.0)`):
     - Header label `"ONE-TIME PASSWORD"` (`ext.section_label`) + issuer/account caption (`11.5 pt` `k.c.text_faint`).
     - Monospace 6/8-digit grouped code (`ext.totp_hero`: `24/30`, JetBrains Mono 500, `1.9 pt` tracking, `tnum zero`, tinted `ext.totp_urgent` when `remaining_secs <= 5`).
     - Right side: `32 pt` `ProgressCircle` driven smoothly via `Live<f32>` + remaining seconds label + Copy & QR icon buttons (preserving all `totp/*` keys and `pub fn qr_canvas`).

3. **`views/generator.rs`:**
   - **Preview box (`.gen`, `basepass-ui-mock.html:64`):** `fill(ext.surface_well)`, `border(1.0, k.c.border_muted)`, `radius(12.0)`, `padding(12.0)`, centered syntax-colored password/passphrase in `ext.generator_mono` (`17/22`, JetBrains Mono 500, `0.68 pt` tracking).
   - Mode `SegmentedControl::new(&["Password", "Passphrase"], ...)` (`key("generator/mode")`).
   - Native `Slider` for length (`8..=64`) / word count (`3..=10`) with tabular value readout.
   - Native `Switch` rows for uppercase / lowercase / digits / symbols / separator / capitalize.
   - Strength meter bar + entropy bits + Regenerate & Copy (`copy_secret_with_countdown`) buttons.
   - Implement both `popover_trigger_and_overlay` (existing, used in `detail.rs`) AND standalone `pub fn main_view(...)` (with `38 pt` drag strip) + `pub fn compact_main_view(...)` for `NavSection::Generator`.

4. **`views/attachments.rs`:**
   - Wrap encrypted attachments list inside `FieldCard` (`--bg`, `radius(10.0)`) with hairline row dividers, preserving all `attachments/*` keys (`views-attachments` scene).

**Headless scenes updated:** `views-totp`, `views-generator`, `views-attachments`, plus `workspace-dark`/`workspace-light` detail pane.
**Acceptance checks:** Detail pane mounts `detail/titlebar-drag` (`38 pt`), `detail/avatar` (`44×44`), `detail/open-fill-btn`, read-only `detail/notes` in inspector mode, `detail/totp` well (`ext.surface_well`), and `views-generator` mounts `.gen` preview + native `Slider`/`Switch`.

---

### 5.6 Lane `UI-2D` — Secondary Views (8 Views)

**Owned files (9):** `crates/basepass-app/src/views/{watchtower,sends,requests,shared_vaults,import_export,passkeys,seats,audit}.rs`, `lane-reports/W8-UI-2D.md`.
**Depends on:** `UI-1A` (`W8-S1`) + `UI-1B` (`W8-S2`).

**Concrete changes across all 8 views:**
- **Common chrome & restraint rules:**
  - Every desktop `main_view` / `view` starts with `components::titlebar::drag_strip("<view>/titlebar-drag", 0.0)` (`38 pt`), followed by a quiet single-line header (`20/26` Space Grotesk 600 title, muted `12 pt` subtitle, max 1 primary CTA button + secondary outline/ghost actions).
  - Outer canvas fill: `k.c.layer_01` (`--surf`); inner grouped content sits in recessed `components::FieldCard`s (`k.c.bg_base`, `1 pt` `k.c.border_muted`, `radius(10.0)`).
  - Replace noisy stacked bright badges with `components::status_pill` (`PillTone::Muted` / semantic tones only for real alerts).
  - Preserve **every existing `rt.find(...)` element key** asserted by `tests/views_headless.rs`, `tests/w4_views_headless.rs`, `tests/responsive_headless.rs`, and `tests/e2e_desktop_rune.rs`!
  - Preserve both desktop (`main_view` / `inspector_view` / `view`) and compact phone (`compact_main_view` / `compact_view`) entry points with `>= 44 pt` mobile touch targets.
- **View-specific target refinements:**
  1. **`watchtower.rs` (`basepass-ui-mock.html:67, 99`):**
     - Group summary metrics inside a single recessed card (`--bg`, `1 pt` `--bd`, `radius(12.0)`, `padding(16.0)`) with `.wt` rows (`gap(12.0).py(8.0)`, hairline `border_sides([0.0, 0.0, 1.0, 0.0], k.c.border_muted)` between rows) where each metric number renders in `ext.watchtower_stat` (`22/26` Space Grotesk 600, fixed `w(36.0)` right/left aligned) alongside bold label + muted description. Keep the `ProgressCircle` health gauge compact and aligned beside/above the summary card; keep HIBP k-anonymity card quiet.
  2. **`sends.rs` & `requests.rs`:** Clean list cards (`FieldCard`), quiet expiration/status `StatusPill`s, uncluttered inspector pane, preserve `sends/qr-modal` + `qr-canvas` and X-Wing PQ wording.
  3. **`shared_vaults.rs`:** Quiet member role rows (`FieldCard`), PQ X-Wing + ML-DSA-65 rotation `StatusPill`, preserve `shared-vaults/invite-modal` and `.pbevidence` export actions.
  4. **`import_export.rs`:** Works seamlessly both when rendered directly (`views-import-export`, `responsive-phone-import-export`) and when embedded inside `Settings → Import & Export` (omit duplicate `38 pt` titlebar drag strip when embedded via an internal helper or `embedded_view(...)` called by `UI-2E` if needed, while keeping `pub fn main_view(...)` signature unchanged!).
  5. **`passkeys.rs`:** Clean RP domain rows with `AvatarSize::Sm` monogram + `StatusPill` distinguishing `ML-DSA-65` / `ML-DSA-44` PQ passkeys from `ES256` / `Ed25519`.
  6. **`seats.rs` & `audit.rs`:** Quiet agent seat grant cards (`FieldCard`), restrained cloud-warning callout, crisp `Table` with hairline borders and muted audit inspector (`workspace-seats`, `workspace-audit`, `responsive-phone-audit`).

**Headless scenes updated:** `views-watchtower`, `views-sends`, `views-sends-qr`, `views-requests`, `views-shared-vaults`, `views-import-export`, `views-passkeys`, `workspace-seats`, `workspace-audit`.
**Acceptance checks:** All 9 scenes render with zero overflows, zero key warnings, zero idle animations, and every existing `views_headless.rs` / `w4_views_headless.rs` key assertion passes unchanged.

---

### 5.7 Lane `UI-2E` — Settings & About View + Security Dialog

**Owned files (3):** `crates/basepass-app/src/views/settings.rs` *(NEW)*, `crates/basepass-app/src/desktop/security.rs`, `lane-reports/W8-UI-2E.md`.
**Depends on:** `UI-1A` (`W8-S1`) + `UI-1B` (`W8-S2`) + `UI-3` (`W8-S3`).

**Concrete changes (Rulings #1, #4, #5):**
1. **`crates/basepass-app/src/views/settings.rs` (NEW):**
   - Implement `pub fn main_view(...)` (desktop, with `38 pt` `components::titlebar::drag_strip("settings/titlebar-drag", 0.0)`) and `pub fn compact_main_view(...)` (phone, `>= 44 pt` controls).
   - Section navigation via `SegmentedControl::new(&["Appearance", "Security", "Import & Export", "About"], Some(state.settings_section() as usize)).as_tabs().key("settings/tabs")` switching `state.set_settings_section(...)`.
   - **`SettingsSection::Appearance` (Ruling #5):**
     - `FieldCard` (`key("settings/appearance-card")`) with `FieldRow` `"Theme"` containing `SegmentedControl::new(&["System", "Dark", "Light"], Some(state.theme_preference().index())).key("settings/theme-segmented").on_pick(|s: &mut AppState, idx, tx| s.set_theme_preference(ThemePreference::from_index(idx), tx))`.
     - Honest description noting `"Follows your operating system appearance by default."` plus live indicator of current Increased Contrast & Reduced Motion OS settings.
   - **`SettingsSection::Security`:**
     - `FieldCard` (`key("settings/security-card")`) exposing auto-lock enabled `Switch`, idle timeout selector, lock-on-sleep & lock-on-screen-lock `Switch`es, clipboard auto-clear duration, OS screen-capture protection status (`desktop/capture-support-badge`, honest Linux warning when `CaptureProtectionSupport::UnsupportedLinux`), and global shortcut display/config.
   - **`SettingsSection::ImportExport` (Ruling #1):**
     - Hosts vault import & export directly (calling `crate::views::import_export::main_view` / `compact_main_view` or navigating cleanly via `NavSection::ImportExport` while keeping all import/export controls accessible without leaving Settings).
   - **`SettingsSection::About` (Ruling #4):**
     - Centered/leading `basepass_theme::brand::mark_l(k.dark, 56.0).key("settings/about-mark")`, `"BasePass"` wordmark + version, `"Zero-knowledge local-first vault synced via Private Base E2EE"`.
     - `FieldCard` (`key("settings/pq-architecture-card")`) presenting the full **Post-Quantum Cryptography Summary**:
       - Key Exchange / Sharing / Requests: **X-Wing (`X25519 + ML-KEM-768`)**
       - Signatures / Passkeys / Audit Evidence: **ML-DSA-65** (plus classical WebAuthn compatibility)
       - Vault Encryption & KDF: **XChaCha20-Poly1305**, **SQLCipher**, **Argon2id**
       - Memory Hygiene: **`ZeroizingVaultState`** dropped immediately on lock + auto-clearing concealed clipboard.
2. **`crates/basepass-app/src/desktop/security.rs`:**
   - Restyle `settings_modal_view` with `FieldCard` + `StatusPill` while preserving **every** existing key (`desktop/security-dialog`, `desktop/capture-support-badge`, `desktop/capture-linux-callout`, `desktop/clipboard-toast`) and **every** existing public function signature.
   - Fix `clipboard_countdown_toast` pinning to `.pin(None, None, Some(20.0), Some(20.0)).wheel_passes_below()` (bottom-right).

**Headless scenes added/updated:** `views-settings` *(NEW, registered by `UI-3`)*, `desktop-security`.
**Acceptance checks:** `views-settings` mounts `settings/tabs`, `settings/theme-segmented`, `settings/about-mark`, `settings/pq-architecture-card`; `desktop-security` preserves all `desktop_headless.rs` assertions.

---

### 5.8 Lane `UI-2F` — Responsive Phone / Tablet Shells & iOS Simulator Binary

**Owned files (4):** `crates/basepass-app/src/responsive_state.rs`, `crates/basepass-app/src/views/responsive.rs`, `crates/basepass-app/src/bin/basepass-ios-sim.rs`, `lane-reports/W8-UI-2F.md`.
**Depends on:**
- `responsive_state.rs` & `responsive.rs`: `UI-1A` (`W8-S1`) + `UI-1B` (`W8-S2`) + `UI-3` (`W8-S3`).
- `basepass-ios-sim.rs`: **ONLY `UI-1A` (`W8-S1` — `basepass-theme`)**.

**Concrete changes & mockup target values (`basepass-ui-mock.html:52-61, 100-112`):**
1. **`crates/basepass-app/src/responsive_state.rs`:**
   - Update `MobileTab` to the 4 mockup bottom tabs:
     - `Vault` (`NavSection::All`)
     - `Generator` (`NavSection::Generator`)
     - `Sends` (`NavSection::Sends`)
     - `Settings` (`NavSection::Settings`)
   - Add `pub mobile_kind_filter: Option<basepass_core::ItemType>` to `ResponsiveState` (for quiet phone filter chips: `All`, `Logins`, `Passkeys`, `Cards`, `Notes`).
   - Add `scene_responsive_phone_generator` and `scene_responsive_phone_settings` to `RESPONSIVE_SCENES` (preserving all 8 existing `responsive-*` scenes).
2. **`crates/basepass-app/src/views/responsive.rs`:**
   - **Phone topbar (`key("responsive/phone-topbar")`):**
     - Safe-area & `titlebar_inset` clearance: `top_pad = safe[0] + 6.0`; when `safe[0] == 0.0 && cx.titlebar_inset() > 0.0` (e.g., narrow macOS desktop window), reserve `pl(cx.titlebar_inset() + 8.0)` or a `38 pt` drag strip above so macOS traffic lights never collide with `responsive/nav-drawer-btn`!
     - Leading: `responsive/nav-drawer-btn` (`>= 44×44 pt`) + `basepass_theme::brand::lockup(k, ext, 18.0, true, "responsive/phone-brand")` (`15 pt` `wordmark_sm` matching `basepass-ui-mock.html:103`).
     - Empty growing `.window_drag()` spacer (`key("responsive/phone-spacer")`) — NEVER put `.window_drag()` on the whole topbar row or scroll view.
     - Trailing: `responsive/search-toggle-btn` (`>= 44×44 pt`) + `responsive/lock-btn` (`>= 44×44 pt`).
   - **Phone vault list:**
     - Large title (`ext.phone_title`: `26/32` Space Grotesk 600, `px(16.0).pt(8.0)`).
     - Quiet horizontal filter chips (`All`, `Logins`, `Passkeys`, `Cards`, `Notes`) with `>= 44 pt` hit targets (`hit_slop` or `min_h(44.0)`).
     - Item rows using `components::monogram_avatar(..., AvatarSize::Sm, ...)` (`32×32`), `56 pt` min height, `SwipeRow` actions preserved.
   - **Phone bottom tab bar (`key("responsive/bottom-tabs")`):**
     - 4 equal tabs (`Vault`, `Generator`, `Sends`, `Settings`), each `min_h(44.0)` + `pb(safe[2])`, hairline top border `k.c.border_muted`, Faience active indicator (`icon + label`, WCAG 1.4.1).
   - **Phone secondary routing:** Wire `NavSection::Generator` -> `views::generator::compact_main_view` and `NavSection::Settings` -> `views::settings::compact_main_view`.
   - **Tablet shell (`medium_tablet_shell` / `responsive/tablet-topbar`):**
     - Clear `cx.titlebar_inset()` at the leading edge when `safe[0] == 0.0 && cx.titlebar_inset() > 0.0` so macOS traffic lights never collide with `responsive/nav-drawer-btn` on `640..1024 pt` windows!
     - Keep `.window_drag()` strictly on `responsive/tablet-spacer` (never on interactive rows or scroll views).
     - Keep `responsive/tablet-split`, `responsive/tablet-main`, `responsive/tablet-detail`, and `>= 44 pt` controls intact.
3. **`crates/basepass-app/src/bin/basepass-ios-sim.rs` (depends ONLY on `UI-1A`):**
   - Replace placeholder glyph/wordmark with `basepass_theme::brand::lockup(k, ext, 18.0, true, "ios-sim/brand")` and `basepass_theme::brand::mark_l(k.dark, 56.0)` on locked state.
   - Align palette, typography (`ext.phone_title`, `ext.item_title`, `ext.item_subtitle`), and 4-tab bottom nav (`Vault`, `Generator`, `Sends`, `Settings`) with the phone mockup while keeping all iOS Simulator safe-area insets and `>= 44 pt` touch targets intact.

**Headless scenes added/updated:** All 8 existing `responsive-*` scenes + **NEW** `responsive-phone-generator`, `responsive-phone-settings`.
**Acceptance checks:** At `390×844` with `safe_area = [59.0, 0.0, 34.0, 0.0]` and `360×640` floor, zero overflows, every interactive control `>= 44 pt`, `responsive/phone-topbar` & `responsive/bottom-tabs` clear safe areas, and `responsive-tablet-split` at `820×1180` clears `titlebar_inset`.

---

### 5.9 Lane `UI-3` — Integrator, State/Nav Wiring, Test Updates & Visual Acceptance Gate

**Owned files (13):** `Cargo.toml`, `crates/basepass-app/src/{state,lib}.rs`, `crates/basepass-app/src/views/mod.rs`, `crates/basepass-app/tests/{app_headless,desktop_headless,views_headless,w4_views_headless,responsive_headless,e2e_desktop_rune,apple_rune_launch,wave8_visual_gate}.rs`, `lane-reports/W8-UI-3.md`.
**Depends on:** Phase 1 (`UI-1A`, `UI-1B`) and Phase 2 (`UI-2A`..`UI-2F`).

**Concrete integration responsibilities:**
1. **`Cargo.toml`:** Add `"png"` to root `[workspace.dependencies] rune.features` (enables `set_app_icon_choice` on Linux & Windows; keep single pinned `rune` rev `9f5126a8ce8e92dda7b061b36487900e30b3219a`).
2. **`crates/basepass-app/src/state.rs`:**
   - Implement Seam `W8-S3` (`ThemePreference`, `SettingsSection`, `NavSection::{Generator, Settings, SharedVault(String)}`, `theme_preference`, `set_theme_preference`, `settings_section`, `set_settings_section`, `open_and_fill_selected`).
   - Update default `ZeroizingVaultState::sidebar_pane` width to `basepass_theme::metrics::SIDEBAR_W` (`200.0`, clamped `180.0..=280.0`).
   - Register `views-settings`, `responsive-phone-generator`, and `responsive-phone-settings` in `SCENES` (bringing total from 30 to 33 named scenes).
   - Filter visible items when `NavSection::SharedVault(vault_id)` is active (showing items belonging to that shared vault).
   - Verify `open_and_fill_selected`: extracts first `https://` URI from selected `LoginItem::uris`, calls `tx.open_url(&url)`, copies `password` via `desktop::security::copy_secret_with_countdown`, and sets toast `"Opened {host} & copied password (clears in 30s)"`.
3. **`crates/basepass-app/src/views/mod.rs`:** Export `pub mod components;` and `pub mod settings;`.
4. **`crates/basepass-app/src/lib.rs`:**
   - Default theme resolves `ThemePreference::System` -> OS `cx.is_dark()` (Ruling #5); `Dark`/`Light` overrides accordingly; preserve `ThemeOverride` for headless scene fixtures.
   - Keyboard shortcuts: `Cmd/Ctrl+K` focuses `"workspace/search"` (or opens Quick Access), `Cmd/Ctrl+,` navigates to `NavSection::Settings`.
   - Pass `cx.titlebar_inset()` into `views::lock_screen::view(...)`.
   - Route `NavSection::Generator` -> `views::generator::main_view`, `NavSection::Settings` -> `views::settings::main_view`, `NavSection::SharedVault(_)` -> item list + detail.
5. **Existing test updates (only where Wave 8 deliberately changed UX behavior):**
   - `app_headless.rs`: update the `detail/notes` newline edit test (`L371-397`) to click `"detail/edit-btn"` before sending `Key::Enter` to `"detail/notes"`; add tests for `open_and_fill_selected` (`rt.take_url_requests()` + clipboard countdown) and `ThemePreference::{System, Dark, Light}`.
   - `desktop_headless.rs`: update macOS `traffic_lights` check to `Some((14.0, 12.0))`; add test verifying `tray::build_tray_icon()` renders non-empty P2 pixels.
   - `views_headless.rs`, `w4_views_headless.rs`, `responsive_headless.rs`, `e2e_desktop_rune.rs`, `apple_rune_launch.rs`: update `MobileTab` assertions to the 4 tabs (`Vault`, `Generator`, `Sends`, `Settings`), include the 3 new scenes, and ensure all 33 scenes pass across Dark, Light, and Increased Contrast.
6. **New automated visual/geometry gate (`crates/basepass-app/tests/wave8_visual_gate.rs`):** Implement §8 below.
7. **Token codegen sync:** If `xtask` token check requires regenerated `tokens.rs`, verify `tokens/basepass.tokens.json` and `crates/basepass-theme/src/tokens.rs` are 100% in sync (without modifying `xtask/`).

---

## 6. Named Headless Scenes Registry (33 Total)

All 30 existing scenes MUST remain registered and green; 3 new scenes are added for Settings and updated mobile tabs:

| Scene Name | Owner | Viewport Target | Status |
| :--- | :---: | :---: | :---: |
| `lock-dark`, `lock-light` | `UI-2A` | `1180×740` & `390×844` | Updated (P2 mark, radial glow, 38 pt drag strip, subtle `lock/pq-badge`) |
| `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k` | `UI-2B` / `UI-2C` | `1180×740` | Updated (200/300/1fr, 38 pt drag strip, P2 lockup, avatars, `FieldCard` detail, `Open & fill`) |
| `workspace-seats`, `workspace-audit` | `UI-2D` | `1180×740` | Updated (quiet surface hierarchy) |
| `views-totp`, `views-generator`, `views-attachments` | `UI-2C` | `1180×740` | Updated (recessed `--well` TOTP & `.gen`, native Slider/Switch) |
| `views-sends`, `views-sends-qr`, `views-requests` | `UI-2D` | `1180×740` | Updated |
| `views-watchtower`, `views-shared-vaults`, `views-import-export`, `views-passkeys` | `UI-2D` | `1180×740` | Updated (Watchtower `.wt` compact card) |
| `views-settings` | `UI-2E` / `UI-3` | `1180×740` | **NEW** (Appearance `System/Dark/Light`, Security, Import & Export, About + PQ summary) |
| `desktop-quick-access`, `desktop-security`, `desktop-ctap-prompt`, `desktop-ipc-approval` | `UI-2A` / `UI-2E` | `1180×740` | Updated |
| `responsive-phone-list`, `responsive-phone-detail`, `responsive-phone-drawer`, `responsive-tablet-split`, `responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys` | `UI-2F` | `390×844` / `820×1180` | Updated (P2 mark, 15 pt wordmark, 26 pt title, filter chips, 4-tab bar, `titlebar_inset`) |
| `responsive-phone-generator`, `responsive-phone-settings` | `UI-2F` / `UI-3` | `390×844` | **NEW** (phone Generator & Settings tabs) |

---

## 7. Mandatory Lane Report Template

Every lane writes `lane-reports/W8-<LANE>.md` (e.g., `lane-reports/W8-UI-1A.md`) containing:

1. **Lane & Base SHA:** Lane ID, base commit SHA, owned files touched (exact list).
2. **Rune Guidance Rules Cited:** Explicit list of rules applied from `rune` skill, `REACT.md`, `api-index.md`, `kit-api-index.md`, `memory.md`, and `rust-best-practices.md` (required by the §1.1 mandatory preamble).
3. **Summary of Changes & Mockup Alignment:** Concrete values matched against `design/ui-mock/basepass-ui-mock.html` and `lane-reports/UI-REVIEW-RULINGS.md`.
4. **Window-Drag & Platform Hygiene Verification:** Confirmation of `38 pt` drag strips, `.window_drag()` placement, `titlebar_inset`, phone/tablet safe areas, `>= 44 pt` touch targets, and WCAG 1.4.1 / Increased Contrast compliance.
5. **Post-Quantum Cryptography Attestation:** Explicit confirmation that zero PQ cryptography, vault storage, or server-free boundaries were altered.
6. **Known Follow-ups / Handoff Notes for `UI-3`.**

---

## 8. `UI-3` Integrator & Visual Acceptance Gate

Wave 8 is **NOT complete** until `UI-3` passes **both** the automated Rust/JSON geometry gate and the `--snap` visual comparison gate and records all results in `lane-reports/W8-UI-3.md`.

### 8.1 Build, Format, Clippy & Headless Test Gate

Run sequentially (never in parallel) with `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`:

```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy -p basepass-theme -p basepass-app --all-targets -- -D warnings
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target RUNE_STRICT_KEYS=1 cargo test -p basepass-theme -p basepass-app
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target RUNE_STRICT_KEYS=1 cargo test -p basepass-app --features tooling --test wave8_visual_gate --test apple_rune_launch
```

### 8.2 Automated `--tree` JSON Geometry Gate (`tests/wave8_visual_gate.rs`)

Using `basepass-app --features tooling --scene <scene> --size <WxH> --tree <path>` (plus headless `Runtime` assertions with `RUNE_STRICT_KEYS=1`), `wave8_visual_gate.rs` MUST parse the `--tree` JSON and assert all of the following tolerances:

| Scene | Viewport | Required `--tree` / Headless Geometry Assertions |
| :--- | :---: | :--- |
| `workspace-dark` & `workspace-light` | `1180×740` | 1. `workspace/sidebar` width `∈ [198.0, 202.0]` (target `200 pt`)<br>2. `workspace/list` width `∈ [298.0, 302.0]` (target `300 pt`)<br>3. `workspace/detail` width `>= 660.0` (target `680 pt` = `1fr`)<br>4. `sidebar/titlebar-drag`, `list/titlebar-drag`, `detail/titlebar-drag` height `∈ [36.0, 40.0]` (target `38 pt`)<br>5. `sidebar/brand/mark` width/height `∈ [18.0, 22.0]` (target `20 pt`)<br>6. `detail/avatar` width/height `∈ [42.0, 46.0]` (target `44 pt`)<br>7. `detail/open-fill-btn` present; `sidebar/settings-btn` present; `detail/notes` present (read-only)<br>8. Zero element overflow beyond `1180×740`, zero `key_warnings`, `!rt.animating()`, `poll() == false` |
| `lock-dark` & `lock-light` | `1180×740` | 1. `lock/titlebar-drag` height `∈ [36.0, 40.0]` (target `38 pt`) and `y <= 1.0` (movable lock screen)<br>2. `lock/brand-mark` width/height `∈ [54.0, 58.0]` (target `56 pt`)<br>3. `lock/password` width `∈ [276.0, 284.0]`, height `∈ [38.0, 44.0]` (target `280×40 pt`)<br>4. `lock/pq-badge` present and height `<= 28.0` (subtle PQ badge per Ruling #4)<br>5. `lock/card` horizontally centered (`|center_x - 590.0| <= 4.0`) |
| `views-settings` | `1180×740` | `settings/titlebar-drag` height `∈ [36.0, 40.0]`, `settings/tabs` present, `settings/theme-segmented` present with 3 segments (`System`, `Dark`, `Light`), zero overflow |
| `views-generator` | `1180×740` | Generator `.gen` preview well present, `Slider` & `Switch` controls mounted, zero overflow |
| `views-watchtower` | `1180×740` | Compact summary card present, all `watchtower/*` keys mounted, zero overflow |
| `responsive-phone-list`, `responsive-phone-generator`, `responsive-phone-settings` | `390×844` (safe area `[59,0,34,0]`) | 1. `responsive/phone-topbar` `y >= 59.0` (clears Dynamic Island) and interactive buttons `>= 44.0 pt`<br>2. `responsive/bottom-tabs` has 4 tabs (`Vault`, `Generator`, `Sends`, `Settings`), each `>= 44.0 pt` tall, bottom edge clears `34 pt` home indicator<br>3. `workspace/split` NOT mounted; zero overflow |
| `responsive-tablet-split` | `820×1180` | `responsive/tablet-topbar` clears `titlebar_inset` when non-zero, `responsive/tablet-main` & `responsive/tablet-detail` non-overlapping, zero overflow |

### 8.3 `--snap` Visual Comparison Gate Against Mockup Values

`UI-3` captures fresh PNG renders using `--features tooling` into `design/ui-review/snaps/after/`:

```bash
# Desktop core (1180x740 @ 2x)
basepass-app --scene workspace-dark  --size 1180x740 --snap design/ui-review/snaps/after/workspace-dark.png  --tree design/ui-review/snaps/after/workspace-dark.tree.json
basepass-app --scene workspace-light --size 1180x740 --snap design/ui-review/snaps/after/workspace-light.png --tree design/ui-review/snaps/after/workspace-light.tree.json
basepass-app --scene lock-dark       --size 1180x740 --snap design/ui-review/snaps/after/lock-dark.png       --tree design/ui-review/snaps/after/lock-dark.tree.json
basepass-app --scene lock-light      --size 1180x740 --snap design/ui-review/snaps/after/lock-light.png      --tree design/ui-review/snaps/after/lock-light.tree.json
basepass-app --scene views-settings  --size 1180x740 --snap design/ui-review/snaps/after/views-settings.png  --tree design/ui-review/snaps/after/views-settings.tree.json
basepass-app --scene views-generator --size 1180x740 --snap design/ui-review/snaps/after/views-generator.png --tree design/ui-review/snaps/after/views-generator.tree.json
basepass-app --scene views-watchtower --size 1180x740 --snap design/ui-review/snaps/after/views-watchtower.png --tree design/ui-review/snaps/after/views-watchtower.tree.json
# Phone & Tablet (390x844 @ 3x, 820x1180 @ 2x)
basepass-app --scene responsive-phone-list      --size 390x844  --snap design/ui-review/snaps/after/phone-list.png      --tree design/ui-review/snaps/after/phone-list.tree.json
basepass-app --scene responsive-phone-detail    --size 390x844  --snap design/ui-review/snaps/after/phone-detail.png    --tree design/ui-review/snaps/after/phone-detail.tree.json
basepass-app --scene responsive-phone-generator --size 390x844  --snap design/ui-review/snaps/after/phone-generator.png --tree design/ui-review/snaps/after/phone-generator.tree.json
basepass-app --scene responsive-phone-settings  --size 390x844  --snap design/ui-review/snaps/after/phone-settings.png  --tree design/ui-review/snaps/after/phone-settings.tree.json
basepass-app --scene responsive-tablet-split    --size 820x1180 --snap design/ui-review/snaps/after/tablet-split.png    --tree design/ui-review/snaps/after/tablet-split.tree.json
```

`UI-3` inspects the `--snap` PNGs side-by-side against `design/ui-review/snaps/mock-dark.png` and `design/ui-review/snaps/mock-light.png` (and `design/ui-mock/basepass-ui-mock.html` CSS values) and verifies in `lane-reports/W8-UI-3.md`:
1. **Surface hierarchy:** `--well` sidebar (`#0c0a08` dark / `#ebe5da` light), `--bg` list (`#12100e` / `#f6f2ea`), `--surf` detail (`#1a1612` / `#ffffff`), recessed `--bg` `FieldCard`s inside `--surf`, hairline `1 pt` dividers.
2. **Brand identity:** P2 Diamond Ring renders cleanly at `56 pt` (lock & About), `20 pt` (desktop sidebar), and `18 pt` (phone topbar) with crisp Space Grotesk `"BasePass"` wordmark — zero Lucide lock placeholder.
3. **Typography & density:** Quiet `11 pt` uppercase sidebar headers, crisp `32 pt` list avatars and `44 pt` detail avatar, single-column readable inspector, `24 pt` slashed-zero monospace TOTP well, `17 pt` centered `.gen` generator well, compact `.wt` Watchtower summary numbers (`22 pt` Space Grotesk).
4. **Rulings compliance:** Sidebar groups (`VAULTS` with Personal + shared vaults + Trash, `KINDS` with Requests under Sends, `SECURITY` with Agent seats & Audit trail), Settings gear in sidebar footer, `Open & fill` CTA on desktop logins, subtle `lock/pq-badge` kept on lock screen, and `System / Dark / Light` switch in `Settings → Appearance`.
5. **No regressions:** Zero clipping, zero text truncation on short labels, zero dark-on-dark or light-on-light contrast defects, zero macOS traffic-light collisions, and clean phone/tablet safe-area geometry.
