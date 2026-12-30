# Wave 8 Lane Report — `UI-2A` (Lock Screen & FIDO2 CTAP Prompt)

## 1. Lane & Base SHA

- **Lane:** `UI-2A` (Phase 2 — NO-COMPILE writer; compiled and verified by `UI-3`)
- **Base Commit SHA:** `7da8970` (`main`, with Phase 1 lanes `UI-1A` and `UI-1B` uncommitted in the working tree)
- **Contract Spec:** `docs/contracts/wave-8.md` §1.1, §2, §2.3, §3, §4.1–§4.3, §5.3, §7, §8.2; `lane-reports/UI-REVIEW-RULINGS.md` (notably **Ruling #4**); `lane-reports/UI-REVIEW.md`; `design/ui-mock/basepass-ui-mock.html` (`mock-dark.png` / `mock-light.png`)
- **Owned Files Touched (3 / 3):**
  1. `crates/basepass-app/src/views/lock_screen.rs` *(MODIFIED)*
  2. `crates/basepass-app/src/desktop/ctap_prompt.rs` *(MODIFIED — `dialog_view` UI only; CTAP bridge, handlers, and unit test untouched)*
  3. `lane-reports/W8-UI-2A.md` *(NEW)*

Zero files outside `UI-2A`'s §3 ownership table were created or modified (`xtask/`, `assets/`, `platforms/`, `state.rs`, `views/mod.rs`, `Cargo.toml`, `crates/basepass-theme/`, `views/components/`, and all other lane files were left untouched). Zero `cargo` commands and zero mutating `git` commands were run.

---

## 2. Seam Items Implemented & Consumed (Exact Signatures)

### 2.1 Seam `W8-S3` Item Implemented (`docs/contracts/wave-8.md` §4.3)

#### `crates/basepass-app/src/views/lock_screen.rs`
```rust
#[must_use]
pub fn view(
    state: &AppState,
    locked: &LockedState,
    titlebar_inset: f32,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El
```

#### `crates/basepass-app/src/desktop/ctap_prompt.rs`
```rust
pub fn dialog_view(state: &AppState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>)
```

### 2.2 Seam `W8-S1` Items Consumed (`crates/basepass-theme`)
- `basepass_theme::brand::mark_l(dark: bool, size: f32) -> El` — `56 × 56 pt` lock-screen hero mark (`lock/brand-mark`)
- `basepass_theme::brand::mark_xs(dark: bool, size: f32) -> El` — `20 × 20 pt` CTAP2 modal brand mark (`ctap/brand-mark`)
- `basepass_theme::DISPLAY` (`Family::Named("Space Grotesk")`) — lock-screen `"BasePass"` title (`28/34`, weight `700`, tracking `-0.56 pt`, scaled via `k.text(...)`)
- `basepass_theme::metrics::{LOCK_INPUT_W, LOCK_INPUT_H}` (`280.0`, `40.0`) — password input, unlock CTA, secondary trigger row width, and CTAP PIN input height (floored via `k.touch_floor(...)`)
- `basepass_theme::BasePassExt::{surface_muted, border_control, primary_soft, primary_glow, secret_mono, secret_alpha}` — recessed input fills/borders, radial lock glow, CTAP touch/selection accents, and Recovery Kit BIP-39 secret typography
- `basepass_theme::icons::{raw::{SHIELD_CHECK, CIRCLE_CHECK, KEY_ROUND, LOCK_OPEN}, triangle_alert, fingerprint_pattern, check}` — Lucide vector icons only (zero Unicode emojis)

### 2.3 Seam `W8-S2` Items Consumed (`crates/basepass-app/src/views/components/`)
- `components::titlebar::drag_strip(key: impl Into<String>, leading_inset: f32) -> El` — `38 pt` movable window-drag strip at the top of `lock/root` (`lock/titlebar-drag`, `y = 0.0`, `h = 38.0`, clearing macOS traffic lights via `titlebar_inset`)
- `components::status_pill(key, label, icon_glyph, tone: PillTone, k, ext) -> El` — Ruling #4 `lock/pq-badge` (`PillTone::Muted`, `"X-Wing + ML-DSA-65"`), `lock/recovery-confirmed-toast` (`PillTone::Success`), `recovery/bip39-badge` (`PillTone::Accent`), `ctap/rp-badge` (`PillTone::Muted`), and `ctap/proto-badge` (`PillTone::Accent`)
- `components::field_card(key) -> FieldCard` — `.well()` for `recovery/words-well`, and standard recessed `.field` cards for `ctap/touch-card`, `ctap/pin-card`, and `ctap/accounts-card`
- `components::monogram_avatar(key, title, AvatarSize::Sm, k, ext) -> El` — `32 × 32 pt` rounded-square monogram avatar for each discoverable passkey row in `ctap/accounts-list`

---

## 3. Summary of Visual & Functional Changes

### 3.1 Lock Screen (`crates/basepass-app/src/views/lock_screen.rs`)
- **Movable window chrome (Contract §2.3):** Added `components::titlebar::drag_strip("lock/titlebar-drag", titlebar_inset)` at the very top of `lock/root` (`h = 38 pt`, `y = 0`). `.window_drag()` lives exclusively on the empty drag spacer inside `drag_strip` — never on `lock/scroll`, `lock/viewport`, `lock/card`, or any interactive parent.
- **Frameless Faience Eclipse hero (Mockup & §5.3):** Replaced the old heavy bordered glass card with a full-bleed `k.c.bg_base` canvas and centered radial glow (`El::radial_gradient([0.5, 0.36], 340.0, [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)])`).
- **Hero stack (`lock/card`, `max_w(340.0)`, `px(24.0)`, `gap(12.0)`, centered via `lock/viewport` `.min_h_frac(1.0).center()`):**
  - `56 × 56 pt` P2 Diamond Ring mark (`brand::mark_l(k.dark, 56.0)`, `lock/brand-mark`, `a11y_hidden()`)
  - `"BasePass"` title (`28/34`, `DISPLAY` Space Grotesk 700, `-0.56 pt` tracking, `lock/title`, `role("heading")`)
  - Quiet subtitle `"<vault_name> · Private Base E2EE"` (`lock/vault-name` inside `lock/subtitle` inside `lock/vault-meta`, `k.ty.text_xsmall`, `k.c.text_faint`)
  - **Ruling #4 subtle PQ badge:** `components::status_pill("lock/pq-badge", "X-Wing + ML-DSA-65", Some(&icons::raw::SHIELD_CHECK), PillTone::Muted, k, ext)` tucked directly below the subtitle inside `lock/vault-meta` (keeps height `<= 28 pt` and preserves `responsive_headless.rs` assertions for `lock/vault-meta`, `lock/vault-name`, and `lock/pq-badge`).
  - Master password input (`lock/password`): `TextInput::secure()`, `w_full().max_w(metrics::LOCK_INPUT_W)` (`280 pt` desktop), `height(k.touch_floor(metrics::LOCK_INPUT_H))` (`40 pt` desktop / `44 pt` touch), `ext.surface_muted` fill, `ext.border_control` border (switches to `k.c.danger.fg` on error or `k.c.border_strong` under Increased Contrast), `10 pt` radius, `.described_by("lock/error")` on error.
  - Inline error alert (`lock/error`): quiet compact `role("alert")` + `LiveRegion::Assertive` row with `icons::triangle_alert` and wrapped `k.ty.text_xsmall` error text.
  - Primary CTA (`lock/unlock-btn`): `ButtonVariant::Contrast` (Faience turquoise), `w_full().max_w(metrics::LOCK_INPUT_W)`, height `input_height`, `radius(k.radius.md)`, `.default_button()`.
  - Secondary row (`lock/alt-triggers`): centered wrapping row (`flex_wrap()`, `gap(8.0)`) with `lock/biometric-btn` (`locked.biometric_label`) and `lock/passkey-btn` (`"Security key"`), `ButtonVariant::Outline` with subtle `k.c.layer_01` surface via `.skin_with(...)`.
  - Quiet recovery link (`lock/recovery-btn`): centered `ButtonVariant::GhostFaint` (`"Lost everything? Use your recovery kit"`) opening the tabbed Recovery Kit dialog (`ResetLock` and `OnboardingConfirm`).
  - Preserved damped rejected-auth horizontal shake on `lock/card` (`.offset(locked.reject_shake_offset, 0.0).offset_motion(Anim::INSTANT)`).
  - Updated Recovery Kit onboarding word well to `components::field_card("recovery/words-well").well()` and `recovery/bip39-badge` to `components::status_pill(...)`.
  - Mounted `lock/recovery-confirmed-toast` as a bottom-centered overlay pill (`lock/toast-overlay`, `.pin(Some(0.0), None, Some(0.0), Some(20.0)).wheel_passes_below()`, `role("status")`, `LiveRegion::Polite`) when `locked.recovery_modal.confirmed`.
- **Safe-area & phone-floor layout:** `lock/viewport` uses `px(12.0).pt(24.0).pb(34.0)` inside `lock/scroll` (`grow(1.0).min_h(0.0).scroll(ScrollSpec::default())`). Combined with `lock/titlebar-drag` (`38 pt`), top content clears `38 + 24 = 62 pt >= 59 pt` (iPhone Dynamic Island) and bottom clears `34 pt` (Home Indicator), while `320 × 568` phone floor never overflows horizontally because every control uses `w_full().max_w(...)` and truncated labels.

### 3.2 FIDO2 CTAP2 Hardware Security Key Prompt (`crates/basepass-app/src/desktop/ctap_prompt.rs`)
- Preserved `CtapPromptBridge`, `PrivateBaseCtapInteraction`, `handle_desktop_event`, `submit_pin`, `submit_selected_account`, `cancel_prompt`, `format_passkey_unlock_error`, and the `#[cfg(test)]` suite untouched.
- Rebuilt `dialog_view` around `Dialog::new("lock/ctap-dialog", ...)` with `.header(false)`, `.body_padded(false)`, `.body_scrollable(true)`, `.width(460.0).fit()`, hairline dialog border (`k.c.border_base`), and a custom brand header (`ctap/header`) carrying `brand::mark_xs(k.dark, 20.0)` (`ctap/brand-mark`), title/subtitle, bottom hairline divider (`border_sides([0.0, 0.0, 1.0, 0.0], hairline)`), and `IconButton::new(k.glyph.close)` (`ctap/close-btn`).
- Replaced `Badge` with `components::status_pill` for `ctap/rp-badge` (`PillTone::Muted`) and `ctap/proto-badge` (`PillTone::Accent`).
- Wrapped all three prompt states (`TouchKey`, `EnterPin`, `ChooseAccount`) in `components::field_card(...)`:
  - `TouchKey`: recessed `ctap/touch-card` with `48 × 48` `ext.primary_soft` well + `icons::fingerprint_pattern`, title, wrapped helper text, and `ctap/cancel-btn`.
  - `EnterPin`: `ctap/pin-card` titled `"FIDO2 Client PIN"` with `Callout::danger()` when `retries <= 3` (else `Callout::warning()`) + `role("alert")`, and `TextInput::secure()` styled with `ext.surface_muted`, `ext.border_control`, and `k.touch_floor(metrics::LOCK_INPUT_H)`.
  - `ChooseAccount`: `ctap/accounts-card` titled `"Discoverable Accounts"` with `ctap/accounts-list` using `role("listbox")`, `.focus_group()`, `.on_focus_group_move(...)`, `focus_selected(selected)`, `a11y_selected(selected)`, `k.touch_floor(44.0)` row height, `components::monogram_avatar(..., AvatarSize::Sm, ...)`, `2 pt` left Faience accent indicator (`border_sides([0.0, 0.0, 0.0, 2.0], k.c.bg_accent)` — upgraded to `[1.0, 1.0, 1.0, 2.0]` in Increased Contrast), and a trailing `icons::check` glyph on the selected row (WCAG 1.4.1 non-color selection cue).
- Preserved every existing `lock/ctap-dialog` and `ctap/*` test key (`ctap/rp-row`, `ctap/rp-badge`, `ctap/proto-badge`, `ctap/body`, `ctap/touch-card`, `ctap/touch-icon-well`, `ctap/touch-icon`, `ctap/touch-title`, `ctap/touch-help`, `ctap/pin-retries-callout`, `ctap/pin-help`, `ctap/pin-field`, `ctap/pin-input`, `ctap/accounts-help`, `ctap/accounts-list`, `ctap/account/{idx}`, `ctap/footer`, `ctap/cancel-btn`, `ctap/submit-pin-btn`, `ctap/select-account-btn`).

---

## 4. Rune Rules Applied (Cited by Document & Section)

1. **`/Users/sky/.theuth/skills/rune.md`**
   - *Layout & Viewport Centering ("Centering inside a viewport", "Scroll container height trap"):* Used `col().w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec::default())` wrapping `col().w_full().min_h_frac(1.0).center()` so the hero centers cleanly on desktop and scrolls without clipping on short/phone viewports; never used `.h_full()` inside a scroller.
   - *Keys & Reconciliation:* Assigned stable slash-namespaced `.key(...)` strings to every interactive, animated, and conditional node (`lock/*`, `recovery/*`, `ctap/*`), avoiding index-only keys and preserving all existing headless test keys.
   - *Text Truncation & Overflow:* Applied `.truncate().shrink().min_w(0.0)` inside flex rows and `.wrap().w_full()` on multi-line helper/error paragraphs; verified against `rune@9f5126a` that `El::no_wrap()` does not exist and `text()` does not wrap by default.
   - *Accessibility & Keyboard Navigation:* Preserved `role("main")`, `role("heading")`, `role("alert")` + `LiveRegion::Assertive`, `role("status")` + `LiveRegion::Polite`, `.described_by("lock/error")`, `.default_button()`, `.press_on_return(true)`, `a11y_hidden()` on decorative brand marks and icons, and `role("listbox")` + `.focus_group()` + `.on_focus_group_move(...)` + `.focus_selected(selected)` on the CTAP account picker.
   - *Overlays & Toasts:* Pinned `lock/toast-overlay` in `layer` with `.pin(Some(0.0), None, Some(0.0), Some(20.0))` and `.wheel_passes_below()` so scroll events pass through to the viewport underneath.
   - *Window Drag Discipline (Contract §2.3 & Rune window chrome rules):* Delegated window drag solely to `components::titlebar::drag_strip("lock/titlebar-drag", titlebar_inset)` at `y = 0`; never placed `.window_drag()` on ancestors of inputs, buttons, or scrollers.
2. **`/Users/sky/Develop/misc/rune/REACT.md`**
   - *Pure state -> `El` view functions & typed handlers:* Kept `lock_screen::view` and `ctap_prompt::dialog_view` pure functions of `(&AppState, &LockedState, titlebar_inset, &Kit, &BasePassExt, &mut Vec<El>)` with zero local mutable UI state; all edits and submits mutate `AppState` via typed `.on_edit_opt(...)`, `.on_change(...)`, `.on_submit(...)`, `.on_press(...)`, and `.on_focus_group_move(...)` callbacks.
   - *No `useEffect` / direct imperative DOM mutation:* Shake offset (`locked.reject_shake_offset`) and modal visibility (`locked.recovery_modal.open`, `state.desktop.ctap_prompt`) are driven strictly from `AppState` with `.offset_motion(Anim::INSTANT)` on the spring-driven shake element.
3. **`/Users/sky/Develop/misc/rune/docs/api-index.md`**
   - Verified `El` layout/paint/focus/a11y builders (`radial_gradient`, `border_sides([top, right, bottom, left], color)`, `min_h_frac`, `offset_motion`, `wheel_passes_below`, `described_by`, `default_button`, `focus_group`, `focus_selected`, `on_focus_group_move`, `a11y_selected`, `a11y_hidden`, `flex_wrap`, `truncate`, `wrap`) directly against `rune@9f5126a` (`crates/rune-el/src/el/`).
4. **`/Users/sky/Develop/misc/rune/docs/kit-api-index.md`**
   - Verified `Kit` tokens (`k.c.{bg_base, layer_01, bg_accent, hover, border_muted, border_strong, text_strong, text_muted, text_faint, text_accent, icon_accent, danger}`, `k.ty.{ui, ui_medium, small, text_xsmall}`, `k.radius.md`, `k.glyph.close`, `k.text(...)`, `k.text_size(...)`, `k.touch_floor(...)`, `k.alpha(...)`, `k.is_increased_contrast()`), `Button` (`ButtonVariant::{Contrast, Outline, GhostFaint}`, `skin_with`, `label_with`), `IconButton` (`IconButtonVariant::Ghost`), `TextInput` (`secure`, `height`, `invalid`, `width(None)`, `on_edit_opt`, `on_change`, `on_submit`), `TextArea`, `Callout::{danger, warning}`, and `Dialog` (`header(false)`, `body_padded(false)`, `body_scrollable(true)`, `fit`, `content_key`, `on_close_tx`) against `crates/rune-kit-core/src/`.
5. **`/Users/sky/Develop/misc/rune/docs/memory.md`**
   - *No per-frame caches or retained `El` handles:* Zero static/global allocations or retained `El` references; `LOCK_TITLE_STYLE` and layout constants are `const` stack values.
   - *Secret hygiene:* Zero clones or logs of master password or FIDO2 PIN bytes in view builders (`TextInput::new(&locked.password_edit)` / `TextInput::new(&prompt.pin_edit)` borrow edit state directly).
   - *No heavy shadow/backdrop-blur cascades:* Replaced old `border_gradient` glass panels with flat `k.c.bg_base` / `components::field_card` surfaces and a single `radial_gradient` on `lock/root`.
6. **`/Users/sky/Develop/misc/rune/docs/rust-best-practices.md`**
   - `#![forbid(unsafe_code)]` preserved; `#[must_use]` on `lock_screen::view`; zero raw hex colors, zero `unwrap()`/`expect()` in UI paths, zero `todo!()`/`unimplemented!()`, zero unused imports, clean `rustfmt`-aligned style.

---

## 5. Geometry Gate Readiness (`docs/contracts/wave-8.md` §8.2)

- **`1180 × 740` desktop dark & light:**
  - `lock/titlebar-drag`: `y = 0.0`, `h = 38.0 pt` (`∈ [36, 40]`, `y <= 1.0`).
  - `lock/brand-mark`: `56.0 × 56.0 pt` (`brand::mark_l(k.dark, 56.0)`).
  - `lock/password`: `w = 280.0 pt` (`∈ [276, 284]`), `h = 40.0 pt` (`∈ [38, 44]`).
  - `lock/pq-badge`: `status_pill` (`11 pt` Inter 500 + `py(2.0)` + `1 pt` border ≈ `20–22 pt <= 28.0 pt`).
  - `lock/card`: centered inside `lock/viewport` (`px(12.0)` symmetric, `w = 340.0 pt` -> `center_x = 590.0`, `|590.0 - 590.0| = 0.0 <= 4.0`).
- **`390 × 844` iPhone & `320 × 568` phone floor:**
  - Top clearance = `38.0` (`drag_strip`) + `24.0` (`lock/viewport` `pt`) = `62.0 pt >= 59.0 pt` Dynamic Island.
  - Bottom clearance = `34.0 pt` (`lock/viewport` `pb`) `>= 34.0 pt` Home Indicator.
  - All inputs, buttons, and pills clamp cleanly inside `320 pt` width with zero horizontal overflow and `k.touch_floor(...)` (`>= 44 pt`) hit targets on touch devices.

---

## 6. Post-Quantum Cryptography & Security Attestation

- **Zero cryptographic, storage, sync, or auth logic changed.** `basepass-crypto`, `basepass-store`, `CtapPromptBridge`, `PrivateBaseCtapInteraction`, `submit_password_unlock`, `trigger_biometric_unlock`, `trigger_passkey_unlock`, and `submit_recovery_modal` remain 100% intact.
- **No server introduced.** All UI renders strictly against local `AppState`.
- **Zero raw `#rrggbb` hex literals** and **zero Unicode UI emojis** in both edited files (verified by regex scan).

---

## 7. Deviations from Contract & Handoff Notes for `UI-3`

1. **`ButtonVariant::Contrast` instead of `ButtonVariant::Primary` (verified against `rune@9f5126a`):**
   - Contract §5.3 prose mentions `ButtonVariant::Primary` for `lock/unlock-btn`, but `rune-kit-core` (`crates/rune-kit-core/src/controls/actions/skin.rs`) has no `ButtonVariant::Primary` variant. BasePass maps Faience turquoise to `ButtonVariant::Contrast` (`k.c.bg_contrast = primary`, `k.c.text_contrast = primary_fg`), which we used for `lock/unlock-btn`, `ctap/submit-pin-btn`, `ctap/select-account-btn`, and `recovery/submit-btn`.
2. **`locked.error_message` instead of `locked.error` & `state.vault_name` subtitle:**
   - Contract §5.3 prose mentions `locked.error` and an optional account email, whereas `crates/basepass-app/src/state.rs` defines `locked.error_message: Option<String>` and `state.vault_name: String` (no `account_email` field). We rendered `"{vault_name} · Private Base E2EE"` on `lock/vault-name` and bound error state to `locked.error_message`.
3. **Callsite update required in `crates/basepass-app/src/views/mod.rs` (owned by `UI-3`):**
   - `views/mod.rs` currently calls `lock_screen::view(state, locked, cx, &kit, &ext, &mut layer)` and does not yet declare `pub mod components;`.
   - `UI-3` must:
     - Add `pub mod components;` to `crates/basepass-app/src/views/mod.rs`.
     - Update the `lock_screen::view` callsite in `crates/basepass-app/src/views/mod.rs` to pass `cx.titlebar_inset()` (frozen Seam `W8-S3` signature):
       ```rust
       lock_screen::view(state, locked, cx.titlebar_inset(), &kit, &ext, &mut layer)
       ```
4. **Consolidated recovery trigger (`lock/recovery-setup-btn` removed per §5.3):**
   - Per §5.3, the lock screen keeps a single quiet recovery link (`lock/recovery-btn`) opening the tabbed Recovery Kit modal (which contains both `"Unlock with Kit"` / `recovery/tab-reset` and `"3-Word Onboarding"` / `recovery/tab-onboard`). No existing test under `crates/basepass-app/tests/` references `lock/recovery-setup-btn`; `app_headless.rs` checks `lock/recovery-btn`, which is preserved.
5. **Potential dead-code check for `adapt_lock_screen_width`:**
   - Previously `lock_screen.rs` called `crate::responsive_state::adapt_lock_screen_width(cx.window_size().width)` for a fixed card width, which is no longer needed now that `lock/card` is flex-responsive (`w_full().max_w(340.0)`). `UI-3` should check whether `adapt_lock_screen_width` in `responsive_state.rs` still has callers/tests or needs `#[allow(dead_code)]` / cleanup during integration.
6. **Phase-1 seam alignment note:**
   - Every consumed item in `crates/basepass-theme` (`W8-S1`) and `crates/basepass-app/src/views/components/` (`W8-S2`) matched the frozen §4.1–§4.2 signatures cleanly; no mismatches were encountered.
