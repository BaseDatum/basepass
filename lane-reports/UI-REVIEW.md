<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass UI & Rune Comprehensive Review and Remediation Plan

- **Reviewer Role:** UI & Rune Review Lead
- **Repo & Baseline:** `/Users/sky/Develop/skymoore/basepass` (`main` at `d4bbbd9` + Wave 7 working tree)
- **Pinned Rune Version:** `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a` (audited directly against `/Users/sky/Develop/misc/rune` docs & source and `/Users/sky/.theuth/skills/rune.md`)
- **Approved References:** `design/ui-mock/basepass-ui-mock.html`, `assets/brand/src/*`, `assets/brand/out/*`, `assets/brand/README.md`, `tokens/basepass.tokens.json`
- **Visual Captures Produced / Audited:**
  - Approved mockup (dark): `design/ui-review/snaps/mock-dark.png` (rendered from `design/ui-mock/basepass-ui-mock.html` via headless Chrome)
  - Approved mockup (light): `design/ui-review/snaps/mock-light.png` (rendered with `<body class="light">`)
  - Brand contact sheet: `assets/brand/out/contact-sheet.png`
  - Existing iOS Simulator Rune screenshot: `target/apple/rune-ios-sim-launch.png`
  - Existing headless Rune layout trees: `target/apple/macos-workspace-dark-tree.json` (322 nodes, `1180×740`) and `target/apple/macos-responsive-phone-list-tree.json` (167 nodes, `390×844`)
- **Note on Live Binary Headless Capture:** The already-built `/Users/sky/Develop/skymoore/basepass/target/debug/basepass-app` binary (395 MiB) was compiled **without** `--features tooling` (confirmed via binary string inspection showing `rune`'s `WITHOUT_TOOLING` guard and `is_headless_cli_invocation()` timeout behavior on `--list-scenes` / `--snap`). Per hard rules (no `cargo`/builds while the Wave 7 integrator is compiling), no rebuild was attempted; geometry measurements were extracted directly from the real `--features tooling` JSON trees already present in `target/apple/` alongside full source audit of every Rune UI file in `crates/basepass-app/` and `crates/basepass-theme/`.

---

## 1. Summary Verdict & Top 10 Problems (Worst First)

### Verdict: **FAILS MOCKUP & BRAND FIDELITY — SUBSTANTIAL VISUAL AND RUNE-SHELL REMEDIATION REQUIRED**

The underlying cryptography, zeroization, virtualization (`10k` rows), accessibility (`strict_keys`, `LiveRegion`), and off-UI-thread worker discipline are solid engineering. **Visually and ergonomically, however, the app bears almost no resemblance to the approved `basepass-ui-mock.html` mockup or the approved P2 "diamond ring" brand.** It looks like an unstyled, developer-assembled admin panel with a cluttered, jagged sidebar, inverted/flattened surface hierarchy, zero brand assets anywhere in the GUI, a crushed detail pane (`114 pt` title width on an `1180 pt` monitor!), macOS traffic-light collisions, and a broken lock-screen window drag experience.

### Top 10 Problems (Worst First)

1. **Inverted 3-Pane Column Proportions & Crushed Detail Inspector (`workspace.rs:248-265`, `state.rs:1051-1052`):**
   BasePass puts the **middle item list** in `SplitView`'s flexible `main` slot (`grow(1.0)`) and the **item detail inspector** in `SplitView`'s fixed-width `inspector` slot (`460 pt`). On an `1180×740` window, `macos-workspace-dark-tree.json` measures: **Sidebar `220 pt` | Item List `500 pt` | Detail `460 pt`** — crushing `detail/title` down to **`114.2 pt` wide** (`"GitHub Ent…"` truncated on a desktop monitor!). The approved mockup specifies **`200 px` Sidebar | `300 px` fixed Item List | `1fr` (`680 px` at `1180 px`) Detail Pane**.
2. **Uneven, Bloated, Visually Broken Left Sidebar (`sidebar.rs:48-387`, `workspace.rs:248-265`):**
   In `macos-workspace-dark-tree.json`, the sidebar wastes **`88 pt`** at the top (`48 pt` empty `SplitView` `sidebar-titlebar` + `40 pt` `sidebar-header`), overflows vertically (`806 pt` tall inside a `612 pt` scroll area so Watchtower, Import/Export, Agent Seats, and Audit Trail are cut off below the fold), mixes collapsible and non-collapsible section headers with disclosure chevrons jumping to jagged x-positions (`x=92.5`, `73.2`, `58.6`, `121.4`), jams section headers with `0 pt` top margin against the prior section's last row, uses proportional non-tabular digits, uses generic grey `c.pressed` selection fill instead of Faience `primary_soft`, puts a bulky `Lock Vault ⌘L` outline button in the footer instead of the calm green `"Synced · Private Base · E2EE"` status line, and crowds every row with Lucide icons the mockup intentionally omits.
3. **Zero Brand Assets Used Anywhere in the Running App (`basepass-theme`, `lock_screen.rs`, `sidebar.rs`, `tray.rs`, `main.rs`, `basepass-ios-sim.rs`):**
   Despite having 16 production P2 diamond-ring SVGs in `assets/brand/src/` and full platform icon suites in `assets/brand/out/`, **`basepass-theme` exports zero brand marks**. The app never calls `rune::set_app_icon_choice`, the lock screen shows a generic Lucide padlock inside a 56px circle, the sidebar shows a Lucide shield + `"Personal Vault"`, the iOS app shows a Lucide shield + `"BasePass · Vault"`, and `desktop/tray.rs:158-203` hand-rasterizes a crude mathematical shield+keyhole bitmap instead of using `mark-XS-mono`.
4. **macOS Traffic-Light Collisions & Broken Window Dragging on Lock Screen and Narrow Windows (`desktop/shortcuts.rs:102-110`, `workspace.rs:248-265`, `lock_screen.rs:316-361`, `responsive.rs:326-380, 1786-1806`):**
   - On `main` (`d4bbbd9`), `desktop_chrome()` enabled `drag_regions: true` on macOS (turning off AppKit's native titlebar drag band) while `lock_screen.rs` had **zero** `.window_drag()` regions — making the window completely immovable while locked. Even the partial Wave 7 patch (`lock_screen.rs:359`) puts `.window_drag()` on the whole `lock/root` backdrop (and inside a `.scroll(...)` container on compact!) with `.no_window_drag()` on `lock/card` and **no 38pt titlebar strip**.
   - `workspace.rs:248` never passes `.titlebar_inset(cx.titlebar_inset())` to `SplitView`, causing `sidebar-toggle` to render at `(12, 12, 24×24)` — **directly on top of the red macOS Close traffic light at `(14, 14)`!**
   - `responsive.rs` (`phone_list_topbar` and `medium_tablet_shell`) also ignores `cx.titlebar_inset()`, placing `responsive/nav-drawer-btn` at `(6, 4)` / `(12, 6)` directly underneath macOS traffic lights when a desktop window is narrowed `< 1024 pt`.
5. **Flattened / Inverted Surface Hierarchy & Missing Warm Resend Aesthetic (`workspace.rs`, `detail.rs`, `lock_screen.rs`):**
   The mockup achieves depth with a restrained two-tier mineral surface rhythm: **`--bg` (`#12100e`)** for the sidebar AND for recessed grouped `.field` cards, contrasted against **`--surf` (`#1a1612`)** for the titlebar, middle item list, and right detail pane (with a subtle 320px top-right Faience radial glow). The current app paints **all three panes flat `#12100e`** (`k.c.bg_base`) and stacks heavy bordered `#1a1612` / `#2a241d` cards with `border_gradient` specular rims on every single field — completely reversing the surface polarity and adding visual noise.
6. **Bloated Heavy Top Toolbar Misplacing Search (`workspace.rs:181-246`):**
   The mockup has a serene **`38 px` titlebar** (`BasePass — Personal` centered, zero toolbar chrome) and places the **`Search Personal` + `⌘K`** input **inside the top of the 300px middle list column**. The current app puts a `48 px` `Toolbar` across the top containing a centered 280px search box, a green `Health 100` badge, an outline `Grant Seat` button, and a `Lock` button (duplicating the sidebar footer's `Lock Vault` button!), while adding a redundant `"All Items [6]"` header + divider inside the middle list.
7. **Lock Screen Diverges Completely from the Approved Faience Eclipse Mockup (`lock_screen.rs:37-361`):**
   The mockup shows a calm, full-bleed `#12100e` canvas with a 38px titlebar, centered 360px Faience radial glow, `76×76` P2 diamond-ring mark (`mark-L`), `28px Space Grotesk 500` `"Unlock BasePass"`, `280px` password field + `280px` Faience `"Unlock"` button, compact `"Touch ID"` + `"Security key"` pills, and a quiet `"Lost everything? Use your recovery kit"` link. The current app wraps everything in a heavy `420–440 px` rounded `#1a1612` card with a padlock icon, `"PQ X-Wing + ML-DSA-65"` badge, `"Unlock Vault"`, `"Passkey PRF"` jargon, a heavy divider, and two icon-heavy ghost buttons.
8. **Item List & Item Detail Miss the Signature Mockup Visuals (`workspace.rs:368-460`, `detail.rs:135-620`):**
   - **List rows:** Missing `30×30` colored service monogram avatars (`GH`, `PB`, `AP`, `HZ`, `CF`, `ST`, `SSH`, `TL`), missing `2 px` Faience left inset accent bar on selected rows, missing inline status pills (`passkey`, `reused`, `agent`), and uses full-width rows with bottom hairlines instead of inset `margin: 0 6px; radius: 8px` rows without dividers.
   - **Item detail:** Uses separate tall vertically-stacked cards per field instead of grouped horizontal `.field` cards (`92 px` fixed left label column + value + compact bordered `hide`/`copy` micro-buttons), missing the 4-segment password strength bar under the password, missing the primary Faience `"Open & fill"` CTA, and mounts an always-editable 6-row `TextArea` inside the read-only inspector instead of calm read-only wrapped note text.
9. **Phone UI & `basepass-ios-sim.rs` Diverge Sharply from the Mockup's iPhone Design (`views/responsive.rs`, `bin/basepass-ios-sim.rs`):**
   Comparing `target/apple/rune-ios-sim-launch.png` and `macos-responsive-phone-list-tree.json` against `mock-dark.png` (bottom-left): missing the `20px` P2 mark + `basepass` wordmark, missing the `26px` Space Grotesk `"Personal"` title, missing the pill search bar and horizontal category filter chips (`All | Logins | Passkeys | SSH | Cards`), missing the single grouped `.plist` rounded-12px surface card with colored monogram avatars, and using a 4-tab bar (`Vault | Watchtower | Sharing | Security`) instead of the mockup's **5-tab bar** (`Vault | Generator | Sends | Watchtower | Settings`).
10. **No Visible Settings Entry, No Light/Dark Theme Switcher, and No About Screen (`sidebar.rs`, `desktop/security.rs`, `responsive.rs`):**
    Settings only exists as a hidden modal (`Cmd+,` or macOS menu `Vault → Desktop Security & Shortcuts...`) with zero clickable entry in the sidebar or mobile tab bar, zero manual Light / Dark / System theme control, and no About dialog displaying the BasePass horizontal/stacked lockup, version, and PQ architecture summary.

---

## 2. Rune-Guidance Violations

Every violation below is cited directly against `/Users/sky/.theuth/skills/rune.md`, `/Users/sky/Develop/misc/rune/REACT.md`, `/Users/sky/Develop/misc/rune/docs/api-index.md`, `/Users/sky/Develop/misc/rune/docs/kit-api-index.md`, `/Users/sky/Develop/misc/rune/docs/memory.md`, and `/Users/sky/Develop/misc/rune/docs/rust-best-practices.md`.

| # | Severity | Location (`file:line`) | Rule Broken (Citation) | What Is Wrong | Correct Rune Pattern |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R1** | Critical | `crates/basepass-app/src/views/workspace.rs:248-266` | `kit-api-index.md` (`SplitView::titlebar_inset`), `rune-kit-core/src/shell/split.rs:148-164`, `rune.md` §Window Chrome | `SplitView::new(main_pane)...` omits `.titlebar_inset(cx.titlebar_inset())`. In `macos-workspace-dark-tree.json`, `sidebar-toggle` renders at `(12, 12, 24×24)`, colliding directly with the macOS red Close button at `(14, 14)`. Traffic lights at `(14, 14)` also misalign with `SplitView`'s 48pt band (center `y=17`) or mockup's 38pt band (center `y=12`). | Either pass `.titlebar_inset(cx.titlebar_inset())` + `.hide_sidebar_toggle()` (or align `Chrome::traffic_lights` to `Some((14.0, 12.0))` for a custom 38pt titlebar with `.titlebar(false)` on `SplitView` and explicit `pl(cx.titlebar_inset() + 12.0)` clearance). |
| **R2** | Critical | `crates/basepass-app/src/views/lock_screen.rs:323-361` & `desktop/shortcuts.rs:105-109` | `rune.md` §Window Drag & Chrome, `api-index.md` (`El::window_drag`, `Chrome::drag_regions`), `rune-el/src/el/layout/pointer.rs:39-79` | On `d4bbbd9`, `Chrome { drag_regions: true }` disabled native AppKit titlebar dragging while `lock_screen.rs` had **zero** `.window_drag()` elements (immovable window!). In the Wave 7 patch, desktop puts `.window_drag()` on the entire `lock/root` container and `.no_window_drag()` on `card`, with no top titlebar drag strip; compact puts `.window_drag()` on `lock/root-inner` **inside** `.scroll(ScrollSpec::default())`, conflicting with scroll-drag gestures. | Mount a dedicated top 38pt titlebar strip (`el().key("lock/titlebar").w_full().h(38.0).fill(k.c.layer_01).border_sides([0.,0.,1.,0.], k.c.border_muted).window_drag()`) with centered `"BasePass"` title (respecting `cx.titlebar_inset()`), and keep `.window_drag()` **off** scrolling containers and **off** interactive parents. |
| **R3** | Critical | `crates/basepass-app/src/views/responsive.rs:326-380, 440-470, 1786-1806` | `rune.md` §Window Chrome & `window_drag`, `api-index.md` (`Cx::titlebar_inset`) | When a macOS window is resized `< 1024 pt` (`Medium` or `Compact`), `phone_list_topbar`, `phone_detail_topbar`, and `medium_tablet_shell` ignore `cx.titlebar_inset()`. In `macos-responsive-phone-list-tree.json`, `responsive/nav-drawer-btn` is at `(6, 4, 44×44)`, covered by macOS traffic lights! Meanwhile `.window_drag()` is applied to `responsive/phone-topbar-title` and `responsive/detail-title-group` without clearing the traffic lights. | Compute `let leading_chrome = if safe[0] > 0.0 { safe[3] } else { cx.titlebar_inset().max(safe[3]) };` (or on desktop macOS `titlebar_inset > 0`, add a dedicated top drag clearance or left-pad leading buttons past `cx.titlebar_inset() + 8.0`). Keep `.window_drag()` only on bare non-interactive title/spacer regions. |
| **R4** | Critical | `crates/basepass-app/src/views/sidebar.rs:51-68` | `rune.md` §Window Drag & Chrome, `rune-kit-core/src/shell/sidebar.rs:160-170` | `sidebar/brand-row` puts `.window_drag()` on a header sitting at `y=48..80` (below `SplitView`'s empty `48 pt` `sidebar-titlebar`). If `sidebar/brand-row` ever gains a clickable vault switcher, `.window_drag()` on the whole row will swallow/conflict with presses unless interactive children stay outside or opt out. | Keep `.window_drag()` strictly on the dedicated top 38pt window titlebar strip (outside `Sidebar`), never on `sidebar/brand-row` at `y=48`. |
| **R5** | High | `crates/basepass-app/src/views/sends.rs:709-733`, `requests.rs:733-757`, `seats.rs:699-723` | `rune.md` §Keyboard & Accessibility, `REACT.md` §Buttons & Focus, `api-index.md` (`El::focusable`, `El::press_on_return`, `El::role`, `El::a11y_selected`) | Desktop clickable list cards (`sends/row/{id}`, `requests/row/{id}`, `seats/row/{id}`) attach `.on_press(...)` **without** `.focusable(true)`, `.press_on_return()`, `.role("button")` / `.role("listitem")`, or `.a11y_selected(selected)` — making them unreachable via keyboard Tab / Return and silent to screen readers (even though their compact counterparts have them!). | Add `.role("button").label(...).a11y_selected(selected).focusable(true).press_on_return()` (or reuse a shared `SelectableListRow` component) on every interactive card. |
| **R6** | High | `crates/basepass-app/src/views/workspace.rs:132-170`, `desktop/security.rs:575-635` | `rune.md` §Overlays & Hit-Testing, `api-index.md` (`El::wheel_passes_below`, `El::inert`, `El::pin`) | Both `workspace/toast-overlay` and `desktop/clipboard-toast-overlay` mount a full-viewport `.absolute(0.0, 0.0).w_full().h_full()` overlay wrapper in `layer` without `.wheel_passes_below()` or pinning only the compact toast rect via `.pin(None, Some(16.0), Some(20.0), None)`. While non-hit containers pass clicks, any accidental `.hit()` or raised interactive child can trap scroll/hover over the whole viewport, and `workspace/toast-overlay` + `desktop/clipboard-toast-overlay` collide at the exact same bottom-center position when both are active! | Pin toasts directly to bottom-center / bottom-right with tight intrinsic bounds (`El::pin` / `row().pin(None, None, Some(20.0), None)` or stacked toast container using `.wheel_passes_below()`), never full-screen wrappers, and deduplicate toast placement between `workspace/toast` and `desktop/clipboard-toast`. |
| **R7** | High | `crates/basepass-app/src/lib.rs:71-129` | `rune.md` §Key Routing (13-step order), `REACT.md` §Keyboard Shortcuts | `on_key_capture` binds `Cmd/Ctrl+F` (`L91`) to focus `"workspace/search"`, but does **not** bind **`Cmd/Ctrl+K`** — even though the approved mockup prominently displays `⌘K` inside the search bar (`<kbd>⌘K</kbd>`). Also `views/workspace.rs:283-355` (`list/virtual-rows`) has no Up/Down arrow keyboard navigation across items! | Bind both `Cmd/Ctrl+K` and `Cmd/Ctrl+F` in `on_key_capture` to focus `"workspace/search"` (and open Quick Access only on `Cmd/Ctrl+Shift+Space` or unify clearly), and wire Up/Down arrow navigation in `list/virtual-rows` (`focus_group()` / `on_key`). |
| **R8** | High | `crates/basepass-app/src/views/detail.rs:545-564` & `views/responsive.rs:1138-1155` | `REACT.md` §Controlled Inputs vs Display Text, `rune.md` §Focus & Key Stability | Both `detail.rs` and `responsive.rs` mount an always-editable 6-row `TextArea` (`key("detail/notes")`) inside the **read-only** inspector body, reusing the exact same key `"detail/notes"` as `editor_body` (`L790`). Clicking in the read-only inspector steals keyboard focus into a text box (blocking `/` search shortcut via `tx.text_focused()`!) and silently edits `detail_draft.notes_edit` without any visible Save button! | Render notes as read-only selectable wrapped `text(...)` inside the grouped `.field` card when `!editing` (preserving `"detail/notes"` key or moving editable `TextArea` exclusively into `editor_body` — note: check test `detail_secret_wells_and_password_syntax_coloring` in `app_headless.rs` which tests `Key::Enter` on `"detail/notes"`, so enter edit mode first in that test!). |
| **R9** | Medium | `crates/basepass-app/src/main.rs:80` & `desktop/mod.rs:48-61` | `rune.md` §Headless / Tooling CLI, `api-index.md` (`rune::is_headless`) | `is_headless_cli_invocation()` omits `--list-scenes` (and `--list-scenes` is checked by `apple_rune_launch.rs` and `test-rune-launch.sh`!). When `basepass-app --list-scenes` is run on a default build without `--features tooling`, `is_headless_cli_invocation()` returns `false`, spawning the Tokio worker, SQLite vault, IPC server, SSH agent, and native macOS tray! | Add `"--list-scenes" | "--list-keys" | "--script" | "--trace" | "--strip" | "--video"` (and `=` forms) to `is_headless_cli_invocation()`, and document/enable `tooling` cleanly for visual audit builds. |
| **R10** | Medium | `crates/basepass-app/src/main.rs:70-120` | `api-index.md` (`rune::set_app_icon_choice`, `AppIcon::Pair`), `rune-host/src/platform/app_icon.rs:78-95` | Never calls `rune::set_app_icon_choice(AppIcon::Pair { light, dark })` before `App::run()`, so macOS Dock/app-switcher, Windows taskbar/Alt+Tab, and Linux Wayland/X11 windows show generic OS executable icons instead of BasePass's P2 diamond-ring icon. | Call `rune::set_app_icon_choice(basepass_theme::brand::app_icon())` in `main.rs` before `App::run()` (guarded by `!is_headless_cli_invocation()`; add `"png"` to workspace `rune` features so Windows/Linux decode PNG bytes cleanly). |
| **R11** | Medium | `crates/basepass-app/src/views/workspace.rs:333`, `views/responsive.rs:583` | `rune.md` §Virtual Lists (`virtual_rows_version`), `memory.md` §Incremental Work | `version_key` only tracks `(unlocked.list_rev, selected_id, k.c.bg_base.r.to_bits())`. It does **not** include `k.is_increased_contrast()` or `k.text_scale().to_bits()` (in `workspace.rs`, desktop `ITEM_ROW_HEIGHT` is also fixed at `56.0` rather than scaling with `k.text_size(56.0)`!). Switching contrast or dynamic text scale can leave stale virtual row builds cached until `list_rev` increments. | Include `(unlocked.list_rev, selected_id, k.c.bg_base.r.to_bits(), k.is_increased_contrast(), k.text_scale().to_bits())` in `version_key`, and scale row height via `k.text_size(56.0)`. |
| **R12** | Medium | `crates/basepass-theme/src/lib.rs:170-175` | `rust-best-practices.md` §Single Source of Truth, `kit-api-index.md` (`KitExt::derive`) | `BasePassExt::derive` sets `secret_symbol: kit.c.info.fg` (slate blue) as a fallback instead of Egyptian Plum (`#d684be` dark / `#783366` light). `build_kit()` overrides it, so any caller calling `BasePassExt::derive(&kit)` directly gets the wrong secret-syntax color. Also `build_kit()` runs `kit.legible_text()` AFTER applying custom tokens, which can silently shift authored Faience/Bone text inks if contrast math differs from `tokens/basepass.tokens.json`. | Keep `BasePassExt` fallback tokens derived from `tokens::section_color` (matching `tokens/basepass.tokens.json`) and verify `kit.legible_text()` does not mutate authored `--tx`/`--sec`/`--faint`/`--pr` values. |
| **R13** | Medium | `crates/basepass-app/src/views/lock_screen.rs:300-301` & `state.rs:1012-1040` | `memory.md` §Zero Work at Rest, `rune.md` §Motion & Springs | Lock rejection shake is manually stepped per-frame via `locked.reject_shake_offset` with `.offset_motion(Anim::INSTANT)` and `poll()` returning `true` for 0.28s. While it settles to `None` cleanly (`!animating()` at rest), verify `wake_after` vs continuous polling so no extra frames burn while idle; and in `detail.rs` / `totp_well.rs` confirm `TOTP_WAKE_KEY` is never armed in headless scenes (`worker.is_none()`) and is cancelled immediately when switching away from a TOTP item. | Keep `poll()` strictly `false` when no animation/timer is active (already passing `e2e_desktop_rune`), and prefer Rune's declarative `Transition` / `Spring` or bounded wake timer rather than manual per-frame state polling where possible. |
| **R14** | Low | `crates/basepass-app/src/views/watchtower.rs:1188-1215`, `import_export.rs:1449-1479`, `passkeys.rs:580-615` | `rune.md` §Accessibility & Interactive Rows | Desktop `watchtower/finding/{i}`, `import-export/format/{slug}`, and `passkeys/entry/{id}` rows have `.focusable(true).press_on_return().on_press(...)` AND contain a nested clickable `Button::new("Open")` / `Button::new("Select")` inside the clickable row (nested interactive controls — WCAG 4.1.2 / ARIA `button` inside `button`!). | Make the outer row a non-nested `role("listitem")` with sibling layout or keep the row itself as the single click/keyboard action and style the trailing indicator as a non-interactive pill/chevron (or place the action button as a sibling outside the row press target). |

---

## 3. Mockup Fidelity Diff (Screen by Screen)

Reference renders captured for side-by-side comparison:
- **Mockup Dark:** `design/ui-review/snaps/mock-dark.png` (from `design/ui-mock/basepass-ui-mock.html`)
- **Mockup Light:** `design/ui-review/snaps/mock-light.png`
- **Actual Desktop Layout Tree:** `target/apple/macos-workspace-dark-tree.json` (`1180×740`)
- **Actual Phone Layout Tree:** `target/apple/macos-responsive-phone-list-tree.json` (`390×844`)
- **Actual iOS Simulator Render:** `target/apple/rune-ios-sim-launch.png`

### 3.1 Window Chrome & Top Titlebar

| Property | Approved Mockup (`basepass-ui-mock.html`) | Actual Code & Tree (`workspace.rs`, `shortcuts.rs`) | Gap / Fix Required |
| :--- | :--- | :--- | :--- |
| **Height** | `38 px` (`.tb { height: 38px }`) | `48 pt` (`rune_kit_core::Toolbar::TOOLBAR_HEIGHT`) | Switch to custom `38 pt` titlebar band (`SplitView::titlebar(false)` or custom 3-pane shell below a `38 pt` titlebar). |
| **Background & Border** | `background: var(--surf)` (`#1a1612` dark / `#f2eadb` light), `border-bottom: 1px solid var(--bd)` (`#332b24` / `#cbbba0`) | `bg_deep` (`#12100e`) via `SplitView`, no crisp `#1a1612` titlebar bar | Fill `38 pt` titlebar with `k.c.layer_01` (`--surf`) + `1 pt` bottom border `k.c.border_muted` (`--bd`). |
| **Traffic Lights (macOS)** | Centered vertically in `38 px` band (`y = (38 - 14)/2 = 12 pt`, `x = 14 pt`) | `Chrome { traffic_lights: Some((14.0, 14.0)) }`; collides with `sidebar-toggle` at `(12, 12)`! | Set `traffic_lights: Some((14.0, 12.0))`, omit `SplitView`'s default floating toggle or clear `cx.titlebar_inset()`. |
| **Titlebar Content** | Centered `12 px` `--faint` title: `"BasePass — Personal"` (unlocked) / `"BasePass"` (locked). **Zero** search box, badges, or buttons in titlebar! | `Toolbar` crammed with `workspace/search` (280px), `Health 100` badge, `Grant Seat` outline button, `Lock` ghost button (`y=10..38`). | Remove heavy toolbar widgets completely. Move search into the top of the 300px middle list column. Keep titlebar serene: centered `"BasePass — {vault_name}"` (`12 pt`, `k.c.text_faint`) + optional subtle trailing `Lock` icon button (`24×24`, tooltip `⌘L`) ONLY if owner approves (see §6). |
| **Window Drag** | Entire empty `38 px` titlebar drags the window on BOTH locked and unlocked screens | Missing on lock screen (`d4bbbd9`), misplaced on `lock/root` & `sidebar/brand-row` (Wave 7) | Put `.window_drag()` on the dedicated `38 pt` titlebar row on every desktop screen (locked and unlocked). |

---

### 3.2 Dedicated Deep-Dive: Left Sidebar (Why It Looks Uneven & Ugly)

The owner specifically called out: *"left sidebar is all uneven and ugly."* Measuring `target/apple/macos-workspace-dark-tree.json` against `design/ui-mock/basepass-ui-mock.html` reveals **9 concrete visual and geometric defects**:

| Dimension | Approved Mockup (`.side` in `basepass-ui-mock.html`) | Actual App (`sidebar.rs` + `macos-workspace-dark-tree.json`) | Exact Visual Defect |
| :--- | :--- | :--- | :--- |
| **Width** | **`200 px`** (`grid-template-columns: 200px 300px 1fr`) | **`220 pt`** (`state.rs:1051`, bounds `180..320`; `tokens.json` says `228`) | Too wide; steals space from detail pane. Target **`200 pt`** default (bounds `180..260`). |
| **Surface & Right Border** | `background: var(--bg)` (`#12100e` / `#e8dcc8`), `border-right: 1px solid var(--bd)` | `k.c.bg_base` (`#12100e`), same as middle and right panes! | No visual separation between sidebar (`--bg`) and elevated middle/right panes (`--surf`). |
| **Top Clearance / Double Header** | `padding: 14px 10px` directly beneath the `38 px` titlebar; `.brand` starts immediately at top (`padding: 0 6px 14px`) | **`88 pt` wasted at top!** `SplitView` injects an empty `48 pt` `sidebar-titlebar` (`y=0..48`), then `sidebar-header` (`y=48..88`) puts `sidebar/brand-row` (`204×32`) below it. | Huge awkward empty gap above the brand header; traffic lights + colliding `sidebar-toggle` float over blank space. |
| **Brand Header** | `22×22` **P2 diamond ring** SVG (`mark-XS`) + `base` (`--tx`) + `pass` (`--pr`) in `700 18px Space Grotesk`, `letter-spacing: -0.02em`, `gap: 8px`, `padding: 0 6px 14px` | `18×18` Lucide `SHIELD_CHECK` (`x=16, y=55`) + `"Personal Vault"` in `13 px` `k.ty.ui_medium` (`x=42, y=54`). | No BasePass logo, no wordmark, weak typography, duplicates vault name instead of brand identity. |
| **Information Architecture & Vertical Overflow** | **3 calm sections, 10 rows total** — fits cleanly with generous breathing room and **zero scrolling** at `620–740 px` height:<br>• **VAULTS:** Personal, Family, BaseDatum ops<br>• **KINDS:** Logins, Passkeys, Cards, Notes, SSH keys, Sends<br>• **SECURITY:** Watchtower (amber count) | **6 bloated sections, 21+ rows** (`806 pt` tall inside `612 pt` viewport!): Vault (3), Categories (7), Folders (2), Tags (2), Sharing (3), Security & Agents (4). | **Clips off bottom of screen!** Watchtower, Import/Export, Agent Seats, and Audit Trail are invisible without scrolling. |
| **Section Headers (Uneven Chevrons & Spacing)** | `.grp`: `500 11px Inter`, `letter-spacing: 0.04em`, `text-transform: uppercase`, `color: var(--faint)`, **`padding: 12px 8px 4px`**. **Zero** chevrons, **zero** header counts. Uniform left alignment (`x = 18`). | `rune_kit_core::SidebarHeader`: Title-case `11px` `text_muted`, **`0 pt` top margin** between sections (`Trash` ends `y=206`, `Categories` starts `y=206`!). Mixed collapsible vs static headers put disclosure chevrons at **jagged x-coordinates**: `Categories` `x=92.5`, `Folders` `x=73.2`, `Tags` `x=58.6`, `Security & Agents` `x=121.4`, while `Vault` and `Sharing` have none! | **Primary cause of "uneven and ugly"!** Floating chevrons + counts at random horizontal positions + zero inter-section spacing make the sidebar look ragged and cramped. |
| **Row Alignment, Icons & Baselines** | `.nav`: `padding: 5px 8px` (`~28–30 px` height), `border-radius: 6px`, `gap: 2px` between rows, `color: var(--sec)` (`#c4b59e`). **No leading icons** — pure typographic left edge (`x = 18`), clean label (`13.5 px` Inter) on left, right-aligned count (`12 px` `--faint`) on right. | `SidebarRow`: `28 pt` height, `16×16` Lucide icon at `x=16` (`y+6`), `13px` label at `x=38` (`lh=20`, `y+4`), `11px` non-tabular count at `x=196.8..199.2` (`y+7`, `w=4.8..7.2`). Half the rows have counts, half don't. | Every row has a different visual silhouette (16px icons of varying visual density + proportional digit jitter + missing counts on half the rows). |
| **Selected & Hover States** | `.nav:hover`: `background: var(--mut)` (`#211c17`), `color: var(--tx)`.<br>`.nav.on`: **`background: var(--prs)` (`#44c4c024`)**, `color: var(--tx)`, and **active count turns `var(--pr)` (`#44c4c0`)**! Watchtower warning count is `var(--wa)` (`#e5ab3c`). | `SidebarRow::build` hardcodes `.fill(c.pressed)` (flat grey `#2a241d`) for selected rows, leaves count `c.text_faint`, and never tints active counts Faience or Watchtower counts Amber. | Selected row looks muddy/dead instead of crisp Faience turquoise; loses visual anchor. |
| **Footer** | `.sync`: `margin-top: auto; padding: 8px; gap: 6px; font-size: 11.5px; color: var(--faint)` with `7×7` green circle (`var(--ok)`) + `"Synced · Private Base · E2EE"`. | `sidebar-footer` (`h=40`): bulky full-width `ButtonVariant::Outline` `"Lock Vault  ⌘L"` (`204×24`). | Ugly redundant button (already in toolbar + `⌘L`); drops the reassuring E2EE sync status indicator from the mockup. |

**Root-cause architectural fix for the sidebar:** Replace `rune_kit_core::Sidebar` / `SidebarSection` / `SidebarRow` in desktop `sidebar.rs` with a bespoke BasePass `NavSidebar` built directly on `rune::{col, row, el, text}` (keeping `role("list")`, `focus_group()`, `focus_follows()`, keyboard Up/Down/Return, and exact existing `"sidebar/nav/{slug}"` contract keys so all headless tests continue passing!). This gives 100% pixel fidelity to `.side`, `.brand`, `.grp`, `.nav`, `.nav.on`, tabular `'tnum' 1` right-aligned counts, `12 pt` top spacing before every uppercase group header, zero jagged disclosure chevrons, Faience `--prs` selection fill with `--pr` active count, amber Watchtower count, and the calm green-dot `"Synced · Private Base · E2EE"` footer.

---

### 3.3 Lock / Unlock Screen (`views/lock_screen.rs`)

| Element | Approved Mockup (`.lockw`, `mock-dark.png` middle-left) | Actual Code (`lock_screen.rs:37-361`) | Target Fix |
| :--- | :--- | :--- | :--- |
| **Canvas & Card** | Full-bleed `--bg` (`#12100e` / `#e8dcc8`) under a `38 px` `.tb` (`--surf`, `"BasePass"`). **No outer card box!** Centered `360×360` radial glow (`--glow` → transparent). | Heavy `420–440 pt` rounded card (`k.c.layer_01`, `radius: xl`, `border_gradient`, `padding: 28`), tiny `96×96` glow clipped inside header. | Remove the heavy outer card wrapper on desktop (keep a clean borderless centered `320 pt` column over full-bleed `k.c.bg_base` with a `360×360` radial `ext.primary_glow` backdrop behind the mark, under a `38 pt` draggable titlebar). Keep `key("lock/card")` on the inner form column so contract tests pass! |
| **Brand Mark** | **`76×76` P2 diamond ring** (`mark-L-dark.svg` / `mark-L-light.svg`) | `56×56` circle with `26 pt` Lucide `LOCK` icon | Render `brand::mark_l(dark, 76.0)` (`Icon::svg` from `mark-L-dark.svg` / `mark-L-light.svg`). |
| **Heading** | `"Unlock BasePass"` — `500 28px/34px Space Grotesk`, `letter-spacing: -0.025em`, `color: var(--tx)` | `"BasePass"` (`ext.display_h1` = `28px/34px` weight `600`) | Update copy to `"Unlock BasePass"`, weight `500`, tracking `-0.025em`. |
| **Subtitle / Metadata** | Single quiet `12 px` `--faint` line: `"sky@basedatum.com · Personal, Family, BaseDatum ops"` (or account/vault summary) | Vault name + `"PQ X-Wing + ML-DSA-65"` `Badge` with shield icon | Replace noisy crypto-jargon badge on lock screen with calm `12 pt` `k.c.text_faint` vault summary line (e.g. `"{vault_name} · End-to-end encrypted"`). *(Note: see §6 Open Question #6 regarding `lock/pq-badge` test assertion in `responsive_headless.rs`.)* |
| **Password Input** | `280 px` wide, `40 px` tall, `radius: 8 px`, `background: var(--mut)`, `border: 1px solid var(--bdc)` (focus: `border: var(--pr)` + `3px` `--prs` ring), no redundant field label above | Full-width `Field` with `"Master password"` label above + `TextInput::large()` | Width `280 pt` (clamped on compact phones), height `40 pt`, `radius: 8 pt`, `k.c.layer_02` (`--mut`) fill, `k.c.border_strong` (`--bdc`) border, placeholder `"Master password"`, omit redundant visible label above (keep `.label("Master password")` for a11y!). |
| **Primary CTA** | `"Unlock"`, `280 px` wide, solid Faience `--pr` (`#44c4c0` / `#0b5d63`), ink `--prfg` (`#12100e` / `#f2eadb`), `padding: 9px 14px`, `radius: 8px`, `500 13px`, **no icon** | `"Unlock Vault"` with `LOCK_OPEN` icon, `ControlSize::Large`, full card width (`364 pt`) | `"Unlock"`, `280 pt` wide, height `38–40 pt`, Faience primary fill, no leading icon clutter. |
| **Secondary Auth Row** | Two compact side-by-side outline pills (`gap: 8px`): `"Touch ID"` (or OS biometric label) and `"Security key"`, `padding: 6px 12px`, `12.5px`, `--surf` fill, `1px solid --bd` border | Two full-width stretched outline buttons with `FINGERPRINT_PATTERN` & `KEY_ROUND` icons labeled `"Touch ID"` and `"Passkey PRF"` | Rename `"Passkey PRF"` → `"Security key"`, style as compact centered buttons (`gap: 8 pt`, `px(12)`, `py(6)`), `--surf` fill + `--bd` border. |
| **Recovery Link** | Quiet centered `12 px` `--faint` link: `"Lost everything? Use your recovery kit"` (margin-top `14px`) | Heavy horizontal `Divider` + 2 `GhostMuted` buttons with icons (`"Recovery Kit"`, `"Setup / Verify Kit"`) | Replace divider + 2 icon buttons with a single clean centered ghost text link `"Lost everything? Use your recovery kit"` (opening the Recovery modal with its existing `Unlock with Kit` / `3-Word Onboarding` tabs). |

---

### 3.4 Vault List (Middle Pane — `views/workspace.rs:268-460`)

| Property | Approved Mockup (`.list`, `mock-dark.png`) | Actual Code (`workspace.rs:268-460` + JSON tree) | Target Fix |
| :--- | :--- | :--- | :--- |
| **Width** | **`300 px`** fixed | **`500 pt`** (expands unboundedly because it's `SplitView`'s `main`!) | Lock middle pane to **`300 pt`** (resizable `240..380 pt` if split grip is kept) and make the right detail pane `grow(1.0)`! |
| **Surface** | `background: var(--surf)` (`#1a1612` / `#f2eadb`), `border-right: 1px solid var(--bd)` | `k.c.bg_base` (`#12100e`) | Fill middle pane with `k.c.layer_01` (`--surf`) + `1 pt` right border `k.c.border_muted` (`--bd`). |
| **Top Search Bar** | Inside top of list: `.search` (`margin: 12px; height: 34px; background: var(--mut); border: 1px solid var(--bd); border-radius: 8px; padding: 0 10px; gap: 8px`), placeholder `"Search {Vault}"`, right **`⌘K`** badge (`500 11px JetBrains Mono`, `background: var(--surf)`, `border: 1px solid --bd`, `radius: 4px`, `padding: 1px 5px`). **No** `"All Items [6]"` heading bar! | Search misplaced in top `Toolbar`; middle list has redundant `"All Items [6]"` header + horizontal divider! | Move `"workspace/search"` directly to the top of the middle list (`margin: 12 pt`, `height: 34 pt`, `k.c.layer_02` fill, `1 pt` `k.c.border_muted`, trailing `⌘K` mono `kbd` chip) and remove the redundant `"All Items [6]"` header bar. |
| **Row Container** | `margin: 0 6px; padding: 9px 12px; border-radius: 8px; gap: 10px`; **no bottom dividers between rows** | Full-bleed `0..500`, `px(14)`, `h(56)`, `1 pt` bottom border on every row, `radius: 0` | Inset rows `px(6)` horizontally with inner `px(12) py(9)` and `radius(8.0)`, **no bottom divider**. |
| **Selected Row** | `background: var(--prs)` (`#44c4c024`) + **`box-shadow: inset 2px 0 0 var(--pr)`** (2px Faience left accent bar!) | `fill(primary_soft)`, no left accent bar, no rounded corners | Fill `ext.primary_soft`, `radius(8.0)`, and draw a crisp `2 pt` Faience left bar (`el().w(2.0).h_full().fill(k.c.bg_accent)` inside clipped rounded row, or `border_sides([0.0, 0.0, 0.0, 2.0], k.c.bg_accent)`). |
| **Item Avatar (`.fav`)** | **`30×30`**, `border-radius: 8px`, **colored service monogram tile** (`600 11px Inter`, `#fff`, deterministic domain/service hue or subtle slate/teal/crimson/amber/indigo palette, e.g. `GH`, `PB`, `AP`, `HZ`, `CF`, `ST`, `SSH`, `TL`) | `32×32` monochrome `k.c.layer_01` box with Lucide icon | Build a shared `ItemAvatar` component (`30×30` `radius: 8` in list; `44×44` `radius: 12` in detail) deriving 2-3 char initials (`GH`, `PB`, `SSH`, etc.) and deterministic tasteful dark/muted service color from title/domain/type (stored as semantic avatar palette tokens in `basepass.tokens.json` — zero raw hex in Rust!). |
| **Trailing Status Pill** | `.pill` (`500 11px/14px Inter; padding: 2px 7px; border-radius: 99px`): green `.ok` (`passkey`), amber `.warn` (`reused`), subtle neutral (`agent`) | Only a yellow star icon if favorite; zero status pills | Render concise right-aligned status pill (`passkey`, `reused`, `agent`, `2fa`) using semantic `success`/`warning`/`neutral` subtle tints. |

---

### 3.5 Item Detail & Editors (`views/detail.rs`, `views/totp_well.rs`, `views/attachments.rs`)

| Property | Approved Mockup (`.det`, `mock-dark.png`) | Actual Code (`detail.rs:77-848`) | Target Fix |
| :--- | :--- | :--- | :--- |
| **Pane Width & Surface** | **`1fr` (`680 px` at `1180 px`)**, `background: var(--surf)` (`#1a1612`), `padding: 22px 26px`, top-right **`320×320` radial `--glow`** | Fixed **`460 pt`**, `fill(k.c.bg_base)` (`#12100e`), no ambient glow | Make detail pane the `grow(1.0)` main workspace area, fill `k.c.layer_01` (`--surf`), add subtle non-interactive top-right `320×320` radial `ext.primary_glow` (`absolute`), `padding: 22px 26px`. |
| **Header (`.dh`)** | `44×44` avatar (`radius: 12`, `14px` font) + `20px/26px Space Grotesk 600` title + `12px --faint` subtitle (`"Login · edited 2 days ago"`). Right actions: **`Edit`** (outline `.btn`) + **`Open & fill`** (Faience `.btn.p`). | `40×40` grey icon box + `detail/title` crushed to `114.2 pt` + `"Login"` Badge + `"rev 1"` + 4 cramped buttons (Generator, Star, Edit, Trash) + full horizontal divider. | Use `44×44` `ItemAvatar`, `20pt/26pt Space Grotesk 600` title with full flexible width, calm `"Login · rev 1"` (or relative date) subtitle; right-side compact **`Edit`** + primary Faience **`Open & fill`** (for Logins with URI) + subtle overflow/star/generator icon actions. Remove heavy header divider. |
| **Grouped Field Cards (`.field`)** | **Inset grouped cards**: `border: 1px solid var(--bd)`, `border-radius: 12px`, **`background: var(--bg)` (`#12100e` recessed inside `#1a1612`!)**, `margin-bottom: 12px`. Inside each card, horizontal rows (`.f`: `padding: 10px 14px; gap: 12px`) separated by `1px solid --bd` hairlines, with a fixed **`92 px`** faint left label column (`.lab`, `12px --faint`) + flexible value + compact inline micro-buttons (`.ico`: `12px; border: 1px solid --bd; radius: 6px; padding: 1px 7px` labeled `hide`, `copy`). | Every single field is a separate tall vertically-stacked rounded card (`layer_01` or `layer_03` with `border_gradient` specular rim), label stacked above value, icon-only `IconButton`s. | Build a shared `FieldCard` + `FieldRow` component matching `.field` / `.f` exactly: `fill(k.c.bg_base)` recessed inside `--surf`, `1 pt` `k.c.border_muted` border, `radius(12.0)`, `1 pt` internal hairlines between rows, fixed `92 pt` left label (`12 pt`, `k.c.text_faint`, lowercase or sentence-case consistently), inline bordered `hide`/`show` and `copy` micro-buttons. Group credentials (username, password, one-time code) in Card 1, website + tags in Card 2, notes in Card 3! |
| **Password Row & Strength Meter** | Syntax-colored mono (`Kq#7vRw!mZ40tLp&Xe`: bone alpha, Faience digit, orchid symbol) + **4-segment horizontal bar** directly underneath (`4 × 26px × 3px`, `gap: 3px`, `radius: 2px`, filled `--ok` / `--wa` / `--da`, empty `--bd`) + inline `hide` and `copy` micro-buttons. | Large `"Very Strong"` badge with shield icon in top-right header above concealed dots; no 4-segment bar. | Keep concealed by default (`CONCEALED_MASK`), render the crisp 4-segment strength bar (`26×3 pt` × 4, `gap: 3 pt`) directly under the password value with accessible `label` (WCAG 1.4.1 text tooltip/a11y label or subtle text beside bar), plus `show`/`hide` and `copy` micro-buttons. |
| **One-Time Code (TOTP)** | Inline row inside Credential `.field` card: `one-time code` (`92 px` label) \| **`482 913`** (`24px/30px JetBrains Mono 500`, `letter-spacing: 0.06em`) + **`26×26` Faience progress ring** (`2.5px` stroke) + **`18 s`** (`12px --faint`) \| `copy` micro-button. | Separate giant standalone `layer_03` card with `"One-Time Password"` header, `"30s"` pill badge, `32×32` ring, QR icon button, copy icon button. | Render TOTP as a clean inline `.f` row inside Card 1 matching the mockup (`24pt` mono code + `26×26` `ProgressCircle` + `18 s` tabular text + subtle QR trigger + `copy` micro-button), preserving `Live<f32>` zero-rebuild ticks and `<= 5s` urgency icon+text+danger tint! |
| **Notes & Footer** | Card 3: `notes` (`92 px`) \| calm read-only wrapped prose (`13px --sec`, `lh: 1.55`). Below cards: calm `12px --faint` metadata line (`"Created 14 Mar 2025 · 3 password versions · shared with nobody"`). | Always-editable 6-row `TextArea` (`detail/notes`) mounted in read-only mode! | Show calm read-only selectable wrapped notes in inspector mode; show `TextArea` only in Edit mode (`detail_draft.editing == true`). Add quiet footer line with item revision/created/sharing summary. |

---

### 3.6 Password Generator (`views/generator.rs`)

| Property | Approved Mockup (`GENERATOR` card, `mock-dark.png` middle-right) | Actual Code (`views/generator.rs`) | Target Fix |
| :--- | :--- | :--- | :--- |
| **Container** | Clean `--surf` card (`radius: 12`, `border: 1px --bd`, `padding: 16`), heading `"New password"` (`14px 600 Space Grotesk`) | Frosted `Popover` (`width: 340`, `layer_02`, `backdrop_blur(12)`), heading `"Secret Generator"` + `SegmentedControl` (Password/Passphrase/PIN) | Keep frosted `Popover` when triggered from Detail/Edit, **and** expose a clean full-card view for mobile tab (`Generator` tab #2 in mockup!). Match mockup's quiet `"New password"` header + compact mode toggle. |
| **Preview Box** | Inset `--bg` (`#12100e`) well (`border: 1px --bd`, `radius: 10`, `padding: 14 16`), centered syntax-colored mono (`16px JetBrains Mono`) | `layer_03` box with `border_gradient`, syntax-colored preview + heavy strength `Badge` + `Progress` bar + entropy label stacked | Recess preview into `k.c.bg_base` (`--bg`) with `1 pt` `k.c.border_muted`, centered `16 pt` `ext.secret_mono` syntax-colored text, and compact `"Length 24 · ~143 bits"` line beneath the Faience slider. |
| **Controls** | Full-width Faience range slider + stacked clean toggle rows (`Digits`, `Symbols`, `Avoid look-alikes (0 O 1 l)`, `Passphrase instead`) with right-aligned pill switches | `Slider` + `Switch` controls + extra chrome | Align toggle rows to full-width `justify_between` with `13 pt` labels and right-aligned `Switch`es; bottom action pair: `Regenerate` (outline) + Faience **`Use password`** (`ButtonVariant::Contrast`). |

---

### 3.7 Watchtower (`views/watchtower.rs`)

| Property | Approved Mockup (`WATCHTOWER` card, `mock-dark.png` middle-right) | Actual Code (`views/watchtower.rs`) | Target Fix |
| :--- | :--- | :--- | :--- |
| **Summary Metric Rows** | **Concise Resend-style `.wt` cards** (`display: flex; align-items: center; gap: 12px; padding: 11px 14px; border-radius: 10px; border: 1px solid --bd; background: --bg`): left big **`22 px Space Grotesk 600`** colored metric (`--da` red `1`, `--wa` amber `2`, `--ok` green `23`) + right `13px 500` title (`"Exposed in a breach"`, `"Reused passwords"`, `"Passkeys in use"`) + `12px --faint` subtitle (`"Hetzner Cloud · found by k-anonymity check"`). | Heavy `hero_score_card` with 64px `ProgressCircle` + `"100 / 100"` + `"Strong Health"` badge + 3 severity count badges + 8 filter pill buttons + giant HIBP `Callout` card + finding rows with nested `"Open"` buttons + 7-row breakdown card in inspector. | Redesign top summary into clean, scannable `.wt` metric cards (`--bg` inset inside `--surf`, `22 pt Space Grotesk 600` colored numbers + title + subtitle) paired with a compact health score header and collapsible/concise opt-in HIBP toggle. Keep all existing finding drill-down & HIBP privacy guarantees, while eliminating badge overload and nested buttons inside clickable rows. |

---

### 3.8 Sharing: Sends, Requests, and Shared Vaults (`views/sends.rs`, `requests.rs`, `shared_vaults.rs`)

| Screen | Approved Mockup (`SEND` card, `mock-dark.png` bottom-right) | Actual Code | Target Fix |
| :--- | :--- | :--- | :--- |
| **Sends** | `"Send a secret"` (`14px 600 Space Grotesk`) + **grouped `.field` card** (`item`, `expires`, `opens` with subtle pill, `password` with toggle switch) + recessed `--bg` mono bearer-link box (`pass.privatebase.app/s/7Hq2…#k=…` in `--pr`) + inline `copy` micro-button + quiet `11.5px --faint` privacy line (`"The key stays in the # part of the link; the server only ever sees ciphertext."`). | Heavy list cards with multiple badges (kind, status, availability) + missing keyboard focus/a11y on desktop cards (`sends.rs:709-733`) + `bg_base` flat background on both panes. | Apply the exact `--surf` pane + `--bg` grouped `.field` card pattern to Send inspector & creation form, style bearer link in recessed `--bg` mono box with Faience `--pr` link color + inline `copy` micro-button, fix keyboard/a11y on desktop cards, keep vector QR modal & `E6012` callout. |
| **Requests & Shared Vaults** | Not separately drawn in HTML mockup; must inherit the exact same Resend visual grammar (`--surf` pane, `--bg` grouped `.field` cards, calm `12px --faint` labels, concise status pills, zero `border_gradient` noise). | Flat `bg_base` panes, heavy per-card `border_gradient`, missing keyboard focus on desktop `requests/row/*`. | Harmonize surface polarity (`--surf` canvas, `--bg` grouped cards), unify row styling with `SelectableListRow`, fix keyboard focus/a11y on `requests.rs:733-757`, preserve `"Personal vault is never tenant-escrowed"` isolation callout & `.pbevidence` export. |

---

### 3.9 Import / Export (incl. Bitwarden), Passkeys, Agent Seats, Audit Trail, Settings

| Screen | Approved Mockup Alignment | Actual Code Issues | Target Fix |
| :--- | :--- | :--- | :--- |
| **Import / Export** (`views/import_export.rs`) | Inherits `--surf` pane + `--bg` grouped cards + clean step pills | Flat `bg_base`, `layer_01`/`layer_02` nested boxes with `border_gradient`, clickable `format_option_row` contains nested clickable `"Select"` button (`L1449-1520`). | Elevate pane to `--surf`, use `--bg` grouped cards (`border: 1px --bd`, `radius: 12`), remove nested button inside clickable row, keep Bitwarden first-class spotlight, preview-before-write table, `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`, and `PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING`. |
| **Passkeys** (`views/passkeys.rs`) | Matches `passkey` green `.ok` pill and clean `.field` metadata rows | Flat `bg_base`, badge-heavy cards, `passkey` list row has nested click targets. | Elevate pane to `--surf`, use clean monochrome-free RP monogram `ItemAvatar` + concise `"PQ · ML-DSA-65"` / `"Classical · ES256"` pill, put metadata (`sign_count`, `BE`/`BS`, `PRF`) in a grouped `.field` card in inspector. |
| **Agent Seats & Audit Trail** (`views/seats.rs`, `views/audit.rs`) | Matches `agent` neutral `.pill` & clean Resend table/card discipline | Desktop `seats/row/*` missing `.focusable(true)`/`.press_on_return()`/`.role("button")` (`L699-723`). Flat `bg_base` panes. | Elevate panes to `--surf`, recess cards/tables into `--bg` with `1px --bd` border, fix keyboard/a11y on `seats/row/*`, preserve mandatory BP-48 Cloud Model Disclosure warning & ack gate. |
| **Settings & About** (`desktop/security.rs`) | Missing from desktop sidebar and mobile tab bar! Mockup iPhone tab #5 is explicitly **`Settings`**! | Hidden `desktop/security-dialog` modal reachable only via `Cmd+,` or macOS menu. No Theme switcher (System / Dark / Light), no About view with BasePass lockup. | Add a first-class **`NavSection::Settings`** view (or accessible footer gear on desktop + Tab #5 `Settings` on mobile) organized into grouped `.field` cards: **Appearance** (System / Dark / Light), **Security & Auto-Lock**, **Keyboard Shortcuts**, **Screen Capture Protection**, **Local IPC & SSH Agent**, and **About BasePass** (displaying `lockup-horizontal` / `mark-L`, version, and PQ crypto summary). Keep `Cmd+,` opening Settings cleanly! |

---

### 3.10 Phone (`Compact < 640 pt`), Tablet (`Medium 640..1024 pt`), and `basepass-ios-sim.rs`

Comparing `design/ui-review/snaps/mock-dark.png` (bottom-left `IPHONE — VAULT`) with `target/apple/macos-responsive-phone-list-tree.json` and `target/apple/rune-ios-sim-launch.png`:

| Element | Approved Mockup (`IPHONE — VAULT`, `mock-dark.png`) | Actual Phone (`views/responsive.rs` & `bin/basepass-ios-sim.rs`) | Target Fix |
| :--- | :--- | :--- | :--- |
| **Header** | `20×20` P2 mark (`mark-XS`) + **`base`**`pass` wordmark (`14px Space Grotesk 700`), followed by **`26 px Space Grotesk 600`** `"Personal"` vault title. | `responsive.rs`: `52 pt` `layer_01` banner with hamburger button (`x=6`, collides with macOS traffic lights when resized narrow!), `"All Items [6]"`, search icon, lock icon. `basepass-ios-sim.rs`: Lucide `SHIELD_CHECK` + `"BasePass · Vault"` + `"Lock"`. | Render `mark-XS` (20pt) + `basepass` wordmark + Drawer trigger & Lock icon cleanly (clearing `cx.titlebar_inset()` on desktop macOS and `safe[0]` on iOS!), followed by `26 pt Space Grotesk 600` vault title (`"Personal"`). |
| **Search & Filter Chips** | Always-visible rounded pill search input (`--mut`, `radius: 10`, `padding: 9px 12px`) + horizontal row of filter chips: **`All`** (solid Faience `--pr` / `--prfg`), `Logins`, `Passkeys`, `SSH`, `Cards` (`--surf`, `1px --bd`, `radius: 99`). | Search hidden behind toggle icon; **zero** category filter chips! | Add inline search bar and horizontal scrollable/wrapped filter chips (`All`, `Logins`, `Passkeys`, `SSH`, `Cards`) with `>= 44 pt` hit targets (`min_h(36..44)` tap envelope). |
| **Item List Style** | **Grouped iOS inset card** (`.plist`: `border-radius: 12px; border: 1px solid --bd; background: --surf`) containing hairline-separated rows (`.prow`: `30×30` colored monogram avatar + `13.5px` title + `11.5px` faint subtitle). | `responsive.rs`: full-bleed rows on `bg_base` with 36×36 grey Lucide icon wells; `basepass-ios-sim.rs`: separate heavy cyan-bordered cards with identical teal `KEY` icons. | Render phone items inside a clean `--surf` inset rounded-12px container with `1 pt` `--bd` hairlines and `30×30` colored `ItemAvatar` monograms, while preserving `SwipeRow` copy/favorite/trash actions and `virtual_rows` for 10k-item vaults! |
| **Bottom Tab Bar** | **5 tabs** (`10.5px`, active `--pr`, inactive `--faint`): **`Vault` \| `Generator` \| `Sends` \| `Watchtower` \| `Settings`** (`border-top: 1px solid --bd`). | **4 tabs**: `Vault \| Watchtower \| Sharing \| Security` (`MobileTab` in `responsive_state.rs`). | Update `MobileTab` to the mockup's **5 tabs** (`Vault`, `Generator`, `Sends`, `Watchtower`, `Settings`) — keeping `SharedVaults`, `Requests`, `ImportExport`, `AgentSeats`, `AuditTrail`, `Passkeys` reachable via the slide-over `Drawer` and Settings/Vault chips! Enforce `>= 44 pt` height + `safe[2]` bottom padding. |
| **Tablet (`Medium 640..1024 pt`)** | Same `--surf` list & detail surface hierarchy, `280–300 pt` list + `1fr` detail, macOS traffic-light clearance when desktop window is resized to tablet width. | Flat `bg_base` panes, `nav-drawer-btn` at `x=12` colliding with macOS traffic lights, `Health 100` badge in topbar. | Clear `cx.titlebar_inset()` on desktop macOS, elevate list & detail panes to `--surf` with `--bg` grouped `.field` cards, and sync with redesigned `ItemAvatar` and `FieldCard`. |

---

## 4. Brand & Asset Use

### 4.1 Available Brand Assets Verified in Repo

All assets exist and are approved (P2 "diamond ring" motif, see `assets/brand/README.md` & `assets/brand/out/contact-sheet.png`):
- **Source SVGs (`assets/brand/src/`, 16 pure-path files, zero `<text>` or font deps):**
  - `mark-L-dark.svg` (`0 0 64 64`), `mark-L-light.svg` (`0 0 64 64`), `mark-L-mono.svg` (`0 0 64 64`) — detailed 64px+ diamond ring (outer Faience ring + bone/ink inner disc + upper-right jewel node with cutout).
  - `mark-XS-dark.svg` (`0 0 64 64`), `mark-XS-light.svg` (`0 0 64 64`), `mark-XS-mono.svg` (`0 0 64 64`) — optical small-size variant (`<= 32 px`) with bolder strokes and larger jewel for crisp small rendering.
  - `lockup-horizontal-{dark,light,mono}.svg` (`0 0 231.208 43`), `lockup-stacked-{dark,light,mono}.svg` (`0 0 144 104`), `wordmark-{dark,light,mono}.svg` (`0 0 182 36`), `tagline-dark.svg` (`0 0 264 114`).
- **Pre-rendered Platform Icons (`assets/brand/out/`):**
  - macOS: `macos/AppIcon.icns`, `macos/AppIcon.iconset/icon_{16,32,128,256,512}x*{,@2x}.png`
  - Windows: `windows/basepass.ico`, `windows/StoreLogo*.png`
  - Linux: `linux/hicolor/{16,22,24,32,48,64,128,256,512}x*/apps/basepass.png`
  - iOS / Android: `ios/AppIcon.appiconset/AppIcon-1024{,-dark,-tinted}.png`, `android/res/mipmap-*/`

### 4.2 Brand Placement Matrix (Where Every Asset Must Appear)

| Surface | Asset to Use | Size / Mode | Current State (Broken) |
| :--- | :--- | :--- | :--- |
| **Window / Dock / Taskbar Icon** (`main.rs`) | `AppIcon::Pair { light: linux/.../256x256/apps/basepass.png, dark: macos/.../icon_256x256.png }` (or dark/light 512px PNG pair via `set_app_icon_choice`) | `256×256` / `512×512` | Not set at all! Shows generic OS executable icon. |
| **Lock / Unlock Screen** (`views/lock_screen.rs`) | `brand::MARK_L_DARK` / `brand::MARK_L_LIGHT` | `76×76 pt`, centered over `360×360` Faience radial glow | Generic 26pt Lucide `LOCK` inside a 56pt circle. |
| **Desktop Sidebar Brand Header** (`views/sidebar.rs`) | `brand::MARK_XS_DARK` / `brand::MARK_XS_LIGHT` (`22×22`) + Space Grotesk 700 `18pt` `base` (`--tx`) + `pass` (`--pr`) | `22×22` + `18pt` wordmark | Generic 18pt Lucide `SHIELD_CHECK` + `"Personal Vault"`. |
| **Phone Vault Header** (`views/responsive.rs`, `bin/basepass-ios-sim.rs`) | `brand::MARK_XS_DARK` / `brand::MARK_XS_LIGHT` (`20×20`) + `base` + `pass` (`14pt` Space Grotesk 700) | `20×20` + `14pt` wordmark | Missing on `responsive.rs`; Lucide `SHIELD_CHECK` on `basepass-ios-sim.rs`. |
| **About BasePass / Settings Header** (`views/settings.rs`) | `brand::MARK_L_*` (`48×48`) + `basepass` wordmark + tagline `"Passwords, sealed end to end."` (or `lockup-horizontal-{dark,light}.svg` via `ImageCache` if `"svg"` feature enabled) | `48×48` or `185×34` | Does not exist at all! |
| **System Tray Icon** (`desktop/tray.rs`) | P2 diamond-ring `mark-XS-mono` rasterized to `22×22` (`@1x`) and `44×44` (`@2x`) monochrome alpha mask with `TrayIcon::template(true)` | `22 pt` (`22px` + `44px`) | Crude hand-coded pixel-loop `rasterize_shield_mask` drawing a generic shield + keyhole! |
| **Empty States** (`detail/empty`, `list/empty`) | `brand::MARK_XS_MONO` tinted `k.c.icon_faint` (or `k.alpha(k.c.text_faint, 0.45)`) | `36×36 pt` | Generic Lucide `SHIELD` / `INBOX` icons. |

### 4.3 Correct Rune Loading Patterns (Verified Against Pinned `rune@9f5126a`)

1. **Square Multi-Color & Mono Brand Marks (`64×64` viewBox) — ZERO new Cargo features needed (`"icons"` is already enabled in root `Cargo.toml:66`!):**
   Rune's `Icon::svg` (`crates/rune-text-types/src/icon/mod.rs:35`) automatically classifies SVGs with explicit hex fills/strokes as `IconKind::Color` (`crates/rune-text-raster/src/icon/color.rs:86`) and rasterizes them cleanly in full color via pure-Rust `rune-svg` at exact HiDPI device-pixel scale, with zero UI-thread file I/O:
   ```rust
   // crates/basepass-theme/src/brand.rs
   use rune::{Color, El, Icon, icon};

   pub static MARK_L_DARK: Icon = Icon::svg("brand/mark-l-dark", include_str!("../../../assets/brand/src/mark-L-dark.svg"));
   pub static MARK_L_LIGHT: Icon = Icon::svg("brand/mark-l-light", include_str!("../../../assets/brand/src/mark-L-light.svg"));
   pub static MARK_XS_DARK: Icon = Icon::svg("brand/mark-xs-dark", include_str!("../../../assets/brand/src/mark-XS-dark.svg"));
   pub static MARK_XS_LIGHT: Icon = Icon::svg("brand/mark-xs-light", include_str!("../../../assets/brand/src/mark-XS-light.svg"));
   pub static MARK_XS_MONO: Icon = Icon::svg("brand/mark-xs-mono", include_str!("../../../assets/brand/src/mark-XS-mono.svg"));

   /// Multi-color P2 diamond ring mark (`>= 36 pt`, e.g. lock screen `76 pt`, about `48 pt`).
   pub fn mark_large(dark: bool, size: f32) -> El {
       let glyph = if dark { &MARK_L_DARK } else { &MARK_L_LIGHT };
       icon(glyph, size)
   }

   /// Optical small P2 diamond ring mark (`<= 32 pt`, e.g. sidebar `22 pt`, phone `20 pt`).
   pub fn mark_small(dark: bool, size: f32) -> El {
       let glyph = if dark { &MARK_XS_DARK } else { &MARK_XS_LIGHT };
       icon(glyph, size)
   }

   /// Monochrome silhouette P2 mark tinted to `color` (for subtle empty states).
   /// Uses `.icon_one_color(color)` because `mark-XS-mono.svg` has literal `#1a1612` fills.
   pub fn mark_mono(size: f32, color: Color) -> El {
       icon(&MARK_XS_MONO, size).icon_one_color(color)
   }
   ```
   *(Note: Verify `icon_one_color` on `El` in `rune-el` — confirmed in `crates/rune-text-raster/src/icon/color.rs:51` `Paint::One` / `El::icon_one_color`!)*

2. **Responsive `basepass` Brand Wordmark (`mark-XS` + `base` + `pass`):**
   **Do NOT** put `lockup-horizontal-dark.svg` (`231.208×43`) into `Icon::svg` — `Icon::svg` fits any non-square viewBox inside a **square** `size × size` box (`preserveAspectRatio="xMidYMid meet"`), which would create massive top/bottom empty letterbox bars! Instead, match `basepass-ui-mock.html`'s `.brand` structure using Rune's `rich(...)` + embedded Space Grotesk 700 (`basepass_theme::fonts::DISPLAY`):
   ```rust
   pub fn brand_lockup_inline(dark: bool, mark_size: f32, wordmark_style: TextStyle, k: &Kit) -> El {
       row()
           .gap(8.0)
           .items_center()
           .child(mark_small(dark, mark_size).key("brand/mark"))
           .child(
               rich("basepass", vec![
                   Span::new(0, 4).color(k.c.text_strong),
                   Span::new(4, 8).color(k.c.text_accent),
               ])
               .key("brand/wordmark")
               .font(wordmark_style),
           )
   }
   ```
   This scales cleanly with `k.text_scale()` (including `2.0x` a11y text scale!), stays razor-sharp at every DPI, uses zero extra Cargo features, and matches the mockup pixel-for-pixel.

3. **Window / Dock / Taskbar Icon (`crates/basepass-app/src/main.rs`):**
   Embed the `256×256` PNG from `assets/brand/out/macos/AppIcon.iconset/icon_128x128@2x.png` (and light/dark pair once generated, or `icon_256x256.png`) via `basepass_theme::brand::APP_ICON_PNG: &[u8]` and call `let _ = rune::set_app_icon_choice(rune::AppIcon::Image(basepass_theme::brand::APP_ICON_PNG.to_vec()));` before `App::run()` (requires enabling `"png"` on `rune` in root `Cargo.toml` so Windows & Linux also decode PNG bytes; macOS decodes via AppKit natively).

4. **System Tray Icon (`crates/basepass-app/src/desktop/tray.rs`):**
   Replace `rasterize_shield_mask` with `rune::text::icon_coverage(&basepass_theme::brand::MARK_XS_MONO, 22)` and `icon_coverage(&MARK_XS_MONO, 44)` (already verified in `basepass-theme/tests/headless_smoke.rs:44` — zero PNG decoder needed, pure-Rust `rune-svg` anti-aliased alpha coverage!), converting each coverage byte `a` into `[0, 0, 0, a]` RGBA for `TrayIcon::rgba(22, 22, rgba_1x).with_rgba(44, 44, rgba_2x).point_size(22.0).template(true)`! That renders the crisp **P2 diamond ring** in the macOS menu bar, Windows tray, and Linux StatusNotifierItem with zero bitmap hacks!

### 4.4 Theme Token Audit (`tokens/basepass.tokens.json` & `crates/basepass-theme`)

**What already matches `basepass-ui-mock.html` 100%:**
All core dark and light hex values (`--bg`, `--surf`, `--mut`, `--well`, `--tx`, `--sec`, `--faint`, `--bd`, `--bdc`, `--pr`, `--prfg`, `--prs`, `--glow`, `--ok`, `--okb`, `--wa`, `--wab`, `--da`, `--sa`, `--sd`, `--ss`) are **exact hex matches** between `tokens/basepass.tokens.json` and `basepass-ui-mock.html`!

**What is wrong or missing in `tokens/basepass.tokens.json` & `crates/basepass-theme`:**

| Token / Field | Current Value in Code | Mockup Spec / Required Fix |
| :--- | :--- | :--- |
| **`numbers.sidebar_width`** (`tokens.json:170`) | `228` (and `state.rs:1051` hardcodes `220.0`) | **`200`** (`--side: 200px` in mockup) |
| **`numbers.list_width`** (`tokens.json`) | **Missing** (`workspace.rs` lets list expand to `500+ pt`) | Add **`list_width: 300`** (`300px` fixed/resizable middle column) |
| **`numbers.titlebar_height`** (`tokens.json`) | **Missing** (`Toolbar` uses `48 pt`) | Add **`titlebar_height: 38`** (`38px` mockup `.tb`) |
| **`numbers.field_label_width`** (`tokens.json`) | **Missing** | Add **`field_label_width: 92`** (`92px` horizontal `.lab` column) |
| **Typography: `BRAND_WORDMARK`** (`basepass-theme/src/lib.rs`) | **Missing** | Add `Space Grotesk`, `18.0`, weight `700.0`, `lh(22.0)`, `tracking(-0.02)` (plus compact `14.0` for mobile header) |
| **Typography: `DISPLAY_H1`** (`lib.rs:42`) | `28.0`, weight **`600.0`**, `lh(34.0)`, `tracking(-0.02)` | Mockup `.lockw h1`: `28.0`, weight **`500.0`**, `lh(34.0)`, `tracking(-0.025)` |
| **Typography: `SECTION_LABEL`** (`lib.rs`) | **Missing** (sidebar uses `k.ty.text_xsmall_medium`) | Add `Inter`, `11.0`, weight `500.0`, `lh(14.0)`, `tracking(0.04)` (for uppercase `.grp` headers) |
| **Typography: `TOTP_HERO`** (`lib.rs:94`) | `24.0`, weight **`600.0`**, `lh(30.0)`, `tracking(0.08)` | Mockup `.otp`: `24.0`, weight **`500.0`**, `lh(30.0)`, `tracking(0.06)`, `'zero' 1, 'tnum' 1` |
| **Typography: `UI_TABULAR`** (`lib.rs`) | **Missing** (sidebar counts jitter horizontally) | Add `Inter`, `12.0`, weight `400.0`, `lh(16.0)`, `features("'tnum' 1")` for right-aligned sidebar counts & timestamps |
| **Typography: `WATCHTOWER_METRIC`** (`lib.rs`) | **Missing** | Add `Space Grotesk`, `22.0`, weight `600.0`, `lh(26.0)`, `features("'tnum' 1")` for `.wt .n` |
| **Typography: `PHONE_TITLE`** (`lib.rs`) | **Missing** | Add `Space Grotesk`, `26.0`, weight `600.0`, `lh(32.0)`, `tracking(-0.02)` for `.ptitle` |
| **Avatar Palette Tokens (`avatar.*`)** (`tokens.json`) | **Missing** (no raw hex allowed in `basepass-app`!) | Add 8 curated, WCAG-AA white-text-legible service avatar background tokens to `tokens/basepass.tokens.json` (`avatar_slate`, `avatar_teal`, `avatar_charcoal`, `avatar_crimson`, `avatar_amber`, `avatar_indigo`, `avatar_obsidian`, `avatar_bronze`) matching mockup `.fav` tiles (`#24292e`, `#0b5d63`, `#33302c`, `#b91c1c`, `#d97706`, `#5b4bff`, `#1f2937`, `#2b2722`) and expose `[Color; 8]` on `BasePassExt::avatar_palette`! |
| **`BasePassExt::derive` fallback (`lib.rs:171`)** | `secret_symbol: kit.c.info.fg` (slate blue) | Fix fallback to resolve `tokens::section_color` (`#d684be` dark / `#783366` light) so `derive()` never diverges from `build_kit()`. |
| **`BasePassExt::is_dark`** | Not stored on `BasePassExt` (views can't tell dark vs light to pick `MARK_L_DARK` vs `MARK_L_LIGHT` without guessing from `bg_base.r`!) | Add `pub is_dark: bool` on `BasePassExt` (populated from `env.dark` in `build_kit()`). |
| **Contrast Test Preservation** (`theme_contrast.rs`) | Static audit bans raw hex literals & Unicode emojis in `crates/basepass-theme/src/` | Note: `assets/brand/src/*.svg` loaded via `include_str!` is NOT a raw hex literal in `.rs` source; verify `theme_contrast.rs` static regex scan stays 100% green! |

---

## 5. Remediation Plan (Parallel Non-Overlapping Writer Lanes)

### 5.1 Execution Order & Dependency Graph

```
Phase 1 (Foundations — sequential / single PR before screen lanes):
  ├── Lane UI-1A: Theme, Tokens & Brand Assets (tokens/ + crates/basepass-theme/)
  └── Lane UI-1B: Shared UI Components & Chrome Policy (crates/basepass-app/src/views/components/ + desktop/shortcuts.rs + desktop/tray.rs + desktop/mod.rs + main.rs)
         (Note: UI-1B depends on UI-1A's frozen BasePassExt + brand API; can be authored in parallel against frozen §5.2 signatures and integrated together.)

Phase 2 (Screen Lanes — 100% PARALLEL, ZERO FILE OVERLAP):
  ├── Lane UI-2A: Lock Screen & Recovery Polish (views/lock_screen.rs, desktop/ctap_prompt.rs)
  ├── Lane UI-2B: Desktop 3-Pane Shell, Sidebar & Item List (views/sidebar.rs, views/workspace.rs, state.rs*, lib.rs*)
  ├── Lane UI-2C: Item Detail, TOTP Well, Generator & Attachments (views/detail.rs, views/totp_well.rs, views/generator.rs, views/attachments.rs)
  ├── Lane UI-2D: Secondary Feature Views — Watchtower, Sends, Requests, Shared Vaults, Import/Export, Passkeys, Seats, Audit (views/{watchtower,sends,requests,shared_vaults,import_export,passkeys,seats,audit}.rs)
  ├── Lane UI-2E: Settings & About Screen (views/settings.rs [NEW], desktop/security.rs)
  └── Lane UI-2F: Responsive Phone / Tablet & iOS Sim Parity (views/responsive.rs, responsive_state.rs, bin/basepass-ios-sim.rs)

Phase 3 (Integrator Glue + Headless Scene & Visual Verification Gate):
  └── Lane UI-3: Integrator wires `NavSection::Settings` + `MobileTab` 5-tab state glue in `state.rs`/`lib.rs`/`views/mod.rs`, updates `tests/*_headless.rs` & `e2e_desktop_rune.rs`, runs `--features tooling --scene ... --snap ...` against `design/ui-review/snaps/mock-{dark,light}.png`.
```

*(Files marked `*` have narrow seam glue listed explicitly in §5.2 so Phase 2 lanes never collide.)*

---

### 5.2 Frozen Cross-Lane Seams & Shared Component APIs

All Phase 2 writer lanes code strictly against these frozen signatures exported by Phase 1 (`UI-1A` and `UI-1B`):

#### Seam A — `basepass_theme` (`Lane UI-1A`)
```rust
// crates/basepass-theme/src/brand.rs
pub static MARK_L_DARK: rune::Icon;
pub static MARK_L_LIGHT: rune::Icon;
pub static MARK_XS_DARK: rune::Icon;
pub static MARK_XS_LIGHT: rune::Icon;
pub static MARK_XS_MONO: rune::Icon;
pub const APP_ICON_PNG: &[u8]; // 256x256 P2 diamond ring PNG

pub fn mark_large(dark: bool, size: f32) -> rune::El;
pub fn mark_small(dark: bool, size: f32) -> rune::El;
pub fn mark_mono(size: f32, color: rune::Color) -> rune::El;
pub fn brand_lockup_inline(dark: bool, mark_size: f32, style: rune::TextStyle, k: &Kit) -> rune::El;

// Additions to `BasePassExt` (crates/basepass-theme/src/lib.rs)
pub struct BasePassExt {
    // ... existing fields preserved verbatim ...
    pub is_dark: bool,
    pub brand_wordmark: rune::TextStyle,      // Space Grotesk 700, 18/22, tracking -0.02
    pub brand_wordmark_sm: rune::TextStyle,   // Space Grotesk 700, 14/18, tracking -0.02
    pub section_label: rune::TextStyle,       // Inter 500, 11/14, tracking 0.04
    pub ui_tabular: rune::TextStyle,          // Inter 400, 12/16, 'tnum' 1
    pub watchtower_metric: rune::TextStyle,   // Space Grotesk 600, 22/26, 'tnum' 1
    pub phone_title: rune::TextStyle,         // Space Grotesk 600, 26/32, tracking -0.02
    pub avatar_palette: [rune::Color; 8],     // 8 semantic avatar backgrounds from basepass.tokens.json
    pub avatar_fg: rune::Color,               // Always crisp Bone/White contrast ink for avatar monograms
}

// Layout constants in `basepass_theme::metrics`
pub const SIDEBAR_WIDTH: f32 = 200.0;
pub const LIST_WIDTH: f32 = 300.0;
pub const TITLEBAR_HEIGHT: f32 = 38.0;
pub const FIELD_LABEL_WIDTH: f32 = 92.0;
```

#### Seam B — Shared App Components (`Lane UI-1B`: `crates/basepass-app/src/views/components/`)
```rust
// crates/basepass-app/src/views/components/mod.rs
pub mod avatar;
pub mod field_card;
pub mod status_pill;
pub mod titlebar;

// 1. Service Monogram Avatar (`30x30` r=8 in list; `44x44` r=12 in detail)
pub fn avatar::item_avatar(
    title: &str,
    item_type: basepass_core::ItemType,
    size: f32,
    radius: f32,
    k: &Kit,
    ext: &BasePassExt,
) -> rune::El;

// 2. Recessed Grouped Field Card (`.field` + `.f` horizontal 92pt-label rows + `.ico` micro-buttons)
pub fn field_card::field_card(key: impl Into<String>, rows: Vec<rune::El>, k: &Kit) -> rune::El;
pub fn field_card::field_row(
    key: impl Into<String>,
    label: &str,
    value_el: rune::El,
    trailing: Vec<rune::El>,
    k: &Kit,
) -> rune::El;
pub fn field_card::micro_action_btn<S: 'static>(
    key: impl Into<String>,
    label: &str,
    a11y_label: impl Into<String>,
    k: &Kit,
    on_press: impl Fn(&mut S, &mut rune::Tx) + 'static,
) -> rune::El;
pub fn field_card::strength_bar(
    score: basepass_core::strength::StrengthScore,
    k: &Kit,
) -> rune::El; // 4 segments × 26×3 pt, gap 3 pt, WCAG label

// 3. Concise Mockup Status Pill (`.pill`: Neutral | Success | Warning | Danger)
pub enum PillTone { Neutral, Success, Warning, Danger }
pub fn status_pill::pill(key: impl Into<String>, text: impl Into<String>, tone: PillTone, k: &Kit) -> rune::El;

// 4. Unified 38pt Draggable Titlebar Strip (clears macOS traffic lights, zero buttons unless passed)
pub fn titlebar::window_titlebar(
    key: &'static str,
    title: impl Into<String>,
    titlebar_inset: f32,
    trailing: Option<rune::El>,
    k: &Kit,
) -> rune::El;

// 5. Ambient Top-Right Faience Radial Glow (non-interactive backdrop inside `--surf` detail panes)
pub fn titlebar::ambient_glow(size: f32, ext: &BasePassExt) -> rune::El;
```

---

### 5.3 Detailed Parallel Lane Specifications

#### Lane UI-1A: Theme, Tokens & Brand Assets
- **Owned files (exclusive):**
  - `tokens/basepass.tokens.json`
  - `crates/basepass-theme/src/brand.rs` *(NEW)*
  - `crates/basepass-theme/src/lib.rs`
  - `crates/basepass-theme/src/tokens.rs`
  - `crates/basepass-theme/tests/theme_contrast.rs`
  - `crates/basepass-theme/tests/headless_smoke.rs`
  - *(Note: `xtask` regeneration of CSS/Swift/Kotlin tokens from `basepass.tokens.json` runs in Integrator Phase 3 so `xtask/` stays untouched by writer lanes.)*
- **Concrete changes:**
  1. Add `avatar_*` (8 colors), `avatar_fg`, and updated `numbers` (`sidebar_width: 200`, `list_width: 300`, `titlebar_height: 38`, `field_label_width: 92`) to `tokens/basepass.tokens.json` (light, dark, light-contrast, dark-contrast).
  2. Create `crates/basepass-theme/src/brand.rs` implementing Seam A (`MARK_L_*`, `MARK_XS_*`, `APP_ICON_PNG`, `mark_large`, `mark_small`, `mark_mono`, `brand_lockup_inline`).
  3. Update `BasePassExt` with `is_dark`, `brand_wordmark`, `brand_wordmark_sm`, `section_label`, `ui_tabular`, `watchtower_metric`, `phone_title`, `avatar_palette`, `avatar_fg`. Fix `DISPLAY_H1` weight `600 -> 500` & tracking `-0.02 -> -0.025`, `TOTP_HERO` weight `600 -> 500` & tracking `0.08 -> 0.06`, and `BasePassExt::derive` `secret_symbol` fallback.
  4. Add tests in `headless_smoke.rs` verifying `icon_coverage` > 0 for all 5 P2 brand `Icon`s and `theme_contrast.rs` verifying WCAG AA `>= 4.5:1` for `avatar_fg` on all 8 `avatar_palette` tiles.
- **Acceptance checks:** `cargo test -p basepass-theme`, zero raw hex literals in `.rs`, `kit.text_short_of_floor().is_empty()` across all 4 contrast modes.

#### Lane UI-1B: Shared UI Components, Window Icon, Tray P2 Mark & Headless Guard
- **Owned files (exclusive):**
  - `crates/basepass-app/src/views/components/mod.rs` *(NEW)*
  - `crates/basepass-app/src/views/components/avatar.rs` *(NEW)*
  - `crates/basepass-app/src/views/components/field_card.rs` *(NEW)*
  - `crates/basepass-app/src/views/components/status_pill.rs` *(NEW)*
  - `crates/basepass-app/src/views/components/titlebar.rs` *(NEW)*
  - `crates/basepass-app/src/desktop/shortcuts.rs`
  - `crates/basepass-app/src/desktop/tray.rs`
  - `crates/basepass-app/src/desktop/mod.rs`
  - `crates/basepass-app/src/main.rs`
- **Concrete changes:**
  1. Implement Seam B components (`item_avatar`, `field_card`, `field_row`, `micro_action_btn`, `strength_bar`, `pill`, `window_titlebar`, `ambient_glow`).
  2. `desktop/shortcuts.rs:107`: update macOS `traffic_lights: Some((14.0, 12.0))` to vertically center in the `38 pt` titlebar (`(38 - 14) / 2 = 12`).
  3. `desktop/tray.rs`: replace `rasterize_shield_mask` with `rune::text::icon_coverage(&basepass_theme::brand::MARK_XS_MONO, 22)` and `44` -> RGBA `[0, 0, 0, a]` template `TrayIcon`.
  4. `desktop/mod.rs`: expand `is_headless_cli_invocation()` to include `--list-scenes`, `--list-keys`, `--script`, `--trace`, `--strip`, `--video`.
  5. `main.rs`: call `let _ = rune::set_app_icon_choice(rune::AppIcon::Image(basepass_theme::brand::APP_ICON_PNG.to_vec()));` before `App::run()` on non-headless launches.
- **Acceptance checks:** Unit tests for `item_avatar` monogram derivation (`"GitHub"` -> `"GH"`, `"Private Base console"` -> `"PB"`, `"prod-deploy ed25519"` -> `"SSH"`), `tray::build_tray_icon` non-empty P2 diamond ring mask, `is_headless_cli_invocation()` unit tests.

#### Lane UI-2A: Lock Screen & CTAP Prompt Overhaul
- **Owned files (exclusive):**
  - `crates/basepass-app/src/views/lock_screen.rs`
  - `crates/basepass-app/src/desktop/ctap_prompt.rs`
- **Concrete changes:**
  1. Replace desktop lock screen layout with: top `38 pt` `titlebar::window_titlebar("lock/titlebar", "BasePass", cx.titlebar_inset(), None, k)` (fixes immovable macOS window while locked!), full-bleed `k.c.bg_base` canvas, centered `360×360` `radial_gradient` (`ext.primary_glow` -> transparent), borderless centered `lock/card` column (`280–320 pt` wide, NO outer `layer_01` box!).
  2. Replace Lucide `LOCK` circle with `brand::mark_large(ext.is_dark, 76.0)`.
  3. Heading `"Unlock BasePass"` (`ext.display_h1`), calm `12 pt` `k.c.text_faint` subtitle (`"{vault_name} · End-to-end encrypted"`), `280×40 pt` master password input (`radius: 8`, `k.c.layer_02` fill, `k.c.border_strong` border, no visible label above), `280 pt` Faience `"Unlock"` primary button (no leading icon), compact `"Touch ID"` + `"Security key"` outline pills (`gap: 8 pt`), single quiet text link `"Lost everything? Use your recovery kit"`.
  4. Compact (`< 640 pt`) / `> 1.25x` text scale: keep scrollable column with `safe` padding, NO `.window_drag()` inside `.scroll(...)`, preserve `>= 44 pt` touch targets and zero overflow at `320×568` and `390×844 @ 2.0x`.
  5. Preserve all contract keys (`lock/root`, `lock/card`, `lock/password`, `lock/unlock-btn`, `lock/biometric-btn`, `lock/passkey-btn`, `lock/recovery-btn`, `lock/ctap-dialog`) and damped shake.
- **Scenes to capture & verify:** `lock-dark`, `lock-light`, `desktop-ctap-prompt` (compare directly against `mock-dark.png` middle-left & `mock-light.png`).

#### Lane UI-2B: Desktop 3-Pane Shell, Sidebar Redesign & Vault List Overhaul
- **Owned files (exclusive):**
  - `crates/basepass-app/src/views/sidebar.rs`
  - `crates/basepass-app/src/views/workspace.rs`
- **Concrete changes:**
  1. **Desktop shell (`workspace.rs`):** Replace `SplitView` + `48 pt Toolbar` with a clean custom desktop shell:
     - Top `38 pt` `titlebar::window_titlebar("workspace/titlebar", format!("BasePass — {}", unlocked.vault_name), cx.titlebar_inset(), None, k)` (with `.window_drag()`, zero toolbar bloat).
     - Below titlebar: 3-column horizontal `row()` (`key("workspace/split")`, `.w_full().grow(1.0).min_h(0.0)`):
       - Column 1 (`key("workspace/sidebar")`): `w(metrics::SIDEBAR_WIDTH)` (`200 pt`), `fill(k.c.bg_base)`, `border_sides([0., 1., 0., 0.], k.c.border_muted)`.
       - Column 2 (`key("workspace/list")`): `w(metrics::LIST_WIDTH)` (`300 pt`) for item lists (or flexible width when a full-width feature view is active? Keep `300 pt` for vault item lists, `360–420 pt` for Watchtower/Sends/Seats lists so Detail/Inspector ALWAYS gets `>= 560–680 pt`!), `fill(k.c.layer_01)` (`--surf`), `border_sides([0., 1., 0., 0.], k.c.border_muted)`.
       - Column 3 (`key("workspace/detail")`): `grow(1.0).min_w(0.0)`, `fill(k.c.layer_01)` (`--surf`), with `titlebar::ambient_glow(320.0, ext)`.
  2. **Sidebar (`sidebar.rs`):** Replace `rune_kit_core::Sidebar` on desktop with bespoke `NavSidebar` (`padding: 14px 10px`, `gap: 2px`, `role("list")`, `focus_group()`, `focus_follows()`):
     - Brand header: `brand::brand_lockup_inline(ext.is_dark, 22.0, ext.brand_wordmark, k)` (`padding: 0 6px 14px`, NO `.window_drag()`).
     - Clean uppercase `.grp` headers (`ext.section_label`, `k.c.text_faint`, `pt(12.0).pb(4.0).px(8.0)`, **zero chevrons, zero header counts**):
       - **VAULTS:** Personal (`NavSection::All`), Favorites (`NavSection::Favorites`), Shared Vaults (`NavSection::SharedVaults`), Trash (`NavSection::Trash`) — or owner-decided vault list (see §6).
       - **KINDS:** Logins, Passkeys, Cards, Notes, SSH keys, API keys, Sends (omitting `0`-count optional kinds or showing concise 6-7 rows, **no leading icons** on desktop rows so left text baseline is 100% razor-aligned!).
       - **SECURITY:** Watchtower (amber count `k.c.warning.fg` when `> 0`), Agent Seats, Audit Trail, Import & Export, Requests, Settings (compact single-column or collapsible "More" group so total height stays `<= 620 pt` with ZERO overflow!).
     - Row styling: `px(8.0).py(5.0).h(28.0).radius(6.0)`, `hover_fill(k.c.layer_02)`, selected `fill(ext.primary_soft)` + `k.c.text_strong` label + `k.c.text_accent` tabular (`ext.ui_tabular`) count.
     - Footer: calm `row().px(8.0).py(8.0).gap(6.0).items_center()` with `7×7` green dot (`k.c.success.icon`) + `"Synced · Private Base · E2EE"` (`11.5 pt`, `k.c.text_faint`), plus a subtle trailing Settings gear icon button (`24×24`, `key("sidebar/settings-btn")`) if Settings is kept compact. Keep `compact_view` `>= 44 pt` rows with zero `⌘` shortcuts for phone/tablet `Drawer`.
  3. **Middle Vault List (`workspace.rs`):**
     - Move `workspace/search` into top of `list/root`: `margin: 12 pt`, `h(34.0)`, `fill(k.c.layer_02)`, `border(1.0, k.c.border_muted)`, `radius(8.0)`, placeholder `format!("Search {}", unlocked.vault_name)`, trailing `⌘K` mono kbd chip. Remove redundant `"All Items [6]"` header + divider!
     - Virtualized rows (`ITEM_ROW_HEIGHT = 56.0`, scaled by `k.text_size`, `virtual_rows_version` including contrast & text scale): `px(6.0)` outer inset, inner `px(12.0).py(9.0).gap(10.0).radius(8.0)`, **no bottom divider**, `item_avatar(..., 30.0, 8.0, k, ext)`, title + faint subtitle, optional right `status_pill::pill(...)` (`passkey` / `reused` / `agent`), selected state `fill(ext.primary_soft)` + `2 pt` Faience left accent bar!
  4. **Toast Overlay (`workspace.rs:132-170`):** Replace full-viewport `w_full().h_full()` wrapper with tight bottom-pinned `.pin(None, None, Some(20.0), None).wheel_passes_below()` so toasts never wrap the entire window.
- **Scenes to capture & verify:** `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k` (compare directly against `mock-dark.png` top & `mock-light.png`).

#### Lane UI-2C: Item Detail, TOTP Well, Generator & Attachments Overhaul
- **Owned files (exclusive):**
  - `crates/basepass-app/src/views/detail.rs`
  - `crates/basepass-app/src/views/totp_well.rs`
  - `crates/basepass-app/src/views/generator.rs`
  - `crates/basepass-app/src/views/attachments.rs`
- **Concrete changes:**
  1. **Detail pane (`detail.rs`):**
     - Background `k.c.layer_01` (`--surf`), padding `22 pt` vertical × `26 pt` horizontal.
     - Header: `item_avatar(..., 44.0, 12.0, k, ext)` + `20 pt / 26 pt Space Grotesk 600` title + `12 pt k.c.text_faint` subtitle (`"{kind} · rev {rev}"`); right-side **`Edit`** (`ButtonVariant::Outline`) + **`Open & fill`** (Faience `ButtonVariant::Contrast` when login has URI, opening URL / copying primary credential) + subtle Star/Generator/Trash icon buttons. Remove heavy header divider.
     - Replace stacked per-field boxes with **3 recessed `field_card` groups** (`fill(k.c.bg_base)` inside `--surf`, `radius(12.0)`, `1 pt` `k.c.border_muted` border, `1 pt` internal hairlines, `92 pt` left label column):
       - **Card 1 (Credentials):** `username` (`copy` micro-btn), `password` (concealed by default; syntax-colored mono when revealed + `field_card::strength_bar` underneath + `show`/`hide` & `copy` micro-btns), `one-time code` (inline `totp_well::inline_row`).
       - **Card 2 (Metadata):** `website` (URI + green `passkey too` pill if item has passkey), `tags` (clean `status_pill` chips), custom fields.
       - **Card 3 (Notes & Attachments):** calm **read-only** selectable wrapped text for notes in inspector mode (move editable `TextArea` exclusively into `editor_body`!), plus clean grouped `attachments` rows.
     - Footer metadata line (`12 pt k.c.text_faint`): revision, created/updated summary, sharing status.
     - Empty state (`detail/empty`): replace Lucide `SHIELD` with `brand::mark_mono(36.0, k.c.icon_faint)`.
  2. **TOTP Well (`totp_well.rs`):**
     - Provide `inline_row(...)` matching mockup: `one-time code` (`92 pt`) \| `482 913` (`24pt JetBrains Mono 500`, tracking `0.06em`) + `26×26` `ProgressCircle` (`Live<f32>`) + `18 s` (`ext.ui_tabular`) \| subtle QR button + `copy` micro-button. Keep `<= 5s` urgency icon + `"Expiring"` text + danger tint and QR modal intact!
  3. **Generator (`generator.rs`):**
     - Match mockup's `New password` card: recessed `k.c.bg_base` preview box (`radius: 10`, `16 pt` syntax-colored mono), Faience slider + `"Length 24 · ~143 bits"`, clean full-width switch rows (`Digits`, `Symbols`, `Avoid look-alikes (0 O 1 l)`, `Passphrase instead`), bottom `Regenerate` + Faience `Use password`. Also expose `pub fn standalone_view(...) -> El` for the mobile `Generator` tab!
  4. **Attachments (`attachments.rs`):**
     - Render attachments inside the same recessed `field_card` grammar (`fill(k.c.bg_base)`, `1 pt` `k.c.border_muted`, hairline rows, compact preview/delete micro-buttons).
- **Scenes to capture & verify:** `views-totp`, `views-generator`, `views-attachments`, `workspace-dark` (item detail side-by-side vs `mock-dark.png`).

#### Lane UI-2D: Secondary Feature Views Polish & A11y Fixes
- **Owned files (exclusive):**
  - `crates/basepass-app/src/views/watchtower.rs`
  - `crates/basepass-app/src/views/sends.rs`
  - `crates/basepass-app/src/views/requests.rs`
  - `crates/basepass-app/src/views/shared_vaults.rs`
  - `crates/basepass-app/src/views/import_export.rs`
  - `crates/basepass-app/src/views/passkeys.rs`
  - `crates/basepass-app/src/views/seats.rs`
  - `crates/basepass-app/src/views/audit.rs`
- **Concrete changes:**
  1. **Surface Harmony across all 8 views:** Elevate both main and inspector canvases from flat `k.c.bg_base` to `k.c.layer_01` (`--surf`), and recess content cards/groups into `k.c.bg_base` (`--bg`) with crisp `1 pt` `k.c.border_muted` borders (`radius: 12.0`), removing noisy `border_gradient` specular rims on inner boxes.
  2. **Watchtower (`watchtower.rs`):** Replace badge-heavy hero card with mockup's **`.wt` metric cards** (`ext.watchtower_metric` `22 pt Space Grotesk 600` red/amber/green counts on left + title + subtitle), concise health indicator, and remove nested `"Open"` button inside clickable `watchtower/finding/{i}` row (fix Violation R14).
  3. **Sends (`sends.rs`):** Redesign inspector & create view to match mockup's `"Send a secret"` card (grouped `field_card` with `item`, `expires`, `opens`, `password` toggle + recessed `--bg` mono link box in `k.c.text_accent` + inline `copy` micro-button + quiet `#` fragment privacy note). Add `.focusable(true).press_on_return().role("button").a11y_selected(selected)` to desktop `sends/row/{id}` (fix Violation R5).
  4. **Requests (`requests.rs`) & Agent Seats (`seats.rs`):** Fix missing `.focusable(true).press_on_return().role("button").a11y_selected(selected)` on desktop `requests/row/{id}` and `seats/row/{id}` (fix Violation R5). Keep BP-48 Cloud Model Disclosure warning & ack gate untouched.
  5. **Import/Export (`import_export.rs`) & Passkeys (`passkeys.rs`):** Remove nested clickable `"Select"` button inside clickable `import-export/format/{slug}` (fix Violation R14); use `item_avatar` + `field_card` + `status_pill` in Passkeys; preserve Bitwarden first-class spotlight, `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`, `PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING`, and PQ `ML-DSA-65` badges.
- **Scenes to capture & verify:** `views-watchtower`, `views-sends`, `views-sends-qr`, `views-requests`, `views-shared-vaults`, `views-import-export`, `views-passkeys`, `workspace-seats`, `workspace-audit`.

#### Lane UI-2E: Settings & About View + Clipboard Toast Hygiene
- **Owned files (exclusive):**
  - `crates/basepass-app/src/views/settings.rs` *(NEW)*
  - `crates/basepass-app/src/desktop/security.rs`
- **Concrete changes:**
  1. Create `crates/basepass-app/src/views/settings.rs` exposing `main_view`, `compact_main_view`, and `inspector_view` (About BasePass) built with `field_card` / `field_row`:
     - **Appearance:** System / Dark / Light segmented control (updates `state.theme_override`).
     - **Security & Auto-Lock:** Auto-lock toggle, idle timeout selector, lock on sleep / screen lock, screen-capture protection toggle with honest Linux `UnsupportedLinux` notice.
     - **Keyboard Shortcuts:** `ShortcutRecorder` rows for Quick Access and Lock Vault.
     - **Local Integrations:** Local X-Wing IPC server status + OpenSSH agent status & socket path.
     - **About BasePass (Inspector / bottom card):** `brand::mark_large(ext.is_dark, 48.0)` + `basepass` wordmark + `"Passwords, sealed end to end."` + version + Private Base PQ crypto summary (`X-Wing`, `ML-DSA-65`, `XChaCha20-Poly1305`).
  2. Update `desktop/security.rs`: keep `desktop/security-dialog` working for `desktop-security` scene / `Cmd+,` shortcut (or route `Cmd+,` to `NavSection::Settings`), and fix `desktop/clipboard-toast-overlay` (`L591-601`) to use tight `.pin(None, Some(20.0), Some(20.0), None).wheel_passes_below()` instead of a full-screen `w_full().h_full()` overlay (fix Violation R6).
- **Scenes to add & verify:** Add `views-settings` (and verify `desktop-security` still passes).

#### Lane UI-2F: Responsive Phone, Tablet & iOS Simulator Mockup Parity
- **Owned files (exclusive):**
  - `crates/basepass-app/src/views/responsive.rs`
  - `crates/basepass-app/src/responsive_state.rs`
  - `crates/basepass-app/src/bin/basepass-ios-sim.rs`
- **Concrete changes:**
  1. **`responsive_state.rs`:** Expand `MobileTab` to the mockup's **5 tabs**: `Vault`, `Generator`, `Sends`, `Watchtower`, `Settings` (with `default_nav` / `for_nav` mapping cleanly; `SharedVaults`, `Requests`, `ImportExport`, `AgentSeats`, `AuditTrail`, `Passkeys` stay accessible via Drawer). Add `mobile_kind_filter: Option<ItemType>` for the phone filter chips (`All | Logins | Passkeys | SSH | Cards`).
  2. **`views/responsive.rs` — Phone Vault (`Compact < 640 pt`):**
     - Clear macOS `cx.titlebar_inset()` when `safe[0] == 0.0` so `responsive/nav-drawer-btn` never collides with macOS traffic lights when a desktop window narrows `< 640 pt` (fix Violation R3).
     - Brand row (`brand::brand_lockup_inline(ext.is_dark, 20.0, ext.brand_wordmark_sm, k)`) + `26 pt Space Grotesk 600` (`ext.phone_title`) vault title (`"Personal"`).
     - Always-visible pill search input (`k.c.layer_02`, `radius: 10`) + horizontal category filter chips (`All` Faience pill, `Logins`, `Passkeys`, `SSH`, `Cards`).
     - Inset grouped `.plist` surface card (`fill(k.c.layer_01)`, `radius(12.0)`, `border(1.0, k.c.border_muted)`) with hairline-separated `SwipeRow` items using `30×30` colored `item_avatar` monograms (retaining `virtual_rows` for 10k items and `>= 44 pt` touch targets!).
     - Compact Detail: use `44×44` `item_avatar` + `field_card` grouped rows (matching desktop visual language) + read-only notes when `!editing`.
     - 5-tab bottom bar (`Vault | Generator | Sends | Watchtower | Settings`) with `>= 44 pt` hit targets and `safe[2]` bottom padding.
  3. **`views/responsive.rs` — Tablet (`Medium 640..1024 pt`):**
     - Clear `cx.titlebar_inset()` in `medium_tablet_shell` topbar (fix Violation R3), use `--surf` list + detail surfaces with `--bg` grouped `field_card`s, remove noisy `Health 100` badge from topbar.
  4. **`bin/basepass-ios-sim.rs`:**
     - Upgrade standalone iOS Simulator app to match `mock-dark.png` iPhone Vault: replace Lucide `SHIELD_CHECK` + `"BasePass · Vault"` with `brand::brand_lockup_inline(..., 20.0)` + `26 pt` `"Personal"` title, add pill search + filter chips (`All | Logins | Passkeys | SSH | Cards`), replace separate cyan-bordered cards with a single grouped `--surf` rounded-12px card with colored `30×30` monogram avatars, and upgrade bottom bar from 4 tabs to 5 tabs (`Vault | Generator | Sends | Watchtower | Settings`).
- **Scenes to capture & verify:** `responsive-phone-list`, `responsive-phone-detail`, `responsive-phone-drawer`, `responsive-tablet-split`, `responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys`, plus new `responsive-phone-generator` and `responsive-phone-settings` (compare `responsive-phone-list` directly against `mock-dark.png` bottom-left!).

#### Lane UI-3: Integrator Glue, Tests & Visual Acceptance Gate
- **Owned files (integrator-only):**
  - `Cargo.toml` (add `"png"` to workspace `rune` features for cross-platform `set_app_icon_choice`)
  - `crates/basepass-app/src/lib.rs` (bind `Cmd/Ctrl+K` alongside `Cmd/Ctrl+F` in `on_key_capture`; add `Cmd/Ctrl+,` -> `NavSection::Settings` / modal)
  - `crates/basepass-app/src/state.rs` (add `NavSection::Generator` + `NavSection::Settings`, update default `sidebar_pane` to `200.0`, add `views-settings` & `responsive-phone-generator` / `responsive-phone-settings` to `SCENES`, update demo vault items/titles if desired)
  - `crates/basepass-app/src/views/mod.rs` (declare `pub mod components;` and `pub mod settings;`)
  - `crates/basepass-app/tests/{app_headless,desktop_headless,views_headless,w4_views_headless,responsive_headless,e2e_desktop_rune,apple_rune_launch}.rs` (update scene count `30 -> 33`, update `detail/notes` edit-mode test step, add geometry & visual regression assertions!)
  - Run `cargo run -p xtask -- tokens` to regenerate CSS/Swift/Kotlin token outputs cleanly from `tokens/basepass.tokens.json`.
- **Mandatory Acceptance Checks (Gate before merge):**
  1. **Zero compile/lint/format errors:**
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --all-targets
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy -p basepass-theme -p basepass-app --all-targets -- -D warnings
     ```
  2. **All headless suites pass (`strict_keys(true)`, 0 overflows, 0 Carnelian, `!animating()`, `poll() == false` at rest):**
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-theme -p basepass-app --features tooling
     ```
  3. **Automated Geometry Assertions (add to `e2e_desktop_rune.rs`):**
     - `workspace-dark` (`1180×740`): `workspace/titlebar` height `== 38.0`; `workspace/sidebar` width `== 200.0`; `workspace/list` width `== 300.0`; `workspace/detail` width `>= 678.0`; `detail/title` width `>= 280.0`; `sidebar-list` height `<= sidebar-scroll` height (zero vertical overflow on default vault!); zero `sidebar-toggle` collision with macOS traffic lights `(14, 12, 60×14)`.
     - `lock-dark` (`1180×740`): `lock/titlebar` height `== 38.0` and marked `.window_drag()`; `lock/card` width `<= 340.0`; P2 `brand/mark-l-dark` icon present at `76×76`.
     - `responsive-phone-list` (`390×844` + `[59,0,34,0]` safe area): 5 bottom tabs (`Vault`, `Generator`, `Sends`, `Watchtower`, `Settings`), filter chips present, `>= 44 pt` touch targets, `0` overflows at `320×568` and `390×844 @ 2.0x`.
  4. **Side-by-Side Pixel Snapshot Gate (`--features tooling`):**
     Capture PNGs for `lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `views-generator`, `views-watchtower`, `views-sends`, `views-settings`, `responsive-phone-list`, `responsive-phone-detail`, `responsive-tablet-split` into `design/ui-review/snaps/` and visually verify parity against `design/ui-review/snaps/mock-dark.png` and `design/ui-review/snaps/mock-light.png`.

---

## 6. Open Questions for the Owner

Only where `design/ui-mock/basepass-ui-mock.html` is genuinely silent:

1. **Sidebar Placement of Secondary Sections (`Folders`, `Tags`, `Requests`, `Import & Export`, `Agent Seats`, `Audit Trail`, `Settings`):**
   The approved mockup shows 3 crisp sections (`VAULTS`: Personal, Family, BaseDatum ops; `KINDS`: Logins, Passkeys, Cards, Notes, SSH keys, Sends; `SECURITY`: Watchtower) totaling 10 rows so the entire sidebar fits cleanly without scrolling. Where should BasePass's additional implemented desktop features live?
   - *Recommendation:* Keep the 3 mockup sections crisp at top (`VAULTS`, `KINDS`, `SECURITY` adding `Agent seats` and `Audit trail` under `SECURITY`), move `Import & Export` and `Requests` into a compact `Settings` / `Sharing` entry (or keep `Requests` right below `Sends`), hide `Folders` and `Tags` sections when empty or render them as quiet filter chips, and put a subtle `Settings` gear icon in the sidebar footer beside `"Synced · Private Base · E2EE"`.
2. **Multi-Vault Switcher vs Single Local Vault in Sidebar `VAULTS` Group:**
   The mockup lists multiple vaults (`Personal 214`, `Family 38`, `BaseDatum ops 91`), whereas `ZeroizingVaultState` currently loads one personal vault plus `SharedVaults` in `w4_views`. Should the `VAULTS` group display `[Personal (All Items), Favorites, ...Shared Vaults, Trash]` directly at the top of the sidebar so shared vaults appear naturally like `Family` and `BaseDatum ops` in the mockup?
3. **`Open & fill` Primary Action Behavior on Desktop (`detail.rs`):**
   The mockup places a solid Faience **`Open & fill`** primary button in the top-right of Login item details. On desktop (where browser autofill runs via the MV3 extension over X-Wing IPC), should **`Open & fill`** open the item's primary `https://` URI in the user's default browser AND copy the password to the auto-clearing concealed clipboard (with a toast), or just open the URL?
4. **Lock Screen PQ Crypto Badge (`lock/pq-badge`):**
   The approved mockup lock screen is minimal (no `"PQ X-Wing + ML-DSA-65"` badge under `"Unlock BasePass"` — just the account/vault line). May we remove the `"PQ X-Wing + ML-DSA-65"` badge from the lock screen (moving the PQ architecture summary to Settings → About BasePass) and update the corresponding `responsive_headless.rs` test assertion, or do you want a subtle PQ indicator kept on the lock screen?
5. **Default Theme & Manual Override Placement:**
   Should the app default to following the OS appearance (`System`), with a `System / Dark / Light` segmented switch inside `Settings → Appearance` (and optionally a `Vault → Appearance` menu item on desktop), or default to Dark mode on first launch?
