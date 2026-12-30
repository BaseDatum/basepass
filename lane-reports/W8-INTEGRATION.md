<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 8 — UI Remediation Integration & Gate Report (`W8-INTEGRATION`)

- **Role:** Wave 8 Integrator (`UI-3`)
- **Base Commit (`main`):** `7da8970` (`docs(contracts): add frozen Wave 8 UI remediation contract, UI review and owner rulings`)
- **Pinned Dependencies (unchanged single exact revs):**
  - `BaseDatum/privatebase` @ `9ad18789e12e7ff8739926d3b8c96e4a4879fa7e`
  - `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Authority Order Applied:** `lane-reports/UI-REVIEW-RULINGS.md` > `docs/contracts/wave-8.md` > `lane-reports/UI-REVIEW.md` & `lane-reports/W8-SEAM-REVIEW.md` > `design/ui-mock/basepass-ui-mock.html` & `assets/brand/`

---

## 1. Rune Guidance & Systems-Rust Rules Applied

Verified against the `rune` skill, `/Users/sky/Develop/misc/rune/REACT.md`, `/Users/sky/Develop/misc/rune/docs/memory.md`, `/Users/sky/Develop/misc/rune/docs/rust-best-practices.md`, and `/Users/sky/Develop/misc/rune/crates/rune/README.md`:

- **Pure view & zero work at rest:** `AppSpec::poll` strictly returns `false` at rest (`!rt.animating()`, `0` animating frames across all 13 headless `--snap` captures).
- **Strict key hygiene:** Every scene and headless test runs under `RUNE_STRICT_KEYS=1` (`App::strict_keys(true)`) with zero duplicate sibling key warnings.
- **Window chrome & `.window_drag()` discipline:** Dedicated `38 pt` drag strips (`sidebar/titlebar-drag`, `list/titlebar-drag`, `detail/titlebar-drag`, `lock/titlebar-drag`, `settings/titlebar-drag`) clear `cx.titlebar_inset()`, with zero `.window_drag()` on interactive buttons, inputs, or scroll containers.
- **Key routing (13-step order):** Capture-phase shortcuts (`Cmd/Ctrl+L` lock, `Cmd/Ctrl+,` Settings, `Cmd/Ctrl+F`/`Cmd/Ctrl+K` search focus, `Cmd/Ctrl+G` Generator) run in `App::on_key_capture` before focused `TextEdit` consumption.
- **Multi-color SVG icons & PNG app icon:** Enabled `"svg"` and `"png"` features on workspace `rune` so `Icon::svg` multi-color P2 Diamond Ring marks render via pure-Rust `rune-svg` in full Faience/Bone & Deep-Faience/Ink palettes and `rune::set_app_icon_choice(AppIcon::Image(...))` works across macOS, Linux, and Windows.
- **Systems-Rust & security hygiene:** `#![forbid(unsafe_code)]` preserved across all pure-Rust crates; `as_chunks` / `as_chunks_mut` used in `tray.rs`; `tx.open_url_redacted(&url)` used in `open_and_fill_selected` so login URLs are never leaked in OS failure logs; secrets remain wrapped in `SecretString` / `ZeroizingVaultState`.

---

## 2. Blockers & Additional Defects Fixed

### 2.1 All 8 Seam Review Blockers (`W8-SEAM-REVIEW.md`)

| ID | Description | Resolution |
| :--- | :--- | :--- |
| **B1** | `k.increased_contrast` field error (15 sites across 8 `UI-2D` views) | Replaced with `k.is_increased_contrast()` across `audit.rs`, `import_export.rs`, `passkeys.rs`, `requests.rs`, `seats.rs`, `sends.rs`, `shared_vaults.rs`, and `watchtower.rs`. |
| **B2** | `El::clip()` compile error in `basepass-ios-sim.rs` | Replaced `.clip()` with `.clip_rounded(12.0)` at `crates/basepass-app/src/bin/basepass-ios-sim.rs:611`. |
| **B3** | Duplicate `38 pt` drag strip in `Settings -> Import & Export` | Switched `crates/basepass-app/src/views/settings.rs:783` from `import_export::main_view` to `import_export::embedded_view`. |
| **B4** | Double build & double overlay mount for Compact Generator/Settings | Simplified `crates/basepass-app/src/views/responsive.rs` (`compact_phone_shell`) to mount `main_pane` directly instead of re-invoking `generator::compact_main_view` / `settings::compact_main_view`. |
| **B5** | Blank Export Vault detail pane on phones (`Settings -> Import & Export`) | Updated `crates/basepass-app/src/views/workspace.rs` so `NavSection::Settings` routes `detail_el` to `import_export::inspector_view` when `state.settings_section() == SettingsSection::ImportExport`. |
| **B6** | Squeezed `210..320 pt` Generator/Settings split on Medium tablets | Updated `crates/basepass-app/src/views/responsive.rs` (`medium_tablet_shell`) to render `Generator` and non-`ImportExport` `Settings` full-width (`grow(1.0)`), keeping the 2-pane split for `SettingsSection::ImportExport`. |
| **B7** | `Cmd/Ctrl+,` & native menu opened legacy Security modal instead of Settings | Updated `crates/basepass-app/src/desktop/mod.rs` and `crates/basepass-app/src/desktop/shortcuts.rs` (`"Settings..."`) to close any open modal and navigate to `NavSection::Settings`. |
| **B8** | Bottom-right toast overlap on `Open & fill` | Offset `workspace/toast` upward (`bottom: 92.0 pt`) in `crates/basepass-app/src/views/workspace.rs` whenever `state.desktop.clipboard_countdown.is_some()`. |

### 2.2 Additional Compile, Lint & Visual QA Fixes Discovered During Gate

1. **Private `Kit::touch_floor` compile errors (`ctap_prompt.rs`, `lock_screen.rs`):** `rune_kit_core::Kit::touch_floor` is `pub(crate)`; replaced with explicit `k.touch_controls()` floor checks using `basepass_theme::metrics::TOUCH_TARGET_MIN`.
2. **`views/mod.rs` signature alignment:** Passed `cx.titlebar_inset()` into `lock_screen::view(...)` and exported `pub mod components;` and `pub mod settings;`.
3. **Missing `"svg"` feature on workspace `rune` (`Cargo.toml`) — Critical Light-Mode Logo Fix:** Without `"svg"`, `rune-text-raster` fell back to monochrome white alpha masks, rendering `mark-L-light.svg` / `mark-XS-light.svg` nearly invisible white-on-beige and flattening dark-mode Faience rings. Enabling `"svg"` restored full multi-color P2 Diamond Ring rendering in both dark and light modes.
4. **Two-tone `BasePass` wordmark (`crates/basepass-theme/src/brand.rs`):** Upgraded `wordmark` / `wordmark_sm` to render `"Base"` (`k.c.text_strong`) + `"Pass"` (`k.c.text_accent`) via `rune::rich` + `Span`, matching the mockup.
5. **Phone Settings tab clipping (`crates/basepass-app/src/views/settings.rs`):** Added compact phone tab labels (`["Theme", "Security", "Import", "About"]`) with fluid width so all 4 tabs fit cleanly at `390 pt` without clipping `"About"`.
6. **Phone Generator initial state (`responsive_state.rs`, `views/generator.rs`):** Seeded deterministic preview in `scene_responsive_phone_generator` and replaced the misleading red `"Very Weak"` empty-state badge with a neutral `"Ready"` pill.
7. **Tablet duplicate search bar (`crates/basepass-app/src/views/workspace.rs`):** Passed `is_expanded` into `item_list_view` so Medium tablet viewports omit the redundant 38 pt drag strip and duplicate `workspace/search` input already hosted in `responsive/tablet-topbar`.
8. **Watchtower above-the-fold findings (`crates/basepass-app/src/views/watchtower.rs`, `sends.rs`):** Replaced the double-nested HIBP `Callout` inside `FieldCard` with a compact privacy row (preserving `"Add-Padding: true"` and `"watchtower/hibp-privacy-callout"` above the fold), tightened hero/metric padding so top findings appear immediately above the fold, and wrapped subtitles in Watchtower and Sends.
9. **Desktop sidebar vertical fit & footer sync text (`crates/basepass-app/src/views/sidebar.rs`):** Tightened desktop row height (`24 pt`) and section header padding so `VAULTS`, `KINDS`, `SECURITY`, `FOLDERS`, and `TAGS` fit cleanly without clipping an orphaned `FOLDERS` header, and wrapped `"Synced · Private Base · E2EE"` cleanly onto 2 lines beside the Settings gear and Lock icon buttons.
10. **Clippy `-D warnings` cleanups:** Updated `tray.rs` to `as_chunks` / `as_chunks_mut`, `responsive_state.rs` test struct literal init, and `workspace.rs` `Box::default()`.

---

## 3. UI-3 Checklist Completion

- [x] **Step 1 (`Cargo.toml`):** Added `"png"` and `"svg"` to `[workspace.dependencies] rune.features` (single pinned `rev`).
- [x] **Step 2 (B1–B8):** All 8 blockers fixed and verified.
- [x] **Step 3 (`crates/basepass-app/src/views/mod.rs`):** Exported `pub mod components;` and `pub mod settings;`; passed `cx.titlebar_inset()` to `lock_screen::view`.
- [x] **Step 4 (`crates/basepass-app/src/state.rs`):** Implemented `ThemePreference` (`System` default, `Dark`, `Light` preserving OS Increased Contrast), `SettingsSection`, `NavSection::{SharedVault(String), Generator, Settings}` (removed `Copy`, updated borrow sites & filtering), `AppState::open_and_fill_selected` (validates `https://`, calls `tx.open_url_redacted`, copies password with auto-clearing concealed clipboard countdown & toast), `SIDEBAR_W` (`200 pt`) default, demo shared vaults (`Family`, `BaseDatum ops`), and 34 registered `SCENES`.
- [x] **Step 5 (`crates/basepass-app/src/lib.rs`):** Re-exported `SettingsSection` & `ThemePreference`; bound `Cmd/Ctrl+K` alongside `Cmd/Ctrl+F` to focus `"workspace/search"`, `Cmd/Ctrl+G` to `NavSection::Generator`, and `Cmd/Ctrl+,` to `NavSection::Settings`.
- [x] **Step 6 (`cargo xtask tokens`):** Regenerated multi-target token outputs (`extension/tokens/basepass.css`, `web/tokens/basepass.css`, `platforms/apple/BasePassTokens/BasePassTokens.swift`, `platforms/android/tokens/BasePassTokens.kt`, `crates/basepass-theme/src/icons.rs`) and verified `cargo xtask tokens --check` passes (`ok: 5 generated token/icon files match canonical sources and pass WCAG/APCA contrast checks`).
- [x] **Step 7 (Tests & Wave 8 Gate):** Updated `app_headless.rs`, `desktop_headless.rs`, `responsive_headless.rs`, `w4_views_headless.rs`, and `e2e_desktop_rune.rs` (34 scenes), and added `crates/basepass-app/tests/wave8_visual_gate.rs` (7 tests covering desktop 3-pane geometry, lock screen geometry, `Open & fill` URL/clipboard/non-overlapping toast, `Cmd/Ctrl+,` & Settings 4 tabs + theme switching + no duplicate drag strip, `Cmd/Ctrl+K` & `Cmd/Ctrl+G`, phone safe areas/tabs/Settings Export Vault push, and tablet split + full-width Generator/Settings).

---

## 4. Verification Gate Results

All commands executed sequentially with `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`:

| Check | Result | Counts / Notes |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | **PASS** | 0 diffs |
| `cargo check --workspace --all-targets` | **PASS** | 0 errors |
| `cargo check -p basepass-app --features ios-sim --bin basepass-ios-sim` | **PASS** | 0 errors |
| `cargo clippy -p basepass-theme -p basepass-app --all-targets -- -D warnings` | **PASS** | 0 warnings / 0 errors |
| `cargo xtask tokens --check` | **PASS** | 5 generated files up to date & WCAG/APCA contrast verified |
| `RUNE_STRICT_KEYS=1 cargo test --workspace < /dev/null` | **PASS** | **567 passed, 0 failed, 0 ignored** (97 suites) |
| `RUNE_STRICT_KEYS=1 cargo test -p basepass-theme -p basepass-app < /dev/null` *(post visual fixes)* | **PASS** | **94 passed, 0 failed, 0 ignored** (16 suites) |
| `RUNE_STRICT_KEYS=1 cargo test -p basepass-app --features tooling --test apple_rune_launch < /dev/null` | **PASS** | **5 passed, 0 failed, 0 ignored** (live macOS binary `--list-scenes` + `--tree` checks) |

---

## 5. Headless Visual Snaps (`lane-reports/w8-snaps/`)

All 13 snapshots were captured via `RUNE_STRICT_KEYS=1 target/debug/basepass-app --scene <scene> --size <WxH> --scale 2 --settle --snap <path>` (0 animating frames at rest, 0 key warnings) and visually audited against `design/ui-review/snaps/mock-dark.png`, `design/ui-review/snaps/mock-light.png`, and `lane-reports/UI-REVIEW-RULINGS.md`:

| Snapshot Path | Viewport | Verdict |
| :--- | :---: | :---: |
| `lane-reports/w8-snaps/workspace-dark.png` | `1180×740 @ 2x` | **PASS** (`200 / 300 / 680 pt`, multi-color P2 mark, two-tone `BasePass`, VAULTS/KINDS/SECURITY, FOLDERS/TAGS chips, 2-line sync footer + Settings gear + Lock, 44 pt detail avatar, `Open & fill`, TOTP well, read-only notes) |
| `lane-reports/w8-snaps/workspace-light.png` | `1180×740 @ 2x` | **PASS** (high-contrast deep Faience + Ink P2 mark, warm parchment hierarchy) |
| `lane-reports/w8-snaps/lock-dark.png` | `1180×740 @ 2x` | **PASS** (38 pt top drag strip, 56 pt multi-color P2 mark, radial glow, centered hero, subtle `X-Wing + ML-DSA-65` badge) |
| `lane-reports/w8-snaps/lock-light.png` | `1180×740 @ 2x` | **PASS** (high-contrast deep Faience + Ink P2 mark, crisp light controls) |
| `lane-reports/w8-snaps/workspace-settings.png` | `1180×740 @ 2x` | **PASS** (4 tabs, `Appearance` `System / Dark / Light` segmented control, live OS display indicators) |
| `lane-reports/w8-snaps/workspace-generator.png` | `1180×740 @ 2x` | **PASS** (`.gen` syntax-colored preview well, strength meter, slider, 5 toggles) |
| `lane-reports/w8-snaps/views-watchtower.png` | `1180×740 @ 2x` | **PASS** (untruncated subtitle, `.wt` summary rows, filter chips, compact HIBP `Add-Padding: true` card, top findings visible above the fold) |
| `lane-reports/w8-snaps/views-sends.png` | `1180×740 @ 2x` | **PASS** (untruncated subtitle, status pills, inspector card) |
| `lane-reports/w8-snaps/phone-list.png` | `390×844 @ 2x` | **PASS** (two-tone P2 lockup, `Personal` title, filter chips, monogram rows, 4-tab bar `Vault | Generator | Sends | Settings`) |
| `lane-reports/w8-snaps/phone-detail.png` | `390×844 @ 2x` | **PASS** (Back bar, 44 pt avatar, recessed `FieldCard`s, TOTP well, read-only notes) |
| `lane-reports/w8-snaps/phone-generator.png` | `390×844 @ 2x` | **PASS** (seeded syntax-colored secret, `Very Strong` + `~129 bits`, high-contrast `Copy` CTA) |
| `lane-reports/w8-snaps/phone-settings.png` | `390×844 @ 2x` | **PASS** (all 4 tabs `Theme | Security | Import | About` cleanly visible, zero clipping) |
| `lane-reports/w8-snaps/tablet-split.png` | `820×1180 @ 2x` | **PASS** (single `Search vault...` bar, full-width detail title, clean 2-pane split) |

---

## 6. Post-Quantum Cryptography & Boundary Attestation

- Zero modifications to `basepass-crypto`, `basepass-core`, `basepass-store`, `basepass-ipc`, `basepass-agent`, `basepass-mcp`, `basepass-cli`, `basepass-platform`, `basepass-ffi`, `basepass-wasm`, or `../privatebase`.
- X-Wing (`X25519 + ML-KEM-768`), `ML-DSA-65`, Argon2id, SQLCipher, `ZeroizingVaultState` lock zeroization, concealed auto-clearing clipboard, and server-free Private Base client boundaries remain 100% intact.

---

## 7. Open / Follow-Up Notes

1. **Pre-existing intermittent CRDT sync test race (`basepass-store`):** During the initial full workspace test run, `basepass-store/tests/e2e_desktop_vault.rs::e2e_two_device_crdt_sync_and_losing_password_history_retention` failed once at line 508 (`Schema("corrupted or unsupported sealed payload encoding")`) because its `wait_until` predicate at line 483 checks `SELECT id FROM vault_items WHERE id = ?1` before column-level CRDT sync finishes replicating `payload_sealed`, and then immediately calls `stop_sync()`. It passed cleanly both in isolation (4.81s) and on the full workspace re-run (`567/567`). Because `crates/basepass-store/` is outside Wave 8 UI remediation scope, it was left untouched and is noted here for a future store-test hardening commit (`SELECT id FROM vault_items WHERE id = ?1 AND length(payload_sealed) > 0`).
2. **Non-interactive CLI test (`basepass-cli`):** `cli_wave4::bp_import_preview_before_write_bitwarden_account_restricted_and_export_roundtrips` tests non-interactive fail-closed confirmation behavior (`prompt_confirm`), which requires non-TTY stdin (`< /dev/null`) when invoked from a PTY-backed harness.
3. **Desktop-hosted Medium tablet topbar inset:** In `tablet-split.png`, the leading `~74 pt` padding left of the `Vaults` button is intentional macOS `cx.titlebar_inset()` clearance so macOS traffic lights never collide with `responsive/nav-drawer-btn` when a desktop window is narrowed into `640..1024 pt`.
