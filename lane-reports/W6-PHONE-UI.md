<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Lane Report — `W6-PHONE-UI` (Seam W6-S6)

- **Lane:** `W6-PHONE-UI` (Compact Phone Layouts `< 640 pt`, Tablet Polish & Accessibility Pass)
- **Contract:** `docs/contracts/wave-6.md` (Seam W6-S6, Section 9)
- **Base Commit:** `adba072` (`main`)
- **Rune Pin Verified Against:** `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a` (read locally from `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a`)
- **Build Mode:** No-compile writer lane (zero `cargo`/`rustc`/mutating `git` commands run; statically audited against local pinned Rune & workspace sources)

---

## 1. Summary & Owned Files Written

Implemented Compact (`< 640 pt`) phone layouts, `MobilePane::Detail` inspector reachability, touch-friendly Drawer navigation, Medium (`640..1024 pt`) tablet detail header polish, `320x568` phone floor overflow fixes, WCAG 2.1 AA / `2.0x` system text scale accessibility pass, 4 new deterministic headless phone scenes, and expanded headless Rune regression tests across exclusively owned files:

1. `crates/basepass-app/src/responsive_state.rs` — Added `PHONE_FLOOR_VIEWPORT_SIZE` (`320x568`) and 4 new Wave 6 compact phone scenes (`responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys`) to `RESPONSIVE_SCENES` (preserving the 4 existing Wave 4 scenes at indices `0..4`).
2. `crates/basepass-app/src/views/workspace.rs` — Routed `LayoutClass::Compact` and `LayoutClass::Medium` to `sidebar::compact_view` and the 8 new compact feature view entrypoints while preserving `LayoutClass::Expanded` desktop 3-pane `SplitView` byte-for-byte; avoided double-mounting desktop `detail::view` overlays on Compact/Medium item-list views; added `LiveRegion::Polite` and overflow clamping to `workspace/toast` and `list/empty`.
3. `crates/basepass-app/src/views/responsive.rs` — Made `phone_detail_topbar` context-aware (omitting item-specific `responsive/actions-btn` and `mount_item_actions_sheet` on non-list feature inspectors), added `tablet_detail_view` (`W4-INTEGRATION §7 #26`) giving `detail/title` full pane width (`.min_w(0.0).grow(1.0)`) with wrapped compact trailing action controls, scaled compact virtual item row height cleanly with `k.text_size(52.0).max(MOBILE_TOUCH_TARGET_PT)` for `2.0x` system text scale, added `Tx::announce(..., LiveRegion::Polite)` on pane/tab/drawer/sheet/reveal transitions, added `.flex_wrap()` + `.truncate().max_w_full()` guards on badges/tags/headers, and added shared `pub(crate)` compact helpers (`compact_inspector_button`, `compact_button`, `compact_icon_button`, `compact_switch_row`).
4. `crates/basepass-app/src/views/sidebar.rs` — Added `pub fn compact_view(unlocked: &ZeroizingVaultState, k: &Kit) -> El` (`W4-INTEGRATION §7 #25`) omitting desktop `.show_shortcut()` (`⌘L`) hints, enforcing `k.text_size(28.0).max(MOBILE_TOUCH_TARGET_PT)` (`>= 44 pt`) row height on all nav/folder/tag rows and `sidebar/lock-btn`, and announcing nav switches via `Tx::announce(..., LiveRegion::Polite)`. Preserved `sidebar::view` with `.show_shortcut()` for desktop.
5. `crates/basepass-app/src/views/lock_screen.rs` — Fixed `lock/vault-meta` (`W4-APP-RESPONSIVE §8.2`) with `.w_full().min_w(0.0).flex_wrap()` + `.truncate().shrink().max_w_full()` on vault name and `.truncate()` on `lock/pq-badge`; stacked `lock/alt-triggers` and `lock/footer-actions` vertically and made `lock/root` scrollable with safe-area padding on Compact / `> 1.25x` text scale so `320x568` and `390x844 @ 2.0x` render with 0 horizontal or vertical overflow; added `>= 44 pt` touch targets and label truncation safety.
6. `crates/basepass-app/src/views/audit.rs` — Added `pub fn compact_view(...) -> El` replacing the 4-column desktop `Table` with a vertical scrollable card list (`>= 44 pt` touch cards, WCAG 1.4.1 icon+text `Agent`/`Device` and action badges, card tap + `"responsive/open-inspector-btn"` pushing `MobilePane::Detail`), and made `inspector_view` scrollable with wrapped `LiveRegion::Polite` summary badges.
7. `crates/basepass-app/src/views/watchtower.rs` — Added `pub fn compact_main_view(...) -> El` with stacked header actions, `"responsive/open-inspector-btn"`, `LiveRegion::Polite` compact hero score card, `>= 44 pt` filter chips with `a11y_selected`, wrapped HIBP `compact_switch_row`, and `>= 44 pt` finding cards pushing `MobilePane::Detail`; hardened `inspector_view` badges/buttons for `320 pt` and `2.0x` scale.
8. `crates/basepass-app/src/views/shared_vaults.rs` — Added `pub fn compact_main_view(...) -> El` with stacked header actions, `"responsive/open-inspector-btn"`, `>= 44 pt` vault cards pushing `MobilePane::Detail`, and wrapped RBAC member cards; hardened `inspector_view` header rows/badges/buttons for narrow viewports and `2.0x` scale.
9. `crates/basepass-app/src/views/import_export.rs` — Added `pub fn compact_main_view(...) -> El` exposing `"Export Vault"` (`key: "responsive/open-inspector-btn"`) to reach `SEC-10` Export Vault (`inspector_view`) on phones, plus compact `ChooseFormat`, `Configure`, `Preview`, and `Complete` wizard steps with `compact_switch_row` and `>= 44 pt` buttons; hardened `inspector_view` export cards (WCAG 1.4.1 icon+text badges, `a11y_selected`, `>= 44 pt`) and export CTA button for `320 pt` / `2.0x` scale.
10. `crates/basepass-app/src/views/passkeys.rs` — Added `pub fn compact_main_view(...) -> El` with full-width filter input, wrapped `compact_switch_row` ML-DSA toggle, `LiveRegion::Polite` summary badges, `"responsive/open-inspector-btn"`, and `>= 44 pt` PQ (`ML-DSA-65`/`ML-DSA-44`) & Classical passkey cards pushing `MobilePane::Detail`; hardened `inspector_view` key-value rows (`meta_kv_row`), badges, and jump button.
11. `crates/basepass-app/src/views/sends.rs` — Added `pub fn compact_main_view(...) -> El` with stacked header actions, `"responsive/open-inspector-btn"`, and `>= 44 pt` Send cards pushing `MobilePane::Detail`; hardened `inspector_view` created-link card, metadata rows, badges, and revoke CTA.
12. `crates/basepass-app/src/views/requests.rs` — Added `pub fn compact_main_view(...) -> El` with stacked header actions, `"responsive/open-inspector-btn"` (`"Inbox"`), and `>= 44 pt` Request cards pushing `MobilePane::Detail`; hardened `inspector_view` and `submission_card` rows/buttons/badges.
13. `crates/basepass-app/src/views/seats.rs` — Added `pub fn compact_main_view(...) -> El` with stacked header actions, `"responsive/open-inspector-btn"`, `>= 44 pt` seat cards pushing `MobilePane::Detail`, and stacked pending proposal cards; added WCAG 1.4.1 icon+text pairing on `status_badge`, `cap`, and `model-loc` badges in `inspector_view`.
14. `crates/basepass-app/tests/responsive_headless.rs` — Preserved all existing Wave 4 assertions and expanded coverage to all 8 `RESPONSIVE_SCENES`, all 8 non-list `NavSection`s at `390x844` (safe area `[47.0, 0.0, 34.0, 0.0]`) and `320x568` (including inspector push, `SEC-10` Export Vault reachability, non-item `actions-btn` omission, and back pop), `lock_screen` at `320x568`, `sidebar::compact_view` Drawer (`0` `⌘L` glyphs & `>= 44 pt` rows), tablet `detail/title` width (`>= 250 pt`), and `2.0x` system text scale reflow across 6 phone/lock surfaces.
15. `lane-reports/W6-PHONE-UI.md` — This lane report.

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen desktop signatures from Waves 2–4 remain 100% preserved, and every new Wave 6 Seam W6-S6 signature matches `docs/contracts/wave-6.md §6.6.1` verbatim:

```rust
pub fn sidebar::compact_view(unlocked: &ZeroizingVaultState, k: &Kit) -> El;
pub fn audit::compact_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
pub fn watchtower::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
pub fn shared_vaults::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
pub fn import_export::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
pub fn passkeys::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
pub fn sends::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
pub fn requests::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
pub fn seats::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
```

- **Frozen named scenes (`RESPONSIVE_SCENES` in `responsive_state.rs`):** Preserves the 4 Wave 4 scenes at indices `0..4` and appends the 4 exact Wave 6 scene names (`responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys`) with corresponding `pub fn scene_responsive_phone_*` functions.
- **Frozen widget keys & behaviors:**
  - Every non-list compact view renders `"responsive/open-inspector-btn"` (`>= 44 pt`), calling `s.responsive.open_detail()` + `tx.announce("Opened <section> details", LiveRegion::Polite)`.
  - `responsive::phone_detail_topbar` omits `"responsive/actions-btn"` and `mount_item_actions_sheet` whenever `!is_item_list_nav(unlocked.nav)`.
  - `audit::compact_view` replaces `"audit/table"` with vertical scrollable cards (`"audit/list"`).
  - `#![forbid(unsafe_code)]` preserved across `basepass-app` and `tests/responsive_headless.rs`; zero `.unwrap()`/`.expect()` outside tests; zero `todo!()`/`unimplemented!()`; zero raw hex colors; zero Unicode UI emojis; zero `orchidb` references.
- **Contract deviations:** None.

---

## 3. Dependency Asks (for Integrator)

**Zero new Cargo dependencies required for `W6-PHONE-UI`.** All changes use already-pinned `rune`, `rune-kit-core` (`9f5126a`), and `basepass-theme`.

---

## 4. Glue / Non-Owned File Requests (for Integrator)

Per Contract §1.7 and §5, `crates/basepass-app/src/state.rs` (and `crates/basepass-app/tests/e2e_desktop_rune.rs`) are not owned by `W6-PHONE-UI`. Please apply these two exact glue updates during integration:

### 4.1 `crates/basepass-app/src/state.rs` — Append 4 New Wave 6 Scenes to `SCENES` (26 -> 30 total)

Around `crates/basepass-app/src/state.rs:2009-2076`:

```rust
/// Registered named scenes for `AppSpec::scenes` (8 Wave 2 + 6 `W3-VIEWS` + 4 `W3-DESKTOP` + 4 `W4-VIEWS` + 4 `W4-RESPONSIVE` + 4 `W6-PHONE-UI` = 30).
pub const SCENES: &[SceneEntry] = &[
    // ... existing 26 scenes unchanged ...
    (
        "responsive-tablet-split",
        crate::responsive_state::scene_responsive_tablet_split,
    ),
    (
        "responsive-phone-watchtower",
        crate::responsive_state::scene_responsive_phone_watchtower,
    ),
    (
        "responsive-phone-import-export",
        crate::responsive_state::scene_responsive_phone_import_export,
    ),
    (
        "responsive-phone-audit",
        crate::responsive_state::scene_responsive_phone_audit,
    ),
    (
        "responsive-phone-passkeys",
        crate::responsive_state::scene_responsive_phone_passkeys,
    ),
];
```

### 4.2 `crates/basepass-app/tests/e2e_desktop_rune.rs` — Update `SCENES` Count Assertion (26 -> 30)

`crates/basepass-app/tests/e2e_desktop_rune.rs:186-195` currently asserts `assert_eq!(actual_names.len(), 26, ...)` and exact equality against a 26-element `expected_scene_names` array. Once `state.rs::SCENES` has the 4 new scenes appended, append those 4 scene names to `expected_scene_names` and update `26` -> `30` (note line 198 `scene_name.starts_with("responsive-phone-")` already assigns `PHONE_VIEWPORT_SIZE` automatically!).

---

## 5. APIs & Tool Versions Verified vs Assumed

| API / Symbol | Status | Verification Source |
|---|---|---|
| `El::live_region(LiveRegion::Polite)` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-el/src/el/a11y/properties.rs:225` |
| `El::a11y_selected(bool)` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-el/src/el/a11y/proxy.rs:58` |
| `Tx::announce(impl Into<String>, LiveRegion)` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-el/src/el/tx/window.rs:323` |
| `Runtime::set_system_text_scale(f32)` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-runtime/src/runtime/api/settings.rs:439` |
| `SidebarRow::height(f32)` & `on_select` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-kit-core/src/shell/sidebar.rs:475,485` |
| `Button::label_with` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-kit-core/src/controls/actions.rs:357` |
| `Badge::truncate` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-kit-core/src/containers/badge.rs:181` |
| `Switch::hide_label` & `Switch::on_toggle_tx` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-kit-core/src/controls/switch.rs:50,102` |
| `Callout::role(&'static str)` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-kit-core/src/containers/callout.rs:245` |
| `Kit::text_scale()` & `Kit::text_size(f32)` | **Verified** | `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/crates/rune-kit-core/src/tokens/text_scale.rs:65,209` |
| `scene_views_{watchtower,shared_vaults,import_export,passkeys,sends,requests}`, `scene_workspace_{audit,seats}` | **Verified** | `crates/basepass-app/src/{w4_views_state,views_state,state}.rs` |
| Runtime layout overflow & pixel rendering at `390x844`, `320x568`, `820x1180`, and `2.0x` text scale | **Pending Integrator Execution** | Writer lane cannot run `cargo test` or `--snap` per Contract §1.1 |

---

## 6. Tests & Harnesses Written

All tests live in `crates/basepass-app/tests/responsive_headless.rs` (`#![forbid(unsafe_code)]`, runs on Machine `333` Integrator Gate and Linux/macOS/Windows CI via `cargo test -p basepass-app --test responsive_headless`):

1. `all_responsive_scenes_render_cleanly_at_target_and_desktop_sizes` *(expanded from 4 -> 8 scenes)* — Renders all 8 `RESPONSIVE_SCENES` at target size (`390x844` / `820x1180`) and `1180x740` across Dark, Light, Dark Contrast, and Light Contrast (64 matrix cases), asserting 0 overflows, 0 key warnings, and `!rt.animating()` at rest.
2. `phone_stack_navigation_touch_targets_and_safe_area_insets` *(preserved Wave 4)* — 44 pt touch targets, safe area `[59, 0, 34, 0]`, list -> detail push, concealed password default, reveal, actions sheet + Escape, Back pop, bottom tab switch.
3. `phone_navigation_drawer_open_close_and_escape_dismissal` *(preserved Wave 4)*.
4. `phone_swipe_row_actions_copy_favorite_and_trash` *(preserved Wave 4)*.
5. `tablet_medium_split_and_drawer_behavior` *(preserved Wave 4)* — `820x1180` and `640x960` floor.
6. `lock_screen_adapts_width_on_phone_and_lock_resets_responsive_state` *(preserved Wave 4)*.
7. `responsive_phone_10k_vault_bounds_mounted_rows_and_idles_at_zero_cpu` *(preserved Wave 4)*.
8. `compact_phone_all_eight_feature_views_reach_inspector_at_390_and_320` *(new Wave 6)* — Verifies all 8 non-list `NavSection`s (`Watchtower`, `SharedVaults`, `ImportExport`, `Passkeys`, `Sends`, `Requests`, `AgentSeats`, `AuditTrail`) at `390x844` (safe area `[47, 0, 34, 0]`) and `320x568`: 0 overflows, 0 key warnings, `audit/table` replaced by `audit/list`, `>= 44 pt` `"responsive/open-inspector-btn"`, push to `MobilePane::Detail` renders section inspector (including `SEC-10` Export Vault controls on `ImportExport`), context-aware topbar omits `"responsive/actions-btn"`, and Back pops to `MobilePane::List`.
9. `lock_screen_at_320_phone_floor_has_zero_vault_meta_overflow` *(new Wave 6)* — Verifies `lock/card`, `lock/vault-meta`, `lock/vault-name`, `lock/pq-badge` at `320x568` with 0 overflows, `poll() == false`, and `!rt.animating()`.
10. `compact_sidebar_drawer_omits_desktop_shortcuts_and_enforces_44pt_rows` *(new Wave 6)* — Verifies phone `Drawer` paints zero `⌘L`/`⌘` shortcut hints and every `sidebar/nav/*` row + `sidebar/lock-btn` is `>= 44 pt` tall.
11. `tablet_split_detail_header_gives_title_full_width_without_cramping` *(new Wave 6)* — Verifies `detail/title` receives `>= 250 pt` un-cramped horizontal width on `820x1180` tablet split with wrapped `detail/actions`.
12. `system_text_scale_2x_reflows_cleanly_on_phone_views` *(new Wave 6)* — Sets `rt.set_system_text_scale(2.0)` at `390x844` (safe area `[47, 0, 34, 0]`) on phone list, detail, watchtower, import-export, audit, and lock screen, asserting 0 overflows, 0 key warnings, `!rt.animating()`, and `poll() == false` at rest.

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Preserved
- **Zero cryptographic downgrade:** `W6-PHONE-UI` touches strictly Rune UI views and headless tests; all vault encryption (`XChaCha20-Poly1305` / `AES-256-GCM-SIV` / `BLAKE3` / `Argon2id`), key wrapping (`X-Wing` = `X25519 + ML-KEM-768`), and signatures (`ML-DSA-65 + Ed25519`) remain untouched in `basepass-crypto`, `basepass-store`, and Private Base.
- **Explicit PQ surface badging on compact phone views:**
  - `lock_screen.rs`: preserves `"PQ X-Wing + ML-DSA-65"` badge (`lock/pq-badge`).
  - `passkeys.rs`: preserves NIST FIPS 204 `"PQ · ML-DSA-65"` / `"PQ · ML-DSA-44"` vs `"Classical · ES256"` / `"Classical · EdDSA"` icon+text badges and `"Post-quantum only (ML-DSA)"` toggle on compact phones.
  - `shared_vaults.rs`, `requests.rs`, `audit.rs`, `import_export.rs`: preserve `"X-Wing PQ"`, `"ML-DSA-65 + BLAKE3"`, `"PQ Signed"`, and `.privatebase-backup` / `.pbevidence` PQ indicators on compact phone layouts.
- **Secret concealment & zeroization preserved:** Compact detail wells, Send/Request link handoffs, and swipe actions continue using `CONCEALED_MASK`, `Tx::copy_secret`, and immediate `ZeroizingVaultState` drop + responsive overlay reset on lock.

### Still Classical (Approved Exceptions Displayed by UI)

| Primitive | Where Touched | External Standard / Hardware Reason |
|---|---|---|
| RFC 6238 / 4226 TOTP (`HMAC-SHA1` / `SHA-256` / `SHA-512`) | `views/responsive.rs` (`compact_totp_well` calling `TotpSecret::code_at`) | External authenticator websites mandate RFC 6238/4226 TOTP codes; seed remains sealed inside the 256-bit/PQ vault. |
| WebAuthn Classical Fallback Algorithms (`ES256` / `EdDSA` / `RS256`) | `views/passkeys.rs` (`compact_main_view`, `algorithm_badge`, `inspector_view`) | Displayed only when an external Relying Party omits `ML-DSA`; explicitly badged `"Classical · ..."` with icon + text. |
| HIBP 5-char `SHA-1` k-Anonymity Prefix (Opt-In Only) | `views/watchtower.rs` (`compact_hibp_privacy_card`) | External Have I Been Pwned range API mandates 5-char SHA-1 prefix; disabled by default and sent with `Add-Padding: true` over PQ `X25519MLKEM768` TLS. |
| External Import/Export Specs (Bitwarden EncString v2, KeePass KDBX4, FIDO CXF) | `views/import_export.rs` (`compact_main_view`, `inspector_view`) | Required for migration from/to third-party password managers; parsed strictly in RAM and re-encrypted into BasePass's PQ vault. |

---

## 8. Open Questions / Risks

1. **No-compile lane verification pending Integrator Gate:** Every Rune and `rune-kit-core` API call was verified line-by-line against `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a`, and all 14 modified files were statically audited for unused imports, key collisions, and clippy lints; actual `cargo check`, `cargo test -p basepass-app --test responsive_headless`, `cargo clippy -- -D warnings`, `cargo fmt --check`, and `--scene` / `--snap` visual inspection await the Integrator Gate (Contract §11).
2. **`2.0x` system text scale inside `rune_kit_core::TextInput` / `Field` / `Callout` on `390x844`:** We wrapped every `Switch` in `compact_switch_row`, truncated every `Badge` with `.truncate().max_w_full()`, wrapped every `Button` label with `.label_with(... .truncate().shrink().min_w(0.0))`, scaled virtual row heights with `k.text_size(52.0)`, and made `lock/root` scrollable at `> 1.25x` text scale. If any internal `rune-kit-core` control (`ProgressCircle` or `Callout` header/title) has a tight edge case at `2.0x`, `system_text_scale_2x_reflows_cleanly_on_phone_views` will pinpoint the exact element path immediately during the Integrator Gate.
3. **`e2e_desktop_rune.rs` hardcoded `26` scene count:** Flagged in §4.2 above so the Integrator updates `e2e_desktop_rune.rs` alongside wiring the 4 new `RESPONSIVE_SCENES` into `state.rs::SCENES`.
