# CiphArx Wave 11 Integration Report (`W11`)

- **Date:** 2026-12-30
- **Branch:** `w11` → `origin/main` (fast-forward from base `864e0d4`)
- **Private Base Pin:** `ad0dd5e8f1d036aeeab43ba4be478961dd227474` (`origin/main`, bumped from `54a8e1760a6bbf5fcc82262ca3133fd2395bd165`; did **not** pin `local-vault-feature-set`)
- **Rune Pin:** `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Keychain Discipline:** 100% isolated (`CIPHARX_KEYSTORE=memory`, `PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test`, ephemeral temp `CIPHARX_DATA_DIR`, and ephemeral throwaway keychain deleted on `Drop` for cross-process CLI tests). Zero touches to owner login or iCloud Keychain.

---

## 1. Summary by Job Item (`A`–`E`)

### A. Private Base Re-Pin (`ad0dd5e8`)
- Re-pinned all 13 Private Base workspace crates in `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, and `fuzz/Cargo.lock` to single exact `origin/main` revision `ad0dd5e8f1d036aeeab43ba4be478961dd227474` (including integrated `link-core` `viewer_kit`, `validate_viewer_release`, and `encrypted-sqlite` WAL frame header authentication).
- Fixed `ViewerReleaseKind::Bundle` → `ViewerReleaseKind::Kit` API update in `crates/cipharx-wasm/tests/branded_viewer_theme.rs` (verifying that a `ViewerReleaseKind::Kit` manifest lacking `ViewerFileRole::KitJson` is refused by `sign_viewer_release`).
- Fixed `VaultProfile::Mobile` schema initialization in `crates/cipharx-store/src/schema.rs` for `encrypted-sqlite@ad0dd5e8`: on first-time schema creation, `PRAGMA cache_size = -64` is now applied in step 6 (immediately after initial 14-table DDL + CRDT trigger setup completes) rather than before DDL, while already-initialized mobile vaults still apply `PRAGMA cache_size = -64; PRAGMA shrink_memory;` immediately before returning early. This keeps mobile/AutoFill steady-state page cache at 64 KiB while avoiding an upstream `encrypted-sqlite` WAL cache-spill `SQLITE_IOERR_WRITE` during heavy multi-table DDL (logged in Open Items below).

### B. Share Page Kit Audit (`share-kit/` for `link.cipharx.com`)
- Audited `share-kit/kit.json`, `share-kit/theme.json`, and `share-kit/images/*` directly against `link-core@ad0dd5e8`'s unified `validate_viewer_release` validator (`parse_kit` + semantic rules + per-scheme WCAG AA contrast + CSS allowlist/value grammar + `compile_kit`).
- **Asset names:** Verified all palette (`card-edge`, `hero-accent`, `hero-band`, `hero-ink`) and image (`eclipse-mark`, `hero-lockup`) names satisfy `^[a-z][a-z0-9_-]{0,31}$` with zero `"url"` substrings.
- **Container parent discipline:** Verified every non-root plan node in `KitRenderPlan::nodes` has a `kit-stack` or `kit-grid` parent.
- **System fonts only (zero kit fonts):** Removed top-level `"fonts"` and all `"font"` text style properties (`display-grotesk`, `mono-label`) from `share-kit/kit.json`, removed `share-kit/fonts/SpaceGrotesk-Variable.woff2` and `share-kit/fonts/JetBrainsMono-Variable.woff2`, and updated `share-kit/README.md` with exact updated release budget (`60,175 B` / `~58.8 KiB` vs `1.5 MiB` cap).
- Added end-to-end Rust test `share_kit_passes_unified_link_core_kit_validation_without_kit_fonts` in `crates/cipharx-wasm/tests/branded_viewer_theme.rs` exercising `link_core::validate_viewer_release` + ML-DSA-65/Ed25519 signing over `share-kit/`.

### C. Dark-Surface Brand Asset (`logo-dark.png`)
- Replaced the byte-identical square tile copy in `share-kit/images/logo-dark.png` and `share-kit/images/logo.png` (and mirrored to `web/branded-viewer/assets/logo-dark.png` and `logo.png`) with crisp 2× Retina (`320×68`, transparent RGBA PNG) horizontal lockups exported directly from `assets/brand/src/lockup-horizontal-dark.svg` (Bone `#e8dcc8` `"Ciph"` + disc, Faience `#44c4c0` `"Arx"` + eclipse ring/bead, `8,971 B`, SHA-256 `0b86614d288a129785c22a7444bc69a09508483bcb39120804e1cb82877adf5f`) and `assets/brand/src/lockup-horizontal-light.svg` (Obsidian Ink `#1a1612` `"Ciph"` + disc, Deep Faience `#0b5d63` `"Arx"` + ring/bead, `8,984 B`, SHA-256 `aaba59453b88bb9c5a5b3223b592e44f107deadd1d76efaba78cf3c283ad86a3`).
- Verified visually and asserted `logo.png != logo-dark.png` in `crates/cipharx-wasm/tests/branded_viewer_theme.rs`.

### D. Deferred UI Item `SF-15` & Wave 10 Polish Items
- **`SF-15.1` (`crates/cipharx-app/src/views/seats.rs`, `state.rs`):** Added `scope_search_edit: TextEdit` to `SeatGrantModalState` (cleared on `reset()`) and mounted `"seats/scope-search"` filter input in `scope_item_picker`, filtering active vault items case-insensitively by title, subtitle, or tag while preserving `selected_item_ids`.
- **`SF-15.2` (`crates/cipharx-app/src/views/responsive.rs`, `responsive_state.rs`):** Added `Favorites` filter chip (`"responsive/chip/favorites"`) to the phone vault horizontal chip strip (`All | Favorites | Logins | Passkeys | SSH | Cards | Notes | API`) backed by `ResponsiveState::mobile_favorites_only` (reset on nav switch and vault lock).
- **`SF-15.3` (`crates/cipharx-app/src/views/shared_vaults.rs`):** Added compact member role-change (`Set ...`) and `Evict` action buttons (`>= 44 pt` `compact_button` touch targets) to `compact_members_rbac_section` for Owners/Admins on non-local, non-Owner members, wired to `FeatureViewsCommand::ChangeSharedMemberRole` and `confirm_evict_member`.
- **`SF-15.4` (`crates/cipharx-app/src/views/passkeys.rs`):** Added `"passkeys/export-metadata-btn"` (`Export Metadata`, `>= 44 pt` `compact_button`) to `compact_main_view`'s `passkeys/header-actions`.
- **Real `SyncSummary` in production + demo fixture:** Added `sync_summary: Option<VaultSyncSummary>` to `UnlockedVaultSnapshot` (`crates/cipharx-app/src/worker.rs`) populated directly from `vault.sync_summary().ok()` and applied in `ZeroizingVaultState::apply_snapshot`, so production paths always render real Private Base sync telemetry (zero hard-coded status strings). Populated `st.sync_summary` in the fixture-only `demo_vault_state` (`crates/cipharx-app/src/state.rs`) so demo snaps show the green `"Synced · Private Base · E2EE"` status line.
- **Tablet detail footer (`crates/cipharx-app/src/views/responsive.rs`):** Eliminated `"Vault Personal Vault"` duplication in `"detail/metadata-footer"` (omits `"Vault "` prefix when `vault_name` already contains `"vault"`, rendering `"Revision 1 · Login · Personal Vault"`).
- **Radial glow seam placement (`crates/cipharx-app/src/views/{travel_mode,emergency_access}.rs`):** Removed `.radial_gradient(...)` from middle panes (`travel-mode/root`, `emergency-access/root`) and placed `.radial_gradient([0.92, 0.04], 320.0, ...)` on the right inspector panes (`travel-mode/inspector-root`, `emergency-access/inspector-root`), matching `detail/root` with zero glow seam along the vertical divider.
- Added 5 headless Rune regression tests in `crates/cipharx-app/tests/responsive_headless.rs` covering all `SF-15` items and the tablet footer fix.

### E. Descriptive Test, Module & Function Naming (Zero Wave Numbers)
- Renamed all wave-named source and test files via `git mv`:
  - `crates/cipharx-cli/tests/cli_wave4.rs` → `crates/cipharx-cli/tests/cli_session_and_subcommands.rs`
  - `crates/cipharx-app/tests/wave8_visual_gate.rs` → `crates/cipharx-app/tests/visual_parity_gate.rs`
  - `crates/cipharx-app/tests/w4_views_headless.rs` → `crates/cipharx-app/tests/feature_views_headless.rs`
  - `crates/cipharx-app/src/w4_views_state.rs` → `crates/cipharx-app/src/feature_views_state.rs`
  - `crates/cipharx-app/src/w4_views_worker.rs` → `crates/cipharx-app/src/feature_views_worker.rs`
- Renamed modules, types, variants, constants, and functions (`w4_views_*` → `feature_views_*`, `W4Views*` → `FeatureViews*`, `W4_VIEWS_SCENES` → `FEATURE_VIEWS_SCENES`, and all Rust & TypeScript test names containing wave numbers across `crates/`, `extension/tests/`, `e2e/web/tests/`, and `.github/workflows/ci.yml`).
- Verified zero wave numbers remain in any file, module, type, const, test, or function name across `crates/`, `extension/`, `web/`, `e2e/`, `platforms/`, and `.github/`.

---

## 2. Verification Gate Matrix

| Gate | Command / Scope | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Workspace Compile | `cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Clippy | `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-ffi --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Rust Workspace Tests | `cargo test --workspace < /dev/null` (isolated memory/throwaway keystore) | **622 passed, 0 failed, 1 ignored** |
| WASM Target | `cargo check -p cipharx-wasm --target wasm32-unknown-unknown` | **PASS** |
| Design Tokens | `cargo run -p xtask -- tokens --check` | **PASS** |
| iOS Sim Compile | `cargo check -p cipharx-app --bin cipharx-ios-sim --features ios-sim` | **PASS** |
| FFI No-Default Compile | `cargo check -p cipharx-ffi --no-default-features` | **PASS** |
| Browser Extension | `cd extension && npm run typecheck && npm test && npm run build` | **PASS** (**25 passed, 0 failed**; 54.8 KiB gz) |
| Web Portals | `cd web && npm run typecheck && npm test && npm run build` | **PASS** (**11 passed, 0 failed**; 57.9 / 60.0 KiB) |
| Web E2E | `cd e2e/web && npm test` | **PASS** (**11 passed, 0 failed**) |
| Linux Manifests | `bash platforms/linux/tests/validate-manifests.sh` | **PASS** (11/11 checks) |

*(The single ignored Rust test is the pre-existing opt-in `#[ignore]` throwaway-keychain smoke test in `cipharx-platform`; zero tests were deleted, ignored, or skipped.)*

---

## 3. Headless `--snap` Visual Audit (`lane-reports/w11-snaps/`)

All 11 scenes rendered headlessly via `cipharx-app --features tooling --snap` (`0` animating frames at rest, isolated memory keystore + temp `CIPHARX_DATA_DIR`) and audited against `UI-REVIEW.md` and `UI-REVIEW-RULINGS.md`:

- `lane-reports/w11-snaps/workspace-dark.png` (`1180x740`, dark) — **PASS** *(green dot + `"Synced · Private Base · E2EE"` footer, crisp 3-pane Faience dark contrast)*
- `lane-reports/w11-snaps/workspace-light.png` (`1180x740`, light) — **PASS** *(green dot + sync footer, warm Bone light surface contrast)*
- `lane-reports/w11-snaps/views-travel-mode.png` (`1180x740`, dark) — **PASS** *(zero vertical glow seam at middle/inspector border; ambient glow cleanly in top-right of inspector)*
- `lane-reports/w11-snaps/views-emergency-access.png` (`1180x740`, dark) — **PASS** *(zero vertical glow seam at middle/inspector border; ambient glow cleanly in top-right of inspector)*
- `lane-reports/w11-snaps/workspace-seats.png` (`1180x740`, dark) — **PASS**
- `lane-reports/w11-snaps/views-shared-vaults.png` (`1180x740`, dark) — **PASS**
- `lane-reports/w11-snaps/responsive-phone-shared-vaults.png` (`390x844`, dark) — **PASS** *(zero overflow; compact RBAC buttons verified >= 44 pt in headless suite)*
- `lane-reports/w11-snaps/responsive-phone-passkeys.png` (`390x844`, dark) — **PASS** *(`Export Metadata` renders cleanly in compact header alongside Refresh/Details)*
- `lane-reports/w11-snaps/responsive-phone-list-dark.png` (`390x844`, dark) — **PASS** *(`Favorites` chip right after `All`, 5-tab bottom bar intact)*
- `lane-reports/w11-snaps/responsive-phone-list-light.png` (`390x844`, light) — **PASS** *(`Favorites` chip + Light Bone surface contrast)*
- `lane-reports/w11-snaps/responsive-tablet-split.png` (`820x1180`, dark) — **PASS** *(detail metadata footer reads `"Revision 1 · Login · Personal Vault"`, zero duplicate `"Vault"`)*

---

## 4. Open Items

1. **Upstream `encrypted-sqlite@ad0dd5e8` WAL cache-spill bug (for Private Base desk):** Setting `PRAGMA cache_size = -64` prior to multi-table DDL (`initialize_schema` creating 14 tables + CRDT triggers via `sqlite-change-capture`) fails with `PrivateBase { code: 2000, message: "capture error: sqlite error: disk I/O error" }` under `ad0dd5e8`'s authenticated WAL frame VFS when SQLite spills uncommitted DDL frames mid-transaction. CiphArx cleanly defers `PRAGMA cache_size = -64` on first-time `VaultProfile::Mobile` schema creation until after DDL finishes (retaining immediate `cache_size = -64` on all already-initialized mobile vaults), so all tests pass without weakening encryption; Private Base should investigate `vfs_write_wal` / `flush_wal_pending_body` under tiny `cache_size` spills.
2. **iOS AutoFill Extension Jetsam Budget (`31.53 MiB` vs `30.00 MiB`):** Still awaiting Private Base's `local-vault-feature-set` offline-extension branch SHA before switching the AutoFill extension profile.
3. **Real-Browser Share-Kit Verification & Production Viewer Deploy:** Pending Private Base platform rollout of `share-page-kit` and real-browser verification across Chromium, Firefox, and Safari on `link.cipharx.com`.
