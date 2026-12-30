<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Step W8.5 — Rebrand, Link Domain, Private Base Repin & Sidebar Integration Report (`W85-INTEGRATION`)

- **Role:** Integrator (`W8.5`)
- **Branch / Base:** `w85` based on `main` (`baa6fde`)
- **Commit Range:** `baa6fde..HEAD` (4 logical commits):
  1. `0a6ef10` — `feat(brand): regenerate CiphArx two-tone wordmark, brand assets, and Faience tokens`
  2. `67865fa` — `chore(platforms): rename manifests, bundles, web/extension, CI, and docs to CiphArx + link.cipharx.com`
  3. `78b1a03` — `feat(workspace): rename to cipharx-*, cx CLI, link.cipharx.com, privatebase@54a8e176, and sidebar nesting`
  4. Final commit (`HEAD`) — `docs(lane-reports): add W8.5 visual snapshots and integration gate report (W85-INTEGRATION)`
- **Pinned Dependencies (single exact git `rev` each):**
  - `BaseDatum/privatebase` @ `54a8e1760a6bbf5fcc82262ca3133fd2395bd165` *(bumped from `9ad18789e12e7ff8739926d3b8c96e4a4879fa7e`)*
  - `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Architecture Boundary:** CiphArx ships **zero server component**; all sync, storage, auth, sharing, Send/Request hosting (`https://link.cipharx.com`), and agent seats run on Private Base client SDK crates (`cipharx-mcp` runs strictly locally via stdio / loopback HTTP).

---

## 1. Rune Documentation Read & Rules Applied

Read in full prior to editing any Rune UI code:

1. `/Users/sky/Develop/skymoore/basepass-w85/.agents/skills/rune/SKILL.md`
2. `/Users/sky/Develop/misc/rune/REACT.md`
3. `/Users/sky/Develop/misc/rune/docs/api-index.md`
4. `/Users/sky/Develop/misc/rune/docs/kit-api-index.md`
5. `/Users/sky/Develop/misc/rune/docs/memory.md`
6. `/Users/sky/Develop/misc/rune/docs/rust-best-practices.md`

### Rules Applied

- **Strict key hygiene (`SKILL.md`, `REACT.md`):** Every sibling container and interactive row has a unique explicit `.key(...)` verified under `RUNE_STRICT_KEYS=1` across all tests and all 13 headless `--snap` captures (0 key warnings). Non-interactive sidebar nesting containers (`"sidebar/sends-children"`, `"sidebar/requests-guide"`) stay outside the interactive `"sidebar/nav/*"` key namespace checked for `>= 44 pt` mobile touch targets.
- **Pure view & zero work at rest (`SKILL.md`, `REACT.md`, `memory.md`):** `AppSpec::poll` returns `false` at rest; all 13 headless `--snap` captures settle with `animating frames 0` and `at-rest frames 0`.
- **Two-tone rich text wordmark (`api-index.md`, `kit-api-index.md`):** `cipharx_theme::brand::wordmark*` uses `rune::rich("CiphArx", vec![Span::new(0, 4).color(k.c.text_strong), Span::new(4, 7).color(k.c.text_accent)])` so `"Ciph"` renders in Bone (`#e8dcc8` dark) / Obsidian Ink (`#1a1612` light) and `"Arx"` renders in Faience turquoise (`#44c4c0` dark / `#0b5d63` light) across desktop sidebar, lock screen, Settings → About, phone topbar, and `cipharx-ios-sim`.
- **Decorative accessibility hiding (`api-index.md`, `kit-api-index.md`):** Vertical sidebar nesting guide rail (`"sidebar/requests-guide"`) and brand marks carry `.a11y_hidden()`.
- **Systems-Rust & `#![forbid(unsafe_code)]` (`rust-best-practices.md`, `memory.md`):** Preserved `#![forbid(unsafe_code)]` across all pure-Rust crates (`cipharx-app`, `cipharx-theme`, `cipharx-core`, `cipharx-crypto`, `cipharx-store`, `cipharx-ipc`, `cipharx-agent`, `cipharx-mcp`, `cipharx-cli`, `cipharx-native-host`, `cipharx-wasm`), zero Rune dependencies outside `cipharx-app`/`cipharx-theme`, and explicit `// SAFETY:` documentation on FFI boundary code (`cipharx-ffi`).

---

## 2. Rebrand Summary (`BasePass` → `CiphArx`)

- **Display Name:** `CiphArx` (capital `A`) across window titles, tray, About, store/app manifests, Info.plist, Android `strings.xml`, Linux `.desktop` & `.metainfo.xml`, Windows `AppxManifest.xml`, MV3 browser extension manifests & UI, web portals & `theme.json`, CLI help/output, README, docs, and all 5 `.github/workflows/*.yml` names.
- **Wordmark & Brand Assets:** Regenerated all 16 vector masters in `assets/brand/src/` and all 59 platform outputs in `assets/brand/out/` (`cargo run -p xtask -- brand masters ... && cargo run -p xtask -- brand`) preserving the P2 eclipse/diamond ring mark with `"Ciph"` in primary ink and `"Arx"` in Faience turquoise (`#44c4c0` dark / `#0b5d63` light). Verified `cargo run -p xtask -- brand --check` and `cargo run -p xtask -- tokens --check`.
- **Lowercase Identifiers:**
  - Rust workspace crates: `cipharx-*` (`cipharx-core`, `cipharx-crypto`, `cipharx-store`, `cipharx-platform`, `cipharx-ipc`, `cipharx-theme`, `cipharx-app`, `cipharx-cli`, `cipharx-ffi`, `cipharx-wasm`, `cipharx-agent`, `cipharx-mcp`, `cipharx-native-host`, `cipharx-import`, `cipharx-ssh`, `cipharx-watchtower`, `cipharx-win-plugin`)
  - CLI binary: `cx` (plus `cipharx` alias)
  - MCP server name: `cipharx` (`CIPHARX_MCP_SERVER_NAME`)
  - Apple bundle IDs & groups: `com.basedatum.cipharx.*`, `group.com.basedatum.cipharx.vault`, `com.basedatum.cipharx.shared`
  - Android `applicationId` & JNI: `com.basedatum.cipharx` (`Java_com_basedatum_cipharx_ffi_AndroidKeystoreInit_nativeInit`)
  - Windows MSIX identity: `basedatum.cipharx`
  - Linux desktop / AppStream / Flatpak ID: `com.basedatum.cipharx`
  - Native Messaging host ID: `com.basedatum.cipharx.native_host`
  - Desktop config/data directory: lowercase `cipharx` across macOS, Linux, and Windows, with one-time safe migration from legacy `BasePass` / `basepass` directories (`crates/cipharx-platform/src/migration.rs`, wired into desktop startup and `cx` CLI).

---

## 3. Canonical Link Domain (`https://link.cipharx.com`)

Owner ruling applied across every layer (without calling Private Base domain APIs or touching DNS; `cipharx.com` remains the separate marketing site; host remains overridable via `CIPHARX_LINK_HOST` / `CIPHARX_PRIVATEBASE_VIEWER_HOST` or config fields for tests):

- Removed all hard-coded Private Base default link hosts (`https://privatebase.io/s/`) and legacy `send.*` / `request.*` / `cipharx.link` hosts from link construction and UI previews.
- **Files Changed for Link Domain (26 files):**
  1. `crates/cipharx-core/src/project.rs` — defined `DEFAULT_LINK_HOST = "link.cipharx.com"`, `DEFAULT_LINK_ORIGIN = "https://link.cipharx.com"`, `DEFAULT_LINK_BASE_URL = "https://link.cipharx.com/s/"`, and `ENV_LINK_HOST = "CIPHARX_LINK_HOST"`.
  2. `crates/cipharx-core/src/lib.rs` — re-exported canonical link domain constants.
  3. `crates/cipharx-store/src/vault.rs` — added `link_host` + `link_base_url()` to `PrivateBaseProjectConfig` (overridable via `CIPHARX_LINK_HOST` / `CIPHARX_PRIVATEBASE_VIEWER_HOST`) and defaulted `LinkConfig.hosted_viewer_host` to `Some("link.cipharx.com")` on unlock.
  4. `crates/cipharx-store/src/lib.rs` — re-exported link constants.
  5. `crates/cipharx-store/src/sends/mod.rs` — set `DEFAULT_SEND_LINK_BASE = cipharx_core::DEFAULT_LINK_BASE_URL` and prevented fallback to Private Base's default link host.
  6. `crates/cipharx-store/src/requests/mod.rs` — set `DEFAULT_REQUEST_LINK_BASE = cipharx_core::DEFAULT_LINK_BASE_URL` and prevented fallback to Private Base's default link host.
  7. `crates/cipharx-store/src/viewer_branding.rs` — defaulted `BrandedViewerConfig.hosted_viewer_host` to `Some("link.cipharx.com")` and honored `CIPHARX_LINK_HOST` alongside `CIPHARX_PRIVATEBASE_VIEWER_HOST`.
  8. `crates/cipharx-store/tests/branded_viewer.rs` — verified default `https://link.cipharx.com/s/` (unpinned & pinned) plus custom override (`staging-link.cipharx.test`) across Sends and Requests.
  9. `crates/cipharx-ffi/src/config.rs` — added `link_host` and `link_base_url` to `FfiClientConfig` (defaulting to `link.cipharx.com` / `https://link.cipharx.com/s/`, overridable).
  10. `crates/cipharx-ffi/src/lib.rs` — re-exported link constants.
  11. `crates/cipharx-ffi/tests/e2e_mobile_ffi.rs` — asserted `link_host == "link.cipharx.com"` and `link_base_url == "https://link.cipharx.com/s/"`.
  12. `crates/cipharx-agent/src/lib.rs` — re-exported link constants.
  13. `crates/cipharx-mcp/src/lib.rs` — re-exported link constants.
  14. `crates/cipharx-app/src/config.rs` — re-exported link constants.
  15. `crates/cipharx-app/src/views_state.rs` — updated desktop demo/fallback Send and Request link builders to `DEFAULT_SEND_LINK_BASE` / `DEFAULT_REQUEST_LINK_BASE` (`https://link.cipharx.com/s/#1...`).
  16. `crates/cipharx-app/src/views/sends.rs` — updated masked shareable link preview to `{DEFAULT_LINK_HOST}/s/<id>#••••••••` (`link.cipharx.com/s/...`).
  17. `crates/cipharx-cli/src/commands/sends.rs` — updated `--base-url` help text to `https://link.cipharx.com/s/`.
  18. `crates/cipharx-cli/src/commands/requests.rs` — updated `--base-url` help text to `https://link.cipharx.com/s/`.
  19. `crates/cipharx-cli/tests/cli_core.rs` — aligned Send mock URLs to `DEFAULT_SEND_LINK_BASE`.
  20. `crates/cipharx-wasm/src/viewer.rs` — added `default_link_base_url()` returning `https://link.cipharx.com/s/` and updated viewer docs.
  21. `crates/cipharx-wasm/tests/wasm_core_integration.rs` — verified `default_link_base_url() == cipharx_core::DEFAULT_LINK_BASE_URL`.
  22. `README.md` — documented `https://link.cipharx.com` for Sends/Requests and `cipharx.com` as the separate marketing site.
  23. `docs/threat-model.md` — updated Send/Request viewer domain references to `https://link.cipharx.com`.
  24. `design/ui-mock/basepass-ui-mock.html` — updated Send mockup link preview to `link.cipharx.com/s/7Hq2…#k=…`.
  25. `web/README.md` — updated Branded Link Viewer documentation to `https://link.cipharx.com`.
  26. `web/branded-viewer/scripts/publish-viewer.sh` — updated `verify` usage example to `https://link.cipharx.com/s/b/<app_id>/<key_id>/`.

---

## 4. Private Base Repin (`54a8e176`), `cargo tree` Mobile Isolation & AutoFill RSS

### 4.1 Dependency Repin & `cargo tree` Verification

- Pinned all 11 Private Base workspace crates in `Cargo.toml`, `fuzz/Cargo.toml`, `Cargo.lock`, and `fuzz/Cargo.lock` to single exact rev `54a8e1760a6bbf5fcc82262ca3133fd2395bd165`.
- Added explicit `axum` rejection alongside `rmcp` and `rune` in `.github/workflows/apple.yml`, `platforms/apple/Scripts/build-xcframework.sh`, `platforms/apple/Scripts/measure-autofill-rss.sh`, and `platforms/android/scripts/build-rust-android.sh`.
- **`cargo tree` results (`--locked --offline`):**
  - `cipharx-{ffi,store,platform,core,crypto}` on `host`: **0 `axum`, 0 `rmcp`, 0 `rune`** (`did not match any packages`)
  - `cipharx-{ffi,store,platform,core,crypto}` on `aarch64-apple-ios`: **0 `axum`, 0 `rmcp`, 0 `rune`**
  - `cipharx-{ffi,store,platform,core,crypto}` on `aarch64-apple-ios-sim`: **0 `axum`, 0 `rmcp`, 0 `rune`**
  - `cipharx-{ffi,store,platform,core,crypto}` on `aarch64-linux-android`: **0 `axum`, 0 `rmcp`, 0 `rune`**
  - `cipharx-wasm` on `wasm32-unknown-unknown`: **0 `axum`, 0 `rmcp`, 0 `rune`**
  - `cipharx-app --features ios-sim` on `aarch64-apple-ios-sim`: **0 `axum`, 0 `rmcp`**
  - `cargo tree -d --depth 0`: **0 duplicate versions** for `privatebase`, `rune`, `axum`, `rmcp`, `zbus`, `crypto-bigint`, `rsa`.

### 4.2 iOS Simulator AutoFill Peak RSS Measurement (`measure-autofill-rss.sh --profile release-small`)

Executed on iOS 26.0 Simulator (`5FEDEACF-C4E0-479C-8313-EF49096AA8FE`, `aarch64-apple-ios-sim`, `release-small`, 250 seeded login items + PQ `ML-DSA-65` `-49` + classical `ES256` `-7` passkeys; `nm` symbol gate confirmed zero `axum`/`rmcp`/`rune` symbols in `cipharx-autofill-rss-bench`):

| Scenario | Peak `phys_footprint` (Jetsam Gate `<= 30.00 MiB`) | Post-Close `phys_footprint` | Informational `resident_size` |
| :--- | :---: | :---: | :---: |
| `seed` (250 items) | `39,422,712 B` (`37.60 MiB`) | `19,286,800 B` (`18.39 MiB`) | `65,421,312 B` (`62.39 MiB`) |
| `autofill` (hot path) | **`32,918,000 B` (`31.39 MiB`)** *(FAIL: `+1.39 MiB` over `31,457,280 B`)* | `16,370,232 B` (`15.61 MiB`) *(PASS)* | `60,276,736 B` (`57.48 MiB`) |

- **Comparison vs Wave 7 (`9ad18789`):** `autofill` peak `phys_footprint` improved by `-0.17 MiB` (`31.56 MiB` → `31.39 MiB`), post-close `15.61 MiB`.
- **AutoFill Workaround Decision:** **RETAINED.** Per owner instructions ("Remove the AutoFill memory workaround only if the number is now under budget, and report the number either way"), `release_apple_malloc_pressure()` (`malloc_zone_pressure_relief(NULL, 0)`), `shrink_mobile_sqlite_memory()` (`PRAGMA shrink_memory;`), and the `512 KiB` `mobile_pq_runtime()` worker stack in `crates/cipharx-ffi/src/vault.rs` were **not** removed because `31.39 MiB` remains `+1.39 MiB` above the unweakened `30.00 MiB` (`31,457,280 B`) Jetsam ceiling.

---

## 5. Sidebar Nesting & W8.5 Visual Snapshots (`lane-reports/w85-snaps/`)

- **Sidebar Fix:** `Requests` (`"sidebar/nav/requests"`) sits nested and indented directly beneath `Sends` (`"sidebar/nav/sends"`) inside `"sidebar/sends-children"` with a 1 px vertical guide rail (`"sidebar/requests-guide"`), rather than as a peer top-level row under `KINDS`. Enforced geometrically by `wave8_visual_gate::desktop_three_pane_geometry_brand_and_sidebar_groups` in both dark and light modes, while preserving `>= 44 pt` mobile Drawer touch targets (`compact_sidebar_drawer_omits_desktop_shortcuts_and_enforces_44pt_rows`).
- **13 Headless Snapshots Re-Rendered (`RUNE_STRICT_KEYS=1 --scale 2 --settle --snap`):** All 13 snapshots settled at `0` animating frames at rest and were visually audited alongside `assets/brand/out/contact-sheet.png`:

| Snapshot | Viewport | Wordmark (`"Ciph"` normal + `"Arx"` Faience) | Sidebar / Layout Verdict |
| :--- | :---: | :---: | :--- |
| `lane-reports/w85-snaps/workspace-dark.png` | `1180×740 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (`Requests` nested under `Sends` w/ guide rail; all 5 groups fit cleanly) |
| `lane-reports/w85-snaps/workspace-light.png` | `1180×740 @2x` | **PASS** (Ink `"Ciph"` + `#0b5d63` `"Arx"`) | **PASS** (`Requests` nested under `Sends` w/ guide rail; high light-mode contrast) |
| `lane-reports/w85-snaps/lock-dark.png` | `1180×740 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (multi-color P2 ring mark, centered hero, PQ badge) |
| `lane-reports/w85-snaps/lock-light.png` | `1180×740 @2x` | **PASS** (Ink `"Ciph"` + `#0b5d63` `"Arx"`) | **PASS** (deep Faience + Ink P2 ring mark, crisp contrast) |
| `lane-reports/w85-snaps/workspace-settings.png` | `1180×740 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (`Requests` nested under `Sends`; 4 tabs & Appearance cards) |
| `lane-reports/w85-snaps/workspace-generator.png` | `1180×740 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (`Requests` nested under `Sends`; syntax-colored generator well) |
| `lane-reports/w85-snaps/views-watchtower.png` | `1180×740 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (`Requests` nested under `Sends`; `CiphArx's` properly cased) |
| `lane-reports/w85-snaps/views-sends.png` | `1180×740 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (`Requests` nested under active `Sends`; zero stale link hosts) |
| `lane-reports/w85-snaps/phone-list.png` | `390×844 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (mobile topbar lockup, filter chips, bottom nav) |
| `lane-reports/w85-snaps/phone-detail.png` | `390×844 @2x` | N/A (back bar) | **PASS** (stacked detail cards, TOTP well, zero clipping) |
| `lane-reports/w85-snaps/phone-generator.png` | `390×844 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (mobile generator preview, strength meter, Copy CTA) |
| `lane-reports/w85-snaps/phone-settings.png` | `390×844 @2x` | **PASS** (Bone `"Ciph"` + `#44c4c0` `"Arx"`) | **PASS** (4 compact tabs unclipped, clean cards) |
| `lane-reports/w85-snaps/tablet-split.png` | `820×1180 @2x` | N/A (tablet topbar) | **PASS** (2-pane split, full-width title, zero overlap) |

---

## 6. Verification Gate Results

| Check | Result | Counts / Notes |
| :--- | :---: | :--- |
| `RUNE_STRICT_KEYS=1 cargo test --workspace --no-fail-fast < /dev/null` | **PASS** | **571 passed, 0 failed, 0 ignored** (97 suites; +4 over 567 baseline; `e2e_desktop_vault` CRDT wait predicates hardened via `item_secrets_synced` and verified 7/7) |
| `RUNE_STRICT_KEYS=1 cargo test -p cipharx-app --features tooling --test e2e_desktop_rune desktop_e2e_headless_binary_writes_tree_and_snap_without_starting_background_services < /dev/null` | **PASS** | **1 passed, 0 failed** |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | 0 warnings / 0 errors |
| `cargo clippy -p cipharx-ffi --features rss-bench --all-targets -- -D warnings` | **PASS** | 0 warnings / 0 errors |
| `cargo clippy -p cipharx-agent --features mcp --all-targets -- -D warnings` | **PASS** | 0 warnings / 0 errors |
| `cargo fmt --all -- --check` | **PASS** | 0 formatting diffs |
| `cargo run -p xtask -- tokens --check` | **PASS** | 5 generated token/icon files match & pass WCAG/APCA contrast |
| `cargo run -p xtask -- brand --check` | **PASS** | 16 vector masters & 59 outputs verified |
| `cargo check -p cipharx-app --features ios-sim --bin cipharx-ios-sim` | **PASS** | 0 errors |
| `bash platforms/apple/Scripts/test-rune-launch.sh --macos --ios-sim < /dev/null` | **PASS** | macOS `apple_rune_launch` 5/5 + `--list-scenes` + `--tree`; iOS 26.0 Sim live launch (`pid=44861`, 0 crashes, screenshot captured) |
| `cargo check --target wasm32-unknown-unknown -p cipharx-wasm` | **PASS** | 0 errors |
| `cargo check --manifest-path fuzz/Cargo.toml --bins` | **PASS** | All 4 fuzz binaries compile (`fuzz/Cargo.lock` synced to `54a8e176`) |
| `cargo audit` | **PASS** | 0 vulnerabilities (15 allowed upstream transitive warnings on `heapless 0.7.17` / `atomic-polyfill 1.0.3` via `postcard 1.2.0`) |
| `bash platforms/linux/tests/validate-manifests.sh` | **PASS** | 11/11 checks passed |
| `node --experimental-strip-types --test extension/tests/*.test.ts web/tests/*.test.ts` | **PASS** | 36/36 tests passed (9 suites) |
| `plutil -lint` & `bash -n` across Apple plists/entitlements & platform scripts | **PASS** | All 5 plists/entitlements & 8 scripts valid |
| Workflow 40-char SHA pin audit | **PASS** | 51 action refs verified across 6 workflow/action files |
| `platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small` | **FAIL (reported; workaround retained)** | `autofill` peak `phys_footprint = 31.39 MiB` (`32,918,000 B`) vs `30.00 MiB` (`31,457,280 B`) |

---

## 7. Complete `rg -i basepass` Hit List (Intentional Hits Only)

Zero unintended `basepass` references remain in shipping code, UI, manifests, or workflows. Every remaining hit belongs to one of five intentional categories:

### 7.1 Legacy Vault Directory Migration (3 files)
- `crates/cipharx-platform/src/migration.rs` (18 hits) — `LEGACY_BASEPASS_DATA_DIR_TITLE = "BasePass"`, `LEGACY_BASEPASS_DATA_DIR_LOWER = "basepass"`, one-time migration logic and unit tests.
- `crates/cipharx-app/src/main.rs` (1 hit) — doc comment on startup migration from legacy BasePass directory.
- `crates/cipharx-cli/src/session.rs` (2 hits) — CLI startup migration from `LEGACY_BASEPASS_DATA_DIR_TITLE` / `LEGACY_BASEPASS_DATA_DIR_LOWER`.

### 7.2 Backward-Compatible v1 Vault KDF / AAD Domain Separation Constants (5 files)
*(Preserved verbatim so encrypted v1 vaults migrated from legacy `BasePass` directories continue to decrypt without breaking existing ciphertexts.)*
- `crates/cipharx-crypto/src/item.rs` (10 hits) — `"BasePass 2026 vault item key v1"`, `"BasePass 2026 item payload key v1"`, `"BasePass 2026 attachment key v1"`, `"BasePass 2026 attachment payload key v1"`.
- `crates/cipharx-crypto/src/lib.rs` (4 hits) — module docs for the 4 preserved v1 KDF contexts.
- `crates/cipharx-crypto/src/recipient.rs` (1 hit) — `b"BasePass 2026 recipient wrap v1"` AAD domain.
- `docs/threat-model.md` (5 hits) — documents the 4 preserved v1 KDF contexts + local checkout target path.
- `docs/security/threat-model.md` (4 hits) — documents the 4 preserved v1 KDF contexts.

### 7.3 Preserved Repository Directory & GitHub Repo URL (`BaseDatum/basepass`) (6 files)
- `Cargo.toml` (1 hit) — `repository = "https://github.com/BaseDatum/basepass"`.
- `platforms/linux/desktop/com.basedatum.cipharx.metainfo.xml` (2 hits) — `vcs-browser` and `bugtracker` URLs (`https://github.com/BaseDatum/basepass`).
- `AGENTS.md` (5 hits) — local checkout path `/Users/sky/Develop/skymoore/basepass` and target dir conventions.
- `fuzz/README.md` (1 hit) — local `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target/fuzz-check`.
- `platforms/android/README.md` (3 hits) — local `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`.
- `web/README.md` (2 hits) — local `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`.

### 7.4 Preserved UI Mock Path (`design/ui-mock/basepass-ui-mock.html`) (3 files)
- `assets/brand/README.md` (1 hit) — palette reference to `design/ui-mock/basepass-ui-mock.html`.
- `crates/cipharx-app/src/views/workspace.rs` (1 hit) — layout geometry reference to `design/ui-mock/basepass-ui-mock.html`.
- `crates/cipharx-theme/src/lib.rs` (1 hit) — layout metrics reference to `design/ui-mock/basepass-ui-mock.html`.

### 7.5 Historical Frozen Contracts, Prior Wave Lane Reports & Research Archive (97 files)
- `docs/contracts/` (9 frozen Wave 1–8 contract documents)
- `lane-reports/` (75 prior Wave 1–8 lane reports, seam reviews, and integration reports, plus this report's own hit list)
- `research/` (13 initial product/design/architecture research notes & early logo concepts)
