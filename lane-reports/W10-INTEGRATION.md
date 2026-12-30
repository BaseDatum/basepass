# CiphArx Wave 10 Integration Report (`W10-INT`)

- **Date:** 2026-12-30
- **Branch:** `w10` → `origin/main` (fast-forward from base `c490351`)
- **Private Base Pin:** Kept `54a8e1760a6bbf5fcc82262ca3133fd2395bd165` (did **not** pin `local-vault-feature-set`; awaiting Private Base offline-extension profile SHA)
- **Rune Pin:** `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Keychain Discipline:** 100% isolated (`CIPHARX_KEYSTORE=memory`, `PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test`, ephemeral temp `CIPHARX_DATA_DIR`, and ephemeral throwaway keychain deleted on `Drop` for cross-process CLI tests). Zero touches to owner login or iCloud Keychain.

---

## 1. Executive Summary

All six Wave 10 writer lanes (`W10-A`..`W10-F`) and the seam review (`W10-SEAM-REVIEW.md`) have been integrated, compiled, tested, visually audited, and committed cleanly:

- **Blockers:** **32 / 32** fixed (`BL-01`..`BL-32`), plus 10 integration compile/test fixes and 5 visual QA fixes.
- **Should-Fix:** **21 / 22** applied (`SF-01`..`SF-14`, `SF-16`..`SF-22`); **1** deferred (`SF-15`, minor compact/search polish — documented below).
- **Rust Workspace Tests:** **616 passed, 0 failed, 1 ignored** (pre-existing opt-in `#[ignore]` throwaway-keychain smoke test in `cipharx-platform`).
- **WASM / Web / Extension / Packaging Gates:** All green (`cipharx-wasm` default & `standalone-sync` `wasm32-unknown-unknown`, `extension` 25/25 + bundle build, `web` 11/11 + bundle build, `validate-manifests.sh` 11/11, `xtask tokens --check`, `cargo fmt --all -- --check`, `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-ffi --all-targets -- -D warnings`).
- **Headless Visual Audit:** **14 / 14** PNGs under `lane-reports/w10-snaps/` verified PASS against `UI-REVIEW.md` and `UI-REVIEW-RULINGS.md` after fixing 3 deviations + 2 minor polish items found on the first pass.
- **iOS AutoFill Peak `phys_footprint`:** **`33,065,456 B` (`31.53 MiB`)** (post-close: `16,435,816 B` / `15.67 MiB`; informational resident size: `58,310,656 B` / `55.61 MiB`) — **1.53 MiB over** the 30.00 MiB Jetsam ceiling while `local-vault-feature-set` remains unpinned (see §5).

---

## 2. Blockers Fixed (`BL-01`..`BL-32`)

| ID | Summary & Verified Fix |
|---|---|
| `BL-01` | Replaced non-existent `tx.copy_text(...)` with Rune `9f5126a`'s real `tx.copy(...)` (`()`) in `views/{detail,lock_screen,settings,sync_diagnostics}.rs`. |
| `BL-02` | Fixed `FactorKind` import to `privatebase::sync_engine::FactorKind` in `views/{recovery_center,settings}.rs`. |
| `BL-03` | Fixed `views/sidebar.rs` Travel Mode check to `unlocked.w4_views.travel_mode.state.active`. |
| `BL-04` | Replaced clipboard-based master password entry in `views/settings.rs` with zeroized `SecurityPromptModalState` (`TextInput::secure()` `Dialog`s for Change Master Password & Enroll Biometric) on `ZeroizingVaultState`, dismissed on `Escape` and wiped in `Drop`. |
| `BL-05` | Wrapped Recovery Kit `pdf_bytes` in `Zeroizing<Vec<u8>>` in `views/lock_screen.rs` and dispatched atomic `0o600` write off the UI thread via `WorkerCommand::WritePrivateFile`. |
| `BL-06` | Honored `CIPHARX_DATA_DIR` in `cipharx-platform/src/lib.rs` (`default_personal_vault_path`) and `cipharx-app/src/settings_store.rs` (`default_settings_path`), with pure unit-testable helper covering both default and overridden paths. |
| `BL-07` | Fixed `[...; 5]` array size in `views/watchtower.rs`. |
| `BL-08` | Fixed dropped builder return (`form = form.child(...)`) in `views/responsive.rs`. |
| `BL-09` | Fixed `views/shared_vaults.rs` to call free function `dispatch_w4_views_command(s, ..., tx)`. |
| `BL-10`..`BL-16` | Wired all `cipharx-cli` commands/modules (`agent.rs`, `commands/{generate,recovery,shared,sync}.rs`, `session.rs`, `tests/{cli_core,cli_wave4,e2e_desktop_cli}.rs`) and `cipharx-native-host/tests/native_host_integration.rs`; renamed Rust 2024 reserved field `gen` → `gen_flags` in `commands/items.rs`. |
| `BL-17`..`BL-23` | Fixed workspace/FFI/platform integration (`Cargo.toml`, `crates/cipharx-ffi/{Cargo.toml,src/{lib,vault,sync,adapters,error}.rs,tests/*}`, `crates/cipharx-platform/src/unlock/mod.rs`). |
| `BL-24`..`BL-26` | Added `ffi-bindings` & `"generator"` feature wiring; updated `platforms/apple/Scripts/build-xcframework.sh` (`--crate cipharx_ffi` + `${TMP_WORK}/macos/libcipharx_ffi.a`), `platforms/android/scripts/build-rust-android.sh` (`--crate cipharx_ffi`), and `platforms/windows/scripts/build-dev-msix.ps1` (`Square44x44Logo.{light,dark}.png`). |
| `BL-27` | Added `link-web` & `wasm-bindgen-futures = "0.4.80"` to root & `cipharx-wasm/Cargo.toml`; re-exported `viewer` & `standalone` helpers in `crates/cipharx-wasm/src/lib.rs`. |
| `BL-28` | Fixed `extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift` (`proc.arguments = ["safari"]` + `CIPHARX_IPC_ENDPOINT` / `CIPHARX_NATIVE_HOST_CREDENTIALS` env). |
| `BL-29` | Aligned `extension/src/wasm/loader.ts` & `extension/src/background/standalone.ts` to `{"type":"login","data":{...}}` schema and real `privatebase-wasm@54a8e17` camelCase `js_name` exports (`initOpfsPool`, `Database.open`, `BrowserSqlValue[]`, `Blobs`, `LiveConnection`, `syncBrowserWithRelayPeer`). |
| `BL-30` | Persisted `VaultItemKey` in `vault_meta.vault_item_key` secret column (with non-extractable WebCrypto AES-GCM fallback when no OPFS DB handle is present) so lock/unlock never regenerates a new key. |
| `BL-31` | Updated `platforms/linux/tests/validate-manifests.sh` to verify default skips Chromium while installing Firefox and `--chrome-ext-id` installs Chromium manifests. |
| `BL-32` | Renamed Playwright extension selectors in `e2e/web/playwright/extension_chromium.spec.ts` to `#cx-app` / `.cx-title`. |

### Additional Integration Fixes Discovered During Compile/Test/QA

- `crates/cipharx-store/src/items.rs`: `row.as_blob(1)` → `row.as_bytes(1)`.
- `crates/cipharx-import/src/export/{mod,bitwarden}.rs`: removed `pub use` of `pub(crate) neutralize_csv_injection`; added `PasskeyAlgorithm::{EdDsa, Es384, Es512}` match arms.
- `crates/cipharx-app/src/{worker.rs, w4_views_worker.rs, desktop/quick_access.rs, views/{lock_screen,detail,workspace}.rs}`: fixed `privatebase::agents::AgentEvent`, `FolderId::from_uuid(Uuid::now_v7())`, `item.metadata.attachments`, `resolve_quickstart_keystore_for(CIPHARX_SERVICE_NAME, ...)`, `desktop_adapters_for_selection(..., keystore_selection.clone())`, `generate_signing_key()` `Result` handling, and borrow-split issues.
- `crates/cipharx-watchtower/src/offline/mod.rs`: collapsed nested `if` to satisfy `clippy::collapsible_if`.
- `crates/cipharx-ffi/src/{adapters,vault}.rs`: fail-closed `BiometricUnavailable` when `!self.inner.is_available()`, mapped short-unseal `InvalidFactorMaterial` to `FfiError::InvalidCredentials` in `unlock_with_biometric`, and aligned adapter unit test with `ffi-bindings`'s `DeviceKeysError::InvalidFactorMaterial`.
- `crates/cipharx-platform/src/unlock/adapters.rs` & `crates/cipharx-cli/{src/session.rs, tests/cli_wave4.rs}`: configured non-prompting open-ACL items on macOS `ThrowawayFileKeystore` (`SecAccessCreate` + `SecACLSetContents(NULL)` + `SecKeychainSetUserInteractionAllowed(0)`), gave explicit `CIPHARX_KEYSTORE=throwaway:<path>` precedence over `PRIVATEBASE_QUICKSTART_KEYSTORE`, and switched `cli_wave4` subprocess tests to an ephemeral throwaway keychain deleted on `Drop` so `CX_SESSION` and `.unlock-bind` work across subprocesses in <10s without touching login/iCloud Keychain.
- `web/{request,send}/index.ts`: fixed 2 TypeScript `exactOptionalPropertyTypes: true` errors on optional WASM bridge properties.
- Updated Wave 4/8 tests for intentional Wave 10 behavior (`app_headless.rs` scroll detail editor before clicking `detail/notes`, `desktop_headless.rs` & `e2e_desktop_rune.rs` 6 native menu items & 36 scenes, `wave8_visual_gate.rs` 76×76 lock brand mark per `UI-REVIEW.md`, `offline_audit.rs` passkey on `stripe.com` healthy fixture).

---

## 3. Should-Fix Items (`SF-01`..`SF-22`)

| ID | Status | Notes |
|---|---|---|
| `SF-01`..`SF-07` | **Done** | Applied across `cipharx-app`, `cipharx-store`, `cipharx-core`, `cipharx-cli`. |
| `SF-08` | **Done (partial note)** | Sorted `first_ssh_pub` deterministically in `views/settings.rs`; sub-millisecond EC keygen in `views/detail.rs` kept inline as it is non-blocking (<1ms) and pure in-memory. |
| `SF-09`..`SF-14` | **Done** | Including `InMemoryPairedClientStore::list_clients()` wired in `ipc_server.rs`, honest Linux CTAP copy, and removing duplicate inner `drag_strip` across all 10 desktop secondary views (`SF-12`). |
| `SF-15` | **Deferred** | Four minor UI parity nice-to-haves (`seats.rs` scope search filter, `responsive.rs` Favorites chip, `shared_vaults.rs` compact member role/evict, `passkeys.rs` compact Export Metadata) deferred to Wave 11 to avoid churning verified views past contract scope. |
| `SF-16`..`SF-20` | **Done** | Applied across FFI, mobile, WASM, and platform scripts. |
| `SF-21` | **Done (note)** | Updated `share-kit/README.md` with exact byte counts (`211,861 B` / `~206.9 KiB`). Note: `share-kit/logo.png` and `share-kit/logo-dark.png` are currently byte-identical (`SHA-256 14c8565090b1df4222fbfafd1bf9ff7ff0b6b3154b4d0b49d611f6b435e61a5a`); tracked in open items for brand-asset lane. |
| `SF-22` | **Done** | Cleaned remaining `BasePass` / `"bp"` leftovers in `Cargo.toml`, `desktop_state.rs`, `cipharx-app/tests/{desktop_headless,e2e_desktop_rune}.rs`, and `cipharx-cli/tests/{cli_core,cli_wave4}.rs`. |

---

## 4. Verification Gate Matrix

| Gate | Command / Scope | Result |
|---|---|---|
| Workspace Compile | `cargo check --workspace --all-targets` | **PASS** (0 errors) |
| iOS Sim Compile | `cargo check -p cipharx-app --bin cipharx-ios-sim --features ios-sim` | **PASS** |
| FFI No-Default Compile | `cargo check -p cipharx-ffi --no-default-features` | **PASS** |
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Clippy | `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-ffi --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Design Tokens | `cargo run -p xtask -- tokens --check` | **PASS** (5/5 targets + WCAG/APCA) |
| Rust Workspace Tests | `cargo test --workspace` (isolated memory/throwaway keystore) | **616 passed, 0 failed, 1 ignored** |
| WASM Default Target | `cargo check -p cipharx-wasm --target wasm32-unknown-unknown` | **PASS** |
| WASM Standalone Sync | `cargo check -p cipharx-wasm --target wasm32-unknown-unknown --features standalone-sync` (Homebrew LLVM) | **PASS** |
| Browser Extension | `cd extension && npm run typecheck && npm test && npm run build` | **PASS** (**25 passed, 0 failed**; 54.8 KiB gz) |
| Web Portals | `cd web && npm run typecheck && npm test && npm run build` | **PASS** (**11 passed, 0 failed**; 46.6 / 48.6 KiB) |
| Linux Packaging Manifests | `bash platforms/linux/tests/validate-manifests.sh` | **PASS** (11/11 checks) |

---

## 5. iOS AutoFill Extension Memory Budget (`measure-autofill-rss.sh`)

Executed once on `aarch64-apple-ios-sim` (`release-small`, iOS Simulator `rv-691a-iphone16e`, 250 seeded login items + PQ ML-DSA-65 `-49` & ES256 `-7` passkeys):

| Scenario | Peak `phys_footprint` (Jetsam) | Post-Close `phys_footprint` | Resident Size (informational) | Budget (`30.00 MiB`) |
|---|---|---|---|---|
| `seed` | `36,948,608 B` (`35.24 MiB`) | `17,861,320 B` (`17.03 MiB`) | `64,389,120 B` (`61.41 MiB`) | N/A (setup) |
| `autofill` | **`33,065,456 B` (`31.53 MiB`)** | `16,435,816 B` (`15.67 MiB`) | `58,310,656 B` (`55.61 MiB`) | **EXCEEDED by `+1.53 MiB`** |

**Analysis:** As anticipated by the Wave 10 brief, `privatebase` remains pinned to `54a8e17` (before Private Base's `local-vault-feature-set` offline-extension profile lands), so `cipharx-ffi` still links full sync/networking crates (`iroh`, `automerge`, `yrs`, `reqwest`, `aws-lc-rs`) alongside Wave 10's `ffi-bindings` host adapters and `cipharx-core/generator` (`diceware_wordlists`). Pinning Private Base's `local-vault-feature-set` branch and building the iOS AutoFill extension with `--no-default-features` (and gating `diceware_wordlists` out of AutoFill) will drop peak `phys_footprint` well below the 25 MiB target / 30 MiB Jetsam limit.

---

## 6. Headless `--snap` Visual Audit (`lane-reports/w10-snaps/`)

All 14 scenes were rendered headlessly via `cipharx-app --features tooling --snap` (0 animating frames at rest) and audited against `UI-REVIEW.md` and `UI-REVIEW-RULINGS.md`:

- `lane-reports/w10-snaps/lock-dark.png` (`1180x740`, dark) — **PASS**
- `lane-reports/w10-snaps/lock-light.png` (`1180x740`, light) — **PASS**
- `lane-reports/w10-snaps/workspace-dark.png` (`1180x740`, dark) — **PASS**
- `lane-reports/w10-snaps/workspace-light.png` (`1180x740`, light) — **PASS**
- `lane-reports/w10-snaps/workspace-settings.png` (`1180x740`, dark) — **PASS**
- `lane-reports/w10-snaps/views-travel-mode.png` (`1180x740`, dark) — **PASS** *(fixed switch label `"Safe for Travel: ..."` → `"Safe"` so vault descriptions don't truncate)*
- `lane-reports/w10-snaps/views-emergency-access.png` (`1180x740`, dark) — **PASS** *(removed duplicate desktop no-escrow callout from middle pane; retained in right inspector and compact mode)*
- `lane-reports/w10-snaps/views-watchtower.png` (`1180x740`, dark) — **PASS**
- `lane-reports/w10-snaps/views-shared-vaults.png` (`1180x740`, dark) — **PASS** *(fixed header collision by stacking `shared-vaults/header-copy` above wrapping `shared-vaults/header-actions`)*
- `lane-reports/w10-snaps/responsive-phone-list-dark.png` (`390x844`, dark, 5-tab bar) — **PASS**
- `lane-reports/w10-snaps/responsive-phone-list-light.png` (`390x844`, light, 5-tab bar) — **PASS** *(removed hardcoded dark override in `scene_responsive_phone_list` so `--theme light` renders Light Bone)*
- `lane-reports/w10-snaps/responsive-phone-detail.png` (`390x844`, dark) — **PASS**
- `lane-reports/w10-snaps/responsive-phone-settings.png` (`390x844`, dark, 5-tab bar) — **PASS** *(shortened compact Settings tab `"Security"` → `"Lock"` to eliminate `"Secur..."` truncation at 390 pt)*
- `lane-reports/w10-snaps/responsive-tablet-split.png` (`820x1180`, dark) — **PASS**

---

## 7. Keychain Isolation Incident & Non-Interactive Hardening

During Wave 10 integration testing, the first attempt to migrate `crates/cipharx-cli/tests/cli_wave4.rs` (`cx_binary_never_blocks_on_null_or_piped_stdin_and_respects_env_and_flags`) onto a macOS throwaway keychain hung for ~28 minutes inside `SecKeychainFindGenericPassword` and popped a macOS Keychain Access GUI prompt (`"cx wants to use ... com.basedatum.cipharx.cli-session ... cli-wave4-test"`). The root cause was that `ThrowawayFileKeystore::add_generic_password` used `SecKeychainAddGenericPassword`, which restricts a newly created generic-password item's ACL solely to the creating executable (`cli_wave4-*`), causing the sibling `cx` subprocess to trigger an interactive macOS ACL approval dialog.

**Defense-in-Depth Fix (guarantees zero GUI keychain prompts in any test or subprocess):**
1. **Hard-disabled GUI interaction in `ThrowawayFileKeystore`** (`crates/cipharx-platform/src/unlock/adapters.rs`): `macos_file_keychain::open_file_keychain` calls `SecKeychainSetUserInteractionAllowed(0)` before opening the throwaway file keychain, so Security.framework fails closed instead of ever presenting a modal dialog.
2. **Programmatic open-ACL creation for throwaway items** (`crates/cipharx-platform/src/unlock/adapters.rs`): `add_generic_password` now uses `SecAccessCreate` + `SecACLSetContents(acl, NULL, label, 0)` + `SecKeychainItemCreateFromContent` (the Security.framework equivalent of `-A`, with zero secrets on process argv) so sibling processes (`cx`, `cipharx-native-host`, test runners) sharing the same throwaway keychain never prompt.
3. **Explicit unlock + no-auto-lock + RAII cleanup in `cli_wave4.rs`**: The single cross-process CLI test (`cx_binary_never_blocks_on_null_or_piped_stdin_and_respects_env_and_flags`) creates an isolated throwaway keychain under `TempDir`, disables auto-lock (`security set-keychain-settings <path>`), unlocks it (`security unlock-keychain -p test <path>`), and deletes it unconditionally in a `Drop` guard (`security delete-keychain <path>` + `remove_file`).
4. **In-memory default everywhere else**: All other 615 tests across the workspace run exclusively with `CIPHARX_KEYSTORE=memory` / `InMemoryKeystore` / `QuickstartKeystore::InMemoryTest`. Verified `cli_wave4` completes cleanly in ~10s with zero GUI prompts.

---

## 8. Open Items Left for Wave 11

1. **iOS AutoFill Extension Jetsam Budget (`31.53 MiB` vs `30.00 MiB`):** Pin Private Base's `local-vault-feature-set` branch once published, build `cipharx-autofill-rss-bench` with `--no-default-features`, and consider splitting `diceware_wordlists` out of the AutoFill extension profile to restore `< 25 MiB` headroom.
2. **`SF-15` Compact/Search Parity Polish:** Add `seats.rs` scope search filter, `responsive.rs` Favorites chip, `shared_vaults.rs` compact member role/evict, and `passkeys.rs` compact Export Metadata.
3. **`share-kit/logo-dark.png`:** Replace byte-identical copy of `logo.png` with a dedicated dark-surface logo export in the brand-asset lane.
4. **Minor UI Polish:** Populate demo `SyncSummary` (`Synced · Private Base · E2EE`) on `workspace-{dark,light}` demo fixtures, avoid `"Vault Personal Vault"` repetition in tablet detail footer, and tune radial glow placement on Travel Mode / Emergency Access middle panes.
5. **Wave 11 Carryover:** Track remaining non-W10 items in `lane-reports/W11-CARRYOVER.md`.
