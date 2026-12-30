# Wave 5 Integration & Gate Report (`W5-INTEGRATION`)

- **Date:** 2026-12-30
- **Branch:** `main` (`origin`: `https://github.com/BaseDatum/basepass`)
- **Base Commit (Frozen Wave 5 Contract):** `6132bc0` (`docs/contracts/wave-5.md`)
- **Private Base Pin:** `https://github.com/BaseDatum/privatebase.git` @ `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` (uniform across all 11 workspace crates; `mcp` off by default)
- **Rune Pin:** `https://github.com/anomalyco/rune.git` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a` (uniform across `rune`, `rune-kit-core`, `rune-headless`; isolated strictly to `basepass-app` and `basepass-theme`)
- **Host:** Shared Mac `333` (`aarch64-apple-darwin`, `CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`)
- **Overall Verdict:** **PASS** — All 5 seam-review blockers (`BLOCKER-1`..`BLOCKER-5`) and security findings (`SEC-01`..`SEC-11`) applied; **505/505** Rust workspace tests passing (`0` failed, `0` ignored) plus all feature-matrix suites; **0** clippy warnings; all 4 `wasm32-unknown-unknown` checks green; multi-slice `BasePassFFI.xcframework` built & verified + **12/12** iOS Simulator `BasePassUnitTests` passing + macOS `arm64` Xcode build green; **25/25** extension tests, **11/11** web portal tests, **11/11** `e2e/web` Layer 1 tests (`node --test` and `bun test`), and **4/4** real-browser Playwright portal specs (Chromium + WebKit) passing.

---

## 1. Wave 5 Commit List (`6132bc0..HEAD`)

| Commit | Summary |
| --- | --- |
| `20d9327` | `chore(workspace): update gitignore, Cargo.lock, and fix Swift/Kotlin token palette disambiguation` |
| `4ff038c` | `feat(basepass-core,basepass-ipc): add shared Private Base project constants and passkey clientDataHash support` |
| `9a0b464` | `feat(basepass-store,basepass-wasm): add Private Base branded link viewer config, watch hydration fix, SEC-08 hardening, and Wave 5 tests` |
| `0595ee4` | `fix(security): harden IPC credential permissions, process dumpability, HIBP bounds, and MCP secret stash isolation` |
| `a7ae68a` | `feat(basepass-ffi): add passkey clientDataHash FFI path, SEC-07 guards, 8 MiB mobile PQ runtime, and mobile E2E tests` |
| `5020aea` | `feat(basepass-app): harden IPC approval flow (SEC-01/SEC-02), wire passkey clientDataHash, and add desktop Rune E2E suite` |
| `fb35bab` | `feat(basepass-win-plugin): implement Windows 11 WebAuthn passkey plugin over X-Wing IPC` |
| `65020ef` | `feat(platforms): add Apple, Android, and Windows native shells and passkey providers` |
| `74e6c20` | `feat(web): add Private Base branded viewer theme release, local offline WASM harnesses, and .well-known templates` |
| `652078d` | `feat(extension): add Wave 5 extension security hardening (PRF, CBOR authData, userGesture, concealed copy)` |
| `4287056` | `test(e2e): add Wave 5 web E2E suite (Layer 1 node/bun and Layer 2 Playwright)` |
| `6c657ac` | `docs: add Wave 5 security audit documentation and writer/seam-review lane reports` |

*(Followed by this integration report commit adding `lane-reports/W5-INTEGRATION.md`.)*

---

## 2. Mandatory Gate Results

| Gate Check | Command / Scope | Verdict | Counts / Notes |
| --- | --- | --- | --- |
| **1. Workspace Check** | `cargo check --workspace --all-targets` | **PASS** | 0 errors, 0 warnings across all 18 workspace crates (including `basepass-win-plugin`) |
| **2. Workspace Tests** | `cargo test --workspace < /dev/null` | **PASS** | **505 passed, 0 failed, 0 ignored** (all unit, integration, and doc tests; see per-crate table below) |
| **2a. Feature Matrix** | `basepass-agent --no-default-features` / `--features mcp`, `basepass-watchtower --no-default-features`, `basepass-wasm --features standalone-sync` | **PASS** | `basepass-agent` default: **17/17**; `basepass-agent --features mcp`: **21/21**; `basepass-watchtower --no-default-features`: **16/16**; `basepass-wasm --features standalone-sync`: **11/11** (`2` branded viewer + `9` wasm core) |
| **3. Clippy** | `cargo clippy --workspace --all-targets -- -D warnings` & `-p basepass-agent --features mcp --all-targets -- -D warnings` | **PASS** | 0 warnings across all targets and feature configurations |
| **4. Formatting** | `cargo fmt --all -- --check` | **PASS** | Clean `rustfmt` across workspace |
| **5. `xtask` Checks** | `cargo run -p xtask -- brand --check` & `cargo run -p xtask -- tokens --check` & `cargo test -p xtask` | **PASS** | 16 masters & 59 brand outputs verified; 5 generated token/icon files pass WCAG/APCA contrast checks; **9/9** `xtask` tests pass |
| **6. WASM32 Checks** | `cargo check -p basepass-{crypto,core,ipc,wasm} --target wasm32-unknown-unknown`, `-p basepass-watchtower --no-default-features`, `-p basepass-wasm --features standalone-sync` (`CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/clang`), `cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --lib --no-deps -- -D warnings` | **PASS** | 0 errors, 0 warnings across all 4 `wasm32-unknown-unknown` checks |
| **7. iOS & Apple Gate** | `cargo check -p basepass-ffi --target aarch64-apple-ios` & `aarch64-apple-ios-sim`; `platforms/apple/Scripts/build-xcframework.sh --profile debug`; `xcodebuild ... -only-testing:BasePassUnitTests test` on iOS 26.0 Simulator (`iPhone 17 Pro`); `xcodebuild ... -destination 'platform=macOS,arch=arm64' build` | **PASS** | Multi-slice `BasePassFFI.xcframework` (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin`) assembled with 0 `rmcp`/`rune` symbols; **12/12** iOS Simulator `BasePassUnitTests` passed (including pre-hashed `clientDataHash` test); macOS `arm64` build succeeded |
| **8. Kotlin Bindgen & XML Lint** | `basepass-bindgen --language kotlin`; `xmllint --noout` on `platforms/windows/AppxManifest.xml` and Android manifests/XMLs | **PASS** | Kotlin UniFFI bindings generated cleanly with `FfiPasskeyCreateWithHashRequest` / `passkeyMakeCredentialWithClientDataHash`; all Windows & Android XML files valid |
| **9. Windows Plugin Cross-Check** | `cargo check -p basepass-win-plugin --target x86_64-pc-windows-msvc` | **NOT RUN (ENV)** | Target triple is installed, so command was attempted and stopped inside transitive C crate `aws-lc-sys 0.48.0` (`#include <windows.h>` missing on macOS host without MSVC/Windows SDK headers); host-side `basepass-win-plugin` compiles cleanly and passes **9/9** `win_plugin_protocol` tests |
| **10. Dependency Isolation** | `cargo tree` checks for `rmcp`, `rune`, and mobile FFI isolation | **PASS** | `rmcp`: **0** in `basepass-app`, `basepass-ffi`, `basepass-wasm`, `basepass-cli`, default `basepass-agent`; `rune`: **0** outside `basepass-app`/`basepass-theme`; forbidden desktop crates on `basepass-ffi --target aarch64-apple-ios`: **0** |
| **11. `cargo audit` & Licenses** | `cargo audit` + manual `cargo metadata` license check (`cargo-deny` absent) | **AUDIT: 5 UPSTREAM / LICENSE: PASS** | 0 BasePass-authored advisories; 5 transitive advisories in upstream dependencies (`RUSTSEC-2026-0387` `crypto-bigint 0.5.5`, `RUSTSEC-2023-0071` `rsa 0.9.10` via `ssh-key`; `RUSTSEC-2026-0740` & `RUSTSEC-2026-0724` `zbus 4.4.0`, `RUSTSEC-2026-0741` `zvariant 4.2.0` via Linux `secret-service` <- `keyring` <- `encrypted-sqlite`). License check across 983 crates: **0** GPL/AGPL/LGPL/SSPL/BUSL crates (only permissive + weak file-level MPL-2.0 crates). |
| **12. Static Hygiene** | Repo-wide ripgrep & `#![forbid(unsafe_code)]` verification | **PASS** | **0** `todo!()`, **0** `unimplemented!()`, **0** `#[ignore]`, **0** `orchidb` references (except negative assertion in `win_plugin_protocol.rs`), `#![forbid(unsafe_code)]` on all 14 pure-Rust crates; `unsafe` in `basepass-win-plugin` strictly scoped to `#[cfg(windows)]` with `// SAFETY:` |
| **13. Extension (`extension/`)** | `node scripts/build.mjs`, `tsc --noEmit`, `node --experimental-strip-types --test`, `bun test` | **PASS** | Built 4 MV3 bundles (`chrome`, `firefox`, `edge`, `safari`, ~47.1 KiB gzipped each); `tsc` 0 errors; **25/25** `node --test`; **25/25** `bun test` |
| **14. Web Portals (`web/`)** | `node scripts/build.mjs`, `tsc --noEmit`, `node --experimental-strip-types --test`, `bun test` | **PASS** | Built local offline WASM verification harnesses (`send`, `request`); `tsc` 0 errors; **11/11** `node --test`; **11/11** `bun test` |
| **15. Web E2E (`e2e/web/`)** | `tsc --noEmit -p tsconfig.json` & `tsconfig.playwright.json`; Layer 1 (`node --test` + `bun test`); Layer 2 Playwright (`chromium-portals`, `webkit-portals`) | **PASS (PARTIAL LAYER 2)** | Both `tsc` configs 0 errors; Layer 1: **11/11** `node --test`, **11/11** `bun test`; Layer 2 Playwright: **4/4** real-browser portal tests passed (`chromium-portals` **2/2**, `webkit-portals` **2/2**); `chromium-extension` (4 specs) **NOT RUN** (full `chromium-1260` binary absent in `~/Library/Caches/ms-playwright`) |

### Per-Crate Rust Workspace Test Breakdown (`cargo test --workspace`)

| Crate | Test Targets | Passed | Failed | Ignored |
| --- | --- | ---: | ---: | ---: |
| `basepass-agent` | `lib` (17), `seat_lifecycle` (4) | 21 | 0 | 0 |
| `basepass-app` | `lib` (7), `app_headless` (8), `desktop_headless` (8), `e2e_desktop_rune` (7), `ipc_hardening` (6), `responsive_headless` (7), `views_headless` (6), `w4_views_headless` (5) | 54 | 0 | 0 |
| `basepass-cli` | `lib` (24), `cli_core` (8), `cli_wave4` (7), `e2e_desktop_cli` (5) | 44 | 0 | 0 |
| `basepass-core` | `lib` (69) | 69 | 0 | 0 |
| `basepass-crypto` | `lib` (17), `proptest_crypto` (6) | 23 | 0 | 0 |
| `basepass-ffi` | `lib` (16), `e2e_mobile_ffi` (5), `ffi_facade` (3) | 24 | 0 | 0 |
| `basepass-import` | `lib` (14), `bitwarden_csv_zip_commit` (4), `bitwarden_json` (5), `other_formats_tests` (8) | 31 | 0 | 0 |
| `basepass-ipc` | `lib` (19) | 19 | 0 | 0 |
| `basepass-mcp` | `lib` (16), `mcp_server` (6) | 22 | 0 | 0 |
| `basepass-native-host` | `lib` (25), `native_host_integration` (6) | 31 | 0 | 0 |
| `basepass-platform` | `lib` (19), `ipc_credentials` (8), `ipc_cross_process` (2), `unlock_multi_method` (7) | 36 | 0 | 0 |
| `basepass-ssh` | `lib` (1), `ssh_agent_integration` (5) | 6 | 0 | 0 |
| `basepass-store` | `lib` (14), `branded_viewer` (5), `e2e_desktop_vault` (6), `emergency_access` (6), `sendreq_requests` (3), `sendreq_sends` (7), `share_rbac` (2), `share_rotation` (1), `share_tenant_evidence` (2), `share_vault_group` (2), `store_crud` (2), `store_lock_park` (2), `store_schema` (2), `store_sync_history` (1), `travel_mode` (5) | 60 | 0 | 0 |
| `basepass-theme` | `headless_smoke` (3), `theme_contrast` (7) | 10 | 0 | 0 |
| `basepass-wasm` | `branded_viewer_theme` (2), `wasm_core_integration` (8 default; 9 with `standalone-sync`) | 10 | 0 | 0 |
| `basepass-watchtower` | `lib` (17), `hibp_mock` (5), `offline_audit` (5) | 27 | 0 | 0 |
| `basepass-win-plugin` | `win_plugin_protocol` (9) | 9 | 0 | 0 |
| `xtask` | `contrast` (7), `tokens_codegen` (2) | 9 | 0 | 0 |
| **Total (`cargo test --workspace`)** | **All 18 workspace crates & doc-tests** | **505** | **0** | **0** |

---

## 3. Seam Review Blockers, Security Findings & Integration Fixes

### All 5 Blockers Resolved (`lane-reports/W5-SEAM-REVIEW.md`)

1. **BLOCKER-1 — Cross-Platform Passkey `clientDataHash` Double-Hashing Fix:**
   - **`basepass-core`**: Added `CLIENT_DATA_HASH_LEN = 32`, `PasskeyError::InvalidClientDataHash(usize)`, `validate_client_data_hash`, `is_valid_rp_id_syntax`, `android:apk-key-hash:<sha256>` origin validation in `validate_rp_id`, and length guards in `authenticator.rs` / `store.rs`.
   - **`basepass-ffi`**: Added `FfiPasskeyCreateWithHashRequest`, `FfiPasskeyAssertionWithHashRequest`, `passkey_make_credential_with_client_data_hash`, and `passkey_get_assertion_with_client_data_hash` (signing the 32-byte `clientDataHash` directly with empty `client_data_json`), plus unit tests verifying zero double-hashing and `android:apk-key-hash:` origin handling.
   - **`basepass-ipc` & `basepass-app`**: Added `client_data_hash_b64: Option<String>` (mutually exclusive with `challenge_b64`) to `IpcRequest::{PasskeyCreate, PasskeyGet}` and wired `resolve_ipc_client_data` in `ipc_server.rs` before prompting for approval, with integration test coverage in `ipc_hardening.rs`.
   - **Platform Callers Wired:**
     - **Windows (`basepass-win-plugin/src/ctap.rs`)**: Routes CTAP2 32-byte `clientDataHash` via `client_data_hash_b64: Some(...)` with empty `challenge_b64` (verified in `win_plugin_protocol.rs`).
     - **Apple (`platforms/apple/BasePassShared/{BasePassModels,VaultCoordinator,CredentialIdentitySync}.swift`)**: Added `PasskeyCreateWithHashInput`, `PasskeyAssertionWithHashInput`, and `passkeyMakeCredentialWithClientDataHash` / `passkeyGetAssertionWithClientDataHash`, verified on iOS Simulator in `BasePassSharedTests.swift`.
     - **Android (`platforms/android/.../{BasePassVaultGateway,FfiVaultGateway,WebAuthnJsonCodec,CredentialProviderActivity}.kt`)**: Wired pre-hashed `clientDataHash` path, `android:apk-key-hash:` native origin fallback, and `<placeholder>` `clientDataJSON` handling, with unit tests in `AutofillAndPolicyUnitTest.kt`.
2. **BLOCKER-2 / `SEC-01` & `SEC-02` — IPC Pre-Approval Secret Decryption, Trashed Items & Lock Cancellation:**
   - Updated `crates/basepass-app/src/desktop/ipc_server.rs` so `ItemGet` and `TotpCode` look up non-deleted metadata via `list_items(&ItemFilter::default())` *before* requesting approval (zero pre-approval secret decryption), reject trashed items immediately, and re-verify `require_unlocked_vault` + `!item.metadata.is_deleted()` *after* approval before decrypting.
   - Updated `IpcRequest::Lock` to call `approvals.cancel_all()` so pending approval prompts cannot approve after a lock transition (`SEC-02`).
   - Added regression tests in `crates/basepass-app/tests/ipc_hardening.rs` (6/6 pass).
3. **BLOCKER-3 / `SEC-05` — MCP `stashed_secret` Race Condition:**
   - Replaced the single `Option<StashedIpcSecret>` slot in `crates/basepass-mcp/src/approval.rs` with per-`(ItemId, field)` FIFO queues (`HashMap<(ItemId, String), VecDeque<DisclosedSecret>>`), removed `clear_stash()`, serialized concurrent secret disclosure lookups in `crates/basepass-mcp/src/handler.rs` with `secret_disclosure_lock`, and added a concurrency-isolation unit test.
4. **BLOCKER-4 — Removal of All BasePass-Operated Host Assumptions:**
   - Rewrote `web/README.md`, `web/package.json`, and `web/scripts/build.mjs` to clarify that BasePass ships **no server**, Private Base's Branded Link Viewer serves all production Send/Request pages, and `web/{send,request}/` are local offline WASM verification harnesses.
   - Removed the custom `x-basepass-rows-chunk` header dependency from `web/send/portal.ts` (aligned with Private Base `link-core` at `f51b6f8f`).
   - Updated `crates/basepass-store/src/sends/mod.rs` and `crates/basepass-store/src/requests/{mod.rs,codec.rs}` to use `link_core::DEFAULT_LINK_BASE` (`https://privatebase.io/s/`) and pass `link_base: Option<String>` (`None` by default) to Private Base so `BrandedViewerConfig` / `hosted_viewer_host` apply without triggering `E7824`. Verified end-to-end in `crates/basepass-store/tests/branded_viewer.rs`.
   - Added missing `--logo`, `--logo-dark`, and `--favicon` flags to `pb viewer preview` in `web/branded-viewer/scripts/publish-viewer.sh`.
5. **BLOCKER-5 — `viewer_branding` Wiring, Shared Project Constants & `.gitignore`:**
   - Exported `pub mod viewer_branding;` and `BrandedViewerConfig` / `ENV_PRIVATEBASE_VIEWER_*` from `crates/basepass-store/src/lib.rs`.
   - Centralized `DEFAULT_PRIVATEBASE_*` / `ENV_PRIVATEBASE_*` constants in `crates/basepass-core/src/project.rs` and deduplicated `basepass-store` and `basepass-wasm`.
   - Confirmed `crates/basepass-win-plugin` is discovered by root workspace glob `members = ["crates/*", "xtask"]` and merged Apple, Android, Web (`web/dist/`), and Playwright (`e2e/web/{playwright-report,test-results}/`) ignores into `.gitignore`.

### Security Findings Disposition (`SEC-01`..`SEC-11`)

| ID | Summary | Disposition |
| --- | --- | --- |
| **SEC-01** | Pre-approval decrypt / missing trash & post-approval lock re-check in `ipc_server.rs` | **Fixed** (`crates/basepass-app/src/desktop/ipc_server.rs`, `tests/ipc_hardening.rs`) |
| **SEC-02** | `IpcRequest::Lock` did not cancel pending IPC approvals | **Fixed** (`approvals.cancel_all()` on lock) |
| **SEC-03** | IPC credential file symlink TOCTOU & Windows `icacls` PATH/ACL hardening | **Fixed** (`crates/basepass-platform/src/ipc/credentials.rs`: Unix `O_NOFOLLOW` + open-FD owner/mode checks; Windows `%SystemRoot%\System32\icacls.exe` + user SID + pre-write temp/dir ACLs) |
| **SEC-04** | Missing process dumpability hardening on CLI/MCP/native-host/win-plugin binaries | **Fixed** (`basepass_platform::hardening::harden_current_process()` called in `basepass-cli`, `basepass-mcp`, `basepass-native-host`, `basepass-win-plugin`) |
| **SEC-05** | MCP `stashed_secret` concurrent disclosure race | **Fixed** (per-`(ItemId, field)` queue + `secret_disclosure_lock` in `basepass-mcp`) |
| **SEC-06** | Unbounded HIBP range response body read | **Fixed** (2 MiB cap via `content_length` + streaming `chunk().await` in `crates/basepass-watchtower/src/hibp/mod.rs`) |
| **SEC-07** | `basepass-ffi` `reveal_credential` / `generate_totp` missing `is_deleted()` check | **Fixed** (`crates/basepass-ffi/src/vault.rs`) |
| **SEC-08** | Travel mode purge state file size cap & symlink traversal | **Fixed** (1 MiB cap + Unix mode check + `fs::symlink_metadata` in `crates/basepass-store/src/travel/purge.rs`) |
| **SEC-09** | `web/` server/header assumptions & branded viewer architecture | **Fixed** (see BLOCKER-4) |
| **SEC-10** | `basepass-win-plugin` `unsafe` discipline | **Verified** (`unsafe` strictly confined to `#[cfg(windows)]` with scoped `#[allow(unsafe_code)]` and `// SAFETY:` comments) |
| **SEC-11** | Extension security hardening (`PRF`, CBOR `authData`, `userGesture`, concealed copy) | **Verified** (all 5 new tests in `extension/tests/security_hardening.test.ts` pass) |

### Additional Real Defects Found & Fixed During Gate Execution

1. **iOS/Android `SIGBUS` Stack Overflow on `ML-DSA-65` Keygen (`crates/basepass-ffi/src/vault.rs`):** Running `BasePassUnitTests` on real iOS 26.0 Simulator uncovered a `SIGBUS` stack overflow when UniFFI polled `FfiVaultHandle::open_mobile` directly on Swift's 512 KiB cooperative worker thread during `ml_dsa::SigningKey::<MlDsa65>::from_seed`. Fixed by offloading `open_mobile` and all 4 `passkey_*` FFI futures onto a dedicated 2-thread Tokio worker runtime with an **8 MiB per-thread stack**.
2. **Swift SDK Rename (`platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift`):** Updated `prepareInterfaceForPasskeyRegistration(_:)` to `prepareInterface(forPasskeyRegistration:)` for Xcode 26 / iOS 26 SDK compliance.
3. **Swift & Kotlin Token Emitter Parameter Shadowing (`xtask/src/tokens/emit.rs`):** `palette(dark: ...)` shadowed `Self.dark` / `this.dark` with the `dark: Bool`/`Boolean` parameter, preventing `BasePassTokens.swift` from compiling under `xcodebuild`. Fixed in `emit.rs` (`Self.light`/`Self.dark`/`Self.lightContrast`/`Self.darkContrast` for Swift and `this.*` for Kotlin) and regenerated tokens cleanly (`xtask tokens --check` passes).
4. **Search Index Hydration Race on Initial Watch Snapshot (`crates/basepass-store/src/watch.rs`):** `install_internal_items_watch` previously skipped `idx.mark_dirty()` on the initial `WatchEvent::Rows(_)`, causing rows synced between `initialize_unlocked` and watch activation to be invisible to `search()`. Fixed to always mark `idx.mark_dirty()` on initial snapshot without emitting a spurious `ItemsChanged` broadcast, and updated `e2e_desktop_vault.rs` to wait on the reactive search watch rather than racing raw SQLite reads.
5. **Headless Rune Test Clock & Exit-Track Settling (`crates/basepass-app/tests/e2e_desktop_rune.rs`):** Fixed `settle_runtime` to render one frame before `rt.settle_all()` (so Escape exit tracks register before settling) and `assert_clean_frame_at_rest` to call `s.poll(s.clock, tx)` rather than mutating `s.clock` to hardcoded `100.0`.
6. **Playwright TypeScript Config (`e2e/web/tsconfig.playwright.json`, `e2e/web/tests/node-builtins.d.ts`):** Included `tests/node-builtins.d.ts` with `"types": []` and added `mkdtempSync`/`rmSync`/`node:os` declarations so `tsc --noEmit -p tsconfig.playwright.json` passes cleanly without requiring `@types/node`.
7. **Contract §6.1.1 Erratum Recorded:** `docs/contracts/wave-5.md §6.1.1` transposed the `ASPasskeyAssertionCredential` initializer argument order; `platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift` matches the real Xcode 26 `AuthenticationServices` SDK signature (`init(userHandle:relyingParty:signature:clientDataHash:authenticatorData:credentialID:)`) and compiles cleanly under `xcodebuild`.

---

## 4. NOT RUN Checks & Exact Reasons

| Check | Status | Reason |
| --- | --- | --- |
| **Android NDK / `cargo check -p basepass-ffi --target aarch64-linux-android`** | **NOT RUN** | Android NDK toolchain (`aarch64-linux-android-clang`) is not installed on Mac `333`; per machine rules, no toolchains were installed. |
| **Android Gradle Build, Robolectric Unit Tests & Emulator Instrumented Tests** | **NOT RUN** | No Android SDK / NDK / emulator available on Mac `333`. (Kotlin UniFFI bindings were generated and inspected, and all Android XML manifests/resources passed `xmllint --noout`.) |
| **Windows MSVC Build (`cargo check -p basepass-win-plugin --target x86_64-pc-windows-msvc`)** | **NOT RUN (ENV BLOCKED)** | Rust target is installed, so it was attempted; transitive C build script `aws-lc-sys 0.48.0` requires Windows SDK `<windows.h>` headers absent on macOS. Host-side `basepass-win-plugin` unit/protocol tests (`9/9`) ran and passed. |
| **Windows 11 COM / MSIX Plugin Runtime & End-to-End Tests** | **NOT RUN** | No Windows 11 runner on Mac `333`. (`platforms/windows/AppxManifest.xml` passed `xmllint --noout` and protocol manifest assertions.) |
| **`cargo deny check`** | **NOT RUN** | `cargo-deny` is not installed on Mac `333`. Mitigated via manual `cargo metadata` license verification (983 crates, 0 GPL/AGPL/LGPL/SSPL/BUSL) and `cargo audit`. |
| **Playwright `chromium-extension` Project (4 specs)** | **NOT RUN** | Full `chromium-1260` (`Google Chrome for Testing`) binary required by `@playwright/test@1.61.0` is not present in `~/Library/Caches/ms-playwright/` (only `chromium_headless_shell-1260` and `webkit-2413` match). Per machine rules, no browsers were downloaded. `chromium-portals` (`2/2`) and `webkit-portals` (`2/2`) ran and passed. |
| **Xcode Signed App / Safari Web Extension Archive & UI Tests** | **NOT RUN** | No Apple Developer signing certificate / provisioning profile on Mac `333` (`CODE_SIGNING_ALLOWED=NO` used for iOS Simulator unit tests and macOS `arm64` build). |

---

## 5. Post-Quantum vs Still-Classical Cryptography Summary

### Post-Quantum & Hybrid Primitives (Everywhere BasePass Controls the Protocol)
- **Vault at Rest & Sync:** `XChaCha20-Poly1305` / `AES-256-GCM-SIV` (256-bit symmetric AEAD), `BLAKE3`, `Argon2id` (`64 MiB` desktop / `19 MiB` mobile low-memory profile), and Private Base `sealed-envelope` (`X-Wing` = `ML-KEM-768 + X25519`).
- **Desktop ↔ CLI / Native Host / Windows Plugin / Extension IPC:** `X-Wing` (`ML-KEM-768 + X25519`, `KEM_ALG_XWING_V1`) authenticated pairing with 6-digit SAS verification, persistent OS-keyring-wrapped server seed, and `XChaCha20-Poly1305` transport framing.
- **Branded Link Viewer, Sends & Requests:** Developer-signed theme release (`ML-DSA-65 + Ed25519`), `X-Wing` sealed request submissions, hybrid PQ link manifests, zero BasePass server.
- **Emergency Access, `.privatebase-backup`, `.pbevidence` & Agent Seats:** `X-Wing` key wrapping + hybrid `ML-DSA-65 + Ed25519` signatures via Private Base crates.
- **WebAuthn / FIDO2 Passkeys (Desktop, Extension, iOS, Android, Windows Plugin):** Strictly prefers FIPS 204 **`ML-DSA-65` (COSE `-49`)** and **`ML-DSA-44` (COSE `-48`)** whenever advertised in `pubKeyCredParams`.
- **Watchtower Opt-In HIBP:** Post-quantum TLS (`rustls` `X25519MLKEM768`) with `Add-Padding: true` and 2 MiB bounded response streaming.

### Classical Primitives Retained Only Where External Protocols Mandate Them
- **WebAuthn Relying Party Fallbacks:** `ES256` (COSE `-7`) and `EdDSA` (COSE `-8`) / `Ed25519` (COSE `-19`), emitted only when an external RP omits ML-DSA algorithms, and explicitly badged as `"Classical"` in UI.
- **OpenSSH Agent & Git `SSHSIG` (`basepass-ssh`):** `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and RFC 8332 `rsa-sha2-256`/`rsa-sha2-512` (legacy SHA-1 `ssh-rsa` is strictly rejected).
- **External Import/Export Formats (`basepass-import`):** Bitwarden encrypted JSON (`PBKDF2-SHA256`/`Argon2id` + `AES-256-CBC` + `HMAC-SHA256`), KeePass KDBX 4.1, and FIDO CXF JSON; imported secrets are immediately re-encrypted into BasePass's PQ vault and raw buffers are zeroized.
- **HIBP Range Prefix:** First 5 hex characters of `SHA-1` as required by the HIBP k-anonymity API (opt-in only).

---

## 6. Known Gaps & Operational Follow-Ups

1. **Production Branded Link Viewer Key Provisioning:** `BrandedViewerConfig::default()` intentionally leaves `key_id: None` until the repository owner provisions the developer viewer signing key (`pb viewer keys create`), publishes theme release `seq = 1` (`pb viewer publish` from `web/branded-viewer/`), and optionally configures a custom domain (`BASEPASS_PRIVATEBASE_VIEWER_KEY_ID` / `BASEPASS_PRIVATEBASE_VIEWER_HOST`).
2. **CI Matrix Verification:** Run Android Gradle + NDK (`aarch64-linux-android` / `armv7-linux-androideabi` / `x86_64-linux-android`), Windows 11 MSVC + `basepass-win-plugin` COM/MSIX, Linux (`secret-service` / `fido2`), `cargo-deny`, and Playwright `chromium-extension` on their respective GitHub Actions CI runners.
3. **macOS Universal (`x86_64`) Slice:** `platforms/apple/Scripts/build-xcframework.sh` builds `aarch64-apple-darwin` (Apple Silicon); add `x86_64-apple-darwin` lipo slice if Intel macOS distribution is required.
4. **Upstream `cargo audit` Advisories:** Track upgrades for `ssh-key` (`crypto-bigint >= 0.7.6`, `rsa >= 0.10.0`) and Private Base's Linux `keyring`/`secret-service` (`zbus >= 5.19.2` / `zvariant`).

---

## 7. Private Base Upstream Asks (`BaseDatum/privatebase`)

1. **Optionalize `axum` / `relay-server` in `privatebase-sync-engine`:** Even with `mcp` off by default, `privatebase-sync-engine` unconditionally depends on `axum` and `relay-server`, pulling `axum` into `basepass-app`, `basepass-ffi`, `basepass-cli`, and `basepass-agent`. Gating `relay-server`/`axum` behind an opt-in feature will further shrink mobile FFI binaries and attack surface.
2. **Upgrade Linux `secret-service` / `zbus` in `encrypted-sqlite` (`keyring 3.6.3`):** Addresses newly published `RUSTSEC-2026-0740`, `RUSTSEC-2026-0724` (`zbus 4.4.0`), and `RUSTSEC-2026-0741` (`zvariant 4.2.0`).
3. **All-Zero Passkey PRF Error Classification (`E2006` vs `E7204`):** In `privatebase@f51b6f8f`, `parse_and_strip_credential_json` discards an all-zero 32-byte PRF output as `None`, causing `PasskeyPrfKeyGate::enroll_secret` to return `DeviceKeysError::BiometricUnavailable` (`E7204`) instead of reaching its explicit `DeviceKeysError::PasskeyPrfMismatch` (`E2006`) check. Returning `E2006` for all-zero PRF outputs would align runtime behavior with the M22 documentation.
4. **Heap-Allocate Large `ML-DSA-65` Keygen Temporaries in `sealed-envelope`:** Boxing large `ML-DSA-65` matrices in `signing_key_from_seeds` would protect mobile callers even when invoked directly on 512 KiB iOS/Android threads (mitigated on BasePass's side via the 8 MiB worker runtime in `basepass-ffi`).
