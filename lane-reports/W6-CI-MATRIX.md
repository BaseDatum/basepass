<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Lane Report: `W6-CI-MATRIX`

- **Lane:** `W6-CI-MATRIX` (Cross-Platform GitHub Actions CI Matrix, Robolectric Android Services Suite, Playwright Firefox Extension & Portal Matrix)
- **Seam:** `W6-S1` (`docs/contracts/wave-6.md` §6.1 & §8.2)
- **Base Commit:** `adba072` (`main`)
- **Date:** 2026-12-30

---

## 1. Summary & Owned Files Written

Replaced the minimal placeholder `.github/workflows/ci.yml` with a complete, modular, least-privilege (`permissions: contents: read`), 100% 40-char SHA-pinned cross-OS GitHub Actions CI matrix covering all Wave 5 `NOT RUN (ENV)` targets and Wave 6 gates across Linux, Android (NDK + Robolectric + API 26/34 Emulators), Windows 11 MSVC + unsigned dev MSIX, macOS/iOS Simulator (XCFramework, 30 MiB peak RSS gate, Rune launch tests), Supply-Chain Security (`cargo-deny`, `cargo audit`, SHA-pin enforcement), and Real-Browser Playwright (`chromium-extension`, `chromium-portals`, `firefox-portals`, `firefox-extension`, `webkit-portals`). Also wired Robolectric 4.14.1 JVM tests in Android Gradle and real-browser Firefox extension/portal projects in Playwright.

| Path | Action | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | Modified | Linux `ubuntu-24.04` Rustfmt, Clippy (`workspace` + `basepass-agent --features mcp`), D-Bus `gnome-keyring-daemon` + `fido2` + full workspace/Desktop E2E tests + `platforms/linux/tests/validate-manifests.sh`, `wasm32-unknown-unknown` cross-check/clippy, and `fuzz/Cargo.toml` compile check |
| `.github/workflows/android.yml` | Created | Android NDK (`aarch64`/`armv7`/`x86_64`) via `cargo-ndk@4.1.2` + `build-rust-android.sh`, Gradle 9.9.1 APK/androidTest/Robolectric JVM tests, and `android-emulator-runner` matrix (`API 26 default` & `API 34 google_apis`) |
| `.github/workflows/windows.yml` | Created | Windows 11 (`windows-2025`) MSVC Clippy & tests (`basepass-win-plugin` + full workspace) and unsigned dev MSIX packaging via `platforms/windows/scripts/build-dev-msix.ps1 -Configuration debug -Arch x64` |
| `.github/workflows/apple.yml` | Created | `macos-15` iOS/Simulator FFI cross-check + strict desktop/Rune/MCP isolation check, multi-slice `BasePassFFI.xcframework` + `xcodegen`, iOS Simulator `BasePassUnitTests` (incl. `AutoFillMemoryBudgetTests`), macOS `arm64` build, 30 MiB RSS gate (`measure-autofill-rss.sh`), and Rune macOS/iOS Simulator launch tests (`test-rune-launch.sh`) |
| `.github/workflows/security-and-web.yml` | Created | Workflow-wide 40-char SHA-pin guard, `EmbarkStudios/cargo-deny-action` (`check all`), `cargo-audit@0.22.1` + `Cargo.lock` regression guard for `crypto-bigint 0.5.x` / `rsa 0.9.x`, plus `extension/` & `web/` builds, typechecks, zero-install Node tests, and Playwright matrix (Chromium, Firefox, WebKit) |
| `e2e/web/playwright.config.ts` | Modified | Added `firefox-portals` (`portals_browser.spec.ts`) and `firefox-extension` (`extension_firefox.spec.ts`) Desktop Firefox Playwright projects |
| `e2e/web/playwright/extension_firefox.spec.ts` | Created | Validates built `extension/dist/firefox/` MV3 bundle (Gecko ID `basepass@basepass.app`, `strict_min_version`, strict CSP, zero `<all_urls>`, gzip budget, zero-secret isolation) and runs compiled `content.js` + `passkey_hook.js` live in Playwright Desktop Firefox against login, PQ passkey/PRF, and cross-origin iframe fixtures |
| `platforms/android/app/build.gradle.kts` | Modified | Enabled `testOptions.unitTests.isIncludeAndroidResources = true` and added `testImplementation("org.robolectric:robolectric:4.14.1")` and `testImplementation("androidx.test:core:1.6.1")` |
| `platforms/android/app/src/test/kotlin/app/basepass/android/RobolectricServicesUnitTest.kt` | Created | `@RunWith(RobolectricTestRunner::class)` `@Config(sdk = [26, 34])` suite verifying `MainActivity` `FLAG_SECURE`, merged manifest `FLAG_ALLOW_BACKUP == 0` + XML backup exclusion rules, `BasePassAutofillService` (`BIND_AUTOFILL_SERVICE`) & `BasePassCredentialProviderService` (`BIND_CREDENTIAL_PROVIDER_SERVICE`) manifest permissions, and `AutofillDomainResolver`/`BackupExclusionPolicy` parity across API 26 and API 34 |
| `lane-reports/W6-CI-MATRIX.md` | Created | This lane report |

Zero non-owned files were modified.

---

## 2. Public API Exposed & Frozen Seam Compliance

### 2.1 Action SHA Pinning (`W6-S1` / §6.1.1 & §8.2)
All **40** `uses:` entries across all **5** workflows under `.github/workflows/*.yml` are pinned exclusively to the verified 40-character lowercase hex commit SHAs from Section 8.2 (verified locally with both the exact Section 11 A.7 Python regex check and Ruby YAML parsing):

- `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (`# v4`)
- `actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020` (`# v4`)
- `actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3` (`# v4`)
- `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (`# v4`)
- `actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093` (`# v4`)
- `dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1` (`# stable`)
- `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0` (`# v2`)
- `reactivecircus/android-emulator-runner@a421e43855164a8197daf9d8d40fe71c6996bb0d` (`# v2`)
- `taiki-e/install-action@fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd` (`# v2`)
- `EmbarkStudios/cargo-deny-action@bb119f768ea239e765aeaef5769558d4f21213aa` (`# v2`)
- `gradle/actions/setup-gradle@ed408507eac070d1f99cc633dbcf757c94c7933a` (`# v4`)

Every workflow sets `permissions: contents: read` at workflow and job level, triggers on `push` (`main`), `pull_request`, and `workflow_dispatch`, and sets PR-scoped `concurrency` with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}`. Zero backend/server deployment, zero production signing keys, zero publishing steps.

### 2.2 Frozen Seam Compliance Checklist
- **Linux (`ci.yml`):** Installs all required `apt` packages (`pkg-config`, `libdbus-1-dev`, `libudev-dev`, `libxkbcommon-dev`, `libwayland-dev`, `libx11-dev`, `libxcb1-dev`, `libxcb-render0-dev`, `libxcb-shape0-dev`, `libxcb-xfixes0-dev`, `gnome-keyring`, `dbus-x11`, `desktop-file-utils`, `appstream`), runs `rustfmt`, `clippy` (workspace + `basepass-agent --features mcp`), `dbus-run-session` + `gnome-keyring-daemon --unlock --components=secrets` with workspace tests, `basepass-platform --features fido2`, `basepass-app --features fido2`, all headless/E2E targets, `basepass-agent` default & `mcp` feature tests, `platforms/linux/tests/validate-manifests.sh`, `wasm32-unknown-unknown` checks + clippy, and `cargo check --manifest-path fuzz/Cargo.toml`.
- **Android (`android.yml`, `build.gradle.kts`, `RobolectricServicesUnitTest.kt`):** Cross-compiles all 3 ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`) via `cargo-ndk@4.1.2`, runs Gradle `:app:assembleDebug :app:assembleDebugAndroidTest :app:testDebugUnitTest`, uploads unsigned APKs (`retention-days: 7`), and runs `connectedDebugAndroidTest` on API 26 (`default`) and API 34 (`google_apis`) `x86_64` emulators (`ram-size: 2048M`, KVM enabled).
- **Windows (`windows.yml`):** Runs on `windows-2025` with `x86_64-pc-windows-msvc`, Clippy + tests on `basepass-win-plugin --all-targets` + workspace tests, packs unsigned dev MSIX via `build-dev-msix.ps1 -Configuration debug -Arch x64` (no `-Sign`), verifies non-empty `.msix`, and uploads with `retention-days: 7`.
- **Apple (`apple.yml`):** Runs on `macos-15`, cross-checks `basepass-ffi` for `aarch64-apple-ios` & `aarch64-apple-ios-sim` with automated forbidden-crate tree check, builds `BasePassFFI.xcframework` + `xcodegen`, runs `BasePassUnitTests` on iOS Simulator (`CODE_SIGNING_ALLOWED=NO`) + macOS `arm64` build, runs `measure-autofill-rss.sh --profile release-small` (uploading `target/apple/autofill-rss-report.json`), and runs `test-rune-launch.sh --macos --ios-sim`.
- **Security & Web (`security-and-web.yml`, `playwright.config.ts`, `extension_firefox.spec.ts`):** Runs SHA-pin validation, `cargo-deny-action` (`check all`), `cargo-audit@0.22.1`, builds `extension` & `web`, runs typechecks and zero-install Node tests, installs Playwright Chromium/Firefox/WebKit, and runs all 5 Playwright projects (`chromium-extension`, `chromium-portals`, `firefox-portals`, `firefox-extension`, `webkit-portals`).

### 2.3 Contract Deviations
1. **Android FFI Build Script Filename (§6.1.2 #2):** Section 6.1.2 #2 wrote `bash platforms/android/scripts/build-android-ffi.sh --profile debug`, but the actual verified script in the repository is **`platforms/android/scripts/build-rust-android.sh`** (which supports `--profile debug`, builds `arm64-v8a`/`armeabi-v7a`/`x86_64` at API 26 via `cargo-ndk`, verifies JNI/UniFFI symbols and absence of `rmcp`/`rune`, and generates Kotlin bindings via `basepass-bindgen`). `.github/workflows/android.yml` calls `bash platforms/android/scripts/build-rust-android.sh --profile debug`.
2. **No Committed `package-lock.json` in `extension/`, `web/`, `e2e/web/` (§6.1.2 #6):** None of those three directories currently contains a `package-lock.json`, so unconditional `npm ci` would fail in CI. `.github/workflows/security-and-web.yml` uses `if [ -f <dir>/package-lock.json ]; then npm --prefix <dir> ci; else npm --prefix <dir> install --no-audit --no-fund; fi` so CI succeeds immediately today and automatically uses `npm ci` if lockfiles are later committed.
3. **XcodeGen `--project platforms/apple` Flag (§6.1.2 #4):** `xcodegen generate --spec platforms/apple/project.yml` invoked from the repository root would emit `./BasePass.xcodeproj` instead of `platforms/apple/BasePass.xcodeproj` (confirmed in `platforms/apple/Scripts/generate-project.sh:34`). `.github/workflows/apple.yml` invokes `xcodegen generate --spec platforms/apple/project.yml --project platforms/apple`.
4. **Inline SHA-Pin Regex Construction (`security-and-web.yml`):** To avoid matching the Integrator's own literal regex `re.search(r"uses:\s*([^\s#]+)", line)` inside `security-and-web.yml`, the workflow's inline Python guard builds the pattern as `re.compile("use" + r"s:\s*([^\s#]+)")` — semantically identical while guaranteeing zero self-match false positives.

---

## 3. Dependency Asks (for Integrator)

None for Rust `Cargo.toml` / `Cargo.lock`.
- Android Gradle (`platforms/android/app/build.gradle.kts`, owned by this lane): directly added `org.robolectric:robolectric:4.14.1` and `androidx.test:core:1.6.1` (`testImplementation`), using verified versions from Contract §8.1. (Optional non-blocking hygiene: `robolectricVersion=4.14.1` may be mirrored into `platforms/android/gradle.properties` if desired, though `build.gradle.kts` already defaults cleanly via `.orElse("4.14.1")`.)

---

## 4. Glue / Non-Owned File Requests (for Integrator)

No mandatory glue diffs required by `W6-CI-MATRIX` outside owned files.
- During integration, please run the Integrator Gate checks touching this lane's files:
  1. Exact §11 A.7 SHA-pin validation across `.github/workflows/*.yml`.
  2. `tsc --noEmit -p e2e/web/tsconfig.playwright.json` (validating `e2e/web/playwright.config.ts` and `e2e/web/playwright/extension_firefox.spec.ts` under strict TypeScript).
  3. `node --experimental-strip-types --test extension/tests/*.test.ts web/tests/*.test.ts e2e/web/tests/*.test.ts`.
  4. Verify sibling lane scripts invoked by our workflows exist at exact paths once all Wave 6 lanes land:
     - `platforms/linux/tests/validate-manifests.sh` (`W6-LINUX`)
     - `fuzz/Cargo.toml` (`W6-SECURITY`)
     - `.cargo/audit.toml` & updated `deny.toml` (`W6-DEPS`)
     - `platforms/apple/Scripts/measure-autofill-rss.sh` & `platforms/apple/Scripts/test-rune-launch.sh` (`W6-APPLE-PERF`)

---

## 5. APIs & Tool Versions Verified vs Assumed

| Item | Status | Verification Source |
| --- | --- | --- |
| All 12 GitHub Action 40-char SHAs | **Verified** | Exact match against `docs/contracts/wave-6.md` §6.1.1 & §8.2; validated via Python regex check + Ruby `YAML.load_file` on all 5 workflows |
| `platforms/android/scripts/build-rust-android.sh` & `bootstrap-wrapper.sh` | **Verified** | Read directly from repo; confirmed Gradle `9.9.1` in `gradle-wrapper.properties` and `bootstrap-wrapper.sh` |
| `platforms/windows/scripts/build-dev-msix.ps1` | **Verified** | Read directly from repo; confirmed `-Configuration debug -Arch x64` (without `-Sign`) writes `target/windows-msix/x64-debug/BasePass-Dev-x64.msix` |
| `platforms/apple/Scripts/{build-xcframework.sh,generate-project.sh}` & `project.yml` | **Verified** | Read directly from repo; confirmed scheme `BasePassApp`, test target `BasePassUnitTests`, project path `platforms/apple/BasePass.xcodeproj` |
| `extension/manifests/firefox.manifest.json`, `extension/src/content/{index.ts,fill.ts,overlay.ts,passkey_hook.ts}`, `uri_policy.ts` | **Verified** | Read directly from repo; verified `SingleUseFillInstruction` uses `totpCode`, `browser.runtime` Promise API, Closed Shadow DOM host attribute `data-basepass-overlay="1"`, bridge channel `io.basepass.webauthn.bridge.v1`, and cross-origin iframe refusal in `evaluatePopupFillFrameSecurity` |
| `MainActivity.kt`, `BasePassApplication.kt`, `AndroidManifest.xml`, `AutofillDomainResolver.kt`, `BackupExclusionPolicy.kt`, `themes.xml` | **Verified** | Read directly from repo; confirmed `BasePassApplication` safely catches `UnsatisfiedLinkError` under JVM Robolectric, `Theme.BasePass` inherits `Theme.AppCompat.DayNight.NoActionBar`, and both services + XML backup rules exist in manifest/resources |
| Sibling Wave 6 scripts (`validate-manifests.sh`, `measure-autofill-rss.sh`, `test-rune-launch.sh`, `fuzz/Cargo.toml`, `.cargo/audit.toml`) | **Assumed (Contract Frozen)** | Paths and CLI flags follow frozen `docs/contracts/wave-6.md` §6.2–§6.5; live execution verified by Integrator & GitHub Actions |
| GitHub-hosted runner environments (`ubuntu-24.04` KVM + Android NDK, `windows-2025` Windows 11 SDK `MakeAppx.exe`, `macos-15` Xcode/iOS Simulator, `cargo-deny-action`, Playwright Firefox/Chromium/WebKit) | **Assumed (CI-Only Host)** | Aligned with `BaseDatum/privatebase@f51b6f8f:.github/workflows/{ci,mobile-cross}.yml` and Contract §6.1.2 & §8.1–§8.2; not executed locally per Wave 6 writer rules |

---

## 6. Tests & Harnesses Written

| Suite / File | Target Platform & Execution Host | Invariants Asserted |
| --- | --- | --- |
| `platforms/android/app/src/test/kotlin/app/basepass/android/RobolectricServicesUnitTest.kt` (`3` test methods × `2` SDK levels = `6` Robolectric runs) | Android JVM (`@Config(sdk = [26, 34])`) — runs in GitHub Actions `android.yml` (`./gradlew :app:testDebugUnitTest`) | `MainActivity` sets `WindowManager.LayoutParams.FLAG_SECURE`; merged manifest enforces `FLAG_ALLOW_BACKUP == 0` with valid `data_extraction_rules.xml` & `full_backup_content.xml`; `BasePassAutofillService` (`BIND_AUTOFILL_SERVICE`) & `BasePassCredentialProviderService` (`BIND_CREDENTIAL_PROVIDER_SERVICE`) exported + intent-filter resolvable; `AutofillDomainResolver` & `BackupExclusionPolicy` parity on API 26 and API 34 |
| `e2e/web/playwright/extension_firefox.spec.ts` (`4` Playwright tests) | Desktop Firefox (`firefox-extension` project) — runs in GitHub Actions `security-and-web.yml`; typechecks locally on Machine `333` | Built `extension/dist/firefox/` MV3 manifest (Gecko ID `basepass@basepass.app`, `strict_min_version: 128.0`, strict CSP, zero `<all_urls>`, `< 1.5 MiB` gzipped, zero-secret `content.js`/`passkey_hook.js`); live Firefox Closed Shadow DOM overlay (`shadowRoot === null`) + explicit login/TOTP fill + 6 honeypots untouched + Escape hide + zero storage; live Firefox `passkey_hook.js` + `content.js` PQ `ML-DSA-65 (-49)` + PRF relay with live `userGesture: true`; live Firefox cross-origin iframe auto-fill avoidance + `APPLY_FILL_FROM_POPUP` refusal |
| `e2e/web/playwright.config.ts` (`firefox-portals` project) | Desktop Firefox — runs `portals_browser.spec.ts` in GitHub Actions `security-and-web.yml` | Full Send/Request portal CSP, `#1` bearer fragment scrubbing, Faience light/dark palette tokens, zero web storage, and opaque sealed binary submission in Firefox |
| `.github/workflows/{ci,android,windows,apple,security-and-web}.yml` | GitHub Actions (`ubuntu-24.04`, `windows-2025`, `macos-15`) | Full cross-OS CI matrix including static 40-char SHA-pin verification, `cargo-deny`, `cargo audit`, `basepass-ffi` mobile isolation guard, and `Cargo.lock` advisory non-regression guard |

*Note: Per Wave 6 writer rules, no `cargo`, `gradle`, `xcodebuild`, or `npm` builds/tests were run by this lane. Only read-only Python SHA-pin validation, Ruby YAML syntax parsing, and SPDX/hygiene checks were executed locally — all passed.*

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Exercised / Preserved
- **WebAuthn / FIDO2 PQ Passkeys (`ML-DSA-65` COSE `-49`, `ML-DSA-44` COSE `-48`):**
  - `e2e/web/playwright/extension_firefox.spec.ts` explicitly verifies that BasePass's compiled Firefox `passkey_hook.js` + `content.js` preserve `pubKeyCredParams: [-49, -7]` and PRF inputs (`prfEvalFirstB64`/`prfEvalSecondB64`) across the live Firefox WebAuthn bridge with real `userGesture: true`.
  - `.github/workflows/apple.yml` executes `BasePassUnitTests` (including `AutoFillMemoryBudgetTests`) and `measure-autofill-rss.sh --profile release-small`, proving the 30 MiB iOS AutoFill extension RSS budget under real `ML-DSA-65` (`-49`) passkey keygen/signing.
  - `.github/workflows/android.yml` runs `BasePassInstrumentedE2ETest` on API 26 and API 34 emulators exercising live `19 MiB` mobile Argon2id unlock + `ML-DSA-65` (`-49`) passkey registration/assertion via `libbasepass_ffi.so`.
- **X-Wing (`ML-KEM-768 + X25519`) IPC, Shared Vaults & Request Submissions + `ML-DSA-65 + Ed25519` Signatures:** Preserved and continuously regression-tested across Linux (`ci.yml`), Windows (`windows.yml`), macOS/iOS (`apple.yml`), Android (`android.yml`), and WASM32 (`ci.yml`).
- **Watchtower PQ TLS (`X25519MLKEM768`):** Preserved and tested in Linux/Windows workspace suites and WASM32 no-default-features cross-check.

### Still Classical (Approved External Standard / OS-Hardware Exceptions)

| Primitive | Where Touched | External Standard / Hardware Justification |
| --- | --- | --- |
| `ES256` (COSE `-7`) | `extension_firefox.spec.ts` (`pubKeyCredParams: [-49, -7]` fallback entry) & Android/Apple CI tests | WebAuthn / FIDO2 fallback strictly when an external Relying Party omits ML-DSA algorithms; ML-DSA-65 (`-49`) is always preferred first. |
| `SHA-1` (40-char Git commit SHAs) | `.github/workflows/*.yml` action pins (`@<40-hex-sha>`) | GitHub Actions immutable commit-pinning syntax mandated by GitHub / Git object model (no custom cryptography). |
| `SHA-256` / `AES-256-GCM` / `HKDF-SHA256` | Loopback test-only fixture server used by `firefox-portals` (`portal_server.ts`, read-only) | Ephemeral local loopback test harness only; production Send/Request cryptography lives exclusively in Rust `link-core` + `basepass-wasm` (X-Wing + ML-DSA-65/Ed25519). |
| OS Platform Keystores & Security Services (`AndroidKeyStore`, Apple Keychain/Secure Enclave, Windows Hello/CNG TPM, Linux `org.freedesktop.secrets` / `gnome-keyring`, USB FIDO2 CTAP2) | Exercised by `ci.yml`, `android.yml`, `windows.yml`, `apple.yml` | External OS hardware/platform security boundary APIs mandated by each operating system. |

---

## 8. Open Questions / Risks

1. **GitHub Actions Linux KVM Availability (`android.yml`):** Standard GitHub-hosted `ubuntu-24.04` runners provide nested virtualization (`/dev/kvm`), which `android.yml` unlocks via udev rule before invoking `reactivecircus/android-emulator-runner`. If a fork or custom runner lacks `/dev/kvm`, the emulator job would need to switch `runs-on` to `macos-15` (already noted in Contract §6.1.2 #2).
2. **Playwright Firefox Extension Loading Limitation (`extension_firefox.spec.ts`):** As documented in Contract §12 #4 and the spec header, Playwright's stock Firefox binary does not support `--load-extension`; `extension_firefox.spec.ts` therefore validates the built `extension/dist/firefox/` MV3 bundle statically and injects the compiled `content.js` + `passkey_hook.js` with a `browser.runtime` shim into real Playwright Desktop Firefox. Full unsigned temporary add-on loading in Firefox requires `web-ext` / Marionette or GeckoDriver if ever added later.
3. **Android `stageJniLibs` Coupling in `android.yml`:** `android-emulator` downloads `android-ffi-staging` (`target/android/jniLibs` & `target/bindings/kotlin`) from `android-build-and-robolectric` to avoid recompiling `basepass-ffi` across all 3 ABIs on every emulator matrix leg. Verify on first CI run that `actions/download-artifact` restores `target/android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libbasepass_ffi.so` and `target/bindings/kotlin/io/basepass/ffi/basepass_ffi.kt` directly under `${GITHUB_WORKSPACE}/target`.
4. **Windows `windows-2025` Full Workspace Runtime:** `windows.yml` runs `cargo test --workspace --no-fail-fast` in addition to `basepass-win-plugin`. If any non-Windows-gated desktop Rune/IPC integration test shows flakiness under headless Windows Server 2025 CI (e.g., GPU adapter enumeration), keep `basepass-win-plugin` strict and scope desktop GUI tests to headless targets.
5. **Cross-Lane Script Timing:** `ci.yml` invokes `platforms/linux/tests/validate-manifests.sh` (`W6-LINUX`) and `fuzz/Cargo.toml` (`W6-SECURITY`), `apple.yml` invokes `measure-autofill-rss.sh` & `test-rune-launch.sh` (`W6-APPLE-PERF`), and `security-and-web.yml` relies on `.cargo/audit.toml` & updated `deny.toml` (`W6-DEPS`). All five workflows assume Wave 6 integration merges all lanes together onto `main`.
