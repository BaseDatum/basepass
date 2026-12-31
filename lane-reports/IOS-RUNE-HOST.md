# Arxiph iOS Rune Host Migration Report

## 1. What Was Wrong

TestFlight build `0.1.0 (202612311112)` did **not** ship the real Rune Arxiph application (`crates/arxiph-app`). Specifically:

1. `platforms/apple/ArxiphApp/RuneHostBridge.swift` hard-coded `DefaultRuneHostBridge.isRuneSurfaceAvailable = false`, and `RuneHostContainerView` unconditionally rendered the 920-line Wave-5 SwiftUI stand-in `VaultHostView`.
2. `crates/arxiph-app/src/lib.rs` had a crate-wide `#![cfg(not(target_os = "ios"))]` gate and `crates/arxiph-app/Cargo.toml` placed core crates (`arxiph-store`, `arxiph-import`, `arxiph-watchtower`, `arxiph-ssh`, `arxiph-agent`, `privatebase`, `tokio`) under `cfg(not(target_os = "ios"))`.
3. `ArxiphAppMain.swift` eagerly opened the SQLite vault on launch via `AppSessionModel.bootstrapVaultIfNeeded()` and skipped Wave-13 first-run onboarding entirely—opening straight into an unlocked vault with no master password configured. Once locked, the owner had no password to unlock it, and almost all desktop features (Wave-13 onboarding, Recovery Kit, Watchtower, Sends, Requests, Passkeys management, Shared Vaults, Agent Seats, Audit Trail, Travel Mode, Emergency Access, Import/Export, Recovery Center, Sync diagnostics) were absent.

---

## 2. How Rune Is Now Hosted on iOS

`ArxiphApp` now embeds and renders the exact same Rune application (`crates/arxiph-app`) as desktop, using Rune's `ios/RuneView` (`rune::ios::view_app`) while keeping the AutoFill Credential Provider extension 100% Rune-free:

- **Pure-Rust `crates/arxiph-app` (`#![forbid(unsafe_code)]`)**:
  - Removed `#![cfg(not(target_os = "ios"))]` and enabled cross-platform core crates on iOS while keeping desktop-only daemon crates (`arxiph-mcp`, `arxiph-proxy`, `rmcp`, `axum`, `privatebase-native`, desktop `arxiph-platform/ipc`) gated to non-iOS targets via `crates/arxiph-app/src/desktop/ios_stubs.rs`.
  - Added `crates/arxiph-app/src/mobile_bridge.rs` (`MobileHostHooks`) and shared entry points `prepare_mobile_live_state(db_path)` + `build_mobile_app(initial)` used identically by both `arxiph-ios-host` and `crates/arxiph-app/src/bin/arxiph-ios-sim.rs`.
  - `prepare_mobile_live_state` synchronously checks `vault_initial_onboarding_stage(&db_path)`: a fresh vault always enters `VaultSession::Onboarding` at `OnboardingStep::Welcome` (never auto-unlocked), and an already-onboarded vault always enters `VaultSession::Locked`.
  - `VaultWorkerHandle::spawn_with_keystore` allocates an explicit `8 MiB` thread stack so ML-DSA-65 / X-Wing / Recovery Kit operations never hit iOS's `512 KiB` default pthread stack limit.
- **Thin C/UIKit FFI boundary crate (`crates/arxiph-ios-host`)**:
  - Compiles as `staticlib` (`libarxiph_ios_host.a`) into `platforms/apple/Generated/ArxiphRuneHost.xcframework` (`aarch64-apple-ios` + `aarch64-apple-ios-sim`) via `platforms/apple/Scripts/build-rune-xcframework.sh`.
  - Exports `arxiph_ios_rune_configure`, `arxiph_ios_rune_create_view` (returning `+1` retained `RuneView *` from `rune::ios::view_app`), `arxiph_ios_rune_lock`, `arxiph_ios_rune_register_apns`, `arxiph_ios_rune_handle_push_wake`, `arxiph_ios_rune_run_bounded_sync`, and Rune's built-in `rune_ios_view_*` lifecycle symbols.
  - Bridges Apple Keychain access group sharing (`8H548FVL95.com.arxiph.shared`, `KeychainSharingRole::Owner`), Face ID / Touch ID (`ArxiphAppleBiometricProvider`), Apple Passkey PRF (`ArxiphApplePasskeyAuthenticator`), iCloud backup exclusion (`excludeSensitiveSidecarsFromBackup`), and `ASCredentialIdentityStore` AutoFill identity sync into `arxiph_app::mobile_bridge`.
- **Native Swift Shell (`platforms/apple/ArxiphApp/`)**:
  - `platforms/apple/ArxiphApp/RuneView/` embeds Rune's `RuneHostView`, `RuneViewController`, `RuneViewHandle`, and `RuneHostLifecycle` (adapted from pinned Rune `9f5126a8ce8e92dda7b061b36487900e30b3219a`).
  - `RuneHostBridge.swift` sets `DefaultRuneHostBridge.isRuneSurfaceAvailable = true` on iOS, wires `ArxiphRuneNativeBridge.shared` before view creation, and mounts `RuneHostView(...).ignoresSafeArea()`.
  - `VaultHostView.swift` (920-line Wave-5 SwiftUI vault UI) was deleted and replaced with a minimal `RuneHostErrorView` crash/unavailable fallback only.
  - `ArxiphAppMain.swift` retains only native iOS host hooks where Rune cannot run: `PrivacyShieldOverlay` (on `scenePhase` / `willResignActive` / `didEnterBackground`), `BGTaskScheduler` (`com.arxiph.ios.sync`), APNs remote notification registration & silent push wake forwarding (`arxiph_ios_rune_register_apns` / `arxiph_ios_rune_handle_push_wake`), `.onOpenURL` (`RuneViewHandle.openURL`), and App Group / Keychain bootstrap. It no longer opens a competing `VaultCoordinator` handle on foreground launch.
  - `Info.plist` enables `CADisableMinimumFrameDurationOnPhone = true` (120 Hz ProMotion).
  - **Strict AutoFill Isolation**: `project.yml` links `ArxiphRuneHost.xcframework` **only** into `ArxiphApp` (`destinationFilters: [iOS]`). `ArxiphFFI.framework`, `ArxiphShared.framework`, and `ArxiphCredentialProvider.appex` remain 100% Rune-free.

---

## 3. Phone Layout & iOS UX Changes (`crates/arxiph-app`)

- **Compact Phone Navigation & Reachability**: Below `640 pt`, `views/responsive.rs` replaces the desktop 3-pane split with a full-width list/feature pane, 5-tab bottom bar (`Vault`, `Generator`, `Sends`, `Watchtower`, `Settings`), top action bar (Navigation Drawer button, Arxiph brand lockup, `+` New Item picker, Search toggle, Lock), swipe actions (`SwipeRow`), push-style Detail pane with Back button and Actions Sheet, and an edge-swipeable Navigation `Drawer` hosting the full desktop sidebar so every desktop section is reachable on phone.
- **Safe Areas & Full-Bleed Chrome**:
  - `views/lock_screen.rs` and `views/onboarding/mod.rs` now consume `cx.safe_area()` (top Dynamic Island, bottom Home Indicator, horizontal landscape insets) and suppress the `38 pt` desktop `titlebar_row` whenever `safe[0] > 0.0`, letting the Faience background flow seamlessly edge-to-edge behind the status bar.
  - `views/workspace.rs`, `views/lock_screen.rs`, and `desktop/security.rs` offset bottom status and concealed-clipboard countdown toasts above both `safe[2]` (Home Indicator) and the phone bottom tab bar (`+72 pt` clearance).
- **Keyboard Avoidance (`Cx::keyboard_inset()`)**:
  - Wired `cx.keyboard_inset()` into `views/onboarding/mod.rs`, `views/lock_screen.rs`, and `views/responsive.rs` (both `compact_phone_shell` and `medium_tablet_shell`).
  - When the iOS soft keyboard is visible on phone list/feature views, the bottom tab bar hides and a keyboard spacer (`responsive/phone-kb-spacer`) shrinks the scroll viewport cleanly above the keyboard.
- **Touch Targets (`>= 44 pt`)**:
  - Enforced `metrics::TOUCH_TARGET_MIN` (`44 pt`) on compact lock-screen inputs and secondary buttons (`lock/password`, `lock/unlock-btn`, `lock/biometric-btn`, `lock/passkey-btn`, `lock/recovery-btn`), and raised compact Recovery Kit 3-word confirmation inputs (`38 pt -> 44 pt`) and submit button (`42 pt -> 44 pt`).
- **Onboarding & First-Run Invariant**:
  - Suppressed premature `ApplyLockConfig` calls during `OnboardingStage::NotStarted` (`lib.rs` and `worker.rs`) so fresh installs never display an `"unlock method not configured"` error banner on Step 1.
  - Clipped horizontal overflow (`.clip_x()`) on onboarding error callouts.
- **Honest iOS Platform Copy**:
  - Added `CaptureProtectionSupport::IosPrivacyShield` in `desktop_state.rs` (replacing the Linux fallback message on iOS).
  - Fixed Settings biometric enrollment label on iOS (`Enroll Face ID` / `Enroll Touch ID` instead of `"Biometric Unavailable on Linux"`) and default `biometric_label` (`Face ID` on iOS).
  - Replaced desktop-only local daemon cards in `Settings -> Agents` and `Settings -> Security -> Local Integrations` with honest iOS sandbox explanations while preserving all vault-level features (Agent Seats management, SSH key items, AutoFill setup guidance).

---

## 4. Desktop → iOS Feature Parity Table

| Desktop Feature | iOS Status | Reachable Path on Phone | Notes |
|---|---|---|---|
| Wave-13 Onboarding (Welcome, Choose, Master Password, 24-word Recovery Kit + 3-word Confirm, Biometrics/Passkey, Import) | **Full parity** | Fresh launch (`OnboardingStep::Welcome` → `Import`) | Fresh install never auto-unlocks; resumable Recovery Kit confirmation |
| Faience Eclipse Lock Screen (Master password, Face ID/Touch ID, Passkey PRF, Recovery Kit / Backup / QR restore) | **Full parity** | Topbar `Lock` button or app backgrounding | Real Argon2id mobile profile (`19 MiB`) + `LAContext` + `ASAuthorizationController` |
| Vault Item Browsing, Search, Favorites, Kind Chips, Swipe Actions | **Full parity** | Bottom tab `Vault` + topbar `Search` | Virtualized 64 pt rows with `SwipeRow` (Copy / Favorite / Trash) |
| All 7 Item Types CRUD (Login, Card, Identity, Secure Note, Passkey, SSH Key, API Credential) + Attachments + TOTP Live Well | **Full parity** | Topbar `+` → item picker; tap item → Detail → Edit | Native `UIDocumentPickerViewController` via Rune `Tx::open_file`/`save_file` |
| Password & Passphrase Generator | **Full parity** | Bottom tab `Generator` | Full strength meter, policy toggles, history, concealed copy |
| Watchtower & Quantum Exposure Audit | **Full parity** | Bottom tab `Watchtower` | Offline hygiene audit, HIBP k-anonymity opt-in, Quantum Exposure card |
| Encrypted Sends | **Full parity** | Bottom tab `Sends` | Create/inspect/revoke Private Base encrypted sends |
| Secret Requests | **Full parity** | Drawer → `Requests` | Create/manage encrypted secret requests |
| Passkeys Management | **Full parity** | Drawer → `Passkeys` | View/manage stored passkeys (ML-DSA-65 + classical) |
| Shared Vaults | **Full parity** | Drawer → `Shared Vaults` | Shared vault management & member invite links |
| Folders, Tags & Trash (Restore / Purge) | **Full parity** | Drawer → `Folders`, `Tags`, `Trash` | Full organization and soft-delete recovery |
| Agent Seats (Inspect, Invite, Revoke) | **Full parity** | Drawer → `Agent Seats` | Vault-level BP-48 seat management synced over Private Base |
| Unified Audit Trail | **Full parity** | Drawer → `Audit Trail` | Tamper-evident vault access/event log |
| Travel Mode | **Full parity** | Drawer → `Travel Mode` | Hide non-travel-safe vaults while crossing borders |
| Emergency Access | **Full parity** | Drawer → `Emergency Access` | Trusted contacts & waiting-period recovery rules |
| Settings: Appearance (System / Dark / Light, Contrast, Text Scale) | **Full parity** | Bottom tab `Settings` → `Theme` | Follows iOS dynamic appearance + persisted preference |
| Settings: Security (CNSA 2.0, Auto-lock, Clipboard clear, Master Password rotation, Face ID/Touch ID, Passkey PRF, 90-day self-test, Recovery Center, Privacy & Cloud Erasure) | **Full parity** | Bottom tab `Settings` → `Security` | Wired to `ArxiphAppleBiometricProvider` & `ArxiphApplePasskeyAuthenticator` |
| Settings: Sync & Devices (Status, Device Linking QR/SAS, Diagnostics) | **Full parity** | Bottom tab `Settings` → `Sync` | Plus iOS `BGTaskScheduler` + APNs silent push wake |
| Settings: Import & Export (Multi-manager / Generic CSV + `.privatebase-backup`) | **Full parity** | Bottom tab `Settings` → `Import` | Native iOS file picker for imports/exports and Recovery Kit PDF |
| Settings: About & PQ Cryptography Breakdown | **Full parity** | Bottom tab `Settings` → `About` | X-Wing + ML-DSA-65 zero-server breakdown |
| Browser AutoFill & System Passkey Fill | **iOS-native equivalent** | `ArxiphCredentialProvider.appex` | Native `ASCredentialProviderViewController` + App Group `group.com.arxiph` (Rune-free, `< 30 MiB` Jetsam budget) |
| Screen-Capture Protection | **iOS-native equivalent** | Automatic (`PrivacyShieldOverlay`) | Blurs app-switcher snapshots and locks vault on background |
| Local HTTP MCP Server (`arxiph-mcp`, `127.0.0.1:7460`) | **Omitted (iOS sandbox)** | Honest notice in `Settings` → `Agents` | See §5 |
| Local Outbound MITM Secret Proxy & Fixed Protocol Endpoints (`arxiph-proxy`) | **Omitted (iOS sandbox)** | Honest notice in `Settings` → `Agents` | See §5 |
| One-Click Desktop CLI Tool Connect (Claude Code, Codex, Cursor, Gemini CLI, OpenCode, VS Code) | **Omitted (iOS sandbox)** | Honest notice in `Settings` → `Agents` | See §5 |
| Local X-Wing Unix-Socket IPC Server (Browser Extension Native Host / CLI) | **Omitted (iOS sandbox)** | Honest notice in `Settings` → `Security` | See §5 |
| Local OpenSSH Agent Socket (`SSH_AUTH_SOCK`) | **Omitted (iOS sandbox)** | Honest notice in `Settings` → `Security` | See §5 (SSH key storage/generation still works) |
| Desktop Menu Bar / System Tray & OS Global Hotkeys | **Omitted (iOS sandbox)** | Honest notice in `Settings` → `Security` | See §5 |

**Parity Counts:**
- **Full parity on iOS:** `20` desktop feature areas
- **iOS-native equivalent:** `2` feature areas (AutoFill/Passkey Extension, Privacy Shield Overlay)
- **Omitted due to iOS sandbox / OS platform limits:** `6` desktop-only daemon/shell features
- **Total desktop features accounted for:** `28` (`22 / 28` shipped with full or native iOS parity; `6 / 28` desktop-only daemons honestly documented)

---

## 5. What Was Left Out on iOS and Why

1. **Local HTTP MCP Server (`arxiph-mcp`, loopback TCP listen socket)**: iOS suspends backgrounded apps within seconds and does not allow external desktop/CLI agent processes to connect to an app's local loopback daemon; shipping `rmcp`/`axum` also adds unnecessary binary bloat.
2. **Local Outbound MITM Secret Proxy & Fixed Protocol Endpoints (`arxiph-proxy`)**: iOS apps cannot act as an arbitrary localhost HTTP/Redis/Postgres MITM proxy for third-party local CLI tools without a dedicated system Network Extension VPN profile.
3. **One-Click Connect Desktop AI CLI Tools (`~/.claude`, `~/.codex`, etc.)**: The iOS app sandbox prohibits reading or writing files outside the app's own container and App Group; none of those desktop CLIs exist on iOS.
4. **Local X-Wing Unix-Socket IPC Server (`arxiph-ipc` / `arxiph-native-host`)**: iOS prohibits inter-process Unix domain sockets between arbitrary apps; Safari/app credential filling on iOS uses the native `ArxiphCredentialProvider` AutoFill extension sharing App Group `group.com.arxiph` instead.
5. **Local OpenSSH Agent Socket (`SSH_AUTH_SOCK`)**: iOS provides no user-accessible filesystem socket or local `ssh` daemon/client that reads `SSH_AUTH_SOCK`. Storing, viewing, generating, and syncing SSH key items inside the vault remains fully supported.
6. **Desktop Menu Bar / System Tray & Global Hotkeys**: iOS has no menu bar, system tray, or global third-party keyboard shortcut registration API.

---

## 6. Android Finding (Report Only — Not Modified)

**Confirmed: Android has the exact same placeholder problem.**

- `platforms/android/app/src/main/kotlin/com/basedatum/arxiph/RuneHostBridge.kt` hard-codes `DefaultRuneHostBridge.isRuneSurfaceAvailable()` to `false` and `createSurfaceViewOrNull()` to `null`.
- `platforms/android/app/src/main/kotlin/com/basedatum/arxiph/MainActivity.kt` (1,126 lines) renders a native Android View-hierarchy fallback (`buildFaienceHostView`) backed solely by the Rune-free `libarxiph_ffi.so` (`uniffi.arxiph_ffi`), bypassing Wave-13 first-run onboarding and omitting desktop features (Watchtower, Sends, Requests, Agent Seats, Audit Trail, Travel Mode, Emergency Access, Import/Export, Recovery Center, etc.).
- Per instructions, Android was inspected and reported only; no Android files were modified.

---

## 7. Verification & Test Results

- **Rust Mobile Onboarding & Overflow Integration Test (`crates/arxiph-app/tests/mobile_onboarding_flow.rs`)**:
  - `cargo test -p arxiph-app --test mobile_onboarding_flow` (hermetic `ARXIPH_KEYSTORE=memory` + `TempDir`): **1/1 PASSED**
  - Verifies: fresh `prepare_mobile_live_state` NEVER opens unlocked (`VaultSession::Onboarding` at `Welcome`), completes all Wave-13 steps (Master Password → 24-word Recovery Kit + 3-word confirm → Biometrics → Import → Unlocked), verifies keyboard spacer on `set_keyboard_inset(310.0)`, locks vault, rejects wrong password, unlocks with chosen password, and verifies relaunch on existing vault opens Locked.
- **Rust Responsive Layout Suite**:
  - `cargo test -p arxiph-app --test responsive_headless`: **17/17 PASSED** (`18/18` combined with `mobile_onboarding_flow`).
- **Headless Phone-Width (`390x844`) `--snap` / `--tree` Audit**:
  - Audited **16 scenes** (`onboarding-welcome`, `onboarding-choose`, `onboarding-master-password`, `onboarding-recovery-kit`, `onboarding-biometrics`, `onboarding-import`, `lock-dark`, `responsive-phone-list`, `responsive-phone-detail`, `responsive-phone-drawer`, `responsive-phone-generator`, `responsive-phone-watchtower`, `responsive-phone-settings`, `responsive-phone-passkeys`, `responsive-phone-import-export`, `responsive-phone-audit`): **PASS — 0 horizontal overflows past 390 pt, 0 duplicate sibling keys**.
- **Live Fresh-Install iOS Simulator E2E Test (`ArxiphUITests/ArxiphRuneLaunchUITests/testFreshInstallOnboardingLockUnlockAndPhoneNavigation`)**:
  - Executed on an isolated, ephemeral iPhone 16 Pro (iOS 26.0) Simulator after uninstalling `com.arxiph.ios` (destroyed after verification): **1/1 PASSED** (39.5 s).
  - Visually audited all 13 screenshots saved to `lane-reports/ios-rune-snaps/`:
    - `lane-reports/ios-rune-snaps/01-onboarding-welcome.png`
    - `lane-reports/ios-rune-snaps/02-onboarding-choose.png`
    - `lane-reports/ios-rune-snaps/03-onboarding-master-password.png`
    - `lane-reports/ios-rune-snaps/04-onboarding-recovery-kit.png`
    - `lane-reports/ios-rune-snaps/05-onboarding-biometrics.png`
    - `lane-reports/ios-rune-snaps/06-onboarding-import.png`
    - `lane-reports/ios-rune-snaps/07-vault-main.png`
    - `lane-reports/ios-rune-snaps/08-lock-screen.png`
    - `lane-reports/ios-rune-snaps/09-unlocked-after-lock.png`
    - `lane-reports/ios-rune-snaps/10-settings.png`
    - `lane-reports/ios-rune-snaps/11-generator.png`
    - `lane-reports/ios-rune-snaps/12-watchtower.png`
    - `lane-reports/ios-rune-snaps/13-nav-drawer.png`
- **Release iOS Device Build & Symbol Isolation (`generic/platform=iOS`, `iphoneos26.0` SDK)**:
  - `build-xcframework.sh --ios-only --profile release`: **PASS** (zero `rune`/`rmcp`/`axum` symbols).
  - `build-rune-xcframework.sh --profile release`: **PASS** (`_arxiph_ios_rune_create_view` and `_rune_ios_view_wake` exported; zero `rmcp`/`axum`/`arxiph_mcp` symbols).
  - `xcodebuild -scheme ArxiphApp -configuration Release -destination 'generic/platform=iOS'`: **PASS**.
  - Verified `ArxiphCredentialProvider.appex` and `ArxiphFFI.framework` contain **0 Rune symbols**.
- **Apple Unit & AutoFill Jetsam Memory Budget Suite (`ArxiphUnitTests`, against Release XCFrameworks)**:
  - **17/17 PASSED** (`ArxiphCredentialProviderTests` 5/5, `ArxiphSharedTests` 10/10, `AutoFillMemoryBudgetTests` 2/2 with `peakDelta = 0.00 MiB <= 30.00 MiB` budget).
- **Formatting & Pinning**:
  - `cargo fmt --all -- --check`: **PASS**.
  - `privatebase` pinned unchanged at `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864`.
  - Entitlements preserved unchanged in `platforms/apple/ArxiphApp/ArxiphApp.entitlements` (`group.com.arxiph`, `$(AppIdentifierPrefix)com.arxiph.shared`, `com.apple.developer.authentication-services.autofill-credential-provider`, `applinks:link.arxiph.com`, `webcredentials:arxiph.com`, `aps-environment`) and `platforms/apple/ArxiphCredentialProvider/ArxiphCredentialProvider.entitlements`.

---

## 8. TestFlight Upload Status

- **Blocked on secret materialization in this Antigravity child session**:
  - `run_command` and `write_file` in this Antigravity harness do not expand theuth `{{secret:apple.ios_cloud_signing.p8}}` placeholders (verified verbatim literal length 33), and `theuth_python` is not enabled on the attached `theuth` MCP server (`tool theuth_python is not enabled for server theuth`).
  - Therefore `./.signing/AuthKey_UPR597246U.p8` could not be materialized via any documented/sanctioned path from inside this child session, and no new build has been uploaded to App Store Connect yet (last uploaded build remains `0.1.0 (202612311112)`).
- **Ready to upload immediately from the parent theuth session** (which expands `{{secret:apple.ios_cloud_signing.p8}}` and `{{secret:appstoreconnect.issuer}}`; Release XCFrameworks are already verified clean and `testflight.sh` has been updated to build both `ArxiphFFI.xcframework` and `ArxiphRuneHost.xcframework`):
  ```bash
  mkdir -p .signing && chmod 700 .signing
  # Write {{secret:apple.ios_cloud_signing.p8}} -> .signing/AuthKey_UPR597246U.p8 (chmod 600)
  CARGO_BUILD_JOBS=6 XCODEBUILD_JOBS=6 \
  CARGO_TARGET_DIR="$(pwd)/target-own" \
  DERIVED_DATA_PATH="$(pwd)/target-own/apple/DerivedData-testflight" \
  ASC_KEY_ID=UPR597246U \
  ASC_ISSUER_ID=d81f0d7e-bfdc-4448-bd45-ef68099eecb6 \
  ASC_KEY_PATH="$(pwd)/.signing/AuthKey_UPR597246U.p8" \
  platforms/apple/Scripts/testflight.sh --profile release --version 0.1.0 --build-number "$(date -u +%Y%m%d%H%M)"
  ```
  Then poll `GET https://api.appstoreconnect.apple.com/v1/builds?filter[app]=6854627687&filter[version]=<BUILD_NUM>` until `processingState == VALID`, verify inclusion in Internal Testers group `88966719-3118-4f2a-bdc4-6482389a4907`, and delete `.signing/` and `target-own/`.
