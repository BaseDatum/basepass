# Arxiph iOS TestFlight Report

**Status:** **VALID & LIVE IN INTERNAL TESTING (`IN_BETA_TESTING`)** on App Store Connect / TestFlight.

---

## 1. Live TestFlight Build Details

| Field | Value |
|---|---|
| Apple Team ID | `8H548FVL95` |
| App Store Connect App | `Arxiph` (App ID `6854627687`) |
| Main App Bundle ID | `com.arxiph.ios` (resource `7DS85HX69F`; capabilities: `APP_GROUPS` → `group.com.arxiph`, `ASSOCIATED_DOMAINS`, `AUTOFILL_CREDENTIAL_PROVIDER`, `PUSH_NOTIFICATIONS`, `IN_APP_PURCHASE`) |
| AutoFill Extension Bundle ID | `com.arxiph.ios.autofill` (resource `QC397AML45`; capabilities: `APP_GROUPS` → `group.com.arxiph`, `AUTOFILL_CREDENTIAL_PROVIDER`) |
| App Group | `group.com.arxiph` (assigned to both App IDs, verified in Apple-issued provisioning profiles) |
| Keychain Access Group | `8H548FVL95.com.arxiph.shared` |
| `CFBundleShortVersionString` | `0.1.0` |
| `CFBundleVersion` (Build Number) | **`202612311112`** |
| App Store Connect Build ID | `5a11f53c-28a0-4970-8b5d-bc48d50f6c96` |
| `processingState` | **`VALID`** |
| `buildAudienceType` | `APP_STORE_ELIGIBLE` |
| `usesNonExemptEncryption` | `false` (`ITSAppUsesNonExemptEncryption = NO` in both Info.plists; zero export compliance prompt) |
| TestFlight Beta Group | **`Internal Testers`** (`88966719-3118-4f2a-bdc4-6482389a4907`, `isInternalGroup = true`, `hasAccessToAllBuilds = true`) |
| `internalBuildState` | **`IN_BETA_TESTING`** (`autoNotifyEnabled = true`) |
| `externalBuildState` | `READY_FOR_BETA_SUBMISSION` |
| Minimum OS / Expiration | iOS `17.0` / expires `2027-03-31T04:13:26-07:00` |

Note: App Store Connect emitted only a non-blocking informational warning (`90725`: iOS 26.0 SDK notice for the April 2027 iOS 27 SDK cutoff) and zero errors.

---

## 2. Verification Evidence

- **App Group membership pre-flight check:** Created throwaway `IOS_APP_STORE` profiles via `POST /v1/profiles` for both `com.arxiph.ios` and `com.arxiph.ios.autofill`, decoded their embedded CMS plists to confirm `com.apple.security.application-groups = ["group.com.arxiph"]` on both, then deleted both temporary profiles (`HTTP 204`).
- **Archived entitlements verified (`codesign -d --entitlements -`):**
  - `ArxiphApp.app`: `8H548FVL95.com.arxiph.ios`, `group.com.arxiph`, `8H548FVL95.com.arxiph.shared`, `com.apple.developer.authentication-services.autofill-credential-provider = true`, `applinks:link.arxiph.com`, `webcredentials:arxiph.com`, `aps-environment`.
  - `ArxiphCredentialProvider.appex`: `8H548FVL95.com.arxiph.ios.autofill`, `group.com.arxiph`, `8H548FVL95.com.arxiph.shared`, `com.apple.developer.authentication-services.autofill-credential-provider = true`.
- **Physical devices:** `xcrun devicectl list devices` reported both paired iPhones (`iPhone 13`, `skyphone` iPhone 16 Pro) as `unavailable` (not attached).
- **Release iOS Simulator launch screenshot:** [`lane-reports/testflight-ios-sim-launch.png`](testflight-ios-sim-launch.png)
  - Built from the Release sources (`ArxiphFFI.xcframework` release profile + `ArxiphApp` Release configuration).
  - Installed and launched on an isolated iOS 26.0 iPhone 17 Pro Simulator (`com.arxiph.ios`, PID verified alive with zero crash reports).
  - Visually verified: Faience light palette, `Unlocked` + `AutoFill Ready` badges, `Private Base Client • Region: eu-central • FFI v0.1.0`, `App Group: group.com.arxiph`, zero error banners.
- **Rust core XCFramework (Release):**
  - Built `aarch64-apple-ios` and `aarch64-apple-ios-sim` in `release` profile with zero `rmcp`/`axum`/`rune` symbols.
  - Private Base dependency pin unchanged at `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864`.
- **Automated checks passed:**
  - `ArxiphUnitTests` on iOS 26.0 Simulator: **17/17 passed** (including `AutoFillMemoryBudgetTests`).
  - `cargo test -p arxiph-platform --test packaging_identity`: **2/2 passed**.
  - `testflight.sh` full archive + cloud-signed export + App Store Connect upload: **PASS**.

---

## 3. What Changed (Committed on Branch `testflight`)

- **`platforms/apple/ArxiphApp/Assets.xcassets/`**: Added canonical iOS `AppIcon.appiconset` (opaque 1024×1024 default, transparent 1024×1024 dark, 1024×1024 tinted from `assets/brand/out/ios/AppIcon.appiconset/`) and `LaunchBackground.colorset` (Bone `#e8dcc8` light / Dark Ink `#12100e` dark).
- **`platforms/apple/ArxiphApp/Info.plist` & `platforms/apple/ArxiphCredentialProvider/Info.plist`**:
  - Set `ITSAppUsesNonExemptEncryption` to `false` (`NO`).
  - Fixed `ArxiphKeychainAccessGroup` from `$(AppIdentifierPrefix)$(ARXIPH_KEYCHAIN_ACCESS_GROUP_SUFFIX)` (which expanded to `com.arxiph.shared` without team prefix in `Info.plist`) to `$(DEVELOPMENT_TEAM).$(ARXIPH_KEYCHAIN_ACCESS_GROUP_SUFFIX)` (`8H548FVL95.com.arxiph.shared`).
  - Wired `UILaunchScreen.UIColorName` to `LaunchBackground`.
- **`platforms/apple/ArxiphShared/ArxiphAppGroup.swift`**: Added a non-mutating `SecItemCopyMatching` entitlement probe in `resolveKeychainAccessGroup` so signed device builds use `8H548FVL95.com.arxiph.shared` while unsigned Simulator runs gracefully skip shared Keychain setup without surfacing `errSecMissingEntitlement` (`-34018`).
- **`platforms/apple/ArxiphApp/ArxiphApp.entitlements` & `platforms/apple/ArxiphCredentialProvider/ArxiphCredentialProvider.entitlements` (+ `.macOS.entitlements`)**:
  - Removed macOS-only `com.apple.security.app-sandbox` and `com.apple.security.network.client` keys from iOS entitlements.
  - Added `aps-environment = development` (rewritten to `production` by Xcode on App Store export) and `com.apple.developer.authentication-services.autofill-credential-provider = true` (required by App Store Connect on both the containing app and extension) to `ArxiphApp.entitlements`.
  - Added `com.apple.developer.authentication-services.autofill-credential-provider = true` to `ArxiphCredentialProvider.entitlements`.
  - Split `[sdk=iphoneos*]` / `[sdk=iphonesimulator*]` vs `[sdk=macosx*]` `CODE_SIGN_ENTITLEMENTS` and set `ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon` in **`platforms/apple/project.yml`**.
- **`platforms/apple/Scripts/build-xcframework.sh`**: Added `--ios-only` flag (`aarch64-apple-ios` + `aarch64-apple-ios-sim`) and always uses `debug` for the throwaway host bindgen dylib.
- **`platforms/apple/Scripts/testflight.sh`**: One-command pipeline (`build-xcframework.sh --ios-only` → `generate-project.sh` → `xcodebuild archive` → `xcodebuild -exportArchive` upload) reading `ASC_KEY_ID`, `ASC_ISSUER_ID`, and `ASC_KEY_PATH` from environment.
- **`.github/workflows/apple.yml`**: Added manual-dispatch (`workflow_dispatch` with `upload_testflight: true`) job `ios-testflight` invoking `platforms/apple/Scripts/testflight.sh`.
- **`.gitignore`**: Added `.signing/`.

---

## 4. Remaining Owner Steps (Optional / CI Setup)

1. **TestFlight Internal Testers:** Open **App Store Connect → Apps → Arxiph → TestFlight → Internal Testers** (`88966719-3118-4f2a-bdc4-6482389a4907`) and add any team members who should receive TestFlight notifications/install access for build `0.1.0 (202612311112)`.
2. **GitHub Repository Secrets** (**Settings → Secrets and variables → Actions → New repository secret**) for running the manual `ios-testflight` workflow dispatch (`upload_testflight = true`):

| Secret Name | Value / Notes |
|---|---|
| `ASC_KEY_ID` | App Store Connect API Key ID (`UPR597246U`) |
| `ASC_ISSUER_ID` | App Store Connect API Issuer UUID (`d81f0d7e-bfdc-4448-bd45-ef68099eecb6`) |
| `ASC_KEY_P8` | Full PEM contents of `AuthKey_UPR597246U.p8` (including `-----BEGIN PRIVATE KEY-----` / `-----END PRIVATE KEY-----` lines) |
| `PRIVATEBASE_GIT_TOKEN` | Already configured for existing Apple CI job |
