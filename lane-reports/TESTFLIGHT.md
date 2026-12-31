# Arxiph iOS TestFlight Readiness & Blocker Report

**Status:** Blocked on portal-only Apple Developer Portal App Group setup (`group.com.arxiph`). All Rust core builds, Xcode release configuration, icons, entitlements, unit tests, Release Simulator launch verification, ASC bundle IDs/capabilities, internal TestFlight beta group, `testflight.sh` automation script, and GitHub Actions workflow job are complete and verified.

Per instructions, we did **not** work around signing (e.g., by stripping `group.com.arxiph` or archiving unsigned with `CODE_SIGNING_ALLOWED=NO`, which drops embedded entitlements during `-exportArchive`).

---

## 1. Exact Blocker (Portal-Only Step Required from Owner)

### Why upload is blocked
- App Store Connect API v1 has **no endpoint** to create an App Group (`GET /v1/appGroups` returns `404 NOT_FOUND`) or assign a specific App Group identifier (`group.com.arxiph`) to a bundle ID's `APP_GROUPS` capability.
- Via the ASC API we enabled `APP_GROUPS` on both `com.arxiph.ios` (`7DS85HX69F`) and `com.arxiph.ios.autofill` (`QC397AML45`), then explicitly verified the Apple-issued `IOS_APP_STORE` provisioning profiles returned by Apple's cloud signing servers. Both profiles returned **empty App Group membership**:
  ```xml
  <key>com.apple.security.application-groups</key>
  <array/>
  ```
- As a result, `xcodebuild archive -allowProvisioningUpdates` with the API key fails with:
  ```text
  error: Provisioning profile "iOS Team Provisioning Profile: *" doesn't support the group.com.arxiph App Group. (in target 'ArxiphApp' from project 'Arxiph')
  error: Provisioning profile "iOS Team Provisioning Profile: *" doesn't support the group.com.arxiph App Group. (in target 'ArxiphCredentialProvider' from project 'Arxiph')
  error: Authentication failed: Make sure a bearer token was provided, it is properly configured and signed, and it has not expired.
  ```
  (Xcode attempts to fall back to the private Developer Portal App Group endpoint when `group.com.arxiph` is unassigned, which rejects ASC API key bearer tokens.)

### Exact Apple Developer Portal clicks (owner only)
Sign in to **Apple Developer Portal** (`https://developer.apple.com/account/resources/identifiers/list`) under Team **8H548FVL95**:

1. **Create the App Group `group.com.arxiph` (if not already listed):**
   - In the top-right filter dropdown (currently showing **App IDs**), select **App Groups**.
   - Click the blue **`+`** button next to **Identifiers**.
   - Select **App Groups** → click **Continue**.
   - Set **Description**: `Arxiph Shared Vault Container`
   - Set **Identifier**: `group.com.arxiph`
   - Click **Continue** → **Register**.

2. **Assign `group.com.arxiph` to `com.arxiph.ios`:**
   - Switch the filter dropdown back to **App IDs**.
   - Click **`Arxiph` (`com.arxiph.ios`)**.
   - Scroll to **App Groups** (already checked) → click **Configure** (or **Edit**).
   - Check **`group.com.arxiph`** → click **Continue**.
   - Verify these capabilities are also enabled on `com.arxiph.ios` (already enabled via ASC API):
     - **App Groups** (`group.com.arxiph` assigned)
     - **Associated Domains**
     - **Push Notifications**
   - Click **Save** → confirm profile invalidation prompt if shown.

3. **Assign `group.com.arxiph` to `com.arxiph.ios.autofill`:**
   - Return to **App IDs** and click **`Arxiph AutoFill` (`com.arxiph.ios.autofill`)**.
   - Scroll to **App Groups** (already checked) → click **Configure** (or **Edit**).
   - Check **`group.com.arxiph`** → click **Continue**.
   - Verify **AutoFill Credential Provider** is enabled (already enabled via ASC API).
   - Click **Save** → confirm prompt if shown.

4. **Check TestFlight internal testers (optional, ready now):**
   - Open **App Store Connect** → **Apps** → **Arxiph** (`6854627687`) → **TestFlight**.
   - An internal group **`Internal Testers`** (`88966719-3118-4f2a-bdc4-6482389a4907`, `hasAccessToAllBuilds = true`) was already created via the ASC API. Add internal team members to that group if not already auto-enrolled.
   - Confirm no pending Apple Developer Program / Paid Applications agreements are awaiting acceptance in **App Store Connect → Business / Agreements**.

### One-command upload immediately after the portal clicks
```bash
ASC_KEY_ID=UPR597246U \
ASC_ISSUER_ID=d81f0d7e-bfdc-4448-bd45-ef68099eecb6 \
ASC_KEY_PATH=/path/to/AuthKey_UPR597246U.p8 \
CARGO_BUILD_JOBS=6 \
XCODEBUILD_JOBS=6 \
bash platforms/apple/Scripts/testflight.sh --profile release --version 0.1.0
```
Once uploaded, verify in App Store Connect (or via `GET /v1/builds?filter[app]=6854627687`) that the build reaches `processingState = VALID`.

---

## 2. Version, Build Number & App Store Connect State

| Field | Value |
|---|---|
| Apple Team ID | `8H548FVL95` |
| App Store Connect App | `Arxiph` (App ID `6854627687`) |
| Main App Bundle ID | `com.arxiph.ios` (Bundle ID resource `7DS85HX69F`; capabilities: `APP_GROUPS`, `ASSOCIATED_DOMAINS`, `PUSH_NOTIFICATIONS`, `IN_APP_PURCHASE`) |
| AutoFill Extension Bundle ID | `com.arxiph.ios.autofill` (registered via ASC API, resource `QC397AML45`; capabilities: `APP_GROUPS`, `AUTOFILL_CREDENTIAL_PROVIDER`) |
| App Group | `group.com.arxiph` (**needs portal registration & assignment to both App IDs**) |
| Keychain Access Group | `8H548FVL95.com.arxiph.shared` |
| TestFlight Beta Group | `Internal Testers` (`88966719-3118-4f2a-bdc4-6482389a4907`, internal, `hasAccessToAllBuilds: true`) |
| `CFBundleShortVersionString` | `0.1.0` |
| `CFBundleVersion` (tested locally) | `202612311050` (`testflight.sh` defaults to UTC `YYYYMMDDHHMM`, strictly increasing integer) |
| `ITSAppUsesNonExemptEncryption` | `false` (`NO`) in both `ArxiphApp/Info.plist` and `ArxiphCredentialProvider/Info.plist` |
| Uploaded TestFlight Build | *Pending owner portal App Group assignment (no build uploaded yet)* |

---

## 3. Simulator Launch & Verification Evidence

- **Physical devices:** `xcrun devicectl list devices` reported both paired iPhones (`iPhone 13`, `skyphone` iPhone 16 Pro) as `unavailable` (not attached).
- **Release iOS Simulator launch screenshot:** [`lane-reports/testflight-ios-sim-launch.png`](testflight-ios-sim-launch.png)
  - Built from the exact Release sources (`ArxiphFFI.xcframework` release profile + `ArxiphApp` Release configuration, version `0.1.0`, build `202612311050`).
  - Installed and launched on an isolated iOS 26.0 iPhone 17 Pro Simulator (`com.arxiph.ios`, PID verified alive with zero crash reports).
  - Visually verified: Faience light palette, `Unlocked` + `AutoFill Ready` badges, `Private Base Client • Region: eu-central • FFI v0.1.0`, `App Group: group.com.arxiph`, zero error banners.
- **Rust core XCFramework (Release):**
  - Built `aarch64-apple-ios` (`sha256=2ab2b258abf4b27fe896e63ef60d9b609fe5f973ff21fee28e7cc3737f7bcd06`) and `aarch64-apple-ios-sim` (`sha256=4ac80716be9551a2d476273a9303468c3c0009a04411c183cd9d6ddac93d2e4e`) with zero `rmcp`/`axum`/`rune` symbols.
  - Private Base pin unchanged at `a823511f2aeafb8f1e0fe6927070fe3ed1f0e864`.
- **Automated checks passed:**
  - `ArxiphUnitTests` on iOS 26.0 Simulator: **17/17 passed** (including `AutoFillMemoryBudgetTests`).
  - `cargo test -p arxiph-platform --test packaging_identity`: **2/2 passed**.
  - `generic/platform=iOS` Release build + Xcode `Validate -validate-for-store` + `ValidateEmbeddedBinary`: **passed** (`Assets.car`, `AppIcon60x60@2x.png`, `AppIcon76x76@2x~ipad.png`, and `PrivacyInfo.xcprivacy` verified in both `.app` and `.appex`).

---

## 4. What Changed (Committed on Branch `testflight`)

- **`platforms/apple/ArxiphApp/Assets.xcassets/`**: Added canonical iOS `AppIcon.appiconset` (opaque 1024x1024 default, transparent 1024x1024 dark, 1024x1024 tinted from `assets/brand/out/ios/AppIcon.appiconset/`) and `LaunchBackground.colorset` (Bone `#e8dcc8` light / Dark Ink `#12100e` dark).
- **`platforms/apple/ArxiphApp/Info.plist` & `platforms/apple/ArxiphCredentialProvider/Info.plist`**:
  - Set `ITSAppUsesNonExemptEncryption` to `false` (`NO`).
  - Fixed `ArxiphKeychainAccessGroup` from `$(AppIdentifierPrefix)$(ARXIPH_KEYCHAIN_ACCESS_GROUP_SUFFIX)` (which expanded to `com.arxiph.shared` without the team prefix because `$(AppIdentifierPrefix)` only expands in `.entitlements`) to `$(DEVELOPMENT_TEAM).$(ARXIPH_KEYCHAIN_ACCESS_GROUP_SUFFIX)` (`8H548FVL95.com.arxiph.shared`).
  - Wired `UILaunchScreen.UIColorName` to `LaunchBackground`.
- **`platforms/apple/ArxiphShared/ArxiphAppGroup.swift`**: Added a non-mutating `SecItemCopyMatching` entitlement probe in `resolveKeychainAccessGroup` so signed device builds use `8H548FVL95.com.arxiph.shared` while unsigned Simulator runs gracefully skip shared Keychain setup without surfacing `errSecMissingEntitlement` (`-34018`).
- **`platforms/apple/ArxiphApp/ArxiphApp.entitlements` & `platforms/apple/ArxiphCredentialProvider/ArxiphCredentialProvider.entitlements` (+ `.macOS.entitlements`)**:
  - Removed macOS-only `com.apple.security.app-sandbox` and `com.apple.security.network.client` keys from iOS entitlements (prevents App Store Connect `ITMS-90046` rejection).
  - Added `aps-environment = development` to iOS `ArxiphApp.entitlements` (rewritten to `production` by Xcode on App Store export).
  - Added `com.apple.developer.authentication-services.autofill-credential-provider = true` to `ArxiphCredentialProvider.entitlements`.
  - Split `[sdk=iphoneos*]` / `[sdk=iphonesimulator*]` vs `[sdk=macosx*]` `CODE_SIGN_ENTITLEMENTS` and set `ASSETCATALOG_COMPILER_APPICON_NAME: AppIcon` in **`platforms/apple/project.yml`**.
- **`platforms/apple/Scripts/build-xcframework.sh`**: Added `--ios-only` flag (builds `aarch64-apple-ios` + `aarch64-apple-ios-sim` without requiring macOS `x86_64-apple-darwin`) and always uses `debug` for the throwaway host bindgen dylib.
- **`platforms/apple/Scripts/testflight.sh`**: New one-command pipeline (`build-xcframework.sh --ios-only` → `generate-project.sh` → `xcodebuild archive` → `xcodebuild -exportArchive` upload) reading `ASC_KEY_ID`, `ASC_ISSUER_ID`, and `ASC_KEY_PATH` from environment.
- **`.github/workflows/apple.yml`**: Added manual-dispatch (`workflow_dispatch` with `upload_testflight: true`) job `ios-testflight` invoking `platforms/apple/Scripts/testflight.sh`.
- **`.gitignore`**: Added `.signing/` to prevent accidental staging of local API keys.

---

## 5. GitHub Repository Secrets to Add

Add the following **Repository Secrets** in GitHub (**Settings → Secrets and variables → Actions → New repository secret**) before running the manual `ios-testflight` workflow dispatch (`upload_testflight = true`):

| Secret Name | Value / Notes |
|---|---|
| `ASC_KEY_ID` | App Store Connect API Key ID (`UPR597246U`) |
| `ASC_ISSUER_ID` | App Store Connect API Issuer UUID (`d81f0d7e-bfdc-4448-bd45-ef68099eecb6`) |
| `ASC_KEY_P8` | Full PEM contents of `AuthKey_UPR597246U.p8` (including `-----BEGIN PRIVATE KEY-----` / `-----END PRIVATE KEY-----` lines) |
| `PRIVATEBASE_GIT_TOKEN` | Already used by existing Apple CI job for Private Base git checkout |
