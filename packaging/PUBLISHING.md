<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Publishing & Packaging Guide

All canonical reverse-DNS bundle IDs, App Groups, Keychain Access Groups, package names, and
associated domains live in a single source of truth: [`packaging/identity.toml`](identity.toml).

Automated consistency validation:

```bash
CARGO_BUILD_JOBS=4 cargo test -p cipharx-platform --test packaging_identity
```

That test verifies that every platform manifest, `Info.plist`, entitlements file, Gradle build
script, `.desktop` file, AppStream metainfo XML, Flatpak YAML, Windows MSIX manifest, browser
extension manifest, and web `.well-known` file matches `packaging/identity.toml` and contains
zero legacy or mismatched identifiers.

---

## 1. macOS (`com.cipharx.macos`, Team `8H548FVL95`)

### Done in repo
- `platforms/apple/macOS/Info.plist`: bundle ID `com.cipharx.macos`, version stamped from
  `Cargo.toml`, `cipharx://` URL scheme, Touch ID & Camera usage descriptions, `CipharxAppGroup`
  (`group.com.cipharx`), `CipharxKeychainAccessGroup` (`8H548FVL95.com.cipharx.shared`),
  `ITSAppUsesNonExemptEncryption = true`, `AppIcon.icns` from `assets/brand/out/macos/AppIcon.icns`.
- `platforms/apple/macOS/Cipharx.entitlements`: Hardened Runtime compatible, `network.client`,
  `network.server` (loopback MCP/proxy/protocol endpoints), `group.com.cipharx`,
  `$(AppIdentifierPrefix)com.cipharx.shared`, `applinks:link.cipharx.com`,
  `webcredentials:cipharx.com`.
- `platforms/apple/CipharxApp/PrivacyInfo.xcprivacy`: required privacy manifest.
- `scripts/package-macos.sh`: builds `CiphArx.app` (+ optional `.dmg`), signs with
  `$CIPHARX_SIGN_IDENTITY` (falls back to ad-hoc `-` when unset), and runs `xcrun notarytool` +
  `xcrun stapler` when `CIPHARX_NOTARIZE=1`.

### Still needed before release
- Register App ID `com.cipharx.macos`, App Group `group.com.cipharx`, and Associated Domains
  capability under Apple Team `8H548FVL95` in Apple Developer Portal.
- Provision a macOS Development or Developer ID provisioning profile matching
  `8H548FVL95.com.cipharx.shared` (required for macOS Touch ID Data Protection Keychain).
- Environment variables supplied locally or in release CI (never committed):
  - `CIPHARX_SIGN_IDENTITY` (e.g. `"Developer ID Application: ... (8H548FVL95)"` or `"Apple Development: ... (8H548FVL95)"`)
  - `CIPHARX_PROVISIONING_PROFILE` (optional path to `.provisionprofile` embedded in `Contents/embedded.provisionprofile`)
  - For notarization: `CIPHARX_NOTARIZE=1` plus either `CIPHARX_NOTARY_PROFILE` or
    `CIPHARX_NOTARY_KEY_PATH`, `CIPHARX_NOTARY_KEY_ID`, and `CIPHARX_NOTARY_ISSUER_ID`.

### Release command
```bash
# Local signed dev bundle for Touch ID testing:
CIPHARX_SIGN_IDENTITY="Apple Development: <Name> (8H548FVL95)" \
  CIPHARX_PROVISIONING_PROFILE="/path/to/CiphArx_Mac_Dev.provisionprofile" \
  bash scripts/package-macos.sh --profile debug

# Release signed + notarized DMG:
CIPHARX_SIGN_IDENTITY="Developer ID Application: <Name> (8H548FVL95)" \
  CIPHARX_PROVISIONING_PROFILE="/path/to/CiphArx_Mac_DeveloperID.provisionprofile" \
  CIPHARX_NOTARIZE=1 \
  CIPHARX_NOTARY_KEY_PATH="/path/to/AuthKey.p8" \
  CIPHARX_NOTARY_KEY_ID="<KEY_ID>" \
  CIPHARX_NOTARY_ISSUER_ID="<ISSUER_UUID>" \
  bash scripts/package-macos.sh --profile release --dmg
```

---

## 2. iOS (`com.cipharx.ios` & AutoFill `com.cipharx.ios.autofill`, Team `8H548FVL95`)

### Done in repo
- `platforms/apple/project.yml` & `platforms/apple/Config/Signing.xcconfig`: `DEVELOPMENT_TEAM = 8H548FVL95`,
  app ID `com.cipharx.ios`, AutoFill extension `com.cipharx.ios.autofill`, App Group
  `group.com.cipharx`, Keychain Access Group `$(AppIdentifierPrefix)com.cipharx.shared`,
  Associated Domains (`applinks:link.cipharx.com`, `webcredentials:cipharx.com`), launch screen,
  canonical `AppIcon.appiconset`.
- `platforms/apple/CipharxApp/Info.plist` & `platforms/apple/CipharxCredentialProvider/Info.plist`:
  includes `ITSAppUsesNonExemptEncryption = true` (required because CiphArx ships client-side
  end-to-end vault cryptography beyond OS HTTPS/TLS; file the annual BIS self-classification
  report / French encryption declaration before App Store distribution).
- `platforms/apple/CipharxApp/PrivacyInfo.xcprivacy` &
  `platforms/apple/CipharxCredentialProvider/PrivacyInfo.xcprivacy`.

### Still needed before release
- Register App IDs `com.cipharx.ios` and `com.cipharx.ios.autofill` plus App Group
  `group.com.cipharx` under Apple Team `8H548FVL95`.
- App Store Connect API key (`APP_STORE_CONNECT_API_KEY_PATH`, `APP_STORE_CONNECT_KEY_ID`,
  `APP_STORE_CONNECT_ISSUER_ID`) and App Store distribution certificate / provisioning profiles.
- App Store listing metadata, screenshots, privacy questionnaire, and encryption export compliance
  documentation.

### Release command
```bash
bash platforms/apple/Scripts/build-xcframework.sh --profile release-small
bash platforms/apple/Scripts/generate-project.sh
xcodebuild -project platforms/apple/Cipharx.xcodeproj \
  -scheme CipharxApp -configuration Release -destination 'generic/platform=iOS' \
  -archivePath target/ios/Cipharx.xcarchive archive
```

---

## 3. Android (`com.cipharx.android`)

### Done in repo
- `platforms/android/app/build.gradle.kts`: `applicationId = "com.cipharx.android"`,
  `versionName` / `versionCode` derived from root `Cargo.toml` (overridable via Gradle properties),
  release signing config read strictly from environment variables (never committed).
- `platforms/android/app/src/main/AndroidManifest.xml`: adaptive icons, `CipharxAutofillService`,
  `CipharxCredentialProviderService`, App Links `intent-filter` (`android:autoVerify="true"`) for
  `https://link.cipharx.com`, and `cipharx://` URL scheme.

### Still needed before release
- Generate an Android upload keystore (outside git) and set:
  - `CIPHARX_ANDROID_KEYSTORE_PATH`
  - `CIPHARX_ANDROID_KEYSTORE_PASSWORD`
  - `CIPHARX_ANDROID_KEY_ALIAS`
  - `CIPHARX_ANDROID_KEY_PASSWORD`
- Replace `<SHA256_CERT_FINGERPRINT>` in `web/well-known/assetlinks.json` (and template) with the
  Play App Signing SHA-256 certificate fingerprint.
- Google Play Console service account JSON + store listing.

### Release command
```bash
bash platforms/android/scripts/build-rust-android.sh --release
(cd platforms/android && ./gradlew :app:bundleRelease)
```

---

## 4. Linux (`com.cipharx.linux`)

### Done in repo
- `platforms/linux/desktop/com.cipharx.linux.desktop` (Desktop Entry v1.5, `x-scheme-handler/cipharx`).
- `platforms/linux/desktop/com.cipharx.linux.metainfo.xml` (AppStream metadata with Faience branding).
- `platforms/linux/flatpak/com.cipharx.linux.yml` (minimal-sandbox Flatpak manifest).
- `platforms/linux/deb/`, `platforms/linux/rpm/`, `platforms/linux/appimage/`,
  `platforms/linux/udev/70-cipharx-fido2.rules`, and `platforms/linux/native-messaging/`
  (`com.cipharx.native_host`).
- Full icon set in `assets/brand/out/linux/hicolor/`.

### Still needed before release
- GPG release signing key (`CIPHARX_LINUX_GPG_KEY_ID`) for `.deb` / `.rpm` repo metadata if
  publishing an apt/dnf repository.
- Flathub submission PR with vendored `cargo-sources.json` generated via `flatpak-cargo-generator`.

### Release commands
```bash
bash platforms/linux/tests/validate-manifests.sh
bash platforms/linux/deb/build-deb.sh
bash platforms/linux/rpm/build-rpm.sh
bash platforms/linux/flatpak/build-flatpak.sh
bash platforms/linux/appimage/build-appimage.sh
```

---

## 5. Windows (`com.cipharx.windows`)

### Done in repo
- `platforms/windows/AppxManifest.xml`: MSIX identity `com.cipharx.windows`, publisher placeholder
  `CN=CiphArx Dev`, version `0.1.0.0`, full-trust desktop app + Windows 11 24H2+ WebAuthn COM
  passkey plugin server (`cipharx-win-plugin.exe`), canonical Faience logo assets.
- `platforms/windows/scripts/build-dev-msix.ps1`: stages binaries + icons, packs `.msix` via
  `MakeAppx.exe`, and supports env-gated production signing (`$env:CIPHARX_WIN_CERT_THUMBPRINT` /
  `$env:CIPHARX_WIN_PUBLISHER` / Azure Trusted Signing).

### Still needed before release
- Microsoft Partner Center / EV Code Signing or Azure Trusted Signing certificate matching the
  final `Publisher` DN (replacing `CN=CiphArx Dev`).
- Environment variables in release CI: `CIPHARX_WIN_PUBLISHER`, `CIPHARX_WIN_CERT_THUMBPRINT` (or
  Azure Trusted Signing metadata JSON) and `CIPHARX_WIN_TIMESTAMP_URL`.

### Release command (Windows 11 SDK 10.0.26100.0+)
```powershell
pwsh platforms/windows/scripts/build-dev-msix.ps1 -Configuration release -Arch x64 -Sign
```

---

## 6. Browser Extensions (`extension@cipharx.com`, native host `com.cipharx.native_host`)

### Done in repo
- `extension/manifests/firefox.manifest.json`: `browser_specific_settings.gecko.id = "extension@cipharx.com"`.
- `extension/manifests/{chrome,edge,safari}.manifest.json`: MV3 manifests built cleanly with
  `cd extension && npm run build`.
- `extension/safari/`: Safari Web Extension target (`com.cipharx.macos.safari-extension`, App Group
  `group.com.cipharx`, Keychain Access Group `$(AppIdentifierPrefix)com.cipharx.shared`, native host
  `com.cipharx.native_host`).

### Still needed before release
- Chrome Web Store & Edge Add-ons developer account registration; once assigned a permanent
  extension public key, record it in `packaging/identity.toml` (`chrome_key_placeholder`) and pass
  `--chrome-ext-id` during native messaging manifest generation.
- Mozilla Add-ons (AMO) API credentials (`WEB_EXT_API_KEY`, `WEB_EXT_API_SECRET`) for signing
  `extension@cipharx.com`.

### Release command
```bash
cd extension && npm run typecheck && npm test && npm run build
```

---

## 7. Web (`link.cipharx.com` `.well-known` & Branded Viewer)

### Done in repo
- `web/well-known/apple-app-site-association` (and `.template.json`): populated with Team
  `8H548FVL95` for both `8H548FVL95.com.cipharx.ios` and `8H548FVL95.com.cipharx.macos` across
  `webcredentials` and `applinks` (`/s/b/*`, `/s/*`).
- `web/well-known/assetlinks.json` (and `.template`): populated with Android package
  `com.cipharx.android` and explicit `<SHA256_CERT_FINGERPRINT>` placeholder.
- `web/branded-viewer/theme.json` + PNG assets + `publish-viewer.sh`.

### Still needed before release
- Replace `<SHA256_CERT_FINGERPRINT>` in `web/well-known/assetlinks.json` once the Android release
  signing key is created.
- Deploy `web/well-known/apple-app-site-association` at `https://link.cipharx.com/.well-known/apple-app-site-association`
  (served with `Content-Type: application/json`, no redirects) and `web/well-known/assetlinks.json`
  at `https://link.cipharx.com/.well-known/assetlinks.json`.
- Private Base viewer publish credentials (`CIPHARX_PRIVATEBASE_VIEWER_KEY_ID`, etc.) for
  `web/branded-viewer/scripts/publish-viewer.sh`.
