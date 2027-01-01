<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Publishing & Packaging Guide

All canonical reverse-DNS bundle IDs, App Groups, Keychain Access Groups, package names, and
associated domains live in a single source of truth: [`packaging/identity.toml`](identity.toml).

Automated consistency validation:

```bash
CARGO_BUILD_JOBS=4 cargo test -p arxiph-platform --test packaging_identity
```

That test verifies that every platform manifest, `Info.plist`, entitlements file, Gradle build
script, `.desktop` file, AppStream metainfo XML, Flatpak YAML, Windows MSIX manifest, browser
extension manifest, and web `.well-known` file matches `packaging/identity.toml` and contains
zero legacy or mismatched identifiers.

---

## 1. macOS (`com.arxiph.macos`, Team `8H548FVL95`)

### Done in repo
- `platforms/apple/macOS/Info.plist`: bundle ID `com.arxiph.macos`, version stamped from
  `Cargo.toml`, `arxiph://` URL scheme, Touch ID & Camera usage descriptions, `ArxiphAppGroup`
  (`group.com.arxiph`), `ArxiphKeychainAccessGroup` (`8H548FVL95.com.arxiph.shared`),
  `ITSAppUsesNonExemptEncryption = true`, `AppIcon.icns` from `assets/brand/out/macos/AppIcon.icns`.
- `platforms/apple/macOS/Arxiph.entitlements`: Hardened Runtime compatible, `network.client`,
  `network.server` (loopback MCP/proxy/protocol endpoints), `device.camera` (Scan Device
  Invite; signed with or without a provisioning profile), `group.com.arxiph`,
  `$(AppIdentifierPrefix)com.arxiph.shared`, `applinks:link.arxiph.com`,
  `webcredentials:arxiph.com`.
- `platforms/apple/ArxiphApp/PrivacyInfo.xcprivacy`: required privacy manifest.
- `scripts/package-macos.sh`: builds `Arxiph.app` (+ optional `.dmg`), signs with
  `$ARXIPH_SIGN_IDENTITY` (falls back to ad-hoc `-` when unset), and runs `xcrun notarytool` +
  `xcrun stapler` when `ARXIPH_NOTARIZE=1`.

### Still needed before release
- Register App ID `com.arxiph.macos`, App Group `group.com.arxiph`, and Associated Domains
  capability under Apple Team `8H548FVL95` in Apple Developer Portal.
- Provision a macOS Development or Developer ID provisioning profile matching
  `8H548FVL95.com.arxiph.shared` (required for macOS Touch ID Data Protection Keychain).
- Environment variables supplied locally or in release CI (never committed):
  - `ARXIPH_SIGN_IDENTITY` (e.g. `"Developer ID Application: ... (8H548FVL95)"` or `"Apple Development: ... (8H548FVL95)"`)
  - `ARXIPH_PROVISIONING_PROFILE` (optional path to `.provisionprofile` embedded in `Contents/embedded.provisionprofile`)
  - For notarization: `ARXIPH_NOTARIZE=1` plus either `ARXIPH_NOTARY_PROFILE` or
    `ARXIPH_NOTARY_KEY_PATH`, `ARXIPH_NOTARY_KEY_ID`, and `ARXIPH_NOTARY_ISSUER_ID`.

### Release command
```bash
# Local signed dev bundle for Touch ID testing:
ARXIPH_SIGN_IDENTITY="Apple Development: <Name> (8H548FVL95)" \
  ARXIPH_PROVISIONING_PROFILE="/path/to/Arxiph_Mac_Dev.provisionprofile" \
  bash scripts/package-macos.sh --profile debug

# Release signed + notarized DMG:
ARXIPH_SIGN_IDENTITY="Developer ID Application: <Name> (8H548FVL95)" \
  ARXIPH_PROVISIONING_PROFILE="/path/to/Arxiph_Mac_DeveloperID.provisionprofile" \
  ARXIPH_NOTARIZE=1 \
  ARXIPH_NOTARY_KEY_PATH="/path/to/AuthKey.p8" \
  ARXIPH_NOTARY_KEY_ID="<KEY_ID>" \
  ARXIPH_NOTARY_ISSUER_ID="<ISSUER_UUID>" \
  bash scripts/package-macos.sh --profile release --dmg
```

---

## 2. iOS (`com.arxiph.ios` & AutoFill `com.arxiph.ios.autofill`, Team `8H548FVL95`)

### Done in repo
- `platforms/apple/project.yml` & `platforms/apple/Config/Signing.xcconfig`: `DEVELOPMENT_TEAM = 8H548FVL95`,
  app ID `com.arxiph.ios`, AutoFill extension `com.arxiph.ios.autofill`, App Group
  `group.com.arxiph`, Keychain Access Group `$(AppIdentifierPrefix)com.arxiph.shared`,
  Associated Domains (`applinks:link.arxiph.com`, `webcredentials:arxiph.com`), launch screen,
  canonical `AppIcon.appiconset`.
- `platforms/apple/ArxiphApp/Info.plist` & `platforms/apple/ArxiphCredentialProvider/Info.plist`:
  includes `ITSAppUsesNonExemptEncryption = true` (required because Arxiph ships client-side
  end-to-end vault cryptography beyond OS HTTPS/TLS; file the annual BIS self-classification
  report / French encryption declaration before App Store distribution).
- `platforms/apple/ArxiphApp/PrivacyInfo.xcprivacy` &
  `platforms/apple/ArxiphCredentialProvider/PrivacyInfo.xcprivacy`.

### Still needed before release
- Register App IDs `com.arxiph.ios` and `com.arxiph.ios.autofill` plus App Group
  `group.com.arxiph` under Apple Team `8H548FVL95`.
- App Store Connect API key (`APP_STORE_CONNECT_API_KEY_PATH`, `APP_STORE_CONNECT_KEY_ID`,
  `APP_STORE_CONNECT_ISSUER_ID`) and App Store distribution certificate / provisioning profiles.
- App Store listing metadata, screenshots, privacy questionnaire, and encryption export compliance
  documentation.

### Release command
```bash
bash platforms/apple/Scripts/build-xcframework.sh --profile release-small
bash platforms/apple/Scripts/generate-project.sh
xcodebuild -project platforms/apple/Arxiph.xcodeproj \
  -scheme ArxiphApp -configuration Release -destination 'generic/platform=iOS' \
  -archivePath target/ios/Arxiph.xcarchive archive
```

---

## 3. Android (`com.arxiph.android`)

### Done in repo
- `platforms/android/app/build.gradle.kts`: `applicationId = "com.arxiph.android"`,
  `versionName` / `versionCode` derived from root `Cargo.toml` (overridable via Gradle properties),
  release signing config read strictly from environment variables (never committed).
- `platforms/android/app/src/main/AndroidManifest.xml`: adaptive icons, `ArxiphAutofillService`,
  `ArxiphCredentialProviderService`, App Links `intent-filter` (`android:autoVerify="true"`) for
  `https://link.arxiph.com`, and `arxiph://` URL scheme.

### Still needed before release
- Generate an Android upload keystore (outside git) and set:
  - `ARXIPH_ANDROID_KEYSTORE_PATH`
  - `ARXIPH_ANDROID_KEYSTORE_PASSWORD`
  - `ARXIPH_ANDROID_KEY_ALIAS`
  - `ARXIPH_ANDROID_KEY_PASSWORD`
- Replace `<SHA256_CERT_FINGERPRINT>` in `web/well-known/assetlinks.json` (and template) with the
  Play App Signing SHA-256 certificate fingerprint.
- Google Play Console service account JSON + store listing.

### Release command
```bash
bash platforms/android/scripts/build-rust-android.sh --release
(cd platforms/android && ./gradlew :app:bundleRelease)
```

---

## 4. Linux (`com.arxiph.linux`)

### Done in repo
- `platforms/linux/desktop/com.arxiph.linux.desktop` (Desktop Entry v1.5, `x-scheme-handler/arxiph`).
- `platforms/linux/desktop/com.arxiph.linux.metainfo.xml` (AppStream metadata with Faience branding).
- `platforms/linux/flatpak/com.arxiph.linux.yml` (minimal-sandbox Flatpak manifest).
- `platforms/linux/deb/`, `platforms/linux/rpm/`, `platforms/linux/appimage/`,
  `platforms/linux/udev/70-arxiph-fido2.rules`, and `platforms/linux/native-messaging/`
  (`com.arxiph.native_host`).
- Full icon set in `assets/brand/out/linux/hicolor/`.

### Still needed before release
- GPG release signing key (`ARXIPH_LINUX_GPG_KEY_ID`) for `.deb` / `.rpm` repo metadata if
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

## 5. Windows (`com.arxiph.windows`)

### Done in repo
- `platforms/windows/AppxManifest.xml`: MSIX identity `com.arxiph.windows`, publisher placeholder
  `CN=Arxiph Dev`, version `0.1.0.0`, full-trust desktop app + Windows 11 24H2+ WebAuthn COM
  passkey plugin server (`arxiph-win-plugin.exe`), canonical Faience logo assets.
- `platforms/windows/scripts/build-dev-msix.ps1`: stages binaries + icons, packs `.msix` via
  `MakeAppx.exe`, and supports env-gated production signing (`$env:ARXIPH_WIN_CERT_THUMBPRINT` /
  `$env:ARXIPH_WIN_PUBLISHER` / Azure Trusted Signing).

### Still needed before release
- Microsoft Partner Center / EV Code Signing or Azure Trusted Signing certificate matching the
  final `Publisher` DN (replacing `CN=Arxiph Dev`).
- Environment variables in release CI: `ARXIPH_WIN_PUBLISHER`, `ARXIPH_WIN_CERT_THUMBPRINT` (or
  Azure Trusted Signing metadata JSON) and `ARXIPH_WIN_TIMESTAMP_URL`.

### Release command (Windows 11 SDK 10.0.26100.0+)
```powershell
pwsh platforms/windows/scripts/build-dev-msix.ps1 -Configuration release -Arch x64 -Sign
```

---

## 6. Browser Extensions (`extension@arxiph.com`, native host `com.arxiph.native_host`)

### Done in repo
- `extension/manifests/firefox.manifest.json`: `browser_specific_settings.gecko.id = "extension@arxiph.com"`.
- `extension/manifests/{chrome,edge,safari}.manifest.json`: MV3 manifests built cleanly with
  `cd extension && npm run build`.
- `extension/safari/`: Safari Web Extension target (`com.arxiph.macos.safari-extension`, App Group
  `group.com.arxiph`, Keychain Access Group `$(AppIdentifierPrefix)com.arxiph.shared`, native host
  `com.arxiph.native_host`).

### Still needed before release
- Chrome Web Store & Edge Add-ons developer account registration; once assigned a permanent
  extension public key, record it in `packaging/identity.toml` (`chrome_key_placeholder`) and pass
  `--chrome-ext-id` during native messaging manifest generation.
- Mozilla Add-ons (AMO) API credentials (`WEB_EXT_API_KEY`, `WEB_EXT_API_SECRET`) for signing
  `extension@arxiph.com`.

### Release command
```bash
cd extension && npm run typecheck && npm test && npm run build
```

---

## 7. Web (`link.arxiph.com` `.well-known` & Branded Viewer)

### Done in repo
- `web/well-known/apple-app-site-association` (and `.template.json`): populated with Team
  `8H548FVL95` for both `8H548FVL95.com.arxiph.ios` and `8H548FVL95.com.arxiph.macos` across
  `webcredentials` and `applinks` (`/s/b/*`, `/s/*`).
- `web/well-known/assetlinks.json` (and `.template`): populated with Android package
  `com.arxiph.android` and explicit `<SHA256_CERT_FINGERPRINT>` placeholder.
- `web/branded-viewer/theme.json` + PNG assets + `publish-viewer.sh`.

### Still needed before release
- Replace `<SHA256_CERT_FINGERPRINT>` in `web/well-known/assetlinks.json` once the Android release
  signing key is created.
- Deploy `web/well-known/apple-app-site-association` at `https://link.arxiph.com/.well-known/apple-app-site-association`
  (served with `Content-Type: application/json`, no redirects) and `web/well-known/assetlinks.json`
  at `https://link.arxiph.com/.well-known/assetlinks.json`.
- Private Base viewer publish credentials (`ARXIPH_PRIVATEBASE_VIEWER_KEY_ID`, etc.) for
  `web/branded-viewer/scripts/publish-viewer.sh`.
