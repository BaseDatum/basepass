<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Apple Multiplatform Host & AutoFill Extension (iOS 17+ / macOS 14+)

Reproducible XcodeGen workspace for the Arxiph Apple client shell (`ArxiphApp`), shared framework (`ArxiphShared`), UniFFI bindings framework (`ArxiphFFI`), and AutoFill / Passkey Credential Provider extension (`ArxiphCredentialProvider`).

Arxiph ships **no server**: all sync, storage, encryption, and passkey cryptography execute locally on top of Private Base via the Rune-free, `mcp`-free `crates/arxiph-ffi` UniFFI `0.31.0` facade.

## Target Architecture

| Target | Product Type | Bundle ID | Keychain Role | Notes |
|---|---|---|---|---|
| `ArxiphFFI` | Framework | `com.basedatum.arxiph.ffi` | — | Wraps `Generated/Swift/ArxiphFFI.swift` and multi-slice `Generated/ArxiphFFI.xcframework` (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin`; zero `rune`, zero `rmcp`). |
| `ArxiphShared` | Framework | `com.basedatum.arxiph.shared` | — | App Group & Keychain Access Group config, `ArxiphAppleBiometricProvider`, `ArxiphApplePasskeyAuthenticator`, `ArxiphApplePlatformKeyStore`, `VaultCoordinator` (`ArxiphVaultClient`), `CredentialServiceMapper`, `CredentialIdentitySync`, `CredentialProviderEngine`. Extension-safe (`APPLICATION_EXTENSION_API_ONLY = YES`). |
| `ArxiphApp` | Application (iOS 17+ / macOS 14+) | `com.basedatum.arxiph.app` | `.owner` | Multiplatform SwiftUI host shell styled with read-only `ArxiphTokens` (Faience dark/light/contrast), `PrivacyShieldOverlay` on `scenePhase` / `willResignActive`, concealed clipboard copy, and `RuneHostBridge` seam for future `RuneHostView` embedding. |
| `ArxiphCredentialProvider` | App Extension (`.appex`) | `com.basedatum.arxiph.app.credential-provider` | `.reader` | `ASCredentialProviderViewController` providing passwords, TOTP one-time codes (iOS 18+ / macOS 15+), passkey assertions, and passkey registration (iOS 17+ / macOS 14+), and saving new or changed passwords offered by the system (iOS 26.2+, `SupportsSavePasswordCredentials`). Strictly zero `rune` dependencies to stay under the iOS AutoFill `< 25-30 MiB` RSS budget. |
| `ArxiphUnitTests` | Unit Test Bundle | `com.basedatum.arxiph.tests.unit` | — | XCTest sources under `Tests/ArxiphUnitTests/` (owned by `W5-E2E-MOBILE`). |
| `ArxiphUITests` | UI Test Bundle | `com.basedatum.arxiph.tests.ui` | — | XCUITest sources under `Tests/ArxiphUITests/` (owned by `W5-E2E-MOBILE`). |

## Prerequisites

- macOS with Xcode 16+ / Xcode 26 (`xcodebuild`, iOS & iOS Simulator SDKs)
- `xcodegen` (`brew install xcodegen`, verified against `2.46.0`)
- Rust toolchain (`rust-toolchain.toml`) with targets installed:
  ```bash
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin
  ```

## Reproducible Local Build (Unsigned Simulator / Dev)

1. Generate the Xcode project from `project.yml`:
   ```bash
   bash platforms/apple/Scripts/generate-project.sh
   ```
2. Build the multi-slice `ArxiphFFI.xcframework` and UniFFI Swift bindings (respects `CARGO_BUILD_JOBS=4`, builds sequentially, supports `--profile debug|release|release-small`, never enables `mcp` or `rune`, and refreshes `Arxiph.xcodeproj`):
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/target" \
     bash platforms/apple/Scripts/build-xcframework.sh --profile release-small
   ```
3. Build unsigned for iOS Simulator (`CODE_SIGNING_ALLOWED=NO`):
   ```bash
   xcodebuild -project platforms/apple/Arxiph.xcodeproj \
     -scheme ArxiphApp \
     -destination 'generic/platform=iOS Simulator' \
     CODE_SIGNING_ALLOWED=NO build
   ```
4. Run unit tests on an iOS Simulator (ad-hoc signing enables Simulator Keychain access for `AutoFillMemoryBudgetTests`):
   ```bash
   xcodebuild -project platforms/apple/Arxiph.xcodeproj \
     -scheme ArxiphApp \
     -destination 'platform=iOS Simulator,name=iPhone 16' \
     CODE_SIGN_IDENTITY="-" CODE_SIGNING_REQUIRED=NO \
     -only-testing:ArxiphUnitTests test
   ```
5. Measure the isolated iOS AutoFill extension memory budget against Apple's 30.00 MiB (`31,457,280` B) Jetsam `phys_footprint` limit (also records informational `resident_size` in `target/apple/autofill-rss-report.json`):
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/target" \
     bash platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small
   ```
6. Run macOS and standalone iOS Simulator Rune launch verification:
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/target" \
     bash platforms/apple/Scripts/test-rune-launch.sh --macos --ios-sim
   ```

## Signing & Local Overrides (Distribution Out of Scope for Wave 7)

`Config/Signing.xcconfig` intentionally leaves `DEVELOPMENT_TEAM` blank and omits provisioning profiles. To sign locally for a physical device:

1. Create a gitignored `platforms/apple/Config/Signing.local.xcconfig`:
   ```text
   DEVELOPMENT_TEAM = ABCDE12345
   ```
2. Ensure App Group `group.com.basedatum.arxiph.vault` and Keychain Access Group `$(AppIdentifierPrefix)com.basedatum.arxiph.shared` are enabled on both `com.basedatum.arxiph.app` and `com.basedatum.arxiph.app.credential-provider` in the Apple Developer portal.
3. For Associated Domains (`webcredentials:arxiph.com`), uncomment the `com.apple.developer.associated-domains` block in `ArxiphApp/ArxiphApp.entitlements` after publishing `web/well-known/apple-app-site-association.template.json` with your Team ID.

## Security & Secret Hygiene

- Vault SQLite files and Private Base sidecars (`.privatebase-lock`, `.privatebase-account.json`, `-wal`, `-shm`, etc.) are stored under the App Group container (with Application Support fallback in unsigned simulator runs) and explicitly marked `isExcludedFromBackup = true`.
- `ArxiphApp` obscures the UI with `PrivacyShieldOverlay` and clears transient decrypted fields whenever the scene resigns active status, locking the vault immediately on backgrounding.
- `RevealedCredential`, `GeneratedTotp`, and `PasswordFillPayload` strictly redact passwords and TOTP codes (`[REDACTED]`) in both `description` and `debugDescription`; `os.Logger` calls never emit secret payloads.
- `ArxiphCredentialProvider` fails closed (`ASExtensionError.userInteractionRequired`) on non-interactive AutoFill requests whenever the vault is locked.
