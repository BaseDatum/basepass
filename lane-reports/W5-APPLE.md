<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W5-APPLE

**Board task(s):** T25 (Apple iOS/macOS Multiplatform Host Shell, AutoFill / Passkey Credential Provider Extension & Shared Framework)
**Contract:** `docs/contracts/wave-5.md` (Seam W5-S0, Seam W5-S1, Sections 5, 6, 8, 10, 12)
**Mode:** NO-COMPILE writer lane (zero `cargo`, `rustc`, `xcodebuild`, `xcodegen`, `swift`, or mutating `git` invocations).

---

## 1. Summary & Owned Files Written

All files written fall strictly within `W5-APPLE`'s exclusive Section 5 ownership. Zero non-owned files (`crates/basepass-ffi/src/**`, `platforms/apple/BasePassTokens/**`, `platforms/apple/Tests/**`, `extension/safari/**`, `.gitignore`, root `Cargo.toml`) were modified.

- `platforms/apple/project.yml` — XcodeGen `2.46.0` multiplatform specification (`iOS 17.0` / `macOS 14.0`, `SWIFT_VERSION = 5.9`) declaring `BasePassFFI`, `BasePassShared`, `BasePassCredentialProvider`, `BasePassApp`, `BasePassUnitTests`, `BasePassUITests`, and the `BasePassApp` scheme.
- `platforms/apple/Config/Base.xcconfig` — Shared Apple build settings including `Signing.xcconfig` and optional gitignored `Signing.local.xcconfig`.
- `platforms/apple/Config/Debug.xcconfig` — Debug configuration with `ENABLE_TESTABILITY = YES`.
- `platforms/apple/Config/Release.xcconfig` — Release optimization configuration.
- `platforms/apple/Config/Signing.xcconfig` — Explicit Wave 5 signing placeholders (`DEVELOPMENT_TEAM =`, `BASEPASS_BUNDLE_ID_PREFIX = io.basepass`, `BASEPASS_APP_GROUP = group.io.basepass.vault`, `BASEPASS_KEYCHAIN_ACCESS_GROUP_SUFFIX = io.basepass.shared`).
- `platforms/apple/Config/BasePassFFIAnchor.swift` — Anchor source keeping the `BasePassFFI` target valid for `xcodegen generate` before `build-xcframework.sh` emits `Generated/Swift/BasePassFFI.swift`.
- `platforms/apple/Scripts/generate-project.sh` — Reproducible XcodeGen project generator script (executable).
- `platforms/apple/Scripts/build-xcframework.sh` — Sequential multi-slice `basepass-ffi` builder (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin`, `CARGO_BUILD_JOBS=4`, never enabling `mcp`), `basepass-bindgen --language swift` runner, `xcodebuild -create-xcframework` assembler, zero-`rmcp`/zero-`rune` symbol verifier, and automatic `generate-project.sh` refresh (executable).
- `platforms/apple/BasePassShared/BasePassError.swift` — Swift error enum (`BasePassError`) wrapping `BasePassFFI.FfiError` without embedding secret material.
- `platforms/apple/BasePassShared/BasePassModels.swift` — Frozen `BasePassVaultClient` protocol and `Sendable` value models (`CredentialCandidate`, redacted `RevealedCredential`, redacted `GeneratedTotp`, `PasskeyCreateInput`, `PasskeyCreateOutput`, `PasskeyAssertionInput`, `PasskeyAssertionOutput`).
- `platforms/apple/BasePassShared/BasePassAppGroup.swift` — Frozen `BasePassAppGroupConfig` (App Group container resolution with unsigned Application Support fallback, sanitized `vaultDatabaseURL`/`vaultDatabasePath`, strict `validateResolvedAccessGroup` matching Rust `KeychainAccessGroup::new`, iCloud/Finder backup exclusion for vault SQLite + Private Base sidecars) and `BasePassBootstrap` startup helper.
- `platforms/apple/BasePassShared/CredentialServiceMapper.swift` — Frozen `CredentialServiceMapper` normalizing `.domain` and `.URL` Apple service identifiers into canonical HTTPS/HTTP URIs while rejecting unsafe schemes (`javascript:`, `file:`, `data:`) and scrubbing userinfo/query/fragments.
- `platforms/apple/BasePassShared/BasePassAppleBiometricProvider.swift` — `BasePassFFI.FfiBiometricProvider` conformance over `SecAccessControlCreateWithFlags(..., kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, ...)` + `LAContext` + optional `kSecAttrAccessGroup`.
- `platforms/apple/BasePassShared/BasePassApplePasskeyAuthenticator.swift` — Extension-safe `BasePassFFI.FfiPasskeyAuthenticator` conformance over `ASAuthorizationPlatformPublicKeyCredentialProvider`, advertising `supportsPrf()` under `#available(iOS 18.0, macOS 15.0, *)` and mapping cancellation to `"cancel"` detail strings for Rust `PbPasskeyError::Cancelled`.
- `platforms/apple/BasePassShared/BasePassApplePlatformKeyStore.swift` — `BasePassFFI.FfiPlatformKeyStore` conformance over synchronizable iCloud Keychain (`kSecAttrSynchronizable = kCFBooleanTrue`, `kSecAttrAccessibleAfterFirstUnlock`) for restore-only recovery keys.
- `platforms/apple/BasePassShared/VaultCoordinator.swift` — `LiveFfiVaultClient` wrapping `BasePassFFI.FfiVaultHandle` (running blocking Argon2id / Keychain / ASAuthorization calls off `@MainActor`) and `public actor VaultCoordinator: BasePassVaultClient` supporting both live `FfiVaultHandle` and mocked `BasePassVaultClient` test doubles.
- `platforms/apple/BasePassShared/CredentialIdentitySync.swift` — `CredentialIdentitySync` (`ASCredentialIdentityStore` helpers for passwords, passkeys, and iOS 18+/macOS 15+ one-time codes) and testable `CredentialProviderEngine` enforcing fail-closed locked-vault behavior across password, TOTP, passkey assertion, and passkey registration flows.
- `platforms/apple/BasePassShared/BasePassThemeSupport.swift` — `BasePassAppearance` + WCAG 1.4.1 icon-and-text `BasePassStatusBadge` wired directly to read-only `BasePassTokens`.
- `platforms/apple/BasePassApp/Info.plist` — Multiplatform app plist declaring `NSFaceIDUsageDescription`, `BasePassAppGroup`, and `BasePassKeychainAccessGroup`.
- `platforms/apple/BasePassApp/BasePassApp.entitlements` — App Sandbox, `network.client`, App Group `group.io.basepass.vault`, Keychain Access Group `$(AppIdentifierPrefix)io.basepass.shared`, and commented Associated Domains placeholder.
- `platforms/apple/BasePassApp/BasePassAppMain.swift` — `@main` multiplatform SwiftUI entry point calling `BasePassBootstrap.configureProcess(role: .owner, registerRecoveryKeyStore: true)` before vault open and observing `scenePhase` + `willResignActive`/`didEnterBackground` to activate `PrivacyShieldOverlay` and lock the vault.
- `platforms/apple/BasePassApp/AppSessionModel.swift` — `@MainActor` session controller managing mobile `19 MiB` Argon2id master password setup/unlock, biometric unlock, Passkey PRF anchor injection (using `UIApplication`/`NSApplication` strictly inside `BasePassApp`, never in extension-safe `BasePassShared`), URI lookup, concealed reveal/copy (`localOnly` + 30s expiry on iOS, `ConcealedType` + `TransientType` on macOS), TOTP generation, and AutoFill identity sync.
- `platforms/apple/BasePassApp/VaultHostView.swift` — Multiplatform Faience-themed host workspace with Dynamic Type support (`>= 44pt` touch targets) and deterministic `accessibilityIdentifier` hooks for `BasePassUITests`.
- `platforms/apple/BasePassApp/PrivacyShieldOverlay.swift` — Full-bleed Faience privacy shield obscuring secrets when inactive/backgrounded.
- `platforms/apple/BasePassApp/RuneHostBridge.swift` — `BasePassRuneHostBridge` + `RuneHostContainerView` seam prepared for future `RuneHostView` (`ios/RuneView`) embedding inside `BasePassApp` while keeping extensions 100% Rune-free.
- `platforms/apple/BasePassCredentialProvider/Info.plist` — Credential provider extension plist declaring `com.apple.authentication-services-credential-provider-ui`, `$(PRODUCT_MODULE_NAME).CredentialProviderViewController`, and `ProvidesPasswords`, `ProvidesPasskeys`, `ProvidesOneTimeCodes`, `ShowsConfigurationUI`.
- `platforms/apple/BasePassCredentialProvider/BasePassCredentialProvider.entitlements` — App Sandbox, App Group `group.io.basepass.vault`, and Keychain Access Group `$(AppIdentifierPrefix)io.basepass.shared` (no `network.client`, matching local-only extension open).
- `platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift` — Multiplatform (iOS `UIHostingController` + macOS `NSHostingController` with `loadView()`) `ASCredentialProviderViewController` bootstrapping `.reader` Keychain sharing and implementing password, TOTP, passkey assertion, passkey registration, non-interactive fail-closed check, and configuration UI flows with zero `rune` dependencies.
- `platforms/apple/BasePassCredentialProvider/CredentialProviderSheetView.swift` — Faience-themed extension sheet UI (lock/biometric/master-password unlock, credential picker, passkey creation confirmation, configuration summary).
- `platforms/apple/README.md` — Build, testing, signing placeholder, and security documentation.

---

## 2. Public API Exposed & Frozen Seam Compliance

Every frozen symbol in Contract Section 6.1.2 (Seam W5-S1) is implemented with exact names, parameter labels, and types in `BasePassShared`:

- `public protocol BasePassVaultClient: Sendable` — all 9 frozen methods (`isLocked()`, `lock()`, `unlockWithPassword(_:)`, `lookupForUri(_:)`, `revealCredential(itemId:nowUnixSecs:)`, `generateTotp(itemId:nowUnixSecs:)`, `passkeyMakeCredential(_:nowMs:)`, `passkeyGetAssertion(_:)`, `close()`).
- `public struct BasePassAppGroupConfig: Sendable, Equatable` — `appGroupIdentifier == "group.io.basepass.vault"`, `keychainAccessGroupSuffix == "io.basepass.shared"`, `validateResolvedAccessGroup(_:)`, `resolveContainerURL(fileManager:)`, `vaultDatabaseURL(vaultName:baseDirectory:)`, plus convenience `vaultDatabasePath(name:fileManager:)`, `resolveKeychainAccessGroup(bundle:)`, `ensureVaultDatabaseURL(vaultName:fileManager:)`, `excludeSensitiveSidecarsFromBackup(vaultURL:fileManager:)`.
- `public enum CredentialServiceMapper` — `uriForServiceIdentifier(identifier:isDomain:) -> String?`, plus `originForRelyingParty(_:)` and `uri(for: ASCredentialServiceIdentifier)`.
- Platform adapters matching frozen Seam W5-S0 (`crates/basepass-ffi/src/callbacks.rs`): `BasePassAppleBiometricProvider: FfiBiometricProvider`, `BasePassApplePasskeyAuthenticator: FfiPasskeyAuthenticator`, `BasePassApplePlatformKeyStore: FfiPlatformKeyStore`.
- Orchestration types: `VaultCoordinator`, `LiveFfiVaultClient`, `CredentialIdentitySync`, `CredentialProviderEngine`, `PasskeyIdentityDescriptor`, `PasswordFillPayload`, `BasePassError`, `BasePassBootstrap`, `BasePassAppearance`, `BasePassStatusBadge`.

### Seam Divergences & SDK Signature Corrections Recorded

1. **`ASPasskeyAssertionCredential` initializer argument order (Apple SDK correction):**
   - Contract §6.1.1 prose listed `ASPasskeyAssertionCredential(userHandle:clientDataHash:authenticatorData:signature:relyingParty:credentialID:)`.
   - Verified directly against Xcode 26.0 `ASPasskeyAssertionCredential.h:26`: the real Apple SDK initializer order is `ASPasskeyAssertionCredential(userHandle:relyingParty:signature:clientDataHash:authenticatorData:credentialID:)`. Implemented using the exact SDK order so it compiles cleanly on first build.
2. **Apple `ASCredentialProviderViewController` pre-hashed `clientDataHash` vs frozen `basepass-ffi` raw `challenge` (cryptographic gap logged for follow-up):**
   - Apple's `ASPasskeyCredentialRequest` and `ASPasskeyCredentialRequestParameters` supply a pre-hashed 32-byte `clientDataHash: Data` (Safari/ASAuthorization hashes `CollectedClientData` before invoking the extension), whereas frozen `basepass-ffi`'s `FfiPasskeyCreateRequest` / `FfiPasskeyAssertionRequest` accept raw `challenge: Vec<u8>` and construct + SHA-256 hash a fresh `CollectedClientData` inside `crates/basepass-ffi/src/passkey.rs`.
   - Because `crates/basepass-ffi/src/` is strictly frozen in Wave 5, `CredentialProviderEngine` forwards `clientDataHash` into `FfiPasskey*Request.challenge` and returns Apple's `clientDataHash` in `ASPasskeyAssertionCredential` / `ASPasskeyRegistrationCredential`. Live Safari WebAuthn RP verification of signatures emitted by the extension will require a follow-up `basepass-ffi` addition accepting pre-hashed `client_data_hash: [u8; 32]` directly (listed in Section 4 below).
3. **`BasePassFFI` dynamic framework target separation:**
   - `project.yml` declares a `BasePassFFI` dynamic framework target (wrapping `Generated/Swift/BasePassFFI.swift` + linking `Generated/BasePassFFI.xcframework` with `embed: false`) embedded once inside `BasePassApp.app/Frameworks/BasePassFFI.framework` and linked (`embed: false`) by `BasePassShared`, `BasePassCredentialProvider`, and `BasePassUnitTests`. This guarantees `import BasePassFFI` works across all targets with zero duplicate Rust staticlib copies and keeps `.appex` binary footprint minimal.

---

## 3. Dependency Asks (for Integrator)

No new Cargo, npm, Gradle, or third-party SwiftPM dependencies are required in Wave 5.

- Local SwiftPM package consumed (read-only): `platforms/apple/BasePassTokens` (already present in repo).
- Host tools required for Integrator Gate Step 5 (verified present on Machine `333` per Contract §8):
  - `XcodeGen 2.46.0`
  - `Xcode 26.0` (`17A324`, `Swift 6.2`, `iOS 17.0+` / `macOS 14.0+` SDKs)
  - Rust targets: `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin`
  - Existing `crates/basepass-ffi` (`uniffi = "0.31.0"`, `bindgen-cli = ["uniffi/cli"]`, default features — `mcp` OFF)

---

## 4. Glue / Non-Owned File Requests (for Integrator)

1. **`.gitignore` (Integrator-owned, Contract §11.1):** Add the following entries so generated Xcode projects, XCFrameworks, UniFFI Swift sources, and developer local signing overrides are never committed:
   ```gitignore
   platforms/apple/BasePass.xcodeproj/
   platforms/apple/Generated/
   platforms/apple/Config/Signing.local.xcconfig
   ```
2. **Integrator Gate Step 5 execution order note:**
   - Running `xcodegen generate --spec platforms/apple/project.yml` followed by `bash platforms/apple/Scripts/build-xcframework.sh --profile debug` works seamlessly because `BasePassFFIAnchor.swift` keeps the initial `xcodegen generate` valid AND `build-xcframework.sh` automatically re-runs `generate-project.sh` after staging `Generated/Swift/BasePassFFI.swift` and `Generated/BasePassFFI.xcframework`.
   - When running `xcodebuild ... test-without-building`, note that `xcodebuild ... build-for-testing` (or `xcodebuild ... test`) is needed to compile `BasePassUnitTests` / `BasePassUITests` (since plain `xcodebuild ... build` skips `[test]`-only scheme targets).
3. **Post-Wave-5 `crates/basepass-ffi` follow-up asks (NOT for Wave 5 — `basepass-ffi/src` stays frozen):**
   - Add `passkey_make_credential_with_client_data_hash` / `passkey_get_assertion_with_client_data_hash` (accepting 32-byte `client_data_hash: Vec<u8>`) so iOS/macOS `ASCredentialProviderViewController` signs directly over Apple's `clientDataHash` for live Safari WebAuthn RP verification.
   - Add `list_credential_identities()` and `sync_for_at_most(timeout_ms)` per Contract §12.2 for proactive `ASCredentialIdentityStore` bulk sync and `BGAppRefreshTask`.

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Source & SDK Headers
- **`crates/basepass-ffi` (`9dd9a22` / `6132bc0`):** Read `uniffi.toml`, `Cargo.toml`, `src/{lib,vault,types,callbacks,keychain,error,config,adapters,passkey,bin/basepass-bindgen}.rs`. Verified all exported functions, `FfiVaultHandle` async/sync methods, `FfiError` variants (using `detail`), `FfiKeychainSharingRole`, and `FfiBiometricProvider` / `FfiPasskeyAuthenticator` / `FfiPlatformKeyStore` method signatures.
- **`uniffi_bindgen-0.31.0` & `uniffi_meta-0.31.0` (`~/.cargo/registry/src`):** Verified `Vec<u8>` -> `Type::Bytes` -> Swift `Data`, `Vec<Vec<u8>>` -> `[Data]`, `Vec<i32>` -> `[Int32]`, `FfiError` PascalCase cases (`.Locked`, `.InvalidCredentials(detail:)`, etc.), `FfiKeychainSharingRole` camelCase cases (`.owner`, `.reader`), callback protocols (`AnyObject, Sendable`), alternate constructor `FfiVaultHandle.openMobile(dbPath:vaultName:)`, and emitted filenames (`BasePassFFI.swift`, `BasePassFFIFFI.h`, `BasePassFFIFFI.modulemap`).
- **Private Base (`f51b6f8f`, read-only):** Read `sdks/swift/Sources/PrivateBase/{AppleBiometricProvider,PasskeyAuthenticatorApple,RecoveryPlatformKeyApple,KeychainSharing,PrivateBase}.swift`, `sdks/swift/Package.swift`, `scripts/sdk/build-swift-ios.sh`, `scripts/bindings/generate.sh`, and `examples/qr-share/platform/ios/project.yml`.
- **BasePass read-only assets:** Read `platforms/apple/BasePassTokens/{BasePassTokens.swift,Package.swift}`, `crates/basepass-platform/src/keychain/mod.rs`, `extension/safari/Shared (Extension)/{Info.plist,BasePassSafariExtension.entitlements}`.
- **Xcode 26.0 iOS SDK Headers & Swift Interface (`/Applications/Xcode.app`):** Read `ASCredentialProviderViewController.h`, `ASCredentialProviderExtensionContext.h`, `ASPasskeyCredentialRequest.h`, `ASPasskeyAssertionCredential.h`, `ASPasskeyRegistrationCredential.h`, `ASPasskeyCredentialIdentity.h`, `ASCredentialIdentityStore.h`, `ASOneTimeCodeCredential.h`, `ASOneTimeCodeCredentialIdentity.h`, `ASOneTimeCodeCredentialRequest.h`, `ASPasswordCredentialRequest.h`, `ASPasswordCredentialIdentity.h`, `ASPasskeyCredentialRequestParameters.h`, `ASExtensionErrors.h`, `ASCredentialRequest.h`, `ASCredentialIdentity.h`, `ASCOSEConstants.h`, `ASFoundation.h`, `ASAuthorizationController.h`, `UIPasteboard.h`, and `AuthenticationServices.swiftmodule/arm64e-apple-ios.swiftinterface`.
- **XcodeGen `2.46.0`:** Read `/opt/homebrew/Cellar/xcodegen/2.46.0/CHANGELOG.md` confirming `supportedDestinations: [iOS, macOS]` with `platform: auto`.

### Not Run / Pending Integrator Verification (NO-COMPILE Lane)
- `xcodegen generate --spec platforms/apple/project.yml`
- `bash platforms/apple/Scripts/build-xcframework.sh --profile debug`
- `xcodebuild` compilation for iOS Simulator and macOS, plus `BasePassUnitTests` / `BasePassUITests` execution (will be run by Integrator in Gate Step 5).

---

## 6. Tests Written

Per Contract Section 5 zero-overlap ownership, `platforms/apple/Tests/BasePassUnitTests/**` and `platforms/apple/Tests/BasePassUITests/**` are **exclusively owned by `W5-E2E-MOBILE`** — `W5-APPLE` did not create files under `platforms/apple/Tests/`.

To enable full automated XCTest & XCUITest coverage by `W5-E2E-MOBILE` (running directly on Machine `333` via iOS Simulator):
- Wired both `BasePassUnitTests` (`Tests/BasePassUnitTests`, `optional: true`) and `BasePassUITests` (`Tests/BasePassUITests`, `optional: true`) in `platforms/apple/project.yml` and attached them to the `BasePassApp` test scheme.
- Exposed mock-friendly `BasePassVaultClient` protocol, `VaultCoordinator(client:)`, `CredentialProviderEngine(client:)`, `BasePassAppGroupConfig`, `CredentialServiceMapper`, and `CredentialIdentitySync` in `BasePassShared`.
- Added deterministic `accessibilityIdentifier` and accessible labels across `VaultHostView` and `PrivacyShieldOverlay` (`basepass.lockScreen`, `basepass.masterPasswordField`, `basepass.unlockButton`, `basepass.biometricUnlockButton`, `basepass.vaultWorkspace`, `basepass.searchField`, `basepass.credentialList`, `basepass.credentialDetail`, `basepass.privacyShield`, etc.) with Dynamic Type scaling support.

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Used
- **Vault at-rest encryption, sync & KDF (inherited via `basepass-ffi` / `basepass-store` / Private Base):**
  - 256-bit `XChaCha20-Poly1305` / `AES-256-GCM-SIV` item & SQLite encryption, `BLAKE3` hashing, and mobile `Argon2id` (`KdfTargetProfile::MobileLowMemory`: `19 MiB`, `t=4`, `p=1`) via `FfiVaultHandle.configureMasterPasswordMobile`.
  - X-Wing (`X25519 + ML-KEM-768`) key exchange and `ML-DSA-65 + Ed25519` composite signatures inside Private Base sync/sharing/recovery layers.
- **Stored website passkeys via `BasePassCredentialProvider` (`FfiVaultHandle.passkeyMakeCredential` / `passkeyGetAssertion`):**
  - Preserves `basepass-core`'s default `pq-passkeys` feature: whenever a Relying Party advertises FIPS 204 `ML-DSA-65` (COSE `-49`) or `ML-DSA-44` (COSE `-48`) in `supportedAlgorithms` (or passes an empty list), BasePass selects ML-DSA automatically without downgrading.

### Still Classical (Approved Exceptions per Contract §3)

| Primitive / Surface | Where Used | Reason Still Classical |
|---|---|---|
| Apple Secure Enclave / Data Protection Keychain (`SecAccessControlCreateWithFlags` `.biometryCurrentSet`, `LAContext`) | `BasePassAppleBiometricProvider.swift` | OS hardware security module / Keychain API controlled by Apple iOS/macOS; wraps BasePass's 256-bit (32-byte) quantum-safe local wrapping secret as OS defense-in-depth. |
| Apple iCloud Keychain (`kSecAttrSynchronizable = true`) | `BasePassApplePlatformKeyStore.swift` | OS E2EE platform recovery key store controlled by Apple for restore-only recovery key blobs. |
| Apple `ASAuthorization` Platform Passkey & PRF (`iOS 18+` / `macOS 15+`) | `BasePassApplePasskeyAuthenticator.swift` | External OS WebAuthn platform authenticator API (`ES256` / hardware attestation); feeds a 256-bit PRF secret into Private Base's quantum-safe KDF gate. |
| Website Passkey fallback (`ES256` COSE `-7`, `EdDSA` `-8`, `RS256` `-257`) | `CredentialProviderViewController.swift` / `CredentialProviderEngine` | Fallback only when an external Relying Party or Apple's `ASPasskeyCredentialRequest.supportedAlgorithms` does not advertise ML-DSA. |
| RFC 6238 / RFC 4226 TOTP (`HMAC-SHA1` legacy fallback) | `VaultHostView.swift` / `CredentialProviderViewController.swift` | External TOTP Relying Party interoperability specification. |

---

## 8. Open Questions / Risks

1. **Safari WebAuthn `clientDataHash` passthrough in `basepass-ffi`:** As detailed in Section 2, Apple's `ASCredentialProviderViewController` provides pre-hashed `clientDataHash` rather than raw `challenge`. Full live Safari RP signature verification awaits a follow-up `basepass-ffi` API accepting `client_data_hash: Vec<u8>` directly (keeping Wave 5's `basepass-ffi/src` freeze intact).
2. **Proactive `ASCredentialIdentityStore` bulk sync & `BGAppRefreshTask`:** Per Contract §12.2 (accepted ruling), Wave 5 wires `CredentialIdentitySync` on top of `CredentialCandidate` / `FfiCredentialMatch`; bulk vault enumeration (`list_credential_identities`) and bounded background sync (`sync_for_at_most`) are queued for a clean post-Wave-5 FFI PR.
3. **XcodeGen multiplatform `Bundle`/`Extension` embed nuances under Xcode 26:** Verified XcodeGen `2.46.0` `platform: auto` + `supportedDestinations: [iOS, macOS]` syntax and `LD_RUNPATH_SEARCH_PATHS` per SDK (`iphoneos*`, `iphonesimulator*`, `macosx*`). Integrator should verify both iOS Simulator and macOS builds during Gate Step 5 and note if XcodeGen emits any warning on `BasePassUnitTests` `TEST_HOST` for multiplatform targets.
4. **Upstream `axum` in `privatebase-sync-engine` (Contract §4.2.1):** Until Private Base feature-gates `axum`/`relay-server` out of `sync-engine`, `BasePassFFI.xcframework` binary size will include unused HTTP server symbols; `build-xcframework.sh` explicitly enforces zero `rmcp` and zero `rune` symbols across all three Apple slices.
