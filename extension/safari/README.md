<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Safari Web Extension Skeleton

This directory contains the Xcode Safari Web Extension target skeleton for macOS 14+ and iOS 17+.

## Layout

- `Shared (Extension)/SafariWebExtensionHandler.swift` — `NSExtensionRequestHandling` handler bridging `browser.runtime.sendNativeMessage("com.basedatum.cipharx.native_host", ...)` to the App Group IPC container (`group.com.basedatum.cipharx.vault/ipc.sock`) with fail-closed validation and zero secret logging.
- `Shared (Extension)/Info.plist` — Declares `NSExtensionPointIdentifier = com.apple.Safari.web-extension` and principal class `$(PRODUCT_MODULE_NAME).SafariWebExtensionHandler`.
- `Shared (Extension)/CipharxSafariExtension.entitlements` — Configures App Sandbox, App Group `group.com.basedatum.cipharx.vault`, and Keychain Sharing `$(AppIdentifierPrefix)com.basedatum.cipharx.shared`.
- `CipharxSafariExtension.xcodeproj/project.pbxproj` — Minimal Xcode project referencing the extension target and built web resources at `../dist/safari/`.

## Building the Shared Web Resources

Before opening `CipharxSafariExtension.xcodeproj` in Xcode, generate the MV3 Safari bundle:

```bash
node extension/scripts/build.mjs --target=safari
```

## Signing & Distribution Notes (Out of Scope for Wave 4)

Code signing, notarization, App Store embedding inside the macOS/iOS host `.app` bundle, and linking the Rust `cipharx-native-host` / `cipharx-ipc` X-Wing client XCFramework are deferred to the packaging/distribution milestone (T28 / T37 / T38). Until linked into the signed host app bundle, `SafariWebExtensionHandler` handles `host_info` diagnostics and fails closed on vault RPCs without logging or transmitting plaintext secrets.
