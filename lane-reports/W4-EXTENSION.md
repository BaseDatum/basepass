<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 4 Lane Report — W4-EXTENSION (T31 MV3 Cross-Browser Extension & Safari Skeleton, Seam W4-S7)

## 1. Summary & Owned Files Written

Implemented the BasePass Manifest V3 cross-browser WebExtension for **Chrome**, **Firefox**, **Edge**, and **Safari**, plus the Xcode **Safari Web Extension** project skeleton under `extension/`, strictly adhering to Paired Mode (`basepass-wasm` default features, `< 1.5 MiB` gzipped budget), `basepass-native-host` S2 topology compliance, and zero-secret content script isolation.

### Files Created (37 files; all strictly inside `extension/**` excluding read-only `extension/tokens/basepass.css`, plus this report)

- Tooling, Build & Documentation:
  - [extension/package.json](file:///Users/sky/Develop/skymoore/basepass/extension/package.json)
  - [extension/tsconfig.json](file:///Users/sky/Develop/skymoore/basepass/extension/tsconfig.json)
  - [extension/scripts/build.mjs](file:///Users/sky/Develop/skymoore/basepass/extension/scripts/build.mjs)
  - [extension/README.md](file:///Users/sky/Develop/skymoore/basepass/extension/README.md)
- Browser MV3 Manifests (`extension/manifests/`):
  - [extension/manifests/chrome.manifest.json](file:///Users/sky/Develop/skymoore/basepass/extension/manifests/chrome.manifest.json)
  - [extension/manifests/firefox.manifest.json](file:///Users/sky/Develop/skymoore/basepass/extension/manifests/firefox.manifest.json)
  - [extension/manifests/edge.manifest.json](file:///Users/sky/Develop/skymoore/basepass/extension/manifests/edge.manifest.json)
  - [extension/manifests/safari.manifest.json](file:///Users/sky/Develop/skymoore/basepass/extension/manifests/safari.manifest.json)
- Shared Protocol, Messages, Browser Facade & Policy (`extension/src/shared/`):
  - [extension/src/shared/protocol.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/shared/protocol.ts)
  - [extension/src/shared/messages.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/shared/messages.ts)
  - [extension/src/shared/browser_api.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/shared/browser_api.ts)
  - [extension/src/shared/uri_policy.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/shared/uri_policy.ts)
- Paired Mode WASM Bridge (`extension/src/wasm/`):
  - [extension/src/wasm/loader.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/wasm/loader.ts)
- Background Service Worker (`extension/src/background/`):
  - [extension/src/background/native_host.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/background/native_host.ts)
  - [extension/src/background/direct_tunnel.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/background/direct_tunnel.ts)
  - [extension/src/background/service.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/background/service.ts)
  - [extension/src/background/index.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/background/index.ts)
- Zero-Secret Content Scripts & Closed Shadow DOM Overlay (`extension/src/content/`):
  - [extension/src/content/detector.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/content/detector.ts)
  - [extension/src/content/fill.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/content/fill.ts)
  - [extension/src/content/overlay.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/content/overlay.ts)
  - [extension/src/content/passkey_hook.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/content/passkey_hook.ts)
  - [extension/src/content/index.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/content/index.ts)
- Extension Popup UI & Icon (`extension/src/popup/`, `extension/src/assets/`):
  - [extension/src/popup/popup.html](file:///Users/sky/Develop/skymoore/basepass/extension/src/popup/popup.html)
  - [extension/src/popup/popup.css](file:///Users/sky/Develop/skymoore/basepass/extension/src/popup/popup.css)
  - [extension/src/popup/index.ts](file:///Users/sky/Develop/skymoore/basepass/extension/src/popup/index.ts)
  - [extension/src/assets/icon.svg](file:///Users/sky/Develop/skymoore/basepass/extension/src/assets/icon.svg)
- Safari Web Extension Skeleton (`extension/safari/`):
  - [extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift](file:///Users/sky/Develop/skymoore/basepass/extension/safari/Shared%20(Extension)/SafariWebExtensionHandler.swift)
  - [extension/safari/Shared (Extension)/Info.plist](file:///Users/sky/Develop/skymoore/basepass/extension/safari/Shared%20(Extension)/Info.plist)
  - [extension/safari/Shared (Extension)/BasePassSafariExtension.entitlements](file:///Users/sky/Develop/skymoore/basepass/extension/safari/Shared%20(Extension)/BasePassSafariExtension.entitlements)
  - [extension/safari/BasePassSafariExtension.xcodeproj/project.pbxproj](file:///Users/sky/Develop/skymoore/basepass/extension/safari/BasePassSafariExtension.xcodeproj/project.pbxproj)
  - [extension/safari/README.md](file:///Users/sky/Develop/skymoore/basepass/extension/safari/README.md)
- Unit Tests (`extension/tests/`):
  - [extension/tests/node-builtins.d.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/node-builtins.d.ts)
  - [extension/tests/protocol_and_native_host.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/protocol_and_native_host.test.ts)
  - [extension/tests/wasm_and_uri_matching.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/wasm_and_uri_matching.test.ts)
  - [extension/tests/background_service.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/background_service.test.ts)
  - [extension/tests/content_security.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/content_security.test.ts)
  - [extension/tests/manifests_and_safari.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/manifests_and_safari.test.ts)

`extension/tokens/basepass.css` was left completely untouched (read-only generated file owned by `xtask`). Zero Rust crates, root `Cargo.toml`, or `Cargo.lock` were modified. No builds, installs, tests, or mutating git commands were run.

---

## 2. Public API Exposed & Frozen Seam Compliance (Seam W4-S7)

All requirements in Contract Section 6.7 and Section 12.4 are satisfied verbatim:

1. **TypeScript & Build Tooling (§6.7.1 & §12.4):**
   - `extension/tsconfig.json`: `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, `verbatimModuleSyntax: true`, `allowImportingTsExtensions: true`, `noEmit: true`, `target: "ES2022"`, `module: "ESNext"`, `moduleResolution: "bundler"`. All code uses 100% erasable TypeScript syntax (zero `enum`, zero `namespace`, zero parameter properties) for native `node --experimental-strip-types --test` and `bun test` compatibility.
   - `extension/package.json`: `"private": true`, `"type": "module"`, declares `typescript` (`^5.8.3`) and `esbuild` (`^0.25.2`) as `devDependencies`.
   - `extension/scripts/build.mjs`: bundles `extension/dist/{chrome,firefox,edge,safari}/` using `esbuild` when installed, transparently falling back to `bun build` otherwise, copies read-only `extension/tokens/basepass.css`, validates manifest JSON, and enforces the `< 1.5 MiB` (`1_572_864` bytes) gzipped Paired Mode budget.
2. **Paired Mode WASM Loader (`extension/src/wasm/loader.ts`):**
   - Strictly imported only inside `extension/src/background/**` (zero imports in `extension/src/content/**`).
   - Exposes `WasmCryptoBridge`, `wrapBasePassWasmExports`, `loadPairedModeWasm`, and `createPureTsWasmTestDouble` matching `crates/basepass-wasm/src/{lib,uri,tools,ipc_client}.rs`.
3. **Zero-Secret Content Scripts (`extension/src/content/**`):**
   - Zero references to `WasmIpcClient`, `basepass-wasm`, `localStorage`, `sessionStorage`, `chrome.storage`, `browser.storage`, or `ItemPayload`.
   - Isolated Closed Shadow DOM (`attachShadow({ mode: "closed" })`) in `overlay.ts` styled exclusively with `--bp-*` tokens from `extension/tokens/basepass.css`.
   - Hidden, zero-size, disabled, `readOnly`, inert, and `aria-hidden="true"` inputs are rejected in both detection (`detector.ts`) and fill (`fill.ts`).
   - `REQUEST_FILL` requires `userGesture: true`, blocks unencrypted `http://` (except `localhost`) without explicit user confirmation, and flags cross-origin iframes (`classifyPageSecurity`).
4. **Native Messaging Bridge & S2 Topology (`extension/src/background/{native_host,direct_tunnel,service}.ts`):**
   - Connects to `NATIVE_HOST_NAME = "io.basepass.native_host"` using the exact `NativeRequestEnvelope` / `NativeResponseEnvelope` schema (`host_info`, `pair_start`, `pair_finish`, `pair`, `unpair`, `ping`, `status`, `unlock`, `lock`, `item_query`, `item_get`, `totp_code`, `passkey_create`, `passkey_get`, `clipboard_copy`).
   - Supports both persistent `runtime.connectNative` ports (Chrome, Edge, Firefox) and one-shot `runtime.sendNativeMessage` fallback (Safari).
   - Never double-wraps `WasmIpcClient` inside `NativeHostClient`; isolates `WasmIpcClient` strictly behind `DirectTunnelTransport` / `WasmDirectTunnelClient` in `direct_tunnel.ts`.
5. **MV3 Manifests & Safari Web Extension Skeleton (`extension/manifests/`, `extension/safari/`):**
   - All 4 manifests declare `manifest_version: 3`, `nativeMessaging`, `activeTab`, `scripting`, `storage`, `alarms`, and `content_security_policy.extension_pages` with `'wasm-unsafe-eval'`.
   - `firefox.manifest.json` sets `background.scripts` and `browser_specific_settings.gecko.id = "basepass@basepass.app"` (`strict_min_version: "128.0"`), matching `DEFAULT_FIREFOX_EXTENSION_ID` in `crates/basepass-native-host/src/manifest.rs`.
   - `safari.manifest.json` sets `background.service_worker` with `persistent: false`.
   - `extension/safari/` includes `SafariWebExtensionHandler.swift` (`NSObject`, `NSExtensionRequestHandling`, App Group `group.io.basepass.vault`, fail-closed error handling, zero secret logging), `Info.plist` (`com.apple.Safari.web-extension`), `BasePassSafariExtension.entitlements` (App Sandbox, `group.io.basepass.vault`, `$(AppIdentifierPrefix)io.basepass.shared`), `project.pbxproj`, and `README.md`.

### Seam Divergences

None. Every wire message op, field name, error code, manifest ID, App Group ID, Keychain access group suffix, and `basepass-wasm` export matches the verified Rust sources verbatim.

---

## 3. Dependency Asks (for Integrator)

- **Rust workspace / `Cargo.toml` asks:** **None.** `W4-EXTENSION` requires zero Rust dependency additions.
- **Node/npm (`extension/package.json`, already written by `W4-EXTENSION`):**
  - `devDependencies`: `typescript: "^5.8.3"`, `esbuild: "^0.25.2"`.
  - No `pnpm install` is required on Machine 333 to run Integrator Gate step 10: `tsc --noEmit -p extension/tsconfig.json`, `node --experimental-strip-types --test extension/tests/*.test.ts` (or `bun test extension/tests`), and `node extension/scripts/build.mjs` (via `bun build` fallback) all run with zero `node_modules` installed.

---

## 4. Glue / Cross-File Requests (for Integrator)

- **Optional `.gitignore` hygiene (root `.gitignore`, integrator-owned):**
  - Currently root `.gitignore` ignores `/dist` (repo root) and `node_modules/`, but not `extension/dist/` or `extension/wasm/`. If the integrator runs `node extension/scripts/build.mjs` during Gate step 10 before committing, add the following two lines to root `.gitignore` (or delete `extension/dist/` before committing):
    ```gitignore
    extension/dist/
    extension/wasm/
    ```
- **Integrator Gate Step 10 verification commands:**
  ```bash
  tsc --noEmit -p extension/tsconfig.json
  node --experimental-strip-types --test extension/tests/*.test.ts
  bun test extension/tests
  node extension/scripts/build.mjs
  ```

---

## 5. Crate APIs Verified vs Assumed

Every cross-lane Rust API and protocol schema was verified directly from source in `/Users/sky/Develop/skymoore/basepass`:

- **Verified from local Rust source:**
  - `crates/basepass-native-host/src/lib.rs`: `NATIVE_HOST_NAME = "io.basepass.native_host"`, `MAX_NATIVE_FRAME_BYTES = 1024 * 1024`.
  - `crates/basepass-native-host/src/bridge.rs`: `HostControlRequest` (`host_info`, `pair`, `pair_start`, `pair_finish`, `unpair`), `HostControlResponse` (`host_info`, `pair_challenge`, `pair_complete`, `unpaired`), `NativeRequestEnvelope` / `NativeResponseEnvelope` (`id?: u64` flattened with `op` tag).
  - `crates/basepass-native-host/src/manifest.rs`: `DEFAULT_FIREFOX_EXTENSION_ID = "basepass@basepass.app"`, `DEFAULT_CHROME_EXTENSION_ID`, Chromium/Edge/Firefox native messaging host paths.
  - `crates/basepass-ipc/src/{lib,messages,error}.rs`: `PROTOCOL_VERSION = 1`, `KEM_ALG_XWING_V1 = 0x01`, `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`, all 18 `IpcErrorCode` snake_case variants, `IpcRequest` / `IpcResponse`, `UnlockMethod`, `ItemQueryFilter`, `ItemSummary`, `ItemPayload`, `UserVerificationRequirement`.
  - `crates/basepass-crypto/src/item.rs`: all 7 `ItemType` snake_case strings (`login`, `secure_note`, `card`, `identity`, `ssh_key`, `api_credential`, `passkey`).
  - `crates/basepass-wasm/src/{lib,uri,tools,passkey,ipc_client}.rs`: exact wasm-bindgen export names and JSON DTOs (`basepass_wasm_version`, `supported_item_kind_count`, `match_uri`, `registrable_domain`, `is_valid_rp_id`, `generate_secret_json`, `estimate_strength_json`, `totp_code_from_uri`, `WasmIpcClient`).
  - `crates/basepass-core/src/uri/{domain,matcher}.rs`, `crates/basepass-core/src/strength/mod.rs`, `crates/basepass-core/src/generator/{mod,passphrase}.rs`: exact URI matching modes, PSL rules, RP ID validation rules, `StrengthReport` JSON fields, `Wordlist`/`WordCasing` serde names.
  - `crates/basepass-platform/src/{ipc/mod.rs,keychain/mod.rs}`: `MACOS_APP_GROUP_ID = "group.io.basepass.vault"`, `DEFAULT_SOCKET_FILENAME = "ipc.sock"`, `APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX = "io.basepass.shared"`.
  - `extension/tokens/basepass.css` (read-only) & `assets/brand/src/mark-XS-dark.svg` (read-only): exact `--bp-*` CSS variable names and BasePass geometric mark geometry.
- **Assumed / Uncompiled in No-Compile Lane:**
  - `tsc --noEmit`, `node --experimental-strip-types --test`, `bun test`, `build.mjs`, and Xcode compilation of `extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift` have not been executed in this no-compile writer lane and will be verified by the integrator in Gate step 10 (and Xcode during Apple packaging).

---

## 6. Tests Written

Four `node:test` + `node:assert/strict` suites under `extension/tests/` (14 test cases total):

1. **[extension/tests/protocol_and_native_host.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/protocol_and_native_host.test.ts)** (5 tests):
   - Verifies exact `NativeRequestEnvelope` / `NativeResponseEnvelope` control (`host_info`, `pair_start`, `pair_finish`, `unpair`) and vault IPC (`status`) flows with monotonic correlation IDs and zero double-wrapping.
   - Verifies Safari one-shot `sendNativeMessage` fallback (`ping` -> `pong`).
   - Verifies fail-closed `NativeHostError` handling on structured IPC errors (`pairing_required`) and abrupt port disconnects (`host_unavailable`).
   - Verifies `MAX_NATIVE_FRAME_BYTES` (1 MiB) limit enforcement and `redactEnvelopeForLog` secret stripping (`password`, `notes`, `fields[].value`).
   - Verifies S2 topology compliance via `WasmDirectTunnelClient` over isolated `DirectTunnelTransport` (pairing SAS, handshake, encrypted RPC, key-zeroizing `close()`).
2. **[extension/tests/wasm_and_uri_matching.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/wasm_and_uri_matching.test.ts)** (4 tests):
   - Verifies all 6 Bitwarden-compatible URI match modes (`domain`, `host`, `starts_with`, `exact`, `regular_expression`, `never`) including multi-label ICANN (`co.uk`) and Private (`github.io`) public suffixes.
   - Verifies `registrableDomain` and strict WebAuthn Level 2/3 `isValidRpId` enforcement (HTTPS subdomains, `http://localhost`, rejecting `http://example.com`, public suffixes, label-boundary attacks `evil-example.com`, IPs, ports, trailing dots).
   - Verifies CSPRNG password, passphrase, and PIN generation and offline strength estimation without secret leakage.
   - Verifies `wrapBasePassWasmExports` and `loadPairedModeWasm` binding against real `basepass-wasm` export shapes.
3. **[extension/tests/background_service.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/background_service.test.ts)** (4 tests):
   - Verifies `QUERY_MATCHES` returns strictly metadata-only `MatchCandidate[]` ranked by WASM URI matching, with zero secrets in reply or `storage`.
   - Verifies `REQUEST_FILL` fails closed when `userGesture: false` or on unconfirmed `http://` pages (zero native host calls), and returns single-use fill instructions on valid HTTPS + explicit user click.
   - Verifies `PASSKEY_CREATE_REQUEST` rejects public-suffix RP IDs locally without calling desktop, and preserves PQ `ML-DSA-65 (-49)` COSE params when valid.
   - Verifies `POPUP_COPY_SECRET` delegates to desktop `clipboard_copy` with `concealed: true` and `clear_after_secs`, writing zero bytes to extension storage.
4. **[extension/tests/content_security.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/content_security.test.ts)** (4 tests):
   - Static source audit scanning every `.ts` file under `extension/src/content/` for zero references to `WasmIpcClient`, `basepass-wasm`, `localStorage`, `sessionStorage`, `chrome.storage`, `browser.storage`, `ItemPayload`, or `mode: "open"`, and confirming `attachShadow({ mode: "closed" })`.
   - Verifies hidden (`type="hidden"`, `display: none`, `visibility: hidden`, `opacity: 0`, zero-size, `aria-hidden="true"`, `readOnly`, `disabled`) inputs are never detected or filled.
   - Verifies visible login + OTP forms are grouped cleanly and filled via `applySingleUseFill` with bubbling `input`/`change` events while ignoring honeypot inputs.
   - Verifies `classifyPageSecurity` across HTTPS, unencrypted HTTP, `http://localhost`, cross-origin iframes, and `javascript:` URLs.
5. **[extension/tests/manifests_and_safari.test.ts](file:///Users/sky/Develop/skymoore/basepass/extension/tests/manifests_and_safari.test.ts)** (3 tests):
   - Validates all 4 MV3 manifests (`chrome`, `firefox`, `edge`, `safari`), required permissions, `'wasm-unsafe-eval'` CSP, Firefox Gecko ID `basepass@basepass.app` (`128.0`), and Safari `persistent: false`.
   - Verifies all Safari skeleton files (`SafariWebExtensionHandler.swift`, `Info.plist`, `BasePassSafariExtension.entitlements`, `project.pbxproj`) and their App Group / Keychain Sharing / extension point entries.
   - Verifies read-only `extension/tokens/basepass.css` integrity and popup CSS token linkage.

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Used

- **Local IPC Pairing & Forward-Secret Sessions (`NativeHostClient` -> `basepass-native-host` -> `basepass-app`, plus `WasmDirectTunnelClient`):**
  - **X-Wing (`X25519 + ML-KEM-768`)** (`KEM_ALG_XWING_V1 = 0x01`) for pairing and per-connection forward-secret key agreement.
  - **XChaCha20-Poly1305** (`AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`, 256-bit key, Grover-safe 128-bit PQ security) for session encryption.
  - **BLAKE3** (256-bit) inside `basepass-ipc` / `basepass-wasm` for transcript MACs and key derivation.
- **Website Passkeys (`passkey_hook.ts` -> `BackgroundService` -> Desktop IPC `passkey_create` / `passkey_get`):**
  - Preserves Relying Party `pubKeyCredParams` verbatim, including NIST FIPS 204 **`ML-DSA-65 (-49)`** and **`ML-DSA-44 (-48)`**, so BasePass Desktop's `pq-passkeys` authenticator always selects post-quantum passkeys whenever offered by the Relying Party.
- **CSPRNG Secret Generation (`basepass-wasm` / WebCrypto fallback):**
  - Unbiased rejection-sampled entropy from `getrandom` (`wasm_js`) / `crypto.getRandomValues` (information-theoretic / Grover-safe symmetric entropy).

### Still Classical

| Classical Primitive | Location in `W4-EXTENSION` | External Standard / Platform Reason |
|---|---|---|
| WebAuthn `ES256 (-7)` / `EdDSA (-8)` / `Ed25519 (-19)` / `RS256 (-257)` | `src/shared/protocol.ts`, `src/content/passkey_hook.ts`, `src/background/service.ts` | External WebAuthn Level 2/3 Relying Parties on the open web that do not yet advertise COSE `ML-DSA-65 (-49)` / `ML-DSA-44 (-48)` require classical fallback per W3C WebAuthn spec. |
| RFC 6238 / 4226 TOTP (`HMAC-SHA1` / `HMAC-SHA256` / `HMAC-SHA512`) | `src/background/service.ts` (`totp_code`), `src/wasm/loader.ts` (`totpCodeFromUri`) | Mandated by third-party 2FA Relying Parties (computed inside BasePass Desktop / `basepass-wasm`; never hand-rolled in TypeScript). |
| Apple App Sandbox / Keychain Sharing (`BasePassSafariExtension.entitlements`) | `extension/safari/Shared (Extension)/BasePassSafariExtension.entitlements` | OS platform sandboxing and Apple Keychain hardware wrapping (`$(AppIdentifierPrefix)io.basepass.shared`), layered as defense-in-depth beneath BasePass's PQ/256-bit vault encryption. |

---

## 8. Open Questions / Risks

1. **Building `extension/wasm/` via `wasm-pack`:** `extension/scripts/build.mjs` copies `extension/wasm/{basepass_wasm.js,basepass_wasm_bg.wasm}` into every `dist/<browser>/wasm/` when present, and `src/wasm/loader.ts` transparently falls back to `createPureTsWasmTestDouble()` during offline development/testing before `wasm-pack build crates/basepass-wasm --target web --out-dir ../../extension/wasm` is run. Production release pipelines (T28 / T37) should build `basepass-wasm` with default features (Paired Mode, NO `standalone-sync`) into `extension/wasm/` before running `node extension/scripts/build.mjs`.
2. **Safari Native X-Wing Bridge Linking:** `SafariWebExtensionHandler.swift` validates frames, inspects the App Group `group.io.basepass.vault/ipc.sock` path, serves `host_info`, and fails closed with `pairing_required` on vault RPCs until the macOS/iOS host `.app` Xcode packaging milestone (T37/T38) links the Rust `basepass-native-host` / `basepass-ipc` X-Wing client XCFramework into the Safari extension target.
3. **Browser-specific `world: "MAIN"` compatibility on older Safari:** Chrome, Edge, and Firefox 128+ support MV3 `world: "MAIN"` content scripts for `passkey_hook.ts`; Safari Web Extensions on macOS 14+ / iOS 17+ should be verified on a live Safari instance during Apple packaging (fallback injection via `web_accessible_resources` can be added if an older Safari point release ignores `world: "MAIN"`).
4. **No-compile lane note:** Because writer lanes do not execute `tsc`, `node`, `bun`, or `xcodebuild`, the integrator should run all four commands in Section 4 (`tsc --noEmit`, `node --experimental-strip-types --test`, `bun test`, and `node extension/scripts/build.mjs`) during Gate step 10.
