<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Browser Extension (MV3)

Cross-browser Manifest V3 extension for **Chrome**, **Firefox**, **Edge**, and **Safari** operating in **Paired Mode** with CiphArx Desktop via `cipharx-native-host` and `cipharx-wasm`.

## Architecture & Security Boundaries

1. **Zero secrets in content scripts (`src/content/`):**
   - Content scripts detect eligible visible login/OTP `<input>` elements, render an isolated **Closed Shadow DOM** (`attachShadow({ mode: "closed" })`) inline menu using read-only design tokens (`tokens/cipharx.css`), and relay non-secret metadata queries (`QUERY_MATCHES`) and WebAuthn ceremonies (`PASSKEY_CREATE_REQUEST`, `PASSKEY_GET_REQUEST`) to the background service worker.
   - Single-use fill instructions (`REQUEST_FILL`) are returned strictly on an explicit user click (`userGesture: true`), written via the native `HTMLInputElement.prototype.value` setter with bubbling `input`/`change` events, and immediately discarded.
   - Hidden, zero-size, disabled, `readOnly`, or `aria-hidden="true"` inputs are never autofilled. Unencrypted `http://` pages (except `localhost`) and cross-origin iframes show explicit warnings before any fill is permitted.

2. **Post-quantum Native Messaging topology (S2 compliant):**
   - `src/background/native_host.ts` connects to `com.basedatum.cipharx.native_host` using the exact `NativeRequestEnvelope` / `NativeResponseEnvelope` schema from `crates/cipharx-native-host/src/bridge.rs`.
   - `cipharx-native-host` conducts post-quantum **X-Wing (`X25519 + ML-KEM-768`)** pairing and forward-secret **XChaCha20-Poly1305** encrypted local IPC with CiphArx Desktop.
   - `src/background/direct_tunnel.ts` cleanly isolates `cipharx-wasm`'s `WasmIpcClient` behind a separate `DirectTunnelTransport` interface for future raw-passthrough mode (never double-wrapped through `NativeHostBridge`).

3. **Paired Mode WASM (`src/wasm/loader.ts`):**
   - Loaded strictly inside the background service worker using default `cipharx-wasm` features (no `standalone-sync`) to keep the packaged bundle well under the `< 1.5 MiB` gzipped budget.
   - Provides a deterministic pure-TypeScript test double (`createPureTsWasmTestDouble`) so offline unit tests verify URI matching, RP ID validation, CSPRNG secret generation, and strength estimation before `wasm-pack` runs.

## Commands

```bash
# Type-check strict TypeScript (noEmit)
tsc --noEmit -p extension/tsconfig.json

# Run unit tests (Node built-in node:test or Bun)
node --experimental-strip-types --test extension/tests/*.test.ts
bun test extension/tests

# Bundle all four MV3 browser targets into extension/dist/{chrome,firefox,edge,safari}/
# Uses esbuild when installed in node_modules, falling back transparently to `bun build`.
node extension/scripts/build.mjs
```

## Pairing With CiphArx Desktop

1. Install native messaging host manifests via the CiphArx CLI:
   ```bash
   bp browser install --all
   ```
2. Load the unpacked target directory (`extension/dist/chrome/`, `extension/dist/edge/`, or `extension/dist/firefox/`).
3. Open the CiphArx toolbar popup and click **Start X-Wing Pairing**, then verify the 6-digit SAS code in CiphArx Desktop.

## Safari Web Extension

See [safari/README.md](safari/README.md) for the Xcode target skeleton (`group.com.basedatum.cipharx.vault` App Group and `$(AppIdentifierPrefix)com.basedatum.cipharx.shared` Keychain Sharing).
