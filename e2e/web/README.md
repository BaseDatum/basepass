<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Web End-to-End Test Suite (`e2e/web`)

Dual-layer end-to-end test suite for BasePass's MV3 cross-browser extension (`extension/`) and Private Base-served Send/Request portals (`web/`).

## Architecture (Wave 5 Contract Section 6.8 & Section 12.5)

BasePass ships **zero server component**. The HTTP server in [`fixtures/portal_server.ts`](fixtures/portal_server.ts) is strictly an ephemeral loopback `127.0.0.1` test fixture emulating Private Base `/s/*`, `/s/b/*`, and `/s/r/*` headers and endpoints during local/CI E2E runs.

### Layer 1 — Zero-Install Local Gate (`tests/*.test.ts`)

Runs directly under Node (`node --experimental-strip-types --test`) and Bun (`bun test`) with **zero `npm install`**:

1. **`tests/extension_bundle_e2e.test.ts`**:
   - Verifies built `extension/dist/{chrome,firefox,edge,safari}/` bundles exist, stay strictly under the `1.5 MiB` Paired Mode gzipped budget, carry valid MV3 manifests (PNG icons on Chrome/Edge, Gecko ID `basepass@basepass.app` on Firefox, strict CSP, zero `<all_urls>`), and contain zero secret storage / `WasmIpcClient` inside `content.js` or `passkey_hook.js` while enforcing Closed Shadow DOM.
   - Exercises end-to-end pairing (`X-Wing` KEM `0x01` + `XChaCha20-Poly1305`), locked-vault fail-closed behavior, HTTPS login + TOTP autofill with honeypot exclusion, `userGesture` + insecure-HTTP gating, cross-origin iframe phishing isolation, WebAuthn passkey PQ `ML-DSA-65` + classical `ES256` fallback + `PRF` salts + RP ID validation, and Safari one-shot `sendNativeMessage` transport.
2. **`tests/web_portals_e2e.test.ts`**:
   - Starts an ephemeral loopback `127.0.0.1` server serving `web/dist/{send,request}/` (or `web/{send,request}/` fallback), `web/branded-viewer/`, `web/tokens/basepass.css`, and `web/well-known/` with exact Private Base `/s/*` & `/s/r/*` security headers.
   - Validates `web/branded-viewer/theme.json` (schema `1`, UTF-8 NFC, all 19 `VIEWER_ALL_TOKENS`, WCAG 2.1 AA `>= 4.5:1` contrast, all 10 `VIEWER_COPY_KEYS`, PNG-only assets, zero SVG).
   - Verifies `<meta http-equiv="Content-Security-Policy">`, SHA-384 SRI integrity hashes, `BUILD-MANIFEST.json`, Faience CSS tokens, `#1` fragment scrubbing via `history.replaceState`, zero `innerHTML`/`localStorage`/`sessionStorage`, Send password gating + burn-after-read (`410 Gone`) + expiry, and Request sealed binary submission (`32_764`-byte `413` cap, `410` exhaustion) with zero plaintext in HTTP logs.

```bash
# Build extension & web portal artifacts first
node extension/scripts/build.mjs
node web/scripts/build.mjs

# Mandatory local gate (zero npm install)
node --experimental-strip-types --test e2e/web/tests/*.test.ts
bun test e2e/web/tests

# Zero-install TypeScript check for Layer 1 + fixtures
npx tsc --noEmit -p e2e/web/tsconfig.json
```

### Layer 2 — Real-Browser Playwright Suite (`playwright/*.spec.ts`)

Ready for CI (or local runs once `@playwright/test` is installed):

- **`playwright/extension_chromium.spec.ts`**: Loads `extension/dist/chrome` into Chromium via `--load-extension`, verifies popup Faience light/dark rendering with zero CSP errors, verifies Closed Shadow DOM (`shadowRoot === null`) on `fixtures/login.html` with honeypot exclusion, checks MAIN-world `passkey_hook.js` on `fixtures/passkey.html`, and asserts cross-origin iframe isolation on `fixtures/iframe-host.html` + `fixtures/iframe-child.html`.
- **`playwright/portals_browser.spec.ts`**: Opens `/s/send/` and `/s/request/` in Chromium and WebKit against the ephemeral loopback server, asserting zero CSP/console errors, `#1` fragment scrubbing, light/dark Faience palettes, zero web storage usage, and opaque Request sealed binary submission.

```bash
cd e2e/web
npm ci
npx playwright test
```
