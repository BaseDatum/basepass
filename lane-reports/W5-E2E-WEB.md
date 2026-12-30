<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W5-E2E-WEB (T36 — Browser Extension & Web Portals E2E)

## 1. Summary & Owned Files Written

Implemented the dual-layer Wave 5 Web End-to-End Test Suite (`T36`, Seam `W5-S8`) strictly under `e2e/web/**` as a **NO-COMPILE** lane (no builds, installs, test runs, or mutating git commands executed).

### Files Created

1. `e2e/web/package.json` — Package manifest (`"type": "module"`, scripts for `node --experimental-strip-types --test`, `bun test`, `playwright test`, `tsc --noEmit`, pinning `@playwright/test: ^1.52.0` and `typescript: ^5.8.3`).
2. `e2e/web/tsconfig.json` — Strict offline TypeScript config (`types: []`, `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`) checking `tests/**/*.ts` and `fixtures/**/*.ts` with zero `node_modules`.
3. `e2e/web/tsconfig.playwright.json` — Extended TypeScript config checking `playwright.config.ts`, `playwright/**/*.spec.ts`, and `fixtures/**/*.ts` once `@playwright/test` and `@types/node` are installed in CI.
4. `e2e/web/playwright.config.ts` — Playwright config targeting 3 projects (`chromium-extension`, `chromium-portals`, `webkit-portals`) compatible with `@playwright/test ^1.52.0` and Playwright CLI `1.61.0`.
5. `e2e/web/tests/node-builtins.d.ts` — Minimal ambient declarations for `node:test`, `node:assert/strict`, `node:fs`, `node:path`, `node:url`, `node:zlib`, `node:http`, `node:crypto`, `node:net`, `Buffer`, and `process` enabling zero-install `tsc --noEmit`.
6. `e2e/web/fixtures/portal_server.ts` — Ephemeral loopback-only (`127.0.0.1:0`) `node:http` test fixture server (strictly test-only, never shipped as product code) serving `web/dist/{send,request}/` (or `web/{send,request}/` source fallback), `web/branded-viewer/`, `web/tokens/basepass.css`, `web/well-known/`, `/s/r/*` sealed Send/Request test endpoints, and optional distinct-origin cross-origin iframe peer, with exact Private Base `/s/*` & `/s/r/*` security headers and a full HTTP wire-audit `requestLog`.
7. `e2e/web/fixtures/login.html` — Faience-styled login + TOTP HTML fixture with 6 ineligible honeypot/trap inputs (`hidden`, `display:none`, zero-size, `aria-hidden`, `readonly`, `disabled`).
8. `e2e/web/fixtures/passkey.html` — Interactive WebAuthn registration & assertion fixture advertising PQ `ML-DSA-65 (-49)`, `ES256 (-7)`, and `prf` extension salts.
9. `e2e/web/fixtures/iframe-host.html` — Top-level page embedding `iframe-child.html` from a distinct ephemeral loopback origin (`{{CHILD_ORIGIN}}`).
10. `e2e/web/fixtures/iframe-child.html` — Cross-origin embedded third-party login form fixture.
11. `e2e/web/tests/extension_bundle_e2e.test.ts` — Mandatory zero-install local gate (`node:test` + `bun test`) validating real built `extension/dist/{chrome,firefox,edge,safari}/` bundles and exercising full end-to-end `BackgroundService` + `NativeHostClient` + content detector/fill/URI-policy flows.
12. `e2e/web/tests/web_portals_e2e.test.ts` — Mandatory zero-install local gate (`node:test` + `bun test`) validating `web/branded-viewer/theme.json` + PNG assets, `web/dist/{send,request}/` HTTP serving, Private Base headers, `<meta>` CSP, SHA-384 SRI integrity, Faience tokens, `.well-known` templates, Send password gating/burn-after-read, and Request wire-privacy/byte-cap framing over loopback HTTP.
13. `e2e/web/playwright/extension_chromium.spec.ts` — Real-browser Chromium Playwright spec loading `extension/dist/chrome` via `--load-extension`.
14. `e2e/web/playwright/portals_browser.spec.ts` — Real-browser Chromium & WebKit Playwright spec exercising Send & Request portals against the ephemeral loopback server.
15. `e2e/web/README.md` — Usage and architecture guide for Layer 1 (`node:test`/`bun test`) and Layer 2 (Playwright CI).

Zero files outside `e2e/web/**` and `lane-reports/W5-E2E-WEB.md` were created, modified, or deleted.

---

## 2. Public API Exposed & Frozen Seam Compliance

Implements **Seam W5-S8 (`e2e/web/**`)** per `docs/contracts/wave-5.md` Section 6.8 and Section 12.5:

- **Internal E2E Fixture Exports (`e2e/web/fixtures/portal_server.ts`):**
  - `startPortalFixtureServer(options?: PortalServerOptions): Promise<PortalFixtureServerHandle>`
  - `PRIVATEBASE_VIEWER_HEADERS`, `PRIVATEBASE_RAW_OBJECT_HEADERS`, `PRIVATEBASE_VIEWER_CSP`, `PRIVATEBASE_RAW_OBJECT_CSP`
  - `MAX_REQUEST_SUBMISSION_BYTES = 32_764` (`link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES`)
  - `DEFAULT_APP_ID_HEX = "16b298ce987a15b1100107555f7a8ca2"`
  - `createSealedSendFixture`, `decryptSealedSendFixture`, `createSealedRequestFixture`, `sealRequestSubmissionFixture`, `openRequestSubmissionFixture`
- **Seam Naming Divergence Recorded (Real Source vs Section 6.8 Prose):**
  - Section 6.8 prose mentions exercising `BackgroundService + NativeHostBridge + ContentController`.
  - Direct inspection of `extension/src/` at `6132bc0` confirmed the actual exported symbols are:
    - `BackgroundService` (`extension/src/background/service.ts`)
    - `NativeHostClient` / `NativeHostError` (`extension/src/background/native_host.ts` — there is no class named `NativeHostBridge`)
    - `detectCredentialGroups`, `classifyInputField`, `isInputEligibleForAutofill` (`extension/src/content/detector.ts`), `applySingleUseFill` (`extension/src/content/fill.ts`), `InlineAutofillOverlay` (`extension/src/content/overlay.ts`), and `classifyPageSecurity` (`extension/src/shared/uri_policy.ts` — `extension/src/content/index.ts` is an auto-bootstrapping entrypoint rather than exporting a `ContentController` class).
  - `e2e/web/tests/extension_bundle_e2e.test.ts` binds strictly to these real verified exports without modifying any non-owned file.

---

## 3. Dependency Asks (for Integrator)

- **Rust `Cargo.toml` / `Cargo.lock`:** None (zero Rust dependency changes).
- **`e2e/web/package.json` (owned by `W5-E2E-WEB`, already written):**
  - `@playwright/test`: `^1.52.0` (verified in Contract Section 6.8 & Section 8; compatible with host Playwright CLI `1.61.0` for CI `npm ci && npx playwright test`)
  - `typescript`: `^5.8.3` (verified against `extension/package.json:20`)
- **Zero-install guarantee:** `e2e/web/tests/*.test.ts` and `tsc --noEmit -p e2e/web/tsconfig.json` require **zero `npm install`** on Machine `333`.

---

## 4. Glue / Non-Owned File Requests (for Integrator)

1. **`.gitignore` (Integrator-owned per Section 5 & Section 11.A.1):**
   Add generated Playwright E2E outputs so CI/local browser runs never dirty the working tree:
   ```gitignore
   e2e/web/playwright-report/
   e2e/web/test-results/
   ```
2. **Integrator Gate Execution Order (Section 11.A.6):**
   Run `node extension/scripts/build.mjs` and `node web/scripts/build.mjs` **before** executing:
   ```bash
   npx tsc --noEmit -p e2e/web/tsconfig.json
   node --experimental-strip-types --test e2e/web/tests/*.test.ts
   bun test e2e/web/tests
   ```
   If `e2e/web/node_modules/@playwright/test` is absent on Machine `333`, record `e2e/web/playwright/*.spec.ts` as `source written, not run (awaiting npm install @playwright/test in CI)` per Section 11.B.10 and Section 12.5.

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Sources & Upstream `privatebase@f51b6f8f`

- **Extension sources & manifests (`6132bc0`):**
  - `extension/scripts/build.mjs` (exact dist layout `extension/dist/{chrome,firefox,edge,safari}/`, `PAIRED_MODE_GZIP_BUDGET_BYTES = 1_572_864`, copied files `manifest.json`, `background.js`, `content.js`, `passkey_hook.js`, `popup.js`, `popup.html`, `popup.css`, `tokens/basepass.css`, `icons/*`).
  - `extension/manifests/{chrome,firefox,edge,safari}.manifest.json` (permissions, CSP, Gecko ID `basepass@basepass.app`, `strict_min_version: "128.0"`, PNG icons on Chrome/Edge, `world: "MAIN"` + `run_at: "document_start"` + `all_frames: false` on `passkey_hook.js`).
  - `extension/src/background/{service.ts,native_host.ts}`, `extension/src/content/{detector.ts,fill.ts,overlay.ts,index.ts,passkey_hook.ts}`, `extension/src/shared/{messages.ts,protocol.ts,uri_policy.ts,browser_api.ts}`, `extension/src/wasm/loader.ts`.
  - `extension/tsconfig.json` & `extension/tests/node-builtins.d.ts` (strict TS 5.8 + Node `--experimental-strip-types` conventions).
- **Web tokens & WASM viewer (`6132bc0`):**
  - `web/tokens/basepass.css` (exact Faience light/dark/high-contrast CSS variables `--bp-bg`, `--bp-surface`, `--bp-primary`, `--bp-text`).
  - `crates/basepass-wasm/src/viewer.rs` (`MAX_SUBMISSION_BYTES = 32_764`, Send/Request fragment & error code conventions `E7800`/`E7801`/`E7802`/`E7803`/`E7812`/`E7813`/`E7814`).
- **Private Base upstream (`f51b6f8f` read-only via `git show`):**
  - `crates/link-core/src/viewer_theme.rs` & `viewer_theme/tokens.rs` (exact 19 `VIEWER_ALL_TOKENS`, 10 `VIEWER_COPY_KEYS`, char bounds `80`/`240`/`200`, radius `0px..=32px`, WCAG 2.1 AA `>= 4.5:1` contrast formula and exact checked pairs `--text/--bg`, `--text/--surface`, `--accent-fg/--accent`).
  - `crates/link-core/src/viewer_release.rs` (`VIEWER_MAX_THEME_JSON_BYTES = 32_768`, `VIEWER_MAX_LOGO_BYTES = 131_072`, `VIEWER_MAX_FAVICON_BYTES = 16_384`, PNG magic bytes `89 50 4E 47 0D 0A 1A 0A`).
  - `docs/contracts/branded-link-viewer.md` Invariant I2 (exact `/s/*` & `/s/b/*` headers and `/s/r/*` headers).

### Assumed / Pending Integration & CI Verification

- **Sibling-lane `W5-WEB-PORTALS` artifacts (`web/branded-viewer/**`, `web/send/**`, `web/request/**`, `web/dist/**`, `web/well-known/**`):** Not yet merged on disk at `6132bc0`; `web_portals_e2e.test.ts` and `portal_server.ts` were written against the frozen Contract Section 6.4 specification and parse `<script src>` / `<link rel="stylesheet" href>` dynamically from the served `index.html` (supporting `tokens/basepass.css`, `../tokens/basepass.css`, and `basepass.css`, as well as `BUILD-MANIFEST.json` at either `web/dist/` or `web/dist/{send,request}/`) to avoid brittle path assumptions.
- **Sibling-lane `W5-SEC-AUDIT` edits (`extension/src/**`):** Contract Section 6.5.2 only adds `POPUP_COPY_GENERATED` and hardens `userActivation`/PRF/`basepass-fill-active`, preserving all existing exports consumed by `extension_bundle_e2e.test.ts`.
- **Playwright real-browser execution (`e2e/web/playwright/*.spec.ts`):** Written against `@playwright/test ^1.52.0` APIs (`defineConfig`, `devices`, `chromium.launchPersistentContext` with `channel: "chromium"`, `expect.poll`), not run in this NO-COMPILE lane and awaiting `npm ci && npx playwright test` in CI (or local `@playwright/test` install).

---

## 6. Tests Written

### Layer 1 — Mandatory Local Gate (Runs on Machine `333` via `node --experimental-strip-types --test` & `bun test`, Zero `npm install`)

1. **`e2e/web/tests/extension_bundle_e2e.test.ts` (7 tests across 2 `describe` suites):**
   - `verifies all four built browser targets exist, fit strictly under 1.5 MiB gzipped, and have valid MV3 manifests` — asserts `extension/dist/{chrome,firefox,edge,safari}/` completeness, `< 1_572_864` bytes gzipped, MV3 permissions, zero `<all_urls>`, strict CSP (`'wasm-unsafe-eval'`, no `'unsafe-inline'`/`'unsafe-eval'`), PNG magic bytes on Chrome/Edge icons, Gecko ID `basepass@basepass.app` on Firefox, and `passkey_hook.js` MAIN-world top-frame registration.
   - `enforces zero secret storage, zero WasmIpcClient, and Closed Shadow DOM inside built content.js and passkey_hook.js` — audits built bundles across all 4 targets for zero `WasmIpcClient`/`ItemPayload`/`localStorage`/`sessionStorage`/`chrome.storage`/`browser.storage`, presence of `attachShadow({mode:"closed"})`, canonical bridge channel, and Faience palette tokens.
   - `completes X-Wing pairing ceremony, reports KEM/AEAD metadata, and stores zero secrets` — end-to-end `POPUP_GET_STATE` -> `POPUP_PAIR_START` -> `POPUP_PAIR_FINISH` -> locked `QUERY_MATCHES` -> `POPUP_UNLOCK`, confirming `X-Wing` + `XChaCha20-Poly1305` metadata and non-secret-only `storage.local`.
   - `runs full login + TOTP autofill journey while rejecting honeypots, non-gesture fills, and unconfirmed HTTP` — exercises `detectCredentialGroups`, `applySingleUseFill`, `QUERY_MATCHES`, `REQUEST_FILL` (`userGesture: false` rejection, unencrypted `http://` rejection, HTTPS login+TOTP fill, standalone `totp` fill), `POPUP_COPY_SECRET` concealed desktop clipboard copy, and `redactEnvelopeForLog`.
   - `isolates cross-origin iframes so parent-origin credentials never leak to embedded third-party frames` — asserts `classifyPageSecurity` cross-origin flagging, strict frame-URL credential matching so top-frame logins never leak to third-party iframes, and non-HTTP(S) scheme rejection (`javascript:`, `data:`, `file:`, `about:`).
   - `enforces passkey userGesture, RP ID validation, PQ ML-DSA-65 preference, classical fallback, PRF salts, and locked-vault fallback` — asserts `userGesture: false` rejection, public-suffix (`github.io`, `co.uk`) & cross-origin RP ID rejection with zero IPC calls, PQ `ML-DSA-65 (-49)` + PRF `eval.first`/`eval.second` forwarding, classical `ES256 (-7)` fallback, and `fallbackToBrowser: true` when desktop is locked.
   - `supports Safari one-shot sendNativeMessage transport end-to-end` — verifies full query + fill round-trip over Safari's one-shot native messaging API on loopback HTTP.

2. **`e2e/web/tests/web_portals_e2e.test.ts` (4 tests across 3 `describe` suites):**
   - `validates theme.json schema, all 19 Faience tokens, WCAG AA >= 4.5:1 contrast, all 10 copy keys, and PNG-only assets over loopback HTTP` — fetches `web/branded-viewer/{theme.json,assets/*.png}` over `/s/b/<app_id>/<key_id>/`, verifies Private Base `/s/*` headers, NFC normalization, all 19 tokens + WCAG AA contrast in light & dark, all 10 copy keys + char caps, PNG magic bytes & size caps, and zero `.svg` files.
   - `serves Send and Request portals with strict headers, valid SRI hashes, Faience CSS, and fragment-scrubbing JS` — fetches `/s/send/` and `/s/request/` and all referenced scripts/stylesheets over loopback HTTP, asserts `/s/*` headers, `<meta>` CSP, SHA-384 SRI integrity matching actual served bytes, `BUILD-MANIFEST.json`, Faience CSS tokens, `history.replaceState` fragment scrubbing, zero `innerHTML`/`localStorage`/`sessionStorage`, and `.well-known` template validity.
   - `verifies Send password gating, tamper rejection, burn-after-read (410 Gone), and zero plaintext/fragment in HTTP logs` — exercises `/s/r/send/<locator>/{manifest,rows}` headers, missing/wrong password & tamper rejection (`E7803`), correct decryption, burn-after-read `410 Gone`, expiry `410 Gone`, and full HTTP `requestLog` secret-absence audit.
   - `verifies Request X-Wing submission framing, 32_764-byte cap (413), submission exhaustion (410), and zero wire plaintext` — exercises `/s/r/request/<locator>/{manifest,submit}` headers, `32_765`-byte `413` rejection, opaque binary `201` submission, zero plaintext in stored bytes and HTTP `requestLog`, requester unwrap round-trip, and `maxSubmissions` exhaustion `410 Gone`.

### Layer 2 — Real-Browser Playwright Specs (CI / Local After `npm install @playwright/test`)

3. **`e2e/web/playwright/extension_chromium.spec.ts` (4 Chromium tests):**
   - `loads built MV3 popup cleanly with Faience tokens, zero CSP errors, and zero secret storage`
   - `mounts Closed Shadow DOM autofill menu on explicit input focus and leaves honeypots empty`
   - `hooks MAIN-world navigator.credentials on passkey fixture without leaking secrets to storage`
   - `enforces cross-origin iframe isolation without automatic credential fill`
4. **`e2e/web/playwright/portals_browser.spec.ts` (2 tests x 2 engines = 4 browser runs across Chromium & WebKit):**
   - `Send portal enforces CSP, scrubs #1 fragment, avoids web storage, and renders Faience light/dark palettes`
   - `Request portal scrubs #1 fragment, renders Faience theme, and posts opaque sealed binary submission with zero plaintext on wire`

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Verified / Exercised

- **Extension Local IPC Transport Metadata (`extension_bundle_e2e.test.ts`):** Verifies `KEM_ALG_XWING_V1 = 0x01` (**X-Wing `X25519 + ML-KEM-768`**) and `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01` (`XChaCha20-Poly1305`) pairing and status metadata across `NativeHostClient` + `BackgroundService`.
- **WebAuthn Passkeys (`extension_bundle_e2e.test.ts`, `fixtures/passkey.html`):** Verifies post-quantum `COSE_ALG_ML_DSA_65 (-49)` and `COSE_ALG_ML_DSA_44 (-48)` preservation and selection (`isPostQuantum: true`) whenever advertised by the Relying Party in `pubKeyCredParams`, alongside PRF extension salt forwarding.
- **Send / Request & Branded Link Viewer Protocol Metadata (`web_portals_e2e.test.ts`, `fixtures/portal_server.ts`):** Verifies Request manifests declare `request_key_alg: "x-wing-x25519-ml-kem-768"` and `signature_alg: "ml-dsa-65+ed25519"` and enforces the `32_764`-byte `LINK_COLLECT_MAX_SUBMISSION_BYTES` sealed submission cap. (Actual cryptographic verification of `link-core` ML-DSA-65 + Ed25519 signatures and X-Wing encapsulation lives in Rust `crates/basepass-wasm/tests/{wasm_core_integration.rs,branded_viewer_theme.rs}`.)
- **Subresource Integrity (`web_portals_e2e.test.ts`):** Verifies `SHA-384` (384-bit, Grover-safe) SRI digests on built portal scripts and stylesheets.

### Still Classical (Approved Exceptions)

| Primitive | Where Used | Reason / External Standard |
|---|---|---|
| **WebAuthn `ES256 (-7)`** | `extension_bundle_e2e.test.ts` (`classical fallback` test), `fixtures/passkey.html` | External WebAuthn Level 2/3 RPs that do not yet advertise ML-DSA (`-49`/`-48`) require classical `ES256` fallback per Wave 5 Contract Section 3. |
| **Node `node:crypto` `AES-256-GCM` + `HKDF-SHA256` + `scrypt` + `SHA-256`** | `e2e/web/fixtures/portal_server.ts` (test-only loopback HTTP fixture helpers) | Strictly test-harness-only opaque framing inside `e2e/web/fixtures/` to test HTTP password gating, burn-after-read `410`, `413` size caps, and zero-plaintext wire logs without pulling native Rust/WASM builds into zero-install `node:test`. Never shipped as product code; production Send/Request cryptography uses `link-core` + `basepass-wasm` (X-Wing + ML-DSA-65/Ed25519 + AEAD). |
| **RFC 6238 TOTP 6-digit code** | `extension_bundle_e2e.test.ts` (`totp_code` IPC test) | External RFC 6238 / 4226 TOTP interoperability standard (Contract Section 3). |

---

## 8. Open Questions / Risks

1. **First-time verification against `W5-WEB-PORTALS` output during Integrator Gate:** Because `W5-WEB-PORTALS` runs in parallel with `W5-E2E-WEB`, `web_portals_e2e.test.ts` was designed to parse `<script>`/`<link>` tags dynamically and accept `tokens/basepass.css`, `../tokens/basepass.css`, or `basepass.css`. If `W5-WEB-PORTALS` uses CSS `@import` inside a wrapper stylesheet instead of a direct `<link rel="stylesheet">` to `basepass.css` (or does not scrub `window.location.hash` on non-fragment URLs), the Integrator may need a minor adjustment in `web_portals_e2e.test.ts` or `web/send`/`web/request`.
2. **Playwright Chromium `--load-extension` in headless Linux/macOS CI:** `extension_chromium.spec.ts` uses `channel: "chromium"` (Chromium's modern headless mode supporting MV3 extensions in Playwright `>= 1.49`). On older CI runners without `chromium` channel or on Linux without Xvfb when `BASEPASS_E2E_HEADED=1`, run under `xvfb-run` or default headless `channel: "chromium"`.
3. **Passkey hook `localhost` vs `127.0.0.1` manifest matching:** `extension/manifests/chrome.manifest.json` registers `passkey_hook.js` on `["https://*/*", "http://localhost/*"]` (not `http://127.0.0.1/*`). `extension_chromium.spec.ts` therefore navigates to `http://localhost:<port>/fixtures/passkey.html`, relying on Chromium's Happy Eyeballs fallback to IPv4 `127.0.0.1`. If an IPv6-only CI container blocks `localhost -> 127.0.0.1`, binding an optional `::1` listener or adding `http://127.0.0.1/*` to test fixtures would resolve it.
