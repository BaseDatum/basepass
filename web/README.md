<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Web Portals & Private Base Branded Link Viewer

CiphArx ships **zero server component**. All Send and Request links are end-to-end encrypted in the browser over Private Base's `link-core` protocol.

## How Branded Viewers Work Today (Private Base v1)

**Private Base serves all production CiphArx Send and Request web pages** via Private Base's Branded Link Viewer on **`https://link.cipharx.com`** (`https://link.cipharx.com/s/` or `https://link.cipharx.com/s/b/16b298ce987a15b1100107555f7a8ca2/<key_id>/`, configurable via `CIPHARX_LINK_HOST` / `CIPHARX_PRIVATEBASE_VIEWER_HOST` for tests; `cipharx.com` is the separate marketing website). CiphArx operates **no** Send/Request server, CDN, or static host.

On `privatebase.io` and Private Base custom domains, Private Base serves its **audited stock Send/Request viewer bundle** styled with CiphArx's developer-signed, data-only **theme release** (`ViewerReleaseKind::Theme` at `/s/b/<app_id>/<key_id>/`). `ViewerReleaseKind::Bundle` is reserved and rejected with `E7825` in Private Base v1.

1. **`web/branded-viewer/`** — CiphArx's signed theme release artifacts (published to Private Base):
   - `theme.json`: UTF-8 NFC, schema `1`, all 19 allowed CSS custom properties mapped from CiphArx's canonical Faience tokens (`tokens/cipharx.tokens.json`), WCAG 2.1 AA contrast `>= 4.5:1`, all 10 allowed `en` copy keys.
   - `assets/logo.png`, `assets/logo-dark.png`, `assets/favicon.png`: PNG-only assets (zero SVG, per Private Base Invariant I1).
   - `scripts/publish-viewer.sh`: reproducible wrapper around `pb viewer preview`, `pb viewer publish`, and `pb viewer verify`. Never commits private signing keys.
   - Client pinning in Rust lives in `crates/cipharx-store/src/viewer_branding.rs` (`BrandedViewerConfig`, default `key_id: None`, configurable via `CIPHARX_PRIVATEBASE_VIEWER_KEY_ID` and `CIPHARX_PRIVATEBASE_VIEWER_HOST`).

2. **`web/send/` & `web/request/`** — Local offline WASM verification harnesses:
   - Built over read-only `web/tokens/cipharx.css` and `cipharx-wasm` (`viewer.rs`: `parse_link_fragment_json`, `open_send_bundle_at_json`, `inspect_request_manifest_with_password_json`, `seal_request_submission_json`).
   - Strictly for **local offline WASM verification** (`web/tests/`, `e2e/web/` loopback fixtures) and readiness for Private Base v1.1 custom-domain `ViewerReleaseKind::Bundle`. CiphArx does not deploy or self-host these bundles in production; Private Base serves production Send/Request pages.
   - Scrubs `#1...` fragments immediately via `history.replaceState`, uses `textContent` exclusively (zero `innerHTML`), uses zero `localStorage`/`sessionStorage`, and stamps SHA-384 SRI hashes during build (`node web/scripts/build.mjs`).

3. **`web/well-known/`** — Universal Links / App Links / WebCredentials templates:
   - `apple-app-site-association.template.json` (replace `<TEAM_ID>` during release provisioning).
   - `assetlinks.json.template` (replace `<SHA256_CERT_FINGERPRINT>` during release provisioning).

## Local Offline Verification & Private Base Header Contract

`BUILD-MANIFEST.json` records Private Base's `/s/*` viewer HTTP response header contract for `e2e/web` loopback verification (CiphArx operates no CDN or static host; Private Base sets these headers on `/s/*` and `/s/b/*`):

```text
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' https: wss:; font-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'
Referrer-Policy: no-referrer
Cache-Control: no-store
X-Content-Type-Options: nosniff
X-Robots-Tag: noindex, nofollow
```

## Build & Test Commands

```bash
# Bundle static Send and Request portals with SHA-384 SRI hashes -> web/dist/{send,request}/
node web/scripts/build.mjs

# Run portal & branded-viewer unit tests (Node & Bun, zero npm install required)
node --experimental-strip-types --test web/tests/*.test.ts
bun test web/tests

# Validate theme.json + PNG assets + ML-DSA-65/Ed25519 release signing in Rust
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo test -p cipharx-wasm --test branded_viewer_theme

# Validate BrandedViewerConfig + Private Base LinkConfig resolution in Rust
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo test -p cipharx-store --test branded_viewer
```
