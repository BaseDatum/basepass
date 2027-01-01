<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Web Portals & Private Base Branded Link Viewer

Arxiph ships **zero server component**. All Send and Request links are end-to-end encrypted in the browser over Private Base's `link-core` protocol.

## How Branded Viewers Work Today (Private Base v1)

**Private Base serves all production Arxiph Send and Request web pages** via Private Base's Branded Link Viewer on **`https://link.arxiph.com`** (`https://link.arxiph.com/s/` or `https://link.arxiph.com/s/b/16b298ce987a15b1100107555f7a8ca2/<key_id>/`, configurable via `ARXIPH_LINK_HOST` / `ARXIPH_PRIVATEBASE_VIEWER_HOST` for tests; `arxiph.com` is the separate marketing website). Arxiph operates **no** Send/Request server, CDN, or static host.

On `privatebase.io` and Private Base custom domains, Private Base serves its **audited stock Send/Request viewer bundle** styled with Arxiph's developer-signed, data-only **theme release** (`ViewerReleaseKind::Theme` at `/s/b/<app_id>/<key_id>/`). `ViewerReleaseKind::Bundle` is reserved and rejected with `E7825` in Private Base v1.

1. **`web/branded-viewer/`** — Arxiph's signed theme release artifacts (published to Private Base):
   - `theme.json`: UTF-8 NFC, schema `1`, all 19 allowed CSS custom properties mapped from Arxiph's canonical Faience tokens (`tokens/arxiph.tokens.json`), WCAG 2.1 AA contrast `>= 4.5:1`, all 10 allowed `en` copy keys.
   - `assets/logo.png`, `assets/logo-dark.png`, `assets/favicon.png`: PNG-only assets (zero SVG, per Private Base Invariant I1).
   - `scripts/publish-viewer.sh`: reproducible wrapper around `pb viewer preview`, `pb viewer publish`, and `pb viewer verify`. Never commits private signing keys.
   - Client pinning in Rust lives in `crates/arxiph-store/src/viewer_branding.rs` (`BrandedViewerConfig`, default `key_id: None`, configurable via `ARXIPH_PRIVATEBASE_VIEWER_KEY_ID` and `ARXIPH_PRIVATEBASE_VIEWER_HOST`).

2. **`web/send/` & `web/request/`** — Local offline WASM verification harnesses (`web/send/` is the full Arxiph Send page design: per-kind rendering in `view_model.ts`, plain-language states; serving it on `link.arxiph.com` needs Private Base support, see `lane-reports/SEND-LINK-PAGE.md`):
   - Built over read-only `web/tokens/arxiph.css` and `arxiph-wasm` (`viewer.rs`: `parse_link_fragment_json`, `open_send_bundle_at_json`, `inspect_request_manifest_with_password_json`, `seal_request_submission_json`).
   - Strictly for **local offline WASM verification** (`web/tests/`, `e2e/web/` loopback fixtures) and readiness for Private Base v1.1 custom-domain `ViewerReleaseKind::Bundle`. Arxiph does not deploy or self-host these bundles in production; Private Base serves production Send/Request pages.
   - Scrubs `#1...` fragments immediately via `history.replaceState`, uses `textContent` exclusively (zero `innerHTML`), uses zero `localStorage`/`sessionStorage`, and stamps SHA-384 SRI hashes during build (`node web/scripts/build.mjs`).

3. **`web/well-known/`** — Universal Links / App Links / WebCredentials templates:
   - `apple-app-site-association.template.json` (replace `<TEAM_ID>` during release provisioning).
   - `assetlinks.json.template` (replace `<SHA256_CERT_FINGERPRINT>` during release provisioning).

## Local Offline Verification & Private Base Header Contract

`BUILD-MANIFEST.json` records Private Base's `/s/*` viewer HTTP response header contract for `e2e/web` loopback verification (Arxiph operates no CDN or static host; Private Base sets these headers on `/s/*` and `/s/b/*`):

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
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=./target \
  cargo test -p arxiph-wasm --test branded_viewer_theme

# Validate BrandedViewerConfig + Private Base LinkConfig resolution in Rust
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=./target \
  cargo test -p arxiph-store --test branded_viewer
```
