<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 5 Lane Report — `W5-WEB-PORTALS` (T32)

Status: **Complete (NO-COMPILE writer lane; ready for Integrator wiring and Gate §11 verification)**.

---

## 1. Summary & Owned Files Written

Implemented **T32 — Private Base Branded Link Viewer Theme Release, Client Pin Configuration, Static Send & Request Portals, and `.well-known` Templates** with **zero server component** and strict adherence to Private Base `f51b6f8f` (`ViewerReleaseKind::Theme` only; `ViewerReleaseKind::Bundle` reserved and refused with `E7825` in v1).

### Exact Files Created (All Exclusively Owned by `W5-WEB-PORTALS` per Contract §5)

**Rust (`basepass-store` & `basepass-wasm`):**
- `crates/basepass-store/src/viewer_branding.rs` — `BrandedViewerConfig`, `ENV_PRIVATEBASE_VIEWER_KEY_ID`, `ENV_PRIVATEBASE_VIEWER_HOST`, Private Base `BrandedViewerPin` / `LinkConfig` validation & URL resolution, and inline unit tests.
- `crates/basepass-store/tests/branded_viewer.rs` — integration tests covering default unpinned behavior (`key_id: None`), `BASEPASS_PRIVATEBASE_*` env loading, lowercase normalization, `E7824`/`E8917` validation and mutual exclusion, and real `BasePassVault` Send + Request branded URL inheritance + `E7807` `LinkMode::Edit` refusal.
- `crates/basepass-wasm/tests/branded_viewer_theme.rs` — integration tests validating `web/branded-viewer/theme.json` and PNG assets against `link_core::{validate_theme, check_viewer_file, detect_image_content_type, contrast_ratio_hex}` and performing full ML-DSA-65 + Ed25519 `sign_viewer_release` / `verify_viewer_release` round-trip and tamper rejection tests.

**Private Base Branded Link Viewer Theme Release (`web/branded-viewer/`):**
- `web/branded-viewer/theme.json` — UTF-8 NFC, schema `1`, all 19 allowed CSS custom properties mapped from BasePass canonical Faience tokens (`tokens/basepass.tokens.json`), WCAG 2.1 AA contrast `>= 4.5:1` (`6.36:1`–`15.0:1`), and all 10 allowed `en` copy keys.
- `web/branded-viewer/assets/logo.png` — 3,175 B PNG copied from `assets/brand/out/extension/icon-128.png` (zero SVG).
- `web/branded-viewer/assets/logo-dark.png` — 3,175 B PNG copied from `assets/brand/out/extension/icon-128.png` (zero SVG).
- `web/branded-viewer/assets/favicon.png` — 1,026 B PNG copied from `assets/brand/out/extension/icon-32.png` (zero SVG).
- `web/branded-viewer/scripts/publish-viewer.sh` — executable helper wrapping `pb viewer preview`, `pb viewer publish` (`--dry-run` and live), and `pb viewer verify` without committing private signing keys.

**Static Send & Request Portals, Build Script, `.well-known` Templates, and Docs (`web/`):**
- `web/package.json` — build, typecheck, and Node/Bun test scripts; `esbuild ^0.25.2` and `typescript ^5.8.3` aligned with `extension/package.json`.
- `web/tsconfig.json` — strict ES2022 TypeScript configuration (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`, `allowImportingTsExtensions`, `types: []`).
- `web/scripts/build.mjs` — bundles `web/send/` and `web/request/` into `web/dist/{send,request}/` (preferring `esbuild` with `bun build` fallback), copies read-only `web/tokens/basepass.css` verbatim, copies PNG brand assets and optional `web/wasm/` artifacts, stamps SHA-384 SRI hashes (`integrity="sha384-..." crossorigin="anonymous"`) into built `index.html`, and emits `BUILD-MANIFEST.json`.
- `web/send/index.html`, `web/send/send.css`, `web/send/portal.ts`, `web/send/index.ts` — static Send viewer built over `basepass-wasm` `viewer.rs` exports and read-only `web/tokens/basepass.css`, with immediate `#1` fragment scrubbing via `history.replaceState`, strict CSP, zero raw HTML injection, zero Web Storage, and `E7800`/`E7801`/`E7806` gone-state handling.
- `web/request/index.html`, `web/request/request.css`, `web/request/portal.ts`, `web/request/index.ts` — static Request portal built over `basepass-wasm` `viewer.rs` exports and read-only `web/tokens/basepass.css`, with immediate `#1` fragment scrubbing, verified `CollectManifestV1` dynamic field rendering, `32,764`-byte inline cap validation, and opaque X-Wing `SealedCollectSubmission` POST to `<base>/<locator>/s`.
- `web/well-known/apple-app-site-association.template.json` — `webcredentials` + `applinks` (`/s/b/*`, `/s/*`) for `<TEAM_ID>.io.basepass.app`.
- `web/well-known/assetlinks.json.template` — `delegate_permission/common.handle_all_urls` + `delegate_permission/common.get_login_creds` for `app.basepass.android` with `<SHA256_CERT_FINGERPRINT>` placeholder.
- `web/README.md` — architecture, truthful v1 `Theme` vs v1.1 `Bundle` positioning, required CDN HTTP headers, and build/test commands.

**Web Portal Unit Tests (`web/tests/`):**
- `web/tests/node-builtins.d.ts` — minimal ambient declarations for zero-dependency `tsc --noEmit -p web/tsconfig.json`.
- `web/tests/branded_viewer_theme.test.ts` — validates `theme.json`, all 19 tokens, WCAG AA contrast math, 10 copy keys, PNG magic bytes / caps, zero SVG, `publish-viewer.sh`, and `.well-known` templates.
- `web/tests/send_portal.test.ts` — tests `SendPortalController`, immediate `#1` hash scrubbing, password gating, `E7822`/`E7800`/`E7806`, `HttpSendBundleFetcher` paths/flags, CSP, and DOM/storage hygiene.
- `web/tests/request_portal.test.ts` — tests `RequestPortalController`, immediate `#1` hash scrubbing, password gating, X-Wing sealing with zero plaintext on wire, `validateResponderAnswers` (`E7823`, `E7814` > `32,764` bytes), `HttpRequestTransport` `<base>/<locator>/s` + HTTP 410 -> `E7821`, CSP, and DOM/storage hygiene.

**Read-only inputs preserved untouched:** `web/tokens/basepass.css`, `tokens/basepass.tokens.json`, `assets/brand/**`, `crates/basepass-store/src/lib.rs`, `crates/basepass-store/Cargo.toml`, `crates/basepass-wasm/Cargo.toml`.

---

## 2. Public API Exposed & Frozen Seam Compliance

### Seam W5-S4 (`crates/basepass-store/src/viewer_branding.rs`) — Exact Match
All frozen signatures from Contract §6.4.2 are implemented verbatim:
- `pub const ENV_PRIVATEBASE_VIEWER_KEY_ID: &str = "BASEPASS_PRIVATEBASE_VIEWER_KEY_ID";`
- `pub const ENV_PRIVATEBASE_VIEWER_HOST: &str = "BASEPASS_PRIVATEBASE_VIEWER_HOST";`
- `pub struct BrandedViewerConfig { pub key_id: Option<String>, pub hosted_viewer_host: Option<String> }` (`Default` has `key_id: None`, `hosted_viewer_host: None`, matching accepted Ruling §12.1; additionally derives `Serialize, Deserialize`)
- `BrandedViewerConfig::from_env() -> Self`
- `BrandedViewerConfig::from_env_with<F: FnMut(&str) -> Option<String>>(lookup: F) -> Self`
- `BrandedViewerConfig::to_privatebase_link_config(&self, project_cfg: &PrivateBaseProjectConfig) -> Result<LinkConfig, StoreError>`
- `BrandedViewerConfig::resolved_viewer_base_url(&self, project_cfg: &PrivateBaseProjectConfig) -> Result<String, StoreError>`

Additive convenience helpers (non-breaking):
- `BrandedViewerConfig::is_branded(&self) -> bool`
- `BrandedViewerConfig::branded_pin(&self, project_cfg: &PrivateBaseProjectConfig) -> Result<Option<BrandedViewerPin>, StoreError>`
- `BrandedViewerConfig::apply_to_link_config(&self, base: LinkConfig, project_cfg: &PrivateBaseProjectConfig) -> Result<LinkConfig, StoreError>`
- `BrandedViewerConfig::apply_to_vault(&self, vault: &BasePassVault, project_cfg: &PrivateBaseProjectConfig) -> Result<LinkConfig, StoreError>`

### Seam Divergences
- **Zero signature divergences** on Seam W5-S4.
- **Minor implementation note (`crates/basepass-wasm/tests/branded_viewer_theme.rs`):** Contract §6.4.1 references verifying against `DEFAULT_PRIVATEBASE_APP_ID_BYTES`. Because `DEFAULT_PRIVATEBASE_APP_ID_BYTES` lives in `basepass-store` and `basepass-wasm` intentionally has no dependency on `basepass-store` (Contract §7 acyclic DAG), `branded_viewer_theme.rs` declares the identical 16-byte constant (`16b298ce987a15b1100107555f7a8ca2`, verified against `crates/basepass-store/src/vault.rs:58-60`) locally rather than adding a crate edge.

---

## 3. Dependency Asks (for Integrator)

- **Rust crates:** **None.** Zero new Cargo dependencies or features are needed in root `Cargo.toml`, `crates/basepass-store/Cargo.toml`, or `crates/basepass-wasm/Cargo.toml`. Both crates already depend on pinned `privatebase` / `link-core` (`rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c"`) and `basepass-crypto`.
- **Web (`web/package.json`, owned by this lane):** Lists `esbuild ^0.25.2` and `typescript ^5.8.3` as `devDependencies` (matching `extension/package.json` and Contract §8). Zero `npm install` is required on Machine `333` because `web/scripts/build.mjs` falls back cleanly to `bun build` and `web/tests/*.test.ts` runs directly under `node --experimental-strip-types --test` and `bun test`.

---

## 4. Glue / Non-Owned File Requests (for Integrator)

1. **`crates/basepass-store/src/lib.rs`** (Integrator-owned) — expose the new `viewer_branding` module and crate-root re-exports:
   - In module declarations (alphabetical after `pub mod vault;`):
     ```rust
     pub mod viewer_branding;
     ```
   - In re-exports (alphabetical after `pub use vault::{...};`):
     ```rust
     pub use viewer_branding::{
         BrandedViewerConfig, ENV_PRIVATEBASE_VIEWER_HOST, ENV_PRIVATEBASE_VIEWER_KEY_ID,
     };
     ```
2. **`.gitignore`** (Integrator-owned, already planned in Contract §11.A.1) — ignore built static portal bundles:
   ```gitignore
   web/dist/
   ```
3. **Optional future wiring in `crates/basepass-store/src/sends/mod.rs` & `crates/basepass-store/src/requests/codec.rs`** (Integrator-owned; NOT required for Wave 5 tests):
   - Currently `SendService::create` (`sends/mod.rs:223-226`) and `validate_create_data_request` (`requests/codec.rs:258-261`) fill `link_base = None` with `DEFAULT_SEND_LINK_BASE` (`https://send.basepass.app`) / `DEFAULT_REQUEST_LINK_BASE` (`https://request.basepass.app`). Leaving those defaults untouched preserves all existing Wave 3/4 Send & Request tests while `BrandedViewerConfig::default().key_id` is `None`. When the owner publishes a real viewer signing key (`BASEPASS_PRIVATEBASE_VIEWER_KEY_ID`), `SendService` / `RequestService` can pass `link_base: None` into Private Base whenever `vault.privatebase().link_config()?.branded_viewer.is_some()` so Private Base's `effective_link_base` emits `https://<host>/s/b/<app_id>/<key_id>/#1...`.

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Pinned Source (`privatebase@f51b6f8f` & BasePass `6132bc0`)
- `privatebase@f51b6f8f:crates/link-core/src/viewer_theme.rs` & `viewer_theme/tokens.rs`: verified `validate_theme`, `ViewerThemeV1`, `ViewerFont`, `ViewerThemeTokens`, `ViewerThemeLogo`, `ViewerThemeLinks`, `VIEWER_ALL_TOKENS` (exact 19 names), `VIEWER_COPY_KEYS` (exact 10 names & `80`/`240` char caps), `VIEWER_MIN_CONTRAST_RATIO = 4.5`, `contrast_ratio_hex`.
- `privatebase@f51b6f8f:crates/link-core/src/viewer_release.rs`: verified `VIEWER_RELEASE_MAGIC`, `VIEWER_THEME_SCHEMA_V1`, `VIEWER_MAX_*_BYTES`, `ViewerReleaseKind::{Theme, Bundle}`, `ViewerFileRole::{ThemeJson, Logo, LogoDark, Favicon}`, `ViewerReleaseFile`, `ViewerReleaseV1`, `SignedViewerReleaseV1`, `viewer_key_id`, `sha256_digest`, `detect_image_content_type`, `sign_viewer_release`, `verify_viewer_release`, `viewer_release_digest`, `check_viewer_file`.
- `privatebase@f51b6f8f:crates/sync-engine/src/links/hosted_viewer.rs`, `types.rs`, `facade.rs`, `error_catalogue.rs`, `crates/privatebase/src/{lib,share_links,request_links}.rs`: verified `privatebase::BrandedViewerPin`, `privatebase::LinkConfig`, `privatebase::sync_engine::links::hosted_viewer::{effective_link_base, validate_branded_viewer_pin, validate_hosted_viewer_host}`, `E7824` (`LinkBrandedViewerInvalid`), `E8917` (`LinkHostedViewerInvalid`), `E7807` (`LinkEditNeedsApp`), `LinkOptions`, `RequestLinkOptions`, `RequestField`, `RequestFieldKind`, `store_object_path` (`<loc>/m`, `<loc>/c/<chunk>`), and `intake_object_path` (`<loc>/s`).
- `crates/basepass-store/src/{vault,error,schema,lib}.rs`: verified `PrivateBaseProjectConfig`, `DEFAULT_PRIVATEBASE_APP_ID`, `StoreError::from_privatebase` error mapping (`7800..=7828 -> StoreError::Link`, `8917 -> StoreError::PrivateBase`), `send_payloads` table columns.
- `crates/basepass-wasm/src/viewer.rs` & `crates/basepass-crypto/src/signature.rs`: verified `parse_link_fragment_json`, `open_send_bundle_at_json`, `inspect_request_manifest_with_password_json`, `seal_request_submission_json`, and `generate_signing_key() -> Result<HybridSigningKey, EnvelopeError>`.
- `assets/brand/out/extension/{icon-128.png,icon-32.png}`: verified PNG magic bytes (`89 50 4e 47 0d 0a 1a 0a`) and sizes (`3,175 B` and `1,026 B`).

### Assumed / Not Executed in Writer Lane (NO-COMPILE Rule)
- Per NO-COMPILE lane rules, `cargo test`, `cargo clippy`, `cargo fmt`, `node web/scripts/build.mjs`, `node --experimental-strip-types --test`, `bun test`, and `tsc --noEmit` were **not** run by this lane; the Integrator executes all of them in Gate §11.
- `pb` CLI flags (`pb viewer preview`, `pb viewer publish`, `pb viewer verify`, `pb viewer keys create/show/register`) were verified against `privatebase@f51b6f8f:docs/contracts/branded-link-viewer.md §6`, not invoked against a live Private Base account (paid plan + owner key provisioning required).

---

## 6. Tests Written

All tests below run directly on Machine `333` during Integrator Gate §11 (zero `#[ignore]`, zero external network dependencies):

1. **`crates/basepass-store/src/viewer_branding.rs` (inline unit tests, `cargo test -p basepass-store --lib`):**
   - `default_config_is_unpinned_and_uses_default_privatebase_viewer`
   - `env_loader_trims_and_ignores_blank_values`
2. **`crates/basepass-store/tests/branded_viewer.rs` (`cargo test -p basepass-store --test branded_viewer`):**
   - `branded_viewer_config_resolves_all_four_url_modes_with_normalization`
   - `env_override_only_reads_basepass_privatebase_prefix`
   - `rejects_invalid_pins_with_e7824_and_invalid_hosts_with_e8917`
   - `rejects_mutual_exclusion_with_non_default_link_base`
   - `vault_send_and_request_links_inherit_branded_viewer_base_and_refuse_edit` (real `BasePassVault` over `QuickstartKeystore::InMemoryTest`, verifying Send `LinkMode::View` + Request `LINK_FLAG_COLLECT` branded URLs and `E7807` refusal for `LinkMode::Edit`)
3. **`crates/basepass-wasm/tests/branded_viewer_theme.rs` (`cargo test -p basepass-wasm --test branded_viewer_theme`):**
   - `branded_viewer_theme_and_png_assets_pass_link_core_validation` (loads `web/branded-viewer/theme.json` + PNGs from disk, verifies `link_core::validate_theme`, `check_viewer_file`, all 19 Faience tokens, WCAG AA `>= 4.5:1`, all 10 `en` copy keys, PNG magic bytes, zero SVG)
   - `branded_viewer_release_ml_dsa_65_ed25519_sign_verify_and_tamper_rejection` (signs `ViewerReleaseV1` with `ViewerReleaseKind::Theme`, verifies composite signature + BLAKE3 `viewer_release_digest`, rejects wrong `app_id`, wrong `key_id`, mutated body byte, mutated `theme.json` byte, and `ViewerReleaseKind::Bundle`)
4. **`web/tests/branded_viewer_theme.test.ts` (`node --experimental-strip-types --test` & `bun test`):**
   - Validates `theme.json` NFC, schema, 19 tokens, WCAG AA contrast, 10 copy keys, PNG-only assets (zero SVG), `publish-viewer.sh` hygiene, and both `.well-known` templates.
5. **`web/tests/send_portal.test.ts` (`node --experimental-strip-types --test` & `bun test`):**
   - Validates immediate `#1` fragment scrubbing via `history.replaceState`, password gating (`E7804`/`E7803`), decrypted bundle reveal, `clearSecrets`, kind mismatch (`E7822`), expiry (`E7800`), burn-after-read (`E7806`), `HttpSendBundleFetcher` `<base>/<locator>/m` + `omit`/`no-referrer`/`no-store`, strict CSP, read-only `basepass.css` linkage, zero raw HTML injection, and zero Web Storage.
6. **`web/tests/request_portal.test.ts` (`node --experimental-strip-types --test` & `bun test`):**
   - Validates immediate `#1` fragment scrubbing, password gating, `CollectManifestV1` inspection, `validateResponderAnswers` required-field/single-line (`E7823`) and `32,764`-byte cap (`E7814`), X-Wing sealing with zero plaintext on wire, `HttpRequestTransport` `<base>/<locator>/s` + HTTP 410 -> `E7821`, kind mismatch (`E7822`), strict CSP, and DOM/storage hygiene.

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Used
- **Branded Link Viewer theme release signatures (`ViewerReleaseV1` / `SignedViewerReleaseV1`):** **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures (`sealed_envelope::sign_composite` / `link_core::{sign_viewer_release, verify_viewer_release}` with domain context `privatebase.v1.link-viewer.release`) and deterministic 32-byte `viewer_key_id` (`hybrid_key_id_v2`).
- **Send & Request manifest verification (`basepass-wasm` `viewer.rs` called by `web/send/` & `web/request/`):** **ML-DSA-65 + Ed25519** composite signatures via `link_core::{open_link_manifest, open_collect_manifest}`.
- **Request responder submissions (`web/request/` -> `seal_request_submission_json`):** **HPKE X-Wing (`X25519 + ML-KEM-768`)** sealing to the verified manifest's ephemeral `request_key` (`pk_req`); `sk_req` never leaves the requester's vault.
- **Symmetric / Hashing / KDF (Grover-safe >= 128-bit quantum security):** `BLAKE3` (`viewer_release_digest` and chunk `content_hash`), `Argon2id` (link password stretching via `link-core`), and `AES-256-GCM-SIV` / `XChaCha20-Poly1305` (inside Private Base `link-core`).

### Still Classical (Approved Exceptions)

| Primitive | Where Used | Why Still Classical (External Spec / Upstream Wire Format) |
| :--- | :--- | :--- |
| **SHA-256** (256-bit hash) | `ViewerReleaseFile.sha256` (`link_core::sha256_digest`), `BUILD-MANIFEST.json` `sha256` | Frozen by Private Base `link_core::viewer_release` contract (§4.1); 256-bit digest provides Grover-safe 128-bit preimage/collision resistance alongside `BLAKE3` `viewer_release_digest` and ML-DSA-65 + Ed25519 signatures. |
| **SHA-384** (384-bit hash) | Subresource Integrity (`integrity="sha384-..."`) stamped by `web/scripts/build.mjs` into built `index.html` | Mandatory W3C Subresource Integrity browser standard (`sha256`/`sha384`/`sha512`); 384-bit hash provides Grover-safe 192-bit security. |
| **Ed25519** (paired inside composite) | `SignedViewerReleaseV1` and `LinkManifestV1` / `CollectManifestV1` signatures | Strictly AND-gated with **ML-DSA-65** under RFC 10073 (`id-MLDSA65-Ed25519-SHA512`); never used alone. |
| **X25519** (paired inside X-Wing) | `CollectManifestV1.request_key` submission encapsulation | Strictly combined with **ML-KEM-768** inside X-Wing; never used as bare X25519. |
| **HTTPS / TLS** | Static host / Private Base store fetches (`HttpSendBundleFetcher`, `HttpRequestTransport`) | Browser-negotiated TLS (Chromium/WebKit/Firefox negotiate `X25519MLKEM768` where supported); link payloads remain end-to-end encrypted inside `link-core` regardless of TLS layer. |

---

## 8. Open Questions / Risks

1. **Production signing key provisioning (Accepted Ruling §12.1):** `BrandedViewerConfig::default()` ships with `key_id: None` until the BasePass owner runs `pb viewer keys create`, registers the public verifying key on the paid Private Base project (`16b298ce987a15b1100107555f7a8ca2`), runs `./web/branded-viewer/scripts/publish-viewer.sh publish`, and configures `BASEPASS_PRIVATEBASE_VIEWER_KEY_ID` (and optionally `BASEPASS_PRIVATEBASE_VIEWER_HOST`).
2. **Private Base v1.1 custom-domain `ViewerReleaseKind::Bundle` & `.well-known` hosting (Upstream Asks §4.2 #2 & #3):** Private Base v1 serves only data-only `ViewerReleaseKind::Theme` releases over its audited stock viewer and does not yet host custom-domain `/.well-known/apple-app-site-association` or `/.well-known/assetlinks.json`. `web/send/`, `web/request/`, and `web/well-known/` are ready for self-hosted static deployments, offline verification, and Private Base v1.1 custom-domain support as soon as upstream ships it.
3. **Browser WASM staging for static portals:** `web/scripts/build.mjs` copies `web/wasm/{basepass_wasm.js,basepass_wasm_bg.wasm}` when present; without prebuilt `wasm-bindgen` output staged under `web/wasm/`, the static portals still scrub `#1` immediately on boot and surface a clear status error rather than failing silently, while unit tests and Playwright harnesses can inject `window.__BASEPASS_VIEWER_BRIDGE__`.
4. **Integrator glue required before `cargo test -p basepass-store --test branded_viewer`:** The Integrator must add `pub mod viewer_branding;` (and re-exports) to `crates/basepass-store/src/lib.rs` (Section 4 #1 above) before running `cargo check` / `cargo test`.
