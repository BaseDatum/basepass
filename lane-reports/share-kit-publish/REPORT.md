# Share kit publish: theme release live (seq 2, header_label); kit release waits on platform lane 6

Date: 2027-01-01. App `16b298ce987a15b1100107555f7a8ca2`, production API `https://api.privatebase.io`.

## Result

| Step | State |
| :--- | :--- |
| Signing key | Key ID `1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259`, registered (`POST …/link-viewer/keys` → 201) |
| Theme release (palette, logos, favicon, copy) | **live**: seq 1, digest `a44fa80b219bbd632f4dbf8cebbe9b867f3953d66023a070281f99e7fae56c57`, log index 134, state `active`, served |
| Kit release (`--kit-dir share-kit`) | refused by production: `422 PB_LINK_VIEWER_RELEASE_INVALID "kind: only theme releases are accepted by this platform"`. Goes out as seq 2 once platform lane 6 is deployed. |
| `pb viewer verify` | OK: 17 stock files, signature, release, 4 files, log inclusion (leaf 134 / tree 135), consistency |
| App change | `7d85a6b`: vault unlock pins `LinkConfig.branded_viewer = { app_id, DEFAULT_VIEWER_KEY_ID }` with `hosted_viewer_host = link.arxiph.com`. Not built or shipped; goes into the next build. |
| Production screenshot | `prod-send-theme-seq1.png` (throwaway Send) |

## 1. Production support

- Engine (`privatebase` `origin/main` `e76fb8a43`): share-page-kit merged, CLI `--kit-dir`.
- Website viewer on `link.arxiph.com`: kit-ready. `/s/b/<app>/<key>/` serves the share-page-kit §7 header set.
- Platform (`privatebase-platform` `origin/main` `fc9248fe`, deployed): theme only. `crates/privatebase-control-plane/src/link_viewer/validate.rs:206-212` rejects `kind != Theme`. There is no kit migration and no `E7829`/`E7830` codes. This is share-page-kit §12.7 (lane 6).

## 2. Publish route

The developer API key (`privatebase.production.arxiph-developer-api-key`) is used only through theuth `http_request` header placeholders. It never reached a shell, a file or the output. `pb viewer … --api-url http://127.0.0.1:<port>` with a dummy key wrote its request bodies to a local capture server. Those bodies hold only the public verifying key and the signed release with its public files. The bodies were then POSTed to production with `Authorization: Bearer {{secret:…}}`. The server returned digest `a44fa80b…6c57`, which matches the local build. The captures were deleted.

## 3. Verify

`pb viewer verify https://link.arxiph.com/s/b/16b298ce987a15b1100107555f7a8ca2/1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259/ --log-url https://api.privatebase.io` → `Branded link-viewer verification: OK`. All 25 checks `[PASS]`: 17 `stock:*` sha256, `release:signature`, `release` (kind=theme, seq=1, 4 files), `file:theme.json`, `logo`, `logo_dark`, `favicon`, `log:inclusion` (leaf 134 in tree 135), `log:consistency`.

Without `--log-url`, verify looks for `/v1/time/keys` on the page's own host and gets 404 on `link.arxiph.com` and on `privatebase.io`. Only `api.privatebase.io` serves it. This is a CLI default or routing gap for the engine desk.

## 4. Headers (production)

| URL | Headers |
| :--- | :--- |
| `/s/b/<app>/<key>/` | CSP `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https: wss: ws:; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; worker-src 'self'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types pb-viewer; frame-ancestors 'none'`, `COOP same-origin`, `Referrer-Policy no-referrer`, `X-Robots-Tag noindex, nofollow`, `Cache-Control no-store`, `X-DNS-Prefetch-Control off`, `X-Frame-Options DENY`, `nosniff`. Matches share-page-kit §7. |
| `/s/r/<app>/<key>/release` | `200 application/octet-stream`, CSP `default-src 'none'; sandbox`, `Content-Disposition attachment`, `nosniff`, `CORP same-origin`, `no-store`. **Deviation:** `Referrer-Policy: strict-origin-when-cross-origin`, but the contract (I2) requires `no-referrer`. Low impact (attachment, not a document); platform fix. |

## 5. Screenshot

`prod-send-theme-seq1.png` is headless Chrome 1280×1500 on a real production link. The Send was made with `arx sends create` built from `7d85a6b`, a fresh temp vault, a random master password and `ARXIPH_KEYSTORE=throwaway:<temp keychain>`. The temp keychain was created with `security create-keychain`, then removed from the user search list and deleted; the owner's keychains were not touched. The link got base `https://link.arxiph.com/s/b/16b298ce…/1dc3822a…/` from the new default pin. The page is in state `ready` and the trust bar reads "End-to-end encrypted · link.arxiph.com · Page design by Arxiph". Arxiph's logo, name, links, copy ("Shared securely with Arxiph") and palette all render, with no E7828 notice. The vault, keychain and URL file were deleted afterwards.

## 6. Signing key

`~/.config/arxiph/pb-viewer/viewer-signing-key.json` (file `0600`, dirs `0700`) on this Mac. It was never printed and never committed.

## 7. Seq 2: `header_label` (2027-01-02)

- Change: `share-kit/theme.json` gains `"header_label": "End-to-end encrypted"`; `app_name` stays `"Arxiph"` (tab title `Arxiph · Shared with you`, logo alt). Every other value equals seq 1 (seq 1 was built from `share-kit/theme.json` + `share-kit/images/*`, confirmed by matching the file sha256s inside the served seq 1 release).
- CLI: `pb` built from engine `63f6949e` in a throwaway target dir (deleted afterwards); the older local `pb` predates the field.
- Preview: `pb viewer preview` accepted the theme and rendered the label.
- Publish: same route as §2 (loopback capture, then `POST …/link-viewer/releases` with the key placeholder) → `201 {"seq":2,"release_digest":"8252a8eedca1b9936cb68c04bf832a1e5546e06aea0d99329d99a995945c6ea7","log_index":284}`, matching the local digest.
- Verify: `pb viewer verify … --log-url https://api.privatebase.io` → OK, 25 `[PASS]`, seq 2, leaf 284 / tree 285.
- Live page (throwaway Send from `arx sends create`, fresh temp vault, random master password, `ARXIPH_KEYSTORE=memory`, 30 min expiry; no keychain touched; vault and URL deleted):
  - Trust bar: `End-to-end encrypted · link.arxiph.com`.
  - No `Page design by` anywhere in the DOM.
  - Beside the logo (`#brand-name`): `End-to-end encrypted`. The logo image still carries the Arxiph wordmark.
  - Links: `Home` · `Help`, no appended host.
- Screenshots: `prod-send-theme-seq2-light.png`, `prod-send-theme-seq2-dark.png`.

## 8. Next (kit release)

After lane 6 is deployed, build the kit release as seq 3 (`pb viewer … publish --theme … --logo … --logo-dark … --favicon … --kit-dir share-kit --seq 3`) and upload it by the route in §2. Then run verify again with `--log-url https://api.privatebase.io`. No app change is needed: the pin stays the same and the newest active seq wins.
