# Share kit publish: blocked at step 3 (owner API key needed)

Date: 2027-01-01. App `16b298ce987a15b1100107555f7a8ca2`, production API `https://api.privatebase.io`.

## 1. Production support: live

| Check | Result |
| :--- | :--- |
| Engine `origin/main` (`e76fb8a43`) | share-page-kit merged (`41abe125d`, `250c599fd` CLI `--kit-dir`). Platform pins `link-core` at `2f333fb3`, which contains it. |
| Platform `origin/main` (`fc9248fe`) | `3468be51` branded viewer server; `validate_release_upload` calls `link_core::validate_viewer_release` (kit-aware). Content types `json/png/webp` (no fonts; this kit ships none). |
| Production API | `openapi.json` lists `/v1/console/apps/{id}/link-viewer{,/keys,/releases,…}`; `GET …/link-viewer` without auth → `401 PB_AUTH_REQUIRED`. |
| `/s/r/<app>/<key>/release` on `privatebase.io` and `link.arxiph.com` | `404`, `Content-Security-Policy: default-src 'none'; sandbox`, `Content-Disposition: attachment` (I2 header set). |
| `/s/` and `/s/b/<app>/<key>/` on `link.arxiph.com` | `200`, CSP `… require-trusted-types-for 'script'; trusted-types pb-viewer; frame-ancestors 'none'`, `COOP same-origin`, `X-DNS-Prefetch-Control off`, `no-store`, `no-referrer`, `noindex, nofollow` (share-page-kit §7 exactly); `index.html` loads `viewer/kit.css` and has `#pb-trust-bar`, `#kit-root`. |
| `pb viewer verify https://link.arxiph.com/s/b/<app>/<key>/` | every stock file `[PASS] sha256 match`; `[FAIL] release: HTTP 404` (nothing published yet). |

## 2. Dry run: passes, no kit changes needed

`pb` built from engine `origin/main` (`cargo build -p privatebase-cli --bin pb`, debug).

```
pb viewer --config-dir ~/.config/arxiph/pb-viewer --app 16b298ce987a15b1100107555f7a8ca2 publish \
  --theme share-kit/theme.json --logo share-kit/images/logo.png --logo-dark share-kit/images/logo-dark.png \
  --favicon share-kit/images/favicon.png --kit-dir share-kit --dry-run
Sequence        : 1
Release Digest  : 16568562d7558a5d4bd05ce7f1b694a55174dda34bb8b4a23186be8742b0f389
Release Size    : 7 file(s), 54311 bytes
```

The digest depends on `created_at`, so the real publish prints a different one. README fix: `pb` has no `--key` flag (it reads the key from `--config-dir`), so the commands now use `--config-dir` and `--app`.

`pb viewer preview` with the kit renders the Arxiph header, logo, palette, feature cards, footer links, trust bar and attribution footer: `local-preview-unsigned.png` (local, ephemeral key, no fragment, so the page is in the error state). It is not a production screenshot.

## 3. Publish: blocked on auth

- Signing key: created with `pb viewer keys create --no-pin`. Key ID `1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259`. The private key is at `~/.config/arxiph/pb-viewer/viewer-signing-key.json` (file `0600`, dirs `0700`). It never appeared in output and is not committed.
- `pb viewer keys register` → `missing developer API key: run pb login or set PRIVATEBASE_API_KEY`. There is no Private Base developer API key for the Arxiph account in the theuth vault, and no saved `pb login`. I did not work around this.

### Owner steps

1. Console `https://privatebase.io` → app Arxiph (`16b298ce…`) → confirm the plan includes branded link pages (`link_viewer_branding_enabled`). Without it, publish fails with `E7827` (402).
2. Console → API keys → create a developer key with `apps:write` for this app. Save it to the vault (for example as `privatebase.production.arxiph-developer-api-key`), or run `pb login --api-key-stdin --config-dir ~/.config/arxiph/pb-viewer` yourself.
   - Alternative to `keys register`: Console → Arxiph → Link viewer → Signing keys → Register. Paste the verifying key from `pb viewer --config-dir ~/.config/arxiph/pb-viewer keys show`, with the label `arxiph-share-kit`.
3. Then run (scoped to this one app and key):
   ```
   PRIVATEBASE_API_KEY=… pb viewer --config-dir ~/.config/arxiph/pb-viewer --app 16b298ce987a15b1100107555f7a8ca2 keys register --label arxiph-share-kit
   PRIVATEBASE_API_KEY=… pb viewer --config-dir ~/.config/arxiph/pb-viewer --app 16b298ce987a15b1100107555f7a8ca2 publish \
     --theme share-kit/theme.json --logo share-kit/images/logo.png --logo-dark share-kit/images/logo-dark.png \
     --favicon share-kit/images/favicon.png --kit-dir share-kit
   pb viewer verify https://link.arxiph.com/s/b/16b298ce987a15b1100107555f7a8ca2/1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259/
   ```

## 4. App-side change still needed (applies even after publish)

Branding applies only on `/s/b/<app>/<key>/` URLs (branded-link-viewer §2, share-page-kit D4). Arxiph sets neither `branded_viewer` nor a `/s/b/` base: it uses `DEFAULT_LINK_BASE_URL = https://link.arxiph.com/s/` in `crates/arxiph-core/src/project.rs`. Every link Arxiph makes today opens the stock page, whether or not the kit is published. After step 3 succeeds, set `LinkConfig.branded_viewer = { app_id: "16b298ce987a15b1100107555f7a8ca2", key_id: "1dc3822a…1259" }` with `hosted_viewer_host = link.arxiph.com`. Do not ship that change before the publish: until a release exists, branded links show the stock page with the `E7828` "could not be verified" notice.

## Not done

- No production publish, no production screenshot and no throwaway Send. All three wait on the owner steps above.
