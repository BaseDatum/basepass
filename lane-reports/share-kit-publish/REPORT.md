# Share kit publish: blocked, production platform refuses kit releases

Date: 2027-01-01. App `16b298ce987a15b1100107555f7a8ca2`, production API `https://api.privatebase.io`.

## Result

| Step | State |
| :--- | :--- |
| Signing key created | done. Key ID `1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259` |
| Key registered with the app | done. `POST …/link-viewer/keys` → `201 {"key_id":"1dc3822a…1259"}` |
| Kit release published | **refused**: `422 PB_LINK_VIEWER_RELEASE_INVALID "kind: only theme releases are accepted by this platform"` |
| `pb viewer verify` release | not reached (no release served) |
| App change (`branded_viewer`) | not made; it waits on a served release |
| Production screenshot | not taken |

## 1. What is and is not deployed

An earlier version of this report said production supports kits. That was wrong. The engine side is live. The platform side is not: the platform validates kits but still refuses them at upload.

| Part | State | Evidence |
| :--- | :--- | :--- |
| Engine (`privatebase` `origin/main` `e76fb8a43`) | kit-ready | share-page-kit merged (`41abe125d`, CLI `--kit-dir` `250c599fd`) |
| Website viewer on `link.arxiph.com` | kit-ready | `/s/` and `/s/b/…/` serve the share-page-kit §7 headers exactly (CSP with `require-trusted-types-for 'script'; trusted-types pb-viewer; frame-ancestors 'none'`, COOP, DNS-prefetch off, `no-store`, `no-referrer`, `noindex`); `index.html` has `#pb-trust-bar`, `#kit-root`, `kit.css`; `pb viewer verify` passes every stock file |
| Platform (`privatebase-platform` `origin/main` `fc9248fe`, deployed) | **theme only** | `crates/privatebase-control-plane/src/link_viewer/validate.rs:206-212` rejects every `kind != Theme` before calling `validate_viewer_release`. No `0036_link_viewer_kit.sql` (only `0043_link_viewer_branding.sql`), no `KitInvalid`/`KitAssetInvalid` codes (`codes.rs` stops at `E7827`), per-file cap still `VIEWER_MAX_LOGO_BYTES`, no `validated_with` revalidation. This is share-page-kit contract lane 6 (§12.7), and no platform branch has it. |

The app is entitled: `GET …/link-viewer` → `{"entitled":true,"keys":[],"served":[],"bases":{"default":"https://privatebase.io/s/b/16b298ce…/","custom":["https://link.arxiph.com/s/b/16b298ce…/"]}}`, before registration.

## 2. Kit validation (engine side): passes

`pb` built from engine `origin/main` (`cargo build -p privatebase-cli --bin pb`). The dry run and the signed seq 1 build both validate with no kit changes: 7 files, 54,311 B. The dry-run digest is `16568562d7558a5d4bd05ce7f1b694a55174dda34bb8b4a23186be8742b0f389`. The digest changes with `created_at`, so the rejected upload had a different one. `local-preview-unsigned.png` is `pb viewer preview` output from a local ephemeral key, not production.

## 3. How the upload was done

The developer API key is only usable through theuth's `http_request` header placeholder. It is never in a shell, a file or the output. `pb viewer … --api-url http://127.0.0.1:<port>` with a dummy key wrote its request bodies to a local capture server. Those bodies hold only the public verifying key and the signed release with its public kit files. The bodies were then POSTed to production with `Authorization: Bearer {{secret:privatebase.production.arxiph-developer-api-key}}`. The captures were deleted afterwards. Seq 1 is still unused.

## 4. Signing key

`~/.config/arxiph/pb-viewer/viewer-signing-key.json` (file `0600`, dirs `0700`) on this Mac. It was never printed and never committed. `pb` reads it through `--config-dir ~/.config/arxiph/pb-viewer`.

## 5. What unblocks this

1. **Platform (needed for the kit):** land and deploy share-page-kit lane 6 in `privatebase-platform`. Remove the theme-only gate in `validate_release_upload`, add the kit caps, add the `E7829`/`E7830` codes, add migration `0036`-equivalent `kind`/`validated_with`, and add the serve-time revalidation (contract §12.7). Then re-run, scoped to this app and key:
   ```
   pb viewer --config-dir ~/.config/arxiph/pb-viewer --app 16b298ce987a15b1100107555f7a8ca2 publish \
     --theme share-kit/theme.json --logo share-kit/images/logo.png --logo-dark share-kit/images/logo-dark.png \
     --favicon share-kit/images/favicon.png --kit-dir share-kit
   pb viewer verify https://link.arxiph.com/s/b/16b298ce987a15b1100107555f7a8ca2/1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259/
   ```
   Send the upload through the placeholder path in §3, or use `pb login --config-dir ~/.config/arxiph/pb-viewer` in a shell that expands the placeholder.
2. **Interim option (owner decision):** publish a theme-only release now, without `--kit-dir`: palette, logos, favicon and copy, but no kit layout. The platform accepts that today. A later kit release at a higher `seq` replaces it.
3. **App change after a release is served:** `LinkConfig.branded_viewer = { app_id, key_id }` with `hosted_viewer_host = link.arxiph.com`. Arxiph links today use plain `https://link.arxiph.com/s/` (`DEFAULT_LINK_BASE_URL` in `crates/arxiph-core/src/project.rs`), so they stay stock until this ships.
