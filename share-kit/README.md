# Arxiph Share Page Kit (`share-kit/`)

Declarative branded viewer kit for Arxiph Send and Request links, conforming to the Private Base `share-page-kit` (schema 1) and `branded-link-viewer` contracts.

> **Security & Policy Note:** This directory intentionally contains **no JavaScript, no HTML, and no CSS**. All layout, colour, typography, and copy live in `theme.json` and `kit.json` (authoring form with `"file"` references hashed to `"sha256"` by `pb viewer publish --kit-dir`). The `share-page-kit` engine and website viewer are live in production. The platform accepts theme releases only for now: theme release seq 2 (adds `header_label`) is live, and the kit goes out as the next seq after platform lane 6 (see `lane-reports/share-kit-publish/REPORT.md`).

## Signing key

- Key ID: `1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259` (app `16b298ce987a15b1100107555f7a8ca2`).
- Private key: `~/.config/arxiph/pb-viewer/viewer-signing-key.json` on the release Mac (`0600`, dir `0700`). Never commit it or paste it. `pb` reads it through `--config-dir`; there is no `--key` flag.
- Branded links need `LinkConfig.branded_viewer = { app_id, key_id }` with the IDs above. Links without it use the stock `/s/` page.

## Contents & Asset Budget

| File | Role | Format | Size | Contract Cap |
| :--- | :--- | :--- | ---: | ---: |
| `theme.json` | `ThemeJson` | JSON | 2.3 KiB (2,318 B) | 32 KiB |
| `kit.json` | `KitJson` | JSON (schema 1, authoring form) | 8.9 KiB (9,148 B) | 64 KiB |
| `images/logo.png` | `Logo` | PNG (320×68 light-surface horizontal lockup) | 5.5 KiB (5,601 B) | 128 KiB |
| `images/logo-dark.png` | `LogoDark` | PNG (320×68 dark-surface horizontal lockup) | 5.3 KiB (5,436 B) | 128 KiB |
| `images/favicon.png` | `Favicon` | PNG (32×32) | 1.0 KiB (1,026 B) | 16 KiB |
| `images/eclipse-mark.png` | `KitImage` | PNG (192×192) | 5.7 KiB (5,831 B) | 256 KiB |
| `images/hero-lockup.png` | `KitImage` | PNG (1200×630) | 23.7 KiB (24,258 B) | 256 KiB |
| **Total release** | `ViewerReleaseKind::Kit` | — | **~52.3 KiB (53,585 B)** | **1,536 KiB (1.5 MiB)** |

Typography policy: the kit ships **zero kit fonts** and renders strictly with system fonts (`theme.json` `"font": "system"`), staying immune to strict `font-src 'none'` CSP policies and avoiding external/bundled font dependencies. All palette and image names satisfy `^[a-z][a-z0-9_-]{0,31}$` without containing `"url"`, and every child node is strictly nested inside a `stack` or `grid`.

## CLI Commands

Global flags for every command below: `pb viewer --config-dir ~/.config/arxiph/pb-viewer --app 16b298ce987a15b1100107555f7a8ca2 <subcommand> …`. Publishing and `keys register` also need `PRIVATEBASE_API_KEY` (or `pb login` into the same config dir).

### 1. Local preview (ephemeral signing key, Send & Request flows)

```bash
pb viewer preview \
  --theme share-kit/theme.json \
  --logo share-kit/images/logo.png \
  --logo-dark share-kit/images/logo-dark.png \
  --favicon share-kit/images/favicon.png \
  --kit-dir share-kit
```

### 2. Offline validation & canonical digest dry-run

```bash
pb viewer publish \
  --theme share-kit/theme.json \
  --logo share-kit/images/logo.png \
  --logo-dark share-kit/images/logo-dark.png \
  --favicon share-kit/images/favicon.png \
  --kit-dir share-kit \
  --dry-run
```

### 3. Publish signed kit release (staging/production when ready)

```bash
pb viewer publish \
  --theme share-kit/theme.json \
  --logo share-kit/images/logo.png \
  --logo-dark share-kit/images/logo-dark.png \
  --favicon share-kit/images/favicon.png \
  --kit-dir share-kit
```

### 4. Verify live served release & CSP headers

```bash
pb viewer verify "https://link.arxiph.com/s/b/16b298ce987a15b1100107555f7a8ca2/1dc3822adb67a088c55c16b123f48852cc76157d169c4cd23c08bf65d1b41259/" --log-url https://api.privatebase.io
```
