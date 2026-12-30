# CiphArx Share Page Kit (`share-kit/`)

Declarative branded viewer kit for CiphArx Send and Request links, conforming to the Private Base `share-page-kit` (schema 1) and `branded-link-viewer` contracts.

> **Security & Policy Note:** This directory intentionally contains **no JavaScript, no HTML, and no CSS**. All layout, colour, typography, and copy live in `theme.json` and `kit.json` (authoring form with `"file"` references hashed to `"sha256"` by `pb viewer publish --kit-dir`). Do not publish to production until the `share-page-kit` engine and platform branches are deployed.

## Contents & Asset Budget

| File | Role | Format | Size | Contract Cap |
| :--- | :--- | :--- | ---: | ---: |
| `theme.json` | `ThemeJson` | JSON | 2.2 KiB (2,285 B) | 32 KiB |
| `kit.json` | `KitJson` | JSON (schema 1, authoring form) | 8.9 KiB (9,148 B) | 64 KiB |
| `images/logo.png` | `Logo` | PNG (320×68 light-surface horizontal lockup) | 8.8 KiB (8,984 B) | 128 KiB |
| `images/logo-dark.png` | `LogoDark` | PNG (320×68 dark-surface horizontal lockup) | 8.8 KiB (8,971 B) | 128 KiB |
| `images/favicon.png` | `Favicon` | PNG (32×32) | 1.0 KiB (1,026 B) | 16 KiB |
| `images/eclipse-mark.png` | `KitImage` | PNG (192×192) | 5.7 KiB (5,831 B) | 256 KiB |
| `images/hero-lockup.png` | `KitImage` | PNG (1200×630) | 23.4 KiB (23,930 B) | 256 KiB |
| **Total release** | `ViewerReleaseKind::Kit` | — | **~58.8 KiB (60,175 B)** | **1,536 KiB (1.5 MiB)** |

Typography policy: the kit ships **zero kit fonts** and renders strictly with system fonts (`theme.json` `"font": "system"`), staying immune to strict `font-src 'none'` CSP policies and avoiding external/bundled font dependencies. All palette and image names satisfy `^[a-z][a-z0-9_-]{0,31}$` without containing `"url"`, and every child node is strictly nested inside a `stack` or `grid`.

## Planned CLI Commands (Do Not Run Against Production Yet)

Once the `pb` CLI includes `--kit-dir` support (`share-page-kit` Lane 5):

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
  --key "$CIPHARX_VIEWER_SIGNING_KEY" \
  --dry-run
```

### 3. Publish signed kit release (staging/production when ready)

```bash
pb viewer publish \
  --theme share-kit/theme.json \
  --logo share-kit/images/logo.png \
  --logo-dark share-kit/images/logo-dark.png \
  --favicon share-kit/images/favicon.png \
  --kit-dir share-kit \
  --key "$CIPHARX_VIEWER_SIGNING_KEY" \
  --app-id "$CIPHARX_PB_APP_ID"
```

### 4. Verify live served release & CSP headers

```bash
pb viewer verify "https://privatebase.io/s/b/${CIPHARX_PB_APP_ID}/${CIPHARX_VIEWER_KEY_ID}/"
```
