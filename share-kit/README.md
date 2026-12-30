# CiphArx Share Page Kit (`share-kit/`)

Declarative branded viewer kit for CiphArx Send and Request links, conforming to the Private Base `share-page-kit` (schema 1) and `branded-link-viewer` contracts.

> **Security & Policy Note:** This directory intentionally contains **no JavaScript, no HTML, and no CSS**. All layout, colour, typography, and copy live in `theme.json` and `kit.json` (authoring form with `"file"` references hashed to `"sha256"` by `pb viewer publish --kit-dir`). Do not publish to production until the `share-page-kit` engine and platform branches are deployed.

## Contents & Asset Budget

| File | Role | Format | Size | Contract Cap |
| :--- | :--- | :--- | ---: | ---: |
| `theme.json` | `ThemeJson` | JSON | 2.2 KiB | 16 KiB |
| `kit.json` | `KitJson` | JSON (schema 1, authoring form) | 9.3 KiB | 64 KiB |
| `images/logo.png` | `Logo` | PNG | 3.1 KiB | 128 KiB |
| `images/logo-dark.png` | `LogoDark` | PNG | 3.1 KiB | 128 KiB |
| `images/favicon.png` | `Favicon` | PNG | 1.0 KiB | 16 KiB |
| `images/eclipse-mark.png` | `KitImage` | PNG | 5.7 KiB | 256 KiB |
| `images/hero-lockup.png` | `KitImage` | PNG | 23.4 KiB | 256 KiB |
| `fonts/SpaceGrotesk-Variable.woff2` | `KitFont` | WOFF2 (SIL OFL 1.1) | 48.1 KiB | 160 KiB |
| `fonts/JetBrainsMono-Variable.woff2` | `KitFont` | WOFF2 (SIL OFL 1.1) | 111.0 KiB | 160 KiB |
| **Total release** | `ViewerReleaseKind::Kit` | — | **~206.9 KiB** | **1,536 KiB (1.5 MiB)** |

Font licences: Space Grotesk (`crates/cipharx-theme/fonts/SpaceGrotesk-OFL.txt`) and JetBrains Mono (`crates/cipharx-theme/fonts/JetBrainsMono-OFL.txt`) are licensed under SIL OFL 1.1. `InterVariable.woff2` (344 KiB) exceeds the 160 KiB `KitFont` limit and is omitted; body text inherits the theme's `system` sans stack.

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
