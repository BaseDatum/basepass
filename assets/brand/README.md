# Arxiph brand assets

The mark is **P2 "diamond ring"**: the moment in a total eclipse when one bright bead breaks the corona.
A Faience ring (the corona) surrounds a Bone disc (the moon), and an Ink "diamond" cuts through both and holds a Faience bead.

Palette (from `design/ui-mock/basepass-ui-mock.html`, canonical tokens in `crates/arxiph-theme`):

| Token | Hex | Use |
|---|---|---|
| Dark Ink | `#12100e` | dark background, every icon tile |
| Faience | `#44c4c0` | accent on dark |
| Bone | `#e8dcc8` | foreground on dark, light background |
| Deep Faience | `#0b5d63` | accent on light |
| Obsidian Ink | `#1a1612` | foreground on light |
| Bone secondary | `#c4b59e` | tagline on dark |

Type: Space Grotesk Bold (wordmark, CSS `letter-spacing: -0.02em`; the vector masters set "Arx" in the accent colour and "iph" in the base colour, while the product UI shows plain "Arxiph") and Space Grotesk Medium (tagline). All text is outlined to paths; no font ships in this repository.

## Layout

```
assets/brand/
  src/   vector masters (source of truth, hand-editable, plain filled paths)
  out/   everything generated from src/ by `cargo xtask brand` (checked in)
```

### Masters (`src/`)

Each family exists as `-dark` (for Dark Ink grounds), `-light` (for Bone grounds) and `-mono` (`currentColor`, single colour; the gaps are cut-outs, so it works as a stencil, a template image or a monochrome layer).

| File | Use |
|---|---|
| `mark-L-*.svg` | the mark at 64 px and up; the owner-approved geometry, unchanged (ring r21.5/19.5, disc r16, diamond r7 at 46.5,17.5, bead r4.6) |
| `mark-XS-*.svg` | optical-size mark for 16-48 px: ring r24/20, disc r16, bead r4 at 48,16 (all on the 4-unit grid, so ring, ring gap and bead are whole pixels at 16 px); diamond r10, a little larger than a straight scale so the bead stays separated from the ring at 16 px |
| `wordmark-*.svg` | "Arxiph" wordmark vector master ("Arx" accent, "iph" base), 100 units/em, origin on the baseline |
| `lockup-horizontal-*.svg` | mark + wordmark; x-height is 46 % of the mark height and centred on it |
| `lockup-stacked-*.svg` | mark centred above the wordmark |
| `tagline-dark.svg` | "Passwords, sealed end to end." (used by the social card) |

Masters may only contain `svg`, `g`, `path`, `title` and `desc` elements with explicit `fill`s: no masks, clip paths, strokes, text, filters, images, styles or classes. `cargo xtask brand` and `--check` lint this.

Pick the master by rendered size of the mark, not of the canvas: below 48 px use `mark-XS`, otherwise `mark-L`. The generator applies that rule automatically.

### Outputs (`out/`)

| Path | Where it is used |
|---|---|
| `macos/AppIcon.icns`, `macos/AppIcon.iconset/` | macOS app bundle (`CFBundleIconFile`); 16, 16@2x, 32, 32@2x, 128, 128@2x, 256, 256@2x, 512, 512@2x. Dark Ink squircle body 824/1024 with a soft shadow, inside Apple's 100 px transparent margin |
| `windows/arxiph.ico` | Windows executable / installer icon: 16, 20, 24, 32, 40, 48, 64, 256; rounded Dark Ink tile so it reads on light and dark taskbars |
| `windows/Square150x150Logo.png`, `windows/Square44x44Logo.png` | MSIX `Package.appxmanifest` visual elements |
| `linux/hicolor/<N>x<N>/apps/arxiph.png` | `/usr/share/icons/hicolor/...` for 16, 22, 24, 32, 48, 64, 128, 256, 512 |
| `linux/hicolor/scalable/apps/arxiph.svg` | scalable app icon |
| `linux/hicolor/symbolic/apps/arxiph-symbolic.svg` | GNOME symbolic icon (single colour, recoloured by the shell) |
| `linux/arxiph.desktop` | desktop entry stub (`Icon=arxiph`, `Exec=arxiph %U`) |
| `ios/AppIcon.appiconset/` | Xcode asset catalog: single-size 1024 icons for the default, dark (transparent background, iOS 18+) and tinted (greyscale) appearances |
| `android/res/mipmap-anydpi-v26/ic_launcher{,_round}.xml` + `android/res/drawable/ic_launcher_{background,foreground,monochrome}.xml` | adaptive icon (API 26+) as VectorDrawables; monochrome layer for themed icons (API 33+). Copy `android/res/` into the app module's `src/main/res/` |
| `android/res/mipmap-{m,h,xh,xxh,xxxh}dpi/ic_launcher{,_round}.png` | legacy launcher icons (48-192 px) |
| `android/play-store-512.png` | Google Play listing icon (full bleed; Play applies its own mask) |
| `web/favicon.ico` | 16/32/48 favicon for legacy browsers |
| `web/favicon.svg` | vector favicon; switches between the light and dark master with `prefers-color-scheme` |
| `web/apple-touch-icon.png` | 180 px, opaque, for iOS home-screen bookmarks |
| `web/icon-192.png`, `web/icon-512.png`, `web/icon-maskable-512.png`, `web/site.webmanifest` | PWA manifest icons (maskable keeps the mark inside the 80 % safe zone) |
| `extension/icon-{16,32,48,128}.png` | browser extension `manifest.json` `icons` / `action.default_icon`; 128 follows the Chrome Web Store 96 + 16 px padding rule |
| `social/og-image.png` | 1200x630 Open Graph / Twitter card: lockup + tagline on Dark Ink |
| `contact-sheet.png` | QA only: the mark at 16-1024 on Bone and Dark Ink (with nearest-neighbour zooms of 16/24/32), every lockup, and every platform icon read back from disk on Windows light (`#f3f3f3`) and dark (`#202020`) taskbar greys |

## Regenerating

```sh
cargo xtask brand            # lint src/, rebuild out/ from scratch, then run the checks
cargo xtask brand --check    # lint src/ and verify every output exists, decodes and has the right pixel sizes; flags stale files
```

Output is deterministic (pure-Rust rendering via resvg 0.51.0, no system fonts), so a clean tree after `cargo xtask brand` means the committed assets match the masters.

The masters are generated too, from the parametric geometry in `xtask/src/brand/geom.rs` and Space Grotesk. To change the mark proportions or the wordmark, edit `geom.rs` / `masters.rs` and rebuild them with the font files (Space Grotesk is OFL; fetch it, do not commit it):

```sh
curl -sSLfo /tmp/sg-700.ttf https://cdn.jsdelivr.net/fontsource/fonts/space-grotesk@latest/latin-700-normal.ttf
curl -sSLfo /tmp/sg-500.ttf https://cdn.jsdelivr.net/fontsource/fonts/space-grotesk@latest/latin-500-normal.ttf
cargo xtask brand masters --font-bold /tmp/sg-700.ttf --font-medium /tmp/sg-500.ttf
cargo xtask brand
```

## Not generated

- macOS 26 / iOS 26 Icon Composer `.icon` bundles (layered Liquid Glass icons): no stable open format to write; create one in Icon Composer from `mark-L-*.svg` when needed.
- Windows MSIX scale variants (`.scale-100` ... `.scale-400`) and unplated taskbar targets: only the two base PNGs are produced.
