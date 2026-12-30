# Wave 10 Share Page Kit Asks (`W10-KIT-ASKS`)

Generic capability gaps identified while authoring CiphArx's declarative Send and Request pages in [`share-kit/`](file:///Users/sky/Develop/skymoore/cipharx-w10/share-kit/kit.json) strictly within Private Base's `share-page-kit` schema 1 (`docs/contracts/share-page-kit.md`).

All asks below preserve the security invariants (`K1`–`K6`: zero app JS/HTML/CSS, closed declarative catalogue, compile-time WCAG AA contrast, no remote fetches).

---

## 1. Inline Two-Tone / Accent Text Runs in `text` Nodes & `brand_header`

- **Need:** Many apps render a two-tone wordmark or highlighted keyword in headings (e.g., `"CiphArx"` with `"ArX"` in the brand accent colour).
- **Current limitation:** `text` nodes accept only a single string id with a single `style.color` (`kit.json` §4.3), and `brand_header` renders `app_name` as a flat single-colour string.
- **Workaround today:** Using plain single-colour `"CiphArx"` text in headings and relying on the `brand_header` PNG logo (`logo.png` / `logo-dark.png`) or an `image` node (`hero-lockup.png`).
- **Generic ask:** Add an optional declarative `runs` list on `text` nodes (e.g. `[{ "text": "id", "color"?: colour, "weight"?: weight }]`, plain text only, each run checked against the same 4.5:1 WCAG contrast rule).

## 2. Scheme-Aware (`light` / `dark`) Variants on `KitImage` Entries

- **Need:** Brand marks, wordmarks, and illustrations placed inside `kit.json` often need light-on-dark and dark-on-light artwork so they harmonize with both `prefers-color-scheme: light` and `prefers-color-scheme: dark`.
- **Current limitation:** `theme.json` supports separate `Logo` and `LogoDark` files for `brand_header`, but `kit.json`'s `images` map only allows a single `file` / `sha256` per named image (§4.2).
- **Workaround today:** Using dark-framed lockups (`hero-lockup.png`, `eclipse-mark.png`) that remain legible on both Bone Parchment and Dark Ink backgrounds.
- **Generic ask:** Allow `images.<name>` to accept optional `{ "file": "...", "dark_file"?: "..." }` (canonical `{ "sha256": "...", "dark_sha256"?: "..." }`), swapped by the renderer on `prefers-color-scheme` just like `Logo` / `LogoDark`.

## 3. `visible_in` Support on Layout Containers That Hold Only Decorative Leaves

- **Need:** Send pages and Request pages often want distinct decorative framing cards (e.g. a Send-specific preview callout or a Request-specific privacy checklist card) without rendering an empty padded/bordered container on the other page kind or state.
- **Current limitation:** Decision `D15` restricts `visible_in` to decorative leaves only, forbidding `visible_in` on `stack` and `grid`.
- **Workaround today:** Sharing one outer hero container across both `send` and `request` pages and putting `visible_in` on individual `text` leaves inside it, and placing the `ready`/`form` lockup `image` directly in `body` rather than inside a styled card.
- **Generic ask:** Permit `visible_in` on `stack` / `grid` containers **only when the container has zero functional descendants** (preserving `K2` / `D7` / `D15` so no functional component can ever be conditionally hidden).

## 4. Variable Font Weight Ranges & Higher Cap (or Subset Guidance) for UI Body Fonts

- **Need:** Modern variable UI sans fonts (such as `InterVariable.woff2` at 344 KiB) exceed the 160 KiB `VIEWER_MAX_KIT_FONT_BYTES` limit, and variable fonts carry multiple weights in a single file.
- **Current limitation:**
  1. `KitFont` is capped at 160 KiB per file (`§5.3`), blocking full variable body fonts like `InterVariable.woff2`.
  2. Each `fonts.<name>` entry accepts only a single integer `weight` (`100..=900` step 100) rather than a weight range (e.g. `"400 700"`), so using two weights from one variable WOFF2 requires either two declarations (which fails distinct-digest checks if referencing the same file!) or only using one weight.
- **Workaround today:** Shipping `SpaceGrotesk-Variable.woff2` (48.1 KiB, weight `700`) for display headings and `JetBrainsMono-Variable.woff2` (111.0 KiB, weight `600`) for uppercase eyebrows, while falling back to `font: "system"` for body copy.
- **Generic ask:** Support an optional `weight_range: [min, max]` (each `100..=900` step 100) on `KitFont` entries for variable WOFF2 fonts, and consider either raising `VIEWER_MAX_KIT_FONT_BYTES` to 256 KiB (still well inside the 1.5 MiB total release budget) or documenting recommended Latin subsetting in the CLI guide.

## 5. Decorative `badge` / `pill` Leaf Component & Finer `image` Sizing

- **Need:** Calm trust/feature chips (e.g. compact inline `"Post-quantum"`, `"Zero-knowledge"` tags) and refined inline brand marks (`24px`, `48px`, `140px`).
- **Current limitation:**
  1. `image.size` only has 5 discrete presets (`icon 32 | sm 96 | md 200 | lg 360 | full 100%`), with no `xs` (`20–24px`) or `inline` height-constrained horizontal lockup option.
  2. Compact badges require nested padded `stack` containers per pill.
- **Workaround today:** Using a two-column `grid` of `surface_alt` cards for security assurances and `size: "icon"` (32px) / `size: "md"` (200px) for images.
- **Generic ask:** Consider adding a decorative `pill` / `badge` leaf (text id + background/color contrast-checked) and `xs` (24px) image size in schema 2.
