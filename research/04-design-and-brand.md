# BasePass Visual Design, Brand Identity & Rune Theme System

> **Status:** Research & Design Proposal — Area 04 (Visual Design & Brand)  
> **Product:** BasePass — Showcase Password Manager on Private Base  
> **Target Platforms:** macOS, Windows, Linux, iOS, Android (plus Web/CLI touchpoints)  
> **GUI Framework:** `anomalyco/rune` (Rust GPU UI)  

---

## 1. Executive Summary & Family Brand Audit

### 1.1 BaseDatum Family Brand Grammar (Primary Source Audit)

Inspection of the live brand assets in `/Users/sky/Develop/skymoore/theuth/assets/brand/`, `/Users/sky/Develop/BaseDatum/privatebase/assets/brand/`, `/Users/sky/Develop/BaseDatum/privatebase/website/src/css/tokens.css`, `/Users/sky/Develop/BaseDatum/privatebase-platform/docs/contract-platform-web.md`, and `/Users/sky/Develop/skymoore/theuth-rune/rune-ui/` establishes the shared BaseDatum visual architecture:

1. **Parent Lab vs. Products:** BaseDatum (the parent lab) stays strictly achromatic (ink & bone / black & white). Every sibling product inherits the warm mineral ground and ink pair — **Bone** (`#e8dcc8`), **Ink / Soot** (`#1a1612`), and **Dark Ink** (`#12100e`) — and receives **one unique Egyptian mineral accent** rendered in a **deep-on-light / bright-on-dark** pair. Zero pure `#000000` or `#FFFFFF` surfaces appear in product UI (except where system overlays or strict high-contrast themes demand it).
2. **Shared Geometric Mark Family:**
   - **theuth ("Theta moon"):** A 92×92 (`viewBox="14 14 92 92"`) circular crescent ring built from two eccentric circles (`r = 42` outer minus `r = 37` inner shifted right by 4 units via `fill-rule="evenodd"`) in ink (`#1a1612` light / `#e8dcc8` dark), bisected by a horizontal reed-pen bar in carnelian (`#8f2f1f`). Its animated variant (`EclipseMark` / `ThetaGlyph`) slides a shadow disc across a full moon (`r = 37` across `r = 42`) and rests on the crescent.
   - **Private Base ("Horizon base"):** A 64×64 square mark combining a rising sun disc (`r = 14.5`, clipped at horizon `y = 37`) crowned by a concentric **corona ring** (`r = 19.5–22.5`, accent colour) resting atop three tapering rounded base bars (`w = 54, 36, 18`). Ships an **L** (`>= 64 px`) master, a pixel-snapped **XS** (`16–48 px`, 4-unit grid with two heavier base lines) master, and a single-colour `currentColor` **Mono** master. All SVGs are plain filled paths (no `<mask>`, `<clipPath>`, `<stroke>`, or `<text>`).
   - **Wordmark Lineage:** Private Base uses **Space Grotesk Bold** (`wght 700`, SIL OFL 1.1, `-0.02em` tracking, all-lowercase `privatebase` with `base` in the product accent); theuth uses an engraved uppercase serif wordmark (`THEUTH`) in ink/bone. Both outline wordmark paths so lockups carry zero runtime font dependencies.
3. **Typography Stack Across the Family:**
   - UI sans: **Inter** (variable `100..900`, SIL OFL 1.1; paired with native `"System Font"` / San Francisco in `theuth-rune` on macOS).
   - Display/Headings: **Space Grotesk** (Private Base) / **Newsreader** editorial serif (theuth).
   - Monospace: **JetBrains Mono** (Private Base) / `ui-monospace` (`SF Mono` on macOS).

### 1.2 Critical Family Palette Drift Finding (Action Required for Owner)

> **Audit Note (Tooling Constraint):** `knowledge_get`, `knowledge_search`, `svg_build`, and `svg_verify` were not enabled on the `theuth` MCP server in this session; all family findings below are grounded directly in the authoritative repository checkouts (`privatebase`, `privatebase-platform`, `theuth`, `theuth-rune`, and `rune`).

Comparing the owner's stated family allocation rule against the live repositories reveals an active colour collision that BasePass must avoid — and that the owner may want to reconcile in Private Base:

| Product | Owner Family Rule | Currently Deployed in Repo Assets | Status / Implication for BasePass |
| :--- | :--- | :--- | :--- |
| **theuth** | **Carnelian** `#8f2f1f` | Logo pen `#8f2f1f`; UI interactive accent actually uses Egyptian Blue `#1d5f82` / `#52a2cc`, while Carnelian `#8f2f1f` / `#d95038` is `--status-danger-fg` (`theuth/crates/desktop/ui/src/styles.css:43-50`). | Carnelian is taken (both as brand mark and danger). |
| **Private Base** | **Malachite** `#2f5d4a` / `#4a8a6e` | `privatebase/assets/brand/README.md`, `website/src/css/tokens.css`, and `privatebase-platform` Casdoor/Console currently ship **Carnelian** `#8f2f1f` / `#e06f5c` as `--pr`, with Malachite `#2f5d4a` / `#4a8a6e` in `--ok`! | **Drift flagged:** Private Base currently shares Carnelian with theuth. BasePass must stay clear of **both** Carnelian and Malachite. |
| **tun.zip** | **Lapis** `#3c5a86` / `#6f8fc0` | Matches `theuth` mineral token `--project-lapis` (`#3c5a86` / `#6f8fc0`). | Lapis (258° blue) is taken. |
| **BasePass** *(Proposed)* | **Faience Turquoise** *(tentative)* | New product | **Recommended:** Deep glazed **Faience** `#0b5d63` (light) / luminous **Faience** `#44c4c0` (dark) — 38° clear of Malachite and 55° clear of Lapis. |

### 1.3 Summary of Core Design Recommendations

- **Primary Brand Accent:** Commit to **Faience Turquoise** (`#0b5d63` light / `#44c4c0` dark) over Egyptian Gold/Ochre, because Gold collides fatally with password-manager warning states (weak/reused/expiring credentials) while Faience occupies the open 192°–203° OKLCH hue slot and evokes calm cryptographic clarity.
- **Aesthetic Direction ("Resend × theuth"):** Adopt **Resend's** obsidian-precision discipline (dark-first clarity, generous negative space, crisp 1 px hairline borders, subtle directional light catch along card top edges, tabular monospace data displays, and calm micro-motion) translated onto **theuth's** warm Egyptian dark-ink (`#12100e`) and bone (`#e8dcc8`) mineral ground — never cold pure `#000000` or generic neon cyber-teal.
- **Logo Direction:** Choose **Concept 1 — "Eclipse Keyhole" (`logo-concept-1-eclipse-keyhole.svg`)** as the primary mark: an off-centre crescent eclipse ring directly echoing theuth's theta-moon geometry, framing an accent Faience warded keyhole at its core. Ship dedicated **L** (64 px+) and pixel-snapped **XS** (16–48 px) masters.
- **Theme Engine (`anomalyco/rune`):** Author a dedicated `basepass-theme` crate matching `rune-theme-opencode` + `theuth-rune/rune-ui/src/theme.rs` (`rune::Theme` JSON + `rune_kit::Kit` + `KitTheme` with automatic `increased_contrast()` and `legible_text()` enforcement). Enable `rune` feature `woff2` to bundle **Space Grotesk**, **Inter Variable**, and **JetBrains Mono** deterministically across all five operating systems.

---

## 2. Accent Colour Decision: Faience Turquoise vs. Egyptian Gold

### 2.1 OKLCH Hue-Wheel Separation Across the BaseDatum Family

To guarantee instant product recognition in a dock, launcher, browser tab strip, or password autofill sheet — including for users with red-green colour vision deficiency (deuteranopia/protanopia) — every BaseDatum product accent must occupy a distinct perceptual hue sector in **OKLCH**:

| Product | Mineral | Light Hex | Light OKLCH `(L, C, H)` | Dark Hex | Dark OKLCH `(L, C, H)` | Angular Distance to Nearest Sibling |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **theuth** | Carnelian | `#8f2f1f` | `(0.446, 0.133, 31.9°)` | `#e06f5c` | `(0.670, 0.145, 31.1°)` | 133° (to Malachite) |
| **Private Base** | Malachite | `#2f5d4a` | `(0.439, 0.060, 165.0°)` | `#4a8a6e` | `(0.582, 0.080, 163.7°)` | 38° (to BasePass Faience) |
| **tun.zip** | Lapis | `#3c5a86` | `(0.465, 0.080, 257.8°)` | `#6f8fc0` | `(0.645, 0.082, 258.7°)` | 55° (to BasePass Faience) |
| **BasePass (Rec.)** | **Faience** | **`#0b5d63`** | **`(0.437, 0.071, 202.9°)`** | **`#44c4c0`** | **`(0.750, 0.110, 192.1°)`** | **38° from Malachite / 55° from Lapis** |
| *BasePass (Alt.)* | *Egyptian Gold* | *`#755007`* | *(0.460, 0.093, 76.9°)* | *`#dca83c`* | *(0.761, 0.135, 82.0°)* | *45° from Carnelian (but collides with Warning!)* |

### 2.2 Why Faience (`#0b5d63` / `#44c4c0`) Beats Egyptian Gold (`#755007` / `#dca83c`)

1. **Zero Collision with Security Status Semantics:** A password manager relies heavily on a four-level security grammar — *Strong/Safe* (green), *Weak/Reused/Expiring Send* (amber/gold), *Breached/Compromised/Delete* (red), and *Interactive Primary Action* (brand accent). Using **Egyptian Gold** (`77°–82°`) as the primary brand accent forces primary buttons ("Unlock Vault", "Autofill", "Create Send") into the exact hue family as "Weak Password" and "Link Expiring Soon" warnings. **Faience** (`192°–203°`) leaves green (`150°`), amber (`70°–80°`), and crimson (`21°–25°`) completely uncontested for security telemetry.
2. **Historical & Emotional Fit:** Ancient Egyptian faience — glazed sintered quartz coloured with copper minerals — was prized specifically for protective amulets, seals, and temple inlays ("*tjehnet*", meaning luminous/dazzling). For a zero-knowledge vault built on Private Base, glazed turquoise communicates *sealed, cool-headed precision* rather than alarm.
3. **Why NOT reuse `theuth`'s existing `--project-faience` (`#3d6b66` / `#5b8f8a`) verbatim:**
   - On Bone (`#e8dcc8`), `#3d6b66` measures **4.44:1** (fails WCAG 2.1 AA 4.5:1 for normal text) and drops to **4.03:1** on muted bone (`#dfd2bc`).
   - On Dark Ink (`#12100e`), `#5b8f8a` measures only **APCA Lc −37** and reads grey-green, visually too close to Malachite (`#4a8a6e`).
   - Shifting hue slightly toward pure copper-turquoise (`202.9°` light / `192.1°` dark) and calibrating luminance gives **`#0b5d63`** (**5.62:1** on Bone, **6.36:1** on Raised Card, **5.10:1** on Muted) and **`#44c4c0`** (**8.95:1** AAA on Dark Ink, **8.48:1** on Dark Card, **7.97:1** on Dark Muted) while staying unmistakably mineral rather than neon `#00FFFF`.
4. **When to Choose Egyptian Gold Instead:** If the owner decides BasePass should feel closer to a *private bank vault / brass lockbox* and accepts reassigning warning states to a burnt terracotta-orange (risking proximity to theuth's Carnelian), the audited Gold fallback pair is **Gold Deep `#755007`** (5.33:1 on Bone, 6.04:1 on Card, 4.84:1 on Muted) and **Gold Bright `#dca83c`** (8.78:1 on Dark Ink, 8.32:1 on Card). **Recommendation remains Faience.**

---

## 3. Complete Light & Dark Design Token System (WCAG 2.1 & APCA Verified)

All contrast ratios below are mathematically computed using WCAG 2.1 relative luminance (`CR`) and APCA 0.0.98G-4g (`Lc`) against the three primary surface tiers:
- **Light Surfaces:** Canvas `bg` `#e8dcc8` (Bone), Raised `surface` `#f2eadb` (Warm Parchment), Recessed `surface_muted` `#dfd2bc` (Limestone).
- **Dark Surfaces:** Canvas `bg` `#12100e` (Dark Ink), Raised `surface` `#1a1612` (Obsidian Ink), Recessed `surface_muted` `#211c17` (Basalt).

### 3.1 Master Semantic Token Table

| Token | Role | Light Hex | Light CR `(bg / surf / mut)` | Light APCA `Lc` (bg) | Dark Hex | Dark CR `(bg / surf / mut)` | Dark APCA `Lc` (bg) | Contrast Standard Met |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`bg`** | Window / app canvas | `#e8dcc8` | — | — | `#12100e` | — | — | Family base |
| **`surface`** | Cards, sidebar, sheets, popovers | `#f2eadb` | `1.13` vs bg | — | `#1a1612` | `1.06` vs bg | — | Elevated tier 1 |
| **`surface_muted`** | Input wells, segmented tracks, table headers | `#dfd2bc` | `1.10` vs bg | — | `#211c17` | `1.12` vs bg | — | Recessed tier |
| **`surface_well`** | Code/secret wells, active hover fill | `#d6c6ac` | `1.24` vs bg | — | `#2a241d` | `1.24` vs bg | — | Interactive tier |
| **`text`** | Primary ink, titles, secret values | `#1a1612` | **13.28 / 15.05 / 12.06** | `85` | `#e8dcc8` | **14.01 / 13.28 / 12.47** | `-86` | **AAA** all surfaces |
| **`secondary`** | Subtitles, metadata, URLs, usernames | `#544a3e` | **6.39 / 7.24 / 5.80** | `70` | `#c4b59e` | **9.45 / 8.95 / 8.41** | `-63` | **AA / AAA** all surfaces |
| **`text_muted`** | Placeholders, timestamps, faint hints | `#635749` | **5.18 / 5.88 / 4.71** | `65` | `#9c8d77` | **5.87 / 5.56 / 5.22** | `-42` | **AA** all surfaces |
| **`border`** | Structural hairline dividers (1 px) | `#cbbba0` | `1.39 / 1.57 / 1.26` | `16` | `#332b24` | `1.37 / 1.29 / 1.22` | — | Decorative hairline |
| **`border_control`** | Inputs, checkboxes, toggles, focusable boxes | `#7d6e5a` | **3.65 / 4.13 / 3.31** | `54` | `#7a6b5c` | **3.69 / 3.50 / 3.29** | `-26` | **WCAG 1.4.11** (≥ 3.0) |
| **`primary`** | **Faience** brand CTA, links, active ring, TOTP arc | `#0b5d63` | **5.62 / 6.36 / 5.10** | `66` | `#44c4c0` | **8.95 / 8.48 / 7.97** | `-61` | **AA (L) / AAA (D)** |
| **`primary_hover`** | Primary hover / pressed emphasis | `#08494e` | **7.48 / 8.47 / 6.79** | `73` | `#63d2ce` | **10.52 / 9.97 / 9.36** | `-69` | **AAA** all surfaces |
| **`primary_fg`** | Text/icon painted on `primary` button | `#f2eadb` | **6.36:1** on `#0b5d63` | `74` | `#12100e` | **8.95:1** on `#44c4c0` | `-61` | **AA+ (L) / AAA (D)** |
| **`primary_soft`** | Selected row wash, badge fill, Send pill bg | `#0b5d631a` | translucent (`10%`) | — | `#44c4c024` | translucent (`14%`) | — | Tinted wash |
| **`primary_glow`** | Subtle Resend-style eclipse aura (dark hero/lock) | `#0b5d6318` | translucent (`9%`) | — | `#44c4c026` | translucent (`15%`) | — | Atmospheric glow |
| **`success`** | **Nile Leaf** — strong password, verified sync, copied | `#246334` | **5.33 / 6.04 / 4.84** | `65` | `#5bc277` | **8.52 / 8.08 / 7.58** | `-58` | **AA (L) / AAA (D)** |
| **`success_bg`** | Success banner / badge fill | `#2463341c` | translucent (`11%`) | — | `#5bc27724` | translucent (`14%`) | — | Tinted wash |
| **`warning`** | **Saffron Ochre** — weak/reused password, expiring Send | `#825106` | **4.95 / 5.61 / 4.50** | `63` | `#e5ab3c` | **9.24 / 8.76 / 8.22** | `-62` | **AA (L) / AAA (D)** |
| **`warning_bg`** | Warning banner / badge fill | `#8251061c` | translucent (`11%`) | — | `#e5ab3c24` | translucent (`14%`) | — | Tinted wash |
| **`danger`** | **Oxblood Crimson** — breach alert, revoke, delete | `#a32428` | **5.46 / 6.19 / 4.96** | `64` | `#eb5e63` | **5.71 / 5.41 / 5.08** | `-41` | **AA** all surfaces |
| **`danger_fg`** | Text/icon painted on solid `danger` button | `#f2eadb` | **6.19:1** on `#a32428` | `72` | `#12100e` | **5.71:1** on `#eb5e63` | `-41` | **AA** |
| **`danger_bg`** | Danger banner / breach card fill | `#a324281c` | translucent (`11%`) | — | `#eb5e6326` | translucent (`15%`) | — | Tinted wash |
| **`info`** | **Porphyry Slate** — neutral security tips, audit meta | `#435366` | **5.81 / 6.58 / 5.28** | `68` | `#8fa8c2` | **7.73 / 7.32 / 6.88** | `-53` | **AA (L) / AAA (D)** |

### 3.2 Domain-Specific Password & Secret Syntax Tokens

Password managers require high-legibility character-class colouration so users manually typing a recovery key or password on another device never confuse `0`/`O`, `1`/`l`/`I`, or punctuation. All three tokens clear WCAG AA across every surface and preserve visual hierarchy even under colour-blindness (paired with slashed-zero monospace glyphs):

| Token | Character Class | Light Hex (CR on card) | Dark Hex (CR on card) | Pairing Rule |
| :--- | :--- | :--- | :--- | :--- |
| **`secret_alpha`** | Letters `A–Z`, `a–z` | `#1a1612` (`15.05:1`) | `#e8dcc8` (`13.28:1`) | Regular weight (`400`) in JetBrains Mono |
| **`secret_digit`** | Digits `0–9` | `#0b5d63` (`6.36:1`) | `#44c4c0` (`8.48:1`) | Medium weight (`500`) + OpenType `zero` (slashed zero) |
| **`secret_symbol`** | Symbols `!@#$%^&*` | `#783366` (`7.13:1`) | `#d684be` (`6.77:1`) | Medium weight (`500`), Egyptian Plum hue (`332°`) — never collides with status red/amber/green |
| **`totp_urgent`** | TOTP countdown `< 5 s` | `#a32428` (`6.19:1`) | `#eb5e63` (`5.41:1`) | Smooth colour transition from `primary` → `totp_urgent` |

### 3.3 Why Status Tokens Are Distinct from Sibling Product Accents

- **Success (`#246334` / `#5bc277`, OKLCH `H ≈ 150°`)** is a fresher leaf green, distinct from Private Base Malachite (`165°`) and 47° away from BasePass Faience (`197°`).
- **Warning (`#825106` / `#e5ab3c`, OKLCH `H ≈ 69°–80°`)** is a saturated saffron ochre, clearly distinct from Bone neutrals (`C ≤ 0.04`).
- **Danger (`#a32428` / `#eb5e63`, OKLCH `H ≈ 21°–25°`)** shifts cooler into oxblood crimson rather than theuth's brick terracotta Carnelian (`32°`).
- **Info (`#435366` / `#8fa8c2`, OKLCH `H ≈ 248°`, low chroma)** is a desaturated mineral slate, avoiding `tun.zip` Lapis (`#3c5a86` / `#6f8fc0`).
- **Differentiate Without Color (`Cx::differentiate_without_color()`):** Every status pill, password strength meter, and breach indicator MUST pair colour with a distinct icon glyph (shield-check, alert-triangle, octagon-alert, info) and text label so colour is never the sole carrier of meaning (WCAG 2.1 SC 1.4.1).

---

## 4. Resend.com Aesthetic Study & "Resend × theuth" Synthesis

### 4.1 Primary-Source Dissection of `resend.com`

Direct scraping and CSS inspection of [`https://resend.com`](https://resend.com) (four production Next.js CSS bundles totalling 1.11 MB and 612 KB of rendered HTML) confirms the exact architectural mechanics behind Resend's distinctive developer-product aesthetic:

1. **Dark-First Obsidian Polarity & Layered Neutrals:**
   - Canvas is pure black (`--background: #000`, `--bg-base: #000`), paired with a 12-step slightly cool charcoal/zinc ramp (`--gray-1: #141517` → `--gray-2: #191b1e` → `--gray-3: #212629` → `--gray-4: #293034` ... `--gray-11: #a1a4a5`, `--gray-12: #fdfdfded`) and translucent cool-white hairlines (`--gray-a3: #b0c7d925`, `--gray-a4: #caecff33`).
   - Elevated surfaces rarely rely on heavy drop shadows; instead they use **1 px directional hairline borders** and subtle top-edge light catches:
     ```css
     /* Observed inline on resend.com cards & dividers */
     background: linear-gradient(90deg, rgba(56,189,248,0) 0%, rgba(232,232,232,0.2) 33%, rgba(143,143,143,0.67) 64%, rgba(236,72,153,0) 98%);
     ```
     That single 1 px specular highlight across the top border of a card creates the unmistakable "machined glass/metal bezel catching overhead studio light" effect without noisy gradients inside the card body.
2. **Typography Pairing & Extreme Scale Discipline:**
   - Resend loads four custom web fonts: **Domaine Display** (400/500/700 editorial serif) for the hero `H1` (`4rem` mobile → `6rem` desktop, `tracking-[-0.01em]`, `leading-[100%]`), **ABC Favorit** (Book 400 / Medium 500) for display `H2` (`3rem` → `3.5rem`, `tracking-tighter`), **Inter Variable** (`100..900`) for all body and product UI copy, and **Commit Mono** (400 Regular / Italic) for code and API payloads.
   - Crucial insight: Headings stay at **Regular/Medium weight (`400–500`)** rather than chunky `800` bold, letting size contrast and tight negative tracking create authority.
3. **Layout, Rhythm & Spatial Restraint:**
   - Hero section fills `max-w-7xl` (`1280 px`) with generous breathing room (`md:h-screen md:max-h-[950px]`, `px-6`). Feature grids alternate between asymmetric 2-column bento cards and full-width interactive code/editor showcases separated by wide vertical voids (`96–160 px` on web).
   - Navigation is whisper-quiet: flat translucent backdrop, low-chroma links (`--gray-11`), and a single high-contrast primary pill CTA (`--bg-brand: #fff`, `--text-on-brand: #000` with luminous outer halo `--shadow-button: 0px 0px 4px #ffffff0f, 0px 1px 14px #ffffff1f, 0px 3px 32px #ffffff2e`).
4. **Atmospheric Radial & Conic Glows:**
   - Instead of flat solid boxes or saturated neon mesh blobs, Resend layers ultra-low-opacity radial/conic spotlight washes (`radial-gradient(rgba(200,200,200,0.1) 0%, transparent 80%)` and `radial-gradient(184% 113% at 46% 0%, #ffffff80 0%, #fff0 10%)`) behind focal hardware/3D objects and card headers so the eye locks onto the active surface.
5. **Code Blocks & Technical Chrome:**
   - Code windows sit inside rounded `12–16 px` containers (`border: 1px solid var(--gray-a3)`, `bg: #141517`), with a compact top tab strip (language icons + single-click Copy button), `text-sm` monospace (`14 px`), subtle line numbers, and a soft top highlight gradient rather than heavy syntax rainbow clutter.
6. **Calm, Purposeful Motion (`@keyframes` Audit):**
   - Resend's CSS defines crisp, short micro-interactions: `hero-text-slide-up-fade` (`translateY(16px)` → `0`), `open-scale-up-fade` (`scale(0.98) translateY(5px)` → `scale(1)`), `success-check` (`clip-path: inset(0 100% 0 0)` → `inset(0)` stroke reveal), `caret-blink`, `rejected-shake` (for invalid input/auth failure!), and `shine` (subtle border gleam). Nothing bounces erratically; motion confirms state.

### 4.2 How BasePass Synthesises "Resend × theuth"

Copying `resend.com` verbatim would break the BaseDatum family (pure `#000` cold zinc clashes with Bone & Dark Ink). Conversely, copying `theuth`'s document/chat register verbatim would make a password vault feel like a notebook instead of a precision cryptographic instrument. BasePass bridges both deliberately:

| Visual Dimension | Borrowed from Resend | Anchored in BaseDatum / theuth Flair | Concrete BasePass Realisation |
| :--- | :--- | :--- | :--- |
| **Canvas & Depth** | Dark-first precision, quiet low-contrast surface stepping, zero muddy drop shadows. | Warm mineral ground: **Dark Ink `#12100e`** & **Bone `#e8dcc8`** (never cold `#000000` or `#FFFFFF`). | Dark mode is the signature showcase aesthetic (`#12100e` canvas, `#1a1612` cards, `#211c17` wells); Light mode is a first-class sunlit bone parchment peer (`#e8dcc8` canvas, `#f2eadb` cards). |
| **Borders & Light Catch** | 1 px hairline card frames + subtle top-edge specular highlight line. | Warm bronze/basalt hairlines (`#332b24` dark / `#cbbba0` light) instead of cold blue-gray alpha. | Vault detail cards, Send link cards, and the Unlock Vault card use a `1 px` hairline plus a `20%` top-edge bone/faience specular rim (`El::border_linear_gradient` in Rune). |
| **Atmospheric Glow** | Soft top-centre radial spotlight behind hero / focal cards. | **Eclipse corona motif** — warm Faience aura (`#44c4c0` at `10–15%` alpha in dark mode, `6–9%` in light) echoing Private Base's `Hero.module.css` `.glow`. | Subtle radial corona glow behind the Eclipse lock mark on the Lock Screen, behind active Passkey/Biometric prompts, and on the BasePass landing page. Never behind scrolling vault tables. |
| **Typography** | Editorial display contrast + razor-sharp UI sans + tabular monospace for technical values. | Private Base's **Space Grotesk** (`wght 600–700`, `-0.025em`) for display/vault headings + **Inter Variable** for UI + **JetBrains Mono** (`zero`, `tnum`) for secrets/TOTPs/CLI. | Vault item titles and Lock Screen headline in Space Grotesk Medium/SemiBold (`500–600`, avoiding bloated heavy weights); all TOTP codes (`482 917`), SSH keys, recovery phrases, and CLI commands in tabular slashed-zero JetBrains Mono. |
| **Code / Secret Blocks** | Framed code-window aesthetic with top bar, language/type tabs, and one-click Copy button. | Mineral card chrome (`#1a1612` / `#f2eadb`) with Faience active tab underline (`2 px`). | Passwords, SSH keys, API tokens, TOTP URIs, and Private Base Send/Request links render inside Resend-style framed **Secret Wells** with character-class syntax colouring, reveal/mask toggle, copy-with-auto-clear countdown pill, and QR preview tab. |
| **Motion** | Short `scale(0.98) + fade` popover reveals, `rejected-shake` on wrong master password, `success-check` stroke draw on copy/unlock. | theuth's **Eclipse motion language** (sliding shadow disc across the crescent) powered by Rune's **120 Hz analytic springs** (`rune-motion`). | Vault lock/unlock plays a `320 ms` spring eclipse reveal; wrong master password triggers a crisp damped horizontal shake (`rejected-shake`); TOTP ring ticks smoothly via `Live<f32>` without rebuilding the view tree; all decorative motion snaps cleanly under `Cx::system_reduced_motion()`. |


## 5. Eclipse / Circular Logo Concepts (3 SVG Proposals)

### 5.1 Structural Continuity with the BaseDatum Mark Family

All three proposals adhere strictly to the geometry and production hygiene established by `theuth/assets/brand/` and `privatebase/assets/brand/README.md`:
- **Coordinate System:** Square `viewBox="0 0 64 64"`, centre `(32, 32)`, minimum `5–6 u` clear margin inside the box (matching Private Base's `mark.svg` box and `>= 1/6` clear-space rule).
- **Plain Filled Paths Only:** Every SVG consists of **2 plain `<path>` elements** using true geometric boolean cutouts (`fill-rule="evenodd"`). Zero `<mask>`, zero `<clipPath>`, zero `<stroke>`, zero `<text>`, zero external `href`s — guaranteeing deterministic rendering in browsers, `resvg`, Rune's static `rune::Icon` rasterizer, macOS Icon Composer, and Android `VectorDrawable`.
- **Dual Polarity:** Each master file under `/Users/sky/Develop/skymoore/basepass/research/` is authored in light polarity (**Ink `#1a1612`** + **Faience Deep `#0b5d63`**); dark polarity is an exact two-hex swap (**Bone `#e8dcc8`** + **Faience Bright `#44c4c0`**). Monochrome (`mark-mono.svg`) replaces both fills with `currentColor` (using `fill-opacity="0.55"` on the accent element in small 24 px UI glyphs, matching `theuth`'s `ThetaGlyph`).

### 5.2 The Three Drafted Concepts (Verified SVGs)

All three files were drafted in `/Users/sky/Develop/skymoore/basepass/research/`, structurally linted (`viewBox`, path count, zero masks/strokes/text, `< 650 B`), and visually raster-verified on both **Bone `#e8dcc8`** and **Dark Ink `#12100e`** at `128, 48, 24, 16 px`:

| Concept | File | Size / Paths | Visual DNA & Construction | Strengths & Best Fit | Trade-offs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Eclipse Keyhole** *(Recommended)* | [`logo-concept-1-eclipse-keyhole.svg`](logo-concept-1-eclipse-keyhole.svg) | `496 B` / 2 paths | **Direct sibling to `theuth`'s Theta-Moon:** Outer circle `(32, 32, r=26)` minus eccentric inner circle `(34.5, 32, r=20)` creates an organic lunar crescent ring (8.5 u thick left hinge tapering to 3.5 u right rim) in Ink/Bone; a bold Faience warded keyhole (`cx=33.8, r_head=6.0`, tapered blade to `y=44.2`) sits centered inside the eclipse cavity. | **Instant "BaseDatum + Password Vault" read** at every scale from 16 px favicon to 1024 px app icon. Unlocks naturally with the same sliding-shadow eclipse motion as `theuth`'s `EclipseMark`. Zero fine teeth to blur at 16 px. | Slightly asymmetrical interior cavity requires keeping `cx=33.8` optical centering intact during XS grid snapping. |
| **2. Corona Vault** *(Strong Runner-Up)* | [`logo-concept-2-corona-vault.svg`](logo-concept-2-corona-vault.svg) | `553 B` / 2 paths | **Direct sibling to Private Base's Horizon Base:** Concentric Faience corona ring (`r=22.2..26.0`) broken by a `56°` bottom gateway notch with semicircular caps, surrounding a solid Ink/Bone vault tumbler disc (`r=18.2`) with a true `evenodd` **negative-space keyhole cutout** punched straight through. | Maximum structural resonance with Private Base's concentric corona language. The physical safe-dial silhouette feels substantial on iOS/macOS squircles and adapts effortlessly to monochrome templates (macOS menu bar / Safari pinned tab). | At 16 px, the `4 u` gap between the `r=18.2` disc and `r=22.2` corona narrows to `1 px` — requires a dedicated XS master (`mark-xsmall.svg`) with thicker 4-unit pixel-snapped spacing. |
| **3. Eclipse Passkey** *(Theuth Twin)* | [`logo-concept-3-eclipse-key.svg`](logo-concept-3-eclipse-key.svg) | `644 B` / 2 paths | **Synthesises `theuth`'s horizontal reed-pen bisector with a passkey:** Eccentric crescent bow on the left (`cx=23.5, r=18.0` minus `cx=25.5, r=11.5`) pierced horizontally by a Faience key blade (`x=19..59, h=5.5`) with two geometric rounded bitting teeth cleanly separated from the ring (`x=45..49` and `x=51.5..55.5`). | Most literal *passkey* silhouette; placed next to `theuth` in a Dock or app switcher, the shared "crescent + horizontal accent bar" silhouette makes the family lineage unmistakable. | Asymmetric horizontal silhouette leaves slightly more vertical negative space in circular avatars/Android adaptive icons; bitting teeth must merge into a single thicker notch in a 16 px XS variant. |

### 5.3 Wordmark, Lockups, XS Variant & Export Pipeline

- **Wordmark:** All-lowercase **`basepass`** in **Space Grotesk Bold** (`wght 700`, SIL OFL 1.1, `-0.02em` letter-spacing, zero kerning) — matching Private Base's `privatebase` wordmark verbatim: **`base`** in Ink (`#1a1612` light / `#e8dcc8` dark) and **`pass`** in **Faience** (`#0b5d63` light / `#44c4c0` dark). Outlined to static `<path>` glyphs in `assets/brand/src/wordmark.svg` via a deterministic generator script modelled directly on `/Users/sky/Develop/BaseDatum/privatebase/scripts/render-privatebase-brand.py`.
- **Optical Size Masters (Mandatory):**
  - **L (`mark.svg`, `mark-dark.svg`):** 64 px and up.
  - **XS (`mark-xsmall.svg`, `mark-xsmall-dark.svg`):** 16–48 px on a strict 4-unit grid (`1 px = 4 u` at 16 px). For Concept 1, thicken the minimum right rim of the crescent from `3.5 u` to `4.0 u` (`1.0 px` at 16 px) and snap the keyhole head/base to whole 4-unit stops so favicons and menu-bar tray icons never alias.
  - **Mono (`mark-mono.svg`):** Single-colour `currentColor` template for macOS menu bar (`NSImage.isTemplate = true`), Safari pinned tabs, Linux symbolic tray icons, and Android 13+ monochrome themed launcher icons.
- **App Icon Grid:** Place the selected mark at `~62%` scale inside a **Dark Ink `#12100e`** squircle (dark default / macOS Big Sur–Tahoe `824×824` inside `1024×1024`) with a subtle `10%` top-edge Faience corona rim, plus a Light Bone `#e8dcc8` variant for macOS/iOS Light Appearance and a Tinted grayscale layer for iOS 18+ / macOS 26+ Liquid Glass Icon Composer (`.icon`).

---

## 6. Five-Platform Design & Parity Matrix (macOS, Windows, Linux, iOS, Android)

BasePass MUST deliver first-class visual craft across all five target operating systems using `anomalyco/rune` (inspected directly at `/Users/sky/Develop/misc/rune`). Below is the audited platform matrix, including **exact Rune engine capabilities and every platform gap/failure mode** discovered in Rune's source code.

### 6.1 Cross-Platform Design Capability & Gap Matrix

| Design Surface | macOS | Windows | Linux (Wayland / X11) | iOS | Android | Flagged Gaps / Mitigations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GPU Rendering & Colour** | Metal (`CAMetalLayer`, EDR/P3, sRGB blend default) | DirectX 12 (`rune-gpu`) | Vulkan (`rune-gpu`) + CPU fallback (`wayland`/`x11`) | Metal (`builtin_native_ios.metallib`) | Vulkan (`ANativeWindow` via `RuneView` JNI) | Linux Wayland/X11 software fallback lacks hardware blur; ensure cards stay legible with opaque `#1a1612`/`#f2eadb` fills + crisp `1 px` borders when blur is unavailable. |
| **Light / Dark Mode (`Cx::system_dark`)** | Live `NSAppearance` (`App::color_scheme`) | Live WinRT `UISettings` / registry + `WM_SETTINGCHANGE` | XDG Settings portal (`dbus`), fallback chain: GSettings (`libgio`) → GTK `settings.ini` → KDE `kdeglobals` | Live `UITraitCollection` dark/light | Live `Configuration.UI_MODE_NIGHT_MASK` bridged via `RuneView` | **Linux gap:** Minimal tiling WMs (Hyprland/Sway/i3) without `xdg-desktop-portal` or GTK/KDE configs return `None` → defaults to dark/light fallback. **Mitigation:** Always expose an explicit in-app `System / Dark / Light` theme override stored in user prefs (defaulting to Dark when `System` is indeterminate). |
| **System Accent (`Cx::accent`)** | `NSColor.controlAccentColor` + live watch | `UISettings` AccentDark1/Light2 + `ColorValuesChanged` | XDG portal `accent-color` (`dbus` feature) | UIKit `tintColor` | `android.R.attr.colorAccent` (Material You) | **Design rule:** BasePass MUST keep **Faience** as its brand accent rather than letting OS Material You / Windows accent override brand identity; optionally honour `Cx::accent()` only for native text-selection highlight or an opt-in "Follow System Accent" setting. |
| **Increased Contrast (`Cx::system_increased_contrast`)** | `NSWorkspace` Increase Contrast | Windows Contrast Themes (`SPI_GETHIGHCONTRAST`) | XDG portal `contrast` (`dbus`) | `UIAccessibilityDarkerSystemColorsEnabled` | `high_text_contrast_enabled` + API 34+ `UiModeManager.getContrast() >= 0.5` | **Supported on all 5!** Wire `Kit::increased_contrast().legible_text()` inside `KitTheme::new` so body text automatically lifts to `7.0:1` AAA and borders brighten by 33% on every OS. |
| **Reduced Motion (`Cx::system_reduced_motion`)** | `NSWorkspace` Reduce Motion | `SPI_GETCLIENTAREAANIMATION` | XDG/GTK `enable-animations` | `UIAccessibilityIsReduceMotionEnabled` | `ANIMATOR_DURATION_SCALE == 0` / API 33+ `!areAnimatorsEnabled()` | **Supported on all 5!** Gate eclipse unlock sweep, card reveals, and `rejected-shake` behind `cx.system_reduced_motion()` (snapping immediately to final state). |
| **Text Scaling (`Cx::system_text_scale`)** | Fixed `1.0` (macOS uses display scaling) | `UISettings.TextScaleFactor` (`1.0..=2.25`) | XDG/Xft/GSettings `text-scaling-factor` | Live iOS Dynamic Type (`UIFont` body pts / `UIContentSizeCategoryDidChangeNotification`) | Android `fontScale` pushed via `RuneView` | **Layout trap:** At `2.0×` text scale on iOS/Android/Windows, fixed-height `32 px` vault rows clip text! Use `min_h` + `Kit::with_text_scale(env.text_scale)` and vertical wrapping on narrow viewports. |
| **A11y Visual Flags (`a11y_visual.rs`)** | `system_screen_reader`, `button_shapes`, `differentiate_without_color`, `invert_colors` | `system_screen_reader` only (`SPI_GETSCREENREADER`) | `system_screen_reader` only (AT-SPI via `dbus`) | `bold_text`, `button_shapes`, `differentiate_without_color`, `invert_colors` (**`system_screen_reader` returns `false`!**) | **ALL return `false`** (`system_screen_reader`, `bold_text`, `button_shapes`, `differentiate_without_color`, `invert_colors`) | **CRITICAL 5-OS GAP (verified in `rune-el/src/runtime/cx/a11y_visual.rs:31-99`):** `Cx::system_screen_reader()` returns `false` on **iOS and Android**, and `differentiate_without_color()` is `false` on **Windows, Linux, and Android**. **Mitigation:** Never rely on `differentiate_without_color()` to *turn on* icons — ship icons + text labels beside status colours **unconditionally on all 5 OSes**; expose an in-app Accessibility panel for bold text / reduced motion / high contrast toggles. |
| **Window Chrome, Blur & Safe Areas** | Traffic lights (`Cx::chrome_insets().left`), `El::system_material` (NSVisualEffectView / Liquid Glass), full-screen menu inset | Caption buttons (`Cx::chrome_insets().right`), Mica / Acrylic backdrop | Wayland/X11 SSD vs CSD (`Cx::decoration_mode()`); **no system blur material** | `Cx::safe_area()` (`[top, right, bottom, left]` notch/Dynamic Island/home indicator), `Cx::keyboard_inset()` | Edge-to-edge `WindowInsets` → `Cx::safe_area()` + IME `Cx::keyboard_inset()` + predictive Back gesture | **Linux + Mobile chrome gap:** On Linux Wayland (`DecorationMode::Client`, e.g., GNOME/Mutter), BasePass must draw its own subtle close/min/max controls; on `DecorationMode::Server` (KDE/Sway), omit them! On iOS/Android, pad root top bar by `safe_area[0]` and bottom tab bar / sheet by `safe_area[2].max(keyboard_inset)`. |
| **App Icons & Runtime Icon Switching** | `.icns` + Apple Icon Composer `.icon` (`actool` supported in `rune-cli/src/bundle/macos.rs`); `AppIcon::Pair` live-switches Dock icon | `.ico` (16–256 px) + MSIX tile assets; **`AppIcon::Pair` ignores dark mode** (always shows `light`) | `.desktop` + hicolor PNG/SVG (`16..512`, `scalable`); **`AppIcon::Pair` ignores dark mode** | Xcode `AppIcon.appiconset` (1024 px light, dark, tinted); runtime alternate icons require `Info.plist` `CFBundleAlternateIcons` | Android Adaptive Icon XML (`ic_launcher_foreground.xml` 108 dp w/ 66 dp safe zone + `ic_launcher_background.xml` + `monochrome` layer for API 33+ themed icons) | **CRITICAL GAP (`rune-cli/src/bundle/mod.rs:221` & `rune-host/src/platform/app_icon.rs:87-94`):** (1) `rune bundle` ONLY builds desktop bundles (macOS/Windows/Linux) — iOS and Android icon packs must be generated by BasePass's brand script into Xcode/Gradle project trees. (2) Windows/Linux ignore `AppIcon::Pair` dark mode, so the **default `.ico` and Linux desktop icon MUST work on BOTH light and dark taskbars** (use Dark Ink `#12100e` rounded tile with Bone + Faience Bright mark — high contrast on both light Windows 11 and dark GNOME/KDE panels!). |
| **System Autofill & Passkey Extension UI** | Safari Web Extension + macOS `ASCredentialProviderViewController` (native AppKit/SwiftUI sheet — **NOT Rune**) | Browser Extension (WebExtensions HTML/CSS) + Windows Hello / WebAuthn plugin (WinUI/native) | Browser Extension (WebExtensions HTML/CSS) + `org.freedesktop.secrets` daemon (headless) | `ASCredentialProviderViewController` (iOS extension — **strict ~60 MB memory limit**, SwiftUI/UIKit — **NOT Rune**) | `AutofillService` + Jetpack `CredentialProviderService` (Android Activity/Compose — **NOT Rune**) | **CRITICAL ARCHITECTURE & DESIGN GAP:** Native OS autofill/passkey sheets on **iOS, macOS, and Android** plus **Browser Extensions** run out-of-process with tight memory budgets and OS-mandated frameworks (SwiftUI/UIKit, Jetpack Compose, HTML/CSS). **Mitigation:** Maintain a **single canonical JSON token file (`tokens/basepass.tokens.json`)** that code-generates: (1) Rust `basepass-theme` (`rune::Theme` + `rune_kit::Kit`), (2) CSS custom properties for Browser Extensions & Web Send/Request portal, (3) Swift `BasePassTokens.swift` for iOS/macOS Autofill Extension, and (4) Kotlin `BasePassTokens.kt` + XML for Android Autofill/Credential Provider! |

### 6.2 Responsive Layout Architecture (Desktop vs. Tablet vs. Phone)

BasePass uses `Cx::window_width()` and `Cx::touch_controls()` to drive **three cohesive viewport layouts** (matching Private Base's `D-03` mobile rules and `rune-kit-core`'s `TOUCH_TARGET_MIN = 44.0 pt`):

1. **Desktop Wide (`width >= 960 pt`, `!touch_controls` — macOS, Windows, Linux, iPad Landscape):**
   - **3-Pane Split Layout:**
     - *Left Vault Rail (`228 pt` fixed, `surface` `#1a1612` / `#f2eadb`):* Workspace switcher (All Items, Favourites, Logins, Passkeys, TOTP, Secure Notes, Sends, Requests, Watchtower/Audit), Folders/Tags, Vault Lock button at bottom.
     - *Middle Item List (`300–340 pt` resizable via `SplitView`, `bg` `#12100e` / `#e8dcc8`):* Global Cmd/Ctrl+K search bar at top, virtualised `El::virtual_rows` list (56 pt rows with favicon/monogram badge, title, username/URI, subtle TOTP/Passkey micro-chip).
     - *Right Inspector Detail (`grow(1.0)`, `bg` `#12100e` / `#e8dcc8` with `surface` Secret Wells):* Item header + Quick Actions (Copy Password, Copy TOTP, Launch URI, Create Send), Resend-style Secret Well cards, URI associations, file attachments, audit metadata.
2. **Compact Desktop / Tablet (`640 pt <= width < 960 pt` — Split-screen laptop, iPad Portrait, Foldables):**
   - **2-Pane Layout:** Collapsible drawer for Vault Rail + persistent Middle List + Inspector Detail (or slide-over detail sheet on `640–760 pt`).
3. **Mobile Phone (`width < 640 pt` or `touch_controls` — iOS & Android):**
   - **Navigation Stack + Bottom 4-Tab Bar (`56 pt` + `safe_area[2]`):**
     - Tabs: **Vault**, **Authenticator (TOTP)**, **Sends & Requests**, **Generator / Settings** (maximum 4 tabs, matching `privatebase-platform` D-03).
     - **Strict 44×44 pt Minimum Touch Targets:** Automatically enforced via `KitTheme::new` reading `env.touch_controls` (`Kit::with_touch_controls(true)`).
     - **Zero Hover-Only Actions:** Every copy/reveal/delete button is visible or exposed via an explicit `•••` overflow sheet / `SwipeRow` (never hidden behind `.hover(..)`).
     - **Biometric Unlock Sheet:** Full-bleed dark-ink lock canvas with subtle Faience eclipse corona glow, Face ID / Touch ID / Android BiometricPrompt trigger positioned in the bottom thumb zone (`safe_area[2] + 24 pt`), and graceful fallback to Passkey PRF or Master Password field riding cleanly above `Cx::keyboard_inset()`.
     - **App Store Compliance:** Any paid plan / Private Base quota upgrade screens on iOS/Android link out cleanly rather than embedding disallowed in-app billing flows (matching `privatebase-platform` D-03).

---

## 7. `DESIGN.md` Specification Mapped to an `anomalyco/rune` Theme

### 7.1 `DESIGN.md` Contract (Agent- & Human-Readable Summary)

```markdown
# BasePass DESIGN.md (v1.0 — Proposal)

## Visual Thesis
A warm-obsidian cryptographic instrument: Resend's precision hairlines, quiet
dark-first hierarchy, and framed technical surfaces anchored on BaseDatum's
Egyptian Dark Ink (#12100e), Bone (#e8dcc8), and glazed Faience Turquoise
(#0b5d63 light / #44c4c0 dark).

## Invariants (Never Violate)
1. Never use pure #000000 or #FFFFFF for surfaces or body copy.
2. Never use raw hex literals in UI widgets; every colour comes from `BasePassKit` / `Tok`.
3. Every text colour must clear >= 4.5:1 WCAG AA (7.0:1 under Increased Contrast)
   across `bg`, `surface`, and `surface_muted`; every interactive border >= 3.0:1.
4. Colour is never the sole status signal: pair strength/breach/sync states with icons + labels.
5. Passwords, recovery keys, TOTP codes, and Send URLs MUST render in JetBrains Mono
   with tabular numerals (`tnum`) and slashed zero (`zero`), using character-class tints.
6. Respect `Cx::system_reduced_motion()`, `Cx::system_increased_contrast()`,
   `Cx::system_text_scale()`, `Cx::safe_area()`, and `Cx::touch_controls()` on all 5 OSes.

## Typography Scale
- Display / Lock Screen Title: Space Grotesk Medium (500) 28 / 34, tracking -0.025em
- Section / Vault Item Title:  Space Grotesk SemiBold (600) 20 / 26, tracking -0.02em
- Card Heading:                Inter SemiBold (600) 15 / 22, tracking -0.01em
- UI Body / Control:           Inter Regular/Medium (400/500) 13.5 / 20
- Metadata / Subtitle:         Inter Regular (400) 12 / 16
- Caption / Badge:             Inter Medium (500) 11 / 14, tracking +0.02em
- Secret / Code / TOTP:        JetBrains Mono Regular/Medium (400/500) 13 / 20 (TOTP hero: 24 / 30, tracking +0.08em)

## Spacing, Radii & Elevation
- Base grid: 4 pt (`sp(n) = n * 4.0`). Standard card padding: 16 pt; dense row padding: 10 pt vertical, 12 pt horizontal.
- Radii: `xs = 4`, `sm = 6` (badges, kbd), `md = 8` (buttons, inputs), `lg = 12` (secret wells, cards), `xl = 16` (dialogs, unlock card), `full = 9999` (pills, TOTP ring).
- Elevation: Hairline `1 px` border + subtle top-edge specular rim (`El::border_linear_gradient`) on cards; soft ambient shadow only on floating popovers/modals (`0 12px 32px rgba(0,0,0,0.45)` dark / `rgba(26,22,18,0.14)` light) paired with `PopupBackdrop::frosted(12.0, 0.85)` so popovers never bleed raw underlying text.

## Motion Grammar (120 Hz Analytic Springs via `rune-motion`)
- `control` (toggles, switches, segment pills): `Spring { duration: 0.16, bounce: 0.0 }` (critically damped — zero playful wobble in a security app)
- `overlay` (popovers, command palette, copy toast): `Spring { duration: 0.18, bounce: 0.0 }` + `scale 0.98 → 1.0`
- `disclosure` (sidebar/folder expand, split view): `Spring { duration: 0.24, bounce: 0.0 }`
- `eclipse_unlock` (vault unlock reveal): `0.32 s` ease-out shadow sweep
- `auth_reject` (wrong master password): `0.28 s` damped ±6 pt horizontal oscillation (`rejected-shake`)
- Reduced motion: all non-essential springs snap (`Curve::Instant`).
```

### 7.2 Single-Source-of-Truth `tokens/basepass.tokens.json` (`rune::Theme` Compatible)

Because `rune_core::theme::Theme::from_json(src, dark)` natively parses `{ "name", "blend", "palette", "light", "dark", "numbers" }` (verified in `/Users/sky/Develop/misc/rune/crates/rune-core/src/theme.rs:1-40`), BasePass can make its **canonical cross-platform token JSON directly consumable by Rune** with zero runtime parsing glue — and feed the exact same JSON into a build script that generates CSS (`extension/` & `web/`), Swift (`ios/Autofill/`), and Kotlin (`android/Autofill/`):

```json
{
  "name": "BasePass",
  "blend": { "mode": "srgb", "over": "bg" },
  "palette": {
    "bone": "#e8dcc8",
    "parchment": "#f2eadb",
    "limestone": "#dfd2bc",
    "papyrus": "#d6c6ac",
    "ink": "#1a1612",
    "dark-ink": "#12100e",
    "basalt": "#211c17",
    "char": "#2a241d",
    "faience-deep": "#0b5d63",
    "faience-deep-hover": "#08494e",
    "faience-bright": "#44c4c0",
    "faience-bright-hover": "#63d2ce"
  },
  "light": {
    "bg": "bone",
    "surface": "parchment",
    "surface-muted": "limestone",
    "surface-well": "papyrus",
    "text": "ink",
    "secondary": "#544a3e",
    "text-muted": "#635749",
    "text-inverse": "parchment",
    "border": "#cbbba0",
    "border-control": "#7d6e5a",
    "primary": "faience-deep",
    "primary-hover": "faience-deep-hover",
    "primary-fg": "parchment",
    "primary-soft": "#0b5d631a",
    "primary-glow": "#0b5d6318",
    "success": "#246334",
    "success-bg": "#2463341c",
    "warning": "#825106",
    "warning-bg": "#8251061c",
    "danger": "#a32428",
    "danger-fg": "parchment",
    "danger-bg": "#a324281c",
    "info": "#435366",
    "info-bg": "#4353661c",
    "secret-alpha": "ink",
    "secret-digit": "faience-deep",
    "secret-symbol": "#783366",
    "rim-specular": "#f2eadb99",
    "scrim": "#1a161273"
  },
  "dark": {
    "bg": "dark-ink",
    "surface": "ink",
    "surface-muted": "basalt",
    "surface-well": "char",
    "text": "bone",
    "secondary": "#c4b59e",
    "text-muted": "#9c8d77",
    "text-inverse": "dark-ink",
    "border": "#332b24",
    "border-control": "#7a6b5c",
    "primary": "faience-bright",
    "primary-hover": "faience-bright-hover",
    "primary-fg": "dark-ink",
    "primary-soft": "#44c4c024",
    "primary-glow": "#44c4c026",
    "success": "#5bc277",
    "success-bg": "#5bc27724",
    "warning": "#e5ab3c",
    "warning-bg": "#e5ab3c24",
    "danger": "#eb5e63",
    "danger-fg": "dark-ink",
    "danger-bg": "#eb5e6326",
    "info": "#8fa8c2",
    "info-bg": "#8fa8c224",
    "secret-alpha": "bone",
    "secret-digit": "faience-bright",
    "secret-symbol": "#d684be",
    "rim-specular": "#e8dcc826",
    "scrim": "#000000a6"
  },
  "numbers": {
    "radius-xs": 4, "radius-sm": 6, "radius-md": 8, "radius-lg": 12, "radius-xl": 16,
    "sidebar-w": 228, "list-w": 320, "row-h": 56
  }
}
```

### 7.3 Mapping to `rune_kit::Kit` & `KitTheme` (`basepass-theme` Crate Blueprint)

Following `themes/opencode/src/lib.rs` and `theuth-rune/rune-ui/src/theme_kit.rs`, the dedicated `crates/basepass-theme` crate (`#![forbid(unsafe_code)]`) exposes:

1. **Bundled Fonts (Requires `rune` feature `woff2`!):**
   - Remember the critical trap documented in `theuth-rune/rune-ui/notes/theme.md:20-27`: Rune disables WOFF2 decoding by default, and passing a non-empty `AppSpec::fonts` suppresses Rune's embedded Inter fallback. Therefore `basepass-app/Cargo.toml` MUST enable `rune = { ..., features = ["woff2"] }` and bundle:
     - `InterVariable.woff2` (SIL OFL 1.1, ~130 KB latin + latin-ext)
     - `SpaceGrotesk-Variable.woff2` (SIL OFL 1.1, ~45 KB)
     - `JetBrainsMono-Variable.woff2` (SIL OFL 1.1, ~85 KB; supports OpenType `zero` & `tnum`)
   - Set `AppSpec::families = ("Inter", "JetBrains Mono")` (or `("System Font, Inter", "JetBrains Mono")` if opting into San Francisco on macOS/iOS — **recommendation:** use bundled **Inter** across all 5 OSes for pixel-identical cross-platform polish and deterministic headless `--snap` regression tests, while using **Space Grotesk** via `Family::Named("Space Grotesk")` for display headers).
2. **`KitTheme` Factory with Built-In Contrast & Touch-Target Enforcement:**
   ```rust
   use rune::{Family, Spring, TextStyle, Theme};
   use rune_kit::{Kit, KitEnv, KitTheme, Motion, Radius, StateColors};

   pub const THEME_JSON: &str = include_str!("../tokens/basepass.tokens.json");

   /// Extension struct attached via `Kit::with_ext(BasePassExt)` for domain-specific tokens
   /// not present on `rune_kit::Palette` (secret syntax, eclipse glow, top rim highlight).
   #[derive(Clone, Copy, Debug)]
   pub struct BasePassExt {
       pub secret_alpha: rune::Color,
       pub secret_digit: rune::Color,
       pub secret_symbol: rune::Color,
       pub primary_soft: rune::Color,
       pub primary_glow: rune::Color,
       pub rim_specular: rune::Color,
       pub display_h1: TextStyle,
       pub display_h2: TextStyle,
       pub totp_hero: TextStyle,
   }

   pub fn kit_theme() -> KitTheme {
       KitTheme::new(|env: &KitEnv| {
           let t = Theme::from_json(THEME_JSON, env.dark).expect("valid basepass.tokens.json");
           let mut k = Kit::neutral(env.dark);
           // Surfaces
           k.c.page = t.color("bg");
           k.c.bg_base = t.color("bg");
           k.c.bg_deep = t.color("surface-muted");
           k.c.layer_01 = t.color("surface");
           k.c.layer_02 = t.color("surface-muted");
           k.c.layer_03 = t.color("surface-well");
           k.c.layer_04 = t.color("surface");
           k.c.bg_accent = t.color("primary");
           k.c.bg_inverse = t.color("text");
           k.c.bg_contrast = t.color("primary");
           // Text & icons
           k.c.text_base = t.color("text");
           k.c.text_strong = t.color("text");
           k.c.text_muted = t.color("secondary");
           k.c.text_weak = t.color("secondary");
           k.c.text_faint = t.color("text-muted");
           k.c.text_inverse = t.color("text-inverse");
           k.c.text_contrast = t.color("primary-fg");
           k.c.text_accent = t.color("primary");
           k.c.icon_base = t.color("text");
           k.c.icon_muted = t.color("secondary");
           k.c.icon_faint = t.color("text-muted");
           k.c.icon_inverse = t.color("text-inverse");
           k.c.icon_contrast = t.color("primary-fg");
           k.c.icon_accent = t.color("primary");
           // Borders & overlays
           k.c.border_muted = t.color("border");
           k.c.border_base = t.color("border");
           k.c.border_strong = t.color("border-control");
           k.c.border_focus = t.color("primary");
           k.c.scrim = t.color("scrim");
           // Status roles (distinct from sibling product accents)
           k.c.success = StateColors {
               bg: t.color("success-bg"), fg: t.color("success"),
               border: t.color("success"), icon: t.color("success"),
           };
           k.c.warning = StateColors {
               bg: t.color("warning-bg"), fg: t.color("warning"),
               border: t.color("warning"), icon: t.color("warning"),
           };
           k.c.danger = StateColors {
               bg: t.color("danger-bg"), fg: t.color("danger"),
               border: t.color("danger"), icon: t.color("danger"),
           };
           k.c.info = StateColors {
               bg: t.color("info-bg"), fg: t.color("info"),
               border: t.color("info"), icon: t.color("info"),
           };
           // Radii & critically damped motion
           k.radius = Radius { xs: 4.0, sm: 6.0, md: 8.0, lg: 12.0, xl: 16.0 };
           k.motion = Motion {
               control: Spring { duration: 0.16, bounce: 0.0 },
               overlay: Spring { duration: 0.18, bounce: 0.0 },
               disclosure: Spring { duration: 0.24, bounce: 0.0 },
               hover: None,
               press: None,
           };
           // Attach domain tokens via KitExtensions
           let ext = BasePassExt {
               secret_alpha: t.color("secret-alpha"),
               secret_digit: t.color("secret-digit"),
               secret_symbol: t.color("secret-symbol"),
               primary_soft: t.color("primary-soft"),
               primary_glow: t.color("primary-glow"),
               rim_specular: t.color("rim-specular"),
               display_h1: TextStyle::new(28.0, 500.0).lh(34.0).tracking(-0.7).family(Family::Named("Space Grotesk")),
               display_h2: TextStyle::new(20.0, 600.0).lh(26.0).tracking(-0.4).family(Family::Named("Space Grotesk")),
               totp_hero: TextStyle::new(24.0, 500.0).lh(30.0).tracking(1.9).mono(),
           };
           let k = k.with_ext(ext);
           // Automatically enforce 7.0:1 AAA under OS Increased Contrast & verify AA floors
           let k = if env.increased_contrast { k.increased_contrast() } else { k };
           k.legible_text()
       })
   }
   ```
   *(Unit-test invariant: `assert!(kit.text_short_of_floor().is_empty())` for both `KitEnv::new(false)` and `KitEnv::new(true)` and both with `.increased_contrast(true)` — CI catches any accidental contrast regression immediately!)*

### 7.4 Recommended Libraries & Tooling (Do Not Reinvent the Wheel)

| Area | Crate / Tool | Version | Licence | Maintenance Status | Why Recommended |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **UI, Theme, Icons, Motion** | `rune`, `rune-kit`, `rune-headless` (`anomalyco/rune`) | Workspace pin (`dev` rev) | Upstream Rune licence | Active (daily commits) | Provides `Theme::from_json`, `Kit`/`KitTheme`, `Kit::legible_text()`, static SVG `rune::Icon` rasterizer, `woff2` font decoding, and 120 Hz analytic springs with zero extra UI crates. |
| **UI Icon Set** | **Lucide** (code-generated to `rune::Icon` via `gen_icons.py` pattern from `theuth-rune`) | `lucide-static` `0.5x` | ISC | Very active | Exact same 24×24 2 px-stroke icon language already used across `theuth` and Private Base Console; compiles to zero-overhead static `rune::Icon` entries in `basepass-theme`. |
| **Password Strength Meter UI** | **`zxcvbn`** ([crates.io/crates/zxcvbn](https://crates.io/crates/zxcvbn)) | `3.1.2` | MIT | Actively maintained | Industry-standard realistic entropy estimator (dictionary/pattern/keyboard-walk aware) driving the 4-tier strength bar (`danger` / `warning` / `primary` / `success`) with actionable human hints. |
| **QR Code Rendering (TOTP & Sends)** | **`fast_qr`** ([crates.io/crates/fast_qr](https://crates.io/crates/fast_qr)) | `0.15.0` | MIT | Actively maintained | Pure Rust, zero-alloc matrix generation; renders crisp bone/dark-ink QR codes with an optional centred Eclipse mark directly via Rune `Shape` quads (desktop/mobile) and SVG (web/CLI). |
| **CLI Terminal Theming** | **`owo-colors`** ([crates.io/crates/owo-colors](https://crates.io/crates/owo-colors)) | `4.4.2` | MIT | Actively maintained | Zero-allocation `NO_COLOR`-aware ANSI/24-bit RGB styling so the `basepass` CLI prints Faience headings, character-class coloured passwords, and semantic status badges matching the GUI. |
| **Brand Asset & Icon Pack Export** | **`resvg`** ([crates.io/crates/resvg](https://crates.io/crates/resvg)) *(build-tool / `xtask` only)* or `uv` + `resvg-py` (matching Private Base) | `0.51.0` | MIT OR Apache-2.0 | Actively maintained (Linebender/RazrFalcon) | Deterministic pure-Rust SVG-to-PNG rasterizer for generating `.ico`, `.icns`, iOS `AppIcon.appiconset`, Android adaptive PNGs, and OG social cards in CI without system `librsvg`/ImageMagick dependencies. |

---

## 8. Open Questions for the Owner & Proposed Implementation Work Packages

### 8.1 Open Questions Requiring Owner Decision

1. **Accent Colour Final Sign-Off (Faience vs. Gold) & Private Base Drift:** Approve **Faience Turquoise (`#0b5d63` light / `#44c4c0` dark)** for BasePass, and confirm whether Private Base's currently deployed Carnelian assets (`privatebase/assets/brand/README.md`, `tokens.css`) will eventually migrate back to Malachite (`#2f5d4a`/`#4a8a6e`) as stated in the family rule.
2. **Logo Concept Selection:** Pick one primary mark from the three verified SVGs to graduate into full L/XS/Mono/Wordmark/AppIcon masters:
   - **Concept 1 (`logo-concept-1-eclipse-keyhole.svg`)** — Recommended (eccentric crescent + Faience keyhole).
   - **Concept 2 (`logo-concept-2-corona-vault.svg`)** — Runner-up (open Faience corona + cutout keyhole disc).
   - **Concept 3 (`logo-concept-3-eclipse-key.svg`)** — Horizontal passkey echoing `theuth`'s reed pen.
3. **Typography Policy on macOS/iOS:** Should BasePass UI body copy use bundled **Inter Variable** uniformly across all 5 OSes (stronger Resend/brand consistency + identical headless `--snap` visual tests), or follow `theuth-rune`'s macOS/iOS preference for native **San Francisco (`System Font`)** with Inter as fallback on Windows/Linux/Android?
4. **Default First-Launch Theme Polarity:** Follow OS `System` appearance out of the box (with Dark Ink `#12100e` as the marketing/landing showcase and Linux unknown-DE fallback), or default the app to Dark Mode first (strictly mirroring Resend)?
5. **macOS 26 / iOS 18+ Liquid Glass Adoption:** Should the desktop sidebar/toolbar opt into Rune's `El::system_material` (macOS Liquid Glass / Windows Mica) or stay opaque warm mineral (`#1a1612` / `#f2eadb`) for maximum readability and parity with Linux/Android?

### 8.2 Proposed Implementation Work Packages (Area 04 — Visual Design & Brand)

| ID | Work Package | One-Line Scope | Dependencies |
| :--- | :--- | :--- | :--- |
| **WP-04.1** | **Brand Asset Pipeline & Multi-OS Icon Pack** | Promote chosen logo concept into deterministic generator (`scripts/render-basepass-brand.py` or `xtask` via `resvg`) emitting L/XS/Mono SVGs, `basepass` outlined wordmark lockups, `.icns`/`.icon`, `.ico`, Linux hicolor, iOS `AppIcon.appiconset` (light/dark/tinted), Android Adaptive Icon XML (`foreground`/`background`/`monochrome`), favicons, and OG cards. | Owner decision on Q1 & Q2 |
| **WP-04.2** | **Canonical Token Schema & Cross-Platform Codegen** | Author `tokens/basepass.tokens.json` and a generator producing Rust constants, CSS variables (Browser Extension + Web Send/Request UI), Swift tokens (iOS/macOS Autofill), and Kotlin/XML tokens (Android Autofill) with automated WCAG AA/AAA & APCA contrast assertions in CI. | Owner decision on Q1 |
| **WP-04.3** | **`basepass-theme` Rune Crate** | Implement `#![forbid(unsafe_code)]` `crates/basepass-theme` exposing `kit_theme()`, `BasePassExt`, bundled WOFF2 fonts (`Inter`, `Space Grotesk`, `JetBrains Mono` with `rune` `woff2` feature), Lucide `rune::Icon` subset, and `Kit::text_short_of_floor().is_empty()` unit tests across normal & increased contrast. | WP-04.2, workspace Rune pin |
| **WP-04.4** | **BasePass Component Gallery & Headless `--snap` Visual Suite** | Build a `--scene` gallery covering Lock Screen (Eclipse animation + glow), Secret Well (character-class colouring + copy countdown), TOTP Live Ring, Password Strength Meter (`zxcvbn`), QR Send Card (`fast_qr`), and 3-pane/2-pane/phone responsive layouts across Light, Dark, Increased Contrast, `2.0×` text scale, and Reduced Motion. | WP-04.1, WP-04.3 |
| **WP-04.5** | **Platform Chrome, Safe-Area & A11y Polish Pass** | Wire macOS/Windows `chrome_insets`, Linux SSD/CSD `decoration_mode` titlebar adaptation, iOS/Android `safe_area` + `keyboard_inset` padding, 44 pt touch-target verification (`touch_controls`), and in-app Theme/Contrast/Motion overrides to cover Linux/iOS/Android Rune platform gaps. | WP-04.4, Area 03 (Rune app shell) |
| **WP-04.6** | **CLI & Web Send/Request Portal Theming** | Apply `basepass.tokens.json` to the `basepass` CLI (`owo-colors` with `NO_COLOR` support and password syntax highlighting) and the browser-facing Private Base Send & Collaborative Request web views (Resend × theuth dark-first editorial landing + card styling). | WP-04.2, Area 01/03 (CLI & Send web views) |

