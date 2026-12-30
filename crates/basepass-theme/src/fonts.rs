// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bundled SIL OFL 1.1 variable WOFF2 fonts and `rune::text::FontConfig` helpers.
//!
//! All three fonts are decoded natively by Rune's `woff2` feature (`rune-brotli`):
//! - **Inter Variable** (`fonts/InterVariable.woff2`, `fonts/Inter-OFL.txt`) for UI copy
//! - **Space Grotesk Variable** (`fonts/SpaceGrotesk-Variable.woff2`, `fonts/SpaceGrotesk-OFL.txt`)
//!   for display and vault headings
//! - **JetBrains Mono Variable** (`fonts/JetBrainsMono-Variable.woff2`,
//!   `fonts/JetBrainsMono-OFL.txt`) for secrets, recovery keys, TOTP codes, and CLI output

use rune::Family;
use rune::text::FontConfig;

macro_rules! static_bytes {
    ($name:ident, $bytes:expr) => {
        pub static $name: [u8; $bytes.len()] = *$bytes;
    };
}

static_bytes!(
    INTER_VARIABLE,
    include_bytes!("../fonts/InterVariable.woff2")
);
static_bytes!(
    SPACE_GROTESK_VARIABLE,
    include_bytes!("../fonts/SpaceGrotesk-Variable.woff2")
);
static_bytes!(
    JETBRAINS_MONO_VARIABLE,
    include_bytes!("../fonts/JetBrainsMono-Variable.woff2")
);

/// Bundled variable WOFF2 font slices for `AppSpec::fonts` and `FontConfig::fonts`.
pub const FONTS: &[&[u8]] = &[
    &INTER_VARIABLE,
    &SPACE_GROTESK_VARIABLE,
    &JETBRAINS_MONO_VARIABLE,
];

/// OpenType family list for the UI sans slot (`InterVariable.woff2` registers as `"Inter Variable"`).
pub const SANS_FAMILY: &str = "Inter Variable, Inter";

/// OpenType typographic family name for display headings (`SpaceGrotesk-Variable.woff2`).
pub const DISPLAY_FAMILY: &str = "Space Grotesk";

/// OpenType family name for secrets, TOTP codes, and technical chrome (`JetBrainsMono-Variable.woff2`).
pub const MONO_FAMILY: &str = "JetBrains Mono";

/// Recommended `AppSpec::families`: `(sans, mono)`.
pub const FAMILIES: (&str, &str) = (SANS_FAMILY, MONO_FAMILY);

/// Primary UI sans family slot (`Family::Sans`).
pub const SANS: Family = Family::Sans;

/// Display heading family (`Space Grotesk`).
pub const DISPLAY: Family = Family::Named(DISPLAY_FAMILY);

/// Monospace secret/code family slot (`Family::Mono`).
pub const MONO: Family = Family::Mono;

/// CSS OpenType feature string enabling slashed zeros (`zero`) and tabular figures (`tnum`) on
/// JetBrains Mono so passwords, recovery keys, and TOTP codes never confuse `0`/`O` or jitter width.
pub const SECRET_FEATURES: &str = "'zero' 1, 'tnum' 1";

/// Builds a [`FontConfig`] preloaded with BasePass's three bundled variable WOFF2 fonts and
/// JetBrains Mono's slashed-zero + tabular-figure OpenType defaults.
#[must_use]
pub fn font_config() -> FontConfig {
    FontConfig::new()
        .fonts(FONTS)
        .families(FAMILIES.0, FAMILIES.1)
        .family_features(MONO_FAMILY, SECRET_FEATURES)
}

/// Builds an isolated [`FontConfig`] with OS system-font discovery disabled so headless tests and
/// cross-OS renders resolve exclusively against the three bundled WOFF2 variable fonts.
#[must_use]
pub fn isolated_font_config() -> FontConfig {
    font_config().system_fonts(false)
}
