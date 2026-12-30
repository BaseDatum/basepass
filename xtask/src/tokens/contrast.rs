// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! WCAG 2.2 relative luminance & contrast ratio and APCA-W3 0.1.9 perceptual lightness contrast
//! (`Lc`) calculations and token audit rules.
//!
//! References:
//! - W3C WCAG 2.2 Relative Luminance (including WCAG 2.1/2.2 sRGB linearization threshold
//!   `0.04045`, SC 1.4.3 Contrast Minimum 4.5:1, SC 1.4.6 Contrast Enhanced 7.0:1, SC 1.4.11
//!   Non-text Contrast 3.0:1): <https://www.w3.org/TR/WCAG22/#dfn-relative-luminance>
//! - APCA-W3 0.1.9 (SA98G / 0.0.98G-4g constants, Andrew Somers / Myndex, WCAG 3.0 Working Draft):
//!   <https://github.com/Myndex/apca-w3>

use std::collections::BTreeMap;
use std::fmt;

use super::schema::{ResolvedTokens, Rgba};

/// WCAG 2.2 sRGB piecewise linearization threshold (IEC 61966-2-1 / WCAG 2.2).
const WCAG_SRGB_THRESHOLD: f64 = 0.04045;
const WCAG_SRGB_LINEAR_SCALE: f64 = 12.92;
const WCAG_SRGB_OFFSET: f64 = 0.055;
const WCAG_SRGB_SCALE: f64 = 1.055;
const WCAG_SRGB_EXPONENT: f64 = 2.4;

/// WCAG 2.2 Rec. 709 relative luminance weights.
const WCAG_R_COEFF: f64 = 0.2126;
const WCAG_G_COEFF: f64 = 0.7152;
const WCAG_B_COEFF: f64 = 0.0722;
const WCAG_FLARE_OFFSET: f64 = 0.05;

/// APCA-W3 0.1.9 (SA98G / 0.0.98G-4g) constants.
const APCA_MAIN_TRC: f64 = 2.4;
const APCA_S_RCO: f64 = 0.2126729;
const APCA_S_GCO: f64 = 0.7151522;
const APCA_S_BCO: f64 = 0.0721750;
const APCA_NORM_BG: f64 = 0.56;
const APCA_NORM_TXT: f64 = 0.57;
const APCA_REV_TXT: f64 = 0.62;
const APCA_REV_BG: f64 = 0.65;
const APCA_BLK_THRS: f64 = 0.022;
const APCA_BLK_CLMP: f64 = 1.414;
const APCA_SCALE_BOW: f64 = 1.14;
const APCA_SCALE_WOB: f64 = 1.14;
const APCA_LO_BOW_OFFSET: f64 = 0.027;
const APCA_LO_WOB_OFFSET: f64 = 0.027;
const APCA_DELTA_Y_MIN: f64 = 0.0005;
const APCA_LO_CLIP: f64 = 0.1;

/// WCAG 2.2 AA normal-text floor.
pub const WCAG_AA_TEXT: f64 = 4.5;
/// WCAG 2.2 AAA enhanced-text floor (enforced under Increased Contrast).
pub const WCAG_AAA_TEXT: f64 = 7.0;
/// WCAG 2.2 SC 1.4.11 non-text UI control border floor.
pub const WCAG_NON_TEXT: f64 = 3.0;

/// APCA-W3 0.1.9 `|Lc|` floors audited across BasePass surfaces.
pub const APCA_BODY_FLOOR: f64 = 75.0;
pub const APCA_SECONDARY_FLOOR: f64 = 60.0;
pub const APCA_UI_TEXT_FLOOR: f64 = 40.0;
pub const APCA_INCREASED_TEXT_FLOOR: f64 = 55.0;

/// Linearizes one 8-bit sRGB channel per WCAG 2.2.
#[must_use]
fn wcag_linearize(channel: u8) -> f64 {
    let c = f64::from(channel) / 255.0;
    if c <= WCAG_SRGB_THRESHOLD {
        c / WCAG_SRGB_LINEAR_SCALE
    } else {
        ((c + WCAG_SRGB_OFFSET) / WCAG_SRGB_SCALE).powf(WCAG_SRGB_EXPONENT)
    }
}

/// Computes WCAG 2.2 relative luminance `L` in `[0.0, 1.0]` for an opaque sRGB color.
#[must_use]
pub fn wcag_relative_luminance(color: Rgba) -> f64 {
    WCAG_R_COEFF * wcag_linearize(color.r)
        + WCAG_G_COEFF * wcag_linearize(color.g)
        + WCAG_B_COEFF * wcag_linearize(color.b)
}

/// Computes WCAG 2.2 contrast ratio `(L1 + 0.05) / (L2 + 0.05)` in `[1.0, 21.0]`.
/// Translucent foreground colors are first composited over `bg` in sRGB space.
#[must_use]
pub fn wcag_contrast_ratio(fg: Rgba, bg: Rgba) -> f64 {
    let fg = fg.composite_over(bg);
    let l_fg = wcag_relative_luminance(fg);
    let l_bg = wcag_relative_luminance(bg);
    let lighter = l_fg.max(l_bg);
    let darker = l_fg.min(l_bg);
    (lighter + WCAG_FLARE_OFFSET) / (darker + WCAG_FLARE_OFFSET)
}

/// Computes APCA-W3 0.1.9 estimated screen luminance `Y` using the simple power-2.4 TRC.
#[must_use]
pub fn apca_luminance(color: Rgba) -> f64 {
    let r = (f64::from(color.r) / 255.0).powf(APCA_MAIN_TRC);
    let g = (f64::from(color.g) / 255.0).powf(APCA_MAIN_TRC);
    let b = (f64::from(color.b) / 255.0).powf(APCA_MAIN_TRC);
    APCA_S_RCO * r + APCA_S_GCO * g + APCA_S_BCO * b
}

/// Computes APCA-W3 0.1.9 signed lightness contrast `Lc` (`[-108, +106]`).
///
/// Positive values indicate dark text on a light background (BoW); negative values indicate light
/// text on a dark background (WoB).
#[must_use]
pub fn apca_lc(text: Rgba, bg: Rgba) -> f64 {
    let text = text.composite_over(bg);
    let mut y_txt = apca_luminance(text);
    let mut y_bg = apca_luminance(bg);

    // Soft-clamp near-black luminance per APCA-W3 0.1.9.
    if y_txt < APCA_BLK_THRS {
        y_txt += (APCA_BLK_THRS - y_txt).powf(APCA_BLK_CLMP);
    }
    if y_bg < APCA_BLK_THRS {
        y_bg += (APCA_BLK_THRS - y_bg).powf(APCA_BLK_CLMP);
    }

    if (y_bg - y_txt).abs() < APCA_DELTA_Y_MIN {
        return 0.0;
    }

    if y_bg > y_txt {
        // Dark text on light background (BoW) -> positive Lc.
        let sapc = (y_bg.powf(APCA_NORM_BG) - y_txt.powf(APCA_NORM_TXT)) * APCA_SCALE_BOW;
        if sapc < APCA_LO_CLIP {
            0.0
        } else {
            (sapc - APCA_LO_BOW_OFFSET) * 100.0
        }
    } else {
        // Light text on dark background (WoB) -> negative Lc.
        let sapc = (y_bg.powf(APCA_REV_BG) - y_txt.powf(APCA_REV_TXT)) * APCA_SCALE_WOB;
        if sapc > -APCA_LO_CLIP {
            0.0
        } else {
            (sapc + APCA_LO_WOB_OFFSET) * 100.0
        }
    }
}

/// A single contrast failure detected during token auditing.
#[derive(Debug, Clone, PartialEq)]
pub struct ContrastViolation {
    pub mode: String,
    pub fg_token: String,
    pub bg_token: String,
    pub metric: &'static str,
    pub actual: f64,
    pub required: f64,
}

impl fmt::Display for ContrastViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} on {} failed {} ({:.2} < {:.2})",
            self.mode, self.fg_token, self.bg_token, self.metric, self.actual, self.required
        )
    }
}

/// Primary UI surfaces against which every text and control-border token is verified.
pub const SURFACES: &[&str] = &["bg", "surface", "surface-muted"];

/// Every semantic text, accent, status, and secret-syntax foreground token.
pub const TEXT_TOKENS: &[&str] = &[
    "text",
    "secondary",
    "text-muted",
    "primary",
    "primary-hover",
    "success",
    "warning",
    "danger",
    "info",
    "secret-alpha",
    "secret-digit",
    "secret-symbol",
    "totp-urgent",
];

/// Dedicated solid-fill button foreground/background pairs.
pub const BUTTON_PAIRS: &[(&str, &str)] = &[
    ("primary-fg", "primary"),
    ("primary-fg", "primary-hover"),
    ("danger-fg", "danger"),
];

/// Audits all four BasePass appearance modes against WCAG 2.2 AA/AAA/1.4.11 and APCA-W3 0.1.9.
#[must_use]
pub fn audit_tokens(tokens: &ResolvedTokens) -> Vec<ContrastViolation> {
    let mut violations = Vec::new();
    audit_mode("light", &tokens.light, false, false, &mut violations);
    audit_mode("dark", &tokens.dark, true, false, &mut violations);
    audit_mode(
        "light-contrast",
        &tokens.light_contrast,
        false,
        true,
        &mut violations,
    );
    audit_mode(
        "dark-contrast",
        &tokens.dark_contrast,
        true,
        true,
        &mut violations,
    );
    violations
}

fn audit_mode(
    mode: &str,
    map: &BTreeMap<String, Rgba>,
    dark: bool,
    increased: bool,
    violations: &mut Vec<ContrastViolation>,
) {
    let wcag_floor = if increased {
        WCAG_AAA_TEXT
    } else {
        WCAG_AA_TEXT
    };
    let apca_min_text = if increased {
        APCA_INCREASED_TEXT_FLOOR
    } else {
        APCA_UI_TEXT_FLOOR
    };

    for &fg_name in TEXT_TOKENS {
        let Some(&fg) = map.get(fg_name) else {
            continue;
        };
        for &bg_name in SURFACES {
            let Some(&bg) = map.get(bg_name) else {
                continue;
            };
            let cr = wcag_contrast_ratio(fg, bg);
            if cr < wcag_floor {
                violations.push(ContrastViolation {
                    mode: mode.to_owned(),
                    fg_token: fg_name.to_owned(),
                    bg_token: bg_name.to_owned(),
                    metric: if increased {
                        "WCAG 2.2 AAA"
                    } else {
                        "WCAG 2.2 AA"
                    },
                    actual: cr,
                    required: wcag_floor,
                });
            }

            let lc = apca_lc(fg, bg);
            let polarity_ok = if dark { lc < 0.0 } else { lc > 0.0 };
            if !polarity_ok {
                violations.push(ContrastViolation {
                    mode: mode.to_owned(),
                    fg_token: fg_name.to_owned(),
                    bg_token: bg_name.to_owned(),
                    metric: "APCA-W3 0.1.9 polarity",
                    actual: lc,
                    required: if dark { -1.0 } else { 1.0 },
                });
            }

            let required_lc = match fg_name {
                "text" | "secret-alpha" => APCA_BODY_FLOOR,
                "secondary" => APCA_SECONDARY_FLOOR,
                _ => apca_min_text,
            };
            if lc.abs() < required_lc {
                violations.push(ContrastViolation {
                    mode: mode.to_owned(),
                    fg_token: fg_name.to_owned(),
                    bg_token: bg_name.to_owned(),
                    metric: "APCA-W3 0.1.9 |Lc|",
                    actual: lc.abs(),
                    required: required_lc,
                });
            }
        }
    }

    for &(fg_name, bg_name) in BUTTON_PAIRS {
        if let (Some(&fg), Some(&bg)) = (map.get(fg_name), map.get(bg_name)) {
            let cr = wcag_contrast_ratio(fg, bg);
            if cr < wcag_floor {
                violations.push(ContrastViolation {
                    mode: mode.to_owned(),
                    fg_token: fg_name.to_owned(),
                    bg_token: bg_name.to_owned(),
                    metric: if increased {
                        "WCAG 2.2 AAA button"
                    } else {
                        "WCAG 2.2 AA button"
                    },
                    actual: cr,
                    required: wcag_floor,
                });
            }
        }
    }

    if let Some(&border_ctrl) = map.get("border-control") {
        for &bg_name in SURFACES {
            if let Some(&bg) = map.get(bg_name) {
                let cr = wcag_contrast_ratio(border_ctrl, bg);
                if cr < WCAG_NON_TEXT {
                    violations.push(ContrastViolation {
                        mode: mode.to_owned(),
                        fg_token: "border-control".to_owned(),
                        bg_token: bg_name.to_owned(),
                        metric: "WCAG 2.2 SC 1.4.11 control border",
                        actual: cr,
                        required: WCAG_NON_TEXT,
                    });
                }
            }
        }
    }
}
