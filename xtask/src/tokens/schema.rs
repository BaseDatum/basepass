// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical JSON token schema parser and validator for `tokens/basepass.tokens.json`.
//!
//! Zero raw hex color literals appear in this module; every color is parsed from the JSON source.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::Result;

/// 8-bit sRGB color with straight alpha.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    /// Creates an opaque 8-bit sRGB color.
    #[must_use]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self {
            r,
            g,
            b,
            a: u8::MAX,
        }
    }

    /// Creates an 8-bit sRGB color with explicit alpha.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Parses a `#rrggbb` or `#rrggbbaa` hex color string.
    pub fn parse_hex(input: &str) -> Result<Self> {
        let Some(hex) = input.strip_prefix('#') else {
            return Err(format!("color {input:?} must start with '#'").into());
        };
        let bytes = hex.as_bytes();
        if bytes.len() != 6 && bytes.len() != 8 {
            return Err(format!("color {input:?} must have 6 or 8 hex digits").into());
        }
        let r = parse_hex_byte(bytes[0], bytes[1], input)?;
        let g = parse_hex_byte(bytes[2], bytes[3], input)?;
        let b = parse_hex_byte(bytes[4], bytes[5], input)?;
        let a = if bytes.len() == 8 {
            parse_hex_byte(bytes[6], bytes[7], input)?
        } else {
            u8::MAX
        };
        Ok(Self { r, g, b, a })
    }

    /// Formats as lowercase `#rrggbb` (when opaque) or `#rrggbbaa` (when translucent).
    #[must_use]
    pub fn to_hex(self) -> String {
        if self.a == u8::MAX {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a)
        }
    }

    /// Packs channels as Android/Compose `0xAARRGGBB`.
    #[must_use]
    pub const fn to_argb_u32(self) -> u32 {
        ((self.a as u32) << 24) | ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Returns normalized sRGB channel floats in `[0.0, 1.0]`.
    #[must_use]
    pub fn to_srgb_f64(self) -> (f64, f64, f64, f64) {
        (
            f64::from(self.r) / 255.0,
            f64::from(self.g) / 255.0,
            f64::from(self.b) / 255.0,
            f64::from(self.a) / 255.0,
        )
    }

    /// Composites `self` over an opaque `bg` in sRGB space (matching CSS and Rune's default sRGB
    /// blend mode).
    #[must_use]
    pub fn composite_over(self, bg: Self) -> Self {
        if self.a == u8::MAX {
            return self;
        }
        let a = f64::from(self.a) / 255.0;
        let inv = 1.0 - a;
        let mix = |fg_c: u8, bg_c: u8| -> u8 {
            (f64::from(fg_c) * a + f64::from(bg_c) * inv)
                .round()
                .clamp(0.0, 255.0) as u8
        };
        Self {
            r: mix(self.r, bg.r),
            g: mix(self.g, bg.g),
            b: mix(self.b, bg.b),
            a: u8::MAX,
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_byte(hi: u8, lo: u8, full: &str) -> Result<u8> {
    let h = hex_nibble(hi).ok_or_else(|| format!("invalid hex digit in {full:?}"))?;
    let l = hex_nibble(lo).ok_or_else(|| format!("invalid hex digit in {full:?}"))?;
    Ok((h << 4) | l)
}

/// Blend metadata consumed by `rune::Theme::from_json`.
#[derive(Debug, Clone, Deserialize)]
pub struct BlendConfig {
    pub mode: String,
    pub over: String,
}

/// Raw deserialized structure of `tokens/basepass.tokens.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenDocument {
    pub name: String,
    pub blend: BlendConfig,
    pub palette: BTreeMap<String, String>,
    pub light: BTreeMap<String, String>,
    pub dark: BTreeMap<String, String>,
    #[serde(rename = "light-contrast")]
    pub light_contrast: BTreeMap<String, String>,
    #[serde(rename = "dark-contrast")]
    pub dark_contrast: BTreeMap<String, String>,
    pub numbers: BTreeMap<String, f64>,
}

/// Fully resolved semantic token tables for all four BasePass appearances plus numeric metrics.
#[derive(Debug, Clone)]
pub struct ResolvedTokens {
    pub name: String,
    pub blend_mode: String,
    pub blend_over: String,
    pub light: BTreeMap<String, Rgba>,
    pub dark: BTreeMap<String, Rgba>,
    pub light_contrast: BTreeMap<String, Rgba>,
    pub dark_contrast: BTreeMap<String, Rgba>,
    pub numbers: BTreeMap<String, f64>,
}

/// Forbidden sibling-product Carnelian RGB triples (theuth brand / danger).
/// BasePass uses Faience turquoise for brand and Oxblood crimson for danger.
const FORBIDDEN_CARNELIAN: [(u8, u8, u8); 3] = [(143, 47, 31), (224, 111, 92), (217, 80, 56)];

/// Required opaque surface and text tokens that must never use pure black or pure white.
const NO_PURE_BW_TOKENS: &[&str] = &[
    "bg",
    "surface",
    "surface-muted",
    "surface-well",
    "text",
    "secondary",
    "text-muted",
];

/// Required semantic token keys across every appearance mode.
pub const REQUIRED_SEMANTIC_TOKENS: &[&str] = &[
    "bg",
    "surface",
    "surface-muted",
    "surface-well",
    "text",
    "secondary",
    "text-muted",
    "text-inverse",
    "border",
    "border-control",
    "primary",
    "primary-hover",
    "primary-fg",
    "primary-soft",
    "primary-glow",
    "success",
    "success-bg",
    "warning",
    "warning-bg",
    "danger",
    "danger-fg",
    "danger-bg",
    "info",
    "info-bg",
    "secret-alpha",
    "secret-digit",
    "secret-symbol",
    "totp-urgent",
    "rim-specular",
    "scrim",
    "hover",
    "pressed",
];

impl TokenDocument {
    /// Parses `tokens/basepass.tokens.json`.
    pub fn parse(src: &str) -> Result<Self> {
        let doc: Self = serde_json::from_str(src)?;
        Ok(doc)
    }

    /// Resolves all palette references and enforces schema + brand invariants.
    pub fn resolve(&self) -> Result<ResolvedTokens> {
        if self.blend.mode != "srgb" {
            return Err(
                format!("expected blend.mode == \"srgb\", got {:?}", self.blend.mode).into(),
            );
        }

        let mut palette = BTreeMap::new();
        for (name, raw) in &self.palette {
            if name.to_ascii_lowercase().contains("carnelian") {
                return Err(format!("forbidden Carnelian palette token {name:?}").into());
            }
            let rgba = Rgba::parse_hex(raw).map_err(|e| format!("palette.{name}: {e}"))?;
            check_not_carnelian(&format!("palette.{name}"), rgba)?;
            palette.insert(name.as_str(), rgba);
        }

        let light = resolve_mode("light", &self.light, &palette)?;
        let dark = resolve_mode("dark", &self.dark, &palette)?;
        let light_contrast = resolve_mode("light-contrast", &self.light_contrast, &palette)?;
        let dark_contrast = resolve_mode("dark-contrast", &self.dark_contrast, &palette)?;

        let light_keys: BTreeSet<&String> = light.keys().collect();
        for (mode_name, map) in [
            ("dark", &dark),
            ("light-contrast", &light_contrast),
            ("dark-contrast", &dark_contrast),
        ] {
            let keys: BTreeSet<&String> = map.keys().collect();
            if keys != light_keys {
                return Err(
                    format!("mode {mode_name:?} token keys do not match \"light\" keys").into(),
                );
            }
        }

        for req in REQUIRED_SEMANTIC_TOKENS {
            if !light.contains_key(*req) {
                return Err(format!("missing required semantic token {req:?}").into());
            }
        }

        if !light.contains_key(&self.blend.over) {
            return Err(format!(
                "blend.over token {:?} does not exist in appearance maps",
                self.blend.over
            )
            .into());
        }

        for (k, &v) in &self.numbers {
            if !v.is_finite() || v < 0.0 {
                return Err(format!("numbers.{k} must be finite and non-negative, got {v}").into());
            }
        }

        Ok(ResolvedTokens {
            name: self.name.clone(),
            blend_mode: self.blend.mode.clone(),
            blend_over: self.blend.over.clone(),
            light,
            dark,
            light_contrast,
            dark_contrast,
            numbers: self.numbers.clone(),
        })
    }
}

fn resolve_mode(
    mode: &str,
    entries: &BTreeMap<String, String>,
    palette: &BTreeMap<&str, Rgba>,
) -> Result<BTreeMap<String, Rgba>> {
    let mut resolved = BTreeMap::new();
    for (token, raw) in entries {
        if token.to_ascii_lowercase().contains("carnelian") {
            return Err(format!("forbidden Carnelian semantic token {mode}.{token}").into());
        }
        let rgba = if raw.starts_with('#') {
            Rgba::parse_hex(raw).map_err(|e| format!("{mode}.{token}: {e}"))?
        } else {
            palette
                .get(raw.as_str())
                .copied()
                .ok_or_else(|| format!("{mode}.{token}: unknown palette reference {raw:?}"))?
        };
        check_not_carnelian(&format!("{mode}.{token}"), rgba)?;
        if NO_PURE_BW_TOKENS.contains(&token.as_str()) {
            let pure_black = rgba.r == 0 && rgba.g == 0 && rgba.b == 0;
            let pure_white = rgba.r == u8::MAX && rgba.g == u8::MAX && rgba.b == u8::MAX;
            if pure_black || pure_white {
                return Err(format!(
                    "{mode}.{token} violates BaseDatum mineral ground rule (pure black/white forbidden)"
                )
                .into());
            }
        }
        resolved.insert(token.clone(), rgba);
    }
    Ok(resolved)
}

fn check_not_carnelian(label: &str, rgba: Rgba) -> Result<()> {
    let rgb = (rgba.r, rgba.g, rgba.b);
    if FORBIDDEN_CARNELIAN.contains(&rgb) {
        return Err(format!(
            "{label} uses forbidden Carnelian color ({}, {}, {})",
            rgb.0, rgb.1, rgb.2
        )
        .into());
    }
    Ok(())
}
