// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical JSON token loading and string-palette accessors backed exclusively by
//! `tokens/basepass.tokens.json` (zero raw hex literals in Rust source).

use std::sync::OnceLock;

use rune::rune_json::{self, Document, Node};
use rune::{Color, Theme, hex};
use serde::{Deserialize, Serialize};

/// Canonical BasePass Faience design tokens as Rune-compatible JSON.
pub const THEME_JSON: &str = include_str!("../../../tokens/basepass.tokens.json");

/// Appearance polarity supported by BasePass surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Dark,
    Light,
}

/// Complete BasePass semantic color palette for a single theme mode, borrowing directly from
/// [`THEME_JSON`] without duplicating hex literals in Rust source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Palette {
    pub background: &'static str,
    pub surface: &'static str,
    pub muted: &'static str,
    pub well: &'static str,
    pub text: &'static str,
    pub text_secondary: &'static str,
    pub text_faint: &'static str,
    pub border: &'static str,
    pub border_control: &'static str,
    pub accent: &'static str,
    pub accent_fg: &'static str,
    pub accent_subtle: &'static str,
    pub glow: &'static str,
    pub success: &'static str,
    pub success_bg: &'static str,
    pub warning: &'static str,
    pub warning_bg: &'static str,
    pub danger: &'static str,
    pub info: &'static str,
    pub secret_alpha: &'static str,
    pub secret_digit: &'static str,
    pub secret_symbol: &'static str,
}

/// Parses [`THEME_JSON`] via [`rune::Theme::from_json`] for the requested polarity.
pub fn try_theme(dark: bool) -> Result<Theme, String> {
    Theme::from_json(THEME_JSON, dark)
}

/// Returns a cached [`rune::Theme`] parsed from [`THEME_JSON`] for `dark` (`true`) or light (`false`).
#[must_use]
pub fn theme(dark: bool) -> &'static Theme {
    static LIGHT: OnceLock<Theme> = OnceLock::new();
    static DARK: OnceLock<Theme> = OnceLock::new();

    let slot = if dark { &DARK } else { &LIGHT };
    slot.get_or_init(|| match try_theme(dark) {
        Ok(parsed) => parsed,
        Err(_) => {
            // Unreachable for valid static THEME_JSON; build a minimal empty Theme fallback
            // without panicking so library code stays free of unwrap/expect.
            let minimal = if dark {
                "{\"name\":\"BasePass\",\"dark\":{}}"
            } else {
                "{\"name\":\"BasePass\",\"light\":{}}"
            };
            match Theme::from_json(minimal, dark) {
                Ok(t) => t,
                Err(_) => unreachable!("static minimal JSON is always valid"),
            }
        }
    })
}

fn parsed_doc() -> Option<&'static Document<'static>> {
    static DOC: OnceLock<Option<Document<'static>>> = OnceLock::new();
    DOC.get_or_init(|| rune_json::parse(THEME_JSON).ok())
        .as_ref()
}

fn resolve_section_hex(section: &str, token: &str) -> &'static str {
    let Some(doc) = parsed_doc() else {
        return "";
    };
    let root = doc.root();
    let Some(raw) = root
        .get(section)
        .and_then(|s| s.get(token))
        .and_then(Node::as_str)
    else {
        return "";
    };
    if raw.starts_with('#') {
        return raw;
    }
    root.get("palette")
        .and_then(|p| p.get(raw))
        .and_then(Node::as_str)
        .unwrap_or("")
}

/// Maps `(dark, increased_contrast)` to the canonical appearance section key in [`THEME_JSON`].
#[inline]
pub(crate) const fn section_name(dark: bool, increased_contrast: bool) -> &'static str {
    match (dark, increased_contrast) {
        (false, false) => "light",
        (true, false) => "dark",
        (false, true) => "light-contrast",
        (true, true) => "dark-contrast",
    }
}

/// Resolves an authored [`Color`] from a named section (`"light"`, `"dark"`, `"light-contrast"`,
/// `"dark-contrast"`) in [`THEME_JSON`], re-solved for the active blend mode when `blend_bg` is
/// supplied.
pub(crate) fn section_color(section: &str, token: &str, blend_bg: Option<Color>) -> Option<Color> {
    let c = hex(resolve_section_hex(section, token))?;
    Some(match blend_bg {
        Some(bg) => rune::theme::for_blend(c, bg),
        None => c,
    })
}

fn build_palette(section: &str) -> Palette {
    let get = |k: &str| resolve_section_hex(section, k);
    Palette {
        background: get("bg"),
        surface: get("surface"),
        muted: get("surface-muted"),
        well: get("surface-well"),
        text: get("text"),
        text_secondary: get("secondary"),
        text_faint: get("text-muted"),
        border: get("border"),
        border_control: get("border-control"),
        accent: get("primary"),
        accent_fg: get("primary-fg"),
        accent_subtle: get("primary-soft"),
        glow: get("primary-glow"),
        success: get("success"),
        success_bg: get("success-bg"),
        warning: get("warning"),
        warning_bg: get("warning-bg"),
        danger: get("danger"),
        info: get("info"),
        secret_alpha: get("secret-alpha"),
        secret_digit: get("secret-digit"),
        secret_symbol: get("secret-symbol"),
    }
}

/// Select the canonical string palette for the requested [`ThemeMode`], resolved directly from
/// [`THEME_JSON`].
#[must_use]
pub fn palette(mode: ThemeMode) -> &'static Palette {
    static LIGHT: OnceLock<Palette> = OnceLock::new();
    static DARK: OnceLock<Palette> = OnceLock::new();

    match mode {
        ThemeMode::Light => LIGHT.get_or_init(|| build_palette("light")),
        ThemeMode::Dark => DARK.get_or_init(|| build_palette("dark")),
    }
}
