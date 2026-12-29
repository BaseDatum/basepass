// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical visual design tokens for BasePass.
//!
//! Defines the approved Faience turquoise, Dark Ink, Obsidian Ink, and Bone color
//! palettes for both dark and light modes (mirrored from
//! `design/ui-mock/basepass-ui-mock.html`), including semantic status colors and
//! character-class password syntax tints for letters, digits, and symbols.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Appearance polarity supported by BasePass surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Dark,
    Light,
}

/// Complete BasePass semantic color palette for a single theme mode.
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

/// Dark Ink (`#12100e`) + Bone (`#e8dcc8`) + Faience turquoise (`#44c4c0`) dark palette.
pub const DARK: Palette = Palette {
    background: "#12100e",
    surface: "#1a1612",
    muted: "#211c17",
    well: "#2a241d",
    text: "#e8dcc8",
    text_secondary: "#c4b59e",
    text_faint: "#9c8d77",
    border: "#332b24",
    border_control: "#7a6b5c",
    accent: "#44c4c0",
    accent_fg: "#12100e",
    accent_subtle: "#44c4c024",
    glow: "#44c4c026",
    success: "#5bc277",
    success_bg: "#5bc27724",
    warning: "#e5ab3c",
    warning_bg: "#e5ab3c24",
    danger: "#eb5e63",
    info: "#8fa8c2",
    secret_alpha: "#e8dcc8",
    secret_digit: "#44c4c0",
    secret_symbol: "#d684be",
};

/// Bone (`#e8dcc8`) + Obsidian Ink (`#1a1612`) + Faience turquoise (`#0b5d63`) light palette.
pub const LIGHT: Palette = Palette {
    background: "#e8dcc8",
    surface: "#f2eadb",
    muted: "#dfd2bc",
    well: "#d6c6ac",
    text: "#1a1612",
    text_secondary: "#544a3e",
    text_faint: "#635749",
    border: "#cbbba0",
    border_control: "#7d6e5a",
    accent: "#0b5d63",
    accent_fg: "#f2eadb",
    accent_subtle: "#0b5d631a",
    glow: "#0b5d6318",
    success: "#246334",
    success_bg: "#2463341c",
    warning: "#825106",
    warning_bg: "#8251061c",
    danger: "#a32428",
    info: "#435366",
    secret_alpha: "#1a1612",
    secret_digit: "#0b5d63",
    secret_symbol: "#783366",
};

/// Select the canonical palette for the requested [`ThemeMode`].
#[must_use]
pub const fn palette(mode: ThemeMode) -> &'static Palette {
    match mode {
        ThemeMode::Dark => &DARK,
        ThemeMode::Light => &LIGHT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_anchors_match_faience_spec() {
        assert_eq!(DARK.accent, "#44c4c0");
        assert_eq!(DARK.background, "#12100e");
        assert_eq!(DARK.text, "#e8dcc8");
        assert_eq!(LIGHT.accent, "#0b5d63");
        assert_eq!(LIGHT.background, "#e8dcc8");
        assert_eq!(LIGHT.text, "#1a1612");
    }
}
