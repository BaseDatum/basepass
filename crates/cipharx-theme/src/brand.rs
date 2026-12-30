// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical CiphArx P2 Diamond Ring brand marks, wordmark helpers, and OS app icon bytes.

use rune::{Color, El, Icon, Span, TextStyle, icon, rich, row};

use crate::{CipharxExt, Kit};

macro_rules! static_bytes {
    ($name:ident, $bytes:expr) => {
        static $name: [u8; $bytes.len()] = *$bytes;
    };
}

static_bytes!(
    APP_ICON_PNG_DATA,
    include_bytes!("../../../assets/brand/out/macos/AppIcon.iconset/icon_256x256.png")
);

/// Full-detail P2 Diamond Ring mark for dark surfaces (`>= 32 pt`).
pub static MARK_L_DARK: Icon = Icon::svg(
    "cipharx-mark-l-dark",
    include_str!("../../../assets/brand/src/mark-L-dark.svg"),
);

/// Full-detail P2 Diamond Ring mark for light surfaces (`>= 32 pt`).
pub static MARK_L_LIGHT: Icon = Icon::svg(
    "cipharx-mark-l-light",
    include_str!("../../../assets/brand/src/mark-L-light.svg"),
);

/// Simplified P2 Diamond Ring mark for small dark surfaces (`16..32 pt`).
pub static MARK_XS_DARK: Icon = Icon::svg(
    "cipharx-mark-xs-dark",
    include_str!("../../../assets/brand/src/mark-XS-dark.svg"),
);

/// Simplified P2 Diamond Ring mark for small light surfaces (`16..32 pt`).
pub static MARK_XS_LIGHT: Icon = Icon::svg(
    "cipharx-mark-xs-light",
    include_str!("../../../assets/brand/src/mark-XS-light.svg"),
);

/// Single-color monochrome P2 Diamond Ring mark (`fill="currentColor"`, full detail).
pub static MARK_L_MONO: Icon = Icon::svg(
    "cipharx-mark-l-mono",
    include_str!("../../../assets/brand/src/mark-L-mono.svg"),
);

/// Single-color monochrome P2 Diamond Ring mark (`fill="currentColor"`, small/tray).
pub static MARK_XS_MONO: Icon = Icon::svg(
    "cipharx-mark-xs-mono",
    include_str!("../../../assets/brand/src/mark-XS-mono.svg"),
);

/// Canonical 256x256 Dark Ink squircle PNG for `rune::set_app_icon_choice(AppIcon::Image(...))`.
pub const APP_ICON_PNG: &[u8] = &APP_ICON_PNG_DATA;

/// Render the full-detail P2 Diamond Ring mark (`>= 32 pt`), selecting dark/light palette.
#[must_use]
pub fn mark_l(dark: bool, size: f32) -> El {
    icon(if dark { &MARK_L_DARK } else { &MARK_L_LIGHT }, size)
}

/// Render the simplified P2 Diamond Ring mark (`16..32 pt`), selecting dark/light palette.
#[must_use]
pub fn mark_xs(dark: bool, size: f32) -> El {
    icon(if dark { &MARK_XS_DARK } else { &MARK_XS_LIGHT }, size)
}

/// Render the small monochrome P2 mark tinted with `color`.
#[must_use]
pub fn mark_mono(size: f32, color: Color) -> El {
    icon(&MARK_XS_MONO, size).color(color)
}

/// Render the full-detail monochrome P2 mark tinted with `color`.
#[must_use]
pub fn mark_mono_l(size: f32, color: Color) -> El {
    icon(&MARK_L_MONO, size).color(color)
}

/// Render the desktop `"CiphArx"` wordmark (`18/22`, Space Grotesk 700, `-0.36 pt` tracking)
/// with `"Ciph"` in primary strong ink and `"Arx"` in Faience accent ink.
#[must_use]
pub fn wordmark(k: &Kit, ext: &CipharxExt) -> El {
    wordmark_with_style(ext.wordmark, k.c.text_strong, k.c.text_accent)
}

/// Render the compact phone `"CiphArx"` wordmark (`15/19`, Space Grotesk 700, `-0.30 pt` tracking)
/// with `"Ciph"` in primary strong ink and `"Arx"` in Faience accent ink.
#[must_use]
pub fn wordmark_sm(k: &Kit, ext: &CipharxExt) -> El {
    wordmark_with_style(ext.wordmark_sm, k.c.text_strong, k.c.text_accent)
}

/// Render the two-tone `"CiphArx"` wordmark at a custom [`TextStyle`] (e.g. lock-screen hero).
#[must_use]
pub fn wordmark_styled(k: &Kit, style: TextStyle) -> El {
    wordmark_with_style(style, k.c.text_strong, k.c.text_accent)
}

/// Render a horizontal P2 mark + `"CiphArx"` lockup (e.g. desktop sidebar header or phone topbar).
#[must_use]
pub fn lockup(k: &Kit, ext: &CipharxExt, mark_size: f32, compact: bool, key: &str) -> El {
    let label = if compact {
        wordmark_sm(k, ext)
    } else {
        wordmark(k, ext)
    };
    let mut mark_key = String::with_capacity(key.len() + 5);
    mark_key.push_str(key);
    mark_key.push_str("/mark");
    let mut text_key = String::with_capacity(key.len() + 5);
    text_key.push_str(key);
    text_key.push_str("/text");

    row()
        .key(key)
        .items_center()
        .gap(if compact { 7.0 } else { 8.0 })
        .child(mark_xs(k.dark, mark_size).key(mark_key).a11y_hidden())
        .child(label.key(text_key))
}

#[inline]
fn wordmark_with_style(style: TextStyle, stem_color: Color, accent_color: Color) -> El {
    rich(
        "CiphArx",
        vec![
            Span::new(0, 4).color(stem_color),
            Span::new(4, 7).color(accent_color),
        ],
    )
    .font(style)
    .color(stem_color)
}
