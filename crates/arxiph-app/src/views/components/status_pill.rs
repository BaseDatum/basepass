// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Quiet semantic status pills (`11 pt` Inter 500, optional `11 pt` Lucide glyph) paired with
//! text/icon cues for WCAG 1.4.1 non-color differentiation and Increased Contrast borders.

use arxiph_theme::{ArxiphExt, Kit};
use rune::{Color, El, Icon, col, icon, row, text};

/// Icon size in base points inside [`status_pill`] (scaled via `k.text_size`).
const PILL_ICON_PT: f32 = 11.0;

/// Semantic tone for [`status_pill`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PillTone {
    /// Quiet neutral/muted pill (default for PQ badge on lock screen, metadata tags).
    Muted,
    /// Subtle Faience accent pill (TOTP / Passkey / Active sync).
    Accent,
    /// Success pill (Healthy / Verified / Online).
    Success,
    /// Warning pill (Reused / Weak / Expiring).
    Warning,
    /// Danger pill (Compromised / Revoked / Error).
    Danger,
}

/// Render a compact, restrained status pill with optional leading glyph and text label.
#[must_use]
#[inline]
pub fn status_pill(
    key: impl Into<String>,
    label: impl Into<String>,
    icon_glyph: Option<&'static Icon>,
    tone: PillTone,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    status_pill_inner(key.into(), label.into(), icon_glyph, tone, k, ext)
}

fn status_pill_inner(
    key: String,
    label: String,
    icon_glyph: Option<&'static Icon>,
    tone: PillTone,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let (fill, fg, icon_color, border) = pill_colors(tone, k, ext);
    let icon_key = icon_glyph.map(|_| format!("{key}/icon"));
    let label_key = format!("{key}/label");

    // A pill never grows past its container: in a narrow row the label truncates instead of
    // painting past the edge (Rune items do not shrink and text does not wrap by default).
    let mut pill = row()
        .key(key)
        .max_w_full()
        .min_w(0.0)
        .items_center()
        .gap(4.0)
        .px(7.0)
        .py(2.0)
        .radius(6.0)
        .fill(fill)
        .border(1.0, border);

    if let (Some(glyph), Some(ikey)) = (icon_glyph, icon_key) {
        pill = pill.child(
            icon(glyph, k.text_size(PILL_ICON_PT))
                .key(ikey)
                .color(icon_color)
                .a11y_hidden(),
        );
    }

    pill.child(
        text(label)
            .key(label_key)
            .font(k.ty.small_medium)
            .color(fg)
            .truncate()
            .min_w(0.0)
            .shrink(),
    )
}

/// Full-width semantic status banner for sentences (the pill's colours and glyph, but the text
/// wraps inside the banner at every width and Dynamic Type size).
#[must_use]
#[inline]
pub fn status_banner(
    key: impl Into<String>,
    message: impl Into<String>,
    icon_glyph: Option<&'static Icon>,
    tone: PillTone,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    status_banner_inner(key.into(), message.into(), icon_glyph, tone, k, ext)
}

fn status_banner_inner(
    key: String,
    message: String,
    icon_glyph: Option<&'static Icon>,
    tone: PillTone,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let (fill, fg, icon_color, border) = pill_colors(tone, k, ext);
    let icon_key = format!("{key}/icon");
    let label_key = format!("{key}/label");
    let mut banner = row()
        .key(key)
        .w_full()
        .min_w(0.0)
        .items_start()
        .gap(8.0)
        .px(10.0)
        .py(8.0)
        .radius(8.0)
        .fill(fill)
        .border(1.0, border);
    if let Some(glyph) = icon_glyph {
        let glyph_pt = k.text_size(PILL_ICON_PT + 2.0);
        banner = banner.child(
            icon(glyph, glyph_pt)
                .key(icon_key)
                .color(icon_color)
                .mt(2.0)
                .a11y_hidden(),
        );
    }
    // The text column takes the remaining width and may shrink below its run width, so the
    // label lays out at the banner's inner width and wraps.
    banner.child(
        col()
            .key(format!("{label_key}-col"))
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .child(
                text(message)
                    .key(label_key)
                    .font(k.ty.small_medium)
                    .color(fg)
                    .wrap()
                    .w_full(),
            ),
    )
}

fn pill_colors(tone: PillTone, k: &Kit, ext: &ArxiphExt) -> (Color, Color, Color, Color) {
    let ic = k.is_increased_contrast();
    match tone {
        PillTone::Muted => (
            k.c.layer_02,
            k.c.text_muted,
            k.c.icon_muted,
            if ic {
                k.c.border_strong
            } else {
                k.c.border_muted
            },
        ),
        PillTone::Accent => (
            ext.primary_soft,
            k.c.text_accent,
            k.c.icon_accent,
            if ic {
                k.c.text_accent
            } else {
                k.alpha(k.c.text_accent, 0.30)
            },
        ),
        PillTone::Success => (
            k.c.success.bg,
            k.c.success.fg,
            k.c.success.icon,
            if ic {
                k.c.success.border
            } else {
                k.alpha(k.c.success.border, 0.35)
            },
        ),
        PillTone::Warning => (
            k.c.warning.bg,
            k.c.warning.fg,
            k.c.warning.icon,
            if ic {
                k.c.warning.border
            } else {
                k.alpha(k.c.warning.border, 0.35)
            },
        ),
        PillTone::Danger => (
            k.c.danger.bg,
            k.c.danger.fg,
            k.c.danger.icon,
            if ic {
                k.c.danger.border
            } else {
                k.alpha(k.c.danger.border, 0.35)
            },
        ),
    }
}
