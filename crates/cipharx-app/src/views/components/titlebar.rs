// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `38 pt` (`metrics::TITLEBAR_H`) window-drag strips and titlebar rows enforcing Contract §2.3
//! Window-Drag Rules:
//! - `.window_drag()` is applied ONLY to empty drag spacers and bare non-interactive titles.
//! - Leading macOS traffic-light clearance (`leading_inset`) never carries `.window_drag()`.
//! - Any trailing interactive cluster is explicitly wrapped in `.no_window_drag()`.

use cipharx_theme::{CipharxExt, Kit, metrics};
use rune::{Color, El, col, el, row, text};

/// Empty `38 pt` (`metrics::TITLEBAR_H`) window-drag strip.
/// Leading padding clears `leading_inset` (pass `cx.titlebar_inset()` for the leftmost pane
/// and `0.0` for inner/right panes). Only the empty strip itself carries `.window_drag()`.
#[must_use]
#[inline]
pub fn drag_strip(key: impl Into<String>, leading_inset: f32) -> El {
    drag_strip_inner(key.into(), leading_inset)
}

fn drag_strip_inner(key: String, leading_inset: f32) -> El {
    let inset_key = (leading_inset > 0.0).then(|| format!("{key}/inset"));
    let drag_key = format!("{key}/drag");

    let mut strip = row()
        .key(key)
        .w_full()
        .h(metrics::TITLEBAR_H)
        .min_h(metrics::TITLEBAR_H);

    if let Some(ikey) = inset_key {
        strip = strip.child(
            el().key(ikey)
                .w(leading_inset)
                .min_w(leading_inset)
                .h_full()
                .a11y_hidden(),
        );
    }

    strip.child(
        el().key(drag_key)
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .window_drag()
            .a11y_hidden(),
    )
}

/// `38 pt` titlebar row with optional leading inset, optional bare non-interactive title
/// (which carries `.window_drag()`), a growing empty `.window_drag()` spacer, and optional
/// trailing interactive controls wrapped in `.no_window_drag()`.
#[must_use]
#[inline]
pub fn titlebar_row(
    key: impl Into<String>,
    leading_inset: f32,
    title: Option<&str>,
    trailing: Option<El>,
    k: &Kit,
) -> El {
    titlebar_row_inner(key.into(), leading_inset, title, trailing, k)
}

fn titlebar_row_inner(
    key: String,
    leading_inset: f32,
    title: Option<&str>,
    trailing: Option<El>,
    k: &Kit,
) -> El {
    let inset_key = (leading_inset > 0.0).then(|| format!("{key}/inset"));
    let left_drag_key = format!("{key}/drag-left");
    let title_key = title.map(|_| format!("{key}/title"));
    let right_drag_key = format!("{key}/drag");
    let trailing_key = trailing.as_ref().map(|_| format!("{key}/trailing"));
    let balance_key = (trailing.is_none() && leading_inset > 0.0).then(|| format!("{key}/balance"));
    let bar_key = format!("{key}/bar");
    let divider_key = format!("{key}/divider");

    let border = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mut bar = row()
        .key(bar_key)
        .w_full()
        .h(metrics::TITLEBAR_H - 1.0)
        .min_h(metrics::TITLEBAR_H - 1.0)
        .items_center();

    if let Some(ikey) = inset_key {
        bar = bar.child(
            el().key(ikey)
                .w(leading_inset)
                .min_w(leading_inset)
                .h_full()
                .a11y_hidden(),
        );
    }

    bar = bar.child(
        el().key(left_drag_key)
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .window_drag()
            .a11y_hidden(),
    );

    if let (Some(label), Some(tkey)) = (title, title_key) {
        bar = bar.child(
            text(label)
                .key(tkey)
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .truncate()
                .min_w(0.0)
                .shrink()
                .px(8.0)
                .window_drag(),
        );
    }

    bar = bar.child(
        el().key(right_drag_key)
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .window_drag()
            .a11y_hidden(),
    );

    if let (Some(actions), Some(rkey)) = (trailing, trailing_key) {
        bar = bar.child(
            row()
                .key(rkey)
                .items_center()
                .gap(6.0)
                .pr(10.0)
                .no_window_drag()
                .child(actions),
        );
    } else if let Some(bkey) = balance_key {
        bar = bar.child(
            el().key(bkey)
                .w(leading_inset)
                .min_w(leading_inset)
                .h_full()
                .window_drag()
                .a11y_hidden(),
        );
    }

    col()
        .key(key)
        .w_full()
        .h(metrics::TITLEBAR_H)
        .min_h(metrics::TITLEBAR_H)
        .fill(k.c.layer_01)
        .child(bar)
        .child(
            el().key(divider_key)
                .w_full()
                .h(1.0)
                .fill(border)
                .a11y_hidden(),
        )
}

/// Non-interactive ambient Faience eclipse corona glow (`320x320` default on detail and lock
/// surfaces, `a11y_hidden`).
#[must_use]
pub fn ambient_glow(size: f32, ext: &CipharxExt) -> El {
    let radius = (size * 0.5).max(1.0);
    el().w(size)
        .h(size)
        .min_w(size)
        .min_h(size)
        .radius(radius)
        .radial_gradient(
            [0.5, 0.5],
            radius,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .a11y_hidden()
}
