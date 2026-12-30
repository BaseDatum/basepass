// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `38 pt` (`metrics::TITLEBAR_H`) window-drag strips and titlebar rows enforcing Contract §2.3
//! Window-Drag Rules:
//! - `.window_drag()` is applied ONLY to empty drag spacers and bare non-interactive titles.
//! - Leading macOS traffic-light clearance (`leading_inset`) never carries `.window_drag()`.
//! - Any trailing interactive cluster is explicitly wrapped in `.no_window_drag()`.

use basepass_theme::{Kit, metrics};
use rune::{El, el, row, text};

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
    let title_key = title.map(|_| format!("{key}/title"));
    let drag_key = format!("{key}/drag");
    let trailing_key = trailing.as_ref().map(|_| format!("{key}/trailing"));

    let mut bar = row()
        .key(key)
        .w_full()
        .h(metrics::TITLEBAR_H)
        .min_h(metrics::TITLEBAR_H)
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

    if let (Some(label), Some(tkey)) = (title, title_key) {
        bar = bar.child(
            text(label)
                .key(tkey)
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .truncate()
                .pl(12.0)
                .window_drag(),
        );
    }

    bar = bar.child(
        el().key(drag_key)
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
    }

    bar
}
