// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform GPU graphical application for BasePass built on `anomalyco/rune`.
//!
//! Renders the responsive desktop, tablet, and mobile vault workspace using the Faience
//! turquoise, Dark Ink, and Bone design tokens from `basepass-theme`, keeping all
//! cryptographic and Private Base storage I/O off the UI thread.

#![forbid(unsafe_code)]

use basepass_theme::{ThemeMode, palette};
use rune::tok::{self, type_};
use rune::{AppSpec, Cx, El, col, text};

#[derive(Default)]
struct AppState {
    dark: bool,
}

fn view(state: &AppState, _cx: &mut Cx<AppState>) -> El {
    let mode = if state.dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    };
    let tokens = palette(mode);
    let t = tok::theme(state.dark);

    col()
        .w_full()
        .h_full()
        .center()
        .gap(12.0)
        .fill(t.bg)
        .child(text("BasePass").font(type_::TITLE).color(t.text))
        .child(
            text(tokens.accent)
                .font(type_::BODY)
                .color(t.text_secondary),
        )
}

fn main() {
    rune::run(AppSpec::new(
        "BasePass",
        (1024.0, 680.0),
        || AppState { dark: true },
        view,
    ));
}
