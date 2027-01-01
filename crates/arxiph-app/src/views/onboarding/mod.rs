// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Guided first-run onboarding flow (`"onboarding/root"`):
//!
//! 1. **Welcome** (`welcome.rs`): eclipse logo, two-tone Arxiph wordmark, one-line value
//!    proposition, subtle post-quantum pill, single primary button.
//! 2. **Choose** (`welcome.rs`): Create a new vault or Join from another device (reusing the
//!    existing QR approval + 4-word SAS flow inside the guided frame, ending at Step 7).
//! 3. **Master password** (`master_password.rs`): create + confirm secure `TextEdit`s, live
//!    4-segment strength meter, plain no-reset warning.
//! 4. **Recovery Kit** (`recovery_kit.rs`): mandatory 24-word numbered grid (copy disabled),
//!    QR + Save PDF, 3-word confirmation; no Skip, no Close, no Escape-to-dismiss; Back only
//!    before vault/kit creation; resumable after crash/quit via persisted onboarding stage.
//! 5. **Biometrics** (`optional_steps.rs`): optional, skippable, platform-gated, default OFF.
//! 6. **Import** (`optional_steps.rs`): optional, skippable import from another password manager
//!    or browser powered by the `arxiph-import` source registry with Generic CSV column-mapping
//!    preview and result count.
//! 7. **Done**: transitions into the unlocked workspace with a guiding empty state.

mod handle_step;
mod master_password;
mod optional_steps;
pub(crate) mod recovery_kit;
mod welcome;

use arxiph_theme::{ArxiphExt, DISPLAY, Kit, icons, metrics};
use rune::{Color, Cx, El, LiveRegion, ScrollSpec, TextStyle, col, el, row, text};
use rune_kit_core::Callout;

use crate::desktop::ctap_prompt;
use crate::onboarding_state::{ONBOARDING_TOTAL_STEPS, OnboardingState, OnboardingStep};
use crate::state::AppState;
use crate::views::components::{self, PillTone};

/// Display title style for onboarding step headings (`24/30`, Space Grotesk 600).
pub(super) const STEP_TITLE_STYLE: TextStyle = TextStyle::new(24.0, 600.0)
    .family(DISPLAY)
    .lh(30.0)
    .tracking(-0.48);

/// Welcome hero wordmark style (`30/36`, Space Grotesk 700).
pub(super) const WELCOME_WORDMARK_STYLE: TextStyle = TextStyle::new(30.0, 700.0)
    .family(DISPLAY)
    .lh(36.0)
    .tracking(-0.60);

/// Ambient radial glow radius behind the centered onboarding card (`400 pt`).
const ONBOARDING_GLOW_RADIUS_PT: f32 = 400.0;

/// Render the guided onboarding flow and mount any active hardware security key prompt into
/// `layer`.
#[must_use]
pub fn view(
    state: &AppState,
    ob: &OnboardingState,
    cx: &Cx<AppState>,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let win_w = cx.window_width();
    let compact = win_w < 640.0;
    let safe = cx.safe_area();
    let titlebar_inset = if safe[0] > 0.0 {
        0.0
    } else {
        cx.titlebar_inset()
    };

    let card_max_w = match ob.step {
        OnboardingStep::RecoveryKit => 740.0,
        OnboardingStep::Import => 640.0,
        OnboardingStep::JoinDevice => 540.0,
        _ => 480.0,
    };
    let card_pad_x = if compact { 18.0 } else { 28.0 };
    let card_pad_y = if compact {
        18.0
    } else if ob.step == OnboardingStep::RecoveryKit {
        20.0
    } else {
        26.0
    };
    let card_border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    let step_body = match ob.step {
        OnboardingStep::Welcome => welcome::welcome_step(k, ext, compact),
        OnboardingStep::ChoosePath => welcome::choose_step(k, ext, compact),
        OnboardingStep::JoinDevice => welcome::join_step(ob, k, ext, compact),
        OnboardingStep::MasterPassword => master_password::step_view(ob, k, ext, compact),
        OnboardingStep::RecoveryKit => recovery_kit::step_view(ob, k, ext, compact),
        OnboardingStep::Biometrics => optional_steps::biometrics_step(ob, k, ext, compact),
        OnboardingStep::Handle => handle_step::handle_step(state, ob, k, ext, compact),
        OnboardingStep::Import => optional_steps::import_step(ob, k, ext, compact),
    };

    let mut card = col()
        .key("onboarding/card")
        .role("main")
        .label(format!("Arxiph Setup — {}", ob.step.label()))
        .w_full()
        .max_w(card_max_w)
        .px(card_pad_x)
        .py(card_pad_y)
        .gap(if compact || ob.step == OnboardingStep::RecoveryKit {
            12.0
        } else {
            18.0
        })
        .radius(14.0)
        .fill(k.c.layer_01)
        .border(1.0, card_border)
        .child(step_indicator(ob.step, k, ext));

    if let Some(err) = &ob.error_message {
        card = card.child(
            Callout::danger()
                .title("Action Required")
                .description(err.clone())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .role("alert")
                .build(k)
                .key("onboarding/error")
                .w_full()
                .clip_x(),
        );
    }

    if let Some(status) = &ob.status_message {
        card = card.child(
            row()
                .key("onboarding/status-row")
                .w_full()
                .justify_center()
                .child(
                    components::status_pill(
                        "onboarding/status",
                        status.clone(),
                        Some(&icons::raw::CIRCLE_CHECK),
                        PillTone::Success,
                        k,
                        ext,
                    )
                    .role("status")
                    .live_region(LiveRegion::Polite)
                    .max_w_full(),
                ),
        );
    }

    card = card.child(step_body);

    if state.desktop.ctap_prompt.is_some() {
        ctap_prompt::dialog_view(state, k, ext, layer);
    }

    let kb = {
        let raw = cx.keyboard_inset();
        if raw.is_finite() && raw > 0.0 {
            raw
        } else {
            0.0
        }
    };
    let vp_pt = (safe[0].max(0.0)) + if compact { 14.0 } else { 24.0 };
    let vp_pb = safe[2].max(0.0).max(kb) + if compact { 24.0 } else { 36.0 };
    let vp_pl = (safe[3].max(0.0)) + if compact { 12.0 } else { 24.0 };
    let vp_pr = (safe[1].max(0.0)) + if compact { 12.0 } else { 24.0 };

    let mut root = col()
        .key("onboarding/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .radial_gradient(
            [0.5, 0.28],
            ONBOARDING_GLOW_RADIUS_PT,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        );
    if safe[0] <= 0.0 {
        root = root.child(components::titlebar::titlebar_row(
            "onboarding/titlebar-drag",
            titlebar_inset,
            Some("Arxiph"),
            None,
            k,
        ));
    }
    root.child(
        col()
            .key("onboarding/scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .child(
                col()
                    .key("onboarding/viewport")
                    .w_full()
                    .min_h_frac(1.0)
                    .center()
                    .pt(vp_pt)
                    .pb(vp_pb)
                    .pl(vp_pl)
                    .pr(vp_pr)
                    .child(card),
            ),
    )
}

/// Shared 7-step progress indicator (dots + tabular `"N / 7"` readout).
fn step_indicator(step: OnboardingStep, k: &Kit, ext: &ArxiphExt) -> El {
    let current = step.step_number();
    let inactive_dot = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };
    let done_dot = k.alpha(k.c.bg_accent, 0.55);

    let mut dots = row()
        .key("onboarding/step-dots")
        .items_center()
        .gap(6.0)
        .a11y_hidden();

    for idx in 1..=ONBOARDING_TOTAL_STEPS {
        let (w, fill) = if idx == current {
            (20.0, k.c.bg_accent)
        } else if idx < current {
            (6.0, done_dot)
        } else {
            (6.0, inactive_dot)
        };
        dots = dots.child(
            el().key(format!("onboarding/step-dot/{idx}"))
                .w(w)
                .min_w(w)
                .h(6.0)
                .min_h(6.0)
                .radius(3.0)
                .fill(fill),
        );
    }

    row()
        .key("onboarding/step-indicator")
        .w_full()
        .items_center()
        .justify_between()
        .gap(8.0)
        .child(dots)
        .child(
            text(format!("Step {current} of {ONBOARDING_TOTAL_STEPS}"))
                .key("onboarding/step-label")
                .font(ext.ui_tabular)
                .color(k.c.text_faint)
                .nowrap(),
        )
}

/// Consistent input/CTA height honoring touch-target minimums on mobile/touch environments.
pub(super) fn control_height(k: &Kit, compact: bool) -> f32 {
    if k.touch_controls() || compact {
        metrics::LOCK_INPUT_H.max(metrics::TOUCH_TARGET_MIN)
    } else {
        metrics::LOCK_INPUT_H
    }
}
