// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Full-screen "Syncing your vault…" state of a freshly joined device, shown instead of the
//! item list until its first sync from a peer completed (or the owner continues anyway after
//! the timeout), so a half-received vault is never shown as the list.

use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{Color, Cx, El, LiveRegion, ScrollSpec, Tx, col, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Progress};

use crate::state::{AppState, FirstSyncUi};

/// Radius of the soft teal glow behind the card (same as onboarding).
const GLOW_RADIUS_PT: f32 = 400.0;

/// Render the first-sync screen.
#[must_use]
pub fn view(
    state: &AppState,
    fs: &FirstSyncUi,
    cx: &mut Cx<AppState>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let compact = cx.window_width() < 640.0;
    let safe = cx.safe_area();
    let timed_out = fs.timed_out(state.clock);
    let p = &fs.progress;
    let received = p.items_ready + p.items_syncing;

    let title = if timed_out {
        "Still syncing your vault…"
    } else {
        "Syncing your vault…"
    };
    let detail = if !p.any_peer_connected {
        "Connecting to your other device. Keep it unlocked with Arxiph open and nearby."
    } else if timed_out {
        "This is taking longer than usual. You can keep waiting, or continue now: items that are still arriving appear on their own."
    } else {
        "Receiving your items from your other device. This only happens once."
    };
    let count = match (received, p.items_syncing) {
        (0, _) => "Waiting for the first items…".to_owned(),
        (1, 0) => "1 item".to_owned(),
        (n, 0) => format!("{n} items"),
        (n, pending) => format!("{n} items · {pending} still arriving"),
    };
    #[allow(clippy::cast_precision_loss)]
    let frac = (received > 0).then(|| (p.items_ready as f32 / received as f32).clamp(0.0, 1.0));

    let card_border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };
    let mut card = col()
        .key("first-sync/card")
        .role("status")
        .live_region(LiveRegion::Polite)
        .label(title)
        .w_full()
        .max_w(480.0)
        .px(if compact { 18.0 } else { 28.0 })
        .py(if compact { 18.0 } else { 26.0 })
        .gap(if compact { 12.0 } else { 16.0 })
        .radius(14.0)
        .fill(k.c.layer_01)
        .border(1.0, card_border)
        .child(
            text(title)
                .key("first-sync/title")
                .role("heading")
                .font(k.text(crate::views::onboarding::STEP_TITLE_STYLE))
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text(detail)
                .key("first-sync/detail")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            Progress::new(frac)
                .height(6.0)
                .color(k.c.bg_accent)
                .track_color(k.c.layer_03)
                .build(k)
                .key("first-sync/progress")
                .label(count.clone())
                .w_full(),
        )
        .child(
            text(count)
                .key("first-sync/count")
                .font(ext.ui_tabular)
                .color(k.c.text_accent)
                .wrap()
                .w_full(),
        );
    if !p.failing_peers.is_empty() {
        card = card.child(
            Callout::warning()
                .title("A device could not sync")
                .description(format!(
                    "{}. Syncing continues with your other devices.",
                    p.failing_peers.join("; ")
                ))
                .icon(&icons::raw::TRIANGLE_ALERT)
                .build(k)
                .key("first-sync/failing-peers")
                .w_full(),
        );
    }
    if timed_out {
        let cont = Button::new("Continue Anyway")
            .variant(ButtonVariant::Outline)
            .control_size(if compact {
                ControlSize::Large
            } else {
                ControlSize::Regular
            })
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| {
                if let Some(fs) = s.first_sync.as_mut() {
                    fs.dismissed = true;
                }
                tx.announce(
                    "Showing your vault while sync continues",
                    LiveRegion::Polite,
                );
            })
            .build(k)
            .key("first-sync/continue-btn");
        card = card.child(if compact { cont.w_full() } else { cont });
    }

    col()
        .key("first-sync/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .radial_gradient(
            [0.5, 0.28],
            GLOW_RADIUS_PT,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(
            col()
                .key("first-sync/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("first-sync/viewport")
                        .w_full()
                        .min_h_frac(1.0)
                        .center()
                        .pt(safe[0].max(0.0) + 24.0)
                        .pb(safe[2].max(0.0) + 24.0)
                        .pl(safe[3].max(0.0) + if compact { 12.0 } else { 24.0 })
                        .pr(safe[1].max(0.0) + if compact { 12.0 } else { 24.0 })
                        .child(card),
                ),
        )
}
