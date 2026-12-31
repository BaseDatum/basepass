// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! BP-48 Agent Seats management views (`"seats/root"`, `"seats/titlebar-drag"`, `"seats/list"`,
//! `"seats/row/{grant_id}"`, `"seats/grant-modal"`, `"seats/cloud-warning"`,
//! `"seats/inspector-root"`).
//!
//! Displays active/revoked scoped AI agent seats, pending write proposals (merge/reject),
//! and the Grant Agent Seat dialog which prominently renders `arxiph_agent::cloud_model_warning`
//! whenever the agent's model runs in the cloud or is unverified.

use arxiph_agent::{SeatAccessMode, SeatGrantSummary, USE_ONLY_CALM_NOTE};
use arxiph_theme::{ArxiphExt, Kit, icons, metrics};
use rune::{Color, El, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, Checkbox, ControlSize, Dialog, Divider, Field, IconButton,
    IconButtonVariant, Switch, TextInput,
};

use crate::state::{AppState, SeatExecutionPreset, ZeroizingVaultState};
use crate::views::components::field_card::{field_card, field_row};
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::views::responsive::{compact_button, compact_inspector_button};

/// Render the Agent Seats main pane and mount the Grant Seat modal into `layer` when open.
#[must_use]
pub fn main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let header = row()
        .key("seats/header")
        .w_full()
        .px(20.0)
        .pt(4.0)
        .pb(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("seats/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Agent seats")
                        .key("seats/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong),
                )
                .child(
                    text("Scoped, expiring, revocable access built on Private Base agent-seat.")
                        .key("seats/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("seats/header-actions")
                .gap(8.0)
                .items_center()
                .child(if unlocked.proposals.is_empty() {
                    row().key("seats/no-proposals-badge")
                } else {
                    row().key("seats/proposals-badge-wrap").child(status_pill(
                        "seats/live-proposals-badge",
                        format!("{} pending proposal(s)", unlocked.proposals.len()),
                        Some(&icons::raw::TRIANGLE_ALERT),
                        PillTone::Warning,
                        k,
                        ext,
                    ))
                })
                .child(
                    Button::new("Grant Seat")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::PLUS)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| s.open_grant_seat_modal())
                        .build(k)
                        .key("seats/new-btn"),
                ),
        );

    let mut list_col = col()
        .key("seats/list")
        .role("list")
        .label("AI Agent Seats")
        .w_full()
        .padding(20.0)
        .gap(10.0);

    if unlocked.seats.is_empty() {
        list_col = list_col.child(
            field_card("seats/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("seats/empty-inner")
                        .w_full()
                        .py(12.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::bot(28.0, k.c.icon_faint).key("seats/empty-icon"))
                        .child(
                            text("No AI agent seats granted yet")
                                .key("seats/empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted),
                        ),
                )
                .build(k, ext),
        );
    } else {
        for seat in &unlocked.seats {
            let selected = unlocked.selected_seat_id.as_deref() == Some(seat.grant_id.as_str());
            list_col = list_col.child(seat_card(seat, selected, k, ext));
        }
    }

    if !unlocked.proposals.is_empty() {
        list_col = list_col
            .child(
                Divider::horizontal()
                    .build(k)
                    .key("seats/proposals-divider"),
            )
            .child(
                text(format!("PENDING PROPOSALS ({})", unlocked.proposals.len()))
                    .key("seats/proposals-heading")
                    .font(ext.section_label)
                    .color(k.c.text_faint),
            );
        for proposal in &unlocked.proposals {
            let pid_hex = format_proposal_id(&proposal.proposal_id);
            let pid_merge = pid_hex.clone();
            let pid_reject = pid_hex.clone();
            let summary_line = format!(
                "Proposal #{} ({} ops · {:?})",
                proposal.seat_seq,
                proposal.op_results.len(),
                proposal.state
            );
            list_col = list_col.child(
                field_card(format!("seats/proposal/{pid_hex}"))
                    .gap(8.0)
                    .child(
                        row()
                            .key("proposal-row")
                            .w_full()
                            .gap(10.0)
                            .items_center()
                            .justify_between()
                            .child(
                                col()
                                    .key("proposal-info")
                                    .grow(1.0)
                                    .min_w(0.0)
                                    .gap(2.0)
                                    .child(
                                        text(summary_line)
                                            .key("summary")
                                            .font(ext.item_title)
                                            .color(k.c.text_strong)
                                            .truncate()
                                            .w_full(),
                                    )
                                    .child(
                                        text(format!("ID: {pid_hex}"))
                                            .key("id")
                                            .font(ext.secret_mono)
                                            .color(k.c.text_faint)
                                            .truncate()
                                            .w_full(),
                                    ),
                            )
                            .child(
                                row()
                                    .key("proposal-actions")
                                    .gap(6.0)
                                    .child(
                                        Button::new("Reject")
                                            .variant(ButtonVariant::Outline)
                                            .control_size(ControlSize::Small)
                                            .press_on_return(true)
                                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                                s.reject_proposal(&pid_reject, tx);
                                            })
                                            .build(k)
                                            .key("reject-btn"),
                                    )
                                    .child(
                                        Button::new("Merge")
                                            .variant(ButtonVariant::Contrast)
                                            .control_size(ControlSize::Small)
                                            .press_on_return(true)
                                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                                s.merge_proposal(&pid_merge, tx);
                                            })
                                            .build(k)
                                            .key("merge-btn"),
                                    ),
                            ),
                    )
                    .build(k, ext),
            );
        }
    }

    if unlocked.seat_modal.open {
        build_grant_seat_modal(unlocked, k, ext, layer);
    }

    col()
        .key("seats/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("seats/divider"))
        .child(
            col()
                .key("seats/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

/// Render the Compact (`< 640 pt`) phone Agent Seats main pane (Seam W6-S6).
///
/// Stacks header controls, enforces `>= 44 pt` touch targets, pairs every status pill with icon +
/// text (WCAG 1.4.1), and pushes `MobilePane::Detail` on seat tap or via
/// `"responsive/open-inspector-btn"`.
#[must_use]
pub fn compact_main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let header = col()
        .key("seats/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Agent seats")
                .key("seats/title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Scoped, expiring, revocable access built on Private Base agent-seat.")
                .key("seats/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("seats/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    compact_button(
                        "Grant Seat",
                        ButtonVariant::Contrast,
                        Some(&icons::raw::PLUS),
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            s.open_grant_seat_modal();
                            tx.announce("Opened grant AI agent seat dialog", LiveRegion::Polite);
                        },
                    )
                    .key("seats/new-btn"),
                )
                .child(compact_inspector_button(
                    "Inspector",
                    "Agent Seats",
                    &icons::raw::BOT,
                    ButtonVariant::Outline,
                    k,
                )),
        );

    let mut list_col = col()
        .key("seats/list")
        .role("list")
        .label("AI Agent Seats")
        .w_full()
        .padding(14.0)
        .gap(10.0);

    if unlocked.seats.is_empty() {
        list_col = list_col.child(
            field_card("seats/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("seats/empty-inner")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .w_full()
                        .py(8.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::bot(28.0, k.c.icon_faint).key("seats/empty-icon"))
                        .child(
                            text("No AI agent seats granted yet")
                                .key("seats/empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        for seat in &unlocked.seats {
            let selected = unlocked.selected_seat_id.as_deref() == Some(seat.grant_id.as_str());
            list_col = list_col.child(compact_seat_card(seat, selected, k, ext));
        }
    }

    if !unlocked.proposals.is_empty() {
        list_col = list_col
            .child(
                Divider::horizontal()
                    .build(k)
                    .key("seats/proposals-divider"),
            )
            .child(
                text(format!("PENDING PROPOSALS ({})", unlocked.proposals.len()))
                    .key("seats/proposals-heading")
                    .font(ext.section_label)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            );
        for proposal in &unlocked.proposals {
            let pid_hex = format_proposal_id(&proposal.proposal_id);
            let pid_merge = pid_hex.clone();
            let pid_reject = pid_hex.clone();
            let summary_line = format!(
                "Proposal #{} ({} ops · {:?})",
                proposal.seat_seq,
                proposal.op_results.len(),
                proposal.state
            );
            list_col = list_col.child(
                field_card(format!("seats/proposal/{pid_hex}"))
                    .gap(8.0)
                    .child(
                        text(summary_line)
                            .key("summary")
                            .font(ext.item_title)
                            .color(k.c.text_strong)
                            .wrap()
                            .w_full(),
                    )
                    .child(
                        text(format!("ID: {pid_hex}"))
                            .key("id")
                            .font(ext.secret_mono)
                            .color(k.c.text_faint)
                            .truncate()
                            .w_full(),
                    )
                    .child(
                        row()
                            .key("proposal-actions")
                            .w_full()
                            .gap(8.0)
                            .flex_wrap()
                            .child(
                                compact_button(
                                    "Reject",
                                    ButtonVariant::Outline,
                                    None,
                                    false,
                                    k,
                                    move |s: &mut AppState, tx: &mut Tx| {
                                        s.reject_proposal(&pid_reject, tx);
                                    },
                                )
                                .key("reject-btn"),
                            )
                            .child(
                                compact_button(
                                    "Merge",
                                    ButtonVariant::Contrast,
                                    Some(&icons::raw::CHECK),
                                    false,
                                    k,
                                    move |s: &mut AppState, tx: &mut Tx| {
                                        s.merge_proposal(&pid_merge, tx);
                                    },
                                )
                                .key("merge-btn"),
                            ),
                    )
                    .build(k, ext),
            );
        }
    }

    if unlocked.seat_modal.open {
        build_grant_seat_modal(unlocked, k, ext, layer);
    }

    col()
        .key("seats/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("seats/divider"))
        .child(
            col()
                .key("seats/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

fn compact_seat_card(seat: &SeatGrantSummary, selected: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let select_id = seat.grant_id.clone();
    let model_text = if seat.is_cloud_model {
        "Cloud"
    } else {
        "Local"
    };

    col()
        .key(format!("seats/row/{}", seat.grant_id))
        .role("button")
        .label(format!(
            "{} ({}, {}, {model_text}): {}",
            seat.label,
            seat.status,
            seat.access_mode.badge_label(),
            seat.scope_description
        ))
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .min_h(metrics::TOUCH_TARGET_MIN)
        .px(12.0)
        .py(10.0)
        .gap(6.0)
        .radius(10.0)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, row_border(selected, k))
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            if let Some(u) = s.unlocked_mut() {
                u.selected_seat_id = Some(select_id.clone());
            }
            s.responsive.open_detail();
            tx.announce("Opened Agent Seats details", LiveRegion::Polite);
        })
        .child(
            row()
                .key("title-row")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icons::bot(15.0, k.c.icon_accent).key("icon"))
                .child(
                    text(seat.label.as_str())
                        .key("label")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
        )
        .child(
            row()
                .key("badges-row")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .child(seat_status_pill("status-badge", &seat.status, k, ext))
                .child(seat_access_mode_pill(
                    "access-mode-badge",
                    seat.access_mode,
                    k,
                    ext,
                ))
                .child(status_pill(
                    "cloud-badge",
                    model_text,
                    Some(if seat.is_cloud_model {
                        &icons::raw::TRIANGLE_ALERT
                    } else {
                        &icons::raw::SHIELD_CHECK
                    }),
                    if seat.is_cloud_model {
                        PillTone::Warning
                    } else {
                        PillTone::Muted
                    },
                    k,
                    ext,
                )),
        )
        .child(
            text(seat.scope_description.as_str())
                .key("scope")
                .font(ext.item_subtitle)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
}

/// Render the right-hand inspector summary for the selected seat or latest granted invite.
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let mut body = col()
        .key("seats/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    if let Some(invite) = &unlocked.last_invite {
        let invite_url = invite.invite_url.clone();
        body = body.child(
            field_card("seats/latest-invite")
                .title("SEAT INVITE")
                .gap(8.0)
                .child(
                    row()
                        .key("invite-head")
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .justify_between()
                        .items_center()
                        .child(
                            text(invite.grant.label.as_str())
                                .key("invite-title")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            IconButton::new(&icons::raw::COPY)
                                .variant(IconButtonVariant::GhostMuted)
                                .label("Copy invite URL")
                                .press_on_return(true)
                                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                    s.copy_secret_value("Seat invite URL", &invite_url, tx);
                                })
                                .build(k)
                                .key("invite-copy-btn"),
                        ),
                )
                .child(
                    col()
                        .key("invite-url-well")
                        .w_full()
                        .px(10.0)
                        .py(8.0)
                        .radius(8.0)
                        .fill(ext.surface_well)
                        .border(1.0, card_border(k))
                        .child(
                            text(invite.invite_url.as_str())
                                .key("invite-url")
                                .font(ext.secret_mono)
                                .color(ext.secret_digit)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    }

    let selected_seat = unlocked
        .selected_seat_id
        .as_deref()
        .and_then(|id| unlocked.seats.iter().find(|s| s.grant_id == id))
        .or_else(|| unlocked.seats.first());

    if let Some(seat) = selected_seat {
        let is_active = seat.status == "active";
        let revoke_id = seat.grant_id.clone();

        body = body
            .child(
                text(seat.label.as_str())
                    .key("seats/inspector-title")
                    .font(ext.display_h2)
                    .color(k.c.text_strong)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .key("seats/inspector-badges")
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
                    .items_center()
                    .child(seat_status_pill("status", &seat.status, k, ext))
                    .child(seat_access_mode_pill(
                        "access-mode",
                        seat.access_mode,
                        k,
                        ext,
                    ))
                    .child(status_pill(
                        "cap",
                        if seat.allow_proposals {
                            "Read + Propose"
                        } else {
                            "Read-Only"
                        },
                        Some(if seat.allow_proposals {
                            &icons::raw::PENCIL
                        } else {
                            &icons::raw::EYE
                        }),
                        PillTone::Muted,
                        k,
                        ext,
                    ))
                    .child(status_pill(
                        "model-loc",
                        if seat.is_cloud_model {
                            "Cloud Model"
                        } else {
                            "Local Model"
                        },
                        Some(if seat.is_cloud_model {
                            &icons::raw::TRIANGLE_ALERT
                        } else {
                            &icons::raw::SHIELD_CHECK
                        }),
                        if seat.is_cloud_model {
                            PillTone::Warning
                        } else {
                            PillTone::Success
                        },
                        k,
                        ext,
                    )),
            )
            .child(
                field_card("seats/inspector-meta")
                    .title("SEAT DETAILS")
                    .gap(8.0)
                    .child(
                        field_row(
                            "grant-id-row",
                            "Grant ID",
                            text(seat.grant_id.as_str())
                                .key("seats/inspector-id")
                                .font(ext.secret_mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full(),
                        )
                        .build(k),
                    )
                    .child(
                        field_row(
                            "access-mode-row",
                            "Secret access",
                            text(match seat.access_mode {
                                SeatAccessMode::UseOnly => {
                                    "Use without revealing (proxy / SSH agent only)"
                                }
                                SeatAccessMode::Reveal => "Allow reading values",
                            })
                            .key("seats/inspector-access-mode")
                            .font(k.ty.ui)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                        )
                        .build(k),
                    )
                    .child(
                        field_row(
                            "scope-row",
                            "Scope",
                            text(seat.scope_description.as_str())
                                .key("seats/inspector-scope")
                                .font(k.ty.ui)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full(),
                        )
                        .build(k),
                    )
                    .build(k, ext),
            );

        if is_active {
            body = body.child(
                compact_button(
                    "Revoke Seat",
                    ButtonVariant::Danger,
                    Some(&icons::raw::TRASH),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| s.revoke_seat(&revoke_id, tx),
                )
                .key("seats/inspector-revoke-btn")
                .w_full(),
            );
        }
    } else {
        body = body.child(
            text("Grant an AI agent seat to provide scoped, auditable, revocable access to selected vault items.")
                .key("seats/inspector-empty")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    col()
        .key("seats/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn seat_card(seat: &SeatGrantSummary, selected: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let select_id = seat.grant_id.clone();
    let model_text = if seat.is_cloud_model {
        "Cloud"
    } else {
        "Local"
    };

    row()
        .key(format!("seats/row/{}", seat.grant_id))
        .role("button")
        .label(format!(
            "{} ({}, {}, {model_text}): {}",
            seat.label,
            seat.status,
            seat.access_mode.badge_label(),
            seat.scope_description
        ))
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(14.0)
        .py(11.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(10.0)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, row_border(selected, k))
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.selected_seat_id = Some(select_id.clone());
            }
        })
        .child(
            col()
                .key("info")
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    row()
                        .key("title-row")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(icons::bot(15.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(seat.label.as_str())
                                .key("label")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    text(seat.scope_description.as_str())
                        .key("scope")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("trailing")
                .gap(6.0)
                .items_center()
                .child(seat_access_mode_pill(
                    "access-mode-badge",
                    seat.access_mode,
                    k,
                    ext,
                ))
                .child(status_pill(
                    "cloud-badge",
                    model_text,
                    Some(if seat.is_cloud_model {
                        &icons::raw::TRIANGLE_ALERT
                    } else {
                        &icons::raw::SHIELD_CHECK
                    }),
                    if seat.is_cloud_model {
                        PillTone::Warning
                    } else {
                        PillTone::Muted
                    },
                    k,
                    ext,
                ))
                .child(seat_status_pill("status-badge", &seat.status, k, ext))
                .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
        )
}

fn card_border(k: &Kit) -> Color {
    if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}

fn row_border(selected: bool, k: &Kit) -> Color {
    if selected {
        if k.is_increased_contrast() {
            k.c.text_accent
        } else {
            k.alpha(k.c.text_accent, 0.35)
        }
    } else {
        card_border(k)
    }
}

fn seat_status_pill(key: &str, status: &str, k: &Kit, ext: &ArxiphExt) -> El {
    let (tone, icon) = match status {
        "active" => (PillTone::Success, &icons::raw::CIRCLE_CHECK),
        "revoked" => (PillTone::Danger, &icons::raw::CIRCLE_X),
        _ => (PillTone::Warning, &icons::raw::TRIANGLE_ALERT),
    };
    status_pill(key, status, Some(icon), tone, k, ext)
}

fn seat_access_mode_pill(key: &str, mode: SeatAccessMode, k: &Kit, ext: &ArxiphExt) -> El {
    let (tone, icon) = match mode {
        SeatAccessMode::UseOnly => (PillTone::Accent, &icons::raw::SHIELD_CHECK),
        SeatAccessMode::Reveal => (PillTone::Warning, &icons::raw::EYE),
    };
    status_pill(key, mode.badge_label(), Some(icon), tone, k, ext)
}

fn access_mode_option_card(
    key: &'static str,
    mode: SeatAccessMode,
    title: &'static str,
    subtitle: &'static str,
    selected: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let icon_color = if selected {
        k.c.icon_accent
    } else {
        k.c.icon_muted
    };
    let icon_el = match mode {
        SeatAccessMode::UseOnly => icons::shield_check(16.0, icon_color).key("icon"),
        SeatAccessMode::Reveal => icons::eye(16.0, icon_color).key("icon"),
    };

    row()
        .key(key)
        .role("radio")
        .label(format!("{title}. {subtitle}"))
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(12.0)
        .py(7.0)
        .gap(10.0)
        .items_center()
        .radius(8.0)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, row_border(selected, k))
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.seat_modal.access_mode = mode;
                u.seat_modal.cloud_warning_acknowledged = false;
                u.seat_modal.error_message = None;
            }
        })
        .child(icon_el)
        .child(
            col()
                .key("copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(title)
                        .key("title")
                        .font(k.ty.small_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(subtitle)
                        .key("subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
}

fn build_grant_seat_modal(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let modal = &unlocked.seat_modal;
    let cloud_warning = modal.current_cloud_warning();

    let mut form = col().key("seats/modal-form").w_full().gap(10.0);

    if let Some(err) = &modal.error_message {
        form = form.child(
            Callout::danger()
                .title("Cannot Grant Seat")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("seats/modal-error"),
        );
    }

    form = form
        .child(
            Field::new()
                .label("Agent Label")
                .control(
                    TextInput::new(&modal.label_edit)
                        .label("Agent Label")
                        .placeholder("e.g. Claude Code / CI Bot")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.seat_modal.label_edit)
                        })
                        .build(k)
                        .key("seats/label-input"),
                )
                .build(k)
                .key("seats/label-field"),
        )
        .child(
            col()
                .key("seats/access-mode-group")
                .role("radiogroup")
                .label("Secret Access Mode")
                .w_full()
                .gap(6.0)
                .child(
                    text("Secret Access Mode")
                        .key("seats/access-mode-label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(access_mode_option_card(
                    "seats/access-mode/use-only",
                    SeatAccessMode::UseOnly,
                    "Use without revealing (recommended)",
                    "Use credentials through Arxiph's local proxy or SSH agent; raw values stay hidden.",
                    modal.access_mode == SeatAccessMode::UseOnly,
                    k,
                    ext,
                ))
                .child(access_mode_option_card(
                    "seats/access-mode/reveal",
                    SeatAccessMode::Reveal,
                    "Allow reading values",
                    "Agent may request raw secret values over MCP, CLI, or IPC (owner approval required).",
                    modal.access_mode == SeatAccessMode::Reveal,
                    k,
                    ext,
                )),
        );

    // Model execution location selector
    let presets = [
        SeatExecutionPreset::LocalOnDevice,
        SeatExecutionPreset::RemoteCloudModel,
        SeatExecutionPreset::HostedCloudAgent,
        SeatExecutionPreset::UnknownModel,
    ];
    let mut preset_row = row().key("seats/preset-row").w_full().gap(6.0).flex_wrap();
    for preset in presets {
        let active = modal.preset == preset;
        preset_row = preset_row.child(
            Button::new(preset.label())
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.seat_modal.preset = preset;
                        u.seat_modal.cloud_warning_acknowledged = false;
                        u.seat_modal.error_message = None;
                    }
                })
                .build(k)
                .key(format!("seats/preset/{}", preset.label())),
        );
    }

    form = form
        .child(
            col()
                .key("seats/preset-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Model Execution Location")
                        .key("seats/preset-label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(preset_row),
        )
        .child(
            Field::new()
                .label("Model Provider (optional)")
                .control(
                    TextInput::new(&modal.provider_edit)
                        .label("Model Provider")
                        .placeholder("e.g. Anthropic, OpenAI, Google")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.seat_modal.provider_edit)
                        })
                        .build(k)
                        .key("seats/provider-input"),
                )
                .build(k)
                .key("seats/provider-field"),
        );

    // In UseOnly mode, show a calm note explaining proxy/SSH execution without exposing values.
    // In Reveal mode, show the mandatory BP-48 Cloud Model Disclosure Warning + checkbox when
    // paired with Cloud model, Hosted cloud, or Unknown.
    if modal.access_mode.is_use_only() {
        form = form.child(
            Callout::info()
                .title("Secrets stay hidden from the model")
                .description(USE_ONLY_CALM_NOTE)
                .build(k)
                .key("seats/use-only-note"),
        );
    } else if let Some(warning_text) = cloud_warning {
        form = form
            .child(
                Callout::warning()
                    .title("Cloud Model Disclosure")
                    .description(warning_text)
                    .role("alert")
                    .build(k)
                    .key("seats/cloud-warning"),
            )
            .child(
                Checkbox::new(modal.cloud_warning_acknowledged)
                    .label("I understand secrets read by this agent will be sent to a cloud-hosted model provider.")
                    .wrap()
                    .on_toggle(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.seat_modal.cloud_warning_acknowledged =
                                !u.seat_modal.cloud_warning_acknowledged;
                            u.seat_modal.error_message = None;
                        }
                    })
                    .build(k)
                    .key("seats/cloud-ack"),
            );
    }

    // Permissions & TTL presets (15m / 1h / 8h / 24h / 7d)
    let ttl_presets: [(&str, u64); 5] = [
        ("15m", 900),
        ("1h", 3_600),
        ("8h", 28_800),
        ("24h", 86_400),
        ("7d", 604_800),
    ];
    let mut ttl_row = row().key("seats/ttl-row").w_full().gap(6.0).flex_wrap();
    for (label, secs) in ttl_presets {
        let active = modal.ttl_secs == secs;
        ttl_row = ttl_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.seat_modal.ttl_secs = secs;
                    }
                })
                .build(k)
                .key(format!("seats/ttl/{label}")),
        );
    }

    form = form
        .child(
            col()
                .key("seats/ttl-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Seat Expiration (TTL)")
                        .key("seats/ttl-label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(ttl_row),
        )
        .child(
            row()
                .key("seats/perms-row")
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    Switch::new(modal.allow_proposals)
                        .label("Allow write proposals (require owner merge)")
                        .on_toggle(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.seat_modal.allow_proposals = !u.seat_modal.allow_proposals;
                            }
                        })
                        .build(k)
                        .key("seats/propose-switch"),
                )
                .child(status_pill(
                    "seats/scope-count",
                    format!("{} scoped item(s)", modal.selected_item_ids.len()),
                    None,
                    PillTone::Muted,
                    k,
                    ext,
                )),
        )
        .child(scope_item_picker(unlocked, k));

    let can_submit = modal.can_submit();
    let footer = row()
        .key("seats/modal-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.seat_modal.reset();
                    }
                })
                .build(k)
                .key("seats/modal-cancel"),
        )
        .child(
            Button::new("Grant Seat")
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::SHIELD_CHECK)
                .disabled(!can_submit)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| s.submit_grant_seat(tx))
                .build(k)
                .key("seats/modal-submit"),
        );

    Dialog::new("seats/grant-modal", "Grant AI Agent Seat")
        .content_key("seats/grant-modal")
        .description("Issue a scoped, expiring, revocable seat over named vault items.")
        .open(true)
        .width(580.0)
        .height(668.0)
        .body_padded(true)
        .body_scrollable(true)
        .child(form)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.seat_modal.reset();
            }
        })
        .build(k, layer);
}

fn scope_item_picker(unlocked: &ZeroizingVaultState, k: &Kit) -> El {
    let needle = unlocked
        .seat_modal
        .scope_search_edit
        .text
        .trim()
        .to_ascii_lowercase();
    let active_items: Vec<_> = unlocked
        .items
        .iter()
        .filter(|e| !e.metadata.is_deleted())
        .filter(|e| {
            if needle.is_empty() {
                return true;
            }
            e.metadata.title.to_ascii_lowercase().contains(&needle)
                || e.metadata
                    .subtitle
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
                || e.metadata
                    .tags
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(&needle))
        })
        .collect();
    let mut list = col().key("seats/scope-list").w_full().gap(6.0);
    if active_items.is_empty() {
        list = list.child(
            text(if needle.is_empty() {
                "No active vault items available."
            } else {
                "No vault items match this filter."
            })
            .key("seats/scope-empty")
            .font(k.ty.text_xsmall)
            .color(k.c.text_faint),
        );
    } else {
        for entry in active_items {
            let item_id = entry.metadata.id;
            let checked = unlocked.seat_modal.selected_item_ids.contains(&item_id);
            list = list.child(
                Checkbox::new(checked)
                    .label(entry.metadata.title.clone())
                    .on_toggle(move |s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            if let Some(pos) = u
                                .seat_modal
                                .selected_item_ids
                                .iter()
                                .position(|&id| id == item_id)
                            {
                                u.seat_modal.selected_item_ids.remove(pos);
                            } else {
                                u.seat_modal.selected_item_ids.push(item_id);
                            }
                        }
                    })
                    .build(k)
                    .key(format!("seats/scope-item/{item_id}")),
            );
        }
    }

    col()
        .key("seats/scope-picker")
        .w_full()
        .gap(6.0)
        .child(
            text("Scoped Vault Items (all active items; never grants AllTables)")
                .key("seats/scope-heading")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            TextInput::new(&unlocked.seat_modal.scope_search_edit)
                .label("Filter scoped vault items")
                .placeholder("Filter vault items by title, subtitle, or tag...")
                .width(None)
                .on_edit_opt(|s: &mut AppState| {
                    s.unlocked_mut()
                        .map(|u| &mut u.seat_modal.scope_search_edit)
                })
                .build(k)
                .key("seats/scope-search"),
        )
        .child(
            col()
                .key("seats/scope-scroll")
                .w_full()
                .max_h(180.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list),
        )
}

fn format_proposal_id(id: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in id {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
