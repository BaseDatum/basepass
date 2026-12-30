// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! BP-48 Agent Seats management views (`"seats/list"`, `"seats/row/{grant_id}"`,
//! `"seats/grant-modal"`, `"seats/cloud-warning"`).
//!
//! Displays active/revoked scoped AI agent seats, pending write proposals (merge/reject),
//! and the Grant Agent Seat dialog which prominently renders `basepass_agent::cloud_model_warning`
//! whenever the agent's model runs in the cloud or is unverified.

use basepass_agent::SeatGrantSummary;
use basepass_theme::{BasePassExt, Kit, icons};
use rune::{El, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, Checkbox, ControlSize, Dialog, Divider,
    Field, IconButton, IconButtonVariant, Switch, TextInput,
};

use crate::responsive_state::MOBILE_TOUCH_TARGET_PT;
use crate::state::{AppState, SeatExecutionPreset, ZeroizingVaultState};
use crate::views::responsive::{compact_button, compact_inspector_button};

/// Render the Agent Seats main pane and mount the Grant Seat modal into `layer` when open.
#[must_use]
pub fn main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let header = row()
        .key("seats/header")
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("seats/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("AI Agent Seats")
                        .key("seats/title")
                        .font(k.ty.ui_medium)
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
            Button::new("Grant Seat")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::PLUS)
                .press_on_return(true)
                .on_press(|s: &mut AppState| s.open_grant_seat_modal())
                .build(k)
                .key("seats/new-btn"),
        );

    let mut list_col = col().key("seats/list").w_full().padding(16.0).gap(10.0);

    if unlocked.seats.is_empty() {
        list_col = list_col.child(
            col()
                .key("seats/empty")
                .w_full()
                .padding(24.0)
                .items_center()
                .gap(8.0)
                .child(icons::bot(28.0, k.c.icon_faint).key("seats/empty-icon"))
                .child(
                    text("No AI agent seats granted yet")
                        .key("seats/empty-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted),
                ),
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
                text(format!("Pending Proposals ({})", unlocked.proposals.len()))
                    .key("seats/proposals-heading")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_strong),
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
                row()
                    .key(format!("seats/proposal/{pid_hex}"))
                    .w_full()
                    .px(12.0)
                    .py(10.0)
                    .gap(8.0)
                    .items_center()
                    .justify_between()
                    .radius(k.radius.lg)
                    .fill(k.c.layer_01)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(
                        col()
                            .key("proposal-info")
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(summary_line)
                                    .key("summary")
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .w_full(),
                            )
                            .child(
                                text(format!("ID: {pid_hex}"))
                                    .key("id")
                                    .font(k.ty.text_xsmall)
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
            );
        }
    }

    if unlocked.seat_modal.open {
        build_grant_seat_modal(unlocked, k, layer);
    }

    col()
        .key("seats/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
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
/// Stacks header controls, enforces `>= 44 pt` touch targets, pairs every status badge with icon +
/// text (WCAG 1.4.1), and pushes `MobilePane::Detail` on seat tap or via
/// `"responsive/open-inspector-btn"`.
#[must_use]
pub fn compact_main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let header = col()
        .key("seats/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("AI Agent Seats")
                .key("seats/title")
                .font(k.ty.ui_medium)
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
            col()
                .key("seats/empty")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .padding(20.0)
                .items_center()
                .gap(8.0)
                .child(icons::bot(28.0, k.c.icon_faint).key("seats/empty-icon"))
                .child(
                    text("No AI agent seats granted yet")
                        .key("seats/empty-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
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
                text(format!("Pending Proposals ({})", unlocked.proposals.len()))
                    .key("seats/proposals-heading")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_strong)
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
                col()
                    .key(format!("seats/proposal/{pid_hex}"))
                    .w_full()
                    .padding(12.0)
                    .gap(8.0)
                    .radius(k.radius.lg)
                    .fill(k.c.layer_01)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(
                        text(summary_line)
                            .key("summary")
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                    )
                    .child(
                        text(format!("ID: {pid_hex}"))
                            .key("id")
                            .font(k.ty.text_xsmall)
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
                    ),
            );
        }
    }

    if unlocked.seat_modal.open {
        build_grant_seat_modal(unlocked, k, layer);
    }

    col()
        .key("seats/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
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

fn compact_seat_card(seat: &SeatGrantSummary, selected: bool, k: &Kit, ext: &BasePassExt) -> El {
    let select_id = seat.grant_id.clone();
    let revoke_id = seat.grant_id.clone();
    let is_active = seat.status == "active";
    let model_text = if seat.is_cloud_model {
        "Cloud"
    } else {
        "Local"
    };

    let mut card = col()
        .key(format!("seats/row/{}", seat.grant_id))
        .role("button")
        .label(format!(
            "{} ({}, {model_text}): {}",
            seat.label, seat.status, seat.scope_description
        ))
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .min_h(MOBILE_TOUCH_TARGET_PT)
        .px(12.0)
        .py(10.0)
        .gap(6.0)
        .radius(k.radius.lg)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.layer_01
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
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
                .child(icons::bot(16.0, k.c.icon_accent).key("icon"))
                .child(
                    text(seat.label.as_str())
                        .key("label")
                        .font(k.ty.ui_medium)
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
                .child(status_badge(&seat.status, k).key("status-badge"))
                .child(
                    Badge::new(model_text)
                        .variant(if seat.is_cloud_model {
                            BadgeVariant::Warning
                        } else {
                            BadgeVariant::Subtle
                        })
                        .icon(if seat.is_cloud_model {
                            &icons::raw::TRIANGLE_ALERT
                        } else {
                            &icons::raw::SHIELD_CHECK
                        })
                        .truncate()
                        .build(k)
                        .key("cloud-badge")
                        .max_w_full(),
                ),
        )
        .child(
            text(seat.scope_description.as_str())
                .key("scope")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if is_active {
        card = card.child(
            row().key("actions").w_full().gap(8.0).flex_wrap().child(
                compact_button(
                    "Revoke",
                    ButtonVariant::Danger,
                    Some(&icons::raw::TRASH),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| s.revoke_seat(&revoke_id, tx),
                )
                .key("revoke-btn"),
            ),
        );
    }

    card
}

/// Render the right-hand inspector summary for the selected seat or latest granted invite.
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let mut body = col()
        .key("seats/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    if let Some(invite) = &unlocked.last_invite {
        let invite_url = invite.invite_url.clone();
        body = body.child(
            col()
                .key("seats/latest-invite")
                .w_full()
                .padding(14.0)
                .gap(8.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_03)
                .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                .child(
                    row()
                        .key("invite-head")
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .justify_between()
                        .items_center()
                        .child(
                            text(format!("Seat Invite: {}", invite.grant.label))
                                .key("invite-title")
                                .font(k.ty.ui_medium)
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
                    text(invite.invite_url.as_str())
                        .key("invite-url")
                        .font(ext.secret_mono)
                        .color(ext.secret_digit)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    let selected_seat = unlocked
        .selected_seat_id
        .as_deref()
        .and_then(|id| unlocked.seats.iter().find(|s| s.grant_id == id))
        .or_else(|| unlocked.seats.first());

    if let Some(seat) = selected_seat {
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
                    .child(status_badge(&seat.status, k).key("status"))
                    .child(
                        Badge::new(if seat.allow_proposals {
                            "Read + Propose"
                        } else {
                            "Read-Only"
                        })
                        .variant(BadgeVariant::Subtle)
                        .icon(if seat.allow_proposals {
                            &icons::raw::PENCIL
                        } else {
                            &icons::raw::EYE
                        })
                        .truncate()
                        .build(k)
                        .key("cap")
                        .max_w_full(),
                    )
                    .child(
                        Badge::new(if seat.is_cloud_model {
                            "Cloud Model"
                        } else {
                            "Local Model"
                        })
                        .variant(if seat.is_cloud_model {
                            BadgeVariant::Warning
                        } else {
                            BadgeVariant::Success
                        })
                        .icon(if seat.is_cloud_model {
                            &icons::raw::TRIANGLE_ALERT
                        } else {
                            &icons::raw::SHIELD_CHECK
                        })
                        .truncate()
                        .build(k)
                        .key("model-loc")
                        .max_w_full(),
                    ),
            )
            .child(
                text(format!("Grant ID: {}", seat.grant_id))
                    .key("seats/inspector-id")
                    .font(ext.secret_mono)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
            )
            .child(
                text(format!("Scope: {}", seat.scope_description))
                    .key("seats/inspector-scope")
                    .font(k.ty.ui)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            );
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
        .fill(k.c.bg_base)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn seat_card(seat: &SeatGrantSummary, selected: bool, k: &Kit, ext: &BasePassExt) -> El {
    let select_id = seat.grant_id.clone();
    let revoke_id = seat.grant_id.clone();
    let is_active = seat.status == "active";

    let mut card_row = row()
        .key(format!("seats/row/{}", seat.grant_id))
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(k.radius.lg)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.layer_01
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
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
                .gap(4.0)
                .child(
                    row()
                        .key("title-row")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(icons::bot(16.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(seat.label.as_str())
                                .key("label")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(status_badge(&seat.status, k).key("status-badge")),
                )
                .child(
                    row()
                        .key("meta-row")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(
                            text(seat.scope_description.as_str())
                                .key("scope")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            Badge::new(if seat.is_cloud_model {
                                "Cloud"
                            } else {
                                "Local"
                            })
                            .variant(if seat.is_cloud_model {
                                BadgeVariant::Warning
                            } else {
                                BadgeVariant::Subtle
                            })
                            .build(k)
                            .key("cloud-badge"),
                        ),
                ),
        );

    if is_active {
        card_row = card_row.child(
            Button::new("Revoke")
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| s.revoke_seat(&revoke_id, tx))
                .build(k)
                .key("revoke-btn"),
        );
    }

    card_row
}

fn status_badge(status: &str, k: &Kit) -> El {
    let (variant, icon) = match status {
        "active" => (BadgeVariant::Success, &icons::raw::CIRCLE_CHECK),
        "revoked" => (BadgeVariant::Danger, &icons::raw::CIRCLE_X),
        _ => (BadgeVariant::Warning, &icons::raw::TRIANGLE_ALERT),
    };
    Badge::new(status)
        .variant(variant)
        .icon(icon)
        .truncate()
        .build(k)
        .max_w_full()
}

fn build_grant_seat_modal(unlocked: &ZeroizingVaultState, k: &Kit, layer: &mut Vec<El>) {
    let modal = &unlocked.seat_modal;
    let cloud_warning = modal.current_cloud_warning();

    let mut form = col().key("seats/modal-form").w_full().gap(12.0);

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

    form = form.child(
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

    // Mandatory BP-48 Cloud Model Disclosure Warning (`"seats/cloud-warning"`)
    if let Some(warning_text) = cloud_warning {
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

    // Permissions & TTL
    form = form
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
                .child(
                    Badge::new(format!("{} scoped item(s)", modal.selected_item_ids.len()))
                        .variant(BadgeVariant::Subtle)
                        .build(k)
                        .key("seats/scope-count"),
                ),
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
        .width(540.0)
        .height(560.0)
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
    let mut picker = col().key("seats/scope-picker").w_full().gap(6.0).child(
        text("Scoped Vault Items (never grants AllTables)")
            .key("seats/scope-heading")
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );
    for entry in unlocked
        .items
        .iter()
        .filter(|e| !e.metadata.is_deleted())
        .take(6)
    {
        let item_id = entry.metadata.id;
        let checked = unlocked.seat_modal.selected_item_ids.contains(&item_id);
        picker = picker.child(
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
    picker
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
