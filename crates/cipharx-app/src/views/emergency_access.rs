// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Emergency Access view (`NavSection::EmergencyAccess`, Seam W10-S5):
//! - Guardian grant list (`EmergencyAccessManager`) with monotone CRDT status badges
//!   (`Invited`, `Confirmed`, `RecoveryRequested`, `Approved`, `Completed`, `Rejected`, `Revoked`).
//! - Invite Guardian modal (`1h..=30d` wait period presets, `ViewOnly` / `Takeover` level).
//! - Owner Approve Early, Reject Request, and Revoke Grant actions.
//! - **Owner Ruling (Zero Key Escrow Ever):** Explicitly documents that waiting periods are
//!   enforced by the guardian's and owner's CiphArx apps over the synced Private Base CRDT grant
//!   table — never by a server or key escrow — and that the owner can reject or revoke during
//!   the waiting period.

use cipharx_store::{EmergencyAccessLevel, EmergencyGrantRecord, EmergencyGrantStatus};
use cipharx_theme::{CipharxExt, Kit, icons};
use rune::{Color, El, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Field, SegmentedControl, TextInput,
};

use crate::feature_views_state::{
    FeatureViewsCommand, dispatch_feature_views_command, submit_invite_emergency_guardian,
};
use crate::responsive_state::MOBILE_TOUCH_TARGET_PT;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{FieldCard, FieldRow, PillTone, status_pill};

/// Wait-period presets (`1h..=30d`, matching `MIN_EMERGENCY_WAIT_SECS..=MAX_EMERGENCY_WAIT_SECS`).
const WAIT_PRESETS: &[(u64, &str)] = &[
    (24 * 3_600, "24h"),
    (48 * 3_600, "48h"),
    (7 * 86_400, "7d"),
    (14 * 86_400, "14d"),
    (30 * 86_400, "30d"),
];

/// Desktop Emergency Access main pane (`NavSection::EmergencyAccess`, Seam W10-S5).
#[must_use]
pub fn main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let _ = state;
    let body = emergency_access_body(unlocked, false, k, ext);
    mount_invite_dialog(unlocked, k, layer);

    col()
        .key("emergency-access/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(
            col()
                .key("emergency-access/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

/// Compact mobile Emergency Access view (`>= 44 pt` hit targets, zero desktop drag strip).
#[must_use]
pub fn compact_main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let _ = state;
    let body = emergency_access_body(unlocked, true, k, ext);
    mount_invite_dialog(unlocked, k, layer);

    col()
        .key("emergency-access/compact-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(
            col()
                .key("emergency-access/compact-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

/// Desktop right-hand inspector showing selected guardian grant details and owner controls.
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let ea = &unlocked.feature_views.emergency_access;
    let selected = ea
        .selected_grant_id
        .and_then(|id| ea.grants.iter().find(|g| g.grant_id == id))
        .or_else(|| ea.grants.first());

    let mut stack = col()
        .key("emergency-access/inspector-body")
        .w_full()
        .px(24.0)
        .py(16.0)
        .gap(12.0);

    if let Some(grant) = selected {
        let grant_id = grant.grant_id;
        let (status_label, status_tone) = grant_status_badge(grant.status);
        let level_label = access_level_label(grant.access_level);

        stack = stack.child(
            FieldCard::new("emergency-access/inspector-card")
                .title(grant.guardian_label.clone())
                .gap(8.0)
                .child(
                    FieldRow::new(
                        "emergency-access/inspector/status",
                        "status",
                        status_pill(
                            "emergency-access/inspector/status-pill",
                            status_label,
                            Some(&icons::raw::SHIELD),
                            status_tone,
                            k,
                            ext,
                        ),
                    )
                    .build(k),
                )
                .child(
                    FieldRow::new(
                        "emergency-access/inspector/guardian-id",
                        "guardian",
                        text(grant.guardian_id.as_str())
                            .key("emergency-access/inspector/guardian-id-val")
                            .font(ext.secret_mono)
                            .color(k.c.text_strong)
                            .selectable(true)
                            .wrap()
                            .w_full(),
                    )
                    .build(k),
                )
                .child(
                    FieldRow::new(
                        "emergency-access/inspector/level",
                        "access",
                        text(level_label)
                            .key("emergency-access/inspector/level-val")
                            .font(k.ty.ui)
                            .color(k.c.text_strong),
                    )
                    .build(k),
                )
                .child(
                    FieldRow::new(
                        "emergency-access/inspector/wait",
                        "wait period",
                        text(format_wait_duration(grant.wait_period_secs))
                            .key("emergency-access/inspector/wait-val")
                            .font(k.ty.ui)
                            .color(k.c.text_strong),
                    )
                    .build(k),
                )
                .child(
                    FieldRow::new(
                        "emergency-access/inspector/envelope",
                        "pq envelope",
                        text(if grant.has_sealed_envelope {
                            "X-Wing + ML-DSA-65 sealed envelope stored"
                        } else {
                            "Awaiting guardian X-Wing key confirmation"
                        })
                        .key("emergency-access/inspector/envelope-val")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                    )
                    .build(k),
                )
                .build(k, ext),
        );

        let mut actions = row()
            .key("emergency-access/inspector-actions")
            .w_full()
            .gap(8.0)
            .flex_wrap();

        if grant.status == EmergencyGrantStatus::RecoveryRequested {
            actions = actions
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Approve Now")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .icon(&icons::raw::CHECK)
                            .press_on_return(true)
                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                if let Some(u) = s.unlocked_mut() {
                                    u.feature_views.emergency_access.busy = true;
                                }
                                dispatch_feature_views_command(
                                    s,
                                    FeatureViewsCommand::ApproveEmergencyGrant { grant_id },
                                    tx,
                                );
                            }),
                        ea.busy,
                        ButtonVariant::Contrast,
                        k,
                    )
                    .build(k)
                    .key("emergency-access/approve-btn")
                    .radius(8.0),
                )
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Reject Request")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Regular)
                            .icon(&icons::raw::X)
                            .press_on_return(true)
                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                if let Some(u) = s.unlocked_mut() {
                                    u.feature_views.emergency_access.busy = true;
                                }
                                dispatch_feature_views_command(
                                    s,
                                    FeatureViewsCommand::RejectEmergencyGrant { grant_id },
                                    tx,
                                );
                            }),
                        ea.busy,
                        ButtonVariant::Danger,
                        k,
                    )
                    .build(k)
                    .key("emergency-access/reject-btn")
                    .radius(8.0),
                );
        }

        if !matches!(
            grant.status,
            EmergencyGrantStatus::Revoked | EmergencyGrantStatus::Rejected
        ) {
            actions = actions.child(
                crate::views::components::scroll_safe_disabled(
                    Button::new("Revoke Grant")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::TRASH)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.emergency_access.busy = true;
                            }
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::RevokeEmergencyGrant { grant_id },
                                tx,
                            );
                        }),
                    ea.busy,
                    ButtonVariant::Outline,
                    k,
                )
                .build(k)
                .key("emergency-access/revoke-btn")
                .radius(8.0),
            );
        }

        stack = stack.child(actions);
    } else {
        stack = stack.child(
            FieldCard::new("emergency-access/inspector-empty")
                .gap(6.0)
                .child(
                    text("No emergency guardian selected")
                        .key("emergency-access/inspector-empty-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text("Invite a trusted person to configure client-enforced Emergency Access.")
                        .key("emergency-access/inspector-empty-desc")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full(),
                )
                .build(k, ext),
        );
    }

    stack = stack.child(no_escrow_callout("emergency-access/inspector-no-escrow", k));

    col()
        .key("emergency-access/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .radial_gradient(
            [0.92, 0.04],
            320.0,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(
            col()
                .key("emergency-access/inspector-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(stack),
        )
}

fn emergency_access_body(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let ea = &unlocked.feature_views.emergency_access;
    let pad_x = if compact { 14.0 } else { 24.0 };

    let header = row()
        .key("emergency-access/header")
        .w_full()
        .gap(12.0)
        .items_center()
        .justify_between()
        .no_window_drag()
        .child(
            col()
                .key("emergency-access/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text("Emergency Access")
                        .key("emergency-access/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text("Trusted guardians protected by post-quantum X-Wing envelopes and client-enforced waiting periods.")
                        .key("emergency-access/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("emergency-access/header-actions")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Refresh")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::REFRESH_CW)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.emergency_access.busy = true;
                            }
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::RefreshEmergencyAccess,
                                tx,
                            );
                        })
                        .build(k)
                        .key("emergency-access/refresh-btn")
                        .radius(8.0),
                )
                .child(
                    Button::new("Invite Guardian")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::PLUS)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.emergency_access.invite_modal_open = true;
                                u.feature_views.emergency_access.error_message = None;
                            }
                        })
                        .build(k)
                        .key("emergency-access/invite-btn")
                        .min_h(if compact { MOBILE_TOUCH_TARGET_PT } else { 36.0 })
                        .radius(8.0),
                ),
        );

    let mut stack = col()
        .key("emergency-access/body")
        .w_full()
        .px(pad_x)
        .py(16.0)
        .gap(14.0)
        .child(header);
    if compact {
        stack = stack.child(no_escrow_callout("emergency-access/no-escrow-callout", k));
    }

    if let Some(err) = &ea.error_message {
        stack = stack.child(
            Callout::danger()
                .title("Emergency Access Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("emergency-access/error-callout"),
        );
    }

    let mut list_card = FieldCard::new("emergency-access/grants-card")
        .title(format!("Trusted Guardians ({})", ea.grants.len()))
        .gap(8.0);

    if ea.grants.is_empty() {
        list_card = list_card.child(
            text("No emergency guardians configured yet. Invite a guardian to prepare offline PQ recovery.")
                .key("emergency-access/grants-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    } else {
        for grant in &ea.grants {
            let selected = ea.selected_grant_id == Some(grant.grant_id);
            list_card = list_card.child(guardian_row(grant, selected, compact, k, ext));
        }
    }

    stack = stack.child(list_card.build(k, ext));

    // On compact viewports (single pane without desktop inspector), show selected grant actions cleanly below the list
    if compact
        && let Some(selected) = ea
            .selected_grant_id
            .and_then(|id| ea.grants.iter().find(|g| g.grant_id == id))
            .or_else(|| ea.grants.first())
    {
        let grant_id = selected.grant_id;
        let mut action_row = row()
            .key("emergency-access/compact-actions")
            .w_full()
            .gap(8.0)
            .flex_wrap();
        if selected.status == EmergencyGrantStatus::RecoveryRequested {
            action_row = action_row
                .child(
                    Button::new("Approve Now")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::ApproveEmergencyGrant { grant_id },
                                tx,
                            );
                        })
                        .build(k)
                        .key("emergency-access/compact-approve-btn")
                        .min_h(MOBILE_TOUCH_TARGET_PT)
                        .radius(8.0),
                )
                .child(
                    Button::new("Reject")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Regular)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::RejectEmergencyGrant { grant_id },
                                tx,
                            );
                        })
                        .build(k)
                        .key("emergency-access/compact-reject-btn")
                        .min_h(MOBILE_TOUCH_TARGET_PT)
                        .radius(8.0),
                );
        }
        if !matches!(
            selected.status,
            EmergencyGrantStatus::Revoked | EmergencyGrantStatus::Rejected
        ) {
            action_row = action_row.child(
                Button::new("Revoke Grant")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        dispatch_feature_views_command(
                            s,
                            FeatureViewsCommand::RevokeEmergencyGrant { grant_id },
                            tx,
                        );
                    })
                    .build(k)
                    .key("emergency-access/compact-revoke-btn")
                    .min_h(MOBILE_TOUCH_TARGET_PT)
                    .radius(8.0),
            );
        }
        stack = stack.child(
            FieldCard::new("emergency-access/compact-selected-card")
                .title(format!("Actions for {}", selected.guardian_label))
                .gap(8.0)
                .child(action_row)
                .build(k, ext),
        );
    }

    stack
}

fn guardian_row(
    grant: &EmergencyGrantRecord,
    selected: bool,
    compact: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let grant_id = grant.grant_id;
    let row_key = format!("emergency-access/grant/{grant_id}");
    let (status_label, status_tone) = grant_status_badge(grant.status);
    let subtitle = format!(
        "{} · Wait {} · {}",
        access_level_label(grant.access_level),
        format_wait_duration(grant.wait_period_secs),
        grant.guardian_id
    );

    // Single interactive button row (zero nested interactive controls — WCAG 4.1.2)
    let mut r = row()
        .key(row_key.clone())
        .w_full()
        .min_h(if compact {
            MOBILE_TOUCH_TARGET_PT
        } else {
            52.0
        })
        .px(12.0)
        .py(8.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(8.0)
        .fill(if selected { k.c.layer_02 } else { k.c.bg_base })
        .border(
            1.0,
            if selected {
                k.c.text_accent
            } else {
                k.c.border_muted
            },
        )
        .focusable(true)
        .press_on_return()
        .role("button")
        .a11y_selected(selected)
        .label(format!("{}, {}", grant.guardian_label, status_label))
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.feature_views.emergency_access.selected_grant_id = Some(grant_id);
            }
        });

    r = r
        .child(
            col()
                .key(format!("{row_key}/copy"))
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(grant.guardian_label.as_str())
                        .key(format!("{row_key}/label"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(subtitle)
                        .key(format!("{row_key}/meta"))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(status_pill(
            format!("{row_key}/status-pill"),
            status_label,
            None,
            status_tone,
            k,
            ext,
        ));

    r
}

fn no_escrow_callout(key: &'static str, k: &Kit) -> El {
    Callout::info()
        .title("Client-Enforced Waiting Period — Zero Key Escrow")
        .description(
            "No key escrow, ever. Emergency Access waiting periods are enforced by your and your \
             guardian's CiphArx apps over the synced Private Base CRDT grant table — never by a \
             server. You can reject or revoke any request before its waiting period elapses.",
        )
        .build(k)
        .key(key)
}

fn mount_invite_dialog(unlocked: &ZeroizingVaultState, k: &Kit, layer: &mut Vec<El>) {
    let ea = &unlocked.feature_views.emergency_access;
    if !ea.invite_modal_open {
        return;
    }

    let level_idx = match ea.invite_level {
        EmergencyAccessLevel::ViewOnly => 0,
        EmergencyAccessLevel::Takeover => 1,
    };

    let mut wait_pills = row()
        .key("emergency-access/invite-wait-presets")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for &(secs, label) in WAIT_PRESETS {
        let active = ea.invite_wait_secs == secs;
        wait_pills = wait_pills.child(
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
                        u.feature_views.emergency_access.invite_wait_secs = secs;
                    }
                })
                .build(k)
                .key(format!("emergency-access/wait-preset/{label}"))
                .radius(6.0),
        );
    }

    let body = col()
        .key("emergency-access/invite-form")
        .w_full()
        .gap(12.0)
        .child(
            Field::new()
                .label("Guardian Display Label")
                .control(
                    TextInput::new(&ea.invite_label_edit)
                        .label("Guardian Display Label")
                        .placeholder("e.g. Dana Patel (Spouse)")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.feature_views.emergency_access.invite_label_edit)
                        })
                        .build(k)
                        .key("emergency-access/invite-label-input"),
                )
                .build(k)
                .key("emergency-access/invite-label-field"),
        )
        .child(
            Field::new()
                .label("Guardian Identity / Share Address")
                .control(
                    TextInput::new(&ea.invite_guardian_id_edit)
                        .label("Guardian Identity")
                        .placeholder("privatebase://addr/v1/... or email")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| {
                                &mut u.feature_views.emergency_access.invite_guardian_id_edit
                            })
                        })
                        .build(k)
                        .key("emergency-access/invite-id-input"),
                )
                .build(k)
                .key("emergency-access/invite-id-field"),
        )
        .child(
            Field::new()
                .label("Access Level")
                .control(
                    SegmentedControl::new(&["View Only", "Full Takeover"], Some(level_idx))
                        .key("emergency-access/invite-level-seg")
                        .width(None)
                        .label("Access Level")
                        .on_pick(|s: &mut AppState, idx: usize, _tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.emergency_access.invite_level = if idx == 0 {
                                    EmergencyAccessLevel::ViewOnly
                                } else {
                                    EmergencyAccessLevel::Takeover
                                };
                            }
                        })
                        .build(k),
                )
                .build(k)
                .key("emergency-access/invite-level-field"),
        )
        .child(
            Field::new()
                .label("Client-Enforced Waiting Period")
                .control(wait_pills)
                .build(k)
                .key("emergency-access/invite-wait-field"),
        );

    Dialog::new("emergency-access/invite-modal", "Invite Emergency Guardian")
        .content_key("emergency-access/invite-modal")
        .description(
            "Your guardian receives an X-Wing sealed envelope only after you confirm their key \
             and either approve their request or the client-enforced waiting period expires.",
        )
        .open(true)
        .width(460.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.feature_views.emergency_access.reset_invite_modal();
            }
        })
        .child(body)
        .footer(
            row()
                .key("emergency-access/invite-footer")
                .w_full()
                .gap(8.0)
                .justify_end()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.emergency_access.reset_invite_modal();
                            }
                        })
                        .build(k)
                        .key("emergency-access/invite-cancel-btn")
                        .radius(8.0),
                )
                .child(
                    Button::new("Send Invite")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::CHECK)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            submit_invite_emergency_guardian(s, tx);
                        })
                        .build(k)
                        .key("emergency-access/invite-submit-btn")
                        .radius(8.0),
                ),
        )
        .build(k, layer);
}

fn access_level_label(level: EmergencyAccessLevel) -> &'static str {
    match level {
        EmergencyAccessLevel::ViewOnly => "View Only",
        EmergencyAccessLevel::Takeover => "Full Takeover",
    }
}

fn grant_status_badge(status: EmergencyGrantStatus) -> (&'static str, PillTone) {
    match status {
        EmergencyGrantStatus::Invited => ("Invited", PillTone::Muted),
        EmergencyGrantStatus::Confirmed => ("Confirmed", PillTone::Success),
        EmergencyGrantStatus::RecoveryRequested => ("Recovery Requested", PillTone::Warning),
        EmergencyGrantStatus::Approved => ("Approved", PillTone::Accent),
        EmergencyGrantStatus::Completed => ("Completed", PillTone::Success),
        EmergencyGrantStatus::Rejected => ("Rejected", PillTone::Danger),
        EmergencyGrantStatus::Revoked => ("Revoked", PillTone::Danger),
    }
}

fn format_wait_duration(secs: u64) -> String {
    if secs.is_multiple_of(86_400) && secs >= 86_400 {
        let days = secs / 86_400;
        if days == 1 {
            "1 day".to_owned()
        } else {
            format!("{days} days")
        }
    } else if secs >= 3_600 {
        let hours = secs / 3_600;
        if hours == 1 {
            "1 hour".to_owned()
        } else {
            format!("{hours} hours")
        }
    } else {
        format!("{secs}s")
    }
}
