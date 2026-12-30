// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! BP-48 Unified Vault & Agent Seat Audit Trail (`rune_kit_core::Table` on desktop,
//! recessed card list on Compact phones).
//!
//! Renders strictly metadata-only audit events combining `BasePassAgentManager::audit_trail`
//! and `VaultStore::list_activity`. Zero secrets ever enter audit rows.

use std::borrow::Cow;

use basepass_theme::{BasePassExt, Kit, icons, metrics};
use rune::{Color, El, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{ButtonVariant, Cell, Divider, Table, TableColumn};

use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::field_card::{field_card, field_row};
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::views::components::titlebar::drag_strip;
use crate::views::responsive::compact_inspector_button;

/// Render the unified Audit Trail table in the workspace main pane.
#[must_use]
pub fn view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let header = row()
        .key("audit/header")
        .w_full()
        .px(20.0)
        .pt(4.0)
        .pb(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("audit/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Audit trail")
                        .key("audit/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong),
                )
                .child(
                    text("Metadata-only history of agent seat reads, proposals, grants, and vault unlocks.")
                        .key("audit/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(status_pill(
            "audit/count-badge",
            format!("{} events", unlocked.audit_rows.len()),
            Some(&icons::raw::CLOCK),
            PillTone::Muted,
            k,
            ext,
        ));

    let table_el = if unlocked.audit_rows.is_empty() {
        col()
            .key("audit/empty")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .center()
            .padding(24.0)
            .gap(8.0)
            .child(icons::clock(28.0, k.c.icon_faint).key("audit/empty-icon"))
            .child(
                text("No audit activity recorded yet")
                    .key("audit/empty-title")
                    .font(ext.item_title)
                    .color(k.c.text_muted),
            )
    } else {
        let table = Table::new_opt(
            |s: &AppState| s.unlocked().map(|u| &u.audit_table),
            |s: &mut AppState| s.unlocked_mut().map(|u| &mut u.audit_table),
            |s: &AppState| s.unlocked().map_or(0, |u| u.audit_rows.len()),
            |s: &AppState, i| {
                s.unlocked()
                    .and_then(|u| u.audit_rows.get(i))
                    .map_or(Cow::Borrowed("audit/missing"), |r| {
                        Cow::Borrowed(r.row_key.as_str())
                    })
            },
        )
        .key("audit/table")
        .name("Vault and Agent Seat Audit Trail")
        .zebra(true)
        .column(TableColumn::new("time", "Time").width(84.0).min(72.0))
        .column(TableColumn::new("actor", "Actor").flex(1.2).min(110.0))
        .column(TableColumn::new("action", "Action").width(110.0).min(88.0))
        .column(TableColumn::new("target", "Target").flex(1.6).min(120.0))
        .cell(|s: &AppState, i, col_id| {
            let Some(row) = s.unlocked().and_then(|u| u.audit_rows.get(i)) else {
                return Cell::text("");
            };
            match col_id {
                "time" => Cell::text(&row.time_label).mono().muted(),
                "actor" => Cell::text(&row.actor),
                "action" => Cell::text(&row.action).mono(),
                _ => Cell::text(&row.target).muted(),
            }
        })
        .build(state, k);

        col()
            .key("audit/table-wrap")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .padding(16.0)
            .child(
                col()
                    .key("audit/table-card")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .radius(10.0)
                    .fill(k.c.bg_base)
                    .border(1.0, card_border(k))
                    .child(table.grow(1.0).min_h(0.0)),
            )
    };

    col()
        .key("audit/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(drag_strip("audit/titlebar-drag", 0.0))
        .child(header)
        .child(Divider::horizontal().build(k).key("audit/divider"))
        .child(table_el)
}

/// Render the Compact (`< 640 pt`) phone Audit Trail card list replacing the 4-column desktop
/// `Table` (Seam W6-S6).
///
/// Renders zero-overflow vertical event cards (`>= 44 pt` touch targets, WCAG 1.4.1 icon+text
/// pills) where tapping any card or the header `"Inspector"` button pushes `MobilePane::Detail`
/// to show [`inspector_view`].
#[must_use]
pub fn compact_view(
    _state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let header = col()
        .key("audit/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            row()
                .key("audit/header-top")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .justify_between()
                .child(
                    text("Audit trail")
                        .key("audit/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(status_pill(
                    "audit/count-badge",
                    format!("{} events", unlocked.audit_rows.len()),
                    Some(&icons::raw::CLOCK),
                    PillTone::Muted,
                    k,
                    ext,
                )),
        )
        .child(
            text(
                "Metadata-only history of agent seat reads, proposals, grants, and vault unlocks.",
            )
            .key("audit/subtitle")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        )
        .child(
            row()
                .key("audit/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(compact_inspector_button(
                    "Inspector",
                    "Audit Trail",
                    &icons::raw::SHIELD_CHECK,
                    ButtonVariant::Outline,
                    k,
                )),
        );

    let body = if unlocked.audit_rows.is_empty() {
        col()
            .key("audit/empty")
            .role("status")
            .live_region(LiveRegion::Polite)
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .center()
            .padding(24.0)
            .gap(8.0)
            .child(icons::clock(28.0, k.c.icon_faint).key("audit/empty-icon"))
            .child(
                text("No audit activity recorded yet")
                    .key("audit/empty-title")
                    .font(ext.item_title)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
    } else {
        let mut list = col()
            .key("audit/list")
            .role("list")
            .label("Vault and Agent Seat Audit Trail")
            .w_full()
            .padding(14.0)
            .gap(8.0);

        for audit_row in &unlocked.audit_rows {
            let (kind_label, kind_tone, kind_icon) = if audit_row.is_agent {
                ("Agent", PillTone::Accent, &icons::raw::BOT)
            } else {
                ("Device", PillTone::Muted, &icons::raw::MONITOR)
            };
            let accessible_label = format!(
                "{} ({kind_label}): {} on {}, {}",
                audit_row.actor, audit_row.action, audit_row.target, audit_row.time_label
            );

            let card = col()
                .key(audit_row.row_key.clone())
                .role("button")
                .label(accessible_label)
                .focusable(true)
                .press_on_return()
                .w_full()
                .min_h(metrics::TOUCH_TARGET_MIN)
                .px(12.0)
                .py(10.0)
                .gap(6.0)
                .radius(10.0)
                .fill(k.c.bg_base)
                .hover_fill(k.c.hover)
                .press_fill(k.c.pressed)
                .border(1.0, card_border(k))
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.responsive.open_detail();
                    tx.announce("Opened Audit Trail details", LiveRegion::Polite);
                })
                .child(
                    row()
                        .key("head")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .justify_between()
                        .child(
                            text(audit_row.actor.as_str())
                                .key("actor")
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
                        .key("badges")
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .items_center()
                        .child(status_pill(
                            "kind-badge",
                            kind_label,
                            Some(kind_icon),
                            kind_tone,
                            k,
                            ext,
                        ))
                        .child(status_pill(
                            "action-badge",
                            audit_row.action.as_str(),
                            Some(&icons::raw::SHIELD),
                            PillTone::Muted,
                            k,
                            ext,
                        ))
                        .child(
                            text(audit_row.time_label.as_str())
                                .key("time")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint),
                        ),
                )
                .child(
                    text(audit_row.target.as_str())
                        .key("target")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            list = list.child(card);
        }

        col()
            .key("audit/scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .child(list)
    };

    col()
        .key("audit/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("audit/divider"))
        .child(body)
}

/// Render the right-hand inspector summary for the Audit Trail section.
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let agent_events = unlocked.audit_rows.iter().filter(|r| r.is_agent).count();
    let device_events = unlocked.audit_rows.len().saturating_sub(agent_events);

    let body = col()
        .key("audit/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0)
        .child(
            text("Audit Integrity")
                .key("audit/inspector-title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            field_card("audit/inspector-card")
                .title("SIGNING & COVERAGE")
                .gap(10.0)
                .child(
                    text("Every AI agent seat grant, read, write proposal, and revocation is signed with ML-DSA-65 + Ed25519 in Private Base's tamper-evident audit chain.")
                        .key("audit/inspector-desc")
                        .font(k.ty.ui)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(
                    field_row(
                        "audit/signing-row",
                        "Signature",
                        text("ML-DSA-65 + Ed25519")
                            .key("signing-alg")
                            .font(ext.secret_mono)
                            .color(k.c.text_strong)
                            .truncate()
                            .w_full(),
                    )
                    .build(k),
                )
                .child(
                    field_row(
                        "audit/scope-row",
                        "Payload",
                        text("Metadata only (zero secrets)")
                            .key("payload-policy")
                            .font(k.ty.ui_compact)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    )
                    .build(k),
                )
                .child(
                    row()
                        .key("audit/summary-badges")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .w_full()
                        .gap(8.0)
                        .flex_wrap()
                        .items_center()
                        .child(status_pill(
                            "audit/agent-count",
                            format!("Agent: {agent_events}"),
                            Some(&icons::raw::BOT),
                            PillTone::Accent,
                            k,
                            ext,
                        ))
                        .child(status_pill(
                            "audit/device-count",
                            format!("Device: {device_events}"),
                            Some(&icons::raw::MONITOR),
                            PillTone::Muted,
                            k,
                            ext,
                        )),
                )
                .build(k, ext),
        );

    col()
        .key("audit/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn card_border(k: &Kit) -> Color {
    if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}
