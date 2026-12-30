// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! BP-48 Unified Vault & Agent Seat Audit Trail (`rune_kit_core::Table`).
//!
//! Renders strictly metadata-only audit events combining `BasePassAgentManager::audit_trail`
//! and `VaultStore::list_activity`. Zero secrets ever enter audit rows.

use std::borrow::Cow;

use basepass_theme::{BasePassExt, Kit, icons};
use rune::{El, col, row, text};
use rune_kit_core::{Badge, BadgeVariant, Cell, Divider, Table, TableColumn};

use crate::state::{AppState, ZeroizingVaultState};

/// Render the unified Audit Trail table in the workspace main pane.
#[must_use]
pub fn view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, _ext: &BasePassExt) -> El {
    let header = row()
        .key("audit/header")
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("audit/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Vault & Agent Audit Trail")
                        .key("audit/title")
                        .font(k.ty.ui_medium)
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
        .child(
            Badge::new(format!("{} events", unlocked.audit_rows.len()))
                .variant(BadgeVariant::Subtle)
                .mono()
                .build(k)
                .key("audit/count-badge"),
        );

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
                    .font(k.ty.ui_medium)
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
            .child(table.grow(1.0).min_h(0.0))
    };

    col()
        .key("audit/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header)
        .child(Divider::horizontal().build(k).key("audit/divider"))
        .child(table_el)
}

/// Render the right-hand inspector summary for the Audit Trail section.
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let agent_events = unlocked.audit_rows.iter().filter(|r| r.is_agent).count();
    let device_events = unlocked.audit_rows.len().saturating_sub(agent_events);

    col()
        .key("audit/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .padding(20.0)
        .gap(12.0)
        .fill(k.c.bg_base)
        .child(
            text("Audit Integrity")
                .key("audit/inspector-title")
                .font(ext.display_h2)
                .color(k.c.text_strong),
        )
        .child(
            text("Every AI agent seat grant, read, write proposal, and revocation is signed with ML-DSA-65 + Ed25519 in Private Base's tamper-evident audit chain.")
                .key("audit/inspector-desc")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("audit/summary-badges")
                .gap(8.0)
                .items_center()
                .child(
                    Badge::new(format!("Agent: {agent_events}"))
                        .variant(BadgeVariant::Accent)
                        .icon(&icons::raw::BOT)
                        .build(k)
                        .key("audit/agent-count"),
                )
                .child(
                    Badge::new(format!("Device: {device_events}"))
                        .variant(BadgeVariant::Subtle)
                        .icon(&icons::raw::MONITOR)
                        .build(k)
                        .key("audit/device-count"),
                ),
        )
}
