// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Travel Mode view (`NavSection::TravelMode`, Seam W10-S5):
//! - Per-vault `safe_for_travel` policy toggles persisted in Private Base CRDT table
//!   `travel_mode_policies` (`TravelModeManager::set_vault_safe_for_travel`).
//! - Explicit Enable / Disable Travel Mode action with zero-tombstone confirmation dialog
//!   (deletes non-travel local SQLite/WAL/SHM/sidecar files without emitting CRDT `DELETE`s).
//! - Purged-vault re-sync status cards showing non-secret local coordinates persisted in
//!   `travel-mode.json` (`0o600` on Unix).
//! - Desktop `main_view`, compact mobile `compact_main_view` (`>= 44 pt` targets), and
//!   `inspector_view`.

use cipharx_store::VaultTravelPolicy;
use cipharx_theme::{CipharxExt, Kit, icons};
use rune::{Color, El, ScrollSpec, Tx, col, el, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Dialog, Switch};

use crate::feature_views_state::{FeatureViewsCommand, dispatch_feature_views_command};
use crate::responsive_state::MOBILE_TOUCH_TARGET_PT;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{FieldCard, FieldRow, PillTone, status_pill};

/// Desktop Travel Mode main pane (`NavSection::TravelMode`, Seam W10-S5).
#[must_use]
pub fn main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let _ = state;
    let body = travel_mode_body(unlocked, false, k, ext);
    mount_confirm_dialog(unlocked, k, ext, layer);

    col()
        .key("travel-mode/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(
            col()
                .key("travel-mode/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

/// Compact mobile Travel Mode view (`>= 44 pt` hit targets, zero desktop drag strip).
#[must_use]
pub fn compact_main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let _ = state;
    let body = travel_mode_body(unlocked, true, k, ext);
    mount_confirm_dialog(unlocked, k, ext, layer);

    col()
        .key("travel-mode/compact-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(
            col()
                .key("travel-mode/compact-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

/// Desktop right-hand inspector summarizing Travel Mode guarantees & purged re-sync records.
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let tm = &unlocked.feature_views.travel_mode;
    let safe_count = tm.policies.iter().filter(|p| p.safe_for_travel).count();
    let non_safe_count = tm.policies.len().saturating_sub(safe_count);

    let mut stack = col()
        .key("travel-mode/inspector-body")
        .w_full()
        .px(24.0)
        .py(16.0)
        .gap(12.0);

    stack = stack
        .child(
            FieldCard::new("travel-mode/inspector-summary")
                .title("Travel Mode Status")
                .gap(8.0)
                .child(
                    FieldRow::new(
                        "travel-mode/inspector/state",
                        "status",
                        status_pill(
                            "travel-mode/inspector/state-pill",
                            if tm.state.active { "Active" } else { "Standby" },
                            Some(if tm.state.active {
                                &icons::raw::SHIELD_ALERT
                            } else {
                                &icons::raw::SHIELD_CHECK
                            }),
                            if tm.state.active {
                                PillTone::Warning
                            } else {
                                PillTone::Success
                            },
                            k,
                            ext,
                        ),
                    )
                    .build(k),
                )
                .child(
                    FieldRow::new(
                        "travel-mode/inspector/safe-count",
                        "safe vaults",
                        text(format!("{safe_count} marked Safe for Travel"))
                            .key("travel-mode/inspector/safe-val")
                            .font(k.ty.ui)
                            .color(k.c.text_strong),
                    )
                    .build(k),
                )
                .child(
                    FieldRow::new(
                        "travel-mode/inspector/purge-count",
                        "to purge",
                        text(format!(
                            "{non_safe_count} vault(s) removed locally when active"
                        ))
                        .key("travel-mode/inspector/purge-val")
                        .font(k.ty.ui)
                        .color(k.c.text_muted),
                    )
                    .build(k),
                )
                .child(
                    FieldRow::new(
                        "travel-mode/inspector/purged-now",
                        "purged now",
                        text(format!("{} awaiting re-sync", tm.state.purged_vaults.len()))
                            .key("travel-mode/inspector/purged-val")
                            .font(k.ty.ui)
                            .color(k.c.text_muted),
                    )
                    .build(k),
                )
                .build(k, ext),
        )
        .child(
            Callout::info()
                .title("Zero CRDT Delete Tombstones")
                .description(
                    "Enabling Travel Mode closes non-travel vaults and deletes their local SQLite, \
                     WAL/SHM, sidecar, and blob files directly on disk without issuing SQL DELETEs. \
                     Your other devices and Private Base peers remain completely unaffected.",
                )
                .build(k)
                .key("travel-mode/inspector-guarantee"),
        );

    col()
        .key("travel-mode/inspector-root")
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
                .key("travel-mode/inspector-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(stack),
        )
}

fn travel_mode_body(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let tm = &unlocked.feature_views.travel_mode;
    let pad_x = if compact { 14.0 } else { 24.0 };
    let safe_count = tm.policies.iter().filter(|p| p.safe_for_travel).count();
    let purge_candidates = tm.policies.len().saturating_sub(safe_count);

    let header = row()
        .key("travel-mode/header")
        .w_full()
        .gap(12.0)
        .items_center()
        .justify_between()
        .no_window_drag()
        .child(
            col()
                .key("travel-mode/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text("Travel Mode")
                        .key("travel-mode/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text("Temporarily purge non-travel vaults from this device while crossing borders.")
                        .key("travel-mode/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            Button::new("Refresh")
                .variant(ButtonVariant::Outline)
                .control_size(if compact {
                    ControlSize::Regular
                } else {
                    ControlSize::Small
                })
                .icon(&icons::raw::REFRESH_CW)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views.travel_mode.busy = true;
                        u.feature_views.travel_mode.error_message = None;
                    }
                    dispatch_feature_views_command(s, FeatureViewsCommand::RefreshTravelMode, tx);
                })
                .build(k)
                .key("travel-mode/refresh-btn")
                .radius(8.0),
        );

    let mut stack = col()
        .key("travel-mode/body")
        .w_full()
        .px(pad_x)
        .py(16.0)
        .gap(14.0)
        .child(header);

    if let Some(err) = &tm.error_message {
        stack = stack.child(
            Callout::danger()
                .title("Travel Mode Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("travel-mode/error-callout"),
        );
    }

    if let Some(report_msg) = &tm.last_report_message {
        stack = stack.child(
            Callout::info()
                .title("Latest Travel Mode Transition")
                .description(report_msg.clone())
                .build(k)
                .key("travel-mode/report-callout"),
        );
    }

    // Status + primary toggle card
    let status_pill_el = status_pill(
        "travel-mode/status-pill",
        if tm.state.active {
            "Travel Mode Active"
        } else {
            "Travel Mode Off"
        },
        Some(if tm.state.active {
            &icons::raw::SHIELD_ALERT
        } else {
            &icons::raw::SHIELD_CHECK
        }),
        if tm.state.active {
            PillTone::Warning
        } else {
            PillTone::Success
        },
        k,
        ext,
    );

    let toggle_btn = if tm.state.active {
        crate::views::components::scroll_safe_disabled(
            Button::new("Disable Travel Mode & Re-Sync")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::REFRESH_CW)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views.travel_mode.busy = true;
                        u.feature_views.travel_mode.error_message = None;
                    }
                    dispatch_feature_views_command(
                        s,
                        FeatureViewsCommand::ToggleTravelMode { enable: false },
                        tx,
                    );
                }),
            tm.busy,
            ButtonVariant::Contrast,
            k,
        )
        .build(k)
        .key("travel-mode/disable-btn")
        .min_h(if compact {
            MOBILE_TOUCH_TARGET_PT
        } else {
            36.0
        })
        .radius(8.0)
    } else {
        crate::views::components::scroll_safe_disabled(
            Button::new("Enable Travel Mode")
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::SHIELD_ALERT)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views.travel_mode.confirm_enable_open = true;
                    }
                }),
            tm.busy || safe_count == 0,
            ButtonVariant::Danger,
            k,
        )
        .build(k)
        .key("travel-mode/enable-btn")
        .min_h(if compact {
            MOBILE_TOUCH_TARGET_PT
        } else {
            36.0
        })
        .radius(8.0)
    };

    let status_desc = if tm.state.active {
        format!(
            "Non-travel vaults have been removed from this device ({} vault(s) ready to re-sync when disabled).",
            tm.state.purged_vaults.len()
        )
    } else if safe_count == 0 {
        "Mark at least one vault as Safe for Travel before enabling Travel Mode.".to_owned()
    } else {
        format!(
            "{safe_count} vault(s) stay available while traveling; {purge_candidates} vault(s) will be removed locally with zero CRDT tombstones."
        )
    };

    let status_card = FieldCard::new("travel-mode/status-card")
        .gap(10.0)
        .child(
            row()
                .key("travel-mode/status-row")
                .w_full()
                .gap(10.0)
                .items_center()
                .justify_between()
                .child(status_pill_el)
                .child(toggle_btn),
        )
        .child(
            text(status_desc)
                .key("travel-mode/status-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .build(k, ext);
    stack = stack.child(status_card);

    // Per-vault Safe for Travel policy toggles (non-clickable row wrapper -> single Switch control)
    let mut policies_card = FieldCard::new("travel-mode/policies-card")
        .title("Vault Travel Safety Policies")
        .gap(8.0);

    if tm.policies.is_empty() {
        policies_card = policies_card.child(
            text("No vault policies loaded yet. Select Refresh to load policies from this vault.")
                .key("travel-mode/policies-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    } else {
        let divider_color = if k.is_increased_contrast() {
            k.c.border_base
        } else {
            k.c.border_muted
        };
        for (idx, policy) in tm.policies.iter().enumerate() {
            if idx > 0 {
                policies_card = policies_card.child(
                    el().key(format!("travel-mode/policy-div-{idx}"))
                        .w_full()
                        .h(1.0)
                        .fill(divider_color)
                        .a11y_hidden(),
                );
            }
            policies_card = policies_card.child(policy_row(policy, compact, k, ext));
        }
    }
    stack = stack.child(policies_card.build(k, ext));

    // Purged vaults awaiting re-sync when Travel Mode is active
    if !tm.state.purged_vaults.is_empty() {
        let mut purged_card = FieldCard::new("travel-mode/purged-card")
            .title("Purged Vaults (Re-Sync Coordinates Retained)")
            .gap(8.0);
        for rec in &tm.state.purged_vaults {
            purged_card = purged_card.child(
                row()
                    .key(format!("travel-mode/purged/{}", rec.vault_id))
                    .w_full()
                    .gap(10.0)
                    .items_center()
                    .justify_between()
                    .py(4.0)
                    .child(
                        col()
                            .key(format!("travel-mode/purged/{}/copy", rec.vault_id))
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(rec.vault_name.as_str())
                                    .key(format!("travel-mode/purged/{}/name", rec.vault_id))
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_strong)
                                    .truncate()
                                    .w_full(),
                            )
                            .child(
                                text(format!(
                                    "Local files removed · {} peer(s) saved for automatic re-sync",
                                    rec.resync_peers.len()
                                ))
                                .key(format!("travel-mode/purged/{}/meta", rec.vault_id))
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full(),
                            ),
                    )
                    .child(status_pill(
                        format!("travel-mode/purged/{}/pill", rec.vault_id),
                        "Purged locally",
                        Some(&icons::raw::WIFI_OFF),
                        PillTone::Muted,
                        k,
                        ext,
                    )),
            );
        }
        stack = stack.child(purged_card.build(k, ext));
    }

    stack
}

fn policy_row(policy: &VaultTravelPolicy, compact: bool, k: &Kit, ext: &CipharxExt) -> El {
    let vault_id = policy.vault_id;
    let vault_name = policy.vault_name.clone();
    let safe = policy.safe_for_travel;
    let row_key = format!("travel-mode/policy/{vault_id}");
    let kind_label = if policy.share_id.is_some() {
        "Shared Vault"
    } else {
        "Personal Vault"
    };

    row()
        .key(row_key.clone())
        .w_full()
        .min_h(if compact {
            MOBILE_TOUCH_TARGET_PT
        } else {
            40.0
        })
        .py(4.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key(format!("{row_key}/copy"))
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(policy.vault_name.as_str())
                        .key(format!("{row_key}/name"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(format!(
                        "{kind_label} · {}",
                        if safe {
                            "Stays on device during travel"
                        } else {
                            "Purged locally when Travel Mode is enabled"
                        }
                    ))
                    .key(format!("{row_key}/desc"))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
                ),
        )
        .child(
            row()
                .key(format!("{row_key}/controls"))
                .gap(8.0)
                .items_center()
                .child(status_pill(
                    format!("{row_key}/pill"),
                    if safe { "Safe" } else { "Purge" },
                    None,
                    if safe {
                        PillTone::Success
                    } else {
                        PillTone::Warning
                    },
                    k,
                    ext,
                ))
                .child(
                    Switch::new(safe)
                        .label("Safe")
                        .on_toggle_tx(move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::SetVaultTravelSafe {
                                    vault_id,
                                    vault_name: vault_name.clone(),
                                    safe: !safe,
                                },
                                tx,
                            );
                        })
                        .build(k)
                        .key(format!("{row_key}/switch")),
                ),
        )
}

fn mount_confirm_dialog(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    _ext: &CipharxExt,
    layer: &mut Vec<El>,
) {
    let tm = &unlocked.feature_views.travel_mode;
    if !tm.confirm_enable_open {
        return;
    }

    let purge_names: Vec<&str> = tm
        .policies
        .iter()
        .filter(|p| !p.safe_for_travel)
        .map(|p| p.vault_name.as_str())
        .collect();
    let desc = if purge_names.is_empty() {
        "All vaults are currently marked Safe for Travel. Enabling Travel Mode activates the \
         local travel manifest without deleting any vault files."
            .to_owned()
    } else {
        format!(
            "The following non-travel vault(s) will be closed and removed locally from this \
             device with zero CRDT delete tombstones: {}. They will re-sync automatically from \
             Private Base when you disable Travel Mode.",
            purge_names.join(", ")
        )
    };

    Dialog::new("travel-mode/confirm-dialog", "Enable Travel Mode?")
        .content_key("travel-mode/confirm-dialog")
        .description(desc)
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.feature_views.travel_mode.confirm_enable_open = false;
            }
        })
        .footer(
            row()
                .key("travel-mode/confirm-footer")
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
                                u.feature_views.travel_mode.confirm_enable_open = false;
                            }
                        })
                        .build(k)
                        .key("travel-mode/confirm-cancel-btn")
                        .radius(8.0),
                )
                .child(
                    Button::new("Enable & Purge Locally")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::SHIELD_ALERT)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.travel_mode.confirm_enable_open = false;
                                u.feature_views.travel_mode.busy = true;
                                u.feature_views.travel_mode.error_message = None;
                            }
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::ToggleTravelMode { enable: true },
                                tx,
                            );
                        })
                        .build(k)
                        .key("travel-mode/confirm-enable-btn")
                        .radius(8.0),
                ),
        )
        .build(k, layer);
}
