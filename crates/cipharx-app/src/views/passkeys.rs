// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Passkeys management views (`"passkeys/root"`, `"passkeys/titlebar-drag"`,
//! `"passkeys/filter-bar"`, `"passkeys/list"`, `"passkeys/inspector-root"`).
//!
//! Displays standalone and login-attached WebAuthn / FIDO2 passkeys grouped by Relying Party
//! with `AvatarSize::Sm` domain monograms, clearly distinguishing post-quantum `ML-DSA-65` /
//! `ML-DSA-44` credentials from classical `ES256` / `EdDSA` fallbacks (icon + text pills per
//! WCAG 1.4.1), monotone `sign_count`, WebAuthn Level 3 backup flags (`BE` / `BS`), PRF status,
//! and a direct jump button to the owning vault item. Private key COSE bytes and PRF seeds are
//! never exposed to the UI.

use std::collections::BTreeMap;

use cipharx_core::passkey::PasskeyAlgorithm;
use cipharx_theme::{CipharxExt, Kit, icons, metrics};
use rune::{Color, El, FileDialogOptions, Icon, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Divider, IconButton, IconButtonVariant, Switch,
    TextInput,
};

use crate::feature_views_state::{
    FeatureViewsCommand, PasskeyInventoryEntry, dispatch_feature_views_command,
};
use crate::state::{AppState, NavSection, ZeroizingVaultState};
use crate::views::components::avatar::{AvatarSize, monogram_avatar};
use crate::views::components::field_card::{field_card, field_row};
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::views::responsive::{
    compact_button, compact_icon_button, compact_inspector_button, compact_switch_row,
};

/// Render the Passkeys inventory main pane (Seam W4-S5 frozen signature).
#[must_use]
pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let pk_state = &unlocked.feature_views.passkeys;
    let needle = pk_state.rp_filter_edit.text.trim().to_ascii_lowercase();

    let pq_total = pk_state
        .entries
        .iter()
        .filter(|e| e.passkey.algorithm.is_post_quantum())
        .count();
    let classical_total = pk_state.entries.len().saturating_sub(pq_total);

    let filtered: Vec<&PasskeyInventoryEntry> = pk_state
        .entries
        .iter()
        .filter(|entry| {
            if pk_state.pq_only_filter && !entry.passkey.algorithm.is_post_quantum() {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            entry.passkey.rp_id.to_ascii_lowercase().contains(&needle)
                || entry.item_title.to_ascii_lowercase().contains(&needle)
                || entry
                    .passkey
                    .user_name
                    .as_deref()
                    .is_some_and(|u| u.to_ascii_lowercase().contains(&needle))
                || entry
                    .passkey
                    .rp_name
                    .as_deref()
                    .is_some_and(|r| r.to_ascii_lowercase().contains(&needle))
        })
        .collect();

    let header = row()
        .key("passkeys/header")
        .w_full()
        .px(20.0)
        .pt(4.0)
        .pb(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("passkeys/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Passkeys")
                        .key("passkeys/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong),
                )
                .child(
                    text("Synced WebAuthn / FIDO2 passkeys; ML-DSA-65 / ML-DSA-44 preferred when offered by RP.")
                        .key("passkeys/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("passkeys/header-actions")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Export Metadata")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::DOWNLOAD)
                        .disabled(pk_state.entries.is_empty())
                        .press_on_return(true)
                        .on_press(|_s: &mut AppState, tx: &mut Tx| {
                            trigger_export_passkeys_metadata(tx);
                        })
                        .build(k)
                        .key("passkeys/export-metadata-btn"),
                )
                .child(
                    IconButton::new(&icons::raw::REFRESH_CW)
                        .variant(IconButtonVariant::GhostMuted)
                        .label("Refresh Passkeys")
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            dispatch_feature_views_command(s, FeatureViewsCommand::RefreshPasskeys, tx);
                        })
                        .build(k)
                        .key("passkeys/refresh-btn"),
                ),
        );

    let filter_bar = col()
        .key("passkeys/filter-bar")
        .w_full()
        .px(20.0)
        .py(10.0)
        .gap(8.0)
        .child(
            row()
                .key("passkeys/filter-controls")
                .w_full()
                .gap(10.0)
                .items_center()
                .flex_wrap()
                .child(
                    TextInput::new(&pk_state.rp_filter_edit)
                        .leading_icon(&icons::raw::SEARCH)
                        .placeholder("Filter by Relying Party or account...")
                        .label("Filter passkeys")
                        .clear_button()
                        .width(Some(240.0))
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.feature_views.passkeys.rp_filter_edit)
                        })
                        .on_action(|s: &mut AppState, _tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views
                                    .passkeys
                                    .rp_filter_edit
                                    .replace_text(String::new());
                            }
                        })
                        .build(k)
                        .key("passkeys/rp-filter-input"),
                )
                .child(
                    Switch::new(pk_state.pq_only_filter)
                        .label("Post-quantum only (ML-DSA)")
                        .on_toggle(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.passkeys.pq_only_filter =
                                    !u.feature_views.passkeys.pq_only_filter;
                            }
                        })
                        .build(k)
                        .key("passkeys/pq-only-switch"),
                ),
        )
        .child(
            row()
                .key("passkeys/summary-badges")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .child(status_pill(
                    "total",
                    format!("{} Total", pk_state.entries.len()),
                    Some(&icons::raw::FINGERPRINT_PATTERN),
                    PillTone::Muted,
                    k,
                    ext,
                ))
                .child(status_pill(
                    "pq-count",
                    format!("{pq_total} PQ ML-DSA"),
                    Some(&icons::raw::SHIELD_CHECK),
                    if pq_total > 0 {
                        PillTone::Success
                    } else {
                        PillTone::Muted
                    },
                    k,
                    ext,
                ))
                .child(status_pill(
                    "classical-count",
                    format!("{classical_total} Classical"),
                    Some(&icons::raw::KEY_ROUND),
                    PillTone::Muted,
                    k,
                    ext,
                )),
        );

    let mut list_col = col()
        .key("passkeys/list")
        .role("list")
        .label("Synced passkeys")
        .w_full()
        .padding(20.0)
        .gap(12.0);

    if filtered.is_empty() {
        list_col = list_col.child(
            field_card("passkeys/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("passkeys/empty-inner")
                        .w_full()
                        .py(12.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::fingerprint_pattern(28.0, k.c.icon_faint).key("empty-icon"))
                        .child(
                            text("No passkeys match this filter")
                                .key("empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text("Passkeys created via CiphArx browser integration or imported from Bitwarden, Proton Pass, KeePass, or FIDO CXF appear here grouped by Relying Party.")
                                .key("empty-desc")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        let mut by_rp: BTreeMap<&str, Vec<&PasskeyInventoryEntry>> = BTreeMap::new();
        for entry in filtered {
            by_rp
                .entry(entry.passkey.rp_id.as_str())
                .or_default()
                .push(entry);
        }

        for (rp_id, group_entries) in by_rp {
            let rp_display = group_entries
                .first()
                .and_then(|e| e.passkey.rp_name.as_deref())
                .filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case(rp_id));
            let group_heading = match rp_display {
                Some(name) => format!("{rp_id} — {name}"),
                None => rp_id.to_owned(),
            };

            let mut group_col = col()
                .key(format!("passkeys/rp-group/{rp_id}"))
                .w_full()
                .gap(6.0)
                .child(
                    row()
                        .key("rp-header")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .justify_between()
                        .child(
                            row()
                                .key("rp-title-group")
                                .gap(6.0)
                                .items_center()
                                .grow(1.0)
                                .min_w(0.0)
                                .child(icons::globe(14.0, k.c.icon_accent).key("icon"))
                                .child(
                                    text(group_heading)
                                        .key("rp-id")
                                        .font(ext.section_label)
                                        .color(k.c.text_faint)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(0.0),
                                ),
                        )
                        .child(status_pill(
                            "rp-count",
                            group_entries.len().to_string(),
                            None,
                            PillTone::Muted,
                            k,
                            ext,
                        )),
                );

            for entry in group_entries {
                let cred_hex = entry.credential_id_hex();
                let selected =
                    pk_state.selected_credential_id_hex.as_deref() == Some(cred_hex.as_str());
                group_col = group_col.child(passkey_row(entry, &cred_hex, selected, k, ext));
            }
            list_col = list_col.child(group_col);
        }
    }

    col()
        .key("passkeys/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("passkeys/divider-top"))
        .child(filter_bar)
        .child(
            Divider::horizontal()
                .build(k)
                .key("passkeys/divider-filter"),
        )
        .child(
            col()
                .key("passkeys/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

/// Render the Compact (`< 640 pt`) phone Passkeys inventory main pane (Seam W6-S6).
///
/// Uses full-width filter input, wrapped ML-DSA toggle row, `>= 44 pt` passkey cards with
/// domain monograms and PQ / Classical icon+text pills, and pushes `MobilePane::Detail` on
/// card tap or via `"responsive/open-inspector-btn"`.
#[must_use]
pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let pk_state = &unlocked.feature_views.passkeys;
    let needle = pk_state.rp_filter_edit.text.trim().to_ascii_lowercase();

    let pq_total = pk_state
        .entries
        .iter()
        .filter(|e| e.passkey.algorithm.is_post_quantum())
        .count();
    let classical_total = pk_state.entries.len().saturating_sub(pq_total);

    let filtered: Vec<&PasskeyInventoryEntry> = pk_state
        .entries
        .iter()
        .filter(|entry| {
            if pk_state.pq_only_filter && !entry.passkey.algorithm.is_post_quantum() {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            entry.passkey.rp_id.to_ascii_lowercase().contains(&needle)
                || entry.item_title.to_ascii_lowercase().contains(&needle)
                || entry
                    .passkey
                    .user_name
                    .as_deref()
                    .is_some_and(|u| u.to_ascii_lowercase().contains(&needle))
                || entry
                    .passkey
                    .rp_name
                    .as_deref()
                    .is_some_and(|r| r.to_ascii_lowercase().contains(&needle))
        })
        .collect();

    let header = col()
        .key("passkeys/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Passkeys")
                .key("passkeys/title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Synced WebAuthn / FIDO2 passkeys; ML-DSA-65 / ML-DSA-44 preferred when offered by RP.")
                .key("passkeys/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("passkeys/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(compact_button(
                    "Export Metadata",
                    ButtonVariant::Outline,
                    Some(&icons::raw::DOWNLOAD),
                    pk_state.entries.is_empty(),
                    k,
                    |_s: &mut AppState, tx: &mut Tx| {
                        trigger_export_passkeys_metadata(tx);
                    },
                )
                .key("passkeys/export-metadata-btn"))
                .child(compact_icon_button(
                    "passkeys/refresh-btn",
                    &icons::raw::REFRESH_CW,
                    "Refresh Passkeys",
                    k.c.icon_muted,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        dispatch_feature_views_command(s, FeatureViewsCommand::RefreshPasskeys, tx);
                    },
                ))
                .child(compact_inspector_button(
                    "Details",
                    "Passkeys",
                    &icons::raw::KEY_ROUND,
                    ButtonVariant::Outline,
                    k,
                )),
        );

    let filter_bar = col()
        .key("passkeys/filter-bar")
        .w_full()
        .px(14.0)
        .py(10.0)
        .gap(8.0)
        .child(
            TextInput::new(&pk_state.rp_filter_edit)
                .leading_icon(&icons::raw::SEARCH)
                .placeholder("Filter by Relying Party or account...")
                .label("Filter passkeys")
                .clear_button()
                .width(None)
                .on_edit_opt(|s: &mut AppState| {
                    s.unlocked_mut()
                        .map(|u| &mut u.feature_views.passkeys.rp_filter_edit)
                })
                .on_action(|s: &mut AppState, _tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views
                            .passkeys
                            .rp_filter_edit
                            .replace_text(String::new());
                    }
                })
                .build(k)
                .key("passkeys/rp-filter-input")
                .w_full(),
        )
        .child(compact_switch_row(
            "passkeys/pq-switch-row",
            "passkeys/pq-only-switch",
            "Post-quantum only (ML-DSA)",
            pk_state.pq_only_filter,
            k,
            |s: &mut AppState, tx: &mut Tx| {
                let enabled = if let Some(u) = s.unlocked_mut() {
                    u.feature_views.passkeys.pq_only_filter =
                        !u.feature_views.passkeys.pq_only_filter;
                    u.feature_views.passkeys.pq_only_filter
                } else {
                    false
                };
                tx.announce(
                    if enabled {
                        "Showing post-quantum ML-DSA passkeys only"
                    } else {
                        "Showing all passkeys"
                    },
                    LiveRegion::Polite,
                );
            },
        ))
        .child(
            row()
                .key("passkeys/summary-badges")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .child(status_pill(
                    "total",
                    format!("{} Total", pk_state.entries.len()),
                    Some(&icons::raw::FINGERPRINT_PATTERN),
                    PillTone::Muted,
                    k,
                    ext,
                ))
                .child(status_pill(
                    "pq-count",
                    format!("{pq_total} PQ ML-DSA"),
                    Some(&icons::raw::SHIELD_CHECK),
                    if pq_total > 0 {
                        PillTone::Success
                    } else {
                        PillTone::Muted
                    },
                    k,
                    ext,
                ))
                .child(status_pill(
                    "classical-count",
                    format!("{classical_total} Classical"),
                    Some(&icons::raw::KEY_ROUND),
                    PillTone::Muted,
                    k,
                    ext,
                )),
        );

    let mut list_col = col()
        .key("passkeys/list")
        .role("list")
        .label("Synced passkeys")
        .w_full()
        .padding(14.0)
        .gap(12.0);

    if filtered.is_empty() {
        list_col = list_col.child(
            field_card("passkeys/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("passkeys/empty-inner")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .w_full()
                        .py(8.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::fingerprint_pattern(28.0, k.c.icon_faint).key("empty-icon"))
                        .child(
                            text("No passkeys match this filter")
                                .key("empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        )
                        .child(
                            text("Passkeys created via CiphArx browser integration or imported from Bitwarden, Proton Pass, KeePass, or FIDO CXF appear here grouped by Relying Party.")
                                .key("empty-desc")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        let mut by_rp: BTreeMap<&str, Vec<&PasskeyInventoryEntry>> = BTreeMap::new();
        for entry in filtered {
            by_rp
                .entry(entry.passkey.rp_id.as_str())
                .or_default()
                .push(entry);
        }

        for (rp_id, group_entries) in by_rp {
            let rp_display = group_entries
                .first()
                .and_then(|e| e.passkey.rp_name.as_deref())
                .filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case(rp_id));
            let group_heading = match rp_display {
                Some(name) => format!("{rp_id} — {name}"),
                None => rp_id.to_owned(),
            };

            let mut group_col = col()
                .key(format!("passkeys/rp-group/{rp_id}"))
                .w_full()
                .gap(6.0)
                .child(
                    row()
                        .key("rp-header")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .justify_between()
                        .child(
                            row()
                                .key("rp-title-group")
                                .gap(6.0)
                                .items_center()
                                .grow(1.0)
                                .min_w(0.0)
                                .child(icons::globe(14.0, k.c.icon_accent).key("icon"))
                                .child(
                                    text(group_heading)
                                        .key("rp-id")
                                        .font(ext.section_label)
                                        .color(k.c.text_faint)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(0.0),
                                ),
                        )
                        .child(status_pill(
                            "rp-count",
                            group_entries.len().to_string(),
                            None,
                            PillTone::Muted,
                            k,
                            ext,
                        )),
                );

            for entry in group_entries {
                let cred_hex = entry.credential_id_hex();
                let selected =
                    pk_state.selected_credential_id_hex.as_deref() == Some(cred_hex.as_str());
                group_col =
                    group_col.child(compact_passkey_row(entry, &cred_hex, selected, k, ext));
            }
            list_col = list_col.child(group_col);
        }
    }

    col()
        .key("passkeys/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("passkeys/divider-top"))
        .child(filter_bar)
        .child(
            Divider::horizontal()
                .build(k)
                .key("passkeys/divider-filter"),
        )
        .child(
            col()
                .key("passkeys/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

fn compact_passkey_row(
    entry: &PasskeyInventoryEntry,
    cred_hex: &str,
    selected: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let pk = &entry.passkey;
    let select_hex = cred_hex.to_owned();
    let account = pk
        .user_name
        .as_deref()
        .or(pk.display_name.as_deref())
        .unwrap_or(entry.item_title.as_str());
    let be = u8::from(pk.backup_flags.eligible);
    let bs = u8::from(pk.backup_flags.backed_up);
    let prf_label = if pk.has_prf() { "PRF" } else { "No PRF" };
    let accessible = format!(
        "{account} on {}, {}",
        pk.rp_id,
        algorithm_short_name(pk.algorithm)
    );

    col()
        .key(format!("passkeys/row/{cred_hex}"))
        .role("button")
        .label(accessible)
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
                u.feature_views.passkeys.selected_credential_id_hex = Some(select_hex.clone());
            }
            s.responsive.open_detail();
            tx.announce("Opened Passkeys details", LiveRegion::Polite);
        })
        .child(
            row()
                .key("title-row")
                .w_full()
                .gap(8.0)
                .items_center()
                .child(monogram_avatar(
                    format!("passkeys/avatar/{cred_hex}"),
                    &pk.rp_id,
                    AvatarSize::Sm,
                    k,
                    ext,
                ))
                .child(
                    text(account)
                        .key("account")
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
                .key("alg-row")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .child(algorithm_pill("alg-badge", pk.algorithm, k, ext)),
        )
        .child(
            text(format!(
                "{} · Sign count: {} · BE:{be} BS:{bs} · {prf_label}",
                entry.item_title, pk.sign_count
            ))
            .key("meta")
            .font(ext.item_subtitle)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        )
}

/// Render the Passkeys right-hand credential metadata inspector with PQ pill, `sign_count`,
/// WebAuthn Level 3 `BE`/`BS` flags, PRF status, and linked vault item jump button
/// (Seam W4-S5 frozen signature).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let pk_state = &unlocked.feature_views.passkeys;
    let mut body = col()
        .key("passkeys/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    let selected = pk_state
        .selected_credential_id_hex
        .as_deref()
        .and_then(|sel| {
            pk_state
                .entries
                .iter()
                .find(|e| e.credential_id_hex() == sel)
        })
        .or_else(|| pk_state.entries.first());

    if let Some(entry) = selected {
        let pk = &entry.passkey;
        let item_id = entry.item_id;
        let cred_hex = entry.credential_id_hex();
        let short_cred: String = cred_hex.chars().take(24).collect();
        let account = pk
            .user_name
            .as_deref()
            .or(pk.display_name.as_deref())
            .unwrap_or("Discoverable credential");
        let is_pq = pk.algorithm.is_post_quantum();
        let be_flag = u8::from(pk.backup_flags.eligible);
        let bs_flag = u8::from(pk.backup_flags.backed_up);
        let has_prf = pk.has_prf();

        let alg_callout = if is_pq {
            Callout::success()
                .title("Post-Quantum ML-DSA Passkey Active")
                .description(format!(
                    "Uses NIST FIPS 204 {} (COSE {}). Private COSE key material stays sealed inside your encrypted vault and is never exposed in plaintext.",
                    algorithm_short_name(pk.algorithm),
                    pk.algorithm.to_cose_alg_id()
                ))
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("passkeys/inspector-pq-callout")
        } else {
            Callout::info()
                .title("Classical Relying Party Fallback")
                .description(format!(
                    "Uses {} (COSE {}) because {} does not yet advertise post-quantum ML-DSA. Private key material remains encrypted at rest inside your PQ/256-bit vault.",
                    algorithm_short_name(pk.algorithm),
                    pk.algorithm.to_cose_alg_id(),
                    pk.rp_id
                ))
                .icon(&icons::raw::INFO)
                .build(k)
                .key("passkeys/inspector-classical-callout")
        };

        body = body
            .child(
                row()
                    .key("passkeys/inspector-head")
                    .w_full()
                    .gap(12.0)
                    .items_center()
                    .child(monogram_avatar(
                        "passkeys/inspector-avatar",
                        &pk.rp_id,
                        AvatarSize::Lg,
                        k,
                        ext,
                    ))
                    .child(
                        col()
                            .key("passkeys/inspector-head-copy")
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(entry.item_title.as_str())
                                    .key("passkeys/inspector-title")
                                    .font(ext.display_h2)
                                    .color(k.c.text_strong)
                                    .wrap()
                                    .w_full(),
                            )
                            .child(
                                text(pk.rp_id.as_str())
                                    .key("passkeys/inspector-rp")
                                    .font(ext.item_subtitle)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .w_full(),
                            ),
                    ),
            )
            .child(
                row()
                    .key("passkeys/inspector-badges")
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
                    .items_center()
                    .child(algorithm_pill("alg-badge", pk.algorithm, k, ext))
                    .child(status_pill(
                        "backup-flags-badge",
                        format!("BE={be_flag} · BS={bs_flag}"),
                        Some(&icons::raw::SHIELD),
                        if pk.backup_flags.backed_up {
                            PillTone::Accent
                        } else {
                            PillTone::Muted
                        },
                        k,
                        ext,
                    ))
                    .child(status_pill(
                        "prf-badge",
                        if has_prf {
                            "PRF Enabled"
                        } else {
                            "PRF Inactive"
                        },
                        Some(if has_prf {
                            &icons::raw::CIRCLE_CHECK
                        } else {
                            &icons::raw::MINUS
                        }),
                        if has_prf {
                            PillTone::Success
                        } else {
                            PillTone::Muted
                        },
                        k,
                        ext,
                    )),
            )
            .child(alg_callout)
            .child(
                field_card("passkeys/inspector-meta")
                    .title("CREDENTIAL METADATA")
                    .gap(8.0)
                    .child(meta_field_row(
                        "Relying Party",
                        &pk.rp_id,
                        false,
                        k,
                        ext,
                        "rp-id",
                    ))
                    .child(meta_field_row("Account", account, false, k, ext, "account"))
                    .child(meta_field_row(
                        "Algorithm",
                        &format!(
                            "{} (COSE {})",
                            algorithm_short_name(pk.algorithm),
                            pk.algorithm.to_cose_alg_id()
                        ),
                        true,
                        k,
                        ext,
                        "alg",
                    ))
                    .child(meta_field_row(
                        "Sign count",
                        &pk.sign_count.to_string(),
                        true,
                        k,
                        ext,
                        "sign-count",
                    ))
                    .child(meta_field_row(
                        "Eligibility",
                        if pk.backup_flags.eligible {
                            "Eligible (Synced)"
                        } else {
                            "Device-Bound"
                        },
                        false,
                        k,
                        ext,
                        "be",
                    ))
                    .child(meta_field_row(
                        "Backup",
                        if pk.backup_flags.backed_up {
                            "Backed Up in Vault"
                        } else {
                            "Not Backed Up"
                        },
                        false,
                        k,
                        ext,
                        "bs",
                    ))
                    .child(meta_field_row(
                        "Credential ID",
                        &format!("{short_cred}..."),
                        true,
                        k,
                        ext,
                        "cred-id",
                    ))
                    .build(k, ext),
            )
            .child(
                compact_button(
                    "Open Linked Vault Item",
                    ButtonVariant::Contrast,
                    Some(&icons::raw::EXTERNAL_LINK),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        s.select_nav(NavSection::All);
                        s.select_item(item_id, tx);
                        tx.announce("Opened linked vault item", LiveRegion::Polite);
                    },
                )
                .key("passkeys/open-item-btn")
                .w_full(),
            );

        let confirming_this = pk_state
            .confirm_delete
            .as_ref()
            .is_some_and(|(id, hex, _)| *id == item_id && hex == &cred_hex);

        if confirming_this {
            let del_hex = cred_hex.clone();
            body = body.child(
                field_card("passkeys/confirm-delete-card")
                    .title("CONFIRM PASSKEY DELETION")
                    .gap(8.0)
                    .child(
                        text(format!(
                            "Remove passkey for {} ({})? Make sure you still have another sign-in method configured on this service.",
                            pk.rp_id, account
                        ))
                        .key("passkeys/confirm-delete-desc")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                    )
                    .child(
                        row()
                            .key("passkeys/confirm-delete-actions")
                            .w_full()
                            .gap(8.0)
                            .flex_wrap()
                            .child(
                                Button::new("Cancel")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Regular)
                                    .press_on_return(true)
                                    .on_press(|s: &mut AppState| {
                                        if let Some(u) = s.unlocked_mut() {
                                            u.feature_views.passkeys.confirm_delete = None;
                                        }
                                    })
                                    .build(k)
                                    .key("passkeys/confirm-delete-cancel"),
                            )
                            .child(
                                Button::new("Confirm Delete")
                                    .variant(ButtonVariant::Danger)
                                    .control_size(ControlSize::Regular)
                                    .icon(&icons::raw::TRASH)
                                    .press_on_return(true)
                                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                        dispatch_feature_views_command(
                                            s,
                                            FeatureViewsCommand::DeletePasskey {
                                                item_id,
                                                credential_id_hex: del_hex.clone(),
                                            },
                                            tx,
                                        );
                                    })
                                    .build(k)
                                    .key("passkeys/confirm-delete-submit"),
                            ),
                    )
                    .build(k, ext),
            );
        } else {
            let del_hex = cred_hex.clone();
            let del_label = format!("{} ({})", pk.rp_id, account);
            body = body.child(
                compact_button(
                    "Delete Passkey",
                    ButtonVariant::Danger,
                    Some(&icons::raw::TRASH),
                    false,
                    k,
                    move |s: &mut AppState, _tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.feature_views.passkeys.confirm_delete =
                                Some((item_id, del_hex.clone(), del_label.clone()));
                        }
                    },
                )
                .key("passkeys/delete-btn")
                .w_full(),
            );
        }

        if let Some(exported_path) = &pk_state.last_exported_path {
            body = body.child(
                text(format!(
                    "Last public metadata export: {}",
                    exported_path.display()
                ))
                .key("passkeys/last-export-path")
                .font(ext.secret_mono)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );
        }
    } else {
        body = body.child(
            text("Select a passkey to inspect its COSE algorithm, monotone signature counter, WebAuthn Level 3 backup flags, and PRF capability.")
                .key("passkeys/inspector-empty")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    col()
        .key("passkeys/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn passkey_row(
    entry: &PasskeyInventoryEntry,
    cred_hex: &str,
    selected: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let pk = &entry.passkey;
    let select_hex = cred_hex.to_owned();
    let account = pk
        .user_name
        .as_deref()
        .or(pk.display_name.as_deref())
        .unwrap_or(entry.item_title.as_str());
    let be = u8::from(pk.backup_flags.eligible);
    let bs = u8::from(pk.backup_flags.backed_up);
    let prf_label = if pk.has_prf() { "PRF" } else { "No PRF" };
    let accessible = format!(
        "{account} on {}, {}",
        pk.rp_id,
        algorithm_short_name(pk.algorithm)
    );

    row()
        .key(format!("passkeys/row/{cred_hex}"))
        .role("button")
        .label(accessible)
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
                u.feature_views.passkeys.selected_credential_id_hex = Some(select_hex.clone());
            }
        })
        .child(monogram_avatar(
            format!("passkeys/avatar/{cred_hex}"),
            &pk.rp_id,
            AvatarSize::Sm,
            k,
            ext,
        ))
        .child(
            col()
                .key("info")
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(account)
                        .key("account")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(format!(
                        "{} · Sign count: {} · BE:{be} BS:{bs} · {prf_label}",
                        entry.item_title, pk.sign_count
                    ))
                    .key("meta")
                    .font(ext.item_subtitle)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
                ),
        )
        .child(
            row()
                .key("trailing")
                .gap(8.0)
                .items_center()
                .child(algorithm_pill("alg-badge", pk.algorithm, k, ext))
                .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
        )
}

fn meta_field_row(
    label: &str,
    value: &str,
    mono: bool,
    k: &Kit,
    ext: &CipharxExt,
    key: &str,
) -> El {
    field_row(
        format!("passkeys/meta/{key}"),
        label,
        text(value)
            .key("v")
            .font(if mono {
                ext.secret_mono
            } else {
                k.ty.ui_compact
            })
            .color(k.c.text_strong)
            .truncate()
            .w_full(),
    )
    .build(k)
}

fn row_border(selected: bool, k: &Kit) -> Color {
    if selected {
        if k.is_increased_contrast() {
            k.c.text_accent
        } else {
            k.alpha(k.c.text_accent, 0.35)
        }
    } else if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}

fn algorithm_pill(key: &str, alg: PasskeyAlgorithm, k: &Kit, ext: &CipharxExt) -> El {
    let (label, tone, icon): (String, PillTone, &'static Icon) = if alg.is_post_quantum() {
        (
            format!("PQ · {}", algorithm_short_name(alg)),
            PillTone::Success,
            &icons::raw::SHIELD_CHECK,
        )
    } else {
        (
            format!("Classical · {}", algorithm_short_name(alg)),
            PillTone::Muted,
            &icons::raw::KEY_ROUND,
        )
    };
    status_pill(key, label, Some(icon), tone, k, ext)
}

fn trigger_export_passkeys_metadata(tx: &mut Tx) {
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = "Export Passkey Public Metadata (JSON)".to_owned();
    opts.file_name = Some("cipharx-passkeys-metadata.json".to_owned());
    tx.save_file(opts, move |s: &mut AppState, result, tx: &mut Tx| {
        let dest_path = match result {
            Ok(Some(path)) => path,
            Ok(None) => return,
            Err(_) => return,
        };
        dispatch_feature_views_command(
            s,
            FeatureViewsCommand::ExportPasskeysMetadata { dest_path },
            tx,
        );
    });
}

fn algorithm_short_name(alg: PasskeyAlgorithm) -> String {
    match alg {
        PasskeyAlgorithm::Es256 => "ES256".to_owned(),
        PasskeyAlgorithm::EdDsa => "EdDSA".to_owned(),
        PasskeyAlgorithm::Ed25519 => "Ed25519".to_owned(),
        PasskeyAlgorithm::Es384 => "ES384".to_owned(),
        PasskeyAlgorithm::Es512 => "ES512".to_owned(),
        PasskeyAlgorithm::Rs256 => "RS256".to_owned(),
        PasskeyAlgorithm::MlDsa44 => "ML-DSA-44".to_owned(),
        PasskeyAlgorithm::MlDsa65 => "ML-DSA-65".to_owned(),
        PasskeyAlgorithm::MlDsa87 => "ML-DSA-87".to_owned(),
        PasskeyAlgorithm::Other(id) => format!("COSE({id})"),
    }
}
