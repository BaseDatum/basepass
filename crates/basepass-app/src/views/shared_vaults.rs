// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared Vaults & Collections views (`"shared-vaults/root"`, `"shared-vaults/list"`,
//! `"shared-vaults/members-section"`, `"shared-vaults/invite-modal"`,
//! `"shared-vaults/inspector-root"`, `"shared-vaults/evidence-card"`).
//!
//! Renders Private Base `roles-v1` Shared Vaults (`Owner`/`Admin`/`Editor`/`Viewer`/`Custom`),
//! member RBAC table, Invite Member dialog (`.content_key`, `.body_padded(true)`,
//! `.body_scrollable(true)`, `.fit()`), PQ X-Wing + ML-DSA-65 key-rotation status, `.pbevidence`
//! compliance pack export & offline verification, and the mandatory personal-vault isolation notice.

use basepass_crypto::secret::ExposeSecret;
use basepass_store::{MAX_SHARED_VAULT_MEMBERS, SharedMemberInfo, SharedVaultSummary, VaultRole};
use basepass_theme::{BasePassExt, Kit, icons};
use rune::{El, Icon, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Dialog, Divider, Field,
    IconButton, IconButtonVariant, TextInput,
};

use crate::responsive_state::MOBILE_TOUCH_TARGET_PT;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::responsive::{compact_button, compact_icon_button, compact_inspector_button};
use crate::w4_views_state::{W4ViewsCommand, dispatch_w4_views_command, submit_shared_invite};

/// Render the Shared Vaults main pane and mount the Invite Member modal into `layer` when open
/// (Seam W4-S5 frozen signature).
#[must_use]
pub fn main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let sv = &unlocked.w4_views.shared_vaults;
    let selected_vault = sv
        .selected_share_id
        .as_deref()
        .and_then(|id| sv.vaults.iter().find(|v| v.share_id == id))
        .or_else(|| sv.vaults.first());

    let header = row()
        .key("shared-vaults/header")
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("shared-vaults/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Shared Vaults & Collections")
                        .key("shared-vaults/title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong),
                )
                .child(
                    text("Private Base roles-v1 RBAC, PQ X-Wing key rotation, and .pbevidence packs.")
                        .key("shared-vaults/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("shared-vaults/header-actions")
                .gap(6.0)
                .items_center()
                .child(
                    IconButton::new(&icons::raw::REFRESH_CW)
                        .variant(IconButtonVariant::GhostMuted)
                        .label("Refresh Shared Vaults")
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            dispatch_w4_views_command(s, W4ViewsCommand::RefreshSharedVaults, tx);
                        })
                        .build(k)
                        .key("shared-vaults/refresh-btn"),
                )
                .child(
                    Button::new("Invite Member")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::PLUS)
                        .disabled(selected_vault.is_none())
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.w4_views.shared_vaults.reset_invite_modal();
                                u.w4_views.shared_vaults.invite_modal_open = true;
                            }
                        })
                        .build(k)
                        .key("shared-vaults/invite-btn"),
                ),
        );

    let mut body = col()
        .key("shared-vaults/list")
        .w_full()
        .padding(16.0)
        .gap(12.0)
        .child(
            Callout::info()
                .title("Personal Vault Isolation")
                .description(
                    "Personal vault is never tenant-escrowed. Enterprise tenant anchoring and .pbevidence compliance packs apply strictly to explicitly shared vaults.",
                )
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("shared-vaults/personal-isolation-callout"),
        );

    if let Some(err) = &sv.error_message {
        body = body.child(
            Callout::danger()
                .title("Shared Vault Error")
                .description(err.clone())
                .icon(&icons::raw::OCTAGON_ALERT)
                .role("alert")
                .build(k)
                .key("shared-vaults/error-callout"),
        );
    }

    if sv.vaults.is_empty() {
        body = body.child(
            col()
                .key("shared-vaults/empty")
                .w_full()
                .padding(24.0)
                .items_center()
                .gap(8.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_01)
                .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                .child(icons::users(28.0, k.c.icon_faint).key("empty-icon"))
                .child(
                    text("No Shared Vaults yet")
                        .key("empty-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text("Share a collection or accept a privatebase://share/v1 invite to collaborate with up to 50 team members under end-to-end PQ X-Wing key wrapping.")
                        .key("empty-desc")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full(),
                ),
        );
    } else {
        for vault in &sv.vaults {
            let selected = selected_vault.is_some_and(|sel| sel.share_id == vault.share_id);
            body = body.child(shared_vault_card(vault, selected, k, ext));
        }

        if let Some(active) = selected_vault {
            body = body
                .child(
                    Divider::horizontal()
                        .build(k)
                        .key("shared-vaults/members-divider"),
                )
                .child(members_rbac_section(active, &sv.members, k, ext));
        }
    }

    if sv.invite_modal_open {
        mount_invite_member_modal(unlocked, selected_vault, k, layer);
    }

    col()
        .key("shared-vaults/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header)
        .child(Divider::horizontal().build(k).key("shared-vaults/divider"))
        .child(
            col()
                .key("shared-vaults/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

/// Render the Compact (`< 640 pt`) phone Shared Vaults main pane (Seam W6-S6).
///
/// Stacks header controls, enforces `>= 44 pt` touch targets, and pushes `MobilePane::Detail` on
/// vault card tap or via `"responsive/open-inspector-btn"`.
#[must_use]
pub fn compact_main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let sv = &unlocked.w4_views.shared_vaults;
    let selected_vault = sv
        .selected_share_id
        .as_deref()
        .and_then(|id| sv.vaults.iter().find(|v| v.share_id == id))
        .or_else(|| sv.vaults.first());

    let header = col()
        .key("shared-vaults/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Shared Vaults & Collections")
                .key("shared-vaults/title")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Private Base roles-v1 RBAC, PQ X-Wing key rotation, and .pbevidence packs.")
                .key("shared-vaults/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("shared-vaults/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(compact_icon_button(
                    "shared-vaults/refresh-btn",
                    &icons::raw::REFRESH_CW,
                    "Refresh Shared Vaults",
                    k.c.icon_muted,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        dispatch_w4_views_command(s, W4ViewsCommand::RefreshSharedVaults, tx);
                    },
                ))
                .child(
                    compact_button(
                        "Invite Member",
                        ButtonVariant::Contrast,
                        Some(&icons::raw::PLUS),
                        selected_vault.is_none(),
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.w4_views.shared_vaults.reset_invite_modal();
                                u.w4_views.shared_vaults.invite_modal_open = true;
                            }
                            tx.announce("Opened invite member dialog", LiveRegion::Polite);
                        },
                    )
                    .key("shared-vaults/invite-btn"),
                )
                .child(compact_inspector_button(
                    "Inspector",
                    "Shared Vaults",
                    &icons::raw::SHIELD_CHECK,
                    ButtonVariant::Outline,
                    k,
                )),
        );

    let mut body = col()
        .key("shared-vaults/list")
        .w_full()
        .padding(14.0)
        .gap(12.0)
        .child(
            Callout::info()
                .title("Personal Vault Isolation")
                .description(
                    "Personal vault is never tenant-escrowed. Enterprise tenant anchoring and .pbevidence compliance packs apply strictly to explicitly shared vaults.",
                )
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("shared-vaults/personal-isolation-callout"),
        );

    if let Some(err) = &sv.error_message {
        body = body.child(
            Callout::danger()
                .title("Shared Vault Error")
                .description(err.clone())
                .icon(&icons::raw::OCTAGON_ALERT)
                .role("alert")
                .build(k)
                .key("shared-vaults/error-callout"),
        );
    }

    if sv.vaults.is_empty() {
        body = body.child(
            col()
                .key("shared-vaults/empty")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .padding(20.0)
                .items_center()
                .gap(8.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_01)
                .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                .child(icons::users(28.0, k.c.icon_faint).key("empty-icon"))
                .child(
                    text("No Shared Vaults yet")
                        .key("empty-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("Share a collection or accept a privatebase://share/v1 invite to collaborate with up to 50 team members under end-to-end PQ X-Wing key wrapping.")
                        .key("empty-desc")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full(),
                ),
        );
    } else {
        for vault in &sv.vaults {
            let selected = selected_vault.is_some_and(|sel| sel.share_id == vault.share_id);
            body = body.child(compact_shared_vault_card(vault, selected, k, ext));
        }

        if let Some(active) = selected_vault {
            body = body
                .child(
                    Divider::horizontal()
                        .build(k)
                        .key("shared-vaults/members-divider"),
                )
                .child(compact_members_rbac_section(active, &sv.members, k, ext));
        }
    }

    if sv.invite_modal_open {
        mount_invite_member_modal(unlocked, selected_vault, k, layer);
    }

    col()
        .key("shared-vaults/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header)
        .child(Divider::horizontal().build(k).key("shared-vaults/divider"))
        .child(
            col()
                .key("shared-vaults/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

fn compact_shared_vault_card(
    vault: &SharedVaultSummary,
    selected: bool,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let select_id = vault.share_id.clone();
    let short_share: String = vault.share_id.chars().take(16).collect();
    let tenant_suffix = vault
        .tenant_id_hex
        .as_deref()
        .map_or("Independent Team Share", |_| "Enterprise Tenant Anchored");
    let accessible = format!(
        "{}, role {}, {} members, Key v{}",
        vault.name,
        role_label(&vault.my_role),
        vault.member_count,
        vault.key_version
    );

    col()
        .key(format!("shared-vaults/vault/{}", vault.share_id))
        .role("button")
        .label(accessible)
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
                u.w4_views.shared_vaults.selected_share_id = Some(select_id.clone());
            }
            s.responsive.open_detail();
            tx.announce("Opened Shared Vaults details", LiveRegion::Polite);
        })
        .child(
            row()
                .key("title-row")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icons::users(16.0, k.c.icon_accent).key("icon"))
                .child(
                    text(vault.name.as_str())
                        .key("name")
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
                .child(role_badge(&vault.my_role, k).key("role"))
                .child(
                    Badge::new("X-Wing PQ")
                        .variant(BadgeVariant::Success)
                        .icon(&icons::raw::SHIELD_CHECK)
                        .truncate()
                        .build(k)
                        .key("pq-badge")
                        .max_w_full(),
                ),
        )
        .child(
            text(format!(
                "{short_share}... · {} members · Key v{} · {tenant_suffix}",
                vault.member_count, vault.key_version
            ))
            .key("meta")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        )
}

fn compact_members_rbac_section(
    vault: &SharedVaultSummary,
    members: &[SharedMemberInfo],
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let mut section = col()
        .key("shared-vaults/members-section")
        .w_full()
        .gap(8.0)
        .child(
            row()
                .key("shared-vaults/members-header")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .justify_between()
                .child(
                    text(format!("Members & RBAC — {}", vault.name))
                        .key("heading")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Badge::new(format!("{} / {}", members.len(), MAX_SHARED_VAULT_MEMBERS))
                        .variant(BadgeVariant::Subtle)
                        .mono()
                        .truncate()
                        .build(k)
                        .key("count")
                        .max_w_full(),
                ),
        );

    if members.is_empty() {
        section = section.child(
            text("No members loaded for this shared vault yet.")
                .key("shared-vaults/members-empty")
                .role("status")
                .live_region(LiveRegion::Polite)
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    } else {
        for member in members {
            let display = member
                .label
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Unnamed Member");
            let short_id: String = member.member_id_hex.chars().take(12).collect();
            let perms = if member.role.can_manage_agent_seats() {
                "Read · Write · Manage Agent Seats"
            } else if member.role.can_write_items() {
                "Read · Write Items"
            } else {
                "Read-Only"
            };

            let mut badges = row()
                .key("badges")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center();
            if member.is_local {
                badges = badges.child(
                    Badge::new("Local")
                        .variant(BadgeVariant::Subtle)
                        .truncate()
                        .build(k)
                        .key("local-badge")
                        .max_w_full(),
                );
            }
            badges = badges.child(role_badge(&member.role, k).key("role-badge"));

            section = section.child(
                col()
                    .key(format!("shared-vaults/member/{}", member.member_id_hex))
                    .w_full()
                    .min_h(MOBILE_TOUCH_TARGET_PT)
                    .px(12.0)
                    .py(10.0)
                    .gap(6.0)
                    .radius(k.radius.md)
                    .fill(k.c.layer_01)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(
                        row()
                            .key("name-row")
                            .w_full()
                            .gap(6.0)
                            .items_center()
                            .child(icons::user(14.0, k.c.icon_muted).key("icon"))
                            .child(
                                text(display)
                                    .key("name")
                                    .font(k.ty.ui_compact)
                                    .color(k.c.text_strong)
                                    .truncate()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    )
                    .child(badges)
                    .child(
                        text(format!("ID {short_id}... · {perms}"))
                            .key("meta")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
    }

    section
}

/// Render the Shared Vaults right-hand inspector with single-use invite URI, PQ X-Wing key
/// rotation status, and `.pbevidence` compliance export card (Seam W4-S5 frozen signature).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let sv = &unlocked.w4_views.shared_vaults;
    let mut body = col()
        .key("shared-vaults/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    if let Some(invite_uri) = &sv.last_invite_uri {
        let copy_uri = invite_uri.expose_secret().to_owned();
        body = body.child(
            col()
                .key("shared-vaults/invite-uri-card")
                .w_full()
                .padding(14.0)
                .gap(8.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_03)
                .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                .child(
                    row()
                        .key("head")
                        .w_full()
                        .gap(8.0)
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .child(
                            text("Single-Use Share Invite Ready")
                                .key("title")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            compact_button(
                                "Copy Invite",
                                ButtonVariant::Contrast,
                                Some(&icons::raw::COPY),
                                false,
                                k,
                                move |s: &mut AppState, tx: &mut Tx| {
                                    s.copy_secret_value("Shared vault invite URI", &copy_uri, tx);
                                },
                            )
                            .key("shared-vaults/copy-invite-btn"),
                        ),
                )
                .child(
                    text("Deliver out-of-band. Copied via concealed auto-clearing clipboard.")
                        .key("hint")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    let selected = sv
        .selected_share_id
        .as_deref()
        .and_then(|id| sv.vaults.iter().find(|v| v.share_id == id))
        .or_else(|| sv.vaults.first());

    if let Some(vault) = selected {
        let share_id_for_evidence = vault.share_id.clone();

        body = body
            .child(
                text(vault.name.as_str())
                    .key("shared-vaults/inspector-title")
                    .font(ext.display_h2)
                    .color(k.c.text_strong)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .key("shared-vaults/inspector-badges")
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
                    .items_center()
                    .child(role_badge(&vault.my_role, k).key("my-role"))
                    .child(
                        Badge::new(format!("Key v{} · X-Wing PQ", vault.key_version))
                            .variant(BadgeVariant::Accent)
                            .icon(&icons::raw::SHIELD_CHECK)
                            .truncate()
                            .build(k)
                            .key("key-version")
                            .max_w_full(),
                    )
                    .child(
                        Badge::new(format!(
                            "{} / {} Members",
                            vault.member_count, MAX_SHARED_VAULT_MEMBERS
                        ))
                        .variant(BadgeVariant::Subtle)
                        .icon(&icons::raw::USERS)
                        .mono()
                        .truncate()
                        .build(k)
                        .key("member-count")
                        .max_w_full(),
                    ),
            )
            .child(rotation_status_card(
                vault,
                sv.last_rotation_report.as_ref(),
                k,
                ext,
            ))
            .child(evidence_export_card(
                &share_id_for_evidence,
                sv.last_evidence_report.as_ref(),
                k,
                ext,
            ));
    } else {
        body = body.child(
            text("Select a Shared Vault to inspect RBAC roles, PQ X-Wing key rotation history, or export a tamper-evident .pbevidence compliance pack.")
                .key("shared-vaults/inspector-empty")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    col()
        .key("shared-vaults/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn shared_vault_card(vault: &SharedVaultSummary, selected: bool, k: &Kit, ext: &BasePassExt) -> El {
    let select_id = vault.share_id.clone();
    let short_share: String = vault.share_id.chars().take(16).collect();
    let tenant_suffix = vault
        .tenant_id_hex
        .as_deref()
        .map_or("Independent Team Share", |_| "Enterprise Tenant Anchored");

    row()
        .key(format!("shared-vaults/vault/{}", vault.share_id))
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(k.radius.lg)
        .focusable(true)
        .press_on_return()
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
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.w4_views.shared_vaults.selected_share_id = Some(select_id.clone());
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
                        .child(icons::users(16.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(vault.name.as_str())
                                .key("name")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(role_badge(&vault.my_role, k).key("role")),
                )
                .child(
                    text(format!(
                        "{short_share}... · {} members · Key v{} · {tenant_suffix}",
                        vault.member_count, vault.key_version
                    ))
                    .key("meta")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
                ),
        )
        .child(
            Badge::new("X-Wing PQ")
                .variant(BadgeVariant::Success)
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("pq-badge"),
        )
}

fn members_rbac_section(
    vault: &SharedVaultSummary,
    members: &[SharedMemberInfo],
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let mut section = col()
        .key("shared-vaults/members-section")
        .w_full()
        .gap(8.0)
        .child(
            row()
                .key("shared-vaults/members-header")
                .w_full()
                .gap(8.0)
                .items_center()
                .justify_between()
                .child(
                    text(format!("Members & RBAC — {}", vault.name))
                        .key("heading")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Badge::new(format!("{} / {}", members.len(), MAX_SHARED_VAULT_MEMBERS))
                        .variant(BadgeVariant::Subtle)
                        .mono()
                        .build(k)
                        .key("count"),
                ),
        );

    if members.is_empty() {
        section = section.child(
            text("No members loaded for this shared vault yet.")
                .key("shared-vaults/members-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint),
        );
    } else {
        for member in members {
            let display = member
                .label
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Unnamed Member");
            let short_id: String = member.member_id_hex.chars().take(12).collect();
            let perms = if member.role.can_manage_agent_seats() {
                "Read · Write · Manage Agent Seats"
            } else if member.role.can_write_items() {
                "Read · Write Items"
            } else {
                "Read-Only"
            };

            let mut member_row = row()
                .key(format!("shared-vaults/member/{}", member.member_id_hex))
                .w_full()
                .px(12.0)
                .py(10.0)
                .gap(8.0)
                .items_center()
                .justify_between()
                .radius(k.radius.md)
                .fill(k.c.layer_01)
                .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                .child(
                    col()
                        .key("copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            row()
                                .key("name-row")
                                .w_full()
                                .gap(6.0)
                                .items_center()
                                .child(icons::user(14.0, k.c.icon_muted).key("icon"))
                                .child(
                                    text(display)
                                        .key("name")
                                        .font(k.ty.ui_compact)
                                        .color(k.c.text_strong)
                                        .truncate()
                                        .grow(1.0)
                                        .min_w(0.0),
                                ),
                        )
                        .child(
                            text(format!("ID {short_id}... · {perms}"))
                                .key("meta")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full(),
                        ),
                );

            if member.is_local {
                member_row = member_row.child(
                    Badge::new("Local")
                        .variant(BadgeVariant::Subtle)
                        .build(k)
                        .key("local-badge"),
                );
            }
            member_row = member_row.child(role_badge(&member.role, k).key("role-badge"));
            section = section.child(member_row);
        }
    }

    section
}

fn rotation_status_card(
    vault: &SharedVaultSummary,
    rotation: Option<&basepass_store::EvictionRotationReport>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let mut card = col()
        .key("shared-vaults/rotation-card")
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(
            row()
                .key("head")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .justify_between()
                .child(
                    text("Post-Quantum Key Rotation")
                        .key("title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Badge::new(format!("v{}", vault.key_version))
                        .variant(BadgeVariant::Success)
                        .icon(&icons::raw::SHIELD_CHECK)
                        .mono()
                        .truncate()
                        .build(k)
                        .key("ver-badge")
                        .max_w_full(),
                ),
        )
        .child(
            text("Evicting any member rotates VaultItemKey, re-wraps every item key, and seals recipient handoffs with HPKE X-Wing (X25519 + ML-KEM-768) attested by ML-DSA-65 + Ed25519.")
                .key("desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if let Some(rep) = rotation {
        card = card.child(
            text(format!(
                "Last eviction rotation: v{} -> v{} ({} item keys re-wrapped)",
                rep.previous_key_version, rep.new_key_version, rep.items_rewrapped
            ))
            .key("last-rotation")
            .font(ext.secret_mono)
            .color(k.c.text_base)
            .wrap()
            .w_full(),
        );
    }

    if let Some(tenant) = &vault.tenant_id_hex {
        card = card.child(
            text(format!("Enterprise Tenant ID: {tenant}"))
                .key("tenant-id")
                .font(ext.secret_mono)
                .color(k.c.text_muted)
                .truncate()
                .w_full(),
        );
    }

    card
}

fn evidence_export_card(
    share_id: &str,
    report: Option<&basepass_store::EvidenceExportReport>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let export_share_id = share_id.to_owned();
    let mut card = col()
        .key("shared-vaults/evidence-card")
        .w_full()
        .padding(14.0)
        .gap(10.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(
            row()
                .key("head")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .justify_between()
                .child(
                    text("Compliance Evidence (.pbevidence)")
                        .key("title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Badge::new("ML-DSA-65 + BLAKE3")
                        .variant(BadgeVariant::Accent)
                        .icon(&icons::raw::FILE_TEXT)
                        .truncate()
                        .build(k)
                        .key("alg-badge")
                        .max_w_full(),
                ),
        )
        .child(
            text("Export a hash-chained, composite-signed .pbevidence compliance pack covering membership, role changes, and write rejections, verified offline with zero network calls.")
                .key("desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if let Some(ev) = report {
        card = card.child(
            row()
                .key("verified-row")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    Badge::new(if ev.verified_offline {
                        "Verified Offline"
                    } else {
                        "Unverified"
                    })
                    .variant(if ev.verified_offline {
                        BadgeVariant::Success
                    } else {
                        BadgeVariant::Warning
                    })
                    .icon(if ev.verified_offline {
                        &icons::raw::CIRCLE_CHECK
                    } else {
                        &icons::raw::TRIANGLE_ALERT
                    })
                    .build(k)
                    .key("verified-badge"),
                )
                .child(
                    text(format!("{} bytes JSONL", ev.pack_bytes.len()))
                        .key("pack-bytes")
                        .font(ext.secret_mono)
                        .color(k.c.text_muted),
                ),
        );
    }

    card.child(
        compact_button(
            "Export .pbevidence Pack",
            ButtonVariant::Outline,
            Some(&icons::raw::DOWNLOAD),
            false,
            k,
            move |s: &mut AppState, tx: &mut Tx| {
                dispatch_w4_views_command(
                    s,
                    W4ViewsCommand::ExportComplianceEvidence {
                        share_id: export_share_id.clone(),
                    },
                    tx,
                );
            },
        )
        .key("shared-vaults/export-evidence-btn")
        .w_full(),
    )
}

fn mount_invite_member_modal(
    unlocked: &ZeroizingVaultState,
    selected: Option<&SharedVaultSummary>,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let sv = &unlocked.w4_views.shared_vaults;
    let vault_label = selected.map_or("Shared Vault", |v| v.name.as_str());

    let role_choices = [VaultRole::Admin, VaultRole::Editor, VaultRole::Viewer];
    let mut role_row = row()
        .key("shared-vaults/invite-role-row")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for choice in role_choices {
        let active = sv.invite_role == choice;
        let label = role_label(&choice);
        let role_key = format!("shared-vaults/invite-role/{label}");
        role_row = role_row.child(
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
                        u.w4_views.shared_vaults.invite_role = choice.clone();
                    }
                })
                .build(k)
                .key(role_key),
        );
    }

    let form = col()
        .key("shared-vaults/invite-form")
        .w_full()
        .gap(12.0)
        .child(
            Field::new()
                .label("Member Label (optional)")
                .control(
                    TextInput::new(&sv.invite_label_edit)
                        .label("Member Label")
                        .placeholder("e.g. Jordan Lee — Platform Team")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.w4_views.shared_vaults.invite_label_edit)
                        })
                        .build(k)
                        .key("shared-vaults/invite-label-input"),
                )
                .build(k)
                .key("shared-vaults/invite-label-field"),
        )
        .child(
            col()
                .key("shared-vaults/invite-role-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Assigned RBAC Role")
                        .key("label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(role_row),
        )
        .child(
            Callout::info()
                .title("Single-Use X-Wing Share Invite")
                .description(format!(
                    "Creates a single-use privatebase://share/v1 invite for \"{vault_label}\" (up to {MAX_SHARED_VAULT_MEMBERS} members). Personal vault items are never included."
                ))
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("shared-vaults/invite-info"),
        );

    let footer = row()
        .key("shared-vaults/invite-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.w4_views.shared_vaults.reset_invite_modal();
                    }
                })
                .build(k)
                .key("shared-vaults/invite-cancel-btn"),
        )
        .child(
            Button::new("Create Invite")
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::USERS)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| submit_shared_invite(s, tx))
                .build(k)
                .key("shared-vaults/invite-submit-btn"),
        );

    Dialog::new("shared-vaults/invite-modal", "Invite Shared Vault Member")
        .content_key("shared-vaults/invite-modal")
        .description("Assign a Private Base roles-v1 RBAC role and mint a single-use invite URI.")
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(form)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.w4_views.shared_vaults.reset_invite_modal();
            }
        })
        .build(k, layer);
}

fn role_label(role: &VaultRole) -> String {
    match role {
        VaultRole::Owner => "Owner".to_owned(),
        VaultRole::Admin => "Admin".to_owned(),
        VaultRole::Editor => "Editor".to_owned(),
        VaultRole::Viewer => "Viewer".to_owned(),
        VaultRole::Custom { name } => format!("Custom: {name}"),
    }
}

fn role_badge(role: &VaultRole, k: &Kit) -> El {
    let (variant, icon): (BadgeVariant, &'static Icon) = match role {
        VaultRole::Owner => (BadgeVariant::Accent, &icons::raw::SHIELD_CHECK),
        VaultRole::Admin => (BadgeVariant::Success, &icons::raw::SHIELD),
        VaultRole::Editor => (BadgeVariant::Warning, &icons::raw::PENCIL),
        VaultRole::Viewer => (BadgeVariant::Subtle, &icons::raw::EYE),
        VaultRole::Custom { .. } => (BadgeVariant::Neutral, &icons::raw::SETTINGS),
    };
    Badge::new(role_label(role))
        .variant(variant)
        .icon(icon)
        .truncate()
        .build(k)
        .max_w_full()
}
