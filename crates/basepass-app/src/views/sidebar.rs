// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Left navigation sidebar inside the 3-pane `SplitView` (`"workspace/sidebar"`).
//!
//! Uses `rune_kit_core::{Sidebar, SidebarSection, SidebarRow}` with canonical Section 8.4 keys:
//! `"sidebar/nav/{slug}"`, `"sidebar/folder/{uuid}"`, and `"sidebar/tag/{uuid}"`.

use basepass_core::ItemType;
use basepass_theme::{Kit, icons};
use rune::{El, Icon, Tx, row, text};
use rune_kit_core::{Button, ButtonVariant, ControlSize, Sidebar, SidebarRow, SidebarSection};

use crate::state::{AppState, NavSection, ZeroizingVaultState};

/// Returns the canonical Lucide vector icon for a vault [`ItemType`].
#[must_use]
pub fn icon_for_item_type(kind: ItemType) -> &'static Icon {
    match kind {
        ItemType::Login => &icons::raw::GLOBE,
        ItemType::SecureNote => &icons::raw::FILE_TEXT,
        ItemType::Card => &icons::raw::CREDIT_CARD,
        ItemType::Identity => &icons::raw::USER,
        ItemType::SshKey => &icons::raw::TERMINAL,
        ItemType::ApiCredential => &icons::raw::KEY,
        ItemType::Passkey => &icons::raw::KEY_ROUND,
    }
}

/// Build the vault sidebar for the unlocked 3-pane workspace.
#[must_use]
pub fn view(unlocked: &ZeroizingVaultState, k: &Kit) -> El {
    let header_bar = row()
        .key("sidebar/brand-row")
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(8.0)
        .items_center()
        .child(icons::shield_check(18.0, k.c.icon_accent).key("sidebar/brand-icon"))
        .child(
            text(unlocked.vault_name.clone())
                .key("sidebar/brand-name")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );

    let vault_section = SidebarSection::new("Vault")
        .key("sidebar/section/vault")
        .row(nav_row(
            NavSection::All,
            &icons::raw::SHIELD,
            unlocked.active_item_count(),
            unlocked.nav == NavSection::All,
            k,
        ))
        .row(nav_row(
            NavSection::Favorites,
            &icons::raw::STAR,
            unlocked.favorite_count(),
            unlocked.nav == NavSection::Favorites,
            k,
        ))
        .row(nav_row(
            NavSection::Trash,
            &icons::raw::TRASH,
            unlocked.trash_count(),
            unlocked.nav == NavSection::Trash,
            k,
        ));

    let category_rows = ItemType::ALL.iter().copied().map(|kind| {
        if kind == ItemType::Passkey {
            let count = unlocked
                .w4_views
                .passkeys
                .entries
                .len()
                .max(unlocked.count_by_type(ItemType::Passkey));
            nav_row(
                NavSection::Passkeys,
                &icons::raw::FINGERPRINT_PATTERN,
                count,
                unlocked.nav == NavSection::Passkeys,
                k,
            )
        } else {
            let target = NavSection::ItemType(kind);
            nav_row(
                target,
                icon_for_item_type(kind),
                unlocked.count_by_type(kind),
                unlocked.nav == target,
                k,
            )
        }
    });
    let categories_section = SidebarSection::new("Categories")
        .key("sidebar/section/categories")
        .count(ItemType::ALL.len())
        .collapsed(unlocked.categories_collapsed)
        .on_toggle(|s: &mut AppState, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.categories_collapsed = !u.categories_collapsed;
            }
        })
        .rows(category_rows);

    let folder_rows = unlocked.folders.iter().map(|folder| {
        let fid = folder.id;
        let selected = unlocked.nav == NavSection::Folder(fid);
        let count = unlocked
            .items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.folder_id == Some(fid))
            .count();
        let mut r = SidebarRow::new(folder.name.clone())
            .icon(if selected {
                &icons::raw::FOLDER_OPEN
            } else {
                &icons::raw::FOLDER
            })
            .selected(selected)
            .on_select(move |s: &mut AppState, _tx| s.select_nav(NavSection::Folder(fid)));
        if count > 0 {
            r = r.detail(count.to_string());
        }
        r.build(k).key(format!("sidebar/folder/{fid}"))
    });
    let folders_section = SidebarSection::new("Folders")
        .key("sidebar/section/folders")
        .count(unlocked.folders.len())
        .collapsed(unlocked.folders_collapsed)
        .on_toggle(|s: &mut AppState, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.folders_collapsed = !u.folders_collapsed;
            }
        })
        .rows(folder_rows);

    let tag_rows = unlocked.tags.iter().map(|tag| {
        let tid = tag.id;
        let tag_name = tag.name.clone();
        let selected = unlocked.nav == NavSection::Tag(tid);
        let count = unlocked
            .items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.tags.iter().any(|t| t == &tag_name))
            .count();
        let mut r = SidebarRow::new(tag.name.clone())
            .icon(&icons::raw::TAG)
            .selected(selected)
            .on_select(move |s: &mut AppState, _tx| s.select_nav(NavSection::Tag(tid)));
        if count > 0 {
            r = r.detail(count.to_string());
        }
        r.build(k).key(format!("sidebar/tag/{tid}"))
    });
    let tags_section = SidebarSection::new("Tags")
        .key("sidebar/section/tags")
        .count(unlocked.tags.len())
        .collapsed(unlocked.tags_collapsed)
        .on_toggle(|s: &mut AppState, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.tags_collapsed = !u.tags_collapsed;
            }
        })
        .rows(tag_rows);

    let sharing_section = SidebarSection::new("Sharing")
        .key("sidebar/section/sharing")
        .row(nav_row(
            NavSection::SharedVaults,
            &icons::raw::USERS,
            unlocked.w4_views.shared_vaults.vaults.len(),
            unlocked.nav == NavSection::SharedVaults,
            k,
        ))
        .row(nav_row(
            NavSection::Sends,
            &icons::raw::SEND,
            unlocked.views.sends.sends.len(),
            unlocked.nav == NavSection::Sends,
            k,
        ))
        .row(nav_row(
            NavSection::Requests,
            &icons::raw::INBOX,
            unlocked.views.requests.requests.len(),
            unlocked.nav == NavSection::Requests,
            k,
        ));

    let active_seats = unlocked
        .seats
        .iter()
        .filter(|s| s.status == "active")
        .count();
    let watchtower_findings = unlocked
        .w4_views
        .watchtower
        .report
        .as_ref()
        .map_or(0, |r| r.findings.len());
    let security_section = SidebarSection::new("Security & Agents")
        .key("sidebar/section/security")
        .collapsed(unlocked.security_collapsed)
        .on_toggle(|s: &mut AppState, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.security_collapsed = !u.security_collapsed;
            }
        })
        .row(nav_row(
            NavSection::Watchtower,
            &icons::raw::SHIELD_ALERT,
            watchtower_findings,
            unlocked.nav == NavSection::Watchtower,
            k,
        ))
        .row(nav_row(
            NavSection::ImportExport,
            &icons::raw::UPLOAD,
            0,
            unlocked.nav == NavSection::ImportExport,
            k,
        ))
        .row(nav_row(
            NavSection::AgentSeats,
            &icons::raw::BOT,
            active_seats,
            unlocked.nav == NavSection::AgentSeats,
            k,
        ))
        .row(nav_row(
            NavSection::AuditTrail,
            &icons::raw::CLOCK,
            unlocked.audit_rows.len(),
            unlocked.nav == NavSection::AuditTrail,
            k,
        ));

    let lock_footer = Button::new("Lock Vault")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::LOCK)
        .shortcut("cmd+l")
        .show_shortcut()
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.lock(tx))
        .build(k)
        .key("sidebar/lock-btn")
        .w_full();

    Sidebar::new()
        .label("Vault Navigation")
        .header(header_bar)
        .section(vault_section)
        .section(categories_section)
        .section(folders_section)
        .section(tags_section)
        .section(sharing_section)
        .section(security_section)
        .footer(lock_footer)
        .build(k)
}

fn nav_row(target: NavSection, glyph: &'static Icon, count: usize, selected: bool, k: &Kit) -> El {
    let mut row_builder = SidebarRow::new(target.label())
        .icon(glyph)
        .selected(selected)
        .on_select(move |s: &mut AppState, _tx| s.select_nav(target));
    if count > 0 {
        row_builder = row_builder.detail(count.to_string());
    }
    row_builder
        .build(k)
        .key(format!("sidebar/nav/{}", target.slug()))
}
