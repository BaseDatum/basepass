// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Left navigation sidebar inside the 3-pane `SplitView` (`"workspace/sidebar"`).
//!
//! Uses `rune_kit_core::{Sidebar, SidebarSection, SidebarRow}` with canonical Section 8.4 keys:
//! `"sidebar/nav/{slug}"`, `"sidebar/folder/{uuid}"`, and `"sidebar/tag/{uuid}"`.

use basepass_core::ItemType;
use basepass_theme::{Kit, icons};
use rune::{El, Icon, LiveRegion, Tx, row, text};
use rune_kit_core::{Button, ButtonVariant, ControlSize, Sidebar, SidebarRow, SidebarSection};

use crate::responsive_state::MOBILE_TOUCH_TARGET_PT;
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

/// Build the vault sidebar for the unlocked 3-pane desktop workspace (retains desktop shortcut
/// hints).
#[must_use]
pub fn view(unlocked: &ZeroizingVaultState, k: &Kit) -> El {
    build_sidebar(unlocked, k, false)
}

/// Build the touch-friendly vault sidebar for Compact phone and Medium tablet slide-over `Drawer`
/// navigation (Seam W6-S6 / `W4-INTEGRATION §7 #25`).
///
/// Omits desktop `.show_shortcut()` (`⌘L`) hints and enforces `>= 44 pt` (`MOBILE_TOUCH_TARGET_PT`)
/// row height for every navigation item.
#[must_use]
pub fn compact_view(unlocked: &ZeroizingVaultState, k: &Kit) -> El {
    build_sidebar(unlocked, k, true)
}

fn build_sidebar(unlocked: &ZeroizingVaultState, k: &Kit, compact: bool) -> El {
    let touch_row_height = compact.then(|| k.text_size(28.0).max(MOBILE_TOUCH_TARGET_PT));

    let header_bar = row()
        .key("sidebar/brand-row")
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(8.0)
        .items_center()
        .window_drag()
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
            touch_row_height,
            k,
        ))
        .row(nav_row(
            NavSection::Favorites,
            &icons::raw::STAR,
            unlocked.favorite_count(),
            unlocked.nav == NavSection::Favorites,
            touch_row_height,
            k,
        ))
        .row(nav_row(
            NavSection::Trash,
            &icons::raw::TRASH,
            unlocked.trash_count(),
            unlocked.nav == NavSection::Trash,
            touch_row_height,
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
                touch_row_height,
                k,
            )
        } else {
            let target = NavSection::ItemType(kind);
            nav_row(
                target,
                icon_for_item_type(kind),
                unlocked.count_by_type(kind),
                unlocked.nav == target,
                touch_row_height,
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
        let folder_name = folder.name.clone();
        let announce_name = folder_name.clone();
        let selected = unlocked.nav == NavSection::Folder(fid);
        let count = unlocked
            .items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.folder_id == Some(fid))
            .count();
        let mut r = SidebarRow::new(folder_name)
            .icon(if selected {
                &icons::raw::FOLDER_OPEN
            } else {
                &icons::raw::FOLDER
            })
            .selected(selected)
            .on_select(move |s: &mut AppState, tx: &mut Tx| {
                s.select_nav(NavSection::Folder(fid));
                if compact {
                    tx.announce(format!("Opened folder {announce_name}"), LiveRegion::Polite);
                }
            });
        if let Some(h) = touch_row_height {
            r = r.height(h);
        }
        if count > 0 {
            r = r.detail(count.to_string());
        }
        let built = r.build(k).key(format!("sidebar/folder/{fid}"));
        if compact {
            built.press_on_return().a11y_selected(selected)
        } else {
            built
        }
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
        let announce_name = tag_name.clone();
        let selected = unlocked.nav == NavSection::Tag(tid);
        let count = unlocked
            .items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.tags.iter().any(|t| t == &tag_name))
            .count();
        let mut r = SidebarRow::new(tag.name.clone())
            .icon(&icons::raw::TAG)
            .selected(selected)
            .on_select(move |s: &mut AppState, tx: &mut Tx| {
                s.select_nav(NavSection::Tag(tid));
                if compact {
                    tx.announce(format!("Opened tag {announce_name}"), LiveRegion::Polite);
                }
            });
        if let Some(h) = touch_row_height {
            r = r.height(h);
        }
        if count > 0 {
            r = r.detail(count.to_string());
        }
        let built = r.build(k).key(format!("sidebar/tag/{tid}"));
        if compact {
            built.press_on_return().a11y_selected(selected)
        } else {
            built
        }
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
            touch_row_height,
            k,
        ))
        .row(nav_row(
            NavSection::Sends,
            &icons::raw::SEND,
            unlocked.views.sends.sends.len(),
            unlocked.nav == NavSection::Sends,
            touch_row_height,
            k,
        ))
        .row(nav_row(
            NavSection::Requests,
            &icons::raw::INBOX,
            unlocked.views.requests.requests.len(),
            unlocked.nav == NavSection::Requests,
            touch_row_height,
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
            touch_row_height,
            k,
        ))
        .row(nav_row(
            NavSection::ImportExport,
            &icons::raw::UPLOAD,
            0,
            unlocked.nav == NavSection::ImportExport,
            touch_row_height,
            k,
        ))
        .row(nav_row(
            NavSection::AgentSeats,
            &icons::raw::BOT,
            active_seats,
            unlocked.nav == NavSection::AgentSeats,
            touch_row_height,
            k,
        ))
        .row(nav_row(
            NavSection::AuditTrail,
            &icons::raw::CLOCK,
            unlocked.audit_rows.len(),
            unlocked.nav == NavSection::AuditTrail,
            touch_row_height,
            k,
        ));

    let lock_footer = if compact {
        Button::new("Lock Vault")
            .label_with(|font, ink| {
                text("Lock Vault")
                    .font(font)
                    .color(ink)
                    .truncate()
                    .shrink()
                    .min_w(0.0)
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Regular)
            .icon(&icons::raw::LOCK)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| s.lock(tx))
            .build(k)
            .key("sidebar/lock-btn")
            .w_full()
            .max_w_full()
            .min_h(MOBILE_TOUCH_TARGET_PT)
    } else {
        Button::new("Lock Vault")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Regular)
            .icon(&icons::raw::LOCK)
            .shortcut("cmd+l")
            .show_shortcut()
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| s.lock(tx))
            .build(k)
            .key("sidebar/lock-btn")
            .w_full()
    };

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

fn nav_row(
    target: NavSection,
    glyph: &'static Icon,
    count: usize,
    selected: bool,
    touch_row_height: Option<f32>,
    k: &Kit,
) -> El {
    let announce = touch_row_height.is_some();
    let mut row_builder = SidebarRow::new(target.label())
        .icon(glyph)
        .selected(selected)
        .on_select(move |s: &mut AppState, tx: &mut Tx| {
            s.select_nav(target);
            if announce {
                tx.announce(
                    format!("Switched to {}", target.label()),
                    LiveRegion::Polite,
                );
            }
        });
    if let Some(h) = touch_row_height {
        row_builder = row_builder.height(h);
    }
    if count > 0 {
        row_builder = row_builder.detail(count.to_string());
    }
    let built = row_builder
        .build(k)
        .key(format!("sidebar/nav/{}", target.slug()));
    if announce {
        built.press_on_return().a11y_selected(selected)
    } else {
        built
    }
}
