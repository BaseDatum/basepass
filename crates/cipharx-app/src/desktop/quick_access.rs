// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Floating Quick Access search & copy overlay (`"quick-access/overlay"`).
//!
//! Invoked via the global shortcut (`CmdOrCtrl+Shift+Space`), system tray menu, or native `Vault`
//! menu. Supports keyboard-first navigation (`Up` / `Down` / `Return` / `Escape`) without touching
//! disk or decrypting unselected items on the UI thread.

use cipharx_core::ItemType;
use cipharx_core::ids::ItemId;
use cipharx_core::item::ItemContent;
use cipharx_crypto::secret::ExposeSecret;
use cipharx_theme::{CipharxExt, Kit, icons};
use rune::{El, LiveRegion, Tx, col, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Divider, IconButton, IconButtonVariant, Keybind, TextInput,
};

use crate::desktop::security;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{self, AvatarSize};
use crate::worker::WorkerCommand;

/// Maximum number of search results rendered inside the Quick Access overlay.
pub const MAX_QUICK_ACCESS_RESULTS: usize = 8;

/// Open the floating Quick Access overlay (only while unlocked) and focus its search input.
pub fn open(state: &mut AppState, tx: &mut Tx) {
    if !state.session.is_unlocked() {
        tx.announce("Unlock your vault to use Quick Access", LiveRegion::Polite);
        return;
    }
    state.desktop.quick_access.open = true;
    state
        .desktop
        .quick_access
        .query_edit
        .replace_text(String::new());
    state.desktop.quick_access.selected_index = 0;
    recompute_matches(state);
    tx.focus_when_shown("quick-access/query", true);
}

/// Close the floating Quick Access overlay, wipe its query buffer, and restore focus cleanly.
pub fn close(state: &mut AppState, tx: &mut Tx) {
    state.desktop.quick_access.clear_and_close();
    tx.return_focus("workspace/search", false);
}

/// Toggle the floating Quick Access overlay open or closed.
pub fn toggle(state: &mut AppState, tx: &mut Tx) {
    if state.desktop.quick_access.open {
        close(state, tx);
    } else {
        open(state, tx);
    }
}

/// Recompute `state.desktop.quick_access.matched_indices` from the current query against active
/// (non-trashed) items, prioritizing title-prefix matches and favorites.
pub fn recompute_matches(state: &mut AppState) {
    let needle = state
        .desktop
        .quick_access
        .query_edit
        .text
        .trim()
        .to_ascii_lowercase();

    let mut ranked: Vec<(u8, usize)> = Vec::new();
    if let Some(unlocked) = state.unlocked() {
        for (idx, entry) in unlocked.items.iter().enumerate() {
            if entry.metadata.is_deleted() {
                continue;
            }
            if needle.is_empty() {
                let rank = if entry.metadata.favorite { 0 } else { 1 };
                ranked.push((rank, idx));
            } else if entry.search_haystack.contains(&needle) {
                let title_lower = entry.metadata.title.to_ascii_lowercase();
                let rank = if title_lower.starts_with(&needle) {
                    0
                } else if entry.metadata.favorite {
                    1
                } else {
                    2
                };
                ranked.push((rank, idx));
            }
        }
    }

    ranked.sort_by_key(|&(rank, idx)| (rank, idx));
    state.desktop.quick_access.matched_indices = ranked
        .into_iter()
        .take(MAX_QUICK_ACCESS_RESULTS)
        .map(|(_, idx)| idx)
        .collect();

    let len = state.desktop.quick_access.matched_indices.len();
    if len == 0 {
        state.desktop.quick_access.selected_index = 0;
    } else if state.desktop.quick_access.selected_index >= len {
        state.desktop.quick_access.selected_index = len - 1;
    }
}

/// Move the keyboard highlight up (`delta < 0`) or down (`delta > 0`) within matched results.
pub fn move_selection(state: &mut AppState, delta: isize) {
    let len = state.desktop.quick_access.matched_indices.len();
    if len == 0 {
        state.desktop.quick_access.selected_index = 0;
        return;
    }
    let current = state.desktop.quick_access.selected_index;
    let next = if delta >= 0 {
        (current + (delta as usize)) % len
    } else {
        let step = delta.unsigned_abs() % len;
        (current + len - step) % len
    };
    state.desktop.quick_access.selected_index = next;
}

/// Activate the currently highlighted Quick Access row: select it in the main workspace and close
/// Quick Access.
pub fn activate_selected(state: &mut AppState, tx: &mut Tx) {
    let chosen_idx = state
        .desktop
        .quick_access
        .matched_indices
        .get(state.desktop.quick_access.selected_index)
        .copied();
    let chosen = chosen_idx.and_then(|idx| {
        state
            .unlocked()
            .and_then(|u| u.items.get(idx))
            .map(|entry| (entry.metadata.id, entry.metadata.title.clone()))
    });

    let Some((item_id, title)) = chosen else {
        close(state, tx);
        return;
    };

    state.select_item(item_id, tx);
    close(state, tx);
    tx.announce(format!("Selected {title}"), LiveRegion::Polite);
}

/// Copy the primary secret (or username/public key when no secret exists) of a cached vault item
/// via Rune's concealed auto-clearing clipboard (`Tx::copy_secret`) and close Quick Access.
pub fn copy_primary_secret_for_item(state: &mut AppState, item_id: ItemId, tx: &mut Tx) {
    let copied: Option<(String, String)> = state.unlocked().and_then(|u| {
        let item = u.item_cache.get(&item_id)?;
        let title = item.metadata.title.as_str();
        match &item.payload.content {
            ItemContent::Login(login) => {
                if let Some(pwd) = &login.password {
                    Some((format!("{title} password"), pwd.expose_secret().to_owned()))
                } else {
                    login
                        .username
                        .as_ref()
                        .map(|user| (format!("{title} username"), user.clone()))
                }
            }
            ItemContent::ApiCredential(api) => Some((
                format!("{title} API secret"),
                api.secret.expose_secret().to_owned(),
            )),
            ItemContent::SecureNote(note) => Some((
                format!("{title} note"),
                note.body.expose_secret().to_owned(),
            )),
            ItemContent::Card(card) => card
                .number
                .as_ref()
                .map(|n| (format!("{title} card number"), n.expose_secret().to_owned())),
            ItemContent::SshKey(ssh) => {
                Some((format!("{title} public key"), ssh.public_key.clone()))
            }
            ItemContent::Identity(id) => id
                .email
                .as_ref()
                .map(|email| (format!("{title} email"), email.clone())),
            ItemContent::Passkey(_) => None,
        }
    });

    if let Some((label, value)) = copied {
        let clear_secs = security::configured_clipboard_clear_secs();
        security::copy_secret_with_countdown(state, &label, &value, clear_secs, tx);
        close(state, tx);
    } else if let Some(worker) = &state.worker {
        // Off-UI-thread single-item decrypt & copy for uncached items (G12).
        let _ = worker.send(WorkerCommand::CopyPrimarySecret { item_id });
        close(state, tx);
        tx.announce("Decrypting and copying secret", LiveRegion::Polite);
    } else {
        state.select_item(item_id, tx);
        close(state, tx);
        tx.announce("Opened item to load encrypted fields", LiveRegion::Polite);
    }
}

/// Mount the frosted floating Quick Access overlay (`"quick-access/overlay"`) into `layer`.
pub fn overlay_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) {
    let qa = &state.desktop.quick_access;

    let search_field = TextInput::new(&qa.query_edit)
        .leading_icon(&icons::raw::SEARCH)
        .large()
        .placeholder("Search vault items, domains, or tags...")
        .label("Quick Access Search")
        .clear_button()
        .width(None)
        .on_edit(|s: &mut AppState| &mut s.desktop.quick_access.query_edit)
        .on_change(|s: &mut AppState, _tx| recompute_matches(s))
        .on_action(|s: &mut AppState, _tx| {
            s.desktop
                .quick_access
                .query_edit
                .replace_text(String::new());
            recompute_matches(s);
        })
        .on_submit(|s: &mut AppState, tx: &mut Tx| activate_selected(s, tx))
        .build(k)
        .key("quick-access/query");

    let header = row()
        .key("quick-access/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .items_center()
        .child(search_field.grow(1.0).min_w(0.0))
        .child(
            Badge::new(format!("{} matches", qa.matched_indices.len()))
                .variant(BadgeVariant::Subtle)
                .mono()
                .build(k)
                .key("quick-access/count"),
        );

    let mut results_col = col()
        .key("quick-access/results")
        .w_full()
        .padding(8.0)
        .gap(4.0);

    if qa.matched_indices.is_empty() {
        results_col = results_col.child(
            col()
                .key("quick-access/empty")
                .w_full()
                .padding(24.0)
                .items_center()
                .gap(8.0)
                .child(icons::search(24.0, k.c.icon_faint).key("quick-access/empty-icon"))
                .child(
                    text("No matching vault items")
                        .key("quick-access/empty-text")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted),
                ),
        );
    } else {
        for (pos, &entry_idx) in qa.matched_indices.iter().enumerate() {
            let Some(entry) = unlocked.items.get(entry_idx) else {
                continue;
            };
            let item_id = entry.metadata.id;
            let is_selected = pos == qa.selected_index;
            let can_copy = entry.metadata.item_type != ItemType::Passkey;
            let subtitle = entry
                .metadata
                .subtitle
                .as_deref()
                .or(entry.metadata.primary_domain.as_deref())
                .unwrap_or(entry.type_label);

            // WCAG 4.1.2: keep the outer row container non-interactive so the item-open trigger
            // and the sibling Copy IconButton are never nested interactive controls.
            let select_btn = row()
                .key(format!("quick-access/select/{item_id}"))
                .grow(1.0)
                .min_w(0.0)
                .px(8.0)
                .py(6.0)
                .gap(10.0)
                .items_center()
                .radius(k.radius.md)
                .role("button")
                .label(format!("Open {}", entry.metadata.title))
                .focusable(true)
                .press_on_return()
                .hover_fill(if is_selected {
                    ext.primary_soft
                } else {
                    k.c.hover
                })
                .press_fill(k.c.pressed)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.select_item(item_id, tx);
                    close(s, tx);
                })
                .child(components::monogram_avatar(
                    format!("quick-access/avatar/{item_id}"),
                    &entry.metadata.title,
                    AvatarSize::Sm,
                    k,
                    ext,
                ))
                .child(
                    col()
                        .key(format!("quick-access/copy/{item_id}"))
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(entry.metadata.title.as_str())
                                .key(format!("quick-access/title/{item_id}"))
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .w_full(),
                        )
                        .child(
                            text(subtitle)
                                .key(format!("quick-access/sub/{item_id}"))
                                .font(ext.item_subtitle)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full(),
                        ),
                )
                .child(
                    Badge::new(entry.type_label)
                        .variant(BadgeVariant::Subtle)
                        .build(k)
                        .key(format!("quick-access/type/{item_id}")),
                );

            let mut item_row = row()
                .key(format!("quick-access/row/{item_id}"))
                .w_full()
                .px(4.0)
                .py(2.0)
                .gap(4.0)
                .items_center()
                .radius(k.radius.md)
                .role("option")
                .label(entry.metadata.title.clone())
                .a11y_selected(is_selected)
                .fill(if is_selected {
                    ext.primary_soft
                } else {
                    k.c.layer_01
                })
                .child(select_btn);

            if can_copy {
                item_row = item_row.child(
                    IconButton::new(&icons::raw::COPY)
                        .variant(IconButtonVariant::GhostMuted)
                        .label(format!("Copy primary secret for {}", entry.metadata.title))
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            copy_primary_secret_for_item(s, item_id, tx);
                        })
                        .build(k)
                        .key(format!("quick-access/copy-btn/{item_id}")),
                );
            }

            results_col = results_col.child(item_row);
        }
    }

    let footer = row()
        .key("quick-access/footer")
        .w_full()
        .px(14.0)
        .py(8.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .key("quick-access/hints")
                .gap(10.0)
                .items_center()
                .child(hint_chip(
                    "quick-access/hint-nav",
                    &["Up", "Down"],
                    "Navigate",
                    k,
                ))
                .child(hint_chip("quick-access/hint-open", &["Return"], "Open", k))
                .child(hint_chip("quick-access/hint-esc", &["Esc"], "Close", k)),
        )
        .child(
            text(format!(
                "Concealed copy clears in {}s",
                security::configured_clipboard_clear_secs()
            ))
            .key("quick-access/clip-note")
            .font(k.ty.text_xsmall)
            .color(k.c.text_faint),
        );

    let panel_border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_base
    };
    let panel = col()
        .key("quick-access/overlay")
        .role("dialog")
        .label("CiphArx Quick Access")
        .w(560.0)
        .max_w(580.0)
        .radius(k.radius.xl)
        .fill(k.c.layer_01)
        .backdrop_blur(12.0)
        .border(1.0, panel_border)
        .modal_tx(true, |s: &mut AppState, tx: &mut Tx| close(s, tx))
        .on_escape(|s: &mut AppState, tx: &mut Tx| close(s, tx))
        .focus_return("workspace/search")
        .child(header)
        .child(Divider::horizontal().build(k).key("quick-access/div-top"))
        .child(results_col)
        .child(
            Divider::horizontal()
                .build(k)
                .key("quick-access/div-bottom"),
        )
        .child(footer);

    layer.push(
        col()
            .key("quick-access/backdrop")
            .absolute(0.0, 0.0)
            .w_full()
            .h_full()
            .items_center()
            .pt(72.0)
            .px(24.0)
            .fill(k.c.scrim)
            .child(panel),
    );
}

fn hint_chip(key: &str, keys: &[&str], caption: &str, k: &Kit) -> El {
    row()
        .key(key)
        .gap(4.0)
        .items_center()
        .child(Keybind::new(keys).build(k).key("keys"))
        .child(
            text(caption)
                .key("caption")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted),
        )
}
