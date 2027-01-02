// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! 3-pane desktop vault workspace (`SplitView` keyed `"workspace/split"` with `"workspace/sidebar"`,
//! `"workspace/list"`, and `"workspace/detail"`), virtualized 10,000+ item list (`El::virtual_rows`),
//! recessed list search bar with OS-aware shortcut hint, and bottom-right pinned toast.
//!
//! Layout geometry targets `design/ui-mock/basepass-ui-mock.html` and Contract §5.4 (`200 pt`
//! resizable sidebar | `300 pt` fixed item list | `1fr` (`680 pt` at `1180 pt`) detail pane),
//! omitting `SplitView`'s default 48 pt titlebar band so each column owns a flush `38 pt`
//! window-drag strip via `views::components::drag_strip`.

use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use arxiph_core::ItemType;
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    ApiCredentialItem, ItemContent, ItemMetadata, ItemPayload, PasskeyItem, SecureNoteItem,
    SshKeyItem, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, StoredPasskey};
use arxiph_crypto::secret::secret_bytes;
use arxiph_theme::{ArxiphExt, Kit, brand, icons, metrics};
use rune::{Align, Color, Cx, El, LiveRegion, ScrollSpec, TextStyle, Tx, col, el, row, text};
use rune_kit_core::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Placement, Popover,
    SplitView, TextInput,
};

use crate::desktop::shortcuts;
use crate::responsive_state::{LayoutClass, effective_layout_class};
use crate::state::{AppState, NavSection, VaultListEntry, ZeroizingVaultState};
use crate::views::components::{self, AvatarSize, PillTone};
use crate::views::{
    audit, contacts, contacts_inbox, contacts_modals, detail, emergency_access, generator,
    import_export, passkeys, requests, responsive, seats, sends, settings, share_to_contact,
    shared_vaults, sidebar, travel_mode, watchtower,
};
use crate::worker::WorkerCommand;

/// Fixed base row height in points for virtualized vault list items (`El::virtual_rows`).
pub const ITEM_ROW_HEIGHT: f32 = metrics::ROW_H;

/// Search input height inside the middle list column (`34 pt`, matching mockup `.search`).
const SEARCH_BAR_HEIGHT: f32 = 34.0;

/// Quiet `<kbd>` shortcut hint typography inside the search input (`11/14`, JetBrains Mono 500).
const SEARCH_KBD_STYLE: TextStyle = TextStyle::new(11.0, 500.0).mono().lh(14.0);

/// Monotonic nonce mixed into newly created local item UUIDv7 random tails.
static NEW_ITEM_NONCE: AtomicU64 = AtomicU64::new(1);

/// Desktop right-of-sidebar pane arrangement for the active [`NavSection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DesktopMainMode {
    /// Vault / kind item list (`300 pt` fixed) + flexible detail inspector (`1fr`).
    ItemListAndDetail,
    /// Secondary view exposing both a main surface (`workspace/list`) and inspector (`workspace/detail`).
    SecondarySplit,
    /// Full-width single-pane view (`Generator`, `Settings`).
    FullWidthSingle,
}

/// Render the unlocked 3-pane vault workspace (or delegate to `responsive::workspace_shell` on
/// `Compact` phone and `Medium` tablet viewports).
#[must_use]
pub fn view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    cx: &mut Cx<AppState>,
    k: &Rc<Kit>,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let class = effective_layout_class(cx.window_width(), state.responsive.forced_class);
    let is_expanded = class == LayoutClass::Expanded;
    let is_compact = class == LayoutClass::Compact;

    let sidebar_el = if is_expanded {
        sidebar::view(unlocked, state.desktop.update.ready_version(), 0.0, k, ext)
    } else {
        sidebar::compact_drawer_view(unlocked, state.desktop.update.ready_version(), k, ext)
    };

    let main_pane = match &unlocked.nav {
        NavSection::AgentSeats => {
            if is_expanded {
                seats::main_view(unlocked, k, ext)
            } else {
                seats::compact_main_view(unlocked, k, ext)
            }
        }
        NavSection::AuditTrail => {
            if is_expanded {
                audit::view(state, unlocked, k, ext)
            } else {
                audit::compact_view(state, unlocked, k, ext)
            }
        }
        NavSection::Sends => {
            if is_expanded {
                sends::main_view(state, unlocked, k, ext, layer)
            } else {
                sends::compact_main_view(state, unlocked, k, ext, layer)
            }
        }
        NavSection::Requests => {
            if is_expanded {
                requests::main_view(unlocked, k, ext, layer)
            } else {
                requests::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::Watchtower => {
            if is_expanded {
                watchtower::main_view(unlocked, k, ext)
            } else if is_compact {
                watchtower::compact_main_view(unlocked, k, ext)
            } else {
                watchtower::tablet_main_view(unlocked, k, ext)
            }
        }
        NavSection::SharedVaults => {
            if is_expanded {
                shared_vaults::main_view(unlocked, k, ext, layer)
            } else {
                shared_vaults::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::Contacts => {
            if is_expanded {
                contacts::main_view(state, unlocked, k, ext, layer)
            } else {
                contacts::compact_main_view(state, unlocked, k, ext, layer)
            }
        }
        NavSection::ContactsInbox => {
            if is_expanded {
                contacts_inbox::main_view(state, unlocked, k, ext, layer)
            } else {
                contacts_inbox::compact_main_view(state, unlocked, k, ext, layer)
            }
        }
        NavSection::ImportExport => {
            if is_expanded {
                import_export::main_view(unlocked, k, ext, layer)
            } else {
                import_export::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::Passkeys => {
            if is_expanded {
                passkeys::main_view(unlocked, k, ext)
            } else {
                passkeys::compact_main_view(unlocked, k, ext)
            }
        }
        NavSection::Generator => {
            if is_expanded {
                generator::main_view(unlocked, k, ext)
            } else {
                generator::compact_main_view(unlocked, k, ext)
            }
        }
        NavSection::Settings => {
            if is_expanded {
                settings::main_view(state, unlocked, k, ext, layer)
            } else {
                settings::compact_main_view(state, unlocked, k, ext, layer)
            }
        }
        NavSection::TravelMode => {
            if is_expanded {
                travel_mode::main_view(state, unlocked, k, ext, layer)
            } else {
                travel_mode::compact_main_view(state, unlocked, k, ext, layer)
            }
        }
        NavSection::EmergencyAccess => {
            if is_expanded {
                emergency_access::main_view(state, unlocked, k, ext, layer)
            } else {
                emergency_access::compact_main_view(state, unlocked, k, ext, layer)
            }
        }
        NavSection::All
        | NavSection::Favorites
        | NavSection::Trash
        | NavSection::ItemType(_)
        | NavSection::Folder(_)
        | NavSection::Tag(_)
        | NavSection::SharedVault(_) => {
            if is_compact {
                el().key("workspace/compact-list-placeholder")
            } else {
                item_list_view(unlocked, is_expanded, k, ext, layer)
            }
        }
    };

    let detail_el = match &unlocked.nav {
        NavSection::AgentSeats => seats::inspector_view(unlocked, k, ext),
        NavSection::AuditTrail => audit::inspector_view(unlocked, k, ext),
        NavSection::Sends => sends::inspector_view(unlocked, k, ext),
        NavSection::Requests => requests::inspector_view(unlocked, k, ext),
        NavSection::Watchtower => watchtower::inspector_view(unlocked, k, ext),
        NavSection::SharedVaults => shared_vaults::inspector_view(unlocked, k, ext),
        NavSection::Contacts => contacts::inspector_view(unlocked, k, ext),
        NavSection::ContactsInbox => contacts_inbox::inspector_view(unlocked, k, ext),
        NavSection::ImportExport => import_export::inspector_view(unlocked, k, ext),
        NavSection::Passkeys => passkeys::inspector_view(unlocked, k, ext),
        NavSection::Generator => el().key("workspace/single-pane-sentinel"),
        NavSection::TravelMode => travel_mode::inspector_view(unlocked, k, ext),
        NavSection::EmergencyAccess => emergency_access::inspector_view(unlocked, k, ext),
        NavSection::Settings => {
            if state.settings_section() == crate::state::SettingsSection::ImportExport {
                import_export::inspector_view(unlocked, k, ext)
            } else {
                el().key("workspace/single-pane-sentinel")
            }
        }
        NavSection::All
        | NavSection::Favorites
        | NavSection::Trash
        | NavSection::ItemType(_)
        | NavSection::Folder(_)
        | NavSection::Tag(_)
        | NavSection::SharedVault(_) => {
            if is_expanded {
                detail::view(unlocked, k, ext, layer)
            } else {
                // Compact phone renders `compact_detail_view` and Medium tablet renders
                // `tablet_detail_view` directly inside `responsive::workspace_shell`, avoiding
                // duplicate overlay mounts into `layer`.
                el().key("workspace/responsive-detail-placeholder")
            }
        }
    };

    // Non-blocking bottom-right toast pinned directly without a full-viewport wrapper
    // (`El::pin(left, top, right, bottom)` per Contract §2.1 & §5.4). On Compact phone viewports,
    // clear the bottom safe area (Home Indicator) and the 5-tab bar so toasts never obscure tabs.
    let safe = cx.safe_area();
    let safe_bottom = if safe[2].is_finite() && safe[2] > 0.0 {
        safe[2]
    } else {
        0.0
    };
    let kb = cx.keyboard_inset();
    let kb_inset = if kb.is_finite() && kb > 0.0 { kb } else { 0.0 };
    let tab_clearance = if is_compact
        && matches!(
            state.responsive.mobile_pane,
            crate::responsive_state::MobilePane::List
        )
        && kb_inset <= 0.0
    {
        72.0
    } else {
        0.0
    };
    let base_bottom = 20.0 + safe_bottom.max(kb_inset) + tab_clearance;

    if let Some(toast_msg) = &unlocked.toast_message {
        let bottom_offset = if state.desktop.clipboard_countdown.is_some() {
            base_bottom + 72.0
        } else {
            base_bottom
        };
        let toast_max_w = (cx.window_width() - 40.0).clamp(200.0, 360.0);
        layer.push(build_workspace_toast(
            toast_msg,
            unlocked.toast_is_error,
            bottom_offset,
            toast_max_w,
            k,
        ));
    }

    // Section-independent dialogs: contacts modals, the share-with-contact modal and the Grant
    // Agent Seat dialog (opened from Agent Seats, Settings › Agents and the contacts Inbox).
    contacts_modals::mount_contacts_modals(state, unlocked, is_compact, k, ext, layer);
    share_to_contact::mount_share_modal(state, unlocked, is_compact, k, ext, layer);
    if unlocked.seat_modal.open {
        seats::build_grant_seat_modal(unlocked, k, ext, layer);
    }

    crate::desktop::mount_workspace_overlays(state, unlocked, base_bottom, k, ext, layer);

    if !is_expanded {
        let shell = responsive::workspace_shell(
            state, unlocked, cx, k, ext, sidebar_el, main_pane, detail_el, layer,
        )
        .unwrap_or_else(|| col().key("workspace/responsive-empty").w_full().h_full());
        // Folder actions start in the navigation drawer: mount them above it.
        sidebar::mount_folder_overlays(unlocked, is_compact, k, layer);
        return shell;
    }
    sidebar::mount_folder_overlays(unlocked, is_compact, k, layer);

    let main_panes = match desktop_main_mode(&unlocked.nav) {
        DesktopMainMode::ItemListAndDetail => row()
            .key("workspace/panes")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .child(
                col()
                    .key("workspace/list")
                    .w(metrics::LIST_W)
                    .min_w(metrics::LIST_W)
                    .h_full()
                    .min_h(0.0)
                    .fill(k.c.layer_01)
                    .border_sides([0.0, 1.0, 0.0, 0.0], k.c.border_muted)
                    .child(main_pane),
            )
            .child(
                col()
                    .key("workspace/detail")
                    .grow(1.0)
                    .min_w(0.0)
                    .h_full()
                    .min_h(0.0)
                    .fill(k.c.layer_01)
                    .child(detail_el),
            ),
        DesktopMainMode::SecondarySplit => {
            let wide_audit = unlocked.nav == NavSection::AuditTrail;
            let detail_col = col()
                .key("workspace/detail")
                .h_full()
                .min_h(0.0)
                .fill(k.c.layer_01)
                .child(detail_el);
            let detail_col = if wide_audit {
                detail_col.w(268.0)
            } else {
                detail_col.grow(1.0).min_w(0.0)
            };
            row()
                .key("workspace/panes")
                .w_full()
                .h_full()
                .min_w(0.0)
                .min_h(0.0)
                .child(
                    col()
                        .key("workspace/list")
                        .grow(if wide_audit { 1.0 } else { 1.15 })
                        .min_w(0.0)
                        .h_full()
                        .min_h(0.0)
                        .fill(k.c.layer_01)
                        .border_sides([0.0, 1.0, 0.0, 0.0], k.c.border_muted)
                        .child(main_pane),
                )
                .child(detail_col)
        }
        DesktopMainMode::FullWidthSingle => col()
            .key("workspace/detail")
            .w_full()
            .h_full()
            .min_w(0.0)
            .min_h(0.0)
            .fill(k.c.layer_01)
            .child(main_pane),
    };

    let split = SplitView::new(main_panes)
        .key("workspace/split")
        .pane_keys("workspace/sidebar", "workspace/main", "workspace/inspector")
        .sidebar(
            &state.sidebar_pane,
            |s: &mut AppState| &mut s.sidebar_pane,
            sidebar_el,
        )
        .titlebar(false)
        .titlebar_inset(0.0)
        .hide_sidebar_toggle()
        .flat_main(true)
        .background(Some(k.c.bg_base))
        .reduced_motion(cx.is_reduced_motion())
        .build(k);

    let titlebar_label = format!("Arxiph — {}", unlocked.vault_name);
    col()
        .key("workspace/shell")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(components::titlebar::titlebar_row(
            "workspace/titlebar",
            cx.titlebar_inset(),
            Some(&titlebar_label),
            None,
            k,
        ))
        .child(
            el().key("workspace/split-wrap")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .child(split),
        )
}

const fn desktop_main_mode(nav: &NavSection) -> DesktopMainMode {
    match nav {
        NavSection::Generator | NavSection::Settings => DesktopMainMode::FullWidthSingle,
        NavSection::AgentSeats
        | NavSection::AuditTrail
        | NavSection::Sends
        | NavSection::Requests
        | NavSection::Watchtower
        | NavSection::SharedVaults
        | NavSection::Contacts
        | NavSection::ContactsInbox
        | NavSection::ImportExport
        | NavSection::Passkeys
        | NavSection::TravelMode
        | NavSection::EmergencyAccess => DesktopMainMode::SecondarySplit,
        NavSection::All
        | NavSection::Favorites
        | NavSection::Trash
        | NavSection::ItemType(_)
        | NavSection::Folder(_)
        | NavSection::Tag(_)
        | NavSection::SharedVault(_) => DesktopMainMode::ItemListAndDetail,
    }
}

fn build_workspace_toast(
    toast_msg: &str,
    is_error: bool,
    bottom_offset: f32,
    max_w: f32,
    k: &Kit,
) -> El {
    let icon = if is_error {
        icons::triangle_alert(16.0, k.c.danger.icon)
    } else {
        icons::circle_check(16.0, k.c.success.icon)
    };
    // Long messages (e.g. a failed Face ID enrollment on a phone) wrap instead of truncating.
    row()
        .key("workspace/toast")
        .pin(None, None, Some(20.0), Some(bottom_offset))
        .wheel_passes_below()
        .role(if is_error { "alert" } else { "status" })
        .live_region(if is_error {
            LiveRegion::Assertive
        } else {
            LiveRegion::Polite
        })
        .max_w(max_w)
        .px(14.0)
        .py(8.0)
        .gap(8.0)
        .items_start()
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(
            1.0,
            if is_error {
                k.c.danger.fg
            } else {
                k.c.border_strong
            },
        )
        .child(icon.key("workspace/toast-icon").a11y_hidden().mt(1.0))
        .child(
            text(toast_msg)
                .key("workspace/toast-text")
                .font(k.ty.ui_compact)
                .color(k.c.text_base)
                .wrap()
                .shrink()
                .min_w(0.0),
        )
}

fn item_list_view(
    unlocked: &ZeroizingVaultState,
    show_header_chrome: bool,
    k: &Rc<Kit>,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let search_has_text = !unlocked.search_edit.text.is_empty();
    let kbd_border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    let mut search_builder = TextInput::new(&unlocked.search_edit)
        .leading_icon(&icons::raw::SEARCH)
        .leading_icon_size(14.0)
        .placeholder("Search vault...")
        .label("Search vault")
        .height(SEARCH_BAR_HEIGHT)
        .width(None)
        .on_edit_opt(|s: &mut AppState| s.unlocked_mut().map(|u| &mut u.search_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.recompute_filtered();
            }
        });

    if search_has_text {
        search_builder = search_builder
            .clear_button()
            .clear_button_label("Clear search")
            .on_action(|s: &mut AppState, _tx| {
                if let Some(u) = s.unlocked_mut() {
                    u.search_edit.replace_text(String::new());
                    u.recompute_filtered();
                }
            });
    } else {
        let hint_text = shortcuts::format_shortcut_hint("K");
        let kbd_chip = el()
            .key("workspace/search-kbd")
            .px(5.0)
            .py(1.0)
            .radius(k.radius.xs)
            .border(1.0, kbd_border)
            .a11y_hidden()
            .child(
                text(hint_text)
                    .key("workspace/search-kbd-text")
                    .font(k.text(SEARCH_KBD_STYLE))
                    .color(k.c.text_faint)
                    .nowrap(),
            );
        search_builder = search_builder.trailing(kbd_chip);
    }

    let new_item_trigger = IconButton::new(&icons::raw::PLUS)
        .variant(IconButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .side(SEARCH_BAR_HEIGHT)
        .pressed(unlocked.create_item_picker_open)
        .label("New Item")
        .help("Create a new vault item")
        .press_on_return(true)
        .on_press(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.create_item_picker_open = !u.create_item_picker_open;
            }
        })
        .build(k)
        .key("workspace/new-item-btn");

    let picker_kinds: [(ItemType, &'static str); 7] = [
        (ItemType::Login, "Login"),
        (ItemType::SecureNote, "Secure Note"),
        (ItemType::Card, "Payment Card"),
        (ItemType::Identity, "Identity"),
        (ItemType::SshKey, "SSH Key"),
        (ItemType::ApiCredential, "API Credential"),
        (ItemType::Passkey, "Passkey"),
    ];
    let mut new_item_popover = Popover::new("workspace/new-item-popover")
        .content_key("workspace/new-item-popover-content")
        .trigger(new_item_trigger)
        .title("New Vault Item")
        .open(unlocked.create_item_picker_open)
        .placement(Placement::BottomEnd)
        .width(220.0)
        .backdrop_blur(12.0)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.create_item_picker_open = false;
            }
        });
    if unlocked.create_item_picker_open {
        let mut kind_list = col().key("workspace/new-item-kinds").w_full().gap(4.0);
        for (kind, label) in picker_kinds {
            let glyph = sidebar::icon_for_item_type(kind);
            kind_list = kind_list.child(
                Button::new(label)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .icon(glyph)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        create_new_vault_item_of_type(s, kind, tx);
                    })
                    .build(k)
                    .key(format!("workspace/new-kind/{kind:?}"))
                    .w_full(),
            );
        }
        new_item_popover = new_item_popover.child(kind_list);
    }

    let search_bar = row()
        .key("list/search-row")
        .w_full()
        .px(10.0)
        .pb(8.0)
        .gap(6.0)
        .items_center()
        .child(
            el().key("list/search-wrap")
                .grow(1.0)
                .min_w(0.0)
                .child(search_builder.build(k).key("workspace/search")),
        )
        .child(new_item_popover.build(k, layer));

    let count = unlocked.filtered_indices.len();
    let list_body = if count == 0 {
        let is_empty_vault = crate::views::detail::vault_has_no_active_items(unlocked)
            && unlocked.search_edit.text.trim().is_empty()
            && !matches!(unlocked.nav, NavSection::Trash);
        let mut empty_col = col()
            .key("list/empty")
            .role("status")
            .live_region(LiveRegion::Polite)
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .center()
            .padding(24.0)
            .gap(10.0)
            .child(
                brand::mark_mono(36.0, k.c.icon_faint)
                    .key("list/empty-icon")
                    .a11y_hidden(),
            )
            .child(
                text(if is_empty_vault {
                    "No items yet"
                } else {
                    "No vault items match this view"
                })
                .key("list/empty-title")
                .font(k.ty.ui_medium)
                .color(k.c.text_muted)
                .align(Align::Center)
                .wrap()
                .w_full(),
            );
        if is_empty_vault {
            empty_col = empty_col.child(
                text("Use the quick actions on the right or press + above to add your first item.")
                    .key("list/empty-hint")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint)
                    .align(Align::Center)
                    .wrap()
                    .w_full(),
            );
        }
        empty_col
    } else {
        let row_kit = Rc::clone(k);
        let row_ext = *ext;
        let row_height = k.text_size(ITEM_ROW_HEIGHT);
        let selected_id = unlocked.selected_id;
        let version_key = (
            unlocked.list_rev,
            selected_id,
            k.c.bg_base.r.to_bits(),
            k.is_increased_contrast(),
            k.text_scale().to_bits(),
        );

        // Enforce `.min_h(0.0)` on EVERY intermediate flex column between the bounded-height
        // workspace root and `.scroll(..)` so the virtual viewport never collapses to 0 pt.
        // Never place `.window_drag()` on the scroll viewport or any list row (Contract §2.3).
        col()
            .key("list/scroll-viewport")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .child(
                col()
                    .key("list/virtual-rows")
                    .role("list")
                    .label("Vault items")
                    .w_full()
                    .px(6.0)
                    .pb(6.0)
                    .focus_group()
                    .focus_follows()
                    .virtual_rows(
                        count,
                        row_height,
                        |s: &AppState, i| s.virtual_row_key(i),
                        move |s: &AppState, i| {
                            build_virtual_item_row(s, i, &row_kit, &row_ext, row_height)
                        },
                    )
                    .virtual_rows_version(version_key),
            )
    };

    let mut root = col()
        .key("list/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01);

    if show_header_chrome {
        root = root.pt(10.0).child(search_bar);
    } else {
        // Medium tablet topbar already owns window drag and the single `workspace/search` input;
        // add subtle top breathing room above the virtualized item rows.
        root = root.pt(8.0);
    }

    if matches!(unlocked.nav, NavSection::Trash) && unlocked.trash_count() > 0 {
        root = root.child(
            row()
                .key("list/trash-banner")
                .w_full()
                .px(10.0)
                .pb(8.0)
                .items_center()
                .justify_between()
                .gap(8.0)
                .child(
                    text(format!("{} trashed item(s)", unlocked.trash_count()))
                        .key("list/trash-count")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("Empty Trash")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::TRASH)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            let now = s.clock;
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::EmptyTrash);
                                tx.announce("Emptying trash", LiveRegion::Polite);
                            } else if let Some(u) = s.unlocked_mut() {
                                u.items.retain(|e| !e.metadata.is_deleted());
                                u.selected_id = None;
                                u.selected_item = None;
                                u.recompute_filtered();
                                u.set_toast("Trash emptied", now, tx);
                            }
                        })
                        .build(k)
                        .key("list/empty-trash-btn"),
                ),
        );
    }

    root.child(list_body)
}

fn build_virtual_item_row(
    state: &AppState,
    filtered_index: usize,
    k: &Kit,
    ext: &ArxiphExt,
    row_height: f32,
) -> El {
    let Some(unlocked) = state.unlocked() else {
        return el().h(row_height);
    };
    let Some(&entry_idx) = unlocked.filtered_indices.get(filtered_index) else {
        return el().h(row_height);
    };
    let Some(entry) = unlocked.items.get(entry_idx) else {
        return el().h(row_height);
    };

    let item_id = entry.metadata.id;
    let is_selected = unlocked.selected_id == Some(item_id);

    let subtitle_str = entry
        .metadata
        .subtitle
        .as_deref()
        .or(entry.metadata.primary_domain.as_deref())
        .unwrap_or(entry.type_label);

    let mut row_el = row()
        .w_full()
        .h(row_height)
        .px(10.0)
        .py(6.0)
        .gap(10.0)
        .items_center()
        .radius(k.radius.md)
        .role("listitem")
        .label(entry.metadata.title.clone())
        .a11y_selected(is_selected)
        .focus_selected(is_selected)
        .focusable(true)
        .press_on_return()
        .fill(if is_selected {
            ext.primary_soft
        } else {
            Color::TRANSPARENT
        })
        .hover_fill(if is_selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .on_press(move |s: &mut AppState, tx: &mut Tx| s.select_item(item_id, tx))
        .child(components::monogram_avatar(
            format!("list/avatar/{item_id}"),
            entry.metadata.title.as_str(),
            AvatarSize::Sm,
            k,
            ext,
        ))
        .child(
            col()
                .key("copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(entry.metadata.title.as_str())
                        .key("title")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(subtitle_str)
                        .key("subtitle")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        );

    if is_selected {
        row_el = if k.is_increased_contrast() {
            row_el.border(1.0, k.c.border_active)
        } else {
            row_el.border_sides([0.0, 0.0, 0.0, 2.0], k.c.bg_accent)
        };
    }

    if let Some(badge_el) = build_row_trailing_indicator(unlocked, entry, k, ext) {
        row_el = row_el.child(badge_el);
    }

    row_el
}

fn build_row_trailing_indicator(
    unlocked: &ZeroizingVaultState,
    entry: &VaultListEntry,
    k: &Kit,
    ext: &ArxiphExt,
) -> Option<El> {
    // G12: Read non-secret metadata flags directly so PK / TOTP pills render immediately without
    // decrypting unselected rows, while still honoring any freshly edited in-memory cached item.
    let cached = unlocked.item_cache.get(&entry.metadata.id);
    let has_passkey = entry.metadata.has_passkey
        || entry.metadata.item_type == ItemType::Passkey
        || cached.is_some_and(|item| match &item.payload.content {
            ItemContent::Login(login) => !login.passkeys.is_empty(),
            ItemContent::Passkey(_) => true,
            _ => false,
        });

    if has_passkey {
        return Some(components::status_pill(
            "pill",
            "PK",
            None,
            PillTone::Success,
            k,
            ext,
        ));
    }

    let has_totp = entry.metadata.has_totp
        || cached.is_some_and(|item| match &item.payload.content {
            ItemContent::Login(login) => login.totp.is_some(),
            _ => false,
        });
    if has_totp {
        return Some(components::status_pill(
            "pill",
            "TOTP",
            None,
            PillTone::Accent,
            k,
            ext,
        ));
    }

    if entry.metadata.favorite {
        return Some(
            icons::star_filled(13.0, ext.favorite)
                .key("fav")
                .a11y_hidden(),
        );
    }

    None
}

/// Create a fresh in-memory editable vault item draft of the explicitly requested [`ItemType`].
///
/// Nothing is written to SQLite, added to `unlocked.items`, synced, or audited until the user
/// presses Save; pressing Cancel discards the draft completely.
pub fn create_new_vault_item_of_type(state: &mut AppState, kind: ItemType, tx: &mut Tx) {
    let unix_ms = u64::try_from(tx.unix_ms()).unwrap_or(0);
    let mut draft_item: Option<VaultItem> = None;

    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.create_item_picker_open = false;
        let now_ms = if unix_ms > 0 {
            unix_ms
        } else {
            unlocked.totp_now_unix_secs.saturating_mul(1_000)
        };
        let (default_title, content): (String, ItemContent) = match kind {
            ItemType::Login => (
                "Untitled Login".to_owned(),
                ItemContent::Login(Box::default()),
            ),
            ItemType::SecureNote => (
                "Untitled Note".to_owned(),
                ItemContent::SecureNote(SecureNoteItem::default()),
            ),
            ItemType::Card => (
                "Untitled Card".to_owned(),
                ItemContent::Card(Box::default()),
            ),
            ItemType::Identity => (
                "Untitled Identity".to_owned(),
                ItemContent::Identity(Box::default()),
            ),
            ItemType::SshKey => (
                crate::views::detail::default_ssh_key_title(Some("ed25519"), None, now_ms),
                ItemContent::SshKey(SshKeyItem::default()),
            ),
            ItemType::ApiCredential => (
                "Untitled API Key".to_owned(),
                ItemContent::ApiCredential(ApiCredentialItem::default()),
            ),
            ItemType::Passkey => (
                "Untitled Passkey".to_owned(),
                ItemContent::Passkey(Box::new(PasskeyItem {
                    passkey: StoredPasskey {
                        credential_id: Vec::new(),
                        rp_id: String::new(),
                        rp_name: None,
                        user_handle: None,
                        user_name: None,
                        display_name: None,
                        algorithm: PasskeyAlgorithm::Es256,
                        private_key: secret_bytes(Vec::new()),
                        sign_count: 0,
                        backup_flags: BackupFlags::default(),
                        created_at_ms: i64::try_from(now_ms).unwrap_or(0),
                        prf_seeds: None,
                    },
                    uris: Vec::new(),
                })),
            ),
        };

        let seq = NEW_ITEM_NONCE.fetch_add(1, Ordering::Relaxed);
        let mut rand_tail = [0u8; 10];
        rand_tail[..8].copy_from_slice(&seq.to_be_bytes());
        let len_u16 = (unlocked.items.len() & 0xffff) as u16;
        rand_tail[8..10].copy_from_slice(&len_u16.to_be_bytes());

        let vault_id = match &unlocked.nav {
            NavSection::SharedVault(vid) => VaultId::parse_str(vid).ok(),
            _ => None,
        }
        .or_else(|| unlocked.items.first().map(|e| e.metadata.vault_id))
        .unwrap_or_else(|| VaultId::new_v7(now_ms, rand_tail));
        let item_id = ItemId::new_v7(now_ms, rand_tail);

        let mut meta = ItemMetadata::new(item_id, vault_id, kind, default_title, now_ms);
        if let NavSection::Folder(fid) = &unlocked.nav {
            meta.folder_id = Some(*fid);
        } else if let NavSection::Tag(tid) = &unlocked.nav
            && let Some(tag) = unlocked.tags.iter().find(|t| t.id == *tid)
        {
            meta.tags.push(tag.name.clone());
        }

        if let Ok(item) = VaultItem::new(meta, ItemPayload::new(content)) {
            draft_item = Some(item);
        }
    }

    if let Some(item) = draft_item {
        state.begin_new_item_draft(item, tx);
    }
}
