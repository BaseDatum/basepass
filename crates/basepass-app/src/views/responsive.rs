// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Responsive phone (`Compact < 640 pt`) and tablet (`Medium 640..1024 pt`) workspace shells,
//! `SwipeRow` mobile item actions, bottom navigation tab bar, slide-over navigation `Drawer`,
//! compact bottom actions `Sheet`, and phone-adapted Resend-style Secret Wells (T23 / Seam W4-S6).
//!
//! Returns `None` from [`workspace_shell`] when [`LayoutClass::Expanded`] (`>= 1024 pt`) is active
//! so desktop `views::workspace::view` renders the existing 3-pane `SplitView` byte-for-byte
//! identically.

use std::borrow::Cow;
use std::rc::Rc;

use basepass_core::ItemType;
use basepass_core::ids::ItemId;
use basepass_core::item::{CustomFieldValue, ItemContent, VaultItem};
use basepass_core::strength::StrengthScore;
use basepass_core::totp::TotpSecret;
use basepass_crypto::secret::ExposeSecret;
use basepass_theme::{BasePassExt, Kit, brand, icons, metrics};
use rune::{Color, Cx, El, Icon, LiveRegion, ScrollSpec, SwipeEdge, Tx, col, el, rich, row, text};
use rune_kit_core::{
    Button, ButtonVariant, ControlSize, Divider, Drawer, Field, Sheet, SheetDesktopPresentation,
    SwipeAction, SwipeActionTone, SwipeActions, SwipeRow, Switch, TextArea, TextInput,
    swipe_context_menu,
};

pub use crate::responsive_state::{
    COMPACT_MAX_WIDTH, LayoutClass, MEDIUM_MAX_WIDTH, MOBILE_TOUCH_TARGET_PT, MobilePane,
    MobileTab, PHONE_FLOOR_VIEWPORT_SIZE, PHONE_VIEWPORT_SIZE, RESPONSIVE_SCENES, ResponsiveState,
    TABLET_VIEWPORT_SIZE, adapt_lock_screen_width, effective_layout_class, layout_class,
};
use crate::state::{
    AppState, NavSection, VaultListEntry, ZeroizingVaultState, item_type_short_label,
};
use crate::views::components::{
    AvatarSize, FieldCard, FieldRow, PillTone, drag_strip, monogram_avatar, status_pill,
    tag_chips_row,
};
use crate::views::detail::{CONCEALED_MASK, build_password_spans};
use crate::views::totp_well::{TOTP_URGENT_SECS, format_totp_code};
use crate::worker::WorkerCommand;

/// Quiet horizontal kind-filter chips rendered on phone vault lists (Wave 8 §5.8).
const PHONE_KIND_CHIPS: &[(Option<ItemType>, &str, &str)] = &[
    (None, "all", "All"),
    (Some(ItemType::Login), "logins", "Logins"),
    (Some(ItemType::Passkey), "passkeys", "Passkeys"),
    (Some(ItemType::Card), "cards", "Cards"),
    (Some(ItemType::SecureNote), "notes", "Notes"),
];

/// Touch-friendly row height in logical points for the compact mobile virtualized item list
/// (strictly above [`MOBILE_TOUCH_TARGET_PT`] = 44 pt).
pub const MOBILE_ITEM_ROW_HEIGHT: f32 = 64.0;

/// Minimum logical width reserved for the tablet right-hand detail inspector so desktop
/// `views::detail::view` renders without horizontal overflow even at the 640 pt `Medium` floor.
const TABLET_DETAIL_MIN_WIDTH: f32 = 430.0;

/// Render the responsive unlocked workspace for `Compact` (phone) and `Medium` (tablet) viewports;
/// returns `None` when `effective_layout_class == LayoutClass::Expanded` so desktop
/// `workspace::view` renders the existing 3-pane `SplitView` byte-for-byte identically.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn workspace_shell(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    cx: &mut Cx<AppState>,
    k: &Rc<Kit>,
    ext: &BasePassExt,
    sidebar_el: El,
    main_pane: El,
    detail_el: El,
    layer: &mut Vec<El>,
) -> Option<El> {
    let class = effective_layout_class(cx.window_width(), state.responsive.forced_class);
    match class {
        LayoutClass::Expanded => None,
        LayoutClass::Compact => Some(compact_phone_shell(
            state, unlocked, cx, k, ext, sidebar_el, main_pane, detail_el, layer,
        )),
        LayoutClass::Medium => Some(medium_tablet_shell(
            state, unlocked, cx, k, ext, sidebar_el, main_pane, detail_el, layer,
        )),
    }
}

/// Wrap a compact mobile item row with `rune_kit_core::SwipeRow` quick actions
/// (leading Copy secret; trailing Favorite and Trash/Restore).
#[must_use]
pub fn wrap_mobile_swipe_row(
    state: &AppState,
    item_id: ItemId,
    is_favorite: bool,
    row_el: El,
    cx: &Cx<AppState>,
    k: &Kit,
) -> El {
    wrap_mobile_swipe_row_inner(
        state,
        item_id,
        is_favorite,
        row_el,
        cx.is_reduced_motion(),
        k,
    )
}

fn wrap_mobile_swipe_row_inner(
    state: &AppState,
    item_id: ItemId,
    is_favorite: bool,
    row_el: El,
    reduced_motion: bool,
    k: &Kit,
) -> El {
    let (row_label, is_deleted) = state
        .unlocked()
        .and_then(|u| u.items.iter().find(|e| e.metadata.id == item_id))
        .map_or_else(
            || ("Vault item".to_owned(), false),
            |e| (e.metadata.title.clone(), e.metadata.is_deleted()),
        );

    let actions = build_mobile_swipe_actions(item_id, is_favorite, is_deleted);
    SwipeRow::new(
        format!("list/item/{item_id}"),
        item_id,
        &state.responsive.swipe_state,
        row_el,
    )
    .role("listitem")
    .label(row_label)
    .surface_fill(k.c.layer_01)
    .reduced_motion(reduced_motion)
    .leading_full_swipe(true)
    .trailing_full_swipe(false)
    .actions(actions)
    .bind(|s: &mut AppState| &mut s.responsive.swipe_state)
    .build(k)
}

fn build_mobile_swipe_actions(
    item_id: ItemId,
    is_favorite: bool,
    is_deleted: bool,
) -> SwipeActions {
    let copy_action = SwipeAction::new("copy", "Copy")
        .icon(&icons::raw::COPY)
        .tone(SwipeActionTone::Accent)
        .on_trigger_tx(move |s: &mut AppState, tx: &mut Tx| {
            copy_item_primary_secret(s, item_id, tx);
        });

    let fav_label = if is_favorite { "Unstar" } else { "Favorite" };
    let fav_action = SwipeAction::new("favorite", fav_label)
        .icon(&icons::raw::STAR)
        .tone(SwipeActionTone::Warning)
        .on_trigger_tx(move |s: &mut AppState, tx: &mut Tx| {
            toggle_item_favorite(s, item_id, tx);
        });

    let trash_label = if is_deleted { "Restore" } else { "Trash" };
    let trash_action = SwipeAction::new("trash", trash_label)
        .icon(&icons::raw::TRASH)
        .danger()
        .on_trigger_tx(move |s: &mut AppState, tx: &mut Tx| {
            trash_or_restore_item(s, item_id, tx);
        });

    SwipeActions::new()
        .leading(copy_action)
        .trailing(fav_action)
        .trailing(trash_action)
}

// ---------------------------------------------------------------------------
// Compact Phone Layout (< 640 pt)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn compact_phone_shell(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    cx: &mut Cx<AppState>,
    k: &Rc<Kit>,
    ext: &BasePassExt,
    sidebar_el: El,
    main_pane: El,
    detail_el: El,
    layer: &mut Vec<El>,
) -> El {
    let safe = sanitize_safe_area(cx.safe_area());
    let titlebar_inset = sanitize_inset(cx.titlebar_inset());
    let reduced = cx.is_reduced_motion();
    let is_list_nav = is_item_list_nav(&unlocked.nav);

    let drawer = build_nav_drawer(state, sidebar_el, reduced);

    let mut shell = col()
        .key("responsive/phone-shell")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base);

    // Clear hardware top safe area (Dynamic Island / status bar) so `responsive/phone-topbar`
    // starts at `y >= safe[0]`. When running as a narrow macOS desktop window (`safe[0] == 0`
    // with `titlebar_inset > 0`), mount a dedicated `38 pt` drag strip above the topbar so
    // macOS traffic lights never collide with `responsive/nav-drawer-btn` or `back-btn`.
    if safe[0] > 0.0 {
        shell = shell.child(
            el().key("responsive/phone-safe-top")
                .w_full()
                .h(safe[0])
                .fill(k.c.layer_01)
                .a11y_hidden(),
        );
    } else if titlebar_inset > 0.0 {
        shell = shell
            .child(drag_strip("responsive/phone-titlebar-drag", titlebar_inset).fill(k.c.layer_01));
    }

    match state.responsive.mobile_pane {
        MobilePane::List => {
            let search_visible =
                state.responsive.mobile_search_open || !unlocked.search_edit.text.is_empty();
            shell = shell.child(phone_list_topbar(search_visible, safe, k, ext));
            if search_visible {
                shell = shell.child(phone_search_bar(unlocked, safe, k));
            }

            let body_el = if is_list_nav {
                mobile_item_list_view(state, unlocked, reduced, safe, k, ext)
            } else {
                col()
                    .key("responsive/phone-feature-pane")
                    .role("main")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .pl(safe[3])
                    .pr(safe[1])
                    .child(main_pane)
            };

            shell = shell
                .child(body_el)
                .child(phone_bottom_tab_bar(unlocked, safe, k, ext));

            if is_list_nav {
                swipe_context_menu(
                    "responsive/list",
                    &state.responsive.swipe_state,
                    |s: &mut AppState| &mut s.responsive.swipe_state,
                    |id| {
                        let (fav, del) = unlocked
                            .items
                            .iter()
                            .find(|e| e.metadata.id == *id)
                            .map_or((false, false), |e| {
                                (e.metadata.favorite, e.metadata.is_deleted())
                            });
                        build_mobile_swipe_actions(*id, fav, del)
                    },
                    k,
                    layer,
                );
            }
        }
        MobilePane::Detail => {
            let detail_title = if is_list_nav {
                unlocked
                    .selected_item
                    .as_ref()
                    .map_or("Item Details", |item| item.metadata.title.as_str())
            } else {
                section_title(unlocked)
            };

            shell = shell.child(phone_detail_topbar(detail_title, is_list_nav, safe, k));

            let body_el = if is_list_nav {
                compact_detail_view(unlocked, safe, k, ext)
            } else {
                col()
                    .key("responsive/phone-detail-pane")
                    .role("main")
                    .w_full()
                    .grow(1.0)
                    .min_h(0.0)
                    .pl(safe[3])
                    .pr(safe[1])
                    .pb(safe[2])
                    .child(detail_el)
            };
            shell = shell.child(body_el);

            if is_list_nav {
                mount_item_actions_sheet(state, unlocked, cx, k, layer);
            }
        }
    }

    let shell_with_swipe = drawer.attach_edge_swipe(shell, cx);
    drawer.build(k, cx, layer);
    shell_with_swipe
}

fn phone_list_topbar(search_visible: bool, safe: [f32; 4], k: &Kit, ext: &BasePassExt) -> El {
    let drawer_btn = touch_icon_button(
        "responsive/nav-drawer-btn",
        &icons::raw::FOLDER,
        "Open navigation menu",
        k.c.icon_accent,
        k,
        |s: &mut AppState, tx: &mut Tx| {
            s.responsive.open_nav_drawer();
            tx.announce("Opened navigation menu", LiveRegion::Polite);
        },
    );

    let search_icon = if search_visible {
        &icons::raw::X
    } else {
        &icons::raw::SEARCH
    };
    let search_label = if search_visible {
        "Close search"
    } else {
        "Search vault"
    };
    let search_btn = touch_icon_button(
        "responsive/search-toggle-btn",
        search_icon,
        search_label,
        if search_visible {
            k.c.icon_accent
        } else {
            k.c.icon_muted
        },
        k,
        |s: &mut AppState, tx: &mut Tx| {
            let opening = !s.responsive.mobile_search_open;
            s.responsive.mobile_search_open = opening;
            if opening {
                tx.focus_when_shown("workspace/search", true);
                tx.announce("Opened vault search", LiveRegion::Polite);
            } else {
                if let Some(u) = s.unlocked_mut() {
                    u.search_edit.replace_text(String::new());
                    u.recompute_filtered();
                }
                tx.announce("Closed vault search", LiveRegion::Polite);
            }
        },
    );

    let lock_btn = touch_icon_button(
        "responsive/lock-btn",
        &icons::raw::LOCK,
        "Lock vault",
        k.c.icon_muted,
        k,
        |s: &mut AppState, tx: &mut Tx| s.lock(tx),
    );

    // Only the empty growing center spacer carries `.window_drag()` (Contract §2.3).
    let drag_spacer = el()
        .key("responsive/phone-spacer")
        .grow(1.0)
        .min_w(0.0)
        .self_stretch()
        .window_drag()
        .a11y_hidden();

    row()
        .key("responsive/phone-topbar")
        .role("banner")
        .w_full()
        .pt(6.0)
        .pb(6.0)
        .pl(safe[3] + 6.0)
        .pr(safe[1] + 6.0)
        .gap(6.0)
        .items_center()
        .fill(k.c.layer_01)
        .border_sides([0.0, 0.0, 1.0, 0.0], k.c.border_muted)
        .child(drawer_btn)
        .child(
            brand::lockup(k, ext, 18.0, true, "responsive/phone-brand")
                .min_w(0.0)
                .shrink(),
        )
        .child(drag_spacer)
        .child(search_btn)
        .child(lock_btn)
}

fn phone_search_bar(unlocked: &ZeroizingVaultState, safe: [f32; 4], k: &Kit) -> El {
    let input = build_vault_search_input(unlocked, k);
    row()
        .key("responsive/search-bar")
        .w_full()
        .pl(safe[3] + 12.0)
        .pr(safe[1] + 12.0)
        .py(8.0)
        .items_center()
        .fill(k.c.layer_01)
        .border_sides([0.0, 0.0, 1.0, 0.0], k.c.border_muted)
        .child(input.grow(1.0).min_w(0.0))
}

fn phone_detail_topbar(title: &str, show_actions: bool, safe: [f32; 4], k: &Kit) -> El {
    let back_btn = row()
        .key("responsive/back-btn")
        .role("button")
        .label("Back to list")
        .focusable(true)
        .press_on_return()
        .min_w(MOBILE_TOUCH_TARGET_PT)
        .min_h(MOBILE_TOUCH_TARGET_PT)
        .px(8.0)
        .gap(4.0)
        .items_center()
        .radius(k.radius.md)
        .hover_fill(k.c.hover)
        .press_fill(k.c.pressed)
        .on_press(|s: &mut AppState, tx: &mut Tx| {
            s.responsive.back_to_list();
            tx.announce("Returned to list", LiveRegion::Polite);
        })
        .child(icons::chevron_left(18.0, k.c.icon_accent).key("responsive/back-icon"))
        .child(
            text("Back")
                .key("responsive/back-label")
                .font(k.ty.ui_medium)
                .color(k.c.text_accent),
        );

    let mut header = row()
        .key("responsive/detail-header")
        .role("banner")
        .w_full()
        .pt(6.0)
        .pb(6.0)
        .pl(safe[3] + 6.0)
        .pr(safe[1] + 6.0)
        .gap(6.0)
        .items_center()
        .fill(k.c.layer_01)
        .border_sides([0.0, 0.0, 1.0, 0.0], k.c.border_muted)
        .child(back_btn)
        .child(
            text(title)
                .key("responsive/detail-header-title")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .truncate()
                .grow(1.0)
                .min_w(0.0)
                .window_drag(),
        );

    if show_actions {
        let actions_btn = touch_icon_button(
            "responsive/actions-btn",
            &icons::raw::ELLIPSIS,
            "Item actions",
            k.c.icon_base,
            k,
            |s: &mut AppState, tx: &mut Tx| {
                s.responsive.open_actions_sheet();
                tx.announce("Opened item actions", LiveRegion::Polite);
            },
        );
        header = header.child(actions_btn);
    }

    header
}

fn phone_bottom_tab_bar(
    unlocked: &ZeroizingVaultState,
    safe: [f32; 4],
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let active_tab = MobileTab::for_nav(&unlocked.nav);
    let ic = k.is_increased_contrast();
    let mut bar = row()
        .key("responsive/bottom-tabs")
        .role("tablist")
        .label("Primary navigation")
        .w_full()
        .pt(4.0)
        .pb(safe[2] + 4.0)
        .pl(safe[3] + 4.0)
        .pr(safe[1] + 4.0)
        .gap(4.0)
        .items_center()
        .fill(k.c.layer_01)
        .border_sides(
            [1.0, 0.0, 0.0, 0.0],
            if ic {
                k.c.border_base
            } else {
                k.c.border_muted
            },
        );

    for tab in MobileTab::ALL {
        let selected = active_tab == tab;
        let glyph = icon_for_mobile_tab(tab);
        let icon_color = if selected {
            k.c.icon_accent
        } else {
            k.c.icon_muted
        };
        let text_color = if selected {
            k.c.text_accent
        } else {
            k.c.text_muted
        };
        let tab_fill = if selected {
            ext.primary_soft
        } else {
            k.c.layer_01
        };

        let mut tab_el = col()
            .key(format!("responsive/tab/{}", tab.slug()))
            .role("tab")
            .label(tab.label())
            .a11y_selected(selected)
            .focusable(true)
            .press_on_return()
            .grow(1.0)
            .min_w(0.0)
            .min_h(MOBILE_TOUCH_TARGET_PT)
            .py(6.0)
            .px(4.0)
            .gap(2.0)
            .center()
            .radius(k.radius.md)
            .fill(tab_fill)
            .hover_fill(if selected {
                ext.primary_soft
            } else {
                k.c.hover
            })
            .press_fill(k.c.pressed)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                s.responsive.mobile_tab = tab;
                s.responsive.back_to_list();
                s.select_nav(tab.default_nav());
                tx.announce(
                    format!("Switched to {} tab", tab.label()),
                    LiveRegion::Polite,
                );
            })
            .child(icons::render(glyph, 18.0, icon_color).key("icon"))
            .child(
                text(tab.label())
                    .key("label")
                    .font(if selected {
                        k.ty.small_medium
                    } else {
                        k.ty.small
                    })
                    .color(text_color)
                    .truncate()
                    .max_w_full()
                    .min_w(0.0),
            );

        if selected && ic {
            tab_el = tab_el.border(1.0, k.c.text_accent);
        }

        bar = bar.child(tab_el);
    }

    bar
}

fn phone_kind_chips_bar(
    active_kind: Option<ItemType>,
    safe: [f32; 4],
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let ic = k.is_increased_contrast();
    let mut strip = row()
        .key("responsive/kind-chips")
        .role("tablist")
        .label("Filter vault items by kind")
        .w_full()
        .min_w(0.0)
        .scroll_x()
        .scroll_x_wheel(true)
        .pl(safe[3] + 16.0)
        .pr(safe[1] + 16.0)
        .pb(4.0)
        .gap(6.0)
        .items_center();

    for &(kind, slug, label) in PHONE_KIND_CHIPS {
        let selected = active_kind == kind;
        let pill_fill = if selected {
            ext.primary_soft
        } else {
            k.c.layer_01
        };
        let pill_border = if selected {
            if ic {
                k.c.text_accent
            } else {
                k.alpha(k.c.text_accent, 0.35)
            }
        } else if ic {
            k.c.border_base
        } else {
            k.c.border_muted
        };
        let text_color = if selected {
            k.c.text_accent
        } else {
            k.c.text_muted
        };

        let chip = el()
            .key(format!("responsive/chip/{slug}"))
            .role("tab")
            .label(label)
            .a11y_selected(selected)
            .focusable(true)
            .press_on_return()
            .min_w(MOBILE_TOUCH_TARGET_PT)
            .min_h(MOBILE_TOUCH_TARGET_PT)
            .center()
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                s.responsive.mobile_kind_filter = kind;
                tx.announce(format!("Filtered vault to {label}"), LiveRegion::Polite);
            })
            .child(
                el().key("pill")
                    .px(12.0)
                    .py(6.0)
                    .radius(999.0)
                    .fill(pill_fill)
                    .hover_fill(if selected {
                        ext.primary_soft
                    } else {
                        k.c.hover
                    })
                    .press_fill(k.c.pressed)
                    .border(1.0, pill_border)
                    .center()
                    .child(
                        text(label)
                            .key("label")
                            .font(if selected {
                                k.ty.small_medium
                            } else {
                                k.ty.small
                            })
                            .color(text_color)
                            .nowrap(),
                    ),
            );

        strip = strip.child(chip);
    }

    strip
}

fn mobile_item_list_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    reduced_motion: bool,
    safe: [f32; 4],
    k: &Rc<Kit>,
    ext: &BasePassExt,
) -> El {
    let show_chips = show_kind_chips(&unlocked.nav);
    let active_kind = if show_chips {
        state.responsive.mobile_kind_filter
    } else {
        None
    };

    let heading_el = col()
        .key("responsive/phone-list-header")
        .w_full()
        .pl(safe[3] + 16.0)
        .pr(safe[1] + 16.0)
        .pt(8.0)
        .pb(if show_chips { 2.0 } else { 8.0 })
        .child(
            text(section_title(unlocked))
                .key("responsive/phone-large-title")
                .font(ext.phone_title)
                .color(k.c.text_strong)
                .truncate()
                .w_full(),
        );

    let mut wrapper = col()
        .key("responsive/phone-list-container")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(heading_el);

    if show_chips {
        wrapper = wrapper.child(phone_kind_chips_bar(active_kind, safe, k, ext));
    }

    let row_height = k.text_size(metrics::ROW_H).max(MOBILE_ITEM_ROW_HEIGHT);
    let open_swipe = state
        .responsive
        .swipe_state
        .open_row()
        .map(|(id, side)| (*id, side));
    let version_key = (
        unlocked.list_rev,
        unlocked.selected_id,
        k.c.bg_base.r.to_bits(),
        k.is_increased_contrast(),
        k.text_scale().to_bits(),
        row_height.to_bits(),
        open_swipe,
        active_kind,
    );

    let body = if let Some(kind) = active_kind {
        let matching_indices: Rc<[usize]> = unlocked
            .filtered_indices
            .iter()
            .copied()
            .filter(|&entry_idx| {
                unlocked
                    .items
                    .get(entry_idx)
                    .is_some_and(|entry| entry.metadata.item_type == kind)
            })
            .collect();

        if matching_indices.is_empty() {
            mobile_empty_list_state(safe, k)
        } else {
            let count = matching_indices.len();
            let key_indices = Rc::clone(&matching_indices);
            let build_indices = Rc::clone(&matching_indices);
            let row_kit = Rc::clone(k);
            let row_ext = *ext;

            col()
                .key("responsive/phone-list-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .pl(safe[3])
                .pr(safe[1])
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("responsive/phone-list-rows")
                        .w_full()
                        .virtual_rows(
                            count,
                            row_height,
                            move |s: &AppState, i| -> Cow<'_, str> {
                                s.unlocked()
                                    .and_then(|u| {
                                        key_indices.get(i).and_then(|&idx| u.items.get(idx))
                                    })
                                    .map_or(Cow::Borrowed("list/item/empty"), |e| {
                                        Cow::Borrowed(e.row_key.as_str())
                                    })
                            },
                            move |s: &AppState, i| {
                                let entry_idx = build_indices.get(i).copied();
                                build_mobile_virtual_row_entry(
                                    s,
                                    entry_idx,
                                    &row_kit,
                                    &row_ext,
                                    reduced_motion,
                                    row_height,
                                )
                            },
                        )
                        .virtual_rows_version(version_key),
                )
        }
    } else {
        let count = unlocked.filtered_indices.len();
        if count == 0 {
            mobile_empty_list_state(safe, k)
        } else {
            let row_kit = Rc::clone(k);
            let row_ext = *ext;

            // Every intermediate flex column between the bounded shell root and `.scroll(..)` sets
            // `.min_h(0.0)` so the virtual viewport never collapses to 0 pt.
            col()
                .key("responsive/phone-list-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .pl(safe[3])
                .pr(safe[1])
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("responsive/phone-list-rows")
                        .w_full()
                        .virtual_rows(
                            count,
                            row_height,
                            |s: &AppState, i| s.virtual_row_key(i),
                            move |s: &AppState, i| {
                                let entry_idx = s
                                    .unlocked()
                                    .and_then(|u| u.filtered_indices.get(i).copied());
                                build_mobile_virtual_row_entry(
                                    s,
                                    entry_idx,
                                    &row_kit,
                                    &row_ext,
                                    reduced_motion,
                                    row_height,
                                )
                            },
                        )
                        .virtual_rows_version(version_key),
                )
        }
    };

    wrapper.child(body)
}

fn mobile_empty_list_state(safe: [f32; 4], k: &Kit) -> El {
    col()
        .key("responsive/phone-list-empty")
        .role("status")
        .live_region(LiveRegion::Polite)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .pl(safe[3] + 24.0)
        .pr(safe[1] + 24.0)
        .center()
        .gap(8.0)
        .child(icons::inbox(28.0, k.c.icon_faint).key("responsive/empty-icon"))
        .child(
            text("No vault items match this view")
                .key("responsive/empty-title")
                .font(k.ty.ui_medium)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
}

fn build_mobile_virtual_row_entry(
    state: &AppState,
    entry_index: Option<usize>,
    k: &Kit,
    ext: &BasePassExt,
    reduced_motion: bool,
    row_height: f32,
) -> El {
    let Some(unlocked) = state.unlocked() else {
        return el().h(row_height);
    };
    let Some(entry_idx) = entry_index else {
        return el().h(row_height);
    };
    let Some(entry) = unlocked.items.get(entry_idx) else {
        return el().h(row_height);
    };

    let item_id = entry.metadata.id;
    let is_favorite = entry.metadata.favorite;
    let is_selected = unlocked.selected_id == Some(item_id);
    let inner = build_compact_item_row_content(entry, is_selected, row_height, k, ext);

    wrap_mobile_swipe_row_inner(state, item_id, is_favorite, inner, reduced_motion, k)
}

fn build_compact_item_row_content(
    entry: &VaultListEntry,
    is_selected: bool,
    row_height: f32,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let item_id = entry.metadata.id;
    let announce_title = entry.metadata.title.clone();
    let subtitle = entry
        .metadata
        .subtitle
        .as_deref()
        .or(entry.metadata.primary_domain.as_deref())
        .unwrap_or(entry.type_label);
    let divider_color = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mut row_el = row()
        .key("row-press")
        .w_full()
        .h(row_height)
        .px(16.0)
        .gap(12.0)
        .items_center()
        .role("button")
        .label(entry.metadata.title.clone())
        .a11y_selected(is_selected)
        .focusable(true)
        .press_on_return()
        .fill(if is_selected {
            ext.primary_soft
        } else {
            k.c.layer_01
        })
        .hover_fill(if is_selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border_sides([0.0, 0.0, 1.0, 0.0], divider_color)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            s.select_item(item_id, tx);
            s.responsive.open_detail();
            tx.announce(format!("Opened {announce_title}"), LiveRegion::Polite);
        })
        .child(monogram_avatar(
            format!("list/avatar/{item_id}"),
            &entry.metadata.title,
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
                    text(subtitle)
                        .key("subtitle")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        );

    if entry.metadata.favorite {
        row_el = row_el.child(icons::star(14.0, k.c.icon_accent).key("fav"));
    }

    row_el.child(icons::chevron_right(16.0, k.c.icon_faint).key("chevron"))
}

// ---------------------------------------------------------------------------
// Phone-Native Compact Detail View & Actions Sheet
// ---------------------------------------------------------------------------

fn compact_detail_view(
    unlocked: &ZeroizingVaultState,
    safe: [f32; 4],
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let Some(item) = &unlocked.selected_item else {
        return col()
            .key("detail/empty")
            .role("status")
            .live_region(LiveRegion::Polite)
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .center()
            .padding(24.0)
            .gap(10.0)
            .fill(k.c.layer_01)
            .child(icons::shield(32.0, k.c.icon_faint).key("detail/empty-icon"))
            .child(
                text("Select an item to inspect")
                    .key("detail/empty-title")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    };

    let body = if unlocked.detail_draft.editing {
        compact_editor_body(unlocked, k)
    } else {
        compact_inspector_body(unlocked, item, true, k, ext)
    };

    col()
        .key("responsive/detail-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(k.c.layer_01)
        .pl(safe[3])
        .pr(safe[1])
        .pb(safe[2])
        .scroll(ScrollSpec::default())
        .child(body)
}

fn compact_inspector_body(
    unlocked: &ZeroizingVaultState,
    item: &VaultItem,
    include_hero: bool,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let mut stack = col()
        .key("responsive/detail-body")
        .w_full()
        .padding(16.0)
        .gap(12.0);

    if include_hero {
        let hero = row()
            .key("responsive/detail-hero")
            .w_full()
            .gap(12.0)
            .items_center()
            .child(monogram_avatar(
                "detail/avatar",
                &item.metadata.title,
                AvatarSize::Lg,
                k,
                ext,
            ))
            .child(
                col()
                    .key("responsive/detail-hero-copy")
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(4.0)
                    .child(
                        text(item.metadata.title.as_str())
                            .key("detail/title")
                            .font(ext.display_h2)
                            .color(k.c.text_strong)
                            .truncate()
                            .w_full(),
                    )
                    .child(
                        row()
                            .key("detail/meta-badges")
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .items_center()
                            .child(status_pill(
                                "detail/type-badge",
                                item_type_short_label(item.metadata.item_type),
                                None,
                                PillTone::Muted,
                                k,
                                ext,
                            ))
                            .child(
                                text(format!("rev {}", item.metadata.rev))
                                    .key("detail/rev-label")
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_faint),
                            ),
                    ),
            );
        stack = stack.child(hero);
    }

    match &item.payload.content {
        ItemContent::Login(login) => {
            if let Some(username) = &login.username {
                stack = stack.child(compact_plain_well("username", "Username", username, k, ext));
            }
            if let Some(password) = &login.password {
                stack = stack.child(compact_secret_well(
                    "password",
                    "Password",
                    password.expose_secret(),
                    unlocked.revealed_fields.contains("password"),
                    unlocked.selected_password_strength,
                    k,
                    ext,
                ));
            }
            if let Some(totp) = &login.totp {
                stack = stack.child(compact_totp_well(unlocked, totp, k, ext));
            }
            for (idx, uri) in login.uris.iter().enumerate() {
                stack = stack.child(compact_plain_well(
                    &format!("uri-{idx}"),
                    if idx == 0 {
                        "Website"
                    } else {
                        "Additional URI"
                    },
                    &uri.uri,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::SecureNote(note) => {
            stack = stack.child(compact_secret_well(
                "note-body",
                "Encrypted Note Body",
                note.body.expose_secret(),
                unlocked.revealed_fields.contains("note-body"),
                None,
                k,
                ext,
            ));
        }
        ItemContent::Card(card) => {
            if let Some(holder) = &card.cardholder_name {
                stack = stack.child(compact_plain_well(
                    "cardholder",
                    "Cardholder",
                    holder,
                    k,
                    ext,
                ));
            }
            if let Some(number) = &card.number {
                stack = stack.child(compact_secret_well(
                    "card-number",
                    "Card Number",
                    number.expose_secret(),
                    unlocked.revealed_fields.contains("card-number"),
                    None,
                    k,
                    ext,
                ));
            }
            if let (Some(m), Some(y)) = (card.exp_month, card.exp_year) {
                stack = stack.child(compact_plain_well(
                    "card-expiry",
                    "Expiration",
                    &format!("{m:02} / {y}"),
                    k,
                    ext,
                ));
            }
            if let Some(cvv) = &card.security_code {
                stack = stack.child(compact_secret_well(
                    "card-cvv",
                    "Security Code",
                    cvv.expose_secret(),
                    unlocked.revealed_fields.contains("card-cvv"),
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(pin) = &card.pin {
                stack = stack.child(compact_secret_well(
                    "card-pin",
                    "Card PIN",
                    pin.expose_secret(),
                    unlocked.revealed_fields.contains("card-pin"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::Identity(id) => {
            if let Some(name) = id.full_name() {
                stack = stack.child(compact_plain_well("full-name", "Full Name", &name, k, ext));
            }
            if let Some(email) = &id.email {
                stack = stack.child(compact_plain_well("email", "Email", email, k, ext));
            }
            if let Some(phone) = &id.phone {
                stack = stack.child(compact_plain_well("phone", "Phone", phone, k, ext));
            }
            if let Some(ssn) = &id.ssn {
                stack = stack.child(compact_secret_well(
                    "ssn",
                    "National ID / SSN",
                    ssn.expose_secret(),
                    unlocked.revealed_fields.contains("ssn"),
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(passport) = &id.passport_number {
                stack = stack.child(compact_secret_well(
                    "passport",
                    "Passport Number",
                    passport.expose_secret(),
                    unlocked.revealed_fields.contains("passport"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::SshKey(ssh) => {
            stack = stack
                .child(compact_plain_well(
                    "fingerprint",
                    "Fingerprint",
                    &ssh.fingerprint,
                    k,
                    ext,
                ))
                .child(compact_plain_well(
                    "public-key",
                    "Public Key",
                    &ssh.public_key,
                    k,
                    ext,
                ))
                .child(compact_secret_well(
                    "private-key",
                    "Private Key",
                    ssh.private_key.expose_secret(),
                    unlocked.revealed_fields.contains("private-key"),
                    None,
                    k,
                    ext,
                ));
            if let Some(passphrase) = &ssh.passphrase {
                stack = stack.child(compact_secret_well(
                    "passphrase",
                    "Passphrase",
                    passphrase.expose_secret(),
                    unlocked.revealed_fields.contains("passphrase"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::ApiCredential(api) => {
            if let Some(service) = &api.service {
                stack = stack.child(compact_plain_well("service", "Service", service, k, ext));
            }
            if let Some(key_id) = &api.key_id {
                stack = stack.child(compact_plain_well("key-id", "Key ID", key_id, k, ext));
            }
            stack = stack.child(compact_secret_well(
                "api-secret",
                "API Secret",
                api.secret.expose_secret(),
                unlocked.revealed_fields.contains("api-secret"),
                None,
                k,
                ext,
            ));
            if let Some(secondary) = &api.secondary_secret {
                stack = stack.child(compact_secret_well(
                    "secondary-secret",
                    "Secondary Secret",
                    secondary.expose_secret(),
                    unlocked.revealed_fields.contains("secondary-secret"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::Passkey(pk) => {
            stack = stack.child(compact_plain_well(
                "rp-id",
                "Relying Party",
                &pk.passkey.rp_id,
                k,
                ext,
            ));
            if let Some(user_name) = pk.passkey.user_name.as_deref() {
                stack = stack.child(compact_plain_well(
                    "user-name",
                    "Account",
                    user_name,
                    k,
                    ext,
                ));
            }
        }
    }

    for (idx, field) in item.payload.custom_fields.iter().enumerate() {
        let key_slug = format!("custom-{idx}");
        match &field.value {
            CustomFieldValue::Text(val) => {
                stack = stack.child(compact_plain_well(&key_slug, &field.name, val, k, ext));
            }
            CustomFieldValue::Hidden(sec) => {
                stack = stack.child(compact_secret_well(
                    &key_slug,
                    &field.name,
                    sec.expose_secret(),
                    unlocked.revealed_fields.contains(&key_slug),
                    None,
                    k,
                    ext,
                ));
            }
            CustomFieldValue::Boolean(b) => {
                stack = stack.child(compact_plain_well(
                    &key_slug,
                    &field.name,
                    if *b { "Enabled" } else { "Disabled" },
                    k,
                    ext,
                ));
            }
            CustomFieldValue::Linked(target) => {
                stack = stack.child(compact_plain_well(
                    &key_slug,
                    &field.name,
                    &format!("Linked ({target:?})"),
                    k,
                    ext,
                ));
            }
        }
    }

    // Read-only wrapped selectable text in inspector mode; editable `TextArea` appears only in
    // `compact_editor_body` when `Edit` is tapped (Wave 8 Review Violation R8).
    let notes_raw = item
        .payload
        .notes
        .as_ref()
        .map_or("", |n| n.expose_secret())
        .trim();
    let (notes_display, notes_color) = if notes_raw.is_empty() {
        ("No notes added", k.c.text_faint)
    } else {
        (notes_raw, k.c.text_base)
    };
    let notes_card = FieldCard::new("detail/notes-field")
        .title("Secure Notes")
        .child(
            text(notes_display)
                .key("detail/notes")
                .font(k.ty.ui)
                .color(notes_color)
                .selectable(!notes_raw.is_empty())
                .wrap()
                .w_full(),
        )
        .build(k, ext);
    stack = stack.child(notes_card);

    if !item.metadata.tags.is_empty() {
        stack = stack.child(tag_chips_row("detail/tags", &item.metadata.tags, k));
    }

    stack
}

fn compact_editor_body(unlocked: &ZeroizingVaultState, k: &Kit) -> El {
    let draft = &unlocked.detail_draft;
    let action_row = row()
        .key("responsive/edit-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .child(
            compact_button(
                "Cancel",
                ButtonVariant::Outline,
                None,
                false,
                k,
                |s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        if let Some(current) = u.selected_item.clone() {
                            u.detail_draft.load_from_item(&current);
                        }
                        u.detail_draft.editing = false;
                    }
                    tx.announce("Cancelled item edits", LiveRegion::Polite);
                },
            )
            .key("detail/cancel-edit-btn")
            .grow(1.0)
            .min_w(0.0),
        )
        .child(
            compact_button(
                "Save",
                ButtonVariant::Contrast,
                Some(&icons::raw::CHECK),
                false,
                k,
                |s: &mut AppState, tx: &mut Tx| s.save_detail_draft(tx),
            )
            .key("detail/save-btn")
            .grow(1.0)
            .min_w(0.0),
        );

    col()
        .key("responsive/detail-editor")
        .w_full()
        .padding(16.0)
        .gap(12.0)
        .child(
            Field::new()
                .label("Title")
                .control(
                    TextInput::new(&draft.title_edit)
                        .label("Title")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.title_edit)
                        })
                        .build(k)
                        .key("detail/edit-title"),
                )
                .build(k)
                .key("detail/edit-title-field"),
        )
        .child(
            Field::new()
                .label("Username / Identifier")
                .control(
                    TextInput::new(&draft.username_edit)
                        .label("Username / Identifier")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.username_edit)
                        })
                        .build(k)
                        .key("detail/edit-username"),
                )
                .build(k)
                .key("detail/edit-username-field"),
        )
        .child(
            Field::new()
                .label("Password / Secret")
                .control(
                    TextInput::new(&draft.password_edit)
                        .secure()
                        .label("Password / Secret")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.password_edit)
                        })
                        .build(k)
                        .key("detail/edit-password"),
                )
                .build(k)
                .key("detail/edit-password-field"),
        )
        .child(
            Field::new()
                .label("Website URI")
                .control(
                    TextInput::new(&draft.uri_edit)
                        .label("Website URI")
                        .placeholder("https://example.com")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.uri_edit)
                        })
                        .build(k)
                        .key("detail/edit-uri"),
                )
                .build(k)
                .key("detail/edit-uri-field"),
        )
        .child(
            Field::new()
                .label("Secure Notes")
                .control(
                    TextArea::new(&draft.notes_edit)
                        .rows(5)
                        .width(None)
                        .label("Secure Notes")
                        .return_inserts_newline(true)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.notes_edit)
                        })
                        .build(k)
                        .key("detail/notes"),
                )
                .build(k)
                .key("detail/edit-notes-field"),
        )
        .child(action_row)
}

fn compact_plain_well(
    field_name: &str,
    label: &str,
    value: &str,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let copy_label = label.to_owned();
    let copy_val = value.to_owned();

    let value_el = text(value)
        .key("value")
        .font(k.ty.ui)
        .color(k.c.text_base)
        .selectable(true)
        .truncate()
        .w_full();

    let copy_btn = touch_icon_button(
        "copy-btn",
        &icons::raw::COPY,
        format!("Copy {label}"),
        k.c.icon_muted,
        k,
        move |s: &mut AppState, tx: &mut Tx| {
            s.copy_secret_value(&copy_label, &copy_val, tx);
        },
    );

    FieldCard::new(format!("detail/field/{field_name}"))
        .child(
            FieldRow::new("row", label, value_el)
                .stacked(true)
                .trailing(copy_btn)
                .build(k),
        )
        .build(k, ext)
}

fn compact_secret_well(
    field_name: &str,
    label: &str,
    secret_plaintext: &str,
    revealed: bool,
    strength: Option<StrengthScore>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let reveal_name = field_name.to_owned();
    let reveal_announce = label.to_owned();
    let copy_label = label.to_owned();
    let copy_secret = secret_plaintext.to_owned();

    let mut header_row = row()
        .key("header")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .justify_between()
        .items_center()
        .child(
            text(label)
                .key("label")
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );

    if let Some(score) = strength {
        let (tone, badge_icon) = match score {
            StrengthScore::VeryStrong | StrengthScore::Strong => {
                (PillTone::Success, &icons::raw::SHIELD_CHECK)
            }
            StrengthScore::Fair => (PillTone::Warning, &icons::raw::INFO),
            StrengthScore::Weak | StrengthScore::VeryWeak => {
                (PillTone::Danger, &icons::raw::TRIANGLE_ALERT)
            }
        };
        header_row = header_row.child(status_pill(
            "strength-badge",
            score.label(),
            Some(badge_icon),
            tone,
            k,
            ext,
        ));
    }

    let value_el = if revealed {
        let spans = build_password_spans(secret_plaintext, ext);
        rich(secret_plaintext, spans)
            .key("value")
            .font(ext.secret_mono)
            .color(ext.secret_alpha)
            .selectable(true)
            .wrap()
            .grow(1.0)
            .min_w(0.0)
    } else {
        text(CONCEALED_MASK)
            .key("value")
            .font(ext.secret_mono)
            .color(k.c.text_muted)
            .truncate()
            .grow(1.0)
            .min_w(0.0)
    };

    FieldCard::new(format!("detail/field/{field_name}"))
        .well()
        .gap(6.0)
        .child(header_row)
        .child(
            row()
                .key("value-row")
                .w_full()
                .gap(4.0)
                .items_center()
                .child(value_el)
                .child(touch_icon_button(
                    "reveal-btn",
                    if revealed {
                        &icons::raw::EYE_OFF
                    } else {
                        &icons::raw::EYE
                    },
                    if revealed {
                        format!("Hide {label}")
                    } else {
                        format!("Reveal {label}")
                    },
                    if revealed {
                        k.c.icon_accent
                    } else {
                        k.c.icon_muted
                    },
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        s.toggle_reveal_field(&reveal_name);
                        tx.announce(
                            if revealed {
                                format!("Hid {reveal_announce}")
                            } else {
                                format!("Revealed {reveal_announce}")
                            },
                            LiveRegion::Polite,
                        );
                    },
                ))
                .child(touch_icon_button(
                    "copy-btn",
                    &icons::raw::COPY,
                    format!("Copy {label}"),
                    k.c.icon_muted,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        s.copy_secret_value(&copy_label, &copy_secret, tx);
                    },
                )),
        )
        .build(k, ext)
}

fn compact_totp_well(
    unlocked: &ZeroizingVaultState,
    totp: &TotpSecret,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let evaluated = totp.code_at(unlocked.totp_now_unix_secs);
    let (raw_code, remaining_secs) = match &evaluated {
        Ok(c) => (c.code.expose_secret().to_owned(), c.remaining_secs),
        Err(_) => ("------".to_owned(), 0),
    };
    let formatted = format_totp_code(&raw_code);
    let urgent = remaining_secs <= TOTP_URGENT_SECS;
    let accent = if urgent {
        ext.totp_urgent
    } else {
        k.c.text_accent
    };
    let countdown_label = if urgent {
        format!("{remaining_secs}s · Expiring")
    } else {
        format!("{remaining_secs}s")
    };
    let countdown_icon = if urgent {
        &icons::raw::TRIANGLE_ALERT
    } else {
        &icons::raw::CLOCK
    };
    let countdown_tone = if urgent {
        PillTone::Danger
    } else {
        PillTone::Muted
    };

    let card = FieldCard::new("detail/totp")
        .well()
        .gap(6.0)
        .child(
            row()
                .key("totp/header")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .justify_between()
                .items_center()
                .child(
                    text("One-Time Password")
                        .key("totp/label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_faint)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(status_pill(
                    "totp/countdown",
                    countdown_label,
                    Some(countdown_icon),
                    countdown_tone,
                    k,
                    ext,
                )),
        )
        .child(
            row()
                .key("totp/code-row")
                .w_full()
                .gap(8.0)
                .justify_between()
                .items_center()
                .child(
                    text(formatted)
                        .key("totp/code")
                        .font(ext.totp_hero)
                        .color(accent)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(touch_icon_button(
                    "totp/copy-btn",
                    &icons::raw::COPY,
                    "Copy TOTP code",
                    k.c.icon_muted,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        s.copy_secret_value("TOTP code", &raw_code, tx);
                    },
                )),
        )
        .build(k, ext);

    if urgent {
        card.border(1.0, k.c.danger.border)
    } else {
        card
    }
}

fn mount_item_actions_sheet(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    cx: &Cx<AppState>,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let selected = unlocked.selected_item.as_ref();
    let title = selected.map_or("Item Actions", |i| i.metadata.title.as_str());
    let is_favorite = selected.is_some_and(|i| i.metadata.favorite);
    let is_deleted = selected.is_some_and(|i| i.metadata.is_deleted());
    let selected_id = selected.map(|i| i.metadata.id);

    let mut actions = col().key("responsive/actions-sheet-body").w_full().gap(8.0);

    if let Some(item_id) = selected_id {
        actions = actions
            .child(
                compact_button(
                    "Copy Primary Secret",
                    ButtonVariant::Contrast,
                    Some(&icons::raw::COPY),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        copy_item_primary_secret(s, item_id, tx);
                        s.responsive.close_actions_sheet();
                    },
                )
                .key("responsive/sheet-copy-btn")
                .w_full(),
            )
            .child(
                compact_button(
                    if is_favorite {
                        "Remove from Favorites"
                    } else {
                        "Add to Favorites"
                    },
                    ButtonVariant::Outline,
                    Some(&icons::raw::STAR),
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        s.toggle_selected_favorite(tx);
                        s.responsive.close_actions_sheet();
                    },
                )
                .key("responsive/sheet-fav-btn")
                .w_full(),
            )
            .child(
                compact_button(
                    "Edit Item",
                    ButtonVariant::Outline,
                    Some(&icons::raw::PENCIL),
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.detail_draft.editing = true;
                        }
                        s.responsive.close_actions_sheet();
                        tx.announce("Editing vault item", LiveRegion::Polite);
                    },
                )
                .key("responsive/sheet-edit-btn")
                .w_full(),
            )
            .child(
                compact_button(
                    if is_deleted {
                        "Restore from Trash"
                    } else {
                        "Move to Trash"
                    },
                    ButtonVariant::Outline,
                    Some(&icons::raw::TRASH),
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        s.trash_or_restore_selected(tx);
                        s.responsive.close_actions_sheet();
                        s.responsive.back_to_list();
                    },
                )
                .key("responsive/sheet-trash-btn")
                .w_full(),
            );
    }

    actions = actions.child(
        compact_button(
            "Lock Vault",
            ButtonVariant::GhostMuted,
            Some(&icons::raw::LOCK),
            false,
            k,
            |s: &mut AppState, tx: &mut Tx| s.lock(tx),
        )
        .key("responsive/sheet-lock-btn")
        .w_full(),
    );

    Sheet::new("responsive/actions-sheet", &state.responsive.actions_sheet)
        .title(title)
        .description("Quick actions for this vault item.")
        .grabber(true)
        .close_button(true)
        .desktop_presentation(SheetDesktopPresentation::Sheet)
        .focus_return("responsive/actions-btn")
        .reduced_motion(cx.is_reduced_motion())
        .bind(|s: &mut AppState| &mut s.responsive.actions_sheet)
        .child(actions)
        .build(k, cx, layer);
}

// ---------------------------------------------------------------------------
// Medium Tablet Layout (640..1024 pt)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn medium_tablet_shell(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    cx: &mut Cx<AppState>,
    k: &Rc<Kit>,
    ext: &BasePassExt,
    sidebar_el: El,
    main_pane: El,
    detail_el: El,
    layer: &mut Vec<El>,
) -> El {
    let safe = sanitize_safe_area(cx.safe_area());
    let titlebar_inset = sanitize_inset(cx.titlebar_inset());
    let win_w = cx.window_width();
    let usable_w = (win_w - safe[1] - safe[3]).max(0.0);
    let list_w = (usable_w - TABLET_DETAIL_MIN_WIDTH).clamp(210.0, 320.0);
    let reduced = cx.is_reduced_motion();

    let drawer = build_nav_drawer(state, sidebar_el, reduced);

    let drawer_btn = compact_button(
        "Vaults",
        ButtonVariant::Outline,
        Some(&icons::raw::FOLDER),
        false,
        k,
        |s: &mut AppState, tx: &mut Tx| {
            s.responsive.open_nav_drawer();
            tx.announce("Opened navigation menu", LiveRegion::Polite);
        },
    )
    .key("responsive/nav-drawer-btn");

    let search_wrap = el()
        .key("responsive/tablet-search-wrap")
        .grow(1.0)
        .min_w(0.0)
        .max_w(340.0)
        .child(build_vault_search_input(unlocked, k));

    let lock_btn = compact_button(
        "Lock",
        ButtonVariant::GhostMuted,
        Some(&icons::raw::LOCK),
        false,
        k,
        |s: &mut AppState, tx: &mut Tx| s.lock(tx),
    )
    .key("responsive/lock-btn");

    // Clear macOS traffic lights when the desktop window is narrowed into the 640..1024 pt tablet
    // tier (`safe[0] == 0.0 && titlebar_inset > 0.0`).
    let leading_pad = if safe[0] == 0.0 && titlebar_inset > 0.0 {
        safe[3].max(titlebar_inset + 8.0)
    } else {
        safe[3] + 12.0
    };

    let topbar = row()
        .key("responsive/tablet-topbar")
        .role("banner")
        .w_full()
        .pt(6.0)
        .pb(6.0)
        .pl(leading_pad)
        .pr(safe[1] + 12.0)
        .gap(10.0)
        .items_center()
        .fill(k.c.layer_01)
        .border_sides([0.0, 0.0, 1.0, 0.0], k.c.border_muted)
        .child(drawer_btn)
        .child(search_wrap)
        .child(
            el().key("responsive/tablet-spacer")
                .grow(1.0)
                .min_w(0.0)
                .self_stretch()
                .window_drag()
                .a11y_hidden(),
        )
        .child(lock_btn);

    let effective_detail_el = if is_item_list_nav(&unlocked.nav) {
        tablet_detail_view(unlocked, k, ext, layer)
    } else {
        detail_el
    };

    let single_pane_tablet = matches!(unlocked.nav, NavSection::Generator)
        || (matches!(unlocked.nav, NavSection::Settings)
            && state.settings_section() != crate::state::SettingsSection::ImportExport);

    let split_row = if single_pane_tablet {
        row()
            .key("responsive/tablet-split")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .pl(safe[3])
            .pr(safe[1])
            .pb(safe[2])
            .child(
                col()
                    .key("responsive/tablet-main")
                    .role("main")
                    .grow(1.0)
                    .min_w(0.0)
                    .h_full()
                    .min_h(0.0)
                    .child(main_pane),
            )
    } else {
        row()
            .key("responsive/tablet-split")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .pl(safe[3])
            .pr(safe[1])
            .pb(safe[2])
            .child(
                col()
                    .key("responsive/tablet-main")
                    .role("main")
                    .w(list_w)
                    .h_full()
                    .min_h(0.0)
                    .child(main_pane),
            )
            .child(
                Divider::vertical()
                    .build(k)
                    .key("responsive/tablet-divider"),
            )
            .child(
                col()
                    .key("responsive/tablet-detail")
                    .role("region")
                    .label("Item Inspector")
                    .grow(1.0)
                    .min_w(0.0)
                    .h_full()
                    .min_h(0.0)
                    .child(effective_detail_el),
            )
    };

    let mut shell = col()
        .key("responsive/tablet-shell")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base);
    if safe[0] > 0.0 {
        shell = shell.child(
            el().key("responsive/tablet-safe-top")
                .w_full()
                .h(safe[0])
                .fill(k.c.layer_01)
                .a11y_hidden(),
        );
    }
    shell = shell.child(topbar).child(split_row);

    let shell_with_swipe = drawer.attach_edge_swipe(shell, cx);
    drawer.build(k, cx, layer);
    shell_with_swipe
}

/// Tablet-adapted item detail inspector (`W4-INTEGRATION §7 #26`): gives `detail/title` full pane
/// width (`.min_w(0.0).grow(1.0)`) and wraps compact action buttons on a dedicated second header
/// row so item titles are never aggressively truncated on 640..1024 pt tablet splits.
fn tablet_detail_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let Some(item) = &unlocked.selected_item else {
        return col()
            .key("detail/empty")
            .role("status")
            .live_region(LiveRegion::Polite)
            .w_full()
            .h_full()
            .min_h(0.0)
            .center()
            .padding(28.0)
            .gap(10.0)
            .fill(k.c.layer_01)
            .child(icons::shield(32.0, k.c.icon_faint).key("detail/empty-icon"))
            .child(
                text("Select an item to inspect")
                    .key("detail/empty-title")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    };

    let fav_icon_color = if item.metadata.favorite {
        k.c.icon_accent
    } else {
        k.c.icon_muted
    };

    let mut actions = row()
        .key("detail/actions")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center()
        .child(crate::views::generator::popover_trigger_and_overlay(
            unlocked, k, ext, layer,
        ))
        .child(touch_icon_button(
            "detail/fav-btn",
            &icons::raw::STAR,
            if item.metadata.favorite {
                "Remove from Favorites"
            } else {
                "Add to Favorites"
            },
            fav_icon_color,
            k,
            |s: &mut AppState, tx: &mut Tx| s.toggle_selected_favorite(tx),
        ));

    if unlocked.detail_draft.editing {
        actions = actions
            .child(
                compact_button(
                    "Cancel",
                    ButtonVariant::Outline,
                    None,
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            if let Some(current) = u.selected_item.clone() {
                                u.detail_draft.load_from_item(&current);
                            }
                            u.detail_draft.editing = false;
                        }
                        tx.announce("Cancelled item edits", LiveRegion::Polite);
                    },
                )
                .key("detail/cancel-edit-btn"),
            )
            .child(
                compact_button(
                    "Save",
                    ButtonVariant::Contrast,
                    Some(&icons::raw::CHECK),
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| s.save_detail_draft(tx),
                )
                .key("detail/save-btn"),
            );
    } else {
        actions = actions
            .child(
                compact_button(
                    "Edit",
                    ButtonVariant::Outline,
                    Some(&icons::raw::PENCIL),
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.detail_draft.editing = true;
                        }
                        tx.announce("Editing vault item", LiveRegion::Polite);
                    },
                )
                .key("detail/edit-btn"),
            )
            .child(touch_icon_button(
                "detail/trash-btn",
                &icons::raw::TRASH,
                if item.metadata.is_deleted() {
                    "Restore Item"
                } else {
                    "Move to Trash"
                },
                k.c.danger.icon,
                k,
                |s: &mut AppState, tx: &mut Tx| s.trash_or_restore_selected(tx),
            ));
    }

    let header = col()
        .key("detail/header")
        .w_full()
        .px(18.0)
        .py(14.0)
        .gap(10.0)
        .child(
            row()
                .key("detail/title-group")
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(monogram_avatar(
                    "detail/avatar",
                    &item.metadata.title,
                    AvatarSize::Lg,
                    k,
                    ext,
                ))
                .child(
                    col()
                        .key("detail/title-copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            text(item.metadata.title.as_str())
                                .key("detail/title")
                                .font(ext.display_h2)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0)
                                .w_full(),
                        )
                        .child(
                            row()
                                .key("detail/meta-badges")
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .items_center()
                                .child(status_pill(
                                    "detail/type-badge",
                                    item_type_short_label(item.metadata.item_type),
                                    None,
                                    PillTone::Muted,
                                    k,
                                    ext,
                                ))
                                .child(
                                    text(format!("rev {}", item.metadata.rev))
                                        .key("detail/rev-label")
                                        .font(k.ty.text_xsmall)
                                        .color(k.c.text_faint),
                                ),
                        ),
                ),
        )
        .child(actions);

    let body = if unlocked.detail_draft.editing {
        compact_editor_body(unlocked, k)
    } else {
        let mut stack = compact_inspector_body(unlocked, item, false, k, ext);
        stack = stack.child(crate::views::attachments::section_view(
            unlocked,
            &item.metadata.attachments,
            k,
            ext,
            layer,
        ));
        stack
    };

    col()
        .key("detail/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("detail/divider"))
        .child(
            col()
                .key("detail/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

// ---------------------------------------------------------------------------
// Shared Responsive Helpers
// ---------------------------------------------------------------------------

fn build_nav_drawer(state: &AppState, sidebar_el: El, reduced_motion: bool) -> Drawer {
    Drawer::new("responsive/nav-drawer", &state.responsive.nav_drawer)
        .edge(SwipeEdge::Left)
        .width(280.0)
        .max_fraction(0.84)
        .padding(12.0)
        .title("Navigation")
        .label("Vault Navigation")
        .close_button(true)
        .close_label("Close navigation")
        .focus_return("responsive/nav-drawer-btn")
        .reduced_motion(reduced_motion)
        .bind(|s: &mut AppState| &mut s.responsive.nav_drawer)
        .child(sidebar_el)
}

fn build_vault_search_input(unlocked: &ZeroizingVaultState, k: &Kit) -> El {
    TextInput::new(&unlocked.search_edit)
        .leading_icon(&icons::raw::SEARCH)
        .placeholder("Search vault...")
        .label("Search vault")
        .clear_button()
        .width(None)
        .on_edit_opt(|s: &mut AppState| s.unlocked_mut().map(|u| &mut u.search_edit))
        .on_change(|s: &mut AppState, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.recompute_filtered();
            }
        })
        .on_action(|s: &mut AppState, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.search_edit.replace_text(String::new());
                u.recompute_filtered();
            }
        })
        .build(k)
        .key("workspace/search")
}

pub(crate) fn compact_inspector_button(
    label: &'static str,
    section_name: &'static str,
    glyph: &'static Icon,
    variant: ButtonVariant,
    k: &Kit,
) -> El {
    compact_button(
        label,
        variant,
        Some(glyph),
        false,
        k,
        move |s: &mut AppState, tx: &mut Tx| {
            s.responsive.open_detail();
            tx.announce(format!("Opened {section_name} details"), LiveRegion::Polite);
        },
    )
    .key("responsive/open-inspector-btn")
}

pub(crate) fn compact_button(
    label: impl Into<String>,
    variant: ButtonVariant,
    glyph: Option<&'static Icon>,
    disabled: bool,
    k: &Kit,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let label_str = label.into();
    let display = label_str.clone();
    let mut btn = Button::new(label_str)
        .label_with(move |font, ink| {
            text(display)
                .font(font)
                .color(ink)
                .truncate()
                .shrink()
                .min_w(0.0)
        })
        .variant(variant)
        .control_size(ControlSize::Regular)
        .disabled(disabled)
        .press_on_return(true)
        .on_press(on_press);
    if let Some(ic) = glyph {
        btn = btn.icon(ic);
    }
    btn.build(k).min_h(MOBILE_TOUCH_TARGET_PT).max_w_full()
}

pub(crate) fn compact_icon_button(
    key: impl Into<String>,
    glyph: &'static Icon,
    label: impl Into<String>,
    icon_color: Color,
    k: &Kit,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    touch_icon_button(key, glyph, label, icon_color, k, on_press)
}

pub(crate) fn compact_switch_row(
    row_key: &'static str,
    switch_key: &'static str,
    label: &'static str,
    checked: bool,
    k: &Kit,
    on_toggle: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    row()
        .key(row_key)
        .w_full()
        .min_h(MOBILE_TOUCH_TARGET_PT)
        .gap(10.0)
        .items_center()
        .justify_between()
        .child(
            text(label)
                .key("label")
                .font(k.ty.ui_compact)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            Switch::new(checked)
                .label(label)
                .hide_label()
                .on_toggle_tx(on_toggle)
                .build(k)
                .key(switch_key)
                .min_w(MOBILE_TOUCH_TARGET_PT)
                .min_h(MOBILE_TOUCH_TARGET_PT),
        )
}

fn touch_icon_button(
    key: impl Into<String>,
    glyph: &'static Icon,
    label: impl Into<String>,
    icon_color: Color,
    k: &Kit,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    el().key(key.into())
        .role("button")
        .label(label)
        .focusable(true)
        .press_on_return()
        .min_w(MOBILE_TOUCH_TARGET_PT)
        .min_h(MOBILE_TOUCH_TARGET_PT)
        .center()
        .radius(k.radius.md)
        .hover_fill(k.c.hover)
        .press_fill(k.c.pressed)
        .on_press(on_press)
        .child(icons::render(glyph, 18.0, icon_color).key("icon"))
}

fn is_item_list_nav(nav: &NavSection) -> bool {
    matches!(
        nav,
        NavSection::All
            | NavSection::Favorites
            | NavSection::Trash
            | NavSection::ItemType(_)
            | NavSection::Folder(_)
            | NavSection::Tag(_)
            | NavSection::SharedVault(_)
    )
}

fn show_kind_chips(nav: &NavSection) -> bool {
    matches!(
        nav,
        NavSection::All | NavSection::Favorites | NavSection::SharedVault(_)
    )
}

fn icon_for_mobile_tab(tab: MobileTab) -> &'static Icon {
    match tab {
        MobileTab::Vault => &icons::raw::SHIELD,
        MobileTab::Generator => &icons::raw::SPARKLES,
        MobileTab::Sends => &icons::raw::SEND,
        MobileTab::Settings => &icons::raw::SETTINGS,
    }
}

fn item_type_section_title(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "Logins",
        ItemType::SecureNote => "Secure Notes",
        ItemType::Card => "Payment Cards",
        ItemType::Identity => "Identities",
        ItemType::SshKey => "SSH Keys",
        ItemType::ApiCredential => "API Credentials",
        ItemType::Passkey => "Passkeys",
    }
}

fn section_title(unlocked: &ZeroizingVaultState) -> &str {
    match &unlocked.nav {
        NavSection::All => "Personal",
        NavSection::Favorites => "Favorites",
        NavSection::Trash => "Trash",
        NavSection::ItemType(kind) => item_type_section_title(*kind),
        NavSection::Folder(fid) => unlocked
            .folders
            .iter()
            .find(|f| f.id == *fid)
            .map_or("Folder", |f| f.name.as_str()),
        NavSection::Tag(tid) => unlocked
            .tags
            .iter()
            .find(|t| t.id == *tid)
            .map_or("Tag", |t| t.name.as_str()),
        NavSection::SharedVault(id) => unlocked
            .w4_views
            .shared_vaults
            .vaults
            .iter()
            .find(|v| v.share_id == id.as_str() || v.vault_id.to_string() == id.as_str())
            .map_or("Shared Vault", |v| v.name.as_str()),
        NavSection::Generator => "Generator",
        NavSection::Settings => "Settings",
        NavSection::AgentSeats => "Agent Seats",
        NavSection::AuditTrail => "Audit Trail",
        NavSection::Sends => "Sends",
        NavSection::Requests => "Requests",
        NavSection::Watchtower => "Watchtower",
        NavSection::SharedVaults => "Shared Vaults",
        NavSection::ImportExport => "Import & Export",
        NavSection::Passkeys => "Passkeys",
    }
}

fn sanitize_inset(inset: f32) -> f32 {
    if inset.is_finite() {
        inset.max(0.0)
    } else {
        0.0
    }
}

fn sanitize_safe_area(insets: [f32; 4]) -> [f32; 4] {
    insets.map(sanitize_inset)
}

fn copy_item_primary_secret(state: &mut AppState, item_id: ItemId, tx: &mut Tx) {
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
        state.copy_secret_value(&label, &value, tx);
    } else {
        state.select_item(item_id, tx);
        state.responsive.open_detail();
        tx.announce("Opened item to load encrypted fields", LiveRegion::Polite);
    }
}

fn toggle_item_favorite(state: &mut AppState, item_id: ItemId, tx: &mut Tx) {
    let now = state.clock;
    let mut save_item: Option<VaultItem> = None;
    if let Some(unlocked) = state.unlocked_mut() {
        let mut new_fav = None;
        if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == item_id) {
            entry.metadata.favorite = !entry.metadata.favorite;
            new_fav = Some(entry.metadata.favorite);
        }
        if let Some(fav) = new_fav {
            if let Some(cached) = unlocked.item_cache.get_mut(&item_id) {
                cached.metadata.favorite = fav;
                save_item = Some(cached.clone());
            }
            if let Some(selected) = unlocked.selected_item.as_mut()
                && selected.metadata.id == item_id
            {
                selected.metadata.favorite = fav;
            }
            unlocked.recompute_filtered();
            unlocked.set_toast(
                if fav {
                    "Added to Favorites"
                } else {
                    "Removed from Favorites"
                },
                now,
                tx,
            );
        }
    }
    if let (Some(item), Some(worker)) = (save_item, &state.worker) {
        let _ = worker.send(WorkerCommand::SaveItem {
            item: Box::new(item),
        });
    }
}

fn trash_or_restore_item(state: &mut AppState, item_id: ItemId, tx: &mut Tx) {
    let now = state.clock;
    let mut cmd: Option<WorkerCommand> = None;
    if let Some(unlocked) = state.unlocked_mut() {
        if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == item_id) {
            if entry.metadata.is_deleted() {
                entry.metadata.deleted_at_ms = None;
                cmd = Some(WorkerCommand::RestoreItem { item_id });
                unlocked.set_toast("Item restored from Trash", now, tx);
            } else {
                entry.metadata.deleted_at_ms = Some(unlocked.totp_now_unix_secs * 1_000);
                cmd = Some(WorkerCommand::TrashItem { item_id });
                unlocked.set_toast("Item moved to Trash", now, tx);
            }
        }
        unlocked.recompute_filtered();
    }
    if let (Some(command), Some(worker)) = (cmd, &state.worker) {
        let _ = worker.send(command);
    }
}
