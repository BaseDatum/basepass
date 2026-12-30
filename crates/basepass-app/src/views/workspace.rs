// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! 3-pane vault workspace (`SplitView` keyed `"workspace/split"` with `"workspace/sidebar"`,
//! `"workspace/list"`, and `"workspace/detail"`), virtualized 10,000+ item list (`El::virtual_rows`),
//! unified toolbar, and non-blocking toast indicator.

use std::rc::Rc;

use basepass_theme::{BasePassExt, Kit, icons};
use rune::{Cx, El, LiveRegion, ScrollSpec, Tx, col, el, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Divider, SplitView, TextInput, Toolbar,
};

use crate::responsive_state::{LayoutClass, effective_layout_class};
use crate::state::{AppState, NavSection, ZeroizingVaultState};
use crate::views::{
    audit, detail, import_export, passkeys, requests, responsive, seats, sends, shared_vaults,
    sidebar, watchtower,
};

/// Fixed row height in points for virtualized vault list items (`El::virtual_rows`).
pub const ITEM_ROW_HEIGHT: f32 = 56.0;

/// Render the unlocked 3-pane vault workspace.
#[must_use]
pub fn view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    cx: &mut Cx<AppState>,
    k: &Rc<Kit>,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let class = effective_layout_class(cx.window_width(), state.responsive.forced_class);
    let is_compact = class == LayoutClass::Compact;

    let sidebar_el = if class == LayoutClass::Expanded {
        sidebar::view(unlocked, k)
    } else {
        sidebar::compact_view(unlocked, k)
    };

    let main_pane = match unlocked.nav {
        NavSection::AgentSeats => {
            if class == LayoutClass::Expanded {
                seats::main_view(unlocked, k, ext, layer)
            } else {
                seats::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::AuditTrail => {
            if class == LayoutClass::Expanded {
                audit::view(state, unlocked, k, ext)
            } else {
                audit::compact_view(state, unlocked, k, ext)
            }
        }
        NavSection::Sends => {
            if class == LayoutClass::Expanded {
                sends::main_view(unlocked, k, ext, layer)
            } else {
                sends::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::Requests => {
            if class == LayoutClass::Expanded {
                requests::main_view(unlocked, k, ext, layer)
            } else {
                requests::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::Watchtower => {
            if class == LayoutClass::Expanded {
                watchtower::main_view(unlocked, k, ext)
            } else {
                watchtower::compact_main_view(unlocked, k, ext)
            }
        }
        NavSection::SharedVaults => {
            if class == LayoutClass::Expanded {
                shared_vaults::main_view(unlocked, k, ext, layer)
            } else {
                shared_vaults::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::ImportExport => {
            if class == LayoutClass::Expanded {
                import_export::main_view(unlocked, k, ext, layer)
            } else {
                import_export::compact_main_view(unlocked, k, ext, layer)
            }
        }
        NavSection::Passkeys => {
            if class == LayoutClass::Expanded {
                passkeys::main_view(unlocked, k, ext)
            } else {
                passkeys::compact_main_view(unlocked, k, ext)
            }
        }
        _ => {
            if is_compact {
                el().key("workspace/compact-list-placeholder")
            } else {
                item_list_view(unlocked, k, ext)
            }
        }
    };

    let detail_el = match unlocked.nav {
        NavSection::AgentSeats => seats::inspector_view(unlocked, k, ext),
        NavSection::AuditTrail => audit::inspector_view(unlocked, k, ext),
        NavSection::Sends => sends::inspector_view(unlocked, k, ext),
        NavSection::Requests => requests::inspector_view(unlocked, k, ext),
        NavSection::Watchtower => watchtower::inspector_view(unlocked, k, ext),
        NavSection::SharedVaults => shared_vaults::inspector_view(unlocked, k, ext),
        NavSection::ImportExport => import_export::inspector_view(unlocked, k, ext),
        NavSection::Passkeys => passkeys::inspector_view(unlocked, k, ext),
        _ => {
            if class == LayoutClass::Expanded {
                detail::view(unlocked, k, ext, layer)
            } else {
                // Compact phone renders `compact_detail_view` and Medium tablet renders
                // `tablet_detail_view` directly inside `responsive::workspace_shell`, avoiding
                // duplicate overlay mounts into `layer`.
                el().key("workspace/responsive-detail-placeholder")
            }
        }
    };

    if let Some(toast_msg) = &unlocked.toast_message {
        layer.push(
            row()
                .key("workspace/toast-overlay")
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .items_end()
                .justify_center()
                .px(12.0)
                .pb(20.0)
                .child(
                    row()
                        .key("workspace/toast")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .max_w_full()
                        .px(14.0)
                        .py(8.0)
                        .gap(8.0)
                        .items_center()
                        .radius(k.radius.md)
                        .fill(k.c.layer_01)
                        .border_gradient(1.0, ext.rim_specular, k.c.border_strong)
                        .child(
                            icons::circle_check(16.0, k.c.success.icon).key("workspace/toast-icon"),
                        )
                        .child(
                            text(toast_msg.clone())
                                .key("workspace/toast-text")
                                .font(k.ty.ui_compact)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                ),
        );
    }

    crate::desktop::mount_workspace_overlays(state, unlocked, k, ext, layer);

    if class != LayoutClass::Expanded {
        return responsive::workspace_shell(
            state, unlocked, cx, k, ext, sidebar_el, main_pane, detail_el, layer,
        )
        .unwrap_or_else(|| col().key("workspace/responsive-empty").w_full().h_full());
    }

    let search_input = TextInput::new(&unlocked.search_edit)
        .leading_icon(&icons::raw::SEARCH)
        .placeholder("Search vault...")
        .label("Search vault")
        .clear_button()
        .width(Some(280.0))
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
        .key("workspace/search");

    let mut toolbar = Toolbar::new()
        .label("BasePass Vault Toolbar")
        .center(search_input);

    if let Some(summary) = &unlocked.watchtower_summary {
        let variant = if summary.health_score >= 85 {
            BadgeVariant::Success
        } else if summary.health_score >= 60 {
            BadgeVariant::Warning
        } else {
            BadgeVariant::Danger
        };
        toolbar = toolbar.trailing(
            Badge::new(format!("Health {}", summary.health_score))
                .variant(variant)
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("workspace/health-badge"),
        );
    }

    toolbar = toolbar
        .trailing(
            Button::new("Grant Seat")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::BOT)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    s.select_nav(NavSection::AgentSeats);
                    s.open_grant_seat_modal();
                })
                .build(k)
                .key("workspace/grant-seat-btn"),
        )
        .trailing(
            Button::new("Lock")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::LOCK)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| s.lock(tx))
                .build(k)
                .key("workspace/toolbar-lock-btn"),
        );

    SplitView::new(main_pane)
        .key("workspace/split")
        .pane_keys("workspace/sidebar", "workspace/list", "workspace/detail")
        .sidebar(
            &state.sidebar_pane,
            |s: &mut AppState| &mut s.sidebar_pane,
            sidebar_el,
        )
        .inspector(
            &state.detail_pane,
            |s: &mut AppState| &mut s.detail_pane,
            detail_el,
        )
        .toolbar(toolbar)
        .main_min_width(300.0)
        .flat_main(true)
        .reduced_motion(cx.is_reduced_motion())
        .build(k)
}

fn item_list_view(unlocked: &ZeroizingVaultState, k: &Rc<Kit>, ext: &BasePassExt) -> El {
    let section_title = match unlocked.nav {
        NavSection::Folder(fid) => unlocked
            .folders
            .iter()
            .find(|f| f.id == fid)
            .map_or("Folder", |f| f.name.as_str()),
        NavSection::Tag(tid) => unlocked
            .tags
            .iter()
            .find(|t| t.id == tid)
            .map_or("Tag", |t| t.name.as_str()),
        other => other.label(),
    };

    let count = unlocked.filtered_indices.len();
    let list_header = row()
        .key("list/header")
        .w_full()
        .px(16.0)
        .py(10.0)
        .gap(8.0)
        .items_center()
        .justify_between()
        .child(
            text(section_title)
                .key("list/heading")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            Badge::new(count.to_string())
                .variant(BadgeVariant::Subtle)
                .mono()
                .build(k)
                .key("list/count-badge"),
        );

    let list_body = if count == 0 {
        col()
            .key("list/empty")
            .role("status")
            .live_region(LiveRegion::Polite)
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .center()
            .padding(24.0)
            .gap(8.0)
            .child(icons::inbox(28.0, k.c.icon_faint).key("list/empty-icon"))
            .child(
                text("No vault items match this view")
                    .key("list/empty-title")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
    } else {
        let row_kit = Rc::clone(k);
        let primary_soft = ext.primary_soft;
        let selected_id = unlocked.selected_id;
        let version_key = (unlocked.list_rev, selected_id, k.c.bg_base.r.to_bits());

        // Enforce `.min_h(0.0)` on EVERY intermediate flex column between the bounded-height
        // workspace root and `.scroll(..)` so the virtual viewport never collapses to 0 pt.
        col()
            .key("list/scroll-viewport")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .child(
                col()
                    .key("list/virtual-rows")
                    .w_full()
                    .virtual_rows(
                        count,
                        ITEM_ROW_HEIGHT,
                        |s: &AppState, i| s.virtual_row_key(i),
                        move |s: &AppState, i| build_virtual_item_row(s, i, &row_kit, primary_soft),
                    )
                    .virtual_rows_version(version_key),
            )
    };

    col()
        .key("list/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(list_header)
        .child(Divider::horizontal().build(k).key("list/divider"))
        .child(list_body)
}

fn build_virtual_item_row(
    state: &AppState,
    filtered_index: usize,
    k: &Kit,
    primary_soft: rune::Color,
) -> El {
    let Some(unlocked) = state.unlocked() else {
        return el().h(ITEM_ROW_HEIGHT);
    };
    let Some(&entry_idx) = unlocked.filtered_indices.get(filtered_index) else {
        return el().h(ITEM_ROW_HEIGHT);
    };
    let Some(entry) = unlocked.items.get(entry_idx) else {
        return el().h(ITEM_ROW_HEIGHT);
    };

    let item_id = entry.metadata.id;
    let is_selected = unlocked.selected_id == Some(item_id);
    let glyph = sidebar::icon_for_item_type(entry.metadata.item_type);

    let subtitle_str = entry
        .metadata
        .subtitle
        .as_deref()
        .or(entry.metadata.primary_domain.as_deref())
        .unwrap_or(entry.type_label);

    let mut row_el = row()
        .w_full()
        .h(ITEM_ROW_HEIGHT)
        .px(12.0)
        .gap(10.0)
        .items_center()
        .role("listitem")
        .label(entry.metadata.title.clone())
        .a11y_selected(is_selected)
        .focusable(true)
        .press_on_return()
        .fill(if is_selected {
            primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if is_selected { primary_soft } else { k.c.hover })
        .press_fill(k.c.pressed)
        .border_sides([0.0, 0.0, 1.0, 0.0], k.c.border_muted)
        .on_press(move |s: &mut AppState, tx: &mut Tx| s.select_item(item_id, tx))
        .child(
            el().key("icon-well")
                .size(32.0, 32.0)
                .radius(k.radius.md)
                .fill(k.c.layer_02)
                .center()
                .child(icons::render(
                    glyph,
                    16.0,
                    if is_selected {
                        k.c.icon_accent
                    } else {
                        k.c.icon_muted
                    },
                )),
        )
        .child(
            col()
                .key("copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(entry.metadata.title.as_str())
                        .key("title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(subtitle_str)
                        .key("subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        );

    if entry.metadata.favorite {
        row_el = row_el.child(icons::star(14.0, k.c.icon_accent).key("fav"));
    }

    row_el
}
