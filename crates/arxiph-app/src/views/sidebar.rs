// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Left navigation sidebar for the 3-pane desktop workspace (`"workspace/sidebar"`) and
//! touch-friendly mobile slide-over `Drawer` (`compact_drawer_view`).
//!
//! Built directly on Rune flex primitives (`col`, `row`, `el`, `text`) with `role("list")`,
//! `focus_group()`, and `focus_follows()` so left text baselines stay razor-aligned, section
//! headers sit cleanly above their groups with zero jagged disclosure chevrons, tabular counts
//! never jitter horizontally, and selected rows carry the canonical Faience `primary_soft` wash.
//!
//! Information architecture follows Owner Rulings #1 & #2 (`lane-reports/UI-REVIEW-RULINGS.md`)
//! and the Wave 8.5 sidebar refinement:
//! - `VAULTS`: Personal (`NavSection::All`), each shared vault (`NavSection::SharedVault`), Trash.
//! - `KINDS`: Logins, Passkeys, Cards, Notes, Identities, SSH Keys, API Keys, Sends (with
//!   `Requests` nested directly beneath `Sends`).
//! - `SECURITY`: Watchtower, Generator, Agent seats, Audit trail.
//! - `FOLDERS` / `TAGS`: hidden completely when empty; rendered as quiet wrapping filter chips
//!   when populated.
//! - Footer: calm E2EE sync indicator (`"Synced · Private Base · E2EE"`) paired with the Settings
//!   gear (`key("sidebar/settings-btn")`) and Lock Vault (`key("sidebar/lock-btn")`) controls.

use arxiph_core::ItemType;
use arxiph_store::SyncBadgeState;
use arxiph_store::folders::FolderNameError;
use arxiph_theme::{ArxiphExt, Kit, brand, icons};
use rune::{
    Color, El, Icon, LiveRegion, PointerEvent, PointerPress, ScrollSpec, TextCase, TextStyle, Tx,
    col, el, row, text,
};
use rune_kit_core::{
    Button, ButtonVariant, ControlSize, Dialog, Field, IconButton, IconButtonVariant, Menu,
    MenuItem, TextInput,
};

use crate::desktop::tray;
use crate::folders_state::{self, FOLDER_NAME_INPUT_KEY, FolderDialogMode};
use crate::responsive_state::MOBILE_TOUCH_TARGET_PT;
use crate::state::{AppState, NavSection, SettingsSection, ZeroizingVaultState};
use crate::views::components;
use crate::worker::WorkerCommand;

/// Tabular-numeral typography for right-aligned sidebar item counts (`12/16`, Inter 400, `tnum`).
const SIDEBAR_COUNT_STYLE: TextStyle = TextStyle::new(12.0, 400.0).lh(16.0).features("'tnum' 1");

/// Desktop sidebar row height in base points (scaled via `Kit::text_size`).
const DESKTOP_ROW_HEIGHT: f32 = 24.0;

/// Desktop brand P2 mark diameter inside `brand::lockup` (Contract §5.4 & §8.2 target: `20 pt`).
const DESKTOP_BRAND_MARK_PT: f32 = 20.0;

/// Compact drawer brand P2 mark diameter.
const COMPACT_BRAND_MARK_PT: f32 = 18.0;

/// Visual emphasis for a sidebar row's trailing count readout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CountTone {
    Neutral,
    Warning,
}

/// Parameters for one navigation row inside the sidebar list.
struct NavRowSpec<'a> {
    key: String,
    label: &'a str,
    target: NavSection,
    count: usize,
    count_tone: CountTone,
    selected: bool,
    compact: bool,
}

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

/// Build the bespoke desktop vault sidebar for the 3-pane workspace (`Seam W8-S3`).
///
/// Clears `titlebar_inset` (pass `cx.titlebar_inset()`) inside a `38 pt` window-drag strip at the
/// top edge before mounting the P2 Diamond Ring + `"Arxiph"` lockup.
#[must_use]
pub fn view(
    unlocked: &ZeroizingVaultState,
    update_ready: Option<&str>,
    titlebar_inset: f32,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    build_sidebar(unlocked, update_ready, titlebar_inset, k, ext, false)
}

/// Build the touch-friendly vault sidebar for Compact phone and Medium tablet slide-over `Drawer`
/// navigation (`Seam W8-S3`).
///
/// Enforces `>= 44 pt` (`MOBILE_TOUCH_TARGET_PT`) hit targets on every navigation row, filter
/// chip, and footer button (`sidebar/settings-btn`, `sidebar/lock-btn`), and omits desktop
/// shortcut symbols.
#[must_use]
pub fn compact_drawer_view(
    unlocked: &ZeroizingVaultState,
    update_ready: Option<&str>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    build_sidebar(unlocked, update_ready, 0.0, k, ext, true)
}

fn build_sidebar(
    unlocked: &ZeroizingVaultState,
    update_ready: Option<&str>,
    titlebar_inset: f32,
    k: &Kit,
    ext: &ArxiphExt,
    compact: bool,
) -> El {
    let mut nav_list = col()
        .key("sidebar/nav-list")
        .role("list")
        .label("Vault Navigation")
        .w_full()
        .px(10.0)
        .pb(8.0)
        .gap(if compact { 2.0 } else { 1.0 })
        .focus_group()
        .focus_follows();

    // 1. VAULTS (Ruling #2: Personal, Favorites, each shared vault, Manage Shared Vaults, Trash)
    nav_list = nav_list.child(section_header(
        "sidebar/section/vaults",
        "Vaults",
        true,
        k,
        ext,
    ));
    nav_list = nav_list.child(build_nav_row(
        NavRowSpec {
            key: "sidebar/nav/all".to_owned(),
            label: "Personal",
            target: NavSection::All,
            count: unlocked.active_item_count(),
            count_tone: CountTone::Neutral,
            selected: matches!(unlocked.nav, NavSection::All),
            compact,
        },
        k,
        ext,
    ));
    nav_list = nav_list.child(build_nav_row(
        NavRowSpec {
            key: "sidebar/nav/favorites".to_owned(),
            label: "Favorites",
            target: NavSection::Favorites,
            count: unlocked
                .items
                .iter()
                .filter(|e| !e.metadata.is_deleted() && e.metadata.favorite)
                .count(),
            count_tone: CountTone::Neutral,
            selected: matches!(unlocked.nav, NavSection::Favorites),
            compact,
        },
        k,
        ext,
    ));

    for vault in &unlocked.feature_views.shared_vaults.vaults {
        let vault_id_str = vault.vault_id.to_string();
        let target = NavSection::SharedVault(vault_id_str.clone());
        let selected = unlocked.nav == target;
        let item_count = unlocked
            .items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.vault_id == vault.vault_id)
            .count();
        let display_count = if item_count > 0 {
            item_count
        } else {
            vault.member_count
        };
        let mut row_key = String::with_capacity(25 + vault_id_str.len());
        row_key.push_str("sidebar/nav/shared-vault/");
        row_key.push_str(&vault_id_str);
        nav_list = nav_list.child(build_nav_row(
            NavRowSpec {
                key: row_key,
                label: vault.name.as_str(),
                target,
                count: display_count,
                count_tone: CountTone::Neutral,
                selected,
                compact,
            },
            k,
            ext,
        ));
    }

    nav_list = nav_list.child(build_nav_row(
        NavRowSpec {
            key: "sidebar/nav/shared-vaults".to_owned(),
            label: "Shared Vaults",
            target: NavSection::SharedVaults,
            count: unlocked.feature_views.shared_vaults.vaults.len(),
            count_tone: CountTone::Neutral,
            selected: matches!(unlocked.nav, NavSection::SharedVaults),
            compact,
        },
        k,
        ext,
    ));

    nav_list = nav_list.child(build_nav_row(
        NavRowSpec {
            key: "sidebar/nav/contacts".to_owned(),
            label: crate::contacts_strings::NAV_CONTACTS,
            target: NavSection::Contacts,
            count: unlocked.contacts.pending_request_count(),
            count_tone: CountTone::Warning,
            selected: matches!(unlocked.nav, NavSection::Contacts),
            compact,
        },
        k,
        ext,
    ));

    // Nested child row under `Contacts`: `Inbox` uses the same guide-rail pattern as Requests
    // under Sends.
    let inbox_selected = matches!(unlocked.nav, NavSection::ContactsInbox);
    let inbox_row = build_nav_row(
        NavRowSpec {
            key: "sidebar/nav/contacts-inbox".to_owned(),
            label: crate::contacts_strings::NAV_INBOX,
            target: NavSection::ContactsInbox,
            count: unlocked.contacts.inbox_badge_count(),
            count_tone: CountTone::Neutral,
            selected: inbox_selected,
            compact,
        },
        k,
        ext,
    )
    .grow(1.0)
    .min_w(0.0);
    nav_list = nav_list.child(
        row()
            .key("sidebar/contacts-children")
            .w_full()
            .pl(if compact { 14.0 } else { 12.0 })
            .gap(if compact { 8.0 } else { 6.0 })
            .items_center()
            .child(
                el().key("sidebar/inbox-guide")
                    .w(1.0)
                    .h(if compact { 24.0 } else { 16.0 })
                    .fill(if inbox_selected {
                        k.c.border_active
                    } else {
                        k.c.border_muted
                    })
                    .a11y_hidden(),
            )
            .child(inbox_row),
    );

    nav_list = nav_list.child(build_nav_row(
        NavRowSpec {
            key: "sidebar/nav/trash".to_owned(),
            label: "Trash",
            target: NavSection::Trash,
            count: unlocked.trash_count(),
            count_tone: CountTone::Neutral,
            selected: matches!(unlocked.nav, NavSection::Trash),
            compact,
        },
        k,
        ext,
    ));

    // 2. KINDS (Ruling #1 + W8.5 owner ruling: Logins, Passkeys, Cards, Notes, Identities,
    //    SSH Keys, API Keys, Sends — with Requests nested under Sends, not as its own Kinds row)
    let passkeys_count = unlocked
        .feature_views
        .passkeys
        .entries
        .len()
        .max(unlocked.count_by_type(ItemType::Passkey));

    let kind_specs: [(&str, &str, NavSection, usize); 8] = [
        (
            "sidebar/nav/logins",
            "Logins",
            NavSection::ItemType(ItemType::Login),
            unlocked.count_by_type(ItemType::Login),
        ),
        (
            "sidebar/nav/passkeys",
            "Passkeys",
            NavSection::Passkeys,
            passkeys_count,
        ),
        (
            "sidebar/nav/cards",
            "Cards",
            NavSection::ItemType(ItemType::Card),
            unlocked.count_by_type(ItemType::Card),
        ),
        (
            "sidebar/nav/notes",
            "Notes",
            NavSection::ItemType(ItemType::SecureNote),
            unlocked.count_by_type(ItemType::SecureNote),
        ),
        (
            "sidebar/nav/identities",
            "Identities",
            NavSection::ItemType(ItemType::Identity),
            unlocked.count_by_type(ItemType::Identity),
        ),
        (
            "sidebar/nav/ssh-keys",
            "SSH Keys",
            NavSection::ItemType(ItemType::SshKey),
            unlocked.count_by_type(ItemType::SshKey),
        ),
        (
            "sidebar/nav/api-credentials",
            "API Keys",
            NavSection::ItemType(ItemType::ApiCredential),
            unlocked.count_by_type(ItemType::ApiCredential),
        ),
        (
            "sidebar/nav/sends",
            "Sends",
            NavSection::Sends,
            unlocked.views.sends.sends.len(),
        ),
    ];

    nav_list = nav_list.child(section_header(
        "sidebar/section/kinds",
        "Kinds",
        false,
        k,
        ext,
    ));
    for (row_key, label, target, count) in kind_specs {
        let selected = unlocked.nav == target;
        nav_list = nav_list.child(build_nav_row(
            NavRowSpec {
                key: row_key.to_owned(),
                label,
                target,
                count,
                count_tone: CountTone::Neutral,
                selected,
                compact,
            },
            k,
            ext,
        ));
    }

    // Nested child row under `Sends`: `Requests` sits indented with a subtle vertical guide rail
    // rather than as a peer top-level Kinds row.
    let requests_row = build_nav_row(
        NavRowSpec {
            key: "sidebar/nav/requests".to_owned(),
            label: "Requests",
            target: NavSection::Requests,
            count: unlocked.views.requests.requests.len(),
            count_tone: CountTone::Neutral,
            selected: matches!(unlocked.nav, NavSection::Requests),
            compact,
        },
        k,
        ext,
    )
    .grow(1.0)
    .min_w(0.0);

    nav_list = nav_list.child(
        row()
            .key("sidebar/sends-children")
            .w_full()
            .pl(if compact { 14.0 } else { 12.0 })
            .gap(if compact { 8.0 } else { 6.0 })
            .items_center()
            .child(
                el().key("sidebar/requests-guide")
                    .w(1.0)
                    .h(if compact { 24.0 } else { 16.0 })
                    .fill(if matches!(unlocked.nav, NavSection::Requests) {
                        k.c.border_active
                    } else {
                        k.c.border_muted
                    })
                    .a11y_hidden(),
            )
            .child(requests_row),
    );

    // 3. SECURITY (Ruling #1: Watchtower, Generator, Agent seats, Audit trail;
    //    Import & Export moved inside Settings)
    let active_seats = unlocked
        .seats
        .iter()
        .filter(|s| s.status == "active")
        .count();
    let watchtower_findings = unlocked
        .feature_views
        .watchtower
        .report
        .as_ref()
        .map_or(0, |r| r.findings.len());

    let security_specs: [(&str, &str, NavSection, usize, CountTone); 6] = [
        (
            "sidebar/nav/watchtower",
            "Watchtower",
            NavSection::Watchtower,
            watchtower_findings,
            CountTone::Warning,
        ),
        (
            "sidebar/nav/generator",
            "Generator",
            NavSection::Generator,
            0,
            CountTone::Neutral,
        ),
        (
            "sidebar/nav/seats",
            "Agent seats",
            NavSection::AgentSeats,
            active_seats,
            CountTone::Neutral,
        ),
        (
            "sidebar/nav/audit",
            "Audit trail",
            NavSection::AuditTrail,
            unlocked.audit_rows.len(),
            CountTone::Neutral,
        ),
        (
            "sidebar/nav/travel-mode",
            "Travel Mode",
            NavSection::TravelMode,
            usize::from(unlocked.feature_views.travel_mode.state.active),
            CountTone::Neutral,
        ),
        (
            "sidebar/nav/emergency-access",
            "Emergency Access",
            NavSection::EmergencyAccess,
            unlocked.feature_views.emergency_access.grants.len(),
            CountTone::Neutral,
        ),
    ];

    nav_list = nav_list.child(section_header(
        "sidebar/section/security",
        "Security",
        false,
        k,
        ext,
    ));
    for (row_key, label, target, count, count_tone) in security_specs {
        let selected = unlocked.nav == target;
        nav_list = nav_list.child(build_nav_row(
            NavRowSpec {
                key: row_key.to_owned(),
                label,
                target,
                count,
                count_tone,
                selected,
                compact,
            },
            k,
            ext,
        ));
    }

    // 4. Quiet filter chips for Folders & Tags (Ruling #1: tags hidden completely when empty).
    //    The Folders header always shows so the first folder can be created with "+" (and a
    //    vault whose last folder was deleted can get one back); its chips only when populated.
    {
        let selected_folder_id = match unlocked.nav {
            NavSection::Folder(fid) => Some(fid),
            _ => None,
        };
        let mut folder_header = row()
            .key("sidebar/section/folders")
            .w_full()
            .pt(8.0)
            .pb(2.0)
            .px(8.0)
            .items_center()
            .justify_between()
            .child(
                text("Folders")
                    .key("sidebar/section/folders/label")
                    .font(ext.section_label)
                    .color(k.c.text_faint)
                    .text_case(TextCase::Uppercase)
                    .nowrap(),
            );
        let mut folder_actions = row()
            .key("sidebar/folders-actions")
            .items_center()
            .gap(2.0)
            .child(
                IconButton::new(&icons::raw::PLUS)
                    .variant(IconButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .label("New Folder")
                    .help("New folder…")
                    .press_on_return(true)
                    .on_press(folders_state::open_create_folder_dialog)
                    .build(k)
                    .key("sidebar/folder-add-btn"),
            );
        if let Some(fid) = selected_folder_id {
            folder_actions = folder_actions
                .child(
                    IconButton::new(&icons::raw::PENCIL)
                        .variant(IconButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .label("Rename Folder")
                        .help("Rename this folder…")
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            folders_state::open_rename_folder_dialog(s, fid, tx);
                        })
                        .build(k)
                        .key("sidebar/folder-rename-btn"),
                )
                .child(
                    IconButton::new(&icons::raw::TRASH)
                        .variant(IconButtonVariant::GhostDanger)
                        .control_size(ControlSize::Small)
                        .label("Delete Folder")
                        .help("Delete this folder…")
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState| {
                            folders_state::request_delete_folder(s, fid);
                        })
                        .build(k)
                        .key("sidebar/folder-delete-btn"),
                );
        }
        folder_header = folder_header.child(folder_actions);
        nav_list = nav_list.child(folder_header);
        if !unlocked.folders.is_empty() {
            nav_list = nav_list.child(build_folder_chips(unlocked, compact, k, ext));
        }
    }

    if !unlocked.tags.is_empty() {
        let selected_tag_id = match unlocked.nav {
            NavSection::Tag(tid) => Some(tid),
            _ => None,
        };
        let mut tag_actions = row()
            .key("sidebar/tags-actions")
            .items_center()
            .gap(2.0)
            .child(
                IconButton::new(&icons::raw::PLUS)
                    .variant(IconButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .label("New Tag")
                    .help("Create a new tag (uses clipboard text if short)")
                    .press_on_return(true)
                    .on_press(|_s: &mut AppState, tx: &mut Tx| {
                        tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                            let clip = content.text().trim().trim_start_matches('#');
                            let name =
                                if !clip.is_empty() && clip.len() <= 32 && !clip.contains('\n') {
                                    clip.to_owned()
                                } else {
                                    let idx = s.unlocked().map_or(1, |u| u.tags.len() + 1);
                                    format!("tag-{idx}")
                                };
                            if let Some(worker) = &s.worker {
                                let _ = worker.send(WorkerCommand::CreateTag { name });
                                tx.announce("Created tag", LiveRegion::Polite);
                            }
                        });
                    })
                    .build(k)
                    .key("sidebar/tag-add-btn"),
            );
        if let Some(tid) = selected_tag_id {
            tag_actions = tag_actions.child(
                IconButton::new(&icons::raw::TRASH)
                    .variant(IconButtonVariant::GhostDanger)
                    .control_size(ControlSize::Small)
                    .label("Delete Selected Tag")
                    .help("Delete selected tag")
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::DeleteTag { tag_id: tid });
                            s.select_nav(NavSection::All);
                            tx.announce("Deleted tag", LiveRegion::Polite);
                        }
                    })
                    .build(k)
                    .key("sidebar/tag-delete-btn"),
            );
        }
        let tag_header = row()
            .key("sidebar/section/tags")
            .w_full()
            .pt(8.0)
            .pb(2.0)
            .px(8.0)
            .items_center()
            .justify_between()
            .child(
                text("Tags")
                    .key("sidebar/section/tags/label")
                    .font(ext.section_label)
                    .color(k.c.text_faint)
                    .text_case(TextCase::Uppercase)
                    .nowrap(),
            )
            .child(tag_actions);
        nav_list = nav_list
            .child(tag_header)
            .child(build_tag_chips(unlocked, compact, k, ext));
    }

    // Enforce `.min_h(0.0)` between the bounded-height sidebar root and `.scroll(...)` so the
    // vertical scroll viewport never collapses to 0 pt.
    let scroll_body = col()
        .key("sidebar/scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(nav_list);

    let brand_header = el()
        .key("sidebar/brand-wrap")
        .w_full()
        .px(12.0)
        .pt(if compact || titlebar_inset <= 0.0 {
            12.0
        } else {
            0.0
        })
        .pb(8.0)
        .child(brand::lockup(
            k,
            ext,
            if compact {
                COMPACT_BRAND_MARK_PT
            } else {
                DESKTOP_BRAND_MARK_PT
            },
            compact,
            "sidebar/brand",
        ));

    let footer = if compact {
        build_compact_footer(unlocked, k, ext)
    } else {
        build_desktop_footer(unlocked, k, ext)
    };

    let mut root = col()
        .key("sidebar/root")
        .role("navigation")
        .label("Vault Navigation")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base);

    if !compact && titlebar_inset > 0.0 {
        root = root.child(components::drag_strip(
            "sidebar/titlebar-drag",
            titlebar_inset,
        ));
    }

    let root = root.child(brand_header).child(scroll_body);
    match update_ready {
        Some(version) => root
            .child(update_ready_row(version, compact, k))
            .child(footer),
        None => root.child(footer),
    }
}

/// Quiet "Update available · Restart to update" row above the footer once an update is staged.
fn update_ready_row(version: &str, compact: bool, k: &Kit) -> El {
    el().key("sidebar/update-ready-wrap")
        .w_full()
        .px(8.0)
        .pb(6.0)
        .child(update_ready_button(version, compact, k).w_full())
}

/// The "Update available / Restart to update" button (sidebar, and floating over the lock and
/// onboarding screens).
pub(crate) fn update_ready_button(version: &str, compact: bool, k: &Kit) -> El {
    row()
        .key("sidebar/update-ready")
        .role("button")
        .label(format!("Arxiph {version} is ready. Restart to update"))
        .help(format!(
            "Arxiph {version} was downloaded and verified. Restart to install it."
        ))
        .focusable(true)
        .press_on_return()
        .min_h(if compact { MOBILE_TOUCH_TARGET_PT } else { 0.0 })
        .px(8.0)
        .py(6.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .border(1.0, k.c.border_muted)
        .hover_fill(k.c.hover)
        .press_fill(k.c.pressed)
        .items_center()
        .on_press(|_: &mut AppState, tx: &mut Tx| {
            tx.announce(
                "Installing the update and restarting Arxiph",
                LiveRegion::Polite,
            );
            crate::desktop_updater::restart_to_update();
        })
        .child(
            icons::render(&icons::raw::DOWNLOAD, 14.0, k.c.icon_accent)
                .key("sidebar/update-ready-icon")
                .a11y_hidden(),
        )
        .child(
            col()
                .key("sidebar/update-ready-copy")
                .grow(1.0)
                .min_w(0.0)
                .child(
                    text("Update available")
                        .key("sidebar/update-ready-title")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_strong)
                        .truncate(),
                )
                .child(
                    text("Restart to update")
                        .key("sidebar/update-ready-action")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_accent)
                        .truncate(),
                ),
        )
}

fn section_header(
    key: &'static str,
    label: &'static str,
    is_first: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut label_key = String::with_capacity(key.len() + 6);
    label_key.push_str(key);
    label_key.push_str("/label");

    el().key(key)
        .w_full()
        .pt(if is_first { 2.0 } else { 8.0 })
        .pb(2.0)
        .px(8.0)
        .child(
            text(label)
                .key(label_key)
                .font(ext.section_label)
                .color(k.c.text_faint)
                .text_case(TextCase::Uppercase)
                .nowrap(),
        )
}

fn build_nav_row(spec: NavRowSpec<'_>, k: &Kit, ext: &ArxiphExt) -> El {
    let NavRowSpec {
        key,
        label,
        target,
        count,
        count_tone,
        selected,
        compact,
    } = spec;

    let label_owned = label.to_owned();
    let announce_label = label_owned.clone();
    let a11y_label = if count > 0 {
        format!("{label} ({count})")
    } else {
        label_owned.clone()
    };

    let mut label_key = String::with_capacity(key.len() + 6);
    label_key.push_str(&key);
    label_key.push_str("/label");

    let count_key = (count > 0).then(|| {
        let mut ck = String::with_capacity(key.len() + 6);
        ck.push_str(&key);
        ck.push_str("/count");
        ck
    });

    let rest_fill = if selected {
        ext.primary_soft
    } else {
        Color::TRANSPARENT
    };
    let hover_fill = if selected {
        ext.primary_soft
    } else {
        k.c.hover
    };
    let label_color = if selected {
        k.c.text_strong
    } else {
        k.c.text_muted
    };
    let label_font = if selected {
        k.ty.ui_medium
    } else {
        k.ty.ui_compact
    };
    let count_color = if selected {
        k.c.text_accent
    } else if count_tone == CountTone::Warning {
        k.c.warning.fg
    } else {
        k.c.text_faint
    };

    let row_height = if compact {
        k.text_size(DESKTOP_ROW_HEIGHT).max(MOBILE_TOUCH_TARGET_PT)
    } else {
        k.text_size(DESKTOP_ROW_HEIGHT)
    };

    let mut row_el = row()
        .key(key)
        .role("listitem")
        .label(a11y_label)
        .a11y_selected(selected)
        .focus_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .min_h(row_height)
        .px(if compact { 10.0 } else { 8.0 })
        .py(if compact { 6.0 } else { 2.0 })
        .gap(8.0)
        .items_center()
        .radius(if compact { k.radius.md } else { k.radius.sm })
        .fill(rest_fill)
        .hover_fill(hover_fill)
        .press_fill(k.c.pressed)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            s.select_nav(target.clone());
            if compact {
                tx.announce(format!("Switched to {announce_label}"), LiveRegion::Polite);
            }
        })
        .child(
            text(label_owned)
                .key(label_key)
                .font(label_font)
                .color(label_color)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );

    if selected && k.is_increased_contrast() {
        row_el = row_el.border(1.0, k.c.border_active);
    }

    if let Some(ck) = count_key {
        row_el = row_el.child(
            text(count.to_string())
                .key(ck)
                .font(k.text(SIDEBAR_COUNT_STYLE))
                .color(count_color)
                .nowrap(),
        );
    }

    row_el
}

fn build_folder_chips(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut chips = Vec::with_capacity(unlocked.folders.len());
    for folder in &unlocked.folders {
        let fid = folder.id;
        let name = folder.name.clone();
        let announce_name = name.clone();
        let selected = unlocked.nav == NavSection::Folder(fid);
        let count = unlocked
            .items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.folder_id == Some(fid))
            .count();

        let chip_key = format!("sidebar/folder/{fid}");
        // Folder actions (Rename, Delete) on this folder's id: right-click, Shift+F10 / Menu
        // key, or a long press (touch and pointer).
        let chip = build_filter_chip(
            chip_key,
            name,
            count,
            selected,
            compact,
            k,
            ext,
            move |s: &mut AppState, tx: &mut Tx| {
                s.select_nav(NavSection::Folder(fid));
                if compact {
                    tx.announce(format!("Opened folder {announce_name}"), LiveRegion::Polite);
                }
            },
        )
        .on_secondary_press(move |s: &mut AppState, p: PointerPress, _tx: &mut Tx| {
            folders_state::open_folder_menu(s, fid, [p.x, p.y]);
        })
        .on_long_press(move |s: &mut AppState, p: PointerEvent, _tx: &mut Tx| {
            let at = p.window();
            folders_state::open_folder_menu(s, fid, [at.x, at.y]);
        });
        chips.push(chip);
    }

    row()
        .key("sidebar/folders-chips")
        .w_full()
        .px(8.0)
        .pt(2.0)
        .flex_wrap()
        .gap(5.0)
        .children(chips)
}

fn build_tag_chips(unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let mut chips = Vec::with_capacity(unlocked.tags.len());
    for tag in &unlocked.tags {
        let tid = tag.id;
        let name = tag.name.clone();
        let announce_name = name.clone();
        let selected = unlocked.nav == NavSection::Tag(tid);
        let count = unlocked
            .items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.tags.iter().any(|t| t == &name))
            .count();

        let chip_key = format!("sidebar/tag/{tid}");
        let display = format!("#{name}");
        chips.push(build_filter_chip(
            chip_key,
            display,
            count,
            selected,
            compact,
            k,
            ext,
            move |s: &mut AppState, tx: &mut Tx| {
                s.select_nav(NavSection::Tag(tid));
                if compact {
                    tx.announce(format!("Opened tag {announce_name}"), LiveRegion::Polite);
                }
            },
        ));
    }

    row()
        .key("sidebar/tags-chips")
        .w_full()
        .px(8.0)
        .pt(2.0)
        .flex_wrap()
        .gap(5.0)
        .children(chips)
}

#[allow(clippy::too_many_arguments)]
fn build_filter_chip(
    key: String,
    label: String,
    count: usize,
    selected: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let mut text_key = String::with_capacity(key.len() + 6);
    text_key.push_str(&key);
    text_key.push_str("/label");

    let a11y_label = if count > 0 {
        format!("{label} ({count})")
    } else {
        label.clone()
    };

    let fill = if selected {
        ext.primary_soft
    } else {
        k.c.layer_01
    };
    let border = if selected {
        k.c.border_active
    } else if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };
    let ink = if selected {
        k.c.text_accent
    } else {
        k.c.text_muted
    };

    let mut chip = row()
        .key(key)
        .role("button")
        .label(a11y_label)
        .a11y_selected(selected)
        .focus_selected(selected)
        .focusable(true)
        .press_on_return()
        .items_center()
        .gap(4.0)
        .px(if compact { 12.0 } else { 8.0 })
        .py(if compact { 8.0 } else { 3.0 })
        .radius(k.radius.sm)
        .fill(fill)
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, border)
        .on_press(on_press)
        .max_w_full()
        .child(
            text(label)
                .key(text_key)
                .font(k.ty.small_medium)
                .color(ink)
                .truncate()
                .min_w(0.0)
                .shrink(),
        );

    if compact {
        chip = chip.min_h(MOBILE_TOUCH_TARGET_PT);
    }

    chip
}

fn sync_indicator_visuals(unlocked: &ZeroizingVaultState, k: &Kit) -> (Color, String) {
    if let Some(summary) = &unlocked.sync_summary {
        let dot = match summary.badge {
            SyncBadgeState::Synced => k.c.success.icon,
            SyncBadgeState::Syncing | SyncBadgeState::Parked { .. } => k.c.icon_accent,
            SyncBadgeState::Paused => k.c.warning.icon,
            SyncBadgeState::Attention => k.c.danger.icon,
            SyncBadgeState::Offline => k.c.icon_faint,
        };
        (dot, summary.label.clone())
    } else {
        (k.c.icon_faint, "Local vault · E2EE".to_owned())
    }
}

fn build_desktop_footer(unlocked: &ZeroizingVaultState, k: &Kit, _ext: &ArxiphExt) -> El {
    let settings_active = matches!(unlocked.nav, NavSection::Settings);
    let (sync_dot_color, sync_label) = sync_indicator_visuals(unlocked, k);

    row()
        .key("sidebar/footer")
        .w_full()
        .border_sides([1.0, 0.0, 0.0, 0.0], k.c.border_muted)
        .px(8.0)
        .py(8.0)
        .gap(4.0)
        .items_center()
        .child(
            row()
                .key("sidebar/sync-status")
                .role("button")
                .label(format!("Sync status: {sync_label}. Open Sync & Devices"))
                .focusable(true)
                .press_on_return()
                .grow(1.0)
                .min_w(0.0)
                .px(3.0)
                .py(2.0)
                .gap(5.0)
                .radius(k.radius.sm)
                .hover_fill(k.c.hover)
                .press_fill(k.c.pressed)
                .items_center()
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.set_settings_section(SettingsSection::SyncAndDevices);
                    tx.announce("Opened Sync & Devices diagnostics", LiveRegion::Polite);
                })
                .child(
                    el().key("sidebar/sync-dot")
                        .size(6.0, 6.0)
                        .min_w(6.0)
                        .min_h(6.0)
                        .radius(3.0)
                        .fill(sync_dot_color)
                        .a11y_hidden(),
                )
                .child(
                    text(sync_label)
                        .key("sidebar/sync-text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        )
        .child(
            row()
                .key("sidebar/footer-actions")
                .items_center()
                .gap(2.0)
                .child(
                    IconButton::new(&icons::raw::SETTINGS)
                        .variant(IconButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .label("Settings")
                        .help("Settings")
                        .pressed(settings_active)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| s.select_nav(NavSection::Settings))
                        .build(k)
                        .key("sidebar/settings-btn"),
                )
                .child(
                    IconButton::new(&icons::raw::LOCK)
                        .variant(IconButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .label("Lock Vault")
                        .help("Lock Vault")
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            s.lock(tx);
                            tray::sync_active_tray_menu(
                                false,
                                &s.desktop.shortcuts.quick_access_accelerator,
                                &s.desktop.shortcuts.lock_accelerator,
                            );
                        })
                        .build(k)
                        .key("sidebar/lock-btn"),
                ),
        )
}

fn build_compact_footer(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let settings_active = matches!(unlocked.nav, NavSection::Settings);
    let (sync_dot_color, sync_label) = sync_indicator_visuals(unlocked, k);

    col()
        .key("sidebar/footer")
        .w_full()
        .border_sides([1.0, 0.0, 0.0, 0.0], k.c.border_muted)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .child(
            row()
                .key("sidebar/sync-status")
                .role("button")
                .label(format!("Sync status: {sync_label}. Open Sync & Devices"))
                .focusable(true)
                .press_on_return()
                .w_full()
                .min_h(MOBILE_TOUCH_TARGET_PT)
                .px(6.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .hover_fill(k.c.hover)
                .items_center()
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.set_settings_section(SettingsSection::SyncAndDevices);
                    tx.announce("Opened Sync & Devices", LiveRegion::Polite);
                })
                .child(
                    el().key("sidebar/sync-dot")
                        .size(6.0, 6.0)
                        .min_w(6.0)
                        .min_h(6.0)
                        .radius(3.0)
                        .fill(sync_dot_color)
                        .a11y_hidden(),
                )
                .child(
                    text(sync_label)
                        .key("sidebar/sync-text")
                        .font(ext.item_subtitle)
                        .color(k.c.text_faint)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        )
        .child(
            Button::new("Settings")
                .label_with(|font, ink| {
                    text("Settings")
                        .font(font)
                        .color(ink)
                        .truncate()
                        .shrink()
                        .min_w(0.0)
                })
                .variant(if settings_active {
                    ButtonVariant::Neutral
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::SETTINGS)
                .pressed(settings_active)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.select_nav(NavSection::Settings);
                    tx.announce("Opened Settings", LiveRegion::Polite);
                })
                .build(k)
                .key("sidebar/settings-btn")
                .w_full()
                .max_w_full()
                .min_h(MOBILE_TOUCH_TARGET_PT),
        )
        .child(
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
                .min_h(MOBILE_TOUCH_TARGET_PT),
        )
}

/// Phone sheet width shared with the contacts dialogs (clamped by the layer margin on narrower
/// screens).
const PHONE_SHEET_WIDTH: f32 = 374.0;

fn folder_dialog(
    key: &'static str,
    title: impl Into<String>,
    desktop_w: f32,
    compact: bool,
) -> Dialog {
    Dialog::new(key, title)
        .content_key(key)
        .open(true)
        .width(if compact {
            PHONE_SHEET_WIDTH
        } else {
            desktop_w
        })
        .layer_margin(if compact { 8.0 } else { 16.0 })
        .body_padded(true)
        .fit()
}

/// Mount the folder overlays (naming dialog, action menu, delete confirmation) into `layer`.
/// Used by both the desktop sidebar and the phone/tablet drawer.
pub fn mount_folder_overlays(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let ui = &unlocked.folder_ui;
    if let Some(menu) = ui.menu {
        mount_folder_menu(unlocked, menu, k, layer);
    }
    if let Some(dialog) = &ui.dialog {
        mount_folder_name_dialog(unlocked, dialog, compact, k, layer);
    }
    if let Some(folder_id) = ui.confirm_delete {
        mount_delete_folder_dialog(unlocked, folder_id, compact, k, layer);
    }
}

fn mount_folder_menu(
    unlocked: &ZeroizingVaultState,
    menu: folders_state::FolderMenu,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let fid = menu.folder_id;
    let Some(folder) = unlocked.folders.iter().find(|f| f.id == fid) else {
        return;
    };
    Menu::new("folders/menu")
        .label(folder.name.clone())
        .open(true)
        .at(menu.point[0], menu.point[1])
        .min_width(180.0)
        .focus_return(format!("sidebar/folder/{fid}"))
        .on_close(folders_state::close_folder_menu)
        .item(
            MenuItem::new("Rename…")
                .key("folders/menu/rename")
                .icon(&icons::raw::PENCIL)
                .on_select_tx(move |s: &mut AppState, tx: &mut Tx| {
                    folders_state::open_rename_folder_dialog(s, fid, tx);
                }),
        )
        .separator()
        .item(
            MenuItem::new("Delete…")
                .key("folders/menu/delete")
                .icon(&icons::raw::TRASH)
                .danger(true)
                .on_select(move |s: &mut AppState| folders_state::request_delete_folder(s, fid)),
        )
        .build_overlay(k, layer);
}

fn mount_folder_name_dialog(
    unlocked: &ZeroizingVaultState,
    dialog: &folders_state::FolderDialog,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let (title, action, description) = match dialog.mode {
        FolderDialogMode::Create => (
            "New Folder",
            "Create",
            "Folders sync to all your devices.".to_owned(),
        ),
        FolderDialogMode::Rename(id) => {
            let current = unlocked
                .folders
                .iter()
                .find(|f| f.id == id)
                .map_or(String::new(), |f| f.name.clone());
            (
                "Rename Folder",
                "Save",
                format!("Rename \u{201c}{current}\u{201d} on all your devices."),
            )
        }
    };
    // Live check: an empty name only disables the button; a name already in use (or too long)
    // is said inline as soon as it is typed, and again after a refused submit.
    let check = folders_state::dialog_name_check(unlocked);
    let live_error = match &check {
        Some(Err(err)) if *err != FolderNameError::Empty => Some(err.to_string()),
        _ => None,
    };
    let inline_error = live_error.or_else(|| dialog.error.clone());
    let can_submit = matches!(check, Some(Ok(_)));

    let input = TextInput::new(&dialog.name_edit)
        .label("Folder name")
        .placeholder("e.g. Work")
        .width(None)
        .on_edit_opt(|s: &mut AppState| {
            s.unlocked_mut()
                .and_then(|u| u.folder_ui.dialog.as_mut())
                .map(|d| &mut d.name_edit)
        })
        .on_change(|s: &mut AppState, _| {
            if let Some(d) = s.unlocked_mut().and_then(|u| u.folder_ui.dialog.as_mut()) {
                d.error = None;
            }
        })
        .on_submit(folders_state::submit_folder_dialog)
        .build(k)
        .key(FOLDER_NAME_INPUT_KEY);

    let form = col()
        .key("folders/name-dialog/form")
        .w_full()
        .gap(10.0)
        .child(
            Field::new()
                .label("Folder name")
                .control(input)
                .error_opt(inline_error)
                .build(k)
                .key("folders/name-dialog/field"),
        );

    let submit = components::scroll_safe_disabled(
        Button::new(action)
            .variant(ButtonVariant::Contrast)
            .press_on_return(true)
            .on_press(folders_state::submit_folder_dialog),
        !can_submit,
        ButtonVariant::Contrast,
        k,
    )
    .build(k)
    .key("folders/name-dialog/submit-btn");

    let footer = row()
        .key("folders/name-dialog/footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(folders_state::close_folder_dialog)
                .build(k)
                .key("folders/name-dialog/cancel-btn"),
        )
        .child(submit);

    folder_dialog("folders/name-dialog", title, 400.0, compact)
        .description(description)
        .child(form)
        .footer(footer)
        .on_close(folders_state::close_folder_dialog)
        .build(k, layer);
}

fn mount_delete_folder_dialog(
    unlocked: &ZeroizingVaultState,
    folder_id: arxiph_core::ids::FolderId,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let Some(folder) = unlocked.folders.iter().find(|f| f.id == folder_id) else {
        return;
    };
    let count = folders_state::folder_item_count(unlocked, folder_id);
    let footer = row()
        .key("folders/delete-dialog/footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(folders_state::cancel_delete_folder)
                .build(k)
                .key("folders/delete-dialog/cancel-btn"),
        )
        .child(
            Button::new("Delete Folder")
                .variant(ButtonVariant::Danger)
                .icon(&icons::raw::TRASH)
                .press_on_return(true)
                .on_press(folders_state::confirm_delete_folder)
                .build(k)
                .key("folders/delete-dialog/confirm-btn"),
        );
    folder_dialog(
        "folders/delete-dialog",
        format!("Delete \u{201c}{}\u{201d}?", folder.name),
        420.0,
        compact,
    )
    .description(folders_state::delete_folder_message(count))
    .footer(footer)
    .on_close(folders_state::cancel_delete_folder)
    .build(k, layer);
}
