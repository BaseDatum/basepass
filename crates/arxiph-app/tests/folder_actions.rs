// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sidebar folder actions through the real UI (desktop window and phone drawer): the naming
//! dialog writes nothing until Create, a double press opens one dialog and creates one folder,
//! duplicate names are refused inline, and Rename / Delete act on the pressed folder's id.
//! Commands are captured from the worker channel (no vault needed).

#![forbid(unsafe_code)]

use arxiph_app::folders_state::FOLDER_NAME_INPUT_KEY;
use arxiph_app::responsive_state::PHONE_VIEWPORT_SIZE;
use arxiph_app::state::{NavSection, VaultSession, demo_vault_state};
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_core::ids::FolderId;
use arxiph_core::item::Folder;
use rune::{Env, Key, KeyEvent, Mods, Runtime, TouchPhase};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    for _ in 0..6 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }
}

/// Scroll `key` into view (the Folders section sits below the fold of the sidebar / drawer).
fn reveal(rt: &mut Runtime<AppState>, key: &str) {
    let key = key.to_owned();
    rt.update(move |_s, tx| tx.scroll_into_view(key.clone()));
    settle(rt);
}

fn click(rt: &mut Runtime<AppState>, key: &str) {
    reveal(rt, key);
    rt.click(key);
    settle(rt);
}

fn find(rt: &mut Runtime<AppState>, key: &str) -> (f32, f32) {
    reveal(rt, key);
    rt.find(key).unwrap_or_else(|| panic!("{key} shown"))
}

fn shown(rt: &Runtime<AppState>, key: &str) -> bool {
    rt.elements()
        .into_iter()
        .any(|el| !el.exiting && el.key.as_deref() == Some(key))
}

/// Unlocked demo workspace with a command-capturing worker. `extra` folders are added to the
/// demo ones (ids are fixed so tests can name them).
fn runtime(
    size: (f32, f32),
    extra: &[(u8, &str)],
) -> (Runtime<AppState>, UnboundedReceiver<WorkerCommand>) {
    let mut state = AppState::default();
    state.desktop.security.auto_lock_enabled = false;
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    state.attach_worker(VaultWorkerHandle::with_command_channel(
        tx,
        WorkerInbox::new(),
    ));
    let mut unlocked = demo_vault_state("Personal Vault");
    for (seed, name) in extra {
        unlocked.folders.push(Folder {
            id: folder_id(*seed),
            vault_id: unlocked.folders[0].vault_id,
            name: (*name).to_owned(),
            created_at_ms: 1,
            updated_at_ms: 1,
        });
    }
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 1.0));
    settle(&mut rt);
    (rt, rx)
}

fn folder_id(seed: u8) -> FolderId {
    FolderId::new_v7(1_798_761_600_000 + u64::from(seed), [seed; 10])
}

fn drain(rx: &mut UnboundedReceiver<WorkerCommand>) -> Vec<WorkerCommand> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        out.push(cmd);
    }
    out
}

fn folder_commands(rx: &mut UnboundedReceiver<WorkerCommand>) -> Vec<String> {
    drain(rx)
        .into_iter()
        .filter_map(|cmd| match cmd {
            WorkerCommand::CreateFolder { name } => Some(format!("create {name}")),
            WorkerCommand::RenameFolder { folder_id, name } => {
                Some(format!("rename {folder_id} {name}"))
            }
            WorkerCommand::DeleteFolder { folder_id } => Some(format!("delete {folder_id}")),
            _ => None,
        })
        .collect()
}

fn type_name(rt: &mut Runtime<AppState>, name: &str) {
    rt.update(|s, _tx| {
        if let Some(d) = s.unlocked_mut().and_then(|u| u.folder_ui.dialog.as_mut()) {
            d.name_edit.replace_text(name.to_owned());
            d.error = None;
        }
    });
    settle(rt);
}

fn key(rt: &mut Runtime<AppState>, key: Key) {
    rt.key(KeyEvent {
        key,
        mods: Mods::NONE,
    });
    settle(rt);
}

fn name_field_focused(rt: &Runtime<AppState>) -> bool {
    shown(rt, FOLDER_NAME_INPUT_KEY)
        && rt
            .state
            .unlocked()
            .and_then(|u| u.folder_ui.dialog.as_ref())
            .is_some_and(|d| d.name_edit.focused)
}

fn dialog_open(rt: &Runtime<AppState>) -> bool {
    rt.state
        .unlocked()
        .is_some_and(|u| u.folder_ui.dialog.is_some())
}

#[test]
fn double_press_opens_one_dialog_focused_and_creates_exactly_one_folder() {
    let (mut rt, mut rx) = runtime(DEFAULT_WINDOW_SIZE, &[]);
    click(&mut rt, "sidebar/folder-add-btn");
    // Second press: lands on the open dialog's scrim, or (a fast double tap) runs the handler
    // again before the dialog is on screen. Neither opens a second dialog.
    let _ = rt.try_click("sidebar/folder-add-btn");
    rt.update(arxiph_app::folders_state::open_create_folder_dialog);
    settle(&mut rt);
    assert!(dialog_open(&rt));
    assert_eq!(
        rt.elements()
            .into_iter()
            .filter(|el| !el.exiting && el.key.as_deref() == Some("folders/name-dialog"))
            .count(),
        1
    );
    assert!(shown(&rt, "folders/name-dialog"));
    assert!(
        name_field_focused(&rt),
        "the name field has focus (keyboard up on phones)"
    );
    assert!(
        folder_commands(&mut rx).is_empty(),
        "nothing written on open"
    );

    // Empty (or blank) name: Create does nothing and the dialog stays.
    type_name(&mut rt, "   ");
    click(&mut rt, "folders/name-dialog/submit-btn");
    key(&mut rt, Key::Enter);
    assert!(dialog_open(&rt));
    assert!(folder_commands(&mut rx).is_empty());

    type_name(&mut rt, "  Taxes 2026 ");
    key(&mut rt, Key::Enter);
    // A second Return / press after the dialog closed sends nothing more.
    key(&mut rt, Key::Enter);
    assert!(!dialog_open(&rt));
    assert_eq!(folder_commands(&mut rx), ["create Taxes 2026"]);
}

#[test]
fn cancel_and_escape_create_nothing() {
    let (mut rt, mut rx) = runtime(DEFAULT_WINDOW_SIZE, &[]);
    click(&mut rt, "sidebar/folder-add-btn");
    settle(&mut rt);
    type_name(&mut rt, "Unsaved");
    click(&mut rt, "folders/name-dialog/cancel-btn");
    settle(&mut rt);
    assert!(!dialog_open(&rt));

    click(&mut rt, "sidebar/folder-add-btn");
    settle(&mut rt);
    type_name(&mut rt, "Unsaved");
    key(&mut rt, Key::Escape);
    assert!(!dialog_open(&rt));
    assert!(folder_commands(&mut rx).is_empty());
}

#[test]
fn duplicate_name_is_refused_inline_case_insensitively() {
    let (mut rt, mut rx) = runtime(DEFAULT_WINDOW_SIZE, &[]);
    click(&mut rt, "sidebar/folder-add-btn");
    settle(&mut rt);
    // Demo vault already has "Work".
    type_name(&mut rt, " work ");
    let check = rt
        .state
        .unlocked()
        .and_then(arxiph_app::folders_state::dialog_name_check);
    assert!(
        matches!(&check, Some(Err(err)) if err.to_string().contains("already exists")),
        "{check:?}"
    );
    click(&mut rt, "folders/name-dialog/submit-btn");
    key(&mut rt, Key::Enter);
    assert!(dialog_open(&rt), "duplicate keeps the dialog open");
    assert!(
        folder_commands(&mut rx).is_empty(),
        "no duplicate is written"
    );
    let error_text_shown = rt
        .accessibility_json()
        .to_string()
        .contains("A folder named \u{201c}Work\u{201d} already exists.");
    assert!(error_text_shown, "inline message is on screen");
}

#[test]
fn right_click_menu_renames_and_deletes_the_pressed_folder_by_id() {
    // Three folders share one name, as on the owner's phone.
    let (mut rt, mut rx) = runtime(
        DEFAULT_WINDOW_SIZE,
        &[
            (1, "Folder 35"),
            (2, "Folder 35"),
            (3, "Folder 35"),
            (4, "Folder 36"),
        ],
    );
    let second = folder_id(2);
    let (x, y) = find(&mut rt, &format!("sidebar/folder/{second}"));
    rt.secondary_down(x, y);
    rt.secondary_up(x, y);
    settle(&mut rt);
    assert!(shown(&rt, "folders/menu/rename"), "folder menu opens");

    click(&mut rt, "folders/menu/rename");
    settle(&mut rt);
    assert!(dialog_open(&rt));
    let prefilled = rt
        .state
        .unlocked()
        .and_then(|u| u.folder_ui.dialog.as_ref())
        .map(|d| d.name_edit.text.clone());
    assert_eq!(prefilled.as_deref(), Some("Folder 35"));
    type_name(&mut rt, "Receipts");
    key(&mut rt, Key::Enter);
    assert_eq!(
        folder_commands(&mut rx),
        [format!("rename {second} Receipts")]
    );

    // Delete the third one: the confirmation names what happens to its items.
    let third = folder_id(3);
    let (x, y) = find(&mut rt, &format!("sidebar/folder/{third}"));
    rt.secondary_down(x, y);
    rt.secondary_up(x, y);
    settle(&mut rt);
    click(&mut rt, "folders/menu/delete");
    settle(&mut rt);
    assert!(shown(&rt, "folders/delete-dialog"));
    assert!(
        folder_commands(&mut rx).is_empty(),
        "nothing deleted before confirming"
    );
    click(&mut rt, "folders/delete-dialog/cancel-btn");
    settle(&mut rt);
    assert!(
        folder_commands(&mut rx).is_empty(),
        "cancel deletes nothing"
    );

    rt.secondary_down(x, y);
    rt.secondary_up(x, y);
    settle(&mut rt);
    click(&mut rt, "folders/menu/delete");
    settle(&mut rt);
    click(&mut rt, "folders/delete-dialog/confirm-btn");
    settle(&mut rt);
    assert_eq!(folder_commands(&mut rx), [format!("delete {third}")]);
}

#[test]
fn deleting_the_open_folder_returns_to_all_items() {
    let (mut rt, mut rx) = runtime(DEFAULT_WINDOW_SIZE, &[(7, "Scratch")]);
    let id = folder_id(7);
    click(&mut rt, &format!("sidebar/folder/{id}"));
    settle(&mut rt);
    assert_eq!(
        rt.state.unlocked().map(|u| u.nav.clone()),
        Some(NavSection::Folder(id))
    );
    click(&mut rt, "sidebar/folder-delete-btn");
    settle(&mut rt);
    click(&mut rt, "folders/delete-dialog/confirm-btn");
    settle(&mut rt);
    assert_eq!(folder_commands(&mut rx), [format!("delete {id}")]);
    assert_eq!(
        rt.state.unlocked().map(|u| u.nav.clone()),
        Some(NavSection::All)
    );
}

#[test]
fn phone_long_press_opens_folder_actions_and_plus_opens_the_dialog() {
    let (mut rt, mut rx) = runtime(PHONE_VIEWPORT_SIZE, &[(5, "Folder 35")]);
    click(&mut rt, "responsive/nav-drawer-btn");
    settle(&mut rt);
    let id = folder_id(5);
    let (x, y) = find(&mut rt, &format!("sidebar/folder/{id}"));
    let hold = rt.touch_long_press() + 0.1;
    rt.touch(1, TouchPhase::Started, x, y, 0.0);
    rt.frame(hold);
    rt.frame(1.0 / 60.0);
    rt.touch(1, TouchPhase::Ended, x, y, hold);
    settle(&mut rt);
    assert_eq!(
        rt.state
            .unlocked()
            .and_then(|u| u.folder_ui.menu)
            .map(|m| m.folder_id),
        Some(id),
        "long press opens this folder's menu"
    );
    click(&mut rt, "folders/menu/rename");
    settle(&mut rt);
    assert!(dialog_open(&rt));
    click(&mut rt, "folders/name-dialog/cancel-btn");
    settle(&mut rt);

    click(&mut rt, "sidebar/folder-add-btn");
    settle(&mut rt);
    assert!(shown(&rt, "folders/name-dialog"));
    assert!(
        name_field_focused(&rt),
        "the name field has focus (keyboard up on phones)"
    );
    type_name(&mut rt, "Phone folder");
    click(&mut rt, "folders/name-dialog/submit-btn");
    settle(&mut rt);
    assert_eq!(folder_commands(&mut rx), ["create Phone folder"]);
}
