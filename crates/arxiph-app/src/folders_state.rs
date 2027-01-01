// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sidebar folder actions: the naming dialog (create and rename), the per-folder action menu
//! (right-click / long-press), and the delete confirmation. Every action targets one folder id,
//! never a name, so folders that share a name are still managed one by one.
//!
//! Nothing is written until the dialog's Create/Save or the confirmation's Delete is pressed;
//! the worker then goes through the store, which refuses duplicate names on its own.

use arxiph_core::ids::FolderId;
use arxiph_store::folders::{FolderNameError, validate_folder_name};
use rune::{LiveRegion, TextEdit, Tx};

use crate::state::{AppState, NavSection, ZeroizingVaultState};
use crate::worker::WorkerCommand;

/// Key of the naming dialog's text field (focused when the dialog opens).
pub const FOLDER_NAME_INPUT_KEY: &str = "folders/name-dialog/input";

/// Whether the naming dialog creates a folder or renames one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderDialogMode {
    /// New folder.
    Create,
    /// Rename the folder with this id.
    Rename(FolderId),
}

/// Open naming dialog.
pub struct FolderDialog {
    pub mode: FolderDialogMode,
    pub name_edit: TextEdit,
    /// Shown inline after a refused submit (duplicates are also flagged while typing).
    pub error: Option<String>,
}

/// Folder action menu opened on one folder chip, anchored at the press point (window points).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FolderMenu {
    pub folder_id: FolderId,
    pub point: [f32; 2],
}

/// Sidebar folder UI state (lives in the unlocked vault state; dropped on lock).
#[derive(Default)]
pub struct FolderUiState {
    pub dialog: Option<FolderDialog>,
    pub menu: Option<FolderMenu>,
    /// Folder awaiting delete confirmation.
    pub confirm_delete: Option<FolderId>,
}

impl FolderUiState {
    /// Any folder overlay is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.dialog.is_some() || self.menu.is_some() || self.confirm_delete.is_some()
    }
}

/// What the naming dialog should say about the typed name right now: `Err(Empty)` only
/// disables the primary button; every other error is shown inline.
pub fn dialog_name_check(
    unlocked: &ZeroizingVaultState,
) -> Option<Result<String, FolderNameError>> {
    let dialog = unlocked.folder_ui.dialog.as_ref()?;
    let except = match dialog.mode {
        FolderDialogMode::Create => None,
        FolderDialogMode::Rename(id) => Some(id),
    };
    Some(validate_folder_name(
        &unlocked.folders,
        &dialog.name_edit.text,
        except,
    ))
}

/// Open the naming dialog for a new folder. A second press while it is open does nothing, so a
/// double press opens one dialog and can create at most one folder.
pub fn open_create_folder_dialog(state: &mut AppState, tx: &mut Tx) {
    let Some(u) = state.unlocked_mut() else {
        return;
    };
    if u.folder_ui.dialog.is_some() {
        return;
    }
    u.folder_ui.menu = None;
    u.folder_ui.dialog = Some(FolderDialog {
        mode: FolderDialogMode::Create,
        name_edit: TextEdit::new(String::new()),
        error: None,
    });
    tx.focus(FOLDER_NAME_INPUT_KEY, tx.by_keys());
}

/// Open the naming dialog to rename folder `folder_id`, prefilled with its current name.
pub fn open_rename_folder_dialog(state: &mut AppState, folder_id: FolderId, tx: &mut Tx) {
    let Some(u) = state.unlocked_mut() else {
        return;
    };
    u.folder_ui.menu = None;
    if u.folder_ui.dialog.is_some() {
        return;
    }
    let Some(name) = u
        .folders
        .iter()
        .find(|f| f.id == folder_id)
        .map(|f| f.name.clone())
    else {
        return;
    };
    u.folder_ui.dialog = Some(FolderDialog {
        mode: FolderDialogMode::Rename(folder_id),
        name_edit: TextEdit::new(name),
        error: None,
    });
    tx.focus(FOLDER_NAME_INPUT_KEY, tx.by_keys());
}

/// Close the naming dialog without writing anything.
pub fn close_folder_dialog(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.folder_ui.dialog = None;
    }
}

/// Create/Save (button or Return): validate, then hand the trimmed name to the worker and close.
/// An empty name does nothing; a duplicate or over-long name stays in the dialog with its
/// message. The dialog closes on the first accepted submit, so a repeated Return cannot send a
/// second request.
pub fn submit_folder_dialog(state: &mut AppState, tx: &mut Tx) {
    let Some(u) = state.unlocked_mut() else {
        return;
    };
    let Some(check) = dialog_name_check(u) else {
        return;
    };
    let Some(dialog) = u.folder_ui.dialog.as_mut() else {
        return;
    };
    let name = match check {
        Ok(name) => name,
        Err(FolderNameError::Empty) => return,
        Err(err) => {
            let message = err.to_string();
            tx.announce(message.clone(), LiveRegion::Assertive);
            dialog.error = Some(message);
            return;
        }
    };
    let mode = dialog.mode;
    let unchanged = match mode {
        FolderDialogMode::Create => false,
        FolderDialogMode::Rename(id) => u.folders.iter().any(|f| f.id == id && f.name == name),
    };
    u.folder_ui.dialog = None;
    if unchanged {
        return;
    }
    let (cmd, announcement) = match mode {
        FolderDialogMode::Create => (
            WorkerCommand::CreateFolder { name: name.clone() },
            format!("Created folder {name}"),
        ),
        FolderDialogMode::Rename(folder_id) => (
            WorkerCommand::RenameFolder {
                folder_id,
                name: name.clone(),
            },
            format!("Renamed folder to {name}"),
        ),
    };
    if let Some(worker) = &state.worker {
        let _ = worker.send(cmd);
        tx.announce(announcement, LiveRegion::Polite);
    }
}

/// Open the action menu for `folder_id` at `point` (right-click, Shift+F10 / Menu key, or
/// long-press).
pub fn open_folder_menu(state: &mut AppState, folder_id: FolderId, point: [f32; 2]) {
    if let Some(u) = state.unlocked_mut()
        && u.folder_ui.dialog.is_none()
        && u.folder_ui.confirm_delete.is_none()
    {
        u.folder_ui.menu = Some(FolderMenu { folder_id, point });
    }
}

/// Close the action menu.
pub fn close_folder_menu(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.folder_ui.menu = None;
    }
}

/// Ask to confirm deleting `folder_id`.
pub fn request_delete_folder(state: &mut AppState, folder_id: FolderId) {
    if let Some(u) = state.unlocked_mut() {
        u.folder_ui.menu = None;
        if u.folders.iter().any(|f| f.id == folder_id) {
            u.folder_ui.confirm_delete = Some(folder_id);
        }
    }
}

/// Close the delete confirmation without deleting.
pub fn cancel_delete_folder(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.folder_ui.confirm_delete = None;
    }
}

/// Delete the folder awaiting confirmation. Its items are kept and become unfiled.
pub fn confirm_delete_folder(state: &mut AppState, tx: &mut Tx) {
    let Some(u) = state.unlocked_mut() else {
        return;
    };
    let Some(folder_id) = u.folder_ui.confirm_delete.take() else {
        return;
    };
    let name = u
        .folders
        .iter()
        .find(|f| f.id == folder_id)
        .map(|f| f.name.clone())
        .unwrap_or_default();
    let was_open = u.nav == NavSection::Folder(folder_id);
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::DeleteFolder { folder_id });
        tx.announce(format!("Deleted folder {name}"), LiveRegion::Polite);
    }
    if was_open {
        state.select_nav(NavSection::All);
    }
}

/// Items filed in `folder_id`, including ones in Trash (all of them become unfiled on delete).
#[must_use]
pub fn folder_item_count(unlocked: &ZeroizingVaultState, folder_id: FolderId) -> usize {
    unlocked
        .items
        .iter()
        .filter(|e| e.metadata.folder_id == Some(folder_id))
        .count()
}

/// Confirmation text for deleting a folder holding `count` items.
#[must_use]
pub fn delete_folder_message(count: usize) -> String {
    match count {
        0 => "This folder is empty. It will be removed from all your devices.".to_owned(),
        1 => "The item in it is not deleted: it stays in your vault, no longer in a folder \
              (find it under All Items). The folder is removed from all your devices."
            .to_owned(),
        n => format!(
            "The {n} items in it are not deleted: they stay in your vault, no longer in a \
             folder (find them under All Items). The folder is removed from all your devices."
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// Deterministic scenes (`--scene <name> --snap <png>`; pass `--size 390x844` for phone width)
// ---------------------------------------------------------------------------------------------

fn scene_base(state: &mut AppState) -> crate::state::ZeroizingVaultState {
    state.set_theme_override(Some(crate::state::ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    crate::state::demo_vault_state("Personal Vault")
}

fn scene_dialog(state: &mut AppState, mode: FolderDialogMode, typed: &str) {
    let mut unlocked = scene_base(state);
    unlocked.folder_ui.dialog = Some(FolderDialog {
        mode,
        name_edit: TextEdit::new(typed.to_owned()),
        error: None,
    });
    state.session = crate::state::VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `folders-name-dialog`: New Folder dialog with a valid name typed.
pub fn scene_folders_name_dialog(state: &mut AppState) {
    scene_dialog(state, FolderDialogMode::Create, "Taxes 2026");
}

/// Scene `folders-name-dialog-duplicate`: New Folder dialog refusing an existing name inline.
pub fn scene_folders_name_dialog_duplicate(state: &mut AppState) {
    scene_dialog(state, FolderDialogMode::Create, "work");
}

/// Scene `folders-rename-dialog`: Rename dialog prefilled with the folder's current name.
pub fn scene_folders_rename_dialog(state: &mut AppState) {
    let mut unlocked = scene_base(state);
    if let Some(folder) = unlocked.folders.first() {
        unlocked.folder_ui.dialog = Some(FolderDialog {
            mode: FolderDialogMode::Rename(folder.id),
            name_edit: TextEdit::new(folder.name.clone()),
            error: None,
        });
    }
    state.session = crate::state::VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `folders-menu`: folder action menu open over the Folders section (navigation drawer
/// open on phone).
pub fn scene_folders_menu(state: &mut AppState) {
    let mut unlocked = scene_base(state);
    if let Some(folder) = unlocked.folders.first() {
        unlocked.folder_ui.menu = Some(FolderMenu {
            folder_id: folder.id,
            point: [96.0, 600.0],
        });
    }
    state.session = crate::state::VaultSession::Unlocked(Box::new(unlocked));
    state.responsive.nav_drawer.set_reduced_motion(true);
    state.responsive.open_nav_drawer();
}

/// Scene `folders-delete-confirm`: delete confirmation for a folder that holds items.
pub fn scene_folders_delete_confirm(state: &mut AppState) {
    let mut unlocked = scene_base(state);
    unlocked.folder_ui.confirm_delete = unlocked.folders.first().map(|f| f.id);
    state.session = crate::state::VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `folders-delete-confirm-empty`: delete confirmation for an empty folder.
pub fn scene_folders_delete_confirm_empty(state: &mut AppState) {
    let mut unlocked = scene_base(state);
    let Some(vault_id) = unlocked.folders.first().map(|f| f.vault_id) else {
        return;
    };
    let empty = arxiph_core::item::Folder {
        id: FolderId::new_v7(crate::state::SCENE_UNIX_MS, [0x35; 10]),
        vault_id,
        name: "Folder 35".to_owned(),
        created_at_ms: crate::state::SCENE_UNIX_MS,
        updated_at_ms: crate::state::SCENE_UNIX_MS,
    };
    unlocked.folder_ui.confirm_delete = Some(empty.id);
    unlocked.folders.push(empty);
    state.session = crate::state::VaultSession::Unlocked(Box::new(unlocked));
}
