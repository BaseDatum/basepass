// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault folder CRUD backed by the synced `folders` table.
//!
//! Every write is a plain SQL change on the Private Base-synced `folders` / `vault_items` tables,
//! so create, rename and delete replicate to the account's other devices; a delete is a real
//! `DELETE` (a replicated Private Base delete marker), never a local hide.

use std::fmt;

use arxiph_core::ids::FolderId;
use arxiph_core::item::Folder;
use privatebase::{QueryRowExt, params};

use crate::error::StoreError;
use crate::traits::VaultStore as _;
use crate::vault::{ArxiphVault, i64_to_u64, u64_to_i64};
use crate::watch::ItemChangeEvent;

/// Longest folder name accepted by [`validate_folder_name`], in characters.
pub const MAX_FOLDER_NAME_CHARS: usize = 64;

/// Why a proposed folder name was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderNameError {
    /// Empty after trimming.
    Empty,
    /// Longer than [`MAX_FOLDER_NAME_CHARS`].
    TooLong,
    /// Another folder already has this name (trimmed, case-insensitive); carries its name.
    Duplicate(String),
}

impl fmt::Display for FolderNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("Enter a folder name."),
            Self::TooLong => write!(
                f,
                "Folder names can be up to {MAX_FOLDER_NAME_CHARS} characters."
            ),
            Self::Duplicate(existing) => {
                write!(
                    f,
                    "A folder named \u{201c}{existing}\u{201d} already exists."
                )
            }
        }
    }
}

/// Check `name` for a new folder (`except = None`) or for renaming folder `except`, against the
/// vault's current `folders`. Names compare trimmed and case-insensitively. Returns the trimmed
/// name to store.
pub fn validate_folder_name(
    folders: &[Folder],
    name: &str,
    except: Option<FolderId>,
) -> Result<String, FolderNameError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(FolderNameError::Empty);
    }
    if trimmed.chars().count() > MAX_FOLDER_NAME_CHARS {
        return Err(FolderNameError::TooLong);
    }
    let key = trimmed.to_lowercase();
    if let Some(existing) = folders
        .iter()
        .find(|f| Some(f.id) != except && f.name.trim().to_lowercase() == key)
    {
        return Err(FolderNameError::Duplicate(existing.name.trim().to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Create a folder named `name`, refusing a name another folder already has.
pub(crate) fn create_folder(
    vault: &ArxiphVault,
    name: &str,
    now_ms: u64,
) -> Result<Folder, StoreError> {
    let existing = list_folders(vault)?;
    let name = validate_folder_name(&existing, name, None)
        .map_err(|e| StoreError::Validation(e.to_string()))?;
    let folder = Folder {
        id: FolderId::from_uuid(uuid::Uuid::now_v7()),
        vault_id: vault.vault_id(),
        name,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    upsert_folder(vault, &folder)?;
    Ok(folder)
}

/// Rename folder `id` (by id, never by name), refusing a name another folder already has.
pub(crate) fn rename_folder(
    vault: &ArxiphVault,
    id: FolderId,
    name: &str,
    now_ms: u64,
) -> Result<Folder, StoreError> {
    let existing = list_folders(vault)?;
    let Some(current) = existing.iter().find(|f| f.id == id).cloned() else {
        return Err(StoreError::NotFound {
            kind: "folder",
            id: id.to_string(),
        });
    };
    let name = validate_folder_name(&existing, name, Some(id))
        .map_err(|e| StoreError::Validation(e.to_string()))?;
    let folder = Folder {
        name,
        updated_at_ms: now_ms.max(current.updated_at_ms),
        ..current
    };
    upsert_folder(vault, &folder)?;
    Ok(folder)
}

/// List all active (non-trashed) folders ordered by `sort_order ASC, name ASC, id ASC`.
pub(crate) fn list_folders(vault: &ArxiphVault) -> Result<Vec<Folder>, StoreError> {
    vault.ensure_unlocked()?;
    let vault_id = vault.vault_id();
    let res = vault
        .privatebase()
        .query(
            "SELECT id, name, created_at_ms, updated_at_ms \
             FROM folders \
             WHERE trashed_at_ms = 0 AND created_at_ms > 0 \
             ORDER BY sort_order ASC, name ASC, id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        let id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("folders.id is not TEXT".to_owned()))?;
        let id = FolderId::parse_str(id_str)
            .map_err(|e| StoreError::Schema(format!("invalid folders.id '{id_str}': {e}")))?;
        let name = row.as_str(1).unwrap_or_default().to_owned();
        let created_at_ms = i64_to_u64(row.as_i64(2).unwrap_or(0), "folders.created_at_ms")?;
        let updated_at_ms = i64_to_u64(row.as_i64(3).unwrap_or(0), "folders.updated_at_ms")?;
        out.push(Folder {
            id,
            vault_id,
            name,
            created_at_ms,
            updated_at_ms,
        });
    }
    Ok(out)
}

/// Insert or update a folder definition in `folders`.
pub(crate) fn upsert_folder(vault: &ArxiphVault, folder: &Folder) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    if folder.name.trim().is_empty() {
        return Err(StoreError::Validation(
            "folder name must not be empty".to_owned(),
        ));
    }

    let id_str = folder.id.to_string();
    let created_i64 = u64_to_i64(folder.created_at_ms, "folders.created_at_ms")?;
    let updated_i64 = u64_to_i64(folder.updated_at_ms, "folders.updated_at_ms")?;

    let pb = vault.privatebase();
    let exists = pb
        .query("SELECT id FROM folders WHERE id = ?1", (&id_str,))
        .map_err(StoreError::from_privatebase)?;

    if exists.rows.is_empty() {
        pb.execute(
            "INSERT INTO folders (id, name, created_at_ms, updated_at_ms, trashed_at_ms) \
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![
                id_str.as_str(),
                folder.name.as_str(),
                created_i64,
                updated_i64
            ],
        )
        .map_err(StoreError::from_privatebase)?;
    } else {
        pb.execute(
            "UPDATE folders SET name = ?1, updated_at_ms = ?2, trashed_at_ms = 0 WHERE id = ?3",
            params![folder.name.as_str(), updated_i64, id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;
    }

    vault.notify_change(ItemChangeEvent::FoldersChanged);
    Ok(())
}

/// Delete a folder and unfile the items in it: the items themselves (including trashed ones) are
/// kept, only their `folder_id` is cleared. The folder row is removed with a real `DELETE`, which
/// Private Base replicates as a delete marker to every device.
pub(crate) fn delete_folder(
    vault: &ArxiphVault,
    id: FolderId,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let updated_i64 = u64_to_i64(now_ms, "vault_items.updated_at_ms")?;

    let pb = vault.privatebase();
    let exists = pb
        .query("SELECT id FROM folders WHERE id = ?1", (&id_str,))
        .map_err(StoreError::from_privatebase)?;
    if exists.rows.is_empty() {
        return Err(StoreError::NotFound {
            kind: "folder",
            id: id_str,
        });
    }

    pb.execute(
        "UPDATE vault_items SET folder_id = NULL, updated_at_ms = ?1 WHERE folder_id = ?2",
        (updated_i64, &id_str),
    )
    .map_err(StoreError::from_privatebase)?;
    pb.execute("DELETE FROM folders WHERE id = ?1", (&id_str,))
        .map_err(StoreError::from_privatebase)?;

    vault.mark_search_dirty();
    vault.notify_change(ItemChangeEvent::FoldersChanged);
    Ok(())
}
