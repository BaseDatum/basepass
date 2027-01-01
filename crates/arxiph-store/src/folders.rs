// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault folder CRUD backed by the synced `folders` table.

use arxiph_core::ids::FolderId;
use arxiph_core::item::Folder;
use privatebase::{QueryRowExt, params};

use crate::error::StoreError;
use crate::traits::VaultStore as _;
use crate::vault::{ArxiphVault, i64_to_u64, u64_to_i64};
use crate::watch::ItemChangeEvent;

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

/// Soft-delete a folder (`trashed_at_ms = now_ms`) and unassign any items referencing it.
pub(crate) fn delete_folder(
    vault: &ArxiphVault,
    id: FolderId,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let trashed_i64 = u64_to_i64(now_ms.max(1), "folders.trashed_at_ms")?;
    let updated_i64 = u64_to_i64(now_ms, "folders.updated_at_ms")?;

    let pb = vault.privatebase();
    let affected = pb
        .execute(
            "UPDATE folders SET trashed_at_ms = ?1, updated_at_ms = ?2 WHERE id = ?3",
            (trashed_i64, updated_i64, &id_str),
        )
        .map_err(StoreError::from_privatebase)?;
    if affected == 0 {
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

    vault.mark_search_dirty();
    vault.notify_change(ItemChangeEvent::FoldersChanged);
    Ok(())
}
