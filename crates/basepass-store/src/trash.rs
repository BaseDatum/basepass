// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Soft-delete Trash lifecycle and 30-day automatic trash purge.

use serde::{Deserialize, Serialize};

use basepass_core::ids::ItemId;
use privatebase::{PurgeHistoryScope, QueryRowExt};

use crate::error::StoreError;
use crate::items;
use crate::vault::{BasePassVault, i64_to_u64, u64_to_i64};
use crate::watch::ItemChangeEvent;

/// Retention duration for trashed items and folders before permanent purge (`30 days`).
pub const TRASH_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Summary of permanently deleted records returned by [`crate::VaultStore::purge_expired_trash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashPurgeReport {
    /// Number of expired trashed items permanently removed.
    pub purged_items: usize,
    /// Number of expired trashed folders permanently removed.
    pub purged_folders: usize,
}

/// Move `id` to Trash by setting `trashed_at_ms = now_ms.max(1)`.
pub(crate) fn trash_item(vault: &BasePassVault, id: ItemId, now_ms: u64) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let trashed_i64 = u64_to_i64(now_ms.max(1), "vault_items.trashed_at_ms")?;
    let updated_i64 = u64_to_i64(now_ms, "vault_items.updated_at_ms")?;

    let affected = vault
        .privatebase()
        .execute(
            "UPDATE vault_items SET trashed_at_ms = ?1, updated_at_ms = ?2 WHERE id = ?3",
            (trashed_i64, updated_i64, &id_str),
        )
        .map_err(StoreError::from_privatebase)?;
    if affected == 0 {
        return Err(StoreError::NotFound {
            kind: "item",
            id: id_str,
        });
    }

    if let Some(meta) = items::load_item_metadata(vault, id)? {
        vault.update_search_entry(meta);
    } else {
        vault.mark_search_dirty();
    }
    vault.emit_items_changed();
    Ok(())
}

/// Restore `id` from Trash by resetting `trashed_at_ms = 0`.
pub(crate) fn restore_item(
    vault: &BasePassVault,
    id: ItemId,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let updated_i64 = u64_to_i64(now_ms, "vault_items.updated_at_ms")?;

    let affected = vault
        .privatebase()
        .execute(
            "UPDATE vault_items SET trashed_at_ms = 0, updated_at_ms = ?1 WHERE id = ?2",
            (updated_i64, &id_str),
        )
        .map_err(StoreError::from_privatebase)?;
    if affected == 0 {
        return Err(StoreError::NotFound {
            kind: "item",
            id: id_str,
        });
    }

    if let Some(meta) = items::load_item_metadata(vault, id)? {
        vault.update_search_entry(meta);
    } else {
        vault.mark_search_dirty();
    }
    vault.emit_items_changed();
    Ok(())
}

/// Permanently delete `id`, its child records (`item_custom_fields`, `item_uris`,
/// `item_passkeys`, `item_attachments`, `item_tags`), and its synced column history.
pub(crate) fn purge_item(vault: &BasePassVault, id: ItemId) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let pb = vault.privatebase();

    let affected = pb
        .execute("DELETE FROM vault_items WHERE id = ?1", (&id_str,))
        .map_err(StoreError::from_privatebase)?;
    if affected == 0 {
        return Err(StoreError::NotFound {
            kind: "item",
            id: id_str,
        });
    }

    purge_item_children_and_history(vault, &id_str)?;
    vault.remove_search_entry(id);
    vault.emit_items_changed();
    Ok(())
}

/// Permanently delete all items and folders with `trashed_at_ms > 0` whose age at `now_ms`
/// is at least [`TRASH_RETENTION_MS`] (30 days).
pub(crate) fn purge_expired_trash(
    vault: &BasePassVault,
    now_ms: u64,
) -> Result<TrashPurgeReport, StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();

    let trashed_items = pb
        .query(
            "SELECT id, trashed_at_ms FROM vault_items WHERE trashed_at_ms > 0",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut purged_items = 0usize;
    for row in &trashed_items.rows {
        let Some(id_str) = row.as_str(0) else {
            continue;
        };
        let trashed_at = i64_to_u64(row.as_i64(1).unwrap_or(0), "vault_items.trashed_at_ms")?;
        if trashed_at > 0 && now_ms.saturating_sub(trashed_at) >= TRASH_RETENTION_MS {
            pb.execute("DELETE FROM vault_items WHERE id = ?1", (id_str,))
                .map_err(StoreError::from_privatebase)?;
            purge_item_children_and_history(vault, id_str)?;
            if let Ok(item_id) = ItemId::parse_str(id_str) {
                vault.remove_search_entry(item_id);
            }
            purged_items += 1;
        }
    }

    let trashed_folders = pb
        .query(
            "SELECT id, trashed_at_ms FROM folders WHERE trashed_at_ms > 0",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut purged_folders = 0usize;
    for row in &trashed_folders.rows {
        let Some(id_str) = row.as_str(0) else {
            continue;
        };
        let trashed_at = i64_to_u64(row.as_i64(1).unwrap_or(0), "folders.trashed_at_ms")?;
        if trashed_at > 0 && now_ms.saturating_sub(trashed_at) >= TRASH_RETENTION_MS {
            pb.execute("DELETE FROM folders WHERE id = ?1", (id_str,))
                .map_err(StoreError::from_privatebase)?;
            purged_folders += 1;
        }
    }

    if purged_items > 0 {
        vault.emit_items_changed();
    }
    if purged_folders > 0 {
        vault.notify_change(ItemChangeEvent::FoldersChanged);
    }

    Ok(TrashPurgeReport {
        purged_items,
        purged_folders,
    })
}

fn purge_item_children_and_history(vault: &BasePassVault, item_id: &str) -> Result<(), StoreError> {
    let pb = vault.privatebase();

    // Purge custom field history before deleting custom field rows.
    let cf_rows = pb
        .query(
            "SELECT id FROM item_custom_fields WHERE item_id = ?1",
            (item_id,),
        )
        .map_err(StoreError::from_privatebase)?;
    for row in &cf_rows.rows {
        if let Some(cf_id) = row.as_str(0) {
            let _ = pb.purge_column_history(
                "item_custom_fields",
                (cf_id,),
                None,
                PurgeHistoryScope::AllForRow,
            );
        }
    }

    pb.execute(
        "DELETE FROM item_custom_fields WHERE item_id = ?1",
        (item_id,),
    )
    .map_err(StoreError::from_privatebase)?;
    pb.execute("DELETE FROM item_uris WHERE item_id = ?1", (item_id,))
        .map_err(StoreError::from_privatebase)?;
    pb.execute("DELETE FROM item_passkeys WHERE item_id = ?1", (item_id,))
        .map_err(StoreError::from_privatebase)?;
    pb.execute(
        "DELETE FROM item_attachments WHERE item_id = ?1",
        (item_id,),
    )
    .map_err(StoreError::from_privatebase)?;
    pb.execute("DELETE FROM item_tags WHERE item_id = ?1", (item_id,))
        .map_err(StoreError::from_privatebase)?;

    let _ = pb.purge_column_history(
        "vault_items",
        (item_id,),
        None,
        PurgeHistoryScope::AllForRow,
    );
    Ok(())
}
