// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault tag definitions (`tags`) and item-tag assignments (`item_tags`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use arxiph_core::ids::ItemId;
use privatebase::{QueryRowExt, params};

use crate::error::StoreError;
use crate::items;
use crate::vault::{ArxiphVault, i64_to_u64, u64_to_i64};
use crate::watch::ItemChangeEvent;

/// Synced tag definition stored in the `tags` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagRecord {
    /// Stable UUIDv7 tag identifier.
    pub id: Uuid,
    /// Human-readable tag label.
    pub name: String,
    /// Optional color hint (token name or semantic label).
    pub color: Option<String>,
    /// Creation timestamp (Unix milliseconds).
    pub created_at_ms: u64,
}

/// List all tag records ordered alphabetically by name.
pub(crate) fn list_tags(vault: &ArxiphVault) -> Result<Vec<TagRecord>, StoreError> {
    vault.ensure_unlocked()?;
    let res = vault
        .privatebase()
        .query(
            "SELECT id, name, color, created_at_ms FROM tags WHERE name != '' ORDER BY name ASC, id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        let id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("tags.id is not TEXT".to_owned()))?;
        let id = Uuid::parse_str(id_str)
            .map_err(|e| StoreError::Schema(format!("invalid tags.id '{id_str}': {e}")))?;
        let name = row.as_str(1).unwrap_or_default().to_owned();
        let color = row.as_str(2).map(str::to_owned);
        let created_at_ms = i64_to_u64(row.as_i64(3).unwrap_or(0), "tags.created_at_ms")?;
        out.push(TagRecord {
            id,
            name,
            color,
            created_at_ms,
        });
    }
    Ok(out)
}

/// Create or update a [`TagRecord`] in `tags`.
pub(crate) fn upsert_tag(vault: &ArxiphVault, tag: &TagRecord) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    if tag.name.trim().is_empty() {
        return Err(StoreError::Validation(
            "tag name must not be empty".to_owned(),
        ));
    }

    let id_str = tag.id.to_string();
    let created_i64 = u64_to_i64(tag.created_at_ms, "tags.created_at_ms")?;
    let pb = vault.privatebase();

    let exists = pb
        .query("SELECT id FROM tags WHERE id = ?1", (&id_str,))
        .map_err(StoreError::from_privatebase)?;

    if exists.rows.is_empty() {
        pb.execute(
            "INSERT INTO tags (id, name, color, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![
                id_str.as_str(),
                tag.name.as_str(),
                tag.color.as_deref(),
                created_i64,
            ],
        )
        .map_err(StoreError::from_privatebase)?;
    } else {
        pb.execute(
            "UPDATE tags SET name = ?1, color = ?2 WHERE id = ?3",
            params![tag.name.as_str(), tag.color.as_deref(), id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;
    }

    vault.mark_search_dirty();
    vault.notify_change(ItemChangeEvent::TagsChanged);
    Ok(())
}

/// Replace all tag assignments for `item_id` in `item_tags`.
pub(crate) fn set_item_tags(
    vault: &ArxiphVault,
    item_id: ItemId,
    tag_ids: &[Uuid],
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();
    let item_id_str = item_id.to_string();

    let item_exists = pb
        .query("SELECT id FROM vault_items WHERE id = ?1", (&item_id_str,))
        .map_err(StoreError::from_privatebase)?;
    if item_exists.rows.is_empty() {
        return Err(StoreError::NotFound {
            kind: "item",
            id: item_id_str,
        });
    }

    let current_rows = pb
        .query(
            "SELECT tag_id FROM item_tags WHERE item_id = ?1",
            (&item_id_str,),
        )
        .map_err(StoreError::from_privatebase)?;
    let mut current: BTreeSet<String> = BTreeSet::new();
    for row in &current_rows.rows {
        if let Some(tid) = row.as_str(0) {
            current.insert(tid.to_owned());
        }
    }

    let desired: BTreeSet<String> = tag_ids.iter().map(ToString::to_string).collect();

    for removed in current.difference(&desired) {
        pb.execute(
            "DELETE FROM item_tags WHERE item_id = ?1 AND tag_id = ?2",
            (&item_id_str, removed.as_str()),
        )
        .map_err(StoreError::from_privatebase)?;
    }

    for added in desired.difference(&current) {
        pb.execute(
            "INSERT INTO item_tags (item_id, tag_id) VALUES (?1, ?2)",
            (&item_id_str, added.as_str()),
        )
        .map_err(StoreError::from_privatebase)?;
    }

    if let Some(updated_meta) = items::load_item_metadata(vault, item_id)? {
        vault.update_search_entry(updated_meta);
    } else {
        vault.mark_search_dirty();
    }
    vault.notify_change(ItemChangeEvent::TagsChanged);
    Ok(())
}

impl ArxiphVault {
    /// Delete a tag and all of its item-tag associations in an atomic transaction (`Seam W10-S2` / `G13`).
    pub fn delete_tag(&self, tag_id: Uuid) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let id_str = tag_id.to_string();
        let pb = self.privatebase();

        let deleted = pb
            .transaction(|tx| {
                let exists = tx.query("SELECT id FROM tags WHERE id = ?1", (&id_str,))?;
                if exists.rows.is_empty() {
                    return Ok(false);
                }
                tx.execute("DELETE FROM item_tags WHERE tag_id = ?1", (&id_str,))?;
                tx.execute("DELETE FROM tags WHERE id = ?1", (&id_str,))?;
                Ok(true)
            })
            .map_err(StoreError::from_privatebase)?;

        if !deleted {
            return Err(StoreError::NotFound {
                kind: "tag",
                id: id_str,
            });
        }

        self.mark_search_dirty();
        self.notify_change(ItemChangeEvent::TagsChanged);
        Ok(())
    }
}
