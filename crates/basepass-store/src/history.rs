// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Per-column password history backed by Private Base `privatebase_col_history`.
//!
//! Captures both local password rotations and CRDT concurrent merge losers (`MergeLoser`)
//! automatically across devices.

use basepass_core::ids::ItemId;
use basepass_core::item::ItemContent;
use basepass_crypto::secret::SecretString;
use privatebase::{ColumnHistoryValue, SqlValue};

use crate::error::StoreError;
use crate::items;
use crate::vault::BasePassVault;

/// Snapshot of one historical password entry stored in `privatebase_col_history`.
///
/// [`Self::password`] uses `basepass_crypto::SecretString`, so `Debug` output is redacted
/// and memory is zeroized on drop.
#[derive(Debug, Clone)]
pub struct PasswordHistorySnapshot {
    /// Deterministic 32-character lowercase hex history entry ID.
    pub entry_id: String,
    /// HLC physical timestamp (Unix milliseconds) when this password version was authored.
    pub hlc_physical_ms: u64,
    /// Hex-encoded device ID that authored this password version.
    pub author_device_id: String,
    /// Historical password value (redacted in `Debug`, zeroized on drop).
    pub password: SecretString,
}

/// List historical password entries for `item_id` from `privatebase_col_history`, newest
/// first, skipping empty default placeholders.
pub(crate) fn list_password_history(
    vault: &BasePassVault,
    item_id: ItemId,
    limit: Option<u32>,
) -> Result<Vec<PasswordHistorySnapshot>, StoreError> {
    vault.ensure_unlocked()?;
    let id_str = item_id.to_string();
    let pb = vault.privatebase();

    let exists = pb
        .query("SELECT id FROM vault_items WHERE id = ?1", (&id_str,))
        .map_err(StoreError::from_privatebase)?;
    if exists.rows.is_empty() {
        return Err(StoreError::NotFound {
            kind: "item",
            id: id_str,
        });
    }

    if limit == Some(0) {
        return Ok(Vec::new());
    }

    // Fetch without SQL LIMIT first so filtering out empty initial defaults does not
    // under-fill the caller's requested limit.
    let entries = pb
        .list_column_history("vault_items", (&id_str,), "password_secret", None)
        .map_err(StoreError::from_privatebase)?;

    let mut snapshots = Vec::with_capacity(entries.len());
    for entry in entries {
        let maybe_password = match entry.value {
            ColumnHistoryValue::Secret(handle) => {
                let text = handle.reveal_text().map_err(StoreError::from_privatebase)?;
                let secret = if text.is_empty() {
                    None
                } else {
                    Some(SecretString::from(text.as_str().to_owned()))
                };
                drop(text);
                handle.close();
                secret
            }
            ColumnHistoryValue::Plain(SqlValue::Text(s)) if !s.is_empty() => {
                Some(SecretString::from(s))
            }
            ColumnHistoryValue::Plain(_) => None,
        };

        if let Some(password) = maybe_password {
            snapshots.push(PasswordHistorySnapshot {
                entry_id: entry.entry_id,
                hlc_physical_ms: entry.hlc_physical_ms,
                author_device_id: entry.author_device_id.to_string(),
                password,
            });
            if let Some(max) = limit
                && snapshots.len() >= usize::try_from(max).unwrap_or(usize::MAX)
            {
                break;
            }
        }
    }

    Ok(snapshots)
}

/// Restore historical password `entry_id` back into `item_id` via Private Base
/// `restore_column_history`, and re-seal `vault_items.payload_secret` so both the secret
/// column and AEAD item payload stay consistent.
pub(crate) fn restore_password_history(
    vault: &BasePassVault,
    item_id: ItemId,
    entry_id: &str,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = item_id.to_string();
    let pb = vault.privatebase();

    let mut item = items::get_item(vault, item_id)?;

    pb.restore_column_history("vault_items", (&id_str,), "password_secret", entry_id)
        .map_err(StoreError::from_privatebase)?;

    let restored_handle = pb
        .get_secret("vault_items", (&id_str,), "password_secret")
        .map_err(StoreError::from_privatebase)?
        .ok_or_else(|| StoreError::NotFound {
            kind: "password_history",
            id: entry_id.to_owned(),
        })?;
    let revealed = restored_handle
        .reveal_text()
        .map_err(StoreError::from_privatebase)?;
    let restored_password = SecretString::from(revealed.as_str().to_owned());
    drop(revealed);
    restored_handle.close();

    if let ItemContent::Login(ref mut login) = item.payload.content {
        login.password = Some(restored_password);
    }

    items::reseal_item_payload_after_password_restore(vault, &mut item, now_ms)
}
