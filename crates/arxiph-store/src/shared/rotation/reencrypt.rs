// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pre-transaction item and attachment re-encryption helpers for post-eviction shared-vault
//! key rotation (A4).

use std::io::Read as _;

use arxiph_core::ItemType;
use arxiph_core::ids::{AttachmentId, ItemId, VaultId};
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_crypto::{
    ItemKey, VaultItemKey, open_attachment_with_key, open_item, seal_attachment_with_key,
    seal_item, wrap_item_key_with,
};
use privatebase::{BlobRef, OpenBlobOptions, QueryRowExt as _, SyncEngineError};
use zeroize::Zeroizing;

use crate::util::{i64_to_u64, u64_to_i64};
use crate::vault::{decode_sealed_payload, encode_sealed_payload, encode_wrapped_item_key};
use crate::{ArxiphVault, StoreError};

pub(super) struct RotatedItem {
    pub(super) id_str: String,
    pub(super) new_rev_i64: i64,
    pub(super) new_wrapped_blob: Vec<u8>,
    pub(super) new_payload_blob: Zeroizing<Vec<u8>>,
}

pub(super) struct RotatedAttachment {
    pub(super) id_str: String,
    pub(super) new_blob_ref: BlobRef,
    pub(super) new_wrapped_file_key: Vec<u8>,
}

/// Decrypt every item under its old `ItemKey`, generate a fresh random 256-bit `ItemKey`,
/// re-encrypt `payload_secret` at `rev + 1`, and wrap the new `ItemKey` under `new_vik`.
pub(super) fn prepare_rotated_items(
    vault: &ArxiphVault,
    vault_id: VaultId,
    old_vik: &VaultItemKey,
    new_vik: &VaultItemKey,
    new_key_ver: u32,
) -> Result<Vec<RotatedItem>, StoreError> {
    let pb = vault.privatebase();
    let item_rows = pb
        .query(
            "SELECT id, item_type, rev FROM vault_items ORDER BY id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut rotated_items = Vec::with_capacity(item_rows.rows.len());
    for row in &item_rows.rows {
        let id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("vault_items.id is not TEXT".to_owned()))?
            .to_owned();
        let item_type_raw = row.as_i64(1).unwrap_or(1);
        let item_type_u8 = u8::try_from(item_type_raw)
            .map_err(|_| StoreError::Schema(format!("invalid item_type {item_type_raw}")))?;
        let item_type = ItemType::try_from(item_type_u8)?;
        let old_rev = i64_to_u64(row.as_i64(2).unwrap_or(1), "vault_items.rev")?;
        let new_rev = old_rev
            .checked_add(1)
            .ok_or_else(|| StoreError::Validation("vault_items.rev overflow".to_owned()))?;
        let new_rev_i64 = u64_to_i64(new_rev, "vault_items.rev")?;
        let item_id = ItemId::parse_str(&id_str)
            .map_err(|e| StoreError::Schema(format!("invalid vault_items.id '{id_str}': {e}")))?;

        let old_item_key = vault.unwrap_stored_item_key(vault_id, old_vik, item_id)?;
        let payload_handle = pb
            .get_secret("vault_items", (&id_str,), "payload_secret")
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(|| {
                StoreError::Schema(format!("item {id_str} is missing payload_secret"))
            })?;
        let old_payload_bytes = payload_handle
            .reveal_bytes()
            .map_err(StoreError::from_privatebase)?;
        if old_payload_bytes.as_slice().is_empty() {
            drop(old_payload_bytes);
            payload_handle.close();
            return Err(StoreError::NotYetSynced(format!("item {id_str} payload")));
        }
        let old_sealed = decode_sealed_payload(old_payload_bytes.as_slice())?;
        drop(old_payload_bytes);
        payload_handle.close();

        let plaintext = open_item(
            &old_item_key,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            item_type,
            old_rev,
            &old_sealed,
        )?;
        drop(old_item_key);

        let new_item_key = ItemKey::try_generate()?;
        let new_wrapped = wrap_item_key_with(
            new_vik,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            new_key_ver,
            &new_item_key,
        )?;
        let new_sealed = seal_item(
            &new_item_key,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            item_type,
            new_rev,
            plaintext.expose_secret(),
        )?;
        drop(plaintext);
        drop(new_item_key);

        rotated_items.push(RotatedItem {
            id_str,
            new_rev_i64,
            new_wrapped_blob: encode_wrapped_item_key(&new_wrapped),
            new_payload_blob: encode_sealed_payload(&new_sealed),
        });
    }
    Ok(rotated_items)
}

/// Decrypt every attachment blob under its old independent file key, generate a fresh random
/// 256-bit file key, re-encrypt into a new sealed blob, and wrap the new key under `new_vik`.
pub(super) fn prepare_rotated_attachments(
    vault: &ArxiphVault,
    vault_id: VaultId,
    old_vik: &VaultItemKey,
    new_vik: &VaultItemKey,
    new_key_ver: u32,
) -> Result<Vec<RotatedAttachment>, StoreError> {
    let pb = vault.privatebase();
    let att_rows = pb
        .query(
            "SELECT id, item_id, blob_ref FROM item_attachments ORDER BY id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut rotated_attachments = Vec::with_capacity(att_rows.rows.len());
    for row in &att_rows.rows {
        let att_id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("item_attachments.id is not TEXT".to_owned()))?
            .to_owned();
        let item_id_str = row
            .as_str(1)
            .ok_or_else(|| StoreError::Schema("item_attachments.item_id is not TEXT".to_owned()))?;
        let old_blob_ref = row
            .get(2)
            .and_then(privatebase::blob_ref_from_sql_value)
            .ok_or_else(|| {
                StoreError::Blob(format!(
                    "attachment {att_id_str} does not contain a valid BlobRef"
                ))
            })?;
        let att_id = AttachmentId::parse_str(&att_id_str).map_err(|e| {
            StoreError::Schema(format!("invalid item_attachments.id '{att_id_str}': {e}"))
        })?;
        let item_id = ItemId::parse_str(item_id_str).map_err(|e| {
            StoreError::Schema(format!(
                "invalid item_attachments.item_id '{item_id_str}': {e}"
            ))
        })?;

        let old_file_key = vault.unwrap_stored_attachment_key(vault_id, old_vik, att_id)?;
        let mut reader = pb
            .open_blob(&old_blob_ref, OpenBlobOptions::fail_fast())
            .map_err(StoreError::from_privatebase)?;
        let mut old_sealed_bytes = Zeroizing::new(Vec::new());
        if let Err(io_err) = reader.read_to_end(&mut old_sealed_bytes) {
            if let Some(pb_err) = io_err
                .get_ref()
                .and_then(|e| e.downcast_ref::<SyncEngineError>())
                && matches!(pb_err, SyncEngineError::DatabaseLocked(_))
            {
                return Err(StoreError::Locked);
            }
            return Err(StoreError::Io(io_err));
        }
        let old_sealed = decode_sealed_payload(old_sealed_bytes.as_slice())?;
        drop(old_sealed_bytes);

        let att_plaintext = open_attachment_with_key(
            &old_file_key,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            att_id.as_uuid(),
            &old_sealed,
        )?;
        drop(old_file_key);

        let new_file_key = ItemKey::try_generate()?;
        let new_sealed = seal_attachment_with_key(
            &new_file_key,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            att_id.as_uuid(),
            att_plaintext.expose_secret(),
        )?;
        drop(att_plaintext);
        let new_encoded = encode_sealed_payload(&new_sealed);
        let new_blob_ref = pb
            .put_blob(new_encoded.as_slice())
            .map_err(StoreError::from_privatebase)?;
        let new_wrapped_file_key = wrap_item_key_with(
            new_vik,
            vault_id.as_uuid(),
            att_id.as_uuid(),
            new_key_ver,
            &new_file_key,
        )?;
        drop(new_file_key);

        rotated_attachments.push(RotatedAttachment {
            id_str: att_id_str,
            new_blob_ref,
            new_wrapped_file_key: encode_wrapped_item_key(&new_wrapped_file_key),
        });
    }
    Ok(rotated_attachments)
}
