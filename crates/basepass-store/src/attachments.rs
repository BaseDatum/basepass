// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Encrypted file attachments backed by Private Base sealed blobs (`BlobStorageMode::Sealed`)
//! with defense-in-depth per-attachment `XChaCha20-Poly1305` AEAD sealing.

use std::io::Read as _;

use basepass_core::ids::{AttachmentId, ItemId};
use basepass_core::item::AttachmentMeta;
use basepass_crypto::secret::{ExposeSecret, SecretBytes};
use basepass_crypto::{attachment_key, open_attachment, seal_attachment, wrap_item_key_with};
use privatebase::{OpenBlobOptions, QueryRowExt, SecretValue, SyncEngineError, params};
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::items;
use crate::vault::{
    BasePassVault, decode_sealed_payload, encode_sealed_payload, encode_wrapped_item_key,
    new_uuid_v7, u64_to_i64,
};

/// Encrypt `data` under a per-attachment key derived from the owning item's `ItemKey`, store
/// the ciphertext in Private Base's sealed blob store (`put_blob`), and record the
/// `item_attachments` row.
pub(crate) fn put_attachment(
    vault: &BasePassVault,
    item_id: ItemId,
    file_name: &str,
    mime_type: Option<&str>,
    data: &SecretBytes,
    now_ms: u64,
) -> Result<AttachmentMeta, StoreError> {
    vault.ensure_unlocked()?;
    if file_name.trim().is_empty() {
        return Err(StoreError::Validation(
            "attachment file_name must not be empty".to_owned(),
        ));
    }

    let (vault_id, vault_item_key, key_ver) = vault.require_vault_meta()?;
    let item_key = vault.unwrap_stored_item_key(vault_id, &vault_item_key, item_id)?;

    let attachment_id = AttachmentId::from_uuid(new_uuid_v7(now_ms)?);
    let att_id_str = attachment_id.to_string();
    let item_id_str = item_id.to_string();
    let plaintext = data.expose_secret();
    let size_bytes = u64::try_from(plaintext.len())
        .map_err(|_| StoreError::Validation("attachment size exceeds u64".to_owned()))?;
    let size_i64 = u64_to_i64(size_bytes, "item_attachments.size_bytes")?;
    let created_i64 = u64_to_i64(now_ms, "item_attachments.created_at_ms")?;

    // Defense-in-depth: seal attachment plaintext under per-attachment derived key + AAD.
    let sealed = seal_attachment(
        &item_key,
        vault_id.as_uuid(),
        item_id.as_uuid(),
        attachment_id.as_uuid(),
        plaintext,
    )?;
    let encoded_sealed = encode_sealed_payload(&sealed);

    // Store ciphertext in Private Base's chunked sealed blob store.
    let pb = vault.privatebase();
    let blob_ref = pb
        .put_blob(encoded_sealed.as_slice())
        .map_err(StoreError::from_privatebase)?;
    let key_ref = privatebase::blob_id_hex(&blob_ref.blob_id);

    // Wrap the derived per-attachment key under VaultItemKey into wrapped_file_key secret column.
    let file_key = attachment_key(&item_key, attachment_id.as_uuid());
    let wrapped_file_key = wrap_item_key_with(
        &vault_item_key,
        vault_id.as_uuid(),
        attachment_id.as_uuid(),
        key_ver,
        &file_key,
    )?;

    pb.execute(
        "INSERT INTO item_attachments ( \
            id, item_id, file_name, media_type, size_bytes, blob_ref, created_at_ms \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            att_id_str.as_str(),
            item_id_str.as_str(),
            file_name,
            mime_type,
            size_i64,
            &blob_ref,
            created_i64,
        ],
    )
    .map_err(StoreError::from_privatebase)?;

    pb.set_secret(
        "item_attachments",
        (&att_id_str,),
        "wrapped_file_key",
        SecretValue::blob(encode_wrapped_item_key(&wrapped_file_key)),
    )
    .map_err(StoreError::from_privatebase)?;

    if let Some(meta) = items::load_item_metadata(vault, item_id)? {
        vault.update_search_entry(meta);
    } else {
        vault.mark_search_dirty();
    }
    vault.emit_items_changed();

    Ok(AttachmentMeta {
        id: attachment_id,
        file_name: file_name.to_owned(),
        mime_type: mime_type.map(str::to_owned),
        size_bytes,
        key_ref,
    })
}

/// Read and decrypt a file attachment back into zeroizing [`SecretBytes`].
pub(crate) fn read_attachment(
    vault: &BasePassVault,
    item_id: ItemId,
    attachment_id: AttachmentId,
) -> Result<SecretBytes, StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();
    let att_id_str = attachment_id.to_string();
    let item_id_str = item_id.to_string();

    let res = pb
        .query(
            "SELECT blob_ref FROM item_attachments WHERE id = ?1 AND item_id = ?2",
            (&att_id_str, &item_id_str),
        )
        .map_err(StoreError::from_privatebase)?;
    let Some(row) = res.rows.first() else {
        return Err(StoreError::NotFound {
            kind: "attachment",
            id: att_id_str,
        });
    };

    let blob_ref = row
        .get(0)
        .and_then(privatebase::blob_ref_from_sql_value)
        .ok_or_else(|| {
            StoreError::Blob(format!(
                "attachment {att_id_str} does not contain a valid BlobRef"
            ))
        })?;

    let (vault_id, vault_item_key, _) = vault.require_vault_meta()?;
    let item_key = vault.unwrap_stored_item_key(vault_id, &vault_item_key, item_id)?;

    let mut reader = pb
        .open_blob(&blob_ref, OpenBlobOptions::fail_fast())
        .map_err(StoreError::from_privatebase)?;
    let mut sealed_bytes = Zeroizing::new(Vec::new());
    if let Err(io_err) = reader.read_to_end(&mut sealed_bytes) {
        if let Some(pb_err) = io_err
            .get_ref()
            .and_then(|e| e.downcast_ref::<SyncEngineError>())
            && matches!(pb_err, SyncEngineError::DatabaseLocked(_))
        {
            return Err(StoreError::Locked);
        }
        return Err(StoreError::Io(io_err));
    }

    let sealed = decode_sealed_payload(sealed_bytes.as_slice())?;
    let plaintext = open_attachment(
        &item_key,
        vault_id.as_uuid(),
        item_id.as_uuid(),
        attachment_id.as_uuid(),
        &sealed,
    )?;
    Ok(plaintext)
}

/// Delete an attachment row from `item_attachments`.
pub(crate) fn delete_attachment(
    vault: &BasePassVault,
    item_id: ItemId,
    attachment_id: AttachmentId,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let att_id_str = attachment_id.to_string();
    let item_id_str = item_id.to_string();

    let affected = vault
        .privatebase()
        .execute(
            "DELETE FROM item_attachments WHERE id = ?1 AND item_id = ?2",
            (&att_id_str, &item_id_str),
        )
        .map_err(StoreError::from_privatebase)?;
    if affected == 0 {
        return Err(StoreError::NotFound {
            kind: "attachment",
            id: att_id_str,
        });
    }

    if let Some(meta) = items::load_item_metadata(vault, item_id)? {
        vault.update_search_entry(meta);
    } else {
        vault.mark_search_dirty();
    }
    vault.emit_items_changed();
    Ok(())
}
