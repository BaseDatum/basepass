// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Encrypted file attachments backed by Private Base sealed blobs (`BlobStorageMode::Sealed`)
//! with defense-in-depth per-attachment `XChaCha20-Poly1305` AEAD sealing.

use std::io::Read as _;
use std::sync::{Arc, Weak};
use std::time::Duration;

use arxiph_core::ids::{AttachmentId, ItemId};
use arxiph_core::item::AttachmentMeta;
use arxiph_crypto::secret::{ExposeSecret, SecretBytes};
use arxiph_crypto::{
    ItemKey, open_attachment_with_key, seal_attachment_with_key, wrap_item_key_with,
};
use privatebase::{
    BlobEvent, BlobRef, BlobStatus, BlobSubscription, DatabaseBlobStatus, OpenBlobOptions,
    PrivateBase, QueryRowExt, SyncEngineError, params,
};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::items;
use crate::vault::{
    ArxiphVault, decode_sealed_payload, encode_sealed_payload, encode_wrapped_item_key,
    new_uuid_v7, u64_to_i64,
};
use crate::watch::ItemChangeEvent;

/// Polling timeout used by the background blob-event bridge thread so it exits promptly when the
/// vault locks or drops without leaking threads or holding strong [`PrivateBase`] references.
const BLOB_BRIDGE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Encrypt `data` under a per-attachment key derived from the owning item's `ItemKey`, store
/// the ciphertext in Private Base's sealed blob store (`put_blob`), and record the
/// `item_attachments` row.
pub(crate) fn put_attachment(
    vault: &ArxiphVault,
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
    let _existing_item_key = vault.unwrap_stored_item_key(vault_id, &vault_item_key, item_id)?;

    let attachment_id = AttachmentId::from_uuid(new_uuid_v7(now_ms)?);
    let att_id_str = attachment_id.to_string();
    let item_id_str = item_id.to_string();
    let plaintext = data.expose_secret();
    let size_bytes = u64::try_from(plaintext.len())
        .map_err(|_| StoreError::Validation("attachment size exceeds u64".to_owned()))?;
    let size_i64 = u64_to_i64(size_bytes, "item_attachments.size_bytes")?;
    let created_i64 = u64_to_i64(now_ms, "item_attachments.created_at_ms")?;

    // Defense-in-depth: seal attachment plaintext under a fresh independent per-attachment
    // random 256-bit key (never derived from the parent ItemKey, so ItemKey compromise or
    // rotation never compromises or breaks attachments).
    let file_key = ItemKey::try_generate()?;
    let sealed = seal_attachment_with_key(
        &file_key,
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

    // Wrap the independent per-attachment key under VaultItemKey into wrapped_file_key.
    let wrapped_file_key = wrap_item_key_with(
        &vault_item_key,
        vault_id.as_uuid(),
        attachment_id.as_uuid(),
        key_ver,
        &file_key,
    )?;
    drop(file_key);
    let encoded_wrapped_file_key = encode_wrapped_item_key(&wrapped_file_key);

    pb.execute(
        "INSERT INTO item_attachments ( \
            id, item_id, file_name, media_type, size_bytes, blob_ref, wrapped_file_key, created_at_ms \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            att_id_str.as_str(),
            item_id_str.as_str(),
            file_name,
            mime_type,
            size_i64,
            &blob_ref,
            encoded_wrapped_file_key.as_slice(),
            created_i64,
        ],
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
    vault: &ArxiphVault,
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
    let file_key = vault.unwrap_stored_attachment_key(vault_id, &vault_item_key, attachment_id)?;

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
    let plaintext = open_attachment_with_key(
        &file_key,
        vault_id.as_uuid(),
        item_id.as_uuid(),
        attachment_id.as_uuid(),
        &sealed,
    )?;
    Ok(plaintext)
}

/// Delete an attachment row from `item_attachments`.
pub(crate) fn delete_attachment(
    vault: &ArxiphVault,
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

impl ArxiphVault {
    /// Return the local Private Base [`BlobStatus`] for an attachment identified by its `key_ref`
    /// (`AttachmentMeta::key_ref`, hex blob ID or `att:<uuid>`).
    pub fn attachment_blob_status(&self, key_ref: &str) -> Result<BlobStatus, StoreError> {
        self.ensure_unlocked()?;
        let blob_ref = resolve_attachment_blob_ref(self, key_ref)?;
        self.privatebase()
            .blob_status(&blob_ref)
            .map_err(StoreError::from_privatebase)
    }

    /// Return the per-database [`DatabaseBlobStatus`] transfer summary (outstanding blobs/bytes,
    /// failures, transfer rate, and ETA).
    pub fn database_blob_status(&self) -> Result<DatabaseBlobStatus, StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .database_blob_status()
            .map_err(StoreError::from_privatebase)
    }

    /// Pin (`pinned = true`) or unpin (`pinned = false`) an attachment blob locally so garbage
    /// collection preserves it offline (`Keep Offline`).
    pub fn set_attachment_pinned(&self, key_ref: &str, pinned: bool) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let blob_ref = resolve_attachment_blob_ref(self, key_ref)?;
        let res = if pinned {
            self.privatebase().pin_blob(&blob_ref)
        } else {
            self.privatebase().unpin_blob(&blob_ref)
        };
        res.map_err(StoreError::from_privatebase)
    }

    /// Return `true` when the attachment blob identified by `key_ref` is pinned locally.
    pub fn is_attachment_pinned(&self, key_ref: &str) -> Result<bool, StoreError> {
        self.ensure_unlocked()?;
        let blob_ref = resolve_attachment_blob_ref(self, key_ref)?;
        self.privatebase()
            .is_blob_pinned(&blob_ref)
            .map_err(StoreError::from_privatebase)
    }

    /// Subscribe to Private Base blob events and spawn a lightweight forwarder that republishes
    /// every [`BlobEvent::Arrived`] onto [`ArxiphVault::subscribe_changes`] as
    /// [`ItemChangeEvent::BlobArrived`].
    ///
    /// The returned [`BlobSubscription`] is caller-owned; the background forwarder holds only a
    /// [`Weak<PrivateBase>`] and exits automatically when the vault is locked or dropped.
    pub fn start_blob_event_bridge(&self) -> Result<BlobSubscription, StoreError> {
        self.ensure_unlocked()?;
        let pb = self.privatebase();
        let caller_sub = pb.subscribe_blobs().map_err(StoreError::from_privatebase)?;
        let active_flag = Arc::clone(self.blob_bridge_active());
        if active_flag
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            match pb.subscribe_blobs() {
                Ok(bridge_sub) => {
                    if let Err(err) = spawn_blob_event_bridge(
                        Arc::downgrade(pb),
                        bridge_sub,
                        self.changes_sender(),
                        Arc::clone(&active_flag),
                    ) {
                        active_flag.store(false, std::sync::atomic::Ordering::Release);
                        return Err(err);
                    }
                }
                Err(err) => {
                    active_flag.store(false, std::sync::atomic::Ordering::Release);
                    return Err(StoreError::from_privatebase(err));
                }
            }
        }
        Ok(caller_sub)
    }
}

fn resolve_attachment_blob_ref(vault: &ArxiphVault, key_ref: &str) -> Result<BlobRef, StoreError> {
    let trimmed = key_ref.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Validation(
            "attachment key_ref must not be empty".to_owned(),
        ));
    }

    let pb = vault.privatebase();
    if let Some(att_id) = trimmed.strip_prefix("att:") {
        let res = pb
            .query(
                "SELECT blob_ref FROM item_attachments WHERE id = ?1 LIMIT 1",
                (att_id,),
            )
            .map_err(StoreError::from_privatebase)?;
        if let Some(blob_ref) = res
            .rows
            .first()
            .and_then(|row| row.get(0))
            .and_then(privatebase::blob_ref_from_sql_value)
        {
            return Ok(blob_ref);
        }
        return Err(StoreError::NotFound {
            kind: "attachment_blob",
            id: trimmed.to_owned(),
        });
    }

    let res = pb
        .query("SELECT id, blob_ref FROM item_attachments", ())
        .map_err(StoreError::from_privatebase)?;
    for row in &res.rows {
        let Some(blob_ref) = row.get(1).and_then(privatebase::blob_ref_from_sql_value) else {
            continue;
        };
        let matches_hex = privatebase::blob_id_hex(&blob_ref.blob_id).eq_ignore_ascii_case(trimmed);
        let matches_id = row
            .as_str(0)
            .is_some_and(|id| id.eq_ignore_ascii_case(trimmed));
        if matches_hex || matches_id {
            return Ok(blob_ref);
        }
    }

    Err(StoreError::NotFound {
        kind: "attachment_blob",
        id: trimmed.to_owned(),
    })
}

struct BlobBridgeGuard(Arc<std::sync::atomic::AtomicBool>);

impl Drop for BlobBridgeGuard {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

fn spawn_blob_event_bridge(
    weak_pb: Weak<PrivateBase>,
    sub: BlobSubscription,
    changes_tx: broadcast::Sender<ItemChangeEvent>,
    active_flag: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), StoreError> {
    std::thread::Builder::new()
        .name("arxiph-blob-bridge".to_owned())
        .spawn(move || {
            let _guard = BlobBridgeGuard(active_flag);
            loop {
                match sub.next_timeout(BLOB_BRIDGE_POLL_INTERVAL) {
                    Some(BlobEvent::Arrived { blob_id }) => {
                        let _ = changes_tx.send(ItemChangeEvent::BlobArrived {
                            blob_id: privatebase::blob_id_hex(&blob_id),
                        });
                    }
                    Some(BlobEvent::Failed { .. } | BlobEvent::GarbageCollected { .. }) => {}
                    None => {
                        let alive_and_unlocked =
                            weak_pb.upgrade().is_some_and(|pb| !pb.is_locked());
                        if !alive_and_unlocked {
                            break;
                        }
                    }
                }
            }
        })
        .map(|_| ())
        .map_err(StoreError::Io)
}
