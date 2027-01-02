// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault item CRUD, hybrid AEAD + secret-column persistence, URI matching, custom field
//! projection, and stored WebAuthn passkey management.

use std::collections::{BTreeMap, BTreeSet};

use arxiph_core::ItemType;
use arxiph_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
use arxiph_core::item::{
    AttachmentMeta, CustomField, CustomFieldValue, ItemContent, ItemMetadata, ItemPayload,
    LinkedFieldTarget, LoginUri, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, PasskeyError, PrfSeeds, StoredPasskey};
use arxiph_core::uri::{MatchMode, extract_primary_domain};
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_bytes};
use arxiph_crypto::{ItemKey, open_item, seal_item, wrap_item_key_with};
use privatebase::{QueryRow, QueryRowExt, SecretValue, SqlValue, params};
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::tags::{self, TagRecord};
use crate::traits::VaultStore as _;
use crate::vault::{
    ArxiphVault, decode_sealed_payload, encode_sealed_payload, encode_wrapped_item_key, i64_to_u64,
    new_uuid_v7, u64_to_i64,
};

pub use crate::traits::ItemFilter;

/// Load non-secret [`ItemMetadata`] for every row in `vault_items` (including trashed items),
/// hydrated with `item_uris`, `item_attachments`, and `item_tags`.
pub(crate) fn load_all_metadata(vault: &ArxiphVault) -> Result<Vec<ItemMetadata>, StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();
    let vault_id = vault.vault_id();

    let rows = pb
        .query(
            "SELECT id, item_type, folder_id, title, subtitle, favorite, reprompt, has_totp, \
                    key_version, rev, created_at_ms, updated_at_ms, trashed_at_ms \
             FROM vault_items \
             ORDER BY updated_at_ms DESC, id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    if rows.rows.is_empty() {
        return Ok(Vec::new());
    }

    let mut uris_by_item = load_all_uris(vault)?;
    let mut attachments_by_item = load_all_attachments(vault)?;
    let mut tags_by_item = load_all_item_tag_names(vault)?;
    let passkey_item_ids = load_all_passkey_item_ids(vault)?;

    let mut out = Vec::with_capacity(rows.rows.len());
    for row in &rows.rows {
        let mut meta = decode_metadata_row(row, vault_id)?;
        if !is_complete_row(&meta) {
            // Still arriving from another device (columns sync independently): never list a
            // half row as a blank/placeholder item; the next sync change refreshes the list.
            continue;
        }
        let id_str = meta.id.to_string();
        if let Some(uris) = uris_by_item.remove(&id_str) {
            meta.primary_domain = uris
                .iter()
                .find_map(|entry| extract_primary_domain(&entry.uri));
            meta.uris = uris;
        }
        if let Some(atts) = attachments_by_item.remove(&id_str) {
            meta.attachments = atts;
        }
        if let Some(tag_names) = tags_by_item.remove(&id_str) {
            meta.tags = tag_names;
        }
        if passkey_item_ids.contains(&id_str) {
            meta.has_passkey = true;
        }
        out.push(meta);
    }
    Ok(out)
}

/// `true` once an item row carries the columns every create writes (`created_at_ms`,
/// `updated_at_ms`). A joined device can hold a row whose other columns have not synced yet:
/// those still read the table defaults (`0`).
#[must_use]
pub(crate) fn is_complete_row(meta: &ItemMetadata) -> bool {
    meta.created_at_ms > 0 && meta.updated_at_ms > 0
}

/// Load a single item's hydrated non-secret [`ItemMetadata`].
pub(crate) fn load_item_metadata(
    vault: &ArxiphVault,
    id: ItemId,
) -> Result<Option<ItemMetadata>, StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();
    let id_str = id.to_string();
    let res = pb
        .query(
            "SELECT id, item_type, folder_id, title, subtitle, favorite, reprompt, has_totp, \
                    key_version, rev, created_at_ms, updated_at_ms, trashed_at_ms \
             FROM vault_items WHERE id = ?1",
            (&id_str,),
        )
        .map_err(StoreError::from_privatebase)?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let mut meta = decode_metadata_row(row, vault.vault_id())?;
    meta.uris = load_uris_for_item(vault, &id_str)?;
    meta.primary_domain = meta
        .uris
        .iter()
        .find_map(|entry| extract_primary_domain(&entry.uri));
    meta.attachments = load_attachments_for_item(vault, &id_str)?;
    meta.tags = load_tag_names_for_item(vault, &id_str)?;
    if !meta.has_passkey && item_has_passkey(vault, &id_str)? {
        meta.has_passkey = true;
    }
    Ok(Some(meta))
}

/// Load and decrypt a complete [`VaultItem`] by `id`.
pub(crate) fn get_item(vault: &ArxiphVault, id: ItemId) -> Result<VaultItem, StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let Some(meta) = load_item_metadata(vault, id)? else {
        return Err(StoreError::NotFound {
            kind: "item",
            id: id_str,
        });
    };

    let (vault_id, vault_item_key, _) = vault.require_vault_meta()?;
    let item_key = vault.unwrap_stored_item_key(vault_id, &vault_item_key, id)?;

    let payload_handle = vault
        .privatebase()
        .get_secret("vault_items", (&id_str,), "payload_secret")
        .map_err(StoreError::from_privatebase)?
        .ok_or_else(|| StoreError::Schema(format!("item {id_str} is missing payload_secret")))?;
    let sealed_bytes = payload_handle
        .reveal_bytes()
        .map_err(StoreError::from_privatebase)?;
    if sealed_bytes.as_slice().is_empty() {
        return Err(StoreError::NotYetSynced(format!("item {id_str} payload")));
    }
    let sealed = decode_sealed_payload(sealed_bytes.as_slice())?;
    drop(sealed_bytes);
    payload_handle.close();

    let opened = open_item(
        &item_key,
        vault_id.as_uuid(),
        id.as_uuid(),
        meta.item_type,
        meta.rev,
        &sealed,
    )?;
    let payload = ItemPayload::from_opened_json(&opened)?;
    let mut item = VaultItem::new(meta, payload)?;
    item.metadata.vault_id = vault_id;
    Ok(item)
}

/// Insert or update `item` with hybrid AEAD sealing + Private Base secret-column projection.
pub(crate) fn put_item(
    vault: &ArxiphVault,
    input: &VaultItem,
    now_ms: u64,
) -> Result<ItemMetadata, StoreError> {
    vault.ensure_unlocked()?;
    let mut item = input.clone();
    item.sync_metadata_from_payload();
    item.validate()?;

    let (vault_id, vault_item_key, vault_key_ver) = vault.ensure_vault_meta(now_ms)?;
    item.metadata.vault_id = vault_id;

    let pb = vault.privatebase();
    let item_id = item.metadata.id;
    let id_str = item_id.to_string();

    let existing = pb
        .query(
            "SELECT rev, created_at_ms, password_changed_at_ms \
             FROM vault_items WHERE id = ?1",
            (&id_str,),
        )
        .map_err(StoreError::from_privatebase)?;

    // Always generate a fresh per-item 256-bit ItemKey on both insert and update so an evicted
    // member who captured an older ItemKey can never decrypt subsequent revisions, and always
    // advance key_version to the active vault_meta.key_version.
    let (is_update, item_key, key_version, rev, created_at_ms, existing_pw_changed_ms, prev_pw) =
        if let Some(row) = existing.rows.first() {
            let old_rev = i64_to_u64(row.as_i64(0).unwrap_or(0), "vault_items.rev")?;
            let old_created = i64_to_u64(row.as_i64(1).unwrap_or(0), "vault_items.created_at_ms")?;
            let old_pw_changed = i64_to_u64(
                row.as_i64(2).unwrap_or(0),
                "vault_items.password_changed_at_ms",
            )?;

            let _existing_key = vault.unwrap_stored_item_key(vault_id, &vault_item_key, item_id)?;
            let key = ItemKey::try_generate()?;
            let next_rev = if item.metadata.rev > old_rev {
                item.metadata.rev
            } else {
                old_rev.saturating_add(1)
            };
            let created = if old_created > 0 {
                old_created
            } else if item.metadata.created_at_ms > 0 {
                item.metadata.created_at_ms
            } else {
                now_ms
            };
            let prev_pw =
                read_optional_secret_text(vault, "vault_items", &id_str, "password_secret")?;
            (
                true,
                key,
                vault_key_ver,
                next_rev,
                created,
                old_pw_changed,
                prev_pw,
            )
        } else {
            let key = ItemKey::try_generate()?;
            let initial_rev = item.metadata.rev.max(1);
            let created = if item.metadata.created_at_ms > 0 {
                item.metadata.created_at_ms
            } else {
                now_ms
            };
            (false, key, vault_key_ver, initial_rev, created, 0, None)
        };

    item.metadata.rev = rev;
    item.metadata.key_version = key_version;
    item.metadata.created_at_ms = created_at_ms;
    item.metadata.updated_at_ms = now_ms;

    let new_username = extract_username(&item.payload);
    let new_password = extract_password(&item.payload);
    let new_totp = extract_totp_uri(&item.payload);
    let new_notes = item.payload.notes.as_ref();
    let has_totp =
        matches!(&item.payload.content, ItemContent::Login(login) if login.totp.is_some());
    item.metadata.has_totp = has_totp;

    let password_changed = match (&prev_pw, &new_password) {
        (None, Some(pw)) => !pw.expose_secret().is_empty(),
        (Some(old), Some(new_pw)) => old.expose_secret() != new_pw.expose_secret(),
        (Some(old), None) => !old.expose_secret().is_empty(),
        (None, None) => false,
    };
    let password_changed_at_ms = if password_changed {
        now_ms.max(existing_pw_changed_ms)
    } else {
        existing_pw_changed_ms
    };

    // Wrap ItemKey under VaultItemKey and seal ItemPayload with full AAD binding.
    let wrapped_key = wrap_item_key_with(
        &vault_item_key,
        vault_id.as_uuid(),
        item_id.as_uuid(),
        key_version,
        &item_key,
    )?;
    let sealable_json = item.to_sealable_json()?;
    let sealed_payload = seal_item(
        &item_key,
        vault_id.as_uuid(),
        item_id.as_uuid(),
        item.metadata.item_type,
        rev,
        sealable_json.expose_secret(),
    )?;
    let encoded_wrapped_key = encode_wrapped_item_key(&wrapped_key);
    let encoded_payload = encode_sealed_payload(&sealed_payload);

    let folder_str = item.metadata.folder_id.map(|f| f.to_string());
    let trashed_at_ms = item.metadata.deleted_at_ms.unwrap_or(0);
    let item_type_i64 = i64::from(item.metadata.item_type.as_u8());
    let key_ver_i64 = i64::from(key_version);
    let rev_i64 = u64_to_i64(rev, "vault_items.rev")?;
    let pw_changed_i64 = u64_to_i64(password_changed_at_ms, "vault_items.password_changed_at_ms")?;
    let created_i64 = u64_to_i64(created_at_ms, "vault_items.created_at_ms")?;
    let updated_i64 = u64_to_i64(now_ms, "vault_items.updated_at_ms")?;
    let trashed_i64 = u64_to_i64(trashed_at_ms, "vault_items.trashed_at_ms")?;

    // Persist metadata, rotated wrapped_item_key, and re-sealed payload_secret atomically so
    // key_version, rev, wrapped_item_key, and payload_secret can never diverge on disk.
    if is_update {
        pb.execute(
            "UPDATE vault_items \
             SET item_type = ?1, folder_id = ?2, title = ?3, subtitle = ?4, \
                 favorite = ?5, reprompt = ?6, has_totp = ?7, key_version = ?8, rev = ?9, \
                 password_changed_at_ms = ?10, updated_at_ms = ?11, trashed_at_ms = ?12, \
                 wrapped_item_key = ?13, payload_secret = ?14 \
             WHERE id = ?15",
            params![
                item_type_i64,
                folder_str.as_deref(),
                item.metadata.title.as_str(),
                item.metadata.subtitle.as_deref(),
                item.metadata.favorite,
                item.metadata.reprompt,
                has_totp,
                key_ver_i64,
                rev_i64,
                pw_changed_i64,
                updated_i64,
                trashed_i64,
                encoded_wrapped_key.as_slice(),
                encoded_payload.as_slice(),
                id_str.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;
    } else {
        pb.execute(
            "INSERT INTO vault_items ( \
                id, item_type, folder_id, title, subtitle, favorite, reprompt, has_totp, \
                key_version, rev, password_changed_at_ms, created_at_ms, updated_at_ms, \
                trashed_at_ms, wrapped_item_key, payload_secret \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                id_str.as_str(),
                item_type_i64,
                folder_str.as_deref(),
                item.metadata.title.as_str(),
                item.metadata.subtitle.as_deref(),
                item.metadata.favorite,
                item.metadata.reprompt,
                has_totp,
                key_ver_i64,
                rev_i64,
                pw_changed_i64,
                created_i64,
                updated_i64,
                trashed_i64,
                encoded_wrapped_key.as_slice(),
                encoded_payload.as_slice(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;
    }

    write_secret_text_if_changed(
        vault,
        "vault_items",
        &id_str,
        "username_secret",
        new_username.as_deref(),
        is_update,
    )?;
    write_secret_text_if_changed(
        vault,
        "vault_items",
        &id_str,
        "password_secret",
        new_password.as_ref().map(ExposeSecret::expose_secret),
        is_update,
    )?;
    write_secret_text_if_changed(
        vault,
        "vault_items",
        &id_str,
        "totp_secret",
        new_totp.as_ref().map(ExposeSecret::expose_secret),
        is_update,
    )?;
    write_secret_text_if_changed(
        vault,
        "vault_items",
        &id_str,
        "notes_secret",
        new_notes.map(ExposeSecret::expose_secret),
        is_update,
    )?;

    // Sync secondary tables: URIs, custom fields, passkeys, and tags.
    sync_item_uris(vault, &id_str, &item.metadata.uris, now_ms)?;
    sync_item_custom_fields(vault, &id_str, &item.payload.custom_fields, now_ms)?;
    sync_item_passkeys(vault, item_id, &item.payload.content, now_ms)?;
    if is_update || !item.metadata.tags.is_empty() {
        sync_item_tags_by_name(vault, item_id, &item.metadata.tags, now_ms)?;
    }

    // Rehydrate attachments, tags, and passkey presence so returned metadata is 100% consistent with SQLite.
    item.metadata.attachments = load_attachments_for_item(vault, &id_str)?;
    item.metadata.tags = load_tag_names_for_item(vault, &id_str)?;
    item.metadata.has_passkey =
        item.metadata.item_type == ItemType::Passkey || item_has_passkey(vault, &id_str)?;

    vault.update_search_entry(item.metadata.clone());
    vault.emit_items_changed();
    Ok(item.metadata)
}

impl ArxiphVault {
    /// Toggle an item's non-secret `favorite` flag directly in `vault_items` without decrypting
    /// or rewriting its sealed payload (`Seam W10-S2` / `G12`).
    pub fn set_item_favorite(
        &self,
        id: ItemId,
        favorite: bool,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let id_str = id.to_string();
        let updated_i64 = u64_to_i64(now_ms, "vault_items.updated_at_ms")?;
        let affected = self
            .privatebase()
            .execute(
                "UPDATE vault_items SET favorite = ?1, updated_at_ms = ?2 WHERE id = ?3",
                params![favorite, updated_i64, id_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;
        if affected == 0 {
            return Err(StoreError::NotFound {
                kind: "item",
                id: id_str,
            });
        }
        if let Some(meta) = load_item_metadata(self, id)? {
            self.update_search_entry(meta);
        } else {
            self.mark_search_dirty();
        }
        self.emit_items_changed();
        Ok(())
    }
}

/// Re-seal `vault_items.payload_secret` under a fresh [`ItemKey`] and bump `rev` / `key_version`
/// / `updated_at_ms` without rewriting `password_secret` (used after
/// [`crate::history::restore_password_history`]).
pub(crate) fn reseal_item_payload_after_password_restore(
    vault: &ArxiphVault,
    item: &mut VaultItem,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let (vault_id, vault_item_key, vault_key_ver) = vault.require_vault_meta()?;
    let item_id = item.metadata.id;
    let id_str = item_id.to_string();
    let _existing_key = vault.unwrap_stored_item_key(vault_id, &vault_item_key, item_id)?;
    let item_key = ItemKey::try_generate()?;

    item.metadata.rev = item.metadata.rev.saturating_add(1);
    item.metadata.key_version = vault_key_ver;
    item.metadata.updated_at_ms = now_ms;

    let wrapped_key = wrap_item_key_with(
        &vault_item_key,
        vault_id.as_uuid(),
        item_id.as_uuid(),
        vault_key_ver,
        &item_key,
    )?;
    let encoded_wrapped = encode_wrapped_item_key(&wrapped_key);

    let sealable_json = item.to_sealable_json()?;
    let sealed = seal_item(
        &item_key,
        vault_id.as_uuid(),
        item_id.as_uuid(),
        item.metadata.item_type,
        item.metadata.rev,
        sealable_json.expose_secret(),
    )?;
    let encoded = encode_sealed_payload(&sealed);

    let key_ver_i64 = i64::from(vault_key_ver);
    let rev_i64 = u64_to_i64(item.metadata.rev, "vault_items.rev")?;
    let now_i64 = u64_to_i64(now_ms, "vault_items.updated_at_ms")?;

    vault
        .privatebase()
        .execute(
            "UPDATE vault_items \
             SET key_version = ?1, rev = ?2, password_changed_at_ms = ?3, updated_at_ms = ?3, \
                 wrapped_item_key = ?4, payload_secret = ?5 \
             WHERE id = ?6",
            params![
                key_ver_i64,
                rev_i64,
                now_i64,
                encoded_wrapped.as_slice(),
                encoded.as_slice(),
                id_str.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;

    vault.update_search_entry(item.metadata.clone());
    vault.emit_items_changed();
    Ok(())
}

/// Increment `vault_items.use_count` (`Counter` CRDT rule) and advance `last_used_at_ms`
/// (`Max` CRDT rule) when an item is autofilled or copied.
pub fn record_item_use(vault: &ArxiphVault, id: ItemId, now_ms: u64) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let now_i64 = u64_to_i64(now_ms, "vault_items.last_used_at_ms")?;
    let affected = vault
        .privatebase()
        .execute(
            "UPDATE vault_items SET use_count = use_count + 1, last_used_at_ms = ?1 WHERE id = ?2",
            (now_i64, &id_str),
        )
        .map_err(StoreError::from_privatebase)?;
    if affected == 0 {
        return Err(StoreError::NotFound {
            kind: "item",
            id: id_str,
        });
    }
    Ok(())
}

/// Match active vault items against `target_uri` using per-URI modes or `default_mode`.
///
/// Uses the `idx_item_uris_domain` SQLite index to load only candidate items rather than
/// scanning or hydrating the entire vault index into RAM (critical for the 30 MiB iOS AutoFill
/// extension budget).
pub(crate) fn match_uri(
    vault: &ArxiphVault,
    target_uri: &str,
    default_mode: MatchMode,
) -> Result<Vec<ItemMetadata>, StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();

    let candidate_ids: Vec<ItemId> = match default_mode {
        MatchMode::Never => {
            // Only URIs with an explicit non-Never per-URI override (0..=4) can match.
            let res = pb
                .query(
                    "SELECT DISTINCT v.id, v.updated_at_ms \
                     FROM item_uris AS u \
                     INNER JOIN vault_items AS v ON v.id = u.item_id \
                     WHERE v.trashed_at_ms = 0 AND u.match_type BETWEEN 0 AND 4 \
                     ORDER BY v.updated_at_ms DESC, v.id ASC",
                    (),
                )
                .map_err(StoreError::from_privatebase)?;
            decode_candidate_item_ids(&res.rows)?
        }
        MatchMode::Domain | MatchMode::Host => {
            if let Some(target_domain) = extract_primary_domain(target_uri) {
                let res = pb
                    .query(
                        "SELECT DISTINCT v.id, v.updated_at_ms \
                         FROM item_uris AS u \
                         INNER JOIN vault_items AS v ON v.id = u.item_id \
                         WHERE v.trashed_at_ms = 0 \
                           AND (u.registered_domain = ?1 \
                                OR u.registered_domain = '' \
                                OR u.match_type IN (2, 3, 4)) \
                         ORDER BY v.updated_at_ms DESC, v.id ASC",
                        (&target_domain,),
                    )
                    .map_err(StoreError::from_privatebase)?;
                decode_candidate_item_ids(&res.rows)?
            } else {
                // IP addresses, localhost, app schemes, or custom hosts have empty registered_domain.
                let res = pb
                    .query(
                        "SELECT DISTINCT v.id, v.updated_at_ms \
                         FROM item_uris AS u \
                         INNER JOIN vault_items AS v ON v.id = u.item_id \
                         WHERE v.trashed_at_ms = 0 \
                           AND (u.registered_domain = '' OR u.match_type IN (2, 3, 4)) \
                         ORDER BY v.updated_at_ms DESC, v.id ASC",
                        (),
                    )
                    .map_err(StoreError::from_privatebase)?;
                decode_candidate_item_ids(&res.rows)?
            }
        }
        MatchMode::StartsWith | MatchMode::Exact | MatchMode::RegularExpression => {
            let res = pb
                .query(
                    "SELECT DISTINCT v.id, v.updated_at_ms \
                     FROM item_uris AS u \
                     INNER JOIN vault_items AS v ON v.id = u.item_id \
                     WHERE v.trashed_at_ms = 0 AND u.match_type != 5 \
                     ORDER BY v.updated_at_ms DESC, v.id ASC",
                    (),
                )
                .map_err(StoreError::from_privatebase)?;
            decode_candidate_item_ids(&res.rows)?
        }
    };

    let mut matched = Vec::new();
    for id in candidate_ids {
        if let Some(meta) = load_item_metadata(vault, id)?
            && !meta.is_deleted()
            && meta.matches_uri(target_uri, default_mode)
        {
            matched.push(meta);
        }
    }
    Ok(matched)
}

fn decode_candidate_item_ids(rows: &[QueryRow]) -> Result<Vec<ItemId>, StoreError> {
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        let id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("vault_items.id is not TEXT".to_owned()))?;
        let id = ItemId::parse_str(id_str)
            .map_err(|e| StoreError::Schema(format!("invalid vault_items.id '{id_str}': {e}")))?;
        ids.push(id);
    }
    Ok(ids)
}

/// List stored WebAuthn passkeys bound to `rp_id` (case-insensitive), newest first.
pub(crate) fn list_passkeys_for_rp(
    vault: &ArxiphVault,
    rp_id: &str,
) -> Result<Vec<StoredPasskey>, StoreError> {
    vault.ensure_unlocked()?;
    let normalized = rp_id.to_ascii_lowercase();
    let pb = vault.privatebase();
    let res = pb
        .query(
            "SELECT id, credential_id, rp_id, rp_name, user_handle, user_name, \
                    user_display_name, key_algorithm, sign_count, backup_eligible, \
                    backup_state, created_at_ms \
             FROM item_passkeys \
             WHERE LOWER(rp_id) = ?1 \
             ORDER BY created_at_ms DESC, id ASC",
            (&normalized,),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        out.push(decode_passkey_row(vault, row)?);
    }
    Ok(out)
}

/// Save a newly created WebAuthn passkey bound to `item_id`.
///
/// Enforces WebAuthn Level 3 discoverable-credential replacement on `(rp_id, user_handle)`.
pub(crate) fn save_passkey(
    vault: &ArxiphVault,
    item_id: ItemId,
    passkey: &StoredPasskey,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    passkey.validate()?;

    let pb = vault.privatebase();
    let item_id_str = item_id.to_string();
    let normalized_rp = passkey.rp_id.to_ascii_lowercase();

    // WebAuthn Level 3: discoverable credentials with the same (rp_id, user_handle) replace old ones.
    if let Some(ref uh) = passkey.user_handle {
        pb.execute(
            "DELETE FROM item_passkeys WHERE LOWER(rp_id) = ?1 AND user_handle = ?2 \
             AND credential_id != ?3",
            (
                &normalized_rp,
                uh.as_slice(),
                passkey.credential_id.as_slice(),
            ),
        )
        .map_err(StoreError::from_privatebase)?;
    }

    // Reuse existing row ID if the same credential_id is already stored.
    let existing = pb
        .query(
            "SELECT id, sign_count FROM item_passkeys WHERE credential_id = ?1 LIMIT 1",
            (passkey.credential_id.as_slice(),),
        )
        .map_err(StoreError::from_privatebase)?;

    let now_i64 = u64_to_i64(now_ms, "item_passkeys.last_used_at_ms")?;
    let sign_count_i64 = i64::from(passkey.sign_count);
    let alg_i64 = passkey.algorithm.to_cose_alg_id();
    let discoverable = passkey.user_handle.is_some();

    let row_id = if let Some(row) = existing.rows.first() {
        let existing_id = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("item_passkeys.id is not TEXT".to_owned()))?
            .to_owned();
        pb.execute(
            "UPDATE item_passkeys \
             SET item_id = ?1, rp_id = ?2, rp_name = ?3, user_handle = ?4, \
                 user_name = ?5, user_display_name = ?6, key_algorithm = ?7, \
                 sign_count = ?8, discoverable = ?9, backup_eligible = ?10, \
                 backup_state = ?11, created_at_ms = ?12, last_used_at_ms = ?13 \
             WHERE id = ?14",
            params![
                item_id_str.as_str(),
                normalized_rp.as_str(),
                passkey.rp_name.as_deref(),
                passkey.user_handle.as_deref(),
                passkey.user_name.as_deref(),
                passkey.display_name.as_deref(),
                alg_i64,
                sign_count_i64,
                discoverable,
                passkey.backup_flags.eligible,
                passkey.backup_flags.backed_up,
                passkey.created_at_ms,
                now_i64,
                existing_id.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;
        existing_id
    } else {
        let new_id = new_uuid_v7(now_ms)?.to_string();
        pb.execute(
            "INSERT INTO item_passkeys ( \
                id, item_id, credential_id, rp_id, rp_name, user_handle, user_name, \
                user_display_name, key_algorithm, sign_count, discoverable, \
                backup_eligible, backup_state, created_at_ms, last_used_at_ms \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                new_id.as_str(),
                item_id_str.as_str(),
                passkey.credential_id.as_slice(),
                normalized_rp.as_str(),
                passkey.rp_name.as_deref(),
                passkey.user_handle.as_deref(),
                passkey.user_name.as_deref(),
                passkey.display_name.as_deref(),
                alg_i64,
                sign_count_i64,
                discoverable,
                passkey.backup_flags.eligible,
                passkey.backup_flags.backed_up,
                passkey.created_at_ms,
                now_i64,
            ],
        )
        .map_err(StoreError::from_privatebase)?;
        new_id
    };

    write_passkey_secrets(pb, &row_id, passkey)?;
    if let Some(meta) = load_item_metadata(vault, item_id)? {
        vault.update_search_entry(meta);
    } else {
        vault.mark_search_dirty();
    }
    vault.emit_items_changed();
    Ok(())
}

/// Update an existing stored passkey, rejecting any `sign_count` regression.
pub(crate) fn update_passkey(
    vault: &ArxiphVault,
    passkey: &StoredPasskey,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    passkey.validate()?;

    let pb = vault.privatebase();
    let existing = pb
        .query(
            "SELECT id, sign_count FROM item_passkeys WHERE credential_id = ?1 LIMIT 1",
            (passkey.credential_id.as_slice(),),
        )
        .map_err(StoreError::from_privatebase)?;
    let Some(row) = existing.rows.first() else {
        return Err(StoreError::Passkey(PasskeyError::CredentialNotFound));
    };

    let row_id = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("item_passkeys.id is not TEXT".to_owned()))?
        .to_owned();
    let current_sc_i64 = row.as_i64(1).unwrap_or(0);
    let current_sc = u32::try_from(current_sc_i64)
        .map_err(|_| StoreError::Schema("item_passkeys.sign_count out of u32 range".to_owned()))?;

    if passkey.sign_count < current_sc {
        return Err(StoreError::Passkey(PasskeyError::SignCountRegression {
            current: current_sc,
            attempted: passkey.sign_count,
        }));
    }

    let normalized_rp = passkey.rp_id.to_ascii_lowercase();
    let now_i64 = u64_to_i64(now_ms, "item_passkeys.last_used_at_ms")?;
    let discoverable = passkey.user_handle.is_some();

    pb.execute(
        "UPDATE item_passkeys \
         SET rp_id = ?1, rp_name = ?2, user_handle = ?3, user_name = ?4, \
             user_display_name = ?5, key_algorithm = ?6, sign_count = ?7, \
             discoverable = ?8, backup_eligible = ?9, backup_state = ?10, \
             last_used_at_ms = ?11 \
         WHERE id = ?12",
        params![
            normalized_rp.as_str(),
            passkey.rp_name.as_deref(),
            passkey.user_handle.as_deref(),
            passkey.user_name.as_deref(),
            passkey.display_name.as_deref(),
            passkey.algorithm.to_cose_alg_id(),
            i64::from(passkey.sign_count),
            discoverable,
            passkey.backup_flags.eligible,
            passkey.backup_flags.backed_up,
            now_i64,
            row_id.as_str(),
        ],
    )
    .map_err(StoreError::from_privatebase)?;

    write_passkey_secrets(pb, &row_id, passkey)?;
    vault.emit_items_changed();
    Ok(())
}

// ---- Internal helpers ----

fn write_passkey_secrets(
    pb: &privatebase::PrivateBase,
    row_id: &str,
    passkey: &StoredPasskey,
) -> Result<(), StoreError> {
    pb.set_secret(
        "item_passkeys",
        (row_id,),
        "private_key_secret",
        SecretValue::blob(passkey.private_key.expose_secret().to_vec()),
    )
    .map_err(StoreError::from_privatebase)?;

    if let Some(ref seeds) = passkey.prf_seeds {
        let mut encoded = Zeroizing::new(
            serde_json::to_vec(seeds)
                .map_err(|e| StoreError::Schema(format!("encode passkey PRF seeds: {e}")))?,
        );
        let bytes = std::mem::take(&mut *encoded);
        pb.set_secret(
            "item_passkeys",
            (row_id,),
            "prf_secret_seed",
            SecretValue::blob(bytes),
        )
        .map_err(StoreError::from_privatebase)?;
    }
    Ok(())
}

fn decode_passkey_row(vault: &ArxiphVault, row: &QueryRow) -> Result<StoredPasskey, StoreError> {
    let pb = vault.privatebase();
    let row_id = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("item_passkeys.id is not TEXT".to_owned()))?;
    let credential_id = row
        .as_bytes(1)
        .ok_or_else(|| StoreError::Schema("item_passkeys.credential_id is not BLOB".to_owned()))?
        .to_vec();
    let rp_id = row
        .as_str(2)
        .ok_or_else(|| StoreError::Schema("item_passkeys.rp_id is not TEXT".to_owned()))?
        .to_owned();
    let rp_name = row.as_str(3).map(str::to_owned);
    let user_handle = row.as_bytes(4).map(|b| b.to_vec());
    let user_name = row.as_str(5).map(str::to_owned);
    let display_name = row.as_str(6).map(str::to_owned);
    let alg_id = row.as_i64(7).unwrap_or(-7);
    let sign_count = u32::try_from(row.as_i64(8).unwrap_or(0))
        .map_err(|_| StoreError::Schema("item_passkeys.sign_count out of u32 range".to_owned()))?;
    let eligible = row.as_bool(9).unwrap_or(true);
    let backed_up = row.as_bool(10).unwrap_or(true);
    let created_at_ms = row.as_i64(11).unwrap_or(0);

    let pk_handle = pb
        .get_secret("item_passkeys", (row_id,), "private_key_secret")
        .map_err(StoreError::from_privatebase)?
        .ok_or(StoreError::Passkey(PasskeyError::InvalidPrivateKey))?;
    let pk_bytes = pk_handle
        .reveal_bytes()
        .map_err(StoreError::from_privatebase)?;
    let private_key = secret_bytes(pk_bytes.to_vec());
    drop(pk_bytes);
    pk_handle.close();

    let prf_seeds = match pb
        .get_secret("item_passkeys", (row_id,), "prf_secret_seed")
        .map_err(StoreError::from_privatebase)?
    {
        Some(handle) => {
            let raw = handle
                .reveal_bytes()
                .map_err(StoreError::from_privatebase)?;
            let parsed = if raw.is_empty() {
                None
            } else {
                let seeds: PrfSeeds = serde_json::from_slice(raw.as_slice())
                    .map_err(|e| StoreError::Schema(format!("decode passkey PRF seeds: {e}")))?;
                Some(seeds)
            };
            drop(raw);
            handle.close();
            parsed
        }
        None => None,
    };

    Ok(StoredPasskey {
        credential_id,
        rp_id,
        rp_name,
        user_handle,
        user_name,
        display_name,
        algorithm: PasskeyAlgorithm::from_cose_alg_id(alg_id),
        private_key,
        sign_count,
        backup_flags: BackupFlags {
            eligible,
            backed_up,
        },
        created_at_ms,
        prf_seeds,
    })
}

fn decode_metadata_row(row: &QueryRow, vault_id: VaultId) -> Result<ItemMetadata, StoreError> {
    let id_str = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("vault_items.id is not TEXT".to_owned()))?;
    let id = ItemId::parse_str(id_str)
        .map_err(|e| StoreError::Schema(format!("invalid vault_items.id '{id_str}': {e}")))?;

    let item_type = decode_item_type(row.get(1))?;
    let folder_id = match row.as_str(2) {
        Some(s) if !s.is_empty() => Some(
            FolderId::parse_str(s)
                .map_err(|e| StoreError::Schema(format!("invalid vault_items.folder_id: {e}")))?,
        ),
        _ => None,
    };
    let title = row.as_str(3).unwrap_or_default().to_owned();
    let subtitle = row.as_str(4).map(str::to_owned);
    let favorite = row.as_bool(5).unwrap_or(false);
    let reprompt = row.as_bool(6).unwrap_or(false);
    let has_totp = row.as_bool(7).unwrap_or(false);
    let key_version = u32::try_from(row.as_i64(8).unwrap_or(1))
        .map_err(|_| StoreError::Schema("vault_items.key_version out of u32 range".to_owned()))?;
    let rev = i64_to_u64(row.as_i64(9).unwrap_or(1), "vault_items.rev")?;
    let created_at_ms = i64_to_u64(row.as_i64(10).unwrap_or(0), "vault_items.created_at_ms")?;
    let updated_at_ms = i64_to_u64(row.as_i64(11).unwrap_or(0), "vault_items.updated_at_ms")?;
    let trashed_raw = i64_to_u64(row.as_i64(12).unwrap_or(0), "vault_items.trashed_at_ms")?;
    let deleted_at_ms = if trashed_raw > 0 {
        Some(trashed_raw)
    } else {
        None
    };

    Ok(ItemMetadata {
        id,
        vault_id,
        item_type,
        title,
        subtitle,
        folder_id,
        favorite,
        reprompt,
        has_totp,
        has_passkey: item_type == ItemType::Passkey,
        tags: Vec::new(),
        primary_domain: None,
        uris: Vec::new(),
        attachments: Vec::new(),
        created_at_ms,
        updated_at_ms,
        deleted_at_ms,
        rev,
        key_version,
    })
}

fn decode_item_type(val: Option<&SqlValue>) -> Result<ItemType, StoreError> {
    match val {
        Some(SqlValue::Integer(code)) => {
            let byte = u8::try_from(*code).map_err(|_| {
                StoreError::Schema(format!("vault_items.item_type {code} out of u8 range"))
            })?;
            ItemType::from_u8(byte).ok_or_else(|| {
                StoreError::Schema(format!("unknown vault_items.item_type code {byte}"))
            })
        }
        Some(SqlValue::Text(name)) => match name.as_str() {
            "login" => Ok(ItemType::Login),
            "secure_note" => Ok(ItemType::SecureNote),
            "card" => Ok(ItemType::Card),
            "identity" => Ok(ItemType::Identity),
            "ssh_key" => Ok(ItemType::SshKey),
            "api_credential" => Ok(ItemType::ApiCredential),
            "passkey" => Ok(ItemType::Passkey),
            other => Err(StoreError::Schema(format!(
                "unknown vault_items.item_type '{other}'"
            ))),
        },
        _ => Err(StoreError::Schema(
            "vault_items.item_type missing or unexpected SQL type".to_owned(),
        )),
    }
}

fn extract_username(payload: &ItemPayload) -> Option<String> {
    match &payload.content {
        ItemContent::Login(login) => login.username.clone(),
        ItemContent::Identity(id) => id.username.clone().or_else(|| id.email.clone()),
        ItemContent::Passkey(pk) => pk.passkey.user_name.clone(),
        _ => None,
    }
}

fn extract_password(payload: &ItemPayload) -> Option<SecretString> {
    match &payload.content {
        ItemContent::Login(login) => login.password.clone(),
        _ => None,
    }
}

fn extract_totp_uri(payload: &ItemPayload) -> Option<SecretString> {
    match &payload.content {
        ItemContent::Login(login) => login.totp.as_ref().map(|t| t.to_otpauth_uri()),
        _ => None,
    }
}

fn read_optional_secret_text(
    vault: &ArxiphVault,
    table: &str,
    pk: &str,
    column: &str,
) -> Result<Option<SecretString>, StoreError> {
    let Some(handle) = vault
        .privatebase()
        .get_secret(table, (pk,), column)
        .map_err(StoreError::from_privatebase)?
    else {
        return Ok(None);
    };
    let revealed = handle.reveal_text().map_err(StoreError::from_privatebase)?;
    let out = if revealed.is_empty() {
        None
    } else {
        Some(SecretString::from(revealed.as_str().to_owned()))
    };
    drop(revealed);
    handle.close();
    Ok(out)
}

fn write_secret_text_if_changed(
    vault: &ArxiphVault,
    table: &str,
    pk: &str,
    column: &str,
    new_val: Option<&str>,
    is_update: bool,
) -> Result<(), StoreError> {
    let desired = new_val.unwrap_or("");
    if !is_update {
        if desired.is_empty() {
            return Ok(());
        }
        vault
            .privatebase()
            .set_secret(table, (pk,), column, SecretValue::text(desired.to_owned()))
            .map_err(StoreError::from_privatebase)?;
        return Ok(());
    }

    let existing = read_optional_secret_text(vault, table, pk, column)?;
    let existing_str = existing
        .as_ref()
        .map(ExposeSecret::expose_secret)
        .unwrap_or("");
    if existing_str != desired {
        vault
            .privatebase()
            .set_secret(table, (pk,), column, SecretValue::text(desired.to_owned()))
            .map_err(StoreError::from_privatebase)?;
    }
    Ok(())
}

fn sync_item_uris(
    vault: &ArxiphVault,
    item_id: &str,
    uris: &[LoginUri],
    now_ms: u64,
) -> Result<(), StoreError> {
    let pb = vault.privatebase();
    pb.execute("DELETE FROM item_uris WHERE item_id = ?1", (item_id,))
        .map_err(StoreError::from_privatebase)?;

    for (idx, entry) in uris.iter().enumerate() {
        let uri_id = new_uuid_v7(now_ms)?.to_string();
        let (scheme, host, registered_domain) = extract_uri_parts(&entry.uri);
        let match_type = entry
            .match_mode
            .map_or(-1_i64, |m| i64::from(m.to_bitwarden_code()));
        let sort_order = i64::try_from(idx).unwrap_or(i64::MAX);

        pb.execute(
            "INSERT INTO item_uris ( \
                id, item_id, uri, registered_domain, host, scheme, match_type, sort_order \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                uri_id.as_str(),
                item_id,
                entry.uri.as_str(),
                registered_domain.as_str(),
                host.as_str(),
                scheme.as_str(),
                match_type,
                sort_order,
            ],
        )
        .map_err(StoreError::from_privatebase)?;
    }
    Ok(())
}

fn sync_item_custom_fields(
    vault: &ArxiphVault,
    item_id: &str,
    fields: &[CustomField],
    now_ms: u64,
) -> Result<(), StoreError> {
    let pb = vault.privatebase();
    let existing_rows = pb
        .query(
            "SELECT id, label, sort_order FROM item_custom_fields WHERE item_id = ?1",
            (item_id,),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut existing_ids: BTreeMap<(String, i64), String> = BTreeMap::new();
    for row in &existing_rows.rows {
        if let (Some(id), Some(label), Some(order)) = (row.as_str(0), row.as_str(1), row.as_i64(2))
        {
            existing_ids.insert((label.to_owned(), order), id.to_owned());
        }
    }

    let now_i64 = u64_to_i64(now_ms, "item_custom_fields.updated_at_ms")?;

    for (idx, field) in fields.iter().enumerate() {
        let sort_order = i64::try_from(idx).unwrap_or(i64::MAX);
        let (field_type, value_plain, secret_val): (&str, String, Option<&str>) = match &field.value
        {
            CustomFieldValue::Text(s) => ("text", s.clone(), None),
            CustomFieldValue::Hidden(secret) => {
                ("hidden", String::new(), Some(secret.expose_secret()))
            }
            CustomFieldValue::Boolean(b) => (
                "boolean",
                if *b { "true" } else { "false" }.to_owned(),
                None,
            ),
            CustomFieldValue::Linked(target) => ("linked", encode_linked_target(target), None),
        };

        if let Some(cf_id) = existing_ids.remove(&(field.name.clone(), sort_order)) {
            pb.execute(
                "UPDATE item_custom_fields \
                 SET field_type = ?1, label = ?2, value_plain = ?3, sort_order = ?4, updated_at_ms = ?5 \
                 WHERE id = ?6",
                params![
                    field_type,
                    field.name.as_str(),
                    value_plain.as_str(),
                    sort_order,
                    now_i64,
                    cf_id.as_str(),
                ],
            )
            .map_err(StoreError::from_privatebase)?;
            write_secret_text_if_changed(
                vault,
                "item_custom_fields",
                &cf_id,
                "value_secret",
                secret_val,
                true,
            )?;
        } else {
            let cf_id = new_uuid_v7(now_ms)?.to_string();
            pb.execute(
                "INSERT INTO item_custom_fields ( \
                    id, item_id, field_type, label, value_plain, sort_order, updated_at_ms \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    cf_id.as_str(),
                    item_id,
                    field_type,
                    field.name.as_str(),
                    value_plain.as_str(),
                    sort_order,
                    now_i64,
                ],
            )
            .map_err(StoreError::from_privatebase)?;
            write_secret_text_if_changed(
                vault,
                "item_custom_fields",
                &cf_id,
                "value_secret",
                secret_val,
                false,
            )?;
        }
    }

    // Remove custom fields that are no longer present.
    for stale_id in existing_ids.into_values() {
        pb.execute("DELETE FROM item_custom_fields WHERE id = ?1", (&stale_id,))
            .map_err(StoreError::from_privatebase)?;
    }

    Ok(())
}

fn sync_item_passkeys(
    vault: &ArxiphVault,
    item_id: ItemId,
    content: &ItemContent,
    now_ms: u64,
) -> Result<(), StoreError> {
    let item_id_str = item_id.to_string();
    let pb = vault.privatebase();

    let desired_cred_ids: Vec<&[u8]> = match content {
        ItemContent::Login(login) => {
            for pk in &login.passkeys {
                save_passkey(vault, item_id, pk, now_ms)?;
            }
            login
                .passkeys
                .iter()
                .map(|pk| pk.credential_id.as_slice())
                .collect()
        }
        ItemContent::Passkey(pk) => {
            save_passkey(vault, item_id, &pk.passkey, now_ms)?;
            vec![pk.passkey.credential_id.as_slice()]
        }
        _ => Vec::new(),
    };

    if desired_cred_ids.is_empty() {
        pb.execute(
            "DELETE FROM item_passkeys WHERE item_id = ?1",
            (item_id_str.as_str(),),
        )
        .map_err(StoreError::from_privatebase)?;
    } else {
        let existing = pb
            .query(
                "SELECT id, credential_id FROM item_passkeys WHERE item_id = ?1",
                (item_id_str.as_str(),),
            )
            .map_err(StoreError::from_privatebase)?;
        for row in &existing.rows {
            let row_id = row.as_str(0);
            let cred_id = row.as_bytes(1);
            let keep = cred_id.is_some_and(|cid| desired_cred_ids.contains(&cid));
            if !keep && let Some(id) = row_id {
                pb.execute("DELETE FROM item_passkeys WHERE id = ?1", (id,))
                    .map_err(StoreError::from_privatebase)?;
            }
        }
    }
    Ok(())
}

fn sync_item_tags_by_name(
    vault: &ArxiphVault,
    item_id: ItemId,
    tag_names: &[String],
    now_ms: u64,
) -> Result<(), StoreError> {
    let existing = tags::list_tags(vault)?;
    let mut resolved_ids = Vec::with_capacity(tag_names.len());

    for raw_name in tag_names {
        let name = raw_name.trim();
        if name.is_empty() {
            continue;
        }
        if let Some(found) = existing.iter().find(|t| t.name.eq_ignore_ascii_case(name)) {
            if !resolved_ids.contains(&found.id) {
                resolved_ids.push(found.id);
            }
        } else {
            let new_id = new_uuid_v7(now_ms)?;
            let record = TagRecord {
                id: new_id,
                name: name.to_owned(),
                color: None,
                created_at_ms: now_ms,
            };
            tags::upsert_tag(vault, &record)?;
            resolved_ids.push(new_id);
        }
    }

    tags::set_item_tags(vault, item_id, &resolved_ids)
}

fn encode_linked_target(target: &LinkedFieldTarget) -> String {
    serde_json::to_string(target).unwrap_or_default()
}

fn extract_uri_parts(raw: &str) -> (String, String, String) {
    let trimmed = raw.trim();
    let registered_domain = extract_primary_domain(trimmed).unwrap_or_default();
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => (String::new(), trimmed),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed
            .split(']')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    (scheme, host, registered_domain)
}

fn decode_match_type(raw: i64) -> Option<MatchMode> {
    if raw < 0 {
        None
    } else {
        u8::try_from(raw)
            .ok()
            .and_then(MatchMode::from_bitwarden_code)
    }
}

fn load_all_uris(vault: &ArxiphVault) -> Result<BTreeMap<String, Vec<LoginUri>>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT item_id, uri, match_type FROM item_uris ORDER BY item_id ASC, sort_order ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;
    let mut map: BTreeMap<String, Vec<LoginUri>> = BTreeMap::new();
    for row in &res.rows {
        if let (Some(item_id), Some(uri)) = (row.as_str(0), row.as_str(1)) {
            let match_mode = decode_match_type(row.as_i64(2).unwrap_or(-1));
            map.entry(item_id.to_owned())
                .or_default()
                .push(LoginUri::new(uri, match_mode));
        }
    }
    Ok(map)
}

fn load_uris_for_item(vault: &ArxiphVault, item_id: &str) -> Result<Vec<LoginUri>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT uri, match_type FROM item_uris WHERE item_id = ?1 ORDER BY sort_order ASC",
            (item_id,),
        )
        .map_err(StoreError::from_privatebase)?;
    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        if let Some(uri) = row.as_str(0) {
            let match_mode = decode_match_type(row.as_i64(1).unwrap_or(-1));
            out.push(LoginUri::new(uri, match_mode));
        }
    }
    Ok(out)
}

fn decode_attachment_meta_row(row: &QueryRow, offset: usize) -> Result<AttachmentMeta, StoreError> {
    let id_str = row
        .as_str(offset)
        .ok_or_else(|| StoreError::Schema("item_attachments.id is not TEXT".to_owned()))?;
    let id = AttachmentId::parse_str(id_str)
        .map_err(|e| StoreError::Schema(format!("invalid item_attachments.id: {e}")))?;
    let file_name = row.as_str(offset + 1).unwrap_or_default().to_owned();
    let mime_type = row.as_str(offset + 2).map(str::to_owned);
    let size_bytes = i64_to_u64(
        row.as_i64(offset + 3).unwrap_or(0),
        "item_attachments.size_bytes",
    )?;
    let key_ref = row
        .get(offset + 4)
        .and_then(privatebase::blob_ref_from_sql_value)
        .map(|bref| privatebase::blob_id_hex(&bref.blob_id))
        .unwrap_or_else(|| format!("att:{id_str}"));

    Ok(AttachmentMeta {
        id,
        file_name,
        mime_type,
        size_bytes,
        key_ref,
    })
}

fn load_all_attachments(
    vault: &ArxiphVault,
) -> Result<BTreeMap<String, Vec<AttachmentMeta>>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT item_id, id, file_name, media_type, size_bytes, blob_ref \
             FROM item_attachments ORDER BY item_id ASC, created_at_ms ASC, id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;
    let mut map: BTreeMap<String, Vec<AttachmentMeta>> = BTreeMap::new();
    for row in &res.rows {
        if let Some(item_id) = row.as_str(0) {
            let meta = decode_attachment_meta_row(row, 1)?;
            map.entry(item_id.to_owned()).or_default().push(meta);
        }
    }
    Ok(map)
}

pub(crate) fn load_attachments_for_item(
    vault: &ArxiphVault,
    item_id: &str,
) -> Result<Vec<AttachmentMeta>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT id, file_name, media_type, size_bytes, blob_ref \
             FROM item_attachments WHERE item_id = ?1 ORDER BY created_at_ms ASC, id ASC",
            (item_id,),
        )
        .map_err(StoreError::from_privatebase)?;
    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        out.push(decode_attachment_meta_row(row, 0)?);
    }
    Ok(out)
}

fn load_all_passkey_item_ids(vault: &ArxiphVault) -> Result<BTreeSet<String>, StoreError> {
    let res = vault
        .privatebase()
        .query("SELECT DISTINCT item_id FROM item_passkeys", ())
        .map_err(StoreError::from_privatebase)?;
    let mut ids = BTreeSet::new();
    for row in &res.rows {
        if let Some(item_id) = row.as_str(0) {
            ids.insert(item_id.to_owned());
        }
    }
    Ok(ids)
}

fn item_has_passkey(vault: &ArxiphVault, item_id: &str) -> Result<bool, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT 1 FROM item_passkeys WHERE item_id = ?1 LIMIT 1",
            (item_id,),
        )
        .map_err(StoreError::from_privatebase)?;
    Ok(!res.rows.is_empty())
}

fn load_all_item_tag_names(
    vault: &ArxiphVault,
) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT it.item_id, t.name \
             FROM item_tags AS it \
             INNER JOIN tags AS t ON t.id = it.tag_id \
             ORDER BY it.item_id ASC, t.name ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &res.rows {
        if let (Some(item_id), Some(name)) = (row.as_str(0), row.as_str(1)) {
            map.entry(item_id.to_owned())
                .or_default()
                .push(name.to_owned());
        }
    }
    Ok(map)
}

pub(crate) fn load_tag_names_for_item(
    vault: &ArxiphVault,
    item_id: &str,
) -> Result<Vec<String>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT t.name \
             FROM item_tags AS it \
             INNER JOIN tags AS t ON t.id = it.tag_id \
             WHERE it.item_id = ?1 \
             ORDER BY t.name ASC",
            (item_id,),
        )
        .map_err(StoreError::from_privatebase)?;
    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        if let Some(name) = row.as_str(0) {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_uri_parts_handles_web_ip_and_app_schemes() {
        let (scheme, host, domain) = extract_uri_parts("https://login.bbc.co.uk:8443/auth?x=1");
        assert_eq!(scheme, "https");
        assert_eq!(host, "login.bbc.co.uk");
        assert_eq!(domain, "bbc.co.uk");

        let (scheme2, host2, domain2) = extract_uri_parts("androidapp://com.example.bank");
        assert_eq!(scheme2, "androidapp");
        assert_eq!(host2, "com.example.bank");
        assert_eq!(domain2, "");

        let (scheme3, host3, domain3) = extract_uri_parts("https://[::1]:8443/test");
        assert_eq!(scheme3, "https");
        assert_eq!(host3, "::1");
        assert_eq!(domain3, "");
    }
}
