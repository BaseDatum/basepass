// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Preview-before-write commit engine persisting an [`ImportedVaultBundle`] into a
//! [`basepass_store::VaultStore`] (Frozen Seam W2-S5).

use std::collections::{BTreeSet, HashMap};

use basepass_core::ids::FolderId;
use basepass_core::item::{Folder, ItemContent};
use basepass_store::StoreError;
use basepass_store::VaultStore;
use basepass_store::tags::TagRecord;
use uuid::Uuid;

use crate::error::ImportError;
use crate::model::{
    ImportCommitOptions, ImportReport, ImportWarning, ImportedVaultBundle, new_folder_id,
    new_uuid_v7,
};

/// Persist a previously previewed [`ImportedVaultBundle`] into `store`.
///
/// Behavior:
/// - Fails fast with [`StoreError::Locked`] if `store` is locked.
/// - Reuses existing folders/tags by exact name to avoid creating duplicates on re-import.
/// - Respects [`ImportCommitOptions::folders_as_tags`] and [`ImportCommitOptions::target_folder_id`].
/// - Persists stored passkeys via [`VaultStore::save_passkey`] so imported passkeys are
///   immediately indexed for WebAuthn RP lookup.
/// - Persists attachments via [`VaultStore::put_attachment`] directly from in-memory
///   [`basepass_crypto::SecretBytes`] without touching disk.
/// - Reports any Bitwarden organization collections in
///   [`ImportReport::collections_requiring_shared_vaults`] so the caller can create shared vaults.
pub async fn commit_import(
    store: &dyn VaultStore,
    bundle: ImportedVaultBundle,
    options: &ImportCommitOptions,
    now_ms: u64,
) -> Result<ImportReport, ImportError> {
    if store.is_locked() {
        return Err(ImportError::Store(StoreError::Locked));
    }

    let vault_id = store.vault_id();
    let format = bundle.format;
    let mut warnings = bundle.warnings;
    let mut skipped = bundle.skipped;

    // Collect unique organization collections that map to shared vaults.
    let mut collection_seen = BTreeSet::new();
    let mut collections_requiring_shared_vaults = Vec::new();
    for col in &bundle.collections {
        let trimmed = col.name.trim();
        if !trimmed.is_empty() && collection_seen.insert(trimmed.to_owned()) {
            collections_requiring_shared_vaults.push(trimmed.to_owned());
        }
    }
    for imported in &bundle.items {
        for col_name in &imported.collection_names {
            let trimmed = col_name.trim();
            if !trimmed.is_empty() && collection_seen.insert(trimmed.to_owned()) {
                collections_requiring_shared_vaults.push(trimmed.to_owned());
            }
        }
    }

    if !collections_requiring_shared_vaults.is_empty()
        && !warnings
            .iter()
            .any(|w| w.code == "collections_require_shared_vaults")
    {
        warnings.push(ImportWarning {
            code: "collections_require_shared_vaults".to_owned(),
            message: format!(
                "{} organization collection(s) detected; create or link shared vaults to preserve organization sharing boundaries.",
                collections_requiring_shared_vaults.len()
            ),
        });
    }

    // Load existing folders and tags to deduplicate by name.
    let existing_folders = store.list_folders().await?;
    let mut folder_ids_by_name: HashMap<String, FolderId> = existing_folders
        .into_iter()
        .map(|f| (f.name, f.id))
        .collect();

    let existing_tags = store.list_tags().await?;
    let mut tag_ids_by_name: HashMap<String, Uuid> =
        existing_tags.into_iter().map(|t| (t.name, t.id)).collect();

    // Gather every referenced folder name in deterministic order.
    let mut folder_names_to_ensure: Vec<String> = Vec::new();
    let mut seen_folder_names = BTreeSet::new();
    for folder in &bundle.folders {
        let resolved = resolve_folder_path(&folder.name, folder.parent_name.as_deref());
        if !resolved.is_empty() && seen_folder_names.insert(resolved.clone()) {
            folder_names_to_ensure.push(resolved);
        }
    }
    for imported in &bundle.items {
        if let Some(name) = imported.folder_name.as_deref().map(str::trim)
            && !name.is_empty()
            && seen_folder_names.insert(name.to_owned())
        {
            folder_names_to_ensure.push(name.to_owned());
        }
    }

    let mut imported_folders = 0usize;
    if options.folders_as_tags {
        for folder_name in &folder_names_to_ensure {
            ensure_tag(store, &mut tag_ids_by_name, folder_name, now_ms).await?;
        }
    } else {
        for folder_name in &folder_names_to_ensure {
            if !folder_ids_by_name.contains_key(folder_name) {
                let folder = Folder {
                    id: new_folder_id(now_ms)?,
                    vault_id,
                    name: folder_name.clone(),
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                };
                store.upsert_folder(&folder).await?;
                folder_ids_by_name.insert(folder_name.clone(), folder.id);
                imported_folders += 1;
            }
        }
    }

    let mut imported_items = 0usize;
    let mut imported_attachments = 0usize;

    for (idx, mut imported) in bundle.items.into_iter().enumerate() {
        imported.item.metadata.vault_id = vault_id;

        if options.folders_as_tags {
            if let Some(folder_name) = imported.folder_name.as_deref().map(str::trim)
                && !folder_name.is_empty()
                && !imported.item.metadata.tags.iter().any(|t| t == folder_name)
            {
                imported.item.metadata.tags.push(folder_name.to_owned());
            }
            if let Some(target_folder_id) = options.target_folder_id {
                imported.item.metadata.folder_id = Some(target_folder_id);
            }
        } else if let Some(folder_name) = imported.folder_name.as_deref().map(str::trim)
            && !folder_name.is_empty()
        {
            if let Some(&folder_id) = folder_ids_by_name.get(folder_name) {
                imported.item.metadata.folder_id = Some(folder_id);
            }
        } else if let Some(target_folder_id) = options.target_folder_id {
            imported.item.metadata.folder_id = Some(target_folder_id);
        }

        imported.item.sync_metadata_from_payload();

        if let Err(err) = imported.item.validate() {
            skipped.push(crate::model::SkippedItem {
                index: idx,
                source_id: None,
                title: Some(imported.item.metadata.title.clone()),
                reason: format!("item validation failed before commit: {err}"),
            });
            continue;
        }

        let stored_meta = store.put_item(&imported.item, now_ms).await?;

        if !imported.item.metadata.tags.is_empty() {
            let mut tag_ids = Vec::with_capacity(imported.item.metadata.tags.len());
            for tag_name in &imported.item.metadata.tags {
                let trimmed = tag_name.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let tag_id = ensure_tag(store, &mut tag_ids_by_name, trimmed, now_ms).await?;
                if !tag_ids.contains(&tag_id) {
                    tag_ids.push(tag_id);
                }
            }
            if !tag_ids.is_empty() {
                store.set_item_tags(stored_meta.id, &tag_ids).await?;
            }
        }

        match &imported.item.payload.content {
            ItemContent::Login(login) => {
                for passkey in &login.passkeys {
                    store.save_passkey(stored_meta.id, passkey, now_ms).await?;
                }
            }
            ItemContent::Passkey(pk) => {
                store
                    .save_passkey(stored_meta.id, &pk.passkey, now_ms)
                    .await?;
            }
            ItemContent::SecureNote(_)
            | ItemContent::Card(_)
            | ItemContent::Identity(_)
            | ItemContent::SshKey(_)
            | ItemContent::ApiCredential(_) => {}
        }

        for attachment in &imported.attachments {
            store
                .put_attachment(
                    stored_meta.id,
                    &attachment.file_name,
                    attachment.mime_type.as_deref(),
                    &attachment.bytes,
                    now_ms,
                )
                .await?;
            imported_attachments += 1;
        }

        imported_items += 1;
    }

    Ok(ImportReport {
        format,
        imported_items,
        imported_folders,
        imported_attachments,
        collections_requiring_shared_vaults,
        skipped,
        warnings,
    })
}

async fn ensure_tag(
    store: &dyn VaultStore,
    tag_ids_by_name: &mut HashMap<String, Uuid>,
    name: &str,
    now_ms: u64,
) -> Result<Uuid, ImportError> {
    if let Some(&existing_id) = tag_ids_by_name.get(name) {
        return Ok(existing_id);
    }
    let id = new_uuid_v7(now_ms)?;
    let record = TagRecord {
        id,
        name: name.to_owned(),
        color: None,
        created_at_ms: now_ms,
    };
    store.upsert_tag(&record).await?;
    tag_ids_by_name.insert(name.to_owned(), id);
    Ok(id)
}

fn resolve_folder_path(name: &str, parent_name: Option<&str>) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match parent_name.map(str::trim).filter(|p| !p.is_empty()) {
        Some(parent) => {
            let prefix = format!("{parent}/");
            if trimmed.starts_with(&prefix) {
                trimmed.to_owned()
            } else {
                format!("{parent}/{trimmed}")
            }
        }
        None => trimmed.to_owned(),
    }
}
