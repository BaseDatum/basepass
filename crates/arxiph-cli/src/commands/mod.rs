// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CLI command handlers for `arx` (`unlock`, `lock`, `status`, `list`, `get`, `add`, `edit`,
//! `read`, `inject`, `run`, `health`, `import`, `export`, `sends`, `requests`, and `completions`).

pub mod account;
pub mod completions;
pub mod contacts;
pub mod emergency;
pub mod env_hook;
pub mod generate;
pub mod handle;
pub mod health;
pub mod inject;
pub mod items;
pub mod org;
pub mod passkey;
pub mod portability;
pub mod recovery;
pub mod requests;
pub mod run_cmd;
pub mod secret_ref;
pub mod sends;
pub mod share;
pub mod shared;
pub mod ssh;
pub mod sync;
pub mod travel;
pub mod vault;

use arxiph_core::ItemType;
use arxiph_core::ids::{FolderId, ItemId};
use arxiph_core::item::ItemMetadata;
use arxiph_store::{ArxiphVault, ItemFilter, TagRecord, VaultStore as _};
use uuid::Uuid;

use crate::exit::CliError;
use crate::session::generate_uuid_v7;

/// Canonical masked secret placeholder displayed by default when `--reveal` / `--field` is absent.
pub const MASKED_SECRET: &str = "••••••••";

/// Parse a CLI `--type` argument into a canonical [`ItemType`].
pub fn parse_item_type(raw: &str) -> Result<ItemType, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "login" => Ok(ItemType::Login),
        "note" | "secure_note" | "secure-note" | "securenote" => Ok(ItemType::SecureNote),
        "card" | "payment_card" | "payment-card" => Ok(ItemType::Card),
        "identity" | "id" => Ok(ItemType::Identity),
        "ssh" | "ssh_key" | "ssh-key" | "sshkey" => Ok(ItemType::SshKey),
        "api" | "api_credential" | "api-credential" | "apicredential" => {
            Ok(ItemType::ApiCredential)
        }
        "passkey" => Ok(ItemType::Passkey),
        other => Err(CliError::usage(format!(
            "unknown item type '{other}'; expected one of: login, note, card, identity, ssh, api, passkey"
        ))),
    }
}

/// Resolve a `--folder <NAME_OR_ID>` selector against active folders in `vault`.
pub async fn resolve_folder_id(vault: &ArxiphVault, selector: &str) -> Result<FolderId, CliError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("--folder must not be empty"));
    }

    if let Ok(id) = FolderId::parse_str(trimmed) {
        return Ok(id);
    }

    let folders = vault.list_folders().await?;
    let matches: Vec<&arxiph_core::item::Folder> = folders
        .iter()
        .filter(|f| f.name.eq_ignore_ascii_case(trimmed))
        .collect();

    match matches.as_slice() {
        [only] => Ok(only.id),
        [] => Err(CliError::not_found(format!(
            "folder '{trimmed}' was not found"
        ))),
        many => {
            let ids = many
                .iter()
                .map(|f| f.id.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(CliError::usage(format!(
                "multiple folders match '{trimmed}'; specify a folder UUID instead ({ids})"
            )))
        }
    }
}

/// Resolve tag names against `vault`, creating missing tag definitions so `set_item_tags`
/// persists canonical `tags` / `item_tags` rows.
pub async fn resolve_or_create_tag_ids(
    vault: &ArxiphVault,
    tag_names: &[String],
    now_ms: u64,
) -> Result<(Vec<Uuid>, Vec<String>), CliError> {
    let mut existing = vault.list_tags().await?;
    let mut ids = Vec::new();
    let mut normalized_names = Vec::new();

    for raw in tag_names {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        if normalized_names
            .iter()
            .any(|seen: &String| seen.eq_ignore_ascii_case(name))
        {
            continue;
        }

        if let Some(found) = existing.iter().find(|t| t.name.eq_ignore_ascii_case(name)) {
            ids.push(found.id);
            normalized_names.push(found.name.clone());
        } else {
            let new_id = generate_uuid_v7(now_ms)?;
            let record = TagRecord {
                id: new_id,
                name: name.to_owned(),
                color: None,
                created_at_ms: now_ms,
            };
            vault.upsert_tag(&record).await?;
            ids.push(new_id);
            normalized_names.push(record.name.clone());
            existing.push(record);
        }
    }

    Ok((ids, normalized_names))
}

/// Resolve an item selector (`<ID_OR_TITLE>`) to a single [`ItemId`].
///
/// Resolution priority:
/// 1. Exact UUID parse (`ItemId::parse_str`).
/// 2. Case-insensitive exact title match among active items (then trashed if none active).
/// 3. Unique case-insensitive title prefix/substring match among active items.
pub async fn resolve_item_id(vault: &ArxiphVault, selector: &str) -> Result<ItemId, CliError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("item ID or title must not be empty"));
    }

    if let Ok(id) = ItemId::parse_str(trimmed) {
        return Ok(id);
    }

    let active = vault.list_items(&ItemFilter::default()).await?;
    let exact: Vec<&ItemMetadata> = active
        .iter()
        .filter(|m| m.title.eq_ignore_ascii_case(trimmed))
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0].id);
    }
    if exact.len() > 1 {
        let ids = exact
            .iter()
            .map(|m| format!("{} ({})", m.title, m.id))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(CliError::usage(format!(
            "multiple items match title '{trimmed}'; specify an item UUID instead: {ids}"
        )));
    }

    let needle = trimmed.to_ascii_lowercase();
    let partial: Vec<&ItemMetadata> = active
        .iter()
        .filter(|m| m.title.to_ascii_lowercase().contains(&needle))
        .collect();
    if partial.len() == 1 {
        return Ok(partial[0].id);
    }
    if partial.len() > 1 {
        let ids = partial
            .iter()
            .take(5)
            .map(|m| format!("{} ({})", m.title, m.id))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(CliError::usage(format!(
            "ambiguous item title '{trimmed}' matched {} items; specify an item UUID: {ids}",
            partial.len()
        )));
    }

    Err(CliError::not_found(format!(
        "item '{trimmed}' was not found"
    )))
}
