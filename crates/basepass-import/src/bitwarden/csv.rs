// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bitwarden personal and organization `.csv` vault importer.
//!
//! Supports both canonical Bitwarden CSV layouts:
//! - Personal: `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`
//! - Organization: `collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`

use std::collections::{BTreeSet, HashMap};

use basepass_core::ItemType;
use basepass_core::ids::VaultId;
use basepass_core::item::{
    CustomField, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, NoteFormat,
    SecureNoteItem, VaultItem,
};
use basepass_crypto::secret::SecretString;

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{
    ImportFormat, ImportWarning, ImportedCollection, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem, new_item_id,
};

use crate::util::{parse_totp, strip_utf8_bom};

use super::json::extract_nested_parent;

/// Parse a Bitwarden personal or organization `.csv` export strictly in memory.
pub fn parse_bitwarden_csv(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_bitwarden_csv_with_limits(bytes, vault_id, now_ms, ImportLimits::default())
}

pub(crate) fn parse_bitwarden_csv_with_limits(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    limits.check_input_len(bytes.len(), ImportFormat::BitwardenCsv)?;
    let data = strip_utf8_bom(bytes);
    if data.iter().all(u8::is_ascii_whitespace) {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::BitwardenCsv,
            detail: "empty CSV input".to_owned(),
        });
    }

    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(data);

    let headers = reader
        .headers()
        .map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::BitwardenCsv,
            detail: format!("failed to parse CSV header: {err}"),
        })?;

    let mut col_index: HashMap<String, usize> = HashMap::new();
    for (idx, name) in headers.iter().enumerate() {
        col_index.insert(name.trim().to_ascii_lowercase(), idx);
    }

    // Require canonical Bitwarden header signature (`type` and `name`, plus either `login_password`
    // or `login_username` or `notes` or `folder` or `collections`).
    if !col_index.contains_key("type") || !col_index.contains_key("name") {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::BitwardenCsv,
            detail: "missing required Bitwarden CSV header columns ('type', 'name')".to_owned(),
        });
    }

    let idx_folder = col_index.get("folder").copied();
    let idx_collections = col_index.get("collections").copied();
    let idx_favorite = col_index.get("favorite").copied();
    let idx_type = col_index.get("type").copied();
    let idx_name = col_index.get("name").copied();
    let idx_notes = col_index.get("notes").copied();
    let idx_fields = col_index.get("fields").copied();
    let idx_reprompt = col_index.get("reprompt").copied();
    let idx_login_uri = col_index.get("login_uri").copied();
    let idx_login_username = col_index.get("login_username").copied();
    let idx_login_password = col_index.get("login_password").copied();
    let idx_login_totp = col_index.get("login_totp").copied();

    let mut folders = Vec::new();
    let mut seen_folders = BTreeSet::new();
    let mut collections = Vec::new();
    let mut seen_collections = BTreeSet::new();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut processed_entries = 0usize;

    for (row_idx, result) in reader.records().enumerate() {
        let record = result.map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::BitwardenCsv,
            detail: format!("CSV parse error at record {}: {err}", row_idx + 1),
        })?;

        if record.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }

        processed_entries = processed_entries.saturating_add(1);
        limits.check_entry_count(processed_entries, ImportFormat::BitwardenCsv)?;

        let item_type_raw = cell_trimmed(&record, idx_type).unwrap_or("");
        let raw_title = cell_trimmed(&record, idx_name).map(str::to_owned);

        let item_type = match item_type_raw.to_ascii_lowercase().as_str() {
            "login" => ItemType::Login,
            "note" | "secure_note" | "securenote" => ItemType::SecureNote,
            other => {
                skipped.push(SkippedItem {
                    index: row_idx,
                    source_id: None,
                    title: raw_title,
                    reason: format!("unsupported Bitwarden CSV item type '{other}'"),
                });
                continue;
            }
        };

        let title = match raw_title {
            Some(t) if !t.is_empty() => t,
            _ => {
                warnings.push(ImportWarning {
                    code: "missing_item_title".to_owned(),
                    message: format!(
                        "Bitwarden CSV row {} had no name; defaulted to '(Untitled)'",
                        row_idx + 1
                    ),
                });
                "(Untitled)".to_owned()
            }
        };

        let folder_name = match cell_trimmed(&record, idx_folder).filter(|s| !s.is_empty()) {
            Some(name) => {
                if seen_folders.insert(name.to_owned()) {
                    let next_groups = folders
                        .len()
                        .saturating_add(collections.len())
                        .saturating_add(1);
                    limits.check_group_count(next_groups, ImportFormat::BitwardenCsv)?;
                    folders.push(ImportedFolder {
                        source_id: None,
                        name: name.to_owned(),
                        parent_name: extract_nested_parent(name),
                    });
                }
                Some(name.to_owned())
            }
            None => None,
        };

        let mut collection_names = Vec::new();
        if let Some(raw_cols) = cell_trimmed(&record, idx_collections) {
            for part in raw_cols.split(',') {
                let col_name = part.trim();
                if col_name.is_empty() {
                    continue;
                }
                if seen_collections.insert(col_name.to_owned()) {
                    let next_groups = folders
                        .len()
                        .saturating_add(collections.len())
                        .saturating_add(1);
                    limits.check_group_count(next_groups, ImportFormat::BitwardenCsv)?;
                    collections.push(ImportedCollection {
                        source_id: None,
                        name: col_name.to_owned(),
                        organization_id: None,
                    });
                }
                if !collection_names.iter().any(|c| c == col_name) {
                    collection_names.push(col_name.to_owned());
                }
            }
        }

        let favorite = cell_trimmed(&record, idx_favorite).is_some_and(parse_csv_bool);
        let reprompt = cell_trimmed(&record, idx_reprompt).is_some_and(parse_csv_bool);
        let raw_notes = cell_raw(&record, idx_notes).filter(|s| !s.is_empty());
        let custom_fields = cell_raw(&record, idx_fields)
            .map(parse_bitwarden_csv_fields)
            .unwrap_or_default();

        let (content, item_notes) = match item_type {
            ItemType::Login => {
                let username = cell_trimmed(&record, idx_login_username)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let password = cell_raw(&record, idx_login_password)
                    .filter(|s| !s.is_empty())
                    .map(|s| SecretString::from(s.to_owned()));

                let mut uris = Vec::new();
                if let Some(raw_uris) = cell_trimmed(&record, idx_login_uri) {
                    for part in raw_uris.split(',') {
                        let uri = part.trim();
                        if !uri.is_empty() {
                            uris.push(LoginUri::new(uri, None));
                        }
                    }
                }

                let totp = cell_trimmed(&record, idx_login_totp)
                    .filter(|s| !s.is_empty())
                    .and_then(|raw_totp| {
                        match parse_totp(raw_totp, Some(&title), username.as_deref()) {
                            Ok(secret) => Some(secret),
                            Err(err) => {
                                warnings.push(ImportWarning {
                                    code: "invalid_totp".to_owned(),
                                    message: format!(
                                        "Bitwarden CSV row {} TOTP could not be parsed ({err}); omitted",
                                        row_idx + 1
                                    ),
                                });
                                None
                            }
                        }
                    });

                let login = LoginItem {
                    username,
                    password,
                    uris,
                    totp,
                    passkeys: Vec::new(),
                    password_history: Vec::new(),
                };
                (
                    ItemContent::Login(Box::new(login)),
                    raw_notes.map(|s| SecretString::from(s.to_owned())),
                )
            }
            ItemType::SecureNote => (
                ItemContent::SecureNote(SecureNoteItem {
                    body: SecretString::from(raw_notes.unwrap_or_default().to_owned()),
                    format: NoteFormat::PlainText,
                }),
                None,
            ),
            _ => continue,
        };

        let mut payload = ItemPayload::new(content);
        payload.notes = item_notes;
        payload.custom_fields = custom_fields;

        let item_id = new_item_id(now_ms)?;
        let mut metadata = ItemMetadata::new(item_id, vault_id, item_type, &title, now_ms);
        metadata.favorite = favorite;
        metadata.reprompt = reprompt;

        let mut vault_item = match VaultItem::new(metadata, payload) {
            Ok(item) => item,
            Err(err) => {
                skipped.push(SkippedItem {
                    index: row_idx,
                    source_id: None,
                    title: Some(title),
                    reason: format!("item validation failed: {err}"),
                });
                continue;
            }
        };
        vault_item.sync_metadata_from_payload();

        items.push(ImportedItem {
            item: vault_item,
            folder_name,
            collection_names,
            attachments: Vec::new(),
        });
    }

    Ok(ImportedVaultBundle {
        format: ImportFormat::BitwardenCsv,
        folders,
        collections,
        items,
        skipped,
        warnings,
    })
}

fn cell_raw(record: &csv::StringRecord, idx: Option<usize>) -> Option<&str> {
    record.get(idx?)
}

fn cell_trimmed(record: &csv::StringRecord, idx: Option<usize>) -> Option<&str> {
    let val = record.get(idx?)?.trim();
    if val.is_empty() { None } else { Some(val) }
}

fn parse_csv_bool(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
}

/// Parse Bitwarden's newline-delimited `Name: Value` custom field CSV column.
fn parse_bitwarden_csv_fields(raw: &str) -> Vec<CustomField> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let field_name = name.trim();
            if !field_name.is_empty() {
                out.push(CustomField::text(field_name, val.trim()));
            }
        } else {
            out.push(CustomField::text("Field", trimmed));
        }
    }
    out
}
