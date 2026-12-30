// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Generic CSV importer with flexible header normalization and extra-column preservation
//! (Frozen Seam W2-S5, BP-20).

use std::collections::BTreeSet;

use basepass_core::ItemType;
use basepass_core::ids::VaultId;
use basepass_core::item::{
    CustomField, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, NoteFormat,
    SecureNoteItem, VaultItem,
};
use basepass_core::uri::extract_primary_domain;
use basepass_crypto::secret::SecretString;

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{
    ImportFormat, ImportWarning, ImportedFolder, ImportedItem, ImportedVaultBundle, SkippedItem,
    new_item_id,
};
use crate::util::{parse_totp, strip_utf8_bom};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnKind {
    Title,
    Url,
    Username,
    Password,
    Totp,
    Notes,
    Folder,
    Tags,
    Favorite,
    Extra,
}

/// Parse a generic CSV credential export strictly in memory.
///
/// Recognizes common column header synonyms (`title`/`name`, `url`/`website`, `username`/`email`,
/// `password`/`pass`, `totp`/`otp`, `notes`/`comments`, `folder`/`group`, `tags`, `favorite`),
/// auto-detects comma/semicolon/tab delimiters, preserves unrecognized non-empty columns as
/// text [`CustomField`]s, and promotes notes-only rows to [`ItemType::SecureNote`].
pub fn parse_generic_csv(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_generic_csv_with_limits(bytes, vault_id, now_ms, ImportLimits::default())
}

pub(crate) fn parse_generic_csv_with_limits(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    limits.check_input_len(bytes.len(), ImportFormat::GenericCsv)?;
    let data = strip_utf8_bom(bytes);
    if data.iter().all(u8::is_ascii_whitespace) {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::GenericCsv,
            detail: "empty CSV input".to_owned(),
        });
    }

    let delimiter = detect_delimiter(data);
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .delimiter(delimiter)
        .from_reader(data);

    let headers: Vec<String> = reader
        .headers()
        .map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::GenericCsv,
            detail: format!("failed to parse CSV header: {err}"),
        })?
        .iter()
        .map(|h| h.trim().to_owned())
        .collect();

    if headers.is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::GenericCsv,
            detail: "CSV header row is empty".to_owned(),
        });
    }

    let column_kinds: Vec<ColumnKind> = headers.iter().map(|h| classify_header(h)).collect();
    let has_credential_column = column_kinds.iter().any(|k| {
        matches!(
            k,
            ColumnKind::Title
                | ColumnKind::Url
                | ColumnKind::Username
                | ColumnKind::Password
                | ColumnKind::Totp
                | ColumnKind::Notes
        )
    });

    if !has_credential_column {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::GenericCsv,
            detail: "CSV header does not contain any recognized credential columns (title, url, username, password, totp, notes)".to_owned(),
        });
    }

    let mut folders = Vec::new();
    let mut seen_folders = BTreeSet::new();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut processed_entries = 0usize;

    for (row_idx, result) in reader.records().enumerate() {
        let record = result.map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::GenericCsv,
            detail: format!("CSV parse error at record {}: {err}", row_idx + 1),
        })?;

        if record.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }

        processed_entries = processed_entries.saturating_add(1);
        limits.check_entry_count(processed_entries, ImportFormat::GenericCsv)?;

        let mut title: Option<String> = None;
        let mut uris: Vec<LoginUri> = Vec::new();
        let mut username: Option<String> = None;
        let mut password: Option<SecretString> = None;
        let mut raw_totp: Option<String> = None;
        let mut notes_parts: Vec<String> = Vec::new();
        let mut folder_name: Option<String> = None;
        let mut tags: Vec<String> = Vec::new();
        let mut favorite = false;
        let mut extra_fields: Vec<CustomField> = Vec::new();

        for (col_idx, raw_val) in record.iter().enumerate() {
            let Some(&kind) = column_kinds.get(col_idx) else {
                continue;
            };
            let trimmed = raw_val.trim();
            if trimmed.is_empty() {
                continue;
            }

            match kind {
                ColumnKind::Title => {
                    if title.is_none() {
                        title = Some(trimmed.to_owned());
                    }
                }
                ColumnKind::Url => {
                    for part in split_multi_uri(trimmed) {
                        uris.push(LoginUri::new(part, None));
                    }
                }
                ColumnKind::Username => {
                    if username.is_none() {
                        username = Some(trimmed.to_owned());
                    }
                }
                ColumnKind::Password => {
                    if password.is_none() {
                        password = Some(SecretString::from(raw_val.to_owned()));
                    }
                }
                ColumnKind::Totp => {
                    if raw_totp.is_none() {
                        raw_totp = Some(trimmed.to_owned());
                    }
                }
                ColumnKind::Notes => {
                    notes_parts.push(raw_val.to_owned());
                }
                ColumnKind::Folder => {
                    if folder_name.is_none() {
                        let name = trimmed.to_owned();
                        if seen_folders.insert(name.clone()) {
                            limits.check_group_count(
                                folders.len().saturating_add(1),
                                ImportFormat::GenericCsv,
                            )?;
                            let parent_name = name
                                .rsplit_once('/')
                                .map(|(p, _)| p.trim().to_owned())
                                .filter(|p| !p.is_empty());
                            folders.push(ImportedFolder {
                                source_id: None,
                                name: name.clone(),
                                parent_name,
                            });
                        }
                        folder_name = Some(name);
                    }
                }
                ColumnKind::Tags => {
                    for tag in trimmed.split([',', ';']) {
                        let t = tag.trim();
                        if !t.is_empty() && !tags.iter().any(|existing| existing == t) {
                            tags.push(t.to_owned());
                        }
                    }
                }
                ColumnKind::Favorite => {
                    if trimmed == "1"
                        || trimmed.eq_ignore_ascii_case("true")
                        || trimmed.eq_ignore_ascii_case("yes")
                    {
                        favorite = true;
                    }
                }
                ColumnKind::Extra => {
                    let header_name = headers
                        .get(col_idx)
                        .filter(|h| !h.is_empty())
                        .cloned()
                        .unwrap_or_else(|| format!("Column {}", col_idx + 1));
                    extra_fields.push(CustomField::text(header_name, trimmed));
                }
            }
        }

        let resolved_title = title
            .or_else(|| uris.first().and_then(|u| extract_primary_domain(&u.uri)))
            .or_else(|| uris.first().map(|u| u.uri.clone()))
            .or_else(|| username.clone())
            .unwrap_or_else(|| {
                warnings.push(ImportWarning {
                    code: "inferred_title".to_owned(),
                    message: format!(
                        "generic CSV row {} had no title, URL, or username; defaulted to 'Imported Item {}'",
                        row_idx + 1,
                        row_idx + 1
                    ),
                });
                format!("Imported Item {}", row_idx + 1)
            });

        let combined_notes = if notes_parts.is_empty() {
            None
        } else {
            Some(SecretString::from(notes_parts.join("\n")))
        };

        let is_note_only = username.is_none()
            && password.is_none()
            && uris.is_empty()
            && raw_totp.is_none()
            && combined_notes.is_some();

        let (item_type, content, item_notes) = if is_note_only {
            (
                ItemType::SecureNote,
                ItemContent::SecureNote(SecureNoteItem {
                    body: combined_notes.unwrap_or_else(|| SecretString::from(String::new())),
                    format: NoteFormat::PlainText,
                }),
                None,
            )
        } else {
            let totp = raw_totp.as_deref().and_then(|s| {
                match parse_totp(s, Some(&resolved_title), username.as_deref()) {
                    Ok(secret) => Some(secret),
                    Err(err) => {
                        warnings.push(ImportWarning {
                            code: "invalid_totp".to_owned(),
                            message: format!(
                                "generic CSV row {} TOTP could not be parsed ({err}); omitted",
                                row_idx + 1
                            ),
                        });
                        None
                    }
                }
            });

            (
                ItemType::Login,
                ItemContent::Login(Box::new(LoginItem {
                    username,
                    password,
                    uris,
                    totp,
                    passkeys: Vec::new(),
                    password_history: Vec::new(),
                })),
                combined_notes,
            )
        };

        let mut payload = ItemPayload::new(content);
        payload.notes = item_notes;
        payload.custom_fields = extra_fields;

        let item_id = new_item_id(now_ms)?;
        let mut metadata = ItemMetadata::new(item_id, vault_id, item_type, &resolved_title, now_ms);
        metadata.favorite = favorite;
        metadata.tags = tags;

        let mut vault_item = match VaultItem::new(metadata, payload) {
            Ok(item) => item,
            Err(err) => {
                skipped.push(SkippedItem {
                    index: row_idx,
                    source_id: None,
                    title: Some(resolved_title),
                    reason: format!("item validation failed: {err}"),
                });
                continue;
            }
        };
        vault_item.sync_metadata_from_payload();

        items.push(ImportedItem {
            item: vault_item,
            folder_name,
            collection_names: Vec::new(),
            attachments: Vec::new(),
        });
    }

    Ok(ImportedVaultBundle {
        format: ImportFormat::GenericCsv,
        folders,
        collections: Vec::new(),
        items,
        skipped,
        warnings,
    })
}

fn detect_delimiter(data: &[u8]) -> u8 {
    let first_line = data
        .split(|&b| b == b'\n' || b == b'\r')
        .find(|line| !line.is_empty())
        .unwrap_or(data);
    let commas = first_line.iter().filter(|&&b| b == b',').count();
    let semicolons = first_line.iter().filter(|&&b| b == b';').count();
    let tabs = first_line.iter().filter(|&&b| b == b'\t').count();

    if commas == 0 && tabs > 0 && tabs >= semicolons {
        b'\t'
    } else if commas == 0 && semicolons > 0 {
        b';'
    } else {
        b','
    }
}

fn classify_header(raw: &str) -> ColumnKind {
    let normalized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    match normalized.as_str() {
        "title" | "name" | "label" | "site" | "service" | "account" | "entry" | "itemname" => {
            ColumnKind::Title
        }
        "url" | "uri" | "website" | "web" | "siteurl" | "loginuri" | "loginurl" | "origin"
        | "host" | "domain" | "urls" => ColumnKind::Url,
        "username" | "user" | "login" | "loginusername" | "email" | "userid" | "accountname"
        | "loginid" => ColumnKind::Username,
        "password" | "pass" | "pwd" | "loginpassword" | "secret" | "passphrase" => {
            ColumnKind::Password
        }
        "totp" | "otp" | "otpauth" | "2fa" | "mfa" | "logintotp" | "totpsecret"
        | "onetimepassword" | "otpurl" => ColumnKind::Totp,
        "notes" | "note" | "comment" | "comments" | "description" | "memo" | "extra" => {
            ColumnKind::Notes
        }
        "folder" | "group" | "category" | "grouping" | "vault" | "path" => ColumnKind::Folder,
        "tags" | "tag" | "labels" => ColumnKind::Tags,
        "favorite" | "favourite" | "starred" | "pinned" => ColumnKind::Favorite,
        _ => ColumnKind::Extra,
    }
}

fn split_multi_uri(raw: &str) -> Vec<&str> {
    raw.split(['\n', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}
