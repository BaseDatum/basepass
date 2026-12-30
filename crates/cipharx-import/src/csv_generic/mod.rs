// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Generic CSV importer with flexible header normalization and extra-column preservation
//! (Frozen Seam W2-S5, BP-20).

use std::collections::BTreeSet;

use cipharx_core::ItemType;
use cipharx_core::ids::VaultId;
use cipharx_core::item::{
    CustomField, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, NoteFormat,
    SecureNoteItem, VaultItem,
};
use cipharx_core::uri::extract_primary_domain;
use cipharx_crypto::secret::SecretString;
use serde::{Deserialize, Serialize};

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{
    ImportFormat, ImportWarning, ImportedFolder, ImportedItem, ImportedVaultBundle, SkippedItem,
    new_item_id,
};
use crate::util::{parse_totp, strip_utf8_bom};

/// Redacted placeholder used in [`CsvColumnMappingPreview::sample_rows`] for secret columns
/// (`Password` and `Totp`) so plaintext secrets never enter UI preview buffers.
pub const CSV_PREVIEW_SECRET_MASK: &str = "••••••••";

/// Target CiphArx field for one column of a generic CSV export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvColumnKind {
    Title,
    Url,
    Username,
    Password,
    Totp,
    Notes,
    Folder,
    Tags,
    Favorite,
    CustomField,
    Ignore,
}

impl CsvColumnKind {
    /// All selectable column mapping targets in UI display order.
    pub const ALL: [Self; 11] = [
        Self::Title,
        Self::Url,
        Self::Username,
        Self::Password,
        Self::Totp,
        Self::Notes,
        Self::Folder,
        Self::Tags,
        Self::Favorite,
        Self::CustomField,
        Self::Ignore,
    ];

    /// Human-readable label for column-mapping preview controls.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Title => "Title",
            Self::Url => "URL",
            Self::Username => "Username",
            Self::Password => "Password",
            Self::Totp => "TOTP",
            Self::Notes => "Notes",
            Self::Folder => "Folder",
            Self::Tags => "Tags",
            Self::Favorite => "Favorite",
            Self::CustomField => "Custom field",
            Self::Ignore => "Skip",
        }
    }

    /// Cycle to the next target field (used by interactive column-mapping toggles).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Title => Self::Url,
            Self::Url => Self::Username,
            Self::Username => Self::Password,
            Self::Password => Self::Totp,
            Self::Totp => Self::Notes,
            Self::Notes => Self::Folder,
            Self::Folder => Self::Tags,
            Self::Tags => Self::Favorite,
            Self::Favorite => Self::CustomField,
            Self::CustomField => Self::Ignore,
            Self::Ignore => Self::Title,
        }
    }

    /// Returns `true` when this column maps to a core credential/note field.
    #[must_use]
    pub const fn is_credential_column(self) -> bool {
        matches!(
            self,
            Self::Title | Self::Url | Self::Username | Self::Password | Self::Totp | Self::Notes
        )
    }

    /// Returns `true` when sample cells in this column must be masked in previews.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Password | Self::Totp)
    }
}

/// Non-secret structural preview of a generic CSV file showing detected headers, auto-mapped
/// [`CsvColumnKind`]s, and up to three sample rows with secret columns masked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsvColumnMappingPreview {
    pub delimiter: char,
    pub headers: Vec<String>,
    pub column_kinds: Vec<CsvColumnKind>,
    pub sample_rows: Vec<Vec<String>>,
    pub total_rows: usize,
}

impl CsvColumnMappingPreview {
    /// Human-readable delimiter description (`comma`, `semicolon`, or `tab`).
    #[must_use]
    pub const fn delimiter_label(&self) -> &'static str {
        match self.delimiter {
            ';' => "semicolon",
            '\t' => "tab",
            _ => "comma",
        }
    }
}

/// Inspect a generic CSV export in memory to build a non-secret [`CsvColumnMappingPreview`]
/// (headers, auto-detected [`CsvColumnKind`]s, masked sample cells, and total row count).
pub fn inspect_generic_csv(bytes: &[u8]) -> Result<CsvColumnMappingPreview, ImportError> {
    inspect_generic_csv_with_limits(bytes, None, ImportLimits::default())
}

/// Inspect a generic CSV export with an optional caller-supplied column mapping override
/// (used when the user remaps a column in the UI so secret masking follows the updated mapping).
pub fn inspect_generic_csv_with_mapping(
    bytes: &[u8],
    override_mapping: Option<&[CsvColumnKind]>,
) -> Result<CsvColumnMappingPreview, ImportError> {
    inspect_generic_csv_with_limits(bytes, override_mapping, ImportLimits::default())
}

fn inspect_generic_csv_with_limits(
    bytes: &[u8],
    override_mapping: Option<&[CsvColumnKind]>,
    limits: ImportLimits,
) -> Result<CsvColumnMappingPreview, ImportError> {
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

    let column_kinds: Vec<CsvColumnKind> = headers
        .iter()
        .enumerate()
        .map(|(idx, h)| {
            override_mapping
                .and_then(|m| m.get(idx).copied())
                .unwrap_or_else(|| classify_header(h))
        })
        .collect();

    let mut sample_rows = Vec::new();
    let mut total_rows = 0usize;

    for (row_idx, result) in reader.records().enumerate() {
        let record = result.map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::GenericCsv,
            detail: format!("CSV parse error at record {}: {err}", row_idx + 1),
        })?;
        if record.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        total_rows = total_rows.saturating_add(1);
        limits.check_entry_count(total_rows, ImportFormat::GenericCsv)?;

        if sample_rows.len() < 3 {
            let mut row_cells = Vec::with_capacity(headers.len());
            for (col_idx, kind) in column_kinds.iter().enumerate() {
                let raw = record.get(col_idx).unwrap_or("").trim();
                let display = if raw.is_empty() {
                    String::new()
                } else if kind.is_secret() {
                    CSV_PREVIEW_SECRET_MASK.to_owned()
                } else {
                    truncate_preview_cell(raw, 48)
                };
                row_cells.push(display);
            }
            sample_rows.push(row_cells);
        }
    }

    Ok(CsvColumnMappingPreview {
        delimiter: char::from(delimiter),
        headers,
        column_kinds,
        sample_rows,
        total_rows,
    })
}

fn truncate_preview_cell(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}…")
    } else {
        truncated
    }
}

/// Parse a generic CSV credential export strictly in memory using automatic header detection.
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
    parse_generic_csv_with_mapping_and_limits(
        bytes,
        None,
        vault_id,
        now_ms,
        ImportLimits::default(),
    )
}

/// Parse a generic CSV credential export strictly in memory using a caller-supplied column
/// mapping (e.g., after the user adjusts mapped columns in the onboarding column-mapping preview).
pub fn parse_generic_csv_with_mapping(
    bytes: &[u8],
    mapping: &[CsvColumnKind],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_generic_csv_with_mapping_and_limits(
        bytes,
        Some(mapping),
        vault_id,
        now_ms,
        ImportLimits::default(),
    )
}

#[allow(dead_code)]
pub(crate) fn parse_generic_csv_with_limits(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_generic_csv_with_mapping_and_limits(bytes, None, vault_id, now_ms, limits)
}

fn parse_generic_csv_with_mapping_and_limits(
    bytes: &[u8],
    override_mapping: Option<&[CsvColumnKind]>,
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

    let column_kinds: Vec<CsvColumnKind> = headers
        .iter()
        .enumerate()
        .map(|(idx, h)| {
            override_mapping
                .and_then(|m| m.get(idx).copied())
                .unwrap_or_else(|| classify_header(h))
        })
        .collect();
    let has_credential_column = column_kinds.iter().any(|k| k.is_credential_column());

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
                CsvColumnKind::Title => {
                    if title.is_none() {
                        title = Some(trimmed.to_owned());
                    }
                }
                CsvColumnKind::Url => {
                    for part in split_multi_uri(trimmed) {
                        uris.push(LoginUri::new(part, None));
                    }
                }
                CsvColumnKind::Username => {
                    if username.is_none() {
                        username = Some(trimmed.to_owned());
                    }
                }
                CsvColumnKind::Password => {
                    if password.is_none() {
                        password = Some(SecretString::from(raw_val.to_owned()));
                    }
                }
                CsvColumnKind::Totp => {
                    if raw_totp.is_none() {
                        raw_totp = Some(trimmed.to_owned());
                    }
                }
                CsvColumnKind::Notes => {
                    notes_parts.push(raw_val.to_owned());
                }
                CsvColumnKind::Folder => {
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
                CsvColumnKind::Tags => {
                    for tag in trimmed.split([',', ';']) {
                        let t = tag.trim();
                        if !t.is_empty() && !tags.iter().any(|existing| existing == t) {
                            tags.push(t.to_owned());
                        }
                    }
                }
                CsvColumnKind::Favorite => {
                    if trimmed == "1"
                        || trimmed.eq_ignore_ascii_case("true")
                        || trimmed.eq_ignore_ascii_case("yes")
                    {
                        favorite = true;
                    }
                }
                CsvColumnKind::CustomField => {
                    let header_name = headers
                        .get(col_idx)
                        .filter(|h| !h.is_empty())
                        .cloned()
                        .unwrap_or_else(|| format!("Column {}", col_idx + 1));
                    extra_fields.push(CustomField::text(header_name, trimmed));
                }
                CsvColumnKind::Ignore => {}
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

pub(crate) fn classify_header(raw: &str) -> CsvColumnKind {
    let normalized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    match normalized.as_str() {
        "title" | "name" | "label" | "site" | "service" | "account" | "entry" | "itemname" => {
            CsvColumnKind::Title
        }
        "url" | "uri" | "website" | "web" | "siteurl" | "loginuri" | "loginurl" | "origin"
        | "host" | "domain" | "urls" => CsvColumnKind::Url,
        "username" | "user" | "login" | "loginusername" | "email" | "userid" | "accountname"
        | "loginid" => CsvColumnKind::Username,
        "password" | "pass" | "pwd" | "loginpassword" | "secret" | "passphrase" => {
            CsvColumnKind::Password
        }
        "totp" | "otp" | "otpauth" | "2fa" | "mfa" | "logintotp" | "totpsecret"
        | "onetimepassword" | "otpurl" => CsvColumnKind::Totp,
        "notes" | "note" | "comment" | "comments" | "description" | "memo" | "extra" => {
            CsvColumnKind::Notes
        }
        "folder" | "group" | "category" | "grouping" | "vault" | "path" => CsvColumnKind::Folder,
        "tags" | "tag" | "labels" => CsvColumnKind::Tags,
        "favorite" | "favourite" | "starred" | "pinned" => CsvColumnKind::Favorite,
        _ => CsvColumnKind::CustomField,
    }
}

fn split_multi_uri(raw: &str) -> Vec<&str> {
    raw.split(['\n', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}
