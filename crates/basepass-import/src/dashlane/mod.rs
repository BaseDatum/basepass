// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Dashlane JSON and CSV vault importers.
//!
//! Parses Dashlane JSON exports (`AUTHENTIFIANT`, `PAYMENTMEAN_CREDITCARD` / `PAYMENTMEANS`,
//! `SECURE_NOTES` / `SECURENOTE`, `ID` / `PERSON` / `PERSONALINFO`) and Dashlane CSV exports
//! (credentials, payments, secure notes, personal info) strictly in memory.

use std::collections::{HashMap, HashSet};

use basepass_core::ItemType;
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::{
    CardItem, CustomField, IdentityItem, ItemContent, ItemMetadata, ItemPayload, LoginItem,
    LoginUri, NoteFormat, SecureNoteItem, VaultItem,
};
use basepass_core::totp::{TotpAlgorithm, TotpSecret};
use basepass_core::uri::MatchMode;
use basepass_crypto::{keyed_domain_digest, secret_string};
use csv::ReaderBuilder;
use serde_json::Value as JsonValue;

use crate::error::ImportError;
use crate::model::{
    ImportFormat, ImportWarning, ImportedFolder, ImportedItem, ImportedVaultBundle, SkippedItem,
};

/// Import a Dashlane JSON export from in-memory bytes.
///
/// Maps `AUTHENTIFIANT` (or `credentials`/`logins`), `PAYMENTMEAN_CREDITCARD`/`PAYMENTMEANS`,
/// `SECURE_NOTES`/`SECURENOTE`/`notes`, and `ID`/`PERSON`/`PERSONALINFO` records into typed
/// BasePass items while preserving TOTP seeds, URIs, subdomain-only match modes, categories as
/// folders, and extra fields.
pub fn import_dashlane_json(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let raw = strip_utf8_bom(bytes);
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::DashlaneJson,
            detail: "Dashlane JSON input is empty".to_owned(),
        });
    }

    let root: JsonValue =
        serde_json::from_slice(raw).map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::DashlaneJson,
            detail: format!("invalid Dashlane JSON: {err}"),
        })?;

    let Some(obj) = root.as_object() else {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::DashlaneJson,
            detail: "Dashlane JSON root must be a JSON object".to_owned(),
        });
    };

    let mut folders = Vec::new();
    let mut seen_folders = HashSet::new();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut index = 0usize;

    let mut record_folder = |cat: Option<&str>| -> Option<String> {
        let name = cat.map(str::trim).filter(|s| !s.is_empty())?.to_owned();
        if seen_folders.insert(name.clone()) {
            folders.push(ImportedFolder {
                source_id: None,
                name: name.clone(),
                parent_name: None,
            });
        }
        Some(name)
    };

    // 1. Logins (AUTHENTIFIANT / credentials / logins)
    for key in ["AUTHENTIFIANT", "credentials", "logins"] {
        if let Some(arr) = obj.get(key).and_then(JsonValue::as_array) {
            for entry in arr {
                let idx = index;
                index += 1;
                let title = json_str(entry, &["title", "name", "domain", "url"])
                    .unwrap_or_else(|| format!("Untitled Dashlane Login #{}", idx + 1));
                let username = json_str(entry, &["login", "username", "email"]);
                let secondary_login = json_str(entry, &["secondaryLogin", "username2"]);
                let password = json_str_verbatim(entry, &["password"]).map(secret_string);
                let domain = json_str(entry, &["domain", "url"]);
                let subdomain_only = entry
                    .get("subdomainOnly")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let match_mode = if subdomain_only {
                    Some(MatchMode::Host)
                } else {
                    Some(MatchMode::Domain)
                };

                let mut uris = Vec::new();
                if let Some(u) = domain {
                    uris.push(LoginUri::new(u, match_mode));
                }

                let mut custom_fields = Vec::new();
                if let Some(sec) = secondary_login {
                    custom_fields.push(CustomField::text("Secondary Login", sec));
                }
                if let Some(email) = json_str(entry, &["email"])
                    && username.as_deref() != Some(email.as_str())
                {
                    custom_fields.push(CustomField::text("Email", email));
                }

                let mut totp = None;
                if let Some(otp_raw) = json_str(entry, &["otpUrl", "otpSecret", "totp"]) {
                    match parse_totp_flexible(&otp_raw, Some(&title), username.as_deref()) {
                        Some(parsed) => totp = Some(parsed),
                        None => {
                            warnings.push(ImportWarning {
                                code: "dashlane_unparsed_totp".to_owned(),
                                message: format!(
                                    "Could not parse TOTP on Dashlane login '{title}'; preserved as hidden custom field"
                                ),
                            });
                            custom_fields.push(CustomField::hidden("TOTP", secret_string(otp_raw)));
                        }
                    }
                }

                let folder_name = record_folder(json_str(entry, &["category"]).as_deref());
                let notes = json_str(entry, &["note", "notes"]).map(secret_string);

                let login = LoginItem {
                    username,
                    password,
                    uris,
                    totp,
                    passkeys: Vec::new(),
                    password_history: Vec::new(),
                };
                let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
                payload.notes = notes;
                payload.custom_fields = custom_fields;

                let item_id = derive_item_id(vault_id, "dashlane_json", idx, &title, now_ms);
                let meta =
                    ItemMetadata::new(item_id, vault_id, ItemType::Login, title.clone(), now_ms);
                match VaultItem::new(meta, payload) {
                    Ok(mut item) => {
                        item.sync_metadata_from_payload();
                        items.push(ImportedItem {
                            item,
                            folder_name,
                            collection_names: Vec::new(),
                            attachments: Vec::new(),
                        });
                    }
                    Err(err) => skipped.push(SkippedItem {
                        index: idx,
                        source_id: None,
                        title: Some(title),
                        reason: err.to_string(),
                    }),
                }
            }
        }
    }

    // 2. Payment Cards
    for key in ["PAYMENTMEAN_CREDITCARD", "PAYMENTMEANS", "payments"] {
        if let Some(arr) = obj.get(key).and_then(JsonValue::as_array) {
            for entry in arr {
                let idx = index;
                index += 1;
                let title = json_str(entry, &["name", "title", "bank"])
                    .unwrap_or_else(|| format!("Untitled Dashlane Card #{}", idx + 1));
                let exp_month = json_u16(entry, &["expireMonth", "expiration_month", "expMonth"])
                    .and_then(|v| u8::try_from(v).ok())
                    .filter(|m| (1..=12).contains(m));
                let exp_year = json_u16(entry, &["expireYear", "expiration_year", "expYear"])
                    .map(|y| if y < 100 { 2000 + y } else { y });

                let card = CardItem {
                    cardholder_name: json_str(entry, &["owner", "cardholderName", "account_name"]),
                    brand: json_str(entry, &["cardType", "brand", "bank"]),
                    number: json_str(entry, &["accountNumber", "number", "cc_number"])
                        .map(secret_string),
                    last_four: None,
                    exp_month,
                    exp_year,
                    security_code: json_str(entry, &["ccv", "cvv", "code"]).map(secret_string),
                    pin: json_str(entry, &["pin"]).map(secret_string),
                    billing_address: None,
                };
                let mut payload = ItemPayload::new(ItemContent::Card(Box::new(card)));
                payload.notes = json_str(entry, &["note", "notes"]).map(secret_string);
                let folder_name = record_folder(json_str(entry, &["category"]).as_deref());

                let item_id = derive_item_id(vault_id, "dashlane_json", idx, &title, now_ms);
                let meta =
                    ItemMetadata::new(item_id, vault_id, ItemType::Card, title.clone(), now_ms);
                match VaultItem::new(meta, payload) {
                    Ok(mut item) => {
                        item.sync_metadata_from_payload();
                        items.push(ImportedItem {
                            item,
                            folder_name,
                            collection_names: Vec::new(),
                            attachments: Vec::new(),
                        });
                    }
                    Err(err) => skipped.push(SkippedItem {
                        index: idx,
                        source_id: None,
                        title: Some(title),
                        reason: err.to_string(),
                    }),
                }
            }
        }
    }

    // 3. Secure Notes
    for key in ["SECURE_NOTES", "SECURENOTE", "notes"] {
        if let Some(arr) = obj.get(key).and_then(JsonValue::as_array) {
            for entry in arr {
                let idx = index;
                index += 1;
                let title = json_str(entry, &["title", "name"])
                    .unwrap_or_else(|| format!("Untitled Dashlane Note #{}", idx + 1));
                let body = json_str(entry, &["content", "note", "body"]).unwrap_or_default();
                let folder_name = record_folder(json_str(entry, &["category"]).as_deref());
                let payload = ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
                    body: secret_string(body),
                    format: NoteFormat::PlainText,
                }));

                let item_id = derive_item_id(vault_id, "dashlane_json", idx, &title, now_ms);
                let meta = ItemMetadata::new(
                    item_id,
                    vault_id,
                    ItemType::SecureNote,
                    title.clone(),
                    now_ms,
                );
                match VaultItem::new(meta, payload) {
                    Ok(mut item) => {
                        item.sync_metadata_from_payload();
                        items.push(ImportedItem {
                            item,
                            folder_name,
                            collection_names: Vec::new(),
                            attachments: Vec::new(),
                        });
                    }
                    Err(err) => skipped.push(SkippedItem {
                        index: idx,
                        source_id: None,
                        title: Some(title),
                        reason: err.to_string(),
                    }),
                }
            }
        }
    }

    // 4. Identities / Personal Info
    for key in ["ID", "IDENTITIES", "PERSON", "PERSONALINFO", "ids"] {
        if let Some(arr) = obj.get(key).and_then(JsonValue::as_array) {
            for entry in arr {
                let idx = index;
                index += 1;
                let first_name = json_str(entry, &["firstName", "first_name"]);
                let middle_name = json_str(entry, &["middleName", "middle_name"]);
                let last_name = json_str(entry, &["lastName", "last_name"]);
                let email = json_str(entry, &["email"]);
                let title = json_str(entry, &["title", "name"])
                    .or_else(|| match (&first_name, &last_name) {
                        (Some(f), Some(l)) => Some(format!("{f} {l}")),
                        (Some(f), None) => Some(f.clone()),
                        (None, Some(l)) => Some(l.clone()),
                        (None, None) => email.clone(),
                    })
                    .unwrap_or_else(|| format!("Untitled Dashlane Identity #{}", idx + 1));

                let id = IdentityItem {
                    title: None,
                    first_name,
                    middle_name,
                    last_name,
                    company: json_str(entry, &["company"]),
                    username: json_str(entry, &["login", "username"]),
                    email,
                    phone: json_str(entry, &["phone", "phoneNumber"]),
                    address1: json_str(entry, &["address", "address1", "street"]),
                    address2: json_str(entry, &["address2"]),
                    address3: None,
                    city: json_str(entry, &["city"]),
                    state: json_str(entry, &["state"]),
                    postal_code: json_str(entry, &["zipCode", "zip", "postalCode"]),
                    country: json_str(entry, &["country"]),
                    ssn: json_str(entry, &["ssn", "socialSecurityNumber"]).map(secret_string),
                    passport_number: json_str(entry, &["passport", "passportNumber"])
                        .map(secret_string),
                    license_number: json_str(entry, &["license", "licenseNumber", "idNumber"])
                        .map(secret_string),
                    birth_date: json_str(entry, &["birthDate", "date_of_birth"]),
                };
                let mut payload = ItemPayload::new(ItemContent::Identity(Box::new(id)));
                payload.notes = json_str(entry, &["note", "notes"]).map(secret_string);

                let item_id = derive_item_id(vault_id, "dashlane_json", idx, &title, now_ms);
                let meta =
                    ItemMetadata::new(item_id, vault_id, ItemType::Identity, title.clone(), now_ms);
                match VaultItem::new(meta, payload) {
                    Ok(mut item) => {
                        item.sync_metadata_from_payload();
                        items.push(ImportedItem {
                            item,
                            folder_name: None,
                            collection_names: Vec::new(),
                            attachments: Vec::new(),
                        });
                    }
                    Err(err) => skipped.push(SkippedItem {
                        index: idx,
                        source_id: None,
                        title: Some(title),
                        reason: err.to_string(),
                    }),
                }
            }
        }
    }

    Ok(ImportedVaultBundle {
        format: ImportFormat::DashlaneJson,
        folders,
        collections: Vec::new(),
        items,
        skipped,
        warnings,
    })
}

/// Import a Dashlane CSV export (credentials, payments, secure notes, or personal info) from
/// in-memory bytes.
pub fn import_dashlane_csv(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let raw = strip_utf8_bom(bytes);
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::DashlaneCsv,
            detail: "Dashlane CSV input is empty".to_owned(),
        });
    }

    let mut reader = ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(raw);

    let headers = reader
        .headers()
        .map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::DashlaneCsv,
            detail: format!("failed to parse Dashlane CSV headers: {err}"),
        })?
        .clone();

    if headers.is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::DashlaneCsv,
            detail: "Dashlane CSV has no header columns".to_owned(),
        });
    }

    let col_map: HashMap<String, usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
        .collect();

    let kind = detect_dashlane_csv_kind(&col_map).ok_or_else(|| ImportError::MalformedInput {
        format: ImportFormat::DashlaneCsv,
        detail: "unrecognized Dashlane CSV header layout".to_owned(),
    })?;

    let mut folders = Vec::new();
    let mut seen_folders = HashSet::new();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();

    for (row_idx, rec_res) in reader.records().enumerate() {
        let record = match rec_res {
            Ok(r) => r,
            Err(err) => {
                return Err(ImportError::MalformedInput {
                    format: ImportFormat::DashlaneCsv,
                    detail: format!("malformed CSV record at row {}: {err}", row_idx + 2),
                });
            }
        };

        let get = |names: &[&str]| -> Option<String> {
            for &name in names {
                if let Some(&col) = col_map.get(name)
                    && let Some(val) = record.get(col)
                {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                }
            }
            None
        };

        let get_verbatim = |names: &[&str]| -> Option<String> {
            for &name in names {
                if let Some(&col) = col_map.get(name)
                    && let Some(val) = record.get(col)
                    && !val.is_empty()
                {
                    return Some(val.to_owned());
                }
            }
            None
        };

        let folder_name = get(&["category"]).inspect(|cat| {
            if seen_folders.insert(cat.clone()) {
                folders.push(ImportedFolder {
                    source_id: None,
                    name: cat.clone(),
                    parent_name: None,
                });
            }
        });

        match kind {
            DashlaneCsvKind::Credentials => {
                let title = get(&["title", "name"]);
                let url = get(&["url", "domain"]);
                let username = get(&["username", "login"]);
                let password = get_verbatim(&["password"]);
                let note = get(&["note", "notes"]);
                let otp_raw = get(&["otpsecret", "otp_secret", "totp", "otpurl"]);

                if title.is_none()
                    && url.is_none()
                    && username.is_none()
                    && password.is_none()
                    && note.is_none()
                {
                    skipped.push(SkippedItem {
                        index: row_idx,
                        source_id: None,
                        title: None,
                        reason: "blank CSV row".to_owned(),
                    });
                    continue;
                }

                let resolved_title = title
                    .or_else(|| {
                        url.as_deref()
                            .and_then(basepass_core::uri::extract_primary_domain)
                    })
                    .or_else(|| url.clone())
                    .or_else(|| username.clone())
                    .unwrap_or_else(|| format!("Untitled Dashlane Login #{}", row_idx + 1));

                let mut custom_fields = Vec::new();
                if let Some(u2) = get(&["username2"]) {
                    custom_fields.push(CustomField::text("Username 2", u2));
                }
                if let Some(u3) = get(&["username3"]) {
                    custom_fields.push(CustomField::text("Username 3", u3));
                }

                let mut totp = None;
                if let Some(otp) = otp_raw {
                    match parse_totp_flexible(&otp, Some(&resolved_title), username.as_deref()) {
                        Some(parsed) => totp = Some(parsed),
                        None => {
                            warnings.push(ImportWarning {
                                code: "dashlane_csv_unparsed_totp".to_owned(),
                                message: format!(
                                    "Could not parse otpSecret on row {}; preserved as hidden custom field",
                                    row_idx + 2
                                ),
                            });
                            custom_fields.push(CustomField::hidden("TOTP", secret_string(otp)));
                        }
                    }
                }

                let uris = url
                    .map(|u| vec![LoginUri::new(u, Some(MatchMode::Domain))])
                    .unwrap_or_default();

                let login = LoginItem {
                    username,
                    password: password.map(secret_string),
                    uris,
                    totp,
                    passkeys: Vec::new(),
                    password_history: Vec::new(),
                };
                let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
                payload.notes = note.map(secret_string);
                payload.custom_fields = custom_fields;

                let item_id =
                    derive_item_id(vault_id, "dashlane_csv", row_idx, &resolved_title, now_ms);
                let meta = ItemMetadata::new(
                    item_id,
                    vault_id,
                    ItemType::Login,
                    resolved_title.clone(),
                    now_ms,
                );
                let mut item =
                    VaultItem::new(meta, payload).map_err(|err| ImportError::MalformedInput {
                        format: ImportFormat::DashlaneCsv,
                        detail: err.to_string(),
                    })?;
                item.sync_metadata_from_payload();
                items.push(ImportedItem {
                    item,
                    folder_name,
                    collection_names: Vec::new(),
                    attachments: Vec::new(),
                });
            }
            DashlaneCsvKind::Payments => {
                let title = get(&["name", "title", "account_name"])
                    .unwrap_or_else(|| format!("Untitled Dashlane Card #{}", row_idx + 1));
                let exp_month = get(&["expiration_month"])
                    .and_then(|s| s.parse::<u8>().ok())
                    .filter(|m| (1..=12).contains(m));
                let exp_year = get(&["expiration_year"])
                    .and_then(|s| s.parse::<u16>().ok())
                    .map(|y| if y < 100 { 2000 + y } else { y });

                let card = CardItem {
                    cardholder_name: get(&["account_name", "owner"]),
                    brand: get(&["type", "brand"]),
                    number: get(&["cc_number", "account_number"]).map(secret_string),
                    last_four: None,
                    exp_month,
                    exp_year,
                    security_code: get(&["code", "cvv", "ccv"]).map(secret_string),
                    pin: get(&["pin"]).map(secret_string),
                    billing_address: None,
                };
                let mut payload = ItemPayload::new(ItemContent::Card(Box::new(card)));
                payload.notes = get(&["note", "notes"]).map(secret_string);

                let item_id = derive_item_id(vault_id, "dashlane_csv", row_idx, &title, now_ms);
                let meta = ItemMetadata::new(item_id, vault_id, ItemType::Card, title, now_ms);
                let mut item =
                    VaultItem::new(meta, payload).map_err(|err| ImportError::MalformedInput {
                        format: ImportFormat::DashlaneCsv,
                        detail: err.to_string(),
                    })?;
                item.sync_metadata_from_payload();
                items.push(ImportedItem {
                    item,
                    folder_name,
                    collection_names: Vec::new(),
                    attachments: Vec::new(),
                });
            }
            DashlaneCsvKind::Notes => {
                let title = get(&["title", "name"])
                    .unwrap_or_else(|| format!("Untitled Dashlane Note #{}", row_idx + 1));
                let body = get(&["note", "content"]).unwrap_or_default();
                let payload = ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
                    body: secret_string(body),
                    format: NoteFormat::PlainText,
                }));
                let item_id = derive_item_id(vault_id, "dashlane_csv", row_idx, &title, now_ms);
                let meta =
                    ItemMetadata::new(item_id, vault_id, ItemType::SecureNote, title, now_ms);
                let mut item =
                    VaultItem::new(meta, payload).map_err(|err| ImportError::MalformedInput {
                        format: ImportFormat::DashlaneCsv,
                        detail: err.to_string(),
                    })?;
                item.sync_metadata_from_payload();
                items.push(ImportedItem {
                    item,
                    folder_name,
                    collection_names: Vec::new(),
                    attachments: Vec::new(),
                });
            }
            DashlaneCsvKind::PersonalInfo => {
                let first_name = get(&["first_name"]);
                let last_name = get(&["last_name"]);
                let title = get(&["title", "name"])
                    .or_else(|| match (&first_name, &last_name) {
                        (Some(f), Some(l)) => Some(format!("{f} {l}")),
                        (Some(f), None) => Some(f.clone()),
                        (None, Some(l)) => Some(l.clone()),
                        (None, None) => get(&["email"]),
                    })
                    .unwrap_or_else(|| format!("Untitled Dashlane Identity #{}", row_idx + 1));
                let id = IdentityItem {
                    title: None,
                    first_name,
                    middle_name: get(&["middle_name"]),
                    last_name,
                    company: get(&["company"]),
                    username: get(&["login", "username"]),
                    email: get(&["email"]),
                    phone: get(&["phone"]),
                    address1: get(&["address"]),
                    address2: None,
                    address3: None,
                    city: get(&["city"]),
                    state: get(&["state"]),
                    postal_code: get(&["zip"]),
                    country: get(&["country"]),
                    ssn: get(&["ssn"]).map(secret_string),
                    passport_number: get(&["passport"]).map(secret_string),
                    license_number: get(&["number", "license"]).map(secret_string),
                    birth_date: get(&["date_of_birth"]),
                };
                let payload = ItemPayload::new(ItemContent::Identity(Box::new(id)));
                let item_id = derive_item_id(vault_id, "dashlane_csv", row_idx, &title, now_ms);
                let meta = ItemMetadata::new(item_id, vault_id, ItemType::Identity, title, now_ms);
                let mut item =
                    VaultItem::new(meta, payload).map_err(|err| ImportError::MalformedInput {
                        format: ImportFormat::DashlaneCsv,
                        detail: err.to_string(),
                    })?;
                item.sync_metadata_from_payload();
                items.push(ImportedItem {
                    item,
                    folder_name,
                    collection_names: Vec::new(),
                    attachments: Vec::new(),
                });
            }
        }
    }

    Ok(ImportedVaultBundle {
        format: ImportFormat::DashlaneCsv,
        folders,
        collections: Vec::new(),
        items,
        skipped,
        warnings,
    })
}

#[derive(Clone, Copy)]
enum DashlaneCsvKind {
    Credentials,
    Payments,
    Notes,
    PersonalInfo,
}

fn detect_dashlane_csv_kind(cols: &HashMap<String, usize>) -> Option<DashlaneCsvKind> {
    if cols.contains_key("password") && (cols.contains_key("username") || cols.contains_key("url"))
    {
        Some(DashlaneCsvKind::Credentials)
    } else if cols.contains_key("cc_number")
        || cols.contains_key("account_number")
        || cols.contains_key("expiration_month")
    {
        Some(DashlaneCsvKind::Payments)
    } else if cols.contains_key("first_name")
        || cols.contains_key("last_name")
        || cols.contains_key("date_of_birth")
    {
        Some(DashlaneCsvKind::PersonalInfo)
    } else if (cols.contains_key("title") || cols.contains_key("name"))
        && (cols.contains_key("note") || cols.contains_key("content"))
    {
        Some(DashlaneCsvKind::Notes)
    } else {
        None
    }
}

fn json_str(obj: &JsonValue, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = obj.get(k).and_then(JsonValue::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn json_str_verbatim(obj: &JsonValue, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = obj.get(k).and_then(JsonValue::as_str)
            && !s.is_empty()
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn json_u16(obj: &JsonValue, keys: &[&str]) -> Option<u16> {
    for &k in keys {
        if let Some(val) = obj.get(k) {
            if let Some(n) = val.as_u64()
                && let Ok(v) = u16::try_from(n)
            {
                return Some(v);
            }
            if let Some(s) = val.as_str()
                && let Ok(v) = s.trim().parse::<u16>()
            {
                return Some(v);
            }
        }
    }
    None
}

fn parse_totp_flexible(
    raw: &str,
    issuer_hint: Option<&str>,
    account_hint: Option<&str>,
) -> Option<TotpSecret> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("otpauth://") {
        TotpSecret::from_otpauth_uri(trimmed).ok()
    } else {
        let issuer = issuer_hint
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains(':'))
            .map(str::to_owned);
        let account = account_hint
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains(':'))
            .map(str::to_owned);
        TotpSecret::from_base32(trimmed, TotpAlgorithm::Sha1, 6, 30, issuer, account).ok()
    }
}

fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

fn derive_item_id(
    vault_id: VaultId,
    format_tag: &str,
    index: usize,
    source_seed: &str,
    now_ms: u64,
) -> ItemId {
    let mut input = Vec::with_capacity(64 + source_seed.len());
    input.extend_from_slice(vault_id.as_uuid().as_bytes());
    input.extend_from_slice(format_tag.as_bytes());
    input.extend_from_slice(&(index as u64).to_be_bytes());
    input.extend_from_slice(&now_ms.to_be_bytes());
    input.extend_from_slice(source_seed.as_bytes());

    let digest = keyed_domain_digest("BasePass 2026 import item id v1", &input);
    let mut rand = [0u8; 10];
    rand.copy_from_slice(&digest[..10]);
    ItemId::new_v7(now_ms, rand)
}
