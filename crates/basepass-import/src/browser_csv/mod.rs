// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Browser CSV password importer for Chrome, Safari (Apple Passwords), Firefox, and Edge.
//!
//! Built on `csv 1.4.0`. Supports explicit [`BrowserFlavor`] selection as well as
//! [`BrowserFlavor::AutoDetect`] from header columns, preserving Safari `OTPAuth` TOTP URIs,
//! Firefox timestamps/HTTP realms/form action origins, and Chrome/Edge notes.

use std::collections::HashMap;

use basepass_core::ItemType;
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::{
    CustomField, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem,
};
use basepass_core::totp::{TotpAlgorithm, TotpSecret};
use basepass_core::uri::{MatchMode, extract_primary_domain};
use basepass_crypto::{keyed_domain_digest, secret_string};
use csv::ReaderBuilder;

use crate::error::ImportError;
use crate::model::{
    BrowserFlavor, ImportFormat, ImportWarning, ImportedItem, ImportedVaultBundle, SkippedItem,
};

/// Import a browser password CSV export (Chrome, Safari, Firefox, Edge, or AutoDetect) from
/// in-memory bytes.
pub fn import_browser_csv(
    bytes: &[u8],
    flavor: BrowserFlavor,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let raw = strip_utf8_bom(bytes);
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::BrowserCsv(flavor),
            detail: "browser CSV input is empty".to_owned(),
        });
    }

    let mut reader = ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(raw);

    let headers = reader
        .headers()
        .map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::BrowserCsv(flavor),
            detail: format!("failed to read browser CSV headers: {err}"),
        })?
        .clone();

    if headers.is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::BrowserCsv(flavor),
            detail: "browser CSV has no header columns".to_owned(),
        });
    }

    let col_map: HashMap<String, usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
        .collect();

    let resolved_flavor = match flavor {
        BrowserFlavor::AutoDetect => {
            detect_browser_flavor(&col_map).ok_or_else(|| ImportError::MalformedInput {
                format: ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect),
                detail: "could not detect Chrome, Safari, Firefox, or Edge CSV header layout"
                    .to_owned(),
            })?
        }
        explicit => {
            // Ensure required credential columns exist
            if !col_map.contains_key("url") && !col_map.contains_key("password") {
                return Err(ImportError::MalformedInput {
                    format: ImportFormat::BrowserCsv(explicit),
                    detail: "CSV is missing required browser password columns ('url' / 'password')"
                        .to_owned(),
                });
            }
            explicit
        }
    };

    let format = ImportFormat::BrowserCsv(resolved_flavor);
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();

    for (row_idx, rec_res) in reader.records().enumerate() {
        let record = rec_res.map_err(|err| ImportError::MalformedInput {
            format,
            detail: format!("malformed CSV record at row {}: {err}", row_idx + 2),
        })?;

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

        let url = get(&["url"]);
        let username = get(&["username"]);
        let password = get_verbatim(&["password"]);
        let raw_title = get(&["name", "title"]);
        let notes = get(&["note", "notes"]);
        let otp_raw = get(&["otpauth", "totp"]);

        if url.is_none() && username.is_none() && password.is_none() && raw_title.is_none() {
            skipped.push(SkippedItem {
                index: row_idx,
                source_id: get(&["guid"]),
                title: None,
                reason: "blank browser CSV row".to_owned(),
            });
            continue;
        }

        // Firefox special sync metadata rows (e.g. `chrome://FirefoxAccounts`)
        if resolved_flavor == BrowserFlavor::Firefox
            && url
                .as_deref()
                .is_some_and(|u| u.starts_with("chrome://FirefoxAccounts"))
        {
            skipped.push(SkippedItem {
                index: row_idx,
                source_id: get(&["guid"]),
                title: raw_title.or(url),
                reason: "skipped internal Firefox Accounts metadata row".to_owned(),
            });
            continue;
        }

        let title = raw_title
            .or_else(|| url.as_deref().and_then(extract_primary_domain))
            .or_else(|| url.clone())
            .or_else(|| username.clone())
            .unwrap_or_else(|| format!("Untitled Browser Login #{}", row_idx + 1));

        let mut custom_fields = Vec::new();

        // Firefox-specific columns
        if let Some(realm) = get(&["httprealm"]) {
            custom_fields.push(CustomField::text("HTTP Realm", realm));
        }
        if let Some(form_origin) = get(&["formactionorigin"]) {
            custom_fields.push(CustomField::text("Form Action Origin", form_origin));
        }

        // Safari OTPAuth column (or any browser CSV with otpauth/totp)
        let mut totp = None;
        if let Some(otp) = otp_raw {
            match parse_totp_flexible(&otp, Some(&title), username.as_deref()) {
                Some(parsed) => totp = Some(parsed),
                None => {
                    warnings.push(ImportWarning {
                        code: "browser_csv_unparsed_totp".to_owned(),
                        message: format!(
                            "Could not parse OTPAuth on row {} ('{title}'); preserved as hidden custom field",
                            row_idx + 2
                        ),
                    });
                    custom_fields.push(CustomField::hidden("OTPAuth", secret_string(otp)));
                }
            }
        }

        let created_at_ms = get(&["timecreated"])
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(now_ms);
        let updated_at_ms = get(&["timepasswordchanged"])
            .or_else(|| get(&["timelastused"]))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(created_at_ms);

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
        payload.notes = notes.map(secret_string);
        payload.custom_fields = custom_fields;

        let seed = get(&["guid"]).unwrap_or_else(|| title.clone());
        let item_id = derive_item_id(vault_id, "browser_csv", row_idx, &seed, now_ms);
        let mut meta = ItemMetadata::new(item_id, vault_id, ItemType::Login, title, created_at_ms);
        meta.updated_at_ms = updated_at_ms;

        let mut item =
            VaultItem::new(meta, payload).map_err(|err| ImportError::MalformedInput {
                format,
                detail: err.to_string(),
            })?;
        item.sync_metadata_from_payload();

        items.push(ImportedItem {
            item,
            folder_name: None,
            collection_names: Vec::new(),
            attachments: Vec::new(),
        });
    }

    Ok(ImportedVaultBundle {
        format,
        folders: Vec::new(),
        collections: Vec::new(),
        items,
        skipped,
        warnings,
    })
}

fn detect_browser_flavor(cols: &HashMap<String, usize>) -> Option<BrowserFlavor> {
    if cols.contains_key("httprealm")
        || cols.contains_key("formactionorigin")
        || cols.contains_key("timepasswordchanged")
    {
        return Some(BrowserFlavor::Firefox);
    }
    if cols.contains_key("otpauth")
        || (cols.contains_key("title") && cols.contains_key("notes") && cols.contains_key("url"))
    {
        return Some(BrowserFlavor::Safari);
    }
    if cols.contains_key("url") && cols.contains_key("username") && cols.contains_key("password") {
        // Chrome and Edge share the `name,url,username,password[,note]` schema; default to Chrome.
        return Some(BrowserFlavor::Chrome);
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
