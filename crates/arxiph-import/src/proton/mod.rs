// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Proton Pass ZIP / JSON importer with OpenPGP-encrypted archive detection.
//!
//! Reads Proton Pass ZIP exports (`Proton Pass/data.json` or `data.json`) or raw unencrypted
//! `data.json` strictly in memory. Detects OpenPGP-encrypted `.pgp` archives (both outer armored
//! or binary OpenPGP packets and inner `.pgp` entries inside ZIP) and returns an actionable
//! [`ImportError::UnsupportedCipher`] error.

use std::collections::BTreeMap;

use arxiph_core::ItemType;
use arxiph_core::ids::VaultId;
use arxiph_core::item::{
    CardItem, CustomField, IdentityItem, ItemContent, ItemMetadata, ItemPayload, LoginItem,
    LoginUri, NoteFormat, SecureNoteItem, SshKeyItem, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, StoredPasskey};
use arxiph_core::totp::TotpSecret;
use arxiph_core::uri::is_valid_rp_id_syntax;
use arxiph_crypto::{ExposeSecret, secret_bytes, secret_string};
use passkey_crypto::coset::{
    CborSerializable as _, CoseKey, RegisteredLabelWithPrivate, cbor::Value as CborValue,
};
use passkey_crypto::rust_crypto::RustCryptoSecretKey;
use passkey_crypto::{Pkcs8 as _, SecretKeyT as _};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{
    ImportFormat, ImportWarning, ImportedAttachment, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem,
};
use crate::util::{
    decode_base64_flexible, derive_item_id, infer_mime_type, parse_card_expiry,
    parse_openssh_public_key_meta, parse_totp, strip_utf8_bom,
};
use crate::zeroize_util::{zeroize_json_value, zeroize_opt_string};
use crate::zip_guard::SafeZipContents;

const PROTON_PGP_MESSAGE: &str = "This Proton Pass export is OpenPGP-encrypted (.pgp). Decrypt the archive locally with your PGP key or re-export from Proton Pass as an unencrypted ZIP/JSON, then import again.";

/// Import a Proton Pass export ZIP archive (or raw unencrypted Proton Pass `data.json`).
///
/// Maps Proton vaults to [`ImportedFolder`]s and supports Login (including TOTP, URLs, and stored
/// passkeys), Note, Credit Card, Identity, SSH Key, and Alias items, plus extra fields and ZIP
/// attachments.
pub fn import_proton_zip(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    import_proton_zip_with_limits(bytes, vault_id, now_ms, ImportLimits::default())
}

pub(crate) fn import_proton_zip_with_limits(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    if bytes.is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::ProtonPassZip,
            detail: "Proton Pass export input is empty".to_owned(),
        });
    }

    limits.check_input_len(bytes.len(), ImportFormat::ProtonPassZip)?;

    if looks_like_openpgp(bytes) {
        return Err(ImportError::UnsupportedCipher(
            PROTON_PGP_MESSAGE.to_owned(),
        ));
    }

    // Allow either a ZIP archive (PK..) or raw unencrypted Proton Pass JSON ({..})
    let trimmed = trim_leading_ws(strip_utf8_bom(bytes));
    let (json_bytes, zip_opt): (Zeroizing<Vec<u8>>, Option<SafeZipContents>) =
        if trimmed.starts_with(b"{") {
            (Zeroizing::new(trimmed.to_vec()), None)
        } else {
            let zip_contents = SafeZipContents::read_all(bytes, ImportFormat::ProtonPassZip)?;

            // Check for OpenPGP-encrypted data inside ZIP (e.g., `Proton Pass/data.pgp` or `*.pgp`)
            if zip_contents.find_by_suffix(".pgp").is_some()
                || zip_contents.find_by_suffix(".gpg").is_some()
            {
                return Err(ImportError::UnsupportedCipher(
                    PROTON_PGP_MESSAGE.to_owned(),
                ));
            }

            let (_, data_entry) = zip_contents.find_by_suffix("data.json").ok_or_else(|| {
                ImportError::MalformedInput {
                    format: ImportFormat::ProtonPassZip,
                    detail: "Proton Pass ZIP archive is missing 'data.json'".to_owned(),
                }
            })?;

            let raw_data = data_entry.expose_secret();
            if looks_like_openpgp(raw_data) {
                return Err(ImportError::UnsupportedCipher(
                    PROTON_PGP_MESSAGE.to_owned(),
                ));
            }
            (
                Zeroizing::new(strip_utf8_bom(raw_data).to_vec()),
                Some(zip_contents),
            )
        };

    limits.check_json_len(json_bytes.len(), ImportFormat::ProtonPassZip)?;

    let export: ProtonExport =
        serde_json::from_slice(&json_bytes).map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::ProtonPassZip,
            detail: format!("invalid Proton Pass data.json: {err}"),
        })?;

    if export.encrypted {
        return Err(ImportError::UnsupportedCipher(
            PROTON_PGP_MESSAGE.to_owned(),
        ));
    }

    let mut folders = Vec::new();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut item_index = 0usize;
    let mut total_attachment_bytes = 0usize;

    for (share_id, vault) in export.vaults {
        let folder_name = vault
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(name) = &folder_name {
            limits
                .check_group_count(folders.len().saturating_add(1), ImportFormat::ProtonPassZip)?;
            folders.push(ImportedFolder {
                source_id: Some(share_id.clone()),
                name: name.clone(),
                parent_name: None,
            });
        }

        for raw_item in vault.items {
            let idx = item_index;
            item_index = item_index.saturating_add(1);
            limits.check_entry_count(item_index, ImportFormat::ProtonPassZip)?;

            // Proton Pass state: 1 = active, 2 = trashed
            if raw_item.state == Some(2) {
                skipped.push(SkippedItem {
                    index: idx,
                    source_id: raw_item.item_id.clone(),
                    title: Some(raw_item.data.metadata.name.clone()),
                    reason: "item is in Proton Pass Trash".to_owned(),
                });
                continue;
            }

            match convert_proton_item(
                &raw_item,
                idx,
                folder_name.as_deref(),
                zip_opt.as_ref(),
                vault_id,
                now_ms,
                &limits,
                &mut total_attachment_bytes,
                &mut warnings,
            ) {
                Ok(imported) => items.push(imported),
                Err(ProtonItemError::Limit(err)) => return Err(err),
                Err(ProtonItemError::Skip(reason)) => skipped.push(SkippedItem {
                    index: idx,
                    source_id: raw_item.item_id.clone(),
                    title: Some(raw_item.data.metadata.name.clone()),
                    reason,
                }),
            }
        }
    }

    Ok(ImportedVaultBundle {
        format: ImportFormat::ProtonPassZip,
        folders,
        collections: Vec::new(),
        items,
        skipped,
        warnings,
    })
}

enum ProtonItemError {
    Limit(ImportError),
    Skip(String),
}

#[allow(clippy::too_many_arguments)]
fn convert_proton_item(
    raw: &ProtonItem,
    index: usize,
    folder_name: Option<&str>,
    zip_opt: Option<&SafeZipContents>,
    vault_id: VaultId,
    now_ms: u64,
    limits: &ImportLimits,
    total_attachment_bytes: &mut usize,
    warnings: &mut Vec<ImportWarning>,
) -> Result<ImportedItem, ProtonItemError> {
    let source_id = raw
        .item_id
        .as_deref()
        .or(raw.data.metadata.item_uuid.as_deref())
        .unwrap_or("");
    let raw_title = raw.data.metadata.name.trim();
    let note_str = raw.data.metadata.note.as_deref().filter(|s| !s.is_empty());

    let mut custom_fields = Vec::new();
    let mut extra_totp: Option<TotpSecret> = None;

    for ef in &raw.data.extra_fields {
        let name = if ef.field_name.trim().is_empty() {
            "Field"
        } else {
            ef.field_name.as_str()
        };
        match ef.field_type.as_str() {
            "totp" => {
                let uri_val = ef
                    .data
                    .get("totpUri")
                    .or_else(|| ef.data.get("content"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                if !uri_val.is_empty() {
                    if extra_totp.is_none()
                        && let Ok(parsed) = parse_totp(uri_val, Some(raw_title), None)
                    {
                        extra_totp = Some(parsed);
                        continue;
                    }
                    custom_fields
                        .push(CustomField::hidden(name, secret_string(uri_val.to_owned())));
                }
            }
            "hidden" => {
                if let Some(content) = ef.data.get("content").and_then(JsonValue::as_str) {
                    custom_fields
                        .push(CustomField::hidden(name, secret_string(content.to_owned())));
                }
            }
            _ => {
                let val_str = ef
                    .data
                    .get("content")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        ef.data
                            .get("timestamp")
                            .and_then(JsonValue::as_str)
                            .map(str::to_owned)
                    });
                if let Some(content) = val_str
                    && !content.is_empty()
                {
                    custom_fields.push(CustomField::text(name, content));
                }
            }
        }
    }

    // Attachments referenced either on raw.files or raw.data.content.files
    let mut attachments = Vec::new();
    if let Some(zip) = zip_opt {
        for file_ref in &raw.files {
            if let Some(att) =
                find_proton_attachment(zip, file_ref, limits, total_attachment_bytes, warnings)
                    .map_err(ProtonItemError::Limit)?
            {
                attachments.push(att);
            }
        }
    }

    let content_obj = &raw.data.content;
    let item_kind = raw.data.item_type.to_ascii_lowercase();

    let (content, item_type, item_notes) = match item_kind.as_str() {
        "login" => {
            let email = json_str(content_obj, "itemEmail");
            let uname = json_str(content_obj, "itemUsername");
            let username = match (uname, email) {
                (Some(u), Some(e)) if u != e => {
                    custom_fields.push(CustomField::text("Email", e));
                    Some(u)
                }
                (Some(u), _) => Some(u),
                (None, Some(e)) => Some(e),
                (None, None) => None,
            };
            let password = json_str_verbatim(content_obj, "password").map(secret_string);
            let uris: Vec<LoginUri> = content_obj
                .get("urls")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| LoginUri::new(s, None))
                        .collect()
                })
                .unwrap_or_default();

            let mut totp = extra_totp;
            if let Some(mut totp_raw) = json_str(content_obj, "totpUri") {
                match parse_totp(&totp_raw, Some(raw_title), username.as_deref()) {
                    Ok(parsed) => {
                        totp_raw.zeroize();
                        totp = Some(parsed);
                    }
                    Err(_) => {
                        warnings.push(ImportWarning {
                            code: "proton_unparsed_totp".to_owned(),
                            message: format!(
                                "Could not parse TOTP URI on Proton Pass item '{raw_title}'; preserved as hidden custom field"
                            ),
                        });
                        custom_fields.push(CustomField::hidden("TOTP", secret_string(totp_raw)));
                    }
                }
            }

            let passkeys = parse_proton_passkeys(content_obj, now_ms, warnings);

            let login = LoginItem {
                username,
                password,
                uris,
                totp,
                passkeys,
                password_history: Vec::new(),
            };
            (
                ItemContent::Login(Box::new(login)),
                ItemType::Login,
                note_str.map(|s| secret_string(s.to_owned())),
            )
        }
        "note" => {
            let body = secret_string(note_str.unwrap_or("").to_owned());
            (
                ItemContent::SecureNote(SecureNoteItem {
                    body,
                    format: NoteFormat::PlainText,
                }),
                ItemType::SecureNote,
                None,
            )
        }
        "creditcard" | "credit_card" | "card" => {
            let (exp_month, exp_year) = json_str(content_obj, "expirationDate")
                .map(|s| parse_card_expiry(&s))
                .unwrap_or((None, None));
            let card = CardItem {
                cardholder_name: json_str(content_obj, "cardholderName"),
                brand: json_str(content_obj, "cardType"),
                number: json_str(content_obj, "number").map(secret_string),
                last_four: None,
                exp_month,
                exp_year,
                security_code: json_str(content_obj, "verificationNumber").map(secret_string),
                pin: json_str(content_obj, "pin").map(secret_string),
                billing_address: None,
            };
            (
                ItemContent::Card(Box::new(card)),
                ItemType::Card,
                note_str.map(|s| secret_string(s.to_owned())),
            )
        }
        "identity" => {
            let mut first = json_str(content_obj, "firstName");
            let mut last = json_str(content_obj, "lastName");
            if first.is_none()
                && last.is_none()
                && let Some(full) = json_str(content_obj, "fullName")
            {
                let mut parts = full.splitn(2, char::is_whitespace);
                first = parts.next().map(str::to_owned);
                last = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            let id = IdentityItem {
                title: None,
                first_name: first,
                middle_name: json_str(content_obj, "middleName"),
                last_name: last,
                company: json_str(content_obj, "organization")
                    .or_else(|| json_str(content_obj, "company")),
                username: json_str(content_obj, "username"),
                email: json_str(content_obj, "email"),
                phone: json_str(content_obj, "phoneNumber"),
                address1: json_str(content_obj, "streetAddress"),
                address2: None,
                address3: None,
                city: json_str(content_obj, "city"),
                state: json_str(content_obj, "stateOrProvince"),
                postal_code: json_str(content_obj, "zipOrPostalCode"),
                country: json_str(content_obj, "countryOrRegion"),
                ssn: json_str(content_obj, "socialSecurityNumber").map(secret_string),
                passport_number: json_str(content_obj, "passportNumber").map(secret_string),
                license_number: json_str(content_obj, "licenseNumber").map(secret_string),
                birth_date: json_str(content_obj, "birthdate"),
            };
            (
                ItemContent::Identity(Box::new(id)),
                ItemType::Identity,
                note_str.map(|s| secret_string(s.to_owned())),
            )
        }
        "sshkey" | "ssh_key" => {
            let public_key = json_str(content_obj, "publicKey").unwrap_or_default();
            let private_key =
                secret_string(json_str(content_obj, "privateKey").unwrap_or_default());
            let key_type = parse_openssh_public_key_meta(&public_key).0;
            let ssh = SshKeyItem {
                private_key,
                public_key,
                fingerprint: json_str(content_obj, "fingerprint").unwrap_or_default(),
                key_type,
                passphrase: json_str(content_obj, "passphrase").map(secret_string),
                comment: None,
            };
            (
                ItemContent::SshKey(ssh),
                ItemType::SshKey,
                note_str.map(|s| secret_string(s.to_owned())),
            )
        }
        "alias" => {
            let alias_email = raw
                .alias_email
                .clone()
                .or_else(|| json_str(content_obj, "aliasEmail"));
            if let Some(email) = &alias_email {
                custom_fields.push(CustomField::text("Alias Email", email.clone()));
            }
            let body = secret_string(note_str.unwrap_or("").to_owned());
            (
                ItemContent::SecureNote(SecureNoteItem {
                    body,
                    format: NoteFormat::PlainText,
                }),
                ItemType::SecureNote,
                None,
            )
        }
        other => {
            warnings.push(ImportWarning {
                code: "proton_type_mapped_to_note".to_owned(),
                message: format!(
                    "Proton Pass item type '{other}' on '{raw_title}' mapped to Secure Note"
                ),
            });
            let body = secret_string(note_str.unwrap_or("").to_owned());
            (
                ItemContent::SecureNote(SecureNoteItem {
                    body,
                    format: NoteFormat::PlainText,
                }),
                ItemType::SecureNote,
                None,
            )
        }
    };

    let title = if raw_title.is_empty() {
        format!("Untitled Proton Item #{}", index + 1)
    } else {
        raw_title.to_owned()
    };

    let created_at_ms = raw
        .create_time
        .map(|s| s.saturating_mul(1000))
        .unwrap_or(now_ms);
    let updated_at_ms = raw
        .modify_time
        .map(|s| s.saturating_mul(1000))
        .unwrap_or(created_at_ms);

    let item_id = derive_item_id(vault_id, "proton", index, source_id, now_ms);
    let mut meta = ItemMetadata::new(item_id, vault_id, item_type, title, created_at_ms);
    meta.updated_at_ms = updated_at_ms;
    meta.favorite = raw.pinned.unwrap_or(false);

    let mut payload = ItemPayload::new(content);
    payload.notes = item_notes;
    payload.custom_fields = custom_fields;

    let mut item =
        VaultItem::new(meta, payload).map_err(|err| ProtonItemError::Skip(err.to_string()))?;
    item.sync_metadata_from_payload();

    Ok(ImportedItem {
        item,
        folder_name: folder_name.map(str::to_owned),
        collection_names: Vec::new(),
        attachments,
    })
}

fn find_proton_attachment(
    zip: &SafeZipContents,
    file_ref: &str,
    limits: &ImportLimits,
    total_attachment_bytes: &mut usize,
    warnings: &mut Vec<ImportWarning>,
) -> Result<Option<ImportedAttachment>, ImportError> {
    let trimmed = file_ref.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    let found = zip
        .get(trimmed)
        .or_else(|| zip.find_by_suffix(&format!("/{trimmed}")).map(|(_, v)| v))
        .or_else(|| zip.find_by_suffix(trimmed).map(|(_, v)| v));

    if let Some(bytes) = found {
        limits.track_attachment(
            total_attachment_bytes,
            bytes.expose_secret().len(),
            ImportFormat::ProtonPassZip,
        )?;
        let file_name = trimmed
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("attachment.bin")
            .to_owned();
        Ok(Some(ImportedAttachment {
            mime_type: infer_mime_type(&file_name).map(str::to_owned),
            file_name,
            bytes: secret_bytes(bytes.expose_secret().to_vec()),
        }))
    } else {
        warnings.push(ImportWarning {
            code: "proton_missing_attachment".to_owned(),
            message: format!("Referenced Proton Pass attachment '{trimmed}' not found in ZIP"),
        });
        Ok(None)
    }
}

fn parse_proton_passkeys(
    content: &JsonValue,
    now_ms: u64,
    warnings: &mut Vec<ImportWarning>,
) -> Vec<StoredPasskey> {
    let Some(arr) = content.get("passkeys").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in arr {
        match parse_proton_passkey(entry, now_ms) {
            Ok(stored) => out.push(stored),
            Err(reason) => {
                warnings.push(ImportWarning {
                    code: "proton_invalid_passkey".to_owned(),
                    message: format!("Skipped invalid Proton Pass passkey ({reason}); omitted"),
                });
            }
        }
    }
    out
}

fn parse_proton_passkey(entry: &JsonValue, now_ms: u64) -> Result<StoredPasskey, String> {
    let cred_id = json_str(entry, "credentialId")
        .and_then(|s| decode_base64_flexible(&s))
        .unwrap_or_default();
    let rp_id = json_str(entry, "rpId")
        .or_else(|| json_str(entry, "domain"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let raw_key_bytes = Zeroizing::new(
        json_str(entry, "key")
            .and_then(|s| decode_base64_flexible(&s))
            .unwrap_or_default(),
    );

    if cred_id.is_empty() || rp_id.is_empty() || raw_key_bytes.is_empty() {
        return Err("missing credentialId, rpId, or key".to_owned());
    }
    if !is_valid_rp_id_syntax(&rp_id) {
        return Err(format!("invalid rpId syntax '{rp_id}'"));
    }

    // Proton Pass exports passkey private keys as base64-encoded PKCS#8 DER (or COSE_Key CBOR).
    // Convert PKCS#8 -> canonical CBOR COSE_Key matching `bitwarden/json.rs` (remediates FUZZ-05).
    let mut cose_key = match RustCryptoSecretKey::from_pkcs8(&raw_key_bytes) {
        Ok(secret_key) => secret_key.to_cose_key(),
        Err(_) => CoseKey::from_slice(&raw_key_bytes).map_err(|_| {
            "key is neither supported PKCS#8 DER nor valid COSE_Key CBOR".to_owned()
        })?,
    };

    let algorithm = match cose_key.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => PasskeyAlgorithm::from_iana(alg),
        Some(RegisteredLabelWithPrivate::PrivateUse(id)) => PasskeyAlgorithm::Other(id),
        _ => {
            if let Some(alg_id) = entry.get("algorithm").and_then(JsonValue::as_i64) {
                PasskeyAlgorithm::from_cose_alg_id(alg_id)
            } else {
                zeroize_cose_key(&mut cose_key);
                return Err("COSE key missing algorithm identifier".to_owned());
            }
        }
    };

    let cose_bytes = cose_key
        .clone()
        .to_vec()
        .map_err(|_| "failed to serialize COSE_Key to CBOR".to_owned())?;
    zeroize_cose_key(&mut cose_key);

    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let created_at_ms = entry
        .get("createTime")
        .and_then(JsonValue::as_i64)
        .map(|s| s.saturating_mul(1000))
        .unwrap_or(now_i64)
        .clamp(0, now_i64);

    let stored = StoredPasskey {
        credential_id: cred_id,
        rp_id,
        rp_name: json_str(entry, "rpName"),
        user_handle: json_str(entry, "userHandle").and_then(|s| decode_base64_flexible(&s)),
        user_name: json_str(entry, "userName"),
        display_name: json_str(entry, "userDisplayName"),
        algorithm,
        private_key: secret_bytes(cose_bytes),
        sign_count: 0,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms,
        prf_seeds: None,
    };

    stored
        .validate()
        .map_err(|err| format!("StoredPasskey validation failed: {err}"))?;
    Ok(stored)
}

fn zeroize_cose_key(key: &mut CoseKey) {
    key.key_id.zeroize();
    key.base_iv.zeroize();
    for (_, value) in &mut key.params {
        if let CborValue::Bytes(bytes) = value {
            bytes.zeroize();
        }
    }
}

/// Detect ASCII-armored or binary OpenPGP packets (RFC 4880 §4.2).
fn looks_like_openpgp(bytes: &[u8]) -> bool {
    let trimmed = trim_leading_ws(bytes);
    if trimmed.starts_with(b"-----BEGIN PGP MESSAGE-----")
        || trimmed.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----")
    {
        return true;
    }
    // ZIP magic ("PK\x03\x04" / "PK\x05\x06") and JSON ("{") are never OpenPGP.
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || trimmed.starts_with(b"{")
    {
        return false;
    }
    // RFC 4880 binary OpenPGP packet header: bit 7 set (0x80).
    // Symmetric-Key Encrypted Session Key (tag 3) or Public-Key Encrypted Session Key (tag 1)
    // in old format (0x84..=0x87, 0x8c..=0x8f) or new format (0xc1, 0xc3).
    matches!(
        bytes.first().copied(),
        Some(0x84 | 0x85 | 0x86 | 0x8c | 0x8d | 0xc1 | 0xc3)
    )
}

fn json_str(obj: &JsonValue, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn json_str_verbatim(obj: &JsonValue, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn trim_leading_ws(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    &bytes[start..]
}

#[derive(Deserialize)]
struct ProtonExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    vaults: BTreeMap<String, ProtonVault>,
}

#[derive(Deserialize)]
struct ProtonVault {
    name: Option<String>,
    #[serde(default)]
    items: Vec<ProtonItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonItem {
    item_id: Option<String>,
    state: Option<u32>,
    create_time: Option<u64>,
    modify_time: Option<u64>,
    pinned: Option<bool>,
    alias_email: Option<String>,
    #[serde(default)]
    files: Vec<String>,
    data: ProtonItemData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonItemData {
    metadata: ProtonItemMetadata,
    #[serde(rename = "type")]
    item_type: String,
    #[serde(default)]
    extra_fields: Vec<ProtonExtraField>,
    #[serde(default)]
    content: JsonValue,
}

impl Drop for ProtonItemData {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.content);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonItemMetadata {
    #[serde(default)]
    name: String,
    note: Option<String>,
    item_uuid: Option<String>,
}

impl Drop for ProtonItemMetadata {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.note);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProtonExtraField {
    #[serde(default)]
    field_name: String,
    #[serde(rename = "type", default)]
    field_type: String,
    #[serde(default)]
    data: JsonValue,
}

impl Drop for ProtonExtraField {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.data);
    }
}
