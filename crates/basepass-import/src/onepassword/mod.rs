// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! 1Password `.1pux` unencrypted ZIP archive importer.
//!
//! Reads `export.data` and embedded `files/` binary attachments strictly in memory using `zip`
//! with ZIP-bomb and path-traversal guards. Never writes decrypted export data to disk.

pub(crate) mod zip_guard;

use std::collections::HashSet;

use basepass_core::ItemType;
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::{
    ApiCredentialItem, CardItem, CustomField, IdentityItem, ItemContent, ItemMetadata, ItemPayload,
    LoginItem, LoginUri, NoteFormat, PasswordHistoryEntry, SecureNoteItem, SshKeyItem, SshKeyType,
    VaultItem,
};
use basepass_core::totp::{TotpAlgorithm, TotpSecret};
use basepass_crypto::{
    ExposeSecret, SecretString, keyed_domain_digest, secret_bytes, secret_string,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;

use crate::error::ImportError;
use crate::model::{
    ImportFormat, ImportWarning, ImportedAttachment, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem,
};

use self::zip_guard::SafeZipContents;

/// Import a 1Password `.1pux` ZIP archive from in-memory bytes.
///
/// Maps vaults to [`ImportedFolder`]s and supports 1Password categories:
/// Login (`001`), Credit Card (`002`), Secure Note (`003`), Identity (`004`), Password (`005`),
/// Document (`006`), API Credential (`112`), SSH Key (`114`), plus fallback mapping for other
/// categories preserving all section fields, TOTP secrets, URLs, password history, tags, and
/// embedded `files/` attachments.
pub fn import_1pux(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let zip_contents = SafeZipContents::read_all(bytes, ImportFormat::OnePassword1Pux)?;

    let export_data = zip_contents
        .get("export.data")
        .or_else(|| zip_contents.find_by_suffix("/export.data").map(|(_, v)| v))
        .ok_or_else(|| ImportError::MalformedInput {
            format: ImportFormat::OnePassword1Pux,
            detail: "1PUX archive is missing required 'export.data' JSON entry".to_owned(),
        })?;

    let raw_json = strip_utf8_bom(export_data.expose_secret());
    let export: OnePuxExport =
        serde_json::from_slice(raw_json).map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::OnePassword1Pux,
            detail: format!("invalid 'export.data' JSON in 1PUX archive: {err}"),
        })?;

    let mut folders = Vec::new();
    let mut seen_folders = HashSet::new();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut item_index = 0usize;

    for account in export.accounts {
        for vault in account.vaults {
            let folder_name = vault
                .attrs
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            if let Some(name) = &folder_name
                && seen_folders.insert(name.clone())
            {
                folders.push(ImportedFolder {
                    source_id: vault.attrs.uuid.clone(),
                    name: name.clone(),
                    parent_name: None,
                });
            }

            for raw_item in vault.items {
                let idx = item_index;
                item_index += 1;

                if let Some(state) = raw_item.state.as_deref()
                    && (state.eq_ignore_ascii_case("archived")
                        || state.eq_ignore_ascii_case("trashed"))
                {
                    skipped.push(SkippedItem {
                        index: idx,
                        source_id: raw_item.uuid.clone(),
                        title: raw_item.overview.title.clone(),
                        reason: format!("item state is '{state}' in 1Password export"),
                    });
                    continue;
                }

                match convert_1pux_item(
                    &raw_item,
                    idx,
                    folder_name.as_deref(),
                    &zip_contents,
                    vault_id,
                    now_ms,
                    &mut warnings,
                ) {
                    Ok(imported) => items.push(imported),
                    Err(reason) => skipped.push(SkippedItem {
                        index: idx,
                        source_id: raw_item.uuid.clone(),
                        title: raw_item.overview.title.clone(),
                        reason,
                    }),
                }
            }
        }
    }

    Ok(ImportedVaultBundle {
        format: ImportFormat::OnePassword1Pux,
        folders,
        collections: Vec::new(),
        items,
        skipped,
        warnings,
    })
}

fn convert_1pux_item(
    raw: &OnePuxItem,
    index: usize,
    folder_name: Option<&str>,
    zip_contents: &SafeZipContents,
    vault_id: VaultId,
    now_ms: u64,
    warnings: &mut Vec<ImportWarning>,
) -> Result<ImportedItem, String> {
    let source_id = raw.uuid.as_deref().unwrap_or("");
    let category = raw.category_uuid.as_deref().unwrap_or("001");

    let mut attachments = Vec::new();
    let mut custom_fields = Vec::new();
    let mut uris = collect_overview_uris(&raw.overview);
    let mut totp: Option<TotpSecret> = None;

    // Document-level attachment (category 006 Document or any item with documentAttributes)
    if let Some(doc_attrs) = &raw.details.document_attributes
        && let Some(att) = find_1pux_attachment(
            zip_contents,
            doc_attrs.document_id.as_deref(),
            doc_attrs.file_name.as_deref(),
            warnings,
        )
    {
        attachments.push(att);
    }

    // Collect section fields and section-level file attachments
    let mut flat_fields: Vec<FlatSectionField> = Vec::new();
    for section in &raw.details.sections {
        for field in &section.fields {
            if let Some(file_val) = field.value.get("file") {
                let doc_id = file_val.get("documentId").and_then(JsonValue::as_str);
                let file_name = file_val.get("fileName").and_then(JsonValue::as_str);
                if let Some(att) = find_1pux_attachment(zip_contents, doc_id, file_name, warnings) {
                    attachments.push(att);
                }
                continue;
            }
            if let Some(totp_raw) = field.value.get("totp").and_then(JsonValue::as_str)
                && !totp_raw.trim().is_empty()
            {
                if totp.is_none() {
                    if let Some(parsed) =
                        parse_totp_flexible(totp_raw, raw.overview.title.as_deref(), None)
                    {
                        totp = Some(parsed);
                        continue;
                    }
                    warnings.push(ImportWarning {
                        code: "1pux_unparsed_totp".to_owned(),
                        message: format!(
                            "Could not parse TOTP field on 1Password item '{}'; preserved as hidden custom field",
                            raw.overview.title.as_deref().unwrap_or("Untitled")
                        ),
                    });
                }
                let label = field
                    .title
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("TOTP");
                custom_fields.push(CustomField::hidden(
                    label,
                    secret_string(totp_raw.to_owned()),
                ));
                continue;
            }

            if let Some((val_str, is_secret)) = extract_1pux_field_value(&field.value) {
                flat_fields.push(FlatSectionField {
                    id: field.id.clone().unwrap_or_default(),
                    title: field.title.clone().unwrap_or_default(),
                    value: val_str,
                    is_secret,
                });
            }
        }
    }

    let notes_plain = raw
        .details
        .notes_plain
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| secret_string(s.to_owned()));

    let (content, item_type, item_notes) = match category {
        "001" | "005" => {
            // Login (001) or Password (005)
            let mut username: Option<String> = None;
            let mut password: Option<SecretString> = raw
                .details
                .password
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| secret_string(s.to_owned()));

            for lf in &raw.details.login_fields {
                let val = lf.value.as_deref().unwrap_or("");
                if val.is_empty() {
                    continue;
                }
                match lf.designation.as_deref() {
                    Some("username") if username.is_none() => username = Some(val.to_owned()),
                    Some("password") if password.is_none() => {
                        password = Some(secret_string(val.to_owned()));
                    }
                    _ => {
                        let name = lf
                            .name
                            .as_deref()
                            .or(lf.id.as_deref())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Field");
                        let is_pw = lf.field_type.as_deref() == Some("P");
                        if is_pw {
                            custom_fields
                                .push(CustomField::hidden(name, secret_string(val.to_owned())));
                        } else {
                            custom_fields.push(CustomField::text(name, val.to_owned()));
                        }
                    }
                }
            }

            let mut password_history = Vec::new();
            for h in &raw.details.password_history {
                if !h.value.is_empty() {
                    let ts_ms = h
                        .time
                        .map(|secs| secs.saturating_mul(1000))
                        .unwrap_or(now_ms);
                    password_history.push(PasswordHistoryEntry::new(
                        secret_string(h.value.clone()),
                        ts_ms,
                    ));
                }
            }

            for ff in flat_fields {
                let lower_id = ff.id.to_ascii_lowercase();
                if lower_id == "url" || lower_id == "website" {
                    if !uris.iter().any(|u| u.uri == ff.value) {
                        uris.push(LoginUri::new(ff.value, None));
                    }
                } else {
                    push_flat_custom_field(&mut custom_fields, ff);
                }
            }

            let login = LoginItem {
                username,
                password,
                uris,
                totp,
                passkeys: Vec::new(),
                password_history,
            };
            (
                ItemContent::Login(Box::new(login)),
                ItemType::Login,
                notes_plain,
            )
        }
        "002" => {
            // Credit Card
            let mut card = CardItem::default();
            for ff in flat_fields {
                let key = ff.id.to_ascii_lowercase();
                let title_l = ff.title.to_ascii_lowercase();
                match key.as_str() {
                    "cardholder" => card.cardholder_name = Some(ff.value),
                    "type" | "cctype" => card.brand = Some(ff.value),
                    "ccnum" | "number" => card.number = Some(secret_string(ff.value)),
                    "cvv" | "cvc" => card.security_code = Some(secret_string(ff.value)),
                    "pin" => card.pin = Some(secret_string(ff.value)),
                    "expiry" => {
                        let (m, y) = parse_1pux_month_year(&ff.value);
                        if m.is_some() {
                            card.exp_month = m;
                        }
                        if y.is_some() {
                            card.exp_year = y;
                        }
                    }
                    _ if title_l.contains("billing") && card.billing_address.is_none() => {
                        card.billing_address = Some(ff.value);
                    }
                    _ => push_flat_custom_field(&mut custom_fields, ff),
                }
            }
            (
                ItemContent::Card(Box::new(card)),
                ItemType::Card,
                notes_plain,
            )
        }
        "003" | "006" => {
            // Secure Note (003) or Document (006)
            for ff in flat_fields {
                push_flat_custom_field(&mut custom_fields, ff);
            }
            let body = notes_plain.unwrap_or_else(|| secret_string(String::new()));
            let note = SecureNoteItem {
                body,
                format: NoteFormat::PlainText,
            };
            (ItemContent::SecureNote(note), ItemType::SecureNote, None)
        }
        "004" => {
            // Identity
            let mut id = IdentityItem::default();
            for ff in flat_fields {
                let key = ff.id.to_ascii_lowercase();
                match key.as_str() {
                    "firstname" => id.first_name = Some(ff.value),
                    "initial" | "middlename" => id.middle_name = Some(ff.value),
                    "lastname" => id.last_name = Some(ff.value),
                    "company" => id.company = Some(ff.value),
                    "username" => id.username = Some(ff.value),
                    "email" => id.email = Some(ff.value),
                    "defphone" | "homephone" | "cellphone" | "busphone" if id.phone.is_none() => {
                        id.phone = Some(ff.value);
                    }
                    "street" | "address" if id.address1.is_none() => id.address1 = Some(ff.value),
                    "city" => id.city = Some(ff.value),
                    "state" => id.state = Some(ff.value),
                    "zip" | "postalcode" => id.postal_code = Some(ff.value),
                    "country" => id.country = Some(ff.value),
                    "ssn" | "socialsecuritynumber" => id.ssn = Some(secret_string(ff.value)),
                    "passport" | "passportnumber" => {
                        id.passport_number = Some(secret_string(ff.value));
                    }
                    "driverlicense" | "licensenumber" => {
                        id.license_number = Some(secret_string(ff.value));
                    }
                    "birthdate" => id.birth_date = Some(ff.value),
                    _ => push_flat_custom_field(&mut custom_fields, ff),
                }
            }
            (
                ItemContent::Identity(Box::new(id)),
                ItemType::Identity,
                notes_plain,
            )
        }
        "114" => {
            // SSH Key
            let mut private_key = String::new();
            let mut public_key = String::new();
            let mut fingerprint = String::new();
            let mut key_type = None;
            let mut passphrase = None;
            for ff in flat_fields {
                let key = ff.id.to_ascii_lowercase();
                match key.as_str() {
                    "private_key" => private_key = ff.value,
                    "public_key" => public_key = ff.value,
                    "fingerprint" => fingerprint = ff.value,
                    "key_type" => key_type = Some(parse_ssh_key_type(&ff.value)),
                    "passphrase" => passphrase = Some(secret_string(ff.value)),
                    _ => push_flat_custom_field(&mut custom_fields, ff),
                }
            }
            if key_type.is_none() && !public_key.is_empty() {
                key_type = infer_ssh_key_type_from_pubkey(&public_key);
            }
            let ssh = SshKeyItem {
                private_key: secret_string(private_key),
                public_key,
                fingerprint,
                key_type,
                passphrase,
                comment: None,
            };
            (ItemContent::SshKey(ssh), ItemType::SshKey, notes_plain)
        }
        "112" => {
            // API Credential
            let mut api = ApiCredentialItem {
                uris,
                ..ApiCredentialItem::default()
            };
            for ff in flat_fields {
                let key = ff.id.to_ascii_lowercase();
                match key.as_str() {
                    "credential" | "secret" | "token" | "api_key" => {
                        api.secret = secret_string(ff.value);
                    }
                    "username" | "key_id" | "client_id" => api.key_id = Some(ff.value),
                    "hostname" | "endpoint" => api.endpoint = Some(ff.value),
                    "type" | "service" => api.service = Some(ff.value),
                    _ => push_flat_custom_field(&mut custom_fields, ff),
                }
            }
            (
                ItemContent::ApiCredential(api),
                ItemType::ApiCredential,
                notes_plain,
            )
        }
        other => {
            warnings.push(ImportWarning {
                code: "1pux_category_mapped_to_note".to_owned(),
                message: format!(
                    "1Password category '{other}' on item '{}' mapped to Secure Note with custom fields",
                    raw.overview.title.as_deref().unwrap_or("Untitled")
                ),
            });
            for ff in flat_fields {
                push_flat_custom_field(&mut custom_fields, ff);
            }
            let body = notes_plain.unwrap_or_else(|| secret_string(String::new()));
            let note = SecureNoteItem {
                body,
                format: NoteFormat::PlainText,
            };
            (ItemContent::SecureNote(note), ItemType::SecureNote, None)
        }
    };

    let title = raw
        .overview
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Untitled 1Password Item #{}", index + 1));

    let created_at_ms = raw
        .created_at
        .map(|s| s.saturating_mul(1000))
        .unwrap_or(now_ms);
    let updated_at_ms = raw
        .updated_at
        .map(|s| s.saturating_mul(1000))
        .unwrap_or(created_at_ms);

    let item_id = derive_item_id(vault_id, "1pux", index, source_id, now_ms);
    let mut meta = ItemMetadata::new(item_id, vault_id, item_type, title, created_at_ms);
    meta.updated_at_ms = updated_at_ms;
    meta.favorite = raw.fav_index.unwrap_or(0) > 0;
    meta.tags = raw.overview.tags.clone();

    let mut payload = ItemPayload::new(content);
    payload.notes = item_notes;
    payload.custom_fields = custom_fields;

    let mut item = VaultItem::new(meta, payload).map_err(|err| err.to_string())?;
    item.sync_metadata_from_payload();

    Ok(ImportedItem {
        item,
        folder_name: folder_name.map(str::to_owned),
        collection_names: Vec::new(),
        attachments,
    })
}

fn find_1pux_attachment(
    zip_contents: &SafeZipContents,
    doc_id: Option<&str>,
    file_name: Option<&str>,
    warnings: &mut Vec<ImportWarning>,
) -> Option<ImportedAttachment> {
    let fname = file_name.unwrap_or("attachment.bin");
    // 1PUX stores attachments under `files/<documentId>__<fileName>`
    if let Some(id) = doc_id {
        let exact = format!("files/{id}__{fname}");
        if let Some(bytes) = zip_contents.get(&exact) {
            return Some(ImportedAttachment {
                file_name: fname.to_owned(),
                mime_type: guess_mime(fname),
                bytes: secret_bytes(bytes.expose_secret().to_vec()),
            });
        }
        // Fallback: prefix match `files/<documentId>__`
        let prefix = format!("files/{id}__");
        for (path, bytes) in &zip_contents.entries {
            if path.starts_with(&prefix) {
                return Some(ImportedAttachment {
                    file_name: fname.to_owned(),
                    mime_type: guess_mime(fname),
                    bytes: secret_bytes(bytes.expose_secret().to_vec()),
                });
            }
        }
    }

    if let Some((_, bytes)) = zip_contents.find_by_suffix(&format!("/{fname}")) {
        return Some(ImportedAttachment {
            file_name: fname.to_owned(),
            mime_type: guess_mime(fname),
            bytes: secret_bytes(bytes.expose_secret().to_vec()),
        });
    }

    warnings.push(ImportWarning {
        code: "1pux_missing_attachment".to_owned(),
        message: format!("Referenced 1Password attachment '{fname}' not found in archive"),
    });
    None
}

fn collect_overview_uris(overview: &OnePuxOverview) -> Vec<LoginUri> {
    let mut uris = Vec::new();
    if let Some(url) = overview
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        uris.push(LoginUri::new(url, None));
    }
    for entry in &overview.urls {
        let trimmed = entry.url.trim();
        if !trimmed.is_empty() && !uris.iter().any(|u| u.uri == trimmed) {
            uris.push(LoginUri::new(trimmed, None));
        }
    }
    uris
}

struct FlatSectionField {
    id: String,
    title: String,
    value: String,
    is_secret: bool,
}

fn push_flat_custom_field(out: &mut Vec<CustomField>, ff: FlatSectionField) {
    if ff.value.is_empty() {
        return;
    }
    let name = if !ff.title.trim().is_empty() {
        ff.title
    } else if !ff.id.trim().is_empty() {
        ff.id
    } else {
        "Field".to_owned()
    };
    if ff.is_secret {
        out.push(CustomField::hidden(name, secret_string(ff.value)));
    } else {
        out.push(CustomField::text(name, ff.value));
    }
}

fn extract_1pux_field_value(val: &JsonValue) -> Option<(String, bool)> {
    let obj = val.as_object()?;
    if let Some(s) = obj.get("concealed").and_then(JsonValue::as_str) {
        return (!s.is_empty()).then(|| (s.to_owned(), true));
    }
    if let Some(s) = obj.get("creditCardNumber").and_then(JsonValue::as_str) {
        return (!s.is_empty()).then(|| (s.to_owned(), true));
    }
    if let Some(ssh) = obj.get("sshKey").and_then(JsonValue::as_object)
        && let Some(priv_key) = ssh.get("privateKey").and_then(JsonValue::as_str)
    {
        return (!priv_key.is_empty()).then(|| (priv_key.to_owned(), true));
    }
    for key in [
        "string",
        "email",
        "url",
        "phone",
        "reference",
        "creditCardType",
        "gender",
        "menu",
    ] {
        if let Some(s) = obj.get(key).and_then(JsonValue::as_str)
            && !s.is_empty()
        {
            return Some((s.to_owned(), false));
        }
    }
    if let Some(n) = obj.get("monthYear").and_then(JsonValue::as_i64) {
        return Some((n.to_string(), false));
    }
    if let Some(n) = obj.get("date").and_then(JsonValue::as_i64) {
        return Some((n.to_string(), false));
    }
    if let Some(addr) = obj.get("address").and_then(JsonValue::as_object) {
        let parts: Vec<&str> = ["street", "city", "state", "zip", "country"]
            .iter()
            .filter_map(|k| addr.get(*k).and_then(JsonValue::as_str))
            .filter(|s| !s.trim().is_empty())
            .collect();
        if !parts.is_empty() {
            return Some((parts.join(", "), false));
        }
    }
    None
}

fn parse_1pux_month_year(raw: &str) -> (Option<u8>, Option<u16>) {
    let trimmed = raw.trim();
    // 1PUX monthYear is often YYYYMM (e.g. 203012)
    if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        let year = trimmed[..4].parse::<u16>().ok();
        let month = trimmed[4..]
            .parse::<u8>()
            .ok()
            .filter(|m| (1..=12).contains(m));
        return (month, year);
    }
    // Or MM/YYYY or YYYY-MM
    if let Some((a, b)) = trimmed.split_once('/').or_else(|| trimmed.split_once('-')) {
        let a_n = a.trim().parse::<u16>().ok();
        let b_n = b.trim().parse::<u16>().ok();
        if let (Some(first), Some(second)) = (a_n, b_n) {
            if first > 31 {
                let month = u8::try_from(second).ok().filter(|m| (1..=12).contains(m));
                return (month, Some(first));
            }
            let year = if second < 100 { 2000 + second } else { second };
            let month = u8::try_from(first).ok().filter(|m| (1..=12).contains(m));
            return (month, Some(year));
        }
    }
    (None, None)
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

fn parse_ssh_key_type(raw: &str) -> SshKeyType {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ed25519" | "ssh-ed25519" => SshKeyType::Ed25519,
        "rsa" | "ssh-rsa" => SshKeyType::Rsa,
        "ecdsa-p256" | "ecdsa-sha2-nistp256" => SshKeyType::EcdsaP256,
        "ecdsa-p384" | "ecdsa-sha2-nistp384" => SshKeyType::EcdsaP384,
        "ecdsa-p521" | "ecdsa-sha2-nistp521" => SshKeyType::EcdsaP521,
        "sk-ssh-ed25519@openssh.com" => SshKeyType::SkEd25519,
        "sk-ecdsa-sha2-nistp256@openssh.com" => SshKeyType::SkEcdsaP256,
        other => SshKeyType::Other(other.to_owned()),
    }
}

fn infer_ssh_key_type_from_pubkey(pubkey: &str) -> Option<SshKeyType> {
    let prefix = pubkey.split_whitespace().next()?;
    Some(parse_ssh_key_type(prefix))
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

fn guess_mime(name: &str) -> Option<String> {
    let ext = name.rsplit('.').next()?.to_ascii_lowercase();
    let mime = match ext.as_str() {
        "txt" | "log" | "csv" => "text/plain",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "pem" | "key" | "pub" => "application/x-pem-file",
        _ => return None,
    };
    Some(mime.to_owned())
}

#[derive(Deserialize)]
struct OnePuxExport {
    #[serde(default)]
    accounts: Vec<OnePuxAccount>,
}

#[derive(Deserialize)]
struct OnePuxAccount {
    #[serde(default)]
    vaults: Vec<OnePuxVault>,
}

#[derive(Deserialize)]
struct OnePuxVault {
    #[serde(default)]
    attrs: OnePuxVaultAttrs,
    #[serde(default)]
    items: Vec<OnePuxItem>,
}

#[derive(Default, Deserialize)]
struct OnePuxVaultAttrs {
    uuid: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePuxItem {
    uuid: Option<String>,
    #[serde(default)]
    fav_index: Option<u64>,
    created_at: Option<u64>,
    updated_at: Option<u64>,
    state: Option<String>,
    category_uuid: Option<String>,
    #[serde(default)]
    overview: OnePuxOverview,
    #[serde(default)]
    details: OnePuxDetails,
}

#[derive(Default, Deserialize)]
struct OnePuxOverview {
    title: Option<String>,
    url: Option<String>,
    #[serde(default)]
    urls: Vec<OnePuxUrl>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct OnePuxUrl {
    #[serde(default)]
    url: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePuxDetails {
    #[serde(default)]
    login_fields: Vec<OnePuxLoginField>,
    notes_plain: Option<String>,
    password: Option<String>,
    #[serde(default)]
    sections: Vec<OnePuxSection>,
    #[serde(default)]
    password_history: Vec<OnePuxPasswordHistory>,
    document_attributes: Option<OnePuxDocumentAttrs>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePuxLoginField {
    value: Option<String>,
    id: Option<String>,
    name: Option<String>,
    field_type: Option<String>,
    designation: Option<String>,
}

#[derive(Deserialize)]
struct OnePuxSection {
    #[serde(default)]
    fields: Vec<OnePuxSectionField>,
}

#[derive(Deserialize)]
struct OnePuxSectionField {
    title: Option<String>,
    id: Option<String>,
    #[serde(default)]
    value: JsonValue,
}

#[derive(Deserialize)]
struct OnePuxPasswordHistory {
    value: String,
    time: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePuxDocumentAttrs {
    file_name: Option<String>,
    document_id: Option<String>,
}
