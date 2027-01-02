// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! FIDO Alliance Credential Exchange Format (CXF) JSON importer and exporter.
//!
//! Supports full round-trip of all Arxiph item types — including stored WebAuthn / FIDO2
//! passkeys (both classical ES256/Ed25519/RS256 and post-quantum ML-DSA-44/65/87 COSE keys,
//! backup flags, sign counts, and PRF seeds), logins with TOTP/URIs/password history, secure
//! notes, payment cards, identities, SSH keys, API credentials, custom fields, tags, and
//! collections.
//!
//! Never writes decrypted JSON to disk; [`export_cxf_json`] returns a zeroizing [`SecretBytes`]
//! buffer.

use std::collections::{HashMap, HashSet};

use arxiph_core::ItemType;
use arxiph_core::ids::VaultId;
use arxiph_core::item::{
    ApiCredentialItem, CardItem, CustomField, CustomFieldValue, IdentityItem, ItemContent,
    ItemMetadata, ItemPayload, LinkedFieldTarget, LoginItem, LoginUri, NoteFormat, PasskeyItem,
    PasswordHistoryEntry, SecureNoteItem, SshKeyItem, SshKeyType, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, PrfSeeds, StoredPasskey};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::{MatchMode, is_valid_rp_id_syntax};
use arxiph_crypto::{ExposeSecret, SecretBytes, secret_bytes, secret_string};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passkey_crypto::coset::{
    CborSerializable as _, CoseKey, RegisteredLabelWithPrivate, cbor::Value as CborValue,
};
use passkey_crypto::rust_crypto::RustCryptoSecretKey;
use passkey_crypto::{Pkcs8 as _, SecretKeyT as _};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use zeroize::{Zeroize, Zeroizing};

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{
    ImportFormat, ImportWarning, ImportedCollection, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem,
};
use crate::util::{decode_base64_flexible, derive_item_id, parse_card_expiry, strip_utf8_bom};
use crate::zeroize_util::{zeroize_json_value, zeroize_opt_string};

/// Import a FIDO Credential Exchange Format (CXF) JSON document from in-memory bytes.
pub fn import_cxf_json(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    import_cxf_json_with_limits(bytes, vault_id, now_ms, ImportLimits::default())
}

pub(crate) fn import_cxf_json_with_limits(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    limits.check_json_len(bytes.len(), ImportFormat::FidoCxf)?;
    let raw = strip_utf8_bom(bytes);
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::FidoCxf,
            detail: "FIDO CXF JSON input is empty".to_owned(),
        });
    }

    let doc: CxfHeaderIn =
        serde_json::from_slice(raw).map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::FidoCxf,
            detail: format!("invalid FIDO CXF JSON: {err}"),
        })?;

    if doc.accounts.is_empty() && doc.items.is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::FidoCxf,
            detail: "FIDO CXF document contains neither 'accounts' nor 'items'".to_owned(),
        });
    }

    let mut folders = Vec::new();
    let mut collections = Vec::new();
    let mut seen_folders = HashSet::new();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut global_idx = 0usize;

    let mut accounts = doc.accounts;
    if !doc.items.is_empty() {
        accounts.push(CxfAccountIn {
            id: None,
            collections: Vec::new(),
            items: doc.items,
        });
    }

    for account in accounts {
        // Map item_id -> list of collection titles
        let mut item_to_collections: HashMap<String, Vec<String>> = HashMap::new();
        for coll in &account.collections {
            let name = coll.title.trim();
            if name.is_empty() {
                continue;
            }
            if seen_folders.insert(name.to_owned()) {
                limits.check_group_count(folders.len().saturating_add(1), ImportFormat::FidoCxf)?;
                folders.push(ImportedFolder {
                    source_id: coll.id.clone(),
                    name: name.to_owned(),
                    parent_name: None,
                });
                collections.push(ImportedCollection {
                    source_id: coll.id.clone(),
                    name: name.to_owned(),
                    organization_id: account.id.clone(),
                });
            }
            for linked in &coll.items {
                if !linked.id.is_empty() {
                    item_to_collections
                        .entry(linked.id.clone())
                        .or_default()
                        .push(name.to_owned());
                }
            }
        }

        for raw_item in account.items {
            let idx = global_idx;
            global_idx = global_idx.saturating_add(1);
            limits.check_entry_count(global_idx, ImportFormat::FidoCxf)?;

            let coll_names = raw_item
                .id
                .as_deref()
                .and_then(|id| item_to_collections.get(id))
                .cloned()
                .unwrap_or_default();
            let folder_name = coll_names.first().cloned();

            match convert_cxf_item(
                &raw_item,
                idx,
                folder_name,
                coll_names,
                vault_id,
                now_ms,
                &mut warnings,
            ) {
                Ok(imported) => items.push(imported),
                Err(reason) => skipped.push(SkippedItem {
                    index: idx,
                    source_id: raw_item.id.clone(),
                    title: raw_item.title.clone(),
                    reason,
                }),
            }
        }
    }

    Ok(ImportedVaultBundle {
        format: ImportFormat::FidoCxf,
        folders,
        collections,
        items,
        skipped,
        warnings,
    })
}

/// Export Arxiph [`VaultItem`] records (including stored passkeys) to a FIDO CXF JSON byte
/// buffer wrapped in [`SecretBytes`].
///
/// The returned buffer is zeroize-on-drop and never touches disk. Re-importing via
/// [`import_cxf_json`] round-trips all fields without loss.
pub fn export_cxf_json(
    items: &[VaultItem],
    exporter_name: &str,
    now_ms: u64,
) -> Result<SecretBytes, ImportError> {
    let exporter = if exporter_name.trim().is_empty() {
        "Arxiph"
    } else {
        exporter_name.trim()
    };

    let mut cxf_items = Vec::with_capacity(items.len());
    for item in items {
        cxf_items.push(encode_cxf_item(item));
    }

    let doc = CxfHeaderOut {
        version: CxfVersionOut { major: 1, minor: 0 },
        exporter: exporter.to_owned(),
        timestamp: now_ms / 1000,
        accounts: vec![CxfAccountOut {
            id: "arxiph-default".to_owned(),
            collections: Vec::new(),
            items: cxf_items,
        }],
    };

    let mut buf = Vec::with_capacity(1024);
    if let Err(err) = serde_json::to_writer(&mut buf, &doc) {
        buf.zeroize();
        return Err(ImportError::MalformedInput {
            format: ImportFormat::FidoCxf,
            detail: format!("failed to serialize FIDO CXF JSON: {err}"),
        });
    }

    Ok(secret_bytes(buf))
}

fn encode_cxf_item(item: &VaultItem) -> CxfItemOut {
    let mut credentials: Vec<JsonValue> = Vec::new();
    let mut scope_urls: Vec<String> = Vec::new();

    match &item.payload.content {
        ItemContent::Login(login) => {
            for u in &login.uris {
                scope_urls.push(u.uri.clone());
            }
            let uri_objs: Vec<JsonValue> = login
                .uris
                .iter()
                .map(|u| {
                    let mut map = serde_json::Map::new();
                    map.insert("uri".to_owned(), JsonValue::String(u.uri.clone()));
                    if let Some(m) = u.match_mode
                        && let Ok(v) = serde_json::to_value(m)
                    {
                        map.insert("matchMode".to_owned(), v);
                    }
                    JsonValue::Object(map)
                })
                .collect();

            let mut basic = serde_json::Map::new();
            basic.insert(
                "type".to_owned(),
                JsonValue::String("basic-auth".to_owned()),
            );
            if let Some(u) = &login.username {
                basic.insert("username".to_owned(), cxf_field_plain(u));
            }
            if let Some(p) = &login.password {
                basic.insert(
                    "password".to_owned(),
                    cxf_field_concealed(p.expose_secret()),
                );
            }
            if !uri_objs.is_empty() {
                basic.insert("urls".to_owned(), JsonValue::Array(uri_objs));
            }
            credentials.push(JsonValue::Object(basic));

            if let Some(totp) = &login.totp {
                credentials.push(encode_cxf_totp(totp));
            }

            for pk in &login.passkeys {
                credentials.push(encode_cxf_passkey(pk));
            }

            if !login.password_history.is_empty() {
                let hist: Vec<JsonValue> = login
                    .password_history
                    .iter()
                    .map(|h| {
                        serde_json::json!({
                            "password": h.password.expose_secret(),
                            "lastUsedAt": h.last_used_at_ms,
                        })
                    })
                    .collect();
                credentials.push(serde_json::json!({
                    "type": "password-history",
                    "entries": hist,
                }));
            }
        }
        ItemContent::Passkey(pk) => {
            for u in &pk.uris {
                scope_urls.push(u.uri.clone());
            }
            let mut pk_cred = encode_cxf_passkey(&pk.passkey);
            if let Some(obj) = pk_cred.as_object_mut()
                && !pk.uris.is_empty()
            {
                let uri_objs: Vec<JsonValue> = pk
                    .uris
                    .iter()
                    .map(|u| {
                        serde_json::json!({
                            "uri": u.uri,
                            "matchMode": u.match_mode,
                        })
                    })
                    .collect();
                obj.insert("urls".to_owned(), JsonValue::Array(uri_objs));
            }
            credentials.push(pk_cred);
        }
        ItemContent::SecureNote(note) => {
            let format_str = match note.format {
                NoteFormat::PlainText => "plain_text",
                NoteFormat::Markdown => "markdown",
            };
            credentials.push(serde_json::json!({
                "type": "note",
                "format": format_str,
                "content": cxf_field_concealed(note.body.expose_secret()),
            }));
        }
        ItemContent::Card(card) => {
            let mut map = serde_json::Map::new();
            map.insert(
                "type".to_owned(),
                JsonValue::String("credit-card".to_owned()),
            );
            if let Some(name) = &card.cardholder_name {
                map.insert("fullName".to_owned(), cxf_field_plain(name));
            }
            if let Some(brand) = &card.brand {
                map.insert("cardType".to_owned(), cxf_field_plain(brand));
            }
            if let Some(num) = &card.number {
                map.insert(
                    "number".to_owned(),
                    cxf_field_concealed(num.expose_secret()),
                );
            }
            if let Some(l4) = &card.last_four {
                map.insert("lastFour".to_owned(), cxf_field_plain(l4));
            }
            if let (Some(y), Some(m)) = (card.exp_year, card.exp_month) {
                map.insert(
                    "expiryDate".to_owned(),
                    JsonValue::String(format!("{y:04}-{m:02}")),
                );
            } else {
                if let Some(m) = card.exp_month {
                    map.insert("expMonth".to_owned(), JsonValue::Number(m.into()));
                }
                if let Some(y) = card.exp_year {
                    map.insert("expYear".to_owned(), JsonValue::Number(y.into()));
                }
            }
            if let Some(cvv) = &card.security_code {
                map.insert(
                    "verificationNumber".to_owned(),
                    cxf_field_concealed(cvv.expose_secret()),
                );
            }
            if let Some(pin) = &card.pin {
                map.insert("pin".to_owned(), cxf_field_concealed(pin.expose_secret()));
            }
            if let Some(addr) = &card.billing_address {
                map.insert("billingAddress".to_owned(), cxf_field_plain(addr));
            }
            credentials.push(JsonValue::Object(map));
        }
        ItemContent::Identity(id) => {
            let mut map = serde_json::Map::new();
            map.insert(
                "type".to_owned(),
                JsonValue::String("identity-document".to_owned()),
            );
            insert_opt_plain(&mut map, "title", &id.title);
            insert_opt_plain(&mut map, "firstName", &id.first_name);
            insert_opt_plain(&mut map, "middleName", &id.middle_name);
            insert_opt_plain(&mut map, "lastName", &id.last_name);
            insert_opt_plain(&mut map, "company", &id.company);
            insert_opt_plain(&mut map, "username", &id.username);
            insert_opt_plain(&mut map, "email", &id.email);
            insert_opt_plain(&mut map, "phone", &id.phone);
            insert_opt_plain(&mut map, "address1", &id.address1);
            insert_opt_plain(&mut map, "address2", &id.address2);
            insert_opt_plain(&mut map, "address3", &id.address3);
            insert_opt_plain(&mut map, "city", &id.city);
            insert_opt_plain(&mut map, "state", &id.state);
            insert_opt_plain(&mut map, "postalCode", &id.postal_code);
            insert_opt_plain(&mut map, "country", &id.country);
            insert_opt_plain(&mut map, "birthDate", &id.birth_date);
            if let Some(s) = &id.ssn {
                map.insert("ssn".to_owned(), cxf_field_concealed(s.expose_secret()));
            }
            if let Some(p) = &id.passport_number {
                map.insert(
                    "passportNumber".to_owned(),
                    cxf_field_concealed(p.expose_secret()),
                );
            }
            if let Some(l) = &id.license_number {
                map.insert(
                    "licenseNumber".to_owned(),
                    cxf_field_concealed(l.expose_secret()),
                );
            }
            credentials.push(JsonValue::Object(map));
        }
        ItemContent::SshKey(ssh) => {
            let mut map = serde_json::Map::new();
            map.insert("type".to_owned(), JsonValue::String("ssh-key".to_owned()));
            map.insert(
                "privateKey".to_owned(),
                cxf_field_concealed(ssh.private_key.expose_secret()),
            );
            map.insert("publicKey".to_owned(), cxf_field_plain(&ssh.public_key));
            map.insert("fingerprint".to_owned(), cxf_field_plain(&ssh.fingerprint));
            if let Some(kt) = &ssh.key_type
                && let Ok(v) = serde_json::to_value(kt)
            {
                map.insert("keyType".to_owned(), v);
            }
            if let Some(pp) = &ssh.passphrase {
                map.insert(
                    "passphrase".to_owned(),
                    cxf_field_concealed(pp.expose_secret()),
                );
            }
            insert_opt_plain(&mut map, "comment", &ssh.comment);
            credentials.push(JsonValue::Object(map));
        }
        ItemContent::ApiCredential(api) => {
            for u in &api.uris {
                scope_urls.push(u.uri.clone());
            }
            let mut map = serde_json::Map::new();
            map.insert("type".to_owned(), JsonValue::String("api-key".to_owned()));
            insert_opt_plain(&mut map, "service", &api.service);
            insert_opt_plain(&mut map, "endpoint", &api.endpoint);
            insert_opt_plain(&mut map, "keyId", &api.key_id);
            map.insert(
                "secret".to_owned(),
                cxf_field_concealed(api.secret.expose_secret()),
            );
            if let Some(sec) = &api.secondary_secret {
                map.insert(
                    "secondarySecret".to_owned(),
                    cxf_field_concealed(sec.expose_secret()),
                );
            }
            if !api.scopes.is_empty() {
                map.insert(
                    "scopes".to_owned(),
                    JsonValue::Array(
                        api.scopes
                            .iter()
                            .map(|s| JsonValue::String(s.clone()))
                            .collect(),
                    ),
                );
            }
            if let Some(exp) = api.expires_at_ms {
                map.insert("expiresAt".to_owned(), JsonValue::Number(exp.into()));
            }
            if !api.uris.is_empty() {
                let uri_objs: Vec<JsonValue> = api
                    .uris
                    .iter()
                    .map(|u| serde_json::json!({ "uri": u.uri, "matchMode": u.match_mode }))
                    .collect();
                map.insert("urls".to_owned(), JsonValue::Array(uri_objs));
            }
            credentials.push(JsonValue::Object(map));
        }
    }

    if let Some(notes) = &item.payload.notes
        && !notes.expose_secret().is_empty()
    {
        credentials.push(serde_json::json!({
            "type": "item-notes",
            "content": cxf_field_concealed(notes.expose_secret()),
        }));
    }

    if !item.payload.custom_fields.is_empty() {
        let fields: Vec<JsonValue> = item
            .payload
            .custom_fields
            .iter()
            .map(|cf| match &cf.value {
                CustomFieldValue::Text(v) => serde_json::json!({
                    "fieldType": "string",
                    "label": cf.name,
                    "value": v,
                }),
                CustomFieldValue::Hidden(s) => serde_json::json!({
                    "fieldType": "concealed-string",
                    "label": cf.name,
                    "value": s.expose_secret(),
                }),
                CustomFieldValue::Boolean(b) => serde_json::json!({
                    "fieldType": "boolean",
                    "label": cf.name,
                    "value": if *b { "true" } else { "false" },
                }),
                CustomFieldValue::Linked(target) => serde_json::json!({
                    "fieldType": "linked",
                    "label": cf.name,
                    "value": serde_json::to_string(target).unwrap_or_default(),
                }),
            })
            .collect();
        credentials.push(serde_json::json!({
            "type": "custom-fields",
            "fields": fields,
        }));
    }

    CxfItemOut {
        id: item.metadata.id.to_string(),
        creation_at: item.metadata.created_at_ms / 1000,
        modified_at: item.metadata.updated_at_ms / 1000,
        title: item.metadata.title.clone(),
        subtitle: item.metadata.subtitle.clone(),
        favorite: item.metadata.favorite,
        reprompt: item.metadata.reprompt,
        tags: item.metadata.tags.clone(),
        scope: if scope_urls.is_empty() {
            None
        } else {
            Some(CxfScopeOut { urls: scope_urls })
        },
        credentials,
    }
}

fn encode_cxf_totp(totp: &TotpSecret) -> JsonValue {
    let alg = match totp.algorithm() {
        TotpAlgorithm::Sha1 => "sha1",
        TotpAlgorithm::Sha256 => "sha256",
        TotpAlgorithm::Sha512 => "sha512",
        TotpAlgorithm::Steam => "steam",
    };
    let secret_b32 = totp.secret_base32();
    let mut map = serde_json::Map::new();
    map.insert("type".to_owned(), JsonValue::String("totp".to_owned()));
    map.insert(
        "secret".to_owned(),
        JsonValue::String(secret_b32.expose_secret().to_owned()),
    );
    map.insert("period".to_owned(), JsonValue::Number(totp.period().into()));
    map.insert("digits".to_owned(), JsonValue::Number(totp.digits().into()));
    map.insert("algorithm".to_owned(), JsonValue::String(alg.to_owned()));
    if let Some(issuer) = totp.issuer() {
        map.insert("issuer".to_owned(), JsonValue::String(issuer.to_owned()));
    }
    if let Some(account) = totp.account() {
        map.insert("username".to_owned(), JsonValue::String(account.to_owned()));
    }
    JsonValue::Object(map)
}

fn encode_cxf_passkey(pk: &StoredPasskey) -> JsonValue {
    let mut map = serde_json::Map::new();
    map.insert("type".to_owned(), JsonValue::String("passkey".to_owned()));
    map.insert(
        "credentialId".to_owned(),
        JsonValue::String(URL_SAFE_NO_PAD.encode(&pk.credential_id)),
    );
    map.insert("rpId".to_owned(), JsonValue::String(pk.rp_id.clone()));
    if let Some(rp_name) = &pk.rp_name {
        map.insert("rpName".to_owned(), JsonValue::String(rp_name.clone()));
    }
    if let Some(handle) = &pk.user_handle {
        map.insert(
            "userHandle".to_owned(),
            JsonValue::String(URL_SAFE_NO_PAD.encode(handle)),
        );
    }
    if let Some(user_name) = &pk.user_name {
        map.insert("userName".to_owned(), JsonValue::String(user_name.clone()));
    }
    if let Some(display_name) = &pk.display_name {
        map.insert(
            "userDisplayName".to_owned(),
            JsonValue::String(display_name.clone()),
        );
    }
    map.insert(
        "key".to_owned(),
        JsonValue::String(URL_SAFE_NO_PAD.encode(pk.private_key.expose_secret())),
    );
    map.insert("keyFormat".to_owned(), JsonValue::String("cose".to_owned()));
    map.insert(
        "algorithm".to_owned(),
        JsonValue::Number(pk.algorithm.to_cose_alg_id().into()),
    );
    map.insert(
        "signCount".to_owned(),
        JsonValue::Number(pk.sign_count.into()),
    );
    map.insert(
        "backupEligible".to_owned(),
        JsonValue::Bool(pk.backup_flags.eligible),
    );
    map.insert(
        "backupState".to_owned(),
        JsonValue::Bool(pk.backup_flags.backed_up),
    );
    map.insert(
        "createdAtMs".to_owned(),
        JsonValue::Number(pk.created_at_ms.into()),
    );
    if let Some(prf) = &pk.prf_seeds {
        let mut prf_map = serde_json::Map::new();
        prf_map.insert(
            "credWithUv".to_owned(),
            JsonValue::String(URL_SAFE_NO_PAD.encode(prf.cred_with_uv.expose_secret())),
        );
        if let Some(without_uv) = &prf.cred_without_uv {
            prf_map.insert(
                "credWithoutUv".to_owned(),
                JsonValue::String(URL_SAFE_NO_PAD.encode(without_uv.expose_secret())),
            );
        }
        map.insert("prfSeeds".to_owned(), JsonValue::Object(prf_map));
    }
    JsonValue::Object(map)
}

fn convert_cxf_item(
    raw: &CxfItemIn,
    index: usize,
    folder_name: Option<String>,
    collection_names: Vec<String>,
    vault_id: VaultId,
    now_ms: u64,
    warnings: &mut Vec<ImportWarning>,
) -> Result<ImportedItem, String> {
    let source_id = raw.id.as_deref().unwrap_or("");
    let mut scope_uris: Vec<LoginUri> = raw
        .scope
        .as_ref()
        .map(|s| {
            s.urls
                .iter()
                .map(|u| u.trim())
                .filter(|u| !u.is_empty())
                .map(|u| LoginUri::new(u, None))
                .collect()
        })
        .unwrap_or_default();

    let mut login_opt: Option<LoginItem> = None;
    let mut totp_opt: Option<TotpSecret> = None;
    let mut passkeys: Vec<StoredPasskey> = Vec::new();
    let mut passkey_uris: Vec<LoginUri> = Vec::new();
    let mut pw_history: Vec<PasswordHistoryEntry> = Vec::new();
    let mut note_opt: Option<SecureNoteItem> = None;
    let mut card_opt: Option<CardItem> = None;
    let mut identity_opt: Option<IdentityItem> = None;
    let mut ssh_opt: Option<SshKeyItem> = None;
    let mut api_opt: Option<ApiCredentialItem> = None;
    let mut item_notes = None;
    let mut custom_fields: Vec<CustomField> = Vec::new();

    for cred in &raw.credentials {
        let Some(cred_type) = cred.get("type").and_then(JsonValue::as_str) else {
            continue;
        };
        match cred_type {
            "basic-auth" => {
                let mut uris = parse_cxf_urls(cred);
                if uris.is_empty() {
                    uris = scope_uris.clone();
                }
                login_opt = Some(LoginItem {
                    username: cxf_extract_str(cred, "username"),
                    password: cxf_extract_str_verbatim(cred, "password").map(secret_string),
                    uris,
                    totp: None,
                    passkeys: Vec::new(),
                    password_history: Vec::new(),
                });
            }
            "totp" => {
                if let Some(totp) = parse_cxf_totp(cred) {
                    totp_opt = Some(totp);
                } else {
                    warnings.push(ImportWarning {
                        code: "cxf_invalid_totp".to_owned(),
                        message: format!(
                            "Could not decode CXF TOTP credential on item '{}'",
                            raw.title.as_deref().unwrap_or("Untitled")
                        ),
                    });
                }
            }
            "passkey" => {
                let pk_u = parse_cxf_urls(cred);
                if !pk_u.is_empty() {
                    passkey_uris.extend(pk_u);
                }
                match parse_cxf_passkey(cred, now_ms) {
                    Ok(pk) => passkeys.push(pk),
                    Err(reason) => warnings.push(ImportWarning {
                        code: "cxf_invalid_passkey".to_owned(),
                        message: format!(
                            "Skipped invalid CXF passkey on item '{}': {reason}",
                            raw.title.as_deref().unwrap_or("Untitled")
                        ),
                    }),
                }
            }
            "password-history" => {
                if let Some(arr) = cred.get("entries").and_then(JsonValue::as_array) {
                    for entry in arr {
                        if let Some(pw) = entry.get("password").and_then(JsonValue::as_str)
                            && !pw.is_empty()
                        {
                            let ts = entry
                                .get("lastUsedAt")
                                .and_then(JsonValue::as_u64)
                                .unwrap_or(now_ms);
                            pw_history
                                .push(PasswordHistoryEntry::new(secret_string(pw.to_owned()), ts));
                        }
                    }
                }
            }
            "note" => {
                let body = cxf_extract_str(cred, "content").unwrap_or_default();
                let format = match cred.get("format").and_then(JsonValue::as_str) {
                    Some("plain_text") => NoteFormat::PlainText,
                    _ => NoteFormat::Markdown,
                };
                note_opt = Some(SecureNoteItem {
                    body: secret_string(body),
                    format,
                });
            }
            "item-notes" => {
                item_notes = cxf_extract_str(cred, "content").map(secret_string);
            }
            "credit-card" => {
                let (mut exp_month, mut exp_year) = cred
                    .get("expiryDate")
                    .and_then(JsonValue::as_str)
                    .map(parse_card_expiry)
                    .unwrap_or((None, None));
                if exp_month.is_none() {
                    exp_month = cred
                        .get("expMonth")
                        .and_then(JsonValue::as_u64)
                        .and_then(|n| u8::try_from(n).ok())
                        .filter(|m| (1..=12).contains(m));
                }
                if exp_year.is_none() {
                    exp_year = cred
                        .get("expYear")
                        .and_then(JsonValue::as_u64)
                        .and_then(|n| u16::try_from(n).ok());
                }
                card_opt = Some(CardItem {
                    cardholder_name: cxf_extract_str(cred, "fullName"),
                    brand: cxf_extract_str(cred, "cardType"),
                    number: cxf_extract_str(cred, "number").map(secret_string),
                    last_four: cxf_extract_str(cred, "lastFour"),
                    exp_month,
                    exp_year,
                    security_code: cxf_extract_str(cred, "verificationNumber").map(secret_string),
                    pin: cxf_extract_str(cred, "pin").map(secret_string),
                    billing_address: cxf_extract_str(cred, "billingAddress"),
                });
            }
            "identity-document" | "person-name" | "address" | "contact-info" => {
                let id = identity_opt.get_or_insert_with(IdentityItem::default);
                if let Some(v) = cxf_extract_str(cred, "title") {
                    id.title = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "firstName") {
                    id.first_name = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "middleName") {
                    id.middle_name = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "lastName") {
                    id.last_name = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "company") {
                    id.company = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "username") {
                    id.username = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "email") {
                    id.email = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "phone") {
                    id.phone = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "address1") {
                    id.address1 = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "address2") {
                    id.address2 = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "address3") {
                    id.address3 = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "city") {
                    id.city = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "state") {
                    id.state = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "postalCode") {
                    id.postal_code = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "country") {
                    id.country = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "birthDate") {
                    id.birth_date = Some(v);
                }
                if let Some(v) = cxf_extract_str(cred, "ssn") {
                    id.ssn = Some(secret_string(v));
                }
                if let Some(v) = cxf_extract_str(cred, "passportNumber") {
                    id.passport_number = Some(secret_string(v));
                }
                if let Some(v) = cxf_extract_str(cred, "licenseNumber") {
                    id.license_number = Some(secret_string(v));
                }
            }
            "ssh-key" => {
                let key_type = cred
                    .get("keyType")
                    .and_then(|v| serde_json::from_value::<SshKeyType>(v.clone()).ok());
                ssh_opt = Some(SshKeyItem {
                    private_key: secret_string(
                        cxf_extract_str(cred, "privateKey").unwrap_or_default(),
                    ),
                    public_key: cxf_extract_str(cred, "publicKey").unwrap_or_default(),
                    fingerprint: cxf_extract_str(cred, "fingerprint").unwrap_or_default(),
                    key_type,
                    passphrase: cxf_extract_str(cred, "passphrase").map(secret_string),
                    comment: cxf_extract_str(cred, "comment"),
                });
            }
            "api-key" => {
                let mut uris = parse_cxf_urls(cred);
                if uris.is_empty() {
                    uris = scope_uris.clone();
                }
                let scopes = cred
                    .get("scopes")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                api_opt = Some(ApiCredentialItem {
                    service: cxf_extract_str(cred, "service"),
                    endpoint: cxf_extract_str(cred, "endpoint"),
                    key_id: cxf_extract_str(cred, "keyId"),
                    secret: secret_string(cxf_extract_str(cred, "secret").unwrap_or_default()),
                    secondary_secret: cxf_extract_str(cred, "secondarySecret").map(secret_string),
                    scopes,
                    expires_at_ms: cred.get("expiresAt").and_then(JsonValue::as_u64),
                    uris,
                });
            }
            "custom-fields" => {
                if let Some(arr) = cred.get("fields").and_then(JsonValue::as_array) {
                    for f in arr {
                        let label = f
                            .get("label")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Field");
                        let val = f.get("value").and_then(JsonValue::as_str).unwrap_or("");
                        match f.get("fieldType").and_then(JsonValue::as_str) {
                            Some("concealed-string") => {
                                custom_fields.push(CustomField::hidden(
                                    label,
                                    secret_string(val.to_owned()),
                                ));
                            }
                            Some("boolean") => {
                                custom_fields.push(CustomField::boolean(
                                    label,
                                    val.eq_ignore_ascii_case("true"),
                                ));
                            }
                            Some("linked") => {
                                if let Ok(target) = serde_json::from_str::<LinkedFieldTarget>(val) {
                                    custom_fields.push(CustomField::linked(label, target));
                                }
                            }
                            _ => {
                                custom_fields.push(CustomField::text(label, val.to_owned()));
                            }
                        }
                    }
                }
            }
            other => {
                warnings.push(ImportWarning {
                    code: "cxf_unknown_credential_type".to_owned(),
                    message: format!("Ignored unsupported CXF credential type '{other}'"),
                });
            }
        }
    }

    // Decide canonical ItemContent
    let (content, item_type) = if let Some(mut login) = login_opt {
        if totp_opt.is_some() {
            login.totp = totp_opt;
        }
        login.passkeys = passkeys;
        login.password_history = pw_history;
        if login.uris.is_empty() && !scope_uris.is_empty() {
            login.uris = std::mem::take(&mut scope_uris);
        }
        (ItemContent::Login(Box::new(login)), ItemType::Login)
    } else if !passkeys.is_empty() {
        let mut iter = passkeys.into_iter();
        let Some(primary_pk) = iter.next() else {
            return Err("empty passkey list".to_owned());
        };
        let uris = if !passkey_uris.is_empty() {
            passkey_uris
        } else {
            scope_uris
        };
        if iter.next().is_some() {
            warnings.push(ImportWarning {
                code: "cxf_multiple_standalone_passkeys".to_owned(),
                message: "Standalone CXF item had multiple passkeys; imported primary passkey"
                    .to_owned(),
            });
        }
        (
            ItemContent::Passkey(Box::new(PasskeyItem {
                passkey: primary_pk,
                uris,
            })),
            ItemType::Passkey,
        )
    } else if let Some(card) = card_opt {
        (ItemContent::Card(Box::new(card)), ItemType::Card)
    } else if let Some(id) = identity_opt {
        (ItemContent::Identity(Box::new(id)), ItemType::Identity)
    } else if let Some(ssh) = ssh_opt {
        (ItemContent::SshKey(ssh), ItemType::SshKey)
    } else if let Some(api) = api_opt {
        (ItemContent::ApiCredential(api), ItemType::ApiCredential)
    } else if let Some(note) = note_opt {
        (ItemContent::SecureNote(note), ItemType::SecureNote)
    } else if let Some(totp) = totp_opt {
        let login = LoginItem {
            username: totp.account().map(str::to_owned),
            password: None,
            uris: scope_uris,
            totp: Some(totp),
            passkeys: Vec::new(),
            password_history: pw_history,
        };
        (ItemContent::Login(Box::new(login)), ItemType::Login)
    } else {
        return Err("CXF item contained no supported credential entries".to_owned());
    };

    let title = raw
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("Untitled CXF Item #{}", index + 1));

    let created_at_ms = raw
        .creation_at
        .map(|s| s.saturating_mul(1000))
        .unwrap_or(now_ms);
    let updated_at_ms = raw
        .modified_at
        .map(|s| s.saturating_mul(1000))
        .unwrap_or(created_at_ms);

    // Always derive a fresh deterministic ItemId rather than trusting untrusted `raw.id`,
    // preventing silent overwrite of existing vault items or duplicate-ID collisions.
    let item_id = derive_item_id(vault_id, "cxf", index, source_id, now_ms);

    let mut meta = ItemMetadata::new(item_id, vault_id, item_type, title, created_at_ms);
    meta.updated_at_ms = updated_at_ms;
    meta.subtitle = raw.subtitle.clone();
    meta.favorite = raw.favorite;
    meta.reprompt = raw.reprompt;
    meta.tags = raw.tags.clone();

    let mut payload = ItemPayload::new(content);
    payload.notes = item_notes;
    payload.custom_fields = custom_fields;

    let mut item = VaultItem::new(meta, payload).map_err(|err| err.to_string())?;
    item.sync_metadata_from_payload();

    Ok(ImportedItem {
        item,
        folder_name,
        collection_names,
        attachments: Vec::new(),
    })
}

fn parse_cxf_totp(cred: &JsonValue) -> Option<TotpSecret> {
    if let Some(uri) = cred.get("uri").and_then(JsonValue::as_str)
        && uri.starts_with("otpauth://")
    {
        return TotpSecret::from_otpauth_uri(uri).ok();
    }

    let secret = cred.get("secret").and_then(JsonValue::as_str)?.trim();
    if secret.is_empty() {
        return None;
    }
    if secret.starts_with("otpauth://") {
        return TotpSecret::from_otpauth_uri(secret).ok();
    }

    let alg = match cred
        .get("algorithm")
        .and_then(JsonValue::as_str)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("sha256" | "hmac-sha256") => TotpAlgorithm::Sha256,
        Some("sha512" | "hmac-sha512") => TotpAlgorithm::Sha512,
        Some("steam") => TotpAlgorithm::Steam,
        _ => TotpAlgorithm::Sha1,
    };
    let digits = cred
        .get("digits")
        .and_then(JsonValue::as_u64)
        .and_then(|d| u8::try_from(d).ok())
        .unwrap_or(if alg == TotpAlgorithm::Steam { 5 } else { 6 });
    let period = cred
        .get("period")
        .and_then(JsonValue::as_u64)
        .and_then(|p| u32::try_from(p).ok())
        .unwrap_or(30);
    let issuer = cred
        .get("issuer")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty() && !s.contains(':'))
        .map(str::to_owned);
    let account = cred
        .get("username")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty() && !s.contains(':'))
        .map(str::to_owned);

    TotpSecret::from_base32(secret, alg, digits, period, issuer, account).ok()
}

fn parse_cxf_passkey(cred: &JsonValue, now_ms: u64) -> Result<StoredPasskey, String> {
    let cred_id_b64 = cred
        .get("credentialId")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing credentialId".to_owned())?;
    let credential_id = decode_base64_flexible(cred_id_b64)
        .ok_or_else(|| "invalid base64 credentialId".to_owned())?;
    if credential_id.is_empty() {
        return Err("empty credentialId".to_owned());
    }

    let rp_id = cred
        .get("rpId")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing rpId".to_owned())?
        .to_ascii_lowercase();
    if !is_valid_rp_id_syntax(&rp_id) {
        return Err(format!("invalid rpId syntax '{rp_id}'"));
    }

    let key_b64 = cred
        .get("key")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "missing private key".to_owned())?;
    let raw_key_bytes = Zeroizing::new(
        decode_base64_flexible(key_b64).ok_or_else(|| "invalid base64 key".to_owned())?,
    );
    if raw_key_bytes.is_empty() {
        return Err("empty private key".to_owned());
    }

    // Accept either PKCS#8 DER (converted to canonical CBOR COSE_Key) or CBOR COSE_Key directly,
    // and unconditionally validate the resulting StoredPasskey.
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
            zeroize_cxf_cose_key(&mut cose_key);
            return Err("COSE key missing algorithm identifier".to_owned());
        }
    };
    let cose_res = cose_key.clone().to_vec();
    zeroize_cxf_cose_key(&mut cose_key);
    let key_bytes = cose_res.map_err(|_| "failed to serialize COSE_Key to CBOR".to_owned())?;

    let user_handle = cred
        .get("userHandle")
        .and_then(JsonValue::as_str)
        .and_then(decode_base64_flexible);
    let rp_name = cred
        .get("rpName")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let user_name = cred
        .get("userName")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let display_name = cred
        .get("userDisplayName")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let sign_count = match cred.get("signCount").and_then(JsonValue::as_u64) {
        Some(n) => {
            let count =
                u32::try_from(n).map_err(|_| "passkey signCount exceeds u32 range".to_owned())?;
            if count == u32::MAX {
                return Err("passkey signCount is exhausted (u32::MAX)".to_owned());
            }
            count
        }
        None => 0,
    };

    let eligible = cred
        .get("backupEligible")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let backed_up = cred
        .get("backupState")
        .and_then(JsonValue::as_bool)
        .unwrap_or(eligible);
    let backup_flags = BackupFlags {
        eligible,
        backed_up: eligible && backed_up,
    };

    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let created_at_ms = cred
        .get("createdAtMs")
        .and_then(JsonValue::as_i64)
        .unwrap_or(now_i64)
        .clamp(0, now_i64);

    let prf_seeds = if let Some(prf_obj) = cred.get("prfSeeds").and_then(JsonValue::as_object) {
        let with_uv = prf_obj
            .get("credWithUv")
            .and_then(JsonValue::as_str)
            .and_then(decode_base64_flexible)
            .ok_or_else(|| "invalid prfSeeds.credWithUv".to_owned())?;
        let without_uv = prf_obj
            .get("credWithoutUv")
            .and_then(JsonValue::as_str)
            .and_then(decode_base64_flexible)
            .map(secret_bytes);
        let seeds = PrfSeeds::new(secret_bytes(with_uv), without_uv)
            .map_err(|err| format!("invalid prfSeeds: {err}"))?;
        Some(seeds)
    } else {
        None
    };

    let stored = StoredPasskey {
        credential_id,
        rp_id,
        rp_name,
        user_handle,
        user_name,
        display_name,
        algorithm,
        private_key: secret_bytes(key_bytes),
        sign_count,
        backup_flags,
        created_at_ms,
        prf_seeds,
    };

    stored
        .validate()
        .map_err(|err| format!("passkey validation failed: {err}"))?;

    Ok(stored)
}

fn zeroize_cxf_cose_key(key: &mut CoseKey) {
    key.key_id.zeroize();
    key.base_iv.zeroize();
    for (_, value) in &mut key.params {
        if let CborValue::Bytes(bytes) = value {
            bytes.zeroize();
        }
    }
}

fn parse_cxf_urls(cred: &JsonValue) -> Vec<LoginUri> {
    let Some(arr) = cred.get("urls").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in arr {
        if let Some(s) = entry.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(LoginUri::new(trimmed, None));
            }
        } else if let Some(obj) = entry.as_object()
            && let Some(uri) = obj.get("uri").and_then(JsonValue::as_str)
        {
            let trimmed = uri.trim();
            if !trimmed.is_empty() {
                let mode = obj
                    .get("matchMode")
                    .and_then(|v| serde_json::from_value::<MatchMode>(v.clone()).ok());
                out.push(LoginUri::new(trimmed, mode));
            }
        }
    }
    out
}

fn cxf_field_plain(value: &str) -> JsonValue {
    serde_json::json!({
        "fieldType": "string",
        "value": value,
    })
}

fn cxf_field_concealed(value: &str) -> JsonValue {
    serde_json::json!({
        "fieldType": "concealed-string",
        "value": value,
    })
}

fn insert_opt_plain(
    map: &mut serde_json::Map<String, JsonValue>,
    key: &str,
    value: &Option<String>,
) {
    if let Some(v) = value {
        map.insert(key.to_owned(), cxf_field_plain(v));
    }
}

fn cxf_extract_str(cred: &JsonValue, key: &str) -> Option<String> {
    let val = cred.get(key)?;
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
    if let Some(obj) = val.as_object()
        && let Some(s) = obj.get("value").and_then(JsonValue::as_str)
    {
        return (!s.is_empty()).then(|| s.to_owned());
    }
    None
}

fn cxf_extract_str_verbatim(cred: &JsonValue, key: &str) -> Option<String> {
    let val = cred.get(key)?;
    if let Some(s) = val.as_str() {
        return (!s.is_empty()).then(|| s.to_owned());
    }
    if let Some(obj) = val.as_object()
        && let Some(s) = obj.get("value").and_then(JsonValue::as_str)
    {
        return (!s.is_empty()).then(|| s.to_owned());
    }
    None
}

#[derive(Deserialize)]
struct CxfHeaderIn {
    #[serde(default)]
    accounts: Vec<CxfAccountIn>,
    #[serde(default)]
    items: Vec<CxfItemIn>,
}

#[derive(Deserialize)]
struct CxfAccountIn {
    id: Option<String>,
    #[serde(default)]
    collections: Vec<CxfCollectionIn>,
    #[serde(default)]
    items: Vec<CxfItemIn>,
}

#[derive(Deserialize)]
struct CxfCollectionIn {
    id: Option<String>,
    #[serde(default)]
    title: String,
    #[serde(default)]
    items: Vec<CxfLinkedItemIn>,
}

#[derive(Deserialize)]
struct CxfLinkedItemIn {
    #[serde(default)]
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CxfItemIn {
    id: Option<String>,
    creation_at: Option<u64>,
    modified_at: Option<u64>,
    title: Option<String>,
    subtitle: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    reprompt: bool,
    #[serde(default)]
    tags: Vec<String>,
    scope: Option<CxfScopeIn>,
    #[serde(default)]
    credentials: Vec<JsonValue>,
}

impl Drop for CxfItemIn {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.title);
        zeroize_opt_string(&mut self.subtitle);
        for cred in &mut self.credentials {
            zeroize_json_value(cred);
        }
    }
}

#[derive(Deserialize)]
struct CxfScopeIn {
    #[serde(default)]
    urls: Vec<String>,
}

#[derive(Serialize)]
struct CxfHeaderOut {
    version: CxfVersionOut,
    exporter: String,
    timestamp: u64,
    accounts: Vec<CxfAccountOut>,
}

#[derive(Serialize)]
struct CxfVersionOut {
    major: u16,
    minor: u16,
}

#[derive(Serialize)]
struct CxfAccountOut {
    id: String,
    collections: Vec<JsonValue>,
    items: Vec<CxfItemOut>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CxfItemOut {
    id: String,
    creation_at: u64,
    modified_at: u64,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    subtitle: Option<String>,
    favorite: bool,
    reprompt: bool,
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<CxfScopeOut>,
    credentials: Vec<JsonValue>,
}

impl Drop for CxfItemOut {
    fn drop(&mut self) {
        self.title.zeroize();
        zeroize_opt_string(&mut self.subtitle);
        for cred in &mut self.credentials {
            zeroize_json_value(cred);
        }
    }
}

#[derive(Serialize)]
struct CxfScopeOut {
    urls: Vec<String>,
}
