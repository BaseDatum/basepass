// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bitwarden JSON importers (personal, organization, password-protected encrypted, and
//! account-restricted detection).

use std::collections::{BTreeSet, HashMap};

use arxiph_core::ItemType;
use arxiph_core::ids::VaultId;
use arxiph_core::item::{
    CardItem, CustomField, IdentityItem, ItemContent, ItemMetadata, ItemPayload, LinkedFieldTarget,
    LoginItem, LoginUri, NoteFormat, PasswordHistoryEntry, SecureNoteItem, SshKeyItem, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, StoredPasskey};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_bytes, secret_string};
use passkey_crypto::coset::{
    CborSerializable as _, CoseKey, RegisteredLabelWithPrivate, cbor::Value as CborValue,
};
use passkey_crypto::rust_crypto::RustCryptoSecretKey;
use passkey_crypto::{Pkcs8 as _, SecretKeyT as _};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{
    ImportFormat, ImportWarning, ImportedCollection, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem, new_item_id,
};
use crate::util::{
    decode_base64_flexible, parse_iso8601_ms, parse_openssh_public_key_meta, parse_totp,
    strip_utf8_bom,
};
use crate::zeroize_util::zeroize_opt_string;

use super::crypto::{BitwardenKdfConfig, decrypt_enc_string, derive_and_stretch_key};

/// Parse an unencrypted Bitwarden personal or organization `.json` export in memory.
///
/// If the input is an encrypted Bitwarden JSON export:
/// - Returns [`ImportError::PasswordRequired`] when `passwordProtected` is `true`.
/// - Returns [`ImportError::BitwardenAccountRestricted`] when `encrypted` is `true` and
///   `passwordProtected` is `false` or absent.
pub fn parse_bitwarden_json(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let (bundle, _source_map) = parse_bitwarden_json_with_source_map(bytes, vault_id, now_ms)?;
    Ok(bundle)
}

/// Decrypt and parse a password-protected Bitwarden encrypted `.json` export in memory.
///
/// Reads `kdfType` (`0` = PBKDF2-SHA256, `1` = Argon2id), `kdfIterations`, `kdfMemory`,
/// `kdfParallelism`, and `salt` from the file, derives & stretches the key, authenticates
/// `encKeyValidation_DO_NOT_EDIT` and `data`, and parses the decrypted vault JSON without
/// touching disk.
///
/// Returns [`ImportError::BitwardenAccountRestricted`] with the exact re-export message if
/// the export is account-restricted (`encrypted: true` without `passwordProtected: true`).
pub fn parse_bitwarden_encrypted_json(
    bytes: &[u8],
    password: &SecretString,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let (bundle, _source_map) =
        parse_bitwarden_encrypted_json_with_source_map(bytes, password, vault_id, now_ms)?;
    Ok(bundle)
}

/// Internal classification of a Bitwarden JSON envelope (used by JSON and ZIP entry points).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BitwardenJsonKind {
    Unencrypted,
    PasswordProtected,
    AccountRestricted,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnvelopeProbe {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    password_protected: bool,
}

pub(crate) fn probe_json_kind(
    bytes: &[u8],
    format: ImportFormat,
) -> Result<BitwardenJsonKind, ImportError> {
    let trimmed = strip_utf8_bom(bytes);
    let probe: EnvelopeProbe =
        serde_json::from_slice(trimmed).map_err(|err| ImportError::MalformedInput {
            format,
            detail: format!("invalid Bitwarden JSON: {err}"),
        })?;
    if !probe.encrypted {
        Ok(BitwardenJsonKind::Unencrypted)
    } else if probe.password_protected {
        Ok(BitwardenJsonKind::PasswordProtected)
    } else {
        Ok(BitwardenJsonKind::AccountRestricted)
    }
}

pub(crate) fn parse_bitwarden_json_with_source_map(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
) -> Result<(ImportedVaultBundle, HashMap<String, usize>), ImportError> {
    parse_bitwarden_json_with_source_map_and_limits(
        bytes,
        vault_id,
        now_ms,
        ImportLimits::default(),
    )
}

pub(crate) fn parse_bitwarden_json_with_source_map_and_limits(
    bytes: &[u8],
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<(ImportedVaultBundle, HashMap<String, usize>), ImportError> {
    limits.check_input_len(bytes.len(), ImportFormat::BitwardenJson)?;
    match probe_json_kind(bytes, ImportFormat::BitwardenJson)? {
        BitwardenJsonKind::Unencrypted => parse_unencrypted_payload(
            strip_utf8_bom(bytes),
            ImportFormat::BitwardenJson,
            vault_id,
            now_ms,
            &limits,
        ),
        BitwardenJsonKind::PasswordProtected => Err(ImportError::PasswordRequired {
            format: ImportFormat::BitwardenEncryptedJson,
        }),
        BitwardenJsonKind::AccountRestricted => Err(ImportError::BitwardenAccountRestricted),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedExportEnvelope {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    password_protected: bool,
    salt: Option<String>,
    kdf_type: Option<u32>,
    kdf_iterations: Option<u32>,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    enc_key_validation: Option<String>,
    data: Option<String>,
}

pub(crate) fn parse_bitwarden_encrypted_json_with_source_map(
    bytes: &[u8],
    password: &SecretString,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<(ImportedVaultBundle, HashMap<String, usize>), ImportError> {
    parse_bitwarden_encrypted_json_with_source_map_and_limits(
        bytes,
        password,
        vault_id,
        now_ms,
        ImportLimits::default(),
    )
}

pub(crate) fn parse_bitwarden_encrypted_json_with_source_map_and_limits(
    bytes: &[u8],
    password: &SecretString,
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<(ImportedVaultBundle, HashMap<String, usize>), ImportError> {
    limits.check_input_len(bytes.len(), ImportFormat::BitwardenEncryptedJson)?;
    let trimmed = strip_utf8_bom(bytes);
    let envelope: EncryptedExportEnvelope =
        serde_json::from_slice(trimmed).map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::BitwardenEncryptedJson,
            detail: format!("invalid Bitwarden encrypted JSON: {err}"),
        })?;

    if !envelope.encrypted {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::BitwardenEncryptedJson,
            detail: "input JSON is not marked as encrypted".to_owned(),
        });
    }

    if !envelope.password_protected {
        return Err(ImportError::BitwardenAccountRestricted);
    }

    let kdf_type = envelope
        .kdf_type
        .ok_or_else(|| ImportError::MalformedInput {
            format: ImportFormat::BitwardenEncryptedJson,
            detail: "missing kdfType field in password-protected Bitwarden export".to_owned(),
        })?;
    let salt = envelope
        .salt
        .as_deref()
        .ok_or_else(|| ImportError::MalformedInput {
            format: ImportFormat::BitwardenEncryptedJson,
            detail: "missing salt field in password-protected Bitwarden export".to_owned(),
        })?;
    let data_enc = envelope
        .data
        .as_deref()
        .ok_or_else(|| ImportError::MalformedInput {
            format: ImportFormat::BitwardenEncryptedJson,
            detail: "missing encrypted data payload in Bitwarden export".to_owned(),
        })?;

    let kdf = BitwardenKdfConfig::from_header(
        kdf_type,
        envelope.kdf_iterations,
        envelope.kdf_memory,
        envelope.kdf_parallelism,
    )?;

    let stretched = derive_and_stretch_key(password, salt, kdf)?;

    // Validate the key canary before decrypting the main vault payload.
    if let Some(canary) = envelope.enc_key_validation.as_deref() {
        let _canary_pt =
            decrypt_enc_string(canary, &stretched, ImportFormat::BitwardenEncryptedJson)?;
    }

    let decrypted_json =
        decrypt_enc_string(data_enc, &stretched, ImportFormat::BitwardenEncryptedJson)?;
    limits.check_input_len(
        decrypted_json.expose_secret().len(),
        ImportFormat::BitwardenEncryptedJson,
    )?;

    parse_unencrypted_payload(
        decrypted_json.expose_secret(),
        ImportFormat::BitwardenEncryptedJson,
        vault_id,
        now_ms,
        &limits,
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBitwardenVault {
    #[serde(default)]
    folders: Vec<RawFolder>,
    #[serde(default)]
    collections: Vec<RawCollection>,
    #[serde(default)]
    items: Vec<RawItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawFolder {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCollection {
    id: Option<String>,
    organization_id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawItem {
    id: Option<String>,
    folder_id: Option<String>,
    #[serde(default)]
    collection_ids: Option<Vec<String>>,
    #[serde(rename = "type")]
    item_type: u8,
    name: Option<String>,
    notes: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    reprompt: Option<u8>,
    #[serde(default)]
    fields: Option<Vec<RawCustomField>>,
    #[serde(default)]
    password_history: Option<Vec<RawPasswordHistory>>,
    creation_date: Option<String>,
    revision_date: Option<String>,
    deleted_date: Option<String>,
    login: Option<RawLogin>,
    card: Option<RawCard>,
    identity: Option<RawIdentity>,
    ssh_key: Option<RawSshKey>,
}

impl Drop for RawItem {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.notes);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCustomField {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type")]
    field_type: u8,
    linked_id: Option<u32>,
}

impl Drop for RawCustomField {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.value);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPasswordHistory {
    password: Option<String>,
    last_used_date: Option<String>,
}

impl Drop for RawPasswordHistory {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.password);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default)]
    uris: Option<Vec<RawLoginUri>>,
    #[serde(default)]
    fido2_credentials: Option<Vec<RawFido2Credential>>,
}

impl Drop for RawLogin {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.password);
        zeroize_opt_string(&mut self.totp);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLoginUri {
    uri: Option<String>,
    #[serde(rename = "match")]
    match_type: Option<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawFido2Credential {
    credential_id: Option<String>,
    key_value: Option<String>,
    rp_id: Option<String>,
    rp_name: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_or_u32")]
    counter: Option<u32>,
    #[serde(default, deserialize_with = "de_opt_string_or_bool")]
    discoverable: Option<bool>,
    creation_date: Option<String>,
}

impl Drop for RawFido2Credential {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.key_value);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_or_u64")]
    exp_month: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string_or_u64")]
    exp_year: Option<String>,
    code: Option<String>,
}

impl Drop for RawCard {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.number);
        zeroize_opt_string(&mut self.code);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIdentity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    company: Option<String>,
    username: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    ssn: Option<String>,
    passport_number: Option<String>,
    license_number: Option<String>,
}

impl Drop for RawIdentity {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.ssn);
        zeroize_opt_string(&mut self.passport_number);
        zeroize_opt_string(&mut self.license_number);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSshKey {
    private_key: Option<String>,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

impl Drop for RawSshKey {
    fn drop(&mut self) {
        zeroize_opt_string(&mut self.private_key);
    }
}

fn parse_unencrypted_payload(
    bytes: &[u8],
    format: ImportFormat,
    vault_id: VaultId,
    now_ms: u64,
    limits: &ImportLimits,
) -> Result<(ImportedVaultBundle, HashMap<String, usize>), ImportError> {
    limits.check_json_len(bytes.len(), format)?;
    let raw: RawBitwardenVault =
        serde_json::from_slice(bytes).map_err(|err| ImportError::MalformedInput {
            format,
            detail: format!("failed to parse Bitwarden vault JSON: {err}"),
        })?;

    let total_groups = raw.folders.len().saturating_add(raw.collections.len());
    limits.check_group_count(total_groups, format)?;
    limits.check_entry_count(raw.items.len(), format)?;

    let mut folders = Vec::with_capacity(raw.folders.len());
    let mut folder_id_to_name: HashMap<String, String> = HashMap::new();
    for rf in raw.folders {
        let Some(name) = clean_opt_string(rf.name) else {
            continue;
        };
        let parent_name = extract_nested_parent(&name);
        if let Some(ref fid) = rf.id {
            folder_id_to_name.insert(fid.clone(), name.clone());
        }
        folders.push(ImportedFolder {
            source_id: rf.id,
            name,
            parent_name,
        });
    }

    let mut collections = Vec::with_capacity(raw.collections.len());
    let mut collection_id_to_name: HashMap<String, String> = HashMap::new();
    for rc in raw.collections {
        let Some(name) = clean_opt_string(rc.name) else {
            continue;
        };
        if let Some(ref cid) = rc.id {
            collection_id_to_name.insert(cid.clone(), name.clone());
        }
        collections.push(ImportedCollection {
            source_id: rc.id,
            name,
            organization_id: rc.organization_id,
        });
    }

    let mut items = Vec::with_capacity(raw.items.len());
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut source_id_to_index: HashMap<String, usize> = HashMap::new();
    let mut missing_collections_warned = BTreeSet::new();

    for (idx, mut raw_item) in raw.items.into_iter().enumerate() {
        let source_id = raw_item.id.take();
        let raw_title = clean_opt_string(raw_item.name.take());

        let item_type = match raw_item.item_type {
            1 => ItemType::Login,
            2 => ItemType::SecureNote,
            3 => ItemType::Card,
            4 => ItemType::Identity,
            5 => ItemType::SshKey,
            other => {
                skipped.push(SkippedItem {
                    index: idx,
                    source_id,
                    title: raw_title,
                    reason: format!("unsupported Bitwarden item type code {other}"),
                });
                continue;
            }
        };

        let title = match raw_title {
            Some(t) => t,
            None => {
                warnings.push(ImportWarning {
                    code: "missing_item_title".to_owned(),
                    message: format!(
                        "Bitwarden item #{idx} had no name; defaulted to '(Untitled)'"
                    ),
                });
                "(Untitled)".to_owned()
            }
        };

        let folder_name = raw_item
            .folder_id
            .as_deref()
            .and_then(|fid| folder_id_to_name.get(fid).cloned());

        let mut collection_names = Vec::new();
        if let Some(cids) = raw_item.collection_ids.take() {
            for cid in cids {
                if let Some(cname) = collection_id_to_name.get(&cid) {
                    if !collection_names.contains(cname) {
                        collection_names.push(cname.clone());
                    }
                } else if missing_collections_warned.insert(cid.clone()) {
                    warnings.push(ImportWarning {
                        code: "unknown_collection_id".to_owned(),
                        message: format!(
                            "item references collectionId '{cid}' not listed in collections array"
                        ),
                    });
                }
            }
        }

        let created_at_ms = raw_item
            .creation_date
            .as_deref()
            .and_then(parse_iso8601_ms)
            .unwrap_or(now_ms);
        let updated_at_ms = raw_item
            .revision_date
            .as_deref()
            .and_then(parse_iso8601_ms)
            .unwrap_or(created_at_ms);
        let deleted_at_ms = raw_item.deleted_date.as_deref().and_then(parse_iso8601_ms);

        let custom_fields = map_custom_fields(
            raw_item.fields.take().unwrap_or_default(),
            idx,
            &mut warnings,
        );

        let password_history =
            map_password_history(raw_item.password_history.take().unwrap_or_default(), now_ms);

        let (content, item_notes) = match item_type {
            ItemType::Login => {
                let raw_login = raw_item.login.take().unwrap_or(RawLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: None,
                    fido2_credentials: None,
                });
                let login = map_login(
                    raw_login,
                    password_history,
                    &title,
                    idx,
                    now_ms,
                    &mut warnings,
                );
                (
                    ItemContent::Login(Box::new(login)),
                    opt_secret_string(raw_item.notes.take()),
                )
            }
            ItemType::SecureNote => {
                let body = secret_string(raw_item.notes.take().unwrap_or_default());
                (
                    ItemContent::SecureNote(SecureNoteItem {
                        body,
                        format: NoteFormat::PlainText,
                    }),
                    None,
                )
            }
            ItemType::Card => {
                let raw_card = raw_item.card.take().unwrap_or(RawCard {
                    cardholder_name: None,
                    brand: None,
                    number: None,
                    exp_month: None,
                    exp_year: None,
                    code: None,
                });
                let card = map_card(raw_card, idx, &mut warnings);
                (
                    ItemContent::Card(Box::new(card)),
                    opt_secret_string(raw_item.notes.take()),
                )
            }
            ItemType::Identity => {
                let raw_id = raw_item.identity.take().unwrap_or(RawIdentity {
                    title: None,
                    first_name: None,
                    middle_name: None,
                    last_name: None,
                    company: None,
                    username: None,
                    email: None,
                    phone: None,
                    address1: None,
                    address2: None,
                    address3: None,
                    city: None,
                    state: None,
                    postal_code: None,
                    country: None,
                    ssn: None,
                    passport_number: None,
                    license_number: None,
                });
                let identity = map_identity(raw_id);
                (
                    ItemContent::Identity(Box::new(identity)),
                    opt_secret_string(raw_item.notes.take()),
                )
            }
            ItemType::SshKey => {
                let raw_ssh = raw_item.ssh_key.take().unwrap_or(RawSshKey {
                    private_key: None,
                    public_key: None,
                    key_fingerprint: None,
                });
                let ssh = map_ssh_key(raw_ssh);
                (
                    ItemContent::SshKey(ssh),
                    opt_secret_string(raw_item.notes.take()),
                )
            }
            ItemType::ApiCredential | ItemType::Passkey => {
                // Unreachable from Bitwarden type 1..=5 dispatch above.
                continue;
            }
        };

        let mut payload = ItemPayload::new(content);
        payload.notes = item_notes;
        payload.custom_fields = custom_fields;

        let item_id = new_item_id(now_ms)?;
        let mut metadata = ItemMetadata::new(item_id, vault_id, item_type, &title, created_at_ms);
        metadata.updated_at_ms = updated_at_ms;
        metadata.deleted_at_ms = deleted_at_ms;
        metadata.favorite = raw_item.favorite;
        metadata.reprompt = raw_item.reprompt.unwrap_or(0) != 0;

        let mut vault_item = match VaultItem::new(metadata, payload) {
            Ok(item) => item,
            Err(err) => {
                skipped.push(SkippedItem {
                    index: idx,
                    source_id,
                    title: Some(title),
                    reason: format!("item validation failed: {err}"),
                });
                continue;
            }
        };
        vault_item.sync_metadata_from_payload();

        let item_index = items.len();
        if let Some(sid) = source_id {
            source_id_to_index.insert(sid, item_index);
        }
        items.push(ImportedItem {
            item: vault_item,
            folder_name,
            collection_names,
            attachments: Vec::new(),
        });
    }

    Ok((
        ImportedVaultBundle {
            format,
            folders,
            collections,
            items,
            skipped,
            warnings,
        },
        source_id_to_index,
    ))
}

fn map_login(
    mut raw: RawLogin,
    password_history: Vec<PasswordHistoryEntry>,
    title: &str,
    item_idx: usize,
    now_ms: u64,
    warnings: &mut Vec<ImportWarning>,
) -> LoginItem {
    let username = clean_opt_string(raw.username.take());
    let password = opt_secret_string(raw.password.take());

    let mut uris = Vec::new();
    for raw_uri in raw.uris.take().unwrap_or_default() {
        let Some(uri_str) = clean_opt_string(raw_uri.uri) else {
            continue;
        };
        let match_mode = match raw_uri.match_type {
            Some(code) => match MatchMode::from_bitwarden_code(code) {
                Some(mode) => Some(mode),
                None => {
                    warnings.push(ImportWarning {
                        code: "unknown_uri_match_mode".to_owned(),
                        message: format!(
                            "item #{item_idx} URI had unknown Bitwarden match code {code}; using default matching"
                        ),
                    });
                    None
                }
            },
            None => None,
        };
        uris.push(LoginUri::new(uri_str, match_mode));
    }

    let totp = raw
        .totp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(
            |totp_str| match parse_totp(totp_str, Some(title), username.as_deref()) {
                Ok(secret) => Some(secret),
                Err(err) => {
                    warnings.push(ImportWarning {
                        code: "invalid_totp".to_owned(),
                        message: format!(
                            "item #{item_idx} TOTP could not be parsed ({err}); omitted"
                        ),
                    });
                    None
                }
            },
        );

    let mut passkeys = Vec::new();
    for raw_pk in raw.fido2_credentials.take().unwrap_or_default() {
        match map_fido2_credential(raw_pk, now_ms) {
            Ok(stored) => passkeys.push(stored),
            Err(reason) => {
                warnings.push(ImportWarning {
                    code: "invalid_passkey".to_owned(),
                    message: format!(
                        "item #{item_idx} stored passkey could not be converted ({reason}); omitted"
                    ),
                });
            }
        }
    }

    LoginItem {
        username,
        password,
        uris,
        totp,
        passkeys,
        password_history,
    }
}

fn map_fido2_credential(mut raw: RawFido2Credential, now_ms: u64) -> Result<StoredPasskey, String> {
    let raw_cred_id = clean_opt_string(raw.credential_id.take())
        .ok_or_else(|| "missing credentialId".to_owned())?;
    let credential_id = decode_credential_id(&raw_cred_id)?;

    let rp_id = clean_opt_string(raw.rp_id.take())
        .ok_or_else(|| "missing rpId".to_owned())?
        .to_ascii_lowercase();

    let key_value_b64 = raw
        .key_value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing keyValue".to_owned())?;
    let raw_key_bytes = Zeroizing::new(
        decode_base64_flexible(key_value_b64)
            .ok_or_else(|| "invalid base64/base64url keyValue".to_owned())?,
    );

    // Bitwarden exports fido2Credentials.keyValue as base64url/base64-encoded PKCS#8 DER.
    // Convert to canonical CBOR COSE_Key via `passkey_crypto::rust_crypto::RustCryptoSecretKey`.
    // Also accept raw CBOR COSE_Key bytes as a fallback if already COSE-encoded.
    let mut cose_key = match RustCryptoSecretKey::from_pkcs8(&raw_key_bytes) {
        Ok(secret_key) => secret_key.to_cose_key(),
        Err(_) => CoseKey::from_slice(&raw_key_bytes).map_err(|_| {
            "keyValue is neither supported PKCS#8 DER nor valid COSE_Key CBOR".to_owned()
        })?,
    };

    let algorithm = match cose_key.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => PasskeyAlgorithm::from_iana(alg),
        Some(RegisteredLabelWithPrivate::PrivateUse(id)) => PasskeyAlgorithm::Other(id),
        _ => {
            zeroize_cose_key(&mut cose_key);
            return Err("COSE key missing algorithm identifier".to_owned());
        }
    };

    let cose_bytes = cose_key
        .clone()
        .to_vec()
        .map_err(|_| "failed to serialize COSE_Key to CBOR".to_owned())?;
    zeroize_cose_key(&mut cose_key);

    let user_handle = clean_opt_string(raw.user_handle.take())
        .map(|uh| decode_base64_flexible(&uh).unwrap_or_else(|| uh.into_bytes()));

    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let created_at_ms = raw
        .creation_date
        .as_deref()
        .and_then(parse_iso8601_ms)
        .and_then(|ms| i64::try_from(ms).ok())
        .unwrap_or(now_i64)
        .clamp(0, now_i64);

    let sign_count = raw.counter.unwrap_or(0);
    if sign_count == u32::MAX {
        return Err("passkey counter is exhausted (u32::MAX)".to_owned());
    }

    let _discoverable = raw.discoverable;

    let stored = StoredPasskey {
        credential_id,
        rp_id,
        rp_name: clean_opt_string(raw.rp_name.take()),
        user_handle,
        user_name: clean_opt_string(raw.user_name.take()),
        display_name: clean_opt_string(raw.user_display_name.take()),
        algorithm,
        private_key: secret_bytes(cose_bytes),
        sign_count,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms,
        prf_seeds: None,
    };

    stored
        .validate()
        .map_err(|err| format!("StoredPasskey validation failed: {err}"))?;
    Ok(stored)
}

fn decode_credential_id(raw: &str) -> Result<Vec<u8>, String> {
    if let Ok(uuid) = Uuid::parse_str(raw) {
        return Ok(uuid.as_bytes().to_vec());
    }
    if let Some(decoded) = decode_base64_flexible(raw)
        && !decoded.is_empty()
    {
        return Ok(decoded);
    }
    if raw.is_empty() {
        return Err("empty credentialId".to_owned());
    }
    Ok(raw.as_bytes().to_vec())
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

fn map_card(mut raw: RawCard, item_idx: usize, warnings: &mut Vec<ImportWarning>) -> CardItem {
    let exp_month = raw.exp_month.as_deref().and_then(|raw_m| {
        let trimmed = raw_m.trim();
        if trimmed.is_empty() {
            return None;
        }
        match parse_card_month(trimmed) {
            Some(m) => Some(m),
            None => {
                warnings.push(ImportWarning {
                    code: "invalid_card_exp_month".to_owned(),
                    message: format!(
                        "item #{item_idx} card expiration month '{trimmed}' is not in 1..=12; omitted"
                    ),
                });
                None
            }
        }
    });

    let exp_year = raw.exp_year.as_deref().and_then(|raw_y| {
        let trimmed = raw_y.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed = trimmed.parse::<u16>().ok()?;
        Some(if parsed < 100 { 2000 + parsed } else { parsed })
    });

    let mut card = CardItem {
        cardholder_name: clean_opt_string(raw.cardholder_name.take()),
        brand: clean_opt_string(raw.brand.take()),
        number: opt_secret_string(raw.number.take()),
        last_four: None,
        exp_month,
        exp_year,
        security_code: opt_secret_string(raw.code.take()),
        pin: None,
        billing_address: None,
    };
    card.last_four = card.display_last_four();
    card
}

fn parse_card_month(s: &str) -> Option<u8> {
    if let Ok(n) = s.parse::<u8>() {
        return (1..=12).contains(&n).then_some(n);
    }
    match s.to_ascii_lowercase().as_str() {
        "january" | "jan" => Some(1),
        "february" | "feb" => Some(2),
        "march" | "mar" => Some(3),
        "april" | "apr" => Some(4),
        "may" => Some(5),
        "june" | "jun" => Some(6),
        "july" | "jul" => Some(7),
        "august" | "aug" => Some(8),
        "september" | "sep" | "sept" => Some(9),
        "october" | "oct" => Some(10),
        "november" | "nov" => Some(11),
        "december" | "dec" => Some(12),
        _ => None,
    }
}

fn map_identity(mut raw: RawIdentity) -> IdentityItem {
    IdentityItem {
        title: clean_opt_string(raw.title.take()),
        first_name: clean_opt_string(raw.first_name.take()),
        middle_name: clean_opt_string(raw.middle_name.take()),
        last_name: clean_opt_string(raw.last_name.take()),
        company: clean_opt_string(raw.company.take()),
        username: clean_opt_string(raw.username.take()),
        email: clean_opt_string(raw.email.take()),
        phone: clean_opt_string(raw.phone.take()),
        address1: clean_opt_string(raw.address1.take()),
        address2: clean_opt_string(raw.address2.take()),
        address3: clean_opt_string(raw.address3.take()),
        city: clean_opt_string(raw.city.take()),
        state: clean_opt_string(raw.state.take()),
        postal_code: clean_opt_string(raw.postal_code.take()),
        country: clean_opt_string(raw.country.take()),
        ssn: opt_secret_string(raw.ssn.take()),
        passport_number: opt_secret_string(raw.passport_number.take()),
        license_number: opt_secret_string(raw.license_number.take()),
        birth_date: None,
    }
}

fn map_ssh_key(mut raw: RawSshKey) -> SshKeyItem {
    let public_key = raw.public_key.take().unwrap_or_default().trim().to_owned();
    let fingerprint = raw
        .key_fingerprint
        .take()
        .unwrap_or_default()
        .trim()
        .to_owned();
    let (key_type, comment) = parse_openssh_public_key_meta(&public_key);

    SshKeyItem {
        private_key: secret_string(raw.private_key.take().unwrap_or_default()),
        public_key,
        fingerprint,
        key_type,
        passphrase: None,
        comment,
    }
}

fn map_custom_fields(
    raw_fields: Vec<RawCustomField>,
    item_idx: usize,
    warnings: &mut Vec<ImportWarning>,
) -> Vec<CustomField> {
    let mut out = Vec::with_capacity(raw_fields.len());
    for mut rf in raw_fields {
        let name = clean_opt_string(rf.name.take()).unwrap_or_else(|| "Custom Field".to_owned());
        match rf.field_type {
            0 => out.push(CustomField::text(name, rf.value.take().unwrap_or_default())),
            1 => out.push(CustomField::hidden(
                name,
                secret_string(rf.value.take().unwrap_or_default()),
            )),
            2 => {
                let flag = rf
                    .value
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
                out.push(CustomField::boolean(name, flag));
            }
            3 => {
                let target = match rf.linked_id {
                    Some(id) => LinkedFieldTarget::from_bitwarden_linked_id(id)
                        .unwrap_or_else(|| LinkedFieldTarget::Other(format!("bitwarden:{id}"))),
                    None => LinkedFieldTarget::Other("bitwarden:unknown".to_owned()),
                };
                out.push(CustomField::linked(name, target));
            }
            other => {
                warnings.push(ImportWarning {
                    code: "unknown_custom_field_type".to_owned(),
                    message: format!(
                        "item #{item_idx} custom field '{name}' had unknown Bitwarden type {other}; preserved as hidden"
                    ),
                });
                out.push(CustomField::hidden(
                    name,
                    secret_string(rf.value.take().unwrap_or_default()),
                ));
            }
        }
    }
    out
}

fn map_password_history(
    raw_history: Vec<RawPasswordHistory>,
    fallback_ms: u64,
) -> Vec<PasswordHistoryEntry> {
    raw_history
        .into_iter()
        .filter_map(|mut entry| {
            let pw = entry.password.take().filter(|p| !p.is_empty())?;
            let ts = entry
                .last_used_date
                .as_deref()
                .and_then(parse_iso8601_ms)
                .unwrap_or(fallback_ms);
            Some(PasswordHistoryEntry::new(secret_string(pw), ts))
        })
        .collect()
}

fn clean_opt_string(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn opt_secret_string(opt: Option<String>) -> Option<SecretString> {
    opt.and_then(|s| {
        if s.is_empty() {
            None
        } else {
            Some(secret_string(s))
        }
    })
}

pub(crate) fn extract_nested_parent(folder_name: &str) -> Option<String> {
    let (parent, _leaf) = folder_name.rsplit_once('/')?;
    let trimmed = parent.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn de_opt_string_or_u32<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrU32 {
        Num(u32),
        Str(String),
    }

    let opt = Option::<StringOrU32>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(StringOrU32::Num(n)) => Ok(Some(n)),
        Some(StringOrU32::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<u32>()
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
    }
}

fn de_opt_string_or_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrBool {
        Bool(bool),
        Str(String),
    }

    let opt = Option::<StringOrBool>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(StringOrBool::Bool(b)) => Ok(Some(b)),
        Some(StringOrBool::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
                Ok(Some(true))
            } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
                Ok(Some(false))
            } else {
                Ok(None)
            }
        }
    }
}

fn de_opt_string_or_u64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrU64 {
        Num(u64),
        Str(String),
    }

    let opt = Option::<StringOrU64>::deserialize(deserializer)?;
    Ok(opt.map(|v| match v {
        StringOrU64::Num(n) => n.to_string(),
        StringOrU64::Str(s) => s,
    }))
}
