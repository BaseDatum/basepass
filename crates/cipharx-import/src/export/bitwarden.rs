// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! In-memory Bitwarden JSON and Bitwarden CSV vault exporters (`Seam W10-S3` / `G26`).
//!
//! Never writes decrypted secrets to disk. All intermediate serialization buffers and secret
//! strings are wrapped in [`zeroize::Zeroizing`] or zeroized on drop before returning
//! [`cipharx_crypto::SecretBytes`].

use std::collections::HashMap;
use std::fmt::Write as _;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cipharx_core::ids::FolderId;
use cipharx_core::item::{
    ApiCredentialItem, CardItem, CustomField, CustomFieldValue, Folder, IdentityItem, ItemContent,
    LoginItem, LoginUri, PasskeyItem, SshKeyItem, VaultItem,
};
use cipharx_core::passkey::{PasskeyAlgorithm, StoredPasskey};
use cipharx_crypto::secret::{ExposeSecret, SecretBytes, secret_bytes};
use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::ImportError;
use crate::export::csv::neutralize_csv_injection;

/// Canonical Bitwarden personal CSV column header.
const BITWARDEN_CSV_HEADERS: [&str; 11] = [
    "folder",
    "favorite",
    "type",
    "name",
    "notes",
    "fields",
    "reprompt",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
];

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportVault {
    encrypted: bool,
    folders: Vec<ExportFolder>,
    items: Vec<ExportItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportFolder {
    id: String,
    name: String,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportItem {
    id: String,
    folder_id: Option<String>,
    #[serde(rename = "type")]
    item_type: u8,
    name: String,
    notes: Option<String>,
    favorite: bool,
    reprompt: u8,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<ExportCustomField>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    password_history: Vec<ExportPasswordHistory>,
    creation_date: String,
    revision_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<ExportLogin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_note: Option<ExportSecureNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<ExportCard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<ExportIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<ExportSshKey>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportCustomField {
    name: String,
    value: Option<String>,
    #[serde(rename = "type")]
    field_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    linked_id: Option<u32>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportPasswordHistory {
    password: String,
    last_used_date: String,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    uris: Vec<ExportLoginUri>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fido2_credentials: Vec<ExportFido2Credential>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportLoginUri {
    uri: String,
    #[serde(rename = "match")]
    match_type: Option<u8>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportFido2Credential {
    credential_id: String,
    key_type: String,
    key_algorithm: String,
    key_curve: String,
    key_value: String,
    rp_id: String,
    rp_name: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    counter: String,
    discoverable: String,
    creation_date: String,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportSecureNote {
    #[serde(rename = "type")]
    note_type: u8,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<String>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Option<String>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportIdentity {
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

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct ExportSshKey {
    private_key: String,
    public_key: String,
    key_fingerprint: String,
}

/// Export CiphArx [`VaultItem`]s and [`Folder`]s to an unencrypted Bitwarden JSON document
/// strictly in RAM, returning a zeroizing [`SecretBytes`] buffer (`Seam W10-S3` / `G26`).
pub fn export_bitwarden_json(
    items: &[VaultItem],
    folders: &[Folder],
) -> Result<SecretBytes, ImportError> {
    let export_folders: Vec<ExportFolder> = folders
        .iter()
        .map(|folder| ExportFolder {
            id: folder.id.to_string(),
            name: folder.name.clone(),
        })
        .collect();

    let mut export_items = Vec::with_capacity(items.len());
    for item in items {
        export_items.push(build_export_item(item));
    }

    let doc = ExportVault {
        encrypted: false,
        folders: export_folders,
        items: export_items,
    };

    let mut json_bytes = Zeroizing::new(serde_json::to_vec_pretty(&doc).map_err(|err| {
        ImportError::Io(std::io::Error::other(format!(
            "failed to serialize Bitwarden JSON export: {err}"
        )))
    })?);
    drop(doc);
    Ok(secret_bytes(std::mem::take(&mut *json_bytes)))
}

/// Export CiphArx [`VaultItem`]s and [`Folder`]s to canonical Bitwarden personal `.csv` format
/// strictly in RAM, returning a zeroizing [`SecretBytes`] buffer (`Seam W10-S3` / `G26`).
///
/// Uses RFC 4180 quoting (`csv::Writer`) and neutralizes spreadsheet formula injection on
/// plain-text metadata columns while preserving `login_password` and `login_totp` verbatim.
pub fn export_bitwarden_csv(
    items: &[VaultItem],
    folders: &[Folder],
) -> Result<SecretBytes, ImportError> {
    let folder_names: HashMap<FolderId, &str> =
        folders.iter().map(|f| (f.id, f.name.as_str())).collect();

    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
    writer
        .write_record(BITWARDEN_CSV_HEADERS)
        .map_err(csv_io_err)?;

    for item in items {
        let folder = item
            .metadata
            .folder_id
            .and_then(|fid| folder_names.get(&fid).copied())
            .unwrap_or("");
        let favorite = if item.metadata.favorite { "1" } else { "" };
        let reprompt = if item.metadata.reprompt { "1" } else { "0" };
        let mut fields_lines: Vec<Zeroizing<String>> = item
            .payload
            .custom_fields
            .iter()
            .map(format_csv_custom_field)
            .collect();

        let (item_type, notes, login_uri, login_username, login_password, login_totp) =
            match &item.payload.content {
                ItemContent::Login(login) => {
                    let uris = join_uris(effective_uris(&login.uris, &item.metadata.uris));
                    let username = login.username.clone().unwrap_or_default();
                    let password = Zeroizing::new(
                        login
                            .password
                            .as_ref()
                            .map(|p| p.expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    let totp = Zeroizing::new(
                        login
                            .totp
                            .as_ref()
                            .map(|t| t.to_otpauth_uri().expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    let notes = Zeroizing::new(
                        item.payload
                            .notes
                            .as_ref()
                            .map(|n| n.expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    ("login", notes, uris, username, password, totp)
                }
                ItemContent::Passkey(pk) => {
                    let uris = join_uris(effective_uris(&pk.uris, &item.metadata.uris));
                    let username = pk.passkey.user_name.clone().unwrap_or_default();
                    fields_lines.push(Zeroizing::new(format!("rp_id: {}", pk.passkey.rp_id)));
                    let notes = Zeroizing::new(
                        item.payload
                            .notes
                            .as_ref()
                            .map(|n| n.expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    (
                        "login",
                        notes,
                        uris,
                        username,
                        Zeroizing::new(String::new()),
                        Zeroizing::new(String::new()),
                    )
                }
                ItemContent::SecureNote(note) => {
                    let combined =
                        combine_note_body(note.body.expose_secret(), item.payload.notes.as_ref());
                    (
                        "note",
                        combined,
                        String::new(),
                        String::new(),
                        Zeroizing::new(String::new()),
                        Zeroizing::new(String::new()),
                    )
                }
                ItemContent::Card(card) => {
                    append_card_csv_fields(card, &mut fields_lines);
                    let notes = Zeroizing::new(
                        item.payload
                            .notes
                            .as_ref()
                            .map(|n| n.expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    (
                        "note",
                        notes,
                        String::new(),
                        String::new(),
                        Zeroizing::new(String::new()),
                        Zeroizing::new(String::new()),
                    )
                }
                ItemContent::Identity(identity) => {
                    append_identity_csv_fields(identity, &mut fields_lines);
                    let notes = Zeroizing::new(
                        item.payload
                            .notes
                            .as_ref()
                            .map(|n| n.expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    (
                        "note",
                        notes,
                        String::new(),
                        String::new(),
                        Zeroizing::new(String::new()),
                        Zeroizing::new(String::new()),
                    )
                }
                ItemContent::SshKey(ssh) => {
                    append_ssh_csv_fields(ssh, &mut fields_lines);
                    let notes = Zeroizing::new(
                        item.payload
                            .notes
                            .as_ref()
                            .map(|n| n.expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    (
                        "note",
                        notes,
                        String::new(),
                        String::new(),
                        Zeroizing::new(String::new()),
                        Zeroizing::new(String::new()),
                    )
                }
                ItemContent::ApiCredential(api) => {
                    append_api_csv_fields(api, &mut fields_lines);
                    let uris = join_uris(effective_uris(&api.uris, &item.metadata.uris));
                    let notes = Zeroizing::new(
                        item.payload
                            .notes
                            .as_ref()
                            .map(|n| n.expose_secret().to_owned())
                            .unwrap_or_default(),
                    );
                    (
                        "note",
                        notes,
                        uris,
                        api.key_id.clone().unwrap_or_default(),
                        Zeroizing::new(String::new()),
                        Zeroizing::new(String::new()),
                    )
                }
            };

        let mut joined_fields = Zeroizing::new(String::new());
        for (idx, line) in fields_lines.iter().enumerate() {
            if idx > 0 {
                joined_fields.push('\n');
            }
            joined_fields.push_str(line);
        }

        let safe_folder = neutralize_csv_injection(folder);
        let safe_name = neutralize_csv_injection(&item.metadata.title);
        let safe_notes = Zeroizing::new(neutralize_csv_injection(&notes).into_owned());
        let safe_fields = Zeroizing::new(neutralize_csv_injection(&joined_fields).into_owned());
        let safe_uri = neutralize_csv_injection(&login_uri);
        let safe_username = neutralize_csv_injection(&login_username);

        writer
            .write_record([
                safe_folder.as_ref(),
                favorite,
                item_type,
                safe_name.as_ref(),
                safe_notes.as_str(),
                safe_fields.as_str(),
                reprompt,
                safe_uri.as_ref(),
                safe_username.as_ref(),
                login_password.as_str(),
                login_totp.as_str(),
            ])
            .map_err(csv_io_err)?;
    }

    let mut raw = Zeroizing::new(
        writer
            .into_inner()
            .map_err(|err| ImportError::Io(err.into_error()))?,
    );
    Ok(secret_bytes(std::mem::take(&mut *raw)))
}

fn build_export_item(item: &VaultItem) -> ExportItem {
    let mut fields: Vec<ExportCustomField> = item
        .payload
        .custom_fields
        .iter()
        .map(map_custom_field)
        .collect();
    let mut notes = item
        .payload
        .notes
        .as_ref()
        .map(|n| n.expose_secret().to_owned());
    let mut password_history = Vec::new();
    let mut login = None;
    let mut secure_note = None;
    let mut card = None;
    let mut identity = None;
    let mut ssh_key = None;

    let item_type = match &item.payload.content {
        ItemContent::Login(l) => {
            password_history = l
                .password_history
                .iter()
                .map(|entry| ExportPasswordHistory {
                    password: entry.password.expose_secret().to_owned(),
                    last_used_date: format_iso8601_ms(entry.last_used_at_ms),
                })
                .collect();
            login = Some(map_export_login(l, &item.metadata.uris));
            1
        }
        ItemContent::SecureNote(note) => {
            let combined =
                combine_note_body(note.body.expose_secret(), item.payload.notes.as_ref());
            notes = if combined.is_empty() {
                None
            } else {
                Some((*combined).clone())
            };
            secure_note = Some(ExportSecureNote { note_type: 0 });
            2
        }
        ItemContent::Card(c) => {
            if let Some(ref pin) = c.pin {
                fields.push(ExportCustomField {
                    name: "PIN".to_owned(),
                    value: Some(pin.expose_secret().to_owned()),
                    field_type: 1,
                    linked_id: None,
                });
            }
            if let Some(ref billing) = c.billing_address {
                fields.push(ExportCustomField {
                    name: "Billing Address".to_owned(),
                    value: Some(billing.clone()),
                    field_type: 0,
                    linked_id: None,
                });
            }
            card = Some(ExportCard {
                cardholder_name: c.cardholder_name.clone(),
                brand: c.brand.clone(),
                number: c.number.as_ref().map(|n| n.expose_secret().to_owned()),
                exp_month: c.exp_month.map(|m| m.to_string()),
                exp_year: c.exp_year.map(|y| y.to_string()),
                code: c
                    .security_code
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned()),
            });
            3
        }
        ItemContent::Identity(id) => {
            if let Some(ref dob) = id.birth_date {
                fields.push(ExportCustomField {
                    name: "Birth Date".to_owned(),
                    value: Some(dob.clone()),
                    field_type: 0,
                    linked_id: None,
                });
            }
            identity = Some(ExportIdentity {
                title: id.title.clone(),
                first_name: id.first_name.clone(),
                middle_name: id.middle_name.clone(),
                last_name: id.last_name.clone(),
                company: id.company.clone(),
                username: id.username.clone(),
                email: id.email.clone(),
                phone: id.phone.clone(),
                address1: id.address1.clone(),
                address2: id.address2.clone(),
                address3: id.address3.clone(),
                city: id.city.clone(),
                state: id.state.clone(),
                postal_code: id.postal_code.clone(),
                country: id.country.clone(),
                ssn: id.ssn.as_ref().map(|s| s.expose_secret().to_owned()),
                passport_number: id
                    .passport_number
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned()),
                license_number: id
                    .license_number
                    .as_ref()
                    .map(|s| s.expose_secret().to_owned()),
            });
            4
        }
        ItemContent::SshKey(ssh) => {
            if let Some(ref pass) = ssh.passphrase {
                fields.push(ExportCustomField {
                    name: "Passphrase".to_owned(),
                    value: Some(pass.expose_secret().to_owned()),
                    field_type: 1,
                    linked_id: None,
                });
            }
            if let Some(ref comment) = ssh.comment {
                fields.push(ExportCustomField {
                    name: "Comment".to_owned(),
                    value: Some(comment.clone()),
                    field_type: 0,
                    linked_id: None,
                });
            }
            ssh_key = Some(ExportSshKey {
                private_key: ssh.private_key.expose_secret().to_owned(),
                public_key: ssh.public_key.clone(),
                key_fingerprint: ssh.fingerprint.clone(),
            });
            5
        }
        ItemContent::ApiCredential(api) => {
            if let Some(ref service) = api.service {
                fields.push(ExportCustomField {
                    name: "Service".to_owned(),
                    value: Some(service.clone()),
                    field_type: 0,
                    linked_id: None,
                });
            }
            if let Some(ref endpoint) = api.endpoint {
                fields.push(ExportCustomField {
                    name: "Endpoint".to_owned(),
                    value: Some(endpoint.clone()),
                    field_type: 0,
                    linked_id: None,
                });
            }
            if let Some(ref key_id) = api.key_id {
                fields.push(ExportCustomField {
                    name: "Key ID".to_owned(),
                    value: Some(key_id.clone()),
                    field_type: 0,
                    linked_id: None,
                });
            }
            fields.push(ExportCustomField {
                name: "API Secret".to_owned(),
                value: Some(api.secret.expose_secret().to_owned()),
                field_type: 1,
                linked_id: None,
            });
            if let Some(ref sec) = api.secondary_secret {
                fields.push(ExportCustomField {
                    name: "Secondary Secret".to_owned(),
                    value: Some(sec.expose_secret().to_owned()),
                    field_type: 1,
                    linked_id: None,
                });
            }
            if !api.scopes.is_empty() {
                fields.push(ExportCustomField {
                    name: "Scopes".to_owned(),
                    value: Some(api.scopes.join(", ")),
                    field_type: 0,
                    linked_id: None,
                });
            }
            secure_note = Some(ExportSecureNote { note_type: 0 });
            2
        }
        ItemContent::Passkey(pk) => {
            login = Some(map_export_passkey_item(pk, &item.metadata.uris));
            1
        }
    };

    ExportItem {
        id: item.metadata.id.to_string(),
        folder_id: item.metadata.folder_id.map(|f| f.to_string()),
        item_type,
        name: item.metadata.title.clone(),
        notes,
        favorite: item.metadata.favorite,
        reprompt: u8::from(item.metadata.reprompt),
        fields,
        password_history,
        creation_date: format_iso8601_ms(item.metadata.created_at_ms),
        revision_date: format_iso8601_ms(item.metadata.updated_at_ms),
        deleted_date: item.metadata.deleted_at_ms.map(format_iso8601_ms),
        login,
        secure_note,
        card,
        identity,
        ssh_key,
    }
}

fn map_export_login(login: &LoginItem, fallback_uris: &[LoginUri]) -> ExportLogin {
    let uris = effective_uris(&login.uris, fallback_uris)
        .iter()
        .map(|entry| ExportLoginUri {
            uri: entry.uri.clone(),
            match_type: entry.match_mode.map(|m| m.to_bitwarden_code()),
        })
        .collect();
    let fido2_credentials = login.passkeys.iter().map(map_export_fido2).collect();
    ExportLogin {
        username: login.username.clone(),
        password: login
            .password
            .as_ref()
            .map(|p| p.expose_secret().to_owned()),
        totp: login
            .totp
            .as_ref()
            .map(|t| t.to_otpauth_uri().expose_secret().to_owned()),
        uris,
        fido2_credentials,
    }
}

fn map_export_passkey_item(pk: &PasskeyItem, fallback_uris: &[LoginUri]) -> ExportLogin {
    let uris = effective_uris(&pk.uris, fallback_uris)
        .iter()
        .map(|entry| ExportLoginUri {
            uri: entry.uri.clone(),
            match_type: entry.match_mode.map(|m| m.to_bitwarden_code()),
        })
        .collect();
    ExportLogin {
        username: pk.passkey.user_name.clone(),
        password: None,
        totp: None,
        uris,
        fido2_credentials: vec![map_export_fido2(&pk.passkey)],
    }
}

fn map_export_fido2(pk: &StoredPasskey) -> ExportFido2Credential {
    let (key_algorithm, key_curve) = match pk.algorithm {
        PasskeyAlgorithm::Es256 => ("ECDSA", "P-256"),
        PasskeyAlgorithm::Es384 => ("ECDSA", "P-384"),
        PasskeyAlgorithm::Es512 => ("ECDSA", "P-521"),
        PasskeyAlgorithm::Ed25519 | PasskeyAlgorithm::EdDsa => ("EdDSA", "Ed25519"),
        PasskeyAlgorithm::Rs256 => ("RSA", "RSA"),
        PasskeyAlgorithm::MlDsa44 => ("ML-DSA", "ML-DSA-44"),
        PasskeyAlgorithm::MlDsa65 => ("ML-DSA", "ML-DSA-65"),
        PasskeyAlgorithm::MlDsa87 => ("ML-DSA", "ML-DSA-87"),
        PasskeyAlgorithm::Other(_) => ("COSE", "COSE"),
    };
    let created_ms = u64::try_from(pk.created_at_ms).unwrap_or(0);
    ExportFido2Credential {
        credential_id: URL_SAFE_NO_PAD.encode(&pk.credential_id),
        key_type: "public-key".to_owned(),
        key_algorithm: key_algorithm.to_owned(),
        key_curve: key_curve.to_owned(),
        key_value: URL_SAFE_NO_PAD.encode(pk.private_key.expose_secret()),
        rp_id: pk.rp_id.clone(),
        rp_name: pk.rp_name.clone(),
        user_handle: pk.user_handle.as_ref().map(|uh| URL_SAFE_NO_PAD.encode(uh)),
        user_name: pk.user_name.clone(),
        user_display_name: pk.display_name.clone(),
        counter: pk.sign_count.to_string(),
        discoverable: pk.user_handle.is_some().to_string(),
        creation_date: format_iso8601_ms(created_ms),
    }
}

fn map_custom_field(field: &CustomField) -> ExportCustomField {
    match &field.value {
        CustomFieldValue::Text(v) => ExportCustomField {
            name: field.name.clone(),
            value: Some(v.clone()),
            field_type: 0,
            linked_id: None,
        },
        CustomFieldValue::Hidden(s) => ExportCustomField {
            name: field.name.clone(),
            value: Some(s.expose_secret().to_owned()),
            field_type: 1,
            linked_id: None,
        },
        CustomFieldValue::Boolean(b) => ExportCustomField {
            name: field.name.clone(),
            value: Some(if *b { "true" } else { "false" }.to_owned()),
            field_type: 2,
            linked_id: None,
        },
        CustomFieldValue::Linked(target) => ExportCustomField {
            name: field.name.clone(),
            value: None,
            field_type: 3,
            linked_id: target.to_bitwarden_linked_id(),
        },
    }
}

fn format_csv_custom_field(field: &CustomField) -> Zeroizing<String> {
    let mut line = Zeroizing::new(String::with_capacity(field.name.len() + 16));
    line.push_str(&field.name);
    line.push_str(": ");
    match &field.value {
        CustomFieldValue::Text(v) => line.push_str(v),
        CustomFieldValue::Hidden(s) => line.push_str(s.expose_secret()),
        CustomFieldValue::Boolean(b) => line.push_str(if *b { "true" } else { "false" }),
        CustomFieldValue::Linked(t) => {
            if let Some(id) = t.to_bitwarden_linked_id() {
                write!(&mut *line, "{id}").ok();
            } else {
                write!(&mut *line, "{t:?}").ok();
            }
        }
    }
    line
}

fn combine_note_body(
    body: &str,
    extra_notes: Option<&cipharx_crypto::SecretString>,
) -> Zeroizing<String> {
    let extra = extra_notes.map(ExposeSecret::expose_secret).unwrap_or("");
    let mut out = Zeroizing::new(String::with_capacity(body.len() + extra.len() + 2));
    if !body.is_empty() {
        out.push_str(body);
    }
    if !extra.is_empty() && extra != body {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(extra);
    }
    out
}

fn append_card_csv_fields(card: &CardItem, out: &mut Vec<Zeroizing<String>>) {
    if let Some(ref v) = card.cardholder_name {
        out.push(Zeroizing::new(format!("Cardholder Name: {v}")));
    }
    if let Some(ref v) = card.brand {
        out.push(Zeroizing::new(format!("Brand: {v}")));
    }
    if let Some(ref v) = card.number {
        out.push(Zeroizing::new(format!("Number: {}", v.expose_secret())));
    }
    if let Some(m) = card.exp_month {
        out.push(Zeroizing::new(format!("Expiration Month: {m:02}")));
    }
    if let Some(y) = card.exp_year {
        out.push(Zeroizing::new(format!("Expiration Year: {y}")));
    }
    if let Some(ref v) = card.security_code {
        out.push(Zeroizing::new(format!(
            "Security Code: {}",
            v.expose_secret()
        )));
    }
    if let Some(ref v) = card.pin {
        out.push(Zeroizing::new(format!("PIN: {}", v.expose_secret())));
    }
    if let Some(ref v) = card.billing_address {
        out.push(Zeroizing::new(format!("Billing Address: {v}")));
    }
}

fn append_identity_csv_fields(id: &IdentityItem, out: &mut Vec<Zeroizing<String>>) {
    let plain_fields: [(&str, Option<&str>); 16] = [
        ("Title", id.title.as_deref()),
        ("First Name", id.first_name.as_deref()),
        ("Middle Name", id.middle_name.as_deref()),
        ("Last Name", id.last_name.as_deref()),
        ("Company", id.company.as_deref()),
        ("Username", id.username.as_deref()),
        ("Email", id.email.as_deref()),
        ("Phone", id.phone.as_deref()),
        ("Address 1", id.address1.as_deref()),
        ("Address 2", id.address2.as_deref()),
        ("Address 3", id.address3.as_deref()),
        ("City", id.city.as_deref()),
        ("State", id.state.as_deref()),
        ("Postal Code", id.postal_code.as_deref()),
        ("Country", id.country.as_deref()),
        ("Birth Date", id.birth_date.as_deref()),
    ];
    for (label, val) in plain_fields {
        if let Some(v) = val.filter(|s| !s.is_empty()) {
            out.push(Zeroizing::new(format!("{label}: {v}")));
        }
    }
    if let Some(ref v) = id.ssn {
        out.push(Zeroizing::new(format!("SSN: {}", v.expose_secret())));
    }
    if let Some(ref v) = id.passport_number {
        out.push(Zeroizing::new(format!(
            "Passport Number: {}",
            v.expose_secret()
        )));
    }
    if let Some(ref v) = id.license_number {
        out.push(Zeroizing::new(format!(
            "License Number: {}",
            v.expose_secret()
        )));
    }
}

fn append_ssh_csv_fields(ssh: &SshKeyItem, out: &mut Vec<Zeroizing<String>>) {
    out.push(Zeroizing::new(format!("Public Key: {}", ssh.public_key)));
    out.push(Zeroizing::new(format!("Fingerprint: {}", ssh.fingerprint)));
    out.push(Zeroizing::new(format!(
        "Private Key: {}",
        ssh.private_key.expose_secret()
    )));
    if let Some(ref pass) = ssh.passphrase {
        out.push(Zeroizing::new(format!(
            "Passphrase: {}",
            pass.expose_secret()
        )));
    }
    if let Some(ref comment) = ssh.comment {
        out.push(Zeroizing::new(format!("Comment: {comment}")));
    }
}

fn append_api_csv_fields(api: &ApiCredentialItem, out: &mut Vec<Zeroizing<String>>) {
    if let Some(ref v) = api.service {
        out.push(Zeroizing::new(format!("Service: {v}")));
    }
    if let Some(ref v) = api.endpoint {
        out.push(Zeroizing::new(format!("Endpoint: {v}")));
    }
    if let Some(ref v) = api.key_id {
        out.push(Zeroizing::new(format!("Key ID: {v}")));
    }
    out.push(Zeroizing::new(format!(
        "API Secret: {}",
        api.secret.expose_secret()
    )));
    if let Some(ref v) = api.secondary_secret {
        out.push(Zeroizing::new(format!(
            "Secondary Secret: {}",
            v.expose_secret()
        )));
    }
    if !api.scopes.is_empty() {
        out.push(Zeroizing::new(format!("Scopes: {}", api.scopes.join(", "))));
    }
}

fn effective_uris<'a>(primary: &'a [LoginUri], fallback: &'a [LoginUri]) -> &'a [LoginUri] {
    if primary.is_empty() {
        fallback
    } else {
        primary
    }
}

fn join_uris(uris: &[LoginUri]) -> String {
    let mut out = String::new();
    for (idx, entry) in uris.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&entry.uri);
    }
    out
}

/// Format Unix epoch milliseconds into canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`)
/// using Howard Hinnant's `civil_from_days` algorithm (zero external date crates).
pub(crate) fn format_iso8601_ms(ts_ms: u64) -> String {
    let total_secs = ts_ms / 1_000;
    let millis = ts_ms % 1_000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's `civil_from_days`: convert days since `1970-01-01` to `(year, month, day)`.
const fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn csv_io_err(err: csv::Error) -> ImportError {
    ImportError::Io(std::io::Error::other(format!(
        "failed to write Bitwarden CSV export: {err}"
    )))
}

#[cfg(test)]
mod tests {
    use cipharx_core::ItemType;
    use cipharx_core::ids::{FolderId, ItemId, VaultId};
    use cipharx_core::item::{ItemMetadata, ItemPayload, NoteFormat, SecureNoteItem};
    use cipharx_core::totp::{TotpAlgorithm, TotpSecret};
    use cipharx_core::uri::MatchMode;
    use cipharx_crypto::secret::SecretString;

    use crate::bitwarden::{parse_bitwarden_csv, parse_bitwarden_json};

    use super::*;

    const NOW_MS: u64 = 1_798_588_800_000; // 2026-12-30T00:00:00.000Z

    #[test]
    fn format_iso8601_ms_matches_known_dates() {
        assert_eq!(format_iso8601_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_iso8601_ms(NOW_MS), "2026-12-30T00:00:00.000Z");
        assert_eq!(
            format_iso8601_ms(1_729_453_535_536),
            "2024-10-20T19:45:35.536Z"
        );
    }

    #[test]
    fn bitwarden_json_export_roundtrips_through_bitwarden_json_importer() {
        let vault_id = VaultId::new_v7(NOW_MS, [1; 10]);
        let folder_id = FolderId::new_v7(NOW_MS, [2; 10]);
        let folder = Folder {
            id: folder_id,
            vault_id,
            name: "Work".to_owned(),
            created_at_ms: NOW_MS,
            updated_at_ms: NOW_MS,
        };

        let mut login_meta = ItemMetadata::new(
            ItemId::new_v7(NOW_MS, [3; 10]),
            vault_id,
            ItemType::Login,
            "GitHub",
            NOW_MS,
        );
        login_meta.folder_id = Some(folder_id);
        login_meta.favorite = true;
        let totp = TotpSecret::from_base32(
            "JBSWY3DPEHPK3PXP",
            TotpAlgorithm::Sha1,
            6,
            30,
            Some("GitHub".to_owned()),
            Some("alice".to_owned()),
        )
        .expect("valid totp");
        let login = LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(SecretString::from("Tr0ub4dor&3!CiphArx")),
            uris: vec![LoginUri::new(
                "https://github.com/login",
                Some(MatchMode::Host),
            )],
            totp: Some(totp),
            ..LoginItem::default()
        };
        let mut login_payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
        login_payload
            .custom_fields
            .push(CustomField::text("Org", "BaseDatum"));
        let login_item = VaultItem::new(login_meta, login_payload).expect("valid login");

        let note_meta = ItemMetadata::new(
            ItemId::new_v7(NOW_MS, [4; 10]),
            vault_id,
            ItemType::SecureNote,
            "Recovery Hints",
            NOW_MS,
        );
        let note_item = VaultItem::new(
            note_meta,
            ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
                body: SecretString::from("Safe deposit #42"),
                format: NoteFormat::PlainText,
            })),
        )
        .expect("valid note");

        let exported =
            export_bitwarden_json(&[login_item, note_item], &[folder]).expect("json export");
        let reimported =
            parse_bitwarden_json(exported.expose_secret(), vault_id, NOW_MS).expect("json import");

        assert_eq!(reimported.folders.len(), 1);
        assert_eq!(reimported.folders[0].name, "Work");
        assert_eq!(reimported.items.len(), 2);
        assert_eq!(reimported.items[0].item.metadata.title, "GitHub");
        assert!(reimported.items[0].item.metadata.favorite);
        assert_eq!(reimported.items[0].folder_name.as_deref(), Some("Work"));
    }

    #[test]
    fn bitwarden_csv_export_roundtrips_and_guards_formulas_without_corrupting_passwords() {
        let vault_id = VaultId::new_v7(NOW_MS, [5; 10]);
        let mut meta = ItemMetadata::new(
            ItemId::new_v7(NOW_MS, [6; 10]),
            vault_id,
            ItemType::Login,
            "=HYPERLINK(\"https://evil.example\")",
            NOW_MS,
        );
        meta.favorite = true;
        let login = LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(SecretString::from("=Secret+Pass-123")),
            uris: vec![LoginUri::new("https://example.com/login", None)],
            ..LoginItem::default()
        };
        let item = VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login))))
            .expect("valid login");

        let exported = export_bitwarden_csv(&[item], &[]).expect("csv export");
        let text = std::str::from_utf8(exported.expose_secret()).expect("utf8 csv");
        assert!(text.contains("'=HYPERLINK("));
        assert!(text.contains("=Secret+Pass-123"));

        let parsed = parse_bitwarden_csv(exported.expose_secret(), vault_id, NOW_MS)
            .expect("bitwarden csv import");
        assert_eq!(parsed.items.len(), 1);
        let ItemContent::Login(ref reimported_login) = parsed.items[0].item.payload.content else {
            panic!("expected login item");
        };
        assert_eq!(
            reimported_login
                .password
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("=Secret+Pass-123")
        );
    }
}
