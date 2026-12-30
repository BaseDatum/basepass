// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Validation, secret-column payload serialization, prompt schema encoding, and typed
//! [`VaultItem`] conversion for BasePass sensitive-data Requests (BP-18).

use std::collections::HashSet;
use std::fmt;

use basepass_core::ItemType;
use basepass_core::ids::{FolderId, ItemId, VaultId};
use basepass_core::item::{
    ApiCredentialItem, CardItem, CustomField, IdentityItem, ItemContent, ItemMetadata, ItemPayload,
    LoginItem, LoginUri, NoteFormat, SecureNoteItem, SshKeyItem, VaultItem,
};
use basepass_core::totp::{TotpAlgorithm, TotpSecret};
use basepass_crypto::secret::{
    ExposeSecret, REDACTED, SecretBytes, SecretString, secret_string, serde_helpers as secret_serde,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::StoreError;
use crate::sends::payload::validate_link_base_url;

use super::{
    CreateDataRequest, MAX_REQUEST_SUBMISSION_BYTES, RequestFieldKindDto, RequestFieldSpec,
    RequestStatus, RequestSubmissionRecord, SubmittedAnswer, SubmittedAnswerValue,
};

/// Schema version stored inside `data_requests.prompt_schema_json`.
pub const PROMPT_SCHEMA_VERSION: u16 = 1;

/// Schema version stored inside `data_request_submissions.payload_secret`.
pub const SUBMISSION_PAYLOAD_SCHEMA_VERSION: u16 = 1;

/// Envelope stored in `data_requests.prompt_schema_json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PromptSchemaEnvelope {
    pub version: u16,
    pub fields: Vec<RequestFieldSpec>,
    pub auto_revoke_on_fulfilled: bool,
}

/// Encode `fields` and `auto_revoke_on_fulfilled` into `data_requests.prompt_schema_json`.
pub(crate) fn encode_prompt_schema(
    fields: &[RequestFieldSpec],
    auto_revoke_on_fulfilled: bool,
) -> Result<String, StoreError> {
    let env = PromptSchemaEnvelope {
        version: PROMPT_SCHEMA_VERSION,
        fields: fields.to_vec(),
        auto_revoke_on_fulfilled,
    };
    serde_json::to_string(&env)
        .map_err(|err| StoreError::Validation(format!("encode prompt schema: {err}")))
}

/// Decode `data_requests.prompt_schema_json` (supports both [`PromptSchemaEnvelope`] and a bare
/// JSON array of [`RequestFieldSpec`] for forward/backward compatibility).
pub(crate) fn decode_prompt_schema(
    json: &str,
) -> Result<(Vec<RequestFieldSpec>, bool), StoreError> {
    if let Ok(env) = serde_json::from_str::<PromptSchemaEnvelope>(json) {
        return Ok((env.fields, env.auto_revoke_on_fulfilled));
    }
    let fields: Vec<RequestFieldSpec> = serde_json::from_str(json)
        .map_err(|err| StoreError::Schema(format!("decode prompt_schema_json: {err}")))?;
    Ok((fields, false))
}

/// One stored answer entry inside `data_request_submissions.payload_secret`.
///
/// File answer bytes are NOT duplicated inline in SQLite; they live in Private Base's sealed blob
/// store and are referenced via canonical `BlobRef::to_value_bytes()`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum StoredAnswerValue {
    Text {
        #[serde(with = "secret_serde::secret_string")]
        value: SecretString,
    },
    File {
        name: String,
        mime: String,
        /// Canonical `BlobRef::to_value_bytes()` referencing the sealed blob in Private Base.
        blob_ref_bytes: Vec<u8>,
    },
}

impl fmt::Debug for StoredAnswerValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { .. } => f
                .debug_struct("StoredAnswerValue::Text")
                .field("value", &REDACTED)
                .finish(),
            Self::File { name, mime, .. } => f
                .debug_struct("StoredAnswerValue::File")
                .field("name", name)
                .field("mime", mime)
                .field("blob_ref_bytes", &REDACTED)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredAnswer {
    pub name: String,
    pub value: StoredAnswerValue,
}

/// Secret-column JSON document persisted in `data_request_submissions.payload_secret`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredSubmissionPayload {
    pub schema_version: u16,
    pub answers: Vec<StoredAnswer>,
}

/// Encode a [`StoredSubmissionPayload`] into zeroizing UTF-8 JSON bytes ready for
/// `PrivateBase::set_secret`.
pub(crate) fn encode_stored_submission(
    payload: &StoredSubmissionPayload,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let mut buf = Vec::with_capacity(512);
    if let Err(err) = serde_json::to_writer(&mut buf, payload) {
        buf.zeroize();
        return Err(StoreError::Validation(format!(
            "failed to encode request submission payload ({:?})",
            err.classify()
        )));
    }
    Ok(Zeroizing::new(buf))
}

/// Decode a [`StoredSubmissionPayload`] from revealed `payload_secret` bytes.
pub(crate) fn decode_stored_submission(
    bytes: &[u8],
) -> Result<StoredSubmissionPayload, StoreError> {
    let payload: StoredSubmissionPayload = serde_json::from_slice(bytes).map_err(|err| {
        StoreError::Schema(format!(
            "failed to decode data_request_submissions.payload_secret ({:?})",
            err.classify()
        ))
    })?;
    if payload.schema_version == 0 || payload.schema_version > SUBMISSION_PAYLOAD_SCHEMA_VERSION {
        return Err(StoreError::Schema(format!(
            "unsupported request submission payload schema version {}",
            payload.schema_version
        )));
    }
    Ok(payload)
}

/// Validate [`CreateDataRequest`] against `link-core` v1 constraints before calling Private Base.
pub(crate) fn validate_create_data_request(
    req: &CreateDataRequest,
    now_ms: u64,
) -> Result<(String, u64), StoreError> {
    let title_chars = req.title.chars().count();
    if title_chars == 0
        || title_chars > link_core::LINK_COLLECT_MAX_TITLE_CHARS
        || req.title.trim().is_empty()
        || req.title.chars().any(char::is_control)
    {
        return Err(StoreError::Validation(format!(
            "request title must be 1..={} printable characters",
            link_core::LINK_COLLECT_MAX_TITLE_CHARS
        )));
    }

    if let Some(ref msg) = req.message
        && msg.chars().count() > link_core::LINK_COLLECT_MAX_MESSAGE_CHARS
    {
        return Err(StoreError::Validation(format!(
            "request message must be at most {} characters",
            link_core::LINK_COLLECT_MAX_MESSAGE_CHARS
        )));
    }

    if let Some(ref label) = req.requester_label {
        let len = label.chars().count();
        if len == 0
            || len > link_core::LINK_COLLECT_MAX_LABEL_CHARS
            || label.trim().is_empty()
            || label.chars().any(char::is_control)
        {
            return Err(StoreError::Validation(format!(
                "requester_label must be 1..={} printable characters",
                link_core::LINK_COLLECT_MAX_LABEL_CHARS
            )));
        }
    }

    if req.fields.is_empty() || req.fields.len() > link_core::LINK_COLLECT_MAX_FIELDS {
        return Err(StoreError::Validation(format!(
            "request must declare 1..={} fields",
            link_core::LINK_COLLECT_MAX_FIELDS
        )));
    }

    let mut seen_names = HashSet::with_capacity(req.fields.len());
    for field in &req.fields {
        if !is_valid_field_name(&field.name) {
            return Err(StoreError::Validation(format!(
                "invalid request field name '{}': must match ^[a-z][a-z0-9_]{{0,31}}$",
                field.name
            )));
        }
        if !seen_names.insert(field.name.as_str()) {
            return Err(StoreError::Validation(format!(
                "duplicate request field name '{}'",
                field.name
            )));
        }
        let label_len = field.label.chars().count();
        if label_len == 0
            || label_len > link_core::LINK_COLLECT_MAX_LABEL_CHARS
            || field.label.trim().is_empty()
            || field.label.chars().any(char::is_control)
        {
            return Err(StoreError::Validation(format!(
                "request field '{}' label must be 1..={} printable characters",
                field.name,
                link_core::LINK_COLLECT_MAX_LABEL_CHARS
            )));
        }
    }

    if req.max_submissions == 0 || req.max_submissions > link_core::LINK_COLLECT_MAX_SUBMISSIONS {
        return Err(StoreError::Validation(format!(
            "max_submissions must be in 1..={}",
            link_core::LINK_COLLECT_MAX_SUBMISSIONS
        )));
    }

    if matches!(req.expires, privatebase::Expiry::Never) {
        return Err(StoreError::Validation(
            "request links must have an expiry (at most 30 days)".to_owned(),
        ));
    }

    let expires_at_ms = req
        .expires
        .resolve(now_ms)
        .map_err(|err| StoreError::Validation(err.to_string()))?
        .ok_or_else(|| {
            StoreError::Validation("request links must have an expiry (at most 30 days)".to_owned())
        })?;
    let max_delta_ms = link_core::LINK_COLLECT_MAX_EXPIRY_SECS.saturating_mul(1_000);
    if expires_at_ms.saturating_sub(now_ms) > max_delta_ms {
        return Err(StoreError::Validation(
            "request link expiry must be at most 30 days from now".to_owned(),
        ));
    }

    let link_base = match req.link_base.as_deref() {
        Some(base) => validate_link_base_url(base)?,
        None => super::DEFAULT_REQUEST_LINK_BASE.to_owned(),
    };

    Ok((link_base, expires_at_ms))
}

/// Validate that total inline submission answer bytes stay within v1's
/// [`MAX_REQUEST_SUBMISSION_BYTES`] (`32_764` bytes) cap.
pub(crate) fn validate_submission_size(answers: &[SubmittedAnswer]) -> Result<(), StoreError> {
    let mut total: usize = 0;
    for answer in answers {
        total = total.saturating_add(answer.name.len());
        match &answer.value {
            SubmittedAnswerValue::Text(text) => {
                total = total.saturating_add(text.expose_secret().len());
            }
            SubmittedAnswerValue::File { name, mime, bytes } => {
                total = total
                    .saturating_add(name.len())
                    .saturating_add(mime.len())
                    .saturating_add(bytes.expose_secret().len());
            }
        }
    }
    if total > MAX_REQUEST_SUBMISSION_BYTES {
        return Err(StoreError::Validation(format!(
            "request submission payload ({total} bytes) exceeds v1 inline cap of \
             {MAX_REQUEST_SUBMISSION_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Convert [`RequestFieldKindDto`] into [`privatebase::RequestFieldKind`].
#[must_use]
pub(crate) const fn to_pb_field_kind(kind: RequestFieldKindDto) -> privatebase::RequestFieldKind {
    match kind {
        RequestFieldKindDto::Text => privatebase::RequestFieldKind::Text,
        RequestFieldKindDto::Secret => privatebase::RequestFieldKind::Secret,
        RequestFieldKindDto::Multiline => privatebase::RequestFieldKind::Multiline,
        RequestFieldKindDto::File => privatebase::RequestFieldKind::File,
    }
}

/// Convert [`RequestFieldSpec`] into [`privatebase::RequestField`].
#[must_use]
pub(crate) fn to_pb_field(spec: &RequestFieldSpec) -> privatebase::RequestField {
    privatebase::RequestField {
        name: spec.name.clone(),
        label: spec.label.clone(),
        kind: to_pb_field_kind(spec.kind),
        required: spec.required,
    }
}

/// Convert [`RequestStatus`] to its canonical CRDT-ranked SQLite string value.
#[must_use]
pub(crate) const fn request_status_to_str(status: RequestStatus) -> &'static str {
    match status {
        RequestStatus::Open => "open",
        RequestStatus::Fulfilled => "fulfilled",
        RequestStatus::Expired => "expired",
        RequestStatus::Revoked => "revoked",
    }
}

/// Parse a canonical SQLite string into [`RequestStatus`].
pub(crate) fn request_status_from_str(value: &str) -> Result<RequestStatus, StoreError> {
    match value {
        "open" => Ok(RequestStatus::Open),
        "fulfilled" => Ok(RequestStatus::Fulfilled),
        "expired" => Ok(RequestStatus::Expired),
        "revoked" => Ok(RequestStatus::Revoked),
        other => Err(StoreError::Schema(format!(
            "unrecognized data_requests.status value '{other}'"
        ))),
    }
}

/// One file attachment extracted from a submission for storage via `VaultStore::put_attachment`.
pub(crate) struct ExtractedAttachment {
    pub file_name: String,
    pub mime_type: Option<String>,
    pub bytes: SecretBytes,
}

/// Convert a decrypted [`RequestSubmissionRecord`] into a typed [`VaultItem`] and list of
/// extracted file attachments ready to persist via [`crate::VaultStore::put_item`] and
/// [`crate::VaultStore::put_attachment`].
pub(crate) fn build_vault_item_from_submission(
    submission: &RequestSubmissionRecord,
    vault_id: VaultId,
    item_id: ItemId,
    item_type: ItemType,
    title: String,
    folder_id: Option<FolderId>,
    now_ms: u64,
) -> Result<(VaultItem, Vec<ExtractedAttachment>), StoreError> {
    if title.trim().is_empty() {
        return Err(StoreError::Validation(
            "imported item title must not be empty".to_owned(),
        ));
    }

    let mut text_answers: Vec<(&str, &SecretString)> = Vec::new();
    let mut attachments: Vec<ExtractedAttachment> = Vec::new();
    for answer in &submission.answers {
        match &answer.value {
            SubmittedAnswerValue::Text(secret) => {
                text_answers.push((answer.name.as_str(), secret));
            }
            SubmittedAnswerValue::File { name, mime, bytes } => {
                let file_name = if name.trim().is_empty() {
                    format!("{}.bin", answer.name)
                } else {
                    name.clone()
                };
                let mime_type = (!mime.trim().is_empty()).then(|| mime.clone());
                attachments.push(ExtractedAttachment {
                    file_name,
                    mime_type,
                    bytes: bytes.clone(),
                });
            }
        }
    }

    let mut notes: Option<SecretString> = None;
    let mut custom_fields: Vec<CustomField> = Vec::new();

    let content = match item_type {
        ItemType::Login => {
            let mut login = LoginItem::default();
            for (name, val) in text_answers {
                let key = name.trim().to_ascii_lowercase();
                let raw = val.expose_secret();
                match key.as_str() {
                    "username" | "user" | "login" if login.username.is_none() => {
                        login.username = Some(raw.to_owned());
                    }
                    "email" if login.username.is_none() => {
                        login.username = Some(raw.to_owned());
                    }
                    "password" | "pass" | "passphrase" | "secret" if login.password.is_none() => {
                        login.password = Some(val.clone());
                    }
                    "uri" | "url" | "website" | "domain" if !raw.trim().is_empty() => {
                        login.uris.push(LoginUri::new(raw.trim(), None));
                    }
                    "totp" | "otp" | "otpauth" if login.totp.is_none() => {
                        let parsed = if raw.trim().starts_with("otpauth://") {
                            TotpSecret::from_otpauth_uri(raw.trim()).ok()
                        } else {
                            TotpSecret::from_base32(
                                raw.trim(),
                                TotpAlgorithm::Sha1,
                                6,
                                30,
                                None,
                                None,
                            )
                            .ok()
                        };
                        if let Some(totp) = parsed {
                            login.totp = Some(totp);
                        } else {
                            custom_fields.push(CustomField::hidden(name, val.clone()));
                        }
                    }
                    "notes" | "note" | "comments" if notes.is_none() => {
                        notes = Some(val.clone());
                    }
                    _ => {
                        custom_fields.push(CustomField::hidden(name, val.clone()));
                    }
                }
            }
            ItemContent::Login(Box::new(login))
        }
        ItemType::SecureNote => {
            let mut body_parts: Vec<String> = Vec::new();
            let mut primary_body: Option<SecretString> = None;
            for (name, val) in &text_answers {
                let key = name.trim().to_ascii_lowercase();
                if matches!(key.as_str(), "body" | "note" | "notes" | "text" | "message")
                    && primary_body.is_none()
                    && text_answers.len() == 1
                {
                    primary_body = Some((*val).clone());
                } else {
                    body_parts.push(format!("{name}: {}", val.expose_secret()));
                    custom_fields.push(CustomField::hidden(*name, (*val).clone()));
                }
            }
            let body = match primary_body {
                Some(b) => b,
                None => {
                    let joined = Zeroizing::new(body_parts.join("\n"));
                    for part in &mut body_parts {
                        part.zeroize();
                    }
                    secret_string(joined.as_str().to_owned())
                }
            };
            ItemContent::SecureNote(SecureNoteItem {
                body,
                format: NoteFormat::PlainText,
            })
        }
        ItemType::Card => {
            let mut card = CardItem::default();
            for (name, val) in text_answers {
                let key = name.trim().to_ascii_lowercase();
                let raw = val.expose_secret();
                match key.as_str() {
                    "cardholder_name" | "cardholder" | "name" if card.cardholder_name.is_none() => {
                        card.cardholder_name = Some(raw.to_owned());
                    }
                    "brand" if card.brand.is_none() => {
                        card.brand = Some(raw.to_owned());
                    }
                    "number" | "card_number" | "pan" if card.number.is_none() => {
                        card.number = Some(val.clone());
                    }
                    "exp_month" | "expiry_month" if card.exp_month.is_none() => {
                        if let Ok(m) = raw.trim().parse::<u8>()
                            && (1..=12).contains(&m)
                        {
                            card.exp_month = Some(m);
                        } else {
                            custom_fields.push(CustomField::hidden(name, val.clone()));
                        }
                    }
                    "exp_year" | "expiry_year" if card.exp_year.is_none() => {
                        if let Ok(y) = raw.trim().parse::<u16>() {
                            card.exp_year = Some(y);
                        } else {
                            custom_fields.push(CustomField::hidden(name, val.clone()));
                        }
                    }
                    "security_code" | "cvv" | "cvc" if card.security_code.is_none() => {
                        card.security_code = Some(val.clone());
                    }
                    "pin" if card.pin.is_none() => {
                        card.pin = Some(val.clone());
                    }
                    "billing_address" | "address" if card.billing_address.is_none() => {
                        card.billing_address = Some(raw.to_owned());
                    }
                    "notes" | "note" if notes.is_none() => {
                        notes = Some(val.clone());
                    }
                    _ => custom_fields.push(CustomField::hidden(name, val.clone())),
                }
            }
            ItemContent::Card(Box::new(card))
        }
        ItemType::Identity => {
            let mut id_item = IdentityItem::default();
            for (name, val) in text_answers {
                let key = name.trim().to_ascii_lowercase();
                let raw = val.expose_secret();
                match key.as_str() {
                    "title" | "salutation" if id_item.title.is_none() => {
                        id_item.title = Some(raw.to_owned());
                    }
                    "first_name" if id_item.first_name.is_none() => {
                        id_item.first_name = Some(raw.to_owned());
                    }
                    "middle_name" if id_item.middle_name.is_none() => {
                        id_item.middle_name = Some(raw.to_owned());
                    }
                    "last_name" if id_item.last_name.is_none() => {
                        id_item.last_name = Some(raw.to_owned());
                    }
                    "company" if id_item.company.is_none() => {
                        id_item.company = Some(raw.to_owned());
                    }
                    "username" if id_item.username.is_none() => {
                        id_item.username = Some(raw.to_owned());
                    }
                    "email" if id_item.email.is_none() => {
                        id_item.email = Some(raw.to_owned());
                    }
                    "phone" if id_item.phone.is_none() => {
                        id_item.phone = Some(raw.to_owned());
                    }
                    "address1" | "address" if id_item.address1.is_none() => {
                        id_item.address1 = Some(raw.to_owned());
                    }
                    "address2" if id_item.address2.is_none() => {
                        id_item.address2 = Some(raw.to_owned());
                    }
                    "address3" if id_item.address3.is_none() => {
                        id_item.address3 = Some(raw.to_owned());
                    }
                    "city" if id_item.city.is_none() => {
                        id_item.city = Some(raw.to_owned());
                    }
                    "state" if id_item.state.is_none() => {
                        id_item.state = Some(raw.to_owned());
                    }
                    "postal_code" | "zip" if id_item.postal_code.is_none() => {
                        id_item.postal_code = Some(raw.to_owned());
                    }
                    "country" if id_item.country.is_none() => {
                        id_item.country = Some(raw.to_owned());
                    }
                    "ssn" if id_item.ssn.is_none() => {
                        id_item.ssn = Some(val.clone());
                    }
                    "passport_number" | "passport" if id_item.passport_number.is_none() => {
                        id_item.passport_number = Some(val.clone());
                    }
                    "license_number" | "license" if id_item.license_number.is_none() => {
                        id_item.license_number = Some(val.clone());
                    }
                    "birth_date" | "dob" if id_item.birth_date.is_none() => {
                        id_item.birth_date = Some(raw.to_owned());
                    }
                    "notes" | "note" if notes.is_none() => {
                        notes = Some(val.clone());
                    }
                    _ => custom_fields.push(CustomField::hidden(name, val.clone())),
                }
            }
            ItemContent::Identity(Box::new(id_item))
        }
        ItemType::SshKey => {
            let mut ssh = SshKeyItem::default();
            for (name, val) in text_answers {
                let key = name.trim().to_ascii_lowercase();
                let raw = val.expose_secret();
                match key.as_str() {
                    "private_key" | "key" if ssh.private_key.expose_secret().is_empty() => {
                        ssh.private_key = val.clone();
                    }
                    "public_key" if ssh.public_key.is_empty() => {
                        ssh.public_key = raw.to_owned();
                    }
                    "fingerprint" if ssh.fingerprint.is_empty() => {
                        ssh.fingerprint = raw.to_owned();
                    }
                    "passphrase" if ssh.passphrase.is_none() => {
                        ssh.passphrase = Some(val.clone());
                    }
                    "comment" if ssh.comment.is_none() => {
                        ssh.comment = Some(raw.to_owned());
                    }
                    "notes" | "note" if notes.is_none() => {
                        notes = Some(val.clone());
                    }
                    _ => custom_fields.push(CustomField::hidden(name, val.clone())),
                }
            }
            ItemContent::SshKey(ssh)
        }
        ItemType::ApiCredential => {
            let mut api = ApiCredentialItem::default();
            for (name, val) in text_answers {
                let key = name.trim().to_ascii_lowercase();
                let raw = val.expose_secret();
                match key.as_str() {
                    "service" if api.service.is_none() => {
                        api.service = Some(raw.to_owned());
                    }
                    "endpoint" | "url" if api.endpoint.is_none() => {
                        api.endpoint = Some(raw.to_owned());
                        if !raw.trim().is_empty() {
                            api.uris.push(LoginUri::new(raw.trim(), None));
                        }
                    }
                    "key_id" | "client_id" | "access_key_id" if api.key_id.is_none() => {
                        api.key_id = Some(raw.to_owned());
                    }
                    "secret" | "api_key" | "token" | "access_token" | "client_secret"
                        if api.secret.expose_secret().is_empty() =>
                    {
                        api.secret = val.clone();
                    }
                    "secondary_secret" | "refresh_token" | "signing_secret"
                        if api.secondary_secret.is_none() =>
                    {
                        api.secondary_secret = Some(val.clone());
                    }
                    "notes" | "note" if notes.is_none() => {
                        notes = Some(val.clone());
                    }
                    _ => custom_fields.push(CustomField::hidden(name, val.clone())),
                }
            }
            ItemContent::ApiCredential(api)
        }
        ItemType::Passkey => {
            return Err(StoreError::Validation(
                "cannot import raw form submission as a WebAuthn passkey item; \
                 choose Login, SecureNote, Card, Identity, SshKey, or ApiCredential"
                    .to_owned(),
            ));
        }
    };

    let mut payload = ItemPayload::new(content);
    payload.notes = notes;
    payload.custom_fields = custom_fields;

    let mut metadata = ItemMetadata::new(item_id, vault_id, item_type, title, now_ms);
    metadata.folder_id = folder_id;

    let mut item = VaultItem::new(metadata, payload)?;
    item.sync_metadata_from_payload();

    Ok((item, attachments))
}

fn is_valid_field_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
