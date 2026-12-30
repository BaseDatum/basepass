// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Ephemeral `send_payloads` JSON encoding, selective field validation, and SQL tag helpers.
//!
//! `send_payloads` is intentionally NOT declared as a Private Base secret column so that
//! `share_link` includes its explicitly selected fields in `rows.json`. Only the exact fields
//! selected by the caller in [`CreateSendRequest`] are serialized, temporary buffers are zeroized
//! on drop, and the `send_payloads` row is hard-deleted on revocation, expiry, or create failure.

use std::fmt;

use basepass_crypto::secret::{
    ExposeSecret, SecretString, redacted_opt, serde_helpers as secret_serde,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::StoreError;

use super::{CreateSendRequest, SendKind, SendStatus};

/// Schema version stored inside `send_payloads.payload_json`.
pub const SEND_PAYLOAD_SCHEMA_VERSION: u16 = 1;

/// Ephemeral JSON document stored in `send_payloads.payload_json` for export via `share_link`.
///
/// Only the fields explicitly selected for the Send's [`SendKind`] are populated; unrelated vault
/// item fields are never copied. All secret fields use [`SecretString`] with redacted [`fmt::Debug`].
#[derive(Clone, Serialize, Deserialize)]
pub struct SendPayloadDocument {
    /// Payload schema version ([`SEND_PAYLOAD_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Kind of Send (`text`, `credential`, or `file`).
    pub kind: SendKind,
    /// Whether the sender identity should be hidden in the Send viewer.
    pub hide_sender: bool,
    /// Selected plaintext/secret text body (populated only for [`SendKind::Text`]).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "secret_serde::opt_secret_string"
    )]
    pub text: Option<SecretString>,
    /// Selected username (populated only for [`SendKind::Credential`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Selected password (populated only for [`SendKind::Credential`]).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "secret_serde::opt_secret_string"
    )]
    pub password: Option<SecretString>,
    /// Optional notes explicitly selected by the sender.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "secret_serde::opt_secret_string"
    )]
    pub notes: Option<SecretString>,
    /// File name metadata for [`SendKind::File`] (file bytes live in `send_payloads.attachment_ref`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Optional MIME media type for [`SendKind::File`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_mime: Option<String>,
    /// Unencrypted file size in bytes for [`SendKind::File`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size_bytes: Option<u64>,
}

impl fmt::Debug for SendPayloadDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendPayloadDocument")
            .field("schema_version", &self.schema_version)
            .field("kind", &self.kind)
            .field("hide_sender", &self.hide_sender)
            .field("text", &redacted_opt(&self.text))
            .field("username", &self.username)
            .field("password", &redacted_opt(&self.password))
            .field("notes", &redacted_opt(&self.notes))
            .field("file_name", &self.file_name)
            .field("file_mime", &self.file_mime)
            .field("file_size_bytes", &self.file_size_bytes)
            .finish()
    }
}

/// Validate [`CreateSendRequest`] and construct a selectively populated [`SendPayloadDocument`].
pub(crate) fn build_and_validate_payload(
    req: &CreateSendRequest,
    now_ms: u64,
) -> Result<(SendPayloadDocument, Option<u64>), StoreError> {
    if req.name.trim().is_empty() {
        return Err(StoreError::Validation(
            "send name must not be empty".to_owned(),
        ));
    }

    if let Some(0) = req.max_opens {
        return Err(StoreError::Validation(
            "send max_opens must be at least 1".to_owned(),
        ));
    }

    let expires_at_ms = req
        .expires
        .resolve(now_ms)
        .map_err(|err| StoreError::Validation(err.to_string()))?;

    let doc = match req.kind {
        SendKind::Text => {
            let has_text = req
                .text
                .as_ref()
                .is_some_and(|s| !s.expose_secret().is_empty());
            if !has_text {
                return Err(StoreError::Validation(
                    "text send requires non-empty text".to_owned(),
                ));
            }
            SendPayloadDocument {
                schema_version: SEND_PAYLOAD_SCHEMA_VERSION,
                kind: SendKind::Text,
                hide_sender: req.hide_sender,
                text: req.text.clone(),
                username: None,
                password: None,
                notes: req.notes.clone(),
                file_name: None,
                file_mime: None,
                file_size_bytes: None,
            }
        }
        SendKind::Credential => {
            let has_username = req
                .username
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty());
            let has_password = req
                .password
                .as_ref()
                .is_some_and(|p| !p.expose_secret().is_empty());
            let has_notes = req
                .notes
                .as_ref()
                .is_some_and(|n| !n.expose_secret().is_empty());
            if !has_username && !has_password && !has_notes {
                return Err(StoreError::Validation(
                    "credential send requires at least one of username, password, or notes"
                        .to_owned(),
                ));
            }
            SendPayloadDocument {
                schema_version: SEND_PAYLOAD_SCHEMA_VERSION,
                kind: SendKind::Credential,
                hide_sender: req.hide_sender,
                text: None,
                username: req.username.clone(),
                password: req.password.clone(),
                notes: req.notes.clone(),
                file_name: None,
                file_mime: None,
                file_size_bytes: None,
            }
        }
        SendKind::File => {
            let file_name = req
                .file_name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .ok_or_else(|| {
                    StoreError::Validation("file send requires a non-empty file_name".to_owned())
                })?;
            let file_bytes = req.file_bytes.as_ref().ok_or_else(|| {
                StoreError::Validation("file send requires file_bytes".to_owned())
            })?;
            let file_size_bytes =
                u64::try_from(file_bytes.expose_secret().len()).map_err(|_| {
                    StoreError::Validation("file send size exceeds u64 range".to_owned())
                })?;
            SendPayloadDocument {
                schema_version: SEND_PAYLOAD_SCHEMA_VERSION,
                kind: SendKind::File,
                hide_sender: req.hide_sender,
                text: None,
                username: None,
                password: None,
                notes: req.notes.clone(),
                file_name: Some(file_name.to_owned()),
                file_mime: req.file_mime.clone(),
                file_size_bytes: Some(file_size_bytes),
            }
        }
    };

    Ok((doc, expires_at_ms))
}

/// Serialize a [`SendPayloadDocument`] into a zeroizing JSON string ready for insertion into
/// `send_payloads.payload_json`.
pub fn encode_send_payload_json(
    doc: &SendPayloadDocument,
) -> Result<Zeroizing<String>, StoreError> {
    let mut buf = Vec::with_capacity(256);
    if let Err(err) = serde_json::to_writer(&mut buf, doc) {
        buf.zeroize();
        return Err(StoreError::Validation(format!(
            "failed to encode send payload JSON ({:?})",
            err.classify()
        )));
    }
    let json = String::from_utf8(buf).map_err(|err| {
        let _scrub = Zeroizing::new(err.into_bytes());
        StoreError::Validation("encoded send payload was not valid UTF-8".to_owned())
    })?;
    Ok(Zeroizing::new(json))
}

/// Decode a [`SendPayloadDocument`] from a `send_payloads.payload_json` cell (for example after
/// opening a Send link with `link-core`).
pub fn decode_send_payload_json(json: &str) -> Result<SendPayloadDocument, StoreError> {
    let doc: SendPayloadDocument = serde_json::from_str(json).map_err(|err| {
        StoreError::Validation(format!(
            "failed to decode send payload JSON ({:?})",
            err.classify()
        ))
    })?;
    if doc.schema_version == 0 || doc.schema_version > SEND_PAYLOAD_SCHEMA_VERSION {
        return Err(StoreError::Validation(format!(
            "unsupported send payload schema version {}",
            doc.schema_version
        )));
    }
    Ok(doc)
}

/// Validate a Send or Request base URL (`https://` or `http://`, non-empty host, no `#`).
pub(crate) fn validate_link_base_url(base: &str) -> Result<String, StoreError> {
    let trimmed = base.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    match rest {
        Some(after_scheme) if !after_scheme.is_empty() && !trimmed.contains('#') => {
            Ok(trimmed.to_owned())
        }
        _ => Err(StoreError::Validation(
            "link_base must start with https:// or http:// and contain no '#'".to_owned(),
        )),
    }
}

/// Convert [`SendKind`] to its canonical SQLite string value in `send_payloads.send_kind`.
#[must_use]
pub(crate) const fn send_kind_to_str(kind: SendKind) -> &'static str {
    match kind {
        SendKind::Text => "text",
        SendKind::Credential => "credential",
        SendKind::File => "file",
    }
}

/// Parse a canonical SQLite string into [`SendKind`].
#[must_use]
pub(crate) fn send_kind_from_str(value: &str) -> Option<SendKind> {
    match value {
        "text" => Some(SendKind::Text),
        "credential" => Some(SendKind::Credential),
        "file" => Some(SendKind::File),
        _ => None,
    }
}

/// Convert [`SendStatus`] to its canonical CRDT-ranked SQLite string value in `sends.status`.
#[must_use]
pub(crate) const fn send_status_to_str(status: SendStatus) -> &'static str {
    match status {
        SendStatus::Active => "active",
        SendStatus::Expired => "expired",
        SendStatus::Revoked => "revoked",
    }
}

/// Parse a canonical SQLite string into [`SendStatus`].
pub(crate) fn send_status_from_str(value: &str) -> Result<SendStatus, StoreError> {
    match value {
        "active" => Ok(SendStatus::Active),
        "expired" => Ok(SendStatus::Expired),
        "revoked" => Ok(SendStatus::Revoked),
        other => Err(StoreError::Schema(format!(
            "unrecognized sends.status value '{other}'"
        ))),
    }
}
