// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Ephemeral `send_payloads` JSON encoding, selective field validation, and SQL tag helpers.
//!
//! `send_payloads` is intentionally NOT declared as a Private Base secret column so that
//! `share_link` includes its explicitly selected fields in `rows.json`. Only the exact fields
//! selected by the caller in [`CreateSendRequest`] are serialized, temporary buffers are zeroized
//! on drop, and the `send_payloads` row is hard-deleted on revocation, expiry, or create failure.

use std::fmt;

use arxiph_crypto::secret::{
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

/// Validate a Send or Request base URL (`https://`, or loopback-only `http://`; non-empty valid
/// host, no userinfo `@`, no whitespace/controls, no `#`).
pub(crate) fn validate_link_base_url(base: &str) -> Result<String, StoreError> {
    validate_https_or_loopback_http_url(base, false, "link_base")
}

/// Validate a Send or Request URL: requires `https://`, or `http://` strictly when targeting a
/// loopback host (`localhost`, `127.0.0.0/8`, or `::1`). Fails closed on userinfo (`@`),
/// malformed hosts/ports, backslashes, control chars, whitespace, or unexpected schemes.
pub(crate) fn validate_https_or_loopback_http_url(
    raw: &str,
    allow_fragment: bool,
    label: &str,
) -> Result<String, StoreError> {
    let invalid = |msg: String| StoreError::Validation(msg);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid(format!("{label} must not be empty")));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid(format!(
            "{label} must not contain control characters or whitespace"
        )));
    }
    if !allow_fragment && trimmed.contains('#') {
        return Err(invalid(format!("{label} must not contain '#'")));
    }

    let (is_http, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
        (false, after)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (true, after)
    } else {
        return Err(invalid(format!(
            "{label} must start with https:// (or loopback-only http://)"
        )));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(invalid(format!("{label} must include a non-empty host")));
    }
    if authority.contains('@') {
        return Err(invalid(format!("{label} must not contain userinfo ('@')")));
    }

    let host = extract_validated_host(authority, label)?;
    if is_http && !is_loopback_host(host) {
        return Err(invalid(format!(
            "{label} refuses non-loopback http:// host '{host}'; use https://"
        )));
    }

    Ok(trimmed.to_owned())
}

fn extract_validated_host<'a>(authority: &'a str, label: &str) -> Result<&'a str, StoreError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let (host, after_close) = after_open.split_once(']').ok_or_else(|| {
            StoreError::Validation(format!("{label} has an unclosed IPv6 literal"))
        })?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(StoreError::Validation(format!(
                "{label} has an invalid IPv6 host '{host}'"
            )));
        }
        if let Some(port_str) = after_close.strip_prefix(':') {
            validate_port(port_str, label)?;
        } else if !after_close.is_empty() {
            return Err(StoreError::Validation(format!(
                "{label} has invalid trailing authority '{after_close}'"
            )));
        }
        return Ok(host);
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port_str) = port_opt {
        validate_port(port_str, label)?;
    }
    let valid_chars = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !valid_chars
    {
        return Err(StoreError::Validation(format!(
            "{label} has an invalid host '{host}'"
        )));
    }
    Ok(host)
}

fn validate_port(port_str: &str, label: &str) -> Result<(), StoreError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StoreError::Validation(format!(
            "{label} has an invalid port '{port_str}'"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        StoreError::Validation(format!("{label} port '{port_str}' out of u16 range"))
    })?;
    if port == 0 {
        return Err(StoreError::Validation(format!(
            "{label} port must be non-zero"
        )));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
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
