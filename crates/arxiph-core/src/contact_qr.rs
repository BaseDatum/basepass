// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Classification of typed, pasted, or QR-scanned contact payloads.
//!
//! Distinguishes Private Base pairwise verification QR codes, offline LAN contact-pairing
//! payloads, contact links (rehosted onto `https://link.arxiph.com/c/#…`), and handle inputs
//! without performing any I/O or leaking payload contents in `Debug`.

use std::fmt;

use crate::handles::{contact_link_https, parse_recipient};

/// Prefix for Private Base pairwise security-code verification QR payloads.
pub const VERIFY_QR_PREFIX: &str = "privatebase-contact-verify:v1:";

/// Prefix for Private Base offline LAN pairing QR payloads.
pub const LAN_PAIR_PREFIX: &str = "privatebase-lan-pair://v1/";

/// Maximum byte length accepted by [`classify_contact_payload`].
const MAX_CONTACT_PAYLOAD_BYTES: usize = 4_096;

/// Classified result of a scanned QR code or pasted contact field value.
#[derive(Clone, PartialEq, Eq)]
pub enum ContactQrPayload {
    /// Handle input accepted by [`parse_recipient`] and not a link or QR payload (kept trimmed).
    Handle(String),
    /// Contact link normalised to `https://link.arxiph.com/c/#<b64>`.
    ContactLink(String),
    /// Full `privatebase-contact-verify:v1:…` payload text.
    VerifyCode(String),
    /// Full `privatebase-lan-pair://v1/…` payload text.
    LanPairing(String),
    /// Input is not a recognised contact handle, link, or QR payload.
    NotContact,
}

impl fmt::Debug for ContactQrPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handle(_) => f.write_str("Handle"),
            Self::ContactLink(_) => f.write_str("ContactLink"),
            Self::VerifyCode(_) => f.write_str("VerifyCode"),
            Self::LanPairing(_) => f.write_str("LanPairing"),
            Self::NotContact => f.write_str("NotContact"),
        }
    }
}

fn is_printable_token_payload(rest: &str) -> bool {
    !rest.is_empty() && rest.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn looks_like_uri_or_qr(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b':' | b'/' | b'?' | b'#' | b'\\'))
}

/// Classify raw bytes from a QR scan, paste, or text input into a [`ContactQrPayload`].
///
/// Rejects empty inputs, inputs larger than 4,096 bytes, and invalid UTF-8 with
/// [`ContactQrPayload::NotContact`]. Otherwise trims surrounding whitespace and tests in order:
/// [`VERIFY_QR_PREFIX`], [`LAN_PAIR_PREFIX`], contact link, and handle.
#[must_use]
pub fn classify_contact_payload(bytes: &[u8]) -> ContactQrPayload {
    if bytes.is_empty() || bytes.len() > MAX_CONTACT_PAYLOAD_BYTES {
        return ContactQrPayload::NotContact;
    }

    let Ok(text) = std::str::from_utf8(bytes) else {
        return ContactQrPayload::NotContact;
    };

    let trimmed = text.trim();
    if trimmed.is_empty() {
        return ContactQrPayload::NotContact;
    }

    if let Some(rest) = trimmed.strip_prefix(VERIFY_QR_PREFIX) {
        return if is_printable_token_payload(rest) {
            ContactQrPayload::VerifyCode(trimmed.to_owned())
        } else {
            ContactQrPayload::NotContact
        };
    }

    if let Some(rest) = trimmed.strip_prefix(LAN_PAIR_PREFIX) {
        return if is_printable_token_payload(rest) {
            ContactQrPayload::LanPairing(trimmed.to_owned())
        } else {
            ContactQrPayload::NotContact
        };
    }

    if let Some(url) = contact_link_https(trimmed) {
        return ContactQrPayload::ContactLink(url);
    }

    if !looks_like_uri_or_qr(trimmed) && parse_recipient(trimmed).is_ok() {
        return ContactQrPayload::Handle(trimmed.to_owned());
    }

    ContactQrPayload::NotContact
}
