// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure, I/O-free client-side handle policy, formatting, contact-link rehosting,
//! security-code grouping, and delivery-note encoding/decoding.
//!
//! Private Base's `handle-log::syntax::normalize` remains authoritative for directory
//! syntax; this module enforces Arxiph's client-side policy (such as `@<handle>-agent`
//! routing and refusing `_agent` human handles) and wire formatting without any I/O
//! or Private Base dependency.

use std::fmt;

/// Suffix identifying an Arxiph agent address (`@<owner>-agent`).
pub const AGENT_ADDRESS_SUFFIX: &str = "-agent";
/// Nickname suffix reserved from human handle claims on the client.
pub const RESERVED_HUMAN_SUFFIX: &str = "_agent";
/// Maximum input length accepted by client pre-checks (directory max is 32).
pub const HANDLE_INPUT_MAX_LEN: usize = 48;
/// Canonical Arxiph host for HTTPS contact links.
pub const CONTACT_LINK_HOST: &str = "link.arxiph.com";
/// Canonical HTTPS prefix for Arxiph contact links.
pub const CONTACT_LINK_HTTPS_PREFIX: &str = "https://link.arxiph.com/c/#";
/// Private Base app-URI prefix for contact links.
pub const CONTACT_LINK_APP_URI_PREFIX: &str = "privatebase://contact/v1/";
/// Header prefix for Arxiph metadata inside Private Base contact delivery notes.
pub const DELIVERY_NOTE_PREFIX: &str = "ax1;";
/// Maximum UTF-8 byte length of a Private Base `send_link` note.
pub const DELIVERY_NOTE_MAX_BYTES: usize = 280;
/// Maximum raw UTF-8 byte length retained from a delivery title before percent-encoding.
pub const DELIVERY_TITLE_MAX_BYTES: usize = 64;
/// Number of decimal digits in a pairwise Private Base security code.
pub const SECURITY_CODE_DIGITS: usize = 60;
/// Number of digits per group when formatting a security code.
pub const SECURITY_CODE_GROUP: usize = 5;

pub const MSG_EMPTY: &str = "Enter a handle.";
pub const MSG_WHITESPACE: &str = "Handles can't contain spaces.";
pub const MSG_NON_ASCII: &str = "Handles use only a–z, 0–9 and _.";
pub const MSG_TOO_LONG: &str = "That handle is too long.";
pub const MSG_AGENT_SUFFIX_RESERVED: &str =
    "Handles ending in _agent are reserved for agents. Pick another handle.";
pub const MSG_AGENT_ADDRESS_NOT_CLAIMABLE: &str =
    "Agent addresses like @name-agent can't be claimed. Your agents use @yourhandle-agent.";
pub const MSG_NOT_A_CONTACT_PAYLOAD: &str = "That isn't a handle, contact link or contact QR code.";

/// Maximum length of a contact link URL accepted by Private Base (`CONTACT_LINK_MAX_URL_CHARS`).
const CONTACT_LINK_MAX_URL_CHARS: usize = 2_048;
/// Maximum byte length of the delivery note header before dropping the title field.
const DELIVERY_HEADER_MAX_BYTES: usize = 200;

/// Client-side handle input validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleInputError {
    Empty,
    Whitespace,
    NonAscii,
    TooLong,
    AgentSuffixReserved,
    AgentAddressNotClaimable,
}

impl HandleInputError {
    /// Plain user-facing error message for this validation failure.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Empty => MSG_EMPTY,
            Self::Whitespace => MSG_WHITESPACE,
            Self::NonAscii => MSG_NON_ASCII,
            Self::TooLong => MSG_TOO_LONG,
            Self::AgentSuffixReserved => MSG_AGENT_SUFFIX_RESERVED,
            Self::AgentAddressNotClaimable => MSG_AGENT_ADDRESS_NOT_CLAIMABLE,
        }
    }
}

impl fmt::Display for HandleInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for HandleInputError {}

/// Parsed recipient handle with agent-routing flag.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientAddress {
    /// Lowercase ASCII handle without leading `@` or trailing `-agent`.
    pub handle: String,
    /// `true` when the caller targeted `@<handle>-agent`.
    pub for_agent: bool,
}

impl fmt::Debug for RecipientAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientAddress")
            .field("handle", &"[REDACTED]")
            .field("for_agent", &self.for_agent)
            .finish()
    }
}

fn precheck_handle_input(input: &str) -> Result<String, HandleInputError> {
    let trimmed = input.trim();
    let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if stripped.is_empty() {
        return Err(HandleInputError::Empty);
    }
    if stripped.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(HandleInputError::Whitespace);
    }
    if !stripped.is_ascii() {
        return Err(HandleInputError::NonAscii);
    }
    if stripped.len() > HANDLE_INPUT_MAX_LEN {
        return Err(HandleInputError::TooLong);
    }
    Ok(stripped.to_ascii_lowercase())
}

/// Trim, strip one leading `@`, reject empty / inner whitespace / non-ASCII /
/// `> HANDLE_INPUT_MAX_LEN`, lowercase, and strip a trailing `"-agent"` (setting `for_agent`).
/// `"@-agent"` or `"-agent"` alone returns [`HandleInputError::Empty`].
pub fn parse_recipient(input: &str) -> Result<RecipientAddress, HandleInputError> {
    let lower = precheck_handle_input(input)?;
    match lower.strip_suffix(AGENT_ADDRESS_SUFFIX) {
        Some(base) => {
            if base.is_empty() {
                return Err(HandleInputError::Empty);
            }
            Ok(RecipientAddress {
                handle: base.to_owned(),
                for_agent: true,
            })
        }
        None => Ok(RecipientAddress {
            handle: lower,
            for_agent: false,
        }),
    }
}

/// Apply the same pre-checks as [`parse_recipient`], then refuse inputs ending in `"-agent"`
/// ([`HandleInputError::AgentAddressNotClaimable`]) and nicknames (part before the first `'.'`)
/// ending in `"_agent"` ([`HandleInputError::AgentSuffixReserved`]).
///
/// Returns the lowercase handle without a leading `@`.
pub fn check_claimable_by_human(input: &str) -> Result<String, HandleInputError> {
    let lower = precheck_handle_input(input)?;
    if lower.ends_with(AGENT_ADDRESS_SUFFIX) {
        return Err(HandleInputError::AgentAddressNotClaimable);
    }
    let nickname = lower
        .split_once('.')
        .map_or(lower.as_str(), |(nick, _)| nick);
    if nickname.ends_with(RESERVED_HUMAN_SUFFIX) {
        return Err(HandleInputError::AgentSuffixReserved);
    }
    Ok(lower)
}

/// Format a canonical handle (without leading `@`) for display (`@<canonical>`).
#[must_use]
pub fn display_handle(canonical: &str) -> String {
    let clean = canonical.strip_prefix('@').unwrap_or(canonical);
    format!("@{clean}")
}

/// Format an owner's canonical handle as an agent address (`@<canonical>-agent`).
#[must_use]
pub fn display_agent_address(canonical: &str) -> String {
    let clean = canonical.strip_prefix('@').unwrap_or(canonical);
    format!("@{clean}{AGENT_ADDRESS_SUFFIX}")
}

/// Keep ASCII digits only; return 12 groups of 5 when exactly 60 digits remain,
/// else an empty `Vec`.
#[must_use]
pub fn security_code_groups(code: &str) -> Vec<String> {
    let digits: Vec<u8> = code.bytes().filter(u8::is_ascii_digit).collect();
    if digits.len() != SECURITY_CODE_DIGITS {
        return Vec::new();
    }
    digits
        .as_chunks::<SECURITY_CODE_GROUP>()
        .0
        .iter()
        .map(|chunk| String::from_utf8(chunk.to_vec()).unwrap_or_default())
        .collect()
}

/// Format a 60-digit security code with `per_row` groups per line separated by one space
/// and lines separated by `'\n'`. Returns an empty string when `code` is invalid or `per_row == 0`.
#[must_use]
pub fn format_security_code(code: &str, per_row: usize) -> String {
    if per_row == 0 {
        return String::new();
    }
    let groups = security_code_groups(code);
    if groups.is_empty() {
        return String::new();
    }
    groups
        .chunks(per_row)
        .map(|row| row.join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Rewrite a Private Base contact app URI (`privatebase://contact/v1/<b64>`) or any HTTPS
/// contact link (`https://<host>/c/#<b64>`) onto [`CONTACT_LINK_HOST`]
/// (`https://link.arxiph.com/c/#<b64>`). Returns `None` for any other URL or an empty payload.
#[must_use]
pub fn contact_link_https(link: &str) -> Option<String> {
    let trimmed = link.trim();
    if trimmed.is_empty() || trimmed.len() > CONTACT_LINK_MAX_URL_CHARS {
        return None;
    }

    let payload_b64 = if let Some(rest) = trimmed.strip_prefix(CONTACT_LINK_APP_URI_PREFIX) {
        rest
    } else {
        let after_scheme = trimmed.strip_prefix("https://")?;
        let (before_hash, fragment) = after_scheme.split_once('#')?;
        if fragment.contains('#') {
            return None;
        }
        let host = before_hash.strip_suffix("/c/")?;
        if host.is_empty()
            || host
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'?' | b'@' | b'\\'))
        {
            return None;
        }
        fragment
    };

    if payload_b64.is_empty()
        || !payload_b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }

    Some(format!("{CONTACT_LINK_HTTPS_PREFIX}{payload_b64}"))
}

/// Return `true` when `input` is a valid contact link recognised by [`contact_link_https`].
#[must_use]
pub fn is_contact_link(input: &str) -> bool {
    contact_link_https(input).is_some()
}

/// Kind of Arxiph payload carried inside a contact `send_link` delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryKind {
    Item,
    Send,
    Request,
}

impl DeliveryKind {
    /// Wire tag for this delivery kind (`"item"`, `"send"`, or `"request"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Item => "item",
            Self::Send => "send",
            Self::Request => "request",
        }
    }

    /// Parse a wire tag into a [`DeliveryKind`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "item" => Some(Self::Item),
            "send" => Some(Self::Send),
            "request" => Some(Self::Request),
            _ => None,
        }
    }
}

/// Structured Arxiph metadata and optional user message carried in a Private Base `send_link` note.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliveryNote {
    pub kind: Option<DeliveryKind>,
    pub for_agent: bool,
    pub delivery_id: Option<String>,
    pub title: Option<String>,
    pub message: Option<String>,
}

impl fmt::Debug for DeliveryNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryNote")
            .field("kind", &self.kind)
            .field("for_agent", &self.for_agent)
            .field("delivery_id", &self.delivery_id)
            .field("title", &self.title.as_ref().map(|_| "[REDACTED]"))
            .field("message", &self.message.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn plain_delivery_note(message: Option<String>) -> DeliveryNote {
    DeliveryNote {
        kind: None,
        for_agent: false,
        delivery_id: None,
        title: None,
        message,
    }
}

fn is_valid_delivery_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn percent_encode_title(title: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(title.len());
    for &b in title.as_bytes() {
        if (0x20..=0x7e).contains(&b) && !matches!(b, b'%' | b';' | b'=') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_title(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Encode a [`DeliveryNote`] into the `ax1;` wire format, capping the output at
/// [`DELIVERY_NOTE_MAX_BYTES`].
#[must_use]
pub fn encode_delivery_note(note: &DeliveryNote) -> String {
    let kind_str = note.kind.unwrap_or(DeliveryKind::Send).as_str();
    let agent_flag = if note.for_agent { '1' } else { '0' };

    let mut base_header = format!("{DELIVERY_NOTE_PREFIX}k={kind_str};a={agent_flag}");
    if let Some(id) = note.delivery_id.as_deref()
        && is_valid_delivery_id(id)
    {
        base_header.push_str(";d=");
        base_header.push_str(&id.to_ascii_lowercase());
    }

    let mut out = base_header.clone();
    if let Some(title) = note.title.as_deref()
        && !title.is_empty()
    {
        let truncated_title = truncate_utf8(title, DELIVERY_TITLE_MAX_BYTES);
        let encoded_title = percent_encode_title(truncated_title);
        if base_header.len() + 3 + encoded_title.len() <= DELIVERY_HEADER_MAX_BYTES {
            out.push_str(";t=");
            out.push_str(&encoded_title);
        }
    }

    if let Some(msg) = note.message.as_deref()
        && !msg.is_empty()
        && out.len() + 1 < DELIVERY_NOTE_MAX_BYTES
    {
        let budget = DELIVERY_NOTE_MAX_BYTES - out.len() - 1;
        let truncated_msg = truncate_utf8(msg, budget);
        if !truncated_msg.is_empty() {
            out.push('\n');
            out.push_str(truncated_msg);
        }
    }

    out
}

struct ParsedHeader {
    kind: DeliveryKind,
    for_agent: bool,
    delivery_id: Option<String>,
    title: Option<String>,
}

fn parse_delivery_header(header: &str) -> Option<ParsedHeader> {
    let fields = header.strip_prefix(DELIVERY_NOTE_PREFIX)?;
    if fields.is_empty() {
        return None;
    }

    let mut kind: Option<DeliveryKind> = None;
    let mut for_agent: Option<bool> = None;
    let mut delivery_id: Option<String> = None;
    let mut title: Option<String> = None;
    let mut seen_title = false;

    for part in fields.split(';') {
        let (key, val) = part.split_once('=')?;
        match key {
            "k" => {
                if kind.is_some() {
                    return None;
                }
                kind = Some(DeliveryKind::parse(val)?);
            }
            "a" => {
                if for_agent.is_some() {
                    return None;
                }
                for_agent = Some(match val {
                    "0" => false,
                    "1" => true,
                    _ => return None,
                });
            }
            "d" => {
                if delivery_id.is_some() || !is_valid_delivery_id(val) {
                    return None;
                }
                delivery_id = Some(val.to_ascii_lowercase());
            }
            "t" => {
                if seen_title {
                    return None;
                }
                seen_title = true;
                let decoded = percent_decode_title(val)?;
                if !decoded.is_empty() {
                    title = Some(decoded);
                }
            }
            _ => return None,
        }
    }

    Some(ParsedHeader {
        kind: kind?,
        for_agent: for_agent?,
        delivery_id,
        title,
    })
}

/// Decode a raw Private Base `send_link` note into a [`DeliveryNote`].
///
/// Never fails: absent, foreign, or malformed `ax1;` headers decode with `kind: None`,
/// `for_agent: false`, `delivery_id: None`, `title: None`, and `message` holding the raw text.
#[must_use]
pub fn decode_delivery_note(raw: Option<&str>) -> DeliveryNote {
    let Some(text) = raw.filter(|s| !s.is_empty()) else {
        return plain_delivery_note(None);
    };

    if text.starts_with(DELIVERY_NOTE_PREFIX) {
        let (header, rest) = match text.split_once('\n') {
            Some((h, m)) => (h, Some(m)),
            None => (text, None),
        };
        if let Some(parsed) = parse_delivery_header(header) {
            return DeliveryNote {
                kind: Some(parsed.kind),
                for_agent: parsed.for_agent,
                delivery_id: parsed.delivery_id,
                title: parsed.title,
                message: rest.filter(|m| !m.is_empty()).map(str::to_owned),
            };
        }
    }

    plain_delivery_note(Some(text.to_owned()))
}
