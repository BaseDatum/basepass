// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Private Base-served Send and Request (`https://link.arxiph.com`)
//! web viewer core built directly on `link-core` and `link-web`.
//!
//! - Uses `link_core::LinkClient<link_web::WebLinkFetch>` for full Send link opening,
//!   Relay / LAN / CountedStore / Store transport fallback, and multi-chunk BLAKE3-verified
//!   attachment reassembly (`open_send_link_json`, `download_send_entry_bytes`).
//! - Uses `link_core::CollectClient<link_web::WebLinkFetch>` for full Request link inspection
//!   and X-Wing (`X25519 + ML-KEM-768`) sealed submission over Store or Device intake
//!   (`open_request_link_json`, `submit_request_link_json`).
//! - Preserves pure-Rust synchronous helpers (`parse_link_fragment_json`,
//!   `open_send_bundle_at_json`, `open_send_bundle_json`,
//!   `inspect_request_manifest_with_password_json`, `inspect_request_manifest_json`,
//!   `seal_request_submission_json`, `seal_request_submission_from_sealed_json`) for
//!   deterministic unit tests and offline verification.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use link_core::{
    CollectAnswerV1, CollectClient, CollectFieldKind, CollectIntake, CollectManifestV1,
    CollectValueV1, LINK_COLLECT_MAX_SUBMISSION_BYTES, LINK_FLAG_COLLECT, LINK_FLAG_EDIT,
    LINK_FLAG_JOINABLE, LINK_FLAG_LIVE, LINK_FLAG_PASSWORD, LINK_FRAGMENT_VERSION_CHAR, LinkCell,
    LinkClient, LinkContentKind, LinkError, LinkFragmentV1, LinkHint, LinkKeys, LinkManifestV1,
    LinkRowsDocument, content_fingerprint, decode_link_url, decode_rows_document, derive_locator,
    open_collect_manifest, open_link_chunk, open_link_manifest, request_key_fingerprint,
    seal_collect_submission, stretch_link_password, validate_collect_manifest,
};
use link_web::WebLinkFetch;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::decode_b64_flexible;

/// Maximum plaintext submission payload size in bytes for v1 Request links (`32_764`).
pub const MAX_SUBMISSION_BYTES: usize = LINK_COLLECT_MAX_SUBMISSION_BYTES;

/// Maximum serialized manifest size accepted before postcard/JSON deserialization (`64 KiB`;
/// remediates FUZZ-16).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Maximum serialized responder `answers_json` size accepted before JSON deserialization
/// (`128 KiB`; remediates FUZZ-16).
pub const MAX_REQUEST_ANSWERS_JSON_BYTES: usize = 128 * 1024;

/// Maximum single-file payload size inlined directly during [`open_send_link_json`] (`4 MiB`).
/// Larger multi-chunk attachments are fetched on demand via [`download_send_entry_bytes`].
const MAX_INLINE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Link wire error code indicating a counted store or device requires a live `Open` token.
const LINK_ERR_OPEN_TOKEN_REQUIRED: u16 = 7806;

#[cold]
fn format_link_error(err: &LinkError) -> String {
    format!("E{}: {err}", err.code())
}

#[cold]
fn manifest_too_large_err(actual: usize) -> String {
    format!(
        "E7812: manifest_bytes size {actual} exceeds maximum allowed {MAX_MANIFEST_BYTES} bytes"
    )
}

#[cold]
fn answers_too_large_err(actual: usize) -> String {
    format!(
        "E7814: answers_json size {actual} exceeds maximum allowed {MAX_REQUEST_ANSWERS_JSON_BYTES} bytes"
    )
}

fn check_manifest_size(manifest_bytes: &[u8]) -> Result<(), String> {
    if manifest_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(manifest_too_large_err(manifest_bytes.len()));
    }
    Ok(())
}

fn check_answers_json_size(answers_json: &str) -> Result<(), String> {
    if answers_json.len() > MAX_REQUEST_ANSWERS_JSON_BYTES {
        return Err(answers_too_large_err(answers_json.len()));
    }
    Ok(())
}

/// Wrapper guaranteeing [`LinkFragmentV1::secret`] is zeroized on drop.
struct ZeroizingFragment(LinkFragmentV1);

impl Drop for ZeroizingFragment {
    fn drop(&mut self) {
        self.0.secret.zeroize();
    }
}

/// Default Send/Request viewer base URL (`https://link.arxiph.com/s/`).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn default_link_base_url() -> String {
    arxiph_core::DEFAULT_LINK_BASE_URL.to_owned()
}

/// Normalize a full link URL, `#1...` fragment, or bare `1...` versioned fragment into a
/// zeroizing string accepted by `link_core::decode_link_url`.
fn normalize_link_input(input: &str) -> Zeroizing<String> {
    let trimmed = input.trim();
    if trimmed.contains('#')
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("privatebase://")
    {
        Zeroizing::new(trimmed.to_owned())
    } else if trimmed.starts_with(LINK_FRAGMENT_VERSION_CHAR) {
        Zeroizing::new(format!("#{trimmed}"))
    } else {
        Zeroizing::new(trimmed.to_owned())
    }
}

/// Normalize an optional user-supplied link password, zeroizing blank values so password-gated
/// links consistently return `E7804` (`PasswordRequired`).
fn normalize_password(password: Option<String>) -> Option<Zeroizing<String>> {
    match password {
        Some(mut pw) => {
            if pw.trim().is_empty() {
                pw.zeroize();
                None
            } else {
                Some(Zeroizing::new(pw))
            }
        }
        None => None,
    }
}

/// Parse a full link URL (`https://link.arxiph.com/s/#1...`), hash fragment (`#1...`), or
/// bare versioned fragment (`1...`) into a zeroizing [`LinkFragmentV1`].
fn parse_fragment(input: &str) -> Result<ZeroizingFragment, LinkError> {
    let normalized = normalize_link_input(input);
    let frag = decode_link_url(normalized.as_str())?;
    Ok(ZeroizingFragment(frag))
}

/// Fail-closed validation of an untrusted link URL and all embedded transport hints before the
/// browser viewer dials any relay WebSocket or store endpoint.
fn validate_viewer_link_input(normalized_url: &str, same_origin_lan: bool) -> Result<(), String> {
    if !normalized_url.starts_with('#') {
        arxiph_core::link_url::validate_https_url(normalized_url).map_err(|err| {
            format_link_error(&LinkError::Malformed(err.message().to_owned()))
        })?;
    }
    let frag = decode_link_url(normalized_url).map_err(|err| format_link_error(&err))?;

    let mut safe_hints = 0usize;
    for raw in &frag.hints {
        let hint = LinkHint::from_raw(raw).map_err(|err| format_link_error(&err))?;
        match hint {
            LinkHint::Lan(addr) => {
                if same_origin_lan {
                    safe_hints += 1;
                } else if arxiph_core::link_url::is_forbidden_lan_hint_ip(addr.ip()) {
                    return Err(format_link_error(&LinkError::Malformed(
                        "Link contains a forbidden loopback, link-local, or metadata LAN hint."
                            .to_owned(),
                    )));
                }
            }
            LinkHint::Relay(relay) => {
                arxiph_core::link_url::validate_wss_url(&relay.ws_url).map_err(|err| {
                    format_link_error(&LinkError::Malformed(err.message().to_owned()))
                })?;
                safe_hints += 1;
            }
            LinkHint::Store(store) | LinkHint::CountedStore(store) => {
                arxiph_core::link_url::validate_https_url(&store.base_url).map_err(|err| {
                    format_link_error(&LinkError::Malformed(err.message().to_owned()))
                })?;
                safe_hints += 1;
            }
            LinkHint::Unknown { .. } => {}
        }
    }

    if safe_hints == 0 {
        return Err(format_link_error(&LinkError::Malformed(
            "Link does not contain any valid public HTTPS or WSS transport hints.".to_owned(),
        )));
    }

    Ok(())
}

/// Derive [`LinkKeys`] from a parsed fragment and optional user-supplied password.
fn derive_keys_for_fragment(
    frag: &LinkFragmentV1,
    password: Option<String>,
) -> Result<(LinkKeys, bool), LinkError> {
    let secret = frag.secret();
    let locator = derive_locator(&secret);
    let password_required = frag.has_flag(LINK_FLAG_PASSWORD);

    if password_required {
        let pw = normalize_password(password).ok_or_else(|| {
            LinkError::PasswordRequired(
                "This link is password-protected. Enter the password from the sender.".to_owned(),
            )
        })?;
        let stretched = stretch_link_password(pw.as_str(), locator)?;
        let keys = LinkKeys::derive(&secret, Some(&stretched));
        Ok((keys, true))
    } else {
        if let Some(mut unused_pw) = password {
            unused_pw.zeroize();
        }
        let keys = LinkKeys::derive(&secret, None);
        Ok((keys, false))
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ParsedLinkHintDto {
    Lan { addr: String },
    Relay { ws_url: String, inbox_hex: String },
    Store { base_url: String },
    CountedStore { base_url: String },
    Unknown { hint_kind: u8, body_len: usize },
}

#[derive(Serialize)]
struct ParsedLinkFragmentDto {
    /// `"send"` for read/share links or `"request"` when `LINK_FLAG_COLLECT` is set.
    kind: &'static str,
    is_collect: bool,
    locator_hex: String,
    link_fingerprint_hex: String,
    password_required: bool,
    live: bool,
    edit: bool,
    joinable: bool,
    expires_at_ms: Option<u64>,
    hints: Vec<ParsedLinkHintDto>,
}

/// Parse a Arxiph Send or Request link URL / `#1...` fragment and return non-secret metadata
/// JSON (link kind, locator, fingerprint, password flag, expiry, and transport hints).
///
/// Never exposes the 32-byte bearer secret in the returned JSON.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn parse_link_fragment_json(fragment: &str) -> Result<String, String> {
    let frag = parse_fragment(fragment).map_err(|err| format_link_error(&err))?;
    let secret = frag.0.secret();
    let locator = derive_locator(&secret);
    let is_collect = frag.0.has_flag(LINK_FLAG_COLLECT);

    let hints = frag
        .0
        .hints()
        .into_iter()
        .map(|hint| match hint {
            LinkHint::Lan(addr) => ParsedLinkHintDto::Lan {
                addr: addr.to_string(),
            },
            LinkHint::Relay(relay) => ParsedLinkHintDto::Relay {
                ws_url: relay.ws_url,
                inbox_hex: hex::encode(relay.inbox),
            },
            LinkHint::Store(store) => ParsedLinkHintDto::Store {
                base_url: store.base_url,
            },
            LinkHint::CountedStore(store) => ParsedLinkHintDto::CountedStore {
                base_url: store.base_url,
            },
            LinkHint::Unknown { kind, body } => ParsedLinkHintDto::Unknown {
                hint_kind: kind,
                body_len: body.len(),
            },
        })
        .collect();

    let dto = ParsedLinkFragmentDto {
        kind: if is_collect { "request" } else { "send" },
        is_collect,
        locator_hex: locator.to_hex(),
        link_fingerprint_hex: hex::encode(frag.0.link_fpr),
        password_required: frag.0.has_flag(LINK_FLAG_PASSWORD),
        live: frag.0.has_flag(LINK_FLAG_LIVE),
        edit: frag.0.has_flag(LINK_FLAG_EDIT),
        joinable: frag.0.has_flag(LINK_FLAG_JOINABLE),
        expires_at_ms: frag.0.expires_at_ms(),
        hints,
    };

    serde_json::to_string(&dto)
        .map_err(|err| format!("failed to serialize link fragment metadata: {err}"))
}

/// Decoded Arxiph `send_payloads.payload_json` document extracted from a Send bundle.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SendPayloadView {
    #[zeroize(skip)]
    schema_version: u16,
    #[serde(default)]
    #[zeroize(skip)]
    kind: String,
    #[serde(default)]
    #[zeroize(skip)]
    hide_sender: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    file_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    file_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    attachment_path: Option<String>,
}

#[derive(Serialize)]
struct OpenedSendEntryMeta {
    path: String,
    mime: String,
    size: u64,
    content_hash_hex: String,
    chunk_ids_hex: Vec<String>,
}

#[derive(Serialize)]
struct OpenedSendBundleDto {
    locator_hex: String,
    title: Option<String>,
    kind: &'static str,
    version: u64,
    built_at_ms: u64,
    expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    send_payload: Option<SendPayloadView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rows_document: Option<LinkRowsDocument>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_utf8: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attachment_b64: Option<String>,
    entries: Vec<OpenedSendEntryMeta>,
}

fn extract_send_payload(doc: &LinkRowsDocument) -> Result<Option<SendPayloadView>, String> {
    let Some(table) = doc.tables.iter().find(|t| t.name == "send_payloads") else {
        return Ok(None);
    };
    let Some(first_row) = table.rows.first() else {
        return Ok(None);
    };
    let Some(payload_col_idx) = table.columns.iter().position(|c| c == "payload_json") else {
        return Ok(None);
    };
    let Some(LinkCell::Text(payload_json)) = first_row.get(payload_col_idx) else {
        return Err("E7813: send_payloads.payload_json cell is missing or non-text".to_owned());
    };

    // Newer payload schemas and kinds pass through: the page shows an "update needed" message
    // for anything it cannot render instead of failing as if the content were tampered with.
    let mut view: SendPayloadView = serde_json::from_str(payload_json)
        .map_err(|err| format!("E7813: invalid send_payloads JSON ({:?})", err.classify()))?;

    if let Some(att_col_idx) = table.columns.iter().position(|c| c == "attachment_ref")
        && let Some(LinkCell::File { path, .. }) = first_row.get(att_col_idx)
    {
        view.attachment_path = Some(path.clone());
    }

    Ok(Some(view))
}

fn serialize_opened_send_bundle(
    locator_hex: String,
    manifest: LinkManifestV1,
    send_payload: Option<SendPayloadView>,
    rows_document: Option<LinkRowsDocument>,
    raw_utf8: Option<String>,
    raw_b64: Option<String>,
    attachment_b64: Option<String>,
) -> Result<String, String> {
    let kind = match manifest.kind {
        LinkContentKind::Rows => "rows",
        LinkContentKind::File => "file",
        LinkContentKind::Folder => "folder",
    };

    let entries = manifest
        .entries
        .iter()
        .map(|entry| OpenedSendEntryMeta {
            path: entry.path.clone(),
            mime: entry.mime.clone(),
            size: entry.size,
            content_hash_hex: hex::encode(entry.content_hash),
            chunk_ids_hex: entry.chunk_ids.iter().map(hex::encode).collect(),
        })
        .collect();

    let out = OpenedSendBundleDto {
        locator_hex,
        title: manifest.title,
        kind,
        version: manifest.version,
        built_at_ms: manifest.built_at_ms,
        expires_at_ms: manifest.expires_at_ms,
        send_payload,
        rows_document,
        raw_utf8,
        raw_b64,
        attachment_b64,
        entries,
    };

    serde_json::to_string(&out)
        .map_err(|err| format!("failed to serialize opened Send bundle: {err}"))
}

/// Open, verify, and decrypt a Arxiph Send link over Private Base's `LinkClient<WebLinkFetch>`.
///
/// Automatically walks Device (LAN / Relay), CountedStore, and Store hints from the link
/// fragment, verifies the ML-DSA-65 + Ed25519 composite manifest signature, reassembles
/// multi-chunk entries with BLAKE3 integrity checks, and returns the opened Send bundle JSON.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn open_send_link_json(
    url: String,
    password: Option<String>,
    same_origin_lan: bool,
) -> Result<String, String> {
    let normalized_url = normalize_link_input(&url);
    validate_viewer_link_input(normalized_url.as_str(), same_origin_lan)?;
    let pw = normalize_password(password);
    let fetch = WebLinkFetch::new(same_origin_lan);

    let mut client = LinkClient::new(
        fetch,
        normalized_url.as_str(),
        pw.as_deref().map(String::as_str),
    )
    .map_err(|err| format_link_error(&err))?;

    let manifest = client
        .open(true)
        .await
        .map_err(|err| format_link_error(&err))?
        .clone();
    let locator_hex = client.keys().locator().to_hex();

    let (rows_document, send_payload, raw_utf8, raw_b64, attachment_b64) = match manifest.kind {
        LinkContentKind::Rows => {
            let doc = client
                .rows()
                .await
                .map_err(|err| format_link_error(&err))?
                .ok_or_else(|| {
                    format_link_error(&LinkError::ContentInvalid(
                        "Send rows link did not return a rows.json document".to_owned(),
                    ))
                })?;
            let send_payload = extract_send_payload(&doc)?;

            // When a Rows Send carries an attachment <= MAX_INLINE_FILE_BYTES, read it while
            // the current open_token is still active so 1-view CountedStore File Sends never
            // need a second open to download the attachment.
            let mut inlined_attachment_b64 = None;
            if let Some(att_path) = send_payload
                .as_ref()
                .and_then(|p| p.attachment_path.as_deref())
                && let Some(entry) = manifest.entries.iter().find(|e| e.path == att_path)
                && entry.size <= MAX_INLINE_FILE_BYTES
            {
                let att_bytes = Zeroizing::new(
                    client
                        .read_entry(att_path)
                        .await
                        .map_err(|err| format_link_error(&err))?,
                );
                inlined_attachment_b64 = Some(URL_SAFE_NO_PAD.encode(att_bytes.as_slice()));
            }

            (Some(doc), send_payload, None, None, inlined_attachment_b64)
        }
        LinkContentKind::File | LinkContentKind::Folder => {
            if let Some(first_entry) = manifest.entries.first()
                && first_entry.size <= MAX_INLINE_FILE_BYTES
            {
                let bytes = Zeroizing::new(
                    client
                        .read_entry(&first_entry.path)
                        .await
                        .map_err(|err| format_link_error(&err))?,
                );
                let is_text =
                    first_entry.mime.starts_with("text/") || first_entry.mime == "application/json";
                if is_text && let Ok(text) = std::str::from_utf8(bytes.as_slice()) {
                    (None, None, Some(text.to_owned()), None, None)
                } else {
                    (
                        None,
                        None,
                        None,
                        Some(URL_SAFE_NO_PAD.encode(bytes.as_slice())),
                        None,
                    )
                }
            } else {
                (None, None, None, None, None)
            }
        }
    };

    serialize_opened_send_bundle(
        locator_hex,
        manifest,
        send_payload,
        rows_document,
        raw_utf8,
        raw_b64,
        attachment_b64,
    )
}

/// Download and verify every chunk of `entry_path` from a Send link using Private Base's
/// `LinkClient::<WebLinkFetch>::read_entry` (multi-chunk BLAKE3-verified reassembly).
///
/// Opens without incrementing view counters first; only falls back to a counted `Open` when
/// the serving path explicitly requires an open token (`E7806`).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn download_send_entry_bytes(
    url: String,
    password: Option<String>,
    entry_path: String,
    same_origin_lan: bool,
) -> Result<Vec<u8>, String> {
    let trimmed_path = entry_path.trim();
    if trimmed_path.is_empty() {
        return Err("E7815: entry_path must not be empty".to_owned());
    }

    let normalized_url = normalize_link_input(&url);
    validate_viewer_link_input(normalized_url.as_str(), same_origin_lan)?;
    let pw = normalize_password(password);
    let fetch = WebLinkFetch::new(same_origin_lan);

    let mut client = LinkClient::new(
        fetch,
        normalized_url.as_str(),
        pw.as_deref().map(String::as_str),
    )
    .map_err(|err| format_link_error(&err))?;

    let uncounted_result = match client.open(false).await {
        Ok(_) => client.read_entry(trimmed_path).await,
        Err(err) => Err(err),
    };

    match uncounted_result {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.code() == LINK_ERR_OPEN_TOKEN_REQUIRED => {
            let _ = client
                .open(true)
                .await
                .map_err(|open_err| format_link_error(&open_err))?;
            client
                .read_entry(trimmed_path)
                .await
                .map_err(|read_err| format_link_error(&read_err))
        }
        Err(err) => Err(format_link_error(&err)),
    }
}

/// Verify and decrypt a Send bundle (`manifest_bytes` + sealed `rows_bytes` chunk) with an
/// explicit `now_ms` timestamp for deterministic expiry enforcement (`0` skips clock checks).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn open_send_bundle_at_json(
    fragment: &str,
    manifest_bytes: &[u8],
    rows_bytes: &[u8],
    password: Option<String>,
    now_ms: u64,
) -> Result<String, String> {
    check_manifest_size(manifest_bytes)?;
    let frag = parse_fragment(fragment).map_err(|err| format_link_error(&err))?;
    if frag.0.has_flag(LINK_FLAG_COLLECT) {
        return Err(format_link_error(&LinkError::KindMismatch(
            "expected a Send link, but fragment carries LINK_FLAG_COLLECT (Request link)"
                .to_owned(),
        )));
    }

    let (keys, password_required) =
        derive_keys_for_fragment(&frag.0, password).map_err(|err| format_link_error(&err))?;

    let manifest = open_link_manifest(
        &keys,
        frag.0.link_fpr,
        manifest_bytes,
        password_required,
        now_ms,
    )
    .map_err(|err| format_link_error(&err))?;

    let expected_cfp = content_fingerprint(&manifest.entries);
    if !bool::from(expected_cfp.ct_eq(&manifest.content_fingerprint)) {
        return Err(format_link_error(&LinkError::ContentInvalid(
            "manifest content_fingerprint mismatch".to_owned(),
        )));
    }

    let target_entry = manifest
        .entries
        .iter()
        .find(|entry| entry.path == "rows.json")
        .or_else(|| manifest.entries.first())
        .ok_or_else(|| {
            format_link_error(&LinkError::ContentInvalid(
                "Send manifest contains no entries".to_owned(),
            ))
        })?;

    let [chunk_id] = target_entry.chunk_ids.as_slice() else {
        return Err(format_link_error(&LinkError::ContentInvalid(format!(
            "open_send_bundle_json expects a single-chunk entry, found {} chunks; use open_send_link_json / download_send_entry_bytes for multi-chunk entries",
            target_entry.chunk_ids.len()
        ))));
    };

    let plaintext = Zeroizing::new(
        open_link_chunk(&keys, *chunk_id, rows_bytes, password_required)
            .map_err(|err| format_link_error(&err))?,
    );

    if plaintext.len() as u64 != target_entry.size {
        return Err(format_link_error(&LinkError::ContentInvalid(
            "decrypted entry length does not match signed manifest size".to_owned(),
        )));
    }
    let actual_hash = *blake3::hash(plaintext.as_slice()).as_bytes();
    if !bool::from(actual_hash.ct_eq(&target_entry.content_hash)) {
        return Err(format_link_error(&LinkError::ContentInvalid(
            "decrypted entry content_hash does not match signed manifest".to_owned(),
        )));
    }

    let (rows_document, send_payload, raw_utf8, raw_b64) = match manifest.kind {
        LinkContentKind::Rows => {
            let doc = decode_rows_document(plaintext.as_slice())
                .map_err(|err| format_link_error(&err))?;
            let send_payload = extract_send_payload(&doc)?;
            (Some(doc), send_payload, None, None)
        }
        LinkContentKind::File | LinkContentKind::Folder => {
            match std::str::from_utf8(plaintext.as_slice()) {
                Ok(text) => (None, None, Some(text.to_owned()), None),
                Err(_) => (
                    None,
                    None,
                    None,
                    Some(URL_SAFE_NO_PAD.encode(plaintext.as_slice())),
                ),
            }
        }
    };

    serialize_opened_send_bundle(
        keys.locator().to_hex(),
        manifest,
        send_payload,
        rows_document,
        raw_utf8,
        raw_b64,
        None,
    )
}

/// Verify the ML-DSA-65 + Ed25519 signature on `manifest_bytes`, decrypt the Send bundle's
/// `rows.json` chunk (`rows_bytes`), and return the decoded Send payload document JSON for
/// `https://link.arxiph.com`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn open_send_bundle_json(
    fragment: &str,
    manifest_bytes: &[u8],
    rows_bytes: &[u8],
    password: Option<String>,
) -> Result<String, String> {
    open_send_bundle_at_json(fragment, manifest_bytes, rows_bytes, password, 0)
}

#[derive(Serialize)]
struct InspectedRequestFieldDto {
    name: String,
    label: String,
    kind: &'static str,
    required: bool,
}

#[derive(Serialize)]
struct InspectedRequestManifestDto {
    locator_hex: String,
    title: String,
    message: Option<String>,
    requester_label: Option<String>,
    fields: Vec<InspectedRequestFieldDto>,
    max_submissions: u32,
    max_submission_bytes: usize,
    intake: &'static str,
    built_at_ms: u64,
    expires_at_ms: u64,
    request_key_fingerprint_hex: String,
    /// Postcard-encoded verified [`CollectManifestV1`] bytes (Base64url no-pad), suitable
    /// for passing directly into [`seal_request_submission_json`].
    verified_manifest_b64: String,
}

#[derive(Serialize)]
struct SubmittedRequestReceiptDto {
    submission_id_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    submissions_left: Option<u32>,
}

fn format_inspected_manifest(
    manifest: &CollectManifestV1,
    locator_hex: String,
) -> Result<String, String> {
    let verified_bytes = postcard::to_allocvec(manifest)
        .map_err(|_| "failed to encode verified CollectManifestV1".to_owned())?;

    let fields = manifest
        .fields
        .iter()
        .map(|f| InspectedRequestFieldDto {
            name: f.name.clone(),
            label: f.label.clone(),
            kind: match f.kind {
                CollectFieldKind::Text => "text",
                CollectFieldKind::Secret => "secret",
                CollectFieldKind::Multiline => "multiline",
                CollectFieldKind::File => "file",
            },
            required: f.required,
        })
        .collect();

    let intake = match manifest.intake {
        CollectIntake::Store => "store",
        CollectIntake::Device => "device",
    };

    let dto = InspectedRequestManifestDto {
        locator_hex,
        title: manifest.title.clone(),
        message: manifest.message.clone(),
        requester_label: manifest.requester_label.clone(),
        fields,
        max_submissions: manifest.max_submissions,
        max_submission_bytes: MAX_SUBMISSION_BYTES,
        intake,
        built_at_ms: manifest.built_at_ms,
        expires_at_ms: manifest.expires_at_ms,
        request_key_fingerprint_hex: hex::encode(request_key_fingerprint(&manifest.request_key)),
        verified_manifest_b64: URL_SAFE_NO_PAD.encode(&verified_bytes),
    };

    serde_json::to_string(&dto)
        .map_err(|err| format!("failed to serialize inspected request manifest: {err}"))
}

/// Open, fetch, decrypt, and verify a Arxiph Request link (`CollectManifestV1`) over Private
/// Base's `CollectClient<WebLinkFetch>` (supporting Device LAN/Relay and Store hints).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn open_request_link_json(
    url: String,
    password: Option<String>,
    same_origin_lan: bool,
) -> Result<String, String> {
    let normalized_url = normalize_link_input(&url);
    validate_viewer_link_input(normalized_url.as_str(), same_origin_lan)?;
    let pw = normalize_password(password);
    let fetch = WebLinkFetch::new(same_origin_lan);

    let mut client = CollectClient::new(
        fetch,
        normalized_url.as_str(),
        pw.as_deref().map(String::as_str),
    )
    .map_err(|err| format_link_error(&err))?;

    let manifest = client
        .open()
        .await
        .map_err(|err| format_link_error(&err))?
        .clone();
    let locator_hex = derive_locator(&client.fragment().secret()).to_hex();

    format_inspected_manifest(&manifest, locator_hex)
}

/// Open a Request link, seal `answers_json` to the verified manifest's post-quantum X-Wing
/// (`X25519 + ML-KEM-768`) `request_key`, and submit it through Private Base's
/// `CollectClient<WebLinkFetch>` (Store or Device intake with idempotent single retry).
///
/// Returns JSON `{"submission_id_hex": "...", "submissions_left": u32?}`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn submit_request_link_json(
    url: String,
    password: Option<String>,
    answers_json: String,
    same_origin_lan: bool,
) -> Result<String, String> {
    let answers = parse_answers_json(&answers_json)?;
    let normalized_url = normalize_link_input(&url);
    validate_viewer_link_input(normalized_url.as_str(), same_origin_lan)?;
    let pw = normalize_password(password);
    let fetch = WebLinkFetch::new(same_origin_lan);

    let mut client = CollectClient::new(
        fetch,
        normalized_url.as_str(),
        pw.as_deref().map(String::as_str),
    )
    .map_err(|err| format_link_error(&err))?;

    let _ = client.open().await.map_err(|err| format_link_error(&err))?;

    let receipt = client
        .submit(answers)
        .await
        .map_err(|err| format_link_error(&err))?;

    let dto = SubmittedRequestReceiptDto {
        submission_id_hex: hex::encode(receipt.submission_id),
        submissions_left: receipt.submissions_left,
    };

    serde_json::to_string(&dto)
        .map_err(|err| format!("failed to serialize request submission receipt: {err}"))
}

/// Decrypt and verify a `CollectManifestV1` (optionally password-protected) with ML-DSA-65 +
/// Ed25519 signature verification, returning prompt field definitions, `max_submission_bytes`
/// (`32_764`), and `verified_manifest_b64`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_request_manifest_with_password_json(
    fragment: &str,
    manifest_bytes: &[u8],
    password: Option<String>,
) -> Result<String, String> {
    check_manifest_size(manifest_bytes)?;
    let frag = parse_fragment(fragment).map_err(|err| format_link_error(&err))?;
    if !frag.0.has_flag(LINK_FLAG_COLLECT) {
        return Err(format_link_error(&LinkError::KindMismatch(
            "expected a Request link (LINK_FLAG_COLLECT), but fragment is a Send link".to_owned(),
        )));
    }

    let (keys, password_required) =
        derive_keys_for_fragment(&frag.0, password).map_err(|err| format_link_error(&err))?;

    let manifest = open_collect_manifest(
        &keys,
        &frag.0.link_fpr,
        password_required,
        manifest_bytes,
        0,
    )
    .map_err(|err| format_link_error(&err))?;

    format_inspected_manifest(&manifest, keys.locator().to_hex())
}

/// Verify a `CollectManifestV1`'s ML-DSA-65 + Ed25519 signature and return prompt field
/// definitions, `max_submission_bytes` (`32_764`), and `verified_manifest_b64` for
/// `https://link.arxiph.com`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn inspect_request_manifest_json(
    fragment: &str,
    manifest_bytes: &[u8],
) -> Result<String, String> {
    inspect_request_manifest_with_password_json(fragment, manifest_bytes, None)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum FriendlyAnswerInput {
    Text {
        name: String,
        value: String,
    },
    File {
        name: String,
        file_name: String,
        #[serde(default)]
        mime: String,
        bytes_b64: String,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SubmissionAnswerInput {
    Friendly(FriendlyAnswerInput),
    Native(CollectAnswerV1),
}

fn parse_answers_json(answers_json: &str) -> Result<Vec<CollectAnswerV1>, String> {
    check_answers_json_size(answers_json)?;
    let parsed: Vec<SubmissionAnswerInput> = serde_json::from_str(answers_json)
        .map_err(|err| format!("invalid submission answers JSON ({:?})", err.classify()))?;
    let mut answers = Vec::with_capacity(parsed.len());
    for entry in parsed {
        match entry {
            SubmissionAnswerInput::Friendly(FriendlyAnswerInput::Text { name, value }) => {
                answers.push(CollectAnswerV1 {
                    name,
                    value: CollectValueV1::Text(value),
                });
            }
            SubmissionAnswerInput::Friendly(FriendlyAnswerInput::File {
                name,
                file_name,
                mime,
                bytes_b64,
            }) => {
                let raw = decode_b64_flexible(&bytes_b64)?;
                answers.push(CollectAnswerV1 {
                    name,
                    value: CollectValueV1::File {
                        name: file_name,
                        mime,
                        bytes: raw.to_vec(),
                    },
                });
            }
            SubmissionAnswerInput::Native(native) => answers.push(native),
        }
    }
    Ok(answers)
}

fn decode_verified_collect_manifest(manifest_bytes: &[u8]) -> Result<CollectManifestV1, String> {
    check_manifest_size(manifest_bytes)?;
    let manifest = match postcard::take_from_bytes::<CollectManifestV1>(manifest_bytes) {
        Ok((m, [])) => m,
        _ => serde_json::from_slice::<CollectManifestV1>(manifest_bytes).map_err(|_| {
            "E7812: manifest_bytes must be a verified CollectManifestV1 (postcard or JSON) \
             returned by inspect_request_manifest_json"
                .to_owned()
        })?,
    };
    validate_collect_manifest(&manifest).map_err(|err| format_link_error(&err))?;
    Ok(manifest)
}

/// Seal responder answers to the ephemeral post-quantum X-Wing (`X25519 + ML-KEM-768`)
/// `request_key` inside a verified [`CollectManifestV1`] (`manifest_bytes`, postcard or JSON).
///
/// Enforces all `link-core` schema validations and the v1 `MAX_SUBMISSION_BYTES = 32_764` cap.
/// Returns the postcard-encoded `SealedCollectSubmission` wire bytes ready for HTTPS POST to
/// the Private Base intake endpoint with zero plaintext on the wire.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn seal_request_submission_json(
    manifest_bytes: &[u8],
    answers_json: &str,
    now_unix_secs: u64,
) -> Result<Vec<u8>, String> {
    check_manifest_size(manifest_bytes)?;
    check_answers_json_size(answers_json)?;
    let manifest = decode_verified_collect_manifest(manifest_bytes)?;
    let now_ms = now_unix_secs.saturating_mul(1_000);
    if now_ms > 0 && now_ms >= manifest.expires_at_ms {
        return Err(format_link_error(&LinkError::Expired(
            "This request link has expired.".to_owned(),
        )));
    }
    let answers = parse_answers_json(answers_json)?;
    let (_submission_id, sealed_bytes) = seal_collect_submission(&manifest, answers, now_ms)
        .map_err(|err| format_link_error(&err))?;
    Ok(sealed_bytes)
}

/// Convenience helper that verifies a sealed `SealedLinkObject` collect manifest using
/// `(fragment, password)` and immediately seals responder `answers_json` to its X-Wing
/// `request_key` in a single call.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn seal_request_submission_from_sealed_json(
    fragment: &str,
    sealed_manifest_bytes: &[u8],
    password: Option<String>,
    answers_json: &str,
    now_unix_secs: u64,
) -> Result<Vec<u8>, String> {
    check_manifest_size(sealed_manifest_bytes)?;
    check_answers_json_size(answers_json)?;
    let frag = parse_fragment(fragment).map_err(|err| format_link_error(&err))?;
    if !frag.0.has_flag(LINK_FLAG_COLLECT) {
        return Err(format_link_error(&LinkError::KindMismatch(
            "expected a Request link (LINK_FLAG_COLLECT), but fragment is a Send link".to_owned(),
        )));
    }
    let (keys, password_required) =
        derive_keys_for_fragment(&frag.0, password).map_err(|err| format_link_error(&err))?;
    let now_ms = now_unix_secs.saturating_mul(1_000);
    let manifest = open_collect_manifest(
        &keys,
        &frag.0.link_fpr,
        password_required,
        sealed_manifest_bytes,
        now_ms,
    )
    .map_err(|err| format_link_error(&err))?;
    let answers = parse_answers_json(answers_json)?;
    let (_submission_id, sealed_bytes) = seal_collect_submission(&manifest, answers, now_ms)
        .map_err(|err| format_link_error(&err))?;
    Ok(sealed_bytes)
}
