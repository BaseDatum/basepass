// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! HTTP/1.1 wire message framing, authority parsing, Proxy-Authorization decoding, and `Host`
//! header validation for [`crate::http_proxy`].

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

use crate::policy::HostPattern;
use crate::policy_matching::parse_host_and_optional_port;

/// Maximum HTTP request/response payload buffered by the proxy (8 MiB).
pub(crate) const MAX_HTTP_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Maximum HTTP header section size (64 KiB).
pub(crate) const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct HttpMessage {
    pub(crate) start_line: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

pub(crate) async fn read_http_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    allow_eof_without_length: bool,
) -> Result<Option<HttpMessage>, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err("HTTP header block exceeded limit".to_owned());
        }
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF while reading HTTP headers".to_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = &buf[..header_end];
    let head_str =
        std::str::from_utf8(head_bytes).map_err(|_| "non-UTF-8 HTTP header block".to_owned())?;
    let mut lines = head_str.split("\r\n");
    let start_line = lines
        .next()
        .ok_or_else(|| "missing HTTP start line".to_owned())?
        .to_owned();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }

    let mut body = buf[header_end + 4..].to_vec();

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());

    if is_chunked {
        body = read_chunked_body(reader, body).await?;
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_PAYLOAD_BYTES {
            return Err("HTTP payload exceeded limit".to_owned());
        }
        while body.len() < len {
            let need = (len - body.len()).min(tmp.len());
            let n = reader
                .read(&mut tmp[..need])
                .await
                .map_err(|e| format!("body read error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading HTTP body".to_owned());
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
    } else if allow_eof_without_length {
        let is_no_body = start_line.starts_with("HTTP/1.1 204")
            || start_line.starts_with("HTTP/1.1 304")
            || start_line.starts_with("HTTP/1.0 204");
        if !is_no_body {
            loop {
                if body.len() >= MAX_HTTP_PAYLOAD_BYTES {
                    return Err("HTTP payload exceeded limit".to_owned());
                }
                let n = reader
                    .read(&mut tmp)
                    .await
                    .map_err(|e| format!("body EOF read error: {e}"))?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
        }
    }

    Ok(Some(HttpMessage {
        start_line,
        headers,
        body,
    }))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut raw: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;
    loop {
        while find_subslice(&raw[cursor..], b"\r\n").is_none() {
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|e| format!("chunked read error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk size".to_owned());
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.len() > MAX_HTTP_PAYLOAD_BYTES {
                return Err("chunked body exceeded limit".to_owned());
            }
        }
        let line_rel = find_subslice(&raw[cursor..], b"\r\n").unwrap();
        let size_line = std::str::from_utf8(&raw[cursor..cursor + line_rel])
            .map_err(|_| "invalid chunk size line".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
        cursor += line_rel + 2;
        if chunk_len == 0 {
            break;
        }
        let needed = cursor + chunk_len + 2;
        while raw.len() < needed {
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|e| format!("chunk data read error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk data".to_owned());
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.len() > MAX_HTTP_PAYLOAD_BYTES {
                return Err("chunked body exceeded limit".to_owned());
            }
        }
        decoded.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor += chunk_len + 2;
    }
    Ok(decoded)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn extract_proxy_basic_token(headers: &[(String, String)]) -> Option<Zeroizing<String>> {
    let val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.as_str())?;
    let rest = val.trim().strip_prefix("Basic ")?;
    let decoded = Zeroizing::new(STANDARD.decode(rest.trim()).ok()?);
    let text = Zeroizing::new(String::from_utf8(decoded.to_vec()).ok()?);
    if let Some((_user, pass)) = text.split_once(':') {
        Some(Zeroizing::new(pass.to_owned()))
    } else {
        Some(text)
    }
}

pub(crate) async fn write_simple_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> Result<(), String> {
    let mut raw = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in extra_headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    raw.push_str("Connection: close\r\n\r\n");
    raw.push_str(body);
    writer
        .write_all(raw.as_bytes())
        .await
        .map_err(|e| format!("write response error: {e}"))?;
    let _ = writer.flush().await;
    Ok(())
}

pub(crate) async fn write_http_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &HttpMessage,
) -> Result<(), String> {
    let mut raw = Vec::with_capacity(512 + msg.body.len());
    raw.extend_from_slice(msg.start_line.as_bytes());
    raw.extend_from_slice(b"\r\n");
    for (k, v) in &msg.headers {
        raw.extend_from_slice(k.as_bytes());
        raw.extend_from_slice(b": ");
        raw.extend_from_slice(v.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(&msg.body);
    writer
        .write_all(&raw)
        .await
        .map_err(|e| format!("write HTTP message error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush HTTP message error: {e}"))
}

pub(crate) fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let (host, port_opt) = parse_host_and_optional_port(authority)
        .ok_or_else(|| format!("malformed authority '{authority}'"))?;
    let port = port_opt.unwrap_or(default_port);
    if port == 0 {
        return Err(format!("invalid port 0 in '{authority}'"));
    }
    Ok((host, port))
}

/// Validate any client-supplied `Host` header against `(expected_host, expected_port)` (blocking
/// CDN domain-fronting and duplicate `Host` headers), then set the canonical `Host` header.
pub(crate) fn validate_and_canonicalize_host_header(
    headers: &mut Vec<(String, String)>,
    expected_host: &str,
    expected_port: u16,
    use_upstream_tls: bool,
) -> Result<(), String> {
    let default_port = if use_upstream_tls { 443 } else { 80 };
    let host_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();

    if host_headers.len() > 1 {
        return Err("Blocked: multiple Host headers are not permitted.".to_owned());
    }

    let expected_norm = HostPattern::normalize_host(expected_host);
    if let Some(raw_host) = host_headers.first() {
        let (hdr_host, hdr_port) = parse_authority(raw_host, default_port)
            .map_err(|_| format!("Blocked: invalid Host header '{raw_host}'."))?;
        if HostPattern::normalize_host(&hdr_host) != expected_norm || hdr_port != expected_port {
            return Err(format!(
                "Blocked: Host header '{raw_host}' does not match destination '{expected_norm}:{expected_port}'."
            ));
        }
    }

    let canonical_host = if expected_port == default_port {
        format_host_for_header(&expected_norm)
    } else {
        format!("{}:{expected_port}", format_host_for_header(&expected_norm))
    };
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("host"));
    headers.insert(0, ("Host".to_owned(), canonical_host));
    Ok(())
}

fn format_host_for_header(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Returns `true` if the upstream response carries a non-identity `Content-Encoding` header that
/// would prevent plaintext body scrubbing.
pub(crate) fn has_non_identity_content_encoding(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        if !k.eq_ignore_ascii_case("content-encoding") {
            return false;
        }
        v.split(',')
            .map(str::trim)
            .any(|enc| !enc.is_empty() && !enc.eq_ignore_ascii_case("identity"))
    })
}
