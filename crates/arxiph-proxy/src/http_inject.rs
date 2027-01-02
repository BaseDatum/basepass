// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Secret reference scanning and credential injection (`Header`, `Basic`, `QueryParam`,
//! `ReplaceRef`, and strict-scope `AwsSigV4`) for [`crate::http_proxy`].

use std::time::SystemTime;

use arxiph_crypto::secret::{ExposeSecret, SecretString};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use url::Url;

use zeroize::Zeroizing;

use crate::policy::{InjectionMode, SecretRule};
use crate::sigv4::{parse_sigv4_scope, resign_aws_sigv4};

/// Error returned while applying a host-bound injection rule.
#[derive(Debug, Clone)]
pub(crate) enum InjectionError {
    /// Request violated policy (plaintext HTTP, AWS SigV4 scope mismatch, etc.) -> `403 Forbidden`.
    Forbidden(String),
    /// Internal signing or formatting failure -> `502 Bad Gateway`.
    Internal(String),
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_injection_mode(
    rule: &SecretRule,
    secret: &SecretString,
    method: &str,
    host: &str,
    port: u16,
    use_tls: bool,
    target: &mut String,
    headers: &mut Vec<(String, String)>,
    body: &[u8],
) -> Result<(), InjectionError> {
    if !use_tls {
        return Err(InjectionError::Forbidden(
            "Blocked: secret injection requires HTTPS (TLS); refusing plaintext HTTP.".to_owned(),
        ));
    }

    match &rule.injection {
        InjectionMode::Header { name, template } => {
            let val = template.replace("{v}", secret.expose_secret());
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            headers.push((name.clone(), val));
        }
        InjectionMode::Basic { username } => {
            let raw = Zeroizing::new(format!("{username}:{}", secret.expose_secret()));
            let encoded = STANDARD.encode(raw.as_bytes());
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
            headers.push(("Authorization".to_owned(), format!("Basic {encoded}")));
        }
        InjectionMode::QueryParam { name } => {
            let formatted_host = format_url_host(host);
            let dummy = format!("https://{formatted_host}:{port}{target}");
            let mut parsed = Url::parse(&dummy)
                .map_err(|e| InjectionError::Internal(format!("invalid request URI: {e}")))?;
            let mut pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .filter(|(k, _)| k != name)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            pairs.push((name.clone(), secret.expose_secret().to_owned()));
            parsed.query_pairs_mut().clear().extend_pairs(pairs);
            let mut updated = parsed.path().to_owned();
            if let Some(q) = parsed.query() {
                updated.push('?');
                updated.push_str(q);
            }
            *target = updated;
        }
        InjectionMode::ReplaceRef => {}
        InjectionMode::AwsSigV4 {
            access_key_id,
            region,
            service,
        } => {
            if region.trim().is_empty() || service.trim().is_empty() {
                return Err(InjectionError::Forbidden(
                    "Blocked: AWS SigV4 rule is missing pinned region or service.".to_owned(),
                ));
            }
            let existing_auth = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let Some((client_region, client_service)) = parse_sigv4_scope(&existing_auth) else {
                return Err(InjectionError::Forbidden(
                    "Blocked: malformed AWS SigV4 Authorization credential scope.".to_owned(),
                ));
            };
            if client_region != *region || client_service != *service {
                return Err(InjectionError::Forbidden(format!(
                    "Blocked: AWS SigV4 scope '{client_region}/{client_service}' does not match pinned rule scope '{region}/{service}'."
                )));
            }
            let formatted_host = format_url_host(host);
            let authority = if port == 443 {
                formatted_host
            } else {
                format!("{formatted_host}:{port}")
            };
            let full_uri = format!("https://{authority}{target}");
            resign_aws_sigv4(
                method,
                &full_uri,
                headers,
                body,
                access_key_id,
                secret,
                None,
                region,
                service,
                SystemTime::now(),
            )
            .map_err(InjectionError::Internal)?;
        }
    }
    Ok(())
}

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

pub(crate) fn collect_cx_references(
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<String> {
    let mut found = Vec::new();
    let mut push_unique = |s: String| {
        if !found.contains(&s) {
            found.push(s);
        }
    };
    for r in scan_cx_refs_in_str(target) {
        push_unique(r);
    }
    for (_, v) in headers {
        for r in scan_cx_refs_in_str(v) {
            push_unique(r);
        }
    }
    if let Ok(body_str) = std::str::from_utf8(body) {
        for r in scan_cx_refs_in_str(body_str) {
            push_unique(r);
        }
    }
    found
}

/// Extract all `cx://<vault>/<item>/<field>` tokens from arbitrary text.
#[must_use]
pub fn scan_cx_refs_in_str(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(pos) = input[offset..].find("cx://") {
        let start = offset + pos;
        let rest = &input[start..];
        let end_rel = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | ',' | ';' | '&' | ')' | ']' | '}' | '<' | '>'
                    )
            })
            .unwrap_or(rest.len());
        let token = &rest[..end_rel];
        if token.len() > "cx://".len() {
            out.push(token.to_owned());
        }
        offset = start + end_rel.max("cx://".len());
    }
    out
}

pub(crate) fn replace_reference_in_request(
    cx_ref: &str,
    secret_value: &str,
    target: &mut String,
    headers: &mut [(String, String)],
    body: &mut Vec<u8>,
) {
    if target.contains(cx_ref) {
        *target = target.replace(cx_ref, secret_value);
    }
    for (_, v) in headers.iter_mut() {
        if v.contains(cx_ref) {
            *v = v.replace(cx_ref, secret_value);
        }
    }
    if let Ok(body_str) = std::str::from_utf8(body)
        && body_str.contains(cx_ref)
    {
        *body = body_str.replace(cx_ref, secret_value).into_bytes();
    }
}
