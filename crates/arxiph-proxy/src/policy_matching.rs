// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Strict destination matching (scheme, host, port, and traversal-safe path prefix) for
//! [`crate::policy::SecretRule`].

/// Default HTTPS port used when a [`crate::policy::HostPattern`] does not pin an explicit `:port`.
pub const DEFAULT_HTTPS_PORT: u16 = 443;

/// Parse a host string with optional `:port` (and optional IPv6 `[...]` brackets).
///
/// Fails closed (`None`) on empty host, embedded scheme/path/userinfo characters, trailing dot,
/// whitespace, port `0`, or malformed port/brackets.
#[must_use]
pub fn parse_host_and_optional_port(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
        })
    {
        return None;
    }

    let lowered = trimmed.to_ascii_lowercase();
    let (host, port) = if let Some(rest) = lowered.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        if ip.is_empty() {
            return None;
        }
        let port = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            let p = port_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        } else {
            return None;
        };
        (ip.to_owned(), port)
    } else if let Some((h, port_str)) = lowered.rsplit_once(':')
        && !h.contains(':')
    {
        if h.is_empty() || port_str.is_empty() {
            return None;
        }
        let p = port_str.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        (h.to_owned(), Some(p))
    } else {
        (lowered, None)
    };

    if host.is_empty() || host.ends_with('.') || host.contains("..") {
        return None;
    }
    Some((host, port))
}

/// Normalize a host string by stripping optional `:port` and IPv6 brackets, lowercasing.
#[must_use]
pub fn normalize_host_str(raw: &str) -> String {
    if let Some((host, _)) = parse_host_and_optional_port(raw) {
        return host;
    }
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((ip, _)) = rest.split_once(']')
    {
        return ip.to_owned();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
        && !host.contains(':')
    {
        return host.to_owned();
    }
    trimmed
}

/// Match `candidate_host` and `port` against a host pattern (`exact` or `*.suffix`, with optional
/// `:port` defaulting to `443`).
#[must_use]
pub fn matches_host_and_port(pattern_raw: &str, candidate_host: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let Some((pat_host, pat_port_opt)) = parse_host_and_optional_port(pattern_raw) else {
        return false;
    };
    let Some((cand_host, cand_port_opt)) = parse_host_and_optional_port(candidate_host) else {
        return false;
    };
    if let Some(cp) = cand_port_opt
        && cp != port
    {
        return false;
    }
    let expected_port = pat_port_opt.unwrap_or(DEFAULT_HTTPS_PORT);
    if port != expected_port {
        return false;
    }
    matches_host_only(&pat_host, &cand_host)
}

/// Match `candidate_host` against `pattern_raw` ignoring port (used only to detect when a
/// plaintext HTTP request targets a host that owns an HTTPS secret rule).
#[must_use]
pub fn matches_host_ignoring_port(pattern_raw: &str, candidate_host: &str) -> bool {
    let Some((pat_host, _)) = parse_host_and_optional_port(pattern_raw) else {
        return false;
    };
    let Some((cand_host, _)) = parse_host_and_optional_port(candidate_host) else {
        return false;
    };
    matches_host_only(&pat_host, &cand_host)
}

fn matches_host_only(pat_host: &str, cand_host: &str) -> bool {
    if pat_host.is_empty() || cand_host.is_empty() {
        return false;
    }
    if let Some(suffix) = pat_host.strip_prefix("*.") {
        if suffix.is_empty() || suffix.starts_with('.') || suffix.contains('*') {
            return false;
        }
        // Require a real non-empty subdomain (`a.suffix`), not `evil-suffix`, not bare `suffix`,
        // and not `.suffix`.
        cand_host.len() > suffix.len() + 1
            && cand_host.ends_with(suffix)
            && cand_host.as_bytes()[cand_host.len() - suffix.len() - 1] == b'.'
            && !cand_host.starts_with('.')
    } else if pat_host.contains('*') {
        false
    } else {
        cand_host == pat_host
    }
}

/// Validate that `raw_path` is a canonical-safe HTTP request path free of dot-segment traversals,
/// backslashes, control characters, and percent-encoded path-separator / dot-segment tricks.
#[must_use]
pub fn is_safe_request_path(raw_path: &str) -> bool {
    if !raw_path.starts_with('/') {
        return false;
    }
    let bytes = raw_path.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return false;
        }
        if b == b'%' {
            if idx + 2 >= bytes.len() {
                return false;
            }
            let h1 = bytes[idx + 1];
            let h2 = bytes[idx + 2];
            if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                return false;
            }
            let decoded = (hex_val(h1) << 4) | hex_val(h2);
            // Reject percent-encoded '.', '/', '\', NUL, or control bytes.
            if matches!(decoded, b'.' | b'/' | b'\\' | 0) || decoded < 0x20 || decoded == 0x7f {
                return false;
            }
        }
    }
    for seg in raw_path.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Check that `raw_path` is traversal-safe and satisfies `path_prefix` on a segment boundary.
#[must_use]
pub fn matches_path_prefix(raw_path: &str, path_prefix: Option<&str>) -> bool {
    if !is_safe_request_path(raw_path) {
        return false;
    }
    let Some(prefix) = path_prefix.filter(|p| !p.is_empty()) else {
        return true;
    };
    if !is_safe_request_path(prefix) {
        return false;
    }
    if prefix.ends_with('/') {
        raw_path.starts_with(prefix)
    } else {
        raw_path == prefix
            || (raw_path.starts_with(prefix)
                && raw_path.as_bytes().get(prefix.len()) == Some(&b'/'))
    }
}

/// Returns `true` when `scheme` is strictly `https` (case-insensitive).
#[must_use]
pub fn is_https_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("https")
}

const fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}
