// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Six-mode URI matching (Bitwarden-compatible) with ReDoS-bounded regular expressions.

use std::net::{Ipv4Addr, Ipv6Addr};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

use super::domain::{is_public_suffix, normalize_domain_host, registrable_domain};

/// Maximum permitted byte length of a stored regular-expression URI pattern (1 KiB).
pub const MAX_REGEX_PATTERN_BYTES: usize = 1024;

/// Maximum approximate compiled NFA size in bytes for URI regex patterns.
pub const MAX_REGEX_COMPILED_BYTES: usize = 256 * 1024;

/// Maximum approximate lazy-DFA cache size in bytes for URI regex patterns.
pub const MAX_REGEX_DFA_BYTES: usize = 256 * 1024;

/// Maximum AST nesting depth permitted in URI regex patterns.
pub const MAX_REGEX_NEST_LIMIT: u32 = 64;

/// Errors returned during URI matching or bounded regular-expression compilation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UriError {
    /// A regular-expression pattern was empty.
    #[error("URI regular-expression pattern must not be empty")]
    EmptyPattern,
    /// A regular-expression pattern exceeded [`MAX_REGEX_PATTERN_BYTES`].
    #[error("regex pattern length {len} bytes exceeds maximum of {max} bytes")]
    RegexTooLong { len: usize, max: usize },
    /// A regular-expression pattern exceeded [`MAX_REGEX_COMPILED_BYTES`].
    #[error("compiled regex exceeds size limit of {limit} bytes")]
    RegexTooLarge { limit: usize },
    /// A regular-expression pattern failed syntax or nesting validation.
    #[error("invalid regex pattern: {0}")]
    InvalidRegex(String),
}

/// URI match detection modes matching Bitwarden's six canonical semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Match when both URIs share the same registrable domain (eTLD+1).
    #[default]
    Domain,
    /// Match when both URIs share the same normalized host and effective port.
    Host,
    /// Match when the target URI starts with the stored URI string.
    StartsWith,
    /// Match when the target URI equals the stored URI string verbatim.
    Exact,
    /// Match when the target URI matches the stored bounded regular expression.
    RegularExpression,
    /// Never match this URI for autofill.
    Never,
}

impl MatchMode {
    /// Convert a Bitwarden numeric URI match code (`0..=5`) into a [`MatchMode`].
    #[must_use]
    pub const fn from_bitwarden_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Domain),
            1 => Some(Self::Host),
            2 => Some(Self::StartsWith),
            3 => Some(Self::Exact),
            4 => Some(Self::RegularExpression),
            5 => Some(Self::Never),
            _ => None,
        }
    }

    /// Convert this [`MatchMode`] into its Bitwarden numeric match code (`0..=5`).
    #[must_use]
    pub const fn to_bitwarden_code(self) -> u8 {
        match self {
            Self::Domain => 0,
            Self::Host => 1,
            Self::StartsWith => 2,
            Self::Exact => 3,
            Self::RegularExpression => 4,
            Self::Never => 5,
        }
    }
}

/// Compile a URI regular-expression pattern using strict length, NFA size, DFA cache,
/// and AST nesting bounds.
///
/// Because the `regex` crate uses finite automata (never backtracking), matching runs in
/// guaranteed linear time `O(m * n)` with zero catastrophic backtracking.
pub fn compile_regex(pattern: &str) -> Result<Regex, UriError> {
    if pattern.is_empty() {
        return Err(UriError::EmptyPattern);
    }
    if pattern.len() > MAX_REGEX_PATTERN_BYTES {
        return Err(UriError::RegexTooLong {
            len: pattern.len(),
            max: MAX_REGEX_PATTERN_BYTES,
        });
    }

    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_COMPILED_BYTES)
        .dfa_size_limit(MAX_REGEX_DFA_BYTES)
        .nest_limit(MAX_REGEX_NEST_LIMIT)
        .build()
        .map_err(|err| match err {
            regex::Error::CompiledTooBig(limit) => UriError::RegexTooLarge { limit },
            regex::Error::Syntax(msg) => UriError::InvalidRegex(msg),
            other => UriError::InvalidRegex(other.to_string()),
        })
}

/// Evaluate whether `stored_uri` matches `target_uri` under `mode`.
///
/// Returns `Err(UriError)` only in [`MatchMode::RegularExpression`] when the stored
/// pattern is empty, exceeds [`MAX_REGEX_PATTERN_BYTES`], exceeds compiled size limits,
/// or contains invalid regex syntax. All other modes fail closed with `Ok(false)` on
/// empty or unparseable URIs.
pub fn matches(stored_uri: &str, target_uri: &str, mode: MatchMode) -> Result<bool, UriError> {
    match mode {
        MatchMode::Never => Ok(false),
        MatchMode::Exact => Ok(!stored_uri.is_empty() && stored_uri == target_uri),
        MatchMode::StartsWith => Ok(!stored_uri.is_empty() && target_uri.starts_with(stored_uri)),
        MatchMode::Host => Ok(matches_host(stored_uri, target_uri)),
        MatchMode::Domain => Ok(matches_domain(stored_uri, target_uri)),
        MatchMode::RegularExpression => {
            let compiled = compile_regex(stored_uri)?;
            Ok(compiled.is_match(target_uri))
        }
    }
}

/// Extract the primary registrable domain (eTLD+1) from a URI string for metadata indexing.
///
/// Accepts full URLs (e.g. `https://login.bbc.co.uk/auth`) as well as schemeless
/// host/path strings (e.g. `login.bbc.co.uk`). Returns `None` for IP addresses, mobile
/// app URIs (`androidapp://`, `iosapp://`), single-label hosts, or invalid URIs.
#[must_use]
pub fn extract_primary_domain(uri: &str) -> Option<String> {
    let parsed = parse_uri_lenient(uri)?;
    if is_app_scheme(parsed.scheme()) {
        return None;
    }
    match normalized_host(&parsed)? {
        NormalizedHost::Domain(domain) => registrable_domain(&domain),
        NormalizedHost::Ipv4(_) | NormalizedHost::Ipv6(_) => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum NormalizedHost {
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

fn is_app_scheme(scheme: &str) -> bool {
    matches!(scheme, "androidapp" | "iosapp")
}

fn parse_uri_lenient(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        Url::parse(trimmed).ok()
    } else {
        // Default schemeless user entries (e.g. "example.com" or "example.com:8443")
        // to https:// so ports and IDNA hosts are parsed consistently.
        let mut with_scheme = String::with_capacity("https://".len() + trimmed.len());
        with_scheme.push_str("https://");
        with_scheme.push_str(trimmed);
        Url::parse(&with_scheme).ok()
    }
}

fn normalized_host(url: &Url) -> Option<NormalizedHost> {
    match url.host()? {
        Host::Domain(raw) => {
            if url.is_special() {
                let stripped = raw.strip_suffix('.').unwrap_or(raw);
                if stripped.is_empty()
                    || stripped.starts_with('.')
                    || stripped.ends_with('.')
                    || stripped.contains("..")
                {
                    return None;
                }
                Some(NormalizedHost::Domain(stripped.to_owned()))
            } else if let Some(domain) = normalize_domain_host(raw) {
                Some(NormalizedHost::Domain(domain))
            } else {
                let lower = raw.to_ascii_lowercase();
                if lower.is_empty() {
                    None
                } else {
                    Some(NormalizedHost::Domain(lower))
                }
            }
        }
        Host::Ipv4(ip) => Some(NormalizedHost::Ipv4(ip)),
        Host::Ipv6(ip) => Some(NormalizedHost::Ipv6(ip)),
    }
}

fn matches_host(stored_uri: &str, target_uri: &str) -> bool {
    let (Some(stored), Some(target)) =
        (parse_uri_lenient(stored_uri), parse_uri_lenient(target_uri))
    else {
        return false;
    };

    if (is_app_scheme(stored.scheme()) || is_app_scheme(target.scheme()))
        && stored.scheme() != target.scheme()
    {
        return false;
    }

    let (Some(stored_host), Some(target_host)) =
        (normalized_host(&stored), normalized_host(&target))
    else {
        return false;
    };

    stored_host == target_host && stored.port_or_known_default() == target.port_or_known_default()
}

fn matches_domain(stored_uri: &str, target_uri: &str) -> bool {
    let (Some(stored), Some(target)) =
        (parse_uri_lenient(stored_uri), parse_uri_lenient(target_uri))
    else {
        return false;
    };

    if is_app_scheme(stored.scheme()) || is_app_scheme(target.scheme()) {
        if stored.scheme() != target.scheme() {
            return false;
        }
        return normalized_host(&stored).is_some()
            && normalized_host(&stored) == normalized_host(&target);
    }

    let (Some(stored_host), Some(target_host)) =
        (normalized_host(&stored), normalized_host(&target))
    else {
        return false;
    };

    match (stored_host, target_host) {
        (NormalizedHost::Domain(s), NormalizedHost::Domain(t)) => {
            if let (Some(sd), Some(td)) = (registrable_domain(&s), registrable_domain(&t)) {
                sd == td
            } else if is_public_suffix(&s) || is_public_suffix(&t) {
                false
            } else {
                s == t
            }
        }
        (NormalizedHost::Ipv4(a), NormalizedHost::Ipv4(b)) => a == b,
        (NormalizedHost::Ipv6(a), NormalizedHost::Ipv6(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        MAX_REGEX_PATTERN_BYTES, MatchMode, UriError, compile_regex, extract_primary_domain,
        matches,
    };

    #[test]
    fn match_mode_serde_names_and_bitwarden_codes() {
        let cases = [
            (MatchMode::Domain, "\"domain\"", 0),
            (MatchMode::Host, "\"host\"", 1),
            (MatchMode::StartsWith, "\"starts_with\"", 2),
            (MatchMode::Exact, "\"exact\"", 3),
            (MatchMode::RegularExpression, "\"regular_expression\"", 4),
            (MatchMode::Never, "\"never\"", 5),
        ];

        for (mode, expected_json, code) in cases {
            assert_eq!(serde_json::to_string(&mode).unwrap(), expected_json);
            assert_eq!(
                serde_json::from_str::<MatchMode>(expected_json).unwrap(),
                mode
            );
            assert_eq!(MatchMode::from_bitwarden_code(code), Some(mode));
            assert_eq!(mode.to_bitwarden_code(), code);
        }

        assert_eq!(MatchMode::from_bitwarden_code(6), None);
        assert_eq!(MatchMode::default(), MatchMode::Domain);
    }

    #[test]
    fn mode_domain_matches_etld_plus_one_and_multi_label_suffixes() {
        // Standard domain + subdomains + ports
        assert!(
            matches(
                "https://login.example.com/a",
                "https://app.example.com:8443/b",
                MatchMode::Domain,
            )
            .unwrap()
        );
        assert!(matches("example.com", "https://sub.example.com", MatchMode::Domain).unwrap());
        assert!(
            !matches(
                "https://example.com",
                "https://evil-example.com",
                MatchMode::Domain
            )
            .unwrap()
        );

        // Multi-label ICANN eTLD (co.uk)
        assert!(
            matches(
                "https://a.bbc.co.uk",
                "https://b.bbc.co.uk",
                MatchMode::Domain
            )
            .unwrap()
        );
        assert!(
            !matches(
                "https://bbc.co.uk",
                "https://guardian.co.uk",
                MatchMode::Domain
            )
            .unwrap()
        );
        assert!(!matches("https://co.uk", "https://bbc.co.uk", MatchMode::Domain).unwrap());
        assert!(!matches("https://co.uk", "https://co.uk", MatchMode::Domain).unwrap());

        // Multi-label Private eTLD (github.io)
        assert!(
            matches(
                "https://sub.alice.github.io",
                "https://alice.github.io",
                MatchMode::Domain,
            )
            .unwrap()
        );
        assert!(
            !matches(
                "https://alice.github.io",
                "https://bob.github.io",
                MatchMode::Domain
            )
            .unwrap()
        );
        assert!(
            !matches(
                "https://github.io",
                "https://alice.github.io",
                MatchMode::Domain
            )
            .unwrap()
        );

        // IDN / punycode equivalence
        assert!(
            matches(
                "https://login.münchen.de/auth",
                "https://xn--mnchen-3ya.de/home",
                MatchMode::Domain,
            )
            .unwrap()
        );
        assert!(
            matches(
                "https://a.пример.рф",
                "https://b.xn--e1afmkfd.xn--p1ai",
                MatchMode::Domain,
            )
            .unwrap()
        );

        // Localhost, IPv4, IPv6, and mobile app schemes
        assert!(
            matches(
                "http://localhost:3000",
                "http://localhost:8080",
                MatchMode::Domain
            )
            .unwrap()
        );
        assert!(
            matches(
                "http://192.168.1.10:8080",
                "https://192.168.1.10",
                MatchMode::Domain
            )
            .unwrap()
        );
        assert!(
            !matches(
                "http://192.168.1.10",
                "http://192.168.1.11",
                MatchMode::Domain
            )
            .unwrap()
        );
        assert!(
            matches(
                "https://[::1]:8443",
                "http://[0:0:0:0:0:0:0:1]",
                MatchMode::Domain
            )
            .unwrap()
        );
        assert!(
            matches(
                "androidapp://com.example.bank",
                "androidapp://com.example.bank",
                MatchMode::Domain,
            )
            .unwrap()
        );
        assert!(
            !matches(
                "androidapp://com.example.bank",
                "https://com.example.bank",
                MatchMode::Domain,
            )
            .unwrap()
        );
    }

    #[test]
    fn mode_host_matches_exact_host_and_port() {
        // Default port normalization
        assert!(
            matches(
                "https://example.com/a",
                "https://example.com:443/b",
                MatchMode::Host
            )
            .unwrap()
        );
        assert!(
            matches(
                "http://example.com/a",
                "http://example.com:80/b",
                MatchMode::Host
            )
            .unwrap()
        );
        assert!(matches("example.com", "https://example.com/login", MatchMode::Host).unwrap());
        assert!(
            matches(
                "example.com:8443",
                "https://example.com:8443/api",
                MatchMode::Host
            )
            .unwrap()
        );

        // Port and subdomain mismatches
        assert!(
            !matches(
                "https://example.com",
                "https://example.com:8443",
                MatchMode::Host
            )
            .unwrap()
        );
        assert!(!matches("http://example.com", "https://example.com", MatchMode::Host).unwrap());
        assert!(
            !matches(
                "https://example.com",
                "https://sub.example.com",
                MatchMode::Host
            )
            .unwrap()
        );

        // IDN / punycode & IPv6 canonicalization
        assert!(
            matches(
                "https://MÜNCHEN.de:443/a",
                "https://xn--mnchen-3ya.de/b",
                MatchMode::Host,
            )
            .unwrap()
        );
        assert!(
            matches(
                "https://[::1]:8443/a",
                "https://[0:0:0:0:0:0:0:1]:8443/b",
                MatchMode::Host,
            )
            .unwrap()
        );
        assert!(
            !matches(
                "https://[::1]:8443/a",
                "https://[::1]:443/b",
                MatchMode::Host
            )
            .unwrap()
        );
    }

    #[test]
    fn mode_starts_with_and_exact_and_never() {
        // StartsWith
        assert!(
            matches(
                "https://example.com/admin",
                "https://example.com/admin/users?page=2",
                MatchMode::StartsWith,
            )
            .unwrap()
        );
        assert!(
            !matches(
                "https://example.com/admin",
                "https://example.com/login",
                MatchMode::StartsWith,
            )
            .unwrap()
        );
        assert!(!matches("", "https://example.com", MatchMode::StartsWith).unwrap());

        // Exact
        assert!(
            matches(
                "https://example.com/login?next=home",
                "https://example.com/login?next=home",
                MatchMode::Exact,
            )
            .unwrap()
        );
        assert!(
            !matches(
                "https://example.com/login",
                "https://example.com/login/",
                MatchMode::Exact,
            )
            .unwrap()
        );
        assert!(!matches("", "", MatchMode::Exact).unwrap());

        // Never
        assert!(
            !matches(
                "https://example.com",
                "https://example.com",
                MatchMode::Never
            )
            .unwrap()
        );
    }

    #[test]
    fn mode_regex_matches_and_enforces_redos_bounds() {
        assert!(
            matches(
                r"^https://[a-z0-9-]+\.example\.com/login$",
                "https://us-east-1.example.com/login",
                MatchMode::RegularExpression,
            )
            .unwrap()
        );
        assert!(
            !matches(
                r"^https://[a-z0-9-]+\.example\.com/login$",
                "https://evil.org/login",
                MatchMode::RegularExpression,
            )
            .unwrap()
        );

        // Classic backtracking ReDoS pattern executes in linear time without hang.
        let evil_input = format!("{}!", "a".repeat(200));
        assert!(!matches(r"^(a+)+$", &evil_input, MatchMode::RegularExpression).unwrap());

        // Empty regex fails closed.
        assert_eq!(
            matches("", "https://example.com", MatchMode::RegularExpression),
            Err(UriError::EmptyPattern),
        );

        // Pattern length cap (1 KiB).
        let overlong = "a".repeat(MAX_REGEX_PATTERN_BYTES + 1);
        assert_eq!(
            compile_regex(&overlong).unwrap_err(),
            UriError::RegexTooLong {
                len: MAX_REGEX_PATTERN_BYTES + 1,
                max: MAX_REGEX_PATTERN_BYTES,
            },
        );

        // Compiled NFA size cap rejects huge quantifier expansions.
        assert!(matches!(
            compile_regex(r"a{100000}"),
            Err(UriError::RegexTooLarge { .. }),
        ));

        // Nesting limit rejects deeply nested groups.
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        assert!(matches!(
            compile_regex(&deep),
            Err(UriError::InvalidRegex(_))
        ));

        // Invalid syntax returns InvalidRegex.
        assert!(matches!(
            compile_regex("[unclosed"),
            Err(UriError::InvalidRegex(_))
        ));
    }

    #[test]
    fn extract_primary_domain_works_across_schemes() {
        assert_eq!(
            extract_primary_domain("https://login.bbc.co.uk:8443/signin").as_deref(),
            Some("bbc.co.uk"),
        );
        assert_eq!(
            extract_primary_domain("sub.alice.github.io/docs").as_deref(),
            Some("alice.github.io"),
        );
        assert_eq!(extract_primary_domain("androidapp://com.example.app"), None);
        assert_eq!(extract_primary_domain("https://127.0.0.1:8080"), None);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_never_mode_always_false(a in ".*", b in ".*") {
            prop_assert!(!matches(&a, &b, MatchMode::Never).unwrap());
        }

        #[test]
        fn prop_same_etld_subdomains_always_match_in_domain_mode(
            sub1 in "[a-z][a-z0-9]{0,10}",
            sub2 in "[a-z][a-z0-9]{0,10}",
            root in "[a-z][a-z0-9]{1,10}",
        ) {
            let u1 = format!("https://{sub1}.{root}.co.uk/login");
            let u2 = format!("https://{sub2}.{root}.co.uk:8443/settings");
            prop_assert!(matches(&u1, &u2, MatchMode::Domain).unwrap());
        }
    }
}
