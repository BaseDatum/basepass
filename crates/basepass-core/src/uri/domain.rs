// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Domain normalization, Public Suffix List (eTLD+1) extraction, and WebAuthn RP ID checks.

use std::net::IpAddr;

use url::{Host, Url};

/// Normalize a DNS domain name to lowercase ASCII punycode via WHATWG IDNA rules.
///
/// Strips at most one trailing dot (FQDN root label) and rejects IP addresses, empty
/// labels, percent-encoding, ports, schemes, or invalid domain characters.
pub(crate) fn normalize_domain_host(host: &str) -> Option<String> {
    if host.is_empty()
        || host.contains('%')
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }

    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return None;
    }

    // Reject bare IPv4/IPv6 literals (including unbracketed IPv6 like "::1").
    if trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }

    match Host::parse(trimmed).ok()? {
        Host::Domain(domain) => {
            if domain.is_empty()
                || domain.starts_with('.')
                || domain.ends_with('.')
                || domain.contains("..")
            {
                return None;
            }
            Some(domain)
        }
        Host::Ipv4(_) | Host::Ipv6(_) => None,
    }
}

/// Extract the registrable domain (eTLD+1) for `host` using the compiled Mozilla Public
/// Suffix List (`psl`).
///
/// The returned domain is normalized to lowercase ASCII punycode with no trailing dot.
/// Returns `None` for IP addresses, single-label hosts (such as `localhost`), bare
/// public suffixes (such as `co.uk` or `github.io`), and malformed hostnames.
#[must_use]
pub fn registrable_domain(host: &str) -> Option<String> {
    let canonical = normalize_domain_host(host)?;
    let domain = psl::domain(canonical.as_bytes())?;
    let domain_str = std::str::from_utf8(domain.trim().as_bytes()).ok()?;
    Some(domain_str.to_owned())
}

/// Return `true` if `host` is itself an explicit entry in the Mozilla Public Suffix List
/// (either ICANN or Private, e.g., `com`, `co.uk`, `github.io`).
#[must_use]
pub fn is_public_suffix(host: &str) -> bool {
    let Some(canonical) = normalize_domain_host(host) else {
        return false;
    };
    psl::suffix(canonical.as_bytes())
        .is_some_and(|suffix| suffix.is_known() && suffix.trim().as_bytes() == canonical.as_bytes())
}

/// Return `true` if `rp_id` is syntactically a valid WebAuthn Relying Party ID domain
/// (non-empty DNS domain, not an IP literal, not a public suffix, or `"localhost"`).
#[must_use]
pub fn is_valid_rp_id_syntax(rp_id: &str) -> bool {
    if rp_id.is_empty() || rp_id.starts_with('.') || rp_id.ends_with('.') {
        return false;
    }
    let Some(normalized_rp) = normalize_domain_host(rp_id) else {
        return false;
    };
    normalized_rp == "localhost" || registrable_domain(&normalized_rp).is_some()
}

/// Validate a WebAuthn Relying Party ID (`rp_id`) against a caller `origin`.
///
/// Enforces WebAuthn Level 2/3 RP ID rules:
/// - `origin` must have a DNS domain host (IP literals and hostless origins are rejected).
/// - `origin` scheme must be `https`, except `http` is permitted strictly for `localhost`.
/// - `rp_id` must be a valid domain name (never an IP address, scheme, port, or public suffix).
/// - `rp_id` must either equal the origin's normalized host or be a label-aligned registrable
///   suffix of it (e.g., `example.com` is valid for `https://login.example.com`, while
///   `co.uk` and `github.io` are always rejected).
#[must_use]
pub fn is_valid_rp_id(rp_id: &str, origin: &Url) -> bool {
    if rp_id.is_empty() || rp_id.starts_with('.') || rp_id.ends_with('.') {
        return false;
    }

    let Some(normalized_rp) = normalize_domain_host(rp_id) else {
        return false;
    };

    let Some(Host::Domain(origin_raw)) = origin.host() else {
        return false;
    };
    if origin_raw.is_empty()
        || origin_raw.starts_with('.')
        || origin_raw.ends_with('.')
        || origin_raw.contains("..")
    {
        return false;
    }

    let scheme_ok = match origin.scheme() {
        "https" => true,
        "http" => origin_raw == "localhost",
        _ => false,
    };
    if !scheme_ok {
        return false;
    }

    if normalized_rp == "localhost" {
        return origin_raw == "localhost";
    }

    // Never allow a public suffix or single-label TLD as an RP ID.
    if registrable_domain(&normalized_rp).is_none() {
        return false;
    }

    if origin_raw == normalized_rp {
        return true;
    }

    origin_raw
        .strip_suffix(normalized_rp.as_str())
        .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{is_public_suffix, is_valid_rp_id, registrable_domain};

    #[test]
    fn registrable_domain_standard_and_multi_label_etlds() {
        assert_eq!(
            registrable_domain("example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("login.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("A.B.EXAMPLE.COM.").as_deref(),
            Some("example.com")
        );

        // Multi-label ICANN eTLD
        assert_eq!(
            registrable_domain("www.bbc.co.uk").as_deref(),
            Some("bbc.co.uk")
        );
        assert_eq!(
            registrable_domain("bbc.co.uk").as_deref(),
            Some("bbc.co.uk")
        );
        assert_eq!(registrable_domain("co.uk"), None);

        // Multi-label Private eTLD
        assert_eq!(
            registrable_domain("alice.github.io").as_deref(),
            Some("alice.github.io")
        );
        assert_eq!(
            registrable_domain("sub.alice.github.io").as_deref(),
            Some("alice.github.io")
        );
        assert_eq!(registrable_domain("github.io"), None);
    }

    #[test]
    fn registrable_domain_handles_idn_and_punycode() {
        assert_eq!(
            registrable_domain("sub.münchen.de").as_deref(),
            Some("xn--mnchen-3ya.de"),
        );
        assert_eq!(
            registrable_domain("sub.xn--mnchen-3ya.de").as_deref(),
            Some("xn--mnchen-3ya.de"),
        );
        // IDN TLD (.рф == .xn--p1ai)
        assert_eq!(
            registrable_domain("sub.пример.рф").as_deref(),
            Some("xn--e1afmkfd.xn--p1ai"),
        );
        assert_eq!(
            registrable_domain("xn--e1afmkfd.xn--p1ai").as_deref(),
            Some("xn--e1afmkfd.xn--p1ai"),
        );
        assert_eq!(registrable_domain("рф"), None);
        assert_eq!(registrable_domain("xn--p1ai"), None);
    }

    #[test]
    fn registrable_domain_rejects_ips_localhost_and_malformed_hosts() {
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(registrable_domain("com"), None);
        assert_eq!(registrable_domain("127.0.0.1"), None);
        assert_eq!(registrable_domain("192.168.1.1"), None);
        assert_eq!(registrable_domain("[::1]"), None);
        assert_eq!(registrable_domain("::1"), None);
        assert_eq!(registrable_domain(""), None);
        assert_eq!(registrable_domain("."), None);
        assert_eq!(registrable_domain(".example.com"), None);
        assert_eq!(registrable_domain("example.com.."), None);
        assert_eq!(registrable_domain("a..example.com"), None);
        assert_eq!(registrable_domain("example.com:443"), None);
        assert_eq!(registrable_domain("https://example.com"), None);
    }

    #[test]
    fn public_suffix_detection() {
        assert!(is_public_suffix("com"));
        assert!(is_public_suffix("co.uk"));
        assert!(is_public_suffix("github.io"));
        assert!(is_public_suffix("CO.UK."));
        assert!(!is_public_suffix("bbc.co.uk"));
        assert!(!is_public_suffix("alice.github.io"));
        assert!(!is_public_suffix("localhost"));
        assert!(!is_public_suffix("127.0.0.1"));
    }

    #[test]
    fn valid_rp_id_accepts_exact_and_registrable_suffixes() {
        let origin = Url::parse("https://login.app.example.com:8443/signin").unwrap();
        assert!(is_valid_rp_id("login.app.example.com", &origin));
        assert!(is_valid_rp_id("app.example.com", &origin));
        assert!(is_valid_rp_id("example.com", &origin));
        assert!(is_valid_rp_id("EXAMPLE.COM", &origin));

        // Multi-label eTLD
        let uk = Url::parse("https://id.bbc.co.uk/auth").unwrap();
        assert!(is_valid_rp_id("bbc.co.uk", &uk));
        assert!(is_valid_rp_id("id.bbc.co.uk", &uk));
        assert!(!is_valid_rp_id("co.uk", &uk));

        let gh = Url::parse("https://sub.alice.github.io/").unwrap();
        assert!(is_valid_rp_id("alice.github.io", &gh));
        assert!(!is_valid_rp_id("github.io", &gh));
        assert!(!is_valid_rp_id("bob.github.io", &gh));

        // IDN / punycode
        let idn = Url::parse("https://auth.münchen.de/").unwrap();
        assert!(is_valid_rp_id("münchen.de", &idn));
        assert!(is_valid_rp_id("xn--mnchen-3ya.de", &idn));
        assert!(!is_valid_rp_id("de", &idn));
    }

    #[test]
    fn valid_rp_id_enforces_scheme_localhost_and_boundary_rules() {
        // http allowed ONLY for localhost
        let http_local = Url::parse("http://localhost:3000/login").unwrap();
        assert!(is_valid_rp_id("localhost", &http_local));

        let https_local = Url::parse("https://localhost/login").unwrap();
        assert!(is_valid_rp_id("localhost", &https_local));

        let http_remote = Url::parse("http://example.com/login").unwrap();
        assert!(!is_valid_rp_id("example.com", &http_remote));

        let ftp_origin = Url::parse("ftp://example.com/").unwrap();
        assert!(!is_valid_rp_id("example.com", &ftp_origin));

        // Label boundary protection
        let evil = Url::parse("https://evil-example.com/").unwrap();
        assert!(!is_valid_rp_id("example.com", &evil));

        // RP ID cannot be more specific than origin
        let root = Url::parse("https://example.com/").unwrap();
        assert!(!is_valid_rp_id("sub.example.com", &root));

        // IP origins and IP RP IDs are always rejected
        let ipv4 = Url::parse("https://127.0.0.1/").unwrap();
        assert!(!is_valid_rp_id("127.0.0.1", &ipv4));

        let ipv6 = Url::parse("https://[::1]/").unwrap();
        assert!(!is_valid_rp_id("::1", &ipv6));
        assert!(!is_valid_rp_id("[::1]", &ipv6));

        // Trailing dot or port in rp_id rejected
        let https_ex = Url::parse("https://example.com/").unwrap();
        assert!(!is_valid_rp_id("example.com.", &https_ex));
        assert!(!is_valid_rp_id("example.com:443", &https_ex));
        assert!(!is_valid_rp_id("", &https_ex));
        assert!(!is_valid_rp_id("com", &https_ex));
    }
}
