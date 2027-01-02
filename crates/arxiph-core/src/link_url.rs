// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fail-closed URL, scheme, hostname, and IP validation for untrusted and contact-delivered links.
//!
//! Enforces strict SSRF defenses across native (`arxiph-store`) and browser (`arxiph-wasm`)
//! surfaces:
//! - Only `https://` (HTTP/store/outer link) and `wss://` (relay WebSocket) schemes are allowed.
//! - Userinfo (`user:pass@host`), control characters, zero ports, and single-label/local/internal
//!   hostnames are rejected.
//! - Literal IPs and post-DNS resolved IPs must be globally routable unicast addresses (rejecting
//!   loopback, RFC 1918 private, RFC 6598 CGNAT, link-local / cloud metadata `169.254.0.0/16`,
//!   unspecified `0.0.0.0/8`, multicast, reserved, IPv6 ULA / AWS IPv6 IMDS `fd00:ec2::254`,
//!   link-local `fe80::/10`, NAT64, 6to4, Teredo, and IPv4-mapped private/loopback addresses).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// Reason an untrusted or contact-delivered URL was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkUrlError {
    /// Empty, control-character-bearing, or unparseable URL.
    Malformed(&'static str),
    /// Scheme is not the required secure scheme (`https` or `wss`).
    DisallowedScheme(&'static str),
    /// URL embeds credentials (`user:pass@host`).
    CredentialsForbidden,
    /// Host is missing, single-label, local/internal, or malformed.
    ForbiddenHost(&'static str),
    /// Literal IP or post-DNS resolved IP is non-public (loopback, private, link-local, metadata, etc.).
    ForbiddenIp,
    /// DNS resolution produced no addresses.
    NoResolvedAddresses,
}

impl LinkUrlError {
    /// Secret-free user-facing message explaining why the URL was blocked.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        match self {
            Self::Malformed(reason) => reason,
            Self::DisallowedScheme(reason) => reason,
            Self::CredentialsForbidden => "Link URLs must not contain embedded credentials.",
            Self::ForbiddenHost(reason) => reason,
            Self::ForbiddenIp => {
                "Link target resolves to a private, loopback, link-local, or metadata address."
            }
            Self::NoResolvedAddresses => "Link host did not resolve to any valid public address.",
        }
    }
}

impl fmt::Display for LinkUrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for LinkUrlError {}

/// Validated `https://` or `wss://` endpoint extracted from an untrusted URL.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedEndpoint {
    /// Canonical lowercase scheme (`"https"` or `"wss"`).
    pub scheme: &'static str,
    /// Normalized host string without brackets for IPv6 literals.
    pub host: String,
    /// Effective TCP port (`443` by default, always non-zero).
    pub port: u16,
    /// Literal IP address if the URL used an IP literal instead of a domain name.
    pub literal_ip: Option<IpAddr>,
}

impl fmt::Debug for ValidatedEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedEndpoint")
            .field("scheme", &self.scheme)
            .field("host", &"[REDACTED]")
            .field("port", &self.port)
            .field("is_literal_ip", &self.literal_ip.is_some())
            .finish()
    }
}

/// Returns `true` iff `ip` is a globally routable public unicast IPv4 address.
#[must_use]
pub const fn is_globally_routable_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    if a == 0 {
        // 0.0.0.0/8 ("this network" / unspecified)
        return false;
    }
    if a == 10 {
        // 10.0.0.0/8 (RFC 1918 private)
        return false;
    }
    if a == 100 && (b & 0xc0) == 64 {
        // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale / Alibaba Cloud metadata 100.100.100.200)
        return false;
    }
    if a == 127 {
        // 127.0.0.0/8 (loopback)
        return false;
    }
    if a == 169 && b == 254 {
        // 169.254.0.0/16 (link-local & cloud IMDS 169.254.169.254 / 169.254.170.2)
        return false;
    }
    if a == 172 && (b & 0xf0) == 16 {
        // 172.16.0.0/12 (RFC 1918 private)
        return false;
    }
    if a == 192 && b == 0 && c == 0 {
        // 192.0.0.0/24 (IETF Protocol Assignments)
        return false;
    }
    if a == 192 && b == 0 && c == 2 {
        // 192.0.2.0/24 (TEST-NET-1 documentation)
        return false;
    }
    if a == 192 && b == 88 && c == 99 {
        // 192.88.99.0/24 (6to4 relay anycast)
        return false;
    }
    if a == 192 && b == 168 {
        // 192.168.0.0/16 (RFC 1918 private)
        return false;
    }
    if a == 198 && (b & 0xfe) == 18 {
        // 198.18.0.0/15 (RFC 2544 benchmarking)
        return false;
    }
    if a == 198 && b == 51 && c == 100 {
        // 198.51.100.0/24 (TEST-NET-2 documentation)
        return false;
    }
    if a == 203 && b == 0 && c == 113 {
        // 203.0.113.0/24 (TEST-NET-3 documentation)
        return false;
    }
    if a >= 224 {
        // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
        return false;
    }
    true
}

/// Returns `true` iff `v6` is a globally routable public unicast IPv6 address (or an IPv4-mapped
/// IPv6 address wrapping a globally routable IPv4 address).
#[must_use]
pub const fn is_globally_routable_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_globally_routable_ipv4(v4);
    }
    let s = v6.segments();
    // Allowlist: only Global Unicast 2000::/3 is eligible.
    // This automatically rejects ::, ::1, ::/96 (IPv4-compatible), ::ffff:0:0:0/96,
    // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64), 100::/64 (discard), fc00::/7 (ULA & AWS IPv6 IMDS
    // fd00:ec2::254), fe80::/10 (link-local), fec0::/10 (site-local), ff00::/8 (multicast), and
    // all unassigned prefixes.
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    if s[0] == 0x2001 && s[1] == 0x0000 {
        // 2001:0000::/32 (Teredo tunneling)
        return false;
    }
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        // 2001:0002::/48 (Benchmarking)
        return false;
    }
    if s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010 {
        // 2001:0010::/28 (ORCHID)
        return false;
    }
    if s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020 {
        // 2001:0020::/28 (ORCHIDv2)
        return false;
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        // 2001:db8::/32 (Documentation)
        return false;
    }
    if s[0] == 0x2002 {
        // 2002::/16 (6to4 tunneling — embeds arbitrary IPv4 addresses)
        return false;
    }
    true
}

/// Returns `true` iff `ip` is a globally routable public unicast IP address.
#[must_use]
pub const fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_ipv4(v4),
        IpAddr::V6(v6) => is_globally_routable_ipv6(v6),
    }
}

/// Returns `true` if `ip` must never appear even in an un-dialed `Lan` hint carried by an
/// untrusted link (loopback, link-local / cloud IMDS `169.254.0.0/16` / `fe80::/10`, AWS IPv6
/// IMDS `fd00:ec2::254`, unspecified `0.0.0.0/8` / `::`, or multicast/broadcast).
#[must_use]
pub const fn is_forbidden_lan_hint_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _c, _d] = v4.octets();
            a == 0 || a == 127 || (a == 169 && b == 254) || a >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_lan_hint_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                // fe80::/10 link-local
                || (s[0] & 0xffc0) == 0xfe80
                // AWS IPv6 IMDS fd00:ec2::254
                || (s[0] == 0xfd00 && s[1] == 0x0ec2)
        }
    }
}

/// Returns `true` if `host` is a forbidden hostname (empty, local, internal, single-label,
/// control-char-bearing, or a non-public IP literal).
#[must_use]
pub fn is_forbidden_hostname(host: &str) -> bool {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return true;
    }

    let stripped_brackets = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = stripped_brackets.parse::<IpAddr>() {
        return !is_globally_routable_ip(ip);
    }

    let lower = host.to_ascii_lowercase();
    let trimmed = lower.strip_suffix('.').unwrap_or(&lower);
    if trimmed.is_empty() || trimmed.ends_with('.') {
        return true;
    }

    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed == "local"
        || trimmed.ends_with(".local")
        || trimmed == "internal"
        || trimmed.ends_with(".internal")
        || trimmed == "localdomain"
        || trimmed.ends_with(".localdomain")
        || trimmed == "home.arpa"
        || trimmed.ends_with(".home.arpa")
    {
        return true;
    }

    // Require at least two non-empty labels so bare intranet/container names (`metadata`,
    // `instance-data`, `redis`, `postgres`) fail closed before DNS.
    if !trimmed.contains('.') || trimmed.split('.').any(str::is_empty) {
        return true;
    }

    false
}

/// Validate that a set of DNS-resolved IP addresses is non-empty and that EVERY address is
/// globally routable. Fails closed if any address is private, loopback, link-local, metadata,
/// multicast, or unspecified.
pub fn validate_resolved_ips(ips: &[IpAddr]) -> Result<(), LinkUrlError> {
    if ips.is_empty() {
        return Err(LinkUrlError::NoResolvedAddresses);
    }
    if ips.iter().all(|ip| is_globally_routable_ip(*ip)) {
        Ok(())
    } else {
        Err(LinkUrlError::ForbiddenIp)
    }
}

/// Validate an untrusted `https://` URL (outer link URL or store base URL).
pub fn validate_https_url(raw: &str) -> Result<ValidatedEndpoint, LinkUrlError> {
    validate_endpoint_url(
        raw,
        "https",
        "Only https:// URLs are allowed for untrusted links.",
    )
}

/// Validate an untrusted `wss://` URL (relay WebSocket hint URL).
pub fn validate_wss_url(raw: &str) -> Result<ValidatedEndpoint, LinkUrlError> {
    validate_endpoint_url(
        raw,
        "wss",
        "Only wss:// URLs are allowed for untrusted relay links.",
    )
}

fn validate_endpoint_url(
    raw: &str,
    expected_scheme: &'static str,
    scheme_err: &'static str,
) -> Result<ValidatedEndpoint, LinkUrlError> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(LinkUrlError::Malformed(
            "Link URL contains control characters.",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LinkUrlError::Malformed("Link URL must not be empty."));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| LinkUrlError::Malformed("Link URL could not be parsed."))?;

    if parsed.scheme() != expected_scheme {
        return Err(LinkUrlError::DisallowedScheme(scheme_err));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LinkUrlError::CredentialsForbidden);
    }

    let Some(port) = parsed.port_or_known_default() else {
        return Err(LinkUrlError::Malformed("Link URL is missing a valid port."));
    };
    if port == 0 {
        return Err(LinkUrlError::Malformed("Link URL port must be non-zero."));
    }

    match parsed.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if !is_globally_routable_ip(ip) {
                return Err(LinkUrlError::ForbiddenIp);
            }
            Ok(ValidatedEndpoint {
                scheme: expected_scheme,
                host: v4.to_string(),
                port,
                literal_ip: Some(ip),
            })
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if !is_globally_routable_ip(ip) {
                return Err(LinkUrlError::ForbiddenIp);
            }
            Ok(ValidatedEndpoint {
                scheme: expected_scheme,
                host: v6.to_string(),
                port,
                literal_ip: Some(ip),
            })
        }
        Some(Host::Domain(domain)) => {
            if is_forbidden_hostname(domain) {
                return Err(LinkUrlError::ForbiddenHost(
                    "Link host is local, internal, or invalid.",
                ));
            }
            Ok(ValidatedEndpoint {
                scheme: expected_scheme,
                host: domain.to_ascii_lowercase(),
                port,
                literal_ip: None,
            })
        }
        None => Err(LinkUrlError::ForbiddenHost("Link URL is missing a host.")),
    }
}
