// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! SSRF protection and post-DNS IP validation for outbound proxy TCP connections.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::TcpStream;

use crate::policy::HostPattern;

/// Error returned when establishing an upstream TCP connection.
#[derive(Debug, Clone)]
pub enum UpstreamConnectError {
    /// Destination resolved to a loopback, private, link-local, or otherwise non-global address.
    SsrfBlocked(String),
    /// DNS resolution or TCP connect failed.
    ConnectFailed(String),
}

/// Returns `true` when `ip` is a loopback, private (RFC 1918 / ULA), link-local (IMDS),
/// CGNAT, unspecified, multicast, documentation, benchmark, or reserved address that must never
/// be reached via the outbound proxy.
#[must_use]
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // 0.0.0.0/8 ("this network")
        || octets[0] == 0
        // 100.64.0.0/10 (CGNAT / Shared Address Space, RFC 6598)
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // 198.18.0.0/15 (benchmarking)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        // 240.0.0.0/4 (reserved / future use)
        || octets[0] >= 240
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let segs = v6.segments();
    // Deprecated IPv4-compatible IPv6 (`::a.b.c.d`)
    if segs[0..6] == [0; 6] && (segs[6] != 0 || segs[7] > 1) {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }
    // NAT64 well-known prefix (`64:ff9b::/96`)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0; 4] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique local addresses (`fc00::/7`)
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local unicast (`fe80::/10`)
        || (segs[0] & 0xffc0) == 0xfe80
        // Deprecated site-local (`fec0::/10`)
        || (segs[0] & 0xffc0) == 0xfec0
        // Documentation (`2001:db8::/32`)
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        // 6to4 (`2002::/16`) and Teredo (`2001:0000::/32`) can encapsulate private IPv4
        || segs[0] == 0x2002
        || (segs[0] == 0x2001 && segs[1] == 0x0000)
}

/// Resolve `host:port`, enforce SSRF IP blocking on every resolved address, and connect directly
/// to a validated `SocketAddr` (avoiding DNS-rebinding TOCTOU).
///
/// Explicit test-only `overrides` bypass the SSRF block so hermetic loopback tests can route
/// logical hostnames to in-process test servers.
pub async fn connect_upstream_tcp(
    host: &str,
    port: u16,
    overrides: &HashMap<String, SocketAddr>,
) -> Result<TcpStream, UpstreamConnectError> {
    if port == 0 || host.trim().is_empty() {
        return Err(UpstreamConnectError::SsrfBlocked(
            "refusing empty host or port 0".to_owned(),
        ));
    }

    let norm = HostPattern::normalize_host(host);
    let host_port_key = format!("{norm}:{port}");
    if let Some(&addr) = overrides
        .get(&host_port_key)
        .or_else(|| overrides.get(&norm))
    {
        return TcpStream::connect(addr).await.map_err(|e| {
            UpstreamConnectError::ConnectFailed(format!(
                "failed to connect to upstream override {addr}: {e}"
            ))
        });
    }

    // Reject literal IPs immediately before touching DNS.
    if let Ok(ip) = norm.parse::<IpAddr>()
        && is_blocked_ssrf_ip(ip)
    {
        return Err(UpstreamConnectError::SsrfBlocked(format!(
            "Blocked: destination '{host}:{port}' resolves to non-global address {ip}."
        )));
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((norm.as_str(), port))
        .await
        .map_err(|e| {
            UpstreamConnectError::ConnectFailed(format!(
                "DNS resolution failed for '{host}:{port}': {e}"
            ))
        })?
        .collect();

    if resolved.is_empty() {
        return Err(UpstreamConnectError::ConnectFailed(format!(
            "DNS returned no addresses for '{host}:{port}'"
        )));
    }

    for addr in &resolved {
        if is_blocked_ssrf_ip(addr.ip()) {
            return Err(UpstreamConnectError::SsrfBlocked(format!(
                "Blocked: destination '{host}:{port}' resolved to non-global address {}.",
                addr.ip()
            )));
        }
    }

    let mut last_err = None;
    for addr in resolved {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }

    let err_msg = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no reachable address".to_owned());
    Err(UpstreamConnectError::ConnectFailed(format!(
        "failed to connect to upstream '{host}:{port}': {err_msg}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_ip_classifier_blocks_loopback_imds_private_and_mapped_v6() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
            "64:ff9b::127.0.0.1",
        ];
        for ip in blocked {
            let parsed: IpAddr = ip.parse().expect("valid ip");
            assert!(is_blocked_ssrf_ip(parsed), "must block {ip}");
        }

        let allowed = ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"];
        for ip in allowed {
            let parsed: IpAddr = ip.parse().expect("valid ip");
            assert!(!is_blocked_ssrf_ip(parsed), "must allow {ip}");
        }
    }
}
