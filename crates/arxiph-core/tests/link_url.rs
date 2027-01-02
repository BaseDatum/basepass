// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arxiph_core::link_url::{
    LinkUrlError, is_forbidden_lan_hint_ip, validate_https_url, validate_resolved_ips,
    validate_wss_url,
};

#[test]
fn rejects_plaintext_and_non_https_wss_schemes() {
    for bad in [
        "http://link.arxiph.com/s/#1abc",
        "http://127.0.0.1:8080/l/v1",
        "ws://relay.privatebase.io/v1",
        "wss://link.arxiph.com/s/#1abc",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,hi",
        "ftp://example.com/a",
        "",
        "   ",
    ] {
        assert!(
            validate_https_url(bad).is_err(),
            "expected validate_https_url to reject {bad:?}"
        );
    }

    for bad_ws in [
        "ws://relay.privatebase.io/v1",
        "http://relay.privatebase.io/v1",
        "https://relay.privatebase.io/v1",
        "file:///tmp/sock",
        "",
    ] {
        assert!(
            validate_wss_url(bad_ws).is_err(),
            "expected validate_wss_url to reject {bad_ws:?}"
        );
    }
}

#[test]
fn rejects_loopback_private_link_local_metadata_and_obfuscated_ips() {
    let forbidden_urls = [
        "https://127.0.0.1/l/v1",
        "https://127.0.0.1:8443/l/v1",
        "https://127.1/l/v1",
        "https://2130706433/l/v1",
        "https://0x7f000001/l/v1",
        "https://0.0.0.0/l/v1",
        "https://0.1.2.3/l/v1",
        "https://10.0.0.1/l/v1",
        "https://172.16.0.1/l/v1",
        "https://172.31.255.254/l/v1",
        "https://192.168.1.1/l/v1",
        "https://100.64.0.1/l/v1",
        "https://100.100.100.200/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://224.0.0.1/l/v1",
        "https://255.255.255.255/l/v1",
        "https://[::1]/l/v1",
        "https://[::]/l/v1",
        "https://[fc00::1]/l/v1",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[fe80::1]/l/v1",
        "https://[ff02::1]/l/v1",
        "https://[::ffff:127.0.0.1]/l/v1",
        "https://[::ffff:169.254.169.254]/l/v1",
        "https://[::ffff:10.0.0.1]/l/v1",
        "https://[64:ff9b::169.254.169.254]/l/v1",
        "https://[2002:a9fe:a9fe::1]/l/v1",
        "https://[2001:db8::1]/l/v1",
        "https://localhost/l/v1",
        "https://sub.localhost/l/v1",
        "https://printer.local/l/v1",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://router.home.arpa/l/v1",
        "https://metadata/l/v1",
        "https://redis/l/v1",
        "https://user:pass@link.arxiph.com/s/#1abc",
        "https://link.arxiph.com:0/s/#1abc",
        "https://link.arxiph.com/s/\r\nX-Inject: 1",
    ];

    for bad in forbidden_urls {
        assert!(
            validate_https_url(bad).is_err(),
            "expected validate_https_url to reject {bad:?}"
        );
    }
}

#[test]
fn accepts_public_https_and_wss_endpoints_and_checks_resolved_ips() {
    let ep = validate_https_url("https://link.arxiph.com/s/#1abc").expect("valid https url");
    assert_eq!(ep.scheme, "https");
    assert_eq!(ep.host, "link.arxiph.com");
    assert_eq!(ep.port, 443);
    assert_eq!(ep.literal_ip, None);

    let ws = validate_wss_url("wss://relay.privatebase.io:8443/v1").expect("valid wss url");
    assert_eq!(ws.scheme, "wss");
    assert_eq!(ws.host, "relay.privatebase.io");
    assert_eq!(ws.port, 8443);

    let pub_v4 = validate_https_url("https://93.184.216.34/l/v1").expect("public IPv4");
    assert_eq!(
        pub_v4.literal_ip,
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );

    let pub_v6 =
        validate_https_url("https://[2606:2800:220:1:248:1893:25c8:1946]/l/v1").expect("pub v6");
    assert!(pub_v6.literal_ip.is_some());

    // Post-DNS validation must reject empty sets and mixed public + private results.
    assert_eq!(
        validate_resolved_ips(&[]),
        Err(LinkUrlError::NoResolvedAddresses)
    );
    assert!(validate_resolved_ips(&[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]).is_ok());
    assert_eq!(
        validate_resolved_ips(&[
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ]),
        Err(LinkUrlError::ForbiddenIp)
    );
    assert_eq!(
        validate_resolved_ips(&[IpAddr::V6(Ipv6Addr::LOCALHOST)]),
        Err(LinkUrlError::ForbiddenIp)
    );
}

#[test]
fn lan_hint_ip_filter_flags_loopback_metadata_and_unspecified() {
    assert!(is_forbidden_lan_hint_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(is_forbidden_lan_hint_ip(IpAddr::V4(Ipv4Addr::new(
        169, 254, 169, 254
    ))));
    assert!(is_forbidden_lan_hint_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(is_forbidden_lan_hint_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(is_forbidden_lan_hint_ip(IpAddr::V6(
        "fe80::1".parse().unwrap()
    )));
    assert!(is_forbidden_lan_hint_ip(IpAddr::V6(
        "fd00:ec2::254".parse().unwrap()
    )));
    assert!(is_forbidden_lan_hint_ip(IpAddr::V6(
        "::ffff:127.0.0.1".parse().unwrap()
    )));
    // Sender RFC 1918 LAN hints are ignored by SafeLinkFetch rather than poison-failing a
    // legitimate multi-hint link that also carries a valid public wss:// relay hint.
    assert!(!is_forbidden_lan_hint_ip(IpAddr::V4(Ipv4Addr::new(
        192, 168, 1, 20
    ))));
}
