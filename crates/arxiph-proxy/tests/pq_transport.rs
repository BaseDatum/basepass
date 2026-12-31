// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Real loopback TLS 1.3 transport tests verifying `arxiph-proxy` upstream & loopback policies:
//! - `SecurityLevel::Standard` (upstream): offers PQ/hybrid ML-KEM groups first, allows classical
//!   TLS 1.3 (`X25519`/`P-256`/`P-384`) fallback so third-party APIs without ML-KEM keep working,
//!   records the negotiated group per connection, and surfaces classical fallback as a warning in
//!   the proxy audit log (`ProxyAuditAction::ClassicalTlsFallback`) and
//!   `PolicyEngine::classical_tls_observations()`.
//! - Per-endpoint `require_pq` (under Standard): refuses classical-only upstream servers with a
//!   clear error naming the host and how to allow fallback.
//! - `SecurityLevel::Cnsa2` (upstream): strictly enforces `SECP384R1MLKEM1024` / `MLKEM1024` +
//!   `TLS_AES_256_GCM_SHA384` and refuses classical-only and ML-KEM-768-only upstream servers with
//!   a clear error naming the host and how to allow fallback.
//! - Local loopback CA/server side (`LocalCa`, `pq_server_config`): remains PQ-only and refuses
//!   classical-only clients, using ECDSA P-384 certificates (never P-256, never touching OS trust).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use arxiph_crypto::SecurityLevel;
use arxiph_crypto::secret::secret_string;
use arxiph_proxy::ca::LocalCa;
use arxiph_proxy::http_proxy::{OutboundProxyConfig, OutboundProxyHandle};
use arxiph_proxy::policy::{
    ApprovalDecision, ApprovalMode, HostPattern, InjectionMode, MemorySecretResolver, PolicyEngine,
    ProxyAuditAction, ProxyAuditLog, SeatGrant, SecretRule, StaticApprovalHandler,
};
use arxiph_proxy::tls::{
    UpstreamTlsPolicy, is_cnsa2_kx_group, is_pq_kx_group, pq_client_config, pq_crypto_provider,
    pq_server_config, upstream_client_config, upstream_crypto_provider,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use privatebase::sync_engine::InMemoryKeystore;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384, SanType};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::{NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn mint_p384_cert_for_hosts(hosts: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("P-384 keypair");
    let mut params =
        CertificateParams::new(hosts.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>())
            .expect("cert params");
    params.subject_alt_names = hosts
        .iter()
        .map(|h| SanType::DnsName((*h).to_owned().try_into().unwrap()))
        .chain(std::iter::once(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))))
        .collect();
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let key_pem = key_pair.serialize_pem();
    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse leaf key");
    (cert.der().clone(), key_der)
}

async fn spawn_one_shot_tls_server(server_cfg: Arc<ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(stream).await
        {
            let _ = tls.write_all(b"pq-ok").await;
            let _ = tls.shutdown().await;
        }
    });
    addr
}

async fn spawn_http_tls_upstream(server_cfg: Arc<ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    addr
}

async fn send_via_proxy(
    proxy_addr: SocketAddr,
    token: &str,
    host: &str,
    client_tls: Arc<rustls::ClientConfig>,
) -> String {
    let mut tcp = TcpStream::connect(proxy_addr).await.expect("connect proxy");
    let auth = STANDARD.encode(format!("seat:{token}"));
    let connect_req = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    let mut resp_head = vec![0u8; 512];
    let n = tcp.read(&mut resp_head).await.unwrap();
    let head = String::from_utf8_lossy(&resp_head[..n]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "CONNECT failed: {head}");

    let mut tls = TlsConnector::from(client_tls)
        .connect(ServerName::try_from(host.to_owned()).unwrap(), tcp)
        .await
        .expect("MITM TLS connect");
    let inner = format!("GET /v1/ping HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(inner.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn standard_upstream_allows_classical_fallback_with_warning_while_cnsa2_and_require_pq_refuse()
 {
    let host = "api.legacy.example";
    let (cert_der, key_der) = mint_p384_cert_for_hosts(&["localhost", host]);
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root");

    // Verify Standard upstream provider offers PQ/hybrid FIRST, then classical fallback.
    let std_provider = upstream_crypto_provider(UpstreamTlsPolicy::StandardPreferPq);
    assert!(is_pq_kx_group(std_provider.kx_groups[0].name()));
    assert!(
        std_provider
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519)
    );

    // 1. Classical-only TLS 1.3 upstream server (X25519 / P-256 / P-384 only).
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    let classical_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .unwrap(),
    );
    let classical_upstream_addr = spawn_http_tls_upstream(Arc::clone(&classical_server_cfg)).await;

    // 1a. End-to-end OutboundProxy in Standard mode CONNECTS to classical server and FLAGS it!
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore = InMemoryKeystore::new();
    let ca = Arc::new(LocalCa::load_or_create(&keystore, "vault-std-proxy", dir.path()).unwrap());
    let audit = Arc::new(ProxyAuditLog::default());
    let policy = Arc::new(PolicyEngine::new(
        Arc::new(StaticApprovalHandler::new(ApprovalDecision::ApproveOnce)),
        Arc::clone(&audit),
    ));
    policy.add_rule(SecretRule {
        id: "r-legacy".to_owned(),
        name: "Legacy API Key".to_owned(),
        secret_ref: "cx://Work/Legacy/key".to_owned(),
        hosts: vec![HostPattern(host.to_owned())],
        path_prefix: None,
        injection: InjectionMode::Header {
            name: "Authorization".to_owned(),
            template: "Bearer {v}".to_owned(),
        },
    });
    policy.add_grant(SeatGrant {
        seat_id: "seat-1".to_owned(),
        seat_label: "Claude Code".to_owned(),
        proxy_token: secret_string("tok-std".to_owned()),
        rule_ids: vec!["r-legacy".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: None,
    });
    let resolver = Arc::new(MemorySecretResolver::new());
    resolver.insert("cx://Work/Legacy/key", "sk-test-12345");

    let mut overrides = HashMap::new();
    overrides.insert(host.to_owned(), classical_upstream_addr);
    let std_proxy = OutboundProxyHandle::start(
        OutboundProxyConfig {
            security_level: SecurityLevel::Standard,
            upstream_addr_overrides: overrides.clone(),
            extra_root_certs_der: vec![cert_der.clone()],
            ..OutboundProxyConfig::loopback_ephemeral()
        },
        Arc::clone(&ca),
        Arc::clone(&policy),
        Arc::clone(&resolver) as Arc<dyn arxiph_proxy::policy::SecretResolver>,
    )
    .await
    .expect("start standard proxy");

    let resp = send_via_proxy(
        std_proxy.bound_addr(),
        "tok-std",
        host,
        ca.test_client_config().unwrap(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "Standard proxy MUST allow classical-only upstream API: {resp}"
    );
    let obs = policy.classical_tls_observations();
    assert_eq!(obs.len(), 1, "classical upstream host must be tracked");
    assert_eq!(obs[0].host, host);
    assert!(
        matches!(
            obs[0].negotiated_group.as_str(),
            "X25519" | "secp256r1" | "secp384r1"
        ),
        "expected classical TLS 1.3 group, got {}",
        obs[0].negotiated_group
    );
    assert!(
        audit.list().iter().any(|e| {
            e.action == ProxyAuditAction::ClassicalTlsFallback
                && e.destination_host == host
                && e.detail.contains(&obs[0].negotiated_group)
        }),
        "proxy audit log must flag classical TLS fallback with group name"
    );
    std_proxy.stop();

    // 1b. Standard mode with per-endpoint `require_pq` enabled REFUSES classical server cleanly!
    let strict_audit = Arc::new(ProxyAuditLog::default());
    let strict_policy = Arc::new(PolicyEngine::new(
        Arc::new(StaticApprovalHandler::new(ApprovalDecision::ApproveOnce)),
        Arc::clone(&strict_audit),
    ));
    strict_policy.add_rule(SecretRule {
        id: "r-legacy".to_owned(),
        name: "Legacy API Key".to_owned(),
        secret_ref: "cx://Work/Legacy/key".to_owned(),
        hosts: vec![HostPattern(host.to_owned())],
        path_prefix: None,
        injection: InjectionMode::Header {
            name: "Authorization".to_owned(),
            template: "Bearer {v}".to_owned(),
        },
    });
    strict_policy.add_grant(SeatGrant {
        seat_id: "seat-1".to_owned(),
        seat_label: "Claude Code".to_owned(),
        proxy_token: secret_string("tok-req".to_owned()),
        rule_ids: vec!["r-legacy".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: None,
    });
    let mut require_pq_hosts = HashSet::new();
    require_pq_hosts.insert(host.to_owned());
    let req_pq_proxy = OutboundProxyHandle::start(
        OutboundProxyConfig {
            security_level: SecurityLevel::Standard,
            require_pq_hosts,
            upstream_addr_overrides: overrides.clone(),
            extra_root_certs_der: vec![cert_der.clone()],
            ..OutboundProxyConfig::loopback_ephemeral()
        },
        Arc::clone(&ca),
        Arc::clone(&strict_policy),
        Arc::clone(&resolver) as Arc<dyn arxiph_proxy::policy::SecretResolver>,
    )
    .await
    .expect("start require_pq proxy");

    let resp = send_via_proxy(
        req_pq_proxy.bound_addr(),
        "tok-req",
        host,
        ca.test_client_config().unwrap(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 502")
            && resp.contains(host)
            && resp.contains("disable require_pq"),
        "per-endpoint require_pq must refuse classical server naming host and how to allow: {resp}"
    );
    assert!(
        strict_audit.list().iter().any(
            |e| e.action == ProxyAuditAction::BlockedClassicalTls && e.destination_host == host
        )
    );
    req_pq_proxy.stop();

    // 1c. CNSA 2.0 proxy REFUSES classical server with clear error naming host and how to allow!
    let cnsa_audit = Arc::new(ProxyAuditLog::default());
    let cnsa_policy = Arc::new(PolicyEngine::new(
        Arc::new(StaticApprovalHandler::new(ApprovalDecision::ApproveOnce)),
        Arc::clone(&cnsa_audit),
    ));
    cnsa_policy.add_rule(SecretRule {
        id: "r-legacy".to_owned(),
        name: "Legacy API Key".to_owned(),
        secret_ref: "cx://Work/Legacy/key".to_owned(),
        hosts: vec![HostPattern(host.to_owned())],
        path_prefix: None,
        injection: InjectionMode::Header {
            name: "Authorization".to_owned(),
            template: "Bearer {v}".to_owned(),
        },
    });
    cnsa_policy.add_grant(SeatGrant {
        seat_id: "seat-1".to_owned(),
        seat_label: "Claude Code".to_owned(),
        proxy_token: secret_string("tok-cnsa".to_owned()),
        rule_ids: vec!["r-legacy".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: None,
    });
    let cnsa_proxy = OutboundProxyHandle::start(
        OutboundProxyConfig {
            security_level: SecurityLevel::Cnsa2,
            upstream_addr_overrides: overrides,
            extra_root_certs_der: vec![cert_der.clone()],
            ..OutboundProxyConfig::loopback_ephemeral()
        },
        Arc::clone(&ca),
        Arc::clone(&cnsa_policy),
        resolver,
    )
    .await
    .expect("start CNSA 2.0 proxy");

    let resp = send_via_proxy(
        cnsa_proxy.bound_addr(),
        "tok-cnsa",
        host,
        ca.test_client_config().unwrap(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 502")
            && resp.contains(host)
            && resp.contains("CNSA 2.0")
            && resp.contains("Standard"),
        "CNSA 2.0 proxy must refuse classical server naming host and how to allow: {resp}"
    );
    assert!(
        cnsa_audit.list().iter().any(
            |e| e.action == ProxyAuditAction::BlockedClassicalTls && e.destination_host == host
        )
    );
    cnsa_proxy.stop();

    // 2. Hybrid X25519MLKEM768 server: Standard negotiates X25519MLKEM768; CNSA 2.0 refuses!
    let mut x25519_mlkem768_provider = rustls::crypto::aws_lc_rs::default_provider();
    x25519_mlkem768_provider.kx_groups = vec![kx_group::X25519MLKEM768];
    let x25519_server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(x25519_mlkem768_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .unwrap(),
    );

    let addr = spawn_one_shot_tls_server(Arc::clone(&x25519_server_cfg)).await;
    let std_client = Arc::new(
        upstream_client_config(UpstreamTlsPolicy::StandardPreferPq, roots.clone(), None).unwrap(),
    );
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(std_client)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("Standard client connects to X25519MLKEM768 server");
    let negotiated = stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated kx group")
        .name();
    assert_eq!(negotiated, NamedGroup::X25519MLKEM768);
    assert!(is_pq_kx_group(negotiated));
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"pq-ok");

    let addr = spawn_one_shot_tls_server(x25519_server_cfg).await;
    let cnsa_client =
        Arc::new(pq_client_config(SecurityLevel::Cnsa2, roots.clone(), None).unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    assert!(
        TlsConnector::from(cnsa_client)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .is_err(),
        "CNSA 2.0 client must refuse X25519MLKEM768-only server"
    );

    // 3. CNSA 2.0 SECP384R1MLKEM1024 server: CNSA 2.0 client negotiates ML-KEM-1024!
    let cnsa_server_cfg = Arc::new(
        pq_server_config(SecurityLevel::Cnsa2, vec![cert_der], key_der)
            .expect("CNSA 2.0 server config"),
    );
    let addr = spawn_one_shot_tls_server(cnsa_server_cfg).await;
    let cnsa_client = Arc::new(pq_client_config(SecurityLevel::Cnsa2, roots, None).unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(cnsa_client)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("CNSA 2.0 client connects to SECP384R1MLKEM1024 server");
    let negotiated = stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated kx group")
        .name();
    assert_eq!(negotiated, NamedGroup::secp384r1MLKEM1024);
    assert!(is_cnsa2_kx_group(negotiated));
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"pq-ok");
}

#[tokio::test]
async fn local_ca_uses_p384_and_refuses_classical_only_tls_clients() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore = InMemoryKeystore::new();
    let ca = LocalCa::load_or_create(&keystore, "vault-pq-transport-test", dir.path())
        .expect("create P-384 LocalCa");

    // Local loopback server providers MUST stay strictly PQ-only.
    for level in [SecurityLevel::Standard, SecurityLevel::Cnsa2] {
        let provider = pq_crypto_provider(level);
        assert!(
            !provider.kx_groups.is_empty()
                && provider.kx_groups.iter().all(|g| is_pq_kx_group(g.name())),
            "local server provider for {level} must not contain any classical-only kx group"
        );
    }

    // Mint leaf server config and verify a classical-only TLS client is rejected.
    let server_cfg = ca
        .server_config_for_host("localhost")
        .expect("mint leaf ServerConfig");
    let addr = spawn_one_shot_tls_server(Arc::clone(&server_cfg)).await;

    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_cert_der().clone()).unwrap();
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
    let classical_client = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let tcp = TcpStream::connect(addr).await.unwrap();
    assert!(
        TlsConnector::from(classical_client)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .is_err(),
        "LocalCa ServerConfig must refuse classical-only TLS clients"
    );

    // Hybrid PQ test_client_config succeeds and negotiates SECP384R1MLKEM1024.
    let addr = spawn_one_shot_tls_server(server_cfg).await;
    let pq_client = ca.test_client_config().expect("PQ test_client_config");
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(pq_client)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("PQ client connects to LocalCa server");
    let negotiated = stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated kx group")
        .name();
    assert_eq!(negotiated, NamedGroup::secp384r1MLKEM1024);
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"pq-ok");
}
