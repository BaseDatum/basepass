// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Red-team round-2 regression tests reproducing R4 (F1), R5 (F2), F6, F7, and F8.
//!
//! Each test reproduces the exact attack path and fails if the corresponding fix is removed.

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arxiph_crypto::secret::secret_string;
use arxiph_proxy::ca::LocalCa;
use arxiph_proxy::connect::{
    AgentTool, ConnectConfig, ConnectPaths, apply_connect, disconnect, plan_connect,
};
use arxiph_proxy::endpoints::{
    EndpointProtocol, EndpointTlsOverrides, ProtocolEndpointConfig, ProtocolEndpointManager,
};
use arxiph_proxy::http_proxy::{OutboundProxyConfig, OutboundProxyHandle};
use arxiph_proxy::policy::{
    ApprovalDecision, ApprovalMode, HostPattern, InjectionMode, MemorySecretResolver, PolicyEngine,
    ProxyAuditAction, ProxyAuditLog, SeatGrant, SecretRule, StaticApprovalHandler,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use privatebase::sync_engine::InMemoryKeystore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn make_https_server(host: &str) -> (CertificateDer<'static>, Arc<rustls::ServerConfig>) {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ca key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, format!("RT2 Test CA ({host})"));
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_der = ca_cert.der().clone();

    let issuer = Issuer::from_params(&ca_params, ca_key);
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let mut leaf_params = CertificateParams::default();
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.subject_alt_names = vec![SanType::DnsName(
        rcgen::string::Ia5String::try_from(host.to_owned()).expect("ia5"),
    )];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf");
    let leaf_key_der =
        PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).expect("key der");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert.der().clone(), ca_der.clone()], leaf_key_der)
            .expect("server cfg"),
    );
    (ca_der, server_cfg)
}

fn client_tls_trusting(certs: &[CertificateDer<'static>]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c.clone()).expect("add root");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

type RawResponseFn = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

async fn spawn_raw_https_server(
    server_cfg: Arc<rustls::ServerConfig>,
    raw_response_fn: RawResponseFn,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let raw_response_fn = Arc::clone(&raw_response_fn);
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = vec![0u8; 16384];
                    if let Ok(n) = tls.read(&mut buf).await
                        && n > 0
                    {
                        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let resp = raw_response_fn(&req);
                        let _ = tls.write_all(&resp).await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });
    addr
}

async fn send_connect_and_inner(
    proxy_addr: SocketAddr,
    token: &str,
    connect_target: &str,
    sni_host: &str,
    tls_client: Arc<rustls::ClientConfig>,
    inner_req: &str,
) -> String {
    let mut tcp = TcpStream::connect(proxy_addr).await.expect("connect");
    let auth = STANDARD.encode(format!("seat:{token}"));
    let req = format!(
        "CONNECT {connect_target} HTTP/1.1\r\nHost: {connect_target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tcp.read(&mut b).await.unwrap();
        assert!(n > 0, "unexpected EOF on CONNECT");
        head.push(b[0]);
    }
    let head_str = String::from_utf8_lossy(&head).into_owned();
    if !head_str.starts_with("HTTP/1.1 200") {
        return head_str;
    }
    let mut tls = TlsConnector::from(tls_client)
        .connect(ServerName::try_from(sni_host.to_owned()).unwrap(), tcp)
        .await
        .expect("TLS over CONNECT");
    tls.write_all(inner_req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn r4_blocks_plaintext_http_scrubs_response_headers_and_rejects_compressed_responses() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ks = InMemoryKeystore::new();
    let ca = Arc::new(LocalCa::load_or_create(&ks, "vault-r4", tmp.path()).expect("ca"));
    let audit = Arc::new(ProxyAuditLog::default());
    let policy = Arc::new(PolicyEngine::new(
        Arc::new(StaticApprovalHandler::new(ApprovalDecision::ApproveOnce)),
        Arc::clone(&audit),
    ));
    let resolver = Arc::new(MemorySecretResolver::new());
    let secret_val = "sk_r4_top_secret_98765";
    resolver.insert("cx://Work/Api/key", secret_val);

    policy.add_rule(SecretRule {
        id: "r-query".to_owned(),
        name: "Query Secret".to_owned(),
        secret_ref: "cx://Work/Api/key".to_owned(),
        hosts: vec![HostPattern("api.r4.test".to_owned())],
        path_prefix: None,
        injection: InjectionMode::QueryParam {
            name: "api_key".to_owned(),
        },
    });
    policy.add_grant(SeatGrant {
        seat_id: "seat-r4".to_owned(),
        seat_label: "R4 Agent".to_owned(),
        proxy_token: secret_string("tok-r4".to_owned()),
        rule_ids: vec!["r-query".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: None,
    });

    // Plaintext HTTP trap server: must NEVER be contacted when secret-bound host is hit over HTTP.
    let plain_hit = Arc::new(AtomicBool::new(false));
    let plain_hit_c = Arc::clone(&plain_hit);
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = plain_listener.accept().await {
            plain_hit_c.store(true, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    // HTTPS server returning 302 Location containing raw secret on `/redirect`, and compressed
    // response on `/gzip` while recording outgoing Accept-Encoding header.
    let (ca_der, srv_cfg) = make_https_server("api.r4.test");
    let seen_req = Arc::new(Mutex::new(String::new()));
    let seen_req_c = Arc::clone(&seen_req);
    let https_addr = spawn_raw_https_server(
        srv_cfg,
        Arc::new(move |req| {
            *seen_req_c.lock().unwrap() = req.to_owned();
            if req.starts_with("GET /gzip") {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    secret_val.len(),
                    secret_val
                )
                .into_bytes()
            } else {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: https://api.r4.test/v2?api_key={secret_val}\r\nSet-Cookie: sid={secret_val}; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes()
            }
        }),
    )
    .await;

    let mut overrides = HashMap::new();
    overrides.insert("api.r4.test:80".to_owned(), plain_addr);
    overrides.insert("api.r4.test:443".to_owned(), https_addr);

    let proxy = OutboundProxyHandle::start(
        OutboundProxyConfig {
            upstream_tls_config: Some(client_tls_trusting(&[ca_der])),
            upstream_addr_overrides: overrides,
            ..OutboundProxyConfig::loopback_ephemeral()
        },
        Arc::clone(&ca),
        Arc::clone(&policy),
        resolver,
    )
    .await
    .expect("start proxy");

    // 1. Plaintext HTTP request to bound host MUST be refused with 403 and NEVER hit upstream.
    let mut tcp = TcpStream::connect(proxy.bound_addr()).await.unwrap();
    let auth = STANDARD.encode("seat:tok-r4");
    tcp.write_all(
        format!(
            "GET http://api.r4.test/redirect HTTP/1.1\r\nHost: api.r4.test\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp_plain = Vec::new();
    let _ = tcp.read_to_end(&mut resp_plain).await;
    let resp_plain_str = String::from_utf8_lossy(&resp_plain);
    assert!(
        resp_plain_str.starts_with("HTTP/1.1 403"),
        "plaintext HTTP injection must be refused: {resp_plain_str}"
    );
    assert!(!plain_hit.load(Ordering::SeqCst));

    // 2. HTTPS 302 Location + Set-Cookie headers MUST be scrubbed even with empty body, and
    //    client's `Accept-Encoding: gzip, br` MUST be stripped to `identity`.
    let resp_redir = send_connect_and_inner(
        proxy.bound_addr(),
        "tok-r4",
        "api.r4.test:443",
        "api.r4.test",
        ca.test_client_config().unwrap(),
        "GET /redirect HTTP/1.1\r\nHost: api.r4.test\r\nAccept-Encoding: gzip, br\r\n\r\n",
    )
    .await;
    assert!(resp_redir.starts_with("HTTP/1.1 302"), "got: {resp_redir}");
    assert!(
        !resp_redir.contains(secret_val),
        "header leaked secret: {resp_redir}"
    );
    assert!(resp_redir.contains("Location: https://api.r4.test/v2?api_key=cx://Work/Api/key"));
    assert!(resp_redir.contains("Set-Cookie: sid=cx://Work/Api/key; HttpOnly"));
    let upstream_seen = seen_req.lock().unwrap().to_ascii_lowercase();
    assert!(
        !upstream_seen.contains("accept-encoding: gzip")
            && upstream_seen.contains("accept-encoding: identity"),
        "client Accept-Encoding must be rewritten to identity: {upstream_seen}"
    );

    // 3. Upstream returning compressed Content-Encoding despite identity MUST fail closed (502).
    let resp_gzip = send_connect_and_inner(
        proxy.bound_addr(),
        "tok-r4",
        "api.r4.test:443",
        "api.r4.test",
        ca.test_client_config().unwrap(),
        "GET /gzip HTTP/1.1\r\nHost: api.r4.test\r\n\r\n",
    )
    .await;
    assert!(
        resp_gzip.starts_with("HTTP/1.1 502") && !resp_gzip.contains(secret_val),
        "compressed response must fail closed without leaking body: {resp_gzip}"
    );

    proxy.stop();
}

#[tokio::test]
async fn f6_and_f7_block_domain_fronting_path_traversal_ssrf_expired_connect_and_sigv4_scope() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ks = InMemoryKeystore::new();
    let ca = Arc::new(LocalCa::load_or_create(&ks, "vault-f6f7", tmp.path()).expect("ca"));
    let audit = Arc::new(ProxyAuditLog::default());
    let policy = Arc::new(PolicyEngine::new(
        Arc::new(StaticApprovalHandler::new(ApprovalDecision::ApproveOnce)),
        Arc::clone(&audit),
    ));
    policy.set_clock_override(Some(1_000));
    let resolver = Arc::new(MemorySecretResolver::new());
    let api_secret = "sk_f6_secret_value_1234";
    resolver.insert("cx://Work/Scoped/key", api_secret);
    resolver.insert("cx://Work/Aws/secret", "aws-secret-key-f7-9999");

    policy.add_rule(SecretRule {
        id: "r-scoped".to_owned(),
        name: "Scoped API".to_owned(),
        secret_ref: "cx://Work/Scoped/key".to_owned(),
        hosts: vec![HostPattern("bound.f6.test".to_owned())],
        path_prefix: Some("/v1/allowed".to_owned()),
        injection: InjectionMode::Header {
            name: "Authorization".to_owned(),
            template: "Bearer {v}".to_owned(),
        },
    });
    policy.add_rule(SecretRule {
        id: "r-aws".to_owned(),
        name: "AWS S3".to_owned(),
        secret_ref: "cx://Work/Aws/secret".to_owned(),
        hosts: vec![HostPattern("*.amazonaws.com".to_owned())],
        path_prefix: None,
        injection: InjectionMode::AwsSigV4 {
            access_key_id: "AKIAF7TEST0000000001".to_owned(),
            region: "us-east-1".to_owned(),
            service: "s3".to_owned(),
        },
    });
    policy.add_grant(SeatGrant {
        seat_id: "seat-live".to_owned(),
        seat_label: "Live Agent".to_owned(),
        proxy_token: secret_string("tok-live".to_owned()),
        rule_ids: vec!["r-scoped".to_owned(), "r-aws".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: Some(2_000),
    });
    policy.add_grant(SeatGrant {
        seat_id: "seat-expired".to_owned(),
        seat_label: "Expired Agent".to_owned(),
        proxy_token: secret_string("tok-expired".to_owned()),
        rule_ids: vec!["r-scoped".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: Some(900),
    });

    let (bound_ca, bound_srv) = make_https_server("bound.f6.test");
    let (aws_ca, aws_srv) = make_https_server("s3.us-east-1.amazonaws.com");
    let seen_bound = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bound_c = Arc::clone(&seen_bound);
    let bound_addr = spawn_raw_https_server(
        bound_srv,
        Arc::new(move |req| {
            seen_bound_c.lock().unwrap().push(req.to_owned());
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
        }),
    )
    .await;

    let aws_hit = Arc::new(AtomicBool::new(false));
    let aws_hit_c = Arc::clone(&aws_hit);
    let aws_addr = spawn_raw_https_server(
        aws_srv,
        Arc::new(move |_| {
            aws_hit_c.store(true, Ordering::SeqCst);
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
        }),
    )
    .await;

    // Loopback victim service to verify blind CONNECT SSRF is blocked.
    let ssrf_hit = Arc::new(AtomicBool::new(false));
    let ssrf_hit_c = Arc::clone(&ssrf_hit);
    let ssrf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssrf_port = ssrf_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if ssrf_listener.accept().await.is_ok() {
            ssrf_hit_c.store(true, Ordering::SeqCst);
        }
    });

    let mut overrides = HashMap::new();
    overrides.insert("bound.f6.test:443".to_owned(), bound_addr);
    overrides.insert("s3.us-east-1.amazonaws.com:443".to_owned(), aws_addr);

    let proxy = OutboundProxyHandle::start(
        OutboundProxyConfig {
            upstream_tls_config: Some(client_tls_trusting(&[bound_ca, aws_ca])),
            upstream_addr_overrides: overrides,
            ..OutboundProxyConfig::loopback_ephemeral()
        },
        Arc::clone(&ca),
        Arc::clone(&policy),
        resolver,
    )
    .await
    .expect("start proxy");

    // 1. F6 Domain fronting via mismatched Host header -> 403 Forbidden.
    let resp_front = send_connect_and_inner(
        proxy.bound_addr(),
        "tok-live",
        "bound.f6.test:443",
        "bound.f6.test",
        ca.test_client_config().unwrap(),
        "GET /v1/allowed/data HTTP/1.1\r\nHost: attacker.evil.test\r\n\r\n",
    )
    .await;
    assert!(resp_front.starts_with("HTTP/1.1 403"), "got: {resp_front}");
    assert!(seen_bound.lock().unwrap().is_empty());

    // 2. F6 Path traversal (`/v1/allowed/../admin` and `%2e%2e`) must NOT receive injected secret.
    let _ = send_connect_and_inner(
        proxy.bound_addr(),
        "tok-live",
        "bound.f6.test:443",
        "bound.f6.test",
        ca.test_client_config().unwrap(),
        "GET /v1/allowed/../admin HTTP/1.1\r\nHost: bound.f6.test\r\n\r\n",
    )
    .await;
    let _ = send_connect_and_inner(
        proxy.bound_addr(),
        "tok-live",
        "bound.f6.test:443",
        "bound.f6.test",
        ca.test_client_config().unwrap(),
        "GET /v1/allowed/%2e%2e/admin HTTP/1.1\r\nHost: bound.f6.test\r\n\r\n",
    )
    .await;
    for req in seen_bound.lock().unwrap().iter() {
        assert!(
            !req.contains(api_secret),
            "traversal received secret: {req}"
        );
    }

    // 3. F6 Expired seat cannot open blind CONNECT tunnel -> 407.
    let resp_exp = send_connect_and_inner(
        proxy.bound_addr(),
        "tok-expired",
        "example.com:443",
        "example.com",
        ca.test_client_config().unwrap(),
        "",
    )
    .await;
    assert!(resp_exp.starts_with("HTTP/1.1 407"), "got: {resp_exp}");

    // 4. F6 Blind CONNECT SSRF to loopback / IMDS -> 403 and victim never connected.
    for target in [
        format!("127.0.0.1:{ssrf_port}"),
        "169.254.169.254:80".to_owned(),
    ] {
        let resp_ssrf = send_connect_and_inner(
            proxy.bound_addr(),
            "tok-live",
            &target,
            "127.0.0.1",
            ca.test_client_config().unwrap(),
            "",
        )
        .await;
        assert!(
            resp_ssrf.starts_with("HTTP/1.1 403"),
            "SSRF to {target} must be blocked with 403, got: {resp_ssrf}"
        );
    }
    assert!(!ssrf_hit.load(Ordering::SeqCst));

    // 5. F7 AWS SigV4 client-supplied `iam` service or `us-west-2` region mismatch -> 403!
    for bad_scope in ["us-east-1/iam", "us-west-2/s3"] {
        let bad_sigv4 = format!(
            "GET / HTTP/1.1\r\nHost: s3.us-east-1.amazonaws.com\r\nAuthorization: AWS4-HMAC-SHA256 Credential=PLACEHOLDER/20260101/{bad_scope}/aws4_request, SignedHeaders=host, Signature=deadbeef\r\n\r\n"
        );
        let resp = send_connect_and_inner(
            proxy.bound_addr(),
            "tok-live",
            "s3.us-east-1.amazonaws.com:443",
            "s3.us-east-1.amazonaws.com",
            ca.test_client_config().unwrap(),
            &bad_sigv4,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "SigV4 scope {bad_scope} must be rejected: {resp}"
        );
    }
    assert!(!aws_hit.load(Ordering::SeqCst));

    proxy.stop();
}

#[tokio::test]
async fn r5_protocol_endpoints_reject_unauth_http_csrf_expired_and_enforce_approval() {
    let audit = Arc::new(ProxyAuditLog::default());
    let approver = Arc::new(StaticApprovalHandler::new(ApprovalDecision::Deny));
    let policy = Arc::new(PolicyEngine::new(approver.clone(), Arc::clone(&audit)));
    policy.set_clock_override(Some(1_000));
    let resolver = Arc::new(MemorySecretResolver::new());
    resolver.insert("cx://Prod/Redis/pw", "real-redis-secret");
    resolver.insert("cx://Prod/Pg/pw", "real-pg-secret");

    // Seat with AskEachTime -> owner denies -> must NEVER touch upstream.
    policy.add_grant(SeatGrant {
        seat_id: "seat-ask".to_owned(),
        seat_label: "Ask Agent".to_owned(),
        proxy_token: secret_string("tok-ask".to_owned()),
        rule_ids: vec![
            "ep-redis".to_owned(),
            "ep-pg".to_owned(),
            "ep-mtls".to_owned(),
        ],
        approval_mode: ApprovalMode::AskEachTime,
        expires_at_unix_secs: Some(2_000),
    });
    // Expired seat grant on a second endpoint must also be rejected without prompting.
    policy.add_grant(SeatGrant {
        seat_id: "seat-expired".to_owned(),
        seat_label: "Expired Agent".to_owned(),
        proxy_token: secret_string("tok-expired".to_owned()),
        rule_ids: vec!["ep-redis-exp".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: Some(900),
    });

    let up_hit = Arc::new(AtomicBool::new(false));
    let up_hit_c = Arc::clone(&up_hit);
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while up_listener.accept().await.is_ok() {
            up_hit_c.store(true, Ordering::SeqCst);
        }
    });

    let configs = vec![
        ProtocolEndpointConfig {
            id: "ep-redis".to_owned(),
            name: "prod-redis".to_owned(),
            protocol: EndpointProtocol::Redis,
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            upstream_host: "127.0.0.1".to_owned(),
            upstream_port: up_port,
            upstream_tls: false,
            secret_ref: "cx://Prod/Redis/pw".to_owned(),
            username: None,
            database: None,
            seat_id: "seat-ask".to_owned(),
            enabled: true,
            require_pq: false,
        },
        ProtocolEndpointConfig {
            id: "ep-pg".to_owned(),
            name: "prod-pg".to_owned(),
            protocol: EndpointProtocol::Postgres,
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            upstream_host: "127.0.0.1".to_owned(),
            upstream_port: up_port,
            upstream_tls: false,
            secret_ref: "cx://Prod/Pg/pw".to_owned(),
            username: None,
            database: Some("app".to_owned()),
            seat_id: "seat-ask".to_owned(),
            enabled: true,
            require_pq: false,
        },
        ProtocolEndpointConfig {
            id: "ep-mtls".to_owned(),
            name: "prod-mtls".to_owned(),
            protocol: EndpointProtocol::Mtls,
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            upstream_host: "127.0.0.1".to_owned(),
            upstream_port: up_port,
            upstream_tls: true,
            secret_ref: "cx://Prod/Mtls/cert".to_owned(),
            username: None,
            database: None,
            seat_id: "seat-ask".to_owned(),
            enabled: true,
            require_pq: false,
        },
        ProtocolEndpointConfig {
            id: "ep-redis-exp".to_owned(),
            name: "exp-redis".to_owned(),
            protocol: EndpointProtocol::Redis,
            local_host: "127.0.0.1".to_owned(),
            local_port: 0,
            upstream_host: "127.0.0.1".to_owned(),
            upstream_port: up_port,
            upstream_tls: false,
            secret_ref: "cx://Prod/Redis/pw".to_owned(),
            username: None,
            database: None,
            seat_id: "seat-expired".to_owned(),
            enabled: true,
            require_pq: false,
        },
    ];

    let mgr = ProtocolEndpointManager::start_all(
        &configs,
        Arc::clone(&policy),
        resolver,
        EndpointTlsOverrides::default(),
    )
    .await;
    let redis_addr = mgr.bound_addr("ep-redis").unwrap();
    let pg_addr = mgr.bound_addr("ep-pg").unwrap();
    let mtls_addr = mgr.bound_addr("ep-mtls").unwrap();
    let redis_exp_addr = mgr.bound_addr("ep-redis-exp").unwrap();

    // 1. Browser cross-protocol HTTP POST to Redis endpoint -> rejected, upstream untouched.
    let mut http_csrf = TcpStream::connect(redis_addr).await.unwrap();
    http_csrf
        .write_all(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nFLUSHALL\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 128];
    let n = http_csrf.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("cross-protocol HTTP"));

    // 2. Unauthenticated Redis PING -> rejected with -NOAUTH.
    let mut noauth = TcpStream::connect(redis_addr).await.unwrap();
    noauth.write_all(b"*1\r\n$4\r\nPING\r\n").await.unwrap();
    let n = noauth.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("-NOAUTH"));

    // 3. Valid token on AskEachTime seat -> invokes ApprovalHandler, denied by owner!
    let mut ask_cli = TcpStream::connect(redis_addr).await.unwrap();
    ask_cli
        .write_all(b"*2\r\n$4\r\nAUTH\r\n$7\r\ntok-ask\r\n")
        .await
        .unwrap();
    let n = ask_cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("denied"));
    assert_eq!(approver.requests().len(), 1);

    // 4. Postgres wrong password -> FATAL 28P01, upstream untouched.
    let mut pg_bad = TcpStream::connect(pg_addr).await.unwrap();
    let mut startup_body = vec![0, 3, 0, 0];
    startup_body.extend_from_slice(b"user\0evil\0database\0app\0\0");
    let mut startup = ((startup_body.len() + 4) as u32).to_be_bytes().to_vec();
    startup.extend_from_slice(&startup_body);
    pg_bad.write_all(&startup).await.unwrap();
    let mut chal = [0u8; 9];
    pg_bad.read_exact(&mut chal).await.unwrap();
    assert_eq!(chal, [b'R', 0, 0, 0, 8, 0, 0, 0, 3]);
    pg_bad
        .write_all(&[b'p', 0, 0, 0, 10, b'w', b'r', b'o', b'n', b'g', 0])
        .await
        .unwrap();
    let n = pg_bad.read(&mut buf).await.unwrap();
    assert_eq!(buf[0], b'E');
    assert!(String::from_utf8_lossy(&buf[..n]).contains("28P01"));

    // 5. mTLS unauthenticated HTTP POST -> rejected with ARXIPH-ERR, upstream untouched.
    let mut mtls_http = TcpStream::connect(mtls_addr).await.unwrap();
    mtls_http
        .write_all(b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let n = mtls_http.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("ARXIPH-ERR"));

    // 6. Expired seat on Redis endpoint -> rejected with -WRONGPASS, upstream untouched.
    let mut exp_cli = TcpStream::connect(redis_exp_addr).await.unwrap();
    exp_cli
        .write_all(b"*2\r\n$4\r\nAUTH\r\n$11\r\ntok-expired\r\n")
        .await
        .unwrap();
    let n = exp_cli.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("-WRONGPASS"));

    assert!(
        !up_hit.load(Ordering::SeqCst),
        "upstream must NEVER be touched"
    );
    assert!(
        audit
            .list()
            .iter()
            .any(|e| e.action == ProxyAuditAction::ApprovalDenied)
    );
    mgr.stop_all();
}

#[test]
fn f8_connect_writes_0600_atomically_and_rejects_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fake_home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let paths = ConnectPaths::new(&fake_home, &state_dir);

    let cfg = ConnectConfig {
        seat_id: "seat-claude-code".to_owned(),
        seat_label: "Claude Code".to_owned(),
        mcp_url: "http://127.0.0.1:7460/mcp".to_owned(),
        mcp_bearer_token: secret_string("pbseat_test_random_token_1234567890".to_owned()),
        proxy_url: secret_string(
            "http://seat:pxy_test_random_token_1234567890@127.0.0.1:7461".to_owned(),
        ),
        ca_pem_path: state_dir.join("ca").join("arxiph-local-ca.pem"),
    };

    let _plan = plan_connect(AgentTool::ClaudeCode, &paths, &cfg).expect("plan connect");
    apply_connect(AgentTool::ClaudeCode, &paths, &cfg).expect("apply connect");
    let target = paths.config_path(AgentTool::ClaudeCode);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let backup = paths.backup_path(AgentTool::ClaudeCode);
        let target_mode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
        let backup_mode = fs::symlink_metadata(&backup).unwrap().permissions().mode() & 0o777;
        assert_eq!(target_mode, 0o600, "config file must be 0o600");
        assert_eq!(backup_mode, 0o600, "backup file must be 0o600");
    }

    // No leftover temp files in parent directory.
    for entry in fs::read_dir(target.parent().unwrap()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".tmp."),
            "stale temp file left behind: {name}"
        );
    }

    disconnect(AgentTool::ClaudeCode, &paths).expect("disconnect");

    // Symlink target must be rejected fail-closed without touching victim file.
    #[cfg(unix)]
    {
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, b"do-not-touch").unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &target).unwrap();

        assert!(plan_connect(AgentTool::ClaudeCode, &paths, &cfg).is_err());
        assert!(apply_connect(AgentTool::ClaudeCode, &paths, &cfg).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"do-not-touch");
    }
}
