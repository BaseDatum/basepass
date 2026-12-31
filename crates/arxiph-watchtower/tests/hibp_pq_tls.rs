// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Real loopback HTTPS integration tests verifying `HibpClient` TLS 1.3 behavior:
//! - `SecurityLevel::Standard` (`require_pq = false`): prefers ML-KEM hybrid groups first, allows
//!   classical-only HTTPS peers as fallback, and flags classical connections via
//!   `HibpClient::last_tls_observation()` / `used_classical_tls()`.
//! - `SecurityLevel::Standard` (`require_pq = true`): refuses classical-only HTTPS peers with an
//!   actionable error naming the host and how to disable `require_pq`.
//! - `SecurityLevel::Cnsa2`: strictly requires `SECP384R1MLKEM1024` / `MLKEM1024` +
//!   `TLS_AES_256_GCM_SHA384` and refuses classical-only HTTPS peers naming the host and how to
//!   switch to Standard.

#![cfg(all(feature = "hibp", not(target_arch = "wasm32")))]

use std::sync::Arc;

use arxiph_crypto::SecurityLevel;
use arxiph_crypto::secret::SecretString;
use arxiph_watchtower::{HibpClient, HibpConfig};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384, SanType};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn mint_loopback_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("P-384 keypair");
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().unwrap()),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let key_pem = key_pair.serialize_pem();
    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("leaf key");
    (cert.der().clone(), key_der)
}

async fn spawn_hibp_https_server(server_cfg: Arc<ServerConfig>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(stream).await
        {
            let mut req_buf = [0u8; 2048];
            let _ = tls.read(&mut req_buf).await;
            // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
            let body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n00000000000000000000000000000000000:0\r\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });
    addr
}

#[tokio::test]
async fn hibp_client_allows_classical_fallback_with_flag_in_standard_and_refuses_in_cnsa2() {
    let (cert_der, key_der) = mint_loopback_cert();
    let root_bytes = cert_der.as_ref().to_vec();

    // 1. Classical-only TLS 1.3 server (X25519 / P-256 only).
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
    let classical_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .unwrap(),
    );

    // 1a. Standard mode CONNECTS and flags classical fallback!
    let addr = spawn_hibp_https_server(Arc::clone(&classical_cfg)).await;
    let std_client = HibpClient::new(HibpConfig {
        base_url: format!("https://127.0.0.1:{}", addr.port()),
        security_level: SecurityLevel::Standard,
        require_pq: false,
        extra_root_certs_der: vec![root_bytes.clone()],
        ..HibpConfig::default()
    })
    .expect("construct Standard HibpClient");

    let res = std_client
        .check_password(&SecretString::from("password".to_owned()))
        .await
        .expect("Standard HibpClient must allow classical fallback");
    assert!(res.breached);
    assert_eq!(res.prevalence, 9_545_824);
    assert!(
        std_client.used_classical_tls(),
        "Standard HibpClient must flag classical TLS fallback"
    );
    let obs = std_client
        .last_tls_observation()
        .expect("TLS observation recorded");
    assert_eq!(obs.host, "127.0.0.1");
    assert!(
        matches!(
            obs.negotiated_group.as_str(),
            "X25519" | "secp256r1" | "secp384r1"
        ),
        "expected classical TLS 1.3 group, got {}",
        obs.negotiated_group
    );
    assert!(!obs.is_post_quantum);

    // 1b. Per-endpoint `require_pq = true` REFUSES classical-only server with clear guidance.
    let addr = spawn_hibp_https_server(Arc::clone(&classical_cfg)).await;
    let req_pq_client = HibpClient::new(HibpConfig {
        base_url: format!("https://127.0.0.1:{}", addr.port()),
        security_level: SecurityLevel::Standard,
        require_pq: true,
        extra_root_certs_der: vec![root_bytes.clone()],
        ..HibpConfig::default()
    })
    .expect("construct require_pq HibpClient");
    let err = req_pq_client
        .check_password(&SecretString::from("password".to_owned()))
        .await
        .expect_err("require_pq HibpClient MUST refuse classical-only server");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("127.0.0.1") && err_msg.contains("require_pq"),
        "error must name host and how to disable require_pq, got: {err_msg}"
    );

    // 1c. CNSA 2.0 mode REFUSES classical-only server with clear host + how-to-allow guidance.
    let addr = spawn_hibp_https_server(classical_cfg).await;
    let cnsa_refuse_client = HibpClient::new(HibpConfig {
        base_url: format!("https://127.0.0.1:{}", addr.port()),
        security_level: SecurityLevel::Cnsa2,
        extra_root_certs_der: vec![root_bytes.clone()],
        ..HibpConfig::default()
    })
    .expect("construct CNSA 2.0 HibpClient");
    let err = cnsa_refuse_client
        .check_password(&SecretString::from("password".to_owned()))
        .await
        .expect_err("CNSA 2.0 HibpClient MUST refuse classical-only server");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("127.0.0.1")
            && err_msg.contains("CNSA 2.0")
            && err_msg.contains("Standard"),
        "CNSA 2.0 refusal must name host and how to allow fallback, got: {err_msg}"
    );

    // 2. Hybrid X25519MLKEM768 server succeeds with Standard HibpClient (NOT flagged classical).
    let mut hybrid_provider = rustls::crypto::aws_lc_rs::default_provider();
    hybrid_provider.kx_groups = vec![kx_group::X25519MLKEM768];
    let hybrid_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(hybrid_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .unwrap(),
    );
    let addr = spawn_hibp_https_server(hybrid_cfg).await;

    let hybrid_client = HibpClient::new(HibpConfig {
        base_url: format!("https://127.0.0.1:{}", addr.port()),
        security_level: SecurityLevel::Standard,
        extra_root_certs_der: vec![root_bytes.clone()],
        ..HibpConfig::default()
    })
    .expect("construct Standard HibpClient");
    let res = hybrid_client
        .check_password(&SecretString::from("password".to_owned()))
        .await
        .expect("Standard HibpClient succeeds over X25519MLKEM768");
    assert!(res.breached);
    assert_eq!(res.prevalence, 9_545_824);
    assert!(!hybrid_client.used_classical_tls());
    assert_eq!(
        hybrid_client
            .last_tls_observation()
            .unwrap()
            .negotiated_group,
        "X25519MLKEM768"
    );

    // 3. CNSA 2.0 SECP384R1MLKEM1024 + AES-256-GCM-SHA384 server succeeds with CNSA 2.0 client.
    let mut cnsa_provider = rustls::crypto::aws_lc_rs::default_provider();
    cnsa_provider.kx_groups = vec![kx_group::SECP384R1MLKEM1024];
    cnsa_provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
    let cnsa_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(cnsa_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );
    let addr = spawn_hibp_https_server(cnsa_cfg).await;

    let cnsa_client = HibpClient::new(HibpConfig {
        base_url: format!("https://127.0.0.1:{}", addr.port()),
        security_level: SecurityLevel::Cnsa2,
        extra_root_certs_der: vec![root_bytes],
        ..HibpConfig::default()
    })
    .expect("construct CNSA 2.0 HibpClient");
    let res = cnsa_client
        .check_password(&SecretString::from("password".to_owned()))
        .await
        .expect("CNSA 2.0 HibpClient succeeds over SECP384R1MLKEM1024");
    assert!(res.breached);
    assert_eq!(res.prevalence, 9_545_824);
    assert!(!cnsa_client.used_classical_tls());
    assert_eq!(
        cnsa_client.last_tls_observation().unwrap().negotiated_group,
        "secp384r1MLKEM1024"
    );
}
