// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Real loopback HTTPS integration tests proving that `HibpClient` enforces strict hybrid /
//! post-quantum-only TLS 1.3 (refusing classical-only HTTPS peers with zero silent fallback) and
//! succeeds over hybrid PQ (`X25519MLKEM768`) and CNSA 2.0 (`SECP384R1MLKEM1024`).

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
async fn hibp_client_refuses_classical_only_https_and_accepts_pq_hybrid_and_cnsa2() {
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
    let addr = spawn_hibp_https_server(classical_cfg).await;

    let client = HibpClient::new(HibpConfig {
        base_url: format!("https://127.0.0.1:{}", addr.port()),
        security_level: SecurityLevel::Standard,
        extra_root_certs_der: vec![root_bytes.clone()],
        ..HibpConfig::default()
    })
    .expect("construct HibpClient");

    let err = client
        .check_password(&SecretString::from("password".to_owned()))
        .await
        .expect_err("HibpClient MUST refuse classical-only HTTPS server");
    assert!(
        !err.to_string().is_empty(),
        "handshake failure must surface a clear error"
    );

    // 2. Hybrid X25519MLKEM768 server succeeds with Standard HibpClient.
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
}
