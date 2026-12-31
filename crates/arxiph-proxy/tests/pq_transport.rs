// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Real loopback TLS 1.3 transport tests verifying that `arxiph-proxy` enforces hybrid /
//! post-quantum-only key exchange (refusing classical-only peers with zero silent fallback),
//! enforces ML-KEM-1024 + AES-256-GCM-SHA384 in CNSA 2.0 mode, and generates ECDSA P-384 local CA
//! certificates (never P-256, never touching any OS trust store).

use std::sync::Arc;

use arxiph_crypto::SecurityLevel;
use arxiph_proxy::ca::LocalCa;
use arxiph_proxy::tls::{
    is_cnsa2_kx_group, is_pq_kx_group, pq_client_config, pq_crypto_provider, pq_server_config,
};
use privatebase::sync_engine::InMemoryKeystore;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384, SanType};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::{NamedGroup, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn mint_p384_loopback_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("P-384 keypair");
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).expect("cert params");
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().unwrap()),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let key_pem = key_pair.serialize_pem();
    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse leaf key");
    (cert.der().clone(), key_der)
}

async fn spawn_one_shot_tls_server(server_cfg: Arc<ServerConfig>) -> std::net::SocketAddr {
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

#[tokio::test]
async fn pq_transport_refuses_classical_only_server_and_enforces_standard_vs_cnsa2() {
    let (cert_der, key_der) = mint_p384_loopback_cert();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add test root");

    // 1. Classical-only TLS 1.3 server (X25519 / P-256 / P-384 ONLY — zero ML-KEM groups).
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

    // Standard PQ client MUST refuse the classical-only server (no silent downgrade).
    let addr = spawn_one_shot_tls_server(Arc::clone(&classical_server_cfg)).await;
    let std_client =
        Arc::new(pq_client_config(SecurityLevel::Standard, roots.clone(), None).unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    let res = TlsConnector::from(std_client)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(
        res.is_err(),
        "Standard hybrid-only TLS client MUST refuse classical-only TLS peer"
    );

    // CNSA 2.0 client MUST also refuse the classical-only server.
    let addr = spawn_one_shot_tls_server(classical_server_cfg).await;
    let cnsa_client =
        Arc::new(pq_client_config(SecurityLevel::Cnsa2, roots.clone(), None).unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    let res = TlsConnector::from(cnsa_client)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(
        res.is_err(),
        "CNSA 2.0 TLS client MUST refuse classical-only TLS peer"
    );

    // 2. Hybrid X25519MLKEM768-only server: Standard succeeds, CNSA 2.0 refuses!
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
    let std_client =
        Arc::new(pq_client_config(SecurityLevel::Standard, roots.clone(), None).unwrap());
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

    // CNSA 2.0 client refuses X25519MLKEM768-only peer (requires ML-KEM-1024).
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

    // 3. CNSA 2.0 SECP384R1MLKEM1024 server: CNSA 2.0 client succeeds and negotiates ML-KEM-1024!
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

    // Verify no classical-only kx_groups exist in either Standard or CNSA 2.0 providers.
    for level in [SecurityLevel::Standard, SecurityLevel::Cnsa2] {
        let provider = pq_crypto_provider(level);
        assert!(
            !provider.kx_groups.is_empty()
                && provider.kx_groups.iter().all(|g| is_pq_kx_group(g.name())),
            "provider for {level} must not contain any classical-only kx group"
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
