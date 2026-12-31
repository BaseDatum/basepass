// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Loopback end-to-end tests proving Private Base `054458ec` strict post-quantum transport:
//! - Relay protocol v6 (`HelloV6` hybrid peer proof) + strict PQ-only TLS 1.3 (`X25519MLKEM768`)
//!   forwards traffic over loopback and refuses both classical-only TLS 1.3 peers and legacy
//!   classical `HelloV4` peers.
//! - Peer-to-peer `IrohTransport` enforces `X25519MLKEM768`-only QUIC TLS 1.3 over loopback and
//!   refuses classical-only QUIC peers.
//!
//! Uses in-process loopback servers/endpoints only — zero live hosted endpoints.

#![cfg(feature = "sync")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arxiph_store::privatebase::sync_engine::relay_bridge_tls::{
    RelayDialAuth, RelayTlsPolicy, dial_relay_client,
};
use bytes::Bytes;
use peer_transport::{
    PeerAddr, PeerId, RelayPeerKey, RelayUrl, Transport as _, TransportConfig, TransportError,
};
use peer_transport_iroh::IrohTransport;
use relay_server::{
    LEGACY_UNAUTHENTICATED_HELLO_REASON, RELAY_PROTOCOL_VERSION_CURRENT, RELAY_PROTOCOL_VERSION_V4,
    RELAY_PROTOCOL_VERSION_V6, RELAY_TCP_ALPN_V1, RelayConfig, RelayFrame, RelayServer,
    ServerTlsConfig, solve_challenge,
};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn loopback_relay_config() -> RelayConfig {
    RelayConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        pow_difficulty_bits: 4,
        pow_ttl_secs: 60,
        max_connections_per_ip: 64,
        max_connections_per_key: 8,
        max_bytes_per_sec_per_ip: 16 * 1024 * 1024,
        max_bytes_per_sec_per_key: 16 * 1024 * 1024,
        max_frame_bytes: 1024 * 1024,
    }
}

fn self_signed_localhost_pem() -> (Vec<u8>, Vec<u8>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("generate localhost self-signed cert");
    (
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    )
}

fn classical_only_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

fn classical_only_client_connector(ca_pem: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.expect("cert")).expect("add root");
    }
    let mut cfg = ClientConfig::builder_with_provider(classical_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![RELAY_TCP_ALPN_V1.to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

fn classical_only_server_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> TlsAcceptor {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .map(|c| c.expect("cert"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).expect("key");
    let mut cfg = ServerConfig::builder_with_provider(classical_only_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("cert/key");
    cfg.alpn_protocols = vec![RELAY_TCP_ALPN_V1.to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
}

async fn raw_write_frame(stream: &mut TcpStream, frame: &RelayFrame) {
    let encoded = postcard::to_allocvec(frame).expect("encode relay frame");
    let len = u32::try_from(encoded.len()).expect("frame len fits u32");
    stream
        .write_all(&len.to_be_bytes())
        .await
        .expect("write len");
    stream.write_all(&encoded).await.expect("write body");
    stream.flush().await.expect("flush");
}

async fn raw_read_frame(stream: &mut TcpStream) -> RelayFrame {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.expect("read len");
        let len = usize::try_from(u32::from_be_bytes(len_buf)).expect("len");
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.expect("read body");
        postcard::from_bytes(&buf).expect("decode relay frame")
    })
    .await
    .expect("relay frame timeout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_relay_enforces_pq_tls_and_hello_v6_and_refuses_classical_peers() {
    const {
        assert!(RELAY_PROTOCOL_VERSION_CURRENT >= RELAY_PROTOCOL_VERSION_V6);
    }

    let (cert_pem, key_pem) = self_signed_localhost_pem();
    let server_tls = ServerTlsConfig::from_pem_bytes(cert_pem.clone(), key_pem.clone());
    let relay = Arc::new(
        RelayServer::bind(loopback_relay_config())
            .await
            .expect("bind loopback relay")
            .with_tls(&server_tls)
            .expect("attach PQ-only relay TLS"),
    );
    let relay_addr = relay.local_addr();
    let runner = Arc::clone(&relay);
    tokio::spawn(async move { runner.run().await });

    let policy = RelayTlsPolicy::default().with_ca_cert_pem(cert_pem.clone());
    let relay_url = RelayUrl(format!("tls://localhost:{}", relay_addr.port()));

    // 1. Two PQ-capable peers complete TLS 1.3 (X25519MLKEM768) + HelloV6 hybrid handshake and
    //    forward sealed bytes through the loopback relay.
    let key_a = RelayPeerKey::from_ed25519_seed([0x11; 32]);
    let key_b = RelayPeerKey::from_ed25519_seed([0x22; 32]);
    let (peer_a, peer_b) = (key_a.peer_id(), key_b.peer_id());

    let mut client_a =
        dial_relay_client(relay_addr, &relay_url, &key_a, RelayDialAuth::None, &policy)
            .await
            .expect("PQ client A must connect to loopback relay");
    let mut client_b =
        dial_relay_client(relay_addr, &relay_url, &key_b, RelayDialAuth::None, &policy)
            .await
            .expect("PQ client B must connect to loopback relay");
    assert!(client_a.is_tls() && client_b.is_tls());

    client_a
        .send_to(peer_b, Bytes::from_static(b"arxiph-w16-pq-v6-relay"))
        .await
        .expect("forward frame through PQ loopback relay");
    let (from, payload) = tokio::time::timeout(Duration::from_secs(5), client_b.recv())
        .await
        .expect("recv timeout")
        .expect("recv frame");
    assert_eq!(from, peer_a);
    assert_eq!(&payload[..], b"arxiph-w16-pq-v6-relay");

    // 2. A classical-only TLS 1.3 client (zero ML-KEM groups) is REFUSED by the loopback relay.
    let classical_connector = classical_only_client_connector(&cert_pem);
    let tcp = TcpStream::connect(relay_addr)
        .await
        .expect("tcp connect to loopback relay");
    let sni = ServerName::try_from("localhost".to_owned()).expect("sni");
    let classical_handshake =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, classical_connector.connect(sni, tcp))
            .await
            .expect("classical client handshake should fail promptly");
    assert!(
        classical_handshake.is_err(),
        "PQ-only loopback relay server MUST refuse a classical-only TLS 1.3 peer"
    );

    // 3. Private Base's `dial_relay_client` (`RelayTlsPolicy`) REFUSES a classical-only TLS 1.3
    //    relay server with `TransportError::Tls`.
    let classical_acceptor = classical_only_server_acceptor(&cert_pem, &key_pem);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind classical server");
    let classical_addr = listener.local_addr().expect("classical addr");
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = tokio::time::timeout(Duration::from_secs(3), classical_acceptor.accept(stream))
                .await;
        }
    });
    let client_key = RelayPeerKey::from_ed25519_seed([0x33; 32]);
    let classical_url = RelayUrl(format!("tls://localhost:{}", classical_addr.port()));
    let err = dial_relay_client(
        classical_addr,
        &classical_url,
        &client_key,
        RelayDialAuth::None,
        &policy,
    )
    .await
    .expect_err("RelayTlsPolicy must refuse a classical-only TLS 1.3 relay server");
    assert!(
        matches!(err, TransportError::Tls(_)),
        "expected TransportError::Tls, got {err:?}"
    );

    relay.shutdown();

    // 4. A legacy classical `HelloV4` peer is unconditionally REFUSED by a loopback v6 relay.
    let plain_relay = Arc::new(
        RelayServer::bind(loopback_relay_config())
            .await
            .expect("bind plaintext loopback relay for wire v6 test"),
    );
    let plain_addr = plain_relay.local_addr();
    let plain_runner = Arc::clone(&plain_relay);
    tokio::spawn(async move { plain_runner.run().await });

    let mut raw = TcpStream::connect(plain_addr)
        .await
        .expect("connect to loopback v6 relay");
    let RelayFrame::ChallengeV6(ch) = raw_read_frame(&mut raw).await else {
        panic!("expected ChallengeV6 from loopback relay");
    };
    let legacy_peer_id = PeerId::from_bytes([0x44; 32]);
    raw_write_frame(
        &mut raw,
        &RelayFrame::HelloV4 {
            peer_id: legacy_peer_id,
            pow: solve_challenge(&ch.pow, legacy_peer_id),
            relay_token: None,
            protocol_version: RELAY_PROTOCOL_VERSION_V4,
            peer_proof: vec![0xAA; 64],
        },
    )
    .await;
    let reply = raw_read_frame(&mut raw).await;
    assert_eq!(
        reply,
        RelayFrame::Rejected {
            reason: LEGACY_UNAUTHENTICATED_HELLO_REASON.to_owned(),
        }
    );
    plain_relay.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_iroh_transport_enforces_pq_only_kx_and_refuses_classical_peer() {
    let alpn = b"arxiph/test/pq-iroh-w16".to_vec();
    let cfg = TransportConfig {
        alpn: alpn.clone(),
        relay_urls: Vec::new(),
        enable_lan_discovery: false,
        discovery_period_secs: 3600,
    };
    let loopback = Some(SocketAddr::from(([127, 0, 0, 1], 0)));

    let server = Arc::new(
        IrohTransport::bind_with_addr(cfg.clone(), loopback)
            .await
            .expect("bind loopback IrohTransport server"),
    );
    assert_eq!(
        server.configured_kx_groups(),
        vec![NamedGroup::X25519MLKEM768],
        "IrohTransport must expose X25519MLKEM768-only key exchange with zero classical fallback"
    );
    let server_addr: PeerAddr = server.local_addr().await.expect("server local_addr");

    // 1. Classical-only raw iroh endpoint MUST fail handshake against `IrohTransport`.
    let classical_client = iroh::Endpoint::builder(iroh::endpoint::presets::Empty)
        .crypto_provider(classical_only_provider())
        .relay_mode(iroh::RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind classical iroh addr")
        .bind()
        .await
        .expect("bind classical iroh endpoint");

    let ep_id =
        iroh::EndpointId::from_bytes(server_addr.peer_id.as_bytes()).expect("valid endpoint id");
    let mut ep_addr = iroh::EndpointAddr::new(ep_id);
    for sock in &server_addr.direct_addrs {
        ep_addr = ep_addr.with_ip_addr(*sock);
    }

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let server_bg = Arc::clone(&server);
    let accept_task = tokio::spawn(async move {
        let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, server_bg.accept())
            .await
            .expect("server accept timeout")
            .expect("accept PQ peer");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        let msg = recv
            .read_chunk(1024)
            .await
            .expect("read ping")
            .expect("ping bytes");
        assert_eq!(msg, Bytes::from_static(b"arxiph-iroh-pq-ping"));
        send.write_chunk(Bytes::from_static(b"arxiph-iroh-pq-pong"))
            .await
            .expect("write pong");
        send.finish().await.expect("finish send");
        let _ = done_rx.await;
        let _ = conn.close(0, b"done").await;
    });

    let classical_res =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, classical_client.connect(ep_addr, &alpn))
            .await
            .expect("classical QUIC connect should fail promptly");
    assert!(
        classical_res.is_err(),
        "IrohTransport server MUST refuse a classical-only QUIC peer"
    );
    classical_client.close().await;

    // 2. A second `IrohTransport` client connects over PQ-only QUIC and exchanges a frame.
    let client = IrohTransport::bind_with_addr(cfg, loopback)
        .await
        .expect("bind loopback IrohTransport client");
    let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.connect(&server_addr))
        .await
        .expect("PQ client connect timeout")
        .expect("PQ client connect");
    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    send.write_chunk(Bytes::from_static(b"arxiph-iroh-pq-ping"))
        .await
        .expect("write ping");
    send.finish().await.expect("finish ping");
    let pong = recv
        .read_chunk(1024)
        .await
        .expect("read pong")
        .expect("pong bytes");
    assert_eq!(pong, Bytes::from_static(b"arxiph-iroh-pq-pong"));

    let _ = done_tx.send(());
    conn.close(0, b"done").await.expect("close client conn");
    client.close().await.expect("close client");
    accept_task.await.expect("join accept task");
    server.close().await.expect("close server");
}
