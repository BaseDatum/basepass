// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated mTLS client-certificate protocol endpoint adapter.
//!
//! Security invariants:
//! - Requires a local prelude line `ARXIPH-AUTH <seat-token>\r\n` (or
//!   `ARXIPH-AUTH <seat-id> <seat-token>\r\n`) BEFORE touching the vault or upstream mTLS server.
//! - Rejects cross-protocol HTTP requests and unauthenticated streams immediately.
//! - Enforces real [`PolicyEngine`] grant lookup, expiry, endpoint scope, and owner approval.
//! - Replies `ARXIPH-OK\r\n` once authenticated and connected upstream, then relays transparently.

use std::sync::Arc;
use std::time::Duration;

use arxiph_crypto::secret::ExposeSecret;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Deserialize;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::endpoints::{
    EndpointTlsOverrides, ProtocolEndpointConfig, connect_upstream_tls, is_http_request_prefix,
    read_crlf_line_bounded,
};
use crate::policy::{PolicyEngine, ProxyAuditAction, SecretResolver};

/// Required local authentication prelude prefix on mTLS protocol endpoints.
pub const MTLS_AUTH_PREFIX: &str = "ARXIPH-AUTH ";

const CLIENT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
struct MtlsCredentialBundle {
    cert_pem: String,
    key_pem: String,
}

pub(crate) async fn handle_mtls_client(
    mut client: TcpStream,
    cfg: &ProtocolEndpointConfig,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    tls: &EndpointTlsOverrides,
) -> Result<(), String> {
    // 1. Read and validate local `ARXIPH-AUTH` prelude BEFORE touching vault or upstream.
    let line = match tokio::time::timeout(
        CLIENT_AUTH_TIMEOUT,
        read_crlf_line_bounded(&mut client, 512),
    )
    .await
    {
        Ok(Ok(l)) => Zeroizing::new(l),
        Ok(Err(err)) => {
            policy.record_unauthenticated_audit(
                &cfg.seat_id,
                &cfg.name,
                &cfg.upstream_host,
                "MTLS",
                "AUTH",
                ProxyAuditAction::BlockedUnauthorized,
                "missing ARXIPH-AUTH prelude on mTLS endpoint",
            );
            let _ = client
                .write_all(b"ARXIPH-ERR authentication required\r\n")
                .await;
            let _ = client.flush().await;
            return Err(err);
        }
        Err(_) => {
            let _ = client
                .write_all(b"ARXIPH-ERR authentication timed out\r\n")
                .await;
            let _ = client.flush().await;
            return Ok(());
        }
    };

    if is_http_request_prefix(line.as_str()) {
        policy.record_unauthenticated_audit(
            &cfg.seat_id,
            &cfg.name,
            &cfg.upstream_host,
            "MTLS",
            "AUTH",
            ProxyAuditAction::BlockedUnauthorized,
            "rejected cross-protocol HTTP request on mTLS endpoint",
        );
        let _ = client
            .write_all(b"ARXIPH-ERR cross-protocol HTTP request rejected\r\n")
            .await;
        let _ = client.flush().await;
        return Ok(());
    }

    let Some(rest) = line.strip_prefix(MTLS_AUTH_PREFIX) else {
        policy.record_unauthenticated_audit(
            &cfg.seat_id,
            &cfg.name,
            &cfg.upstream_host,
            "MTLS",
            "AUTH",
            ProxyAuditAction::BlockedUnauthorized,
            "missing ARXIPH-AUTH prefix on mTLS endpoint",
        );
        let _ = client
            .write_all(b"ARXIPH-ERR authentication required\r\n")
            .await;
        let _ = client.flush().await;
        return Ok(());
    };

    let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
    let client_token = match parts.as_slice() {
        [tok] => Zeroizing::new((*tok).to_owned()),
        [seat_id, tok] if *seat_id == cfg.seat_id.as_str() => Zeroizing::new((*tok).to_owned()),
        _ => {
            policy.record_unauthenticated_audit(
                &cfg.seat_id,
                &cfg.name,
                &cfg.upstream_host,
                "MTLS",
                "AUTH",
                ProxyAuditAction::BlockedUnauthorized,
                "malformed ARXIPH-AUTH prelude on mTLS endpoint",
            );
            let _ = client
                .write_all(b"ARXIPH-ERR invalid authentication header\r\n")
                .await;
            let _ = client.flush().await;
            return Ok(());
        }
    };

    let Some(seat) = policy.authenticate_seat_for_id(&cfg.seat_id, client_token.as_str()) else {
        policy.record_unauthenticated_audit(
            &cfg.seat_id,
            &cfg.name,
            &cfg.upstream_host,
            "MTLS",
            "AUTH",
            ProxyAuditAction::BlockedUnauthorized,
            "invalid, expired, or unknown seat proxy token on mTLS endpoint",
        );
        let _ = client
            .write_all(b"ARXIPH-ERR invalid or expired seat token\r\n")
            .await;
        let _ = client.flush().await;
        return Ok(());
    };
    drop(client_token);

    // 2. Enforce real seat grant expiry, endpoint scope, and interactive owner approval.
    if let Err(reason) = policy
        .authorize_endpoint_use(&seat, &cfg.id, &cfg.name, &cfg.upstream_host, "MTLS")
        .await
    {
        let _ = client
            .write_all(format!("ARXIPH-ERR {reason}\r\n").as_bytes())
            .await;
        let _ = client.flush().await;
        return Ok(());
    }

    // 3. Refuse when vault is locked.
    if resolver.is_locked() {
        policy.record_audit(
            &seat,
            &cfg.name,
            &cfg.upstream_host,
            "MTLS",
            "CONNECT",
            ProxyAuditAction::BlockedLocked,
            "vault is locked",
        );
        let _ = client
            .write_all(b"ARXIPH-ERR Arxiph vault is locked\r\n")
            .await;
        let _ = client.flush().await;
        return Ok(());
    }

    let secret = resolver.resolve(&cfg.secret_ref)?;
    let (certs, key) = parse_mtls_identity(secret.expose_secret())?;
    drop(secret);

    let mut up = connect_upstream_tls(cfg, tls, Some((certs, key)), policy, &seat, "MTLS").await?;
    client
        .write_all(b"ARXIPH-OK\r\n")
        .await
        .map_err(|e| format!("mTLS client OK write error: {e}"))?;
    client
        .flush()
        .await
        .map_err(|e| format!("mTLS client OK flush error: {e}"))?;

    policy.record_audit(
        &seat,
        &cfg.name,
        &cfg.upstream_host,
        "MTLS",
        "CONNECT",
        ProxyAuditAction::ProtocolAuthenticated,
        "authenticated upstream via vault mTLS client certificate",
    );
    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    Ok(())
}

fn parse_mtls_identity(
    raw: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let (cert_pem, key_pem) = if raw.trim_start().starts_with('{') {
        let parsed: MtlsCredentialBundle = serde_json::from_str(raw)
            .map_err(|e| format!("invalid mTLS JSON credential bundle: {e}"))?;
        (parsed.cert_pem, Zeroizing::new(parsed.key_pem))
    } else {
        (raw.to_owned(), Zeroizing::new(raw.to_owned()))
    };

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse mTLS client cert PEM: {e}"))?;
    if certs.is_empty() {
        return Err("mTLS credential bundle contained no client certificate".to_owned());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| format!("failed to parse mTLS client private key PEM: {e}"))?;
    Ok((certs, key))
}
