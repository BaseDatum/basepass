// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated Postgres (`pgwire` SCRAM-SHA-256 + cleartext) protocol endpoint adapter.
//!
//! Security invariants:
//! - Requires valid pgwire v3.0 `StartupMessage` (rejecting non-pgwire / HTTP requests).
//! - Challenges the local loopback client with `AuthenticationCleartextPassword` (`R`, code 3)
//!   and verifies the client's `PasswordMessage` (`p`) against the seat's proxy token in
//!   [`PolicyEngine`] BEFORE touching the vault or upstream Postgres.
//! - Enforces real seat grant expiry, endpoint scope, and interactive owner approval.

use std::sync::Arc;
use std::time::Duration;

use arxiph_crypto::secret::ExposeSecret;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::endpoints::{EndpointTlsOverrides, ProtocolEndpointConfig, build_client_tls_config};
use crate::endpoints_pg_wire::{
    build_pg_error_response, postgres_authenticate_upstream, read_pg_frontend_password,
    read_pg_startup, rewrite_pg_startup_user, write_pg_message,
};
use crate::policy::{PolicyEngine, ProxyAuditAction, SecretResolver};

const CLIENT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) async fn handle_postgres_client(
    mut client: TcpStream,
    cfg: &ProtocolEndpointConfig,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    tls: &EndpointTlsOverrides,
) -> Result<(), String> {
    // 1. Read initial pgwire startup (handling optional SSLRequest 80877103 with 'N').
    let startup_packet = tokio::time::timeout(CLIENT_AUTH_TIMEOUT, read_pg_startup(&mut client))
        .await
        .map_err(|_| "Postgres client startup timed out".to_owned())??;

    // 2. Authenticate the local loopback client with AuthenticationCleartextPassword BEFORE
    //    touching the vault or upstream Postgres.
    write_pg_message(&mut client, b'R', &[0, 0, 0, 3]).await?;
    let client_token =
        match tokio::time::timeout(CLIENT_AUTH_TIMEOUT, read_pg_frontend_password(&mut client))
            .await
        {
            Ok(Ok(tok)) => tok,
            Ok(Err(err)) => {
                policy.record_unauthenticated_audit(
                    &cfg.seat_id,
                    &cfg.name,
                    &cfg.upstream_host,
                    "POSTGRES",
                    "AUTH",
                    ProxyAuditAction::BlockedUnauthorized,
                    &err,
                );
                let err_pkt = build_pg_error_response(
                    "FATAL",
                    "28P01",
                    "Arxiph seat authentication required",
                );
                let _ = client.write_all(&err_pkt).await;
                let _ = client.flush().await;
                return Ok(());
            }
            Err(_) => {
                let err_pkt = build_pg_error_response(
                    "FATAL",
                    "28P01",
                    "Arxiph seat authentication timed out",
                );
                let _ = client.write_all(&err_pkt).await;
                let _ = client.flush().await;
                return Ok(());
            }
        };

    let Some(seat) = policy.authenticate_seat_for_id(&cfg.seat_id, client_token.as_str()) else {
        policy.record_unauthenticated_audit(
            &cfg.seat_id,
            &cfg.name,
            &cfg.upstream_host,
            "POSTGRES",
            "AUTH",
            ProxyAuditAction::BlockedUnauthorized,
            "invalid, expired, or unknown seat proxy token on Postgres endpoint",
        );
        let err_pkt =
            build_pg_error_response("FATAL", "28P01", "Arxiph seat authentication failed");
        let _ = client.write_all(&err_pkt).await;
        let _ = client.flush().await;
        return Ok(());
    };
    drop(client_token);

    // 3. Enforce real seat grant expiry, endpoint scope, and interactive owner approval.
    if let Err(reason) = policy
        .authorize_endpoint_use(&seat, &cfg.id, &cfg.name, &cfg.upstream_host, "POSTGRES")
        .await
    {
        let err_pkt = build_pg_error_response("FATAL", "28000", &reason);
        let _ = client.write_all(&err_pkt).await;
        let _ = client.flush().await;
        return Ok(());
    }

    // 4. Refuse when vault is locked.
    if resolver.is_locked() {
        policy.record_audit(
            &seat,
            &cfg.name,
            &cfg.upstream_host,
            "POSTGRES",
            "STARTUP",
            ProxyAuditAction::BlockedLocked,
            "vault is locked",
        );
        let err_pkt = build_pg_error_response("FATAL", "28000", "Arxiph vault is locked");
        let _ = client.write_all(&err_pkt).await;
        let _ = client.flush().await;
        return Ok(());
    }

    let secret = match resolver.resolve(&cfg.secret_ref) {
        Ok(s) => s,
        Err(err) => {
            let err_pkt = build_pg_error_response("FATAL", "28000", &err);
            let _ = client.write_all(&err_pkt).await;
            return Ok(());
        }
    };

    let outgoing_startup = rewrite_pg_startup_user(&startup_packet, cfg.username.as_deref());

    if cfg.upstream_tls {
        let mut tcp = TcpStream::connect((cfg.upstream_host.as_str(), cfg.upstream_port))
            .await
            .map_err(|e| format!("Postgres upstream connect error: {e}"))?;
        tcp.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])
            .await
            .map_err(|e| format!("Postgres upstream SSLRequest error: {e}"))?;
        let mut reply = [0u8; 1];
        tcp.read_exact(&mut reply)
            .await
            .map_err(|e| format!("Postgres upstream SSLRequest reply error: {e}"))?;
        if reply[0] != b'S' {
            return Err("Postgres upstream declined TLS".to_owned());
        }
        let tls_policy =
            crate::tls::UpstreamTlsPolicy::from_level(tls.security_level, cfg.require_pq);
        let tls_cfg = build_client_tls_config(tls_policy, &tls.extra_root_certs_der, None)?;
        let sni_host = tls
            .server_name_overrides
            .get(&cfg.id)
            .map(String::as_str)
            .unwrap_or(&cfg.upstream_host);
        let server_name = ServerName::try_from(sni_host.to_owned())
            .map_err(|e| format!("invalid SNI '{sni_host}': {e}"))?;
        let mut up = match TlsConnector::from(tls_cfg).connect(server_name, tcp).await {
            Ok(stream) => stream,
            Err(err) => {
                let msg = crate::tls::format_upstream_tls_error(sni_host, tls_policy, &err);
                if tls_policy.is_strict() {
                    policy.record_audit(
                        &seat,
                        &cfg.name,
                        &cfg.upstream_host,
                        "POSTGRES",
                        "TLS",
                        ProxyAuditAction::BlockedClassicalTls,
                        &msg,
                    );
                }
                return Err(msg);
            }
        };
        if let Some(group) = up
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name())
        {
            policy.record_negotiated_tls(
                &seat,
                &cfg.name,
                &cfg.upstream_host,
                "POSTGRES",
                "TLS",
                "Postgres Endpoint",
                group,
            );
        }
        postgres_authenticate_upstream(
            &mut client,
            &mut up,
            &outgoing_startup,
            secret.expose_secret(),
        )
        .await?;
        drop(secret);
        policy.record_audit(
            &seat,
            &cfg.name,
            &cfg.upstream_host,
            "POSTGRES",
            "SCRAM-SHA-256",
            ProxyAuditAction::ProtocolAuthenticated,
            "authenticated Postgres upstream over TLS",
        );
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    } else {
        let mut up = TcpStream::connect((cfg.upstream_host.as_str(), cfg.upstream_port))
            .await
            .map_err(|e| format!("Postgres upstream connect error: {e}"))?;
        postgres_authenticate_upstream(
            &mut client,
            &mut up,
            &outgoing_startup,
            secret.expose_secret(),
        )
        .await?;
        drop(secret);
        policy.record_audit(
            &seat,
            &cfg.name,
            &cfg.upstream_host,
            "POSTGRES",
            "SCRAM-SHA-256",
            ProxyAuditAction::ProtocolAuthenticated,
            "authenticated Postgres upstream",
        );
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    }

    Ok(())
}
