// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated Redis (`RESP AUTH`) protocol endpoint adapter.
//!
//! Security invariants:
//! - Never connects upstream or reads the vault before authenticating the local client via RESP
//!   or inline `AUTH` carrying the seat's proxy token.
//! - Rejects cross-protocol HTTP requests (`GET`/`POST`/`PUT`/etc. and `Host:`) immediately.
//! - Enforces real [`PolicyEngine`] grant lookup, expiry, endpoint scope, and owner approval.

use std::sync::Arc;
use std::time::Duration;

use arxiph_crypto::secret::ExposeSecret;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::endpoints::{
    EndpointTlsOverrides, ProtocolEndpointConfig, connect_upstream_tls, is_http_request_prefix,
    read_crlf_line_bounded,
};
use crate::policy::{PolicyEngine, ProxyAuditAction, SecretResolver};

const CLIENT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIS_BULK_LEN: usize = 4096;

enum RedisClientAuthError {
    CrossProtocolHttp,
    MissingAuth,
    InvalidSyntax(String),
    Io(String),
}

pub(crate) async fn handle_redis_client(
    mut client: TcpStream,
    cfg: &ProtocolEndpointConfig,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    tls: &EndpointTlsOverrides,
) -> Result<(), String> {
    // 1. Authenticate the local client BEFORE touching the vault or upstream Redis.
    let client_token = match tokio::time::timeout(
        CLIENT_AUTH_TIMEOUT,
        read_redis_client_auth_token(&mut client, &cfg.seat_id),
    )
    .await
    {
        Ok(Ok(tok)) => tok,
        Ok(Err(RedisClientAuthError::CrossProtocolHttp)) => {
            policy.record_unauthenticated_audit(
                &cfg.seat_id,
                &cfg.name,
                &cfg.upstream_host,
                "REDIS",
                "AUTH",
                ProxyAuditAction::BlockedUnauthorized,
                "rejected cross-protocol HTTP request on Redis endpoint",
            );
            let _ = client
                .write_all(b"-ERR cross-protocol HTTP request rejected\r\n")
                .await;
            let _ = client.flush().await;
            return Ok(());
        }
        Ok(Err(RedisClientAuthError::MissingAuth)) => {
            policy.record_unauthenticated_audit(
                &cfg.seat_id,
                &cfg.name,
                &cfg.upstream_host,
                "REDIS",
                "AUTH",
                ProxyAuditAction::BlockedUnauthorized,
                "local Redis client did not authenticate with seat token",
            );
            let _ = client
                .write_all(b"-NOAUTH Authentication required.\r\n")
                .await;
            let _ = client.flush().await;
            return Ok(());
        }
        Ok(Err(RedisClientAuthError::InvalidSyntax(msg))) => {
            let _ = client.write_all(format!("-ERR {msg}\r\n").as_bytes()).await;
            let _ = client.flush().await;
            return Ok(());
        }
        Ok(Err(RedisClientAuthError::Io(err))) => return Err(err),
        Err(_) => {
            let _ = client
                .write_all(b"-ERR authentication timed out\r\n")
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
            "REDIS",
            "AUTH",
            ProxyAuditAction::BlockedUnauthorized,
            "invalid, expired, or unknown seat proxy token on Redis endpoint",
        );
        let _ = client
            .write_all(b"-WRONGPASS invalid or expired Arxiph seat token\r\n")
            .await;
        let _ = client.flush().await;
        return Ok(());
    };
    drop(client_token);

    // 2. Enforce seat grant expiry, endpoint scope, and interactive owner approval.
    if let Err(reason) = policy
        .authorize_endpoint_use(&seat, &cfg.id, &cfg.name, &cfg.upstream_host, "REDIS")
        .await
    {
        let _ = client
            .write_all(format!("-ERR {reason}\r\n").as_bytes())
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
            "REDIS",
            "AUTH",
            ProxyAuditAction::BlockedLocked,
            "vault is locked",
        );
        let _ = client.write_all(b"-ERR Arxiph vault is locked\r\n").await;
        let _ = client.flush().await;
        return Ok(());
    }

    let secret = resolver.resolve(&cfg.secret_ref).map_err(|_| {
        "unable to resolve Redis secret".to_owned()
    })?;

    let mut auth_cmd = Zeroizing::new(String::new());
    if let Some(user) = cfg.username.as_deref().filter(|u| !u.is_empty()) {
        let pw = secret.expose_secret();
        auth_cmd.push_str(&format!(
            "*3\r\n$4\r\nAUTH\r\n${}\r\n{user}\r\n${}\r\n{pw}\r\n",
            user.len(),
            pw.len()
        ));
    } else {
        let pw = secret.expose_secret();
        auth_cmd.push_str(&format!("*2\r\n$4\r\nAUTH\r\n${}\r\n{pw}\r\n", pw.len()));
    }

    if cfg.upstream_tls {
        let mut up = connect_upstream_tls(cfg, tls, None, policy, &seat, "REDIS").await?;
        redis_auth_handshake(&mut up, auth_cmd.as_bytes()).await?;
        drop(auth_cmd);
        drop(secret);
        client
            .write_all(b"+OK\r\n")
            .await
            .map_err(|e| format!("Redis client OK write error: {e}"))?;
        client
            .flush()
            .await
            .map_err(|e| format!("Redis client OK flush error: {e}"))?;
        policy.record_audit(
            &seat,
            &cfg.name,
            &cfg.upstream_host,
            "REDIS",
            "AUTH",
            ProxyAuditAction::ProtocolAuthenticated,
            "authenticated Redis upstream over TLS",
        );
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    } else {
        let mut up = TcpStream::connect((cfg.upstream_host.as_str(), cfg.upstream_port))
            .await
            .map_err(|e| format!("Redis upstream connect error: {e}"))?;
        redis_auth_handshake(&mut up, auth_cmd.as_bytes()).await?;
        drop(auth_cmd);
        drop(secret);
        client
            .write_all(b"+OK\r\n")
            .await
            .map_err(|e| format!("Redis client OK write error: {e}"))?;
        client
            .flush()
            .await
            .map_err(|e| format!("Redis client OK flush error: {e}"))?;
        policy.record_audit(
            &seat,
            &cfg.name,
            &cfg.upstream_host,
            "REDIS",
            "AUTH",
            ProxyAuditAction::ProtocolAuthenticated,
            "authenticated Redis upstream",
        );
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
    }
    Ok(())
}

/// Read the client's first Redis command (byte-exact so pipelined commands remain intact) and
/// extract the seat proxy token from `AUTH <token>` or `AUTH <user> <token>`.
async fn read_redis_client_auth_token<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_seat_id: &str,
) -> Result<Zeroizing<String>, RedisClientAuthError> {
    let first_line = Zeroizing::new(
        read_crlf_line_bounded(reader, 1024)
            .await
            .map_err(RedisClientAuthError::Io)?,
    );
    if is_http_request_prefix(first_line.as_str()) {
        return Err(RedisClientAuthError::CrossProtocolHttp);
    }

    if let Some(count_str) = first_line.strip_prefix('*') {
        let count = count_str
            .parse::<usize>()
            .map_err(|_| RedisClientAuthError::InvalidSyntax("invalid RESP array".to_owned()))?;
        if count != 2 && count != 3 {
            return Err(RedisClientAuthError::MissingAuth);
        }
        let mut args: Vec<Zeroizing<String>> = Vec::with_capacity(count);
        for _ in 0..count {
            let len_line = read_crlf_line_bounded(reader, 64)
                .await
                .map_err(RedisClientAuthError::Io)?;
            let len_str = len_line.strip_prefix('$').ok_or_else(|| {
                RedisClientAuthError::InvalidSyntax("expected RESP bulk string".to_owned())
            })?;
            let bulk_len = len_str.parse::<usize>().map_err(|_| {
                RedisClientAuthError::InvalidSyntax("invalid RESP bulk length".to_owned())
            })?;
            if bulk_len > MAX_REDIS_BULK_LEN {
                return Err(RedisClientAuthError::InvalidSyntax(
                    "RESP bulk string too large".to_owned(),
                ));
            }
            let mut buf = Zeroizing::new(vec![0u8; bulk_len + 2]);
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| RedisClientAuthError::Io(format!("RESP bulk read error: {e}")))?;
            if !buf.ends_with(b"\r\n") {
                return Err(RedisClientAuthError::InvalidSyntax(
                    "malformed RESP bulk terminator".to_owned(),
                ));
            }
            buf.truncate(bulk_len);
            let s = String::from_utf8(buf.to_vec()).map_err(|_| {
                RedisClientAuthError::InvalidSyntax("non-UTF-8 RESP argument".to_owned())
            })?;
            args.push(Zeroizing::new(s));
        }

        if !args[0].eq_ignore_ascii_case("AUTH") {
            return Err(RedisClientAuthError::MissingAuth);
        }
        if args.len() == 2 {
            return Ok(args.pop().unwrap());
        }
        let user = &args[1];
        if !is_allowed_redis_local_user(user.as_str(), expected_seat_id) {
            return Err(RedisClientAuthError::InvalidSyntax(
                "unexpected Redis local AUTH username".to_owned(),
            ));
        }
        return Ok(args.pop().unwrap());
    }

    // Inline command fallback: accept ONLY `AUTH <token>` or `AUTH <user> <token>`.
    let parts: Vec<&str> = first_line.split_ascii_whitespace().collect();
    if parts.is_empty() || !parts[0].eq_ignore_ascii_case("AUTH") {
        return Err(RedisClientAuthError::MissingAuth);
    }
    match parts.as_slice() {
        [_, tok] => Ok(Zeroizing::new((*tok).to_owned())),
        [_, user, tok] => {
            if !is_allowed_redis_local_user(user, expected_seat_id) {
                return Err(RedisClientAuthError::InvalidSyntax(
                    "unexpected Redis local AUTH username".to_owned(),
                ));
            }
            Ok(Zeroizing::new((*tok).to_owned()))
        }
        _ => Err(RedisClientAuthError::InvalidSyntax(
            "wrong number of arguments for 'AUTH' command".to_owned(),
        )),
    }
}

fn is_allowed_redis_local_user(user: &str, expected_seat_id: &str) -> bool {
    user == expected_seat_id || user == "default" || user == "seat"
}

async fn redis_auth_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth_cmd: &[u8],
) -> Result<(), String> {
    stream
        .write_all(auth_cmd)
        .await
        .map_err(|e| format!("Redis AUTH write error: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Redis AUTH flush error: {e}"))?;
    let line = read_crlf_line_bounded(stream, 1024).await?;
    if line.starts_with("+OK") {
        Ok(())
    } else {
        Err(format!("Redis upstream AUTH rejected: {line}"))
    }
}
