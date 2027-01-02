// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Loopback-only local outbound HTTP(S) proxy (`127.0.0.1:7461` default).
//!
//! Data plane behavior:
//! - Loopback-only bind validation (rejects non-loopback interfaces).
//! - Per-seat `Proxy-Authorization: Basic` authentication (`http://seat:<token>@127.0.0.1:7461`),
//!   rejecting expired or revoked grants.
//! - Blind TCP `CONNECT` tunneling for hosts without a matching secret rule (zero TLS interception),
//!   with post-DNS SSRF blocking of loopback, private (RFC 1918 / ULA), and link-local (IMDS) IPs.
//! - Selective TLS MITM via [`LocalCa`] ONLY for `(host, port)` pairs with a configured rule.
//! - Strict HTTPS-only, `(scheme, host, port, path)`-bound injection (`Header`, `Basic`,
//!   `QueryParam`, `ReplaceRef`, `AwsSigV4` with pinned region/service scope) and `Host` header
//!   validation against domain fronting.
//! - Plaintext HTTP secret injection or `cx://` reference transmission is refused (`403 Forbidden`).
//! - Defense-in-depth scrubbing of BOTH response headers (`Location`, `Set-Cookie`, etc.) and body,
//!   stripping `Accept-Encoding` (sending `identity`) and failing closed on compressed responses.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use url::Url;

use crate::ca::LocalCa;
use crate::http_forward::forward_http_request;
use crate::http_proxy_config::UpstreamTlsRouter;
use crate::http_wire::{
    HttpMessage, extract_proxy_basic_token, parse_authority, read_http_message,
    write_simple_http_response,
};
use crate::policy::{PolicyEngine, ProxyAuditAction, SecretResolver};
use crate::ssrf::{UpstreamConnectError, connect_upstream_tcp};

pub use crate::http_inject::scan_cx_refs_in_str;
pub use crate::http_proxy_config::{OutboundProxyConfig, validate_proxy_bind_input};

/// Running local outbound proxy handle. Dropping or calling [`OutboundProxyHandle::stop`]
/// closes the listener cleanly.
pub struct OutboundProxyHandle {
    bound_addr: SocketAddr,
    shutdown: Arc<Notify>,
    task: JoinHandle<()>,
}

impl std::fmt::Debug for OutboundProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundProxyHandle")
            .field("bound_addr", &self.bound_addr)
            .finish()
    }
}

impl OutboundProxyHandle {
    /// Start the local outbound proxy on a validated loopback address.
    pub async fn start(
        config: OutboundProxyConfig,
        ca: Arc<LocalCa>,
        policy: Arc<PolicyEngine>,
        resolver: Arc<dyn SecretResolver>,
    ) -> Result<Self, String> {
        if !config.bind_addr.ip().is_loopback() {
            return Err(format!(
                "Outbound proxy only binds to loopback addresses, got '{}'",
                config.bind_addr.ip()
            ));
        }

        let upstream_tls = Arc::new(UpstreamTlsRouter::build(&config)?);
        let listener = TcpListener::bind(config.bind_addr).await.map_err(|err| {
            format!(
                "Failed to bind outbound proxy on {}: {err}",
                config.bind_addr
            )
        })?;
        let bound_addr = listener
            .local_addr()
            .map_err(|err| format!("Failed to inspect proxy bound address: {err}"))?;

        let shutdown = Arc::new(Notify::new());
        let shutdown_rx = Arc::clone(&shutdown);
        let overrides = Arc::new(config.upstream_addr_overrides);

        tracing::info!(addr = %bound_addr, "started local outbound HTTP(S) proxy");

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.notified() => {
                        tracing::info!(addr = %bound_addr, "stopping local outbound HTTP(S) proxy");
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let ca = Arc::clone(&ca);
                                let policy = Arc::clone(&policy);
                                let resolver = Arc::clone(&resolver);
                                let upstream_tls = Arc::clone(&upstream_tls);
                                let overrides = Arc::clone(&overrides);
                                tokio::spawn(async move {
                                    if let Err(err) = handle_client_connection(
                                        stream,
                                        ca,
                                        policy,
                                        resolver,
                                        upstream_tls,
                                        overrides,
                                    ).await {
                                        tracing::debug!(error = %err, "proxy client connection ended");
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "proxy accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            bound_addr,
            shutdown,
            task,
        })
    }

    /// Actual local socket address the proxy is listening on.
    #[must_use]
    pub const fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Stop the proxy listener task cleanly.
    pub fn stop(self) {
        self.shutdown.notify_waiters();
        self.task.abort();
    }
}

impl Drop for OutboundProxyHandle {
    fn drop(&mut self) {
        self.shutdown.notify_waiters();
        self.task.abort();
    }
}

async fn handle_client_connection(
    mut client: TcpStream,
    ca: Arc<LocalCa>,
    policy: Arc<PolicyEngine>,
    resolver: Arc<dyn SecretResolver>,
    upstream_tls: Arc<UpstreamTlsRouter>,
    overrides: Arc<HashMap<String, SocketAddr>>,
) -> Result<(), String> {
    let Some(first_req) = read_http_message(&mut client, false).await? else {
        return Ok(());
    };

    // Authenticate per-seat Basic proxy token (rejecting expired/revoked seats).
    let token = extract_proxy_basic_token(&first_req.headers);
    let Some(grant) = token
        .as_deref()
        .and_then(|t| policy.authenticate_seat(t.as_str()))
    else {
        write_simple_http_response(
            &mut client,
            "407 Proxy Authentication Required",
            &[("Proxy-Authenticate", "Basic realm=\"Arxiph Proxy\"")],
            "Valid non-expired Arxiph seat proxy token required.",
        )
        .await?;
        return Ok(());
    };

    let mut parts = first_req.start_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_authority(target, 443) {
            Ok(hp) => hp,
            Err(err) => {
                write_simple_http_response(&mut client, "400 Bad Request", &[], &err).await?;
                return Ok(());
            }
        };
        if !policy.has_rule_for_host_and_port(&host, port) {
            // Blind CONNECT tunnel: never decrypt TLS for hosts without a matching (host, port) rule,
            // but strictly enforce SSRF IP blocking before connecting upstream.
            let mut upstream = match connect_upstream_tcp(&host, port, &overrides).await {
                Ok(stream) => stream,
                Err(UpstreamConnectError::SsrfBlocked(reason)) => {
                    policy.record_audit(
                        &grant,
                        "connect_tunnel",
                        &host,
                        "CONNECT",
                        &format!("{host}:{port}"),
                        ProxyAuditAction::BlockedUnauthorized,
                        &reason,
                    );
                    write_simple_http_response(&mut client, "403 Forbidden", &[], &reason).await?;
                    return Ok(());
                }
                Err(UpstreamConnectError::ConnectFailed(err)) => {
                    write_simple_http_response(&mut client, "502 Bad Gateway", &[], &err).await?;
                    return Err(err);
                }
            };
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|e| format!("CONNECT 200 write error: {e}"))?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }

        // Selective TLS MITM for (host, port) with a rule, using the per-vault LocalCa.
        let server_cfg = ca
            .server_config_for_host(&host)
            .map_err(|e| format!("CA leaf mint failed for '{host}': {e}"))?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| format!("CONNECT 200 write error: {e}"))?;

        let acceptor = TlsAcceptor::from(server_cfg);
        let mut tls_client = acceptor
            .accept(client)
            .await
            .map_err(|e| format!("client TLS handshake failed for '{host}': {e}"))?;

        if let Some(inner_req) = read_http_message(&mut tls_client, false).await? {
            forward_http_request(
                &mut tls_client,
                inner_req,
                &grant,
                &host,
                port,
                true,
                &policy,
                &resolver,
                &upstream_tls,
                &overrides,
            )
            .await?;
        }
        return Ok(());
    }

    // Plain HTTP proxy request (never eligible for secret injection).
    if target.starts_with("https://") {
        write_simple_http_response(
            &mut client,
            "400 Bad Request",
            &[],
            "Use HTTP CONNECT for HTTPS destinations.",
        )
        .await?;
        return Ok(());
    }
    let (host, port, rel_target) = if target.starts_with("http://") {
        let parsed =
            Url::parse(target).map_err(|e| format!("invalid proxy URL '{target}': {e}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "proxy URL missing host".to_owned())?
            .to_owned();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut rel = parsed.path().to_owned();
        if let Some(q) = parsed.query() {
            rel.push('?');
            rel.push_str(q);
        }
        (host, port, rel)
    } else {
        let host_hdr = first_req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| "HTTP request missing Host header".to_owned())?;
        let (h, p) = parse_authority(host_hdr, 80)?;
        (h, p, target.to_owned())
    };

    let normalized_req = HttpMessage {
        start_line: format!("{method} {rel_target} {version}"),
        headers: first_req.headers,
        body: first_req.body,
    };

    forward_http_request(
        &mut client,
        normalized_req,
        &grant,
        &host,
        port,
        false,
        &policy,
        &resolver,
        &upstream_tls,
        &overrides,
    )
    .await
}
