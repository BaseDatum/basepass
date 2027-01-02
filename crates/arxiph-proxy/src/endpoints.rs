// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Non-HTTP protocol endpoints on fixed stable localhost ports per vault.
//!
//! Security & operational invariants:
//! - Loopback-only listener addresses (`127.0.0.1` / `::1`).
//! - Zero synthetic `Always` grants: every connection authenticates a real, non-expired seat
//!   grant and passes `PolicyEngine::authorize_endpoint_use` before touching the vault or upstream.
//! - Rejects cross-protocol HTTP requests on Redis and mTLS sockets and non-pgwire traffic on
//!   Postgres sockets.
//! - Fixed stable port mapping persisted atomically with `0o600` permissions per vault.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::endpoints_mtls::handle_mtls_client;
use crate::endpoints_pg::handle_postgres_client;
use crate::endpoints_redis::handle_redis_client;
use crate::policy::{PolicyEngine, ProxyAuditAction, SeatGrant, SecretResolver};

pub use crate::endpoints_config::{
    EndpointProtocol, EndpointRuntimeState, EndpointTlsOverrides, ProtocolEndpointConfig,
    ProtocolEndpointStore,
};
pub use crate::endpoints_mtls::MTLS_AUTH_PREFIX;
pub use crate::endpoints_pg_wire::scram_sha256_step;

/// Manages the lifecycle of all fixed-port protocol endpoints for an unlocked vault.
pub struct ProtocolEndpointManager {
    statuses: BTreeMap<String, EndpointRuntimeState>,
    shutdown: Arc<Notify>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for ProtocolEndpointManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtocolEndpointManager")
            .field("statuses", &self.statuses)
            .finish()
    }
}

impl ProtocolEndpointManager {
    /// Start all enabled endpoints, detecting duplicate port collisions and OS `AddrInUse`
    /// collisions inline without aborting unrelated endpoints.
    pub async fn start_all(
        configs: &[ProtocolEndpointConfig],
        policy: Arc<PolicyEngine>,
        resolver: Arc<dyn SecretResolver>,
        tls_overrides: EndpointTlsOverrides,
    ) -> Self {
        let shutdown = Arc::new(Notify::new());
        let mut statuses = BTreeMap::new();
        let mut tasks = Vec::new();
        let mut claimed_addrs: HashSet<SocketAddr> = HashSet::new();

        for cfg in configs {
            if !cfg.enabled {
                statuses.insert(cfg.id.clone(), EndpointRuntimeState::Stopped);
                continue;
            }
            let bind_addr = match validate_endpoint_bind_addr(&cfg.local_host, cfg.local_port) {
                Ok(addr) => addr,
                Err(msg) => {
                    statuses.insert(cfg.id.clone(), EndpointRuntimeState::Error { message: msg });
                    continue;
                }
            };
            if cfg.local_port != 0 && !claimed_addrs.insert(bind_addr) {
                statuses.insert(
                    cfg.id.clone(),
                    EndpointRuntimeState::PortCollision {
                        port: cfg.local_port,
                        message: format!(
                            "Port {} is already assigned to another Arxiph endpoint on {}.",
                            cfg.local_port, cfg.local_host
                        ),
                    },
                );
                continue;
            }

            let listener = match TcpListener::bind(bind_addr).await {
                Ok(l) => l,
                Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                    statuses.insert(
                        cfg.id.clone(),
                        EndpointRuntimeState::PortCollision {
                            port: cfg.local_port,
                            message: format!(
                                "Port {} on {} is already in use by another process.",
                                cfg.local_port, cfg.local_host
                            ),
                        },
                    );
                    continue;
                }
                Err(err) => {
                    statuses.insert(
                        cfg.id.clone(),
                        EndpointRuntimeState::Error {
                            message: format!("Bind failed on {bind_addr}: {err}"),
                        },
                    );
                    continue;
                }
            };

            let actual_addr = match listener.local_addr() {
                Ok(a) => a,
                Err(err) => {
                    statuses.insert(
                        cfg.id.clone(),
                        EndpointRuntimeState::Error {
                            message: format!("Failed to inspect local address: {err}"),
                        },
                    );
                    continue;
                }
            };

            statuses.insert(
                cfg.id.clone(),
                EndpointRuntimeState::Listening {
                    bound_addr: actual_addr.to_string(),
                },
            );

            let cfg_clone = cfg.clone();
            let policy_clone = Arc::clone(&policy);
            let resolver_clone = Arc::clone(&resolver);
            let shutdown_rx = Arc::clone(&shutdown);
            let tls_clone = tls_overrides.clone();

            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.notified() => break,
                        res = listener.accept() => {
                            if let Ok((client, _)) = res {
                                let cfg = cfg_clone.clone();
                                let policy = Arc::clone(&policy_clone);
                                let resolver = Arc::clone(&resolver_clone);
                                let tls = tls_clone.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = handle_endpoint_client(
                                        client,
                                        &cfg,
                                        &policy,
                                        &resolver,
                                        &tls,
                                    ).await {
                                        tracing::debug!(
                                            endpoint = %cfg.name,
                                            protocol = cfg.protocol.label(),
                                            error = %err,
                                            "protocol endpoint session ended"
                                        );
                                    }
                                });
                            }
                        }
                    }
                }
            });
            tasks.push(handle);
        }

        Self {
            statuses,
            shutdown,
            tasks,
        }
    }

    #[must_use]
    pub fn statuses(&self) -> &BTreeMap<String, EndpointRuntimeState> {
        &self.statuses
    }

    #[must_use]
    pub fn bound_addr(&self, endpoint_id: &str) -> Option<SocketAddr> {
        match self.statuses.get(endpoint_id) {
            Some(EndpointRuntimeState::Listening { bound_addr }) => bound_addr.parse().ok(),
            _ => None,
        }
    }

    pub fn stop_all(mut self) {
        self.shutdown.notify_waiters();
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

impl Drop for ProtocolEndpointManager {
    fn drop(&mut self) {
        self.shutdown.notify_waiters();
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

fn validate_endpoint_bind_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let trimmed = host.trim();
    let ip: IpAddr = if trimmed.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        trimmed
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map_err(|_| format!("Invalid loopback host '{trimmed}'"))?
    };
    if !ip.is_loopback() {
        return Err(format!(
            "Protocol endpoints only listen on loopback addresses, refusing '{ip}'."
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

async fn handle_endpoint_client(
    client: TcpStream,
    cfg: &ProtocolEndpointConfig,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    tls: &EndpointTlsOverrides,
) -> Result<(), String> {
    match cfg.protocol {
        EndpointProtocol::Redis => handle_redis_client(client, cfg, policy, resolver, tls).await,
        EndpointProtocol::Postgres => {
            handle_postgres_client(client, cfg, policy, resolver, tls).await
        }
        EndpointProtocol::Mtls => handle_mtls_client(client, cfg, policy, resolver, tls).await,
    }
}

/// Returns `true` when `line` begins with an HTTP request line or `Host:` header (defense against
/// browser cross-protocol CSRF against local TCP endpoints).
pub(crate) fn is_http_request_prefix(line: &str) -> bool {
    let upper = line.trim_start().to_ascii_uppercase();
    upper.starts_with("GET ")
        || upper.starts_with("POST ")
        || upper.starts_with("PUT ")
        || upper.starts_with("DELETE ")
        || upper.starts_with("HEAD ")
        || upper.starts_with("OPTIONS ")
        || upper.starts_with("PATCH ")
        || upper.starts_with("CONNECT ")
        || upper.starts_with("TRACE ")
        || upper.starts_with("HOST:")
        || upper.contains(" HTTP/1.")
        || upper.contains(" HTTP/2")
}

/// Write a rejection reply, half-close the write side (`FIN`), and briefly drain any unread
/// client bytes before dropping the socket. On Windows Winsock2, closing a TCP socket while
/// unread bytes remain in the receive buffer sends TCP `RST` (`WSAECONNRESET`), which can
/// discard the just-flushed rejection message before the client reads it.
pub(crate) async fn reject_and_close(client: &mut TcpStream, message: &[u8]) {
    let _ = client.write_all(message).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
    let mut drain = [0u8; 512];
    let mut drained = 0usize;
    let _ = tokio::time::timeout(std::time::Duration::from_millis(50), async {
        while drained < 4096 {
            match client.read(&mut drain).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    })
    .await;
}

pub(crate) async fn read_crlf_line_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<String, String> {
    let mut buf = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while buf.len() < max_len {
        let n = reader
            .read(&mut b)
            .await
            .map_err(|e| format!("CRLF read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading line".to_owned());
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return String::from_utf8(buf).map_err(|_| "invalid UTF-8 in protocol line".to_owned());
        }
    }
    Err("protocol line exceeded maximum length".to_owned())
}

pub(crate) async fn connect_upstream_tls(
    cfg: &ProtocolEndpointConfig,
    tls: &EndpointTlsOverrides,
    client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    policy: &PolicyEngine,
    seat: &SeatGrant,
    method: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tls_policy = crate::tls::UpstreamTlsPolicy::from_level(tls.security_level, cfg.require_pq);
    let tls_cfg = build_client_tls_config(tls_policy, &tls.extra_root_certs_der, client_identity)?;
    let tcp = TcpStream::connect((cfg.upstream_host.as_str(), cfg.upstream_port))
        .await
        .map_err(|e| format!("upstream TCP connect error: {e}"))?;
    let sni_host = tls
        .server_name_overrides
        .get(&cfg.id)
        .map(String::as_str)
        .unwrap_or(&cfg.upstream_host);
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|e| format!("invalid TLS ServerName '{sni_host}': {e}"))?;
    let stream = match TlsConnector::from(tls_cfg).connect(server_name, tcp).await {
        Ok(stream) => stream,
        Err(err) => {
            let msg = crate::tls::format_upstream_tls_error(sni_host, tls_policy, &err);
            if tls_policy.is_strict() {
                policy.record_audit(
                    seat,
                    &cfg.name,
                    &cfg.upstream_host,
                    method,
                    "TLS",
                    ProxyAuditAction::BlockedClassicalTls,
                    &msg,
                );
            }
            return Err(msg);
        }
    };
    if let Some(group) = stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name())
    {
        policy.record_negotiated_tls(
            seat,
            &cfg.name,
            &cfg.upstream_host,
            method,
            "TLS",
            "Protocol Endpoint",
            group,
        );
    }
    Ok(stream)
}

pub(crate) fn build_client_tls_config(
    tls_policy: crate::tls::UpstreamTlsPolicy,
    extra_roots: &[CertificateDer<'static>],
    client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    if extra_roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        for cert in extra_roots {
            roots
                .add(cert.clone())
                .map_err(|e| format!("failed to add root cert: {e}"))?;
        }
    }
    let cfg = crate::tls::upstream_client_config(tls_policy, roots, client_identity)?;
    Ok(Arc::new(cfg))
}
