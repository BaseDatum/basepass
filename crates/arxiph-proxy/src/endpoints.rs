// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Non-HTTP protocol endpoints on fixed stable localhost ports per vault.
//!
//! Supported adapters:
//! - **Redis:** authenticates upstream via RESP `AUTH` (with optional ACL username) using the
//!   vault secret, then relays bytes transparently so local clients connect with no password.
//! - **Postgres (`pgwire`):** accepts local client `StartupMessage` (refusing loopback TLS
//!   `SSLRequest` with `'N'`), authenticates upstream using full RFC 5802 `SCRAM-SHA-256` (or
//!   cleartext fallback), and relays bytes transparently.
//! - **mTLS:** resolves client certificate + private key PEM from the vault, opens an upstream
//!   mTLS connection via `rustls`, and relays bytes transparently.
//!
//! Security & operational invariants:
//! - Loopback-only listener addresses (`127.0.0.1` / `::1`).
//! - Fixed stable port mapping persisted per vault across restarts.
//! - Port collisions reported inline (`EndpointRuntimeState::PortCollision`).
//! - While the vault is locked, connections are refused with a clear protocol-native error and
//!   recorded in [`ProxyAuditLog`].

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arxiph_crypto::secret::ExposeSecret;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac as _};
use pbkdf2::pbkdf2_hmac;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::policy::{PolicyEngine, ProxyAuditAction, SeatGrant, SecretResolver};

type HmacSha256 = Hmac<Sha256>;

/// Supported non-HTTP protocol endpoint adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointProtocol {
    Redis,
    Postgres,
    Mtls,
}

impl EndpointProtocol {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Redis => "Redis",
            Self::Postgres => "Postgres",
            Self::Mtls => "mTLS",
        }
    }

    #[must_use]
    pub const fn default_local_port(self) -> u16 {
        match self {
            Self::Redis => 16379,
            Self::Postgres => 15432,
            Self::Mtls => 18443,
        }
    }
}

/// Persisted configuration for one fixed-port local protocol endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolEndpointConfig {
    pub id: String,
    pub name: String,
    pub protocol: EndpointProtocol,
    pub local_host: String,
    pub local_port: u16,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub upstream_tls: bool,
    /// `cx://<vault>/<item>/<field>` reference for password or mTLS client cert/key bundle.
    pub secret_ref: String,
    pub username: Option<String>,
    pub database: Option<String>,
    pub seat_id: String,
    pub enabled: bool,
    /// Per-endpoint toggle requiring post-quantum ML-KEM key exchange even when the vault is in
    /// `Standard` mode (refuses classical-only upstream TLS peers when `true`).
    #[serde(default)]
    pub require_pq: bool,
}

impl ProtocolEndpointConfig {
    /// Human-readable local connection hint (never contains secrets).
    #[must_use]
    pub fn local_connection_uri(&self) -> String {
        match self.protocol {
            EndpointProtocol::Redis => format!("redis://{}:{}", self.local_host, self.local_port),
            EndpointProtocol::Postgres => {
                let db = self.database.as_deref().unwrap_or("app");
                format!("postgres://{}:{}/{db}", self.local_host, self.local_port)
            }
            EndpointProtocol::Mtls => format!("tcp://{}:{}", self.local_host, self.local_port),
        }
    }
}

/// Runtime status reported per configured protocol endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EndpointRuntimeState {
    Stopped,
    Listening { bound_addr: String },
    PortCollision { port: u16, message: String },
    Error { message: String },
}

/// Per-vault persistence store for fixed protocol endpoint configs so ports survive restarts.
pub struct ProtocolEndpointStore;

impl ProtocolEndpointStore {
    #[must_use]
    pub fn path_for_vault(data_dir: &Path, vault_id: &str) -> PathBuf {
        let digest = arxiph_crypto::keyed_domain_digest(
            "arxiph.v1.protocol-endpoints.vault",
            vault_id.as_bytes(),
        );
        let mut hex = String::with_capacity(16);
        for b in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        data_dir.join(format!("protocol-endpoints-{hex}.json"))
    }

    pub fn load(data_dir: &Path, vault_id: &str) -> Result<Vec<ProtocolEndpointConfig>, String> {
        let path = Self::path_for_vault(data_dir, vault_id);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid protocol endpoints JSON: {e}"))
    }

    pub fn save(
        data_dir: &Path,
        vault_id: &str,
        configs: &[ProtocolEndpointConfig],
    ) -> Result<PathBuf, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed to create data dir {}: {e}", data_dir.display()))?;
        let path = Self::path_for_vault(data_dir, vault_id);
        let json = serde_json::to_string_pretty(configs)
            .map_err(|e| format!("failed to serialize protocol endpoints: {e}"))?;
        fs::write(&path, json.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(path)
    }
}

/// Optional TLS overrides for hermetic loopback tests (custom upstream server root CAs and
/// post-quantum TLS security level).
#[derive(Clone)]
pub struct EndpointTlsOverrides {
    /// Custom root CA DER certificates trusted when opening upstream TLS/mTLS connections.
    pub extra_root_certs_der: Vec<CertificateDer<'static>>,
    /// Optional SNI override per endpoint id.
    pub server_name_overrides: BTreeMap<String, String>,
    /// Post-quantum TLS 1.3 security level enforced on upstream connections (never falls back to
    /// classical-only key exchange).
    pub security_level: arxiph_crypto::SecurityLevel,
}

impl Default for EndpointTlsOverrides {
    fn default() -> Self {
        Self {
            extra_root_certs_der: Vec::new(),
            server_name_overrides: BTreeMap::new(),
            security_level: arxiph_crypto::SecurityLevel::Standard,
        }
    }
}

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

fn synthetic_seat_grant(seat_id: &str) -> SeatGrant {
    SeatGrant {
        seat_id: seat_id.to_owned(),
        seat_label: seat_id.to_owned(),
        proxy_token: arxiph_crypto::secret::secret_string(String::new()),
        rule_ids: Vec::new(),
        approval_mode: crate::policy::ApprovalMode::Always,
        expires_at_unix_secs: None,
    }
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

// ---------------------------------------------------------------------------
// Redis Adapter (RESP AUTH)
// ---------------------------------------------------------------------------

async fn handle_redis_client(
    mut client: TcpStream,
    cfg: &ProtocolEndpointConfig,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    tls: &EndpointTlsOverrides,
) -> Result<(), String> {
    let seat = synthetic_seat_grant(&cfg.seat_id);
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

    let secret = resolver.resolve(&cfg.secret_ref).map_err(|err| {
        let _ = err;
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
    let line = read_crlf_line(stream).await?;
    if line.starts_with("+OK") {
        Ok(())
    } else {
        Err(format!("Redis upstream AUTH rejected: {line}"))
    }
}

async fn read_crlf_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while buf.len() < 1024 {
        let n = reader
            .read(&mut b)
            .await
            .map_err(|e| format!("CRLF read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading Redis response".to_owned());
        }
        buf.push(b[0]);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return String::from_utf8(buf)
                .map_err(|_| "invalid UTF-8 in Redis response".to_owned());
        }
    }
    Err("Redis response line too long".to_owned())
}

// ---------------------------------------------------------------------------
// Postgres pgwire Adapter (SCRAM-SHA-256 + Cleartext)
// ---------------------------------------------------------------------------

async fn handle_postgres_client(
    mut client: TcpStream,
    cfg: &ProtocolEndpointConfig,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    tls: &EndpointTlsOverrides,
) -> Result<(), String> {
    let seat = synthetic_seat_grant(&cfg.seat_id);

    // Read initial pgwire startup (handling optional SSLRequest 80877103 with 'N').
    let startup_packet = loop {
        let mut len_buf = [0u8; 4];
        client
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("Postgres client startup length read: {e}"))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if !(8..=65_536).contains(&len) {
            return Err(format!("invalid Postgres startup packet length {len}"));
        }
        let mut body = vec![0u8; len - 4];
        client
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("Postgres client startup body read: {e}"))?;
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        if code == 80_877_103 {
            // SSLRequest on loopback: decline TLS locally.
            client
                .write_all(b"N")
                .await
                .map_err(|e| format!("Postgres SSL decline write error: {e}"))?;
            continue;
        }
        let mut full = Vec::with_capacity(len);
        full.extend_from_slice(&len_buf);
        full.extend_from_slice(&body);
        break full;
    };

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

    // Optionally rewrite StartupMessage `user` parameter if endpoint config pins a username.
    let outgoing_startup = rewrite_pg_startup_user(&startup_packet, cfg.username.as_deref());

    if cfg.upstream_tls {
        let mut tcp = TcpStream::connect((cfg.upstream_host.as_str(), cfg.upstream_port))
            .await
            .map_err(|e| format!("Postgres upstream connect error: {e}"))?;
        // pgwire SSLRequest: length=8, code=80877103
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

async fn postgres_authenticate_upstream<C, U>(
    client: &mut C,
    upstream: &mut U,
    startup_packet: &[u8],
    password: &str,
) -> Result<(), String>
where
    C: AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    upstream
        .write_all(startup_packet)
        .await
        .map_err(|e| format!("Postgres upstream startup write error: {e}"))?;
    upstream
        .flush()
        .await
        .map_err(|e| format!("Postgres upstream startup flush error: {e}"))?;

    let mut client_nonce = String::new();
    let mut client_first_bare = String::new();
    let mut expected_server_sig: Option<Zeroizing<Vec<u8>>> = None;

    loop {
        let (msg_type, payload) = read_pg_backend_message(upstream).await?;
        match msg_type {
            b'R' => {
                if payload.len() < 4 {
                    return Err("truncated Postgres Authentication message".to_owned());
                }
                let auth_code =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match auth_code {
                    0 => {
                        // AuthenticationOk: forward to local client and start transparent relay.
                        write_pg_message(client, b'R', &payload).await?;
                        return Ok(());
                    }
                    3 => {
                        // AuthenticationCleartextPassword
                        let mut pw_payload = Zeroizing::new(password.as_bytes().to_vec());
                        pw_payload.push(0);
                        write_pg_message(upstream, b'p', &pw_payload).await?;
                    }
                    10 => {
                        // AuthenticationSASL: parse null-terminated mechanisms.
                        let mechs = std::str::from_utf8(&payload[4..]).unwrap_or("");
                        if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
                            return Err(format!(
                                "Postgres upstream does not offer SCRAM-SHA-256 (offered: {mechs})"
                            ));
                        }
                        let mut nonce_bytes = [0u8; 18];
                        getrandom::fill(&mut nonce_bytes)
                            .map_err(|e| format!("RNG error for SCRAM nonce: {e}"))?;
                        client_nonce = STANDARD.encode(nonce_bytes);
                        client_first_bare = format!("n=,r={client_nonce}");
                        let client_first = format!("n,,{client_first_bare}");
                        let mut sasl_init = Vec::new();
                        sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
                        sasl_init.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
                        sasl_init.extend_from_slice(client_first.as_bytes());
                        write_pg_message(upstream, b'p', &sasl_init).await?;
                    }
                    11 => {
                        // AuthenticationSASLContinue
                        let server_first = std::str::from_utf8(&payload[4..])
                            .map_err(|_| "invalid UTF-8 in SCRAM server-first".to_owned())?;
                        let (client_final, server_sig) = scram_sha256_step(
                            password,
                            &client_nonce,
                            &client_first_bare,
                            server_first,
                        )?;
                        expected_server_sig = Some(server_sig);
                        write_pg_message(upstream, b'p', client_final.as_bytes()).await?;
                    }
                    12 => {
                        // AuthenticationSASLFinal
                        let server_final = std::str::from_utf8(&payload[4..])
                            .map_err(|_| "invalid UTF-8 in SCRAM server-final".to_owned())?;
                        let v_b64 = server_final
                            .split(',')
                            .find_map(|part| part.strip_prefix("v="))
                            .ok_or_else(|| "SCRAM server-final missing verifier v=".to_owned())?;
                        let got_sig = STANDARD
                            .decode(v_b64.trim())
                            .map_err(|_| "invalid base64 in SCRAM server verifier".to_owned())?;
                        let exp_sig = expected_server_sig
                            .as_ref()
                            .ok_or_else(|| "unexpected SCRAM server-final".to_owned())?;
                        if got_sig.len() != exp_sig.len()
                            || !bool::from(got_sig.as_slice().ct_eq(exp_sig.as_slice()))
                        {
                            return Err("SCRAM-SHA-256 server signature mismatch".to_owned());
                        }
                    }
                    other => {
                        return Err(format!(
                            "unsupported Postgres upstream auth method code {other}"
                        ));
                    }
                }
            }
            b'E' => {
                // Forward server error cleanly to client.
                write_pg_message(client, b'E', &payload).await?;
                return Err("Postgres upstream rejected authentication".to_owned());
            }
            other => {
                // Forward any early server message cleanly.
                write_pg_message(client, other, &payload).await?;
            }
        }
    }
}

/// Compute RFC 5802 SCRAM-SHA-256 `client-final-message` and expected `ServerSignature`.
pub fn scram_sha256_step(
    password: &str,
    client_nonce: &str,
    client_first_bare: &str,
    server_first: &str,
) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    let mut full_nonce = None;
    let mut salt_b64 = None;
    let mut iterations = None;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            full_nonce = Some(v);
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = Some(v);
        } else if let Some(v) = part.strip_prefix("i=") {
            iterations = v.parse::<u32>().ok();
        }
    }
    let full_nonce = full_nonce.ok_or_else(|| "SCRAM server-first missing nonce".to_owned())?;
    if !full_nonce.starts_with(client_nonce) || full_nonce.len() <= client_nonce.len() {
        return Err("SCRAM server nonce does not extend client nonce".to_owned());
    }
    let salt_b64 = salt_b64.ok_or_else(|| "SCRAM server-first missing salt".to_owned())?;
    let salt = STANDARD
        .decode(salt_b64)
        .map_err(|_| "SCRAM invalid salt base64".to_owned())?;
    let iter = iterations.ok_or_else(|| "SCRAM server-first missing iterations".to_owned())?;
    if iter == 0 {
        return Err("SCRAM iteration count must be positive".to_owned());
    }

    let mut salted_password = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<pbkdf2::sha2::Sha256>(password.as_bytes(), &salt, iter, &mut *salted_password);

    let client_key = hmac_sha256(&*salted_password, b"Client Key");
    let stored_key = Sha256::digest(*client_key);

    let client_final_without_proof = format!("c=biws,r={full_nonce}");
    let auth_message = format!("{client_first_bare},{server_first},{client_final_without_proof}");

    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
    let mut client_proof = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        client_proof[i] = client_key[i] ^ client_sig[i];
    }

    let server_key = hmac_sha256(&*salted_password, b"Server Key");
    let server_sig = hmac_sha256(&*server_key, auth_message.as_bytes());

    let proof_b64 = STANDARD.encode(*client_proof);
    let client_final = format!("{client_final_without_proof},p={proof_b64}");
    Ok((client_final, Zeroizing::new(server_sig.to_vec())))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as MacExt>::from_key(key);
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&out);
    arr
}

trait MacExt: Sized {
    fn from_key(key: &[u8]) -> Self;
}

impl MacExt for HmacSha256 {
    fn from_key(key: &[u8]) -> Self {
        HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size")
    }
}

async fn read_pg_backend_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 5];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|e| format!("Postgres backend message header read: {e}"))?;
    let msg_type = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(4..=4 * 1024 * 1024).contains(&len) {
        return Err(format!("invalid Postgres backend message length {len}"));
    }
    let mut payload = vec![0u8; len - 4];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("Postgres backend message body read: {e}"))?;
    Ok((msg_type, payload))
}

async fn write_pg_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg_type: u8,
    payload: &[u8],
) -> Result<(), String> {
    let len = (payload.len() + 4) as u32;
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(msg_type);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    writer
        .write_all(&buf)
        .await
        .map_err(|e| format!("Postgres message write error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("Postgres message flush error: {e}"))
}

fn build_pg_error_response(severity: &str, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(b'S');
    payload.extend_from_slice(severity.as_bytes());
    payload.push(0);
    payload.push(b'C');
    payload.extend_from_slice(sqlstate.as_bytes());
    payload.push(0);
    payload.push(b'M');
    payload.extend_from_slice(message.as_bytes());
    payload.push(0);
    payload.push(0);

    let len = (payload.len() + 4) as u32;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(b'E');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn rewrite_pg_startup_user(packet: &[u8], forced_user: Option<&str>) -> Vec<u8> {
    let Some(user) = forced_user.filter(|u| !u.is_empty()) else {
        return packet.to_vec();
    };
    if packet.len() < 8 {
        return packet.to_vec();
    }
    let proto = &packet[4..8];
    let params_slice = &packet[8..];
    let mut parts: Vec<&[u8]> = params_slice.split(|&b| b == 0).collect();
    // Trim trailing empty strings from final \0\0.
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    let mut kvs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut replaced = false;
    let mut i = 0;
    while i + 1 < parts.len() {
        let k = parts[i];
        let v = parts[i + 1];
        if k == b"user" {
            kvs.push((b"user".to_vec(), user.as_bytes().to_vec()));
            replaced = true;
        } else {
            kvs.push((k.to_vec(), v.to_vec()));
        }
        i += 2;
    }
    if !replaced {
        kvs.push((b"user".to_vec(), user.as_bytes().to_vec()));
    }
    let mut body = Vec::new();
    body.extend_from_slice(proto);
    for (k, v) in kvs {
        body.extend_from_slice(&k);
        body.push(0);
        body.extend_from_slice(&v);
        body.push(0);
    }
    body.push(0);
    let len = (body.len() + 4) as u32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

// ---------------------------------------------------------------------------
// mTLS Client-Certificate Adapter
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MtlsCredentialBundle {
    cert_pem: String,
    key_pem: String,
}

async fn handle_mtls_client(
    mut client: TcpStream,
    cfg: &ProtocolEndpointConfig,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    tls: &EndpointTlsOverrides,
) -> Result<(), String> {
    let seat = synthetic_seat_grant(&cfg.seat_id);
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
        return Ok(());
    }

    let secret = resolver.resolve(&cfg.secret_ref)?;
    let (certs, key) = parse_mtls_identity(secret.expose_secret())?;
    drop(secret);

    let mut up = connect_upstream_tls(cfg, tls, Some((certs, key)), policy, &seat, "MTLS").await?;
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

async fn connect_upstream_tls(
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

fn build_client_tls_config(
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
