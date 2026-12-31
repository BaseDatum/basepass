// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Loopback-only local outbound HTTP(S) proxy (`127.0.0.1:7461` default).
//!
//! Data plane behavior:
//! - Loopback-only bind validation (rejects non-loopback interfaces).
//! - Per-seat `Proxy-Authorization: Basic` authentication (`http://seat:<token>@127.0.0.1:7461`).
//! - Blind TCP `CONNECT` tunneling for hosts without a matching secret rule (zero TLS interception).
//! - Selective TLS MITM via [`LocalCa`] ONLY for hosts with at least one configured rule.
//! - Host-bound injection (`Header`, `Basic`, `QueryParam`, `ReplaceRef`, `AwsSigV4`).
//! - Any `cx://` reference sent to a host the secret is NOT bound to is NEVER replaced: blocked
//!   with HTTP `403 Forbidden` and recorded in [`ProxyAuditLog`].
//! - Defense-in-depth response scrubbing replacing leaked raw/base64/URL-encoded secrets with
//!   their `cx://` reference.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use arxiph_crypto::secret::{ExposeSecret, SecretString};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;

use crate::ca::LocalCa;
use crate::policy::{
    HostPattern, InjectionMode, PolicyEngine, ProxyAuditAction, SeatGrant, SecretResolver,
    SecretRule,
};
use crate::scrub::scrub_response_body;
use crate::sigv4::{is_aws_sigv4_authorization, parse_sigv4_scope, resign_aws_sigv4};

/// Maximum HTTP request/response payload buffered by the proxy (8 MiB).
const MAX_HTTP_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// Maximum HTTP header section size (64 KiB).
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Validate user-configured loopback bind address (`127.0.0.1`, `::1`, or `localhost`).
pub fn validate_proxy_bind_input(host: &str, port: u16) -> Result<SocketAddr, String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("Proxy host must not be empty.".to_owned());
    }
    if port == 0 {
        return Err("Proxy port must be between 1 and 65535.".to_owned());
    }
    let ip: IpAddr = if trimmed.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        trimmed
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map_err(|_| {
                format!("Proxy host '{trimmed}' must be a loopback address (127.0.0.1, ::1, or localhost).")
            })?
    };
    if !ip.is_loopback() {
        return Err(format!(
            "Refusing to bind outbound proxy to non-loopback address '{ip}'. Use 127.0.0.1, ::1, or localhost."
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

/// Configuration for [`OutboundProxyHandle`].
#[derive(Clone)]
pub struct OutboundProxyConfig {
    /// Loopback bind socket address (`port == 0` allowed for ephemeral test binds).
    pub bind_addr: SocketAddr,
    /// Optional custom upstream TLS config (for hermetic loopback HTTPS test servers).
    /// When `None`, builds upstream TLS from `security_level`, `require_pq_hosts`, and
    /// `extra_root_certs_der` (defaulting to `webpki-roots`).
    pub upstream_tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Optional destination override map (`"host"` or `"host:port"` -> loopback `SocketAddr`)
    /// so tests can route logical hostnames like `api.openai.com` to in-process loopback servers.
    pub upstream_addr_overrides: HashMap<String, SocketAddr>,
    /// Vault cryptographic security level governing upstream TLS (`Standard` offers PQ/hybrid
    /// first with classical TLS 1.3 fallback logged as a warning; `Cnsa2` strictly refuses
    /// classical-only and ML-KEM-768-only upstream servers).
    pub security_level: arxiph_crypto::SecurityLevel,
    /// Per-host `require_pq` toggle: hosts in this set refuse classical-only upstream TLS even
    /// when `security_level` is `Standard`.
    pub require_pq_hosts: HashSet<String>,
    /// Optional custom DER-encoded root CA certificates for hermetic loopback HTTPS tests
    /// (never touches any OS trust store).
    pub extra_root_certs_der: Vec<rustls::pki_types::CertificateDer<'static>>,
}

impl std::fmt::Debug for OutboundProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundProxyConfig")
            .field("bind_addr", &self.bind_addr)
            .field(
                "has_custom_upstream_tls",
                &self.upstream_tls_config.is_some(),
            )
            .field("override_count", &self.upstream_addr_overrides.len())
            .field("security_level", &self.security_level)
            .field("require_pq_hosts", &self.require_pq_hosts)
            .field("extra_root_certs_count", &self.extra_root_certs_der.len())
            .finish()
    }
}

impl OutboundProxyConfig {
    /// Standard loopback configuration at `127.0.0.1:<port>`.
    #[must_use]
    pub fn loopback(port: u16) -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            upstream_tls_config: None,
            upstream_addr_overrides: HashMap::new(),
            security_level: arxiph_crypto::SecurityLevel::Standard,
            require_pq_hosts: HashSet::new(),
            extra_root_certs_der: Vec::new(),
        }
    }

    /// Ephemeral loopback configuration (`127.0.0.1:0`) for tests.
    #[must_use]
    pub fn loopback_ephemeral() -> Self {
        Self::loopback(0)
    }
}

#[derive(Clone)]
struct UpstreamTlsRouter {
    security_level: arxiph_crypto::SecurityLevel,
    default_cfg: Arc<rustls::ClientConfig>,
    strict_cfg: Arc<rustls::ClientConfig>,
    require_pq_hosts: HashSet<String>,
}

impl UpstreamTlsRouter {
    fn build(config: &OutboundProxyConfig) -> Result<Self, String> {
        let require_pq_hosts: HashSet<String> = config
            .require_pq_hosts
            .iter()
            .map(|h| HostPattern::normalize_host(h))
            .collect();
        if let Some(custom) = &config.upstream_tls_config {
            return Ok(Self {
                security_level: config.security_level,
                default_cfg: Arc::clone(custom),
                strict_cfg: Arc::clone(custom),
                require_pq_hosts,
            });
        }
        let mut roots = rustls::RootCertStore::empty();
        if config.extra_root_certs_der.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        } else {
            for der in &config.extra_root_certs_der {
                roots
                    .add(der.clone())
                    .map_err(|e| format!("failed to add custom upstream root cert: {e}"))?;
            }
        }
        let default_policy =
            crate::tls::UpstreamTlsPolicy::from_level(config.security_level, false);
        let strict_policy = crate::tls::UpstreamTlsPolicy::from_level(config.security_level, true);
        let default_cfg = Arc::new(crate::tls::upstream_client_config(
            default_policy,
            roots.clone(),
            None,
        )?);
        let strict_cfg = Arc::new(crate::tls::upstream_client_config(
            strict_policy,
            roots,
            None,
        )?);
        Ok(Self {
            security_level: config.security_level,
            default_cfg,
            strict_cfg,
            require_pq_hosts,
        })
    }

    fn policy_for_host(&self, host: &str) -> crate::tls::UpstreamTlsPolicy {
        let norm = HostPattern::normalize_host(host);
        let require_pq = self.require_pq_hosts.contains(&norm);
        crate::tls::UpstreamTlsPolicy::from_level(self.security_level, require_pq)
    }

    fn config_for_host(&self, host: &str) -> Arc<rustls::ClientConfig> {
        let norm = HostPattern::normalize_host(host);
        if self.require_pq_hosts.contains(&norm) {
            Arc::clone(&self.strict_cfg)
        } else {
            Arc::clone(&self.default_cfg)
        }
    }
}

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

#[derive(Debug, Clone)]
struct HttpMessage {
    start_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_http_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    allow_eof_without_length: bool,
) -> Result<Option<HttpMessage>, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err("HTTP header block exceeded limit".to_owned());
        }
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF while reading HTTP headers".to_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = &buf[..header_end];
    let head_str =
        std::str::from_utf8(head_bytes).map_err(|_| "non-UTF-8 HTTP header block".to_owned())?;
    let mut lines = head_str.split("\r\n");
    let start_line = lines
        .next()
        .ok_or_else(|| "missing HTTP start line".to_owned())?
        .to_owned();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }

    let mut body = buf[header_end + 4..].to_vec();

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());

    if is_chunked {
        body = read_chunked_body(reader, body).await?;
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_PAYLOAD_BYTES {
            return Err("HTTP payload exceeded limit".to_owned());
        }
        while body.len() < len {
            let need = (len - body.len()).min(tmp.len());
            let n = reader
                .read(&mut tmp[..need])
                .await
                .map_err(|e| format!("body read error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading HTTP body".to_owned());
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
    } else if allow_eof_without_length {
        // Response with Connection: close and no Content-Length.
        let is_no_body = start_line.starts_with("HTTP/1.1 204")
            || start_line.starts_with("HTTP/1.1 304")
            || start_line.starts_with("HTTP/1.0 204");
        if !is_no_body {
            loop {
                if body.len() >= MAX_HTTP_PAYLOAD_BYTES {
                    return Err("HTTP payload exceeded limit".to_owned());
                }
                let n = reader
                    .read(&mut tmp)
                    .await
                    .map_err(|e| format!("body EOF read error: {e}"))?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
        }
    }

    Ok(Some(HttpMessage {
        start_line,
        headers,
        body,
    }))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut raw: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;
    loop {
        while find_subslice(&raw[cursor..], b"\r\n").is_none() {
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|e| format!("chunked read error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk size".to_owned());
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.len() > MAX_HTTP_PAYLOAD_BYTES {
                return Err("chunked body exceeded limit".to_owned());
            }
        }
        let line_rel = find_subslice(&raw[cursor..], b"\r\n").unwrap();
        let size_line = std::str::from_utf8(&raw[cursor..cursor + line_rel])
            .map_err(|_| "invalid chunk size line".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
        cursor += line_rel + 2;
        if chunk_len == 0 {
            break;
        }
        let needed = cursor + chunk_len + 2;
        while raw.len() < needed {
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|e| format!("chunk data read error: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk data".to_owned());
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.len() > MAX_HTTP_PAYLOAD_BYTES {
                return Err("chunked body exceeded limit".to_owned());
            }
        }
        decoded.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor += chunk_len + 2;
    }
    Ok(decoded)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_proxy_basic_token(headers: &[(String, String)]) -> Option<String> {
    let val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.as_str())?;
    let rest = val.trim().strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(rest.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    if let Some((_user, pass)) = text.split_once(':') {
        Some(pass.to_owned())
    } else {
        Some(text)
    }
}

async fn write_simple_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> Result<(), String> {
    let mut raw = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in extra_headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    raw.push_str("Connection: close\r\n\r\n");
    raw.push_str(body);
    writer
        .write_all(raw.as_bytes())
        .await
        .map_err(|e| format!("write response error: {e}"))?;
    let _ = writer.flush().await;
    Ok(())
}

async fn write_http_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &HttpMessage,
) -> Result<(), String> {
    let mut raw = Vec::with_capacity(512 + msg.body.len());
    raw.extend_from_slice(msg.start_line.as_bytes());
    raw.extend_from_slice(b"\r\n");
    for (k, v) in &msg.headers {
        raw.extend_from_slice(k.as_bytes());
        raw.extend_from_slice(b": ");
        raw.extend_from_slice(v.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(&msg.body);
    writer
        .write_all(&raw)
        .await
        .map_err(|e| format!("write HTTP message error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("flush HTTP message error: {e}"))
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

    // Authenticate per-seat Basic proxy token.
    let token = extract_proxy_basic_token(&first_req.headers);
    let Some(grant) = token.as_deref().and_then(|t| policy.authenticate_seat(t)) else {
        write_simple_http_response(
            &mut client,
            "407 Proxy Authentication Required",
            &[("Proxy-Authenticate", "Basic realm=\"Arxiph Proxy\"")],
            "Valid Arxiph seat proxy token required.",
        )
        .await?;
        return Ok(());
    };

    let mut parts = first_req.start_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(target, 443)?;
        if !policy.has_rule_for_host(&host) {
            // Blind CONNECT tunnel: never decrypt TLS for hosts without a secret rule.
            let mut upstream = connect_upstream_tcp(&host, port, &overrides).await?;
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|e| format!("CONNECT 200 write error: {e}"))?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }

        // Selective TLS MITM for hosts with a rule, using the per-vault LocalCa.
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

        // Handle inner HTTP/1.1 request over the MITM TLS stream.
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

    // Plain HTTP proxy request (absolute-form URI, e.g. `GET http://api.example/v1 HTTP/1.1`).
    let (host, port, rel_target) =
        if target.starts_with("http://") || target.starts_with("https://") {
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

#[allow(clippy::too_many_arguments)]
async fn forward_http_request<W: AsyncWrite + Unpin>(
    client_writer: &mut W,
    mut req: HttpMessage,
    grant: &SeatGrant,
    host: &str,
    port: u16,
    use_upstream_tls: bool,
    policy: &PolicyEngine,
    resolver: &Arc<dyn SecretResolver>,
    upstream_tls: &UpstreamTlsRouter,
    overrides: &HashMap<String, SocketAddr>,
) -> Result<(), String> {
    let mut parts = req.start_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let mut target = parts.next().unwrap_or("/").to_owned();
    let version = parts.next().unwrap_or("HTTP/1.1").to_owned();
    let path_only = target.split('?').next().unwrap_or("/").to_owned();

    // Strip hop-by-hop proxy headers.
    req.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("proxy-authorization")
            && !k.eq_ignore_ascii_case("proxy-connection")
    });

    // Ensure Host header is present.
    if !req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"))
    {
        let host_val = if (use_upstream_tls && port == 443) || (!use_upstream_tls && port == 80) {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        req.headers.push(("Host".to_owned(), host_val));
    }

    // Track injected secrets so we can scrub them from the upstream response body.
    let mut injected_secrets: Vec<(String, SecretString)> = Vec::new();
    let mut applied_rule_ids: HashSet<String> = HashSet::new();

    // 1. Scan for ANY `cx://...` references in URI, headers, and UTF-8 body.
    let cx_refs = collect_cx_references(&target, &req.headers, &req.body);
    for cx_ref in cx_refs {
        let Some(rule) = policy.find_rule_by_ref(&cx_ref) else {
            policy.record_audit(
                grant,
                &cx_ref,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedHostMismatch,
                "reference has no rule bound to destination host",
            );
            write_simple_http_response(
                client_writer,
                "403 Forbidden",
                &[],
                &format!("Blocked: secret reference '{cx_ref}' is not bound to host '{host}'."),
            )
            .await?;
            return Ok(());
        };

        if !rule.matches_destination(host, &path_only) {
            policy.record_audit(
                grant,
                &rule.name,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedHostMismatch,
                "reference sent to unbound destination host",
            );
            write_simple_http_response(
                client_writer,
                "403 Forbidden",
                &[],
                &format!(
                    "Blocked: secret '{}' is not bound to destination host '{host}'.",
                    rule.name
                ),
            )
            .await?;
            return Ok(());
        }

        if let Err(reason) = policy
            .authorize_rule_use(grant, &rule, host, &method, &path_only)
            .await
        {
            write_simple_http_response(client_writer, "403 Forbidden", &[], &reason).await?;
            return Ok(());
        }

        if resolver.is_locked() {
            policy.record_audit(
                grant,
                &rule.name,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedLocked,
                "vault is locked",
            );
            write_simple_http_response(
                client_writer,
                "503 Service Unavailable",
                &[],
                "Arxiph vault is locked.",
            )
            .await?;
            return Ok(());
        }

        let secret = match resolver.resolve(&rule.secret_ref) {
            Ok(s) => s,
            Err(err) => {
                write_simple_http_response(
                    client_writer,
                    "502 Bad Gateway",
                    &[],
                    &format!("Unable to resolve secret '{}': {err}", rule.name),
                )
                .await?;
                return Ok(());
            }
        };

        replace_reference_in_request(
            &cx_ref,
            secret.expose_secret(),
            &mut target,
            &mut req.headers,
            &mut req.body,
        );
        policy.record_audit(
            grant,
            &rule.name,
            host,
            &method,
            &path_only,
            ProxyAuditAction::Injected,
            "replaced cx:// reference on bound host",
        );
        injected_secrets.push((rule.secret_ref.clone(), secret));
        applied_rule_ids.insert(rule.id.clone());
    }

    // 2. Apply matching host-bound injection rules (`Header`, `Basic`, `QueryParam`, `AwsSigV4`).
    let rules = policy.matching_rules(grant, host, &path_only);
    for rule in rules {
        if matches!(rule.injection, InjectionMode::ReplaceRef) {
            continue;
        }
        if matches!(rule.injection, InjectionMode::AwsSigV4 { .. }) {
            let has_sigv4 = req.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("authorization") && is_aws_sigv4_authorization(v)
            });
            if !has_sigv4 {
                continue;
            }
        }
        if applied_rule_ids.contains(&rule.id) {
            continue;
        }

        if let Err(reason) = policy
            .authorize_rule_use(grant, &rule, host, &method, &path_only)
            .await
        {
            write_simple_http_response(client_writer, "403 Forbidden", &[], &reason).await?;
            return Ok(());
        }

        if resolver.is_locked() {
            policy.record_audit(
                grant,
                &rule.name,
                host,
                &method,
                &path_only,
                ProxyAuditAction::BlockedLocked,
                "vault is locked",
            );
            write_simple_http_response(
                client_writer,
                "503 Service Unavailable",
                &[],
                "Arxiph vault is locked.",
            )
            .await?;
            return Ok(());
        }

        let secret = match resolver.resolve(&rule.secret_ref) {
            Ok(s) => s,
            Err(err) => {
                write_simple_http_response(
                    client_writer,
                    "502 Bad Gateway",
                    &[],
                    &format!("Unable to resolve secret '{}': {err}", rule.name),
                )
                .await?;
                return Ok(());
            }
        };

        apply_injection_mode(
            &rule,
            &secret,
            &method,
            host,
            port,
            use_upstream_tls,
            &mut target,
            &mut req.headers,
            &req.body,
        )?;
        policy.record_audit(
            grant,
            &rule.name,
            host,
            &method,
            &path_only,
            ProxyAuditAction::Injected,
            "injected credential on bound host",
        );
        injected_secrets.push((rule.secret_ref.clone(), secret));
        applied_rule_ids.insert(rule.id.clone());
    }

    // Rebuild start line and accurate Content-Length + Connection: close for clean upstream round-trip.
    req.start_line = format!("{method} {target} {version}");
    req.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("content-length")
            && !k.eq_ignore_ascii_case("transfer-encoding")
            && !k.eq_ignore_ascii_case("connection")
    });
    if !req.body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        req.headers
            .push(("Content-Length".to_owned(), req.body.len().to_string()));
    }
    req.headers
        .push(("Connection".to_owned(), "close".to_owned()));

    // 3. Forward upstream over TLS (for CONNECT) or plain TCP (for HTTP).
    let upstream_resp = if use_upstream_tls {
        let tcp = connect_upstream_tcp(host, port, overrides).await?;
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|e| format!("invalid TLS ServerName '{host}': {e}"))?;
        let effective_policy = upstream_tls.policy_for_host(host);
        let connector = TlsConnector::from(upstream_tls.config_for_host(host));
        let mut tls_up = match connector.connect(server_name, tcp).await {
            Ok(stream) => stream,
            Err(err) => {
                let msg = crate::tls::format_upstream_tls_error(host, effective_policy, &err);
                if effective_policy.is_strict() {
                    policy.record_audit(
                        grant,
                        "upstream_tls",
                        host,
                        &method,
                        &path_only,
                        ProxyAuditAction::BlockedClassicalTls,
                        &msg,
                    );
                }
                let _ =
                    write_simple_http_response(client_writer, "502 Bad Gateway", &[], &msg).await;
                return Err(msg);
            }
        };
        if let Some(group) = tls_up
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name())
        {
            policy.record_negotiated_tls(
                grant,
                "upstream_tls",
                host,
                &method,
                &path_only,
                "Outbound Proxy",
                group,
            );
        }
        write_http_message(&mut tls_up, &req).await?;
        read_http_message(&mut tls_up, true)
            .await?
            .ok_or_else(|| "empty response from upstream TLS server".to_owned())?
    } else {
        let mut tcp = connect_upstream_tcp(host, port, overrides).await?;
        write_http_message(&mut tcp, &req).await?;
        read_http_message(&mut tcp, true)
            .await?
            .ok_or_else(|| "empty response from upstream HTTP server".to_owned())?
    };

    // 4. Defense-in-depth response scrubbing for any injected secret values.
    let mut final_resp = upstream_resp;
    if !injected_secrets.is_empty() && !final_resp.body.is_empty() {
        final_resp.body = scrub_response_body(&final_resp.body, &injected_secrets);
    }
    final_resp.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("content-length")
            && !k.eq_ignore_ascii_case("transfer-encoding")
            && !k.eq_ignore_ascii_case("connection")
    });
    final_resp.headers.push((
        "Content-Length".to_owned(),
        final_resp.body.len().to_string(),
    ));
    final_resp
        .headers
        .push(("Connection".to_owned(), "close".to_owned()));

    write_http_message(client_writer, &final_resp).await
}

#[allow(clippy::too_many_arguments)]
fn apply_injection_mode(
    rule: &SecretRule,
    secret: &SecretString,
    method: &str,
    host: &str,
    port: u16,
    use_tls: bool,
    target: &mut String,
    headers: &mut Vec<(String, String)>,
    body: &[u8],
) -> Result<(), String> {
    match &rule.injection {
        InjectionMode::Header { name, template } => {
            let val = template.replace("{v}", secret.expose_secret());
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            headers.push((name.clone(), val));
        }
        InjectionMode::Basic { username } => {
            let raw = format!("{username}:{}", secret.expose_secret());
            let encoded = STANDARD.encode(raw.as_bytes());
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
            headers.push(("Authorization".to_owned(), format!("Basic {encoded}")));
        }
        InjectionMode::QueryParam { name } => {
            let scheme = if use_tls { "https" } else { "http" };
            let dummy = format!("{scheme}://{host}{target}");
            if let Ok(mut parsed) = Url::parse(&dummy) {
                let mut pairs: Vec<(String, String)> = parsed
                    .query_pairs()
                    .filter(|(k, _)| k != name)
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                pairs.push((name.clone(), secret.expose_secret().to_owned()));
                parsed.query_pairs_mut().clear().extend_pairs(pairs);
                let mut updated = parsed.path().to_owned();
                if let Some(q) = parsed.query() {
                    updated.push('?');
                    updated.push_str(q);
                }
                *target = updated;
            }
        }
        InjectionMode::ReplaceRef => {}
        InjectionMode::AwsSigV4 {
            access_key_id,
            region,
            service,
        } => {
            let existing_auth = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let (eff_region, eff_service) = parse_sigv4_scope(&existing_auth)
                .unwrap_or_else(|| (region.clone(), service.clone()));
            let scheme = if use_tls { "https" } else { "http" };
            let authority = if (use_tls && port == 443) || (!use_tls && port == 80) {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            };
            let full_uri = format!("{scheme}://{authority}{target}");
            resign_aws_sigv4(
                method,
                &full_uri,
                headers,
                body,
                access_key_id,
                secret,
                None,
                &eff_region,
                &eff_service,
                SystemTime::now(),
            )?;
        }
    }
    Ok(())
}

fn collect_cx_references(target: &str, headers: &[(String, String)], body: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut push_unique = |s: String| {
        if !found.contains(&s) {
            found.push(s);
        }
    };
    for r in scan_cx_refs_in_str(target) {
        push_unique(r);
    }
    for (_, v) in headers {
        for r in scan_cx_refs_in_str(v) {
            push_unique(r);
        }
    }
    if let Ok(body_str) = std::str::from_utf8(body) {
        for r in scan_cx_refs_in_str(body_str) {
            push_unique(r);
        }
    }
    found
}

/// Extract all `cx://<vault>/<item>/<field>` tokens from arbitrary text.
#[must_use]
pub fn scan_cx_refs_in_str(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(pos) = input[offset..].find("cx://") {
        let start = offset + pos;
        let rest = &input[start..];
        let end_rel = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | ',' | ';' | '&' | ')' | ']' | '}' | '<' | '>'
                    )
            })
            .unwrap_or(rest.len());
        let token = &rest[..end_rel];
        if token.len() > "cx://".len() {
            out.push(token.to_owned());
        }
        offset = start + end_rel.max("cx://".len());
    }
    out
}

fn replace_reference_in_request(
    cx_ref: &str,
    secret_value: &str,
    target: &mut String,
    headers: &mut [(String, String)],
    body: &mut Vec<u8>,
) {
    if target.contains(cx_ref) {
        *target = target.replace(cx_ref, secret_value);
    }
    for (_, v) in headers.iter_mut() {
        if v.contains(cx_ref) {
            *v = v.replace(cx_ref, secret_value);
        }
    }
    if let Ok(body_str) = std::str::from_utf8(body)
        && body_str.contains(cx_ref)
    {
        *body = body_str.replace(cx_ref, secret_value).into_bytes();
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 authority '{authority}'"))?;
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{authority}'"))?
        } else {
            default_port
        };
        return Ok((ip.to_ascii_lowercase(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{authority}'"))?;
        return Ok((host.to_ascii_lowercase(), port));
    }
    Ok((trimmed.to_ascii_lowercase(), default_port))
}

async fn connect_upstream_tcp(
    host: &str,
    port: u16,
    overrides: &HashMap<String, SocketAddr>,
) -> Result<TcpStream, String> {
    let norm = HostPattern::normalize_host(host);
    let host_port_key = format!("{norm}:{port}");
    if let Some(&addr) = overrides
        .get(&host_port_key)
        .or_else(|| overrides.get(&norm))
    {
        return TcpStream::connect(addr)
            .await
            .map_err(|e| format!("failed to connect to upstream override {addr}: {e}"));
    }
    TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("failed to connect to upstream '{host}:{port}': {e}"))
}
