// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Opt-in Have I Been Pwned (HIBP) Pwned Passwords v3 Range API client.
//!
//! ## Privacy & Security Guarantees
//! - **Strict k-anonymity:** Only the first 5 uppercase hex characters of the password's
//!   SHA-1 digest are sent (`GET {base_url}/range/{PREFIX5}`). Neither the plaintext
//!   password nor the remaining 35-character suffix ever leaves the local device.
//! - **Padded responses:** Every request sets `Add-Padding: true` so HIBP pads response
//!   lengths against traffic analysis. Synthetic dummy entries with `:0` prevalence are
//!   strictly ignored.
//! - **Local prefix deduplication:** [`HibpClient::audit_items`] groups vault passwords by
//!   their 5-character prefix locally and sends at most one request per unique prefix.
//! - **Post-quantum TLS 1.3:**
//!   - Under [`SecurityLevel::Standard`] (with `require_pq = false`): offers hybrid/PQ ML-KEM
//!     groups first (`SECP384R1MLKEM1024`, `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`,
//!     `MLKEM768`) and allows classical TLS 1.3 (`X25519`, `secp256r1`, `secp384r1`) fallback so
//!     third-party endpoints without ML-KEM keep working. Records the negotiated key-exchange
//!     group per HTTPS connection via [`HibpClient::last_tls_observation`] so classical fallback
//!     is surfaced as a warning in Quantum exposure.
//!   - Under [`SecurityLevel::Cnsa2`] (or per-endpoint `require_pq = true`): strictly refuses
//!     classical-only servers with an actionable error naming the host and how to allow fallback.
//! - **SHA-1 confinement:** This module is the **only** file in the entire workspace
//!   permitted to import `sha1`. SHA-1 is mandated solely by the external HIBP v3 Range API
//!   and is never used for any vault cryptography.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, VaultItem};
use arxiph_crypto::SecurityLevel;
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::WatchtowerError;
use crate::offline::{IssueSeverity, WatchtowerFinding, WatchtowerIssueKind, sort_findings};

/// Default Have I Been Pwned Pwned Passwords v3 Range API base URL.
pub const HIBP_DEFAULT_BASE_URL: &str = "https://api.pwnedpasswords.com";

/// Required HTTP request header requesting padded HIBP range responses.
pub const HIBP_ADD_PADDING_HEADER: &str = "Add-Padding";

/// Canonical `User-Agent` header sent to the HIBP API.
pub const HIBP_USER_AGENT: &str = "Arxiph-Watchtower/0.1";

const SHA1_PREFIX_HEX_LEN: usize = 5;
const SHA1_SUFFIX_HEX_LEN: usize = 35;
const MAX_HIBP_RANGE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_HIBP_HEADER_BYTES: usize = 64 * 1024;

/// Configuration for [`HibpClient`].
#[derive(Debug, Clone)]
pub struct HibpConfig {
    /// Base URL for the HIBP Range API (default: [`HIBP_DEFAULT_BASE_URL`]).
    ///
    /// Overridable for mocked local tests (`http://127.0.0.1:<port>` or `http://localhost`).
    /// Non-loopback plain `http://` endpoints are rejected.
    pub base_url: String,
    /// `User-Agent` header value (default: [`HIBP_USER_AGENT`]).
    pub user_agent: String,
    /// Total request timeout in seconds (default: `15`).
    pub timeout_secs: u64,
    /// Post-quantum TLS 1.3 security level for HTTPS connections (`Standard` prefers ML-KEM
    /// with classical TLS 1.3 fallback recorded as a warning; `Cnsa2` strictly requires
    /// ML-KEM-1024 and refuses classical-only servers).
    pub security_level: SecurityLevel,
    /// Per-endpoint strict PQ toggle: when `true`, refuses classical-only servers even under
    /// [`SecurityLevel::Standard`].
    pub require_pq: bool,
    /// Optional custom DER-encoded root CA certificates (for hermetic loopback HTTPS tests;
    /// never touches any OS trust store).
    pub extra_root_certs_der: Vec<Vec<u8>>,
}

impl Default for HibpConfig {
    fn default() -> Self {
        Self {
            base_url: HIBP_DEFAULT_BASE_URL.to_owned(),
            user_agent: HIBP_USER_AGENT.to_owned(),
            timeout_secs: 15,
            security_level: SecurityLevel::Standard,
            require_pq: false,
            extra_root_certs_der: Vec::new(),
        }
    }
}

/// Outcome of checking a single password against the HIBP Range API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HibpCheckResult {
    /// `true` when the password appeared in public breach corpora with `prevalence > 0`.
    pub breached: bool,
    /// Number of times the password was observed in breach datasets (`0` when not breached).
    pub prevalence: u64,
}

/// Observed TLS 1.3 key-exchange metadata for the most recent HTTPS request made by [`HibpClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HibpTlsObservation {
    pub host: String,
    pub negotiated_group: String,
    pub is_post_quantum: bool,
}

/// Returns `true` when the compiled `rustls` `aws_lc_rs` provider prefers hybrid
/// post-quantum `X25519MLKEM768` as its first key-exchange group.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn pq_tls_key_exchange_preferred() -> bool {
    rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS
        .first()
        .is_some_and(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
}

#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub const fn is_pq_kx_group(group: rustls::NamedGroup) -> bool {
    matches!(
        group,
        rustls::NamedGroup::X25519MLKEM768
            | rustls::NamedGroup::secp256r1MLKEM768
            | rustls::NamedGroup::secp384r1MLKEM1024
            | rustls::NamedGroup::MLKEM768
            | rustls::NamedGroup::MLKEM1024
    )
}

/// Build an upstream TLS 1.3 `rustls::ClientConfig` for HIBP range requests:
/// - `Standard` with `require_pq == false`: offers hybrid/PQ ML-KEM groups first and allows
///   classical TLS 1.3 (`X25519`, `secp256r1`, `secp384r1`) fallback.
/// - `Standard` with `require_pq == true`: hybrid/PQ ML-KEM groups only (refuses classical peers).
/// - `Cnsa2`: `SECP384R1MLKEM1024` / `MLKEM1024` + `TLS13_AES_256_GCM_SHA384` only.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_upstream_hibp_tls_config(
    level: SecurityLevel,
    require_pq: bool,
    extra_root_certs_der: &[Vec<u8>],
) -> Result<rustls::ClientConfig, WatchtowerError> {
    use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
    use rustls_pki_types::CertificateDer;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    match level {
        SecurityLevel::Standard if !require_pq => {
            provider.kx_groups = vec![
                kx_group::SECP384R1MLKEM1024,
                kx_group::X25519MLKEM768,
                kx_group::SECP256R1MLKEM768,
                kx_group::MLKEM1024,
                kx_group::MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ];
            provider.cipher_suites = vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                cipher_suite::TLS13_AES_128_GCM_SHA256,
            ];
        }
        SecurityLevel::Standard => {
            provider.kx_groups = vec![
                kx_group::SECP384R1MLKEM1024,
                kx_group::X25519MLKEM768,
                kx_group::SECP256R1MLKEM768,
                kx_group::MLKEM1024,
                kx_group::MLKEM768,
            ];
            provider.cipher_suites = vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ];
        }
        SecurityLevel::Cnsa2 => {
            provider.kx_groups = vec![kx_group::SECP384R1MLKEM1024, kx_group::MLKEM1024];
            provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
        }
    }

    let mut roots = rustls::RootCertStore::empty();
    if extra_root_certs_der.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        for der in extra_root_certs_der {
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|err| WatchtowerError::Http(format!("invalid custom root cert: {err}")))?;
        }
    }

    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| WatchtowerError::Http(format!("PQ TLS 1.3 client config error: {err}")))
        .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
}

/// Build a strict hybrid / post-quantum-only TLS 1.3 `rustls::ClientConfig` for HIBP range
/// requests that refuses classical-only peers (zero fallback to bare X25519/P-256/P-384).
#[cfg(not(target_arch = "wasm32"))]
pub fn build_strict_pq_tls_config(
    level: SecurityLevel,
    extra_root_certs_der: &[Vec<u8>],
) -> Result<rustls::ClientConfig, WatchtowerError> {
    build_upstream_hibp_tls_config(level, true, extra_root_certs_der)
}

/// Async client for opt-in Have I Been Pwned k-anonymity range queries.
#[derive(Debug, Clone)]
pub struct HibpClient {
    client: reqwest::Client,
    base_url: String,
    #[cfg(not(target_arch = "wasm32"))]
    https_tls: Option<Arc<rustls::ClientConfig>>,
    #[cfg(not(target_arch = "wasm32"))]
    user_agent: String,
    #[cfg(not(target_arch = "wasm32"))]
    timeout_secs: u64,
    #[cfg(not(target_arch = "wasm32"))]
    security_level: SecurityLevel,
    #[cfg(not(target_arch = "wasm32"))]
    require_pq: bool,
    last_tls: Arc<Mutex<Option<HibpTlsObservation>>>,
}

impl HibpClient {
    /// Construct a new [`HibpClient`] configured with post-quantum `rustls` TLS.
    pub fn new(config: HibpConfig) -> Result<Self, WatchtowerError> {
        let trimmed_base = config.base_url.trim().trim_end_matches('/').to_owned();
        if trimmed_base.is_empty() {
            return Err(WatchtowerError::Http(
                "hibp base_url must not be empty".to_owned(),
            ));
        }

        let parsed = Url::parse(&trimmed_base)
            .map_err(|err| WatchtowerError::Http(format!("invalid hibp base_url: {err}")))?;

        let require_https = match parsed.scheme() {
            "https" => true,
            "http" => {
                if !is_loopback_url(&parsed) {
                    return Err(WatchtowerError::Http(
                        "plaintext http:// hibp base_url is only permitted for loopback testing"
                            .to_owned(),
                    ));
                }
                false
            }
            scheme => {
                return Err(WatchtowerError::Http(format!(
                    "unsupported hibp base_url scheme: {scheme}"
                )));
            }
        };

        if config.user_agent.trim().is_empty() {
            return Err(WatchtowerError::Http(
                "hibp user_agent must not be empty".to_owned(),
            ));
        }

        let builder = reqwest::Client::builder().user_agent(config.user_agent.as_str());

        #[cfg(not(target_arch = "wasm32"))]
        let (builder, https_tls) = {
            let tls_cfg = build_upstream_hibp_tls_config(
                config.security_level,
                config.require_pq,
                &config.extra_root_certs_der,
            )?;
            let https_tls = require_https.then(|| Arc::new(tls_cfg.clone()));
            let b = builder
                .tls_backend_preconfigured(tls_cfg)
                .https_only(require_https)
                .timeout(Duration::from_secs(config.timeout_secs.max(1)))
                .redirect(reqwest::redirect::Policy::none());
            (b, https_tls)
        };

        #[cfg(target_arch = "wasm32")]
        let _ = require_https;

        let client = builder
            .build()
            .map_err(|err| WatchtowerError::Http(format!("failed to build http client: {err}")))?;

        Ok(Self {
            client,
            base_url: trimmed_base,
            #[cfg(not(target_arch = "wasm32"))]
            https_tls,
            #[cfg(not(target_arch = "wasm32"))]
            user_agent: config.user_agent,
            #[cfg(not(target_arch = "wasm32"))]
            timeout_secs: config.timeout_secs.max(1),
            #[cfg(not(target_arch = "wasm32"))]
            security_level: config.security_level,
            #[cfg(not(target_arch = "wasm32"))]
            require_pq: config.require_pq,
            last_tls: Arc::new(Mutex::new(None)),
        })
    }

    /// Return the negotiated TLS 1.3 key-exchange metadata from the most recent HTTPS request.
    #[must_use]
    pub fn last_tls_observation(&self) -> Option<HibpTlsObservation> {
        self.last_tls.lock().ok().and_then(|g| g.clone())
    }

    /// Return `true` when the most recent HTTPS request fell back to classical TLS key exchange.
    #[must_use]
    pub fn used_classical_tls(&self) -> bool {
        self.last_tls_observation()
            .is_some_and(|obs| !obs.is_post_quantum)
    }

    /// Sends ONLY `GET {base_url}/range/{5-char-uppercase-SHA1-prefix}` with
    /// `Add-Padding: true`, ignores `:0` padded dummy entries, and compares the remaining
    /// 35-char suffix locally.
    pub async fn check_password(
        &self,
        password: &SecretString,
    ) -> Result<HibpCheckResult, WatchtowerError> {
        if password.expose_secret().is_empty() {
            return Ok(HibpCheckResult {
                breached: false,
                prevalence: 0,
            });
        }

        let (prefix, suffix) = sha1_prefix_and_suffix(password);
        let entries = self.fetch_range(&prefix).await?;
        let prevalence = match_suffix_constant_time(&entries, suffix.as_str());

        Ok(HibpCheckResult {
            breached: prevalence > 0,
            prevalence,
        })
    }

    /// Deduplicates active login passwords by 5-char SHA-1 prefix locally before querying HIBP.
    pub async fn audit_items(
        &self,
        items: &[VaultItem],
    ) -> Result<Vec<WatchtowerFinding>, WatchtowerError> {
        let mut by_prefix: BTreeMap<String, Vec<(ItemId, String, Zeroizing<String>)>> =
            BTreeMap::new();

        for item in items {
            if item.metadata.is_deleted() {
                continue;
            }
            if let ItemContent::Login(login) = &item.payload.content
                && let Some(password) = login.password.as_ref()
                && !password.expose_secret().is_empty()
            {
                let (prefix, suffix) = sha1_prefix_and_suffix(password);
                by_prefix.entry(prefix).or_default().push((
                    item.metadata.id,
                    item.metadata.title.clone(),
                    suffix,
                ));
            }
        }

        let mut findings = Vec::new();

        for (prefix, targets) in by_prefix {
            let entries = self.fetch_range(&prefix).await?;
            for (item_id, item_title, suffix) in targets {
                let prevalence = match_suffix_constant_time(&entries, suffix.as_str());
                if prevalence > 0 {
                    findings.push(WatchtowerFinding {
                        item_id,
                        item_title,
                        severity: IssueSeverity::Critical,
                        issue: WatchtowerIssueKind::BreachedPassword { prevalence },
                    });
                }
            }
        }

        sort_findings(&mut findings);
        Ok(findings)
    }

    async fn fetch_range(&self, prefix: &str) -> Result<Vec<(String, u64)>, WatchtowerError> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(tls_cfg) = &self.https_tls {
            return self.fetch_range_https_direct(prefix, tls_cfg).await;
        }

        let url = format!("{}/range/{prefix}", self.base_url);
        let response = self
            .client
            .get(&url)
            .header(HIBP_ADD_PADDING_HEADER, "true")
            .send()
            .await
            .map_err(|err| WatchtowerError::Http(format!("range request failed: {err}")))?;

        let status = response.status();
        if !status.is_success() {
            return Err(WatchtowerError::Http(format!(
                "hibp range endpoint returned HTTP {}",
                status.as_u16()
            )));
        }

        let mut response = response;
        if let Some(len) = response.content_length()
            && len > MAX_HIBP_RANGE_RESPONSE_BYTES as u64
        {
            return Err(WatchtowerError::Http(format!(
                "hibp range response exceeds maximum allowed size of {MAX_HIBP_RANGE_RESPONSE_BYTES} bytes"
            )));
        }

        let mut buf = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| WatchtowerError::Http(format!("failed to read range body: {err}")))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_HIBP_RANGE_RESPONSE_BYTES {
                return Err(WatchtowerError::Http(format!(
                    "hibp range response exceeds maximum allowed size of {MAX_HIBP_RANGE_RESPONSE_BYTES} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }

        let body = String::from_utf8(buf)
            .map_err(|err| WatchtowerError::Http(format!("invalid UTF-8 in range body: {err}")))?;

        parse_range_response(&body)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn fetch_range_https_direct(
        &self,
        prefix: &str,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<Vec<(String, u64)>, WatchtowerError> {
        use rustls_pki_types::ServerName;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpStream;
        use tokio_rustls::TlsConnector;

        let full_url = format!("{}/range/{prefix}", self.base_url);
        let parsed = Url::parse(&full_url)
            .map_err(|err| WatchtowerError::Http(format!("invalid hibp range url: {err}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| WatchtowerError::Http("hibp url missing host".to_owned()))?
            .to_owned();
        let port = parsed.port_or_known_default().unwrap_or(443);
        let path_and_query = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_owned(),
        };

        let server_name = ServerName::try_from(host.clone())
            .map_err(|err| WatchtowerError::Http(format!("invalid TLS host '{host}': {err}")))?;
        let timeout = Duration::from_secs(self.timeout_secs);
        let security_level = self.security_level;
        let require_pq = self.require_pq;

        let body = tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|err| {
                    WatchtowerError::Http(format!("HIBP TCP connect to '{host}:{port}' failed: {err}"))
                })?;

            let mut tls = TlsConnector::from(Arc::clone(tls_cfg))
                .connect(server_name, tcp)
                .await
                .map_err(|err| {
                    let msg = format_hibp_tls_error(&host, security_level, require_pq, err);
                    WatchtowerError::Http(msg)
                })?;

            if let Some(group) = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name())
            {
                let obs = HibpTlsObservation {
                    host: host.clone(),
                    negotiated_group: format!("{group:?}"),
                    is_post_quantum: is_pq_kx_group(group),
                };
                if let Ok(mut guard) = self.last_tls.lock() {
                    *guard = Some(obs);
                }
            }

            let host_header = if port == 443 {
                host.clone()
            } else {
                format!("{host}:{port}")
            };
            let request = format!(
                "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {}\r\n{HIBP_ADD_PADDING_HEADER}: true\r\nConnection: close\r\n\r\n",
                self.user_agent
            );
            tls.write_all(request.as_bytes())
                .await
                .map_err(|err| WatchtowerError::Http(format!("failed to send HIBP request: {err}")))?;
            tls.flush()
                .await
                .map_err(|err| WatchtowerError::Http(format!("failed to flush HIBP request: {err}")))?;

            let mut raw = Vec::with_capacity(4096);
            let mut chunk = [0u8; 4096];
            let max_total = MAX_HIBP_HEADER_BYTES + MAX_HIBP_RANGE_RESPONSE_BYTES + 1;
            loop {
                let n = tls
                    .read(&mut chunk)
                    .await
                    .map_err(|err| WatchtowerError::Http(format!("failed to read range body: {err}")))?;
                if n == 0 {
                    break;
                }
                if raw.len().saturating_add(n) > max_total {
                    return Err(WatchtowerError::Http(format!(
                        "hibp range response exceeds maximum allowed size of {MAX_HIBP_RANGE_RESPONSE_BYTES} bytes"
                    )));
                }
                raw.extend_from_slice(&chunk[..n]);
            }

            let header_end = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or_else(|| WatchtowerError::Http("malformed HTTP response from HIBP".to_owned()))?;
            let header_str = std::str::from_utf8(&raw[..header_end])
                .map_err(|_| WatchtowerError::Http("non-UTF-8 HTTP headers from HIBP".to_owned()))?;
            let mut lines = header_str.split("\r\n");
            let status_line = lines.next().unwrap_or_default();
            let status_code: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| WatchtowerError::Http("invalid HTTP status line from HIBP".to_owned()))?;
            if !(200..300).contains(&status_code) {
                return Err(WatchtowerError::Http(format!(
                    "hibp range endpoint returned HTTP {status_code}"
                )));
            }

            let is_chunked = lines.any(|line| {
                line.split_once(':').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("transfer-encoding")
                        && v.to_ascii_lowercase().contains("chunked")
                })
            });

            let raw_body = &raw[header_end + 4..];
            let body_bytes = if is_chunked {
                decode_chunked_body(raw_body)?
            } else {
                raw_body.to_vec()
            };
            if body_bytes.len() > MAX_HIBP_RANGE_RESPONSE_BYTES {
                return Err(WatchtowerError::Http(format!(
                    "hibp range response exceeds maximum allowed size of {MAX_HIBP_RANGE_RESPONSE_BYTES} bytes"
                )));
            }
            String::from_utf8(body_bytes)
                .map_err(|err| WatchtowerError::Http(format!("invalid UTF-8 in range body: {err}")))
        })
        .await
        .map_err(|_| WatchtowerError::Http(format!("HIBP request to '{host}' timed out")))??;

        parse_range_response(&body)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn format_hibp_tls_error(
    host: &str,
    security_level: SecurityLevel,
    require_pq: bool,
    err: impl std::fmt::Display,
) -> String {
    match security_level {
        SecurityLevel::Cnsa2 => format!(
            "HIBP TLS to '{host}' was refused under CNSA 2.0 strict post-quantum mode (server may not offer ML-KEM-1024 key exchange): {err}. To allow classical TLS fallback for '{host}', switch the vault Security level to Standard (and ensure per-endpoint require_pq is off)."
        ),
        SecurityLevel::Standard if require_pq => format!(
            "HIBP TLS to '{host}' was refused because require_pq is enabled (server may not offer ML-KEM key exchange): {err}. To allow classical TLS fallback for '{host}', disable require_pq."
        ),
        SecurityLevel::Standard => format!("range TLS request to '{host}' failed: {err}"),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, WatchtowerError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(rel_end) = raw[cursor..].windows(2).position(|w| w == b"\r\n") else {
            return Err(WatchtowerError::Http(
                "truncated chunk size in HIBP response".to_owned(),
            ));
        };
        let size_str = std::str::from_utf8(&raw[cursor..cursor + rel_end])
            .map_err(|_| WatchtowerError::Http("invalid UTF-8 in chunk size".to_owned()))?;
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| WatchtowerError::Http(format!("invalid chunk size '{hex_part}'")))?;
        cursor += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if cursor.saturating_add(chunk_len) > raw.len() {
            return Err(WatchtowerError::Http(
                "truncated chunk payload in HIBP response".to_owned(),
            ));
        }
        if out.len().saturating_add(chunk_len) > MAX_HIBP_RANGE_RESPONSE_BYTES {
            return Err(WatchtowerError::Http(format!(
                "hibp range response exceeds maximum allowed size of {MAX_HIBP_RANGE_RESPONSE_BYTES} bytes"
            )));
        }
        out.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor = cursor.saturating_add(chunk_len + 2);
    }
    Ok(out)
}

/// Compute the 5-character uppercase hex SHA-1 prefix and zeroizing 35-character uppercase
/// hex suffix mandated by the HIBP Pwned Passwords v3 Range API.
///
/// Confined strictly to `arxiph-watchtower::hibp`.
fn sha1_prefix_and_suffix(password: &SecretString) -> (String, Zeroizing<String>) {
    let mut hasher = Sha1::new();
    hasher.update(password.expose_secret().as_bytes());
    let digest = hasher.finalize();

    let mut raw = Zeroizing::new([0u8; 20]);
    raw.copy_from_slice(digest.as_ref());

    let full_hex = Zeroizing::new(hex::encode_upper(raw.as_slice()));
    let prefix = full_hex
        .get(..SHA1_PREFIX_HEX_LEN)
        .unwrap_or_default()
        .to_owned();
    let suffix = Zeroizing::new(
        full_hex
            .get(SHA1_PREFIX_HEX_LEN..)
            .unwrap_or_default()
            .to_owned(),
    );
    (prefix, suffix)
}

/// Parse an HIBP Range API response body, normalizing suffixes to uppercase ASCII hex and
/// strictly discarding `:0` synthetic padding entries.
pub(crate) fn parse_range_response(body: &str) -> Result<Vec<(String, u64)>, WatchtowerError> {
    let mut entries = Vec::new();

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let Some((raw_suffix, raw_count)) = line.split_once(':') else {
            return Err(WatchtowerError::InvalidResponse(
                "missing ':' delimiter in range response line".to_owned(),
            ));
        };

        let suffix = raw_suffix.trim();
        if suffix.len() != SHA1_SUFFIX_HEX_LEN || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(WatchtowerError::InvalidResponse(
                "invalid 35-character hex suffix in range response".to_owned(),
            ));
        }

        let count: u64 = raw_count.trim().parse().map_err(|_| {
            WatchtowerError::InvalidResponse(
                "invalid prevalence counter in range response".to_owned(),
            )
        })?;

        // Ignore synthetic `Add-Padding: true` dummy entries (`count == 0`).
        if count == 0 {
            continue;
        }

        entries.push((suffix.to_ascii_uppercase(), count));
    }

    Ok(entries)
}

/// Compare `target_suffix` against every non-zero range entry in constant time.
fn match_suffix_constant_time(entries: &[(String, u64)], target_suffix: &str) -> u64 {
    let target_bytes = target_suffix.as_bytes();
    let mut matched_count = 0u64;

    for (candidate, count) in entries {
        if bool::from(candidate.as_bytes().ct_eq(target_bytes)) {
            matched_count = *count;
        }
    }

    matched_count
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use arxiph_crypto::secret::SecretString;

    use super::{
        HIBP_ADD_PADDING_HEADER, HIBP_DEFAULT_BASE_URL, HIBP_USER_AGENT, HibpClient, HibpConfig,
        match_suffix_constant_time, parse_range_response, sha1_prefix_and_suffix,
    };

    #[test]
    fn default_config_uses_frozen_literals() {
        let cfg = HibpConfig::default();
        assert_eq!(cfg.base_url, HIBP_DEFAULT_BASE_URL);
        assert_eq!(cfg.user_agent, HIBP_USER_AGENT);
        assert_eq!(cfg.timeout_secs, 15);
        assert!(!cfg.require_pq);
        assert_eq!(HIBP_DEFAULT_BASE_URL, "https://api.pwnedpasswords.com");
        assert_eq!(HIBP_ADD_PADDING_HEADER, "Add-Padding");
        assert_eq!(HIBP_USER_AGENT, "Arxiph-Watchtower/0.1");
    }

    #[test]
    fn sha1_prefix_and_suffix_match_standard_vectors() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (prefix, suffix) = sha1_prefix_and_suffix(&SecretString::from("password"));
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix.as_str(), "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert_eq!(prefix.len(), 5);
        assert_eq!(suffix.len(), 35);

        // SHA-1("abc") = A9993E364706816ABA3E25717850C26C9CD0D89D (FIPS 180-4)
        let (abc_prefix, abc_suffix) = sha1_prefix_and_suffix(&SecretString::from("abc"));
        assert_eq!(abc_prefix, "A9993");
        assert_eq!(abc_suffix.as_str(), "E364706816ABA3E25717850C26C9CD0D89D");
    }

    #[test]
    fn parse_range_response_filters_zero_padding_and_normalizes_hex() {
        let body = concat!(
            "003D68EB55068C33ACE09247EE4C639306B:3\r\n",
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n",
            "1e4c9b93f3f0682250b6cf8331b7ee68fd9:42\n",
            "\n",
        );
        let entries = parse_range_response(body).unwrap();
        assert_eq!(entries.len(), 2);
        // `:0` padded dummy entry MUST be ignored
        assert_eq!(
            match_suffix_constant_time(&entries, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            0
        );
        // Lowercase hex normalized to uppercase
        assert_eq!(
            match_suffix_constant_time(&entries, "1E4C9B93F3F0682250B6CF8331B7EE68FD9"),
            42
        );
    }

    #[test]
    fn parse_range_response_rejects_malformed_lines() {
        assert!(parse_range_response("NOT_A_VALID_LINE\n").is_err());
        assert!(parse_range_response("SHORT:5\n").is_err());
        assert!(parse_range_response("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ:5\n").is_err());
        assert!(parse_range_response("1E4C9B93F3F0682250B6CF8331B7EE68FD8:notanumber\n").is_err());
    }

    #[test]
    fn rejects_non_loopback_http_and_invalid_config() {
        assert!(
            HibpClient::new(HibpConfig {
                base_url: "http://api.pwnedpasswords.com".to_owned(),
                ..HibpConfig::default()
            })
            .is_err()
        );
        assert!(
            HibpClient::new(HibpConfig {
                base_url: "ftp://api.pwnedpasswords.com".to_owned(),
                ..HibpConfig::default()
            })
            .is_err()
        );
        assert!(
            HibpClient::new(HibpConfig {
                user_agent: "   ".to_owned(),
                ..HibpConfig::default()
            })
            .is_err()
        );
        assert!(HibpClient::new(HibpConfig::default()).is_ok());
        assert!(
            HibpClient::new(HibpConfig {
                base_url: "http://127.0.0.1:18080".to_owned(),
                ..HibpConfig::default()
            })
            .is_ok()
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn rustls_prefers_post_quantum_x25519_mlkem768() {
        assert!(super::pq_tls_key_exchange_preferred());
    }
}
