// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Configuration, loopback bind validation, and upstream TLS routing for [`crate::http_proxy`].

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::policy::HostPattern;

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

/// Configuration for [`crate::http_proxy::OutboundProxyHandle`].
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
    /// Vault cryptographic security level governing upstream TLS (`Standard` or `Cnsa2`).
    pub security_level: arxiph_crypto::SecurityLevel,
    /// Per-host `require_pq` toggle refusing classical-only upstream TLS even under `Standard`.
    pub require_pq_hosts: HashSet<String>,
    /// Optional custom DER-encoded root CA certificates for hermetic loopback HTTPS tests.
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
pub(crate) struct UpstreamTlsRouter {
    security_level: arxiph_crypto::SecurityLevel,
    default_cfg: Arc<rustls::ClientConfig>,
    strict_cfg: Arc<rustls::ClientConfig>,
    require_pq_hosts: HashSet<String>,
}

impl UpstreamTlsRouter {
    pub(crate) fn build(config: &OutboundProxyConfig) -> Result<Self, String> {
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

    pub(crate) fn policy_for_host(&self, host: &str) -> crate::tls::UpstreamTlsPolicy {
        let norm = HostPattern::normalize_host(host);
        let require_pq = self.require_pq_hosts.contains(&norm);
        crate::tls::UpstreamTlsPolicy::from_level(self.security_level, require_pq)
    }

    pub(crate) fn config_for_host(&self, host: &str) -> Arc<rustls::ClientConfig> {
        let norm = HostPattern::normalize_host(host);
        if self.require_pq_hosts.contains(&norm) {
            Arc::clone(&self.strict_cfg)
        } else {
            Arc::clone(&self.default_cfg)
        }
    }
}
