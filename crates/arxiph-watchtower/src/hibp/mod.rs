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
//! - **Post-quantum TLS:** Uses `reqwest` over `rustls` (`aws_lc_rs` + `prefer-post-quantum`,
//!   preferring `X25519MLKEM768` hybrid key exchange; zero OpenSSL), disables HTTP redirects,
//!   and rejects non-loopback `http://` base URLs.
//! - **SHA-1 confinement:** This module is the **only** file in the entire workspace
//!   permitted to import `sha1`. SHA-1 is mandated solely by the external HIBP v3 Range API
//!   and is never used for any vault cryptography.

use std::collections::BTreeMap;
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
    /// Post-quantum TLS 1.3 security level enforced for HTTPS connections (never falls back
    /// silently to classical-only key exchange).
    pub security_level: SecurityLevel,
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

/// Returns `true` when the compiled `rustls` `aws_lc_rs` provider prefers hybrid
/// post-quantum `X25519MLKEM768` as its first key-exchange group.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn pq_tls_key_exchange_preferred() -> bool {
    rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS
        .first()
        .is_some_and(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
}

/// Build a strict hybrid / post-quantum-only TLS 1.3 `rustls::ClientConfig` for HIBP range
/// requests that refuses classical-only peers (zero silent fallback to bare X25519/P-256/P-384).
#[cfg(not(target_arch = "wasm32"))]
pub fn build_strict_pq_tls_config(
    level: SecurityLevel,
    extra_root_certs_der: &[Vec<u8>],
) -> Result<rustls::ClientConfig, WatchtowerError> {
    use std::sync::Arc;

    use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
    use rustls_pki_types::CertificateDer;

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    match level {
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

/// Async client for opt-in Have I Been Pwned k-anonymity range queries.
#[derive(Debug, Clone)]
pub struct HibpClient {
    client: reqwest::Client,
    base_url: String,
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
        let builder = {
            let tls_cfg =
                build_strict_pq_tls_config(config.security_level, &config.extra_root_certs_der)?;
            builder
                .tls_backend_preconfigured(tls_cfg)
                .https_only(require_https)
                .timeout(Duration::from_secs(config.timeout_secs.max(1)))
                .redirect(reqwest::redirect::Policy::none())
        };

        #[cfg(target_arch = "wasm32")]
        let _ = require_https;

        let client = builder
            .build()
            .map_err(|err| WatchtowerError::Http(format!("failed to build http client: {err}")))?;

        Ok(Self {
            client,
            base_url: trimmed_base,
        })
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
        const MAX_HIBP_RANGE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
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
