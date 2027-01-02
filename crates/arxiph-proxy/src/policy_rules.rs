// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Host-bound [`SecretRule`], [`HostPattern`], [`InjectionMode`], and [`SeatGrant`] definitions.

use std::fmt;

use arxiph_crypto::secret::{ExposeSecret, REDACTED, SecretString};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::policy_matching::{
    DEFAULT_HTTPS_PORT, is_https_scheme, matches_host_and_port, matches_host_ignoring_port,
    matches_path_prefix, normalize_host_str, parse_host_and_optional_port,
};
use crate::policy_types::ApprovalMode;

/// Host matching rule for secret destination binding (`exact` or `*.suffix`, with optional
/// `:port` defaulting to HTTPS port `443`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPattern(pub String);

impl HostPattern {
    /// Normalize a host string by stripping optional `:port` and IPv6 brackets, lowercasing.
    #[must_use]
    pub fn normalize_host(raw: &str) -> String {
        normalize_host_str(raw)
    }

    /// Returns `true` when `candidate_host` (defaulting to port 443 unless `:port` is present)
    /// satisfies this exact or `*.suffix` host pattern and pinned port.
    #[must_use]
    pub fn matches(&self, candidate_host: &str) -> bool {
        let Some((cand_host, cand_port)) = parse_host_and_optional_port(candidate_host) else {
            return false;
        };
        matches_host_and_port(&self.0, &cand_host, cand_port.unwrap_or(DEFAULT_HTTPS_PORT))
    }

    /// Returns `true` when `(candidate_host, port)` matches this pattern's host and pinned port
    /// (defaulting to port `443` when the pattern omits `:port`).
    #[must_use]
    pub fn matches_host_and_port(&self, candidate_host: &str, port: u16) -> bool {
        matches_host_and_port(&self.0, candidate_host, port)
    }

    /// Returns `true` when `candidate_host` matches this pattern's host regardless of port.
    #[must_use]
    pub fn matches_host_ignoring_port(&self, candidate_host: &str) -> bool {
        matches_host_ignoring_port(&self.0, candidate_host)
    }
}

/// How an outbound HTTP request receives a resolved secret value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum InjectionMode {
    /// Set or overwrite a header using `{v}` as the secret placeholder (e.g. `Authorization: Bearer {v}`).
    Header { name: String, template: String },
    /// Set `Authorization: Basic base64(username:secret)`.
    Basic { username: String },
    /// Append or replace a query parameter (`?key=<secret>`).
    QueryParam { name: String },
    /// Replace occurrences of the rule's `cx://...` reference in headers or body.
    ReplaceRef,
    /// Strip placeholder AWS SigV4 signature and re-sign with real AWS credentials (`aws-sigv4`).
    AwsSigV4 {
        access_key_id: String,
        region: String,
        service: String,
    },
}

/// A host-bound secret injection rule connecting a `cx://` reference to allowed destinations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRule {
    pub id: String,
    pub name: String,
    /// Canonical `cx://<vault>/<item>/<field>` reference (non-secret locator).
    pub secret_ref: String,
    pub hosts: Vec<HostPattern>,
    pub path_prefix: Option<String>,
    pub injection: InjectionMode,
}

impl SecretRule {
    /// Returns `true` when `(scheme, host, port, path)` falls strictly within this rule's
    /// destination binding. Always requires `scheme == "https"`, exact host+port match, and a
    /// traversal-safe path matching `path_prefix` on a segment boundary.
    #[must_use]
    pub fn matches_endpoint(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
        if !is_https_scheme(scheme) {
            return false;
        }
        let host_ok = self
            .hosts
            .iter()
            .any(|p| p.matches_host_and_port(host, port));
        if !host_ok {
            return false;
        }
        matches_path_prefix(path, self.path_prefix.as_deref())
    }

    /// Returns `true` when HTTPS `host` (port 443 unless `:port` is present) and `path` fall
    /// within this rule's destination binding.
    #[must_use]
    pub fn matches_destination(&self, host: &str, path: &str) -> bool {
        let Some((cand_host, cand_port)) = parse_host_and_optional_port(host) else {
            return false;
        };
        self.matches_endpoint(
            "https",
            &cand_host,
            cand_port.unwrap_or(DEFAULT_HTTPS_PORT),
            path,
        )
    }

    /// Returns `true` when `(host, port)` matches any host pattern on this rule.
    #[must_use]
    pub fn matches_host_and_port(&self, host: &str, port: u16) -> bool {
        self.hosts
            .iter()
            .any(|p| p.matches_host_and_port(host, port))
    }

    /// Returns `true` when `host` (default port 443) matches any host pattern on this rule.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|p| p.matches(host))
    }

    /// Returns `true` when `host` matches any host pattern on this rule regardless of port.
    #[must_use]
    pub fn matches_host_ignoring_port(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|p| p.matches_host_ignoring_port(host))
    }
}

/// Per-seat grant authorizing proxy authentication and specific host-bound secret rules.
#[derive(Clone)]
pub struct SeatGrant {
    pub seat_id: String,
    pub seat_label: String,
    pub proxy_token: SecretString,
    pub rule_ids: Vec<String>,
    pub approval_mode: ApprovalMode,
    pub expires_at_unix_secs: Option<u64>,
}

impl fmt::Debug for SeatGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeatGrant")
            .field("seat_id", &self.seat_id)
            .field("seat_label", &self.seat_label)
            .field("proxy_token", &REDACTED)
            .field("rule_ids", &self.rule_ids)
            .field("approval_mode", &self.approval_mode)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .finish()
    }
}

impl SeatGrant {
    /// Constant-time verification of a seat's proxy bearer/Basic password token.
    /// Fails closed on empty tokens.
    #[must_use]
    pub fn verify_token(&self, candidate: &str) -> bool {
        let expected = self.proxy_token.expose_secret().as_bytes();
        let got = candidate.as_bytes();
        !expected.is_empty()
            && !got.is_empty()
            && expected.len() == got.len()
            && bool::from(expected.ct_eq(got))
    }

    /// Returns `true` if `now_unix_secs` is past `expires_at_unix_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_unix_secs: u64) -> bool {
        match self.expires_at_unix_secs {
            Some(exp) => now_unix_secs >= exp,
            None => false,
        }
    }

    /// Returns `true` when this grant permits `rule_id`.
    #[must_use]
    pub fn allows_rule(&self, rule_id: &str) -> bool {
        self.rule_ids.iter().any(|r| r == rule_id || r == "*")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_pattern_matches_exact_wildcard_and_explicit_ports_safely() {
        let exact = HostPattern("api.openai.com".to_owned());
        assert!(exact.matches("api.openai.com"));
        assert!(exact.matches("API.OPENAI.COM:443"));
        assert!(!exact.matches("api.openai.com:8080"));
        assert!(!exact.matches("api.openai.com:80"));
        assert!(!exact.matches("evil.api.openai.com"));

        let pinned_port = HostPattern("api.openai.com:8443".to_owned());
        assert!(pinned_port.matches_host_and_port("api.openai.com", 8443));
        assert!(!pinned_port.matches_host_and_port("api.openai.com", 443));

        let wild = HostPattern("*.amazonaws.com".to_owned());
        assert!(wild.matches("s3.us-east-1.amazonaws.com"));
        assert!(wild.matches("sts.amazonaws.com:443"));
        assert!(!wild.matches("sts.amazonaws.com:8443"));
        assert!(!wild.matches("amazonaws.com"));
        assert!(!wild.matches("evilamazonaws.com"));
    }

    #[test]
    fn secret_rule_binds_scheme_port_and_rejects_path_traversal() {
        let rule = SecretRule {
            id: "r1".to_owned(),
            name: "Scoped Key".to_owned(),
            secret_ref: "cx://Work/Api/key".to_owned(),
            hosts: vec![HostPattern("api.example.com".to_owned())],
            path_prefix: Some("/v1/allowed".to_owned()),
            injection: InjectionMode::ReplaceRef,
        };
        assert!(rule.matches_endpoint("https", "api.example.com", 443, "/v1/allowed"));
        assert!(rule.matches_endpoint("https", "api.example.com", 443, "/v1/allowed/items"));
        assert!(!rule.matches_endpoint("http", "api.example.com", 80, "/v1/allowed/items"));
        assert!(!rule.matches_endpoint("http", "api.example.com", 443, "/v1/allowed/items"));
        assert!(!rule.matches_endpoint("https", "api.example.com", 8443, "/v1/allowed/items"));
        assert!(!rule.matches_endpoint("https", "api.example.com", 443, "/v1/allowed-evil"));
        assert!(!rule.matches_endpoint("https", "api.example.com", 443, "/v1/allowed/../admin"));
        assert!(!rule.matches_endpoint(
            "https",
            "api.example.com",
            443,
            "/v1/allowed/%2e%2e/admin"
        ));
        assert!(!rule.matches_endpoint("https", "api.example.com", 443, "/v1/allowed/%2fadmin"));
        assert!(!rule.matches_endpoint("https", "api.example.com", 443, "/v1/allowed\\..\\admin"));
    }
}
