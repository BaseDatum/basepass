// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Host-bound secret injection rules, seat grants, interactive approvals (`Always`,
//! `AskEachTime`, `AskOncePerSession`, expiry), and metadata-only audit trail.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::policy_matching::{DEFAULT_HTTPS_PORT, parse_host_and_optional_port};

pub use crate::policy_rules::{HostPattern, InjectionMode, SeatGrant, SecretRule};
pub use crate::policy_types::{
    ApprovalDecision, ApprovalHandler, ApprovalMode, ApprovalRequest, AuditSink,
    ClassicalTlsObservation, InteractiveApprovalBridge, MemorySecretResolver, ProxyAuditAction,
    ProxyAuditEntry, ProxyAuditLog, SecretResolver, StaticApprovalHandler,
};

/// Unified policy engine coordinating grants, rules, session approval cache, expiry, and audit.
pub struct PolicyEngine {
    rules: Mutex<Vec<SecretRule>>,
    grants: Mutex<Vec<SeatGrant>>,
    /// Approved `(seat_id, rule_id, host)` tuples for `ApprovalMode::AskOncePerSession`.
    session_approvals: Mutex<HashSet<(String, String, String)>>,
    approval_handler: Arc<dyn ApprovalHandler>,
    audit: Arc<ProxyAuditLog>,
    clock_override: Mutex<Option<u64>>,
    /// Deduplicated upstream hosts that negotiated classical-only TLS under Standard mode.
    classical_tls_hosts: Mutex<BTreeMap<String, ClassicalTlsObservation>>,
}

impl PolicyEngine {
    #[must_use]
    pub fn new(approval_handler: Arc<dyn ApprovalHandler>, audit: Arc<ProxyAuditLog>) -> Self {
        Self {
            rules: Mutex::new(Vec::new()),
            grants: Mutex::new(Vec::new()),
            session_approvals: Mutex::new(HashSet::new()),
            approval_handler,
            audit,
            clock_override: Mutex::new(None),
            classical_tls_hosts: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn add_rule(&self, rule: SecretRule) {
        if let Ok(mut rules) = self.rules.lock() {
            rules.retain(|r| r.id != rule.id);
            rules.push(rule);
        }
    }

    pub fn add_grant(&self, grant: SeatGrant) {
        if let Ok(mut grants) = self.grants.lock() {
            grants.retain(|g| g.seat_id != grant.seat_id);
            grants.push(grant);
        }
    }

    pub fn remove_grant(&self, seat_id: &str) {
        if let Ok(mut grants) = self.grants.lock() {
            grants.retain(|g| g.seat_id != seat_id);
        }
    }

    pub fn set_clock_override(&self, unix_secs: Option<u64>) {
        if let Ok(mut c) = self.clock_override.lock() {
            *c = unix_secs;
        }
    }

    pub fn clear_session_approvals(&self) {
        if let Ok(mut s) = self.session_approvals.lock() {
            s.clear();
        }
    }

    #[must_use]
    pub fn now_unix_secs(&self) -> u64 {
        if let Ok(c) = self.clock_override.lock()
            && let Some(ts) = *c
        {
            return ts;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn audit_log(&self) -> Arc<ProxyAuditLog> {
        Arc::clone(&self.audit)
    }

    /// Authenticate an active, non-expired seat by proxy token (constant-time).
    #[must_use]
    pub fn authenticate_seat(&self, token: &str) -> Option<SeatGrant> {
        if token.is_empty() {
            return None;
        }
        let now = self.now_unix_secs();
        let grants = self.grants.lock().ok()?;
        grants
            .iter()
            .find(|g| !g.is_expired(now) && g.verify_token(token))
            .cloned()
    }

    /// Authenticate a specific active, non-expired `seat_id` by proxy token (constant-time).
    #[must_use]
    pub fn authenticate_seat_for_id(&self, seat_id: &str, token: &str) -> Option<SeatGrant> {
        if seat_id.trim().is_empty() || token.is_empty() {
            return None;
        }
        let now = self.now_unix_secs();
        let grants = self.grants.lock().ok()?;
        grants
            .iter()
            .find(|g| g.seat_id == seat_id && !g.is_expired(now) && g.verify_token(token))
            .cloned()
    }

    /// Returns `true` when at least one configured rule matches `(host, port)`.
    #[must_use]
    pub fn has_rule_for_host_and_port(&self, host: &str, port: u16) -> bool {
        self.rules
            .lock()
            .map(|r| r.iter().any(|rule| rule.matches_host_and_port(host, port)))
            .unwrap_or(false)
    }

    /// Returns `true` when at least one configured rule matches `host` (default port 443).
    #[must_use]
    pub fn has_rule_for_host(&self, host: &str) -> bool {
        self.rules
            .lock()
            .map(|r| r.iter().any(|rule| rule.matches_host(host)))
            .unwrap_or(false)
    }

    /// Returns `true` when at least one configured rule matches `host` on any port.
    #[must_use]
    pub fn has_any_rule_for_host(&self, host: &str) -> bool {
        self.rules
            .lock()
            .map(|r| r.iter().any(|rule| rule.matches_host_ignoring_port(host)))
            .unwrap_or(false)
    }

    /// Return all rules matching `(scheme, host, port, path)` that `grant` permits.
    #[must_use]
    pub fn matching_rules_for_endpoint(
        &self,
        grant: &SeatGrant,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
    ) -> Vec<SecretRule> {
        self.rules
            .lock()
            .map(|rules| {
                rules
                    .iter()
                    .filter(|r| {
                        grant.allows_rule(&r.id) && r.matches_endpoint(scheme, host, port, path)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Return all HTTPS rules matching `(host, path)` that `grant` permits.
    #[must_use]
    pub fn matching_rules(&self, grant: &SeatGrant, host: &str, path: &str) -> Vec<SecretRule> {
        let Some((cand_host, cand_port)) = parse_host_and_optional_port(host) else {
            return Vec::new();
        };
        self.matching_rules_for_endpoint(
            grant,
            "https",
            &cand_host,
            cand_port.unwrap_or(DEFAULT_HTTPS_PORT),
            path,
        )
    }

    /// Look up any rule owning `secret_ref` (`cx://...`).
    #[must_use]
    pub fn find_rule_by_ref(&self, secret_ref: &str) -> Option<SecretRule> {
        self.rules
            .lock()
            .ok()
            .and_then(|rules| rules.iter().find(|r| r.secret_ref == secret_ref).cloned())
    }

    /// Returns `true` when `seat_id` has an active, non-expired grant permitting `rule_id`.
    #[must_use]
    pub fn seat_allows_rule(&self, seat_id: &str, rule_id: &str) -> bool {
        let now = self.now_unix_secs();
        self.grants
            .lock()
            .map(|grants| {
                grants
                    .iter()
                    .find(|g| g.seat_id == seat_id)
                    .is_some_and(|g| !g.is_expired(now) && g.allows_rule(rule_id))
            })
            .unwrap_or(false)
    }

    /// Snapshot all configured secret rules.
    #[must_use]
    pub fn list_rules(&self) -> Vec<SecretRule> {
        self.rules.lock().map(|r| r.clone()).unwrap_or_default()
    }

    /// Snapshot all configured seat grants.
    #[must_use]
    pub fn list_grants(&self) -> Vec<SeatGrant> {
        self.grants.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Enforce grant expiry, rule permission, destination `(scheme, host, port, path)` binding,
    /// and interactive approval before allowing secret injection.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_rule_use_for_endpoint(
        &self,
        grant: &SeatGrant,
        rule: &SecretRule,
        scheme: &str,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> Result<(), String> {
        let now = self.now_unix_secs();
        if grant.is_expired(now) {
            self.record_audit(
                grant,
                &rule.name,
                host,
                method,
                path,
                ProxyAuditAction::BlockedExpired,
                "seat grant expired",
            );
            return Err("seat grant has expired".to_owned());
        }
        if !grant.allows_rule(&rule.id) {
            self.record_audit(
                grant,
                &rule.name,
                host,
                method,
                path,
                ProxyAuditAction::BlockedUnauthorized,
                "rule not included in seat grant",
            );
            return Err(format!(
                "seat '{}' is not granted '{}'",
                grant.seat_label, rule.name
            ));
        }
        if !rule.matches_endpoint(scheme, host, port, path) {
            self.record_audit(
                grant,
                &rule.name,
                host,
                method,
                path,
                ProxyAuditAction::BlockedHostMismatch,
                "destination scheme/host/port/path not bound to secret rule",
            );
            return Err(format!(
                "secret '{}' is not bound to '{scheme}://{host}:{port}{path}'",
                rule.name
            ));
        }
        self.enforce_approval_mode(grant, &rule.id, &rule.name, host, method, path)
            .await
    }

    /// Enforce grant expiry, rule permission, HTTPS host/path binding, and interactive approval.
    pub async fn authorize_rule_use(
        &self,
        grant: &SeatGrant,
        rule: &SecretRule,
        host: &str,
        method: &str,
        path: &str,
    ) -> Result<(), String> {
        let Some((cand_host, cand_port)) = parse_host_and_optional_port(host) else {
            self.record_audit(
                grant,
                &rule.name,
                host,
                method,
                path,
                ProxyAuditAction::BlockedHostMismatch,
                "malformed destination host",
            );
            return Err(format!("malformed destination host '{host}'"));
        };
        self.authorize_rule_use_for_endpoint(
            grant,
            rule,
            "https",
            &cand_host,
            cand_port.unwrap_or(DEFAULT_HTTPS_PORT),
            method,
            path,
        )
        .await
    }

    /// Enforce live grant membership, expiry, endpoint scope (`endpoint_id`), and interactive
    /// approval for a non-HTTP protocol endpoint (Redis, Postgres, or mTLS).
    pub async fn authorize_endpoint_use(
        &self,
        grant: &SeatGrant,
        endpoint_id: &str,
        endpoint_name: &str,
        upstream_host: &str,
        protocol_label: &str,
    ) -> Result<(), String> {
        let now = self.now_unix_secs();
        let active_grant = self
            .grants
            .lock()
            .ok()
            .and_then(|gs| gs.iter().find(|g| g.seat_id == grant.seat_id).cloned());
        let Some(live_grant) = active_grant else {
            self.record_audit(
                grant,
                endpoint_name,
                upstream_host,
                protocol_label,
                endpoint_id,
                ProxyAuditAction::BlockedUnauthorized,
                "seat grant revoked or not registered",
            );
            return Err("seat grant is not active".to_owned());
        };
        if live_grant.is_expired(now) {
            self.record_audit(
                &live_grant,
                endpoint_name,
                upstream_host,
                protocol_label,
                endpoint_id,
                ProxyAuditAction::BlockedExpired,
                "seat grant expired",
            );
            return Err("seat grant has expired".to_owned());
        }
        if !live_grant.allows_rule(endpoint_id) {
            self.record_audit(
                &live_grant,
                endpoint_name,
                upstream_host,
                protocol_label,
                endpoint_id,
                ProxyAuditAction::BlockedUnauthorized,
                "protocol endpoint not included in seat grant",
            );
            return Err(format!(
                "seat '{}' is not granted endpoint '{}'",
                live_grant.seat_label, endpoint_name
            ));
        }
        self.enforce_approval_mode(
            &live_grant,
            endpoint_id,
            endpoint_name,
            upstream_host,
            protocol_label,
            endpoint_id,
        )
        .await
    }

    async fn enforce_approval_mode(
        &self,
        grant: &SeatGrant,
        scope_id: &str,
        secret_name: &str,
        host: &str,
        method: &str,
        path: &str,
    ) -> Result<(), String> {
        if grant.approval_mode == ApprovalMode::Always {
            return Ok(());
        }
        let cache_key = (
            grant.seat_id.clone(),
            scope_id.to_owned(),
            HostPattern::normalize_host(host),
        );
        if grant.approval_mode == ApprovalMode::AskOncePerSession
            && let Ok(cache) = self.session_approvals.lock()
            && cache.contains(&cache_key)
        {
            return Ok(());
        }

        let decision = self
            .approval_handler
            .request_approval(ApprovalRequest {
                request_id: Uuid::now_v7(),
                seat_id: grant.seat_id.clone(),
                seat_label: grant.seat_label.clone(),
                secret_name: secret_name.to_owned(),
                destination_host: host.to_owned(),
                method: method.to_owned(),
                path: path.to_owned(),
                approval_mode: grant.approval_mode,
            })
            .await;

        match decision {
            ApprovalDecision::ApproveOnce | ApprovalDecision::ApproveSession => {
                let detail = if grant.approval_mode == ApprovalMode::AskOncePerSession {
                    if let Ok(mut cache) = self.session_approvals.lock() {
                        cache.insert(cache_key);
                    }
                    "owner approved secret use for session"
                } else {
                    "owner approved one-time secret use"
                };
                self.record_audit(
                    grant,
                    secret_name,
                    host,
                    method,
                    path,
                    ProxyAuditAction::ApprovalGranted,
                    detail,
                );
                Ok(())
            }
            ApprovalDecision::Deny => {
                self.record_audit(
                    grant,
                    secret_name,
                    host,
                    method,
                    path,
                    ProxyAuditAction::ApprovalDenied,
                    "owner denied secret use",
                );
                Err("owner denied secret access".to_owned())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &self,
        grant: &SeatGrant,
        secret_name: &str,
        host: &str,
        method: &str,
        path: &str,
        action: ProxyAuditAction,
        detail: impl Into<String>,
    ) {
        self.audit.record(ProxyAuditEntry {
            id: Uuid::now_v7(),
            timestamp_unix_secs: self.now_unix_secs(),
            seat_id: grant.seat_id.clone(),
            seat_label: grant.seat_label.clone(),
            secret_name: secret_name.to_owned(),
            destination_host: host.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            action,
            detail: detail.into(),
        });
    }

    /// Record a metadata-only audit event for an unauthenticated or unknown-seat refusal without
    /// fabricating a [`SeatGrant`].
    #[allow(clippy::too_many_arguments)]
    pub fn record_unauthenticated_audit(
        &self,
        seat_id: &str,
        secret_name: &str,
        host: &str,
        method: &str,
        path: &str,
        action: ProxyAuditAction,
        detail: impl Into<String>,
    ) {
        self.audit.record(ProxyAuditEntry {
            id: Uuid::now_v7(),
            timestamp_unix_secs: self.now_unix_secs(),
            seat_id: seat_id.to_owned(),
            seat_label: "unauthenticated".to_owned(),
            secret_name: secret_name.to_owned(),
            destination_host: host.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            action,
            detail: detail.into(),
        });
    }

    /// Record the negotiated TLS 1.3 key-exchange group for an upstream connection.
    #[allow(clippy::too_many_arguments)]
    pub fn record_negotiated_tls(
        &self,
        grant: &SeatGrant,
        secret_name: &str,
        host: &str,
        method: &str,
        path: &str,
        source: &str,
        group: rustls::NamedGroup,
    ) {
        let group_label = crate::tls::named_group_label(group);
        if crate::tls::is_pq_kx_group(group) {
            tracing::debug!(
                host = %host,
                kx_group = %group_label,
                source = %source,
                "upstream TLS negotiated post-quantum key exchange"
            );
            return;
        }
        let norm_host = HostPattern::normalize_host(host);
        tracing::warn!(
            host = %norm_host,
            kx_group = %group_label,
            source = %source,
            "upstream TLS negotiated classical key exchange (server did not offer ML-KEM)"
        );
        if let Ok(mut map) = self.classical_tls_hosts.lock() {
            map.insert(
                norm_host.clone(),
                ClassicalTlsObservation {
                    host: norm_host,
                    negotiated_group: group_label.clone(),
                    source: source.to_owned(),
                    observed_at_unix_secs: self.now_unix_secs(),
                },
            );
        }
        self.record_audit(
            grant,
            secret_name,
            host,
            method,
            path,
            ProxyAuditAction::ClassicalTlsFallback,
            format!(
                "upstream TLS negotiated classical key exchange {group_label} (server did not offer ML-KEM)"
            ),
        );
    }

    /// Snapshot all upstream hosts observed negotiating classical-only TLS key exchange.
    #[must_use]
    pub fn classical_tls_observations(&self) -> Vec<ClassicalTlsObservation> {
        self.classical_tls_hosts
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arxiph_crypto::secret::secret_string;

    #[tokio::test]
    async fn approval_modes_ask_once_ask_each_time_and_expiry_work() {
        let approver = Arc::new(StaticApprovalHandler::new(ApprovalDecision::ApproveOnce));
        let audit = Arc::new(ProxyAuditLog::default());
        let engine = PolicyEngine::new(approver.clone(), audit.clone());
        engine.set_clock_override(Some(1_000));

        let rule = SecretRule {
            id: "r1".to_owned(),
            name: "OpenAI API Key".to_owned(),
            secret_ref: "cx://Work/OpenAI/api-key".to_owned(),
            hosts: vec![HostPattern("api.openai.com".to_owned())],
            path_prefix: Some("/v1/".to_owned()),
            injection: InjectionMode::Header {
                name: "Authorization".to_owned(),
                template: "Bearer {v}".to_owned(),
            },
        };
        engine.add_rule(rule.clone());

        let grant_once = SeatGrant {
            seat_id: "seat-once".to_owned(),
            seat_label: "Claude Code".to_owned(),
            proxy_token: secret_string("tok-once".to_owned()),
            rule_ids: vec!["r1".to_owned()],
            approval_mode: ApprovalMode::AskOncePerSession,
            expires_at_unix_secs: Some(2_000),
        };
        engine.add_grant(grant_once.clone());
        assert!(engine.authenticate_seat("tok-once").is_some());

        engine
            .authorize_rule_use(
                &grant_once,
                &rule,
                "api.openai.com",
                "POST",
                "/v1/responses",
            )
            .await
            .expect("first ask_once");
        engine
            .authorize_rule_use(
                &grant_once,
                &rule,
                "api.openai.com",
                "POST",
                "/v1/responses",
            )
            .await
            .expect("second ask_once cached");
        assert_eq!(approver.requests().len(), 1);

        let grant_each = SeatGrant {
            seat_id: "seat-each".to_owned(),
            seat_label: "Codex".to_owned(),
            proxy_token: secret_string("tok-each".to_owned()),
            rule_ids: vec!["r1".to_owned()],
            approval_mode: ApprovalMode::AskEachTime,
            expires_at_unix_secs: Some(2_000),
        };
        engine
            .authorize_rule_use(
                &grant_each,
                &rule,
                "api.openai.com",
                "POST",
                "/v1/responses",
            )
            .await
            .expect("ask_each 1");
        engine
            .authorize_rule_use(
                &grant_each,
                &rule,
                "api.openai.com",
                "POST",
                "/v1/responses",
            )
            .await
            .expect("ask_each 2");
        assert_eq!(approver.requests().len(), 3);

        engine.set_clock_override(Some(2_001));
        assert!(engine.authenticate_seat("tok-once").is_none());
        let err = engine
            .authorize_rule_use(
                &grant_once,
                &rule,
                "api.openai.com",
                "POST",
                "/v1/responses",
            )
            .await
            .expect_err("expired grant must fail");
        assert!(err.contains("expired"));
    }
}
