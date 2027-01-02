// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Host-bound secret injection rules, seat grants, interactive approvals (`Always`,
//! `AskEachTime`, `AskOncePerSession`, expiry), and metadata-only audit trail.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arxiph_crypto::secret::{ExposeSecret, REDACTED, SecretString, secret_string};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use tokio::sync::oneshot;
use uuid::Uuid;

/// Per-grant approval requirement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Inject automatically whenever seat, host, and expiry checks pass.
    Always,
    /// Prompt the owner on every single secret use.
    AskEachTime,
    /// Prompt the owner once per `(seat, rule, host)` within an unlocked session.
    AskOncePerSession,
}

/// Host matching rule for secret destination binding (exact hostname or `*.suffix`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPattern(pub String);

impl HostPattern {
    /// Normalize a host string by stripping optional `:port` and IPv6 brackets, lowercasing.
    #[must_use]
    pub fn normalize_host(raw: &str) -> String {
        let trimmed = raw.trim().to_ascii_lowercase();
        if let Some(rest) = trimmed.strip_prefix('[')
            && let Some((ip, _)) = rest.split_once(']')
        {
            return ip.to_owned();
        }
        if let Some((host, port)) = trimmed.rsplit_once(':')
            && port.chars().all(|c| c.is_ascii_digit())
            && !host.contains(':')
        {
            return host.to_owned();
        }
        trimmed
    }

    /// Returns `true` when `candidate_host` satisfies this exact or `*.suffix` host pattern.
    #[must_use]
    pub fn matches(&self, candidate_host: &str) -> bool {
        let pat = Self::normalize_host(&self.0);
        let host = Self::normalize_host(candidate_host);
        if pat.is_empty() || host.is_empty() {
            return false;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            // Require a real subdomain (`a.suffix`), not `evil-suffix` and not bare `suffix`.
            host.len() > suffix.len() + 1
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        } else {
            host == pat
        }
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
    /// Returns `true` when `host` and `path` fall within this rule's destination binding.
    #[must_use]
    pub fn matches_destination(&self, host: &str, path: &str) -> bool {
        let host_ok = self.hosts.iter().any(|p| p.matches(host));
        if !host_ok {
            return false;
        }
        match &self.path_prefix {
            Some(prefix) if !prefix.is_empty() => path.starts_with(prefix),
            _ => true,
        }
    }

    /// Returns `true` when `host` matches any host pattern on this rule.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|p| p.matches(host))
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
    #[must_use]
    pub fn verify_token(&self, candidate: &str) -> bool {
        let expected = self.proxy_token.expose_secret().as_bytes();
        let got = candidate.as_bytes();
        expected.len() == got.len() && bool::from(expected.ct_eq(got))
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

/// Interactive owner approval request surfaced in the desktop UI (and synced via Private Base).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: Uuid,
    pub seat_id: String,
    pub seat_label: String,
    pub secret_name: String,
    pub destination_host: String,
    pub method: String,
    pub path: String,
    pub approval_mode: ApprovalMode,
}

/// Owner decision on an [`ApprovalRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    ApproveOnce,
    ApproveSession,
    Deny,
}

/// Async approval provider checked whenever a grant requires interactive owner approval.
pub trait ApprovalHandler: Send + Sync {
    fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ApprovalDecision> + Send + '_>>;
}

/// Test/auto handler that always approves (or denies).
pub struct StaticApprovalHandler {
    decision: ApprovalDecision,
    seen: Mutex<Vec<ApprovalRequest>>,
}

impl StaticApprovalHandler {
    #[must_use]
    pub fn new(decision: ApprovalDecision) -> Self {
        Self {
            decision,
            seen: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn requests(&self) -> Vec<ApprovalRequest> {
        self.seen.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ApprovalHandler for StaticApprovalHandler {
    fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ApprovalDecision> + Send + '_>> {
        if let Ok(mut g) = self.seen.lock() {
            g.push(request);
        }
        let d = self.decision;
        Box::pin(async move { d })
    }
}

/// Live interactive approval bridge connecting the proxy/endpoints to the Rune desktop UI.
pub struct InteractiveApprovalBridge {
    pending: Mutex<HashMap<Uuid, oneshot::Sender<ApprovalDecision>>>,
    on_prompt: Arc<dyn Fn(ApprovalRequest) + Send + Sync>,
    timeout: Duration,
}

impl InteractiveApprovalBridge {
    pub fn new(on_prompt: Arc<dyn Fn(ApprovalRequest) + Send + Sync>, timeout: Duration) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            on_prompt,
            timeout,
        }
    }

    pub fn resolve(&self, request_id: Uuid, decision: ApprovalDecision) -> bool {
        let tx = self
            .pending
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&request_id));
        if let Some(tx) = tx {
            let _ = tx.send(decision);
            true
        } else {
            false
        }
    }

    pub fn cancel_all(&self) {
        if let Ok(mut map) = self.pending.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(ApprovalDecision::Deny);
            }
        }
    }
}

impl ApprovalHandler for InteractiveApprovalBridge {
    fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ApprovalDecision> + Send + '_>> {
        let (tx, rx) = oneshot::channel();
        let req_id = request.request_id;
        if let Ok(mut map) = self.pending.lock() {
            map.insert(req_id, tx);
        }
        (self.on_prompt)(request);
        let timeout = self.timeout;
        Box::pin(async move {
            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(decision)) => decision,
                _ => {
                    // Timed out: drop the waiter so a late answer cannot resolve it.
                    if let Ok(mut map) = self.pending.lock() {
                        map.remove(&req_id);
                    }
                    ApprovalDecision::Deny
                }
            }
        })
    }
}

/// Audit event kind recorded for every proxy/endpoint injection, block, or approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyAuditAction {
    Injected,
    BlockedHostMismatch,
    BlockedUnauthorized,
    BlockedExpired,
    BlockedLocked,
    ApprovalGranted,
    ApprovalDenied,
    ProtocolAuthenticated,
    /// Upstream TLS connection under Standard mode fell back to a classical key-exchange group
    /// because the remote server did not offer ML-KEM.
    ClassicalTlsFallback,
    /// Upstream TLS connection was refused under CNSA 2.0 or per-endpoint `require_pq` because
    /// the remote server did not offer the required ML-KEM key-exchange group.
    BlockedClassicalTls,
}

/// Metadata record of an upstream host that negotiated a classical-only TLS key-exchange group
/// (surfaced in the Security view's Quantum exposure section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicalTlsObservation {
    pub host: String,
    pub negotiated_group: String,
    pub source: String,
    pub observed_at_unix_secs: u64,
}

/// Metadata-only audit entry (NEVER stores raw secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyAuditEntry {
    pub id: Uuid,
    pub timestamp_unix_secs: u64,
    pub seat_id: String,
    pub seat_label: String,
    pub secret_name: String,
    pub destination_host: String,
    pub method: String,
    pub path: String,
    pub action: ProxyAuditAction,
    pub detail: String,
}

/// Callback invoked whenever a new metadata-only audit entry is recorded.
pub type AuditSink = Arc<dyn Fn(&ProxyAuditEntry) + Send + Sync>;

/// Thread-safe audit sink storing metadata-only proxy/endpoint events (with optional callback to
/// persist into Private Base `activity_events`).
pub struct ProxyAuditLog {
    entries: Mutex<VecDeque<ProxyAuditEntry>>,
    max_entries: usize,
    on_record: Option<AuditSink>,
}

impl Default for ProxyAuditLog {
    fn default() -> Self {
        Self::new(500)
    }
}

impl ProxyAuditLog {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(max_entries.min(512))),
            max_entries: max_entries.max(16),
            on_record: None,
        }
    }

    #[must_use]
    pub fn with_sink(max_entries: usize, sink: AuditSink) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(max_entries.min(512))),
            max_entries: max_entries.max(16),
            on_record: Some(sink),
        }
    }

    pub fn record(&self, entry: ProxyAuditEntry) {
        if let Some(sink) = &self.on_record {
            sink(&entry);
        }
        if let Ok(mut q) = self.entries.lock() {
            if q.len() >= self.max_entries {
                q.pop_front();
            }
            q.push_back(entry);
        }
    }

    #[must_use]
    pub fn list(&self) -> Vec<ProxyAuditEntry> {
        self.entries
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Resolver converting `cx://<vault>/<item>/<field>` references into zeroizable secret values.
pub trait SecretResolver: Send + Sync {
    fn resolve(&self, secret_ref: &str) -> Result<SecretString, String>;
    fn is_locked(&self) -> bool {
        false
    }
}

/// Simple in-memory [`SecretResolver`] used by unit/integration tests.
#[derive(Default)]
pub struct MemorySecretResolver {
    secrets: Mutex<BTreeMap<String, SecretString>>,
    locked: Mutex<bool>,
}

impl MemorySecretResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, secret_ref: impl Into<String>, value: impl Into<String>) {
        if let Ok(mut m) = self.secrets.lock() {
            m.insert(secret_ref.into(), secret_string(value.into()));
        }
    }

    pub fn set_locked(&self, locked: bool) {
        if let Ok(mut l) = self.locked.lock() {
            *l = locked;
        }
    }
}

impl SecretResolver for MemorySecretResolver {
    fn resolve(&self, secret_ref: &str) -> Result<SecretString, String> {
        if self.is_locked() {
            return Err("Arxiph vault is locked".to_owned());
        }
        self.secrets
            .lock()
            .ok()
            .and_then(|m| m.get(secret_ref).cloned())
            .ok_or_else(|| format!("secret reference '{secret_ref}' not found"))
    }

    fn is_locked(&self) -> bool {
        self.locked.lock().map(|l| *l).unwrap_or(false)
    }
}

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

    /// Authenticate a seat by proxy token (constant-time).
    #[must_use]
    pub fn authenticate_seat(&self, token: &str) -> Option<SeatGrant> {
        let grants = self.grants.lock().ok()?;
        grants.iter().find(|g| g.verify_token(token)).cloned()
    }

    /// Returns `true` when at least one configured rule matches `host`.
    #[must_use]
    pub fn has_rule_for_host(&self, host: &str) -> bool {
        self.rules
            .lock()
            .map(|r| r.iter().any(|rule| rule.matches_host(host)))
            .unwrap_or(false)
    }

    /// Return all rules matching `(host, path)` that `grant` permits.
    #[must_use]
    pub fn matching_rules(&self, grant: &SeatGrant, host: &str, path: &str) -> Vec<SecretRule> {
        self.rules
            .lock()
            .map(|rules| {
                rules
                    .iter()
                    .filter(|r| grant.allows_rule(&r.id) && r.matches_destination(host, path))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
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

    /// Enforce grant expiry, rule permission, and interactive approval (`Always`, `AskEachTime`,
    /// `AskOncePerSession`) before allowing secret injection on `(host, path)`.
    pub async fn authorize_rule_use(
        &self,
        grant: &SeatGrant,
        rule: &SecretRule,
        host: &str,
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

        if !rule.matches_destination(host, path) {
            self.record_audit(
                grant,
                &rule.name,
                host,
                method,
                path,
                ProxyAuditAction::BlockedHostMismatch,
                "destination host/path not bound to secret rule",
            );
            return Err(format!(
                "secret '{}' is not bound to host '{host}'",
                rule.name
            ));
        }

        let norm_host = HostPattern::normalize_host(host);
        let cache_key = (grant.seat_id.clone(), rule.id.clone(), norm_host);

        match grant.approval_mode {
            ApprovalMode::Always => Ok(()),
            ApprovalMode::AskOncePerSession => {
                if let Ok(cache) = self.session_approvals.lock()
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
                        secret_name: rule.name.clone(),
                        destination_host: host.to_owned(),
                        method: method.to_owned(),
                        path: path.to_owned(),
                        approval_mode: grant.approval_mode,
                    })
                    .await;
                match decision {
                    ApprovalDecision::ApproveOnce | ApprovalDecision::ApproveSession => {
                        if let Ok(mut cache) = self.session_approvals.lock() {
                            cache.insert(cache_key);
                        }
                        self.record_audit(
                            grant,
                            &rule.name,
                            host,
                            method,
                            path,
                            ProxyAuditAction::ApprovalGranted,
                            "owner approved secret use for session",
                        );
                        Ok(())
                    }
                    ApprovalDecision::Deny => {
                        self.record_audit(
                            grant,
                            &rule.name,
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
            ApprovalMode::AskEachTime => {
                let decision = self
                    .approval_handler
                    .request_approval(ApprovalRequest {
                        request_id: Uuid::now_v7(),
                        seat_id: grant.seat_id.clone(),
                        seat_label: grant.seat_label.clone(),
                        secret_name: rule.name.clone(),
                        destination_host: host.to_owned(),
                        method: method.to_owned(),
                        path: path.to_owned(),
                        approval_mode: grant.approval_mode,
                    })
                    .await;
                match decision {
                    ApprovalDecision::ApproveOnce | ApprovalDecision::ApproveSession => {
                        self.record_audit(
                            grant,
                            &rule.name,
                            host,
                            method,
                            path,
                            ProxyAuditAction::ApprovalGranted,
                            "owner approved one-time secret use",
                        );
                        Ok(())
                    }
                    ApprovalDecision::Deny => {
                        self.record_audit(
                            grant,
                            &rule.name,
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

    /// Record the negotiated TLS 1.3 key-exchange group for an upstream connection.
    ///
    /// When the remote server only offered a classical group (no ML-KEM), logs a warning,
    /// records a metadata-only [`ProxyAuditAction::ClassicalTlsFallback`] audit entry, and
    /// stores the host in [`Self::classical_tls_observations`] for the Security view.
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
        let is_pq = crate::tls::is_pq_kx_group(group);
        if is_pq {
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

    #[test]
    fn host_pattern_matches_exact_and_wildcard_subdomains_safely() {
        let exact = HostPattern("api.openai.com".to_owned());
        assert!(exact.matches("api.openai.com"));
        assert!(exact.matches("API.OPENAI.COM:443"));
        assert!(!exact.matches("evil.api.openai.com"));

        let wild = HostPattern("*.amazonaws.com".to_owned());
        assert!(wild.matches("s3.us-east-1.amazonaws.com"));
        assert!(wild.matches("sts.amazonaws.com:443"));
        assert!(!wild.matches("amazonaws.com"));
        assert!(!wild.matches("evilamazonaws.com"));
    }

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

        // AskOncePerSession prompts once then caches for session
        let grant_once = SeatGrant {
            seat_id: "seat-once".to_owned(),
            seat_label: "Claude Code".to_owned(),
            proxy_token: secret_string("tok-once".to_owned()),
            rule_ids: vec!["r1".to_owned()],
            approval_mode: ApprovalMode::AskOncePerSession,
            expires_at_unix_secs: Some(2_000),
        };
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

        // AskEachTime prompts on every call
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

        // Expiry blocks immediately after deadline
        engine.set_clock_override(Some(2_001));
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
