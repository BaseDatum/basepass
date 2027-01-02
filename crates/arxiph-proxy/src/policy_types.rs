// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared policy types: approval handlers/bridges, metadata-only audit log, and secret resolvers.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arxiph_crypto::secret::{SecretString, secret_string};
use serde::{Deserialize, Serialize};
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
