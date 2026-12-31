// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Secret-free in-memory MCP audit log and local vault `activity_events` bridge.
//!
//! Every MCP tool call (approved, denied, out-of-scope, rate-limited, expired, or revoked)
//! records a metadata-only [`McpAuditEvent`]. Plaintext secrets are NEVER recorded.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use arxiph_agent::SeatAccessMode;
use arxiph_store::{ActivityAction, ActivityEvent, ArxiphVault, VaultStore as _};
use serde_json::json;
use uuid::Uuid;

use crate::approval::McpAuditEvent;

/// Maximum number of recent [`McpAuditEvent`] entries retained in memory per handler.
pub const DEFAULT_AUDIT_LOG_CAPACITY: usize = 1024;

/// Summary counts plus newest-first slice of secret-free [`McpAuditEvent`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAuditSnapshot {
    pub total_events: usize,
    pub allowed_count: usize,
    pub denied_count: usize,
    pub out_of_scope_count: usize,
    pub events: Vec<McpAuditEvent>,
}

/// Thread-safe bounded ring buffer of secret-free [`McpAuditEvent`] entries.
#[derive(Debug)]
pub struct McpAuditLog {
    capacity: usize,
    inner: Mutex<AuditInner>,
}

#[derive(Debug, Default)]
struct AuditInner {
    total_events: usize,
    allowed_count: usize,
    denied_count: usize,
    out_of_scope_count: usize,
    entries: VecDeque<McpAuditEvent>,
}

impl Default for McpAuditLog {
    fn default() -> Self {
        Self::new(DEFAULT_AUDIT_LOG_CAPACITY)
    }
}

impl McpAuditLog {
    /// Create a bounded audit log retaining up to `capacity` most recent events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(AuditInner::default()),
        }
    }

    /// Append one secret-free [`McpAuditEvent`].
    pub fn record(&self, event: McpAuditEvent) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.total_events = guard.total_events.saturating_add(1);
        match event.outcome.as_str() {
            "allowed" => guard.allowed_count = guard.allowed_count.saturating_add(1),
            "out_of_scope" => {
                guard.out_of_scope_count = guard.out_of_scope_count.saturating_add(1);
            }
            _ => guard.denied_count = guard.denied_count.saturating_add(1),
        }
        if guard.entries.len() >= self.capacity {
            let _ = guard.entries.pop_front();
        }
        guard.entries.push_back(event);
    }

    /// Return aggregate counts and up to `limit` most recent events (newest first).
    #[must_use]
    pub fn snapshot(&self, limit: usize) -> McpAuditSnapshot {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let events = guard
            .entries
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect::<Vec<_>>();
        McpAuditSnapshot {
            total_events: guard.total_events,
            allowed_count: guard.allowed_count,
            denied_count: guard.denied_count,
            out_of_scope_count: guard.out_of_scope_count,
            events,
        }
    }
}

/// Record a metadata-only [`ActivityEvent`] (`AgentSeatRead` or `AgentSeatProposal`) in
/// an unlocked local [`ArxiphVault`].
///
/// Strictly omits secret values and never panics if the vault is currently locked.
pub async fn record_vault_activity(
    vault: &ArxiphVault,
    action: ActivityAction,
    event: &McpAuditEvent,
    audit_action: &str,
    access_mode: SeatAccessMode,
) {
    if vault.is_locked() {
        return;
    }

    let summary = match (&event.item_id, &event.field_kind) {
        (Some(id), Some(field)) => {
            format!(
                "{} item:{} field:{} ({})",
                event.tool_name, id, field, event.outcome
            )
        }
        (Some(id), None) => {
            format!("{} item:{} ({})", event.tool_name, id, event.outcome)
        }
        (None, _) => format!("{} ({})", event.tool_name, event.outcome),
    };

    let detail_json = json!({
        "grant_id": event.grant_id,
        "label": event.seat_label,
        "audit_action": audit_action,
        "channel": "mcp",
        "access_mode": access_mode.as_str(),
        "tool": event.tool_name,
        "field_kind": event.field_kind,
        "outcome": event.outcome,
        "reason": event.reason,
        "summary": summary,
    })
    .to_string();

    let activity = ActivityEvent {
        id: Uuid::now_v7(),
        item_id: event.item_id,
        action,
        actor_device_id: String::new(),
        detail_json,
        occurred_at_ms: event.occurred_at_ms,
    };

    let _ = vault.record_activity(&activity).await;
}

/// Return current Unix epoch time in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_log_tracks_counts_newest_first_and_evicts_oldest() {
        let log = McpAuditLog::new(2);
        for (i, outcome) in ["allowed", "denied", "out_of_scope"]
            .into_iter()
            .enumerate()
        {
            log.record(McpAuditEvent {
                occurred_at_ms: 1_000 + i as u64,
                grant_id: "aa".repeat(16),
                seat_label: "Agent".to_owned(),
                tool_name: "arxiph_request_secret".to_owned(),
                item_id: None,
                field_kind: Some("password".to_owned()),
                outcome: outcome.to_owned(),
                reason: None,
            });
        }

        let snap = log.snapshot(10);
        assert_eq!(snap.total_events, 3);
        assert_eq!(snap.allowed_count, 1);
        assert_eq!(snap.denied_count, 1);
        assert_eq!(snap.out_of_scope_count, 1);
        assert_eq!(snap.events.len(), 2);
        assert_eq!(snap.events[0].outcome, "out_of_scope");
        assert_eq!(snap.events[1].outcome, "denied");
    }
}
