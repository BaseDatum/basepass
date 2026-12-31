// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Metadata-only unified agent audit trail for GUI and CLI views.
//!
//! Combines Private Base's hash-chained `db.agents().audit_log()` journal with any
//! Arxiph `activity_events` rows recorded for `agent_seat_read` / `agent_seat_proposal`.
//! Strictly metadata-only: never includes plaintext secrets, passwords, notes, or bearer URLs.

use std::collections::HashMap;

use privatebase::agents::AgentAuditEntry as PbAgentAuditEntry;
use privatebase::{QueryRow, QueryRowExt};
use serde::{Deserialize, Serialize};

/// Unified metadata-only audit entry rendered in the Arxiph vault audit view and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuditEntry {
    /// Event timestamp in Unix milliseconds.
    pub occurred_at_ms: u64,
    /// Lowercase hex grant identifier (`32` hex characters when associated with a grant).
    pub grant_id: String,
    /// Human-readable seat label resolved locally from the unlocked vault's grant list.
    pub label: String,
    /// Normalized action: `"read" | "propose" | "grant" | "revoke" | "merge" | "reject"`.
    pub action: String,
    /// Non-secret summary describing the target and outcome (never contains secret values).
    pub target_summary: String,
}

/// Map a Private Base audit journal `kind` string onto Arxiph's normalized action literals.
#[must_use]
pub fn map_pb_audit_action(kind: &str) -> &'static str {
    match kind {
        "agent.read" | "agent.query" | "agent.file.read" => "read",
        "agent.proposal.received" | "agent.proposal.withdrawn" | "agent.proposal.expired" => {
            "propose"
        }
        "agent.proposal.merged" => "merge",
        "agent.proposal.rejected" => "reject",
        "agent.grant.revoked" | "agent.grant.expired" => "revoke",
        "agent.grant.issued" | "agent.grant.extended" | "agent.seat.claimed" => "grant",
        other => {
            if other.contains("read") || other.contains("query") {
                "read"
            } else if other.contains("merge") {
                "merge"
            } else if other.contains("reject") {
                "reject"
            } else if other.contains("revoke") || other.contains("expire") {
                "revoke"
            } else if other.contains("proposal") {
                "propose"
            } else {
                "grant"
            }
        }
    }
}

/// Convert a Private Base [`PbAgentAuditEntry`] into a Arxiph [`AgentAuditEntry`].
///
/// Private Base's audit journal intentionally omits decrypted seat labels; `label_lookup`
/// resolves the local unlocked vault's decrypted label by `grant_id` when available.
#[must_use]
pub fn from_privatebase_entry(
    entry: &PbAgentAuditEntry,
    label_lookup: &HashMap<[u8; 16], String>,
) -> AgentAuditEntry {
    let grant_id = entry.grant_id.map(hex::encode).unwrap_or_default();
    let label = entry
        .grant_id
        .and_then(|id| label_lookup.get(&id))
        .cloned()
        .unwrap_or_default();
    let action = map_pb_audit_action(&entry.kind).to_owned();
    let target_summary = build_pb_target_summary(entry);

    AgentAuditEntry {
        occurred_at_ms: entry.occurred_at_unix_secs.saturating_mul(1_000),
        grant_id,
        label,
        action,
        target_summary,
    }
}

/// Convert a `arxiph-store` `activity_events` SQL row (`agent_seat_read` or
/// `agent_seat_proposal`) into an [`AgentAuditEntry`].
///
/// Expected column order: `id, item_id, action, actor_device_id, detail_json, occurred_at_ms`.
#[must_use]
pub fn from_activity_row(
    row: &QueryRow,
    label_lookup: &HashMap<[u8; 16], String>,
) -> Option<AgentAuditEntry> {
    let raw_action = row.as_str(2)?;
    let default_action = match raw_action {
        "agent_seat_read" => "read",
        "agent_seat_proposal" => "propose",
        _ => return None,
    };

    let item_id = row.as_str(1).filter(|s| !s.is_empty());
    let detail_json = row.as_str(4).unwrap_or("");
    let occurred_at_ms = row
        .as_i64(5)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let parsed: Option<serde_json::Value> = serde_json::from_str(detail_json).ok();
    let action = parsed
        .as_ref()
        .and_then(|v| v.get("audit_action"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_action);
    let grant_id = parsed
        .as_ref()
        .and_then(|v| v.get("grant_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let resolved_label = hex::decode(&grant_id)
        .ok()
        .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
        .and_then(|gid| label_lookup.get(&gid).cloned())
        .or_else(|| {
            parsed
                .as_ref()
                .and_then(|v| v.get("label"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default();

    let target_summary = parsed
        .as_ref()
        .and_then(|v| v.get("summary"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| match item_id {
            Some(id) => format!("{raw_action} item:{id}"),
            None => raw_action.to_owned(),
        });

    Some(AgentAuditEntry {
        occurred_at_ms,
        grant_id,
        label: resolved_label,
        action: action.to_owned(),
        target_summary,
    })
}

/// Sort audit entries newest-first with deterministic tie-breaking and truncate to `limit`.
#[must_use]
pub fn merge_and_sort_audit_entries(
    mut entries: Vec<AgentAuditEntry>,
    limit: usize,
) -> Vec<AgentAuditEntry> {
    entries.sort_by(|a, b| {
        b.occurred_at_ms
            .cmp(&a.occurred_at_ms)
            .then_with(|| a.grant_id.cmp(&b.grant_id))
            .then_with(|| a.action.cmp(&b.action))
            .then_with(|| a.target_summary.cmp(&b.target_summary))
    });
    entries.truncate(limit);
    entries
}

fn build_pb_target_summary(entry: &PbAgentAuditEntry) -> String {
    let mut parts = vec![entry.kind.clone()];

    if let Some(ref subject_id) = entry.subject.id
        && !subject_id.is_empty()
    {
        parts.push(format!("{}:{}", entry.subject.kind, subject_id));
    } else if !entry.subject.kind.is_empty() {
        parts.push(entry.subject.kind.clone());
    }

    if let Some(val) = entry.attrs.get("rows") {
        parts.push(format!("rows={}", format_attr_safe(val)));
    }
    if let Some(val) = entry.attrs.get("bytes") {
        parts.push(format!("bytes={}", format_attr_safe(val)));
    }
    if let Some(val) = entry.attrs.get("scopes") {
        parts.push(format!("scopes={}", format_attr_safe(val)));
    }
    if let Some(val) = entry.attrs.get("applied") {
        parts.push(format!("applied={}", format_attr_safe(val)));
    }
    if let Some(val) = entry.attrs.get("result") {
        parts.push(format!("result={}", format_attr_safe(val)));
    }
    if !entry.outcome.is_empty() && entry.outcome != "ok" {
        parts.push(format!("outcome={}", entry.outcome));
    }

    parts.join(" ")
}

fn format_attr_safe<T: std::fmt::Debug>(val: &T) -> String {
    // AuditAttrValue only holds Bool, Int, or metadata-only Str (never secrets).
    // Format cleanly via serde_json when possible to avoid Debug enum wrappers.
    let raw = format!("{val:?}");
    raw.strip_prefix("Int(")
        .or_else(|| raw.strip_prefix("Bool("))
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| {
            raw.strip_prefix("Str(\"")
                .and_then(|s| s.strip_suffix("\")"))
        })
        .unwrap_or(&raw)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_known_privatebase_audit_kinds() {
        assert_eq!(map_pb_audit_action("agent.read"), "read");
        assert_eq!(map_pb_audit_action("agent.query"), "read");
        assert_eq!(map_pb_audit_action("agent.file.read"), "read");
        assert_eq!(map_pb_audit_action("agent.proposal.received"), "propose");
        assert_eq!(map_pb_audit_action("agent.proposal.withdrawn"), "propose");
        assert_eq!(map_pb_audit_action("agent.proposal.merged"), "merge");
        assert_eq!(map_pb_audit_action("agent.proposal.rejected"), "reject");
        assert_eq!(map_pb_audit_action("agent.grant.issued"), "grant");
        assert_eq!(map_pb_audit_action("agent.grant.extended"), "grant");
        assert_eq!(map_pb_audit_action("agent.seat.claimed"), "grant");
        assert_eq!(map_pb_audit_action("agent.grant.revoked"), "revoke");
        assert_eq!(map_pb_audit_action("agent.grant.expired"), "revoke");
    }

    #[test]
    fn merge_and_sort_orders_newest_first_and_applies_limit() {
        let entries = vec![
            AgentAuditEntry {
                occurred_at_ms: 1_000,
                grant_id: "aa".to_owned(),
                label: "old".to_owned(),
                action: "grant".to_owned(),
                target_summary: "agent.grant.issued".to_owned(),
            },
            AgentAuditEntry {
                occurred_at_ms: 3_000,
                grant_id: "aa".to_owned(),
                label: "new".to_owned(),
                action: "revoke".to_owned(),
                target_summary: "agent.grant.revoked".to_owned(),
            },
            AgentAuditEntry {
                occurred_at_ms: 2_000,
                grant_id: "aa".to_owned(),
                label: "mid".to_owned(),
                action: "read".to_owned(),
                target_summary: "agent.read".to_owned(),
            },
        ];

        let sorted = merge_and_sort_audit_entries(entries, 2);
        assert_eq!(sorted.len(), 2);
        assert_eq!(sorted[0].occurred_at_ms, 3_000);
        assert_eq!(sorted[1].occurred_at_ms, 2_000);
    }

    #[test]
    fn from_activity_row_handles_valid_and_non_agent_rows() {
        let grant_bytes = [0xab_u8; 16];
        let grant_hex = hex::encode(grant_bytes);
        let mut labels = HashMap::new();
        labels.insert(grant_bytes, "CI Helper".to_owned());

        let row = QueryRow {
            values: vec![
                privatebase::SqlValue::Text("ev-1".to_owned()),
                privatebase::SqlValue::Text("item-1".to_owned()),
                privatebase::SqlValue::Text("agent_seat_read".to_owned()),
                privatebase::SqlValue::Text("dev-1".to_owned()),
                privatebase::SqlValue::Text(format!(
                    r#"{{"grant_id":"{grant_hex}","summary":"read vault_items"}}"#
                )),
                privatebase::SqlValue::Integer(1_767_052_800_500),
            ],
        };
        let entry = from_activity_row(&row, &labels).expect("agent row should map");
        assert_eq!(entry.grant_id, grant_hex);
        assert_eq!(entry.label, "CI Helper");
        assert_eq!(entry.action, "read");
        assert_eq!(entry.occurred_at_ms, 1_767_052_800_500);
        assert_eq!(entry.target_summary, "read vault_items");

        let unrelated = QueryRow {
            values: vec![
                privatebase::SqlValue::Text("ev-2".to_owned()),
                privatebase::SqlValue::Null,
                privatebase::SqlValue::Text("vault_unlocked".to_owned()),
                privatebase::SqlValue::Text("dev-1".to_owned()),
                privatebase::SqlValue::Text("{}".to_owned()),
                privatebase::SqlValue::Integer(1_767_052_800_600),
            ],
        };
        assert!(from_activity_row(&unrelated, &labels).is_none());
    }
}
