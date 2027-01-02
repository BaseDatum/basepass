// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Secret-free `.env` `cx://` reference and local loopback endpoint checker (`arx env check`).

use serde::{Deserialize, Serialize};

use crate::policy::{PolicyEngine, SecretResolver};

use super::strip_quotes;

/// Kind of reference discovered by `arx env check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvRefKind {
    SecretReference,
    LocalEndpoint,
}

/// Status row returned by `arx env check` (NEVER contains raw secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvCheckRow {
    pub env_key: String,
    pub reference: String,
    pub kind: EnvRefKind,
    pub resolves: bool,
    pub granted: bool,
    pub bound_hosts: Vec<String>,
    pub detail: String,
}

/// Inspect a `.env` file's `cx://` references and local loopback endpoint URLs, verifying
/// resolution and seat grant status without ever returning or printing secret values.
#[must_use]
pub fn check_env_contents(
    env_contents: &str,
    resolver: &dyn SecretResolver,
    policy: &PolicyEngine,
    seat_id: Option<&str>,
) -> Vec<EnvCheckRow> {
    let mut rows = Vec::new();
    for raw_line in env_contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let env_key = k.trim().to_owned();
        let val = strip_quotes(v.trim());

        if val.starts_with("cx://") {
            let resolves = resolver.resolve(&val).is_ok();
            let rule = policy.find_rule_by_ref(&val);
            let bound_hosts = rule
                .as_ref()
                .map(|r| r.hosts.iter().map(|h| h.0.clone()).collect())
                .unwrap_or_default();
            let granted = match (&rule, seat_id) {
                (Some(r), Some(sid)) => policy.seat_allows_rule(sid, &r.id),
                (Some(_), None) => true,
                (None, _) => false,
            };
            let detail = match (resolves, rule.is_some(), granted) {
                (true, true, true) => "resolves and granted".to_owned(),
                (true, true, false) => "resolves, but seat is not granted this rule".to_owned(),
                (true, false, _) => {
                    "resolves in vault, but no host-bound proxy rule configured".to_owned()
                }
                (false, _, _) if resolver.is_locked() => "vault is locked".to_owned(),
                (false, _, _) => "reference does not resolve in unlocked vault".to_owned(),
            };
            rows.push(EnvCheckRow {
                env_key,
                reference: val,
                kind: EnvRefKind::SecretReference,
                resolves,
                granted,
                bound_hosts,
                detail,
            });
        } else if is_local_protocol_endpoint_uri(&val) {
            rows.push(EnvCheckRow {
                env_key,
                reference: val,
                kind: EnvRefKind::LocalEndpoint,
                resolves: true,
                granted: true,
                bound_hosts: vec!["127.0.0.1".to_owned()],
                detail: "local loopback protocol endpoint (no embedded password)".to_owned(),
            });
        }
    }
    rows
}

fn is_local_protocol_endpoint_uri(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    (lower.starts_with("postgres://")
        || lower.starts_with("postgresql://")
        || lower.starts_with("redis://")
        || lower.starts_with("rediss://"))
        && (lower.contains("127.0.0.1") || lower.contains("localhost") || lower.contains("[::1]"))
}
