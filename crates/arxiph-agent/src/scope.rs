// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph-domain scope definitions and guardrails for agent seats.
//!
//! Strictly forbids `ShareTarget::AllTables`, `vault_meta`, `send_payloads`, `sends`,
//! `data_requests`, `data_request_submissions`, `item_passkeys`, `activity_events`, and
//! all engine/internal tables (`privatebase_*`, `_privatebase_*`, `_arxiph_*`, `sqlite_*`).

use std::collections::BTreeSet;

use arxiph_core::ids::ItemId;
use device_keys::agent_types::AgentCapabilities;
use privatebase::ShareTarget;
use privatebase::agents::{AgentScope, rows};
use serde::{Deserialize, Serialize};

use crate::AgentError;

/// Root synced item table in `arxiph-store`.
pub const VAULT_ITEMS_TABLE: &str = "vault_items";
/// Synced URI table linked to `vault_items` via `item_id`.
pub const ITEM_URIS_TABLE: &str = "item_uris";
/// Synced custom fields table linked to `vault_items` via `item_id`.
pub const ITEM_CUSTOM_FIELDS_TABLE: &str = "item_custom_fields";
/// Synced attachments metadata table linked to `vault_items` via `item_id`.
pub const ITEM_ATTACHMENTS_TABLE: &str = "item_attachments";

/// Maximum distinct items per seat grant (matches Private Base `SHARE_MAX_PREDICATE_PARAMS = 64`).
pub const MAX_SCOPED_ITEMS: usize = 64;

/// Tables strictly forbidden from every Arxiph agent seat scope.
pub const FORBIDDEN_TABLES: &[&str] = &[
    "vault_meta",
    "account_password_envelope",
    "emergency_access_grants",
    "travel_mode_policies",
    "send_payloads",
    "sends",
    "data_requests",
    "data_request_submissions",
    "item_passkeys",
    "activity_events",
    "contact_labels",
    "contact_deliveries",
];

/// Child tables included alongside `vault_items` for an item-scoped seat.
const BASE_CHILD_TABLES: &[&str] = &[ITEM_URIS_TABLE, ITEM_CUSTOM_FIELDS_TABLE];

/// Arxiph-domain scope builder (strictly forbids `AllTables`, `vault_meta`, `send_payloads`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArxiphSeatScope {
    /// Specific vault item UUIDs granted to this agent seat (`1..=64`).
    pub item_ids: Vec<ItemId>,
    /// `false` grants read-only access; `true` grants read + proposal creation.
    pub allow_proposals: bool,
    /// Whether `item_attachments` rows for the scoped items are also visible to the seat.
    pub include_attachments: bool,
}

impl ArxiphSeatScope {
    /// Validate that this scope names at least one item and stays within Private Base's
    /// predicate parameter ceiling (`MAX_SCOPED_ITEMS`).
    pub fn validate(&self) -> Result<(), AgentError> {
        let unique = self.deduped_item_id_strings();
        if unique.is_empty() {
            return Err(AgentError::InvalidScope(
                "agent seat scope must include at least one item_id".to_owned(),
            ));
        }
        if unique.len() > MAX_SCOPED_ITEMS {
            return Err(AgentError::InvalidScope(format!(
                "agent seat scope has {} unique items, exceeding maximum {MAX_SCOPED_ITEMS}",
                unique.len()
            )));
        }
        Ok(())
    }

    /// Return the deduplicated item UUID strings in deterministic first-seen order.
    #[must_use]
    pub fn deduped_item_id_strings(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(self.item_ids.len());
        for id in &self.item_ids {
            if seen.insert(*id) {
                out.push(id.to_string());
            }
        }
        out
    }

    /// Map [`Self::allow_proposals`] to Private Base [`AgentCapabilities`].
    #[must_use]
    pub const fn capabilities(&self) -> AgentCapabilities {
        if self.allow_proposals {
            AgentCapabilities::read_and_propose()
        } else {
            AgentCapabilities::read_only()
        }
    }

    /// Render a concise, secret-free description of this scope for GUI and CLI summaries.
    #[must_use]
    pub fn describe(&self) -> String {
        let count = self.deduped_item_id_strings().len();
        let noun = if count == 1 { "item" } else { "items" };
        let att = if self.include_attachments {
            " + attachments"
        } else {
            ""
        };
        let mode = if self.allow_proposals {
            "read + propose"
        } else {
            "read-only"
        };
        format!("{count} {noun}{att} ({mode})")
    }

    /// Build a single combined `AgentScope::rows` over `vault_items` with FK-included child
    /// tables (`item_uris`, `item_custom_fields`, and optionally `item_attachments`).
    ///
    /// Suitable when the vault schema declares SQLite `REFERENCES vault_items(id)` on the
    /// child tables. Callers can dry-run this scope via `db.agents().plan(...)` and fall back
    /// to [`Self::to_root_only_agent_scope`] + [`Self::to_child_table_agent_scope`] if FKs are
    /// omitted.
    pub fn to_fk_included_agent_scope(&self, database: &str) -> Result<AgentScope, AgentError> {
        validate_database_name(database)?;
        self.validate()?;
        let ids = self.deduped_item_id_strings();
        let where_clause = build_in_predicate("id", ids.len());

        let mut include: Vec<(&str, &str)> = BASE_CHILD_TABLES
            .iter()
            .map(|&table| (table, "item_id"))
            .collect();
        if self.include_attachments {
            include.push((ITEM_ATTACHMENTS_TABLE, "item_id"));
        }

        let scope = rows(database, VAULT_ITEMS_TABLE, where_clause, ids, include)
            .with_allow_outside_refs(true);
        validate_agent_scope(&scope)?;
        Ok(scope)
    }

    /// Build a row-scoped [`AgentScope`] targeting only `vault_items` rows matching `item_ids`.
    pub fn to_root_only_agent_scope(&self, database: &str) -> Result<AgentScope, AgentError> {
        validate_database_name(database)?;
        self.validate()?;
        let ids = self.deduped_item_id_strings();
        let where_clause = build_in_predicate("id", ids.len());
        let scope = rows(
            database,
            VAULT_ITEMS_TABLE,
            where_clause,
            ids,
            Vec::<(&str, &str)>::new(),
        )
        .with_allow_outside_refs(true);
        validate_agent_scope(&scope)?;
        Ok(scope)
    }

    /// Build an independent row-scoped [`AgentScope`] for one allowed child table
    /// (`item_uris`, `item_custom_fields`, or `item_attachments`) filtered by `item_id`.
    pub fn to_child_table_agent_scope(
        &self,
        database: &str,
        child_table: &str,
    ) -> Result<AgentScope, AgentError> {
        validate_database_name(database)?;
        self.validate()?;
        if is_forbidden_table_name(child_table) || !is_allowed_child_table(child_table) {
            return Err(AgentError::InvalidScope(format!(
                "table '{child_table}' is not an allowed Arxiph item child table"
            )));
        }
        if child_table.eq_ignore_ascii_case(ITEM_ATTACHMENTS_TABLE) && !self.include_attachments {
            return Err(AgentError::InvalidScope(
                "item_attachments requested while include_attachments is false".to_owned(),
            ));
        }

        let ids = self.deduped_item_id_strings();
        let where_clause = build_in_predicate("item_id", ids.len());
        let scope = rows(
            database,
            child_table,
            where_clause,
            ids,
            Vec::<(&str, &str)>::new(),
        )
        .with_allow_outside_refs(true);
        validate_agent_scope(&scope)?;
        Ok(scope)
    }

    /// Build independent per-table row scopes (`vault_items`, `item_uris`,
    /// `item_custom_fields`, and optionally `item_attachments`).
    pub fn to_per_table_agent_scopes(&self, database: &str) -> Result<Vec<AgentScope>, AgentError> {
        let mut scopes = Vec::with_capacity(if self.include_attachments { 4 } else { 3 });
        scopes.push(self.to_root_only_agent_scope(database)?);
        for &child in self.requested_child_tables() {
            scopes.push(self.to_child_table_agent_scope(database, child)?);
        }
        Ok(scopes)
    }

    /// Return the slice of child table names requested by this scope.
    #[must_use]
    pub const fn requested_child_tables(&self) -> &'static [&'static str] {
        if self.include_attachments {
            &[
                ITEM_URIS_TABLE,
                ITEM_CUSTOM_FIELDS_TABLE,
                ITEM_ATTACHMENTS_TABLE,
            ]
        } else {
            BASE_CHILD_TABLES
        }
    }
}

/// Return `true` if `table` is forbidden from Arxiph agent seats.
#[must_use]
pub fn is_forbidden_table_name(table: &str) -> bool {
    let trimmed = table.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    FORBIDDEN_TABLES.iter().any(|&f| f == lower)
        || lower.starts_with("privatebase_")
        || lower.starts_with("_privatebase_")
        || lower.starts_with("_arxiph_")
        || lower.starts_with("sqlite_")
}

/// Validate a raw Private Base [`AgentScope`] against Arxiph domain guardrails.
///
/// Strictly refuses `ShareTarget::AllTables`, empty table lists, and any forbidden table
/// (`vault_meta`, `send_payloads`, `item_passkeys`, engine/internal tables, etc.).
pub fn validate_agent_scope(scope: &AgentScope) -> Result<(), AgentError> {
    match &scope.target {
        ShareTarget::AllTables { .. } => Err(AgentError::InvalidScope(
            "AllTables scope is strictly forbidden for Arxiph agent seats".to_owned(),
        )),
        ShareTarget::Tables { tables, .. } => {
            if tables.is_empty() {
                return Err(AgentError::InvalidScope(
                    "table scope must name at least one table".to_owned(),
                ));
            }
            for table in tables {
                if is_forbidden_table_name(table) {
                    return Err(AgentError::InvalidScope(format!(
                        "table '{table}' is forbidden from Arxiph agent seats"
                    )));
                }
            }
            Ok(())
        }
        ShareTarget::Rows {
            table,
            where_clause,
            include,
            ..
        } => {
            if where_clause.trim().is_empty() {
                return Err(AgentError::InvalidScope(
                    "row scope WHERE predicate must not be empty".to_owned(),
                ));
            }
            if is_forbidden_table_name(table) {
                return Err(AgentError::InvalidScope(format!(
                    "table '{table}' is forbidden from Arxiph agent seats"
                )));
            }
            for child in include.keys() {
                if is_forbidden_table_name(child) {
                    return Err(AgentError::InvalidScope(format!(
                        "included child table '{child}' is forbidden from Arxiph agent seats"
                    )));
                }
            }
            Ok(())
        }
        ShareTarget::Path(path) => {
            if path.as_os_str().is_empty() {
                return Err(AgentError::InvalidScope(
                    "path scope must not be empty".to_owned(),
                ));
            }
            Ok(())
        }
    }
}

fn is_allowed_child_table(table: &str) -> bool {
    table.eq_ignore_ascii_case(ITEM_URIS_TABLE)
        || table.eq_ignore_ascii_case(ITEM_CUSTOM_FIELDS_TABLE)
        || table.eq_ignore_ascii_case(ITEM_ATTACHMENTS_TABLE)
}

fn validate_database_name(database: &str) -> Result<(), AgentError> {
    if database.trim().is_empty() {
        return Err(AgentError::InvalidScope(
            "database name must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// Build a canonical parameterized predicate (`col = ?1` for 1 param, `col IN (?1, ?2, ...)`
/// for multiple params) compliant with Private Base's deterministic subset predicate grammar.
pub(crate) fn build_in_predicate(column: &str, count: usize) -> String {
    if count == 1 {
        return format!("{column} = ?1");
    }
    let placeholders = (1..=count)
        .map(|idx| format!("?{idx}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{column} IN ({placeholders})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use privatebase::agents::tables;

    fn sample_item_id(n: u8) -> ItemId {
        ItemId::new_v7(1_767_052_800_000 + u64::from(n), [n; 10])
    }

    #[test]
    fn empty_and_oversized_scopes_are_rejected() {
        let empty = ArxiphSeatScope {
            item_ids: Vec::new(),
            allow_proposals: false,
            include_attachments: false,
        };
        assert!(matches!(empty.validate(), Err(AgentError::InvalidScope(_))));

        let too_many = ArxiphSeatScope {
            item_ids: (0..=MAX_SCOPED_ITEMS)
                .map(|i| ItemId::new_v7(1_767_052_800_000 + i as u64, [i as u8; 10]))
                .collect(),
            allow_proposals: false,
            include_attachments: false,
        };
        assert!(matches!(
            too_many.validate(),
            Err(AgentError::InvalidScope(_))
        ));
    }

    #[test]
    fn duplicate_item_ids_are_deduplicated_and_predicate_built() {
        let a = sample_item_id(1);
        let b = sample_item_id(2);
        let scope = ArxiphSeatScope {
            item_ids: vec![a, b, a],
            allow_proposals: true,
            include_attachments: true,
        };
        assert_eq!(
            scope.deduped_item_id_strings(),
            vec![a.to_string(), b.to_string()]
        );
        assert_eq!(scope.capabilities(), AgentCapabilities::read_and_propose());
        assert_eq!(scope.describe(), "2 items + attachments (read + propose)");

        let fk_scope = scope.to_fk_included_agent_scope("main").unwrap();
        match fk_scope.target {
            ShareTarget::Rows {
                database,
                table,
                where_clause,
                params,
                include,
            } => {
                assert_eq!(database, "main");
                assert_eq!(table, "vault_items");
                assert_eq!(where_clause, "id IN (?1, ?2)");
                assert_eq!(params.len(), 2);
                assert!(include.contains_key("item_uris"));
                assert!(include.contains_key("item_custom_fields"));
                assert!(include.contains_key("item_attachments"));
            }
            other => panic!("expected ShareTarget::Rows, got {other:?}"),
        }
    }

    #[test]
    fn single_item_uses_equality_predicate_and_excludes_attachments_when_disabled() {
        let a = sample_item_id(7);
        let scope = ArxiphSeatScope {
            item_ids: vec![a],
            allow_proposals: false,
            include_attachments: false,
        };
        assert_eq!(scope.capabilities(), AgentCapabilities::read_only());
        assert_eq!(scope.describe(), "1 item (read-only)");

        let root = scope.to_root_only_agent_scope("main").unwrap();
        match root.target {
            ShareTarget::Rows {
                where_clause,
                include,
                ..
            } => {
                assert_eq!(where_clause, "id = ?1");
                assert!(include.is_empty());
            }
            other => panic!("expected ShareTarget::Rows, got {other:?}"),
        }

        let err = scope
            .to_child_table_agent_scope("main", ITEM_ATTACHMENTS_TABLE)
            .unwrap_err();
        assert!(matches!(err, AgentError::InvalidScope(_)));
    }

    #[test]
    fn forbidden_tables_and_all_tables_are_strictly_rejected() {
        for forbidden in [
            "vault_meta",
            "VAULT_META",
            "account_password_envelope",
            "emergency_access_grants",
            "travel_mode_policies",
            "send_payloads",
            "sends",
            "data_requests",
            "data_request_submissions",
            "item_passkeys",
            "activity_events",
            "privatebase_agent_grants",
            "_privatebase_share_keyring",
            "_arxiph_local_state",
            "sqlite_master",
            "",
        ] {
            assert!(
                is_forbidden_table_name(forbidden),
                "expected {forbidden:?} to be forbidden"
            );
            let table_scope = tables("main", [forbidden]);
            assert!(
                matches!(
                    validate_agent_scope(&table_scope),
                    Err(AgentError::InvalidScope(_))
                ),
                "expected table scope for {forbidden:?} to be rejected"
            );
        }

        let all = AgentScope::from(ShareTarget::AllTables {
            database: "main".to_owned(),
        });
        assert!(matches!(
            validate_agent_scope(&all),
            Err(AgentError::InvalidScope(_))
        ));
    }
}
