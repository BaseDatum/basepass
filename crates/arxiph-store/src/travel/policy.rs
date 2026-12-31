// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Synced per-vault Travel Mode safety policies backed by `travel_mode_policies`.
//!
//! The `travel_mode_policies` table strictly satisfies all 9 Private Base CRDT rules
//! (`R2a` / `R8` / `M08`) and is initialized idempotently via [`ensure_schema`] without
//! modifying `schema::SYNCED_TABLES`.

use std::collections::HashMap;

use arxiph_core::ids::VaultId;
use crdt_merge::{ColumnMergeRule, TableMergeRules};
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{PrivateBase, QueryRow, QueryRowExt as _, SyncTableOptions, params};
use serde::{Deserialize, Serialize};
use sqlite_change_capture::ValidatedTableSchema;

use crate::shared::PERSONAL_VAULT_DB_NAME;
use crate::travel::ManagedLocalVault;
use crate::util::{i64_to_u64, u64_to_i64};
use crate::{ArxiphVault, StoreError};

/// Synced CRDT table storing per-vault Travel Mode safe-for-travel flags.
pub const TRAVEL_MODE_TABLE: &str = "travel_mode_policies";

/// Idempotent CRDT-compliant DDL for `travel_mode_policies`.
///
/// Satisfies all 9 Private Base CRDT rules:
/// - Globally unique non-NULL `TEXT PRIMARY KEY` (`vault_id` UUIDv7).
/// - Constant non-NULL `DEFAULT` on every non-PK `NOT NULL` column.
/// - Zero `AUTOINCREMENT`, zero secondary `UNIQUE`, zero `CHECK`, zero cascading FKs.
pub const TRAVEL_MODE_DDL: &str = "CREATE TABLE IF NOT EXISTS travel_mode_policies (
    vault_id TEXT PRIMARY KEY NOT NULL,
    vault_name TEXT NOT NULL DEFAULT '',
    share_id TEXT,
    safe_for_travel INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
)";

/// Per-vault travel safety policy stored in `travel_mode_policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTravelPolicy {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub share_id: Option<String>,
    pub safe_for_travel: bool,
    pub updated_at_ms: u64,
}

/// Build the declared [`TableMergeRules`] for `travel_mode_policies`.
///
/// `safe_for_travel`, `vault_name`, and `share_id` remain default `Lww` so users can toggle
/// travel safety in either direction; `updated_at_ms` uses `ColumnMergeRule::Max`.
pub fn travel_mode_merge_rules() -> Result<TableMergeRules, StoreError> {
    let mut rules = TableMergeRules::default();
    rules
        .declare("updated_at_ms", ColumnMergeRule::Max)
        .map_err(|err| {
            StoreError::Schema(format!(
                "{TRAVEL_MODE_TABLE}.updated_at_ms merge rule invalid: {err}"
            ))
        })?;
    Ok(rules)
}

/// Idempotently create and register `travel_mode_policies` for Private Base CRDT sync.
///
/// Called from [`crate::schema::initialize_schema`] on every unlock, so devices that never
/// opened Travel Mode still apply (and replay any parked) remote policy rows.
pub fn ensure_schema(pb: &PrivateBase) -> Result<(), StoreError> {
    pb.execute(TRAVEL_MODE_DDL, ())
        .map_err(StoreError::from_privatebase)?;

    let db = pb.database().map_err(StoreError::from_privatebase)?;
    let rules = travel_mode_merge_rules()?;
    db.sync_table_with_rules(TRAVEL_MODE_TABLE, &SyncTableOptions::default(), &rules)
        .map_err(StoreError::from_privatebase)?;
    Ok(())
}

/// Validate `travel_mode_policies` against `sqlite_change_capture::validate_table_for_sync`.
pub fn validate_travel_mode_table(pb: &PrivateBase) -> Result<ValidatedTableSchema, StoreError> {
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    db.with_connection(|conn| {
        sqlite_change_capture::validate_table_for_sync(conn, TRAVEL_MODE_TABLE).map_err(|err| {
            privatebase::SyncEngineError::InvalidArgument(format!("{TRAVEL_MODE_TABLE}: {err}"))
        })
    })
    .map_err(|err| StoreError::Schema(err.to_string()))
}

/// Create or update the Travel Mode safety policy for `vault_id` in `travel_mode_policies`.
///
/// Uses `UPDATE` for existing rows and `INSERT` for new rows (never `INSERT OR REPLACE`) so
/// CRDT causal length and row identity stay clean across synced devices.
pub fn set_vault_safe_for_travel(
    vault: &ArxiphVault,
    vault_id: VaultId,
    vault_name: &str,
    share_id: Option<&str>,
    safe_for_travel: bool,
    now_ms: u64,
) -> Result<VaultTravelPolicy, StoreError> {
    vault.ensure_unlocked()?;

    let trimmed_name = vault_name.trim();
    if trimmed_name.is_empty() {
        return Err(StoreError::Validation(
            "travel mode policy vault_name must not be empty".to_owned(),
        ));
    }

    let normalized_share_id = share_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let pb = vault.privatebase();
    let vault_id_str = vault_id.to_string();
    let updated_i64 = u64_to_i64(now_ms, "travel_mode_policies.updated_at_ms")?;

    let existing = pb
        .query(
            "SELECT vault_id FROM travel_mode_policies WHERE vault_id = ?1 LIMIT 1",
            (vault_id_str.as_str(),),
        )
        .map_err(StoreError::from_privatebase)?;

    if existing.rows.is_empty() {
        pb.execute(
            "INSERT INTO travel_mode_policies \
             (vault_id, vault_name, share_id, safe_for_travel, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                vault_id_str.as_str(),
                trimmed_name,
                normalized_share_id.as_deref(),
                safe_for_travel,
                updated_i64,
            ],
        )
        .map_err(StoreError::from_privatebase)?;
    } else {
        pb.execute(
            "UPDATE travel_mode_policies \
             SET vault_name = ?1, share_id = ?2, safe_for_travel = ?3, updated_at_ms = ?4 \
             WHERE vault_id = ?5",
            params![
                trimmed_name,
                normalized_share_id.as_deref(),
                safe_for_travel,
                updated_i64,
                vault_id_str.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;
    }

    Ok(VaultTravelPolicy {
        vault_id,
        vault_name: trimmed_name.to_owned(),
        share_id: normalized_share_id,
        safe_for_travel,
        updated_at_ms: now_ms,
    })
}

/// List all persisted per-vault Travel Mode safety policies sorted deterministically.
pub fn list_policies(vault: &ArxiphVault) -> Result<Vec<VaultTravelPolicy>, StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();
    let res = pb
        .query(
            "SELECT vault_id, vault_name, share_id, safe_for_travel, updated_at_ms \
             FROM travel_mode_policies \
             ORDER BY vault_name ASC, vault_id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        out.push(decode_policy_row(row)?);
    }
    Ok(out)
}

/// Resolve effective Travel Mode safety for `managed` against explicit policies and defaults.
///
/// Per Wave 4 Section 12 Ruling #5:
/// - Explicit rows in `travel_mode_policies` take precedence.
/// - Otherwise, the personal vault (`vault_id == personal_vault_id` or filename `personal.db`)
///   defaults to `safe_for_travel = true`, while secondary/shared vaults default to `false`.
#[must_use]
pub(crate) fn is_vault_safe_for_travel(
    managed: &ManagedLocalVault,
    personal_vault_id: VaultId,
    policies: &HashMap<VaultId, VaultTravelPolicy>,
) -> bool {
    if let Some(policy) = policies.get(&managed.vault_id) {
        return policy.safe_for_travel;
    }
    if managed.vault_id == personal_vault_id {
        return true;
    }
    managed
        .db_path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == PERSONAL_VAULT_DB_NAME)
}

fn decode_policy_row(row: &QueryRow) -> Result<VaultTravelPolicy, StoreError> {
    let vault_id_str = row.as_str(0).ok_or_else(|| {
        StoreError::Schema("travel_mode_policies.vault_id is not TEXT".to_owned())
    })?;
    let vault_id = VaultId::parse_str(vault_id_str).map_err(|err| {
        StoreError::Schema(format!(
            "invalid travel_mode_policies.vault_id '{vault_id_str}': {err}"
        ))
    })?;
    let vault_name = row
        .as_str(1)
        .ok_or_else(|| {
            StoreError::Schema("travel_mode_policies.vault_name is not TEXT".to_owned())
        })?
        .to_owned();
    let share_id = row
        .as_str(2)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let safe_for_travel = row.as_bool(3).unwrap_or(false);
    let updated_at_ms = i64_to_u64(
        row.as_i64(4).unwrap_or(0),
        "travel_mode_policies.updated_at_ms",
    )?;

    Ok(VaultTravelPolicy {
        vault_id,
        vault_name,
        share_id,
        safe_for_travel,
        updated_at_ms,
    })
}
