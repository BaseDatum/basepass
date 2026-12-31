// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Synced CRDT schema for Emergency Access guardian grants (`emergency_access_grants`).
//!
//! Strictly satisfies all 9 Private Base CRDT rules (`R2a` / `R8` / `M08`), uses
//! [`ColumnMergeRule::Ranked`] for monotone status convergence (`Rejected` and `Revoked`
//! outrank concurrent auto-approvals), and declares `sealed_envelope_secret` as a Private
//! Base secret column.

use crdt_merge::{ColumnMergeRule, RankTable, TableMergeRules};
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{PrivateBase, SyncTableOptions};
use sqlite_change_capture::ValidatedTableSchema;

use crate::StoreError;

/// Synced CRDT table storing Emergency Access guardian grants and waiting-period state.
pub const EMERGENCY_ACCESS_TABLE: &str = "emergency_access_grants";

/// Secret column name holding the serialized [`crate::emergency::PqEmergencyEnvelope`].
pub const EMERGENCY_SEALED_ENVELOPE_COLUMN: &str = "sealed_envelope_secret";

/// Canonical lowest-to-highest CRDT [`RankTable`] order for `emergency_access_grants.status`.
///
/// Ordering guarantees:
/// - Normal lifecycle progresses strictly upward:
///   `invited -> confirmed -> recovery_requested -> approved -> completed`.
/// - Owner `rejected` strictly beats concurrent/offline `approved`/`completed`.
/// - Owner `revoked` is the highest irreversible terminal rank, beating every other state.
pub const EMERGENCY_GRANT_STATUS_RANK_ORDER: [&str; 7] = [
    "invited",
    "confirmed",
    "recovery_requested",
    "approved",
    "completed",
    "rejected",
    "revoked",
];

/// Idempotent CRDT-compliant DDL for `emergency_access_grants`.
pub const EMERGENCY_ACCESS_DDL: &str = "CREATE TABLE IF NOT EXISTS emergency_access_grants (
    grant_id TEXT PRIMARY KEY NOT NULL,
    vault_id TEXT NOT NULL DEFAULT '',
    guardian_id TEXT NOT NULL DEFAULT '',
    guardian_label TEXT NOT NULL DEFAULT '',
    access_level TEXT NOT NULL DEFAULT 'view_only',
    wait_period_secs INTEGER NOT NULL DEFAULT 604800,
    status TEXT NOT NULL DEFAULT 'invited',
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    confirmed_at_ms INTEGER NOT NULL DEFAULT 0,
    requested_at_ms INTEGER NOT NULL DEFAULT 0,
    request_expires_at_ms INTEGER NOT NULL DEFAULT 0,
    resolved_at_ms INTEGER NOT NULL DEFAULT 0,
    has_sealed_envelope INTEGER NOT NULL DEFAULT 0,
    sealed_envelope_secret BLOB NOT NULL DEFAULT X'',
    guardian_verifying_key_json TEXT NOT NULL DEFAULT '',
    last_transition_json TEXT NOT NULL DEFAULT ''
)";

/// Non-unique secondary index over `emergency_access_grants.status` (zero secret columns).
pub const EMERGENCY_ACCESS_INDEX_DDL: &str =
    "CREATE INDEX IF NOT EXISTS idx_emergency_grants_status ON emergency_access_grants (status)";

/// Build the declared [`TableMergeRules`] for `emergency_access_grants`.
pub fn emergency_access_merge_rules() -> Result<TableMergeRules, StoreError> {
    let mut rules = TableMergeRules::default();
    let rank = RankTable::new(EMERGENCY_GRANT_STATUS_RANK_ORDER).map_err(|err| {
        StoreError::Schema(format!("{EMERGENCY_ACCESS_TABLE}.status rank table: {err}"))
    })?;
    let declare = |rules: &mut TableMergeRules, col: &str, rule: ColumnMergeRule| {
        rules.declare(col, rule).map_err(|err| {
            StoreError::Schema(format!(
                "{EMERGENCY_ACCESS_TABLE}.{col} merge rule invalid: {err}"
            ))
        })
    };

    declare(&mut rules, "status", ColumnMergeRule::Ranked(rank))?;
    declare(&mut rules, "confirmed_at_ms", ColumnMergeRule::Max)?;
    declare(&mut rules, "requested_at_ms", ColumnMergeRule::Max)?;
    declare(&mut rules, "request_expires_at_ms", ColumnMergeRule::Max)?;
    declare(&mut rules, "resolved_at_ms", ColumnMergeRule::Max)?;
    Ok(rules)
}

/// Idempotently create `emergency_access_grants`, register CRDT merge rules, and declare
/// `sealed_envelope_secret` as a Private Base secret column.
///
/// Called from [`crate::schema::initialize_schema`] on every unlock, so remote grants are
/// applied (and parked rows replayed) even before the Emergency Access view is opened.
pub fn ensure_schema(pb: &PrivateBase) -> Result<(), StoreError> {
    pb.execute(EMERGENCY_ACCESS_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.execute(EMERGENCY_ACCESS_INDEX_DDL, ())
        .map_err(StoreError::from_privatebase)?;

    let db = pb.database().map_err(StoreError::from_privatebase)?;
    let rules = emergency_access_merge_rules()?;
    db.sync_table_with_rules(EMERGENCY_ACCESS_TABLE, &SyncTableOptions::default(), &rules)
        .map_err(StoreError::from_privatebase)?;

    pb.declare_secret_column(EMERGENCY_ACCESS_TABLE, EMERGENCY_SEALED_ENVELOPE_COLUMN)
        .map_err(StoreError::from_privatebase)?;
    Ok(())
}

/// Validate `emergency_access_grants` against `sqlite_change_capture::validate_table_for_sync`.
pub fn validate_emergency_access_table(
    pb: &PrivateBase,
) -> Result<ValidatedTableSchema, StoreError> {
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    db.with_connection(|conn| {
        sqlite_change_capture::validate_table_for_sync(conn, EMERGENCY_ACCESS_TABLE).map_err(
            |err| {
                privatebase::SyncEngineError::InvalidArgument(format!(
                    "{EMERGENCY_ACCESS_TABLE}: {err}"
                ))
            },
        )
    })
    .map_err(|err| StoreError::Schema(err.to_string()))
}
