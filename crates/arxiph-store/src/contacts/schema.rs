// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Synced CRDT schema and persistence helpers for contact labels (`contact_labels`),
//! outbound contact deliveries (`contact_deliveries`), and local dismissed vault-offer
//! tracking (`_arxiph_dismissed_offers`).
//!
//! Both synced tables satisfy all 9 Private Base CRDT rules (`TEXT PRIMARY KEY NOT NULL`,
//! constant non-NULL `DEFAULT` on every non-PK `NOT NULL` column, zero `UNIQUE`, `CHECK`,
//! `AUTOINCREMENT`, cascading foreign keys, or synced FTS5 virtual tables) and register
//! default column-level last-writer-wins (`TableMergeRules::default()`) sync rules.

use std::collections::HashMap;

use crdt_merge::TableMergeRules;
use privatebase::{PrivateBase, QueryRow, QueryRowExt as _, SqlValue, SyncTableOptions, params};
use uuid::Uuid;

use crate::StoreError;
use crate::contacts::types::{
    CONTACT_DELIVERIES_TABLE, CONTACT_LABELS_TABLE, DeliveryRecord, DeliveryRecordKind,
    DeliveryState, NICKNAME_MAX_CHARS,
};
use crate::util::{i64_to_u64, u64_to_i64};
use crate::vault::ArxiphVault;
use crate::watch::ItemChangeEvent;

/// Idempotent CRDT-compliant DDL for synced `contact_labels`.
pub const CONTACT_LABELS_DDL: &str = "CREATE TABLE IF NOT EXISTS contact_labels (
    id TEXT PRIMARY KEY NOT NULL,
    nickname TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
)";

/// Idempotent CRDT-compliant DDL for synced `contact_deliveries`.
pub const CONTACT_DELIVERIES_DDL: &str = "CREATE TABLE IF NOT EXISTS contact_deliveries (
    id TEXT PRIMARY KEY NOT NULL,
    contact_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'send',
    for_agent INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'sent',
    send_id TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    share_id TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
)";

/// Non-unique secondary index over `contact_deliveries.created_at_ms`.
pub const CONTACT_DELIVERIES_INDEX_DDL: &str = "CREATE INDEX IF NOT EXISTS contact_deliveries_created_idx ON contact_deliveries (created_at_ms)";

/// Local-only table tracking dismissed shared-vault offers (never synced).
const DISMISSED_OFFERS_DDL: &str = "CREATE TABLE IF NOT EXISTS _arxiph_dismissed_offers (
    offer_id TEXT PRIMARY KEY NOT NULL,
    dismissed_at_ms INTEGER NOT NULL DEFAULT 0
)";

/// Local-only table remembering handles whose owner changed (`LookupStatus::OwnerChanged`) until
/// the user explicitly verifies the new owner's 60-digit security code or the original owner
/// reclaims the handle. Prevents a second lookup from downgrading to `New` after Private Base
/// clears the old contact's handle label on the first lookup.
const HANDLE_TAKEOVERS_DDL: &str = "CREATE TABLE IF NOT EXISTS _arxiph_handle_takeovers (
    handle TEXT PRIMARY KEY NOT NULL,
    previous_contact_id TEXT NOT NULL DEFAULT '',
    detected_at_ms INTEGER NOT NULL DEFAULT 0
)";

/// Idempotently create the contacts tables and register the synced tables with default
/// column-level last-writer-wins CRDT merge rules.
///
/// `_arxiph_dismissed_offers` and `_arxiph_handle_takeovers` are strictly device-local and are
/// never registered for sync.
pub fn ensure_schema(pb: &PrivateBase) -> Result<(), StoreError> {
    pb.execute(CONTACT_LABELS_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.execute(CONTACT_DELIVERIES_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.execute(CONTACT_DELIVERIES_INDEX_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.execute(DISMISSED_OFFERS_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.execute(HANDLE_TAKEOVERS_DDL, ())
        .map_err(StoreError::from_privatebase)?;

    let db = pb.database().map_err(StoreError::from_privatebase)?;
    let sync_opts = SyncTableOptions::default();
    let rules = TableMergeRules::default();
    db.sync_table_with_rules(CONTACT_LABELS_TABLE, &sync_opts, &rules)
        .map_err(StoreError::from_privatebase)?;
    db.sync_table_with_rules(CONTACT_DELIVERIES_TABLE, &sync_opts, &rules)
        .map_err(StoreError::from_privatebase)?;

    Ok(())
}

/// Look up the synced nickname for `contact_id`, if set and non-empty.
pub fn get_nickname(vault: &ArxiphVault, contact_id: &str) -> Result<Option<String>, StoreError> {
    vault.ensure_unlocked()?;
    let res = vault
        .privatebase()
        .query(
            "SELECT nickname FROM contact_labels WHERE id = ?1",
            (contact_id,),
        )
        .map_err(StoreError::from_privatebase)?;
    Ok(res
        .rows
        .first()
        .and_then(|row| row.as_str(0))
        .filter(|s| !s.is_empty())
        .map(str::to_owned))
}

/// Load all synced non-empty contact nicknames keyed by lowercase hex `contact_id`.
pub fn all_nicknames(vault: &ArxiphVault) -> Result<HashMap<String, String>, StoreError> {
    vault.ensure_unlocked()?;
    let res = vault
        .privatebase()
        .query("SELECT id, nickname FROM contact_labels", ())
        .map_err(StoreError::from_privatebase)?;
    let mut out = HashMap::with_capacity(res.rows.len());
    for row in &res.rows {
        let Some(id) = row.as_str(0).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(nickname) = row.as_str(1).filter(|s| !s.is_empty()) else {
            continue;
        };
        out.insert(id.to_owned(), nickname.to_owned());
    }
    Ok(out)
}

/// Set or clear (`None` or blank) the synced nickname for `contact_id`.
///
/// Uses `UPDATE`-then-`INSERT` (never `INSERT OR REPLACE`) to preserve CRDT row semantics,
/// enforces [`NICKNAME_MAX_CHARS`], and emits [`ItemChangeEvent::ContactsChanged`].
pub fn put_nickname(
    vault: &ArxiphVault,
    contact_id: &str,
    nickname: Option<&str>,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();

    let Some(trimmed) = nickname.map(str::trim).filter(|s| !s.is_empty()) else {
        pb.execute("DELETE FROM contact_labels WHERE id = ?1", (contact_id,))
            .map_err(StoreError::from_privatebase)?;
        vault.notify_change(ItemChangeEvent::ContactsChanged);
        return Ok(());
    };

    if trimmed.chars().count() > NICKNAME_MAX_CHARS {
        return Err(StoreError::Validation(
            "Nicknames can be up to 64 characters.".to_owned(),
        ));
    }

    let now_i64 = u64_to_i64(now_ms, "contact_labels.updated_at_ms")?;
    let updated = pb
        .execute(
            "UPDATE contact_labels SET nickname = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![trimmed, now_i64, contact_id],
        )
        .map_err(StoreError::from_privatebase)?;
    if updated == 0 {
        pb.execute(
            "INSERT INTO contact_labels (id, nickname, updated_at_ms) VALUES (?1, ?2, ?3)",
            params![contact_id, trimmed, now_i64],
        )
        .map_err(StoreError::from_privatebase)?;
    }

    vault.notify_change(ItemChangeEvent::ContactsChanged);
    Ok(())
}

/// Delete any synced label row for `contact_id`.
pub fn delete_label(vault: &ArxiphVault, contact_id: &str) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let affected = vault
        .privatebase()
        .execute("DELETE FROM contact_labels WHERE id = ?1", (contact_id,))
        .map_err(StoreError::from_privatebase)?;
    if affected > 0 {
        vault.notify_change(ItemChangeEvent::ContactsChanged);
    }
    Ok(())
}

/// Insert a new outbound [`DeliveryRecord`] into synced `contact_deliveries`.
pub fn insert_delivery(vault: &ArxiphVault, rec: &DeliveryRecord) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = rec.id.to_string();
    let send_id_str = rec.send_id.map(|u| u.to_string()).unwrap_or_default();
    let request_id_str = rec.request_id.map(|u| u.to_string()).unwrap_or_default();
    let share_id_str = rec.share_id.as_deref().unwrap_or_default().to_owned();
    let created_i64 = u64_to_i64(rec.created_at_ms, "contact_deliveries.created_at_ms")?;
    let updated_i64 = u64_to_i64(rec.updated_at_ms, "contact_deliveries.updated_at_ms")?;

    let vals = vec![
        SqlValue::Text(id_str),
        SqlValue::Text(rec.contact_id.clone()),
        SqlValue::Text(rec.kind.as_str().to_owned()),
        SqlValue::Integer(i64::from(rec.for_agent)),
        SqlValue::Text(rec.title.clone()),
        SqlValue::Text(rec.state.as_str().to_owned()),
        SqlValue::Text(send_id_str),
        SqlValue::Text(request_id_str),
        SqlValue::Text(share_id_str),
        SqlValue::Integer(created_i64),
        SqlValue::Integer(updated_i64),
    ];

    vault
        .privatebase()
        .execute(
            "INSERT INTO contact_deliveries \
             (id, contact_id, kind, for_agent, title, state, send_id, request_id, share_id, \
              created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            vals,
        )
        .map_err(StoreError::from_privatebase)?;

    vault.notify_change(ItemChangeEvent::ContactsChanged);
    Ok(())
}

/// Update `state` and `updated_at_ms` for an existing delivery row.
pub fn update_delivery_state(
    vault: &ArxiphVault,
    id: Uuid,
    state: DeliveryState,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let updated_i64 = u64_to_i64(now_ms, "contact_deliveries.updated_at_ms")?;

    let affected = vault
        .privatebase()
        .execute(
            "UPDATE contact_deliveries SET state = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![state.as_str(), updated_i64, id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;
    if affected == 0 {
        return Err(StoreError::NotFound {
            kind: "delivery",
            id: id_str,
        });
    }

    vault.notify_change(ItemChangeEvent::ContactsChanged);
    Ok(())
}

/// Load a single [`DeliveryRecord`] by `id`.
pub fn get_delivery(vault: &ArxiphVault, id: Uuid) -> Result<DeliveryRecord, StoreError> {
    vault.ensure_unlocked()?;
    let id_str = id.to_string();
    let res = vault
        .privatebase()
        .query(
            "SELECT id, contact_id, kind, for_agent, title, state, send_id, request_id, share_id, \
                    created_at_ms, updated_at_ms \
             FROM contact_deliveries \
             WHERE id = ?1",
            (id_str.as_str(),),
        )
        .map_err(StoreError::from_privatebase)?;

    let Some(row) = res.rows.first() else {
        return Err(StoreError::NotFound {
            kind: "delivery",
            id: id_str,
        });
    };
    decode_delivery_row(row)
}

/// List up to `limit` most recent [`DeliveryRecord`] rows, newest first.
pub fn list_deliveries(
    vault: &ArxiphVault,
    limit: usize,
) -> Result<Vec<DeliveryRecord>, StoreError> {
    vault.ensure_unlocked()?;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let res = vault
        .privatebase()
        .query(
            "SELECT id, contact_id, kind, for_agent, title, state, send_id, request_id, share_id, \
                    created_at_ms, updated_at_ms \
             FROM contact_deliveries \
             ORDER BY created_at_ms DESC, id DESC \
             LIMIT ?1",
            (limit_i64,),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        out.push(decode_delivery_row(row)?);
    }
    Ok(out)
}

fn decode_delivery_row(row: &QueryRow) -> Result<DeliveryRecord, StoreError> {
    let id_str = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("contact_deliveries.id is not TEXT".to_owned()))?;
    let id = Uuid::parse_str(id_str)
        .map_err(|_| StoreError::Schema("invalid contact_deliveries.id".to_owned()))?;
    let contact_id = row.as_str(1).unwrap_or_default().to_owned();
    let kind_str = row.as_str(2).unwrap_or_default();
    let kind = DeliveryRecordKind::parse(kind_str)
        .ok_or_else(|| StoreError::Schema("unknown contact_deliveries.kind".to_owned()))?;
    let for_agent = row.as_i64(3).unwrap_or(0) != 0;
    let title = row.as_str(4).unwrap_or_default().to_owned();
    let state_str = row.as_str(5).unwrap_or_default();
    let state = DeliveryState::parse(state_str)
        .ok_or_else(|| StoreError::Schema("unknown contact_deliveries.state".to_owned()))?;
    let send_id = parse_optional_uuid(row.as_str(6), "contact_deliveries.send_id")?;
    let request_id = parse_optional_uuid(row.as_str(7), "contact_deliveries.request_id")?;
    let share_id = row.as_str(8).filter(|s| !s.is_empty()).map(str::to_owned);
    let created_at_ms = i64_to_u64(
        row.as_i64(9).unwrap_or(0),
        "contact_deliveries.created_at_ms",
    )?;
    let updated_at_ms = i64_to_u64(
        row.as_i64(10).unwrap_or(0),
        "contact_deliveries.updated_at_ms",
    )?;

    Ok(DeliveryRecord {
        id,
        contact_id,
        kind,
        for_agent,
        title,
        state,
        send_id,
        request_id,
        share_id,
        created_at_ms,
        updated_at_ms,
    })
}

/// Record a detected handle ownership change locally so subsequent lookups continue reporting
/// `OwnerChanged` until the user explicitly confirms the new owner's security code.
pub(crate) fn record_handle_takeover(
    vault: &ArxiphVault,
    handle: &str,
    previous_contact_id: &str,
    now_ms: u64,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let canonical = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if canonical.is_empty() {
        return Ok(());
    }
    let now_i64 = u64_to_i64(now_ms, "_arxiph_handle_takeovers.detected_at_ms")?;
    vault
        .privatebase()
        .execute(
            "INSERT OR REPLACE INTO _arxiph_handle_takeovers \
             (handle, previous_contact_id, detected_at_ms) VALUES (?1, ?2, ?3)",
            params![canonical.as_str(), previous_contact_id, now_i64],
        )
        .map_err(StoreError::from_privatebase)?;
    Ok(())
}

/// Return `true` when `handle` has an unacknowledged ownership change recorded locally.
pub(crate) fn has_pending_handle_takeover(
    vault: &ArxiphVault,
    handle: &str,
) -> Result<bool, StoreError> {
    vault.ensure_unlocked()?;
    let canonical = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if canonical.is_empty() {
        return Ok(false);
    }
    let res = vault
        .privatebase()
        .query(
            "SELECT 1 FROM _arxiph_handle_takeovers WHERE handle = ?1 LIMIT 1",
            (canonical.as_str(),),
        )
        .map_err(StoreError::from_privatebase)?;
    Ok(!res.rows.is_empty())
}

/// Clear any pending handle-takeover record for `handle` once the user explicitly verified the
/// new owner's security code (or the original owner reclaimed the handle).
pub(crate) fn clear_handle_takeover(vault: &ArxiphVault, handle: &str) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let canonical = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if canonical.is_empty() {
        return Ok(());
    }
    vault
        .privatebase()
        .execute(
            "DELETE FROM _arxiph_handle_takeovers WHERE handle = ?1",
            (canonical.as_str(),),
        )
        .map_err(StoreError::from_privatebase)?;
    Ok(())
}

fn parse_optional_uuid(
    raw: Option<&str>,
    column: &'static str,
) -> Result<Option<Uuid>, StoreError> {
    match raw {
        Some(s) if !s.is_empty() => Uuid::parse_str(s)
            .map(Some)
            .map_err(|_| StoreError::Schema(format!("invalid {column}"))),
        _ => Ok(None),
    }
}
