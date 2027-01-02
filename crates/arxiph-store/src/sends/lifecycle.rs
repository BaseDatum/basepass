// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Send listing, lookup, revocation, expiry / `max_opens` exhaustion cleanup, and ephemeral
//! payload inspection (`BP-17`).

use std::collections::HashMap;

use arxiph_core::ids::ItemId;
use privatebase::{
    QueryRow, QueryRowExt as _, RevokeLinkOptions, RevokeLinkReport, blob_ref_from_sql_value,
};
use uuid::Uuid;

use crate::sends::backend::VdShareLinkBackend;
use crate::sends::payload::{
    SendPayloadDocument, decode_send_payload_json, send_kind_from_str, send_status_from_str,
    send_status_to_str,
};
use crate::sends::{SendCleanupReport, SendKind, SendRecord, SendStatus};
use crate::util::u64_to_i64_clamped;
use crate::watch::ItemChangeEvent;
use crate::{ArxiphVault, StoreError};

/// List all Arxiph Sends recorded in `vault`, newest first.
pub(crate) fn list_sends(vault: &ArxiphVault) -> Result<Vec<SendRecord>, StoreError> {
    vault.ensure_unlocked()?;

    let pb = vault.privatebase();
    let opens_by_link = load_pb_link_opens(pb);
    let result = pb
        .query(
            "SELECT s.id, s.payload_id, s.pb_link_id, s.source_item_id, s.name, \
                    s.send_kind, s.status, s.max_opens, s.opens, s.expires_at_ms, \
                    s.created_at_ms, s.revoked_at_ms \
             FROM sends s \
             ORDER BY s.created_at_ms DESC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    result
        .rows
        .iter()
        .map(|row| decode_send_row(row, &opens_by_link))
        .collect()
}

/// Fetch a single Arxiph Send record by its UUID.
pub(crate) fn get_send(vault: &ArxiphVault, id: Uuid) -> Result<SendRecord, StoreError> {
    vault.ensure_unlocked()?;

    let pb = vault.privatebase();
    let id_str = id.to_string();
    let opens_by_link = load_pb_link_opens(pb);
    let result = pb
        .query(
            "SELECT s.id, s.payload_id, s.pb_link_id, s.source_item_id, s.name, \
                    s.send_kind, s.status, s.max_opens, s.opens, s.expires_at_ms, \
                    s.created_at_ms, s.revoked_at_ms \
             FROM sends s \
             WHERE s.id = ?1",
            [id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;

    let Some(row) = result.rows.first() else {
        return Err(StoreError::NotFound {
            kind: "send",
            id: id_str,
        });
    };

    decode_send_row(row, &opens_by_link)
}

/// Revokes remote link via [`VdShareLinkBackend::revoke_vd_stored_link`], marks
/// `sends.status = 'revoked'` with `revoked_at_ms = now_ms`, and hard-deletes the ephemeral
/// `send_payloads` row.
pub(crate) async fn revoke_send(
    vault: &ArxiphVault,
    backend: &dyn VdShareLinkBackend,
    id: Uuid,
    now_ms: u64,
) -> Result<RevokeLinkReport, StoreError> {
    vault.ensure_unlocked()?;

    let record = get_send(vault, id)?;
    let report = backend
        .revoke_vd_stored_link(&record.pb_link_id, RevokeLinkOptions::default())
        .await?;

    let pb = vault.privatebase();
    let id_str = id.to_string();
    let payload_id_str = record.payload_id.to_string();

    pb.execute(
        "UPDATE sends SET status = ?1, revoked_at_ms = ?2 WHERE id = ?3",
        (
            send_status_to_str(SendStatus::Revoked),
            u64_to_i64_clamped(now_ms),
            id_str.as_str(),
        ),
    )
    .map_err(StoreError::from_privatebase)?;

    pb.execute(
        "DELETE FROM send_payloads WHERE id = ?1",
        [payload_id_str.as_str()],
    )
    .map_err(StoreError::from_privatebase)?;

    vault.notify_change(ItemChangeEvent::SendsChanged);
    Ok(report)
}

/// Marks active Sends whose `expires_at_ms <= now_ms` OR whose effective open count has reached
/// `max_opens` (`max_opens > 0 && opens >= max_opens`) as `expired`, and hard-deletes every
/// `send_payloads` row belonging to an expired, open-exhausted, or revoked Send.
pub(crate) async fn cleanup_expired_sends(
    vault: &ArxiphVault,
    now_ms: u64,
) -> Result<SendCleanupReport, StoreError> {
    vault.ensure_unlocked()?;

    let pb = vault.privatebase();
    let opens_by_link = load_pb_link_opens(pb);
    let mut report = SendCleanupReport::default();

    // 1. Inspect active Sends for either wall-clock expiry or `max_opens` exhaustion.
    let active = pb
        .query(
            "SELECT id, payload_id, pb_link_id, max_opens, opens, expires_at_ms \
             FROM sends \
             WHERE status = 'active'",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    for row in &active.rows {
        let Some(send_id) = row.as_str(0) else {
            continue;
        };
        let payload_id = row.as_str(1);
        let pb_link_id = row.as_str(2);
        let max_opens = row
            .as_i64(3)
            .filter(|&v| v > 0)
            .and_then(|v| u32::try_from(v).ok());
        let stored_opens = row
            .as_i64(4)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let expires_at_ms = row
            .as_i64(5)
            .filter(|&v| v > 0)
            .and_then(|v| u64::try_from(v).ok());

        let effective_opens = pb_link_id
            .and_then(|lid| opens_by_link.get(lid).copied())
            .unwrap_or(0)
            .max(stored_opens);
        let time_expired = expires_at_ms.is_some_and(|exp| exp <= now_ms);
        let opens_exhausted = max_opens.is_some_and(|max| effective_opens >= max);

        if !(time_expired || opens_exhausted) {
            continue;
        }

        let updated = pb
            .execute(
                "UPDATE sends SET status = 'expired', opens = MAX(COALESCE(opens, 0), ?1) \
                 WHERE id = ?2",
                (i64::from(effective_opens), send_id),
            )
            .map_err(StoreError::from_privatebase)?;
        if updated > 0 {
            report.expired_marked = report.expired_marked.saturating_add(1);
        }

        if let Some(pid) = payload_id {
            let deleted = pb
                .execute("DELETE FROM send_payloads WHERE id = ?1", [pid])
                .map_err(StoreError::from_privatebase)?;
            report.payloads_deleted = report
                .payloads_deleted
                .saturating_add(usize::try_from(deleted).unwrap_or(usize::MAX));
        }
    }

    // 2. Hard-delete any remaining send_payloads rows belonging to expired, revoked, or
    //    max_opens-exhausted sends (for instance, synced from another device).
    let lingering = pb
        .query(
            "SELECT p.id \
             FROM send_payloads p \
             INNER JOIN sends s ON s.payload_id = p.id \
             WHERE s.status IN ('expired', 'revoked') \
                OR (s.max_opens IS NOT NULL AND s.max_opens > 0 AND s.opens >= s.max_opens)",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    for row in &lingering.rows {
        if let Some(pid) = row.as_str(0) {
            let deleted = pb
                .execute("DELETE FROM send_payloads WHERE id = ?1", [pid])
                .map_err(StoreError::from_privatebase)?;
            report.payloads_deleted = report
                .payloads_deleted
                .saturating_add(usize::try_from(deleted).unwrap_or(usize::MAX));
        }
    }

    if report.expired_marked > 0 || report.payloads_deleted > 0 {
        vault.notify_change(ItemChangeEvent::SendsChanged);
    }

    Ok(report)
}

/// Inspect the ephemeral `send_payloads` row for `payload_id`, returning its decoded
/// [`SendPayloadDocument`] and optional sealed [`privatebase::BlobRef`].
pub(crate) fn read_ephemeral_payload(
    vault: &ArxiphVault,
    payload_id: Uuid,
) -> Result<Option<(SendPayloadDocument, Option<privatebase::BlobRef>)>, StoreError> {
    vault.ensure_unlocked()?;

    let pb = vault.privatebase();
    let pid_str = payload_id.to_string();
    let res = pb
        .query(
            "SELECT payload_json, attachment_ref FROM send_payloads WHERE id = ?1",
            [pid_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;

    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let payload_json = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("send_payloads.payload_json is not TEXT".to_owned()))?;
    let doc = decode_send_payload_json(payload_json)?;
    let blob_ref = row.get(1).and_then(blob_ref_from_sql_value);
    Ok(Some((doc, blob_ref)))
}

fn decode_send_row(
    row: &QueryRow,
    opens_by_link: &HashMap<String, u32>,
) -> Result<SendRecord, StoreError> {
    let id_str = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("sends.id is not TEXT".to_owned()))?;
    let id = Uuid::parse_str(id_str)
        .map_err(|err| StoreError::Schema(format!("invalid sends.id UUID '{id_str}': {err}")))?;

    let payload_id_str = row
        .as_str(1)
        .ok_or_else(|| StoreError::Schema("sends.payload_id is not TEXT".to_owned()))?;
    let payload_id = Uuid::parse_str(payload_id_str).map_err(|err| {
        StoreError::Schema(format!(
            "invalid sends.payload_id UUID '{payload_id_str}': {err}"
        ))
    })?;

    let pb_link_id = row
        .as_str(2)
        .ok_or_else(|| StoreError::Schema("sends.pb_link_id is not TEXT".to_owned()))?
        .to_owned();

    let source_item_id = match row.as_str(3) {
        Some(s) if !s.is_empty() => Some(ItemId::parse_str(s).map_err(|err| {
            StoreError::Schema(format!("invalid sends.source_item_id '{s}': {err}"))
        })?),
        _ => None,
    };

    let name = row
        .as_str(4)
        .ok_or_else(|| StoreError::Schema("sends.name is not TEXT".to_owned()))?
        .to_owned();

    let kind = row
        .as_str(5)
        .and_then(send_kind_from_str)
        .unwrap_or(SendKind::Text);

    let status_str = row
        .as_str(6)
        .ok_or_else(|| StoreError::Schema("sends.status is not TEXT".to_owned()))?;
    let status = send_status_from_str(status_str)?;

    let max_opens = row
        .as_i64(7)
        .filter(|&v| v > 0)
        .and_then(|v| u32::try_from(v).ok());

    let stored_opens = row
        .as_i64(8)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    let expires_at_ms = row
        .as_i64(9)
        .filter(|&v| v > 0)
        .and_then(|v| u64::try_from(v).ok());

    let created_at_ms = row
        .as_i64(10)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let revoked_at_ms = row
        .as_i64(11)
        .filter(|&v| v > 0)
        .and_then(|v| u64::try_from(v).ok());

    let opens = opens_by_link
        .get(&pb_link_id)
        .copied()
        .unwrap_or(0)
        .max(stored_opens);

    Ok(SendRecord {
        id,
        payload_id,
        pb_link_id,
        source_item_id,
        name,
        kind,
        status,
        max_opens,
        opens,
        expires_at_ms,
        created_at_ms,
        revoked_at_ms,
    })
}

fn load_pb_link_opens(pb: &privatebase::PrivateBase) -> HashMap<String, u32> {
    pb.share_links()
        .unwrap_or_default()
        .into_iter()
        .map(|link| (link.id, u32::try_from(link.opens).unwrap_or(u32::MAX)))
        .collect()
}
