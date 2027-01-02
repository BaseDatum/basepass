// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Persistence, decoding, key validation, and activity-log helpers for Emergency Access (`T40`).

use arxiph_core::ids::VaultId;
use arxiph_crypto::CryptoError;
use arxiph_crypto::signature::{
    SignatureAlgorithm, TaggedVerifyingKey, validate_hybrid_verifying_key,
};
use privatebase::{QueryRow, QueryRowExt as _, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::activity::{ActivityAction, ActivityEvent, record_activity};
use crate::emergency::crypto::{EmergencyAccessLevel, EmergencyGrantStatus};
use crate::util::{i64_to_u64, local_device_id_string, new_uuid_v7};
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Non-secret metadata view of an Emergency Access guardian grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyGrantRecord {
    pub grant_id: Uuid,
    pub vault_id: VaultId,
    pub guardian_id: String,
    pub guardian_label: String,
    pub access_level: EmergencyAccessLevel,
    pub wait_period_secs: u64,
    pub status: EmergencyGrantStatus,
    pub created_at_ms: u64,
    pub confirmed_at_ms: Option<u64>,
    pub requested_at_ms: Option<u64>,
    pub request_expires_at_ms: Option<u64>,
    pub resolved_at_ms: Option<u64>,
    pub has_sealed_envelope: bool,
}

pub(crate) const SELECT_GRANT_COLUMNS: &str = "grant_id, vault_id, guardian_id, guardian_label, \
    access_level, wait_period_secs, status, created_at_ms, confirmed_at_ms, \
    requested_at_ms, request_expires_at_ms, resolved_at_ms, has_sealed_envelope";

/// Validate a guardian's ML-DSA-65 + Ed25519 verifying key before pinning or comparison.
pub(crate) fn validate_guardian_verifying_key(
    guardian_vk: &TaggedVerifyingKey,
) -> Result<(), StoreError> {
    if guardian_vk.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            guardian_vk.alg_id,
        )));
    }
    validate_hybrid_verifying_key(&guardian_vk.key)
        .map_err(|_| StoreError::Crypto(CryptoError::InvalidEncoding))?;
    let _ = guardian_vk.to_concat_bytes()?;
    Ok(())
}

/// List all Emergency Access grants for this vault (strictly metadata-only).
pub(crate) fn list_grants(vault: &ArxiphVault) -> Result<Vec<EmergencyGrantRecord>, StoreError> {
    vault.ensure_unlocked()?;
    let vault_id_str = vault.vault_id().to_string();
    let sql = format!(
        "SELECT {SELECT_GRANT_COLUMNS} \
         FROM emergency_access_grants \
         WHERE vault_id = ?1 \
         ORDER BY created_at_ms DESC, grant_id ASC"
    );
    let res = vault
        .privatebase()
        .query(&sql, (vault_id_str.as_str(),))
        .map_err(StoreError::from_privatebase)?;

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        out.push(decode_grant_row(row)?);
    }
    Ok(out)
}

/// Fetch one grant by `grant_id` scoped to `vault.vault_id()`.
pub(crate) fn load_grant(
    vault: &ArxiphVault,
    grant_id: Uuid,
) -> Result<EmergencyGrantRecord, StoreError> {
    let grant_id_str = grant_id.to_string();
    let vault_id_str = vault.vault_id().to_string();
    let sql = format!(
        "SELECT {SELECT_GRANT_COLUMNS} \
         FROM emergency_access_grants \
         WHERE grant_id = ?1 AND vault_id = ?2 \
         LIMIT 1"
    );
    let res = vault
        .privatebase()
        .query(&sql, params![grant_id_str.as_str(), vault_id_str.as_str()])
        .map_err(StoreError::from_privatebase)?;

    let Some(row) = res.rows.first() else {
        return Err(StoreError::NotFound {
            kind: "emergency_grant",
            id: grant_id_str,
        });
    };
    decode_grant_row(row)
}

pub(crate) fn load_pinned_guardian_vk(
    vault: &ArxiphVault,
    grant_id_str: &str,
) -> Result<Option<TaggedVerifyingKey>, StoreError> {
    let vault_id_str = vault.vault_id().to_string();
    let res = vault
        .privatebase()
        .query(
            "SELECT guardian_verifying_key_json FROM emergency_access_grants \
             WHERE grant_id = ?1 AND vault_id = ?2 LIMIT 1",
            params![grant_id_str, vault_id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let Some(raw) = row.as_str(0).map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let vk: TaggedVerifyingKey = serde_json::from_str(raw).map_err(|err| {
        StoreError::Schema(format!(
            "invalid emergency_access_grants.guardian_verifying_key_json: {err}"
        ))
    })?;
    Ok(Some(vk))
}

pub(crate) fn decode_grant_row(row: &QueryRow) -> Result<EmergencyGrantRecord, StoreError> {
    let grant_id_str = row.as_str(0).ok_or_else(|| {
        StoreError::Schema("emergency_access_grants.grant_id is not TEXT".to_owned())
    })?;
    let grant_id = Uuid::parse_str(grant_id_str).map_err(|err| {
        StoreError::Schema(format!(
            "invalid emergency_access_grants.grant_id '{grant_id_str}': {err}"
        ))
    })?;

    let vault_id_str = row.as_str(1).ok_or_else(|| {
        StoreError::Schema("emergency_access_grants.vault_id is not TEXT".to_owned())
    })?;
    let vault_id = VaultId::parse_str(vault_id_str).map_err(|err| {
        StoreError::Schema(format!(
            "invalid emergency_access_grants.vault_id '{vault_id_str}': {err}"
        ))
    })?;

    let guardian_id = row
        .as_str(2)
        .ok_or_else(|| {
            StoreError::Schema("emergency_access_grants.guardian_id is not TEXT".to_owned())
        })?
        .to_owned();
    let guardian_label = row
        .as_str(3)
        .ok_or_else(|| {
            StoreError::Schema("emergency_access_grants.guardian_label is not TEXT".to_owned())
        })?
        .to_owned();

    let level_str = row.as_str(4).ok_or_else(|| {
        StoreError::Schema("emergency_access_grants.access_level is not TEXT".to_owned())
    })?;
    let access_level = EmergencyAccessLevel::parse_str(level_str).ok_or_else(|| {
        StoreError::Schema(format!(
            "unknown emergency_access_grants.access_level '{level_str}'"
        ))
    })?;

    let wait_period_secs = i64_to_u64(
        row.as_i64(5).unwrap_or(0),
        "emergency_access_grants.wait_period_secs",
    )?;

    let status_str = row.as_str(6).ok_or_else(|| {
        StoreError::Schema("emergency_access_grants.status is not TEXT".to_owned())
    })?;
    let status = EmergencyGrantStatus::parse_str(status_str).ok_or_else(|| {
        StoreError::Schema(format!(
            "unknown emergency_access_grants.status '{status_str}'"
        ))
    })?;

    let created_at_ms = i64_to_u64(
        row.as_i64(7).unwrap_or(0),
        "emergency_access_grants.created_at_ms",
    )?;
    let confirmed_at_ms = decode_opt_timestamp(row, 8, "emergency_access_grants.confirmed_at_ms")?;
    let requested_at_ms = decode_opt_timestamp(row, 9, "emergency_access_grants.requested_at_ms")?;
    let request_expires_at_ms =
        decode_opt_timestamp(row, 10, "emergency_access_grants.request_expires_at_ms")?;
    let resolved_at_ms = decode_opt_timestamp(row, 11, "emergency_access_grants.resolved_at_ms")?;
    let has_sealed_envelope = row.as_bool(12).unwrap_or(false);

    Ok(EmergencyGrantRecord {
        grant_id,
        vault_id,
        guardian_id,
        guardian_label,
        access_level,
        wait_period_secs,
        status,
        created_at_ms,
        confirmed_at_ms,
        requested_at_ms,
        request_expires_at_ms,
        resolved_at_ms,
        has_sealed_envelope,
    })
}

fn decode_opt_timestamp(
    row: &QueryRow,
    col: usize,
    field: &'static str,
) -> Result<Option<u64>, StoreError> {
    let raw = row.as_i64(col).unwrap_or(0);
    if raw == 0 {
        return Ok(None);
    }
    i64_to_u64(raw, field).map(Some)
}

pub(crate) fn record_emergency_activity(
    vault: &ArxiphVault,
    action: ActivityAction,
    now_ms: u64,
    detail: serde_json::Value,
) {
    if let Ok(event_id) = new_uuid_v7(now_ms) {
        let event = ActivityEvent {
            id: event_id,
            item_id: None,
            action,
            actor_device_id: local_device_id_string(vault.privatebase()),
            detail_json: detail.to_string(),
            occurred_at_ms: now_ms,
        };
        let _ = record_activity(vault, &event);
    }
}
