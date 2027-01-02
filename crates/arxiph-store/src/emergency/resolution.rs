// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Emergency Access owner decisions, waiting-period expiration evaluation, and envelope release
//! (`T40`).

use arxiph_crypto::CryptoError;
use privatebase::{SecretValue, params};
use uuid::Uuid;

use crate::activity::ActivityAction;
use crate::emergency::crypto::{EmergencyGrantStatus, PqEmergencyEnvelope};
use crate::emergency::grant::{MAX_EMERGENCY_WAIT_SECS, MIN_EMERGENCY_WAIT_SECS};
use crate::emergency::schema::{EMERGENCY_ACCESS_TABLE, EMERGENCY_SEALED_ENVELOPE_COLUMN};
use crate::emergency::store::{
    EmergencyGrantRecord, SELECT_GRANT_COLUMNS, decode_grant_row, load_grant,
    record_emergency_activity,
};
use crate::util::u64_to_i64;
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Owner rejects an active recovery request (`RecoveryRequested -> Rejected`) and wipes the
/// stored sealed envelope.
pub(crate) fn reject_recovery_request(
    vault: &ArxiphVault,
    grant_id: Uuid,
    now_ms: u64,
) -> Result<EmergencyGrantRecord, StoreError> {
    vault.ensure_unlocked()?;

    let mut grant = load_grant(vault, grant_id)?;
    if grant.status != EmergencyGrantStatus::RecoveryRequested {
        return Err(StoreError::Validation(format!(
            "cannot reject emergency grant {} in status '{}'",
            grant.grant_id,
            grant.status.as_str()
        )));
    }

    let grant_id_str = grant.grant_id.to_string();
    let resolved_i64 = u64_to_i64(now_ms, "emergency_access_grants.resolved_at_ms")?;
    let pb = vault.privatebase();

    // Wipe the sealed envelope from the secret column before updating metadata.
    pb.set_secret(
        EMERGENCY_ACCESS_TABLE,
        (grant_id_str.as_str(),),
        EMERGENCY_SEALED_ENVELOPE_COLUMN,
        SecretValue::blob(Vec::new()),
    )
    .map_err(StoreError::from_privatebase)?;

    pb.execute(
        "UPDATE emergency_access_grants \
         SET status = ?1, resolved_at_ms = ?2, has_sealed_envelope = 0 \
         WHERE grant_id = ?3",
        params![
            EmergencyGrantStatus::Rejected.as_str(),
            resolved_i64,
            grant_id_str.as_str(),
        ],
    )
    .map_err(StoreError::from_privatebase)?;

    record_emergency_activity(
        vault,
        ActivityAction::EmergencyAccessResolved,
        now_ms,
        serde_json::json!({
            "grant_id": grant_id_str,
            "guardian_id": grant.guardian_id,
            "resolution": "rejected",
        }),
    );

    grant.status = EmergencyGrantStatus::Rejected;
    grant.resolved_at_ms = Some(now_ms);
    grant.has_sealed_envelope = false;
    Ok(grant)
}

/// Owner approves a pending request immediately (`RecoveryRequested -> Approved`), bypassing
/// the remaining waiting period.
pub(crate) fn approve_recovery_request_early(
    vault: &ArxiphVault,
    grant_id: Uuid,
    now_ms: u64,
) -> Result<EmergencyGrantRecord, StoreError> {
    vault.ensure_unlocked()?;

    let mut grant = load_grant(vault, grant_id)?;
    if grant.status != EmergencyGrantStatus::RecoveryRequested {
        return Err(StoreError::Validation(format!(
            "cannot approve emergency grant {} in status '{}'",
            grant.grant_id,
            grant.status.as_str()
        )));
    }
    if !grant.has_sealed_envelope {
        return Err(StoreError::Validation(format!(
            "emergency grant {} has no sealed envelope",
            grant.grant_id
        )));
    }

    let grant_id_str = grant.grant_id.to_string();
    let resolved_i64 = u64_to_i64(now_ms, "emergency_access_grants.resolved_at_ms")?;

    vault
        .privatebase()
        .execute(
            "UPDATE emergency_access_grants \
             SET status = ?1, resolved_at_ms = ?2 \
             WHERE grant_id = ?3",
            params![
                EmergencyGrantStatus::Approved.as_str(),
                resolved_i64,
                grant_id_str.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;

    record_emergency_activity(
        vault,
        ActivityAction::EmergencyAccessResolved,
        now_ms,
        serde_json::json!({
            "grant_id": grant_id_str,
            "guardian_id": grant.guardian_id,
            "resolution": "approved_early",
        }),
    );

    grant.status = EmergencyGrantStatus::Approved;
    grant.resolved_at_ms = Some(now_ms);
    Ok(grant)
}

/// Owner permanently revokes a guardian grant (`* -> Revoked`) and wipes its sealed envelope.
pub(crate) fn revoke_grant(
    vault: &ArxiphVault,
    grant_id: Uuid,
    now_ms: u64,
) -> Result<EmergencyGrantRecord, StoreError> {
    vault.ensure_unlocked()?;

    let mut grant = load_grant(vault, grant_id)?;
    let grant_id_str = grant.grant_id.to_string();
    let resolved_ms = grant.resolved_at_ms.map_or(now_ms, |prev| prev.max(now_ms));
    let resolved_i64 = u64_to_i64(resolved_ms, "emergency_access_grants.resolved_at_ms")?;
    let pb = vault.privatebase();

    pb.set_secret(
        EMERGENCY_ACCESS_TABLE,
        (grant_id_str.as_str(),),
        EMERGENCY_SEALED_ENVELOPE_COLUMN,
        SecretValue::blob(Vec::new()),
    )
    .map_err(StoreError::from_privatebase)?;

    pb.execute(
        "UPDATE emergency_access_grants \
         SET status = ?1, resolved_at_ms = ?2, has_sealed_envelope = 0 \
         WHERE grant_id = ?3",
        params![
            EmergencyGrantStatus::Revoked.as_str(),
            resolved_i64,
            grant_id_str.as_str(),
        ],
    )
    .map_err(StoreError::from_privatebase)?;

    if grant.status != EmergencyGrantStatus::Revoked {
        record_emergency_activity(
            vault,
            ActivityAction::EmergencyAccessResolved,
            now_ms,
            serde_json::json!({
                "grant_id": grant_id_str,
                "guardian_id": grant.guardian_id,
                "resolution": "revoked",
            }),
        );
    }

    grant.status = EmergencyGrantStatus::Revoked;
    grant.resolved_at_ms = Some(resolved_ms);
    grant.has_sealed_envelope = false;
    Ok(grant)
}

/// Evaluate wait-period expiration at `now_ms`: transitions `RecoveryRequested -> Approved`
/// ONLY when the stored wait-period invariants hold and `now_ms >= request_expires_at_ms`
/// (never approves `Rejected` or `Revoked` grants).
pub(crate) fn evaluate_wait_periods(
    vault: &ArxiphVault,
    now_ms: u64,
) -> Result<Vec<EmergencyGrantRecord>, StoreError> {
    vault.ensure_unlocked()?;

    let vault_id_str = vault.vault_id().to_string();
    let sql = format!(
        "SELECT {SELECT_GRANT_COLUMNS} \
         FROM emergency_access_grants \
         WHERE vault_id = ?1 AND status = 'recovery_requested' \
         ORDER BY created_at_ms ASC, grant_id ASC"
    );
    let pb = vault.privatebase();
    let res = pb
        .query(&sql, (vault_id_str.as_str(),))
        .map_err(StoreError::from_privatebase)?;

    let resolved_i64 = u64_to_i64(now_ms, "emergency_access_grants.resolved_at_ms")?;
    let mut approved = Vec::new();

    for row in &res.rows {
        let mut grant = decode_grant_row(row)?;
        if grant.status != EmergencyGrantStatus::RecoveryRequested
            || !grant.has_sealed_envelope
            || !wait_period_has_elapsed(&grant, now_ms)
        {
            continue;
        }

        let grant_id_str = grant.grant_id.to_string();
        let updated = pb
            .execute(
                "UPDATE emergency_access_grants \
                 SET status = ?1, resolved_at_ms = ?2 \
                 WHERE grant_id = ?3 AND status = 'recovery_requested'",
                params![
                    EmergencyGrantStatus::Approved.as_str(),
                    resolved_i64,
                    grant_id_str.as_str(),
                ],
            )
            .map_err(StoreError::from_privatebase)?;

        if updated > 0 {
            record_emergency_activity(
                vault,
                ActivityAction::EmergencyAccessResolved,
                now_ms,
                serde_json::json!({
                    "grant_id": grant_id_str,
                    "guardian_id": grant.guardian_id,
                    "resolution": "wait_period_elapsed",
                }),
            );
            grant.status = EmergencyGrantStatus::Approved;
            grant.resolved_at_ms = Some(now_ms);
            approved.push(grant);
        }
    }

    Ok(approved)
}

/// Release the PQ sealed [`PqEmergencyEnvelope`] ONLY if `status == Approved` / `Completed`
/// or `status == RecoveryRequested` with valid wait-period invariants and
/// `now_ms >= request_expires_at_ms`.
///
/// Refuses early release, unrequested grants, `Rejected`, and `Revoked` grants.
/// Transitions an approved/elapsed grant to `Completed` and logs `EmergencyAccessCompleted`.
pub(crate) fn release_envelope(
    vault: &ArxiphVault,
    grant_id: Uuid,
    now_ms: u64,
) -> Result<PqEmergencyEnvelope, StoreError> {
    vault.ensure_unlocked()?;

    let grant = load_grant(vault, grant_id)?;
    match grant.status {
        EmergencyGrantStatus::Invited | EmergencyGrantStatus::Confirmed => {
            return Err(StoreError::Validation(
                "emergency access grant has not been requested or approved".to_owned(),
            ));
        }
        EmergencyGrantStatus::Rejected => {
            return Err(StoreError::Validation(
                "emergency access request was rejected by the owner".to_owned(),
            ));
        }
        EmergencyGrantStatus::Revoked => {
            return Err(StoreError::Validation(
                "emergency access grant has been revoked".to_owned(),
            ));
        }
        EmergencyGrantStatus::RecoveryRequested => {
            if !wait_period_has_elapsed(&grant, now_ms) {
                return Err(StoreError::Validation(
                    "emergency access waiting period has not elapsed yet".to_owned(),
                ));
            }
        }
        EmergencyGrantStatus::Approved | EmergencyGrantStatus::Completed => {}
    }

    if !grant.has_sealed_envelope {
        return Err(StoreError::Validation(
            "sealed emergency envelope is no longer available".to_owned(),
        ));
    }

    let grant_id_str = grant.grant_id.to_string();
    let pb = vault.privatebase();
    let handle = pb
        .get_secret(
            EMERGENCY_ACCESS_TABLE,
            (grant_id_str.as_str(),),
            EMERGENCY_SEALED_ENVELOPE_COLUMN,
        )
        .map_err(StoreError::from_privatebase)?
        .ok_or_else(|| {
            StoreError::Validation("sealed emergency envelope has been wiped".to_owned())
        })?;
    let raw = handle
        .reveal_bytes()
        .map_err(StoreError::from_privatebase)?;
    if raw.is_empty() {
        drop(raw);
        handle.close();
        return Err(StoreError::Validation(
            "sealed emergency envelope has been wiped".to_owned(),
        ));
    }
    let envelope: PqEmergencyEnvelope = serde_json::from_slice(raw.as_slice())
        .map_err(|err| StoreError::Schema(format!("decode PqEmergencyEnvelope: {err}")))?;
    drop(raw);
    handle.close();

    let security_level = vault.security_level()?;
    if !envelope.security_level.meets(security_level) {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }
    if envelope.grant_id != grant.grant_id
        || envelope.vault_id != grant.vault_id
        || envelope.guardian_id != grant.guardian_id
    {
        return Err(StoreError::Schema(
            "stored PqEmergencyEnvelope metadata does not match grant row".to_owned(),
        ));
    }

    if grant.status != EmergencyGrantStatus::Completed {
        let resolved_ms = grant.resolved_at_ms.unwrap_or(now_ms);
        let resolved_i64 = u64_to_i64(resolved_ms, "emergency_access_grants.resolved_at_ms")?;
        pb.execute(
            "UPDATE emergency_access_grants \
             SET status = ?1, resolved_at_ms = ?2 \
             WHERE grant_id = ?3",
            params![
                EmergencyGrantStatus::Completed.as_str(),
                resolved_i64,
                grant_id_str.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;

        record_emergency_activity(
            vault,
            ActivityAction::EmergencyAccessCompleted,
            now_ms,
            serde_json::json!({
                "grant_id": grant_id_str,
                "guardian_id": grant.guardian_id,
                "access_level": grant.access_level.as_str(),
            }),
        );
    }

    Ok(envelope)
}

fn wait_period_has_elapsed(grant: &EmergencyGrantRecord, now_ms: u64) -> bool {
    if !(MIN_EMERGENCY_WAIT_SECS..=MAX_EMERGENCY_WAIT_SECS).contains(&grant.wait_period_secs) {
        return false;
    }
    let Some(requested_at_ms) = grant.requested_at_ms.filter(|&ts| ts > 0) else {
        return false;
    };
    let Some(expires_at_ms) = grant.request_expires_at_ms.filter(|&ts| ts > 0) else {
        return false;
    };
    let min_allowed_ts = grant.confirmed_at_ms.unwrap_or(grant.created_at_ms);
    if requested_at_ms < min_allowed_ts {
        return false;
    }
    let Some(wait_ms) = grant.wait_period_secs.checked_mul(1_000) else {
        return false;
    };
    let Some(min_valid_expiry) = requested_at_ms.checked_add(wait_ms) else {
        return false;
    };
    expires_at_ms >= min_valid_expiry && now_ms >= expires_at_ms
}
