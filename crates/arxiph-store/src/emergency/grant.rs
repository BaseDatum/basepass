// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Emergency Access guardian grant lifecycle, waiting-period evaluation, envelope release,
//! and metadata-only activity auditing (`T40`).

use arxiph_core::ids::VaultId;
use arxiph_crypto::CryptoError;
use arxiph_crypto::recipient::RecipientPublicKey;
use arxiph_crypto::signature::{VaultSigningKey, VaultVerifyingKey};
use privatebase::{QueryRow, QueryRowExt as _, SecretValue, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::activity::{ActivityAction, ActivityEvent, record_activity};
use crate::emergency::crypto::{
    EmergencyAccessLevel, EmergencyGrantStatus, EmergencyRecoverySecret, PqEmergencyEnvelope,
    SealEnvelopeParams, SignedEmergencyTransition, seal_emergency_envelope,
    verify_emergency_transition,
};
use crate::emergency::schema::{EMERGENCY_ACCESS_TABLE, EMERGENCY_SEALED_ENVELOPE_COLUMN};
use crate::util::{i64_to_u64, local_device_id_string, new_uuid_v7, u64_to_i64};
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Minimum configurable waiting period before an unanswered request auto-approves (1 hour).
pub const MIN_EMERGENCY_WAIT_SECS: u64 = 3_600;

/// Default waiting period (7 days).
pub const DEFAULT_EMERGENCY_WAIT_SECS: u64 = 604_800;

/// Maximum configurable waiting period (30 days).
pub const MAX_EMERGENCY_WAIT_SECS: u64 = 2_592_000;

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

const SELECT_GRANT_COLUMNS: &str = "grant_id, vault_id, guardian_id, guardian_label, \
    access_level, wait_period_secs, status, created_at_ms, confirmed_at_ms, \
    requested_at_ms, request_expires_at_ms, resolved_at_ms, has_sealed_envelope";

/// Invite a guardian (`status = Invited`), validating wait-period bounds (`1h..=30d`).
pub(crate) fn invite_guardian(
    vault: &ArxiphVault,
    guardian_id: &str,
    guardian_label: &str,
    access_level: EmergencyAccessLevel,
    wait_period_secs: u64,
    now_ms: u64,
) -> Result<EmergencyGrantRecord, StoreError> {
    vault.ensure_unlocked()?;

    let trimmed_id = guardian_id.trim();
    if trimmed_id.is_empty() {
        return Err(StoreError::Validation(
            "guardian_id must not be empty".to_owned(),
        ));
    }
    let trimmed_label = guardian_label.trim();
    if trimmed_label.is_empty() {
        return Err(StoreError::Validation(
            "guardian_label must not be empty".to_owned(),
        ));
    }
    if !(MIN_EMERGENCY_WAIT_SECS..=MAX_EMERGENCY_WAIT_SECS).contains(&wait_period_secs) {
        return Err(StoreError::Validation(format!(
            "wait_period_secs ({wait_period_secs}) must be within {MIN_EMERGENCY_WAIT_SECS}..={MAX_EMERGENCY_WAIT_SECS}"
        )));
    }

    let grant_id = new_uuid_v7(now_ms)?;
    let vault_id = vault.vault_id();
    let grant_id_str = grant_id.to_string();
    let vault_id_str = vault_id.to_string();
    let wait_i64 = u64_to_i64(wait_period_secs, "emergency_access_grants.wait_period_secs")?;
    let created_i64 = u64_to_i64(now_ms, "emergency_access_grants.created_at_ms")?;

    vault
        .privatebase()
        .execute(
            "INSERT INTO emergency_access_grants ( \
                grant_id, vault_id, guardian_id, guardian_label, access_level, \
                wait_period_secs, status, created_at_ms, has_sealed_envelope \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![
                grant_id_str.as_str(),
                vault_id_str.as_str(),
                trimmed_id,
                trimmed_label,
                access_level.as_str(),
                wait_i64,
                EmergencyGrantStatus::Invited.as_str(),
                created_i64,
            ],
        )
        .map_err(StoreError::from_privatebase)?;

    Ok(EmergencyGrantRecord {
        grant_id,
        vault_id,
        guardian_id: trimmed_id.to_owned(),
        guardian_label: trimmed_label.to_owned(),
        access_level,
        wait_period_secs,
        status: EmergencyGrantStatus::Invited,
        created_at_ms: now_ms,
        confirmed_at_ms: None,
        requested_at_ms: None,
        request_expires_at_ms: None,
        resolved_at_ms: None,
        has_sealed_envelope: false,
    })
}

/// Confirm an invited guardian once their PQ public key is verified, seal the
/// [`EmergencyRecoverySecret`] into `sealed_envelope_secret`, and sign under the vault's
/// active [`arxiph_crypto::SecurityLevel`] suite.
pub(crate) fn confirm_guardian_and_seal(
    vault: &ArxiphVault,
    grant_id: Uuid,
    guardian_pk: &RecipientPublicKey,
    recovery_secret: &EmergencyRecoverySecret,
    grantor_signing_key: &VaultSigningKey,
    now_ms: u64,
) -> Result<EmergencyGrantRecord, StoreError> {
    vault.ensure_unlocked()?;
    let security_level = vault.security_level()?;

    let mut grant = load_grant(vault, grant_id)?;
    if grant.status != EmergencyGrantStatus::Invited {
        return Err(StoreError::Validation(format!(
            "cannot confirm emergency grant {} in status '{}'",
            grant.grant_id,
            grant.status.as_str()
        )));
    }

    let envelope = seal_emergency_envelope(SealEnvelopeParams {
        security_level,
        grant_id: grant.grant_id,
        vault_id: grant.vault_id,
        guardian_id: &grant.guardian_id,
        access_level: grant.access_level,
        wait_period_secs: grant.wait_period_secs,
        issued_at_ms: now_ms,
        guardian_pk,
        recovery_secret,
        grantor_signing_key,
    })?;

    let mut encoded = Zeroizing::new(
        serde_json::to_vec(&envelope)
            .map_err(|err| StoreError::Schema(format!("encode PqEmergencyEnvelope: {err}")))?,
    );
    let grant_id_str = grant.grant_id.to_string();
    let confirmed_i64 = u64_to_i64(now_ms, "emergency_access_grants.confirmed_at_ms")?;
    let pb = vault.privatebase();

    let raw_bytes = std::mem::take(&mut *encoded);
    pb.set_secret(
        EMERGENCY_ACCESS_TABLE,
        (grant_id_str.as_str(),),
        EMERGENCY_SEALED_ENVELOPE_COLUMN,
        SecretValue::blob(raw_bytes),
    )
    .map_err(StoreError::from_privatebase)?;

    pb.execute(
        "UPDATE emergency_access_grants \
         SET status = ?1, confirmed_at_ms = ?2, has_sealed_envelope = 1 \
         WHERE grant_id = ?3",
        params![
            EmergencyGrantStatus::Confirmed.as_str(),
            confirmed_i64,
            grant_id_str.as_str(),
        ],
    )
    .map_err(StoreError::from_privatebase)?;

    grant.status = EmergencyGrantStatus::Confirmed;
    grant.confirmed_at_ms = Some(now_ms);
    grant.has_sealed_envelope = true;
    Ok(grant)
}

/// Pin a guardian's verified level-bound verifying key onto a grant so subsequent
/// [`submit_recovery_request`] calls require that exact signing key.
pub(crate) fn pin_guardian_verifying_key(
    vault: &ArxiphVault,
    grant_id: Uuid,
    guardian_vk: &VaultVerifyingKey,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let security_level = vault.security_level()?;
    guardian_vk.validate()?;
    if !guardian_vk.security_level()?.meets(security_level) {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            guardian_vk.alg_id,
        )));
    }
    let _ = load_grant(vault, grant_id)?;

    let vk_json = serde_json::to_string(guardian_vk)
        .map_err(|err| StoreError::Schema(format!("encode guardian_verifying_key: {err}")))?;
    let grant_id_str = grant_id.to_string();
    vault
        .privatebase()
        .execute(
            "UPDATE emergency_access_grants SET guardian_verifying_key_json = ?1 WHERE grant_id = ?2",
            params![vk_json.as_str(), grant_id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;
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

/// Record a signed guardian recovery request (`Confirmed -> RecoveryRequested`), verifying
/// the ML-DSA-65 + Ed25519 transition signature and starting `wait_period_secs`.
pub(crate) fn submit_recovery_request(
    vault: &ArxiphVault,
    transition: &SignedEmergencyTransition,
) -> Result<EmergencyGrantRecord, StoreError> {
    vault.ensure_unlocked()?;

    if transition.action != "request" {
        return Err(StoreError::Validation(format!(
            "submit_recovery_request requires action 'request', got '{}'",
            transition.action
        )));
    }
    let security_level = vault.security_level()?;
    verify_emergency_transition(transition, security_level)?;

    let mut grant = load_grant(vault, transition.grant_id)?;
    if grant.status != EmergencyGrantStatus::Confirmed {
        return Err(StoreError::Validation(format!(
            "cannot submit recovery request for grant {} in status '{}'",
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
    if transition.actor_id != grant.guardian_id {
        return Err(StoreError::Validation(
            "recovery request actor_id does not match grant guardian_id".to_owned(),
        ));
    }

    // If a guardian signing key was pinned out-of-band, enforce exact key match.
    let grant_id_str = grant.grant_id.to_string();
    if let Some(pinned_vk) = load_pinned_guardian_vk(vault, &grant_id_str)?
        && pinned_vk != transition.signer_verifying_key
    {
        return Err(StoreError::Validation(
            "recovery request signer_verifying_key does not match pinned guardian key".to_owned(),
        ));
    }

    let min_allowed_ts = grant.confirmed_at_ms.unwrap_or(grant.created_at_ms);
    if transition.occurred_at_ms < min_allowed_ts {
        return Err(StoreError::Validation(
            "recovery request timestamp precedes grant confirmation".to_owned(),
        ));
    }

    let wait_ms = grant
        .wait_period_secs
        .checked_mul(1_000)
        .ok_or_else(|| StoreError::Validation("wait_period_secs overflow".to_owned()))?;
    let request_expires_at_ms = transition
        .occurred_at_ms
        .checked_add(wait_ms)
        .ok_or_else(|| StoreError::Validation("request_expires_at_ms overflow".to_owned()))?;

    let requested_i64 = u64_to_i64(
        transition.occurred_at_ms,
        "emergency_access_grants.requested_at_ms",
    )?;
    let expires_i64 = u64_to_i64(
        request_expires_at_ms,
        "emergency_access_grants.request_expires_at_ms",
    )?;

    let vk_json = serde_json::to_string(&transition.signer_verifying_key)
        .map_err(|err| StoreError::Schema(format!("encode signer_verifying_key: {err}")))?;
    let transition_json = serde_json::to_string(transition)
        .map_err(|err| StoreError::Schema(format!("encode SignedEmergencyTransition: {err}")))?;

    vault
        .privatebase()
        .execute(
            "UPDATE emergency_access_grants \
             SET status = ?1, requested_at_ms = ?2, request_expires_at_ms = ?3, \
                 guardian_verifying_key_json = ?4, last_transition_json = ?5 \
             WHERE grant_id = ?6",
            params![
                EmergencyGrantStatus::RecoveryRequested.as_str(),
                requested_i64,
                expires_i64,
                vk_json.as_str(),
                transition_json.as_str(),
                grant_id_str.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;

    record_emergency_activity(
        vault,
        ActivityAction::EmergencyAccessRequested,
        transition.occurred_at_ms,
        serde_json::json!({
            "grant_id": grant_id_str,
            "guardian_id": grant.guardian_id,
            "access_level": grant.access_level.as_str(),
            "request_expires_at_ms": request_expires_at_ms,
        }),
    );

    grant.status = EmergencyGrantStatus::RecoveryRequested;
    grant.requested_at_ms = Some(transition.occurred_at_ms);
    grant.request_expires_at_ms = Some(request_expires_at_ms);
    Ok(grant)
}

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
/// ONLY when `now_ms >= request_expires_at_ms` (never approves `Rejected` or `Revoked` grants).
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
        if grant.status != EmergencyGrantStatus::RecoveryRequested || !grant.has_sealed_envelope {
            continue;
        }
        let Some(expires_at_ms) = grant.request_expires_at_ms else {
            continue;
        };
        if now_ms < expires_at_ms {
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
/// or `status == RecoveryRequested` with `now_ms >= request_expires_at_ms`.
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
            let elapsed = grant
                .request_expires_at_ms
                .is_some_and(|exp| exp > 0 && now_ms >= exp);
            if !elapsed {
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

fn load_pinned_guardian_vk(
    vault: &ArxiphVault,
    grant_id_str: &str,
) -> Result<Option<VaultVerifyingKey>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT guardian_verifying_key_json FROM emergency_access_grants WHERE grant_id = ?1 LIMIT 1",
            (grant_id_str,),
        )
        .map_err(StoreError::from_privatebase)?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let Some(raw) = row.as_str(0).map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let vk: VaultVerifyingKey = serde_json::from_str(raw).map_err(|err| {
        StoreError::Schema(format!(
            "invalid emergency_access_grants.guardian_verifying_key_json: {err}"
        ))
    })?;
    Ok(Some(vk))
}

fn decode_grant_row(row: &QueryRow) -> Result<EmergencyGrantRecord, StoreError> {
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

fn record_emergency_activity(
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
