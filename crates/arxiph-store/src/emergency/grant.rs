// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Emergency Access guardian grant invitation, confirmation with mandatory verifying-key pinning,
//! and recovery request submission (`T40`).

use arxiph_crypto::recipient::RecipientPublicKey;
use arxiph_crypto::signature::{VaultSigningKey, VaultVerifyingKey};
use privatebase::{SecretValue, params};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::activity::ActivityAction;
use crate::emergency::crypto::{
    EmergencyAccessLevel, EmergencyGrantStatus, EmergencyRecoverySecret, SealEnvelopeParams,
    SignedEmergencyTransition, seal_emergency_envelope, verify_emergency_transition,
};
use crate::emergency::schema::{EMERGENCY_ACCESS_TABLE, EMERGENCY_SEALED_ENVELOPE_COLUMN};
use crate::emergency::store::{
    EmergencyGrantRecord, load_grant, load_pinned_guardian_vk, record_emergency_activity,
    validate_guardian_verifying_key,
};
use crate::util::{new_uuid_v7, u64_to_i64};
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Minimum configurable waiting period before an unanswered request auto-approves (1 hour).
pub const MIN_EMERGENCY_WAIT_SECS: u64 = 3_600;

/// Default waiting period (7 days).
pub const DEFAULT_EMERGENCY_WAIT_SECS: u64 = 604_800;

/// Maximum configurable waiting period (30 days).
pub const MAX_EMERGENCY_WAIT_SECS: u64 = 2_592_000;

/// Maximum tolerated clock skew between the owner's local receipt time `now_ms` and the
/// guardian-signed `SignedEmergencyTransition::occurred_at_ms` (5 minutes).
///
/// Even within this skew window, the waiting period is ALWAYS measured from the owner's local
/// receipt time `now_ms`, never from the guardian-supplied timestamp.
pub const MAX_EMERGENCY_REQUEST_SKEW_MS: u64 = 5 * 60 * 1_000;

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

/// Confirm an invited guardian once their PQ public key and level-bound verifying key are
/// verified, pinning `guardian_vk`, sealing [`EmergencyRecoverySecret`] into
/// `sealed_envelope_secret`, and signing the manifest with `grantor_signing_key` under the vault's
/// active [`arxiph_crypto::SecurityLevel`] suite.
pub(crate) fn confirm_guardian_and_seal(
    vault: &ArxiphVault,
    grant_id: Uuid,
    guardian_pk: &RecipientPublicKey,
    guardian_vk: &VaultVerifyingKey,
    recovery_secret: &EmergencyRecoverySecret,
    grantor_signing_key: &VaultSigningKey,
    now_ms: u64,
) -> Result<EmergencyGrantRecord, StoreError> {
    vault.ensure_unlocked()?;
    let security_level = vault.security_level()?;
    validate_guardian_verifying_key(guardian_vk, security_level)?;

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
    let vk_json = serde_json::to_string(guardian_vk)
        .map_err(|err| StoreError::Schema(format!("encode guardian_verifying_key: {err}")))?;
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
         SET status = ?1, confirmed_at_ms = ?2, has_sealed_envelope = 1, \
             guardian_verifying_key_json = ?3 \
         WHERE grant_id = ?4",
        params![
            EmergencyGrantStatus::Confirmed.as_str(),
            confirmed_i64,
            vk_json.as_str(),
            grant_id_str.as_str(),
        ],
    )
    .map_err(StoreError::from_privatebase)?;

    grant.status = EmergencyGrantStatus::Confirmed;
    grant.confirmed_at_ms = Some(now_ms);
    grant.has_sealed_envelope = true;
    Ok(grant)
}

/// Pin or rotate a guardian's verified level-bound verifying key onto a grant so subsequent
/// [`submit_recovery_request`] calls require that exact signing key.
pub(crate) fn pin_guardian_verifying_key(
    vault: &ArxiphVault,
    grant_id: Uuid,
    guardian_vk: &VaultVerifyingKey,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    validate_guardian_verifying_key(guardian_vk, vault.security_level()?)?;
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

/// Record a signed guardian recovery request (`Confirmed -> RecoveryRequested`), verifying:
/// 1. The grant has a pinned guardian verifying key (fail closed; TOFU is refused).
/// 2. `transition` is validly signed by that exact pinned level-bound key.
/// 3. Both owner local receipt time `now_ms` and `transition.occurred_at_ms` are at or after
///    confirmation and within [`MAX_EMERGENCY_REQUEST_SKEW_MS`].
/// 4. The waiting period is measured strictly from owner local receipt time `now_ms`, never from
///    guardian-supplied `transition.occurred_at_ms`.
pub(crate) fn submit_recovery_request(
    vault: &ArxiphVault,
    transition: &SignedEmergencyTransition,
    now_ms: u64,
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
    if !(MIN_EMERGENCY_WAIT_SECS..=MAX_EMERGENCY_WAIT_SECS).contains(&grant.wait_period_secs) {
        return Err(StoreError::Validation(format!(
            "grant {} has out-of-bounds wait_period_secs ({})",
            grant.grant_id, grant.wait_period_secs
        )));
    }

    // Fail closed if no guardian signing key was pinned by the owner (no TOFU self-signing).
    let grant_id_str = grant.grant_id.to_string();
    let Some(pinned_vk) = load_pinned_guardian_vk(vault, &grant_id_str)? else {
        return Err(StoreError::Validation(
            "emergency grant has no pinned guardian verifying key".to_owned(),
        ));
    };
    validate_guardian_verifying_key(&pinned_vk, security_level)?;
    if pinned_vk != transition.signer_verifying_key {
        return Err(StoreError::Validation(
            "recovery request signer_verifying_key does not match pinned guardian key".to_owned(),
        ));
    }

    let min_allowed_ts = grant.confirmed_at_ms.unwrap_or(grant.created_at_ms);
    if now_ms < min_allowed_ts {
        return Err(StoreError::Validation(
            "recovery request receipt timestamp precedes grant confirmation".to_owned(),
        ));
    }
    if transition.occurred_at_ms < min_allowed_ts {
        return Err(StoreError::Validation(
            "recovery request timestamp precedes grant confirmation".to_owned(),
        ));
    }
    if transition.occurred_at_ms.abs_diff(now_ms) > MAX_EMERGENCY_REQUEST_SKEW_MS {
        return Err(StoreError::Validation(format!(
            "recovery request timestamp skew exceeds maximum allowed {} ms",
            MAX_EMERGENCY_REQUEST_SKEW_MS
        )));
    }

    // Measure the waiting period strictly from the owner's local receipt time `now_ms`.
    let wait_ms = grant
        .wait_period_secs
        .checked_mul(1_000)
        .ok_or_else(|| StoreError::Validation("wait_period_secs overflow".to_owned()))?;
    let request_expires_at_ms = now_ms
        .checked_add(wait_ms)
        .ok_or_else(|| StoreError::Validation("request_expires_at_ms overflow".to_owned()))?;

    let requested_i64 = u64_to_i64(now_ms, "emergency_access_grants.requested_at_ms")?;
    let expires_i64 = u64_to_i64(
        request_expires_at_ms,
        "emergency_access_grants.request_expires_at_ms",
    )?;
    let transition_json = serde_json::to_string(transition)
        .map_err(|err| StoreError::Schema(format!("encode SignedEmergencyTransition: {err}")))?;

    vault
        .privatebase()
        .execute(
            "UPDATE emergency_access_grants \
             SET status = ?1, requested_at_ms = ?2, request_expires_at_ms = ?3, \
                 last_transition_json = ?4 \
             WHERE grant_id = ?5",
            params![
                EmergencyGrantStatus::RecoveryRequested.as_str(),
                requested_i64,
                expires_i64,
                transition_json.as_str(),
                grant_id_str.as_str(),
            ],
        )
        .map_err(StoreError::from_privatebase)?;

    record_emergency_activity(
        vault,
        ActivityAction::EmergencyAccessRequested,
        now_ms,
        serde_json::json!({
            "grant_id": grant_id_str,
            "guardian_id": grant.guardian_id,
            "access_level": grant.access_level.as_str(),
            "request_expires_at_ms": request_expires_at_ms,
        }),
    );

    grant.status = EmergencyGrantStatus::RecoveryRequested;
    grant.requested_at_ms = Some(now_ms);
    grant.request_expires_at_ms = Some(request_expires_at_ms);
    Ok(grant)
}
