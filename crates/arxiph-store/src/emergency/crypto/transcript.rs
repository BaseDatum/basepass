// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical AAD and signature transcript builders for Emergency Access (`T40`).

use arxiph_core::ids::VaultId;
use arxiph_crypto::SecurityLevel;
use arxiph_crypto::recipient::RecipientWrappedKey;
use arxiph_crypto::signature::VaultVerifyingKey;
use uuid::Uuid;

use crate::StoreError;
use crate::emergency::crypto::{EMERGENCY_SIG_CONTEXT, EmergencyAccessLevel};

pub(crate) fn validate_transition_action(action: &str) -> Result<(), StoreError> {
    match action {
        "request" | "approve" | "reject" | "revoke" => Ok(()),
        other => Err(StoreError::Validation(format!(
            "unsupported emergency transition action '{other}'"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_emergency_envelope_aad(
    alg_id: u8,
    security_level: SecurityLevel,
    grant_id: Uuid,
    vault_id: VaultId,
    guardian_id: &str,
    access_level: EmergencyAccessLevel,
    wait_period_secs: u64,
    issued_at_ms: u64,
) -> Result<Vec<u8>, StoreError> {
    const PREFIX: &[u8] = b":envelope-aad-v2:";
    let guardian_bytes = guardian_id.as_bytes();
    let guardian_len = u32::try_from(guardian_bytes.len())
        .map_err(|_| StoreError::Validation("guardian_id exceeds u32 length".to_owned()))?;
    let level_bytes = security_level.as_str().as_bytes();

    let mut aad = Vec::with_capacity(
        EMERGENCY_SIG_CONTEXT.len()
            + PREFIX.len()
            + 1
            + 1
            + level_bytes.len()
            + 16
            + 16
            + 4
            + guardian_bytes.len()
            + 1
            + 8
            + 8,
    );
    aad.extend_from_slice(EMERGENCY_SIG_CONTEXT.as_bytes());
    aad.extend_from_slice(PREFIX);
    aad.push(alg_id);
    aad.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    aad.extend_from_slice(level_bytes);
    aad.extend_from_slice(grant_id.as_bytes());
    aad.extend_from_slice(vault_id.as_uuid().as_bytes());
    aad.extend_from_slice(&guardian_len.to_be_bytes());
    aad.extend_from_slice(guardian_bytes);
    aad.push(access_level.as_u8());
    aad.extend_from_slice(&wait_period_secs.to_be_bytes());
    aad.extend_from_slice(&issued_at_ms.to_be_bytes());
    Ok(aad)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_emergency_manifest_transcript(
    alg_id: u8,
    signature_alg_id: u8,
    security_level: SecurityLevel,
    grant_id: Uuid,
    vault_id: VaultId,
    guardian_id: &str,
    access_level: EmergencyAccessLevel,
    wait_period_secs: u64,
    issued_at_ms: u64,
    wrapped_payload: &RecipientWrappedKey,
    grantor_verifying_key: &VaultVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    const TAG: &[u8] = b"envelope-manifest-v2";
    let guardian_bytes = guardian_id.as_bytes();
    let guardian_len = u32::try_from(guardian_bytes.len())
        .map_err(|_| StoreError::Validation("guardian_id exceeds u32 length".to_owned()))?;
    let enc_len = u32::try_from(wrapped_payload.encapped_key.len())
        .map_err(|_| StoreError::Validation("encapped_key exceeds u32 length".to_owned()))?;
    let ct_len = u32::try_from(wrapped_payload.ciphertext.len())
        .map_err(|_| StoreError::Validation("wrapped ciphertext exceeds u32 length".to_owned()))?;
    let vk_bytes = grantor_verifying_key.to_bytes();
    let vk_len = u32::try_from(vk_bytes.len()).map_err(|_| {
        StoreError::Validation("grantor_verifying_key exceeds u32 length".to_owned())
    })?;
    let level_bytes = security_level.as_str().as_bytes();

    let mut out = Vec::with_capacity(
        TAG.len()
            + 2
            + 1
            + level_bytes.len()
            + 16
            + 16
            + 4
            + guardian_bytes.len()
            + 1
            + 8
            + 8
            + 1
            + 4
            + wrapped_payload.encapped_key.len()
            + 4
            + wrapped_payload.ciphertext.len()
            + 4
            + vk_bytes.len(),
    );
    out.extend_from_slice(TAG);
    out.push(alg_id);
    out.push(signature_alg_id);
    out.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(level_bytes);
    out.extend_from_slice(grant_id.as_bytes());
    out.extend_from_slice(vault_id.as_uuid().as_bytes());
    out.extend_from_slice(&guardian_len.to_be_bytes());
    out.extend_from_slice(guardian_bytes);
    out.push(access_level.as_u8());
    out.extend_from_slice(&wait_period_secs.to_be_bytes());
    out.extend_from_slice(&issued_at_ms.to_be_bytes());
    out.push(wrapped_payload.alg_id);
    out.extend_from_slice(&enc_len.to_be_bytes());
    out.extend_from_slice(&wrapped_payload.encapped_key);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&wrapped_payload.ciphertext);
    out.extend_from_slice(&vk_len.to_be_bytes());
    out.extend_from_slice(&vk_bytes);
    Ok(out)
}

pub(crate) fn build_emergency_transition_transcript(
    security_level: SecurityLevel,
    grant_id: Uuid,
    action: &str,
    actor_id: &str,
    occurred_at_ms: u64,
    signer_verifying_key: &VaultVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    const TAG: &[u8] = b"transition-v2";
    let action_bytes = action.as_bytes();
    let actor_bytes = actor_id.as_bytes();
    let action_len = u32::try_from(action_bytes.len())
        .map_err(|_| StoreError::Validation("action exceeds u32 length".to_owned()))?;
    let actor_len = u32::try_from(actor_bytes.len())
        .map_err(|_| StoreError::Validation("actor_id exceeds u32 length".to_owned()))?;
    let vk_bytes = signer_verifying_key.to_bytes();
    let vk_len = u32::try_from(vk_bytes.len()).map_err(|_| {
        StoreError::Validation("signer_verifying_key exceeds u32 length".to_owned())
    })?;
    let level_bytes = security_level.as_str().as_bytes();

    let mut out = Vec::with_capacity(
        TAG.len()
            + 1
            + level_bytes.len()
            + 16
            + 4
            + action_bytes.len()
            + 4
            + actor_bytes.len()
            + 8
            + 4
            + vk_bytes.len(),
    );
    out.extend_from_slice(TAG);
    out.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(level_bytes);
    out.extend_from_slice(grant_id.as_bytes());
    out.extend_from_slice(&action_len.to_be_bytes());
    out.extend_from_slice(action_bytes);
    out.extend_from_slice(&actor_len.to_be_bytes());
    out.extend_from_slice(actor_bytes);
    out.extend_from_slice(&occurred_at_ms.to_be_bytes());
    out.extend_from_slice(&vk_len.to_be_bytes());
    out.extend_from_slice(&vk_bytes);
    Ok(out)
}
