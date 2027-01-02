// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Level-polymorphic post-quantum cryptography for Emergency Access (`T40`):
//! - **`CNSA 2.0`** vaults: pure FIPS 203 `ML-KEM-1024` HPKE (`alg_id = 0x02`) + pure FIPS 204
//!   `ML-DSA-87` signatures (`alg_id = 0x12`), refusing classical/hybrid `0x01` keys.
//! - **`Standard`** vaults: HPKE `X-Wing` (`X25519 + ML-KEM-768`, `alg_id = 0x01`) + RFC 10073
//!   composite `ML-DSA-65 + Ed25519` signatures (`alg_id = 0x01`).

mod transcript;
mod types;

use arxiph_crypto::recipient::{
    RecipientSecretKey, RecipientWrapAlgorithm, unwrap_from_recipient, wrap_for_recipient,
};
use arxiph_crypto::secret::{ExposeSecret as _, secret_string};
use arxiph_crypto::signature::{VaultSigningKey, VaultVerifyingKey, sign_vault, verify_vault};
use arxiph_crypto::{CryptoError, SecurityLevel, VaultItemKey};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::StoreError;
use transcript::{
    build_emergency_envelope_aad, build_emergency_manifest_transcript,
    build_emergency_transition_transcript, validate_transition_action,
};
use types::{SEALED_RECOVERY_PAYLOAD_VERSION_V1, SealedRecoveryPayloadV1};

pub(crate) use types::SealEnvelopeParams;
pub use types::{
    EMERGENCY_SIG_CONTEXT, EMERGENCY_WRAP_ALG_MLKEM1024_V2, EMERGENCY_WRAP_ALG_XWING_V1,
    EmergencyAccessLevel, EmergencyGrantStatus, EmergencyRecoverySecret, PqEmergencyEnvelope,
    SignedEmergencyTransition,
};

/// Seal an [`EmergencyRecoverySecret`] to a guardian's public key and sign the manifest using
/// the vault's [`SecurityLevel`] cryptographic suite.
pub(crate) fn seal_emergency_envelope(
    params: SealEnvelopeParams<'_>,
) -> Result<PqEmergencyEnvelope, StoreError> {
    let guardian_id = params.guardian_id.trim();
    if guardian_id.is_empty() {
        return Err(StoreError::Validation(
            "emergency grant guardian_id must not be empty".to_owned(),
        ));
    }
    if params.recovery_secret.vault_id != params.vault_id {
        return Err(StoreError::Validation(
            "recovery_secret.vault_id does not match grant vault_id".to_owned(),
        ));
    }
    if params.recovery_secret.access_level != params.access_level {
        return Err(StoreError::Validation(
            "recovery_secret.access_level does not match grant access_level".to_owned(),
        ));
    }
    if params.access_level == EmergencyAccessLevel::ViewOnly
        && params.recovery_secret.recovery_kit_words.is_some()
    {
        return Err(StoreError::Validation(
            "view_only emergency access grant must not include takeover recovery_kit_words"
                .to_owned(),
        ));
    }

    let expected_sig_alg = params.security_level.signature_algorithm();
    if params.grantor_signing_key.alg_id() != expected_sig_alg.as_u8() {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            params.grantor_signing_key.alg_id(),
        )));
    }

    // Validate guardian public key and enforce vault SecurityLevel (refuse 0x01 on CNSA 2.0).
    params.guardian_pk.validate()?;
    if !params
        .guardian_pk
        .security_level()?
        .meets(params.security_level)
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            params.guardian_pk.alg_id,
        )));
    }
    let wrap_alg_id = params.guardian_pk.alg_id;

    let payload = SealedRecoveryPayloadV1 {
        v: SEALED_RECOVERY_PAYLOAD_VERSION_V1,
        vault_id: params.vault_id,
        access_level: params.access_level,
        vault_item_key: *params.recovery_secret.vault_item_key.as_bytes(),
        recovery_kit_words: params
            .recovery_secret
            .recovery_kit_words
            .as_ref()
            .map(|s| s.expose_secret().to_owned()),
        vault_share_hint: params
            .recovery_secret
            .vault_share_hint
            .as_ref()
            .map(|s| s.expose_secret().to_owned()),
    };

    let plaintext =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|err| {
            StoreError::Schema(format!("encode emergency recovery payload: {err}"))
        })?);
    drop(payload);

    let aad = build_emergency_envelope_aad(
        wrap_alg_id,
        params.security_level,
        params.grant_id,
        params.vault_id,
        guardian_id,
        params.access_level,
        params.wait_period_secs,
        params.issued_at_ms,
    )?;

    let wrapped_payload = wrap_for_recipient(params.guardian_pk, plaintext.as_slice(), &aad)?;
    drop(plaintext);

    if wrapped_payload.alg_id != wrap_alg_id {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            wrapped_payload.alg_id,
        )));
    }

    let grantor_verifying_key = params.grantor_signing_key.verifying_key();
    let transcript = build_emergency_manifest_transcript(
        wrap_alg_id,
        expected_sig_alg.as_u8(),
        params.security_level,
        params.grant_id,
        params.vault_id,
        guardian_id,
        params.access_level,
        params.wait_period_secs,
        params.issued_at_ms,
        &wrapped_payload,
        &grantor_verifying_key,
    )?;
    let manifest_signature = sign_vault(
        params.grantor_signing_key,
        EMERGENCY_SIG_CONTEXT.as_bytes(),
        &transcript,
    )?;

    Ok(PqEmergencyEnvelope {
        alg_id: wrap_alg_id,
        signature_alg_id: expected_sig_alg.as_u8(),
        security_level: params.security_level,
        grant_id: params.grant_id,
        vault_id: params.vault_id,
        guardian_id: guardian_id.to_owned(),
        access_level: params.access_level,
        wait_period_secs: params.wait_period_secs,
        issued_at_ms: params.issued_at_ms,
        wrapped_payload,
        grantor_verifying_key,
        manifest_signature,
    })
}

/// Offline guardian-side verification and decryption of a [`PqEmergencyEnvelope`]:
/// 1. Enforces `envelope.security_level.meets(expected_min_level)` (rejecting downgrades).
/// 2. Validates wrapping & signature algorithm IDs and matches `expected_grantor_vk`.
/// 3. Verifies the level-bound manifest signature (`ML-DSA-87` or `ML-DSA-65 + Ed25519`) BEFORE
///    performing HPKE decapsulation.
/// 4. Unwraps the envelope with `guardian_sk` under domain-separated AAD and validates invariants.
pub fn open_emergency_envelope(
    envelope: &PqEmergencyEnvelope,
    guardian_sk: &RecipientSecretKey,
    expected_grantor_vk: &VaultVerifyingKey,
    expected_min_level: SecurityLevel,
) -> Result<EmergencyRecoverySecret, StoreError> {
    if !envelope.security_level.meets(expected_min_level) {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }

    let expected_sig_alg = envelope.security_level.signature_algorithm();
    if envelope.signature_alg_id != expected_sig_alg.as_u8()
        || envelope.grantor_verifying_key.alg_id != expected_sig_alg.as_u8()
        || envelope.manifest_signature.alg_id != expected_sig_alg.as_u8()
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.signature_alg_id,
        )));
    }

    expected_grantor_vk.validate()?;
    if expected_grantor_vk.alg_id != expected_sig_alg.as_u8() {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            expected_grantor_vk.alg_id,
        )));
    }

    // Fail closed if the envelope's embedded verifying key does not match the pinned grantor key.
    if envelope.grantor_verifying_key != *expected_grantor_vk {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }

    let wrap_alg = RecipientWrapAlgorithm::from_u8(envelope.alg_id)?;
    if !wrap_alg.security_level().meets(envelope.security_level)
        || envelope.wrapped_payload.alg_id != envelope.alg_id
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }

    // Verify manifest signature BEFORE performing HPKE decapsulation.
    let transcript = build_emergency_manifest_transcript(
        envelope.alg_id,
        envelope.signature_alg_id,
        envelope.security_level,
        envelope.grant_id,
        envelope.vault_id,
        &envelope.guardian_id,
        envelope.access_level,
        envelope.wait_period_secs,
        envelope.issued_at_ms,
        &envelope.wrapped_payload,
        &envelope.grantor_verifying_key,
    )?;
    verify_vault(
        expected_grantor_vk,
        EMERGENCY_SIG_CONTEXT.as_bytes(),
        &transcript,
        &envelope.manifest_signature,
    )?;

    let aad = build_emergency_envelope_aad(
        envelope.alg_id,
        envelope.security_level,
        envelope.grant_id,
        envelope.vault_id,
        &envelope.guardian_id,
        envelope.access_level,
        envelope.wait_period_secs,
        envelope.issued_at_ms,
    )?;
    let plaintext = unwrap_from_recipient(guardian_sk, &envelope.wrapped_payload, &aad)?;

    let mut payload: SealedRecoveryPayloadV1 = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| StoreError::Crypto(CryptoError::InvalidEncoding))?;
    drop(plaintext);

    if payload.v != SEALED_RECOVERY_PAYLOAD_VERSION_V1 {
        return Err(StoreError::Crypto(CryptoError::InvalidEncoding));
    }
    if payload.vault_id != envelope.vault_id || payload.access_level != envelope.access_level {
        return Err(StoreError::Crypto(CryptoError::InvalidEncoding));
    }
    if payload.access_level == EmergencyAccessLevel::ViewOnly
        && payload.recovery_kit_words.is_some()
    {
        return Err(StoreError::Crypto(CryptoError::InvalidEncoding));
    }

    let recovery_kit_words = payload.recovery_kit_words.take().map(secret_string);
    let vault_share_hint = payload.vault_share_hint.take().map(secret_string);
    let vault_item_key = VaultItemKey::from_bytes(payload.vault_item_key);
    let vault_id = payload.vault_id;
    let access_level = payload.access_level;
    drop(payload);

    Ok(EmergencyRecoverySecret {
        vault_id,
        access_level,
        vault_item_key,
        recovery_kit_words,
        vault_share_hint,
    })
}

/// Create a level-bound [`SignedEmergencyTransition`] (`ML-DSA-87` for `CNSA 2.0`,
/// `ML-DSA-65 + Ed25519` for `Standard`).
pub fn sign_emergency_transition(
    security_level: SecurityLevel,
    grant_id: Uuid,
    action: &str,
    actor_id: &str,
    occurred_at_ms: u64,
    signing_key: &VaultSigningKey,
) -> Result<SignedEmergencyTransition, StoreError> {
    validate_transition_action(action)?;
    let trimmed_actor = actor_id.trim();
    if trimmed_actor.is_empty() {
        return Err(StoreError::Validation(
            "emergency transition actor_id must not be empty".to_owned(),
        ));
    }

    let expected_sig_alg = security_level.signature_algorithm();
    if signing_key.alg_id() != expected_sig_alg.as_u8() {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            signing_key.alg_id(),
        )));
    }

    let signer_verifying_key = signing_key.verifying_key();
    let transcript = build_emergency_transition_transcript(
        security_level,
        grant_id,
        action,
        trimmed_actor,
        occurred_at_ms,
        &signer_verifying_key,
    )?;
    let signature = sign_vault(signing_key, EMERGENCY_SIG_CONTEXT.as_bytes(), &transcript)?;

    Ok(SignedEmergencyTransition {
        security_level,
        grant_id,
        action: action.to_owned(),
        actor_id: trimmed_actor.to_owned(),
        occurred_at_ms,
        signer_verifying_key,
        signature,
    })
}

/// Verify a [`SignedEmergencyTransition`] enforcing `expected_min_level` and strict signature
/// verification (`ML-DSA-87` on `CNSA 2.0`, strict AND-gate `ML-DSA-65 + Ed25519` on `Standard`).
pub fn verify_emergency_transition(
    transition: &SignedEmergencyTransition,
    expected_min_level: SecurityLevel,
) -> Result<(), StoreError> {
    validate_transition_action(&transition.action)?;
    let trimmed_actor = transition.actor_id.trim();
    if trimmed_actor.is_empty() || trimmed_actor != transition.actor_id {
        return Err(StoreError::Validation(
            "emergency transition actor_id must be non-empty and trimmed".to_owned(),
        ));
    }
    if !transition.security_level.meets(expected_min_level) {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            transition.signer_verifying_key.alg_id,
        )));
    }
    let expected_sig_alg = transition.security_level.signature_algorithm();
    if transition.signer_verifying_key.alg_id != expected_sig_alg.as_u8()
        || transition.signature.alg_id != expected_sig_alg.as_u8()
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            transition.signature.alg_id,
        )));
    }
    transition.signer_verifying_key.validate()?;

    let transcript = build_emergency_transition_transcript(
        transition.security_level,
        transition.grant_id,
        &transition.action,
        trimmed_actor,
        transition.occurred_at_ms,
        &transition.signer_verifying_key,
    )?;
    verify_vault(
        &transition.signer_verifying_key,
        EMERGENCY_SIG_CONTEXT.as_bytes(),
        &transcript,
        &transition.signature,
    )?;
    Ok(())
}
