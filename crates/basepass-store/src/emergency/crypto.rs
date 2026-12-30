// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum cryptography for Emergency Access (`T40`):
//! - **HPKE X-Wing (`X25519 + ML-KEM-768`)** recipient wrapping (`alg_id = 0x01`) via
//!   `basepass_crypto::recipient` with full domain-separated AAD.
//! - **RFC 10073 `ML-DSA-65 + Ed25519` composite signatures** (`alg_id = 0x01`) via
//!   `basepass_crypto::signature` over [`EMERGENCY_SIG_CONTEXT`] for both guardian envelope
//!   manifests and signed lifecycle transitions.
//!
//! Zero custom cryptography; all intermediate secret buffers are zeroized on drop.

use std::fmt;

use basepass_core::ids::VaultId;
use basepass_crypto::recipient::{
    RecipientPublicKey, RecipientSecretKey, RecipientWrapAlgorithm, RecipientWrappedKey,
    unwrap_from_recipient, wrap_for_recipient,
};
use basepass_crypto::secret::{
    ExposeSecret as _, REDACTED, SecretString, redacted_opt, secret_string,
};
use basepass_crypto::signature::{
    HybridSigningKey, SignatureAlgorithm, TaggedSignature, TaggedVerifyingKey, sign_tagged,
    validate_hybrid_verifying_key, verify_tagged,
};
use basepass_crypto::{CryptoError, SYMMETRIC_KEY_LEN, VaultItemKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::StoreError;

/// Algorithm ID byte for X-Wing guardian key wrapping (`RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305`).
pub const EMERGENCY_WRAP_ALG_XWING_V1: u8 = 0x01;

/// Domain context for ML-DSA-65 + Ed25519 composite signatures on Emergency Access manifests & transitions.
pub const EMERGENCY_SIG_CONTEXT: &str = "BasePass 2026 emergency-access v1";

const SEALED_RECOVERY_PAYLOAD_VERSION_V1: u8 = 1;

const _: () = assert!(
    EMERGENCY_WRAP_ALG_XWING_V1 == RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8()
);
const _: () =
    assert!(EMERGENCY_SIG_CONTEXT.len() <= basepass_crypto::signature::MAX_TAGGED_CONTEXT_LEN);

/// Access level granted to an emergency guardian upon approval or wait-period expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyAccessLevel {
    /// Guardian may inspect/export vault contents read-only.
    ViewOnly,
    /// Guardian receives full vault recovery takeover material (`VaultItemKey` + recovery secret).
    Takeover,
}

impl EmergencyAccessLevel {
    /// Return canonical `snake_case` SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ViewOnly => "view_only",
            Self::Takeover => "takeover",
        }
    }

    /// Parse canonical `snake_case` SQL representation.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "view_only" => Some(Self::ViewOnly),
            "takeover" => Some(Self::Takeover),
            _ => None,
        }
    }

    /// Stable 1-byte wire code bound into HPKE AAD and signature transcripts.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::ViewOnly => 0x01,
            Self::Takeover => 0x02,
        }
    }
}

/// Strict monotone lifecycle state for an Emergency Access guardian grant.
///
/// Configured with Private Base `ColumnMergeRule::Ranked` in `ensure_schema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyGrantStatus {
    Invited,
    Confirmed,
    RecoveryRequested,
    Approved,
    Completed,
    Rejected,
    Revoked,
}

impl EmergencyGrantStatus {
    /// Return canonical `snake_case` SQL representation matching the CRDT `RankTable`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invited => "invited",
            Self::Confirmed => "confirmed",
            Self::RecoveryRequested => "recovery_requested",
            Self::Approved => "approved",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }

    /// Parse canonical `snake_case` SQL representation.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "invited" => Some(Self::Invited),
            "confirmed" => Some(Self::Confirmed),
            "recovery_requested" => Some(Self::RecoveryRequested),
            "approved" => Some(Self::Approved),
            "completed" => Some(Self::Completed),
            "rejected" => Some(Self::Rejected),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// Secret payload sealed inside a guardian's X-Wing envelope (redacted in `Debug`, zeroized on drop).
#[derive(Clone)]
pub struct EmergencyRecoverySecret {
    pub vault_id: VaultId,
    pub access_level: EmergencyAccessLevel,
    pub vault_item_key: VaultItemKey,
    /// Optional 24-word Recovery Kit or takeover secret (populated only for `Takeover`).
    pub recovery_kit_words: Option<SecretString>,
    /// Optional encrypted vault backup hint / share invite URI.
    pub vault_share_hint: Option<SecretString>,
}

// Every secret field (`VaultItemKey`, `Option<SecretString>`) is `ZeroizeOnDrop`.
impl ZeroizeOnDrop for EmergencyRecoverySecret {}

impl fmt::Debug for EmergencyRecoverySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmergencyRecoverySecret")
            .field("vault_id", &self.vault_id)
            .field("access_level", &self.access_level)
            .field("vault_item_key", &REDACTED)
            .field(
                "recovery_kit_words",
                &redacted_opt(&self.recovery_kit_words),
            )
            .field("vault_share_hint", &redacted_opt(&self.vault_share_hint))
            .finish()
    }
}

/// Post-quantum sealed & composite-signed Emergency Access bundle delivered to a confirmed guardian.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEmergencyEnvelope {
    pub alg_id: u8,
    pub grant_id: Uuid,
    pub vault_id: VaultId,
    pub guardian_id: String,
    pub access_level: EmergencyAccessLevel,
    pub wait_period_secs: u64,
    pub issued_at_ms: u64,
    pub wrapped_payload: RecipientWrappedKey,
    pub grantor_verifying_key: TaggedVerifyingKey,
    pub manifest_signature: TaggedSignature,
}

/// Signed request/decision receipt verified via ML-DSA-65 + Ed25519 composite keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEmergencyTransition {
    pub grant_id: Uuid,
    pub action: String,
    pub actor_id: String,
    pub occurred_at_ms: u64,
    pub signer_verifying_key: TaggedVerifyingKey,
    pub signature: TaggedSignature,
}

/// Internal versioned plaintext serialized strictly inside the X-Wing HPKE ciphertext.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SealedRecoveryPayloadV1 {
    #[zeroize(skip)]
    v: u8,
    #[zeroize(skip)]
    vault_id: VaultId,
    #[zeroize(skip)]
    access_level: EmergencyAccessLevel,
    vault_item_key: [u8; SYMMETRIC_KEY_LEN],
    recovery_kit_words: Option<String>,
    vault_share_hint: Option<String>,
}

/// Internal parameter bundle for [`seal_emergency_envelope`].
pub(crate) struct SealEnvelopeParams<'a> {
    pub grant_id: Uuid,
    pub vault_id: VaultId,
    pub guardian_id: &'a str,
    pub access_level: EmergencyAccessLevel,
    pub wait_period_secs: u64,
    pub issued_at_ms: u64,
    pub guardian_pk: &'a RecipientPublicKey,
    pub recovery_secret: &'a EmergencyRecoverySecret,
    pub grantor_signing_key: &'a HybridSigningKey,
}

/// Seal an [`EmergencyRecoverySecret`] to a guardian's X-Wing public key and sign the manifest
/// with the grantor's ML-DSA-65 + Ed25519 composite signing key.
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

    // Validate guardian X-Wing public key before serializing secret material.
    let _ = params.guardian_pk.to_sealed_envelope()?;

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
        EMERGENCY_WRAP_ALG_XWING_V1,
        params.grant_id,
        params.vault_id,
        guardian_id,
        params.access_level,
        params.wait_period_secs,
        params.issued_at_ms,
    )?;

    let wrapped_payload = wrap_for_recipient(params.guardian_pk, plaintext.as_slice(), &aad)?;
    drop(plaintext);

    if wrapped_payload.alg_id != EMERGENCY_WRAP_ALG_XWING_V1 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            wrapped_payload.alg_id,
        )));
    }

    let grantor_verifying_key =
        TaggedVerifyingKey::from_hybrid(params.grantor_signing_key.verifying_key().clone())?;
    let transcript = build_emergency_manifest_transcript(
        EMERGENCY_WRAP_ALG_XWING_V1,
        params.grant_id,
        params.vault_id,
        guardian_id,
        params.access_level,
        params.wait_period_secs,
        params.issued_at_ms,
        &wrapped_payload,
        &grantor_verifying_key,
    )?;
    let manifest_signature = sign_tagged(
        params.grantor_signing_key,
        EMERGENCY_SIG_CONTEXT.as_bytes(),
        &transcript,
    )?;

    Ok(PqEmergencyEnvelope {
        alg_id: EMERGENCY_WRAP_ALG_XWING_V1,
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
/// 1. Validates `alg_id == EMERGENCY_WRAP_ALG_XWING_V1` (rejecting downgrades/unknown schemes).
/// 2. Verifies the ML-DSA-65 + Ed25519 composite manifest signature against `expected_grantor_vk`.
/// 3. Decapsulates and opens the X-Wing envelope with `guardian_sk` under domain-separated AAD.
/// 4. Validates inner payload invariants and zeroizes all intermediate buffers on drop.
pub fn open_emergency_envelope(
    envelope: &PqEmergencyEnvelope,
    guardian_sk: &RecipientSecretKey,
    expected_grantor_vk: &TaggedVerifyingKey,
) -> Result<EmergencyRecoverySecret, StoreError> {
    if envelope.alg_id != EMERGENCY_WRAP_ALG_XWING_V1 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }
    if envelope.wrapped_payload.alg_id != EMERGENCY_WRAP_ALG_XWING_V1 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.wrapped_payload.alg_id,
        )));
    }
    if expected_grantor_vk.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            expected_grantor_vk.alg_id,
        )));
    }
    validate_hybrid_verifying_key(&expected_grantor_vk.key)
        .map_err(|_| StoreError::Crypto(CryptoError::InvalidEncoding))?;

    // Fail closed if the envelope's embedded verifying key does not match the pinned grantor key.
    if envelope.grantor_verifying_key != *expected_grantor_vk {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }

    // Verify strict AND-gate ML-DSA-65 + Ed25519 signature BEFORE performing HPKE decapsulation.
    let transcript = build_emergency_manifest_transcript(
        envelope.alg_id,
        envelope.grant_id,
        envelope.vault_id,
        &envelope.guardian_id,
        envelope.access_level,
        envelope.wait_period_secs,
        envelope.issued_at_ms,
        &envelope.wrapped_payload,
        &envelope.grantor_verifying_key,
    )?;
    verify_tagged(
        expected_grantor_vk,
        EMERGENCY_SIG_CONTEXT.as_bytes(),
        &transcript,
        &envelope.manifest_signature,
    )?;

    let aad = build_emergency_envelope_aad(
        envelope.alg_id,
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

/// Helper for guardians/owners to create an ML-DSA-65 + Ed25519 [`SignedEmergencyTransition`].
pub fn sign_emergency_transition(
    grant_id: Uuid,
    action: &str,
    actor_id: &str,
    occurred_at_ms: u64,
    signing_key: &HybridSigningKey,
) -> Result<SignedEmergencyTransition, StoreError> {
    validate_transition_action(action)?;
    let trimmed_actor = actor_id.trim();
    if trimmed_actor.is_empty() {
        return Err(StoreError::Validation(
            "emergency transition actor_id must not be empty".to_owned(),
        ));
    }

    let signer_verifying_key =
        TaggedVerifyingKey::from_hybrid(signing_key.verifying_key().clone())?;
    let transcript = build_emergency_transition_transcript(
        grant_id,
        action,
        trimmed_actor,
        occurred_at_ms,
        &signer_verifying_key,
    )?;
    let signature = sign_tagged(signing_key, EMERGENCY_SIG_CONTEXT.as_bytes(), &transcript)?;

    Ok(SignedEmergencyTransition {
        grant_id,
        action: action.to_owned(),
        actor_id: trimmed_actor.to_owned(),
        occurred_at_ms,
        signer_verifying_key,
        signature,
    })
}

/// Verify an ML-DSA-65 + Ed25519 [`SignedEmergencyTransition`] (strict AND-gate).
pub fn verify_emergency_transition(
    transition: &SignedEmergencyTransition,
) -> Result<(), StoreError> {
    validate_transition_action(&transition.action)?;
    let trimmed_actor = transition.actor_id.trim();
    if trimmed_actor.is_empty() || trimmed_actor != transition.actor_id {
        return Err(StoreError::Validation(
            "emergency transition actor_id must be non-empty and trimmed".to_owned(),
        ));
    }
    if transition.signer_verifying_key.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            transition.signer_verifying_key.alg_id,
        )));
    }
    validate_hybrid_verifying_key(&transition.signer_verifying_key.key)
        .map_err(|_| StoreError::Crypto(CryptoError::InvalidEncoding))?;

    let transcript = build_emergency_transition_transcript(
        transition.grant_id,
        &transition.action,
        trimmed_actor,
        transition.occurred_at_ms,
        &transition.signer_verifying_key,
    )?;
    verify_tagged(
        &transition.signer_verifying_key,
        EMERGENCY_SIG_CONTEXT.as_bytes(),
        &transcript,
        &transition.signature,
    )?;
    Ok(())
}

fn validate_transition_action(action: &str) -> Result<(), StoreError> {
    match action {
        "request" | "approve" | "reject" | "revoke" => Ok(()),
        other => Err(StoreError::Validation(format!(
            "unsupported emergency transition action '{other}'"
        ))),
    }
}

fn build_emergency_envelope_aad(
    alg_id: u8,
    grant_id: Uuid,
    vault_id: VaultId,
    guardian_id: &str,
    access_level: EmergencyAccessLevel,
    wait_period_secs: u64,
    issued_at_ms: u64,
) -> Result<Vec<u8>, StoreError> {
    const PREFIX: &[u8] = b":envelope-aad:";
    let guardian_bytes = guardian_id.as_bytes();
    let guardian_len = u32::try_from(guardian_bytes.len())
        .map_err(|_| StoreError::Validation("guardian_id exceeds u32 length".to_owned()))?;

    let mut aad = Vec::with_capacity(
        EMERGENCY_SIG_CONTEXT.len()
            + PREFIX.len()
            + 1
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
fn build_emergency_manifest_transcript(
    alg_id: u8,
    grant_id: Uuid,
    vault_id: VaultId,
    guardian_id: &str,
    access_level: EmergencyAccessLevel,
    wait_period_secs: u64,
    issued_at_ms: u64,
    wrapped_payload: &RecipientWrappedKey,
    grantor_verifying_key: &TaggedVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    const TAG: &[u8] = b"envelope-manifest-v1";
    let guardian_bytes = guardian_id.as_bytes();
    let guardian_len = u32::try_from(guardian_bytes.len())
        .map_err(|_| StoreError::Validation("guardian_id exceeds u32 length".to_owned()))?;
    let enc_len = u32::try_from(wrapped_payload.encapped_key.len())
        .map_err(|_| StoreError::Validation("encapped_key exceeds u32 length".to_owned()))?;
    let ct_len = u32::try_from(wrapped_payload.ciphertext.len())
        .map_err(|_| StoreError::Validation("wrapped ciphertext exceeds u32 length".to_owned()))?;
    let vk_bytes = grantor_verifying_key.to_concat_bytes()?;
    let vk_len = u32::try_from(vk_bytes.len()).map_err(|_| {
        StoreError::Validation("grantor_verifying_key exceeds u32 length".to_owned())
    })?;

    let mut out = Vec::with_capacity(
        TAG.len()
            + 1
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

fn build_emergency_transition_transcript(
    grant_id: Uuid,
    action: &str,
    actor_id: &str,
    occurred_at_ms: u64,
    signer_verifying_key: &TaggedVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    const TAG: &[u8] = b"transition-v1";
    let action_bytes = action.as_bytes();
    let actor_bytes = actor_id.as_bytes();
    let action_len = u32::try_from(action_bytes.len())
        .map_err(|_| StoreError::Validation("action exceeds u32 length".to_owned()))?;
    let actor_len = u32::try_from(actor_bytes.len())
        .map_err(|_| StoreError::Validation("actor_id exceeds u32 length".to_owned()))?;
    let vk_bytes = signer_verifying_key.to_concat_bytes()?;
    let vk_len = u32::try_from(vk_bytes.len()).map_err(|_| {
        StoreError::Validation("signer_verifying_key exceeds u32 length".to_owned())
    })?;

    let mut out = Vec::with_capacity(
        TAG.len() + 16 + 4 + action_bytes.len() + 4 + actor_bytes.len() + 8 + 4 + vk_bytes.len(),
    );
    out.extend_from_slice(TAG);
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
