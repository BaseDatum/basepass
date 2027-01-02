// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum ML-DSA-65 + Ed25519 signed audit manifests for Travel Mode (`T39`).

use arxiph_core::ids::VaultId;
use arxiph_crypto::CryptoError;
use arxiph_crypto::signature::{
    HybridSigningKey, SignatureAlgorithm, TaggedSignature, TaggedVerifyingKey, sign_tagged,
    validate_hybrid_verifying_key, verify_tagged,
};
use serde::{Deserialize, Serialize};

use crate::StoreError;

/// Domain context for post-quantum ML-DSA-65 + Ed25519 Travel Mode audit manifests.
pub const TRAVEL_AUDIT_SIG_CONTEXT: &str = "Arxiph 2026 travel-mode-audit v1";

const _: () =
    assert!(TRAVEL_AUDIT_SIG_CONTEXT.len() <= arxiph_crypto::signature::MAX_TAGGED_CONTEXT_LEN);

/// Post-quantum ML-DSA-65 + Ed25519 signed audit manifest attesting a Travel Mode purge or
/// restore transition (strictly metadata-only, zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTravelAuditManifest {
    pub action: String,
    pub occurred_at_ms: u64,
    pub kept_vault_ids: Vec<VaultId>,
    pub purged_vault_ids: Vec<VaultId>,
    pub files_removed: usize,
    pub signer_verifying_key: TaggedVerifyingKey,
    pub signature: TaggedSignature,
}

/// Sign a strictly metadata-only Travel Mode purge or restore manifest using
/// ML-DSA-65 + Ed25519 composite keys (`SignatureAlgorithm::MlDsa65Ed25519 = 0x01`).
pub fn sign_travel_audit_manifest(
    action: &str,
    occurred_at_ms: u64,
    kept_vault_ids: &[VaultId],
    purged_vault_ids: &[VaultId],
    files_removed: usize,
    signing_key: &HybridSigningKey,
) -> Result<SignedTravelAuditManifest, StoreError> {
    validate_travel_audit_action(action)?;
    let signer_verifying_key =
        TaggedVerifyingKey::from_hybrid(signing_key.verifying_key().clone())?;
    let transcript = build_travel_audit_transcript(
        action,
        occurred_at_ms,
        kept_vault_ids,
        purged_vault_ids,
        files_removed,
        &signer_verifying_key,
    )?;
    let signature = sign_tagged(
        signing_key,
        TRAVEL_AUDIT_SIG_CONTEXT.as_bytes(),
        &transcript,
    )?;

    Ok(SignedTravelAuditManifest {
        action: action.to_owned(),
        occurred_at_ms,
        kept_vault_ids: kept_vault_ids.to_vec(),
        purged_vault_ids: purged_vault_ids.to_vec(),
        files_removed,
        signer_verifying_key,
        signature,
    })
}

/// Verify an ML-DSA-65 + Ed25519 [`SignedTravelAuditManifest`] against `expected_vk`.
pub fn verify_travel_audit_manifest(
    manifest: &SignedTravelAuditManifest,
    expected_vk: &TaggedVerifyingKey,
) -> Result<(), StoreError> {
    validate_travel_audit_action(&manifest.action)?;
    if expected_vk.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            expected_vk.alg_id,
        )));
    }
    validate_hybrid_verifying_key(&expected_vk.key)
        .map_err(|_| StoreError::Crypto(CryptoError::InvalidEncoding))?;
    if manifest.signer_verifying_key != *expected_vk {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }
    let transcript = build_travel_audit_transcript(
        &manifest.action,
        manifest.occurred_at_ms,
        &manifest.kept_vault_ids,
        &manifest.purged_vault_ids,
        manifest.files_removed,
        &manifest.signer_verifying_key,
    )?;
    verify_tagged(
        expected_vk,
        TRAVEL_AUDIT_SIG_CONTEXT.as_bytes(),
        &transcript,
        &manifest.signature,
    )?;
    Ok(())
}

fn validate_travel_audit_action(action: &str) -> Result<(), StoreError> {
    match action {
        "enable" | "disable" => Ok(()),
        other => Err(StoreError::Validation(format!(
            "unsupported travel audit action '{other}' (expected 'enable' or 'disable')"
        ))),
    }
}

fn build_travel_audit_transcript(
    action: &str,
    occurred_at_ms: u64,
    kept_vault_ids: &[VaultId],
    purged_vault_ids: &[VaultId],
    files_removed: usize,
    signer_vk: &TaggedVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    let vk_bytes = signer_vk.to_concat_bytes()?;
    let action_bytes = action.as_bytes();
    let action_len = u32::try_from(action_bytes.len())
        .map_err(|_| StoreError::Validation("travel audit action exceeds u32 length".to_owned()))?;
    let kept_len = u32::try_from(kept_vault_ids.len())
        .map_err(|_| StoreError::Validation("kept_vault_ids exceeds u32 length".to_owned()))?;
    let purged_len = u32::try_from(purged_vault_ids.len())
        .map_err(|_| StoreError::Validation("purged_vault_ids exceeds u32 length".to_owned()))?;
    let files_u64 = u64::try_from(files_removed)
        .map_err(|_| StoreError::Validation("files_removed exceeds u64".to_owned()))?;
    let vk_len = u32::try_from(vk_bytes.len())
        .map_err(|_| StoreError::Validation("signer_vk exceeds u32 length".to_owned()))?;

    let mut out = Vec::with_capacity(
        16 + 4
            + action_bytes.len()
            + 8
            + 4
            + kept_vault_ids.len() * 16
            + 4
            + purged_vault_ids.len() * 16
            + 8
            + 4
            + vk_bytes.len(),
    );
    out.extend_from_slice(b"travel-audit-v1!");
    out.extend_from_slice(&action_len.to_be_bytes());
    out.extend_from_slice(action_bytes);
    out.extend_from_slice(&occurred_at_ms.to_be_bytes());
    out.extend_from_slice(&kept_len.to_be_bytes());
    for vid in kept_vault_ids {
        out.extend_from_slice(vid.as_uuid().as_bytes());
    }
    out.extend_from_slice(&purged_len.to_be_bytes());
    for vid in purged_vault_ids {
        out.extend_from_slice(vid.as_uuid().as_bytes());
    }
    out.extend_from_slice(&files_u64.to_be_bytes());
    out.extend_from_slice(&vk_len.to_be_bytes());
    out.extend_from_slice(&vk_bytes);
    Ok(out)
}
