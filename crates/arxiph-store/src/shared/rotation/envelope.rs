// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Level-polymorphic post-quantum [`PqVaultKeyEnvelope`] sealing and verification for
//! post-eviction shared-vault key rotation.
//!
//! Dispatches strictly on the vault's active [`SecurityLevel`]:
//! - **`CNSA 2.0`** (`default`): HPKE `ML-KEM-1024 + AES-256-GCM` (`0x02`) + FIPS 204
//!   `ML-DSA-87` (`0x12`), refusing classical/hybrid `0x01` keys.
//! - **`Standard`**: HPKE `X-Wing` (`X25519 + ML-KEM-768`, `0x01`) + RFC 10073 composite
//!   `ML-DSA-65 + Ed25519` (`0x01`).

use arxiph_core::ids::VaultId;
use arxiph_crypto::recipient::{
    RecipientPublicKey, RecipientSecretKey, RecipientWrapAlgorithm, RecipientWrappedKey,
    unwrap_from_recipient, wrap_for_recipient,
};
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_crypto::signature::{
    VaultSignature, VaultSigningKey, VaultVerifyingKey, sign_vault, verify_vault,
};
use arxiph_crypto::{CryptoError, SecurityLevel, VaultItemKey};
use serde::{Deserialize, Serialize};

use crate::StoreError;
use crate::shared::rbac::validate_non_empty;
use crate::shared::{
    KEY_ROTATION_RECEIPT_DOMAIN, SHARED_VAULT_WRAP_ALG_MLKEM1024_V2, SHARED_VAULT_WRAP_ALG_XWING_V1,
};

const _: () = assert!(
    SHARED_VAULT_WRAP_ALG_XWING_V1 == RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8()
);
const _: () = assert!(
    SHARED_VAULT_WRAP_ALG_MLKEM1024_V2 == RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm.as_u8()
);
const _: () =
    assert!(KEY_ROTATION_RECEIPT_DOMAIN.len() <= arxiph_crypto::signature::MAX_TAGGED_CONTEXT_LEN);

/// Post-quantum wrapped `VaultItemKey` envelope + level-bound rotation attestation
/// created during member handoff or post-eviction key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqVaultKeyEnvelope {
    /// Recipient KEM wrapping algorithm id (`0x01` = X-Wing, `0x02` = ML-KEM-1024).
    pub alg_id: u8,
    /// Attestation signature algorithm id (`0x01` = ML-DSA-65+Ed25519, `0x12` = ML-DSA-87).
    pub signature_alg_id: u8,
    /// Vault [`SecurityLevel`] governing this rotation envelope.
    pub security_level: SecurityLevel,
    pub vault_id: VaultId,
    pub key_version: u32,
    pub recipient_member_id_hex: String,
    pub wrapped_key: RecipientWrappedKey,
    pub issuer_verifying_key: VaultVerifyingKey,
    pub attestation: VaultSignature,
}

fn build_vault_key_wrap_aad(
    alg_id: u8,
    security_level: SecurityLevel,
    vault_id: VaultId,
    key_version: u32,
    recipient_member_id_hex: &str,
) -> Result<Vec<u8>, StoreError> {
    let recipient_bytes = recipient_member_id_hex.as_bytes();
    let recipient_len = u32::try_from(recipient_bytes.len()).map_err(|_| {
        StoreError::Validation("recipient_member_id_hex exceeds u32 length".to_owned())
    })?;
    let level_bytes = security_level.as_str().as_bytes();
    let mut aad = Vec::with_capacity(
        KEY_ROTATION_RECEIPT_DOMAIN.len()
            + 1
            + 1
            + level_bytes.len()
            + 16
            + 4
            + 4
            + recipient_bytes.len(),
    );
    aad.extend_from_slice(KEY_ROTATION_RECEIPT_DOMAIN.as_bytes());
    aad.push(alg_id);
    aad.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    aad.extend_from_slice(level_bytes);
    aad.extend_from_slice(vault_id.as_uuid().as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(&recipient_len.to_be_bytes());
    aad.extend_from_slice(recipient_bytes);
    Ok(aad)
}

#[allow(clippy::too_many_arguments)]
fn build_attestation_message(
    alg_id: u8,
    signature_alg_id: u8,
    security_level: SecurityLevel,
    vault_id: VaultId,
    key_version: u32,
    recipient_member_id_hex: &str,
    wrapped_key: &RecipientWrappedKey,
    issuer_verifying_key: &VaultVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    let vk_bytes = issuer_verifying_key.to_bytes();
    let recipient_bytes = recipient_member_id_hex.as_bytes();
    let level_bytes = security_level.as_str().as_bytes();
    let recipient_len = u32::try_from(recipient_bytes.len()).map_err(|_| {
        StoreError::Validation("recipient_member_id_hex exceeds u32 length".to_owned())
    })?;
    let enc_len = u32::try_from(wrapped_key.encapped_key.len()).map_err(|_| {
        StoreError::Validation("wrapped encapped_key exceeds u32 length".to_owned())
    })?;
    let ct_len = u32::try_from(wrapped_key.ciphertext.len())
        .map_err(|_| StoreError::Validation("wrapped ciphertext exceeds u32 length".to_owned()))?;
    let vk_len = u32::try_from(vk_bytes.len()).map_err(|_| {
        StoreError::Validation("issuer verifying key exceeds u32 length".to_owned())
    })?;

    let mut msg = Vec::with_capacity(
        2 + 1
            + level_bytes.len()
            + 16
            + 4
            + 4
            + recipient_bytes.len()
            + 1
            + 4
            + wrapped_key.encapped_key.len()
            + 4
            + wrapped_key.ciphertext.len()
            + 4
            + vk_bytes.len(),
    );
    msg.push(alg_id);
    msg.push(signature_alg_id);
    msg.push(u8::try_from(level_bytes.len()).unwrap_or(u8::MAX));
    msg.extend_from_slice(level_bytes);
    msg.extend_from_slice(vault_id.as_uuid().as_bytes());
    msg.extend_from_slice(&key_version.to_be_bytes());
    msg.extend_from_slice(&recipient_len.to_be_bytes());
    msg.extend_from_slice(recipient_bytes);
    msg.push(wrapped_key.alg_id);
    msg.extend_from_slice(&enc_len.to_be_bytes());
    msg.extend_from_slice(&wrapped_key.encapped_key);
    msg.extend_from_slice(&ct_len.to_be_bytes());
    msg.extend_from_slice(&wrapped_key.ciphertext);
    msg.extend_from_slice(&vk_len.to_be_bytes());
    msg.extend_from_slice(&vk_bytes);
    Ok(msg)
}

/// Seal a [`VaultItemKey`] into an attested [`PqVaultKeyEnvelope`] for one remaining recipient
/// using the vault's [`SecurityLevel`] suite (`ML-KEM-1024 + ML-DSA-87` for `CNSA 2.0`,
/// `X-Wing + ML-DSA-65/Ed25519` for `Standard`).
pub fn seal_vault_key_envelope(
    security_level: SecurityLevel,
    vault_id: VaultId,
    key_version: u32,
    recipient_member_id_hex: &str,
    recipient_pk: &RecipientPublicKey,
    vault_item_key: &VaultItemKey,
    issuer_signing_key: &VaultSigningKey,
) -> Result<PqVaultKeyEnvelope, StoreError> {
    let recipient_id = validate_non_empty(recipient_member_id_hex, "recipient_member_id_hex")?;
    let expected_sig_alg = security_level.signature_algorithm();
    if issuer_signing_key.alg_id() != expected_sig_alg.as_u8() {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            issuer_signing_key.alg_id(),
        )));
    }

    recipient_pk.validate()?;
    if !recipient_pk.security_level()?.meets(security_level) {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            recipient_pk.alg_id,
        )));
    }

    let wrap_alg_id = recipient_pk.alg_id;
    let wrap_aad = build_vault_key_wrap_aad(
        wrap_alg_id,
        security_level,
        vault_id,
        key_version,
        recipient_id,
    )?;
    let wrapped_key = wrap_for_recipient(recipient_pk, vault_item_key.as_bytes(), &wrap_aad)?;
    if wrapped_key.alg_id != wrap_alg_id {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            wrapped_key.alg_id,
        )));
    }

    let issuer_verifying_key = issuer_signing_key.verifying_key();
    let transcript = build_attestation_message(
        wrap_alg_id,
        expected_sig_alg.as_u8(),
        security_level,
        vault_id,
        key_version,
        recipient_id,
        &wrapped_key,
        &issuer_verifying_key,
    )?;
    let attestation = sign_vault(
        issuer_signing_key,
        KEY_ROTATION_RECEIPT_DOMAIN.as_bytes(),
        &transcript,
    )?;

    Ok(PqVaultKeyEnvelope {
        alg_id: wrap_alg_id,
        signature_alg_id: expected_sig_alg.as_u8(),
        security_level,
        vault_id,
        key_version,
        recipient_member_id_hex: recipient_id.to_owned(),
        wrapped_key,
        issuer_verifying_key,
        attestation,
    })
}

/// Verify the pinned issuer's level-bound attestation and unwrap a [`PqVaultKeyEnvelope`]
/// for a remaining recipient.
///
/// Fails closed on security-level downgrade, issuer-key mismatch, algorithm mismatch, tampered
/// metadata/ciphertext, or wrong recipient secret key.
pub fn open_vault_key_envelope(
    envelope: &PqVaultKeyEnvelope,
    recipient_sk: &RecipientSecretKey,
    expected_min_level: SecurityLevel,
    expected_issuer_vk: &VaultVerifyingKey,
) -> Result<VaultItemKey, StoreError> {
    if !envelope.security_level.meets(expected_min_level) {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }

    let expected_sig_alg = envelope.security_level.signature_algorithm();
    if envelope.signature_alg_id != expected_sig_alg.as_u8()
        || envelope.issuer_verifying_key.alg_id != expected_sig_alg.as_u8()
        || envelope.attestation.alg_id != expected_sig_alg.as_u8()
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.signature_alg_id,
        )));
    }

    expected_issuer_vk.validate()?;
    if expected_issuer_vk.alg_id != expected_sig_alg.as_u8() {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            expected_issuer_vk.alg_id,
        )));
    }
    // Pinned-issuer check (A5): constant-time compare of the embedded key against the caller's
    // pinned key, before any signature verification or HPKE decapsulation.
    if !envelope.issuer_verifying_key.ct_eq(expected_issuer_vk) {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }

    let wrap_alg = RecipientWrapAlgorithm::from_u8(envelope.alg_id)?;
    if !wrap_alg.security_level().meets(envelope.security_level)
        || envelope.wrapped_key.alg_id != envelope.alg_id
    {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }

    // Fail closed on signature verification before performing HPKE decapsulation.
    let transcript = build_attestation_message(
        envelope.alg_id,
        envelope.signature_alg_id,
        envelope.security_level,
        envelope.vault_id,
        envelope.key_version,
        &envelope.recipient_member_id_hex,
        &envelope.wrapped_key,
        &envelope.issuer_verifying_key,
    )?;
    verify_vault(
        expected_issuer_vk,
        KEY_ROTATION_RECEIPT_DOMAIN.as_bytes(),
        &transcript,
        &envelope.attestation,
    )?;

    let wrap_aad = build_vault_key_wrap_aad(
        envelope.alg_id,
        envelope.security_level,
        envelope.vault_id,
        envelope.key_version,
        &envelope.recipient_member_id_hex,
    )?;
    let plaintext = unwrap_from_recipient(recipient_sk, &envelope.wrapped_key, &wrap_aad)?;
    let vik = VaultItemKey::try_from_slice(plaintext.expose_secret())?;
    Ok(vik)
}

#[cfg(test)]
mod tests {
    use arxiph_crypto::{VaultKey, derive_vault_item_key};

    use super::*;

    #[test]
    fn cnsa2_vault_key_envelope_roundtrip_and_downgrade_refusal() {
        let vault_id = VaultId::new_v7(1_767_052_800_000, [0x77; 10]);
        let vik = derive_vault_item_key(&VaultKey::from_bytes([0x5a; 32]), vault_id.as_uuid());

        let cnsa_recipient_sk = RecipientSecretKey::from_seed_cnsa2(&[0x11; 32]);
        let std_recipient_sk = RecipientSecretKey::from_seed_deterministic(&[0x12; 32]);
        let other_sk = RecipientSecretKey::from_seed_cnsa2(&[0x22; 32]);
        let cnsa_issuer_sk =
            VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x33; 32])
                .expect("CNSA 2.0 ML-DSA-87 signing key");
        let std_issuer_sk =
            VaultSigningKey::from_seed_deterministic(SecurityLevel::Standard, [0x34; 32])
                .expect("Standard hybrid signing key");
        let wrong_issuer_sk =
            VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x35; 32])
                .expect("other CNSA 2.0 signer");

        // CNSA 2.0 refuses Standard (0x01) recipient key and Standard (0x01) signing key.
        let member_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(
            seal_vault_key_envelope(
                SecurityLevel::Cnsa2,
                vault_id,
                2,
                member_hex,
                &std_recipient_sk.public_key(),
                &vik,
                &cnsa_issuer_sk
            )
            .is_err()
        );
        assert!(
            seal_vault_key_envelope(
                SecurityLevel::Cnsa2,
                vault_id,
                2,
                member_hex,
                &cnsa_recipient_sk.public_key(),
                &vik,
                &std_issuer_sk
            )
            .is_err()
        );

        let envelope = seal_vault_key_envelope(
            SecurityLevel::Cnsa2,
            vault_id,
            2,
            member_hex,
            &cnsa_recipient_sk.public_key(),
            &vik,
            &cnsa_issuer_sk,
        )
        .expect("seal CNSA 2.0 envelope");
        assert_eq!(envelope.alg_id, SHARED_VAULT_WRAP_ALG_MLKEM1024_V2);
        assert_eq!(envelope.signature_alg_id, 0x12);
        assert_eq!(envelope.security_level, SecurityLevel::Cnsa2);

        let issuer_vk = cnsa_issuer_sk.verifying_key();
        let opened = open_vault_key_envelope(
            &envelope,
            &cnsa_recipient_sk,
            SecurityLevel::Cnsa2,
            &issuer_vk,
        )
        .expect("open CNSA 2.0 envelope");
        assert_eq!(opened, vik);

        // A self-signed envelope forged by an unpinned attacker key (valid attestation under its
        // own embedded key) MUST fail closed against the pinned issuer key (A5).
        let attacker_vik =
            derive_vault_item_key(&VaultKey::from_bytes([0xee; 32]), vault_id.as_uuid());
        let forged = seal_vault_key_envelope(
            SecurityLevel::Cnsa2,
            vault_id,
            2,
            member_hex,
            &cnsa_recipient_sk.public_key(),
            &attacker_vik,
            &wrong_issuer_sk,
        )
        .expect("seal forged envelope");
        assert!(
            open_vault_key_envelope(
                &forged,
                &cnsa_recipient_sk,
                SecurityLevel::Cnsa2,
                &issuer_vk
            )
            .is_err(),
            "self-signed envelope from unpinned attacker key must fail closed"
        );

        // Wrong recipient, wrong pinned issuer, tampered signature, tampered key_version fail closed.
        assert!(
            open_vault_key_envelope(&envelope, &other_sk, SecurityLevel::Cnsa2, &issuer_vk)
                .is_err()
        );
        assert!(
            open_vault_key_envelope(
                &envelope,
                &cnsa_recipient_sk,
                SecurityLevel::Cnsa2,
                &wrong_issuer_sk.verifying_key()
            )
            .is_err()
        );
        let mut bad_sig = envelope.clone();
        bad_sig.attestation.signature[0] ^= 0x01;
        assert!(
            open_vault_key_envelope(
                &bad_sig,
                &cnsa_recipient_sk,
                SecurityLevel::Cnsa2,
                &issuer_vk
            )
            .is_err()
        );
        let mut bad_ver = envelope;
        bad_ver.key_version = 3;
        assert!(
            open_vault_key_envelope(
                &bad_ver,
                &cnsa_recipient_sk,
                SecurityLevel::Cnsa2,
                &issuer_vk
            )
            .is_err()
        );

        // Standard envelope refused when CNSA 2.0 minimum is required.
        let std_env = seal_vault_key_envelope(
            SecurityLevel::Standard,
            vault_id,
            2,
            member_hex,
            &std_recipient_sk.public_key(),
            &vik,
            &std_issuer_sk,
        )
        .expect("seal Standard envelope");
        assert!(
            open_vault_key_envelope(
                &std_env,
                &std_recipient_sk,
                SecurityLevel::Cnsa2,
                &std_issuer_sk.verifying_key()
            )
            .is_err()
        );
    }
}
