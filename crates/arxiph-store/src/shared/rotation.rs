// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-eviction `VaultItemKey` rotation and post-quantum key handoff envelopes.
//!
//! Uses:
//! - **HPKE X-Wing (`X25519 + ML-KEM-768`)** via `arxiph_crypto::recipient` (`alg_id = 0x01`)
//!   to wrap rotated [`VaultItemKey`] material to each remaining member's public key.
//! - **RFC 10073 `ML-DSA-65 + Ed25519` composite signatures** via `arxiph_crypto::signature`
//!   over [`KEY_ROTATION_RECEIPT_DOMAIN`] to attest every [`PqVaultKeyEnvelope`].
//! - **256-bit `XChaCha20-Poly1305`** via `arxiph_crypto::wrap_item_key_with` to re-wrap every
//!   `vault_items.wrapped_item_key` under the new `VaultItemKey` (`key_version + 1`).

use arxiph_core::ids::{ItemId, VaultId};
use arxiph_crypto::recipient::{
    RecipientPublicKey, RecipientSecretKey, RecipientWrapAlgorithm, RecipientWrappedKey,
    unwrap_from_recipient, wrap_for_recipient,
};
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_crypto::signature::{
    HybridSigningKey, SignatureAlgorithm, TaggedSignature, TaggedVerifyingKey, sign_tagged,
    validate_hybrid_verifying_key, verify_tagged,
};
use arxiph_crypto::{
    CryptoError, VaultItemKey, VaultKey, derive_vault_item_key, wrap_item_key_with,
};
use privatebase::roles::RemoveOptions;
use privatebase::{QueryRowExt as _, SecretValue};
use serde::{Deserialize, Serialize};

use crate::shared::rbac::validate_non_empty;
use crate::shared::{KEY_ROTATION_RECEIPT_DOMAIN, SHARED_VAULT_WRAP_ALG_XWING_V1};
use crate::{ArxiphVault, StoreError};

const _: () = assert!(
    SHARED_VAULT_WRAP_ALG_XWING_V1 == RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8()
);

/// PQ X-Wing wrapped `VaultItemKey` envelope + ML-DSA-65/Ed25519 rotation attestation
/// created during member handoff or post-eviction key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqVaultKeyEnvelope {
    pub alg_id: u8,
    pub vault_id: VaultId,
    pub key_version: u32,
    pub recipient_member_id_hex: String,
    pub wrapped_key: RecipientWrappedKey,
    pub issuer_verifying_key: TaggedVerifyingKey,
    pub attestation: TaggedSignature,
}

/// Report returned after evicting a member and rotating `VaultItemKey` + re-wrapping every item key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionRotationReport {
    pub share_id: String,
    pub removed_member_id_hex: String,
    pub previous_key_version: u32,
    pub new_key_version: u32,
    pub items_rewrapped: usize,
    pub recipient_envelopes: Vec<PqVaultKeyEnvelope>,
    pub pb_removal_summary: String,
}

/// Construct domain-separated HPKE AAD binding `vault_id`, `key_version`, and recipient identity
/// for X-Wing wrapping of a [`VaultItemKey`].
fn build_vault_key_wrap_aad(
    vault_id: VaultId,
    key_version: u32,
    recipient_member_id_hex: &str,
) -> Result<Vec<u8>, StoreError> {
    let recipient_bytes = recipient_member_id_hex.as_bytes();
    let recipient_len = u32::try_from(recipient_bytes.len()).map_err(|_| {
        StoreError::Validation("recipient_member_id_hex exceeds u32 length".to_owned())
    })?;
    let mut aad = Vec::with_capacity(
        KEY_ROTATION_RECEIPT_DOMAIN.len() + 1 + 16 + 4 + 4 + recipient_bytes.len(),
    );
    aad.extend_from_slice(KEY_ROTATION_RECEIPT_DOMAIN.as_bytes());
    aad.push(SHARED_VAULT_WRAP_ALG_XWING_V1);
    aad.extend_from_slice(vault_id.as_uuid().as_bytes());
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(&recipient_len.to_be_bytes());
    aad.extend_from_slice(recipient_bytes);
    Ok(aad)
}

/// Build the canonical byte transcript signed under [`KEY_ROTATION_RECEIPT_DOMAIN`] with
/// ML-DSA-65 + Ed25519 composite keys.
fn build_attestation_message(
    alg_id: u8,
    vault_id: VaultId,
    key_version: u32,
    recipient_member_id_hex: &str,
    wrapped_key: &RecipientWrappedKey,
    issuer_verifying_key: &TaggedVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    let vk_bytes = issuer_verifying_key.to_concat_bytes()?;
    let recipient_bytes = recipient_member_id_hex.as_bytes();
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
        1 + 16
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
/// using HPKE X-Wing (`X25519 + ML-KEM-768`) and ML-DSA-65 + Ed25519 composite signing.
pub fn seal_vault_key_envelope(
    vault_id: VaultId,
    key_version: u32,
    recipient_member_id_hex: &str,
    recipient_pk: &RecipientPublicKey,
    vault_item_key: &VaultItemKey,
    issuer_signing_key: &HybridSigningKey,
) -> Result<PqVaultKeyEnvelope, StoreError> {
    let recipient_id = validate_non_empty(recipient_member_id_hex, "recipient_member_id_hex")?;
    let wrap_aad = build_vault_key_wrap_aad(vault_id, key_version, recipient_id)?;
    let wrapped_key = wrap_for_recipient(recipient_pk, vault_item_key.as_bytes(), &wrap_aad)?;
    if wrapped_key.alg_id != SHARED_VAULT_WRAP_ALG_XWING_V1 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            wrapped_key.alg_id,
        )));
    }

    let issuer_verifying_key =
        TaggedVerifyingKey::from_hybrid(issuer_signing_key.verifying_key().clone())?;
    let transcript = build_attestation_message(
        SHARED_VAULT_WRAP_ALG_XWING_V1,
        vault_id,
        key_version,
        recipient_id,
        &wrapped_key,
        &issuer_verifying_key,
    )?;
    let attestation = sign_tagged(
        issuer_signing_key,
        KEY_ROTATION_RECEIPT_DOMAIN.as_bytes(),
        &transcript,
    )?;

    Ok(PqVaultKeyEnvelope {
        alg_id: SHARED_VAULT_WRAP_ALG_XWING_V1,
        vault_id,
        key_version,
        recipient_member_id_hex: recipient_id.to_owned(),
        wrapped_key,
        issuer_verifying_key,
        attestation,
    })
}

/// Verify the ML-DSA-65 + Ed25519 attestation against the pinned `expected_issuer_vk` and
/// unwrap the X-Wing [`PqVaultKeyEnvelope`] for a remaining recipient.
///
/// Fails closed if the embedded verifying key does not match `expected_issuer_vk`, before any
/// HPKE decapsulation occurs.
pub fn open_vault_key_envelope(
    envelope: &PqVaultKeyEnvelope,
    recipient_sk: &RecipientSecretKey,
    expected_issuer_vk: &TaggedVerifyingKey,
) -> Result<VaultItemKey, StoreError> {
    if envelope.alg_id != SHARED_VAULT_WRAP_ALG_XWING_V1 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.alg_id,
        )));
    }
    if envelope.wrapped_key.alg_id != SHARED_VAULT_WRAP_ALG_XWING_V1 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            envelope.wrapped_key.alg_id,
        )));
    }
    if expected_issuer_vk.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            expected_issuer_vk.alg_id,
        )));
    }
    validate_hybrid_verifying_key(&expected_issuer_vk.key)
        .map_err(|_| StoreError::Crypto(CryptoError::InvalidEncoding))?;

    if !envelope.issuer_verifying_key.ct_eq(expected_issuer_vk) {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }

    // Fail closed on signature verification before performing HPKE decapsulation.
    let transcript = build_attestation_message(
        envelope.alg_id,
        envelope.vault_id,
        envelope.key_version,
        &envelope.recipient_member_id_hex,
        &envelope.wrapped_key,
        &envelope.issuer_verifying_key,
    )?;
    verify_tagged(
        expected_issuer_vk,
        KEY_ROTATION_RECEIPT_DOMAIN.as_bytes(),
        &transcript,
        &envelope.attestation,
    )?;

    let wrap_aad = build_vault_key_wrap_aad(
        envelope.vault_id,
        envelope.key_version,
        &envelope.recipient_member_id_hex,
    )?;
    let plaintext = unwrap_from_recipient(recipient_sk, &envelope.wrapped_key, &wrap_aad)?;
    let vik = VaultItemKey::try_from_slice(plaintext.expose_secret())?;
    Ok(vik)
}

/// Evict `member_id_hex` via Private Base `remove_member`, rotate `vault_meta.vault_item_key`
/// (`key_version + 1`), re-wrap every `vault_items.wrapped_item_key` under the new `VaultItemKey`,
/// and emit X-Wing + ML-DSA-65 attested [`PqVaultKeyEnvelope`]s for all remaining recipients.
pub(crate) async fn evict_member_and_rotate_keys(
    vault: &ArxiphVault,
    share_id: &str,
    member_id_hex: &str,
    remaining_recipients: &[(String, RecipientPublicKey)],
    issuer_signing_key: &HybridSigningKey,
    now_ms: u64,
) -> Result<EvictionRotationReport, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    let removed_id = validate_non_empty(member_id_hex, "member_id_hex")?;
    let now_i64 = i64::try_from(now_ms)
        .map_err(|_| StoreError::Validation("now_ms exceeds SQLite i64::MAX".to_owned()))?;

    // Validate every recipient key and refuse wrapping the rotated key back to the evicted member.
    for (recipient_hex, recipient_pk) in remaining_recipients {
        let trimmed = validate_non_empty(recipient_hex, "recipient_member_id_hex")?;
        if trimmed.eq_ignore_ascii_case(removed_id) {
            return Err(StoreError::Validation(
                "cannot issue rotated vault key envelope to evicted member".to_owned(),
            ));
        }
        let _ = recipient_pk.to_sealed_envelope()?;
    }

    // Load current vault metadata + old VaultItemKey and verify all items can unwrap cleanly
    // before mutating share membership or vault keys.
    let (vault_id, old_vik, old_key_ver) = vault.ensure_vault_meta(now_ms)?;
    let new_key_ver = old_key_ver
        .checked_add(1)
        .ok_or_else(|| StoreError::Validation("vault key_version overflow".to_owned()))?;

    // Generate a fresh 256-bit VaultItemKey (both VaultKey and VaultItemKey zeroize on drop).
    let fresh_vault_key = VaultKey::try_generate()?;
    let new_vik = derive_vault_item_key(&fresh_vault_key, vault_id.as_uuid());
    drop(fresh_vault_key);

    // Pre-compute every re-wrapped ItemKey blob in memory so no crypto error can leave partial state.
    let pb = vault.privatebase();
    let item_rows = pb
        .query(
            "SELECT id, key_version FROM vault_items ORDER BY id ASC",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    struct RewrappedItem {
        id_str: String,
        old_key_version: i64,
        old_wrapped_blob: Vec<u8>,
        new_wrapped_blob: Vec<u8>,
    }

    let mut rewrapped_items = Vec::with_capacity(item_rows.rows.len());
    for row in &item_rows.rows {
        let id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("vault_items.id is not TEXT".to_owned()))?
            .to_owned();
        let old_item_kv = row.as_i64(1).unwrap_or(i64::from(old_key_ver));
        let item_id = ItemId::parse_str(&id_str)
            .map_err(|e| StoreError::Schema(format!("invalid vault_items.id '{id_str}': {e}")))?;

        let existing_handle = pb
            .get_secret("vault_items", (&id_str,), "wrapped_item_key")
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(|| StoreError::NotFound {
                kind: "item",
                id: id_str.clone(),
            })?;
        let old_raw = existing_handle
            .reveal_bytes()
            .map_err(StoreError::from_privatebase)?;
        let old_wrapped_blob = old_raw.to_vec();
        let old_wrapped = crate::vault::decode_wrapped_item_key(old_raw.as_slice())?;
        drop(old_raw);
        existing_handle.close();

        let item_key = arxiph_crypto::unwrap_item_key_with(
            &old_vik,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            &old_wrapped,
        )?;
        let new_wrapped = wrap_item_key_with(
            &new_vik,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            new_key_ver,
            &item_key,
        )?;
        drop(item_key);

        rewrapped_items.push(RewrappedItem {
            id_str,
            old_key_version: old_item_kv,
            old_wrapped_blob,
            new_wrapped_blob: crate::vault::encode_wrapped_item_key(&new_wrapped),
        });
    }

    // Seal recipient PQ envelopes before evicting/writing so signing errors also fail cleanly.
    let mut recipient_envelopes = Vec::with_capacity(remaining_recipients.len());
    for (recipient_hex, recipient_pk) in remaining_recipients {
        let envelope = seal_vault_key_envelope(
            vault_id,
            new_key_ver,
            recipient_hex,
            recipient_pk,
            &new_vik,
            issuer_signing_key,
        )?;
        recipient_envelopes.push(envelope);
    }

    // 1. Evict the member in Private Base (rotates share epoch keys immediately).
    let pb_report = pb
        .remove_member(share_id, removed_id, RemoveOptions { ask_to_wipe: true })
        .await
        .map_err(StoreError::from_privatebase)?;
    let pb_removal_summary = format!(
        "member={} new_epoch={} keeps_copies={}: {}",
        pb_report.member_id.to_hex(),
        pb_report.new_epoch,
        pb_report.keeps_copies,
        pb_report.explanation
    );

    // 2. Persist re-wrapped item keys + updated vault_meta; roll back item rows if any write fails.
    let new_key_ver_i64 = i64::from(new_key_ver);
    for (applied_count, entry) in rewrapped_items.iter().enumerate() {
        let write_res = pb
            .execute(
                "UPDATE vault_items SET key_version = ?1, updated_at_ms = ?2 WHERE id = ?3",
                (new_key_ver_i64, now_i64, &entry.id_str),
            )
            .and_then(|_| {
                pb.set_secret(
                    "vault_items",
                    (&entry.id_str,),
                    "wrapped_item_key",
                    SecretValue::blob(entry.new_wrapped_blob.clone()),
                )
            })
            .map_err(StoreError::from_privatebase);

        if let Err(err) = write_res {
            for prev in &rewrapped_items[..=applied_count] {
                let _ = pb.execute(
                    "UPDATE vault_items SET key_version = ?1 WHERE id = ?2",
                    (prev.old_key_version, &prev.id_str),
                );
                let _ = pb.set_secret(
                    "vault_items",
                    (&prev.id_str,),
                    "wrapped_item_key",
                    SecretValue::blob(prev.old_wrapped_blob.clone()),
                );
            }
            return Err(err);
        }
    }

    let vault_id_str = vault_id.to_string();
    let meta_res = pb
        .execute(
            "UPDATE vault_meta SET key_version = ?1, updated_at_ms = ?2 WHERE vault_id = ?3",
            (new_key_ver_i64, now_i64, &vault_id_str),
        )
        .and_then(|_| {
            pb.set_secret(
                "vault_meta",
                (&vault_id_str,),
                "vault_item_key",
                SecretValue::blob(new_vik.as_bytes().to_vec()),
            )
        })
        .map_err(StoreError::from_privatebase);

    if let Err(err) = meta_res {
        let _ = pb.execute(
            "UPDATE vault_meta SET key_version = ?1 WHERE vault_id = ?2",
            (i64::from(old_key_ver), &vault_id_str),
        );
        let _ = pb.set_secret(
            "vault_meta",
            (&vault_id_str,),
            "vault_item_key",
            SecretValue::blob(old_vik.as_bytes().to_vec()),
        );
        for prev in &rewrapped_items {
            let _ = pb.execute(
                "UPDATE vault_items SET key_version = ?1 WHERE id = ?2",
                (prev.old_key_version, &prev.id_str),
            );
            let _ = pb.set_secret(
                "vault_items",
                (&prev.id_str,),
                "wrapped_item_key",
                SecretValue::blob(prev.old_wrapped_blob.clone()),
            );
        }
        return Err(err);
    }

    // Explicitly drop both old and new VaultItemKeys (ZeroizeOnDrop) and refresh search state.
    drop(old_vik);
    drop(new_vik);

    vault.mark_search_dirty();
    vault.emit_items_changed();

    Ok(EvictionRotationReport {
        share_id: share_id.to_owned(),
        removed_member_id_hex: pb_report.member_id.to_hex(),
        previous_key_version: old_key_ver,
        new_key_version: new_key_ver,
        items_rewrapped: rewrapped_items.len(),
        recipient_envelopes,
        pb_removal_summary,
    })
}

#[cfg(test)]
mod tests {
    use arxiph_crypto::signature::signing_key_from_seeds_deterministic;

    use super::*;

    #[test]
    fn pq_vault_key_envelope_roundtrip_and_tamper_resistance() {
        let vault_id = VaultId::new_v7(1_767_052_800_000, [0x77; 10]);
        let vault_key = VaultKey::from_bytes([0x5a; 32]);
        let vik = derive_vault_item_key(&vault_key, vault_id.as_uuid());

        let recipient_sk = RecipientSecretKey::from_seed_deterministic(&[0x11; 32]);
        let other_sk = RecipientSecretKey::from_seed_deterministic(&[0x22; 32]);
        let issuer_sk = signing_key_from_seeds_deterministic([0x33; 32], [0x44; 32])
            .expect("deterministic hybrid signing key");
        let issuer_vk = TaggedVerifyingKey::from_hybrid(issuer_sk.verifying_key().clone())
            .expect("issuer tagged verifying key");

        let envelope = seal_vault_key_envelope(
            vault_id,
            2,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &recipient_sk.public_key(),
            &vik,
            &issuer_sk,
        )
        .expect("seal PQ vault key envelope");
        assert_eq!(envelope.alg_id, SHARED_VAULT_WRAP_ALG_XWING_V1);

        let opened = open_vault_key_envelope(&envelope, &recipient_sk, &issuer_vk)
            .expect("open valid envelope");
        assert_eq!(opened, vik);

        // Self-signed envelope forged by an attacker key MUST fail closed against pinned issuer_vk.
        let attacker_sk = signing_key_from_seeds_deterministic([0x99; 32], [0xaa; 32])
            .expect("attacker hybrid signing key");
        let attacker_vik =
            derive_vault_item_key(&VaultKey::from_bytes([0xee; 32]), vault_id.as_uuid());
        let forged_envelope = seal_vault_key_envelope(
            vault_id,
            2,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &recipient_sk.public_key(),
            &attacker_vik,
            &attacker_sk,
        )
        .expect("seal forged envelope");
        assert!(
            open_vault_key_envelope(&forged_envelope, &recipient_sk, &issuer_vk).is_err(),
            "self-signed envelope from unpinned attacker key must fail closed"
        );

        // Wrong recipient X-Wing secret key fails closed.
        assert!(open_vault_key_envelope(&envelope, &other_sk, &issuer_vk).is_err());

        // Corrupted ML-DSA-65 signature component fails closed.
        let mut bad_mldsa = envelope.clone();
        bad_mldsa.attestation.signature.ml_dsa_65[0] ^= 0x01;
        assert!(open_vault_key_envelope(&bad_mldsa, &recipient_sk, &issuer_vk).is_err());

        // Corrupted Ed25519 signature component fails closed.
        let mut bad_ed = envelope.clone();
        bad_ed.attestation.signature.ed25519[0] ^= 0x01;
        assert!(open_vault_key_envelope(&bad_ed, &recipient_sk, &issuer_vk).is_err());

        // Tampered key_version fails closed.
        let mut bad_ver = envelope.clone();
        bad_ver.key_version = 3;
        assert!(open_vault_key_envelope(&bad_ver, &recipient_sk, &issuer_vk).is_err());

        // Unsupported alg_id fails closed.
        let mut bad_alg = envelope;
        bad_alg.alg_id = 0x99;
        assert!(open_vault_key_envelope(&bad_alg, &recipient_sk, &issuer_vk).is_err());
    }
}
