// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for CNSA 2.0 (`SecurityLevel::Cnsa2`) post-quantum key wrapping
//! (`ML-KEM-1024`, `alg_id = 0x02`) and signatures (`ML-DSA-87`, `alg_id = 0x12`).

use arxiph_crypto::secret::{ExposeSecret, REDACTED};
use arxiph_crypto::{
    CryptoError, ItemKey, ML_DSA_87_SIGNATURE_LEN, ML_DSA_87_VERIFYING_KEY_LEN,
    ML_KEM_1024_ENCAPPED_KEY_LEN, ML_KEM_1024_PUBLIC_KEY_LEN, RecipientPublicKey,
    RecipientSecretKey, RecipientWrapAlgorithm, SecurityLevel, SignatureAlgorithm, VaultKey,
    VaultSignature, VaultSigningKey, VaultVerifyingKey, sign_vault, unwrap_from_recipient,
    unwrap_item_key_from_recipient, unwrap_vault_key_from_recipient, verify_vault,
    wrap_for_recipient, wrap_item_key_for_recipient, wrap_vault_key_for_recipient,
};
use uuid::Uuid;

#[test]
fn cnsa2_ml_kem_1024_wrap_roundtrip_and_failure_modes() {
    let sk = RecipientSecretKey::generate_cnsa2().expect("generate ML-KEM-1024 keypair");
    let other_sk = RecipientSecretKey::from_seed_cnsa2(&[0x42; 32]);
    let standard_sk = RecipientSecretKey::from_seed_deterministic(&[0x11; 32]);

    assert_eq!(
        sk.alg_id(),
        RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm.as_u8()
    );
    assert_eq!(sk.alg_id(), 0x02);
    assert_eq!(sk.security_level(), Ok(SecurityLevel::Cnsa2));

    let pk = sk.public_key();
    assert_eq!(pk.alg_id, 0x02);
    assert_eq!(pk.public_key.len(), ML_KEM_1024_PUBLIC_KEY_LEN);
    assert_eq!(pk.security_level(), Ok(SecurityLevel::Cnsa2));
    pk.validate().expect("valid ML-KEM-1024 public key");
    assert_eq!(
        pk.to_sealed_envelope().unwrap_err(),
        CryptoError::UnsupportedAlgorithm(0x02)
    );
    assert!(sk.as_sealed_envelope().is_none());

    let encoded_pk = pk.to_bytes();
    assert_eq!(encoded_pk.len(), 1 + ML_KEM_1024_PUBLIC_KEY_LEN);
    assert_eq!(RecipientPublicKey::from_bytes(&encoded_pk).unwrap(), pk);

    let wrapped = wrap_for_recipient(&pk, b"cnsa2-vault-item-key-32-bytes!!!", b"handoff-v2")
        .expect("wrap with ML-KEM-1024 HPKE");
    assert_eq!(wrapped.alg_id, 0x02);
    assert_eq!(wrapped.encapped_key.len(), ML_KEM_1024_ENCAPPED_KEY_LEN);

    let opened =
        unwrap_from_recipient(&sk, &wrapped, b"handoff-v2").expect("unwrap ML-KEM-1024 HPKE");
    assert_eq!(opened.expose_secret(), b"cnsa2-vault-item-key-32-bytes!!!");

    // Wrong CNSA 2.0 recipient fails closed.
    assert_eq!(
        unwrap_from_recipient(&other_sk, &wrapped, b"handoff-v2").unwrap_err(),
        CryptoError::RecipientWrap
    );
    // Standard (0x01) recipient cannot unwrap a CNSA 2.0 (0x02) envelope.
    assert_eq!(
        unwrap_from_recipient(&standard_sk, &wrapped, b"handoff-v2").unwrap_err(),
        CryptoError::UnsupportedAlgorithm(0x02)
    );
    // Wrong AAD fails closed.
    assert_eq!(
        unwrap_from_recipient(&sk, &wrapped, b"wrong-aad").unwrap_err(),
        CryptoError::RecipientWrap
    );
    // Tampered ciphertext fails closed.
    let mut bad_ct = wrapped.clone();
    bad_ct.ciphertext[0] ^= 0x80;
    assert_eq!(
        unwrap_from_recipient(&sk, &bad_ct, b"handoff-v2").unwrap_err(),
        CryptoError::RecipientWrap
    );
    // Tampered encapped key fails closed.
    let mut bad_enc = wrapped.clone();
    bad_enc.encapped_key[0] ^= 0x01;
    assert_eq!(
        unwrap_from_recipient(&sk, &bad_enc, b"handoff-v2").unwrap_err(),
        CryptoError::RecipientWrap
    );

    // Typed ItemKey & VaultKey wrappers carry alg_id 0x02.
    let vault_id = Uuid::from_bytes([0xaa; 16]);
    let item_id = Uuid::from_bytes([0xbb; 16]);
    let ik = ItemKey::generate();
    let wrapped_ik = wrap_item_key_for_recipient(&pk, vault_id, item_id, 5, &ik).unwrap();
    assert_eq!(wrapped_ik.alg_id, 0x02);
    assert_eq!(
        unwrap_item_key_from_recipient(&sk, vault_id, item_id, 5, &wrapped_ik).unwrap(),
        ik
    );

    let vk = VaultKey::generate();
    let wrapped_vk = wrap_vault_key_for_recipient(&pk, vault_id, &vk).unwrap();
    assert_eq!(wrapped_vk.alg_id, 0x02);
    assert_eq!(
        unwrap_vault_key_from_recipient(&sk, vault_id, &wrapped_vk).unwrap(),
        vk
    );

    // Debug/Display redaction.
    let det_sk = RecipientSecretKey::from_seed_cnsa2(&[0xde; 32]);
    for formatted in [format!("{det_sk:?}"), format!("{det_sk}")] {
        assert!(formatted.contains(REDACTED));
        assert!(!formatted.contains(&"de".repeat(16)));
    }
}

#[test]
fn cnsa2_ml_dsa_87_signature_roundtrip_and_failure_modes() {
    let sk = VaultSigningKey::generate(SecurityLevel::Cnsa2).expect("generate ML-DSA-87 keypair");
    let other_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x77; 32]).unwrap();
    let standard_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Standard, [0x88; 32]).unwrap();

    assert_eq!(sk.alg_id(), SignatureAlgorithm::MlDsa87.as_u8());
    assert_eq!(sk.alg_id(), 0x12);
    assert_eq!(sk.security_level(), SecurityLevel::Cnsa2);

    let vk = sk.verifying_key();
    assert_eq!(vk.alg_id, 0x12);
    assert_eq!(vk.public_key.len(), ML_DSA_87_VERIFYING_KEY_LEN);
    assert_eq!(vk.security_level(), Ok(SecurityLevel::Cnsa2));
    vk.validate().expect("valid ML-DSA-87 verifying key");
    assert_eq!(VaultVerifyingKey::from_bytes(&vk.to_bytes()).unwrap(), vk);

    let ctx = b"arxiph.v2.vault-export.manifest";
    let msg = b"vault-manifest-payload";
    let sig = sign_vault(&sk, ctx, msg).expect("sign with ML-DSA-87");
    assert_eq!(sig.alg_id, 0x12);
    assert_eq!(sig.signature.len(), ML_DSA_87_SIGNATURE_LEN);
    assert_eq!(VaultSignature::from_bytes(&sig.to_bytes()).unwrap(), sig);

    verify_vault(&vk, ctx, msg, &sig).expect("verify valid ML-DSA-87 signature");

    // Wrong verifying key fails closed.
    assert_eq!(
        verify_vault(&other_sk.verifying_key(), ctx, msg, &sig),
        Err(CryptoError::Signature)
    );
    // Cross-level mismatch (Standard 0x01 key vs CNSA 2.0 0x12 sig) fails closed.
    assert_eq!(
        verify_vault(&standard_sk.verifying_key(), ctx, msg, &sig),
        Err(CryptoError::UnsupportedAlgorithm(0x12))
    );
    // Tampered message / context / signature byte fails closed.
    assert_eq!(
        verify_vault(&vk, ctx, b"tampered-payload", &sig),
        Err(CryptoError::Signature)
    );
    assert_eq!(
        verify_vault(&vk, b"wrong-context", msg, &sig),
        Err(CryptoError::Signature)
    );
    let mut bad_sig = sig.clone();
    bad_sig.signature[0] ^= 0x01;
    assert_eq!(
        verify_vault(&vk, ctx, msg, &bad_sig),
        Err(CryptoError::Signature)
    );
    // Downgrading alg_id byte on signature fails closed.
    let mut downgraded = sig;
    downgraded.alg_id = 0x01;
    assert_eq!(
        verify_vault(&vk, ctx, msg, &downgraded),
        Err(CryptoError::UnsupportedAlgorithm(0x01))
    );
    // Context longer than 254 bytes rejected.
    assert_eq!(
        sign_vault(&sk, &[b'x'; 255], msg),
        Err(CryptoError::InvalidContextLength {
            max: 254,
            actual: 255
        })
    );

    // Standard level round-trip via the same polymorphic API yields alg_id 0x01.
    let std_sig = sign_vault(&standard_sk, ctx, msg).expect("sign Standard");
    assert_eq!(std_sig.alg_id, 0x01);
    verify_vault(&standard_sk.verifying_key(), ctx, msg, &std_sig)
        .expect("verify Standard signature");

    // Debug/Display redaction on VaultSigningKey.
    let det_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0xab; 32]).unwrap();
    for formatted in [format!("{det_sk:?}"), format!("{det_sk}")] {
        assert!(formatted.contains(REDACTED));
        assert!(!formatted.contains(&"ab".repeat(16)));
    }
}
