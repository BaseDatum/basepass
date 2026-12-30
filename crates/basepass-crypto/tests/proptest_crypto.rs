// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Property-based (`proptest`) round-trip, fail-closed transplant, post-quantum, and
//! `Debug`/`Display` redaction test suites for `basepass-crypto`.
//!
//! Configures `failure_persistence: None` so the entire suite is cleanly portable across
//! native targets and `wasm32` (no filesystem writes).

#![forbid(unsafe_code)]

use basepass_crypto::secret::{ExposeSecret, REDACTED, Redacted, secret_bytes, secret_string};
use basepass_crypto::{
    AEAD_TAG_LEN, CryptoError, ItemKey, ItemType, RecipientSecretKey, RecipientWrapAlgorithm,
    SYMMETRIC_KEY_LEN, SealedPayload, SignatureAlgorithm, TaggedVerifyingKey, VaultKey,
    WrappedItemKey, XWING_ENCAPPED_KEY_LEN, attachment_key, derive_vault_item_key, open_attachment,
    open_item, seal_attachment, seal_item, sign_tagged, signing_key_from_seeds_deterministic,
    unwrap_from_recipient, unwrap_item_key, unwrap_item_key_with, verify_tagged,
    wrap_for_recipient, wrap_item_key, wrap_item_key_with,
};
use proptest::prelude::*;
use uuid::Uuid;

fn wasm_safe_config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn arb_uuid() -> impl Strategy<Value = Uuid> {
    any::<[u8; 16]>().prop_map(Uuid::from_bytes)
}

fn arb_item_type() -> impl Strategy<Value = ItemType> {
    prop::sample::select(ItemType::ALL.to_vec())
}

fn different_item_type(t: ItemType) -> ItemType {
    match t {
        ItemType::Login => ItemType::SecureNote,
        ItemType::SecureNote => ItemType::Card,
        ItemType::Card => ItemType::Identity,
        ItemType::Identity => ItemType::SshKey,
        ItemType::SshKey => ItemType::ApiCredential,
        ItemType::ApiCredential => ItemType::Passkey,
        ItemType::Passkey => ItemType::Login,
    }
}

fn mutate_uuid(id: Uuid) -> Uuid {
    let mut bytes = *id.as_bytes();
    bytes[0] ^= 0x01;
    Uuid::from_bytes(bytes)
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

proptest! {
    #![proptest_config(wasm_safe_config(256))]

    #[test]
    fn prop_wrap_unwrap_item_key_roundtrip_and_transplants(
        vault_raw in any::<[u8; 32]>(),
        item_raw in any::<[u8; 32]>(),
        vault_id in arb_uuid(),
        item_id in arb_uuid(),
        key_ver in any::<u32>(),
        flip_idx in 0usize..(SYMMETRIC_KEY_LEN + AEAD_TAG_LEN),
        flip_mask in 1u8..=u8::MAX,
    ) {
        let vault = VaultKey::from_bytes(vault_raw);
        let item_key = ItemKey::from_bytes(item_raw);

        let wrapped = wrap_item_key(&vault, vault_id, item_id, key_ver, &item_key).unwrap();
        prop_assert_eq!(wrapped.key_ver, key_ver);
        prop_assert_eq!(wrapped.ciphertext.len(), SYMMETRIC_KEY_LEN + AEAD_TAG_LEN);

        // Round-trip via VaultKey.
        let unwrapped = unwrap_item_key(&vault, vault_id, item_id, &wrapped).unwrap();
        prop_assert_eq!(unwrapped.as_bytes(), item_key.as_bytes());

        // Equivalent unwrap via pre-derived VaultItemKey, and vice versa.
        let vik = derive_vault_item_key(&vault, vault_id);
        let unwrapped_vik = unwrap_item_key_with(&vik, vault_id, item_id, &wrapped).unwrap();
        prop_assert_eq!(unwrapped_vik.as_bytes(), item_key.as_bytes());

        let wrapped_vik = wrap_item_key_with(&vik, vault_id, item_id, key_ver, &item_key).unwrap();
        let unwrapped_back = unwrap_item_key(&vault, vault_id, item_id, &wrapped_vik).unwrap();
        prop_assert_eq!(unwrapped_back.as_bytes(), item_key.as_bytes());

        // Distinct nonces across encryptions.
        prop_assert_ne!(wrapped.nonce, wrapped_vik.nonce);

        // Serde JSON round-trip.
        let encoded = serde_json::to_string(&wrapped).unwrap();
        let decoded: WrappedItemKey = serde_json::from_str(&encoded).unwrap();
        prop_assert_eq!(decoded, wrapped.clone());

        // Fail closed on wrong VaultKey.
        let mut wrong_vault_raw = vault_raw;
        wrong_vault_raw[0] ^= 0x01;
        let wrong_vault = VaultKey::from_bytes(wrong_vault_raw);
        prop_assert_eq!(
            unwrap_item_key(&wrong_vault, vault_id, item_id, &wrapped),
            Err(CryptoError::Aead)
        );

        // Fail closed on cross-vault_id transplant.
        prop_assert_eq!(
            unwrap_item_key(&vault, mutate_uuid(vault_id), item_id, &wrapped),
            Err(CryptoError::Aead)
        );

        // Fail closed on cross-item_id transplant.
        prop_assert_eq!(
            unwrap_item_key(&vault, vault_id, mutate_uuid(item_id), &wrapped),
            Err(CryptoError::Aead)
        );

        // Fail closed on cross-key_ver transplant.
        let mut wrong_ver = wrapped.clone();
        wrong_ver.key_ver = key_ver.wrapping_add(1);
        prop_assert_eq!(
            unwrap_item_key(&vault, vault_id, item_id, &wrong_ver),
            Err(CryptoError::Aead)
        );

        // Fail closed on ciphertext bit-flip.
        let mut bad_ct = wrapped.clone();
        bad_ct.ciphertext[flip_idx] ^= flip_mask;
        prop_assert_eq!(
            unwrap_item_key(&vault, vault_id, item_id, &bad_ct),
            Err(CryptoError::Aead)
        );

        // Fail closed on nonce bit-flip.
        let mut bad_nonce = wrapped;
        bad_nonce.nonce[flip_idx % 24] ^= flip_mask;
        prop_assert_eq!(
            unwrap_item_key(&vault, vault_id, item_id, &bad_nonce),
            Err(CryptoError::Aead)
        );
    }

    #[test]
    fn prop_seal_open_item_roundtrip_and_transplants(
        item_raw in any::<[u8; 32]>(),
        vault_id in arb_uuid(),
        item_id in arb_uuid(),
        item_type in arb_item_type(),
        rev in any::<u64>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..2048),
        flip_mask in 1u8..=u8::MAX,
    ) {
        let item_key = ItemKey::from_bytes(item_raw);
        let sealed = seal_item(&item_key, vault_id, item_id, item_type, rev, &plaintext).unwrap();
        prop_assert_eq!(sealed.ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);

        // Exact plaintext recovery.
        let opened = open_item(&item_key, vault_id, item_id, item_type, rev, &sealed).unwrap();
        prop_assert_eq!(opened.expose_secret(), plaintext.as_slice());

        // Serde JSON round-trip.
        let encoded = serde_json::to_string(&sealed).unwrap();
        let decoded: SealedPayload = serde_json::from_str(&encoded).unwrap();
        prop_assert_eq!(decoded, sealed.clone());

        // Wrong ItemKey fails closed.
        let mut wrong_raw = item_raw;
        wrong_raw[31] ^= 0x80;
        let wrong_key = ItemKey::from_bytes(wrong_raw);
        prop_assert_eq!(
            open_item(&wrong_key, vault_id, item_id, item_type, rev, &sealed).unwrap_err(),
            CryptoError::Aead
        );

        // Cross-vault transplant fails closed.
        prop_assert_eq!(
            open_item(&item_key, mutate_uuid(vault_id), item_id, item_type, rev, &sealed)
                .unwrap_err(),
            CryptoError::Aead
        );

        // Cross-item transplant fails closed.
        prop_assert_eq!(
            open_item(&item_key, vault_id, mutate_uuid(item_id), item_type, rev, &sealed)
                .unwrap_err(),
            CryptoError::Aead
        );

        // Cross-type transplant fails closed.
        prop_assert_eq!(
            open_item(
                &item_key,
                vault_id,
                item_id,
                different_item_type(item_type),
                rev,
                &sealed
            )
            .unwrap_err(),
            CryptoError::Aead
        );

        // Cross-revision transplant fails closed.
        prop_assert_eq!(
            open_item(&item_key, vault_id, item_id, item_type, rev.wrapping_add(1), &sealed)
                .unwrap_err(),
            CryptoError::Aead
        );

        // Tampered ciphertext fails closed.
        let mut bad_ct = sealed.clone();
        let idx = bad_ct.ciphertext.len() - 1;
        bad_ct.ciphertext[idx] ^= flip_mask;
        prop_assert_eq!(
            open_item(&item_key, vault_id, item_id, item_type, rev, &bad_ct).unwrap_err(),
            CryptoError::Aead
        );

        // Tampered nonce fails closed.
        let mut bad_nonce = sealed;
        bad_nonce.nonce[0] ^= flip_mask;
        prop_assert_eq!(
            open_item(&item_key, vault_id, item_id, item_type, rev, &bad_nonce).unwrap_err(),
            CryptoError::Aead
        );
    }

    #[test]
    fn prop_attachment_key_and_payload_roundtrip_and_isolation(
        item_raw in any::<[u8; 32]>(),
        vault_id in arb_uuid(),
        item_id in arb_uuid(),
        att_id in arb_uuid(),
        plaintext in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let item_key = ItemKey::from_bytes(item_raw);
        let other_att_id = mutate_uuid(att_id);

        let k1 = attachment_key(&item_key, att_id);
        let k2 = attachment_key(&item_key, other_att_id);
        prop_assert_ne!(k1.as_bytes(), k2.as_bytes());
        prop_assert_ne!(k1.as_bytes(), item_key.as_bytes());

        let sealed = seal_attachment(&item_key, vault_id, item_id, att_id, &plaintext).unwrap();
        let opened = open_attachment(&item_key, vault_id, item_id, att_id, &sealed).unwrap();
        prop_assert_eq!(opened.expose_secret(), plaintext.as_slice());

        // Cross-attachment, cross-item, cross-vault transplants all fail closed.
        prop_assert_eq!(
            open_attachment(&item_key, vault_id, item_id, other_att_id, &sealed).unwrap_err(),
            CryptoError::Aead
        );
        prop_assert_eq!(
            open_attachment(&item_key, vault_id, mutate_uuid(item_id), att_id, &sealed)
                .unwrap_err(),
            CryptoError::Aead
        );
        prop_assert_eq!(
            open_attachment(&item_key, mutate_uuid(vault_id), item_id, att_id, &sealed)
                .unwrap_err(),
            CryptoError::Aead
        );
    }

    #[test]
    fn prop_debug_and_display_never_expose_secret_bytes(
        raw_key in any::<[u8; 32]>(),
        secret_text in "[A-Za-z0-9!@#$%^&*_-]{12,64}",
        secret_buf in prop::collection::vec(any::<u8>(), 16..64),
    ) {
        let key_hex_lo = hex_lower(&raw_key);
        let key_hex_hi = hex_upper(&raw_key);
        let buf_hex_lo = hex_lower(&secret_buf);
        let buf_hex_hi = hex_upper(&secret_buf);

        let vk = VaultKey::from_bytes(raw_key);
        let vik = derive_vault_item_key(&vk, Uuid::nil());
        let ik = ItemKey::from_bytes(raw_key);
        let sb = secret_bytes(secret_buf);
        let ss = secret_string(secret_text.clone());

        for out in [
            format!("{vk:?}"),
            format!("{vk}"),
            format!("{vik:?}"),
            format!("{vik}"),
            format!("{ik:?}"),
            format!("{ik}"),
        ] {
            prop_assert!(out.contains(REDACTED));
            prop_assert!(!out.contains(&key_hex_lo));
            prop_assert!(!out.contains(&key_hex_hi));
        }

        let sb_dbg = format!("{sb:?}");
        let sb_disp = format!("{}", Redacted::new(&sb));
        for out in [sb_dbg, sb_disp] {
            prop_assert!(out.contains(REDACTED));
            prop_assert!(!out.contains(&buf_hex_lo));
            prop_assert!(!out.contains(&buf_hex_hi));
        }

        let ss_dbg = format!("{ss:?}");
        let ss_disp = format!("{}", Redacted::new(&ss));
        for out in [ss_dbg, ss_disp] {
            prop_assert!(out.contains(REDACTED));
            prop_assert!(!out.contains(&secret_text));
        }
    }
}

proptest! {
    #![proptest_config(wasm_safe_config(16))]

    #[test]
    fn prop_pq_xwing_recipient_wrap_roundtrip_and_rejections(
        seed_a in any::<[u8; 32]>(),
        secret in prop::collection::vec(any::<u8>(), 1..256),
        aad in prop::collection::vec(any::<u8>(), 0..128),
        bad_alg in 2u8..=u8::MAX,
    ) {
        let mut seed_b = seed_a;
        seed_b[0] ^= 0x01;

        let sk_a = RecipientSecretKey::from_seed_deterministic(&seed_a);
        let sk_b = RecipientSecretKey::from_seed_deterministic(&seed_b);
        let pk_a = sk_a.public_key();

        let wrapped = wrap_for_recipient(&pk_a, &secret, &aad).unwrap();
        prop_assert_eq!(wrapped.alg_id, RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8());
        prop_assert_eq!(wrapped.encapped_key.len(), XWING_ENCAPPED_KEY_LEN);

        let opened = unwrap_from_recipient(&sk_a, &wrapped, &aad).unwrap();
        prop_assert_eq!(opened.expose_secret(), secret.as_slice());

        // Wrong recipient fails closed.
        prop_assert_eq!(
            unwrap_from_recipient(&sk_b, &wrapped, &aad).unwrap_err(),
            CryptoError::RecipientWrap
        );

        // Mutated AAD fails closed.
        let mut wrong_aad = aad.clone();
        wrong_aad.push(0x42);
        prop_assert_eq!(
            unwrap_from_recipient(&sk_a, &wrapped, &wrong_aad).unwrap_err(),
            CryptoError::RecipientWrap
        );

        // Unknown algorithm id fails closed.
        let mut wrong_alg = wrapped.clone();
        wrong_alg.alg_id = bad_alg;
        prop_assert_eq!(
            unwrap_from_recipient(&sk_a, &wrong_alg, &aad).unwrap_err(),
            CryptoError::UnsupportedAlgorithm(bad_alg)
        );

        // Debug/Display redaction on RecipientSecretKey.
        let seed_hex = hex_lower(&seed_a);
        let sk_dbg = format!("{sk_a:?}");
        let sk_disp = format!("{sk_a}");
        prop_assert!(sk_dbg.contains(REDACTED));
        prop_assert!(!sk_dbg.contains(&seed_hex));
        prop_assert_eq!(sk_disp, REDACTED);
    }

    #[test]
    fn prop_pq_hybrid_signature_roundtrip_and_rejections(
        ed_seed in any::<[u8; 32]>(),
        ml_seed in any::<[u8; 32]>(),
        ctx in prop::collection::vec(any::<u8>(), 0..64),
        msg in prop::collection::vec(any::<u8>(), 0..256),
        bad_alg in 2u8..=u8::MAX,
    ) {
        let sk = signing_key_from_seeds_deterministic(ed_seed, ml_seed).unwrap();
        let vk = TaggedVerifyingKey::from_hybrid(sk.verifying_key().clone()).unwrap();

        let sig = sign_tagged(&sk, &ctx, &msg).unwrap();
        prop_assert_eq!(sig.alg_id, SignatureAlgorithm::MlDsa65Ed25519.as_u8());
        verify_tagged(&vk, &ctx, &msg, &sig).unwrap();

        // Wrong context fails.
        let mut wrong_ctx = ctx.clone();
        wrong_ctx.push(0x01);
        prop_assert_eq!(
            verify_tagged(&vk, &wrong_ctx, &msg, &sig),
            Err(CryptoError::Signature)
        );

        // Tampered message fails.
        let mut wrong_msg = msg.clone();
        wrong_msg.push(0xff);
        prop_assert_eq!(
            verify_tagged(&vk, &ctx, &wrong_msg, &sig),
            Err(CryptoError::Signature)
        );

        // Unknown alg_id fails closed.
        let mut wrong_alg = sig.clone();
        wrong_alg.alg_id = bad_alg;
        prop_assert_eq!(
            verify_tagged(&vk, &ctx, &msg, &wrong_alg),
            Err(CryptoError::UnsupportedAlgorithm(bad_alg))
        );

        // Signing key Debug never exposes either seed.
        let sk_dbg = format!("{sk:?}");
        prop_assert!(sk_dbg.contains(REDACTED));
        prop_assert!(!sk_dbg.contains(&hex_lower(&ed_seed)));
        prop_assert!(!sk_dbg.contains(&hex_lower(&ml_seed)));
    }
}
