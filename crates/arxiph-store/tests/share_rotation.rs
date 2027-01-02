// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for member eviction, `VaultItemKey` rotation (`key_version + 1`),
//! fresh per-item `ItemKey` & per-attachment key generation, full item-body & attachment
//! re-encryption, CNSA 2.0 (`ML-KEM-1024` + `ML-DSA-87`) enforcement, fail-closed recipient
//! completeness, and atomic SQLite commit (A4 & A6).

use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

use arxiph_core::ids::{AttachmentId, ItemId};
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::recipient::RecipientSecretKey;
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_bytes};
use arxiph_crypto::signature::VaultSigningKey;
use arxiph_crypto::{
    ItemKey, SealedPayload, SecurityLevel, VaultItemKey, WrappedItemKey, XCHACHA20_NONCE_LEN,
    open_attachment_with_key, open_item, unwrap_item_key_with,
};
use arxiph_store::shared::{
    KEY_ROTATION_RECEIPT_DOMAIN, SHARED_VAULT_WRAP_ALG_MLKEM1024_V2, SharedVaultManager, VaultRole,
};
use arxiph_store::{
    ArxiphVault, EnrolledParticipant, ItemType, ParticipantKind, StoreError, VaultOpenOptions,
    VaultProfile, VaultStore,
};
use privatebase::roles::Role;
use privatebase::shares::{AcceptShareDestination, ShareOptions};
use privatebase::sync_engine::share::setup::{
    InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
    detach_share_runtime, run_live_claim_responder,
};
use privatebase::{LockConfig, OpenBlobOptions, Options, QueryRowExt as _, QuickstartKeystore};
use tempfile::TempDir;

const TEST_APP_ID: [u8; 16] = [0xB2; 16];

fn test_pb_options(key_slot: &str, db_name: &str) -> Options {
    Options::new()
        .database_name(db_name)
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr("127.0.0.1:0".parse().expect("loopback listen addr"))
        .lan_discovery(false)
        .ephemeral(true)
}

fn configure_hub(vault: &ArxiphVault, hub: &Arc<InMemoryRendezvousHub>) {
    configure_share_setup(
        &vault.privatebase().database().expect("open database"),
        ShareSetupConfig {
            app_id: TEST_APP_ID,
            relay_hint: "relay://w3-share-rotation.local:4433".to_owned(),
            handshake_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(10),
            mailbox_transport: Some(Arc::clone(hub) as Arc<dyn ShareMailboxTransport>),
            ..ShareSetupConfig::default()
        },
    );
}

fn read_vault_item_key_raw(vault: &ArxiphVault) -> VaultItemKey {
    let handle = vault
        .privatebase()
        .get_secret(
            "vault_meta",
            (arxiph_store::VAULT_META_SINGLETON_KEY,),
            "vault_item_key",
        )
        .expect("read vault_item_key")
        .expect("vault_item_key present");
    let raw = handle.reveal_bytes().expect("reveal vault_item_key");
    let vik = VaultItemKey::try_from_slice(raw.as_slice()).expect("valid 32-byte key");
    drop(raw);
    handle.close();
    vik
}

fn decode_wrapped_key(bytes: &[u8]) -> WrappedItemKey {
    assert_eq!(bytes[0], 0x01);
    let key_ver = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let mut nonce = [0u8; XCHACHA20_NONCE_LEN];
    nonce.copy_from_slice(&bytes[5..5 + XCHACHA20_NONCE_LEN]);
    WrappedItemKey {
        key_ver,
        nonce,
        ciphertext: bytes[5 + XCHACHA20_NONCE_LEN..].to_vec(),
    }
}

fn decode_sealed(bytes: &[u8]) -> SealedPayload {
    assert_eq!(bytes[0], 0x01);
    let mut nonce = [0u8; XCHACHA20_NONCE_LEN];
    nonce.copy_from_slice(&bytes[1..1 + XCHACHA20_NONCE_LEN]);
    SealedPayload {
        nonce,
        ciphertext: bytes[1 + XCHACHA20_NONCE_LEN..].to_vec(),
    }
}

fn read_item_key(vault: &ArxiphVault, vik: &VaultItemKey, item_id: ItemId) -> ItemKey {
    let id_str = item_id.to_string();
    let handle = vault
        .privatebase()
        .get_secret("vault_items", (&id_str,), "wrapped_item_key")
        .expect("read wrapped_item_key")
        .expect("wrapped_item_key present");
    let raw = handle.reveal_bytes().expect("reveal wrapped_item_key");
    let wrapped = decode_wrapped_key(raw.as_slice());
    drop(raw);
    handle.close();
    unwrap_item_key_with(vik, vault.vault_id().as_uuid(), item_id.as_uuid(), &wrapped)
        .expect("unwrap item key")
}

fn read_attachment_key(vault: &ArxiphVault, vik: &VaultItemKey, att_id: AttachmentId) -> ItemKey {
    let id_str = att_id.to_string();
    let handle = vault
        .privatebase()
        .get_secret("item_attachments", (&id_str,), "wrapped_file_key")
        .expect("read wrapped_file_key")
        .expect("wrapped_file_key present");
    let raw = handle.reveal_bytes().expect("reveal wrapped_file_key");
    let wrapped = decode_wrapped_key(raw.as_slice());
    drop(raw);
    handle.close();
    unwrap_item_key_with(vik, vault.vault_id().as_uuid(), att_id.as_uuid(), &wrapped)
        .expect("unwrap attachment key")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_rotates_all_keys_reencrypts_items_and_attachments_with_cnsa2() {
    let tmp = TempDir::new().expect("tempdir");
    let hub = InMemoryRendezvousHub::new();
    let t0 = 1_767_052_800_000_u64;

    let alice = ArxiphVault::open(
        tmp.path().join("rot-alice.db"),
        VaultOpenOptions::new("Ops Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rot-alice", "ops_vault")),
    )
    .await
    .expect("open alice");
    let bob = ArxiphVault::open(
        tmp.path().join("rot-bob.db"),
        VaultOpenOptions::new("Ops Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rot-bob", "ops_vault")),
    )
    .await
    .expect("open bob");
    let carol = ArxiphVault::open(
        tmp.path().join("rot-carol.db"),
        VaultOpenOptions::new("Ops Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(test_pb_options("w3-rot-carol", "ops_vault")),
    )
    .await
    .expect("open carol");

    assert_eq!(alice.security_level().unwrap(), SecurityLevel::Cnsa2);
    configure_hub(&alice, &hub);
    configure_hub(&bob, &hub);
    configure_hub(&carol, &hub);

    // Populate two items + one attachment on Alice's CNSA 2.0 shared vault before eviction.
    let item1_id = ItemId::new_v7(t0, [0x41; 10]);
    let item2_id = ItemId::new_v7(t0 + 10, [0x42; 10]);
    for (id, title, pw) in [
        (item1_id, "Prod DB", "db-secret-alpha-1"),
        (item2_id, "Stripe API", "sk_live_rotation_test_2"),
    ] {
        let item = VaultItem::new(
            ItemMetadata::new(id, alice.vault_id(), ItemType::Login, title, t0),
            ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
                username: Some("ops@example.com".to_owned()),
                password: Some(SecretString::from(pw)),
                ..LoginItem::default()
            }))),
        )
        .expect("valid item");
        alice.put_item(&item, t0).await.expect("put item");
    }

    let att_bytes = b"prod-root-ca-private-cert-material";
    let att_meta = alice
        .put_attachment(
            item1_id,
            "prod-ca.pem",
            Some("application/x-pem-file"),
            &secret_bytes(att_bytes.to_vec()),
            t0 + 50,
        )
        .await
        .expect("put attachment");

    // Snapshot keys that an evicted member could have cached before eviction.
    let old_vik = read_vault_item_key_raw(&alice);
    let old_item1_key = read_item_key(&alice, &old_vik, item1_id);
    let old_att_key = read_attachment_key(&alice, &old_vik, att_meta.id);

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let responder = tokio::spawn(run_live_claim_responder(
        alice.privatebase().database().expect("alice db"),
        cancel_rx,
    ));

    let alice_mgr = SharedVaultManager::new(&alice);
    let bob_mgr = SharedVaultManager::new(&bob);
    let carol_mgr = SharedVaultManager::new(&carol);

    let invite_bob = alice_mgr
        .create_shared_vault_invite(ShareOptions::role(Role::Editor))
        .await
        .expect("create invite for bob");
    let bob_info = bob_mgr
        .accept_shared_vault_invite(&invite_bob, AcceptShareDestination::database("ops_vault"))
        .await
        .expect("bob accepts");
    let share_id = bob_info.id.to_hex();

    let invite_carol = alice_mgr
        .invite_member(&share_id, VaultRole::Editor, Some("Carol"))
        .await
        .expect("invite carol");
    let _ = carol_mgr
        .accept_shared_vault_invite(&invite_carol, AcceptShareDestination::database("ops_vault"))
        .await
        .expect("carol accepts");

    let _ = cancel_tx.send(true);
    let _ = responder.await;

    let members = alice_mgr.list_members(&share_id).expect("list members");
    assert_eq!(members.len(), 3);
    let non_local: Vec<_> = members.iter().filter(|m| !m.is_local).collect();
    let evicted_hex = non_local[0].member_id_hex.clone();
    let remaining_hex = non_local[1].member_id_hex.clone();

    let remaining_sk = RecipientSecretKey::from_seed_cnsa2(&[0x55; 32]);
    let evicted_sk = RecipientSecretKey::from_seed_cnsa2(&[0x66; 32]);
    let std_recipient_sk = RecipientSecretKey::from_seed_deterministic(&[0x67; 32]);
    let issuer_sk = VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x77; 32])
        .expect("CNSA 2.0 ML-DSA-87 issuer key");
    let std_issuer_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Standard, [0x78; 32])
            .expect("Standard hybrid issuer key");

    // A6 attack: CNSA 2.0 vault MUST refuse Standard X-Wing (0x01) recipient key and
    // Standard ML-DSA-65 + Ed25519 (0x01) signing key without mutating vault keys.
    assert!(
        alice_mgr
            .evict_member_and_rotate_keys(
                &share_id,
                &evicted_hex,
                &[(remaining_hex.clone(), std_recipient_sk.public_key())],
                &issuer_sk,
                t0 + 1_000,
            )
            .await
            .is_err(),
        "CNSA 2.0 eviction must refuse X-Wing (0x01) recipient key"
    );
    assert!(
        alice_mgr
            .evict_member_and_rotate_keys(
                &share_id,
                &evicted_hex,
                &[(remaining_hex.clone(), remaining_sk.public_key())],
                &std_issuer_sk,
                t0 + 2_000,
            )
            .await
            .is_err(),
        "CNSA 2.0 eviction must refuse Standard (0x01) signing key"
    );

    // A4 attack: passing `&[]` recipients while a remaining non-local member exists MUST fail closed.
    assert!(matches!(
        alice_mgr
            .evict_member_and_rotate_keys(&share_id, &evicted_hex, &[], &issuer_sk, t0 + 3_000)
            .await,
        Err(StoreError::Validation(_))
    ));

    // Refusal check: cannot issue a rotated key envelope to the evicted member.
    assert!(matches!(
        alice_mgr
            .evict_member_and_rotate_keys(
                &share_id,
                &evicted_hex,
                &[(evicted_hex.clone(), evicted_sk.public_key())],
                &issuer_sk,
                t0 + 5_000,
            )
            .await,
        Err(StoreError::Validation(_))
    ));

    // Register remaining member so `resolve_share_recipient_keys` also resolves cleanly.
    alice
        .register_participant(
            &EnrolledParticipant::new(
                remaining_hex.clone(),
                "Remaining Member",
                ParticipantKind::Member,
                remaining_sk.public_key(),
            ),
            t0 + 6_000,
        )
        .expect("register remaining member key");
    let resolved = alice
        .resolve_share_recipient_keys(&share_id, &evicted_hex)
        .expect("resolve remaining recipients");
    assert_eq!(resolved.len(), 1);

    // Perform eviction + VaultItemKey rotation + fresh ItemKey/attachment re-encryption.
    let report = alice_mgr
        .evict_member_and_rotate_keys(&share_id, &evicted_hex, &resolved, &issuer_sk, t0 + 10_000)
        .await
        .expect("evict and rotate keys");

    assert_eq!(report.security_level, SecurityLevel::Cnsa2);
    assert_eq!(report.wrap_alg_id, SHARED_VAULT_WRAP_ALG_MLKEM1024_V2);
    assert_eq!(report.signature_alg_id, 0x12);
    assert_eq!(report.previous_key_version, 1);
    assert_eq!(report.new_key_version, 2);
    assert_eq!(report.items_rewrapped, 2);
    assert_eq!(report.attachments_reencrypted, 1);
    assert_eq!(report.recipient_envelopes.len(), 1);

    // A4 verification: VaultItemKey, ItemKey, and AttachmentKey ALL rotated to fresh entropy.
    let new_vik = read_vault_item_key_raw(&alice);
    assert_ne!(old_vik, new_vik);
    let new_item1_key = read_item_key(&alice, &new_vik, item1_id);
    assert_ne!(
        old_item1_key, new_item1_key,
        "eviction must generate a fresh ItemKey (not re-wrap the old ItemKey)"
    );
    let new_att_key = read_attachment_key(&alice, &new_vik, att_meta.id);
    assert_ne!(
        old_att_key, new_att_key,
        "eviction must generate a fresh independent attachment key"
    );

    // Evicted member holding old_item1_key CANNOT decrypt post-eviction item payload.
    let loaded1 = alice
        .get_item(item1_id)
        .await
        .expect("get item1 after rotation");
    assert_eq!(loaded1.metadata.key_version, 2);
    let item1_id_str = item1_id.to_string();
    let payload_handle = alice
        .privatebase()
        .get_secret("vault_items", (&item1_id_str,), "payload_secret")
        .unwrap()
        .unwrap();
    let post_payload = decode_sealed(payload_handle.reveal_bytes().unwrap().as_slice());
    payload_handle.close();
    assert!(
        open_item(
            &old_item1_key,
            alice.vault_id().as_uuid(),
            item1_id.as_uuid(),
            loaded1.metadata.item_type,
            loaded1.metadata.rev,
            &post_payload,
        )
        .is_err(),
        "cached pre-eviction ItemKey must fail to decrypt post-eviction payload_secret"
    );

    // Evicted member holding old_att_key CANNOT decrypt post-eviction attachment blob,
    // while authorized vault reads exact original attachment bytes cleanly.
    let att_id_str = att_meta.id.to_string();
    let att_row = alice
        .privatebase()
        .query(
            "SELECT blob_ref FROM item_attachments WHERE id = ?1",
            (&att_id_str,),
        )
        .unwrap();
    let new_blob_ref = privatebase::blob_ref_from_sql_value(att_row.rows[0].get(0).unwrap())
        .expect("new blob_ref");
    let mut reader = alice
        .privatebase()
        .open_blob(&new_blob_ref, OpenBlobOptions::fail_fast())
        .unwrap();
    let mut raw_att = Vec::new();
    reader.read_to_end(&mut raw_att).unwrap();
    assert!(
        open_attachment_with_key(
            &old_att_key,
            alice.vault_id().as_uuid(),
            item1_id.as_uuid(),
            att_meta.id.as_uuid(),
            &decode_sealed(&raw_att),
        )
        .is_err(),
        "cached pre-eviction attachment key must fail to decrypt post-eviction attachment blob"
    );
    let decrypted_att = alice
        .read_attachment(item1_id, att_meta.id)
        .await
        .expect("read re-encrypted attachment");
    assert_eq!(decrypted_att.expose_secret(), att_bytes);

    // A4 verification: editing an item via `put_item` ALSO rotates ItemKey + wrapped_item_key.
    let mut edited = loaded1.clone();
    edited.metadata.title = "Prod DB (Rotated)".to_owned();
    alice
        .put_item(&edited, t0 + 20_000)
        .await
        .expect("update item after eviction");
    let post_edit_item1_key = read_item_key(&alice, &new_vik, item1_id);
    assert_ne!(
        new_item1_key, post_edit_item1_key,
        "put_item update must rotate ItemKey and persist fresh wrapped_item_key"
    );
    // Existing attachment stays readable after item edit because attachment key is independent.
    assert_eq!(
        alice
            .read_attachment(item1_id, att_meta.id)
            .await
            .expect("attachment readable after item edit")
            .expose_secret(),
        att_bytes
    );

    // A6 verification: CNSA 2.0 ML-KEM-1024 + ML-DSA-87 envelope persisted and verified.
    let env = &report.recipient_envelopes[0];
    assert_eq!(env.alg_id, SHARED_VAULT_WRAP_ALG_MLKEM1024_V2);
    assert_eq!(env.signature_alg_id, 0x12);
    assert_eq!(
        KEY_ROTATION_RECEIPT_DOMAIN,
        "Arxiph 2026 shared-vault key-rotation v2"
    );
    let issuer_vk = issuer_sk.verifying_key();
    let unwrapped_vik = SharedVaultManager::open_vault_key_envelope(
        env,
        &remaining_sk,
        SecurityLevel::Cnsa2,
        &issuer_vk,
    )
    .expect("remaining member unwraps CNSA 2.0 VaultItemKey");
    assert_eq!(unwrapped_vik, new_vik);
    assert!(
        SharedVaultManager::open_vault_key_envelope(
            env,
            &evicted_sk,
            SecurityLevel::Cnsa2,
            &issuer_vk,
        )
        .is_err()
    );

    let handoffs = alice.list_key_handoffs(Some(2)).expect("list handoffs");
    assert_eq!(handoffs.len(), 1);
    assert_eq!(handoffs[0].handoff_kind, "eviction_rotation");
    let persisted = alice
        .read_rotation_handoff_envelope(&handoffs[0].handoff_id)
        .expect("read persisted rotation handoff");
    assert_eq!(persisted, *env);

    // Self-signed envelope from an unpinned attacker key fails closed against the pinned issuer.
    let attacker_sk = VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0xaa; 32])
        .expect("attacker CNSA 2.0 signing key");
    let forged_env = arxiph_store::shared::seal_vault_key_envelope(
        SecurityLevel::Cnsa2,
        alice.vault_id(),
        2,
        &remaining_hex,
        &remaining_sk.public_key(),
        &old_vik,
        &attacker_sk,
    )
    .expect("seal forged envelope");
    assert!(
        SharedVaultManager::open_vault_key_envelope(
            &forged_env,
            &remaining_sk,
            SecurityLevel::Cnsa2,
            &issuer_vk,
        )
        .is_err(),
        "self-signed envelope from unpinned attacker must fail closed"
    );

    // Tampering with the ML-DSA-87 attestation fails closed.
    let mut bad_sig = env.clone();
    bad_sig.attestation.signature[0] ^= 0xff;
    assert!(
        SharedVaultManager::open_vault_key_envelope(
            &bad_sig,
            &remaining_sk,
            SecurityLevel::Cnsa2,
            &issuer_vk,
        )
        .is_err()
    );

    // Member count dropped from 3 to 2 on Alice.
    let members_after = alice_mgr
        .list_members(&share_id)
        .expect("members after eviction");
    assert_eq!(members_after.len(), 2);
    assert!(!members_after.iter().any(|m| m.member_id_hex == evicted_hex));

    detach_share_runtime(&alice.privatebase().database().expect("alice db"));
    detach_share_runtime(&bob.privatebase().database().expect("bob db"));
    detach_share_runtime(&carol.privatebase().database().expect("carol db"));
    carol.close().await;
    bob.close().await;
    alice.close().await;
}
