// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for member eviction, `VaultItemKey` rotation (`key_version + 1`),
//! per-item `wrapped_item_key` re-wrapping, and post-quantum X-Wing + ML-DSA-65/Ed25519
//! [`PqVaultKeyEnvelope`] handoff verification (BP-21).

use std::sync::Arc;
use std::time::Duration;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::VaultItemKey;
use arxiph_crypto::recipient::RecipientSecretKey;
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_crypto::signature::{TaggedVerifyingKey, signing_key_from_seeds_deterministic};
use arxiph_store::shared::{
    KEY_ROTATION_RECEIPT_DOMAIN, SHARED_VAULT_WRAP_ALG_XWING_V1, SharedVaultManager, VaultRole,
};
use arxiph_store::{ArxiphVault, ItemType, StoreError, VaultOpenOptions, VaultProfile, VaultStore};
use privatebase::roles::Role;
use privatebase::shares::{AcceptShareDestination, ShareOptions};
use privatebase::sync_engine::share::setup::{
    InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
    detach_share_runtime, run_live_claim_responder,
};
use privatebase::{LockConfig, Options, QueryRowExt as _, QuickstartKeystore};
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
    let vault_id_str = vault.vault_id().to_string();
    let handle = vault
        .privatebase()
        .get_secret("vault_meta", (&vault_id_str,), "vault_item_key")
        .expect("read vault_item_key")
        .expect("vault_item_key present");
    let raw = handle.reveal_bytes().expect("reveal vault_item_key");
    let vik = VaultItemKey::try_from_slice(raw.as_slice()).expect("valid 32-byte key");
    drop(raw);
    handle.close();
    vik
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_rotates_vault_item_key_rewraps_all_items_and_attests_pq_envelopes() {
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

    configure_hub(&alice, &hub);
    configure_hub(&bob, &hub);
    configure_hub(&carol, &hub);

    // Populate two items on Alice's shared vault before eviction.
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

    let old_vik = read_vault_item_key_raw(&alice);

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

    let remaining_sk = RecipientSecretKey::from_seed_deterministic(&[0x55; 32]);
    let evicted_sk = RecipientSecretKey::from_seed_deterministic(&[0x66; 32]);
    let issuer_sk = signing_key_from_seeds_deterministic([0x77; 32], [0x88; 32])
        .expect("issuer hybrid signing key");

    // Refusal check: cannot issue a rotated key envelope to the evicted member.
    let bad_err = alice_mgr
        .evict_member_and_rotate_keys(
            &share_id,
            &evicted_hex,
            &[(evicted_hex.clone(), evicted_sk.public_key())],
            &issuer_sk,
            t0 + 5_000,
        )
        .await
        .expect_err("must refuse wrapping rotated key to evicted member");
    assert!(matches!(bad_err, StoreError::Validation(_)));

    // Perform eviction + VaultItemKey rotation + item key re-wrapping.
    let report = alice_mgr
        .evict_member_and_rotate_keys(
            &share_id,
            &evicted_hex,
            &[(remaining_hex.clone(), remaining_sk.public_key())],
            &issuer_sk,
            t0 + 10_000,
        )
        .await
        .expect("evict and rotate keys");

    assert_eq!(report.share_id, share_id);
    assert_eq!(report.removed_member_id_hex, evicted_hex);
    assert_eq!(report.previous_key_version, 1);
    assert_eq!(report.new_key_version, 2);
    assert_eq!(report.items_rewrapped, 2);
    assert_eq!(report.recipient_envelopes.len(), 1);
    assert!(report.pb_removal_summary.contains(&evicted_hex));

    // Verify vault_meta.key_version and vault_items.key_version incremented to 2.
    let new_vik = read_vault_item_key_raw(&alice);
    assert_ne!(
        old_vik, new_vik,
        "VaultItemKey must rotate to fresh entropy"
    );

    let meta_ver = alice
        .privatebase()
        .query("SELECT key_version FROM vault_meta LIMIT 1", ())
        .expect("query vault_meta")
        .rows[0]
        .as_i64(0);
    assert_eq!(meta_ver, Some(2));

    // Verify all existing items still decrypt cleanly under the rotated VaultItemKey.
    let loaded1 = alice
        .get_item(item1_id)
        .await
        .expect("get item1 after rotation");
    let loaded2 = alice
        .get_item(item2_id)
        .await
        .expect("get item2 after rotation");
    assert_eq!(loaded1.metadata.key_version, 2);
    assert_eq!(loaded2.metadata.key_version, 2);
    match loaded1.payload.content {
        ItemContent::Login(l) => assert_eq!(
            l.password.as_ref().map(ExposeSecret::expose_secret),
            Some("db-secret-alpha-1")
        ),
        other => panic!("expected Login, got {other:?}"),
    }
    match loaded2.payload.content {
        ItemContent::Login(l) => assert_eq!(
            l.password.as_ref().map(ExposeSecret::expose_secret),
            Some("sk_live_rotation_test_2")
        ),
        other => panic!("expected Login, got {other:?}"),
    }

    // Verify the X-Wing + ML-DSA-65/Ed25519 PQ envelope opens for the remaining member and
    // yields the exact rotated VaultItemKey.
    let env = &report.recipient_envelopes[0];
    assert_eq!(env.alg_id, SHARED_VAULT_WRAP_ALG_XWING_V1);
    assert_eq!(env.vault_id, alice.vault_id());
    assert_eq!(env.key_version, 2);
    assert_eq!(env.recipient_member_id_hex, remaining_hex);
    assert_eq!(
        KEY_ROTATION_RECEIPT_DOMAIN,
        "Arxiph 2026 shared-vault key-rotation v1"
    );

    let issuer_vk = TaggedVerifyingKey::from_hybrid(issuer_sk.verifying_key().clone())
        .expect("issuer tagged verifying key");

    let unwrapped_vik =
        SharedVaultManager::open_vault_key_envelope(env, &remaining_sk, &issuer_vk)
            .expect("remaining member unwraps rotated VaultItemKey");
    assert_eq!(unwrapped_vik, new_vik);

    // Self-signed envelope from an unpinned attacker key fails closed.
    let attacker_sk = signing_key_from_seeds_deterministic([0xaa; 32], [0xbb; 32])
        .expect("attacker hybrid signing key");
    let forged_env = arxiph_store::shared::seal_vault_key_envelope(
        alice.vault_id(),
        2,
        &remaining_hex,
        &remaining_sk.public_key(),
        &old_vik,
        &attacker_sk,
    )
    .expect("seal forged envelope");
    assert!(
        SharedVaultManager::open_vault_key_envelope(&forged_env, &remaining_sk, &issuer_vk)
            .is_err(),
        "self-signed envelope from unpinned attacker must fail closed"
    );

    // Evicted member cannot unwrap the envelope.
    assert!(SharedVaultManager::open_vault_key_envelope(env, &evicted_sk, &issuer_vk).is_err());

    // Tampering with ML-DSA-65 or Ed25519 signature fails closed.
    let mut bad_ml = env.clone();
    bad_ml.attestation.signature.ml_dsa_65[0] ^= 0xff;
    assert!(
        SharedVaultManager::open_vault_key_envelope(&bad_ml, &remaining_sk, &issuer_vk).is_err()
    );

    let mut bad_ed = env.clone();
    bad_ed.attestation.signature.ed25519[0] ^= 0xff;
    assert!(
        SharedVaultManager::open_vault_key_envelope(&bad_ed, &remaining_sk, &issuer_vk).is_err()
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
