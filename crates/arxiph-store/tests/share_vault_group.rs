// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for atomic multi-vault [`VaultGroup`] locking and unlocking across
//! `personal.db` and one or more Shared Vaults backed by Private Base [`LockGroup`] (BP-21).

use std::sync::Arc;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::shared::{PERSONAL_VAULT_DB_NAME, VaultGroup};
use arxiph_store::{
    ArxiphVault, ItemType, SearchQuery, StoreError, VaultOpenOptions, VaultProfile, VaultStore,
};
use privatebase::{LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

const SHARED_MASTER_PW: &str = "atomic-vault-group-passphrase-2026!";

fn local_pb_options(key_slot: &str, db_name: &str) -> Options {
    Options::new()
        .database_name(db_name)
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true)
}

fn seed_item(vault: &ArxiphVault, seed: u8, title: &str, pw: &str, t0: u64) -> VaultItem {
    let id = ItemId::new_v7(t0, [seed; 10]);
    VaultItem::new(
        ItemMetadata::new(id, vault.vault_id(), ItemType::Login, title, t0),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("user@example.com".to_owned()),
            password: Some(SecretString::from(pw)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid item")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_group_locks_and_unlocks_personal_and_shared_atomically() {
    let tmp = TempDir::new().expect("tempdir");
    let t0 = 1_767_052_800_000_u64;

    let personal = Arc::new(
        ArxiphVault::open(
            tmp.path().join(PERSONAL_VAULT_DB_NAME),
            VaultOpenOptions::new("Personal")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::never())
                .with_privatebase_options(local_pb_options("w3-vg-personal", "personal")),
        )
        .await
        .expect("open personal vault"),
    );
    let shared = Arc::new(
        ArxiphVault::open(
            tmp.path().join("team-shared.db"),
            VaultOpenOptions::new("Team")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::never())
                .with_privatebase_options(local_pb_options("w3-vg-shared", "team_shared")),
        )
        .await
        .expect("open shared vault"),
    );
    // Vaults refuse all data access until they have a master password.
    personal
        .privatebase()
        .configure_master_password(SHARED_MASTER_PW)
        .expect("configure personal password");
    shared
        .privatebase()
        .configure_master_password(SHARED_MASTER_PW)
        .expect("configure shared password");

    let p_item = seed_item(&personal, 0x01, "Personal Bank", "personal-secret-1", t0);
    let s_item = seed_item(&shared, 0x02, "Team Prod", "shared-secret-2", t0);
    personal
        .put_item(&p_item, t0)
        .await
        .expect("put personal item");
    shared.put_item(&s_item, t0).await.expect("put shared item");

    assert_eq!(
        personal
            .search(&SearchQuery::default())
            .await
            .expect("hydrate personal search")
            .len(),
        1
    );
    assert_eq!(
        shared
            .search(&SearchQuery::default())
            .await
            .expect("hydrate shared search")
            .len(),
        1
    );
    assert_eq!(personal.search_index_len(), 1);
    assert_eq!(shared.search_index_len(), 1);

    let mut group =
        VaultGroup::new(Arc::clone(&personal), LockConfig::never()).expect("create VaultGroup");
    // Cannot register personal vault again as a shared vault.
    assert!(matches!(
        group.register_shared(Arc::clone(&personal)),
        Err(StoreError::Validation(_))
    ));

    group
        .register_shared(Arc::clone(&shared))
        .expect("register shared vault");
    assert_eq!(group.shared_vaults().len(), 1);
    assert_eq!(group.lock_group().member_count(), 2);

    // 1. Atomic lock_all locks both vaults and wipes both search indexes.
    let lock_report = group.lock_all().expect("lock_all");
    assert_eq!(lock_report.affected_vault_ids.len(), 2);
    assert!(
        lock_report
            .affected_vault_ids
            .contains(&personal.vault_id())
    );
    assert!(lock_report.affected_vault_ids.contains(&shared.vault_id()));
    assert!(lock_report.skipped_vault_ids.is_empty());

    assert!(personal.is_locked());
    assert!(shared.is_locked());
    assert_eq!(personal.search_index_len(), 0);
    assert_eq!(shared.search_index_len(), 0);

    assert!(matches!(
        personal.search(&SearchQuery::default()).await,
        Err(StoreError::Locked)
    ));
    assert!(matches!(
        shared.search(&SearchQuery::default()).await,
        Err(StoreError::Locked)
    ));

    // 2. Wrong password fails closed and leaves BOTH vaults locked.
    let wrong_pw = SecretString::from("wrong-passphrase-123");
    let wrong_err = group
        .unlock_all_with_password(&wrong_pw)
        .expect_err("wrong password must fail");
    assert_eq!(wrong_err.privatebase_code(), Some(7202));
    assert!(personal.is_locked());
    assert!(shared.is_locked());

    // 3. Correct password atomically unlocks both vaults; search indexes hydrate lazily on query.
    let ok_pw = SecretString::from(SHARED_MASTER_PW);
    let unlock_report = group
        .unlock_all_with_password(&ok_pw)
        .expect("unlock_all_with_password");
    assert_eq!(unlock_report.affected_vault_ids.len(), 2);
    assert!(unlock_report.skipped_vault_ids.is_empty());
    assert!(!personal.is_locked());
    assert!(!shared.is_locked());
    assert_eq!(
        personal
            .search(&SearchQuery::default())
            .await
            .expect("post-unlock personal search")
            .len(),
        1
    );
    assert_eq!(
        shared
            .search(&SearchQuery::default())
            .await
            .expect("post-unlock shared search")
            .len(),
        1
    );
    assert_eq!(personal.search_index_len(), 1);
    assert_eq!(shared.search_index_len(), 1);

    let loaded_shared = shared
        .get_item(s_item.metadata.id)
        .await
        .expect("read shared item after unlock");
    match loaded_shared.payload.content {
        ItemContent::Login(l) => assert_eq!(
            l.password.as_ref().map(ExposeSecret::expose_secret),
            Some("shared-secret-2")
        ),
        other => panic!("expected Login, got {other:?}"),
    }

    // 4. Unregistering detaches the shared vault from LockGroup cleanly.
    let removed = group.unregister_shared(shared.vault_id());
    assert!(removed.is_some());
    assert!(group.shared_vaults().is_empty());
    assert_eq!(group.lock_group().member_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_group_rolls_back_partial_unlock_to_prevent_mixed_sessions() {
    let tmp = TempDir::new().expect("tempdir");

    let personal = Arc::new(
        ArxiphVault::open(
            tmp.path().join(PERSONAL_VAULT_DB_NAME),
            VaultOpenOptions::new("Personal")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::never())
                .with_privatebase_options(local_pb_options("w3-vg-mix-p", "personal")),
        )
        .await
        .expect("open personal"),
    );
    let shared = Arc::new(
        ArxiphVault::open(
            tmp.path().join("team-mix.db"),
            VaultOpenOptions::new("Team")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::never())
                .with_privatebase_options(local_pb_options("w3-vg-mix-s", "team_mix")),
        )
        .await
        .expect("open shared"),
    );

    // Configure DIFFERENT passwords on personal vs shared so a sweep unlocks personal but fails
    // on shared; VaultGroup must immediately re-lock personal so no mixed session exists.
    personal
        .privatebase()
        .configure_master_password("password-alpha-only!")
        .expect("configure personal pw");
    shared
        .privatebase()
        .configure_master_password("password-beta-different!")
        .expect("configure shared pw");

    let mut group =
        VaultGroup::new(Arc::clone(&personal), LockConfig::never()).expect("create group");
    group
        .register_shared(Arc::clone(&shared))
        .expect("register shared");

    let locked = group.lock_all().expect("lock both");
    assert_eq!(locked.affected_vault_ids.len(), 2);
    assert!(personal.is_locked() && shared.is_locked());

    let err = group
        .unlock_all_with_password(&SecretString::from("password-alpha-only!"))
        .expect_err("mismatched password across vaults must fail atomically");
    assert_eq!(err.privatebase_code(), Some(7202));
    assert!(
        personal.is_locked(),
        "personal vault must be rolled back to locked state to avoid mixed session"
    );
    assert!(shared.is_locked());
}
