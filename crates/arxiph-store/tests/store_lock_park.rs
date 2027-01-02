// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault lock, RAM key eviction, `SecretHandle` invalidation (`E7201`), search index
//! wipe, and `ReceiveAndPark` spooling tests (BP-15 Done-When #2).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::{
    ArxiphVault, ItemChangeEvent, ItemType, SearchQuery, StoreError, VaultOpenOptions,
    VaultProfile, VaultStore,
};
use privatebase::sync_engine::app_lock::PARK_ENTRY_FILE_EXT_V2;
use privatebase::{
    LockConfig, LockState, LockedSyncMode, Options, ParkState, PrivateBase, QueryRowExt as _,
    QuickstartKeystore, error_code,
};
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "correct-horse-battery-staple-bp15!";

fn p2p_test_pb_options(key_slot: &str) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr("127.0.0.1:0".parse().expect("loopback addr"))
        .lan_discovery(false)
        .ephemeral(true)
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn parked_batch_files(db_path: &Path) -> Vec<PathBuf> {
    let dir = suffixed(db_path, ".privatebase-parked");
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(PARK_ENTRY_FILE_EXT_V2))
        })
        .collect()
}

async fn wait_until(label: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(pred(), "timed out waiting for {label}");
}

fn item_and_meta_synced(vault: &ArxiphVault, item_id: ItemId) -> bool {
    let pb = vault.privatebase();
    let Some(_vault_id_str) = pb
        .query("SELECT vault_id FROM vault_meta LIMIT 1", ())
        .ok()
        .and_then(|r| {
            r.rows
                .first()
                .and_then(|row| row.as_str(0))
                .map(str::to_owned)
        })
    else {
        return false;
    };
    let has_meta_key = pb
        .get_secret(
            "vault_meta",
            (arxiph_store::VAULT_META_SINGLETON_KEY,),
            "vault_item_key",
        )
        .ok()
        .flatten()
        .is_some_and(|h| {
            let ok = h.reveal_bytes().is_ok_and(|b| !b.is_empty());
            h.close();
            ok
        });
    if !has_meta_key {
        return false;
    }
    let id_str = item_id.to_string();
    let has_item = pb
        .query("SELECT id FROM vault_items WHERE id = ?1", (&id_str,))
        .is_ok_and(|r| !r.rows.is_empty());
    if !has_item {
        return false;
    }
    let has_secret = |col: &str| {
        pb.get_secret("vault_items", (&id_str,), col)
            .ok()
            .flatten()
            .is_some_and(|h| {
                let ok = h.reveal_bytes().is_ok_and(|b| !b.is_empty());
                h.close();
                ok
            })
    };
    has_secret("wrapped_item_key") && has_secret("payload_secret")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_evicts_keys_invalidates_secret_handles_and_wipes_search_index() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("lock-evict.db");
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot("bp15-lock-evict")
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    let vault = ArxiphVault::open(
        &db_path,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(
                LockConfig::never().locked_sync_mode(LockedSyncMode::receive_and_park_default()),
            )
            .with_privatebase_options(pb_opts),
    )
    .await
    .expect("open vault");
    // A vault refuses all data access until it has a master password.
    vault
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure master password");

    let t0 = 1_767_052_800_000_u64;
    let item_id = ItemId::new_v7(t0, [0x21; 10]);
    let item = VaultItem::new(
        ItemMetadata::new(item_id, vault.vault_id(), ItemType::Login, "Secret App", t0),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice".to_owned()),
            password: Some(SecretString::from("eviction-proof-password")),
            ..LoginItem::default()
        }))),
    )
    .expect("valid item");
    vault.put_item(&item, t0).await.expect("put item");

    // Ensure search index is populated and capture a live SecretHandle before lock.
    let pre_hits = vault
        .search(&SearchQuery {
            text: "secret".to_owned(),
            ..SearchQuery::default()
        })
        .await
        .expect("pre-lock search");
    assert_eq!(pre_hits.len(), 1);
    assert_eq!(vault.search_index_len(), 1);

    let item_id_str = item_id.to_string();
    let handle = vault
        .privatebase()
        .get_secret("vault_items", (&item_id_str,), "password_secret")
        .expect("get_secret before lock")
        .expect("password_secret present");
    assert!(handle.is_valid());
    assert_eq!(
        handle.reveal_text().expect("reveal before lock").as_str(),
        "eviction-proof-password"
    );

    let mut events = vault.subscribe_changes().expect("subscribe changes");

    // Lock the password-protected vault.
    let lock_ev = vault.lock().expect("lock vault");
    assert_eq!(lock_ev.state, LockState::Locked);
    assert!(vault.is_locked());

    // 1. In-memory search index is immediately wiped on lock.
    assert_eq!(vault.search_index_len(), 0);

    // 2. Pre-lock SecretHandle is invalidated with E7201.
    assert!(!handle.is_valid());
    let err = handle
        .reveal_text()
        .expect_err("SecretHandle::reveal_text must fail with E7201 after lock");
    assert_eq!(error_code(&err), 7201);
    assert!(matches!(
        StoreError::from_privatebase(err),
        StoreError::SecretHandleInvalidated
    ));

    // 3. Vault reads/searches fail closed with StoreError::Locked (E7200).
    let get_err = vault
        .get_item(item_id)
        .await
        .expect_err("get_item while locked");
    assert!(matches!(get_err, StoreError::Locked));
    assert_eq!(get_err.privatebase_code(), Some(7200));

    let search_err = vault
        .search(&SearchQuery::default())
        .await
        .expect_err("search while locked");
    assert!(matches!(search_err, StoreError::Locked));

    // 4. VaultLocked broadcast arrived.
    let mut saw_locked = false;
    while let Ok(ev) = events.try_recv() {
        if matches!(ev, ItemChangeEvent::VaultLocked) {
            saw_locked = true;
        }
    }
    assert!(saw_locked, "expected ItemChangeEvent::VaultLocked");

    // 5. Unlocking restores access and rebuilds search index.
    let unlock_ev = vault
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock with master password");
    assert_eq!(unlock_ev.state, LockState::Unlocked);
    assert!(!vault.is_locked());

    let loaded = vault
        .get_item(item_id)
        .await
        .expect("get item after unlock");
    match loaded.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("eviction-proof-password")
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }
    assert_eq!(vault.search_index_len(), 1);

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_and_park_spools_ciphertexts_while_locked_and_applies_on_unlock() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let path_a = dir_a.path().join("a.db");
    let path_b = dir_b.path().join("b.db");

    let vault_a = ArxiphVault::open(
        &path_a,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_test_pb_options("bp15-park-a")),
    )
    .await
    .expect("open vault A");

    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = std::sync::Arc::new(
        PrivateBase::join_with(&path_b, invite, p2p_test_pb_options("bp15-park-b"))
            .await
            .expect("join B"),
    );
    let vault_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Desktop).expect("wrap vault B");
    // A joined vault refuses all data access until it has a master password.
    vault_b
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure password on B");

    // Seed an initial item on A and wait for B to receive vault_meta + seed item.
    let t0 = 1_767_052_800_000_u64;
    let seed_id = ItemId::new_v7(t0, [0x30; 10]);
    let seed_item = VaultItem::new(
        ItemMetadata::new(
            seed_id,
            vault_a.vault_id(),
            ItemType::Login,
            "Seed Login",
            t0,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("seed@example.com".to_owned()),
            password: Some(SecretString::from("seed-pw")),
            ..LoginItem::default()
        }))),
    )
    .expect("valid seed");
    vault_a
        .put_item(&seed_item, t0)
        .await
        .expect("put seed on A");

    wait_until("seed item synced to B", Duration::from_secs(20), || {
        item_and_meta_synced(&vault_b, seed_id)
    })
    .await;

    // Configure ReceiveAndPark on B with a fast poll interval, then lock B.
    let mut park_cfg = vault_b.privatebase().park_config();
    park_cfg.fetch_poll_interval = Duration::from_millis(250);
    vault_b
        .privatebase()
        .set_park_config(park_cfg)
        .expect("set park config on B");
    vault_b
        .privatebase()
        .set_lock_config(
            LockConfig::never().locked_sync_mode(LockedSyncMode::receive_and_park_default()),
        )
        .expect("enable ReceiveAndPark on B");

    vault_b.lock().expect("lock B in ReceiveAndPark mode");
    assert!(vault_b.is_locked());
    assert_eq!(
        vault_b.privatebase().park_status().state,
        ParkState::Parking
    );

    // While B is locked, A writes a new item with a distinct secret needle.
    let needle = "parked-secret-password-bp15-xyz";
    let parked_id = ItemId::new_v7(t0 + 500, [0x31; 10]);
    let parked_item = VaultItem::new(
        ItemMetadata::new(
            parked_id,
            vault_a.vault_id(),
            ItemType::Login,
            "Arrived While Locked",
            t0 + 500,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("locked-sync@example.com".to_owned()),
            password: Some(SecretString::from(needle)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid parked item");
    vault_a
        .put_item(&parked_item, t0 + 500)
        .await
        .expect("put parked item on A");

    // Wait for B to spool the sealed batch while locked.
    wait_until("B spools parked batch", Duration::from_secs(20), || {
        vault_b.privatebase().park_status().parked_count >= 1
    })
    .await;

    let files = parked_batch_files(&path_b);
    assert!(!files.is_empty(), "expected parked batch files on disk");
    for file in &files {
        let raw = fs::read(file).expect("read parked file");
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "parked batch file must contain ciphertext only, never plaintext"
        );
    }

    // Unlock B: parked batches drain immediately and the item decrypts cleanly.
    vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock B");

    wait_until("parked item applied on B", Duration::from_secs(15), || {
        item_and_meta_synced(&vault_b, parked_id)
    })
    .await;

    let loaded = vault_b
        .get_item(parked_id)
        .await
        .expect("decrypt parked item on B after unlock");
    match loaded.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some(needle)
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }

    vault_b.close().await;
    vault_a.close().await;
}
