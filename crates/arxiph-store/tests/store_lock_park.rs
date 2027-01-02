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
    let Some(vault_id_str) = pb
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
        .get_secret("vault_meta", (&vault_id_str,), "vault_item_key")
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

    // 5. Unlocking restores access without blocking on eager index rebuild; first search
    //    hydrates the in-RAM search index lazily.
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
    let post_hits = vault
        .search(&SearchQuery {
            text: "secret".to_owned(),
            ..SearchQuery::default()
        })
        .await
        .expect("post-unlock search");
    assert_eq!(post_hits.len(), 1);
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

/// Group captured changes from `db_a` into `RemoteTransaction`s for building real PQ-signed
/// parked batches (`ORCHPK02`) without weakening any cryptographic verification.
fn group_captured_for_peer(
    captured: Vec<sqlite_change_capture::CapturedChange>,
    origin_device: privatebase::sync_engine::DeviceId,
) -> Vec<privatebase::sync_engine::RemoteTransaction> {
    use std::collections::BTreeMap;

    let mut by_tx: BTreeMap<i64, privatebase::sync_engine::RemoteTransaction> = BTreeMap::new();
    for cc in captured {
        if cc.change.clock.hlc.device_id != origin_device {
            continue;
        }
        let tx =
            by_tx
                .entry(cc.tx_id)
                .or_insert_with(|| privatebase::sync_engine::RemoteTransaction {
                    tx_id: cc.tx_id,
                    origin_device,
                    changes: Vec::new(),
                    deletes: Vec::new(),
                });
        if cc.change.clock.causal_length.is_deleted() {
            tx.deletes.push(crdt_merge::RemoteRowDelete {
                table: cc.change.table,
                pk: cc.change.pk,
                causal_length: cc.change.clock.causal_length,
                delete_clock: cc.change.clock.hlc,
            });
        } else {
            tx.changes.push(cc.change);
        }
    }
    by_tx.into_values().collect()
}

/// Build one cryptographically valid, PQ-signed (`SignedPeerSessionHeader`) and AEAD-sealed
/// (`SealedSyncBatch`) `ParkedBatchRecordV2` from `vault_a`'s newly captured writes.
fn seal_parked_batch_from_peer(
    vault_a: &ArxiphVault,
    after_capture_seq: &mut i64,
    batch_seq: u64,
    received_unix_ms: u64,
) -> privatebase::sync_engine::app_lock::ParkedBatchRecordV2 {
    use std::collections::BTreeMap;

    use privatebase::sync_engine::EngineDatabaseAccess as _;
    use privatebase::sync_engine::EngineKeyRing as _;
    use privatebase::sync_engine::app_lock::ParkedBatchRecordV2;
    use privatebase::sync_engine::{
        DATA_FORMAT_VERSION_CURRENT, LiveChangeBatchPayload, NegotiatedVersions,
        PARK_FETCH_WIRE_VERSION_V1, PeerId, SessionHeaderBinding, WIRE_PROTOCOL_VERSION_CURRENT,
        compute_park_transcript_hash, seal_live_batch, sign_peer_session_header,
        summarize_membership_head,
    };

    let db_a = vault_a
        .privatebase()
        .database()
        .expect("unlocked peer A database");
    let ring_a = db_a.key_ring();
    let captured = db_a
        .export_changes_since(*after_capture_seq, 10_000)
        .expect("export_changes_since on A");
    assert!(
        !captured.is_empty(),
        "expected captured changes for batch {batch_seq}"
    );
    *after_capture_seq = captured.last().map_or(*after_capture_seq, |c| c.seq);
    let txs = group_captured_for_peer(captured, db_a.local_device_id());
    assert!(
        !txs.is_empty(),
        "expected transactions for batch {batch_seq}"
    );

    let key_gen = ring_a.current_key_generation();
    let db_key = ring_a
        .database_data_key(db_a.database_id(), key_gen)
        .expect("database_data_key");
    let payload = LiveChangeBatchPayload {
        data_format_version: DATA_FORMAT_VERSION_CURRENT,
        database_id: db_a.database_id(),
        sender_device_id: db_a.local_device_id(),
        key_generation: key_gen,
        transactions: txs,
        relayed_proofs: Vec::new(),
    };
    let membership_log = ring_a.membership_log().expect("membership_log");
    let head_summary = summarize_membership_head(db_a.storage_id(), &membership_log, key_gen)
        .expect("summarize_membership_head");
    let kp_a = ring_a.device_keypair().expect("device keypair");
    let binding = SessionHeaderBinding {
        initiator_nonce: [(batch_seq as u8).wrapping_add(1).max(1); 32],
        responder_nonce: [(batch_seq as u8).wrapping_add(2).max(1); 32],
        sender_peer_id: PeerId([0xA1; 32]),
        receiver_peer_id: PeerId([0xB2; 32]),
        negotiated_versions: NegotiatedVersions {
            wire_version: PARK_FETCH_WIRE_VERSION_V1,
            data_format_version: DATA_FORMAT_VERSION_CURRENT,
        },
    };
    let header = sign_peer_session_header(
        db_a.storage_id(),
        &kp_a,
        BTreeMap::from([(db_a.database_id(), batch_seq)]),
        head_summary.head_hash,
        head_summary.log_len,
        key_gen,
        binding,
    )
    .expect("sign_peer_session_header");
    let park_transcript = compute_park_transcript_hash(&header);
    let sealed = seal_live_batch(
        WIRE_PROTOCOL_VERSION_CURRENT,
        db_a.storage_id(),
        batch_seq,
        &db_key,
        ring_a.aead_algorithm(),
        &payload,
        &park_transcript,
    )
    .expect("seal_live_batch");

    let session_header_bytes = postcard::to_allocvec(&header).expect("encode header");
    let sealed_batch_bytes = postcard::to_allocvec(&sealed).expect("encode sealed batch");
    let batch_digest = *blake3::hash(&sealed_batch_bytes).as_bytes();

    ParkedBatchRecordV2 {
        receive_seq: 0,
        received_unix_ms,
        source_device_id: db_a.local_device_id(),
        database_id: db_a.database_id(),
        wire_version: sealed.wire_version,
        batch_seq,
        key_generation: key_gen,
        batch_digest,
        session_header_bytes,
        sealed_batch_bytes,
    }
}

/// Helper: create a paired `(vault_a, vault_b)` where `vault_b` has `MASTER_PASSWORD`
/// (`KdfProfile::MobileLowMemory`), has received `vault_meta` + one seed item from `vault_a`,
/// and returns `(dir_a, dir_b, vault_a, vault_b, capture_cursor_on_a)`.
async fn open_paired_vaults_for_park_backlog(
    slot_prefix: &str,
) -> (TempDir, TempDir, ArxiphVault, ArxiphVault, i64) {
    use privatebase::sync_engine::EngineDatabaseAccess as _;

    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let path_a = dir_a.path().join("a.db");
    let path_b = dir_b.path().join("b.db");

    let vault_a = ArxiphVault::open(
        &path_a,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Mobile)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_test_pb_options(&format!("{slot_prefix}-a"))),
    )
    .await
    .expect("open vault A");

    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = std::sync::Arc::new(
        PrivateBase::join_with(
            &path_b,
            invite,
            p2p_test_pb_options(&format!("{slot_prefix}-b")),
        )
        .await
        .expect("join B"),
    );
    let vault_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Mobile).expect("wrap vault B");
    vault_b
        .privatebase()
        .configure_master_password_with(MASTER_PASSWORD, privatebase::KdfProfile::MobileLowMemory)
        .expect("configure password on B");
    vault_b.on_unlocked().expect("init B unlocked");

    let t0 = 1_767_052_800_000_u64;
    let seed_id = ItemId::new_v7(t0, [0x40; 10]);
    let seed_item = VaultItem::new(
        ItemMetadata::new(
            seed_id,
            vault_a.vault_id(),
            ItemType::Login,
            "Seed Item",
            t0,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("seed@example.com".to_owned()),
            password: Some(SecretString::from("seed-pw")),
            ..LoginItem::default()
        }))),
    )
    .expect("valid seed");
    vault_a.put_item(&seed_item, t0).await.expect("put seed");

    wait_until("seed synced to B", Duration::from_secs(20), || {
        item_and_meta_synced(&vault_b, seed_id)
    })
    .await;

    // Stop P2P sync before manually seeding deterministic parked batches so live sync does not
    // deliver the 250 test items out of band while we test the parked-queue drain path.
    vault_a.stop_sync().await.expect("stop sync A");
    vault_b.stop_sync().await.expect("stop sync B");

    let db_a = vault_a.privatebase().database().expect("db A");
    let after_seq = db_a
        .export_changes_since(0, 100_000)
        .expect("export baseline on A")
        .last()
        .map_or(0, |c| c.seq);

    vault_b
        .privatebase()
        .set_lock_config(
            LockConfig::never().locked_sync_mode(LockedSyncMode::receive_and_park_default()),
        )
        .expect("enable ReceiveAndPark on B");

    (dir_a, dir_b, vault_a, vault_b, after_seq)
}

async fn enqueue_parked_items(
    vault_a: &ArxiphVault,
    vault_b: &ArxiphVault,
    after_seq: &mut i64,
    start_batch_seq: u64,
    count: usize,
) -> Vec<ItemId> {
    let park_store = vault_b.lock_controller().park_store();
    let base_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(1_767_052_800_000);
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let idx = u64::try_from(i).unwrap_or(0);
        let ts = base_ts.saturating_add(idx);
        let mut rand = [0u8; 10];
        let bseq = start_batch_seq + idx;
        rand[..8].copy_from_slice(&bseq.to_be_bytes());
        rand[8] = 0x55;
        rand[9] = 0xAA;
        let item_id = ItemId::new_v7(ts, rand);
        let item = VaultItem::new(
            ItemMetadata::new(
                item_id,
                vault_a.vault_id(),
                ItemType::Login,
                format!("Parked Item #{bseq}"),
                ts,
            ),
            ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
                username: Some(format!("user{bseq}@example.com")),
                password: Some(SecretString::from(format!("secret-pass-{bseq}"))),
                ..LoginItem::default()
            }))),
        )
        .expect("valid parked login");
        vault_a
            .put_item(&item, ts)
            .await
            .expect("put item on A for parked batch");
        let record = seal_parked_batch_from_peer(vault_a, after_seq, bseq, ts);
        let outcome = park_store
            .append_batch(record, ts)
            .expect("append parked batch to B");
        assert!(
            matches!(
                outcome,
                privatebase::sync_engine::app_lock::ParkAppendOutcome::Parked { .. }
            ),
            "expected Parked outcome for batch {bseq}, got {outcome:?}"
        );
        ids.push(item_id);
    }
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlock_returns_before_250_parked_updates_drain_and_drains_in_background() {
    const BACKLOG: usize = 250;
    let (_dir_a, _dir_b, vault_a, vault_b, mut after_seq) =
        open_paired_vaults_for_park_backlog("bp-park-250").await;

    vault_b.lock().expect("lock B before parking backlog");
    assert!(vault_b.is_locked());

    let ids = enqueue_parked_items(&vault_a, &vault_b, &mut after_seq, 1, BACKLOG).await;
    assert_eq!(
        vault_b.park_status().parked_count,
        BACKLOG as u64,
        "expected 250 parked updates before unlock"
    );

    // Unlock must return immediately after key derivation & DB open without waiting for all 250
    // PQ-signed parked batches to verify and apply.
    vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock B with 250 parked batches");
    assert!(!vault_b.is_locked());

    let remaining_immediately_after_unlock = vault_b.park_status().parked_count;
    assert!(
        remaining_immediately_after_unlock > 0,
        "unlock must return before the 250-batch drain finishes (observed remaining={remaining_immediately_after_unlock})"
    );

    // The background drainer must drain the entire queue to 0 without blocking unlock or
    // requiring a restart.
    wait_until(
        "250 parked updates drained in background",
        Duration::from_secs(60),
        || vault_b.park_status().parked_count == 0,
    )
    .await;

    // Spot-check first, middle, and last items decrypted cleanly from the drained batches.
    for &idx in &[0usize, BACKLOG / 2, BACKLOG - 1] {
        let loaded = vault_b
            .get_item(ids[idx])
            .await
            .expect("decrypt drained item");
        let bseq = idx + 1;
        match loaded.payload.content {
            ItemContent::Login(l) => {
                assert_eq!(
                    l.password.as_ref().map(ExposeSecret::expose_secret),
                    Some(format!("secret-pass-{bseq}").as_str())
                );
            }
            other => panic!("expected Login, got {other:?}"),
        }
    }

    // Also verify a batch that lands in `ParkStore` while the vault is ALREADY unlocked (e.g.
    // after a transient error or stop race) drains automatically in the background too!
    let extra_ids = enqueue_parked_items(&vault_a, &vault_b, &mut after_seq, 500, 3).await;
    vault_b.trigger_park_drain();
    wait_until(
        "residual parked batches drained while unlocked",
        Duration::from_secs(15),
        || vault_b.park_status().parked_count == 0 && item_and_meta_synced(&vault_b, extra_ids[2]),
    )
    .await;

    vault_b.close().await;
    vault_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlock_latency_unaffected_by_250_parked_backlog() {
    const BACKLOG: usize = 250;
    let (_dir_a, _dir_b, vault_a, vault_b, mut after_seq) =
        open_paired_vaults_for_park_backlog("bp-park-timing").await;

    // Warm-up lock/unlock so SQLite page tables and CPU frequency are steady.
    vault_b.lock().expect("warmup lock");
    vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("warmup unlock");

    // 1. Baseline unlock with 0 parked updates.
    vault_b.lock().expect("baseline lock");
    assert_eq!(vault_b.park_status().parked_count, 0);
    let baseline_start = std::time::Instant::now();
    vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("baseline unlock");
    let baseline_elapsed = baseline_start.elapsed();

    // 2. Unlock with a 250-entry parked backlog.
    vault_b.lock().expect("backlog lock");
    let _ids = enqueue_parked_items(&vault_a, &vault_b, &mut after_seq, 1, BACKLOG).await;
    assert_eq!(vault_b.park_status().parked_count, BACKLOG as u64);

    let backlog_start = std::time::Instant::now();
    vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("backlog unlock");
    let backlog_elapsed = backlog_start.elapsed();
    let remaining_at_return = vault_b.park_status().parked_count;

    // Wait for the background drain to finish and time how long the full 250-batch drain takes.
    wait_until(
        "250-batch background drain completes",
        Duration::from_secs(60),
        || vault_b.park_status().parked_count == 0,
    )
    .await;
    let full_drain_elapsed = backlog_start.elapsed();

    assert!(
        remaining_at_return > 0,
        "unlock returned only after drain finished (remaining={remaining_at_return})"
    );
    // Staging via O(1) rename adds sub-millisecond overhead regardless of backlog size; allow
    // generous scheduling slack so shared CI hosts never flake while catching synchronous drains.
    let max_allowed = baseline_elapsed
        .saturating_mul(3)
        .max(baseline_elapsed + Duration::from_millis(500));
    assert!(
        backlog_elapsed <= max_allowed,
        "unlock with {BACKLOG} parked entries ({backlog_elapsed:?}) should stay close to baseline ({baseline_elapsed:?}); full drain took {full_drain_elapsed:?}"
    );

    vault_b.close().await;
    vault_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_parked_changes_drain_continuously_in_background_while_unlocked() {
    use privatebase::sync_engine::EngineDatabaseAccess as _;

    let tmp_a = TempDir::new().expect("tempdir A");
    let tmp_b = TempDir::new().expect("tempdir B");
    let path_a = tmp_a.path().join("sqlite-parked-src.db");
    let path_b = tmp_b.path().join("sqlite-parked-bg.db");

    // Source vault generates canonical `ColumnChange` rows for a tag insert.
    let vault_a = ArxiphVault::open(
        &path_a,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Mobile)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_test_pb_options("bp-sqlite-parked-src")),
    )
    .await
    .expect("open source vault");

    let tag = arxiph_store::TagRecord {
        id: uuid::Uuid::from_bytes([0x42; 16]),
        name: "Drained In Background".to_owned(),
        color: Some("#44c4c0".to_owned()),
        created_at_ms: 1_767_052_900_000,
    };
    vault_a.upsert_tag(&tag).await.expect("upsert tag on src");
    let db_a = vault_a.privatebase().database().expect("db A");
    let captured_tag_changes: Vec<_> = db_a
        .export_changes_since(0, 10_000)
        .expect("export changes from A")
        .into_iter()
        .filter(|cc| cc.change.table == "tags")
        .collect();
    assert!(
        !captured_tag_changes.is_empty(),
        "expected captured changes for tags table"
    );
    let origin = db_a.local_device_id();

    let vault = ArxiphVault::open(
        &path_b,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Mobile)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_test_pb_options("bp-sqlite-parked-bg")),
    )
    .await
    .expect("open target vault");

    let reason_blob =
        postcard::to_allocvec(&crdt_merge::ParkedReason::UnknownTable).expect("encode reason");

    let db = vault.privatebase().database().expect("open db");
    db.with_connection(|conn| {
        for (op_idx, cc) in captured_tag_changes.iter().enumerate() {
            let change_blob = postcard::to_allocvec(&cc.change)
                .map_err(|e| privatebase::SyncEngineError::Codec(e.to_string()))?;
            conn.execute(
                "INSERT INTO _privatebase_parked (
                     tx_id, origin_device, op_index, table_name, column_name,
                     reason_blob, change_blob, delete_blob
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                (
                    1_i64,
                    origin.as_bytes().as_slice(),
                    i64::try_from(op_idx).unwrap_or(0),
                    cc.change.table.as_str(),
                    cc.change.column.as_str(),
                    reason_blob.as_slice(),
                    change_blob.as_slice(),
                ),
            )?;
        }
        Ok(())
    })
    .expect("seed _privatebase_parked rows");

    // Without locking, unlocking, or restarting, the continuous background drainer must replay
    // the eligible `_privatebase_parked` rows to 0 while the vault stays unlocked and sync runs.
    wait_until(
        "_privatebase_parked drained to 0 in background while unlocked",
        Duration::from_secs(10),
        || {
            vault
                .privatebase()
                .status()
                .is_ok_and(|s| s.parked_change_count == 0)
        },
    )
    .await;

    let tags = vault.list_tags().await.expect("list tags after replay");
    assert!(
        tags.iter().any(|t| t.name == "Drained In Background"),
        "expected replayed tag in vault, got {tags:?}"
    );

    vault.close().await;
    vault_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_link_table_parked_rows_heal_and_notify_in_background_while_unlocked() {
    use privatebase::sync_engine::EngineDatabaseAccess as _;

    let tmp_a = TempDir::new().expect("tempdir A");
    let tmp_b = TempDir::new().expect("tempdir B");
    let path_a = tmp_a.path().join("link-park-src.db");
    let path_b = tmp_b.path().join("link-park-dst.db");

    // Source vault generates canonical `ColumnChange` rows for 10 `privatebase_links` rows
    // (~260 column changes, matching a joiner parking link columns before table registration).
    let vault_a = ArxiphVault::open(
        &path_a,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Mobile)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_test_pb_options("bp-link-park-src")),
    )
    .await
    .expect("open source vault");

    let db_a = vault_a.privatebase().database().expect("db A");
    let origin = db_a.local_device_id();
    db_a.with_connection(|conn| {
        privatebase::sync_engine::links::registry::ensure_link_tables(conn)?;
        for idx in 0_u8..10 {
            let link_id = [idx.wrapping_add(1); 16];
            let app_id = [0x11_u8; 16];
            let secret = [0x22_u8; 32];
            let locator = [idx.wrapping_add(0x40); 16];
            let signing_seed = [0x33_u8; 32];
            let link_fpr = [0x44_u8; 32];
            let target = b"link-target";
            let url = format!("https://link.arxiph.com/s/test-{idx}");
            conn.execute(
                "INSERT INTO privatebase_links (
                     link_id, app_id, secret, locator, signing_seed, link_fpr, target, mode, live,
                     allow_join, password, expires_at_ms, max_opens, reach, share_id, title,
                     relay_inbox, store_kind, store_base_url, url, lan_url, created_at_ms,
                     created_by_device, opens, revoked_at_ms, revoke_members, store_deleted_at_ms
                 ) VALUES (
                     ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'read_only', 0,
                     0, NULL, 1900000000000, 1, 'internet', NULL, ?8,
                     NULL, 'hosted', NULL, ?9, NULL, 1767052900000,
                     ?10, 0, 0, 0, 0
                 )",
                (
                    link_id.as_slice(),
                    app_id.as_slice(),
                    secret.as_slice(),
                    locator.as_slice(),
                    signing_seed.as_slice(),
                    link_fpr.as_slice(),
                    target.as_slice(),
                    format!("Link #{idx}"),
                    url,
                    origin.as_bytes().as_slice(),
                ),
            )?;
        }
        Ok(())
    })
    .expect("seed privatebase_links on A");

    let all_a_changes = db_a
        .export_changes_since(0, 100_000)
        .expect("export link changes from A");
    let rule_decl_changes: Vec<_> = all_a_changes
        .iter()
        .filter(|cc| cc.change.table == "privatebase_rule_decls")
        .cloned()
        .collect();
    let captured_link_changes: Vec<_> = all_a_changes
        .into_iter()
        .filter(|cc| cc.change.table == "privatebase_links")
        .collect();
    assert!(
        captured_link_changes.len() >= 250,
        "expected >= 250 captured privatebase_links column changes, got {}",
        captured_link_changes.len()
    );

    let vault_b = ArxiphVault::open(
        &path_b,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Mobile)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_test_pb_options("bp-link-park-dst")),
    )
    .await
    .expect("open target vault");

    // Simulate a joiner built before `privatebase_links` was registered: B received A's
    // `privatebase_rule_decls` (declaring `revoked_at_ms = Max`, `store_deleted_at_ms = Max`),
    // while A's ~260 `privatebase_links` column changes parked as `UnknownTable`.
    let reason_blob =
        postcard::to_allocvec(&crdt_merge::ParkedReason::UnknownTable).expect("encode reason");
    let db_b = vault_b.privatebase().database().expect("db B");
    let rule_txs = group_captured_for_peer(rule_decl_changes, origin);
    for tx in &rule_txs {
        db_b.apply_remote(tx)
            .expect("apply A's rule declarations on B");
    }
    let mut changes_rx = vault_b.subscribe_changes().expect("subscribe changes");

    db_b.with_connection(|conn| {
        conn.execute(
            "DELETE FROM _privatebase_tables WHERE table_name = 'privatebase_links'",
            [],
        )?;
        conn.execute("DROP TABLE IF EXISTS privatebase_links", [])?;
        for (op_idx, cc) in captured_link_changes.iter().enumerate() {
            let change_blob = postcard::to_allocvec(&cc.change)
                .map_err(|e| privatebase::SyncEngineError::Codec(e.to_string()))?;
            conn.execute(
                "INSERT INTO _privatebase_parked (
                     tx_id, origin_device, op_index, table_name, column_name,
                     reason_blob, change_blob, delete_blob
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                (
                    10_i64,
                    origin.as_bytes().as_slice(),
                    i64::try_from(op_idx).unwrap_or(0),
                    cc.change.table.as_str(),
                    cc.change.column.as_str(),
                    reason_blob.as_slice(),
                    change_blob.as_slice(),
                ),
            )?;
        }
        Ok(())
    })
    .expect("seed 260 parked privatebase_links rows on B");

    vault_b.trigger_park_drain();

    wait_until(
        "260 parked privatebase_links rows healed and drained in background",
        Duration::from_secs(15),
        || {
            vault_b
                .privatebase()
                .status()
                .is_ok_and(|s| s.parked_change_count == 0)
        },
    )
    .await;

    let replayed_links: i64 = db_b
        .with_connection(|conn| {
            let count: i64 =
                conn.query_row("SELECT COUNT(*) FROM privatebase_links", [], |row| {
                    row.get(0)
                })?;
            Ok(count)
        })
        .expect("count replayed privatebase_links rows");
    assert_eq!(replayed_links, 10, "expected all 10 link rows replayed");

    // Verify the drainer emitted a change notification even when `heal_parked` drained the rows
    // before `replay_parked_changes` ran.
    let notified = tokio::time::timeout(Duration::from_secs(2), changes_rx.recv())
        .await
        .expect("expected change notification after link-table park heal")
        .expect("change channel open");
    assert!(
        matches!(notified, arxiph_store::ItemChangeEvent::ItemsChanged { .. }),
        "expected ItemsChanged after background link-table heal, got {notified:?}"
    );

    vault_b.close().await;
    vault_a.close().await;
}
