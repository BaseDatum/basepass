// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests for iOS/mobile AutoFill save-password durability, post-quantum sealed
//! queueing while locked, non-blocking post-unlock ingestion, and Private Base CRDT sync capture.
//!
//! Hermetic: uses `QuickstartKeystore::InMemoryTest` and temporary directories (never touches the
//! host OS keychain).

use std::fs;
use std::time::{Duration, Instant};

use arxiph_core::item::ItemContent;
use arxiph_crypto::SecurityLevel;
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::{
    ArxiphVault, ItemFilter, LOCAL_VAULT_DATABASE_NAME, SaveLoginAction, StoreError,
    VaultOpenOptions, VaultProfile, VaultStore as _, default_lock_config,
    has_pending_save_public_key, pending_save_public_key_path, pending_saves_count,
    pending_saves_dir, queue_sealed_login_save,
};
use privatebase::{KdfProfile, Options, QuickstartKeystore};
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "arxiph-ios-save-regression-2027!";

fn synced_app_options(
    security_level: SecurityLevel,
    peer_addr: Option<String>,
) -> VaultOpenOptions {
    let mut pb_opts = Options::new()
        .database_name(LOCAL_VAULT_DATABASE_NAME)
        .keystore(QuickstartKeystore::InMemoryTest)
        .listen_addr("127.0.0.1:0".parse().expect("loopback listen addr"))
        .lan_discovery(false)
        .relay_presence_discovery(false);
    if let Some(addr) = peer_addr {
        pb_opts = pb_opts.peer(addr);
    }
    VaultOpenOptions {
        profile: VaultProfile::Mobile,
        vault_name: "Personal".to_owned(),
        security_level,
        lock_config: default_lock_config(),
        privatebase_options: pb_opts,
        ..VaultOpenOptions::default()
    }
}

fn peer_compact_addr(vault: &ArxiphVault) -> String {
    let addr = vault
        .privatebase()
        .local_peer_addr()
        .expect("peer listening address");
    privatebase::sync_engine::format_peer_addr_compact(&addr)
}

fn extension_local_options() -> VaultOpenOptions {
    let pb_opts = Options {
        database_name: LOCAL_VAULT_DATABASE_NAME.to_owned(),
        keystore: QuickstartKeystore::InMemoryTest,
        lan_discovery: false,
        network_enabled: false,
        relay_presence_discovery: false,
        ..Options::default()
    };
    VaultOpenOptions {
        profile: VaultProfile::Mobile,
        vault_name: "Personal".to_owned(),
        lock_config: default_lock_config(),
        privatebase_options: pb_opts,
        ..VaultOpenOptions::default()
    }
}

async fn wait_for_synced_login(
    sender: &ArxiphVault,
    peer: &ArxiphVault,
    expected_title: &str,
    expected_password: &str,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(items) = peer.list_items(&ItemFilter::default()).await {
            for meta in items {
                if meta.title == expected_title
                    && let Ok(item) = peer.get_item(meta.id).await
                    && let ItemContent::Login(login) = item.payload.content
                    && login
                        .password
                        .as_ref()
                        .is_some_and(|pw| pw.expose_secret() == expected_password)
                {
                    return;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for synced login '{expected_title}' on peer device; \
             sender_sync_running={} sender_summary={:?} peer_sync_running={} peer_summary={:?} \
             peer_items={:?}",
            sender.privatebase().is_sync_running(),
            sender.sync_summary(),
            peer.privatebase().is_sync_running(),
            peer.sync_summary(),
            peer.list_items(&ItemFilter::default()).await,
        );
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_unlocked_save_reaches_app_vault_and_syncs_to_peer() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let db_a = dir_a.path().join("Personal.sqlite3");
    let db_b = dir_b.path().join("Personal.sqlite3");

    // 1. Peer device B creates the vault (staying online on its loopback listen port) and
    //    Device A (the iPhone) joins it, sets the master password, then closes as on iOS
    //    background suspension.
    let peer_b = ArxiphVault::open(&db_b, synced_app_options(SecurityLevel::Cnsa2, None))
        .await
        .expect("open peer device B");
    peer_b
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("set Device B master password");
    let peer_b_addr = peer_compact_addr(&peer_b);
    let invite = peer_b.create_device_invite().expect("create device invite");

    let app_a = ArxiphVault::join_with_invite(
        &db_a,
        invite.expose_secret(),
        synced_app_options(SecurityLevel::Cnsa2, None),
    )
    .await
    .expect("Device A joins peer B");
    // Wait for initial P2P handshake & account password envelope from peer B before closing.
    let join_deadline = Instant::now() + Duration::from_secs(30);
    while !matches!(app_a.account_password_envelope(), Ok(Some(_))) {
        assert!(
            Instant::now() < join_deadline,
            "timed out waiting for initial sync from peer B"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    app_a
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("set Device A master password");
    assert!(
        app_a.close_with_grace(Duration::from_secs(5)).await,
        "Device A app closes before background suspension"
    );

    // 2. AutoFill extension opens the exact same vault file locally (network_enabled = false),
    //    unlocks, saves a password, and closes.
    let ext_a = ArxiphVault::open(&db_a, extension_local_options())
        .await
        .expect("extension opens Device A vault");
    assert!(ext_a.is_locked());
    ext_a
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("extension unlocks");
    let saved = ext_a
        .save_login(
            "https://signin.example.com/login",
            "owner@example.com",
            &SecretString::from("typed-in-safari-password-1!"),
            Some("Example Site"),
            1_767_052_800_000,
        )
        .await
        .expect("extension saves login");
    assert_eq!(saved.action, SaveLoginAction::Created);
    assert!(
        ext_a.close_with_grace(Duration::from_secs(5)).await,
        "extension closes vault handle"
    );

    // 3. Main app on Device A reopens the same vault with sync enabled, unlocks, sees the item,
    //    and Private Base CRDT change capture syncs it to Device B.
    let app_a = ArxiphVault::open(
        &db_a,
        synced_app_options(SecurityLevel::Cnsa2, Some(peer_b_addr)),
    )
    .await
    .expect("reopen Device A app vault");
    app_a
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock Device A app vault");
    app_a
        .restart_sync_after_first_unlock()
        .await
        .expect("restart sync");
    if !app_a.privatebase().is_sync_running() {
        app_a.start_sync().await.expect("start sync after unlock");
    }

    let local_item = app_a
        .get_item(saved.item_id)
        .await
        .expect("saved item visible in main app vault");
    assert_eq!(local_item.metadata.title, "Example Site");
    match &local_item.payload.content {
        ItemContent::Login(login) => {
            assert_eq!(login.username.as_deref(), Some("owner@example.com"));
            assert_eq!(
                login.password.as_ref().map(ExposeSecret::expose_secret),
                Some("typed-in-safari-password-1!")
            );
        }
        other => panic!("expected login item, got {other:?}"),
    }

    wait_for_synced_login(
        &app_a,
        &peer_b,
        "Example Site",
        "typed-in-safari-password-1!",
        Duration::from_secs(15),
    )
    .await;

    peer_b.close().await;
    app_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_save_queued_sealed_zero_plaintext_and_ingested_after_unlock_syncs_to_peer() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let db_a = dir_a.path().join("Personal.sqlite3");
    let db_b = dir_b.path().join("Personal.sqlite3");

    // 1. Peer device B creates a CNSA 2.0 vault (staying online), Device A joins it, sets its
    //    master password, waits for `vault_meta` sync, publishes its PQ sealing public key, then
    //    locks and closes.
    let peer_b = ArxiphVault::open(&db_b, synced_app_options(SecurityLevel::Cnsa2, None))
        .await
        .expect("open peer B");
    peer_b
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("set peer B master password");
    let peer_b_addr = peer_compact_addr(&peer_b);
    let invite = peer_b.create_device_invite().expect("invite");

    let app_a = ArxiphVault::join_with_invite(
        &db_a,
        invite.expose_secret(),
        synced_app_options(SecurityLevel::Cnsa2, None),
    )
    .await
    .expect("Device A joins peer B");
    let join_deadline = Instant::now() + Duration::from_secs(30);
    while !matches!(app_a.account_password_envelope(), Ok(Some(_))) {
        assert!(
            Instant::now() < join_deadline,
            "timed out waiting for initial sync from peer B"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    app_a
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("Device A password");

    // Wait for `vault_meta` to sync from B so `ensure_pending_save_public_key` publishes the
    // account's real CNSA 2.0 ML-KEM-1024 public key.
    let pk_deadline = Instant::now() + Duration::from_secs(15);
    let mut wrote_pk = false;
    while Instant::now() < pk_deadline {
        if app_a
            .ensure_pending_save_public_key()
            .expect("publish PQ sealing public key")
        {
            wrote_pk = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(wrote_pk, "vault_meta should sync and publish sealing key");
    assert!(has_pending_save_public_key(&db_a));
    // Re-running is an immediate no-op.
    assert!(
        !app_a
            .ensure_pending_save_public_key()
            .expect("idempotent pk check")
    );

    let pk_json = fs::read_to_string(pending_save_public_key_path(&db_a)).expect("read pk file");
    assert!(
        pk_json.contains("\"alg_id\":2"),
        "CNSA 2.0 vault must publish ML-KEM-1024 (alg_id = 2), got: {pk_json}"
    );
    assert!(app_a.close_with_grace(Duration::from_secs(5)).await);

    // 2. While the vault is completely locked & closed, the extension queues two chronological
    //    saves for the same account (create then password update) plus a second site — without
    //    opening SQLite or touching Keychain.
    let q1 = queue_sealed_login_save(
        &db_a,
        "https://bank.example.net/login",
        "owner@bank.example.net",
        &SecretString::from("First-Secret-Pass-99!"),
        Some("Example Bank"),
        1_767_052_800_000,
    )
    .expect("queue first locked save");
    let q2 = queue_sealed_login_save(
        &db_a,
        "https://bank.example.net/password-change",
        "OWNER@bank.example.net",
        &SecretString::from("Rotated-Secret-Pass-100!"),
        None,
        1_767_052_805_000,
    )
    .expect("queue second locked save (password change)");
    let q3 = queue_sealed_login_save(
        &db_a,
        "https://forum.example.org",
        "handle42",
        &SecretString::from("Forum-Secret-Pass-77!"),
        Some("Example Forum"),
        1_767_052_810_000,
    )
    .expect("queue third locked save");
    assert_ne!(q1.entry_id, q2.entry_id);
    assert_ne!(q2.entry_id, q3.entry_id);
    assert_eq!(pending_saves_count(&db_a), 3);

    // 3. Verify ZERO plaintext credentials or site metadata exist on disk in the queue directory.
    let queue_dir = pending_saves_dir(&db_a);
    let mut sealed_files = 0usize;
    for entry in fs::read_dir(&queue_dir).expect("read queue dir") {
        let path = entry.expect("dir entry").path();
        assert_eq!(path.extension().and_then(|e| e.to_str()), Some("sealed"));
        sealed_files += 1;
        let raw = fs::read(&path).expect("read sealed file");
        let text = String::from_utf8_lossy(&raw);
        for forbidden in [
            "First-Secret-Pass-99!",
            "Rotated-Secret-Pass-100!",
            "Forum-Secret-Pass-77!",
            "owner@bank.example.net",
            "OWNER@bank.example.net",
            "bank.example.net",
            "Example Bank",
            "forum.example.org",
            "handle42",
            "Example Forum",
        ] {
            assert!(
                !text.contains(forbidden),
                "sealed queue file {} leaked plaintext '{forbidden}'",
                path.display()
            );
        }
    }
    assert_eq!(sealed_files, 3);

    // 4. Reopen Device A and unlock: unlock itself MUST NOT synchronously drain the queue.
    let app_a = ArxiphVault::open(
        &db_a,
        synced_app_options(SecurityLevel::Cnsa2, Some(peer_b_addr)),
    )
    .await
    .expect("reopen Device A");
    app_a
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock Device A");
    assert_eq!(
        pending_saves_count(&db_a),
        3,
        "unlock must return immediately without synchronously draining queued saves"
    );
    assert!(
        app_a
            .list_items(&ItemFilter::default())
            .await
            .expect("list items")
            .is_empty(),
        "items should only appear after background post-unlock ingestion runs"
    );

    // 5. Run post-unlock background ingestion and verify chronological ordering, password history,
    //    queue cleanup, and replication to Device B.
    app_a
        .restart_sync_after_first_unlock()
        .await
        .expect("restart sync");
    if !app_a.privatebase().is_sync_running() {
        app_a.start_sync().await.expect("start sync after unlock");
    }
    let report = app_a
        .drain_pending_saves()
        .await
        .expect("drain pending saves");
    assert_eq!(report.ingested, 3);
    assert_eq!(report.failed, 0);
    assert_eq!(report.remaining, 0);
    assert_eq!(pending_saves_count(&db_a), 0);

    let items = app_a
        .list_items(&ItemFilter::default())
        .await
        .expect("list ingested items");
    assert_eq!(items.len(), 2);

    let bank_meta = items
        .iter()
        .find(|m| m.title == "Example Bank")
        .expect("Example Bank ingested");
    let bank_item = app_a.get_item(bank_meta.id).await.expect("get bank item");
    match &bank_item.payload.content {
        ItemContent::Login(login) => {
            assert_eq!(login.username.as_deref(), Some("owner@bank.example.net"));
            assert_eq!(
                login.password.as_ref().map(ExposeSecret::expose_secret),
                Some("Rotated-Secret-Pass-100!")
            );
            assert_eq!(login.password_history.len(), 1);
            assert_eq!(
                login.password_history[0].password.expose_secret(),
                "First-Secret-Pass-99!"
            );
        }
        other => panic!("expected login item, got {other:?}"),
    }

    wait_for_synced_login(
        &app_a,
        &peer_b,
        "Example Bank",
        "Rotated-Secret-Pass-100!",
        Duration::from_secs(15),
    )
    .await;
    wait_for_synced_login(
        &app_a,
        &peer_b,
        "Example Forum",
        "Forum-Secret-Pass-77!",
        Duration::from_secs(15),
    )
    .await;

    peer_b.close().await;
    app_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_vault_xwing_sealed_queue_and_tamper_rejection() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let db_a = dir_a.path().join("Personal.sqlite3");
    let db_b = dir_b.path().join("Personal.sqlite3");

    let vault_a = ArxiphVault::open(&db_a, synced_app_options(SecurityLevel::Standard, None))
        .await
        .expect("open Standard vault A");
    vault_a
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("set password A");
    assert!(
        vault_a
            .ensure_pending_save_public_key()
            .expect("publish X-Wing pk")
    );

    let vault_b = ArxiphVault::open(&db_b, synced_app_options(SecurityLevel::Cnsa2, None))
        .await
        .expect("open vault B");
    vault_b
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("set password B");
    assert!(
        vault_b
            .ensure_pending_save_public_key()
            .expect("publish vault B pk")
    );

    // Queue a valid X-Wing save for vault A and a tampered one.
    let valid = queue_sealed_login_save(
        &db_a,
        "https://xwing.example.com",
        "xwing-user",
        &SecretString::from("xwing-secret-1"),
        Some("X-Wing Site"),
        1_767_052_900_000,
    )
    .expect("queue valid X-Wing save");
    let tampered = queue_sealed_login_save(
        &db_a,
        "https://tampered.example.com",
        "bad-user",
        &SecretString::from("tampered-secret"),
        Some("Tampered"),
        1_767_052_901_000,
    )
    .expect("queue save to tamper");

    // Flip a byte inside the tampered ciphertext JSON.
    let tampered_path = pending_saves_dir(&db_a).join(format!("{}.sealed", tampered.entry_id));
    let mut doc: serde_json::Value =
        serde_json::from_slice(&fs::read(&tampered_path).expect("read tampered")).expect("json");
    let ct = doc["ciphertext_b64"].as_str().expect("ct").to_owned();
    let mut ct_bytes =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, ct).expect("decode ct");
    ct_bytes[0] ^= 0xFF;
    doc["ciphertext_b64"] = serde_json::Value::String(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        ct_bytes,
    ));
    fs::write(&tampered_path, serde_json::to_vec(&doc).expect("encode")).expect("write tampered");

    // Copy a sealed save belonging to vault B into vault A's queue dir (cross-vault attack).
    let cross = queue_sealed_login_save(
        &db_b,
        "https://other-vault.example.com",
        "other-user",
        &SecretString::from("other-secret"),
        Some("Other Vault"),
        1_767_052_902_000,
    )
    .expect("queue save for vault B");
    fs::copy(
        pending_saves_dir(&db_b).join(format!("{}.sealed", cross.entry_id)),
        pending_saves_dir(&db_a).join(format!("{}.sealed", cross.entry_id)),
    )
    .expect("copy cross-vault sealed file");

    let report = vault_a.drain_pending_saves().await.expect("drain vault A");
    assert_eq!(
        report.ingested, 1,
        "only the untampered vault A save ingests"
    );
    assert_eq!(
        report.failed, 2,
        "tampered and cross-vault envelopes must fail closed"
    );
    let items = vault_a
        .list_items(&ItemFilter::default())
        .await
        .expect("list vault A items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "X-Wing Site");
    assert!(
        !pending_saves_dir(&db_a)
            .join(format!("{}.sealed", valid.entry_id))
            .exists()
    );

    // Queueing before a vault has published its public key fails cleanly with NotFound.
    let dir_c = TempDir::new().expect("tempdir C");
    let err = queue_sealed_login_save(
        &dir_c.path().join("Personal.sqlite3"),
        "https://nokey.example.com",
        "u",
        &SecretString::from("p"),
        None,
        1,
    )
    .expect_err("missing sealing key must return NotFound");
    assert!(matches!(
        err,
        StoreError::NotFound {
            kind: "pending_save_key",
            ..
        }
    ));

    vault_a.close().await;
    vault_b.close().await;
}
