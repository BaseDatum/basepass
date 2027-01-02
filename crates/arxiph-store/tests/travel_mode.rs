// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Travel Mode (`T39`, Seam W4-S4):
//! - CRDT schema validation of `travel_mode_policies` (preserving 14 core tables untouched)
//! - Selective local vault purge without SQL `DELETE` tombstones
//! - Refusal to purge the last remaining safe vault without explicit opt-in
//! - Two-device P2P verification of zero CRDT delete tombstones + full re-sync on disable
//! - Post-quantum ML-DSA-65 + Ed25519 Travel Mode audit manifest signing & tamper resistance

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_crypto::signature::{TaggedVerifyingKey, signing_key_from_seeds_deterministic};
use arxiph_store::travel::{
    ManagedLocalVault, TRAVEL_MODE_TABLE, TravelModeManager, sign_travel_audit_manifest,
    validate_travel_mode_table, verify_travel_audit_manifest,
};
use arxiph_store::{
    ActivityAction, ArxiphVault, ItemType, StoreError, VaultOpenOptions, VaultProfile,
    VaultStore as _,
};
use crdt_merge::ColumnMergeRule;
use privatebase::{LockConfig, Options, PrivateBase, QueryRowExt as _, QuickstartKeystore};
use tempfile::TempDir;

fn offline_options(name: &str, key_slot: &str) -> VaultOpenOptions {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    VaultOpenOptions::new(name)
        .with_profile(VaultProfile::Desktop)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(pb_opts)
}

fn p2p_pb_options(key_slot: &str, listen_addr: std::net::SocketAddr) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr(listen_addr)
        .lan_discovery(false)
        .ephemeral(true)
}

fn loopback_any_addr() -> std::net::SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

async fn wait_until(label: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(pred(), "timed out waiting for {label}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travel_mode_schema_passes_crdt_validation_and_preserves_14_core_tables() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "t39-schema"),
    )
    .await
    .expect("open personal vault");

    let mgr = TravelModeManager::new(&vault, tmp.path().join("travel-state.json"));
    mgr.ensure_schema().expect("ensure travel schema");
    mgr.ensure_schema()
        .expect("ensure travel schema must be idempotent");

    // Core schema::SYNCED_TABLES remains untouched (14 tables).
    assert_eq!(ArxiphVault::schema_tables().len(), 14);

    // travel_mode_policies passes validate_table_for_sync with zero violations.
    let validated = validate_travel_mode_table(vault.privatebase())
        .expect("travel_mode_policies must satisfy all 9 CRDT rules");
    assert_eq!(validated.table_name, TRAVEL_MODE_TABLE);
    assert_eq!(validated.pk_columns, vec!["vault_id".to_owned()]);

    let synced_tables = vault
        .privatebase()
        .list_synced_tables()
        .expect("list synced tables");
    assert!(
        synced_tables
            .iter()
            .any(|info| info.table_name == TRAVEL_MODE_TABLE),
        "travel_mode_policies must be registered as a synced table"
    );

    let db = vault.privatebase().database().expect("database handle");
    let rules = db
        .column_merge_rules(TRAVEL_MODE_TABLE)
        .expect("travel_mode_policies merge rules");
    assert_eq!(rules.rule_for("updated_at_ms"), ColumnMergeRule::Max);
    assert_eq!(rules.rule_for("safe_for_travel"), ColumnMergeRule::Lww);

    // Upsert and toggle policies cleanly.
    let t0 = 1_767_052_800_000_u64;
    let work_id = VaultId::new_v7(t0, [0x21; 10]);

    let p1 = mgr
        .set_vault_safe_for_travel(work_id, "Work", Some("share-work-1"), false, t0)
        .expect("insert work policy");
    assert!(!p1.safe_for_travel);
    assert_eq!(p1.share_id.as_deref(), Some("share-work-1"));

    let p2 = mgr
        .set_vault_safe_for_travel(work_id, "Work", Some("share-work-1"), true, t0 + 1_000)
        .expect("toggle work policy safe");
    assert!(p2.safe_for_travel);
    assert_eq!(p2.updated_at_ms, t0 + 1_000);

    let policies = mgr.list_policies().expect("list policies");
    assert_eq!(policies.len(), 1);
    assert_eq!(policies[0], p2);

    // Reject empty vault_name.
    assert!(matches!(
        mgr.set_vault_safe_for_travel(work_id, "   ", None, true, t0 + 2_000),
        Err(StoreError::Validation(_))
    ));

    drop(db);
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travel_mode_selective_purge_keeps_safe_removes_sidecars_and_manifest_has_no_secrets() {
    let tmp = TempDir::new().expect("tempdir");
    let personal_path = tmp.path().join("personal.db");
    let work_path = tmp.path().join("work.db");
    let state_path = tmp.path().join("state").join("travel-mode.json");

    let personal = ArxiphVault::open(&personal_path, offline_options("Personal", "t39-personal"))
        .await
        .expect("open personal");
    let work = ArxiphVault::open(&work_path, offline_options("Work", "t39-work"))
        .await
        .expect("open work");

    let t0 = 1_767_052_800_000_u64;
    let secret_pw = "ultra-secret-work-password-never-in-manifest!";
    let item_id = ItemId::new_v7(t0, [0x33; 10]);
    let work_item = VaultItem::new(
        ItemMetadata::new(item_id, work.vault_id(), ItemType::Login, "Corp VPN", t0),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("corp-admin@example.com".to_owned()),
            password: Some(SecretString::from(secret_pw)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid work login");
    work.put_item(&work_item, t0).await.expect("save work item");

    let work_id = work.vault_id();
    let personal_id = personal.vault_id();

    // Create companion Private Base sidecar files & directories (including message store)
    // next to work.db to verify complete local replica purge.
    let work_lock = tmp.path().join("work.db.privatebase-lock");
    let work_acct = tmp.path().join("work.db.privatebase-account.json");
    let work_blobs = tmp.path().join("work.db.blobs");
    let work_parked = tmp.path().join("work.db.privatebase-parked");
    let work_msg = tmp.path().join("work.db.privatebase-messages");
    fs::write(&work_lock, b"lock-envelope").expect("write mock lock");
    fs::write(&work_acct, b"{}").expect("write mock account sidecar");
    fs::create_dir_all(&work_blobs).expect("mkdir blobs");
    fs::write(work_blobs.join("chunk-01"), b"sealed-blob").expect("write mock blob");
    fs::create_dir_all(&work_parked).expect("mkdir parked");
    fs::write(work_parked.join("env-01"), b"parked-envelope").expect("write mock parked");
    fs::create_dir_all(&work_msg).expect("mkdir message store");
    fs::write(work_msg.join("msg-01"), b"msg-frame").expect("write mock msg");

    // Pre-plant a legacy plaintext travel-mode.json to verify enabling Travel Mode removes it.
    fs::create_dir_all(state_path.parent().expect("state parent")).expect("mkdir state dir");
    fs::write(&state_path, br#"{"active":true,"purged_vaults":[]}"#).expect("seed legacy state");

    let mgr = TravelModeManager::new(&personal, &state_path);
    mgr.ensure_schema().expect("ensure schema");

    // Default policy (Section 12 #5): personal.db is safe, secondary work.db is unsafe.
    let report = mgr
        .enable_travel_mode(
            vec![
                ManagedLocalVault {
                    vault_id: personal_id,
                    vault_name: "Personal".to_owned(),
                    db_path: personal_path.clone(),
                    share_id: None,
                    resync_peers: vec![],
                    virtual_device_endpoint: None,
                    handle: None,
                },
                ManagedLocalVault {
                    vault_id: work_id,
                    vault_name: "Work".to_owned(),
                    db_path: work_path.clone(),
                    share_id: Some("share-work".to_owned()),
                    resync_peers: vec![],
                    virtual_device_endpoint: None,
                    handle: Some(work),
                },
            ],
            t0 + 1_000,
        )
        .await
        .expect("enable travel mode");

    assert_eq!(report.kept_vault_ids, vec![personal_id]);
    assert_eq!(report.purged_vaults.len(), 1);
    assert_eq!(report.purged_vaults[0].vault_id, work_id);
    assert!(
        report.files_removed >= 5,
        "expected db + sidecars + blobs + message store removed, got {}",
        report.files_removed
    );

    // Work DB and all companion files/dirs (including message store) are completely gone;
    // personal.db stays intact.
    assert!(personal_path.exists());
    assert!(!work_path.exists());
    assert!(!work_lock.exists());
    assert!(!work_acct.exists());
    assert!(!work_blobs.exists());
    assert!(!work_parked.exists());
    assert!(!work_msg.exists());

    // Border deniability (A7 #7): NO plaintext travel-mode.json inventory on disk, and NO
    // TravelModeEnabled / purged_vault_ids leaked into personal.db activity_events.
    assert!(
        !state_path.exists(),
        "enabling Travel Mode must never persist a plaintext travel-mode.json inventory on disk"
    );
    let state = mgr.load_state().expect("load travel state");
    assert!(!state.active);
    assert!(state.purged_vaults.is_empty());

    let acts = personal.list_activity(10).await.expect("list activity");
    assert!(
        !acts
            .iter()
            .any(|ev| ev.action == ActivityAction::TravelModeEnabled),
        "personal.db activity_events must not leak TravelModeEnabled or purged_vault_ids"
    );
    for ev in &acts {
        assert!(!ev.detail_json.contains(&work_id.to_string()));
        assert!(!ev.detail_json.contains(secret_pw));
    }

    // Disable Travel Mode using caller-held restore records and verify work.db is re-created cleanly.
    let restore = mgr
        .disable_travel_mode(&report.purged_vaults, t0 + 5_000, |rec| {
            offline_options(&rec.vault_name, "t39-work-restored")
        })
        .await
        .expect("disable travel mode");
    assert_eq!(restore.restored_vault_ids, vec![work_id]);
    assert!(restore.pending_resync_vault_ids.is_empty());
    assert!(work_path.exists());

    let after_state = mgr.load_state().expect("load state after disable");
    assert!(!after_state.active);
    assert_eq!(after_state.activated_at_ms, None);
    assert!(after_state.purged_vaults.is_empty());

    let acts_after = personal.list_activity(10).await.expect("list activity");
    assert!(
        acts_after
            .iter()
            .any(|ev| ev.action == ActivityAction::TravelModeDisabled),
        "expected TravelModeDisabled activity event"
    );

    personal.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travel_mode_refuses_purging_last_remaining_safe_vault_unless_opted_in() {
    let tmp = TempDir::new().expect("tempdir");
    let personal_path = tmp.path().join("personal.db");
    let work_path = tmp.path().join("work.db");
    let state_path = tmp.path().join("travel.json");

    let personal = ArxiphVault::open(&personal_path, offline_options("Personal", "t39-guard-p"))
        .await
        .expect("open personal");
    let work = ArxiphVault::open(&work_path, offline_options("Work", "t39-guard-w"))
        .await
        .expect("open work");

    let personal_id = personal.vault_id();
    let work_id = work.vault_id();
    work.close().await;
    let t0 = 1_767_052_800_000_u64;

    let mgr = TravelModeManager::new(&personal, &state_path);
    mgr.ensure_schema().expect("ensure schema");

    // Explicitly mark BOTH personal and work as unsafe for travel.
    mgr.set_vault_safe_for_travel(personal_id, "Personal", None, false, t0)
        .expect("mark personal unsafe");
    mgr.set_vault_safe_for_travel(work_id, "Work", None, false, t0)
        .expect("mark work unsafe");

    // Default enable_travel_mode refuses purging every vault on the device.
    let err = mgr
        .enable_travel_mode(
            vec![
                ManagedLocalVault {
                    vault_id: personal_id,
                    vault_name: "Personal".to_owned(),
                    db_path: personal_path.clone(),
                    share_id: None,
                    resync_peers: vec![],
                    virtual_device_endpoint: None,
                    handle: None,
                },
                ManagedLocalVault {
                    vault_id: work_id,
                    vault_name: "Work".to_owned(),
                    db_path: work_path.clone(),
                    share_id: None,
                    resync_peers: vec![],
                    virtual_device_endpoint: None,
                    handle: None,
                },
            ],
            t0 + 1_000,
        )
        .await
        .expect_err("must refuse purging the last remaining safe vault");
    assert!(matches!(err, StoreError::Validation(_)));

    // Neither file was deleted on refusal.
    assert!(personal_path.exists());
    assert!(work_path.exists());

    // Explicit opt-in via enable_travel_mode_with_options(..., allow_purge_all = true) works.
    let opt_in_report = mgr
        .enable_travel_mode_with_options(
            vec![ManagedLocalVault {
                vault_id: work_id,
                vault_name: "Work".to_owned(),
                db_path: work_path.clone(),
                share_id: None,
                resync_peers: vec![],
                virtual_device_endpoint: None,
                handle: None,
            }],
            t0 + 2_000,
            true,
        )
        .await
        .expect("explicit opt-in purge");
    assert_eq!(opt_in_report.purged_vaults.len(), 1);
    assert!(!work_path.exists());

    personal.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travel_mode_two_device_purge_emits_zero_tombstones_and_resyncs_cleanly() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let addr_a = loopback_any_addr();
    let addr_b = loopback_any_addr();

    let work_a = ArxiphVault::open(
        dir_a.path().join("work.db"),
        VaultOpenOptions::new("Work")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("t39-p2p-a", addr_a)),
    )
    .await
    .expect("open work A");

    let invite_1 = work_a.privatebase().invite().expect("invite 1 from A");
    let work_b_path = dir_b.path().join("work.db");
    let pb_b = Arc::new(
        PrivateBase::join_with(&work_b_path, invite_1, p2p_pb_options("t39-p2p-b1", addr_b))
            .await
            .expect("join device B"),
    );
    let work_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Desktop).expect("wrap work B");
    assert_eq!(work_a.vault_id(), work_b.vault_id());
    // A joined vault refuses all data access until it has a master password.
    work_b
        .privatebase()
        .configure_master_password("travel-work-b-pass!")
        .expect("configure password on work B");

    // Device A writes a secret item into the shared Work vault and syncs it to Device B.
    let t0 = 1_767_052_800_000_u64;
    let item_id = ItemId::new_v7(t0, [0x55; 10]);
    let prod_pw = "prod-db-secret-travel-99";
    let item = VaultItem::new(
        ItemMetadata::new(
            item_id,
            work_a.vault_id(),
            ItemType::Login,
            "Production DB",
            t0,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("ops@example.com".to_owned()),
            password: Some(SecretString::from(prod_pw)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid prod login");
    work_a.put_item(&item, t0).await.expect("put item on A");

    let item_synced = |vault: &ArxiphVault| -> bool {
        let pb = vault.privatebase();
        let id_str = item_id.to_string();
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
        let has_item = pb
            .query("SELECT id FROM vault_items WHERE id = ?1", (&id_str,))
            .is_ok_and(|r| !r.rows.is_empty());
        if !(has_meta_key && has_item) {
            return false;
        }
        let has_key = pb
            .get_secret("vault_items", (&id_str,), "wrapped_item_key")
            .ok()
            .flatten()
            .is_some_and(|h| {
                let ok = h.reveal_bytes().is_ok_and(|b| !b.is_empty());
                h.close();
                ok
            });
        let has_payload = pb
            .get_secret("vault_items", (&id_str,), "payload_secret")
            .ok()
            .flatten()
            .is_some_and(|h| {
                let ok = h.reveal_bytes().is_ok_and(|b| !b.is_empty());
                h.close();
                ok
            });
        has_key && has_payload
    };

    wait_until(
        "item synced to B before travel",
        Duration::from_secs(20),
        || item_synced(&work_b),
    )
    .await;

    let before_travel = work_b
        .get_item(item_id)
        .await
        .expect("B decrypts before travel");
    assert_eq!(before_travel.metadata.title, "Production DB");

    // Device B opens its safe personal.db and enables Travel Mode, purging work.db locally.
    let personal_b = ArxiphVault::open(
        dir_b.path().join("personal.db"),
        offline_options("Personal", "t39-p2p-personal-b"),
    )
    .await
    .expect("open personal B");

    let mgr_b = TravelModeManager::new(&personal_b, dir_b.path().join("travel-state.json"));
    mgr_b.ensure_schema().expect("ensure travel schema on B");

    let work_id = work_b.vault_id();
    let purge = mgr_b
        .enable_travel_mode(
            vec![ManagedLocalVault {
                vault_id: work_id,
                vault_name: "Work".to_owned(),
                db_path: work_b_path.clone(),
                share_id: None,
                resync_peers: vec![],
                virtual_device_endpoint: None,
                handle: Some(work_b),
            }],
            t0 + 2_000,
        )
        .await
        .expect("enable travel mode on B");

    assert_eq!(purge.purged_vaults.len(), 1);
    assert!(!work_b_path.exists(), "work.db must be purged locally on B");

    // Device A MUST still have 100% of items intact (zero CRDT delete tombstones!).
    tokio::time::sleep(Duration::from_millis(250)).await;
    let still_on_a = work_a
        .get_item(item_id)
        .await
        .expect("Device A must retain item untouched after Device B travel purge");
    match &still_on_a.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some(prod_pw)
            );
        }
        other => panic!("expected Login on A, got {other:?}"),
    }

    // Device B disables Travel Mode and re-syncs work.db cleanly from Device A.
    let invite_2 = work_a.privatebase().invite().expect("invite 2 from A");
    let (restore, mut reopened) = mgr_b
        .disable_travel_mode_open(&purge.purged_vaults, t0 + 10_000, |rec| {
            let pb_opts = p2p_pb_options("t39-p2p-b2", addr_b).invite(invite_2.clone());
            VaultOpenOptions::new(&rec.vault_name)
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::off())
                .with_privatebase_options(pb_opts)
        })
        .await
        .expect("disable travel mode and re-sync");

    assert_eq!(restore.restored_vault_ids, vec![work_id]);
    assert!(restore.pending_resync_vault_ids.is_empty());
    let resynced_b = reopened.pop().expect("reopened work vault on B");

    wait_until(
        "item re-synced back to B after travel mode disabled",
        Duration::from_secs(20),
        || item_synced(&resynced_b),
    )
    .await;

    let restored_item = resynced_b
        .get_item(item_id)
        .await
        .expect("B decrypts re-synced item");
    match &restored_item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some(prod_pw)
            );
        }
        other => panic!("expected Login after re-sync, got {other:?}"),
    }

    resynced_b.close().await;
    personal_b.close().await;
    work_a.close().await;
}

#[test]
fn travel_mode_pq_audit_manifest_sign_verify_and_tamper_resistance() {
    let t0 = 1_767_052_800_000_u64;
    let kept = vec![VaultId::new_v7(t0, [0x01; 10])];
    let purged = vec![VaultId::new_v7(t0, [0x02; 10])];

    let sk = signing_key_from_seeds_deterministic([0x11; 32], [0x22; 32])
        .expect("deterministic hybrid signing key");
    let other_sk = signing_key_from_seeds_deterministic([0x33; 32], [0x44; 32])
        .expect("other hybrid signing key");
    let vk = TaggedVerifyingKey::from_hybrid(sk.verifying_key().clone()).expect("vk");
    let other_vk =
        TaggedVerifyingKey::from_hybrid(other_sk.verifying_key().clone()).expect("other vk");

    let manifest = sign_travel_audit_manifest("enable", t0, &kept, &purged, 4, &sk)
        .expect("sign travel audit manifest");
    verify_travel_audit_manifest(&manifest, &vk).expect("verify valid manifest");

    // Wrong expected verifying key fails closed.
    assert!(verify_travel_audit_manifest(&manifest, &other_vk).is_err());

    // Tampered ML-DSA-65 component fails closed (strict AND-gate).
    let mut bad_mldsa = manifest.clone();
    bad_mldsa.signature.signature.ml_dsa_65[0] ^= 0x01;
    assert!(verify_travel_audit_manifest(&bad_mldsa, &vk).is_err());

    // Tampered Ed25519 component fails closed (strict AND-gate).
    let mut bad_ed = manifest.clone();
    bad_ed.signature.signature.ed25519[0] ^= 0x01;
    assert!(verify_travel_audit_manifest(&bad_ed, &vk).is_err());

    // Tampered metadata field fails closed.
    let mut bad_count = manifest;
    bad_count.files_removed = 99;
    assert!(verify_travel_audit_manifest(&bad_count, &vk).is_err());

    // Unsupported action rejected.
    assert!(matches!(
        sign_travel_audit_manifest("delete_all", t0, &kept, &purged, 1, &sk),
        Err(StoreError::Validation(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travel_mode_fails_closed_on_missing_replica_or_live_handle_clone() {
    let tmp = TempDir::new().expect("tempdir");
    let personal_path = tmp.path().join("personal.db");
    let work_path = tmp.path().join("work.db");
    let state_path = tmp.path().join("travel-mode.json");

    let personal = ArxiphVault::open(&personal_path, offline_options("Personal", "t39-a7-p"))
        .await
        .expect("open personal");
    let work = ArxiphVault::open(&work_path, offline_options("Work", "t39-a7-w"))
        .await
        .expect("open work");
    let work_id = work.vault_id();
    let t0 = 1_767_052_800_000_u64;

    let mgr = TravelModeManager::new(&personal, &state_path);
    mgr.ensure_schema().expect("ensure schema");

    // 1. Missing/fabricated db_path MUST fail closed instead of silently skipping the purge.
    let missing_id = VaultId::new_v7(t0, [0xab; 10]);
    let missing_err = mgr
        .enable_travel_mode(
            vec![ManagedLocalVault {
                vault_id: missing_id,
                vault_name: "Fabricated".to_owned(),
                db_path: tmp.path().join(format!("{missing_id}.db")),
                share_id: None,
                resync_peers: vec![],
                virtual_device_endpoint: None,
                handle: None,
            }],
            t0 + 100,
        )
        .await
        .expect_err("nonexistent db_path must fail closed rather than silently skipping purge");
    assert!(matches!(missing_err, StoreError::Validation(_)));
    assert!(!state_path.exists());

    // 2. Live Arc<PrivateBase> clone preventing clean close MUST fail closed without unlinking
    //    files under an open SQLite descriptor.
    let leaked_pb_clone = Arc::clone(work.privatebase());
    let open_err = mgr
        .enable_travel_mode(
            vec![ManagedLocalVault {
                vault_id: work_id,
                vault_name: "Work".to_owned(),
                db_path: work_path.clone(),
                share_id: None,
                resync_peers: vec![],
                virtual_device_endpoint: None,
                handle: Some(work),
            }],
            t0 + 200,
        )
        .await
        .expect_err("still-open handle clone must fail closed");
    assert!(matches!(open_err, StoreError::Validation(_)));
    assert!(
        work_path.exists(),
        "work.db must not be unlinked while another handle remains open"
    );

    drop(leaked_pb_clone);
    personal.close().await;
}
