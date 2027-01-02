// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop End-to-End Multi-Feature Vault Test Suite (`arxiph-store`, Wave 5 — `W5-E2E-DESKTOP`,
//! T34, Seam W5-S6).
//!
//! Exercises all six core desktop vault journeys end-to-end against real Private Base encrypted
//! SQLite databases (`QuickstartKeystore::InMemoryTest`, loopback P2P / in-memory rendezvous):
//! 1. Key-evicting vault lock (`E7201` `SecretHandle` invalidation, search-index wipe, `E7200`
//!    fail-closed reads) + `ReceiveAndPark` ciphertext-only locked sync and unlock drain.
//! 2. Multi-device CRDT sync convergence (`Counter` + `Max` merge rules) + losing concurrent
//!    password history retention in `privatebase_col_history` + `restore_password_history`.
//! 3. Shared Vault RBAC (`Owner`/`Admin`/`Editor`/`Viewer` + `E6003` Viewer refusal + agent-seat
//!    guards) + member eviction `VaultItemKey` rotation (`X-Wing` + `ML-DSA-65 + Ed25519`
//!    `PqVaultKeyEnvelope`) + unconditional `personal.db` escrow refusal + offline-verified
//!    `.pbevidence` compliance export.
//! 4. Arxiph Sends (create, password gate, burn-after-read `max_opens = 1` `E7806`, revoke
//!    `E7801`) + Sensitive-Data Requests (X-Wing `seal_collect_submission`, adversarial URL-only
//!    decryption refusal `7823`, unwrap, `RequestService` ingest, vault import with sealed
//!    `BlobRef` attachment, and purge-on-revoke).
//! 5. Travel Mode selective local purge without CRDT delete tombstones (`0o600` secret-free
//!    manifest) + ML-DSA-65 + Ed25519 audit manifest signing/verification + two-device clean
//!    re-sync on disable.
//! 6. Post-Quantum Emergency Access (`X-Wing` + `ML-DSA-65 + Ed25519`): invite, confirm & seal,
//!    request, early-release refusal, wait-period expiry approval & offline guardian open, plus
//!    owner veto/rejection wiping the stored sealed envelope.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::recipient::RecipientSecretKey;
use arxiph_crypto::sealed_envelope::{
    DataKey, generate_wrapping_key, wrapping_key_from_seed_deterministic,
};
use arxiph_crypto::secret::{ExposeSecret, REDACTED, SecretString, secret_bytes, secret_string};
use arxiph_crypto::signature::{
    TaggedVerifyingKey, VaultSigningKey, signing_key_from_seeds_deterministic,
};
use arxiph_crypto::{SecurityLevel, VaultItemKey, VaultKey, derive_vault_item_key};
use arxiph_store::emergency::{
    DEFAULT_EMERGENCY_WAIT_SECS, EMERGENCY_ACCESS_TABLE, EMERGENCY_SEALED_ENVELOPE_COLUMN,
    EMERGENCY_WRAP_ALG_MLKEM1024_V2, EmergencyAccessLevel, EmergencyAccessManager,
    EmergencyGrantStatus, EmergencyRecoverySecret, MIN_EMERGENCY_WAIT_SECS,
    sign_emergency_transition, verify_emergency_transition,
};
use arxiph_store::items::record_item_use;
use arxiph_store::requests::{
    CreateDataRequest, DEFAULT_REQUEST_LINK_BASE, RequestFieldKindDto, RequestFieldSpec,
    RequestService, RequestStatus, SubmittedAnswer, SubmittedAnswerValue,
};
use arxiph_store::sends::{
    CreateSendRequest, DEFAULT_SEND_LINK_BASE, SendKind, SendService, SendStatus,
    VdShareLinkBackend, decode_send_payload_json,
};
use arxiph_store::shared::{
    PERSONAL_VAULT_DB_NAME, SHARED_VAULT_WRAP_ALG_MLKEM1024_V2, SharedVaultManager,
    TenantAnchorOptions, VaultRole, verify_evidence_pack_offline,
};
use arxiph_store::travel::{
    ManagedLocalVault, TravelModeManager, sign_travel_audit_manifest, verify_travel_audit_manifest,
};
use arxiph_store::{
    ArxiphVault, DEFAULT_PRIVATEBASE_APP_ID, ItemType, SearchQuery, StoreError, VaultOpenOptions,
    VaultProfile, VaultStore as _,
};
use link_core::{
    CollectAnswerV1, CollectFieldKind, CollectFieldV1, CollectIntake, CollectManifestV1,
    CollectValueV1, LINK_FLAG_COLLECT, LINK_FLAG_PASSWORD, LINK_ROWS_FORMAT, LINK_ROWS_MIME,
    LinkCell, LinkContentKind, LinkError, LinkFetch, LinkFragmentV1, LinkHint, LinkKeys,
    LinkLocator, LinkManifestV1, LinkRequest, LinkRequestEnvelope, LinkResponse, LinkRowsDocument,
    LinkRowsTable, LinkSecret, StoreHint, build_link_entry, content_fingerprint, decode_link_url,
    decode_sealed_collect_submission, derive_locator, encode_link_url, encode_rows_document,
    generate_link_passphrase, generate_link_signing_seed, link_key_fingerprint,
    link_signing_key_from_seed, open_collect_manifest, open_collect_submission,
    seal_collect_manifest, seal_collect_submission, seal_link_chunk, seal_link_manifest,
    store_object_path, stretch_link_password, validate_custom_link_password,
    verify_link_request_proof,
};
use privatebase::evidence::Period;
use privatebase::roles::{Action, Role};
use privatebase::shares::{AcceptShareDestination, ShareOptions};
use privatebase::sync_engine::app_lock::PARK_ENTRY_FILE_EXT_V2;
use privatebase::sync_engine::links::open::open_link_with_fetch;
use privatebase::sync_engine::share::setup::{
    InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
    detach_share_runtime, run_live_claim_responder,
};
use privatebase::tenant::{CreateTenantOptions, TenantPolicy};
use privatebase::{
    Expiry, LinkAvailability, LinkConfig, LinkMode, LinkOptions, LinkPassword, LinkReach,
    LinkTarget, LockConfig, LockState, LockedSyncMode, OpenLinkOptions, OpenedLink, Options,
    ParkState, PrivateBase, QueryRowExt as _, QuickstartKeystore, RevokeLinkOptions,
    RevokeLinkReport, ShareLink, SqlValue, error_code,
};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_798_588_800_000;
const MASTER_PASSWORD: &str = "e2e-vault-master-passphrase-2026!";
const MOCK_VD_STORE_URL: &str = "https://vd.e2e.arxiph.test/l/v1";
const TEST_APP_ID: [u8; 16] = [0xE5; 16];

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

fn shared_pb_options(key_slot: &str, db_name: &str) -> Options {
    Options::new()
        .database_name(db_name)
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr("127.0.0.1:0".parse().expect("loopback addr"))
        .lan_discovery(false)
        .ephemeral(true)
}

fn loopback_any_addr() -> std::net::SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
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

fn arxiph_app_id_bytes() -> [u8; 16] {
    let mut app_id = [0u8; 16];
    hex::decode_to_slice(DEFAULT_PRIVATEBASE_APP_ID, &mut app_id)
        .expect("DEFAULT_PRIVATEBASE_APP_ID is 32 hex chars");
    app_id
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn configure_hub(vault: &ArxiphVault, hub: &Arc<InMemoryRendezvousHub>) {
    configure_share_setup(
        &vault.privatebase().database().expect("open database"),
        ShareSetupConfig {
            app_id: TEST_APP_ID,
            relay_hint: "relay://w5-e2e-vault.local:4433".to_owned(),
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

fn sample_login(
    vault: &ArxiphVault,
    seed: u8,
    title: &str,
    password: &str,
    now_ms: u64,
) -> VaultItem {
    let item_id = ItemId::new_v7(now_ms, [seed; 10]);
    VaultItem::new(
        ItemMetadata::new(item_id, vault.vault_id(), ItemType::Login, title, now_ms),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice@basedatum.dev".to_owned()),
            password: Some(SecretString::from(password)),
            ..LoginItem::default()
        }))),
    )
    .expect("valid login item")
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

fn item_and_meta_synced(vault: &ArxiphVault, id: ItemId) -> bool {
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
        .is_some_and(|handle| {
            let non_empty = handle
                .reveal_bytes()
                .is_ok_and(|bytes| !bytes.as_slice().is_empty());
            handle.close();
            non_empty
        });
    if !has_meta_key {
        return false;
    }

    let id_str = id.to_string();
    let has_item_row = pb
        .query("SELECT id FROM vault_items WHERE id = ?1", (&id_str,))
        .is_ok_and(|r| !r.rows.is_empty());
    if !has_item_row {
        return false;
    }

    let has_secret = |col: &str| {
        pb.get_secret("vault_items", (&id_str,), col)
            .ok()
            .flatten()
            .is_some_and(|handle| {
                let non_empty = handle
                    .reveal_bytes()
                    .is_ok_and(|bytes| !bytes.as_slice().is_empty());
                handle.close();
                non_empty
            })
    };
    has_secret("wrapped_item_key") && has_secret("payload_secret")
}

fn read_secret_bytes(vault: &ArxiphVault, id_str: &str, col: &str) -> Option<Vec<u8>> {
    let handle = vault
        .privatebase()
        .get_secret("vault_items", (id_str,), col)
        .ok()
        .flatten()?;
    let bytes = handle.reveal_bytes().ok().map(|b| b.as_slice().to_vec());
    handle.close();
    bytes.filter(|b| !b.is_empty())
}

fn read_secret_text(vault: &ArxiphVault, id_str: &str, col: &str) -> Option<String> {
    let handle = vault
        .privatebase()
        .get_secret("vault_items", (id_str,), col)
        .ok()
        .flatten()?;
    let text = handle.reveal_text().ok().map(|s| s.as_str().to_owned());
    handle.close();
    text.filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// 1. Key-Evicting Lock (E7201) + ReceiveAndPark Ciphertext Spooling
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_lock_evicts_keys_e7201_and_receive_and_park_spools_ciphertext() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let path_a = dir_a.path().join("a.db");
    let path_b = dir_b.path().join("b.db");

    let addr_a = "127.0.0.1:0".parse().expect("loopback addr");
    let addr_b = "127.0.0.1:0".parse().expect("loopback addr");

    let vault_a = ArxiphVault::open(
        &path_a,
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("w5-e2e-park-a", addr_a)),
    )
    .await
    .expect("open vault A");

    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = Arc::new(
        PrivateBase::join_with(&path_b, invite, p2p_pb_options("w5-e2e-park-b", addr_b))
            .await
            .expect("join B"),
    );
    let vault_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Desktop).expect("wrap vault B");
    // A joined vault refuses all data access until it has a master password.
    vault_b
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure password on B");

    // Seed an item on A and sync to B.
    let seed = sample_login(
        &vault_a,
        0x10,
        "Primary Login",
        "pre-lock-secret-pw",
        TEST_NOW_MS,
    );
    let seed_id = seed.metadata.id;
    vault_a
        .put_item(&seed, TEST_NOW_MS)
        .await
        .expect("put seed on A");

    wait_until("seed synced to B", Duration::from_secs(20), || {
        item_and_meta_synced(&vault_b, seed_id)
            && read_secret_text(&vault_b, &seed_id.to_string(), "password_secret").is_some()
    })
    .await;

    // Wait for the internal `WatchGuard` on B to observe the synced row and hydrate the RAM
    // search index, then grab a live SecretHandle on B before lock.
    let pre_hits = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let hits = vault_b
                .search(&SearchQuery {
                    text: "primary".to_owned(),
                    ..SearchQuery::default()
                })
                .await
                .expect("pre-lock search");
            if !hits.is_empty() || tokio::time::Instant::now() >= deadline {
                break hits;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    assert_eq!(pre_hits.len(), 1);
    assert_eq!(vault_b.search_index_len(), 1);

    let seed_id_str = seed_id.to_string();
    let handle = vault_b
        .privatebase()
        .get_secret("vault_items", (&seed_id_str,), "password_secret")
        .expect("get_secret")
        .expect("password_secret present");
    assert!(handle.is_valid());

    // Configure ReceiveAndPark on B and lock.
    let mut park_cfg = vault_b.privatebase().park_config();
    park_cfg.fetch_poll_interval = Duration::from_millis(250);
    vault_b
        .privatebase()
        .set_park_config(park_cfg)
        .expect("set park config");
    vault_b
        .privatebase()
        .set_lock_config(
            LockConfig::never().locked_sync_mode(LockedSyncMode::receive_and_park_default()),
        )
        .expect("enable ReceiveAndPark");

    let lock_ev = vault_b.lock().expect("lock B");
    assert_eq!(lock_ev.state, LockState::Locked);
    assert!(vault_b.is_locked());
    assert_eq!(vault_b.search_index_len(), 0);
    assert_eq!(
        vault_b.privatebase().park_status().state,
        ParkState::Parking
    );

    // Pre-lock SecretHandle must be invalidated with E7201; reads fail closed with E7200.
    assert!(!handle.is_valid());
    let handle_err = handle
        .reveal_text()
        .expect_err("SecretHandle must fail with E7201 after lock");
    assert_eq!(error_code(&handle_err), 7201);
    assert!(matches!(
        StoreError::from_privatebase(handle_err),
        StoreError::SecretHandleInvalidated
    ));
    let get_err = vault_b
        .get_item(seed_id)
        .await
        .expect_err("get_item while locked");
    assert!(matches!(get_err, StoreError::Locked));
    assert_eq!(get_err.privatebase_code(), Some(7200));

    // Device A writes a fresh secret while B is locked.
    let needle = "w5-parked-ciphertext-secret-9988";
    let parked = sample_login(
        &vault_a,
        0x11,
        "Arrived While Locked",
        needle,
        TEST_NOW_MS + 500,
    );
    let parked_id = parked.metadata.id;
    vault_a
        .put_item(&parked, TEST_NOW_MS + 500)
        .await
        .expect("put parked item on A");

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
            "parked batch file must contain ciphertext only"
        );
    }

    // Unlock B: parked batches apply and decrypt cleanly.
    let unlock_ev = vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock B");
    assert_eq!(unlock_ev.state, LockState::Unlocked);

    wait_until("parked item applied on B", Duration::from_secs(15), || {
        item_and_meta_synced(&vault_b, parked_id)
    })
    .await;

    let loaded = vault_b.get_item(parked_id).await.expect("decrypt parked");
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

// ---------------------------------------------------------------------------
// 2. Multi-Device CRDT Sync + Losing Password History Retention
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_two_device_crdt_sync_and_losing_password_history_retention() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let addr_a = loopback_any_addr();
    let addr_b = loopback_any_addr();

    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("w5-e2e-sync-a", addr_a)),
    )
    .await
    .expect("open A");

    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = Arc::new(
        PrivateBase::join_with(
            dir_b.path().join("personal.db"),
            invite,
            p2p_pb_options("w5-e2e-sync-b", addr_b),
        )
        .await
        .expect("join B"),
    );
    let vault_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Desktop).expect("wrap vault B");
    assert_eq!(vault_a.vault_id(), vault_b.vault_id());
    // A joined vault refuses all data access until it has a master password.
    vault_b
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure password on B");

    let seed = sample_login(&vault_a, 0x22, "GitHub", "initial-pw-v1", TEST_NOW_MS);
    let item_id = seed.metadata.id;
    vault_a
        .put_item(&seed, TEST_NOW_MS)
        .await
        .expect("put seed");

    wait_until("initial item synced to B", Duration::from_secs(20), || {
        item_and_meta_synced(&vault_b, item_id)
            && read_secret_text(&vault_b, &item_id.to_string(), "password_secret").is_some()
    })
    .await;

    // Partition B offline and perform concurrent password updates + use counters on both devices.
    vault_b.privatebase().stop_sync().await;
    let pw_a = "device-a-concurrent-pw";
    let pw_b = "device-b-concurrent-pw";

    let mut edit_a = vault_a.get_item(item_id).await.expect("load A");
    if let ItemContent::Login(ref mut l) = edit_a.payload.content {
        l.password = Some(SecretString::from(pw_a));
    }
    vault_a
        .put_item(&edit_a, TEST_NOW_MS + 1_000)
        .await
        .expect("edit A");
    record_item_use(&vault_a, item_id, TEST_NOW_MS + 2_000).expect("use A");

    let mut edit_b = vault_b.get_item(item_id).await.expect("load B");
    if let ItemContent::Login(ref mut l) = edit_b.payload.content {
        l.password = Some(SecretString::from(pw_b));
    }
    vault_b
        .put_item(&edit_b, TEST_NOW_MS + 1_500)
        .await
        .expect("edit B");
    record_item_use(&vault_b, item_id, TEST_NOW_MS + 3_000).expect("use B");

    // Reconnect and wait for CRDT convergence (use_count == 2, last_used_at_ms == t0 + 3_000).
    vault_b
        .privatebase()
        .start_sync()
        .await
        .expect("restart sync B");
    let id_str = item_id.to_string();
    let expected_last = Some(i64::try_from(TEST_NOW_MS + 3_000).unwrap_or(0));

    wait_until(
        "CRDT counter, Max, and secret-column convergence",
        Duration::from_secs(20),
        || {
            let a = vault_a
                .privatebase()
                .query(
                    "SELECT use_count, last_used_at_ms FROM vault_items WHERE id = ?1",
                    (&id_str,),
                )
                .ok()
                .and_then(|r| r.rows.first().map(|row| (row.as_i64(0), row.as_i64(1))));
            let b = vault_b
                .privatebase()
                .query(
                    "SELECT use_count, last_used_at_ms FROM vault_items WHERE id = ?1",
                    (&id_str,),
                )
                .ok()
                .and_then(|r| r.rows.first().map(|row| (row.as_i64(0), row.as_i64(1))));
            if a != Some((Some(2), expected_last)) || b != Some((Some(2), expected_last)) {
                return false;
            }
            let payload_a = read_secret_bytes(&vault_a, &id_str, "payload_secret");
            let payload_b = read_secret_bytes(&vault_b, &id_str, "payload_secret");
            let pw_col_a = read_secret_text(&vault_a, &id_str, "password_secret");
            let pw_col_b = read_secret_text(&vault_b, &id_str, "password_secret");
            payload_a.is_some()
                && payload_a == payload_b
                && pw_col_a.is_some()
                && pw_col_a == pw_col_b
        },
    )
    .await;

    let final_a = vault_a.get_item(item_id).await.expect("final A");
    let final_b = vault_b.get_item(item_id).await.expect("final B");
    let extract_pw = |item: &VaultItem| match &item.payload.content {
        ItemContent::Login(l) => l
            .password
            .as_ref()
            .expect("password")
            .expose_secret()
            .to_owned(),
        other => panic!("expected Login, got {other:?}"),
    };
    let winner_a = extract_pw(&final_a);
    let winner_b = extract_pw(&final_b);
    assert_eq!(winner_a, winner_b);
    let col_winner =
        read_secret_text(&vault_a, &id_str, "password_secret").expect("converged password_secret");
    assert!(col_winner == pw_a || col_winner == pw_b);
    let loser = if col_winner == pw_a { pw_b } else { pw_a };

    wait_until(
        "losing concurrent password in privatebase_col_history",
        Duration::from_secs(10),
        || {
            vault_a
                .privatebase()
                .list_column_history("vault_items", (&id_str,), "password_secret", None)
                .ok()
                .is_some_and(|entries| {
                    entries.iter().any(|e| match &e.value {
                        privatebase::ColumnHistoryValue::Secret(h) => {
                            h.reveal_text().ok().is_some_and(|s| s.as_str() == loser)
                        }
                        _ => false,
                    })
                })
        },
    )
    .await;

    let history = vault_a
        .list_password_history(item_id, None)
        .await
        .expect("list password history");
    let loser_snap = history
        .iter()
        .find(|s| s.password.expose_secret() == loser)
        .expect("losing password preserved");
    assert!(!format!("{loser_snap:?}").contains(loser));

    vault_a
        .restore_password_history(item_id, &loser_snap.entry_id, TEST_NOW_MS + 10_000)
        .await
        .expect("restore losing password");
    assert_eq!(
        extract_pw(&vault_a.get_item(item_id).await.expect("restored")),
        loser
    );

    vault_b.close().await;
    vault_a.close().await;
}

// ---------------------------------------------------------------------------
// 3. Shared Vault RBAC + Eviction Rotation + Personal Isolation + .pbevidence
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_shared_vault_rbac_eviction_rotation_personal_isolation_and_offline_evidence() {
    let tmp = TempDir::new().expect("tempdir");

    // 3a. Personal vault unconditionally refuses enterprise tenant anchoring/escrow.
    let personal = ArxiphVault::open(
        tmp.path().join(PERSONAL_VAULT_DB_NAME),
        offline_options("Personal", "w5-e2e-personal-iso"),
    )
    .await
    .expect("open personal.db");
    let personal_mgr = SharedVaultManager::new(&personal);
    assert!(matches!(
        personal_mgr.create_enterprise_tenant(CreateTenantOptions {
            name: "Acme Corp".to_owned(),
            additional_keyholders: Vec::new(),
            threshold: None,
            policy: TenantPolicy::default(),
        }),
        Err(StoreError::Validation(_))
    ));
    personal.close().await;

    // 3b. Three-member shared vault (Alice=Owner, Bob=Editor, Carol=Viewer).
    let hub = InMemoryRendezvousHub::new();
    let alice = ArxiphVault::open(
        tmp.path().join("team-alice.db"),
        VaultOpenOptions::new("Team Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(shared_pb_options("w5-e2e-sh-alice", "team_shared")),
    )
    .await
    .expect("open alice");
    let bob = ArxiphVault::open(
        tmp.path().join("team-bob.db"),
        VaultOpenOptions::new("Team Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(shared_pb_options("w5-e2e-sh-bob", "team_shared")),
    )
    .await
    .expect("open bob");
    let carol = ArxiphVault::open(
        tmp.path().join("team-carol.db"),
        VaultOpenOptions::new("Team Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(shared_pb_options("w5-e2e-sh-carol", "team_shared")),
    )
    .await
    .expect("open carol");

    configure_hub(&alice, &hub);
    configure_hub(&bob, &hub);
    configure_hub(&carol, &hub);

    let secret_sentinel = "TREASURY_E2E_SECRET_NEVER_IN_EVIDENCE_77";
    let seed = sample_login(&alice, 0x31, "Treasury", secret_sentinel, TEST_NOW_MS);
    let seed_id = seed.metadata.id;
    alice
        .put_item(&seed, TEST_NOW_MS)
        .await
        .expect("alice put seed");
    let old_vik = read_vault_item_key_raw(&alice);

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let responder = tokio::spawn(run_live_claim_responder(
        alice.privatebase().database().expect("alice db"),
        cancel_rx,
    ));

    let alice_mgr = SharedVaultManager::new(&alice);
    let bob_mgr = SharedVaultManager::new(&bob);
    let carol_mgr = SharedVaultManager::new(&carol);

    let bob_invite = alice_mgr
        .create_shared_vault_invite(ShareOptions::role(Role::Editor))
        .await
        .expect("invite bob");
    let bob_info = bob_mgr
        .accept_shared_vault_invite(&bob_invite, AcceptShareDestination::database("team_shared"))
        .await
        .expect("bob accepts");
    let share_id = bob_info.id.to_hex();

    let carol_invite = alice_mgr
        .invite_member(&share_id, VaultRole::Viewer, Some("Carol"))
        .await
        .expect("invite carol");
    let _ = carol_mgr
        .accept_shared_vault_invite(
            &carol_invite,
            AcceptShareDestination::database("team_shared"),
        )
        .await
        .expect("carol accepts");

    let _ = cancel_tx.send(true);
    let _ = responder.await;

    // RBAC checks: Owner, Editor, Viewer; Viewer write fails with E6003; agent-seat guard.
    assert_eq!(
        alice_mgr.my_role(&share_id).expect("role"),
        VaultRole::Owner
    );
    assert_eq!(bob_mgr.my_role(&share_id).expect("role"), VaultRole::Editor);
    assert_eq!(
        carol_mgr.my_role(&share_id).expect("role"),
        VaultRole::Viewer
    );
    assert!(
        bob_mgr
            .can_perform(&share_id, Action::Insert, "vault_items")
            .expect("editor insert")
    );
    assert!(
        !carol_mgr
            .can_perform(&share_id, Action::Insert, "vault_items")
            .expect("viewer insert")
    );

    let bob_item = sample_login(&bob, 0x32, "Staging", "bob-pw", TEST_NOW_MS + 1_000);
    bob.put_item(&bob_item, TEST_NOW_MS + 1_000)
        .await
        .expect("editor write succeeds");
    let carol_item = sample_login(&carol, 0x33, "Denied", "carol-pw", TEST_NOW_MS + 2_000);
    let viewer_err = carol
        .put_item(&carol_item, TEST_NOW_MS + 2_000)
        .await
        .expect_err("viewer write must fail");
    assert_eq!(viewer_err.privatebase_code(), Some(6003));

    alice_mgr
        .ensure_can_manage_agent_seats(&share_id)
        .expect("owner manages seats");
    assert!(bob_mgr.ensure_can_manage_agent_seats(&share_id).is_err());

    // Promote Bob to Admin, then evict Carol and rotate VaultItemKey (X-Wing + ML-DSA-65/Ed25519).
    let members = alice_mgr.list_members(&share_id).expect("members");
    let bob_hex = members
        .iter()
        .find(|m| !m.is_local && m.role == VaultRole::Editor)
        .expect("bob member")
        .member_id_hex
        .clone();
    let carol_hex = members
        .iter()
        .find(|m| !m.is_local && m.role == VaultRole::Viewer)
        .expect("carol member")
        .member_id_hex
        .clone();

    let promoted = alice_mgr
        .set_member_role(&share_id, &bob_hex, VaultRole::Admin)
        .await
        .expect("promote bob");
    assert_eq!(promoted.role, VaultRole::Admin);

    let bob_sk = RecipientSecretKey::from_seed_cnsa2(&[0x55; 32]);
    let carol_sk = RecipientSecretKey::from_seed_cnsa2(&[0x66; 32]);
    let issuer_sk = VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x77; 32])
        .expect("CNSA 2.0 issuer sk");
    let issuer_vk = issuer_sk.verifying_key();

    let rot = alice_mgr
        .evict_member_and_rotate_keys(
            &share_id,
            &carol_hex,
            &[(bob_hex, bob_sk.public_key())],
            &issuer_sk,
            TEST_NOW_MS + 5_000,
        )
        .await
        .expect("evict carol and rotate keys");
    assert_eq!(rot.previous_key_version, 1);
    assert_eq!(rot.new_key_version, 2);
    assert_eq!(rot.items_rewrapped, 1);
    assert_eq!(rot.security_level, SecurityLevel::Cnsa2);

    let new_vik = read_vault_item_key_raw(&alice);
    assert_ne!(old_vik, new_vik);
    let reloaded = alice.get_item(seed_id).await.expect("get rewrapped item");
    assert_eq!(reloaded.metadata.key_version, 2);

    let env = &rot.recipient_envelopes[0];
    assert_eq!(env.alg_id, SHARED_VAULT_WRAP_ALG_MLKEM1024_V2);
    assert_eq!(env.signature_alg_id, 0x12);
    assert_eq!(
        SharedVaultManager::open_vault_key_envelope(env, &bob_sk, SecurityLevel::Cnsa2, &issuer_vk)
            .expect("bob unwraps"),
        new_vik
    );
    assert!(
        SharedVaultManager::open_vault_key_envelope(
            env,
            &carol_sk,
            SecurityLevel::Cnsa2,
            &issuer_vk
        )
        .is_err()
    );

    let mut bad_sig = env.clone();
    bad_sig.attestation.signature[0] ^= 0xff;
    assert!(
        SharedVaultManager::open_vault_key_envelope(
            &bad_sig,
            &bob_sk,
            SecurityLevel::Cnsa2,
            &issuer_vk
        )
        .is_err()
    );

    // 3c. Anchor shared vault to enterprise tenant and export offline-verified .pbevidence pack.
    let tenant = alice_mgr
        .create_enterprise_tenant(CreateTenantOptions {
            name: "Acme Enterprise".to_owned(),
            additional_keyholders: Vec::new(),
            threshold: None,
            policy: TenantPolicy::default(),
        })
        .expect("create tenant");
    let anchored = alice_mgr
        .anchor_shared_vault_to_tenant(
            &share_id,
            &TenantAnchorOptions {
                tenant_id_hex: tenant.tenant_id_hex,
                require_key_log: true,
            },
        )
        .expect("anchor share");
    assert_eq!(anchored.anchored_share_count, 1);

    let now = now_unix_secs();
    let attestor_sk =
        signing_key_from_seeds_deterministic([0x81; 32], [0x82; 32]).expect("attestor key");
    let verify_opts = evidence_verify::VerifyOptions {
        attestor_keys: vec![attestor_sk.verifying_key().clone()],
        ..evidence_verify::VerifyOptions::default()
    };
    let evidence = alice_mgr
        .export_and_verify_evidence(
            &share_id,
            Period::range(now.saturating_sub(3_600), now),
            &verify_opts,
        )
        .await
        .expect("export and offline verify evidence");
    assert!(evidence.verified_offline);
    let pack_text = std::str::from_utf8(&evidence.pack_bytes).expect("utf8 jsonl");
    assert!(!pack_text.contains(secret_sentinel));
    assert!(!evidence.summary_json.contains(secret_sentinel));

    let mut tampered = evidence.pack_bytes;
    tampered.extend_from_slice(b"{\"t\":\"tampered\"}\n");
    assert!(verify_evidence_pack_offline(&tampered, &verify_opts).is_err());

    detach_share_runtime(&alice.privatebase().database().expect("alice db"));
    detach_share_runtime(&bob.privatebase().database().expect("bob db"));
    detach_share_runtime(&carol.privatebase().database().expect("carol db"));
    carol.close().await;
    bob.close().await;
    alice.close().await;
}

// ---------------------------------------------------------------------------
// 4. Sends (create/open/burn-after-read/revoke) + PQ Requests (seal/unwrap/import)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct StoredVdLink {
    locator: LinkLocator,
    store_open_key: [u8; 32],
    manifest_object: Vec<u8>,
    chunks: HashMap<[u8; 32], Vec<u8>>,
    max_opens: Option<u32>,
    opens_used: u32,
    valid_tokens: HashSet<[u8; 16]>,
    revoked: bool,
    store_objects_deleted: bool,
}

#[derive(Default)]
struct MockVdState {
    by_locator: HashMap<[u8; 16], StoredVdLink>,
    locator_by_link_id: HashMap<String, [u8; 16]>,
    next_id: u32,
}

struct MockVdBackend {
    pb: Arc<PrivateBase>,
    now_ms: u64,
    state: Arc<Mutex<MockVdState>>,
}

struct MockOfflineFetch {
    state: Arc<Mutex<MockVdState>>,
    now_ms: u64,
}

#[async_trait::async_trait]
impl LinkFetch for MockOfflineFetch {
    async fn device_request(
        &self,
        _hints: &[LinkHint],
        _envelope: &LinkRequestEnvelope,
    ) -> Result<LinkResponse, LinkError> {
        Err(LinkError::Transport("sender offline".to_owned()))
    }

    async fn store_get(&self, _base_url: &str, path: &str) -> Result<Option<Vec<u8>>, LinkError> {
        let guard = self.state.lock().expect("lock state");
        for entry in guard.by_locator.values() {
            let is_manifest = store_object_path(entry.locator, None) == path;
            if entry.revoked && is_manifest {
                return Err(LinkError::Revoked("link revoked".to_owned()));
            }
            if entry.store_objects_deleted || entry.revoked {
                continue;
            }
            if is_manifest {
                return Ok(Some(entry.manifest_object.clone()));
            }
            for (&cid, obj) in &entry.chunks {
                if store_object_path(entry.locator, Some(cid)) == path {
                    return Ok(Some(obj.clone()));
                }
            }
        }
        Ok(None)
    }

    async fn store_request(
        &self,
        _base_url: &str,
        envelope: &LinkRequestEnvelope,
    ) -> Result<LinkResponse, LinkError> {
        let mut guard = self.state.lock().expect("lock state");
        let Some(entry) = guard.by_locator.get_mut(&envelope.locator) else {
            return Ok(LinkResponse::Error {
                code: 7815,
                message: "not found".to_owned(),
            });
        };
        if entry.revoked || entry.store_objects_deleted {
            return Ok(LinkResponse::Error {
                code: 7801,
                message: "revoked".to_owned(),
            });
        }
        if verify_link_request_proof(&entry.store_open_key, envelope, self.now_ms).is_err() {
            return Ok(LinkResponse::Error {
                code: 7803,
                message: "invalid proof".to_owned(),
            });
        }
        match envelope.request {
            LinkRequest::Open => {
                if let Some(max) = entry.max_opens
                    && entry.opens_used >= max
                {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "max opens reached".to_owned(),
                    });
                }
                entry.opens_used = entry.opens_used.saturating_add(1);
                let mut tok = [0u8; 16];
                tok[0..4].copy_from_slice(&entry.opens_used.to_le_bytes());
                entry.valid_tokens.insert(tok);
                let opens_left = entry
                    .max_opens
                    .map(|max| max.saturating_sub(entry.opens_used));
                Ok(LinkResponse::Opened {
                    open_token: tok,
                    opens_left,
                })
            }
            LinkRequest::GetManifest { open_token } => {
                let Some(tok) = open_token.filter(|t| entry.valid_tokens.contains(t)) else {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "invalid open token".to_owned(),
                    });
                };
                let _ = tok;
                Ok(LinkResponse::Manifest {
                    object: entry.manifest_object.clone(),
                })
            }
            LinkRequest::GetChunk {
                chunk_id,
                open_token,
            } => {
                let Some(tok) = open_token.filter(|t| entry.valid_tokens.contains(t)) else {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "invalid open token".to_owned(),
                    });
                };
                let _ = tok;
                match entry.chunks.get(&chunk_id) {
                    Some(obj) => Ok(LinkResponse::Chunk {
                        object: obj.clone(),
                    }),
                    None => Ok(LinkResponse::Error {
                        code: 7815,
                        message: "chunk not found".to_owned(),
                    }),
                }
            }
            _ => Ok(LinkResponse::Error {
                code: 7812,
                message: "unsupported".to_owned(),
            }),
        }
    }

    fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

#[async_trait::async_trait]
impl VdShareLinkBackend for MockVdBackend {
    async fn create_vd_stored_link(
        &self,
        target: LinkTarget,
        options: LinkOptions,
    ) -> Result<ShareLink, StoreError> {
        let payload_id = match &target {
            LinkTarget::Row {
                table,
                key: SqlValue::Text(id),
            } if table == "send_payloads" => id.clone(),
            _ => {
                return Err(StoreError::Validation(
                    "expected send_payloads row target".to_owned(),
                ));
            }
        };
        let qr = self
            .pb
            .query(
                "SELECT id, send_kind, title, payload_json, hide_sender, created_at_ms \
                 FROM send_payloads WHERE id = ?1",
                [payload_id.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;
        let row = qr.rows.first().expect("send_payloads row");

        let secret = LinkSecret::generate();
        let locator = derive_locator(&secret);
        let (generated_password, stretched_pw) = match &options.password {
            LinkPassword::None => (None, None),
            LinkPassword::Generate => {
                let phrase = generate_link_passphrase();
                let stretched = stretch_link_password(&phrase, locator).expect("stretch");
                (Some(phrase), Some(stretched))
            }
            LinkPassword::Custom(pw) => {
                validate_custom_link_password(pw).map_err(|err| StoreError::Link {
                    code: u32::from(err.code()),
                    message: err.to_string(),
                })?;
                let stretched = stretch_link_password(pw, locator).expect("stretch");
                (None, Some(stretched))
            }
        };

        let keys = LinkKeys::derive(&secret, stretched_pw.as_ref());
        let signing_seed = generate_link_signing_seed();
        let signing_key = link_signing_key_from_seed(&signing_seed).expect("signing key");
        let link_fpr = link_key_fingerprint(signing_key.verifying_key());

        let rows_doc = LinkRowsDocument {
            format: LINK_ROWS_FORMAT.to_owned(),
            database: "personal".to_owned(),
            root: Some("send_payloads".to_owned()),
            tables: vec![LinkRowsTable {
                name: "send_payloads".to_owned(),
                primary_key: vec!["id".to_owned()],
                columns: vec![
                    "id".to_owned(),
                    "send_kind".to_owned(),
                    "title".to_owned(),
                    "payload_json".to_owned(),
                    "attachment_ref".to_owned(),
                    "hide_sender".to_owned(),
                    "created_at_ms".to_owned(),
                ],
                withheld: Vec::new(),
                rows: vec![vec![
                    LinkCell::Text(payload_id),
                    LinkCell::Text(row.as_str(1).unwrap_or("text").to_owned()),
                    LinkCell::Text(row.as_str(2).unwrap_or("").to_owned()),
                    LinkCell::Text(row.as_str(3).unwrap_or("{}").to_owned()),
                    LinkCell::Null,
                    LinkCell::Integer(row.as_i64(4).unwrap_or(0)),
                    LinkCell::Integer(row.as_i64(5).unwrap_or(0)),
                ]],
            }],
        };

        let rows_bytes = encode_rows_document(&rows_doc).expect("encode rows.json");
        let (rows_entry, rows_chunks) =
            build_link_entry(&keys, "rows.json", LINK_ROWS_MIME, &rows_bytes);
        let mut sealed_chunks = HashMap::new();
        for (cid, plain) in rows_chunks {
            sealed_chunks.insert(
                cid,
                seal_link_chunk(&keys, cid, &plain).expect("seal chunk"),
            );
        }
        let entries = vec![rows_entry];
        let expires_at_ms = options
            .expires
            .resolve(self.now_ms)
            .map_err(StoreError::from_privatebase)?;
        let manifest = LinkManifestV1 {
            locator: locator.0,
            app_id: arxiph_app_id_bytes(),
            kind: LinkContentKind::Rows,
            title: options.title.clone(),
            live: options.live,
            edit: options.mode == LinkMode::Edit,
            version: 1,
            built_at_ms: self.now_ms,
            expires_at_ms: expires_at_ms.unwrap_or(0),
            content_fingerprint: content_fingerprint(&entries),
            entries,
            join: None,
        };
        let manifest_object =
            seal_link_manifest(&keys, &manifest, &signing_key).expect("seal manifest");

        let hint = if options.max_opens.is_some() && options.reach == LinkReach::Auto {
            LinkHint::CountedStore(StoreHint {
                base_url: MOCK_VD_STORE_URL.to_owned(),
            })
        } else {
            LinkHint::Store(StoreHint {
                base_url: MOCK_VD_STORE_URL.to_owned(),
            })
        };
        let flags = if matches!(options.password, LinkPassword::None) {
            0
        } else {
            LINK_FLAG_PASSWORD
        };
        let expires_min = expires_at_ms
            .map(|ms| u32::try_from(ms.div_ceil(60_000)).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let fragment = LinkFragmentV1 {
            secret: *secret.as_bytes(),
            link_fpr,
            flags,
            expires_min,
            hints: vec![hint.to_raw().expect("raw hint")],
        };
        let base = options
            .link_base
            .as_deref()
            .unwrap_or(DEFAULT_SEND_LINK_BASE);
        let url = encode_link_url(base, &fragment).expect("encode url");

        let pb_link_id = {
            let mut guard = self.state.lock().expect("lock state");
            guard.next_id = guard.next_id.saturating_add(1);
            let id = format!("lk_{:032x}", guard.next_id);
            guard.locator_by_link_id.insert(id.clone(), locator.0);
            guard.by_locator.insert(
                locator.0,
                StoredVdLink {
                    locator,
                    store_open_key: *keys.store_open_key(),
                    manifest_object,
                    chunks: sealed_chunks,
                    max_opens: options.max_opens,
                    opens_used: 0,
                    valid_tokens: HashSet::new(),
                    revoked: false,
                    store_objects_deleted: false,
                },
            );
            id
        };

        Ok(ShareLink {
            id: pb_link_id,
            url,
            lan_url: None,
            password: generated_password,
            target,
            mode: options.mode,
            live: options.live,
            expires_at_ms,
            max_opens: options.max_opens,
            opens: 0,
            availability: LinkAvailability::Anytime,
            warnings: Vec::new(),
            created_at_ms: self.now_ms,
            revoked_at_ms: None,
            share_id: None,
            members_joined: 0,
        })
    }

    async fn resolve_vd_stored_link(
        &self,
        url: &str,
        options: OpenLinkOptions,
    ) -> Result<OpenedLink, StoreError> {
        let fetch = MockOfflineFetch {
            state: Arc::clone(&self.state),
            now_ms: self.now_ms,
        };
        open_link_with_fetch(fetch, url, &options)
            .await
            .map_err(StoreError::from_privatebase)
    }

    async fn revoke_vd_stored_link(
        &self,
        id_or_url: &str,
        _options: RevokeLinkOptions,
    ) -> Result<RevokeLinkReport, StoreError> {
        let mut guard = self.state.lock().expect("lock state");
        let Some(&loc) = guard.locator_by_link_id.get(id_or_url) else {
            return Err(StoreError::Link {
                code: privatebase::error_codes::LINK_NOT_FOUND,
                message: format!("unknown link {id_or_url}"),
            });
        };
        if let Some(entry) = guard.by_locator.get_mut(&loc) {
            entry.revoked = true;
            entry.store_objects_deleted = true;
            entry.manifest_object.clear();
            entry.chunks.clear();
            entry.valid_tokens.clear();
        }
        Ok(RevokeLinkReport {
            stopped_serving: true,
            store_copy_deleted: true,
            members_revoked: 0,
            note: "Revoked.".to_owned(),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_sends_and_pq_requests_create_open_seal_unwrap_import_and_revoke() {
    let dir = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        dir.path().join("personal.db"),
        offline_options("Personal", "w5-e2e-sendreq"),
    )
    .await
    .expect("open vault");
    vault
        .privatebase()
        .set_link_config(LinkConfig {
            lan: true,
            lan_host: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            lan_port: 0,
            ..LinkConfig::default()
        })
        .expect("set localhost link config");

    // 4a. Sends: password-gated open + burn-after-read (max_opens = 1 -> E7806) + revoke (E7801).
    let backend = Arc::new(MockVdBackend {
        pb: Arc::clone(vault.privatebase()),
        now_ms: TEST_NOW_MS,
        state: Arc::new(Mutex::new(MockVdState::default())),
    });
    let send_svc =
        SendService::with_backend(&vault, Arc::clone(&backend) as Arc<dyn VdShareLinkBackend>);

    let burn_send = send_svc
        .create(
            CreateSendRequest {
                name: "One-Time Deploy Token".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("burn-token-w5-e2e!".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: true,
                expires: Expiry::days(1),
                password_mode: LinkPassword::Generate,
                max_opens: Some(1),
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create burn send");
    let gen_pw = burn_send
        .generated_password
        .as_ref()
        .expect("generated passphrase");

    // Opening without password fails with E7804.
    let no_pw_err = backend
        .resolve_vd_stored_link(burn_send.url.expose_secret(), OpenLinkOptions::default())
        .await
        .expect_err("password required");
    assert_eq!(
        no_pw_err.privatebase_code(),
        Some(privatebase::error_codes::LINK_PASSWORD_REQUIRED)
    );

    // First open with generated passphrase succeeds.
    let opened = backend
        .resolve_vd_stored_link(
            burn_send.url.expose_secret(),
            OpenLinkOptions {
                password: Some(gen_pw.expose_secret().to_owned()),
                ..OpenLinkOptions::default()
            },
        )
        .await
        .expect("first open");
    let rows = opened.rows().expect("rows");
    let LinkCell::Text(ref payload_json) = rows.tables[0].rows[0][3] else {
        panic!("expected payload_json");
    };
    let decoded = decode_send_payload_json(payload_json).expect("decode send payload");
    assert_eq!(
        decoded.text.as_ref().map(ExposeSecret::expose_secret),
        Some("burn-token-w5-e2e!")
    );

    // Second open burns out with E7806.
    let second_err = backend
        .resolve_vd_stored_link(
            burn_send.url.expose_secret(),
            OpenLinkOptions {
                password: Some(gen_pw.expose_secret().to_owned()),
                ..OpenLinkOptions::default()
            },
        )
        .await
        .expect_err("second open must fail with E7806");
    assert_eq!(
        second_err.privatebase_code(),
        Some(privatebase::error_codes::LINK_MAX_OPENS_REACHED)
    );

    // Revoking a Send wipes ephemeral send_payloads and blocks future opens with E7801.
    let revocable = send_svc
        .create(
            CreateSendRequest {
                name: "Revocable Cred".to_owned(),
                kind: SendKind::Credential,
                source_item_id: None,
                text: None,
                username: Some("temp".to_owned()),
                password: Some(secret_string("revoke-me-pw".to_owned())),
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(2),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create revocable send");
    send_svc
        .revoke(revocable.record.id, TEST_NOW_MS + 1_000)
        .await
        .expect("revoke send");
    assert_eq!(
        send_svc.get(revocable.record.id).expect("get").status,
        SendStatus::Revoked
    );
    assert!(
        send_svc
            .read_ephemeral_payload(revocable.record.payload_id)
            .expect("read payload")
            .is_none()
    );
    let revoked_open = backend
        .resolve_vd_stored_link(revocable.url.expose_secret(), OpenLinkOptions::default())
        .await
        .expect_err("revoked send must fail");
    assert_eq!(
        revoked_open.privatebase_code(),
        Some(privatebase::error_codes::LINK_REVOKED)
    );

    // 4b. PQ Request link: X-Wing seal_collect_submission -> adversarial URL-only refusal ->
    //     requester sk_req unwrap -> RequestService ingest -> import to vault_items -> purge revoke.
    let sk_req = wrapping_key_from_seed_deterministic(&[0xB5; 32]);
    let secret = LinkSecret::from_bytes([0x4Cu8; 32]);
    let locator = derive_locator(&secret);
    let req_keys = LinkKeys::derive(&secret, None);
    let signing_seed = generate_link_signing_seed();
    let signing_key = link_signing_key_from_seed(&signing_seed).expect("signing key");
    let link_fpr = link_key_fingerprint(signing_key.verifying_key());

    let manifest = CollectManifestV1 {
        locator: locator.0,
        app_id: arxiph_app_id_bytes(),
        title: "Vendor API Key".to_owned(),
        message: Some("Send API secret & cert.".to_owned()),
        requester_label: Some("Ops".to_owned()),
        fields: vec![
            CollectFieldV1 {
                name: "username".to_owned(),
                label: "Username".to_owned(),
                kind: CollectFieldKind::Text,
                required: true,
            },
            CollectFieldV1 {
                name: "password".to_owned(),
                label: "Password".to_owned(),
                kind: CollectFieldKind::Secret,
                required: true,
            },
            CollectFieldV1 {
                name: "cert".to_owned(),
                label: "Cert".to_owned(),
                kind: CollectFieldKind::File,
                required: false,
            },
        ],
        request_key: sk_req.public_key().clone(),
        max_submissions: 1,
        intake: CollectIntake::Store,
        built_at_ms: TEST_NOW_MS,
        expires_at_ms: TEST_NOW_MS + 86_400_000,
    };
    let sealed_manifest =
        seal_collect_manifest(&req_keys, &signing_key, &manifest).expect("seal manifest");
    let frag = LinkFragmentV1 {
        secret: *secret.as_bytes(),
        link_fpr,
        flags: LINK_FLAG_COLLECT,
        expires_min: u32::try_from(manifest.expires_at_ms.div_ceil(60_000)).unwrap_or(u32::MAX),
        hints: vec![
            LinkHint::Store(StoreHint {
                base_url: MOCK_VD_STORE_URL.to_owned(),
            })
            .to_raw()
            .expect("raw hint"),
        ],
    };
    let url = encode_link_url(DEFAULT_REQUEST_LINK_BASE, &frag).expect("encode request url");
    let parsed_frag = decode_link_url(&url).expect("decode request url");
    let resp_keys = LinkKeys::derive(&parsed_frag.secret(), None);
    let opened_manifest = open_collect_manifest(
        &resp_keys,
        &parsed_frag.link_fpr,
        false,
        &sealed_manifest,
        TEST_NOW_MS + 100,
    )
    .expect("responder verifies manifest");

    let cert_bytes = b"VENDOR-W5-E2E-CERT-PAYLOAD".to_vec();
    let (_sub_id, sealed_sub) = seal_collect_submission(
        &opened_manifest,
        vec![
            CollectAnswerV1 {
                name: "username".to_owned(),
                value: CollectValueV1::Text("vendor-ops".to_owned()),
            },
            CollectAnswerV1 {
                name: "password".to_owned(),
                value: CollectValueV1::Text("xwing-sealed-vendor-pw!".to_owned()),
            },
            CollectAnswerV1 {
                name: "cert".to_owned(),
                value: CollectValueV1::File {
                    name: "vendor.pem".to_owned(),
                    mime: "application/x-pem-file".to_owned(),
                    bytes: cert_bytes.clone(),
                },
            },
        ],
        TEST_NOW_MS + 200,
    )
    .expect("responder seals submission to pk_req");

    // Adversary with full URL + LinkKeys + random X-Wing key cannot decrypt (7823).
    let attacker_sk = generate_wrapping_key().expect("attacker key");
    assert_eq!(
        open_collect_submission(&attacker_sk, &opened_manifest, &sealed_sub)
            .expect_err("wrong sk_req fails")
            .code(),
        7823
    );
    let wire = decode_sealed_collect_submission(&sealed_sub, locator.0).expect("wire");
    assert!(
        arxiph_crypto::sealed_envelope::open(
            &DataKey::from_bytes(*parsed_frag.secret().as_bytes()),
            &wire.payload,
            &[],
        )
        .is_err()
    );

    let unwrapped =
        open_collect_submission(&sk_req, &manifest, &sealed_sub).expect("requester unwraps");
    assert_eq!(unwrapped.answers.len(), 3);

    // Store & import via RequestService into vault_items + sealed BlobRef attachment.
    let req_svc = RequestService::new(&vault);
    let created_req = req_svc
        .create(
            CreateDataRequest {
                title: "Vendor API Key".to_owned(),
                message: Some("Send API secret & cert.".to_owned()),
                requester_label: Some("Ops".to_owned()),
                fields: vec![
                    RequestFieldSpec {
                        name: "username".to_owned(),
                        label: "Username".to_owned(),
                        kind: RequestFieldKindDto::Text,
                        required: true,
                    },
                    RequestFieldSpec {
                        name: "password".to_owned(),
                        label: "Password".to_owned(),
                        kind: RequestFieldKindDto::Secret,
                        required: true,
                    },
                    RequestFieldSpec {
                        name: "cert".to_owned(),
                        label: "Cert".to_owned(),
                        kind: RequestFieldKindDto::File,
                        required: false,
                    },
                ],
                target_folder_id: None,
                expires: Expiry::days(7),
                password_mode: LinkPassword::None,
                max_submissions: 1,
                auto_revoke_on_fulfilled: true,
                link_base: None,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create request");

    let ingested = req_svc
        .ingest_decrypted_submission(
            created_req.record.id,
            "rs_w5_e2e_001",
            Some("Vendor".to_owned()),
            vec![
                SubmittedAnswer {
                    name: "username".to_owned(),
                    value: SubmittedAnswerValue::Text(secret_string("vendor-ops".to_owned())),
                },
                SubmittedAnswer {
                    name: "password".to_owned(),
                    value: SubmittedAnswerValue::Text(secret_string(
                        "xwing-sealed-vendor-pw!".to_owned(),
                    )),
                },
                SubmittedAnswer {
                    name: "cert".to_owned(),
                    value: SubmittedAnswerValue::File {
                        name: "vendor.pem".to_owned(),
                        mime: "application/x-pem-file".to_owned(),
                        bytes: secret_bytes(cert_bytes.clone()),
                    },
                },
            ],
            TEST_NOW_MS + 1_000,
            TEST_NOW_MS + 1_000,
        )
        .await
        .expect("ingest submission");

    assert_eq!(
        req_svc.list().expect("list")[0].status,
        RequestStatus::Revoked
    );

    let imported = req_svc
        .import_submission_as_item(
            ingested.id,
            ItemType::Login,
            "Imported Vendor Login".to_owned(),
            None,
            TEST_NOW_MS + 2_000,
        )
        .await
        .expect("import submission");
    let item = vault.get_item(imported.id).await.expect("get imported");
    match item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("xwing-sealed-vendor-pw!")
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }
    let att_bytes = vault
        .read_attachment(imported.id, imported.attachments[0].id)
        .await
        .expect("read attachment");
    assert_eq!(att_bytes.expose_secret(), cert_bytes.as_slice());

    req_svc
        .revoke(created_req.record.id, true, TEST_NOW_MS + 3_000)
        .await
        .expect("revoke with purge");
    assert!(
        req_svc
            .list_submissions(created_req.record.id)
            .expect("list after purge")
            .is_empty()
    );

    vault.close().await;
}

// ---------------------------------------------------------------------------
// 5. Travel Mode Zero-Tombstone Purge + PQ Audit Manifest + Two-Device Re-Sync
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_travel_mode_zero_tombstone_purge_pq_audit_manifest_and_resync() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let addr_a = loopback_any_addr();
    let addr_b = loopback_any_addr();

    let work_a = ArxiphVault::open(
        dir_a.path().join("work.db"),
        VaultOpenOptions::new("Work")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("w5-e2e-trv-a", addr_a)),
    )
    .await
    .expect("open work A");

    let invite_1 = work_a.privatebase().invite().expect("invite 1");
    let work_b_path = dir_b.path().join("work.db");
    let pb_b = Arc::new(
        PrivateBase::join_with(
            &work_b_path,
            invite_1,
            p2p_pb_options("w5-e2e-trv-b1", addr_b),
        )
        .await
        .expect("join B"),
    );
    let work_b = ArxiphVault::from_privatebase(pb_b, VaultProfile::Desktop).expect("wrap B");

    let prod_pw = "w5-travel-prod-db-secret!";
    let item = sample_login(&work_a, 0x55, "Prod DB", prod_pw, TEST_NOW_MS);
    let item_id = item.metadata.id;
    work_a
        .put_item(&item, TEST_NOW_MS)
        .await
        .expect("put item on A");

    wait_until(
        "item synced to B before travel",
        Duration::from_secs(20),
        || item_and_meta_synced(&work_b, item_id),
    )
    .await;

    // Device B opens safe personal.db and enables Travel Mode -> purges work.db locally with 0
    // CRDT delete tombstones.
    let personal_b = ArxiphVault::open(
        dir_b.path().join("personal.db"),
        offline_options("Personal", "w5-e2e-trv-personal"),
    )
    .await
    .expect("open personal B");
    let state_path = dir_b.path().join("travel-state.json");
    let mgr_b = TravelModeManager::new(&personal_b, &state_path);
    mgr_b.ensure_schema().expect("ensure travel schema");

    let work_id = work_b.vault_id();
    let personal_id = personal_b.vault_id();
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
            TEST_NOW_MS + 2_000,
        )
        .await
        .expect("enable travel mode");
    assert_eq!(purge.purged_vaults.len(), 1);
    assert!(!work_b_path.exists());

    // State manifest must never contain vault secrets and must be 0o600 on Unix.
    // Plaintext travel-mode state manifest MUST NOT exist on disk (border-inspection deniability).
    assert!(
        !state_path.exists(),
        "travel mode must not persist a plaintext purged-vault inventory on disk"
    );

    // Sign & verify ML-DSA-65 + Ed25519 Travel Mode audit manifest (strict AND-gate).
    let audit_sk = signing_key_from_seeds_deterministic([0x12; 32], [0x34; 32]).expect("sk");
    let audit_vk = TaggedVerifyingKey::from_hybrid(audit_sk.verifying_key().clone()).expect("vk");
    let audit_manifest = sign_travel_audit_manifest(
        "enable",
        TEST_NOW_MS + 2_000,
        &[personal_id],
        &[work_id],
        purge.files_removed,
        &audit_sk,
    )
    .expect("sign travel manifest");
    verify_travel_audit_manifest(&audit_manifest, &audit_vk).expect("verify travel manifest");
    let mut bad_ml = audit_manifest;
    bad_ml.signature.signature.ml_dsa_65[0] ^= 0x01;
    assert!(verify_travel_audit_manifest(&bad_ml, &audit_vk).is_err());

    // Device A MUST still hold the item untouched (zero CRDT delete tombstones).
    tokio::time::sleep(Duration::from_millis(200)).await;
    let still_on_a = work_a
        .get_item(item_id)
        .await
        .expect("Device A retains item");
    assert_eq!(still_on_a.metadata.title, "Prod DB");

    // Disable Travel Mode and re-sync work.db cleanly from Device A.
    let invite_2 = work_a.privatebase().invite().expect("invite 2");
    let (restore, mut reopened) = mgr_b
        .disable_travel_mode_open(&purge.purged_vaults, TEST_NOW_MS + 10_000, |rec| {
            let pb_opts = p2p_pb_options("w5-e2e-trv-b2", addr_b).invite(invite_2.clone());
            VaultOpenOptions::new(&rec.vault_name)
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::off())
                .with_privatebase_options(pb_opts)
        })
        .await
        .expect("disable travel mode");
    assert_eq!(restore.restored_vault_ids, vec![work_id]);
    let resynced_b = reopened.pop().expect("reopened work vault");

    wait_until("item re-synced back to B", Duration::from_secs(20), || {
        item_and_meta_synced(&resynced_b, item_id)
    })
    .await;

    let restored = resynced_b.get_item(item_id).await.expect("restored item");
    match restored.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some(prod_pw)
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }

    resynced_b.close().await;
    personal_b.close().await;
    work_a.close().await;
}

// ---------------------------------------------------------------------------
// 6. Post-Quantum Emergency Access (X-Wing + ML-DSA-65 + Ed25519)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_pq_emergency_access_invite_confirm_request_veto_expiry_and_open() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "w5-e2e-emergency"),
    )
    .await
    .expect("open vault");

    let mgr = EmergencyAccessManager::new(&vault);
    mgr.ensure_schema().expect("ensure emergency schema");

    let grantor_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x21; 32]).expect("sk");
    let grantor_vk = grantor_sk.verifying_key();

    let g1_kem_sk = RecipientSecretKey::from_seed_cnsa2(&[0x31; 32]);
    let g1_sig_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x32; 32]).expect("g1 sig");
    let g1_sig_vk = g1_sig_sk.verifying_key();

    let g2_kem_sk = RecipientSecretKey::from_seed_cnsa2(&[0x41; 32]);
    let g2_sig_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x42; 32]).expect("g2 sig");
    let g2_sig_vk = g2_sig_sk.verifying_key();

    let vik = derive_vault_item_key(
        &VaultKey::from_bytes([0x9e; 32]),
        vault.vault_id().as_uuid(),
    );
    let kit_words = "abandon ability able about above absent absorb abstract absurd abuse access";

    // Path A: Guardian 1 (Takeover) -> invite -> confirm & seal -> request -> expiry -> open.
    let g1 = mgr
        .invite_guardian(
            "spouse@example.com",
            "Alice (Spouse)",
            EmergencyAccessLevel::Takeover,
            MIN_EMERGENCY_WAIT_SECS,
            TEST_NOW_MS,
        )
        .expect("invite g1");
    let secret1 = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::Takeover,
        vault_item_key: vik.clone(),
        recovery_kit_words: Some(SecretString::from(kit_words)),
        vault_share_hint: Some(SecretString::from("privatebase://share/v1/emergency-e2e")),
    };
    let secret_dbg = format!("{secret1:?}");
    assert!(secret_dbg.contains(REDACTED));
    assert!(!secret_dbg.contains(kit_words));

    mgr.confirm_guardian_and_seal(
        g1.grant_id,
        &g1_kem_sk.public_key(),
        &g1_sig_vk,
        &secret1,
        &grantor_sk,
        TEST_NOW_MS + 1_000,
    )
    .expect("confirm g1");
    mgr.pin_guardian_verifying_key(g1.grant_id, &g1_sig_vk)
        .expect("pin g1 vk");

    let t_req = TEST_NOW_MS + 5_000;
    let req1 = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "spouse@example.com",
        t_req,
        &g1_sig_sk,
    )
    .expect("sign g1 request");
    verify_emergency_transition(&req1, SecurityLevel::Cnsa2).expect("verify transition");
    let req_rec = mgr
        .submit_recovery_request(&req1, t_req)
        .expect("submit g1 request");
    assert_eq!(req_rec.status, EmergencyGrantStatus::RecoveryRequested);

    let expires_at = t_req + MIN_EMERGENCY_WAIT_SECS * 1_000;
    // Refused 1ms before expiry.
    assert!(
        mgr.evaluate_wait_periods(expires_at - 1)
            .expect("eval before expiry")
            .is_empty()
    );
    assert!(mgr.release_envelope(g1.grant_id, expires_at - 1).is_err());

    // Approved at exact expiry -> release -> guardian decrypts offline.
    let approved = mgr
        .evaluate_wait_periods(expires_at)
        .expect("eval at expiry");
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0].status, EmergencyGrantStatus::Approved);

    let env1 = mgr
        .release_envelope(g1.grant_id, expires_at + 100)
        .expect("release envelope");
    assert_eq!(env1.alg_id, EMERGENCY_WRAP_ALG_MLKEM1024_V2);
    assert_eq!(env1.signature_alg_id, 0x12);

    let opened = EmergencyAccessManager::open_emergency_envelope(
        &env1,
        &g1_kem_sk,
        &grantor_vk,
        SecurityLevel::Cnsa2,
    )
    .expect("guardian 1 opens PQ envelope offline");
    assert_eq!(opened.vault_item_key, vik);
    assert_eq!(
        opened
            .recovery_kit_words
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some(kit_words)
    );

    // Cross-guardian & PQ signature tamper resistance.
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &env1,
            &g2_kem_sk,
            &grantor_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );
    let mut bad_sig = env1;
    bad_sig.manifest_signature.signature[0] ^= 0x01;
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &bad_sig,
            &g1_kem_sk,
            &grantor_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );

    // Path B: Guardian 2 (ViewOnly) -> invite -> confirm -> request -> owner vetoes (reject) ->
    // envelope wiped from secret column and release permanently blocked.
    let g2 = mgr
        .invite_guardian(
            "attorney@example.com",
            "Bob (Attorney)",
            EmergencyAccessLevel::ViewOnly,
            DEFAULT_EMERGENCY_WAIT_SECS,
            TEST_NOW_MS + 10_000,
        )
        .expect("invite g2");
    let secret2 = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::ViewOnly,
        vault_item_key: vik,
        recovery_kit_words: None,
        vault_share_hint: None,
    };
    mgr.confirm_guardian_and_seal(
        g2.grant_id,
        &g2_kem_sk.public_key(),
        &g2_sig_vk,
        &secret2,
        &grantor_sk,
        TEST_NOW_MS + 11_000,
    )
    .expect("confirm g2");
    let req2 = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g2.grant_id,
        "request",
        "attorney@example.com",
        TEST_NOW_MS + 12_000,
        &g2_sig_sk,
    )
    .expect("sign g2 request");
    mgr.submit_recovery_request(&req2, TEST_NOW_MS + 12_000)
        .expect("submit g2 request");

    let vetoed = mgr
        .reject_recovery_request(g2.grant_id, TEST_NOW_MS + 13_000)
        .expect("owner vetoes g2");
    assert_eq!(vetoed.status, EmergencyGrantStatus::Rejected);
    assert!(!vetoed.has_sealed_envelope);

    let far_future = TEST_NOW_MS + DEFAULT_EMERGENCY_WAIT_SECS * 1_000 * 10;
    assert!(
        mgr.evaluate_wait_periods(far_future)
            .expect("eval far future")
            .is_empty()
    );
    assert!(mgr.release_envelope(g2.grant_id, far_future).is_err());

    let g2_id_str = g2.grant_id.to_string();
    if let Some(handle) = vault
        .privatebase()
        .get_secret(
            EMERGENCY_ACCESS_TABLE,
            (g2_id_str.as_str(),),
            EMERGENCY_SEALED_ENVELOPE_COLUMN,
        )
        .expect("read g2 secret column")
    {
        let bytes = handle.reveal_bytes().expect("reveal");
        assert!(bytes.is_empty(), "vetoed envelope secret must be wiped");
        drop(bytes);
        handle.close();
    }

    vault.close().await;
}

// ---------------------------------------------------------------------------
// 7. Wave 7 Gap Closure: Travel-Safe Filtering, Guardian Revocation & Send Expiry Hard-Delete
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_travel_safe_filtering_emergency_revoke_and_send_expiry_hard_delete() {
    let dir = TempDir::new().expect("tempdir");

    // 7a. Travel Mode: `safe_for_travel = true` personal vault stays intact & readable while
    //     `safe_for_travel = false` work vault is locally purged with zero CRDT tombstones.
    let personal_path = dir.path().join("personal.db");
    let work_path = dir.path().join("work.db");
    let personal = ArxiphVault::open(
        &personal_path,
        offline_options("Personal", "w7-e2e-travel-personal"),
    )
    .await
    .expect("open personal vault");
    let work = ArxiphVault::open(&work_path, offline_options("Work", "w7-e2e-travel-work"))
        .await
        .expect("open work vault");

    let travel_item = sample_login(
        &personal,
        0x71,
        "Boarding Pass Portal",
        "travel-pw-71",
        TEST_NOW_MS,
    );
    let work_item = sample_login(
        &work,
        0x72,
        "Prod Root Console",
        "work-root-pw-72",
        TEST_NOW_MS + 1,
    );
    personal
        .put_item(&travel_item, TEST_NOW_MS)
        .await
        .expect("put travel item");
    work.put_item(&work_item, TEST_NOW_MS + 1)
        .await
        .expect("put work item");

    let travel_mgr = TravelModeManager::new(&personal, dir.path().join("travel-mode-state.json"));
    travel_mgr.ensure_schema().expect("travel schema");
    travel_mgr
        .set_vault_safe_for_travel(personal.vault_id(), "Personal", None, true, TEST_NOW_MS)
        .expect("mark personal travel-safe");
    travel_mgr
        .set_vault_safe_for_travel(work.vault_id(), "Work", None, false, TEST_NOW_MS + 1)
        .expect("mark work non-travel-safe");

    let work_id = work.vault_id();
    let purge_report = travel_mgr
        .enable_travel_mode(
            vec![
                ManagedLocalVault {
                    vault_id: personal.vault_id(),
                    vault_name: "Personal".to_owned(),
                    db_path: personal_path.clone(),
                    share_id: None,
                    resync_peers: Vec::new(),
                    virtual_device_endpoint: None,
                    handle: None,
                },
                ManagedLocalVault {
                    vault_id: work_id,
                    vault_name: "Work".to_owned(),
                    db_path: work_path.clone(),
                    share_id: None,
                    resync_peers: Vec::new(),
                    virtual_device_endpoint: None,
                    handle: Some(work),
                },
            ],
            TEST_NOW_MS + 2,
        )
        .await
        .expect("enable travel mode");

    assert_eq!(purge_report.kept_vault_ids, vec![personal.vault_id()]);
    assert_eq!(purge_report.purged_vaults.len(), 1);
    assert_eq!(purge_report.purged_vaults[0].vault_id, work_id);
    assert!(
        personal_path.exists(),
        "travel-safe personal.db must remain on disk"
    );
    assert!(
        !work_path.exists(),
        "non-travel-safe work.db must be purged locally"
    );
    let loaded_travel = personal
        .get_item(travel_item.metadata.id)
        .await
        .expect("travel-safe item remains readable while Travel Mode is active");
    assert_eq!(loaded_travel.metadata.title, "Boarding Pass Portal");

    // 7b. Emergency Access: explicit `revoke_grant` wipes the PQ sealed envelope and permanently
    //     blocks wait-period auto-approval and envelope release.
    let em_mgr = EmergencyAccessManager::new(&personal);
    em_mgr.ensure_schema().expect("emergency schema");
    let grantor_sk = VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x61; 32])
        .expect("grantor signing key");
    let guardian_kem_sk = RecipientSecretKey::generate_cnsa2().expect("guardian ML-KEM-1024 key");
    let guardian_sig_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x63; 32])
            .expect("guardian signing key");
    let guardian_sig_vk = guardian_sig_sk.verifying_key();

    let grant = em_mgr
        .invite_guardian(
            "revoked-guardian@example.com",
            "Carol (Former Trustee)",
            EmergencyAccessLevel::Takeover,
            MIN_EMERGENCY_WAIT_SECS,
            TEST_NOW_MS + 100,
        )
        .expect("invite guardian");
    let vik = read_vault_item_key_raw(&personal);
    let recovery_secret = EmergencyRecoverySecret {
        vault_id: personal.vault_id(),
        access_level: EmergencyAccessLevel::Takeover,
        vault_item_key: vik,
        recovery_kit_words: None,
        vault_share_hint: None,
    };
    em_mgr
        .confirm_guardian_and_seal(
            grant.grant_id,
            &guardian_kem_sk.public_key(),
            &guardian_sig_vk,
            &recovery_secret,
            &grantor_sk,
            TEST_NOW_MS + 200,
        )
        .expect("confirm guardian");
    let req_sig = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        grant.grant_id,
        "request",
        "revoked-guardian@example.com",
        TEST_NOW_MS + 300,
        &guardian_sig_sk,
    )
    .expect("sign request");
    em_mgr
        .submit_recovery_request(&req_sig, TEST_NOW_MS + 300)
        .expect("submit recovery request");

    let revoked = em_mgr
        .revoke_grant(grant.grant_id, TEST_NOW_MS + 400)
        .expect("owner revokes guardian grant");
    assert_eq!(revoked.status, EmergencyGrantStatus::Revoked);
    assert!(
        !revoked.has_sealed_envelope,
        "revoked grant must report no sealed envelope"
    );

    let far_future = TEST_NOW_MS + MIN_EMERGENCY_WAIT_SECS * 1_000 * 20;
    assert!(
        em_mgr
            .evaluate_wait_periods(far_future)
            .expect("eval wait periods")
            .is_empty(),
        "revoked grant must never auto-approve after wait period elapses"
    );
    assert!(
        em_mgr.release_envelope(grant.grant_id, far_future).is_err(),
        "revoked grant must permanently refuse envelope release"
    );

    let grant_id_str = grant.grant_id.to_string();
    if let Some(handle) = personal
        .privatebase()
        .get_secret(
            EMERGENCY_ACCESS_TABLE,
            (grant_id_str.as_str(),),
            EMERGENCY_SEALED_ENVELOPE_COLUMN,
        )
        .expect("read secret column")
    {
        let raw = handle.reveal_bytes().expect("reveal");
        assert!(
            raw.is_empty(),
            "revoked envelope secret column must be wiped"
        );
        drop(raw);
        handle.close();
    }

    // 7c. Send expiry cleanup hard-deletes the ephemeral `send_payloads` row once expired.
    let backend = Arc::new(MockVdBackend {
        pb: Arc::clone(personal.privatebase()),
        now_ms: TEST_NOW_MS,
        state: Arc::new(Mutex::new(MockVdState::default())),
    });
    let send_svc = SendService::with_backend(
        &personal,
        Arc::clone(&backend) as Arc<dyn VdShareLinkBackend>,
    );
    let created = send_svc
        .create(
            CreateSendRequest {
                name: "Expiring Onboarding Note".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("ephemeral-send-secret-w7!".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create expiring send");
    assert!(
        send_svc
            .read_ephemeral_payload(created.record.payload_id)
            .expect("read active payload")
            .is_some(),
        "active Send must have an ephemeral send_payloads row"
    );

    let after_expiry_ms = created
        .record
        .expires_at_ms
        .expect("Send must record expires_at_ms")
        + 1_000;
    let cleanup = send_svc
        .cleanup_expired(after_expiry_ms)
        .await
        .expect("cleanup expired sends");
    assert_eq!(cleanup.expired_marked, 1);
    assert_eq!(cleanup.payloads_deleted, 1);
    assert_eq!(
        send_svc
            .get(created.record.id)
            .expect("get expired send")
            .status,
        SendStatus::Expired
    );
    assert!(
        send_svc
            .read_ephemeral_payload(created.record.payload_id)
            .expect("read expired payload")
            .is_none(),
        "expired Send must hard-delete its ephemeral send_payloads row"
    );

    personal.close().await;
}
