// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unlock-method invariant and feature-table sync regressions:
//! - a vault with no unlock method (legacy keystore-only or freshly joined) is never handed out
//!   unlocked, and reopens locked once a master password exists;
//! - Travel Mode policies written on one device apply on a device that never opened Travel Mode,
//!   with nothing left parked.

use std::sync::Arc;
use std::time::Duration;

use arxiph_crypto::secret::SecretString;
use arxiph_store::travel::TravelModeManager;
use arxiph_store::{
    ArxiphVault, ItemFilter, StoreError, VaultOpenOptions, VaultProfile, VaultStore as _,
};
use privatebase::{
    KdfProfile, LockConfig, Options, PrivateBase, QueryRowExt as _, QuickstartKeystore,
};
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "Secure-Sync-Master-Pass!2026";

fn offline_pb_options(key_slot: &str) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .network_enabled(false)
        .lan_discovery(false)
}

fn p2p_pb_options(key_slot: &str) -> Options {
    p2p_persistent_pb_options(key_slot).ephemeral(true)
}

/// Like [`p2p_pb_options`] but keeps the device credentials so the vault can be reopened.
fn p2p_persistent_pb_options(key_slot: &str) -> Options {
    Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .listen_addr("127.0.0.1:0".parse().expect("loopback addr"))
        .lan_discovery(false)
}

/// Production defaults (`default_lock_config`), never the test-only `LockConfig::off()`.
fn production_options(pb: Options) -> VaultOpenOptions {
    VaultOpenOptions::new("Personal")
        .with_profile(VaultProfile::Desktop)
        .with_privatebase_options(pb)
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

async fn assert_never_unlocked(vault: &ArxiphVault) {
    assert!(vault.requires_unlock_method_setup());
    assert!(!vault.has_unlock_method());
    assert!(
        vault.is_locked(),
        "a vault without unlock method must report locked"
    );
    assert!(matches!(
        vault.list_items(&ItemFilter::default()).await,
        Err(StoreError::UnlockMethodNotConfigured)
    ));
    assert!(matches!(
        vault.lock(),
        Err(StoreError::UnlockMethodNotConfigured)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_vault_without_unlock_method_is_never_unlocked() {
    let tmp = TempDir::new().expect("tempdir");
    let path = tmp.path().join("personal.db");
    let slot = "secure-sync-legacy";

    // First open creates a keystore-only vault (the shape every pre-fix joined device has).
    let vault = ArxiphVault::open(&path, production_options(offline_pb_options(slot)))
        .await
        .expect("create vault");
    assert_never_unlocked(&vault).await;
    assert!(vault.close().await, "database closes");

    // Reopening the legacy vault (raw key still in the keystore) must not unlock it either.
    let vault = ArxiphVault::open(&path, production_options(offline_pb_options(slot)))
        .await
        .expect("reopen legacy vault");
    assert_never_unlocked(&vault).await;

    // Creating the master password lifts the gate...
    vault
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("configure master password");
    assert!(!vault.requires_unlock_method_setup());
    assert!(!vault.is_locked());
    assert!(vault.list_items(&ItemFilter::default()).await.is_ok());
    assert!(vault.desired_lock_config().enabled);
    assert!(
        vault.privatebase().lock_config().enabled,
        "app lock applied"
    );
    assert!(vault.close().await);

    // ...and every cold start opens locked until the password is entered.
    let vault = ArxiphVault::open(&path, production_options(offline_pb_options(slot)))
        .await
        .expect("reopen protected vault");
    assert!(vault.is_locked(), "cold start must open locked");
    assert!(!vault.requires_unlock_method_setup());
    assert!(matches!(
        vault.list_items(&ItemFilter::default()).await,
        Err(StoreError::Locked)
    ));
    vault
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock with password");
    assert!(!vault.is_locked());
    vault.lock().expect("manual lock");
    assert!(vault.is_locked());
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joined_vault_requires_master_password_and_reopens_locked() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    // Device A: an existing account (test-only unprotected opt-out to mint the invite).
    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("secure-sync-join-a")),
    )
    .await
    .expect("open device A");
    let invite = vault_a.create_device_invite().expect("invite from A");

    // Device B joins with production defaults: the joined vault has no unlock method.
    let path_b = dir_b.path().join("personal.db");
    let vault_b = ArxiphVault::join_with_invite(
        &path_b,
        arxiph_crypto::secret::ExposeSecret::expose_secret(&invite),
        production_options(p2p_persistent_pb_options("secure-sync-join-b")),
    )
    .await
    .expect("device B joins");
    assert_never_unlocked(&vault_b).await;
    assert!(vault_b.close_with_grace(Duration::from_secs(5)).await);

    // Reopen after join: still never unlocked.
    let vault_b = ArxiphVault::open(
        &path_b,
        production_options(p2p_persistent_pb_options("secure-sync-join-b")),
    )
    .await
    .expect("reopen joined vault");
    assert_never_unlocked(&vault_b).await;
    vault_b
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("configure master password on joined device");
    assert!(!vault_b.is_locked());
    assert!(vault_b.close_with_grace(Duration::from_secs(5)).await);

    // Reopen after the password exists: locked, master password required.
    let vault_b = ArxiphVault::open(
        &path_b,
        production_options(p2p_persistent_pb_options("secure-sync-join-b")),
    )
    .await
    .expect("reopen protected joined vault");
    assert!(vault_b.is_locked());
    assert!(!vault_b.requires_unlock_method_setup());
    assert!(matches!(
        vault_b.list_items(&ItemFilter::default()).await,
        Err(StoreError::Locked)
    ));
    vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock joined vault with its new password");
    vault_b.close().await;
    vault_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn travel_policy_applies_on_device_that_never_opened_travel_mode() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("secure-sync-travel-a")),
    )
    .await
    .expect("open device A");

    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = Arc::new(
        PrivateBase::join_with(
            dir_b.path().join("personal.db"),
            invite,
            p2p_pb_options("secure-sync-travel-b"),
        )
        .await
        .expect("join device B"),
    );
    // Device B never constructs a TravelModeManager: only the vault open registers the table.
    let vault_b = ArxiphVault::from_privatebase(Arc::clone(&pb_b), VaultProfile::Desktop)
        .expect("wrap device B");

    let mgr_a = TravelModeManager::new(&vault_a, dir_a.path().join("travel-state.json"));
    mgr_a.ensure_schema().expect("travel schema on A");
    let work_id = arxiph_core::ids::VaultId::new_v7(1_767_052_800_000, [0x42; 10]);
    mgr_a
        .set_vault_safe_for_travel(work_id, "Work", None, false, 1_767_052_800_000)
        .expect("A writes a travel policy");

    let id_str = work_id.to_string();
    wait_until(
        "travel policy applied on B",
        Duration::from_secs(30),
        || {
            pb_b.query(
                "SELECT safe_for_travel FROM travel_mode_policies WHERE vault_id = ?1",
                (&id_str,),
            )
            .is_ok_and(|r| r.rows.first().and_then(|row| row.as_i64(0)) == Some(0))
        },
    )
    .await;

    let summary = vault_b.sync_summary().expect("sync summary on B");
    assert_eq!(summary.parked_updates, 0, "nothing may stay parked on B");
    assert_eq!(pb_b.park_status().parked_count, 0);

    drop(vault_b);
    drop(pb_b);
    vault_a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joined_device_uses_the_account_master_password_and_changes_propagate() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    // Device A sets the account master password (production lock defaults).
    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        production_options(p2p_pb_options("secure-sync-acct-a")),
    )
    .await
    .expect("open device A");
    vault_a
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("A sets the account password");
    let envelope_a = vault_a
        .account_password_envelope()
        .expect("read envelope")
        .expect("A published the envelope");
    let needle = MASTER_PASSWORD.as_bytes();
    assert!(
        !envelope_a.windows(needle.len()).any(|w| w == needle),
        "the synced envelope never contains the password"
    );

    // Device B joins: no unlock method yet; the envelope arrives over sync.
    let invite = vault_a.create_device_invite().expect("invite from A");
    let vault_b = ArxiphVault::join_with_invite(
        dir_b.path().join("personal.db"),
        arxiph_crypto::secret::ExposeSecret::expose_secret(&invite),
        production_options(p2p_pb_options("secure-sync-acct-b")),
    )
    .await
    .expect("device B joins");
    assert_never_unlocked(&vault_b).await;
    wait_until(
        "account password envelope synced to B",
        Duration::from_secs(30),
        || matches!(vault_b.account_password_envelope(), Ok(Some(_))),
    )
    .await;

    // B cannot pick its own password; A's password unlocks B.
    assert!(matches!(
        vault_b.configure_master_password(
            &SecretString::from("a-different-password-123"),
            KdfProfile::MobileLowMemory,
        ),
        Err(StoreError::WrongAccountPassword)
    ));
    assert_never_unlocked(&vault_b).await;
    vault_b
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("A's master password protects B");
    assert!(!vault_b.is_locked());
    vault_b.lock().expect("lock B");
    vault_b
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("A's master password unlocks B");

    // A changes the password: the new envelope reaches B, the old one no longer verifies.
    let new_password = SecretString::from("Changed-On-The-Mac!2027");
    vault_a
        .privatebase()
        .change_master_password(
            MASTER_PASSWORD,
            arxiph_crypto::secret::ExposeSecret::expose_secret(&new_password),
        )
        .expect("A changes its local password");
    vault_a
        .publish_account_password(&new_password, KdfProfile::MobileLowMemory)
        .expect("A shares the new password");
    wait_until(
        "changed envelope synced to B",
        Duration::from_secs(30),
        || {
            matches!(
                vault_b.verify_account_password(&new_password),
                Ok(Some(true))
            )
        },
    )
    .await;
    assert!(matches!(
        vault_b.verify_account_password(&SecretString::from(MASTER_PASSWORD)),
        Ok(Some(false))
    ));

    vault_b.close().await;
    vault_a.close().await;
}

/// Write `count` share-link rows (what Sends and shares leave in Private Base's synced
/// `privatebase_links` table) on `vault` through plain SQL so capture syncs them.
fn write_link_rows(vault: &ArxiphVault, count: u8) {
    use privatebase::sync_engine::EngineDatabaseAccess as _;
    // What Private Base itself runs when this device creates its first link.
    vault
        .privatebase()
        .database()
        .expect("database")
        .with_connection(privatebase::sync_engine::links::registry::ensure_link_tables)
        .expect("link tables on the authoring device");
    for n in 0..count {
        vault
            .privatebase()
            .execute(
                "INSERT INTO privatebase_links (link_id, app_id, title, url, created_at_ms, live, max_opens) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, 1)",
                (
                    vec![n; 16],
                    vec![0xA5_u8; 16],
                    format!("Send {n}"),
                    format!("https://l.arxiph.test/{n}"),
                    1_767_052_800_000_i64 + i64::from(n),
                ),
            )
            .expect("insert link row");
    }
}

fn parked_link_changes(pb: &PrivateBase) -> i64 {
    let has_parked = pb
        .query(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_privatebase_parked'",
            (),
        )
        .expect("sqlite_master")
        .rows
        .first()
        .and_then(|r| r.as_i64(0))
        .unwrap_or(0);
    if has_parked == 0 {
        return 0;
    }
    pb.query(
        "SELECT COUNT(*) FROM _privatebase_parked WHERE table_name LIKE 'privatebase\\_%link%' ESCAPE '\\'",
        (),
    )
    .expect("count parked link changes")
        .rows
        .first()
        .and_then(|r| r.as_i64(0))
        .unwrap_or(0)
}

fn link_row_count(pb: &PrivateBase) -> i64 {
    pb.query("SELECT COUNT(*) FROM privatebase_links", ())
        .ok()
        .and_then(|r| r.rows.first().and_then(|row| row.as_i64(0)))
        .unwrap_or(-1)
}

/// Regression (owner's iPad: 1,534 `ParkedNewerFormat` changes = 59 links x 26 columns): a device
/// joining an account that already has Sends/shares receives every `privatebase_links` row on
/// its first sync, with nothing parked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joined_vault_applies_existing_link_rows_without_parking() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        production_options(p2p_pb_options("secure-sync-links-a")),
    )
    .await
    .expect("open device A");
    vault_a
        .configure_master_password(
            &SecretString::from(MASTER_PASSWORD),
            KdfProfile::MobileLowMemory,
        )
        .expect("A sets the account password");
    write_link_rows(&vault_a, 5);

    let invite = vault_a.create_device_invite().expect("invite from A");
    let vault_b = ArxiphVault::join_with_invite(
        dir_b.path().join("personal.db"),
        arxiph_crypto::secret::ExposeSecret::expose_secret(&invite),
        production_options(p2p_pb_options("secure-sync-links-b")),
    )
    .await
    .expect("device B joins");
    let pb_b = Arc::clone(vault_b.privatebase());
    wait_until("link rows applied on B", Duration::from_secs(30), || {
        link_row_count(&pb_b) == 5
    })
    .await;
    wait_until("account envelope on B", Duration::from_secs(30), || {
        matches!(vault_b.account_password_envelope(), Ok(Some(_)))
    })
    .await;

    assert_eq!(parked_link_changes(&pb_b), 0, "no change may park on B");
    let status = pb_b.status().expect("status on B");
    assert_eq!(status.parked_change_count, 0);
    assert!(
        !status.active_conditions.iter().any(|c| matches!(
            c.kind,
            privatebase::sync_engine::SyncConditionKind::ParkedNewerFormat { .. }
                | privatebase::sync_engine::SyncConditionKind::ParkedUnknownTable { .. }
        )),
        "no ParkedNewerFormat or ParkedUnknownTable condition on B"
    );

    vault_b.close().await;
    vault_a.close().await;
}

/// A raw Private Base join (nothing in Arxiph registers the link tables, as on the owner's iPad)
/// receives every link row with nothing left parked: since 2f333fb3 the engine registers its link
/// tables when their rows arrive and replays what parked. Arxiph's own registration on open
/// stays idempotent on top of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_privatebase_join_receives_link_rows_without_parking() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");

    let vault_a = ArxiphVault::open(
        dir_a.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(p2p_pb_options("secure-sync-linkpark-a")),
    )
    .await
    .expect("open device A");
    write_link_rows(&vault_a, 4);

    // Raw Private Base join: nothing registers the link tables, as on the owner's iPad.
    let invite = vault_a.privatebase().invite().expect("invite from A");
    let pb_b = Arc::new(
        PrivateBase::join_with(
            dir_b.path().join("personal.db"),
            invite,
            p2p_pb_options("secure-sync-linkpark-b"),
        )
        .await
        .expect("join device B"),
    );
    // Arxiph's own tables (e.g. `vault_meta`) still park here: nothing registered them yet.
    wait_until(
        "link rows applied on B by the engine, no link change parked",
        Duration::from_secs(30),
        || link_row_count(&pb_b) == 4 && parked_link_changes(&pb_b) == 0,
    )
    .await;

    let vault_b = ArxiphVault::from_privatebase(Arc::clone(&pb_b), VaultProfile::Mobile)
        .expect("wrap device B (schema init re-registers link tables)");
    assert_eq!(
        link_row_count(&pb_b),
        4,
        "link rows intact after Arxiph's registration"
    );
    assert_eq!(parked_link_changes(&pb_b), 0, "no link change parked");
    assert_eq!(
        pb_b.status().expect("status on B").parked_change_count,
        0,
        "Arxiph's schema init replays its own parked tables"
    );

    drop(vault_b);
    drop(pb_b);
    vault_a.close().await;
}

/// A joined device can hold an item row whose columns arrived only in part (first sync sends
/// cells independently). It must not be listed as a blank/placeholder item, and opening it
/// reports the transient `NotYetSynced` instead of a wrapped-key decoding error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partially_synced_item_rows_are_hidden_and_report_not_yet_synced() {
    let dir = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        dir.path().join("personal.db"),
        VaultOpenOptions::new("Personal")
            .with_profile(VaultProfile::Mobile)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(offline_pb_options("secure-sync-partial")),
    )
    .await
    .expect("open vault");
    let id = arxiph_core::ids::ItemId::new_v7(1_767_052_800_000, [7; 10]);
    let id_str = id.to_string();
    // Only the primary key and type arrived: every other column still has its default.
    vault
        .privatebase()
        .execute(
            "INSERT INTO vault_items (id, item_type) VALUES (?1, 1)",
            (&id_str,),
        )
        .expect("partial row");
    let listed = vault
        .list_items(&ItemFilter::default())
        .await
        .expect("list items");
    assert!(
        listed.iter().all(|m| m.id != id),
        "a half-received row is never listed"
    );
    // Metadata columns arrive, the wrapped key has not yet.
    vault
        .privatebase()
        .execute(
            "UPDATE vault_items SET title = 'Bank', created_at_ms = 5, updated_at_ms = 5 WHERE id = ?1",
            (&id_str,),
        )
        .expect("metadata arrives");
    let err = vault.get_item(id).await.expect_err("key still syncing");
    assert!(
        matches!(err, StoreError::NotYetSynced(_)),
        "transient first-sync state, not a decoding error: {err:?}"
    );
    vault.close().await;
}
