// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Remote changes reach the open UI with no lock/unlock: device A (a plain store handle) and
//! device B (the app worker + `AppState`) sync over loopback. Every folder create/rename/delete,
//! item insert, item-to-folder assignment and tag written on A must appear in B's loaded state
//! while B stays unlocked, both for a desktop B that joined inside the running app and for a
//! mobile-profile B reopened after joining.
//!
//! Throwaway in-memory keystore and temp vaults only; loopback networking only.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use arxiph_app::state::VaultSession;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_core::ItemType;
use arxiph_core::ids::{FolderId, ItemId};
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, NoteFormat, SecureNoteItem, VaultItem,
};
use arxiph_crypto::secret::{ExposeSecret as _, SecretString, secret_string};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::{ArxiphVault, TagRecord, VaultOpenOptions, VaultProfile, VaultStore as _};
use privatebase::{KdfProfile, Options, QuickstartKeystore};
use rune::{Env, Runtime};
use tempfile::TempDir;
use uuid::Uuid;

const PASSWORD: &str = "Live-Remote-Changes-Pass!2027";

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("ms")
}

fn wait_for(
    inbox: &WorkerInbox,
    timeout: Duration,
    mut pred: impl FnMut(&WorkerEvent) -> bool,
) -> (WorkerEvent, Vec<WorkerEvent>) {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    let mut batch = Vec::new();
    loop {
        batch.clear();
        inbox.drain_into(&mut batch);
        for event in batch.drain(..) {
            if pred(&event) {
                return (event, seen);
            }
            seen.push(event);
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker event; saw {seen:?}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
}

/// Pump worker events into B's UI until `pred` holds, failing with `label` on timeout.
fn poll_until(
    rt: &mut Runtime<AppState>,
    label: &str,
    timeout: Duration,
    mut pred: impl FnMut(&AppState) -> bool,
) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        rt.update(|s, tx| {
            let now = s.clock + 0.016;
            let _ = s.poll(now, tx);
        });
        settle(rt);
        if pred(&rt.state) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let store = rt
        .state
        .worker
        .as_ref()
        .and_then(|w| w.open_vault_handle())
        .map(|v| {
            let pb = v.privatebase();
            let count = |sql: &str| {
                pb.query(sql, ()).ok().and_then(|r| {
                    r.rows
                        .first()
                        .and_then(|row| privatebase::QueryRowExt::as_i64(row, 0))
                })
            };
            (
                count("SELECT count(*) FROM folders"),
                count("SELECT count(*) FROM vault_items"),
                count("SELECT count(*) FROM tags"),
            )
        });
    panic!(
        "{label}: not shown on B within {timeout:?} without a re-unlock; B store (folders, items, tags) = {store:?}"
    );
}

/// Wait until `sql` (a single count) is non-zero in B's database, i.e. the change has
/// replicated. On a loaded host a loopback session can time out and back off, so B presses
/// Sync Now every few seconds (which reconnects but never reloads the UI).
fn wait_replicated(rt: &Runtime<AppState>, label: &str, sql: &str) {
    let worker = rt.state.worker.as_ref().expect("B worker");
    let vault = worker.open_vault_handle().expect("B vault handle");
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut next_nudge = Instant::now() + Duration::from_secs(5);
    loop {
        if Instant::now() > next_nudge {
            let _ = worker.send(WorkerCommand::SyncNow);
            next_nudge = Instant::now() + Duration::from_secs(5);
        }
        let arrived = vault
            .privatebase()
            .query(sql, ())
            .ok()
            .and_then(|r| {
                r.rows
                    .first()
                    .and_then(|row| privatebase::QueryRowExt::as_i64(row, 0))
            })
            .is_some_and(|n| n > 0);
        if arrived {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{label}: never replicated to B; B peers {:?}; B locked {}; sync running {}; lan {:?}; addr {:?}",
            vault.privatebase().status().map(|st| st
                .peers
                .iter()
                .map(|p| (p.state, p.pending_inbound_records, p.last_error.clone()))
                .collect::<Vec<_>>()),
            vault.privatebase().is_locked(),
            vault.privatebase().is_sync_running(),
            vault.lan_discovery_status(),
            vault.privatebase().local_peer_addr()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn note(vault: &ArxiphVault, title: &str, folder_id: Option<FolderId>) -> VaultItem {
    let now = now_ms();
    let mut meta = ItemMetadata::new(
        ItemId::from_uuid(Uuid::now_v7()),
        vault.vault_id(),
        ItemType::SecureNote,
        title,
        now,
    );
    meta.folder_id = folder_id;
    let body = SecureNoteItem {
        body: secret_string(format!("{title} body")),
        format: NoteFormat::PlainText,
    };
    VaultItem::new(meta, ItemPayload::new(ItemContent::SecureNote(body))).expect("valid note")
}

async fn open_device_a(dir: &TempDir, slot: &str) -> ArxiphVault {
    let vault = ArxiphVault::open(
        dir.path().join("device-a.db"),
        VaultOpenOptions::new("Personal Vault")
            .with_profile(VaultProfile::Desktop)
            .with_privatebase_options(
                Options::new()
                    .keystore(QuickstartKeystore::InMemoryTest)
                    .key_slot(slot)
                    .listen_addr("127.0.0.1:0".parse().expect("addr"))
                    .lan_discovery(false)
                    .ephemeral(true),
            ),
    )
    .await
    .expect("open device A");
    vault
        .configure_master_password(&SecretString::from(PASSWORD), KdfProfile::MobileLowMemory)
        .expect("A sets the account password");
    vault
}

/// Device A running in the app (desktop worker, default networking): creates the account and its
/// master password, then hands out its open vault handle.
fn open_device_a_in_app(dir: &TempDir) -> (Arc<ArxiphVault>, VaultWorkerHandle) {
    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic worker A");
    assert!(worker.send(WorkerCommand::OpenVault {
        path: dir.path().join("device-a.db"),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: arxiph_app::PrivateBaseClientConfig::default(),
    }));
    wait_for(&inbox, Duration::from_secs(40), |e| {
        matches!(e, WorkerEvent::VaultOpened { .. })
    });
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(PASSWORD.to_owned()),
        configure_if_unset: true,
    }));
    wait_for(&inbox, Duration::from_secs(60), |e| {
        matches!(e, WorkerEvent::Unlocked(_))
    });
    let vault = worker.open_vault_handle().expect("A vault handle");
    (vault, worker)
}

/// Join B to A from inside the app (the worker joins right after opening a fresh vault, as the
/// onboarding join does) and return B's UI runtime, unlocked with the account password.
fn join_device_b_in_app(
    vault_a: &ArxiphVault,
    dir_b: &TempDir,
    profile: VaultProfile,
) -> Runtime<AppState> {
    let invite = vault_a.create_device_invite().expect("device invite");
    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic worker");
    // The worker learns the platform profile from an open (a throwaway fresh vault here), then
    // joins the account at B's own path.
    assert!(worker.send(WorkerCommand::OpenVault {
        path: dir_b.path().join("profile-probe.db"),
        vault_name: "Personal Vault".to_owned(),
        profile,
        client_config: arxiph_app::PrivateBaseClientConfig::default(),
    }));
    wait_for(&inbox, Duration::from_secs(40), |e| {
        matches!(e, WorkerEvent::VaultOpened { .. })
    });
    assert!(worker.send(WorkerCommand::JoinVaultWithInvite {
        path: dir_b.path().join("device-b.db"),
        invite_token: secret_string(invite.expose_secret().to_owned()),
    }));
    wait_for(&inbox, Duration::from_secs(40), |e| {
        matches!(e, WorkerEvent::VaultOpened { .. })
    });
    // Wait for the account password to arrive, then enter it.
    let deadline = Instant::now() + Duration::from_secs(60);
    let snapshot = loop {
        assert!(worker.send(WorkerCommand::UnlockPassword {
            password: secret_string(PASSWORD.to_owned()),
            configure_if_unset: true,
        }));
        let (event, _) = wait_for(&inbox, Duration::from_secs(60), |e| {
            matches!(
                e,
                WorkerEvent::Unlocked(_) | WorkerEvent::UnlockRejected { .. }
            )
        });
        match event {
            WorkerEvent::Unlocked(snapshot) => break snapshot,
            other => {
                assert!(Instant::now() < deadline, "B never unlocked: {other:?}");
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    };
    unlocked_runtime(worker, *snapshot)
}

/// Device B joined earlier (store level, mobile profile) and the app was restarted: the worker
/// opens the joined vault with the mobile profile and unlocks it with the account password.
async fn reopen_joined_device_b(vault_a: &ArxiphVault, dir_b: &TempDir) -> Runtime<AppState> {
    let path = dir_b.path().join("device-b.db");
    let invite = vault_a.create_device_invite().expect("device invite");
    let joined = ArxiphVault::join_with_invite(
        &path,
        invite.expose_secret(),
        VaultOpenOptions::new("Personal Vault")
            .with_profile(VaultProfile::Mobile)
            .with_privatebase_options(
                Options::new()
                    .database_name(arxiph_store::LOCAL_VAULT_DATABASE_NAME)
                    .keystore(QuickstartKeystore::InMemoryTest)
                    .listen_addr("127.0.0.1:0".parse().expect("addr"))
                    .lan_discovery(false),
            ),
    )
    .await
    .expect("B joins");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !matches!(joined.account_password_envelope(), Ok(Some(_))) {
        assert!(
            Instant::now() < deadline,
            "account password never reached B"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    joined
        .configure_master_password(&SecretString::from(PASSWORD), KdfProfile::MobileLowMemory)
        .expect("A's password protects B");
    joined.close().await;
    arxiph_app::onboarding_state::save_onboarding_stage(
        &path,
        arxiph_app::onboarding_state::OnboardingStage::Complete,
    )
    .expect("onboarding marker");

    tokio::task::block_in_place(|| {
        let inbox = WorkerInbox::new();
        let worker =
            VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
                .expect("spawn hermetic worker");
        assert!(worker.send(WorkerCommand::OpenVault {
            path: path.clone(),
            vault_name: "Personal Vault".to_owned(),
            profile: VaultProfile::Mobile,
            client_config: arxiph_app::PrivateBaseClientConfig::default(),
        }));
        wait_for(&inbox, Duration::from_secs(40), |e| {
            matches!(e, WorkerEvent::VaultOpened { .. })
        });
        assert!(worker.send(WorkerCommand::UnlockPassword {
            password: secret_string(PASSWORD.to_owned()),
            configure_if_unset: false,
        }));
        let (event, _) = wait_for(&inbox, Duration::from_secs(60), |e| {
            matches!(
                e,
                WorkerEvent::Unlocked(_) | WorkerEvent::UnlockRejected { .. }
            )
        });
        let WorkerEvent::Unlocked(snapshot) = event else {
            panic!("B did not unlock after reopen: {event:?}");
        };
        unlocked_runtime(worker, *snapshot)
    })
}

fn unlocked_runtime(
    worker: VaultWorkerHandle,
    snapshot: arxiph_app::worker::UnlockedVaultSnapshot,
) -> Runtime<AppState> {
    let mut state = AppState::default();
    state.desktop.security.auto_lock_enabled = false;
    state.attach_worker(worker);
    state.session = VaultSession::Unlocked(Box::new(
        arxiph_app::state::ZeroizingVaultState::from_snapshot(snapshot),
    ));
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    settle(&mut rt);
    rt
}

fn folder_names(s: &AppState) -> Vec<String> {
    s.unlocked()
        .map(|u| u.folders.iter().map(|f| f.name.clone()).collect())
        .unwrap_or_default()
}

fn item_folder(s: &AppState, id: ItemId) -> Option<Option<FolderId>> {
    s.unlocked()?
        .items
        .iter()
        .find(|e| e.metadata.id == id)
        .map(|e| e.metadata.folder_id)
}

/// How device B came to be open in the app.
#[derive(Clone, Copy)]
enum DeviceB {
    /// Joined inside the running app (desktop profile).
    JoinedInApp,
    /// Joined earlier, app restarted (mobile profile).
    ReopenedMobile,
}

async fn remote_changes_reach_open_ui(b: DeviceB, slot: &str) {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let (vault_a, worker_a) = match b {
        DeviceB::JoinedInApp => (Arc::new(open_device_a(&dir_a, slot).await), None),
        // A reopened B has to find A again: A runs as the app does (LAN discovery on).
        DeviceB::ReopenedMobile => {
            let (vault, worker) = tokio::task::block_in_place(|| open_device_a_in_app(&dir_a));
            (vault, Some(worker))
        }
    };
    let mut rt = match b {
        DeviceB::JoinedInApp => tokio::task::block_in_place(|| {
            join_device_b_in_app(&vault_a, &dir_b, VaultProfile::Desktop)
        }),
        DeviceB::ReopenedMobile => reopen_joined_device_b(&vault_a, &dir_b).await,
    };
    // Once a change is in B's database, the open UI must show it promptly.
    let wait = Duration::from_secs(10);

    // Folder created on A appears in B's sidebar list.
    let folder = vault_a
        .create_folder("Remote Work", now_ms())
        .expect("A creates folder");
    tokio::task::block_in_place(|| {
        wait_replicated(
            &rt,
            "folder create",
            "SELECT count(*) FROM folders WHERE name = 'Remote Work'",
        );
        poll_until(&mut rt, "folder create", wait, |s| {
            folder_names(s) == vec!["Remote Work".to_owned()]
        });
    });

    // Item created on A inside that folder appears on B with its folder membership.
    let item = note(&vault_a, "Remote note", Some(folder.id));
    let item_id = item.metadata.id;
    vault_a
        .put_item(&item, now_ms())
        .await
        .expect("A adds item");
    tokio::task::block_in_place(|| {
        wait_replicated(
            &rt,
            "item insert",
            &format!(
                "SELECT count(*) FROM vault_items WHERE id = '{item_id}' AND folder_id = '{}'",
                folder.id
            ),
        );
        poll_until(&mut rt, "item insert + folder assignment", wait, |s| {
            item_folder(s, item_id) == Some(Some(folder.id))
        });
    });

    // Tag created on A appears on B.
    vault_a
        .upsert_tag(&TagRecord {
            id: Uuid::new_v4(),
            name: "remote-tag".to_owned(),
            color: None,
            created_at_ms: now_ms(),
        })
        .await
        .expect("A creates tag");
    tokio::task::block_in_place(|| {
        wait_replicated(
            &rt,
            "tag create",
            "SELECT count(*) FROM tags WHERE name = 'remote-tag'",
        );
        poll_until(&mut rt, "tag create", wait, |s| {
            s.unlocked()
                .is_some_and(|u| u.tags.iter().any(|t| t.name == "remote-tag"))
        });
    });

    // Rename on A (same folder id).
    vault_a
        .rename_folder(folder.id, "Remote Renamed", now_ms())
        .expect("A renames folder");
    tokio::task::block_in_place(|| {
        wait_replicated(
            &rt,
            "folder rename",
            "SELECT count(*) FROM folders WHERE name = 'Remote Renamed'",
        );
        poll_until(&mut rt, "folder rename", wait, |s| {
            s.unlocked().is_some_and(|u| {
                u.folders.len() == 1
                    && u.folders[0].id == folder.id
                    && u.folders[0].name == "Remote Renamed"
            })
        });
    });

    // Delete on A: a replicated delete; the folder is gone on B and its item kept, unfiled.
    vault_a
        .delete_folder(folder.id, now_ms())
        .await
        .expect("A deletes folder");
    tokio::task::block_in_place(|| {
        wait_replicated(
            &rt,
            "folder delete",
            &format!(
                "SELECT (SELECT count(*) FROM folders) = 0 AND \
                 (SELECT count(*) FROM vault_items WHERE id = '{item_id}' AND folder_id IS NULL) = 1"
            ),
        );
        poll_until(&mut rt, "folder delete", wait, |s| {
            folder_names(s).is_empty() && item_folder(s, item_id) == Some(None)
        });
    });

    assert!(
        rt.state.session.is_unlocked(),
        "B stayed unlocked the whole time (no re-unlock)"
    );
    if let Some(w) = &rt.state.worker {
        let _ = w.send(WorkerCommand::Shutdown);
    }
    match worker_a {
        Some(worker) => {
            let _ = worker.send(WorkerCommand::Shutdown);
        }
        None => {
            if let Ok(vault) = Arc::try_unwrap(vault_a) {
                vault.close().await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_changes_reach_open_desktop_ui_without_reunlock() {
    remote_changes_reach_open_ui(DeviceB::JoinedInApp, "live-remote-desktop-a").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_changes_reach_open_mobile_ui_without_reunlock() {
    remote_changes_reach_open_ui(DeviceB::ReopenedMobile, "live-remote-mobile-a").await;
}
