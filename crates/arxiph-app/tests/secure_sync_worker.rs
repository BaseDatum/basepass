// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Worker command-path regressions for the secure-sync fixes:
//! - background suspend locks and closes the vault database; resume reopens it locked;
//! - a vault joined from another device is never opened unlocked: it stays on mandatory
//!   master-password creation across restarts, then reopens locked once protected.

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::{Duration, Instant};

use arxiph_app::PrivateBaseClientConfig;
use arxiph_app::onboarding_state::{
    OnboardingStage, load_onboarding_stage, vault_initial_onboarding_stage,
};
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_core::ItemType;
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, NoteFormat, SecureNoteItem, VaultItem,
};
use arxiph_crypto::secret::{ExposeSecret as _, secret_string};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use privatebase::{LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "Worker-Secure-Sync-Pass!2026";

fn spawn_worker(inbox: &WorkerInbox) -> VaultWorkerHandle {
    VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic memory-keystore worker")
}

fn open_vault(worker: &VaultWorkerHandle, path: &Path) {
    assert!(worker.send(WorkerCommand::OpenVault {
        path: path.to_path_buf(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Mobile,
        client_config: PrivateBaseClientConfig::default(),
    }));
}

/// Drain worker events until `pred` matches one, returning it plus everything seen before it.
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

fn opened_stage(event: &WorkerEvent) -> Option<(OnboardingStage, bool)> {
    match event {
        WorkerEvent::VaultOpened {
            onboarding_stage,
            is_locked,
            ..
        } => Some((*onboarding_stage, *is_locked)),
        _ => None,
    }
}

fn shutdown(worker: &VaultWorkerHandle) {
    let _ = worker.send(WorkerCommand::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !worker.is_closed() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn send_with_ack(
    worker: &VaultWorkerHandle,
    make: impl FnOnce(std::sync::mpsc::SyncSender<bool>) -> WorkerCommand,
) -> bool {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    assert!(worker.send(make(tx)));
    rx.recv_timeout(Duration::from_secs(15))
        .expect("worker acknowledges")
}

fn wal_path(db: &Path) -> std::path::PathBuf {
    let mut os = db.as_os_str().to_os_string();
    os.push("-wal");
    os.into()
}

#[test]
fn suspend_closes_vault_database_and_resume_reopens_locked() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("suspend.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);

    open_vault(&worker, &db);
    let (opened, _) = wait_for(&inbox, Duration::from_secs(20), |e| {
        opened_stage(e).is_some()
    });
    assert_eq!(
        opened_stage(&opened),
        Some((OnboardingStage::NotStarted, true)),
        "a fresh vault opens locked on onboarding"
    );

    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(MASTER_PASSWORD.to_owned()),
        configure_if_unset: true,
    }));
    wait_for(&inbox, Duration::from_secs(30), |e| {
        matches!(e, WorkerEvent::Unlocked(_))
    });

    // Suspend: synchronously acknowledged, vault locked, database file handle closed.
    assert!(
        send_with_ack(&worker, |ack| WorkerCommand::Suspend { ack: Some(ack) }),
        "suspend must close the vault database"
    );
    let (suspended, before) = wait_for(&inbox, Duration::from_secs(10), |e| {
        matches!(e, WorkerEvent::VaultSuspended { .. })
    });
    assert!(matches!(
        suspended,
        WorkerEvent::VaultSuspended { closed: true }
    ));
    assert!(
        before
            .iter()
            .any(|e| matches!(e, WorkerEvent::VaultLocked { .. })),
        "suspend locks the vault before closing it"
    );
    let wal = wal_path(&db);
    assert!(
        !wal.exists() || std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) == 0,
        "closing the last connection checkpoints the WAL"
    );

    // While suspended, a bounded background sync reopens (locked), syncs, and closes again.
    // (No peer is reachable here, so the sync result itself is irrelevant.)
    let _synced = send_with_ack(&worker, |ack| WorkerCommand::RunBoundedSync {
        max_ms: 200,
        ack: Some(ack),
    });
    let (resuspended, _) = wait_for(&inbox, Duration::from_secs(20), |e| {
        matches!(e, WorkerEvent::VaultSuspended { .. })
    });
    assert!(matches!(
        resuspended,
        WorkerEvent::VaultSuspended { closed: true }
    ));

    // Resume: reopens sealed, so the UI is on the lock screen.
    assert!(send_with_ack(&worker, |ack| WorkerCommand::Resume {
        ack: Some(ack)
    }));
    let (reopened, _) = wait_for(&inbox, Duration::from_secs(20), |e| {
        opened_stage(e).is_some()
    });
    assert_eq!(
        opened_stage(&reopened),
        Some((OnboardingStage::RecoveryKitPending, true)),
        "resume must reopen locked"
    );
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(MASTER_PASSWORD.to_owned()),
        configure_if_unset: false,
    }));
    wait_for(&inbox, Duration::from_secs(30), |e| {
        matches!(e, WorkerEvent::Unlocked(_))
    });
    shutdown(&worker);
}

fn secure_note(index: u64) -> VaultItem {
    let now_ms = 1_798_588_800_000 + index;
    let item_id = ItemId::new_v7(now_ms, [0x51; 10]);
    let meta = ItemMetadata::new(
        item_id,
        VaultId::new_v7(now_ms, [0x52; 10]),
        ItemType::SecureNote,
        format!("Note {index}"),
        now_ms,
    );
    let note = SecureNoteItem {
        body: secret_string(format!("body of note {index}")),
        format: NoteFormat::PlainText,
    };
    let mut item = VaultItem::new(meta, ItemPayload::new(ItemContent::SecureNote(note)))
        .expect("secure note item");
    item.sync_metadata_from_payload();
    item
}

/// TestFlight crash 454F773C (iPad, build 202701010450, `0xdead10cc`): the app was backgrounded
/// while the single vault worker was busy with snapshot reloads; the suspend request queued
/// behind them, timed out, and iOS suspended the app with the database still open. A suspend
/// must run ahead of every queued command and still close the database.
#[test]
fn suspend_preempts_queued_snapshot_reloads_and_closes_database() {
    const NOTES: u64 = 20;
    const QUEUED_REFRESHES: usize = 12;

    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("preempt.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);

    open_vault(&worker, &db);
    wait_for(&inbox, Duration::from_secs(20), |e| {
        opened_stage(e).is_some()
    });
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(MASTER_PASSWORD.to_owned()),
        configure_if_unset: true,
    }));
    wait_for(&inbox, Duration::from_secs(30), |e| {
        matches!(e, WorkerEvent::Unlocked(_))
    });

    for index in 0..NOTES {
        assert!(worker.send(WorkerCommand::SaveItem {
            item: Box::new(secure_note(index)),
        }));
    }
    let mut saved = 0;
    while saved < NOTES {
        wait_for(&inbox, Duration::from_secs(60), |e| {
            matches!(e, WorkerEvent::ItemSaved { .. })
        });
        saved += 1;
    }
    // Let the refresh the saves scheduled settle so only the reloads queued below remain.
    assert!(worker.send(WorkerCommand::RefreshVault));
    wait_for(&inbox, Duration::from_secs(60), |e| {
        matches!(e, WorkerEvent::VaultRefreshed(_))
    });
    std::thread::sleep(Duration::from_millis(300));
    let mut stale = Vec::new();
    inbox.drain_into(&mut stale);

    // The backgrounding moment: a backlog of full snapshot reloads, then the suspend.
    for _ in 0..QUEUED_REFRESHES {
        assert!(worker.send(WorkerCommand::RefreshVault));
    }
    let started = Instant::now();
    assert!(
        send_with_ack(&worker, |ack| WorkerCommand::Suspend { ack: Some(ack) }),
        "suspend must close the vault database"
    );
    let acked_after = started.elapsed();
    assert!(
        acked_after < arxiph_app::mobile_bridge::SUSPEND_ACK_TIMEOUT,
        "suspend acknowledged after {acked_after:?}"
    );

    let (suspended, before) = wait_for(&inbox, Duration::from_secs(10), |e| {
        matches!(e, WorkerEvent::VaultSuspended { .. })
    });
    assert!(matches!(
        suspended,
        WorkerEvent::VaultSuspended { closed: true }
    ));
    let reloads_before_suspend = before
        .iter()
        .filter(|e| matches!(e, WorkerEvent::VaultRefreshed(_)))
        .count();
    assert!(
        reloads_before_suspend <= 1,
        "suspend waited behind {reloads_before_suspend} of {QUEUED_REFRESHES} queued snapshot reloads"
    );
    assert!(
        before
            .iter()
            .any(|e| matches!(e, WorkerEvent::VaultLocked { .. })),
        "suspend reports the vault locked"
    );
    let wal = wal_path(&db);
    assert!(
        !wal.exists() || std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) == 0,
        "the last connection closed and checkpointed the WAL"
    );

    // The reloads queued before the suspend find no open vault and do not reopen it.
    std::thread::sleep(Duration::from_millis(300));
    let mut after = Vec::new();
    inbox.drain_into(&mut after);
    assert!(
        !after
            .iter()
            .any(|e| matches!(e, WorkerEvent::VaultRefreshed(_) | WorkerEvent::Unlocked(_))),
        "nothing reloads the vault after suspension: {after:?}"
    );
    shutdown(&worker);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joined_vault_requires_master_password_then_reopens_locked() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let db_b = dir_b.path().join("joined.db");

    // Device A: existing account minting a device invite (test-only unprotected opt-out).
    let vault_a = ArxiphVault::open(
        dir_a.path().join("device-a.db"),
        VaultOpenOptions::new("Personal Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(
                Options::new()
                    .keystore(QuickstartKeystore::InMemoryTest)
                    .key_slot("secure-sync-worker-a")
                    .listen_addr("127.0.0.1:0".parse().expect("addr"))
                    .lan_discovery(false)
                    .ephemeral(true),
            ),
    )
    .await
    .expect("open device A");
    let invite = vault_a.create_device_invite().expect("device invite");

    // Device B joins through the worker.
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    assert!(worker.send(WorkerCommand::JoinVaultWithInvite {
        path: db_b.clone(),
        invite_token: secret_string(invite.expose_secret().to_owned()),
    }));
    let (opened, before) = tokio::task::block_in_place(|| {
        wait_for(&inbox, Duration::from_secs(40), |e| {
            opened_stage(e).is_some()
        })
    });
    assert_eq!(
        opened_stage(&opened),
        Some((OnboardingStage::MasterPasswordRequired, true)),
        "a joined vault must be locked on master-password creation; events: {before:?}"
    );
    assert!(
        !before.iter().any(|e| matches!(e, WorkerEvent::Unlocked(_))),
        "a joined vault must never be reported unlocked"
    );
    assert_eq!(
        load_onboarding_stage(&db_b),
        Some(OnboardingStage::MasterPasswordRequired)
    );
    tokio::task::block_in_place(|| shutdown(&worker));

    // Restart: Complete-style markers never count without the lock envelope.
    assert_eq!(
        vault_initial_onboarding_stage(&db_b),
        OnboardingStage::MasterPasswordRequired
    );
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    open_vault(&worker, &db_b);
    let (opened, before) = tokio::task::block_in_place(|| {
        wait_for(&inbox, Duration::from_secs(20), |e| {
            opened_stage(e).is_some()
        })
    });
    assert_eq!(
        opened_stage(&opened),
        Some((OnboardingStage::MasterPasswordRequired, true))
    );
    assert!(!before.iter().any(|e| matches!(e, WorkerEvent::Unlocked(_))));

    // Creating the master password completes onboarding without a second Recovery Kit.
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(MASTER_PASSWORD.to_owned()),
        configure_if_unset: true,
    }));
    let (_, before) = tokio::task::block_in_place(|| {
        wait_for(&inbox, Duration::from_secs(30), |e| {
            matches!(e, WorkerEvent::Unlocked(_))
        })
    });
    assert!(
        before
            .iter()
            .any(|e| matches!(e, WorkerEvent::MasterPasswordConfigured)),
        "MasterPasswordConfigured precedes Unlocked"
    );
    assert_eq!(
        load_onboarding_stage(&db_b),
        Some(OnboardingStage::Complete)
    );
    tokio::task::block_in_place(|| shutdown(&worker));

    // Reopen: locked, master password required.
    assert_eq!(
        vault_initial_onboarding_stage(&db_b),
        OnboardingStage::Complete
    );
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    open_vault(&worker, &db_b);
    let (opened, before) = tokio::task::block_in_place(|| {
        wait_for(&inbox, Duration::from_secs(20), |e| {
            opened_stage(e).is_some()
        })
    });
    assert_eq!(
        opened_stage(&opened),
        Some((OnboardingStage::Complete, true))
    );
    assert!(!before.iter().any(|e| matches!(e, WorkerEvent::Unlocked(_))));
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string("wrong-password".to_owned()),
        configure_if_unset: false,
    }));
    tokio::task::block_in_place(|| {
        wait_for(&inbox, Duration::from_secs(30), |e| {
            matches!(e, WorkerEvent::UnlockRejected { .. })
        })
    });
    tokio::task::block_in_place(|| shutdown(&worker));
    vault_a.close().await;
}
