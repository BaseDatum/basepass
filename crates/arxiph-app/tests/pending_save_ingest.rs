// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression test verifying `VaultWorkerHandle` unlocks without blocking on queued sealed saves
//! and ingests them in a background task after unlock returns, pushing the updated snapshot to the
//! UI inbox.

use std::time::{Duration, Instant};

use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_crypto::secret::{SecretString, secret_string};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::{
    VaultProfile, has_pending_save_public_key, pending_saves_count, queue_sealed_login_save,
};
use tempfile::TempDir;

const MASTER_PASSWORD: &str = "worker-pending-save-test-2027!";

fn wait_for_event(
    inbox: &WorkerInbox,
    timeout: Duration,
    mut pred: impl FnMut(&WorkerEvent) -> bool,
) -> Option<WorkerEvent> {
    let deadline = Instant::now() + timeout;
    let mut batch = Vec::new();
    while Instant::now() < deadline {
        batch.clear();
        inbox.drain_into(&mut batch);
        for ev in batch.drain(..) {
            if pred(&ev) {
                return Some(ev);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

#[test]
fn worker_unlock_ingests_queued_sealed_saves_in_background_without_blocking_unlock() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("Personal.sqlite3");

    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic worker");

    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_path.clone(),
        vault_name: "Personal".to_owned(),
        profile: VaultProfile::Mobile,
        client_config: arxiph_app::PrivateBaseClientConfig::default(),
    }));
    assert!(
        wait_for_event(&inbox, Duration::from_secs(30), |e| {
            matches!(e, WorkerEvent::VaultOpened { .. })
        })
        .is_some(),
        "vault should open"
    );

    // 1. Configure master password and wait for unlock; the post-unlock background task publishes
    //    `<db_path>.arxiph-save-pk` automatically without slowing down unlock.
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(MASTER_PASSWORD.to_owned()),
        configure_if_unset: true,
    }));
    assert!(
        wait_for_event(&inbox, Duration::from_secs(30), |e| {
            matches!(e, WorkerEvent::Unlocked(_))
        })
        .is_some(),
        "initial unlock should complete"
    );

    let pk_deadline = Instant::now() + Duration::from_secs(10);
    while !has_pending_save_public_key(&db_path) && Instant::now() < pk_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        has_pending_save_public_key(&db_path),
        "post-unlock background task must publish the PQ pending-save sealing public key"
    );

    // 2. Lock the vault, then enqueue a sealed login as the AutoFill extension does while locked.
    assert!(worker.send(WorkerCommand::Lock));
    assert!(
        wait_for_event(&inbox, Duration::from_secs(10), |e| {
            matches!(e, WorkerEvent::VaultLocked { .. })
        })
        .is_some(),
        "vault should lock"
    );

    queue_sealed_login_save(
        &db_path,
        "https://app.queued-site.example/login",
        "owner@queued-site.example",
        &SecretString::from("Queued-While-Locked-2027!"),
        Some("Queued Site"),
        1_767_052_800_000,
    )
    .expect("queue sealed login while locked");
    assert_eq!(pending_saves_count(&db_path), 1);

    // 3. Unlock the vault: `WorkerEvent::Unlocked` arrives immediately, and the background task
    //    drains the sealed login, pushing an updated snapshot with the new item.
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(MASTER_PASSWORD.to_owned()),
        configure_if_unset: false,
    }));
    let unlocked = wait_for_event(&inbox, Duration::from_secs(30), |e| {
        matches!(e, WorkerEvent::Unlocked(_))
    })
    .expect("unlock should succeed");

    let already_present = match unlocked {
        WorkerEvent::Unlocked(snap) => snap.items.iter().any(|i| i.title == "Queued Site"),
        _ => false,
    };

    if !already_present {
        let refreshed = wait_for_event(&inbox, Duration::from_secs(15), |e| match e {
            WorkerEvent::VaultRefreshed(snap) => {
                snap.items.iter().any(|i| i.title == "Queued Site")
            }
            _ => false,
        });
        assert!(
            refreshed.is_some(),
            "background post-unlock ingest must surface the queued login via VaultRefreshed"
        );
    }

    let drain_deadline = Instant::now() + Duration::from_secs(5);
    while pending_saves_count(&db_path) > 0 && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        pending_saves_count(&db_path),
        0,
        "ingested sealed save file must be removed after durable commit"
    );
}
