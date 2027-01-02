// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests for:
//! 1. Symmetric per-peer health and connected-device counts (a peer synced just now over a direct
//!    link must be healthy, never "Needs attention", and `connected_peers` must agree with the
//!    device list on every platform).
//! 2. Sync paused state on relaunch and lifecycle teardown (sync comes up running unless the user
//!    explicitly paused it; explicit pause persists across relaunch, while lock/suspend/shutdown
//!    never set it).

use std::path::Path;
use std::time::{Duration, Instant};

use arxiph_app::settings_store::{
    PersistedAppSettings, load_persisted_settings, save_persisted_settings,
};
use arxiph_app::state::AppState;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_crypto::secret::secret_string;
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::{
    DeviceLinkState, DevicePath, PrivateBaseProjectConfig, SyncBadgeState, VaultProfile,
    VaultSyncSummary, build_sync_summary_at,
};
use privatebase::sync_engine::{
    ChosenDialPath, ConflictCounts, ConnectionDirection, ConnectionPathKind, ConnectionPathRecord,
    PeerSyncState, PeerSyncStatus, SameNetworkCheckOutcome, SettleProgress, SyncStatusSnapshot,
    WalHealthReport,
};
use privatebase::{DatabaseId, ParkStatusSnapshot};
use tempfile::TempDir;

const TEST_PASSWORD: &str = "SyncPauseRegression#2027!";

fn wait_for_event<F>(inbox: &WorkerInbox, timeout: Duration, mut pred: F) -> WorkerEvent
where
    F: FnMut(&WorkerEvent) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    loop {
        events.clear();
        if inbox.drain_into(&mut events) {
            for ev in events.drain(..) {
                if pred(&ev) {
                    return ev;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for expected WorkerEvent"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spawn_and_open_vault(
    vault_path: &Path,
    profile: VaultProfile,
    sync_paused: bool,
) -> (VaultWorkerHandle, WorkerInbox) {
    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic worker with memory keystore");
    if sync_paused {
        assert!(worker.send(WorkerCommand::SetSyncPaused { paused: true }));
    }
    assert!(worker.send(WorkerCommand::OpenVault {
        path: vault_path.to_path_buf(),
        vault_name: "Personal Vault".to_owned(),
        profile,
        // Hermetic loopback-only config (no external relay I/O).
        client_config: PrivateBaseProjectConfig::default(),
    }));
    wait_for_event(&inbox, Duration::from_secs(30), |e| {
        matches!(e, WorkerEvent::VaultOpened { .. })
    });
    (worker, inbox)
}

fn unlock_vault(
    worker: &VaultWorkerHandle,
    inbox: &WorkerInbox,
    configure_if_unset: bool,
) -> Option<VaultSyncSummary> {
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string(TEST_PASSWORD.to_owned()),
        configure_if_unset,
    }));
    let unlocked_summary = match wait_for_event(inbox, Duration::from_secs(45), |e| {
        matches!(e, WorkerEvent::Unlocked(_))
    }) {
        WorkerEvent::Unlocked(snapshot) => snapshot.sync_summary,
        _ => unreachable!(),
    };
    if unlocked_summary.is_some() {
        return unlocked_summary;
    }
    // Unlock trims `sync_summary` off the initial fast snapshot and publishes it asynchronously
    // via `SyncStatusUpdated`; request a fresh status if one is not already queued.
    let _ = worker.send(WorkerCommand::RefreshSyncStatus);
    match wait_for_event(inbox, Duration::from_secs(15), |e| {
        matches!(e, WorkerEvent::SyncStatusUpdated(_))
    }) {
        WorkerEvent::SyncStatusUpdated(summary) => Some(*summary),
        _ => unreachable!(),
    }
}

fn wait_for_sync_running(
    worker: &VaultWorkerHandle,
    inbox: &WorkerInbox,
    timeout: Duration,
    step: &str,
) -> VaultSyncSummary {
    let deadline = Instant::now() + timeout;
    let mut events = Vec::new();
    let mut next_poll = Instant::now();
    let mut last_summary: Option<VaultSyncSummary> = None;
    loop {
        if Instant::now() >= next_poll {
            let _ = worker.send(WorkerCommand::RefreshSyncStatus);
            next_poll = Instant::now() + Duration::from_millis(150);
        }
        events.clear();
        if inbox.drain_into(&mut events) {
            for ev in events.drain(..) {
                if let WorkerEvent::SyncStatusUpdated(summary) = ev {
                    if summary.is_sync_running {
                        return *summary;
                    }
                    last_summary = Some(*summary);
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "{step}: sync did not come up running within {timeout:?}; last_summary={last_summary:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn shutdown_worker(worker: VaultWorkerHandle) {
    let _ = worker.send(WorkerCommand::Shutdown);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !worker.is_closed() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(worker.is_closed(), "worker did not shut down cleanly");
}

#[test]
fn peer_health_matches_across_platforms_and_recent_direct_sync_is_healthy() {
    let now_ms = 1_800_000_000_000_u64;
    let synced_just_now_ms = now_ms - 8_000;
    let mac_device_id = privatebase::sync_engine::DeviceId::from_bytes([0xa8; 32]);

    let direct_path_record = ConnectionPathRecord {
        connection_id: 7,
        remote_device_id: Some(mac_device_id),
        remote_short_id: None,
        direction: ConnectionDirection::Outbound,
        initial_path: ConnectionPathKind::Direct,
        final_path: ConnectionPathKind::Direct,
        upgraded_to_direct: false,
        time_to_direct_ms: None,
        duration_ms: 420,
        direct_bytes_sent: 1024,
        direct_bytes_received: 2048,
        relayed_bytes_sent: 0,
        relayed_bytes_received: 0,
        unknown_bytes_sent: 0,
        unknown_bytes_received: 0,
        recorded_at_unix_ms: synced_just_now_ms,
        same_network_check: SameNetworkCheckOutcome::Passed,
        chosen_path: ChosenDialPath::LanDirect,
    };

    let make_snapshot = |peer: PeerSyncStatus| SyncStatusSnapshot {
        database_id: DatabaseId::from_bytes([0x11; 32]),
        database_name: "main".to_owned(),
        device_id: privatebase::sync_engine::DeviceId::from_bytes([0x22; 32]),
        peers: vec![peer],
        settle_progress: SettleProgress::default(),
        conflict_counts: ConflictCounts::default(),
        parked_change_count: 0,
        active_conditions: Vec::new(),
        wal_health: WalHealthReport::default(),
        is_stuck: false,
        blobs: Default::default(),
        fully_synced: true,
    };

    // Mac-side view: clean `PeerSyncState::Synced` after direct LAN sync just now.
    let peer_synced = PeerSyncStatus {
        peer_device_id: mac_device_id,
        state: PeerSyncState::Synced,
        last_sync_unix_ms: Some(synced_just_now_ms),
        pending_outbound_changes: 0,
        pending_inbound_records: 0,
        last_error: None,
        device_name: Some("333".to_owned()),
        current_path: None,
    };

    // iPhone-side view: same peer facts (`Direct · same network`, `Last synced just now`, 0
    // pending changes), except a transient non-fatal error flipped raw `PeerSyncState::Error`.
    let peer_with_transient_error = PeerSyncStatus {
        state: PeerSyncState::Error,
        last_error: Some("database is locked".to_owned()),
        ..peer_synced.clone()
    };

    // Also verify a transient `Offline` right after direct LAN sync resolves identically.
    let peer_with_transient_offline = PeerSyncStatus {
        state: PeerSyncState::Offline,
        last_error: Some("session closed".to_owned()),
        ..peer_synced.clone()
    };

    let park = ParkStatusSnapshot::default();
    let breakdown = arxiph_store::sync_control::ParkedBreakdown::default();
    let paths = [direct_path_record];

    let summary_mac = build_sync_summary_at(
        &make_snapshot(peer_synced),
        &paths,
        true,
        false,
        &park,
        None,
        None,
        None,
        &breakdown,
        now_ms,
    );
    let summary_iphone_err = build_sync_summary_at(
        &make_snapshot(peer_with_transient_error),
        &paths,
        true,
        false,
        &park,
        None,
        None,
        None,
        &breakdown,
        now_ms,
    );
    let summary_iphone_offline = build_sync_summary_at(
        &make_snapshot(peer_with_transient_offline),
        &paths,
        true,
        false,
        &park,
        None,
        None,
        None,
        &breakdown,
        now_ms,
    );

    for summary in [&summary_mac, &summary_iphone_err, &summary_iphone_offline] {
        assert_eq!(summary.devices.len(), 1);
        assert_eq!(summary.devices[0].state, DeviceLinkState::Synced);
        assert_eq!(summary.devices[0].state.label(), "Connected · up to date");
        assert_eq!(
            summary.devices[0].last_path,
            Some(DevicePath::DirectLocalNetwork)
        );
        assert_eq!(
            summary.devices[0].last_sync_label(now_ms),
            "Last synced just now"
        );
        let list_connected = summary
            .devices
            .iter()
            .filter(|d| d.state.is_connected())
            .count();
        assert_eq!(summary.connected_peers, 1);
        assert_eq!(summary.connected_peers, list_connected);
        assert_eq!(summary.badge, SyncBadgeState::Synced);
        assert_eq!(summary.label, "Synced");
    }

    // Identical facts on both sides produce identical summaries.
    assert_eq!(summary_mac.devices, summary_iphone_err.devices);
    assert_eq!(
        summary_mac.connected_peers,
        summary_iphone_err.connected_peers
    );
    assert_eq!(summary_mac.badge, summary_iphone_err.badge);
}

#[test]
fn sync_paused_persists_only_on_explicit_user_pause_never_on_relaunch_or_lifecycle_teardown() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("personal.db");
    let settings_path = dir.path().join("settings.json");

    // 1. Fresh launch: configure master password, unlock -> sync starts running, never paused.
    let (worker, inbox) = spawn_and_open_vault(&vault_path, VaultProfile::Desktop, false);
    let initial_summary = unlock_vault(&worker, &inbox, true).expect("initial sync summary");
    assert!(!initial_summary.is_sync_paused);
    assert_ne!(initial_summary.badge, SyncBadgeState::Paused);
    let running_summary =
        wait_for_sync_running(&worker, &inbox, Duration::from_secs(20), "step1-initial");
    assert!(running_summary.is_sync_running);
    assert!(!running_summary.is_sync_paused);

    // 2. Lock -> Unlock lifecycle must NOT pause sync.
    assert!(worker.send(WorkerCommand::Lock));
    wait_for_event(&inbox, Duration::from_secs(15), |e| {
        matches!(e, WorkerEvent::VaultLocked { .. })
    });
    let after_lock = unlock_vault(&worker, &inbox, false).expect("sync summary after lock");
    assert!(!after_lock.is_sync_paused);
    assert_ne!(after_lock.badge, SyncBadgeState::Paused);
    let running_after_lock =
        wait_for_sync_running(&worker, &inbox, Duration::from_secs(20), "step2-after-lock");
    assert!(running_after_lock.is_sync_running);
    assert!(!running_after_lock.is_sync_paused);

    // 3. Background Suspend -> Resume lifecycle (iOS backgrounding) must NOT pause sync.
    let (sus_tx, sus_rx) = std::sync::mpsc::sync_channel(1);
    assert!(worker.send(WorkerCommand::Suspend { ack: Some(sus_tx) }));
    assert!(
        sus_rx
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or(false),
        "suspend closes vault cleanly"
    );
    let (res_tx, res_rx) = std::sync::mpsc::sync_channel(1);
    assert!(worker.send(WorkerCommand::Resume { ack: Some(res_tx) }));
    assert!(
        res_rx
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or(false),
        "resume reopens vault cleanly"
    );
    let after_suspend = unlock_vault(&worker, &inbox, false).expect("sync summary after suspend");
    assert!(!after_suspend.is_sync_paused);
    assert_ne!(after_suspend.badge, SyncBadgeState::Paused);
    let running_after_suspend = wait_for_sync_running(
        &worker,
        &inbox,
        Duration::from_secs(20),
        "step3-after-suspend",
    );
    assert!(running_after_suspend.is_sync_running);
    assert!(!running_after_suspend.is_sync_paused);

    // 4. Full close & relaunch without ever pressing Pause Sync: must NOT show "Sync paused",
    //    and sync must come up running automatically.
    shutdown_worker(worker);

    let persisted_default = load_persisted_settings(&settings_path);
    assert!(!persisted_default.sync_paused);

    let (worker2, inbox2) = spawn_and_open_vault(
        &vault_path,
        VaultProfile::Mobile,
        persisted_default.sync_paused,
    );
    let relaunch_summary = unlock_vault(&worker2, &inbox2, false).expect("relaunch sync summary");
    assert!(
        !relaunch_summary.is_sync_paused,
        "relaunch must never report sync_paused when the user never paused sync"
    );
    assert_ne!(
        relaunch_summary.badge,
        SyncBadgeState::Paused,
        "relaunch must never show Sync paused badge while starting up: {relaunch_summary:?}"
    );
    let running_after_relaunch = wait_for_sync_running(
        &worker2,
        &inbox2,
        Duration::from_secs(20),
        "step4-after-relaunch",
    );
    assert!(running_after_relaunch.is_sync_running);
    assert!(!running_after_relaunch.is_sync_paused);

    // 5. Explicit user Pause Sync: persists in settings.json and survives relaunch.
    let mut app_state = AppState::default();
    app_state.sync_paused = true;
    let saved_paused =
        PersistedAppSettings::from_app_state_for_vault(&app_state, Some(&vault_path));
    assert!(saved_paused.sync_paused);
    save_persisted_settings(&settings_path, &saved_paused).expect("save paused settings");

    assert!(worker2.send(WorkerCommand::SetSyncRunning { running: false }));
    let paused_ev = wait_for_event(
        &inbox2,
        Duration::from_secs(15),
        |e| matches!(e, WorkerEvent::SyncStatusUpdated(s) if s.is_sync_paused),
    );
    if let WorkerEvent::SyncStatusUpdated(summary) = paused_ev {
        assert!(!summary.is_sync_running);
        assert!(summary.is_sync_paused);
        assert_eq!(summary.badge, SyncBadgeState::Paused);
        assert_eq!(summary.label, "Sync paused");
    }
    shutdown_worker(worker2);

    // Reload persisted settings and relaunch: explicit user pause must persist.
    let reloaded = load_persisted_settings(&settings_path);
    assert!(reloaded.sync_paused);
    let mut relaunched_state = AppState::default();
    reloaded.apply_to_app_state_for_vault(&mut relaunched_state, Some(&vault_path));
    assert!(relaunched_state.sync_paused);

    let (worker3, inbox3) = spawn_and_open_vault(
        &vault_path,
        VaultProfile::Mobile,
        relaunched_state.sync_paused,
    );
    let persisted_pause_summary =
        unlock_vault(&worker3, &inbox3, false).expect("paused relaunch summary");
    assert!(persisted_pause_summary.is_sync_paused);
    assert!(!persisted_pause_summary.is_sync_running);
    assert_eq!(persisted_pause_summary.badge, SyncBadgeState::Paused);
    assert_eq!(persisted_pause_summary.label, "Sync paused");

    // Explicitly resuming sync brings it back up and clears the persisted pause.
    assert!(worker3.send(WorkerCommand::SetSyncRunning { running: true }));
    let resumed_summary = wait_for_sync_running(
        &worker3,
        &inbox3,
        Duration::from_secs(20),
        "step5-after-resume",
    );
    assert!(resumed_summary.is_sync_running);
    assert!(!resumed_summary.is_sync_paused);
    assert_ne!(resumed_summary.badge, SyncBadgeState::Paused);

    shutdown_worker(worker3);
}
