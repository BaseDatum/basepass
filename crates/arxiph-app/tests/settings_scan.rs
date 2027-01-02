// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Settings > Sync & Devices **Scan Device Invite** (receiving side of **Create Device Invite**):
//! - the button sits in the link card's action row only when a camera scanner is available;
//! - pressing **Scan Device Invite**, **Scan LAN Pairing QR**, **Join with Clipboard Invite**, or
//!   **Join with Clipboard Code** starts straight away with no file dialog, targeting this
//!   device's single default vault path (never creating `personal-2.db` or any numbered sibling),
//!   and runs the same onboarding join pipeline (`InviteScanSubmit`, 4-word SAS / 6-digit code,
//!   and single-vault join);
//! - existing-vault edge cases at the default path: same account reports "This device is already
//!   part of this account." and does nothing, a configured different account is refused without
//!   overwriting or creating a second file, and an empty unconfigured first-run placeholder is
//!   adopted in place just like onboarding;
//! - either scan button takes either code: a LAN pairing QR in the invite scanner (Settings or
//!   onboarding) starts the LAN join instead of a wrong-type error, and **Scan LAN Pairing QR**
//!   sits beside **Show LAN Pairing QR** and opens the same scanner.
//!
//! Hermetic: stub command channels or a memory-keystore worker; no camera, keychain, or network
//! peer.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arxiph_app::invite_scan_state::PhoneScanPhase;
use arxiph_app::mobile_bridge::{self, MobileHostHooks};
use arxiph_app::onboarding_state::OnboardingStage;
use arxiph_app::worker::{
    ALREADY_PART_OF_ACCOUNT_MSG, EXISTING_OTHER_ACCOUNT_VAULT_MSG, VaultWorkerHandle,
    WorkerCommand, WorkerEvent, WorkerInbox,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, PrivateBaseClientConfig, build_app};
use arxiph_crypto::secret::{ExposeSecret, secret_bytes, secret_string};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::invite_transfer::{ScanPhase, ScanStatus};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use privatebase::{LockConfig, Options, QuickstartKeystore};
use rune::{Env, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const LAN_QR: &str = "privatebase-lan-pair://v1/AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

static SCANNER_OPENS: AtomicUsize = AtomicUsize::new(0);

/// Tests that open the registered scanner and count [`SCANNER_OPENS`] (and share the global
/// mobile-bridge hooks and active worker) run one at a time.
static SCANNER_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn scanner_test_guard() -> std::sync::MutexGuard<'static, ()> {
    SCANNER_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn register_camera_scanner(vault_path: PathBuf) {
    mobile_bridge::register_hooks(MobileHostHooks {
        vault_path: Some(vault_path),
        open_invite_scanner: Some(Arc::new(|| {
            SCANNER_OPENS.fetch_add(1, Ordering::SeqCst);
        })),
        ..MobileHostHooks::default()
    });
}

fn click_button(rt: &mut Runtime<AppState>, key: &'static str) {
    rt.update(move |_s, tx| tx.scroll_into_view(key));
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    rt.click(key);
    rt.frame(1.0 / 60.0);
}

fn shown(rt: &Runtime<AppState>, key: &str) -> bool {
    rt.elements()
        .into_iter()
        .any(|el| !el.exiting && el.key.as_deref() == Some(key))
}

/// Drain queued commands, keeping only the scan and join ones (the visible panel also polls sync status).
fn scan_commands(rx: &mut UnboundedReceiver<WorkerCommand>) -> Vec<WorkerCommand> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        if matches!(
            cmd,
            WorkerCommand::InviteScanBegin { .. }
                | WorkerCommand::InviteScanSubmit { .. }
                | WorkerCommand::InviteScanCancel
                | WorkerCommand::JoinVaultWithInvite { .. }
        ) {
            out.push(cmd);
        }
    }
    out
}

fn settings_scan_phase(rt: &Runtime<AppState>) -> Option<PhoneScanPhase> {
    rt.state
        .unlocked()
        .and_then(|u| u.settings_invite_scan.as_ref())
        .map(|v| v.phase.clone())
}

fn fake_invite_token() -> String {
    URL_SAFE_NO_PAD.encode((0..900u32).map(|i| (i % 251) as u8).collect::<Vec<_>>())
}

#[test]
fn settings_scan_opens_the_native_scanner_and_feeds_the_invite_scan_handler() {
    let _serial = scanner_test_guard();
    let dir = tempfile::tempdir().expect("tempdir");
    let join_path = dir.path().join("Personal.sqlite3");
    register_camera_scanner(join_path.clone());
    let mut state = AppState::default();
    arxiph_app::state::scene_settings_sync_no_vd(&mut state);
    // The desktop idle auto-lock reads the host's real OS idle time; keep it out of this test.
    state.desktop.security.auto_lock_enabled = false;
    let inbox = WorkerInbox::new();
    let (tx, mut rx) = unbounded_channel::<WorkerCommand>();
    let worker = VaultWorkerHandle::with_command_channel(tx, inbox.clone());
    state.attach_worker(worker.clone());
    mobile_bridge::register_active_worker(worker);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(shown(&rt, "sync-diag/create-invite-btn"));
    assert!(
        shown(&rt, "sync-diag/scan-invite-btn"),
        "Scan Device Invite sits beside Create Device Invite when a camera scanner exists"
    );
    assert!(
        shown(&rt, "sync-diag/join-invite-btn"),
        "clipboard join stays"
    );

    // Clicking Scan Device Invite opens the camera scanner straight away with no file dialog,
    // targeting the default vault path.
    let before = SCANNER_OPENS.load(Ordering::SeqCst);
    click_button(&mut rt, "sync-diag/scan-invite-btn");
    assert!(
        rt.file_dialog().is_none(),
        "Scan Device Invite must not open a file dialog"
    );
    assert_eq!(SCANNER_OPENS.load(Ordering::SeqCst), before + 1);
    match scan_commands(&mut rx).as_slice() {
        [WorkerCommand::InviteScanBegin { join_path: got }] => assert_eq!(got, &join_path),
        other => panic!("expected one InviteScanBegin, got {other:?}"),
    }
    assert_eq!(settings_scan_phase(&rt), Some(PhoneScanPhase::Scanning));
    assert!(shown(&rt, "sync-diag/scan-well"));

    // Camera payloads go straight to the worker's existing invite-scan handler.
    assert!(mobile_bridge::submit_scanned_payload(
        LAN_QR.as_bytes().to_vec()
    ));
    assert!(matches!(
        scan_commands(&mut rx).as_slice(),
        [WorkerCommand::InviteScanSubmit { pasted: false, .. }]
    ));

    // The LAN join reaches the showing device: the card shows its 6-digit code.
    inbox.push(WorkerEvent::LanJoinCode("482913".to_owned()));
    rt.frame(0.2);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        settings_scan_phase(&rt),
        Some(PhoneScanPhase::ConfirmCode("482913".to_owned()))
    );
    assert!(shown(&rt, "sync-diag/scan-code"));

    // A failed LAN join shows as a one-line failure in the card.
    inbox.push(WorkerEvent::InviteScanUpdate(ScanStatus {
        phase: ScanPhase::Failed("Pairing was cancelled or declined on the other device.".into()),
        ..ScanStatus::default()
    }));
    rt.frame(0.2);
    rt.frame(1.0 / 60.0);
    assert!(matches!(
        settings_scan_phase(&rt),
        Some(PhoneScanPhase::Failed(m)) if m.contains("declined")
    ));
    assert!(shown(&rt, "sync-diag/scan-failed"));

    // Dismiss returns to the card (no dead end); the scan button is usable again. The Sync &
    // Devices page is taller than the window, so bring the button on screen first.
    rt.update(|_s, tx| tx.scroll_into_view("sync-diag/scan-cancel-btn"));
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    rt.click("sync-diag/scan-cancel-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(settings_scan_phase(&rt), None);
    assert!(shown(&rt, "sync-diag/scan-invite-btn"));
}

fn spawn_worker(inbox: &WorkerInbox) -> VaultWorkerHandle {
    VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic memory-keystore worker")
}

/// Wait for the next failed scan status and return its message.
fn failed_scan_message(inbox: &WorkerInbox) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut batch = Vec::new();
    loop {
        batch.clear();
        inbox.drain_into(&mut batch);
        for event in batch.drain(..) {
            if let WorkerEvent::InviteScanUpdate(ScanStatus {
                phase: ScanPhase::Failed(message),
                ..
            }) = event
            {
                return message;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for a failed scan"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// A LAN pairing QR handed to the invite scan session (camera in Settings, onboarding, or a
/// paste) takes the LAN join, never the wrong-type error.
#[test]
fn worker_routes_a_lan_pairing_qr_from_any_scan_into_the_lan_join() {
    for (pasted, join_path) in [
        (false, None),
        (true, None),
        (
            false,
            Some(PathBuf::from("/tmp/arxiph-lan-route/joined.db")),
        ),
    ] {
        let inbox = WorkerInbox::new();
        let worker = spawn_worker(&inbox);
        if let Some(join_path) = join_path {
            assert!(worker.send(WorkerCommand::InviteScanBegin { join_path }));
        }
        assert!(worker.send(WorkerCommand::InviteScanSubmit {
            payload: secret_bytes(LAN_QR.as_bytes().to_vec()),
            pasted,
        }));
        // The fixture is not a real pairing code, so the LAN join itself reports it.
        let message = failed_scan_message(&inbox);
        assert!(
            !message.contains("not a device invite") && message.contains("Wi-Fi"),
            "pasted={pasted}: {message}"
        );
    }
}

fn assert_no_numbered_sibling_vaults(dir: &std::path::Path) {
    let entries: Vec<String> = std::fs::read_dir(dir)
        .expect("read vault dir")
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert!(
        !entries.iter().any(|name| {
            name.contains("personal-2")
                || name.contains("Personal-2")
                || name.contains("personal-3")
                || name.contains("Personal-3")
        }),
        "must never create a numbered sibling vault file; found: {entries:?}"
    );
}

#[test]
fn scan_lan_pairing_qr_sits_beside_show_lan_pairing_qr_and_uses_the_same_scanner() {
    let _serial = scanner_test_guard();
    let dir = tempfile::tempdir().expect("tempdir");
    let default_path = dir.path().join("personal.db");
    // Even when a local vault already exists at the default path, Settings buttons must target
    // that single default vault path directly — never open a file dialog and never pick a
    // numbered sibling like `personal-2.db`.
    std::fs::write(&default_path, b"existing vault").expect("seed existing vault");
    register_camera_scanner(default_path.clone());
    let mut state = AppState::default();
    arxiph_app::state::scene_settings_sync_no_vd(&mut state);
    state.desktop.security.auto_lock_enabled = false;
    let inbox = WorkerInbox::new();
    let (tx, mut rx) = unbounded_channel::<WorkerCommand>();
    let worker = VaultWorkerHandle::with_command_channel(tx, inbox.clone());
    state.attach_worker(worker.clone());
    mobile_bridge::register_active_worker(worker);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    let clip = rune::clipboard::memory();
    rt.use_clipboard(&clip);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(shown(&rt, "sync-diag/lan-offer-btn"));
    assert!(
        shown(&rt, "sync-diag/lan-scan-btn"),
        "scan beside Show LAN Pairing QR"
    );
    assert!(
        shown(&rt, "sync-diag/lan-join-clipboard-btn"),
        "clipboard fallback"
    );

    // Clicking Scan LAN Pairing QR opens the same scanner directly with no file dialog and
    // targets the single default vault path.
    let before = SCANNER_OPENS.load(Ordering::SeqCst);
    click_button(&mut rt, "sync-diag/lan-scan-btn");
    assert!(
        rt.file_dialog().is_none(),
        "Scan LAN Pairing QR must not open a file dialog"
    );
    assert_eq!(SCANNER_OPENS.load(Ordering::SeqCst), before + 1);
    match scan_commands(&mut rx).as_slice() {
        [WorkerCommand::InviteScanBegin { join_path: got }] => {
            assert_eq!(got, &default_path);
        }
        other => panic!("expected one InviteScanBegin, got {other:?}"),
    }

    // Clicking Join with Clipboard Code reads the clipboard and runs the onboarding join path
    // immediately with no file dialog, targeting the same single default vault path.
    clip.set_content(rune::ClipboardContent::new(LAN_QR));
    click_button(&mut rt, "sync-diag/lan-join-clipboard-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.file_dialog().is_none(),
        "Join with Clipboard Code must not open a file dialog"
    );
    match scan_commands(&mut rx).as_slice() {
        [
            WorkerCommand::InviteScanBegin { join_path: got },
            WorkerCommand::InviteScanSubmit { pasted: true, .. },
        ] => assert_eq!(got, &default_path),
        other => panic!("expected Begin + Submit from clipboard code click, got {other:?}"),
    }
    assert_eq!(settings_scan_phase(&rt), Some(PhoneScanPhase::Joining));

    // Clicking Join with Clipboard Invite also runs the same onboarding join path immediately
    // with no file dialog, targeting the single default vault path.
    clip.set_content(rune::ClipboardContent::new(fake_invite_token()));
    click_button(&mut rt, "sync-diag/join-invite-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.file_dialog().is_none(),
        "Join with Clipboard Invite must not open a file dialog"
    );
    match scan_commands(&mut rx).as_slice() {
        [
            WorkerCommand::InviteScanBegin { join_path: got },
            WorkerCommand::InviteScanSubmit { pasted: true, .. },
        ] => assert_eq!(got, &default_path),
        other => panic!("expected Begin + Submit from clipboard invite click, got {other:?}"),
    }
    assert_eq!(settings_scan_phase(&rt), Some(PhoneScanPhase::Joining));
    assert_no_numbered_sibling_vaults(dir.path());
}

#[test]
fn settings_scan_runs_the_onboarding_join_path_at_the_default_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let payload = format!("privatebase-pair://v1/{}", fake_invite_token());

    // Without a configured vault path, a verified invite fails cleanly.
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    assert!(worker.send(WorkerCommand::InviteScanSubmit {
        payload: secret_bytes(payload.clone().into_bytes()),
        pasted: false,
    }));
    assert_eq!(
        failed_scan_message(&inbox),
        "No local vault path is configured."
    );

    // A Settings scan targets the default vault path and runs the same onboarding join path.
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    assert!(worker.send(WorkerCommand::InviteScanBegin {
        join_path: dir.path().join("personal.db"),
    }));
    assert!(worker.send(WorkerCommand::InviteScanSubmit {
        payload: secret_bytes(payload.into_bytes()),
        pasted: false,
    }));
    let message = failed_scan_message(&inbox);
    assert!(
        message.starts_with("Could not join with this invite:"),
        "{message}"
    );
    assert_no_numbered_sibling_vaults(dir.path());
}

fn wait_events_until<F>(inbox: &WorkerInbox, timeout: Duration, mut done: F) -> Vec<WorkerEvent>
where
    F: FnMut(&[WorkerEvent]) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    let mut batch = Vec::new();
    loop {
        batch.clear();
        inbox.drain_into(&mut batch);
        seen.append(&mut batch);
        if done(&seen) {
            return seen;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker events; seen so far: {seen:?}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn wait_event<F>(inbox: &WorkerInbox, timeout: Duration, mut pred: F) -> WorkerEvent
where
    F: FnMut(&WorkerEvent) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut batch = Vec::new();
    loop {
        batch.clear();
        inbox.drain_into(&mut batch);
        for event in batch.drain(..) {
            if pred(&event) {
                return event;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker event"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn shutdown_worker(worker: &VaultWorkerHandle) {
    let _ = worker.send(WorkerCommand::Shutdown);
}

async fn open_ephemeral_inviter_vault(dir: &std::path::Path, slot: &str) -> ArxiphVault {
    ArxiphVault::open(
        dir.join("device-a.db"),
        VaultOpenOptions::new("Personal Vault")
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::off())
            .with_privatebase_options(
                Options::new()
                    .keystore(QuickstartKeystore::InMemoryTest)
                    .key_slot(slot)
                    .listen_addr("127.0.0.1:0".parse().expect("loopback addr"))
                    .lan_discovery(false)
                    .ephemeral(true),
            ),
    )
    .await
    .expect("open inviter vault A")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_join_replaces_empty_first_run_placeholder_in_place_without_creating_sibling() {
    let dir_a = tempfile::tempdir().expect("tempdir a");
    let vault_a = open_ephemeral_inviter_vault(dir_a.path(), "settings-join-placeholder-a").await;
    let invite = vault_a
        .create_device_invite()
        .expect("device invite from A");

    let dir_b = tempfile::tempdir().expect("tempdir b");
    let db_b = dir_b.path().join("personal.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_b.clone(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: PrivateBaseClientConfig::default(),
    }));
    tokio::task::block_in_place(|| {
        wait_event(&inbox, Duration::from_secs(40), |e| {
            matches!(
                e,
                WorkerEvent::VaultOpened {
                    onboarding_stage: OnboardingStage::NotStarted,
                    ..
                }
            )
        })
    });

    assert!(worker.send(WorkerCommand::InviteScanBegin {
        join_path: db_b.clone(),
    }));
    assert!(worker.send(WorkerCommand::InviteScanSubmit {
        payload: secret_bytes(invite.expose_secret().as_bytes().to_vec()),
        pasted: true,
    }));

    let events = tokio::task::block_in_place(|| {
        wait_events_until(&inbox, Duration::from_secs(40), |seen| {
            seen.iter()
                .any(|e| matches!(e, WorkerEvent::InviteScanJoined))
                && seen.iter().any(|e| {
                    matches!(
                        e,
                        WorkerEvent::VaultOpened {
                            onboarding_stage: OnboardingStage::MasterPasswordRequired,
                            is_locked: true,
                            ..
                        }
                    )
                })
        })
    });
    assert!(
        events
            .iter()
            .any(|e| matches!(e, WorkerEvent::InviteScanJoined)),
        "expected InviteScanJoined in {events:?}"
    );

    assert!(
        db_b.exists(),
        "joined vault must live at the single default path"
    );
    assert_no_numbered_sibling_vaults(dir_b.path());
    tokio::task::block_in_place(|| shutdown_worker(&worker));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_join_same_account_shows_already_part_of_account_and_does_nothing() {
    let dir_b = tempfile::tempdir().expect("tempdir b");
    let db_b = dir_b.path().join("personal.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_b.clone(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: PrivateBaseClientConfig::default(),
    }));
    tokio::task::block_in_place(|| {
        wait_event(&inbox, Duration::from_secs(40), |e| {
            matches!(e, WorkerEvent::VaultOpened { .. })
        })
    });
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string("Same-Account-Pass!2027".to_owned()),
        configure_if_unset: true,
    }));
    tokio::task::block_in_place(|| {
        wait_event(&inbox, Duration::from_secs(40), |e| {
            matches!(e, WorkerEvent::Unlocked(_))
        })
    });
    assert!(worker.send(WorkerCommand::CreateDeviceInvite));
    let same_account_invite = tokio::task::block_in_place(|| {
        match wait_event(&inbox, Duration::from_secs(40), |e| {
            matches!(e, WorkerEvent::DeviceInviteCreated { .. })
        }) {
            WorkerEvent::DeviceInviteCreated { invite_token } => invite_token,
            other => panic!("unexpected event: {other:?}"),
        }
    });

    let account_before = std::fs::read(dir_b.path().join("personal.db.privatebase-account.json"))
        .expect("read account sidecar before");

    assert!(worker.send(WorkerCommand::InviteScanBegin {
        join_path: db_b.clone(),
    }));
    assert!(worker.send(WorkerCommand::InviteScanSubmit {
        payload: secret_bytes(same_account_invite.expose_secret().as_bytes().to_vec()),
        pasted: true,
    }));
    let message = tokio::task::block_in_place(|| failed_scan_message(&inbox));
    assert_eq!(message, ALREADY_PART_OF_ACCOUNT_MSG);

    let account_after = std::fs::read(dir_b.path().join("personal.db.privatebase-account.json"))
        .expect("read account sidecar after");
    assert_eq!(
        account_before, account_after,
        "existing vault must remain untouched"
    );
    assert_no_numbered_sibling_vaults(dir_b.path());
    tokio::task::block_in_place(|| shutdown_worker(&worker));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_join_different_account_refuses_without_overwriting_or_creating_sibling() {
    let dir_a = tempfile::tempdir().expect("tempdir a");
    let vault_a = open_ephemeral_inviter_vault(dir_a.path(), "settings-join-other-a").await;
    let invite_a = vault_a
        .create_device_invite()
        .expect("device invite from A");

    let dir_b = tempfile::tempdir().expect("tempdir b");
    let db_b = dir_b.path().join("personal.db");
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_b.clone(),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: PrivateBaseClientConfig::default(),
    }));
    tokio::task::block_in_place(|| {
        wait_event(&inbox, Duration::from_secs(40), |e| {
            matches!(e, WorkerEvent::VaultOpened { .. })
        })
    });
    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string("Different-Account-Pass!2027".to_owned()),
        configure_if_unset: true,
    }));
    tokio::task::block_in_place(|| {
        wait_event(&inbox, Duration::from_secs(40), |e| {
            matches!(e, WorkerEvent::Unlocked(_))
        })
    });

    let account_before = std::fs::read(dir_b.path().join("personal.db.privatebase-account.json"))
        .expect("read account sidecar before");

    assert!(worker.send(WorkerCommand::InviteScanBegin {
        join_path: db_b.clone(),
    }));
    assert!(worker.send(WorkerCommand::InviteScanSubmit {
        payload: secret_bytes(invite_a.expose_secret().as_bytes().to_vec()),
        pasted: true,
    }));
    let message = tokio::task::block_in_place(|| failed_scan_message(&inbox));
    assert_eq!(message, EXISTING_OTHER_ACCOUNT_VAULT_MSG);

    let account_after = std::fs::read(dir_b.path().join("personal.db.privatebase-account.json"))
        .expect("read account sidecar after");
    assert_eq!(
        account_before, account_after,
        "existing vault must never be overwritten"
    );
    assert_no_numbered_sibling_vaults(dir_b.path());
    tokio::task::block_in_place(|| shutdown_worker(&worker));
}
