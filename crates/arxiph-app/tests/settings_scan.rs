// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Settings > Sync & Devices **Scan Device Invite** (receiving side of **Create Device Invite**):
//! - the button sits in the link card's action row only when a camera scanner is available;
//! - pressing **Scan Device Invite**, **Scan LAN Pairing QR**, **Join with Clipboard Invite**, or
//!   **Join with Clipboard Code** starts straight away with no file dialog, targeting the app's
//!   default vault path (or the next non-colliding numbered sibling if a vault already exists
//!   there), and camera payloads reach the worker as the same `InviteScanSubmit` the onboarding
//!   scan uses;
//! - a verified invite joins through `JoinVaultWithInvite`'s join (not the first-run join);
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
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_crypto::secret::secret_bytes;
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::invite_transfer::{ScanPhase, ScanStatus};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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

#[test]
fn scan_lan_pairing_qr_sits_beside_show_lan_pairing_qr_and_uses_the_same_scanner() {
    let _serial = scanner_test_guard();
    let dir = tempfile::tempdir().expect("tempdir");
    let default_path = dir.path().join("personal.db");
    // Simulate an already-existing personal vault at the default path: joining must pick a
    // non-colliding numbered sibling rather than silently overwriting or opening a file dialog.
    std::fs::write(&default_path, b"existing vault").expect("seed existing vault");
    let expected_join_path = dir.path().join("personal-2.db");
    register_camera_scanner(default_path);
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
    // targets the non-colliding sibling path.
    let before = SCANNER_OPENS.load(Ordering::SeqCst);
    click_button(&mut rt, "sync-diag/lan-scan-btn");
    assert!(
        rt.file_dialog().is_none(),
        "Scan LAN Pairing QR must not open a file dialog"
    );
    assert_eq!(SCANNER_OPENS.load(Ordering::SeqCst), before + 1);
    match scan_commands(&mut rx).as_slice() {
        [WorkerCommand::InviteScanBegin { join_path: got }] => {
            assert_eq!(got, &expected_join_path);
        }
        other => panic!("expected one InviteScanBegin, got {other:?}"),
    }

    // Clicking Join with Clipboard Code reads the clipboard and joins immediately with no file
    // dialog, targeting the same non-colliding default path.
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
            WorkerCommand::InviteScanSubmit { pasted: false, .. },
        ] => assert_eq!(got, &expected_join_path),
        other => panic!("expected Begin + Submit from clipboard code click, got {other:?}"),
    }
    assert_eq!(settings_scan_phase(&rt), Some(PhoneScanPhase::Joining));

    // Clicking Join with Clipboard Invite also joins immediately with no file dialog and targets
    // the non-colliding default path.
    clip.set_content(rune::ClipboardContent::new(fake_invite_token()));
    click_button(&mut rt, "sync-diag/join-invite-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.file_dialog().is_none(),
        "Join with Clipboard Invite must not open a file dialog"
    );
    match scan_commands(&mut rx).as_slice() {
        [WorkerCommand::JoinVaultWithInvite { path, .. }] => {
            assert_eq!(path, &expected_join_path);
        }
        other => panic!("expected JoinVaultWithInvite from clipboard invite click, got {other:?}"),
    }
}

#[test]
fn next_available_vault_path_avoids_overwriting_existing_vaults_and_sidecars() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Empty directory: uses the default path itself.
    let desktop = dir.path().join("personal.db");
    assert_eq!(arxiph_app::next_available_vault_path(&desktop), desktop);

    // Existing vault at default path -> numbered sibling `personal-2.db`.
    std::fs::write(&desktop, b"vault-1").expect("write vault 1");
    let second = dir.path().join("personal-2.db");
    assert_eq!(arxiph_app::next_available_vault_path(&desktop), second);

    // Existing sidecar at `personal-2.db` (even without the `.db` file itself) -> `personal-3.db`.
    let sidecar = dir.path().join("personal-2.db.privatebase-account.json");
    std::fs::write(&sidecar, b"{}").expect("write sidecar");
    let third = dir.path().join("personal-3.db");
    assert_eq!(arxiph_app::next_available_vault_path(&desktop), third);

    // Mobile App Group naming (`Personal.sqlite3`) preserves stem and `.sqlite3` extension.
    let ios = dir.path().join("Personal.sqlite3");
    assert_eq!(arxiph_app::next_available_vault_path(&ios), ios);
    std::fs::write(&ios, b"ios-vault").expect("write ios vault");
    assert_eq!(
        arxiph_app::next_available_vault_path(&ios),
        dir.path().join("Personal-2.sqlite3")
    );
}

#[test]
fn a_settings_scan_joins_like_join_with_clipboard_invite() {
    let dir = tempfile::tempdir().expect("tempdir");
    let payload = format!("privatebase-pair://v1/{}", fake_invite_token());

    // Without a Settings scan, a verified invite takes the first-run join (no vault path here).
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

    // A Settings scan joins at the chosen path with `JoinVaultWithInvite`'s join and error.
    let inbox = WorkerInbox::new();
    let worker = spawn_worker(&inbox);
    assert!(worker.send(WorkerCommand::InviteScanBegin {
        join_path: dir.path().join("joined.db"),
    }));
    assert!(worker.send(WorkerCommand::InviteScanSubmit {
        payload: secret_bytes(payload.into_bytes()),
        pasted: false,
    }));
    let message = failed_scan_message(&inbox);
    assert!(
        message.starts_with("failed to join vault with invite:"),
        "{message}"
    );
}
