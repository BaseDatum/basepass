// SPDX-FileCopyrightText: 2027 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owner bug (2027-01-02): after Touch ID / Face ID succeeded the eclipse unlock animation
//! showed a still frame until the vault opened.
//!
//! Cause: the 0.52 s reveal was clocked from the moment the prompt was *requested*, so it had
//! finished behind the OS biometric sheet, and `step_unlock_animation` then stopped requesting
//! frames while the worker was still unwrapping keys and opening the vault.
//!
//! These tests pin the fixed contract:
//! - the unlock work runs on another thread; the UI thread keeps drawing frames the whole time,
//!   including a multi-second key unwrap / vault open after the biometric check succeeds;
//! - the reveal starts when the worker reports the factor verified, never earlier;
//! - a frame is requested on every step while the unlock stage is on screen, and none once it
//!   ends (success or failure), so nothing keeps the window awake afterwards.
//!
//! No OS keychain is touched: stub command channels and the in-memory keystore only.

#![forbid(unsafe_code)]

use std::sync::mpsc as std_mpsc;
use std::thread;
use std::time::{Duration, Instant};

use arxiph_app::state::{LockScreenMode, UNLOCK_ANIMATION_SECS, UnlockMethod};
use arxiph_app::worker::{
    UnlockedVaultSnapshot, VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox,
    on_vault_worker_thread,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_platform::unlock::KeystoreSelection;
use rune::{Env, Runtime};

const DT: f64 = 1.0 / 60.0;

fn empty_snapshot() -> UnlockedVaultSnapshot {
    UnlockedVaultSnapshot {
        vault_name: "Personal Vault".to_owned(),
        items: Vec::new(),
        folders: Vec::new(),
        tags: Vec::new(),
        seats: Vec::new(),
        proposals: Vec::new(),
        agent_proposal_requests: Vec::new(),
        audit_entries: Vec::new(),
        activity_events: Vec::new(),
        watchtower_summary: None,
        quantum_exposure: Default::default(),
        security_level: Default::default(),
        sync_summary: None,
        device_names: Default::default(),
        now_unix_secs: 0,
    }
}

fn settled_runtime(state: AppState) -> Runtime<AppState> {
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(DT);
    rt
}

/// The next poll wake is armed no later than one unlock frame interval after the current clock.
fn frame_requested(rt: &Runtime<AppState>) -> bool {
    rt.wake_deadline()
        .is_some_and(|due| due <= rt.clock() + 0.016 + 1e-6)
}

fn text_of(rt: &Runtime<AppState>, key: &str) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .and_then(|el| el.text)
}

fn anim(rt: &Runtime<AppState>) -> (f32, f32) {
    let locked = rt.state.locked().expect("still on the lock screen");
    (locked.unlock_anim_elapsed(), locked.unlock_anim_progress())
}

/// Frames until the unlock stage disappears, then until nothing wakes the window any more
/// (the rejection shake arms its own short-lived wakes).
fn settle_until_idle(rt: &mut Runtime<AppState>) {
    for _ in 0..120 {
        rt.frame(DT);
        if rt.wake_deadline().is_none() {
            return;
        }
    }
    panic!(
        "window kept waking after the unlock ended (deadline {:?}, clock {})",
        rt.wake_deadline(),
        rt.clock()
    );
}

/// Simulated slow unlock on a separate worker thread: Touch ID sheet up for `sheet`, then a
/// `open` long key unwrap / vault open / first snapshot. The UI thread drives frames in real
/// time meanwhile and must never stall, and the animation must advance on every frame.
#[test]
fn animation_runs_every_frame_while_a_slow_unlock_finishes_off_the_ui_thread() {
    let sheet = Duration::from_millis(400);
    let open = Duration::from_millis(1_500);

    let inbox = WorkerInbox::new();
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<WorkerCommand>();
    let mut state = AppState::new_locked("Personal Vault");
    state.attach_worker(VaultWorkerHandle::with_command_channel(
        cmd_tx,
        inbox.clone(),
    ));
    let mut rt = settled_runtime(state);

    let ui_thread = thread::current().id();
    let (seen_tx, seen_rx) = std_mpsc::channel();
    let worker_inbox = inbox.clone();
    let worker = thread::spawn(move || {
        let cmd = cmd_rx.blocking_recv().expect("unlock command");
        assert!(matches!(cmd, WorkerCommand::UnlockBiometric), "{cmd:?}");
        seen_tx.send(thread::current().id()).expect("report thread");
        thread::sleep(sheet);
        worker_inbox.push(WorkerEvent::UnlockVerified);
        thread::sleep(open);
        worker_inbox.push(WorkerEvent::Unlocked(Box::new(empty_snapshot())));
    });

    // `settled_runtime` has already settled and rendered the lock screen; dispatch the pointer
    // press directly so the 100 ms enqueue budget measures the click handler rather than the two
    // extra headless debug frames that `Runtime::click` renders around it.
    let (bx, by) = rt
        .find("lock/biometric-btn")
        .expect("biometric unlock button");
    let pressed = Instant::now();
    rt.pointer_move(bx, by);
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    assert!(
        pressed.elapsed() < Duration::from_millis(100),
        "pressing Touch ID must only enqueue the unlock, took {:?}",
        pressed.elapsed()
    );
    let post_click = Instant::now();
    rt.frame(DT);
    assert!(
        post_click.elapsed() < Duration::from_millis(250),
        "post-click UI frame stalled for {:?}",
        post_click.elapsed()
    );
    assert_eq!(
        rt.state.locked().map(|l| l.view_mode()),
        Some(LockScreenMode::Unlocking(UnlockMethod::Biometric))
    );

    let mut verified_at: Option<f64> = None;
    let mut last = (-1.0_f32, 0.0_f32);
    let mut frames_after_verified = 0_u32;
    let mut frames_after_reveal = 0_u32;
    let deadline = Instant::now() + Duration::from_secs(20);
    while rt.state.session.is_locked() {
        assert!(Instant::now() < deadline, "unlock never completed");
        let started = Instant::now();
        rt.frame(DT);
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(250),
            "UI frame stalled for {took:?} while the unlock ran"
        );
        if !rt.state.session.is_locked() {
            break;
        }
        assert!(
            rt.find("lock/unlock-stage").is_some() && rt.find("lock/password").is_none(),
            "unlock stage must stay on screen until the vault opens"
        );
        let (elapsed, progress) = anim(&rt);
        assert!(
            elapsed > last.0,
            "animation clock must advance every frame (was {}, now {elapsed})",
            last.0
        );
        assert!(progress >= last.1, "reveal never runs backwards");
        assert!(
            frame_requested(&rt),
            "a frame must be requested while unlocking (deadline {:?}, clock {})",
            rt.wake_deadline(),
            rt.clock()
        );
        let verified = rt.state.locked().is_some_and(|l| l.unlock_verified());
        match (verified, verified_at) {
            (false, _) => assert_eq!(progress, 0.0, "reveal must wait for the biometric result"),
            (true, None) => verified_at = Some(rt.clock()),
            (true, Some(_)) => {
                frames_after_verified += 1;
                if progress >= 1.0 {
                    frames_after_reveal += 1;
                }
            }
        }
        last = (elapsed, progress);
        thread::sleep(Duration::from_secs_f64(DT));
    }

    let worker_thread = seen_rx.recv().expect("worker received the unlock");
    assert_ne!(
        worker_thread, ui_thread,
        "unlock work must run off the UI thread"
    );
    worker.join().expect("simulated worker");
    assert!(
        verified_at.is_some(),
        "UnlockVerified must start the reveal"
    );
    let reveal_frames = (UNLOCK_ANIMATION_SECS / DT) as u32;
    assert!(
        frames_after_verified > reveal_frames,
        "the reveal must visibly play after the sheet closes ({frames_after_verified} frames)"
    );
    assert!(
        frames_after_reveal > 10,
        "the animation must keep running after the reveal while the vault is still opening \
         ({frames_after_reveal} frames)"
    );
    assert!(
        rt.state.session.is_unlocked(),
        "vault view replaces the lock screen"
    );
}

/// Biometric success, then the vault fails to open: the animation stops, the error shows, and
/// no frame is requested afterwards.
#[test]
fn failure_after_verification_stops_the_animation_and_shows_the_error() {
    let inbox = WorkerInbox::new();
    let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::unbounded_channel::<WorkerCommand>();
    let mut state = AppState::new_locked("Personal Vault");
    state.attach_worker(VaultWorkerHandle::with_command_channel(
        cmd_tx,
        inbox.clone(),
    ));
    let mut rt = settled_runtime(state);

    rt.click("lock/biometric-btn");
    for _ in 0..30 {
        rt.frame(DT);
        assert!(frame_requested(&rt));
    }
    assert_eq!(anim(&rt).1, 0.0);
    inbox.push(WorkerEvent::UnlockVerified);
    for _ in 0..60 {
        rt.frame(DT);
        assert!(frame_requested(&rt), "frames continue after the reveal");
    }
    assert!(anim(&rt).1 >= 1.0, "reveal completed");
    assert_eq!(
        text_of(&rt, "lock/unlock-status").as_deref(),
        Some("Opening your vault...")
    );

    let message = "unlocked vault but failed to load items: db locked";
    inbox.push(WorkerEvent::Error {
        message: message.to_owned(),
    });
    rt.frame(DT);
    assert!(rt.find("lock/unlock-stage").is_none(), "no stuck animation");
    assert!(rt.find("lock/password").is_some());
    assert!(rt.find("lock/error").is_some());
    assert_eq!(
        rt.state.locked().and_then(|l| l.error_message.as_deref()),
        Some(message)
    );
    let locked = rt.state.locked().expect("locked");
    assert!(locked.unlock_anim_start.is_none() && locked.unlock_reveal_start.is_none());
    settle_until_idle(&mut rt);

    // A late duplicate report after the failure never restarts the animation.
    inbox.push(WorkerEvent::UnlockVerified);
    rt.frame(DT);
    assert!(rt.find("lock/unlock-stage").is_none());
    settle_until_idle(&mut rt);
}

/// A cancelled Touch ID / Face ID sheet (no verification) also ends the animation cleanly.
#[test]
fn cancelled_biometric_stops_the_animation() {
    let inbox = WorkerInbox::new();
    let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::unbounded_channel::<WorkerCommand>();
    let mut state = AppState::new_locked("Personal Vault");
    state.attach_worker(VaultWorkerHandle::with_command_channel(
        cmd_tx,
        inbox.clone(),
    ));
    let mut rt = settled_runtime(state);

    rt.click("lock/biometric-btn");
    for _ in 0..20 {
        rt.frame(DT);
    }
    let status = text_of(&rt, "lock/unlock-status");
    assert!(
        status
            .as_deref()
            .is_some_and(|s| s.starts_with("Confirm with ")),
        "before verification the stage asks for the biometric check: {status:?}"
    );
    inbox.push(WorkerEvent::UnlockRejected {
        message: "Touch ID cancelled. Try again, or use your PIN or master password.".to_owned(),
        rate_limited: false,
    });
    rt.frame(DT);
    assert!(rt.find("lock/unlock-stage").is_none());
    assert!(rt.find("lock/error").is_some());
    settle_until_idle(&mut rt);
}

/// The real vault worker: the biometric unlock handler runs on `arxiph-vault-worker` (its debug
/// assertion would panic the worker otherwise), the UI thread is not that thread, and the
/// rejection it reports (no vault open, in-memory keystore) ends the animation.
#[test]
fn real_worker_runs_biometric_unlock_off_the_ui_thread() {
    assert!(!on_vault_worker_thread(), "test thread is not the worker");
    let mut state = AppState::new_locked("Personal Vault");
    let worker =
        VaultWorkerHandle::spawn_with_keystore(state.inbox.clone(), KeystoreSelection::Memory)
            .expect("spawn memory-keystore worker");
    state.attach_worker(worker);
    let mut rt = settled_runtime(state);

    rt.click("lock/biometric-btn");
    let deadline = Instant::now() + Duration::from_secs(10);
    while rt.find("lock/unlock-stage").is_some() {
        assert!(Instant::now() < deadline, "worker never answered");
        let started = Instant::now();
        rt.frame(DT);
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "UI frame stalled"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        rt.state.locked().and_then(|l| l.error_message.as_deref()),
        Some("No vault database is open.")
    );
    settle_until_idle(&mut rt);
}
