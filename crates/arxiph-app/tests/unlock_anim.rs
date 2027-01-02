// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unlock-state-machine regression tests for the non-password lock-screen stage.
//!
//! Owner bug: unlocking with a FIDO2 security key briefly showed the master password prompt.
//! From the moment a security-key / Touch ID / Recovery Kit unlock starts until the vault view
//! appears (or the unlock fails / is cancelled), the password prompt must never be rendered.

#![forbid(unsafe_code)]

use arxiph_app::state::{LockScreenMode, UnlockMethod};
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use rune::Env;

/// Locked state wired to a stub worker command channel: the unlock triggers enter the
/// in-progress stage and stay there until the test pushes a worker event back.
fn stub_worker_state() -> (AppState, WorkerInbox) {
    let inbox = WorkerInbox::new();
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<WorkerCommand>();
    let mut state = AppState::new_locked("Personal Vault");
    state.attach_worker(VaultWorkerHandle::with_command_channel(tx, inbox.clone()));
    (state, inbox)
}

fn assert_never_password(rt: &rune::Runtime<AppState>, label: &str) {
    assert!(
        rt.find("lock/password").is_none(),
        "[{label}] master password prompt leaked during a non-password unlock"
    );
    assert!(
        rt.find("lock/unlock-stage").is_some(),
        "[{label}] unlock animation stage must replace the password prompt"
    );
    assert!(
        rt.find("lock/unlock-progress-ring").is_some(),
        "[{label}] unlock progress ring must be shown"
    );
}

#[test]
fn security_key_unlock_never_shows_master_password_prompt() {
    if !arxiph_app::desktop::ctap_prompt::is_passkey_prf_supported_on_platform() {
        return;
    }
    let size = DEFAULT_WINDOW_SIZE;
    let (state, _inbox) = stub_worker_state();
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("lock/password").is_some(),
        "idle lock screen shows the master password prompt"
    );

    // 1. Press "Security key": the unlock starts, the stub worker has not answered yet.
    rt.click("lock/passkey-btn");
    rt.frame(1.0 / 60.0);
    assert!(rt.state.session.is_locked());
    assert_eq!(
        rt.state.locked().map(|l| l.view_mode()),
        Some(LockScreenMode::Unlocking(UnlockMethod::SecurityKey)),
        "security-key unlock must enter the non-password unlock mode"
    );
    assert_never_password(&rt, "first-frame");

    // 2. Drive ~0.67 s frame by frame while the key ceremony is pending: the password prompt
    // never appears, the looping phase keeps running, and the reveal waits for the key.
    for frame in 0..40 {
        rt.frame(1.0 / 60.0);
        assert!(rt.state.session.is_locked());
        assert_never_password(&rt, &format!("anim-frame-{frame}"));
    }
    let locked = rt
        .state
        .locked()
        .expect("still locked while the key ceremony is pending");
    assert_eq!(
        locked.unlock_anim_progress(),
        0.0,
        "the reveal must not play before the security key is verified"
    );
    assert!(
        locked.unlock_anim_elapsed() > 0.6,
        "the looping phase must keep running while the ceremony is pending"
    );
    // Still unlocking: poll keeps reporting change and requesting the next frame.
    rt.update(|s, tx| {
        let now = s.clock + 1.0 / 60.0;
        assert!(
            s.poll(now, tx),
            "the unlock animation must keep advancing while the unlock is in flight"
        );
    });

    // 3. Key ceremony fails / is cancelled -> password prompt returns WITH a clear error.
    let message = arxiph_app::desktop::ctap_prompt::PASSKEY_TOUCH_TIMEOUT_MESSAGE;
    rt.update(|s, tx| {
        s.inbox.push(WorkerEvent::UnlockRejected {
            message: message.to_owned(),
            rate_limited: false,
        });
        let now = s.clock;
        let _ = s.poll(now, tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("lock/password").is_some(),
        "password prompt must return after the security-key unlock fails"
    );
    assert!(
        rt.find("lock/unlock-stage").is_none(),
        "unlock stage must be torn down after failure"
    );
    assert!(
        rt.find("lock/error").is_some(),
        "failure must render a clear error message"
    );
    assert_eq!(
        rt.state.locked().and_then(|l| l.error_message.as_deref()),
        Some(message)
    );
}

#[test]
fn biometric_unlock_never_shows_master_password_prompt() {
    let size = DEFAULT_WINDOW_SIZE;
    let (state, _inbox) = stub_worker_state();
    let mut rt = build_app(state).headless_runtime(size, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    rt.click("lock/biometric-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.locked().map(|l| l.view_mode()),
        Some(LockScreenMode::Unlocking(UnlockMethod::Biometric)),
        "Touch ID / platform unlock must enter the non-password unlock mode"
    );
    assert_never_password(&rt, "biometric-first-frame");
    for frame in 0..40 {
        rt.frame(1.0 / 60.0);
        assert!(rt.state.session.is_locked());
        assert_never_password(&rt, &format!("biometric-frame-{frame}"));
    }

    let message = "Biometric unlock cancelled.";
    rt.update(|s, tx| {
        s.inbox.push(WorkerEvent::UnlockRejected {
            message: message.to_owned(),
            rate_limited: false,
        });
        let now = s.clock;
        let _ = s.poll(now, tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("lock/password").is_some());
    assert!(rt.find("lock/unlock-stage").is_none());
    assert!(rt.find("lock/error").is_some());
    assert_eq!(
        rt.state.locked().and_then(|l| l.error_message.as_deref()),
        Some(message)
    );
}

#[test]
fn use_master_password_instead_returns_to_prompt_after_security_key_start() {
    if !arxiph_app::desktop::ctap_prompt::is_passkey_prf_supported_on_platform() {
        return;
    }
    let (state, _inbox) = stub_worker_state();
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    rt.click("lock/passkey-btn");
    rt.frame(1.0 / 60.0);
    assert_never_password(&rt, "before-use-password");

    rt.click("lock/use-password-btn");
    rt.frame(1.0 / 60.0);
    assert!(
        rt.find("lock/password").is_some(),
        "picking the password path must show the master password prompt"
    );
    assert!(rt.find("lock/unlock-stage").is_none());
    assert_eq!(
        rt.state.locked().map(|l| l.view_mode()),
        Some(LockScreenMode::Password)
    );
}

#[test]
fn worker_error_during_nonpassword_unlock_returns_to_password_with_error() {
    let (state, _inbox) = stub_worker_state();
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    rt.click("lock/biometric-btn");
    rt.frame(1.0 / 60.0);
    let message = "unlocked vault but failed to load items: db locked";
    rt.update(|s, tx| {
        s.inbox.push(WorkerEvent::Error {
            message: message.to_owned(),
        });
        let now = s.clock;
        let _ = s.poll(now, tx);
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("lock/password").is_some());
    assert!(rt.find("lock/unlock-stage").is_none());
    assert_eq!(
        rt.state.locked().and_then(|l| l.error_message.as_deref()),
        Some(message)
    );
}

#[test]
fn unlock_reveal_renders_under_reduced_motion_without_errors() {
    if !arxiph_app::desktop::ctap_prompt::is_passkey_prf_supported_on_platform() {
        return;
    }
    let (state, _inbox) = stub_worker_state();
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    rt.set_system_reduced_motion(true);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(1.0 / 60.0);

    rt.click("lock/passkey-btn");
    rt.frame(1.0 / 60.0);
    assert_never_password(&rt, "reduced-motion");
    assert!(
        rt.key_warnings().is_none_or(|w| w.is_empty()),
        "unexpected key warnings under reduced motion: {:?}",
        rt.key_warnings()
    );
    for frame in 0..40 {
        rt.frame(1.0 / 60.0);
        assert_never_password(&rt, &format!("reduced-motion-frame-{frame}"));
    }
}
