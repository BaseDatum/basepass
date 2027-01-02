// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Security-key unlock after the app sat locked in the background (zero hardware: a fake CTAP
//! key drives the real [`CtapPromptBridge`] and attempt runner; the lock screen runs headless
//! against a stub worker).
//!
//! Verifies:
//! - Repeated focus events start at most one Auto Unlock ceremony per real focus gain.
//! - A press while a background Auto Unlock ceremony is pending takes it over: the background
//!   ceremony ends silently and the pressed one succeeds on touch.
//! - A background timeout never reaches the lock screen.
//! - A timeout of a ceremony the user started shows the plain "not touched in time" message.
//! - A stale security-key handle (sleep/wake) is re-opened once instead of failing the unlock.

#![forbid(unsafe_code)]
#![cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use arxiph_app::desktop::ctap_prompt::{
    AttemptInteraction, CtapPromptBridge, PASSKEY_TOUCH_TIMEOUT_MESSAGE, PasskeyCeremonyError,
    PasskeyUnlockFailure, PasskeyUnlockOutcome, format_passkey_authenticator_error,
    is_passkey_prf_supported_on_platform, run_passkey_unlock_attempt,
};
use arxiph_app::desktop_state::{CtapPromptKind, CtapPromptState, DesktopEvent};
use arxiph_app::onboarding_state::OnboardingStage;
use arxiph_app::state::{LockScreenMode, UnlockMethod};
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_platform::unlock::KeystoreBackendStatus;
use privatebase::sync_engine::hosted_auth::PasskeyError;
use rune::{Env, Runtime};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// Lock screen (headless runtime + stub worker)
// ---------------------------------------------------------------------------------------------

fn locked_runtime() -> (
    Runtime<AppState>,
    WorkerInbox,
    UnboundedReceiver<WorkerCommand>,
) {
    let mut state = AppState::new_locked("Personal Vault");
    state.desktop.security.auto_lock_enabled = false;
    let inbox = WorkerInbox::new();
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    state.attach_worker(VaultWorkerHandle::with_command_channel(tx, inbox.clone()));
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    (rt, inbox, rx)
}

/// Passkey-only vault (no Touch ID) opened locked.
fn push_passkey_only_vault(inbox: &WorkerInbox) {
    inbox.push(WorkerEvent::VaultOpened {
        vault_name: "Personal Vault".to_owned(),
        is_locked: true,
        is_first_run: false,
        onboarding_stage: OnboardingStage::Complete,
        parked_updates_count: 0,
        biometric_available: false,
        biometric_label: "Touch ID".to_owned(),
        keystore_status: KeystoreBackendStatus::NativeHardware,
    });
    inbox.push(WorkerEvent::BiometricEnrollmentChanged {
        enrolled: false,
        message: String::new(),
    });
    inbox.push(WorkerEvent::PasskeyEnrollmentChanged { enrolled: true });
}

/// One frame: the runtime polls the app (draining worker events) on its own clock.
fn step(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
}

/// Let `secs` of runtime time pass.
fn wait(rt: &mut Runtime<AppState>, secs: f64) {
    rt.frame(secs);
    step(rt);
}

fn focus(rt: &mut Runtime<AppState>, focused: bool) {
    rt.window_focus(focused);
    rt.frame(1.0 / 60.0);
}

/// Ids of every security-key ceremony the lock screen asked the worker for.
fn passkey_attempts(rx: &mut UnboundedReceiver<WorkerCommand>) -> Vec<u64> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        if let WorkerCommand::UnlockPasskeyPrf { attempt, .. } = cmd {
            out.push(attempt);
        }
    }
    out
}

fn error_text(rt: &Runtime<AppState>) -> Option<String> {
    rt.state.locked().and_then(|l| l.error_message.clone())
}

fn view_mode(rt: &Runtime<AppState>) -> Option<LockScreenMode> {
    rt.state.locked().map(|l| l.view_mode())
}

fn show_pin_prompt(rt: &mut Runtime<AppState>, inbox: &WorkerInbox, byte: u8) {
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
        CtapPromptState::new_pin(Uuid::from_bytes([byte; 16]), "arxiph.com", Some(8)),
    ))));
    step(rt);
}

/// What the worker sends when a ceremony ends on a timeout (the CTAP prompt closes first).
fn time_out(rt: &mut Runtime<AppState>, inbox: &WorkerInbox, attempt: u64) {
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(None)));
    inbox.push(WorkerEvent::PasskeyUnlockFailed {
        attempt,
        failure: PasskeyUnlockFailure::Cancelled,
    });
    step(rt);
}

#[test]
fn repeated_focus_events_start_one_ceremony_and_a_background_timeout_stays_quiet() {
    if !is_passkey_prf_supported_on_platform() {
        return;
    }
    let (mut rt, inbox, mut rx) = locked_runtime();
    focus(&mut rt, true);
    push_passkey_only_vault(&inbox);
    step(&mut rt);
    let started = passkey_attempts(&mut rx);
    assert_eq!(
        started.len(),
        1,
        "focused launch starts exactly one ceremony"
    );
    let auto = started[0];
    show_pin_prompt(&mut rt, &inbox, 0x11);

    // Focus churn while the ceremony waits (tray, Cmd-Tab, OS panels): nothing new starts.
    for _ in 0..6 {
        focus(&mut rt, false);
        focus(&mut rt, true);
        focus(&mut rt, true);
        wait(&mut rt, 10.0);
    }
    assert!(
        passkey_attempts(&mut rx).is_empty(),
        "focus events while a ceremony is pending must not start another"
    );

    // Nobody touched the key: the background ceremony times out after 120 s.
    wait(&mut rt, 60.0);
    time_out(&mut rt, &inbox, auto);
    assert_eq!(
        error_text(&rt),
        None,
        "background timeout must not show an error"
    );
    assert!(rt.find("lock/error").is_none());
    assert_eq!(view_mode(&rt), Some(LockScreenMode::Password));
    assert!(rt.state.passkey_attempt.is_none());

    // The closing prompt bounces window focus right after the timeout: not a real return.
    focus(&mut rt, false);
    focus(&mut rt, true);
    step(&mut rt);
    // Focus reported again without any blur in between.
    focus(&mut rt, true);
    step(&mut rt);
    assert!(
        passkey_attempts(&mut rx).is_empty(),
        "no new ceremony until the next real focus gain"
    );

    // The user really leaves and comes back: exactly one more ceremony.
    wait(&mut rt, 10.0);
    focus(&mut rt, false);
    wait(&mut rt, 600.0);
    focus(&mut rt, true);
    focus(&mut rt, true);
    step(&mut rt);
    step(&mut rt);
    let again = passkey_attempts(&mut rx);
    assert_eq!(again.len(), 1, "one ceremony per real focus gain");
    assert!(again[0] > auto);
}

#[test]
fn manual_press_takes_over_a_pending_background_ceremony() {
    if !is_passkey_prf_supported_on_platform() {
        return;
    }
    let (mut rt, inbox, mut rx) = locked_runtime();
    focus(&mut rt, true);
    push_passkey_only_vault(&inbox);
    step(&mut rt);
    let auto = passkey_attempts(&mut rx)[0];
    show_pin_prompt(&mut rt, &inbox, 0x22);

    // The user closes the background prompt and presses the security-key button while
    // the worker is still winding the background ceremony down.
    rt.click("ctap/close-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(view_mode(&rt), Some(LockScreenMode::Password));
    assert_eq!(
        error_text(&rt),
        None,
        "closing a background prompt is not an error"
    );
    rt.click("lock/passkey-btn");
    rt.frame(1.0 / 60.0);
    let pressed = passkey_attempts(&mut rx);
    assert_eq!(pressed.len(), 1, "the press starts its own ceremony");
    let manual = pressed[0];
    assert!(manual > auto, "the press supersedes the background attempt");
    assert_eq!(
        view_mode(&rt),
        Some(LockScreenMode::Unlocking(UnlockMethod::SecurityKey))
    );

    // The superseded background ceremony's cancel arrives late: it must not touch the press.
    time_out(&mut rt, &inbox, auto);
    assert_eq!(error_text(&rt), None, "stale cancel must never surface");
    assert_eq!(
        view_mode(&rt),
        Some(LockScreenMode::Unlocking(UnlockMethod::SecurityKey)),
        "the pressed ceremony keeps running"
    );
    assert_eq!(rt.state.passkey_attempt.map(|a| a.id), Some(manual));

    // The pressed ceremony re-prompts for the key.
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
        CtapPromptState::new_touch(Uuid::from_bytes([0x23; 16]), "arxiph.com"),
    ))));
    step(&mut rt);
    assert!(rt.find("lock/unlock-status").is_some());
    assert_eq!(
        rt.state.desktop.ctap_prompt.as_ref().map(|p| &p.kind),
        Some(&CtapPromptKind::TouchKey {
            rp_id: "arxiph.com".to_owned()
        })
    );
}

#[test]
fn entering_the_pin_of_a_background_ceremony_makes_its_timeout_visible() {
    if !is_passkey_prf_supported_on_platform() {
        return;
    }
    let (mut rt, inbox, mut rx) = locked_runtime();
    focus(&mut rt, true);
    push_passkey_only_vault(&inbox);
    step(&mut rt);
    let auto = passkey_attempts(&mut rx)[0];
    show_pin_prompt(&mut rt, &inbox, 0x33);
    rt.update(|s, tx| {
        if let Some(p) = s.desktop.ctap_prompt.as_mut() {
            p.pin_edit.replace_text("1234".to_owned());
        }
        arxiph_app::desktop::ctap_prompt::submit_pin(s, tx);
    });
    rt.frame(1.0 / 60.0);
    time_out(&mut rt, &inbox, auto);
    assert_eq!(
        error_text(&rt).as_deref(),
        Some(PASSKEY_TOUCH_TIMEOUT_MESSAGE)
    );
}

#[test]
fn user_started_timeout_shows_the_plain_message() {
    if !is_passkey_prf_supported_on_platform() {
        return;
    }
    let (mut rt, inbox, mut rx) = locked_runtime();
    focus(&mut rt, true);
    // Passkey not enrolled for Auto Unlock: only the button starts a ceremony.
    inbox.push(WorkerEvent::PasskeyEnrollmentChanged { enrolled: false });
    step(&mut rt);
    assert!(passkey_attempts(&mut rx).is_empty());

    rt.click("lock/passkey-btn");
    rt.frame(1.0 / 60.0);
    let attempts = passkey_attempts(&mut rx);
    assert_eq!(attempts.len(), 1);

    time_out(&mut rt, &inbox, attempts[0]);
    let message = error_text(&rt).expect("user-started timeout is reported");
    assert_eq!(message, PASSKEY_TOUCH_TIMEOUT_MESSAGE);
    assert!(
        !message.to_ascii_lowercase().contains("reset"),
        "must not suggest the passkey was reset: {message}"
    );
    assert!(rt.find("lock/error").is_some());
    assert_eq!(view_mode(&rt), Some(LockScreenMode::Password));
    assert_eq!(
        format_passkey_authenticator_error(&PasskeyError::Cancelled),
        PASSKEY_TOUCH_TIMEOUT_MESSAGE
    );

    // The button works again straight away.
    rt.click("lock/passkey-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(passkey_attempts(&mut rx).len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Worker side: fake CTAP key driving the real prompt bridge and attempt runner
// ---------------------------------------------------------------------------------------------

const PIN: &str = "2468";
const WAIT: Duration = Duration::from_secs(10);

/// Fake FIDO2 key with a client PIN: each ceremony opens the key, asks for the PIN, shows "touch
/// your key", then waits for a touch (timing out like `CTAP2_ERR_KEEPALIVE_CANCEL`).
struct FakeCtapKey {
    touches: Mutex<mpsc::Receiver<()>>,
    touch_timeout: Duration,
    opens: AtomicUsize,
}

impl FakeCtapKey {
    fn new(touch_timeout: Duration) -> (Arc<Self>, mpsc::Sender<()>) {
        let (tx, rx) = mpsc::channel();
        (
            Arc::new(Self {
                touches: Mutex::new(rx),
                touch_timeout,
                opens: AtomicUsize::new(0),
            }),
            tx,
        )
    }

    fn ceremony(&self, interaction: &AttemptInteraction) -> Result<(), PasskeyCeremonyError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let pin = interaction
            .request_pin("arxiph.com", Some(8))
            .ok_or(PasskeyCeremonyError::Authenticator(PasskeyError::Cancelled))?;
        if pin.as_str() != PIN {
            return Err(PasskeyCeremonyError::Authenticator(PasskeyError::Failed(
                "incorrect security key PIN".to_owned(),
            )));
        }
        interaction.prompt_touch("arxiph.com");
        self.touches
            .lock()
            .expect("touch lock")
            .recv_timeout(self.touch_timeout)
            .map_err(|_| PasskeyCeremonyError::Authenticator(PasskeyError::Cancelled))
    }
}

fn spawn_attempt(
    bridge: &Arc<CtapPromptBridge>,
    key: &Arc<FakeCtapKey>,
    attempt: u64,
) -> std::thread::JoinHandle<PasskeyUnlockOutcome> {
    let bridge = Arc::clone(bridge);
    let key = Arc::clone(key);
    std::thread::spawn(move || {
        run_passkey_unlock_attempt(&bridge, attempt, || true, |i| key.ceremony(&i))
    })
}

/// Wait for the next CTAP prompt the bridge shows, skipping prompt dismissals.
fn next_prompt(inbox: &WorkerInbox) -> CtapPromptState {
    let deadline = Instant::now() + WAIT;
    let mut events = Vec::new();
    while Instant::now() < deadline {
        events.clear();
        if inbox.drain_into(&mut events) {
            for ev in events.drain(..) {
                if let WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(prompt))) = ev {
                    return prompt;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("no CTAP prompt within {WAIT:?}");
}

fn join_within(handle: std::thread::JoinHandle<PasskeyUnlockOutcome>) -> PasskeyUnlockOutcome {
    let deadline = Instant::now() + WAIT;
    while !handle.is_finished() {
        assert!(Instant::now() < deadline, "ceremony did not end in time");
        std::thread::sleep(Duration::from_millis(5));
    }
    handle.join().expect("ceremony thread")
}

#[test]
fn pressed_attempt_supersedes_background_ceremony_and_succeeds_on_touch() {
    let inbox = WorkerInbox::new();
    // Long prompt timeout: the background ceremony must end because it was superseded, not
    // because its own prompt timed out.
    let bridge = Arc::new(CtapPromptBridge::with_timeout(
        inbox.clone(),
        Duration::from_secs(120),
    ));
    let (key, touch) = FakeCtapKey::new(WAIT);

    bridge.begin_attempt(1);
    let background = spawn_attempt(&bridge, &key, 1);
    let bg_prompt = next_prompt(&inbox);
    assert!(matches!(bg_prompt.kind, CtapPromptKind::EnterPin { .. }));

    // The press: the worker begins attempt 2 before running it.
    let started = Instant::now();
    bridge.begin_attempt(2);
    assert_eq!(
        join_within(background),
        PasskeyUnlockOutcome::Superseded,
        "the background ceremony ends silently"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        !bridge.submit_pin(bg_prompt.prompt_id, None),
        "the background prompt is gone"
    );

    let pressed = spawn_attempt(&bridge, &key, 2);
    let pin_prompt = next_prompt(&inbox);
    assert!(matches!(pin_prompt.kind, CtapPromptKind::EnterPin { .. }));
    assert!(bridge.submit_pin(
        pin_prompt.prompt_id,
        Some(arxiph_crypto::secret::secret_string(PIN.to_owned()))
    ));
    let touch_prompt = next_prompt(&inbox);
    assert!(
        matches!(touch_prompt.kind, CtapPromptKind::TouchKey { .. }),
        "the pressed ceremony re-prompts for a touch"
    );
    touch.send(()).expect("touch");
    assert_eq!(join_within(pressed), PasskeyUnlockOutcome::Unlocked);
}

#[test]
fn superseded_attempt_never_prompts_or_runs() {
    let inbox = WorkerInbox::new();
    let bridge = Arc::new(CtapPromptBridge::with_timeout(inbox.clone(), WAIT));
    let (key, _touch) = FakeCtapKey::new(WAIT);
    bridge.begin_attempt(5);
    let outcome = run_passkey_unlock_attempt(&bridge, 4, || true, |i| key.ceremony(&i));
    assert_eq!(outcome, PasskeyUnlockOutcome::Superseded);
    assert_eq!(key.opens.load(Ordering::SeqCst), 0);

    // Another attempt already unlocked the vault: the queued one does nothing.
    let outcome = run_passkey_unlock_attempt(&bridge, 5, || false, |i| key.ceremony(&i));
    assert_eq!(outcome, PasskeyUnlockOutcome::Superseded);
    assert_eq!(key.opens.load(Ordering::SeqCst), 0);
}

#[test]
fn untouched_key_times_out_as_cancelled() {
    let inbox = WorkerInbox::new();
    let bridge = Arc::new(CtapPromptBridge::with_timeout(inbox.clone(), WAIT));
    let (key, _touch) = FakeCtapKey::new(Duration::from_millis(50));
    bridge.begin_attempt(1);
    let handle = spawn_attempt(&bridge, &key, 1);
    let pin_prompt = next_prompt(&inbox);
    assert!(bridge.submit_pin(
        pin_prompt.prompt_id,
        Some(arxiph_crypto::secret::secret_string(PIN.to_owned()))
    ));
    assert_eq!(
        join_within(handle),
        PasskeyUnlockOutcome::Failed(PasskeyUnlockFailure::Cancelled)
    );
    assert_eq!(
        key.opens.load(Ordering::SeqCst),
        1,
        "a timeout is not a stale device"
    );
}

#[test]
fn stale_security_key_handle_is_reopened_once() {
    let inbox = WorkerInbox::new();
    let bridge = Arc::new(CtapPromptBridge::with_timeout(inbox, WAIT));
    bridge.begin_attempt(1);

    // First open after sleep/wake fails on the stale handle; the re-open succeeds.
    let calls = AtomicUsize::new(0);
    let outcome = run_passkey_unlock_attempt(
        &bridge,
        1,
        || true,
        |_| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(PasskeyCeremonyError::Authenticator(PasskeyError::Failed(
                    "failed to open security key".to_owned(),
                )))
            } else {
                Ok(())
            }
        },
    );
    assert_eq!(outcome, PasskeyUnlockOutcome::Unlocked);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // A key that stays stale is re-opened only once.
    let calls = AtomicUsize::new(0);
    let outcome = run_passkey_unlock_attempt(
        &bridge,
        1,
        || true,
        |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(PasskeyCeremonyError::Authenticator(
                PasskeyError::Unsupported("no security key connected".to_owned()),
            ))
        },
    );
    assert!(matches!(
        outcome,
        PasskeyUnlockOutcome::Failed(PasskeyUnlockFailure::Failed(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // A wrong PIN is not a stale device: no second ceremony.
    let calls = AtomicUsize::new(0);
    let outcome = run_passkey_unlock_attempt(
        &bridge,
        1,
        || true,
        |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(PasskeyCeremonyError::Authenticator(PasskeyError::Failed(
                "incorrect security key PIN".to_owned(),
            )))
        },
    );
    assert_eq!(
        outcome,
        PasskeyUnlockOutcome::Failed(PasskeyUnlockFailure::Failed(
            "Incorrect security key PIN. Check your PIN and try again.".to_owned()
        ))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
