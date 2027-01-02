// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop Auto Unlock and security-key PIN focus integration tests (zero hardware, zero OS
//! keychain, in-memory keystore only).
//!
//! Verifies:
//! - Launch and focus-gain auto-unlock trigger order (biometrics first, then passkey PRF, else
//!   master password left focused).
//! - Non-looping behavior across cancel, failure, and OS biometric-sheet focus bounces.
//! - Immediate keyboard focus on `"ctap/pin-input"` whenever passkey unlock starts while the
//!   window is focused (both Auto Unlock and deliberate button press), so typing + Enter submits
//!   without a click.
//! - Deferred PIN focus when the window is unfocused (no focus stealing; focuses PIN on next
//!   window focus gain).
//! - Reading Passkey PRF enrollment strictly from stored vault key-gate metadata while locked.

#![forbid(unsafe_code)]
#![cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arxiph_app::desktop::ctap_prompt::{
    CTAP_PIN_INPUT_KEY, PASSKEY_TOUCH_TIMEOUT_MESSAGE, PasskeyUnlockFailure,
};
use arxiph_app::desktop_state::{CtapPromptState, DesktopCommand, DesktopEvent};
use arxiph_app::onboarding_state::OnboardingStage;
use arxiph_app::state::{UnlockMethod, VaultSession, demo_vault_state};
use arxiph_app::worker::{
    VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox, passkey_gate_enrolled,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_platform::unlock::{KdfTargetProfile, KeystoreBackendStatus, UnlockController};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use privatebase::sync_engine::hosted_auth::{
    PasskeyAuthenticator, PasskeyCapabilities, PasskeyError, PrfSupport,
};
use privatebase::{
    InMemoryKeystore, Keystore, Options, PasskeyPrfKeyGate, PrivateBase, QuickstartKeystore,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use serde_json::json;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use uuid::Uuid;

fn stub_worker(state: &mut AppState) -> (WorkerInbox, UnboundedReceiver<WorkerCommand>) {
    let inbox = WorkerInbox::new();
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    state.attach_worker(VaultWorkerHandle::with_command_channel(tx, inbox.clone()));
    (inbox, rx)
}

fn drain(rx: &mut UnboundedReceiver<WorkerCommand>) -> Vec<WorkerCommand> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        out.push(cmd);
    }
    out
}

fn count(cmds: &[WorkerCommand], pred: impl Fn(&WorkerCommand) -> bool) -> usize {
    cmds.iter().filter(|c| pred(c)).count()
}

fn is_bio_unlock(c: &WorkerCommand) -> bool {
    matches!(c, WorkerCommand::UnlockBiometric)
}

fn is_passkey_unlock(c: &WorkerCommand) -> bool {
    matches!(c, WorkerCommand::UnlockPasskeyPrf { .. })
}

fn vault_opened_locked() -> WorkerEvent {
    WorkerEvent::VaultOpened {
        vault_name: "Personal Vault".to_owned(),
        is_locked: true,
        is_first_run: false,
        onboarding_stage: OnboardingStage::Complete,
        parked_updates_count: 0,
        biometric_available: true,
        biometric_label: "Touch ID".to_owned(),
        keystore_status: KeystoreBackendStatus::NativeHardware,
    }
}

fn push_enrollment(inbox: &WorkerInbox, biometric: bool, passkey: bool) {
    inbox.push(vault_opened_locked());
    inbox.push(WorkerEvent::BiometricEnrollmentChanged {
        enrolled: biometric,
        message: String::new(),
    });
    inbox.push(WorkerEvent::PasskeyEnrollmentChanged { enrolled: passkey });
}

fn locked_runtime() -> (
    Runtime<AppState>,
    WorkerInbox,
    UnboundedReceiver<WorkerCommand>,
) {
    let mut state = AppState::new_locked("Personal Vault");
    state.desktop.security.auto_lock_enabled = false;
    let (inbox, rx) = stub_worker(&mut state);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    (rt, inbox, rx)
}

fn poll_at(rt: &mut Runtime<AppState>, t: f64) {
    let now = 1.0e9 + t;
    rt.update(|s, tx| {
        let _ = s.poll(now, tx);
    });
    rt.frame(1.0 / 60.0);
}

fn type_str(rt: &mut Runtime<AppState>, text: &str) {
    for ch in text.chars() {
        rt.key(KeyEvent {
            key: Key::Text(ch.to_string()),
            mods: Mods::NONE,
        });
        rt.frame(1.0 / 60.0);
    }
}

fn press_enter(rt: &mut Runtime<AppState>) {
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    rt.frame(1.0 / 60.0);
}

fn focused_path(rt: &Runtime<AppState>) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.focused)
        .map(|el| el.path)
}

fn pin_input_focused(rt: &Runtime<AppState>) -> bool {
    let model_focused = rt
        .state
        .desktop
        .ctap_prompt
        .as_ref()
        .is_some_and(|p| p.pin_edit.focused);
    let encoded_key = CTAP_PIN_INPUT_KEY.replace('/', "%2F");
    let path_focused = focused_path(rt).as_deref().is_some_and(|p| {
        p.contains(CTAP_PIN_INPUT_KEY) || p.contains(&format!("{encoded_key}/value/input"))
    });
    model_focused && path_focused
}

fn password_input_focused(rt: &Runtime<AppState>) -> bool {
    let model_focused = rt.state.locked().is_some_and(|l| l.password_edit.focused);
    let path_focused = focused_path(rt)
        .as_deref()
        .is_some_and(|p| p.contains("lock/password") || p.contains("lock%2Fpassword/value/input"));
    model_focused && path_focused
}

fn submitted_pin(cmds: &[WorkerCommand]) -> Option<String> {
    cmds.iter().find_map(|cmd| match cmd {
        WorkerCommand::Desktop(DesktopCommand::SubmitCtapPin {
            pin: Some(secret), ..
        }) => Some(secret.expose_secret().to_owned()),
        _ => None,
    })
}

#[test]
fn launch_prefers_biometrics_over_passkey_and_survives_os_sheet_focus_bounce() {
    let (mut rt, inbox, mut rx) = locked_runtime();
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);

    // Both enrolled -> biometrics wins over passkey.
    push_enrollment(&inbox, true, true);
    poll_at(&mut rt, 1.0);
    let cmds = drain(&mut rx);
    assert_eq!(count(&cmds, is_bio_unlock), 1, "biometrics starts first");
    assert_eq!(
        count(&cmds, is_passkey_unlock),
        0,
        "passkey must not also start"
    );
    assert_eq!(
        rt.state.locked().and_then(|l| l.unlock_method),
        Some(UnlockMethod::Biometric)
    );

    // Simulate OS biometric sheet temporarily blurring the app while unlocking, then user cancels
    // and focus returns to Arxiph right after UnlockRejected (Case B race).
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    inbox.push(WorkerEvent::UnlockRejected {
        message: "Touch ID cancelled.".to_owned(),
        rate_limited: false,
    });
    poll_at(&mut rt, 2.0);
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 2.1);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        0,
        "cancelling OS biometric sheet must not trigger a re-prompt loop"
    );

    // Manual button still works after cancel.
    rt.click("lock/biometric-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        1,
        "manual biometric button still works"
    );

    // Simulate reverse OS biometric sheet race (focus returns BEFORE UnlockRejected arrives).
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    inbox.push(WorkerEvent::UnlockRejected {
        message: "Touch ID failed.".to_owned(),
        rate_limited: false,
    });
    poll_at(&mut rt, 3.0);
    poll_at(&mut rt, 3.1);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        0,
        "reverse OS sheet focus bounce must not trigger a re-prompt loop"
    );

    // Genuine user blur while locked & idle, followed by focus gain -> auto-tries once again.
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    assert_eq!(count(&drain(&mut rx), is_bio_unlock), 0);
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 4.0);
    let cmds = drain(&mut rx);
    assert_eq!(
        count(&cmds, is_bio_unlock),
        1,
        "focus gain after idle blur retries biometrics once"
    );
    assert_eq!(count(&cmds, is_passkey_unlock), 0);
}

#[test]
fn passkey_only_auto_unlock_focuses_pin_and_enter_submits_without_click() {
    if !arxiph_app::desktop::ctap_prompt::is_passkey_prf_supported_on_platform() {
        // On builds without Passkey PRF support (e.g. Windows or Linux without `--features fido2`),
        // `decide_desktop_auto_unlock` unit tests cover the passkey branch directly.
        return;
    }

    let (mut rt, inbox, mut rx) = locked_runtime();
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);

    // No biometrics, passkey enrolled -> Auto Unlock starts passkey unlock.
    push_enrollment(&inbox, false, true);
    poll_at(&mut rt, 1.0);
    let cmds = drain(&mut rx);
    assert_eq!(count(&cmds, is_bio_unlock), 0);
    assert_eq!(
        count(&cmds, is_passkey_unlock),
        1,
        "passkey-only vault starts passkey unlock on launch"
    );

    // Worker's CTAP HID thread asks for the FIDO2 client PIN.
    let prompt_id = Uuid::from_bytes([0x42; 16]);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
        CtapPromptState::new_pin(prompt_id, "arxiph.com", Some(8)),
    ))));
    poll_at(&mut rt, 1.1);

    assert!(
        pin_input_focused(&rt),
        "PIN field must hold focus as soon as it appears (focused path: {:?})",
        focused_path(&rt)
    );

    // Type PIN and press Enter with zero clicks.
    type_str(&mut rt, "482913");
    press_enter(&mut rt);
    let cmds = drain(&mut rx);
    assert_eq!(
        submitted_pin(&cmds).as_deref(),
        Some("482913"),
        "typing + Enter must submit the security-key PIN immediately"
    );

    // Simulate failed/cancelled passkey unlock -> no re-fire loop while focused. The runtime's
    // own frame clock applies the result, as in the app.
    let attempt = rt.state.passkey_attempt.expect("attempt pending").id;
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(None)));
    inbox.push(WorkerEvent::PasskeyUnlockFailed {
        attempt,
        failure: PasskeyUnlockFailure::Cancelled,
    });
    rt.frame(1.0 / 60.0);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        count(&drain(&mut rx), is_passkey_unlock),
        0,
        "must not re-fire after cancel"
    );
    assert_eq!(
        rt.state.locked().and_then(|l| l.error_message.as_deref()),
        Some(PASSKEY_TOUCH_TIMEOUT_MESSAGE),
        "after entering the PIN the ceremony is the user's, so its timeout is reported plainly"
    );

    // Lose focus while idle, then regain focus -> fires passkey unlock once more.
    rt.frame(10.0);
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    assert_eq!(
        count(&drain(&mut rx), is_passkey_unlock),
        1,
        "focus gain after idle blur retries passkey unlock once"
    );
}

#[test]
fn deliberate_passkey_button_focuses_pin_even_after_touch_prompt() {
    if !arxiph_app::desktop::ctap_prompt::is_passkey_prf_supported_on_platform() {
        return;
    }

    let (mut rt, inbox, mut rx) = locked_runtime();
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);

    // Neither enrolled -> manual Security key button still works.
    push_enrollment(&inbox, false, false);
    poll_at(&mut rt, 1.0);
    assert!(drain(&mut rx).is_empty());

    rt.click("lock/passkey-btn");
    rt.frame(1.0 / 60.0);
    assert_eq!(count(&drain(&mut rx), is_passkey_unlock), 1);

    // Dialog opens first on TouchKey, then transitions to EnterPin inside the already-open modal.
    let prompt_id = Uuid::from_bytes([0x55; 16]);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
        CtapPromptState::new_touch(prompt_id, "arxiph.com"),
    ))));
    poll_at(&mut rt, 1.1);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
        CtapPromptState::new_pin(prompt_id, "arxiph.com", Some(6)),
    ))));
    poll_at(&mut rt, 1.2);

    assert!(
        pin_input_focused(&rt),
        "PIN field must take focus on TouchKey -> EnterPin transition (focused path: {:?})",
        focused_path(&rt)
    );

    type_str(&mut rt, "9001");
    press_enter(&mut rt);
    assert_eq!(submitted_pin(&drain(&mut rx)).as_deref(), Some("9001"));
}

#[test]
fn unfocused_window_does_not_steal_focus_and_focuses_pin_on_focus_gain() {
    if !arxiph_app::desktop::ctap_prompt::is_passkey_prf_supported_on_platform() {
        return;
    }

    let (mut rt, inbox, mut rx) = locked_runtime();
    assert!(!rt.window_focused(), "window starts unfocused");
    assert!(!rt.state.desktop.window_focused);

    // Passkey enrolled while the window is NOT focused: nobody is there to touch the key, so
    // Auto Unlock waits for the window.
    push_enrollment(&inbox, false, true);
    poll_at(&mut rt, 1.0);
    assert_eq!(
        count(&drain(&mut rx), is_passkey_unlock),
        0,
        "Auto Unlock must not start a security-key ceremony for an unfocused window"
    );

    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 1.05);
    assert_eq!(count(&drain(&mut rx), is_passkey_unlock), 1);

    // The user switches away before the key asks for its PIN.
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    let prompt_id = Uuid::from_bytes([0x66; 16]);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
        CtapPromptState::new_pin(prompt_id, "arxiph.com", Some(8)),
    ))));
    poll_at(&mut rt, 1.1);

    assert!(
        !rt.window_focused(),
        "must never steal OS window focus when unfocused"
    );

    // Now the user focuses the window -> PIN field receives focus immediately and no second unlock
    // starts.
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 1.2);

    assert!(
        pin_input_focused(&rt),
        "PIN field must take focus as soon as the window gains focus (focused path: {:?})",
        focused_path(&rt)
    );
    assert_eq!(
        count(&drain(&mut rx), is_passkey_unlock),
        0,
        "must not start a second passkey unlock while one is already in flight"
    );

    type_str(&mut rt, "1357");
    press_enter(&mut rt);
    assert_eq!(submitted_pin(&drain(&mut rx)).as_deref(), Some("1357"));
}

#[test]
fn neither_enrolled_keeps_password_focused_and_unlocked_never_auto_fires() {
    let (mut rt, inbox, mut rx) = locked_runtime();
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);

    push_enrollment(&inbox, false, false);
    poll_at(&mut rt, 1.0);
    assert!(
        drain(&mut rx).is_empty(),
        "neither enrolled -> no auto-unlock"
    );
    assert!(
        password_input_focused(&rt),
        "master password field should remain focused when neither biometrics nor passkey is enrolled (focused: {:?})",
        focused_path(&rt)
    );

    // Blur and refocus while locked with neither enrolled -> still nothing.
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 2.0);
    assert!(drain(&mut rx).is_empty());
    assert!(password_input_focused(&rt));

    // Unlock the vault with biometrics enrolled -> focus cycles while unlocked must NEVER fire.
    rt.update(|s, _tx| {
        s.biometric_unlock_enrolled = true;
        s.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    });
    rt.frame(1.0 / 60.0);
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 3.0);
    assert_eq!(
        count(&drain(&mut rx), |c| is_bio_unlock(c)
            || is_passkey_unlock(c)),
        0,
        "must never auto-unlock while already unlocked"
    );

    // Deliberate lock while focused -> does NOT immediately re-unlock.
    rt.update(|s, tx| s.lock(tx));
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 4.0);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        0,
        "manual lock while focused must not immediately re-unlock"
    );

    // Blur and refocus -> now auto-unlocks once.
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 5.0);
    assert_eq!(count(&drain(&mut rx), is_bio_unlock), 1);

    // Unlock, blur, then lock while unfocused (e.g. background idle lock / screen lock) ->
    // regaining focus immediately triggers auto-unlock once.
    rt.update(|s, _tx| {
        s.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    });
    rt.frame(1.0 / 60.0);
    rt.window_focus(false);
    rt.frame(1.0 / 60.0);
    rt.update(|s, tx| s.lock(tx));
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 6.0);
    assert_eq!(count(&drain(&mut rx), is_bio_unlock), 0);

    rt.window_focus(true);
    rt.frame(1.0 / 60.0);
    poll_at(&mut rt, 7.0);
    assert_eq!(
        count(&drain(&mut rx), is_bio_unlock),
        1,
        "vault locked while unfocused must auto-unlock when window regains focus"
    );
}

struct FakePrfAuth {
    cred_id: Vec<u8>,
    prf_first: [u8; 32],
    calls: AtomicUsize,
}

impl PasskeyAuthenticator for FakePrfAuth {
    fn capabilities(&self) -> PasskeyCapabilities {
        self.calls.fetch_add(1, Ordering::SeqCst);
        PasskeyCapabilities {
            available: true,
            prf: PrfSupport::Supported,
        }
    }

    fn create(&self, _request_json: &str) -> Result<String, PasskeyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(PasskeyError::Unsupported("not needed in this test".into()))
    }

    fn get(&self, _request_json: &str) -> Result<String, PasskeyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let id = URL_SAFE_NO_PAD.encode(&self.cred_id);
        Ok(json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(b"{}"),
                "authenticatorData": URL_SAFE_NO_PAD.encode([0x01u8; 37]),
                "signature": URL_SAFE_NO_PAD.encode([0x02u8; 64]),
            },
            "clientExtensionResults": {
                "prf": { "results": { "first": URL_SAFE_NO_PAD.encode(self.prf_first) } }
            },
        })
        .to_string())
    }
}

#[tokio::test]
async fn passkey_gate_enrolled_reads_stored_vault_metadata_while_locked() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let ks: Arc<dyn Keystore> = Arc::new(InMemoryKeystore::new());
    let options = Options::new()
        .keystore(QuickstartKeystore::Custom(ks))
        .key_slot("desktop-auto-unlock-test")
        .lan_discovery(false)
        .relay_presence_discovery(false)
        .network_enabled(false);
    let pb = PrivateBase::open_with(dir.path().join("vault.db"), options)
        .await
        .expect("open hermetic PrivateBase");

    let password = secret_string("desktop-auto-unlock-test-pw-2026!".to_owned());
    UnlockController::configure_master_password(&pb, &password, KdfTargetProfile::MobileLowMemory)
        .expect("configure master password");

    assert!(
        !passkey_gate_enrolled(&pb),
        "fresh vault has no passkey PRF gate"
    );

    let fake_auth = Arc::new(FakePrfAuth {
        cred_id: vec![0xaa; 32],
        prf_first: [0x55; 32],
        calls: AtomicUsize::new(0),
    });
    let gate = PasskeyPrfKeyGate::new(
        "arxiph-fido2",
        "Test Security Key",
        "arxiph.com",
        Arc::clone(&fake_auth) as Arc<dyn PasskeyAuthenticator>,
    )
    .expect("configure PRF gate")
    .with_credential_id(vec![0xaa; 32]);
    UnlockController::enroll_passkey_prf(&pb, &gate, Some(&password))
        .expect("enroll fake passkey PRF gate");

    pb.lock().expect("lock vault");
    let calls_before = fake_auth.calls.load(Ordering::SeqCst);
    assert!(
        passkey_gate_enrolled(&pb),
        "passkey_gate_enrolled must detect stored PasskeyPrf gate while locked without hardware"
    );
    assert_eq!(
        fake_auth.calls.load(Ordering::SeqCst),
        calls_before,
        "checking passkey_gate_enrolled must never probe the authenticator"
    );
    pb.close().await;
}
