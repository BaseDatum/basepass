// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Mobile (`iPhone 390x844`) onboarding, lock/unlock, keyboard avoidance, and phone-width
//! overflow regression tests.
//!
//! Uses `InMemoryKeystore` / `ARXIPH_KEYSTORE=memory` in isolated temp dirs so the host login
//! keychain and owner vaults are never touched.

#![forbid(unsafe_code)]
#![cfg(not(target_os = "ios"))]

use std::time::{Duration, Instant};

use arxiph_app::mobile_bridge::{MobileHostHooks, register_hooks};
use arxiph_app::onboarding_state::{OnboardingStage, OnboardingStep};
use arxiph_app::responsive_state::PHONE_VIEWPORT_SIZE;
use arxiph_app::state::VaultSession;
use arxiph_app::worker::WorkerCommand;
use arxiph_app::{AppState, build_mobile_app, prepare_mobile_live_state};
use arxiph_crypto::secret::ExposeSecret;
use rune::{Env, Runtime};
use tempfile::TempDir;

fn ios_phone_env() -> Env {
    Env::new(true, 1.0)
}

fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    for _ in 0..8 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }
}

fn poll_until(
    rt: &mut Runtime<AppState>,
    timeout: Duration,
    mut pred: impl FnMut(&AppState) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        rt.update(|s, tx| {
            let now = s.clock + 0.016;
            let _ = s.poll(now, tx);
        });
        settle(rt);
        if pred(&rt.state) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

fn shutdown_worker(rt: &mut Runtime<AppState>) {
    if let Some(w) = rt.state.worker.clone() {
        let _ = w.send(WorkerCommand::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(15);
        while !w.is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}

fn assert_no_horizontal_overflow(rt: &Runtime<AppState>, max_w: f32, label: &str) {
    let mut offenders = Vec::new();
    for el in rt.elements() {
        if el.exiting || el.rect[2] <= 0.0 || el.rect[3] <= 0.0 {
            continue;
        }
        // Elements inside horizontal scroll strips (e.g., kind-chips) are clipped intentionally.
        if el.path.contains("kind-chips") {
            continue;
        }
        let right = el.rect[0] + el.rect[2];
        if right > max_w + 1.5 {
            offenders.push(format!(
                "{} (x={:.1}, w={:.1}, right={:.1})",
                el.path, el.rect[0], el.rect[2], right
            ));
        }
    }
    assert!(
        offenders.is_empty(),
        "horizontal overflow past {max_w} pt in '{label}':\n{}",
        offenders.join("\n")
    );
}

#[test]
fn fresh_mobile_install_never_opens_unlocked_and_completes_onboarding_lock_unlock() {
    let tmp = TempDir::new().expect("create throwaway tempdir");
    let db_path = tmp.path().join("Personal.sqlite3");

    register_hooks(MobileHostHooks {
        vault_path: Some(db_path.clone()),
        biometric_label: Some("Face ID".to_owned()),
        ..Default::default()
    });

    // 1. Fresh install MUST start in Onboarding (NEVER unlocked).
    let mut initial = prepare_mobile_live_state(db_path.clone());
    initial.desktop.security.auto_lock_enabled = false;
    assert!(
        !initial.session.is_unlocked(),
        "fresh mobile state must NEVER open unlocked"
    );
    assert!(
        matches!(initial.session, VaultSession::Onboarding(_)),
        "fresh mobile state must enter Wave-13 Onboarding"
    );
    assert_eq!(
        initial.onboarding().map(|o| o.step),
        Some(OnboardingStep::Welcome)
    );

    let mut rt = build_mobile_app(initial).headless_runtime(PHONE_VIEWPORT_SIZE, ios_phone_env());
    rt.set_safe_area([59.0, 0.0, 34.0, 0.0]);
    settle(&mut rt);

    // Wait for worker OpenVault confirmation; state must remain on Onboarding Welcome (never unlocked).
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            !s.session.is_unlocked()
                && s.onboarding()
                    .is_some_and(|o| o.step == OnboardingStep::Welcome)
        }),
        "fresh install must stay on Welcome after worker startup"
    );
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-welcome");

    // 2. Step 1 -> Step 2 (ChoosePath) -> Step 3 (MasterPassword).
    rt.click("onboarding/welcome-continue-btn");
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::ChoosePath)
    );
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-choose");

    rt.click("onboarding/choose-create-btn");
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::MasterPassword)
    );
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-master-password");

    // Verify soft keyboard inset renders cleanly without overflow during password entry.
    rt.set_keyboard_inset(310.0);
    settle(&mut rt);
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-master-password-kb");
    rt.set_keyboard_inset(0.0);
    settle(&mut rt);

    // 3. Submit a strong master password and wait for the mandatory 24-word Recovery Kit.
    let chosen_pw = "Faience-iPhone-Test-9472!";
    rt.update(|s, _tx| {
        if let Some(ob) = s.onboarding_mut() {
            ob.password_edit.replace_text(chosen_pw.to_owned());
            ob.confirm_password_edit.replace_text(chosen_pw.to_owned());
            ob.refresh_password_strength();
        }
    });
    settle(&mut rt);
    rt.click("onboarding/create-vault-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(15), |s| {
            s.onboarding().is_some_and(|o| {
                o.step == OnboardingStep::RecoveryKit && o.recovery_artifact.is_some()
            })
        }),
        "must reach RecoveryKit step with 24 words after master password creation"
    );
    assert!(
        !rt.state.session.is_unlocked(),
        "vault must not enter unlocked workspace before Recovery Kit 3-word confirmation"
    );
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-recovery-kit");

    // 4. Confirm the 3 requested Recovery Kit words.
    let (positions, words): ([u8; 3], Vec<String>) = {
        let kit = rt
            .state
            .onboarding()
            .and_then(|o| o.recovery_artifact.as_ref())
            .expect("recovery kit artifact present");
        let parsed: Vec<String> = kit
            .words
            .expose_secret()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        assert_eq!(parsed.len(), 24, "Recovery Kit must contain 24 words");
        (kit.confirmation_positions, parsed)
    };
    rt.update(|s, tx| {
        if let Some(ob) = s.onboarding_mut() {
            for (slot, pos) in positions.into_iter().enumerate() {
                ob.confirm_word_edits[slot].replace_text(words[(pos - 1) as usize].clone());
            }
        }
        s.submit_onboarding_recovery_confirm(tx);
    });
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding().is_some_and(|o| {
                o.recovery_kit_confirmed
                    && matches!(o.step, OnboardingStep::Biometrics | OnboardingStep::Handle)
            })
        }),
        "confirming 3 Recovery Kit words must confirm kit and advance to Biometrics or Handle"
    );

    // 5. Skip optional Biometrics (when platform offers biometric/passkey unlock) -> Handle -> Import -> Done (Unlocked).
    if rt.state.onboarding().map(|o| o.step) == Some(OnboardingStep::Biometrics) {
        assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-biometrics");
        rt.update(|s, tx| s.advance_from_onboarding_biometrics(tx));
        settle(&mut rt);
    }
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Handle)
    );
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-handle");
    rt.update(|s, tx| s.advance_from_onboarding_handle(tx));
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Import)
    );
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "onboarding-import");

    rt.update(|s, tx| {
        let _ = s.finish_onboarding(tx);
    });
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| s
            .session
            .is_unlocked()),
        "finishing onboarding must unlock the workspace"
    );
    assert_eq!(rt.state.onboarding_stage, OnboardingStage::Complete);
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "workspace-phone");

    // Verify keyboard inset hides bottom tabs and inserts keyboard spacer on phone workspace.
    rt.set_keyboard_inset(310.0);
    settle(&mut rt);
    assert!(
        rt.elements()
            .iter()
            .any(|el| !el.exiting && el.key.as_deref() == Some("responsive/phone-kb-spacer")),
        "phone workspace must mount keyboard spacer when soft keyboard is visible"
    );
    rt.set_keyboard_inset(0.0);
    settle(&mut rt);

    // 6. Lock the vault -> verify Locked screen renders cleanly -> wrong password fails ->
    //    chosen password unlocks!
    rt.update(|s, tx| s.lock(tx));
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            !s.session.is_unlocked() && matches!(s.session, VaultSession::Locked(_))
        }),
        "locking must transition to Locked session"
    );
    assert_no_horizontal_overflow(&rt, PHONE_VIEWPORT_SIZE.0, "lock-phone");

    // Wrong password must fail and stay locked.
    rt.update(|s, tx| {
        if let Some(l) = s.locked_mut() {
            l.password_edit
                .replace_text("Wrong-Password-000!".to_owned());
        }
        s.submit_password_unlock(tx);
    });
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            !s.session.is_unlocked()
                && s.locked()
                    .is_some_and(|l| !l.unlocking && l.error_message.is_some())
        }),
        "wrong master password must be rejected and keep vault locked"
    );

    // Chosen master password must unlock!
    rt.update(|s, tx| {
        if let Some(l) = s.locked_mut() {
            l.password_edit.replace_text(chosen_pw.to_owned());
        }
        s.submit_password_unlock(tx);
    });
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| s
            .session
            .is_unlocked()),
        "unlocking with the chosen master password must succeed"
    );

    shutdown_worker(&mut rt);

    // 7. Re-launching on an existing onboarded vault MUST open Locked (never unlocked).
    let relaunched = prepare_mobile_live_state(db_path);
    assert!(
        !relaunched.session.is_unlocked(),
        "relaunch on existing vault must open Locked, never unlocked"
    );
    assert!(
        matches!(relaunched.session, VaultSession::Locked(_)),
        "relaunch after completed onboarding must open on Lock screen"
    );
    let mut rt2 =
        build_mobile_app(relaunched).headless_runtime(PHONE_VIEWPORT_SIZE, ios_phone_env());
    rt2.set_safe_area([59.0, 0.0, 34.0, 0.0]);
    settle(&mut rt2);
    shutdown_worker(&mut rt2);
}
