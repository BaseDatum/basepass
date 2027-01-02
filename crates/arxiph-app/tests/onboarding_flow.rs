// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end integration tests for the guided first-run onboarding flow and mandatory
//! Recovery Kit invariant.
//!
//! Drives real [`AppState`], real headless Rune [`Runtime<AppState>`], and real background
//! [`VaultWorkerHandle`] instances backed by `KeystoreSelection::Memory` in isolated temp
//! directories (never touching OS login or iCloud Keychain).

#![forbid(unsafe_code)]
#![cfg(not(target_os = "ios"))]

use std::time::{Duration, Instant};

use arxiph_app::feature_views_state::FeatureViewsCommand;
use arxiph_app::onboarding_state::{
    JoinPasswordMode, OnboardingStage, OnboardingStep, load_onboarding_stage,
    onboarding_stage_path_for, save_onboarding_stage, scene_onboarding_biometrics,
    scene_onboarding_choose, scene_onboarding_import, scene_onboarding_import_csv,
    scene_onboarding_join, scene_onboarding_master_password, scene_onboarding_recovery_kit,
    scene_onboarding_welcome, scene_workspace_empty, vault_initial_onboarding_stage,
};
use arxiph_app::responsive_state::{PHONE_VIEWPORT_SIZE, TABLET_VIEWPORT_SIZE};
use arxiph_app::state::{SecurityPromptKind, SettingsSection};
use arxiph_app::worker::{
    VaultWorkerHandle, WorkerCommand, WorkerInbox, vault_requires_first_run_setup,
};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, PrivateBaseClientConfig, build_app};
use arxiph_crypto::secret::{ExposeSecret, secret_bytes};
use arxiph_import::{
    CSV_PREVIEW_SECRET_MASK, CsvColumnKind, ExportFormat, ImportFormat, all_importer_sources,
};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use rune::{ElementInfo, Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;

fn dark_env() -> Env {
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

fn find_el(rt: &Runtime<AppState>, key: &str) -> Option<ElementInfo> {
    let suffix = format!("/{key}");
    rt.elements().into_iter().find(|el| {
        !el.exiting
            && (el.key.as_deref() == Some(key) || el.path == key || el.path.ends_with(&suffix))
    })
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

fn spawn_test_runtime_for_path(
    db_path: std::path::PathBuf,
    prime_frame1: bool,
) -> Runtime<AppState> {
    let mut state = AppState::default();
    // Avoid flaking on hosts where OS HID idle time exceeds auto-lock timeout.
    state.desktop.security.auto_lock_enabled = false;

    if prime_frame1 {
        match vault_initial_onboarding_stage(&db_path) {
            OnboardingStage::NotStarted => {
                state.enter_onboarding_fresh();
            }
            OnboardingStage::RecoveryKitPending => {
                state.onboarding_stage = OnboardingStage::RecoveryKitPending;
                if let Some(locked) = state.locked_mut() {
                    locked.is_first_run = false;
                    locked.pending_recovery_kit_resume = true;
                }
            }
            OnboardingStage::MasterPasswordRequired => {
                state.enter_master_password_required();
            }
            OnboardingStage::Complete => {
                state.onboarding_stage = OnboardingStage::Complete;
            }
        }
    }

    let worker =
        VaultWorkerHandle::spawn_with_keystore(state.inbox.clone(), KeystoreSelection::Memory)
            .expect("spawn hermetic memory-keystore worker");
    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_path,
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Mobile,
        client_config: PrivateBaseClientConfig::default(),
    }));
    state.attach_worker(worker);

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);
    rt
}

fn shutdown_runtime_worker(rt: &mut Runtime<AppState>) {
    if let Some(w) = rt.state.worker.clone() {
        let _ = w.send(WorkerCommand::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(15);
        while !w.is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}

fn drive_to_recovery_kit_step(rt: &mut Runtime<AppState>, master_pw: &str) {
    assert!(
        poll_until(rt, Duration::from_secs(10), |s| {
            s.onboarding()
                .is_some_and(|ob| ob.step == OnboardingStep::Welcome)
        }),
        "fresh vault must start at Welcome step"
    );

    // Step 1 -> Step 2 (Choose)
    rt.click("onboarding/welcome-continue-btn");
    settle(rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::ChoosePath)
    );

    // Step 2 -> Step 3 (Master password)
    rt.click("onboarding/choose-create-btn");
    settle(rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::MasterPassword)
    );

    // Enter matching master passwords and create vault
    if let Some(ob) = rt.state.onboarding_mut() {
        ob.password_edit.replace_text(master_pw.to_owned());
        ob.confirm_password_edit.replace_text(master_pw.to_owned());
        ob.refresh_password_strength();
    }
    settle(rt);
    assert!(
        find_el(rt, "onboarding/strength-bar").is_some(),
        "Step 3 must show live password strength bar"
    );
    assert!(
        find_el(rt, "onboarding/no-reset-warning").is_some(),
        "Step 3 must show plain no-reset warning"
    );

    rt.click("onboarding/create-vault-btn");
    assert!(
        poll_until(rt, Duration::from_secs(15), |s| {
            s.onboarding().is_some_and(|ob| {
                ob.step == OnboardingStep::RecoveryKit && ob.recovery_artifact.is_some()
            })
        }),
        "Step 3 must create the vault and load the mandatory Recovery Kit on Step 4"
    );
}

#[test]
fn fresh_data_dir_always_enters_guided_flow_at_welcome_without_race() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("fresh-welcome.db");

    assert_eq!(
        vault_initial_onboarding_stage(&db_path),
        OnboardingStage::NotStarted
    );
    assert!(vault_requires_first_run_setup(&db_path));

    // Case 1: Primed Frame 1 (matching main.rs) starts immediately on Welcome before worker opens.
    let mut rt = spawn_test_runtime_for_path(db_path.clone(), true);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Welcome),
        "Frame 1 must already be on Welcome with zero race"
    );
    assert!(find_el(&rt, "onboarding/brand-mark").is_some());
    assert!(find_el(&rt, "onboarding/wordmark").is_some());
    assert!(find_el(&rt, "onboarding/welcome-continue-btn").is_some());

    // Wait for worker OpenVault to finish creating the passwordless DB file and verify it stays
    // on Welcome and never auto-unlocks.
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |_| db_path.exists()),
        "background worker must create the initial vault file"
    );
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Welcome)
    );
    assert!(!rt.state.session.is_unlocked());
    shutdown_runtime_worker(&mut rt);

    // Case 2: Unprimed launch on the passwordless DB file still transitions into Welcome via
    // WorkerEvent::VaultOpened.
    let mut rt2 = spawn_test_runtime_for_path(db_path, false);
    assert!(
        poll_until(&mut rt2, Duration::from_secs(20), |s| {
            s.onboarding()
                .is_some_and(|ob| ob.step == OnboardingStep::Welcome)
        }),
        "passwordless vault must still enter guided onboarding at Welcome (stage={:?}, is_locked={}, is_unlocked={}, locked_err={:?})",
        rt2.state.onboarding_stage,
        rt2.state.session.is_locked(),
        rt2.state.session.is_unlocked(),
        rt2.state.locked().and_then(|l| l.error_message.as_deref()),
    );
    assert!(!rt2.state.session.is_unlocked());
    shutdown_runtime_worker(&mut rt2);
}

#[test]
fn workspace_is_unreachable_before_recovery_kit_is_confirmed() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("unreachable-kit.db");
    let mut rt = spawn_test_runtime_for_path(db_path.clone(), true);

    drive_to_recovery_kit_step(&mut rt, "Guided-Master-Pass!2026");

    // Verify Step 4 UI has NO Skip, NO Close, and NO Back button once the kit exists.
    assert!(find_el(&rt, "onboarding/recovery-words-grid").is_some());
    assert!(find_el(&rt, "onboarding/save-pdf-btn").is_some());
    assert!(find_el(&rt, "onboarding/confirm-kit-btn").is_some());
    assert!(
        find_el(&rt, "onboarding/back-btn").is_none(),
        "Back must not be offered once the vault and Recovery Kit are created"
    );
    assert!(find_el(&rt, "onboarding/skip-btn").is_none());
    assert!(find_el(&rt, "workspace/split").is_none());

    // Persisted onboarding stage on disk must be RecoveryKitPending.
    assert_eq!(
        load_onboarding_stage(&db_path),
        Some(OnboardingStage::RecoveryKitPending)
    );

    // Escape key must NOT dismiss Step 4 or enter the workspace.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::RecoveryKit)
    );
    assert!(!rt.state.session.is_unlocked());

    // Workspace shortcut keys (Cmd+K, Cmd+F, Cmd+G, Cmd+,, '/') must NOT reach workspace.
    for ev in [
        KeyEvent {
            key: Key::Text("k".to_owned()),
            mods: Mods::CMD,
        },
        KeyEvent {
            key: Key::Text("f".to_owned()),
            mods: Mods::CMD,
        },
        KeyEvent {
            key: Key::Text("g".to_owned()),
            mods: Mods::CMD,
        },
        KeyEvent {
            key: Key::Text(",".to_owned()),
            mods: Mods::CMD,
        },
        KeyEvent {
            key: Key::Text("/".to_owned()),
            mods: Mods::NONE,
        },
    ] {
        rt.key(ev);
        settle(&mut rt);
        assert_eq!(
            rt.state.onboarding().map(|o| o.step),
            Some(OnboardingStep::RecoveryKit)
        );
        assert!(!rt.state.session.is_unlocked());
    }

    // Calling onboarding_go_back() or finish_onboarding() programmatically must be rejected.
    let mut finished = true;
    rt.update(|s, tx| {
        s.onboarding_go_back(tx);
        finished = s.finish_onboarding(tx);
    });
    settle(&mut rt);
    assert!(
        !finished,
        "finish_onboarding must refuse to enter workspace before Recovery Kit confirmation"
    );
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::RecoveryKit)
    );
    assert!(!rt.state.session.is_unlocked());

    shutdown_runtime_worker(&mut rt);
}

#[test]
fn quit_after_vault_creation_before_kit_confirmation_resumes_at_kit_step() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("quit-resume.db");
    let pw = "Resume-After-Quit!2026";

    // Launch 1: Create vault in Step 3, reach Step 4, then quit BEFORE confirming the Recovery Kit.
    {
        let mut rt1 = spawn_test_runtime_for_path(db_path.clone(), true);
        drive_to_recovery_kit_step(&mut rt1, pw);
        assert_eq!(
            load_onboarding_stage(&db_path),
            Some(OnboardingStage::RecoveryKitPending)
        );
        shutdown_runtime_worker(&mut rt1);
    }

    // Launch 2: Frame-1 probe must report RecoveryKitPending.
    assert_eq!(
        vault_initial_onboarding_stage(&db_path),
        OnboardingStage::RecoveryKitPending
    );
    let mut rt2 = spawn_test_runtime_for_path(db_path.clone(), true);
    assert!(
        poll_until(&mut rt2, Duration::from_secs(10), |s| {
            s.locked().is_some_and(|l| l.pending_recovery_kit_resume)
        }),
        "next launch must stay locked with pending_recovery_kit_resume set"
    );
    assert!(
        find_el(&rt2, "lock/recovery-resume-badge").is_some(),
        "lock screen should indicate Recovery Kit confirmation is pending"
    );
    assert!(!rt2.state.session.is_unlocked());

    // Enter master password on lock screen -> must unlock directly into Step 4 (Recovery Kit),
    // NOT into the workspace!
    if let Some(locked) = rt2.state.locked_mut() {
        locked.password_edit.replace_text(pw.to_owned());
    }
    rt2.click("lock/unlock-btn");
    assert!(
        poll_until(&mut rt2, Duration::from_secs(15), |s| {
            s.onboarding().is_some_and(|ob| {
                ob.step == OnboardingStep::RecoveryKit
                    && ob.resumed_for_recovery_kit
                    && ob.recovery_artifact.is_some()
            })
        }),
        "unlocking an interrupted first-run vault must resume at Step 4 with the pending kit"
    );
    assert!(!rt2.state.session.is_unlocked());
    assert!(find_el(&rt2, "onboarding/recovery-resumed-callout").is_some());

    shutdown_runtime_worker(&mut rt2);
}

#[test]
fn wrong_confirmation_words_rejected_correct_ones_advance_and_clear_phrase_buffers() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("confirm-words.db");
    let mut rt = spawn_test_runtime_for_path(db_path.clone(), true);

    drive_to_recovery_kit_step(&mut rt, "Confirm-Words-Test!2026");

    let (positions, expected_words) = {
        let artifact = rt
            .state
            .onboarding()
            .and_then(|o| o.recovery_artifact.as_ref())
            .expect("pending RecoveryKitArtifact");
        let words: Vec<String> = artifact
            .words
            .expose_secret()
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(words.len(), 24, "Recovery Kit must contain 24 BIP-39 words");
        let pos = artifact.confirmation_positions;
        let expected = [
            words[usize::from(pos[0] - 1)].clone(),
            words[usize::from(pos[1] - 1)].clone(),
            words[usize::from(pos[2] - 1)].clone(),
        ];
        (pos, expected)
    };
    let _ = positions;

    // 1. Submit WRONG confirmation words -> must be rejected and stay on Step 4.
    if let Some(ob) = rt.state.onboarding_mut() {
        ob.confirm_word_edits[0].replace_text("notaword".to_owned());
        ob.confirm_word_edits[1].replace_text("wrongword".to_owned());
        ob.confirm_word_edits[2].replace_text("invalid".to_owned());
    }
    rt.click("onboarding/confirm-kit-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding()
                .is_some_and(|ob| !ob.confirming_kit && ob.error_message.is_some())
        }),
        "wrong confirmation words must surface an error and stay on Step 4"
    );
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::RecoveryKit)
    );
    assert!(
        rt.state
            .onboarding()
            .and_then(|o| o.recovery_artifact.as_ref())
            .is_some(),
        "kit artifact must stay visible for retry after wrong confirmation words"
    );
    assert!(find_el(&rt, "onboarding/error").is_some());

    // 2. Submit CORRECT confirmation words -> must advance, persist Complete, and wipe buffers.
    if let Some(ob) = rt.state.onboarding_mut() {
        for (idx, word) in expected_words.iter().enumerate() {
            ob.confirm_word_edits[idx].replace_text(word.clone());
        }
    }
    rt.click("onboarding/confirm-kit-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding().is_some_and(|ob| {
                ob.recovery_kit_confirmed
                    && matches!(ob.step, OnboardingStep::Biometrics | OnboardingStep::Handle)
            })
        }),
        "correct confirmation words must confirm kit and advance to Biometrics or Handle"
    );

    let ob = rt.state.onboarding().expect("still in onboarding");
    assert!(
        ob.recovery_artifact.is_none(),
        "Recovery Kit phrase artifact must be wiped immediately on confirmation"
    );
    for (idx, edit) in ob.confirm_word_edits.iter().enumerate() {
        assert!(
            edit.text.is_empty(),
            "confirm_word_edits[{idx}] must be cleared after confirmation"
        );
    }
    assert_eq!(
        load_onboarding_stage(&db_path),
        Some(OnboardingStage::Complete)
    );

    shutdown_runtime_worker(&mut rt);
}

#[test]
fn skipping_biometrics_and_import_lands_in_workspace_with_guiding_empty_state() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("skip-optional.db");
    let mut rt = spawn_test_runtime_for_path(db_path, true);

    drive_to_recovery_kit_step(&mut rt, "Skip-Optional-Steps!2026");

    // Confirm the 3 real words.
    let expected_words = {
        let artifact = rt
            .state
            .onboarding()
            .and_then(|o| o.recovery_artifact.as_ref())
            .expect("artifact");
        let words: Vec<String> = artifact
            .words
            .expose_secret()
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        let pos = artifact.confirmation_positions;
        [
            words[usize::from(pos[0] - 1)].clone(),
            words[usize::from(pos[1] - 1)].clone(),
            words[usize::from(pos[2] - 1)].clone(),
        ]
    };
    if let Some(ob) = rt.state.onboarding_mut() {
        for (i, w) in expected_words.iter().enumerate() {
            ob.confirm_word_edits[i].replace_text(w.clone());
        }
    }
    rt.click("onboarding/confirm-kit-btn");
    assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
        s.onboarding().is_some_and(|ob| ob.recovery_kit_confirmed)
    }));

    // Step 5 (if platform has biometric or passkey): verify default OFF, then skip.
    if rt.state.onboarding().map(|o| o.step) == Some(OnboardingStep::Biometrics) {
        let ob = rt.state.onboarding().unwrap();
        assert!(!ob.biometric_enabled, "biometrics must default OFF");
        assert!(!ob.passkey_enabled, "passkey must default OFF");
        rt.click("onboarding/biometrics-skip-btn");
        settle(&mut rt);
    }

    // Step 6 (new vault only): optional handle step -> skip.
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Handle)
    );
    rt.click("onboarding/handle/skip-btn");
    settle(&mut rt);

    // Step 7: Bitwarden Import -> skip to enter Step 8.
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Import)
    );
    rt.click("onboarding/import-skip-btn");
    settle(&mut rt);

    // Step 7: Landed in workspace with the guiding empty state.
    assert!(rt.state.session.is_unlocked());
    assert!(find_el(&rt, "workspace/split").is_some());
    assert!(find_el(&rt, "workspace/empty-guide").is_some());
    assert!(find_el(&rt, "empty-guide/new-login-btn").is_some());
    assert!(find_el(&rt, "empty-guide/generate-password-btn").is_some());
    assert!(find_el(&rt, "empty-guide/import-btn").is_some());

    // Verify clicking "New login" opens a new Login draft directly.
    rt.click("empty-guide/new-login-btn");
    settle(&mut rt);
    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.detail_draft.editing && u.detail_draft.is_new_unsaved),
        "empty-guide New login CTA must open an unsaved new Login draft"
    );

    shutdown_runtime_worker(&mut rt);
}

#[test]
fn onboarding_bitwarden_import_shows_result_count_and_populates_workspace() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("import-bw.db");
    let mut rt = spawn_test_runtime_for_path(db_path, true);

    drive_to_recovery_kit_step(&mut rt, "Import-Bitwarden!2026");

    // Confirm Recovery Kit.
    let expected_words = {
        let artifact = rt
            .state
            .onboarding()
            .and_then(|o| o.recovery_artifact.as_ref())
            .expect("artifact");
        let words: Vec<String> = artifact
            .words
            .expose_secret()
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        let pos = artifact.confirmation_positions;
        [
            words[usize::from(pos[0] - 1)].clone(),
            words[usize::from(pos[1] - 1)].clone(),
            words[usize::from(pos[2] - 1)].clone(),
        ]
    };
    if let Some(ob) = rt.state.onboarding_mut() {
        for (i, w) in expected_words.iter().enumerate() {
            ob.confirm_word_edits[i].replace_text(w.clone());
        }
    }
    rt.click("onboarding/confirm-kit-btn");
    assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
        s.onboarding().is_some_and(|ob| ob.recovery_kit_confirmed)
    }));
    if rt.state.onboarding().map(|o| o.step) == Some(OnboardingStep::Biometrics) {
        rt.click("onboarding/biometrics-skip-btn");
        settle(&mut rt);
    }
    // Step 6 (new vault only): optional handle step -> skip.
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Handle)
    );
    rt.click("onboarding/handle/skip-btn");
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Import)
    );

    // Feed a real Bitwarden JSON export through the existing worker importer.
    let bw_json = br#"{
        "encrypted": false,
        "folders": [{ "id": "f1", "name": "Work" }],
        "items": [
            {
                "id": "i1",
                "folderId": "f1",
                "type": 1,
                "name": "GitHub",
                "login": {
                    "username": "sky@basedatum.com",
                    "password": "Strong-Imported-Password!99",
                    "uris": [{ "uri": "https://github.com" }]
                }
            },
            {
                "id": "i2",
                "type": 2,
                "name": "SSH Recovery Notes",
                "notes": "Stored safely in Arxiph"
            }
        ]
    }"#;
    if let Some(worker) = &rt.state.worker {
        assert!(worker.send(WorkerCommand::FeatureViews(
            FeatureViewsCommand::PreviewImport {
                format: ImportFormat::BitwardenJson,
                bytes: secret_bytes(bw_json.to_vec()),
                password: None,
            },
        )));
    }
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding()
                .and_then(|o| o.import_state.preview.as_ref())
                .is_some_and(|p| p.total_items == 2)
        }),
        "Bitwarden preview must detect 2 items"
    );

    rt.click("onboarding/import-commit-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding()
                .and_then(|o| o.import_state.last_import_report.as_ref())
                .is_some_and(|r| r.imported_items == 2)
        }),
        "Bitwarden commit must report 2 imported items"
    );
    assert!(
        find_el(&rt, "onboarding/import-result").is_some(),
        "Step 6 must display imported result count"
    );

    // Finish onboarding -> workspace must have the 2 imported items.
    rt.click("onboarding/finish-btn");
    assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
        s.unlocked().is_some_and(|u| u.items.len() == 2)
    }));

    shutdown_runtime_worker(&mut rt);
}

#[test]
fn import_step_offers_every_supported_source_format_and_uses_generic_copy() {
    let mut state = AppState::default();
    scene_onboarding_import(&mut state);
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);

    // Wording in Step 6 title, subtitle, and primary file-picker button must be generic (never
    // mentioning Bitwarden).
    for key in [
        "onboarding/import-title",
        "onboarding/import-subtitle",
        "onboarding/import-pick-btn",
    ] {
        let el = find_el(&rt, key).unwrap_or_else(|| panic!("missing Step 6 element {key}"));
        let text_content = el
            .text
            .as_deref()
            .or(el.label.as_deref())
            .unwrap_or_default();
        assert!(
            !text_content.to_ascii_lowercase().contains("bitwarden"),
            "Step 6 element {key} must not contain vendor-specific wording: {text_content:?}"
        );
    }

    // Must offer Auto-detect plus EVERY registered source from `all_importer_sources()`.
    assert!(
        find_el(&rt, "onboarding/import-fmt/auto").is_some(),
        "Step 6 must expose Auto-detect source option"
    );
    let sources = all_importer_sources();
    assert!(
        sources.len() >= 10,
        "registry must expose all working third-party import sources"
    );
    for source in sources {
        let btn_key = format!("onboarding/import-fmt/{}", source.id);
        assert!(
            find_el(&rt, &btn_key).is_some(),
            "Step 6 must render registered source option {:?} ({})",
            btn_key,
            source.name
        );
    }

    // Clicking a non-Bitwarden source (1Password, KeePass, Generic CSV) updates state cleanly.
    rt.click("onboarding/import-fmt/1password-1pux");
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| (
            o.import_state.auto_detect_format,
            o.import_state.selected_import_format
        )),
        Some((false, ImportFormat::OnePassword1Pux))
    );

    rt.click("onboarding/import-fmt/keepass-kdbx");
    settle(&mut rt);
    assert_eq!(
        rt.state
            .onboarding()
            .map(|o| o.import_state.selected_import_format),
        Some(ImportFormat::KeePassKdbx)
    );
    assert!(
        find_el(&rt, "onboarding/import-password").is_some(),
        "KeePass selection must surface generic export password field"
    );

    rt.click("onboarding/import-fmt/auto");
    settle(&mut rt);
    assert_eq!(
        rt.state
            .onboarding()
            .map(|o| o.import_state.auto_detect_format),
        Some(true)
    );
}

#[test]
fn onboarding_generic_csv_auto_detect_column_mapping_preview_and_commit() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("import-generic-csv.db");
    let mut rt = spawn_test_runtime_for_path(db_path, true);

    drive_to_recovery_kit_step(&mut rt, "Generic-Csv-Import!2026");

    let expected_words: Vec<String> = {
        let ob = rt.state.onboarding().expect("onboarding");
        let art = ob.recovery_artifact.as_ref().expect("kit");
        let all: Vec<&str> = art.words.expose_secret().split_whitespace().collect();
        art.confirmation_positions
            .into_iter()
            .map(|p| all[usize::from(p - 1)].to_owned())
            .collect()
    };
    if let Some(ob) = rt.state.onboarding_mut() {
        for (i, w) in expected_words.iter().enumerate() {
            ob.confirm_word_edits[i].replace_text(w.clone());
        }
    }
    rt.click("onboarding/confirm-kit-btn");
    assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
        s.onboarding().is_some_and(|ob| ob.recovery_kit_confirmed)
    }));
    if rt.state.onboarding().map(|o| o.step) == Some(OnboardingStep::Biometrics) {
        rt.click("onboarding/biometrics-skip-btn");
        settle(&mut rt);
    }
    // Step 6 (new vault only): optional handle step -> skip.
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Handle)
    );
    rt.click("onboarding/handle/skip-btn");
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Import)
    );

    // Feed a custom-header generic CSV via auto-detection (no explicit format selected).
    let custom_csv = b"Service,Portal,LoginUser,SecretValue,EnvTag\nAcme Prod,https://acme.example,alice@acme.example,Sup3r-S3cr3t!,prod\nStaging Box,https://staging.example,bob@acme.example,An0ther-S3cr3t!,staging\n";
    if let Some(worker) = &rt.state.worker {
        assert!(worker.send(WorkerCommand::FeatureViews(
            FeatureViewsCommand::PreviewAutoImport {
                explicit_format: None,
                file_name: Some("team-passwords.csv".to_owned()),
                bytes: secret_bytes(custom_csv.to_vec()),
                password: None,
                csv_mapping: None,
            },
        )));
    }
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding().is_some_and(|o| {
                o.import_state.detected_import_format == Some(ImportFormat::GenericCsv)
                    && o.import_state.csv_mapping_preview.is_some()
                    && o.import_state
                        .preview
                        .as_ref()
                        .is_some_and(|p| p.total_items == 2)
            })
        }),
        "auto-detect must classify custom CSV as GenericCsv and produce a column-mapping preview"
    );

    // Verify column-mapping preview UI renders all 5 columns.
    assert!(find_el(&rt, "onboarding/csv-mapping-preview").is_some());
    for idx in 0..5 {
        assert!(
            find_el(&rt, &format!("onboarding/csv-col/{idx}")).is_some(),
            "missing CSV column mapping row {idx}"
        );
        assert!(
            find_el(&rt, &format!("onboarding/csv-col-map/{idx}")).is_some(),
            "missing CSV column mapping toggle {idx}"
        );
    }

    // Remap column 3 (`SecretValue`) to `Password` via UI click-cycling until it maps to Password,
    // verifying the worker re-previews and masks the sample value.
    for _ in 0..CsvColumnKind::ALL.len() {
        let current = rt
            .state
            .onboarding()
            .and_then(|o| o.import_state.csv_column_mapping.get(3).copied());
        if current == Some(CsvColumnKind::Password) {
            break;
        }
        rt.click("onboarding/csv-col-map/3");
        settle(&mut rt);
    }
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding()
                .and_then(|o| o.import_state.csv_mapping_preview.as_ref())
                .is_some_and(|p| {
                    p.column_kinds.get(3) == Some(&CsvColumnKind::Password)
                        && p.sample_rows
                            .first()
                            .and_then(|r| r.get(3))
                            .map(String::as_str)
                            == Some(CSV_PREVIEW_SECRET_MASK)
                })
        }),
        "remapping column 3 to Password must re-preview with masked secret cell"
    );

    // Commit mapped generic CSV import and verify result count + workspace items.
    rt.click("onboarding/import-commit-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding()
                .and_then(|o| o.import_state.last_import_report.as_ref())
                .is_some_and(|r| r.imported_items == 2 && r.format == ImportFormat::GenericCsv)
        }),
        "generic CSV commit must report 2 imported items"
    );
    assert!(find_el(&rt, "onboarding/import-result").is_some());

    rt.click("onboarding/finish-btn");
    assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
        s.unlocked().is_some_and(|u| u.items.len() == 2)
    }));

    shutdown_runtime_worker(&mut rt);
}

#[test]
fn settings_import_export_disabled_export_button_has_zero_scrollport_paint_layers() {
    let mut state = AppState::default();
    arxiph_app::feature_views_state::scene_views_import_export(&mut state);
    // Switch to Settings -> Import/Export with KeePassKdbx4 selected and empty export password so
    // `import-export/export-btn` is DISABLED inside the scroller at `views/import_export.rs`.
    state.set_settings_section(SettingsSection::ImportExport);
    if let Some(u) = state.unlocked_mut() {
        u.feature_views.import_export.selected_export_format = ExportFormat::KeePassKdbx4;
        u.feature_views
            .import_export
            .export_password_edit
            .replace_text(String::new());
    }

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);

    let export_btn = find_el(&rt, "import-export/export-btn")
        .expect("Settings -> Import/Export must mount import-export/export-btn");
    assert!(
        (export_btn.layer_opacity - 1.0).abs() < 1e-4,
        "import-export/export-btn inside scroller must never create an offscreen opacity layer (got {})",
        export_btn.layer_opacity
    );

    for el in rt.elements() {
        if el.exiting || el.virtual_extent {
            continue;
        }
        if el.path.contains("import-export/inspector-root")
            || el.path.contains("import-export/scroll")
        {
            assert!(
                (el.layer_opacity - 1.0).abs() < 1e-4,
                "Settings -> Import/Export scroller child {:?} has layer_opacity={} (< 1.0)",
                el.path,
                el.layer_opacity
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_from_device_path_requires_master_password_without_creating_second_recovery_kit() {
    let dir_a = TempDir::new().expect("tempdir a");
    let db_a = dir_a.path().join("device-a.db");

    // Device A: real existing account with a confirmed account-level Recovery Kit.
    let opts_a = VaultOpenOptions::new("Personal Vault").with_profile(VaultProfile::Mobile);
    let pb_opts_a = privatebase::Options::default().keystore(
        arxiph_platform::unlock::resolve_quickstart_keystore_for(
            arxiph_app::worker::ARXIPH_SERVICE_NAME,
            KeystoreSelection::Memory,
        ),
    );
    let vault_a = ArxiphVault::open(&db_a, opts_a.with_privatebase_options(pb_opts_a))
        .await
        .expect("open device A vault");
    let kit_a = vault_a
        .privatebase()
        .recovery()
        .kit()
        .expect("device A initial kit");
    let pos_a = kit_a.confirmation_positions();
    let words_a_raw = kit_a.reveal_words();
    let words_a: Vec<&str> = words_a_raw.split_whitespace().collect();
    let answers_a = [
        (pos_a[0], words_a[usize::from(pos_a[0] - 1)]),
        (pos_a[1], words_a[usize::from(pos_a[1] - 1)]),
        (pos_a[2], words_a[usize::from(pos_a[2] - 1)]),
    ];
    vault_a
        .privatebase()
        .recovery()
        .confirm_kit(&kit_a, &answers_a)
        .expect("confirm device A account recovery kit");
    assert!(
        vault_a
            .privatebase()
            .recovery()
            .status()
            .expect("status a")
            .kit_saved
    );

    // Device B: fresh data dir enters onboarding -> Welcome -> Choose -> Join from another device.
    let dir_b = TempDir::new().expect("tempdir b");
    let db_b = dir_b.path().join("device-b.db");
    let mut rt_b = spawn_test_runtime_for_path(db_b.clone(), true);

    assert!(poll_until(&mut rt_b, Duration::from_secs(10), |s| {
        s.onboarding()
            .is_some_and(|o| o.step == OnboardingStep::Welcome)
    }));
    rt_b.click("onboarding/welcome-continue-btn");
    settle(&mut rt_b);
    rt_b.click("onboarding/choose-join-btn");
    settle(&mut rt_b);
    // Step 2b offers Scan Invite / Paste invite code; the device-approval QR is the secondary path.
    rt_b.click("onboarding/join-show-code-btn");

    assert!(
        poll_until(&mut rt_b, Duration::from_secs(15), |s| {
            s.onboarding()
                .is_some_and(|o| o.step == OnboardingStep::JoinDevice && o.qr_request_uri.is_some())
        }),
        "Join path must generate a real privatebase-recover://v1/ QR request URI"
    );
    let request_uri = rt_b
        .state
        .onboarding()
        .and_then(|o| o.qr_request_uri.clone())
        .expect("request URI");
    assert!(request_uri.starts_with("privatebase-recover://v1/"));

    // Device A approves Device B over real ORCV transport and confirms the 4-word SAS.
    let pending = vault_a
        .privatebase()
        .recovery()
        .approve(&request_uri)
        .await
        .expect("device A approve request");
    let sas = pending.comparison_words();
    assert_eq!(sas.len(), 4);
    assert!(sas.iter().all(|w| !w.is_empty()));
    // Both devices show the same 4-word code derived from the request (never fixed text).
    let expected_words =
        arxiph_store::invite_transfer::recovery_request_confirm_words(&request_uri)
            .expect("confirmation words");
    assert_eq!(
        rt_b.state.onboarding().and_then(|o| o.qr_sas_words.clone()),
        Some(expected_words)
    );
    let _enrolled_device_id = pending.confirm().await.expect("device A confirm approval");

    // Device B must NOT open unlocked: it lands on mandatory master-password creation.
    assert!(
        poll_until(&mut rt_b, Duration::from_secs(30), |s| {
            s.onboarding().is_some_and(|o| {
                o.step == OnboardingStep::MasterPassword && o.password_required_only
            })
        }),
        "joined device must require a master password before opening (stage={:?}, step={:?}, required_only={:?}, error={:?}, status={:?}, locked_error={:?})",
        rt_b.state.onboarding_stage,
        rt_b.state.onboarding().map(|o| o.step),
        rt_b.state.onboarding().map(|o| o.password_required_only),
        rt_b.state
            .onboarding()
            .and_then(|o| o.error_message.clone()),
        rt_b.state
            .onboarding()
            .and_then(|o| o.status_message.clone()),
        rt_b.state.locked().and_then(|l| l.error_message.clone()),
    );
    assert!(!rt_b.state.session.is_unlocked());
    assert_eq!(
        load_onboarding_stage(&db_b),
        Some(OnboardingStage::MasterPasswordRequired),
        "joined device must persist OnboardingStage::MasterPasswordRequired"
    );
    assert!(
        find_el(&rt_b, "onboarding/back-btn").is_none(),
        "mandatory master-password creation offers no way back"
    );

    // Device A never set a master password, so once B's first sync finishes without an account
    // password B offers to create one (it waits for first sync instead of offering it at once).
    assert!(
        poll_until(&mut rt_b, Duration::from_secs(60), |s| s
            .onboarding()
            .is_some_and(
                |o| o.join_password_mode == JoinPasswordMode::CreateNew
            )),
        "joined device must offer Create once first sync shows no account password: {:?}",
        rt_b.state.first_sync
    );
    let join_pw = "Joined-Device-Pass!2026";
    if let Some(ob) = rt_b.state.onboarding_mut() {
        ob.password_edit.replace_text(join_pw.to_owned());
        ob.confirm_password_edit.replace_text(join_pw.to_owned());
    }
    rt_b.click("onboarding/create-vault-btn");

    // Device B lands in the unlocked workspace (Step 7) — skipping Step 4!
    assert!(
        poll_until(&mut rt_b, Duration::from_secs(30), |s| {
            s.session.is_unlocked()
        }),
        "joined device must open after creating its master password, without a second Recovery Kit"
    );
    assert_eq!(
        load_onboarding_stage(&db_b),
        Some(OnboardingStage::Complete),
        "joined device must persist OnboardingStage::Complete"
    );
    assert!(
        find_el(&rt_b, "workspace/empty-guide").is_some(),
        "joined empty vault must show the workspace empty state"
    );

    // Verify no pending second Recovery Kit file was created on Device B, and Device B inherits
    // the account's confirmed Recovery Kit status from SharedRecoveryVault.
    let mut pending_kit_path = db_b.as_os_str().to_os_string();
    pending_kit_path.push(".privatebase-kit-pending");
    assert!(
        !std::path::PathBuf::from(pending_kit_path).exists(),
        "joined device must NOT create a second .privatebase-kit-pending file"
    );

    shutdown_runtime_worker(&mut rt_b);
    let pb_opts_b = privatebase::Options::default().keystore(
        arxiph_platform::unlock::resolve_quickstart_keystore_for(
            arxiph_app::worker::ARXIPH_SERVICE_NAME,
            KeystoreSelection::Memory,
        ),
    );
    let check_b = ArxiphVault::open(
        &db_b,
        VaultOpenOptions::new("Personal Vault")
            .with_profile(VaultProfile::Mobile)
            .with_privatebase_options(pb_opts_b),
    )
    .await
    .expect("reopen joined vault B");
    assert!(
        arxiph_store::VaultStore::is_locked(&check_b) && !check_b.requires_unlock_method_setup(),
        "reopened joined vault must be locked behind its new master password"
    );
    check_b
        .unlock_with_password(&arxiph_crypto::secret::SecretString::from(join_pw))
        .expect("unlock joined vault B with its master password");
    let status_b = check_b.privatebase().recovery().status().expect("status b");
    assert!(
        !status_b.kit_available_here,
        "joined device must not hold a second pending Recovery Kit"
    );
    assert!(
        status_b.kit_saved,
        "joined device must inherit the account's confirmed Recovery Kit status"
    );
    assert!(
        check_b.privatebase().recovery().kit().is_err(),
        "calling recovery().kit() on a joined device must fail (E7508) — kit belongs to account"
    );
}

#[test]
fn existing_onboarded_vault_never_sees_onboarding_and_opens_normal_lock_screen() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("existing.db");
    let pw = "Existing-Vault-Pass!2026";

    // Complete onboarding once on `db_path`.
    {
        let mut rt = spawn_test_runtime_for_path(db_path.clone(), true);
        drive_to_recovery_kit_step(&mut rt, pw);
        let expected_words = {
            let artifact = rt
                .state
                .onboarding()
                .and_then(|o| o.recovery_artifact.as_ref())
                .expect("artifact");
            let words: Vec<String> = artifact
                .words
                .expose_secret()
                .split_whitespace()
                .map(ToOwned::to_owned)
                .collect();
            let pos = artifact.confirmation_positions;
            [
                words[usize::from(pos[0] - 1)].clone(),
                words[usize::from(pos[1] - 1)].clone(),
                words[usize::from(pos[2] - 1)].clone(),
            ]
        };
        if let Some(ob) = rt.state.onboarding_mut() {
            for (i, w) in expected_words.iter().enumerate() {
                ob.confirm_word_edits[i].replace_text(w.clone());
            }
        }
        rt.click("onboarding/confirm-kit-btn");
        assert!(poll_until(&mut rt, Duration::from_secs(10), |s| {
            s.onboarding().is_some_and(|ob| ob.recovery_kit_confirmed)
        }));
        shutdown_runtime_worker(&mut rt);
    }

    // Reopen onboarded vault -> must open normal lock screen, NEVER onboarding.
    assert_eq!(
        vault_initial_onboarding_stage(&db_path),
        OnboardingStage::Complete
    );
    {
        let mut rt2 = spawn_test_runtime_for_path(db_path.clone(), true);
        assert!(poll_until(&mut rt2, Duration::from_secs(10), |s| {
            s.locked()
                .is_some_and(|l| !l.is_first_run && !l.pending_recovery_kit_resume)
        }));
        assert!(find_el(&rt2, "lock/root").is_some());
        assert!(find_el(&rt2, "lock/recovery-btn").is_some());
        assert!(find_el(&rt2, "onboarding/root").is_none());

        // Lock-screen Recovery Kit reset path must still open cleanly for existing vaults.
        rt2.click("lock/recovery-btn");
        settle(&mut rt2);
        assert!(
            rt2.state.locked().is_some_and(|l| l.recovery_modal.open),
            "existing vault lock-screen Recovery reset modal must remain functional"
        );
        rt2.key(KeyEvent {
            key: Key::Escape,
            mods: Mods::NONE,
        });
        settle(&mut rt2);
        assert!(rt2.state.locked().is_some_and(|l| !l.recovery_modal.open));

        // Normal unlock goes straight to workspace without onboarding.
        if let Some(locked) = rt2.state.locked_mut() {
            locked.password_edit.replace_text(pw.to_owned());
        }
        rt2.click("lock/unlock-btn");
        assert!(poll_until(&mut rt2, Duration::from_secs(15), |s| {
            s.session.is_unlocked()
        }));
        shutdown_runtime_worker(&mut rt2);
    }

    // Pre-existing vault WITHOUT `.arxiph-onboarding` sidecar must ALSO never see onboarding.
    let marker = onboarding_stage_path_for(&db_path);
    if marker.exists() {
        std::fs::remove_file(&marker).expect("remove sidecar to simulate pre-existing vault");
    }
    assert_eq!(
        vault_initial_onboarding_stage(&db_path),
        OnboardingStage::Complete
    );
    let mut rt3 = spawn_test_runtime_for_path(db_path, true);
    assert!(poll_until(&mut rt3, Duration::from_secs(10), |s| {
        s.locked()
            .is_some_and(|l| !l.is_first_run && !l.pending_recovery_kit_resume)
    }));
    assert!(find_el(&rt3, "onboarding/root").is_none());
    if let Some(locked) = rt3.state.locked_mut() {
        locked.password_edit.replace_text(pw.to_owned());
    }
    rt3.click("lock/unlock-btn");
    assert!(poll_until(&mut rt3, Duration::from_secs(15), |s| {
        s.session.is_unlocked()
    }));
    shutdown_runtime_worker(&mut rt3);
}

#[test]
fn onboarding_scenes_render_cleanly_at_desktop_tablet_and_phone_widths() {
    type SceneSetup = fn(&mut AppState);
    let scenes: [(&str, SceneSetup); 13] = [
        ("onboarding-welcome", scene_onboarding_welcome),
        ("onboarding-choose", scene_onboarding_choose),
        ("onboarding-join", scene_onboarding_join),
        (
            "onboarding-join-scanning",
            arxiph_app::invite_scan_state::scene_onboarding_join_scanning,
        ),
        (
            "onboarding-join-sas",
            arxiph_app::invite_scan_state::scene_onboarding_join_sas,
        ),
        (
            "onboarding-join-failed",
            arxiph_app::invite_scan_state::scene_onboarding_join_failed,
        ),
        (
            "onboarding-join-device-code",
            arxiph_app::invite_scan_state::scene_onboarding_join_device_code,
        ),
        (
            "onboarding-master-password",
            scene_onboarding_master_password,
        ),
        ("onboarding-recovery-kit", scene_onboarding_recovery_kit),
        ("onboarding-biometrics", scene_onboarding_biometrics),
        ("onboarding-import", scene_onboarding_import),
        ("onboarding-import-csv", scene_onboarding_import_csv),
        ("workspace-empty", scene_workspace_empty),
    ];

    let viewports = [
        ("desktop", DEFAULT_WINDOW_SIZE),
        ("tablet", TABLET_VIEWPORT_SIZE),
        ("phone", PHONE_VIEWPORT_SIZE),
    ];

    for (scene_name, apply_scene) in scenes {
        for (vp_name, size) in viewports {
            let mut state = AppState::default();
            apply_scene(&mut state);
            let mut rt = build_app(state).headless_runtime(size, dark_env());
            settle(&mut rt);

            let warnings = rt.key_warnings().unwrap_or(&[]);
            assert!(
                warnings.is_empty(),
                "[{scene_name}@{vp_name}] unexpected Rune key warnings: {warnings:?}"
            );
            assert!(
                !rt.animating(),
                "[{scene_name}@{vp_name}] must not animate continuously at rest"
            );

            let (win_w, win_h) = size;
            for el in rt.elements() {
                if el.exiting || el.virtual_extent {
                    continue;
                }
                let [vx, vy, vw, vh] = el.visible;
                if vw <= 0.0 || vh <= 0.0 {
                    continue;
                }
                assert!(
                    vx >= -1.5
                        && vy >= -1.5
                        && (vx + vw) <= win_w + 1.5
                        && (vy + vh) <= win_h + 1.5,
                    "[{scene_name}@{vp_name}] element {:?} visible rect {:?} overflows {:?}",
                    el.path,
                    el.visible,
                    size
                );
                // Guard against offscreen paint-layer opacity warnings inside scrollers.
                if el.path.contains("onboarding/scroll") {
                    assert!(
                        (el.layer_opacity - 1.0).abs() < 1e-4,
                        "[{scene_name}@{vp_name}] element {:?} inside scroller has layer_opacity={}",
                        el.path,
                        el.layer_opacity
                    );
                }
            }
        }
    }

    // Verify Step 5 Biometrics auto-skips when neither biometric nor passkey is available.
    let mut state = AppState::default();
    state.enter_onboarding_fresh();
    if let Some(ob) = state.onboarding_mut() {
        ob.biometric_available = false;
        ob.passkey_available = false;
        ob.step = OnboardingStep::RecoveryKit;
        ob.vault_created = true;
        ob.recovery_artifact = Some(arxiph_app::state::demo_recovery_kit_artifact());
        let words: Vec<String> = ob
            .recovery_artifact
            .as_ref()
            .unwrap()
            .words
            .expose_secret()
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        let pos = ob
            .recovery_artifact
            .as_ref()
            .unwrap()
            .confirmation_positions;
        for (i, p) in pos.into_iter().enumerate() {
            ob.confirm_word_edits[i].replace_text(words[usize::from(p - 1)].clone());
        }
    }
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);
    rt.click("onboarding/confirm-kit-btn");
    settle(&mut rt);
    assert_eq!(
        rt.state.onboarding().map(|o| o.step),
        Some(OnboardingStep::Handle),
        "when neither biometrics nor passkey is available, Step 5 must be hidden/auto-skipped"
    );
    let _ = WorkerInbox::new();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlocked_recovery_center_prepare_kit_opens_modal_and_displays_24_words() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("unlocked-recovery-kit.db");
    let master_pw = "Unlocked-Kit-Master!2026";

    // Provision a real password-locked vault whose Recovery Kit is still pending (like a legacy
    // pre-existing vault that opens unlocked and visits Settings -> Security -> Recovery Center).
    {
        let pb_opts = privatebase::Options::default().keystore(
            arxiph_platform::unlock::resolve_quickstart_keystore_for(
                arxiph_app::worker::ARXIPH_SERVICE_NAME,
                KeystoreSelection::Memory,
            ),
        );
        let vault = ArxiphVault::open(
            &db_path,
            VaultOpenOptions::new("Personal Vault")
                .with_profile(VaultProfile::Mobile)
                .with_privatebase_options(pb_opts),
        )
        .await
        .expect("open vault");
        arxiph_platform::unlock::UnlockController::configure_master_password(
            vault.privatebase(),
            &arxiph_crypto::secret::secret_string(master_pw.to_owned()),
            arxiph_platform::unlock::KdfTargetProfile::MobileLowMemory,
        )
        .expect("configure master password");
        vault.close().await;
    }
    // Mark onboarding complete so unlocking lands directly in the unlocked workspace.
    save_onboarding_stage(&db_path, OnboardingStage::Complete).expect("mark complete");

    let mut rt = spawn_test_runtime_for_path(db_path, true);
    assert!(poll_until(&mut rt, Duration::from_secs(15), |s| {
        s.session.is_locked()
    }));
    if let Some(locked) = rt.state.locked_mut() {
        locked.password_edit.replace_text(master_pw.to_owned());
    }
    rt.click("lock/unlock-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(15), |s| s
            .session
            .is_unlocked()),
        "vault must unlock cleanly into workspace"
    );

    // Navigate to Settings -> Security where the Recovery Center lives.
    rt.state.set_settings_section(SettingsSection::Security);
    settle(&mut rt);

    // The engine's recovery status (pending kit sealed on this device) arrives on unlock and
    // drives the action: "View / Confirm Kit", never a kit action this device can't perform.
    assert!(
        poll_until(&mut rt, Duration::from_secs(15), |s| {
            s.unlocked()
                .and_then(|u| u.recovery_status.as_ref())
                .is_some_and(|st| st.kit_available_here && !st.kit_saved)
        }),
        "unlock must load the engine recovery status with the kit available here"
    );
    settle(&mut rt);
    assert!(
        find_el(&rt, "recovery-center/view-kit-btn").is_some(),
        "Settings -> Security must show recovery-center/view-kit-btn"
    );
    assert!(find_el(&rt, "recovery-center/kit-elsewhere").is_none());
    rt.update(|_, tx| {
        tx.scroll_into_view("recovery-center/view-kit-btn");
    });
    settle(&mut rt);
    rt.click("recovery-center/view-kit-btn");

    // Shared `RecoveryKitReady` handler must store the artifact on the unlocked vault and open
    // the Recovery Kit modal displaying all 24 words.
    assert!(
        poll_until(&mut rt, Duration::from_secs(15), |s| {
            s.unlocked().is_some_and(|u| {
                u.recovery_kit_modal.open && u.recovery_kit_modal.artifact.is_some()
            })
        }),
        "pressing Prepare Recovery Kit while unlocked must receive RecoveryKitReady and open the kit modal"
    );

    assert!(
        find_el(&rt, "recovery-center/kit-modal").is_some(),
        "unlocked Recovery Kit modal must mount"
    );
    for num in 1..=24 {
        assert!(
            find_el(&rt, &format!("recovery-center/kit-word/{num}")).is_some(),
            "unlocked Recovery Kit modal must display word #{num}"
        );
    }
    assert!(find_el(&rt, "recovery-center/kit-save-pdf-btn").is_some());
    assert!(find_el(&rt, "recovery-center/kit-confirm-btn").is_some());

    // Confirm the 3 requested words via the shared confirmation handler and verify the modal
    // closes and wipes its artifact buffers.
    let expected_words: Vec<String> = {
        let u = rt.state.unlocked().expect("unlocked");
        let art = u.recovery_kit_modal.artifact.as_ref().expect("artifact");
        let all: Vec<&str> = art.words.expose_secret().split_whitespace().collect();
        art.confirmation_positions
            .into_iter()
            .map(|p| all[usize::from(p - 1)].to_owned())
            .collect()
    };
    if let Some(u) = rt.state.unlocked_mut() {
        for (i, w) in expected_words.iter().enumerate() {
            u.recovery_kit_modal.confirm_word_edits[i].replace_text(w.clone());
        }
    }
    rt.click("recovery-center/kit-confirm-btn");
    assert!(
        poll_until(&mut rt, Duration::from_secs(15), |s| {
            s.unlocked().is_some_and(|u| {
                !u.recovery_kit_modal.open
                    && u.recovery_kit_modal.confirmed
                    && u.recovery_kit_modal.artifact.is_none()
            })
        }),
        "confirming the 3 words in unlocked Recovery Center must close the modal and wipe the artifact"
    );

    shutdown_runtime_worker(&mut rt);
}

#[test]
fn security_key_enrollment_prompts_for_master_password_and_sends_some_password() {
    // Part A: Settings -> Security -> Enroll Security Key (PRF) must open the master-password
    // confirmation dialog, refuse empty submission, send `EnrollPasskeyPrf { current_password:
    // Some(password) }`, and show "Touch your security key now".
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut state = AppState::default();
    arxiph_app::state::scene_workspace_settings(&mut state);
    state.set_settings_section(SettingsSection::Security);
    state.attach_worker(VaultWorkerHandle::with_command_channel(
        cmd_tx,
        state.inbox.clone(),
    ));

    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut rt);

    // Clicking "Enroll Security Key (PRF)" must open the password confirmation modal and MUST NOT
    // immediately send `EnrollPasskeyPrf { current_password: None }`.
    assert!(find_el(&rt, "settings/prf-enroll-btn").is_some());
    rt.update(|_, tx| {
        tx.scroll_into_view("settings/prf-enroll-btn");
    });
    settle(&mut rt);
    rt.click("settings/prf-enroll-btn");
    settle(&mut rt);

    assert!(
        cmd_rx.try_recv().is_err(),
        "clicking Enroll Security Key must NOT send EnrollPasskeyPrf before master password confirmation"
    );
    if !arxiph_app::desktop::ctap_prompt::is_passkey_prf_supported_on_platform() {
        // On builds without Passkey PRF support (e.g., Windows or Linux without `--features fido2`),
        // Settings intentionally disables `settings/prf-enroll-btn` with an unavailable explanation.
        assert_eq!(
            rt.state.unlocked().map(|u| u.security_prompt.kind),
            Some(SecurityPromptKind::None),
            "Enroll Security Key button must stay disabled when Passkey PRF is unsupported"
        );
        return;
    }
    assert_eq!(
        rt.state.unlocked().map(|u| u.security_prompt.kind),
        Some(SecurityPromptKind::EnrollPasskeyPrf),
        "must open EnrollPasskeyPrf master-password confirmation modal"
    );
    assert!(find_el(&rt, "settings/prf-modal").is_some());
    assert!(find_el(&rt, "settings/prf-modal/current-input").is_some());

    // Empty password submission must stay open with validation error and send nothing.
    rt.click("settings/prf-modal/submit-btn");
    settle(&mut rt);
    assert!(
        find_el(&rt, "settings/prf-modal/error").is_some(),
        "empty master password must surface validation error"
    );
    assert!(cmd_rx.try_recv().is_err());

    // Enter master password and authorize -> must dispatch `EnrollPasskeyPrf` with `Some(password)`
    // and show "Touch your security key now".
    if let Some(u) = rt.state.unlocked_mut() {
        u.security_prompt
            .current_password_edit
            .replace_text("Settings-Master-Pass!2026".to_owned());
    }
    settle(&mut rt);
    rt.click("settings/prf-modal/submit-btn");
    settle(&mut rt);

    let dispatched = cmd_rx
        .try_recv()
        .expect("authorizing security key modal must send WorkerCommand::EnrollPasskeyPrf");
    match dispatched {
        WorkerCommand::EnrollPasskeyPrf {
            rp_id,
            current_password,
        } => {
            assert!(!rp_id.is_empty());
            let pw = current_password.expect(
                "WorkerCommand::EnrollPasskeyPrf must carry Some(master_password), never None",
            );
            assert_eq!(pw.expose_secret(), "Settings-Master-Pass!2026");
        }
        other => panic!("expected WorkerCommand::EnrollPasskeyPrf, got {other:?}"),
    }

    assert!(
        rt.state
            .unlocked()
            .is_some_and(|u| u.passkey_enrolling && !u.security_prompt.is_open()),
        "modal must close and set passkey_enrolling=true while awaiting hardware key touch"
    );
    assert!(
        find_el(&rt, "settings/prf-touch-prompt").is_some(),
        "Settings -> Security must show 'Touch your security key now' while awaiting hardware key"
    );

    // Part B: Onboarding Step 5 reuses the session master password held by the worker via
    // `EnrollOnboardingPasskeyPrf` and displays "Touch your security key now".
    let (ob_tx, mut ob_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut ob_state = AppState::default();
    scene_onboarding_biometrics(&mut ob_state);
    ob_state.attach_worker(VaultWorkerHandle::with_command_channel(
        ob_tx,
        ob_state.inbox.clone(),
    ));
    let mut ob_rt = build_app(ob_state).headless_runtime(DEFAULT_WINDOW_SIZE, dark_env());
    settle(&mut ob_rt);

    ob_rt.click("onboarding/enable-passkey-btn");
    settle(&mut ob_rt);

    let ob_cmd = ob_rx
        .try_recv()
        .expect("Step 5 Set Up must dispatch EnrollOnboardingPasskeyPrf");
    assert!(
        matches!(ob_cmd, WorkerCommand::EnrollOnboardingPasskeyPrf { ref rp_id } if !rp_id.is_empty()),
        "expected EnrollOnboardingPasskeyPrf reusing onboarding session password, got {ob_cmd:?}"
    );
    assert!(
        ob_rt
            .state
            .onboarding()
            .is_some_and(|o| o.passkey_enrolling),
        "Step 5 must mark passkey_enrolling=true while waiting for key"
    );
    assert!(
        find_el(&ob_rt, "onboarding/passkey-touch-prompt").is_some(),
        "Step 5 must show 'Touch your security key now' while awaiting hardware key"
    );
}
