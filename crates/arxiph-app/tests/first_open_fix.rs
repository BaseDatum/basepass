// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! First-open regression tests: an unreadable leftover vault during onboarding is preserved as
//! `.unreadable-<timestamp>` and replaced silently by a fresh vault; after setup is complete the
//! same failure surfaces on the unlock screen and never moves the vault file.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use arxiph_app::onboarding_state::{
    OnboardingStage, OnboardingStep, load_onboarding_stage, save_onboarding_stage,
    vault_initial_onboarding_stage,
};
use arxiph_app::responsive_state::PHONE_VIEWPORT_SIZE;
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand};
use arxiph_app::{AppState, PrivateBaseClientConfig, build_mobile_app};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use privatebase::{Options, QuickstartKeystore};
use rune::{Env, Runtime};
use tempfile::TempDir;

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

fn find_el(rt: &Runtime<AppState>, key: &str) -> bool {
    let suffix = format!("/{key}");
    rt.elements().into_iter().any(|el| {
        !el.exiting
            && (el.key.as_deref() == Some(key) || el.path == key || el.path.ends_with(&suffix))
    })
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

/// Write a vault at `db_path` encrypted under a *different* key slot (`database_name`) so the
/// app's default worker keystore lookup misses and page authentication fails (`E2003`).
async fn write_leftover_vault_under_other_key(db_path: &Path) {
    let pb_opts = Options {
        database_name: "legacy-old-build".to_owned(),
        keystore: QuickstartKeystore::InMemoryTest,
        lan_discovery: false,
        network_enabled: false,
        relay_presence_discovery: false,
        ..Options::default()
    };
    let leftover = ArxiphVault::open(
        db_path,
        VaultOpenOptions {
            profile: VaultProfile::Mobile,
            vault_name: "Personal Vault".to_owned(),
            privatebase_options: pb_opts,
            ..VaultOpenOptions::default()
        },
    )
    .await
    .expect("write leftover vault under another key");
    leftover.close().await;
}

fn preserved_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .expect("read temp dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".unreadable-"))
        })
        .collect()
}

fn spawn_phone_runtime(mut state: AppState, db_path: PathBuf) -> Runtime<AppState> {
    state.desktop.security.auto_lock_enabled = false;
    let worker =
        VaultWorkerHandle::spawn_with_keystore(state.inbox.clone(), KeystoreSelection::Memory)
            .expect("spawn memory-keystore worker");
    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_path,
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Mobile,
        client_config: PrivateBaseClientConfig::default(),
    }));
    state.attach_worker(worker);
    let mut rt = build_mobile_app(state).headless_runtime(PHONE_VIEWPORT_SIZE, Env::new(true, 1.0));
    rt.set_safe_area([59.0, 0.0, 34.0, 0.0]);
    settle(&mut rt);
    rt
}

#[tokio::test]
async fn onboarding_preserves_unreadable_leftover_vault_and_opens_fresh_vault_silently() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("Personal.sqlite3");
    write_leftover_vault_under_other_key(&db_path).await;
    // A sidecar that must be preserved alongside the vault file.
    let marker_src = PathBuf::from(format!("{}.arxiph-onboarding", db_path.display()));
    std::fs::write(&marker_src, b"{\"stage\":\"not_started\"}").expect("write leftover marker");
    let original_bytes = std::fs::read(&db_path).expect("read leftover vault");
    assert_eq!(
        vault_initial_onboarding_stage(&db_path),
        OnboardingStage::NotStarted
    );

    let mut state = AppState::default();
    state.enter_onboarding_fresh();
    let mut rt = spawn_phone_runtime(state, db_path.clone());

    assert!(
        poll_until(&mut rt, Duration::from_secs(15), |s| {
            s.onboarding()
                .is_some_and(|ob| ob.step == OnboardingStep::Welcome)
                && !preserved_files(dir.path()).is_empty()
                && db_path.exists()
        }),
        "onboarding must proceed after the unreadable vault is preserved (error={:?})",
        rt.state
            .onboarding()
            .and_then(|ob| ob.error_message.clone())
    );
    settle(&mut rt);

    // No error banner, still on Step 1 Welcome.
    assert_eq!(
        rt.state.onboarding().map(|ob| ob.step),
        Some(OnboardingStep::Welcome)
    );
    assert!(
        rt.state
            .onboarding()
            .is_some_and(|ob| ob.error_message.is_none()),
        "onboarding must not show an error: {:?}",
        rt.state
            .onboarding()
            .and_then(|ob| ob.error_message.clone())
    );
    assert!(!find_el(&rt, "onboarding/error"));

    // The old vault is preserved as `<name>.unreadable-<timestamp>` with identical bytes, and
    // its WAL sidecar was renamed alongside it (never deleted).
    let preserved = preserved_files(dir.path());
    let preserved_db = preserved
        .iter()
        .find(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("Personal.sqlite3.unreadable-")
                    && !n.ends_with("-wal")
                    && !n.ends_with("-shm")
                    && !n.ends_with("-journal")
                    && !n.contains(".privatebase-")
                    && !n.ends_with(".arxiph-onboarding")
            })
        })
        .expect("leftover vault preserved as Personal.sqlite3.unreadable-*")
        .clone();
    assert!(
        preserved_db
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(".unreadable-")),
        "preserved name must carry .unreadable- timestamp"
    );
    assert_eq!(
        std::fs::read(&preserved_db).expect("read preserved vault"),
        original_bytes,
        "preserved vault bytes must be untouched"
    );
    let preserved_marker = PathBuf::from(format!("{}.arxiph-onboarding", preserved_db.display()));
    assert_eq!(
        std::fs::read(&preserved_marker).expect("read preserved onboarding sidecar"),
        b"{\"stage\":\"not_started\"}"
    );
    assert!(
        !marker_src.exists(),
        "old sidecar must move with the preserved vault"
    );
    let preserved_account = preserved.iter().any(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(".unreadable-") && n.ends_with(".privatebase-account.json"))
    });
    assert!(
        preserved_account,
        "privatebase account sidecar must be preserved too"
    );

    // The fresh vault is usable: continue through Step 3 master password creation to the
    // mandatory Recovery Kit step.
    rt.click("onboarding/welcome-continue-btn");
    settle(&mut rt);
    rt.click("onboarding/choose-create-btn");
    settle(&mut rt);
    let chosen_pw = "First-Open-Fresh-Vault-9472!";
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
        poll_until(&mut rt, Duration::from_secs(20), |s| {
            s.onboarding().is_some_and(|o| {
                o.step == OnboardingStep::RecoveryKit && o.recovery_artifact.is_some()
            })
        }),
        "fresh vault must be created and reach Recovery Kit (error={:?})",
        rt.state.onboarding().and_then(|o| o.error_message.clone())
    );
    shutdown_runtime_worker(&mut rt);
}

#[test]
fn post_setup_unreadable_vault_shows_error_without_moving_file() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("Personal.sqlite3");
    futures_lite_block_on(write_leftover_vault_under_other_key(&db_path));
    // Setup only counts as complete when the vault's `.privatebase-lock` envelope exists; this
    // one is unreadable too (as on a device whose keystore entry was lost).
    std::fs::write(
        privatebase::sync_engine::app_lock::envelope_path_for(&db_path),
        b"not-a-lock-envelope",
    )
    .expect("write unreadable lock envelope");
    save_onboarding_stage(&db_path, OnboardingStage::Complete).expect("mark onboarding complete");
    assert_eq!(
        load_onboarding_stage(&db_path),
        Some(OnboardingStage::Complete)
    );
    assert_eq!(
        vault_initial_onboarding_stage(&db_path),
        OnboardingStage::Complete
    );
    let original_bytes = std::fs::read(&db_path).expect("read vault bytes");

    let mut state = AppState::default();
    state.enter_onboarding_fresh();
    state.onboarding_stage = OnboardingStage::Complete;
    state.session = arxiph_app::state::VaultSession::Locked(Default::default());
    let mut rt = spawn_phone_runtime(state, db_path.clone());

    assert!(
        poll_until(&mut rt, Duration::from_secs(15), |s| {
            s.locked()
                .and_then(|l| l.error_message.as_deref())
                .is_some_and(|m| m.contains("unable to open vault"))
        }),
        "post-setup open failure must surface on the unlock screen"
    );
    settle(&mut rt);
    let message = rt
        .state
        .locked()
        .and_then(|l| l.error_message.clone())
        .expect("lock error message");
    assert!(
        message.contains("unable to open vault"),
        "message: {message}"
    );

    // The vault file is never moved or renamed once setup is complete.
    assert!(db_path.exists(), "vault file must stay in place");
    assert_eq!(
        std::fs::read(&db_path).expect("read vault bytes"),
        original_bytes
    );
    assert!(
        preserved_files(dir.path()).is_empty(),
        "post-setup failure must not create .unreadable-* files: {:?}",
        preserved_files(dir.path())
    );
    shutdown_runtime_worker(&mut rt);
}

/// Minimal block_on for a sync `#[test]` using the tokio runtime already in the app's deps.
fn futures_lite_block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(fut)
}
