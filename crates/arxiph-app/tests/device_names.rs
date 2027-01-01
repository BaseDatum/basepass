// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Device names in the UI: Sync & devices and the Recovery Center list devices name first,
//! short id second (a device without a name keeps its short id); "This device" renames the
//! current device, capped at 64 characters; and a name written on one device shows on the other
//! device's open UI without a lock/unlock.
//!
//! Throwaway in-memory keystores and temp vaults only; loopback networking only.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use arxiph_app::state::{SettingsSection, VaultSession};
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_app::{AppState, DEFAULT_WINDOW_SIZE, build_app};
use arxiph_crypto::secret::{ExposeSecret as _, SecretString, secret_string};
use arxiph_platform::unlock::KeystoreSelection;
use arxiph_store::{ArxiphVault, MAX_DEVICE_NAME_CHARS, VaultOpenOptions, VaultProfile};
use privatebase::{KdfProfile, Options, QuickstartKeystore};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const PASSWORD: &str = "Device-Names-Pass!2027";
/// Phone size the brief asks for (compact layout, < 640 pt).
const PHONE: (f32, f32) = (374.0, 828.0);

fn settle(rt: &mut Runtime<AppState>) {
    rt.frame(1.0 / 60.0);
    rt.settle_all();
    for _ in 0..6 {
        rt.frame(1.0 / 60.0);
        if !rt.animating() {
            break;
        }
    }
}

fn text_of(rt: &Runtime<AppState>, key: &str) -> Option<String> {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .and_then(|el| el.text)
}

fn shown(rt: &Runtime<AppState>, key: &str) -> bool {
    rt.elements()
        .into_iter()
        .any(|el| !el.exiting && el.key.as_deref() == Some(key))
}

fn scene_runtime(
    scene: fn(&mut AppState),
    size: (f32, f32),
) -> (Runtime<AppState>, UnboundedReceiver<WorkerCommand>) {
    let mut state = AppState::default();
    scene(&mut state);
    state.desktop.security.auto_lock_enabled = false;
    let (tx, rx) = unbounded_channel::<WorkerCommand>();
    state.attach_worker(VaultWorkerHandle::with_command_channel(
        tx,
        WorkerInbox::new(),
    ));
    let mut rt = build_app(state)
        .headless_runtime(size, Env::new(true, 1.0))
        .strict_keys(true);
    settle(&mut rt);
    (rt, rx)
}

fn renames(rx: &mut UnboundedReceiver<WorkerCommand>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        if let WorkerCommand::SetOwnDeviceName { name } = cmd {
            out.push(name);
        }
    }
    out
}

#[test]
fn sync_and_devices_lists_names_first_and_renames_this_device() {
    for size in [DEFAULT_WINDOW_SIZE, PHONE] {
        let (mut rt, mut rx) = scene_runtime(arxiph_app::state::scene_settings_sync_no_vd, size);
        let named = "3f2a9c01d4e5f6a7b8c9d0e1f2a3b4c5";
        let unnamed = "9b07e4aa11c2d3e4f5a6b7c8d9e0f1a2";
        assert_eq!(
            text_of(&rt, &format!("sync-diag/device-name/{named}")).as_deref(),
            Some("Sky's iPhone")
        );
        let detail = text_of(&rt, &format!("sync-diag/device-detail/{named}")).expect("detail");
        assert!(
            detail.starts_with("3f2a9c01 · Now: Direct · same network"),
            "short id second, live path shown: {detail}"
        );
        assert_eq!(
            text_of(&rt, &format!("sync-diag/device-name/{unnamed}")).as_deref(),
            Some("Device 9b07e4aa")
        );
        let detail = text_of(&rt, &format!("sync-diag/device-detail/{unnamed}")).expect("detail");
        assert!(
            detail.starts_with("Last link: Through the relay"),
            "{detail}"
        );

        // The field shows this device's current name.
        assert_eq!(
            rt.state
                .unlocked()
                .map(|u| u.device_name_edit.text.clone())
                .as_deref(),
            Some("MacBook Pro")
        );

        // Typing past the limit stops at 64 characters.
        rt.update(|_s, tx| tx.scroll_into_view("sync-diag/device-name-input"));
        settle(&mut rt);
        rt.click("sync-diag/device-name-input");
        settle(&mut rt);
        rt.update(|s, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.device_name_edit.replace_text(String::new());
            }
        });
        rt.key(KeyEvent {
            key: Key::Text("x".repeat(MAX_DEVICE_NAME_CHARS + 6)),
            mods: Mods::NONE,
        });
        settle(&mut rt);
        let typed = rt
            .state
            .unlocked()
            .map(|u| u.device_name_edit.text.clone())
            .unwrap_or_default();
        assert_eq!(typed.chars().count(), MAX_DEVICE_NAME_CHARS, "capped at 64");

        // Rename: Save sends exactly the trimmed name.
        rt.update(|s, _tx| {
            if let Some(u) = s.unlocked_mut() {
                u.device_name_edit
                    .replace_text("  Kitchen iPad ".to_owned());
                u.device_name_dirty = true;
            }
        });
        settle(&mut rt);
        let _ = renames(&mut rx);
        rt.update(|_s, tx| tx.scroll_into_view("sync-diag/device-name-save"));
        settle(&mut rt);
        rt.click("sync-diag/device-name-save");
        settle(&mut rt);
        assert_eq!(
            renames(&mut rx),
            vec!["Kitchen iPad".to_owned()],
            "{size:?}"
        );
    }
}

#[test]
fn recovery_center_joins_names_by_device_id() {
    for size in [DEFAULT_WINDOW_SIZE, PHONE] {
        let (rt, _rx) = scene_runtime(arxiph_app::state::scene_settings_security_devices, size);
        assert_eq!(rt.state.settings_section(), SettingsSection::Security);
        assert_eq!(
            text_of(&rt, "recovery-center/dev-name/0").as_deref(),
            Some("MacBook Pro")
        );
        assert_eq!(
            text_of(&rt, "recovery-center/dev-id/0").as_deref(),
            Some("Device c4c4c4c4c4c4c4c4…")
        );
        assert_eq!(
            text_of(&rt, "recovery-center/dev-name/1").as_deref(),
            Some("Sky's iPhone")
        );
        // No name yet: the short id alone.
        assert!(!shown(&rt, "recovery-center/dev-name/2"));
        assert_eq!(
            text_of(&rt, "recovery-center/dev-id/2").as_deref(),
            Some("Device 9b9b9b9b9b9b9b9b…")
        );
    }
}

// ---- Two devices over loopback -------------------------------------------------------------

fn wait_for(
    inbox: &WorkerInbox,
    timeout: Duration,
    mut pred: impl FnMut(&WorkerEvent) -> bool,
) -> WorkerEvent {
    let deadline = Instant::now() + timeout;
    let mut batch = Vec::new();
    loop {
        batch.clear();
        inbox.drain_into(&mut batch);
        if let Some(pos) = batch.iter().position(&mut pred) {
            return batch.swap_remove(pos);
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for worker event"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// Pump worker events into B's UI until `pred` holds; returns how long it took.
fn poll_until(
    rt: &mut Runtime<AppState>,
    label: &str,
    timeout: Duration,
    mut pred: impl FnMut(&AppState) -> bool,
) -> Duration {
    let start = Instant::now();
    while start.elapsed() < timeout {
        rt.update(|s, tx| {
            let now = s.clock + 0.016;
            let _ = s.poll(now, tx);
        });
        settle(rt);
        if pred(&rt.state) {
            return start.elapsed();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("{label}: not shown within {timeout:?} without a re-unlock");
}

async fn open_device_a(dir: &TempDir) -> ArxiphVault {
    let vault = ArxiphVault::open(
        dir.path().join("device-a.db"),
        VaultOpenOptions::new("Personal Vault")
            .with_profile(VaultProfile::Desktop)
            .with_privatebase_options(
                Options::new()
                    .keystore(QuickstartKeystore::InMemoryTest)
                    .key_slot("device-names-a")
                    .listen_addr("127.0.0.1:0".parse().expect("addr"))
                    .lan_discovery(false)
                    .ephemeral(true),
            ),
    )
    .await
    .expect("open device A");
    vault
        .configure_master_password(&SecretString::from(PASSWORD), KdfProfile::MobileLowMemory)
        .expect("A sets the account password");
    vault
}

/// Join B to A inside the app (desktop worker) and return B's unlocked UI runtime.
fn join_device_b_in_app(vault_a: &ArxiphVault, dir_b: &TempDir) -> Runtime<AppState> {
    let invite = vault_a.create_device_invite().expect("device invite");
    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(inbox.clone(), KeystoreSelection::Memory)
        .expect("spawn hermetic worker");
    assert!(worker.send(WorkerCommand::OpenVault {
        path: dir_b.path().join("profile-probe.db"),
        vault_name: "Personal Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: arxiph_app::PrivateBaseClientConfig::default(),
    }));
    wait_for(&inbox, Duration::from_secs(40), |e| {
        matches!(e, WorkerEvent::VaultOpened { .. })
    });
    assert!(worker.send(WorkerCommand::JoinVaultWithInvite {
        path: dir_b.path().join("device-b.db"),
        invite_token: secret_string(invite.expose_secret().to_owned()),
    }));
    wait_for(&inbox, Duration::from_secs(40), |e| {
        matches!(e, WorkerEvent::VaultOpened { .. })
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let snapshot = loop {
        assert!(worker.send(WorkerCommand::UnlockPassword {
            password: secret_string(PASSWORD.to_owned()),
            configure_if_unset: true,
        }));
        match wait_for(&inbox, Duration::from_secs(60), |e| {
            matches!(
                e,
                WorkerEvent::Unlocked(_) | WorkerEvent::UnlockRejected { .. }
            )
        }) {
            WorkerEvent::Unlocked(snapshot) => break snapshot,
            other => {
                assert!(Instant::now() < deadline, "B never unlocked: {other:?}");
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    };
    let mut state = AppState::default();
    state.desktop.security.auto_lock_enabled = false;
    state.attach_worker(worker);
    state.session = VaultSession::Unlocked(Box::new(
        arxiph_app::state::ZeroizingVaultState::from_snapshot(*snapshot),
    ));
    let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 1.0));
    settle(&mut rt);
    rt
}

/// Until `name` replicated into `vault` for `device_hex` (B nudges Sync Now every 5 s).
fn wait_name_replicated(
    vault: &ArxiphVault,
    device_hex: &str,
    name: &str,
    nudge: Option<&VaultWorkerHandle>,
) -> Duration {
    let start = Instant::now();
    let mut next_nudge = start + Duration::from_secs(5);
    loop {
        if vault
            .device_names()
            .is_ok_and(|n| n.name_for(device_hex) == Some(name))
        {
            return start.elapsed();
        }
        if let Some(worker) = nudge
            && Instant::now() > next_nudge
        {
            let _ = worker.send(WorkerCommand::SyncNow);
            next_nudge = Instant::now() + Duration::from_secs(5);
        }
        assert!(
            start.elapsed() < Duration::from_secs(180),
            "{name:?} never replicated"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_written_on_one_device_shows_on_the_other_without_reunlock() {
    let dir_a = TempDir::new().expect("tempdir A");
    let dir_b = TempDir::new().expect("tempdir B");
    let vault_a = Arc::new(open_device_a(&dir_a).await);
    let a_hex = vault_a.device_names().expect("A names").own_device_hex;
    let mut rt = tokio::task::block_in_place(|| join_device_b_in_app(&vault_a, &dir_b));
    let vault_b = rt
        .state
        .worker
        .as_ref()
        .and_then(|w| w.open_vault_handle())
        .expect("B vault");
    let b_hex = vault_b.device_names().expect("B names").own_device_hex;
    // Private Base's OS default (computer name) for the record; it may be absent on this host.
    eprintln!(
        "engine default names: A={:?} B={:?}",
        vault_a.own_device_name().ok().flatten(),
        vault_b.own_device_name().ok().flatten()
    );

    // 1. A renames itself; B's open UI shows it (device names, Sync & devices list, recovery).
    let written = Instant::now();
    vault_a
        .set_own_device_name("Sky's iPhone")
        .expect("A renames");
    tokio::task::block_in_place(|| {
        let replicated =
            wait_name_replicated(&vault_b, &a_hex, "Sky's iPhone", rt.state.worker.as_ref());
        let shown_after = poll_until(
            &mut rt,
            "A's name in B's state",
            Duration::from_secs(15),
            |s| {
                s.unlocked()
                    .is_some_and(|u| u.device_names.name_for(&a_hex) == Some("Sky's iPhone"))
            },
        );
        eprintln!(
            "A rename -> B: replicated after {replicated:?}, in B's UI {shown_after:?} later ({:?} total)",
            written.elapsed()
        );

        // Sync & devices on B lists A by name (peer status carries it).
        rt.update(|s, _tx| {
            s.select_nav(arxiph_app::state::NavSection::Settings);
            s.set_settings_section(SettingsSection::SyncAndDevices);
        });
        settle(&mut rt);
        let key = format!("sync-diag/device-name/{a_hex}");
        poll_until(
            &mut rt,
            "A's name in B's device list",
            Duration::from_secs(20),
            |_| true,
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        while text_of(&rt, &key).as_deref() != Some("Sky's iPhone") {
            assert!(
                Instant::now() < deadline,
                "B's Sync & devices never named A: {:?}",
                text_of(&rt, &key)
            );
            if let Some(w) = &rt.state.worker {
                let _ = w.send(WorkerCommand::RefreshSyncStatus);
            }
            poll_until(&mut rt, "refresh", Duration::from_secs(2), |_| true);
            std::thread::sleep(Duration::from_millis(200));
        }

        // Recovery Center on B joins A's name by device id.
        rt.update(|s, _tx| s.set_settings_section(SettingsSection::Security));
        if let Some(w) = &rt.state.worker {
            let _ = w.send(WorkerCommand::RefreshRecoveryCenter);
        }
        poll_until(&mut rt, "recovery devices", Duration::from_secs(20), |s| {
            s.unlocked().is_some_and(|u| u.recovery_devices.len() == 2)
        });
        let idx = rt
            .state
            .unlocked()
            .and_then(|u| {
                u.recovery_devices
                    .iter()
                    .position(|d| d.device_id.to_string() == a_hex)
            })
            .expect("A enrolled");
        assert_eq!(
            text_of(&rt, &format!("recovery-center/dev-name/{idx}")).as_deref(),
            Some("Sky's iPhone")
        );

        // 2. A renames again while B stays on screen: B follows without a re-unlock.
        let written = Instant::now();
        vault_a
            .set_own_device_name("Sky's Work iPhone")
            .expect("A renames again");
        wait_name_replicated(
            &vault_b,
            &a_hex,
            "Sky's Work iPhone",
            rt.state.worker.as_ref(),
        );
        let shown_after = poll_until(
            &mut rt,
            "A's second name on B",
            Duration::from_secs(15),
            |s| {
                s.unlocked()
                    .is_some_and(|u| u.device_names.name_for(&a_hex) == Some("Sky's Work iPhone"))
            },
        );
        settle(&mut rt);
        assert_eq!(
            text_of(&rt, &format!("recovery-center/dev-name/{idx}")).as_deref(),
            Some("Sky's Work iPhone")
        );
        eprintln!(
            "second A rename -> B UI: {:?} total, {shown_after:?} after replication",
            written.elapsed()
        );

        // 3. B renames itself from Sync & devices; A receives it.
        rt.update(|s, _tx| {
            s.set_settings_section(SettingsSection::SyncAndDevices);
            if let Some(u) = s.unlocked_mut() {
                u.device_name_edit.replace_text("Kitchen iPad".to_owned());
                u.device_name_dirty = true;
            }
        });
        settle(&mut rt);
        rt.update(|_s, tx| tx.scroll_into_view("sync-diag/device-name-save"));
        settle(&mut rt);
        rt.click("sync-diag/device-name-save");
        poll_until(
            &mut rt,
            "B's own rename saved",
            Duration::from_secs(15),
            |s| {
                s.unlocked().is_some_and(|u| {
                    !u.device_name_dirty && u.device_names.own_name() == Some("Kitchen iPad")
                })
            },
        );
        let replicated = wait_name_replicated(&vault_a, &b_hex, "Kitchen iPad", None);
        eprintln!("B rename -> A store: {replicated:?}");
    });

    assert!(rt.state.session.is_unlocked(), "B stayed unlocked");
    if let Some(w) = &rt.state.worker {
        let _ = w.send(WorkerCommand::Shutdown);
    }
    drop(vault_b);
    if let Ok(vault) = Arc::try_unwrap(vault_a) {
        vault.close().await;
    }
}
