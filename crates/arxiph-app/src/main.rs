// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform GPU graphical application binary for Arxiph built on `anomalyco/rune`.
//!
//! Hardens the process against core dumps and debugger attachment on startup, spawns the
//! off-UI-thread vault worker on interactive launches (staying purely in-memory when running
//! headless `--scene` / `--tree` / `--snap` audits), and runs `arxiph_app::build_app`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use arxiph_app::desktop::tray::DesktopTrayHandle;
use arxiph_app::desktop_state::DesktopCommand;
use arxiph_app::settings_store::{default_settings_path, load_persisted_settings};
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand};
use arxiph_app::{AppState, PrivateBaseClientConfig, build_app};
use arxiph_store::VaultProfile;

/// Resolve the default per-user personal vault path for Arxiph.
fn default_personal_vault_path() -> PathBuf {
    arxiph_platform::default_personal_vault_path()
}

fn main() {
    // Apply OS process hardening (disable core dumps / ptrace where supported) before any secret
    // material enters process memory.
    let _hardening = arxiph_platform::hardening::harden_current_process();

    let mut state = AppState::default();

    // Keep `--scene ... --tree ... --snap ...` headless audits deterministic with zero background
    // threads, OS app-icon mutations, or filesystem/socket side effects; load persisted user
    // preferences + env-overridable client config and spawn the dedicated Tokio worker + live
    // system tray + local X-Wing IPC server on interactive GUI launches.
    if !rune::is_headless() && !arxiph_app::desktop::is_headless_cli_invocation() {
        let log_path = arxiph_app::logging::init_logging();
        tracing::info!(
            log_path = ?log_path,
            version = env!("CARGO_PKG_VERSION"),
            "Arxiph desktop starting"
        );
        // Desktop camera QR scanner behind Scan Device Invite / onboarding Scan Invite. Before
        // any scan view is built so they see it; the camera probe runs on its own thread.
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        arxiph_app::desktop_scanner::register_system_camera();
        let persisted = load_persisted_settings(&default_settings_path());
        let db_path = default_personal_vault_path();
        state = state.with_client_config(PrivateBaseClientConfig::from_env());
        persisted.apply_to_app_state_for_vault(&mut state, Some(&db_path));
        arxiph_app::desktop_updater::start(&mut state);

        let initial_exclude = state.desktop.security.exclude_from_capture;
        let qa_accel = state.desktop.shortcuts.quick_access_accelerator.clone();
        let lock_accel = state.desktop.shortcuts.lock_accelerator.clone();

        match VaultWorkerHandle::spawn(state.inbox.clone()) {
            Ok(worker) => {
                // Camera-decoded QR payloads reach the worker through the same scanner entry
                // point the iOS host uses.
                arxiph_app::mobile_bridge::register_active_worker(worker.clone());
                let initial_stage =
                    arxiph_app::onboarding_state::vault_initial_onboarding_stage(&db_path);
                match initial_stage {
                    arxiph_app::OnboardingStage::NotStarted => {
                        state.enter_onboarding_fresh();
                    }
                    arxiph_app::OnboardingStage::RecoveryKitPending => {
                        state.onboarding_stage = arxiph_app::OnboardingStage::RecoveryKitPending;
                        if let Some(locked) = state.locked_mut() {
                            locked.is_first_run = false;
                            locked.pending_recovery_kit_resume = true;
                        }
                    }
                    arxiph_app::OnboardingStage::MasterPasswordRequired => {
                        state.enter_master_password_required();
                    }
                    arxiph_app::OnboardingStage::Complete => {
                        state.onboarding_stage = arxiph_app::OnboardingStage::Complete;
                        if let Some(locked) = state.locked_mut() {
                            locked.is_first_run = false;
                            locked.pending_recovery_kit_resume = false;
                        }
                    }
                }
                if state.desktop.security.recovery_platform_key_opt_in {
                    let _ =
                        worker.send(WorkerCommand::SetRecoveryPlatformKeyOptIn { enabled: true });
                }
                if state.sync_paused {
                    let _ = worker.send(WorkerCommand::SetSyncPaused { paused: true });
                }
                let _ = worker.send(WorkerCommand::OpenVault {
                    path: db_path,
                    vault_name: state.vault_name.clone(),
                    profile: VaultProfile::Desktop,
                    client_config: state.client_config.clone(),
                });
                let _ = worker.send(WorkerCommand::ApplyLockConfig {
                    idle_secs: state.desktop.security.auto_lock_idle_secs,
                    enabled: state.desktop.security.auto_lock_enabled,
                    lock_on_sleep: state.desktop.security.lock_on_sleep,
                    lock_on_screen_lock: state.desktop.security.lock_on_screen_lock,
                });
                let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::StartIpcServer));
                #[cfg(any(unix, windows))]
                let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::StartSshAgent));
                state.attach_worker(worker);
            }
            Err(err) => {
                // G03: Never silently fall back to demo_vault_state when real worker startup fails.
                if let Some(locked) = state.locked_mut() {
                    locked.worker_startup_error = Some(format!(
                        "Failed to start Arxiph vault worker: {err}. Verify local storage permissions and retry."
                    ));
                }
            }
        }

        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        arxiph_app::desktop::agent_requests::install_notification_click_handler(
            state.inbox.clone(),
        );
        if let Ok(tray) =
            DesktopTrayHandle::spawn(state.inbox.clone(), false, true, &qa_accel, &lock_accel)
        {
            state.desktop.tray_host_shown = tray.host_shown();
            arxiph_app::desktop::tray::install_active_tray(tray);
        }
        let _ = rune::set_app_icon_choice(rune::AppIcon::Image(
            arxiph_theme::brand::APP_ICON_PNG.to_vec(),
        ));
        let app = build_app(state)
            .on_ready(move |handle| {
                arxiph_app::desktop::security::register_window_handle(handle.clone());
                arxiph_app::desktop::security::apply_exclude_from_capture(initial_exclude);
            })
            .keep_running();
        arxiph_app::desktop::tray::install_app_handle(app.handle());
        app.run();
    } else {
        build_app(state).run();
    }
}
