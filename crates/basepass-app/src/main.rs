// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform GPU graphical application binary for BasePass built on `anomalyco/rune`.
//!
//! Hardens the process against core dumps and debugger attachment on startup, spawns the
//! off-UI-thread vault worker on interactive launches (staying purely in-memory when running
//! headless `--scene` / `--tree` / `--snap` audits), and runs `basepass_app::build_app`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use basepass_app::desktop::tray::DesktopTrayHandle;
use basepass_app::desktop_state::{
    DEFAULT_LOCK_SHORTCUT, DEFAULT_QUICK_ACCESS_SHORTCUT, DesktopCommand,
};
use basepass_app::worker::{VaultWorkerHandle, WorkerCommand};
use basepass_app::{AppState, PrivateBaseClientConfig, build_app};
use basepass_store::VaultProfile;

/// Default personal vault SQLite database filename (frozen Contract §8.2).
const PERSONAL_DB_FILENAME: &str = "personal.db";

/// Resolve the default per-user data directory for BasePass without blocking I/O.
fn default_personal_vault_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("BasePass")
                .join(PERSONAL_DB_FILENAME);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join("BasePass")
                .join(PERSONAL_DB_FILENAME);
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg)
                .join("basepass")
                .join(PERSONAL_DB_FILENAME);
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("basepass")
                .join(PERSONAL_DB_FILENAME);
        }
    }

    PathBuf::from(PERSONAL_DB_FILENAME)
}

fn main() {
    // Apply OS process hardening (disable core dumps / ptrace where supported) before any secret
    // material enters process memory.
    let _hardening = basepass_platform::hardening::harden_current_process();

    let mut state = AppState::default();

    let mut _tray: Option<DesktopTrayHandle> = None;

    // Keep `--scene ... --tree ... --snap ...` headless audits deterministic with zero background
    // threads, OS app-icon mutations, or filesystem/socket side effects; load env-overridable
    // client config and spawn the dedicated Tokio worker + native system tray + local X-Wing IPC
    // server on live GUI launches.
    if !rune::is_headless() && !basepass_app::desktop::is_headless_cli_invocation() {
        state = state.with_client_config(PrivateBaseClientConfig::from_env());
        if let Ok(worker) = VaultWorkerHandle::spawn(state.inbox.clone()) {
            let db_path = default_personal_vault_path();
            let _ = worker.send(WorkerCommand::OpenVault {
                path: db_path,
                vault_name: state.vault_name.clone(),
                profile: VaultProfile::Desktop,
                client_config: state.client_config.clone(),
            });
            let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::StartIpcServer));
            #[cfg(any(unix, windows))]
            let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::StartSshAgent));
            state.attach_worker(worker);
        }
        if let Ok(tray) = DesktopTrayHandle::spawn(
            state.inbox.clone(),
            false,
            DEFAULT_QUICK_ACCESS_SHORTCUT,
            DEFAULT_LOCK_SHORTCUT,
        ) {
            state.desktop.tray_host_shown = tray.host_shown();
            _tray = Some(tray);
        }
        let _ = rune::set_app_icon_choice(rune::AppIcon::Image(
            basepass_theme::brand::APP_ICON_PNG.to_vec(),
        ));
        build_app(state).keep_running().run();
    } else {
        build_app(state).run();
    }
}
