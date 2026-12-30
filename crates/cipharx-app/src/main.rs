// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform GPU graphical application binary for CiphArx built on `anomalyco/rune`.
//!
//! Hardens the process against core dumps and debugger attachment on startup, spawns the
//! off-UI-thread vault worker on interactive launches (staying purely in-memory when running
//! headless `--scene` / `--tree` / `--snap` audits), and runs `cipharx_app::build_app`.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use cipharx_app::desktop::tray::DesktopTrayHandle;
use cipharx_app::desktop_state::{
    DEFAULT_LOCK_SHORTCUT, DEFAULT_QUICK_ACCESS_SHORTCUT, DesktopCommand,
};
use cipharx_app::worker::{VaultWorkerHandle, WorkerCommand};
use cipharx_app::{AppState, PrivateBaseClientConfig, build_app};
use cipharx_store::VaultProfile;

/// Resolve the default per-user data directory for CiphArx, performing a one-time migration from
/// any legacy BasePass vault directory if present.
fn default_personal_vault_path() -> PathBuf {
    cipharx_platform::migration::default_personal_vault_path_with_migration()
}

fn main() {
    // Apply OS process hardening (disable core dumps / ptrace where supported) before any secret
    // material enters process memory.
    let _hardening = cipharx_platform::hardening::harden_current_process();

    let mut state = AppState::default();

    let mut _tray: Option<DesktopTrayHandle> = None;

    // Keep `--scene ... --tree ... --snap ...` headless audits deterministic with zero background
    // threads, OS app-icon mutations, or filesystem/socket side effects; load env-overridable
    // client config and spawn the dedicated Tokio worker + native system tray + local X-Wing IPC
    // server on live GUI launches.
    if !rune::is_headless() && !cipharx_app::desktop::is_headless_cli_invocation() {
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
            cipharx_theme::brand::APP_ICON_PNG.to_vec(),
        ));
        build_app(state).keep_running().run();
    } else {
        build_app(state).run();
    }
}
