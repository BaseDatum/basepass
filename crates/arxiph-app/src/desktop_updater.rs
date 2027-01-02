// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bridge between the `arxiph-update` background updater and the Rune UI.
//!
//! The updater thread publishes an `UpdateStatus`; [`poll`] copies it into
//! [`UpdateUiState`] on `AppState.desktop.update` whenever its generation moves, and the views
//! (Settings > About "Software Update", the sidebar "Restart to update" affordance) call
//! [`check_now`], [`set_auto_check`] and [`restart_to_update`]. When the update is installed the
//! status turns `Restarting` and [`poll`] locks the vault and quits; a helper relaunches the new
//! build once this process has exited.
//!
//! Updates run only in release builds (CI compiles `ARXIPH_RELEASE_VERSION` in) or when the
//! test-only `ARXIPH_UPDATE_URL` is set; other builds show [`UpdateUiPhase::Unavailable`].

use std::time::SystemTime;

use rune::{Tx, Waker};

use crate::state::AppState;

/// The version this build was released as (`ARXIPH_RELEASE_VERSION` at compile time, e.g.
/// `0.1.1-rc.1`), falling back to the crate version for local builds.
#[must_use]
pub fn app_version() -> &'static str {
    option_env!("ARXIPH_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

/// UI copy of the updater phase (mirrors `arxiph_update::updater::UpdatePhase`; kept here so
/// views compile on targets that don't link the updater).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpdateUiPhase {
    /// No updater in this build (mobile, local development build).
    #[default]
    Unavailable,
    Idle,
    Checking,
    UpToDate,
    Downloading {
        version: String,
        received: u64,
        total: u64,
    },
    Preparing {
        version: String,
    },
    Ready {
        version: String,
    },
    Installing {
        version: String,
    },
    Restarting {
        version: String,
    },
    ManualUpdate {
        version: String,
        reason: String,
    },
    Failed {
        message: String,
    },
}

/// Update state shown by the views.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateUiState {
    /// Automatic checks on launch and every 6 h (persisted; default on).
    pub auto_check: bool,
    pub phase: UpdateUiPhase,
    pub last_checked: Option<SystemTime>,
    generation: u64,
    quit_requested: bool,
}

impl Default for UpdateUiState {
    fn default() -> Self {
        Self {
            auto_check: true,
            phase: UpdateUiPhase::Unavailable,
            last_checked: None,
            generation: 0,
            quit_requested: false,
        }
    }
}

impl UpdateUiState {
    /// Version of a staged update waiting for "Restart to update".
    #[must_use]
    pub fn ready_version(&self) -> Option<&str> {
        match &self.phase {
            UpdateUiPhase::Ready { version } => Some(version),
            _ => None,
        }
    }

    /// One-line status for Settings.
    #[must_use]
    pub fn summary(&self) -> String {
        match &self.phase {
            UpdateUiPhase::Unavailable => {
                "Automatic updates are available in release builds.".to_owned()
            }
            UpdateUiPhase::Idle => "Not checked yet.".to_owned(),
            UpdateUiPhase::Checking => "Checking for updates…".to_owned(),
            UpdateUiPhase::UpToDate => "Arxiph is up to date.".to_owned(),
            UpdateUiPhase::Downloading {
                version,
                received,
                total,
            } => {
                let pct = received
                    .saturating_mul(100)
                    .checked_div(*total)
                    .unwrap_or(0);
                format!("Downloading Arxiph {version}… {pct}%")
            }
            UpdateUiPhase::Preparing { version } => format!("Verifying Arxiph {version}…"),
            UpdateUiPhase::Ready { version } => {
                format!("Arxiph {version} is ready. Restart to update.")
            }
            UpdateUiPhase::Installing { version } | UpdateUiPhase::Restarting { version } => {
                format!("Installing Arxiph {version}…")
            }
            UpdateUiPhase::ManualUpdate { version, reason } => {
                format!("Arxiph {version} is available. {reason}")
            }
            UpdateUiPhase::Failed { message } => format!("Update failed: {message}"),
        }
    }

    /// Download progress in `0.0..=1.0` while downloading.
    #[must_use]
    pub fn progress(&self) -> Option<f32> {
        match &self.phase {
            UpdateUiPhase::Downloading {
                received, total, ..
            } if *total > 0 => Some((*received as f64 / *total as f64) as f32),
            _ => None,
        }
    }

    /// A check or download is in flight (disables "Check for Updates").
    #[must_use]
    pub fn busy(&self) -> bool {
        matches!(
            self.phase,
            UpdateUiPhase::Checking
                | UpdateUiPhase::Downloading { .. }
                | UpdateUiPhase::Preparing { .. }
                | UpdateUiPhase::Installing { .. }
                | UpdateUiPhase::Restarting { .. }
        )
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub use imp::{check_now, poll, restart_to_update, set_auto_check, set_waker, start};

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod stub {
    use super::{AppState, Tx, Waker};
    /// No updater on this target.
    pub fn start(_state: &mut AppState) {}
    /// No updater on this target.
    pub fn set_waker(_waker: Waker) {}
    /// No updater on this target.
    pub fn poll(_state: &mut AppState, _tx: &mut Tx) -> bool {
        false
    }
    /// No updater on this target.
    pub fn check_now() {}
    /// No updater on this target.
    pub fn set_auto_check(_enabled: bool) {}
    /// No updater on this target.
    pub fn restart_to_update() {}
}
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub use stub::{check_now, poll, restart_to_update, set_auto_check, set_waker, start};

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod imp {
    use std::sync::{Arc, Mutex, OnceLock, PoisonError};

    use arxiph_update::updater::{URL_ENV, UpdatePhase, Updater, UpdaterConfig};

    use super::{AppState, Tx, UpdateUiPhase, Waker, app_version};

    static UPDATER: OnceLock<Updater> = OnceLock::new();
    static WAKER: Mutex<Option<Waker>> = Mutex::new(None);

    /// Rune UI waker used by the updater thread to request a `poll`.
    pub fn set_waker(waker: Waker) {
        *WAKER.lock().unwrap_or_else(PoisonError::into_inner) = Some(waker);
    }

    fn wake() {
        let waker = WAKER.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(wake) = waker {
            wake();
        }
    }

    /// Start the updater thread (interactive desktop launches only; idempotent).
    pub fn start(state: &mut AppState) {
        let release_build = option_env!("ARXIPH_RELEASE_VERSION").is_some();
        let overridden = std::env::var_os(URL_ENV).is_some_and(|v| !v.is_empty());
        if !release_build && !overridden {
            tracing::info!(target: "arxiph_update", "self-update disabled: not a release build");
            return;
        }
        if UPDATER.get().is_some() {
            return;
        }
        let work_dir = arxiph_platform::default_personal_vault_path()
            .parent()
            .map_or_else(std::env::temp_dir, std::path::Path::to_path_buf)
            .join("updates");
        let config = match UpdaterConfig::for_this_app(
            app_version(),
            work_dir,
            state.desktop.update.auto_check,
            arxiph_platform::fs_swap::exchange,
        ) {
            Ok(config) => config,
            Err(err) => {
                tracing::error!(target: "arxiph_update", error = %err, "self-update unavailable");
                return;
            }
        };
        match Updater::spawn(config, Arc::new(wake)) {
            Ok(updater) => {
                let _ = UPDATER.set(updater);
                state.desktop.update.phase = UpdateUiPhase::Idle;
            }
            Err(err) => {
                tracing::error!(target: "arxiph_update", error = %err, "could not start the updater thread");
            }
        }
    }

    /// Copy a changed updater status into the UI state; quit once the update is installed.
    pub fn poll(state: &mut AppState, tx: &mut Tx) -> bool {
        let Some(updater) = UPDATER.get() else {
            return false;
        };
        let status = updater.status();
        let ui = &mut state.desktop.update;
        if status.generation == ui.generation {
            return false;
        }
        ui.generation = status.generation;
        ui.auto_check = status.auto_check;
        ui.last_checked = status.last_checked;
        ui.phase = match status.phase {
            UpdatePhase::Idle => UpdateUiPhase::Idle,
            UpdatePhase::Checking => UpdateUiPhase::Checking,
            UpdatePhase::UpToDate => UpdateUiPhase::UpToDate,
            UpdatePhase::Downloading {
                version,
                received,
                total,
            } => UpdateUiPhase::Downloading {
                version,
                received,
                total,
            },
            UpdatePhase::Preparing { version } => UpdateUiPhase::Preparing { version },
            UpdatePhase::Ready { version } => UpdateUiPhase::Ready { version },
            UpdatePhase::Installing { version } => UpdateUiPhase::Installing { version },
            UpdatePhase::Restarting { version } => UpdateUiPhase::Restarting { version },
            UpdatePhase::ManualUpdate { version, reason } => {
                UpdateUiPhase::ManualUpdate { version, reason }
            }
            UpdatePhase::Failed { message } => UpdateUiPhase::Failed { message },
        };
        if matches!(ui.phase, UpdateUiPhase::Restarting { .. }) && !ui.quit_requested {
            ui.quit_requested = true;
            if state.session.is_unlocked() {
                state.lock(tx);
            }
            tx.quit();
        }
        true
    }

    /// Check for an update now.
    pub fn check_now() {
        if let Some(updater) = UPDATER.get() {
            updater.check_now();
        }
    }

    /// Turn automatic checks on or off in the running updater.
    pub fn set_auto_check(enabled: bool) {
        if let Some(updater) = UPDATER.get() {
            updater.set_auto_check(enabled);
        }
    }

    /// Install the staged update, then lock and quit (see [`poll`]).
    pub fn restart_to_update() {
        if let Some(updater) = UPDATER.get() {
            updater.restart_to_update();
        }
    }
}

fn scene_about(state: &mut AppState, phase: UpdateUiPhase) {
    crate::state::scene_workspace_dark(state);
    state.desktop.security.auto_lock_enabled = false;
    state.select_nav(crate::state::NavSection::Settings);
    state.set_settings_section(crate::state::SettingsSection::About);
    state.desktop.update.phase = phase;
}

/// Scene `settings-about-update-downloading`: Settings > About while an update downloads.
pub fn scene_settings_about_update_downloading(state: &mut AppState) {
    scene_about(
        state,
        UpdateUiPhase::Downloading {
            version: "0.1.2".to_owned(),
            received: 31_000_000,
            total: 52_000_000,
        },
    );
}

/// Scene `settings-about-update-ready`: a verified update is staged; Settings shows "Restart to
/// Update" and the sidebar shows the quiet "Update available" row.
pub fn scene_settings_about_update_ready(state: &mut AppState) {
    scene_about(
        state,
        UpdateUiPhase::Ready {
            version: "0.1.2".to_owned(),
        },
    );
}

/// Scene `lock-update-ready`: the floating "Restart to update" button over the lock screen.
pub fn scene_lock_update_ready(state: &mut AppState) {
    crate::state::scene_lock_dark(state);
    state.desktop.update.phase = UpdateUiPhase::Ready {
        version: "0.1.2".to_owned(),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_and_progress_follow_phase() {
        let mut ui = UpdateUiState {
            phase: UpdateUiPhase::Downloading {
                version: "0.1.1".into(),
                received: 25,
                total: 100,
            },
            ..UpdateUiState::default()
        };
        assert_eq!(ui.summary(), "Downloading Arxiph 0.1.1… 25%");
        assert_eq!(ui.progress(), Some(0.25));
        assert!(ui.busy());
        ui.phase = UpdateUiPhase::Ready {
            version: "0.1.1".into(),
        };
        assert_eq!(ui.ready_version(), Some("0.1.1"));
        assert!(!ui.busy());
    }
}
