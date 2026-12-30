// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Phone-viewport (`390×844`) Rune launch binary for CiphArx (`G16` / Wave 10 §5.C).
//!
//! Launches the real [`cipharx_app::views::view`] shell backed by [`AppState`] and
//! [`VaultWorkerHandle`] (`VaultProfile::Mobile`) rather than a hardcoded demo stub.
//!
//! - **Deterministic simulator & headless verification:** honors `CIPHARX_LAUNCH_SCENE` or
//!   `SCENE` (matching any entry in [`cipharx_app::state::SCENES`], e.g.
//!   `"responsive-phone-list"`, `"responsive-phone-detail"`, `"responsive-phone-generator"`,
//!   `"responsive-phone-watchtower"`, `"responsive-phone-settings"`, `"lock-dark"`,
//!   `"lock-light"`), as well as Rune's built-in `--scene` / `--tree` / `--snap` flags.
//!   Scene and headless runs stay strictly in-memory with zero background threads, zero
//!   filesystem I/O, and zero OS keychain access.
//! - **Interactive launches:** hardens the process, loads [`PrivateBaseClientConfig::from_env`],
//!   resolves `CIPHARX_DATA_DIR/personal.db` (or the platform default personal vault path),
//!   and spawns [`VaultWorkerHandle`] with [`VaultProfile::Mobile`]. If worker startup fails,
//!   surfaces the real error on the lock screen (`LockedState::worker_startup_error`) and never
//!   silently falls back to a demo vault (`G03`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use cipharx_app::responsive_state::{LayoutClass, PHONE_VIEWPORT_SIZE};
use cipharx_app::state::SCENES;
use cipharx_app::worker::{VaultWorkerHandle, WorkerCommand};
use cipharx_app::{AppState, PrivateBaseClientConfig, build_app_spec, handle_power_event};
use cipharx_store::VaultProfile;
use cipharx_theme::fonts;
use rune::{App, Key, KeyEvent, Tx};

/// Primary environment variable selecting a deterministic launch scene.
const ENV_LAUNCH_SCENE: &str = "CIPHARX_LAUNCH_SCENE";

/// Shorthand environment variable selecting a deterministic launch scene (`W10-CONTRACT` §5.C).
const ENV_SCENE_SHORT: &str = "SCENE";

/// Optional isolated vault data directory override (throwaway testing / Contract §1.1).
const ENV_DATA_DIR: &str = "CIPHARX_DATA_DIR";

/// Resolve the configured launch scene name from `CIPHARX_LAUNCH_SCENE` or `SCENE`, if any.
fn configured_launch_scene() -> Option<String> {
    configured_launch_scene_with(|key| std::env::var(key).ok())
}

fn configured_launch_scene_with<F>(mut lookup: F) -> Option<String>
where
    F: FnMut(&str) -> Option<String>,
{
    [ENV_LAUNCH_SCENE, ENV_SCENE_SHORT]
        .into_iter()
        .filter_map(|key| lookup(key))
        .map(|value| value.trim().to_owned())
        .find(|value| !value.is_empty())
}

/// Apply a named scene initializer from [`SCENES`] onto `state`.
///
/// Returns `true` if `name` matched a registered scene (case-insensitively).
fn apply_named_scene(state: &mut AppState, name: &str) -> bool {
    let trimmed = name.trim();
    if let Some((_, init_scene)) = SCENES
        .iter()
        .find(|(scene_name, _)| scene_name.eq_ignore_ascii_case(trimmed))
    {
        init_scene(state);
        return true;
    }
    false
}

/// Resolve the mobile personal vault database path, honoring `CIPHARX_DATA_DIR` for throwaway runs.
fn resolve_mobile_vault_path() -> PathBuf {
    if let Ok(dir) = std::env::var(ENV_DATA_DIR) {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("personal.db");
        }
    }
    cipharx_platform::default_personal_vault_path()
}

/// Capture-phase key handler for phone simulator launches (Cmd/Ctrl+L immediate lock + Escape
/// dismissal of responsive drawers, sheets, and modals).
fn on_mobile_key_capture(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let primary = ev.mods.primary();

    if primary
        && !ev.mods.alt
        && !ev.mods.shift
        && matches!(ev.key, Key::Text(ref t) if t.eq_ignore_ascii_case("l"))
        && state.session.is_unlocked()
    {
        state.lock(tx);
        return true;
    }

    if ev.key == Key::Escape {
        if state.responsive.dismiss_overlays() {
            return true;
        }
        if let Some(locked) = state.locked_mut()
            && locked.recovery_modal.open
        {
            locked.recovery_modal.clear_and_close();
            return true;
        }
        if let Some(unlocked) = state.unlocked_mut() {
            if cipharx_app::feature_views_state::dismiss_open_overlay(unlocked) {
                return true;
            }
            if cipharx_app::views_state::dismiss_open_overlay(unlocked) {
                return true;
            }
            if unlocked.create_item_picker_open {
                unlocked.create_item_picker_open = false;
                return true;
            }
            if unlocked.seat_modal.open {
                unlocked.seat_modal.reset();
                return true;
            }
        }
        if state.unlocked().is_some_and(|u| u.detail_draft.editing) {
            state.cancel_detail_edit(tx);
            return true;
        }
    }

    false
}

/// Build the configured phone-sized [`App<AppState>`] using the real `cipharx_app` root view and
/// scene table (`PHONE_VIEWPORT_SIZE` = `390×844`).
fn build_phone_app(initial: AppState) -> App<AppState> {
    let initial_exclude = initial.desktop.security.exclude_from_capture;
    let mut spec = build_app_spec(initial);
    spec.size = PHONE_VIEWPORT_SIZE;
    App::new(spec)
        .strict_keys(true)
        .exclude_from_capture(initial_exclude)
        .on_power(handle_power_event)
        .on_key_capture(on_mobile_key_capture)
        .family_features(fonts::MONO_FAMILY, fonts::SECRET_FEATURES)
}

fn main() {
    let _hardening = cipharx_platform::hardening::harden_current_process();

    let mut state = AppState::default();
    let launch_scene = configured_launch_scene();
    let is_headless = rune::is_headless() || cipharx_app::desktop::is_headless_cli_invocation();

    if let Some(scene_name) = launch_scene.as_deref() {
        // Explicit deterministic simulator scene check: stay strictly in-memory with zero
        // worker threads, disk I/O, or keychain access.
        if !apply_named_scene(&mut state, scene_name) {
            state.responsive.forced_class = Some(LayoutClass::Compact);
            if let Some(locked) = state.locked_mut() {
                locked.worker_startup_error = Some(format!(
                    "Unknown launch scene '{scene_name}'. Pass a registered scene name via {ENV_LAUNCH_SCENE} or {ENV_SCENE_SHORT}."
                ));
            }
        }
        build_phone_app(state).run();
        return;
    }

    if is_headless {
        // Headless `--scene` / `--tree` / `--snap` audits: keep zero background threads and zero
        // filesystem/keychain side effects.
        build_phone_app(state).run();
        return;
    }

    // Live interactive phone launch backed by the real Private Base vault worker.
    state = state.with_client_config(PrivateBaseClientConfig::from_env());

    match VaultWorkerHandle::spawn(state.inbox.clone()) {
        Ok(worker) => {
            let db_path = resolve_mobile_vault_path();
            let _ = worker.send(WorkerCommand::OpenVault {
                path: db_path,
                vault_name: state.vault_name.clone(),
                profile: VaultProfile::Mobile,
                client_config: state.client_config.clone(),
            });
            state.attach_worker(worker);
        }
        Err(err) => {
            // G03: Never silently fall back to demo_vault_state when real worker startup fails.
            if let Some(locked) = state.locked_mut() {
                locked.worker_startup_error = Some(format!(
                    "Failed to start CiphArx mobile vault worker: {err}. Verify local storage permissions and retry."
                ));
            }
        }
    }

    build_phone_app(state).run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_scene_prefers_cipharx_launch_scene_over_scene() {
        let resolved = configured_launch_scene_with(|k| match k {
            ENV_LAUNCH_SCENE => Some("responsive-phone-watchtower".to_owned()),
            ENV_SCENE_SHORT => Some("lock-dark".to_owned()),
            _ => None,
        });
        assert_eq!(resolved.as_deref(), Some("responsive-phone-watchtower"));
    }

    #[test]
    fn launch_scene_falls_back_to_short_scene_env() {
        let resolved = configured_launch_scene_with(|k| match k {
            ENV_SCENE_SHORT => Some(" responsive-phone-list ".to_owned()),
            _ => None,
        });
        assert_eq!(resolved.as_deref(), Some("responsive-phone-list"));
    }

    #[test]
    fn apply_named_scene_recognizes_registered_phone_scenes() {
        let mut state = AppState::default();
        assert!(apply_named_scene(&mut state, "responsive-phone-list"));
        assert!(state.session.is_unlocked());
        assert!(!apply_named_scene(&mut state, "nonexistent-scene"));
    }
}
