// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Rune GUI application shell, Faience Eclipse lock screen, 3-pane vault workspace,
//! Resend-style secret wells, and BP-48 Agent Seats + Audit Trail views.
//!
//! All storage, cryptographic KDF, unlock, Watchtower, and Private Base agent-seat I/O runs on a
//! dedicated background Tokio worker (`worker::VaultWorkerHandle`) bridged via `rune::Waker`, so
//! the UI frame loop performs zero blocking I/O and returns `false` from `poll()` at rest.

#![forbid(unsafe_code)]

use std::cell::RefCell;

use arxiph_theme::fonts;
use rune::{App, AppSpec, Cx, El, Key, KeyEvent, PowerEvent, Tx, Waker};

pub mod config;
pub mod contacts_dispatch;
pub mod contacts_scenes;
pub mod contacts_state;
pub mod contacts_strings;
pub mod contacts_worker;
mod contacts_worker_share;
pub mod desktop;
pub mod desktop_scanner;
pub mod desktop_state;
pub mod desktop_updater;
pub mod feature_views_state;
pub mod feature_views_worker;
pub mod folders_state;
pub mod invite_scan_state;
pub mod logging;
pub mod mobile_bridge;
pub mod onboarding_state;
pub mod responsive_state;
pub mod resume_state;
pub mod settings_store;
pub mod state;
pub mod views;
pub mod views_state;
pub mod views_worker;
pub mod worker;

pub use config::{
    DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_PRIVATEBASE_APP_ID,
    ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION,
    ENV_PRIVATEBASE_RELAY_URL, ENV_PRIVATEBASE_VD_ADDR, PrivateBaseClientConfig,
    PrivateBaseProjectConfig,
};
pub use onboarding_state::{OnboardingStage, OnboardingState, OnboardingStep};
pub use state::{
    AppState, LockedState, NavSection, SettingsSection, ThemePreference, VaultSession,
    ZeroizingVaultState,
};

/// Default logical desktop window dimensions in points.
pub const DEFAULT_WINDOW_SIZE: (f32, f32) = (1180.0, 740.0);

/// Minimum logical window dimensions in points (supports Compact phone >= 320 pt up to desktop).
pub const MIN_WINDOW_SIZE: (f32, f32) = (320.0, 480.0);

thread_local! {
    /// One-shot slot allowing `build_app_spec(initial)` to satisfy `AppSpec::init: fn() -> AppState`
    /// when a caller constructs a `Runtime` directly from the returned `AppSpec`.
    static PENDING_INITIAL_STATE: RefCell<Option<AppState>> = const { RefCell::new(None) };
}

fn take_pending_or_default() -> AppState {
    PENDING_INITIAL_STATE.with(|slot| slot.borrow_mut().take().unwrap_or_default())
}

fn setup_app(state: &mut AppState, waker: Waker) {
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    desktop_scanner::set_waker(waker.clone());
    desktop_updater::set_waker(waker.clone());
    state.attach_waker(waker);
}

fn poll_app(state: &mut AppState, now: f64, tx: &mut Tx) -> bool {
    let changed = state.poll(now, tx);
    let updated = desktop_updater::poll(state, tx);
    desktop_scanner::poll(state) || changed || updated
}

/// Global capture-phase keymap (Rune step 2, before focused `TextEdit` consumes keys).
///
/// Handles:
/// - `Cmd/Ctrl + L`: immediate zeroizing lock even while typing inside a field.
/// - `Cmd/Ctrl + ,`: open unified Settings (`NavSection::Settings`) when unlocked (in `desktop`).
/// - `Cmd/Ctrl + F` / `Cmd/Ctrl + K`: focus the workspace search bar when unlocked.
/// - `Cmd/Ctrl + G`: open standalone Password Generator (`NavSection::Generator`) when unlocked.
/// - `Escape`: dismiss open Recovery Kit / Grant Agent Seat dialogs or cancel detail edits.
fn on_key_capture(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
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

    // The camera scanner panel closes on Escape everywhere, onboarding included.
    if ev.key == Key::Escape && state.desktop.camera_scan.open {
        desktop_scanner::cancel_scan(state, tx);
        return true;
    }

    if state.session.is_onboarding() {
        // During guided onboarding, block Escape from dismissing mandatory steps (especially
        // Recovery Kit confirmation) and block desktop workspace shortcuts. Only allow CTAP
        // prompt dismissal if a hardware security key prompt is open on Step 5.
        if state.desktop.ctap_prompt.is_some() && crate::desktop::handle_capture_key(state, ev, tx)
        {
            return true;
        }
        if ev.key == Key::Escape {
            return true;
        }
        return false;
    }

    if crate::desktop::handle_capture_key(state, ev, tx) {
        return true;
    }

    if primary
        && !ev.mods.alt
        && !ev.mods.shift
        && matches!(ev.key, Key::Text(ref t) if t.eq_ignore_ascii_case("f") || t.eq_ignore_ascii_case("k"))
        && state.session.is_unlocked()
    {
        state.responsive.mobile_search_open = true;
        tx.focus("workspace/search", true);
        tx.focus_when_shown("workspace/search", true);
        return true;
    }

    if primary
        && !ev.mods.alt
        && !ev.mods.shift
        && matches!(ev.key, Key::Text(ref t) if t.eq_ignore_ascii_case("g"))
        && state.session.is_unlocked()
        && !state.desktop.quick_access.open
        && !state.desktop.security.settings_modal_open
    {
        state.select_nav(NavSection::Generator);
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
            if unlocked.create_item_picker_open {
                unlocked.create_item_picker_open = false;
                return true;
            }
            if unlocked.security_prompt.is_open() {
                unlocked.security_prompt.clear_and_close();
                return true;
            }
            if crate::contacts_dispatch::dismiss_open_overlay(unlocked) {
                return true;
            }
            if crate::feature_views_state::dismiss_open_overlay(unlocked) {
                return true;
            }
            if crate::views_state::dismiss_open_overlay(unlocked) {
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

/// Unhandled key fallback (Rune step 13, when no text field holds focus).
fn on_key_fallback(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if tx.text_focused() {
        return false;
    }
    if ev.key == Key::Text("/".to_owned()) && state.session.is_unlocked() {
        tx.focus("workspace/search", true);
        return true;
    }
    false
}

/// System power & screen-lock handler: immediately locks and zeroizes the vault on sleep,
/// screen lock, or console session switch.
pub fn handle_power_event(state: &mut AppState, event: PowerEvent, tx: &mut Tx) {
    state.handle_power_event(event, tx);
}

/// Root Rune view entry point for Arxiph (frozen Seam W2-S6).
#[must_use]
pub fn view(state: &AppState, cx: &mut Cx<AppState>) -> El {
    views::view(state, cx)
}

/// Construct the baseline stateless [`AppSpec`] configured with Arxiph fonts, families, scenes,
/// `setup`, `poll`, and `on_key`.
fn base_app_spec(init: fn() -> AppState) -> AppSpec<AppState> {
    AppSpec {
        min_size: Some(MIN_WINDOW_SIZE),
        scenes: state::SCENES,
        fonts: fonts::FONTS,
        families: fonts::FAMILIES,
        setup: Some(setup_app),
        poll: Some(poll_app),
        on_key: Some(on_key_fallback),
        ..AppSpec::new("Arxiph", DEFAULT_WINDOW_SIZE, init, view)
    }
}

/// Build an [`AppSpec<AppState>`] seeded with `initial` (frozen Seam W2-S6).
///
/// Configures the bundled WOFF2 fonts (`Inter`, `Space Grotesk`, `JetBrains Mono`), named headless
/// verification scenes (`lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`,
/// `workspace-contrast`, `workspace-10k`, `workspace-seats`, `workspace-audit`), waker setup,
/// and zero-idle `poll`.
#[must_use]
pub fn build_app_spec(initial: AppState) -> AppSpec<AppState> {
    PENDING_INITIAL_STATE.with(|slot| {
        *slot.borrow_mut() = Some(initial);
    });
    base_app_spec(take_pending_or_default)
}

/// Build the configured [`App<AppState>`] ready for `.run()` or `.headless_runtime(...)`
/// (frozen Seam W2-S6).
///
/// Enables:
/// - `strict_keys(true)` so duplicate sibling keys panic immediately in tests and debug builds.
/// - `exclude_from_capture(true)` for native screenshot/recording protection where supported.
/// - `on_power(handle_power_event)` for immediate zeroizing lock on sleep/screen-lock.
/// - `on_key_capture(on_key_capture)` for `Cmd/Ctrl+L` lock, `Cmd/Ctrl+F` search, and `Escape`.
/// - `family_features(fonts::MONO_FAMILY, fonts::SECRET_FEATURES)` for slashed-zero tabular mono.
#[must_use]
pub fn build_app(initial: AppState) -> App<AppState> {
    let quick_accel = initial.desktop.shortcuts.quick_access_accelerator.clone();
    let lock_accel = initial.desktop.shortcuts.lock_accelerator.clone();
    let initial_exclude = initial.desktop.security.exclude_from_capture;
    let spec = base_app_spec(AppState::default);
    let app = App::new(spec)
        .with_state(initial)
        .strict_keys(true)
        .exclude_from_capture(initial_exclude)
        .on_power(handle_power_event)
        .on_key_capture(on_key_capture)
        .family_features(fonts::MONO_FAMILY, fonts::SECRET_FEATURES);
    crate::desktop::configure_app_desktop_shell_with_shortcuts(app, &quick_accel, &lock_accel)
}

/// Resolve the personal vault database path every app subsystem must use (vault, settings,
/// Travel Mode manifest, logs):
/// 1. Host-configured path via [`mobile_bridge::configured_vault_path`] (iOS App Group
///    `group.com.arxiph/Vaults/Personal.sqlite3` or the app's Application Support fallback),
/// 2. `ARXIPH_DATA_DIR/personal.db` (throwaway testing),
/// 3. [`arxiph_platform::default_personal_vault_path()`] (desktop only; on a phone it points
///    outside the sandbox's writable containers, so mobile hosts must register hooks first).
#[must_use]
pub fn resolve_mobile_vault_path() -> std::path::PathBuf {
    if let Some(host_path) = mobile_bridge::configured_vault_path() {
        return host_path;
    }
    if let Ok(dir) = std::env::var("ARXIPH_DATA_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed).join("personal.db");
        }
    }
    arxiph_platform::default_personal_vault_path()
}

fn append_vault_suffix(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

fn vault_path_in_use(path: &std::path::Path) -> bool {
    if path.exists() || privatebase::sync_engine::app_lock::envelope_path_for(path).exists() {
        return true;
    }
    const SIDECARS: &[&str] = &["-wal", "-shm", "-journal", ".privatebase-account.json"];
    SIDECARS
        .iter()
        .any(|suffix| append_vault_suffix(path, suffix).exists())
}

/// Choose a non-colliding vault path starting from `default_path`.
///
/// Returns `default_path` itself when no vault database or sidecar exists there yet. When a file
/// already occupies `default_path` (for example, joining another account from Settings while a
/// personal vault is already open), picks the first free numbered sibling in the same directory
/// (`personal-2.db`, `personal-3.db`, … or `Personal-2.sqlite3`, …) so an existing vault is never
/// silently overwritten.
#[must_use]
pub fn next_available_vault_path(default_path: &std::path::Path) -> std::path::PathBuf {
    if !vault_path_in_use(default_path) {
        return default_path.to_path_buf();
    }
    let parent = default_path.parent();
    let stem = default_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("personal");
    let ext = default_path
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty());

    let mut attempt = 2_u32;
    loop {
        let name = match ext {
            Some(ext) => format!("{stem}-{attempt}.{ext}"),
            None => format!("{stem}-{attempt}"),
        };
        let candidate = match parent {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join(&name),
            _ => std::path::PathBuf::from(&name),
        };
        if !vault_path_in_use(&candidate) || attempt == u32::MAX {
            return candidate;
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Resolve the default local vault path for joining an account (Settings > Sync & Devices
/// **Scan Device Invite**, **Scan LAN Pairing QR**, **Join with Clipboard Invite**, and **Join
/// with Clipboard Code**).
///
/// Reuses [`resolve_mobile_vault_path`] (host container path on mobile, `ARXIPH_DATA_DIR/personal.db`
/// when overridden, or [`arxiph_platform::default_personal_vault_path`] on desktop) and picks the
/// next non-colliding numbered sibling in the same directory if a vault already exists there.
#[must_use]
pub fn resolve_join_vault_path() -> std::path::PathBuf {
    next_available_vault_path(&resolve_mobile_vault_path())
}

/// Prepare live [`AppState`] for mobile interactive launch backed by a real
/// [`worker::VaultWorkerHandle`] (`VaultProfile::Mobile`), enforcing the Wave-13 onboarding
/// invariant synchronously before Frame 1 so a fresh install NEVER opens unlocked.
#[must_use]
pub fn prepare_mobile_live_state(db_path: std::path::PathBuf) -> AppState {
    let mut state = AppState::default();
    let persisted =
        settings_store::load_persisted_settings(&settings_store::default_settings_path());
    state = state.with_client_config(PrivateBaseClientConfig::from_env());
    persisted.apply_to_app_state_for_vault(&mut state, Some(&db_path));

    // Synchronously probe onboarding stage before Frame 1 so a fresh vault ALWAYS starts on
    // Wave-13 Onboarding Step 1 (Welcome) and NEVER opens unlocked or skips master password setup.
    let initial_stage = onboarding_state::vault_initial_onboarding_stage(&db_path);
    match initial_stage {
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
            if let Some(locked) = state.locked_mut() {
                locked.is_first_run = false;
                locked.pending_recovery_kit_resume = false;
            }
        }
    }

    match worker::VaultWorkerHandle::spawn(state.inbox.clone()) {
        Ok(worker) => {
            mobile_bridge::register_active_worker(worker.clone());
            if state.desktop.security.recovery_platform_key_opt_in {
                let _ = worker
                    .send(worker::WorkerCommand::SetRecoveryPlatformKeyOptIn { enabled: true });
            }
            let _ = worker.send(worker::WorkerCommand::OpenVault {
                path: db_path,
                vault_name: state.vault_name.clone(),
                profile: arxiph_store::VaultProfile::Mobile,
                client_config: state.client_config.clone(),
            });
            if state.onboarding_stage != OnboardingStage::NotStarted {
                let _ = worker.send(worker::WorkerCommand::ApplyLockConfig {
                    idle_secs: state.desktop.security.auto_lock_idle_secs,
                    enabled: state.desktop.security.auto_lock_enabled,
                    lock_on_sleep: state.desktop.security.lock_on_sleep,
                    lock_on_screen_lock: state.desktop.security.lock_on_screen_lock,
                });
            }
            state.attach_worker(worker);
        }
        Err(err) => {
            // Never silently fall back to demo_vault_state or an unlocked vault when worker
            // startup fails.
            state.session = VaultSession::Locked(LockedState::default());
            if let Some(locked) = state.locked_mut() {
                locked.worker_startup_error = Some(format!(
                    "Failed to start Arxiph mobile vault worker: {err}. Verify local storage permissions and retry."
                ));
            }
        }
    }

    state
}

/// Build the configured mobile [`App<AppState>`] using the shared `arxiph_app` Rune root view,
/// Wave-13 onboarding flow, responsive phone/tablet layout, and `VaultProfile::Mobile` worker.
///
/// Used identically by both the iOS device/simulator embedded `RuneView` host (`arxiph-ios-host`)
/// and the standalone `arxiph-ios-sim` binary.
#[must_use]
pub fn build_mobile_app(initial: AppState) -> App<AppState> {
    let initial_exclude = initial.desktop.security.exclude_from_capture;
    let mut spec = base_app_spec(AppState::default);
    spec.size = responsive_state::PHONE_VIEWPORT_SIZE;
    App::new(spec)
        .with_state(initial)
        .strict_keys(true)
        .exclude_from_capture(initial_exclude)
        .on_power(handle_power_event)
        .on_key_capture(on_key_capture)
        .family_features(fonts::MONO_FAMILY, fonts::SECRET_FEATURES)
}
