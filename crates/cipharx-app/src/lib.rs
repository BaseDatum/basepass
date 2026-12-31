// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CiphArx Rune GUI application shell, Faience Eclipse lock screen, 3-pane vault workspace,
//! Resend-style secret wells, and BP-48 Agent Seats + Audit Trail views.
//!
//! All storage, cryptographic KDF, unlock, Watchtower, and Private Base agent-seat I/O runs on a
//! dedicated background Tokio worker (`worker::VaultWorkerHandle`) bridged via `rune::Waker`, so
//! the UI frame loop performs zero blocking I/O and returns `false` from `poll()` at rest.

#![forbid(unsafe_code)]
#![cfg(not(target_os = "ios"))]

use std::cell::RefCell;

use cipharx_theme::fonts;
use rune::{App, AppSpec, Cx, El, Key, KeyEvent, PowerEvent, Tx, Waker};

pub mod config;
pub mod desktop;
pub mod desktop_state;
pub mod feature_views_state;
pub mod feature_views_worker;
pub mod logging;
pub mod onboarding_state;
pub mod responsive_state;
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
    state.attach_waker(waker);
}

fn poll_app(state: &mut AppState, now: f64, tx: &mut Tx) -> bool {
    state.poll(now, tx)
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

/// Root Rune view entry point for CiphArx (frozen Seam W2-S6).
#[must_use]
pub fn view(state: &AppState, cx: &mut Cx<AppState>) -> El {
    views::view(state, cx)
}

/// Construct the baseline stateless [`AppSpec`] configured with CiphArx fonts, families, scenes,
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
        ..AppSpec::new("CiphArx", DEFAULT_WINDOW_SIZE, init, view)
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
