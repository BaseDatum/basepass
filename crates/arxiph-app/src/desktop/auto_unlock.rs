// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop Auto Unlock trigger and security-key PIN focus routing (macOS, Windows, Linux).
//!
//! Decides whether to start biometric or Passkey PRF unlock strictly from stored vault key-gate
//! metadata published by the background worker — never probing HID or authenticators on the
//! Rune UI thread.

use rune::Tx;

use crate::desktop::ctap_prompt;
use crate::desktop_state::CtapPromptKind;
use crate::onboarding_state::OnboardingStage;
use crate::state::{AppState, UnlockMethod};

/// Seconds after a security-key ceremony ends during which window blurs do not re-arm Auto Unlock
/// (the closing key prompt can bounce window focus; that is not the user coming back).
pub const AUTO_UNLOCK_SETTLE_SECS: f64 = 3.0;

/// Pure decision produced by [`decide_desktop_auto_unlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoUnlockAction {
    /// Leave the lock screen in password mode without starting an automatic unlock.
    None,
    /// Start OS biometric unlock (Touch ID / Windows Hello) first.
    Biometric,
    /// Start FIDO2 hardware security key (Passkey PRF) unlock asynchronously via the worker.
    Passkey,
}

/// Snapshot of UI-thread vault and lock-screen metadata used to decide desktop Auto Unlock.
///
/// Every field comes from stored vault/unlock metadata already on [`AppState`]; constructing this
/// struct performs zero I/O and never touches any hardware authenticator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoUnlockInputs {
    pub armed: bool,
    pub is_locked: bool,
    pub has_worker: bool,
    pub onboarding_complete: bool,
    pub is_first_run: bool,
    pub pending_recovery_kit_resume: bool,
    pub has_worker_startup_error: bool,
    pub recovery_modal_open: bool,
    pub unlocking: bool,
    pub biometric_available: bool,
    pub biometric_enrolled: bool,
    pub passkey_available: bool,
    pub passkey_enrolled: bool,
    pub passkey_platform_supported: bool,
    /// The main window is focused, shown, and not minimized (never hidden to the tray).
    pub window_ready: bool,
    /// A security-key ceremony is already pending in the worker.
    pub passkey_in_flight: bool,
}

/// Decide which desktop Auto Unlock path to start, if any.
///
/// Order:
/// 1. Biometric unlock when enrolled for this vault and available on the device.
/// 2. Passkey (security-key PRF) unlock when enrolled for this vault and supported on this build,
///    only while the window is focused and visible and no other ceremony is pending: a key
///    blinking for a window nobody is looking at just times out.
/// 3. Nothing otherwise (leaving the master-password field ready).
#[must_use]
pub const fn decide_desktop_auto_unlock(inputs: AutoUnlockInputs) -> AutoUnlockAction {
    if !inputs.armed
        || !inputs.is_locked
        || !inputs.has_worker
        || !inputs.onboarding_complete
        || inputs.is_first_run
        || inputs.pending_recovery_kit_resume
        || inputs.has_worker_startup_error
        || inputs.recovery_modal_open
        || inputs.unlocking
    {
        return AutoUnlockAction::None;
    }
    if inputs.biometric_enrolled && inputs.biometric_available {
        return AutoUnlockAction::Biometric;
    }
    if inputs.passkey_enrolled
        && inputs.passkey_available
        && inputs.passkey_platform_supported
        && inputs.window_ready
        && !inputs.passkey_in_flight
    {
        return AutoUnlockAction::Passkey;
    }
    AutoUnlockAction::None
}

/// Build [`AutoUnlockInputs`] from [`AppState`] without performing any I/O or authenticator probe.
#[must_use]
pub fn inputs_from_state(state: &AppState) -> AutoUnlockInputs {
    let locked = state.locked();
    AutoUnlockInputs {
        armed: state.auto_biometric_armed,
        is_locked: locked.is_some(),
        has_worker: state.worker.is_some(),
        onboarding_complete: state.onboarding_stage == OnboardingStage::Complete,
        is_first_run: locked.is_none_or(|l| l.is_first_run),
        pending_recovery_kit_resume: locked.is_none_or(|l| l.pending_recovery_kit_resume),
        has_worker_startup_error: locked.is_none_or(|l| l.worker_startup_error.is_some()),
        recovery_modal_open: locked.is_none_or(|l| l.recovery_modal.open),
        unlocking: locked.is_none_or(|l| l.unlocking),
        biometric_available: locked.is_some_and(|l| l.biometric_available),
        biometric_enrolled: state.biometric_unlock_enrolled,
        passkey_available: locked.is_some_and(|l| l.passkey_available),
        passkey_enrolled: state.passkey_unlock_enrolled,
        passkey_platform_supported: ctap_prompt::is_passkey_prf_supported_on_platform(),
        window_ready: state.desktop.window_focused
            && state.desktop.window_visible
            && !state.desktop.window_minimized,
        passkey_in_flight: state.passkey_attempt.is_some(),
    }
}

/// Move keyboard focus to the CTAP security-key PIN field once shown, only while the desktop
/// window already holds focus (never steals OS window focus).
pub fn focus_ctap_pin_if_window_focused(state: &AppState, tx: &mut Tx) {
    if state.desktop.window_focused {
        tx.focus_when_shown(ctap_prompt::CTAP_PIN_INPUT_KEY, true);
    }
}

/// Run one desktop Auto Unlock check when armed (launch or post-blur focus gain).
///
/// Consumes `auto_biometric_armed` as soon as an unlock starts so a cancelled or failed attempt
/// never loops. Returns `true` when an unlock attempt was initiated.
pub fn maybe_auto_unlock(state: &mut AppState, tx: &mut Tx) -> bool {
    match decide_desktop_auto_unlock(inputs_from_state(state)) {
        AutoUnlockAction::Biometric => {
            state.auto_biometric_armed = false;
            state.desktop.auto_unlock_rearm_on_focus = false;
            state.trigger_biometric_unlock(tx);
            true
        }
        AutoUnlockAction::Passkey => {
            state.auto_biometric_armed = false;
            state.desktop.auto_unlock_rearm_on_focus = false;
            state.start_passkey_unlock(false, tx);
            true
        }
        AutoUnlockAction::None => false,
    }
}

/// Handle a desktop window focus transition (`App::on_focus`).
///
/// - On blur (`!focused`): arms re-trigger on the next focus gain only when the vault is locked
///   and idle (`!unlocking`, no security-key ceremony pending in the worker, and not within
///   [`AUTO_UNLOCK_SETTLE_SECS`] of one ending). Ignoring blurs while an unlock is in flight or
///   just ended avoids loops when an OS biometric sheet (Touch ID / Windows Hello) or the closing
///   security-key prompt temporarily deactivates the window.
/// - On focus gain (`focused`):
///   1. If a security-key PIN prompt is open or a security-key unlock is in flight, moves keyboard
///      focus to the PIN input without stealing OS focus earlier.
///   2. If the window previously lost focus while locked and idle (or locked while unfocused),
///      re-arms and runs [`maybe_auto_unlock`] once.
///   3. If neither biometric nor passkey unlock is enrolled and nothing is focused on the password
///      lock screen, leaves/places focus on the master-password field.
pub fn handle_window_focus(state: &mut AppState, focused: bool, tx: &mut Tx) {
    if !focused {
        state.desktop.window_focused = false;
        if state.locked().is_some_and(|l| !l.unlocking)
            && state.passkey_attempt.is_none()
            && state.clock >= state.desktop.auto_unlock_settle_until
        {
            state.desktop.auto_unlock_rearm_on_focus = true;
        }
        return;
    }

    let gained_focus = !state.desktop.window_focused;
    state.desktop.window_focused = true;

    let pin_prompt_active = state
        .desktop
        .ctap_prompt
        .as_ref()
        .is_some_and(|p| matches!(p.kind, CtapPromptKind::EnterPin { .. }));
    let security_key_unlocking = state
        .locked()
        .is_some_and(|l| l.unlocking && l.unlock_method == Some(UnlockMethod::SecurityKey));
    if pin_prompt_active || security_key_unlocking {
        focus_ctap_pin_if_window_focused(state, tx);
    }

    if gained_focus && state.desktop.auto_unlock_rearm_on_focus {
        state.desktop.auto_unlock_rearm_on_focus = false;
        if state.locked().is_some_and(|l| !l.unlocking) {
            state.auto_biometric_armed = true;
            if maybe_auto_unlock(state, tx) {
                return;
            }
        }
    }

    if gained_focus
        && state.onboarding_stage == OnboardingStage::Complete
        && state.desktop.ctap_prompt.is_none()
        && let Some(locked) = state.locked()
        && !locked.unlocking
        && !locked.is_first_run
        && !locked.recovery_modal.open
        && locked.worker_startup_error.is_none()
        && !tx.text_focused()
    {
        tx.focus_when_shown("lock/password", true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready_inputs() -> AutoUnlockInputs {
        AutoUnlockInputs {
            armed: true,
            is_locked: true,
            has_worker: true,
            onboarding_complete: true,
            is_first_run: false,
            pending_recovery_kit_resume: false,
            has_worker_startup_error: false,
            recovery_modal_open: false,
            unlocking: false,
            biometric_available: true,
            biometric_enrolled: false,
            passkey_available: true,
            passkey_enrolled: false,
            passkey_platform_supported: true,
            window_ready: true,
            passkey_in_flight: false,
        }
    }

    #[test]
    fn passkey_waits_for_a_ready_window_and_never_stacks_on_a_pending_ceremony() {
        let mut inputs = ready_inputs();
        inputs.passkey_enrolled = true;
        inputs.window_ready = false;
        assert_eq!(decide_desktop_auto_unlock(inputs), AutoUnlockAction::None);
        inputs.window_ready = true;
        inputs.passkey_in_flight = true;
        assert_eq!(decide_desktop_auto_unlock(inputs), AutoUnlockAction::None);
    }

    #[test]
    fn prefers_biometrics_when_both_biometrics_and_passkey_are_enrolled() {
        let mut inputs = ready_inputs();
        inputs.biometric_enrolled = true;
        inputs.passkey_enrolled = true;
        assert_eq!(
            decide_desktop_auto_unlock(inputs),
            AutoUnlockAction::Biometric
        );
    }

    #[test]
    fn chooses_passkey_when_only_passkey_is_enrolled() {
        let mut inputs = ready_inputs();
        inputs.passkey_enrolled = true;
        assert_eq!(
            decide_desktop_auto_unlock(inputs),
            AutoUnlockAction::Passkey
        );
    }

    #[test]
    fn falls_back_to_passkey_when_biometrics_enrolled_but_unavailable_on_host() {
        let mut inputs = ready_inputs();
        inputs.biometric_enrolled = true;
        inputs.biometric_available = false;
        inputs.passkey_enrolled = true;
        assert_eq!(
            decide_desktop_auto_unlock(inputs),
            AutoUnlockAction::Passkey
        );
    }

    #[test]
    fn chooses_none_when_neither_is_enrolled_or_platform_lacks_prf() {
        assert_eq!(
            decide_desktop_auto_unlock(ready_inputs()),
            AutoUnlockAction::None
        );

        let mut inputs = ready_inputs();
        inputs.passkey_enrolled = true;
        inputs.passkey_platform_supported = false;
        assert_eq!(decide_desktop_auto_unlock(inputs), AutoUnlockAction::None);
    }

    #[test]
    fn skips_when_unlocked_disarmed_unlocking_or_blocked() {
        let mut base = ready_inputs();
        base.biometric_enrolled = true;
        base.passkey_enrolled = true;

        let mut disarmed = base;
        disarmed.armed = false;
        assert_eq!(decide_desktop_auto_unlock(disarmed), AutoUnlockAction::None);

        let mut unlocked = base;
        unlocked.is_locked = false;
        assert_eq!(decide_desktop_auto_unlock(unlocked), AutoUnlockAction::None);

        let mut in_flight = base;
        in_flight.unlocking = true;
        assert_eq!(
            decide_desktop_auto_unlock(in_flight),
            AutoUnlockAction::None
        );

        let mut modal_open = base;
        modal_open.recovery_modal_open = true;
        assert_eq!(
            decide_desktop_auto_unlock(modal_open),
            AutoUnlockAction::None
        );

        let mut workerless = base;
        workerless.has_worker = false;
        assert_eq!(
            decide_desktop_auto_unlock(workerless),
            AutoUnlockAction::None
        );
    }
}
