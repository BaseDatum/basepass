// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Multi-method vault unlock, Argon2id KDF target profiles, desktop OS adapters,
//! and M22 Passkey PRF double-ceremony + 90-day self-test orchestration (Seam W2-S2).

pub(crate) mod adapters;
mod controller;
mod error;
mod pin;
mod pin_tracker;

#[cfg(target_os = "macos")]
pub use adapters::ThrowawayFileKeystore;
#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]
pub use adapters::fido2_prf_authenticator;
pub use adapters::{
    DesktopAdapterBundle, ENV_ARXIPH_KEYSTORE, KdfTargetProfile, KeystoreBackendStatus,
    KeystoreSelection, desktop_adapters, desktop_adapters_for_selection,
    is_throwaway_keychain_configured, keystore_selection_from_env, parse_keystore_selection,
    resolve_override_keystore, resolve_quickstart_keystore, resolve_quickstart_keystore_for,
};
pub use controller::{PasskeySelfTestStatus, UnlockController};
pub use error::UnlockError;
pub use pin::{
    MAX_PIN_ATTEMPTS, MAX_PIN_DIGITS, MIN_PIN_DIGITS, PIN_GATE_ID, PinAttemptTracker, PinKeyGate,
    resolve_pin_keystore, validate_pin,
};
