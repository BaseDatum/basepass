// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Multi-method vault unlock, Argon2id KDF target profiles, desktop OS adapters,
//! and M22 Passkey PRF double-ceremony + 90-day self-test orchestration (Seam W2-S2).

mod adapters;
mod controller;
mod error;

#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]
pub use adapters::fido2_prf_authenticator;
pub use adapters::{
    DesktopAdapterBundle, KdfTargetProfile, KeystoreBackendStatus, desktop_adapters,
};
pub use controller::{PasskeySelfTestStatus, UnlockController};
pub use error::UnlockError;
