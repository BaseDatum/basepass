// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UniFFI bindings facade for iOS and Android BasePass hosts and OS extensions.
//!
//! Exposes a Rune-free, memory-bounded Rust API to Swift (`ASCredentialProviderViewController`)
//! and Kotlin (`AutofillService` and `CredentialProviderService`) targets via `uniffi` 0.31,
//! matching Private Base's mobile SDK binding contract.

uniffi::setup_scaffolding!();

/// Return the compiled `basepass-ffi` crate version string for host binding diagnostics.
#[uniffi::export]
#[must_use]
pub fn basepass_ffi_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}
