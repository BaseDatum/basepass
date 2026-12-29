// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! WebAssembly core for the BasePass browser extension.
//!
//! Packages `basepass-core` and `basepass-crypto` for `wasm32-unknown-unknown` targets
//! without pulling any Rune UI dependencies, keeping extension service-worker load times
//! and binary footprint small for Chromium, Firefox, and Safari Web Extensions.

#![forbid(unsafe_code)]

use basepass_core::ItemKind;
use basepass_crypto::keyed_domain_digest;

/// Return the compiled `basepass-wasm` crate version string.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn basepass_wasm_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Compute a domain-separated BLAKE3 digest for browser extension callers.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn digest_for_context(context: &str, data: &[u8]) -> Vec<u8> {
    keyed_domain_digest(context, data).to_vec()
}

/// Report the canonical count of supported [`ItemKind`] categories.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn supported_item_kind_count() -> usize {
    let all = [
        ItemKind::Login,
        ItemKind::Passkey,
        ItemKind::Totp,
        ItemKind::SshKey,
        ItemKind::SecureNote,
        ItemKind::Card,
        ItemKind::Identity,
    ];
    all.len()
}
