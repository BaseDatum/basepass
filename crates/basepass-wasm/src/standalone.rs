// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional browser Standalone Mode bridge over `privatebase-wasm` (`feature = "standalone-sync"`).
//!
//! Off by default so Paired Mode browser extensions and Send/Request web viewers remain
//! well within the `< 1.5 MiB` gzipped WASM budget. When enabled, re-exports Private Base's
//! browser key providers (`BrowserKeyProvider`, `PasskeyPrfKeyProvider`, `verify_m22_passkey_prf`,
//! `WebCryptoIndexedDbKeyProvider`) and OPFS database facade (`BrowserDatabase` on `wasm32`)
//! alongside secret-free JSON validation helpers for extension service workers.

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_arch = "wasm32")]
pub use privatebase_wasm::BrowserDatabase;
pub use privatebase_wasm::{
    BrowserKeyMode, BrowserKeyModeKind, BrowserKeyProvider, InMemoryBrowserKeyProvider,
    PasskeyPrfKeyProvider, PasskeyPrfVerification, WasmError, WebCryptoIndexedDbKeyProvider,
    build_browser_key_provider, verify_m22_passkey_prf,
};

const PRF_FINGERPRINT_CONTEXT: &str = "BasePass 2026 wasm standalone prf fingerprint v1";

fn decode_hex_32(input: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = input.trim();
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed, out.as_mut_slice())
        .map_err(|_| format!("invalid 32-byte hex encoding for {label}"))?;
    Ok(out)
}

#[derive(Serialize)]
struct PasskeyPrfVerificationReceipt {
    verified: bool,
    mode: BrowserKeyModeKind,
    prf_fingerprint_hex: String,
}

#[derive(Serialize)]
struct KeyModeValidationResult {
    valid: bool,
    mode: BrowserKeyModeKind,
}

/// Enforce Private Base's M22 passkey PRF acceptance gate across two independent WebAuthn
/// ceremonies and verify that a companion non-passkey recovery factor is configured.
///
/// Zeroizes all intermediate PRF outputs on drop and returns a secret-free verification
/// receipt containing only a domain-separated BLAKE3 fingerprint (never raw PRF bytes).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_verify_passkey_prf_json(
    first_prf_hex: &str,
    second_prf_hex: &str,
    companion_factor_configured: bool,
) -> Result<String, String> {
    let first = decode_hex_32(first_prf_hex, "first_prf_hex")?;
    let second = decode_hex_32(second_prf_hex, "second_prf_hex")?;

    let input = PasskeyPrfVerification {
        first_output: *first,
        second_output: *second,
        companion_factor_configured,
    };
    let mut verified_secret = verify_m22_passkey_prf(&input).map_err(|err| err.to_string())?;
    let fingerprint = blake3::derive_key(PRF_FINGERPRINT_CONTEXT, &verified_secret);
    verified_secret.zeroize();

    let receipt = PasskeyPrfVerificationReceipt {
        verified: true,
        mode: BrowserKeyModeKind::PasskeyPrf,
        prf_fingerprint_hex: hex::encode(&fingerprint[..16]),
    };

    serde_json::to_string(&receipt)
        .map_err(|err| format!("failed to serialize PRF verification receipt: {err}"))
}

/// Validate a JSON-encoded [`BrowserKeyMode`] configuration by constructing its
/// [`BrowserKeyProvider`] via [`build_browser_key_provider`].
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_validate_key_mode_json(key_mode_json: &str) -> Result<String, String> {
    let mode: BrowserKeyMode = serde_json::from_str(key_mode_json)
        .map_err(|err| format!("invalid BrowserKeyMode JSON ({:?})", err.classify()))?;
    let provider = build_browser_key_provider(&mode).map_err(|err| err.to_string())?;
    let out = KeyModeValidationResult {
        valid: true,
        mode: provider.mode(),
    };
    serde_json::to_string(&out)
        .map_err(|err| format!("failed to serialize key mode validation result: {err}"))
}
