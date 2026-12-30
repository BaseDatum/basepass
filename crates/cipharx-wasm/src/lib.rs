// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! WebAssembly core for the CiphArx browser extension and Send/Request web viewers.
//!
//! Packages `cipharx-core`, `cipharx-crypto`, `cipharx-ipc`, offline `cipharx-watchtower`,
//! and Private Base `link-core` for both native unit tests and `wasm32-unknown-unknown` targets
//! without pulling any Rune UI dependencies, keeping extension service-worker load times and
//! binary footprint small for Chromium, Firefox, and Safari Web Extensions.
//!
//! Enable the optional `standalone-sync` Cargo feature to bridge directly into
//! `privatebase-wasm` for browser Standalone Mode IndexedDB/OPFS sync and M22 passkey PRF unlock.

#![forbid(unsafe_code)]

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use cipharx_core::ItemType;
use cipharx_crypto::keyed_domain_digest;
use zeroize::Zeroizing;

pub mod crypto;
pub mod ipc_client;
pub mod passkey;
#[cfg(feature = "standalone-sync")]
pub mod standalone;
pub mod tools;
pub mod uri;
pub mod viewer;

pub use crypto::{
    open_item_payload, seal_item_payload, verify_hybrid_signature,
    verify_hybrid_signature_with_context, wrap_for_recipient_xwing,
};
pub use ipc_client::{WasmIpcClient, decode_wire_frame, encode_wire_frame};
pub use passkey::{
    WasmGetAssertionRequest, WasmGetAssertionResponse, WasmMakeCredentialRequest,
    WasmMakeCredentialResponse, passkey_get_assertion_json, passkey_make_credential_json,
};
#[cfg(feature = "standalone-sync")]
pub use standalone::{
    standalone_open_item_json, standalone_schema_ddl_json, standalone_seal_item_json,
    standalone_validate_key_mode_json, standalone_verify_passkey_prf_json,
};
pub use tools::{
    audit_items_offline_json, estimate_strength_json, generate_secret_json, totp_code_from_uri,
};
pub use uri::{is_valid_rp_id, match_uri, registrable_domain};
pub use viewer::{
    MAX_SUBMISSION_BYTES, default_link_base_url, download_send_entry_bytes,
    inspect_request_manifest_json, inspect_request_manifest_with_password_json,
    open_request_link_json, open_send_bundle_at_json, open_send_bundle_json, open_send_link_json,
    parse_link_fragment_json, seal_request_submission_from_sealed_json,
    seal_request_submission_json, submit_request_link_json,
};

/// Return the compiled `cipharx-wasm` crate version string.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn cipharx_wasm_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Compute a domain-separated BLAKE3 digest for browser extension callers.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn digest_for_context(context: &str, data: &[u8]) -> Vec<u8> {
    keyed_domain_digest(context, data).to_vec()
}

/// Report the canonical count of supported [`ItemType`] categories.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn supported_item_kind_count() -> usize {
    ItemType::ALL.len()
}

/// Read the current browser wall clock in Unix epoch milliseconds (`Date.now()`).
///
/// Exposed only on `wasm32` targets; all core cryptography and TOTP functions accept
/// explicit timestamps so they remain deterministic and testable on every platform.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
#[must_use]
pub fn browser_now_ms() -> u64 {
    let ms = js_sys::Date::now();
    if ms.is_finite() && ms >= 0.0 {
        ms as u64
    } else {
        0
    }
}

/// Decode standard or URL-safe Base64 (with or without padding) into a zeroizing buffer.
///
/// Error messages deliberately omit the input text so encoded secret keys are never echoed.
pub(crate) fn decode_b64_flexible(input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|_| "invalid base64 encoding".to_owned())?;
    Ok(Zeroizing::new(decoded))
}
