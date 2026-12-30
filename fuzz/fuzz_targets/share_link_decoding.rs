// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fuzz target covering BasePass Send / Request share-link fragment, bundle, rows document,
//! request manifest, submission sealing, and branded viewer theme decoding:
//! - `basepass_wasm::viewer::{parse_link_fragment_json, open_send_bundle_at_json,
//!   inspect_request_manifest_with_password_json, seal_request_submission_json}`
//! - `link_core::{decode_link_url, decode_rows_document, validate_theme}`
//!
//! Asserts zero panics and zero leakage of bearer link secrets in metadata JSON or error
//! strings.

#![no_main]

use arbitrary::Unstructured;
use basepass_wasm::viewer::{
    inspect_request_manifest_with_password_json, open_send_bundle_at_json,
    parse_link_fragment_json, seal_request_submission_json,
};
use libfuzzer_sys::fuzz_target;
use link_core::{decode_link_url, decode_rows_document, validate_theme};

/// Fixed timestamp for deterministic expiry checks during fuzzing.
const FUZZ_NOW_MS: u64 = 1_767_052_800_000;
const FUZZ_NOW_SECS: u64 = 1_767_052_800;

/// Cap fuzz inputs at 128 KiB so JSON/postcard parsing stays fast.
const MAX_FUZZ_LINK_BYTES: usize = 128 * 1024;

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0F)] as char);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > MAX_FUZZ_LINK_BYTES + 1 {
        return;
    }

    let mode = data[0] % 6;
    let body = &data[1..];

    match mode {
        0 => {
            // Link URL & `#1...` fragment decoding + bearer-secret non-leak invariant.
            let candidate = std::str::from_utf8(body)
                .map(std::borrow::Cow::Borrowed)
                .unwrap_or_else(|_| String::from_utf8_lossy(body));

            let decoded_secret_hex = decode_link_url(candidate.as_ref())
                .ok()
                .map(|frag| bytes_to_lower_hex(frag.secret().as_bytes()));

            match parse_link_fragment_json(candidate.as_ref()) {
                Ok(meta_json) => {
                    if let Some(ref secret_hex) = decoded_secret_hex {
                        assert!(
                            !meta_json.contains(secret_hex),
                            "parse_link_fragment_json leaked 32-byte bearer secret in output"
                        );
                    }
                }
                Err(err_msg) => {
                    if let Some(ref secret_hex) = decoded_secret_hex {
                        assert!(
                            !err_msg.contains(secret_hex),
                            "parse_link_fragment_json leaked 32-byte bearer secret in error"
                        );
                    }
                }
            }
        }
        1 => {
            // Send bundle opening (`open_send_bundle_at_json`).
            // Uses `password: None` (and empty `Some("")` on odd bytes) to exercise both
            // non-password decryption and `PasswordRequired` rejection without triggering
            // 64 MiB Argon2id KDF on every mutated password-flagged seed.
            let mut u = Unstructured::new(body);
            let fragment: &str = u.arbitrary().unwrap_or("");
            let manifest_bytes: &[u8] = u.arbitrary().unwrap_or(&[]);
            let rows_bytes: &[u8] = u.arbitrary().unwrap_or(&[]);
            let empty_pw = if body.first().copied().unwrap_or(0) & 1 == 1 {
                Some(String::new())
            } else {
                None
            };
            let _ = open_send_bundle_at_json(
                fragment,
                manifest_bytes,
                rows_bytes,
                empty_pw,
                FUZZ_NOW_MS,
            );
        }
        2 => {
            // Request manifest inspection (`inspect_request_manifest_with_password_json`).
            let mut u = Unstructured::new(body);
            let fragment: &str = u.arbitrary().unwrap_or("");
            let manifest_bytes: &[u8] = u.arbitrary().unwrap_or(&[]);
            let empty_pw = if body.first().copied().unwrap_or(0) & 1 == 1 {
                Some(String::new())
            } else {
                None
            };
            let _ = inspect_request_manifest_with_password_json(fragment, manifest_bytes, empty_pw);
        }
        3 => {
            // Request submission sealing (`seal_request_submission_json`).
            let mut u = Unstructured::new(body);
            let manifest_bytes: &[u8] = u.arbitrary().unwrap_or(&[]);
            let answers_json: &str = u.arbitrary().unwrap_or("[]");
            let _ = seal_request_submission_json(manifest_bytes, answers_json, FUZZ_NOW_SECS);
        }
        4 => {
            // Strict `privatebase.rows.v1` JSON document decoding.
            let _ = decode_rows_document(body);
        }
        _ => {
            // Branded Link Viewer `theme.json` validation (zero code/CSS/SVG/web-font policy).
            let _ = validate_theme(body, &[]);
        }
    }
});
