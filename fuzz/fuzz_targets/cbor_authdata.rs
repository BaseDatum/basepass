// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fuzz target covering WebAuthn / CTAP2 CBOR, `authenticatorData`, and `COSE_Key` parsers:
//! - `passkey_types::ctap2::AuthenticatorData::from_slice`
//! - `ciborium::de::from_reader::<ciborium::Value, _>` attestation object extraction
//! - `passkey_crypto::coset::CoseKey::from_slice`
//! - `basepass_win_plugin::ctap::{extract_origin_from_ctap_make_credential,
//!   extract_origin_from_ctap_get_assertion, decode_ctap_make_credential_to_ipc,
//!   decode_ctap_get_assertion_to_ipc}`
//!
//! Asserts zero panics, strict rejection of truncated RP ID hashes (< 37 bytes), and
//! bounded CBOR decoding across both valid and adversarial inputs.

#![no_main]

use std::io::Cursor;

use basepass_win_plugin::ctap::{
    decode_ctap_get_assertion_to_ipc, decode_ctap_make_credential_to_ipc,
    extract_origin_from_ctap_get_assertion, extract_origin_from_ctap_make_credential,
};
use ciborium::Value;
use libfuzzer_sys::fuzz_target;
use passkey_crypto::coset::{CborSerializable as _, CoseKey};
use passkey_types::ctap2::AuthenticatorData;

/// Minimum valid `authenticatorData` byte length (`rpIdHash` 32 B + `flags` 1 B + `signCount` 4 B).
const MIN_AUTH_DATA_LEN: usize = 37;

/// Cap fuzz inputs at 128 KiB (above `MAX_CTAP_CBOR_BYTES = 64 KiB` so oversized-payload
/// rejection in `basepass-win-plugin` is exercised without slowing down fuzz iterations).
const MAX_FUZZ_CBOR_BYTES: usize = 128 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_FUZZ_CBOR_BYTES {
        return;
    }

    // 1. Direct `AuthenticatorData` decoding + minimum-length invariant.
    match AuthenticatorData::from_slice(data) {
        Ok(auth_data) => {
            assert!(data.len() >= MIN_AUTH_DATA_LEN);
            assert_eq!(auth_data.rp_id_hash().len(), 32);
        }
        Err(_) => {
            // Expected for malformed or truncated buffers.
        }
    }
    if data.len() < MIN_AUTH_DATA_LEN {
        assert!(AuthenticatorData::from_slice(data).is_err());
    }

    // 2. Generic CBOR attestation object decoding: extract `"authData"` byte strings and
    //    forward them into `AuthenticatorData::from_slice`, plus attempt `CoseKey` decode
    //    on embedded byte strings.
    if let Ok(Value::Map(entries)) = ciborium::de::from_reader::<Value, _>(Cursor::new(data)) {
        for (key, value) in &entries {
            if key.as_text() == Some("authData")
                && let Some(auth_bytes) = value.as_bytes()
            {
                let parsed = AuthenticatorData::from_slice(auth_bytes);
                if auth_bytes.len() < MIN_AUTH_DATA_LEN {
                    assert!(parsed.is_err());
                } else if let Ok(ad) = parsed {
                    assert_eq!(ad.rp_id_hash().len(), 32);
                }
            } else if let Some(raw_bytes) = value.as_bytes() {
                let _ = CoseKey::from_slice(raw_bytes);
            }
        }
    }

    // 3. Direct COSE_Key CBOR decoding.
    let _ = CoseKey::from_slice(data);

    // 4. Windows 11 CTAP2 CBOR -> `basepass-ipc` translation paths.
    if let Ok(origin) = extract_origin_from_ctap_make_credential(data) {
        let _ = decode_ctap_make_credential_to_ipc(&origin, data);
    }
    let _ = decode_ctap_make_credential_to_ipc("https://example.com", data);

    if let Ok(origin) = extract_origin_from_ctap_get_assertion(data) {
        let _ = decode_ctap_get_assertion_to_ipc(&origin, data);
    }
    let _ = decode_ctap_get_assertion_to_ipc("https://example.com", data);
});
