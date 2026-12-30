// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-Rust CTAP2 CBOR <-> `basepass-ipc` translation for the Windows 11 passkey plugin.
//!
//! Compiles identically on macOS, Linux, Windows, and `wasm32` with zero `unsafe` code,
//! allowing exhaustive cross-platform verification of `authenticatorGetInfo`,
//! `authenticatorMakeCredential`, and `authenticatorGetAssertion` CBOR payloads.

use std::collections::BTreeSet;
use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use basepass_core::passkey::PasskeyAlgorithm;
use basepass_core::uri::is_valid_rp_id_syntax;
use basepass_crypto::secret::ExposeSecret;
use basepass_ipc::{IpcErrorCode, IpcRequest, IpcResponse, UserVerificationRequirement};
use ciborium::Value;
use ciborium::value::Integer;
use zeroize::Zeroizing;

use crate::{BASEPASS_WIN_PLUGIN_AAGUID, MAX_CTAP_CBOR_BYTES, WinPluginError};

/// Maximum CBOR container nesting depth accepted in CTAP2 plugin payloads.
pub const MAX_CTAP_CBOR_DEPTH: usize = 16;

/// CTAP2 `authenticatorGetInfo` maximum message size (16 KiB).
///
/// Accommodates post-quantum ML-DSA-65 public keys (1,952 bytes) and signatures
/// (3,309 bytes) comfortably above CTAP2's 1,024-byte floor.
const CTAP2_MAX_MSG_SIZE: u32 = 16_384;

/// Minimum byte length of valid WebAuthn `authenticatorData` (`rpIdHash` 32B + `flags` 1B + `signCount` 4B).
const MIN_AUTH_DATA_LEN: usize = 37;

/// Expected byte length of CTAP2 `clientDataHash` (SHA-256).
const CLIENT_DATA_HASH_LEN: usize = 32;

/// Maximum byte length of a WebAuthn `user.id` handle per W3C WebAuthn Level 3.
const MAX_USER_ID_LEN: usize = 64;

/// Maximum byte length of a WebAuthn PRF / `hmac-secret` salt input.
const MAX_PRF_SALT_LEN: usize = 64;

/// Platform-agnostic CTAP2 `authenticatorGetInfo` CBOR builder (used by `WebAuthNPluginAddAuthenticator`).
///
/// Advertises `FIDO_2_0`, `FIDO_2_1`, BasePass AAGUID, `rk = true`, `uv = true`, `prf`/`hmac-secret`,
/// and COSE algorithms preferring PQ ML-DSA-65 (`-49`) / ML-DSA-44 (`-48`) followed by ES256 (`-7`),
/// EdDSA (`-8`), RS256 (`-257`).
pub fn encode_authenticator_get_info_cbor() -> Result<Vec<u8>, WinPluginError> {
    let preferred_algs: [i64; 5] = [
        PasskeyAlgorithm::MlDsa65.to_cose_alg_id(),
        PasskeyAlgorithm::MlDsa44.to_cose_alg_id(),
        PasskeyAlgorithm::Es256.to_cose_alg_id(),
        PasskeyAlgorithm::EdDsa.to_cose_alg_id(),
        PasskeyAlgorithm::Rs256.to_cose_alg_id(),
    ];

    let algorithms = preferred_algs
        .into_iter()
        .map(|alg| {
            Value::Map(vec![
                (
                    Value::Text("alg".to_owned()),
                    Value::Integer(Integer::from(alg)),
                ),
                (
                    Value::Text("type".to_owned()),
                    Value::Text("public-key".to_owned()),
                ),
            ])
        })
        .collect();

    // Canonical CTAP2 map ordering: integer keys ascending; text keys sorted by byte length
    // then lexicographically.
    let options = Value::Map(vec![
        (Value::Text("rk".to_owned()), Value::Bool(true)),
        (Value::Text("up".to_owned()), Value::Bool(true)),
        (Value::Text("uv".to_owned()), Value::Bool(true)),
        (Value::Text("plat".to_owned()), Value::Bool(true)),
        (Value::Text("alwaysUv".to_owned()), Value::Bool(true)),
        (
            Value::Text("makeCredUvNotRqd".to_owned()),
            Value::Bool(false),
        ),
    ]);

    let info_map = Value::Map(vec![
        // 0x01: versions
        (
            int_key(0x01),
            Value::Array(vec![
                Value::Text("FIDO_2_0".to_owned()),
                Value::Text("FIDO_2_1".to_owned()),
            ]),
        ),
        // 0x02: extensions
        (
            int_key(0x02),
            Value::Array(vec![
                Value::Text("hmac-secret".to_owned()),
                Value::Text("hmac-secret-mc".to_owned()),
                Value::Text("prf".to_owned()),
            ]),
        ),
        // 0x03: aaguid (16 bytes)
        (
            int_key(0x03),
            Value::Bytes(BASEPASS_WIN_PLUGIN_AAGUID.to_vec()),
        ),
        // 0x04: options
        (int_key(0x04), options),
        // 0x05: maxMsgSize
        (
            int_key(0x05),
            Value::Integer(Integer::from(CTAP2_MAX_MSG_SIZE)),
        ),
        // 0x09: transports
        (
            int_key(0x09),
            Value::Array(vec![
                Value::Text("internal".to_owned()),
                Value::Text("hybrid".to_owned()),
            ]),
        ),
        // 0x0A: algorithms (ordered most-preferred PQ first, then classical fallback)
        (int_key(0x0A), Value::Array(algorithms)),
        // 0x0E: firmwareVersion
        (int_key(0x0E), Value::Integer(Integer::from(1u32))),
    ]);

    encode_cbor_value(&info_map)
}

/// Extract a canonical `https://<rp_id>` origin from a CTAP2 `authenticatorMakeCredential`
/// CBOR request map (used by the Windows COM boundary where the broker supplies the RP ID
/// inside the CBOR payload rather than a separate origin string).
pub fn extract_origin_from_ctap_make_credential(
    cbor_bytes: &[u8],
) -> Result<String, WinPluginError> {
    let entries = decode_ctap_int_map(cbor_bytes)?;
    let rp_val = find_int_entry(&entries, 0x02).ok_or_else(|| {
        WinPluginError::InvalidCbor("makeCredential payload missing required key 2 (rp)".to_owned())
    })?;
    let rp_map = as_map(rp_val, "makeCredential rp")?;
    let rp_id = required_raw_text(rp_map, "id", "makeCredential rp.id")?;
    origin_from_rp_id(rp_id)
}

/// Extract a canonical `https://<rp_id>` origin from a CTAP2 `authenticatorGetAssertion`
/// CBOR request map.
pub fn extract_origin_from_ctap_get_assertion(cbor_bytes: &[u8]) -> Result<String, WinPluginError> {
    let entries = decode_ctap_int_map(cbor_bytes)?;
    let rp_val = find_int_entry(&entries, 0x01).ok_or_else(|| {
        WinPluginError::InvalidCbor("getAssertion payload missing required key 1 (rpId)".to_owned())
    })?;
    let rp_id = rp_val.as_text().ok_or_else(|| {
        WinPluginError::InvalidCbor("getAssertion rpId must be a string".to_owned())
    })?;
    origin_from_rp_id(rp_id)
}

/// Pure CTAP2 CBOR request translation bridging Windows `WEBAUTHN_PLUGIN_OPERATION_REQUEST`
/// `authenticatorMakeCredential` payloads onto BasePass's frozen [`IpcRequest::PasskeyCreate`].
pub fn decode_ctap_make_credential_to_ipc(
    origin: &str,
    cbor_bytes: &[u8],
) -> Result<IpcRequest, WinPluginError> {
    let origin = validate_origin(origin)?;
    let entries = decode_ctap_int_map(cbor_bytes)?;

    // Key 0x01: clientDataHash (32-byte SHA-256 hash)
    let client_data_hash = find_int_entry(&entries, 0x01)
        .and_then(Value::as_bytes)
        .ok_or_else(|| {
            WinPluginError::InvalidCbor(
                "makeCredential payload missing required byte string key 1 (clientDataHash)"
                    .to_owned(),
            )
        })?;
    if client_data_hash.len() != CLIENT_DATA_HASH_LEN {
        return Err(WinPluginError::InvalidCbor(format!(
            "makeCredential clientDataHash must be {CLIENT_DATA_HASH_LEN} bytes, got {}",
            client_data_hash.len()
        )));
    }
    let client_data_hash_b64 = Some(URL_SAFE_NO_PAD.encode(client_data_hash));

    // Key 0x02: rp ({ id, name? })
    let rp_val = find_int_entry(&entries, 0x02).ok_or_else(|| {
        WinPluginError::InvalidCbor("makeCredential payload missing required key 2 (rp)".to_owned())
    })?;
    let rp_map = as_map(rp_val, "makeCredential rp")?;
    let rp_id_raw = required_raw_text(rp_map, "id", "makeCredential rp.id")?;
    let rp_id = normalize_and_validate_rp_id(rp_id_raw)?;
    let rp_name = optional_text(rp_map, "name", "makeCredential rp.name")?;

    // Key 0x03: user ({ id, name?, displayName? })
    let user_val = find_int_entry(&entries, 0x03).ok_or_else(|| {
        WinPluginError::InvalidCbor(
            "makeCredential payload missing required key 3 (user)".to_owned(),
        )
    })?;
    let user_map = as_map(user_val, "makeCredential user")?;
    let user_id = find_text_entry(user_map, "id")
        .and_then(Value::as_bytes)
        .ok_or_else(|| {
            WinPluginError::InvalidCbor("makeCredential user.id must be a byte string".to_owned())
        })?;
    if user_id.is_empty() || user_id.len() > MAX_USER_ID_LEN {
        return Err(WinPluginError::InvalidCbor(format!(
            "makeCredential user.id must be 1..={MAX_USER_ID_LEN} bytes, got {}",
            user_id.len()
        )));
    }
    let user_id_b64 = URL_SAFE_NO_PAD.encode(user_id);
    let user_display_name =
        optional_text(user_map, "displayName", "makeCredential user.displayName")?;
    let user_name = match optional_text(user_map, "name", "makeCredential user.name")? {
        Some(name) if !name.trim().is_empty() => name,
        _ => match user_display_name.as_deref() {
            Some(display) if !display.trim().is_empty() => display.to_owned(),
            _ => {
                return Err(WinPluginError::InvalidCbor(
                    "makeCredential user.name (or displayName) must be non-empty".to_owned(),
                ));
            }
        },
    };

    // Key 0x04: pubKeyCredParams ([{ type: "public-key", alg: int }])
    let params_val = find_int_entry(&entries, 0x04).ok_or_else(|| {
        WinPluginError::InvalidCbor(
            "makeCredential payload missing required key 4 (pubKeyCredParams)".to_owned(),
        )
    })?;
    let params_arr = params_val.as_array().ok_or_else(|| {
        WinPluginError::InvalidCbor(
            "makeCredential pubKeyCredParams must be a CBOR array".to_owned(),
        )
    })?;
    let mut pub_key_cred_params = Vec::with_capacity(params_arr.len());
    for entry in params_arr {
        let map = as_map(entry, "pubKeyCredParams entry")?;
        let cred_type = required_non_empty_text(map, "type", "pubKeyCredParams[].type")?;
        if cred_type != "public-key" {
            continue;
        }
        let alg_int = find_text_entry(map, "alg")
            .and_then(Value::as_integer)
            .ok_or_else(|| {
                WinPluginError::InvalidCbor(
                    "pubKeyCredParams[].alg must be a COSE integer".to_owned(),
                )
            })?;
        let alg = i32::try_from(alg_int).map_err(|_| {
            WinPluginError::InvalidCbor("pubKeyCredParams[].alg is outside i32 range".to_owned())
        })?;
        if !pub_key_cred_params.contains(&alg) {
            pub_key_cred_params.push(alg);
        }
    }
    if pub_key_cred_params.is_empty() {
        return Err(WinPluginError::InvalidCbor(
            "makeCredential pubKeyCredParams contained no public-key algorithms".to_owned(),
        ));
    }
    // Prefer post-quantum ML-DSA algorithms whenever offered by the relying party.
    pub_key_cred_params.sort_by_key(|&alg| pq_algorithm_rank(alg));

    // Key 0x05: excludeList (optional)
    let exclude_credential_ids_b64 = match find_int_entry(&entries, 0x05) {
        Some(val) => parse_credential_descriptor_ids(val, "makeCredential excludeList")?,
        None => Vec::new(),
    };

    // Key 0x06: extensions (optional; extract PRF first salt if provided)
    let (prf_eval_first_b64, _) = match find_int_entry(&entries, 0x06) {
        Some(val) => parse_prf_extension_inputs(val, "makeCredential extensions", false)?,
        None => (None, None),
    };

    // Key 0x07: options (optional: rk, uv, up)
    let mut discoverable = false;
    let mut user_verification = UserVerificationRequirement::Preferred;
    if let Some(opts_val) = find_int_entry(&entries, 0x07) {
        let opts_map = as_map(opts_val, "makeCredential options")?;
        if let Some(rk) = optional_bool(opts_map, "rk", "makeCredential options.rk")? {
            discoverable = rk;
        }
        if let Some(uv) = optional_bool(opts_map, "uv", "makeCredential options.uv")? {
            user_verification = if uv {
                UserVerificationRequirement::Required
            } else {
                UserVerificationRequirement::Discouraged
            };
        }
        if let Some(false) = optional_bool(opts_map, "up", "makeCredential options.up")? {
            return Err(WinPluginError::InvalidCbor(
                "makeCredential options.up must not be false per CTAP 2.1".to_owned(),
            ));
        }
    }

    Ok(IpcRequest::PasskeyCreate {
        origin: origin.to_owned(),
        rp_id,
        rp_name,
        user_id_b64,
        user_name,
        user_display_name,
        challenge_b64: String::new(),
        client_data_hash_b64,
        pub_key_cred_params,
        exclude_credential_ids_b64,
        user_verification,
        discoverable,
        prf_eval_first_b64,
    })
}

/// Pure CTAP2 CBOR response translation encoding [`IpcResponse::PasskeyCreated`] into
/// a CTAP2 `authenticatorMakeCredential` CBOR response map (`0x01` fmt, `0x02` authData,
/// `0x03` attStmt, optional `0x06` unsignedExtensionOutputs).
pub fn encode_ipc_passkey_created_to_ctap(resp: &IpcResponse) -> Result<Vec<u8>, WinPluginError> {
    match resp {
        IpcResponse::PasskeyCreated {
            attestation_object_b64,
            prf_enabled,
            prf_first_b64,
            ..
        } => {
            let att_obj_bytes =
                decode_base64_flexible(attestation_object_b64, "attestation_object_b64")?;
            let att_obj_val = decode_single_cbor_value(&att_obj_bytes)?;
            let att_map = as_map(&att_obj_val, "PasskeyCreated attestationObject")?;

            let fmt = required_non_empty_text(att_map, "fmt", "attestationObject.fmt")?.to_owned();
            let auth_data = find_text_entry(att_map, "authData")
                .and_then(Value::as_bytes)
                .ok_or_else(|| {
                    WinPluginError::InvalidCbor(
                        "attestationObject missing byte string authData".to_owned(),
                    )
                })?;
            if auth_data.len() < MIN_AUTH_DATA_LEN {
                return Err(WinPluginError::InvalidCbor(format!(
                    "attestationObject authData too short: {} bytes (minimum {MIN_AUTH_DATA_LEN})",
                    auth_data.len()
                )));
            }
            let att_stmt = find_text_entry(att_map, "attStmt")
                .cloned()
                .unwrap_or_else(|| Value::Map(Vec::new()));

            let mut out = vec![
                (int_key(0x01), Value::Text(fmt)),
                (int_key(0x02), Value::Bytes(auth_data.clone())),
                (int_key(0x03), att_stmt),
            ];

            if *prf_enabled || prf_first_b64.is_some() {
                let mut prf_out =
                    vec![(Value::Text("enabled".to_owned()), Value::Bool(*prf_enabled))];
                if let Some(first_secret) = prf_first_b64 {
                    let first_bytes = Zeroizing::new(decode_base64_flexible(
                        first_secret.expose_secret(),
                        "prf_first_b64",
                    )?);
                    prf_out.push((
                        Value::Text("results".to_owned()),
                        Value::Map(vec![(
                            Value::Text("first".to_owned()),
                            Value::Bytes(first_bytes.to_vec()),
                        )]),
                    ));
                }
                out.push((
                    int_key(0x06),
                    Value::Map(vec![(Value::Text("prf".to_owned()), Value::Map(prf_out))]),
                ));
            }

            encode_cbor_value(&Value::Map(out))
        }
        IpcResponse::Error { code, message } => Err(map_ipc_error_code(*code, message)),
        other => Err(WinPluginError::Ipc(format!(
            "unexpected IPC response for PasskeyCreate: {}",
            ipc_response_variant_name(other)
        ))),
    }
}

/// Pure CTAP2 CBOR request translation bridging Windows `WEBAUTHN_PLUGIN_OPERATION_REQUEST`
/// `authenticatorGetAssertion` payloads onto BasePass's frozen [`IpcRequest::PasskeyGet`].
pub fn decode_ctap_get_assertion_to_ipc(
    origin: &str,
    cbor_bytes: &[u8],
) -> Result<IpcRequest, WinPluginError> {
    let origin = validate_origin(origin)?;
    let entries = decode_ctap_int_map(cbor_bytes)?;

    // Key 0x01: rpId
    let rp_id_raw = find_int_entry(&entries, 0x01)
        .and_then(Value::as_text)
        .ok_or_else(|| {
            WinPluginError::InvalidCbor(
                "getAssertion payload missing required string key 1 (rpId)".to_owned(),
            )
        })?;
    let rp_id = normalize_and_validate_rp_id(rp_id_raw)?;

    // Key 0x02: clientDataHash (32-byte SHA-256 hash)
    let client_data_hash = find_int_entry(&entries, 0x02)
        .and_then(Value::as_bytes)
        .ok_or_else(|| {
            WinPluginError::InvalidCbor(
                "getAssertion payload missing required byte string key 2 (clientDataHash)"
                    .to_owned(),
            )
        })?;
    if client_data_hash.len() != CLIENT_DATA_HASH_LEN {
        return Err(WinPluginError::InvalidCbor(format!(
            "getAssertion clientDataHash must be {CLIENT_DATA_HASH_LEN} bytes, got {}",
            client_data_hash.len()
        )));
    }
    let client_data_hash_b64 = Some(URL_SAFE_NO_PAD.encode(client_data_hash));

    // Key 0x03: allowList (optional)
    let allow_credential_ids_b64 = match find_int_entry(&entries, 0x03) {
        Some(val) => parse_credential_descriptor_ids(val, "getAssertion allowList")?,
        None => Vec::new(),
    };

    // Key 0x04: extensions (optional; extract PRF first and optional second salt)
    let (prf_eval_first_b64, prf_eval_second_b64) = match find_int_entry(&entries, 0x04) {
        Some(val) => parse_prf_extension_inputs(val, "getAssertion extensions", true)?,
        None => (None, None),
    };

    // Key 0x05: options (optional: up, uv)
    let mut user_verification = UserVerificationRequirement::Preferred;
    if let Some(opts_val) = find_int_entry(&entries, 0x05) {
        let opts_map = as_map(opts_val, "getAssertion options")?;
        if let Some(uv) = optional_bool(opts_map, "uv", "getAssertion options.uv")? {
            user_verification = if uv {
                UserVerificationRequirement::Required
            } else {
                UserVerificationRequirement::Discouraged
            };
        }
        // Validate `up` type if supplied.
        let _ = optional_bool(opts_map, "up", "getAssertion options.up")?;
    }

    Ok(IpcRequest::PasskeyGet {
        origin: origin.to_owned(),
        rp_id,
        challenge_b64: String::new(),
        client_data_hash_b64,
        allow_credential_ids_b64,
        user_verification,
        prf_eval_first_b64,
        prf_eval_second_b64,
    })
}

/// Pure CTAP2 CBOR response translation encoding [`IpcResponse::PasskeyAssertion`] into
/// a CTAP2 `authenticatorGetAssertion` CBOR response map (`0x01` credential, `0x02` authData,
/// `0x03` signature, optional `0x04` user, optional `0x08` unsignedExtensionOutputs).
pub fn encode_ipc_passkey_assertion_to_ctap(resp: &IpcResponse) -> Result<Vec<u8>, WinPluginError> {
    match resp {
        IpcResponse::PasskeyAssertion {
            credential_id_b64,
            authenticator_data_b64,
            signature_b64,
            user_handle_b64,
            prf_first_b64,
            prf_second_b64,
            ..
        } => {
            let cred_id = decode_base64_flexible(credential_id_b64, "credential_id_b64")?;
            if cred_id.is_empty() {
                return Err(WinPluginError::InvalidCbor(
                    "PasskeyAssertion credential_id must not be empty".to_owned(),
                ));
            }
            let auth_data =
                decode_base64_flexible(authenticator_data_b64, "authenticator_data_b64")?;
            if auth_data.len() < MIN_AUTH_DATA_LEN {
                return Err(WinPluginError::InvalidCbor(format!(
                    "PasskeyAssertion authData too short: {} bytes (minimum {MIN_AUTH_DATA_LEN})",
                    auth_data.len()
                )));
            }
            let signature = decode_base64_flexible(signature_b64, "signature_b64")?;
            if signature.is_empty() {
                return Err(WinPluginError::InvalidCbor(
                    "PasskeyAssertion signature must not be empty".to_owned(),
                ));
            }

            let credential_desc = Value::Map(vec![
                (Value::Text("id".to_owned()), Value::Bytes(cred_id)),
                (
                    Value::Text("type".to_owned()),
                    Value::Text("public-key".to_owned()),
                ),
            ]);

            let mut out = vec![
                (int_key(0x01), credential_desc),
                (int_key(0x02), Value::Bytes(auth_data)),
                (int_key(0x03), Value::Bytes(signature)),
            ];

            if let Some(handle_b64) = user_handle_b64 {
                let handle = decode_base64_flexible(handle_b64, "user_handle_b64")?;
                if !handle.is_empty() {
                    out.push((
                        int_key(0x04),
                        Value::Map(vec![(Value::Text("id".to_owned()), Value::Bytes(handle))]),
                    ));
                }
            }

            if let Some(first_secret) = prf_first_b64 {
                let first_bytes = Zeroizing::new(decode_base64_flexible(
                    first_secret.expose_secret(),
                    "prf_first_b64",
                )?);
                let mut results = vec![(
                    Value::Text("first".to_owned()),
                    Value::Bytes(first_bytes.to_vec()),
                )];
                if let Some(second_secret) = prf_second_b64 {
                    let second_bytes = Zeroizing::new(decode_base64_flexible(
                        second_secret.expose_secret(),
                        "prf_second_b64",
                    )?);
                    results.push((
                        Value::Text("second".to_owned()),
                        Value::Bytes(second_bytes.to_vec()),
                    ));
                }
                out.push((
                    int_key(0x08),
                    Value::Map(vec![(
                        Value::Text("prf".to_owned()),
                        Value::Map(vec![(
                            Value::Text("results".to_owned()),
                            Value::Map(results),
                        )]),
                    )]),
                ));
            } else if prf_second_b64.is_some() {
                return Err(WinPluginError::InvalidCbor(
                    "PasskeyAssertion prf_second_b64 present without prf_first_b64".to_owned(),
                ));
            }

            encode_cbor_value(&Value::Map(out))
        }
        IpcResponse::Error { code, message } => Err(map_ipc_error_code(*code, message)),
        other => Err(WinPluginError::Ipc(format!(
            "unexpected IPC response for PasskeyGet: {}",
            ipc_response_variant_name(other)
        ))),
    }
}

/// Map a structured [`IpcErrorCode`] from `basepass-app` into the appropriate [`WinPluginError`].
#[must_use]
pub fn map_ipc_error_code(code: IpcErrorCode, message: &str) -> WinPluginError {
    match code {
        IpcErrorCode::VaultLocked
        | IpcErrorCode::NotPaired
        | IpcErrorCode::PairingRequired
        | IpcErrorCode::Unauthenticated => WinPluginError::VaultUnavailable(message.to_owned()),
        IpcErrorCode::UserDenied => WinPluginError::UserCancelled,
        IpcErrorCode::InvalidRequest | IpcErrorCode::InvalidFrame => {
            WinPluginError::InvalidCbor(message.to_owned())
        }
        _ => WinPluginError::Ipc(format!("{code:?}: {message}")),
    }
}

fn int_key(key: u8) -> Value {
    Value::Integer(Integer::from(key))
}

fn pq_algorithm_rank(alg: i32) -> u8 {
    match PasskeyAlgorithm::from_cose_alg_id(i64::from(alg)) {
        PasskeyAlgorithm::MlDsa65 => 0,
        PasskeyAlgorithm::MlDsa44 => 1,
        PasskeyAlgorithm::MlDsa87 => 2,
        _ => 3,
    }
}

fn validate_origin(origin: &str) -> Result<&str, WinPluginError> {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return Err(WinPluginError::InvalidCbor(
            "origin must not be empty".to_owned(),
        ));
    }
    if !(trimmed.starts_with("https://")
        || trimmed.starts_with("http://localhost")
        || trimmed.starts_with("http://127.0.0.1")
        || trimmed.starts_with("http://[::1]"))
    {
        return Err(WinPluginError::InvalidCbor(format!(
            "WebAuthn origin must be https:// or loopback, got '{trimmed}'"
        )));
    }
    Ok(trimmed)
}

fn normalize_and_validate_rp_id(rp_id: &str) -> Result<String, WinPluginError> {
    if !is_valid_rp_id_syntax(rp_id) {
        return Err(WinPluginError::InvalidCbor(format!(
            "invalid CTAP2 rpId '{rp_id}'"
        )));
    }
    Ok(rp_id.to_ascii_lowercase())
}

fn origin_from_rp_id(rp_id: &str) -> Result<String, WinPluginError> {
    let normalized = normalize_and_validate_rp_id(rp_id)?;
    if normalized == "localhost" {
        Ok("http://localhost".to_owned())
    } else {
        Ok(format!("https://{normalized}"))
    }
}

fn encode_cbor_value(value: &Value) -> Result<Vec<u8>, WinPluginError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf)
        .map_err(|err| WinPluginError::InvalidCbor(format!("failed to encode CBOR: {err}")))?;
    Ok(buf)
}

fn decode_single_cbor_value(bytes: &[u8]) -> Result<Value, WinPluginError> {
    if bytes.is_empty() {
        return Err(WinPluginError::InvalidCbor(
            "CBOR payload must not be empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_CTAP_CBOR_BYTES {
        return Err(WinPluginError::InvalidCbor(format!(
            "CBOR payload length {} exceeds maximum {MAX_CTAP_CBOR_BYTES} bytes",
            bytes.len()
        )));
    }
    let mut cursor = Cursor::new(bytes);
    let value: Value = ciborium::de::from_reader(&mut cursor)
        .map_err(|err| WinPluginError::InvalidCbor(format!("malformed CBOR payload: {err}")))?;
    let consumed = usize::try_from(cursor.position()).unwrap_or(bytes.len());
    if consumed != bytes.len() {
        return Err(WinPluginError::InvalidCbor(format!(
            "unexpected {} trailing bytes after CBOR payload",
            bytes.len().saturating_sub(consumed)
        )));
    }
    validate_cbor_tree(&value, 0)?;
    Ok(value)
}

fn cbor_values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => {
            x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan())
        }
        _ => a == b,
    }
}

fn validate_cbor_tree(value: &Value, container_depth: usize) -> Result<(), WinPluginError> {
    match value {
        Value::Map(entries) => {
            let next_depth = container_depth + 1;
            if next_depth > MAX_CTAP_CBOR_DEPTH {
                return Err(WinPluginError::InvalidCbor(format!(
                    "CTAP2 CBOR nesting depth exceeds maximum {MAX_CTAP_CBOR_DEPTH}"
                )));
            }
            let mut seen_ints: BTreeSet<Integer> = BTreeSet::new();
            let mut seen_texts: BTreeSet<&str> = BTreeSet::new();
            let mut seen_bytes: BTreeSet<&[u8]> = BTreeSet::new();
            let mut seen_other: Vec<&Value> = Vec::new();
            for (k, v) in entries {
                match k {
                    Value::Integer(key_int) => {
                        if !seen_ints.insert(*key_int) {
                            return Err(WinPluginError::InvalidCbor(
                                "duplicate integer key in CTAP2 CBOR map".to_owned(),
                            ));
                        }
                    }
                    Value::Text(key_text) => {
                        if !seen_texts.insert(key_text.as_str()) {
                            return Err(WinPluginError::InvalidCbor(format!(
                                "duplicate text key '{key_text}' in CTAP2 CBOR map"
                            )));
                        }
                    }
                    Value::Bytes(key_bytes) => {
                        if !seen_bytes.insert(key_bytes.as_slice()) {
                            return Err(WinPluginError::InvalidCbor(
                                "duplicate byte-string key in CTAP2 CBOR map".to_owned(),
                            ));
                        }
                    }
                    other => {
                        if seen_other
                            .iter()
                            .any(|existing| cbor_values_equal(existing, other))
                        {
                            return Err(WinPluginError::InvalidCbor(
                                "duplicate key in CTAP2 CBOR map".to_owned(),
                            ));
                        }
                        seen_other.push(other);
                    }
                }
                validate_cbor_tree(k, next_depth)?;
                validate_cbor_tree(v, next_depth)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            let next_depth = container_depth + 1;
            if next_depth > MAX_CTAP_CBOR_DEPTH {
                return Err(WinPluginError::InvalidCbor(format!(
                    "CTAP2 CBOR nesting depth exceeds maximum {MAX_CTAP_CBOR_DEPTH}"
                )));
            }
            for item in items {
                validate_cbor_tree(item, next_depth)?;
            }
            Ok(())
        }
        Value::Tag(_, inner) => {
            let next_depth = container_depth + 1;
            if next_depth > MAX_CTAP_CBOR_DEPTH {
                return Err(WinPluginError::InvalidCbor(format!(
                    "CTAP2 CBOR nesting depth exceeds maximum {MAX_CTAP_CBOR_DEPTH}"
                )));
            }
            validate_cbor_tree(inner, next_depth)
        }
        _ => Ok(()),
    }
}

fn decode_ctap_int_map(cbor_bytes: &[u8]) -> Result<Vec<(u8, Value)>, WinPluginError> {
    let value = decode_single_cbor_value(cbor_bytes)?;
    let raw_entries = match value {
        Value::Map(entries) => entries,
        _ => {
            return Err(WinPluginError::InvalidCbor(
                "CTAP2 payload root must be a CBOR map".to_owned(),
            ));
        }
    };

    let mut seen = BTreeSet::new();
    let mut parsed = Vec::with_capacity(raw_entries.len());
    for (k, v) in raw_entries {
        let key_int = k.as_integer().ok_or_else(|| {
            WinPluginError::InvalidCbor("CTAP2 map keys must be positive integers".to_owned())
        })?;
        let key_u8 = u8::try_from(key_int)
            .map_err(|_| WinPluginError::InvalidCbor("CTAP2 map key out of u8 range".to_owned()))?;
        if !seen.insert(key_u8) {
            return Err(WinPluginError::InvalidCbor(format!(
                "duplicate CTAP2 CBOR map key 0x{key_u8:02x}"
            )));
        }
        parsed.push((key_u8, v));
    }
    Ok(parsed)
}

fn find_int_entry(entries: &[(u8, Value)], key: u8) -> Option<&Value> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn as_map<'a>(val: &'a Value, ctx: &str) -> Result<&'a [(Value, Value)], WinPluginError> {
    match val {
        Value::Map(entries) => Ok(entries.as_slice()),
        _ => Err(WinPluginError::InvalidCbor(format!(
            "{ctx} must be a CBOR map"
        ))),
    }
}

fn find_text_entry<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn required_raw_text<'a>(
    entries: &'a [(Value, Value)],
    key: &str,
    ctx: &str,
) -> Result<&'a str, WinPluginError> {
    find_text_entry(entries, key)
        .and_then(Value::as_text)
        .ok_or_else(|| WinPluginError::InvalidCbor(format!("{ctx} must be a string")))
}

fn required_non_empty_text<'a>(
    entries: &'a [(Value, Value)],
    key: &str,
    ctx: &str,
) -> Result<&'a str, WinPluginError> {
    find_text_entry(entries, key)
        .and_then(Value::as_text)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WinPluginError::InvalidCbor(format!("{ctx} must be a non-empty string")))
}

fn optional_text(
    entries: &[(Value, Value)],
    key: &str,
    ctx: &str,
) -> Result<Option<String>, WinPluginError> {
    match find_text_entry(entries, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(WinPluginError::InvalidCbor(format!(
            "{ctx} must be a string"
        ))),
    }
}

fn optional_bool(
    entries: &[(Value, Value)],
    key: &str,
    ctx: &str,
) -> Result<Option<bool>, WinPluginError> {
    match find_text_entry(entries, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(WinPluginError::InvalidCbor(format!(
            "{ctx} must be a boolean"
        ))),
    }
}

fn parse_credential_descriptor_ids(val: &Value, ctx: &str) -> Result<Vec<String>, WinPluginError> {
    let arr = val
        .as_array()
        .ok_or_else(|| WinPluginError::InvalidCbor(format!("{ctx} must be a CBOR array")))?;
    let mut ids = Vec::with_capacity(arr.len());
    for entry in arr {
        let map = as_map(entry, ctx)?;
        let cred_type = required_non_empty_text(map, "type", ctx)?;
        if cred_type != "public-key" {
            continue;
        }
        let id = find_text_entry(map, "id")
            .and_then(Value::as_bytes)
            .filter(|b| !b.is_empty())
            .ok_or_else(|| {
                WinPluginError::InvalidCbor(format!(
                    "{ctx} descriptor id must be a non-empty byte string"
                ))
            })?;
        ids.push(URL_SAFE_NO_PAD.encode(id));
    }
    Ok(ids)
}

fn parse_prf_extension_inputs(
    val: &Value,
    ctx: &str,
    allow_second: bool,
) -> Result<(Option<String>, Option<String>), WinPluginError> {
    let ext_map = as_map(val, ctx)?;
    let Some(prf_val) = find_text_entry(ext_map, "prf") else {
        return Ok((None, None));
    };
    let prf_map = as_map(prf_val, "extensions.prf")?;
    let Some(eval_val) = find_text_entry(prf_map, "eval") else {
        return Ok((None, None));
    };
    let eval_map = as_map(eval_val, "extensions.prf.eval")?;
    let first = find_text_entry(eval_map, "first")
        .and_then(Value::as_bytes)
        .filter(|b| !b.is_empty() && b.len() <= MAX_PRF_SALT_LEN)
        .ok_or_else(|| {
            WinPluginError::InvalidCbor(format!(
                "extensions.prf.eval.first must be 1..={MAX_PRF_SALT_LEN} bytes"
            ))
        })?;
    let first_b64 = Some(URL_SAFE_NO_PAD.encode(first));

    let second_b64 = if allow_second {
        match find_text_entry(eval_map, "second") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let second = v
                    .as_bytes()
                    .filter(|b| !b.is_empty() && b.len() <= MAX_PRF_SALT_LEN)
                    .ok_or_else(|| {
                        WinPluginError::InvalidCbor(format!(
                            "extensions.prf.eval.second must be 1..={MAX_PRF_SALT_LEN} bytes"
                        ))
                    })?;
                Some(URL_SAFE_NO_PAD.encode(second))
            }
        }
    } else {
        None
    };

    Ok((first_b64, second_b64))
}

fn decode_base64_flexible(raw: &str, field: &str) -> Result<Vec<u8>, WinPluginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WinPluginError::InvalidCbor(format!(
            "{field} must not be empty"
        )));
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| WinPluginError::InvalidCbor(format!("invalid base64 encoding in {field}")))
}

fn ipc_response_variant_name(resp: &IpcResponse) -> &'static str {
    match resp {
        IpcResponse::Pong { .. } => "Pong",
        IpcResponse::Status { .. } => "Status",
        IpcResponse::Unlocked { .. } => "Unlocked",
        IpcResponse::Locked => "Locked",
        IpcResponse::ItemQueryResult { .. } => "ItemQueryResult",
        IpcResponse::ItemDetail { .. } => "ItemDetail",
        IpcResponse::TotpCode { .. } => "TotpCode",
        IpcResponse::PasskeyCreated { .. } => "PasskeyCreated",
        IpcResponse::PasskeyAssertion { .. } => "PasskeyAssertion",
        IpcResponse::ClipboardCopied { .. } => "ClipboardCopied",
        IpcResponse::SshSigned { .. } => "SshSigned",
        IpcResponse::AgentDisclosureApproved { .. } => "AgentDisclosureApproved",
        IpcResponse::Error { .. } => "Error",
    }
}
