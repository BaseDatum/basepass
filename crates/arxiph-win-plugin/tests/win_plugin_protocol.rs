// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform protocol, handler, X-Wing IPC, and MSIX manifest parity tests
//! for `arxiph-win-plugin`.
//!
//! Runs natively on macOS, Linux, and Windows with zero `unsafe` code.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arxiph_crypto::secret::secret_string;
use arxiph_ipc::{
    InMemoryPairedClientStore, IpcErrorCode, IpcRequest, IpcResponse, PROTOCOL_VERSION,
    UserVerificationRequirement, XWingKeypair,
};
use arxiph_platform::ipc::{
    AuthenticatedServerChannel, IpcEndpoint, IpcListener, PairedCredentialFile,
    ServerPairingTransport,
};
use arxiph_win_plugin::{
    ARXIPH_PLUGIN_CLSID_STR, ARXIPH_PLUGIN_DISPLAY_NAME, ARXIPH_WIN_PLUGIN_AAGUID,
    AddAuthenticatorConfig, DesktopPasskeyBridge, IID_IPLUGIN_AUTHENTICATOR_STR,
    IpcDesktopPasskeyBridge, MAX_CTAP_CBOR_BYTES, MAX_CTAP_CBOR_DEPTH, PluginAuthenticatorHandler,
    PluginLockStatus, PluginOperationRequest, RequireNonEmptySignatureVerifier,
    WIN_PLUGIN_PAIRING_FILENAME, WinPluginError, decode_ctap_get_assertion_to_ipc,
    decode_ctap_make_credential_to_ipc, encode_authenticator_get_info_cbor,
    encode_ipc_passkey_assertion_to_ctap, encode_ipc_passkey_created_to_ctap,
    extract_origin_from_ctap_get_assertion, extract_origin_from_ctap_make_credential,
    is_supported_target, map_ipc_error_code, validate_uv_hwnd_non_null,
};
#[cfg(not(windows))]
use arxiph_win_plugin::{
    query_plugin_authenticator_state, register_plugin_authenticator,
    unregister_plugin_authenticator,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use ciborium::value::Integer;
use tokio::sync::Notify;
use uuid::Uuid;

fn cbor_encode(val: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(val, &mut out).unwrap();
    out
}

fn cbor_decode(bytes: &[u8]) -> Value {
    ciborium::de::from_reader(bytes).unwrap()
}

fn map_get_int(map: &[(Value, Value)], key: u8) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| k.as_integer() == Some(Integer::from(key)))
        .map(|(_, v)| v)
}

fn map_get_text<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn sample_make_credential_cbor(algs: &[i32], include_prf: bool) -> Vec<u8> {
    let client_data_hash = vec![0x42u8; 32];
    let params: Vec<Value> = algs
        .iter()
        .map(|&alg| {
            Value::Map(vec![
                (
                    Value::Text("alg".into()),
                    Value::Integer(Integer::from(alg)),
                ),
                (Value::Text("type".into()), Value::Text("public-key".into())),
            ])
        })
        .collect();

    let mut top = vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Bytes(client_data_hash),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Map(vec![
                (Value::Text("id".into()), Value::Text("example.com".into())),
                (
                    Value::Text("name".into()),
                    Value::Text("Example Corp".into()),
                ),
            ]),
        ),
        (
            Value::Integer(Integer::from(3u8)),
            Value::Map(vec![
                (
                    Value::Text("id".into()),
                    Value::Bytes(vec![0xAA, 0xBB, 0xCC, 0xDD]),
                ),
                (
                    Value::Text("name".into()),
                    Value::Text("alice@example.com".into()),
                ),
                (
                    Value::Text("displayName".into()),
                    Value::Text("Alice Example".into()),
                ),
            ]),
        ),
        (Value::Integer(Integer::from(4u8)), Value::Array(params)),
        (
            Value::Integer(Integer::from(5u8)),
            Value::Array(vec![Value::Map(vec![
                (Value::Text("type".into()), Value::Text("public-key".into())),
                (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3, 4])),
            ])]),
        ),
    ];

    if include_prf {
        top.push((
            Value::Integer(Integer::from(6u8)),
            Value::Map(vec![(
                Value::Text("prf".into()),
                Value::Map(vec![(
                    Value::Text("eval".into()),
                    Value::Map(vec![(
                        Value::Text("first".into()),
                        Value::Bytes(vec![0x11u8; 32]),
                    )]),
                )]),
            )]),
        ));
    }

    top.push((
        Value::Integer(Integer::from(7u8)),
        Value::Map(vec![
            (Value::Text("rk".into()), Value::Bool(true)),
            (Value::Text("uv".into()), Value::Bool(true)),
        ]),
    ));

    cbor_encode(&Value::Map(top))
}

fn sample_get_assertion_cbor(include_prf: bool) -> Vec<u8> {
    let mut top = vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text("example.com".into()),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Bytes(vec![0x55u8; 32]),
        ),
        (
            Value::Integer(Integer::from(3u8)),
            Value::Array(vec![Value::Map(vec![
                (Value::Text("type".into()), Value::Text("public-key".into())),
                (Value::Text("id".into()), Value::Bytes(vec![9, 8, 7, 6])),
            ])]),
        ),
    ];

    if include_prf {
        top.push((
            Value::Integer(Integer::from(4u8)),
            Value::Map(vec![(
                Value::Text("prf".into()),
                Value::Map(vec![(
                    Value::Text("eval".into()),
                    Value::Map(vec![
                        (Value::Text("first".into()), Value::Bytes(vec![0x21u8; 32])),
                        (Value::Text("second".into()), Value::Bytes(vec![0x22u8; 32])),
                    ]),
                )]),
            )]),
        ));
    }

    top.push((
        Value::Integer(Integer::from(5u8)),
        Value::Map(vec![
            (Value::Text("up".into()), Value::Bool(true)),
            (Value::Text("uv".into()), Value::Bool(true)),
        ]),
    ));

    cbor_encode(&Value::Map(top))
}

fn sample_attestation_object_b64() -> String {
    let auth_data = vec![0x99u8; 40];
    let att_obj = Value::Map(vec![
        (Value::Text("fmt".into()), Value::Text("none".into())),
        (Value::Text("attStmt".into()), Value::Map(Vec::new())),
        (Value::Text("authData".into()), Value::Bytes(auth_data)),
    ]);
    URL_SAFE_NO_PAD.encode(cbor_encode(&att_obj))
}

#[test]
fn frozen_constants_and_guids_are_well_formed() {
    let clsid = Uuid::parse_str(ARXIPH_PLUGIN_CLSID_STR).unwrap();
    let iid = Uuid::parse_str(IID_IPLUGIN_AUTHENTICATOR_STR).unwrap();
    assert_eq!(clsid.as_bytes(), &ARXIPH_WIN_PLUGIN_AAGUID);
    assert_ne!(clsid, iid);
    assert_eq!(ARXIPH_PLUGIN_DISPLAY_NAME, "Arxiph");
    assert_eq!(WIN_PLUGIN_PAIRING_FILENAME, "win-plugin-ipc-pairing.json");
    assert_eq!(is_supported_target(), cfg!(target_os = "windows"));
    let cfg = AddAuthenticatorConfig::default();
    assert_eq!(cfg.plugin_name, ARXIPH_PLUGIN_DISPLAY_NAME);
    assert!(!cfg.support_silent_operation);
}

#[cfg(not(windows))]
#[test]
fn non_windows_platform_wrappers_report_unsupported_platform() {
    assert!(!is_supported_target());
    assert!(matches!(
        register_plugin_authenticator(&AddAuthenticatorConfig::default()),
        Err(WinPluginError::UnsupportedPlatform)
    ));
    assert!(matches!(
        unregister_plugin_authenticator(),
        Err(WinPluginError::UnsupportedPlatform)
    ));
    assert!(matches!(
        query_plugin_authenticator_state(),
        Err(WinPluginError::UnsupportedPlatform)
    ));
}

#[test]
fn authenticator_get_info_cbor_advertises_pq_algorithms_and_capabilities() {
    let cbor = encode_authenticator_get_info_cbor().unwrap();
    let val = cbor_decode(&cbor);
    let map = val.as_map().unwrap();

    // 0x01 versions
    let versions: Vec<&str> = map_get_int(map, 0x01)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_text().unwrap())
        .collect();
    assert_eq!(versions, vec!["FIDO_2_0", "FIDO_2_1"]);

    // 0x02 extensions
    let extensions: Vec<&str> = map_get_int(map, 0x02)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_text().unwrap())
        .collect();
    assert!(extensions.contains(&"hmac-secret"));
    assert!(extensions.contains(&"prf"));

    // 0x03 aaguid
    let aaguid = map_get_int(map, 0x03).unwrap().as_bytes().unwrap();
    assert_eq!(aaguid.as_slice(), &ARXIPH_WIN_PLUGIN_AAGUID);

    // 0x04 options
    let options = map_get_int(map, 0x04).unwrap().as_map().unwrap();
    assert_eq!(map_get_text(options, "rk"), Some(&Value::Bool(true)));
    assert_eq!(map_get_text(options, "uv"), Some(&Value::Bool(true)));
    assert_eq!(map_get_text(options, "up"), Some(&Value::Bool(true)));
    assert_eq!(map_get_text(options, "plat"), Some(&Value::Bool(true)));
    assert_eq!(map_get_text(options, "alwaysUv"), Some(&Value::Bool(true)));
    assert_eq!(
        map_get_text(options, "makeCredUvNotRqd"),
        Some(&Value::Bool(false))
    );

    // 0x05 maxMsgSize >= 1024 (supports PQ ML-DSA-65 payloads)
    let max_msg_size: u32 = map_get_int(map, 0x05)
        .unwrap()
        .as_integer()
        .unwrap()
        .try_into()
        .unwrap();
    assert!(max_msg_size >= 16_384);

    // 0x0A algorithms: PQ ML-DSA-65 (-49) and ML-DSA-44 (-48) come before classical fallbacks
    let algs: Vec<i32> = map_get_int(map, 0x0A)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let emap = entry.as_map().unwrap();
            assert_eq!(
                map_get_text(emap, "type"),
                Some(&Value::Text("public-key".into()))
            );
            i32::try_from(map_get_text(emap, "alg").unwrap().as_integer().unwrap()).unwrap()
        })
        .collect();
    assert_eq!(algs, vec![-49, -48, -7, -8, -257]);
}

#[test]
fn make_credential_ctap_to_ipc_prefers_pq_algorithms_and_roundtrips_response() {
    // RP offers ES256 (-7) before ML-DSA-65 (-49) and ML-DSA-44 (-48); Arxiph reorders PQ first.
    let cbor = sample_make_credential_cbor(&[-7, -8, -48, -49], true);
    assert_eq!(
        extract_origin_from_ctap_make_credential(&cbor).unwrap(),
        "https://example.com"
    );

    let req = decode_ctap_make_credential_to_ipc("https://example.com", &cbor).unwrap();
    match req {
        IpcRequest::PasskeyCreate {
            origin,
            rp_id,
            rp_name,
            user_id_b64,
            user_name,
            user_display_name,
            challenge_b64,
            client_data_hash_b64,
            pub_key_cred_params,
            exclude_credential_ids_b64,
            user_verification,
            discoverable,
            prf_eval_first_b64,
        } => {
            assert_eq!(origin, "https://example.com");
            assert_eq!(rp_id, "example.com");
            assert_eq!(rp_name.as_deref(), Some("Example Corp"));
            assert_eq!(
                user_id_b64,
                URL_SAFE_NO_PAD.encode([0xAA, 0xBB, 0xCC, 0xDD])
            );
            assert_eq!(user_name, "alice@example.com");
            assert_eq!(user_display_name.as_deref(), Some("Alice Example"));
            assert!(challenge_b64.is_empty());
            assert_eq!(
                client_data_hash_b64.as_deref(),
                Some(URL_SAFE_NO_PAD.encode([0x42u8; 32]).as_str())
            );
            assert_eq!(pub_key_cred_params, vec![-49, -48, -7, -8]);
            assert_eq!(
                exclude_credential_ids_b64,
                vec![URL_SAFE_NO_PAD.encode([1, 2, 3, 4])]
            );
            assert_eq!(user_verification, UserVerificationRequirement::Required);
            assert!(discoverable);
            assert_eq!(
                prf_eval_first_b64.as_deref(),
                Some(URL_SAFE_NO_PAD.encode([0x11u8; 32]).as_str())
            );
        }
        other => panic!("expected PasskeyCreate, got {other:?}"),
    }

    let ipc_resp = IpcResponse::PasskeyCreated {
        credential_id_b64: URL_SAFE_NO_PAD.encode([0x10u8; 32]),
        attestation_object_b64: sample_attestation_object_b64(),
        client_data_json_b64: URL_SAFE_NO_PAD.encode(b"{}"),
        public_key_b64: URL_SAFE_NO_PAD.encode([0x20u8; 64]),
        algorithm: -49,
        transports: vec!["internal".into(), "hybrid".into()],
        prf_enabled: true,
        prf_first_b64: Some(secret_string(URL_SAFE_NO_PAD.encode([0x77u8; 32]))),
    };

    let ctap_resp = encode_ipc_passkey_created_to_ctap(&ipc_resp).unwrap();
    let decoded = cbor_decode(&ctap_resp);
    let map = decoded.as_map().unwrap();
    assert_eq!(map_get_int(map, 0x01), Some(&Value::Text("none".into())));
    assert_eq!(
        map_get_int(map, 0x02)
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0x99u8; 40]
    );
    assert!(map_get_int(map, 0x03).unwrap().is_map());
    let ext = map_get_int(map, 0x06).unwrap().as_map().unwrap();
    let prf = map_get_text(ext, "prf").unwrap().as_map().unwrap();
    assert_eq!(map_get_text(prf, "enabled"), Some(&Value::Bool(true)));
    let results = map_get_text(prf, "results").unwrap().as_map().unwrap();
    assert_eq!(
        map_get_text(results, "first")
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0x77u8; 32]
    );
}

#[test]
fn get_assertion_ctap_to_ipc_and_response_roundtrip() {
    let cbor = sample_get_assertion_cbor(true);
    assert_eq!(
        extract_origin_from_ctap_get_assertion(&cbor).unwrap(),
        "https://example.com"
    );

    let req = decode_ctap_get_assertion_to_ipc("https://example.com", &cbor).unwrap();
    match req {
        IpcRequest::PasskeyGet {
            origin,
            rp_id,
            challenge_b64,
            client_data_hash_b64,
            allow_credential_ids_b64,
            user_verification,
            prf_eval_first_b64,
            prf_eval_second_b64,
        } => {
            assert_eq!(origin, "https://example.com");
            assert_eq!(rp_id, "example.com");
            assert!(challenge_b64.is_empty());
            assert_eq!(
                client_data_hash_b64.as_deref(),
                Some(URL_SAFE_NO_PAD.encode([0x55u8; 32]).as_str())
            );
            assert_eq!(
                allow_credential_ids_b64,
                vec![URL_SAFE_NO_PAD.encode([9, 8, 7, 6])]
            );
            assert_eq!(user_verification, UserVerificationRequirement::Required);
            assert_eq!(
                prf_eval_first_b64.as_deref(),
                Some(URL_SAFE_NO_PAD.encode([0x21u8; 32]).as_str())
            );
            assert_eq!(
                prf_eval_second_b64.as_deref(),
                Some(URL_SAFE_NO_PAD.encode([0x22u8; 32]).as_str())
            );
        }
        other => panic!("expected PasskeyGet, got {other:?}"),
    }

    let ipc_resp = IpcResponse::PasskeyAssertion {
        credential_id_b64: URL_SAFE_NO_PAD.encode([9, 8, 7, 6]),
        authenticator_data_b64: URL_SAFE_NO_PAD.encode([0xABu8; 37]),
        client_data_json_b64: URL_SAFE_NO_PAD.encode(b"{}"),
        signature_b64: URL_SAFE_NO_PAD.encode([0xCDu8; 64]),
        user_handle_b64: Some(URL_SAFE_NO_PAD.encode([0xAA, 0xBB])),
        prf_first_b64: Some(secret_string(URL_SAFE_NO_PAD.encode([0x31u8; 32]))),
        prf_second_b64: Some(secret_string(URL_SAFE_NO_PAD.encode([0x32u8; 32]))),
    };

    let ctap_resp = encode_ipc_passkey_assertion_to_ctap(&ipc_resp).unwrap();
    let decoded = cbor_decode(&ctap_resp);
    let map = decoded.as_map().unwrap();
    let cred = map_get_int(map, 0x01).unwrap().as_map().unwrap();
    assert_eq!(
        map_get_text(cred, "id")
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[9, 8, 7, 6]
    );
    assert_eq!(
        map_get_text(cred, "type"),
        Some(&Value::Text("public-key".into()))
    );
    assert_eq!(
        map_get_int(map, 0x02)
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0xABu8; 37]
    );
    assert_eq!(
        map_get_int(map, 0x03)
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0xCDu8; 64]
    );
    let user = map_get_int(map, 0x04).unwrap().as_map().unwrap();
    assert_eq!(
        map_get_text(user, "id")
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0xAA, 0xBB]
    );
    let ext = map_get_int(map, 0x08).unwrap().as_map().unwrap();
    let prf_results = map_get_text(
        map_get_text(ext, "prf").unwrap().as_map().unwrap(),
        "results",
    )
    .unwrap()
    .as_map()
    .unwrap();
    assert_eq!(
        map_get_text(prf_results, "first")
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0x31u8; 32]
    );
    assert_eq!(
        map_get_text(prf_results, "second")
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0x32u8; 32]
    );
}

#[test]
fn ctap_decoder_rejects_malformed_oversized_duplicate_and_invalid_payloads() {
    // Empty payload
    assert!(matches!(
        decode_ctap_make_credential_to_ipc("https://example.com", &[]),
        Err(WinPluginError::InvalidCbor(_))
    ));
    // Oversized payload
    let huge = vec![0xA0u8; MAX_CTAP_CBOR_BYTES + 1];
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("https://example.com", &huge),
        Err(WinPluginError::InvalidCbor(_))
    ));
    // Trailing garbage bytes
    let mut with_trailing = sample_get_assertion_cbor(false);
    with_trailing.push(0x00);
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("https://example.com", &with_trailing),
        Err(WinPluginError::InvalidCbor(_))
    ));
    // Invalid origin scheme
    let valid_get = sample_get_assertion_cbor(false);
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("http://evil.example", &valid_get),
        Err(WinPluginError::InvalidCbor(_))
    ));
    // Wrong clientDataHash length (16 instead of 32)
    let bad_hash = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text("example.com".into()),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Bytes(vec![0u8; 16]),
        ),
    ]));
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("https://example.com", &bad_hash),
        Err(WinPluginError::InvalidCbor(_))
    ));
    // Duplicate integer map keys
    let dup_keys = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text("a.example".into()),
        ),
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text("b.example".into()),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Bytes(vec![0u8; 32]),
        ),
    ]));
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("https://a.example", &dup_keys),
        Err(WinPluginError::InvalidCbor(_))
    ));
    // makeCredential with options.up = false violates CTAP 2.1
    let bad_up = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Bytes(vec![1u8; 32]),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Map(vec![(
                Value::Text("id".into()),
                Value::Text("example.com".into()),
            )]),
        ),
        (
            Value::Integer(Integer::from(3u8)),
            Value::Map(vec![
                (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3])),
                (Value::Text("name".into()), Value::Text("bob".into())),
            ]),
        ),
        (
            Value::Integer(Integer::from(4u8)),
            Value::Array(vec![Value::Map(vec![
                (Value::Text("type".into()), Value::Text("public-key".into())),
                (
                    Value::Text("alg".into()),
                    Value::Integer(Integer::from(-7i32)),
                ),
            ])]),
        ),
        (
            Value::Integer(Integer::from(7u8)),
            Value::Map(vec![(Value::Text("up".into()), Value::Bool(false))]),
        ),
    ]));
    assert!(matches!(
        decode_ctap_make_credential_to_ipc("https://example.com", &bad_up),
        Err(WinPluginError::InvalidCbor(_))
    ));

    // Error mapping verification
    assert!(matches!(
        map_ipc_error_code(IpcErrorCode::VaultLocked, "locked"),
        WinPluginError::VaultUnavailable(_)
    ));
    assert!(matches!(
        map_ipc_error_code(IpcErrorCode::UserDenied, "denied"),
        WinPluginError::UserCancelled
    ));
    assert!(matches!(
        encode_ipc_passkey_assertion_to_ctap(&IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "denied".into(),
        }),
        Err(WinPluginError::UserCancelled)
    ));
}

fn make_credential_cbor_with_rp_id(rp_id: &str) -> Vec<u8> {
    cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Bytes(vec![0x42u8; 32]),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Map(vec![
                (Value::Text("id".into()), Value::Text(rp_id.into())),
                (Value::Text("name".into()), Value::Text("Test RP".into())),
            ]),
        ),
        (
            Value::Integer(Integer::from(3u8)),
            Value::Map(vec![
                (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3, 4])),
                (Value::Text("name".into()), Value::Text("alice".into())),
            ]),
        ),
        (
            Value::Integer(Integer::from(4u8)),
            Value::Array(vec![Value::Map(vec![
                (Value::Text("type".into()), Value::Text("public-key".into())),
                (
                    Value::Text("alg".into()),
                    Value::Integer(Integer::from(-49i32)),
                ),
            ])]),
        ),
    ]))
}

fn get_assertion_cbor_with_rp_id(rp_id: &str) -> Vec<u8> {
    cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text(rp_id.into()),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Bytes(vec![0x55u8; 32]),
        ),
    ]))
}

#[test]
fn ctap_rejects_public_suffix_ip_literal_and_malformed_rp_ids() {
    let invalid_rp_ids = [
        // Public suffixes (ICANN and Private PSL)
        "co.uk",
        "github.io",
        "com",
        // IPv4 / IPv6 literals
        "127.0.0.1",
        "192.168.1.1",
        "::1",
        "[::1]",
        // Ports, schemes, leading/trailing/double dots, percent-encoding, whitespace
        "evil.com:8443",
        "https://example.com",
        ".example.com",
        "example.com.",
        "example..com",
        "exam%20ple.com",
        " example.com",
        "example.com ",
        "exam ple.com",
        "a:b:c",
        "",
    ];

    for bad_rp_id in invalid_rp_ids {
        let make_cbor = make_credential_cbor_with_rp_id(bad_rp_id);
        assert!(
            matches!(
                extract_origin_from_ctap_make_credential(&make_cbor),
                Err(WinPluginError::InvalidCbor(_))
            ),
            "expected extract_origin_from_ctap_make_credential to reject rpId '{bad_rp_id}'"
        );
        assert!(
            matches!(
                decode_ctap_make_credential_to_ipc("https://example.com", &make_cbor),
                Err(WinPluginError::InvalidCbor(_))
            ),
            "expected decode_ctap_make_credential_to_ipc to reject rpId '{bad_rp_id}'"
        );

        let get_cbor = get_assertion_cbor_with_rp_id(bad_rp_id);
        assert!(
            matches!(
                extract_origin_from_ctap_get_assertion(&get_cbor),
                Err(WinPluginError::InvalidCbor(_))
            ),
            "expected extract_origin_from_ctap_get_assertion to reject rpId '{bad_rp_id}'"
        );
        assert!(
            matches!(
                decode_ctap_get_assertion_to_ipc("https://example.com", &get_cbor),
                Err(WinPluginError::InvalidCbor(_))
            ),
            "expected decode_ctap_get_assertion_to_ipc to reject rpId '{bad_rp_id}'"
        );
    }

    // Valid domains and localhost normalize cleanly.
    let valid_cases = [
        ("example.com", "https://example.com", "example.com"),
        ("EXAMPLE.COM", "https://example.com", "example.com"),
        ("bbc.co.uk", "https://bbc.co.uk", "bbc.co.uk"),
        (
            "alice.github.io",
            "https://alice.github.io",
            "alice.github.io",
        ),
        ("localhost", "http://localhost", "localhost"),
    ];
    for (rp_id, expected_origin, expected_rp) in valid_cases {
        let make_cbor = make_credential_cbor_with_rp_id(rp_id);
        assert_eq!(
            extract_origin_from_ctap_make_credential(&make_cbor).unwrap(),
            expected_origin
        );
        match decode_ctap_make_credential_to_ipc(expected_origin, &make_cbor).unwrap() {
            IpcRequest::PasskeyCreate { rp_id, .. } => assert_eq!(rp_id, expected_rp),
            other => panic!("expected PasskeyCreate, got {other:?}"),
        }

        let get_cbor = get_assertion_cbor_with_rp_id(rp_id);
        assert_eq!(
            extract_origin_from_ctap_get_assertion(&get_cbor).unwrap(),
            expected_origin
        );
        match decode_ctap_get_assertion_to_ipc(expected_origin, &get_cbor).unwrap() {
            IpcRequest::PasskeyGet { rp_id, .. } => assert_eq!(rp_id, expected_rp),
            other => panic!("expected PasskeyGet, got {other:?}"),
        }
    }
}

#[test]
fn ctap_rejects_duplicate_text_keys_in_nested_maps() {
    let base_params = Value::Array(vec![Value::Map(vec![
        (Value::Text("type".into()), Value::Text("public-key".into())),
        (
            Value::Text("alg".into()),
            Value::Integer(Integer::from(-49i32)),
        ),
    ])]);

    // 1. Duplicate key inside `rp` map: {"id": "good.example.com", "id": "evil.example.com"}
    let dup_rp = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Bytes(vec![0x42u8; 32]),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Map(vec![
                (
                    Value::Text("id".into()),
                    Value::Text("good.example.com".into()),
                ),
                (
                    Value::Text("id".into()),
                    Value::Text("evil.example.com".into()),
                ),
            ]),
        ),
        (
            Value::Integer(Integer::from(3u8)),
            Value::Map(vec![
                (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3])),
                (Value::Text("name".into()), Value::Text("alice".into())),
            ]),
        ),
        (Value::Integer(Integer::from(4u8)), base_params.clone()),
    ]));
    assert!(matches!(
        extract_origin_from_ctap_make_credential(&dup_rp),
        Err(WinPluginError::InvalidCbor(_))
    ));
    assert!(matches!(
        decode_ctap_make_credential_to_ipc("https://good.example.com", &dup_rp),
        Err(WinPluginError::InvalidCbor(_))
    ));

    // 2. Duplicate key inside `user` map
    let dup_user = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Bytes(vec![0x42u8; 32]),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Map(vec![(
                Value::Text("id".into()),
                Value::Text("example.com".into()),
            )]),
        ),
        (
            Value::Integer(Integer::from(3u8)),
            Value::Map(vec![
                (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3])),
                (Value::Text("name".into()), Value::Text("alice".into())),
                (Value::Text("name".into()), Value::Text("mallory".into())),
            ]),
        ),
        (Value::Integer(Integer::from(4u8)), base_params.clone()),
    ]));
    assert!(matches!(
        decode_ctap_make_credential_to_ipc("https://example.com", &dup_user),
        Err(WinPluginError::InvalidCbor(_))
    ));

    // 3. Duplicate key inside `options` map
    let dup_options = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text("example.com".into()),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Bytes(vec![0x55u8; 32]),
        ),
        (
            Value::Integer(Integer::from(5u8)),
            Value::Map(vec![
                (Value::Text("uv".into()), Value::Bool(true)),
                (Value::Text("uv".into()), Value::Bool(false)),
            ]),
        ),
    ]));
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("https://example.com", &dup_options),
        Err(WinPluginError::InvalidCbor(_))
    ));

    // 4. Duplicate key inside `extensions` and nested `extensions.prf.eval` maps
    let dup_ext = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text("example.com".into()),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Bytes(vec![0x55u8; 32]),
        ),
        (
            Value::Integer(Integer::from(4u8)),
            Value::Map(vec![
                (
                    Value::Text("prf".into()),
                    Value::Map(vec![(
                        Value::Text("eval".into()),
                        Value::Map(vec![(
                            Value::Text("first".into()),
                            Value::Bytes(vec![0x11u8; 32]),
                        )]),
                    )]),
                ),
                (
                    Value::Text("prf".into()),
                    Value::Map(vec![(
                        Value::Text("eval".into()),
                        Value::Map(vec![(
                            Value::Text("first".into()),
                            Value::Bytes(vec![0x22u8; 32]),
                        )]),
                    )]),
                ),
            ]),
        ),
    ]));
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("https://example.com", &dup_ext),
        Err(WinPluginError::InvalidCbor(_))
    ));

    let dup_prf_eval = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Bytes(vec![0x42u8; 32]),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Map(vec![(
                Value::Text("id".into()),
                Value::Text("example.com".into()),
            )]),
        ),
        (
            Value::Integer(Integer::from(3u8)),
            Value::Map(vec![
                (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3])),
                (Value::Text("name".into()), Value::Text("alice".into())),
            ]),
        ),
        (Value::Integer(Integer::from(4u8)), base_params),
        (
            Value::Integer(Integer::from(6u8)),
            Value::Map(vec![(
                Value::Text("prf".into()),
                Value::Map(vec![(
                    Value::Text("eval".into()),
                    Value::Map(vec![
                        (Value::Text("first".into()), Value::Bytes(vec![0x11u8; 32])),
                        (Value::Text("first".into()), Value::Bytes(vec![0x22u8; 32])),
                    ]),
                )]),
            )]),
        ),
    ]));
    assert!(matches!(
        decode_ctap_make_credential_to_ipc("https://example.com", &dup_prf_eval),
        Err(WinPluginError::InvalidCbor(_))
    ));
}

#[test]
fn ctap_rejects_excessively_nested_cbor_payloads() {
    // Build a nested CBOR map inside `extensions` exceeding `MAX_CTAP_CBOR_DEPTH` (16).
    let mut nested = Value::Bool(true);
    for level in 0..(MAX_CTAP_CBOR_DEPTH + 2) {
        nested = Value::Map(vec![(Value::Text(format!("lvl{level}")), nested)]);
    }

    let deep_get_assertion = cbor_encode(&Value::Map(vec![
        (
            Value::Integer(Integer::from(1u8)),
            Value::Text("example.com".into()),
        ),
        (
            Value::Integer(Integer::from(2u8)),
            Value::Bytes(vec![0x55u8; 32]),
        ),
        (Value::Integer(Integer::from(4u8)), nested),
    ]));
    assert!(matches!(
        decode_ctap_get_assertion_to_ipc("https://example.com", &deep_get_assertion),
        Err(WinPluginError::InvalidCbor(_))
    ));

    // Also test deeply nested raw CBOR arrays (> 16 levels) without panicking or overflowing stack.
    let mut deep_array = Value::Null;
    for _ in 0..(MAX_CTAP_CBOR_DEPTH + 4) {
        deep_array = Value::Array(vec![deep_array]);
    }
    let deep_array_bytes = cbor_encode(&deep_array);
    assert!(matches!(
        decode_ctap_make_credential_to_ipc("https://example.com", &deep_array_bytes),
        Err(WinPluginError::InvalidCbor(_))
    ));
    assert!(matches!(
        extract_origin_from_ctap_get_assertion(&deep_array_bytes),
        Err(WinPluginError::InvalidCbor(_))
    ));
}

struct MockDesktopBridge {
    unlocked: AtomicBool,
    fail_status: AtomicBool,
    block_gate: Option<Arc<Notify>>,
    entered: Option<Arc<Notify>>,
}

#[async_trait::async_trait]
impl DesktopPasskeyBridge for MockDesktopBridge {
    async fn status(&self) -> Result<PluginLockStatus, WinPluginError> {
        if self.fail_status.load(Ordering::SeqCst) {
            return Err(WinPluginError::Ipc("simulated desktop offline".into()));
        }
        if self.unlocked.load(Ordering::SeqCst) {
            Ok(PluginLockStatus::Unlocked)
        } else {
            Ok(PluginLockStatus::Locked)
        }
    }

    async fn make_credential(&self, _req: IpcRequest) -> Result<IpcResponse, WinPluginError> {
        if let Some(entered) = &self.entered {
            entered.notify_one();
        }
        if let Some(gate) = &self.block_gate {
            gate.notified().await;
        }
        if !self.unlocked.load(Ordering::SeqCst) {
            return Ok(IpcResponse::Error {
                code: IpcErrorCode::VaultLocked,
                message: "vault locked".into(),
            });
        }
        Ok(IpcResponse::PasskeyCreated {
            credential_id_b64: URL_SAFE_NO_PAD.encode([0x44u8; 32]),
            attestation_object_b64: sample_attestation_object_b64(),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(b"{}"),
            public_key_b64: URL_SAFE_NO_PAD.encode([0x55u8; 32]),
            algorithm: -49,
            transports: vec!["internal".into()],
            prf_enabled: false,
            prf_first_b64: None,
        })
    }

    async fn get_assertion(&self, _req: IpcRequest) -> Result<IpcResponse, WinPluginError> {
        if !self.unlocked.load(Ordering::SeqCst) {
            return Ok(IpcResponse::Error {
                code: IpcErrorCode::VaultLocked,
                message: "vault locked".into(),
            });
        }
        Ok(IpcResponse::PasskeyAssertion {
            credential_id_b64: URL_SAFE_NO_PAD.encode([0x44u8; 32]),
            authenticator_data_b64: URL_SAFE_NO_PAD.encode([0x12u8; 37]),
            client_data_json_b64: URL_SAFE_NO_PAD.encode(b"{}"),
            signature_b64: URL_SAFE_NO_PAD.encode([0x34u8; 64]),
            user_handle_b64: None,
            prf_first_b64: None,
            prf_second_b64: None,
        })
    }
}

#[tokio::test]
async fn handler_enforces_fail_closed_lock_status_signature_check_and_cancellation() {
    let entered = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let bridge = Arc::new(MockDesktopBridge {
        unlocked: AtomicBool::new(true),
        fail_status: AtomicBool::new(true),
        block_gate: Some(Arc::clone(&gate)),
        entered: Some(Arc::clone(&entered)),
    });
    let handler = Arc::new(
        PluginAuthenticatorHandler::new(Arc::clone(&bridge))
            .with_signature_verifier(Arc::new(RequireNonEmptySignatureVerifier)),
    );

    // 1. Fail-closed lock status when desktop IPC fails.
    assert_eq!(handler.get_lock_status().await, PluginLockStatus::Locked);
    bridge.fail_status.store(false, Ordering::SeqCst);
    assert_eq!(handler.get_lock_status().await, PluginLockStatus::Unlocked);

    // 2. Empty request signature is rejected before invoking bridge.
    let bad_sig_req = PluginOperationRequest {
        transaction_id: Uuid::now_v7(),
        origin: "https://example.com".into(),
        encoded_request: sample_get_assertion_cbor(false),
        request_signature: Vec::new(),
    };
    assert!(matches!(
        handler.get_assertion(bad_sig_req).await,
        Err(WinPluginError::InvalidRequestSignature(_))
    ));

    // 3. Cancellation interrupts an in-flight MakeCredential cleanly and drops tracking state.
    let tx_id = Uuid::now_v7();
    let handler_bg = Arc::clone(&handler);
    let task = tokio::spawn(async move {
        handler_bg
            .make_credential(PluginOperationRequest {
                transaction_id: tx_id,
                origin: "https://example.com".into(),
                encoded_request: sample_make_credential_cbor(&[-49, -7], false),
                request_signature: vec![0xDE, 0xAD, 0xBE, 0xEF],
            })
            .await
    });

    entered.notified().await;
    assert_eq!(handler.active_operation_count(), 1);

    // Unauthenticated CancelOperation (empty signature) MUST be rejected and leave the ceremony active.
    assert!(matches!(
        handler.cancel_operation(tx_id, &[]),
        Err(WinPluginError::InvalidRequestSignature(_))
    ));
    assert_eq!(handler.active_operation_count(), 1);

    // Authenticated CancelOperation interrupts the in-flight MakeCredential cleanly.
    assert!(handler.cancel_operation(tx_id, &[0xCA, 0xFE]).unwrap());
    let outcome = task.await.unwrap();
    assert!(matches!(outcome, Err(WinPluginError::UserCancelled)));
    assert_eq!(handler.active_operation_count(), 0);
}

#[tokio::test]
async fn handler_rejects_null_hwnd_default_unverified_and_replayed_requests() {
    // 1. Null h_wnd must fail closed instead of skipping Windows Hello UV.
    assert!(matches!(
        validate_uv_hwnd_non_null(true),
        Err(WinPluginError::UserVerificationFailed(_))
    ));

    let bridge = Arc::new(MockDesktopBridge {
        unlocked: AtomicBool::new(true),
        fail_status: AtomicBool::new(false),
        block_gate: None,
        entered: None,
    });

    // 2. Default PluginAuthenticatorHandler::new fails closed until a verifier is attached.
    let fail_closed = PluginAuthenticatorHandler::new(Arc::clone(&bridge));
    assert!(matches!(
        fail_closed
            .get_assertion(PluginOperationRequest {
                transaction_id: Uuid::now_v7(),
                origin: "https://example.com".into(),
                encoded_request: sample_get_assertion_cbor(false),
                request_signature: vec![0xAA; 64],
            })
            .await,
        Err(WinPluginError::InvalidRequestSignature(_))
    ));
    assert!(matches!(
        fail_closed.cancel_operation(Uuid::now_v7(), &[0xAA; 64]),
        Err(WinPluginError::InvalidRequestSignature(_))
    ));

    // 3. Replaying either transaction_id or captured encoded_request payload MUST fail closed.
    let handler = PluginAuthenticatorHandler::new(Arc::clone(&bridge))
        .with_signature_verifier(Arc::new(RequireNonEmptySignatureVerifier));
    let first_tx = Uuid::now_v7();
    let captured_cbor = sample_get_assertion_cbor(false);
    let captured_sig = vec![0x11; 64];

    // Nil transaction_id rejected.
    assert!(matches!(
        handler
            .get_assertion(PluginOperationRequest {
                transaction_id: Uuid::nil(),
                origin: "https://example.com".into(),
                encoded_request: captured_cbor.clone(),
                request_signature: captured_sig.clone(),
            })
            .await,
        Err(WinPluginError::InvalidRequestSignature(_))
    ));

    // First legitimate request succeeds.
    handler
        .get_assertion(PluginOperationRequest {
            transaction_id: first_tx,
            origin: "https://example.com".into(),
            encoded_request: captured_cbor.clone(),
            request_signature: captured_sig.clone(),
        })
        .await
        .expect("initial signed assertion succeeds");

    // Replaying exact same transaction_id with a different payload fails closed.
    assert!(matches!(
        handler
            .get_assertion(PluginOperationRequest {
                transaction_id: first_tx,
                origin: "https://example.com".into(),
                encoded_request: sample_get_assertion_cbor(true),
                request_signature: captured_sig.clone(),
            })
            .await,
        Err(WinPluginError::InvalidRequestSignature(_))
    ));

    // Replaying captured encoded_request with a fresh attacker-chosen transaction_id fails closed.
    assert!(matches!(
        handler
            .get_assertion(PluginOperationRequest {
                transaction_id: Uuid::now_v7(),
                origin: "https://example.com".into(),
                encoded_request: captured_cbor,
                request_signature: captured_sig,
            })
            .await,
        Err(WinPluginError::InvalidRequestSignature(_))
    ));
}

#[cfg(unix)]
fn temp_ipc_endpoint(dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
    IpcEndpoint::UnixPath(dir.path().join(name))
}

#[cfg(windows)]
fn temp_ipc_endpoint(_dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
    IpcEndpoint::NamedPipe(format!("arxiph-win-plugin-test-{name}-{}", Uuid::now_v7()))
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn ipc_bridge_end_to_end_xwing_pairing_and_passkey_ceremonies() {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = temp_ipc_endpoint(&dir, "win-plugin.sock");
    let cred_file = PairedCredentialFile::new(dir.path().join(WIN_PLUGIN_PAIRING_FILENAME));
    let bridge = Arc::new(IpcDesktopPasskeyBridge::new(endpoint.clone(), cred_file));

    // Unpaired bridge must fail closed before opening any socket.
    assert!(!bridge.is_paired().unwrap());
    assert!(matches!(
        bridge.status().await,
        Err(WinPluginError::VaultUnavailable(_))
    ));

    let listener = IpcListener::bind(&endpoint).unwrap();
    let server_identity = XWingKeypair::generate().unwrap();
    let now = 1_770_000_000u64;

    let server_task = tokio::spawn(async move {
        // Connection 1: X-Wing pairing ceremony.
        let conn1 = listener.accept().await.unwrap();
        let pairing = ServerPairingTransport::begin(conn1, &server_identity, now)
            .await
            .unwrap();
        let server_code = pairing.prompt().code;
        let record = pairing.approve_and_finish(now + 1).await.unwrap();

        let mut store = InMemoryPairedClientStore::new();
        store.insert(record);

        // Connection 2: Authenticated XChaCha20-Poly1305 RPC session handling Status + Create + Get.
        let conn2 = listener.accept().await.unwrap();
        let mut ch = AuthenticatedServerChannel::accept(conn2, &store)
            .await
            .unwrap();

        // 1. Status -> Unlocked
        let req1 = ch.recv_request().await.unwrap();
        assert!(matches!(req1.payload, IpcRequest::Status));
        ch.send_response(
            req1.id,
            &IpcResponse::Status {
                locked: false,
                unlocked_vault_ids: vec![Uuid::now_v7()],
                protocol_version: PROTOCOL_VERSION,
                app_version: "0.1.0".into(),
            },
        )
        .await
        .unwrap();

        // 2. PasskeyCreate -> PasskeyCreated (PQ ML-DSA-65)
        let req2 = ch.recv_request().await.unwrap();
        match &req2.payload {
            IpcRequest::PasskeyCreate {
                rp_id,
                challenge_b64,
                client_data_hash_b64,
                pub_key_cred_params,
                ..
            } => {
                assert_eq!(rp_id, "example.com");
                assert!(challenge_b64.is_empty());
                assert_eq!(
                    client_data_hash_b64.as_deref(),
                    Some(URL_SAFE_NO_PAD.encode([0x42u8; 32]).as_str())
                );
                assert_eq!(pub_key_cred_params.first(), Some(&-49));
            }
            other => panic!("expected PasskeyCreate, got {other:?}"),
        }
        ch.send_response(
            req2.id,
            &IpcResponse::PasskeyCreated {
                credential_id_b64: URL_SAFE_NO_PAD.encode([0x7Au8; 32]),
                attestation_object_b64: sample_attestation_object_b64(),
                client_data_json_b64: URL_SAFE_NO_PAD.encode(b"{}"),
                public_key_b64: URL_SAFE_NO_PAD.encode([0x8Bu8; 32]),
                algorithm: -49,
                transports: vec!["internal".into(), "hybrid".into()],
                prf_enabled: true,
                prf_first_b64: Some(secret_string(URL_SAFE_NO_PAD.encode([0x9Cu8; 32]))),
            },
        )
        .await
        .unwrap();

        // 3. PasskeyGet -> PasskeyAssertion
        let req3 = ch.recv_request().await.unwrap();
        assert!(matches!(req3.payload, IpcRequest::PasskeyGet { .. }));
        ch.send_response(
            req3.id,
            &IpcResponse::PasskeyAssertion {
                credential_id_b64: URL_SAFE_NO_PAD.encode([0x7Au8; 32]),
                authenticator_data_b64: URL_SAFE_NO_PAD.encode([0xABu8; 37]),
                client_data_json_b64: URL_SAFE_NO_PAD.encode(b"{}"),
                signature_b64: URL_SAFE_NO_PAD.encode([0xEFu8; 64]),
                user_handle_b64: Some(URL_SAFE_NO_PAD.encode([0xAA, 0xBB])),
                prf_first_b64: None,
                prf_second_b64: None,
            },
        )
        .await
        .unwrap();

        ch.close();
        server_code
    });

    let mut client_code = None;
    let creds = bridge
        .pair_with_desktop(|code| {
            client_code = Some(code);
        })
        .await
        .unwrap();
    assert!(bridge.is_paired().unwrap());
    assert_eq!(creds.label, "Arxiph Windows Passkey Plugin");

    let handler = PluginAuthenticatorHandler::new(Arc::clone(&bridge))
        .with_signature_verifier(Arc::new(RequireNonEmptySignatureVerifier));
    assert_eq!(handler.get_lock_status().await, PluginLockStatus::Unlocked);

    let create_out = handler
        .make_credential(PluginOperationRequest {
            transaction_id: Uuid::now_v7(),
            origin: "https://example.com".into(),
            encoded_request: sample_make_credential_cbor(&[-7, -49], true),
            request_signature: vec![0xDE, 0xAD, 0xBE, 0xEF],
        })
        .await
        .unwrap();
    let create_cbor = cbor_decode(&create_out.encoded_response);
    assert_eq!(
        map_get_int(create_cbor.as_map().unwrap(), 0x01),
        Some(&Value::Text("none".into()))
    );

    let get_out = handler
        .get_assertion(PluginOperationRequest {
            transaction_id: Uuid::now_v7(),
            origin: "https://example.com".into(),
            encoded_request: sample_get_assertion_cbor(false),
            request_signature: vec![0xCA, 0xFE, 0xBA, 0xBE],
        })
        .await
        .unwrap();
    let get_cbor = cbor_decode(&get_out.encoded_response);
    assert_eq!(
        map_get_int(get_cbor.as_map().unwrap(), 0x03)
            .unwrap()
            .as_bytes()
            .unwrap()
            .as_slice(),
        &[0xEFu8; 64]
    );

    let server_code = server_task.await.unwrap();
    assert_eq!(client_code, Some(server_code));

    bridge.unpair().await.unwrap();
    assert!(!bridge.is_paired().unwrap());
}

#[test]
fn windows_appx_manifest_matches_clsid_and_contract_requirements() {
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("platforms")
        .join("windows")
        .join("AppxManifest.xml");
    let xml = std::fs::read_to_string(&manifest_path).unwrap();

    assert!(xml.contains(ARXIPH_PLUGIN_CLSID_STR));
    assert!(xml.contains("Name=\"com.arxiph.windows\""));
    assert!(xml.contains("Publisher=\"CN=Arxiph Dev\""));
    assert!(xml.contains("Version=\"0.1.0.0\""));
    assert!(xml.contains("ProcessorArchitecture=\"x64\""));
    assert!(xml.contains("MinVersion=\"10.0.26100.0\""));
    assert!(xml.contains("MaxVersionTested=\"10.0.26100.0\""));
    assert!(xml.contains("Category=\"windows.comServer\""));
    assert!(xml.contains("Executable=\"arxiph-app.exe\""));
    assert!(xml.contains("Executable=\"arxiph-win-plugin.exe\""));
    assert!(xml.contains("Assets\\Square44x44Logo.png"));
    assert!(xml.contains("Assets\\Square150x150Logo.png"));
    assert!(xml.contains("Assets\\StoreLogo.png"));
    assert!(xml.contains("rescap:Capability Name=\"runFullTrust\""));
    assert!(!xml.to_ascii_lowercase().contains("orchidb"));
}
