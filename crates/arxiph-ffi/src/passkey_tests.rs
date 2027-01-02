// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unit tests for `arxiph_ffi::passkey` (web origins, pre-hashed clientDataHash, and
//! DAL-verified Android native origins).

use std::sync::{Arc, Mutex};

use arxiph_core::passkey::{InMemoryPasskeyStorage, PasskeyError, StoredPasskey};
use passkey_types::ctap2::AuthenticatorData;

use super::*;
use crate::types::{
    FfiAndroidAssetLinkProof, FfiPasskeyAssertionAndroidNativeRequest,
    FfiPasskeyCreateAndroidNativeRequest,
};

/// Shared in-memory [`PasskeyStorage`] handle for multi-ceremony unit tests.
#[derive(Clone, Default)]
struct SharedMemoryPasskeyStorage(Arc<Mutex<InMemoryPasskeyStorage>>);

#[async_trait::async_trait]
impl PasskeyStorage for SharedMemoryPasskeyStorage {
    async fn list_for_rp(&self, rp_id: &str) -> Result<Vec<StoredPasskey>, PasskeyError> {
        let snapshot = {
            let guard = self
                .0
                .lock()
                .map_err(|_| PasskeyError::Storage("lock poisoned".to_owned()))?;
            guard.clone()
        };
        snapshot.list_for_rp(rp_id).await
    }

    async fn save(&mut self, passkey: StoredPasskey) -> Result<(), PasskeyError> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| PasskeyError::Storage("lock poisoned".to_owned()))?;
        guard.insert(passkey)
    }

    async fn update(&mut self, passkey: &StoredPasskey) -> Result<(), PasskeyError> {
        let mut snapshot = {
            let guard = self
                .0
                .lock()
                .map_err(|_| PasskeyError::Storage("lock poisoned".to_owned()))?;
            guard.clone()
        };
        snapshot.update(passkey).await?;
        let mut guard = self
            .0
            .lock()
            .map_err(|_| PasskeyError::Storage("lock poisoned".to_owned()))?;
        *guard = snapshot;
        Ok(())
    }
}

fn sample_dal_json(package_name: &str, cert_byte: u8) -> String {
    let fp = (0..32)
        .map(|_| format!("{cert_byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    format!(
        r#"[{{
            "relation": ["delegate_permission/common.get_login_creds"],
            "target": {{
                "namespace": "android_app",
                "package_name": "{package_name}",
                "sha256_cert_fingerprints": ["{fp}"]
            }}
        }}]"#
    )
}

#[tokio::test]
async fn make_credential_and_get_assertion_roundtrip_pq_and_classical() {
    let storage = SharedMemoryPasskeyStorage::default();

    // 1. Default (empty pub_key_cred_params) selects PQ ML-DSA-65 (-49) when pq-passkeys is on.
    let pq_res = run_make_credential(
        storage.clone(),
        FfiPasskeyCreateRequest {
            origin: "https://login.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_id: b"user-pq-1".to_vec(),
            user_name: "alice@example.com".to_owned(),
            user_display_name: "Alice".to_owned(),
            challenge: b"pq-challenge-bytes-32-bytes-long".to_vec(),
            pub_key_cred_params: vec![],
            user_verification_required: true,
            user_verified: true,
        },
        1_767_052_800_000,
    )
    .await
    .expect("PQ make_credential succeeds");

    assert_eq!(pq_res.algorithm, -49); // ML-DSA-65
    assert!(!pq_res.credential_id.is_empty());
    assert!(!pq_res.attestation_object.is_empty());
    let client_data_str =
        std::str::from_utf8(&pq_res.client_data_json).expect("valid UTF-8 clientDataJSON");
    assert!(client_data_str.contains(r#""type":"webauthn.create""#));
    assert!(client_data_str.contains(r#""origin":"https://login.example.com""#));

    // 2. Assertion using single-element allow_credential_ids verifies signature & increments counter.
    let assert_res = run_get_assertion(
        storage.clone(),
        FfiPasskeyAssertionRequest {
            origin: "https://app.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            challenge: b"assert-challenge-bytes".to_vec(),
            allow_credential_ids: vec![pq_res.credential_id.clone()],
            user_verification_required: true,
            user_verified: true,
        },
    )
    .await
    .expect("PQ get_assertion succeeds");

    assert_eq!(assert_res.credential_id, pq_res.credential_id);
    assert_eq!(
        assert_res.user_handle.as_deref(),
        Some(b"user-pq-1".as_slice())
    );

    let stored = storage
        .0
        .lock()
        .expect("lock")
        .get_by_id(&pq_res.credential_id)
        .expect("stored")
        .clone();
    assert_eq!(stored.sign_count, 1);

    let auth_data =
        AuthenticatorData::from_slice(&assert_res.authenticator_data).expect("valid auth_data");
    let hash = RustCryptoSha2::sha256(&assert_res.client_data_json);
    stored
        .verify_assertion(&auth_data, &hash, &assert_res.signature)
        .expect("ML-DSA-65 assertion signature must verify");

    // 3. Classical ES256 (-7) fallback when RP only advertises classical algorithms.
    let es256_res = run_make_credential(
        storage.clone(),
        FfiPasskeyCreateRequest {
            origin: "https://legacy.example.org".to_owned(),
            rp_id: "example.org".to_owned(),
            rp_name: Some("Legacy RP".to_owned()),
            user_id: b"user-es256".to_vec(),
            user_name: "bob@example.org".to_owned(),
            user_display_name: "Bob".to_owned(),
            challenge: b"legacy-challenge".to_vec(),
            pub_key_cred_params: vec![-7],
            user_verification_required: true,
            user_verified: true,
        },
        1_767_052_801_000,
    )
    .await
    .expect("ES256 fallback succeeds");
    assert_eq!(es256_res.algorithm, -7);
}

#[tokio::test]
async fn rejects_public_suffix_mismatched_rp_id_and_unverified_android_origin() {
    let storage = SharedMemoryPasskeyStorage::default();
    let err = run_make_credential(
        storage.clone(),
        FfiPasskeyCreateRequest {
            origin: "https://app.example.co.uk".to_owned(),
            rp_id: "co.uk".to_owned(),
            rp_name: None,
            user_id: b"u1".to_vec(),
            user_name: "u1".to_owned(),
            user_display_name: "U1".to_owned(),
            challenge: b"chal".to_vec(),
            pub_key_cred_params: vec![-7],
            user_verification_required: true,
            user_verified: true,
        },
        1_000,
    )
    .await
    .expect_err("public suffix RP ID must be rejected");
    assert!(matches!(err, FfiError::Passkey { .. }));

    // Unverified android:apk-key-hash origin MUST be rejected on both raw and pre-hashed paths.
    let android_origin =
        "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();
    let raw_err = run_make_credential(
        storage.clone(),
        FfiPasskeyCreateRequest {
            origin: android_origin.clone(),
            rp_id: "github.com".to_owned(),
            rp_name: None,
            user_id: b"u1".to_vec(),
            user_name: "u1".to_owned(),
            user_display_name: "U1".to_owned(),
            challenge: b"chal".to_vec(),
            pub_key_cred_params: vec![-7],
            user_verification_required: true,
            user_verified: true,
        },
        1_000,
    )
    .await
    .expect_err("unverified android origin must be rejected");
    assert!(matches!(raw_err, FfiError::Passkey { .. }));

    let prehash_err = run_make_credential_with_client_data_hash(
        storage.clone(),
        FfiPasskeyCreateWithHashRequest {
            origin: android_origin,
            rp_id: "github.com".to_owned(),
            rp_name: None,
            user_id: b"u1".to_vec(),
            user_name: "u1".to_owned(),
            user_display_name: "U1".to_owned(),
            client_data_hash: vec![0xA5; 32],
            pub_key_cred_params: vec![-7],
            user_verification_required: true,
            user_verified: true,
        },
        1_000,
    )
    .await
    .expect_err("pre-hashed android origin must be rejected");
    assert!(matches!(prehash_err, FfiError::Passkey { .. }));
    assert!(storage.0.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn pre_hashed_client_data_hash_signs_without_double_hashing_for_verified_web_origin() {
    let storage = SharedMemoryPasskeyStorage::default();
    let exact_create_hash = [0xA5u8; 32];
    let exact_assert_hash = [0x5Au8; 32];

    // Invalid length must be rejected before storing anything.
    let bad_len = run_make_credential_with_client_data_hash(
        storage.clone(),
        FfiPasskeyCreateWithHashRequest {
            origin: "https://login.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_id: b"user-prehash".to_vec(),
            user_name: "alice@example.com".to_owned(),
            user_display_name: "Alice".to_owned(),
            client_data_hash: vec![0xAA; 16],
            pub_key_cred_params: vec![-49, -7],
            user_verification_required: true,
            user_verified: true,
        },
        1_767_052_810_000,
    )
    .await
    .expect_err("non-32-byte clientDataHash must be rejected");
    assert!(matches!(bad_len, FfiError::Passkey { .. }));

    // Pre-hashed create over verified HTTPS origin succeeds and leaves client_data_json empty.
    let web_origin = "https://login.example.com".to_owned();
    let created = run_make_credential_with_client_data_hash(
        storage.clone(),
        FfiPasskeyCreateWithHashRequest {
            origin: web_origin.clone(),
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_id: b"user-prehash".to_vec(),
            user_name: "alice@example.com".to_owned(),
            user_display_name: "Alice".to_owned(),
            client_data_hash: exact_create_hash.to_vec(),
            pub_key_cred_params: vec![-49, -7],
            user_verification_required: true,
            user_verified: true,
        },
        1_767_052_811_000,
    )
    .await
    .expect("pre-hashed make_credential succeeds");
    assert_eq!(created.algorithm, -49);
    assert!(created.client_data_json.is_empty());

    // Pre-hashed assertion must sign directly over `exact_assert_hash` (zero double hashing).
    let asserted = run_get_assertion_with_client_data_hash(
        storage.clone(),
        FfiPasskeyAssertionWithHashRequest {
            origin: web_origin,
            rp_id: "example.com".to_owned(),
            client_data_hash: exact_assert_hash.to_vec(),
            allow_credential_ids: vec![created.credential_id.clone()],
            user_verification_required: true,
            user_verified: true,
        },
    )
    .await
    .expect("pre-hashed get_assertion succeeds");
    assert!(asserted.client_data_json.is_empty());

    let stored = storage
        .0
        .lock()
        .expect("lock")
        .get_by_id(&created.credential_id)
        .expect("stored")
        .clone();
    let auth_data =
        AuthenticatorData::from_slice(&asserted.authenticator_data).expect("valid auth_data");
    stored
        .verify_assertion(&auth_data, &exact_assert_hash, &asserted.signature)
        .expect("signature must verify directly over exact pre-hashed 32-byte clientDataHash");
}

#[tokio::test]
async fn android_native_passkey_requires_verified_dal_proof() {
    let storage = SharedMemoryPasskeyStorage::default();
    let valid_dal = sample_dal_json("com.example.app", 0x7E);

    // Mismatched certificate fingerprint MUST fail closed before storing anything.
    let bad_cert = run_make_credential_android_native(
        storage.clone(),
        FfiPasskeyCreateAndroidNativeRequest {
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_id: b"android-user-1".to_vec(),
            user_name: "alice@example.com".to_owned(),
            user_display_name: "Alice".to_owned(),
            challenge: b"android-create-challenge".to_vec(),
            pub_key_cred_params: vec![-49, -7],
            user_verification_required: true,
            user_verified: true,
            asset_link_proof: FfiAndroidAssetLinkProof {
                package_name: "com.example.app".to_owned(),
                signing_cert_sha256: vec![0x11; 32],
                asset_links_json: valid_dal.clone(),
            },
        },
        1_767_052_820_000,
    )
    .await
    .expect_err("mismatched signing cert must fail DAL verification");
    assert!(matches!(bad_cert, FfiError::Passkey { .. }));
    assert!(storage.0.lock().expect("lock").is_empty());

    // Valid DAL proof succeeds and emits canonical android:apk-key-hash origin in clientDataJSON.
    let created = run_make_credential_android_native(
        storage.clone(),
        FfiPasskeyCreateAndroidNativeRequest {
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_id: b"android-user-1".to_vec(),
            user_name: "alice@example.com".to_owned(),
            user_display_name: "Alice".to_owned(),
            challenge: b"android-create-challenge".to_vec(),
            pub_key_cred_params: vec![-49, -7],
            user_verification_required: true,
            user_verified: true,
            asset_link_proof: FfiAndroidAssetLinkProof {
                package_name: "com.example.app".to_owned(),
                signing_cert_sha256: vec![0x7E; 32],
                asset_links_json: valid_dal.clone(),
            },
        },
        1_767_052_821_000,
    )
    .await
    .expect("DAL-verified android native create succeeds");
    let expected_origin = format!(
        "android:apk-key-hash:{}",
        URL_SAFE_NO_PAD.encode([0x7Eu8; 32])
    );
    let create_cdj = std::str::from_utf8(&created.client_data_json).expect("utf-8");
    assert!(create_cdj.contains(&format!(r#""origin":"{expected_origin}""#)));

    // Unauthorized caller package MUST be denied on assertion too.
    let bad_assert = run_get_assertion_android_native(
        storage.clone(),
        FfiPasskeyAssertionAndroidNativeRequest {
            rp_id: "example.com".to_owned(),
            challenge: b"android-assert-challenge".to_vec(),
            allow_credential_ids: vec![created.credential_id.clone()],
            user_verification_required: true,
            user_verified: true,
            asset_link_proof: FfiAndroidAssetLinkProof {
                package_name: "com.evil.phisher".to_owned(),
                signing_cert_sha256: vec![0x7E; 32],
                asset_links_json: valid_dal.clone(),
            },
        },
    )
    .await
    .expect_err("unauthorized package must fail DAL verification");
    assert!(matches!(bad_assert, FfiError::Passkey { .. }));

    // Authorized caller succeeds on assertion and signs over the derived android origin.
    let asserted = run_get_assertion_android_native(
        storage.clone(),
        FfiPasskeyAssertionAndroidNativeRequest {
            rp_id: "example.com".to_owned(),
            challenge: b"android-assert-challenge".to_vec(),
            allow_credential_ids: vec![created.credential_id.clone()],
            user_verification_required: true,
            user_verified: true,
            asset_link_proof: FfiAndroidAssetLinkProof {
                package_name: "com.example.app".to_owned(),
                signing_cert_sha256: vec![0x7E; 32],
                asset_links_json: valid_dal,
            },
        },
    )
    .await
    .expect("DAL-verified android native assertion succeeds");
    let assert_cdj = std::str::from_utf8(&asserted.client_data_json).expect("utf-8");
    assert!(assert_cdj.contains(&format!(r#""origin":"{expected_origin}""#)));
}

#[tokio::test]
async fn unverified_ffi_passkey_request_never_asserts_uv_flag_and_blocks_uv_required() {
    use passkey_types::ctap2::Flags;

    let storage = SharedMemoryPasskeyStorage::default();
    // UV=required without fresh user verification MUST fail closed.
    let err = run_make_credential(
        storage.clone(),
        FfiPasskeyCreateRequest {
            origin: "https://login.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_id: b"user-unverified".to_vec(),
            user_name: "uv@example.com".to_owned(),
            user_display_name: "UV".to_owned(),
            challenge: b"challenge-uv-12345".to_vec(),
            pub_key_cred_params: vec![-7],
            user_verification_required: true,
            user_verified: false,
        },
        1_767_052_820_000,
    )
    .await
    .expect_err("user_verified=false must fail closed when UV is required");
    assert!(matches!(err, FfiError::Passkey { .. }));

    // Create with user_verified=false & UV=false succeeds, and assertion with user_verified=false
    // MUST emit UV=0 (never falsely assert UV=1).
    let created = run_make_credential(
        storage.clone(),
        FfiPasskeyCreateRequest {
            origin: "https://login.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            user_id: b"user-up-only".to_vec(),
            user_name: "up@example.com".to_owned(),
            user_display_name: "UP".to_owned(),
            challenge: b"challenge-up-12345".to_vec(),
            pub_key_cred_params: vec![-7],
            user_verification_required: false,
            user_verified: false,
        },
        1_767_052_821_000,
    )
    .await
    .expect("UP-only make_credential succeeds when UV is not required");

    // Assertion requiring UV with user_verified=false MUST fail closed.
    let assert_err = run_get_assertion(
        storage.clone(),
        FfiPasskeyAssertionRequest {
            origin: "https://login.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            challenge: b"assert-uv-req".to_vec(),
            allow_credential_ids: vec![created.credential_id.clone()],
            user_verification_required: true,
            user_verified: false,
        },
    )
    .await
    .expect_err("user_verified=false assertion must fail closed when UV is required");
    assert!(matches!(assert_err, FfiError::Passkey { .. }));

    let asserted = run_get_assertion(
        storage,
        FfiPasskeyAssertionRequest {
            origin: "https://login.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            challenge: b"assert-up-only".to_vec(),
            allow_credential_ids: vec![created.credential_id],
            user_verification_required: false,
            user_verified: false,
        },
    )
    .await
    .expect("UP-only assertion succeeds when UV is not required");
    let auth_data =
        AuthenticatorData::from_slice(&asserted.authenticator_data).expect("valid auth_data");
    assert!(auth_data.flags.contains(Flags::UP));
    assert!(
        !auth_data.flags.contains(Flags::UV),
        "UV flag MUST be 0 when user_verified is false"
    );
}
