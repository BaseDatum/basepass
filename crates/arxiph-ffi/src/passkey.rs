// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Safe WebAuthn / CTAP2 passkey ceremony orchestration over [`arxiph_core::passkey`]
//! and [`arxiph_store::ArxiphVault`].
//!
//! Inherits `#![deny(unsafe_code)]` from crate root (zero `unsafe` code). Supports both
//! post-quantum FIPS 204 ML-DSA (`-49` ML-DSA-65, `-48` ML-DSA-44 via `arxiph-core`'s
//! default `pq-passkeys` feature) and classical WebAuthn Relying Party fallback algorithms
//! (`-7` ES256, `-8` EdDSA, `-19` Ed25519).

use arxiph_core::passkey::{
    ArxiphCredentialStore, PasskeyAuthenticator, PasskeyAuthenticatorConfig, PasskeyStorage,
    StaticUserValidation, validate_client_data_hash, validate_rp_id,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passkey_crypto::coset::RegisteredLabelWithPrivate;
use passkey_crypto::hash::Sha256Backend;
use passkey_crypto::iana::{self, EnumI64};
use passkey_crypto::rust_crypto::RustCryptoSha2;
use passkey_types::Bytes;
use passkey_types::ctap2::{get_assertion, make_credential};
use passkey_types::webauthn::{
    ClientDataType, CollectedClientData, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, PublicKeyCredentialType, PublicKeyCredentialUserEntity,
};
use url::Url;

use crate::error::{FfiError, map_passkey_error};
use crate::types::{
    FfiPasskeyAssertionRequest, FfiPasskeyAssertionResponse, FfiPasskeyAssertionWithHashRequest,
    FfiPasskeyCreateRequest, FfiPasskeyCreateResponse, FfiPasskeyCreateWithHashRequest,
};

/// Maximum WebAuthn `user.id` byte length (WebAuthn Level 3 §5.4.3).
const MAX_USER_HANDLE_LEN: usize = 64;

enum ClientDataInput {
    RawChallenge(Vec<u8>),
    PreHashed(Vec<u8>),
}

fn resolve_client_data(
    ty: ClientDataType,
    origin: &str,
    input: ClientDataInput,
) -> Result<(Vec<u8>, [u8; 32]), FfiError> {
    match input {
        ClientDataInput::RawChallenge(challenge) => build_client_data(ty, &challenge, origin),
        ClientDataInput::PreHashed(hash_bytes) => {
            let hash = validate_client_data_hash(&hash_bytes).map_err(map_passkey_error)?;
            Ok((Vec::new(), hash))
        }
    }
}

/// Build canonical W3C WebAuthn Level 3 §5.8.1.1 `CollectedClientData` JSON bytes and its
/// SHA-256 digest (`clientDataHash`).
fn build_client_data(
    ty: ClientDataType,
    challenge: &[u8],
    origin: &str,
) -> Result<(Vec<u8>, [u8; 32]), FfiError> {
    if challenge.is_empty() {
        return Err(FfiError::Passkey {
            detail: "WebAuthn challenge must not be empty".to_owned(),
        });
    }
    let client_data = CollectedClientData {
        ty,
        challenge: URL_SAFE_NO_PAD.encode(challenge),
        origin: origin.to_owned(),
        cross_origin: Some(false),
        extra_data: (),
        unknown_keys: Default::default(),
    };
    let json_bytes = serde_json::to_vec(&client_data).map_err(|err| FfiError::Passkey {
        detail: format!("failed to serialize clientDataJSON: {err}"),
    })?;
    let hash = RustCryptoSha2::sha256(&json_bytes);
    Ok((json_bytes, hash))
}

/// Parse and validate `origin` and `rp_id` according to WebAuthn + Public Suffix List rules.
fn parse_and_validate_origin_rp(origin_str: &str, rp_id: &str) -> Result<Url, FfiError> {
    let origin = Url::parse(origin_str).map_err(|err| FfiError::Passkey {
        detail: format!("invalid WebAuthn origin URL: {err}"),
    })?;
    validate_rp_id(rp_id, &origin).map_err(map_passkey_error)?;
    Ok(origin)
}

/// Execute a WebAuthn `make_credential` ceremony over any [`PasskeyStorage`] backend.
pub(crate) async fn run_make_credential<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyCreateRequest,
    now_ms: i64,
) -> Result<FfiPasskeyCreateResponse, FfiError> {
    run_make_credential_inner(
        storage,
        req.origin,
        req.rp_id,
        req.rp_name,
        req.user_id,
        req.user_name,
        req.user_display_name,
        ClientDataInput::RawChallenge(req.challenge),
        req.pub_key_cred_params,
        req.user_verification_required,
        req.user_verified,
        now_ms,
    )
    .await
}

/// Execute a WebAuthn `make_credential` ceremony using a pre-hashed 32-byte `clientDataHash`.
pub(crate) async fn run_make_credential_with_client_data_hash<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyCreateWithHashRequest,
    now_ms: i64,
) -> Result<FfiPasskeyCreateResponse, FfiError> {
    run_make_credential_inner(
        storage,
        req.origin,
        req.rp_id,
        req.rp_name,
        req.user_id,
        req.user_name,
        req.user_display_name,
        ClientDataInput::PreHashed(req.client_data_hash),
        req.pub_key_cred_params,
        req.user_verification_required,
        req.user_verified,
        now_ms,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_make_credential_inner<S: PasskeyStorage>(
    storage: S,
    origin_str: String,
    rp_id: String,
    rp_name: Option<String>,
    user_id: Vec<u8>,
    user_name: String,
    user_display_name: String,
    client_data_input: ClientDataInput,
    pub_key_cred_params_in: Vec<i32>,
    user_verification_required: bool,
    user_verified: bool,
    now_ms: i64,
) -> Result<FfiPasskeyCreateResponse, FfiError> {
    let origin = parse_and_validate_origin_rp(&origin_str, &rp_id)?;
    if user_id.is_empty() || user_id.len() > MAX_USER_HANDLE_LEN {
        return Err(FfiError::Passkey {
            detail: format!(
                "WebAuthn user_id length {} must be in 1..={MAX_USER_HANDLE_LEN}",
                user_id.len()
            ),
        });
    }

    let (client_data_json, client_data_hash) =
        resolve_client_data(ClientDataType::Create, &origin_str, client_data_input)?;

    let pub_key_cred_params: Vec<PublicKeyCredentialParameters> =
        if pub_key_cred_params_in.is_empty() {
            PasskeyAuthenticatorConfig::default_algorithms()
                .into_iter()
                .map(PublicKeyCredentialParameters::from)
                .collect()
        } else {
            let parsed: Vec<PublicKeyCredentialParameters> = pub_key_cred_params_in
                .iter()
                .filter_map(|&alg| iana::Algorithm::from_i64(i64::from(alg)))
                .map(PublicKeyCredentialParameters::from)
                .collect();
            if parsed.is_empty() {
                return Err(FfiError::Passkey {
                    detail: "no recognized COSE algorithms in pub_key_cred_params".to_owned(),
                });
            }
            parsed
        };

    let ctap_request = make_credential::Request {
        client_data_hash: Bytes::from(client_data_hash.as_slice()),
        rp: make_credential::PublicKeyCredentialRpEntity {
            id: rp_id,
            name: rp_name,
        },
        user: PublicKeyCredentialUserEntity {
            id: Bytes::from(user_id),
            name: user_name,
            display_name: user_display_name,
        },
        pub_key_cred_params,
        exclude_list: None,
        extensions: None,
        options: make_credential::Options {
            rk: true,
            up: true,
            uv: user_verification_required,
        },
        pin_auth: None,
        pin_protocol: None,
    };

    let validation = if user_verified {
        StaticUserValidation::verified()
    } else {
        StaticUserValidation::presence_only()
    };

    let mut authenticator = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(storage),
        validation,
        PasskeyAuthenticatorConfig::default(),
    )
    .map_err(map_passkey_error)?;

    let response = authenticator
        .make_credential(&origin, ctap_request, now_ms)
        .await
        .map_err(map_passkey_error)?;

    let attestation_object = response.as_webauthn_bytes().to_vec();
    let acd = response
        .auth_data
        .attested_credential_data
        .as_ref()
        .ok_or_else(|| FfiError::Passkey {
            detail: "authenticator response missing attested credential data".to_owned(),
        })?;
    let credential_id = acd.credential_id().to_vec();
    let alg_i64 = match acd.key.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => alg.to_i64(),
        Some(RegisteredLabelWithPrivate::PrivateUse(id)) => id,
        _ => {
            return Err(FfiError::Passkey {
                detail: "generated COSE public key missing algorithm identifier".to_owned(),
            });
        }
    };
    let algorithm = i32::try_from(alg_i64).map_err(|_| FfiError::Passkey {
        detail: format!("COSE algorithm identifier {alg_i64} out of i32 range"),
    })?;

    Ok(FfiPasskeyCreateResponse {
        credential_id,
        attestation_object,
        client_data_json,
        algorithm,
    })
}

/// Execute a WebAuthn `get_assertion` ceremony over any [`PasskeyStorage`] backend.
pub(crate) async fn run_get_assertion<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyAssertionRequest,
) -> Result<FfiPasskeyAssertionResponse, FfiError> {
    run_get_assertion_inner(
        storage,
        req.origin,
        req.rp_id,
        ClientDataInput::RawChallenge(req.challenge),
        req.allow_credential_ids,
        req.user_verification_required,
        req.user_verified,
    )
    .await
}

/// Execute a WebAuthn `get_assertion` ceremony using a pre-hashed 32-byte `clientDataHash`.
pub(crate) async fn run_get_assertion_with_client_data_hash<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyAssertionWithHashRequest,
) -> Result<FfiPasskeyAssertionResponse, FfiError> {
    run_get_assertion_inner(
        storage,
        req.origin,
        req.rp_id,
        ClientDataInput::PreHashed(req.client_data_hash),
        req.allow_credential_ids,
        req.user_verification_required,
        req.user_verified,
    )
    .await
}

async fn run_get_assertion_inner<S: PasskeyStorage>(
    storage: S,
    origin_str: String,
    rp_id: String,
    client_data_input: ClientDataInput,
    allow_credential_ids: Vec<Vec<u8>>,
    user_verification_required: bool,
    user_verified: bool,
) -> Result<FfiPasskeyAssertionResponse, FfiError> {
    let origin = parse_and_validate_origin_rp(&origin_str, &rp_id)?;
    let (client_data_json, client_data_hash) =
        resolve_client_data(ClientDataType::Get, &origin_str, client_data_input)?;

    let first_allow_id = allow_credential_ids.first().cloned();
    let allow_list = if allow_credential_ids.is_empty() {
        None
    } else {
        Some(
            allow_credential_ids
                .into_iter()
                .map(|id| PublicKeyCredentialDescriptor {
                    ty: PublicKeyCredentialType::PublicKey,
                    id: Bytes::from(id),
                    transports: None,
                })
                .collect(),
        )
    };

    let ctap_request = get_assertion::Request {
        rp_id,
        client_data_hash: Bytes::from(client_data_hash.as_slice()),
        allow_list,
        extensions: None,
        options: get_assertion::Options {
            up: true,
            uv: user_verification_required,
        },
        pin_auth: None,
        pin_protocol: None,
    };

    let validation = if user_verified {
        StaticUserValidation::verified()
    } else {
        StaticUserValidation::presence_only()
    };

    let mut authenticator = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(storage),
        validation,
        PasskeyAuthenticatorConfig::default(),
    )
    .map_err(map_passkey_error)?;

    let response = authenticator
        .get_assertion(&origin, ctap_request)
        .await
        .map_err(map_passkey_error)?;

    let credential_id = match response.credential {
        Some(desc) => desc.id.to_vec(),
        None => first_allow_id.ok_or_else(|| FfiError::Passkey {
            detail: "authenticator response omitted credential identifier".to_owned(),
        })?,
    };

    Ok(FfiPasskeyAssertionResponse {
        credential_id,
        authenticator_data: response.auth_data.to_vec(),
        client_data_json,
        signature: response.signature.to_vec(),
        user_handle: response.user.map(|u| u.id.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use arxiph_core::passkey::{InMemoryPasskeyStorage, PasskeyError, StoredPasskey};
    use passkey_types::ctap2::AuthenticatorData;

    use super::*;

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
    async fn rejects_public_suffix_and_mismatched_rp_id() {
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
        assert!(storage.0.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn pre_hashed_client_data_hash_signs_without_double_hashing_and_validates_len() {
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

        // Pre-hashed create over native Android origin succeeds and leaves client_data_json empty.
        let android_origin =
            "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();
        let created = run_make_credential_with_client_data_hash(
            storage.clone(),
            FfiPasskeyCreateWithHashRequest {
                origin: android_origin.clone(),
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
                origin: android_origin,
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
}
