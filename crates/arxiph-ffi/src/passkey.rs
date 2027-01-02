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
    StaticUserValidation, VerifiedAndroidAssetLink, validate_client_data_hash, validate_rp_id,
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
    FfiPasskeyAssertionAndroidNativeRequest, FfiPasskeyAssertionRequest,
    FfiPasskeyAssertionResponse, FfiPasskeyAssertionWithHashRequest,
    FfiPasskeyCreateAndroidNativeRequest, FfiPasskeyCreateRequest, FfiPasskeyCreateResponse,
    FfiPasskeyCreateWithHashRequest,
};

/// Maximum WebAuthn `user.id` byte length (WebAuthn Level 3 §5.4.3).
const MAX_USER_HANDLE_LEN: usize = 64;

enum ClientDataInput {
    RawChallenge(Vec<u8>),
    PreHashed(Vec<u8>),
}

enum OriginAuthorization {
    Web { origin_str: String, origin: Url },
    VerifiedAndroid(VerifiedAndroidAssetLink),
}

impl OriginAuthorization {
    fn client_data_origin(&self) -> &str {
        match self {
            Self::Web { origin_str, .. } => origin_str,
            Self::VerifiedAndroid(link) => link.origin().as_str(),
        }
    }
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

/// Parse and validate web `origin` and `rp_id` according to WebAuthn + Public Suffix List rules.
fn authorize_web_origin_rp(
    origin_str: String,
    rp_id: &str,
) -> Result<OriginAuthorization, FfiError> {
    let origin = Url::parse(&origin_str).map_err(|err| FfiError::Passkey {
        detail: format!("invalid WebAuthn origin URL: {err}"),
    })?;
    validate_rp_id(rp_id, &origin).map_err(map_passkey_error)?;
    Ok(OriginAuthorization::Web { origin_str, origin })
}

/// Execute a WebAuthn `make_credential` ceremony over any [`PasskeyStorage`] backend for a web origin.
pub(crate) async fn run_make_credential<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyCreateRequest,
    now_ms: i64,
) -> Result<FfiPasskeyCreateResponse, FfiError> {
    let authz = authorize_web_origin_rp(req.origin, &req.rp_id)?;
    run_make_credential_inner(
        storage,
        authz,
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

/// Execute a WebAuthn `make_credential` ceremony using a pre-hashed 32-byte `clientDataHash`
/// for a verified web / privileged-browser origin.
pub(crate) async fn run_make_credential_with_client_data_hash<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyCreateWithHashRequest,
    now_ms: i64,
) -> Result<FfiPasskeyCreateResponse, FfiError> {
    let authz = authorize_web_origin_rp(req.origin, &req.rp_id)?;
    run_make_credential_inner(
        storage,
        authz,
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

/// Execute a WebAuthn `make_credential` ceremony for a native Android app after verifying its
/// Digital Asset Links association (`assetlinks.json`) against `req.rp_id`.
pub(crate) async fn run_make_credential_android_native<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyCreateAndroidNativeRequest,
    now_ms: i64,
) -> Result<FfiPasskeyCreateResponse, FfiError> {
    let verified = VerifiedAndroidAssetLink::verify(
        &req.rp_id,
        &req.asset_link_proof.package_name,
        &req.asset_link_proof.signing_cert_sha256,
        &req.asset_link_proof.asset_links_json,
    )
    .map_err(map_passkey_error)?;
    run_make_credential_inner(
        storage,
        OriginAuthorization::VerifiedAndroid(verified),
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

#[allow(clippy::too_many_arguments)]
async fn run_make_credential_inner<S: PasskeyStorage>(
    storage: S,
    authz: OriginAuthorization,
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
    if user_id.is_empty() || user_id.len() > MAX_USER_HANDLE_LEN {
        return Err(FfiError::Passkey {
            detail: format!(
                "WebAuthn user_id length {} must be in 1..={MAX_USER_HANDLE_LEN}",
                user_id.len()
            ),
        });
    }

    let (client_data_json, client_data_hash) = resolve_client_data(
        ClientDataType::Create,
        authz.client_data_origin(),
        client_data_input,
    )?;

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

    let response = match &authz {
        OriginAuthorization::Web { origin, .. } => {
            authenticator
                .make_credential(origin, ctap_request, now_ms)
                .await
        }
        OriginAuthorization::VerifiedAndroid(verified) => {
            authenticator
                .make_credential_for_verified_android_app(verified, ctap_request, now_ms)
                .await
        }
    }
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

/// Execute a WebAuthn `get_assertion` ceremony over any [`PasskeyStorage`] backend for a web origin.
pub(crate) async fn run_get_assertion<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyAssertionRequest,
) -> Result<FfiPasskeyAssertionResponse, FfiError> {
    let authz = authorize_web_origin_rp(req.origin, &req.rp_id)?;
    run_get_assertion_inner(
        storage,
        authz,
        req.rp_id,
        ClientDataInput::RawChallenge(req.challenge),
        req.allow_credential_ids,
        req.user_verification_required,
        req.user_verified,
    )
    .await
}

/// Execute a WebAuthn `get_assertion` ceremony using a pre-hashed 32-byte `clientDataHash`
/// for a verified web / privileged-browser origin.
pub(crate) async fn run_get_assertion_with_client_data_hash<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyAssertionWithHashRequest,
) -> Result<FfiPasskeyAssertionResponse, FfiError> {
    let authz = authorize_web_origin_rp(req.origin, &req.rp_id)?;
    run_get_assertion_inner(
        storage,
        authz,
        req.rp_id,
        ClientDataInput::PreHashed(req.client_data_hash),
        req.allow_credential_ids,
        req.user_verification_required,
        req.user_verified,
    )
    .await
}

/// Execute a WebAuthn `get_assertion` ceremony for a native Android app after verifying its
/// Digital Asset Links association (`assetlinks.json`) against `req.rp_id`.
pub(crate) async fn run_get_assertion_android_native<S: PasskeyStorage>(
    storage: S,
    req: FfiPasskeyAssertionAndroidNativeRequest,
) -> Result<FfiPasskeyAssertionResponse, FfiError> {
    let verified = VerifiedAndroidAssetLink::verify(
        &req.rp_id,
        &req.asset_link_proof.package_name,
        &req.asset_link_proof.signing_cert_sha256,
        &req.asset_link_proof.asset_links_json,
    )
    .map_err(map_passkey_error)?;
    run_get_assertion_inner(
        storage,
        OriginAuthorization::VerifiedAndroid(verified),
        req.rp_id,
        ClientDataInput::RawChallenge(req.challenge),
        req.allow_credential_ids,
        req.user_verification_required,
        req.user_verified,
    )
    .await
}

async fn run_get_assertion_inner<S: PasskeyStorage>(
    storage: S,
    authz: OriginAuthorization,
    rp_id: String,
    client_data_input: ClientDataInput,
    allow_credential_ids: Vec<Vec<u8>>,
    user_verification_required: bool,
    user_verified: bool,
) -> Result<FfiPasskeyAssertionResponse, FfiError> {
    let (client_data_json, client_data_hash) = resolve_client_data(
        ClientDataType::Get,
        authz.client_data_origin(),
        client_data_input,
    )?;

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

    let response = match &authz {
        OriginAuthorization::Web { origin, .. } => {
            authenticator.get_assertion(origin, ctap_request).await
        }
        OriginAuthorization::VerifiedAndroid(verified) => {
            authenticator
                .get_assertion_for_verified_android_app(verified, ctap_request)
                .await
        }
    }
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
#[path = "passkey_tests.rs"]
mod tests;
