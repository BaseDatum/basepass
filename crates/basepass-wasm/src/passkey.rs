// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Stored WebAuthn / CTAP2 passkey authenticator bridge for browser extensions.
//!
//! Wraps [`basepass_core::passkey::PasskeyAuthenticator`] over [`InMemoryPasskeyStorage`]
//! with `basepass-core`'s default `pq-passkeys` feature enabled, preferring post-quantum
//! `ML-DSA-65 (-49)` and `ML-DSA-44 (-48)` when advertised by the Relying Party and
//! falling back to classical `ES256 (-7)`, `EdDSA (-8)`, and `Ed25519 (-19)` for standard
//! web Relying Party interoperability.

use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use basepass_core::passkey::{
    BasePassCredentialStore, InMemoryPasskeyStorage, PasskeyAuthenticator,
    PasskeyAuthenticatorConfig, StaticUserValidation, StoredPasskey, prf_inputs_from_raw_salts,
};
use basepass_crypto::secret::redacted_opt;
use passkey_crypto::PublicKeyT as _;
use passkey_crypto::coset::CborSerializable as _;
use passkey_crypto::iana::{self, EnumI64 as _};
use passkey_crypto::rust_crypto::RustCryptoPublicKey;
use passkey_types::ctap2::{get_assertion, make_credential};
use passkey_types::{Bytes, webauthn};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::decode_b64_flexible;

const fn default_true() -> bool {
    true
}

/// JSON request payload for [`passkey_make_credential_json`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmMakeCredentialRequest {
    /// Relying Party ID (e.g. `"example.com"`).
    pub rp_id: String,
    /// Optional human-readable Relying Party display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,
    /// Base64 or Base64url encoded WebAuthn `user.id` bytes.
    pub user_id_b64: String,
    /// Account username (`user.name`).
    pub user_name: String,
    /// Optional human-friendly display name (`user.displayName`); defaults to `user_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    /// Base64 or Base64url encoded 32-byte `SHA-256(clientDataJSON)`.
    pub client_data_hash_b64: String,
    /// Ordered COSE algorithm identifiers accepted by the Relying Party
    /// (e.g. `[-49, -48, -7, -8, -19]`).
    pub pub_key_cred_params: Vec<i64>,
    /// Optional Base64/Base64url credential IDs to exclude from duplicate registration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_credential_ids_b64: Vec<String>,
    /// Whether to create a discoverable (resident) passkey (default `true`).
    #[serde(default = "default_true")]
    pub discoverable: bool,
    /// Whether user verification (`UV = 1`) was satisfied (default `true`).
    #[serde(default = "default_true")]
    pub user_verification: bool,
    /// Whether to provision CTAP2 `hmac-secret` / WebAuthn PRF seeds (default `true`).
    #[serde(default = "default_true")]
    pub enable_prf: bool,
    /// Optional raw first WebAuthn PRF salt (Base64/Base64url) to evaluate during creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_eval_first_b64: Option<String>,
    /// Optional raw second WebAuthn PRF salt (Base64/Base64url) to evaluate during creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_eval_second_b64: Option<String>,
}

/// JSON response payload returned by [`passkey_make_credential_json`].
#[derive(Clone, Serialize, Deserialize)]
pub struct WasmMakeCredentialResponse {
    /// Base64url (no pad) encoded credential identifier.
    pub credential_id_b64: String,
    /// Normalized lowercase Relying Party ID.
    pub rp_id: String,
    /// Selected IANA COSE algorithm identifier (`-49`, `-48`, `-7`, `-8`, `-19`).
    pub algorithm: i64,
    /// `true` when a NIST post-quantum signature scheme (ML-DSA) was selected.
    pub is_post_quantum: bool,
    /// Base64url (no pad) encoded `authenticatorData` bytes.
    pub authenticator_data_b64: String,
    /// Base64url (no pad) encoded CBOR WebAuthn `attestationObject` (`fmt = "none"`).
    pub attestation_object_b64: String,
    /// Base64url (no pad) encoded CBOR public `COSE_Key`.
    pub public_key_cose_b64: String,
    /// Optional Base64url (no pad) encoded SubjectPublicKeyInfo DER public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_spki_b64: Option<String>,
    /// Raw WebAuthn `authenticatorData.flags` byte (synced passkeys set `BE | BS`).
    pub flags: u8,
    /// Initial signature counter (`0`).
    pub sign_count: u32,
    /// `true` when WebAuthn PRF / `hmac-secret` is enabled on this credential.
    pub prf_enabled: bool,
    /// Optional Base64url (no pad) encoded first 32-byte PRF output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_first_b64: Option<String>,
    /// Optional Base64url (no pad) encoded second 32-byte PRF output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_second_b64: Option<String>,
    /// Newly created [`StoredPasskey`] ready to seal into the user's vault.
    pub stored_passkey: StoredPasskey,
    /// Complete updated list of [`StoredPasskey`] records after discoverable overwrite rules.
    pub updated_stored_passkeys: Vec<StoredPasskey>,
}

impl fmt::Debug for WasmMakeCredentialResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmMakeCredentialResponse")
            .field("credential_id_b64", &self.credential_id_b64)
            .field("rp_id", &self.rp_id)
            .field("algorithm", &self.algorithm)
            .field("is_post_quantum", &self.is_post_quantum)
            .field("flags", &self.flags)
            .field("sign_count", &self.sign_count)
            .field("prf_enabled", &self.prf_enabled)
            .field("prf_first_b64", &redacted_opt(&self.prf_first_b64))
            .field("prf_second_b64", &redacted_opt(&self.prf_second_b64))
            .field("stored_passkey", &self.stored_passkey)
            .field("updated_count", &self.updated_stored_passkeys.len())
            .finish()
    }
}

/// JSON request payload for [`passkey_get_assertion_json`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmGetAssertionRequest {
    /// Relying Party ID (e.g. `"example.com"`).
    pub rp_id: String,
    /// Base64 or Base64url encoded 32-byte `SHA-256(clientDataJSON)`.
    pub client_data_hash_b64: String,
    /// Optional allow-list of Base64/Base64url credential IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_credential_ids_b64: Vec<String>,
    /// Whether user verification (`UV = 1`) was satisfied (default `true`).
    #[serde(default = "default_true")]
    pub user_verification: bool,
    /// Optional raw first WebAuthn PRF salt (Base64/Base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_eval_first_b64: Option<String>,
    /// Optional raw second WebAuthn PRF salt (Base64/Base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_eval_second_b64: Option<String>,
}

/// JSON response payload returned by [`passkey_get_assertion_json`].
#[derive(Clone, Serialize, Deserialize)]
pub struct WasmGetAssertionResponse {
    /// Base64url (no pad) encoded asserted credential identifier.
    pub credential_id_b64: String,
    /// Normalized lowercase Relying Party ID.
    pub rp_id: String,
    /// Base64url (no pad) encoded `authenticatorData` bytes.
    pub authenticator_data_b64: String,
    /// Base64url (no pad) encoded assertion signature over `authData || clientDataHash`.
    pub signature_b64: String,
    /// Optional Base64url (no pad) encoded `userHandle` bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle_b64: Option<String>,
    /// Raw WebAuthn `authenticatorData.flags` byte.
    pub flags: u8,
    /// Monotonically incremented signature counter.
    pub sign_count: u32,
    /// Optional Base64url (no pad) encoded first 32-byte PRF output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_first_b64: Option<String>,
    /// Optional Base64url (no pad) encoded second 32-byte PRF output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_second_b64: Option<String>,
    /// Asserted [`StoredPasskey`] with its updated `sign_count`.
    pub updated_passkey: StoredPasskey,
    /// Complete updated list of [`StoredPasskey`] records.
    pub updated_stored_passkeys: Vec<StoredPasskey>,
}

impl fmt::Debug for WasmGetAssertionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmGetAssertionResponse")
            .field("credential_id_b64", &self.credential_id_b64)
            .field("rp_id", &self.rp_id)
            .field("flags", &self.flags)
            .field("sign_count", &self.sign_count)
            .field("prf_first_b64", &redacted_opt(&self.prf_first_b64))
            .field("prf_second_b64", &redacted_opt(&self.prf_second_b64))
            .field("updated_passkey", &self.updated_passkey)
            .field("updated_count", &self.updated_stored_passkeys.len())
            .finish()
    }
}

/// Runtime-agnostic, `#![forbid(unsafe_code)]`, `wasm32`-clean future driver for strictly
/// synchronous in-memory `passkey-authenticator` ceremonies.
fn poll_in_memory<F: Future>(fut: F) -> Result<F::Output, String> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => {
            Err("in-memory passkey authenticator unexpectedly yielded Pending".to_owned())
        }
    }
}

fn load_passkey_storage(stored_passkeys_json: &str) -> Result<InMemoryPasskeyStorage, String> {
    let mut storage = InMemoryPasskeyStorage::new();
    if stored_passkeys_json.trim().is_empty() {
        return Ok(storage);
    }
    let stored_list: Vec<StoredPasskey> = serde_json::from_str(stored_passkeys_json)
        .map_err(|err| format!("invalid stored passkeys JSON ({:?})", err.classify()))?;
    for passkey in stored_list {
        storage.insert(passkey).map_err(|err| err.to_string())?;
    }
    Ok(storage)
}

fn decode_client_data_hash(hash_b64: &str) -> Result<Bytes, String> {
    let bytes = decode_b64_flexible(hash_b64)?;
    if bytes.len() != 32 {
        return Err(format!(
            "client_data_hash must be exactly 32 bytes, got {}",
            bytes.len()
        ));
    }
    Ok(Bytes::from(bytes.as_slice()))
}

fn decode_descriptor_list(
    ids_b64: &[String],
) -> Result<Option<Vec<webauthn::PublicKeyCredentialDescriptor>>, String> {
    if ids_b64.is_empty() {
        return Ok(None);
    }
    let mut descriptors = Vec::with_capacity(ids_b64.len());
    for id_b64 in ids_b64 {
        let raw = decode_b64_flexible(id_b64)?;
        if raw.is_empty() {
            return Err("credential descriptor ID must not be empty".to_owned());
        }
        descriptors.push(webauthn::PublicKeyCredentialDescriptor {
            ty: webauthn::PublicKeyCredentialType::PublicKey,
            id: Bytes::from(raw.as_slice()),
            transports: None,
        });
    }
    Ok(Some(descriptors))
}

/// Execute a WebAuthn / CTAP2 `make_credential` registration ceremony over the supplied JSON
/// array of [`StoredPasskey`] records.
///
/// Validates `rp_id` against `origin` using Public Suffix List and HTTPS/localhost rules,
/// prefers post-quantum `ML-DSA-65 (-49)` / `ML-DSA-44 (-48)` when offered by the RP, and
/// falls back to classical `ES256 (-7)` / `EdDSA (-8)` / `Ed25519 (-19)` otherwise.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn passkey_make_credential_json(
    stored_passkeys_json: &str,
    request_json: &str,
    origin: &str,
    now_ms: u64,
) -> Result<String, String> {
    let origin_url =
        Url::parse(origin.trim()).map_err(|_| "invalid WebAuthn origin URL".to_owned())?;
    let now_i64 = i64::try_from(now_ms)
        .map_err(|_| "timestamp now_ms exceeds supported i64 range".to_owned())?;

    let storage = load_passkey_storage(stored_passkeys_json)?;
    let req: WasmMakeCredentialRequest = serde_json::from_str(request_json)
        .map_err(|err| format!("invalid make_credential request JSON: {err}"))?;

    if req.pub_key_cred_params.is_empty() {
        return Err("pub_key_cred_params must contain at least one COSE algorithm".to_owned());
    }

    let client_data_hash = decode_client_data_hash(&req.client_data_hash_b64)?;
    let user_id = decode_b64_flexible(&req.user_id_b64)?;
    if user_id.is_empty() || user_id.len() > 64 {
        return Err(format!(
            "WebAuthn user.id length must be 1..=64 bytes, got {}",
            user_id.len()
        ));
    }

    let pub_key_cred_params: Vec<webauthn::PublicKeyCredentialParameters> = req
        .pub_key_cred_params
        .iter()
        .filter_map(|&alg_id| iana::Algorithm::from_i64(alg_id))
        .map(webauthn::PublicKeyCredentialParameters::from)
        .collect();

    let exclude_list = decode_descriptor_list(&req.exclude_credential_ids_b64)?;

    let extensions = if let Some(first_b64) = req.prf_eval_first_b64.as_deref() {
        let first = decode_b64_flexible(first_b64)?;
        let second = req
            .prf_eval_second_b64
            .as_deref()
            .map(decode_b64_flexible)
            .transpose()?;
        let prf_inputs =
            prf_inputs_from_raw_salts(first.as_slice(), second.as_deref().map(Vec::as_slice));
        Some(make_credential::ExtensionInputs {
            hmac_secret: Some(true),
            hmac_secret_mc: None,
            prf: Some(prf_inputs),
        })
    } else if req.enable_prf {
        Some(make_credential::ExtensionInputs {
            hmac_secret: Some(true),
            hmac_secret_mc: None,
            prf: None,
        })
    } else {
        None
    };

    let display_name = req
        .user_display_name
        .unwrap_or_else(|| req.user_name.clone());
    let make_req = make_credential::Request {
        client_data_hash,
        rp: make_credential::PublicKeyCredentialRpEntity {
            id: req.rp_id,
            name: req.rp_name,
        },
        user: webauthn::PublicKeyCredentialUserEntity {
            id: Bytes::from(user_id.as_slice()),
            name: req.user_name,
            display_name,
        },
        pub_key_cred_params,
        exclude_list,
        extensions,
        options: make_credential::Options {
            rk: req.discoverable,
            up: true,
            uv: req.user_verification,
        },
        pin_auth: None,
        pin_protocol: None,
    };

    let config = PasskeyAuthenticatorConfig {
        enable_prf: req.enable_prf || req.prf_eval_first_b64.is_some(),
        ..PasskeyAuthenticatorConfig::default()
    };

    let validation = if req.user_verification {
        StaticUserValidation::verified()
    } else {
        StaticUserValidation::presence_only()
    };

    let mut auth =
        PasskeyAuthenticator::new(BasePassCredentialStore::new(storage), validation, config)
            .map_err(|err| err.to_string())?;

    let response = poll_in_memory(auth.make_credential(&origin_url, make_req, now_i64))?
        .map_err(|err| err.to_string())?;

    let acd = response
        .auth_data
        .attested_credential_data
        .as_ref()
        .ok_or_else(|| "authenticator response missing attested credential data".to_owned())?;
    let cred_id = acd.credential_id().to_vec();

    let stored_passkey = auth
        .store()
        .backend()
        .get_by_id(&cred_id)
        .cloned()
        .ok_or_else(|| "newly created passkey missing from in-memory store".to_owned())?;

    let attestation_object = response.as_webauthn_bytes();
    let auth_data_bytes = response.auth_data.to_vec();
    let public_key_cose = acd
        .key
        .clone()
        .to_vec()
        .map_err(|_| "failed to encode COSE public key".to_owned())?;
    let public_key_spki_b64 = RustCryptoPublicKey::der_from_cose_key(&acd.key)
        .ok()
        .map(|der| URL_SAFE_NO_PAD.encode(der));

    let (prf_enabled, prf_first_b64, prf_second_b64) = match response
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|ext| ext.prf.as_ref())
    {
        Some(prf) => {
            let first = prf
                .results
                .as_ref()
                .map(|res| URL_SAFE_NO_PAD.encode(res.first));
            let second = prf
                .results
                .as_ref()
                .and_then(|res| res.second)
                .map(|s| URL_SAFE_NO_PAD.encode(s));
            (prf.enabled, first, second)
        }
        None => (false, None, None),
    };

    let updated_stored_passkeys: Vec<StoredPasskey> =
        auth.store().backend().iter().cloned().collect();

    let out = WasmMakeCredentialResponse {
        credential_id_b64: URL_SAFE_NO_PAD.encode(&cred_id),
        rp_id: stored_passkey.rp_id.clone(),
        algorithm: stored_passkey.algorithm.to_cose_alg_id(),
        is_post_quantum: stored_passkey.algorithm.is_post_quantum(),
        authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data_bytes),
        attestation_object_b64: URL_SAFE_NO_PAD.encode(attestation_object.as_slice()),
        public_key_cose_b64: URL_SAFE_NO_PAD.encode(&public_key_cose),
        public_key_spki_b64,
        flags: response.auth_data.flags.bits(),
        sign_count: response
            .auth_data
            .counter
            .unwrap_or(stored_passkey.sign_count),
        prf_enabled,
        prf_first_b64,
        prf_second_b64,
        stored_passkey,
        updated_stored_passkeys,
    };

    serde_json::to_string(&out)
        .map_err(|err| format!("failed to serialize make_credential response: {err}"))
}

/// Execute a WebAuthn / CTAP2 `get_assertion` authentication ceremony over the supplied JSON
/// array of [`StoredPasskey`] records.
///
/// Enforces RP ID origin validation, synced backup flags (`BE | BS`), and strictly monotone
/// `sign_count` increments with `u32::MAX` overflow protection.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn passkey_get_assertion_json(
    stored_passkeys_json: &str,
    request_json: &str,
    origin: &str,
    now_ms: u64,
) -> Result<String, String> {
    let _ = now_ms;
    let origin_url =
        Url::parse(origin.trim()).map_err(|_| "invalid WebAuthn origin URL".to_owned())?;

    let storage = load_passkey_storage(stored_passkeys_json)?;
    let req: WasmGetAssertionRequest = serde_json::from_str(request_json)
        .map_err(|err| format!("invalid get_assertion request JSON: {err}"))?;

    let client_data_hash = decode_client_data_hash(&req.client_data_hash_b64)?;
    let allow_list = decode_descriptor_list(&req.allow_credential_ids_b64)?;
    let single_allowed_id = allow_list.as_ref().and_then(|list| {
        if list.len() == 1 {
            Some(list[0].id.to_vec())
        } else {
            None
        }
    });

    let extensions = if let Some(first_b64) = req.prf_eval_first_b64.as_deref() {
        let first = decode_b64_flexible(first_b64)?;
        let second = req
            .prf_eval_second_b64
            .as_deref()
            .map(decode_b64_flexible)
            .transpose()?;
        let prf_inputs =
            prf_inputs_from_raw_salts(first.as_slice(), second.as_deref().map(Vec::as_slice));
        Some(get_assertion::ExtensionInputs {
            hmac_secret: None,
            prf: Some(prf_inputs),
        })
    } else {
        None
    };

    let get_req = get_assertion::Request {
        rp_id: req.rp_id,
        client_data_hash,
        allow_list,
        extensions,
        options: get_assertion::Options {
            up: true,
            uv: req.user_verification,
        },
        pin_auth: None,
        pin_protocol: None,
    };

    let validation = if req.user_verification {
        StaticUserValidation::verified()
    } else {
        StaticUserValidation::presence_only()
    };

    let mut auth = PasskeyAuthenticator::new(
        BasePassCredentialStore::new(storage),
        validation,
        PasskeyAuthenticatorConfig::default(),
    )
    .map_err(|err| err.to_string())?;

    let response =
        poll_in_memory(auth.get_assertion(&origin_url, get_req))?.map_err(|err| err.to_string())?;

    let cred_id = response
        .credential
        .as_ref()
        .map(|desc| desc.id.to_vec())
        .or(single_allowed_id)
        .ok_or_else(|| "authenticator assertion response missing credential ID".to_owned())?;

    let updated_passkey = auth
        .store()
        .backend()
        .get_by_id(&cred_id)
        .cloned()
        .ok_or_else(|| "asserted passkey missing from in-memory store".to_owned())?;

    let auth_data_bytes = response.auth_data.to_vec();
    let user_handle_b64 = response
        .user
        .as_ref()
        .map(|u| URL_SAFE_NO_PAD.encode(u.id.as_slice()));

    let (prf_first_b64, prf_second_b64) = match response
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|ext| ext.prf.as_ref())
    {
        Some(prf) => (
            Some(URL_SAFE_NO_PAD.encode(prf.results.first)),
            prf.results.second.map(|s| URL_SAFE_NO_PAD.encode(s)),
        ),
        None => (None, None),
    };

    let updated_stored_passkeys: Vec<StoredPasskey> =
        auth.store().backend().iter().cloned().collect();

    let out = WasmGetAssertionResponse {
        credential_id_b64: URL_SAFE_NO_PAD.encode(&cred_id),
        rp_id: updated_passkey.rp_id.clone(),
        authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data_bytes),
        signature_b64: URL_SAFE_NO_PAD.encode(response.signature.as_slice()),
        user_handle_b64,
        flags: response.auth_data.flags.bits(),
        sign_count: response
            .auth_data
            .counter
            .unwrap_or(updated_passkey.sign_count),
        prf_first_b64,
        prf_second_b64,
        updated_passkey,
        updated_stored_passkeys,
    };

    serde_json::to_string(&out)
        .map_err(|err| format!("failed to serialize get_assertion response: {err}"))
}
