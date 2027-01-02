// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! High-level Arxiph passkey authenticator wrapper, RP ID validation, and WebAuthn PRF salt
//! helpers.

use passkey_authenticator::extensions::HmacSecretConfig;
use passkey_authenticator::{
    Authenticator, CredentialIdLength, CredentialStore, UserValidationMethod,
};
use passkey_crypto::hash::Sha256Backend;
use passkey_crypto::iana;
use passkey_crypto::rust_crypto::{RustCryptoBackend, RustCryptoSha2};
use passkey_types::ctap2::extensions::{AuthenticatorPrfInputs, AuthenticatorPrfValues};
use passkey_types::ctap2::{Aaguid, Flags, get_assertion, get_info, make_credential};
use url::Url;

use super::{
    ArxiphCredentialStore, PasskeyError, PasskeyStorage, StoredPasskey, VerifiedAndroidAssetLink,
};

pub use super::user_validation::{CallbackUserValidation, StaticUserValidation};

/// Privacy-preserving default AAGUID for Arxiph ("none" attestation uses the zero AAGUID
/// per WebAuthn Level 3 and `passkey-types`).
pub const ARXIPH_AAGUID: Aaguid = Aaguid::new_empty();

/// Domain prefix defined by WebAuthn Level 3 §10.1.4 for hashing client PRF salts before
/// passing them to the CTAP2 `hmac-secret` authenticator layer.
const WEBAUTHN_PRF_SALT_PREFIX: &[u8] = b"WebAuthn PRF\x00";

/// Validates that `rp_id` is a valid WebAuthn Relying Party ID for a web `origin` using
/// [`crate::uri::is_valid_rp_id`] (Public Suffix List + HTTPS / `http://localhost` rules).
///
/// Unconditionally rejects non-web origins such as `android:apk-key-hash:`; native Android
/// apps must be authorized via [`VerifiedAndroidAssetLink::verify`] and the dedicated
/// `*_for_verified_android_app` authenticator entry points.
pub fn validate_rp_id(rp_id: &str, origin: &Url) -> Result<(), PasskeyError> {
    if rp_id.is_empty() || !crate::uri::is_valid_rp_id(rp_id, origin) {
        return Err(PasskeyError::InvalidRpId {
            rp_id: rp_id.to_owned(),
            origin: origin.as_str().to_owned(),
        });
    }
    Ok(())
}

/// Hashes a raw WebAuthn PRF extension salt into the 32-byte CTAP2 `hmac-secret` salt:
/// `SHA-256("WebAuthn PRF\0" || raw_salt)`.
#[must_use]
pub fn hash_prf_salt(raw_salt: &[u8]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(WEBAUTHN_PRF_SALT_PREFIX.len() + raw_salt.len());
    preimage.extend_from_slice(WEBAUTHN_PRF_SALT_PREFIX);
    preimage.extend_from_slice(raw_salt);
    RustCryptoSha2::sha256(&preimage)
}

/// Builds [`AuthenticatorPrfInputs`] from one or two raw WebAuthn PRF salts by hashing each
/// with [`hash_prf_salt`].
#[must_use]
pub fn prf_inputs_from_raw_salts(first: &[u8], second: Option<&[u8]>) -> AuthenticatorPrfInputs {
    AuthenticatorPrfInputs {
        eval: Some(AuthenticatorPrfValues {
            first: hash_prf_salt(first),
            second: second.map(hash_prf_salt),
        }),
        eval_by_credential: None,
    }
}

/// Configuration for [`PasskeyAuthenticator`].
#[derive(Debug, Clone)]
pub struct PasskeyAuthenticatorConfig {
    /// Authenticator AAGUID advertised in `get_info` and `AttestedCredentialData`.
    pub aaguid: Aaguid,
    /// Whether new credentials initialize a monotone signature counter (`Some(0)`).
    pub enable_sign_count: bool,
    /// Whether CTAP2 `hmac-secret` / WebAuthn PRF (including `hmac-secret-mc`) is enabled.
    pub enable_prf: bool,
    /// When `enable_prf` is true, whether a second UP-only (`cred_without_uv`) PRF secret is
    /// provisioned alongside the UV-gated (`cred_with_uv`) secret.
    pub prf_allow_without_uv: bool,
    /// Byte length of randomly generated credential IDs (`16..=64`, default `32`).
    pub credential_id_length: CredentialIdLength,
    /// Allowed COSE signing algorithms for `make_credential`.
    pub algorithms: Vec<iana::Algorithm>,
}

impl PasskeyAuthenticatorConfig {
    /// Returns the default COSE algorithm list for this build configuration.
    ///
    /// - Default (`default = ["pq-passkeys"]`): `[ML_DSA_65 (-49), ML_DSA_87 (-50), ML_DSA_44 (-48), ES256 (-7), EdDSA (-8), Ed25519 (-19)]`.
    /// - With `--no-default-features` (`pq-passkeys` disabled): `[ES256 (-7), EdDSA (-8), Ed25519 (-19)]` for classical-only compatibility.
    #[must_use]
    pub fn default_algorithms() -> Vec<iana::Algorithm> {
        #[cfg(feature = "pq-passkeys")]
        {
            vec![
                iana::Algorithm::ML_DSA_65,
                iana::Algorithm::ML_DSA_87,
                iana::Algorithm::ML_DSA_44,
                iana::Algorithm::ES256,
                iana::Algorithm::EdDSA,
                iana::Algorithm::Ed25519,
            ]
        }
        #[cfg(not(feature = "pq-passkeys"))]
        {
            vec![
                iana::Algorithm::ES256,
                iana::Algorithm::EdDSA,
                iana::Algorithm::Ed25519,
            ]
        }
    }
}

impl Default for PasskeyAuthenticatorConfig {
    fn default() -> Self {
        Self {
            aaguid: ARXIPH_AAGUID,
            enable_sign_count: true,
            enable_prf: true,
            prf_allow_without_uv: false,
            credential_id_length: CredentialIdLength::from(32),
            algorithms: Self::default_algorithms(),
        }
    }
}

/// Arxiph WebAuthn / CTAP2 virtual authenticator over `passkey-authenticator` 0.6.1.
///
/// Enforces:
/// - Origin / Public Suffix List RP ID validation via [`crate::uri::is_valid_rp_id`],
/// - Explicit Digital Asset Links verification for native Android callers via
///   [`VerifiedAndroidAssetLink`],
/// - Synced passkey backup flags (`BE = 1`, `BS = 1`),
/// - Monotone `sign_count` tracking with overflow protection,
/// - CTAP2 `hmac-secret` / WebAuthn PRF evaluation,
/// - Runtime-agnostic async execution (no Tokio dependency; `wasm32`-clean).
pub struct PasskeyAuthenticator<B, U> {
    inner: Authenticator<ArxiphCredentialStore<B>, U, RustCryptoBackend>,
    configured_algorithms: Vec<iana::Algorithm>,
}

impl<B, U> PasskeyAuthenticator<B, U>
where
    B: PasskeyStorage,
    U: UserValidationMethod<PasskeyItem = StoredPasskey> + Sync,
{
    /// Constructs a configured [`PasskeyAuthenticator`] over `store` and `user_validation`.
    pub fn new(
        store: ArxiphCredentialStore<B>,
        user_validation: U,
        config: PasskeyAuthenticatorConfig,
    ) -> Result<Self, PasskeyError> {
        let mut inner =
            Authenticator::new(config.aaguid, store, user_validation, RustCryptoBackend);

        if config.enable_prf {
            let hmac_cfg = if config.prf_allow_without_uv {
                HmacSecretConfig::new_without_uv().enable_on_make_credential()
            } else {
                HmacSecretConfig::new_with_uv_only().enable_on_make_credential()
            };
            inner = inner.hmac_secret(hmac_cfg);
        }

        inner.set_make_credentials_with_signature_counter(config.enable_sign_count);
        inner.set_make_credential_id_length(config.credential_id_length);
        inner
            .set_algorithms(&config.algorithms)
            .map_err(|e| PasskeyError::Ctap2(e.into()))?;

        Ok(Self {
            inner,
            configured_algorithms: config.algorithms,
        })
    }

    /// Borrows the underlying `passkey_authenticator::Authenticator`.
    #[must_use]
    pub fn inner(&self) -> &Authenticator<ArxiphCredentialStore<B>, U, RustCryptoBackend> {
        &self.inner
    }

    /// Mutably borrows the underlying `passkey_authenticator::Authenticator`.
    #[must_use]
    pub fn inner_mut(
        &mut self,
    ) -> &mut Authenticator<ArxiphCredentialStore<B>, U, RustCryptoBackend> {
        &mut self.inner
    }

    /// Borrows the backing [`ArxiphCredentialStore`].
    #[must_use]
    pub fn store(&self) -> &ArxiphCredentialStore<B> {
        self.inner.store()
    }

    /// Mutably borrows the backing [`ArxiphCredentialStore`].
    #[must_use]
    pub fn store_mut(&mut self) -> &mut ArxiphCredentialStore<B> {
        self.inner.store_mut()
    }

    /// Queries CTAP2 `authenticatorGetInfo`.
    pub async fn get_info(&self) -> Box<get_info::Response> {
        self.inner.get_info().await
    }

    /// Executes a WebAuthn / CTAP2 `make_credential` ceremony after validating `request.rp.id`
    /// against web `origin` via [`crate::uri::is_valid_rp_id`].
    pub async fn make_credential(
        &mut self,
        origin: &Url,
        request: make_credential::Request,
        now_ms: i64,
    ) -> Result<make_credential::Response, PasskeyError> {
        let _ = crate::passkey::validate_client_data_hash(request.client_data_hash.as_ref())?;
        validate_rp_id(&request.rp.id, origin)?;
        self.make_credential_validated(request, now_ms).await
    }

    /// Executes a `make_credential` ceremony for a native Android app whose Digital Asset Links
    /// association with `request.rp.id` has been verified via [`VerifiedAndroidAssetLink::verify`].
    pub async fn make_credential_for_verified_android_app(
        &mut self,
        verified: &VerifiedAndroidAssetLink,
        request: make_credential::Request,
        now_ms: i64,
    ) -> Result<make_credential::Response, PasskeyError> {
        let _ = crate::passkey::validate_client_data_hash(request.client_data_hash.as_ref())?;
        if !request.rp.id.eq_ignore_ascii_case(verified.rp_id()) {
            return Err(PasskeyError::InvalidRpId {
                rp_id: request.rp.id,
                origin: verified.origin().as_str().to_owned(),
            });
        }
        self.make_credential_validated(request, now_ms).await
    }

    async fn make_credential_validated(
        &mut self,
        mut request: make_credential::Request,
        now_ms: i64,
    ) -> Result<make_credential::Response, PasskeyError> {
        request.rp.id = request.rp.id.to_ascii_lowercase();

        // When post-quantum passkeys are enabled, prefer ML-DSA algorithms offered by the RP
        // (COSE -49 ML-DSA-65 first, then -50 ML-DSA-87, then -48 ML-DSA-44) ahead of classical
        // algorithms even when the RP lists ES256 (-7) earlier for legacy browser compatibility.
        #[cfg(feature = "pq-passkeys")]
        {
            let allowed = &self.configured_algorithms;
            request.pub_key_cred_params.sort_by_key(|param| {
                let alg = param.alg;
                if !allowed.contains(&alg) {
                    return 4u8;
                }
                match alg {
                    iana::Algorithm::ML_DSA_65 => 0u8,
                    iana::Algorithm::ML_DSA_87 => 1u8,
                    iana::Algorithm::ML_DSA_44 => 2u8,
                    _ => 3u8,
                }
            });
        }

        self.inner.store_mut().set_now_ms(now_ms);

        let response = self
            .inner
            .make_credential(request)
            .await
            .map_err(PasskeyError::Ctap2)?;

        debug_assert!(response.auth_data.flags.contains(Flags::BE | Flags::BS));
        Ok(response)
    }

    /// Executes a WebAuthn / CTAP2 `get_assertion` ceremony after validating `request.rp_id`
    /// against web `origin` via [`crate::uri::is_valid_rp_id`].
    pub async fn get_assertion(
        &mut self,
        origin: &Url,
        request: get_assertion::Request,
    ) -> Result<get_assertion::Response, PasskeyError> {
        let _ = crate::passkey::validate_client_data_hash(request.client_data_hash.as_ref())?;
        validate_rp_id(&request.rp_id, origin)?;
        self.get_assertion_validated(request).await
    }

    /// Executes a `get_assertion` ceremony for a native Android app whose Digital Asset Links
    /// association with `request.rp_id` has been verified via [`VerifiedAndroidAssetLink::verify`].
    pub async fn get_assertion_for_verified_android_app(
        &mut self,
        verified: &VerifiedAndroidAssetLink,
        request: get_assertion::Request,
    ) -> Result<get_assertion::Response, PasskeyError> {
        let _ = crate::passkey::validate_client_data_hash(request.client_data_hash.as_ref())?;
        if !request.rp_id.eq_ignore_ascii_case(verified.rp_id()) {
            return Err(PasskeyError::InvalidRpId {
                rp_id: request.rp_id,
                origin: verified.origin().as_str().to_owned(),
            });
        }
        self.get_assertion_validated(request).await
    }

    async fn get_assertion_validated(
        &mut self,
        mut request: get_assertion::Request,
    ) -> Result<get_assertion::Response, PasskeyError> {
        request.rp_id = request.rp_id.to_ascii_lowercase();

        // Fail closed with SignCountOverflow when every valid matching credential has exhausted
        // its u32 signature counter; usable credentials with sign_count < u32::MAX remain
        // selectable because `ArxiphCredentialStore::find_credentials` filters out maxed rows.
        if self
            .inner
            .store()
            .all_valid_matches_exhausted_sign_count(
                request
                    .allow_list
                    .as_deref()
                    .filter(|list| !list.is_empty()),
                &request.rp_id,
            )
            .await
        {
            return Err(PasskeyError::SignCountOverflow);
        }

        let response = self
            .inner
            .get_assertion(request)
            .await
            .map_err(PasskeyError::Ctap2)?;

        debug_assert!(response.auth_data.flags.contains(Flags::BE | Flags::BS));
        Ok(response)
    }
}
