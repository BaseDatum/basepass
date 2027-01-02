// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Stored passkey domain model with `SecretBox`-wrapped private key and PRF seeds.

use std::borrow::Cow;
use std::fmt;

use arxiph_crypto::secret::{
    ExposeSecret, REDACTED, SecretBox, SecretBytes, redacted_opt, secret_bytes,
    serde_helpers::{
        opt_secret_bytes as serde_opt_secret_bytes, secret_bytes as serde_secret_bytes,
    },
};
use passkey_authenticator::PasskeyAccessor;
use passkey_crypto::coset::{
    CborSerializable, CoseKey, RegisteredLabelWithPrivate, cbor::Value as CborValue,
};
use passkey_crypto::hash::Sha256Backend;
use passkey_crypto::rust_crypto::{RustCryptoSecretKey, RustCryptoSha2};
use passkey_crypto::{PublicKeyT, SecretKeyT};
use passkey_types::ctap2::AuthenticatorData;
use passkey_types::{Bytes, CredentialExtensions, Passkey, StoredHmacSecret};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::{BackupFlags, PasskeyAlgorithm, PasskeyError};

/// Maximum WebAuthn credential ID length in bytes (WebAuthn Level 3 §5.8.3).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// Expected byte length of each CTAP2 `hmac-secret` / PRF `CredRandom` seed.
pub const PRF_SEED_LEN: usize = 32;

/// Stored CTAP2 `hmac-secret` / WebAuthn PRF seeds wrapped in [`SecretBytes`].
///
/// Both seeds zeroize on drop and are redacted in [`fmt::Debug`]. They serialize only as part
/// of a [`StoredPasskey`] inside an encrypted vault item payload.
#[derive(Clone, Serialize, Deserialize)]
pub struct PrfSeeds {
    /// 32-byte `CredRandomWithUV` secret evaluated when user verification succeeded (`UV = 1`).
    #[serde(with = "serde_secret_bytes")]
    pub cred_with_uv: SecretBytes,

    /// Optional 32-byte `CredRandomWithoutUV` secret evaluated when only user presence succeeded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_secret_bytes"
    )]
    pub cred_without_uv: Option<SecretBytes>,
}

impl PrfSeeds {
    /// Constructs a new [`PrfSeeds`] container, validating that each seed is 32 bytes.
    pub fn new(
        cred_with_uv: SecretBytes,
        cred_without_uv: Option<SecretBytes>,
    ) -> Result<Self, PasskeyError> {
        let seeds = Self {
            cred_with_uv,
            cred_without_uv,
        };
        seeds.validate()?;
        Ok(seeds)
    }

    /// Validates that all stored PRF seeds are exactly 32 bytes long.
    pub fn validate(&self) -> Result<(), PasskeyError> {
        let len = self.cred_with_uv.expose_secret().len();
        if len != PRF_SEED_LEN {
            return Err(PasskeyError::InvalidPrfSeedLength(len));
        }
        if let Some(without_uv) = &self.cred_without_uv {
            let len = without_uv.expose_secret().len();
            if len != PRF_SEED_LEN {
                return Err(PasskeyError::InvalidPrfSeedLength(len));
            }
        }
        Ok(())
    }

    /// Converts into `passkey_types`'s [`StoredHmacSecret`] for CTAP2 extension evaluation.
    ///
    /// Note: [`StoredHmacSecret`] implements `ZeroizeOnDrop`.
    #[must_use]
    pub fn to_stored_hmac_secret(&self) -> StoredHmacSecret {
        StoredHmacSecret {
            cred_with_uv: self.cred_with_uv.expose_secret().to_vec(),
            cred_without_uv: self
                .cred_without_uv
                .as_ref()
                .map(|s| s.expose_secret().to_vec()),
        }
    }

    /// Moves a [`StoredHmacSecret`] into [`PrfSeeds`], wrapping its raw vectors in [`SecretBytes`].
    pub fn from_stored_hmac_secret(mut secret: StoredHmacSecret) -> Result<Self, PasskeyError> {
        let cred_with_uv = secret_bytes(std::mem::take(&mut secret.cred_with_uv));
        let cred_without_uv = secret.cred_without_uv.take().map(secret_bytes);
        Self::new(cred_with_uv, cred_without_uv)
    }
}

impl fmt::Debug for PrfSeeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrfSeeds")
            .field("cred_with_uv", &REDACTED)
            .field("cred_without_uv", &redacted_opt(&self.cred_without_uv))
            .finish()
    }
}

/// Output of a deterministic CTAP2 `hmac-secret` / WebAuthn PRF evaluation.
///
/// Output keys stay wrapped in [`SecretBox`], zeroize on drop, and redact in [`fmt::Debug`].
pub struct PrfEvaluation {
    /// First 32-byte PRF output (`HMAC-SHA-256(cred_random, salt1)`).
    pub first: SecretBox<[u8; 32]>,
    /// Optional second 32-byte PRF output (`HMAC-SHA-256(cred_random, salt2)`).
    pub second: Option<SecretBox<[u8; 32]>>,
}

impl Clone for PrfEvaluation {
    fn clone(&self) -> Self {
        let first = SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.copy_from_slice(self.first.expose_secret());
        });
        let second = self.second.as_ref().map(|s| {
            SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
                dst.copy_from_slice(s.expose_secret());
            })
        });
        Self { first, second }
    }
}

impl fmt::Debug for PrfEvaluation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrfEvaluation")
            .field("first", &REDACTED)
            .field("second", &redacted_opt(&self.second))
            .finish()
    }
}

/// Arxiph stored passkey model embedded inside encrypted passkey vault items (Contract S5).
///
/// Private key bytes (CBOR-encoded `COSE_Key`) and PRF / `hmac-secret` seeds are held inside
/// [`SecretBytes`] (`SecretBox<[u8]>`), zeroize on drop, and are redacted in [`fmt::Debug`].
/// This struct should only be serialized into an item payload that is immediately sealed with
/// `arxiph_crypto::seal_item`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredPasskey {
    /// Opaque credential identifier bound to the Relying Party (`1..=1023` bytes).
    pub credential_id: Vec<u8>,

    /// Effective Relying Party ID (normalized lowercase, e.g., `"example.com"`).
    pub rp_id: String,

    /// Optional human-friendly Relying Party display name recorded at registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,

    /// WebAuthn user handle (`user.id`, up to 64 bytes). `Some` for discoverable passkeys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<Vec<u8>>,

    /// Human-readable account identifier (`user.name`, e.g., email or username).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,

    /// Human-friendly display name (`user.displayName`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,

    /// COSE signature algorithm for this credential.
    pub algorithm: PasskeyAlgorithm,

    /// Private `COSE_Key` serialized in canonical CBOR, wrapped in [`SecretBytes`].
    #[serde(with = "serde_secret_bytes")]
    pub private_key: SecretBytes,

    /// Monotone WebAuthn signature counter (starts at `0`, increments on each assertion).
    pub sign_count: u32,

    /// WebAuthn Level 3 backup eligibility and backup state flags (default `BE = 1, BS = 1`).
    #[serde(default)]
    pub backup_flags: BackupFlags,

    /// Creation timestamp in Unix epoch milliseconds (caller-provided; never read from OS clock).
    pub created_at_ms: i64,

    /// Optional CTAP2 `hmac-secret` / WebAuthn PRF seeds wrapped in [`SecretBytes`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_seeds: Option<PrfSeeds>,
}

impl StoredPasskey {
    /// Converts a `passkey_types::Passkey` into a [`StoredPasskey`].
    ///
    /// Encodes the private `CoseKey` to CBOR inside [`SecretBytes`] and wipes temporary byte
    /// buffers from the consumed `Passkey` before drop.
    pub fn from_passkey(
        mut passkey: Passkey,
        created_at_ms: i64,
        rp_name: Option<String>,
        backup_flags: BackupFlags,
    ) -> Result<Self, PasskeyError> {
        backup_flags.validate()?;

        let credential_id: Vec<u8> = passkey.credential_id.into();
        if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
            return Err(PasskeyError::InvalidCredentialId(credential_id.len()));
        }

        let algorithm = algorithm_from_cose_key(&passkey.key)?;

        let encoded_cose = passkey
            .key
            .clone()
            .to_vec()
            .map_err(|_| PasskeyError::InvalidPrivateKey)?;
        zeroize_cose_key(&mut passkey.key);
        let private_key = secret_bytes(encoded_cose);

        let prf_seeds = passkey
            .extensions
            .hmac_secret
            .take()
            .map(PrfSeeds::from_stored_hmac_secret)
            .transpose()?;

        let stored = Self {
            credential_id,
            rp_id: passkey.rp_id.to_ascii_lowercase(),
            rp_name,
            user_handle: passkey.user_handle.map(Vec::from),
            user_name: passkey.username,
            display_name: passkey.user_display_name,
            algorithm,
            private_key,
            sign_count: passkey.counter.unwrap_or(0),
            backup_flags,
            created_at_ms,
            prf_seeds,
        };
        stored.validate()?;
        Ok(stored)
    }

    /// Converts this [`StoredPasskey`] into a `passkey_types::Passkey`.
    pub fn to_passkey(&self) -> Result<Passkey, PasskeyError> {
        let key = self.decode_private_cose_key()?;
        let extensions = CredentialExtensions {
            hmac_secret: self.prf_seeds.as_ref().map(PrfSeeds::to_stored_hmac_secret),
        };
        Ok(Passkey {
            key,
            credential_id: Bytes::from(self.credential_id.as_slice()),
            rp_id: self.rp_id.clone(),
            user_handle: self.user_handle.as_deref().map(Bytes::from),
            username: self.user_name.clone(),
            user_display_name: self.display_name.clone(),
            counter: Some(self.sign_count),
            extensions,
        })
    }

    /// Validates structural invariants of this stored passkey without mutating it.
    pub fn validate(&self) -> Result<(), PasskeyError> {
        if self.credential_id.is_empty() || self.credential_id.len() > MAX_CREDENTIAL_ID_LEN {
            return Err(PasskeyError::InvalidCredentialId(self.credential_id.len()));
        }
        if !crate::uri::is_valid_rp_id_syntax(&self.rp_id) {
            return Err(PasskeyError::InvalidRpId {
                rp_id: self.rp_id.clone(),
                origin: String::new(),
            });
        }
        self.backup_flags.validate()?;
        let mut decoded = self.decode_private_cose_key()?;
        let cose_alg = algorithm_from_cose_key(&decoded)?;
        zeroize_cose_key(&mut decoded);
        if cose_alg != self.algorithm {
            return Err(PasskeyError::InvalidPrivateKey);
        }
        if let Some(prf) = &self.prf_seeds {
            prf.validate()?;
        }
        Ok(())
    }

    /// Returns `true` if this credential has CTAP2 `hmac-secret` / PRF seeds provisioned.
    #[must_use]
    pub fn has_prf(&self) -> bool {
        self.prf_seeds.is_some()
    }

    /// Returns a reference to the UV-gated PRF seed if provisioned.
    #[must_use]
    pub fn prf_seed_with_uv(&self) -> Option<&SecretBytes> {
        self.prf_seeds.as_ref().map(|p| &p.cred_with_uv)
    }

    /// Increments `sign_count` by 1, returning the updated count or [`PasskeyError::SignCountOverflow`].
    pub fn increment_sign_count(&mut self) -> Result<u32, PasskeyError> {
        let next = self
            .sign_count
            .checked_add(1)
            .ok_or(PasskeyError::SignCountOverflow)?;
        self.sign_count = next;
        Ok(next)
    }

    /// Advances `sign_count` to a strictly higher value, rejecting regressions or equal values.
    pub fn advance_sign_count(&mut self, next: u32) -> Result<u32, PasskeyError> {
        if next <= self.sign_count {
            return Err(PasskeyError::SignCountRegression {
                current: self.sign_count,
                attempted: next,
            });
        }
        self.sign_count = next;
        Ok(next)
    }

    /// Derives the public `COSE_Key` corresponding to this stored passkey's private key.
    pub fn public_key_cose(&self) -> Result<CoseKey, PasskeyError> {
        let mut priv_cose = self.decode_private_cose_key()?;
        let secret_key = RustCryptoSecretKey::from_cose_key(&priv_cose);
        zeroize_cose_key(&mut priv_cose);
        let secret_key = secret_key.map_err(|_| PasskeyError::InvalidPrivateKey)?;
        Ok(secret_key.public_key().to_cose_key())
    }

    /// Verifies a WebAuthn assertion signature over `auth_data || client_data_hash` using this
    /// credential's public key.
    pub fn verify_assertion(
        &self,
        auth_data: &AuthenticatorData,
        client_data_hash: &[u8],
        signature: &[u8],
    ) -> Result<(), PasskeyError> {
        let mut priv_cose = self.decode_private_cose_key()?;
        let secret_key = RustCryptoSecretKey::from_cose_key(&priv_cose);
        zeroize_cose_key(&mut priv_cose);
        let secret_key = secret_key.map_err(|_| PasskeyError::InvalidPrivateKey)?;
        let public_key = secret_key.public_key();

        let mut signed_bytes = auth_data.to_vec();
        signed_bytes.extend_from_slice(client_data_hash);

        public_key
            .verify(&signed_bytes, signature)
            .map_err(|_| PasskeyError::SignatureVerificationFailed)
    }

    /// Evaluates CTAP2 `hmac-secret` / WebAuthn PRF directly for one or two 32-byte salts.
    ///
    /// Computes `HMAC-SHA-256(cred_random, salt)` using the same formula as CTAP2 §12.5 and
    /// `passkey-authenticator`.
    pub fn evaluate_prf(
        &self,
        salt1: &[u8; 32],
        salt2: Option<&[u8; 32]>,
        user_verified: bool,
    ) -> Result<PrfEvaluation, PasskeyError> {
        let seeds = self
            .prf_seeds
            .as_ref()
            .ok_or(PasskeyError::PrfNotSupported)?;
        seeds.validate()?;

        let cred_random: &[u8] = if user_verified {
            seeds.cred_with_uv.expose_secret()
        } else {
            seeds
                .cred_without_uv
                .as_ref()
                .ok_or(PasskeyError::PrfUserVerificationRequired)?
                .expose_secret()
        };

        let mut out1 = RustCryptoSha2::hmac_sha256(cred_random, salt1);
        let first = SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.copy_from_slice(&out1);
        });
        out1.zeroize();

        let second = salt2.map(|s2| {
            let mut out2 = RustCryptoSha2::hmac_sha256(cred_random, s2);
            let boxed = SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
                dst.copy_from_slice(&out2);
            });
            out2.zeroize();
            boxed
        });

        Ok(PrfEvaluation { first, second })
    }

    /// Decodes the CBOR-encoded private `CoseKey` from `self.private_key`.
    fn decode_private_cose_key(&self) -> Result<CoseKey, PasskeyError> {
        CoseKey::from_slice(self.private_key.expose_secret())
            .map_err(|_| PasskeyError::InvalidPrivateKey)
    }
}

impl fmt::Debug for StoredPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPasskey")
            .field("credential_id_len", &self.credential_id.len())
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("has_user_handle", &self.user_handle.is_some())
            .field("has_user_name", &self.user_name.is_some())
            .field("has_display_name", &self.display_name.is_some())
            .field("algorithm", &self.algorithm)
            .field("private_key", &REDACTED)
            .field("sign_count", &self.sign_count)
            .field("backup_flags", &self.backup_flags)
            .field("created_at_ms", &self.created_at_ms)
            .field("prf_seeds", &self.prf_seeds)
            .finish()
    }
}

impl PasskeyAccessor for StoredPasskey {
    fn key(&self) -> Cow<'_, CoseKey> {
        // `PasskeyAccessor::key` is infallible; returning `CoseKey::default()` on a malformed
        // buffer causes `SecretKeyT::from_cose_key` to fail closed without panicking.
        // `ArxiphCredentialStore::find_credentials` also validates keys up front.
        let cose_key = CoseKey::from_slice(self.private_key.expose_secret()).unwrap_or_default();
        Cow::Owned(cose_key)
    }

    fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    fn rp_id(&self) -> &str {
        &self.rp_id
    }

    fn user_handle(&self) -> Option<&[u8]> {
        self.user_handle.as_deref()
    }

    fn username(&self) -> Option<&str> {
        self.user_name.as_deref()
    }

    fn user_display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    fn counter(&self) -> Option<u32> {
        Some(self.sign_count)
    }

    fn set_counter(&mut self, counter: u32) {
        if counter >= self.sign_count {
            self.sign_count = counter;
        }
    }

    fn extensions(&self) -> Cow<'_, CredentialExtensions> {
        Cow::Owned(CredentialExtensions {
            hmac_secret: self.prf_seeds.as_ref().map(PrfSeeds::to_stored_hmac_secret),
        })
    }
}

impl TryFrom<Passkey> for StoredPasskey {
    type Error = PasskeyError;

    fn try_from(passkey: Passkey) -> Result<Self, Self::Error> {
        Self::from_passkey(passkey, 0, None, BackupFlags::SYNCED_DEFAULT)
    }
}

impl TryFrom<&StoredPasskey> for Passkey {
    type Error = PasskeyError;

    fn try_from(stored: &StoredPasskey) -> Result<Self, Self::Error> {
        stored.to_passkey()
    }
}

fn algorithm_from_cose_key(cose_key: &CoseKey) -> Result<PasskeyAlgorithm, PasskeyError> {
    match cose_key.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => Ok(PasskeyAlgorithm::from_iana(alg)),
        Some(RegisteredLabelWithPrivate::PrivateUse(id)) => Ok(PasskeyAlgorithm::Other(id)),
        _ => Err(PasskeyError::InvalidPrivateKey),
    }
}

/// Zeroizes all byte-string parameter values inside a temporary `CoseKey` before drop.
fn zeroize_cose_key(key: &mut CoseKey) {
    key.key_id.zeroize();
    key.base_iv.zeroize();
    for (_, value) in &mut key.params {
        if let CborValue::Bytes(bytes) = value {
            bytes.zeroize();
        }
    }
}
