// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Stored passkey authenticator engine for Arxiph.
//!
//! Wraps 1Password's [`passkey_authenticator`] (0.6.1) and [`passkey_types`] (0.6.1)
//! over [`passkey_crypto::rust_crypto::RustCryptoBackend`] to provide a portable,
//! runtime-agnostic, `wasm32`-clean WebAuthn / CTAP2 authenticator backed by Arxiph
//! vault items.
//!
//! # Security properties
//!
//! - Private key material (`COSE_Key`) and CTAP2 `hmac-secret` / WebAuthn PRF seeds live
//!   strictly inside [`arxiph_crypto::secret::SecretBytes`] (`SecretBox<[u8]>`), zeroize
//!   on drop, and redact in `Debug`.
//! - Relying Party IDs are validated against [`crate::uri::is_valid_rp_id`] before any
//!   registration or assertion ceremony executes.
//! - Synced Arxiph passkeys advertise backup eligibility and backup state (`BE = 1`,
//!   `BS = 1`) and enforce monotone `sign_count` updates.
//! - The `pq-passkeys` crate feature is enabled by default, supporting NIST FIPS 204
//!   ML-DSA-44 (`-48`) and ML-DSA-65 (`-49`) alongside classical ES256 (`-7`) and
//!   Ed25519 (`-8` / `-19`) for Relying Party compatibility.

mod asset_links;
mod authenticator;
mod store;
mod stored;
mod user_validation;

#[cfg(test)]
mod tests;

use passkey_crypto::iana::{self, EnumI64};
use passkey_types::ctap2::{Flags, StatusCode};
use serde::{Deserialize, Serialize};

pub use self::asset_links::{
    ANDROID_LOGIN_CREDS_RELATION, MAX_ASSET_LINKS_JSON_BYTES, VerifiedAndroidAssetLink,
};
pub use self::authenticator::{
    ARXIPH_AAGUID, CallbackUserValidation, PasskeyAuthenticator, PasskeyAuthenticatorConfig,
    StaticUserValidation, hash_prf_salt, prf_inputs_from_raw_salts, validate_rp_id,
};
pub use self::store::{ArxiphCredentialStore, InMemoryPasskeyStorage, PasskeyStorage};
pub use self::stored::{PrfEvaluation, PrfSeeds, StoredPasskey};

/// Expected byte length of a SHA-256 WebAuthn `clientDataHash`.
pub const CLIENT_DATA_HASH_LEN: usize = 32;

/// Validate that a caller-supplied pre-hashed `clientDataHash` is exactly 32 bytes (SHA-256).
pub fn validate_client_data_hash(hash: &[u8]) -> Result<[u8; CLIENT_DATA_HASH_LEN], PasskeyError> {
    hash.try_into()
        .map_err(|_| PasskeyError::InvalidClientDataHash(hash.len()))
}

/// Errors returned by the Arxiph passkey engine and credential store adapter.
///
/// Error messages never include private keys, PRF seeds, or raw user handles.
#[derive(Debug, thiserror::Error)]
pub enum PasskeyError {
    /// Relying Party ID failed WebAuthn origin / Public Suffix List validation.
    #[error("relying party ID '{rp_id}' is not valid for origin '{origin}'")]
    InvalidRpId { rp_id: String, origin: String },

    /// Native Android caller failed Digital Asset Links (`assetlinks.json`) verification.
    #[error("Android Digital Asset Links verification failed: {0}")]
    AndroidAssetLinkFailed(String),

    /// Supplied pre-hashed `clientDataHash` was not exactly 32 bytes (SHA-256).
    #[error("invalid clientDataHash length: expected {CLIENT_DATA_HASH_LEN} bytes, got {0}")]
    InvalidClientDataHash(usize),

    /// Requested or stored COSE algorithm identifier is unsupported.
    #[error("unsupported COSE algorithm identifier: {0}")]
    UnsupportedAlgorithm(i64),

    /// Credential ID violates WebAuthn length bounds (must be `1..=1023` bytes).
    #[error("invalid credential ID length: {0} bytes (must be 1..=1023)")]
    InvalidCredentialId(usize),

    /// Backup flags violate WebAuthn Level 3 (`BS=1` requires `BE=1`).
    #[error("invalid backup flags: backed_up (BS=1) requires eligible (BE=1)")]
    InvalidBackupFlags,

    /// Stored COSE private key could not be decoded or validated.
    #[error("invalid or corrupted COSE private key material")]
    InvalidPrivateKey,

    /// PRF / `hmac-secret` seed does not have the required 32-byte length.
    #[error("invalid PRF seed length: expected 32 bytes, got {0}")]
    InvalidPrfSeedLength(usize),

    /// Credential does not have PRF / `hmac-secret` seeds provisioned.
    #[error("PRF / hmac-secret extension is not enabled for this credential")]
    PrfNotSupported,

    /// PRF evaluation without user verification was requested on a UV-only credential.
    #[error("user verification is required to evaluate this credential's PRF secret")]
    PrfUserVerificationRequired,

    /// Attempted to persist a signature counter lower than (or not strictly advancing) the stored value.
    #[error("signature counter regression: current={current}, attempted={attempted}")]
    SignCountRegression { current: u32, attempted: u32 },

    /// Signature counter reached `u32::MAX` and cannot be incremented monotonically.
    #[error("signature counter overflow at u32::MAX")]
    SignCountOverflow,

    /// No matching credential was found in the backing store.
    #[error("credential not found")]
    CredentialNotFound,

    /// Cryptographic verification of an assertion signature failed.
    #[error("signature verification failed")]
    SignatureVerificationFailed,

    /// Underlying CTAP2 status error returned by `passkey-authenticator`.
    #[error("CTAP2 authenticator error: {0:?}")]
    Ctap2(StatusCode),

    /// Storage adapter failure while reading or persisting a credential.
    #[error("storage backend error: {0}")]
    Storage(String),
}

impl From<StatusCode> for PasskeyError {
    fn from(code: StatusCode) -> Self {
        Self::Ctap2(code)
    }
}

/// COSE signature algorithm identifier associated with a stored passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyAlgorithm {
    /// ECDSA w/ SHA-256 on P-256 (COSE `-7`).
    Es256,
    /// EdDSA (COSE `-8`, curve Ed25519).
    EdDsa,
    /// Explicit Ed25519 (COSE `-19`).
    Ed25519,
    /// ECDSA w/ SHA-384 on P-384 (COSE `-35`).
    Es384,
    /// ECDSA w/ SHA-512 on P-521 (COSE `-36`).
    Es512,
    /// RSASSA-PKCS1-v1_5 w/ SHA-256 (COSE `-257`).
    ///
    /// Preserved for interoperability and imported passkey metadata; `passkey-crypto` 0.1.2
    /// does not implement RSA key generation or signing.
    Rs256,
    /// Post-quantum FIPS 204 ML-DSA-44 (COSE `-48`).
    MlDsa44,
    /// Post-quantum FIPS 204 ML-DSA-65 (COSE `-49`).
    MlDsa65,
    /// Post-quantum FIPS 204 ML-DSA-87 (COSE `-50`).
    MlDsa87,
    /// Any other IANA or private-use COSE algorithm identifier.
    Other(i64),
}

impl PasskeyAlgorithm {
    /// Returns the numeric IANA COSE algorithm identifier.
    #[must_use]
    pub const fn to_cose_alg_id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Ed25519 => -19,
            Self::Es384 => -35,
            Self::Es512 => -36,
            Self::Rs256 => -257,
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
            Self::Other(id) => id,
        }
    }

    /// Maps an IANA COSE algorithm integer to a [`PasskeyAlgorithm`].
    #[must_use]
    pub const fn from_cose_alg_id(id: i64) -> Self {
        match id {
            -7 => Self::Es256,
            -8 => Self::EdDsa,
            -19 => Self::Ed25519,
            -35 => Self::Es384,
            -36 => Self::Es512,
            -257 => Self::Rs256,
            -48 => Self::MlDsa44,
            -49 => Self::MlDsa65,
            -50 => Self::MlDsa87,
            other => Self::Other(other),
        }
    }

    /// Converts from `coset`'s [`iana::Algorithm`].
    #[must_use]
    pub fn from_iana(alg: iana::Algorithm) -> Self {
        Self::from_cose_alg_id(alg.to_i64())
    }

    /// Converts to `coset`'s [`iana::Algorithm`] if recognized in the IANA registry.
    #[must_use]
    pub fn to_iana(self) -> Option<iana::Algorithm> {
        iana::Algorithm::from_i64(self.to_cose_alg_id())
    }

    /// Returns `true` if this algorithm is a NIST post-quantum signature scheme (ML-DSA).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }
}

/// WebAuthn Level 3 backup eligibility (`BE`) and backup state (`BS`) flags.
///
/// Synced Arxiph vault passkeys default to [`BackupFlags::SYNCED_DEFAULT`] (`BE = 1`, `BS = 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BackupFlags {
    /// Backup Eligibility (`BE`, authenticatorData flags bit 3).
    pub eligible: bool,
    /// Backup State (`BS`, authenticatorData flags bit 4).
    pub backed_up: bool,
}

impl BackupFlags {
    /// Canonical flags for a synced Arxiph passkey (`BE = 1`, `BS = 1`).
    pub const SYNCED_DEFAULT: Self = Self {
        eligible: true,
        backed_up: true,
    };

    /// Flags for a device-bound, non-synced credential (`BE = 0`, `BS = 0`).
    pub const DEVICE_BOUND: Self = Self {
        eligible: false,
        backed_up: false,
    };

    /// Validates the WebAuthn Level 3 invariant that `BS = 1` implies `BE = 1`.
    pub fn validate(self) -> Result<(), PasskeyError> {
        if self.backed_up && !self.eligible {
            return Err(PasskeyError::InvalidBackupFlags);
        }
        Ok(())
    }

    /// Converts these backup flags into the corresponding CTAP2 [`Flags`] bits.
    #[must_use]
    pub fn to_ctap2_flags(self) -> Flags {
        let mut flags = Flags::empty();
        if self.eligible {
            flags |= Flags::BE;
        }
        if self.backed_up {
            flags |= Flags::BS;
        }
        flags
    }

    /// Extracts backup flags from CTAP2 authenticator data [`Flags`].
    #[must_use]
    pub fn from_ctap2_flags(flags: Flags) -> Self {
        Self {
            eligible: flags.contains(Flags::BE),
            backed_up: flags.contains(Flags::BS),
        }
    }
}

impl Default for BackupFlags {
    fn default() -> Self {
        Self::SYNCED_DEFAULT
    }
}
