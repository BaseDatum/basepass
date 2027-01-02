// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum hybrid composite signatures (ML-DSA-65 + Ed25519).
//!
//! Re-exports Private Base `sealed-envelope`'s RFC 10073 strict AND-gate composite signature
//! API (`id-MLDSA65-Ed25519-SHA512`) and adds algorithm-tagged Arxiph wrappers
//! ([`TaggedVerifyingKey`], [`TaggedSignature`], [`sign_tagged`], [`verify_tagged`]) carrying
//! a 1-byte [`SignatureAlgorithm`] identifier for clean algorithm rotation.
//!
//! Arxiph never signs with Ed25519 alone.

use core::fmt;

use ml_dsa::{
    EncodedVerifyingKey as MlDsaEncodedVerifyingKey, Keypair as _, MlDsa87, Seed as MlDsaSeed,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use sealed_envelope::error::EnvelopeError;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::profile::SecurityLevel;
use crate::secret::REDACTED;

pub use sealed_envelope::{
    COMPOSITE_SIG_STANDARD, ClassicalCutoffPolicy, EnvelopeVersion, HYBRID_KEY_ID_KDF_CONTEXT,
    HYBRID_SEED_BYTES, HybridSignature, HybridSignerHandle, HybridSigningKey, HybridVerifyingKey,
    IncomingSignature, PqVerifyError, SignatureSchemeVersion, TrustedSignerKey,
    generate_signing_key, hybrid_key_id_v2, sign_composite, signing_key_from_seeds_deterministic,
    validate_hybrid_verifying_key, verify_composite, verify_with_downgrade_guard,
};

/// ML-DSA-65 verifying key length in bytes (FIPS 204).
pub const ML_DSA_65_VERIFYING_KEY_LEN: usize = 1952;

/// Ed25519 verifying key length in bytes (RFC 8032).
pub const ED25519_VERIFYING_KEY_LEN: usize = 32;

/// ML-DSA-65 signature length in bytes (FIPS 204).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Ed25519 signature length in bytes (RFC 8032).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// ML-DSA-87 verifying key length in bytes (FIPS 204, CNSA 2.0).
pub const ML_DSA_87_VERIFYING_KEY_LEN: usize = 2592;

/// ML-DSA-87 signature length in bytes (FIPS 204, CNSA 2.0).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// ML-DSA-87 seed length in bytes (FIPS 204, CNSA 2.0).
pub const ML_DSA_87_SEED_LEN: usize = 32;

/// Maximum caller context length in bytes for [`sign_tagged`] / [`verify_tagged`] and
/// [`sign_vault`] / [`verify_vault`].
///
/// RFC 10073 §3.2 and FIPS 204 bound `ctx` to 255 bytes; Arxiph reserves 1 byte for the
/// authenticated `alg_id` prefix, leaving 254 bytes for the caller context.
pub const MAX_TAGGED_CONTEXT_LEN: usize = 254;

/// Algorithm identifier byte carried by signature envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// RFC 10073 `id-MLDSA65-Ed25519-SHA512` strict AND-gate composite signature
    /// (`pk = mldsaPK || ed25519PK`, `sig = mldsaSig || ed25519Sig`).
    MlDsa65Ed25519 = 0x01,
    /// Pure FIPS 204 `ML-DSA-87` signature (CNSA 2.0, zero Ed25519 component).
    MlDsa87 = 0x12,
}

impl SignatureAlgorithm {
    /// Return the 1-byte algorithm identifier.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a 1-byte algorithm identifier, rejecting unknown schemes.
    pub const fn from_u8(id: u8) -> Result<Self, CryptoError> {
        match id {
            0x01 => Ok(Self::MlDsa65Ed25519),
            0x12 => Ok(Self::MlDsa87),
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }

    /// Security level satisfied by this signature algorithm.
    #[must_use]
    pub const fn security_level(self) -> SecurityLevel {
        match self {
            Self::MlDsa65Ed25519 => SecurityLevel::Standard,
            Self::MlDsa87 => SecurityLevel::Cnsa2,
        }
    }

    /// Expected encoded verifying key length in bytes (excluding the 1-byte `alg_id` prefix).
    #[must_use]
    pub const fn verifying_key_len(self) -> usize {
        match self {
            Self::MlDsa65Ed25519 => ML_DSA_65_VERIFYING_KEY_LEN + ED25519_VERIFYING_KEY_LEN,
            Self::MlDsa87 => ML_DSA_87_VERIFYING_KEY_LEN,
        }
    }

    /// Expected encoded signature length in bytes (excluding the 1-byte `alg_id` prefix).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65Ed25519 => ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }
}

/// Hybrid verifying key paired with an explicit 1-byte algorithm identifier for rotation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaggedVerifyingKey {
    /// Algorithm identifier byte (`0x01` = [`SignatureAlgorithm::MlDsa65Ed25519`]).
    pub alg_id: u8,
    /// Underlying Private Base [`HybridVerifyingKey`].
    pub key: HybridVerifyingKey,
}

impl TaggedVerifyingKey {
    /// Wrap a validated [`HybridVerifyingKey`] with [`SignatureAlgorithm::MlDsa65Ed25519`].
    pub fn from_hybrid(key: HybridVerifyingKey) -> Result<Self, CryptoError> {
        validate_hybrid_verifying_key(&key).map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(Self {
            alg_id: SignatureAlgorithm::MlDsa65Ed25519.as_u8(),
            key,
        })
    }

    /// Return the parsed [`SignatureAlgorithm`] or [`CryptoError::UnsupportedAlgorithm`].
    pub const fn algorithm(&self) -> Result<SignatureAlgorithm, CryptoError> {
        SignatureAlgorithm::from_u8(self.alg_id)
    }

    /// Constant-time comparison of algorithm identifier and key material against `other`.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let alg_eq = self.alg_id.ct_eq(&other.alg_id);
        let ed_eq = self
            .key
            .ed25519
            .as_slice()
            .ct_eq(other.key.ed25519.as_slice());
        let ml_eq = self
            .key
            .ml_dsa_65
            .as_slice()
            .ct_eq(other.key.ml_dsa_65.as_slice());
        self.key.version == other.key.version && bool::from(alg_eq & ed_eq & ml_eq)
    }

    /// Encode in RFC 10073 §4 component order prefixed with `alg_id`:
    /// `alg_id (1 B) || mldsa65_pk (1,952 B) || ed25519_pk (32 B)`.
    pub fn to_concat_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
            return Err(CryptoError::UnsupportedAlgorithm(self.alg_id));
        }
        if self.key.ml_dsa_65.len() != ML_DSA_65_VERIFYING_KEY_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut out =
            Vec::with_capacity(1 + ML_DSA_65_VERIFYING_KEY_LEN + ED25519_VERIFYING_KEY_LEN);
        out.push(self.alg_id);
        out.extend_from_slice(&self.key.ml_dsa_65);
        out.extend_from_slice(&self.key.ed25519);
        Ok(out)
    }

    /// Decode `alg_id (1 B) || mldsa65_pk (1,952 B) || ed25519_pk (32 B)` and validate both
    /// components.
    pub fn from_concat_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&alg_id, rest) = bytes.split_first().ok_or(CryptoError::InvalidEncoding)?;
        if SignatureAlgorithm::from_u8(alg_id)? != SignatureAlgorithm::MlDsa65Ed25519 {
            return Err(CryptoError::UnsupportedAlgorithm(alg_id));
        }
        let expected_len = ML_DSA_65_VERIFYING_KEY_LEN + ED25519_VERIFYING_KEY_LEN;
        if rest.len() != expected_len {
            return Err(CryptoError::InvalidEncoding);
        }
        let (ml_slice, ed_slice) = rest.split_at(ML_DSA_65_VERIFYING_KEY_LEN);
        let ed25519: [u8; ED25519_VERIFYING_KEY_LEN] = ed_slice
            .try_into()
            .map_err(|_| CryptoError::InvalidEncoding)?;
        let key = HybridVerifyingKey {
            version: EnvelopeVersion::V1,
            ed25519,
            ml_dsa_65: ml_slice.to_vec(),
        };
        validate_hybrid_verifying_key(&key).map_err(|_| CryptoError::InvalidEncoding)?;
        Ok(Self { alg_id, key })
    }
}

/// Hybrid composite signature paired with an explicit 1-byte algorithm identifier for rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaggedSignature {
    /// Algorithm identifier byte (`0x01` = [`SignatureAlgorithm::MlDsa65Ed25519`]).
    pub alg_id: u8,
    /// Underlying Private Base [`HybridSignature`].
    pub signature: HybridSignature,
}

impl TaggedSignature {
    /// Return the parsed [`SignatureAlgorithm`] or [`CryptoError::UnsupportedAlgorithm`].
    pub const fn algorithm(&self) -> Result<SignatureAlgorithm, CryptoError> {
        SignatureAlgorithm::from_u8(self.alg_id)
    }

    /// Encode in RFC 10073 §4 component order prefixed with `alg_id`:
    /// `alg_id (1 B) || mldsa65_sig (3,309 B) || ed25519_sig (64 B)`.
    pub fn to_concat_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
            return Err(CryptoError::UnsupportedAlgorithm(self.alg_id));
        }
        if self.signature.ml_dsa_65.len() != ML_DSA_65_SIGNATURE_LEN
            || self.signature.ed25519.len() != ED25519_SIGNATURE_LEN
        {
            return Err(CryptoError::InvalidEncoding);
        }
        let mut out = Vec::with_capacity(1 + ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN);
        out.push(self.alg_id);
        out.extend_from_slice(&self.signature.ml_dsa_65);
        out.extend_from_slice(&self.signature.ed25519);
        Ok(out)
    }

    /// Decode `alg_id (1 B) || mldsa65_sig (3,309 B) || ed25519_sig (64 B)`.
    pub fn from_concat_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&alg_id, rest) = bytes.split_first().ok_or(CryptoError::InvalidEncoding)?;
        if SignatureAlgorithm::from_u8(alg_id)? != SignatureAlgorithm::MlDsa65Ed25519 {
            return Err(CryptoError::UnsupportedAlgorithm(alg_id));
        }
        let expected_len = ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;
        if rest.len() != expected_len {
            return Err(CryptoError::InvalidEncoding);
        }
        let (ml_slice, ed_slice) = rest.split_at(ML_DSA_65_SIGNATURE_LEN);
        Ok(Self {
            alg_id,
            signature: HybridSignature {
                version: EnvelopeVersion::V1,
                ed25519: ed_slice.to_vec(),
                ml_dsa_65: ml_slice.to_vec(),
            },
        })
    }
}

fn build_tagged_context(alg_id: u8, context: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if context.len() > MAX_TAGGED_CONTEXT_LEN {
        return Err(CryptoError::InvalidContextLength {
            max: MAX_TAGGED_CONTEXT_LEN,
            actual: context.len(),
        });
    }
    let mut out = Vec::with_capacity(1 + context.len());
    out.push(alg_id);
    out.extend_from_slice(context);
    Ok(out)
}

/// Produce a tagged composite ML-DSA-65 + Ed25519 signature over `(context, message)`.
///
/// The `alg_id` byte (`0x01`) is prepended to `context` before signing so any mutation of
/// `alg_id` fails verification. `context.len()` must be `<= 254` bytes.
pub fn sign_tagged(
    key: &HybridSigningKey,
    context: &[u8],
    message: &[u8],
) -> Result<TaggedSignature, CryptoError> {
    let alg_id = SignatureAlgorithm::MlDsa65Ed25519.as_u8();
    let effective_ctx = build_tagged_context(alg_id, context)?;
    let signature = sign_composite(key, &effective_ctx, message).map_err(|err| match err {
        EnvelopeError::Rng(_) => CryptoError::Rng,
        _ => CryptoError::Signature,
    })?;
    Ok(TaggedSignature { alg_id, signature })
}

/// Verify a [`TaggedSignature`] under `vk` and `(context, message)` enforcing strict
/// AND-gate verification of both ML-DSA-65 and Ed25519 components.
pub fn verify_tagged(
    vk: &TaggedVerifyingKey,
    context: &[u8],
    message: &[u8],
    sig: &TaggedSignature,
) -> Result<(), CryptoError> {
    let key_alg = vk.algorithm()?;
    let sig_alg = sig.algorithm()?;
    if key_alg != SignatureAlgorithm::MlDsa65Ed25519 || key_alg != sig_alg {
        return Err(CryptoError::UnsupportedAlgorithm(sig.alg_id));
    }
    let effective_ctx = build_tagged_context(sig_alg.as_u8(), context)?;
    verify_composite(&vk.key, &effective_ctx, message, &sig.signature)
        .map_err(|_| CryptoError::Signature)
}

#[derive(Clone)]
enum VaultSigningInner {
    Standard(HybridSigningKey),
    Cnsa2 {
        seed: Zeroizing<[u8; ML_DSA_87_SEED_LEN]>,
        verifying_key: Vec<u8>,
    },
}

impl Zeroize for VaultSigningInner {
    fn zeroize(&mut self) {
        match self {
            Self::Standard(inner) => inner.zeroize(),
            Self::Cnsa2 {
                seed,
                verifying_key,
            } => {
                seed.zeroize();
                verifying_key.zeroize();
            }
        }
    }
}

/// Level-polymorphic post-quantum vault signing key supporting both [`SecurityLevel::Standard`]
/// (`0x01` = RFC 10073 `ML-DSA-65 + Ed25519`) and [`SecurityLevel::Cnsa2`] (`0x12` = pure
/// FIPS 204 `ML-DSA-87`).
///
/// Automatically zeroizes all secret seed bytes on drop. Both [`fmt::Debug`] and [`fmt::Display`]
/// are redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultSigningKey {
    #[zeroize(skip)]
    alg_id: u8,
    inner: VaultSigningInner,
}

impl VaultSigningKey {
    /// Generate a fresh signing key matching `level` using OS CSPRNG entropy.
    pub fn generate(level: SecurityLevel) -> Result<Self, CryptoError> {
        match level {
            SecurityLevel::Standard => {
                let inner = generate_signing_key().map_err(|err| match err {
                    EnvelopeError::Rng(_) => CryptoError::Rng,
                    _ => CryptoError::Signature,
                })?;
                Ok(Self {
                    alg_id: SignatureAlgorithm::MlDsa65Ed25519.as_u8(),
                    inner: VaultSigningInner::Standard(inner),
                })
            }
            SecurityLevel::Cnsa2 => {
                let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_LEN]);
                getrandom::fill(seed.as_mut_slice()).map_err(|_| CryptoError::Rng)?;
                Self::from_cnsa2_seed(*seed)
            }
        }
    }

    /// Deterministically derive a signing key for `level` from a 32-byte uniform seed.
    ///
    /// Intended for reproducible test vectors and KDF-derived device identities; production
    /// callers should prefer [`Self::generate`].
    pub fn from_seed_deterministic(
        level: SecurityLevel,
        seed: [u8; 32],
    ) -> Result<Self, CryptoError> {
        match level {
            SecurityLevel::Standard => {
                let mut ed_seed =
                    blake3::derive_key("Arxiph 2026 vault sig ed25519 seed v1", &seed);
                let mut ml_seed =
                    blake3::derive_key("Arxiph 2026 vault sig mldsa65 seed v1", &seed);
                let inner = signing_key_from_seeds_deterministic(ed_seed, ml_seed)
                    .map_err(|_| CryptoError::Signature)?;
                ed_seed.zeroize();
                ml_seed.zeroize();
                Ok(Self {
                    alg_id: SignatureAlgorithm::MlDsa65Ed25519.as_u8(),
                    inner: VaultSigningInner::Standard(inner),
                })
            }
            SecurityLevel::Cnsa2 => Self::from_cnsa2_seed(seed),
        }
    }

    fn from_cnsa2_seed(mut seed: [u8; ML_DSA_87_SEED_LEN]) -> Result<Self, CryptoError> {
        let mut ml_seed =
            MlDsaSeed::try_from(seed.as_slice()).map_err(|_| CryptoError::InvalidEncoding)?;
        let ml_sk = MlDsaSigningKey::<MlDsa87>::from_seed(&ml_seed);
        let verifying_key = ml_sk.verifying_key().encode().as_slice().to_vec();
        ml_seed.as_mut_slice().zeroize();
        let stored_seed = Zeroizing::new(seed);
        seed.zeroize();
        Ok(Self {
            alg_id: SignatureAlgorithm::MlDsa87.as_u8(),
            inner: VaultSigningInner::Cnsa2 {
                seed: stored_seed,
                verifying_key,
            },
        })
    }

    /// Wrap an existing Standard (`0x01`) [`HybridSigningKey`].
    #[must_use]
    pub fn from_hybrid(inner: HybridSigningKey) -> Self {
        Self {
            alg_id: SignatureAlgorithm::MlDsa65Ed25519.as_u8(),
            inner: VaultSigningInner::Standard(inner),
        }
    }

    /// Return the 1-byte [`SignatureAlgorithm`] identifier (`0x01` or `0x12`).
    #[must_use]
    pub const fn alg_id(&self) -> u8 {
        self.alg_id
    }

    /// Return the [`SecurityLevel`] satisfied by this signing key.
    #[must_use]
    pub const fn security_level(&self) -> SecurityLevel {
        match self.inner {
            VaultSigningInner::Standard(_) => SecurityLevel::Standard,
            VaultSigningInner::Cnsa2 { .. } => SecurityLevel::Cnsa2,
        }
    }

    /// Derive the public [`VaultVerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> VaultVerifyingKey {
        match &self.inner {
            VaultSigningInner::Standard(inner) => {
                let vk = inner.verifying_key();
                let mut public_key =
                    Vec::with_capacity(ML_DSA_65_VERIFYING_KEY_LEN + ED25519_VERIFYING_KEY_LEN);
                public_key.extend_from_slice(&vk.ml_dsa_65);
                public_key.extend_from_slice(&vk.ed25519);
                VaultVerifyingKey {
                    alg_id: self.alg_id,
                    public_key,
                }
            }
            VaultSigningInner::Cnsa2 { verifying_key, .. } => VaultVerifyingKey {
                alg_id: self.alg_id,
                public_key: verifying_key.clone(),
            },
        }
    }
}

impl fmt::Debug for VaultSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultSigningKey(alg=0x{:02x}, {REDACTED})", self.alg_id)
    }
}

impl fmt::Display for VaultSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Level-polymorphic verifying key carrying an explicit 1-byte [`SignatureAlgorithm`] id
/// (`0x01` = `ML-DSA-65 + Ed25519`, `0x12` = pure `ML-DSA-87`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VaultVerifyingKey {
    /// Algorithm identifier byte (`0x01` or `0x12`).
    pub alg_id: u8,
    /// Raw encoded public verifying key bytes (`1,984` B for `0x01`, `2,592` B for `0x12`).
    pub public_key: Vec<u8>,
}

impl VaultVerifyingKey {
    /// Return the parsed [`SignatureAlgorithm`] or [`CryptoError::UnsupportedAlgorithm`].
    pub const fn algorithm(&self) -> Result<SignatureAlgorithm, CryptoError> {
        SignatureAlgorithm::from_u8(self.alg_id)
    }

    /// Return the [`SecurityLevel`] satisfied by this verifying key.
    pub const fn security_level(&self) -> Result<SecurityLevel, CryptoError> {
        match self.algorithm() {
            Ok(alg) => Ok(alg.security_level()),
            Err(err) => Err(err),
        }
    }

    /// Constant-time comparison of algorithm identifier and key bytes against `other`.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let alg_eq = self.alg_id.ct_eq(&other.alg_id);
        let pk_eq = self
            .public_key
            .as_slice()
            .ct_eq(other.public_key.as_slice());
        bool::from(alg_eq & pk_eq)
    }

    /// Validate algorithm id, byte length, and mathematical key encoding.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let alg = self.algorithm()?;
        if self.public_key.len() != alg.verifying_key_len() {
            return Err(CryptoError::InvalidEncoding);
        }
        match alg {
            SignatureAlgorithm::MlDsa65Ed25519 => {
                let bytes = self.to_bytes();
                let _ = TaggedVerifyingKey::from_concat_bytes(&bytes)?;
                Ok(())
            }
            SignatureAlgorithm::MlDsa87 => {
                let encoded =
                    MlDsaEncodedVerifyingKey::<MlDsa87>::try_from(self.public_key.as_slice())
                        .map_err(|_| CryptoError::InvalidEncoding)?;
                let _ = MlDsaVerifyingKey::<MlDsa87>::decode(&encoded);
                Ok(())
            }
        }
    }

    /// Encode as `alg_id (1 B) || public_key`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.public_key.len());
        out.push(self.alg_id);
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Decode from `alg_id (1 B) || public_key` and validate.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&alg_id, rest) = bytes.split_first().ok_or(CryptoError::InvalidEncoding)?;
        let alg = SignatureAlgorithm::from_u8(alg_id)?;
        if rest.len() != alg.verifying_key_len() {
            return Err(CryptoError::InvalidEncoding);
        }
        let vk = Self {
            alg_id,
            public_key: rest.to_vec(),
        };
        vk.validate()?;
        Ok(vk)
    }
}

/// Level-polymorphic digital signature carrying an explicit 1-byte [`SignatureAlgorithm`] id
/// (`0x01` = `ML-DSA-65 + Ed25519`, `0x12` = pure `ML-DSA-87`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSignature {
    /// Algorithm identifier byte (`0x01` or `0x12`).
    pub alg_id: u8,
    /// Raw encoded signature bytes (`3,373` B for `0x01`, `4,627` B for `0x12`).
    pub signature: Vec<u8>,
}

impl VaultSignature {
    /// Return the parsed [`SignatureAlgorithm`] or [`CryptoError::UnsupportedAlgorithm`].
    pub const fn algorithm(&self) -> Result<SignatureAlgorithm, CryptoError> {
        SignatureAlgorithm::from_u8(self.alg_id)
    }

    /// Return the [`SecurityLevel`] satisfied by this signature.
    pub const fn security_level(&self) -> Result<SecurityLevel, CryptoError> {
        match self.algorithm() {
            Ok(alg) => Ok(alg.security_level()),
            Err(err) => Err(err),
        }
    }

    /// Encode as `alg_id (1 B) || signature`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.signature.len());
        out.push(self.alg_id);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decode from `alg_id (1 B) || signature`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&alg_id, rest) = bytes.split_first().ok_or(CryptoError::InvalidEncoding)?;
        let alg = SignatureAlgorithm::from_u8(alg_id)?;
        if rest.len() != alg.signature_len() {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(Self {
            alg_id,
            signature: rest.to_vec(),
        })
    }
}

/// Sign `(context, message)` under `key` using the algorithm bound to its [`SecurityLevel`]
/// (`0x01` = RFC 10073 `ML-DSA-65 + Ed25519`, `0x12` = pure FIPS 204 `ML-DSA-87`).
pub fn sign_vault(
    key: &VaultSigningKey,
    context: &[u8],
    message: &[u8],
) -> Result<VaultSignature, CryptoError> {
    match &key.inner {
        VaultSigningInner::Standard(hybrid) => {
            let tagged = sign_tagged(hybrid, context, message)?;
            let mut raw = Vec::with_capacity(ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN);
            raw.extend_from_slice(&tagged.signature.ml_dsa_65);
            raw.extend_from_slice(&tagged.signature.ed25519);
            Ok(VaultSignature {
                alg_id: SignatureAlgorithm::MlDsa65Ed25519.as_u8(),
                signature: raw,
            })
        }
        VaultSigningInner::Cnsa2 { seed, .. } => {
            let alg_id = SignatureAlgorithm::MlDsa87.as_u8();
            let effective_ctx = build_tagged_context(alg_id, context)?;
            let mut ml_seed =
                MlDsaSeed::try_from(seed.as_slice()).map_err(|_| CryptoError::InvalidEncoding)?;
            let ml_sk = MlDsaSigningKey::<MlDsa87>::from_seed(&ml_seed);
            ml_seed.as_mut_slice().zeroize();
            let ml_sig = ml_sk
                .expanded_key()
                .sign_deterministic(message, &effective_ctx)
                .map_err(|_| CryptoError::Signature)?;
            Ok(VaultSignature {
                alg_id,
                signature: ml_sig.encode().as_slice().to_vec(),
            })
        }
    }
}

/// Verify a [`VaultSignature`] under `vk` and `(context, message)`, enforcing algorithm binding
/// (`vk.alg_id == sig.alg_id`) and full cryptographic verification for both `0x01` and `0x12`.
pub fn verify_vault(
    vk: &VaultVerifyingKey,
    context: &[u8],
    message: &[u8],
    sig: &VaultSignature,
) -> Result<(), CryptoError> {
    let key_alg = vk.algorithm()?;
    let sig_alg = sig.algorithm()?;
    if key_alg != sig_alg {
        return Err(CryptoError::UnsupportedAlgorithm(sig.alg_id));
    }
    if vk.public_key.len() != key_alg.verifying_key_len()
        || sig.signature.len() != sig_alg.signature_len()
    {
        return Err(CryptoError::InvalidEncoding);
    }

    match sig_alg {
        SignatureAlgorithm::MlDsa65Ed25519 => {
            let tagged_vk = TaggedVerifyingKey::from_concat_bytes(&vk.to_bytes())?;
            let tagged_sig = TaggedSignature::from_concat_bytes(&sig.to_bytes())?;
            verify_tagged(&tagged_vk, context, message, &tagged_sig)
        }
        SignatureAlgorithm::MlDsa87 => {
            let effective_ctx = build_tagged_context(sig_alg.as_u8(), context)?;
            let encoded_vk =
                MlDsaEncodedVerifyingKey::<MlDsa87>::try_from(vk.public_key.as_slice())
                    .map_err(|_| CryptoError::InvalidEncoding)?;
            let ml_vk = MlDsaVerifyingKey::<MlDsa87>::decode(&encoded_vk);
            let ml_sig = MlDsaSignature::<MlDsa87>::try_from(sig.signature.as_slice())
                .map_err(|_| CryptoError::Signature)?;
            if ml_vk.verify_with_context(message, &effective_ctx, &ml_sig) {
                Ok(())
            } else {
                Err(CryptoError::Signature)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::REDACTED;

    #[test]
    fn tagged_hybrid_signature_roundtrip_and_failure_modes() {
        let sk = signing_key_from_seeds_deterministic([0x11u8; 32], [0x22u8; 32]).unwrap();
        let vk = TaggedVerifyingKey::from_hybrid(sk.verifying_key().clone()).unwrap();

        assert_eq!(vk.alg_id, 0x01);
        let vk_bytes = vk.to_concat_bytes().unwrap();
        assert_eq!(
            vk_bytes.len(),
            1 + ML_DSA_65_VERIFYING_KEY_LEN + ED25519_VERIFYING_KEY_LEN
        );
        assert_eq!(
            TaggedVerifyingKey::from_concat_bytes(&vk_bytes).unwrap(),
            vk
        );

        let ctx = b"arxiph.v1.audit-log";
        let msg = b"item-provenance-record";
        let sig = sign_tagged(&sk, ctx, msg).unwrap();
        assert_eq!(sig.alg_id, 0x01);

        let sig_bytes = sig.to_concat_bytes().unwrap();
        assert_eq!(
            sig_bytes.len(),
            1 + ML_DSA_65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN
        );
        assert_eq!(TaggedSignature::from_concat_bytes(&sig_bytes).unwrap(), sig);

        verify_tagged(&vk, ctx, msg, &sig).unwrap();

        // Corrupt Ed25519 component only.
        let mut bad_ed = sig.clone();
        bad_ed.signature.ed25519[0] ^= 0x01;
        assert_eq!(
            verify_tagged(&vk, ctx, msg, &bad_ed),
            Err(CryptoError::Signature)
        );

        // Corrupt ML-DSA-65 component only.
        let mut bad_ml = sig.clone();
        bad_ml.signature.ml_dsa_65[0] ^= 0x01;
        assert_eq!(
            verify_tagged(&vk, ctx, msg, &bad_ml),
            Err(CryptoError::Signature)
        );

        // Wrong context / wrong message.
        assert_eq!(
            verify_tagged(&vk, b"arxiph.v1.other", msg, &sig),
            Err(CryptoError::Signature)
        );
        assert_eq!(
            verify_tagged(&vk, ctx, b"tampered", &sig),
            Err(CryptoError::Signature)
        );

        // Unknown algorithm id byte.
        let mut bad_alg = sig;
        bad_alg.alg_id = 0x02;
        assert_eq!(
            verify_tagged(&vk, ctx, msg, &bad_alg),
            Err(CryptoError::UnsupportedAlgorithm(0x02))
        );

        // Context exceeding 254 bytes rejected.
        let long_ctx = [b'a'; 255];
        assert_eq!(
            sign_tagged(&sk, &long_ctx, msg),
            Err(CryptoError::InvalidContextLength {
                max: 254,
                actual: 255
            })
        );
    }

    #[test]
    fn signing_key_debug_is_redacted() {
        let sk = signing_key_from_seeds_deterministic([0xabu8; 32], [0xcdu8; 32]).unwrap();
        let debug = format!("{sk:?}");
        assert!(debug.contains(REDACTED));
        assert!(!debug.contains(&"ab".repeat(32)));
        assert!(!debug.contains(&"cd".repeat(32)));
    }
}
