// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum hybrid recipient key wrapping (HPKE X-Wing: X25519 + ML-KEM-768).
//!
//! Built directly over Private Base's `sealed-envelope` HPKE X-Wing implementation
//! (`XWingRejectNonContrib` + `HkdfSha256` + `ChaCha20Poly1305`, RFC 9180 Base mode,
//! `draft-connolly-cfrg-xwing-kem-09`). Never uses bare X25519.
//!
//! Every public key and wrapped-key envelope carries an explicit 1-byte algorithm id
//! (`alg_id`, see [`RecipientWrapAlgorithm`]) that is authenticated inside the HPKE AAD so
//! schemes can be rotated without wire ambiguity or downgrade attacks.

use core::fmt;

use hpke::aead::AesGcm256 as HpkeAesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024 as HpkeMlKem1024;
use hpke::rand_core::{TryCryptoRng, TryRng, utils as rand_utils};
use hpke::{Deserializable as _, OpModeR, OpModeS, Serializable as _};
use sealed_envelope::error::EnvelopeError;
use sealed_envelope::hpke_wrap::{
    generate_wrapping_key, unwrap_key, wrap_key, wrapping_key_from_seed_deterministic,
};
use sealed_envelope::types::{
    EnvelopeVersion, WrappedKey, WrappingPublicKey, WrappingSecretKey, XWING_DRAFT_VERSION_V1,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::item::{ItemKey, VaultKey, wrap_item_key_aad};
use crate::profile::SecurityLevel;
use crate::secret::{ExposeSecret, REDACTED, SecretBytes, secret_bytes};

pub use sealed_envelope::types::XWING_DRAFT_VERSION_V1 as PINNED_XWING_DRAFT_VERSION;

/// Encoded X-Wing encapsulation (public) key length in bytes (ML-KEM-768 1,184 B + X25519 32 B).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// Encoded X-Wing ciphertext (`encapped_key`) length in bytes (ML-KEM-768 1,088 B + X25519 32 B).
pub const XWING_ENCAPPED_KEY_LEN: usize = 1120;

/// Encoded pure FIPS 203 ML-KEM-1024 encapsulation (public) key length in bytes.
pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = 1568;

/// Encoded pure FIPS 203 ML-KEM-1024 ciphertext (`encapped_key`) length in bytes.
pub const ML_KEM_1024_ENCAPPED_KEY_LEN: usize = 1568;

/// Encoded HPKE ML-KEM-1024 private seed length in bytes (`Nsk = 64`, `draft-ietf-hpke-pq-04`).
pub const ML_KEM_1024_SECRET_SEED_LEN: usize = 64;

/// Domain separation prefix bound into HPKE AAD for Arxiph recipient key wrapping.
const RECIPIENT_WRAP_AAD_DOMAIN: &[u8] = b"Arxiph 2026 recipient wrap v1";

/// HPKE `info` domain separation tag for CNSA 2.0 ML-KEM-1024 key wrapping.
const HPKE_CNSA2_WRAP_INFO: &[u8] = b"arxiph.v2.cnsa2.hpke-mlkem1024";

/// BLAKE3 XOF context for expanding OS entropy into ephemeral HPKE ML-KEM-1024 randomness.
const CNSA2_EPHEMERAL_RNG_CONTEXT: &str = "arxiph.v2.cnsa2.hpke-ephemeral-rng";

/// 1-byte domain tag for wrapping a [`VaultKey`] to a recipient public key.
const AAD_DOMAIN_WRAP_VAULT_KEY: u8 = 0x04;

/// Infallible CSPRNG stream backed by BLAKE3 XOF over fresh OS entropy.
struct EphemeralHpkeRng(blake3::OutputReader);

impl Drop for EphemeralHpkeRng {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl EphemeralHpkeRng {
    fn from_os_entropy() -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        if getrandom::fill(&mut seed).is_err() {
            seed.zeroize();
            return Err(CryptoError::Rng);
        }
        let mut hasher = blake3::Hasher::new_derive_key(CNSA2_EPHEMERAL_RNG_CONTEXT);
        hasher.update(&seed);
        seed.zeroize();
        let xof = hasher.finalize_xof();
        hasher.zeroize();
        Ok(Self(xof))
    }
}

impl TryRng for EphemeralHpkeRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rand_utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rand_utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for EphemeralHpkeRng {}

/// Algorithm identifier byte carried by [`RecipientPublicKey`] and [`RecipientWrappedKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RecipientWrapAlgorithm {
    /// RFC 9180 Base HPKE with X-Wing (`X25519 + ML-KEM-768`, rejecting non-contributory
    /// X25519 shared secrets, `draft-connolly-cfrg-xwing-kem-09`), HKDF-SHA256, and
    /// ChaCha20Poly1305 via Private Base `sealed-envelope`.
    HpkeXWingChaCha20Poly1305 = 0x01,
    /// RFC 9180 Base HPKE with pure FIPS 203 `ML-KEM-1024` (`draft-ietf-hpke-pq-04`),
    /// `HKDF-SHA384`, and `AES-256-GCM` for CNSA 2.0 vaults (zero classical X25519/P-256).
    HpkeMlKem1024Aes256Gcm = 0x02,
}

impl RecipientWrapAlgorithm {
    /// Return the 1-byte algorithm identifier.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a 1-byte algorithm identifier, rejecting unknown schemes.
    pub const fn from_u8(id: u8) -> Result<Self, CryptoError> {
        match id {
            0x01 => Ok(Self::HpkeXWingChaCha20Poly1305),
            0x02 => Ok(Self::HpkeMlKem1024Aes256Gcm),
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }

    /// Security level satisfied by this recipient wrapping algorithm.
    #[must_use]
    pub const fn security_level(self) -> SecurityLevel {
        match self {
            Self::HpkeXWingChaCha20Poly1305 => SecurityLevel::Standard,
            Self::HpkeMlKem1024Aes256Gcm => SecurityLevel::Cnsa2,
        }
    }

    /// Expected encoded public encapsulation key length in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::HpkeXWingChaCha20Poly1305 => XWING_PUBLIC_KEY_LEN,
            Self::HpkeMlKem1024Aes256Gcm => ML_KEM_1024_PUBLIC_KEY_LEN,
        }
    }

    /// Expected encoded HPKE `encapped_key` length in bytes.
    #[must_use]
    pub const fn encapped_key_len(self) -> usize {
        match self {
            Self::HpkeXWingChaCha20Poly1305 => XWING_ENCAPPED_KEY_LEN,
            Self::HpkeMlKem1024Aes256Gcm => ML_KEM_1024_ENCAPPED_KEY_LEN,
        }
    }
}

/// Public post-quantum key-encapsulation key for wrapping secrets to a recipient
/// (vault sharing, agent seats, device enrolment, recovery, browser-extension pairing).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecipientPublicKey {
    /// Algorithm identifier byte (`0x01` = X-Wing, `0x02` = CNSA 2.0 ML-KEM-1024).
    pub alg_id: u8,
    /// Encoded public KEM encapsulation key bytes (`1,216` B for X-Wing, `1,568` B for ML-KEM-1024).
    pub public_key: Vec<u8>,
}

impl RecipientPublicKey {
    /// Return the parsed [`RecipientWrapAlgorithm`] or [`CryptoError::UnsupportedAlgorithm`].
    pub const fn algorithm(&self) -> Result<RecipientWrapAlgorithm, CryptoError> {
        RecipientWrapAlgorithm::from_u8(self.alg_id)
    }

    /// Return the [`SecurityLevel`] satisfied by this public key.
    pub const fn security_level(&self) -> Result<SecurityLevel, CryptoError> {
        match self.algorithm() {
            Ok(alg) => Ok(alg.security_level()),
            Err(err) => Err(err),
        }
    }

    /// Validate algorithm id, byte length, and mathematical key encoding for both `0x01` and `0x02`.
    pub fn validate(&self) -> Result<(), CryptoError> {
        match self.algorithm()? {
            RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 => {
                let _ = self.to_sealed_envelope()?;
                Ok(())
            }
            RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm => {
                if self.public_key.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
                    return Err(CryptoError::InvalidEncoding);
                }
                <HpkeMlKem1024 as hpke::Kem>::PublicKey::from_bytes(&self.public_key)
                    .map_err(|_| CryptoError::InvalidEncoding)?;
                Ok(())
            }
        }
    }

    /// Construct from a Private Base [`WrappingPublicKey`].
    pub fn from_sealed_envelope(pk: &WrappingPublicKey) -> Result<Self, CryptoError> {
        if pk.version != EnvelopeVersion::V1
            || pk.version.xwing_draft_version() != Some(XWING_DRAFT_VERSION_V1)
        {
            return Err(CryptoError::UnsupportedAlgorithm(0));
        }
        if pk.x_wing_ek.len() != XWING_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(Self {
            alg_id: RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8(),
            public_key: pk.x_wing_ek.clone(),
        })
    }

    /// Convert an X-Wing (`0x01`) key to Private Base's [`WrappingPublicKey`], verifying algorithm
    /// id and length. Returns [`CryptoError::UnsupportedAlgorithm`] for CNSA 2.0 (`0x02`) keys.
    pub fn to_sealed_envelope(&self) -> Result<WrappingPublicKey, CryptoError> {
        let alg = self.algorithm()?;
        if alg != RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 {
            return Err(CryptoError::UnsupportedAlgorithm(self.alg_id));
        }
        if self.public_key.len() != XWING_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(WrappingPublicKey {
            version: EnvelopeVersion::V1,
            x_wing_ek: self.public_key.clone(),
        })
    }

    /// Encode as `alg_id (1 B) || public_key`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.public_key.len());
        out.push(self.alg_id);
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Decode from `alg_id (1 B) || public_key` and validate key encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&alg_id, rest) = bytes.split_first().ok_or(CryptoError::InvalidEncoding)?;
        let alg = RecipientWrapAlgorithm::from_u8(alg_id)?;
        if rest.len() != alg.public_key_len() {
            return Err(CryptoError::InvalidEncoding);
        }
        let pk = Self {
            alg_id,
            public_key: rest.to_vec(),
        };
        pk.validate()?;
        Ok(pk)
    }
}

#[derive(Clone)]
enum RecipientSecretInner {
    XWing(WrappingSecretKey),
    MlKem1024 {
        dk_seed: Zeroizing<[u8; ML_KEM_1024_SECRET_SEED_LEN]>,
        public_key: Vec<u8>,
    },
}

impl Zeroize for RecipientSecretInner {
    fn zeroize(&mut self) {
        match self {
            Self::XWing(inner) => inner.zeroize(),
            Self::MlKem1024 {
                dk_seed,
                public_key,
            } => {
                dk_seed.zeroize();
                public_key.zeroize();
            }
        }
    }
}

/// Secret post-quantum key-decapsulation key for unwrapping [`RecipientWrappedKey`] envelopes.
///
/// Automatically zeroizes all secret key bytes on drop. Both [`fmt::Debug`] and [`fmt::Display`]
/// are redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecipientSecretKey {
    #[zeroize(skip)]
    alg_id: u8,
    inner: RecipientSecretInner,
}

impl RecipientSecretKey {
    /// Generate a fresh X-Wing (`X25519 + ML-KEM-768`, `alg_id = 0x01`) recipient wrapping key pair.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::generate_for_level(SecurityLevel::Standard)
    }

    /// Generate a fresh CNSA 2.0 pure `ML-KEM-1024` (`alg_id = 0x02`) recipient wrapping key pair.
    pub fn generate_cnsa2() -> Result<Self, CryptoError> {
        Self::generate_for_level(SecurityLevel::Cnsa2)
    }

    /// Generate a fresh recipient wrapping key pair matching `level`.
    pub fn generate_for_level(level: SecurityLevel) -> Result<Self, CryptoError> {
        match level {
            SecurityLevel::Standard => {
                let inner = generate_wrapping_key().map_err(map_envelope_error)?;
                Ok(Self {
                    alg_id: RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8(),
                    inner: RecipientSecretInner::XWing(inner),
                })
            }
            SecurityLevel::Cnsa2 => {
                let mut ikm = Zeroizing::new([0u8; ML_KEM_1024_SECRET_SEED_LEN]);
                getrandom::fill(ikm.as_mut_slice()).map_err(|_| CryptoError::Rng)?;
                Ok(Self::from_cnsa2_ikm(ikm.as_slice()))
            }
        }
    }

    /// Deterministically derive an X-Wing (`0x01`) recipient key pair from a 32-byte uniform seed.
    ///
    /// Intended for deterministic test vectors or KDF-derived device/pairing identities.
    /// Production callers should prefer [`Self::generate_for_level`].
    #[must_use]
    pub fn from_seed_deterministic(seed: &[u8; 32]) -> Self {
        Self::from_seed_for_level(SecurityLevel::Standard, seed)
    }

    /// Deterministically derive a CNSA 2.0 pure `ML-KEM-1024` (`0x02`) recipient key pair from a
    /// 32-byte uniform seed.
    #[must_use]
    pub fn from_seed_cnsa2(seed: &[u8; 32]) -> Self {
        Self::from_seed_for_level(SecurityLevel::Cnsa2, seed)
    }

    /// Deterministically derive a recipient key pair for `level` from a 32-byte uniform seed.
    #[must_use]
    pub fn from_seed_for_level(level: SecurityLevel, seed: &[u8; 32]) -> Self {
        match level {
            SecurityLevel::Standard => {
                let inner = wrapping_key_from_seed_deterministic(seed);
                Self {
                    alg_id: RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8(),
                    inner: RecipientSecretInner::XWing(inner),
                }
            }
            SecurityLevel::Cnsa2 => Self::from_cnsa2_ikm(seed),
        }
    }

    fn from_cnsa2_ikm(ikm: &[u8]) -> Self {
        let (sk, pk) = <HpkeMlKem1024 as hpke::Kem>::derive_keypair(ikm);
        let mut sk_arr = sk.to_bytes();
        let mut dk_seed = [0u8; ML_KEM_1024_SECRET_SEED_LEN];
        dk_seed.copy_from_slice(sk_arr.as_slice());
        sk_arr.as_mut_slice().zeroize();

        let public_key = pk.to_bytes().as_slice().to_vec();
        Self {
            alg_id: RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm.as_u8(),
            inner: RecipientSecretInner::MlKem1024 {
                dk_seed: Zeroizing::new(dk_seed),
                public_key,
            },
        }
    }

    /// Wrap an existing Private Base [`WrappingSecretKey`].
    pub fn from_sealed_envelope(inner: WrappingSecretKey) -> Result<Self, CryptoError> {
        if inner.version() != EnvelopeVersion::V1
            || inner.version().xwing_draft_version() != Some(XWING_DRAFT_VERSION_V1)
        {
            return Err(CryptoError::UnsupportedAlgorithm(0));
        }
        Ok(Self {
            alg_id: RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8(),
            inner: RecipientSecretInner::XWing(inner),
        })
    }

    /// Return the 1-byte algorithm identifier for this key.
    #[must_use]
    pub const fn alg_id(&self) -> u8 {
        self.alg_id
    }

    /// Return the [`SecurityLevel`] satisfied by this secret key.
    pub const fn security_level(&self) -> Result<SecurityLevel, CryptoError> {
        match RecipientWrapAlgorithm::from_u8(self.alg_id) {
            Ok(alg) => Ok(alg.security_level()),
            Err(err) => Err(err),
        }
    }

    /// Return the corresponding [`RecipientPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> RecipientPublicKey {
        let public_key = match &self.inner {
            RecipientSecretInner::XWing(inner) => inner.public_key().x_wing_ek.clone(),
            RecipientSecretInner::MlKem1024 { public_key, .. } => public_key.clone(),
        };
        RecipientPublicKey {
            alg_id: self.alg_id,
            public_key,
        }
    }

    /// Borrow the underlying Private Base [`WrappingSecretKey`] if this is an X-Wing (`0x01`) key.
    #[must_use]
    pub fn as_sealed_envelope(&self) -> Option<&WrappingSecretKey> {
        match &self.inner {
            RecipientSecretInner::XWing(inner) => Some(inner),
            RecipientSecretInner::MlKem1024 { .. } => None,
        }
    }
}

impl fmt::Debug for RecipientSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecipientSecretKey({REDACTED})")
    }
}

impl fmt::Display for RecipientSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Key material wrapped to a recipient's post-quantum hybrid public key via HPKE X-Wing.
///
/// Carries an explicit `alg_id` byte bound into the HPKE AAD for algorithm rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientWrappedKey {
    /// Algorithm identifier byte (`0x01` = [`RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305`]).
    pub alg_id: u8,
    /// HPKE encapsulated key (`enc`, `1,120` bytes for X-Wing).
    pub encapped_key: Vec<u8>,
    /// HPKE AEAD ciphertext carrying the wrapped secret bytes + 16-byte tag.
    pub ciphertext: Vec<u8>,
}

/// Construct domain-separated HPKE AAD binding `alg_id` and caller `aad`.
fn build_recipient_wrap_aad(alg_id: u8, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECIPIENT_WRAP_AAD_DOMAIN.len() + 1 + 8 + aad.len());
    out.extend_from_slice(RECIPIENT_WRAP_AAD_DOMAIN);
    out.push(alg_id);
    out.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    out.extend_from_slice(aad);
    out
}

/// Build the 17-byte caller AAD for wrapping a [`VaultKey`] to a recipient:
/// `0x04 || vault_id (16 B)`.
fn wrap_vault_key_aad(vault_id: Uuid) -> [u8; 17] {
    let mut aad = [0u8; 17];
    aad[0] = AAD_DOMAIN_WRAP_VAULT_KEY;
    aad[1..17].copy_from_slice(vault_id.as_bytes());
    aad
}

fn map_envelope_error(err: EnvelopeError) -> CryptoError {
    match err {
        EnvelopeError::Rng(_) => CryptoError::Rng,
        EnvelopeError::InvalidKey(_) => CryptoError::InvalidEncoding,
        _ => CryptoError::RecipientWrap,
    }
}

/// Wrap arbitrary `secret` bytes to `recipient` using the recipient's declared PQ algorithm
/// (`0x01` = HPKE X-Wing `X25519 + ML-KEM-768`, `0x02` = CNSA 2.0 HPKE `ML-KEM-1024 + AES-256-GCM`)
/// with domain-separated `aad` binding `recipient.alg_id`.
pub fn wrap_for_recipient(
    recipient: &RecipientPublicKey,
    secret: &[u8],
    aad: &[u8],
) -> Result<RecipientWrappedKey, CryptoError> {
    let alg = recipient.algorithm()?;
    let effective_aad = build_recipient_wrap_aad(alg.as_u8(), aad);

    match alg {
        RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 => {
            let pb_pk = recipient.to_sealed_envelope()?;
            let wrapped = wrap_key(&pb_pk, secret, &effective_aad).map_err(map_envelope_error)?;
            Ok(RecipientWrappedKey {
                alg_id: alg.as_u8(),
                encapped_key: wrapped.encapped_key,
                ciphertext: wrapped.ciphertext,
            })
        }
        RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm => {
            if recipient.public_key.len() != ML_KEM_1024_PUBLIC_KEY_LEN {
                return Err(CryptoError::InvalidEncoding);
            }
            let pk_recip =
                <HpkeMlKem1024 as hpke::Kem>::PublicKey::from_bytes(&recipient.public_key)
                    .map_err(|_| CryptoError::InvalidEncoding)?;
            let mut rng = EphemeralHpkeRng::from_os_entropy()?;
            let (encapped, ciphertext) =
                hpke::single_shot_seal_with_rng::<HpkeAesGcm256, HkdfSha384, HpkeMlKem1024>(
                    &OpModeS::Base,
                    &pk_recip,
                    HPKE_CNSA2_WRAP_INFO,
                    secret,
                    &effective_aad,
                    &mut rng,
                )
                .map_err(|_| CryptoError::RecipientWrap)?;
            Ok(RecipientWrappedKey {
                alg_id: alg.as_u8(),
                encapped_key: encapped.to_bytes().as_slice().to_vec(),
                ciphertext,
            })
        }
    }
}

/// Unwrap a [`RecipientWrappedKey`] using `recipient`'s secret key and caller `aad`.
///
/// Fails closed on unknown `alg_id`, mismatched `alg_id`, wrong recipient key, wrong `aad`,
/// non-contributory X25519 points, or tampered ciphertext/encapped key.
pub fn unwrap_from_recipient(
    recipient: &RecipientSecretKey,
    wrapped: &RecipientWrappedKey,
    aad: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let alg = RecipientWrapAlgorithm::from_u8(wrapped.alg_id)?;
    if alg.as_u8() != recipient.alg_id() {
        return Err(CryptoError::UnsupportedAlgorithm(wrapped.alg_id));
    }
    if wrapped.encapped_key.len() != alg.encapped_key_len() {
        return Err(CryptoError::RecipientWrap);
    }

    let effective_aad = build_recipient_wrap_aad(alg.as_u8(), aad);
    match (&recipient.inner, alg) {
        (RecipientSecretInner::XWing(inner), RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305) => {
            let pb_wrapped = WrappedKey {
                version: EnvelopeVersion::V1,
                encapped_key: wrapped.encapped_key.clone(),
                ciphertext: wrapped.ciphertext.clone(),
            };
            let plaintext = unwrap_key(inner, &pb_wrapped, &effective_aad)
                .map_err(|_| CryptoError::RecipientWrap)?;
            Ok(secret_bytes(plaintext))
        }
        (
            RecipientSecretInner::MlKem1024 { dk_seed, .. },
            RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm,
        ) => {
            let sk_recip = <HpkeMlKem1024 as hpke::Kem>::PrivateKey::from_bytes(dk_seed.as_slice())
                .map_err(|_| CryptoError::InvalidEncoding)?;
            let encapped =
                <HpkeMlKem1024 as hpke::Kem>::EncappedKey::from_bytes(&wrapped.encapped_key)
                    .map_err(|_| CryptoError::RecipientWrap)?;
            let plaintext = hpke::single_shot_open::<HpkeAesGcm256, HkdfSha384, HpkeMlKem1024>(
                &OpModeR::Base,
                &sk_recip,
                &encapped,
                HPKE_CNSA2_WRAP_INFO,
                &wrapped.ciphertext,
                &effective_aad,
            )
            .map_err(|_| CryptoError::RecipientWrap)?;
            Ok(secret_bytes(plaintext))
        }
        _ => Err(CryptoError::UnsupportedAlgorithm(wrapped.alg_id)),
    }
}

/// Wrap a per-item [`ItemKey`] to `recipient` via HPKE X-Wing, binding
/// `0x01 || vault_id || item_id || key_ver (BE)` into the authenticated context.
pub fn wrap_item_key_for_recipient(
    recipient: &RecipientPublicKey,
    vault_id: Uuid,
    item_id: Uuid,
    key_ver: u32,
    key: &ItemKey,
) -> Result<RecipientWrappedKey, CryptoError> {
    let aad = wrap_item_key_aad(vault_id, item_id, key_ver);
    wrap_for_recipient(recipient, key.as_bytes(), &aad)
}

/// Unwrap a per-item [`ItemKey`] wrapped with [`wrap_item_key_for_recipient`].
pub fn unwrap_item_key_from_recipient(
    recipient: &RecipientSecretKey,
    vault_id: Uuid,
    item_id: Uuid,
    key_ver: u32,
    wrapped: &RecipientWrappedKey,
) -> Result<ItemKey, CryptoError> {
    let aad = wrap_item_key_aad(vault_id, item_id, key_ver);
    let secret = unwrap_from_recipient(recipient, wrapped, &aad)?;
    ItemKey::try_from_slice(secret.expose_secret())
}

/// Wrap a [`VaultKey`] to `recipient` via HPKE X-Wing, binding `vault_id` into AAD.
pub fn wrap_vault_key_for_recipient(
    recipient: &RecipientPublicKey,
    vault_id: Uuid,
    vault: &VaultKey,
) -> Result<RecipientWrappedKey, CryptoError> {
    let aad = wrap_vault_key_aad(vault_id);
    wrap_for_recipient(recipient, vault.as_bytes(), &aad)
}

/// Unwrap a [`VaultKey`] wrapped with [`wrap_vault_key_for_recipient`].
pub fn unwrap_vault_key_from_recipient(
    recipient: &RecipientSecretKey,
    vault_id: Uuid,
    wrapped: &RecipientWrappedKey,
) -> Result<VaultKey, CryptoError> {
    let aad = wrap_vault_key_aad(vault_id);
    let secret = unwrap_from_recipient(recipient, wrapped, &aad)?;
    VaultKey::try_from_slice(secret.expose_secret())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid_from(tag: u8) -> Uuid {
        Uuid::from_bytes([tag; 16])
    }

    #[test]
    fn xwing_recipient_wrap_roundtrip_and_failure_modes() {
        let sk1 = RecipientSecretKey::from_seed_deterministic(&[0x11u8; 32]);
        let sk2 = RecipientSecretKey::from_seed_deterministic(&[0x22u8; 32]);
        let pk1 = sk1.public_key();

        assert_eq!(RECIPIENT_WRAP_AAD_DOMAIN, b"Arxiph 2026 recipient wrap v1");
        assert_eq!(pk1.alg_id, 0x01);
        assert_eq!(pk1.public_key.len(), XWING_PUBLIC_KEY_LEN);
        assert_eq!(
            RecipientPublicKey::from_bytes(&pk1.to_bytes()).unwrap(),
            pk1
        );

        let wrapped = wrap_for_recipient(&pk1, b"session-key-material", b"pairing-v1").unwrap();
        assert_eq!(wrapped.alg_id, 0x01);
        assert_eq!(wrapped.encapped_key.len(), XWING_ENCAPPED_KEY_LEN);

        // Round-trip via serde JSON.
        let json = serde_json::to_string(&wrapped).unwrap();
        let decoded: RecipientWrappedKey = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, wrapped);

        let unwrapped = unwrap_from_recipient(&sk1, &decoded, b"pairing-v1").unwrap();
        assert_eq!(unwrapped.expose_secret(), b"session-key-material");

        // Wrong recipient secret key.
        assert_eq!(
            unwrap_from_recipient(&sk2, &wrapped, b"pairing-v1").unwrap_err(),
            CryptoError::RecipientWrap
        );
        // Wrong AAD.
        assert_eq!(
            unwrap_from_recipient(&sk1, &wrapped, b"pairing-v2").unwrap_err(),
            CryptoError::RecipientWrap
        );
        // Tampered ciphertext.
        let mut bad_ct = wrapped.clone();
        bad_ct.ciphertext[0] ^= 0x01;
        assert_eq!(
            unwrap_from_recipient(&sk1, &bad_ct, b"pairing-v1").unwrap_err(),
            CryptoError::RecipientWrap
        );
        // Unknown algorithm id byte fails closed.
        let mut bad_alg = wrapped.clone();
        bad_alg.alg_id = 0x99;
        assert_eq!(
            unwrap_from_recipient(&sk1, &bad_alg, b"pairing-v1").unwrap_err(),
            CryptoError::UnsupportedAlgorithm(0x99)
        );
        // Truncated encapped key.
        let mut short_enc = wrapped;
        short_enc.encapped_key.truncate(32);
        assert_eq!(
            unwrap_from_recipient(&sk1, &short_enc, b"pairing-v1").unwrap_err(),
            CryptoError::RecipientWrap
        );
    }

    #[test]
    fn typed_item_and_vault_key_recipient_wrapping() {
        let sk = RecipientSecretKey::generate().unwrap();
        let pk = sk.public_key();
        let vault_id = uuid_from(0x41);
        let item_id = uuid_from(0x42);

        let item_key = ItemKey::generate();
        let wrapped_ik = wrap_item_key_for_recipient(&pk, vault_id, item_id, 3, &item_key).unwrap();
        let opened_ik =
            unwrap_item_key_from_recipient(&sk, vault_id, item_id, 3, &wrapped_ik).unwrap();
        assert_eq!(opened_ik, item_key);
        assert_eq!(
            unwrap_item_key_from_recipient(&sk, vault_id, item_id, 4, &wrapped_ik),
            Err(CryptoError::RecipientWrap)
        );

        let vault_key = VaultKey::generate();
        let wrapped_vk = wrap_vault_key_for_recipient(&pk, vault_id, &vault_key).unwrap();
        let opened_vk = unwrap_vault_key_from_recipient(&sk, vault_id, &wrapped_vk).unwrap();
        assert_eq!(opened_vk, vault_key);
        assert_eq!(
            unwrap_vault_key_from_recipient(&sk, uuid_from(0x43), &wrapped_vk),
            Err(CryptoError::RecipientWrap)
        );
    }

    #[test]
    fn recipient_secret_key_redacts_debug_and_display() {
        let seed = [0xdeu8; 32];
        let sk = RecipientSecretKey::from_seed_deterministic(&seed);
        let hex_lower = "de".repeat(32);
        let hex_upper = "DE".repeat(32);

        for formatted in [format!("{sk:?}"), format!("{sk}")] {
            assert!(formatted.contains(REDACTED));
            assert!(!formatted.contains(&hex_lower));
            assert!(!formatted.contains(&hex_upper));
        }
    }
}
