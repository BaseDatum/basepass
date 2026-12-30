// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum hybrid composite signatures (ML-DSA-65 + Ed25519).
//!
//! Re-exports Private Base `sealed-envelope`'s RFC 10073 strict AND-gate composite signature
//! API (`id-MLDSA65-Ed25519-SHA512`) and adds algorithm-tagged BasePass wrappers
//! ([`TaggedVerifyingKey`], [`TaggedSignature`], [`sign_tagged`], [`verify_tagged`]) carrying
//! a 1-byte [`SignatureAlgorithm`] identifier for clean algorithm rotation.
//!
//! BasePass never signs with Ed25519 alone.

use sealed_envelope::error::EnvelopeError;
use serde::{Deserialize, Serialize};

use crate::error::CryptoError;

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

/// Maximum caller context length in bytes for [`sign_tagged`] / [`verify_tagged`].
///
/// RFC 10073 §3.2 bounds `ctx` to 255 bytes; BasePass reserves 1 byte for the authenticated
/// `alg_id` prefix, leaving 254 bytes for the caller context.
pub const MAX_TAGGED_CONTEXT_LEN: usize = 254;

/// Algorithm identifier byte carried by [`TaggedVerifyingKey`] and [`TaggedSignature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// RFC 10073 `id-MLDSA65-Ed25519-SHA512` strict AND-gate composite signature
    /// (`pk = mldsaPK || ed25519PK`, `sig = mldsaSig || ed25519Sig`).
    MlDsa65Ed25519 = 0x01,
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
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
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

    /// Encode in RFC 10073 §4 component order prefixed with `alg_id`:
    /// `alg_id (1 B) || mldsa65_pk (1,952 B) || ed25519_pk (32 B)`.
    pub fn to_concat_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let _alg = self.algorithm()?;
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
        let _alg = SignatureAlgorithm::from_u8(alg_id)?;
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
        let _alg = self.algorithm()?;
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
        let _alg = SignatureAlgorithm::from_u8(alg_id)?;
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
    if key_alg != sig_alg {
        return Err(CryptoError::UnsupportedAlgorithm(sig.alg_id));
    }
    let effective_ctx = build_tagged_context(sig_alg.as_u8(), context)?;
    verify_composite(&vk.key, &effective_ctx, message, &sig.signature)
        .map_err(|_| CryptoError::Signature)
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

        let ctx = b"basepass.v1.audit-log";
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
            verify_tagged(&vk, b"basepass.v1.other", msg, &sig),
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
