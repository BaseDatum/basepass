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

use sealed_envelope::error::EnvelopeError;
use sealed_envelope::hpke_wrap::{
    generate_wrapping_key, unwrap_key, wrap_key, wrapping_key_from_seed_deterministic,
};
use sealed_envelope::types::{
    EnvelopeVersion, WrappedKey, WrappingPublicKey, WrappingSecretKey, XWING_DRAFT_VERSION_V1,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::item::{ItemKey, VaultKey, wrap_item_key_aad};
use crate::secret::{ExposeSecret, REDACTED, SecretBytes, secret_bytes};

pub use sealed_envelope::types::XWING_DRAFT_VERSION_V1 as PINNED_XWING_DRAFT_VERSION;

/// Encoded X-Wing encapsulation (public) key length in bytes (ML-KEM-768 1,184 B + X25519 32 B).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// Encoded X-Wing ciphertext (`encapped_key`) length in bytes (ML-KEM-768 1,088 B + X25519 32 B).
pub const XWING_ENCAPPED_KEY_LEN: usize = 1120;

/// Domain separation prefix bound into HPKE AAD for CiphArx recipient key wrapping.
const RECIPIENT_WRAP_AAD_DOMAIN: &[u8] = b"CiphArx 2026 recipient wrap v1";

/// 1-byte domain tag for wrapping a [`VaultKey`] to a recipient public key.
const AAD_DOMAIN_WRAP_VAULT_KEY: u8 = 0x04;

/// Algorithm identifier byte carried by [`RecipientPublicKey`] and [`RecipientWrappedKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RecipientWrapAlgorithm {
    /// RFC 9180 Base HPKE with X-Wing (`X25519 + ML-KEM-768`, rejecting non-contributory
    /// X25519 shared secrets, `draft-connolly-cfrg-xwing-kem-09`), HKDF-SHA256, and
    /// ChaCha20Poly1305 via Private Base `sealed-envelope`.
    HpkeXWingChaCha20Poly1305 = 0x01,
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
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }
}

/// Public hybrid key-encapsulation key for wrapping secrets to a recipient
/// (vault sharing, agent seats, device enrolment, recovery, browser-extension pairing).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecipientPublicKey {
    /// Algorithm identifier byte (`0x01` = [`RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305`]).
    pub alg_id: u8,
    /// Encoded public KEM encapsulation key bytes (`1,216` bytes for X-Wing).
    pub public_key: Vec<u8>,
}

impl RecipientPublicKey {
    /// Return the parsed [`RecipientWrapAlgorithm`] or [`CryptoError::UnsupportedAlgorithm`].
    pub const fn algorithm(&self) -> Result<RecipientWrapAlgorithm, CryptoError> {
        RecipientWrapAlgorithm::from_u8(self.alg_id)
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

    /// Convert to Private Base's [`WrappingPublicKey`], verifying algorithm id and length.
    pub fn to_sealed_envelope(&self) -> Result<WrappingPublicKey, CryptoError> {
        let _alg = self.algorithm()?;
        if self.public_key.len() != XWING_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(WrappingPublicKey {
            version: EnvelopeVersion::V1,
            x_wing_ek: self.public_key.clone(),
        })
    }

    /// Encode as `alg_id (1 B) || public_key (1,216 B)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.public_key.len());
        out.push(self.alg_id);
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Decode from `alg_id (1 B) || public_key (1,216 B)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (&alg_id, rest) = bytes.split_first().ok_or(CryptoError::InvalidEncoding)?;
        let _alg = RecipientWrapAlgorithm::from_u8(alg_id)?;
        if rest.len() != XWING_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(Self {
            alg_id,
            public_key: rest.to_vec(),
        })
    }
}

/// Secret hybrid key-decapsulation key for unwrapping [`RecipientWrappedKey`] envelopes.
///
/// Wraps Private Base's [`WrappingSecretKey`] and automatically zeroizes secret bytes on drop.
/// Both [`fmt::Debug`] and [`fmt::Display`] are redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecipientSecretKey {
    #[zeroize(skip)]
    alg_id: u8,
    inner: WrappingSecretKey,
}

impl RecipientSecretKey {
    /// Generate a fresh X-Wing (`X25519 + ML-KEM-768`) recipient wrapping key pair.
    pub fn generate() -> Result<Self, CryptoError> {
        let inner = generate_wrapping_key().map_err(map_envelope_error)?;
        Ok(Self {
            alg_id: RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8(),
            inner,
        })
    }

    /// Deterministically derive an X-Wing recipient key pair from a 32-byte uniform seed.
    ///
    /// Intended for deterministic test vectors or KDF-derived device/pairing identities.
    /// Production callers should prefer [`Self::generate`].
    #[must_use]
    pub fn from_seed_deterministic(seed: &[u8; 32]) -> Self {
        let inner = wrapping_key_from_seed_deterministic(seed);
        Self {
            alg_id: RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8(),
            inner,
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
            inner,
        })
    }

    /// Return the 1-byte algorithm identifier for this key.
    #[must_use]
    pub const fn alg_id(&self) -> u8 {
        self.alg_id
    }

    /// Return the corresponding [`RecipientPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> RecipientPublicKey {
        RecipientPublicKey {
            alg_id: self.alg_id,
            public_key: self.inner.public_key().x_wing_ek.clone(),
        }
    }

    /// Borrow the underlying Private Base [`WrappingSecretKey`].
    #[must_use]
    pub fn as_sealed_envelope(&self) -> &WrappingSecretKey {
        &self.inner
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

/// Wrap arbitrary `secret` bytes to `recipient` using HPKE X-Wing (`X25519 + ML-KEM-768`)
/// with domain-separated `aad` binding `recipient.alg_id`.
pub fn wrap_for_recipient(
    recipient: &RecipientPublicKey,
    secret: &[u8],
    aad: &[u8],
) -> Result<RecipientWrappedKey, CryptoError> {
    let alg = recipient.algorithm()?;
    let pb_pk = recipient.to_sealed_envelope()?;
    let effective_aad = build_recipient_wrap_aad(alg.as_u8(), aad);

    let wrapped = wrap_key(&pb_pk, secret, &effective_aad).map_err(map_envelope_error)?;
    Ok(RecipientWrappedKey {
        alg_id: alg.as_u8(),
        encapped_key: wrapped.encapped_key,
        ciphertext: wrapped.ciphertext,
    })
}

/// Unwrap a [`RecipientWrappedKey`] using `recipient`'s secret X-Wing key and caller `aad`.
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
    if wrapped.encapped_key.len() != XWING_ENCAPPED_KEY_LEN {
        return Err(CryptoError::RecipientWrap);
    }

    let effective_aad = build_recipient_wrap_aad(alg.as_u8(), aad);
    let pb_wrapped = WrappedKey {
        version: EnvelopeVersion::V1,
        encapped_key: wrapped.encapped_key.clone(),
        ciphertext: wrapped.ciphertext.clone(),
    };
    let plaintext = unwrap_key(&recipient.inner, &pb_wrapped, &effective_aad)
        .map_err(|_| CryptoError::RecipientWrap)?;
    Ok(secret_bytes(plaintext))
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

        assert_eq!(RECIPIENT_WRAP_AAD_DOMAIN, b"CiphArx 2026 recipient wrap v1");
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
