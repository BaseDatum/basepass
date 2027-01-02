// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hybrid release signatures: minisign (Ed25519, pre-hashed BLAKE2b) AND ML-DSA-65 (FIPS 204).
//!
//! Every signed object carries both signatures and [`TrustedKeys`] accepts it only when both
//! verify under the release public keys compiled into the app. A missing, malformed or wrong
//! signature of either kind rejects the object; there is no "one of two" mode.
//!
//! What ML-DSA signs (always with a domain-separating FIPS 204 context string):
//! - manifest: the exact `manifest` string bytes of `latest.json` ([`MANIFEST_CONTEXT`]);
//! - payload: the 64-byte SHA-512 digest of the payload file ([`PAYLOAD_CONTEXT`]);
//! - `SHA256SUMS`: the file bytes ([`SUMS_CONTEXT`]).
//!
//! minisign signs the same bytes (manifest string, payload file, `SHA256SUMS` file) in its own
//! pre-hashed format, so `minisign -Vm <file> -P <key>` verifies the classical half by hand.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature, VerifyingKey};

use crate::UpdateError;

/// minisign public key (`minisign.pub` text) of the Arxiph release signing key.
pub const RELEASE_MINISIGN_PUBLIC_KEY: &str = include_str!("../keys/minisign.pub");

/// Base64 ML-DSA-65 verifying key (1952 bytes) of the Arxiph release signing key.
pub const RELEASE_MLDSA65_PUBLIC_KEY: &str = include_str!("../keys/mldsa65.pub");

/// FIPS 204 context for the `latest.json` manifest signature (schema v2 with `expires_at`).
pub const MANIFEST_CONTEXT: &[u8] = b"arxiph-update/manifest/v2";
/// FIPS 204 context for a payload signature (message = SHA-512 of the payload).
pub const PAYLOAD_CONTEXT: &[u8] = b"arxiph-update/payload/v1";
/// FIPS 204 context for the `SHA256SUMS` signature.
pub const SUMS_CONTEXT: &[u8] = b"arxiph-release/sha256sums/v1";

/// The two release verifying keys; both must accept every signed object.
pub struct TrustedKeys {
    minisign: minisign_verify::PublicKey,
    mldsa: VerifyingKey<MlDsa65>,
}

impl TrustedKeys {
    /// The release keys compiled into this build.
    pub fn release() -> Result<Self, UpdateError> {
        Self::from_parts(RELEASE_MINISIGN_PUBLIC_KEY, RELEASE_MLDSA65_PUBLIC_KEY)
    }

    /// Keys from a minisign public key (the `.pub` file text or its bare base64 line) and a
    /// base64 ML-DSA-65 verifying key.
    pub fn from_parts(minisign_public: &str, mldsa_public_b64: &str) -> Result<Self, UpdateError> {
        let minisign_public = minisign_public.trim();
        let minisign = if minisign_public.contains('\n') {
            minisign_verify::PublicKey::decode(minisign_public)
        } else {
            minisign_verify::PublicKey::from_base64(minisign_public)
        }
        .map_err(|err| UpdateError::Signature(format!("invalid minisign public key: {err}")))?;
        let raw = B64
            .decode(mldsa_public_b64.trim())
            .map_err(|err| UpdateError::Signature(format!("invalid ML-DSA public key: {err}")))?;
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).map_err(|_| {
            UpdateError::Signature(format!(
                "invalid ML-DSA-65 public key length {} (expected 1952)",
                raw.len()
            ))
        })?;
        Ok(Self {
            minisign,
            mldsa: VerifyingKey::<MlDsa65>::decode(&encoded),
        })
    }

    /// Verify both signatures over an in-memory message (manifest, `SHA256SUMS`).
    pub fn verify_bytes(
        &self,
        context: &[u8],
        message: &[u8],
        minisig: &str,
        mldsa_sig_b64: &str,
    ) -> Result<(), UpdateError> {
        let sig = decode_minisig(minisig)?;
        self.minisign
            .verify(message, &sig, false)
            .map_err(|err| UpdateError::Signature(format!("minisign signature rejected: {err}")))?;
        self.verify_mldsa(context, message, mldsa_sig_b64)
    }

    /// Verify the ML-DSA-65 half over `message` with FIPS 204 `context`.
    pub fn verify_mldsa(
        &self,
        context: &[u8],
        message: &[u8],
        mldsa_sig_b64: &str,
    ) -> Result<(), UpdateError> {
        let raw = B64
            .decode(mldsa_sig_b64.trim())
            .map_err(|_| UpdateError::Signature("ML-DSA signature is not base64".to_owned()))?;
        let sig = MlDsaSignature::<MlDsa65>::try_from(raw.as_slice())
            .map_err(|_| UpdateError::Signature("malformed ML-DSA-65 signature".to_owned()))?;
        if self.mldsa.verify_with_context(message, context, &sig) {
            Ok(())
        } else {
            Err(UpdateError::Signature(
                "ML-DSA-65 signature rejected".to_owned(),
            ))
        }
    }

    /// The minisign key, for streaming payload verification.
    pub(crate) fn minisign(&self) -> &minisign_verify::PublicKey {
        &self.minisign
    }
}

/// Parse a minisign signature file body.
pub(crate) fn decode_minisig(text: &str) -> Result<minisign_verify::Signature, UpdateError> {
    if text.trim().is_empty() {
        return Err(UpdateError::Signature(
            "missing minisign signature".to_owned(),
        ));
    }
    minisign_verify::Signature::decode(text)
        .map_err(|err| UpdateError::Signature(format!("malformed minisign signature: {err}")))
}
