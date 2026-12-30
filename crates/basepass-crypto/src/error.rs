// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Error types for `basepass-crypto`.
//!
//! Error messages and [`Debug`]/[`Display`](core::fmt::Display) representations are
//! intentionally opaque with respect to key material and plaintext so secret bytes can
//! never leak through logs or error chains.

use thiserror::Error;

/// Errors returned by BasePass cryptographic operations.
///
/// No variant ever stores or formats secret bytes, keys, or plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// AEAD sealing or opening failed authentication or input validation.
    #[error("authenticated encryption operation failed")]
    Aead,
    /// Supplied key material had an unexpected byte length.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength {
        /// Expected key length in bytes.
        expected: usize,
        /// Actual supplied byte length.
        actual: usize,
    },
    /// Supplied discriminant byte does not match a known [`crate::ItemType`].
    #[error("invalid item type code: {0}")]
    InvalidItemType(u8),
    /// Platform CSPRNG failed to supply random bytes.
    #[error("platform random number generator failed")]
    Rng,
    /// Unsupported or unknown cryptographic algorithm identifier byte.
    #[error("unsupported cryptographic algorithm id: 0x{0:02x}")]
    UnsupportedAlgorithm(u8),
    /// Post-quantum hybrid recipient key wrapping or unwrapping failed.
    #[error("recipient key wrap/unwrap failed")]
    RecipientWrap,
    /// Post-quantum hybrid composite signature creation or verification failed.
    #[error("hybrid signature operation failed")]
    Signature,
    /// Signature context exceeded the RFC 10073 maximum length.
    #[error("signature context too long: max {max} bytes, got {actual}")]
    InvalidContextLength {
        /// Maximum allowed context length in bytes.
        max: usize,
        /// Actual supplied context length in bytes.
        actual: usize,
    },
    /// Malformed encoded public key, wrapped key, or signature bytes.
    #[error("malformed cryptographic encoding")]
    InvalidEncoding,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_are_non_empty_and_opaque() {
        let cases = [
            CryptoError::Aead,
            CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 16,
            },
            CryptoError::InvalidItemType(0),
            CryptoError::Rng,
            CryptoError::UnsupportedAlgorithm(0xff),
            CryptoError::RecipientWrap,
            CryptoError::Signature,
            CryptoError::InvalidContextLength {
                max: 254,
                actual: 300,
            },
            CryptoError::InvalidEncoding,
        ];

        for err in cases {
            assert!(!err.to_string().is_empty());
            assert!(!format!("{err:?}").is_empty());
        }
    }
}
