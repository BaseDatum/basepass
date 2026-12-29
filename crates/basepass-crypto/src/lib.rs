// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Thin cryptographic wrappers for BasePass built exclusively on audited primitives.
//!
//! Composes Private Base's `sealed-envelope` crate alongside `chacha20poly1305`,
//! `blake3`, and `zeroize` to provide per-item AEAD key material and domain-separated
//! digests without implementing custom cryptographic primitives.

#![forbid(unsafe_code)]

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors returned by BasePass cryptographic wrapper operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// AEAD sealing or opening failed authentication.
    #[error("authenticated encryption operation failed")]
    Aead,
    /// Supplied key material had an unexpected byte length.
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },
}

/// 256-bit per-item symmetric key that zeroizes its backing bytes on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ItemKey([u8; 32]);

impl ItemKey {
    /// Construct an [`ItemKey`] from 32 raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Compute a domain-separated BLAKE3 digest over `data`.
#[must_use]
pub fn keyed_domain_digest(context: &str, data: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, data)
}

pub use chacha20poly1305::XChaCha20Poly1305;
pub use sealed_envelope;
