// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Error types and wire error codes for BasePass local IPC.
//!
//! Error messages MUST never include secret values (passphrases, keys, TOTP codes,
//! or plaintext vault fields).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable machine-readable error codes returned inside [`crate::IpcResponse::Error`]
/// and [`crate::WirePayload::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    /// Remote peer used an unsupported protocol version.
    UnsupportedVersion,
    /// Wire frame could not be parsed or violated structural invariants.
    InvalidFrame,
    /// Wire frame exceeded [`crate::MAX_FRAME_BYTES`].
    FrameTooLarge,
    /// Client attempted an RPC before completing session authentication.
    Unauthenticated,
    /// Client identifier is not present in the server's pinned paired-client store.
    NotPaired,
    /// Operation requires an active pairing ceremony.
    PairingRequired,
    /// Pairing verification failed (invalid MAC, key, or user rejected).
    PairingFailed,
    /// Pairing challenge expired before confirmation.
    PairingExpired,
    /// Operating-system peer credentials (UID/SID/PID) did not match policy.
    PeerCredentialMismatch,
    /// Session handshake failed authentication or key decapsulation.
    HandshakeFailed,
    /// Encrypted frame sequence number was replayed, reordered, or exhausted.
    ReplayOrOutOfOrder,
    /// Requested vault is locked.
    VaultLocked,
    /// Requested vault, item, or key was not found.
    NotFound,
    /// Desktop user denied an interactive approval prompt.
    UserDenied,
    /// Client lacks permission for the requested operation.
    PermissionDenied,
    /// Request parameters failed validation.
    InvalidRequest,
    /// Client exceeded rate limits.
    RateLimited,
    /// Unexpected internal error (details sanitized).
    Internal,
}

/// Errors raised while encoding, decoding, pairing, handshaking, or encrypting IPC frames.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Serialization or deserialization of an IPC JSON payload failed.
    #[error("IPC codec error: {0}")]
    Codec(#[from] serde_json::Error),

    /// Base64 decoding of a wire field failed.
    #[error("invalid base64 encoding in IPC field: {0}")]
    InvalidBase64(&'static str),

    /// Remote peer negotiated an incompatible wire protocol version.
    #[error("unsupported IPC protocol version: {0}")]
    UnsupportedVersion(u16),

    /// Remote peer offered an unsupported cryptographic algorithm identifier.
    #[error("unsupported IPC algorithm id: 0x{0:02x}")]
    UnsupportedAlgorithm(u8),

    /// Frame length prefix was zero or exceeded [`crate::MAX_FRAME_BYTES`].
    #[error("IPC frame length {actual} exceeds maximum {max} bytes")]
    FrameTooLarge { actual: usize, max: usize },

    /// Frame payload was empty (0 bytes).
    #[error("IPC frame payload is empty")]
    EmptyFrame,

    /// Input buffer did not contain a complete length-prefixed frame.
    #[error("incomplete IPC frame: expected {expected} bytes, have {actual}")]
    IncompleteFrame { expected: usize, actual: usize },

    /// Input buffer contained unexpected trailing bytes after a complete frame.
    #[error("unexpected trailing bytes after IPC frame: {0} bytes")]
    TrailingBytes(usize),

    /// Cryptographic key or ciphertext had invalid length or failed validation.
    #[error("invalid IPC cryptographic material: {0}")]
    InvalidCryptoMaterial(&'static str),

    /// System entropy source failed.
    #[error("system RNG failed: {0}")]
    Rng(String),

    /// Client is not paired with this BasePass instance.
    #[error("IPC client is not paired")]
    NotPaired,

    /// Pairing ceremony has not been approved by the desktop user yet.
    #[error("IPC pairing has not been approved by the user")]
    PairingNotApproved,

    /// Pairing ceremony expired before completion.
    #[error("IPC pairing expired")]
    PairingExpired,

    /// Pairing confirmation MAC or key verification failed.
    #[error("IPC pairing verification failed")]
    PairingFailed,

    /// Handshake authentication or X-Wing key decapsulation failed.
    #[error("IPC session handshake failed")]
    HandshakeFailed,

    /// Received an unexpected wire message for the current protocol state.
    #[error("unexpected IPC wire message in current state: {0}")]
    UnexpectedMessage(&'static str),

    /// Authenticated encryption or decryption failed.
    #[error("IPC authenticated encryption failed")]
    Aead,

    /// Encrypted frame sequence number did not match the expected monotonic counter.
    #[error("IPC sequence mismatch: expected {expected}, got {actual}")]
    SequenceMismatch { expected: u64, actual: u64 },

    /// Session frame counter reached `u64::MAX` and requires re-handshaking.
    #[error("IPC session nonce counter exhausted; re-handshake required")]
    CounterExhausted,

    /// Session was explicitly closed and its keys zeroized.
    #[error("IPC session is closed")]
    SessionClosed,

    /// Remote peer returned a protocol error frame.
    #[error("remote IPC error ({code:?}): {message}")]
    RemoteError { code: IpcErrorCode, message: String },
}

impl IpcError {
    /// Map this error to a wire-safe [`IpcErrorCode`] suitable for returning to a peer.
    #[must_use]
    pub const fn error_code(&self) -> IpcErrorCode {
        match self {
            Self::UnsupportedVersion(_) | Self::UnsupportedAlgorithm(_) => {
                IpcErrorCode::UnsupportedVersion
            }
            Self::FrameTooLarge { .. } => IpcErrorCode::FrameTooLarge,
            Self::Codec(_)
            | Self::InvalidBase64(_)
            | Self::EmptyFrame
            | Self::IncompleteFrame { .. }
            | Self::TrailingBytes(_)
            | Self::InvalidCryptoMaterial(_)
            | Self::UnexpectedMessage(_) => IpcErrorCode::InvalidFrame,
            Self::NotPaired => IpcErrorCode::NotPaired,
            Self::PairingNotApproved => IpcErrorCode::PairingRequired,
            Self::PairingExpired => IpcErrorCode::PairingExpired,
            Self::PairingFailed => IpcErrorCode::PairingFailed,
            Self::HandshakeFailed | Self::Aead => IpcErrorCode::HandshakeFailed,
            Self::SequenceMismatch { .. } | Self::CounterExhausted => {
                IpcErrorCode::ReplayOrOutOfOrder
            }
            Self::SessionClosed => IpcErrorCode::Unauthenticated,
            Self::RemoteError { code, .. } => *code,
            Self::Rng(_) => IpcErrorCode::Internal,
        }
    }
}
