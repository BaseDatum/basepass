// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Error types for BasePass OpenSSH agent and Git commit signing (`Seam W4-S3`).

use thiserror::Error;

/// Errors raised by BasePass SSH key parsing, agent protocol handling, or Git signing.
///
/// Error messages never include private key bytes or passphrases.
#[derive(Debug, Error)]
pub enum SshAgentError {
    #[error("vault is locked")]
    VaultLocked,
    #[error("SSH key not found in unlocked vault")]
    KeyNotFound,
    #[error("SSH signing request denied by vault owner")]
    UserDenied,
    #[error("invalid or unsupported SSH key material: {0}")]
    InvalidKey(String),
    #[error("SSH key requires a passphrase to decrypt")]
    PassphraseRequired,
    #[error("SSH signing failed: {0}")]
    SigningFailed(String),
    #[error("SSH agent transport error: {0}")]
    Transport(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
