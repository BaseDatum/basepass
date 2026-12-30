// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Error types and fixed user-facing diagnostics for `basepass-import` (Frozen Seam W2-S5).
//!
//! Error values never embed plaintext secrets, passwords, or decrypted payload fragments.

use crate::model::ImportFormat;

/// Required actionable message shown when an account-restricted Bitwarden encrypted export
/// is encountered (Contract Section 8.1).
pub const BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE: &str = "This Bitwarden export is account-restricted and can only be decrypted by your Bitwarden account key. Re-export from Bitwarden as a password-protected encrypted JSON or an unencrypted JSON/ZIP, then import again.";

/// Errors returned while parsing, decrypting, validating, exporting, or committing vault data.
#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// Encountered an account-restricted Bitwarden encrypted JSON export that requires
    /// the Bitwarden account key and cannot be decrypted from a user password alone.
    #[error("{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE}")]
    BitwardenAccountRestricted,
    /// Export is encrypted and requires a password (or key material) to decrypt.
    #[error("password required to decrypt {format:?} export")]
    PasswordRequired { format: ImportFormat },
    /// Password was wrong or MAC / padding verification failed during decryption.
    #[error("wrong password or corrupted MAC while decrypting {format:?} export")]
    InvalidCredentials { format: ImportFormat },
    /// Unsupported KDF, cipher suite, or encrypted archive format.
    #[error("unsupported kdf or encryption scheme: {0}")]
    UnsupportedCipher(String),
    /// Malformed, truncated, or schema-invalid input bytes.
    #[error("malformed or truncated {format:?} input: {detail}")]
    MalformedInput {
        format: ImportFormat,
        detail: String,
    },
    /// Archive exceeded entry count, per-entry byte size, or total decompressed size caps.
    #[error("archive limit exceeded: {0}")]
    ArchiveLimitExceeded(String),
    /// Import payload exceeded a resource-exhaustion or KDF cap.
    #[error("import resource limit exceeded ({format}): {detail}")]
    ResourceLimitExceeded {
        format: ImportFormat,
        detail: String,
    },
    /// Underlying [`basepass_store::StoreError`] surfaced while committing imported records.
    #[error("store error: {0}")]
    Store(#[from] basepass_store::StoreError),
    /// Underlying I/O or OS entropy failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}
