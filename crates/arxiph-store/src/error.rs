// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Secret-free error types and Private Base error-code mappings for `arxiph-store`.

use thiserror::Error;

/// Private Base error code: database handle is locked (`E7200`).
pub const PB_CODE_DATABASE_LOCKED: u32 = 7200;
/// Private Base error code: secret handle was invalidated by a lock/close (`E7201`).
pub const PB_CODE_SECRET_HANDLE_INVALIDATED: u32 = 7201;
/// Private Base error code: unpaid account refused for VD-stored offline share link (`E6012`).
pub const PB_CODE_SEND_PLAN_REQUIRED: u32 = 6012;
/// Inclusive start of Private Base link error code range (`E7800..=E7828`).
pub const PB_CODE_LINK_MIN: u32 = 7800;
/// Inclusive end of Private Base link error code range (`E7800..=E7828`).
pub const PB_CODE_LINK_MAX: u32 = 7828;

/// Errors surfaced by the Arxiph persistence and synchronization layer.
///
/// Error variants and formatted messages never include plaintext secrets or raw key bytes.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Vault database is locked (`E7200`).
    #[error("vault is locked")]
    Locked,
    /// The vault has no unlock method (master password, biometric, or key gate) yet, so it is
    /// never handed out unlocked; a master password must be created first.
    #[error("vault has no unlock method configured; create a master password first")]
    UnlockMethodNotConfigured,
    /// The password does not open the account password envelope another device published.
    #[error("this is not your account's master password; use the one from your other devices")]
    WrongAccountPassword,
    /// A previously issued `SecretHandle` was invalidated by vault lock (`E7201`).
    #[error("secret handle invalidated by lock")]
    SecretHandleInvalidated,
    /// Part of this record has not arrived from the account's other devices yet (first sync
    /// still running: the row exists but its key, payload, or vault key is still on the way).
    /// Transient and self-healing: retry after the next sync change instead of reporting it.
    #[error("still syncing from your other devices: {0}")]
    NotYetSynced(String),
    /// Requested vault entity does not exist.
    #[error("record not found: {kind} {id}")]
    NotFound { kind: &'static str, id: String },
    /// Requested vault security level cannot be applied because one or more enrolled devices,
    /// agent seats, or shared-vault members cannot meet it and must be re-enrolled first.
    #[error("cannot switch vault to {target_level}: incompatible participants: {}", participants.join("; "))]
    IncompatibleParticipants {
        target_level: arxiph_crypto::SecurityLevel,
        participants: Vec<String>,
    },
    /// Input failed domain validation before persistence.
    #[error("validation error: {0}")]
    Validation(String),
    /// Synced SQLite schema, CRDT merge rule, or column decoding failure.
    #[error("schema error: {0}")]
    Schema(String),
    /// Underlying Arxiph item/key AEAD cryptography failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] arxiph_crypto::CryptoError),
    /// Vault item model validation or payload encoding/decoding failure.
    #[error("item model error: {0}")]
    Item(#[from] arxiph_core::item::ItemError),
    /// URI parsing or regex-matching error.
    #[error("uri error: {0}")]
    Uri(#[from] arxiph_core::uri::UriError),
    /// Stored passkey validation or monotone counter error.
    #[error("passkey error: {0}")]
    Passkey(#[from] arxiph_core::passkey::PasskeyError),
    /// Private Base Share Link or Request Link error (`E7800..=E7828`).
    #[error("link error (E{code}): {message}")]
    Link { code: u32, message: String },
    /// Virtual Device paid plan required for offline Sends (`E6012`).
    #[error("virtual device plan required for offline sends (E{code}): {message}")]
    SendPlanRequired { code: u32, message: String },
    /// Sealed blob storage, retrieval, or reference decoding error.
    #[error("blob error: {0}")]
    Blob(String),
    /// Other Private Base storage, sync, or lock error with its stable numeric code.
    #[error("privatebase error (E{code}): {message}")]
    PrivateBase { code: u32, message: String },
    /// Local filesystem or reader I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Handles and contacts are not attached on this unlocked handle yet
    /// (`contacts::configure_contacts` has not finished). Touching `pb.handles()` /
    /// `pb.contacts()` before that would build Private Base's engines without hosted auth and
    /// lock out the one allowed `handles().configure()`.
    #[error("handles and contacts are not attached yet")]
    ContactsNotAttached,
    /// A handle's owner changed since this contact was pinned; stop and require explicit
    /// re-verification of the new owner's 60-digit security code before connecting or sharing.
    #[error("handle owner changed; explicit re-verification required before connecting or sharing")]
    ContactOwnerChanged,
}

impl StoreError {
    /// Convert a [`privatebase::Error`] into a typed [`StoreError`] using Private Base's
    /// canonical numeric error catalogue (`privatebase::error_code`).
    ///
    /// Maps:
    /// - `7200` -> [`StoreError::Locked`]
    /// - `7201` -> [`StoreError::SecretHandleInvalidated`]
    /// - `6012` -> [`StoreError::SendPlanRequired`]
    /// - `7800..=7828` -> [`StoreError::Link`]
    /// - all other codes -> [`StoreError::PrivateBase`]
    #[must_use]
    pub fn from_privatebase(err: privatebase::Error) -> Self {
        let code = privatebase::error_code(&err);
        match code {
            PB_CODE_DATABASE_LOCKED => Self::Locked,
            PB_CODE_SECRET_HANDLE_INVALIDATED => Self::SecretHandleInvalidated,
            PB_CODE_SEND_PLAN_REQUIRED => Self::SendPlanRequired {
                code,
                message: err.to_string(),
            },
            PB_CODE_LINK_MIN..=PB_CODE_LINK_MAX => Self::Link {
                code,
                message: err.to_string(),
            },
            _ => Self::PrivateBase {
                code,
                message: err.to_string(),
            },
        }
    }

    /// Return the underlying Private Base numeric error code if this error originated from
    /// Private Base.
    #[must_use]
    pub fn privatebase_code(&self) -> Option<u32> {
        match self {
            Self::Locked => Some(PB_CODE_DATABASE_LOCKED),
            Self::SecretHandleInvalidated => Some(PB_CODE_SECRET_HANDLE_INVALIDATED),
            Self::Link { code, .. }
            | Self::SendPlanRequired { code, .. }
            | Self::PrivateBase { code, .. } => Some(*code),
            Self::UnlockMethodNotConfigured
            | Self::WrongAccountPassword
            | Self::NotYetSynced(_)
            | Self::NotFound { .. }
            | Self::IncompatibleParticipants { .. }
            | Self::Validation(_)
            | Self::Schema(_)
            | Self::Crypto(_)
            | Self::Item(_)
            | Self::Uri(_)
            | Self::Passkey(_)
            | Self::Blob(_)
            | Self::Io(_)
            | Self::ContactsNotAttached
            | Self::ContactOwnerChanged => None,
        }
    }
}

impl From<privatebase::Error> for StoreError {
    fn from(err: privatebase::Error) -> Self {
        Self::from_privatebase(err)
    }
}

#[cfg(test)]
mod tests {
    use privatebase::SyncEngineError;

    use super::*;

    #[test]
    fn maps_privatebase_error_codes_faithfully() {
        let locked = StoreError::from_privatebase(SyncEngineError::DatabaseLocked("sealed".into()));
        assert!(matches!(locked, StoreError::Locked));
        assert_eq!(locked.privatebase_code(), Some(7200));

        let invalidated = StoreError::from_privatebase(SyncEngineError::SecretHandleInvalidated(
            "expired".into(),
        ));
        assert!(matches!(invalidated, StoreError::SecretHandleInvalidated));
        assert_eq!(invalidated.privatebase_code(), Some(7201));

        let link_err = StoreError::from_privatebase(SyncEngineError::LinkMaxOpensReached(
            "max opens reached".into(),
        ));
        assert!(matches!(link_err, StoreError::Link { code: 7806, .. }));
        assert_eq!(link_err.privatebase_code(), Some(7806));

        let plan_err = StoreError::SendPlanRequired {
            code: 6012,
            message: "plan required".into(),
        };
        assert_eq!(plan_err.privatebase_code(), Some(6012));

        let not_found = StoreError::NotFound {
            kind: "item",
            id: "abc".into(),
        };
        assert_eq!(not_found.privatebase_code(), None);
    }
}
