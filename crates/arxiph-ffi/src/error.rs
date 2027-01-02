// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Compact UniFFI error surface and conversions from Arxiph and Private Base errors.
//!
//! All variants use `detail` rather than `message` to prevent Kotlin `Throwable.message`
//! clashes, and error strings never embed secret material.

// UniFFI 0.31 `#[derive(uniffi::Error)]` expands to sibling `unsafe impl FfiConverter` items;
// this module contains zero handwritten `unsafe` code.
#![allow(unsafe_code)]

use arxiph_core::passkey::PasskeyError;
use arxiph_platform::unlock::UnlockError;
use arxiph_store::StoreError;

/// Compact error enum exported across Swift and Kotlin FFI boundaries.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    /// Vault is locked or its secret handles were invalidated by a lock transition (`E7200`/`E7201`).
    #[error("vault is locked")]
    Locked,
    /// The vault has no unlock method; the owner app must create a master password before any
    /// process may open it.
    #[error("vault has no unlock method configured; open Arxiph to create a master password")]
    UnlockMethodNotConfigured,
    /// Authentication, master password, rate-limit, or unlock-method failure.
    #[error("invalid credentials: {detail}")]
    InvalidCredentials { detail: String },
    /// Requested item, TOTP secret, or passkey credential does not exist.
    #[error("not found: {detail}")]
    NotFound { detail: String },
    /// Host OS keystore, keychain sharing, biometric availability, or I/O failure.
    #[error("platform error: {detail}")]
    Platform { detail: String },
    /// WebAuthn / CTAP2 passkey validation, registration, assertion, or PRF ceremony failure.
    #[error("passkey error: {detail}")]
    Passkey { detail: String },
    /// Unexpected internal, schema, or Private Base engine failure.
    #[error("internal error: {detail}")]
    Internal { detail: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiError {
    fn from(err: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Platform { detail: err.reason }
    }
}

/// Map a [`StoreError`] to the compact [`FfiError`] surface.
pub(crate) fn map_store_error(err: StoreError) -> FfiError {
    match err {
        StoreError::Locked | StoreError::SecretHandleInvalidated => FfiError::Locked,
        StoreError::UnlockMethodNotConfigured => FfiError::UnlockMethodNotConfigured,
        StoreError::WrongAccountPassword => FfiError::InvalidCredentials {
            detail: err.to_string(),
        },
        StoreError::NotFound { kind, id } => FfiError::NotFound {
            detail: format!("{kind} {id}"),
        },
        StoreError::NotYetSynced(what) => FfiError::NotFound {
            detail: format!("still syncing: {what}"),
        },
        StoreError::Passkey(inner) => map_passkey_error(inner),
        StoreError::PrivateBase { code, message } => map_privatebase_code(code, message),
        StoreError::Validation(detail) => FfiError::InvalidCredentials { detail },
        StoreError::IncompatibleParticipants { .. }
        | StoreError::ContactsNotAttached
        | StoreError::ContactOwnerChanged => FfiError::Internal {
            detail: err.to_string(),
        },
        StoreError::Uri(inner) => FfiError::Internal {
            detail: inner.to_string(),
        },
        StoreError::Crypto(inner) => FfiError::Internal {
            detail: inner.to_string(),
        },
        StoreError::Item(inner) => FfiError::Internal {
            detail: inner.to_string(),
        },
        StoreError::Schema(detail) | StoreError::Blob(detail) => FfiError::Internal { detail },
        StoreError::Link { code, message } | StoreError::SendPlanRequired { code, message } => {
            FfiError::Internal {
                detail: format!("E{code}: {message}"),
            }
        }
        StoreError::Io(inner) => FfiError::Platform {
            detail: inner.to_string(),
        },
    }
}

/// Map an [`UnlockError`] to [`FfiError`].
pub(crate) fn map_unlock_error(err: UnlockError) -> FfiError {
    match err {
        UnlockError::WrongMasterPassword
        | UnlockError::RateLimited { .. }
        | UnlockError::BiometricFailed(_)
        | UnlockError::MethodNotConfigured => FfiError::InvalidCredentials {
            detail: err.to_string(),
        },
        UnlockError::BiometricUnavailable(_) | UnlockError::HeadlessSecretServiceUnavailable => {
            FfiError::Platform {
                detail: err.to_string(),
            }
        }
        UnlockError::PasskeyPrfMismatch | UnlockError::PasskeySoleFactorForbidden => {
            FfiError::Passkey {
                detail: err.to_string(),
            }
        }
        UnlockError::PrivateBase { code, message } => map_privatebase_code(code, message),
    }
}

/// Map a [`PasskeyError`] to [`FfiError`].
pub(crate) fn map_passkey_error(err: PasskeyError) -> FfiError {
    match err {
        PasskeyError::CredentialNotFound => FfiError::NotFound {
            detail: err.to_string(),
        },
        other => FfiError::Passkey {
            detail: other.to_string(),
        },
    }
}

/// Map a Private Base error code (Section 8.1) to the appropriate [`FfiError`] variant.
pub(crate) fn map_privatebase_code(code: u32, message: String) -> FfiError {
    use privatebase::error_codes;
    match code {
        error_codes::DATABASE_LOCKED | error_codes::SECRET_HANDLE_INVALIDATED => FfiError::Locked,
        error_codes::WRONG_MASTER_PASSWORD
        | error_codes::UNLOCK_RATE_LIMITED
        | error_codes::BIOMETRIC_AUTH_FAILED
        | error_codes::UNLOCK_METHOD_NOT_CONFIGURED => {
            FfiError::InvalidCredentials { detail: message }
        }
        error_codes::PASSKEY_PRF_MISMATCH | error_codes::PASSKEY_SOLE_FACTOR_FORBIDDEN => {
            FfiError::Passkey { detail: message }
        }
        error_codes::BIOMETRIC_UNAVAILABLE
        | error_codes::KEYCHAIN_ACCESS_GROUP_DENIED
        | error_codes::KEYCHAIN_SHARED_ITEM_MISSING => FfiError::Platform { detail: message },
        _ => FfiError::Internal {
            detail: format!("E{code}: {message}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_privatebase_error_codes_consistently() {
        assert!(matches!(
            map_privatebase_code(7200, "locked".into()),
            FfiError::Locked
        ));
        assert!(matches!(
            map_privatebase_code(7201, "invalidated".into()),
            FfiError::Locked
        ));
        assert!(matches!(
            map_privatebase_code(7202, "wrong pw".into()),
            FfiError::InvalidCredentials { .. }
        ));
        assert!(matches!(
            map_privatebase_code(7203, "rate limited".into()),
            FfiError::InvalidCredentials { .. }
        ));
        assert!(matches!(
            map_privatebase_code(7204, "bio unavailable".into()),
            FfiError::Platform { .. }
        ));
        assert!(matches!(
            map_privatebase_code(7205, "bio failed".into()),
            FfiError::InvalidCredentials { .. }
        ));
        assert!(matches!(
            map_privatebase_code(7206, "not configured".into()),
            FfiError::InvalidCredentials { .. }
        ));
        assert!(matches!(
            map_privatebase_code(2006, "prf mismatch".into()),
            FfiError::Passkey { .. }
        ));
        assert!(matches!(
            map_privatebase_code(2007, "sole factor".into()),
            FfiError::Passkey { .. }
        ));
        assert!(matches!(
            map_privatebase_code(2008, "access group denied".into()),
            FfiError::Platform { .. }
        ));
        assert!(matches!(
            map_privatebase_code(2009, "shared item missing".into()),
            FfiError::Platform { .. }
        ));
        assert!(matches!(
            map_privatebase_code(9999, "unknown".into()),
            FfiError::Internal { detail } if detail.contains("E9999")
        ));
    }

    #[test]
    fn unexpected_callback_error_maps_to_platform() {
        let err = FfiError::from(uniffi::UnexpectedUniFFICallbackError::new(
            "swift exception",
        ));
        assert!(matches!(
            err,
            FfiError::Platform { detail } if detail.contains("swift exception")
        ));
    }
}
