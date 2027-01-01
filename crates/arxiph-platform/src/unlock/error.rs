// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Structured unlock and recovery errors mapped cleanly from Private Base error codes.

use device_keys::DeviceKeysError;
use privatebase::{SyncEngineError, error_code, error_codes};

/// Errors returned by Arxiph multi-method unlock, Recovery Kit, and keychain helpers.
#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    /// Supplied master password failed AEAD verification (`E7202`).
    #[error("wrong master password")]
    WrongMasterPassword,
    /// Consecutive wrong password attempts triggered exponential backoff (`E7203`).
    #[error("unlock rate limited: retry after {retry_after_secs}s")]
    RateLimited {
        /// Rounded-up seconds remaining until the next unlock attempt is permitted.
        retry_after_secs: u64,
    },
    /// Platform biometric hardware or adapter is unavailable (`E7204`).
    #[error("biometric authentication unavailable: {0}")]
    BiometricUnavailable(String),
    /// User cancelled, timed out, or failed biometric authentication (`E7205`).
    #[error("biometric authentication failed: {0}")]
    BiometricFailed(String),
    /// Passkey PRF output did not reproduce across two independent ceremonies (`E2006`).
    #[error("passkey PRF outputs did not match across double ceremony (E2006)")]
    PasskeyPrfMismatch,
    /// Operation would leave a passkey (or passkeys only) as the sole unlock/recovery factor (`E2007`).
    #[error("cannot remove or rely on passkey as the sole unlock/recovery factor (E2007)")]
    PasskeySoleFactorForbidden,
    /// Requested unlock or removal operation requires a configured unlock method (`E7206`).
    #[error("unlock method not configured (E7206)")]
    MethodNotConfigured,
    /// Headless environment where no OS Secret Service daemon is reachable.
    #[error("headless environment: OS secret service unavailable")]
    HeadlessSecretServiceUnavailable,
    /// Any other Private Base error preserved with its canonical numeric error code.
    #[error("privatebase error (E{code}): {message}")]
    PrivateBase {
        /// Stable Private Base numeric error code (e.g. `7200`, `7508`, `2008`).
        code: u32,
        /// Redacted diagnostic message from Private Base.
        message: String,
    },
}

impl UnlockError {
    /// Map a [`privatebase::Error`] (`SyncEngineError`) onto [`UnlockError`] using canonical
    /// Private Base error codes.
    #[must_use]
    pub fn from_privatebase(err: privatebase::Error) -> Self {
        match &err {
            SyncEngineError::UnlockRateLimited { retry_after_ms, .. }
            | SyncEngineError::DeviceKeys(DeviceKeysError::UnlockRateLimited {
                retry_after_ms,
                ..
            }) => {
                return Self::RateLimited {
                    retry_after_secs: retry_after_ms.div_ceil(1000).max(1),
                };
            }
            _ => {}
        }

        let code = error_code(&err);
        match code {
            error_codes::WRONG_MASTER_PASSWORD => Self::WrongMasterPassword,
            error_codes::UNLOCK_RATE_LIMITED => Self::RateLimited {
                retry_after_secs: 1,
            },
            error_codes::BIOMETRIC_UNAVAILABLE => Self::BiometricUnavailable(err.to_string()),
            error_codes::BIOMETRIC_AUTH_FAILED => Self::BiometricFailed(err.to_string()),
            error_codes::PASSKEY_PRF_MISMATCH => Self::PasskeyPrfMismatch,
            error_codes::PASSKEY_SOLE_FACTOR_FORBIDDEN => Self::PasskeySoleFactorForbidden,
            error_codes::UNLOCK_METHOD_NOT_CONFIGURED => Self::MethodNotConfigured,
            other => Self::PrivateBase {
                code: other,
                message: err.to_string(),
            },
        }
    }

    /// Map a [`device_keys::DeviceKeysError`] onto [`UnlockError`] via Private Base's canonical
    /// error-code catalogue.
    #[must_use]
    pub fn from_device_keys(err: DeviceKeysError) -> Self {
        Self::from_privatebase(privatebase::Error::from(err))
    }

    /// Return the canonical Private Base numeric error code associated with this error, if any.
    #[must_use]
    pub const fn privatebase_code(&self) -> Option<u32> {
        match self {
            Self::WrongMasterPassword => Some(error_codes::WRONG_MASTER_PASSWORD),
            Self::RateLimited { .. } => Some(error_codes::UNLOCK_RATE_LIMITED),
            Self::BiometricUnavailable(_) => Some(error_codes::BIOMETRIC_UNAVAILABLE),
            Self::BiometricFailed(_) => Some(error_codes::BIOMETRIC_AUTH_FAILED),
            Self::PasskeyPrfMismatch => Some(error_codes::PASSKEY_PRF_MISMATCH),
            Self::PasskeySoleFactorForbidden => Some(error_codes::PASSKEY_SOLE_FACTOR_FORBIDDEN),
            Self::MethodNotConfigured => Some(error_codes::UNLOCK_METHOD_NOT_CONFIGURED),
            Self::HeadlessSecretServiceUnavailable => None,
            Self::PrivateBase { code, .. } => Some(*code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_canonical_privatebase_and_device_keys_error_codes() {
        assert!(matches!(
            UnlockError::from_privatebase(SyncEngineError::WrongMasterPassword("bad".into())),
            UnlockError::WrongMasterPassword
        ));
        assert_eq!(
            UnlockError::WrongMasterPassword.privatebase_code(),
            Some(7202)
        );

        let rl = UnlockError::from_privatebase(SyncEngineError::UnlockRateLimited {
            retry_after_ms: 2_500,
            failed_attempts: 4,
        });
        assert!(matches!(
            rl,
            UnlockError::RateLimited {
                retry_after_secs: 3
            }
        ));
        assert_eq!(rl.privatebase_code(), Some(7203));

        let rl_zero = UnlockError::from_privatebase(SyncEngineError::UnlockRateLimited {
            retry_after_ms: 0,
            failed_attempts: 1,
        });
        assert!(matches!(
            rl_zero,
            UnlockError::RateLimited {
                retry_after_secs: 1
            }
        ));

        assert!(matches!(
            UnlockError::from_privatebase(SyncEngineError::BiometricUnavailable("none".into())),
            UnlockError::BiometricUnavailable(_)
        ));
        assert!(matches!(
            UnlockError::from_privatebase(SyncEngineError::BiometricAuthFailed("cancelled".into())),
            UnlockError::BiometricFailed(_)
        ));
        assert!(matches!(
            UnlockError::from_privatebase(SyncEngineError::UnlockMethodNotConfigured(
                "none".into()
            )),
            UnlockError::MethodNotConfigured
        ));

        let prf_mismatch =
            UnlockError::from_device_keys(DeviceKeysError::PasskeyPrfMismatch("diverged".into()));
        assert!(matches!(prf_mismatch, UnlockError::PasskeyPrfMismatch));
        assert_eq!(prf_mismatch.privatebase_code(), Some(2006));

        let sole = UnlockError::from_device_keys(DeviceKeysError::PasskeySoleFactorForbidden(
            "sole".into(),
        ));
        assert!(matches!(sole, UnlockError::PasskeySoleFactorForbidden));
        assert_eq!(sole.privatebase_code(), Some(2007));

        let locked =
            UnlockError::from_privatebase(SyncEngineError::DatabaseLocked("sealed".into()));
        assert!(matches!(
            locked,
            UnlockError::PrivateBase { code: 7200, .. }
        ));
        assert_eq!(locked.privatebase_code(), Some(7200));

        assert_eq!(
            UnlockError::HeadlessSecretServiceUnavailable.privatebase_code(),
            None
        );
    }
}
