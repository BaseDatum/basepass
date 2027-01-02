// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! User-validation adapters for [`super::PasskeyAuthenticator`].

use passkey_authenticator::{UiHint, UserCheck, UserValidationMethod};
use passkey_types::ctap2::Ctap2Error;

use super::StoredPasskey;

/// Deterministic [`UserValidationMethod`] driven by static presence/verification flags.
///
/// Enforces CTAP2 `CredentialExcluded` when `UiHint::InformExcludedCredentialFound` is
/// received, and reports `presence` / `verification` for creation and assertion ceremonies.
#[derive(Debug, Clone, Copy)]
pub struct StaticUserValidation {
    /// Whether user presence checks succeed.
    pub presence: bool,
    /// Whether built-in user verification is enabled and succeeds.
    pub verification: Option<bool>,
}

impl StaticUserValidation {
    /// Approves both user presence (`UP = 1`) and user verification (`UV = 1`).
    #[must_use]
    pub const fn verified() -> Self {
        Self {
            presence: true,
            verification: Some(true),
        }
    }

    /// Approves user presence (`UP = 1`) only; user verification is reported as unavailable.
    #[must_use]
    pub const fn presence_only() -> Self {
        Self {
            presence: true,
            verification: None,
        }
    }

    /// Denies all user consent requests (`Ctap2Error::OperationDenied`).
    #[must_use]
    pub const fn denied() -> Self {
        Self {
            presence: false,
            verification: Some(true),
        }
    }
}

#[async_trait::async_trait]
impl UserValidationMethod for StaticUserValidation {
    type PasskeyItem = StoredPasskey;

    async fn check_user<'a>(
        &self,
        hint: UiHint<'a, Self::PasskeyItem>,
        presence: bool,
        verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        if !self.presence {
            return Err(Ctap2Error::OperationDenied);
        }
        if matches!(hint, UiHint::InformExcludedCredentialFound(_)) {
            return Err(Ctap2Error::CredentialExcluded);
        }
        let verified = self.verification.unwrap_or(false);
        if verification && !verified {
            return Err(Ctap2Error::OperationDenied);
        }
        Ok(UserCheck {
            presence: presence || self.presence,
            verification: verified,
        })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        self.verification
    }
}

/// Callback-driven [`UserValidationMethod`] for wiring UI or OS biometric consent dialogs
/// without requiring callers to implement `#[async_trait]`.
pub struct CallbackUserValidation<F> {
    presence_enabled: bool,
    verification_enabled: Option<bool>,
    handler: F,
}

impl<F> CallbackUserValidation<F>
where
    F: Fn(UiHint<'_, StoredPasskey>, bool, bool) -> Result<UserCheck, Ctap2Error> + Send + Sync,
{
    /// Creates a callback-backed user validation adapter.
    #[must_use]
    pub fn new(presence_enabled: bool, verification_enabled: Option<bool>, handler: F) -> Self {
        Self {
            presence_enabled,
            verification_enabled,
            handler,
        }
    }
}

#[async_trait::async_trait]
impl<F> UserValidationMethod for CallbackUserValidation<F>
where
    F: Fn(UiHint<'_, StoredPasskey>, bool, bool) -> Result<UserCheck, Ctap2Error> + Send + Sync,
{
    type PasskeyItem = StoredPasskey;

    async fn check_user<'a>(
        &self,
        hint: UiHint<'a, Self::PasskeyItem>,
        presence: bool,
        verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        (self.handler)(hint, presence, verification)
    }

    fn is_presence_enabled(&self) -> bool {
        self.presence_enabled
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        self.verification_enabled
    }
}
