// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional Private Base hosted sign-in on an [`ArxiphVault`] (email one-time code), shared by
//! the Rune app (`contacts::AccountService`) and the mobile FFI shells.
//!
//! Sign-in never gates the vault: it only gives the hosted Virtual Device (and handles) an
//! identity. Signing out leaves the vault and peer-to-peer sync untouched.

use arxiph_crypto::secret::{ExposeSecret as _, SecretString};
use privatebase::{AuthConfig, AuthState, OtpStarted, OtpTarget};

use crate::error::StoreError;
use crate::vault::ArxiphVault;

/// Validation error shown when an email address is missing or malformed.
pub const MSG_ENTER_EMAIL: &str = "Enter your email address.";

/// Hosted-auth configuration for Arxiph's app.
///
/// Arxiph connects the hosted Virtual Device itself (`ArxiphVault::connect_virtual_device` after
/// unlock, sign-in, sign-out, and "Sync now") so Sync & Devices always shows the status of a real
/// `connect()`. Private Base's automatic connect would run concurrently with those calls, and it
/// skips apps whose mode is `off` at sign-in, leaving no status to show.
pub(crate) fn hosted_auth_config(
    app_id_hex: &str,
    publishable_key: &str,
) -> Result<AuthConfig, StoreError> {
    let mut config = AuthConfig::new(app_id_hex, publishable_key)
        .map_err(|err| StoreError::from_privatebase(privatebase::Error::from(err)))?;
    config.auto_virtual_device = false;
    Ok(config)
}

impl ArxiphVault {
    /// Configure hosted sign-in on this handle (idempotent: Private Base allows one
    /// `auth().configure` per handle and a repeat call is a no-op here).
    pub fn configure_hosted_sign_in(
        &self,
        app_id_hex: &str,
        publishable_key: &str,
    ) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let config = hosted_auth_config(app_id_hex, publishable_key)?;
        match self.privatebase().auth().configure(config) {
            // `InvalidArgument` is Private Base's "already configured on this handle".
            Ok(()) | Err(privatebase::Error::InvalidArgument(_)) => Ok(()),
            Err(err) => Err(StoreError::from_privatebase(err)),
        }
    }

    /// `true` when this device holds a Private Base session (unconfigured hosted auth: `false`).
    #[must_use]
    pub fn is_signed_in(&self) -> bool {
        self.privatebase().auth().status().is_ok_and(|status| {
            matches!(
                status.state,
                AuthState::SignedInLocked | AuthState::SignedInUnlocked
            )
        })
    }

    /// Send an email one-time sign-in code (creating the account if needed). A code sign-in
    /// verifies the email, which the hosted Virtual Device requires by default.
    ///
    /// Trims `email`; rejects empty, whitespace-containing, or `@`-less values with
    /// [`MSG_ENTER_EMAIL`].
    pub async fn start_email_sign_in(&self, email: &str) -> Result<OtpStarted, StoreError> {
        self.ensure_unlocked()?;
        let trimmed = email.trim();
        let valid = trimmed.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !trimmed.chars().any(char::is_whitespace)
        });
        if !valid {
            return Err(StoreError::Validation(MSG_ENTER_EMAIL.to_owned()));
        }
        self.privatebase()
            .auth()
            .sign_in_with_otp(OtpTarget::Email(trimmed.to_owned()), true)
            .await
            .map_err(StoreError::from_privatebase)
    }

    /// Complete email sign-in with the `otp_id` from [`Self::start_email_sign_in`] and the code
    /// the user typed.
    pub async fn verify_email_sign_in(
        &self,
        otp_id: &str,
        code: &SecretString,
    ) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let otp_id = otp_id.trim();
        if otp_id.is_empty() {
            return Err(StoreError::Validation(
                "Request a sign-in code first.".to_owned(),
            ));
        }
        let code = code.expose_secret().trim();
        if code.is_empty() {
            return Err(StoreError::Validation(
                "Enter the code from your email.".to_owned(),
            ));
        }
        self.privatebase()
            .auth()
            .verify_otp(otp_id, code)
            .await
            .map(|_| ())
            .map_err(StoreError::from_privatebase)
    }

    /// Sign out on this device only (`sign_out(false)`), keeping local keys, contacts, and the
    /// vault; the hosted Virtual Device is detached, peer-to-peer sync keeps running.
    pub async fn sign_out_hosted(&self) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .auth()
            .sign_out(false)
            .await
            .map_err(StoreError::from_privatebase)?;
        self.disconnect_virtual_device().await
    }
}
