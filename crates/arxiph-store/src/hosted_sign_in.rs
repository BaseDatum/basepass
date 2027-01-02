// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional Private Base hosted sign-in on an [`ArxiphVault`] (email one-time code), shared by
//! the Rune app (`contacts::AccountService`) and the mobile FFI shells.
//!
//! Sign-in never gates the vault: it only gives the hosted Virtual Device (and handles) an
//! identity. Signing out leaves the vault and peer-to-peer sync untouched.
//!
//! A sent code waiting to be entered ([`PendingEmailSignIn`]) is kept in a device-local table
//! of the vault database (`_arxiph_pending_email_sign_in`, never registered for sync), so
//! switching to Mail, locking, or the OS ending the app does not lose it. The database is
//! page-encrypted at rest with its key wrapped by the OS keystore, and the row is readable only
//! while the vault is unlocked.

use std::fmt;

use arxiph_crypto::secret::{ExposeSecret as _, REDACTED, SecretString, secret_string};
use privatebase::{
    AuthConfig, AuthState, OtpStarted, OtpTarget, PrivateBase, QueryRowExt as _, params,
};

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

/// Run `pb.auth().configure(config)` (idempotent: `InvalidArgument` is Private Base's "already
/// configured on this handle"), then drop the time-attestor credential provider it registers.
///
/// `auth().configure` registers a `HostedAuthCredentialProvider` for the database in Private
/// Base's process-global time-attestor provider map. That provider owns the `HostedAuth`, whose
/// key context owns the `RecoveryRuntime`, which owns the `SyncedDatabase`: a reference cycle
/// through a global, so the database is never freed when the handle closes. The cycle is only
/// broken when another `SyncedDatabase` with the same (storage, device, database) key (a reopen
/// of the same vault file in this process) drops, and Private Base's `detach_time_attestor`
/// then drops the provider — and with it the old database, whose own `Drop` re-locks the same
/// map — while still holding the map's `Mutex`. That self-deadlock wedges the thread and, since
/// the mutex is global, every later vault open/close in the process (for example the worker
/// answering a device-approval request). Arxiph never configures a time attestor, so the
/// provider is unused; removing it right away (while this handle still holds the `HostedAuth`,
/// so nothing is freed under the lock) keeps database lifetimes acyclic.
pub(crate) fn configure_privatebase_auth(
    pb: &PrivateBase,
    config: AuthConfig,
) -> Result<(), StoreError> {
    match pb.auth().configure(config) {
        Ok(()) => {}
        Err(privatebase::Error::InvalidArgument(_)) => return Ok(()),
        Err(err) => return Err(StoreError::from_privatebase(err)),
    }
    if let Ok(db) = pb.database() {
        privatebase::sync_engine::evidence::anchor::attach_time_attestor_credentials(
            db.as_ref(),
            None,
        );
    }
    Ok(())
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
        configure_privatebase_auth(self.privatebase(), config)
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

    /// Keep `pending` (replacing any earlier one) until it is verified, cancelled, or expires.
    pub fn save_pending_email_sign_in(
        &self,
        pending: &PendingEmailSignIn,
    ) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let pb = self.privatebase();
        pb.execute(PENDING_EMAIL_SIGN_IN_DDL, ())
            .map_err(StoreError::from_privatebase)?;
        pb.execute(
            "INSERT OR REPLACE INTO _arxiph_pending_email_sign_in \
             (id, email, otp_id, expires_at, resend_after) VALUES (1, ?1, ?2, ?3, ?4)",
            params![
                pending.email.as_str(),
                pending.otp_id.expose_secret(),
                secs_to_sql(pending.expires_at_unix_secs),
                secs_to_sql(pending.resend_after_unix_secs)
            ],
        )
        .map_err(StoreError::from_privatebase)?;
        Ok(())
    }

    /// The sent code waiting on this device. An expired one is deleted and reported as
    /// [`PendingEmailState::Expired`] (once).
    pub fn pending_email_sign_in(
        &self,
        now_unix_secs: u64,
    ) -> Result<PendingEmailState, StoreError> {
        self.ensure_unlocked()?;
        let pb = self.privatebase();
        pb.execute(PENDING_EMAIL_SIGN_IN_DDL, ())
            .map_err(StoreError::from_privatebase)?;
        let res = pb
            .query(
                "SELECT email, otp_id, expires_at, resend_after \
                 FROM _arxiph_pending_email_sign_in WHERE id = 1",
                (),
            )
            .map_err(StoreError::from_privatebase)?;
        let Some(row) = res.rows.first() else {
            return Ok(PendingEmailState::None);
        };
        let (Some(email), Some(otp_id), Some(expires_at), Some(resend_after)) =
            (row.as_str(0), row.as_str(1), row.as_i64(2), row.as_i64(3))
        else {
            self.clear_pending_email_sign_in()?;
            return Ok(PendingEmailState::None);
        };
        let pending = PendingEmailSignIn {
            email: email.to_owned(),
            otp_id: secret_string(otp_id.to_owned()),
            expires_at_unix_secs: u64::try_from(expires_at).unwrap_or(0),
            resend_after_unix_secs: u64::try_from(resend_after).unwrap_or(0),
        };
        if pending.is_expired(now_unix_secs) {
            self.clear_pending_email_sign_in()?;
            return Ok(PendingEmailState::Expired(pending));
        }
        Ok(PendingEmailState::Live(pending))
    }

    /// Forget the sent code (verified, cancelled, expired, or signed out).
    pub fn clear_pending_email_sign_in(&self) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let pb = self.privatebase();
        pb.execute(PENDING_EMAIL_SIGN_IN_DDL, ())
            .map_err(StoreError::from_privatebase)?;
        pb.execute("DELETE FROM _arxiph_pending_email_sign_in", ())
            .map_err(StoreError::from_privatebase)?;
        Ok(())
    }
}

/// Device-local table holding at most one sent email sign-in code (never synced).
const PENDING_EMAIL_SIGN_IN_DDL: &str = "CREATE TABLE IF NOT EXISTS _arxiph_pending_email_sign_in (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    email TEXT NOT NULL,
    otp_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    resend_after INTEGER NOT NULL
)";

fn secs_to_sql(secs: u64) -> i64 {
    i64::try_from(secs).unwrap_or(i64::MAX)
}

/// An email sign-in code that was sent and not entered yet.
#[derive(Clone)]
pub struct PendingEmailSignIn {
    /// Address the code went to.
    pub email: String,
    /// Private Base's id for this code (`verify_otp` takes it with the code).
    pub otp_id: SecretString,
    /// When the code stops working.
    pub expires_at_unix_secs: u64,
    /// When a new code may be requested.
    pub resend_after_unix_secs: u64,
}

impl PendingEmailSignIn {
    /// `true` once the code no longer works.
    #[must_use]
    pub const fn is_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.expires_at_unix_secs
    }
}

impl fmt::Debug for PendingEmailSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingEmailSignIn")
            .field("email", &REDACTED)
            .field("otp_id", &REDACTED)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("resend_after_unix_secs", &self.resend_after_unix_secs)
            .finish()
    }
}

/// What [`ArxiphVault::pending_email_sign_in`] found.
#[derive(Debug)]
pub enum PendingEmailState {
    /// No code is waiting.
    None,
    /// A code is waiting and still works.
    Live(PendingEmailSignIn),
    /// The code ran out and was deleted (the record says where it went and when).
    Expired(PendingEmailSignIn),
}
