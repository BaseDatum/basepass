// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional Private Base hosted-auth account sign-in for handle directory calls (§5.1, §11.3.3).

use std::fmt;
use std::sync::Arc;

use arxiph_crypto::secret::SecretString;
use privatebase::{
    AuthChangeEvent, AuthError, AuthState, AuthStateListener, AuthStatus, AuthSubscription,
    SyncEngineError,
};

use crate::contacts::types::{AccountStatus, EmailCodeStarted, SignInMethods};
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Default passkey label attached during Private Base hosted passkey sign-up.
const PASSKEY_SIGN_UP_LABEL: &str = "Arxiph";

/// Upper bound for the hosted-auth "enabled methods" lookup in [`AccountService::status`].
const ENABLED_METHODS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Service managing the optional per-device Private Base account session.
pub struct AccountService<'a> {
    vault: &'a ArxiphVault,
}

impl fmt::Debug for AccountService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountService")
            .field("vault_id", &self.vault.vault_id())
            .finish()
    }
}

impl<'a> AccountService<'a> {
    /// Construct an [`AccountService`] bound to `vault`.
    #[must_use]
    pub const fn new(vault: &'a ArxiphVault) -> Self {
        Self { vault }
    }

    /// Snapshot the current hosted-auth sign-in state and enabled methods.
    ///
    /// - Returns [`AccountStatus::default()`] when hosted auth is not configured on this handle.
    /// - Reads `signed_in` and `passkey_authenticator` from `pb.auth().status()`.
    /// - Reads `methods` from `pb.auth().enabled_methods()` (`passkey`, `email_otp`); if that
    ///   network call fails (offline), falls back to
    ///   `SignInMethods { passkey: passkey_authenticator, email_code: true }`.
    pub async fn status(&self) -> Result<AccountStatus, StoreError> {
        self.vault.ensure_unlocked()?;
        let pb = self.vault.privatebase();

        let auth_status = pb.auth().status().map_err(StoreError::from_privatebase)?;
        let passkey_authenticator = auth_status.passkey_available;

        // Bounded: a status refresh runs on every unlock and must never wait on an unreachable
        // hosted-auth service; a timeout takes the same offline fallback as a network error.
        let enabled =
            tokio::time::timeout(ENABLED_METHODS_TIMEOUT, pb.auth().enabled_methods()).await;
        let methods = match enabled.unwrap_or(Err(SyncEngineError::Auth(AuthError::Network(
            "timed out".to_owned(),
        )))) {
            Ok(cfg) => SignInMethods {
                passkey: cfg.passkey,
                email_code: cfg.email_otp,
            },
            Err(SyncEngineError::Auth(AuthError::NotConfigured)) => {
                return Ok(AccountStatus::default());
            }
            Err(_) => SignInMethods {
                passkey: passkey_authenticator,
                email_code: true,
            },
        };

        Ok(AccountStatus {
            configured: true,
            signed_in: is_signed_in(&auth_status),
            methods,
            passkey_authenticator,
            email: session_email(&auth_status),
        })
    }

    /// [`status`](Self::status) without the network: sign-in methods are the offline fallback
    /// (`passkey` when a platform authenticator is installed, `email_code` always). Used for
    /// snapshots taken on unlock, which must never wait on the hosted-auth service.
    pub fn local_status(&self) -> Result<AccountStatus, StoreError> {
        self.vault.ensure_unlocked()?;
        let pb = self.vault.privatebase();
        if self.vault.contacts_setup_cell().get().is_none() {
            return Ok(AccountStatus::default());
        }
        let auth_status = pb.auth().status().map_err(StoreError::from_privatebase)?;
        let passkey_authenticator = auth_status.passkey_available;
        Ok(AccountStatus {
            configured: true,
            signed_in: is_signed_in(&auth_status),
            methods: SignInMethods {
                passkey: passkey_authenticator,
                email_code: true,
            },
            passkey_authenticator,
            email: session_email(&auth_status),
        })
    }

    /// Subscribe to this device's hosted-auth session changes (sign-in, sign-out, user record
    /// updates, device revocation) so the account card follows the engine live.
    ///
    /// `on_change(signed_in, email)` runs on the engine's callback thread; token refreshes,
    /// which never change either value, are not forwarded. Dropping the returned
    /// [`AuthSubscription`] unsubscribes. Fails with the engine's error when hosted auth is not
    /// configured on this handle.
    pub fn on_session_change(
        &self,
        on_change: Arc<dyn Fn(bool, Option<String>) + Send + Sync>,
    ) -> Result<AuthSubscription, StoreError> {
        self.vault
            .privatebase()
            .auth()
            .on_auth_state_change(Arc::new(SessionListener { on_change }))
            .map_err(StoreError::from_privatebase)
    }

    /// Sign in to an existing Private Base account with a passkey on this device.
    pub async fn sign_in_passkey(&self) -> Result<AccountStatus, StoreError> {
        self.vault.ensure_unlocked()?;
        self.vault
            .privatebase()
            .auth()
            .sign_in_with_passkey()
            .await
            .map_err(StoreError::from_privatebase)?;
        self.vault.reset_virtual_device_backoff();
        self.status().await
    }

    /// Create a new Private Base account with a passkey (labelled `"Arxiph"`).
    ///
    /// When the authenticator supports PRF and the vault is unlocked, Private Base also publishes
    /// a PRF-sealed vault key envelope to hosted auth (disclosed by the UI via
    /// `ACCOUNT_PASSKEY_NOTE`).
    pub async fn sign_up_passkey(&self) -> Result<AccountStatus, StoreError> {
        self.vault.ensure_unlocked()?;
        self.vault
            .privatebase()
            .auth()
            .sign_up_with_passkey(Some(PASSKEY_SIGN_UP_LABEL))
            .await
            .map_err(StoreError::from_privatebase)?;
        self.vault.reset_virtual_device_backoff();
        self.status().await
    }

    /// Start email one-time-code sign-in (creating the account if needed).
    ///
    /// Trims `email` and rejects empty values or values without `'@'` with
    /// `StoreError::Validation("Enter your email address.")`.
    pub async fn start_email_sign_in(&self, email: &str) -> Result<EmailCodeStarted, StoreError> {
        let started = self.vault.start_email_sign_in(email).await?;
        Ok(EmailCodeStarted {
            otp_id: started.otp_id,
            expires_at_unix_secs: started.expires_at_unix_secs,
            resend_after_secs: started.resend_after_secs,
        })
    }

    /// Complete email one-time-code sign-in using the `otp_id` from [`Self::start_email_sign_in`]
    /// and the user-entered verification code.
    pub async fn verify_email_code(
        &self,
        otp_id: &str,
        code: &SecretString,
    ) -> Result<AccountStatus, StoreError> {
        self.vault.verify_email_sign_in(otp_id, code).await?;
        self.vault.reset_virtual_device_backoff();
        self.status().await
    }

    /// Sign out on this device only, keeping local keys, contacts, and handle; detaches the
    /// hosted Virtual Device ([`ArxiphVault::sign_out_hosted`]).
    pub async fn sign_out(&self) -> Result<AccountStatus, StoreError> {
        self.vault.sign_out_hosted().await?;
        self.status().await
    }
}

/// `true` in both hosted-auth signed-in states.
fn is_signed_in(status: &AuthStatus) -> bool {
    matches!(
        status.state,
        AuthState::SignedInLocked | AuthState::SignedInUnlocked
    )
}

/// The signed-in user's email from the engine's hosted-auth session, if it has one.
fn session_email(status: &AuthStatus) -> Option<String> {
    if !is_signed_in(status) {
        return None;
    }
    status
        .session
        .as_ref()
        .and_then(|session| session.user.email.as_deref())
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_owned)
}

/// Forwards session-affecting hosted-auth events as `(signed_in, email)`.
struct SessionListener {
    on_change: Arc<dyn Fn(bool, Option<String>) + Send + Sync>,
}

impl AuthStateListener for SessionListener {
    fn on_auth_state_change(&self, event: AuthChangeEvent, status: &AuthStatus) {
        if event == AuthChangeEvent::TokenRefreshed {
            return;
        }
        (self.on_change)(is_signed_in(status), session_email(status));
    }
}
