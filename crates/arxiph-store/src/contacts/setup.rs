// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Idempotent initialization of Private Base hosted auth, handles, contacts engines, and
//! contact event subscriptions (§11.3.2).

use std::fmt;
use std::sync::Arc;

use privatebase::{ContactEvent, HandlesConfig};

use crate::contacts::types::ContactsNotice;
use crate::hosted_sign_in::{configure_privatebase_auth, hosted_auth_config};
use crate::{ArxiphVault, StoreError};

/// Authentication mode bound into Private Base before building the handles/contacts engines.
#[derive(Clone)]
pub enum ContactsAuth {
    /// Production: hosted auth for the vault's configured app id / publishable key.
    Hosted {
        passkey: Option<Arc<dyn privatebase::PasskeyAuthenticator>>,
    },
    /// Tests: bring-your-own identity (e.g. a `TestDirectory` bearer); `auth_base_url` overrides
    /// the host.
    External {
        auth_base_url: String,
        provider: Arc<dyn privatebase::ExternalTokenProvider>,
    },
    /// No sign-in possible on this handle (CLI without a session, tests of the signed-out path).
    None,
}

impl fmt::Debug for ContactsAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hosted { passkey } => f
                .debug_struct("Hosted")
                .field("has_passkey", &passkey.is_some())
                .finish(),
            Self::External { auth_base_url, .. } => f
                .debug_struct("External")
                .field("auth_base_url", auth_base_url)
                .finish_non_exhaustive(),
            Self::None => f.write_str("None"),
        }
    }
}

/// Environment variable overriding the handle directory base URL (tests and staging only;
/// production resolves the hosted directory).
pub const ENV_PRIVATEBASE_HANDLES_URL: &str = "PRIVATEBASE_HANDLES_URL";

/// Trimmed, non-empty `PRIVATEBASE_HANDLES_URL`, else `None`.
#[must_use]
pub fn handles_base_url_from_env() -> Option<String> {
    std::env::var(ENV_PRIVATEBASE_HANDLES_URL)
        .ok()
        .map(|raw| raw.trim().to_owned())
        .filter(|trimmed| !trimmed.is_empty())
}

/// Configuration passed once per unlocked [`ArxiphVault`] to [`configure_contacts`].
#[derive(Clone)]
pub struct ContactsSetup {
    pub app_id_hex: String,
    pub publishable_key: String,
    pub handles_base_url: Option<String>,
    pub auth: ContactsAuth,
}

impl fmt::Debug for ContactsSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactsSetup")
            .field("app_id_hex", &self.app_id_hex)
            .field("handles_base_url", &self.handles_base_url)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

/// `true` once [`configure_contacts`] attached handles/contacts on this handle (kept across
/// lock/unlock for the life of the handle).
#[must_use]
pub fn is_attached(vault: &ArxiphVault) -> bool {
    vault.contacts_setup_cell().get().is_some()
}

/// Idempotently configure Private Base hosted auth, handles, and contacts engines on `vault`.
///
/// Safe to call on every unlock, any number of times, for the life of the handle: hosted auth
/// and `pb.handles().configure()` run once per handle (Private Base rejects a second
/// `configure()` with `E1000`), and every call (re)builds the engines, which a lock drops. The
/// service types refuse `pb.handles()` / `pb.contacts()` with
/// [`StoreError::ContactsNotAttached`] until this succeeded once, so no engine is built
/// before the configuration and auth are in place.
///
/// Initialization order (first successful call; a failed step is retried by the next call):
/// 1. `pb.auth().configure(...)` (unless [`ContactsAuth::None`]), then passkey authenticator or
///    external identity provider.
/// 2. `pb.handles().configure(...)` with Arxiph's frozen policy flags.
/// 3. `pb.contacts().list()` to build the engines and start Private Base's inbox scheduler.
pub fn configure_contacts(vault: &ArxiphVault, setup: ContactsSetup) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();
    if is_attached(vault) {
        // Reuse the configuration; rebuild the engines a lock dropped.
        let _ = pb.contacts().list().map_err(StoreError::from_privatebase)?;
        return Ok(());
    }

    // 1. Hosted or external auth (must run before handles/contacts engines are built).
    match setup.auth {
        ContactsAuth::Hosted { passkey } => {
            vault.configure_hosted_sign_in(&setup.app_id_hex, &setup.publishable_key)?;
            if let Some(authenticator) = passkey {
                pb.auth()
                    .set_passkey_authenticator(Some(authenticator))
                    .map_err(StoreError::from_privatebase)?;
            }
        }
        ContactsAuth::External {
            auth_base_url,
            provider,
        } => {
            let auth_cfg = hosted_auth_config(&setup.app_id_hex, &setup.publishable_key)?
                .with_base_url(&auth_base_url);
            configure_privatebase_auth(pb, auth_cfg)?;
            pb.auth()
                .use_external_identity(Some(provider))
                .map_err(StoreError::from_privatebase)?;
        }
        ContactsAuth::None => {}
    }

    // 2. Handles configuration (Arxiph defaults: rotate on device removal, share handle in
    //    requests, never auto-accept share offers).
    if vault.handles_configured_cell().get().is_none() {
        pb.handles()
            .configure(HandlesConfig {
                base_url: setup.handles_base_url,
                rotate_on_device_removal: true,
                share_my_handle_in_requests: true,
                auto_accept_offers_from_contacts: false,
                ohttp_relay: None,
            })
            .map_err(StoreError::from_privatebase)?;
        let _ = vault.handles_configured_cell().set(());
    }

    // 3. Build the engines, which starts Private Base's background inbox scheduler.
    // On mobile profiles, temporarily raise the page cache from 64 KiB to 1 MiB across Private
    // Base's one-time contacts/handles/inbox DDL so initial table creation does not spill pages
    // on every trigger, then immediately restore the 64 KiB steady-state mobile limits.
    let mobile_db = if vault.profile() == crate::VaultProfile::Mobile {
        pb.database().ok()
    } else {
        None
    };
    if let Some(ref db) = mobile_db {
        use privatebase::sync_engine::EngineDatabaseAccess as _;
        let _ = db.with_connection(|conn| {
            conn.execute_batch("PRAGMA cache_size = -1024; PRAGMA mmap_size = 0;")
                .map_err(|err| privatebase::SyncEngineError::InvalidArgument(err.to_string()))
        });
    }
    let list_res = pb.contacts().list().map_err(StoreError::from_privatebase);
    if let Some(ref db) = mobile_db {
        let _ = crate::schema::apply_mobile_steady_pragmas(db);
    }
    let _ = list_res?;

    let _ = vault.contacts_setup_cell().set(());
    Ok(())
}

/// Subscribe to Private Base contact events mapped to [`ContactsNotice`] (`DirectShareReady` is
/// dropped).
///
/// Returns the subscription id. Callbacks execute on Private Base's dispatcher thread and must
/// not call back into the vault synchronously (forward into a channel instead).
pub fn subscribe_contact_notices(
    vault: &ArxiphVault,
    f: Arc<dyn Fn(ContactsNotice) + Send + Sync>,
) -> Result<u64, StoreError> {
    vault.ensure_unlocked()?;
    vault
        .privatebase()
        .contacts()
        .on_event(move |event| {
            if let Some(notice) = map_contact_event(event) {
                f(notice);
            }
        })
        .map_err(StoreError::from_privatebase)
}

/// Unsubscribe a contact-notice listener previously registered with [`subscribe_contact_notices`].
pub fn unsubscribe_contact_notices(vault: &ArxiphVault, id: u64) -> Result<(), StoreError> {
    vault
        .privatebase()
        .contacts()
        .off_event(id)
        .map_err(StoreError::from_privatebase)
}

fn map_contact_event(event: ContactEvent) -> Option<ContactsNotice> {
    match event {
        ContactEvent::RequestReceived { contact } => Some(ContactsNotice::RequestReceived {
            contact_id: contact.to_hex(),
        }),
        ContactEvent::RequestAccepted { contact } => Some(ContactsNotice::RequestAccepted {
            contact_id: contact.to_hex(),
        }),
        ContactEvent::KeyRotated { contact } => Some(ContactsNotice::KeyRotated {
            contact_id: contact.to_hex(),
        }),
        ContactEvent::KeyChanged { contact } => Some(ContactsNotice::KeyChanged {
            contact_id: contact.to_hex(),
        }),
        ContactEvent::ContactRemoved { contact } => Some(ContactsNotice::RemovedByThem {
            contact_id: contact.to_hex(),
        }),
        ContactEvent::LinkReceived { contact, .. } => Some(ContactsNotice::DeliveryReceived {
            contact_id: contact.to_hex(),
        }),
        ContactEvent::DirectShareReady { .. } => None,
        ContactEvent::OutboxExpired { contact } => Some(ContactsNotice::RequestExpired {
            contact_id: contact.to_hex(),
        }),
        ContactEvent::HandleAlarm { alarm, .. } => Some(ContactsNotice::DirectoryAlarm { alarm }),
    }
}
