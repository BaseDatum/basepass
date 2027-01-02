// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Off-UI-thread Tokio worker handlers for Handles & Contacts (lane `H-10`, §11.5.3).
//!
//! Runs Private Base hosted-auth account operations, handle lifecycle commands, pinned contact
//! directory actions, and contact-notice subscriptions off the Rune UI thread so the UI loop
//! never performs blocking SQLite, cryptographic, or network I/O.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arxiph_core::contact_qr::{ContactQrPayload, classify_contact_payload};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::contacts::directory::LookupCache;
use arxiph_store::contacts::{
    AccountService, AccountStatus, ContactLinkInfo, ContactSummary, ContactsService, ContactsSetup,
    ContactsSnapshot, EmailCodeStarted, HandleService, InboxService, LookupView, MyHandleSummary,
    ShareService, configure_contacts, subscribe_contact_notices, user_message,
};
use arxiph_store::hosted_sign_in::{PendingEmailSignIn, PendingEmailState};
use arxiph_store::{ArxiphVault, StoreError, VaultStore as _};
use privatebase::AuthSubscription;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::contacts_state::{ContactsCommand, ContactsEvent};
use crate::contacts_strings as strings;
use crate::worker::{WorkerEvent, WorkerInbox};

/// Maximum number of recent delivery URLs retained in memory for manual resend (§11.5.3).
pub(crate) const MAX_RECENT_URLS: usize = 16;

/// Maximum number of delivery records included in a snapshot refresh.
const SNAPSHOT_DELIVERIES_LIMIT: usize = 200;

/// Private Base hosted-auth `OtpExpired`: the emailed code ran out.
const PB_CODE_OTP_EXPIRED: u32 = 8205;

/// Waits between automatic directory checks while a claimed handle is not published yet
/// (about 50 minutes in total). Private Base marks a handle published only from an owner
/// self-monitor run, and its own scheduler first runs one about 24 hours after unlock.
const PUBLISH_RECHECK_SECS: [u64; 7] = [10, 30, 60, 120, 300, 600, 1_800];

/// Per-worker transient state for Handles & Contacts.
///
/// Holds in-process verified lookup proofs, the active Private Base notice subscription id,
/// recent delivery URLs for manual resend (capped at 16, zeroized on lock), and the sent email
/// code between `StartEmailSignIn` and `VerifyEmailCode` (also kept in the vault so it
/// survives lock and restart; see [`restore_pending_email_sign_in`]).
#[derive(Default)]
pub struct ContactsWorkerState {
    pub lookups: LookupCache,
    pub notice_subscription: Option<u64>,
    pub recent_urls: HashMap<Uuid, SecretString>,
    pending_email: Option<PendingEmailSignIn>,
    /// A code whose answer arrived after the vault locked (the owner left for Mail while it
    /// was being sent): kept through the lock and written to the vault on the next unlock.
    unsaved_email: Option<PendingEmailSignIn>,
    subscribed_vault: Option<Weak<ArxiphVault>>,
    /// Private Base hosted-auth session listener (dropping it unsubscribes).
    auth_subscription: Option<AuthSubscription>,
    /// Automatic directory check / publication follow-up ([`spawn_directory_check`]).
    directory_task: Option<JoinHandle<()>>,
}

impl fmt::Debug for ContactsWorkerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactsWorkerState")
            .field(
                "has_notice_subscription",
                &self.notice_subscription.is_some(),
            )
            .field("recent_urls_len", &self.recent_urls.len())
            .field("has_pending_email", &self.pending_email.is_some())
            .field("has_auth_subscription", &self.auth_subscription.is_some())
            .field("directory_task_running", &self.directory_task.is_some())
            .finish()
    }
}

impl ContactsWorkerState {
    /// Wipe all sensitive in-memory lookup proofs, recent delivery URLs, and pending OTP state.
    pub fn wipe(&mut self) {
        self.lookups.clear();
        self.recent_urls.clear();
        self.pending_email = None;
        self.stop_directory_task();
    }

    /// Drop the hosted-auth session listener (lock, suspend, close).
    pub fn detach_auth(&mut self) {
        self.auth_subscription = None;
    }

    fn stop_directory_task(&mut self) {
        if let Some(task) = self.directory_task.take() {
            task.abort();
        }
    }

    /// Store a recent delivery URL for manual resend, evicting the oldest UUIDv7 entry if at
    /// capacity (`MAX_RECENT_URLS`).
    pub(crate) fn insert_recent_url(&mut self, delivery_id: Uuid, url: SecretString) {
        if !self.recent_urls.contains_key(&delivery_id)
            && self.recent_urls.len() >= MAX_RECENT_URLS
            && let Some(&oldest) = self.recent_urls.keys().min()
        {
            self.recent_urls.remove(&oldest);
        }
        self.recent_urls.insert(delivery_id, url);
    }

    /// Forget the sent email code here and in the vault (verified, cancelled, expired, signed
    /// out).
    fn forget_pending_email(&mut self, vault: &ArxiphVault) {
        self.pending_email = None;
        self.unsaved_email = None;
        if let Err(err) = vault.clear_pending_email_sign_in() {
            tracing::warn!(code = ?err.privatebase_code(), "could not drop the pending email sign-in");
        }
    }
}

/// Current Unix time in seconds.
fn now_unix_secs() -> u64 {
    now_unix_ms() / 1_000
}

fn started_view(pending: &PendingEmailSignIn, now_unix_secs: u64) -> EmailCodeStarted {
    EmailCodeStarted {
        otp_id: pending.otp_id.expose_secret().to_owned(),
        expires_at_unix_secs: pending.expires_at_unix_secs,
        resend_after_secs: u32::try_from(
            pending.resend_after_unix_secs.saturating_sub(now_unix_secs),
        )
        .unwrap_or(u32::MAX),
    }
}

/// After unlock: reopen a sign-in whose code was sent before the app was backgrounded, locked,
/// or ended, at the code-entry step ([`ContactsEvent::EmailSignInRestored`]). A code that ran
/// out meanwhile is dropped and reported `expired`; a device that got signed in meanwhile
/// drops it silently.
pub fn restore_pending_email_sign_in(
    vault: &ArxiphVault,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
    now_unix_secs: u64,
) {
    if AccountService::new(vault)
        .local_status()
        .is_ok_and(|status| status.signed_in)
    {
        state.forget_pending_email(vault);
        return;
    }
    if let Some(unsaved) = state.unsaved_email.take()
        && let Err(err) = vault.save_pending_email_sign_in(&unsaved)
    {
        tracing::warn!(code = ?err.privatebase_code(), "could not keep the pending email sign-in");
    }
    match vault.pending_email_sign_in(now_unix_secs) {
        Ok(PendingEmailState::None) => state.pending_email = None,
        Ok(PendingEmailState::Live(pending)) => {
            inbox.push(WorkerEvent::Contacts(ContactsEvent::EmailSignInRestored {
                email: pending.email.clone(),
                started: started_view(&pending, now_unix_secs),
                expired: false,
            }));
            state.pending_email = Some(pending);
        }
        Ok(PendingEmailState::Expired(pending)) => {
            state.pending_email = None;
            inbox.push(WorkerEvent::Contacts(ContactsEvent::EmailSignInRestored {
                email: pending.email.clone(),
                started: started_view(&pending, now_unix_secs),
                expired: true,
            }));
        }
        Err(err) => {
            tracing::warn!(code = ?err.privatebase_code(), "could not read the pending email sign-in");
        }
    }
}

/// Verify `code` against the sent email code (this session's, else the one kept in the vault).
async fn verify_email_code(
    vault: &Arc<ArxiphVault>,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
    code: &SecretString,
) {
    let now = now_unix_secs();
    if state.pending_email.is_none() {
        match vault.pending_email_sign_in(now) {
            Ok(PendingEmailState::Live(pending)) => state.pending_email = Some(pending),
            Ok(PendingEmailState::Expired(_)) => {
                inbox.push(WorkerEvent::Contacts(ContactsEvent::EmailCodeExpired));
                return;
            }
            Ok(PendingEmailState::None) | Err(_) => {}
        }
    }
    let Some(pending) = state.pending_email.as_ref() else {
        inbox.push(WorkerEvent::Contacts(ContactsEvent::Error {
            message: strings::SIGN_IN_FAILED.to_owned(),
            code: None,
        }));
        return;
    };
    let (expired, otp_id) = (pending.is_expired(now), pending.otp_id.clone());
    if expired {
        state.forget_pending_email(vault);
        inbox.push(WorkerEvent::Contacts(ContactsEvent::EmailCodeExpired));
        return;
    }
    let res = AccountService::new(vault)
        .verify_email_code(otp_id.expose_secret(), code)
        .await;
    match &res {
        Ok(_) => state.forget_pending_email(vault),
        Err(err) if err.privatebase_code() == Some(PB_CODE_OTP_EXPIRED) => {
            state.forget_pending_email(vault);
            inbox.push(WorkerEvent::Contacts(ContactsEvent::EmailCodeExpired));
            return;
        }
        // A wrong code can be retyped: the sent code stays.
        Err(_) => {}
    }
    emit_sign_in_result(vault, state, inbox, res).await;
}

impl Drop for ContactsWorkerState {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Wall-clock Unix milliseconds (used strictly inside the off-UI-thread worker).
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Push a plain-language [`ContactsEvent::Error`] mapped through `user_message`, also emitting
/// [`WorkerEvent::VaultLocked`] when the vault is locked or its secret handle was invalidated.
pub(crate) fn push_contacts_error(inbox: &WorkerInbox, err: StoreError) {
    let locked = matches!(
        err,
        StoreError::Locked | StoreError::SecretHandleInvalidated
    );
    inbox.push(WorkerEvent::Contacts(ContactsEvent::Error {
        message: user_message(&err),
        code: err.privatebase_code(),
    }));
    if locked {
        inbox.push(WorkerEvent::VaultLocked {
            reason: "Vault locked".to_owned(),
        });
    }
}

/// Push a sign-in error: hosted-auth codes get their own messages from `user_message` (only
/// `E8201` says "check your connection"); other unmapped Private Base codes fall back to
/// `SIGN_IN_FAILED` (§10.1). The underlying cause is logged by `user_message`.
fn push_sign_in_error(inbox: &WorkerInbox, err: StoreError) {
    let locked = matches!(
        err,
        StoreError::Locked | StoreError::SecretHandleInvalidated
    );
    let mapped = user_message(&err);
    let message =
        if matches!(err, StoreError::PrivateBase { .. }) && mapped == strings::GENERIC_ERROR {
            strings::SIGN_IN_FAILED.to_owned()
        } else {
            mapped
        };
    inbox.push(WorkerEvent::Contacts(ContactsEvent::Error {
        message,
        code: err.privatebase_code(),
    }));
    if locked {
        inbox.push(WorkerEvent::VaultLocked {
            reason: "Vault locked".to_owned(),
        });
    }
}

async fn emit_sign_in_result(
    vault: &Arc<ArxiphVault>,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
    res: Result<AccountStatus, StoreError>,
) {
    match res {
        Ok(status) => {
            let signed_in = status.signed_in;
            inbox.push(WorkerEvent::Contacts(ContactsEvent::AccountUpdated(status)));
            push_snapshot(vault, inbox).await;
            if signed_in {
                spawn_directory_check(vault, state, inbox);
            }
            // A signed-in identity (with a verified contact) is what the hosted Virtual Device
            // assigns to.
            crate::worker::spawn_virtual_device_connect(Arc::clone(vault), inbox.clone());
        }
        Err(err) => push_sign_in_error(inbox, err),
    }
}

async fn emit_handle_updated(
    vault: &Arc<ArxiphVault>,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
    res: Result<Option<MyHandleSummary>, StoreError>,
) {
    match res {
        Ok(summary) => {
            let awaits_publication = summary.as_ref().is_some_and(|s| !s.published);
            inbox.push(WorkerEvent::Contacts(ContactsEvent::MyHandleUpdated(
                summary,
            )));
            push_snapshot(vault, inbox).await;
            if awaits_publication {
                spawn_directory_check(vault, state, inbox);
            }
        }
        Err(err) => push_contacts_error(inbox, err),
    }
}

/// Run a directory check off the worker loop, replacing any check already running: pushes
/// [`ContactsEvent::DirectoryChecking`], then the new [`ContactsEvent::DirectoryStatus`] and a
/// snapshot. While this account's handle is still unpublished it checks again with backoff
/// ([`PUBLISH_RECHECK_SECS`]) so "Publishing…" turns "Active" without a lock and unlock. Runs
/// only after unlock, sign-in and claims on a signed-in device; does nothing without a handle.
pub(crate) fn spawn_directory_check(
    vault: &Arc<ArxiphVault>,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
) {
    state.stop_directory_task();
    let vault = Arc::clone(vault);
    let inbox = inbox.clone();
    state.directory_task = Some(tokio::spawn(async move {
        run_directory_check(&vault, &inbox).await;
    }));
}

async fn run_directory_check(vault: &ArxiphVault, inbox: &WorkerInbox) {
    let mut waits = PUBLISH_RECHECK_SECS.iter();
    loop {
        if vault.is_locked() {
            return;
        }
        let svc = HandleService::new(vault);
        if !matches!(svc.mine(), Ok(Some(_))) {
            return;
        }
        inbox.push(WorkerEvent::Contacts(ContactsEvent::DirectoryChecking));
        let status = match svc.check_directory_now().await {
            Ok(status) => status,
            Err(err) => {
                tracing::debug!(
                    code = ?err.privatebase_code(),
                    "automatic handle directory check failed"
                );
                if matches!(
                    err,
                    StoreError::Locked | StoreError::SecretHandleInvalidated
                ) {
                    return;
                }
                svc.directory_status().unwrap_or_default()
            }
        };
        inbox.push(WorkerEvent::Contacts(ContactsEvent::DirectoryStatus(
            status,
        )));
        push_snapshot(vault, inbox).await;
        if !matches!(svc.mine(), Ok(Some(mine)) if !mine.published) {
            return;
        }
        let Some(&wait) = waits.next() else {
            return;
        };
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

fn emit_link_updated(inbox: &WorkerInbox, res: Result<Option<ContactLinkInfo>, StoreError>) {
    match res {
        Ok(info) => {
            inbox.push(WorkerEvent::Contacts(ContactsEvent::ContactLinkUpdated(
                info,
            )));
        }
        Err(err) => push_contacts_error(inbox, err),
    }
}

fn emit_lookup(inbox: &WorkerInbox, res: Result<LookupView, StoreError>) {
    match res {
        Ok(view) => {
            inbox.push(WorkerEvent::Contacts(ContactsEvent::LookupReady(Box::new(
                view,
            ))));
        }
        Err(err) => push_contacts_error(inbox, err),
    }
}

async fn emit_contact_updated(
    vault: &ArxiphVault,
    inbox: &WorkerInbox,
    res: Result<ContactSummary, StoreError>,
) {
    match res {
        Ok(summary) => {
            inbox.push(WorkerEvent::Contacts(ContactsEvent::ContactUpdated(
                summary,
            )));
            push_snapshot(vault, inbox).await;
        }
        Err(err) => push_contacts_error(inbox, err),
    }
}

async fn emit_contact_removed(
    vault: &ArxiphVault,
    inbox: &WorkerInbox,
    contact_id: String,
    res: Result<(), StoreError>,
) {
    match res {
        Ok(()) => {
            inbox.push(WorkerEvent::Contacts(ContactsEvent::ContactRemoved {
                contact_id,
            }));
            push_snapshot(vault, inbox).await;
        }
        Err(err) => push_contacts_error(inbox, err),
    }
}

/// Configure Private Base handles/contacts and subscribe to contact notices after every
/// successful unlock (and after onboarding creates a new vault), then push an initial
/// [`ContactsEvent::Loaded`] snapshot.
pub async fn on_vault_unlocked(
    vault: &Arc<ArxiphVault>,
    setup: ContactsSetup,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
) {
    if vault.is_locked() {
        return;
    }
    if let Err(err) = configure_contacts(vault, setup) {
        if !matches!(
            err,
            StoreError::Locked | StoreError::SecretHandleInvalidated
        ) {
            push_contacts_error(inbox, err);
        }
        return;
    }

    let same_handle = state
        .subscribed_vault
        .as_ref()
        .and_then(Weak::upgrade)
        .is_some_and(|existing| Arc::ptr_eq(&existing, vault));
    if state.auth_subscription.is_none() || !same_handle {
        let ev_inbox = inbox.clone();
        // Hosted auth not configured on this handle: nothing to follow.
        state.auth_subscription = AccountService::new(vault)
            .on_session_change(Arc::new(move |signed_in, email| {
                ev_inbox.push(WorkerEvent::Contacts(
                    ContactsEvent::AccountSessionChanged { signed_in, email },
                ));
            }))
            .ok();
    }
    if state.notice_subscription.is_none() || !same_handle {
        let ev_inbox = inbox.clone();
        match subscribe_contact_notices(
            vault,
            Arc::new(move |notice| {
                ev_inbox.push(WorkerEvent::Contacts(ContactsEvent::Notice(notice)));
            }),
        ) {
            Ok(sub_id) => {
                state.notice_subscription = Some(sub_id);
                state.subscribed_vault = Some(Arc::downgrade(vault));
            }
            Err(err) => push_contacts_error(inbox, err),
        }
    }

    push_snapshot(vault, inbox).await;
    restore_pending_email_sign_in(vault, state, inbox, now_unix_secs());
    // Directory status (and a claimed handle's publication) is fetched on every unlock of a
    // signed-in device instead of waiting for "Check now".
    if AccountService::new(vault)
        .local_status()
        .is_ok_and(|status| status.signed_in)
    {
        spawn_directory_check(vault, state, inbox);
    }
}

/// Build and push a [`ContactsSnapshot`] as [`ContactsEvent::Loaded`].
///
/// Partial failures (such as the handle directory being unreachable) degrade to defaults so
/// local contacts, requests, inbox entries, and deliveries still load cleanly.
pub async fn push_snapshot(vault: &ArxiphVault, inbox: &WorkerInbox) {
    // Not attached yet: the attach pushes the first snapshot (an earlier one would show a
    // signed-out account with no handle).
    if vault.is_locked() || !arxiph_store::contacts::setup::is_attached(vault) {
        return;
    }
    let account = AccountService::new(vault)
        .local_status()
        .unwrap_or_default();
    let handle_svc = HandleService::new(vault);
    let my_handle = handle_svc.mine().ok().flatten();
    let directory = handle_svc.directory_status().unwrap_or_default();
    let contacts_svc = ContactsService::new(vault);
    let contacts = contacts_svc.list().unwrap_or_default();
    let requests = contacts_svc.requests().unwrap_or_default();
    let inbox_entries = InboxService::new(vault).list().unwrap_or_default();
    let deliveries = ShareService::new(vault)
        .deliveries(SNAPSHOT_DELIVERIES_LIMIT)
        .unwrap_or_default();

    inbox.push(WorkerEvent::Contacts(ContactsEvent::Loaded(Box::new(
        ContactsSnapshot {
            account,
            my_handle,
            // Private Base `create_link()` uploads a fresh link when none exists, so snapshots do
            // not call it implicitly; `LoadContactLink` / `ResetContactLink` / `DeleteContactLink`
            // manage the contact link explicitly.
            link: None,
            directory,
            contacts,
            requests,
            inbox: inbox_entries,
            deliveries,
        },
    ))));
}

/// Execute one [`ContactsCommand`] off the UI thread, pushing resulting [`ContactsEvent`]s into
/// `inbox`.
///
/// Returns `true` when the vault item list changed (e.g. an inbox save or shared-vault join) so
/// the worker loop schedules `WorkerCommand::RefreshVault`.
pub async fn handle_contacts_command(
    vault: Option<&Arc<ArxiphVault>>,
    cmd: ContactsCommand,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
) -> bool {
    let Some(vault) = vault else {
        inbox.push(WorkerEvent::Contacts(ContactsEvent::Error {
            message: user_message(&StoreError::Locked),
            code: None,
        }));
        return false;
    };

    if vault.is_locked() {
        state.wipe();
        push_contacts_error(inbox, StoreError::Locked);
        return false;
    }

    match cmd {
        ContactsCommand::Refresh => {
            push_snapshot(vault, inbox).await;
            false
        }
        // Before this unlock's attach (a security-key unlock finishes on the HID thread and
        // queues `CompleteUnlock`) the account would read as signed out; the attach pushes it.
        ContactsCommand::RefreshAccount if !arxiph_store::contacts::setup::is_attached(vault) => {
            false
        }
        ContactsCommand::RefreshAccount => {
            match AccountService::new(vault).status().await {
                Ok(status) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::AccountUpdated(status)));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::SignInPasskey => {
            let res = AccountService::new(vault).sign_in_passkey().await;
            emit_sign_in_result(vault, state, inbox, res).await;
            false
        }
        ContactsCommand::SignUpPasskey => {
            let res = AccountService::new(vault).sign_up_passkey().await;
            emit_sign_in_result(vault, state, inbox, res).await;
            false
        }
        ContactsCommand::StartEmailSignIn { email } => {
            let trimmed = email.trim().to_owned();
            match AccountService::new(vault)
                .start_email_sign_in(&trimmed)
                .await
            {
                Ok(started) => {
                    let now = now_unix_secs();
                    let pending = PendingEmailSignIn {
                        email: trimmed.clone(),
                        otp_id: arxiph_crypto::secret::secret_string(started.otp_id.clone()),
                        expires_at_unix_secs: started.expires_at_unix_secs,
                        resend_after_unix_secs: now
                            .saturating_add(u64::from(started.resend_after_secs)),
                    };
                    // Kept in the vault so switching to Mail (backgrounding, lock, the OS
                    // ending the app) does not lose it; this session works without it.
                    state.unsaved_email = None;
                    if let Err(err) = vault.save_pending_email_sign_in(&pending) {
                        tracing::warn!(code = ?err.privatebase_code(), "could not keep the pending email sign-in");
                        state.unsaved_email = Some(pending.clone());
                    }
                    state.pending_email = Some(pending);
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::EmailCodeSent {
                        email_hint: trimmed,
                        started,
                    }));
                }
                Err(err) => push_sign_in_error(inbox, err),
            }
            false
        }
        ContactsCommand::VerifyEmailCode { code } => {
            verify_email_code(vault, state, inbox, &code).await;
            false
        }
        ContactsCommand::CancelEmailSignIn => {
            state.forget_pending_email(vault);
            false
        }
        ContactsCommand::SignOut => {
            match AccountService::new(vault).sign_out().await {
                Ok(status) => {
                    state.forget_pending_email(vault);
                    state.stop_directory_task();
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::AccountUpdated(status)));
                    push_snapshot(vault, inbox).await;
                    // Signed out (Virtual Device detached): record `SignInRequired`.
                    crate::worker::spawn_virtual_device_connect(Arc::clone(vault), inbox.clone());
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::CheckHandle { input } => {
            match HandleService::new(vault).check(&input).await {
                Ok(result) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::HandleChecked {
                        input,
                        result,
                    }));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::ClaimHandle { input } => {
            let res = HandleService::new(vault)
                .claim(&input, now_unix_ms())
                .await
                .map(Some);
            emit_handle_updated(vault, state, inbox, res).await;
            false
        }
        ContactsCommand::ChangeHandle { input } => {
            let res = HandleService::new(vault)
                .change(&input, now_unix_ms())
                .await
                .map(Some);
            emit_handle_updated(vault, state, inbox, res).await;
            false
        }
        ContactsCommand::ReleaseHandle => {
            let res = HandleService::new(vault)
                .release(now_unix_ms())
                .await
                .map(|()| None);
            emit_handle_updated(vault, state, inbox, res).await;
            false
        }
        ContactsCommand::LoadContactLink => {
            let res = HandleService::new(vault).contact_link().await.map(Some);
            emit_link_updated(inbox, res);
            false
        }
        ContactsCommand::ResetContactLink => {
            let res = HandleService::new(vault)
                .reset_contact_link()
                .await
                .map(Some);
            emit_link_updated(inbox, res);
            false
        }
        ContactsCommand::DeleteContactLink => {
            let res = HandleService::new(vault)
                .delete_contact_link()
                .await
                .map(|()| None);
            emit_link_updated(inbox, res);
            false
        }
        ContactsCommand::ResetContactIdentity => {
            match HandleService::new(vault)
                .reset_contact_identity(now_unix_ms())
                .await
            {
                Ok(()) => push_snapshot(vault, inbox).await,
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::LookupHandle { input } => {
            let res = ContactsService::new(vault)
                .lookup_handle(&input, &mut state.lookups)
                .await;
            emit_lookup(inbox, res);
            false
        }
        ContactsCommand::ResolveShareRecipient { input } => {
            match ContactsService::new(vault)
                .lookup_handle(&input, &mut state.lookups)
                .await
            {
                Ok(view) => {
                    // Only the preview is needed here; sharing resolves again and verifies.
                    let _ = state.lookups.take(view.lookup_id);
                    inbox.push(WorkerEvent::Contacts(
                        ContactsEvent::ShareRecipientResolved {
                            input,
                            view: Box::new(view),
                        },
                    ));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::OpenContactLink { url } => {
            let res = ContactsService::new(vault)
                .open_contact_link(url.expose_secret(), &mut state.lookups)
                .await;
            emit_lookup(inbox, res);
            false
        }
        ContactsCommand::ConnectLookup { lookup_id, intro } => {
            let res = ContactsService::new(vault)
                .connect_lookup(
                    lookup_id,
                    intro.as_deref(),
                    &mut state.lookups,
                    now_unix_ms(),
                )
                .await;
            emit_contact_updated(vault, inbox, res).await;
            false
        }
        ContactsCommand::ConnectOwnerChangedLookup {
            lookup_id,
            confirmed_security_code,
            intro,
        } => {
            let res = ContactsService::new(vault)
                .connect_owner_changed_lookup(
                    lookup_id,
                    &confirmed_security_code,
                    intro.as_deref(),
                    &mut state.lookups,
                    now_unix_ms(),
                )
                .await;
            emit_contact_updated(vault, inbox, res).await;
            false
        }
        ContactsCommand::ShowLanOffer => {
            match ContactsService::new(vault).lan_offer() {
                Ok(payload) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::LanOfferReady {
                        payload,
                    }));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::SubmitContactPayload { payload } => {
            let classified = classify_contact_payload(payload.expose_secret());
            drop(payload);
            let svc = ContactsService::new(vault);
            match classified {
                ContactQrPayload::Handle(handle) => {
                    emit_lookup(inbox, svc.lookup_handle(&handle, &mut state.lookups).await);
                }
                ContactQrPayload::ContactLink(url) => {
                    emit_lookup(inbox, svc.open_contact_link(&url, &mut state.lookups).await);
                }
                ContactQrPayload::LanPairing(lan_payload) => {
                    let res = svc.scan_lan(&lan_payload, now_unix_ms()).await;
                    emit_contact_updated(vault, inbox, res).await;
                }
                ContactQrPayload::VerifyCode(_) | ContactQrPayload::NotContact => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::Error {
                        message: strings::ADD_NOT_RECOGNISED.to_owned(),
                        code: None,
                    }));
                }
            }
            false
        }
        ContactsCommand::AcceptRequest { contact_id } => {
            let res = ContactsService::new(vault)
                .accept_request(&contact_id, now_unix_ms())
                .await;
            emit_contact_updated(vault, inbox, res).await;
            false
        }
        ContactsCommand::DeclineRequest { contact_id } => {
            let res = ContactsService::new(vault).decline_request(&contact_id);
            emit_contact_removed(vault, inbox, contact_id, res).await;
            false
        }
        ContactsCommand::BlockContact { contact_id } => {
            let res = ContactsService::new(vault).block(&contact_id, now_unix_ms());
            emit_contact_updated(vault, inbox, res).await;
            false
        }
        ContactsCommand::UnblockContact { contact_id } => {
            let res = ContactsService::new(vault).unblock(&contact_id);
            emit_contact_updated(vault, inbox, res).await;
            false
        }
        ContactsCommand::RemoveContact { contact_id } => {
            let res = ContactsService::new(vault)
                .remove(&contact_id, now_unix_ms())
                .await;
            emit_contact_removed(vault, inbox, contact_id, res).await;
            false
        }
        ContactsCommand::SetNickname {
            contact_id,
            nickname,
        } => {
            let res = ContactsService::new(vault).set_nickname(
                &contact_id,
                nickname.as_deref(),
                now_unix_ms(),
            );
            emit_contact_updated(vault, inbox, res).await;
            false
        }
        ContactsCommand::LoadSecurityCode { contact_id } => {
            match ContactsService::new(vault).security_code(&contact_id) {
                Ok((digits, qr_payload)) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::SecurityCodeLoaded {
                        contact_id,
                        digits,
                        qr_payload,
                    }));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::MarkVerified {
            contact_id,
            scanned_qr,
        } => {
            let svc = ContactsService::new(vault);
            let qr = scanned_qr.as_ref().map(ExposeSecret::expose_secret);
            match svc.mark_verified(&contact_id, qr, now_unix_ms()) {
                Ok(summary) => emit_contact_updated(vault, inbox, Ok(summary)).await,
                Err(err) if qr.is_some() && err.privatebase_code() == Some(6220) => {
                    let name = svc
                        .get(&contact_id)
                        .map(|c| c.display_name())
                        .unwrap_or_else(|_| strings::UNNAMED_CONTACT.to_owned());
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::Error {
                        message: strings::VERIFY_MISMATCH.replace("{name}", &name),
                        code: None,
                    }));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::AcknowledgeKeyChange { contact_id } => {
            let res =
                ContactsService::new(vault).acknowledge_key_change(&contact_id, now_unix_ms());
            emit_contact_updated(vault, inbox, res).await;
            false
        }
        ContactsCommand::Share { .. } | ContactsCommand::Resend { .. } => {
            crate::contacts_worker_share::handle_share_command(Some(vault), cmd, state, inbox).await
        }
        ContactsCommand::PreviewInboxEntry { .. }
        | ContactsCommand::SaveInboxEntry { .. }
        | ContactsCommand::AnswerInboxRequest { .. }
        | ContactsCommand::JoinInboxVault { .. }
        | ContactsCommand::OpenInboxInBrowser { .. }
        | ContactsCommand::DismissInboxEntry { .. } => {
            crate::contacts_worker_share::handle_inbox_command(Some(vault), cmd, state, inbox).await
        }
        ContactsCommand::CheckDirectoryNow => {
            match HandleService::new(vault).check_directory_now().await {
                Ok(status) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::DirectoryStatus(
                        status,
                    )));
                    push_snapshot(vault, inbox).await;
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::ClearDirectoryAlarm => {
            let svc = HandleService::new(vault);
            match svc.clear_directory_alarm() {
                Ok(()) => {
                    if let Ok(status) = svc.directory_status() {
                        inbox.push(WorkerEvent::Contacts(ContactsEvent::DirectoryStatus(
                            status,
                        )));
                    }
                    push_snapshot(vault, inbox).await;
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
    }
}
