// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Off-UI-thread Tokio worker handlers for Share-by-Handle and the Contacts Inbox (lane `H-10`,
//! §11.5.3).

use std::sync::Arc;

use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_store::contacts::{InboxService, ShareService, ShareSubject, user_message};
use arxiph_store::shared::rbac;
use arxiph_store::{ArxiphVault, SharedVaultManager, StoreError, VaultStore as _};
use privatebase::shares::{AcceptShareDestination, ShareKind};

use crate::contacts_state::{ContactsCommand, ContactsEvent};
use crate::contacts_strings as strings;
use crate::contacts_worker::{
    ContactsWorkerState, now_unix_ms, push_contacts_error, push_snapshot,
};
use crate::feature_views_state::FeatureViewsEvent;
use crate::worker::{WorkerEvent, WorkerInbox};

/// Load shared vault summaries and members for the first shared vault so the Shared Vaults view
/// stays current after accepting a vault invitation from the Contacts Inbox.
fn load_shared_vaults_snapshot(
    vault: &ArxiphVault,
) -> Result<
    (
        Vec<arxiph_store::SharedVaultSummary>,
        Vec<arxiph_store::SharedMemberInfo>,
    ),
    StoreError,
> {
    let shares = vault
        .privatebase()
        .shares()
        .map_err(StoreError::from_privatebase)?;
    let mgr = SharedVaultManager::new(vault);

    let mut summaries = Vec::new();
    for info in shares {
        if info.kind != ShareKind::Data {
            continue;
        }
        let share_id = info.id.to_hex();
        if let Ok(summary) = mgr.summarize_shared_vault(&share_id, None) {
            summaries.push(summary);
        }
    }

    let members = if let Some(first) = summaries.first() {
        mgr.list_members(&first.share_id).unwrap_or_default()
    } else {
        Vec::new()
    };

    Ok((summaries, members))
}

/// Execute `Share` and `Resend` variants of [`ContactsCommand`] off the UI thread.
pub(crate) async fn handle_share_command(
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
        ContactsCommand::Share { request } => {
            let input_url: Option<SecretString> = match &request.subject {
                ShareSubject::CreatedSend { url, .. }
                | ShareSubject::CreatedRequest { url, .. } => Some(url.clone()),
                ShareSubject::NewSend { .. }
                | ShareSubject::SharedVault { .. }
                | ShareSubject::NewRequest { .. } => None,
            };
            match ShareService::new(vault)
                .share(*request, &mut state.lookups, now_unix_ms())
                .await
            {
                Ok(outcome) => {
                    let resend_url = outcome
                        .send
                        .as_ref()
                        .map(|s| s.url.clone())
                        .or_else(|| outcome.request.as_ref().map(|r| r.url.clone()))
                        .or(input_url);
                    if let Some(url) = resend_url {
                        state.insert_recent_url(outcome.delivery.id, url);
                    }
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::Shared(Box::new(
                        outcome,
                    ))));
                    push_snapshot(vault, inbox).await;
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::Resend { delivery_id } => {
            let Some(url) = state.recent_urls.get(&delivery_id).cloned() else {
                inbox.push(WorkerEvent::Contacts(ContactsEvent::Error {
                    message: strings::DELIVERY_RESEND_UNAVAILABLE.to_owned(),
                    code: None,
                }));
                return false;
            };
            match ShareService::new(vault)
                .resend(delivery_id, &url, now_unix_ms())
                .await
            {
                Ok(_record) => {
                    push_snapshot(vault, inbox).await;
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        _ => false,
    }
}

/// Execute `*Inbox*` variants of [`ContactsCommand`] off the UI thread.
///
/// Returns `true` when the vault item list or shared-vault membership changed so the worker loop
/// schedules `WorkerCommand::RefreshVault`.
pub(crate) async fn handle_inbox_command(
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
        ContactsCommand::PreviewInboxEntry { entry_id, password } => {
            match InboxService::new(vault)
                .preview(&entry_id, password.as_ref())
                .await
            {
                Ok(preview) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::InboxPreview(
                        Box::new(preview),
                    )));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::SaveInboxEntry {
            entry_id,
            password,
            grant_to_agent,
        } => {
            match InboxService::new(vault)
                .save_to_vault(&entry_id, password.as_ref(), None, now_unix_ms())
                .await
            {
                Ok(item_id) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::InboxSaved {
                        entry_id,
                        item_id,
                        grant_to_agent,
                    }));
                    push_snapshot(vault, inbox).await;
                    true
                }
                Err(err) => {
                    push_contacts_error(inbox, err);
                    false
                }
            }
        }
        ContactsCommand::AnswerInboxRequest { entry_id } => {
            match InboxService::new(vault).link_url(&entry_id) {
                Ok(url) => {
                    inbox.push(WorkerEvent::Contacts(ContactsEvent::InboxRequestUrl {
                        entry_id,
                        url,
                    }));
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::JoinInboxVault {
            entry_id,
            local_name,
        } => {
            let invite_uri = match InboxService::new(vault).vault_invite_url(&entry_id) {
                Ok(uri) => uri,
                Err(err) => {
                    push_contacts_error(inbox, err);
                    return false;
                }
            };
            let mgr = SharedVaultManager::new(vault);
            let db_name = {
                let trimmed = local_name.trim();
                if trimmed.is_empty() {
                    format!("shared-{}", now_unix_ms())
                } else {
                    trimmed.to_owned()
                }
            };
            match mgr
                .accept_shared_vault_invite(
                    invite_uri.expose_secret(),
                    AcceptShareDestination::database(db_name),
                )
                .await
            {
                Ok(info) => {
                    let share_id = info.id.to_hex();
                    inbox.push(WorkerEvent::FeatureViews(
                        FeatureViewsEvent::SharedVaultAccepted { share_id },
                    ));
                    if let Ok((vaults, members)) = load_shared_vaults_snapshot(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedVaultsLoaded { vaults, members },
                        ));
                    }
                    if let Ok(offers) = rbac::list_pending_share_offers(vault) {
                        inbox.push(WorkerEvent::FeatureViews(
                            FeatureViewsEvent::SharedOffersUpdated { offers },
                        ));
                    }
                    let _ = InboxService::new(vault).dismiss(&entry_id);
                    push_snapshot(vault, inbox).await;
                    true
                }
                Err(err) => {
                    push_contacts_error(inbox, err);
                    false
                }
            }
        }
        ContactsCommand::OpenInboxInBrowser { entry_id } => {
            match InboxService::new(vault).link_url(&entry_id) {
                Ok(url) => {
                    // Assumption [A-6]: `Tx::open_url_redacted` is UI-thread-only and no
                    // cross-platform off-UI-thread browser opener exists (and `ContactsEvent` is
                    // frozen without a browser-URL variant), so copy the URL to the concealed
                    // auto-clearing clipboard with a toast via `WorkerEvent::PrimarySecretCopied`.
                    inbox.push(WorkerEvent::PrimarySecretCopied {
                        label: "Shared link".to_owned(),
                        value: url,
                    });
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        ContactsCommand::DismissInboxEntry { entry_id } => {
            match InboxService::new(vault).dismiss(&entry_id) {
                Ok(()) => {
                    push_snapshot(vault, inbox).await;
                }
                Err(err) => push_contacts_error(inbox, err),
            }
            false
        }
        _ => false,
    }
}
