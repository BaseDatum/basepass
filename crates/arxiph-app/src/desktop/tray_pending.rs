// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Contact requests and Inbox entries in the menu bar / tray menu.
//!
//! The tray lists the same `ContactsViewState::requests` and `ContactsViewState::inbox` the
//! Contacts and Inbox screens show, offers the Inbox inspector's actions, and answers through
//! the same [`dispatch_contacts_command`] those screens use. Nothing is ever accepted without a
//! click. While the vault is locked the tray shows counts and "Unlock to review" only.
//!
//! Menu ids carry an opaque per-entry token (BLAKE3 of the entry or contact id), never the id
//! itself: Inbox entry ids can be link capabilities.

use arxiph_store::contacts::{InboxEntry, InboxEntryKind};
use arxiph_store::sends::SendKind;
use rune::Tx;

use crate::contacts_dispatch::dispatch_contacts_command;
use crate::contacts_state::{ContactsCommand, ContactsViewState};
use crate::contacts_strings as strings;
use crate::state::{AppState, NavSection};

/// One tray answer to a contact request or Inbox entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingTrayAction {
    Accept,
    Decline,
    SaveToVault,
    SaveAndGrant,
    Answer,
    JoinVault,
    OpenInBrowser,
    OpenInArxiph,
    Dismiss,
}

const ALL_ACTIONS: [PendingTrayAction; 9] = [
    PendingTrayAction::Accept,
    PendingTrayAction::Decline,
    PendingTrayAction::SaveToVault,
    PendingTrayAction::SaveAndGrant,
    PendingTrayAction::Answer,
    PendingTrayAction::JoinVault,
    PendingTrayAction::OpenInBrowser,
    PendingTrayAction::OpenInArxiph,
    PendingTrayAction::Dismiss,
];

/// Label of the action that opens the full app on an entry.
pub const OPEN_IN_ARXIPH: &str = "Open in Arxiph";

impl PendingTrayAction {
    /// Stable menu-id suffix.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Decline => "decline",
            Self::SaveToVault => "save",
            Self::SaveAndGrant => "save-grant",
            Self::Answer => "answer",
            Self::JoinVault => "join",
            Self::OpenInBrowser => "browser",
            Self::OpenInArxiph => "open",
            Self::Dismiss => "dismiss",
        }
    }

    /// Parse a [`Self::slug`].
    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        ALL_ACTIONS.into_iter().find(|a| a.slug() == slug)
    }

    /// Menu label (the Contacts / Inbox screens' own strings).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Accept => strings::REQ_ACCEPT,
            Self::Decline => strings::REQ_DECLINE,
            Self::SaveToVault => strings::INBOX_SAVE,
            Self::SaveAndGrant => strings::INBOX_SAVE_AND_GRANT,
            Self::Answer => strings::INBOX_ANSWER,
            Self::JoinVault => strings::INBOX_JOIN_VAULT,
            Self::OpenInBrowser => strings::INBOX_OPEN_BROWSER,
            Self::OpenInArxiph => OPEN_IN_ARXIPH,
            Self::Dismiss => strings::INBOX_DISMISS,
        }
    }
}

/// Opaque menu token for a contact or Inbox entry id.
#[must_use]
pub fn tray_token(id: &str) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"arxiph.tray.pending.v1\0");
    hasher.update(id.as_bytes());
    let bytes = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&bytes.as_bytes()[..8]);
    u64::from_be_bytes(first)
}

/// Menu-ready contact request or Inbox entry (names only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayPendingEntry {
    pub token: u64,
    pub label: String,
    pub actions: Vec<PendingTrayAction>,
}

fn contact_name(contact: &arxiph_store::contacts::ContactSummary) -> String {
    let nick = contact
        .nickname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let handle = contact
        .handle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(arxiph_core::handles::display_handle);
    match (nick, handle) {
        (Some(n), Some(h)) => format!("{n} ({h})"),
        (Some(n), None) => n.to_owned(),
        (None, Some(h)) => h,
        (None, None) => strings::UNNAMED_CONTACT.to_owned(),
    }
}

/// Contact requests listed in the tray (`ContactsViewState::requests`).
#[must_use]
pub fn contact_request_entries(contacts: &ContactsViewState) -> Vec<TrayPendingEntry> {
    contacts
        .requests
        .iter()
        .map(|r| TrayPendingEntry {
            token: tray_token(&r.contact.contact_id),
            label: format!(
                "{} wants to connect",
                super::agent_requests::clip(&contact_name(&r.contact), "Someone")
            ),
            actions: vec![
                PendingTrayAction::Accept,
                PendingTrayAction::Decline,
                PendingTrayAction::OpenInArxiph,
            ],
        })
        .collect()
}

fn is_listed_as_contact_request(contacts: &ContactsViewState, entry: &InboxEntry) -> bool {
    entry.kind == InboxEntryKind::ConnectRequest
        && contacts
            .requests
            .iter()
            .any(|r| r.contact.contact_id == entry.from.contact_id)
}

/// Inbox entries shown in the tray's Inbox section: every kind the Inbox shows, except connect
/// requests already listed under Contact requests.
fn tray_inbox(contacts: &ContactsViewState) -> impl Iterator<Item = &InboxEntry> {
    contacts
        .inbox
        .iter()
        .filter(|e| !is_listed_as_contact_request(contacts, e))
}

/// Actions for `entry`, mirroring the Inbox inspector. A Send whose link asked for a password
/// (`E7804` / `E7803`) only offers "Open in Arxiph": the tray never asks for a password.
#[must_use]
pub fn inbox_actions(contacts: &ContactsViewState, entry: &InboxEntry) -> Vec<PendingTrayAction> {
    use PendingTrayAction as A;
    match entry.kind {
        InboxEntryKind::ConnectRequest => vec![A::Accept, A::Decline, A::OpenInArxiph],
        InboxEntryKind::Item | InboxEntryKind::Send => {
            if contacts.inbox_password_entry_id.as_deref() == Some(entry.id.as_str()) {
                return vec![A::OpenInArxiph, A::Dismiss];
            }
            let is_file = contacts
                .inbox_preview
                .as_ref()
                .is_some_and(|p| p.entry_id == entry.id && p.kind == SendKind::File);
            if is_file {
                return vec![A::OpenInBrowser, A::OpenInArxiph, A::Dismiss];
            }
            let mut actions = Vec::with_capacity(4);
            if entry.for_agent {
                actions.push(A::SaveAndGrant);
            }
            actions.extend([A::SaveToVault, A::OpenInArxiph, A::Dismiss]);
            actions
        }
        InboxEntryKind::Request => vec![A::Answer, A::OpenInArxiph, A::Dismiss],
        InboxEntryKind::SharedVaultInvite => vec![A::JoinVault, A::OpenInArxiph, A::Dismiss],
        InboxEntryKind::Link => vec![A::OpenInBrowser, A::OpenInArxiph, A::Dismiss],
    }
}

fn inbox_label(entry: &InboxEntry) -> String {
    use super::agent_requests::clip;
    let from = clip(&contact_name(&entry.from), "Someone");
    let title = entry.title.as_deref().unwrap_or("");
    match entry.kind {
        InboxEntryKind::ConnectRequest => format!("{from} wants to connect"),
        InboxEntryKind::Item => format!("{from} sent {}", clip(title, "an item")),
        InboxEntryKind::Send if entry.for_agent => {
            format!("{from} sent {} for an agent", clip(title, "a Send"))
        }
        InboxEntryKind::Send => format!("{from} sent {}", clip(title, "a Send")),
        InboxEntryKind::Request => format!("{from} requests {}", clip(title, "an item")),
        InboxEntryKind::SharedVaultInvite => {
            format!("{from} invited you to {}", clip(title, "a shared vault"))
        }
        InboxEntryKind::Link => format!("{from} shared {}", clip(title, "a link")),
    }
}

/// Inbox entries listed in the tray.
#[must_use]
pub fn inbox_entries(contacts: &ContactsViewState) -> Vec<TrayPendingEntry> {
    tray_inbox(contacts)
        .map(|e| TrayPendingEntry {
            token: tray_token(&e.id),
            label: inbox_label(e),
            actions: inbox_actions(contacts, e),
        })
        .collect()
}

/// `(contact requests, inbox entries)` counts shown by the tray.
#[must_use]
pub fn pending_counts(contacts: &ContactsViewState) -> (usize, usize) {
    (contacts.requests.len(), tray_inbox(contacts).count())
}

fn require_unlocked(state: &mut AppState, tx: &mut Tx) -> bool {
    if state.session.is_unlocked() {
        return true;
    }
    super::tray::show_main_window(state, tx);
    false
}

/// Tray answer for the contact request with menu `token`. Same commands as the Contacts screen.
/// Returns `true` when a command was dispatched.
pub fn respond_contact_request(
    state: &mut AppState,
    token: u64,
    action: PendingTrayAction,
    tx: &mut Tx,
) -> bool {
    if !require_unlocked(state, tx) {
        return false;
    }
    let Some(contact_id) = state.unlocked().and_then(|u| {
        u.contacts
            .requests
            .iter()
            .find(|r| tray_token(&r.contact.contact_id) == token)
            .map(|r| r.contact.contact_id.clone())
    }) else {
        return false;
    };
    let cmd = match action {
        PendingTrayAction::Accept => ContactsCommand::AcceptRequest { contact_id },
        PendingTrayAction::Decline => ContactsCommand::DeclineRequest { contact_id },
        PendingTrayAction::OpenInArxiph => {
            if let Some(u) = state.unlocked_mut() {
                u.contacts.selected_contact_id = Some(contact_id);
            }
            state.select_nav(NavSection::Contacts);
            super::tray::show_main_window(state, tx);
            return false;
        }
        _ => return false,
    };
    tracing::info!(action = ?action, "contact request answered from tray");
    dispatch_contacts_command(state, cmd, tx);
    true
}

/// Tray answer for the Inbox entry with menu `token`. Same commands as the Inbox inspector;
/// saving never sends a password. Returns `true` when a command was dispatched.
pub fn respond_inbox_entry(
    state: &mut AppState,
    token: u64,
    action: PendingTrayAction,
    tx: &mut Tx,
) -> bool {
    if !require_unlocked(state, tx) {
        return false;
    }
    let Some((entry, allowed)) = state.unlocked().and_then(|u| {
        tray_inbox(&u.contacts)
            .find(|e| tray_token(&e.id) == token)
            .map(|e| (e.clone(), inbox_actions(&u.contacts, e)))
    }) else {
        return false;
    };
    if !allowed.contains(&action) {
        return false;
    }
    let entry_id = entry.id.clone();
    // The Inbox maps a link-password error (E7804 / E7803) to the selected entry.
    if let Some(u) = state.unlocked_mut() {
        u.contacts.selected_inbox_id = Some(entry_id.clone());
    }
    let cmd = match action {
        PendingTrayAction::Accept => ContactsCommand::AcceptRequest {
            contact_id: entry.from.contact_id.clone(),
        },
        PendingTrayAction::Decline => ContactsCommand::DeclineRequest {
            contact_id: entry.from.contact_id.clone(),
        },
        PendingTrayAction::SaveToVault | PendingTrayAction::SaveAndGrant => {
            ContactsCommand::SaveInboxEntry {
                entry_id,
                password: None,
                grant_to_agent: action == PendingTrayAction::SaveAndGrant,
            }
        }
        PendingTrayAction::Answer => ContactsCommand::AnswerInboxRequest { entry_id },
        PendingTrayAction::JoinVault => ContactsCommand::JoinInboxVault {
            entry_id,
            local_name: entry
                .title
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or("Shared Vault")
                .to_owned(),
        },
        PendingTrayAction::OpenInBrowser => ContactsCommand::OpenInboxInBrowser { entry_id },
        PendingTrayAction::Dismiss => ContactsCommand::DismissInboxEntry { entry_id },
        PendingTrayAction::OpenInArxiph => {
            state.select_nav(NavSection::ContactsInbox);
            super::tray::show_main_window(state, tx);
            return false;
        }
    };
    tracing::info!(action = ?action, kind = ?entry.kind, "inbox entry answered from tray");
    dispatch_contacts_command(state, cmd, tx);
    true
}
