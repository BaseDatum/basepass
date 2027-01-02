// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owned UI state, worker commands, and worker events for Handles, Contacts,
//! Inbox, Share-by-Handle, and Account Settings (§11.5.1).
//!
//! All sensitive buffers (`SecretString`, `SecretBytes`, `QrMatrix`, security-code
//! strings, and secure `TextEdit` fields) are zeroized on close/lock/drop, and all
//! `fmt::Debug` implementations redact handles, contact IDs, emails, URLs, codes,
//! intros, and note text.

use std::fmt;

use arxiph_core::handles::display_handle;
use arxiph_core::ids::ItemId;
use arxiph_crypto::secret::{REDACTED, SecretBytes, SecretString};
use arxiph_store::contacts::{
    AccountStatus, ConnectRequestSummary, ContactLinkInfo, ContactSummary, ContactsNotice,
    ContactsSnapshot, DeliveryRecord, EmailCodeStarted, HandleCheck, HandleDirectoryStatus,
    InboxEntry, InboxEntryKind, LookupView, MyHandleSummary, ReceivedSendPreview, ShareOutcome,
    ShareToContactRequest,
};
use arxiph_store::requests::CreateDataRequest;
use arxiph_store::sends::CreateSendRequest;
use arxiph_store::shared::VaultRole;
use rune::TextEdit;
use uuid::Uuid;
use zeroize::Zeroize as _;

use crate::contacts_strings as strings;

/// Off-UI-thread commands for Handles, Contacts, Inbox, and Share-by-Handle.
pub enum ContactsCommand {
    Refresh,
    RefreshAccount,
    SignInPasskey,
    SignUpPasskey,
    StartEmailSignIn {
        email: String,
    },
    VerifyEmailCode {
        code: SecretString,
    },
    /// Drop the sent code ("Use a different email"): forgets it on this device.
    CancelEmailSignIn,
    SignOut,
    CheckHandle {
        input: String,
    },
    ClaimHandle {
        input: String,
    },
    ChangeHandle {
        input: String,
    },
    ReleaseHandle,
    LoadContactLink,
    ResetContactLink,
    DeleteContactLink,
    ResetContactIdentity,
    LookupHandle {
        input: String,
    },
    /// Resolve the share modal's typed `@handle` through the directory (verified proofs) so
    /// the modal shows who it is before sending; answered by
    /// [`ContactsEvent::ShareRecipientResolved`].
    ResolveShareRecipient {
        input: String,
    },
    OpenContactLink {
        url: SecretString,
    },
    ConnectLookup {
        lookup_id: u64,
        intro: Option<String>,
    },
    /// Explicitly connect to the new owner of a handle whose ownership changed
    /// (`LookupStatus::OwnerChanged`) after the user confirmed the 60-digit security code.
    ConnectOwnerChangedLookup {
        lookup_id: u64,
        confirmed_security_code: String,
        intro: Option<String>,
    },
    ShowLanOffer,
    SubmitContactPayload {
        payload: SecretBytes,
    },
    AcceptRequest {
        contact_id: String,
    },
    DeclineRequest {
        contact_id: String,
    },
    BlockContact {
        contact_id: String,
    },
    UnblockContact {
        contact_id: String,
    },
    RemoveContact {
        contact_id: String,
    },
    SetNickname {
        contact_id: String,
        nickname: Option<String>,
    },
    LoadSecurityCode {
        contact_id: String,
    },
    MarkVerified {
        contact_id: String,
        scanned_qr: Option<SecretString>,
    },
    AcknowledgeKeyChange {
        contact_id: String,
    },
    Share {
        request: Box<ShareToContactRequest>,
    },
    /// Uses `ContactsWorkerState::recent_urls[delivery_id]` with `ShareService::resend`; when the
    /// URL is gone (app restarted, lock wiped it) pushes
    /// `Error { message: DELIVERY_RESEND_UNAVAILABLE }`.
    Resend {
        delivery_id: Uuid,
    },
    PreviewInboxEntry {
        entry_id: String,
        password: Option<SecretString>,
    },
    SaveInboxEntry {
        entry_id: String,
        password: Option<SecretString>,
        grant_to_agent: bool,
    },
    AnswerInboxRequest {
        entry_id: String,
    },
    JoinInboxVault {
        entry_id: String,
        local_name: String,
    },
    OpenInboxInBrowser {
        entry_id: String,
    },
    DismissInboxEntry {
        entry_id: String,
    },
    CheckDirectoryNow,
    ClearDirectoryAlarm,
}

impl fmt::Debug for ContactsCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refresh => f.write_str("Refresh"),
            Self::RefreshAccount => f.write_str("RefreshAccount"),
            Self::SignInPasskey => f.write_str("SignInPasskey"),
            Self::SignUpPasskey => f.write_str("SignUpPasskey"),
            Self::StartEmailSignIn { .. } => f
                .debug_struct("StartEmailSignIn")
                .field("email", &REDACTED)
                .finish(),
            Self::VerifyEmailCode { .. } => f
                .debug_struct("VerifyEmailCode")
                .field("code", &REDACTED)
                .finish(),
            Self::CancelEmailSignIn => f.write_str("CancelEmailSignIn"),
            Self::SignOut => f.write_str("SignOut"),
            Self::CheckHandle { .. } => f
                .debug_struct("CheckHandle")
                .field("input", &REDACTED)
                .finish(),
            Self::ClaimHandle { .. } => f
                .debug_struct("ClaimHandle")
                .field("input", &REDACTED)
                .finish(),
            Self::ChangeHandle { .. } => f
                .debug_struct("ChangeHandle")
                .field("input", &REDACTED)
                .finish(),
            Self::ReleaseHandle => f.write_str("ReleaseHandle"),
            Self::LoadContactLink => f.write_str("LoadContactLink"),
            Self::ResetContactLink => f.write_str("ResetContactLink"),
            Self::DeleteContactLink => f.write_str("DeleteContactLink"),
            Self::ResetContactIdentity => f.write_str("ResetContactIdentity"),
            Self::LookupHandle { .. } => f
                .debug_struct("LookupHandle")
                .field("input", &REDACTED)
                .finish(),
            Self::ResolveShareRecipient { .. } => f
                .debug_struct("ResolveShareRecipient")
                .field("input", &REDACTED)
                .finish(),
            Self::OpenContactLink { .. } => f
                .debug_struct("OpenContactLink")
                .field("url", &REDACTED)
                .finish(),
            Self::ConnectLookup { lookup_id, intro } => f
                .debug_struct("ConnectLookup")
                .field("lookup_id", lookup_id)
                .field("has_intro", &intro.is_some())
                .finish(),
            Self::ConnectOwnerChangedLookup {
                lookup_id, intro, ..
            } => f
                .debug_struct("ConnectOwnerChangedLookup")
                .field("lookup_id", lookup_id)
                .field("confirmed_security_code", &REDACTED)
                .field("has_intro", &intro.is_some())
                .finish(),
            Self::ShowLanOffer => f.write_str("ShowLanOffer"),
            Self::SubmitContactPayload { .. } => f
                .debug_struct("SubmitContactPayload")
                .field("payload", &REDACTED)
                .finish(),
            Self::AcceptRequest { .. } => f.write_str("AcceptRequest"),
            Self::DeclineRequest { .. } => f.write_str("DeclineRequest"),
            Self::BlockContact { .. } => f.write_str("BlockContact"),
            Self::UnblockContact { .. } => f.write_str("UnblockContact"),
            Self::RemoveContact { .. } => f.write_str("RemoveContact"),
            Self::SetNickname { nickname, .. } => f
                .debug_struct("SetNickname")
                .field("has_nickname", &nickname.is_some())
                .finish(),
            Self::LoadSecurityCode { .. } => f.write_str("LoadSecurityCode"),
            Self::MarkVerified { scanned_qr, .. } => f
                .debug_struct("MarkVerified")
                .field("has_scanned_qr", &scanned_qr.is_some())
                .finish(),
            Self::AcknowledgeKeyChange { .. } => f.write_str("AcknowledgeKeyChange"),
            Self::Share { .. } => f.write_str("Share"),
            Self::Resend { delivery_id } => f
                .debug_struct("Resend")
                .field("delivery_id", delivery_id)
                .finish(),
            Self::PreviewInboxEntry { password, .. } => f
                .debug_struct("PreviewInboxEntry")
                .field("has_password", &password.is_some())
                .finish(),
            Self::SaveInboxEntry {
                password,
                grant_to_agent,
                ..
            } => f
                .debug_struct("SaveInboxEntry")
                .field("has_password", &password.is_some())
                .field("grant_to_agent", grant_to_agent)
                .finish(),
            Self::AnswerInboxRequest { .. } => f.write_str("AnswerInboxRequest"),
            Self::JoinInboxVault { .. } => f.write_str("JoinInboxVault"),
            Self::OpenInboxInBrowser { .. } => f.write_str("OpenInboxInBrowser"),
            Self::DismissInboxEntry { .. } => f.write_str("DismissInboxEntry"),
            Self::CheckDirectoryNow => f.write_str("CheckDirectoryNow"),
            Self::ClearDirectoryAlarm => f.write_str("ClearDirectoryAlarm"),
        }
    }
}

/// Off-UI-thread events delivered back to `AppState` for Handles, Contacts, and Inbox.
pub enum ContactsEvent {
    Loaded(Box<ContactsSnapshot>),
    AccountUpdated(AccountStatus),
    /// This device's hosted-auth session changed outside a sign-in command (Private Base
    /// `on_auth_state_change`): updates only `signed_in` and `email`.
    AccountSessionChanged {
        signed_in: bool,
        email: Option<String>,
    },
    /// An automatic directory check started (after unlock, sign-in or a claim); the next
    /// [`Self::DirectoryStatus`] ends it.
    DirectoryChecking,
    EmailCodeSent {
        email_hint: String,
        started: EmailCodeStarted,
    },
    /// After unlock: a code sent before the app was backgrounded, locked, or ended is still
    /// waiting (`expired`: it ran out meanwhile and was dropped; only "Send a new code" works).
    EmailSignInRestored {
        email: String,
        started: EmailCodeStarted,
        expired: bool,
    },
    /// The sent code ran out (checked before verifying, or Private Base `E8205`).
    EmailCodeExpired,
    HandleChecked {
        input: String,
        result: HandleCheck,
    },
    MyHandleUpdated(Option<MyHandleSummary>),
    ContactLinkUpdated(Option<ContactLinkInfo>),
    LookupReady(Box<LookupView>),
    ShareRecipientResolved {
        input: String,
        view: Box<LookupView>,
    },
    LanOfferReady {
        payload: SecretString,
    },
    ContactUpdated(ContactSummary),
    ContactRemoved {
        contact_id: String,
    },
    SecurityCodeLoaded {
        contact_id: String,
        digits: String,
        qr_payload: SecretString,
    },
    Shared(Box<ShareOutcome>),
    InboxPreview(Box<ReceivedSendPreview>),
    InboxSaved {
        entry_id: String,
        item_id: ItemId,
        grant_to_agent: bool,
    },
    InboxRequestUrl {
        entry_id: String,
        url: SecretString,
    },
    Notice(ContactsNotice),
    DirectoryStatus(HandleDirectoryStatus),
    /// `message` is the user-facing text; `code` is the Private Base error code when the
    /// failure came from Private Base (`6219` key changed, `7803`/`7804` link password), so the
    /// UI routes on the code, never on the message text.
    Error {
        message: String,
        code: Option<u32>,
    },
}

impl fmt::Debug for ContactsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Loaded(snap) => f
                .debug_struct("Loaded")
                .field("contacts", &snap.contacts.len())
                .field("requests", &snap.requests.len())
                .field("inbox", &snap.inbox.len())
                .field("deliveries", &snap.deliveries.len())
                .field("has_handle", &snap.my_handle.is_some())
                .field("has_link", &snap.link.is_some())
                .finish(),
            Self::AccountUpdated(status) => f.debug_tuple("AccountUpdated").field(status).finish(),
            Self::AccountSessionChanged { signed_in, email } => f
                .debug_struct("AccountSessionChanged")
                .field("signed_in", signed_in)
                .field("has_email", &email.is_some())
                .finish(),
            Self::DirectoryChecking => f.write_str("DirectoryChecking"),
            Self::EmailCodeSent { started, .. } => f
                .debug_struct("EmailCodeSent")
                .field("email_hint", &REDACTED)
                .field("expires_at_unix_secs", &started.expires_at_unix_secs)
                .field("resend_after_secs", &started.resend_after_secs)
                .finish(),
            Self::EmailSignInRestored {
                started, expired, ..
            } => f
                .debug_struct("EmailSignInRestored")
                .field("email", &REDACTED)
                .field("expires_at_unix_secs", &started.expires_at_unix_secs)
                .field("expired", expired)
                .finish(),
            Self::EmailCodeExpired => f.write_str("EmailCodeExpired"),
            Self::HandleChecked { result, .. } => f
                .debug_struct("HandleChecked")
                .field("input", &REDACTED)
                .field("result", result)
                .finish(),
            Self::MyHandleUpdated(handle) => f
                .debug_struct("MyHandleUpdated")
                .field("has_handle", &handle.is_some())
                .finish(),
            Self::ContactLinkUpdated(link) => f
                .debug_struct("ContactLinkUpdated")
                .field("has_link", &link.is_some())
                .finish(),
            Self::ShareRecipientResolved { view, .. } => f
                .debug_struct("ShareRecipientResolved")
                .field("input", &REDACTED)
                .field("status", &view.status)
                .finish(),
            Self::LookupReady(view) => f
                .debug_struct("LookupReady")
                .field("lookup_id", &view.lookup_id)
                .field("status", &view.status)
                .field("for_agent", &view.for_agent)
                .field("from_link", &view.from_link)
                .finish(),
            Self::LanOfferReady { .. } => f
                .debug_struct("LanOfferReady")
                .field("payload", &REDACTED)
                .finish(),
            Self::ContactUpdated(contact) => f
                .debug_struct("ContactUpdated")
                .field("status", &contact.status)
                .field("trust", &contact.trust)
                .finish(),
            Self::ContactRemoved { .. } => f.write_str("ContactRemoved"),
            Self::SecurityCodeLoaded { .. } => f.write_str("SecurityCodeLoaded"),
            Self::Shared(outcome) => f
                .debug_struct("Shared")
                .field("delivery_id", &outcome.delivery.id)
                .field("kind", &outcome.delivery.kind)
                .field("state", &outcome.delivery.state)
                .field("for_agent", &outcome.delivery.for_agent)
                .finish(),
            Self::InboxPreview(preview) => f
                .debug_struct("InboxPreview")
                .field("kind", &preview.kind)
                .field("has_secret", &preview.has_secret)
                .field("has_notes", &preview.has_notes)
                .field("for_agent", &preview.for_agent)
                .finish(),
            Self::InboxSaved {
                item_id,
                grant_to_agent,
                ..
            } => f
                .debug_struct("InboxSaved")
                .field("item_id", item_id)
                .field("grant_to_agent", grant_to_agent)
                .finish(),
            Self::InboxRequestUrl { .. } => f.write_str("InboxRequestUrl"),
            Self::Notice(notice) => {
                let kind = match notice {
                    ContactsNotice::RequestReceived { .. } => "RequestReceived",
                    ContactsNotice::RequestAccepted { .. } => "RequestAccepted",
                    ContactsNotice::KeyRotated { .. } => "KeyRotated",
                    ContactsNotice::KeyChanged { .. } => "KeyChanged",
                    ContactsNotice::RemovedByThem { .. } => "RemovedByThem",
                    ContactsNotice::DeliveryReceived { .. } => "DeliveryReceived",
                    ContactsNotice::RequestExpired { .. } => "RequestExpired",
                    ContactsNotice::DirectoryAlarm { .. } => "DirectoryAlarm",
                };
                f.debug_struct("Notice").field("kind", &kind).finish()
            }
            Self::DirectoryStatus(status) => {
                f.debug_tuple("DirectoryStatus").field(status).finish()
            }
            Self::Error { message, code } => f
                .debug_struct("Error")
                .field("message", message)
                .field("code", code)
                .finish(),
        }
    }
}

/// View-layer representation of a handle availability check result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleCheckView {
    Available,
    Taken,
    Unavailable,
    Invalid { message: String },
}

impl From<HandleCheck> for HandleCheckView {
    fn from(value: HandleCheck) -> Self {
        match value {
            HandleCheck::Available => Self::Available,
            HandleCheck::Taken => Self::Taken,
            HandleCheck::Unavailable => Self::Unavailable,
            HandleCheck::Invalid { message } => Self::Invalid { message },
        }
    }
}

/// Shared handle claim/change/release form state (used in Settings › Account and Onboarding).
pub struct HandleClaimForm {
    pub input_edit: TextEdit,
    pub checked: Option<(String, HandleCheckView)>,
    pub checking: bool,
    pub claiming: bool,
    pub confirm_change_open: bool,
    pub confirm_release_open: bool,
    pub error_message: Option<String>,
}

impl Default for HandleClaimForm {
    fn default() -> Self {
        Self {
            input_edit: TextEdit::new(String::new()),
            checked: None,
            checking: false,
            claiming: false,
            confirm_change_open: false,
            confirm_release_open: false,
            error_message: None,
        }
    }
}

impl HandleClaimForm {
    /// Wipe form buffers and close confirmations.
    pub fn clear_and_zeroize(&mut self) {
        self.input_edit.replace_text(String::new());
        self.checked = None;
        self.checking = false;
        self.claiming = false;
        self.confirm_change_open = false;
        self.confirm_release_open = false;
        self.error_message = None;
    }
}

impl Drop for HandleClaimForm {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for HandleClaimForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandleClaimForm")
            .field("has_input", &!self.input_edit.text.is_empty())
            .field("has_checked", &self.checked.is_some())
            .field("checking", &self.checking)
            .field("claiming", &self.claiming)
            .field("confirm_change_open", &self.confirm_change_open)
            .field("confirm_release_open", &self.confirm_release_open)
            .field("has_error", &self.error_message.is_some())
            .finish()
    }
}

/// Non-secret summary of the item, Send, Shared Vault, or Request being shared in the share modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareSubjectView {
    Item { item_id: ItemId, title: String },
    CreatedSend { send_id: Uuid, title: String },
    SharedVault { share_id: String, name: String },
    CreatedRequest { request_id: Uuid, title: String },
    NewRequest { title: String },
}

/// Owned modal state for the unified "Share with a contact" dialog (`share-contact/modal`).
pub struct ShareModalState {
    pub subject: ShareSubjectView,
    pub recipient_edit: TextEdit,
    pub selected_contact_id: Option<String>,
    pub message_edit: TextEdit,
    pub role: VaultRole,
    pub busy: bool,
    pub error_message: Option<String>,
    pub done_message: Option<String>,
    pub pending_url: Option<SecretString>,
    pub pending_new_send: Option<Box<CreateSendRequest>>,
    pub pending_new_request: Option<Box<CreateDataRequest>>,
    /// Item filter shown when the modal was opened from a contact (no subject chosen by the
    /// caller): lists shareable items so the user picks what to share explicitly.
    pub item_picker: Option<TextEdit>,
    /// Directory lookup of the typed `@handle` (canonical handle, verified view), shown before
    /// sending so the user sees who the handle resolves to. Stale once the input changes.
    pub resolved: Option<(String, LookupView)>,
    /// A [`ContactsCommand::ResolveShareRecipient`] is in flight.
    pub resolving: bool,
}

impl ShareModalState {
    /// Wipe all sensitive draft buffers and pending payloads.
    pub fn clear_and_zeroize(&mut self) {
        self.recipient_edit.replace_text(String::new());
        self.selected_contact_id = None;
        self.message_edit.replace_text(String::new());
        self.busy = false;
        self.error_message = None;
        self.done_message = None;
        self.pending_url = None;
        self.pending_new_send = None;
        self.pending_new_request = None;
        self.item_picker = None;
        self.resolved = None;
        self.resolving = false;
    }
}

impl Drop for ShareModalState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for ShareModalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareModalState")
            .field("subject", &self.subject)
            .field("has_selected_contact", &self.selected_contact_id.is_some())
            .field("role", &self.role)
            .field("busy", &self.busy)
            .field("has_error", &self.error_message.is_some())
            .field("has_done", &self.done_message.is_some())
            .field("has_pending_url", &self.pending_url.is_some())
            .field("has_pending_new_send", &self.pending_new_send.is_some())
            .field(
                "has_pending_new_request",
                &self.pending_new_request.is_some(),
            )
            .field("has_resolved", &self.resolved.is_some())
            .field("resolving", &self.resolving)
            .finish()
    }
}

/// Owned UI state for Handles, Contacts, Inbox, Share-by-Handle, and Account Settings.
pub struct ContactsViewState {
    pub loaded: bool,
    pub account: AccountStatus,
    pub my_handle: Option<MyHandleSummary>,
    pub contact_link: Option<ContactLinkInfo>,
    pub directory: HandleDirectoryStatus,
    /// A directory check is running (manual "Check now" or automatic).
    pub directory_checking: bool,
    pub contacts: Vec<ContactSummary>,
    pub requests: Vec<ConnectRequestSummary>,
    pub inbox: Vec<InboxEntry>,
    pub deliveries: Vec<DeliveryRecord>,
    pub selected_contact_id: Option<String>,
    pub selected_inbox_id: Option<String>,
    pub filter_edit: TextEdit,
    pub add_modal_open: bool,
    pub add_input_edit: TextEdit,
    pub add_intro_edit: TextEdit,
    pub add_busy: bool,
    /// User explicitly confirmed the 60-digit security code for an `OwnerChanged` lookup.
    pub add_owner_changed_confirmed: bool,
    pub lookup: Option<LookupView>,
    pub lan_offer: Option<SecretString>,
    pub lan_offer_matrix: Option<arxiph_core::qr::QrMatrix>,
    pub scanning: bool,
    pub verify_contact_id: Option<String>,
    pub verify_digits: Option<String>,
    pub verify_qr: Option<SecretString>,
    pub verify_qr_matrix: Option<arxiph_core::qr::QrMatrix>,
    pub verify_paste_edit: TextEdit,
    pub verify_confirm_open: bool,
    pub key_changed_contact_id: Option<String>,
    pub confirm_remove_contact_id: Option<String>,
    pub confirm_block_contact_id: Option<String>,
    pub rename_contact_id: Option<String>,
    pub rename_edit: TextEdit,
    pub share_modal: Option<ShareModalState>,
    pub inbox_preview: Option<ReceivedSendPreview>,
    pub inbox_password_edit: TextEdit,
    /// Inbox entry whose Send link asked for a password (`E7804`, or `E7803` wrong password)
    /// before any preview existed; the Inbox inspector shows the password field for it.
    pub inbox_password_entry_id: Option<String>,
    pub handle_form: HandleClaimForm,
    pub email_edit: TextEdit,
    pub email_code_edit: TextEdit,
    /// A code was sent to `email_edit`: the card shows the code-entry step.
    pub email_code: Option<EmailCodeStarted>,
    /// The sent code ran out: only "Send a new code" and "Use a different email" work.
    pub email_code_expired: bool,
    pub link_matrix: Option<arxiph_core::qr::QrMatrix>,
    pub confirm_identity_reset_open: bool,
    pub busy: bool,
    pub error_message: Option<String>,
}

impl Default for ContactsViewState {
    fn default() -> Self {
        Self {
            loaded: false,
            account: AccountStatus::default(),
            my_handle: None,
            contact_link: None,
            directory: HandleDirectoryStatus::default(),
            directory_checking: false,
            contacts: Vec::new(),
            requests: Vec::new(),
            inbox: Vec::new(),
            deliveries: Vec::new(),
            selected_contact_id: None,
            selected_inbox_id: None,
            filter_edit: TextEdit::new(String::new()),
            add_modal_open: false,
            add_input_edit: TextEdit::new(String::new()),
            add_intro_edit: TextEdit::new(String::new()),
            add_busy: false,
            add_owner_changed_confirmed: false,
            lookup: None,
            lan_offer: None,
            lan_offer_matrix: None,
            scanning: false,
            verify_contact_id: None,
            verify_digits: None,
            verify_qr: None,
            verify_qr_matrix: None,
            verify_paste_edit: TextEdit::new(String::new()).secure(),
            verify_confirm_open: false,
            key_changed_contact_id: None,
            confirm_remove_contact_id: None,
            confirm_block_contact_id: None,
            rename_contact_id: None,
            rename_edit: TextEdit::new(String::new()),
            share_modal: None,
            inbox_preview: None,
            inbox_password_edit: TextEdit::new(String::new()).secure(),
            inbox_password_entry_id: None,
            handle_form: HandleClaimForm::default(),
            email_edit: TextEdit::new(String::new()),
            // Plain, not secure: OS AutoFill treats a secure field as a password field.
            email_code_edit: TextEdit::new(String::new()),
            email_code: None,
            email_code_expired: false,
            link_matrix: None,
            confirm_identity_reset_open: false,
            busy: false,
            error_message: None,
        }
    }
}

impl ContactsViewState {
    /// Number of incoming connect requests awaiting user action.
    #[must_use]
    pub fn pending_request_count(&self) -> usize {
        self.requests.len()
    }

    /// Number of unhandled Inbox entries excluding incoming connect requests.
    #[must_use]
    pub fn inbox_badge_count(&self) -> usize {
        self.inbox
            .iter()
            .filter(|entry| entry.kind != InboxEntryKind::ConnectRequest)
            .count()
    }

    /// Borrow the currently selected contact summary, if any.
    #[must_use]
    pub fn selected_contact(&self) -> Option<&ContactSummary> {
        let id = self.selected_contact_id.as_deref()?;
        self.contacts.iter().find(|c| c.contact_id == id)
    }

    /// Resolve a contact's display name or fall back to [`strings::UNNAMED_CONTACT`].
    #[must_use]
    pub fn contact_name(&self, contact_id: &str) -> String {
        if let Some(contact) = self.contacts.iter().find(|c| c.contact_id == contact_id) {
            return contact.display_name();
        }
        if let Some(req) = self
            .requests
            .iter()
            .find(|r| r.contact.contact_id == contact_id)
        {
            return req.contact.display_name();
        }
        if let Some(entry) = self.inbox.iter().find(|e| e.from.contact_id == contact_id) {
            return entry.from.display_name();
        }
        strings::UNNAMED_CONTACT.to_owned()
    }

    /// Return contacts matching `filter_edit` over display name, nickname, or handle.
    #[must_use]
    pub fn filtered_contacts(&self) -> Vec<&ContactSummary> {
        let needle = self.filter_edit.text.trim().to_lowercase();
        if needle.is_empty() {
            return self.contacts.iter().collect();
        }
        self.contacts
            .iter()
            .filter(|c| {
                if c.display_name().to_lowercase().contains(&needle) {
                    return true;
                }
                if let Some(nick) = &c.nickname
                    && nick.to_lowercase().contains(&needle)
                {
                    return true;
                }
                if let Some(handle) = &c.handle {
                    let lower = handle.to_ascii_lowercase();
                    if lower.contains(&needle) || display_handle(&lower).contains(&needle) {
                        return true;
                    }
                }
                false
            })
            .collect()
    }

    /// Returns `true` when any contacts, share, verification, or confirmation modal is open.
    #[must_use]
    pub fn any_modal_open(&self) -> bool {
        self.add_modal_open
            || self.lan_offer.is_some()
            || self.verify_contact_id.is_some()
            || self.verify_confirm_open
            || self.key_changed_contact_id.is_some()
            || self.confirm_remove_contact_id.is_some()
            || self.confirm_block_contact_id.is_some()
            || self.rename_contact_id.is_some()
            || self.share_modal.is_some()
            || self.inbox_preview.is_some()
            || self.handle_form.confirm_change_open
            || self.handle_form.confirm_release_open
            || self.confirm_identity_reset_open
    }

    /// Close every contacts/share/account modal and wipe transient secret buffers.
    pub fn reset_modals(&mut self) {
        self.add_modal_open = false;
        self.add_input_edit.replace_text(String::new());
        self.add_intro_edit.replace_text(String::new());
        self.add_busy = false;
        self.add_owner_changed_confirmed = false;
        self.lookup = None;
        self.lan_offer = None;
        self.lan_offer_matrix = None;
        self.scanning = false;
        self.verify_contact_id = None;
        if let Some(mut digits) = self.verify_digits.take() {
            digits.zeroize();
        }
        self.verify_qr = None;
        self.verify_qr_matrix = None;
        self.verify_paste_edit.replace_text(String::new());
        self.verify_confirm_open = false;
        self.key_changed_contact_id = None;
        self.confirm_remove_contact_id = None;
        self.confirm_block_contact_id = None;
        self.rename_contact_id = None;
        self.rename_edit.replace_text(String::new());
        if let Some(mut modal) = self.share_modal.take() {
            modal.clear_and_zeroize();
        }
        self.inbox_preview = None;
        self.inbox_password_edit.replace_text(String::new());
        self.inbox_password_entry_id = None;
        self.handle_form.confirm_change_open = false;
        self.handle_form.confirm_release_open = false;
        self.confirm_identity_reset_open = false;
    }

    /// Clear all contacts, handle, account, inbox, and delivery state and zeroize secrets.
    pub fn clear_and_zeroize(&mut self) {
        self.reset_modals();
        self.loaded = false;
        self.account = AccountStatus::default();
        self.my_handle = None;
        self.contact_link = None;
        self.directory = HandleDirectoryStatus::default();
        self.directory_checking = false;
        self.contacts.clear();
        self.requests.clear();
        self.inbox.clear();
        self.deliveries.clear();
        self.selected_contact_id = None;
        self.selected_inbox_id = None;
        self.filter_edit.replace_text(String::new());
        self.handle_form.clear_and_zeroize();
        self.email_edit.replace_text(String::new());
        self.clear_email_code();
        self.link_matrix = None;
        self.busy = false;
        self.error_message = None;
    }

    /// Leave the code-entry step (the email stays in `email_edit`).
    pub fn clear_email_code(&mut self) {
        self.email_code_edit.replace_text(String::new());
        self.email_code = None;
        self.email_code_expired = false;
    }

    /// Enter the code-entry step for a code just sent (or restored) to `email_edit`.
    pub fn show_email_code(&mut self, started: EmailCodeStarted, expired: bool) {
        self.email_code_edit.replace_text(String::new());
        self.email_code = Some(started);
        self.email_code_expired = expired;
    }
}

/// Number of digits in a Private Base email sign-in code.
pub const EMAIL_CODE_LEN: usize = 6;

/// The sign-in code in `text` (pasted), or `None` when `text` is not just a code.
///
/// Accepts exactly six ASCII digits, optionally grouped by spaces or hyphens (`123 456`,
/// `123-456`); anything else (words, links, longer numbers) is rejected.
#[must_use]
pub fn parse_email_code(text: &str) -> Option<String> {
    let trimmed = text.trim();
    // Six digits plus at most one separator between each pair.
    if trimmed.len() > EMAIL_CODE_LEN * 2 - 1 {
        return None;
    }
    let mut code = String::with_capacity(EMAIL_CODE_LEN);
    let mut prev_sep = true;
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            code.push(ch);
            prev_sep = false;
        } else if (ch == ' ' || ch == '-') && !prev_sep {
            prev_sep = true;
        } else {
            code.zeroize();
            return None;
        }
    }
    if code.len() == EMAIL_CODE_LEN && !prev_sep {
        Some(code)
    } else {
        code.zeroize();
        None
    }
}

impl Drop for ContactsViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for ContactsViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactsViewState")
            .field("loaded", &self.loaded)
            .field("signed_in", &self.account.signed_in)
            .field("has_handle", &self.my_handle.is_some())
            .field("has_contact_link", &self.contact_link.is_some())
            .field("has_directory_alarm", &self.directory.alarm.is_some())
            .field("contacts_len", &self.contacts.len())
            .field("requests_len", &self.requests.len())
            .field("inbox_len", &self.inbox.len())
            .field("deliveries_len", &self.deliveries.len())
            .field("has_selected_contact", &self.selected_contact_id.is_some())
            .field("has_selected_inbox", &self.selected_inbox_id.is_some())
            .field("add_modal_open", &self.add_modal_open)
            .field("add_busy", &self.add_busy)
            .field(
                "add_owner_changed_confirmed",
                &self.add_owner_changed_confirmed,
            )
            .field("has_lookup", &self.lookup.is_some())
            .field("has_lan_offer", &self.lan_offer.is_some())
            .field("scanning", &self.scanning)
            .field("verify_open", &self.verify_contact_id.is_some())
            .field("verify_confirm_open", &self.verify_confirm_open)
            .field("key_changed_open", &self.key_changed_contact_id.is_some())
            .field(
                "confirm_remove_open",
                &self.confirm_remove_contact_id.is_some(),
            )
            .field(
                "confirm_block_open",
                &self.confirm_block_contact_id.is_some(),
            )
            .field("rename_open", &self.rename_contact_id.is_some())
            .field("share_modal_open", &self.share_modal.is_some())
            .field("inbox_preview_open", &self.inbox_preview.is_some())
            .field("has_email_code", &self.email_code.is_some())
            .field(
                "confirm_identity_reset_open",
                &self.confirm_identity_reset_open,
            )
            .field("busy", &self.busy)
            .field("has_error", &self.error_message.is_some())
            .finish()
    }
}
