// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Frozen store types for Arxiph handles, contacts, inbox, and share-by-handle (§11.3.1).
//!
//! All [`fmt::Debug`] implementations redact handles, contact ids, nicknames, security codes,
//! intro/message text, OTP ids, titles, and access-granting URLs.

use std::fmt;

use arxiph_core::handles::{DeliveryKind, display_handle};
use arxiph_crypto::secret::{REDACTED, SecretString, redacted_opt};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::requests::CreateDataRequest;
use crate::sends::{CreateSendRequest, SendKind};
use crate::shared::VaultRole;

pub use privatebase::{ContactId, ContactStateKind, HandlesAlarm, ResolvedStatus, Verification};

/// Synced CRDT table storing user-assigned nicknames for contacts.
pub const CONTACT_LABELS_TABLE: &str = "contact_labels";
/// Synced CRDT table recording deliveries shared with contacts.
pub const CONTACT_DELIVERIES_TABLE: &str = "contact_deliveries";
/// Maximum character length for a contact nickname.
pub const NICKNAME_MAX_CHARS: usize = 64;
/// Default expiry duration (7 days in seconds) for an item copied into a one-time Send.
pub const ITEM_SHARE_EXPIRY_SECS: u64 = 7 * 86_400;
/// Default maximum open count for an item copied into a one-time Send.
pub const ITEM_SHARE_MAX_OPENS: u32 = 5;

/// Verification / trust status of a contact's pinned identity key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Unverified,
    Verified,
    KeyChanged,
}

impl From<Verification> for TrustState {
    fn from(verification: Verification) -> Self {
        match verification {
            Verification::Unverified => Self::Unverified,
            Verification::Verified => Self::Verified,
            Verification::KeyChanged => Self::KeyChanged,
        }
    }
}

/// Lifecycle state of a contact in Arxiph's contact list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactStatus {
    WaitingForThem,
    WantsToConnect,
    Connected,
    Declined,
    Blocked,
    Removed,
}

impl From<ContactStateKind> for ContactStatus {
    fn from(state: ContactStateKind) -> Self {
        match state {
            ContactStateKind::OutgoingRequest => Self::WaitingForThem,
            ContactStateKind::IncomingRequest => Self::WantsToConnect,
            ContactStateKind::Accepted => Self::Connected,
            ContactStateKind::Declined => Self::Declined,
            ContactStateKind::Blocked => Self::Blocked,
            ContactStateKind::Removed => Self::Removed,
        }
    }
}

/// Summary of one contact combining Private Base's pinned contact record with Arxiph's nickname.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactSummary {
    pub contact_id: String,
    pub handle: Option<String>,
    pub handle_checked: bool,
    pub nickname: Option<String>,
    pub status: ContactStatus,
    pub trust: TrustState,
    pub provenance: String,
    pub created_at_unix_secs: u64,
}

impl ContactSummary {
    /// Display name: user-set nickname, else `@handle`, else `"Unnamed contact"`.
    #[must_use]
    pub fn display_name(&self) -> String {
        if let Some(nick) = self
            .nickname
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return nick.to_owned();
        }
        if let Some(handle) = self
            .handle
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return display_handle(handle);
        }
        "Unnamed contact".to_owned()
    }

    /// Returns `true` when Private Base accepts deliveries to this contact (immediately or queued).
    #[must_use]
    pub const fn can_receive(&self) -> bool {
        matches!(
            self.status,
            ContactStatus::Connected | ContactStatus::WaitingForThem
        )
    }
}

impl fmt::Debug for ContactSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactSummary")
            .field("contact_id", &REDACTED)
            .field("handle", &redacted_opt(&self.handle))
            .field("handle_checked", &self.handle_checked)
            .field("nickname", &redacted_opt(&self.nickname))
            .field("status", &self.status)
            .field("trust", &self.trust)
            .field("provenance", &self.provenance)
            .field("created_at_unix_secs", &self.created_at_unix_secs)
            .finish()
    }
}

/// Incoming connect request waiting for acceptance, decline, or block.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectRequestSummary {
    pub contact: ContactSummary,
    pub intro: Option<String>,
    pub security_code: String,
    pub received_at_unix_secs: u64,
}

impl fmt::Debug for ConnectRequestSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectRequestSummary")
            .field("contact", &self.contact)
            .field("intro", &redacted_opt(&self.intro))
            .field("security_code", &REDACTED)
            .field("received_at_unix_secs", &self.received_at_unix_secs)
            .finish()
    }
}

/// Classification of a verified handle or contact-link lookup against local contacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupStatus {
    New,
    KnownContact,
    Rotated,
    KeyChanged,
    OwnerChanged,
    Unavailable,
}

impl From<ResolvedStatus> for LookupStatus {
    fn from(status: ResolvedStatus) -> Self {
        match status {
            ResolvedStatus::New => Self::New,
            ResolvedStatus::KnownContact => Self::KnownContact,
            ResolvedStatus::Rotated => Self::Rotated,
            ResolvedStatus::KeyChanged => Self::KeyChanged,
            ResolvedStatus::OwnerChanged => Self::OwnerChanged,
            ResolvedStatus::Unavailable => Self::Unavailable,
        }
    }
}

/// Preview of a verified handle or contact-link resolution cached in memory by `lookup_id`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupView {
    pub lookup_id: u64,
    pub handle: Option<String>,
    pub for_agent: bool,
    pub status: LookupStatus,
    pub security_code: String,
    pub existing_contact_id: Option<String>,
    pub from_link: bool,
}

impl fmt::Debug for LookupView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupView")
            .field("lookup_id", &self.lookup_id)
            .field("handle", &redacted_opt(&self.handle))
            .field("for_agent", &self.for_agent)
            .field("status", &self.status)
            .field("security_code", &REDACTED)
            .field(
                "existing_contact_id",
                &redacted_opt(&self.existing_contact_id),
            )
            .field("from_link", &self.from_link)
            .finish()
    }
}

/// Sign-in methods enabled for the Private Base app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInMethods {
    pub passkey: bool,
    pub email_code: bool,
}

/// Current Private Base hosted-auth sign-in state on this device.
///
/// Sign-in is per device: `signed_in` and `email` describe this device's hosted-auth session
/// only and are never synced.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStatus {
    pub configured: bool,
    pub signed_in: bool,
    pub methods: SignInMethods,
    pub passkey_authenticator: bool,
    /// Email of the signed-in Private Base user, from the engine's hosted-auth session
    /// (`AuthStatus.session.user.email`). `None` when signed out or when the account has no
    /// email (passkey-only sign-in).
    #[serde(default)]
    pub email: Option<String>,
}

impl fmt::Debug for AccountStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountStatus")
            .field("configured", &self.configured)
            .field("signed_in", &self.signed_in)
            .field("methods", &self.methods)
            .field("passkey_authenticator", &self.passkey_authenticator)
            .field("email", &redacted_opt(&self.email))
            .finish()
    }
}

/// Metadata returned when an email one-time sign-in code has been sent.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailCodeStarted {
    pub otp_id: String,
    pub expires_at_unix_secs: u64,
    pub resend_after_secs: u32,
}

impl fmt::Debug for EmailCodeStarted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailCodeStarted")
            .field("otp_id", &REDACTED)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("resend_after_secs", &self.resend_after_secs)
            .finish()
    }
}

/// Summary of this account's claimed handle.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyHandleSummary {
    pub handle: String,
    /// `true` once Private Base's owner self-monitor has seen this binding in a published
    /// transparency-log epoch. Only a monitor run (`HandleService::check_directory_now`, or the
    /// engine's own ~24 h scheduler) sets it; `claim` and `change` always return `false`.
    pub published: bool,
    pub claimed_at_unix_secs: u64,
}

impl fmt::Debug for MyHandleSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MyHandleSummary")
            .field("handle", &REDACTED)
            .field("published", &self.published)
            .field("claimed_at_unix_secs", &self.claimed_at_unix_secs)
            .finish()
    }
}

/// Result of checking whether a handle can be claimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandleCheck {
    Available,
    Taken,
    Unavailable,
    Invalid { message: String },
}

/// Local monitoring and token-wallet snapshot of the handle directory.
///
/// `lookups_left` is this device's cached blind lookup tokens, not the server's daily quota
/// (Private Base exposes no quota API): tokens are fetched in a batch on the first lookup and
/// refilled when fewer than 10 remain, so `0` means "fetched on the next lookup". Connect tokens
/// are minted per request and never cached, so Private Base's `connect_tokens_left` is always
/// `0` and is not carried here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleDirectoryStatus {
    /// Last owner self-monitor run on this device; `None` until the first check.
    pub last_check_unix_secs: Option<u64>,
    pub alarm: Option<HandlesAlarm>,
    /// Unspent lookup tokens cached on this device.
    pub lookups_left: u32,
}

/// Shareable contact link rehosted onto `https://link.arxiph.com/c/#…`.
#[derive(Clone)]
pub struct ContactLinkInfo {
    pub url: SecretString,
    pub created_at_unix_secs: u64,
}

impl fmt::Debug for ContactLinkInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactLinkInfo")
            .field("url", &REDACTED)
            .field("created_at_unix_secs", &self.created_at_unix_secs)
            .finish()
    }
}

/// What is being shared with a contact or typed `@handle`.
#[derive(Clone)]
pub enum ShareSubject {
    NewSend {
        request: Box<CreateSendRequest>,
    },
    CreatedSend {
        send_id: Uuid,
        name: String,
        url: SecretString,
    },
    SharedVault {
        share_id: String,
        name: String,
        role: VaultRole,
    },
    NewRequest {
        request: Box<CreateDataRequest>,
    },
    CreatedRequest {
        request_id: Uuid,
        title: String,
        url: SecretString,
    },
}

impl fmt::Debug for ShareSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewSend { request } => f
                .debug_struct("NewSend")
                .field("kind", &request.kind)
                .field("source_item_id", &request.source_item_id)
                .finish_non_exhaustive(),
            Self::CreatedSend { send_id, .. } => f
                .debug_struct("CreatedSend")
                .field("send_id", send_id)
                .finish_non_exhaustive(),
            Self::SharedVault { share_id, role, .. } => f
                .debug_struct("SharedVault")
                .field("share_id", share_id)
                .field("role", role)
                .finish_non_exhaustive(),
            Self::NewRequest { .. } => f.debug_struct("NewRequest").finish_non_exhaustive(),
            Self::CreatedRequest { request_id, .. } => f
                .debug_struct("CreatedRequest")
                .field("request_id", request_id)
                .finish_non_exhaustive(),
        }
    }
}

/// Target recipient of a share-by-handle action.
#[derive(Clone, PartialEq, Eq)]
pub enum ShareRecipient {
    Contact { contact_id: String },
    Handle { input: String },
}

impl fmt::Debug for ShareRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contact { .. } => f
                .debug_struct("Contact")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::Handle { .. } => f.debug_struct("Handle").field("input", &REDACTED).finish(),
        }
    }
}

/// Request to share a Send, item copy, Request, or shared-vault invite with a contact.
#[derive(Clone)]
pub struct ShareToContactRequest {
    pub recipient: ShareRecipient,
    pub subject: ShareSubject,
    pub message: Option<String>,
}

impl fmt::Debug for ShareToContactRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareToContactRequest")
            .field("recipient", &self.recipient)
            .field("subject", &self.subject)
            .field("message", &redacted_opt(&self.message))
            .finish()
    }
}

/// Kind of recorded outgoing contact delivery in `contact_deliveries`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryRecordKind {
    Item,
    Send,
    Request,
    VaultInvite,
}

impl DeliveryRecordKind {
    /// Canonical SQLite text representation (`"item" | "send" | "request" | "vault_invite"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Item => "item",
            Self::Send => "send",
            Self::Request => "request",
            Self::VaultInvite => "vault_invite",
        }
    }

    /// Parse the canonical SQLite text representation.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "item" => Some(Self::Item),
            "send" => Some(Self::Send),
            "request" => Some(Self::Request),
            "vault_invite" => Some(Self::VaultInvite),
            _ => None,
        }
    }
}

impl From<DeliveryKind> for DeliveryRecordKind {
    fn from(kind: DeliveryKind) -> Self {
        match kind {
            DeliveryKind::Item => Self::Item,
            DeliveryKind::Send => Self::Send,
            DeliveryKind::Request => Self::Request,
        }
    }
}

/// Delivery state persisted on a [`DeliveryRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Sent,
    QueuedUntilAccepted,
}

impl DeliveryState {
    /// Canonical SQLite text representation (`"sent" | "queued"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::QueuedUntilAccepted => "queued",
        }
    }

    /// Parse the canonical SQLite text representation.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sent" => Some(Self::Sent),
            "queued" => Some(Self::QueuedUntilAccepted),
            _ => None,
        }
    }
}

/// Synced record of an outgoing delivery to a contact (`contact_deliveries`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub id: Uuid,
    pub contact_id: String,
    pub kind: DeliveryRecordKind,
    pub for_agent: bool,
    pub title: String,
    pub state: DeliveryState,
    pub send_id: Option<Uuid>,
    pub request_id: Option<Uuid>,
    pub share_id: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl fmt::Debug for DeliveryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryRecord")
            .field("id", &self.id)
            .field("contact_id", &REDACTED)
            .field("kind", &self.kind)
            .field("for_agent", &self.for_agent)
            .field("title", &REDACTED)
            .field("state", &self.state)
            .field("send_id", &self.send_id)
            .field("request_id", &self.request_id)
            .field("share_id", &self.share_id)
            .field("created_at_ms", &self.created_at_ms)
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// Result returned by [`crate::contacts::ShareService::share`].
#[derive(Clone)]
pub struct ShareOutcome {
    pub delivery: DeliveryRecord,
    pub contact: ContactSummary,
    pub send: Option<crate::sends::CreatedSend>,
    pub request: Option<crate::requests::CreatedDataRequest>,
}

impl fmt::Debug for ShareOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareOutcome")
            .field("delivery", &self.delivery)
            .field("contact", &self.contact)
            .field("has_send", &self.send.is_some())
            .field("has_request", &self.request.is_some())
            .finish()
    }
}

/// Category of an entry in the recipient Inbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxEntryKind {
    ConnectRequest,
    Item,
    Send,
    Request,
    SharedVaultInvite,
    Link,
}

/// Unified incoming entry rendered in the recipient Inbox.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEntry {
    pub id: String,
    pub kind: InboxEntryKind,
    pub from: ContactSummary,
    pub for_agent: bool,
    pub title: Option<String>,
    pub message: Option<String>,
    pub received_at_unix_secs: u64,
}

impl fmt::Debug for InboxEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxEntry")
            .field("id", &REDACTED)
            .field("kind", &self.kind)
            .field("from", &self.from)
            .field("for_agent", &self.for_agent)
            .field("title", &redacted_opt(&self.title))
            .field("message", &redacted_opt(&self.message))
            .field("received_at_unix_secs", &self.received_at_unix_secs)
            .finish()
    }
}

/// Non-secret summary of a received Send opened for preview before saving to the vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedSendPreview {
    pub entry_id: String,
    pub kind: SendKind,
    pub title: Option<String>,
    pub username: Option<String>,
    pub has_secret: bool,
    pub has_notes: bool,
    pub file_name: Option<String>,
    pub for_agent: bool,
}

impl fmt::Debug for ReceivedSendPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedSendPreview")
            .field("entry_id", &REDACTED)
            .field("kind", &self.kind)
            .field("title", &redacted_opt(&self.title))
            .field("username", &redacted_opt(&self.username))
            .field("has_secret", &self.has_secret)
            .field("has_notes", &self.has_notes)
            .field("file_name", &redacted_opt(&self.file_name))
            .field("for_agent", &self.for_agent)
            .finish()
    }
}

/// Asynchronous contact or handle-directory notification surfaced from Private Base.
#[derive(Clone, PartialEq, Eq)]
pub enum ContactsNotice {
    RequestReceived { contact_id: String },
    RequestAccepted { contact_id: String },
    KeyRotated { contact_id: String },
    KeyChanged { contact_id: String },
    RemovedByThem { contact_id: String },
    DeliveryReceived { contact_id: String },
    RequestExpired { contact_id: String },
    DirectoryAlarm { alarm: HandlesAlarm },
}

impl fmt::Debug for ContactsNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestReceived { .. } => f
                .debug_struct("RequestReceived")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::RequestAccepted { .. } => f
                .debug_struct("RequestAccepted")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::KeyRotated { .. } => f
                .debug_struct("KeyRotated")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::KeyChanged { .. } => f
                .debug_struct("KeyChanged")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::RemovedByThem { .. } => f
                .debug_struct("RemovedByThem")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::DeliveryReceived { .. } => f
                .debug_struct("DeliveryReceived")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::RequestExpired { .. } => f
                .debug_struct("RequestExpired")
                .field("contact_id", &REDACTED)
                .finish(),
            Self::DirectoryAlarm { alarm } => f
                .debug_struct("DirectoryAlarm")
                .field("alarm", alarm)
                .finish(),
        }
    }
}

/// Complete snapshot of account, handle, contacts, inbox, and outgoing deliveries.
#[derive(Clone, Default)]
pub struct ContactsSnapshot {
    pub account: AccountStatus,
    pub my_handle: Option<MyHandleSummary>,
    pub link: Option<ContactLinkInfo>,
    pub directory: HandleDirectoryStatus,
    pub contacts: Vec<ContactSummary>,
    pub requests: Vec<ConnectRequestSummary>,
    pub inbox: Vec<InboxEntry>,
    pub deliveries: Vec<DeliveryRecord>,
}

impl fmt::Debug for ContactsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactsSnapshot")
            .field("configured", &self.account.configured)
            .field("signed_in", &self.account.signed_in)
            .field("has_handle", &self.my_handle.is_some())
            .field("has_link", &self.link.is_some())
            .field("contacts", &self.contacts.len())
            .field("requests", &self.requests.len())
            .field("inbox", &self.inbox.len())
            .field("deliveries", &self.deliveries.len())
            .finish()
    }
}

/// Parse a 32-character hex contact id (`StoreError::NotFound { kind: "contact", .. }` on bad input).
pub fn parse_contact_id(hex: &str) -> Result<ContactId, crate::StoreError> {
    ContactId::from_hex(hex.trim()).map_err(|_| crate::StoreError::NotFound {
        kind: "contact",
        id: REDACTED.to_owned(),
    })
}
