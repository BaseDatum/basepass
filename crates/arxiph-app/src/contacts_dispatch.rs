// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Command dispatch, worker event application, overlay dismissal, share modal
//! orchestration, and scanned-payload routing for Handles & Contacts (§11.5.2).

use std::time::Duration;

use arxiph_core::ItemType;
use arxiph_core::contact_qr::{
    ContactQrPayload, LAN_PAIR_PREFIX, VERIFY_QR_PREFIX, classify_contact_payload,
};
use arxiph_core::handles::{
    CONTACT_LINK_HTTPS_PREFIX, MSG_EMPTY, check_claimable_by_human, contact_link_https,
    display_agent_address, display_handle, parse_recipient,
};
use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, VaultItem};
use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::{ExposeSecret, secret_bytes, secret_string};
use arxiph_store::contacts::share::apply_item_share_defaults;
use arxiph_store::contacts::{
    AccountStatus, ContactLinkInfo, ContactStatus, ContactSummary, ContactsNotice,
    ContactsSnapshot, DeliveryRecord, DeliveryRecordKind, DeliveryState, EmailCodeStarted,
    HandleCheck, HandlesAlarm, ITEM_SHARE_EXPIRY_SECS, ITEM_SHARE_MAX_OPENS, InboxEntryKind,
    LookupStatus, LookupView, MyHandleSummary, NICKNAME_MAX_CHARS, ReceivedSendPreview,
    ShareOutcome, ShareRecipient, ShareSubject, ShareToContactRequest, SignInMethods, TrustState,
};
use arxiph_store::requests::DEFAULT_REQUEST_LINK_BASE;
use arxiph_store::sends::{CreateSendRequest, SendKind};
use arxiph_store::shared::VaultRole;
use privatebase::{Expiry, LinkPassword};
use rune::{LiveRegion, TextEdit, Tx};
use uuid::Uuid;
use zeroize::Zeroize as _;

use crate::contacts_state::{
    ContactsCommand, ContactsEvent, ContactsViewState, HandleCheckView, ShareModalState,
    ShareSubjectView,
};
use crate::contacts_strings as strings;
use crate::feature_views_state::{FeatureViewsCommand, dispatch_feature_views_command};
use crate::state::{AppState, SCENE_UNIX_MS, SCENE_UNIX_SECS, VaultSession, ZeroizingVaultState};
use crate::views_state::virtual_device_configured;
use crate::worker::WorkerCommand;

/// Private Base `E6219`: the contact's key changed and was not acknowledged.
const PB_CODE_CONTACT_KEY_CHANGED: u32 = 6219;
/// Private Base link errors: wrong password (`E7803`) / password required (`E7804`).
const PB_CODE_LINK_PASSWORD_WRONG: u32 = 7803;
const PB_CODE_LINK_PASSWORD_REQUIRED: u32 = 7804;

/// Deterministic 60-digit security code used in standalone / headless mode.
const DEMO_SECURITY_CODE: &str =
    "12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890";

fn encode_qr_medium(data: &[u8]) -> Option<QrMatrix> {
    QrMatrix::encode(data, ErrorCorrection::Medium).ok()
}

fn upsert_contact_sorted(contacts: &mut Vec<ContactSummary>, contact: ContactSummary) {
    contacts.retain(|c| c.contact_id != contact.contact_id);
    if contact.status != ContactStatus::Removed {
        contacts.push(contact);
        contacts.sort_by_key(|c| c.display_name().to_lowercase());
    }
}

fn current_unix_secs(state: &AppState) -> u64 {
    state
        .unlocked()
        .map_or(SCENE_UNIX_SECS, |u| u.totp_now_unix_secs)
}

fn set_pending_busy_flags(state: &mut AppState, cmd: &ContactsCommand) {
    match &mut state.session {
        VaultSession::Unlocked(unlocked) => {
            let c = &mut unlocked.contacts;
            match cmd {
                ContactsCommand::CheckHandle { .. } => {
                    c.handle_form.checking = true;
                    c.handle_form.error_message = None;
                }
                ContactsCommand::ClaimHandle { .. }
                | ContactsCommand::ChangeHandle { .. }
                | ContactsCommand::ReleaseHandle => {
                    c.handle_form.claiming = true;
                    c.handle_form.error_message = None;
                }
                ContactsCommand::LookupHandle { .. }
                | ContactsCommand::OpenContactLink { .. }
                | ContactsCommand::ConnectLookup { .. }
                | ContactsCommand::ConnectOwnerChangedLookup { .. }
                | ContactsCommand::SubmitContactPayload { .. } => {
                    c.add_busy = true;
                    c.error_message = None;
                }
                ContactsCommand::Share { .. } => {
                    if let Some(modal) = c.share_modal.as_mut() {
                        modal.busy = true;
                        modal.error_message = None;
                    }
                }
                ContactsCommand::ResolveShareRecipient { .. } => {
                    if let Some(modal) = c.share_modal.as_mut() {
                        modal.resolving = true;
                        modal.resolved = None;
                        modal.error_message = None;
                    }
                }
                ContactsCommand::SignInPasskey
                | ContactsCommand::SignUpPasskey
                | ContactsCommand::StartEmailSignIn { .. }
                | ContactsCommand::VerifyEmailCode { .. }
                | ContactsCommand::SignOut
                | ContactsCommand::LoadContactLink
                | ContactsCommand::ResetContactLink
                | ContactsCommand::DeleteContactLink
                | ContactsCommand::ResetContactIdentity
                | ContactsCommand::ShowLanOffer
                | ContactsCommand::LoadSecurityCode { .. }
                | ContactsCommand::PreviewInboxEntry { .. }
                | ContactsCommand::SaveInboxEntry { .. }
                | ContactsCommand::AnswerInboxRequest { .. }
                | ContactsCommand::JoinInboxVault { .. } => {
                    c.busy = true;
                    c.error_message = None;
                }
                ContactsCommand::CheckDirectoryNow => {
                    c.busy = true;
                    c.directory_checking = true;
                    c.error_message = None;
                }
                _ => {}
            }
        }
        VaultSession::Onboarding(ob) => match cmd {
            ContactsCommand::CheckHandle { .. } => {
                ob.handle.checking = true;
                ob.handle.error_message = None;
                ob.error_message = None;
            }
            ContactsCommand::ClaimHandle { .. }
            | ContactsCommand::ChangeHandle { .. }
            | ContactsCommand::ReleaseHandle => {
                ob.handle.claiming = true;
                ob.handle.error_message = None;
                ob.error_message = None;
            }
            ContactsCommand::SignInPasskey
            | ContactsCommand::SignUpPasskey
            | ContactsCommand::StartEmailSignIn { .. }
            | ContactsCommand::VerifyEmailCode { .. }
            | ContactsCommand::SignOut => {
                ob.error_message = None;
                if let Some(pending) = ob.pending_vault.as_mut() {
                    pending.contacts.busy = true;
                    pending.contacts.error_message = None;
                }
            }
            _ => {}
        },
        VaultSession::Locked(_) => {}
    }
}

/// Dispatch a [`ContactsCommand`] to the background worker when attached, or execute a
/// deterministic in-memory transition in standalone / headless mode.
pub fn dispatch_contacts_command(state: &mut AppState, cmd: ContactsCommand, tx: &mut Tx) {
    dispatch_contacts_command_inner(state, cmd, tx);
    // Contact requests and Inbox entries are listed in the menu bar / tray.
    crate::desktop::tray::sync_active_tray_menu_for_state(state);
}

fn dispatch_contacts_command_inner(state: &mut AppState, cmd: ContactsCommand, tx: &mut Tx) {
    set_pending_busy_flags(state, &cmd);

    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Contacts(cmd));
        return;
    }

    let now = state.clock;
    let now_secs = current_unix_secs(state);
    let now_ms = now_secs.saturating_mul(1_000);

    match cmd {
        ContactsCommand::Refresh | ContactsCommand::RefreshAccount => {
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked.contacts.loaded = true;
                unlocked.contacts.busy = false;
            }
        }
        ContactsCommand::SignInPasskey | ContactsCommand::SignUpPasskey => {
            apply_contacts_event(
                state,
                ContactsEvent::AccountUpdated(AccountStatus {
                    configured: true,
                    signed_in: true,
                    methods: SignInMethods {
                        passkey: true,
                        email_code: true,
                    },
                    passkey_authenticator: true,
                    email: None,
                }),
                now,
                tx,
            );
        }
        ContactsCommand::StartEmailSignIn { email } => {
            let trimmed = email.trim();
            if trimmed.is_empty() || !trimmed.contains('@') {
                apply_contacts_event(
                    state,
                    ContactsEvent::Error {
                        message: "Enter your email address.".to_owned(),
                        code: None,
                    },
                    now,
                    tx,
                );
                return;
            }
            apply_contacts_event(
                state,
                ContactsEvent::EmailCodeSent {
                    email_hint: trimmed.to_owned(),
                    started: EmailCodeStarted {
                        otp_id: "demo-otp-0001".to_owned(),
                        expires_at_unix_secs: now_secs + 600,
                        resend_after_secs: 30,
                    },
                },
                now,
                tx,
            );
        }
        ContactsCommand::VerifyEmailCode { code } => {
            if code.expose_secret().trim().is_empty() {
                apply_contacts_event(
                    state,
                    ContactsEvent::Error {
                        message: strings::SIGN_IN_FAILED.to_owned(),
                        code: None,
                    },
                    now,
                    tx,
                );
                return;
            }
            let email = state
                .unlocked()
                .map(|u| u.contacts.email_edit.text.trim().to_owned())
                .filter(|e| !e.is_empty());
            apply_contacts_event(
                state,
                ContactsEvent::AccountUpdated(AccountStatus {
                    configured: true,
                    signed_in: true,
                    methods: SignInMethods {
                        passkey: false,
                        email_code: true,
                    },
                    passkey_authenticator: false,
                    email,
                }),
                now,
                tx,
            );
        }
        // The card already left the code step; nothing is kept without a worker.
        ContactsCommand::CancelEmailSignIn => {}
        ContactsCommand::SignOut => {
            apply_contacts_event(
                state,
                ContactsEvent::AccountUpdated(AccountStatus {
                    configured: true,
                    signed_in: false,
                    methods: SignInMethods {
                        passkey: true,
                        email_code: true,
                    },
                    passkey_authenticator: true,
                    email: None,
                }),
                now,
                tx,
            );
        }
        ContactsCommand::CheckHandle { input } => {
            let ev = match check_claimable_by_human(&input) {
                Ok(canonical) => ContactsEvent::HandleChecked {
                    input: canonical,
                    result: HandleCheck::Available,
                },
                Err(err) => ContactsEvent::HandleChecked {
                    input,
                    result: HandleCheck::Invalid {
                        message: err.message().to_owned(),
                    },
                },
            };
            apply_contacts_event(state, ev, now, tx);
        }
        ContactsCommand::ClaimHandle { input } | ContactsCommand::ChangeHandle { input } => {
            let ev = match check_claimable_by_human(&input) {
                Ok(canonical) => ContactsEvent::MyHandleUpdated(Some(MyHandleSummary {
                    handle: canonical,
                    published: true,
                    claimed_at_unix_secs: now_secs,
                })),
                Err(err) => ContactsEvent::Error {
                    message: err.message().to_owned(),
                    code: None,
                },
            };
            apply_contacts_event(state, ev, now, tx);
        }
        ContactsCommand::ReleaseHandle => {
            apply_contacts_event(state, ContactsEvent::MyHandleUpdated(None), now, tx);
        }
        ContactsCommand::LoadContactLink | ContactsCommand::ResetContactLink => {
            let url = secret_string(format!("{CONTACT_LINK_HTTPS_PREFIX}DemoContactLinkPayload"));
            apply_contacts_event(
                state,
                ContactsEvent::ContactLinkUpdated(Some(ContactLinkInfo {
                    url,
                    created_at_unix_secs: now_secs,
                })),
                now,
                tx,
            );
        }
        ContactsCommand::DeleteContactLink => {
            apply_contacts_event(state, ContactsEvent::ContactLinkUpdated(None), now, tx);
        }
        ContactsCommand::ResetContactIdentity => {
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked.contacts.busy = false;
                unlocked.contacts.confirm_identity_reset_open = false;
                unlocked.set_toast("Security code reset.", now, tx);
            }
        }
        ContactsCommand::ResolveShareRecipient { input } => {
            let ev = match parse_recipient(&input) {
                Err(err) => ContactsEvent::Error {
                    message: err.message().to_owned(),
                    code: None,
                },
                Ok(addr) => {
                    let existing = state.unlocked().and_then(|u| {
                        u.contacts
                            .contacts
                            .iter()
                            .find(|c| c.handle.as_deref() == Some(addr.handle.as_str()))
                            .cloned()
                    });
                    let (status, existing_contact_id) = match existing {
                        Some(c) if c.trust == TrustState::KeyChanged => {
                            (LookupStatus::KeyChanged, Some(c.contact_id))
                        }
                        Some(c) => (LookupStatus::KnownContact, Some(c.contact_id)),
                        None => (LookupStatus::New, None),
                    };
                    ContactsEvent::ShareRecipientResolved {
                        input,
                        view: Box::new(LookupView {
                            lookup_id: 1,
                            handle: Some(addr.handle),
                            for_agent: addr.for_agent,
                            status,
                            security_code: DEMO_SECURITY_CODE.to_owned(),
                            existing_contact_id,
                            from_link: false,
                        }),
                    }
                }
            };
            apply_contacts_event(state, ev, now, tx);
        }
        ContactsCommand::LookupHandle { input } => match parse_recipient(&input) {
            Err(err) => apply_contacts_event(
                state,
                ContactsEvent::Error {
                    message: err.message().to_owned(),
                    code: None,
                },
                now,
                tx,
            ),
            Ok(addr) => {
                let existing = state.unlocked().and_then(|u| {
                    u.contacts
                        .contacts
                        .iter()
                        .find(|c| c.handle.as_deref() == Some(addr.handle.as_str()))
                        .cloned()
                });
                let (status, existing_contact_id) = match existing {
                    Some(c) if c.trust == TrustState::KeyChanged => {
                        (LookupStatus::KeyChanged, Some(c.contact_id))
                    }
                    Some(c) => (LookupStatus::KnownContact, Some(c.contact_id)),
                    None => (LookupStatus::New, None),
                };
                apply_contacts_event(
                    state,
                    ContactsEvent::LookupReady(Box::new(LookupView {
                        lookup_id: 1,
                        handle: Some(addr.handle),
                        for_agent: addr.for_agent,
                        status,
                        security_code: DEMO_SECURITY_CODE.to_owned(),
                        existing_contact_id,
                        from_link: false,
                    })),
                    now,
                    tx,
                );
            }
        },
        ContactsCommand::OpenContactLink { url } => {
            if contact_link_https(url.expose_secret()).is_some() {
                apply_contacts_event(
                    state,
                    ContactsEvent::LookupReady(Box::new(LookupView {
                        lookup_id: 2,
                        handle: None,
                        for_agent: false,
                        status: LookupStatus::New,
                        security_code: DEMO_SECURITY_CODE.to_owned(),
                        existing_contact_id: None,
                        from_link: true,
                    })),
                    now,
                    tx,
                );
            } else {
                apply_contacts_event(
                    state,
                    ContactsEvent::Error {
                        message: strings::ADD_NOT_RECOGNISED.to_owned(),
                        code: None,
                    },
                    now,
                    tx,
                );
            }
        }
        ContactsCommand::ConnectLookup { .. }
        | ContactsCommand::ConnectOwnerChangedLookup { .. } => {
            let (handle, seq) = state.unlocked().map_or((None, 1usize), |u| {
                (
                    u.contacts.lookup.as_ref().and_then(|l| l.handle.clone()),
                    u.contacts.contacts.len() + 1,
                )
            });
            let contact = ContactSummary {
                contact_id: format!("515151515151515151515151515151{seq:02x}"),
                handle,
                handle_checked: true,
                nickname: None,
                status: ContactStatus::WaitingForThem,
                trust: TrustState::Unverified,
                provenance: "handle".to_owned(),
                created_at_unix_secs: now_secs,
            };
            apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
        }
        ContactsCommand::ShowLanOffer => {
            let payload = secret_string(format!("{LAN_PAIR_PREFIX}DemoLanPairPayload"));
            apply_contacts_event(state, ContactsEvent::LanOfferReady { payload }, now, tx);
        }
        ContactsCommand::SubmitContactPayload { payload } => {
            match classify_contact_payload(payload.expose_secret()) {
                ContactQrPayload::Handle(h) => {
                    dispatch_contacts_command(
                        state,
                        ContactsCommand::LookupHandle { input: h },
                        tx,
                    );
                }
                ContactQrPayload::ContactLink(u) => {
                    dispatch_contacts_command(
                        state,
                        ContactsCommand::OpenContactLink {
                            url: secret_string(u),
                        },
                        tx,
                    );
                }
                ContactQrPayload::LanPairing(_) => {
                    let seq = state
                        .unlocked()
                        .map_or(1usize, |u| u.contacts.contacts.len() + 1);
                    let contact = ContactSummary {
                        contact_id: format!("525252525252525252525252525252{seq:02x}"),
                        handle: None,
                        handle_checked: false,
                        nickname: None,
                        status: ContactStatus::Connected,
                        trust: TrustState::Verified,
                        provenance: "lan".to_owned(),
                        created_at_unix_secs: now_secs,
                    };
                    apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
                }
                ContactQrPayload::VerifyCode(qr) => {
                    if let Some(cid) = state
                        .unlocked()
                        .and_then(|u| u.contacts.verify_contact_id.clone())
                    {
                        dispatch_contacts_command(
                            state,
                            ContactsCommand::MarkVerified {
                                contact_id: cid,
                                scanned_qr: Some(secret_string(qr)),
                            },
                            tx,
                        );
                    } else {
                        apply_contacts_event(
                            state,
                            ContactsEvent::Error {
                                message: strings::ADD_NOT_RECOGNISED.to_owned(),
                                code: None,
                            },
                            now,
                            tx,
                        );
                    }
                }
                ContactQrPayload::NotContact => {
                    apply_contacts_event(
                        state,
                        ContactsEvent::Error {
                            message: strings::ADD_NOT_RECOGNISED.to_owned(),
                            code: None,
                        },
                        now,
                        tx,
                    );
                }
            }
        }
        ContactsCommand::AcceptRequest { contact_id } => {
            if let Some(mut contact) = find_contact_or_request(state, &contact_id) {
                contact.status = ContactStatus::Connected;
                apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
            }
        }
        ContactsCommand::DeclineRequest { contact_id } => {
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked
                    .contacts
                    .requests
                    .retain(|r| r.contact.contact_id != contact_id);
                unlocked
                    .contacts
                    .inbox
                    .retain(|e| !(e.kind == InboxEntryKind::ConnectRequest && e.id == contact_id));
                if let Some(c) = unlocked
                    .contacts
                    .contacts
                    .iter_mut()
                    .find(|c| c.contact_id == contact_id)
                {
                    c.status = ContactStatus::Declined;
                }
            }
        }
        ContactsCommand::BlockContact { contact_id } => {
            if let Some(mut contact) = find_contact_or_request(state, &contact_id) {
                contact.status = ContactStatus::Blocked;
                apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
            }
        }
        ContactsCommand::UnblockContact { contact_id } => {
            if let Some(mut contact) = find_contact_or_request(state, &contact_id) {
                contact.status = ContactStatus::Connected;
                apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
            }
        }
        ContactsCommand::RemoveContact { contact_id } => {
            apply_contacts_event(state, ContactsEvent::ContactRemoved { contact_id }, now, tx);
        }
        ContactsCommand::SetNickname {
            contact_id,
            nickname,
        } => {
            let trimmed = nickname
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            if let Some(ref nick) = trimmed
                && nick.chars().count() > NICKNAME_MAX_CHARS
            {
                apply_contacts_event(
                    state,
                    ContactsEvent::Error {
                        message: "Nicknames can be up to 64 characters.".to_owned(),
                        code: None,
                    },
                    now,
                    tx,
                );
                return;
            }
            if let Some(mut contact) = find_contact_or_request(state, &contact_id) {
                contact.nickname = trimmed;
                apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
            }
        }
        ContactsCommand::LoadSecurityCode { contact_id } => {
            let qr_payload = secret_string(format!("{VERIFY_QR_PREFIX}DemoVerifyQrPayload"));
            apply_contacts_event(
                state,
                ContactsEvent::SecurityCodeLoaded {
                    contact_id,
                    digits: DEMO_SECURITY_CODE.to_owned(),
                    qr_payload,
                },
                now,
                tx,
            );
        }
        ContactsCommand::MarkVerified {
            contact_id,
            scanned_qr,
        } => {
            if let Some(ref qr) = scanned_qr
                && !qr.expose_secret().starts_with(VERIFY_QR_PREFIX)
            {
                let name = state.unlocked().map_or_else(
                    || strings::UNNAMED_CONTACT.to_owned(),
                    |u| u.contacts.contact_name(&contact_id),
                );
                apply_contacts_event(
                    state,
                    ContactsEvent::Error {
                        message: strings::VERIFY_MISMATCH.replace("{name}", &name),
                        code: None,
                    },
                    now,
                    tx,
                );
                return;
            }
            if let Some(mut contact) = find_contact_or_request(state, &contact_id) {
                contact.trust = TrustState::Verified;
                apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
            }
        }
        ContactsCommand::AcknowledgeKeyChange { contact_id } => {
            if let Some(mut contact) = find_contact_or_request(state, &contact_id) {
                contact.trust = TrustState::Unverified;
                apply_contacts_event(state, ContactsEvent::ContactUpdated(contact), now, tx);
            }
        }
        ContactsCommand::Share { request } => {
            dispatch_headless_share(state, *request, now, now_secs, now_ms, tx);
        }
        ContactsCommand::Resend { .. } => {
            apply_contacts_event(
                state,
                ContactsEvent::Error {
                    message: strings::DELIVERY_RESEND_UNAVAILABLE.to_owned(),
                    code: None,
                },
                now,
                tx,
            );
        }
        ContactsCommand::PreviewInboxEntry { entry_id, .. } => {
            let (title, for_agent) = state
                .unlocked()
                .and_then(|u| u.contacts.inbox.iter().find(|e| e.id == entry_id))
                .map_or((None, false), |e| (e.title.clone(), e.for_agent));
            apply_contacts_event(
                state,
                ContactsEvent::InboxPreview(Box::new(ReceivedSendPreview {
                    entry_id,
                    kind: SendKind::Credential,
                    title,
                    username: Some("demo@example.com".to_owned()),
                    has_secret: true,
                    has_notes: false,
                    file_name: None,
                    for_agent,
                })),
                now,
                tx,
            );
        }
        ContactsCommand::SaveInboxEntry {
            entry_id,
            grant_to_agent,
            ..
        } => {
            let item_id = ItemId::new_v7(now_ms.max(SCENE_UNIX_MS), [0x91; 10]);
            apply_contacts_event(
                state,
                ContactsEvent::InboxSaved {
                    entry_id,
                    item_id,
                    grant_to_agent,
                },
                now,
                tx,
            );
        }
        ContactsCommand::AnswerInboxRequest { entry_id } => {
            let url = secret_string(format!("{DEFAULT_REQUEST_LINK_BASE}#1DemoContactRequest"));
            apply_contacts_event(
                state,
                ContactsEvent::InboxRequestUrl { entry_id, url },
                now,
                tx,
            );
        }
        ContactsCommand::JoinInboxVault { entry_id, .. } => {
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked.contacts.busy = false;
                unlocked.contacts.inbox.retain(|e| e.id != entry_id);
                if unlocked.contacts.selected_inbox_id.as_deref() == Some(entry_id.as_str()) {
                    unlocked.contacts.selected_inbox_id =
                        unlocked.contacts.inbox.first().map(|e| e.id.clone());
                }
                unlocked.set_toast("Joined shared vault.", now, tx);
            }
        }
        ContactsCommand::OpenInboxInBrowser { .. } => {
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked.set_toast("Opened link in browser.", now, tx);
            }
        }
        ContactsCommand::DismissInboxEntry { entry_id } => {
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked.contacts.inbox.retain(|e| e.id != entry_id);
                if unlocked.contacts.selected_inbox_id.as_deref() == Some(entry_id.as_str()) {
                    unlocked.contacts.selected_inbox_id =
                        unlocked.contacts.inbox.first().map(|e| e.id.clone());
                }
                if unlocked
                    .contacts
                    .inbox_preview
                    .as_ref()
                    .is_some_and(|p| p.entry_id == entry_id)
                {
                    unlocked.contacts.inbox_preview = None;
                    unlocked
                        .contacts
                        .inbox_password_edit
                        .replace_text(String::new());
                }
            }
        }
        ContactsCommand::CheckDirectoryNow => {
            let mut status = state
                .unlocked()
                .map(|u| u.contacts.directory.clone())
                .unwrap_or_default();
            status.last_check_unix_secs = Some(now_secs);
            apply_contacts_event(state, ContactsEvent::DirectoryStatus(status), now, tx);
        }
        ContactsCommand::ClearDirectoryAlarm => {
            let mut status = state
                .unlocked()
                .map(|u| u.contacts.directory.clone())
                .unwrap_or_default();
            status.alarm = None;
            apply_contacts_event(state, ContactsEvent::DirectoryStatus(status), now, tx);
        }
    }
}

fn find_contact_or_request(state: &AppState, contact_id: &str) -> Option<ContactSummary> {
    let unlocked = state.unlocked()?;
    unlocked
        .contacts
        .contacts
        .iter()
        .find(|c| c.contact_id == contact_id)
        .cloned()
        .or_else(|| {
            unlocked
                .contacts
                .requests
                .iter()
                .find(|r| r.contact.contact_id == contact_id)
                .map(|r| r.contact.clone())
        })
}

fn dispatch_headless_share(
    state: &mut AppState,
    req: ShareToContactRequest,
    now: f64,
    now_secs: u64,
    now_ms: u64,
    tx: &mut Tx,
) {
    let (contact, for_agent) = match req.recipient {
        ShareRecipient::Contact { contact_id } => {
            let Some(contact) = find_contact_or_request(state, &contact_id) else {
                apply_contacts_event(
                    state,
                    ContactsEvent::Error {
                        message: "That contact no longer exists.".to_owned(),
                        code: None,
                    },
                    now,
                    tx,
                );
                return;
            };
            (contact, false)
        }
        ShareRecipient::Handle { input } => match parse_recipient(&input) {
            Err(err) => {
                apply_contacts_event(
                    state,
                    ContactsEvent::Error {
                        message: err.message().to_owned(),
                        code: None,
                    },
                    now,
                    tx,
                );
                return;
            }
            Ok(addr) => {
                if addr.for_agent && matches!(req.subject, ShareSubject::SharedVault { .. }) {
                    let agent = display_agent_address(&addr.handle);
                    apply_contacts_event(
                        state,
                        ContactsEvent::Error {
                            message: strings::SHARE_AGENT_VAULT_REFUSED.replace("{agent}", &agent),
                            code: None,
                        },
                        now,
                        tx,
                    );
                    return;
                }
                let existing = state.unlocked().and_then(|u| {
                    u.contacts
                        .contacts
                        .iter()
                        .find(|c| c.handle.as_deref() == Some(addr.handle.as_str()))
                        .cloned()
                });
                let contact = existing.unwrap_or_else(|| ContactSummary {
                    contact_id: "51515151515151515151515151515199".to_owned(),
                    handle: Some(addr.handle),
                    handle_checked: true,
                    nickname: None,
                    status: ContactStatus::WaitingForThem,
                    trust: TrustState::Unverified,
                    provenance: "handle".to_owned(),
                    created_at_unix_secs: now_secs,
                });
                (contact, addr.for_agent)
            }
        },
    };

    let (kind, title, send_id, request_id, share_id) = match req.subject {
        ShareSubject::NewSend { request } => {
            let k = if request.source_item_id.is_some() {
                DeliveryRecordKind::Item
            } else {
                DeliveryRecordKind::Send
            };
            (k, request.name, None, None, None)
        }
        ShareSubject::CreatedSend { send_id, name, .. } => {
            (DeliveryRecordKind::Send, name, Some(send_id), None, None)
        }
        ShareSubject::SharedVault { share_id, name, .. } => (
            DeliveryRecordKind::VaultInvite,
            name,
            None,
            None,
            Some(share_id),
        ),
        ShareSubject::NewRequest { request } => {
            (DeliveryRecordKind::Request, request.title, None, None, None)
        }
        ShareSubject::CreatedRequest {
            request_id, title, ..
        } => (
            DeliveryRecordKind::Request,
            title,
            None,
            Some(request_id),
            None,
        ),
    };

    let delivery_state = if contact.status == ContactStatus::WaitingForThem {
        DeliveryState::QueuedUntilAccepted
    } else {
        DeliveryState::Sent
    };
    let seq = state
        .unlocked()
        .map_or(1u8, |u| (u.contacts.deliveries.len() + 1) as u8);
    let delivery = DeliveryRecord {
        id: Uuid::from_bytes([0x71, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, seq]),
        contact_id: contact.contact_id.clone(),
        kind,
        for_agent,
        title,
        state: delivery_state,
        send_id,
        request_id,
        share_id,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };

    apply_contacts_event(
        state,
        ContactsEvent::Shared(Box::new(ShareOutcome {
            delivery,
            contact,
            send: None,
            request: None,
        })),
        now,
        tx,
    );
}

/// Key of the code field on the Account / Virtual Device sign-in card.
pub const EMAIL_CODE_INPUT_KEY: &str = "settings/account/code-input";

/// The sign-in card's state: the unlocked vault's, or the onboarding vault's (Step 3).
#[must_use]
pub fn sign_in_contacts(state: &AppState) -> Option<&ContactsViewState> {
    match &state.session {
        VaultSession::Unlocked(u) => Some(&u.contacts),
        VaultSession::Onboarding(ob) => ob.pending_vault.as_deref().map(|v| &v.contacts),
        VaultSession::Locked(_) => None,
    }
}

/// Mutable [`sign_in_contacts`].
pub fn sign_in_contacts_mut(state: &mut AppState) -> Option<&mut ContactsViewState> {
    match &mut state.session {
        VaultSession::Unlocked(u) => Some(&mut u.contacts),
        VaultSession::Onboarding(ob) => ob.pending_vault.as_deref_mut().map(|v| &mut v.contacts),
        VaultSession::Locked(_) => None,
    }
}

/// "Verify code": send the typed code.
pub fn verify_typed_email_code(state: &mut AppState, tx: &mut Tx) {
    let code = secret_string(
        sign_in_contacts(state)
            .map(|c| c.email_code_edit.text.trim().to_owned())
            .unwrap_or_default(),
    );
    dispatch_contacts_command(state, ContactsCommand::VerifyEmailCode { code }, tx);
}

/// "Paste code": take the clipboard text (read only because the button was pressed) when it
/// is a sign-in code, fill the field, and verify it; anything else is left alone.
pub fn paste_email_code(state: &mut AppState, clipboard_text: &str, tx: &mut Tx) {
    let Some(code) = crate::contacts_state::parse_email_code(clipboard_text) else {
        let now = state.clock;
        if let Some(unlocked) = state.unlocked_mut() {
            unlocked.set_toast(strings::ACCOUNT_PASTE_NO_CODE, now, tx);
        } else if let Some(ob) = state.onboarding_mut() {
            ob.error_message = Some(strings::ACCOUNT_PASTE_NO_CODE.to_owned());
        }
        tx.announce(strings::ACCOUNT_PASTE_NO_CODE, LiveRegion::Assertive);
        return;
    };
    let Some(c) = sign_in_contacts_mut(state) else {
        return;
    };
    if c.email_code.is_none() || c.email_code_expired {
        return;
    }
    c.email_code_edit.replace_text(code);
    verify_typed_email_code(state, tx);
}

/// "Use a different email": leave the code step, forget the sent code, and edit the email.
pub fn cancel_email_sign_in(state: &mut AppState, email_input_key: &'static str, tx: &mut Tx) {
    let Some(c) = sign_in_contacts_mut(state) else {
        return;
    };
    c.clear_email_code();
    c.error_message = None;
    if let Some(ob) = state.onboarding_mut() {
        ob.error_message = None;
        ob.status_message = None;
    }
    dispatch_contacts_command(state, ContactsCommand::CancelEmailSignIn, tx);
    tx.focus(email_input_key, false);
}

/// "Send a new code" to the email the last code went to.
pub fn resend_email_code(state: &mut AppState, tx: &mut Tx) {
    let email = sign_in_contacts(state)
        .map(|c| c.email_edit.text.trim().to_owned())
        .unwrap_or_default();
    dispatch_contacts_command(state, ContactsCommand::StartEmailSignIn { email }, tx);
}

/// Reopen the sign-in card at the code-entry step after unlock (the code was sent before the
/// app was backgrounded, locked, or ended): Settings › Account with the email shown and the code
/// field focused so the OS can offer the code from Mail.
fn restore_email_sign_in(
    state: &mut AppState,
    email: String,
    started: EmailCodeStarted,
    expired: bool,
    tx: &mut Tx,
) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };
    let c = &mut unlocked.contacts;
    if c.account.signed_in {
        return;
    }
    // Re-attach while the card already shows this sign-in: leave the screen alone.
    let reopen = c.email_code.is_none();
    c.busy = false;
    c.email_edit.replace_text(email);
    c.show_email_code(started, expired);
    c.error_message = expired.then(|| strings::ACCOUNT_CODE_EXPIRED.to_owned());
    if reopen {
        state.set_settings_section(crate::state::SettingsSection::Account);
        if !expired {
            tx.focus(EMAIL_CODE_INPUT_KEY, false);
        }
        tx.announce(strings::ACCOUNT_CODE_WAITING, LiveRegion::Polite);
    }
}

fn apply_contacts_event_onboarding(state: &mut AppState, ev: ContactsEvent) {
    let Some(ob) = state.onboarding_mut() else {
        return;
    };
    match ev {
        ContactsEvent::Loaded(snap) => {
            ob.handle.checking = false;
            ob.handle.claiming = false;
            if let Some(pending) = ob.pending_vault.as_mut() {
                apply_snapshot_to_view(&mut pending.contacts, *snap);
            }
        }
        ContactsEvent::AccountUpdated(status) => {
            ob.error_message = None;
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.busy = false;
                // A status refresh while a code is on its way keeps the code step.
                if status.signed_in {
                    pending.contacts.clear_email_code();
                }
                pending.contacts.account = status;
            }
        }
        ContactsEvent::AccountSessionChanged { signed_in, email } => {
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.account.signed_in = signed_in;
                pending.contacts.account.email = email;
            }
        }
        ContactsEvent::EmailCodeSent {
            email_hint,
            started,
        } => {
            ob.error_message = None;
            ob.status_message = Some(strings::ACCOUNT_CODE_SENT.replace("{name}", &email_hint));
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.busy = false;
                pending.contacts.show_email_code(started, false);
            }
        }
        ContactsEvent::EmailSignInRestored {
            email,
            started,
            expired,
        } => {
            if let Some(pending) = ob.pending_vault.as_mut()
                && !pending.contacts.account.signed_in
            {
                pending.contacts.busy = false;
                pending.contacts.email_edit.replace_text(email);
                pending.contacts.show_email_code(started, expired);
                ob.error_message = expired.then(|| strings::ACCOUNT_CODE_EXPIRED.to_owned());
            }
        }
        ContactsEvent::EmailCodeExpired => {
            ob.error_message = Some(strings::ACCOUNT_CODE_EXPIRED.to_owned());
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.busy = false;
                pending.contacts.email_code_expired = true;
                pending.contacts.email_code_edit.replace_text(String::new());
            }
        }
        ContactsEvent::HandleChecked { input, result } => {
            ob.handle.checking = false;
            ob.handle.error_message = None;
            let view: HandleCheckView = result.into();
            ob.handle.checked = Some((input.clone(), view.clone()));
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.handle_form.checking = false;
                pending.contacts.handle_form.error_message = None;
                pending.contacts.handle_form.checked = Some((input, view));
            }
        }
        ContactsEvent::MyHandleUpdated(handle) => {
            ob.handle.claiming = false;
            ob.handle.error_message = None;
            ob.handle.confirm_change_open = false;
            ob.handle.confirm_release_open = false;
            ob.error_message = None;
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.my_handle = handle;
                pending.contacts.handle_form.claiming = false;
                pending.contacts.handle_form.error_message = None;
            }
        }
        ContactsEvent::ContactLinkUpdated(link) => {
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.link_matrix = link
                    .as_ref()
                    .and_then(|l| encode_qr_medium(l.url.expose_secret().as_bytes()));
                pending.contacts.contact_link = link;
            }
        }
        ContactsEvent::DirectoryStatus(status) => {
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.directory = status;
                pending.contacts.directory_checking = false;
                pending.contacts.busy = false;
            }
        }
        ContactsEvent::Error { message, .. } => {
            ob.handle.checking = false;
            ob.handle.claiming = false;
            ob.handle.error_message = Some(message.clone());
            ob.error_message = Some(message);
            if let Some(pending) = ob.pending_vault.as_mut() {
                pending.contacts.busy = false;
                pending.contacts.handle_form.checking = false;
                pending.contacts.handle_form.claiming = false;
            }
        }
        _ => {}
    }
}

fn apply_snapshot_to_view(c: &mut ContactsViewState, snapshot: ContactsSnapshot) {
    c.loaded = true;
    c.busy = false;
    c.account = snapshot.account;
    c.my_handle = snapshot.my_handle;
    c.link_matrix = snapshot
        .link
        .as_ref()
        .and_then(|l| encode_qr_medium(l.url.expose_secret().as_bytes()));
    c.contact_link = snapshot.link;
    c.directory = snapshot.directory;
    c.contacts = snapshot.contacts;
    c.requests = snapshot.requests;
    c.inbox = snapshot.inbox;
    c.deliveries = snapshot.deliveries;

    if let Some(ref sel) = c.selected_contact_id
        && !c.contacts.iter().any(|item| &item.contact_id == sel)
    {
        c.selected_contact_id = None;
    }
    if c.selected_contact_id.is_none() {
        c.selected_contact_id = c.contacts.first().map(|item| item.contact_id.clone());
    }

    if let Some(ref sel) = c.selected_inbox_id
        && !c.inbox.iter().any(|entry| &entry.id == sel)
    {
        c.selected_inbox_id = None;
    }
    if c.selected_inbox_id.is_none() {
        c.selected_inbox_id = c.inbox.first().map(|entry| entry.id.clone());
    }
}

/// Apply an off-UI-thread [`ContactsEvent`] delivered by the worker onto [`AppState`].
pub fn apply_contacts_event(state: &mut AppState, ev: ContactsEvent, now: f64, tx: &mut Tx) {
    apply_contacts_event_inner(state, ev, now, tx);
    crate::desktop::tray::sync_active_tray_menu_for_state(state);
}

fn apply_contacts_event_inner(state: &mut AppState, ev: ContactsEvent, now: f64, tx: &mut Tx) {
    if state.session.is_onboarding() {
        apply_contacts_event_onboarding(state, ev);
        return;
    }

    // Handle events that dispatch follow-up commands on `&mut AppState` after updating state.
    let ev = match ev {
        ContactsEvent::InboxRequestUrl { url, .. } => {
            let url_str = url.expose_secret().to_owned();
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked.contacts.busy = false;
                unlocked.views.requests.reset_respond_modal();
                unlocked.views.requests.respond_modal_open = true;
                unlocked
                    .views
                    .requests
                    .respond_url_edit
                    .replace_text(url_str.clone());
                unlocked.views.requests.respond_busy = true;
            }
            dispatch_feature_views_command(
                state,
                FeatureViewsCommand::InspectRequestLink {
                    url: url_str,
                    password: None,
                },
                tx,
            );
            return;
        }
        ContactsEvent::Notice(notice) => {
            if let Some(unlocked) = state.unlocked_mut() {
                match &notice {
                    ContactsNotice::KeyRotated { contact_id }
                    | ContactsNotice::KeyChanged { contact_id } => {
                        if let Some(contact) = unlocked
                            .contacts
                            .contacts
                            .iter_mut()
                            .find(|c| c.contact_id == *contact_id)
                        {
                            contact.trust = TrustState::KeyChanged;
                        }
                    }
                    ContactsNotice::DirectoryAlarm { alarm } => {
                        unlocked.contacts.directory.alarm = Some(*alarm);
                    }
                    _ => {}
                }
                let msg = notice_toast(&unlocked.contacts, &notice);
                unlocked.set_toast(msg, now, tx);
            }
            dispatch_contacts_command(state, ContactsCommand::Refresh, tx);
            return;
        }
        ContactsEvent::EmailSignInRestored {
            email,
            started,
            expired,
        } => {
            restore_email_sign_in(state, email, started, expired, tx);
            return;
        }
        other => other,
    };

    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };

    match ev {
        ContactsEvent::Loaded(snapshot) => {
            apply_snapshot_to_view(&mut unlocked.contacts, *snapshot);
        }
        ContactsEvent::AccountUpdated(status) => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.error_message = None;
            let newly_signed_in = status.signed_in && !c.account.signed_in;
            // A status refresh (e.g. opening Account) while a code is on its way keeps the code
            // step; only a signed-in status ends it.
            if status.signed_in {
                c.clear_email_code();
            }
            c.account = status;
            if newly_signed_in {
                unlocked.set_toast(strings::ACCOUNT_SIGNED_IN, now, tx);
            }
        }
        ContactsEvent::AccountSessionChanged { signed_in, email } => {
            let c = &mut unlocked.contacts;
            c.account.signed_in = signed_in;
            c.account.email = email;
        }
        ContactsEvent::DirectoryChecking => {
            unlocked.contacts.directory_checking = true;
        }
        ContactsEvent::EmailCodeSent {
            email_hint,
            started,
        } => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.error_message = None;
            c.show_email_code(started, false);
            unlocked.set_toast(
                strings::ACCOUNT_CODE_SENT.replace("{name}", &email_hint),
                now,
                tx,
            );
            tx.focus(EMAIL_CODE_INPUT_KEY, false);
        }
        ContactsEvent::EmailCodeExpired => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.email_code_expired = true;
            c.email_code_edit.replace_text(String::new());
            c.error_message = Some(strings::ACCOUNT_CODE_EXPIRED.to_owned());
            tx.announce(strings::ACCOUNT_CODE_EXPIRED, LiveRegion::Assertive);
        }
        ContactsEvent::HandleChecked { input, result } => {
            let c = &mut unlocked.contacts;
            c.handle_form.checking = false;
            c.handle_form.error_message = None;
            c.handle_form.checked = Some((input, result.into()));
        }
        ContactsEvent::MyHandleUpdated(handle) => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.handle_form.claiming = false;
            c.handle_form.error_message = None;
            c.handle_form.confirm_change_open = false;
            c.handle_form.confirm_release_open = false;
            c.handle_form.checked = None;
            c.handle_form.input_edit.replace_text(String::new());
            let had_handle = c.my_handle.is_some();
            c.my_handle = handle;
            if let Some(ref h) = c.my_handle {
                let disp = display_handle(&h.handle);
                unlocked.set_toast(format!("Handle set to {disp}."), now, tx);
            } else if had_handle {
                unlocked.set_toast("Handle released.", now, tx);
            }
        }
        ContactsEvent::ContactLinkUpdated(link) => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.link_matrix = link
                .as_ref()
                .and_then(|l| encode_qr_medium(l.url.expose_secret().as_bytes()));
            c.contact_link = link;
        }
        ContactsEvent::LookupReady(view) => {
            let c = &mut unlocked.contacts;
            c.add_busy = false;
            c.add_owner_changed_confirmed = false;
            c.error_message = None;
            c.lookup = Some(*view);
        }
        ContactsEvent::ShareRecipientResolved { input, view } => {
            if let Some(modal) = unlocked.contacts.share_modal.as_mut() {
                modal.resolving = false;
                // A reply for text the user has since changed is dropped.
                if modal.recipient_edit.text.trim() == input.trim() {
                    modal.error_message = None;
                    modal.resolved = Some((input, *view));
                }
            }
        }
        ContactsEvent::LanOfferReady { payload } => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.error_message = None;
            c.lan_offer_matrix = encode_qr_medium(payload.expose_secret().as_bytes());
            c.lan_offer = Some(payload);
        }
        ContactsEvent::ContactUpdated(contact) => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.add_busy = false;
            c.error_message = None;

            let display = contact.display_name();
            let cid = contact.contact_id.clone();
            let mut toast: Option<String> = None;

            if c.add_modal_open && contact.status == ContactStatus::WaitingForThem {
                c.add_modal_open = false;
                c.add_owner_changed_confirmed = false;
                c.add_input_edit.replace_text(String::new());
                c.add_intro_edit.replace_text(String::new());
                c.lookup = None;
                c.selected_contact_id = Some(cid.clone());
                toast = Some(strings::ADD_REQUEST_SENT.replace("{handle}", &display));
            } else if contact.provenance == "lan"
                && (c.lan_offer.is_some()
                    || c.add_modal_open
                    || !c.contacts.iter().any(|x| x.contact_id == cid))
            {
                c.lan_offer = None;
                c.lan_offer_matrix = None;
                c.add_modal_open = false;
                c.add_input_edit.replace_text(String::new());
                c.add_intro_edit.replace_text(String::new());
                c.lookup = None;
                c.scanning = false;
                c.selected_contact_id = Some(cid.clone());
                toast = Some(strings::ADD_IN_PERSON_DONE.replace("{name}", &display));
            }

            if c.verify_contact_id.as_deref() == Some(cid.as_str())
                && contact.trust == TrustState::Verified
            {
                c.verify_contact_id = None;
                if let Some(mut digits) = c.verify_digits.take() {
                    digits.zeroize();
                }
                c.verify_qr = None;
                c.verify_qr_matrix = None;
                c.verify_paste_edit.replace_text(String::new());
                c.verify_confirm_open = false;
                c.scanning = false;
                toast = Some(strings::VERIFY_DONE.replace("{name}", &display));
            }

            if c.key_changed_contact_id.as_deref() == Some(cid.as_str())
                && contact.trust != TrustState::KeyChanged
            {
                c.key_changed_contact_id = None;
            }
            if c.confirm_block_contact_id.as_deref() == Some(cid.as_str()) {
                c.confirm_block_contact_id = None;
            }
            if c.rename_contact_id.as_deref() == Some(cid.as_str()) {
                c.rename_contact_id = None;
                c.rename_edit.replace_text(String::new());
            }

            if contact.status != ContactStatus::WantsToConnect {
                c.requests.retain(|r| r.contact.contact_id != cid);
                c.inbox
                    .retain(|e| !(e.kind == InboxEntryKind::ConnectRequest && e.id == cid));
            }
            for entry in &mut c.inbox {
                if entry.from.contact_id == cid {
                    entry.from = contact.clone();
                }
            }
            upsert_contact_sorted(&mut c.contacts, contact);
            if c.selected_contact_id.is_none() {
                c.selected_contact_id = c.contacts.first().map(|x| x.contact_id.clone());
            }

            if let Some(msg) = toast {
                unlocked.set_toast(msg, now, tx);
            }
        }
        ContactsEvent::ContactRemoved { contact_id } => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.contacts.retain(|x| x.contact_id != contact_id);
            c.requests.retain(|r| r.contact.contact_id != contact_id);
            c.inbox
                .retain(|e| !(e.kind == InboxEntryKind::ConnectRequest && e.id == contact_id));
            if c.confirm_remove_contact_id.as_deref() == Some(contact_id.as_str()) {
                c.confirm_remove_contact_id = None;
            }
            if c.selected_contact_id.as_deref() == Some(contact_id.as_str()) {
                c.selected_contact_id = c.contacts.first().map(|x| x.contact_id.clone());
            }
        }
        ContactsEvent::SecurityCodeLoaded {
            contact_id,
            digits,
            qr_payload,
        } => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            if c.verify_contact_id.as_deref() == Some(contact_id.as_str())
                || c.verify_contact_id.is_none()
            {
                c.verify_contact_id = Some(contact_id);
                if let Some(mut prev) = c.verify_digits.take() {
                    prev.zeroize();
                }
                c.verify_digits = Some(digits);
                c.verify_qr_matrix = encode_qr_medium(qr_payload.expose_secret().as_bytes());
                c.verify_qr = Some(qr_payload);
            }
        }
        ContactsEvent::Shared(outcome) => {
            let outcome = *outcome;
            let name = outcome.contact.display_name();
            let done_msg = match outcome.delivery.state {
                DeliveryState::Sent => strings::SHARE_DONE.replace("{name}", &name),
                DeliveryState::QueuedUntilAccepted => {
                    strings::SHARE_QUEUED.replace("{name}", &name)
                }
            };
            if let Some(created_send) = outcome.send
                && !unlocked
                    .views
                    .sends
                    .sends
                    .iter()
                    .any(|s| s.id == created_send.record.id)
            {
                unlocked.views.sends.sends.insert(0, created_send.record);
            }
            if let Some(created_req) = outcome.request
                && !unlocked
                    .views
                    .requests
                    .requests
                    .iter()
                    .any(|r| r.id == created_req.record.id)
            {
                unlocked
                    .views
                    .requests
                    .requests
                    .insert(0, created_req.record);
            }
            let c = &mut unlocked.contacts;
            c.deliveries.retain(|d| d.id != outcome.delivery.id);
            c.deliveries.insert(0, outcome.delivery);
            upsert_contact_sorted(&mut c.contacts, outcome.contact);

            if let Some(modal) = c.share_modal.as_mut() {
                modal.busy = false;
                modal.error_message = None;
                modal.done_message = Some(done_msg.clone());
                modal.pending_url = None;
                modal.pending_new_send = None;
                modal.pending_new_request = None;
            }
            unlocked.set_toast(done_msg, now, tx);
        }
        ContactsEvent::InboxPreview(preview) => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.error_message = None;
            // Keep the typed password: "Save to vault" reopens the link with it.
            c.inbox_password_entry_id = None;
            c.inbox_preview = Some(*preview);
        }
        ContactsEvent::InboxSaved {
            entry_id,
            item_id,
            grant_to_agent,
        } => {
            let sender_name = unlocked
                .contacts
                .inbox
                .iter()
                .find(|e| e.id == entry_id)
                .map(|e| e.from.display_name());
            {
                let c = &mut unlocked.contacts;
                c.busy = false;
                c.inbox.retain(|e| e.id != entry_id);
                if c.selected_inbox_id.as_deref() == Some(entry_id.as_str()) {
                    c.selected_inbox_id = c.inbox.first().map(|e| e.id.clone());
                }
                if c.inbox_preview
                    .as_ref()
                    .is_some_and(|p| p.entry_id == entry_id)
                {
                    c.inbox_preview = None;
                    c.inbox_password_edit.replace_text(String::new());
                }
            }
            if grant_to_agent {
                let scope = arxiph_agent::agent_handle::delivery_scope(item_id);
                unlocked.seat_modal.reset();
                unlocked.seat_modal.open = true;
                unlocked.seat_modal.selected_item_ids = scope.item_ids;
                unlocked.seat_modal.allow_proposals = scope.allow_proposals;
                unlocked.seat_modal.include_attachments = scope.include_attachments;
                unlocked.seat_modal.access_mode =
                    arxiph_agent::agent_handle::AGENT_DELIVERY_ACCESS_MODE;
                unlocked.seat_modal.ttl_secs =
                    arxiph_agent::agent_handle::AGENT_DELIVERY_EXPIRES_IN_SECS;
                if let Some(sender) = sender_name {
                    let label = arxiph_agent::agent_handle::delivery_grant_label("Agent", &sender);
                    unlocked.seat_modal.label_edit.replace_text(label);
                }
            }
            unlocked.set_toast(strings::INBOX_SAVED, now, tx);
        }
        ContactsEvent::DirectoryStatus(status) => {
            let c = &mut unlocked.contacts;
            c.busy = false;
            c.directory_checking = false;
            c.directory = status;
        }
        ContactsEvent::Error { message, code } => {
            let c = &mut unlocked.contacts;
            let was_handle_form_busy = c.handle_form.checking || c.handle_form.claiming;
            c.busy = false;
            c.directory_checking = false;
            c.add_busy = false;
            c.handle_form.checking = false;
            c.handle_form.claiming = false;

            if matches!(
                code,
                Some(PB_CODE_LINK_PASSWORD_REQUIRED | PB_CODE_LINK_PASSWORD_WRONG)
            ) {
                let entry_id = c
                    .inbox_preview
                    .as_ref()
                    .map(|p| p.entry_id.clone())
                    .or_else(|| c.selected_inbox_id.clone())
                    .or_else(|| c.inbox.first().map(|e| e.id.clone()));
                let sender = entry_id
                    .as_deref()
                    .and_then(|id| c.inbox.iter().find(|e| e.id == id))
                    .map_or_else(
                        || strings::UNNAMED_CONTACT.to_owned(),
                        |e| e.from.display_name(),
                    );
                let template = if code == Some(PB_CODE_LINK_PASSWORD_WRONG) {
                    strings::INBOX_PASSWORD_WRONG
                } else {
                    strings::INBOX_PASSWORD_PROMPT
                };
                c.inbox_password_entry_id = entry_id;
                c.error_message = Some(template.replace("{name}", &sender));
                tx.focus("inbox/password-input", false);
                return;
            }

            if c.share_modal.is_some() {
                let key_changed_cid = if code == Some(PB_CODE_CONTACT_KEY_CHANGED) {
                    c.share_modal.as_ref().and_then(|modal| {
                        modal.selected_contact_id.clone().or_else(|| {
                            let parsed = parse_recipient(modal.recipient_edit.text.trim()).ok()?;
                            c.contacts
                                .iter()
                                .find(|x| x.handle.as_deref() == Some(parsed.handle.as_str()))
                                .map(|x| x.contact_id.clone())
                        })
                    })
                } else {
                    None
                };
                if let Some(cid) = key_changed_cid {
                    if let Some(contact) = c.contacts.iter_mut().find(|x| x.contact_id == cid) {
                        contact.trust = TrustState::KeyChanged;
                    }
                    if let Some(mut modal) = c.share_modal.take() {
                        modal.clear_and_zeroize();
                    }
                    c.key_changed_contact_id = Some(cid);
                } else if let Some(modal) = c.share_modal.as_mut() {
                    modal.busy = false;
                    modal.resolving = false;
                    modal.error_message = Some(message);
                }
            } else if c.add_modal_open
                || c.verify_contact_id.is_some()
                || c.lan_offer.is_some()
                || c.inbox_preview.is_some()
                || c.rename_contact_id.is_some()
            {
                c.error_message = Some(message);
            } else if was_handle_form_busy
                || c.handle_form.confirm_change_open
                || c.handle_form.confirm_release_open
            {
                c.handle_form.error_message = Some(message);
            } else {
                c.error_message = Some(message.clone());
                unlocked.set_toast(message, now, tx);
            }
        }
        ContactsEvent::InboxRequestUrl { .. }
        | ContactsEvent::Notice(_)
        | ContactsEvent::EmailSignInRestored { .. } => {}
    }
}

/// Dismiss the top-most open contacts, share, or account confirmation modal on `Escape`.
pub fn dismiss_open_overlay(unlocked: &mut ZeroizingVaultState) -> bool {
    let c = &mut unlocked.contacts;
    if c.verify_confirm_open {
        c.verify_confirm_open = false;
        return true;
    }
    if c.handle_form.confirm_change_open {
        c.handle_form.confirm_change_open = false;
        return true;
    }
    if c.handle_form.confirm_release_open {
        c.handle_form.confirm_release_open = false;
        return true;
    }
    if c.confirm_identity_reset_open {
        c.confirm_identity_reset_open = false;
        return true;
    }
    if c.confirm_remove_contact_id.is_some() {
        c.confirm_remove_contact_id = None;
        return true;
    }
    if c.confirm_block_contact_id.is_some() {
        c.confirm_block_contact_id = None;
        return true;
    }
    if let Some(mut modal) = c.share_modal.take() {
        modal.clear_and_zeroize();
        return true;
    }
    if c.inbox_preview.is_some() {
        c.inbox_preview = None;
        c.inbox_password_edit.replace_text(String::new());
        return true;
    }
    if c.key_changed_contact_id.is_some() {
        c.key_changed_contact_id = None;
        return true;
    }
    if c.verify_contact_id.is_some() {
        c.verify_contact_id = None;
        if let Some(mut digits) = c.verify_digits.take() {
            digits.zeroize();
        }
        c.verify_qr = None;
        c.verify_qr_matrix = None;
        c.verify_paste_edit.replace_text(String::new());
        c.scanning = false;
        return true;
    }
    if c.rename_contact_id.is_some() {
        c.rename_contact_id = None;
        c.rename_edit.replace_text(String::new());
        return true;
    }
    if c.lan_offer.is_some() {
        c.lan_offer = None;
        c.lan_offer_matrix = None;
        c.scanning = false;
        return true;
    }
    if c.add_modal_open {
        c.add_modal_open = false;
        c.add_input_edit.replace_text(String::new());
        c.add_intro_edit.replace_text(String::new());
        c.add_busy = false;
        c.lookup = None;
        c.scanning = false;
        return true;
    }
    if c.scanning {
        c.scanning = false;
        return true;
    }
    false
}

/// Open the "Add contact" modal and focus the handle / contact-link field.
pub fn open_add_contact(state: &mut AppState, tx: &mut Tx) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };
    let c = &mut unlocked.contacts;
    c.add_modal_open = true;
    c.add_input_edit.replace_text(String::new());
    c.add_intro_edit.replace_text(String::new());
    c.add_busy = false;
    c.lookup = None;
    c.error_message = None;
    tx.focus("contacts/add-modal/input", false);
    tx.announce(strings::ADD_TITLE, LiveRegion::Polite);
}

/// Open the "Verify" modal for `contact_id` and request its 60-digit code and QR payload.
pub fn open_verify(state: &mut AppState, contact_id: String, tx: &mut Tx) {
    {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let c = &mut unlocked.contacts;
        c.key_changed_contact_id = None;
        c.verify_contact_id = Some(contact_id.clone());
        if let Some(mut digits) = c.verify_digits.take() {
            digits.zeroize();
        }
        c.verify_qr = None;
        c.verify_qr_matrix = None;
        c.verify_paste_edit.replace_text(String::new());
        c.verify_confirm_open = false;
        c.error_message = None;
    }
    dispatch_contacts_command(state, ContactsCommand::LoadSecurityCode { contact_id }, tx);
    tx.announce("Verify security code", LiveRegion::Polite);
}

/// Item types that can be shared with a contact as a one-time Send copy (§7.1).
#[must_use]
pub const fn is_contact_shareable(item_type: ItemType) -> bool {
    matches!(
        item_type,
        ItemType::Login | ItemType::SecureNote | ItemType::ApiCredential
    )
}

/// Build the one-time Send copy of `item` shared with a contact (§7.1 item defaults), or the
/// user-facing reason it cannot be shared.
fn item_share_request(
    item: &VaultItem,
    vd_configured: bool,
) -> Result<CreateSendRequest, &'static str> {
    let title = item.metadata.title.clone();
    let item_id = item.metadata.id;
    let mut req = match &item.payload.content {
        ItemContent::Login(login) => {
            if login.username.is_none() && login.password.is_none() && item.payload.notes.is_none()
            {
                return Err("This login has no username, password or notes to share.");
            }
            CreateSendRequest {
                name: title.clone(),
                kind: SendKind::Credential,
                source_item_id: Some(item_id),
                text: None,
                username: login.username.clone(),
                password: login.password.clone(),
                notes: item.payload.notes.clone(),
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::After(Duration::from_secs(ITEM_SHARE_EXPIRY_SECS)),
                password_mode: LinkPassword::None,
                max_opens: Some(ITEM_SHARE_MAX_OPENS),
                link_base: None,
                available_offline: vd_configured,
            }
        }
        ItemContent::ApiCredential(api) => CreateSendRequest {
            name: title.clone(),
            kind: SendKind::Credential,
            source_item_id: Some(item_id),
            text: None,
            username: api.key_id.clone(),
            password: Some(api.secret.clone()),
            notes: item.payload.notes.clone(),
            file_name: None,
            file_mime: None,
            file_bytes: None,
            hide_sender: false,
            expires: Expiry::After(Duration::from_secs(ITEM_SHARE_EXPIRY_SECS)),
            password_mode: LinkPassword::None,
            max_opens: Some(ITEM_SHARE_MAX_OPENS),
            link_base: None,
            available_offline: vd_configured,
        },
        ItemContent::SecureNote(note) => {
            let text = if !note.body.expose_secret().is_empty() {
                Some(note.body.clone())
            } else {
                item.payload.notes.clone()
            };
            if text.is_none() {
                return Err("This note is empty.");
            }
            CreateSendRequest {
                name: title.clone(),
                kind: SendKind::Text,
                source_item_id: Some(item_id),
                text,
                username: None,
                password: None,
                notes: item.payload.notes.clone(),
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::After(Duration::from_secs(ITEM_SHARE_EXPIRY_SECS)),
                password_mode: LinkPassword::None,
                max_opens: Some(ITEM_SHARE_MAX_OPENS),
                link_base: None,
                available_offline: vd_configured,
            }
        }
        _ => return Err(strings::SHARE_ITEM_TYPE_UNSUPPORTED),
    };
    apply_item_share_defaults(&mut req, vd_configured);
    Ok(req)
}

/// Open the share-to-contact modal for a vault item (Login, SecureNote, or ApiCredential).
pub fn open_share_for_item(state: &mut AppState, item_id: ItemId, tx: &mut Tx) {
    let now = state.clock;
    let vd_configured = state
        .unlocked()
        .is_some_and(|u| virtual_device_configured(state, u));
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };

    let cached_item = unlocked.item_cache.get(&item_id).cloned().or_else(|| {
        unlocked
            .selected_item
            .as_ref()
            .filter(|item| item.metadata.id == item_id)
            .cloned()
    });

    let Some(item) = cached_item else {
        let supported = unlocked
            .items
            .iter()
            .find(|e| e.metadata.id == item_id)
            .is_some_and(|e| is_contact_shareable(e.metadata.item_type));
        if supported {
            unlocked.set_toast(
                "Open this item once before sharing it with a contact.",
                now,
                tx,
            );
        } else {
            unlocked.set_toast(strings::SHARE_ITEM_TYPE_UNSUPPORTED, now, tx);
        }
        return;
    };

    let title = item.metadata.title.clone();
    let req = match item_share_request(&item, vd_configured) {
        Ok(req) => req,
        Err(reason) => {
            unlocked.set_toast(reason, now, tx);
            return;
        }
    };

    unlocked.contacts.share_modal = Some(ShareModalState {
        subject: ShareSubjectView::Item { item_id, title },
        recipient_edit: TextEdit::new(String::new()),
        selected_contact_id: None,
        message_edit: TextEdit::new(String::new()),
        role: VaultRole::Editor,
        busy: false,
        error_message: None,
        done_message: None,
        pending_url: None,
        pending_new_send: Some(Box::new(req)),
        pending_new_request: None,
        item_picker: None,
        resolved: None,
        resolving: false,
    });
    tx.focus("share-contact/to", false);
    tx.announce(strings::SHARE_TITLE, LiveRegion::Polite);
}

/// Open the share-to-contact modal from a contact's inspector: the recipient is fixed to the
/// contact and an item picker lets the user choose what to share (preselecting the selected
/// item when it is shareable). A contact whose code changed opens the key-change review instead.
pub fn open_share_for_contact(state: &mut AppState, contact_id: String, tx: &mut Tx) {
    let now = state.clock;
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };
    let Some(contact) = unlocked
        .contacts
        .contacts
        .iter()
        .find(|c| c.contact_id == contact_id)
        .cloned()
    else {
        return;
    };
    if contact.trust == TrustState::KeyChanged {
        unlocked.contacts.key_changed_contact_id = Some(contact_id);
        tx.announce(
            "Review security code change before sharing",
            LiveRegion::Polite,
        );
        return;
    }
    let preselect = unlocked
        .selected_item
        .as_ref()
        .filter(|i| !i.metadata.is_deleted() && is_contact_shareable(i.metadata.item_type))
        .map(|i| i.metadata.id)
        .or_else(|| {
            unlocked
                .items
                .iter()
                .find(|e| !e.metadata.is_deleted() && is_contact_shareable(e.metadata.item_type))
                .map(|e| e.metadata.id)
        });
    let Some(item_id) = preselect else {
        unlocked.set_toast(strings::SHARE_NO_SHAREABLE_ITEMS, now, tx);
        return;
    };
    let recipient_text = contact
        .handle
        .as_deref()
        .map_or_else(|| contact.display_name(), display_handle);
    unlocked.contacts.share_modal = Some(ShareModalState {
        subject: ShareSubjectView::Item {
            item_id,
            title: String::new(),
        },
        recipient_edit: TextEdit::new(recipient_text),
        selected_contact_id: Some(contact_id),
        message_edit: TextEdit::new(String::new()),
        role: VaultRole::Editor,
        busy: false,
        error_message: None,
        done_message: None,
        pending_url: None,
        pending_new_send: None,
        pending_new_request: None,
        item_picker: Some(TextEdit::new(String::new())),
        resolved: None,
        resolving: false,
    });
    choose_share_item(state, item_id, tx);
    tx.focus("share-contact/item-filter", false);
    tx.announce(strings::SHARE_TITLE, LiveRegion::Polite);
}

/// Switch the open share modal's item subject to `item_id`. Builds the Send copy from the
/// decrypted item cache; an item not decrypted yet is loaded by the worker first and the copy
/// is built when it arrives ([`share_item_loaded`]).
pub fn choose_share_item(state: &mut AppState, item_id: ItemId, tx: &mut Tx) {
    let vd_configured = state
        .unlocked()
        .is_some_and(|u| virtual_device_configured(state, u));
    let mut load = false;
    {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let title = unlocked
            .items
            .iter()
            .find(|e| e.metadata.id == item_id)
            .map(|e| e.metadata.title.clone())
            .unwrap_or_default();
        let cached = unlocked.item_cache.get(&item_id).cloned();
        let Some(modal) = unlocked.contacts.share_modal.as_mut() else {
            return;
        };
        modal.subject = ShareSubjectView::Item { item_id, title };
        modal.error_message = None;
        modal.done_message = None;
        modal.pending_new_send = None;
        match cached {
            Some(item) => match item_share_request(&item, vd_configured) {
                Ok(req) => modal.pending_new_send = Some(Box::new(req)),
                Err(reason) => modal.error_message = Some(reason.to_owned()),
            },
            None => load = true,
        }
    }
    if load {
        if let Some(worker) = &state.worker {
            let _ = worker.send(WorkerCommand::LoadItem { item_id });
        } else if let Some(modal) = state
            .unlocked_mut()
            .and_then(|u| u.contacts.share_modal.as_mut())
        {
            modal.error_message = Some(strings::GENERIC_ERROR.to_owned());
        }
    }
    tx.instant();
}

/// Worker delivered a decrypted item: finish an item share waiting for it. Returns `true`
/// when the share modal consumed it (the caller then caches the item).
pub fn share_item_loaded(state: &mut AppState, item: &VaultItem) -> bool {
    let vd_configured = state
        .unlocked()
        .is_some_and(|u| virtual_device_configured(state, u));
    let Some(modal) = state
        .unlocked_mut()
        .and_then(|u| u.contacts.share_modal.as_mut())
    else {
        return false;
    };
    let waiting = matches!(
        modal.subject,
        ShareSubjectView::Item { item_id, .. } if item_id == item.metadata.id
    ) && modal.pending_new_send.is_none()
        && modal.error_message.is_none();
    if !waiting {
        return false;
    }
    match item_share_request(item, vd_configured) {
        Ok(req) => modal.pending_new_send = Some(Box::new(req)),
        Err(reason) => modal.error_message = Some(reason.to_owned()),
    }
    true
}

/// Open the share-to-contact modal for the most recently created Send (`views.sends.last_created`).
pub fn open_share_for_created_send(state: &mut AppState, tx: &mut Tx) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };
    let Some(created) = unlocked.views.sends.last_created.as_ref() else {
        return;
    };
    let send_id = created.record.id;
    let title = created.record.name.clone();
    let url = created.url.clone();

    unlocked.contacts.share_modal = Some(ShareModalState {
        subject: ShareSubjectView::CreatedSend { send_id, title },
        recipient_edit: TextEdit::new(String::new()),
        selected_contact_id: None,
        message_edit: TextEdit::new(String::new()),
        role: VaultRole::Editor,
        busy: false,
        error_message: None,
        done_message: None,
        pending_url: Some(url),
        pending_new_send: None,
        pending_new_request: None,
        item_picker: None,
        resolved: None,
        resolving: false,
    });
    tx.focus("share-contact/to", false);
    tx.announce(strings::SHARE_TITLE, LiveRegion::Polite);
}

/// Open the share-to-contact modal to invite a contact to `share_id`.
pub fn open_share_for_shared_vault(state: &mut AppState, share_id: String, tx: &mut Tx) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };
    let name = unlocked
        .feature_views
        .shared_vaults
        .vaults
        .iter()
        .find(|v| v.share_id == share_id)
        .map_or_else(|| "Shared vault".to_owned(), |v| v.name.clone());

    unlocked.contacts.share_modal = Some(ShareModalState {
        subject: ShareSubjectView::SharedVault { share_id, name },
        recipient_edit: TextEdit::new(String::new()),
        selected_contact_id: None,
        message_edit: TextEdit::new(String::new()),
        role: VaultRole::Editor,
        busy: false,
        error_message: None,
        done_message: None,
        pending_url: None,
        pending_new_send: None,
        pending_new_request: None,
        item_picker: None,
        resolved: None,
        resolving: false,
    });
    tx.focus("share-contact/to", false);
    tx.announce(strings::SHARE_TITLE, LiveRegion::Polite);
}

/// Open the share-to-contact modal for the most recently created Request (`views.requests.last_created`).
pub fn open_share_for_created_request(state: &mut AppState, tx: &mut Tx) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };
    let Some(created) = unlocked.views.requests.last_created.as_ref() else {
        return;
    };
    let request_id = created.record.id;
    let title = created.record.title.clone();
    let url = created.url.clone();

    unlocked.contacts.share_modal = Some(ShareModalState {
        subject: ShareSubjectView::CreatedRequest { request_id, title },
        recipient_edit: TextEdit::new(String::new()),
        selected_contact_id: None,
        message_edit: TextEdit::new(String::new()),
        role: VaultRole::Editor,
        busy: false,
        error_message: None,
        done_message: None,
        pending_url: Some(url),
        pending_new_send: None,
        pending_new_request: None,
        item_picker: None,
        resolved: None,
        resolving: false,
    });
    tx.focus("share-contact/to", false);
    tx.announce(strings::SHARE_TITLE, LiveRegion::Polite);
}

/// Where the share modal's typed recipient stands before sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareRecipientCheck {
    /// A chosen contact, a contact's handle or nickname, or nothing typed: no lookup needed.
    NotNeeded,
    /// A typed `@handle` that is not a contact: look it up first (the trimmed input).
    LookUp(String),
    /// Looked up for the current text.
    Resolved,
}

/// Whether the share modal's recipient must be looked up in the directory before sending, so
/// the user sees who a typed handle resolves to.
#[must_use]
pub fn share_recipient_check(
    contacts: &ContactsViewState,
    modal: &ShareModalState,
) -> ShareRecipientCheck {
    if modal.selected_contact_id.is_some() {
        return ShareRecipientCheck::NotNeeded;
    }
    let typed = modal.recipient_edit.text.trim();
    let Ok(addr) = parse_recipient(typed) else {
        return ShareRecipientCheck::NotNeeded;
    };
    let known = contacts.contacts.iter().any(|c| {
        c.handle.as_deref() == Some(addr.handle.as_str())
            || c.nickname
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(typed))
    });
    if known {
        return ShareRecipientCheck::NotNeeded;
    }
    match &modal.resolved {
        Some((input, _)) if input.trim() == typed => ShareRecipientCheck::Resolved,
        _ => ShareRecipientCheck::LookUp(typed.to_owned()),
    }
}

/// Look up the share modal's typed handle ([`ContactsCommand::ResolveShareRecipient`]).
pub fn resolve_share_recipient(state: &mut AppState, tx: &mut Tx) {
    let input = state.unlocked().and_then(|u| {
        let modal = u.contacts.share_modal.as_ref()?;
        match share_recipient_check(&u.contacts, modal) {
            ShareRecipientCheck::LookUp(input) if !modal.resolving => Some(input),
            _ => None,
        }
    });
    if let Some(input) = input {
        dispatch_contacts_command(state, ContactsCommand::ResolveShareRecipient { input }, tx);
    }
}

/// Validate the open share modal and dispatch [`ContactsCommand::Share`]. A typed handle that
/// is not a contact is looked up first; sharing needs a second press once the modal shows who
/// it resolved to.
pub fn submit_share(state: &mut AppState, tx: &mut Tx) {
    let gate = state.unlocked().and_then(|u| {
        let modal = u.contacts.share_modal.as_ref()?;
        Some((
            share_recipient_check(&u.contacts, modal),
            modal
                .resolved
                .as_ref()
                .map(|(_, view)| view.status == LookupStatus::Unavailable),
        ))
    });
    match gate {
        Some((ShareRecipientCheck::LookUp(_), _)) => {
            resolve_share_recipient(state, tx);
            return;
        }
        Some((ShareRecipientCheck::Resolved, Some(true))) => return,
        _ => {}
    }
    let built: Result<ShareToContactRequest, String> = {
        let Some(unlocked) = state.unlocked() else {
            return;
        };
        let Some(modal) = unlocked.contacts.share_modal.as_ref() else {
            return;
        };
        if modal.busy {
            return;
        }

        let recipient = if let Some(contact_id) = modal.selected_contact_id.clone() {
            Ok(ShareRecipient::Contact { contact_id })
        } else {
            let typed = modal.recipient_edit.text.trim();
            if typed.is_empty() {
                Err(MSG_EMPTY.to_owned())
            } else {
                match parse_recipient(typed) {
                    Ok(addr) => {
                        if addr.for_agent
                            && matches!(modal.subject, ShareSubjectView::SharedVault { .. })
                        {
                            let agent = display_agent_address(&addr.handle);
                            Err(strings::SHARE_AGENT_VAULT_REFUSED.replace("{agent}", &agent))
                        } else {
                            Ok(ShareRecipient::Handle {
                                input: typed.to_owned(),
                            })
                        }
                    }
                    Err(err) => {
                        let needle = typed.to_lowercase();
                        let by_nickname = unlocked.contacts.contacts.iter().find(|c| {
                            c.nickname
                                .as_deref()
                                .is_some_and(|n| n.to_lowercase() == needle)
                        });
                        if let Some(contact) = by_nickname {
                            Ok(ShareRecipient::Contact {
                                contact_id: contact.contact_id.clone(),
                            })
                        } else {
                            Err(err.message().to_owned())
                        }
                    }
                }
            }
        };

        recipient.and_then(|recipient| {
            let subject = match &modal.subject {
                ShareSubjectView::Item { .. } => modal
                    .pending_new_send
                    .clone()
                    .map(|request| ShareSubject::NewSend { request })
                    .ok_or_else(|| strings::GENERIC_ERROR.to_owned()),
                ShareSubjectView::CreatedSend { send_id, title } => modal
                    .pending_url
                    .clone()
                    .map(|url| ShareSubject::CreatedSend {
                        send_id: *send_id,
                        name: title.clone(),
                        url,
                    })
                    .ok_or_else(|| strings::DELIVERY_RESEND_UNAVAILABLE.to_owned()),
                ShareSubjectView::SharedVault { share_id, name } => Ok(ShareSubject::SharedVault {
                    share_id: share_id.clone(),
                    name: name.clone(),
                    role: modal.role.clone(),
                }),
                ShareSubjectView::CreatedRequest { request_id, title } => modal
                    .pending_url
                    .clone()
                    .map(|url| ShareSubject::CreatedRequest {
                        request_id: *request_id,
                        title: title.clone(),
                        url,
                    })
                    .ok_or_else(|| strings::DELIVERY_RESEND_UNAVAILABLE.to_owned()),
                ShareSubjectView::NewRequest { .. } => modal
                    .pending_new_request
                    .clone()
                    .map(|request| ShareSubject::NewRequest { request })
                    .ok_or_else(|| strings::GENERIC_ERROR.to_owned()),
            }?;

            let msg_raw = modal.message_edit.text.trim();
            let message = (!msg_raw.is_empty()).then(|| msg_raw.to_owned());

            Ok(ShareToContactRequest {
                recipient,
                subject,
                message,
            })
        })
    };

    match built {
        Ok(req) => {
            dispatch_contacts_command(
                state,
                ContactsCommand::Share {
                    request: Box::new(req),
                },
                tx,
            );
        }
        Err(msg) => {
            if let Some(unlocked) = state.unlocked_mut()
                && let Some(modal) = unlocked.contacts.share_modal.as_mut()
            {
                modal.error_message = Some(msg);
            }
        }
    }
}

/// Close the share-to-contact modal and wipe its pending secret buffers.
pub fn close_share(state: &mut AppState) {
    if let Some(unlocked) = state.unlocked_mut()
        && let Some(mut modal) = unlocked.contacts.share_modal.take()
    {
        modal.clear_and_zeroize();
    }
}

/// Route a scanned or pasted payload when contacts is expecting a scan (`contacts.scanning`
/// or an add / LAN / verify contacts modal is open).
///
/// Returns `false` when contacts is not expecting a scan so the caller falls back to the
/// device-invite scanner.
pub fn route_scanned_payload(state: &mut AppState, payload: Vec<u8>, tx: &mut Tx) -> bool {
    let verify_contact_id = {
        let Some(unlocked) = state.unlocked_mut() else {
            return false;
        };
        let c = &mut unlocked.contacts;
        let expecting = c.scanning
            || c.verify_contact_id.is_some()
            || c.add_modal_open
            || c.lan_offer.is_some();
        if !expecting {
            return false;
        }
        c.scanning = false;
        c.verify_contact_id.clone()
    };

    let classified = classify_contact_payload(&payload);
    if let Some(contact_id) = verify_contact_id {
        match classified {
            ContactQrPayload::VerifyCode(qr) => {
                dispatch_contacts_command(
                    state,
                    ContactsCommand::MarkVerified {
                        contact_id,
                        scanned_qr: Some(secret_string(qr)),
                    },
                    tx,
                );
            }
            _ => {
                if let Some(unlocked) = state.unlocked_mut() {
                    unlocked.contacts.error_message = Some(strings::ADD_NOT_RECOGNISED.to_owned());
                }
            }
        }
        return true;
    }

    match classified {
        ContactQrPayload::Handle(input) => {
            dispatch_contacts_command(state, ContactsCommand::LookupHandle { input }, tx);
        }
        ContactQrPayload::ContactLink(url) => {
            dispatch_contacts_command(
                state,
                ContactsCommand::OpenContactLink {
                    url: secret_string(url),
                },
                tx,
            );
        }
        ContactQrPayload::LanPairing(_) => {
            dispatch_contacts_command(
                state,
                ContactsCommand::SubmitContactPayload {
                    payload: secret_bytes(payload),
                },
                tx,
            );
        }
        ContactQrPayload::VerifyCode(_) | ContactQrPayload::NotContact => {
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked.contacts.error_message = Some(strings::ADD_NOT_RECOGNISED.to_owned());
            }
        }
    }
    true
}

/// Format a [`ContactsNotice`] into its localized toast message using `NOTICE_*` / `DIRECTORY_ALARM_*`.
#[must_use]
pub fn notice_toast(view: &ContactsViewState, notice: &ContactsNotice) -> String {
    match notice {
        ContactsNotice::RequestReceived { .. } => strings::NOTICE_REQUEST_RECEIVED.to_owned(),
        ContactsNotice::RequestAccepted { contact_id } => {
            strings::NOTICE_REQUEST_ACCEPTED.replace("{name}", &view.contact_name(contact_id))
        }
        ContactsNotice::KeyRotated { contact_id } => {
            strings::NOTICE_KEY_ROTATED.replace("{name}", &view.contact_name(contact_id))
        }
        ContactsNotice::KeyChanged { contact_id } => {
            strings::NOTICE_KEY_CHANGED.replace("{name}", &view.contact_name(contact_id))
        }
        ContactsNotice::RemovedByThem { contact_id } => {
            strings::NOTICE_REMOVED.replace("{name}", &view.contact_name(contact_id))
        }
        ContactsNotice::DeliveryReceived { contact_id } => {
            strings::NOTICE_DELIVERY.replace("{name}", &view.contact_name(contact_id))
        }
        ContactsNotice::RequestExpired { contact_id } => {
            strings::NOTICE_REQUEST_EXPIRED.replace("{name}", &view.contact_name(contact_id))
        }
        ContactsNotice::DirectoryAlarm { alarm } => match alarm {
            HandlesAlarm::BindingUnexpected => strings::DIRECTORY_ALARM_UNEXPECTED.to_owned(),
            HandlesAlarm::DirectoryInconsistent => strings::DIRECTORY_ALARM_INCONSISTENT.to_owned(),
            HandlesAlarm::Moderated => strings::DIRECTORY_ALARM_MODERATED.to_owned(),
            HandlesAlarm::Suspended => strings::DIRECTORY_ALARM_SUSPENDED.to_owned(),
        },
    }
}
