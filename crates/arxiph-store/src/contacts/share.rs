// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Share-by-handle and contact delivery service (`contacts/share.rs`, §7, §8.1, §11.3.8).
//!
//! Resolves a contact or `@handle` / `@handle-agent` recipient, creates a one-time Send or
//! Request when requested, delivers the link or shared-vault invitation over Private Base's
//! end-to-end encrypted contact envelope (`X-Wing` + composite `Ed25519 + ML-DSA-65`), persists
//! the synced `contact_deliveries` audit record, and logs a metadata-only
//! [`ActivityAction::SharedWithContact`] event.

use std::fmt;
use std::time::Duration;

use arxiph_core::handles::{
    DeliveryKind, DeliveryNote, display_agent_address, encode_delivery_note, parse_recipient,
};
use arxiph_core::ids::ItemId;
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use privatebase::{ContactId, Expiry, InviteOptions, LinkPassword};
use uuid::Uuid;

use crate::activity::{ActivityAction, ActivityEvent};
use crate::requests::{CreatedDataRequest, RequestService};
use crate::sends::{CreateSendRequest, CreatedSend, SendService};
use crate::util::{local_device_id_string, new_uuid_v7};
use crate::{ArxiphVault, StoreError, VaultStore as _};

use super::directory::{ContactsService, LookupCache};
use super::errors;
use super::schema;
use super::types::{
    ContactStatus, ContactSummary, DeliveryRecord, DeliveryRecordKind, DeliveryState,
    ITEM_SHARE_EXPIRY_SECS, ITEM_SHARE_MAX_OPENS, LookupStatus, ShareOutcome, ShareRecipient,
    ShareSubject, ShareToContactRequest, parse_contact_id,
};

/// Default intro text sent when sharing directly to a new `@handle` (§7.2, §10.3).
const SHARE_AUTO_INTRO: &str = "I'd like to share something with you in Arxiph.";

/// Private Base error code: handle not found (`E6205`).
const PB_CODE_HANDLE_NOT_FOUND: u32 = 6205;
/// Private Base error code: contact has not accepted (`E6217`).
const PB_CODE_CONTACT_NOT_ACCEPTED: u32 = 6217;
/// Private Base error code: contact is blocked (`E6218`).
const PB_CODE_CONTACT_BLOCKED: u32 = 6218;
/// Private Base error code: contact key change has not been acknowledged (`E6219`).
const PB_CODE_CONTACT_KEY_CHANGED: u32 = 6219;

/// High-level service for sharing items, Sends, Requests, and shared-vault invitations
/// to contacts or `@handle` / `@handle-agent` recipients.
pub struct ShareService<'a> {
    vault: &'a ArxiphVault,
}

impl fmt::Debug for ShareService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareService")
            .field("vault_id", &self.vault.vault_id())
            .finish()
    }
}

struct DeliveredSubject {
    kind: DeliveryRecordKind,
    title: String,
    send_id: Option<Uuid>,
    request_id: Option<Uuid>,
    share_id: Option<String>,
    created_send: Option<CreatedSend>,
    created_request: Option<CreatedDataRequest>,
    activity_item_id: Option<ItemId>,
}

impl<'a> ShareService<'a> {
    /// Construct a [`ShareService`] bound to `vault`.
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        Self { vault }
    }

    /// Share an item/Send, Request, or shared-vault invitation with a contact or `@handle`
    /// (§7.1–§7.3, §8.1).
    pub async fn share(
        &self,
        req: ShareToContactRequest,
        cache: &mut LookupCache,
        now_ms: u64,
    ) -> Result<ShareOutcome, StoreError> {
        self.vault.ensure_contacts_attached()?;
        validate_subject_preconditions(&req.recipient, &req.subject)?;

        let (contact, for_agent) = self.resolve_recipient(req.recipient, cache, now_ms).await?;
        let delivery_state = delivery_state_for_status(contact.status)?;
        let pb_contact_id = parse_contact_id(&contact.contact_id)?;

        let delivery_id = new_uuid_v7(now_ms)?;
        let delivery_id_hex = delivery_id.simple().to_string();
        let user_message = non_empty_trimmed_opt(req.message.as_deref());

        let delivered = self
            .deliver_subject(
                req.subject,
                &pb_contact_id,
                for_agent,
                delivery_id_hex,
                user_message,
                now_ms,
            )
            .await?;

        let delivery = DeliveryRecord {
            id: delivery_id,
            contact_id: contact.contact_id.clone(),
            kind: delivered.kind,
            for_agent,
            title: delivered.title,
            state: delivery_state,
            send_id: delivered.send_id,
            request_id: delivered.request_id,
            share_id: delivered.share_id,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        schema::insert_delivery(self.vault, &delivery)?;
        record_shared_activity(self.vault, &delivery, delivered.activity_item_id, now_ms).await;

        Ok(ShareOutcome {
            delivery,
            contact,
            send: delivered.created_send,
            request: delivered.created_request,
        })
    }

    /// Re-deliver an existing Send or Request delivery using the same `d` identifier so the
    /// recipient's Inbox collapses duplicates (§7.3, §7.5, §11.3.8).
    pub async fn resend(
        &self,
        delivery_id: Uuid,
        url: &SecretString,
        now_ms: u64,
    ) -> Result<DeliveryRecord, StoreError> {
        self.vault.ensure_unlocked()?;

        if url.expose_secret().trim().is_empty() {
            return Err(StoreError::Validation(
                "link URL must not be empty".to_owned(),
            ));
        }

        let mut rec = schema::get_delivery(self.vault, delivery_id)?;
        let note_kind = match rec.kind {
            DeliveryRecordKind::Item => DeliveryKind::Item,
            DeliveryRecordKind::Send => DeliveryKind::Send,
            DeliveryRecordKind::Request => DeliveryKind::Request,
            DeliveryRecordKind::VaultInvite => {
                return Err(StoreError::Validation(
                    concat!(
                        "Shared vault invitations can't be sent again as a link. ",
                        "Invite the contact again instead."
                    )
                    .to_owned(),
                ));
            }
        };

        let contact = ContactsService::new(self.vault).get(&rec.contact_id)?;
        let delivery_state = delivery_state_for_status(contact.status)?;
        let pb_contact_id = parse_contact_id(&rec.contact_id)?;

        let note = encode_delivery_note(&DeliveryNote {
            kind: Some(note_kind),
            for_agent: rec.for_agent,
            delivery_id: Some(delivery_id.simple().to_string()),
            title: non_empty_trimmed(&rec.title),
            message: None,
        });

        self.vault
            .pb_contacts()?
            .send_link(&pb_contact_id, url.expose_secret(), Some(&note))
            .await
            .map_err(StoreError::from_privatebase)?;

        schema::update_delivery_state(self.vault, delivery_id, delivery_state, now_ms)?;
        rec.state = delivery_state;
        rec.updated_at_ms = now_ms;

        let activity_item_id = if rec.kind == DeliveryRecordKind::Item {
            rec.send_id.and_then(|sid| {
                SendService::new(self.vault)
                    .get(sid)
                    .ok()
                    .and_then(|s| s.source_item_id)
            })
        } else {
            None
        };
        record_shared_activity(self.vault, &rec, activity_item_id, now_ms).await;

        Ok(rec)
    }

    /// List up to `limit` most recent contact deliveries, newest first.
    pub fn deliveries(&self, limit: usize) -> Result<Vec<DeliveryRecord>, StoreError> {
        self.vault.ensure_unlocked()?;
        schema::list_deliveries(self.vault, limit)
    }

    async fn deliver_subject(
        &self,
        subject: ShareSubject,
        pb_contact_id: &ContactId,
        for_agent: bool,
        delivery_id_hex: String,
        user_message: Option<String>,
        now_ms: u64,
    ) -> Result<DeliveredSubject, StoreError> {
        let pb = self.vault.privatebase();
        match subject {
            ShareSubject::NewSend { request } => {
                let source_item_id = request.source_item_id;
                let title = request.name.clone();
                let note_kind = if source_item_id.is_some() {
                    DeliveryKind::Item
                } else {
                    DeliveryKind::Send
                };
                let send_svc = SendService::new(self.vault);
                let created = send_svc.create(*request, now_ms).await?;
                let note = encode_delivery_note(&DeliveryNote {
                    kind: Some(note_kind),
                    for_agent,
                    delivery_id: Some(delivery_id_hex),
                    title: non_empty_trimmed(&title),
                    message: user_message,
                });
                if let Err(err) = pb
                    .contacts()
                    .send_link(pb_contact_id, created.url.expose_secret(), Some(&note))
                    .await
                {
                    let _ = send_svc.revoke(created.record.id, now_ms).await;
                    return Err(StoreError::from_privatebase(err));
                }
                let created_send_id = created.record.id;
                Ok(DeliveredSubject {
                    kind: DeliveryRecordKind::from(note_kind),
                    title,
                    send_id: Some(created_send_id),
                    request_id: None,
                    share_id: None,
                    created_send: Some(created),
                    created_request: None,
                    activity_item_id: source_item_id,
                })
            }
            ShareSubject::CreatedSend { send_id, name, url } => {
                let note = encode_delivery_note(&DeliveryNote {
                    kind: Some(DeliveryKind::Send),
                    for_agent,
                    delivery_id: Some(delivery_id_hex),
                    title: non_empty_trimmed(&name),
                    message: user_message,
                });
                pb.contacts()
                    .send_link(pb_contact_id, url.expose_secret(), Some(&note))
                    .await
                    .map_err(StoreError::from_privatebase)?;
                Ok(DeliveredSubject {
                    kind: DeliveryRecordKind::Send,
                    title: name,
                    send_id: Some(send_id),
                    request_id: None,
                    share_id: None,
                    created_send: None,
                    created_request: None,
                    activity_item_id: None,
                })
            }
            ShareSubject::SharedVault {
                share_id,
                name,
                role,
            } => {
                let share_id_trimmed = share_id.trim().to_owned();
                let mut opts = InviteOptions::role(role.to_privatebase());
                opts.to_contact = Some(*pb_contact_id);
                opts.display_hint = non_empty_trimmed(&name);
                let _ = pb
                    .invite_to_share(&share_id_trimmed, opts)
                    .await
                    .map_err(StoreError::from_privatebase)?;
                Ok(DeliveredSubject {
                    kind: DeliveryRecordKind::VaultInvite,
                    title: name,
                    send_id: None,
                    request_id: None,
                    share_id: Some(share_id_trimmed),
                    created_send: None,
                    created_request: None,
                    activity_item_id: None,
                })
            }
            ShareSubject::NewRequest { request } => {
                let title = request.title.clone();
                let req_svc = RequestService::new(self.vault);
                let created = req_svc.create(*request, now_ms).await?;
                let note = encode_delivery_note(&DeliveryNote {
                    kind: Some(DeliveryKind::Request),
                    for_agent,
                    delivery_id: Some(delivery_id_hex),
                    title: non_empty_trimmed(&title),
                    message: user_message,
                });
                if let Err(err) = pb
                    .contacts()
                    .send_link(pb_contact_id, created.url.expose_secret(), Some(&note))
                    .await
                {
                    let _ = req_svc.revoke(created.record.id, true, now_ms).await;
                    return Err(StoreError::from_privatebase(err));
                }
                let created_req_id = created.record.id;
                Ok(DeliveredSubject {
                    kind: DeliveryRecordKind::Request,
                    title,
                    send_id: None,
                    request_id: Some(created_req_id),
                    share_id: None,
                    created_send: None,
                    created_request: Some(created),
                    activity_item_id: None,
                })
            }
            ShareSubject::CreatedRequest {
                request_id,
                title,
                url,
            } => {
                let note = encode_delivery_note(&DeliveryNote {
                    kind: Some(DeliveryKind::Request),
                    for_agent,
                    delivery_id: Some(delivery_id_hex),
                    title: non_empty_trimmed(&title),
                    message: user_message,
                });
                pb.contacts()
                    .send_link(pb_contact_id, url.expose_secret(), Some(&note))
                    .await
                    .map_err(StoreError::from_privatebase)?;
                Ok(DeliveredSubject {
                    kind: DeliveryRecordKind::Request,
                    title,
                    send_id: None,
                    request_id: Some(request_id),
                    share_id: None,
                    created_send: None,
                    created_request: None,
                    activity_item_id: None,
                })
            }
        }
    }

    async fn resolve_recipient(
        &self,
        recipient: ShareRecipient,
        cache: &mut LookupCache,
        now_ms: u64,
    ) -> Result<(ContactSummary, bool), StoreError> {
        let contacts_svc = ContactsService::new(self.vault);
        match recipient {
            ShareRecipient::Contact { contact_id } => {
                let contact = contacts_svc.get(&contact_id)?;
                ensure_deliverable(&contact)?;
                Ok((contact, false))
            }
            ShareRecipient::Handle { input } => {
                let addr = parse_recipient(&input).map_err(errors::validation)?;
                if schema::has_pending_handle_takeover(self.vault, &addr.handle)? {
                    return Err(StoreError::ContactOwnerChanged);
                }
                let existing = contacts_svc.list()?.into_iter().find(|c| {
                    c.status != ContactStatus::Removed
                        && c.handle_checked
                        && c.handle.as_deref() == Some(addr.handle.as_str())
                });
                if let Some(contact) = existing {
                    ensure_deliverable(&contact)?;
                    return Ok((contact, addr.for_agent));
                }

                let lookup = contacts_svc.lookup_handle(&addr.handle, cache).await?;
                match lookup.status {
                    LookupStatus::New => {
                        let contact = contacts_svc
                            .connect_lookup(lookup.lookup_id, Some(SHARE_AUTO_INTRO), cache, now_ms)
                            .await?;
                        ensure_deliverable(&contact)?;
                        Ok((contact, addr.for_agent))
                    }
                    LookupStatus::OwnerChanged => {
                        let _ = cache.take(lookup.lookup_id);
                        Err(StoreError::ContactOwnerChanged)
                    }
                    LookupStatus::KnownContact => {
                        let _ = cache.take(lookup.lookup_id);
                        let Some(existing_id) = lookup.existing_contact_id else {
                            return Err(StoreError::NotFound {
                                kind: "contact",
                                id: "[REDACTED]".to_owned(),
                            });
                        };
                        let contact = contacts_svc.get(&existing_id)?;
                        ensure_deliverable(&contact)?;
                        Ok((contact, addr.for_agent))
                    }
                    LookupStatus::Rotated | LookupStatus::KeyChanged => {
                        let _ = cache.take(lookup.lookup_id);
                        Err(pb_error(
                            PB_CODE_CONTACT_KEY_CHANGED,
                            "contact key change has not been acknowledged",
                        ))
                    }
                    LookupStatus::Unavailable => {
                        let _ = cache.take(lookup.lookup_id);
                        Err(pb_error(PB_CODE_HANDLE_NOT_FOUND, "handle not found"))
                    }
                }
            }
        }
    }
}

/// Apply item-share defaults onto a populated [`CreateSendRequest`] (§7.1, ruling R7):
/// 7-day expiry, at most 5 opens, no extra link password (the contact envelope is already
/// end-to-end encrypted to the pinned key), sender visible, and offline storage enabled only
/// when a Virtual Device is configured.
pub fn apply_item_share_defaults(req: &mut CreateSendRequest, virtual_device_configured: bool) {
    req.expires = Expiry::After(Duration::from_secs(ITEM_SHARE_EXPIRY_SECS));
    req.max_opens = Some(ITEM_SHARE_MAX_OPENS);
    req.password_mode = LinkPassword::None;
    req.hide_sender = false;
    req.available_offline = virtual_device_configured;
}

fn validate_subject_preconditions(
    recipient: &ShareRecipient,
    subject: &ShareSubject,
) -> Result<(), StoreError> {
    if let ShareRecipient::Handle { input } = recipient {
        let addr = parse_recipient(input).map_err(errors::validation)?;
        if addr.for_agent && matches!(subject, ShareSubject::SharedVault { .. }) {
            let agent = display_agent_address(&addr.handle);
            return Err(StoreError::Validation(format!(
                "Agents can't join shared vaults. Share a single item with {agent} instead."
            )));
        }
    }

    match subject {
        ShareSubject::SharedVault { share_id, .. } if share_id.trim().is_empty() => Err(
            StoreError::Validation("share_id must not be empty".to_owned()),
        ),
        ShareSubject::CreatedSend { url, .. } | ShareSubject::CreatedRequest { url, .. }
            if url.expose_secret().trim().is_empty() =>
        {
            Err(StoreError::Validation(
                "link URL must not be empty".to_owned(),
            ))
        }
        _ => Ok(()),
    }
}

fn ensure_deliverable(contact: &ContactSummary) -> Result<(), StoreError> {
    let _ = delivery_state_for_status(contact.status)?;
    Ok(())
}

fn delivery_state_for_status(status: ContactStatus) -> Result<DeliveryState, StoreError> {
    match status {
        ContactStatus::Connected => Ok(DeliveryState::Sent),
        ContactStatus::WaitingForThem => Ok(DeliveryState::QueuedUntilAccepted),
        ContactStatus::Blocked => Err(pb_error(PB_CODE_CONTACT_BLOCKED, "contact is blocked")),
        ContactStatus::WantsToConnect | ContactStatus::Declined | ContactStatus::Removed => Err(
            pb_error(PB_CODE_CONTACT_NOT_ACCEPTED, "contact has not accepted"),
        ),
    }
}

fn pb_error(code: u32, message: &'static str) -> StoreError {
    StoreError::PrivateBase {
        code,
        message: message.to_owned(),
    }
}

fn non_empty_trimmed(s: &str) -> Option<String> {
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn non_empty_trimmed_opt(s: Option<&str>) -> Option<String> {
    s.and_then(non_empty_trimmed)
}

async fn record_shared_activity(
    vault: &ArxiphVault,
    delivery: &DeliveryRecord,
    item_id: Option<ItemId>,
    now_ms: u64,
) {
    if let Ok(event_id) = new_uuid_v7(now_ms) {
        let actor_device_id = local_device_id_string(vault.privatebase());
        let detail_json = serde_json::json!({
            "contact_id": delivery.contact_id,
            "kind": delivery.kind.as_str(),
            "for_agent": delivery.for_agent,
        })
        .to_string();
        let event = ActivityEvent {
            id: event_id,
            item_id,
            action: ActivityAction::SharedWithContact,
            actor_device_id,
            detail_json,
            occurred_at_ms: now_ms,
        };
        let _ = vault.record_activity(&event).await;
    }
}
