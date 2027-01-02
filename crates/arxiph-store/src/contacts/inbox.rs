// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Recipient Inbox service (`contacts/inbox.rs`, §7.4, §8.1, §11.3.9).
//!
//! Merges incoming connect requests, end-to-end encrypted link deliveries (collapsed by delivery
//! id `d`), and contact-delivered shared-vault invitations newest-first; previews and saves
//! received Sends into the vault via [`VaultStore::put_item`]; exposes access-granting URLs as
//! [`SecretString`]; and dismisses deliveries across all duplicate envelopes or local dismissed
//! offers (`_arxiph_dismissed_offers`).

use std::collections::{HashMap, HashSet};
use std::fmt;

use arxiph_core::ItemType;
use arxiph_core::handles::{DeliveryKind, DeliveryNote, decode_delivery_note};
use arxiph_core::ids::{FolderId, ItemId};
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, LoginItem, NoteFormat, SecureNoteItem, VaultItem,
};
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_string};
use privatebase::{
    Contact, ContactId, LinkCell, LinkRowsDocument, LinkRowsTable, OpenLinkOptions,
    QueryRowExt as _, ReceivedLink, params,
};

use crate::activity::{ActivityAction, ActivityEvent};
use crate::sends::{SendKind, SendPayloadDocument, decode_send_payload_json};
use crate::util::{local_device_id_string, new_uuid_v7, system_now_ms, u64_to_i64_clamped};
use crate::watch::ItemChangeEvent;
use crate::{ArxiphVault, StoreError, VaultStore as _};

use super::directory::ContactsService;
use super::schema;
use super::types::{
    ContactStatus, ContactSummary, InboxEntry, InboxEntryKind, ReceivedSendPreview, TrustState,
};

/// High-level service for listing, previewing, saving, and dismissing contact Inbox entries.
pub struct InboxService<'a> {
    vault: &'a ArxiphVault,
    #[cfg(feature = "insecure-unprotected-vaults")]
    allow_loopback: bool,
}

impl fmt::Debug for InboxService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxService")
            .field("vault_id", &self.vault.vault_id())
            .finish()
    }
}

impl<'a> InboxService<'a> {
    /// Construct an [`InboxService`] bound to `vault`.
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        Self {
            vault,
            #[cfg(feature = "insecure-unprotected-vaults")]
            allow_loopback: false,
        }
    }

    /// TEST-ONLY: permit opening loopback LAN-only links in local integration harnesses that do
    /// not run a public relay or Virtual Device. Never compiled in production builds.
    #[cfg(feature = "insecure-unprotected-vaults")]
    #[must_use]
    pub fn allow_loopback_for_tests(mut self) -> Self {
        self.allow_loopback = true;
        self
    }

    fn loopback_allowed(&self) -> bool {
        #[cfg(feature = "insecure-unprotected-vaults")]
        {
            self.allow_loopback || self.vault.loopback_links_allowed()
        }
        #[cfg(not(feature = "insecure-unprotected-vaults"))]
        {
            let _ = self.vault.loopback_links_allowed();
            false
        }
    }

    /// Merge incoming connect requests, received links (deduped by delivery id `d`, keeping the
    /// newest), and non-dismissed contact shared-vault offers, ordered newest first (§7.4).
    pub fn list(&self) -> Result<Vec<InboxEntry>, StoreError> {
        self.vault.ensure_contacts_attached()?;

        let pb = self.vault.privatebase();
        let nicknames = schema::all_nicknames(self.vault)?;
        let contacts_map = build_contact_summary_map(pb, &nicknames)?;
        let mut entries = Vec::new();

        for req in ContactsService::new(self.vault).requests()? {
            entries.push(InboxEntry {
                id: req.contact.contact_id.clone(),
                kind: InboxEntryKind::ConnectRequest,
                from: req.contact,
                for_agent: false,
                title: None,
                message: req.intro,
                received_at_unix_secs: req.received_at_unix_secs,
            });
        }

        let received = pb
            .contacts()
            .received_links()
            .map_err(StoreError::from_privatebase)?;
        for (link, note) in collapse_received_links(received) {
            let kind = match note.kind {
                Some(DeliveryKind::Item) => InboxEntryKind::Item,
                Some(DeliveryKind::Send) => InboxEntryKind::Send,
                Some(DeliveryKind::Request) => InboxEntryKind::Request,
                None => InboxEntryKind::Link,
            };
            entries.push(InboxEntry {
                id: link.envelope_id,
                kind,
                from: resolve_contact_summary(&contacts_map, &nicknames, link.from),
                for_agent: note.for_agent,
                title: note.title,
                message: note.message,
                received_at_unix_secs: link.received_at_unix_secs,
            });
        }

        let dismissed_offers = load_dismissed_offers(pb)?;
        for offer in pb.pending_shares().map_err(StoreError::from_privatebase)? {
            let Some(from_contact) = offer.from_contact else {
                continue;
            };
            if dismissed_offers.contains(&offer.offer_id) {
                continue;
            }
            let title = offer.display_hint.as_deref().and_then(non_empty_trimmed);
            entries.push(InboxEntry {
                id: offer.offer_id,
                kind: InboxEntryKind::SharedVaultInvite,
                from: resolve_contact_summary(&contacts_map, &nicknames, from_contact),
                for_agent: false,
                title,
                message: None,
                received_at_unix_secs: offer.offered_at_unix_ms / 1_000,
            });
        }

        entries.sort_by(|a, b| {
            b.received_at_unix_secs
                .cmp(&a.received_at_unix_secs)
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(entries)
    }

    /// Open a received Send link and return a non-secret preview summary (§7.4).
    ///
    /// Opening a Send counts an open against `max_opens`. Password-protected Sends return
    /// Private Base's password-required/wrong error (`E7803` / `E7804`) when `password` is
    /// absent or incorrect.
    pub async fn preview(
        &self,
        entry_id: &str,
        password: Option<&SecretString>,
    ) -> Result<ReceivedSendPreview, StoreError> {
        self.vault.ensure_contacts_attached()?;

        let pb = self.vault.privatebase();
        let link = find_received_link(pb, entry_id)?;
        let note = decode_delivery_note(link.note.as_deref());
        let (doc, title) =
            open_send_from_link(pb, &link.url, password, note.title, self.loopback_allowed())
                .await?;

        let has_secret = match doc.kind {
            SendKind::Text => doc
                .text
                .as_ref()
                .is_some_and(|s| !s.expose_secret().is_empty()),
            SendKind::Credential => doc
                .password
                .as_ref()
                .is_some_and(|s| !s.expose_secret().is_empty()),
            SendKind::File => doc.file_size_bytes.is_some() || doc.file_name.is_some(),
        };
        let has_notes = doc
            .notes
            .as_ref()
            .is_some_and(|s| !s.expose_secret().is_empty());
        let username = doc.username.filter(|s| !s.trim().is_empty());

        Ok(ReceivedSendPreview {
            entry_id: link.envelope_id,
            kind: doc.kind,
            title,
            username,
            has_secret,
            has_notes,
            file_name: doc.file_name,
            for_agent: note.for_agent,
        })
    }

    /// Open a received Send link, create a Login (credential) or Secure Note (text) in the
    /// vault via [`VaultStore::put_item`], dismiss all envelopes sharing the same delivery id
    /// `d`, and log [`ActivityAction::ReceivedFromContact`] (§7.4, §9.3).
    ///
    /// File Sends are refused per ruling R16 (open in browser only via [`Self::link_url`]).
    pub async fn save_to_vault(
        &self,
        entry_id: &str,
        password: Option<&SecretString>,
        folder_id: Option<FolderId>,
        now_ms: u64,
    ) -> Result<ItemId, StoreError> {
        self.vault.ensure_contacts_attached()?;

        let pb = self.vault.privatebase();
        let link = find_received_link(pb, entry_id)?;
        let note = decode_delivery_note(link.note.as_deref());
        let (doc, resolved_title) =
            open_send_from_link(pb, &link.url, password, note.title, self.loopback_allowed())
                .await?;

        let (item_type, default_title, content) = match doc.kind {
            SendKind::Credential => {
                let login = LoginItem {
                    username: doc.username,
                    password: doc.password,
                    ..LoginItem::default()
                };
                (
                    ItemType::Login,
                    "Shared login",
                    ItemContent::Login(Box::new(login)),
                )
            }
            SendKind::Text => {
                let body = doc
                    .text
                    .unwrap_or_else(|| SecretString::from(String::new()));
                (
                    ItemType::SecureNote,
                    "Shared note",
                    ItemContent::SecureNote(SecureNoteItem {
                        body,
                        format: NoteFormat::Markdown,
                    }),
                )
            }
            SendKind::File => {
                return Err(StoreError::Validation(
                    "File shares can only be opened in the browser.".to_owned(),
                ));
            }
        };

        let title = resolved_title.unwrap_or_else(|| default_title.to_owned());
        let item_id = ItemId::from_uuid(new_uuid_v7(now_ms)?);
        let mut metadata =
            ItemMetadata::new(item_id, self.vault.vault_id(), item_type, title, now_ms);
        metadata.folder_id = folder_id;

        let mut payload = ItemPayload::new(content);
        payload.notes = doc.notes;

        let mut item = VaultItem::new(metadata, payload)?;
        item.sync_metadata_from_payload();

        self.vault.put_item(&item, now_ms).await?;

        dismiss_envelopes_for_link(pb, &link, note.delivery_id.as_deref())?;
        self.vault.notify_change(ItemChangeEvent::ContactsChanged);

        if let Ok(event_id) = new_uuid_v7(now_ms) {
            let actor_device_id = local_device_id_string(pb);
            let kind_str = note.kind.map_or("send", DeliveryKind::as_str);
            let detail_json = serde_json::json!({
                "contact_id": link.from.to_hex(),
                "kind": kind_str,
                "for_agent": note.for_agent,
            })
            .to_string();
            let event = ActivityEvent {
                id: event_id,
                item_id: Some(item_id),
                action: ActivityAction::ReceivedFromContact,
                actor_device_id,
                detail_json,
                occurred_at_ms: now_ms,
            };
            let _ = self.vault.record_activity(&event).await;
        }

        Ok(item_id)
    }

    /// Return the access-granting URL of a received link entry (for Request "Answer" and
    /// "Open in browser").
    pub fn link_url(&self, entry_id: &str) -> Result<SecretString, StoreError> {
        self.vault.ensure_contacts_attached()?;
        let link = find_received_link(self.vault.privatebase(), entry_id)?;
        if !self.loopback_allowed() {
            crate::link_fetch::validate_untrusted_link_url(&link.url)?;
        }
        Ok(secret_string(link.url))
    }

    /// Return the access-granting invite URI of a contact-delivered shared-vault offer.
    pub fn vault_invite_url(&self, entry_id: &str) -> Result<SecretString, StoreError> {
        self.vault.ensure_contacts_attached()?;
        let pb = self.vault.privatebase();
        let dismissed = load_dismissed_offers(pb)?;
        if dismissed.contains(entry_id) {
            return Err(inbox_not_found());
        }
        let offer = pb
            .pending_shares()
            .map_err(StoreError::from_privatebase)?
            .into_iter()
            .find(|o| o.offer_id == entry_id && o.from_contact.is_some())
            .ok_or_else(inbox_not_found)?;
        Ok(secret_string(offer.invite_url))
    }

    /// Dismiss a received link (and every duplicate envelope sharing its delivery id `d`) or
    /// hide a contact-delivered shared-vault offer in `_arxiph_dismissed_offers` (§11.3.9, §12).
    pub fn dismiss(&self, entry_id: &str) -> Result<(), StoreError> {
        self.vault.ensure_contacts_attached()?;
        let pb = self.vault.privatebase();

        let received = pb
            .contacts()
            .received_links()
            .map_err(StoreError::from_privatebase)?;
        if let Some(link) = received.into_iter().find(|l| l.envelope_id == entry_id) {
            let note = decode_delivery_note(link.note.as_deref());
            dismiss_envelopes_for_link(pb, &link, note.delivery_id.as_deref())?;
            self.vault.notify_change(ItemChangeEvent::ContactsChanged);
            return Ok(());
        }

        let has_offer = pb
            .pending_shares()
            .map_err(StoreError::from_privatebase)?
            .into_iter()
            .any(|o| o.offer_id == entry_id && o.from_contact.is_some());
        if has_offer {
            let now_i64 = u64_to_i64_clamped(system_now_ms());
            pb.execute(
                "INSERT OR REPLACE INTO _arxiph_dismissed_offers (offer_id, dismissed_at_ms) \
                 VALUES (?1, ?2)",
                params![entry_id, now_i64],
            )
            .map_err(StoreError::from_privatebase)?;
            self.vault.notify_change(ItemChangeEvent::ContactsChanged);
            return Ok(());
        }

        Err(inbox_not_found())
    }
}

fn inbox_not_found() -> StoreError {
    StoreError::NotFound {
        kind: "inbox_entry",
        id: "[REDACTED]".to_owned(),
    }
}

fn find_received_link(
    pb: &privatebase::PrivateBase,
    entry_id: &str,
) -> Result<ReceivedLink, StoreError> {
    pb.contacts()
        .received_links()
        .map_err(StoreError::from_privatebase)?
        .into_iter()
        .find(|link| link.envelope_id == entry_id)
        .ok_or_else(inbox_not_found)
}

fn collapse_received_links(links: Vec<ReceivedLink>) -> Vec<(ReceivedLink, DeliveryNote)> {
    let mut by_delivery: HashMap<(ContactId, String), (ReceivedLink, DeliveryNote)> =
        HashMap::new();
    let mut standalone: Vec<(ReceivedLink, DeliveryNote)> = Vec::new();

    for link in links {
        let note = decode_delivery_note(link.note.as_deref());
        if let Some(delivery_id) = note.delivery_id.clone() {
            let key = (link.from, delivery_id);
            match by_delivery.get(&key) {
                Some((existing, _))
                    if (
                        existing.received_at_unix_secs,
                        existing.envelope_id.as_str(),
                    ) >= (link.received_at_unix_secs, link.envelope_id.as_str()) => {}
                _ => {
                    by_delivery.insert(key, (link, note));
                }
            }
        } else {
            standalone.push((link, note));
        }
    }

    standalone.extend(by_delivery.into_values());
    standalone
}

fn dismiss_envelopes_for_link(
    pb: &privatebase::PrivateBase,
    target: &ReceivedLink,
    delivery_id: Option<&str>,
) -> Result<(), StoreError> {
    if let Some(d) = delivery_id {
        let all = pb
            .contacts()
            .received_links()
            .map_err(StoreError::from_privatebase)?;
        let mut dismissed_target = false;
        for env in all {
            let matches_target = env.envelope_id == target.envelope_id;
            let matches_delivery = env.from == target.from
                && decode_delivery_note(env.note.as_deref())
                    .delivery_id
                    .as_deref()
                    == Some(d);
            if matches_target || matches_delivery {
                pb.contacts()
                    .dismiss_link(&env.envelope_id)
                    .map_err(StoreError::from_privatebase)?;
                if matches_target {
                    dismissed_target = true;
                }
            }
        }
        if !dismissed_target {
            pb.contacts()
                .dismiss_link(&target.envelope_id)
                .map_err(StoreError::from_privatebase)?;
        }
    } else {
        pb.contacts()
            .dismiss_link(&target.envelope_id)
            .map_err(StoreError::from_privatebase)?;
    }
    Ok(())
}

async fn open_send_from_link(
    pb: &privatebase::PrivateBase,
    url: &str,
    password: Option<&SecretString>,
    note_title: Option<String>,
    allow_loopback_for_tests: bool,
) -> Result<(SendPayloadDocument, Option<String>), StoreError> {
    let options = OpenLinkOptions {
        password: password.map(|p| p.expose_secret().to_owned()),
        ..OpenLinkOptions::default()
    };
    let opened = if allow_loopback_for_tests {
        pb.open_link_with(url, options)
            .await
            .map_err(StoreError::from_privatebase)?
    } else {
        crate::link_fetch::open_untrusted_link_with(url, options).await?
    };
    let rows_doc = opened.rows().ok_or_else(|| {
        StoreError::Validation("This share does not contain an Arxiph Send.".to_owned())
    })?;
    let (doc, row_title) = extract_send_payload_from_rows(&rows_doc)?;
    let title = row_title
        .or_else(|| opened.title().as_deref().and_then(non_empty_trimmed))
        .or(note_title);
    Ok((doc, title))
}

fn extract_send_payload_from_rows(
    rows_doc: &LinkRowsDocument,
) -> Result<(SendPayloadDocument, Option<String>), StoreError> {
    let table = rows_doc
        .tables
        .iter()
        .find(|t| t.name == "send_payloads")
        .ok_or_else(|| {
            StoreError::Validation("This share does not contain an Arxiph Send.".to_owned())
        })?;
    let row = table
        .rows
        .first()
        .ok_or_else(|| StoreError::Validation("This share has no payload to save.".to_owned()))?;
    let payload_json = extract_text_cell(table, row, "payload_json").ok_or_else(|| {
        StoreError::Validation("This share is missing its Send payload.".to_owned())
    })?;
    let doc = decode_send_payload_json(payload_json)?;
    let row_title = extract_text_cell(table, row, "title").and_then(non_empty_trimmed);
    Ok((doc, row_title))
}

fn extract_text_cell<'a>(
    table: &LinkRowsTable,
    row: &'a [LinkCell],
    column: &str,
) -> Option<&'a str> {
    let idx = table.columns.iter().position(|c| c == column)?;
    match row.get(idx)? {
        LinkCell::Text(value) => Some(value.as_str()),
        _ => None,
    }
}

fn build_contact_summary_map(
    pb: &privatebase::PrivateBase,
    nicknames: &HashMap<String, String>,
) -> Result<HashMap<ContactId, ContactSummary>, StoreError> {
    let contacts = pb.contacts().list().map_err(StoreError::from_privatebase)?;
    let mut map = HashMap::with_capacity(contacts.len());
    for c in contacts {
        let id = c.id;
        map.insert(id, contact_to_summary(c, nicknames));
    }
    Ok(map)
}

fn contact_to_summary(c: Contact, nicknames: &HashMap<String, String>) -> ContactSummary {
    let contact_id = c.id.to_hex();
    let nickname = nicknames.get(&contact_id).cloned();
    ContactSummary {
        contact_id,
        handle: c.handle,
        handle_checked: c.handle_checked,
        nickname,
        status: ContactStatus::from(c.state),
        trust: TrustState::from(c.verification),
        provenance: c.provenance,
        created_at_unix_secs: c.created_at_unix_secs,
    }
}

fn resolve_contact_summary(
    contacts_map: &HashMap<ContactId, ContactSummary>,
    nicknames: &HashMap<String, String>,
    contact_id: ContactId,
) -> ContactSummary {
    if let Some(summary) = contacts_map.get(&contact_id) {
        return summary.clone();
    }
    let hex = contact_id.to_hex();
    let nickname = nicknames.get(&hex).cloned();
    ContactSummary {
        contact_id: hex,
        handle: None,
        handle_checked: false,
        nickname,
        status: ContactStatus::Removed,
        trust: TrustState::Unverified,
        provenance: "request".to_owned(),
        created_at_unix_secs: 0,
    }
}

fn load_dismissed_offers(pb: &privatebase::PrivateBase) -> Result<HashSet<String>, StoreError> {
    let res = pb
        .query("SELECT offer_id FROM _arxiph_dismissed_offers", ())
        .map_err(StoreError::from_privatebase)?;
    let mut dismissed = HashSet::with_capacity(res.rows.len());
    for row in &res.rows {
        if let Some(offer_id) = row.as_str(0) {
            dismissed.insert(offer_id.to_owned());
        }
    }
    Ok(dismissed)
}

fn non_empty_trimmed(s: &str) -> Option<String> {
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}
