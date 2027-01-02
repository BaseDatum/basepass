// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pinned contacts directory, verified handle/link lookup caching, connect handshakes,
//! in-person LAN pairing, security-code verification, nicknames, and key-change handling.
//!
//! All sensitive fields (handles, contact ids, fingerprints, security codes, contact links,
//! QR payloads, and intro messages) are excluded from `Debug`, error `Display`, and logs.

use std::collections::HashMap;
use std::fmt;

use arxiph_core::handles::{SECURITY_CODE_DIGITS, parse_recipient, security_code_groups};
use arxiph_crypto::secret::{REDACTED, SecretString, secret_string};
use privatebase::{
    ConnectOptions, ConnectTarget, Contact, ContactStateKind, ResolvedHandle, ResolvedStatus,
};

use crate::activity::{self, ActivityAction, ActivityEvent};
use crate::contacts::errors::validation;
use crate::contacts::schema;
use crate::contacts::types::{
    ConnectRequestSummary, ContactStatus, ContactSummary, LookupStatus, LookupView,
    NICKNAME_MAX_CHARS, TrustState, parse_contact_id,
};
use crate::util::{local_device_id_string, new_uuid_v7, system_now_ms};
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Maximum number of verified [`ResolvedHandle`] proofs retained in a [`LookupCache`].
const LOOKUP_CACHE_MAX_ENTRIES: usize = 16;

/// Minimum hex prefix length accepted by [`ContactsService::resolve_ref`].
const MIN_HEX_PREFIX_LEN: usize = 6;

/// Full 32-character hex contact id length.
const FULL_HEX_ID_LEN: usize = 32;

/// Private Base error code: handle not found (`E6205`).
const PB_CODE_HANDLE_NOT_FOUND: u32 = 6205;
/// Private Base error code: contact key change not yet acknowledged (`E6219`).
const PB_CODE_CONTACT_KEY_CHANGED: u32 = 6219;

pub(crate) struct CachedLookup {
    pub(crate) resolved: ResolvedHandle,
    pub(crate) owner_changed: bool,
    pub(crate) handle: Option<String>,
}

/// In-process cache of verified [`ResolvedHandle`] lookups owned by the caller.
///
/// IDs start at `1` and at most 16 entries are retained (dropping the lowest ID when full).
#[derive(Default)]
pub struct LookupCache {
    next_id: u64,
    entries: HashMap<u64, CachedLookup>,
}

impl fmt::Debug for LookupCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LookupCache")
            .field("count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl LookupCache {
    /// Store `resolved` and return its positive lookup ID (evicting the lowest ID past 16).
    pub fn insert(&mut self, resolved: ResolvedHandle) -> u64 {
        let owner_changed = resolved.status == ResolvedStatus::OwnerChanged;
        let handle = resolved.handle.clone();
        self.insert_classified(resolved, owner_changed, handle)
    }

    pub(crate) fn insert_classified(
        &mut self,
        resolved: ResolvedHandle,
        owner_changed: bool,
        handle: Option<String>,
    ) -> u64 {
        while self.entries.len() >= LOOKUP_CACHE_MAX_ENTRIES {
            let Some(&lowest) = self.entries.keys().min() else {
                break;
            };
            self.entries.remove(&lowest);
        }
        self.next_id = self.next_id.saturating_add(1).max(1);
        let id = self.next_id;
        self.entries.insert(
            id,
            CachedLookup {
                resolved,
                owner_changed,
                handle,
            },
        );
        id
    }

    pub(crate) fn get_entry(&self, id: u64) -> Option<&CachedLookup> {
        self.entries.get(&id)
    }

    pub(crate) fn take_entry(&mut self, id: u64) -> Option<CachedLookup> {
        self.entries.remove(&id)
    }

    /// Remove and return the cached [`ResolvedHandle`] for `id`, if present.
    pub fn take(&mut self, id: u64) -> Option<ResolvedHandle> {
        self.entries.remove(&id).map(|entry| entry.resolved)
    }

    /// Evict every cached lookup entry.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// High-level service managing pinned contacts, lookups, requests, verification, nicknames,
/// blocking, removal, and in-person LAN pairing.
pub struct ContactsService<'a> {
    vault: &'a ArxiphVault,
}

impl fmt::Debug for ContactsService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactsService")
            .field("vault_id", &self.vault.vault_id())
            .finish_non_exhaustive()
    }
}

impl<'a> ContactsService<'a> {
    /// Construct a [`ContactsService`] bound to `vault`.
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        Self { vault }
    }

    /// List all non-removed contacts sorted case-insensitively by [`ContactSummary::display_name`].
    pub fn list(&self) -> Result<Vec<ContactSummary>, StoreError> {
        self.vault.ensure_unlocked()?;
        let contacts = self
            .vault
            .pb_contacts()?
            .list()
            .map_err(StoreError::from_privatebase)?;
        let nicknames = schema::all_nicknames(self.vault)?;

        let mut out: Vec<ContactSummary> = contacts
            .into_iter()
            .filter(|c| c.state != ContactStateKind::Removed)
            .map(|c| {
                let id_hex = c.id.to_hex();
                let nickname = nicknames.get(&id_hex).cloned();
                contact_summary(c, nickname)
            })
            .collect();

        out.sort_by(|a, b| {
            a.display_name()
                .to_lowercase()
                .cmp(&b.display_name().to_lowercase())
                .then_with(|| a.contact_id.cmp(&b.contact_id))
        });

        Ok(out)
    }

    /// Load one contact by its 32-hex `contact_id`.
    pub fn get(&self, contact_id: &str) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let contact = self
            .vault
            .pb_contacts()?
            .get(&id)
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(contact_not_found)?;
        let id_hex = contact.id.to_hex();
        let nickname = schema::get_nickname(self.vault, &id_hex)?;
        Ok(contact_summary(contact, nickname))
    }

    /// List incoming connect requests awaiting accept, decline, or block.
    pub fn requests(&self) -> Result<Vec<ConnectRequestSummary>, StoreError> {
        self.vault.ensure_unlocked()?;
        let requests = self
            .vault
            .pb_contacts()?
            .requests()
            .map_err(StoreError::from_privatebase)?;
        let nicknames = schema::all_nicknames(self.vault)?;

        Ok(requests
            .into_iter()
            .map(|req| {
                let id_hex = req.contact.id.to_hex();
                let nickname = nicknames.get(&id_hex).cloned();
                ConnectRequestSummary {
                    contact: contact_summary(req.contact, nickname),
                    intro: req.intro,
                    security_code: req.security_code,
                    received_at_unix_secs: req.received_at_unix_secs,
                }
            })
            .collect())
    }

    /// Resolve a contact reference for CLI/share: full 32-hex id, unique hex prefix ≥ 6,
    /// `"@handle"` of an existing contact, or exact nickname. Returns
    /// `StoreError::NotFound { kind: "contact", .. }` otherwise.
    pub fn resolve_ref(&self, input: &str) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(contact_not_found());
        }

        let contacts = self.list()?;

        // 1. Exact 32-hex contact ID.
        if trimmed.len() == FULL_HEX_ID_LEN
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            && let Some(found) = contacts
                .iter()
                .find(|c| c.contact_id.eq_ignore_ascii_case(trimmed))
        {
            return Ok(found.clone());
        }

        // 2. "@handle" of an existing contact.
        if let Some(after_at) = trimmed.strip_prefix('@') {
            let target = after_at.to_ascii_lowercase();
            if !target.is_empty() {
                let matches: Vec<&ContactSummary> = contacts
                    .iter()
                    .filter(|c| c.handle.as_deref() == Some(target.as_str()))
                    .collect();
                if matches.len() == 1 {
                    return Ok(matches[0].clone());
                }
                if matches.len() > 1 {
                    let checked: Vec<&ContactSummary> =
                        matches.into_iter().filter(|c| c.handle_checked).collect();
                    if checked.len() == 1 {
                        return Ok(checked[0].clone());
                    }
                }
            }
        }

        // 3. Exact nickname match (unique).
        let nick_matches: Vec<&ContactSummary> = contacts
            .iter()
            .filter(|c| c.nickname.as_deref() == Some(trimmed))
            .collect();
        if nick_matches.len() == 1 {
            return Ok(nick_matches[0].clone());
        }

        // 4. Unique hex prefix of length >= 6.
        if trimmed.len() >= MIN_HEX_PREFIX_LEN
            && trimmed.len() <= FULL_HEX_ID_LEN
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let prefix = trimmed.to_ascii_lowercase();
            let prefix_matches: Vec<&ContactSummary> = contacts
                .iter()
                .filter(|c| c.contact_id.starts_with(&prefix))
                .collect();
            if prefix_matches.len() == 1 {
                return Ok(prefix_matches[0].clone());
            }
        }

        Err(contact_not_found())
    }

    /// Parse `input` (including `@<handle>-agent`), resolve it against the Private Base handle
    /// directory, cache the verified proof in `cache`, and return a [`LookupView`].
    pub async fn lookup_handle(
        &self,
        input: &str,
        cache: &mut LookupCache,
    ) -> Result<LookupView, StoreError> {
        self.vault.ensure_unlocked()?;
        let addr = parse_recipient(input).map_err(validation)?;
        let resolved = self
            .vault
            .pb_handles()?
            .resolve(&addr.handle)
            .await
            .map_err(StoreError::from_privatebase)?;

        let handle = resolved.handle.clone().or(Some(addr.handle));
        let security_code = resolved.security_code.clone();
        let existing_contact_id = resolved.contact_id.map(|id| id.to_hex());

        let (status, owner_changed) = match resolved.status {
            ResolvedStatus::OwnerChanged => {
                if let Some(ref canonical) = handle {
                    let prev_id = existing_contact_id.as_deref().unwrap_or("");
                    schema::record_handle_takeover(
                        self.vault,
                        canonical,
                        prev_id,
                        system_now_ms(),
                    )?;
                }
                (LookupStatus::OwnerChanged, true)
            }
            ResolvedStatus::New => {
                let pending_takeover = match handle.as_deref() {
                    Some(canonical) => schema::has_pending_handle_takeover(self.vault, canonical)?,
                    None => false,
                };
                if pending_takeover {
                    (LookupStatus::OwnerChanged, true)
                } else {
                    (LookupStatus::New, false)
                }
            }
            ResolvedStatus::KnownContact => {
                if let Some(ref canonical) = handle {
                    let _ = schema::clear_handle_takeover(self.vault, canonical);
                }
                (LookupStatus::KnownContact, false)
            }
            other => (LookupStatus::from(other), false),
        };

        let lookup_id = cache.insert_classified(resolved, owner_changed, handle.clone());

        Ok(LookupView {
            lookup_id,
            handle,
            for_agent: addr.for_agent,
            status,
            security_code,
            existing_contact_id,
            from_link: false,
        })
    }

    /// Open and verify a contact link URL, cache the verified card in `cache`, and return a
    /// [`LookupView`].
    pub async fn open_contact_link(
        &self,
        url: &str,
        cache: &mut LookupCache,
    ) -> Result<LookupView, StoreError> {
        self.vault.ensure_unlocked()?;
        let trimmed = url.trim();
        let canonical = arxiph_core::handles::contact_link_https(trimmed).ok_or_else(|| {
            StoreError::Validation(
                "Only valid https:// or privatebase:// contact links are allowed.".to_owned(),
            )
        })?;
        if !trimmed.starts_with(arxiph_core::handles::CONTACT_LINK_APP_URI_PREFIX) {
            arxiph_core::link_url::validate_https_url(trimmed)
                .map_err(|err| StoreError::Validation(err.message().to_owned()))?;
        }
        let resolved = self
            .vault
            .pb_handles()?
            .open_link(&canonical)
            .await
            .map_err(StoreError::from_privatebase)?;

        let handle = resolved.handle.clone();
        let security_code = resolved.security_code.clone();
        let existing_contact_id = resolved.contact_id.map(|id| id.to_hex());

        let (status, owner_changed) = match resolved.status {
            ResolvedStatus::OwnerChanged => {
                if let Some(ref h) = handle {
                    let prev_id = existing_contact_id.as_deref().unwrap_or("");
                    schema::record_handle_takeover(self.vault, h, prev_id, system_now_ms())?;
                }
                (LookupStatus::OwnerChanged, true)
            }
            ResolvedStatus::New => {
                let pending_takeover = match handle.as_deref() {
                    Some(h) => schema::has_pending_handle_takeover(self.vault, h)?,
                    None => false,
                };
                if pending_takeover {
                    (LookupStatus::OwnerChanged, true)
                } else {
                    (LookupStatus::New, false)
                }
            }
            ResolvedStatus::KnownContact => {
                if let Some(ref h) = handle {
                    let _ = schema::clear_handle_takeover(self.vault, h);
                }
                (LookupStatus::KnownContact, false)
            }
            other => (LookupStatus::from(other), false),
        };

        let lookup_id = cache.insert_classified(resolved, owner_changed, handle.clone());

        Ok(LookupView {
            lookup_id,
            handle,
            for_agent: false,
            status,
            security_code,
            existing_contact_id,
            from_link: true,
        })
    }

    /// Send a connect request to a newly discovered lookup entry `lookup_id` in `cache`, and
    /// record `ContactAdded`.
    ///
    /// Fails closed unless the lookup is strictly [`LookupStatus::New`] (not `OwnerChanged`,
    /// `KeyChanged`, `Rotated`, `Unavailable`, or `KnownContact`). Handle takeovers
    /// (`OwnerChanged`) must go through [`Self::connect_owner_changed_lookup`] after explicit
    /// 60-digit security-code verification.
    pub async fn connect_lookup(
        &self,
        lookup_id: u64,
        intro: Option<&str>,
        cache: &mut LookupCache,
        now_ms: u64,
    ) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let Some(entry) = cache.take_entry(lookup_id) else {
            return Err(StoreError::Validation(
                "Look the handle up again.".to_owned(),
            ));
        };

        if entry.owner_changed || entry.resolved.status == ResolvedStatus::OwnerChanged {
            return Err(StoreError::ContactOwnerChanged);
        }
        match entry.resolved.status {
            ResolvedStatus::New => {}
            ResolvedStatus::KeyChanged | ResolvedStatus::Rotated => {
                return Err(StoreError::PrivateBase {
                    code: PB_CODE_CONTACT_KEY_CHANGED,
                    message: "contact key change has not been acknowledged".to_owned(),
                });
            }
            ResolvedStatus::Unavailable => {
                return Err(StoreError::PrivateBase {
                    code: PB_CODE_HANDLE_NOT_FOUND,
                    message: "handle not found".to_owned(),
                });
            }
            ResolvedStatus::KnownContact => {
                return Err(StoreError::Validation(
                    "That person is already your contact.".to_owned(),
                ));
            }
            ResolvedStatus::OwnerChanged => {
                return Err(StoreError::ContactOwnerChanged);
            }
        }

        self.connect_resolved(entry.resolved, intro, now_ms).await
    }

    /// Explicitly connect to the new owner of a handle whose ownership changed
    /// ([`LookupStatus::OwnerChanged`]) after the user has verified the new owner's 60-digit
    /// security code (`confirmed_security_code`).
    ///
    /// Fails closed if the lookup is not an `OwnerChanged` lookup or if
    /// `confirmed_security_code` does not match all 60 digits of the resolved security code.
    pub async fn connect_owner_changed_lookup(
        &self,
        lookup_id: u64,
        confirmed_security_code: &str,
        intro: Option<&str>,
        cache: &mut LookupCache,
        now_ms: u64,
    ) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let Some(entry) = cache.get_entry(lookup_id) else {
            return Err(StoreError::Validation(
                "Look the handle up again.".to_owned(),
            ));
        };
        if !(entry.owner_changed || entry.resolved.status == ResolvedStatus::OwnerChanged) {
            return Err(StoreError::Validation(
                "This lookup does not require handle owner-change confirmation.".to_owned(),
            ));
        }
        if !security_codes_match(&entry.resolved.security_code, confirmed_security_code) {
            return Err(StoreError::Validation(
                "Security code did not match the new handle owner. Verify all 60 digits before connecting."
                    .to_owned(),
            ));
        }

        let Some(entry) = cache.take_entry(lookup_id) else {
            return Err(StoreError::Validation(
                "Look the handle up again.".to_owned(),
            ));
        };
        let contact = self.connect_resolved(entry.resolved, intro, now_ms).await?;
        if let Some(ref canonical) = entry.handle {
            let _ = schema::clear_handle_takeover(self.vault, canonical);
        }
        Ok(contact)
    }

    async fn connect_resolved(
        &self,
        resolved: ResolvedHandle,
        intro: Option<&str>,
        now_ms: u64,
    ) -> Result<ContactSummary, StoreError> {
        let opts = ConnectOptions {
            intro: intro
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        };
        let contact = self
            .vault
            .pb_contacts()?
            .connect(ConnectTarget::Resolved(resolved), opts)
            .await
            .map_err(StoreError::from_privatebase)?;

        let id_hex = contact.id.to_hex();
        record_contact_activity_async(self.vault, ActivityAction::ContactAdded, &id_hex, now_ms)
            .await;
        let nickname = schema::get_nickname(self.vault, &id_hex)?;
        Ok(contact_summary(contact, nickname))
    }

    /// Create a single-use offline LAN `AddContact` QR payload as a [`SecretString`].
    pub fn lan_offer(&self) -> Result<SecretString, StoreError> {
        self.vault.ensure_unlocked()?;
        let payload = self
            .vault
            .pb_contacts()?
            .lan_show()
            .map_err(StoreError::from_privatebase)?;
        Ok(secret_string(payload))
    }

    /// Scan an offline LAN `AddContact` pairing payload, add the peer as Verified, and record
    /// `ContactAdded`.
    pub async fn scan_lan(&self, payload: &str, now_ms: u64) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let contact = self
            .vault
            .pb_contacts()?
            .lan_scan(payload)
            .await
            .map_err(StoreError::from_privatebase)?;
        let id_hex = contact.id.to_hex();
        record_contact_activity_async(self.vault, ActivityAction::ContactAdded, &id_hex, now_ms)
            .await;
        let nickname = schema::get_nickname(self.vault, &id_hex)?;
        Ok(contact_summary(contact, nickname))
    }

    /// Accept an incoming connect request and record `ContactAdded`.
    pub async fn accept_request(
        &self,
        contact_id: &str,
        now_ms: u64,
    ) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let contact = self
            .vault
            .pb_contacts()?
            .accept(&id)
            .await
            .map_err(StoreError::from_privatebase)?;
        let id_hex = contact.id.to_hex();
        record_contact_activity_async(self.vault, ActivityAction::ContactAdded, &id_hex, now_ms)
            .await;
        let nickname = schema::get_nickname(self.vault, &id_hex)?;
        Ok(contact_summary(contact, nickname))
    }

    /// Silently decline an incoming connect request.
    pub fn decline_request(&self, contact_id: &str) -> Result<(), StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        self.vault
            .pb_contacts()?
            .decline(&id)
            .map_err(StoreError::from_privatebase)?;
        Ok(())
    }

    /// Block a contact by pinned key and record `ContactBlocked`.
    pub fn block(&self, contact_id: &str, now_ms: u64) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let id_hex = id.to_hex();
        self.vault
            .pb_contacts()?
            .block(&id)
            .map_err(StoreError::from_privatebase)?;
        record_contact_activity_sync(self.vault, ActivityAction::ContactBlocked, &id_hex, now_ms);
        self.get(&id_hex)
    }

    /// Unblock a previously blocked contact.
    pub fn unblock(&self, contact_id: &str) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let id_hex = id.to_hex();
        self.vault
            .pb_contacts()?
            .unblock(&id)
            .map_err(StoreError::from_privatebase)?;
        self.get(&id_hex)
    }

    /// Remove a contact (notifying the peer via Private Base), delete its synced nickname row,
    /// and record `ContactRemoved`.
    pub async fn remove(&self, contact_id: &str, now_ms: u64) -> Result<(), StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let id_hex = id.to_hex();
        self.vault
            .pb_contacts()?
            .remove(&id)
            .await
            .map_err(StoreError::from_privatebase)?;
        schema::delete_label(self.vault, &id_hex)?;
        record_contact_activity_async(self.vault, ActivityAction::ContactRemoved, &id_hex, now_ms)
            .await;
        Ok(())
    }

    /// Set or clear a contact's synced nickname (trimmed, up to 64 characters).
    pub fn set_nickname(
        &self,
        contact_id: &str,
        nickname: Option<&str>,
        now_ms: u64,
    ) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        // Input policy first, so an overlong nickname fails the same way whether or not the
        // contact exists.
        let cleaned = nickname.map(str::trim).filter(|s| !s.is_empty());
        if let Some(name) = cleaned
            && name.chars().count() > NICKNAME_MAX_CHARS
        {
            return Err(StoreError::Validation(
                "Nicknames can be up to 64 characters.".to_owned(),
            ));
        }
        let id = parse_contact_id(contact_id)?;
        let id_hex = id.to_hex();
        let contact = self
            .vault
            .pb_contacts()?
            .get(&id)
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(contact_not_found)?;

        schema::put_nickname(self.vault, &id_hex, cleaned, now_ms)?;
        Ok(contact_summary(contact, cleaned.map(str::to_owned)))
    }

    /// Compute the 60-digit pairwise security code and matching QR payload (`SecretString`).
    pub fn security_code(&self, contact_id: &str) -> Result<(String, SecretString), StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let code = self
            .vault
            .pb_contacts()?
            .security_code(&id)
            .map_err(StoreError::from_privatebase)?;
        Ok((code.digits, secret_string(code.qr_payload)))
    }

    /// Mark a contact verified (checking `scanned_qr` when provided) and record
    /// `ContactVerified`.
    pub fn mark_verified(
        &self,
        contact_id: &str,
        scanned_qr: Option<&str>,
        now_ms: u64,
    ) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let trimmed_qr = scanned_qr.map(str::trim);
        let contact = self
            .vault
            .pb_contacts()?
            .mark_verified(&id, trimmed_qr)
            .map_err(StoreError::from_privatebase)?;
        let id_hex = contact.id.to_hex();
        record_contact_activity_sync(self.vault, ActivityAction::ContactVerified, &id_hex, now_ms);
        let nickname = schema::get_nickname(self.vault, &id_hex)?;
        Ok(contact_summary(contact, nickname))
    }

    /// Acknowledge a non-continuous key change for a contact and record
    /// `ContactKeyChangeAccepted`.
    pub fn acknowledge_key_change(
        &self,
        contact_id: &str,
        now_ms: u64,
    ) -> Result<ContactSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let id = parse_contact_id(contact_id)?;
        let contact = self
            .vault
            .pb_contacts()?
            .acknowledge_key_change(&id)
            .map_err(StoreError::from_privatebase)?;
        let id_hex = contact.id.to_hex();
        record_contact_activity_sync(
            self.vault,
            ActivityAction::ContactKeyChangeAccepted,
            &id_hex,
            now_ms,
        );
        let nickname = schema::get_nickname(self.vault, &id_hex)?;
        Ok(contact_summary(contact, nickname))
    }
}

fn security_codes_match(expected: &str, provided: &str) -> bool {
    let expected_digits = security_code_groups(expected).concat();
    let provided_digits = security_code_groups(provided).concat();
    if expected_digits.len() != SECURITY_CODE_DIGITS
        || expected_digits.len() != provided_digits.len()
    {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected_digits.bytes().zip(provided_digits.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn contact_summary(contact: Contact, nickname: Option<String>) -> ContactSummary {
    ContactSummary {
        contact_id: contact.id.to_hex(),
        handle: contact.handle,
        handle_checked: contact.handle_checked,
        nickname,
        status: ContactStatus::from(contact.state),
        trust: TrustState::from(contact.verification),
        provenance: contact.provenance,
        created_at_unix_secs: contact.created_at_unix_secs,
    }
}

fn contact_not_found() -> StoreError {
    StoreError::NotFound {
        kind: "contact",
        id: REDACTED.to_owned(),
    }
}

fn build_contact_activity_event(
    vault: &ArxiphVault,
    action: ActivityAction,
    contact_id_hex: &str,
    now_ms: u64,
) -> Option<ActivityEvent> {
    let event_id = new_uuid_v7(now_ms).ok()?;
    let actor_device_id = local_device_id_string(vault.privatebase());
    let detail_json = serde_json::json!({ "contact_id": contact_id_hex }).to_string();
    Some(ActivityEvent {
        id: event_id,
        item_id: None,
        action,
        actor_device_id,
        detail_json,
        occurred_at_ms: now_ms,
    })
}

async fn record_contact_activity_async(
    vault: &ArxiphVault,
    action: ActivityAction,
    contact_id_hex: &str,
    now_ms: u64,
) {
    if let Some(event) = build_contact_activity_event(vault, action, contact_id_hex, now_ms) {
        let _ = vault.record_activity(&event).await;
    }
}

fn record_contact_activity_sync(
    vault: &ArxiphVault,
    action: ActivityAction,
    contact_id_hex: &str,
    now_ms: u64,
) {
    if let Some(event) = build_contact_activity_event(vault, action, contact_id_hex, now_ms) {
        let _ = activity::record_activity(vault, &event);
    }
}
