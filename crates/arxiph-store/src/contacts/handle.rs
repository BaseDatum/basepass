// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Own handle lifecycle, resettable contact links, identity rotation, and directory status
//! backed by `privatebase::PrivateBase::handles()` and `contacts()`.
//!
//! Enforces client-side human handle policy before any directory call, rehosts contact links
//! onto `https://link.arxiph.com/c/#…` as [`SecretString`], and records metadata-only activity
//! events without ever logging handles, URLs, fingerprints, or security codes.

use std::fmt;

use arxiph_core::handles::{check_claimable_by_human, contact_link_https, display_agent_address};
use arxiph_crypto::secret::secret_string;
use privatebase::{ContactLink, HandleAvailability, HandlesStatus, MyHandle};

use crate::activity::{ActivityAction, ActivityEvent};
use crate::contacts::errors::{user_message, validation};
use crate::contacts::types::{
    ContactLinkInfo, HandleCheck, HandleDirectoryStatus, MyHandleSummary,
};
use crate::util::{local_device_id_string, new_uuid_v7};
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// High-level service managing this account's handle, contact link, identity rotation, and
/// directory monitoring state.
pub struct HandleService<'a> {
    vault: &'a ArxiphVault,
}

impl fmt::Debug for HandleService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandleService")
            .field("vault_id", &self.vault.vault_id())
            .finish_non_exhaustive()
    }
}

impl<'a> HandleService<'a> {
    /// Construct a [`HandleService`] bound to `vault`.
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        Self { vault }
    }

    /// Return this account's locally recorded handle state, if any (offline).
    pub fn mine(&self) -> Result<Option<MyHandleSummary>, StoreError> {
        self.vault.ensure_unlocked()?;
        let mine = self
            .vault
            .privatebase()
            .handles()
            .mine()
            .map_err(StoreError::from_privatebase)?;
        Ok(mine.map(my_handle_summary))
    }

    /// Check handle availability: runs Arxiph's client policy first (returning
    /// [`HandleCheck::Invalid`] without touching the network), then queries the Private Base
    /// handle directory (spends one blind lookup token).
    pub async fn check(&self, input: &str) -> Result<HandleCheck, StoreError> {
        self.vault.ensure_unlocked()?;
        let canonical = match check_claimable_by_human(input) {
            Ok(handle) => handle,
            Err(err) => {
                return Ok(HandleCheck::Invalid {
                    message: err.message().to_owned(),
                });
            }
        };

        let availability = self
            .vault
            .privatebase()
            .handles()
            .check(&canonical)
            .await
            .map_err(StoreError::from_privatebase)?;

        Ok(match availability {
            HandleAvailability::Available => HandleCheck::Available,
            HandleAvailability::Taken => HandleCheck::Taken,
            HandleAvailability::Unavailable => HandleCheck::Unavailable,
            HandleAvailability::Invalid { .. } => HandleCheck::Invalid {
                message: user_message(&StoreError::PrivateBase {
                    code: 6201,
                    message: String::new(),
                }),
            },
        })
    }

    /// Claim a new handle for this signed-in account and record `HandleClaimed`.
    pub async fn claim(&self, input: &str, now_ms: u64) -> Result<MyHandleSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let canonical = check_claimable_by_human(input).map_err(validation)?;
        let claimed = self
            .vault
            .privatebase()
            .handles()
            .claim(&canonical)
            .await
            .map_err(StoreError::from_privatebase)?;
        record_handle_activity(self.vault, ActivityAction::HandleClaimed, now_ms).await;
        Ok(my_handle_summary(claimed))
    }

    /// Atomically replace this account's handle with a new handle and record `HandleChanged`.
    pub async fn change(&self, input: &str, now_ms: u64) -> Result<MyHandleSummary, StoreError> {
        self.vault.ensure_unlocked()?;
        let canonical = check_claimable_by_human(input).map_err(validation)?;
        let changed = self
            .vault
            .privatebase()
            .handles()
            .change(&canonical)
            .await
            .map_err(StoreError::from_privatebase)?;
        record_handle_activity(self.vault, ActivityAction::HandleChanged, now_ms).await;
        Ok(my_handle_summary(changed))
    }

    /// Release this account's active handle (enters the 30-day owner hold) and record
    /// `HandleReleased`.
    pub async fn release(&self, now_ms: u64) -> Result<(), StoreError> {
        self.vault.ensure_unlocked()?;
        self.vault
            .privatebase()
            .handles()
            .release()
            .await
            .map_err(StoreError::from_privatebase)?;
        record_handle_activity(self.vault, ActivityAction::HandleReleased, now_ms).await;
        Ok(())
    }

    /// Create or return the existing contact link, rehosted onto `https://link.arxiph.com/c/#…`.
    pub async fn contact_link(&self) -> Result<ContactLinkInfo, StoreError> {
        self.vault.ensure_unlocked()?;
        let link = self
            .vault
            .privatebase()
            .handles()
            .create_link()
            .await
            .map_err(StoreError::from_privatebase)?;
        rehost_contact_link(link)
    }

    /// Rotate the contact link so previous copies stop working, rehosted onto
    /// `https://link.arxiph.com/c/#…`.
    pub async fn reset_contact_link(&self) -> Result<ContactLinkInfo, StoreError> {
        self.vault.ensure_unlocked()?;
        let link = self
            .vault
            .privatebase()
            .handles()
            .reset_link()
            .await
            .map_err(StoreError::from_privatebase)?;
        rehost_contact_link(link)
    }

    /// Delete this account's active contact link from the directory.
    pub async fn delete_contact_link(&self) -> Result<(), StoreError> {
        self.vault.ensure_unlocked()?;
        self.vault
            .privatebase()
            .handles()
            .delete_link()
            .await
            .map_err(StoreError::from_privatebase)?;
        Ok(())
    }

    /// Rotate this account's contact identity key with continuity (`reset_identity`) and record
    /// `ContactIdentityReset`.
    pub async fn reset_contact_identity(&self, now_ms: u64) -> Result<(), StoreError> {
        self.vault.ensure_unlocked()?;
        self.vault
            .privatebase()
            .contacts()
            .reset_identity()
            .await
            .map_err(StoreError::from_privatebase)?;
        record_handle_activity(self.vault, ActivityAction::ContactIdentityReset, now_ms).await;
        Ok(())
    }

    /// Return local directory monitoring status, active alarm, and blind-token balances (offline).
    pub fn directory_status(&self) -> Result<HandleDirectoryStatus, StoreError> {
        self.vault.ensure_unlocked()?;
        let status = self
            .vault
            .privatebase()
            .handles()
            .status()
            .map_err(StoreError::from_privatebase)?;
        Ok(directory_status_from_pb(status))
    }

    /// Run owner self-monitoring and tree-head consistency checks immediately.
    pub async fn check_directory_now(&self) -> Result<HandleDirectoryStatus, StoreError> {
        self.vault.ensure_unlocked()?;
        let status = self
            .vault
            .privatebase()
            .handles()
            .check_now()
            .await
            .map_err(StoreError::from_privatebase)?;
        Ok(directory_status_from_pb(status))
    }

    /// Bring `published` up to date: when this account has a handle that is not published yet,
    /// run [`Self::check_directory_now`] (Private Base sets `published` only from an owner
    /// self-monitor run, which its own scheduler first does about 24 hours after unlock) and
    /// re-read the handle. Otherwise no network call is made.
    ///
    /// Returns the current handle and directory status. Needs a signed-in session on this
    /// device when a check runs.
    pub async fn confirm_published(
        &self,
    ) -> Result<(Option<MyHandleSummary>, HandleDirectoryStatus), StoreError> {
        let mine = self.mine()?;
        if mine.as_ref().is_some_and(|m| !m.published) {
            let status = self.check_directory_now().await?;
            return Ok((self.mine()?, status));
        }
        Ok((mine, self.directory_status()?))
    }

    /// Clear a directory inconsistency or unexpected-binding alarm after user review.
    pub fn clear_directory_alarm(&self) -> Result<(), StoreError> {
        self.vault.ensure_unlocked()?;
        self.vault
            .privatebase()
            .handles()
            .clear_directory_alarm()
            .map_err(StoreError::from_privatebase)?;
        Ok(())
    }

    /// Return this account's agent address (`@<handle>-agent`) when a handle is claimed.
    pub fn agent_address(&self) -> Result<Option<String>, StoreError> {
        Ok(self.mine()?.map(|mine| display_agent_address(&mine.handle)))
    }
}

fn my_handle_summary(handle: MyHandle) -> MyHandleSummary {
    MyHandleSummary {
        handle: handle.handle,
        published: handle.published,
        claimed_at_unix_secs: handle.claimed_at_unix_secs,
    }
}

fn directory_status_from_pb(status: HandlesStatus) -> HandleDirectoryStatus {
    HandleDirectoryStatus {
        last_check_unix_secs: status.last_monitor_unix_secs,
        alarm: status.alarm,
        lookups_left: status.lookup_tokens_left,
    }
}

fn rehost_contact_link(link: ContactLink) -> Result<ContactLinkInfo, StoreError> {
    let rehosted = contact_link_https(&link.app_uri)
        .or_else(|| contact_link_https(&link.url))
        .ok_or_else(|| {
            StoreError::Schema("invalid contact link returned by directory".to_owned())
        })?;
    Ok(ContactLinkInfo {
        url: secret_string(rehosted),
        created_at_unix_secs: link.created_at_unix_secs,
    })
}

async fn record_handle_activity(vault: &ArxiphVault, action: ActivityAction, now_ms: u64) {
    if let Ok(event_id) = new_uuid_v7(now_ms) {
        let actor_device_id = local_device_id_string(vault.privatebase());
        let event = ActivityEvent {
            id: event_id,
            item_id: None,
            action,
            actor_device_id,
            detail_json: "{}".to_owned(),
            occurred_at_ms: now_ms,
        };
        let _ = vault.record_activity(&event).await;
    }
}
