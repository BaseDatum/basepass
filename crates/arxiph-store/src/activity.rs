// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Metadata-only vault activity log backed by the synced `activity_events` table.
//!
//! Strictly excludes passwords, tokens, notes, or private keys.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use arxiph_core::ids::ItemId;
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{QueryRowExt, params};

use crate::error::StoreError;
use crate::vault::{ArxiphVault, i64_to_u64, u64_to_i64};
use crate::watch::ItemChangeEvent;

/// Canonical vault activity event categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityAction {
    ItemViewed,
    PasswordCopied,
    TotpCopied,
    Autofilled,
    SendCreated,
    RequestReceived,
    VaultUnlocked,
    AgentSeatRead,
    AgentSeatProposal,
    TravelModeEnabled,
    TravelModeDisabled,
    EmergencyAccessRequested,
    EmergencyAccessResolved,
    EmergencyAccessCompleted,
    SecurityLevelChanged,
    HandleClaimed,
    HandleChanged,
    HandleReleased,
    ContactIdentityReset,
    ContactAdded,
    ContactVerified,
    ContactKeyChangeAccepted,
    ContactBlocked,
    ContactRemoved,
    SharedWithContact,
    ReceivedFromContact,
}

impl ActivityAction {
    /// Return the canonical `snake_case` SQL representation of this action.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ItemViewed => "item_viewed",
            Self::PasswordCopied => "password_copied",
            Self::TotpCopied => "totp_copied",
            Self::Autofilled => "autofilled",
            Self::SendCreated => "send_created",
            Self::RequestReceived => "request_received",
            Self::VaultUnlocked => "vault_unlocked",
            Self::AgentSeatRead => "agent_seat_read",
            Self::AgentSeatProposal => "agent_seat_proposal",
            Self::TravelModeEnabled => "travel_mode_enabled",
            Self::TravelModeDisabled => "travel_mode_disabled",
            Self::EmergencyAccessRequested => "emergency_access_requested",
            Self::EmergencyAccessResolved => "emergency_access_resolved",
            Self::EmergencyAccessCompleted => "emergency_access_completed",
            Self::SecurityLevelChanged => "security_level_changed",
            Self::HandleClaimed => "handle_claimed",
            Self::HandleChanged => "handle_changed",
            Self::HandleReleased => "handle_released",
            Self::ContactIdentityReset => "contact_identity_reset",
            Self::ContactAdded => "contact_added",
            Self::ContactVerified => "contact_verified",
            Self::ContactKeyChangeAccepted => "contact_key_change_accepted",
            Self::ContactBlocked => "contact_blocked",
            Self::ContactRemoved => "contact_removed",
            Self::SharedWithContact => "shared_with_contact",
            Self::ReceivedFromContact => "received_from_contact",
        }
    }

    /// Parse a `snake_case` SQL action string back into [`ActivityAction`].
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "item_viewed" => Some(Self::ItemViewed),
            "password_copied" => Some(Self::PasswordCopied),
            "totp_copied" => Some(Self::TotpCopied),
            "autofilled" => Some(Self::Autofilled),
            "send_created" => Some(Self::SendCreated),
            "request_received" => Some(Self::RequestReceived),
            "vault_unlocked" => Some(Self::VaultUnlocked),
            "agent_seat_read" => Some(Self::AgentSeatRead),
            "agent_seat_proposal" => Some(Self::AgentSeatProposal),
            "travel_mode_enabled" => Some(Self::TravelModeEnabled),
            "travel_mode_disabled" => Some(Self::TravelModeDisabled),
            "emergency_access_requested" => Some(Self::EmergencyAccessRequested),
            "emergency_access_resolved" => Some(Self::EmergencyAccessResolved),
            "emergency_access_completed" => Some(Self::EmergencyAccessCompleted),
            "security_level_changed" => Some(Self::SecurityLevelChanged),
            "handle_claimed" => Some(Self::HandleClaimed),
            "handle_changed" => Some(Self::HandleChanged),
            "handle_released" => Some(Self::HandleReleased),
            "contact_identity_reset" => Some(Self::ContactIdentityReset),
            "contact_added" => Some(Self::ContactAdded),
            "contact_verified" => Some(Self::ContactVerified),
            "contact_key_change_accepted" => Some(Self::ContactKeyChangeAccepted),
            "contact_blocked" => Some(Self::ContactBlocked),
            "contact_removed" => Some(Self::ContactRemoved),
            "shared_with_contact" => Some(Self::SharedWithContact),
            "received_from_contact" => Some(Self::ReceivedFromContact),
            _ => None,
        }
    }
}

/// Metadata-only activity record persisted in `activity_events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEvent {
    /// Stable UUIDv7 event identifier.
    pub id: Uuid,
    /// Optional affected vault item identifier.
    pub item_id: Option<ItemId>,
    /// Canonical action kind.
    pub action: ActivityAction,
    /// Hex-encoded device ID that performed the action.
    pub actor_device_id: String,
    /// Strictly metadata-only JSON object (zero secrets).
    pub detail_json: String,
    /// Event timestamp in Unix milliseconds.
    pub occurred_at_ms: u64,
}

/// Persist a metadata-only [`ActivityEvent`] into `activity_events`.
pub(crate) fn record_activity(
    vault: &ArxiphVault,
    event: &ActivityEvent,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let pb = vault.privatebase();

    let detail_json = if event.detail_json.trim().is_empty() {
        "{}".to_owned()
    } else {
        let _: serde_json::Value = serde_json::from_str(&event.detail_json).map_err(|e| {
            StoreError::Validation(format!(
                "activity_events.detail_json must be valid JSON: {e}"
            ))
        })?;
        event.detail_json.clone()
    };

    let actor_device_id = if event.actor_device_id.trim().is_empty() {
        pb.database()
            .map_err(StoreError::from_privatebase)?
            .local_device_id()
            .to_string()
    } else {
        event.actor_device_id.clone()
    };

    let id_str = event.id.to_string();
    let item_id_str = event.item_id.map(|id| id.to_string());
    let occurred_i64 = u64_to_i64(event.occurred_at_ms, "activity_events.occurred_at_ms")?;

    pb.execute(
        "INSERT INTO activity_events (id, item_id, action, actor_device_id, detail_json, occurred_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id_str.as_str(),
            item_id_str.as_deref(),
            event.action.as_str(),
            actor_device_id.as_str(),
            detail_json.as_str(),
            occurred_i64,
        ],
    )
    .map_err(StoreError::from_privatebase)?;

    vault.notify_change(ItemChangeEvent::ActivityRecorded);
    Ok(())
}

/// List up to `limit` most recent [`ActivityEvent`] records, newest first.
pub(crate) fn list_activity(
    vault: &ArxiphVault,
    limit: usize,
) -> Result<Vec<ActivityEvent>, StoreError> {
    vault.ensure_unlocked()?;
    if limit == 0 {
        return Ok(Vec::new());
    }

    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let res = vault
        .privatebase()
        .query(
            "SELECT id, item_id, action, actor_device_id, detail_json, occurred_at_ms \
             FROM activity_events \
             WHERE occurred_at_ms > 0 AND action != '' \
             ORDER BY occurred_at_ms DESC, id DESC \
             LIMIT ?1",
            (limit_i64,),
        )
        .map_err(StoreError::from_privatebase)?;

    let mut out = Vec::with_capacity(res.rows.len());
    for row in &res.rows {
        let id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("activity_events.id is not TEXT".to_owned()))?;
        let id = Uuid::parse_str(id_str)
            .map_err(|e| StoreError::Schema(format!("invalid activity_events.id: {e}")))?;
        let item_id = match row.as_str(1) {
            Some(s) if !s.is_empty() => Some(ItemId::parse_str(s).map_err(|e| {
                StoreError::Schema(format!("invalid activity_events.item_id: {e}"))
            })?),
            _ => None,
        };
        let action_str = row.as_str(2).unwrap_or_default();
        let action = ActivityAction::parse_str(action_str).ok_or_else(|| {
            StoreError::Schema(format!("unknown activity_events.action '{action_str}'"))
        })?;
        let actor_device_id = row.as_str(3).unwrap_or_default().to_owned();
        let detail_json = row.as_str(4).unwrap_or("{}").to_owned();
        let occurred_at_ms =
            i64_to_u64(row.as_i64(5).unwrap_or(0), "activity_events.occurred_at_ms")?;

        out.push(ActivityEvent {
            id,
            item_id,
            action,
            actor_device_id,
            detail_json,
            occurred_at_ms,
        });
    }
    Ok(out)
}
