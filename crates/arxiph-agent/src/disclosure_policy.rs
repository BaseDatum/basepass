// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authoritative vault-side seat disclosure policy lookup and local metadata persistence.
//!
//! Used by desktop IPC handlers (`ApproveAgentDisclosure`, `ItemGet`, `TotpCode`) so access
//! mode, grant liveness, item scope, seat label, and cloud-model warnings are derived strictly
//! from server-side vault records rather than client-supplied wire fields.

use std::collections::{BTreeSet, HashMap};

use arxiph_core::ids::ItemId;
use arxiph_store::ArxiphVault;
use privatebase::QueryRowExt as _;
use uuid::Uuid;

use crate::AgentError;
use crate::disclosure::{SeatAccessMode, cloud_model_warning_for_mode, is_cloud_model};
use crate::manager::parse_hex_id16;

const SEAT_SCOPED_ITEMS_TABLE_DDL: &str = "CREATE TABLE IF NOT EXISTS _arxiph_seat_scoped_items (
    grant_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    PRIMARY KEY (grant_id, item_id)
)";

const SEAT_PROVIDER_META_TABLE_DDL: &str = "CREATE TABLE IF NOT EXISTS _arxiph_seat_provider_meta (
    grant_id TEXT PRIMARY KEY NOT NULL,
    provider_display_name TEXT NOT NULL
)";

/// Authoritative server-side record for an agent seat grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatDisclosureRecord {
    /// Lowercase 32-character hex grant identifier.
    pub grant_id: String,
    /// Server-side decrypted seat label from the vault grant record.
    pub label: String,
    /// Forward-only grant status (`"active" | "expired" | "revoked"`).
    pub status: String,
    /// Grant expiration timestamp in Unix seconds.
    pub expires_at_unix_secs: u64,
    /// Persisted per-seat secret access policy (`UseOnly` by default).
    pub access_mode: SeatAccessMode,
    /// `true` when placement is hosted or model disclosure is remote/unknown.
    pub is_cloud_model: bool,
    /// Server-derived cloud-model disclosure warning for `Reveal` seats.
    pub cloud_warning: Option<String>,
    /// Vault item IDs explicitly covered by this seat grant.
    pub scoped_item_ids: Vec<ItemId>,
}

impl SeatDisclosureRecord {
    /// Return `true` when the grant status is active and it has not expired at `now_unix_secs`.
    #[must_use]
    pub fn is_active_at(&self, now_unix_secs: u64) -> bool {
        self.status == "active" && self.expires_at_unix_secs > now_unix_secs
    }

    /// Return `true` when `item_id` is explicitly covered by this seat's recorded scope.
    #[must_use]
    pub fn covers_item(&self, item_id: ItemId) -> bool {
        self.scoped_item_ids.contains(&item_id)
    }
}

pub(crate) fn save_seat_disclosure_meta(
    vault: &ArxiphVault,
    grant_id_hex: &str,
    item_ids: &[ItemId],
    provider_display_name: Option<&str>,
) -> Result<(), AgentError> {
    let pb = vault.privatebase();
    pb.execute(SEAT_SCOPED_ITEMS_TABLE_DDL, ())
        .map_err(AgentError::from_privatebase)?;
    pb.execute(SEAT_PROVIDER_META_TABLE_DDL, ())
        .map_err(AgentError::from_privatebase)?;

    pb.execute(
        "DELETE FROM _arxiph_seat_scoped_items WHERE grant_id = ?1",
        (grant_id_hex,),
    )
    .map_err(AgentError::from_privatebase)?;

    let mut seen = BTreeSet::new();
    for item_id in item_ids {
        if seen.insert(*item_id) {
            let item_str = item_id.to_string();
            pb.execute(
                "INSERT OR REPLACE INTO _arxiph_seat_scoped_items (grant_id, item_id) VALUES (?1, ?2)",
                (grant_id_hex, item_str.as_str()),
            )
            .map_err(AgentError::from_privatebase)?;
        }
    }

    if let Some(provider) = provider_display_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        pb.execute(
            "INSERT OR REPLACE INTO _arxiph_seat_provider_meta (grant_id, provider_display_name) \
             VALUES (?1, ?2)",
            (grant_id_hex, provider),
        )
        .map_err(AgentError::from_privatebase)?;
    }

    Ok(())
}

pub(crate) fn load_seat_scoped_items(
    vault: &ArxiphVault,
    grant_id_hex: &str,
) -> Result<Vec<ItemId>, AgentError> {
    let pb = vault.privatebase();
    match pb.query(
        "SELECT item_id FROM _arxiph_seat_scoped_items WHERE grant_id = ?1",
        (grant_id_hex,),
    ) {
        Ok(result) => {
            let mut items = Vec::with_capacity(result.rows.len());
            for row in &result.rows {
                if let Some(raw) = row.as_str(0)
                    && let Ok(uuid) = Uuid::parse_str(raw)
                {
                    items.push(ItemId::from_uuid(uuid));
                }
            }
            Ok(items)
        }
        Err(err) => {
            if privatebase::error_code(&err) == 7200 {
                return Err(AgentError::from_privatebase(err));
            }
            Ok(Vec::new())
        }
    }
}

fn load_seat_provider_name(
    vault: &ArxiphVault,
    grant_id_hex: &str,
) -> Result<Option<String>, AgentError> {
    let pb = vault.privatebase();
    match pb.query(
        "SELECT provider_display_name FROM _arxiph_seat_provider_meta WHERE grant_id = ?1",
        (grant_id_hex,),
    ) {
        Ok(result) => Ok(result
            .rows
            .first()
            .and_then(|row| row.as_str(0))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)),
        Err(err) => {
            if privatebase::error_code(&err) == 7200 {
                return Err(AgentError::from_privatebase(err));
            }
            Ok(None)
        }
    }
}

pub(crate) fn lookup_seat_disclosure(
    vault: &ArxiphVault,
    access_modes: &HashMap<String, SeatAccessMode>,
    grant_id: &str,
) -> Result<Option<SeatDisclosureRecord>, AgentError> {
    let Ok(id_bytes) = parse_hex_id16(grant_id, "grant_id") else {
        return Ok(None);
    };
    let grants = vault
        .privatebase()
        .agents()
        .list()
        .map_err(AgentError::from_privatebase)?;
    let Some(grant) = grants.into_iter().find(|g| g.grant_id == id_bytes) else {
        return Ok(None);
    };

    let id_hex = hex::encode(grant.grant_id);
    let access_mode = access_modes
        .get(&id_hex)
        .copied()
        .unwrap_or(SeatAccessMode::UseOnly);
    let provider = load_seat_provider_name(vault, &id_hex)?;
    let scoped_item_ids = load_seat_scoped_items(vault, &id_hex)?;
    let label = grant
        .label
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| format!("Agent seat {}", &id_hex[..8]));
    let cloud = is_cloud_model(&grant.placement, &grant.model_disclosure);
    let warning = cloud_model_warning_for_mode(
        access_mode,
        &grant.placement,
        &grant.model_disclosure,
        provider.as_deref(),
    );

    Ok(Some(SeatDisclosureRecord {
        grant_id: id_hex,
        label,
        status: grant.state.as_str().to_owned(),
        expires_at_unix_secs: grant.expires_at_unix_secs,
        access_mode,
        is_cloud_model: cloud,
        cloud_warning: warning,
        scoped_item_ids,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(
        status: &str,
        expires_at_unix_secs: u64,
        items: Vec<ItemId>,
    ) -> SeatDisclosureRecord {
        SeatDisclosureRecord {
            grant_id: "00112233445566778899aabbccddeeff".to_owned(),
            label: "Server Seat".to_owned(),
            status: status.to_owned(),
            expires_at_unix_secs,
            access_mode: SeatAccessMode::Reveal,
            is_cloud_model: false,
            cloud_warning: None,
            scoped_item_ids: items,
        }
    }

    #[test]
    fn seat_disclosure_record_enforces_active_expiry_and_item_scope() {
        let allowed = ItemId::new_v7(1_767_052_800_000, [1; 10]);
        let denied = ItemId::new_v7(1_767_052_800_001, [2; 10]);

        let active = sample_record("active", 2_000, vec![allowed]);
        assert!(active.is_active_at(1_999));
        assert!(!active.is_active_at(2_000));
        assert!(!active.is_active_at(2_500));
        assert!(active.covers_item(allowed));
        assert!(!active.covers_item(denied));

        let revoked = sample_record("revoked", 2_000, vec![allowed]);
        assert!(!revoked.is_active_at(1_000));

        let expired = sample_record("expired", 2_000, vec![allowed]);
        assert!(!expired.is_active_at(1_000));
    }
}
