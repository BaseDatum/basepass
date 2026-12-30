// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault-owner side administration of BasePass agent seats.
//!
//! Wraps `privatebase::PrivateBase::agents()` with BasePass item-domain scope guardrails,
//! mandatory cloud-model disclosure enforcement, and unified metadata-only audit logging.
//! Consumed by both `basepass-app` (Rune GUI) and `basepass-cli` (`basepass agent`).

use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_seat::{AgentSeat, SeatOptions, SeatProposalRecord};
use basepass_crypto::secret::REDACTED;
use basepass_store::BasePassVault;
use device_keys::agent_types::{
    AGENT_DEFAULT_MAX_READS_PER_MIN, AGENT_DEFAULT_MAX_ROWS_PER_READ, AGENT_GRANT_MAX_LABEL_BYTES,
    AGENT_GRANT_MAX_TTL_SECS, AgentLimits, AgentModelDisclosure, AgentPlacement,
};
use privatebase::agents::{
    AgentAuditFilter, AgentGrant, AgentGrantRequest, AgentRevokeOptions, AgentScope, MergeReport,
    OnStale, OpSelection, ProposalDetail, ProposalFilter, ProposalSummary,
};
use privatebase::sync_engine::agent::decision::DecisionAttribution;
use privatebase::sync_engine::share::setup::{configure_share_setup, share_setup_config};
use serde::{Deserialize, Serialize};

use crate::audit::{
    AgentAuditEntry, from_activity_row, from_privatebase_entry, merge_and_sort_audit_entries,
};
use crate::disclosure::{cloud_model_warning, is_cloud_model};
use crate::scope::{BasePassSeatScope, validate_agent_scope};
use crate::{AgentError, BasePassProjectConfig};

/// Request parameters for granting a scoped, expiring, revocable agent seat.
#[derive(Debug, Clone)]
pub struct GrantSeatRequest {
    /// Human-readable label identifying the agent (encrypted at rest by Private Base).
    pub label: String,
    /// BasePass item-level scope and capability settings.
    pub scope: BasePassSeatScope,
    /// Requested seat lifetime in seconds (`1..=AGENT_GRANT_MAX_TTL_SECS`).
    pub expires_in_secs: u64,
    /// Where the agent seat runs (`OnDevice`, `UserMachine`, or `Hosted`).
    pub placement: AgentPlacement,
    /// Where the AI model behind the agent runs (`Local`, `Remote`, or `Unknown`).
    pub model_disclosure: AgentModelDisclosure,
    /// Optional human-readable cloud model provider or operator name for disclosure text.
    pub provider_display_name: Option<String>,
    /// Must be `true` whenever [`cloud_model_warning`] returns `Some(_)`.
    pub cloud_warning_acknowledged: bool,
    /// Optional downward override of reads per minute (`1..=120`).
    pub max_reads_per_minute: Option<u32>,
    /// Optional downward override of rows per read (`1..=500`).
    pub max_rows_per_read: Option<u32>,
}

/// Summary of an issued agent seat grant suitable for GUI lists and CLI output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatGrantSummary {
    /// Lowercase 32-character hex grant identifier.
    pub grant_id: String,
    /// Decrypted seat label from the unlocked vault.
    pub label: String,
    /// Forward-only grant status: `"active" | "expired" | "revoked"`.
    pub status: String,
    /// Grant expiration timestamp in Unix seconds.
    pub expires_at_unix_secs: u64,
    /// Whether this seat is allowed to create change proposals.
    pub allow_proposals: bool,
    /// `true` when the seat runs remotely/hosted or uses a remote/unknown model.
    pub is_cloud_model: bool,
    /// Secret-free summary of the granted scope.
    pub scope_description: String,
}

/// Issued seat grant invite returned by [`BasePassAgentManager::grant_seat`].
///
/// `invite_url` is a single-use bearer capability until claimed; [`fmt::Debug`] redacts it
/// with `"[REDACTED]"`.
#[derive(Clone, Serialize, Deserialize)]
pub struct GrantedSeatInvite {
    /// Summary of the newly issued grant.
    pub grant: SeatGrantSummary,
    /// Single-use Private Base agent seat invite URL (`privatebase://agent/v1/...`).
    pub invite_url: String,
    /// Plain-language cloud model disclosure warning if applicable.
    pub cloud_warning: Option<String>,
}

impl fmt::Debug for GrantedSeatInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantedSeatInvite")
            .field("grant", &self.grant)
            .field("invite_url", &REDACTED)
            .field("cloud_warning", &self.cloud_warning)
            .finish()
    }
}

/// Vault-owner side seat administration (used by both `basepass-app` GUI and `basepass-cli`).
pub struct BasePassAgentManager<'a> {
    vault: &'a BasePassVault,
    project_config: Option<BasePassProjectConfig>,
}

impl<'a> BasePassAgentManager<'a> {
    /// Create a manager bound to `vault`.
    #[must_use]
    pub fn new(vault: &'a BasePassVault) -> Self {
        Self {
            vault,
            project_config: None,
        }
    }

    /// Override the Private Base project configuration (defaulting to
    /// [`BasePassProjectConfig::from_env`]) used when stamping `app_id` on unconfigured
    /// vaults prior to issuing agent seat grants.
    #[must_use]
    pub fn with_project_config(mut self, config: BasePassProjectConfig) -> Self {
        self.project_config = Some(config);
        self
    }

    /// Issue a scoped agent seat grant using an ephemeral Private Base seat keypair.
    ///
    /// Enforces scope validation and mandatory cloud-model disclosure acknowledgment before
    /// invoking Private Base. To bind a grant to a specific running
    /// [`crate::BasePassAgentRuntime`], use [`Self::grant_seat_for_key`] with
    /// [`crate::BasePassAgentRuntime::public_key`].
    pub async fn grant_seat(&self, req: GrantSeatRequest) -> Result<GrantedSeatInvite, AgentError> {
        let ephemeral = AgentSeat::create(SeatOptions::default())?;
        let seat_public_key = ephemeral.public_key()?;
        ephemeral.close();
        self.grant_seat_for_key(req, &seat_public_key).await
    }

    /// Issue a scoped agent seat grant bound to an explicit `pbseatpk1_...` seat public key.
    ///
    /// Use this method when pairing with an existing [`crate::BasePassAgentRuntime`] (for
    /// example a local P1 runtime or Wave 3 `basepass-mcp` server) so its claim and welcome
    /// handshake verify against `seat_public_key`.
    pub async fn grant_seat_for_key(
        &self,
        req: GrantSeatRequest,
        seat_public_key: &str,
    ) -> Result<GrantedSeatInvite, AgentError> {
        validate_grant_request(&req)?;

        let warning = cloud_model_warning(
            &req.placement,
            &req.model_disclosure,
            req.provider_display_name.as_deref(),
        );
        if warning.is_some() && !req.cloud_warning_acknowledged {
            return Err(AgentError::CloudDisclosureNotAcknowledged);
        }

        let limits = build_agent_limits(&req)?;
        self.ensure_vault_app_id()?;
        let scopes = self.resolve_vault_scopes(&req.scope)?;
        for scope in &scopes {
            validate_agent_scope(scope)?;
        }

        let now_secs = now_unix_secs();
        let expires_at = now_secs
            .checked_add(req.expires_in_secs)
            .ok_or_else(|| AgentError::InvalidScope("expires_in_secs overflow".to_owned()))?;

        let capabilities = req.scope.capabilities();
        let scope_description = req.scope.describe();
        let cloud_flag = is_cloud_model(&req.placement, &req.model_disclosure);
        let trimmed_label = req.label.trim().to_owned();

        let pb_request = AgentGrantRequest {
            scopes,
            capabilities,
            expires_at,
            seat_public_key: seat_public_key.trim().to_owned(),
            placement: req.placement,
            model: req.model_disclosure,
            label: Some(trimmed_label.clone()),
            limits,
        };

        let offer = self
            .vault
            .privatebase()
            .agents()
            .grant(pb_request)
            .await
            .map_err(AgentError::from_privatebase)?;

        let summary = SeatGrantSummary {
            grant_id: hex::encode(offer.grant_id),
            label: trimmed_label,
            status: "active".to_owned(),
            expires_at_unix_secs: expires_at,
            allow_proposals: req.scope.allow_proposals,
            is_cloud_model: cloud_flag,
            scope_description,
        };

        Ok(GrantedSeatInvite {
            grant: summary,
            invite_url: offer.invite_url,
            cloud_warning: warning,
        })
    }

    /// Approve a claimed seat grant after safety-code confirmation, posting its sealed welcome
    /// bundle so the agent seat can activate its scope keys.
    pub async fn confirm_seat(&self, grant_id: &str) -> Result<(), AgentError> {
        let id = parse_hex_id16(grant_id, "grant_id")?;
        let _ = self
            .vault
            .privatebase()
            .agents()
            .confirm(id, true)
            .await
            .map_err(AgentError::from_privatebase)?;
        Ok(())
    }

    /// List all agent seat grants recorded in this vault (active, expired, and revoked).
    pub fn list_seats(&self) -> Result<Vec<SeatGrantSummary>, AgentError> {
        let grants = self
            .vault
            .privatebase()
            .agents()
            .list()
            .map_err(AgentError::from_privatebase)?;
        Ok(grants.into_iter().map(grant_to_summary).collect())
    }

    /// Extend an active seat grant's expiry to `new_expires_at_unix_secs`.
    pub async fn extend_seat(
        &self,
        grant_id: &str,
        new_expires_at_unix_secs: u64,
    ) -> Result<SeatGrantSummary, AgentError> {
        let id = parse_hex_id16(grant_id, "grant_id")?;
        let grant = self
            .vault
            .privatebase()
            .agents()
            .extend(id, new_expires_at_unix_secs)
            .await
            .map_err(AgentError::from_privatebase)?;
        Ok(grant_to_summary(grant))
    }

    /// Revoke `grant_id` and rotate every scope share's epoch key (forward-only).
    ///
    /// When `wipe_advisory` is `true`, sends an advisory wipe signal and expires open proposals
    /// from the revoked seat; when `false`, existing open proposals remain reviewable.
    pub async fn revoke_seat(&self, grant_id: &str, wipe_advisory: bool) -> Result<(), AgentError> {
        let id = parse_hex_id16(grant_id, "grant_id")?;
        let options = AgentRevokeOptions {
            wipe: wipe_advisory,
            compromised: false,
        };
        self.vault
            .privatebase()
            .agents()
            .revoke(id, options)
            .await
            .map_err(AgentError::from_privatebase)
    }

    /// List proposals submitted by agent seats for this vault.
    pub fn list_proposals(&self) -> Result<Vec<SeatProposalRecord>, AgentError> {
        let summaries = self.list_proposal_summaries(ProposalFilter::default())?;
        Ok(summaries
            .into_iter()
            .map(proposal_summary_to_record)
            .collect())
    }

    /// List rich [`ProposalSummary`] records matching `filter` for detailed review UIs.
    pub fn list_proposal_summaries(
        &self,
        filter: ProposalFilter,
    ) -> Result<Vec<ProposalSummary>, AgentError> {
        self.vault
            .privatebase()
            .agents()
            .proposals(filter)
            .map_err(AgentError::from_privatebase)
    }

    /// Inspect one proposal's operations (`before`, `proposed`, and staleness status) against
    /// live vault rows.
    pub fn inspect_proposal(&self, proposal_id: &str) -> Result<ProposalDetail, AgentError> {
        let id = parse_hex_id16(proposal_id, "proposal_id")?;
        self.vault
            .privatebase()
            .agents()
            .proposal(id)
            .map_err(AgentError::from_privatebase)
    }

    /// Merge all clean operations of `proposal_id` through the vault's normal local write path,
    /// skipping stale operations that moved concurrently.
    pub async fn merge_proposal(&self, proposal_id: &str) -> Result<(), AgentError> {
        let _ = self
            .merge_proposal_with(proposal_id, OpSelection::All, OnStale::Skip)
            .await?;
        Ok(())
    }

    /// Merge selected operations of `proposal_id` with explicit staleness policy, returning the
    /// full Private Base [`MergeReport`].
    pub async fn merge_proposal_with(
        &self,
        proposal_id: &str,
        selection: OpSelection,
        on_stale: OnStale,
    ) -> Result<MergeReport, AgentError> {
        let id = parse_hex_id16(proposal_id, "proposal_id")?;
        self.vault
            .privatebase()
            .agents()
            .merge(id, selection, on_stale)
            .await
            .map_err(AgentError::from_privatebase)
    }

    /// Reject `proposal_id`, recording a signed `rejected` decision row without modifying live
    /// vault items.
    ///
    /// Note: Private Base v1's signed `privatebase_agent_decisions` record does not store a
    /// free-text rejection reason; `reason` is validated for bounded length when supplied.
    pub async fn reject_proposal(
        &self,
        proposal_id: &str,
        reason: Option<&str>,
    ) -> Result<(), AgentError> {
        let id = parse_hex_id16(proposal_id, "proposal_id")?;
        if let Some(text) = reason
            && text.len() > 512
        {
            return Err(AgentError::InvalidScope(
                "rejection reason must be at most 512 bytes".to_owned(),
            ));
        }
        self.vault
            .privatebase()
            .agents()
            .reject(id)
            .await
            .map_err(AgentError::from_privatebase)
    }

    /// Unified metadata-only audit trail for the vault audit view (combines
    /// `db.agents().audit_log()` and seat `activity_events` rows).
    pub fn audit_trail(&self, limit: usize) -> Result<Vec<AgentAuditEntry>, AgentError> {
        let pb = self.vault.privatebase();
        let grants = pb.agents().list().map_err(AgentError::from_privatebase)?;
        if limit == 0 {
            return Ok(Vec::new());
        }

        let label_lookup: HashMap<[u8; 16], String> = grants
            .into_iter()
            .filter_map(|g| g.label.map(|label| (g.grant_id, label)))
            .collect();

        let filter = AgentAuditFilter {
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            ..AgentAuditFilter::default()
        };
        let pb_entries = pb
            .agents()
            .audit_log(filter)
            .map_err(AgentError::from_privatebase)?;

        let mut combined: Vec<AgentAuditEntry> = pb_entries
            .iter()
            .map(|entry| from_privatebase_entry(entry, &label_lookup))
            .collect();

        let activity_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        match pb.query(
            "SELECT id, item_id, action, actor_device_id, detail_json, occurred_at_ms \
             FROM activity_events \
             WHERE action IN ('agent_seat_read', 'agent_seat_proposal') \
             ORDER BY occurred_at_ms DESC \
             LIMIT ?1",
            (activity_limit,),
        ) {
            Ok(result) => {
                for row in &result.rows {
                    if let Some(entry) = from_activity_row(row, &label_lookup) {
                        combined.push(entry);
                    }
                }
            }
            Err(err) => {
                // Propagate vault-locked errors; tolerate absence of `activity_events` in
                // minimal test databases that only initialize item tables.
                if privatebase::error_code(&err) == 7200 {
                    return Err(AgentError::from_privatebase(err));
                }
            }
        }

        Ok(merge_and_sort_audit_entries(combined, limit))
    }

    /// Ensure the underlying `SyncedDatabase`'s `ShareSetupConfig` carries BasePass's real
    /// Private Base `app_id` (or caller/env override) rather than the all-zero default.
    fn ensure_vault_app_id(&self) -> Result<(), AgentError> {
        let synced = self
            .vault
            .privatebase()
            .database()
            .map_err(AgentError::from_privatebase)?;
        let mut setup = share_setup_config(&synced);
        if setup.app_id == [0u8; 16] {
            let cfg = self
                .project_config
                .clone()
                .unwrap_or_else(BasePassProjectConfig::from_env);
            setup.app_id = cfg.app_id_bytes()?;
            configure_share_setup(&synced, setup);
        }
        Ok(())
    }

    /// Resolve a [`BasePassSeatScope`] into validated Private Base [`AgentScope`]s.
    ///
    /// Prefers a single combined FK-included scope when the vault schema declares SQLite
    /// `REFERENCES vault_items(id)` on the child tables so `query()` can join them in one
    /// scope database; otherwise falls back cleanly to independent per-table row scopes.
    fn resolve_vault_scopes(
        &self,
        scope: &BasePassSeatScope,
    ) -> Result<Vec<AgentScope>, AgentError> {
        let pb = self.vault.privatebase();
        let db_name = pb.database_name();

        let fk_scope = scope.to_fk_included_agent_scope(db_name)?;
        match pb.agents().plan(std::slice::from_ref(&fk_scope)) {
            Ok(plan) if plan.allowed => return Ok(vec![fk_scope]),
            Ok(_) => {}
            Err(err) if privatebase::error_code(&err) == 7200 => {
                return Err(AgentError::from_privatebase(err));
            }
            Err(_) => {}
        }

        let root_scope = scope.to_root_only_agent_scope(db_name)?;
        let root_plan = pb
            .agents()
            .plan(std::slice::from_ref(&root_scope))
            .map_err(AgentError::from_privatebase)?;
        if !root_plan.allowed {
            let reason = root_plan
                .refusals
                .into_iter()
                .map(|r| format!("[E{}] {}", r.code, r.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(AgentError::InvalidScope(if reason.is_empty() {
                "vault_items scope was refused by Private Base".to_owned()
            } else {
                reason
            }));
        }

        let mut scopes = vec![root_scope];
        for &child_table in scope.requested_child_tables() {
            let child_scope = scope.to_child_table_agent_scope(db_name, child_table)?;
            if let Ok(plan) = pb.agents().plan(std::slice::from_ref(&child_scope))
                && plan.allowed
            {
                scopes.push(child_scope);
            }
        }
        Ok(scopes)
    }
}

fn validate_grant_request(req: &GrantSeatRequest) -> Result<(), AgentError> {
    let trimmed_label = req.label.trim();
    if trimmed_label.is_empty() {
        return Err(AgentError::InvalidScope(
            "agent seat label must not be empty".to_owned(),
        ));
    }
    if trimmed_label.len() > AGENT_GRANT_MAX_LABEL_BYTES {
        return Err(AgentError::InvalidScope(format!(
            "agent seat label exceeds maximum {AGENT_GRANT_MAX_LABEL_BYTES} bytes"
        )));
    }
    if req.expires_in_secs == 0 {
        return Err(AgentError::InvalidScope(
            "agent seat expires_in_secs must be greater than zero".to_owned(),
        ));
    }
    if req.expires_in_secs > AGENT_GRANT_MAX_TTL_SECS {
        return Err(AgentError::InvalidScope(format!(
            "agent seat expires_in_secs ({}) exceeds maximum {AGENT_GRANT_MAX_TTL_SECS}s",
            req.expires_in_secs
        )));
    }
    req.scope.validate()
}

fn build_agent_limits(req: &GrantSeatRequest) -> Result<AgentLimits, AgentError> {
    let mut limits = AgentLimits::default();
    if let Some(reads_per_min) = req.max_reads_per_minute {
        if reads_per_min == 0 || reads_per_min > AGENT_DEFAULT_MAX_READS_PER_MIN {
            return Err(AgentError::InvalidScope(format!(
                "max_reads_per_minute ({reads_per_min}) must be within 1..={AGENT_DEFAULT_MAX_READS_PER_MIN}"
            )));
        }
        limits.max_reads_per_min = reads_per_min;
    }
    if let Some(rows_per_read) = req.max_rows_per_read {
        if rows_per_read == 0 || rows_per_read > AGENT_DEFAULT_MAX_ROWS_PER_READ {
            return Err(AgentError::InvalidScope(format!(
                "max_rows_per_read ({rows_per_read}) must be within 1..={AGENT_DEFAULT_MAX_ROWS_PER_READ}"
            )));
        }
        limits.max_rows_per_read = rows_per_read;
    }
    Ok(limits)
}

fn grant_to_summary(grant: AgentGrant) -> SeatGrantSummary {
    let allow_proposals = grant.capabilities.can_propose();
    let mode = if allow_proposals {
        "read + propose"
    } else {
        "read-only"
    };
    let scope_count = grant.scopes.len();
    let noun = if scope_count == 1 { "scope" } else { "scopes" };
    SeatGrantSummary {
        grant_id: hex::encode(grant.grant_id),
        label: grant.label.unwrap_or_default(),
        status: grant.state.as_str().to_owned(),
        expires_at_unix_secs: grant.expires_at_unix_secs,
        allow_proposals,
        is_cloud_model: is_cloud_model(&grant.placement, &grant.model_disclosure),
        scope_description: format!("{scope_count} {noun} ({mode})"),
    }
}

fn proposal_summary_to_record(summary: ProposalSummary) -> SeatProposalRecord {
    let op_results = match summary.attribution {
        DecisionAttribution::Verified { op_results, .. } => op_results,
        DecisionAttribution::DecidedOnTwoDevices | DecisionAttribution::Unsigned => Vec::new(),
    };
    SeatProposalRecord {
        proposal_id: summary.proposal_id,
        share_id: summary.share_id,
        seat_seq: summary.seat_seq,
        created_at_unix_secs: summary.created_at_unix_secs,
        state: summary.state,
        op_results,
    }
}

pub(crate) fn parse_hex_id16(raw: &str, field_name: &str) -> Result<[u8; 16], AgentError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|err| AgentError::InvalidScope(format!("invalid hex {field_name}: {err}")))?;
    <[u8; 16]>::try_from(bytes).map_err(|_| {
        AgentError::InvalidScope(format!(
            "{field_name} must be 32 lowercase hex characters (16 bytes)"
        ))
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use basepass_core::ids::ItemId;

    fn sample_req() -> GrantSeatRequest {
        GrantSeatRequest {
            label: "Code Assistant".to_owned(),
            scope: BasePassSeatScope {
                item_ids: vec![ItemId::new_v7(1_767_052_800_000, [1; 10])],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: AgentModelDisclosure::Local,
            provider_display_name: None,
            cloud_warning_acknowledged: false,
            max_reads_per_minute: Some(60),
            max_rows_per_read: Some(50),
        }
    }

    #[test]
    fn granted_seat_invite_debug_redacts_invite_url() {
        let invite = GrantedSeatInvite {
            grant: SeatGrantSummary {
                grant_id: "00112233445566778899aabbccddeeff".to_owned(),
                label: "Local Agent".to_owned(),
                status: "active".to_owned(),
                expires_at_unix_secs: 2_000_000_000,
                allow_proposals: false,
                is_cloud_model: false,
                scope_description: "1 item (read-only)".to_owned(),
            },
            invite_url: "privatebase://agent/v1/SUPER_SECRET_BEARER_TOKEN_XYZ".to_owned(),
            cloud_warning: None,
        };
        let debug = format!("{invite:?}");
        assert!(debug.contains(REDACTED));
        assert!(!debug.contains("SUPER_SECRET_BEARER_TOKEN_XYZ"));
    }

    #[test]
    fn validates_grant_request_and_limits() {
        let valid = sample_req();
        assert!(validate_grant_request(&valid).is_ok());
        let limits = build_agent_limits(&valid).unwrap();
        assert_eq!(limits.max_reads_per_min, 60);
        assert_eq!(limits.max_rows_per_read, 50);

        let mut bad_label = sample_req();
        bad_label.label = "   ".to_owned();
        assert!(matches!(
            validate_grant_request(&bad_label),
            Err(AgentError::InvalidScope(_))
        ));

        let mut zero_ttl = sample_req();
        zero_ttl.expires_in_secs = 0;
        assert!(matches!(
            validate_grant_request(&zero_ttl),
            Err(AgentError::InvalidScope(_))
        ));

        let mut huge_ttl = sample_req();
        huge_ttl.expires_in_secs = AGENT_GRANT_MAX_TTL_SECS + 1;
        assert!(matches!(
            validate_grant_request(&huge_ttl),
            Err(AgentError::InvalidScope(_))
        ));

        let mut bad_limit = sample_req();
        bad_limit.max_reads_per_minute = Some(AGENT_DEFAULT_MAX_READS_PER_MIN + 1);
        assert!(matches!(
            build_agent_limits(&bad_limit),
            Err(AgentError::InvalidScope(_))
        ));
    }

    #[test]
    fn parse_hex_id16_accepts_32_hex_and_rejects_malformed() {
        let parsed = parse_hex_id16("00112233445566778899aabbccddeeff", "grant_id").unwrap();
        assert_eq!(
            parsed,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert!(parse_hex_id16("short", "grant_id").is_err());
        assert!(parse_hex_id16("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "grant_id").is_err());
    }
}
