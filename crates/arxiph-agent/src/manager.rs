// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault-owner side administration of Arxiph agent seats.
//!
//! Wraps `privatebase::PrivateBase::agents()` with Arxiph item-domain scope guardrails,
//! mandatory cloud-model disclosure enforcement, and unified metadata-only audit logging.
//! Consumed by both `arxiph-app` (Rune GUI) and `arxiph-cli` (`arxiph agent`).

use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_seat::{AgentSeat, SeatOptions, SeatProposalRecord};
use arxiph_core::ids::ItemId;
use arxiph_crypto::secret::REDACTED;
use arxiph_store::{ActivityAction, ActivityEvent, ArxiphVault, VaultStore as _};
use device_keys::agent_types::{
    AGENT_DEFAULT_MAX_READS_PER_MIN, AGENT_DEFAULT_MAX_ROWS_PER_READ, AGENT_GRANT_MAX_LABEL_BYTES,
    AGENT_GRANT_MAX_TTL_SECS, AgentLimits, AgentModelDisclosure, AgentPlacement,
};
use privatebase::QueryRowExt as _;
use privatebase::agents::{
    AgentAuditFilter, AgentGrant, AgentGrantRequest, AgentRevokeOptions, AgentScope, MergeReport,
    OnStale, OpSelection, ProposalDetail, ProposalFilter, ProposalState, ProposalSummary,
};
use privatebase::sync_engine::agent::decision::DecisionAttribution;
use privatebase::sync_engine::share::setup::{configure_share_setup, share_setup_config};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::audit::{
    AgentAuditEntry, from_activity_row, from_privatebase_entry, merge_and_sort_audit_entries,
};
use crate::disclosure::{SeatAccessMode, cloud_model_warning_for_mode, is_cloud_model};
use crate::scope::{ArxiphSeatScope, validate_agent_scope};
use crate::{AgentError, ArxiphProjectConfig};

/// Local non-synced SQLite table storing per-seat [`SeatAccessMode`] policies (`use_only` or
/// `reveal`). Prefixed with `_arxiph_` so it is strictly excluded from synced tables and
/// forbidden from every agent seat scope.
const SEAT_ACCESS_MODES_TABLE_DDL: &str = "CREATE TABLE IF NOT EXISTS _arxiph_seat_access_modes (
    grant_id TEXT PRIMARY KEY NOT NULL,
    access_mode TEXT NOT NULL DEFAULT 'use_only',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
)";

/// Request parameters for granting a scoped, expiring, revocable agent seat.
#[derive(Debug, Clone)]
pub struct GrantSeatRequest {
    /// Human-readable label identifying the agent (encrypted at rest by Private Base).
    pub label: String,
    /// Arxiph item-level scope and capability settings.
    pub scope: ArxiphSeatScope,
    /// Requested seat lifetime in seconds (`1..=AGENT_GRANT_MAX_TTL_SECS`).
    pub expires_in_secs: u64,
    /// Where the agent seat runs (`OnDevice`, `UserMachine`, or `Hosted`).
    pub placement: AgentPlacement,
    /// Where the AI model behind the agent runs (`Local`, `Remote`, or `Unknown`).
    pub model_disclosure: AgentModelDisclosure,
    /// Optional human-readable cloud model provider or operator name for disclosure text.
    pub provider_display_name: Option<String>,
    /// Must be `true` whenever [`cloud_model_warning_for_mode`] returns `Some(_)`.
    pub cloud_warning_acknowledged: bool,
    /// Per-seat secret access mode (`UseOnly` by default; `Reveal` allows reading raw values).
    pub access_mode: SeatAccessMode,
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
    /// Secret access policy for this seat (`use_only` by default, or `reveal`).
    #[serde(default)]
    pub access_mode: SeatAccessMode,
    /// Secret-free summary of the granted scope.
    pub scope_description: String,
}

/// Issued seat grant invite returned by [`ArxiphAgentManager::grant_seat`].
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

/// Vault-owner side seat administration (used by both `arxiph-app` GUI and `arxiph-cli`).
pub struct ArxiphAgentManager<'a> {
    vault: &'a ArxiphVault,
    project_config: Option<ArxiphProjectConfig>,
}

impl<'a> ArxiphAgentManager<'a> {
    /// Create a manager bound to `vault`.
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        Self {
            vault,
            project_config: None,
        }
    }

    /// Override the Private Base project configuration (defaulting to
    /// [`ArxiphProjectConfig::from_env`]) used when stamping `app_id` on unconfigured
    /// vaults prior to issuing agent seat grants.
    #[must_use]
    pub fn with_project_config(mut self, config: ArxiphProjectConfig) -> Self {
        self.project_config = Some(config);
        self
    }

    /// Issue a scoped agent seat grant using an ephemeral Private Base seat keypair.
    ///
    /// Enforces scope validation and mandatory cloud-model disclosure acknowledgment before
    /// invoking Private Base. To bind a grant to a specific running
    /// [`crate::ArxiphAgentRuntime`], use [`Self::grant_seat_for_key`] with
    /// [`crate::ArxiphAgentRuntime::public_key`].
    pub async fn grant_seat(&self, req: GrantSeatRequest) -> Result<GrantedSeatInvite, AgentError> {
        let ephemeral = AgentSeat::create(SeatOptions::default())?;
        let seat_public_key = ephemeral.public_key()?;
        ephemeral.close();
        self.grant_seat_for_key(req, &seat_public_key).await
    }

    /// Issue a scoped agent seat grant bound to an explicit `pbseatpk1_...` seat public key.
    ///
    /// Use this method when pairing with an existing [`crate::ArxiphAgentRuntime`] (for
    /// example a local P1 runtime or Wave 3 `arxiph-mcp` server) so its claim and welcome
    /// handshake verify against `seat_public_key`.
    pub async fn grant_seat_for_key(
        &self,
        req: GrantSeatRequest,
        seat_public_key: &str,
    ) -> Result<GrantedSeatInvite, AgentError> {
        validate_grant_request(&req)?;

        let warning = cloud_model_warning_for_mode(
            req.access_mode,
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

        let grant_id_hex = hex::encode(offer.grant_id);
        self.save_seat_access_mode(&grant_id_hex, req.access_mode)?;
        crate::disclosure_policy::save_seat_disclosure_meta(
            self.vault,
            &grant_id_hex,
            &req.scope.item_ids,
            req.provider_display_name.as_deref(),
        )?;

        let summary = SeatGrantSummary {
            grant_id: grant_id_hex,
            label: trimmed_label,
            status: "active".to_owned(),
            expires_at_unix_secs: expires_at,
            allow_proposals: req.scope.allow_proposals,
            is_cloud_model: cloud_flag,
            access_mode: req.access_mode,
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
        let access_modes = self.load_seat_access_modes()?;
        Ok(grants
            .into_iter()
            .map(|g| {
                let id_hex = hex::encode(g.grant_id);
                let mode = access_modes
                    .get(&id_hex)
                    .copied()
                    .unwrap_or(SeatAccessMode::UseOnly);
                grant_to_summary(g, mode)
            })
            .collect())
    }

    /// Look up the authoritative server-side disclosure record for `grant_id`, returning `None`
    /// when `grant_id` is malformed or does not exist in this vault.
    pub fn lookup_seat_disclosure(
        &self,
        grant_id: &str,
    ) -> Result<Option<crate::disclosure_policy::SeatDisclosureRecord>, AgentError> {
        let access_modes = self.load_seat_access_modes()?;
        crate::disclosure_policy::lookup_seat_disclosure(self.vault, &access_modes, grant_id)
    }

    /// Look up the persisted [`SeatAccessMode`] for an active, unexpired `grant_id`, returning
    /// `None` when no active grant with that identifier exists in this vault.
    pub fn seat_access_mode_opt(
        &self,
        grant_id: &str,
    ) -> Result<Option<SeatAccessMode>, AgentError> {
        let normalized = grant_id.trim().to_ascii_lowercase();
        let now = now_unix_secs();
        let seats = self.list_seats()?;
        Ok(seats
            .into_iter()
            .find(|s| {
                s.grant_id.eq_ignore_ascii_case(&normalized)
                    && s.status == "active"
                    && s.expires_at_unix_secs > now
            })
            .map(|s| s.access_mode))
    }

    /// Look up the persisted [`SeatAccessMode`] for `grant_id`, defaulting fail-closed to
    /// [`SeatAccessMode::UseOnly`] when not found.
    pub fn seat_access_mode(&self, grant_id: &str) -> Result<SeatAccessMode, AgentError> {
        Ok(self
            .seat_access_mode_opt(grant_id)?
            .unwrap_or(SeatAccessMode::UseOnly))
    }

    /// Find an agent seat grant by `grant_id` or case-insensitive `label` (preferring active seats).
    pub fn find_seat(&self, id_or_label: &str) -> Result<Option<SeatGrantSummary>, AgentError> {
        let needle = id_or_label.trim();
        if needle.is_empty() {
            return Ok(None);
        }
        let seats = self.list_seats()?;
        if let Some(active) = seats.iter().find(|s| {
            s.status == "active"
                && (s.grant_id.eq_ignore_ascii_case(needle) || s.label.eq_ignore_ascii_case(needle))
        }) {
            return Ok(Some(active.clone()));
        }
        Ok(seats.into_iter().find(|s| {
            s.grant_id.eq_ignore_ascii_case(needle) || s.label.eq_ignore_ascii_case(needle)
        }))
    }

    /// Record a metadata-only secret reveal or refusal event in the vault's `activity_events`
    /// audit log (never records plaintext secret values).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_secret_access_audit(
        &self,
        grant_id: &str,
        seat_label: &str,
        access_mode: SeatAccessMode,
        item_id: Option<ItemId>,
        field_kind: Option<&str>,
        channel: &str,
        revealed: bool,
        reason: Option<&str>,
    ) -> Result<(), AgentError> {
        if self.vault.is_locked() {
            return Ok(());
        }
        let audit_action = if revealed { "reveal" } else { "refuse" };
        let outcome = if revealed {
            "revealed"
        } else if access_mode.is_use_only() {
            "refused_use_only"
        } else {
            "denied"
        };
        let summary = match (item_id, field_kind) {
            (Some(id), Some(field)) => {
                format!("{channel} {audit_action} item:{id} field:{field} ({outcome})")
            }
            (Some(id), None) => format!("{channel} {audit_action} item:{id} ({outcome})"),
            (None, Some(field)) => format!("{channel} {audit_action} field:{field} ({outcome})"),
            (None, None) => format!("{channel} {audit_action} ({outcome})"),
        };
        let detail_json = json!({
            "grant_id": grant_id,
            "label": seat_label,
            "audit_action": audit_action,
            "channel": channel,
            "access_mode": access_mode.as_str(),
            "field_kind": field_kind,
            "outcome": outcome,
            "reason": reason,
            "summary": summary,
        })
        .to_string();

        let event = ActivityEvent {
            id: Uuid::now_v7(),
            item_id,
            action: ActivityAction::AgentSeatRead,
            actor_device_id: String::new(),
            detail_json,
            occurred_at_ms: now_unix_ms(),
        };
        self.vault.record_activity(&event).await?;
        Ok(())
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
        let id_hex = hex::encode(grant.grant_id);
        let mode = self
            .load_seat_access_modes()?
            .get(&id_hex)
            .copied()
            .unwrap_or(SeatAccessMode::UseOnly);
        Ok(grant_to_summary(grant, mode))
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

    /// Metadata-only prompts for every open proposal: targeted item ids, the proposed title of a
    /// new item, and the names of the columns it touches. Carries no other row value, so it is
    /// safe to show in owner prompts (menu bar, notifications).
    pub fn open_proposal_prompts(&self) -> Result<Vec<ProposalPromptMeta>, AgentError> {
        let open = self.list_proposal_summaries(ProposalFilter {
            state: Some(ProposalState::Open),
            ..ProposalFilter::default()
        })?;
        let agents = self.vault.privatebase().agents();
        let mut out = Vec::with_capacity(open.len());
        for summary in open {
            let detail = agents
                .proposal(summary.proposal_id)
                .map_err(AgentError::from_privatebase)?;
            out.push(proposal_prompt_meta(&detail));
        }
        Ok(out)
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
    ///
    /// Fails closed if any selected operation targets a table outside `vault_items`, uses a
    /// non-`Set` operation (such as `Insert`/`Delete`), or touches a column outside
    /// [`crate::ALLOWED_PROPOSAL_COLUMNS`].
    pub async fn merge_proposal_with(
        &self,
        proposal_id: &str,
        selection: OpSelection,
        on_stale: OnStale,
    ) -> Result<MergeReport, AgentError> {
        let id = parse_hex_id16(proposal_id, "proposal_id")?;
        let detail = self
            .vault
            .privatebase()
            .agents()
            .proposal(id)
            .map_err(AgentError::from_privatebase)?;
        crate::proposal_policy::validate_proposal_for_merge(&detail, &selection)?;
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

    fn save_seat_access_mode(
        &self,
        grant_id_hex: &str,
        access_mode: SeatAccessMode,
    ) -> Result<(), AgentError> {
        let pb = self.vault.privatebase();
        pb.execute(SEAT_ACCESS_MODES_TABLE_DDL, ())
            .map_err(AgentError::from_privatebase)?;
        let updated_ms = i64::try_from(now_unix_ms()).unwrap_or(i64::MAX);
        pb.execute(
            "INSERT OR REPLACE INTO _arxiph_seat_access_modes \
             (grant_id, access_mode, updated_at_ms) VALUES (?1, ?2, ?3)",
            (grant_id_hex, access_mode.as_str(), updated_ms),
        )
        .map_err(AgentError::from_privatebase)?;
        Ok(())
    }

    fn load_seat_access_modes(&self) -> Result<HashMap<String, SeatAccessMode>, AgentError> {
        let pb = self.vault.privatebase();
        match pb.query(
            "SELECT grant_id, access_mode FROM _arxiph_seat_access_modes",
            (),
        ) {
            Ok(result) => {
                let mut map = HashMap::with_capacity(result.rows.len());
                for row in &result.rows {
                    if let (Some(grant_id), Some(raw_mode)) = (row.as_str(0), row.as_str(1)) {
                        let mode =
                            SeatAccessMode::parse_str(raw_mode).unwrap_or(SeatAccessMode::UseOnly);
                        map.insert(grant_id.to_ascii_lowercase(), mode);
                    }
                }
                Ok(map)
            }
            Err(err) => {
                if privatebase::error_code(&err) == 7200 {
                    return Err(AgentError::from_privatebase(err));
                }
                // Table does not exist yet on vaults with zero newly issued seats.
                Ok(HashMap::new())
            }
        }
    }

    /// Ensure the underlying `SyncedDatabase`'s `ShareSetupConfig` carries Arxiph's real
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
                .unwrap_or_else(ArxiphProjectConfig::from_env);
            setup.app_id = cfg.app_id_bytes()?;
            configure_share_setup(&synced, setup);
        }
        Ok(())
    }

    /// Resolve a [`ArxiphSeatScope`] into validated Private Base [`AgentScope`]s.
    ///
    /// Prefers a single combined FK-included scope when the vault schema declares SQLite
    /// `REFERENCES vault_items(id)` on the child tables so `query()` can join them in one
    /// scope database; otherwise falls back cleanly to independent per-table row scopes.
    fn resolve_vault_scopes(&self, scope: &ArxiphSeatScope) -> Result<Vec<AgentScope>, AgentError> {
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

fn grant_to_summary(grant: AgentGrant, access_mode: SeatAccessMode) -> SeatGrantSummary {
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
        access_mode,
        scope_description: format!("{scope_count} {noun} ({mode})"),
    }
}

/// Metadata-only view of one open agent proposal for owner prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalPromptMeta {
    pub proposal_id: [u8; 16],
    /// Lowercase hex grant id of the proposing seat.
    pub grant_id_hex: String,
    /// `true` when the proposal inserts a new vault item.
    pub creates_item: bool,
    /// Existing `vault_items` ids the proposal changes.
    pub item_ids: Vec<String>,
    /// Title cell of a proposed new item (a non-secret column).
    pub proposed_title: Option<String>,
    /// Distinct column names the proposal sets or inserts.
    pub field_names: Vec<String>,
}

fn proposal_prompt_meta(detail: &ProposalDetail) -> ProposalPromptMeta {
    use privatebase::sync_engine::SqlValue;
    use privatebase::sync_engine::agent::ProposalOpKind;
    use privatebase::sync_engine::agent::review::row_key_values;

    let mut meta = ProposalPromptMeta {
        proposal_id: detail.summary.proposal_id,
        grant_id_hex: hex::encode(detail.summary.grant_id),
        creates_item: false,
        item_ids: Vec::new(),
        proposed_title: None,
        field_names: Vec::new(),
    };
    let push_field = |table: &str, name: &str, fields: &mut Vec<String>| {
        if matches!(name, "id" | "item_id") {
            return;
        }
        let label = if table == crate::scope::VAULT_ITEMS_TABLE {
            name.to_owned()
        } else {
            format!("{table}.{name}")
        };
        if !fields.iter().any(|f| f == &label) {
            fields.push(label);
        }
    };
    for op in &detail.ops {
        let is_items = op.table == crate::scope::VAULT_ITEMS_TABLE;
        match op.kind {
            ProposalOpKind::Insert => {
                if is_items {
                    meta.creates_item = true;
                }
                for (column, value) in &op.proposed_cells {
                    if is_items
                        && column == "title"
                        && let SqlValue::Text(title) = value
                    {
                        meta.proposed_title = Some(title.clone());
                    }
                    push_field(&op.table, column, &mut meta.field_names);
                }
            }
            _ => {
                if let Some(column) = &op.column {
                    push_field(&op.table, column, &mut meta.field_names);
                }
                if is_items
                    && let Some(pk) = &op.pk
                    && let Ok(values) = row_key_values(pk)
                    && let Some(SqlValue::Text(id)) = values.first()
                    && !meta.item_ids.contains(id)
                {
                    meta.item_ids.push(id.clone());
                }
            }
        }
    }
    meta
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

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arxiph_core::ids::ItemId;

    fn sample_req() -> GrantSeatRequest {
        GrantSeatRequest {
            label: "Code Assistant".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![ItemId::new_v7(1_767_052_800_000, [1; 10])],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: AgentModelDisclosure::Local,
            provider_display_name: None,
            cloud_warning_acknowledged: false,
            access_mode: SeatAccessMode::default(),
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
                access_mode: SeatAccessMode::UseOnly,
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
