// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Frozen Arxiph MCP tool names, JSON-Schema-annotated inputs/outputs, and
//! capability-filtered tool descriptors layered alongside `agent_seat::mcp`.

use std::fmt;

use agent_seat::mcp::{
    ProposalOpCheck, ScopeSummary, SeatLimitsView, TOOL_LIST_FILES, TOOL_LIST_TABLES,
    TOOL_PROPOSAL_STATUS, TOOL_QUERY, TOOL_READ_FILE, TOOL_READ_ROWS, TOOL_SEAT_STATUS,
    TOOL_WITHDRAW_PROPOSAL, ToolCapabilityRequirement,
};
pub use arxiph_agent::ALLOWED_PROPOSAL_COLUMNS;
use arxiph_agent::SeatAccessMode;
use arxiph_crypto::secret::{REDACTED, SecretString, serde_helpers as crypto_secret_serde};
use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::approval::{McpAuditEvent, RequestedSecretField};

/// Canonical MCP `serverInfo.name` for Arxiph MCP server.
pub const ARXIPH_MCP_SERVER_NAME: &str = "arxiph";

/// Frozen Arxiph MCP tool names (layered alongside `agent_seat::mcp` seat tools).
pub const TOOL_ARXIPH_SEAT_STATUS: &str = "arxiph_seat_status";
pub const TOOL_ARXIPH_LIST_SCOPED_ITEMS: &str = "arxiph_list_scoped_items";
pub const TOOL_ARXIPH_REQUEST_SECRET: &str = "arxiph_request_secret";
pub const TOOL_ARXIPH_PROPOSE_ITEM_UPDATE: &str = "arxiph_propose_item_update";
pub const TOOL_ARXIPH_AUDIT_SUMMARY: &str = "arxiph_audit_summary";

/// Ordered catalogue of all five frozen Arxiph MCP tools.
pub const ALL_ARXIPH_TOOL_NAMES: &[&str] = &[
    TOOL_ARXIPH_SEAT_STATUS,
    TOOL_ARXIPH_LIST_SCOPED_ITEMS,
    TOOL_ARXIPH_REQUEST_SECRET,
    TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
    TOOL_ARXIPH_AUDIT_SUMMARY,
];

/// Private Base `agent_seat::mcp` tools permitted to pass through `ArxiphMcpHandler`.
///
/// Strictly excludes raw `propose` (and any future write/mutation tool) so every MCP write
/// proposal MUST flow through `arxiph_propose_item_update` and its [`ALLOWED_PROPOSAL_COLUMNS`]
/// allowlist.
pub const ALLOWED_PB_PASSTHROUGH_TOOLS: &[&str] = &[
    TOOL_SEAT_STATUS,
    TOOL_LIST_TABLES,
    TOOL_LIST_FILES,
    TOOL_READ_ROWS,
    TOOL_QUERY,
    TOOL_READ_FILE,
    TOOL_PROPOSAL_STATUS,
    TOOL_WITHDRAW_PROPOSAL,
];

/// Return `true` if `tool_name` is an allowed read-only or proposal-lifecycle Private Base
/// passthrough tool (never raw `propose`).
#[must_use]
pub fn is_allowed_pb_passthrough_tool(tool_name: &str) -> bool {
    ALLOWED_PB_PASSTHROUGH_TOOLS.contains(&tool_name)
}

/// Default maximum audit events returned by `arxiph_audit_summary`.
pub const DEFAULT_AUDIT_SUMMARY_LIMIT: usize = 50;

/// Hard ceiling on audit events returned by a single `arxiph_audit_summary` call.
pub const MAX_AUDIT_SUMMARY_LIMIT: usize = 200;

/// Maximum UTF-8 byte length of `reason` supplied to `arxiph_request_secret`.
pub const MAX_DISCLOSURE_REASON_BYTES: usize = 512;

/// Input for [`TOOL_ARXIPH_SEAT_STATUS`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ArxiphSeatStatusInput {}

/// Output for [`TOOL_ARXIPH_SEAT_STATUS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ArxiphSeatStatusOutput {
    pub grant_id: String,
    pub seat_label: String,
    pub capabilities: Vec<String>,
    pub expires_at_unix_secs: u64,
    pub scopes: Vec<ScopeSummary>,
    pub limits: SeatLimitsView,
    pub open_proposals: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_applied_unix_secs: Option<u64>,
    pub approval_mode: String,
    #[serde(default)]
    pub access_mode: SeatAccessMode,
    pub is_cloud_model: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_warning: Option<String>,
}

/// Input for [`TOOL_ARXIPH_LIST_SCOPED_ITEMS`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ListScopedItemsInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default)]
    pub include_trashed: bool,
}

/// Strictly non-secret item metadata returned by [`TOOL_ARXIPH_LIST_SCOPED_ITEMS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ScopedItemSummary {
    pub item_id: String,
    pub item_type: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub favorite: bool,
    pub reprompt: bool,
    pub updated_at_ms: u64,
    pub trashed: bool,
}

/// Output for [`TOOL_ARXIPH_LIST_SCOPED_ITEMS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ListScopedItemsOutput {
    pub items: Vec<ScopedItemSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub truncated: bool,
    pub is_cloud_model: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_warning: Option<String>,
}

/// Input for [`TOOL_ARXIPH_REQUEST_SECRET`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RequestSecretInput {
    pub item_id: String,
    pub field: RequestedSecretField,
    pub reason: String,
}

/// JSON Schema description for [`TOOL_ARXIPH_REQUEST_SECRET`] output.
///
/// Runtime responses serialize via [`RequestSecretResponse`] so the secret value stays in
/// a zeroizing [`SecretString`] with redacted [`fmt::Debug`].
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct RequestSecretOutputSchema {
    pub grant_id: String,
    pub item_id: String,
    pub item_title: String,
    pub field: RequestedSecretField,
    pub value: String,
    pub lease_ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_remaining_secs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_period_secs: Option<u32>,
    pub is_cloud_model: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_warning: Option<String>,
}

/// Runtime response payload for [`TOOL_ARXIPH_REQUEST_SECRET`] holding `value` in a
/// zeroizing [`SecretString`] with redacted [`fmt::Debug`].
#[derive(Clone, Serialize)]
pub struct RequestSecretResponse {
    pub grant_id: String,
    pub item_id: String,
    pub item_title: String,
    pub field: RequestedSecretField,
    #[serde(with = "crypto_secret_serde::secret_string")]
    pub value: SecretString,
    pub lease_ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_remaining_secs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_period_secs: Option<u32>,
    pub is_cloud_model: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_warning: Option<String>,
}

impl fmt::Debug for RequestSecretResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSecretResponse")
            .field("grant_id", &self.grant_id)
            .field("item_id", &self.item_id)
            .field("item_title", &self.item_title)
            .field("field", &self.field)
            .field("value", &REDACTED)
            .field("lease_ttl_secs", &self.lease_ttl_secs)
            .field("totp_remaining_secs", &self.totp_remaining_secs)
            .field("totp_period_secs", &self.totp_period_secs)
            .field("is_cloud_model", &self.is_cloud_model)
            .field("cloud_warning", &self.cloud_warning)
            .finish()
    }
}

/// One non-secret column update proposed for an in-scope `vault_items` row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ItemColumnUpdate {
    pub column: String,
    pub value: Value,
}

/// Input for [`TOOL_ARXIPH_PROPOSE_ITEM_UPDATE`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ProposeItemUpdateInput {
    pub item_id: String,
    pub summary: String,
    pub updates: Vec<ItemColumnUpdate>,
}

/// Output for [`TOOL_ARXIPH_PROPOSE_ITEM_UPDATE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct ProposeItemUpdateOutput {
    pub proposal_id: String,
    pub seat_seq: u64,
    pub state: String,
    pub item_id: String,
    pub ops: Vec<ProposalOpCheck>,
    pub is_cloud_model: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_warning: Option<String>,
}

/// Input for [`TOOL_ARXIPH_AUDIT_SUMMARY`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct AuditSummaryInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// JSON-Schema-compatible view of [`McpAuditEvent`] (wire-identical JSON representation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct AuditEventView {
    pub occurred_at_ms: u64,
    pub grant_id: String,
    pub seat_label: String,
    pub tool_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_kind: Option<String>,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<&McpAuditEvent> for AuditEventView {
    fn from(event: &McpAuditEvent) -> Self {
        Self {
            occurred_at_ms: event.occurred_at_ms,
            grant_id: event.grant_id.clone(),
            seat_label: event.seat_label.clone(),
            tool_name: event.tool_name.clone(),
            item_id: event.item_id.map(|id| id.to_string()),
            field_kind: event.field_kind.clone(),
            outcome: event.outcome.clone(),
            reason: event.reason.clone(),
        }
    }
}

/// Output for [`TOOL_ARXIPH_AUDIT_SUMMARY`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
pub struct AuditSummaryOutput {
    pub grant_id: String,
    pub seat_label: String,
    pub total_events: usize,
    pub allowed_count: usize,
    pub denied_count: usize,
    pub out_of_scope_count: usize,
    pub pending_receipts: usize,
    pub events: Vec<AuditEventView>,
    pub is_cloud_model: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_warning: Option<String>,
}

/// Return the capability required by a Arxiph MCP tool, or `None` if `tool_name` is not
/// one of the five Arxiph tools.
#[must_use]
pub fn arxiph_tool_required_capability(tool_name: &str) -> Option<ToolCapabilityRequirement> {
    match tool_name {
        TOOL_ARXIPH_SEAT_STATUS => Some(ToolCapabilityRequirement::None),
        TOOL_ARXIPH_LIST_SCOPED_ITEMS | TOOL_ARXIPH_REQUEST_SECRET | TOOL_ARXIPH_AUDIT_SUMMARY => {
            Some(ToolCapabilityRequirement::Read)
        }
        TOOL_ARXIPH_PROPOSE_ITEM_UPDATE => Some(ToolCapabilityRequirement::Propose),
        _ => None,
    }
}

fn build_tool<I: JsonSchema + 'static, O: JsonSchema + 'static>(
    name: &'static str,
    description: &'static str,
    annotations: ToolAnnotations,
) -> Tool {
    Tool::new(name, description, JsonObject::new())
        .with_input_schema::<I>()
        .with_output_schema::<O>()
        .annotate(annotations)
}

/// Build the `rmcp::model::Tool` descriptor for one of the five Arxiph MCP tools.
#[must_use]
pub fn arxiph_tool_definition(name: &str) -> Option<Tool> {
    let ro_idempotent = ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false);
    let ro_approval = ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(false)
        .open_world(false);
    let propose_wr = ToolAnnotations::new()
        .read_only(false)
        .destructive(false)
        .idempotent(false)
        .open_world(false);

    Some(match name {
        TOOL_ARXIPH_SEAT_STATUS => build_tool::<ArxiphSeatStatusInput, ArxiphSeatStatusOutput>(
            TOOL_ARXIPH_SEAT_STATUS,
            "Return Arxiph agent seat grant metadata, scopes, limits, approval mode, and cloud-model disclosure status.",
            ro_idempotent,
        ),
        TOOL_ARXIPH_LIST_SCOPED_ITEMS => build_tool::<ListScopedItemsInput, ListScopedItemsOutput>(
            TOOL_ARXIPH_LIST_SCOPED_ITEMS,
            "List strictly non-secret metadata for vault items within this seat's granted scope.",
            ro_idempotent,
        ),
        TOOL_ARXIPH_REQUEST_SECRET => build_tool::<RequestSecretInput, RequestSecretOutputSchema>(
            TOOL_ARXIPH_REQUEST_SECRET,
            "Request owner-approved disclosure of a single secret field on an in-scope vault item (strictly fail-closed without explicit approval).",
            ro_approval,
        ),
        TOOL_ARXIPH_PROPOSE_ITEM_UPDATE => {
            build_tool::<ProposeItemUpdateInput, ProposeItemUpdateOutput>(
                TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                "Submit a signed change proposal for non-secret metadata columns on an in-scope vault item for owner review; never modifies live data.",
                propose_wr,
            )
        }
        TOOL_ARXIPH_AUDIT_SUMMARY => build_tool::<AuditSummaryInput, AuditSummaryOutput>(
            TOOL_ARXIPH_AUDIT_SUMMARY,
            "Return a secret-free summary of recent MCP tool calls, approvals, denials, and pending signed read receipts for this seat.",
            ro_idempotent,
        ),
        _ => return None,
    })
}

/// Return the filtered list of Arxiph MCP [`Tool`] descriptors permitted by `capabilities`.
#[must_use]
pub fn visible_arxiph_tools(capabilities: u8) -> Vec<Tool> {
    ALL_ARXIPH_TOOL_NAMES
        .iter()
        .filter(|name| {
            arxiph_tool_required_capability(name)
                .is_some_and(|req| req.is_satisfied_by(capabilities))
        })
        .filter_map(|name| arxiph_tool_definition(name))
        .collect()
}

/// Look up one Arxiph MCP tool descriptor only when permitted by `capabilities`.
#[must_use]
pub fn get_visible_arxiph_tool(capabilities: u8, name: &str) -> Option<Tool> {
    let req = arxiph_tool_required_capability(name)?;
    if !req.is_satisfied_by(capabilities) {
        return None;
    }
    arxiph_tool_definition(name)
}

#[cfg(test)]
mod tests {
    use agent_seat::mcp::{CAP_PROPOSE, CAP_READ};
    use arxiph_crypto::secret::secret_string;
    use arxiph_store::schema::SECRET_COLUMNS;

    use super::*;

    #[test]
    fn allowed_proposal_columns_never_overlap_secret_columns() {
        for &col in ALLOWED_PROPOSAL_COLUMNS {
            let is_secret = SECRET_COLUMNS
                .iter()
                .any(|&(table, secret_col)| table == "vault_items" && secret_col == col);
            assert!(
                !is_secret,
                "proposal column '{col}' overlaps vault_items secret column"
            );
        }
    }

    #[test]
    fn visible_arxiph_tools_respect_capabilities() {
        let names = |caps: u8| -> Vec<String> {
            visible_arxiph_tools(caps)
                .into_iter()
                .map(|t| t.name.into_owned())
                .collect()
        };

        assert_eq!(names(0), vec![TOOL_ARXIPH_SEAT_STATUS]);
        assert_eq!(
            names(CAP_READ),
            vec![
                TOOL_ARXIPH_SEAT_STATUS,
                TOOL_ARXIPH_LIST_SCOPED_ITEMS,
                TOOL_ARXIPH_REQUEST_SECRET,
                TOOL_ARXIPH_AUDIT_SUMMARY,
            ]
        );
        assert_eq!(
            names(CAP_READ | CAP_PROPOSE),
            vec![
                TOOL_ARXIPH_SEAT_STATUS,
                TOOL_ARXIPH_LIST_SCOPED_ITEMS,
                TOOL_ARXIPH_REQUEST_SECRET,
                TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                TOOL_ARXIPH_AUDIT_SUMMARY,
            ]
        );
    }

    #[test]
    fn allowed_pb_passthrough_tools_excludes_raw_propose() {
        assert!(!is_allowed_pb_passthrough_tool(
            agent_seat::mcp::TOOL_PROPOSE
        ));
        assert!(
            !ALLOWED_PB_PASSTHROUGH_TOOLS.contains(&agent_seat::mcp::TOOL_PROPOSE),
            "raw Private Base propose tool must never be exposed by arxiph-mcp"
        );
        assert!(is_allowed_pb_passthrough_tool(TOOL_SEAT_STATUS));
        assert!(is_allowed_pb_passthrough_tool(TOOL_READ_ROWS));
        assert!(is_allowed_pb_passthrough_tool(TOOL_PROPOSAL_STATUS));
        assert!(is_allowed_pb_passthrough_tool(TOOL_WITHDRAW_PROPOSAL));
        assert!(!is_allowed_pb_passthrough_tool("unknown_write_tool"));
    }

    #[test]
    fn request_secret_response_debug_redacts_secret_value() {
        let resp = RequestSecretResponse {
            grant_id: "00".repeat(16),
            item_id: "01944b52-0000-7000-8000-000000000001".to_owned(),
            item_title: "Staging API".to_owned(),
            field: RequestedSecretField::Password,
            value: secret_string("SUPER_SECRET_PASSWORD_DO_NOT_LOG".to_owned()),
            lease_ttl_secs: 60,
            totp_remaining_secs: None,
            totp_period_secs: None,
            is_cloud_model: false,
            cloud_warning: None,
        };
        let dbg = format!("{resp:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("SUPER_SECRET_PASSWORD_DO_NOT_LOG"));
    }
}
