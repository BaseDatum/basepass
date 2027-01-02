// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `rmcp::ServerHandler` implementation for `arxiph-mcp` (Seam W3-S6).
//!
//! Layers Arxiph's five frozen domain tools alongside Private Base `agent_seat::mcp`'s
//! capability-filtered seat tools while enforcing:
//! - Default fail-closed behavior (unclaimed, expired, revoked, out-of-scope, or unapproved),
//! - Per-item scope verification against the seat's read-only SQLite scope copy,
//! - Mandatory owner approval before any secret field disclosure,
//! - Cloud-model transparency on every approval request and tool response, and
//! - Tamper-evident audit logging (`McpAuditEvent`, signed read receipts, vault `activity_events`).

use std::sync::Arc;

use agent_seat::mcp::{
    MAX_PROPOSAL_SUMMARY_BYTES, ProposeInput, ProposeOpInput, ReadRowsInput, RowWithBase,
    SeatBackend, SeatGrantSnapshot, SeatToolError, SeatToolRouter, TOOL_PROPOSE, ToolReceiptRecord,
};
use arxiph_agent::disclosure::{
    cloud_model_warning_for_mode, is_cloud_model, use_only_refusal_message,
};
use arxiph_agent::scope::VAULT_ITEMS_TABLE;
use arxiph_agent::{
    AgentModelDisclosure, AgentPlacement, ArxiphAgentManager, ArxiphAgentRuntime, SeatAccessMode,
};
use arxiph_core::ids::ItemId;
use arxiph_crypto::ItemType;
use arxiph_crypto::secret::ExposeSecret;
use arxiph_store::schema::SECRET_COLUMNS;
use arxiph_store::{ActivityAction, ArxiphVault, VaultStore as _};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, JsonObject,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::approval::{
    DenyAllApprover, DisclosureDecision, IpcOwnerApprover, McpAuditEvent, SecretDisclosureApprover,
    SecretDisclosureRequest,
};
use crate::audit::{McpAuditLog, now_unix_ms, record_vault_activity};
use crate::secrets::{DenyAllSecretResolver, SecretFieldResolver, VaultSecretResolver};
use crate::tools::{
    ALLOWED_PROPOSAL_COLUMNS, ARXIPH_MCP_SERVER_NAME, ArxiphSeatStatusInput,
    ArxiphSeatStatusOutput, AuditEventView, AuditSummaryInput, AuditSummaryOutput,
    DEFAULT_AUDIT_SUMMARY_LIMIT, ListScopedItemsInput, ListScopedItemsOutput,
    MAX_AUDIT_SUMMARY_LIMIT, MAX_DISCLOSURE_REASON_BYTES, ProposeItemUpdateInput,
    ProposeItemUpdateOutput, RequestSecretInput, RequestSecretResponse, ScopedItemSummary,
    TOOL_ARXIPH_AUDIT_SUMMARY, TOOL_ARXIPH_LIST_SCOPED_ITEMS, TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
    TOOL_ARXIPH_REQUEST_SECRET, TOOL_ARXIPH_SEAT_STATUS, arxiph_tool_required_capability,
    get_visible_arxiph_tool, is_allowed_pb_passthrough_tool, visible_arxiph_tools,
};

/// Disclosure & display metadata attached to a [`ArxiphMcpHandler`].
#[derive(Debug, Clone)]
pub struct SeatDisclosureMetadata {
    pub seat_label: Option<String>,
    pub placement: AgentPlacement,
    pub model_disclosure: AgentModelDisclosure,
    pub provider_display_name: Option<String>,
    pub approval_mode: String,
    /// Optional explicit access mode override when no vault grant lookup is attached.
    /// Defaults to `None` (resolves from vault grant, or fails closed to `SeatAccessMode::UseOnly`).
    pub access_mode: Option<SeatAccessMode>,
}

impl Default for SeatDisclosureMetadata {
    fn default() -> Self {
        // Default to `Unknown` model disclosure and fail-closed `UseOnly` access mode so
        // secret revelation is never granted unless explicitly authorized by the seat grant.
        Self {
            seat_label: None,
            placement: AgentPlacement::OnDevice,
            model_disclosure: AgentModelDisclosure::Unknown,
            provider_display_name: None,
            approval_mode: "fail_closed".to_owned(),
            access_mode: None,
        }
    }
}

struct EffectiveDisclosure {
    seat_label: String,
    access_mode: SeatAccessMode,
    is_cloud_model: bool,
    cloud_warning: Option<String>,
}

struct ArxiphMcpState {
    backend: Arc<dyn SeatBackend>,
    runtime: Option<Arc<ArxiphAgentRuntime>>,
    vault: Option<Arc<ArxiphVault>>,
    approver: Arc<dyn SecretDisclosureApprover>,
    secret_resolver: Arc<dyn SecretFieldResolver>,
    secret_disclosure_lock: tokio::sync::Mutex<()>,
    metadata: SeatDisclosureMetadata,
    audit_log: McpAuditLog,
}

/// Builder for [`ArxiphMcpHandler`].
///
/// Defaults to strictly fail-closed secret disclosure ([`DenyAllApprover`] +
/// [`DenyAllSecretResolver`]).
pub struct ArxiphMcpHandlerBuilder {
    backend: Arc<dyn SeatBackend>,
    runtime: Option<Arc<ArxiphAgentRuntime>>,
    vault: Option<Arc<ArxiphVault>>,
    approver: Arc<dyn SecretDisclosureApprover>,
    secret_resolver: Option<Arc<dyn SecretFieldResolver>>,
    metadata: SeatDisclosureMetadata,
    audit_capacity: usize,
}

impl ArxiphMcpHandlerBuilder {
    /// Start building a handler over an arbitrary [`SeatBackend`].
    #[must_use]
    pub fn new(backend: Arc<dyn SeatBackend>) -> Self {
        Self {
            backend,
            runtime: None,
            vault: None,
            approver: Arc::new(DenyAllApprover::default()),
            secret_resolver: None,
            metadata: SeatDisclosureMetadata::default(),
            audit_capacity: crate::audit::DEFAULT_AUDIT_LOG_CAPACITY,
        }
    }

    /// Start building a handler directly on top of a [`ArxiphAgentRuntime`].
    ///
    /// Automatically reads grant placement/model disclosure from the active seat grant and
    /// flushes signed read receipts after scoped reads.
    #[must_use]
    pub fn from_runtime(runtime: Arc<ArxiphAgentRuntime>) -> Self {
        let backend = runtime.as_seat_backend();
        let mut builder = Self::new(backend);
        builder.runtime = Some(runtime);
        builder
    }

    /// Attach a custom [`SecretDisclosureApprover`] (e.g., [`crate::approval::CallbackApprover`]).
    #[must_use]
    pub fn with_approver(mut self, approver: Arc<dyn SecretDisclosureApprover>) -> Self {
        self.approver = approver;
        if self.metadata.approval_mode == "fail_closed" {
            self.metadata.approval_mode = "custom".to_owned();
        }
        self
    }

    /// Attach an [`IpcOwnerApprover`] and pair it with its single-use stashed IPC secret resolver.
    #[must_use]
    pub fn with_ipc_approver(mut self, approver: Arc<IpcOwnerApprover>) -> Self {
        let resolver = approver.secret_resolver();
        self.approver = approver;
        self.secret_resolver = Some(resolver);
        self.metadata.approval_mode = "desktop_ipc".to_owned();
        self
    }

    /// Attach a custom [`SecretFieldResolver`].
    #[must_use]
    pub fn with_secret_resolver(mut self, resolver: Arc<dyn SecretFieldResolver>) -> Self {
        self.secret_resolver = Some(resolver);
        self
    }

    /// Attach a local [`ArxiphVault`] for P1 in-process secret resolution (when no other
    /// resolver is set), proposal/receipt delivery, and metadata-only `activity_events` logging.
    #[must_use]
    pub fn with_vault(mut self, vault: Arc<ArxiphVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Override the human-readable seat label reported in approval prompts and audit logs.
    #[must_use]
    pub fn with_seat_label(mut self, label: impl Into<String>) -> Self {
        let trimmed = label.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.metadata.seat_label = Some(trimmed);
        }
        self
    }

    /// Override fallback placement and model disclosure metadata (used when no active
    /// `ArxiphAgentRuntime` grant is attached, e.g., mock `SeatBackend` tests).
    #[must_use]
    pub fn with_disclosure_metadata(
        mut self,
        placement: AgentPlacement,
        model_disclosure: AgentModelDisclosure,
        provider_display_name: Option<String>,
    ) -> Self {
        self.metadata.placement = placement;
        self.metadata.model_disclosure = model_disclosure;
        self.metadata.provider_display_name = provider_display_name;
        self
    }

    /// Override the human-readable approval mode string reported by `arxiph_seat_status`.
    #[must_use]
    pub fn with_approval_mode_label(mut self, mode: impl Into<String>) -> Self {
        self.metadata.approval_mode = mode.into();
        self
    }

    /// Configure the seat secret access mode (`UseOnly` by default; `Reveal` allows requesting
    /// plaintext values subject to vault policy and owner approval).
    #[must_use]
    pub const fn with_access_mode(mut self, mode: SeatAccessMode) -> Self {
        self.metadata.access_mode = Some(mode);
        self
    }

    /// Configure the bounded capacity of the in-memory [`McpAuditLog`].
    #[must_use]
    pub const fn with_audit_capacity(mut self, capacity: usize) -> Self {
        self.audit_capacity = capacity;
        self
    }

    /// Finalize and return the cloneable [`ArxiphMcpHandler`].
    #[must_use]
    pub fn build(self) -> ArxiphMcpHandler {
        let secret_resolver: Arc<dyn SecretFieldResolver> = match self.secret_resolver {
            Some(resolver) => resolver,
            None => match &self.vault {
                Some(vault) => Arc::new(VaultSecretResolver::new(Arc::clone(vault))),
                None => Arc::new(DenyAllSecretResolver),
            },
        };

        ArxiphMcpHandler {
            inner: Arc::new(ArxiphMcpState {
                backend: self.backend,
                runtime: self.runtime,
                vault: self.vault,
                approver: self.approver,
                secret_resolver,
                secret_disclosure_lock: tokio::sync::Mutex::new(()),
                metadata: self.metadata,
                audit_log: McpAuditLog::new(self.audit_capacity),
            }),
        }
    }
}

/// Built-in Arxiph `rmcp::ServerHandler` exposing Arxiph's five domain tools alongside
/// Private Base's `agent_seat::mcp` tools.
#[derive(Clone)]
pub struct ArxiphMcpHandler {
    inner: Arc<ArxiphMcpState>,
}

impl ArxiphMcpHandler {
    /// Construct a default fail-closed handler over `backend`.
    #[must_use]
    pub fn new(backend: Arc<dyn SeatBackend>) -> Self {
        ArxiphMcpHandlerBuilder::new(backend).build()
    }

    /// Start a builder over `backend`.
    #[must_use]
    pub fn builder(backend: Arc<dyn SeatBackend>) -> ArxiphMcpHandlerBuilder {
        ArxiphMcpHandlerBuilder::new(backend)
    }

    /// Start a builder over a [`ArxiphAgentRuntime`].
    #[must_use]
    pub fn builder_from_runtime(runtime: Arc<ArxiphAgentRuntime>) -> ArxiphMcpHandlerBuilder {
        ArxiphMcpHandlerBuilder::from_runtime(runtime)
    }

    /// Borrow the underlying [`SeatBackend`].
    #[must_use]
    pub fn backend(&self) -> &Arc<dyn SeatBackend> {
        &self.inner.backend
    }

    /// Return up to `limit` newest secret-free [`McpAuditEvent`] entries recorded by this handler.
    #[must_use]
    pub fn audit_events(&self, limit: usize) -> Vec<McpAuditEvent> {
        self.inner.audit_log.snapshot(limit).events
    }

    /// Dispatch a single tool call directly (useful for in-process callers and tests).
    pub async fn call_tool_direct(
        &self,
        tool_name: &str,
        arguments: Option<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        if arxiph_tool_required_capability(tool_name).is_some() {
            return self.dispatch_arxiph_tool(tool_name, arguments).await;
        }

        let snapshot = self.inner.backend.grant_snapshot();
        let grant_id_hex = hex::encode(snapshot.grant_id);
        let meta = self.resolve_disclosure(&snapshot);

        // Enforce strict passthrough allowlist: raw Private Base `propose` (and any unknown tool)
        // MUST NEVER bypass `arxiph_propose_item_update` and `ALLOWED_PROPOSAL_COLUMNS`.
        if !is_allowed_pb_passthrough_tool(tool_name) {
            if tool_name == TOOL_PROPOSE {
                let err = SeatToolError::new(
                    8507,
                    "AGENT_PROPOSAL_OUT_OF_SCOPE",
                    format!(
                        "Raw '{TOOL_PROPOSE}' tool is disabled in Arxiph MCP; use '{TOOL_ARXIPH_PROPOSE_ITEM_UPDATE}' instead."
                    ),
                );
                self.record_audit(
                    &grant_id_hex,
                    &meta.seat_label,
                    tool_name,
                    None,
                    None,
                    "denied",
                    Some(err.detail.clone()),
                );
                return Ok(err.into_call_tool_result());
            }
            self.record_audit(
                &grant_id_hex,
                &meta.seat_label,
                tool_name,
                None,
                None,
                "denied",
                Some("tool not found".to_owned()),
            );
            return Err(ErrorData::invalid_params("tool not found", None));
        }

        let result =
            SeatToolRouter::dispatch(self.inner.backend.as_ref(), tool_name, arguments).await?;

        let (outcome, reason) = classify_tool_result(&result);
        let event = McpAuditEvent {
            occurred_at_ms: now_unix_ms(),
            grant_id: grant_id_hex,
            seat_label: meta.seat_label,
            tool_name: tool_name.to_owned(),
            item_id: None,
            field_kind: None,
            outcome: outcome.to_owned(),
            reason,
        };
        self.inner.audit_log.record(event);

        if result.is_error != Some(true) {
            self.flush_and_deliver();
        }
        Ok(result)
    }

    async fn dispatch_arxiph_tool(
        &self,
        tool_name: &str,
        arguments: Option<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let Some(required_cap) = arxiph_tool_required_capability(tool_name) else {
            return Err(ErrorData::invalid_params("tool not found", None));
        };

        let snapshot = self.inner.backend.grant_snapshot();
        let grant_id_hex = hex::encode(snapshot.grant_id);
        let meta = self.resolve_disclosure(&snapshot);

        if let Err(err) = SeatToolRouter::check_grant_active(&snapshot) {
            let outcome = if err.error_code == 8504 {
                "revoked"
            } else {
                "expired"
            };
            self.record_audit(
                &grant_id_hex,
                &meta.seat_label,
                tool_name,
                None,
                None,
                outcome,
                Some(err.detail.clone()),
            );
            return Ok(err.into_call_tool_result());
        }

        if !required_cap.is_satisfied_by(snapshot.capabilities) {
            let err = SeatToolError::capability_missing(tool_name, required_cap);
            self.record_audit(
                &grant_id_hex,
                &meta.seat_label,
                tool_name,
                None,
                None,
                "denied",
                Some(err.detail.clone()),
            );
            return Ok(err.into_call_tool_result());
        }

        let args = arguments.unwrap_or_default();
        match tool_name {
            TOOL_ARXIPH_SEAT_STATUS => {
                let _input: ArxiphSeatStatusInput = parse_args(args)?;
                self.handle_seat_status(&grant_id_hex, &meta).await
            }
            TOOL_ARXIPH_LIST_SCOPED_ITEMS => {
                let input: ListScopedItemsInput = parse_args(args)?;
                self.handle_list_scoped_items(&snapshot, &grant_id_hex, &meta, input)
                    .await
            }
            TOOL_ARXIPH_REQUEST_SECRET => {
                let input: RequestSecretInput = parse_args(args)?;
                self.handle_request_secret(&snapshot, &grant_id_hex, &meta, input)
                    .await
            }
            TOOL_ARXIPH_PROPOSE_ITEM_UPDATE => {
                let input: ProposeItemUpdateInput = parse_args(args)?;
                self.handle_propose_item_update(&snapshot, &grant_id_hex, &meta, input)
                    .await
            }
            TOOL_ARXIPH_AUDIT_SUMMARY => {
                let input: AuditSummaryInput = parse_args(args)?;
                self.handle_audit_summary(&grant_id_hex, &meta, input)
            }
            _ => Err(ErrorData::invalid_params("tool not found", None)),
        }
    }

    async fn handle_seat_status(
        &self,
        grant_id_hex: &str,
        meta: &EffectiveDisclosure,
    ) -> Result<CallToolResult, ErrorData> {
        match self.inner.backend.seat_status().await {
            Ok(status) => {
                self.record_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_SEAT_STATUS,
                    None,
                    None,
                    "allowed",
                    None,
                );
                let out = ArxiphSeatStatusOutput {
                    grant_id: status.grant_id,
                    seat_label: meta.seat_label.clone(),
                    capabilities: status.capabilities,
                    expires_at_unix_secs: status.expires_at_unix_secs,
                    scopes: status.scopes,
                    limits: status.limits,
                    open_proposals: status.open_proposals,
                    last_applied_unix_secs: status.last_applied_unix_secs,
                    approval_mode: self.inner.metadata.approval_mode.clone(),
                    access_mode: meta.access_mode,
                    is_cloud_model: meta.is_cloud_model,
                    cloud_warning: meta.cloud_warning.clone(),
                };
                finish_structured_result(&out)
            }
            Err(err) => {
                self.record_seat_error_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_SEAT_STATUS,
                    None,
                    None,
                    &err,
                );
                Ok(err.into_call_tool_result())
            }
        }
    }

    async fn handle_list_scoped_items(
        &self,
        snapshot: &SeatGrantSnapshot,
        grant_id_hex: &str,
        meta: &EffectiveDisclosure,
        input: ListScopedItemsInput,
    ) -> Result<CallToolResult, ErrorData> {
        let max_rows = snapshot.limits.max_rows_per_read.max(1);
        let effective_limit = input.limit.map_or(max_rows, |l| l.clamp(1, max_rows));

        let read_out = match self
            .inner
            .backend
            .read_rows(ReadRowsInput {
                table: VAULT_ITEMS_TABLE.to_owned(),
                pk: None,
                cursor: input.cursor,
                limit: Some(effective_limit),
            })
            .await
        {
            Ok(out) => out,
            Err(err) => {
                self.record_seat_error_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_LIST_SCOPED_ITEMS,
                    None,
                    None,
                    &err,
                );
                return Ok(err.into_call_tool_result());
            }
        };

        let mut items = Vec::with_capacity(read_out.rows.len());
        for row in &read_out.rows {
            if let Some(summary) = row_to_scoped_item_summary(row) {
                if !input.include_trashed && summary.trashed {
                    continue;
                }
                items.push(summary);
            }
        }

        let out = ListScopedItemsOutput {
            items,
            next_cursor: read_out.next_cursor,
            truncated: read_out.truncated,
            is_cloud_model: meta.is_cloud_model,
            cloud_warning: meta.cloud_warning.clone(),
        };

        let bytes = encoded_len(&out);
        let rows_count = out.items.len() as u64;
        if let Err(err) = self
            .inner
            .backend
            .record_read_receipt(ToolReceiptRecord {
                tool: TOOL_ARXIPH_LIST_SCOPED_ITEMS.to_owned(),
                table_or_path_digest: agent_seat::digest_table_or_path(VAULT_ITEMS_TABLE),
                rows: rows_count,
                bytes,
                query_digest: None,
            })
            .await
        {
            self.record_seat_error_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_LIST_SCOPED_ITEMS,
                None,
                None,
                &err,
            );
            return Ok(err.into_call_tool_result());
        }

        self.flush_and_deliver();
        let event = self.record_audit(
            grant_id_hex,
            &meta.seat_label,
            TOOL_ARXIPH_LIST_SCOPED_ITEMS,
            None,
            None,
            "allowed",
            None,
        );
        self.record_vault_event(
            ActivityAction::AgentSeatRead,
            &event,
            "read",
            meta.access_mode,
        )
        .await;

        finish_structured_result(&out)
    }

    async fn handle_request_secret(
        &self,
        snapshot: &SeatGrantSnapshot,
        grant_id_hex: &str,
        meta: &EffectiveDisclosure,
        input: RequestSecretInput,
    ) -> Result<CallToolResult, ErrorData> {
        let item_id = ItemId::parse_str(input.item_id.trim()).map_err(|err| {
            ErrorData::invalid_params(format!("invalid item_id UUID: {err}"), None)
        })?;

        let reason = input.reason.trim().to_owned();
        if reason.is_empty() {
            return Err(ErrorData::invalid_params(
                "reason must be non-empty when requesting secret disclosure",
                None,
            ));
        }
        if reason.len() > MAX_DISCLOSURE_REASON_BYTES {
            return Err(ErrorData::invalid_params(
                format!("reason exceeds maximum {MAX_DISCLOSURE_REASON_BYTES} bytes"),
                None,
            ));
        }

        let field_kind = input.field.audit_label();

        // 0a. If an attached local vault is locked, fail closed immediately with
        //     `ARXIPH_SECRET_UNAVAILABLE` rather than misclassifying locked-vault policy lookup.
        if self.inner.vault.as_ref().is_some_and(|v| v.is_locked()) {
            let err = SeatToolError::new(
                8516,
                "ARXIPH_SECRET_UNAVAILABLE",
                "vault is locked; unlock the vault before disclosing secrets",
            );
            self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_REQUEST_SECRET,
                Some(item_id),
                Some(field_kind),
                "denied",
                Some(err.detail.clone()),
            );
            return Ok(err.into_call_tool_result());
        }

        // 0b. Enforce per-seat access mode (`UseOnly` refuses raw secret disclosure BEFORE ever
        //     touching the owner approver or vault secret resolver, and writes the refusal to audit).
        if meta.access_mode.is_use_only() {
            let refusal = use_only_refusal_message(&meta.seat_label, Some(&field_kind));
            let err = SeatToolError::new(8517, "ARXIPH_SEAT_USE_ONLY", refusal);
            let event = self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_REQUEST_SECRET,
                Some(item_id),
                Some(field_kind),
                "use_only_refused",
                Some(err.detail.clone()),
            );
            self.flush_and_deliver();
            self.record_vault_event(
                ActivityAction::AgentSeatRead,
                &event,
                "refuse",
                meta.access_mode,
            )
            .await;
            return Ok(err.into_call_tool_result());
        }

        // 1. Strictly verify `item_id` belongs to the seat's granted scope copy BEFORE
        //    ever prompting the owner or touching the vault/IPC secret resolver.
        let scoped_rows = match self
            .inner
            .backend
            .read_rows(ReadRowsInput {
                table: VAULT_ITEMS_TABLE.to_owned(),
                pk: Some(vec![Value::String(item_id.to_string())]),
                cursor: None,
                limit: Some(1),
            })
            .await
        {
            Ok(out) => out,
            Err(err) => {
                self.record_seat_error_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_REQUEST_SECRET,
                    Some(item_id),
                    Some(field_kind),
                    &err,
                );
                return Ok(err.into_call_tool_result());
            }
        };

        let Some(scoped_row) = scoped_rows.rows.first() else {
            let err = SeatToolError::new(
                8507,
                "AGENT_PROPOSAL_OUT_OF_SCOPE",
                format!("Item '{item_id}' is outside the active agent seat scope."),
            );
            let event = self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_REQUEST_SECRET,
                Some(item_id),
                Some(field_kind),
                "out_of_scope",
                Some(err.detail.clone()),
            );
            self.flush_and_deliver();
            self.record_vault_event(
                ActivityAction::AgentSeatRead,
                &event,
                "refuse",
                meta.access_mode,
            )
            .await;
            return Ok(err.into_call_tool_result());
        };

        let trashed_at = scoped_row
            .values
            .get("trashed_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if trashed_at > 0 {
            let err = SeatToolError::new(
                8507,
                "AGENT_PROPOSAL_OUT_OF_SCOPE",
                format!("Item '{item_id}' is in Trash and cannot be disclosed."),
            );
            let event = self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_REQUEST_SECRET,
                Some(item_id),
                Some(field_kind),
                "out_of_scope",
                Some(err.detail.clone()),
            );
            self.flush_and_deliver();
            self.record_vault_event(
                ActivityAction::AgentSeatRead,
                &event,
                "refuse",
                meta.access_mode,
            )
            .await;
            return Ok(err.into_call_tool_result());
        }

        let item_title = scoped_row
            .values
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        // 2. Serialize secret disclosure approval + single-use resolution so concurrent
        //    `arxiph_request_secret` calls never race on approval prompts or stashed secrets.
        let _disclosure_guard = self.inner.secret_disclosure_lock.lock().await;

        // Request explicit owner approval (fail-closed on any denial or error).
        let approval_req = SecretDisclosureRequest {
            grant_id: grant_id_hex.to_owned(),
            seat_label: meta.seat_label.clone(),
            item_id,
            item_title: item_title.clone(),
            field: input.field.clone(),
            reason: reason.clone(),
            is_cloud_model: meta.is_cloud_model,
            cloud_warning: meta.cloud_warning.clone(),
            access_mode: meta.access_mode,
        };

        let lease_ttl_secs = match self.inner.approver.request_approval(&approval_req).await {
            Ok(DisclosureDecision::Approved { ttl_secs }) => ttl_secs,
            Ok(DisclosureDecision::Denied {
                reason: deny_reason,
            }) => {
                let err = SeatToolError::new(8516, "ARXIPH_DISCLOSURE_DENIED", deny_reason);
                let event = self.record_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_REQUEST_SECRET,
                    Some(item_id),
                    Some(field_kind),
                    "denied",
                    Some(err.detail.clone()),
                );
                self.flush_and_deliver();
                self.record_vault_event(
                    ActivityAction::AgentSeatRead,
                    &event,
                    "refuse",
                    meta.access_mode,
                )
                .await;
                return Ok(err.into_call_tool_result());
            }
            Err(err) => {
                let detail = err.to_string();
                let tool_err = SeatToolError::new(8516, "ARXIPH_DISCLOSURE_DENIED", detail);
                let event = self.record_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_REQUEST_SECRET,
                    Some(item_id),
                    Some(field_kind),
                    "denied",
                    Some(tool_err.detail.clone()),
                );
                self.flush_and_deliver();
                self.record_vault_event(
                    ActivityAction::AgentSeatRead,
                    &event,
                    "refuse",
                    meta.access_mode,
                )
                .await;
                return Ok(tool_err.into_call_tool_result());
            }
        };

        // 3. Resolve ONLY the single approved secret field.
        let disclosed = match self
            .inner
            .secret_resolver
            .resolve_field(item_id, &input.field, snapshot.now_unix_secs)
            .await
        {
            Ok(secret) => secret,
            Err(err) => {
                let tool_err =
                    SeatToolError::new(8516, "ARXIPH_SECRET_UNAVAILABLE", err.to_string());
                let event = self.record_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_REQUEST_SECRET,
                    Some(item_id),
                    Some(field_kind),
                    "denied",
                    Some(tool_err.detail.clone()),
                );
                self.flush_and_deliver();
                self.record_vault_event(
                    ActivityAction::AgentSeatRead,
                    &event,
                    "refuse",
                    meta.access_mode,
                )
                .await;
                return Ok(tool_err.into_call_tool_result());
            }
        };
        drop(_disclosure_guard);

        // 4. Record tamper-evident Private Base signed read receipt BEFORE releasing bytes.
        let receipt_target = format!("{VAULT_ITEMS_TABLE}/{item_id}/{field_kind}");
        if let Err(err) = self
            .inner
            .backend
            .record_read_receipt(ToolReceiptRecord {
                tool: TOOL_ARXIPH_REQUEST_SECRET.to_owned(),
                table_or_path_digest: agent_seat::digest_table_or_path(&receipt_target),
                rows: 1,
                bytes: disclosed.value.expose_secret().len() as u64,
                query_digest: None,
            })
            .await
        {
            self.record_seat_error_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_REQUEST_SECRET,
                Some(item_id),
                Some(field_kind),
                &err,
            );
            return Ok(err.into_call_tool_result());
        }

        // 5. Flush receipts and record secret-free audit + vault activity.
        self.flush_and_deliver();
        let event = self.record_audit(
            grant_id_hex,
            &meta.seat_label,
            TOOL_ARXIPH_REQUEST_SECRET,
            Some(item_id),
            Some(field_kind),
            "allowed",
            Some(reason),
        );
        self.record_vault_event(
            ActivityAction::AgentSeatRead,
            &event,
            "reveal",
            meta.access_mode,
        )
        .await;

        let response = RequestSecretResponse {
            grant_id: grant_id_hex.to_owned(),
            item_id: item_id.to_string(),
            item_title,
            field: input.field,
            value: disclosed.value,
            lease_ttl_secs,
            totp_remaining_secs: disclosed.totp_remaining_secs,
            totp_period_secs: disclosed.totp_period_secs,
            is_cloud_model: meta.is_cloud_model,
            cloud_warning: meta.cloud_warning.clone(),
        };
        finish_structured_result(&response)
    }

    async fn handle_propose_item_update(
        &self,
        snapshot: &SeatGrantSnapshot,
        grant_id_hex: &str,
        meta: &EffectiveDisclosure,
        input: ProposeItemUpdateInput,
    ) -> Result<CallToolResult, ErrorData> {
        let item_id = ItemId::parse_str(input.item_id.trim()).map_err(|err| {
            ErrorData::invalid_params(format!("invalid item_id UUID: {err}"), None)
        })?;

        let summary = input.summary.trim().to_owned();
        if summary.is_empty() {
            return Err(ErrorData::invalid_params(
                "proposal summary must not be empty",
                None,
            ));
        }
        if summary.len() > MAX_PROPOSAL_SUMMARY_BYTES {
            let err = SeatToolError::proposal_too_large(format!(
                "Proposal summary exceeds {MAX_PROPOSAL_SUMMARY_BYTES} bytes."
            ));
            self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                Some(item_id),
                None,
                "denied",
                Some(err.detail.clone()),
            );
            return Ok(err.into_call_tool_result());
        }
        if input.updates.is_empty() {
            let err = SeatToolError::proposal_too_large(
                "Proposal must include at least one column update.",
            );
            self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                Some(item_id),
                None,
                "denied",
                Some(err.detail.clone()),
            );
            return Ok(err.into_call_tool_result());
        }

        let max_ops = snapshot.limits.max_proposal_ops as usize;
        if input.updates.len() > max_ops {
            let err = SeatToolError::proposal_too_large(format!(
                "Proposal contains {} updates; grant limit is {max_ops}.",
                input.updates.len()
            ));
            self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                Some(item_id),
                None,
                "denied",
                Some(err.detail.clone()),
            );
            return Ok(err.into_call_tool_result());
        }

        // Validate every targeted column against secret-column blocklist and metadata allowlist.
        let mut normalized_updates = Vec::with_capacity(input.updates.len());
        for update in input.updates {
            let col = update.column.trim().to_ascii_lowercase();
            let is_secret = SECRET_COLUMNS
                .iter()
                .any(|&(table, secret_col)| table == VAULT_ITEMS_TABLE && secret_col == col);
            if is_secret {
                let err = SeatToolError::new(
                    8508,
                    "AGENT_SECRET_COLUMN_FORBIDDEN",
                    format!("Secret column '{col}' cannot be targeted by agent proposals."),
                );
                self.record_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                    Some(item_id),
                    Some(col),
                    "out_of_scope",
                    Some(err.detail.clone()),
                );
                return Ok(err.into_call_tool_result());
            }
            if !ALLOWED_PROPOSAL_COLUMNS.contains(&col.as_str()) {
                let err = SeatToolError::new(
                    8507,
                    "AGENT_PROPOSAL_OUT_OF_SCOPE",
                    format!(
                        "Column '{col}' is not an allowed non-secret metadata column for proposals."
                    ),
                );
                self.record_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                    Some(item_id),
                    Some(col),
                    "out_of_scope",
                    Some(err.detail.clone()),
                );
                return Ok(err.into_call_tool_result());
            }
            let normalized_val = normalize_proposal_column_value(&col, update.value)?;
            normalized_updates.push((col, normalized_val));
        }

        // Verify `item_id` belongs to the seat's granted scope copy and extract `_base` clocks.
        let scoped_rows = match self
            .inner
            .backend
            .read_rows(ReadRowsInput {
                table: VAULT_ITEMS_TABLE.to_owned(),
                pk: Some(vec![Value::String(item_id.to_string())]),
                cursor: None,
                limit: Some(1),
            })
            .await
        {
            Ok(out) => out,
            Err(err) => {
                self.record_seat_error_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                    Some(item_id),
                    None,
                    &err,
                );
                return Ok(err.into_call_tool_result());
            }
        };

        let Some(scoped_row) = scoped_rows.rows.first() else {
            let err = SeatToolError::new(
                8507,
                "AGENT_PROPOSAL_OUT_OF_SCOPE",
                format!("Item '{item_id}' is outside the active agent seat scope."),
            );
            self.record_audit(
                grant_id_hex,
                &meta.seat_label,
                TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                Some(item_id),
                None,
                "out_of_scope",
                Some(err.detail.clone()),
            );
            return Ok(err.into_call_tool_result());
        };

        let ops: Vec<ProposeOpInput> = normalized_updates
            .into_iter()
            .map(|(column, value)| {
                let base = scoped_row.base.columns.get(&column).cloned();
                ProposeOpInput::Set {
                    table: VAULT_ITEMS_TABLE.to_owned(),
                    pk: json!(item_id.to_string()),
                    column,
                    value,
                    base,
                }
            })
            .collect();

        match self
            .inner
            .backend
            .propose(ProposeInput { summary, ops })
            .await
        {
            Ok(proposed) => {
                self.flush_and_deliver();
                let event = self.record_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                    Some(item_id),
                    None,
                    "allowed",
                    None,
                );
                self.record_vault_event(
                    ActivityAction::AgentSeatProposal,
                    &event,
                    "propose",
                    meta.access_mode,
                )
                .await;

                let out = ProposeItemUpdateOutput {
                    proposal_id: proposed.proposal_id,
                    seat_seq: proposed.seat_seq,
                    state: proposed.state,
                    item_id: item_id.to_string(),
                    ops: proposed.ops,
                    is_cloud_model: meta.is_cloud_model,
                    cloud_warning: meta.cloud_warning.clone(),
                };
                finish_structured_result(&out)
            }
            Err(err) => {
                self.record_seat_error_audit(
                    grant_id_hex,
                    &meta.seat_label,
                    TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
                    Some(item_id),
                    None,
                    &err,
                );
                Ok(err.into_call_tool_result())
            }
        }
    }

    fn handle_audit_summary(
        &self,
        grant_id_hex: &str,
        meta: &EffectiveDisclosure,
        input: AuditSummaryInput,
    ) -> Result<CallToolResult, ErrorData> {
        let limit = input
            .limit
            .map_or(DEFAULT_AUDIT_SUMMARY_LIMIT, |n| {
                usize::try_from(n).unwrap_or(MAX_AUDIT_SUMMARY_LIMIT)
            })
            .clamp(1, MAX_AUDIT_SUMMARY_LIMIT);

        let snap = self.inner.audit_log.snapshot(limit);
        let pending_receipts = self
            .inner
            .runtime
            .as_ref()
            .map_or(0, |rt| rt.status().pending_receipts);

        let out = AuditSummaryOutput {
            grant_id: grant_id_hex.to_owned(),
            seat_label: meta.seat_label.clone(),
            total_events: snap.total_events,
            allowed_count: snap.allowed_count,
            denied_count: snap.denied_count,
            out_of_scope_count: snap.out_of_scope_count,
            pending_receipts,
            events: snap.events.iter().map(AuditEventView::from).collect(),
            is_cloud_model: meta.is_cloud_model,
            cloud_warning: meta.cloud_warning.clone(),
        };

        self.record_audit(
            grant_id_hex,
            &meta.seat_label,
            TOOL_ARXIPH_AUDIT_SUMMARY,
            None,
            None,
            "allowed",
            None,
        );
        finish_structured_result(&out)
    }

    fn resolve_disclosure(&self, snapshot: &SeatGrantSnapshot) -> EffectiveDisclosure {
        let (placement, model_disclosure) = self
            .inner
            .runtime
            .as_ref()
            .and_then(|rt| {
                rt.seat_runtime()
                    .check_active(snapshot.now_unix_secs, None)
                    .ok()
            })
            .map_or_else(
                || {
                    (
                        self.inner.metadata.placement,
                        self.inner.metadata.model_disclosure,
                    )
                },
                |grant| (grant.placement, grant.model_disclosure),
            );

        let grant_id_hex = hex::encode(snapshot.grant_id);
        let vault_seat = self.inner.vault.as_ref().and_then(|vault| {
            let seats = ArxiphAgentManager::new(vault).list_seats().ok()?;
            seats
                .into_iter()
                .find(|s| s.grant_id.eq_ignore_ascii_case(&grant_id_hex))
        });

        let seat_label = self
            .inner
            .metadata
            .seat_label
            .clone()
            .or_else(|| {
                vault_seat
                    .as_ref()
                    .filter(|s| !s.label.trim().is_empty())
                    .map(|s| s.label.clone())
            })
            .unwrap_or_else(|| ARXIPH_MCP_SERVER_NAME.to_owned());

        // Vault grant policy is authoritative when present; a `UseOnly` grant can never be
        // escalated to `Reveal`. Without a vault grant record, default fail-closed to `UseOnly`.
        let access_mode = match (
            vault_seat.as_ref().map(|s| s.access_mode),
            self.inner.metadata.access_mode,
        ) {
            (Some(SeatAccessMode::UseOnly), _) | (_, Some(SeatAccessMode::UseOnly)) => {
                SeatAccessMode::UseOnly
            }
            (Some(SeatAccessMode::Reveal), _) => SeatAccessMode::Reveal,
            (None, Some(SeatAccessMode::Reveal)) => SeatAccessMode::Reveal,
            (None, None) => SeatAccessMode::UseOnly,
        };

        let cloud_flag = is_cloud_model(&placement, &model_disclosure);
        let warning = cloud_model_warning_for_mode(
            access_mode,
            &placement,
            &model_disclosure,
            self.inner.metadata.provider_display_name.as_deref(),
        );

        EffectiveDisclosure {
            seat_label,
            access_mode,
            is_cloud_model: cloud_flag,
            cloud_warning: warning,
        }
    }

    fn flush_and_deliver(&self) {
        if let Some(ref runtime) = self.inner.runtime {
            let _ = runtime.flush_receipts();
            if let Some(ref vault) = self.inner.vault {
                let _ = runtime.deliver_to(vault);
            }
        }
    }

    async fn record_vault_event(
        &self,
        action: ActivityAction,
        event: &McpAuditEvent,
        audit_action: &str,
        access_mode: SeatAccessMode,
    ) {
        if let Some(ref vault) = self.inner.vault {
            record_vault_activity(vault, action, event, audit_action, access_mode).await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        grant_id: &str,
        seat_label: &str,
        tool_name: &str,
        item_id: Option<ItemId>,
        field_kind: Option<String>,
        outcome: &str,
        reason: Option<String>,
    ) -> McpAuditEvent {
        let event = McpAuditEvent {
            occurred_at_ms: now_unix_ms(),
            grant_id: grant_id.to_owned(),
            seat_label: seat_label.to_owned(),
            tool_name: tool_name.to_owned(),
            item_id,
            field_kind,
            outcome: outcome.to_owned(),
            reason,
        };
        self.inner.audit_log.record(event.clone());
        event
    }

    fn record_seat_error_audit(
        &self,
        grant_id: &str,
        seat_label: &str,
        tool_name: &str,
        item_id: Option<ItemId>,
        field_kind: Option<String>,
        err: &SeatToolError,
    ) {
        let outcome = outcome_for_error_code(err.error_code);
        let _ = self.record_audit(
            grant_id,
            seat_label,
            tool_name,
            item_id,
            field_kind,
            outcome,
            Some(err.detail.clone()),
        );
    }
}

impl ServerHandler for ArxiphMcpHandler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new(ARXIPH_MCP_SERVER_NAME, env!("CARGO_PKG_VERSION")),
        )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let snapshot = self.inner.backend.grant_snapshot();
        if let Err(err) = SeatToolRouter::check_grant_active(&snapshot) {
            return Err(ErrorData::invalid_request(
                format!("[PRIVATEBASE:{}] {}", err.error_code, err.detail),
                None,
            ));
        }

        let mut tools = visible_arxiph_tools(snapshot.capabilities);
        tools.extend(
            SeatToolRouter::visible_tools(snapshot.capabilities)
                .into_iter()
                .filter(|tool| is_allowed_pb_passthrough_tool(tool.name.as_ref())),
        );
        Ok(ListToolsResult::with_all_items(tools))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        let snapshot = self.inner.backend.grant_snapshot();
        SeatToolRouter::check_grant_active(&snapshot).ok()?;
        get_visible_arxiph_tool(snapshot.capabilities, name).or_else(|| {
            is_allowed_pb_passthrough_tool(name)
                .then(|| SeatToolRouter::get_visible_tool(snapshot.capabilities, name))
                .flatten()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let result = self
            .call_tool_direct(request.name.as_ref(), request.arguments)
            .await?;
        Ok(CallToolResponse::from(result))
    }
}

fn parse_args<T: DeserializeOwned>(args: JsonObject) -> Result<T, ErrorData> {
    serde_json::from_value(Value::Object(args))
        .map_err(|err| ErrorData::invalid_params(format!("invalid tool arguments: {err}"), None))
}

fn finish_structured_result<T: Serialize>(output: &T) -> Result<CallToolResult, ErrorData> {
    let value = serde_json::to_value(output).map_err(|err| {
        ErrorData::internal_error(format!("failed to serialize tool output: {err}"), None)
    })?;
    Ok(CallToolResult::structured(value))
}

fn encoded_len<T: Serialize>(value: &T) -> u64 {
    serde_json::to_vec(value).map_or(0, |buf| buf.len() as u64)
}

fn outcome_for_error_code(error_code: u16) -> &'static str {
    match error_code {
        8504 => "revoked",
        8505 => "expired",
        8507 | 8508 => "out_of_scope",
        8509 => "rate_limited",
        _ => "denied",
    }
}

fn classify_tool_result(result: &CallToolResult) -> (&'static str, Option<String>) {
    if result.is_error != Some(true) {
        return ("allowed", None);
    }
    let code_u16 = result
        .structured_content
        .as_ref()
        .and_then(|v| v.get("error_code"))
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    let message = result
        .structured_content
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let outcome = code_u16.map_or("denied", outcome_for_error_code);
    (outcome, message)
}

fn row_to_scoped_item_summary(row: &RowWithBase) -> Option<ScopedItemSummary> {
    let item_id = row.values.get("id")?.as_str()?.to_owned();
    let item_type_num = row
        .values
        .get("item_type")
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok());
    let item_type = item_type_num
        .and_then(ItemType::from_u8)
        .map_or("unknown", ItemType::as_str)
        .to_owned();
    let title = row
        .values
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let subtitle = row
        .values
        .get("subtitle")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let folder_id = row
        .values
        .get("folder_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let favorite = row
        .values
        .get("favorite")
        .and_then(Value::as_i64)
        .is_some_and(|v| v != 0);
    let reprompt = row
        .values
        .get("reprompt")
        .and_then(Value::as_i64)
        .is_some_and(|v| v != 0);
    let updated_at_ms = row
        .values
        .get("updated_at_ms")
        .and_then(Value::as_i64)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);
    let trashed = row
        .values
        .get("trashed_at_ms")
        .and_then(Value::as_i64)
        .is_some_and(|v| v > 0);

    Some(ScopedItemSummary {
        item_id,
        item_type,
        title,
        subtitle,
        folder_id,
        favorite,
        reprompt,
        updated_at_ms,
        trashed,
    })
}

fn normalize_proposal_column_value(column: &str, value: Value) -> Result<Value, ErrorData> {
    match column {
        "title" => match value {
            Value::String(s) if !s.trim().is_empty() => Ok(Value::String(s)),
            _ => Err(ErrorData::invalid_params(
                "vault_items.title must be a non-empty string",
                None,
            )),
        },
        "icon_hint" => match value {
            Value::String(s) => Ok(Value::String(s)),
            _ => Err(ErrorData::invalid_params(
                "vault_items.icon_hint must be a string",
                None,
            )),
        },
        "subtitle" | "folder_id" => match value {
            Value::String(_) | Value::Null => Ok(value),
            _ => Err(ErrorData::invalid_params(
                format!("vault_items.{column} must be a string or null"),
                None,
            )),
        },
        "favorite" | "reprompt" => match value {
            Value::Bool(b) => Ok(json!(i64::from(b))),
            Value::Number(n) if n.as_i64() == Some(0) || n.as_i64() == Some(1) => {
                Ok(Value::Number(n))
            }
            _ => Err(ErrorData::invalid_params(
                format!("vault_items.{column} must be a boolean or 0/1 integer"),
                None,
            )),
        },
        _ => Err(ErrorData::invalid_params(
            format!("unsupported proposal column '{column}'"),
            None,
        )),
    }
}
