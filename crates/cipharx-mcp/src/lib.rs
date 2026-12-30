// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Built-in Model Context Protocol (MCP) server for CiphArx (BP-49, Seam W3-S6).
//!
//! Runs strictly locally on the user's machine over `rmcp =3.17.0` stdio or loopback-only
//! Streamable HTTP (`127.0.0.1` / `::1`) with Private Base `agent-seat` post-quantum seat
//! identities (`X-Wing` + `ML-DSA-65 + Ed25519`), constant-time BLAKE3 `pbseat_...` bearer
//! authentication, and `Host`/`Origin` validation.
//!
//! Secret disclosure is strictly fail-closed by default: when desktop IPC approval is
//! unreachable or unpaired, [`DenyAllApprover`] and [`IpcOwnerApprover`] deny every secret
//! request and return zero secret bytes.

#![forbid(unsafe_code)]

pub mod approval;
pub mod audit;
pub mod cli;
pub mod error;
pub mod handler;
pub mod secrets;
pub mod server;
pub mod tools;

pub use approval::{
    CallbackApprover, DEFAULT_DISCLOSURE_TTL_SECS, DenyAllApprover, DisclosureDecision,
    IpcOwnerApprover, McpAuditEvent, RequestedSecretField, SecretDisclosureApprover,
    SecretDisclosureRequest, load_ipc_credentials,
};
pub use audit::{DEFAULT_AUDIT_LOG_CAPACITY, McpAuditLog, McpAuditSnapshot};
pub use cipharx_agent::{DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN};
pub use cli::{DEFAULT_IPC_PAIRING_FILENAME, DEFAULT_TOKEN_ENV_VAR, McpCli, TransportArg};
pub use error::McpError;
pub use handler::{CipharxMcpHandler, CipharxMcpHandlerBuilder, SeatDisclosureMetadata};
pub use secrets::{
    DenyAllSecretResolver, DisclosedSecret, SecretFieldResolver, VaultSecretResolver,
    extract_field_from_ipc_payload, extract_field_from_vault_item,
};
pub use server::{CipharxMcpServer, build_http_router, serve_http, serve_io, serve_stdio};
pub use tools::{
    ALL_CIPHARX_TOOL_NAMES, ALLOWED_PROPOSAL_COLUMNS, AuditEventView, AuditSummaryInput,
    AuditSummaryOutput, CIPHARX_MCP_SERVER_NAME, CipharxSeatStatusInput, CipharxSeatStatusOutput,
    ListScopedItemsInput, ListScopedItemsOutput, ProposeItemUpdateInput, ProposeItemUpdateOutput,
    RequestSecretInput, RequestSecretOutputSchema, RequestSecretResponse, ScopedItemSummary,
    TOOL_CIPHARX_AUDIT_SUMMARY, TOOL_CIPHARX_LIST_SCOPED_ITEMS, TOOL_CIPHARX_PROPOSE_ITEM_UPDATE,
    TOOL_CIPHARX_REQUEST_SECRET, TOOL_CIPHARX_SEAT_STATUS, cipharx_tool_definition,
    cipharx_tool_required_capability, get_visible_cipharx_tool, visible_cipharx_tools,
};
