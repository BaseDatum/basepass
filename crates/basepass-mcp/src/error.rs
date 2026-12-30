// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Secret-free error types for the BasePass MCP server.

use thiserror::Error;

/// Errors raised by `basepass-mcp` server configuration, owner-approval routing,
/// secret field resolution, or transport execution.
///
/// Error messages NEVER include plaintext secret values, bearer tokens, or invite URLs.
#[derive(Debug, Error)]
pub enum McpError {
    /// Underlying Private Base `agent-seat` runtime error.
    #[error("agent seat error: {0}")]
    Seat(#[from] agent_seat::SeatError),

    /// Underlying `basepass-agent` administration or runtime error.
    #[error("basepass agent error: {0}")]
    Agent(#[from] basepass_agent::AgentError),

    /// Underlying `basepass-store` vault error.
    #[error("vault store error: {0}")]
    Store(#[from] basepass_store::StoreError),

    /// Loopback bind or bearer-token authentication error from `agent-seat::mcp`.
    #[error(transparent)]
    Auth(#[from] agent_seat::mcp::SeatAuthError),

    /// Underlying MCP server transport error.
    #[error(transparent)]
    Server(#[from] agent_seat::SeatServerError),

    /// Post-quantum IPC protocol error (`basepass-ipc`).
    #[error("desktop IPC protocol error: {0}")]
    IpcProtocol(#[from] basepass_ipc::IpcError),

    /// Local socket / named pipe IPC transport error (`basepass-platform`).
    #[error("desktop IPC transport error: {0}")]
    IpcTransport(#[from] basepass_platform::ipc::IpcTransportError),

    /// Filesystem or stream I/O error.
    #[error("MCP server I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Owner-approval channel is unavailable (always fails closed).
    #[error("owner approval unavailable: {0}")]
    ApprovalUnavailable(String),

    /// Vault owner or fail-closed policy denied secret disclosure.
    #[error("secret disclosure denied: {0}")]
    DisclosureDenied(String),

    /// Requested secret field could not be resolved from the vault or IPC channel.
    #[error("secret field unavailable: {0}")]
    SecretUnavailable(String),

    /// Invalid CLI flags, environment configuration, or seat directory state.
    #[error("invalid MCP server configuration: {0}")]
    InvalidConfiguration(String),

    /// MCP protocol or server task failure.
    #[error("MCP protocol error: {0}")]
    Protocol(String),
}
