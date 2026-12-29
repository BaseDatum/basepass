// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Scoped, expiring, revocable agent access for BasePass.
//!
//! Builds on Private Base's `agent-seat` runtime so coding and automation agents hold
//! only their own seat identity and per-scope share keys rather than account root secrets
//! or master vault keys. Exposes seat configuration and re-exports the `agent-seat` MCP
//! server building blocks consumed by `basepass-mcp`.

#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors raised when managing or enforcing BasePass agent seats.
#[derive(Debug, Error)]
pub enum AgentError {
    /// Underlying Private Base agent-seat error.
    #[error("agent seat error: {0}")]
    Seat(#[from] agent_seat::SeatError),
}

pub use agent_seat::{
    self, AgentSeat, EffectiveSeatLimits, HttpAuthPolicy, SeatBackend, SeatBearerToken, SeatError,
    SeatHttpConfig, SeatKeystoreMode, SeatMcpHandler, SeatOptions, SeatScopeSummary, SeatServer,
    SeatServerError, SeatStatus, SeatTokenVerifier,
};
pub use rmcp;
