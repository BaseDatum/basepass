// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Scoped, expiring, revocable AI agent access for Arxiph (BP-48).
//!
//! Built exclusively on Private Base's `agent-seat`, `privatebase::agents`, and
//! `device-keys::agent_types` primitives so agents hold only their own post-quantum
//! hybrid seat identity (`X-Wing` wrapping + `ML-DSA-65 + Ed25519` composite signatures)
//! and per-scope share keys rather than account root secrets or master vault keys.
//!
//! Designed so Wave 3 `arxiph-mcp` (BP-49) mounts `agent_seat::mcp::{SeatMcpHandler,
//! serve_stdio, serve_http}` directly on top of [`ArxiphAgentRuntime::seat_runtime`] and
//! [`ArxiphAgentRuntime::as_seat_backend`].

#![forbid(unsafe_code)]

pub mod agent_handle;
pub mod audit;
pub mod disclosure;
mod disclosure_policy;
pub mod manager;
pub mod proposal_policy;
pub mod runtime;
pub mod scope;

pub use agent_seat::{
    self, AgentSeat, EffectiveSeatLimits, SeatError, SeatKeystoreMode, SeatOptions,
    SeatProposalRecord, SeatRefreshReport, SeatScopeSummary, SeatStatus,
};
#[cfg(feature = "mcp")]
pub use agent_seat::{
    HttpAuthPolicy, SeatBackend, SeatBearerToken, SeatHttpConfig, SeatMcpHandler, SeatServer,
    SeatServerError, SeatTokenVerifier,
};
pub use device_keys::agent_types::{AgentCapabilities, AgentModelDisclosure, AgentPlacement};
#[cfg(feature = "mcp")]
pub use rmcp;

pub use agent_handle::{
    AGENT_DELIVERY_ACCESS_MODE, agent_address_for, delivery_scope, is_agent_address,
};
pub use audit::AgentAuditEntry;
pub use disclosure::{
    CLOUD_MODEL_DISCLOSURE_PREFIX, SeatAccessMode, USE_ONLY_CALM_NOTE, cloud_model_warning,
    cloud_model_warning_for_mode, requires_cloud_disclosure, use_only_refusal_message,
};
pub use disclosure_policy::SeatDisclosureRecord;
pub use manager::{
    ArxiphAgentManager, GrantSeatRequest, GrantedSeatInvite, ProposalPromptMeta, SeatGrantSummary,
};
pub use proposal_policy::{
    ALLOWED_PROPOSAL_COLUMNS, is_allowed_proposal_column, validate_proposal_for_merge,
    validate_proposal_ops,
};
pub use runtime::ArxiphAgentRuntime;
pub use scope::ArxiphSeatScope;

pub use arxiph_store::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_LINK_HOST,
    ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_PUBLISHABLE_KEY,
    ENV_PRIVATEBASE_REGION, ENV_PRIVATEBASE_RELAY_URL, ENV_PRIVATEBASE_VD_ADDR,
    PrivateBaseProjectConfig,
};

/// Alias for [`PrivateBaseProjectConfig`] preserved for `arxiph-agent` callers.
pub type ArxiphProjectConfig = PrivateBaseProjectConfig;

/// Errors raised when managing, disclosing, or enforcing Arxiph agent seats.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// Underlying Private Base agent-seat runtime error (`E8500`–`E8519`).
    #[error("agent seat error: {0}")]
    Seat(#[from] agent_seat::SeatError),
    /// Underlying Arxiph vault store error.
    #[error("store error: {0}")]
    Store(#[from] arxiph_store::StoreError),
    /// Scope validation failed (empty item list, forbidden table, malformed ID, etc.).
    #[error("invalid seat scope: {0}")]
    InvalidScope(String),
    /// Caller attempted to grant a remote/hosted cloud model seat without acknowledgment.
    #[error("cloud model disclosure must be acknowledged before granting a remote/hosted seat")]
    CloudDisclosureNotAcknowledged,
    /// Underlying Private Base facade / sync-engine error with stable numeric code.
    #[error("privatebase error (E{code}): {message}")]
    PrivateBase { code: u32, message: String },
}

impl AgentError {
    /// Convert a [`privatebase::Error`] into [`AgentError`] preserving its numeric code.
    #[must_use]
    pub fn from_privatebase(err: privatebase::Error) -> Self {
        let code = privatebase::error_code(&err);
        Self::PrivateBase {
            code,
            message: err.to_string(),
        }
    }

    /// Return the stable Private Base numeric error code if this error carries one.
    #[must_use]
    pub fn error_code(&self) -> Option<u32> {
        match self {
            Self::PrivateBase { code, .. } => Some(*code),
            Self::Seat(err) => err
                .error_code()
                .strip_prefix('E')
                .and_then(|digits| digits.parse::<u32>().ok()),
            Self::Store(err) => err.privatebase_code(),
            Self::InvalidScope(_) | Self::CloudDisclosureNotAcknowledged => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_extracts_privatebase_and_seat_codes() {
        let pb_err = AgentError::PrivateBase {
            code: 7200,
            message: "locked".to_owned(),
        };
        assert_eq!(pb_err.error_code(), Some(7200));

        let seat_err = AgentError::Seat(SeatError::OutOfScope("vault_meta".to_owned()));
        assert_eq!(seat_err.error_code(), Some(8507));

        let scope_err = AgentError::InvalidScope("empty".to_owned());
        assert_eq!(scope_err.error_code(), None);
        assert_eq!(
            AgentError::CloudDisclosureNotAcknowledged.error_code(),
            None
        );
    }

    #[test]
    fn default_project_config_matches_arxiph_production_project() {
        let cfg = ArxiphProjectConfig::default();
        assert_eq!(cfg.app_id, "16b298ce987a15b1100107555f7a8ca2");
        assert_eq!(
            cfg.app_id_bytes().expect("valid default app_id"),
            DEFAULT_PRIVATEBASE_APP_ID_BYTES
        );
        assert_eq!(
            cfg.publishable_key,
            "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"
        );
        assert_eq!(cfg.region, "eu-central");
    }
}
