// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Agent-side seat runtime designed so Wave 3 BP-49 (`basepass-mcp`) mounts directly on top.
//!
//! Wraps [`privatebase::agents::AgentSeat`] and exposes [`BasePassAgentRuntime::seat_runtime`],
//! [`BasePassAgentRuntime::as_seat_backend`], and [`BasePassAgentRuntime::mcp_handler`] so
//! `basepass-mcp` can mount `rmcp` stdio and loopback Streamable HTTP transports without
//! reimplementing any seat cryptography, scope checks, or rate limiting.

use std::fmt;
#[cfg(feature = "mcp")]
use std::net::SocketAddr;
#[cfg(feature = "mcp")]
use std::sync::Arc;

use agent_seat::{AgentSeat as RawAgentSeat, SeatOptions, SeatRefreshReport, SeatStatus};
#[cfg(feature = "mcp")]
use agent_seat::{SeatBackend, SeatMcpHandler, SeatServer};
use basepass_store::BasePassVault;
use privatebase::agents::{AgentSeat as PbAgentSeat, SeatClaim};

use crate::AgentError;

/// Agent-side runtime handle designed so Wave 3 BP-49 (`basepass-mcp`) mounts directly on top.
///
/// Holds only the seat's own post-quantum hybrid identity (`X-Wing` + `ML-DSA-65 + Ed25519`)
/// and per-scope share keys — never any account root secret or master vault key.
pub struct BasePassAgentRuntime {
    inner: PbAgentSeat,
}

impl fmt::Debug for BasePassAgentRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasePassAgentRuntime")
            .field("seat", &self.inner)
            .finish()
    }
}

impl BasePassAgentRuntime {
    /// Create a new agent seat runtime and generate a fresh post-quantum hybrid seat keypair.
    pub async fn create(options: SeatOptions) -> Result<Self, AgentError> {
        let inner = PbAgentSeat::create(options)
            .await
            .map_err(AgentError::from_privatebase)?;
        Ok(Self { inner })
    }

    /// Return this seat's `pbseatpk1_...` public key for binding a grant.
    pub fn public_key(&self) -> Result<String, AgentError> {
        self.inner
            .public_key()
            .map_err(AgentError::from_privatebase)
    }

    /// Claim a single-use `privatebase://agent/v1/...` invite URL and post the signed claim
    /// bundle to the issuer's handshake mailbox. Never log `invite_url`.
    pub async fn claim(&self, invite_url: &str) -> Result<(), AgentError> {
        let _ = self.claim_with_safety_code(invite_url).await?;
        Ok(())
    }

    /// Claim a single-use invite URL and return the [`SeatClaim`] containing the 6-digit
    /// safety code for out-of-band comparison with the vault owner.
    pub async fn claim_with_safety_code(&self, invite_url: &str) -> Result<SeatClaim, AgentError> {
        self.inner
            .claim(invite_url)
            .await
            .map_err(AgentError::from_privatebase)
    }

    /// Install the grant and scope keys once the vault owner confirms the claim.
    ///
    /// Returns `Ok(true)` once the welcome has been applied, or `Ok(false)` while still pending.
    pub async fn accept_welcome(&self) -> Result<bool, AgentError> {
        self.inner
            .accept_welcome()
            .await
            .map_err(AgentError::from_privatebase)
    }

    /// Placement P1: deliver this seat's queued proposals, withdrawals, and read-receipt
    /// batches directly to `vault` in-process. Returns the number of frames delivered.
    pub fn deliver_to(&self, vault: &BasePassVault) -> Result<usize, AgentError> {
        self.inner
            .deliver_to(vault.privatebase())
            .map_err(AgentError::from_privatebase)
    }

    /// Placement P1: rebuild this seat's encrypted read-only scope copies from `vault`
    /// (in-scope rows and column clocks only; secret columns withheld).
    pub fn refresh_from(&self, vault: &BasePassVault) -> Result<SeatRefreshReport, AgentError> {
        self.inner
            .refresh_from(vault.privatebase())
            .map_err(AgentError::from_privatebase)
    }

    /// Placement P1: mirror `vault`'s merge/reject/expire decisions for this seat's proposals
    /// back into the seat runtime. Returns the number of proposal records updated.
    pub fn sync_status_from(&self, vault: &BasePassVault) -> Result<u32, AgentError> {
        self.inner
            .sync_status_from(vault.privatebase())
            .map_err(AgentError::from_privatebase)
    }

    /// Return the current seat runtime status (grant id, capabilities, expiry, scopes, limits).
    #[must_use]
    pub fn status(&self) -> SeatStatus {
        self.inner.status()
    }

    /// Seam for Wave 3 BP-49 (`basepass-mcp`) to build `SeatMcpHandler` without reimplementing
    /// seat crypto.
    #[must_use]
    pub fn seat_runtime(&self) -> &RawAgentSeat {
        self.inner.runtime()
    }

    /// Return a shared [`SeatBackend`] trait object for mounting directly inside Wave 3
    /// `basepass-mcp` (`SeatMcpHandler::new(runtime.as_seat_backend())`).
    #[cfg(feature = "mcp")]
    #[must_use]
    pub fn as_seat_backend(&self) -> Arc<dyn SeatBackend> {
        Arc::new(self.inner.runtime().clone())
    }

    /// Construct a ready-to-serve [`SeatMcpHandler`] over this seat runtime for `rmcp`.
    #[cfg(feature = "mcp")]
    #[must_use]
    pub fn mcp_handler(&self) -> SeatMcpHandler {
        SeatMcpHandler::new(self.as_seat_backend())
    }

    /// Seal pending signed read receipts into the seat's outbound queue so they can be
    /// delivered to the vault via [`Self::deliver_to`].
    pub fn flush_receipts(&self) -> Result<(), AgentError> {
        self.inner.runtime().flush_receipts()?;
        Ok(())
    }

    /// Serve this seat's MCP tools (`privatebase-seat`) over stdio (Wave 3 BP-49 seam).
    #[cfg(feature = "mcp")]
    pub async fn serve_stdio(&self) -> Result<SeatServer, AgentError> {
        self.inner
            .serve_stdio()
            .await
            .map_err(AgentError::from_privatebase)
    }

    /// Serve this seat's MCP tools (`privatebase-seat`) over loopback Streamable HTTP with
    /// Bearer token (`pbseat_...`) authentication (Wave 3 BP-49 seam).
    #[cfg(feature = "mcp")]
    pub async fn serve_http(
        &self,
        bind: SocketAddr,
        token: &str,
    ) -> Result<SeatServer, AgentError> {
        self.inner
            .serve_http(bind, token)
            .await
            .map_err(AgentError::from_privatebase)
    }

    /// Flush pending read receipts to the outbox and drop every key and database handle.
    pub async fn close(self) {
        self.inner.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_seat::AGENT_SEAT_PUBLIC_KEY_PREFIX;
    #[cfg(feature = "mcp")]
    use rmcp::ServerHandler;

    #[tokio::test]
    async fn runtime_generates_pq_seat_key_and_exposes_bp49_mcp_handler() {
        let runtime = BasePassAgentRuntime::create(SeatOptions::default())
            .await
            .expect("create runtime");
        let pk = runtime.public_key().expect("public key");
        assert!(pk.starts_with(AGENT_SEAT_PUBLIC_KEY_PREFIX));

        let dbg = format!("{runtime:?}");
        assert!(!dbg.contains("RootSecret"));
        assert!(!dbg.contains("DeviceKeyPair"));

        #[cfg(feature = "mcp")]
        {
            let handler = runtime.mcp_handler();
            let info = handler.get_info();
            assert_eq!(info.server_info.name, agent_seat::mcp::MCP_SERVER_NAME);
            assert!(info.capabilities.tools.is_some());
            assert!(info.capabilities.resources.is_none());
            assert!(info.capabilities.prompts.is_none());
        }

        runtime.close().await;
    }
}
