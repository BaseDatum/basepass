// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault sync status, device linking, offline LAN pairing, Virtual Device flush/catch-up,
//! park-while-locked telemetry, relay balance, and actionable sync diagnostics (`Seam W10-S2`).
//!
//! Every operation delegates directly to Private Base's native SDK (`privatebase::PrivateBase`).
//! Never reads or logs vault secrets, plaintext rows, or raw invite tokens.

#[cfg(feature = "sync")]
use std::fmt::Write as _;
#[cfg(feature = "sync")]
use std::path::Path;
#[cfg(feature = "sync")]
use std::sync::Arc;

#[cfg(feature = "sync")]
use arxiph_crypto::secret::SecretString;
#[cfg(feature = "sync")]
use privatebase::sync_engine::{PeerSyncState, SyncConditionSeverity};
use privatebase::{ActionableError, ParkStatusSnapshot, SyncEngineError};
#[cfg(feature = "sync")]
use privatebase::{
    KnownPeerRecord, LanPairingAcceptResult, LanPairingOffer, LanPairingPurpose, PeerAddr,
    PendingPairingConfirmation, PrivateBase, RelayBalanceStatus, SyncInspectorReport,
    SyncStatusSnapshot,
};
use serde::{Deserialize, Serialize};

#[cfg(feature = "sync")]
use crate::error::StoreError;
#[cfg(feature = "sync")]
use crate::traits::VaultStore as _;
use crate::vault::ArxiphVault;
#[cfg(feature = "sync")]
use crate::vault::VaultOpenOptions;

/// High-level synchronization badge rendered in the desktop sidebar footer, settings, and CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncBadgeState {
    Synced,
    Syncing,
    Offline,
    Parked { parked_count: u64 },
    Paused,
    Attention,
}

/// Non-secret point-in-time synchronization summary derived directly from Private Base telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSyncSummary {
    pub badge: SyncBadgeState,
    pub label: String,
    pub is_sync_running: bool,
    pub fully_synced: bool,
    pub connected_peers: usize,
    pub pending_changes: u64,
    pub parked_updates: u64,
    pub local_peer_addr: Option<String>,
    pub virtual_device_endpoint: Option<String>,
    pub relay_balance_used_bytes: Option<u64>,
    pub relay_balance_limit_bytes: Option<u64>,
    pub is_stuck: bool,
    pub blocking_conditions: Vec<String>,
}

impl ArxiphVault {
    /// Join an existing Private Base account at `path` using a single-use enrolment `invite_token`
    /// issued by another enrolled device via [`Self::create_device_invite`].
    #[cfg(feature = "sync")]
    pub async fn join_with_invite(
        path: impl AsRef<Path>,
        invite_token: &str,
        options: VaultOpenOptions,
    ) -> Result<Self, StoreError> {
        join_with_invite_inner(path.as_ref(), invite_token, options).await
    }

    /// Generate a single-use device enrolment invite token embedding this device's live peer address.
    #[cfg(feature = "sync")]
    pub fn create_device_invite(&self) -> Result<SecretString, StoreError> {
        self.ensure_unlocked()?;
        let token = self
            .privatebase()
            .invite()
            .map_err(StoreError::from_privatebase)?;
        Ok(SecretString::from(token))
    }

    /// Build a non-secret [`VaultSyncSummary`] from Private Base's live sync status, park-while-locked
    /// counter, virtual-device endpoint, local peer address, and cached relay balance.
    ///
    /// Callable both when unlocked and when locked (when locked, reports park-while-locked and
    /// background sync state honestly without touching encrypted SQLite tables).
    #[cfg(feature = "sync")]
    pub fn sync_summary(&self) -> Result<VaultSyncSummary, StoreError> {
        let pb = self.privatebase();
        let is_sync_running = pb.is_sync_running();
        let park = pb.park_status();
        let local_peer_addr = pb.local_peer_addr().map(|addr| format_peer_addr(&addr));
        let virtual_device_endpoint = pb.virtual_device_endpoint().map(str::to_owned);

        if self.is_locked() {
            let parked_updates = park.parked_count;
            let (badge, label) = if parked_updates > 0 {
                (
                    SyncBadgeState::Parked {
                        parked_count: parked_updates,
                    },
                    format!("{parked_updates} parked while locked"),
                )
            } else if is_sync_running {
                (SyncBadgeState::Paused, "Locked · receiving".to_owned())
            } else {
                (SyncBadgeState::Paused, "Locked · sync paused".to_owned())
            };
            return Ok(VaultSyncSummary {
                badge,
                label,
                is_sync_running,
                fully_synced: false,
                connected_peers: 0,
                pending_changes: 0,
                parked_updates,
                local_peer_addr,
                virtual_device_endpoint,
                relay_balance_used_bytes: None,
                relay_balance_limit_bytes: None,
                is_stuck: false,
                blocking_conditions: Vec::new(),
            });
        }

        let snapshot = pb.status().map_err(StoreError::from_privatebase)?;
        let relay_balance = pb.relay_balance().ok().flatten();

        Ok(build_sync_summary(
            &snapshot,
            is_sync_running,
            &park,
            local_peer_addr,
            virtual_device_endpoint,
            relay_balance.as_ref(),
        ))
    }

    /// Collect a complete redacted [`SyncInspectorReport`] explaining peer lag, parked changes,
    /// and blocking conditions without reading any secret columns or user row values.
    #[cfg(feature = "sync")]
    pub fn inspect_sync_report(&self) -> Result<SyncInspectorReport, StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .inspect_sync()
            .map_err(StoreError::from_privatebase)
    }

    /// Start or resume background P2P and virtual-device sync on this vault.
    #[cfg(feature = "sync")]
    pub async fn start_sync(&self) -> Result<(), StoreError> {
        privatebase::sync_engine::ensure_crypto_provider();
        self.privatebase()
            .start_sync()
            .await
            .map_err(StoreError::from_privatebase)
    }

    /// Pause background P2P and virtual-device sync without closing SQLite.
    #[cfg(feature = "sync")]
    pub async fn stop_sync(&self) -> Result<(), StoreError> {
        self.privatebase().stop_sync().await;
        Ok(())
    }

    /// Push pending local changes to the connected Virtual Device, catch up remote changes and
    /// sealed blobs from it, and return the refreshed [`VaultSyncSummary`].
    #[cfg(feature = "sync")]
    pub async fn sync_now_virtual_device(&self) -> Result<VaultSyncSummary, StoreError> {
        self.ensure_unlocked()?;
        let pb = self.privatebase();
        let _push = pb
            .flush_virtual_device()
            .await
            .map_err(StoreError::from_privatebase)?;
        let _catch_up = pb
            .catch_up_from_virtual_device()
            .await
            .map_err(StoreError::from_privatebase)?;
        self.sync_summary()
    }

    /// "Sync now" for the Sync & Devices panel: flush to and catch up from the Virtual Device
    /// only when one is configured on the running sync service, then return the refreshed
    /// [`VaultSyncSummary`].
    ///
    /// No Virtual Device is the normal free peer-to-peer setup (the Virtual Device is an optional
    /// paid off-device copy), so its absence is never an error: peer sync keeps running in the
    /// background service and the summary reports its real state.
    #[cfg(feature = "sync")]
    pub async fn sync_now(&self) -> Result<VaultSyncSummary, StoreError> {
        self.ensure_unlocked()?;
        if self.has_active_virtual_device() {
            let pb = self.privatebase();
            pb.flush_virtual_device()
                .await
                .map_err(StoreError::from_privatebase)?;
            pb.catch_up_from_virtual_device()
                .await
                .map_err(StoreError::from_privatebase)?;
        }
        self.sync_summary()
    }

    /// `true` when the running sync service has a Virtual Device configured (`false` for the
    /// default peer-to-peer setup or while sync is stopped).
    #[cfg(feature = "sync")]
    #[must_use]
    pub fn has_active_virtual_device(&self) -> bool {
        self.privatebase()
            .with_service(|svc| svc.is_some_and(|s| s.virtual_device_config().is_some()))
    }

    /// Return the database's current [`ParkStatusSnapshot`] (callable while locked or unlocked).
    #[must_use]
    pub fn park_status(&self) -> ParkStatusSnapshot {
        self.privatebase().park_status()
    }

    /// Generate a single-use 300-second offline LAN pairing QR/code payload bound to this device.
    #[cfg(feature = "sync")]
    pub fn create_lan_pairing_offer(
        &self,
        purpose: LanPairingPurpose,
    ) -> Result<LanPairingOffer, StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .create_pairing_payload(purpose, None)
            .map_err(StoreError::from_privatebase)
    }

    /// List incoming offline LAN pairing requests awaiting explicit confirmation on this device.
    #[cfg(feature = "sync")]
    pub fn pending_lan_pairings(&self) -> Result<Vec<PendingPairingConfirmation>, StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .pending_pairing_requests()
            .map_err(StoreError::from_privatebase)
    }

    /// Explicitly approve (`approve = true`) or decline (`approve = false`) a pending LAN pairing.
    #[cfg(feature = "sync")]
    pub fn confirm_lan_pairing(&self, nonce: [u8; 16], approve: bool) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .confirm_pairing(nonce, approve)
            .map_err(StoreError::from_privatebase)
    }

    /// Enrol a brand-new device offline from a scanned/pasted `EnrolDevice` LAN pairing payload.
    #[cfg(feature = "sync")]
    pub async fn accept_lan_pairing_enrol(
        payload: &str,
        timeout_ms: Option<u64>,
    ) -> Result<LanPairingAcceptResult, StoreError> {
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Err(StoreError::Validation(
                "LAN pairing payload must not be empty".to_owned(),
            ));
        }
        PrivateBase::accept_pairing_enrol(trimmed, None, timeout_ms)
            .await
            .map_err(StoreError::from_privatebase)
    }

    /// List permanently paired known peers stored by Private Base.
    #[cfg(feature = "sync")]
    pub fn known_peers(&self) -> Result<Vec<KnownPeerRecord>, StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .known_peers()
            .map_err(StoreError::from_privatebase)
    }

    /// Translate a raw [`SyncEngineError`] into a structured, actionable Private Base diagnostic.
    #[must_use]
    pub fn diagnose_store_error(err: &SyncEngineError) -> ActionableError {
        privatebase::diagnose_error(err)
    }
}

#[cfg(feature = "sync")]
async fn join_with_invite_inner(
    path: &Path,
    invite_token: &str,
    options: VaultOpenOptions,
) -> Result<ArxiphVault, StoreError> {
    let trimmed = invite_token.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Validation(
            "device invite token must not be empty".to_owned(),
        ));
    }
    crate::security_level::validate_sync_transport_policy(
        options.security_level,
        options.require_pq_transport,
        &options.privatebase_options,
    )?;

    let relay_ws_url = crate::vault::link_relay_ws_url_for(&options.privatebase_options);
    let pb = Arc::new(
        PrivateBase::join_with(path, trimmed, options.privatebase_options)
            .await
            .map_err(StoreError::from_privatebase)?,
    );
    let vault = ArxiphVault::build_from_privatebase(
        pb,
        options.profile,
        options.vault_name,
        options.lock_config,
        options.insecure_allow_unprotected,
        false,
    )?;
    vault.set_link_relay_ws_url(relay_ws_url);
    Ok(vault)
}

#[cfg(feature = "sync")]
fn build_sync_summary(
    snapshot: &SyncStatusSnapshot,
    is_sync_running: bool,
    park: &ParkStatusSnapshot,
    local_peer_addr: Option<String>,
    virtual_device_endpoint: Option<String>,
    relay_balance: Option<&RelayBalanceStatus>,
) -> VaultSyncSummary {
    let connected_peers = snapshot
        .peers
        .iter()
        .filter(|peer| {
            matches!(
                peer.state,
                PeerSyncState::Synced | PeerSyncState::CatchingUp
            )
        })
        .count();

    let peer_pending: u64 = snapshot.peers.iter().fold(0u64, |acc, peer| {
        acc.saturating_add(peer.pending_outbound_changes)
            .saturating_add(peer.pending_inbound_records)
    });
    let pending_changes =
        peer_pending.saturating_add(snapshot.settle_progress.remaining_parked_ops);
    let parked_updates = park.parked_count.max(snapshot.parked_change_count);

    let mut blocking_conditions: Vec<String> = snapshot
        .active_conditions
        .iter()
        .filter(|cond| {
            !cond.resolved
                && matches!(
                    cond.severity,
                    SyncConditionSeverity::ActionRequired | SyncConditionSeverity::Error
                )
        })
        .map(|cond| format!("{:?}", cond.kind))
        .collect();

    if let Some(bal) = relay_balance
        && bal.exhausted
        && !bal.exempt
    {
        blocking_conditions.push("Hosted relay free-tier byte allowance exhausted".to_owned());
    }

    let has_active_transfer = snapshot.settle_progress.in_progress
        || pending_changes > 0
        || snapshot.peers.iter().any(|peer| {
            matches!(
                peer.state,
                PeerSyncState::Connecting | PeerSyncState::CatchingUp
            )
        });
    let all_peers_unreachable =
        !snapshot.peers.is_empty() && connected_peers == 0 && virtual_device_endpoint.is_none();

    let (badge, label) = classify_sync_badge(
        snapshot.is_stuck,
        !blocking_conditions.is_empty(),
        parked_updates,
        is_sync_running,
        has_active_transfer,
        all_peers_unreachable,
        snapshot.fully_synced,
        connected_peers,
        virtual_device_endpoint.is_some(),
    );

    let (relay_balance_used_bytes, relay_balance_limit_bytes) = match relay_balance {
        Some(bal) => (Some(bal.used_bytes), Some(bal.limit_bytes)),
        None => (None, None),
    };

    VaultSyncSummary {
        badge,
        label,
        is_sync_running,
        fully_synced: snapshot.fully_synced,
        connected_peers,
        pending_changes,
        parked_updates,
        local_peer_addr,
        virtual_device_endpoint,
        relay_balance_used_bytes,
        relay_balance_limit_bytes,
        is_stuck: snapshot.is_stuck,
        blocking_conditions,
    }
}

#[cfg(feature = "sync")]
#[allow(clippy::too_many_arguments)]
fn classify_sync_badge(
    is_stuck: bool,
    has_blocking_conditions: bool,
    parked_updates: u64,
    is_sync_running: bool,
    has_active_transfer: bool,
    all_peers_unreachable: bool,
    fully_synced: bool,
    connected_peers: usize,
    has_virtual_device: bool,
) -> (SyncBadgeState, String) {
    if is_stuck || has_blocking_conditions {
        return (SyncBadgeState::Attention, "Sync needs attention".to_owned());
    }
    if parked_updates > 0 {
        return (
            SyncBadgeState::Parked {
                parked_count: parked_updates,
            },
            format!("{parked_updates} parked"),
        );
    }
    if !is_sync_running {
        return (SyncBadgeState::Paused, "Sync paused".to_owned());
    }
    if has_active_transfer {
        return (SyncBadgeState::Syncing, "Syncing…".to_owned());
    }
    if all_peers_unreachable {
        return (SyncBadgeState::Offline, "Offline".to_owned());
    }
    if fully_synced {
        let label = if connected_peers > 0 || has_virtual_device {
            "Synced".to_owned()
        } else {
            "Synced (local)".to_owned()
        };
        return (SyncBadgeState::Synced, label);
    }
    (SyncBadgeState::Syncing, "Syncing…".to_owned())
}

/// Format a Private Base [`PeerAddr`] into a concise, human-readable non-secret string.
#[cfg(feature = "sync")]
fn format_peer_addr(addr: &PeerAddr) -> String {
    let mut out = String::with_capacity(64);
    for byte in &addr.peer_id.as_bytes()[..6] {
        write!(&mut out, "{byte:02x}").ok();
    }
    if let Some(first_direct) = addr.direct_addrs.first() {
        write!(&mut out, " @ {first_direct}").ok();
    }
    if let Some(relay) = &addr.relay_url {
        write!(&mut out, " (relay {})", relay.0).ok();
    }
    out
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "sync")]
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[cfg(feature = "sync")]
    use privatebase::sync_engine::{PeerId, RelayUrl};

    use super::*;

    #[cfg(feature = "sync")]
    #[test]
    fn classify_sync_badge_prioritizes_attention_parked_paused_syncing_offline_synced() {
        let (badge, _) = classify_sync_badge(true, false, 3, true, true, false, false, 1, true);
        assert_eq!(badge, SyncBadgeState::Attention);

        let (badge, label) =
            classify_sync_badge(false, false, 4, true, false, false, true, 1, true);
        assert_eq!(badge, SyncBadgeState::Parked { parked_count: 4 });
        assert_eq!(label, "4 parked");

        let (badge, _) = classify_sync_badge(false, false, 0, false, false, false, true, 0, false);
        assert_eq!(badge, SyncBadgeState::Paused);

        let (badge, _) = classify_sync_badge(false, false, 0, true, true, false, false, 1, false);
        assert_eq!(badge, SyncBadgeState::Syncing);

        let (badge, _) = classify_sync_badge(false, false, 0, true, false, true, true, 0, false);
        assert_eq!(badge, SyncBadgeState::Offline);

        let (badge, label) =
            classify_sync_badge(false, false, 0, true, false, false, true, 1, false);
        assert_eq!(badge, SyncBadgeState::Synced);
        assert_eq!(label, "Synced");

        let (badge, label) =
            classify_sync_badge(false, false, 0, true, false, false, true, 0, false);
        assert_eq!(badge, SyncBadgeState::Synced);
        assert_eq!(label, "Synced (local)");
    }

    #[cfg(feature = "sync")]
    #[test]
    fn format_peer_addr_includes_peer_prefix_direct_addr_and_relay() {
        let addr = PeerAddr {
            peer_id: PeerId::from_bytes([0xab; 32]),
            relay_url: Some(RelayUrl("https://relay.example.test".to_owned())),
            direct_addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                51234,
            )],
        };
        let formatted = format_peer_addr(&addr);
        assert_eq!(
            formatted,
            "abababababab @ 192.168.1.20:51234 (relay https://relay.example.test)"
        );
    }

    #[test]
    fn diagnose_store_error_returns_structured_actionable_error() {
        let diag = ArxiphVault::diagnose_store_error(&SyncEngineError::DatabaseLocked(
            "locked".to_owned(),
        ));
        assert_eq!(diag.code, 7200);
        assert!(!diag.cause.is_empty());
        assert!(!diag.fix.is_empty());
    }
}
