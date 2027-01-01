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
    /// One plain-language sentence per cause that needs the owner's attention (never raw
    /// engine `Debug` text).
    pub blocking_conditions: Vec<String>,
    /// Raw technical detail behind [`Self::blocking_conditions`], shown behind a "Details"
    /// disclosure and copyable for support.
    #[serde(default)]
    pub blocking_details: Vec<String>,
    /// Remote changes are parked only for a reason this device heals by itself (Private Base
    /// tables that are created on first use); shown as a neutral "Finishing first sync…".
    #[serde(default)]
    pub finishing_first_sync: bool,
    /// Hosted Private Base Virtual Device status (`Unknown` while locked).
    #[serde(default)]
    pub virtual_device: crate::virtual_device::VirtualDeviceAccessStatus,
}

/// Why remote changes are parked in Private Base's `_privatebase_parked`, grouped so each cause
/// renders as one sentence.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParkedBreakdown {
    /// Changes for Private Base-owned tables this device has not created yet. They replay as
    /// soon as the table is registered ([`crate::schema::ensure_private_base_link_tables`]).
    pub self_healing: u64,
    /// Changes for a table, column, or value format this build does not know: the authoring
    /// device runs a newer Arxiph/Private Base. They replay after this device is updated.
    pub needs_update: u64,
    /// Short IDs of the devices that authored [`Self::needs_update`] changes.
    pub needs_update_origins: Vec<String>,
}

/// Progress of a joined device's first sync, readable before this device has an unlock method
/// (reads only counts, peer states, and whether the account password envelope arrived).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstSyncProgress {
    /// Item rows fully received.
    pub items_ready: u64,
    /// Item rows present but still missing columns.
    pub items_syncing: u64,
    /// Peers this device knows about (0 for a device that never joined another one).
    pub known_peers: usize,
    /// At least one peer is connected right now.
    pub any_peer_connected: bool,
    /// At least one peer finished catch-up with nothing left to send us (see
    /// [`first_sync_caught_up`]); other peers being offline or failing never block this.
    pub caught_up: bool,
    /// Peers that reported an error, as "device 3f2a9c01: <error>".
    pub failing_peers: Vec<String>,
    /// Another device published the account master password envelope.
    pub account_password_shared: bool,
}

/// First sync is complete once **any** peer is `Synced` with no inbound records pending and no
/// settle pass or partial item rows remain. One offline, stale, or failing peer never holds a
/// device back that already synced with another peer.
#[cfg(feature = "sync")]
#[must_use]
pub fn first_sync_caught_up(
    peers: &[privatebase::sync_engine::PeerSyncStatus],
    settle_in_progress: bool,
    items_syncing: u64,
) -> bool {
    !settle_in_progress
        && items_syncing == 0
        && peers
            .iter()
            .any(|p| p.state == PeerSyncState::Synced && p.pending_inbound_records == 0)
}

/// Short, stable device label for messages ("device 3f2a9c01").
#[must_use]
pub fn short_device_label(device_hex: &str) -> String {
    format!("device {}", &device_hex[..device_hex.len().min(8)])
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
                blocking_details: Vec::new(),
                finishing_first_sync: false,
                virtual_device: crate::virtual_device::VirtualDeviceAccessStatus::default(),
            });
        }

        // A hosted Virtual Device attaches at runtime; report its endpoint like a configured one.
        let virtual_device = self.virtual_device_status();
        let virtual_device_endpoint = virtual_device_endpoint.or_else(|| {
            virtual_device
                .is_attached()
                .then(|| virtual_device.endpoint.clone())
                .flatten()
        });
        let snapshot = pb.status().map_err(StoreError::from_privatebase)?;
        let relay_balance = pb.relay_balance().ok().flatten();
        let breakdown = if snapshot.parked_change_count > 0
            || snapshot.active_conditions.iter().any(|c| {
                matches!(
                    c.kind,
                    privatebase::sync_engine::SyncConditionKind::ParkedNewerFormat { .. }
                )
            }) {
            self.parked_breakdown()?
        } else {
            ParkedBreakdown::default()
        };

        let mut summary = build_sync_summary(
            &snapshot,
            is_sync_running,
            &park,
            local_peer_addr,
            virtual_device_endpoint,
            relay_balance.as_ref(),
            &breakdown,
        );
        summary.virtual_device = virtual_device;
        Ok(summary)
    }

    /// First-sync progress for a joined device (works while this device still has no unlock
    /// method, never while sealed).
    #[cfg(feature = "sync")]
    pub fn first_sync_progress(&self) -> Result<FirstSyncProgress, StoreError> {
        use privatebase::QueryRowExt as _;
        let pb = self.privatebase();
        if pb.is_locked() {
            return Err(StoreError::Locked);
        }
        let res = pb
            .query(
                "SELECT COALESCE(SUM(created_at_ms > 0 AND updated_at_ms > 0), 0), \
                        COALESCE(SUM(created_at_ms = 0 OR updated_at_ms = 0), 0) \
                 FROM vault_items WHERE trashed_at_ms = 0",
                (),
            )
            .map_err(StoreError::from_privatebase)?;
        let count = |i: usize| {
            res.rows
                .first()
                .and_then(|r| r.as_i64(i))
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(0)
        };
        let (items_ready, items_syncing) = (count(0), count(1));
        let snapshot = pb.status().map_err(StoreError::from_privatebase)?;
        let failing_peers = snapshot
            .peers
            .iter()
            .filter(|p| p.state == PeerSyncState::Error)
            .map(|p| {
                format!(
                    "{}: {}",
                    short_device_label(&p.peer_device_id.to_string()),
                    p.last_error.as_deref().unwrap_or("sync error")
                )
            })
            .collect();
        Ok(FirstSyncProgress {
            items_ready,
            items_syncing,
            known_peers: snapshot.peers.len(),
            any_peer_connected: snapshot
                .peers
                .iter()
                .any(|p| matches!(p.state, PeerSyncState::Synced | PeerSyncState::CatchingUp)),
            caught_up: first_sync_caught_up(
                &snapshot.peers,
                snapshot.settle_progress.in_progress,
                items_syncing,
            ),
            failing_peers,
            account_password_shared: matches!(self.account_password_envelope(), Ok(Some(_))),
        })
    }

    /// Classify the remote changes parked in `_privatebase_parked` (reads only table/column
    /// names, reasons, and origin device IDs; never row values).
    #[cfg(feature = "sync")]
    pub fn parked_breakdown(&self) -> Result<ParkedBreakdown, StoreError> {
        use privatebase::sync_engine::EngineDatabaseAccess as _;
        let db = self
            .privatebase()
            .database()
            .map_err(StoreError::from_privatebase)?;
        let entries = db
            .with_connection(|conn| {
                sqlite_change_capture::list_parked_changes(conn)
                    .map_err(|err| SyncEngineError::InvalidArgument(err.to_string()))
            })
            .map_err(StoreError::from_privatebase)?;
        let mut out = ParkedBreakdown::default();
        for entry in &entries {
            let table = entry
                .change
                .as_ref()
                .map(|c| c.table.as_str())
                .or_else(|| entry.delete.as_ref().map(|d| d.table.as_str()))
                .unwrap_or_default();
            match classify_parked(&entry.reason, table) {
                ParkedCause::RuleMismatch => {}
                ParkedCause::SelfHealing => out.self_healing += 1,
                ParkedCause::NeedsUpdate => {
                    out.needs_update += 1;
                    let label = short_device_label(&entry.origin_device.to_string());
                    if !out.needs_update_origins.contains(&label) {
                        out.needs_update_origins.push(label);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Register Private Base tables that are created on first use and replay changes that
    /// parked before they existed (a no-op when nothing is parked for them).
    #[cfg(feature = "sync")]
    pub fn heal_parked_private_base_tables(&self) -> Result<(), StoreError> {
        if self.is_locked() {
            return Ok(());
        }
        let db = self
            .privatebase()
            .database()
            .map_err(StoreError::from_privatebase)?;
        crate::schema::ensure_private_base_link_tables(&db)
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
    breakdown: &ParkedBreakdown,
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

    let blocking: Vec<&privatebase::sync_engine::SyncConditionKind> = snapshot
        .active_conditions
        .iter()
        .filter(|cond| {
            !cond.resolved
                && matches!(
                    cond.severity,
                    SyncConditionSeverity::ActionRequired | SyncConditionSeverity::Error
                )
        })
        .map(|cond| &cond.kind)
        .collect();
    let relay_exhausted = relay_balance.is_some_and(|bal| bal.exhausted && !bal.exempt);
    let attention = summarize_attention(&blocking, breakdown, relay_exhausted, &snapshot.peers);
    let blocking_conditions = attention.headlines;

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

    // Only self-healing parked changes (first sync still registering Private Base tables): a
    // neutral progress state, never "needs attention".
    let (badge, label) = if attention.finishing_first_sync
        && matches!(
            badge,
            SyncBadgeState::Parked { .. } | SyncBadgeState::Attention
        )
        && blocking_conditions.is_empty()
    {
        (SyncBadgeState::Syncing, "Finishing first sync…".to_owned())
    } else {
        (badge, label)
    };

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
        blocking_details: attention.details,
        finishing_first_sync: attention.finishing_first_sync,
        virtual_device: crate::virtual_device::VirtualDeviceAccessStatus::default(),
    }
}

/// Why one parked change is waiting.
#[cfg(feature = "sync")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParkedCause {
    /// Reported by Private Base as its own condition (merge-rule agreement pending).
    RuleMismatch,
    /// A Private Base-owned table this device creates on first use; Arxiph registers it.
    SelfHealing,
    /// A newer build authored it.
    NeedsUpdate,
}

#[cfg(feature = "sync")]
fn classify_parked(reason: &crdt_merge::ParkedReason, table: &str) -> ParkedCause {
    use crdt_merge::ParkedReason;
    let private_base_owned =
        table.starts_with("privatebase_") || table.starts_with("_privatebase_");
    match reason {
        ParkedReason::RuleMismatch => ParkedCause::RuleMismatch,
        ParkedReason::UnknownTable if private_base_owned => ParkedCause::SelfHealing,
        _ => ParkedCause::NeedsUpdate,
    }
}

/// Plain-language attention summary: one headline per cause plus copyable raw detail.
#[cfg(feature = "sync")]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct AttentionSummary {
    pub headlines: Vec<String>,
    pub details: Vec<String>,
    pub finishing_first_sync: bool,
}

#[cfg(feature = "sync")]
fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[cfg(feature = "sync")]
fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", group_thousands(n), if n == 1 { one } else { many })
}

/// Collapse Private Base conditions into one human sentence per cause. Parked-change
/// conditions (one per table column) collapse into at most two sentences using `breakdown`;
/// a per-peer failure names that peer and never blocks the others.
#[cfg(feature = "sync")]
pub(crate) fn summarize_attention(
    blocking: &[&privatebase::sync_engine::SyncConditionKind],
    breakdown: &ParkedBreakdown,
    relay_exhausted: bool,
    peers: &[privatebase::sync_engine::PeerSyncStatus],
) -> AttentionSummary {
    use privatebase::sync_engine::SyncConditionKind as K;
    let mut out = AttentionSummary::default();
    let mut parked_conditions = 0_u64;
    for kind in blocking {
        out.details.push(format!("{kind:?}"));
        let headline = match kind {
            K::ParkedNewerFormat { parked_count, .. } => {
                parked_conditions = parked_conditions.saturating_add(*parked_count);
                continue;
            }
            K::TransactionAppliedInPart { .. } => continue,
            K::ParkedClockSkew { .. } | K::ClockDisagreementNeedsUser { .. } => {
                "Some changes are waiting because a device's clock is far off. Check the date and time on your devices.".to_owned()
            }
            K::TableTamperedAndPaused { .. } => {
                "Part of this vault's sync was paused after an unexpected change to the database. Restart Arxiph; contact support if it persists.".to_owned()
            }
            K::CopiedDatabaseDetected { .. } => {
                "This vault file was copied from another device. Remove it and join your account again on this device.".to_owned()
            }
            K::RestoredDatabaseRollback { .. } => {
                "This device's vault was restored from an older backup and is catching up with your other devices.".to_owned()
            }
            K::UploadPausedWriteStorm { .. } => {
                "Uploading paused briefly because of an unusual burst of changes. It resumes on its own.".to_owned()
            }
            _ => "Sync reported a problem that needs attention. Open Details for support.".to_owned(),
        };
        if !out.headlines.contains(&headline) {
            out.headlines.push(headline);
        }
    }
    let needs_update = breakdown.needs_update;
    let self_healing = breakdown.self_healing;
    // Conditions counted more parked changes than the breakdown classified (e.g. breakdown
    // unavailable): treat the remainder as needing an update rather than hiding it.
    let unclassified = parked_conditions.saturating_sub(needs_update.saturating_add(self_healing));
    let needs_update = needs_update.saturating_add(unclassified);
    if needs_update > 0 {
        let from = if breakdown.needs_update_origins.is_empty() {
            "your other devices".to_owned()
        } else {
            breakdown.needs_update_origins.join(", ")
        };
        out.headlines.insert(
            0,
            format!(
                "{} from {from} {} waiting because this device doesn't yet understand some of that data. Update Arxiph on this device.",
                plural(needs_update, "change", "changes"),
                if needs_update == 1 { "is" } else { "are" },
            ),
        );
    }
    if self_healing > 0 {
        out.details.insert(
            0,
            format!("{self_healing} change(s) parked for Private Base tables not yet created on this device (replayed automatically)"),
        );
        out.finishing_first_sync = out.headlines.is_empty();
    }
    if relay_exhausted {
        out.headlines
            .push("The free relay allowance for this month is used up; devices still sync directly on the same network.".to_owned());
        out.details
            .push("Hosted relay free-tier byte allowance exhausted".to_owned());
    }
    for peer in peers {
        if peer.state == PeerSyncState::Error {
            let label = short_device_label(&peer.peer_device_id.to_string());
            out.details.push(format!(
                "{label}: {}",
                peer.last_error.as_deref().unwrap_or("sync error")
            ));
        }
    }
    out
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

    #[cfg(feature = "sync")]
    fn link_column_conditions(per_column: u64) -> Vec<privatebase::sync_engine::SyncConditionKind> {
        ["allow_join", "app_id", "created_at_ms", "title"]
            .iter()
            .map(
                |col| privatebase::sync_engine::SyncConditionKind::ParkedNewerFormat {
                    table_name: "privatebase_links".to_owned(),
                    column_name: (*col).to_owned(),
                    parked_count: per_column,
                },
            )
            .collect()
    }

    #[cfg(feature = "sync")]
    #[test]
    fn self_healing_parked_links_read_as_finishing_first_sync_not_debug_dumps() {
        let kinds = link_column_conditions(59);
        let refs: Vec<_> = kinds.iter().collect();
        let breakdown = ParkedBreakdown {
            self_healing: 4 * 59,
            ..ParkedBreakdown::default()
        };
        let out = summarize_attention(&refs, &breakdown, false, &[]);
        assert!(out.headlines.is_empty(), "{:?}", out.headlines);
        assert!(out.finishing_first_sync);
        assert!(out.details.iter().any(|d| d.contains("privatebase_links")));
    }

    #[cfg(feature = "sync")]
    #[test]
    fn newer_format_parked_changes_collapse_to_one_update_sentence_naming_the_device() {
        let kinds = link_column_conditions(59);
        let refs: Vec<_> = kinds.iter().collect();
        let breakdown = ParkedBreakdown {
            needs_update: 1534,
            needs_update_origins: vec![short_device_label("3f2a9c01deadbeef")],
            ..ParkedBreakdown::default()
        };
        let out = summarize_attention(&refs, &breakdown, false, &[]);
        assert_eq!(out.headlines.len(), 1, "{:?}", out.headlines);
        let line = &out.headlines[0];
        assert!(
            line.starts_with("1,534 changes from device 3f2a9c01 are waiting"),
            "{line}"
        );
        assert!(line.contains("Update Arxiph on this device"), "{line}");
        assert!(
            !line.contains("ParkedNewerFormat") && !line.contains('{'),
            "{line}"
        );
        assert!(!out.finishing_first_sync);
        assert_eq!(out.details.len(), 4, "raw detail kept for support");
    }

    #[cfg(feature = "sync")]
    fn peer(
        byte: u8,
        state: PeerSyncState,
        inbound: u64,
    ) -> privatebase::sync_engine::PeerSyncStatus {
        privatebase::sync_engine::PeerSyncStatus {
            peer_device_id: crdt_merge::DeviceId([byte; 32]),
            state,
            last_sync_unix_ms: None,
            pending_outbound_changes: 0,
            pending_inbound_records: inbound,
            last_error: (state == PeerSyncState::Error).then(|| "protocol mismatch".to_owned()),
        }
    }

    #[cfg(feature = "sync")]
    #[test]
    fn one_bad_peer_never_blocks_first_sync_with_another() {
        let peers = [
            peer(1, PeerSyncState::Offline, 0),
            peer(2, PeerSyncState::Error, 0),
            peer(3, PeerSyncState::Synced, 0),
        ];
        assert!(first_sync_caught_up(&peers, false, 0));
        // Still receiving from the good peer, or rows still partial: not yet.
        assert!(!first_sync_caught_up(&peers, true, 0));
        assert!(!first_sync_caught_up(&peers, false, 3));
        let catching = [
            peer(1, PeerSyncState::Offline, 0),
            peer(3, PeerSyncState::Synced, 12),
        ];
        assert!(!first_sync_caught_up(&catching, false, 0));
        assert!(!first_sync_caught_up(
            &[peer(2, PeerSyncState::Error, 0)],
            false,
            0
        ));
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
