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
use privatebase::sync_engine::{PeerConnectionPath, PeerSyncState, SyncConditionSeverity};
use privatebase::{ActionableError, ParkStatusSnapshot, SyncEngineError};
#[cfg(feature = "sync")]
use privatebase::{
    KnownPeerRecord, LanPairingAcceptResult, LanPairingOffer, LanPairingPurpose, PeerAddr,
    PendingLanPairingEnrol, PendingPairingConfirmation, PrivateBase, RelayBalanceStatus,
    SyncInspectorReport, SyncStatusSnapshot,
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
    /// `true` only when the user explicitly paused sync (never while sync is starting up after
    /// launch or unlock).
    #[serde(default)]
    pub is_sync_paused: bool,
    pub fully_synced: bool,
    pub connected_peers: usize,
    pub pending_changes: u64,
    pub parked_updates: u64,
    pub local_peer_addr: Option<String>,
    pub virtual_device_endpoint: Option<String>,
    /// Hosted-relay transfer balance as Private Base reports it (`None` until any relay traffic
    /// or refusal was recorded on this device).
    #[serde(default)]
    pub relay_balance: Option<RelayBalanceSummary>,
    /// One row per other device Private Base knows for this account.
    #[serde(default)]
    pub devices: Vec<SyncDeviceRow>,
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
    /// Finding this account's devices on the local network (Private Base
    /// `lan_discovery_status()`); reported while locked too.
    #[serde(default)]
    pub lan_discovery: crate::lan_status::LanDiscoverySummary,
}

/// Where a [`RelayBalanceSummary`]'s numbers come from (Private Base `RelayBalanceSource`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayBalanceSource {
    /// Only the bytes this device relayed itself, counted locally and never synced: other
    /// devices' use of the shared account allowance is not included.
    LocalEstimate,
    /// The account's balance as reported by the relay (after every relay connect, on Sync Now,
    /// and when it refused traffic).
    RelayAuthoritative,
    /// The account is linked to a developer app and exempt from the free allowance.
    DeveloperAppExempt,
}

/// How the relay balance should be presented, derived from the source and exemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayBalanceScope {
    /// This device's own relay use, an estimate.
    ThisDeviceEstimate,
    /// The account's balance, shared by all its devices.
    Account,
    /// No allowance applies.
    Exempt,
}

/// Hosted-relay transfer balance carried honestly from Private Base `relay_balance()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayBalanceSummary {
    pub source: RelayBalanceSource,
    pub used_bytes: u64,
    /// `0` when exempt.
    pub limit_bytes: u64,
    /// The relay refused further bytes until the refill.
    pub exhausted: bool,
    pub exempt: bool,
    /// When the allowance refills (Unix seconds), if known.
    pub refill_at_unix_secs: Option<u64>,
}

impl RelayBalanceSummary {
    /// Presentation scope: exempt wins, then the relay's own figure, else this device's estimate.
    #[must_use]
    pub const fn scope(&self) -> RelayBalanceScope {
        if self.exempt || matches!(self.source, RelayBalanceSource::DeveloperAppExempt) {
            RelayBalanceScope::Exempt
        } else if matches!(self.source, RelayBalanceSource::RelayAuthoritative) {
            RelayBalanceScope::Account
        } else {
            RelayBalanceScope::ThisDeviceEstimate
        }
    }

    /// Heading for the balance row.
    #[must_use]
    pub const fn title(&self) -> &'static str {
        match self.scope() {
            RelayBalanceScope::ThisDeviceEstimate => "This device's relay use (estimate)",
            RelayBalanceScope::Account => "Account relay balance",
            RelayBalanceScope::Exempt => "Relay use",
        }
    }

    /// One short plain-language line under the heading.
    #[must_use]
    pub const fn note(&self) -> &'static str {
        match self.scope() {
            RelayBalanceScope::ThisDeviceEstimate => {
                "Your relay allowance is shared by all your devices. Other devices' use is not included here."
            }
            RelayBalanceScope::Account if self.exhausted => {
                "Limit reached for now. Devices that can connect directly keep syncing."
            }
            RelayBalanceScope::Account => "Shared by all your devices.",
            RelayBalanceScope::Exempt => "Your account has no relay limit.",
        }
    }

    /// `"Refills 31 Jan 2027"` (UTC) when the refill time is known and a limit applies.
    #[must_use]
    pub fn refill_label(&self) -> Option<String> {
        if self.scope() == RelayBalanceScope::Exempt {
            return None;
        }
        let secs = self.refill_at_unix_secs?;
        let (year, month, day) = utc_ymd(secs);
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let month = MONTHS[usize::try_from(month.saturating_sub(1))
            .unwrap_or(0)
            .min(11)];
        Some(format!("Refills {day} {month} {year}"))
    }
}

/// Civil UTC date `(year, month 1..=12, day 1..=31)` of a Unix time in seconds.
fn utc_ymd(unix_secs: u64) -> (i64, u64, u64) {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(i64::MAX / 2);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = i64::try_from(yoe).unwrap_or(0) + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(feature = "sync")]
fn relay_balance_summary(bal: &RelayBalanceStatus) -> RelayBalanceSummary {
    use privatebase::sync_engine::RelayBalanceSource as Pb;
    RelayBalanceSummary {
        source: match bal.source {
            Pb::LocalEstimate => RelayBalanceSource::LocalEstimate,
            Pb::RelayAuthoritative => RelayBalanceSource::RelayAuthoritative,
            Pb::DeveloperAppExempt => RelayBalanceSource::DeveloperAppExempt,
        },
        used_bytes: bal.used_bytes,
        limit_bytes: bal.limit_bytes,
        exhausted: bal.exhausted,
        exempt: bal.exempt,
        refill_at_unix_secs: (bal.refill_at_unix_secs > 0).then_some(bal.refill_at_unix_secs),
    }
}

/// Connection state of another device (Private Base `PeerSyncState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceLinkState {
    Disconnected,
    Connecting,
    CatchingUp,
    Synced,
    Paused,
    Error,
    Offline,
}

impl DeviceLinkState {
    /// `true` when this device counts as connected in the summary line ("N connected devices").
    #[must_use]
    pub const fn is_connected(self) -> bool {
        matches!(self, Self::Synced | Self::CatchingUp)
    }

    /// Plain-language state for the device list and CLI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Synced => "Connected · up to date",
            Self::CatchingUp => "Connected · syncing",
            Self::Connecting => "Connecting",
            Self::Disconnected => "Not connected",
            Self::Offline => "Offline",
            Self::Paused => "Paused",
            Self::Error => "Needs attention",
        }
    }
}

/// How recently a completed sync round with zero pending changes and no fatal error still counts
/// as healthy between Private Base's short-lived catch-up sessions (covers `"Last synced just
/// now"` with margin for periodic reconcile backoff).
pub const RECENT_SYNC_HEALTHY_WINDOW_MS: u64 = 120_000;

/// How the last finished connection with a device travelled (Private Base records a path only
/// when a session ends, so this is the most recent recorded path, not necessarily the live one).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePath {
    /// Direct, on the same local network.
    DirectLocalNetwork,
    /// Direct over the internet (peer-to-peer).
    DirectInternet,
    /// Direct (Private Base did not say which kind).
    Direct,
    /// Through the hosted relay.
    Relay,
}

impl DevicePath {
    /// Plain-language path label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DirectLocalNetwork => "Direct · same network",
            Self::DirectInternet => "Direct · internet",
            Self::Direct => "Direct",
            Self::Relay => "Through the relay",
        }
    }
}

/// One other device syncing with this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDeviceRow {
    /// Private Base device id (hex).
    pub device_id_hex: String,
    /// Name the device was given (Private Base `PeerSyncStatus::device_name`), if any.
    #[serde(default)]
    pub name: Option<String>,
    /// Main line: the name, or the short id ("device 3f2a9c01") for a device without one.
    pub label: String,
    pub state: DeviceLinkState,
    /// Path of the session open with this device right now (Private Base
    /// `PeerSyncStatus::current_path`); `None` while no session is open.
    #[serde(default)]
    pub current_path: Option<DevicePath>,
    /// Path of the most recent recorded connection, if one was recorded this session.
    pub last_path: Option<DevicePath>,
    /// Last completed sync with this device (Unix ms).
    pub last_sync_unix_ms: Option<u64>,
}

impl SyncDeviceRow {
    /// Name first, short id second ([`crate::device_names::DeviceLabel`]).
    #[must_use]
    pub fn device_label(&self) -> crate::device_names::DeviceLabel {
        crate::device_names::DeviceLabel::new(&self.device_id_hex, self.name.as_deref())
    }

    /// `"Last synced 5 min ago"`, or `"Not synced yet"` when Private Base has no completed sync.
    #[must_use]
    pub fn last_sync_label(&self, now_unix_ms: u64) -> String {
        let Some(at) = self.last_sync_unix_ms else {
            return "Not synced yet".to_owned();
        };
        let secs = now_unix_ms.saturating_sub(at) / 1_000;
        match secs {
            0..=59 => "Last synced just now".to_owned(),
            60..=3_599 => format!("Last synced {} min ago", secs / 60),
            3_600..=86_399 => format!("Last synced {} h ago", secs / 3_600),
            _ => format!("Last synced {} d ago", secs / 86_400),
        }
    }
}

#[cfg(feature = "sync")]
fn contains_ascii_ci(haystack: &str, needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(feature = "sync")]
const FATAL_PEER_ERROR_PATTERNS: &[&[u8]] = &[
    b"revoked",
    b"unauthorized",
    b"not an authorized",
    b"account_mismatch",
    b"account mismatch",
    b"unsupported protocol",
    b"unsupported_version",
    b"protocol mismatch",
    b"membership log fork",
    b"conflicting fork",
    b"invalid peer session signature",
    b"forged author",
    b"stale key generation",
    b"unknown data key generation",
    b"quarantined",
];

#[cfg(feature = "sync")]
const TRANSIENT_PEER_ERROR_PATTERNS: &[&[u8]] = &[
    b"database locked",
    b"database is locked",
    b"sealed",
    b"relay balance",
    b"timeout",
    b"timed out",
    b"closed",
    b"eof",
    b"broken pipe",
    b"connection reset",
    b"connect failed",
    b"stream",
    b"tls",
    b"shutting down",
    b"not open",
];

#[cfg(feature = "sync")]
fn is_fatal_peer_error(err: Option<&str>) -> bool {
    err.is_some_and(|raw| {
        FATAL_PEER_ERROR_PATTERNS
            .iter()
            .any(|needle| contains_ascii_ci(raw, needle))
    })
}

#[cfg(feature = "sync")]
fn is_transient_peer_error(err: Option<&str>) -> bool {
    err.is_some_and(|raw| {
        TRANSIENT_PEER_ERROR_PATTERNS
            .iter()
            .any(|needle| contains_ascii_ci(raw, needle))
    })
}

/// Derive one peer's display health deterministically from its observed facts, identically on
/// every platform.
///
/// Private Base's per-peer state tracks the most recent short-lived session attempt, so a
/// transient non-fatal error (such as the other device briefly locking, a relay quota refusal
/// while LAN works, or a concurrent stream reset) can leave `PeerSyncState::Error` on one side
/// even though the peer just synced over a direct link with zero pending changes. A peer that
/// synced within [`RECENT_SYNC_HEALTHY_WINDOW_MS`] with zero pending changes and no fatal
/// auth/protocol/membership error is healthy (`Synced`), not `"Needs attention"`.
#[cfg(feature = "sync")]
#[must_use]
pub fn resolve_peer_link_state(
    peer: &privatebase::sync_engine::PeerSyncStatus,
    current_path: Option<DevicePath>,
    last_path: Option<DevicePath>,
    now_unix_ms: u64,
) -> DeviceLinkState {
    let has_pending = peer.pending_outbound_changes > 0 || peer.pending_inbound_records > 0;
    let has_open_session = current_path.is_some();
    let synced_recently = peer
        .last_sync_unix_ms
        .is_some_and(|at| now_unix_ms.saturating_sub(at) <= RECENT_SYNC_HEALTHY_WINDOW_MS);
    let has_direct_link = matches!(
        current_path.or(last_path),
        Some(DevicePath::DirectLocalNetwork | DevicePath::DirectInternet | DevicePath::Direct)
    );

    match peer.state {
        PeerSyncState::Synced => DeviceLinkState::Synced,
        PeerSyncState::CatchingUp => DeviceLinkState::CatchingUp,
        PeerSyncState::Connecting => DeviceLinkState::Connecting,
        PeerSyncState::Paused => DeviceLinkState::Paused,
        PeerSyncState::Error => {
            if is_fatal_peer_error(peer.last_error.as_deref()) {
                DeviceLinkState::Error
            } else if has_open_session {
                if has_pending {
                    DeviceLinkState::CatchingUp
                } else {
                    DeviceLinkState::Synced
                }
            } else if !has_pending && synced_recently {
                DeviceLinkState::Synced
            } else if !has_pending
                && peer.last_sync_unix_ms.is_some()
                && is_transient_peer_error(peer.last_error.as_deref())
            {
                DeviceLinkState::Offline
            } else {
                DeviceLinkState::Error
            }
        }
        PeerSyncState::Offline | PeerSyncState::Disconnected => {
            if has_open_session {
                if has_pending {
                    DeviceLinkState::CatchingUp
                } else {
                    DeviceLinkState::Synced
                }
            } else if !has_pending && synced_recently && has_direct_link {
                DeviceLinkState::Synced
            } else if peer.state == PeerSyncState::Offline {
                DeviceLinkState::Offline
            } else {
                DeviceLinkState::Disconnected
            }
        }
    }
}

/// Rows for the device list: every peer in `peers`, joined by device id to its most recent
/// recorded connection path in `paths`, with health resolved consistently at `now_unix_ms`.
#[cfg(feature = "sync")]
#[must_use]
pub fn build_device_rows_at(
    peers: &[privatebase::sync_engine::PeerSyncStatus],
    paths: &[privatebase::sync_engine::ConnectionPathRecord],
    now_unix_ms: u64,
) -> Vec<SyncDeviceRow> {
    use privatebase::sync_engine::{ChosenDialPath, ConnectionPathKind};
    peers
        .iter()
        .map(|peer| {
            let last_path = paths
                .iter()
                .filter(|rec| rec.remote_device_id == Some(peer.peer_device_id))
                .max_by_key(|rec| (rec.recorded_at_unix_ms, rec.connection_id))
                .and_then(|rec| match (rec.chosen_path, rec.final_path) {
                    (ChosenDialPath::LanDirect, _) => Some(DevicePath::DirectLocalNetwork),
                    (ChosenDialPath::DirectHolePunch, _) => Some(DevicePath::DirectInternet),
                    (_, ConnectionPathKind::Direct) => Some(DevicePath::Direct),
                    (ChosenDialPath::Relayed, _) | (_, ConnectionPathKind::Relayed) => {
                        Some(DevicePath::Relay)
                    }
                    _ => None,
                });
            let device_id_hex = peer.peer_device_id.to_string();
            let name =
                crate::device_names::DeviceLabel::new(&device_id_hex, peer.device_name.as_deref());
            let current_path = peer.current_path.map(|path| match path {
                PeerConnectionPath::SameNetwork => DevicePath::DirectLocalNetwork,
                PeerConnectionPath::Direct => DevicePath::DirectInternet,
                PeerConnectionPath::Relay => DevicePath::Relay,
            });
            let state = resolve_peer_link_state(peer, current_path, last_path, now_unix_ms);
            SyncDeviceRow {
                label: name.primary(),
                name: name.name,
                device_id_hex,
                current_path,
                state,
                last_path,
                last_sync_unix_ms: peer.last_sync_unix_ms,
            }
        })
        .collect()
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
    /// Devices that authored [`Self::needs_update`] changes ("MacBook Pro (3f2a9c01)", or
    /// "device 3f2a9c01" for a device without a name).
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

/// Short, stable device label for messages ("device 3f2a9c01"), shown for a device without a
/// name ([`crate::device_names::DeviceLabel`]).
#[must_use]
pub fn short_device_label(device_hex: &str) -> String {
    format!("device {}", crate::device_names::short_id(device_hex))
}

/// "MacBook Pro (3f2a9c01)" for a named peer, "device 3f2a9c01" otherwise.
#[cfg(feature = "sync")]
fn peer_label(peer: &privatebase::sync_engine::PeerSyncStatus) -> String {
    crate::device_names::DeviceLabel::new(
        &peer.peer_device_id.to_string(),
        peer.device_name.as_deref(),
    )
    .inline()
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
        let is_sync_paused = self.is_sync_paused();
        let park = self.park_status();
        let local_peer_addr = pb.local_peer_addr().map(|addr| format_peer_addr(&addr));
        let virtual_device_endpoint = pb.virtual_device_endpoint().map(str::to_owned);
        let lan_discovery = self.lan_discovery_status();

        if self.is_locked() {
            let parked_updates = park.parked_count;
            let (badge, label) = if parked_updates > 0 {
                (
                    SyncBadgeState::Parked {
                        parked_count: parked_updates,
                    },
                    format!("{parked_updates} parked while locked"),
                )
            } else if is_sync_paused {
                (SyncBadgeState::Paused, "Locked · sync paused".to_owned())
            } else if is_sync_running || pb.lock_controller().is_receive_and_park() {
                (SyncBadgeState::Paused, "Locked · receiving".to_owned())
            } else {
                (SyncBadgeState::Paused, "Locked · sync paused".to_owned())
            };
            return Ok(VaultSyncSummary {
                badge,
                label,
                is_sync_running,
                is_sync_paused,
                fully_synced: false,
                connected_peers: 0,
                pending_changes: 0,
                parked_updates,
                local_peer_addr,
                virtual_device_endpoint,
                relay_balance: None,
                devices: Vec::new(),
                is_stuck: false,
                blocking_conditions: Vec::new(),
                blocking_details: Vec::new(),
                finishing_first_sync: false,
                virtual_device: crate::virtual_device::VirtualDeviceAccessStatus::default(),
                lan_discovery,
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
        let mut snapshot = pb.status().map_err(StoreError::from_privatebase)?;
        let relay_balance = pb.relay_balance().ok().flatten();
        let (paths, peer_links) = pb
            .database()
            .map(|db| (db.connection_path_stats().connections, db.peer_status()))
            .unwrap_or_default();
        // Keep the newest completed sync timestamp per device: a stale transport PeerId failing
        // after a peer restarted must not overwrite a newer sync timestamp from its active PeerId.
        for peer in &mut snapshot.peers {
            if let Some(latest_ms) = peer_links
                .iter()
                .filter(|link| link.device_id == Some(peer.peer_device_id))
                .filter_map(|link| link.last_sync_unix_ms)
                .max()
            {
                peer.last_sync_unix_ms = Some(
                    peer.last_sync_unix_ms
                        .map_or(latest_ms, |t| t.max(latest_ms)),
                );
            }
        }
        let breakdown = if snapshot.parked_change_count > 0
            || snapshot.active_conditions.iter().any(|c| {
                matches!(
                    c.kind,
                    privatebase::sync_engine::SyncConditionKind::ParkedNewerFormat { .. }
                        | privatebase::sync_engine::SyncConditionKind::ParkedUnknownTable { .. }
                )
            }) {
            self.parked_breakdown()?
        } else {
            ParkedBreakdown::default()
        };

        let mut summary = build_sync_summary_at(
            &snapshot,
            &paths,
            is_sync_running,
            is_sync_paused,
            &park,
            local_peer_addr,
            virtual_device_endpoint,
            relay_balance.as_ref(),
            &breakdown,
            crate::util::system_now_ms(),
        );
        summary.virtual_device = virtual_device;
        summary.lan_discovery = lan_discovery;
        Ok(summary)
    }

    /// Finding this account's devices on the local network, as Private Base reports it. Never
    /// fails: a sealed vault or stopped sync reports `Off` / not started.
    #[cfg(feature = "sync")]
    #[must_use]
    pub fn lan_discovery_status(&self) -> crate::lan_status::LanDiscoverySummary {
        crate::lan_status::LanDiscoverySummary::from(&self.privatebase().lan_discovery_status())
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
                    peer_label(p),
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
        let names = self.device_names().unwrap_or_default();
        let mut out = ParkedBreakdown::default();
        for entry in &entries {
            match classify_parked(&entry.reason) {
                ParkedCause::RuleMismatch => {}
                ParkedCause::SelfHealing => out.self_healing += 1,
                ParkedCause::NeedsUpdate => {
                    out.needs_update += 1;
                    let label = names.label_for(&entry.origin_device.to_string()).inline();
                    if !out.needs_update_origins.contains(&label) {
                        out.needs_update_origins.push(label);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Register Private Base tables that are created on first use and replay changes that
    /// parked before they existed (a no-op when nothing is parked for them). Private Base
    /// 2f333fb3+ does this itself at open/join; kept as an idempotent safety net.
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
        self.set_sync_paused_flag(false);
        privatebase::sync_engine::ensure_crypto_provider();
        self.privatebase()
            .start_sync()
            .await
            .map_err(StoreError::from_privatebase)?;
        self.trigger_park_drain();
        Ok(())
    }

    /// Pause background P2P and virtual-device sync without closing SQLite.
    #[cfg(feature = "sync")]
    pub async fn stop_sync(&self) -> Result<(), StoreError> {
        self.set_sync_paused_flag(true);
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
        // Ask the relay for the account's authoritative balance (protocol v7+); an older or
        // unreachable relay leaves the local estimate, so a failure here is not a sync failure.
        let _refreshed = self.privatebase().refresh_relay_balance().await;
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

    /// Return the database's current [`ParkStatusSnapshot`] (callable while locked or unlocked),
    /// including any batches currently staged for background draining.
    #[must_use]
    pub fn park_status(&self) -> ParkStatusSnapshot {
        self.park_status_with_deferred(self.privatebase().park_status())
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

    /// Begin joining an account from a scanned `EnrolDevice` LAN pairing code: dials the showing
    /// device and sends the enrolment request. The returned request carries the 6-digit
    /// [`PendingLanPairingEnrol::confirmation_code`] both devices show; nothing is enrolled until
    /// the showing device confirms ([`PendingLanPairingEnrol::complete`]), and the credentials
    /// it returns open the vault with [`Self::open_lan_joined`].
    #[cfg(feature = "sync")]
    pub async fn begin_lan_join(
        payload: &str,
        timeout_ms: Option<u64>,
    ) -> Result<PendingLanPairingEnrol, StoreError> {
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Err(StoreError::Validation(
                "LAN pairing payload must not be empty".to_owned(),
            ));
        }
        PrivateBase::begin_pairing_enrol(trimmed, None, timeout_ms)
            .await
            .map_err(StoreError::from_privatebase)
    }

    /// Open (create) the vault at `path` with the joined credentials of a completed LAN
    /// enrolment. Private Base saves the credentials beside `path`, so later plain opens reload
    /// them; the showing device becomes a bootstrap and known peer, and sync starts.
    #[cfg(feature = "sync")]
    pub async fn open_lan_joined(
        path: impl AsRef<Path>,
        result: &LanPairingAcceptResult,
        options: VaultOpenOptions,
    ) -> Result<Self, StoreError> {
        open_lan_joined_inner(path.as_ref(), result, options).await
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
async fn open_lan_joined_inner(
    path: &Path,
    result: &LanPairingAcceptResult,
    options: VaultOpenOptions,
) -> Result<ArxiphVault, StoreError> {
    use privatebase::sync_engine::{format_peer_addr_compact, upsert_known_peer};

    crate::security_level::validate_sync_transport_policy(
        options.security_level,
        options.require_pq_transport,
        &options.privatebase_options,
    )?;
    let relay_ws_url = crate::vault::link_relay_ws_url_for(&options.privatebase_options);
    let sync_paused = !options.privatebase_options.network_enabled;
    let pb_options = options
        .privatebase_options
        .lan_joined(result)
        .map_err(StoreError::from_privatebase)?;
    let pb = Arc::new(
        PrivateBase::open_with(path, pb_options)
            .await
            .map_err(StoreError::from_privatebase)?,
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    upsert_known_peer(
        &db,
        &KnownPeerRecord {
            peer_id: result.remote_peer_id,
            device_id: None,
            peer_addr_compact: format_peer_addr_compact(&result.remote_peer_addr),
            purpose: LanPairingPurpose::EnrolDevice,
            paired_at_unix_secs: now,
            last_seen_unix_secs: now,
        },
    )
    .map_err(StoreError::from_privatebase)?;
    let vault = ArxiphVault::build_from_privatebase(
        pb,
        options.profile,
        options.vault_name,
        options.lock_config,
        options.insecure_allow_unprotected,
        false,
    )?;
    vault.set_db_path(path.to_path_buf());
    vault.set_sync_paused_flag(sync_paused);
    vault.set_link_relay_ws_url(relay_ws_url);
    Ok(vault)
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
    let sync_paused = !options.privatebase_options.network_enabled;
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
    vault.set_db_path(path.to_path_buf());
    vault.set_sync_paused_flag(sync_paused);
    vault.set_link_relay_ws_url(relay_ws_url);
    Ok(vault)
}

/// Build a [`VaultSyncSummary`] deterministically from Private Base snapshot and path facts at
/// `now_unix_ms`. Shared identically across desktop, iOS, Android, and CLI so every platform
/// computes the same per-peer health and connected-device count from the same facts.
#[cfg(feature = "sync")]
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_sync_summary_at(
    snapshot: &SyncStatusSnapshot,
    paths: &[privatebase::sync_engine::ConnectionPathRecord],
    is_sync_running: bool,
    is_sync_paused: bool,
    park: &ParkStatusSnapshot,
    local_peer_addr: Option<String>,
    virtual_device_endpoint: Option<String>,
    relay_balance: Option<&RelayBalanceStatus>,
    breakdown: &ParkedBreakdown,
    now_unix_ms: u64,
) -> VaultSyncSummary {
    let devices = build_device_rows_at(&snapshot.peers, paths, now_unix_ms);
    let connected_peers = devices
        .iter()
        .filter(|device| device.state.is_connected())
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
    let failing_peers: Vec<privatebase::sync_engine::PeerSyncStatus> = snapshot
        .peers
        .iter()
        .zip(&devices)
        .filter(|(_, row)| row.state == DeviceLinkState::Error)
        .map(|(peer, _)| peer.clone())
        .collect();
    let attention = summarize_attention(&blocking, breakdown, relay_exhausted, &failing_peers);
    let blocking_conditions = attention.headlines;

    let has_active_transfer = snapshot.settle_progress.in_progress
        || pending_changes > 0
        || devices.iter().any(|device| {
            matches!(
                device.state,
                DeviceLinkState::Connecting | DeviceLinkState::CatchingUp
            )
        });
    let all_peers_unreachable =
        !devices.is_empty() && connected_peers == 0 && virtual_device_endpoint.is_none();

    let (badge, label) = classify_sync_badge(
        snapshot.is_stuck,
        !blocking_conditions.is_empty(),
        parked_updates,
        is_sync_running,
        is_sync_paused,
        has_active_transfer,
        all_peers_unreachable,
        snapshot.fully_synced,
        connected_peers,
        virtual_device_endpoint.is_some(),
    );

    // Only self-healing parked changes (tables this device does not sync yet; they replay once
    // registered): a neutral progress state, never "needs attention".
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

    VaultSyncSummary {
        badge,
        label,
        is_sync_running,
        is_sync_paused,
        fully_synced: snapshot.fully_synced,
        connected_peers,
        pending_changes,
        parked_updates,
        local_peer_addr,
        virtual_device_endpoint,
        relay_balance: relay_balance.map(relay_balance_summary),
        devices,
        is_stuck: snapshot.is_stuck,
        blocking_conditions,
        blocking_details: attention.details,
        finishing_first_sync: attention.finishing_first_sync,
        virtual_device: crate::virtual_device::VirtualDeviceAccessStatus::default(),
        lan_discovery: crate::lan_status::LanDiscoverySummary::default(),
    }
}

/// Why one parked change is waiting.
#[cfg(feature = "sync")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParkedCause {
    /// Reported by Private Base as its own condition (merge-rule agreement pending).
    RuleMismatch,
    /// A table this device does not sync yet (Private Base's lazily created link tables, or any
    /// table reported as `ParkedUnknownTable`); replays once the table is registered.
    SelfHealing,
    /// A newer build authored it.
    NeedsUpdate,
}

#[cfg(feature = "sync")]
fn classify_parked(reason: &crdt_merge::ParkedReason) -> ParkedCause {
    use crdt_merge::ParkedReason;
    // Private Base reports unknown-table parks as `ParkedUnknownTable`, explicitly not an
    // app-version problem: they wait for the table's data from another device.
    match reason {
        ParkedReason::RuleMismatch => ParkedCause::RuleMismatch,
        ParkedReason::UnknownTable => ParkedCause::SelfHealing,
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
    let mut parked_unknown_table = 0_u64;
    for kind in blocking {
        out.details.push(format!("{kind:?}"));
        let headline = match kind {
            K::ParkedNewerFormat { parked_count, .. } => {
                parked_conditions = parked_conditions.saturating_add(*parked_count);
                continue;
            }
            K::ParkedUnknownTable { parked_count, .. } => {
                parked_unknown_table = parked_unknown_table.saturating_add(*parked_count);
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
    if self_healing > 0 || parked_unknown_table > 0 {
        out.details.insert(
            0,
            format!(
                "{} change(s) parked for tables this device does not sync yet (replayed automatically)",
                self_healing.max(parked_unknown_table)
            ),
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
            let label = peer_label(peer);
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
    is_sync_paused: bool,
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
    if is_sync_paused {
        return (SyncBadgeState::Paused, "Sync paused".to_owned());
    }
    if !is_sync_running {
        return (SyncBadgeState::Syncing, "Syncing…".to_owned());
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
        let (badge, _) =
            classify_sync_badge(true, false, 3, true, false, true, false, false, 1, true);
        assert_eq!(badge, SyncBadgeState::Attention);

        let (badge, label) =
            classify_sync_badge(false, false, 4, true, false, false, false, true, 1, true);
        assert_eq!(badge, SyncBadgeState::Parked { parked_count: 4 });
        assert_eq!(label, "4 parked");

        // Explicitly paused by the user.
        let (badge, label) =
            classify_sync_badge(false, false, 0, false, true, false, false, true, 0, false);
        assert_eq!(badge, SyncBadgeState::Paused);
        assert_eq!(label, "Sync paused");

        // Starting up after relaunch/unlock (not user-paused): never shows "Sync paused".
        let (badge, label) =
            classify_sync_badge(false, false, 0, false, false, false, false, true, 0, false);
        assert_eq!(badge, SyncBadgeState::Syncing);
        assert_eq!(label, "Syncing…");

        let (badge, _) =
            classify_sync_badge(false, false, 0, true, false, true, false, false, 1, false);
        assert_eq!(badge, SyncBadgeState::Syncing);

        let (badge, _) =
            classify_sync_badge(false, false, 0, true, false, false, true, true, 0, false);
        assert_eq!(badge, SyncBadgeState::Offline);

        let (badge, label) =
            classify_sync_badge(false, false, 0, true, false, false, false, true, 1, false);
        assert_eq!(badge, SyncBadgeState::Synced);
        assert_eq!(label, "Synced");

        let (badge, label) =
            classify_sync_badge(false, false, 0, true, false, false, false, true, 0, false);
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
    fn parked_unknown_table_reads_as_finishing_first_sync_never_update_the_app() {
        let kinds = [
            privatebase::sync_engine::SyncConditionKind::ParkedUnknownTable {
                table_name: "privatebase_links".to_owned(),
                parked_count: 26,
            },
        ];
        let refs: Vec<_> = kinds.iter().collect();
        // Breakdown unavailable: the condition alone must still read as neutral.
        let out = summarize_attention(&refs, &ParkedBreakdown::default(), false, &[]);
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
            device_name: None,
            current_path: None,
        }
    }

    #[cfg(feature = "sync")]
    fn relay_status(
        source: privatebase::sync_engine::RelayBalanceSource,
        exempt: bool,
        exhausted: bool,
    ) -> RelayBalanceStatus {
        RelayBalanceStatus {
            account_id_hex: "ab".repeat(32),
            window_id: 7,
            window_secs: 2_592_000,
            limit_bytes: if exempt { 0 } else { 1_000_000_000 },
            used_bytes: 250_000_000,
            remaining_bytes: if exempt { 0 } else { 750_000_000 },
            // 2027-02-01T00:00:00Z
            refill_at_unix_secs: 1_801_440_000,
            exhausted,
            exempt,
            source,
            updated_at_unix_secs: 1_798_761_600,
        }
    }

    #[cfg(feature = "sync")]
    #[test]
    fn relay_balance_carries_source_and_renders_each_scope_honestly() {
        use privatebase::sync_engine::RelayBalanceSource as Pb;

        // Local estimate: this device's own use only, with the shared-allowance caveat.
        let local = relay_balance_summary(&relay_status(Pb::LocalEstimate, false, false));
        assert_eq!(local.source, RelayBalanceSource::LocalEstimate);
        assert_eq!(local.scope(), RelayBalanceScope::ThisDeviceEstimate);
        assert_eq!(
            (local.used_bytes, local.limit_bytes),
            (250_000_000, 1_000_000_000)
        );
        assert_eq!(local.refill_at_unix_secs, Some(1_801_440_000));
        assert!(local.title().contains("This device"));
        assert!(local.title().contains("estimate"));
        assert!(local.note().contains("shared by all your devices"));
        assert!(local.note().contains("not included"));
        assert_eq!(local.refill_label().as_deref(), Some("Refills 1 Feb 2027"));

        // Relay-reported: the account's balance; exhausted says so plainly.
        let account = relay_balance_summary(&relay_status(Pb::RelayAuthoritative, false, true));
        assert_eq!(account.scope(), RelayBalanceScope::Account);
        assert!(account.exhausted);
        assert_eq!(account.title(), "Account relay balance");
        assert!(account.note().contains("Limit reached"));
        assert!(account.refill_label().is_some());

        // Exempt (either flag): no bar, no refill, one neutral line.
        for status in [
            relay_status(Pb::DeveloperAppExempt, true, false),
            relay_status(Pb::LocalEstimate, true, false),
        ] {
            let exempt = relay_balance_summary(&status);
            assert_eq!(exempt.scope(), RelayBalanceScope::Exempt);
            assert_eq!(exempt.note(), "Your account has no relay limit.");
            assert_eq!(exempt.refill_label(), None);
        }

        // No refill time recorded yet.
        let mut unknown = relay_status(Pb::LocalEstimate, false, false);
        unknown.refill_at_unix_secs = 0;
        assert_eq!(relay_balance_summary(&unknown).refill_label(), None);
    }

    #[cfg(feature = "sync")]
    fn path_record(
        id: u64,
        device: Option<u8>,
        final_path: privatebase::sync_engine::ConnectionPathKind,
        chosen: privatebase::sync_engine::ChosenDialPath,
        at_ms: u64,
    ) -> privatebase::sync_engine::ConnectionPathRecord {
        privatebase::sync_engine::ConnectionPathRecord {
            connection_id: id,
            remote_device_id: device.map(|b| crdt_merge::DeviceId([b; 32])),
            remote_short_id: None,
            direction: privatebase::sync_engine::ConnectionDirection::Outbound,
            initial_path: final_path,
            final_path,
            upgraded_to_direct: false,
            time_to_direct_ms: None,
            duration_ms: 1_000,
            direct_bytes_sent: 0,
            direct_bytes_received: 0,
            relayed_bytes_sent: 0,
            relayed_bytes_received: 0,
            unknown_bytes_sent: 0,
            unknown_bytes_received: 0,
            recorded_at_unix_ms: at_ms,
            same_network_check: privatebase::sync_engine::SameNetworkCheckOutcome::NotApplicable,
            chosen_path: chosen,
        }
    }

    #[cfg(feature = "sync")]
    #[test]
    fn device_rows_list_every_peer_with_state_latest_path_and_last_sync() {
        use privatebase::sync_engine::{ChosenDialPath, ConnectionPathKind};

        let mut lan = peer(0x3f, PeerSyncState::Synced, 0);
        lan.last_sync_unix_ms = Some(1_000_000);
        let relayed = peer(0x9b, PeerSyncState::Offline, 0);
        let never = peer(0x11, PeerSyncState::Connecting, 0);
        let paths = [
            // Older relayed session, then a newer LAN one: the newest wins.
            path_record(
                1,
                Some(0x3f),
                ConnectionPathKind::Relayed,
                ChosenDialPath::Relayed,
                10,
            ),
            path_record(
                2,
                Some(0x3f),
                ConnectionPathKind::Direct,
                ChosenDialPath::LanDirect,
                20,
            ),
            path_record(
                3,
                Some(0x9b),
                ConnectionPathKind::Relayed,
                ChosenDialPath::Unknown,
                15,
            ),
            // Unauthenticated session: never attributed to a device.
            path_record(
                4,
                None,
                ConnectionPathKind::Direct,
                ChosenDialPath::DirectHolePunch,
                30,
            ),
        ];
        let rows = build_device_rows_at(&[lan, relayed, never], &paths, 1_000_000 + 5 * 60_000);
        assert_eq!(rows.len(), 3);

        assert_eq!(rows[0].label, format!("device {}", "3f".repeat(4)));
        assert_eq!(rows[0].state, DeviceLinkState::Synced);
        assert_eq!(rows[0].last_path, Some(DevicePath::DirectLocalNetwork));
        assert_eq!(rows[0].last_sync_unix_ms, Some(1_000_000));
        assert_eq!(
            rows[0].last_sync_label(1_000_000 + 5 * 60_000),
            "Last synced 5 min ago"
        );

        assert_eq!(rows[1].state, DeviceLinkState::Offline);
        assert_eq!(rows[1].last_path, Some(DevicePath::Relay));

        // No recorded session and no completed sync: nothing invented.
        assert_eq!(rows[2].state, DeviceLinkState::Connecting);
        assert_eq!(rows[2].last_path, None);
        assert_eq!(rows[2].last_sync_label(5_000), "Not synced yet");

        assert!(build_device_rows_at(&[], &paths, 5_000).is_empty());
    }

    #[cfg(feature = "sync")]
    #[test]
    fn peer_health_is_symmetric_and_recent_direct_sync_is_healthy() {
        use privatebase::sync_engine::{
            ChosenDialPath, ConflictCounts, ConnectionPathKind, SettleProgress, WalHealthReport,
        };

        let now_ms = 1_800_000_000_000_u64;
        let synced_just_now_ms = now_ms - 5_000;

        // Owner report scenario: peer 0xa8 (Mac "333") synced just now over Direct · same network
        // with 0 pending changes, while a transient session error left raw `PeerSyncState::Error`.
        let mut peer_transient_err = peer(0xa8, PeerSyncState::Error, 0);
        peer_transient_err.device_name = Some("333".to_owned());
        peer_transient_err.last_sync_unix_ms = Some(synced_just_now_ms);
        peer_transient_err.last_error = Some("database is locked".to_owned());

        let mut peer_clean_synced = peer_transient_err.clone();
        peer_clean_synced.state = PeerSyncState::Synced;
        peer_clean_synced.last_error = None;

        let paths = [path_record(
            1,
            Some(0xa8),
            ConnectionPathKind::Direct,
            ChosenDialPath::LanDirect,
            synced_just_now_ms,
        )];

        let make_snapshot = |p: privatebase::sync_engine::PeerSyncStatus| SyncStatusSnapshot {
            database_id: privatebase::DatabaseId::from_bytes([1; 32]),
            database_name: "main".to_owned(),
            device_id: crdt_merge::DeviceId([0x01; 32]),
            peers: vec![p],
            settle_progress: SettleProgress::default(),
            conflict_counts: ConflictCounts::default(),
            parked_change_count: 0,
            active_conditions: Vec::new(),
            wal_health: WalHealthReport::default(),
            is_stuck: false,
            blobs: Default::default(),
            fully_synced: true,
        };

        let park = ParkStatusSnapshot::default();
        let breakdown = ParkedBreakdown::default();

        // Side A (e.g. Mac) sees clean `Synced`; Side B (e.g. iPhone) saw a transient error after
        // the same direct sync just now. Both compute identical healthy state and connected count.
        let summary_a = build_sync_summary_at(
            &make_snapshot(peer_clean_synced),
            &paths,
            true,
            false,
            &park,
            None,
            None,
            None,
            &breakdown,
            now_ms,
        );
        let summary_b = build_sync_summary_at(
            &make_snapshot(peer_transient_err),
            &paths,
            true,
            false,
            &park,
            None,
            None,
            None,
            &breakdown,
            now_ms,
        );

        assert_eq!(summary_a.devices[0].state, DeviceLinkState::Synced);
        assert_eq!(summary_b.devices[0].state, DeviceLinkState::Synced);
        assert_ne!(summary_b.devices[0].state.label(), "Needs attention");
        assert_eq!(summary_a.connected_peers, 1);
        assert_eq!(summary_b.connected_peers, 1);
        assert_eq!(summary_a.badge, SyncBadgeState::Synced);
        assert_eq!(summary_b.badge, SyncBadgeState::Synced);
        assert_eq!(summary_b.label, "Synced");
        assert!(summary_b.blocking_details.is_empty());

        // A genuine fatal error (e.g. revoked device or protocol mismatch) still shows Needs attention
        // and does not count as connected.
        let mut peer_fatal = peer(0xa8, PeerSyncState::Error, 0);
        peer_fatal.last_sync_unix_ms = Some(synced_just_now_ms);
        peer_fatal.last_error = Some("device has been removed (revoked)".to_owned());
        let fatal_summary = build_sync_summary_at(
            &make_snapshot(peer_fatal),
            &paths,
            true,
            false,
            &park,
            None,
            None,
            None,
            &breakdown,
            now_ms,
        );
        assert_eq!(fatal_summary.devices[0].state, DeviceLinkState::Error);
        assert_eq!(fatal_summary.devices[0].state.label(), "Needs attention");
        assert_eq!(fatal_summary.connected_peers, 0);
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
