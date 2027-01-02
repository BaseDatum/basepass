// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Off-UI-thread vault worker bridging `ArxiphVault`, `UnlockController`, `RecoveryService`,
//! `ArxiphAgentManager`, `WatchtowerEngine`, and Private Base live `watch()` queries to the
//! Rune UI thread via lock-free-friendly message queues and `rune::Waker`.
//!
//! Strictly enforces `docs/memory.md`: **zero** file, SQLite, cryptographic KDF, or network I/O
//! ever executes on the UI frame thread.

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arxiph_agent::{
    AgentAuditEntry, ArxiphAgentManager, GrantSeatRequest, GrantedSeatInvite, SeatGrantSummary,
    SeatProposalRecord,
};
use arxiph_core::ids::{AttachmentId, FolderId, ItemId};
use arxiph_core::item::{Folder, ItemContent, ItemMetadata, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, REDACTED, SecretBytes, SecretString};
use arxiph_platform::recovery::{
    RecoveryKitArtifact, RecoveryService, export_recovery_backup, list_recovery_devices,
    list_recovery_factors, recovery_status, replace_recovery_kit,
};
use arxiph_platform::unlock::{
    DesktopAdapterBundle, KdfTargetProfile, KeystoreBackendStatus, KeystoreSelection,
    MAX_PIN_ATTEMPTS, PIN_GATE_ID, PinAttemptTracker, PinKeyGate, UnlockController, UnlockError,
    desktop_adapters_for_selection, keystore_selection_from_env, resolve_pin_keystore,
    resolve_quickstart_keystore_for,
};
use arxiph_store::{
    ActivityEvent, ArxiphVault, ItemChangeEvent, ItemFilter, LOCAL_VAULT_DATABASE_NAME,
    LiveSurface, PasswordHistorySnapshot, PrivateBaseProjectConfig, StoreError, TagRecord,
    VaultOpenOptions, VaultProfile, VaultStore, VaultSyncSummary,
};
use arxiph_watchtower::{WatchtowerConfig, WatchtowerEngine, WatchtowerSummary};
use privatebase::account::{EraseOptions, EraseOutcome};
use privatebase::agents::AgentEvent;
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{
    BiometricPromptOptions, BlobSubscription, KeyGateSummary, KnownPeerRecord, LanPairingOffer,
    LanPairingPurpose, ParkStatusSubscription, PendingApproval, PendingPairingConfirmation,
    PlatformLockSignal, PrivateBase, Recover, RecoveryDevice, RecoveryFactorInfo, RecoveryStatus,
    RecoveryStatusSubscription, WatchEvent,
};
use rune::Waker;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

mod lan_join;
pub use lan_join::LanJoinProgress;

use crate::onboarding_state::{
    OnboardingStage, load_onboarding_stage, resolve_vault_onboarding_stage, save_onboarding_stage,
    vault_initial_onboarding_stage,
};

/// Default Private Base service identifier used for OS keychain and biometric adapters.
pub const ARXIPH_SERVICE_NAME: &str = "com.arxiph.vault";

/// Plain-language message shown when this device's local vault already belongs to the invite's
/// Private Base account.
pub const ALREADY_PART_OF_ACCOUNT_MSG: &str = "This device is already part of this account.";

/// Plain-language message shown when this device already holds a local vault for another account
/// at the default vault path and therefore refuses to overwrite it or create a second vault.
pub const EXISTING_OTHER_ACCOUNT_VAULT_MSG: &str =
    "This device already holds a vault, so joining another account here would replace it.";

/// Snapshot of unlocked vault collections delivered from the background worker to the UI thread.
pub struct UnlockedVaultSnapshot {
    pub vault_name: String,
    pub items: Vec<ItemMetadata>,
    pub folders: Vec<Folder>,
    pub tags: Vec<TagRecord>,
    pub seats: Vec<SeatGrantSummary>,
    pub proposals: Vec<SeatProposalRecord>,
    /// Open agent proposals as agent request queue entries (names only, never values).
    pub agent_proposal_requests: Vec<crate::desktop::agent_requests::AgentRequest>,
    pub audit_entries: Vec<AgentAuditEntry>,
    pub activity_events: Vec<ActivityEvent>,
    pub watchtower_summary: Option<WatchtowerSummary>,
    pub quantum_exposure: arxiph_watchtower::QuantumExposureReport,
    pub security_level: arxiph_crypto::SecurityLevel,
    pub sync_summary: Option<VaultSyncSummary>,
    /// Every device name of the account (Private Base), this device's included.
    pub device_names: arxiph_store::DeviceNames,
    pub now_unix_secs: u64,
}

impl fmt::Debug for UnlockedVaultSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVaultSnapshot")
            .field("vault_name", &self.vault_name)
            .field("items", &self.items.len())
            .field("folders", &self.folders.len())
            .field("tags", &self.tags.len())
            .field("seats", &self.seats.len())
            .field("proposals", &self.proposals.len())
            .field(
                "agent_proposal_requests",
                &self.agent_proposal_requests.len(),
            )
            .field("audit_entries", &self.audit_entries.len())
            .field("activity_events", &self.activity_events.len())
            .field("watchtower_summary", &self.watchtower_summary)
            .field("security_level", &self.security_level)
            .field("sync_summary", &self.sync_summary)
            .field("device_names", &self.device_names.by_device.len())
            .finish()
    }
}

/// Commands dispatched from UI event handlers to the background vault worker.
pub enum WorkerCommand {
    /// Open (or create) a local Private Base vault at `path`.
    OpenVault {
        path: PathBuf,
        vault_name: String,
        profile: VaultProfile,
        client_config: PrivateBaseProjectConfig,
    },
    /// Attempt master-password unlock (or initial master-password setup if unconfigured).
    UnlockPassword {
        password: SecretString,
        configure_if_unset: bool,
    },
    /// Attempt OS hardware biometric unlock via `DesktopAdapterBundle`.
    UnlockBiometric,
    /// Unlock with the opt-in device PIN (master password stays the fallback).
    UnlockPin {
        pin: SecretString,
    },
    /// Enroll (or replace) the device PIN on an unlocked, password-protected vault.
    EnrollPin {
        current_password: SecretString,
        pin: SecretString,
    },
    /// Remove the device PIN unlock method.
    RemovePin,
    /// Attempt FIDO2 CTAP2 Passkey PRF hardware security key unlock off the UI thread.
    ///
    /// `attempt` supersedes every earlier attempt: their pending prompts are cancelled and their
    /// failures are never reported. A failure of this one is answered by
    /// [`WorkerEvent::PasskeyUnlockFailed`] carrying the same id.
    UnlockPasskeyPrf {
        rp_id: String,
        attempt: u64,
    },
    /// Connect the hosted Virtual Device again ("Retry" where offline Sends explain why they are
    /// unavailable); answered by `WorkerEvent::SyncStatusUpdated`.
    ConnectVirtualDevice,
    /// Internal loopback: a security-key unlock task opened the vault; run the post-unlock
    /// steps every unlock runs ([`complete_unlock`]: subscriptions, snapshot, Private Base
    /// hosted auth and handles).
    CompleteUnlock,
    /// Reset vault lock offline using a 24-word BIP-39 Recovery Kit phrase.
    ResetLockWithRecoveryKit {
        kit_words: SecretString,
    },
    /// Prepare a fresh Recovery Kit artifact for onboarding display and 3-word confirmation.
    PrepareRecoveryKit,
    /// Confirm the pending Recovery Kit using 3 `(position, word)` answers.
    ConfirmRecoveryKit {
        answers: [(u8, String); 3],
    },
    /// Lock the underlying `ArxiphVault` and evict in-memory secrets.
    Lock,
    /// Reload metadata lists, folders, tags, seats, proposals, and audit/activity logs.
    RefreshVault,
    /// Decrypt and load a single item by ID for the detail pane.
    LoadItem {
        item_id: ItemId,
    },
    /// Persist an edited or newly created `VaultItem`.
    SaveItem {
        item: Box<VaultItem>,
    },
    /// Soft-delete an item to Trash.
    TrashItem {
        item_id: ItemId,
    },
    /// Restore a soft-deleted item from Trash.
    RestoreItem {
        item_id: ItemId,
    },
    /// Permanently delete a trashed item.
    PurgeItem {
        item_id: ItemId,
    },
    /// Toggle favorite flag on an item without loading the full payload on the UI thread.
    SetItemFavorite {
        item_id: ItemId,
        favorite: bool,
    },
    /// Decrypt an item off the UI thread and copy its primary secret to the concealed clipboard.
    CopyPrimarySecret {
        item_id: ItemId,
    },
    /// Permanently purge all trashed items.
    EmptyTrash,
    /// Load per-column password history for `item_id`.
    LoadPasswordHistory {
        item_id: ItemId,
    },
    /// Restore a historical password version by index for `item_id`.
    RestorePasswordHistory {
        item_id: ItemId,
        version_index: usize,
    },
    /// Create a new folder.
    CreateFolder {
        name: String,
    },
    /// Rename an existing folder.
    RenameFolder {
        folder_id: FolderId,
        name: String,
    },
    /// Delete a folder (detaching items).
    DeleteFolder {
        folder_id: FolderId,
    },
    /// Create a new tag.
    CreateTag {
        name: String,
    },
    /// Delete a tag by ID.
    DeleteTag {
        tag_id: Uuid,
    },
    /// Decrypt an attachment and write it atomically (`0o600`) to `dest_path` off the UI thread.
    DownloadAttachment {
        item_id: ItemId,
        attachment_id: AttachmentId,
        dest_path: PathBuf,
    },
    /// Pin or unpin an encrypted attachment blob for offline access.
    SetAttachmentPinned {
        key_ref: String,
        pinned: bool,
    },
    /// Atomically write sensitive bytes (`0o600`, `sync_all`, rename) off the UI thread (`BL-05`).
    WritePrivateFile {
        dest_path: PathBuf,
        bytes: Zeroizing<Vec<u8>>,
        label: String,
    },
    // Sync, Device Linking & LAN Pairing (G01 + P0):
    RefreshSyncStatus,
    /// Rename this device (blank clears its name); syncs to the account's other devices.
    SetOwnDeviceName {
        name: String,
    },
    InspectSync,
    SetSyncRunning {
        running: bool,
    },
    /// Sync now: peer sync keeps running in the background; a configured (optional) Virtual
    /// Device is flushed and caught up. No Virtual Device is not an error.
    SyncNow,
    CreateDeviceInvite,
    JoinVaultWithInvite {
        path: PathBuf,
        invite_token: SecretString,
    },
    /// Feed one camera-decoded QR payload (or pasted invite text) into the join flow.
    InviteScanSubmit {
        payload: SecretBytes,
        /// `true` for text the user pasted (errors are reported); camera frames that are not
        /// invites are ignored silently.
        pasted: bool,
    },
    /// Settings > Sync & Devices **Scan Device Invite** / **Scan LAN Pairing QR** / clipboard
    /// join: start a fresh invite/LAN join session targeting this device's single default vault
    /// path (`join_path` is used as the fallback path if no vault has been opened yet), running
    /// the same join path as onboarding.
    InviteScanBegin {
        join_path: PathBuf,
    },
    /// Abandon the active invite scan (camera closed or Cancel pressed).
    InviteScanCancel,
    /// Internal loopback: phone-side back-channel event.
    InviteScanLink(arxiph_store::invite_transfer::LinkEvent),
    /// Internal loopback: progress of a join from a scanned offline LAN pairing code.
    LanJoinProgress(LanJoinProgress),
    /// Internal loopback: desktop broadcast listener event.
    InviteBroadcast(arxiph_store::invite_transfer::BroadcastEvent),
    /// Desktop: release (`approve`) or refuse the invite key after comparing the SAS.
    ConfirmInviteScan {
        approve: bool,
    },
    /// Desktop: stop the animated invite broadcast and close its back-channel.
    StopInviteBroadcast,
    /// Share this device's master password with the account (Argon2id envelope), then create
    /// the device invite. Sent after [`WorkerEvent::AccountPasswordNeededForInvite`].
    CreateDeviceInviteWithPassword {
        password: SecretString,
    },
    /// Internal loopback: sample a joined device's first-sync progress.
    FirstSyncTick,
    /// Internal loopback: install (`on`, after unlock) or drop (after lock) the display watches.
    SetLiveWatches {
        on: bool,
    },
    /// Internal loopback: attach handles/contacts after onboarding Recovery Kit preparation.
    #[doc(hidden)]
    AttachContacts,
    /// Internal loopback: adopt an already-open recovered `PrivateBase` handle without closing
    /// and reopening it (preserves the approver's live peer address in `SyncService`).
    #[doc(hidden)]
    AdoptRecoveredVault {
        path: PathBuf,
        pb: Arc<privatebase::PrivateBase>,
        vault_name: String,
        profile: VaultProfile,
        client_config: PrivateBaseProjectConfig,
    },
    CreateLanPairingOffer,
    ConfirmLanPairing {
        nonce: [u8; 16],
        approve: bool,
    },
    // Security & Unlock Enrollment (G03 / G11):
    ApplyLockConfig {
        idle_secs: u64,
        enabled: bool,
        lock_on_sleep: bool,
        lock_on_screen_lock: bool,
    },
    SetVaultSecurityLevel {
        target_level: arxiph_crypto::SecurityLevel,
    },
    NotifyPlatformLockSignal {
        signal: PlatformLockSignal,
    },
    TouchActivity,
    ChangeMasterPassword {
        current: SecretString,
        next: SecretString,
    },
    EnrollBiometric {
        current_password: SecretString,
    },
    RemoveBiometric,
    EnrollPasskeyPrf {
        rp_id: String,
        current_password: Option<SecretString>,
    },
    RemoveKeyGate {
        gate_id: String,
    },
    RunPasskeySelfTest {
        rp_id: String,
        credential_id: Vec<u8>,
    },
    // Recovery Center & Backup Restore (G14 + P0):
    RefreshRecoveryCenter,
    ReplaceRecoveryKit {
        current_kit_words: SecretString,
    },
    ExportRecoveryBackup {
        dest_path: PathBuf,
    },
    RestoreFromBackupFile {
        backup_path: PathBuf,
        kit_words: SecretString,
    },
    RemoveRecoveryDevice {
        device_id_hex: String,
        authorizing_kit: Option<SecretString>,
    },
    ObjectToDeviceRemoval {
        request_id_hex: String,
    },
    StartQrRecoveryRequest,
    CancelQrRecoveryRequest,
    ApproveQrRecoveryRequest {
        request_code: String,
    },
    ConfirmQrRecoveryApproval {
        approve: bool,
    },
    // Guided first-run onboarding commands:
    EnrollOnboardingBiometric,
    EnrollOnboardingPasskeyPrf {
        rp_id: String,
    },
    CompleteOnboarding,
    // Paired IPC Clients & Account Erasure (G15 / P2):
    RevokeIpcClient {
        client_id: Uuid,
    },
    FetchServerMetadataReport,
    EraseCloudAccount {
        dry_run: bool,
    },
    /// Grant a scoped, expiring AI agent seat via `ArxiphAgentManager`.
    GrantSeat {
        request: Box<GrantSeatRequest>,
    },
    /// Revoke an existing agent seat.
    RevokeSeat {
        grant_id: String,
        wipe_advisory: bool,
    },
    /// Merge an agent write proposal into the vault.
    MergeProposal {
        proposal_id: String,
    },
    /// Reject an agent write proposal.
    RejectProposal {
        proposal_id: String,
        reason: Option<String>,
    },
    /// Wave 3 feature views command (attachments, Sends, Requests).
    Views(crate::views_state::ViewsCommand),
    /// Wave 4 feature views command (Watchtower, Shared Vaults, Import/Export, Passkeys).
    FeatureViews(crate::feature_views_state::FeatureViewsCommand),
    /// Handles, contacts and share-by-handle command.
    Contacts(crate::contacts_state::ContactsCommand),
    /// Mobile host push wake registration (APNs token from Swift `AppDelegate`).
    RegisterApnsPushWake {
        token_hex: String,
        bundle_id: String,
        sandbox: bool,
    },
    /// Mobile host incoming silent-push wake JSON payload. A suspended vault is reopened (locked)
    /// for the wake and closed again afterwards; `ack` reports whether the wake synced.
    HandlePushWakeJson {
        payload_json: String,
        ack: Option<std::sync::mpsc::SyncSender<bool>>,
    },
    /// Mobile host bounded background catch-up sync (`BGAppRefreshTask`, e.g. 25s budget). A
    /// suspended vault is reopened (locked) for the window and closed again afterwards.
    RunBoundedSync {
        max_ms: u64,
        ack: Option<std::sync::mpsc::SyncSender<bool>>,
    },
    /// Mobile host entering background: lock, stop sync (hub, transports, discovery, blob
    /// bridge), and close the vault database so no SQLite file lock is held while suspended
    /// (iOS `0xdead10cc`). `ack` receives `true` once the database handle is closed.
    Suspend {
        ack: Option<std::sync::mpsc::SyncSender<bool>>,
    },
    /// Mobile host returning to foreground: reopen a suspended vault (sealed, so locked).
    Resume {
        ack: Option<std::sync::mpsc::SyncSender<bool>>,
    },
    /// Opt in (or out) of the synchronizable platform recovery key store (iCloud Keychain /
    /// OS platform key). Off by default; applies to the next vault open.
    SetRecoveryPlatformKeyOptIn {
        enabled: bool,
    },
    /// Restore the user's persisted Pause Sync preference before opening the vault. Off by
    /// default so sync always starts running unless the user explicitly pressed Pause Sync.
    SetSyncPaused {
        paused: bool,
    },
    /// Wave 3 desktop shell command (local IPC server, IPC approval responses, CTAP prompts).
    Desktop(crate::desktop_state::DesktopCommand),
    /// Shut down the background worker cleanly.
    Shutdown,
}

impl fmt::Debug for WorkerCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenVault {
                path,
                vault_name,
                profile,
                client_config: _,
            } => f
                .debug_struct("OpenVault")
                .field("path", path)
                .field("vault_name", vault_name)
                .field("profile", profile)
                .finish(),
            Self::UnlockPassword {
                configure_if_unset, ..
            } => f
                .debug_struct("UnlockPassword")
                .field("password", &REDACTED)
                .field("configure_if_unset", configure_if_unset)
                .finish(),
            Self::UnlockBiometric => f.write_str("UnlockBiometric"),
            Self::UnlockPin { .. } => f.write_str("UnlockPin"),
            Self::EnrollPin { .. } => f.write_str("EnrollPin"),
            Self::RemovePin => f.write_str("RemovePin"),
            Self::UnlockPasskeyPrf { rp_id, attempt } => f
                .debug_struct("UnlockPasskeyPrf")
                .field("rp_id", rp_id)
                .field("attempt", attempt)
                .finish(),
            Self::CompleteUnlock => f.write_str("CompleteUnlock"),
            Self::ConnectVirtualDevice => f.write_str("ConnectVirtualDevice"),
            Self::ResetLockWithRecoveryKit { .. } => f
                .debug_struct("ResetLockWithRecoveryKit")
                .field("kit_words", &REDACTED)
                .finish(),
            Self::PrepareRecoveryKit => f.write_str("PrepareRecoveryKit"),
            Self::ConfirmRecoveryKit { .. } => f
                .debug_struct("ConfirmRecoveryKit")
                .field("answers", &REDACTED)
                .finish(),
            Self::Lock => f.write_str("Lock"),
            Self::RefreshVault => f.write_str("RefreshVault"),
            Self::LoadItem { item_id } => f
                .debug_struct("LoadItem")
                .field("item_id", item_id)
                .finish(),
            Self::SaveItem { item } => f
                .debug_struct("SaveItem")
                .field("item_id", &item.metadata.id)
                .finish(),
            Self::TrashItem { item_id } => f
                .debug_struct("TrashItem")
                .field("item_id", item_id)
                .finish(),
            Self::RestoreItem { item_id } => f
                .debug_struct("RestoreItem")
                .field("item_id", item_id)
                .finish(),
            Self::PurgeItem { item_id } => f
                .debug_struct("PurgeItem")
                .field("item_id", item_id)
                .finish(),
            Self::SetItemFavorite { item_id, favorite } => f
                .debug_struct("SetItemFavorite")
                .field("item_id", item_id)
                .field("favorite", favorite)
                .finish(),
            Self::CopyPrimarySecret { item_id } => f
                .debug_struct("CopyPrimarySecret")
                .field("item_id", item_id)
                .finish(),
            Self::EmptyTrash => f.write_str("EmptyTrash"),
            Self::LoadPasswordHistory { item_id } => f
                .debug_struct("LoadPasswordHistory")
                .field("item_id", item_id)
                .finish(),
            Self::RestorePasswordHistory {
                item_id,
                version_index,
            } => f
                .debug_struct("RestorePasswordHistory")
                .field("item_id", item_id)
                .field("version_index", version_index)
                .finish(),
            Self::CreateFolder { name } => {
                f.debug_struct("CreateFolder").field("name", name).finish()
            }
            Self::RenameFolder { folder_id, name } => f
                .debug_struct("RenameFolder")
                .field("folder_id", folder_id)
                .field("name", name)
                .finish(),
            Self::DeleteFolder { folder_id } => f
                .debug_struct("DeleteFolder")
                .field("folder_id", folder_id)
                .finish(),
            Self::CreateTag { name } => f.debug_struct("CreateTag").field("name", name).finish(),
            Self::DeleteTag { tag_id } => {
                f.debug_struct("DeleteTag").field("tag_id", tag_id).finish()
            }
            Self::DownloadAttachment {
                item_id,
                attachment_id,
                dest_path,
            } => f
                .debug_struct("DownloadAttachment")
                .field("item_id", item_id)
                .field("attachment_id", attachment_id)
                .field("dest_path", dest_path)
                .finish(),
            Self::SetAttachmentPinned { key_ref, pinned } => f
                .debug_struct("SetAttachmentPinned")
                .field("key_ref", key_ref)
                .field("pinned", pinned)
                .finish(),
            Self::WritePrivateFile {
                dest_path, label, ..
            } => f
                .debug_struct("WritePrivateFile")
                .field("dest_path", dest_path)
                .field("label", label)
                .field("bytes", &REDACTED)
                .finish(),
            Self::RefreshSyncStatus => f.write_str("RefreshSyncStatus"),
            Self::SetOwnDeviceName { name } => f
                .debug_struct("SetOwnDeviceName")
                .field("name_chars", &name.chars().count())
                .finish(),
            Self::InspectSync => f.write_str("InspectSync"),
            Self::SetSyncRunning { running } => f
                .debug_struct("SetSyncRunning")
                .field("running", running)
                .finish(),
            Self::SyncNow => f.write_str("SyncNow"),
            Self::CreateDeviceInvite => f.write_str("CreateDeviceInvite"),
            Self::JoinVaultWithInvite { path, .. } => f
                .debug_struct("JoinVaultWithInvite")
                .field("path", path)
                .field("invite_token", &REDACTED)
                .finish(),
            Self::InviteScanSubmit { pasted, .. } => f
                .debug_struct("InviteScanSubmit")
                .field("payload", &REDACTED)
                .field("pasted", pasted)
                .finish(),
            Self::InviteScanBegin { .. } => f.write_str("InviteScanBegin"),
            Self::InviteScanCancel => f.write_str("InviteScanCancel"),
            Self::InviteScanLink(ev) => f.debug_tuple("InviteScanLink").field(ev).finish(),
            Self::LanJoinProgress(p) => f.debug_tuple("LanJoinProgress").field(p).finish(),
            Self::InviteBroadcast(ev) => f.debug_tuple("InviteBroadcast").field(ev).finish(),
            Self::ConfirmInviteScan { approve } => f
                .debug_struct("ConfirmInviteScan")
                .field("approve", approve)
                .finish(),
            Self::StopInviteBroadcast => f.write_str("StopInviteBroadcast"),
            Self::CreateDeviceInviteWithPassword { .. } => {
                f.write_str("CreateDeviceInviteWithPassword")
            }
            Self::FirstSyncTick => f.write_str("FirstSyncTick"),
            Self::SetLiveWatches { on } => {
                f.debug_struct("SetLiveWatches").field("on", on).finish()
            }
            Self::AttachContacts => f.write_str("AttachContacts"),
            Self::AdoptRecoveredVault {
                path,
                vault_name,
                profile,
                ..
            } => f
                .debug_struct("AdoptRecoveredVault")
                .field("path", path)
                .field("vault_name", vault_name)
                .field("profile", profile)
                .finish(),
            Self::CreateLanPairingOffer => f.write_str("CreateLanPairingOffer"),
            Self::ConfirmLanPairing { approve, .. } => f
                .debug_struct("ConfirmLanPairing")
                .field("approve", approve)
                .finish(),
            Self::ApplyLockConfig {
                idle_secs,
                enabled,
                lock_on_sleep,
                lock_on_screen_lock,
            } => f
                .debug_struct("ApplyLockConfig")
                .field("idle_secs", idle_secs)
                .field("enabled", enabled)
                .field("lock_on_sleep", lock_on_sleep)
                .field("lock_on_screen_lock", lock_on_screen_lock)
                .finish(),
            Self::SetVaultSecurityLevel { target_level } => f
                .debug_struct("SetVaultSecurityLevel")
                .field("target_level", target_level)
                .finish(),
            Self::NotifyPlatformLockSignal { signal } => f
                .debug_struct("NotifyPlatformLockSignal")
                .field("signal", signal)
                .finish(),
            Self::TouchActivity => f.write_str("TouchActivity"),
            Self::ChangeMasterPassword { .. } => f
                .debug_struct("ChangeMasterPassword")
                .field("current", &REDACTED)
                .field("next", &REDACTED)
                .finish(),
            Self::EnrollBiometric { .. } => f
                .debug_struct("EnrollBiometric")
                .field("current_password", &REDACTED)
                .finish(),
            Self::RemoveBiometric => f.write_str("RemoveBiometric"),
            Self::EnrollPasskeyPrf { rp_id, .. } => f
                .debug_struct("EnrollPasskeyPrf")
                .field("rp_id", rp_id)
                .finish(),
            Self::RemoveKeyGate { gate_id } => f
                .debug_struct("RemoveKeyGate")
                .field("gate_id", gate_id)
                .finish(),
            Self::RunPasskeySelfTest { rp_id, .. } => f
                .debug_struct("RunPasskeySelfTest")
                .field("rp_id", rp_id)
                .finish(),
            Self::RefreshRecoveryCenter => f.write_str("RefreshRecoveryCenter"),
            Self::ReplaceRecoveryKit { .. } => f
                .debug_struct("ReplaceRecoveryKit")
                .field("current_kit_words", &REDACTED)
                .finish(),
            Self::ExportRecoveryBackup { dest_path } => f
                .debug_struct("ExportRecoveryBackup")
                .field("dest_path", dest_path)
                .finish(),
            Self::RestoreFromBackupFile { backup_path, .. } => f
                .debug_struct("RestoreFromBackupFile")
                .field("backup_path", backup_path)
                .field("kit_words", &REDACTED)
                .finish(),
            Self::RemoveRecoveryDevice { device_id_hex, .. } => f
                .debug_struct("RemoveRecoveryDevice")
                .field("device_id_hex", device_id_hex)
                .finish(),
            Self::ObjectToDeviceRemoval { request_id_hex } => f
                .debug_struct("ObjectToDeviceRemoval")
                .field("request_id_hex", request_id_hex)
                .finish(),
            Self::StartQrRecoveryRequest => f.write_str("StartQrRecoveryRequest"),
            Self::CancelQrRecoveryRequest => f.write_str("CancelQrRecoveryRequest"),
            Self::ApproveQrRecoveryRequest { .. } => f.write_str("ApproveQrRecoveryRequest"),
            Self::ConfirmQrRecoveryApproval { approve } => f
                .debug_struct("ConfirmQrRecoveryApproval")
                .field("approve", approve)
                .finish(),
            Self::EnrollOnboardingBiometric => f.write_str("EnrollOnboardingBiometric"),
            Self::EnrollOnboardingPasskeyPrf { rp_id } => f
                .debug_struct("EnrollOnboardingPasskeyPrf")
                .field("rp_id", rp_id)
                .finish(),
            Self::CompleteOnboarding => f.write_str("CompleteOnboarding"),
            Self::RevokeIpcClient { client_id } => f
                .debug_struct("RevokeIpcClient")
                .field("client_id", client_id)
                .finish(),
            Self::FetchServerMetadataReport => f.write_str("FetchServerMetadataReport"),
            Self::EraseCloudAccount { dry_run } => f
                .debug_struct("EraseCloudAccount")
                .field("dry_run", dry_run)
                .finish(),
            Self::GrantSeat { request } => f
                .debug_struct("GrantSeat")
                .field("label", &request.label)
                .finish(),
            Self::RevokeSeat {
                grant_id,
                wipe_advisory,
            } => f
                .debug_struct("RevokeSeat")
                .field("grant_id", grant_id)
                .field("wipe_advisory", wipe_advisory)
                .finish(),
            Self::MergeProposal { proposal_id } => f
                .debug_struct("MergeProposal")
                .field("proposal_id", proposal_id)
                .finish(),
            Self::RejectProposal {
                proposal_id,
                reason,
            } => f
                .debug_struct("RejectProposal")
                .field("proposal_id", proposal_id)
                .field("reason", reason)
                .finish(),
            Self::RegisterApnsPushWake {
                bundle_id, sandbox, ..
            } => f
                .debug_struct("RegisterApnsPushWake")
                .field("bundle_id", bundle_id)
                .field("sandbox", sandbox)
                .finish(),
            Self::HandlePushWakeJson { .. } => f.write_str("HandlePushWakeJson"),
            Self::RunBoundedSync { max_ms, .. } => f
                .debug_struct("RunBoundedSync")
                .field("max_ms", max_ms)
                .finish(),
            Self::Suspend { .. } => f.write_str("Suspend"),
            Self::Resume { .. } => f.write_str("Resume"),
            Self::SetRecoveryPlatformKeyOptIn { enabled } => f
                .debug_struct("SetRecoveryPlatformKeyOptIn")
                .field("enabled", enabled)
                .finish(),
            Self::SetSyncPaused { paused } => f
                .debug_struct("SetSyncPaused")
                .field("paused", paused)
                .finish(),
            Self::Views(cmd) => f.debug_tuple("Views").field(cmd).finish(),
            Self::FeatureViews(cmd) => f.debug_tuple("W4Views").field(cmd).finish(),
            Self::Contacts(cmd) => f.debug_tuple("Contacts").field(cmd).finish(),
            Self::Desktop(cmd) => f.debug_tuple("Desktop").field(cmd).finish(),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// Asynchronous replies and live-query events sent from the background worker to the UI thread.
#[allow(clippy::large_enum_variant)]
pub enum WorkerEvent {
    /// Vault opened; reports current lock state and available OS unlock adapters.
    VaultOpened {
        vault_name: String,
        is_locked: bool,
        is_first_run: bool,
        onboarding_stage: OnboardingStage,
        parked_updates_count: u64,
        biometric_available: bool,
        biometric_label: String,
        keystore_status: KeystoreBackendStatus,
    },
    /// Vault unlocked and initial snapshot loaded.
    Unlocked(Box<UnlockedVaultSnapshot>),
    /// Vault snapshot refreshed after a write or live Private Base `watch()` update.
    VaultRefreshed(Box<UnlockedVaultSnapshot>),
    /// Vault cryptographic security level updated and item keys re-wrapped.
    VaultSecurityLevelUpdated {
        security_level: arxiph_crypto::SecurityLevel,
        items_rewrapped: usize,
    },
    /// Vault security level change refused until listed seats/devices are re-enrolled.
    VaultSecurityLevelBlocked {
        target_level: arxiph_crypto::SecurityLevel,
        participants: Vec<String>,
    },
    /// Vault transitioned to locked (user action, power signal, or live watch `WatchEvent::Locked`).
    VaultLocked {
        reason: String,
    },
    /// Unlock attempt failed (wrong master password, biometric failure, or rate limit).
    UnlockRejected {
        message: String,
        rate_limited: bool,
    },
    /// The non-password unlock factor was verified (the Touch ID / Face ID / Windows Hello sheet
    /// or the security-key touch returned successfully, or the Recovery Kit reset the lock);
    /// the worker is now unwrapping keys, opening the vault and loading the first snapshot.
    /// The lock screen starts its unlock reveal here, never while the OS prompt is still up.
    UnlockVerified,
    /// Security-key unlock attempt `attempt` ([`WorkerCommand::UnlockPasskeyPrf`]) ended without
    /// unlocking. Superseded attempts never send this.
    PasskeyUnlockFailed {
        attempt: u64,
        failure: crate::desktop::ctap_prompt::PasskeyUnlockFailure,
    },
    /// Single item loaded and decrypted for the detail inspector.
    ItemLoaded(Box<VaultItem>),
    /// Item persisted successfully.
    ItemSaved {
        metadata: ItemMetadata,
    },
    /// Recovery Kit prepared for onboarding display and 3-word confirmation.
    RecoveryKitReady(Box<RecoveryKitArtifact>),
    /// Recovery Kit 3-word confirmation succeeded.
    RecoveryKitConfirmed,
    /// Recovery Kit 3-word confirmation rejected (wrong confirmation words).
    RecoveryKitConfirmRejected {
        message: String,
    },
    /// Biometric unlock enrolled during guided onboarding.
    OnboardingBiometricEnrolled,
    /// Hardware security key (Passkey PRF) enrolled during guided onboarding.
    OnboardingPasskeyEnrolled,
    /// Whether PIN unlock can be offered on the lock screen (enrolled and not exhausted).
    PinUnlockAvailability {
        available: bool,
    },
    /// Whether a biometric unlock gate is enrolled (published on vault open, readable while
    /// locked, and after enroll/remove). `message` is a non-empty user toast after a change.
    BiometricEnrollmentChanged {
        enrolled: bool,
        message: String,
    },
    /// Whether a Passkey PRF (hardware security key) unlock gate is enrolled in stored vault
    /// metadata (published on vault open, readable while locked without touching any HID device).
    PasskeyEnrollmentChanged {
        enrolled: bool,
    },
    /// Biometric enrollment did not complete (scan failed/cancelled or wrong password); nothing
    /// was saved. `message` is short and readable.
    BiometricEnrollmentFailed {
        message: String,
    },
    /// Whether another device already shared the account master password (a joined device then
    /// enters it instead of creating one).
    AccountPasswordStatus {
        shared: bool,
    },
    /// Live first-sync progress of a freshly joined device.
    FirstSyncProgress(arxiph_store::FirstSyncProgress),
    /// The selected item has not fully synced yet (transient; reloaded on the next refresh).
    ItemPendingSync {
        item_id: ItemId,
    },
    /// This device has a master password that was never shared with the account (set before
    /// account-wide passwords existed and unlocked without typing it since): confirm it once
    /// before inviting a device, so the new device uses the same password.
    AccountPasswordNeededForInvite,
    /// Device PIN enrolled (`true`) or removed (`false`).
    PinEnrollmentChanged {
        enrolled: bool,
    },
    /// Recovery Kit reset-lock succeeded; vault is ready to unlock or unlocked.
    RecoveryResetSucceeded,
    /// Agent seat granted successfully; carries invite URL and optional cloud warning.
    SeatGranted(Box<GrantedSeatInvite>),
    /// Agent seat revoked.
    SeatRevoked {
        grant_id: String,
    },
    /// Proposal merged or rejected.
    ProposalResolved {
        proposal_id: String,
        merged: bool,
    },
    /// Primary secret decrypted off-thread and ready to place on the concealed clipboard.
    PrimarySecretCopied {
        label: String,
        value: SecretString,
    },
    /// Historical passwords loaded for `item_id`.
    PasswordHistoryLoaded {
        item_id: ItemId,
        snapshots: Vec<PasswordHistorySnapshot>,
    },
    /// Attachment decrypted and written safely off the UI thread.
    AttachmentDownloaded {
        file_name: String,
        dest_path: PathBuf,
    },
    /// Generic sensitive file (e.g. Recovery Kit PDF or backup) saved atomically off-thread.
    PrivateFileSaved {
        label: String,
        dest_path: PathBuf,
    },
    /// Sync status snapshot refreshed.
    SyncStatusUpdated(Box<VaultSyncSummary>),
    /// Redacted sync inspector JSON loaded.
    SyncInspectorLoaded {
        report_text: String,
    },
    /// Known paired peers refreshed.
    KnownPeersUpdated(Vec<KnownPeerRecord>),
    /// Single-use device enrolment invite generated.
    DeviceInviteCreated {
        invite_token: SecretString,
    },
    /// Animated invite QR stream ready (encoder holds only the encrypted invite).
    InviteBroadcastReady {
        encoder: Arc<arxiph_core::invite_qr::FountainEncoder>,
    },
    /// Live phone status for the desktop invite broadcast.
    InviteBroadcastUpdate(arxiph_store::invite_transfer::BroadcastEvent),
    /// The desktop owner confirmed (`approved`) or rejected the SAS.
    InviteBroadcastConfirmed {
        approved: bool,
    },
    /// Phone-side invite scan progress / SAS / failure.
    InviteScanUpdate(arxiph_store::invite_transfer::ScanStatus),
    /// The phone joined the account from a scanned or pasted invite.
    InviteScanJoined,
    /// A scanned LAN pairing code reached the showing device: show this 6-digit code while the
    /// owner confirms it there.
    LanJoinCode(String),
    /// A master password now protects a vault that previously had no unlock method (joined
    /// device or legacy vault); onboarding is `Complete`.
    MasterPasswordConfigured,
    /// The vault database was closed for background suspension (`closed == false` when another
    /// handle still held it and only sync could be stopped).
    VaultSuspended {
        closed: bool,
    },
    /// The invite scan was cancelled (camera closed or Cancel pressed).
    InviteScanCancelled,
    /// Offline LAN pairing offer generated.
    LanPairingOfferCreated(Box<LanPairingOffer>),
    /// Pending LAN pairing confirmation requests refreshed.
    LanPairingConfirmationsUpdated(Vec<PendingPairingConfirmation>),
    /// Park-while-locked envelope count refreshed.
    ParkStatusUpdated {
        parked_updates: u64,
    },
    /// Recovery Center state refreshed.
    RecoveryCenterUpdated {
        status: Box<RecoveryStatus>,
        devices: Vec<RecoveryDevice>,
        factors: Vec<RecoveryFactorInfo>,
        key_gates: Vec<KeyGateSummary>,
    },
    /// A "Sync now" finished: `Ok(unix secs)` or a readable error.
    SyncNowFinished(Result<u64, String>),
    /// Private Base published a new recovery status (`recovery().subscribe`): kit saved or
    /// confirmed, kit available on this device, factors or devices changed.
    RecoveryStatusChanged(Box<RecoveryStatus>),
    /// QR recovery request / SAS comparison words ready.
    QrApprovalChallenge {
        request_code: String,
        sas_words: [String; 4],
    },
    /// QR recovery completed and enrolled the new device.
    QrRecoveryCompleted {
        device_id_hex: String,
    },
    /// Live AI agent write proposal arrived from Private Base.
    AgentProposalArrived {
        proposal_id: String,
        seat_label: String,
    },
    /// Active paired local IPC clients list updated.
    PairedIpcClientsUpdated(Vec<(Uuid, String)>),
    /// Blind Art. 15 server metadata report loaded.
    ServerMetadataReportLoaded {
        summary: String,
    },
    /// Account erasure dry-run or execution outcome.
    AccountErasureOutcome {
        dry_run: bool,
        summary: String,
        receipt_json: Option<String>,
    },
    /// Wave 3 feature views event (attachments, Sends, Requests).
    Views(crate::views_state::ViewsEvent),
    /// Wave 4 feature views event (Watchtower, Shared Vaults, Import/Export, Passkeys).
    FeatureViews(crate::feature_views_state::FeatureViewsEvent),
    /// Handles, contacts and share-by-handle event.
    Contacts(crate::contacts_state::ContactsEvent),
    /// Mobile host camera scan decoded a QR payload; the UI thread routes it to contacts (add
    /// contact, verify) when contacts expects a scan, else to the device-invite scanner.
    ScannedPayload {
        payload: SecretBytes,
    },
    /// Wave 3 desktop shell event (IPC server, IPC approval modal, CTAP prompts, tray).
    Desktop(crate::desktop_state::DesktopEvent),
    /// Device names as Private Base stores them now (after a rename, a sync status or recovery
    /// center refresh).
    DeviceNamesUpdated(arxiph_store::DeviceNames),
    /// This device's rename was stored (`None`: the name was cleared).
    OwnDeviceNameSaved {
        name: Option<String>,
    },
    /// Non-fatal status or error message to surface in a toast/banner (never contains secrets).
    /// A displayed surface other than the vault snapshot changed (locally or by sync); the UI
    /// reloads it when it is on screen.
    LiveSurfaceChanged(LiveSurface),
    Error {
        message: String,
    },
}

impl fmt::Debug for WorkerEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultOpened {
                vault_name,
                is_locked,
                is_first_run,
                onboarding_stage,
                parked_updates_count,
                biometric_available,
                biometric_label,
                keystore_status,
            } => f
                .debug_struct("VaultOpened")
                .field("vault_name", vault_name)
                .field("is_locked", is_locked)
                .field("is_first_run", is_first_run)
                .field("onboarding_stage", onboarding_stage)
                .field("parked_updates_count", parked_updates_count)
                .field("biometric_available", biometric_available)
                .field("biometric_label", biometric_label)
                .field("keystore_status", keystore_status)
                .finish(),
            Self::Unlocked(snap) => f.debug_tuple("Unlocked").field(snap).finish(),
            Self::VaultRefreshed(snap) => f.debug_tuple("VaultRefreshed").field(snap).finish(),
            Self::VaultSecurityLevelUpdated {
                security_level,
                items_rewrapped,
            } => f
                .debug_struct("VaultSecurityLevelUpdated")
                .field("security_level", security_level)
                .field("items_rewrapped", items_rewrapped)
                .finish(),
            Self::VaultSecurityLevelBlocked {
                target_level,
                participants,
            } => f
                .debug_struct("VaultSecurityLevelBlocked")
                .field("target_level", target_level)
                .field("participants", &participants.len())
                .finish(),
            Self::VaultLocked { reason } => f
                .debug_struct("VaultLocked")
                .field("reason", reason)
                .finish(),
            Self::UnlockRejected {
                message,
                rate_limited,
            } => f
                .debug_struct("UnlockRejected")
                .field("message", message)
                .field("rate_limited", rate_limited)
                .finish(),
            Self::UnlockVerified => f.write_str("UnlockVerified"),
            Self::PasskeyUnlockFailed { attempt, failure } => f
                .debug_struct("PasskeyUnlockFailed")
                .field("attempt", attempt)
                .field("failure", failure)
                .finish(),
            Self::ItemLoaded(item) => f
                .debug_struct("ItemLoaded")
                .field("item_id", &item.metadata.id)
                .finish(),
            Self::ItemSaved { metadata } => f
                .debug_struct("ItemSaved")
                .field("item_id", &metadata.id)
                .finish(),
            Self::RecoveryKitReady(artifact) => f
                .debug_struct("RecoveryKitReady")
                .field("fingerprint", &artifact.fingerprint)
                .field("words", &REDACTED)
                .finish(),
            Self::RecoveryKitConfirmed => f.write_str("RecoveryKitConfirmed"),
            Self::RecoveryKitConfirmRejected { message } => f
                .debug_struct("RecoveryKitConfirmRejected")
                .field("message", message)
                .finish(),
            Self::OnboardingBiometricEnrolled => f.write_str("OnboardingBiometricEnrolled"),
            Self::OnboardingPasskeyEnrolled => f.write_str("OnboardingPasskeyEnrolled"),
            Self::AccountPasswordStatus { shared } => f
                .debug_struct("AccountPasswordStatus")
                .field("shared", shared)
                .finish(),
            Self::FirstSyncProgress(p) => f.debug_tuple("FirstSyncProgress").field(p).finish(),
            Self::ItemPendingSync { item_id } => f
                .debug_struct("ItemPendingSync")
                .field("item_id", item_id)
                .finish(),
            Self::AccountPasswordNeededForInvite => f.write_str("AccountPasswordNeededForInvite"),
            Self::PinUnlockAvailability { available } => f
                .debug_struct("PinUnlockAvailability")
                .field("available", available)
                .finish(),
            Self::BiometricEnrollmentChanged { enrolled, .. } => f
                .debug_struct("BiometricEnrollmentChanged")
                .field("enrolled", enrolled)
                .finish_non_exhaustive(),
            Self::PasskeyEnrollmentChanged { enrolled } => f
                .debug_struct("PasskeyEnrollmentChanged")
                .field("enrolled", enrolled)
                .finish(),
            Self::BiometricEnrollmentFailed { message } => f
                .debug_struct("BiometricEnrollmentFailed")
                .field("message", message)
                .finish(),
            Self::PinEnrollmentChanged { enrolled } => f
                .debug_struct("PinEnrollmentChanged")
                .field("enrolled", enrolled)
                .finish(),
            Self::RecoveryResetSucceeded => f.write_str("RecoveryResetSucceeded"),
            Self::SeatGranted(invite) => f
                .debug_struct("SeatGranted")
                .field("grant_id", &invite.grant.grant_id)
                .field("invite_url", &REDACTED)
                .finish(),
            Self::SeatRevoked { grant_id } => f
                .debug_struct("SeatRevoked")
                .field("grant_id", grant_id)
                .finish(),
            Self::ProposalResolved {
                proposal_id,
                merged,
            } => f
                .debug_struct("ProposalResolved")
                .field("proposal_id", proposal_id)
                .field("merged", merged)
                .finish(),
            Self::PrimarySecretCopied { label, .. } => f
                .debug_struct("PrimarySecretCopied")
                .field("label", label)
                .field("value", &REDACTED)
                .finish(),
            Self::PasswordHistoryLoaded { item_id, snapshots } => f
                .debug_struct("PasswordHistoryLoaded")
                .field("item_id", item_id)
                .field("count", &snapshots.len())
                .finish(),
            Self::AttachmentDownloaded {
                file_name,
                dest_path,
            } => f
                .debug_struct("AttachmentDownloaded")
                .field("file_name", file_name)
                .field("dest_path", dest_path)
                .finish(),
            Self::PrivateFileSaved { label, dest_path } => f
                .debug_struct("PrivateFileSaved")
                .field("label", label)
                .field("dest_path", dest_path)
                .finish(),
            Self::SyncStatusUpdated(summary) => {
                f.debug_tuple("SyncStatusUpdated").field(summary).finish()
            }
            Self::SyncInspectorLoaded { report_text } => f
                .debug_struct("SyncInspectorLoaded")
                .field("bytes", &report_text.len())
                .finish(),
            Self::KnownPeersUpdated(peers) => f
                .debug_struct("KnownPeersUpdated")
                .field("count", &peers.len())
                .finish(),
            Self::DeviceInviteCreated { .. } => f
                .debug_struct("DeviceInviteCreated")
                .field("invite_token", &REDACTED)
                .finish(),
            Self::InviteBroadcastReady { encoder } => f
                .debug_struct("InviteBroadcastReady")
                .field("encoder", encoder)
                .finish(),
            Self::InviteBroadcastUpdate(ev) => {
                f.debug_tuple("InviteBroadcastUpdate").field(ev).finish()
            }
            Self::InviteBroadcastConfirmed { approved } => f
                .debug_struct("InviteBroadcastConfirmed")
                .field("approved", approved)
                .finish(),
            Self::InviteScanUpdate(status) => {
                f.debug_tuple("InviteScanUpdate").field(status).finish()
            }
            Self::InviteScanJoined => f.write_str("InviteScanJoined"),
            Self::LanJoinCode(_) => f.write_str("LanJoinCode(..)"),
            Self::MasterPasswordConfigured => f.write_str("MasterPasswordConfigured"),
            Self::VaultSuspended { closed } => f
                .debug_struct("VaultSuspended")
                .field("closed", closed)
                .finish(),
            Self::InviteScanCancelled => f.write_str("InviteScanCancelled"),
            Self::LanPairingOfferCreated(_) => f.write_str("LanPairingOfferCreated(..)"),
            Self::LanPairingConfirmationsUpdated(list) => f
                .debug_struct("LanPairingConfirmationsUpdated")
                .field("count", &list.len())
                .finish(),
            Self::ParkStatusUpdated { parked_updates } => f
                .debug_struct("ParkStatusUpdated")
                .field("parked_updates", parked_updates)
                .finish(),
            Self::SyncNowFinished(result) => f
                .debug_tuple("SyncNowFinished")
                .field(&result.is_ok())
                .finish(),
            Self::RecoveryStatusChanged(status) => f
                .debug_struct("RecoveryStatusChanged")
                .field("kit_saved", &status.kit_saved)
                .field("kit_available_here", &status.kit_available_here)
                .finish(),
            Self::RecoveryCenterUpdated {
                devices,
                factors,
                key_gates,
                ..
            } => f
                .debug_struct("RecoveryCenterUpdated")
                .field("devices", &devices.len())
                .field("factors", &factors.len())
                .field("key_gates", &key_gates.len())
                .finish(),
            Self::QrApprovalChallenge { sas_words, .. } => f
                .debug_struct("QrApprovalChallenge")
                .field("sas_words", sas_words)
                .finish(),
            Self::QrRecoveryCompleted { device_id_hex } => f
                .debug_struct("QrRecoveryCompleted")
                .field("device_id_hex", device_id_hex)
                .finish(),
            Self::AgentProposalArrived {
                proposal_id,
                seat_label,
            } => f
                .debug_struct("AgentProposalArrived")
                .field("proposal_id", proposal_id)
                .field("seat_label", seat_label)
                .finish(),
            Self::PairedIpcClientsUpdated(clients) => f
                .debug_struct("PairedIpcClientsUpdated")
                .field("count", &clients.len())
                .finish(),
            Self::ServerMetadataReportLoaded { summary } => f
                .debug_struct("ServerMetadataReportLoaded")
                .field("summary", summary)
                .finish(),
            Self::AccountErasureOutcome {
                dry_run, summary, ..
            } => f
                .debug_struct("AccountErasureOutcome")
                .field("dry_run", dry_run)
                .field("summary", summary)
                .finish(),
            Self::Views(ev) => f.debug_tuple("Views").field(ev).finish(),
            Self::FeatureViews(ev) => f.debug_tuple("W4Views").field(ev).finish(),
            Self::Contacts(ev) => f.debug_tuple("Contacts").field(ev).finish(),
            Self::ScannedPayload { .. } => f
                .debug_struct("ScannedPayload")
                .field("payload", &REDACTED)
                .finish(),
            Self::Desktop(ev) => f.debug_tuple("Desktop").field(ev).finish(),
            Self::DeviceNamesUpdated(names) => f
                .debug_tuple("DeviceNamesUpdated")
                .field(&names.by_device.len())
                .finish(),
            Self::OwnDeviceNameSaved { name } => f
                .debug_struct("OwnDeviceNameSaved")
                .field("named", &name.is_some())
                .finish(),
            Self::LiveSurfaceChanged(surface) => {
                f.debug_tuple("LiveSurfaceChanged").field(surface).finish()
            }
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

thread_local! {
    /// `true` only on the dedicated `arxiph-vault-worker` thread (set once at spawn).
    static ON_VAULT_WORKER_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `true` when called on the dedicated vault worker thread spawned by
/// [`VaultWorkerHandle::spawn_with_keystore`] (and the tasks its runtime runs).
#[must_use]
pub fn on_vault_worker_thread() -> bool {
    ON_VAULT_WORKER_THREAD.get()
}

/// Debug-build guard for blocking unlock work (biometric / keychain calls, key unwrap, KDF,
/// SQLCipher open, engine start, first snapshot): it must run on the vault worker thread so the
/// Rune UI thread keeps drawing the unlock animation.
#[track_caller]
fn debug_assert_vault_worker_thread(what: &str) {
    debug_assert!(
        on_vault_worker_thread(),
        "{what} must run on the arxiph-vault-worker thread, never the UI thread"
    );
}

/// Thread-safe event mailbox shared between the background worker and `AppSpec::poll`.
#[derive(Clone, Default)]
pub struct WorkerInbox {
    events: Arc<Mutex<VecDeque<WorkerEvent>>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl fmt::Debug for WorkerInbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self.events.lock().map(|q| q.len()).unwrap_or(0);
        f.debug_struct("WorkerInbox")
            .field("pending", &pending)
            .finish()
    }
}

impl WorkerInbox {
    /// Create a fresh empty mailbox.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach or replace the Rune UI waker from `AppSpec::setup`.
    pub fn set_waker(&self, waker: Waker) {
        let old = {
            let Ok(mut slot) = self.waker.lock() else {
                return;
            };
            slot.replace(waker)
        };
        drop(old);
    }

    /// Push a worker event and wake the UI thread immediately.
    pub fn push(&self, event: WorkerEvent) {
        {
            let Ok(mut queue) = self.events.lock() else {
                return;
            };
            queue.push_back(event);
        }
        let wake_fn = {
            let Ok(slot) = self.waker.lock() else {
                return;
            };
            slot.clone()
        };
        if let Some(wake) = wake_fn {
            wake();
        }
    }

    /// Drain all pending worker events into `out`, returning whether any were drained.
    pub fn drain_into(&self, out: &mut Vec<WorkerEvent>) -> bool {
        let mut drained = VecDeque::new();
        {
            let Ok(mut queue) = self.events.lock() else {
                return false;
            };
            if queue.is_empty() {
                return false;
            }
            std::mem::swap(&mut *queue, &mut drained);
        }
        out.extend(drained);
        true
    }
}

/// Handle held by `AppState` to submit non-blocking commands to the background vault worker.
#[derive(Clone)]
pub struct VaultWorkerHandle {
    tx: mpsc::UnboundedSender<WorkerCommand>,
    /// Priority lane for [`WorkerCommand::Suspend`]: the worker drains it before the ordinary
    /// queue, so a backgrounding app never waits behind queued refreshes and view loads.
    urgent_tx: mpsc::UnboundedSender<WorkerCommand>,
    /// The worker's currently open vault (mirrors `WorkerState::shared_vault`), used to lock it
    /// from the caller's thread the moment a suspend is requested.
    open_vault: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
    inbox: WorkerInbox,
    /// True for hermetic in-memory / stub-channel test workers so live host OS HID idle time
    /// (e.g. an unattended CI runner) does not auto-lock headless test sessions.
    skip_os_idle_poll: bool,
}

impl fmt::Debug for VaultWorkerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWorkerHandle")
            .field("closed", &self.tx.is_closed())
            .field("inbox", &self.inbox)
            .finish()
    }
}

impl VaultWorkerHandle {
    /// Spawn a dedicated background Tokio worker thread attached to `inbox`.
    pub fn spawn(inbox: WorkerInbox) -> Result<Self, std::io::Error> {
        Self::spawn_with_keystore(inbox, keystore_selection_from_env())
    }

    /// Spawn a dedicated background Tokio worker thread using an explicit [`KeystoreSelection`]
    /// (used by hermetic tests with [`KeystoreSelection::InMemory`] so they never touch the host
    /// OS keychain).
    pub fn spawn_with_keystore(
        inbox: WorkerInbox,
        keystore_selection: KeystoreSelection,
    ) -> Result<Self, std::io::Error> {
        let skip_os_idle_poll = matches!(keystore_selection, KeystoreSelection::Memory);
        let (tx, rx) = mpsc::unbounded_channel();
        let (urgent_tx, urgent_rx) = mpsc::unbounded_channel();
        let open_vault: Arc<RwLock<Option<Arc<ArxiphVault>>>> = Arc::new(RwLock::new(None));
        let worker_open_vault = Arc::clone(&open_vault);
        let worker_inbox = inbox.clone();
        let cmd_loopback = tx.clone();

        std::thread::Builder::new()
            .name("arxiph-vault-worker".to_owned())
            // Apple mobile platforms default secondary pthreads to 512 KiB; post-quantum
            // ML-DSA-65 / X-Wing + Recovery Kit / async state machines need ample headroom.
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                ON_VAULT_WORKER_THREAD.set(true);
                let rt = {
                    #[cfg(any(target_os = "ios", target_os = "android"))]
                    let mut builder = tokio::runtime::Builder::new_current_thread();
                    #[cfg(not(any(target_os = "ios", target_os = "android")))]
                    let mut builder = {
                        // Keep `iroh` QUIC transport and `SyncService` tasks responsive while
                        // `run_worker_loop` executes synchronous SQLite DDL or Argon2id KDF.
                        let mut b = tokio::runtime::Builder::new_multi_thread();
                        b.worker_threads(2)
                            .thread_name("arxiph-vault-io")
                            .thread_stack_size(8 * 1024 * 1024);
                        b
                    };
                    match builder.enable_all().build() {
                        Ok(rt) => rt,
                        Err(err) => {
                            worker_inbox.push(WorkerEvent::Error {
                                message: format!("failed to start vault worker runtime: {err}"),
                            });
                            return;
                        }
                    }
                };
                rt.block_on(run_worker_loop(
                    WorkerChannels {
                        rx,
                        urgent_rx,
                        cmd_tx: cmd_loopback,
                        shared_vault: worker_open_vault,
                    },
                    worker_inbox,
                    keystore_selection,
                ));
            })?;

        Ok(Self {
            tx,
            urgent_tx,
            open_vault,
            inbox,
            skip_os_idle_poll,
        })
    }

    /// Enqueue a command for off-UI-thread execution.
    ///
    /// [`WorkerCommand::Suspend`] pre-empts everything else: the open vault is locked right
    /// here on the caller's thread, so a long `load_snapshot` / item scan running on the worker
    /// fails fast at its next store read (`StoreError::Locked`), and the command goes through
    /// the priority lane the worker drains first. iOS kills an app that is suspended while
    /// the vault database is still open in the App Group container (`0xdead10cc`).
    pub fn send(&self, cmd: WorkerCommand) -> bool {
        if matches!(cmd, WorkerCommand::Suspend { .. }) {
            self.lock_open_vault_for_suspend();
            return self.urgent_tx.send(cmd).is_ok();
        }
        if matches!(cmd, WorkerCommand::PrepareRecoveryKit) {
            return self.urgent_tx.send(cmd).is_ok();
        }
        self.tx.send(cmd).is_ok()
    }

    fn lock_open_vault_for_suspend(&self) {
        let vault = self
            .open_vault
            .read()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(vault) = vault
            && !vault.is_locked()
            && let Err(err) = vault.lock()
            && !matches!(err, StoreError::UnlockMethodNotConfigured)
        {
            tracing::warn!(error = %err, "failed to pre-lock the vault for suspension");
        }
    }

    /// Access the shared worker event inbox.
    #[must_use]
    pub fn inbox(&self) -> &WorkerInbox {
        &self.inbox
    }

    /// Construct a handle backed by an explicit command channel (used by integration tests to
    /// assert exact dispatched [`WorkerCommand`] payloads without mocking UI logic).
    #[must_use]
    pub fn with_command_channel(
        tx: mpsc::UnboundedSender<WorkerCommand>,
        inbox: WorkerInbox,
    ) -> Self {
        Self {
            urgent_tx: tx.clone(),
            tx,
            open_vault: Arc::new(RwLock::new(None)),
            inbox,
            skip_os_idle_poll: true,
        }
    }

    /// Whether desktop auto-lock should skip polling host OS HID idle time for this worker
    /// (true for hermetic in-memory keystore workers and stub command-channel test workers).
    #[must_use]
    pub(crate) fn skips_os_idle_poll(&self) -> bool {
        self.skip_os_idle_poll
    }

    /// The vault this worker currently has open (integration tests seed and inspect data
    /// through it; the UI never touches the vault directly).
    #[doc(hidden)]
    #[must_use]
    pub fn open_vault_handle(&self) -> Option<Arc<ArxiphVault>> {
        self.open_vault.read().ok().and_then(|slot| slot.clone())
    }

    /// Returns `true` once the background worker loop has exited and closed its command channel.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

/// Return current wall-clock Unix milliseconds (used strictly inside the background worker).
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Human-friendly label for the active OS biometric provider.
#[must_use]
pub fn biometric_platform_label(adapters: &DesktopAdapterBundle) -> String {
    if let Some(custom) = crate::mobile_bridge::biometric_label_override()
        && !custom.trim().is_empty()
    {
        return custom;
    }
    use privatebase::BiometricPlatformKind;
    match adapters.biometric.platform_kind() {
        BiometricPlatformKind::MacOsTouchId => "Touch ID".to_owned(),
        BiometricPlatformKind::IosFaceIdOrTouchId => "Face ID / Touch ID".to_owned(),
        BiometricPlatformKind::WindowsHello => "Windows Hello".to_owned(),
        BiometricPlatformKind::AndroidBiometricPrompt => "Biometric".to_owned(),
        BiometricPlatformKind::BrowserWebAuthnPasskey => "Passkey".to_owned(),
        BiometricPlatformKind::TestDouble => "Biometric".to_owned(),
        BiometricPlatformKind::UnsupportedLinux => "Biometric (Unavailable)".to_owned(),
    }
}

struct WorkerState {
    vault: Option<Arc<ArxiphVault>>,
    vault_path: Option<PathBuf>,
    vault_profile: VaultProfile,
    shared_vault: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
    vault_name: String,
    keystore_selection: KeystoreSelection,
    pin_keystore: Arc<dyn privatebase::Keystore>,
    adapters: DesktopAdapterBundle,
    pending_recovery_kit: Option<privatebase::RecoveryKit>,
    pending_qr_approval: Option<PendingApproval>,
    qr_request_task: Option<tokio::task::JoinHandle<()>>,
    onboarding_stage: OnboardingStage,
    onboarding_session_password: Option<SecretString>,
    pending_import_bytes: Option<SecretBytes>,
    /// Private Base watches keeping every displayed surface live; held only while unlocked.
    display_watches: Vec<(LiveSurface, privatebase::WatchGuard)>,
    blob_subscription: Option<BlobSubscription>,
    agent_event_sub_id: Option<u64>,
    /// Live recovery status (kit saved / available here) while unlocked.
    recovery_status_sub: Option<RecoveryStatusSubscription>,
    /// Live park-while-locked and background-drain counter updates.
    park_status_sub: Option<ParkStatusSubscription>,
    contacts: crate::contacts_worker::ContactsWorkerState,
    /// `true` when post-unlock `attach_contacts` was deferred during onboarding Step 3 -> Step 4
    /// so `PrepareRecoveryKit` runs immediately without waiting on contacts/handles DDL.
    contacts_attach_pending: bool,
    change_task: Option<tokio::task::JoinHandle<()>>,
    watchtower: WatchtowerEngine,
    client_config: PrivateBaseProjectConfig,
    refresh_pending: Arc<AtomicBool>,
    ipc_approvals: Arc<crate::desktop::ipc_server::IpcApprovalBridge>,
    ipc_server: Option<crate::desktop::ipc_server::IpcServerHandle>,
    ssh_agent: Option<crate::desktop::ssh_agent::DesktopSshAgentHandle>,
    mcp_server: Option<crate::desktop::mcp_server::DesktopMcpServerHandle>,
    agent_proxy: Option<crate::desktop::agent_proxy::DesktopAgentProxyRuntime>,
    ctap_bridge: Arc<crate::desktop::ctap_prompt::CtapPromptBridge>,
    /// Desktop: active animated invite broadcast + back-channel listener.
    invite_broadcast: Option<arxiph_store::invite_transfer::InviteBroadcast>,
    /// Phone: active camera / paste invite scan.
    invite_scan: Option<arxiph_store::invite_transfer::InviteScanSession>,
    /// Last scan status pushed to the UI (suppresses duplicate camera-frame updates).
    last_scan_status: Option<arxiph_store::invite_transfer::ScanStatus>,
    /// Settings scan ([`WorkerCommand::InviteScanBegin`]): the verified invite joins here.
    invite_scan_join_path: Option<PathBuf>,
    /// Join from a scanned offline LAN pairing code, waiting on the showing device.
    lan_join: Option<lan_join::LanJoinTask>,
    /// The vault was closed by [`WorkerCommand::Suspend`] and reopens on `Resume`.
    suspended: bool,
    /// Owner opted in to the synchronizable platform recovery key store (default off).
    recovery_platform_key_opt_in: bool,
    /// User explicitly paused Private Base sync (`Pause Sync` control). Default `false`; never
    /// set by lock, background suspend, or teardown.
    sync_paused: bool,
    /// Background watcher waiting for Private Base's async `after_reopen` sync startup after
    /// unlock so the UI refreshes from "Syncing…" to live status without blocking unlock.
    sync_ready_task: Option<tokio::task::JoinHandle<()>>,
    /// New account password typed on the lock screen before this device adopted it (kept only
    /// until the previous local password is entered once).
    pending_account_password: Option<SecretString>,
    /// Previous local password, held only while the lock screen asks for the new account
    /// password changed on another device.
    pending_previous_password: Option<SecretString>,
    /// Loopback to this worker (timers and background tasks send internal commands).
    loopback: mpsc::UnboundedSender<WorkerCommand>,
    /// First-sync watch of a freshly joined device (see [`start_first_sync_watch`]).
    first_sync: Option<FirstSyncWatch>,
    /// Master password created on a joined device before its first sync confirmed whether the
    /// account already has one. Not published; resolved by [`resolve_provisional_password`].
    provisional_account_password: Option<SecretString>,
    /// BLAKE3 digest of the synced account password envelope already verified against this
    /// device's master password in this session, avoiding a duplicate Argon2id KDF on repeat
    /// unlocks while the envelope is unchanged.
    verified_account_envelope_hash: Option<[u8; 32]>,
}

/// Ticker state for a joined device's first sync.
struct FirstSyncWatch {
    stop: Arc<AtomicBool>,
    last: Option<arxiph_store::FirstSyncProgress>,
    caught_up: bool,
    /// This device joined an existing account (so at least the inviting device exists).
    joined: bool,
}

impl Drop for FirstSyncWatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// User-facing text for a refused folder create/rename (validation text is already plain).
fn folder_error_message(action: &str, err: &StoreError) -> String {
    match err {
        StoreError::Validation(reason) => reason.clone(),
        other => format!("Could not {action} the folder: {other}"),
    }
}

fn schedule_refresh(cmd_tx: &mpsc::UnboundedSender<WorkerCommand>, refresh_pending: &AtomicBool) {
    if !refresh_pending.swap(true, Ordering::AcqRel) {
        let _ = cmd_tx.send(WorkerCommand::RefreshVault);
    }
}

/// Command channels and the open-vault slot shared between [`VaultWorkerHandle`] and the loop.
struct WorkerChannels {
    rx: mpsc::UnboundedReceiver<WorkerCommand>,
    urgent_rx: mpsc::UnboundedReceiver<WorkerCommand>,
    cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    shared_vault: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
}

async fn run_worker_loop(
    channels: WorkerChannels,
    inbox: WorkerInbox,
    keystore_selection: KeystoreSelection,
) {
    let WorkerChannels {
        mut rx,
        mut urgent_rx,
        cmd_tx,
        shared_vault,
    } = channels;
    let adapters = crate::mobile_bridge::mobile_adapter_bundle().unwrap_or_else(|| {
        desktop_adapters_for_selection(ARXIPH_SERVICE_NAME, None, keystore_selection.clone())
    });
    let pin_keystore = resolve_pin_keystore(&keystore_selection);
    let mut state = WorkerState {
        vault: None,
        vault_path: None,
        vault_profile: VaultProfile::Desktop,
        shared_vault,
        vault_name: "Personal Vault".to_owned(),
        keystore_selection,
        pin_keystore,
        adapters,
        pending_recovery_kit: None,
        pending_qr_approval: None,
        qr_request_task: None,
        onboarding_stage: OnboardingStage::NotStarted,
        onboarding_session_password: None,
        pending_import_bytes: None,
        display_watches: Vec::new(),
        blob_subscription: None,
        agent_event_sub_id: None,
        recovery_status_sub: None,
        park_status_sub: None,
        contacts: crate::contacts_worker::ContactsWorkerState::default(),
        contacts_attach_pending: false,
        change_task: None,
        watchtower: WatchtowerEngine::new(),
        client_config: PrivateBaseProjectConfig::default(),
        refresh_pending: Arc::new(AtomicBool::new(false)),
        ipc_approvals: Arc::new(crate::desktop::ipc_server::IpcApprovalBridge::new()),
        ipc_server: None,
        ssh_agent: None,
        mcp_server: None,
        agent_proxy: None,
        ctap_bridge: Arc::new(crate::desktop::ctap_prompt::CtapPromptBridge::new(
            inbox.clone(),
        )),
        invite_broadcast: None,
        invite_scan: None,
        last_scan_status: None,
        invite_scan_join_path: None,
        lan_join: None,
        suspended: false,
        recovery_platform_key_opt_in: false,
        sync_paused: false,
        sync_ready_task: None,
        pending_account_password: None,
        pending_previous_password: None,
        loopback: cmd_tx.clone(),
        first_sync: None,
        provisional_account_password: None,
        verified_account_envelope_hash: None,
    };

    loop {
        // `biased`: a pending suspend always runs before the next ordinary command.
        let cmd = tokio::select! {
            biased;
            Some(cmd) = urgent_rx.recv() => cmd,
            cmd = rx.recv() => match cmd {
                Some(cmd) => cmd,
                None => break,
            },
        };
        match cmd {
            WorkerCommand::Shutdown => {
                state.ctap_bridge.cancel_all();
                #[cfg(not(target_os = "ios"))]
                {
                    if let Some(mut srv) = state.ipc_server.take() {
                        srv.stop(&inbox);
                    }
                    if let Some(mut ssh) = state.ssh_agent.take() {
                        ssh.stop(&inbox);
                    }
                    if let Some(mcp) = state.mcp_server.take() {
                        mcp.stop(&inbox).await;
                    }
                    if let Some(proxy) = state.agent_proxy.take() {
                        proxy.stop(&inbox);
                    }
                }
                #[cfg(target_os = "ios")]
                {
                    state.ipc_server = None;
                    state.ssh_agent = None;
                    state.mcp_server = None;
                    state.agent_proxy = None;
                }
                release_vault_bindings(&mut state).await;
                if let Ok(mut slot) = state.shared_vault.write() {
                    *slot = None;
                }
                if let Some(arc_vault) = state.vault.take()
                    && let Ok(v) = Arc::try_unwrap(arc_vault)
                {
                    v.close().await;
                }
                break;
            }
            WorkerCommand::OpenVault {
                path,
                vault_name,
                profile,
                client_config,
            } => {
                state.client_config = client_config;
                // The configured local vault path is known from here on, even if opening the
                // file fails: device-approval recovery, backup restore, and invite joins create
                // the vault at this path and must never depend on a successful first open.
                state.vault_path = Some(path.clone());
                handle_open_vault(&mut state, path, vault_name, profile, &cmd_tx, &inbox).await;
            }
            WorkerCommand::UnlockPassword {
                password,
                configure_if_unset,
            } => {
                handle_unlock_password(&mut state, &password, configure_if_unset, &cmd_tx, &inbox)
                    .await;
            }
            WorkerCommand::UnlockBiometric => {
                handle_unlock_biometric(&mut state, &cmd_tx, &inbox).await;
            }
            WorkerCommand::UnlockPasskeyPrf { rp_id, attempt } => {
                let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
                    inbox.push(WorkerEvent::PasskeyUnlockFailed {
                        attempt,
                        failure: crate::desktop::ctap_prompt::PasskeyUnlockFailure::Failed(
                            "No vault database is open.".to_owned(),
                        ),
                    });
                    continue;
                };
                // Supersede any older ceremony first: its pending PIN / account prompt is
                // cancelled now, so it frees the single CTAP HID thread for this one.
                state.ctap_bridge.begin_attempt(attempt);
                // Spawn onto its own task so `run_worker_loop` stays responsive to
                // `DesktopCommand::{SubmitCtapPin, SelectCtapAccount, CancelCtapPrompt}`!
                let bridge = Arc::clone(&state.ctap_bridge);
                let task_inbox = inbox.clone();
                let loopback = cmd_tx.clone();
                tokio::spawn(async move {
                    use crate::desktop::ctap_prompt::PasskeyUnlockOutcome;
                    match crate::desktop::ctap_prompt::run_passkey_prf_unlock(
                        vault, bridge, rp_id, attempt,
                    )
                    .await
                    {
                        // The worker loop owns the listeners and the contacts state; finishing
                        // there gives this unlock the same steps as password, Touch ID and PIN
                        // (it once skipped Private Base sign-in and handles entirely).
                        PasskeyUnlockOutcome::Unlocked => {
                            task_inbox.push(WorkerEvent::UnlockVerified);
                            let _ = loopback.send(WorkerCommand::CompleteUnlock);
                        }
                        PasskeyUnlockOutcome::Superseded => {}
                        PasskeyUnlockOutcome::Failed(failure) => {
                            task_inbox.push(WorkerEvent::PasskeyUnlockFailed { attempt, failure });
                        }
                    }
                });
            }
            WorkerCommand::CompleteUnlock => {
                complete_unlock(&mut state, &cmd_tx, &inbox).await;
            }
            WorkerCommand::ConnectVirtualDevice => {
                if let Some(vault) = state.vault.as_ref().map(Arc::clone) {
                    spawn_virtual_device_connect(vault, inbox.clone());
                }
            }
            WorkerCommand::ResetLockWithRecoveryKit { kit_words } => {
                handle_reset_lock_with_kit(&mut state, &kit_words, &cmd_tx, &inbox).await;
            }
            WorkerCommand::PrepareRecoveryKit => {
                handle_prepare_recovery_kit(&mut state, &inbox);
            }
            WorkerCommand::ConfirmRecoveryKit { answers } => {
                handle_confirm_recovery_kit(&mut state, &answers, &inbox).await;
            }
            WorkerCommand::Lock => {
                state.ipc_approvals.cancel_all();
                if let Some(mcp) = state.mcp_server.take() {
                    mcp.stop(&inbox).await;
                }
                if let Some(proxy) = state.agent_proxy.take() {
                    proxy.stop(&inbox);
                }
                state.pending_recovery_kit = None;
                state.pending_qr_approval = None;
                if let Some(task) = state.qr_request_task.take() {
                    task.abort();
                }
                if let Some(b) = state.invite_broadcast.take() {
                    b.close().await;
                }
                state.onboarding_session_password = None;
                state.blob_subscription = None;
                state.recovery_status_sub = None;
                if let Some(task) = state.sync_ready_task.take() {
                    task.abort();
                }
                if let (Some(sub_id), Some(vault)) =
                    (state.agent_event_sub_id.take(), state.vault.as_ref())
                {
                    let _ = vault.privatebase().agents().unsubscribe(sub_id);
                }
                detach_contacts(&mut state);
                state.pending_import_bytes = None;
                if let Some(vault) = state.vault.as_ref() {
                    match vault.lock() {
                        Ok(_) => {
                            let parked = vault.park_status().parked_count;
                            inbox.push(WorkerEvent::ParkStatusUpdated {
                                parked_updates: parked,
                            });
                            inbox.push(WorkerEvent::VaultLocked {
                                reason: "Vault locked".to_owned(),
                            });
                        }
                        Err(StoreError::UnlockMethodNotConfigured) => {
                            // No unlock method yet: the handle already refuses every data
                            // operation and the UI stays on mandatory master-password creation.
                            tracing::info!(
                                "lock requested for a vault without an unlock method; access stays refused until a master password is created"
                            );
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::Error {
                                message: format!("failed to lock vault: {err}"),
                            });
                        }
                    }
                }
            }
            WorkerCommand::Suspend { ack } => {
                let closed = suspend_vault(&mut state, &inbox).await;
                inbox.push(WorkerEvent::VaultSuspended { closed });
                if let Some(ack) = ack {
                    let _ = ack.send(closed);
                }
            }
            WorkerCommand::Resume { ack } => {
                let reopened = resume_vault(&mut state, &cmd_tx, &inbox).await;
                if let Some(ack) = ack {
                    let _ = ack.send(reopened);
                }
            }
            WorkerCommand::SetRecoveryPlatformKeyOptIn { enabled } => {
                state.recovery_platform_key_opt_in = enabled;
            }
            WorkerCommand::SetSyncPaused { paused } => {
                state.sync_paused = paused;
            }
            WorkerCommand::RefreshVault => {
                state.refresh_pending.store(false, Ordering::Release);
                if let Some(vault) = state.vault.as_ref() {
                    if vault.requires_unlock_method_setup() {
                        // Joined/legacy vault on master-password setup: report whether the
                        // account password has synced in yet (enter vs create).
                        inbox.push(WorkerEvent::AccountPasswordStatus {
                            shared: matches!(vault.account_password_envelope(), Ok(Some(_))),
                        });
                    } else if vault.is_locked() {
                        inbox.push(WorkerEvent::VaultLocked {
                            reason: "Vault is locked".to_owned(),
                        });
                    } else {
                        match load_snapshot(
                            vault,
                            &state.vault_name,
                            &state.watchtower,
                            &state.client_config,
                        )
                        .await
                        {
                            Ok(snapshot) => {
                                if let Some(path) = state.vault_path.as_ref() {
                                    cache_current_account_password(vault, path);
                                }
                                inbox.push(WorkerEvent::VaultRefreshed(Box::new(snapshot)));
                            }
                            Err(StoreError::Locked | StoreError::SecretHandleInvalidated) => {
                                inbox.push(WorkerEvent::VaultLocked {
                                    reason: "Vault locked".to_owned(),
                                });
                            }
                            Err(err) => {
                                inbox.push(WorkerEvent::Error {
                                    message: format!("failed to refresh vault: {err}"),
                                });
                            }
                        }
                    }
                }
            }
            WorkerCommand::LoadItem { item_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.get_item(item_id).await {
                        Ok(item) => inbox.push(WorkerEvent::ItemLoaded(Box::new(item))),
                        Err(StoreError::Locked | StoreError::SecretHandleInvalidated) => {
                            inbox.push(WorkerEvent::VaultLocked {
                                reason: "Vault locked".to_owned(),
                            });
                        }
                        // First sync still delivering this item's key or payload: not an
                        // error; the UI reloads it on the next refresh.
                        Err(StoreError::NotYetSynced(what)) => {
                            tracing::debug!(%what, "item not fully synced yet");
                            inbox.push(WorkerEvent::ItemPendingSync { item_id });
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to load item: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::SaveItem { item } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.put_item(&item, now_unix_ms()).await {
                        Ok(metadata) => {
                            inbox.push(WorkerEvent::ItemSaved { metadata });
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(StoreError::Locked | StoreError::SecretHandleInvalidated) => {
                            inbox.push(WorkerEvent::VaultLocked {
                                reason: "Vault locked".to_owned(),
                            });
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to save item: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::TrashItem { item_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.trash_item(item_id, now_unix_ms()).await {
                        Ok(()) => {
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to move item to trash: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::RestoreItem { item_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.restore_item(item_id, now_unix_ms()).await {
                        Ok(()) => {
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to restore item: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::PurgeItem { item_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.purge_item(item_id).await {
                        Ok(()) => {
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to permanently delete item: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::SetItemFavorite { item_id, favorite } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.set_item_favorite(item_id, favorite, now_unix_ms()) {
                        Ok(()) => {
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to update favorite: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::CopyPrimarySecret { item_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.get_item(item_id).await {
                        Ok(item) => {
                            if let Some((label, value)) = extract_primary_secret(&item) {
                                inbox.push(WorkerEvent::PrimarySecretCopied { label, value });
                            } else {
                                inbox.push(WorkerEvent::Error {
                                    message: "Item has no primary secret to copy.".to_owned(),
                                });
                            }
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to load item secret: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::EmptyTrash => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault
                        .list_items(&ItemFilter {
                            trashed_only: true,
                            ..ItemFilter::default()
                        })
                        .await
                    {
                        Ok(trashed) => {
                            for meta in trashed {
                                if let Err(err) = vault.purge_item(meta.id).await {
                                    inbox.push(WorkerEvent::Error {
                                        message: format!("failed to purge trashed item: {err}"),
                                    });
                                    break;
                                }
                            }
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to list trashed items: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::LoadPasswordHistory { item_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.list_password_history(item_id, Some(25)).await {
                        Ok(snapshots) => {
                            inbox.push(WorkerEvent::PasswordHistoryLoaded { item_id, snapshots });
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to load password history: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::RestorePasswordHistory {
                item_id,
                version_index,
            } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.list_password_history(item_id, Some(50)).await {
                        Ok(snapshots) => {
                            if let Some(target) = snapshots.get(version_index) {
                                match vault
                                    .restore_password_history(
                                        item_id,
                                        &target.entry_id,
                                        now_unix_ms(),
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        if let Ok(item) = vault.get_item(item_id).await {
                                            inbox.push(WorkerEvent::ItemLoaded(Box::new(item)));
                                        }
                                        if let Ok(updated) =
                                            vault.list_password_history(item_id, Some(25)).await
                                        {
                                            inbox.push(WorkerEvent::PasswordHistoryLoaded {
                                                item_id,
                                                snapshots: updated,
                                            });
                                        }
                                        schedule_refresh(&cmd_tx, &state.refresh_pending);
                                    }
                                    Err(err) => inbox.push(WorkerEvent::Error {
                                        message: format!("failed to restore password: {err}"),
                                    }),
                                }
                            } else {
                                inbox.push(WorkerEvent::Error {
                                    message: "Password history entry not found.".to_owned(),
                                });
                            }
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to read password history: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::CreateFolder { name } => {
                if let Some(vault) = state.vault.as_ref() {
                    // The store refuses an empty or already used name (case-insensitive), so a
                    // racing second request can never write a duplicate.
                    match vault.create_folder(&name, now_unix_ms()) {
                        Ok(_) => schedule_refresh(&cmd_tx, &state.refresh_pending),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: folder_error_message("create", &err),
                        }),
                    }
                }
            }
            WorkerCommand::RenameFolder { folder_id, name } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.rename_folder(folder_id, &name, now_unix_ms()) {
                        Ok(_) => schedule_refresh(&cmd_tx, &state.refresh_pending),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: folder_error_message("rename", &err),
                        }),
                    }
                }
            }
            WorkerCommand::DeleteFolder { folder_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.delete_folder(folder_id, now_unix_ms()).await {
                        Ok(()) => schedule_refresh(&cmd_tx, &state.refresh_pending),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to delete folder: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::CreateTag { name } => {
                if let Some(vault) = state.vault.as_ref() {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        let tag = TagRecord {
                            id: Uuid::new_v4(),
                            name: trimmed.to_owned(),
                            color: None,
                            created_at_ms: now_unix_ms(),
                        };
                        match vault.upsert_tag(&tag).await {
                            Ok(()) => schedule_refresh(&cmd_tx, &state.refresh_pending),
                            Err(err) => inbox.push(WorkerEvent::Error {
                                message: format!("failed to create tag: {err}"),
                            }),
                        }
                    }
                }
            }
            WorkerCommand::DeleteTag { tag_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.delete_tag(tag_id) {
                        Ok(()) => schedule_refresh(&cmd_tx, &state.refresh_pending),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to delete tag: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::DownloadAttachment {
                item_id,
                attachment_id,
                dest_path,
            } => {
                if let Some(vault) = state.vault.as_ref() {
                    let file_name = vault
                        .get_item(item_id)
                        .await
                        .ok()
                        .and_then(|item| {
                            item.metadata
                                .attachments
                                .into_iter()
                                .find(|a| a.id == attachment_id)
                                .map(|a| a.file_name)
                        })
                        .unwrap_or_else(|| "attachment".to_owned());
                    match vault.read_attachment(item_id, attachment_id).await {
                        Ok(secret_bytes) => {
                            match write_private_file_atomic(
                                &dest_path,
                                secret_bytes.expose_secret(),
                            ) {
                                Ok(()) => inbox.push(WorkerEvent::AttachmentDownloaded {
                                    file_name,
                                    dest_path,
                                }),
                                Err(err) => inbox.push(WorkerEvent::Error { message: err }),
                            }
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to decrypt attachment: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::SetAttachmentPinned { key_ref, pinned } => {
                if let Some(vault) = state.vault.as_ref()
                    && let Err(err) = vault.set_attachment_pinned(&key_ref, pinned)
                {
                    inbox.push(WorkerEvent::Error {
                        message: format!("failed to update attachment pin state: {err}"),
                    });
                }
            }
            WorkerCommand::WritePrivateFile {
                dest_path,
                bytes,
                label,
            } => match write_private_file_atomic(&dest_path, &bytes) {
                Ok(()) => inbox.push(WorkerEvent::PrivateFileSaved { label, dest_path }),
                Err(err) => inbox.push(WorkerEvent::Error { message: err }),
            },
            WorkerCommand::RefreshSyncStatus => {
                if let Some(vault) = state.vault.as_ref() {
                    // Wake the continuous background drainer (non-blocking) in case newly synced
                    // tables or rule declarations unblocked parked updates.
                    vault.trigger_park_drain();
                    match vault.sync_summary() {
                        Ok(summary) => {
                            inbox.push(WorkerEvent::SyncStatusUpdated(Box::new(summary)));
                        }
                        // Refreshed automatically while the panel is visible: never toast.
                        Err(err) => tracing::debug!(error = %err, "sync status refresh failed"),
                    }
                    if !vault.is_locked() {
                        if let Ok(names) = vault.device_names() {
                            inbox.push(WorkerEvent::DeviceNamesUpdated(names));
                        }
                        if let Ok(peers) = vault.known_peers() {
                            inbox.push(WorkerEvent::KnownPeersUpdated(peers));
                        }
                        if let Ok(pending) = vault.pending_lan_pairings() {
                            inbox.push(WorkerEvent::LanPairingConfirmationsUpdated(pending));
                        }
                    }
                }
                // Private Base creates its device-name table when sync first names this device
                // (or a name arrives), after unlock; pick up that watch here.
                install_display_watches(&mut state, &inbox);
            }
            WorkerCommand::SetOwnDeviceName { name } => {
                if let Some(vault) = state.vault.as_ref().map(Arc::clone) {
                    match vault.set_own_device_name(&name) {
                        Ok(stored) => {
                            inbox.push(WorkerEvent::OwnDeviceNameSaved { name: stored });
                            if let Ok(names) = vault.device_names() {
                                inbox.push(WorkerEvent::DeviceNamesUpdated(names));
                            }
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Could not rename this device: {err}"),
                        }),
                    }
                    // The first name write creates Private Base's device-name table.
                    install_display_watches(&mut state, &inbox);
                }
            }
            WorkerCommand::InspectSync => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.inspect_sync_report() {
                        Ok(report) => {
                            let report_text = serde_json::to_string_pretty(&report)
                                .unwrap_or_else(|_| format!("{report:#?}"));
                            inbox.push(WorkerEvent::SyncInspectorLoaded { report_text });
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to inspect sync diagnostics: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::SetSyncRunning { running } => {
                state.sync_paused = !running;
                if !running && let Some(task) = state.sync_ready_task.take() {
                    task.abort();
                }
                if let Some(vault) = state.vault.as_ref() {
                    let res = if running {
                        vault.start_sync().await
                    } else {
                        vault.stop_sync().await
                    };
                    if let Err(err) = res {
                        inbox.push(WorkerEvent::Error {
                            message: format!("failed to change sync state: {err}"),
                        });
                    } else if let Ok(summary) = vault.sync_summary() {
                        inbox.push(WorkerEvent::SyncStatusUpdated(Box::new(summary)));
                    }
                }
            }
            WorkerCommand::SyncNow => {
                if let Some(vault) = state.vault.as_ref().map(Arc::clone) {
                    let inbox = inbox.clone();
                    // Off the worker loop: the hosted Virtual Device connect does network I/O.
                    tokio::spawn(async move {
                        // No Virtual Device (signed out, not enabled, unreachable) is a status,
                        // never a sync failure; a locked vault is reported by `sync_now` below.
                        // Logged (and rate-limit gated) in `ArxiphVault::connect_virtual_device`.
                        if let Err(err) = vault.connect_virtual_device().await {
                            tracing::info!(
                                code = ?err.privatebase_code(),
                                "hosted virtual device connect skipped"
                            );
                        }
                        match vault.sync_now().await {
                            Ok(summary) => {
                                inbox.push(WorkerEvent::SyncStatusUpdated(Box::new(summary)));
                                inbox.push(WorkerEvent::SyncNowFinished(Ok(
                                    crate::contacts_worker::now_unix_ms() / 1_000,
                                )));
                            }
                            Err(err) => {
                                tracing::info!(error = %err, "sync now failed");
                                inbox.push(WorkerEvent::SyncNowFinished(Err(format!(
                                    "Sync didn't finish: {err}"
                                ))));
                            }
                        }
                    });
                }
            }
            WorkerCommand::CreateDeviceInviteWithPassword { password } => {
                let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
                    continue;
                };
                match share_account_password(&vault, &password) {
                    Ok(()) => {
                        if let Some(path) = state.vault_path.as_ref() {
                            cache_current_account_password(&vault, path);
                        }
                        let _ = cmd_tx.send(WorkerCommand::CreateDeviceInvite);
                    }
                    Err(message) => inbox.push(WorkerEvent::Error { message }),
                }
            }
            WorkerCommand::FirstSyncTick => {
                first_sync_tick(&mut state, &inbox);
            }
            WorkerCommand::SetLiveWatches { on } => {
                if on {
                    install_display_watches(&mut state, &inbox);
                } else {
                    state.display_watches.clear();
                }
            }
            WorkerCommand::AttachContacts => {
                if state.contacts_attach_pending {
                    state.contacts_attach_pending = false;
                    attach_contacts(&mut state, &inbox).await;
                }
            }
            WorkerCommand::AdoptRecoveredVault {
                path,
                pb,
                vault_name,
                profile,
                client_config,
            } => {
                state.client_config = client_config;
                state.vault_name = vault_name.clone();
                state.vault_profile = profile;
                let open_opts = VaultOpenOptions::new(vault_name)
                    .with_profile(profile)
                    .with_privatebase_options(local_vault_privatebase_options(&state));
                match ArxiphVault::from_recovered_privatebase(pb, open_opts)
                    .and_then(|joined| adopt_joined_vault(&mut state, path, joined, false, &inbox))
                {
                    Ok(()) => {}
                    Err(err) => inbox.push(WorkerEvent::Error {
                        message: format!("unable to adopt recovered vault: {err}"),
                    }),
                }
            }
            WorkerCommand::CreateDeviceInvite => {
                // The new device must adopt this account's master password: never invite while
                // this device's password was never shared (set before account-wide passwords).
                if let Some(vault) = state.vault.as_ref()
                    && needs_account_password_before_invite(vault)
                {
                    inbox.push(WorkerEvent::AccountPasswordNeededForInvite);
                    continue;
                }
                if let Some(vault) = state.vault.as_ref().map(Arc::clone) {
                    wait_for_reopened_sync(&vault).await;
                    match vault.create_device_invite() {
                        Ok(invite_token) => {
                            if let Some(prev) = state.invite_broadcast.take() {
                                prev.close().await;
                            }
                            let broadcast = arxiph_store::invite_transfer::InviteBroadcast::start(
                                invite_token.expose_secret(),
                                state.client_config.relay_endpoint.as_deref(),
                            )
                            .await;
                            inbox.push(WorkerEvent::DeviceInviteCreated { invite_token });
                            match broadcast {
                                Ok((broadcast, mut events)) => {
                                    let loopback = cmd_tx.clone();
                                    tokio::spawn(async move {
                                        while let Some(ev) = events.recv().await {
                                            if loopback.send(WorkerCommand::InviteBroadcast(ev)).is_err()
                                            {
                                                break;
                                            }
                                        }
                                    });
                                    inbox.push(WorkerEvent::InviteBroadcastReady {
                                        encoder: broadcast.encoder(),
                                    });
                                    state.invite_broadcast = Some(broadcast);
                                }
                                Err(err) => inbox.push(WorkerEvent::Error {
                                    message: format!(
                                        "Animated invite QR unavailable ({err}); use Copy Invite instead."
                                    ),
                                }),
                            }
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to create device invite: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::JoinVaultWithInvite { path, invite_token } => {
                if let Err(message) = join_vault_with_invite(
                    &mut state,
                    path,
                    invite_token.expose_secret(),
                    false,
                    &inbox,
                )
                .await
                {
                    inbox.push(WorkerEvent::Error { message });
                }
            }
            WorkerCommand::InviteScanSubmit { payload, pasted } => {
                handle_invite_scan_submit(&mut state, payload, pasted, &cmd_tx, &inbox).await;
            }
            WorkerCommand::InviteScanLink(ev) => {
                if let Some(session) = state.invite_scan.as_mut() {
                    let status = session.on_link_event(ev);
                    publish_scan_status(&mut state, status, &inbox).await;
                }
            }
            WorkerCommand::LanJoinProgress(progress) => {
                lan_join::on_progress(&mut state, progress, &inbox).await;
            }
            WorkerCommand::InviteScanBegin { join_path } => {
                lan_join::cancel(&mut state);
                state.invite_scan = None;
                state.last_scan_status = None;
                state.invite_scan_join_path = Some(join_path);
            }
            WorkerCommand::InviteScanCancel => {
                lan_join::cancel(&mut state);
                state.invite_scan = None;
                state.last_scan_status = None;
                state.invite_scan_join_path = None;
                inbox.push(WorkerEvent::InviteScanCancelled);
            }
            WorkerCommand::InviteBroadcast(ev) => {
                inbox.push(WorkerEvent::InviteBroadcastUpdate(ev));
            }
            WorkerCommand::ConfirmInviteScan { approve } => match state.invite_broadcast.as_ref() {
                Some(broadcast) => match broadcast.confirm(approve).await {
                    Ok(()) => {
                        inbox.push(WorkerEvent::InviteBroadcastConfirmed { approved: approve })
                    }
                    Err(err) => inbox.push(WorkerEvent::Error {
                        message: format!("Could not answer the phone: {err}"),
                    }),
                },
                None => inbox.push(WorkerEvent::Error {
                    message: "No device invite is being shown.".to_owned(),
                }),
            },
            WorkerCommand::StopInviteBroadcast => {
                if let Some(b) = state.invite_broadcast.take() {
                    b.close().await;
                }
            }
            WorkerCommand::CreateLanPairingOffer => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.create_lan_pairing_offer(LanPairingPurpose::EnrolDevice) {
                        Ok(offer) => {
                            inbox.push(WorkerEvent::LanPairingOfferCreated(Box::new(offer)));
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to create LAN pairing QR: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::ConfirmLanPairing { nonce, approve } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.confirm_lan_pairing(nonce, approve) {
                        Ok(()) => {
                            if let Ok(pending) = vault.pending_lan_pairings() {
                                inbox.push(WorkerEvent::LanPairingConfirmationsUpdated(pending));
                            }
                            if let Ok(peers) = vault.known_peers() {
                                inbox.push(WorkerEvent::KnownPeersUpdated(peers));
                            }
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to confirm LAN pairing: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::ApplyLockConfig {
                idle_secs,
                enabled,
                lock_on_sleep,
                lock_on_screen_lock,
            } => {
                if let Some(vault) = state.vault.as_ref() {
                    // `enabled` is the user's *auto*-lock switch: it only controls the idle
                    // timeout. The app-lock gate itself always stays on (manual lock, cold
                    // start, and background locking keep working).
                    let mut cfg = vault.desired_lock_config();
                    cfg.idle_timeout = if enabled && idle_secs > 0 {
                        Some(Duration::from_secs(idle_secs))
                    } else {
                        None
                    };
                    cfg.lock_on_system_sleep = lock_on_sleep;
                    cfg.lock_on_screen_lock = lock_on_screen_lock;
                    // A vault without an unlock method stores the policy and applies it as soon
                    // as the master password exists; every other failure is surfaced.
                    if let Err(err) = vault.set_desired_lock_config(cfg) {
                        inbox.push(WorkerEvent::Error {
                            message: format!("failed to apply lock configuration: {err}"),
                        });
                    }
                }
            }
            WorkerCommand::SetVaultSecurityLevel { target_level } => {
                if let Some(vault) = state.vault.as_ref() {
                    let now_ms = now_unix_ms();
                    let agent_mgr = ArxiphAgentManager::new(vault)
                        .with_project_config(state.client_config.clone());
                    let active_seats: Vec<(String, String)> = agent_mgr
                        .list_seats()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|s| s.status == "active")
                        .map(|s| (s.grant_id, s.label))
                        .collect();

                    // Collect every real enrolled device, active agent seat, and shared-vault
                    // member from the participant registry; any participant missing a compatible
                    // recipient key fails closed inside `set_security_level`.
                    let participants = match vault.collect_enrolled_participants(&active_seats) {
                        Ok(participants) => participants,
                        Err(err) => {
                            inbox.push(WorkerEvent::Error {
                                message: format!("failed to inspect enrolled participants: {err}"),
                            });
                            continue;
                        }
                    };

                    match vault.load_or_create_signing_key(target_level, now_ms) {
                        Ok(signer) => {
                            match vault.set_security_level(
                                target_level,
                                &participants,
                                &signer,
                                now_ms,
                            ) {
                                Ok(report) => {
                                    // Handoff envelopes are persisted atomically inside
                                    // `vault_key_handoffs` during `set_security_level`.
                                    inbox.push(WorkerEvent::VaultSecurityLevelUpdated {
                                        security_level: report.new_level,
                                        items_rewrapped: report.items_rewrapped,
                                    });
                                }
                                Err(StoreError::IncompatibleParticipants {
                                    target_level,
                                    participants,
                                }) => {
                                    inbox.push(WorkerEvent::VaultSecurityLevelBlocked {
                                        target_level,
                                        participants,
                                    });
                                }
                                Err(err) => {
                                    inbox.push(WorkerEvent::Error {
                                        message: format!("failed to update security level: {err}"),
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::Error {
                                message: format!("failed to load signing key: {err}"),
                            });
                        }
                    }
                }
            }
            WorkerCommand::NotifyPlatformLockSignal { signal } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.privatebase().notify_platform_signal(signal) {
                        Ok(Some(_)) if vault.is_locked() => {
                            inbox.push(WorkerEvent::VaultLocked {
                                reason: "Vault locked by OS power signal".to_owned(),
                            });
                        }
                        Ok(_) => {}
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to process platform lock signal: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::TouchActivity => {
                if let Some(vault) = state.vault.as_ref() {
                    let _ = vault.privatebase().touch_activity();
                }
            }
            WorkerCommand::ChangeMasterPassword { current, next } => {
                if let Some(vault) = state.vault.as_ref() {
                    match UnlockController::change_master_password(
                        vault.privatebase(),
                        &current,
                        &next,
                        KdfTargetProfile::platform_default(),
                    ) {
                        Ok(()) => {
                            state.verified_account_envelope_hash = None;
                            // The master password is account-wide: share the new one with every
                            // device of the account.
                            match vault.publish_account_password(
                                &next,
                                KdfTargetProfile::platform_default().to_privatebase(),
                            ) {
                                Ok(()) => {
                                    if let Some(path) = state.vault_path.as_ref() {
                                        cache_current_account_password(vault, path);
                                    }
                                    inbox.push(WorkerEvent::Error {
                                        message: "Master password changed on all your devices."
                                            .to_owned(),
                                    });
                                }
                                Err(err) => inbox.push(WorkerEvent::Error {
                                    message: format!(
                                        "Master password changed here, but sharing it with your other devices failed: {err}"
                                    ),
                                }),
                            }
                            refresh_recovery_center_state(vault, &inbox);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Master password rotation failed: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::EnrollBiometric { current_password } => {
                if let Some(vault) = state.vault.as_ref() {
                    // Biometric unlock is an explicit opt-in on an unlocked, password-protected
                    // vault only (Private Base also re-verifies `current_password`).
                    if vault.is_locked() || !vault.has_unlock_method() {
                        inbox.push(WorkerEvent::Error {
                            message: "Unlock the vault with your master password before enabling biometric unlock.".to_owned(),
                        });
                        continue;
                    }
                    let label = biometric_platform_label(&state.adapters);
                    match enroll_biometric_unlock(
                        vault.privatebase(),
                        &current_password,
                        &state.vault_name,
                        &label,
                        state.adapters.biometric.as_ref(),
                    ) {
                        Ok(()) => {
                            tracing::info!("biometric unlock enrolled successfully");
                            inbox.push(WorkerEvent::BiometricEnrollmentChanged {
                                enrolled: true,
                                message: format!("{label} unlock is on."),
                            });
                            refresh_recovery_center_state(vault, &inbox);
                        }
                        Err(message) => {
                            inbox.push(WorkerEvent::BiometricEnrollmentFailed { message });
                        }
                    }
                }
            }
            WorkerCommand::UnlockPin { pin } => {
                handle_unlock_pin(&mut state, &pin, &cmd_tx, &inbox).await;
            }
            WorkerCommand::EnrollPin {
                current_password,
                pin,
            } => {
                handle_enroll_pin(&state, &current_password, pin, &inbox);
            }
            WorkerCommand::RemovePin => {
                if let Some(vault) = state.vault.as_ref() {
                    match UnlockController::remove_key_gate(vault.privatebase(), PIN_GATE_ID, None)
                    {
                        Ok(()) => {
                            if let Some(path) = state.vault_path.as_ref() {
                                let _ = pin_attempt_tracker(&state, path).clear();
                            }
                            inbox.push(WorkerEvent::PinEnrollmentChanged { enrolled: false });
                            refresh_recovery_center_state(vault, &inbox);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Failed to remove PIN unlock: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::RemoveBiometric => {
                if let Some(vault) = state.vault.as_ref() {
                    match UnlockController::remove_biometric(
                        vault.privatebase(),
                        state.adapters.biometric.as_ref(),
                    ) {
                        Ok(()) => {
                            inbox.push(WorkerEvent::BiometricEnrollmentChanged {
                                enrolled: false,
                                message: format!(
                                    "{} unlock is off.",
                                    biometric_platform_label(&state.adapters)
                                ),
                            });
                            refresh_recovery_center_state(vault, &inbox);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Failed to remove biometric unlock: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::EnrollPasskeyPrf {
                rp_id,
                current_password,
            } => {
                let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
                    inbox.push(WorkerEvent::Error {
                        message: "No vault database is open.".to_owned(),
                    });
                    continue;
                };
                let bridge = Arc::clone(&state.ctap_bridge);
                let task_inbox = inbox.clone();
                let vault_name = state.vault_name.clone();
                tokio::spawn(async move {
                    #[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
                    {
                        let bridge_for_clear = Arc::clone(&bridge);
                        let v = Arc::clone(&vault);
                        let res = crate::desktop::hid_executor::ctap_hid_executor()
                            .run(move || {
                                let raw_auth =
                                    arxiph_platform::unlock::fido2_prf_authenticator(None, bridge);
                                let diag = Arc::new(
                                crate::desktop::ctap_prompt::DiagnosticPasskeyAuthenticator::new(
                                    raw_auth,
                                ),
                            );
                                let cred_id =
                                crate::desktop::ctap_prompt::create_prf_credential_for_enrollment(
                                    diag.as_ref(),
                                    &rp_id,
                                    &vault_name,
                                )?;
                                let gate_auth: Arc<
                                    dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator,
                                > = diag.clone();
                                let gate = privatebase::PasskeyPrfKeyGate::new(
                                    "arxiph-fido2",
                                    "FIDO2 Hardware Security Key",
                                    rp_id,
                                    gate_auth,
                                )
                                .map_err(|e| format!("failed to configure Passkey PRF gate: {e}"))?
                                .with_credential_id(cred_id);
                                UnlockController::enroll_passkey_prf(
                                    v.privatebase(),
                                    &gate,
                                    current_password.as_ref(),
                                )
                                .map(|_| ())
                                .map_err(|e| {
                                    let captured = diag.take_last_error();
                                    let formatted =
                                    crate::desktop::ctap_prompt::format_passkey_enrollment_error(
                                        &e,
                                        captured.as_ref(),
                                    );
                                    tracing::warn!(
                                        error = %e,
                                        captured_ctap_error = ?captured,
                                        "Passkey PRF enrollment failed"
                                    );
                                    formatted
                                })
                            })
                            .await;
                        bridge_for_clear.clear_prompt();
                        match res {
                            Ok(Ok(())) => {
                                tracing::info!("Passkey PRF security key enrolled successfully");
                                refresh_recovery_center_state(&vault, &task_inbox);
                            }
                            Ok(Err(msg)) => task_inbox.push(WorkerEvent::Error { message: msg }),
                            Err(err) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF enrollment task aborted: {err}"),
                            }),
                        }
                    }
                    #[cfg(target_os = "ios")]
                    {
                        let _ = bridge;
                        let Some(raw_auth) = crate::mobile_bridge::passkey_authenticator() else {
                            task_inbox.push(WorkerEvent::Error {
                                message:
                                    crate::desktop::ctap_prompt::passkey_prf_unavailable_reason()
                                        .to_owned(),
                            });
                            return;
                        };
                        let v = Arc::clone(&vault);
                        let res = tokio::task::spawn_blocking(move || {
                            let diag = Arc::new(
                                crate::desktop::ctap_prompt::DiagnosticPasskeyAuthenticator::new(
                                    raw_auth,
                                ),
                            );
                            let cred_id =
                                crate::desktop::ctap_prompt::create_prf_credential_for_enrollment(
                                    diag.as_ref(),
                                    &rp_id,
                                    &vault_name,
                                )?;
                            let gate_auth: Arc<
                                dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator,
                            > = diag.clone();
                            let gate = privatebase::PasskeyPrfKeyGate::new(
                                "arxiph.apple.passkey.prf.v1",
                                "Apple Passkey (PRF)",
                                rp_id,
                                gate_auth,
                            )
                            .map_err(|e| format!("failed to configure Passkey PRF gate: {e}"))?
                            .with_credential_id(cred_id);
                            UnlockController::enroll_passkey_prf(
                                v.privatebase(),
                                &gate,
                                current_password.as_ref(),
                            )
                            .map(|_| ())
                            .map_err(|e| {
                                let captured = diag.take_last_error();
                                crate::desktop::ctap_prompt::format_passkey_enrollment_error(
                                    &e,
                                    captured.as_ref(),
                                )
                            })
                        })
                        .await;
                        match res {
                            Ok(Ok(())) => {
                                tracing::info!("iOS Apple Passkey PRF enrolled successfully");
                                refresh_recovery_center_state(&vault, &task_inbox);
                            }
                            Ok(Err(msg)) => task_inbox.push(WorkerEvent::Error { message: msg }),
                            Err(err) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF enrollment task aborted: {err}"),
                            }),
                        }
                    }
                    #[cfg(not(any(
                        target_os = "macos",
                        target_os = "ios",
                        all(feature = "fido2", target_os = "linux")
                    )))]
                    {
                        let _ = (vault, bridge, rp_id, current_password, vault_name);
                        task_inbox.push(WorkerEvent::Error {
                            message: crate::desktop::ctap_prompt::passkey_prf_unavailable_reason()
                                .to_owned(),
                        });
                    }
                });
            }
            WorkerCommand::RemoveKeyGate { gate_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    match UnlockController::remove_key_gate(vault.privatebase(), &gate_id, None) {
                        Ok(()) => refresh_recovery_center_state(vault, &inbox),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Failed to remove unlock key gate: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::RunPasskeySelfTest {
                rp_id,
                credential_id,
            } => {
                let bridge = Arc::clone(&state.ctap_bridge);
                let task_inbox = inbox.clone();
                tokio::spawn(async move {
                    #[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
                    {
                        let bridge_for_clear = Arc::clone(&bridge);
                        let res = crate::desktop::hid_executor::ctap_hid_executor()
                            .run(move || {
                                let auth: Arc<
                                dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator,
                            > = Arc::new(
                                crate::desktop::ctap_prompt::DiagnosticPasskeyAuthenticator::new(
                                    arxiph_platform::unlock::fido2_prf_authenticator(None, bridge),
                                ),
                            );
                                let gate = privatebase::PasskeyPrfKeyGate::new(
                                    "arxiph-fido2",
                                    "FIDO2 Hardware Security Key",
                                    rp_id,
                                    auth,
                                )
                                .map_err(|e| {
                                    format!("failed to configure Passkey PRF gate: {e}")
                                })?;
                                UnlockController::run_passkey_self_test(&gate, &credential_id)
                                    .map_err(|e| e.to_string())
                            })
                            .await;
                        bridge_for_clear.clear_prompt();
                        match res {
                            Ok(Ok(())) => task_inbox.push(WorkerEvent::Error {
                                message: "90-day Passkey PRF self-test succeeded.".to_owned(),
                            }),
                            Ok(Err(msg)) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF self-test failed: {msg}"),
                            }),
                            Err(err) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF self-test aborted: {err}"),
                            }),
                        }
                    }
                    #[cfg(target_os = "ios")]
                    {
                        let _ = bridge;
                        let Some(auth) = crate::mobile_bridge::passkey_authenticator() else {
                            task_inbox.push(WorkerEvent::Error {
                                message:
                                    crate::desktop::ctap_prompt::passkey_prf_unavailable_reason()
                                        .to_owned(),
                            });
                            return;
                        };
                        let res = tokio::task::spawn_blocking(move || {
                            let gate = privatebase::PasskeyPrfKeyGate::new(
                                "arxiph.apple.passkey.prf.v1",
                                "Apple Passkey (PRF)",
                                rp_id,
                                auth,
                            )
                            .map_err(|e| format!("failed to configure Passkey PRF gate: {e}"))?;
                            UnlockController::run_passkey_self_test(&gate, &credential_id)
                                .map_err(|e| e.to_string())
                        })
                        .await;
                        match res {
                            Ok(Ok(())) => task_inbox.push(WorkerEvent::Error {
                                message: "90-day Passkey PRF self-test succeeded.".to_owned(),
                            }),
                            Ok(Err(msg)) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF self-test failed: {msg}"),
                            }),
                            Err(err) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF self-test aborted: {err}"),
                            }),
                        }
                    }
                    #[cfg(not(any(
                        target_os = "macos",
                        target_os = "ios",
                        all(feature = "fido2", target_os = "linux")
                    )))]
                    {
                        let _ = (bridge, rp_id, credential_id);
                        task_inbox.push(WorkerEvent::Error {
                            message: crate::desktop::ctap_prompt::passkey_prf_unavailable_reason()
                                .to_owned(),
                        });
                    }
                });
            }
            WorkerCommand::RefreshRecoveryCenter => {
                if let Some(vault) = state.vault.as_ref() {
                    refresh_recovery_center_state(vault, &inbox);
                    if let Ok(names) = vault.device_names() {
                        inbox.push(WorkerEvent::DeviceNamesUpdated(names));
                    }
                }
            }
            WorkerCommand::ReplaceRecoveryKit { current_kit_words } => {
                if let Some(vault) = state.vault.as_ref() {
                    match replace_recovery_kit(vault.privatebase(), &current_kit_words) {
                        Ok((kit, artifact)) => {
                            state.pending_recovery_kit = Some(kit);
                            inbox.push(WorkerEvent::RecoveryKitReady(Box::new(artifact)));
                            refresh_recovery_center_state(vault, &inbox);
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "Recovery Kit not replaced");
                            inbox.push(WorkerEvent::Error {
                                message: recovery_kit_error_message(
                                    &err,
                                    RECOVERY_KIT_REPLACE_FAILED,
                                )
                                .to_owned(),
                            });
                        }
                    }
                }
            }
            WorkerCommand::ExportRecoveryBackup { dest_path } => {
                if let Some(vault) = state.vault.as_ref() {
                    match export_recovery_backup(vault.privatebase(), &dest_path) {
                        Ok(_report) => inbox.push(WorkerEvent::PrivateFileSaved {
                            label: "Portable backup".to_owned(),
                            dest_path,
                        }),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Backup export failed: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::RestoreFromBackupFile {
                backup_path,
                kit_words,
            } => {
                let Some(target_path) = state.vault_path.clone() else {
                    inbox.push(WorkerEvent::Error {
                        message: "No local vault path is configured.".to_owned(),
                    });
                    continue;
                };
                let pb_opts = local_vault_privatebase_options(&state);
                let recover = Recover::kit(kit_words.expose_secret())
                    .backup(backup_path)
                    .replace_local(true);
                match PrivateBase::recover_with(&target_path, recover, pb_opts).await {
                    Ok(recovered_pb) => {
                        recovered_pb.close().await;
                        let vault_name = state.vault_name.clone();
                        let vault_profile = state.vault_profile;
                        handle_open_vault(
                            &mut state,
                            target_path,
                            vault_name,
                            vault_profile,
                            &cmd_tx,
                            &inbox,
                        )
                        .await;
                    }
                    Err(err) => inbox.push(WorkerEvent::UnlockRejected {
                        message: format!("Backup restore failed: {err}"),
                        rate_limited: false,
                    }),
                }
            }
            WorkerCommand::RemoveRecoveryDevice {
                device_id_hex,
                authorizing_kit,
            } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.privatebase().recovery().remove_device(
                        &device_id_hex,
                        authorizing_kit.as_ref().map(ExposeSecret::expose_secret),
                    ) {
                        Ok(_) => refresh_recovery_center_state(vault, &inbox),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Failed to schedule device removal: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::ObjectToDeviceRemoval { request_id_hex } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault
                        .privatebase()
                        .recovery()
                        .object_to_removal(&request_id_hex)
                    {
                        Ok(()) => refresh_recovery_center_state(vault, &inbox),
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Failed to object to device removal: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::StartQrRecoveryRequest => {
                if let Some(prev) = state.qr_request_task.take() {
                    prev.abort();
                }
                let Some(target_path) = state.vault_path.clone() else {
                    inbox.push(WorkerEvent::Error {
                        message: "No local vault path is configured.".to_owned(),
                    });
                    continue;
                };
                // On a brand-new first-run launch, `OpenVault` created an empty unconfigured
                // placeholder database before the user chose "Join an existing vault". Release
                // and remove it so `PrivateBase::recover_request_with` does not trigger `E7504`
                // (`RecoveryWouldReplaceLocalAccount`).
                let _ = release_first_run_placeholder(&mut state, &target_path).await;
                let pb_opts = local_vault_privatebase_options(&state);
                match PrivateBase::recover_request_with(&target_path, pb_opts).await {
                    Ok(req) => {
                        let request_code = req.qr_text().to_owned();
                        let sas_words =
                            match arxiph_store::invite_transfer::recovery_request_confirm_words(
                                &request_code,
                            ) {
                                Ok(words) => words,
                                Err(err) => {
                                    req.cancel();
                                    inbox.push(WorkerEvent::Error {
                                        message: format!(
                                            "Failed to derive the device approval code: {err}"
                                        ),
                                    });
                                    continue;
                                }
                            };
                        inbox.push(WorkerEvent::QrApprovalChallenge {
                            request_code,
                            sas_words,
                        });
                        let task_inbox = inbox.clone();
                        let refresh_cmd_tx = cmd_tx.clone();
                        let vault_name = state.vault_name.clone();
                        let profile = state.vault_profile;
                        let client_config = state.client_config.clone();
                        state.qr_request_task = Some(tokio::spawn(async move {
                            match req.wait().await {
                                Ok(recovered_pb) => {
                                    // Keep `recovered_pb` open so `SyncService` retains the
                                    // approver's live peer address in its bootstrap peers instead
                                    // of dropping it on close/reopen.
                                    if let Err(err) = save_onboarding_stage(
                                        &target_path,
                                        OnboardingStage::MasterPasswordRequired,
                                    ) {
                                        tracing::warn!(error = %err, "failed to persist onboarding stage after device approval");
                                    }
                                    if let Err(err) = write_private_file_atomic(
                                        &joined_marker_path(&target_path),
                                        b"1",
                                    ) {
                                        tracing::warn!(error = %err, "failed to record the joined-device marker");
                                    }
                                    task_inbox.push(WorkerEvent::QrRecoveryCompleted {
                                        device_id_hex: "recovered".to_owned(),
                                    });
                                    let _ =
                                        refresh_cmd_tx.send(WorkerCommand::AdoptRecoveredVault {
                                            path: target_path,
                                            pb: Arc::new(recovered_pb),
                                            vault_name,
                                            profile,
                                            client_config,
                                        });
                                }
                                Err(err) => task_inbox.push(WorkerEvent::Error {
                                    message: format!("QR device recovery did not complete: {err}"),
                                }),
                            }
                        }));
                    }
                    Err(err) => inbox.push(WorkerEvent::Error {
                        message: format!("Failed to start QR recovery request: {err}"),
                    }),
                }
            }
            WorkerCommand::CancelQrRecoveryRequest => {
                if let Some(task) = state.qr_request_task.take() {
                    task.abort();
                }
            }
            WorkerCommand::EnrollOnboardingBiometric => {
                if let Some(vault) = state.vault.as_ref() {
                    let Some(password) = state.onboarding_session_password.as_ref() else {
                        inbox.push(WorkerEvent::Error {
                            message: "Master password session expired; enable biometrics in Settings -> Security."
                                .to_owned(),
                        });
                        continue;
                    };
                    let label = biometric_platform_label(&state.adapters);
                    match enroll_biometric_unlock(
                        vault.privatebase(),
                        password,
                        &state.vault_name,
                        &label,
                        state.adapters.biometric.as_ref(),
                    ) {
                        Ok(()) => {
                            tracing::info!("onboarding biometric unlock enrolled successfully");
                            inbox.push(WorkerEvent::OnboardingBiometricEnrolled);
                            refresh_recovery_center_state(vault, &inbox);
                        }
                        Err(message) => inbox.push(WorkerEvent::Error { message }),
                    }
                }
            }
            WorkerCommand::EnrollOnboardingPasskeyPrf { rp_id } => {
                let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
                    inbox.push(WorkerEvent::Error {
                        message: "No vault database is open.".to_owned(),
                    });
                    continue;
                };
                let Some(current_password) = state.onboarding_session_password.clone() else {
                    inbox.push(WorkerEvent::Error {
                        message: "Master password session expired; enroll your security key in Settings -> Security."
                            .to_owned(),
                    });
                    continue;
                };
                let bridge = Arc::clone(&state.ctap_bridge);
                let task_inbox = inbox.clone();
                let vault_name = state.vault_name.clone();
                tokio::spawn(async move {
                    #[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
                    {
                        let bridge_for_clear = Arc::clone(&bridge);
                        let v = Arc::clone(&vault);
                        let res = crate::desktop::hid_executor::ctap_hid_executor()
                            .run(move || {
                                let raw_auth =
                                    arxiph_platform::unlock::fido2_prf_authenticator(None, bridge);
                                let diag = Arc::new(
                                crate::desktop::ctap_prompt::DiagnosticPasskeyAuthenticator::new(
                                    raw_auth,
                                ),
                            );
                                let cred_id =
                                crate::desktop::ctap_prompt::create_prf_credential_for_enrollment(
                                    diag.as_ref(),
                                    &rp_id,
                                    &vault_name,
                                )?;
                                let gate_auth: Arc<
                                    dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator,
                                > = diag.clone();
                                let gate = privatebase::PasskeyPrfKeyGate::new(
                                    "arxiph-fido2",
                                    "FIDO2 Hardware Security Key",
                                    rp_id,
                                    gate_auth,
                                )
                                .map_err(|e| format!("failed to configure Passkey PRF gate: {e}"))?
                                .with_credential_id(cred_id);
                                UnlockController::enroll_passkey_prf(
                                    v.privatebase(),
                                    &gate,
                                    Some(&current_password),
                                )
                                .map(|_| ())
                                .map_err(|e| {
                                    let captured = diag.take_last_error();
                                    let formatted =
                                    crate::desktop::ctap_prompt::format_passkey_enrollment_error(
                                        &e,
                                        captured.as_ref(),
                                    );
                                    tracing::warn!(
                                        error = %e,
                                        captured_ctap_error = ?captured,
                                        "onboarding Passkey PRF enrollment failed"
                                    );
                                    formatted
                                })
                            })
                            .await;
                        bridge_for_clear.clear_prompt();
                        match res {
                            Ok(Ok(())) => {
                                tracing::info!("onboarding Passkey PRF security key enrolled");
                                task_inbox.push(WorkerEvent::OnboardingPasskeyEnrolled);
                                refresh_recovery_center_state(&vault, &task_inbox);
                            }
                            Ok(Err(msg)) => task_inbox.push(WorkerEvent::Error { message: msg }),
                            Err(err) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF enrollment task aborted: {err}"),
                            }),
                        }
                    }
                    #[cfg(target_os = "ios")]
                    {
                        let _ = bridge;
                        let Some(raw_auth) = crate::mobile_bridge::passkey_authenticator() else {
                            task_inbox.push(WorkerEvent::Error {
                                message:
                                    crate::desktop::ctap_prompt::passkey_prf_unavailable_reason()
                                        .to_owned(),
                            });
                            return;
                        };
                        let v = Arc::clone(&vault);
                        let res = tokio::task::spawn_blocking(move || {
                            let diag = Arc::new(
                                crate::desktop::ctap_prompt::DiagnosticPasskeyAuthenticator::new(
                                    raw_auth,
                                ),
                            );
                            let cred_id =
                                crate::desktop::ctap_prompt::create_prf_credential_for_enrollment(
                                    diag.as_ref(),
                                    &rp_id,
                                    &vault_name,
                                )?;
                            let gate_auth: Arc<
                                dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator,
                            > = diag.clone();
                            let gate = privatebase::PasskeyPrfKeyGate::new(
                                "arxiph.apple.passkey.prf.v1",
                                "Apple Passkey (PRF)",
                                rp_id,
                                gate_auth,
                            )
                            .map_err(|e| format!("failed to configure Passkey PRF gate: {e}"))?
                            .with_credential_id(cred_id);
                            UnlockController::enroll_passkey_prf(
                                v.privatebase(),
                                &gate,
                                Some(&current_password),
                            )
                            .map(|_| ())
                            .map_err(|e| {
                                let captured = diag.take_last_error();
                                crate::desktop::ctap_prompt::format_passkey_enrollment_error(
                                    &e,
                                    captured.as_ref(),
                                )
                            })
                        })
                        .await;
                        match res {
                            Ok(Ok(())) => {
                                tracing::info!("onboarding iOS Apple Passkey PRF enrolled");
                                task_inbox.push(WorkerEvent::OnboardingPasskeyEnrolled);
                                refresh_recovery_center_state(&vault, &task_inbox);
                            }
                            Ok(Err(msg)) => task_inbox.push(WorkerEvent::Error { message: msg }),
                            Err(err) => task_inbox.push(WorkerEvent::Error {
                                message: format!("Passkey PRF enrollment task aborted: {err}"),
                            }),
                        }
                    }
                    #[cfg(not(any(
                        target_os = "macos",
                        target_os = "ios",
                        all(feature = "fido2", target_os = "linux")
                    )))]
                    {
                        let _ = (vault, bridge, rp_id, current_password, vault_name);
                        task_inbox.push(WorkerEvent::Error {
                            message: crate::desktop::ctap_prompt::passkey_prf_unavailable_reason()
                                .to_owned(),
                        });
                    }
                });
            }
            WorkerCommand::CompleteOnboarding => {
                // Immediately drop & zeroize the temporary onboarding session password.
                state.onboarding_session_password = None;
                if state.onboarding_stage != OnboardingStage::RecoveryKitPending {
                    state.onboarding_stage = OnboardingStage::Complete;
                    if let Some(path) = state.vault_path.as_ref() {
                        let _ = save_onboarding_stage(path, OnboardingStage::Complete);
                    }
                }
            }
            WorkerCommand::ApproveQrRecoveryRequest { request_code } => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.privatebase().recovery().approve(&request_code).await {
                        Ok(pending) => {
                            // Same derivation as the requesting device shows next to its QR, so
                            // the owner confirms this device scanned that exact request.
                            let sas_words =
                                match arxiph_store::invite_transfer::recovery_request_confirm_words(
                                    &request_code,
                                ) {
                                    Ok(words) => words,
                                    Err(err) => {
                                        let _ = pending.reject().await;
                                        inbox.push(WorkerEvent::Error {
                                            message: format!(
                                                "Failed to derive the device approval code: {err}"
                                            ),
                                        });
                                        continue;
                                    }
                                };
                            state.pending_qr_approval = Some(pending);
                            inbox.push(WorkerEvent::QrApprovalChallenge {
                                request_code,
                                sas_words,
                            });
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Failed to inspect QR recovery code: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::ConfirmQrRecoveryApproval { approve } => {
                if let Some(pending) = state.pending_qr_approval.take() {
                    if approve {
                        match pending.confirm().await {
                            Ok(device_id_hex) => {
                                inbox.push(WorkerEvent::QrRecoveryCompleted { device_id_hex });
                                if let Some(vault) = state.vault.as_ref() {
                                    refresh_recovery_center_state(vault, &inbox);
                                }
                            }
                            Err(err) => inbox.push(WorkerEvent::Error {
                                message: format!("Failed to confirm QR device approval: {err}"),
                            }),
                        }
                    } else if let Err(err) = pending.reject().await {
                        inbox.push(WorkerEvent::Error {
                            message: format!("Failed to reject QR device approval: {err}"),
                        });
                    }
                } else {
                    inbox.push(WorkerEvent::Error {
                        message: "No QR recovery request is awaiting confirmation.".to_owned(),
                    });
                }
            }
            WorkerCommand::RevokeIpcClient { client_id } => {
                #[cfg(not(target_os = "ios"))]
                if let Some(srv) = &state.ipc_server {
                    match srv.revoke_paired_client(client_id) {
                        Ok(_) => {
                            inbox.push(WorkerEvent::PairedIpcClientsUpdated(
                                srv.list_paired_clients(),
                            ));
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Failed to revoke paired IPC client: {err}"),
                        }),
                    }
                }
                #[cfg(target_os = "ios")]
                {
                    let _ = client_id;
                }
            }
            WorkerCommand::FetchServerMetadataReport => {
                if let Some(vault) = state.vault.as_ref() {
                    match vault.privatebase().account().server_report().await {
                        Ok(report) => {
                            let summary = format!(
                                "Server metadata: {} database(s), {} device(s), {} factor(s), {} link(s)",
                                report.databases.len(),
                                report.devices.len(),
                                report.factors.len(),
                                report.links.len()
                            );
                            inbox.push(WorkerEvent::ServerMetadataReportLoaded { summary });
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Server metadata report unavailable: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::EraseCloudAccount { dry_run } => {
                if let Some(vault) = state.vault.as_ref() {
                    let opts = EraseOptions {
                        dry_run,
                        ..EraseOptions::default()
                    };
                    match vault.privatebase().account().erase(opts).await {
                        Ok(outcome) => {
                            let (summary, receipt_json) = match outcome {
                                EraseOutcome::DryRun {
                                    local_database_count,
                                    sole_owned_share_labels,
                                    joined_share_count,
                                    published_link_count,
                                    ..
                                } => (
                                    format!(
                                        "{local_database_count} local db(s), {} sole-owned share(s), {joined_share_count} joined share(s), {published_link_count} link(s)",
                                        sole_owned_share_labels.len()
                                    ),
                                    None,
                                ),
                                EraseOutcome::Pending {
                                    erasure_id_hex,
                                    queued_locally,
                                } => (
                                    if queued_locally {
                                        format!("Erasure queued offline ({erasure_id_hex})")
                                    } else {
                                        format!("Erasure pending on server ({erasure_id_hex})")
                                    },
                                    None,
                                ),
                                EraseOutcome::Erased {
                                    receipt,
                                    local_wiped,
                                } => (
                                    if local_wiped {
                                        "Cloud account and local vault erased.".to_owned()
                                    } else {
                                        "Cloud account erased.".to_owned()
                                    },
                                    serde_json::to_string_pretty(&receipt).ok(),
                                ),
                            };
                            inbox.push(WorkerEvent::AccountErasureOutcome {
                                dry_run,
                                summary,
                                receipt_json,
                            });
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("Cloud account erasure failed: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::GrantSeat { request } => {
                if let Some(vault) = state.vault.as_ref() {
                    let mgr = ArxiphAgentManager::new(vault)
                        .with_project_config(state.client_config.clone());
                    match mgr.grant_seat(*request).await {
                        Ok(invite) => {
                            inbox.push(WorkerEvent::SeatGranted(Box::new(invite)));
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to grant agent seat: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::RevokeSeat {
                grant_id,
                wipe_advisory,
            } => {
                if let Some(vault) = state.vault.as_ref() {
                    let mgr = ArxiphAgentManager::new(vault)
                        .with_project_config(state.client_config.clone());
                    match mgr.revoke_seat(&grant_id, wipe_advisory).await {
                        Ok(()) => {
                            inbox.push(WorkerEvent::SeatRevoked { grant_id });
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to revoke agent seat: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::MergeProposal { proposal_id } => {
                if let Some(vault) = state.vault.as_ref() {
                    let mgr = ArxiphAgentManager::new(vault)
                        .with_project_config(state.client_config.clone());
                    match mgr.merge_proposal(&proposal_id).await {
                        Ok(()) => {
                            inbox.push(WorkerEvent::ProposalResolved {
                                proposal_id,
                                merged: true,
                            });
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to merge proposal: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::RejectProposal {
                proposal_id,
                reason,
            } => {
                if let Some(vault) = state.vault.as_ref() {
                    let mgr = ArxiphAgentManager::new(vault)
                        .with_project_config(state.client_config.clone());
                    match mgr.reject_proposal(&proposal_id, reason.as_deref()).await {
                        Ok(()) => {
                            inbox.push(WorkerEvent::ProposalResolved {
                                proposal_id,
                                merged: false,
                            });
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => inbox.push(WorkerEvent::Error {
                            message: format!("failed to reject proposal: {err}"),
                        }),
                    }
                }
            }
            WorkerCommand::Views(views_cmd) => {
                if crate::views_worker::handle_views_command(
                    state.vault.as_ref(),
                    views_cmd,
                    &inbox,
                )
                .await
                {
                    schedule_refresh(&cmd_tx, &state.refresh_pending);
                }
            }
            WorkerCommand::Contacts(cmd) => {
                if state.contacts_attach_pending {
                    state.contacts_attach_pending = false;
                    attach_contacts(&mut state, &inbox).await;
                }
                if crate::contacts_worker::handle_contacts_command(
                    state.vault.as_ref(),
                    cmd,
                    &mut state.contacts,
                    &inbox,
                )
                .await
                {
                    schedule_refresh(&cmd_tx, &state.refresh_pending);
                }
                install_display_watches(&mut state, &inbox);
            }
            WorkerCommand::FeatureViews(w4_cmd) => {
                if crate::feature_views_worker::handle_feature_views_command(
                    state.vault.as_ref(),
                    w4_cmd,
                    &mut state.pending_import_bytes,
                    &inbox,
                )
                .await
                {
                    schedule_refresh(&cmd_tx, &state.refresh_pending);
                }
                install_display_watches(&mut state, &inbox);
            }
            WorkerCommand::RegisterApnsPushWake {
                token_hex,
                bundle_id,
                sandbox,
            } => {
                if let Some(vault) = state.vault.as_ref() {
                    let cleaned: String = token_hex
                        .chars()
                        .filter(|c| !c.is_whitespace() && *c != '<' && *c != '>')
                        .collect();
                    let decoded = if cleaned.len() >= 64 && cleaned.len().is_multiple_of(2) {
                        (0..cleaned.len())
                            .step_by(2)
                            .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16))
                            .collect::<Result<Vec<u8>, _>>()
                            .ok()
                    } else {
                        None
                    };
                    if let Some(token_bytes) = decoded {
                        let pb = vault.privatebase();
                        let channel = privatebase::DeviceWakeChannel::Apns {
                            token: token_bytes,
                            bundle_id: bundle_id.trim().to_owned(),
                            environment: if sandbox {
                                privatebase::ApnsEnvironment::Sandbox
                            } else {
                                privatebase::ApnsEnvironment::Production
                            },
                        };
                        if let Err(err) = pb.set_wake(privatebase::Wake::Auto) {
                            tracing::warn!(error = %err, "failed to enable Private Base auto push wake");
                        }
                        if let Err(err) = privatebase::wake::set_device_channel(channel.clone()) {
                            tracing::warn!(error = %err, "failed to register global APNs push wake channel");
                        }
                        if let Err(err) = pb.set_wake_device_channel(Some(channel))
                            && privatebase::error_code(&err) != 7710
                        {
                            tracing::warn!(error = %err, "failed to attach APNs push wake channel to vault");
                        }
                    } else {
                        tracing::warn!("ignoring malformed APNs device token hex string");
                    }
                }
            }
            WorkerCommand::HandlePushWakeJson { payload_json, ack } => {
                let reopened = state.suspended && resume_vault(&mut state, &cmd_tx, &inbox).await;
                let mut synced = false;
                if let Some(vault) = state.vault.as_ref()
                    && let Some(raw_envelope) = privatebase::wake::extract_payload(&payload_json)
                {
                    let outcome = vault.privatebase().handle_wake(&raw_envelope).await;
                    synced = matches!(
                        outcome.kind,
                        privatebase::WakeOutcomeKind::Synced
                            | privatebase::WakeOutcomeKind::PartiallySynced
                    );
                    if synced {
                        schedule_refresh(&cmd_tx, &state.refresh_pending);
                    }
                }
                if reopened {
                    let closed = suspend_vault(&mut state, &inbox).await;
                    inbox.push(WorkerEvent::VaultSuspended { closed });
                }
                if let Some(ack) = ack {
                    let _ = ack.send(synced);
                }
            }
            WorkerCommand::RunBoundedSync { max_ms, ack } => {
                let reopened = state.suspended && resume_vault(&mut state, &cmd_tx, &inbox).await;
                let mut ok = false;
                if let Some(vault) = state.vault.as_ref() {
                    match vault
                        .privatebase()
                        .sync_for_at_most(Duration::from_millis(max_ms))
                        .await
                    {
                        Ok(_) => {
                            ok = true;
                            schedule_refresh(&cmd_tx, &state.refresh_pending);
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "bounded background sync failed");
                        }
                    }
                }
                if reopened {
                    let closed = suspend_vault(&mut state, &inbox).await;
                    inbox.push(WorkerEvent::VaultSuspended { closed });
                }
                if let Some(ack) = ack {
                    let _ = ack.send(ok);
                }
            }
            WorkerCommand::Desktop(desktop_cmd) => {
                #[cfg(target_os = "ios")]
                {
                    use crate::desktop_state::{DesktopCommand, DesktopEvent};
                    match desktop_cmd {
                        DesktopCommand::StartIpcServer | DesktopCommand::StopIpcServer => {
                            inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcServerStatus {
                                listening: false,
                                detail: Some(
                                    "Local Unix-socket IPC is not available on iOS; use iOS AutoFill (ArxiphCredentialProvider)."
                                        .to_owned(),
                                ),
                            }));
                        }
                        DesktopCommand::StartSshAgent | DesktopCommand::StopSshAgent => {
                            inbox.push(WorkerEvent::Desktop(DesktopEvent::SshAgentStatus {
                                listening: false,
                                endpoint_display: None,
                                detail: Some(
                                    "Local OpenSSH agent sockets are not available inside the iOS sandbox."
                                        .to_owned(),
                                ),
                            }));
                        }
                        DesktopCommand::StartMcpServer { .. }
                        | DesktopCommand::StopMcpServer
                        | DesktopCommand::EnsureMcpToken
                        | DesktopCommand::RotateMcpToken => {
                            inbox.push(WorkerEvent::Desktop(DesktopEvent::McpServerStatus {
                                running: false,
                                bound_addr: None,
                                endpoint_url: None,
                                last_error: Some(
                                    "Local loopback MCP server is desktop-only; iOS sandbox blocks local CLI daemon sockets."
                                        .to_owned(),
                                ),
                            }));
                        }
                        DesktopCommand::StartOutboundProxy { .. }
                        | DesktopCommand::StopOutboundProxy
                        | DesktopCommand::ToggleProtocolEndpoint { .. }
                        | DesktopCommand::PlanConnectTool { .. }
                        | DesktopCommand::ApplyConnectTool { .. }
                        | DesktopCommand::DisconnectTool { .. }
                        | DesktopCommand::RespondAgentApproval { .. } => {
                            inbox.push(WorkerEvent::Desktop(DesktopEvent::OutboundProxyStatus {
                                running: false,
                                bound_addr: None,
                                ca_pem_path: None,
                                last_error: Some(
                                    "Local outbound HTTP proxy and CLI tool Connect are desktop-only."
                                        .to_owned(),
                                ),
                            }));
                        }
                        DesktopCommand::RespondIpcApproval { .. }
                        | DesktopCommand::RespondIpcApprovalVerified { .. } => {}
                        DesktopCommand::SubmitCtapPin { prompt_id, pin } => {
                            state.ctap_bridge.submit_pin(prompt_id, pin);
                        }
                        DesktopCommand::SelectCtapAccount { prompt_id, index } => {
                            state.ctap_bridge.select_account(prompt_id, index);
                        }
                        DesktopCommand::CancelCtapPrompt { prompt_id } => {
                            state.ctap_bridge.cancel(prompt_id);
                        }
                    }
                    continue;
                }
                #[cfg(not(target_os = "ios"))]
                {
                    use crate::desktop_state::{DesktopCommand, DesktopEvent};
                    match desktop_cmd {
                        DesktopCommand::StartIpcServer => {
                            if state.ipc_server.is_none() {
                                let server_res = match arxiph_platform::ipc::PersistentIpcServerStore::load_or_create_default() {
                                Ok(store) => crate::desktop::ipc_server::IpcServerHandle::start_persistent(
                                    None,
                                    Arc::clone(&state.shared_vault),
                                    inbox.clone(),
                                    Arc::clone(&state.ipc_approvals),
                                    Arc::new(RwLock::new(store)),
                                ),
                                Err(_) => crate::desktop::ipc_server::IpcServerHandle::start(
                                    None,
                                    Arc::clone(&state.shared_vault),
                                    inbox.clone(),
                                    Arc::clone(&state.ipc_approvals),
                                ),
                            };
                                match server_res {
                                    Ok(handle) => {
                                        state.ipc_server = Some(handle);
                                    }
                                    Err(err) => {
                                        inbox.push(WorkerEvent::Desktop(
                                            DesktopEvent::IpcServerStatus {
                                                listening: false,
                                                detail: Some(format!(
                                                    "Local IPC server unavailable: {err}"
                                                )),
                                            },
                                        ));
                                    }
                                }
                            }
                        }
                        DesktopCommand::StopIpcServer => {
                            if let Some(mut srv) = state.ipc_server.take() {
                                srv.stop(&inbox);
                            }
                        }
                        DesktopCommand::StartSshAgent => {
                            if state.ssh_agent.is_none() {
                                match crate::desktop::ssh_agent::DesktopSshAgentHandle::start(
                                    None,
                                    Arc::clone(&state.shared_vault),
                                    inbox.clone(),
                                    Arc::clone(&state.ipc_approvals),
                                ) {
                                    Ok(handle) => {
                                        state.ssh_agent = Some(handle);
                                    }
                                    Err(err) => {
                                        inbox.push(WorkerEvent::Desktop(
                                            DesktopEvent::SshAgentStatus {
                                                listening: false,
                                                endpoint_display: None,
                                                detail: Some(format!(
                                                    "OpenSSH agent failed to start: {err}"
                                                )),
                                            },
                                        ));
                                    }
                                }
                            }
                        }
                        DesktopCommand::StopSshAgent => {
                            if let Some(mut handle) = state.ssh_agent.take() {
                                handle.stop(&inbox);
                            }
                        }
                        DesktopCommand::StartMcpServer { host, port } => {
                            let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
                                inbox.push(WorkerEvent::Desktop(DesktopEvent::McpServerStatus {
                                    running: false,
                                    bound_addr: None,
                                    endpoint_url: None,
                                    last_error: Some(
                                        "Unlock a vault before starting the local MCP server."
                                            .to_owned(),
                                    ),
                                }));
                                continue;
                            };
                            let bind_addr =
                                match crate::desktop::mcp_server::validate_mcp_bind_input(
                                    &host,
                                    &port.to_string(),
                                ) {
                                    Ok(addr) => addr,
                                    Err(err) => {
                                        inbox.push(WorkerEvent::Desktop(
                                            DesktopEvent::McpServerStatus {
                                                running: false,
                                                bound_addr: None,
                                                endpoint_url: None,
                                                last_error: Some(err),
                                            },
                                        ));
                                        continue;
                                    }
                                };
                            if let Some(prev) = state.mcp_server.take() {
                                prev.stop(&inbox).await;
                            }
                            let vault_key = state
                                .vault_path
                                .as_deref()
                                .map(crate::desktop::mcp_server::vault_settings_key)
                                .unwrap_or_else(|| state.vault_name.clone());
                            match crate::desktop::mcp_server::load_or_create_bearer_token(
                                &vault_key, false,
                            ) {
                                Ok((token, verifier)) => {
                                    let masked = crate::desktop::mcp_server::mask_bearer_token(
                                        token.expose_secret(),
                                    );
                                    inbox.push(WorkerEvent::Desktop(DesktopEvent::McpTokenReady {
                                        token,
                                        masked,
                                    }));
                                    match crate::desktop::mcp_server::DesktopMcpServerHandle::start(
                                        bind_addr,
                                        vault,
                                        state.vault_name.clone(),
                                        verifier,
                                        inbox.clone(),
                                    )
                                    .await
                                    {
                                        Ok(handle) => {
                                            state.mcp_server = Some(handle);
                                        }
                                        Err(err) => {
                                            tracing::warn!(error = %err, "failed to start local HTTP MCP server");
                                            inbox.push(WorkerEvent::Desktop(
                                                DesktopEvent::McpServerStatus {
                                                    running: false,
                                                    bound_addr: None,
                                                    endpoint_url: None,
                                                    last_error: Some(err),
                                                },
                                            ));
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to load MCP bearer token");
                                    inbox.push(WorkerEvent::Desktop(
                                        DesktopEvent::McpServerStatus {
                                            running: false,
                                            bound_addr: None,
                                            endpoint_url: None,
                                            last_error: Some(err),
                                        },
                                    ));
                                }
                            }
                        }
                        DesktopCommand::StopMcpServer => {
                            if let Some(mcp) = state.mcp_server.take() {
                                mcp.stop(&inbox).await;
                            } else {
                                inbox.push(WorkerEvent::Desktop(DesktopEvent::McpServerStatus {
                                    running: false,
                                    bound_addr: None,
                                    endpoint_url: None,
                                    last_error: None,
                                }));
                            }
                        }
                        DesktopCommand::StartOutboundProxy { host, port } => {
                            let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
                                inbox
                                    .push(WorkerEvent::Desktop(DesktopEvent::OutboundProxyStatus {
                                    running: false,
                                    bound_addr: None,
                                    ca_pem_path: None,
                                    last_error: Some(
                                        "Unlock a vault before starting the local outbound proxy."
                                            .to_owned(),
                                    ),
                                }));
                                continue;
                            };
                            let bind_addr =
                                match crate::desktop::agent_proxy::validate_proxy_bind_strings(
                                    &host,
                                    &port.to_string(),
                                ) {
                                    Ok(addr) => addr,
                                    Err(err) => {
                                        inbox.push(WorkerEvent::Desktop(
                                            DesktopEvent::OutboundProxyStatus {
                                                running: false,
                                                bound_addr: None,
                                                ca_pem_path: None,
                                                last_error: Some(err),
                                            },
                                        ));
                                        continue;
                                    }
                                };
                            if let Some(prev) = state.agent_proxy.take() {
                                prev.stop(&inbox);
                            }
                            let data_dir = crate::desktop::agent_proxy::app_data_dir();
                            let vault_id = state
                                .vault_path
                                .as_deref()
                                .map(crate::desktop::mcp_server::vault_settings_key)
                                .unwrap_or_else(|| state.vault_name.clone());
                            match crate::desktop::agent_proxy::DesktopAgentProxyRuntime::start(
                                bind_addr,
                                vault,
                                &vault_id,
                                &data_dir,
                                inbox.clone(),
                            )
                            .await
                            {
                                Ok(rt) => {
                                    state.agent_proxy = Some(rt);
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to start local outbound proxy");
                                    inbox.push(WorkerEvent::Desktop(
                                        DesktopEvent::OutboundProxyStatus {
                                            running: false,
                                            bound_addr: None,
                                            ca_pem_path: None,
                                            last_error: Some(err),
                                        },
                                    ));
                                }
                            }
                        }
                        DesktopCommand::StopOutboundProxy => {
                            if let Some(proxy) = state.agent_proxy.take() {
                                proxy.stop(&inbox);
                            } else {
                                inbox.push(WorkerEvent::Desktop(
                                    DesktopEvent::OutboundProxyStatus {
                                        running: false,
                                        bound_addr: None,
                                        ca_pem_path: None,
                                        last_error: None,
                                    },
                                ));
                            }
                        }
                        DesktopCommand::ToggleProtocolEndpoint { endpoint_id } => {
                            let data_dir = crate::desktop::agent_proxy::app_data_dir();
                            let vault_id = state
                                .vault_path
                                .as_deref()
                                .map(crate::desktop::mcp_server::vault_settings_key)
                                .unwrap_or_else(|| state.vault_name.clone());
                            if let Ok(mut configs) =
                                arxiph_proxy::endpoints::ProtocolEndpointStore::load(
                                    &data_dir, &vault_id,
                                )
                            {
                                if let Some(ep) = configs.iter_mut().find(|e| e.id == endpoint_id) {
                                    ep.enabled = !ep.enabled;
                                }
                                let _ = arxiph_proxy::endpoints::ProtocolEndpointStore::save(
                                    &data_dir, &vault_id, &configs,
                                );
                            }
                        }
                        DesktopCommand::PlanConnectTool { tool_slug } => {
                            let data_dir = crate::desktop::agent_proxy::app_data_dir();
                            if let (Some(tool), Ok(paths)) = (
                                crate::desktop::agent_proxy::tool_from_slug(&tool_slug),
                                crate::desktop::agent_proxy::resolve_connect_paths(&data_dir),
                            ) {
                                let vault_key = state
                                    .vault_path
                                    .as_deref()
                                    .map(crate::desktop::mcp_server::vault_settings_key)
                                    .unwrap_or_else(|| state.vault_name.clone());
                                let seat_id = format!("seat-{}", tool.slug());
                                let mcp_tok =
                                    match crate::desktop::mcp_server::load_or_create_bearer_token(
                                        &vault_key, false,
                                    ) {
                                        Ok((t, _)) => t,
                                        Err(err) => {
                                            tracing::warn!(error = %err, "failed to load MCP bearer token for tool plan");
                                            inbox.push(WorkerEvent::Error {
                                                message: format!(
                                                    "Unable to prepare tool connection: {err}"
                                                ),
                                            });
                                            continue;
                                        }
                                    };
                                let proxy_tok = match crate::desktop::agent_proxy::load_or_create_seat_proxy_token(
                                    &vault_key, &seat_id, false,
                                ) {
                                    Ok(t) => t,
                                    Err(err) => {
                                        tracing::warn!(error = %err, "failed to load per-seat proxy token for tool plan");
                                        inbox.push(WorkerEvent::Error {
                                            message: format!(
                                                "Unable to prepare tool connection: {err}"
                                            ),
                                        });
                                        continue;
                                    }
                                };
                                let mcp_url = state
                                    .mcp_server
                                    .as_ref()
                                    .map(|m| format!("http://{}/mcp", m.bound_addr()))
                                    .unwrap_or_else(|| "http://127.0.0.1:7460/mcp".to_owned());
                                let proxy_addr = state
                                    .agent_proxy
                                    .as_ref()
                                    .and_then(|p| p.bound_addr_string())
                                    .unwrap_or_else(|| "127.0.0.1:7461".to_owned());
                                let ca_path = state
                                    .agent_proxy
                                    .as_ref()
                                    .map(|p| p.ca_pem_path().to_path_buf())
                                    .unwrap_or_else(|| {
                                        data_dir.join("ca").join("arxiph-local-ca.pem")
                                    });
                                match crate::desktop::agent_proxy::build_connect_plan(
                                    tool,
                                    &paths,
                                    &mcp_url,
                                    &mcp_tok,
                                    &proxy_addr,
                                    &proxy_tok,
                                    &ca_path,
                                ) {
                                    Ok(plan) => {
                                        inbox.push(WorkerEvent::Desktop(
                                            DesktopEvent::ConnectDiffReady(
                                                crate::desktop_state::ConnectDiffPreviewModal {
                                                    tool_slug: tool.slug().to_owned(),
                                                    tool_name: tool.display_name().to_owned(),
                                                    target_path: plan
                                                        .target_path
                                                        .to_string_lossy()
                                                        .into_owned(),
                                                    diff_text: plan.redacted_diff_preview,
                                                    cert_note: tool.cert_note().to_owned(),
                                                },
                                            ),
                                        ));
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, "failed to plan tool connect");
                                    }
                                }
                            }
                        }
                        DesktopCommand::ApplyConnectTool { tool_slug } => {
                            let data_dir = crate::desktop::agent_proxy::app_data_dir();
                            if let (Some(tool), Ok(paths)) = (
                                crate::desktop::agent_proxy::tool_from_slug(&tool_slug),
                                crate::desktop::agent_proxy::resolve_connect_paths(&data_dir),
                            ) {
                                let vault_key = state
                                    .vault_path
                                    .as_deref()
                                    .map(crate::desktop::mcp_server::vault_settings_key)
                                    .unwrap_or_else(|| state.vault_name.clone());
                                let seat_id = format!("seat-{}", tool.slug());
                                let mcp_tok =
                                    match crate::desktop::mcp_server::load_or_create_bearer_token(
                                        &vault_key, false,
                                    ) {
                                        Ok((t, _)) => t,
                                        Err(err) => {
                                            tracing::warn!(error = %err, "refusing to connect tool without keystore MCP bearer token");
                                            inbox.push(WorkerEvent::Error {
                                            message: format!(
                                                "Failed to load MCP bearer token from keystore: {err}"
                                            ),
                                        });
                                            continue;
                                        }
                                    };
                                let proxy_tok = match crate::desktop::agent_proxy::load_or_create_seat_proxy_token(
                                    &vault_key, &seat_id, false,
                                ) {
                                    Ok(t) => t,
                                    Err(err) => {
                                        tracing::warn!(error = %err, "refusing to connect tool without per-seat proxy token");
                                        inbox.push(WorkerEvent::Error {
                                            message: format!(
                                                "Failed to load per-seat proxy token from keystore: {err}"
                                            ),
                                        });
                                        continue;
                                    }
                                };
                                let mcp_url = state
                                    .mcp_server
                                    .as_ref()
                                    .map(|m| format!("http://{}/mcp", m.bound_addr()))
                                    .unwrap_or_else(|| "http://127.0.0.1:7460/mcp".to_owned());
                                let proxy_addr = state
                                    .agent_proxy
                                    .as_ref()
                                    .and_then(|p| p.bound_addr_string())
                                    .unwrap_or_else(|| "127.0.0.1:7461".to_owned());
                                let ca_path = state
                                    .agent_proxy
                                    .as_ref()
                                    .map(|p| p.ca_pem_path().to_path_buf())
                                    .unwrap_or_else(|| {
                                        data_dir.join("ca").join("arxiph-local-ca.pem")
                                    });
                                match crate::desktop::agent_proxy::execute_connect(
                                    tool,
                                    &paths,
                                    &mcp_url,
                                    &mcp_tok,
                                    &proxy_addr,
                                    &proxy_tok,
                                    &ca_path,
                                ) {
                                    Ok(_) => {
                                        let rows =
                                            crate::desktop::agent_proxy::inspect_all_tool_rows(
                                                &paths,
                                            );
                                        inbox.push(WorkerEvent::Desktop(
                                            DesktopEvent::ConnectToolsUpdated(rows),
                                        ));
                                    }
                                    Err(err) => {
                                        tracing::warn!(error = %err, "failed to connect tool");
                                        inbox.push(WorkerEvent::Error {
                                            message: format!("Failed to connect tool: {err}"),
                                        });
                                    }
                                }
                            }
                        }
                        DesktopCommand::DisconnectTool { tool_slug } => {
                            let data_dir = crate::desktop::agent_proxy::app_data_dir();
                            if let (Some(tool), Ok(paths)) = (
                                crate::desktop::agent_proxy::tool_from_slug(&tool_slug),
                                crate::desktop::agent_proxy::resolve_connect_paths(&data_dir),
                            ) && crate::desktop::agent_proxy::execute_disconnect(tool, &paths)
                                .is_ok()
                            {
                                let vault_key = state
                                    .vault_path
                                    .as_deref()
                                    .map(crate::desktop::mcp_server::vault_settings_key)
                                    .unwrap_or_else(|| state.vault_name.clone());
                                let seat_id = format!("seat-{}", tool.slug());
                                let _ = crate::desktop::agent_proxy::delete_seat_proxy_token(
                                    &vault_key, &seat_id,
                                );
                                let rows =
                                    crate::desktop::agent_proxy::inspect_all_tool_rows(&paths);
                                inbox.push(WorkerEvent::Desktop(
                                    DesktopEvent::ConnectToolsUpdated(rows),
                                ));
                            }
                        }
                        DesktopCommand::RespondAgentApproval { request_id, choice } => {
                            if let Some(proxy) = &state.agent_proxy {
                                let _ = proxy.resolve_approval(request_id, choice);
                            }
                        }
                        DesktopCommand::EnsureMcpToken => {
                            let vault_key = state
                                .vault_path
                                .as_deref()
                                .map(crate::desktop::mcp_server::vault_settings_key)
                                .unwrap_or_else(|| state.vault_name.clone());
                            match crate::desktop::mcp_server::load_or_create_bearer_token(
                                &vault_key, false,
                            ) {
                                Ok((token, _verifier)) => {
                                    let masked = crate::desktop::mcp_server::mask_bearer_token(
                                        token.expose_secret(),
                                    );
                                    inbox.push(WorkerEvent::Desktop(DesktopEvent::McpTokenReady {
                                        token,
                                        masked,
                                    }));
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to ensure MCP bearer token");
                                    inbox.push(WorkerEvent::Desktop(
                                        DesktopEvent::McpServerStatus {
                                            running: state.mcp_server.is_some(),
                                            bound_addr: state
                                                .mcp_server
                                                .as_ref()
                                                .map(|h| h.bound_addr().to_string()),
                                            endpoint_url: state
                                                .mcp_server
                                                .as_ref()
                                                .map(|h| h.endpoint_url().to_owned()),
                                            last_error: Some(err),
                                        },
                                    ));
                                }
                            }
                        }
                        DesktopCommand::RotateMcpToken => {
                            let vault_key = state
                                .vault_path
                                .as_deref()
                                .map(crate::desktop::mcp_server::vault_settings_key)
                                .unwrap_or_else(|| state.vault_name.clone());
                            match crate::desktop::mcp_server::load_or_create_bearer_token(
                                &vault_key, true,
                            ) {
                                Ok((token, verifier)) => {
                                    let masked = crate::desktop::mcp_server::mask_bearer_token(
                                        token.expose_secret(),
                                    );
                                    inbox.push(WorkerEvent::Desktop(DesktopEvent::McpTokenReady {
                                        token,
                                        masked,
                                    }));
                                    if let Some(prev) = state.mcp_server.take() {
                                        let prev_addr = prev.bound_addr();
                                        prev.stop(&inbox).await;
                                        if let Some(vault) = state.vault.as_ref().map(Arc::clone) {
                                            match crate::desktop::mcp_server::DesktopMcpServerHandle::start(
                                            prev_addr,
                                            vault,
                                            state.vault_name.clone(),
                                            verifier,
                                            inbox.clone(),
                                        )
                                        .await
                                        {
                                            Ok(handle) => {
                                                state.mcp_server = Some(handle);
                                            }
                                            Err(err) => {
                                                tracing::warn!(error = %err, "failed to restart MCP server after token rotation");
                                                inbox.push(WorkerEvent::Desktop(
                                                    DesktopEvent::McpServerStatus {
                                                        running: false,
                                                        bound_addr: None,
                                                        endpoint_url: None,
                                                        last_error: Some(err),
                                                    },
                                                ));
                                            }
                                        }
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "failed to rotate MCP bearer token");
                                    inbox.push(WorkerEvent::Desktop(
                                        DesktopEvent::McpServerStatus {
                                            running: state.mcp_server.is_some(),
                                            bound_addr: state
                                                .mcp_server
                                                .as_ref()
                                                .map(|h| h.bound_addr().to_string()),
                                            endpoint_url: state
                                                .mcp_server
                                                .as_ref()
                                                .map(|h| h.endpoint_url().to_owned()),
                                            last_error: Some(err),
                                        },
                                    ));
                                }
                            }
                        }
                        DesktopCommand::RespondIpcApproval {
                            request_id,
                            approved,
                        } => {
                            state.ipc_approvals.resolve(request_id, approved);
                        }
                        DesktopCommand::RespondIpcApprovalVerified {
                            request_id,
                            password,
                        } => {
                            // UV = 1 only after a real Argon2id master-password check against the
                            // account password envelope; anything else denies (fail closed).
                            let verified = state.vault.as_ref().is_some_and(|vault| {
                                !vault.is_locked()
                                    && matches!(
                                        vault.verify_account_password(&password),
                                        Ok(Some(true))
                                    )
                            });
                            drop(password);
                            state
                                .ipc_approvals
                                .resolve_verified(request_id, verified, verified);
                            if !verified {
                                inbox.push(WorkerEvent::Error {
                                    message: "Master password verification failed. The passkey \
                                              request was denied."
                                        .to_owned(),
                                });
                            }
                        }
                        DesktopCommand::SubmitCtapPin { prompt_id, pin } => {
                            state.ctap_bridge.submit_pin(prompt_id, pin);
                        }
                        DesktopCommand::SelectCtapAccount { prompt_id, index } => {
                            state.ctap_bridge.select_account(prompt_id, index);
                        }
                        DesktopCommand::CancelCtapPrompt { prompt_id } => {
                            state.ctap_bridge.cancel(prompt_id);
                        }
                    }
                }
            }
        }
        // This worker runs on a single-threaded Tokio runtime. Yield once between commands so
        // spawned background tasks (such as Private Base's `after_reopen` `SyncService::start`
        // and `sync_ready_task`) are never starved by synchronous command polling.
        if urgent_rx.is_empty() {
            tokio::task::yield_now().await;
        }
    }
}

/// Returns `true` when `db_path` does not yet exist or lacks a configured Private Base
/// `.privatebase-lock` unlock envelope, so the UI can show first-run master-password setup
/// immediately on Frame 1 before the background open completes.
#[must_use]
pub fn vault_requires_first_run_setup(db_path: &std::path::Path) -> bool {
    vault_initial_onboarding_stage(db_path) == OnboardingStage::NotStarted
}

/// Remove an unconfigured, zero-item first-run placeholder database and its Private Base sidecar
/// files before starting a QR device-join recovery request or invite join on `db_path`.
async fn remove_empty_first_run_placeholder(db_path: &Path) {
    remove_file_retry_sharing(db_path).await;
    for suffix in [
        "-wal",
        "-shm",
        "-journal",
        ".privatebase-account.json",
        ".privatebase-recovery",
        ".privatebase-kit-pending",
        ".privatebase-auth",
        ".privatebase-auth-seen",
        ".privatebase-pending",
        ".privatebase-lock",
        ".arxiph-onboarding",
        ".arxiph-joined",
    ] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        remove_file_retry_sharing(&PathBuf::from(sidecar)).await;
    }
}

async fn remove_file_retry_sharing(path: &Path) {
    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(path);
    }
    #[cfg(windows)]
    {
        for _ in 0..80 {
            match fs::remove_file(path) {
                Ok(()) => return,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
                Err(err) if matches!(err.raw_os_error(), Some(32 | 33)) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(_) => return,
            }
        }
    }
}

fn vault_exists_at_path(target_path: &Path) -> bool {
    target_path.exists()
        || privatebase::sync_engine::app_lock::envelope_path_for(target_path).exists()
        || append_path_suffix(target_path, ".privatebase-account.json").exists()
}

fn read_existing_account_id(
    state: &WorkerState,
    target_path: &Path,
) -> Option<privatebase::sync_engine::StorageId> {
    if state.vault_path.as_deref() == Some(target_path)
        && let Some(vault) = state.vault.as_ref()
        && let Ok(db) = vault.privatebase().database()
    {
        return Some(db.storage_id());
    }
    let account_file = append_path_suffix(target_path, ".privatebase-account.json");
    let mut bytes = fs::read(&account_file).ok()?;
    let parsed =
        privatebase::sync_engine::AccountCredentials::from_json_bytes_with_recovery_vault(&bytes)
            .ok()
            .map(|(creds, _)| creds.storage_id);
    bytes.zeroize();
    parsed
}

/// Release and delete the empty, unconfigured first-run placeholder vault at `target_path` so a
/// device-approval recovery or invite join can create the account there.
///
/// Returns `false` (leaving everything untouched) when the path holds a configured vault, any
/// items, or a pre-existing file not opened by this worker as a first-run placeholder, so a join
/// can never overwrite real data.
async fn release_first_run_placeholder(state: &mut WorkerState, target_path: &Path) -> bool {
    if !vault_exists_at_path(target_path) {
        return true;
    }
    let has_lock_envelope =
        privatebase::sync_engine::app_lock::envelope_path_for(target_path).exists();
    if state.onboarding_stage != OnboardingStage::NotStarted || has_lock_envelope {
        return false;
    }
    let Some(vault) = state.vault.as_ref() else {
        return false;
    };
    if state.vault_path.as_deref() != Some(target_path) {
        return false;
    }
    // The placeholder has no unlock method, so the item API refuses it; count rows directly
    // (no secret is read).
    let placeholder_is_empty = vault
        .privatebase()
        .query("SELECT COUNT(*) FROM vault_items", ())
        .ok()
        .and_then(|res| {
            res.rows
                .first()
                .and_then(|row| privatebase::QueryRowExt::as_i64(row, 0))
        })
        == Some(0);
    if !placeholder_is_empty {
        return false;
    }
    release_vault_listeners(state);
    state.pending_recovery_kit = None;
    if let Ok(mut slot) = state.shared_vault.write() {
        *slot = None;
    }
    if let Some(mut arc_vault) = state.vault.take() {
        let unwrap_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        loop {
            match Arc::try_unwrap(arc_vault) {
                Ok(v) => {
                    let _ = v.close_with_grace(Duration::from_millis(500)).await;
                    break;
                }
                Err(shared) => {
                    if tokio::time::Instant::now() >= unwrap_deadline {
                        break;
                    }
                    arc_vault = shared;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
    remove_empty_first_run_placeholder(target_path).await;
    true
}

/// Guard a join targeting `target_path` against overwriting an existing personal vault or
/// creating a second vault file:
/// - if `target_path` already belongs to `incoming_account_id`, returns
///   [`ALREADY_PART_OF_ACCOUNT_MSG`] and does nothing;
/// - if nothing exists at `target_path`, allows the join in place;
/// - if `target_path` holds an empty, unconfigured first-run placeholder opened by this worker,
///   releases it in place (the same path onboarding uses);
/// - otherwise refuses with [`EXISTING_OTHER_ACCOUNT_VAULT_MSG`] without touching disk.
async fn prepare_join_target_path(
    state: &mut WorkerState,
    target_path: &Path,
    incoming_account_id: Option<privatebase::sync_engine::StorageId>,
) -> Result<(), String> {
    if let Some(incoming) = incoming_account_id
        && let Some(existing) = read_existing_account_id(state, target_path)
        && existing == incoming
    {
        return Err(ALREADY_PART_OF_ACCOUNT_MSG.to_owned());
    }
    if !release_first_run_placeholder(state, target_path).await {
        return Err(EXISTING_OTHER_ACCOUNT_VAULT_MSG.to_owned());
    }
    Ok(())
}

/// Join an existing Private Base account at `path` with a single-use enrolment invite (the same
/// API desktop **Create Device Invite** issues for). When `completes_onboarding` is set, the
/// first-run flow is marked complete and [`WorkerEvent::InviteScanJoined`] precedes `VaultOpened`.
async fn join_vault_with_invite(
    state: &mut WorkerState,
    path: PathBuf,
    invite_token: &str,
    completes_onboarding: bool,
    inbox: &WorkerInbox,
) -> Result<(), String> {
    let trimmed = invite_token.trim();
    if trimmed.is_empty() {
        return Err(
            "Could not join with this invite: device invite token must not be empty".to_owned(),
        );
    }
    // Decode the invite before touching disk or any local placeholder so we know its target
    // account id (for same-account detection) and never disturb local state on a bad token.
    let (decoded_invite, _) =
        privatebase::sync_engine::account_recovery::invite_v2::decode_invite_token_v2(trimmed)
            .map_err(|err| {
                let store_err = StoreError::from_privatebase(err);
                format!("Could not join with this invite: {store_err}")
            })?;
    let incoming_account_id = decoded_invite.storage_id;
    drop(decoded_invite);

    prepare_join_target_path(state, &path, Some(incoming_account_id)).await?;

    let pb_opts = local_vault_privatebase_options(state);
    let open_opts = VaultOpenOptions::new(state.vault_name.clone())
        .with_profile(state.vault_profile)
        .with_privatebase_options(pb_opts);
    let joined = ArxiphVault::join_with_invite(&path, trimmed, open_opts)
        .await
        .map_err(|err| format!("Could not join with this invite: {err}"))?;
    adopt_joined_vault(state, path, joined, completes_onboarding, inbox)
        .map_err(|err| format!("Could not join with this invite: {err}"))
}

/// Make a freshly joined vault at `path` (device invite or LAN pairing) the active vault: it
/// opens locked until an unlock method exists, its first sync is watched, and the UI follows.
fn adopt_joined_vault(
    state: &mut WorkerState,
    path: PathBuf,
    joined: ArxiphVault,
    completes_onboarding: bool,
    inbox: &WorkerInbox,
) -> Result<(), StoreError> {
    let vault = Arc::new(joined);
    crate::mobile_bridge::notify_backup_exclude(&path);
    // Recovery Kits belong to the account; joining never creates a second kit. The joined vault
    // has no unlock method yet, so it is never opened unlocked: the UI stays on mandatory
    // master-password creation until one exists.
    let stage = if vault.requires_unlock_method_setup() {
        OnboardingStage::MasterPasswordRequired
    } else {
        OnboardingStage::Complete
    };
    state.onboarding_stage = stage;
    if let Err(err) = save_onboarding_stage(&path, stage) {
        inbox.push(WorkerEvent::Error {
            message: format!("failed to persist onboarding stage: {err}"),
        });
    }
    if completes_onboarding {
        inbox.push(WorkerEvent::InviteScanJoined);
    }
    state.vault_path = Some(path);
    state.vault = Some(Arc::clone(&vault));
    if let Ok(mut slot) = state.shared_vault.write() {
        *slot = Some(Arc::clone(&vault));
    }
    let biometric_available = matches!(
        state.adapters.biometric.availability(),
        privatebase::BiometricAvailability::Available
    );
    inbox.push(WorkerEvent::VaultOpened {
        vault_name: state.vault_name.clone(),
        is_locked: true,
        is_first_run: false,
        onboarding_stage: stage,
        parked_updates_count: vault.park_status().parked_count,
        biometric_available,
        biometric_label: biometric_platform_label(&state.adapters),
        keystore_status: state.adapters.keystore_status,
    });
    bind_vault_listeners(state, &vault, inbox);
    if let Some(path) = state.vault_path.as_ref()
        && let Err(err) = write_private_file_atomic(&joined_marker_path(path), b"1")
    {
        tracing::warn!(error = %err, "failed to record the joined-device marker");
    }
    start_first_sync_watch(state, true);
    if !vault.is_locked() {
        // Only reachable for a joined vault that already carries an unlock method.
        vault.on_unlocked()?;
        vault.lock()?;
        inbox.push(WorkerEvent::VaultLocked {
            reason: "Vault locked".to_owned(),
        });
    }
    Ok(())
}

fn failed_scan_status(message: impl Into<String>) -> arxiph_store::invite_transfer::ScanStatus {
    arxiph_store::invite_transfer::ScanStatus {
        phase: arxiph_store::invite_transfer::ScanPhase::Failed(message.into()),
        ..Default::default()
    }
}

/// Feed one scanned/pasted payload into the phone-side invite scan session.
async fn handle_invite_scan_submit(
    state: &mut WorkerState,
    payload: SecretBytes,
    pasted: bool,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    if pasted {
        // A pasted code always starts a fresh scan/LAN attempt.
        lan_join::cancel(state);
        state.invite_scan = None;
        state.last_scan_status = None;
    }
    if lan_join::is_lan_pairing_payload(payload.expose_secret()) {
        let text = String::from_utf8_lossy(payload.expose_secret())
            .trim()
            .to_owned();
        lan_join::begin(state, text, cmd_tx);
        return;
    }
    let relay = state.client_config.relay_endpoint.clone();
    let session = state
        .invite_scan
        .get_or_insert_with(|| arxiph_store::invite_transfer::InviteScanSession::new(relay));
    match session.submit(payload.expose_secret()) {
        Ok(status) => {
            if let Some(mut events) = session.take_link_events() {
                let loopback = cmd_tx.clone();
                tokio::spawn(async move {
                    while let Some(ev) = events.recv().await {
                        if loopback.send(WorkerCommand::InviteScanLink(ev)).is_err() {
                            break;
                        }
                    }
                });
            }
            publish_scan_status(state, status, inbox).await;
        }
        Err(err) if pasted => {
            state.invite_scan = None;
            publish_scan_status(state, failed_scan_status(err.to_string()), inbox).await;
        }
        Err(err) => {
            // The camera also sees unrelated QR codes and stale frames; keep scanning.
            tracing::debug!(error = %err, "ignored scanned QR payload");
        }
    }
}

/// Push a scan status to the UI and native scanner, and join once the invite is ready.
async fn publish_scan_status(
    state: &mut WorkerState,
    status: arxiph_store::invite_transfer::ScanStatus,
    inbox: &WorkerInbox,
) {
    use arxiph_store::invite_transfer::ScanPhase;

    if state.last_scan_status.as_ref() == Some(&status) {
        return;
    }
    state.last_scan_status = Some(status.clone());
    crate::mobile_bridge::notify_invite_scan(&status);
    inbox.push(WorkerEvent::InviteScanUpdate(status.clone()));
    match status.phase {
        ScanPhase::Failed(_) => {
            state.invite_scan = None;
            state.invite_scan_join_path = None;
        }
        ScanPhase::Ready => {
            let Some(token) = state
                .invite_scan
                .as_mut()
                .and_then(arxiph_store::invite_transfer::InviteScanSession::take_token)
            else {
                return;
            };
            state.invite_scan = None;
            let join_path = state.invite_scan_join_path.take();
            let fail = |msg: String| {
                let failed = failed_scan_status(msg);
                crate::mobile_bridge::notify_invite_scan(&failed);
                inbox.push(WorkerEvent::InviteScanUpdate(failed));
            };
            let Some(path) = state.vault_path.clone().or(join_path) else {
                fail("No local vault path is configured.".to_owned());
                return;
            };
            if let Err(message) =
                join_vault_with_invite(state, path, token.as_str(), true, inbox).await
            {
                fail(message);
            }
            state.last_scan_status = None;
        }
        ScanPhase::Scanning | ScanPhase::AwaitingConfirmation { .. } => {}
    }
}

/// Sidecar/companion suffixes that belong to a local vault database file and must travel with
/// it when the vault is preserved as `.unreadable-<timestamp>`.
const VAULT_SIDECAR_SUFFIXES: &[&str] = &[
    "-wal",
    "-shm",
    "-journal",
    ".privatebase-account.json",
    ".privatebase-recovery",
    ".privatebase-kit-pending",
    ".privatebase-auth",
    ".privatebase-auth-seen",
    ".privatebase-pending",
    ".privatebase-lock",
    ".privatebase-parked",
    arxiph_store::DEFERRED_PARK_DIR_SUFFIX,
    ".privatebase-messages",
    ".arxiph-onboarding",
    ".arxiph-joined",
    arxiph_store::PENDING_SAVE_PK_SUFFIX,
    arxiph_store::PENDING_SAVES_DIR_SUFFIX,
];

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Format `now` as a filesystem-safe UTC timestamp (`YYYYMMDDTHHMMSSZ`).
fn utc_timestamp_compact(now: SystemTime) -> String {
    let secs = i64::try_from(
        now.duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hh, mm, ss) = (rem / 3_600, (rem % 3_600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}{month:02}{day:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Rename `db_path` and its existing sidecars to `<name>.unreadable-<timestamp>` (never
/// deleting anything) and return the preserved database path.
fn quarantine_unreadable_vault(db_path: &Path, now: SystemTime) -> std::io::Result<PathBuf> {
    let stamp = utc_timestamp_compact(now);
    let mut preserved = append_path_suffix(db_path, &format!(".unreadable-{stamp}"));
    let mut attempt = 2_u32;
    while preserved.exists() {
        preserved = append_path_suffix(db_path, &format!(".unreadable-{stamp}-{attempt}"));
        attempt = attempt.saturating_add(1);
    }
    fs::rename(db_path, &preserved)?;
    for suffix in VAULT_SIDECAR_SUFFIXES {
        let src = append_path_suffix(db_path, suffix);
        if src.exists() {
            let dst = append_path_suffix(&preserved, suffix);
            if let Err(err) = fs::rename(&src, &dst) {
                tracing::warn!(
                    path = %src.display(),
                    target = %dst.display(),
                    error = %err,
                    "failed to preserve unreadable vault sidecar"
                );
            }
        }
    }
    Ok(preserved)
}

/// Build Private Base options for opening the local vault.
///
/// Pins [`LOCAL_VAULT_DATABASE_NAME`] so every entry point (Rune app worker and mobile FFI /
/// AutoFill extension) derives the same OS-keystore key slot from `(path, database name)`.
fn local_vault_privatebase_options(state: &WorkerState) -> privatebase::Options {
    let mut pb_opts = privatebase::Options::default()
        .database_name(LOCAL_VAULT_DATABASE_NAME)
        .keystore(resolve_quickstart_keystore_for(
            ARXIPH_SERVICE_NAME,
            state.keystore_selection.clone(),
        ));
    // The synchronizable platform recovery key store (iCloud Keychain) is opt-in only.
    if state.recovery_platform_key_opt_in
        && let Some(store) = state.adapters.platform_key_store.clone()
    {
        pb_opts = pb_opts.platform_key_store(store);
    }
    state
        .client_config
        .apply_to_privatebase_options(pb_opts)
        .network_enabled(!state.sync_paused)
}

/// Legacy Private Base database name used for the local vault before it was pinned to
/// [`LOCAL_VAULT_DATABASE_NAME`]; its OS-keystore slot is stale.
const LEGACY_LOCAL_VAULT_DATABASE_NAME: &str = "Personal";

/// Delete the stale pre-pin keystore slot (`privatebase-<stem>-Personal-<hash>`) for `path`.
///
/// Kept while a quarantined `<path>.unreadable-*` vault exists, because that preserved file may
/// only decrypt with the legacy key.
fn delete_stale_legacy_key_slot(vault: &ArxiphVault, path: &Path) {
    let legacy = privatebase::sync_engine::key_slot::default_key_slot(
        path,
        LEGACY_LOCAL_VAULT_DATABASE_NAME,
    );
    let current =
        privatebase::sync_engine::key_slot::default_key_slot(path, LOCAL_VAULT_DATABASE_NAME);
    if legacy == current || has_quarantined_sibling(path) {
        return;
    }
    let Some(keystore) = vault.lock_controller().keystore() else {
        return;
    };
    if let Err(err) = keystore.delete_key(&legacy) {
        tracing::debug!(error = %err, "stale legacy vault key slot not deleted");
    }
}

/// `true` when first-open-fix preserved an unreadable vault next to `path`.
fn has_quarantined_sibling(path: &Path) -> bool {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return false;
    };
    let prefix = format!("{name}.unreadable-");
    fs::read_dir(if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    })
    .map(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(&prefix))
        })
    })
    .unwrap_or(false)
}

/// Tear down every subscription and task bound to the open vault (watch streams, blob bridge,
/// agent events, invite broadcast/scan, pending approvals, transient secrets).
async fn release_vault_bindings(state: &mut WorkerState) {
    state.ipc_approvals.cancel_all();
    release_vault_listeners(state);
    state.blob_subscription = None;
    state.recovery_status_sub = None;
    if let (Some(sub_id), Some(vault)) = (state.agent_event_sub_id.take(), state.vault.as_ref()) {
        let _ = vault.privatebase().agents().unsubscribe(sub_id);
    }
    detach_contacts(state);
    state.pending_recovery_kit = None;
    state.pending_qr_approval = None;
    if let Some(task) = state.qr_request_task.take() {
        task.abort();
    }
    if let Some(b) = state.invite_broadcast.take() {
        b.close().await;
    }
    state.invite_scan = None;
    state.last_scan_status = None;
    state.onboarding_session_password = None;
    state.pending_import_bytes = None;
}

/// How long background suspension waits for transient vault clones (spawned tasks) to drop.
const SUSPEND_CLOSE_GRACE: Duration = Duration::from_secs(3);

/// Lock the vault, stop sync, and close the database file for background suspension. Returns
/// `true` once the SQLite handle is closed (or no vault was open).
async fn suspend_vault(state: &mut WorkerState, inbox: &WorkerInbox) -> bool {
    let Some(vault) = state.vault.clone() else {
        return true;
    };
    // The handle usually locked it already on the caller's thread (pre-emption); the UI is told
    // either way.
    let locked = if vault.is_locked() {
        true
    } else {
        match vault.lock() {
            Ok(_) => true,
            Err(StoreError::UnlockMethodNotConfigured) => false,
            Err(err) => {
                inbox.push(WorkerEvent::Error {
                    message: format!("failed to lock vault before suspending: {err}"),
                });
                false
            }
        }
    };
    if locked {
        inbox.push(WorkerEvent::VaultLocked {
            reason: "Vault locked while Arxiph is in the background".to_owned(),
        });
    }
    drop(vault);
    #[cfg(not(target_os = "ios"))]
    {
        if let Some(mcp) = state.mcp_server.take() {
            mcp.stop(inbox).await;
        }
        if let Some(proxy) = state.agent_proxy.take() {
            proxy.stop(inbox);
        }
    }
    release_vault_bindings(state).await;
    if let Ok(mut slot) = state.shared_vault.write() {
        *slot = None;
    }
    let Some(vault) = state.vault.take() else {
        return true;
    };
    state.suspended = true;
    close_vault_handle(vault, SUSPEND_CLOSE_GRACE).await
}

/// Close `vault` once every transient clone is dropped (bounded by `grace`). When it stays
/// shared, sync is stopped and `false` is returned.
async fn close_vault_handle(mut vault: Arc<ArxiphVault>, grace: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + grace;
    loop {
        match Arc::try_unwrap(vault) {
            Ok(owned) => return owned.close_with_grace(grace).await,
            Err(shared) => {
                if tokio::time::Instant::now() >= deadline {
                    shared.privatebase().stop_sync().await;
                    tracing::warn!("vault still shared at suspend; stopped sync only");
                    return false;
                }
                vault = shared;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Reopen a vault closed by [`suspend_vault`]. Private Base opens a password-protected vault
/// sealed, so the UI always returns to the lock (or master-password) screen.
async fn resume_vault(
    state: &mut WorkerState,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) -> bool {
    if state.vault.is_some() {
        return true;
    }
    if !state.suspended {
        return false;
    }
    let Some(path) = state.vault_path.clone() else {
        return false;
    };
    state.suspended = false;
    let vault_name = state.vault_name.clone();
    let profile = state.vault_profile;
    handle_open_vault(state, path, vault_name, profile, cmd_tx, inbox).await;
    state.vault.is_some()
}

async fn handle_open_vault(
    state: &mut WorkerState,
    path: PathBuf,
    vault_name: String,
    profile: VaultProfile,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    release_vault_listeners(state);

    let mut existed_before_open = path.exists();
    // Setup never completed (fresh install or an abandoned pre-setup placeholder): a leftover
    // vault that cannot be opened/decrypted must never block onboarding or surface an error.
    // A completed setup keeps the failure visible on the unlock screen and never moves the file.
    let onboarding_before_open = vault_initial_onboarding_stage(&path);
    let vault = match ArxiphVault::open(
        &path,
        VaultOpenOptions::new(vault_name.clone())
            .with_profile(profile)
            .with_privatebase_options(local_vault_privatebase_options(state)),
    )
    .await
    {
        Ok(v) => Arc::new(v),
        Err(err)
            if existed_before_open && onboarding_before_open == OnboardingStage::NotStarted =>
        {
            match quarantine_unreadable_vault(&path, SystemTime::now()) {
                Ok(preserved) => {
                    tracing::info!(
                        path = %path.display(),
                        preserved_as = %preserved.display(),
                        error = %err,
                        "preserved unreadable pre-onboarding vault; starting with a fresh vault"
                    );
                    existed_before_open = false;
                    match ArxiphVault::open(
                        &path,
                        VaultOpenOptions::new(vault_name.clone())
                            .with_profile(profile)
                            .with_privatebase_options(local_vault_privatebase_options(state)),
                    )
                    .await
                    {
                        Ok(v) => Arc::new(v),
                        Err(retry_err) => {
                            inbox.push(WorkerEvent::Error {
                                message: format!("unable to open vault: {retry_err}"),
                            });
                            return;
                        }
                    }
                }
                Err(rename_err) => {
                    inbox.push(WorkerEvent::Error {
                        message: format!(
                            "unable to open vault: {err} (also failed to preserve unreadable vault file: {rename_err})"
                        ),
                    });
                    return;
                }
            }
        }
        Err(err) => {
            inbox.push(WorkerEvent::Error {
                message: format!("unable to open vault: {err}"),
            });
            return;
        }
    };
    crate::mobile_bridge::notify_backup_exclude(&path);

    bind_vault_listeners(state, &vault, inbox);

    let has_unlock_gate = vault.has_unlock_method();
    let onboarding_stage =
        resolve_vault_onboarding_stage(&path, existed_before_open, has_unlock_gate);
    if onboarding_stage == OnboardingStage::MasterPasswordRequired
        && load_onboarding_stage(&path) != Some(OnboardingStage::MasterPasswordRequired)
        && let Err(err) = save_onboarding_stage(&path, onboarding_stage)
    {
        inbox.push(WorkerEvent::Error {
            message: format!("failed to persist onboarding stage: {err}"),
        });
    }
    delete_stale_legacy_key_slot(&vault, &path);
    let is_first_run = onboarding_stage == OnboardingStage::NotStarted;
    // Never treat an unconfigured vault as unlocked: the user must complete onboarding (master
    // password + confirmed Recovery Kit) or, for a joined/legacy vault, create a master password.
    let is_locked = vault.is_locked()
        || is_first_run
        || onboarding_stage == OnboardingStage::MasterPasswordRequired;
    let parked_updates_count = vault.park_status().parked_count;
    let biometric_available = matches!(
        state.adapters.biometric.availability(),
        privatebase::BiometricAvailability::Available
    );
    let biometric_label = biometric_platform_label(&state.adapters);
    let keystore_status = state.adapters.keystore_status;

    state.vault_name = vault_name.clone();
    state.vault_path = Some(path);
    state.vault_profile = profile;
    state.onboarding_stage = onboarding_stage;
    state.vault = Some(Arc::clone(&vault));
    if let Ok(mut slot) = state.shared_vault.write() {
        *slot = Some(Arc::clone(&vault));
    }

    inbox.push(WorkerEvent::VaultOpened {
        vault_name: vault_name.clone(),
        is_locked,
        is_first_run,
        onboarding_stage,
        parked_updates_count,
        biometric_available,
        biometric_label,
        keystore_status,
    });
    publish_pin_availability(state, inbox);
    if onboarding_stage == OnboardingStage::MasterPasswordRequired {
        // A joined device relaunched before its password was set still waits for its peers;
        // a legacy single-device vault has none to wait for.
        let joined = state
            .vault_path
            .as_deref()
            .is_some_and(|p| joined_marker_path(p).exists());
        start_first_sync_watch(state, joined);
    }

    if !is_locked && !is_first_run && onboarding_stage == OnboardingStage::Complete {
        attach_unlocked_subscriptions(state, cmd_tx, inbox);
        if let Ok(snapshot) = load_unlock_snapshot(&vault, &vault_name).await {
            inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
            schedule_refresh(cmd_tx, &state.refresh_pending);
        }
        attach_contacts(state, inbox).await;
    }
}

/// Map an [`UnlockError`] from app-lock unlock attempts to `(user_message, rate_limited)`.
///
/// Explicitly surfaces Private Base `E2006` (`PASSKEY_PRF_MISMATCH`, including all-zero PRF
/// outputs) as a passkey failure.
pub(crate) fn format_unlock_error(err: &UnlockError) -> (String, bool) {
    match err {
        UnlockError::WrongMasterPassword => (
            "Incorrect master password. Try again.".to_owned(),
            false,
        ),
        UnlockError::RateLimited { retry_after_secs } => (
            format!("Too many attempts. Retry in {retry_after_secs}s."),
            true,
        ),
        UnlockError::PasskeyPrfMismatch
        | UnlockError::PrivateBase {
            code: privatebase::error_codes::PASSKEY_PRF_MISMATCH,
            ..
        } => (
            "Passkey unlock failed: authenticator returned an invalid, all-zero, or mismatched PRF output (E2006). Try another passkey or unlock with your master password.".to_owned(),
            false,
        ),
        UnlockError::PasskeySoleFactorForbidden => (
            "Passkey configuration failed: a passkey cannot be the sole unlock factor (E2007).".to_owned(),
            false,
        ),
        other => (other.to_string(), false),
    }
}

async fn handle_unlock_password(
    state: &mut WorkerState,
    password: &SecretString,
    configure_if_unset: bool,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        inbox.push(WorkerEvent::UnlockRejected {
            message: "No vault database is open.".to_owned(),
            rate_limited: false,
        });
        return;
    };

    let pb = vault.privatebase();
    let has_master_password = pb
        .unlock_status()
        .is_ok_and(|status| status.has_master_password);
    // The master password is account-wide: a device setting its first password must use the
    // account's password when another device already published it.
    if !has_master_password
        && configure_if_unset
        && matches!(vault.verify_account_password(password), Ok(Some(false)))
    {
        inbox.push(WorkerEvent::AccountPasswordStatus { shared: true });
        inbox.push(WorkerEvent::UnlockRejected {
            message: "That isn't your account's master password. Enter the master password you use on your other devices.".to_owned(),
            rate_limited: false,
        });
        return;
    }
    let mut configured_new_vault = false;
    let unlock_res: Result<(), UnlockError> = if !has_master_password && configure_if_unset {
        configured_new_vault = true;
        UnlockController::configure_master_password(
            pb,
            password,
            KdfTargetProfile::platform_default(),
        )
        .and_then(|()| {
            if pb.is_locked() {
                vault
                    .unlock_privatebase_with(|| {
                        UnlockController::unlock_with_password(pb, password)
                    })
                    .map(|_| ())
            } else {
                Ok(())
            }
        })
    } else {
        match vault.unlock_privatebase_with(|| UnlockController::unlock_with_password(pb, password))
        {
            Ok(_) => Ok(()),
            Err(UnlockError::MethodNotConfigured) if configure_if_unset => {
                configured_new_vault = true;
                UnlockController::configure_master_password(
                    pb,
                    password,
                    KdfTargetProfile::platform_default(),
                )
                .and_then(|()| {
                    if pb.is_locked() {
                        vault
                            .unlock_privatebase_with(|| {
                                UnlockController::unlock_with_password(pb, password)
                            })
                            .map(|_| ())
                    } else {
                        Ok(())
                    }
                })
            }
            Err(err) => Err(err),
        }
    };

    match unlock_res {
        Ok(_) => {
            if configured_new_vault
                && state.onboarding_stage == OnboardingStage::MasterPasswordRequired
            {
                // Joined/legacy vault: the account's Recovery Kit already exists, so creating the
                // master password completes onboarding. Private Base removed the raw keystore
                // database key once the password envelope was durable.
                state.onboarding_stage = OnboardingStage::Complete;
                state.onboarding_session_password = None;
                // Created before first sync confirmed the account has no password yet: keep it
                // unpublished until it does (see `resolve_provisional_password`).
                let first_sync_done = state.first_sync.as_ref().is_none_or(|w| w.caught_up);
                if !first_sync_done && matches!(vault.account_password_envelope(), Ok(None)) {
                    state.provisional_account_password = Some(password.clone());
                }
                if let Some(path) = state.vault_path.as_ref()
                    && let Err(err) = save_onboarding_stage(path, OnboardingStage::Complete)
                {
                    inbox.push(WorkerEvent::Error {
                        message: format!("failed to persist onboarding stage: {err}"),
                    });
                }
                inbox.push(WorkerEvent::MasterPasswordConfigured);
            } else if configured_new_vault {
                state.onboarding_stage = OnboardingStage::RecoveryKitPending;
                state.onboarding_session_password = Some(password.clone());
                if let Some(path) = state.vault_path.as_ref()
                    && let Err(err) =
                        save_onboarding_stage(path, OnboardingStage::RecoveryKitPending)
                {
                    inbox.push(WorkerEvent::Error {
                        message: format!("failed to persist onboarding stage: {err}"),
                    });
                }
            } else if state.onboarding_stage == OnboardingStage::RecoveryKitPending {
                state.onboarding_session_password = Some(password.clone());
            }
            if !configured_new_vault {
                reset_pin_after_password_unlock(state, inbox);
            }
            if let Err(err) = vault.on_unlocked() {
                inbox.push(WorkerEvent::Error {
                    message: format!("unlocked vault but failed to initialize schema: {err}"),
                });
                return;
            }
            if !reconcile_account_password(state, &vault, password, inbox) {
                return;
            }
            match load_unlock_snapshot(&vault, &state.vault_name).await {
                Ok(snapshot) => {
                    inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
                    attach_unlocked_subscriptions(state, cmd_tx, inbox);
                    schedule_refresh(cmd_tx, &state.refresh_pending);
                }
                Err(err) => {
                    attach_unlocked_subscriptions(state, cmd_tx, inbox);
                    inbox.push(WorkerEvent::Error {
                        message: format!("unlocked vault but failed to load items: {err}"),
                    });
                }
            }
            spawn_restart_sync_after_unlock(Arc::clone(&vault));
            if state.onboarding_stage == OnboardingStage::RecoveryKitPending {
                state.contacts_attach_pending = true;
                let loopback = cmd_tx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let _ = loopback.send(WorkerCommand::AttachContacts);
                });
            } else {
                state.contacts_attach_pending = false;
                attach_contacts(state, inbox).await;
            }
        }
        Err(UnlockError::WrongMasterPassword) if !configured_new_vault => {
            // The typed password may be the account password changed on another device.
            let cached = state
                .vault_path
                .as_deref()
                .and_then(|path| read_account_password_cache(&vault, path));
            let is_new_account_password = cached.is_some_and(|env| {
                arxiph_store::account_password::verify_envelope(&env, password).unwrap_or(false)
            });
            if !is_new_account_password {
                let (message, rate_limited) =
                    format_unlock_error(&UnlockError::WrongMasterPassword);
                inbox.push(WorkerEvent::UnlockRejected {
                    message,
                    rate_limited,
                });
                return;
            }
            let Some(previous) = state.pending_previous_password.take() else {
                state.pending_account_password = Some(password.clone());
                inbox.push(WorkerEvent::UnlockRejected {
                    message: "Your master password was changed on another device. Enter your previous master password once to update this device.".to_owned(),
                    rate_limited: false,
                });
                return;
            };
            state.pending_account_password = Some(password.clone());
            // Unlock with the previous local password; reconciliation rotates it to the new one.
            Box::pin(handle_unlock_password(
                state, &previous, false, cmd_tx, inbox,
            ))
            .await;
        }
        Err(err) => {
            let (message, rate_limited) = format_unlock_error(&err);
            inbox.push(WorkerEvent::UnlockRejected {
                message,
                rate_limited,
            });
        }
    }
}

/// After a successful password unlock, keep this device's master password equal to the
/// account password. Returns `false` when the vault was re-locked to ask for the new password.
fn reconcile_account_password(
    state: &mut WorkerState,
    vault: &ArxiphVault,
    password: &SecretString,
    inbox: &WorkerInbox,
) -> bool {
    let Some(path) = state.vault_path.clone() else {
        return true;
    };
    let profile = KdfTargetProfile::platform_default().to_privatebase();
    let envelope = match vault.account_password_envelope() {
        Ok(envelope) => envelope,
        Err(err) => {
            tracing::warn!(error = %err, "failed to read the account password envelope");
            return true;
        }
    };
    let Some(envelope) = envelope else {
        if state.provisional_account_password.is_some() {
            // Joined device still in first sync: publishing now could overwrite the account's
            // real password before it arrives.
            return true;
        }
        // No device shared the account password yet: this device's password becomes it.
        match vault.publish_account_password(password, profile) {
            Ok(()) => cache_current_account_password(vault, &path),
            Err(err) => inbox.push(WorkerEvent::Error {
                message: format!("failed to share the master password with your devices: {err}"),
            }),
        }
        state.pending_account_password = None;
        return true;
    };
    let envelope_hash = *blake3::hash(&envelope).as_bytes();
    if state.pending_account_password.is_none()
        && state.verified_account_envelope_hash == Some(envelope_hash)
    {
        return true;
    }
    if arxiph_store::account_password::verify_envelope(&envelope, password).unwrap_or(false) {
        state.verified_account_envelope_hash = Some(envelope_hash);
        write_account_password_cache(vault, &path, &envelope);
        state.pending_account_password = None;
        state.pending_previous_password = None;
        return true;
    }
    // Another device changed the account password.
    if let Some(new_password) = state.pending_account_password.take()
        && arxiph_store::account_password::verify_envelope(&envelope, &new_password)
            .unwrap_or(false)
    {
        match UnlockController::change_master_password(
            vault.privatebase(),
            password,
            &new_password,
            KdfTargetProfile::platform_default(),
        ) {
            Ok(()) => {
                state.verified_account_envelope_hash = Some(envelope_hash);
                write_account_password_cache(vault, &path, &envelope);
                inbox.push(WorkerEvent::Error {
                    message: "Master password updated to match your other devices.".to_owned(),
                });
                return true;
            }
            Err(err) => inbox.push(WorkerEvent::Error {
                message: format!("failed to adopt the new master password: {err}"),
            }),
        }
        return true;
    }
    write_account_password_cache(vault, &path, &envelope);
    state.pending_previous_password = Some(password.clone());
    if let Err(err) = vault.lock() {
        inbox.push(WorkerEvent::Error {
            message: format!("failed to lock vault: {err}"),
        });
        return true;
    }
    inbox.push(WorkerEvent::UnlockRejected {
        message:
            "Your master password was changed on another device. Enter the new master password."
                .to_owned(),
        rate_limited: false,
    });
    false
}

/// Device-local cache of the synced account password envelope (`<db>.arxiph-account-password`),
/// sealed under a key held in this device's OS keystore, so the lock screen can recognise a
/// password changed on another device while the database is sealed.
/// `<db>.arxiph-joined`: this vault was joined from another device (see
/// [`start_first_sync_watch`]).
fn joined_marker_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".arxiph-joined");
    os.into()
}

fn account_password_cache_path(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".arxiph-account-password");
    os.into()
}

fn account_password_cache_key(
    vault: &ArxiphVault,
    db_path: &Path,
) -> Option<privatebase::sync_engine::LocalDbKey> {
    let keystore = vault.lock_controller().keystore()?;
    let slot = format!(
        "arxiph-account-password-cache-{}",
        &blake3::hash(db_path.to_string_lossy().as_bytes()).to_hex()[..16]
    );
    keystore.get_or_create_key(&slot).ok()
}

fn write_account_password_cache(vault: &ArxiphVault, db_path: &Path, envelope: &[u8]) {
    use chacha20poly1305::aead::{Aead, KeyInit};
    let Some(key) = account_password_cache_key(vault, db_path) else {
        return;
    };
    let mut nonce = [0u8; 24];
    if getrandom::fill(&mut nonce).is_err() {
        return;
    }
    let (Ok(cipher), Ok(xnonce)) = (
        chacha20poly1305::XChaCha20Poly1305::new_from_slice(key.as_bytes()),
        chacha20poly1305::XNonce::try_from(&nonce[..]),
    ) else {
        return;
    };
    let Ok(ct) = cipher.encrypt(&xnonce, envelope) else {
        return;
    };
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    if let Err(err) = write_private_file_atomic(&account_password_cache_path(db_path), &out) {
        tracing::warn!(error = %err, "failed to cache the account password envelope");
    }
}

fn read_account_password_cache(vault: &ArxiphVault, db_path: &Path) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    let raw = fs::read(account_password_cache_path(db_path)).ok()?;
    if raw.len() <= 24 {
        return None;
    }
    let key = account_password_cache_key(vault, db_path)?;
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key.as_bytes()).ok()?;
    let xnonce = chacha20poly1305::XNonce::try_from(&raw[..24]).ok()?;
    cipher.decrypt(&xnonce, &raw[24..]).ok()
}

fn cache_current_account_password(vault: &ArxiphVault, db_path: &Path) {
    if let Ok(Some(envelope)) = vault.account_password_envelope() {
        write_account_password_cache(vault, db_path, &envelope);
    }
}

/// Bind the open vault's live listeners: the store's change broadcast (lock/unlock and local
/// writes) plus, while unlocked, one Private Base `watch()` per displayed surface
/// ([`install_display_watches`]). Always replaces what the previous vault handle had, so a vault
/// joined after a placeholder was opened is live too (the stale guards once blocked it).
fn bind_vault_listeners(state: &mut WorkerState, vault: &Arc<ArxiphVault>, inbox: &WorkerInbox) {
    release_vault_listeners(state);
    if let Ok(mut rx_changes) = vault.subscribe_changes() {
        let refresh_tx = state.loopback.clone();
        let refresh_flag = Arc::clone(&state.refresh_pending);
        let change_inbox = inbox.clone();
        state.change_task = Some(tokio::spawn(async move {
            loop {
                match rx_changes.recv().await {
                    Ok(ItemChangeEvent::VaultLocked) => {
                        // No watch outlives the unlocked session.
                        let _ = refresh_tx.send(WorkerCommand::SetLiveWatches { on: false });
                        change_inbox.push(WorkerEvent::VaultLocked {
                            reason: "Vault locked".to_owned(),
                        });
                    }
                    Ok(ItemChangeEvent::VaultUnlocked) => {
                        let _ = refresh_tx.send(WorkerCommand::SetLiveWatches { on: true });
                        schedule_refresh(&refresh_tx, &refresh_flag);
                    }
                    Ok(
                        ItemChangeEvent::ItemsChanged { .. }
                        | ItemChangeEvent::FoldersChanged
                        | ItemChangeEvent::TagsChanged
                        | ItemChangeEvent::ActivityRecorded,
                    ) => {
                        schedule_refresh(&refresh_tx, &refresh_flag);
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        schedule_refresh(&refresh_tx, &refresh_flag);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }));
    }
    let park_inbox = inbox.clone();
    let park_vault = Arc::downgrade(vault);
    state.park_status_sub = Some(vault.privatebase().subscribe_park_status(Arc::new(
        ParkStatusInboxBridge {
            vault: park_vault,
            inbox: park_inbox,
        },
    )));
    install_display_watches(state, inbox);
}

struct ParkStatusInboxBridge {
    vault: std::sync::Weak<ArxiphVault>,
    inbox: WorkerInbox,
}

impl privatebase::ParkStatusListener for ParkStatusInboxBridge {
    fn on_park_status_change(&self, event: privatebase::ParkStatusEvent) {
        let parked_updates = self
            .vault
            .upgrade()
            .map_or(event.status.parked_count, |v| v.park_status().parked_count);
        self.inbox
            .push(WorkerEvent::ParkStatusUpdated { parked_updates });
    }
}

/// Drop every listener bound to the open vault handle.
fn release_vault_listeners(state: &mut WorkerState) {
    if let Some(task) = state.change_task.take() {
        task.abort();
    }
    if let Some(task) = state.sync_ready_task.take() {
        task.abort();
    }
    state.park_status_sub = None;
    state.display_watches.clear();
}

/// While the vault is unlocked, keep one Private Base `watch()` per [`LiveSurface`] so a row
/// inserted, changed or deleted by sync reaches the open UI: the vault surface reloads the
/// snapshot (items, folders, tags, counts, detail, activity), the others tell the UI, which
/// reloads the surface only while it is on screen. Installs only missing surfaces; a surface
/// whose tables do not exist yet (created on first use) is retried on the next call.
fn install_display_watches(state: &mut WorkerState, inbox: &WorkerInbox) {
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        return;
    };
    if vault.privatebase().is_locked() {
        return;
    }
    for surface in LiveSurface::ALL {
        if state.display_watches.iter().any(|(s, _)| *s == surface) {
            continue;
        }
        let watch = match vault.watch_surface(surface) {
            Ok(watch) => watch,
            Err(err) => {
                tracing::debug!(?surface, error = %err, "display watch not installed");
                continue;
            }
        };
        let refresh_tx = state.loopback.clone();
        let refresh_flag = Arc::clone(&state.refresh_pending);
        let watch_inbox = inbox.clone();
        let watch_vault = Arc::downgrade(&vault);
        let guard = watch.on_event(move |event| match event {
            WatchEvent::Rows(_) => {
                // Wake the background parked-update drainer whenever remote sync writes land so
                // newly parked SQLite rows (such as lazy link-table columns) heal immediately.
                if let Some(v) = watch_vault.upgrade() {
                    v.trigger_park_drain();
                }
                match surface {
                    // Names show in the snapshot's device lists (sync summary, recovery center).
                    LiveSurface::Vault | LiveSurface::DeviceNames => {
                        schedule_refresh(&refresh_tx, &refresh_flag);
                    }
                    // The handle, its publication and the directory status are shown on several
                    // screens (Settings › Account, Contacts, Agents): always reload the contacts
                    // snapshot, which is local and cheap.
                    LiveSurface::Handles => {
                        let _ = refresh_tx.send(WorkerCommand::Contacts(
                            crate::contacts_state::ContactsCommand::Refresh,
                        ));
                    }
                    other => watch_inbox.push(WorkerEvent::LiveSurfaceChanged(other)),
                }
            }
            // Paused (rows wiped) by Private Base; the lock listener drops it.
            WatchEvent::Locked => {}
            WatchEvent::Failed(failure) => {
                tracing::warn!(?surface, code = failure.code, "display watch failed");
                if surface == LiveSurface::Vault {
                    watch_inbox.push(WorkerEvent::Error {
                        message: format!(
                            "live query paused (E{}): {}",
                            failure.code, failure.message
                        ),
                    });
                }
            }
        });
        state.display_watches.push((surface, guard));
    }
}

/// Start (or restart) sampling a joined device's first sync: item counts, peer catch-up, and
/// whether the account master password arrived. Drives the "Syncing from your other device…"
/// states on the master-password step and after unlock, and resolves a provisional password.
fn start_first_sync_watch(state: &mut WorkerState, joined: bool) {
    let stop = Arc::new(AtomicBool::new(false));
    state.first_sync = Some(FirstSyncWatch {
        stop: Arc::clone(&stop),
        last: None,
        caught_up: false,
        joined,
    });
    let loopback = state.loopback.clone();
    let _ = loopback.send(WorkerCommand::FirstSyncTick);
    tokio::spawn(async move {
        // Bounded: 20 minutes at 750 ms; the watch stops earlier once first sync completes.
        for _ in 0..1_600 {
            tokio::time::sleep(Duration::from_millis(750)).await;
            if stop.load(Ordering::Acquire) || loopback.send(WorkerCommand::FirstSyncTick).is_err()
            {
                return;
            }
        }
    });
}

fn first_sync_tick(state: &mut WorkerState, inbox: &WorkerInbox) {
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        state.first_sync = None;
        return;
    };
    let Some(watch) = state.first_sync.as_mut() else {
        return;
    };
    let mut progress = match vault.first_sync_progress() {
        Ok(progress) => progress,
        // Sealed (locked again) or closing: try again on the next tick.
        Err(err) => {
            tracing::debug!(error = %err, "first sync progress unavailable");
            return;
        }
    };
    // Right after a join Private Base may not list any peer session yet, but the inviting
    // device exists: never read that as "no other device" (which would offer Create).
    if watch.joined {
        progress.known_peers = progress.known_peers.max(1);
    }
    watch.caught_up |= progress.caught_up;
    let caught_up = watch.caught_up;
    if watch.last.as_ref() != Some(&progress) {
        watch.last = Some(progress.clone());
        inbox.push(WorkerEvent::FirstSyncProgress(progress.clone()));
    }
    resolve_provisional_password(state, &vault, &progress, caught_up, inbox);
    let password_settled =
        progress.account_password_shared || state.onboarding_stage == OnboardingStage::Complete;
    if caught_up && password_settled && state.provisional_account_password.is_none() {
        state.first_sync = None;
    }
}

/// A password created on a joined device before first sync confirmed the account has none:
/// publish it once first sync finished without an account password; if the account's password
/// arrived instead and differs, re-lock and ask for the account password (the two never
/// silently diverge; the provisional one is kept only to rotate this device's slot).
fn resolve_provisional_password(
    state: &mut WorkerState,
    vault: &Arc<ArxiphVault>,
    progress: &arxiph_store::FirstSyncProgress,
    caught_up: bool,
    inbox: &WorkerInbox,
) {
    let Some(provisional) = state.provisional_account_password.as_ref() else {
        return;
    };
    if vault.privatebase().is_locked() {
        return;
    }
    match vault.verify_account_password(provisional) {
        Ok(Some(true)) => {
            state.provisional_account_password = None;
        }
        Ok(Some(false)) => {
            state.pending_previous_password = state.provisional_account_password.take();
            if let Some(path) = state.vault_path.as_ref() {
                cache_current_account_password(vault, path);
            }
            if let Err(err) = vault.lock() {
                tracing::warn!(error = %err, "failed to lock after account password arrived");
                return;
            }
            inbox.push(WorkerEvent::UnlockRejected {
                message: "Your account already has a master password from your other device. Enter that master password to finish setting up this device.".to_owned(),
                rate_limited: false,
            });
        }
        Ok(None) if caught_up && !progress.account_password_shared => {
            let profile = KdfTargetProfile::platform_default().to_privatebase();
            match vault.publish_account_password(provisional, profile) {
                Ok(()) => {
                    if let Some(path) = state.vault_path.as_ref() {
                        cache_current_account_password(vault, path);
                    }
                    state.provisional_account_password = None;
                }
                Err(err) => tracing::warn!(error = %err, "failed to share the master password"),
            }
        }
        Ok(None) => {}
        Err(err) => tracing::debug!(error = %err, "account password check failed"),
    }
}

/// `true` when this unlocked device has a master password but the account has no shared
/// password envelope yet.
fn needs_account_password_before_invite(vault: &ArxiphVault) -> bool {
    if vault.is_locked() {
        return false;
    }
    let has_password = vault
        .privatebase()
        .unlock_status()
        .is_ok_and(|s| s.has_master_password);
    has_password && matches!(vault.account_password_envelope(), Ok(None))
}

/// Verify `password` against this device's master-password slot and publish it as the
/// account password.
fn share_account_password(vault: &ArxiphVault, password: &SecretString) -> Result<(), String> {
    // Rotating to the same password re-verifies it without changing anything else.
    UnlockController::change_master_password(
        vault.privatebase(),
        password,
        password,
        KdfTargetProfile::platform_default(),
    )
    .map_err(|err| format_unlock_error(&err).0)?;
    vault
        .publish_account_password(
            password,
            KdfTargetProfile::platform_default().to_privatebase(),
        )
        .map_err(|err| format!("Could not share the master password with your devices: {err}"))
}

/// `true` when the PIN gate is enrolled on `vault` (readable while locked).
fn pin_gate_enrolled(vault: &ArxiphVault) -> bool {
    vault
        .privatebase()
        .list_key_gates()
        .is_ok_and(|gates| gates.iter().any(|g| g.gate_id == PIN_GATE_ID))
}

fn pin_attempt_tracker(state: &WorkerState, path: &Path) -> PinAttemptTracker {
    PinAttemptTracker::with_keystore(path, Arc::clone(&state.pin_keystore))
}

/// Tell the UI which unlock gates are enrolled on the vault (readable while locked from stored
/// key-gate metadata, with zero HID or authenticator probing).
fn publish_pin_availability(state: &WorkerState, inbox: &WorkerInbox) {
    let (Some(vault), Some(path)) = (state.vault.as_ref(), state.vault_path.as_ref()) else {
        return;
    };
    let gates = vault.privatebase().list_key_gates().unwrap_or_default();
    let pin_enrolled = gates.iter().any(|g| g.gate_id == PIN_GATE_ID);
    let biometric_enrolled = gates
        .iter()
        .any(|g| matches!(g.kind, privatebase::KeyGateKind::Biometric(_)));
    let passkey_enrolled = gates
        .iter()
        .any(|g| matches!(g.kind, privatebase::KeyGateKind::PasskeyPrf));
    let available = pin_enrolled && !pin_attempt_tracker(state, path).is_exhausted();
    inbox.push(WorkerEvent::PinUnlockAvailability { available });
    inbox.push(WorkerEvent::BiometricEnrollmentChanged {
        enrolled: biometric_enrolled,
        message: String::new(),
    });
    inbox.push(WorkerEvent::PasskeyEnrollmentChanged {
        enrolled: passkey_enrolled,
    });
}

/// `true` when a biometric (Face ID / Touch ID / Windows Hello) gate is enrolled on the vault
/// (readable while locked).
#[must_use]
pub fn biometric_gate_enrolled(pb: &privatebase::PrivateBase) -> bool {
    pb.list_key_gates().is_ok_and(|gates| {
        gates
            .iter()
            .any(|g| matches!(g.kind, privatebase::KeyGateKind::Biometric(_)))
    })
}

/// `true` when a Passkey PRF (hardware security key) gate is enrolled on the vault (readable
/// while locked from stored metadata without probing any authenticator or HID device).
#[must_use]
pub fn passkey_gate_enrolled(pb: &privatebase::PrivateBase) -> bool {
    pb.list_key_gates().is_ok_and(|gates| {
        gates
            .iter()
            .any(|g| matches!(g.kind, privatebase::KeyGateKind::PasskeyPrf))
    })
}

/// Enroll biometric unlock after the platform confirms a real biometric scan.
///
/// The platform provider runs the Face ID / Touch ID scan inside `seal_biometric_secret` (iOS
/// `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` before storing the key),
/// and Private Base only writes the biometric slot after the seal succeeds, so a failed or
/// cancelled scan never saves a biometric key. Returns a short, readable message on failure.
pub fn enroll_biometric_unlock(
    pb: &privatebase::PrivateBase,
    current_password: &SecretString,
    vault_name: &str,
    label: &str,
    provider: &dyn privatebase::BiometricProvider,
) -> Result<(), String> {
    if !matches!(
        provider.availability(),
        privatebase::BiometricAvailability::Available
    ) {
        return Err(format!(
            "{label} isn't available. Check that it's set up in system settings."
        ));
    }
    let prompt = BiometricPromptOptions {
        title: format!("Turn on {label}"),
        subtitle: Some(vault_name.to_owned()),
        reason: format!("Confirm with {label} to unlock Arxiph"),
        allow_device_credential_fallback: false,
    };
    UnlockController::configure_biometric(pb, current_password, &prompt, provider).map_err(|err| {
        tracing::warn!(error = %err, "biometric enrollment failed");
        biometric_enrollment_message(label, &err)
    })
}

/// Short user-facing reason for a failed biometric enrollment (never leaves it half enabled).
fn biometric_enrollment_message(label: &str, err: &UnlockError) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("wrong master password")
        || err.privatebase_code() == Some(privatebase::error_codes::WRONG_MASTER_PASSWORD)
    {
        return format!("Wrong master password. {label} was not turned on.");
    }
    if lower.contains("cancel") || raw.contains("-128") {
        return format!("{label} scan cancelled. {label} was not turned on.");
    }
    if raw.contains("-34018") || lower.contains("keychain-access-groups") {
        return format!(
            "{label} needs a signed Arxiph app to store its key. {label} was not turned on."
        );
    }
    if lower.contains("unavailable")
        || lower.contains("not enrolled")
        || lower.contains("unsupported")
    {
        return format!("{label} isn't available on this device. {label} was not turned on.");
    }
    if lower.contains("fail") || lower.contains("not recognized") || lower.contains("mismatch") {
        return format!("{label} didn't recognize you. {label} was not turned on.");
    }
    format!("{label} was not turned on: {raw}")
}

/// After a master-password unlock: clear the wrong-PIN counter, and remove a PIN that was
/// disabled by too many wrong attempts (the owner re-enrolls it in Settings).
fn reset_pin_after_password_unlock(state: &WorkerState, inbox: &WorkerInbox) {
    let (Some(vault), Some(path)) = (state.vault.as_ref(), state.vault_path.as_ref()) else {
        return;
    };
    let tracker = pin_attempt_tracker(state, path);
    if pin_gate_enrolled(vault) {
        if tracker.is_exhausted() {
            if let Err(err) =
                UnlockController::remove_key_gate(vault.privatebase(), PIN_GATE_ID, None)
            {
                inbox.push(WorkerEvent::Error {
                    message: format!("Failed to remove disabled PIN: {err}"),
                });
                return;
            }
            let _ = tracker.clear();
            inbox.push(WorkerEvent::PinEnrollmentChanged { enrolled: false });
        } else if let Err(err) = tracker.reset() {
            tracing::warn!(error = %err, "failed to reset PIN attempt counter");
        }
    } else {
        let _ = tracker.clear();
    }
}

fn handle_enroll_pin(
    state: &WorkerState,
    current_password: &SecretString,
    pin: SecretString,
    inbox: &WorkerInbox,
) {
    let (Some(vault), Some(path)) = (state.vault.as_ref(), state.vault_path.as_ref()) else {
        inbox.push(WorkerEvent::Error {
            message: "No vault database is open.".to_owned(),
        });
        return;
    };
    // PIN unlock is an explicit opt-in on an unlocked vault that already has a master password
    // (which Private Base re-verifies), so the password always remains the fallback.
    let has_password = vault
        .privatebase()
        .unlock_status()
        .is_ok_and(|s| s.has_master_password);
    if vault.is_locked() || !has_password {
        inbox.push(WorkerEvent::Error {
            message: "Unlock the vault with your master password before setting up a PIN."
                .to_owned(),
        });
        return;
    }
    let gate = match PinKeyGate::new(pin) {
        Ok(gate) => gate,
        Err(message) => {
            inbox.push(WorkerEvent::Error { message });
            return;
        }
    };
    if pin_gate_enrolled(vault)
        && let Err(err) = UnlockController::remove_key_gate(vault.privatebase(), PIN_GATE_ID, None)
    {
        inbox.push(WorkerEvent::Error {
            message: format!("Failed to replace the existing PIN: {err}"),
        });
        return;
    }
    match vault
        .privatebase()
        .enroll_key_gate(&gate, Some(current_password.expose_secret()))
    {
        Ok(_) => {
            if let Err(err) = pin_attempt_tracker(state, path).reset() {
                tracing::warn!(
                    error = %err,
                    "failed to initialize PIN attempt counter; rolling back PIN gate"
                );
                let _ = UnlockController::remove_key_gate(vault.privatebase(), PIN_GATE_ID, None);
                inbox.push(WorkerEvent::Error {
                    message: format!(
                        "PIN setup failed: could not initialize PIN attempt counter ({err})"
                    ),
                });
                return;
            }
            inbox.push(WorkerEvent::PinEnrollmentChanged { enrolled: true });
            refresh_recovery_center_state(vault, inbox);
        }
        Err(err) => {
            let (message, _) = format_unlock_error(&UnlockError::from_privatebase(err));
            inbox.push(WorkerEvent::Error {
                message: format!("PIN setup failed: {message}"),
            });
        }
    }
}

async fn handle_unlock_pin(
    state: &mut WorkerState,
    pin: &SecretString,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    let (Some(vault), Some(path)) = (
        state.vault.as_ref().map(Arc::clone),
        state.vault_path.clone(),
    ) else {
        inbox.push(WorkerEvent::UnlockRejected {
            message: "No vault database is open.".to_owned(),
            rate_limited: false,
        });
        return;
    };
    let tracker = pin_attempt_tracker(state, &path);
    if tracker.is_exhausted() {
        inbox.push(WorkerEvent::PinUnlockAvailability { available: false });
        inbox.push(WorkerEvent::UnlockRejected {
            message: format!(
                "PIN disabled after {MAX_PIN_ATTEMPTS} wrong attempts. Unlock with your master password."
            ),
            rate_limited: true,
        });
        return;
    }
    let gate = match PinKeyGate::new(pin.clone()) {
        Ok(gate) => gate,
        Err(message) => {
            inbox.push(WorkerEvent::UnlockRejected {
                message,
                rate_limited: false,
            });
            return;
        }
    };
    match vault.unlock_with_key_gate(&gate) {
        Ok(_) => {
            if let Err(err) = tracker.reset() {
                tracing::warn!(error = %err, "failed to reset PIN attempt counter");
            }
            complete_unlock(state, cmd_tx, inbox).await;
        }
        Err(err) => {
            tracing::info!(error = %err, "PIN unlock rejected");
            let remaining = tracker.record_failure().unwrap_or(0);
            let message = if remaining == 0 {
                inbox.push(WorkerEvent::PinUnlockAvailability { available: false });
                format!(
                    "PIN disabled after {MAX_PIN_ATTEMPTS} wrong attempts. Unlock with your master password."
                )
            } else {
                format!(
                    "Incorrect PIN. {remaining} attempt{} left before the master password is required.",
                    if remaining == 1 { "" } else { "s" }
                )
            };
            inbox.push(WorkerEvent::UnlockRejected {
                message,
                rate_limited: remaining == 0,
            });
        }
    }
}

/// Restart sync once in the background after the first unlock of a vault that opened sealed,
/// so the blob fetch scheduler (which cannot start against a sealed database) comes up without
/// blocking unlock return or delaying the initial vault view.
fn spawn_restart_sync_after_unlock(vault: Arc<ArxiphVault>) {
    tokio::spawn(async move {
        if let Err(err) = vault.restart_sync_after_first_unlock().await {
            tracing::warn!(error = %err, "failed to restart sync after unlock");
        }
    });
}

/// Let `QuickstartHost::after_reopen`'s spawned `SyncService::start` task complete on this
/// single-threaded worker runtime before emitting `Unlocked` or minting a device invite so
/// `local_peer_addr()` is populated instead of `None`.
async fn wait_for_reopened_sync(vault: &ArxiphVault) {
    let pb = vault.privatebase();
    if pb.is_locked() || pb.is_sync_running() {
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !pb.is_locked() && !pb.is_sync_running() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn handle_unlock_biometric(
    state: &mut WorkerState,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    debug_assert_vault_worker_thread("biometric unlock");
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        inbox.push(WorkerEvent::UnlockRejected {
            message: "No vault database is open.".to_owned(),
            rate_limited: false,
        });
        return;
    };
    let prompt = BiometricPromptOptions {
        title: "Unlock Arxiph".to_owned(),
        subtitle: Some(state.vault_name.clone()),
        reason: "Authenticate to unlock your encrypted Arxiph vault".to_owned(),
        allow_device_credential_fallback: false,
    };
    match vault.unlock_privatebase_with(|| {
        UnlockController::unlock_with_biometric(
            vault.privatebase(),
            &prompt,
            state.adapters.biometric.as_ref(),
        )
    }) {
        Ok(_) => {
            // The OS sheet is gone: let the lock screen play its reveal while the vault opens.
            inbox.push(WorkerEvent::UnlockVerified);
            if let Err(err) = vault.on_unlocked() {
                inbox.push(WorkerEvent::Error {
                    message: format!("unlocked vault but failed to initialize schema: {err}"),
                });
                return;
            }
            match load_unlock_snapshot(&vault, &state.vault_name).await {
                Ok(snapshot) => {
                    inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
                    attach_unlocked_subscriptions(state, cmd_tx, inbox);
                    schedule_refresh(cmd_tx, &state.refresh_pending);
                }
                Err(err) => {
                    attach_unlocked_subscriptions(state, cmd_tx, inbox);
                    inbox.push(WorkerEvent::Error {
                        message: format!("unlocked vault but failed to load items: {err}"),
                    });
                }
            }
            spawn_restart_sync_after_unlock(Arc::clone(&vault));
            attach_contacts(state, inbox).await;
        }
        Err(err) => {
            let raw = err.to_string().to_ascii_lowercase();
            let message = if raw.contains("cancel") || raw.contains("-128") {
                // Cancelled Face ID / Touch ID: calm message; the lock screen keeps the retry
                // button plus PIN / master password.
                format!(
                    "{} cancelled. Try again, or use your PIN or master password.",
                    biometric_platform_label(&state.adapters)
                )
            } else {
                crate::desktop::ctap_prompt::format_biometric_error("Biometric unlock", &err)
            };
            tracing::warn!(error = %err, formatted = %message, "biometric unlock failed");
            let (_, rate_limited) = format_unlock_error(&err);
            inbox.push(WorkerEvent::UnlockRejected {
                message,
                rate_limited,
            });
        }
    }
}

async fn handle_reset_lock_with_kit(
    state: &mut WorkerState,
    kit_words: &SecretString,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        inbox.push(WorkerEvent::UnlockRejected {
            message: "No vault database is open.".to_owned(),
            rate_limited: false,
        });
        return;
    };
    match vault.unlock_privatebase_with(|| {
        RecoveryService::reset_lock_with_kit(vault.privatebase(), kit_words)
    }) {
        Ok(()) => {
            state.verified_account_envelope_hash = None;
            inbox.push(WorkerEvent::RecoveryResetSucceeded);
            if !vault.is_locked() {
                if let Err(err) = vault.on_unlocked() {
                    inbox.push(WorkerEvent::Error {
                        message: format!("recovered vault but failed to initialize schema: {err}"),
                    });
                    return;
                }
                attach_unlocked_subscriptions(state, cmd_tx, inbox);
                if let Ok(snapshot) = load_unlock_snapshot(&vault, &state.vault_name).await {
                    inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
                    schedule_refresh(cmd_tx, &state.refresh_pending);
                }
                spawn_restart_sync_after_unlock(Arc::clone(&vault));
                attach_contacts(state, inbox).await;
            }
        }
        Err(err) => inbox.push(WorkerEvent::UnlockRejected {
            message: format!("Recovery Kit verification failed: {err}"),
            rate_limited: false,
        }),
    }
}

fn handle_prepare_recovery_kit(state: &mut WorkerState, inbox: &WorkerInbox) {
    let Some(vault) = state.vault.as_ref() else {
        inbox.push(WorkerEvent::Error {
            message: "No vault database is open.".to_owned(),
        });
        return;
    };
    match RecoveryService::prepare_kit(vault.privatebase()) {
        Ok((kit, artifact)) => {
            state.pending_recovery_kit = Some(kit);
            inbox.push(WorkerEvent::RecoveryKitReady(Box::new(artifact)));
        }
        Err(err) => {
            tracing::debug!(error = %err, "Recovery Kit not opened");
            inbox.push(WorkerEvent::Error {
                message: recovery_kit_error_message(&err, RECOVERY_KIT_OPEN_FAILED).to_owned(),
            });
            // The kit may have moved (confirmed, or this device never held it): show the
            // action that matches the engine's state now.
            refresh_recovery_center_state(vault, inbox);
        }
    }
}

/// Shown when Private Base reports the Recovery Kit is not stored on this device (`E7508`).
pub(crate) const RECOVERY_KIT_NOT_HERE: &str = "Your Recovery Kit isn't stored on this device. It is kept on the device that created your account and can be viewed there.";
const RECOVERY_KIT_OPEN_FAILED: &str = "Couldn't open your Recovery Kit. Try again.";
const RECOVERY_KIT_REPLACE_FAILED: &str =
    "Couldn't replace your Recovery Kit. Check the words you copied and try again.";

/// Readable text for a Recovery Kit failure; never exposes raw Private Base error codes.
pub(crate) fn recovery_kit_error_message(
    err: &UnlockError,
    fallback: &'static str,
) -> &'static str {
    match err {
        UnlockError::PrivateBase { code, .. }
            if *code == privatebase::error_codes::RECOVERY_KIT_NOT_AVAILABLE =>
        {
            RECOVERY_KIT_NOT_HERE
        }
        _ => fallback,
    }
}

async fn handle_confirm_recovery_kit(
    state: &mut WorkerState,
    answers: &[(u8, String); 3],
    inbox: &WorkerInbox,
) {
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        inbox.push(WorkerEvent::Error {
            message: "No vault database is open.".to_owned(),
        });
        return;
    };
    let Some(kit) = state.pending_recovery_kit.as_ref() else {
        inbox.push(WorkerEvent::Error {
            message: "No Recovery Kit is pending confirmation.".to_owned(),
        });
        return;
    };
    let borrowed: [(u8, &str); 3] = [
        (answers[0].0, answers[0].1.as_str()),
        (answers[1].0, answers[1].1.as_str()),
        (answers[2].0, answers[2].1.as_str()),
    ];
    match RecoveryService::confirm_kit(vault.privatebase(), kit, &borrowed) {
        Ok(()) => {
            state.pending_recovery_kit = None;
            state.onboarding_stage = OnboardingStage::Complete;
            if let Some(path) = state.vault_path.as_ref() {
                let _ = save_onboarding_stage(path, OnboardingStage::Complete);
            }
            inbox.push(WorkerEvent::RecoveryKitConfirmed);
            refresh_recovery_center_state(&vault, inbox);
            attach_recovery_status(state, inbox);
            if state.contacts_attach_pending {
                state.contacts_attach_pending = false;
                attach_contacts(state, inbox).await;
            }
        }
        Err(err) => inbox.push(WorkerEvent::RecoveryKitConfirmRejected {
            message: format!("Recovery Kit confirmation failed: {err}"),
        }),
    }
}

/// Steps every unlock runs once the vault handle is unlocked: schema init, sync restart, live
/// subscriptions, the unlocked snapshot, then Private Base hosted auth, handles and contacts.
/// Skipping the last step leaves the Account card signed out with no handle although the
/// session and the handle are intact on disk.
async fn complete_unlock(
    state: &mut WorkerState,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    debug_assert_vault_worker_thread("unlock completion");
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        return;
    };
    if vault.is_locked() {
        return;
    }
    if let Err(err) = vault.on_unlocked() {
        inbox.push(WorkerEvent::Error {
            message: format!("unlocked vault but failed to initialize schema: {err}"),
        });
        return;
    }
    match load_unlock_snapshot(&vault, &state.vault_name).await {
        Ok(snapshot) => {
            inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
            attach_unlocked_subscriptions(state, cmd_tx, inbox);
            schedule_refresh(cmd_tx, &state.refresh_pending);
        }
        Err(err) => {
            attach_unlocked_subscriptions(state, cmd_tx, inbox);
            inbox.push(WorkerEvent::Error {
                message: format!("unlocked vault but failed to load items: {err}"),
            });
        }
    }
    spawn_restart_sync_after_unlock(Arc::clone(&vault));
    attach_contacts(state, inbox).await;
}

/// Configure handles/contacts on the unlocked vault and push the first contacts snapshot.
async fn attach_contacts(state: &mut WorkerState, inbox: &WorkerInbox) {
    let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
        return;
    };
    let setup = arxiph_store::contacts::ContactsSetup {
        app_id_hex: state.client_config.app_id.clone(),
        publishable_key: state.client_config.publishable_key.clone(),
        handles_base_url: arxiph_store::contacts::setup::handles_base_url_from_env(),
        // Hosted "Sign in with passkey" needs a platform passkey provider (the mobile host's
        // bridge). The desktop CTAP security-key authenticator is for local PRF unlock only: it
        // enumerates HID devices on every capability query, so desktop signs in by email code.
        auth: arxiph_store::contacts::ContactsAuth::Hosted {
            passkey: crate::mobile_bridge::passkey_authenticator(),
        },
    };
    crate::contacts_worker::on_vault_unlocked(&vault, setup, &mut state.contacts, inbox).await;
    spawn_pending_saves_ingest(Arc::clone(&vault));
    spawn_virtual_device_connect(vault, inbox.clone());
}

/// Publish the vault's post-quantum pending-save sealing public key (once) and ingest any logins
/// queued while locked by the AutoFill extension, strictly in a background task after unlock has
/// already completed so unlock latency is unaffected.
fn spawn_pending_saves_ingest(vault: Arc<ArxiphVault>) {
    let weak = Arc::downgrade(&vault);
    drop(vault);
    tokio::spawn(async move {
        let Some(vault) = weak.upgrade() else {
            return;
        };
        if vault.is_locked() {
            return;
        }
        let pk_vault = Arc::clone(&vault);
        match tokio::task::spawn_blocking(move || pk_vault.ensure_pending_save_public_key()).await {
            Ok(Ok(_)) => {}
            Ok(Err(arxiph_store::StoreError::Locked)) => return,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "failed to publish pending-save sealing key");
            }
            Err(err) => {
                tracing::warn!(error = %err, "pending-save sealing key task failed");
            }
        }
        match vault.drain_pending_saves().await {
            Ok(report) if report.ingested > 0 => {
                tracing::info!(
                    ingested = report.ingested,
                    failed = report.failed,
                    remaining = report.remaining,
                    "ingested queued sealed logins after unlock"
                );
            }
            Ok(_) | Err(arxiph_store::StoreError::Locked) => {}
            Err(err) => {
                tracing::warn!(error = %err, "failed to ingest queued sealed logins");
            }
        }
    });
}

/// Connect the hosted Private Base Virtual Device off the worker loop, then push a fresh sync
/// summary carrying its status (after unlock, sign-in, and sign-out).
pub(crate) fn spawn_virtual_device_connect(vault: Arc<ArxiphVault>, inbox: WorkerInbox) {
    tokio::spawn(async move {
        // The outcome (state, PB code, renew/retry times) is logged at info, and repeat
        // connects are gated, in `ArxiphVault::connect_virtual_device`.
        match vault.connect_virtual_device().await {
            Ok(_) => {}
            // Locked again before the connect ran: the next unlock connects.
            Err(err) => {
                tracing::info!(
                    code = ?err.privatebase_code(),
                    "hosted virtual device connect skipped"
                );
                return;
            }
        }
        if let Ok(summary) = vault.sync_summary() {
            inbox.push(WorkerEvent::SyncStatusUpdated(Box::new(summary)));
        }
    });
}

/// Drop the contact-notice subscription and wipe in-memory lookups and delivery URLs (lock,
/// suspend, close).
fn detach_contacts(state: &mut WorkerState) {
    state.contacts_attach_pending = false;
    if let (Some(sub_id), Some(vault)) = (
        state.contacts.notice_subscription.take(),
        state.vault.as_ref(),
    ) {
        let _ = arxiph_store::contacts::setup::unsubscribe_contact_notices(vault, sub_id);
    }
    state.contacts.detach_auth();
    state.contacts.wipe();
}

/// Follow Private Base's recovery status (kit saved / available here) live and push the
/// current snapshot now.
fn attach_recovery_status(state: &mut WorkerState, inbox: &WorkerInbox) {
    let Some(vault) = state.vault.as_ref() else {
        return;
    };
    if state.recovery_status_sub.is_some() {
        return;
    }
    let ev_inbox = inbox.clone();
    state.recovery_status_sub = Some(vault.privatebase().recovery().subscribe(move |status| {
        ev_inbox.push(WorkerEvent::RecoveryStatusChanged(Box::new(status)));
    }));
    if let Ok(status) = recovery_status(vault.privatebase()) {
        inbox.push(WorkerEvent::RecoveryStatusChanged(Box::new(status)));
    }
}

fn attach_unlocked_subscriptions(
    state: &mut WorkerState,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    // During onboarding the kit is still being created and confirmed; the status stream starts
    // once onboarding completes (`handle_confirm_recovery_kit`).
    if state.onboarding_stage == OnboardingStage::Complete {
        attach_recovery_status(state, inbox);
    }
    let Some(vault) = state.vault.as_ref() else {
        return;
    };
    if state.blob_subscription.is_none()
        && let Ok(sub) = vault.start_blob_event_bridge()
    {
        state.blob_subscription = Some(sub);
    }
    if state.agent_event_sub_id.is_none() {
        let ev_inbox = inbox.clone();
        let refresh_tx = cmd_tx.clone();
        let refresh_flag = Arc::clone(&state.refresh_pending);
        if let Ok(sub_id) = vault.privatebase().agents().on_event(move |event| {
            if let AgentEvent::ProposalReceived {
                proposal_id,
                grant_id,
                ..
            } = event
            {
                ev_inbox.push(WorkerEvent::AgentProposalArrived {
                    proposal_id: hex_encode(&proposal_id),
                    seat_label: format!("Seat {}", &hex_encode(&grant_id)[..8]),
                });
                schedule_refresh(&refresh_tx, &refresh_flag);
            }
        }) {
            state.agent_event_sub_id = Some(sub_id);
        }
    }
    if !state.sync_paused
        && !vault.privatebase().is_sync_running()
        && state
            .sync_ready_task
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
    {
        let watch_vault = Arc::clone(vault);
        let watch_inbox = inbox.clone();
        state.sync_ready_task = Some(tokio::spawn(async move {
            // Private Base's `QuickstartHostHooks::after_reopen` starts `SyncService` in a
            // background task after unlock. Wait off the unlock path for it to come up, nudge
            // `start_sync()` once if a transient startup error prevented it, and push a fresh
            // summary so the sidebar and Settings update immediately.
            for _ in 0..40 {
                if watch_vault.is_locked() || watch_vault.is_sync_paused() {
                    return;
                }
                if watch_vault.privatebase().is_sync_running() {
                    if let Ok(summary) = watch_vault.sync_summary() {
                        watch_inbox.push(WorkerEvent::SyncStatusUpdated(Box::new(summary)));
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            if watch_vault.is_locked() || watch_vault.is_sync_paused() {
                return;
            }
            if !watch_vault.privatebase().is_sync_running()
                && let Err(err) = watch_vault.start_sync().await
            {
                tracing::warn!(error = %err, "background sync start after unlock failed");
            }
            if let Ok(summary) = watch_vault.sync_summary() {
                watch_inbox.push(WorkerEvent::SyncStatusUpdated(Box::new(summary)));
            }
        }));
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn refresh_recovery_center_state(vault: &ArxiphVault, inbox: &WorkerInbox) {
    let pb = vault.privatebase();
    let status = match recovery_status(pb) {
        Ok(s) => s,
        Err(err) => {
            inbox.push(WorkerEvent::Error {
                message: format!("Failed to load recovery status: {err}"),
            });
            return;
        }
    };
    let devices = list_recovery_devices(pb).unwrap_or_default();
    let factors = list_recovery_factors(pb).unwrap_or_default();
    let key_gates = pb.list_key_gates().unwrap_or_default();
    inbox.push(WorkerEvent::RecoveryCenterUpdated {
        status: Box::new(status),
        devices,
        factors,
        key_gates,
    });
}

fn extract_primary_secret(item: &VaultItem) -> Option<(String, SecretString)> {
    match &item.payload.content {
        ItemContent::Login(login) => login
            .password
            .clone()
            .map(|pw| (format!("{} password", item.metadata.title), pw)),
        ItemContent::ApiCredential(api) => Some((
            format!("{} secret", item.metadata.title),
            api.secret.clone(),
        )),
        ItemContent::Card(card) => card
            .number
            .clone()
            .map(|n| (format!("{} card number", item.metadata.title), n)),
        ItemContent::SshKey(ssh) => Some((
            format!("{} private key", item.metadata.title),
            ssh.private_key.clone(),
        )),
        ItemContent::SecureNote(note) => {
            Some((format!("{} note", item.metadata.title), note.body.clone()))
        }
        ItemContent::Identity(id) => id
            .ssn
            .clone()
            .or_else(|| id.passport_number.clone())
            .or_else(|| id.license_number.clone())
            .map(|s| (format!("{} secret", item.metadata.title), s)),
        ItemContent::Passkey(_) => None,
    }
}

fn write_private_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("Failed to create destination directory: {err}"))?;
    }
    let pid = std::process::id();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("arxiph-export");
    let tmp_name = format!(".{base_name}.{pid}.{stamp}.tmp");
    let tmp_path = match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res: Result<(), String> = (|| {
        let mut file = opts
            .open(&tmp_path)
            .map_err(|err| format!("Failed to create private output file: {err}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        file.write_all(bytes)
            .map_err(|err| format!("Failed to write private output file: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("Failed to sync private output file: {err}"))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to finalize private output file: {err}"));
    }

    Ok(())
}

/// Map open agent proposals onto agent request queue entries: seat label from the grant, item
/// name and website from the targeted item (or the proposed title for a new item), and the names
/// of the fields it touches. Never copies a field value.
fn proposal_agent_requests(
    prompts: Vec<arxiph_agent::ProposalPromptMeta>,
    seats: &[SeatGrantSummary],
    items: &[ItemMetadata],
) -> Vec<crate::desktop::agent_requests::AgentRequest> {
    use crate::desktop::agent_requests::{AgentRequest, AgentRequestKind, AgentRequestSource};
    prompts
        .into_iter()
        .map(|p| {
            let seat_label = seats
                .iter()
                .find(|s| s.grant_id.eq_ignore_ascii_case(&p.grant_id_hex))
                .map(|s| s.label.clone())
                .unwrap_or_default();
            let target = p
                .item_ids
                .iter()
                .find_map(|id| items.iter().find(|m| m.id.to_string() == *id));
            let subject = match (&p.proposed_title, target) {
                (Some(title), _) if p.creates_item => title.clone(),
                (_, Some(meta)) => meta.title.clone(),
                (Some(title), None) => title.clone(),
                (None, None) => String::new(),
            };
            AgentRequest {
                id: uuid::Uuid::from_bytes(p.proposal_id),
                seat_label,
                kind: if p.creates_item {
                    AgentRequestKind::StoreItem
                } else {
                    AgentRequestKind::SuggestItem
                },
                subject,
                source: AgentRequestSource::Proposal {
                    proposal_id_hex: format!("{:032x}", u128::from_be_bytes(p.proposal_id)),
                    host: target.and_then(|m| m.primary_domain.clone()),
                    field_names: p.field_names,
                },
            }
        })
        .collect()
}

/// Minimal metadata-only snapshot loaded on the unlock critical path so the UI shows the vault
/// immediately without decrypting items, running Watchtower / quantum-exposure audits, scanning
/// sync diagnostics sidecars, querying agent seats/proposals, or syncing AutoFill identities.
///
/// The full [`load_snapshot`] runs immediately afterwards via `WorkerCommand::RefreshVault`.
async fn load_unlock_snapshot(
    vault: &ArxiphVault,
    vault_name: &str,
) -> Result<UnlockedVaultSnapshot, StoreError> {
    let items = vault
        .list_items(&ItemFilter {
            include_trashed: true,
            ..ItemFilter::default()
        })
        .await?;
    let folders = vault.list_folders().await?;
    let tags = vault.list_tags().await?;
    let security_level = vault.security_level().unwrap_or_default();
    let device_names = vault.device_names().unwrap_or_default();
    let now_ms = now_unix_ms();

    Ok(UnlockedVaultSnapshot {
        vault_name: vault_name.to_owned(),
        items,
        folders,
        tags,
        seats: Vec::new(),
        proposals: Vec::new(),
        agent_proposal_requests: Vec::new(),
        audit_entries: Vec::new(),
        activity_events: Vec::new(),
        watchtower_summary: None,
        quantum_exposure: arxiph_watchtower::QuantumExposureReport::default(),
        security_level,
        sync_summary: None,
        device_names,
        now_unix_secs: now_ms / 1_000,
    })
}

async fn load_snapshot(
    vault: &ArxiphVault,
    vault_name: &str,
    watchtower: &WatchtowerEngine,
    client_config: &PrivateBaseProjectConfig,
) -> Result<UnlockedVaultSnapshot, StoreError> {
    let items = vault
        .list_items(&ItemFilter {
            include_trashed: true,
            ..ItemFilter::default()
        })
        .await?;
    let folders = vault.list_folders().await?;
    let tags = vault.list_tags().await?;
    let activity_events = vault.list_activity(100).await?;

    let agent_mgr = ArxiphAgentManager::new(vault).with_project_config(client_config.clone());
    let seats = agent_mgr.list_seats().unwrap_or_default();
    let proposals = agent_mgr.list_proposals().unwrap_or_default();
    let agent_proposal_requests = agent_mgr
        .open_proposal_prompts()
        .map(|prompts| proposal_agent_requests(prompts, &seats, &items))
        .unwrap_or_default();
    let audit_entries = agent_mgr.audit_trail(100).unwrap_or_default();

    // Run offline Watchtower health summary strictly off the UI thread over a bounded sample
    // for instant unlock responsiveness (full vault scan happens asynchronously on demand).
    let mut decrypted_sample = Vec::new();
    for meta in items.iter().filter(|m| !m.is_deleted()).take(200) {
        match vault.get_item(meta.id).await {
            Ok(item) => decrypted_sample.push(item),
            // Locked mid-scan (lock, or a background suspend pre-empting this load): stop now
            // instead of failing the remaining reads one by one.
            Err(err @ (StoreError::Locked | StoreError::SecretHandleInvalidated)) => {
                return Err(err);
            }
            Err(_) => {}
        }
    }
    let now_ms = now_unix_ms();
    let watchtower_summary = if decrypted_sample.is_empty() {
        None
    } else {
        Some(
            watchtower
                .audit_offline(&decrypted_sample, now_ms, &WatchtowerConfig::default())
                .summary,
        )
    };

    let hardware_keys: Vec<arxiph_watchtower::HardwareUnlockKeyInfo> =
        list_recovery_factors(vault.privatebase())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|factor| match factor.kind {
                privatebase::sync_engine::FactorKind::Fido2HmacSecret { rp_id, .. }
                | privatebase::sync_engine::FactorKind::PasskeyPrf { rp_id, .. } => {
                    Some(arxiph_watchtower::HardwareUnlockKeyInfo {
                        id: format!("{:?}", factor.factor_id),
                        label: format!("Security Key ({rp_id})"),
                        rp_id,
                    })
                }
                _ => None,
            })
            .collect();
    let pb_posture = arxiph_store::probe_private_base_pq_posture();
    let pb_caps = arxiph_watchtower::PrivateBasePqCapabilities {
        ratchet_frame_pq: pb_posture.ratchet_frame_pq,
        relay_strict_pq_handshake: pb_posture.relay_strict_pq_handshake,
        iroh_strict_pq_transport: pb_posture.iroh_strict_pq_transport,
    };
    let quantum_exposure = arxiph_watchtower::audit_quantum_exposure_with_capabilities(
        &decrypted_sample,
        &hardware_keys,
        &pb_caps,
    );
    let security_level = vault.security_level().unwrap_or_default();

    let sync_summary = vault.sync_summary().ok();
    let device_names = vault.device_names().unwrap_or_default();

    let autofill_entries: Vec<crate::mobile_bridge::AutoFillIdentitySummary> = items
        .iter()
        .filter(|m| !m.is_deleted())
        .filter_map(|m| {
            let domain = m.primary_domain.as_deref()?.trim();
            if domain.is_empty() {
                return None;
            }
            let username = m.subtitle.as_deref().unwrap_or("").trim().to_owned();
            Some(crate::mobile_bridge::AutoFillIdentitySummary {
                item_id: m.id.to_string(),
                username,
                domain: domain.to_owned(),
            })
        })
        .collect();
    crate::mobile_bridge::notify_autofill_sync(autofill_entries);

    Ok(UnlockedVaultSnapshot {
        vault_name: vault_name.to_owned(),
        items,
        folders,
        tags,
        seats,
        proposals,
        agent_proposal_requests,
        audit_entries,
        activity_events,
        watchtower_summary,
        quantum_exposure,
        security_level,
        sync_summary,
        device_names,
        now_unix_secs: now_ms / 1_000,
    })
}

#[cfg(test)]
mod tests {
    use arxiph_platform::unlock::UnlockError;
    use privatebase::error_codes;

    use super::{RECOVERY_KIT_NOT_HERE, format_unlock_error, recovery_kit_error_message};

    #[test]
    fn recovery_kit_not_here_is_readable_not_e7508() {
        let err = UnlockError::PrivateBase {
            code: error_codes::RECOVERY_KIT_NOT_AVAILABLE,
            message: "the kit was already saved or was created on another device".to_owned(),
        };
        let msg = recovery_kit_error_message(&err, "fallback");
        assert_eq!(msg, RECOVERY_KIT_NOT_HERE);
        assert!(!msg.contains("E7508"));
        let other = UnlockError::PrivateBase {
            code: 9999,
            message: "x".to_owned(),
        };
        assert_eq!(recovery_kit_error_message(&other, "fallback"), "fallback");
    }

    #[test]
    fn format_unlock_error_surfaces_e2006_as_passkey_failure() {
        let (msg, rate_limited) = format_unlock_error(&UnlockError::PasskeyPrfMismatch);
        assert!(!rate_limited);
        assert!(msg.contains("Passkey unlock failed"), "msg={msg}");
        assert!(msg.contains("E2006"), "msg={msg}");

        let (raw_msg, raw_rl) = format_unlock_error(&UnlockError::PrivateBase {
            code: error_codes::PASSKEY_PRF_MISMATCH,
            message: "all-zero PRF".to_owned(),
        });
        assert!(!raw_rl);
        assert!(
            raw_msg.contains("Passkey unlock failed"),
            "raw_msg={raw_msg}"
        );
        assert!(raw_msg.contains("E2006"), "raw_msg={raw_msg}");

        let (rl_msg, rl_flag) = format_unlock_error(&UnlockError::RateLimited {
            retry_after_secs: 5,
        });
        assert!(rl_flag);
        assert!(rl_msg.contains("5s"), "rl_msg={rl_msg}");
    }
}
