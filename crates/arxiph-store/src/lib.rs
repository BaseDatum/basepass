// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Encrypted local-first persistence and CRDT sync layer backed by Private Base.
//!
//! Maps Arxiph vaults, secret-column item payloads, password history, sealed blob
//! attachments, passkeys, folders, tags, Sends, data Requests, and metadata-only activity
//! logs onto [`privatebase::PrivateBase`] encrypted SQLite databases with post-quantum
//! hybrid CRDT replication, key-evicting vault lock, and `ReceiveAndPark` locked sync.

#![forbid(unsafe_code)]

pub mod account_password;
pub mod activity;
pub mod attachments;
#[cfg(feature = "full")]
pub mod contacts;
pub mod device_names;
#[cfg(feature = "full")]
pub mod emergency;
pub mod error;
pub mod folders;
pub mod history;
#[cfg(feature = "sync")]
pub mod hosted_sign_in;
#[cfg(feature = "sync")]
pub mod invite_transfer;
pub mod items;
pub mod key_handoffs;
pub mod lan_status;
#[cfg(feature = "full")]
pub mod link_fetch;
pub mod park_drain;
pub mod pending_saves;
#[cfg(feature = "full")]
pub mod requests;
pub mod schema;
pub mod search;
pub mod security_level;
#[cfg(feature = "full")]
pub mod sends;
#[cfg(feature = "full")]
pub mod shared;
pub mod sync_control;
pub mod tags;
pub mod traits;
pub mod trash;
#[cfg(feature = "full")]
pub mod travel;
pub(crate) mod util;
pub mod vault;
pub(crate) mod vault_meta;
pub mod viewer_branding;
pub mod virtual_device;
pub mod watch;

pub use activity::{ActivityAction, ActivityEvent};
pub use arxiph_core::ItemType;
pub use arxiph_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
pub use arxiph_core::item::{Folder, ItemMetadata, VaultItem};
pub use device_names::{DeviceLabel, DeviceNames, MAX_DEVICE_NAME_CHARS};
#[cfg(feature = "full")]
pub use emergency::{
    DEFAULT_EMERGENCY_WAIT_SECS, EMERGENCY_ACCESS_TABLE, EMERGENCY_SIG_CONTEXT,
    EMERGENCY_WRAP_ALG_MLKEM1024_V2, EMERGENCY_WRAP_ALG_XWING_V1, EmergencyAccessLevel,
    EmergencyAccessManager, EmergencyGrantRecord, EmergencyGrantStatus, EmergencyRecoverySecret,
    MAX_EMERGENCY_REQUEST_SKEW_MS, MAX_EMERGENCY_WAIT_SECS, MIN_EMERGENCY_WAIT_SECS,
    PqEmergencyEnvelope, SignedEmergencyTransition, sign_emergency_transition,
    verify_emergency_transition,
};
pub use error::StoreError;
#[cfg(feature = "full")]
pub use evidence_verify;
pub use history::PasswordHistorySnapshot;
pub use key_handoffs::{
    StoredKeyHandoff, VAULT_KEY_HANDOFF_SECRET_COLUMN, VAULT_KEY_HANDOFFS_TABLE,
    VAULT_KEY_PARTICIPANTS_TABLE,
};
pub use lan_status::{
    IOS_LAN_DISCOVERY, LanDiscoverySummary, LanHealthState, LanReason, lan_discovery_enabled,
    lan_discovery_for_os,
};
pub use park_drain::{DEFERRED_PARK_DIR_SUFFIX, PARK_DRAIN_BATCH_SIZE, deferred_park_dir_for};
pub use pending_saves::{
    PENDING_SAVE_PK_SUFFIX, PENDING_SAVES_DIR_SUFFIX, PendingSaveDrainReport, QueuedLoginSave,
    SaveLoginAction, SavedLogin, has_pending_save_public_key, pending_save_public_key_path,
    pending_saves_count, pending_saves_dir, queue_sealed_login_save,
};
pub use privatebase;
pub use search::{SearchHit, SearchQuery};
pub use security_level::{
    EnrolledParticipant, IncompatibleParticipant, LEVEL_HANDOFF_SIG_CONTEXT, ParticipantKind,
    PrivateBasePqPosture, SIGNED_VAULT_EXPORT_FORMAT_V1, SecurityLevelChangeReport,
    SignedVaultExport, VAULT_EXPORT_SIG_CONTEXT, VaultKeyHandoffEnvelope,
    effective_shared_vault_security_level, open_level_handoff_envelope,
    probe_private_base_pq_posture, seal_level_handoff_envelope, validate_sync_transport_policy,
    verify_signed_export,
};
#[cfg(feature = "full")]
pub use shared::{
    EvictionRotationReport, EvidenceExportReport, MAX_SHARED_VAULT_MEMBERS, PERSONAL_VAULT_DB_NAME,
    PERSONAL_VAULT_SHARE_REFUSAL, SHARED_VAULT_ALLOWED_TABLES, SHARED_VAULT_ITEM_TABLES,
    SHARED_VAULTS_SUBDIR, SharedMemberInfo, SharedVaultManager, SharedVaultSummary,
    TenantAnchorOptions, VaultGroup, VaultGroupLockReport, VaultRole,
    allocate_shared_vault_db_path, create_shared_vault_with_id,
    ensure_not_personal_vault_for_sharing, is_allowed_shared_vault_table, is_personal_vault_name,
    is_personal_vault_path, leave_shared_vault, list_pending_share_offers, list_rejected_writes,
    rotate_shares_after_device_removal,
};
pub use sync_control::{
    DeviceLinkState, DevicePath, FirstSyncProgress, RECENT_SYNC_HEALTHY_WINDOW_MS,
    RelayBalanceScope, RelayBalanceSource, RelayBalanceSummary, SyncBadgeState, SyncDeviceRow,
    VaultSyncSummary,
};
#[cfg(feature = "sync")]
pub use sync_control::{build_device_rows_at, build_sync_summary_at, resolve_peer_link_state};
pub use tags::TagRecord;
pub use traits::{ItemFilter, VaultStore};
pub use trash::{TRASH_RETENTION_MS, TrashPurgeReport};
#[cfg(feature = "full")]
pub use travel::{
    ManagedLocalVault, PurgedVaultRecord, SignedTravelAuditManifest, TRAVEL_AUDIT_SIG_CONTEXT,
    TRAVEL_MODE_TABLE, TravelModeManager, TravelModeState, TravelPurgeReport, TravelRestoreReport,
    VaultTravelPolicy, sign_travel_audit_manifest, verify_travel_audit_manifest,
};
pub use vault::{
    ArxiphVault, DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN,
    DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, DEFAULT_PRIVATEBASE_RELAY_URL,
    ENV_LINK_HOST, ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_ENVIRONMENT,
    ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, ENV_PRIVATEBASE_RELAY_URL,
    ENV_PRIVATEBASE_VD_ADDR, LOCAL_VAULT_DATABASE_NAME, PrivateBaseProjectConfig, VaultOpenOptions,
    VaultPasskeyStorage, VaultProfile, default_lock_config,
};
pub use viewer_branding::{
    BrandedViewerConfig, ENV_PRIVATEBASE_VIEWER_HOST, ENV_PRIVATEBASE_VIEWER_KEY_ID,
};
pub use virtual_device::{
    VD_CODE_CLAIMED_BY_OTHER_STORAGE, VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL,
    VIRTUAL_DEVICE_NEEDS_VERIFIED_EMAIL_DETAIL, VIRTUAL_DEVICE_NOT_SET_UP_DETAIL,
    VIRTUAL_DEVICE_PRICING_NOTICE, VirtualDeviceAccess, VirtualDeviceAccessStatus,
};
pub use watch::{ItemChangeEvent, LiveSurface};
