// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wave 4 (`W4-APP-VIEWS`, T22, Seam W4-S5) owned UI state, worker commands/events,
//! state-mutation helpers, in-memory import parser dispatch, and deterministic headless scenes for:
//! - Watchtower security dashboard (offline audit + explicit opt-in padded HIBP scan)
//! - Shared Vaults & Collections (RBAC, member invite modal, PQ X-Wing rotation, `.pbevidence`)
//! - Import & Export wizard (Bitwarden first-class, preview-before-write, KDBX4/CXF/backup export)
//! - Passkeys inventory (RP-grouped, PQ ML-DSA vs classical badges, `sign_count`, `BE`/`BS`, PRF)

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use arxiph_core::ItemType;
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    CardItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, PrfSeeds, StoredPasskey};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{
    ExposeSecret, REDACTED, SecretBytes, SecretString, redacted_opt, secret_bytes, secret_string,
};
use arxiph_import::backup::privatebase_backup_v1_warning;
use arxiph_import::{
    BrowserFlavor, CsvColumnKind, CsvColumnMappingPreview, ExportFormat, ImportError, ImportFormat,
    ImportPreview, ImportReport, ImportWarning, ImportedVaultBundle, SkippedItem,
    detect_import_format, inspect_generic_csv_with_mapping, parse_with_registry,
};
use arxiph_store::requests::responder::OpenedRequestPrompt;
use arxiph_store::{
    DEFAULT_EMERGENCY_WAIT_SECS, EmergencyAccessLevel, EmergencyGrantRecord, EmergencyGrantStatus,
    EvictionRotationReport, EvidenceExportReport, PurgedVaultRecord, SharedMemberInfo,
    SharedVaultSummary, TravelModeState, VaultRole, VaultTravelPolicy,
};
use arxiph_watchtower::{
    WatchtowerConfig, WatchtowerEngine, WatchtowerFinding, WatchtowerIssueKind, WatchtowerReport,
};
use privatebase::roles::RejectedWrite;
use privatebase::shares::PendingShareOffer;
use rune::{LiveRegion, TextEdit, Tx};
use uuid::Uuid;

use crate::state::{
    AppState, NavSection, SCENE_UNIX_MS, SCENE_UNIX_SECS, SceneEntry, ThemeOverride,
    VaultListEntry, VaultSession, ZeroizingVaultState, demo_vault_state,
};
use crate::worker::WorkerCommand;

/// Maximum source file size read from a user-picked import file handle (64 MiB).
pub const MAX_IMPORT_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Encode arbitrary bytes as lowercase ASCII hexadecimal without external crate dependencies.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Category filter tabs on the Watchtower security dashboard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WatchtowerFilter {
    #[default]
    All,
    Weak,
    Reused,
    Aged,
    InsecureUri,
    ExpiringCard,
    Missing2fa,
    PasskeyAvailable,
    Breached,
}

impl WatchtowerFilter {
    /// All Watchtower filter tabs in canonical display order.
    pub const ALL: &[Self] = &[
        Self::All,
        Self::Weak,
        Self::Reused,
        Self::Aged,
        Self::InsecureUri,
        Self::ExpiringCard,
        Self::Missing2fa,
        Self::PasskeyAvailable,
        Self::Breached,
    ];

    /// Stable kebab-case slug for scoped Rune widget keys.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Weak => "weak",
            Self::Reused => "reused",
            Self::Aged => "aged",
            Self::InsecureUri => "insecure-uri",
            Self::ExpiringCard => "expiring-card",
            Self::Missing2fa => "missing-2fa",
            Self::PasskeyAvailable => "passkey-available",
            Self::Breached => "breached",
        }
    }

    /// Human-readable tab label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Weak => "Weak",
            Self::Reused => "Reused",
            Self::Aged => "Aged",
            Self::InsecureUri => "Insecure HTTP",
            Self::ExpiringCard => "Expiring Cards",
            Self::Missing2fa => "Missing 2FA",
            Self::PasskeyAvailable => "Passkeys",
            Self::Breached => "Breached",
        }
    }

    /// Returns `true` when `finding` belongs to this filter category.
    #[must_use]
    pub const fn matches_finding(self, finding: &WatchtowerFinding) -> bool {
        match self {
            Self::All => true,
            Self::Weak => matches!(finding.issue, WatchtowerIssueKind::WeakPassword { .. }),
            Self::Reused => matches!(finding.issue, WatchtowerIssueKind::ReusedPassword { .. }),
            Self::Aged => matches!(finding.issue, WatchtowerIssueKind::AgedPassword { .. }),
            Self::InsecureUri => {
                matches!(finding.issue, WatchtowerIssueKind::InsecureHttpUri { .. })
            }
            Self::ExpiringCard => matches!(finding.issue, WatchtowerIssueKind::ExpiringCard { .. }),
            Self::Missing2fa => {
                matches!(finding.issue, WatchtowerIssueKind::MissingTwoFactor { .. })
            }
            Self::PasskeyAvailable => {
                matches!(finding.issue, WatchtowerIssueKind::PasskeyAvailable { .. })
            }
            Self::Breached => {
                matches!(finding.issue, WatchtowerIssueKind::BreachedPassword { .. })
            }
        }
    }

    /// Count matching findings from a [`WatchtowerReport`] summary.
    #[must_use]
    pub fn count_in_report(self, report: &WatchtowerReport) -> usize {
        match self {
            Self::All => report.findings.len(),
            Self::Weak => report.summary.weak_count,
            Self::Reused => report.summary.reused_count,
            Self::Aged => report.summary.aged_count,
            Self::InsecureUri => report.summary.insecure_uri_count,
            Self::ExpiringCard => report.summary.expiring_card_count,
            Self::Missing2fa => report.summary.missing_2fa_count,
            Self::PasskeyAvailable => report.summary.passkey_available_count,
            Self::Breached => report.summary.breached_count,
        }
    }
}

/// Watchtower dashboard state (offline audit + quantum exposure + opt-in padded HIBP scan).
#[derive(Debug)]
pub struct WatchtowerViewState {
    pub report: Option<WatchtowerReport>,
    pub quantum_exposure: arxiph_watchtower::QuantumExposureReport,
    pub filter: WatchtowerFilter,
    pub selected_finding_index: Option<usize>,
    pub hibp_opt_in: bool,
    pub hibp_scanning: bool,
    pub last_hibp_error: Option<String>,
}

fn probed_private_base_capabilities() -> arxiph_watchtower::PrivateBasePqCapabilities {
    let pb_posture = arxiph_store::probe_private_base_pq_posture();
    arxiph_watchtower::PrivateBasePqCapabilities {
        ratchet_frame_pq: pb_posture.ratchet_frame_pq,
        relay_strict_pq_handshake: pb_posture.relay_strict_pq_handshake,
        iroh_strict_pq_transport: pb_posture.iroh_strict_pq_transport,
    }
}

impl Default for WatchtowerViewState {
    fn default() -> Self {
        let pb_caps = probed_private_base_capabilities();
        Self {
            report: None,
            quantum_exposure: arxiph_watchtower::QuantumExposureReport {
                vault_items: Vec::new(),
                platform_exceptions: arxiph_watchtower::private_base_platform_exceptions_for(
                    &pb_caps,
                ),
            },
            filter: WatchtowerFilter::All,
            selected_finding_index: None,
            hibp_opt_in: false,
            hibp_scanning: false,
            last_hibp_error: None,
        }
    }
}

impl WatchtowerViewState {
    /// Reset transient Watchtower view state on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        let pb_caps = probed_private_base_capabilities();
        self.report = None;
        self.quantum_exposure = arxiph_watchtower::QuantumExposureReport {
            vault_items: Vec::new(),
            platform_exceptions: arxiph_watchtower::private_base_platform_exceptions_for(&pb_caps),
        };
        self.filter = WatchtowerFilter::All;
        self.selected_finding_index = None;
        self.hibp_opt_in = false;
        self.hibp_scanning = false;
        self.last_hibp_error = None;
    }
}

/// Shared Vaults / Collections RBAC, create/accept lifecycle, member invite, eviction rotation,
/// pending share offers, rejected writes, & `.pbevidence` state.
pub struct SharedVaultsViewState {
    pub vaults: Vec<SharedVaultSummary>,
    pub selected_share_id: Option<String>,
    pub members: Vec<SharedMemberInfo>,
    pub pending_offers: Vec<PendingShareOffer>,
    pub rejected_writes: Vec<RejectedWrite>,
    pub invite_modal_open: bool,
    pub invite_label_edit: TextEdit,
    pub invite_role: VaultRole,
    pub create_modal_open: bool,
    pub create_name_edit: TextEdit,
    pub create_role: VaultRole,
    pub accept_modal_open: bool,
    pub accept_uri_edit: TextEdit,
    pub accept_name_edit: TextEdit,
    /// Pending confirmation `(member_id_hex, display_label)` for Evict + PQ key rotation.
    pub confirm_evict_member: Option<(String, String)>,
    /// Pending confirmation `share_id` for Leave Shared Vault.
    pub confirm_leave_share_id: Option<String>,
    pub last_invite_uri: Option<SecretString>,
    pub last_rotation_report: Option<EvictionRotationReport>,
    pub last_evidence_report: Option<EvidenceExportReport>,
    pub last_evidence_saved_path: Option<PathBuf>,
    pub error_message: Option<String>,
}

impl Default for SharedVaultsViewState {
    fn default() -> Self {
        Self {
            vaults: Vec::new(),
            selected_share_id: None,
            members: Vec::new(),
            pending_offers: Vec::new(),
            rejected_writes: Vec::new(),
            invite_modal_open: false,
            invite_label_edit: TextEdit::new(String::new()),
            invite_role: VaultRole::Editor,
            create_modal_open: false,
            create_name_edit: TextEdit::new(String::new()),
            create_role: VaultRole::Editor,
            accept_modal_open: false,
            accept_uri_edit: TextEdit::new(String::new()).secure(),
            accept_name_edit: TextEdit::new(String::new()),
            confirm_evict_member: None,
            confirm_leave_share_id: None,
            last_invite_uri: None,
            last_rotation_report: None,
            last_evidence_report: None,
            last_evidence_saved_path: None,
            error_message: None,
        }
    }
}

impl SharedVaultsViewState {
    /// Reset invite dialog form inputs and close the modal.
    pub fn reset_invite_modal(&mut self) {
        self.invite_modal_open = false;
        self.invite_label_edit.replace_text(String::new());
        self.invite_role = VaultRole::Editor;
    }

    /// Reset create shared vault dialog form inputs and close the modal.
    pub fn reset_create_modal(&mut self) {
        self.create_modal_open = false;
        self.create_name_edit.replace_text(String::new());
        self.create_role = VaultRole::Editor;
    }

    /// Reset accept invite URI dialog form inputs (wiping secret URI) and close the modal.
    pub fn reset_accept_modal(&mut self) {
        self.accept_modal_open = false;
        self.accept_uri_edit.replace_text(String::new());
        self.accept_name_edit.replace_text(String::new());
    }

    /// Clear all shared vault lists, single-use invite URIs, and compliance pack bytes on lock.
    pub fn clear_and_zeroize(&mut self) {
        self.vaults.clear();
        self.selected_share_id = None;
        self.members.clear();
        self.pending_offers.clear();
        self.rejected_writes.clear();
        self.reset_invite_modal();
        self.reset_create_modal();
        self.reset_accept_modal();
        self.confirm_evict_member = None;
        self.confirm_leave_share_id = None;
        self.last_invite_uri = None;
        self.last_rotation_report = None;
        self.last_evidence_report = None;
        self.last_evidence_saved_path = None;
        self.error_message = None;
    }
}

impl Drop for SharedVaultsViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for SharedVaultsViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedVaultsViewState")
            .field("vaults_len", &self.vaults.len())
            .field("selected_share_id", &self.selected_share_id)
            .field("members_len", &self.members.len())
            .field("pending_offers_len", &self.pending_offers.len())
            .field("rejected_writes_len", &self.rejected_writes.len())
            .field("invite_modal_open", &self.invite_modal_open)
            .field("invite_role", &self.invite_role)
            .field("create_modal_open", &self.create_modal_open)
            .field("accept_modal_open", &self.accept_modal_open)
            .field("accept_uri_edit", &REDACTED)
            .field("last_invite_uri", &redacted_opt(&self.last_invite_uri))
            .field("has_rotation_report", &self.last_rotation_report.is_some())
            .field("has_evidence_report", &self.last_evidence_report.is_some())
            .field("error_message", &self.error_message)
            .finish()
    }
}

/// Step machine for the Preview-Before-Write Import/Export wizard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImportWizardStep {
    #[default]
    ChooseFormat,
    Configure,
    Preview,
    Complete,
}

/// Import & Export UI state (Bitwarden first-class, KDBX, 1PUX, Proton, Dashlane, CSV, CXF,
/// `.privatebase-backup`).
pub struct ImportExportViewState {
    pub step: ImportWizardStep,
    pub auto_detect_format: bool,
    pub selected_import_format: ImportFormat,
    pub detected_import_format: Option<ImportFormat>,
    pub selected_export_format: ExportFormat,
    pub source_file_name: Option<String>,
    pub source_bytes: Option<SecretBytes>,
    pub import_password_edit: TextEdit,
    pub export_password_edit: TextEdit,
    pub folders_as_tags: bool,
    pub preview: Option<ImportPreview>,
    pub csv_mapping_preview: Option<CsvColumnMappingPreview>,
    pub csv_column_mapping: Vec<CsvColumnKind>,
    pub last_import_report: Option<ImportReport>,
    pub last_export_warnings: Vec<ImportWarning>,
    pub busy: bool,
    pub error_message: Option<String>,
}

impl Default for ImportExportViewState {
    fn default() -> Self {
        Self {
            step: ImportWizardStep::ChooseFormat,
            auto_detect_format: false,
            selected_import_format: ImportFormat::BitwardenJson,
            detected_import_format: None,
            selected_export_format: ExportFormat::KeePassKdbx4,
            source_file_name: None,
            source_bytes: None,
            import_password_edit: TextEdit::new(String::new()).secure(),
            export_password_edit: TextEdit::new(String::new()).secure(),
            folders_as_tags: false,
            preview: None,
            csv_mapping_preview: None,
            csv_column_mapping: Vec::new(),
            last_import_report: None,
            last_export_warnings: Vec::new(),
            busy: false,
            error_message: None,
        }
    }
}

impl ImportExportViewState {
    /// Reset wizard progress and wipe transient import bytes and password editors.
    pub fn reset_import_wizard(&mut self) {
        self.step = ImportWizardStep::ChooseFormat;
        self.detected_import_format = None;
        self.source_file_name = None;
        self.source_bytes = None;
        self.import_password_edit.replace_text(String::new());
        self.preview = None;
        self.csv_mapping_preview = None;
        self.csv_column_mapping.clear();
        self.last_import_report = None;
        self.busy = false;
        self.error_message = None;
    }

    /// Zeroize raw import bytes, password buffers, previews, and warnings on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.reset_import_wizard();
        self.export_password_edit.replace_text(String::new());
        self.folders_as_tags = false;
        self.last_export_warnings.clear();
    }
}

impl Drop for ImportExportViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for ImportExportViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportExportViewState")
            .field("step", &self.step)
            .field("selected_import_format", &self.selected_import_format)
            .field("selected_export_format", &self.selected_export_format)
            .field("source_file_name", &self.source_file_name)
            .field("source_bytes", &redacted_opt(&self.source_bytes))
            .field("import_password_edit", &REDACTED)
            .field("export_password_edit", &REDACTED)
            .field("folders_as_tags", &self.folders_as_tags)
            .field("has_preview", &self.preview.is_some())
            .field("has_import_report", &self.last_import_report.is_some())
            .field("export_warnings_len", &self.last_export_warnings.len())
            .field("busy", &self.busy)
            .field("error_message", &self.error_message)
            .finish()
    }
}

/// Passkey inventory row combining `ItemId`, owning item title, and non-secret `StoredPasskey`
/// metadata.
#[derive(Debug, Clone)]
pub struct PasskeyInventoryEntry {
    pub item_id: ItemId,
    pub item_title: String,
    pub passkey: StoredPasskey,
}

impl PasskeyInventoryEntry {
    /// Lowercase hex encoding of the public WebAuthn credential identifier.
    #[must_use]
    pub fn credential_id_hex(&self) -> String {
        encode_hex_lower(&self.passkey.credential_id)
    }
}

/// Passkeys management view state (standalone & login-attached passkeys, PQ ML-DSA vs classical
/// badges, delete confirmation, and public-metadata export).
pub struct PasskeysViewState {
    pub entries: Vec<PasskeyInventoryEntry>,
    pub selected_credential_id_hex: Option<String>,
    pub rp_filter_edit: TextEdit,
    pub pq_only_filter: bool,
    /// Pending delete confirmation `(item_id, credential_id_hex, display_label)`.
    pub confirm_delete: Option<(ItemId, String, String)>,
    pub last_exported_path: Option<PathBuf>,
}

impl Default for PasskeysViewState {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            selected_credential_id_hex: None,
            rp_filter_edit: TextEdit::new(String::new()),
            pq_only_filter: false,
            confirm_delete: None,
            last_exported_path: None,
        }
    }
}

impl PasskeysViewState {
    /// Clear all in-memory passkey entries (zeroizing underlying `SecretBytes` private keys and
    /// PRF seeds) and filter editors on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.entries.clear();
        self.selected_credential_id_hex = None;
        self.rp_filter_edit.replace_text(String::new());
        self.pq_only_filter = false;
        self.confirm_delete = None;
        self.last_exported_path = None;
    }
}

impl Drop for PasskeysViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for PasskeysViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeysViewState")
            .field("entries_len", &self.entries.len())
            .field(
                "selected_credential_id_hex",
                &self.selected_credential_id_hex,
            )
            .field("rp_filter", &self.rp_filter_edit.text)
            .field("pq_only_filter", &self.pq_only_filter)
            .field("has_confirm_delete", &self.confirm_delete.is_some())
            .field("last_exported_path", &self.last_exported_path)
            .finish()
    }
}

/// Travel Mode policy list, device-local purge state, and confirmation modal state.
#[derive(Default, Debug)]
pub struct TravelModeViewState {
    pub policies: Vec<VaultTravelPolicy>,
    pub state: TravelModeState,
    pub confirm_enable_open: bool,
    pub busy: bool,
    pub last_report_message: Option<String>,
    pub error_message: Option<String>,
}

impl TravelModeViewState {
    /// Clear Travel Mode state on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.policies.clear();
        self.state = TravelModeState::default();
        self.confirm_enable_open = false;
        self.busy = false;
        self.last_report_message = None;
        self.error_message = None;
    }
}

/// Emergency Access guardian grant list, invite modal, and client-enforced wait-period state.
pub struct EmergencyAccessViewState {
    pub grants: Vec<EmergencyGrantRecord>,
    pub selected_grant_id: Option<Uuid>,
    pub invite_modal_open: bool,
    pub invite_guardian_id_edit: TextEdit,
    pub invite_label_edit: TextEdit,
    pub invite_level: EmergencyAccessLevel,
    pub invite_wait_secs: u64,
    pub busy: bool,
    pub error_message: Option<String>,
}

impl Default for EmergencyAccessViewState {
    fn default() -> Self {
        Self {
            grants: Vec::new(),
            selected_grant_id: None,
            invite_modal_open: false,
            invite_guardian_id_edit: TextEdit::new(String::new()),
            invite_label_edit: TextEdit::new(String::new()),
            invite_level: EmergencyAccessLevel::ViewOnly,
            invite_wait_secs: DEFAULT_EMERGENCY_WAIT_SECS,
            busy: false,
            error_message: None,
        }
    }
}

impl EmergencyAccessViewState {
    /// Reset guardian invite modal fields and close dialog.
    pub fn reset_invite_modal(&mut self) {
        self.invite_modal_open = false;
        self.invite_guardian_id_edit.replace_text(String::new());
        self.invite_label_edit.replace_text(String::new());
        self.invite_level = EmergencyAccessLevel::ViewOnly;
        self.invite_wait_secs = DEFAULT_EMERGENCY_WAIT_SECS;
    }

    /// Wipe Emergency Access view state on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.grants.clear();
        self.selected_grant_id = None;
        self.reset_invite_modal();
        self.busy = false;
        self.error_message = None;
    }
}

impl Drop for EmergencyAccessViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for EmergencyAccessViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmergencyAccessViewState")
            .field("grants_len", &self.grants.len())
            .field("selected_grant_id", &self.selected_grant_id)
            .field("invite_modal_open", &self.invite_modal_open)
            .field("invite_level", &self.invite_level)
            .field("invite_wait_secs", &self.invite_wait_secs)
            .field("busy", &self.busy)
            .field("error_message", &self.error_message)
            .finish()
    }
}

/// Aggregated Wave 4 + Wave 10 feature-views state embedded on `ZeroizingVaultState`.
#[derive(Default, Debug)]
pub struct FeatureViewsState {
    pub watchtower: WatchtowerViewState,
    pub shared_vaults: SharedVaultsViewState,
    pub import_export: ImportExportViewState,
    pub passkeys: PasskeysViewState,
    pub travel_mode: TravelModeViewState,
    pub emergency_access: EmergencyAccessViewState,
}

impl FeatureViewsState {
    /// Zeroize every password input, raw import bytes, invite URI, and sensitive preview on vault
    /// lock.
    pub fn clear_and_zeroize(&mut self) {
        self.watchtower.clear_and_zeroize();
        self.shared_vaults.clear_and_zeroize();
        self.import_export.clear_and_zeroize();
        self.passkeys.clear_and_zeroize();
        self.travel_mode.clear_and_zeroize();
        self.emergency_access.clear_and_zeroize();
    }
}

/// Dismiss any open Wave 4 / Wave 10 modal on `Escape`.
pub fn dismiss_open_overlay(unlocked: &mut ZeroizingVaultState) -> bool {
    if unlocked
        .feature_views
        .shared_vaults
        .confirm_evict_member
        .is_some()
    {
        unlocked.feature_views.shared_vaults.confirm_evict_member = None;
        return true;
    }
    if unlocked
        .feature_views
        .shared_vaults
        .confirm_leave_share_id
        .is_some()
    {
        unlocked.feature_views.shared_vaults.confirm_leave_share_id = None;
        return true;
    }
    if unlocked.feature_views.shared_vaults.invite_modal_open {
        unlocked.feature_views.shared_vaults.reset_invite_modal();
        return true;
    }
    if unlocked.feature_views.shared_vaults.create_modal_open {
        unlocked.feature_views.shared_vaults.reset_create_modal();
        return true;
    }
    if unlocked.feature_views.shared_vaults.accept_modal_open {
        unlocked.feature_views.shared_vaults.reset_accept_modal();
        return true;
    }
    if unlocked.feature_views.passkeys.confirm_delete.is_some() {
        unlocked.feature_views.passkeys.confirm_delete = None;
        return true;
    }
    if unlocked.feature_views.travel_mode.confirm_enable_open {
        unlocked.feature_views.travel_mode.confirm_enable_open = false;
        return true;
    }
    if unlocked.feature_views.emergency_access.invite_modal_open {
        unlocked.feature_views.emergency_access.reset_invite_modal();
        return true;
    }
    false
}

/// Off-UI-thread commands for T22 + Wave 10 secondary views (Seam W4-S5 / W10-S5).
pub enum FeatureViewsCommand {
    RunOfflineWatchtower,
    RunOptInHibpScan,
    RefreshSharedVaults,
    CreateSharedVault {
        name: String,
        role: VaultRole,
    },
    AcceptSharedVaultInvite {
        invite_uri: SecretString,
        local_name: String,
    },
    LoadSharedMembers {
        share_id: String,
    },
    InviteSharedMember {
        share_id: String,
        role: VaultRole,
        label: Option<String>,
    },
    ChangeSharedMemberRole {
        share_id: String,
        member_id_hex: String,
        role: VaultRole,
    },
    EvictSharedMember {
        share_id: String,
        member_id_hex: String,
    },
    LeaveSharedVault {
        share_id: String,
    },
    ExportComplianceEvidence {
        share_id: String,
    },
    SaveComplianceEvidence {
        share_id: String,
        dest_path: PathBuf,
    },
    PreviewImport {
        format: ImportFormat,
        bytes: SecretBytes,
        password: Option<SecretString>,
    },
    PreviewAutoImport {
        explicit_format: Option<ImportFormat>,
        file_name: Option<String>,
        bytes: SecretBytes,
        password: Option<SecretString>,
        csv_mapping: Option<Vec<CsvColumnKind>>,
    },
    CommitPendingImport {
        format: ImportFormat,
        bytes: SecretBytes,
        password: Option<SecretString>,
        folders_as_tags: bool,
    },
    CommitMappedImport {
        format: ImportFormat,
        bytes: SecretBytes,
        password: Option<SecretString>,
        folders_as_tags: bool,
        csv_mapping: Option<Vec<CsvColumnKind>>,
    },
    ExportVault {
        format: ExportFormat,
        dest_path: PathBuf,
        password: Option<SecretString>,
    },
    RefreshPasskeys,
    DeletePasskey {
        item_id: ItemId,
        credential_id_hex: String,
    },
    ExportPasskeysMetadata {
        dest_path: PathBuf,
    },
    RefreshTravelMode,
    SetVaultTravelSafe {
        vault_id: VaultId,
        vault_name: String,
        safe: bool,
    },
    ToggleTravelMode {
        enable: bool,
    },
    RefreshEmergencyAccess,
    InviteEmergencyGuardian {
        guardian_id: String,
        label: String,
        level: EmergencyAccessLevel,
        wait_secs: u64,
    },
    ApproveEmergencyGrant {
        grant_id: Uuid,
    },
    RejectEmergencyGrant {
        grant_id: Uuid,
    },
    RevokeEmergencyGrant {
        grant_id: Uuid,
    },
    InspectRequestLink {
        url: String,
        password: Option<SecretString>,
    },
    RespondRequestLink {
        url: String,
        password: Option<SecretString>,
        answers: Vec<(String, String)>,
    },
    DownloadRequestFile {
        submission_id: Uuid,
        field_name: String,
        dest_path: PathBuf,
    },
    DeleteRequestSubmission {
        submission_id: String,
    },
}

impl fmt::Debug for FeatureViewsCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RunOfflineWatchtower => f.write_str("RunOfflineWatchtower"),
            Self::RunOptInHibpScan => f.write_str("RunOptInHibpScan"),
            Self::RefreshSharedVaults => f.write_str("RefreshSharedVaults"),
            Self::CreateSharedVault { name, role } => f
                .debug_struct("CreateSharedVault")
                .field("name", name)
                .field("role", role)
                .finish(),
            Self::AcceptSharedVaultInvite { local_name, .. } => f
                .debug_struct("AcceptSharedVaultInvite")
                .field("invite_uri", &REDACTED)
                .field("local_name", local_name)
                .finish(),
            Self::LoadSharedMembers { share_id } => f
                .debug_struct("LoadSharedMembers")
                .field("share_id", share_id)
                .finish(),
            Self::InviteSharedMember {
                share_id,
                role,
                label,
            } => f
                .debug_struct("InviteSharedMember")
                .field("share_id", share_id)
                .field("role", role)
                .field("label", label)
                .finish(),
            Self::ChangeSharedMemberRole {
                share_id,
                member_id_hex,
                role,
            } => f
                .debug_struct("ChangeSharedMemberRole")
                .field("share_id", share_id)
                .field("member_id_hex", member_id_hex)
                .field("role", role)
                .finish(),
            Self::EvictSharedMember {
                share_id,
                member_id_hex,
            } => f
                .debug_struct("EvictSharedMember")
                .field("share_id", share_id)
                .field("member_id_hex", member_id_hex)
                .finish(),
            Self::LeaveSharedVault { share_id } => f
                .debug_struct("LeaveSharedVault")
                .field("share_id", share_id)
                .finish(),
            Self::ExportComplianceEvidence { share_id } => f
                .debug_struct("ExportComplianceEvidence")
                .field("share_id", share_id)
                .finish(),
            Self::SaveComplianceEvidence {
                share_id,
                dest_path,
            } => f
                .debug_struct("SaveComplianceEvidence")
                .field("share_id", share_id)
                .field("dest_path", dest_path)
                .finish(),
            Self::PreviewImport {
                format, password, ..
            } => f
                .debug_struct("PreviewImport")
                .field("format", format)
                .field("bytes", &REDACTED)
                .field("password", &redacted_opt(password))
                .finish(),
            Self::PreviewAutoImport {
                explicit_format,
                file_name,
                password,
                csv_mapping,
                ..
            } => f
                .debug_struct("PreviewAutoImport")
                .field("explicit_format", explicit_format)
                .field("file_name", file_name)
                .field("bytes", &REDACTED)
                .field("password", &redacted_opt(password))
                .field("csv_mapping_len", &csv_mapping.as_ref().map(Vec::len))
                .finish(),
            Self::CommitPendingImport {
                format,
                password,
                folders_as_tags,
                ..
            } => f
                .debug_struct("CommitPendingImport")
                .field("format", format)
                .field("bytes", &REDACTED)
                .field("password", &redacted_opt(password))
                .field("folders_as_tags", folders_as_tags)
                .finish(),
            Self::CommitMappedImport {
                format,
                password,
                folders_as_tags,
                csv_mapping,
                ..
            } => f
                .debug_struct("CommitMappedImport")
                .field("format", format)
                .field("bytes", &REDACTED)
                .field("password", &redacted_opt(password))
                .field("folders_as_tags", folders_as_tags)
                .field("csv_mapping_len", &csv_mapping.as_ref().map(Vec::len))
                .finish(),
            Self::ExportVault {
                format,
                dest_path,
                password,
            } => f
                .debug_struct("ExportVault")
                .field("format", format)
                .field("dest_path", dest_path)
                .field("password", &redacted_opt(password))
                .finish(),
            Self::RefreshPasskeys => f.write_str("RefreshPasskeys"),
            Self::DeletePasskey {
                item_id,
                credential_id_hex,
            } => f
                .debug_struct("DeletePasskey")
                .field("item_id", item_id)
                .field("credential_id_hex", credential_id_hex)
                .finish(),
            Self::ExportPasskeysMetadata { dest_path } => f
                .debug_struct("ExportPasskeysMetadata")
                .field("dest_path", dest_path)
                .finish(),
            Self::RefreshTravelMode => f.write_str("RefreshTravelMode"),
            Self::SetVaultTravelSafe {
                vault_id,
                vault_name,
                safe,
            } => f
                .debug_struct("SetVaultTravelSafe")
                .field("vault_id", vault_id)
                .field("vault_name", vault_name)
                .field("safe", safe)
                .finish(),
            Self::ToggleTravelMode { enable } => f
                .debug_struct("ToggleTravelMode")
                .field("enable", enable)
                .finish(),
            Self::RefreshEmergencyAccess => f.write_str("RefreshEmergencyAccess"),
            Self::InviteEmergencyGuardian {
                guardian_id,
                label,
                level,
                wait_secs,
            } => f
                .debug_struct("InviteEmergencyGuardian")
                .field("guardian_id", guardian_id)
                .field("label", label)
                .field("level", level)
                .field("wait_secs", wait_secs)
                .finish(),
            Self::ApproveEmergencyGrant { grant_id } => f
                .debug_struct("ApproveEmergencyGrant")
                .field("grant_id", grant_id)
                .finish(),
            Self::RejectEmergencyGrant { grant_id } => f
                .debug_struct("RejectEmergencyGrant")
                .field("grant_id", grant_id)
                .finish(),
            Self::RevokeEmergencyGrant { grant_id } => f
                .debug_struct("RevokeEmergencyGrant")
                .field("grant_id", grant_id)
                .finish(),
            Self::InspectRequestLink { password, .. } => f
                .debug_struct("InspectRequestLink")
                .field("url", &REDACTED)
                .field("password", &redacted_opt(password))
                .finish(),
            Self::RespondRequestLink {
                password, answers, ..
            } => f
                .debug_struct("RespondRequestLink")
                .field("url", &REDACTED)
                .field("password", &redacted_opt(password))
                .field("answers_len", &answers.len())
                .finish(),
            Self::DownloadRequestFile {
                submission_id,
                field_name,
                dest_path,
            } => f
                .debug_struct("DownloadRequestFile")
                .field("submission_id", submission_id)
                .field("field_name", field_name)
                .field("dest_path", dest_path)
                .finish(),
            Self::DeleteRequestSubmission { submission_id } => f
                .debug_struct("DeleteRequestSubmission")
                .field("submission_id", submission_id)
                .finish(),
        }
    }
}

/// Off-UI-thread events delivered back to `AppState` for T22 + Wave 10 secondary views.
pub enum FeatureViewsEvent {
    WatchtowerUpdated(Box<WatchtowerReport>),
    QuantumExposureUpdated(Box<arxiph_watchtower::QuantumExposureReport>),
    HibpScanFailed {
        message: String,
    },
    SharedVaultsLoaded {
        vaults: Vec<SharedVaultSummary>,
        members: Vec<SharedMemberInfo>,
    },
    SharedMembersLoaded {
        share_id: String,
        members: Vec<SharedMemberInfo>,
        rejected_writes: Vec<RejectedWrite>,
    },
    SharedOffersUpdated {
        offers: Vec<PendingShareOffer>,
    },
    SharedVaultCreated {
        share_id: String,
        invite_uri: SecretString,
    },
    SharedVaultAccepted {
        share_id: String,
    },
    SharedInviteCreated {
        invite_uri: SecretString,
    },
    SharedMemberRoleChanged {
        share_id: String,
        member: SharedMemberInfo,
    },
    SharedMemberEvicted(Box<EvictionRotationReport>),
    SharedVaultLeft {
        share_id: String,
    },
    EvidenceExported(Box<EvidenceExportReport>),
    EvidenceSavedToDisk {
        share_id: String,
        dest_path: PathBuf,
        verified_offline: bool,
    },
    ImportPreviewReady(Box<ImportPreview>),
    ImportCsvMappingReady(Box<CsvColumnMappingPreview>),
    ImportCommitted(Box<ImportReport>),
    VaultExported {
        format: ExportFormat,
        warnings: Vec<ImportWarning>,
    },
    PasskeysLoaded(Vec<PasskeyInventoryEntry>),
    PasskeyDeleted {
        item_id: ItemId,
        credential_id_hex: String,
    },
    PasskeysMetadataExported {
        dest_path: PathBuf,
        count: usize,
    },
    TravelModeLoaded {
        policies: Vec<VaultTravelPolicy>,
        state: TravelModeState,
    },
    TravelPolicyUpdated(VaultTravelPolicy),
    TravelModeToggled {
        state: TravelModeState,
        summary: String,
    },
    EmergencyAccessLoaded(Vec<EmergencyGrantRecord>),
    EmergencyGrantUpdated(EmergencyGrantRecord),
    RequestLinkInspected(Box<OpenedRequestPrompt>),
    RequestLinkSubmitted {
        submission_id: String,
        submissions_left: Option<u32>,
    },
    RequestFileDownloaded {
        field_name: String,
        dest_path: PathBuf,
    },
    RequestSubmissionDeleted {
        submission_id: String,
    },
    SendFilePicked {
        file_name: String,
        file_mime: Option<String>,
        bytes: SecretBytes,
    },
    Error {
        message: String,
    },
}

impl fmt::Debug for FeatureViewsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WatchtowerUpdated(report) => f
                .debug_struct("WatchtowerUpdated")
                .field("health_score", &report.summary.health_score)
                .field("findings_len", &report.findings.len())
                .finish(),
            Self::QuantumExposureUpdated(report) => f
                .debug_struct("QuantumExposureUpdated")
                .field("vault_items", &report.vault_items.len())
                .field("platform_exceptions", &report.platform_exceptions.len())
                .finish(),
            Self::HibpScanFailed { message } => f
                .debug_struct("HibpScanFailed")
                .field("message", message)
                .finish(),
            Self::SharedVaultsLoaded { vaults, members } => f
                .debug_struct("SharedVaultsLoaded")
                .field("vaults_len", &vaults.len())
                .field("members_len", &members.len())
                .finish(),
            Self::SharedMembersLoaded {
                share_id,
                members,
                rejected_writes,
            } => f
                .debug_struct("SharedMembersLoaded")
                .field("share_id", share_id)
                .field("members_len", &members.len())
                .field("rejected_writes_len", &rejected_writes.len())
                .finish(),
            Self::SharedOffersUpdated { offers } => f
                .debug_struct("SharedOffersUpdated")
                .field("offers_len", &offers.len())
                .finish(),
            Self::SharedVaultCreated { share_id, .. } => f
                .debug_struct("SharedVaultCreated")
                .field("share_id", share_id)
                .field("invite_uri", &REDACTED)
                .finish(),
            Self::SharedVaultAccepted { share_id } => f
                .debug_struct("SharedVaultAccepted")
                .field("share_id", share_id)
                .finish(),
            Self::SharedInviteCreated { .. } => f
                .debug_struct("SharedInviteCreated")
                .field("invite_uri", &REDACTED)
                .finish(),
            Self::SharedMemberRoleChanged { share_id, member } => f
                .debug_struct("SharedMemberRoleChanged")
                .field("share_id", share_id)
                .field("member_id_hex", &member.member_id_hex)
                .field("role", &member.role)
                .finish(),
            Self::SharedMemberEvicted(report) => f
                .debug_struct("SharedMemberEvicted")
                .field("share_id", &report.share_id)
                .field("new_key_version", &report.new_key_version)
                .field("items_rewrapped", &report.items_rewrapped)
                .finish(),
            Self::SharedVaultLeft { share_id } => f
                .debug_struct("SharedVaultLeft")
                .field("share_id", share_id)
                .finish(),
            Self::EvidenceExported(report) => f
                .debug_struct("EvidenceExported")
                .field("share_id", &report.share_id)
                .field("verified_offline", &report.verified_offline)
                .field("pack_bytes_len", &report.pack_bytes.len())
                .finish(),
            Self::EvidenceSavedToDisk {
                share_id,
                dest_path,
                verified_offline,
            } => f
                .debug_struct("EvidenceSavedToDisk")
                .field("share_id", share_id)
                .field("dest_path", dest_path)
                .field("verified_offline", verified_offline)
                .finish(),
            Self::ImportPreviewReady(preview) => f
                .debug_struct("ImportPreviewReady")
                .field("format", &preview.format)
                .field("total_items", &preview.total_items)
                .finish(),
            Self::ImportCsvMappingReady(mapping) => f
                .debug_struct("ImportCsvMappingReady")
                .field("columns", &mapping.headers.len())
                .field("total_rows", &mapping.total_rows)
                .finish(),
            Self::ImportCommitted(report) => f
                .debug_struct("ImportCommitted")
                .field("format", &report.format)
                .field("imported_items", &report.imported_items)
                .finish(),
            Self::VaultExported { format, warnings } => f
                .debug_struct("VaultExported")
                .field("format", format)
                .field("warnings_len", &warnings.len())
                .finish(),
            Self::PasskeysLoaded(entries) => f
                .debug_struct("PasskeysLoaded")
                .field("count", &entries.len())
                .finish(),
            Self::PasskeyDeleted {
                item_id,
                credential_id_hex,
            } => f
                .debug_struct("PasskeyDeleted")
                .field("item_id", item_id)
                .field("credential_id_hex", credential_id_hex)
                .finish(),
            Self::PasskeysMetadataExported { dest_path, count } => f
                .debug_struct("PasskeysMetadataExported")
                .field("dest_path", dest_path)
                .field("count", count)
                .finish(),
            Self::TravelModeLoaded { policies, state } => f
                .debug_struct("TravelModeLoaded")
                .field("policies_len", &policies.len())
                .field("active", &state.active)
                .finish(),
            Self::TravelPolicyUpdated(policy) => f
                .debug_struct("TravelPolicyUpdated")
                .field("vault_id", &policy.vault_id)
                .field("safe_for_travel", &policy.safe_for_travel)
                .finish(),
            Self::TravelModeToggled { state, summary } => f
                .debug_struct("TravelModeToggled")
                .field("active", &state.active)
                .field("summary", summary)
                .finish(),
            Self::EmergencyAccessLoaded(grants) => f
                .debug_struct("EmergencyAccessLoaded")
                .field("grants_len", &grants.len())
                .finish(),
            Self::EmergencyGrantUpdated(grant) => f
                .debug_struct("EmergencyGrantUpdated")
                .field("grant_id", &grant.grant_id)
                .field("status", &grant.status)
                .finish(),
            Self::RequestLinkInspected(prompt) => f
                .debug_struct("RequestLinkInspected")
                .field("title", &prompt.title)
                .field("fields_len", &prompt.fields.len())
                .finish(),
            Self::RequestLinkSubmitted {
                submission_id,
                submissions_left,
            } => f
                .debug_struct("RequestLinkSubmitted")
                .field("submission_id", submission_id)
                .field("submissions_left", submissions_left)
                .finish(),
            Self::RequestFileDownloaded {
                field_name,
                dest_path,
            } => f
                .debug_struct("RequestFileDownloaded")
                .field("field_name", field_name)
                .field("dest_path", dest_path)
                .finish(),
            Self::RequestSubmissionDeleted { submission_id } => f
                .debug_struct("RequestSubmissionDeleted")
                .field("submission_id", submission_id)
                .finish(),
            Self::SendFilePicked {
                file_name,
                file_mime,
                ..
            } => f
                .debug_struct("SendFilePicked")
                .field("file_name", file_name)
                .field("file_mime", file_mime)
                .field("bytes", &REDACTED)
                .finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Format Metadata & In-Memory Import Parser Dispatch
// ---------------------------------------------------------------------------

/// Human-readable display label for an [`ImportFormat`].
#[must_use]
pub const fn import_format_label(format: ImportFormat) -> &'static str {
    match format {
        ImportFormat::BitwardenJson => "Bitwarden JSON",
        ImportFormat::BitwardenEncryptedJson => "Bitwarden Encrypted JSON",
        ImportFormat::BitwardenCsv => "Bitwarden CSV",
        ImportFormat::BitwardenZip => "Bitwarden ZIP (with Attachments)",
        ImportFormat::GenericCsv => "Generic CSV",
        ImportFormat::KeePassKdbx => "KeePass (.kdbx)",
        ImportFormat::OnePassword1Pux => "1Password (.1pux)",
        ImportFormat::ProtonPassZip => "Proton Pass (.zip / .json)",
        ImportFormat::DashlaneJson => "Dashlane JSON",
        ImportFormat::DashlaneCsv => "Dashlane CSV",
        ImportFormat::BrowserCsv(BrowserFlavor::Chrome) => "Chrome Passwords CSV",
        ImportFormat::BrowserCsv(BrowserFlavor::Safari) => "Safari Passwords CSV",
        ImportFormat::BrowserCsv(BrowserFlavor::Firefox) => "Firefox Passwords CSV",
        ImportFormat::BrowserCsv(BrowserFlavor::Edge) => "Edge Passwords CSV",
        ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect) => "Browser CSV (Auto-detect)",
        ImportFormat::PrivateBaseBackup => "Private Base Backup",
        ImportFormat::FidoCxf => "FIDO CXF JSON",
    }
}

/// Stable kebab-case slug for an [`ImportFormat`] (for scoped Rune widget keys).
#[must_use]
pub const fn import_format_slug(format: ImportFormat) -> &'static str {
    match format {
        ImportFormat::BitwardenJson => "bitwarden-json",
        ImportFormat::BitwardenEncryptedJson => "bitwarden-encrypted-json",
        ImportFormat::BitwardenCsv => "bitwarden-csv",
        ImportFormat::BitwardenZip => "bitwarden-zip",
        ImportFormat::GenericCsv => "generic-csv",
        ImportFormat::KeePassKdbx => "keepass-kdbx",
        ImportFormat::OnePassword1Pux => "1password-1pux",
        ImportFormat::ProtonPassZip => "proton-zip",
        ImportFormat::DashlaneJson => "dashlane-json",
        ImportFormat::DashlaneCsv => "dashlane-csv",
        ImportFormat::BrowserCsv(BrowserFlavor::Chrome) => "browser-chrome",
        ImportFormat::BrowserCsv(BrowserFlavor::Safari) => "browser-safari",
        ImportFormat::BrowserCsv(BrowserFlavor::Firefox) => "browser-firefox",
        ImportFormat::BrowserCsv(BrowserFlavor::Edge) => "browser-edge",
        ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect) => "browser-auto",
        ImportFormat::PrivateBaseBackup => "privatebase-backup",
        ImportFormat::FidoCxf => "fido-cxf",
    }
}

/// Returns `true` when `format` accepts or requires an import decryption password.
#[must_use]
pub const fn import_format_uses_password(format: ImportFormat) -> bool {
    matches!(
        format,
        ImportFormat::BitwardenEncryptedJson
            | ImportFormat::BitwardenZip
            | ImportFormat::KeePassKdbx
    )
}

/// Human-readable label for an [`ExportFormat`].
#[must_use]
pub const fn export_format_label(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::KeePassKdbx4 => "KeePass KDBX 4.1",
        ExportFormat::BitwardenJson => "Bitwarden JSON",
        ExportFormat::BitwardenCsv => "Bitwarden CSV",
        ExportFormat::GenericCsv => "Generic CSV",
        ExportFormat::FidoCxf => "FIDO CXF JSON",
        ExportFormat::PrivateBaseBackup => "Private Base Backup",
    }
}

/// Stable kebab-case slug for an [`ExportFormat`].
#[must_use]
pub const fn export_format_slug(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::KeePassKdbx4 => "kdbx4",
        ExportFormat::BitwardenJson => "bitwarden-json",
        ExportFormat::BitwardenCsv => "bitwarden-csv",
        ExportFormat::GenericCsv => "generic-csv",
        ExportFormat::FidoCxf => "fido-cxf",
        ExportFormat::PrivateBaseBackup => "privatebase-backup",
    }
}

/// Default suggested export filename for OS Save dialogs.
#[must_use]
pub const fn export_default_filename(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::KeePassKdbx4 => "arxiph-export.kdbx",
        ExportFormat::BitwardenJson => "arxiph-bitwarden.json",
        ExportFormat::BitwardenCsv => "arxiph-bitwarden.csv",
        ExportFormat::GenericCsv => "arxiph-export.csv",
        ExportFormat::FidoCxf => "arxiph-export.cxf.json",
        ExportFormat::PrivateBaseBackup => "arxiph-vault.privatebase-backup",
    }
}

/// Parse an inbound vault export strictly in RAM using `arxiph-import`'s unified importer
/// registry.
///
/// Surfaces [`arxiph_import::BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`] cleanly for
/// account-restricted Bitwarden JSON exports even before a password is supplied.
pub fn parse_import_bundle(
    format: ImportFormat,
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_with_registry(format, bytes, password, None, vault_id, now_ms)
}

/// Extract all stored passkeys (standalone `Passkey` items and `Login`-attached passkeys) from a
/// slice of decrypted [`VaultItem`]s, sorted deterministically by RP ID, account, title, and ID.
#[must_use]
pub fn collect_passkey_inventory(items: &[VaultItem]) -> Vec<PasskeyInventoryEntry> {
    let mut entries = Vec::new();
    for item in items {
        if item.metadata.is_deleted() {
            continue;
        }
        match &item.payload.content {
            ItemContent::Passkey(pk) => {
                entries.push(PasskeyInventoryEntry {
                    item_id: item.metadata.id,
                    item_title: item.metadata.title.clone(),
                    passkey: pk.passkey.clone(),
                });
            }
            ItemContent::Login(login) => {
                for pk in &login.passkeys {
                    entries.push(PasskeyInventoryEntry {
                        item_id: item.metadata.id,
                        item_title: item.metadata.title.clone(),
                        passkey: pk.clone(),
                    });
                }
            }
            ItemContent::SecureNote(_)
            | ItemContent::Card(_)
            | ItemContent::Identity(_)
            | ItemContent::SshKey(_)
            | ItemContent::ApiCredential(_) => {}
        }
    }
    entries.sort_by(|a, b| {
        a.passkey
            .rp_id
            .cmp(&b.passkey.rp_id)
            .then_with(|| a.passkey.user_name.cmp(&b.passkey.user_name))
            .then_with(|| a.item_title.cmp(&b.item_title))
            .then_with(|| a.passkey.credential_id.cmp(&b.passkey.credential_id))
    });
    entries
}

// ---------------------------------------------------------------------------
// Event Application & Command Dispatch
// ---------------------------------------------------------------------------

/// Apply an off-UI-thread [`FeatureViewsEvent`] delivered by `feature_views_worker` onto `AppState`.
pub fn apply_feature_views_event(
    state: &mut AppState,
    event: FeatureViewsEvent,
    now: f64,
    tx: &mut Tx,
) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };

    match event {
        FeatureViewsEvent::WatchtowerUpdated(report) => {
            unlocked.watchtower_summary = Some(report.summary.clone());
            let wt = &mut unlocked.feature_views.watchtower;
            wt.hibp_scanning = false;
            wt.last_hibp_error = None;
            if report.findings.is_empty() {
                wt.selected_finding_index = None;
            } else if wt
                .selected_finding_index
                .is_none_or(|idx| idx >= report.findings.len())
            {
                wt.selected_finding_index = Some(0);
            }
            let score = report.summary.health_score;
            wt.report = Some(*report);
            unlocked.set_toast(format!("Watchtower score updated ({score}/100)"), now, tx);
        }
        FeatureViewsEvent::QuantumExposureUpdated(report) => {
            unlocked.feature_views.watchtower.quantum_exposure = *report;
        }
        FeatureViewsEvent::HibpScanFailed { message } => {
            unlocked.feature_views.watchtower.hibp_scanning = false;
            unlocked.feature_views.watchtower.last_hibp_error = Some(message.clone());
            tx.announce(message, LiveRegion::Assertive);
        }
        FeatureViewsEvent::SharedVaultsLoaded { vaults, members } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            sv.vaults = vaults;
            sv.members = members;
            if sv
                .selected_share_id
                .as_deref()
                .is_none_or(|sel| !sv.vaults.iter().any(|v| v.share_id == sel))
            {
                sv.selected_share_id = sv.vaults.first().map(|v| v.share_id.clone());
            }
        }
        FeatureViewsEvent::SharedMembersLoaded {
            share_id,
            members,
            rejected_writes,
        } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            if sv.selected_share_id.as_deref() == Some(share_id.as_str())
                || sv.selected_share_id.is_none()
            {
                sv.selected_share_id = Some(share_id);
                sv.members = members;
                sv.rejected_writes = rejected_writes;
            }
        }
        FeatureViewsEvent::SharedOffersUpdated { offers } => {
            unlocked.feature_views.shared_vaults.pending_offers = offers;
        }
        FeatureViewsEvent::SharedVaultCreated {
            share_id,
            invite_uri,
        } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            sv.selected_share_id = Some(share_id);
            sv.last_invite_uri = Some(invite_uri);
            sv.reset_create_modal();
            unlocked.set_toast("Shared vault created", now, tx);
        }
        FeatureViewsEvent::SharedVaultAccepted { share_id } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            sv.selected_share_id = Some(share_id);
            sv.reset_accept_modal();
            unlocked.set_toast("Joined shared vault", now, tx);
        }
        FeatureViewsEvent::SharedInviteCreated { invite_uri } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            sv.last_invite_uri = Some(invite_uri);
            sv.reset_invite_modal();
            unlocked.set_toast("Shared vault invite link created", now, tx);
        }
        FeatureViewsEvent::SharedMemberRoleChanged { share_id, member } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            if sv.selected_share_id.as_deref() == Some(share_id.as_str())
                && let Some(slot) = sv
                    .members
                    .iter_mut()
                    .find(|m| m.member_id_hex == member.member_id_hex)
            {
                slot.role = member.role;
            }
            unlocked.set_toast("Member role updated", now, tx);
        }
        FeatureViewsEvent::SharedMemberEvicted(report) => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            sv.confirm_evict_member = None;
            sv.members
                .retain(|m| m.member_id_hex != report.removed_member_id_hex);
            if let Some(vault) = sv.vaults.iter_mut().find(|v| v.share_id == report.share_id) {
                vault.key_version = report.new_key_version;
                vault.member_count = sv.members.len().max(1);
            }
            let new_ver = report.new_key_version;
            sv.last_rotation_report = Some(*report);
            unlocked.set_toast(
                format!("Member evicted; vault key rotated to v{new_ver}"),
                now,
                tx,
            );
        }
        FeatureViewsEvent::SharedVaultLeft { share_id } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            sv.confirm_leave_share_id = None;
            sv.vaults.retain(|v| v.share_id != share_id);
            if sv.selected_share_id.as_deref() == Some(share_id.as_str()) {
                sv.selected_share_id = sv.vaults.first().map(|v| v.share_id.clone());
                sv.members.clear();
                sv.rejected_writes.clear();
            }
            unlocked.set_toast("Left shared vault", now, tx);
        }
        FeatureViewsEvent::EvidenceExported(report) => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            let verified = report.verified_offline;
            sv.last_evidence_report = Some(*report);
            unlocked.set_toast(
                if verified {
                    "Compliance .pbevidence pack exported and verified offline"
                } else {
                    "Compliance .pbevidence pack exported"
                },
                now,
                tx,
            );
        }
        FeatureViewsEvent::EvidenceSavedToDisk {
            share_id: _,
            dest_path,
            verified_offline,
        } => {
            let sv = &mut unlocked.feature_views.shared_vaults;
            sv.error_message = None;
            let file_name = dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("evidence.pbevidence")
                .to_owned();
            sv.last_evidence_saved_path = Some(dest_path);
            unlocked.set_toast(
                if verified_offline {
                    format!("Saved verified .pbevidence pack to {file_name}")
                } else {
                    format!("Saved .pbevidence pack to {file_name}")
                },
                now,
                tx,
            );
        }
        FeatureViewsEvent::ImportPreviewReady(preview) => {
            let ie = &mut unlocked.feature_views.import_export;
            ie.busy = false;
            ie.error_message = None;
            ie.detected_import_format = Some(preview.format);
            ie.selected_import_format = preview.format;
            if preview.format != ImportFormat::GenericCsv {
                ie.csv_mapping_preview = None;
                ie.csv_column_mapping.clear();
            }
            let total = preview.total_items;
            ie.preview = Some(*preview);
            ie.step = ImportWizardStep::Preview;
            unlocked.set_toast(
                format!("Import preview ready ({total} item(s) detected)"),
                now,
                tx,
            );
        }
        FeatureViewsEvent::ImportCsvMappingReady(mapping) => {
            let ie = &mut unlocked.feature_views.import_export;
            ie.csv_column_mapping = mapping.column_kinds.clone();
            ie.csv_mapping_preview = Some(*mapping);
        }
        FeatureViewsEvent::ImportCommitted(report) => {
            let ie = &mut unlocked.feature_views.import_export;
            ie.busy = false;
            ie.error_message = None;
            let imported_items = report.imported_items;
            ie.last_import_report = Some(*report);
            ie.step = ImportWizardStep::Complete;
            // Immediately drop raw import bytes and password after commit completes.
            ie.source_bytes = None;
            ie.import_password_edit.replace_text(String::new());
            unlocked.set_toast(
                format!("Imported {imported_items} item(s) into vault"),
                now,
                tx,
            );
        }
        FeatureViewsEvent::VaultExported { format, warnings } => {
            let ie = &mut unlocked.feature_views.import_export;
            ie.busy = false;
            ie.error_message = None;
            ie.last_export_warnings = warnings;
            ie.export_password_edit.replace_text(String::new());
            unlocked.set_toast(
                format!("Exported vault as {}", export_format_label(format)),
                now,
                tx,
            );
        }
        FeatureViewsEvent::PasskeysLoaded(entries) => {
            let pk = &mut unlocked.feature_views.passkeys;
            pk.entries = entries;
            if pk
                .selected_credential_id_hex
                .as_deref()
                .is_none_or(|sel| !pk.entries.iter().any(|e| e.credential_id_hex() == sel))
            {
                pk.selected_credential_id_hex = pk
                    .entries
                    .first()
                    .map(PasskeyInventoryEntry::credential_id_hex);
            }
        }
        FeatureViewsEvent::PasskeyDeleted {
            item_id: _,
            credential_id_hex,
        } => {
            let pk = &mut unlocked.feature_views.passkeys;
            pk.confirm_delete = None;
            pk.entries
                .retain(|e| e.credential_id_hex() != credential_id_hex);
            if pk.selected_credential_id_hex.as_deref() == Some(credential_id_hex.as_str()) {
                pk.selected_credential_id_hex = pk
                    .entries
                    .first()
                    .map(PasskeyInventoryEntry::credential_id_hex);
            }
            unlocked.set_toast("Passkey removed from vault", now, tx);
        }
        FeatureViewsEvent::PasskeysMetadataExported { dest_path, count } => {
            let file_name = dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("passkeys-metadata.json")
                .to_owned();
            unlocked.feature_views.passkeys.last_exported_path = Some(dest_path);
            unlocked.set_toast(
                format!("Exported {count} passkey metadata record(s) to {file_name}"),
                now,
                tx,
            );
        }
        FeatureViewsEvent::TravelModeLoaded { policies, state } => {
            let tm = &mut unlocked.feature_views.travel_mode;
            tm.busy = false;
            tm.error_message = None;
            tm.policies = policies;
            tm.state = state;
        }
        FeatureViewsEvent::TravelPolicyUpdated(policy) => {
            let tm = &mut unlocked.feature_views.travel_mode;
            tm.busy = false;
            tm.error_message = None;
            let label = policy.vault_name.clone();
            let safe = policy.safe_for_travel;
            if let Some(slot) = tm
                .policies
                .iter_mut()
                .find(|p| p.vault_id == policy.vault_id)
            {
                *slot = policy;
            } else {
                tm.policies.push(policy);
            }
            unlocked.set_toast(
                if safe {
                    format!("{label} marked Safe for Travel")
                } else {
                    format!("{label} will be purged when Travel Mode is enabled")
                },
                now,
                tx,
            );
        }
        FeatureViewsEvent::TravelModeToggled { state, summary } => {
            let tm = &mut unlocked.feature_views.travel_mode;
            tm.busy = false;
            tm.confirm_enable_open = false;
            tm.error_message = None;
            tm.state = state;
            tm.last_report_message = Some(summary.clone());
            unlocked.set_toast(summary, now, tx);
        }
        FeatureViewsEvent::EmergencyAccessLoaded(grants) => {
            let ea = &mut unlocked.feature_views.emergency_access;
            ea.busy = false;
            ea.error_message = None;
            ea.grants = grants;
            if ea
                .selected_grant_id
                .is_none_or(|sel| !ea.grants.iter().any(|g| g.grant_id == sel))
            {
                ea.selected_grant_id = ea.grants.first().map(|g| g.grant_id);
            }
        }
        FeatureViewsEvent::EmergencyGrantUpdated(grant) => {
            let ea = &mut unlocked.feature_views.emergency_access;
            ea.busy = false;
            ea.error_message = None;
            ea.reset_invite_modal();
            let grant_id = grant.grant_id;
            let label = grant.guardian_label.clone();
            let status = grant.status;
            if let Some(slot) = ea.grants.iter_mut().find(|g| g.grant_id == grant_id) {
                *slot = grant;
            } else {
                ea.grants.insert(0, grant);
            }
            ea.selected_grant_id = Some(grant_id);
            let msg = match status {
                EmergencyGrantStatus::Invited => format!("Invited emergency guardian {label}"),
                EmergencyGrantStatus::Approved => format!("Approved recovery request for {label}"),
                EmergencyGrantStatus::Rejected => format!("Rejected recovery request for {label}"),
                EmergencyGrantStatus::Revoked => format!("Revoked emergency access for {label}"),
                _ => format!("Updated emergency grant for {label}"),
            };
            unlocked.set_toast(msg, now, tx);
        }
        FeatureViewsEvent::RequestLinkInspected(prompt) => {
            let reqs = &mut unlocked.views.requests;
            reqs.respond_busy = false;
            reqs.respond_error = None;
            reqs.respond_receipt_summary = None;
            reqs.respond_answer_edits = prompt
                .fields
                .iter()
                .map(|field| {
                    let edit = match field.kind {
                        arxiph_store::requests::RequestFieldKindDto::Secret => {
                            TextEdit::new(String::new()).secure()
                        }
                        _ => TextEdit::new(String::new()),
                    };
                    (field.name.clone(), edit)
                })
                .collect();
            reqs.respond_prompt = Some(*prompt);
        }
        FeatureViewsEvent::RequestLinkSubmitted {
            submission_id,
            submissions_left,
        } => {
            let reqs = &mut unlocked.views.requests;
            reqs.respond_busy = false;
            reqs.respond_error = None;
            for (_, edit) in &mut reqs.respond_answer_edits {
                edit.replace_text(String::new());
            }
            reqs.respond_answer_edits.clear();
            reqs.respond_prompt = None;
            let left_note = submissions_left
                .map(|n| format!(" ({n} remaining)"))
                .unwrap_or_default();
            let summary = format!("Encrypted answer submitted ({submission_id}){left_note}");
            reqs.respond_receipt_summary = Some(summary.clone());
            unlocked.set_toast(summary, now, tx);
        }
        FeatureViewsEvent::RequestFileDownloaded {
            field_name,
            dest_path,
        } => {
            let file_name = dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&field_name)
                .to_owned();
            unlocked.set_toast(format!("Saved submitted file to {file_name}"), now, tx);
        }
        FeatureViewsEvent::RequestSubmissionDeleted { submission_id } => {
            unlocked.views.requests.submissions.retain(|s| {
                s.pb_submission_id != submission_id && s.id.to_string() != submission_id
            });
            unlocked.set_toast("Deleted submission record", now, tx);
        }
        FeatureViewsEvent::SendFilePicked {
            file_name,
            file_mime,
            bytes,
        } => {
            let sends = &mut unlocked.views.sends;
            if sends.create_name_edit.text.trim().is_empty() {
                sends.create_name_edit.replace_text(file_name.clone());
            }
            let size = bytes.expose_secret().len();
            sends.create_file_name = Some(file_name.clone());
            sends.create_file_mime = file_mime;
            sends.create_file_bytes = Some(bytes);
            unlocked.set_toast(
                format!("Attached {file_name} ({size} bytes) to Send"),
                now,
                tx,
            );
        }
        FeatureViewsEvent::Error { message } => {
            unlocked.feature_views.watchtower.hibp_scanning = false;
            unlocked.feature_views.import_export.busy = false;
            unlocked.feature_views.travel_mode.busy = false;
            unlocked.feature_views.emergency_access.busy = false;
            unlocked.views.requests.respond_busy = false;
            match unlocked.nav {
                NavSection::SharedVaults => {
                    unlocked.feature_views.shared_vaults.error_message = Some(message.clone());
                }
                NavSection::ImportExport => {
                    unlocked.feature_views.import_export.error_message = Some(message.clone());
                }
                NavSection::TravelMode => {
                    unlocked.feature_views.travel_mode.error_message = Some(message.clone());
                }
                NavSection::EmergencyAccess => {
                    unlocked.feature_views.emergency_access.error_message = Some(message.clone());
                }
                NavSection::Requests => {
                    if unlocked.views.requests.respond_modal_open {
                        unlocked.views.requests.respond_error = Some(message.clone());
                    } else {
                        unlocked.views.requests.error_message = Some(message.clone());
                    }
                }
                _ => {}
            }
            unlocked.set_toast(message, now, tx);
        }
    }
}

/// Dispatch a [`FeatureViewsCommand`] to the background vault worker when attached, or execute a
/// deterministic in-memory transition in standalone/headless test mode (zero network, zero disk).
pub fn dispatch_feature_views_command(state: &mut AppState, cmd: FeatureViewsCommand, tx: &mut Tx) {
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::FeatureViews(cmd));
        return;
    }

    let now = state.clock;
    let now_ms = state.unlocked().map_or(SCENE_UNIX_MS, |u| {
        u.totp_now_unix_secs.saturating_mul(1_000)
    });

    match cmd {
        FeatureViewsCommand::RunOfflineWatchtower => {
            let items: Vec<VaultItem> = state
                .unlocked()
                .map(|u| u.item_cache.values().cloned().collect())
                .unwrap_or_default();
            let hw_keys: Vec<arxiph_watchtower::HardwareUnlockKeyInfo> = state
                .unlocked()
                .map(|u| {
                    u.recovery_factors
                        .iter()
                        .filter_map(|factor| match &factor.kind {
                            privatebase::sync_engine::FactorKind::Fido2HmacSecret {
                                rp_id, ..
                            }
                            | privatebase::sync_engine::FactorKind::PasskeyPrf { rp_id, .. } => {
                                Some(arxiph_watchtower::HardwareUnlockKeyInfo {
                                    id: format!("{:?}", factor.factor_id),
                                    label: format!("Security Key ({rp_id})"),
                                    rp_id: rp_id.clone(),
                                })
                            }
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let report =
                WatchtowerEngine::new().audit_offline(&items, now_ms, &WatchtowerConfig::default());
            let pb_posture = arxiph_store::probe_private_base_pq_posture();
            let pb_caps = arxiph_watchtower::PrivateBasePqCapabilities {
                ratchet_frame_pq: pb_posture.ratchet_frame_pq,
                relay_strict_pq_handshake: pb_posture.relay_strict_pq_handshake,
                iroh_strict_pq_transport: pb_posture.iroh_strict_pq_transport,
            };
            let q_report = arxiph_watchtower::audit_quantum_exposure_with_capabilities(
                &items, &hw_keys, &pb_caps,
            );
            apply_feature_views_event(
                state,
                FeatureViewsEvent::QuantumExposureUpdated(Box::new(q_report)),
                now,
                tx,
            );
            apply_feature_views_event(
                state,
                FeatureViewsEvent::WatchtowerUpdated(Box::new(report)),
                now,
                tx,
            );
        }
        FeatureViewsCommand::RunOptInHibpScan => {
            let opted_in = state
                .unlocked()
                .is_some_and(|u| u.feature_views.watchtower.hibp_opt_in);
            if !opted_in {
                apply_feature_views_event(
                    state,
                    FeatureViewsEvent::HibpScanFailed {
                        message: "Enable opt-in HIBP breach checks before running a network scan."
                            .to_owned(),
                    },
                    now,
                    tx,
                );
                return;
            }
            apply_feature_views_event(
                state,
                FeatureViewsEvent::HibpScanFailed {
                    message: "HIBP network checks require a live vault worker connection (offline in headless mode)."
                        .to_owned(),
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::RefreshSharedVaults => {}
        FeatureViewsCommand::CreateSharedVault { name, role } => {
            let seq = state
                .unlocked()
                .map_or(1, |u| u.feature_views.shared_vaults.vaults.len() + 1);
            let share_id = format!("share_demo_{seq:04}");
            let vault_id = VaultId::new_v7(now_ms, [0x44; 10]);
            if let Some(unlocked) = state.unlocked_mut() {
                unlocked
                    .feature_views
                    .shared_vaults
                    .vaults
                    .push(SharedVaultSummary {
                        vault_id,
                        share_id: share_id.clone(),
                        name: name.trim().to_owned(),
                        my_role: VaultRole::Owner,
                        member_count: 1,
                        key_version: 1,
                        tenant_id_hex: None,
                    });
                unlocked.feature_views.shared_vaults.members = vec![SharedMemberInfo {
                    member_id_hex: "owner_demo_0001".to_owned(),
                    label: Some("You (Owner)".to_owned()),
                    role: VaultRole::Owner,
                    is_local: true,
                }];
            }
            let _ = role;
            let invite_uri = secret_string(format!("privatebase://share/v1/{share_id}#invite-new"));
            apply_feature_views_event(
                state,
                FeatureViewsEvent::SharedVaultCreated {
                    share_id,
                    invite_uri,
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::AcceptSharedVaultInvite {
            invite_uri: _,
            local_name,
        } => {
            let seq = state
                .unlocked()
                .map_or(1, |u| u.feature_views.shared_vaults.vaults.len() + 1);
            let share_id = format!("share_joined_{seq:04}");
            let vault_id = VaultId::new_v7(now_ms, [0x45; 10]);
            if let Some(unlocked) = state.unlocked_mut() {
                let clean = if local_name.trim().is_empty() {
                    format!("Shared Vault {seq}")
                } else {
                    local_name.trim().to_owned()
                };
                unlocked
                    .feature_views
                    .shared_vaults
                    .vaults
                    .push(SharedVaultSummary {
                        vault_id,
                        share_id: share_id.clone(),
                        name: clean,
                        my_role: VaultRole::Editor,
                        member_count: 2,
                        key_version: 1,
                        tenant_id_hex: None,
                    });
            }
            apply_feature_views_event(
                state,
                FeatureViewsEvent::SharedVaultAccepted { share_id },
                now,
                tx,
            );
        }
        FeatureViewsCommand::LoadSharedMembers { share_id } => {
            let existing = state
                .unlocked()
                .map(|u| u.feature_views.shared_vaults.members.clone())
                .unwrap_or_default();
            apply_feature_views_event(
                state,
                FeatureViewsEvent::SharedMembersLoaded {
                    share_id,
                    members: existing,
                    rejected_writes: Vec::new(),
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::InviteSharedMember {
            share_id,
            role,
            label,
        } => {
            let clean_label = label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            if let Some(unlocked) = state.unlocked_mut() {
                let seq = unlocked.feature_views.shared_vaults.members.len() + 1;
                unlocked
                    .feature_views
                    .shared_vaults
                    .members
                    .push(SharedMemberInfo {
                        member_id_hex: format!("member_demo_{seq:04}"),
                        label: clean_label,
                        role,
                        is_local: false,
                    });
                if let Some(vault) = unlocked
                    .feature_views
                    .shared_vaults
                    .vaults
                    .iter_mut()
                    .find(|v| v.share_id == share_id)
                {
                    vault.member_count = vault.member_count.saturating_add(1);
                }
            }
            let uri = secret_string(format!("privatebase://share/v1/{share_id}#invite-demo"));
            apply_feature_views_event(
                state,
                FeatureViewsEvent::SharedInviteCreated { invite_uri: uri },
                now,
                tx,
            );
        }
        FeatureViewsCommand::ChangeSharedMemberRole {
            share_id,
            member_id_hex,
            role,
        } => {
            let label = state.unlocked().and_then(|u| {
                u.feature_views
                    .shared_vaults
                    .members
                    .iter()
                    .find(|m| m.member_id_hex == member_id_hex)
                    .and_then(|m| m.label.clone())
            });
            apply_feature_views_event(
                state,
                FeatureViewsEvent::SharedMemberRoleChanged {
                    share_id,
                    member: SharedMemberInfo {
                        member_id_hex,
                        label,
                        role,
                        is_local: false,
                    },
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::EvictSharedMember {
            share_id,
            member_id_hex,
        } => {
            let prev_ver = state
                .unlocked()
                .and_then(|u| {
                    u.feature_views
                        .shared_vaults
                        .vaults
                        .iter()
                        .find(|v| v.share_id == share_id)
                        .map(|v| v.key_version)
                })
                .unwrap_or(1);
            let item_count = state.unlocked().map_or(0, |u| u.items.len());
            let security_level = state
                .unlocked()
                .map_or(arxiph_crypto::SecurityLevel::Cnsa2, |u| u.security_level);
            let report = EvictionRotationReport {
                share_id,
                removed_member_id_hex: member_id_hex,
                security_level,
                wrap_alg_id: security_level.wrap_algorithm().as_u8(),
                signature_alg_id: security_level.signature_algorithm().as_u8(),
                previous_key_version: prev_ver,
                new_key_version: prev_ver.saturating_add(1),
                items_rewrapped: item_count,
                attachments_reencrypted: 0,
                recipient_envelopes: Vec::new(),
                pb_removal_summary: "Removed member and rotated share epoch key.".to_owned(),
            };
            apply_feature_views_event(
                state,
                FeatureViewsEvent::SharedMemberEvicted(Box::new(report)),
                now,
                tx,
            );
        }
        FeatureViewsCommand::LeaveSharedVault { share_id } => {
            apply_feature_views_event(
                state,
                FeatureViewsEvent::SharedVaultLeft { share_id },
                now,
                tx,
            );
        }
        FeatureViewsCommand::ExportComplianceEvidence { share_id } => {
            let end_secs = now_ms / 1_000;
            let start_secs = end_secs.saturating_sub(30 * 86_400);
            let report = EvidenceExportReport {
                share_id: share_id.clone(),
                period_start_unix_secs: start_secs,
                period_end_unix_secs: end_secs,
                pack_bytes: b"{\"type\":\"pack.seal\",\"verified\":true}\n".to_vec(),
                verified_offline: true,
                summary_json: format!(
                    r#"{{"share_id":"{share_id}","verified_offline":true,"exceptions":0}}"#
                ),
            };
            apply_feature_views_event(
                state,
                FeatureViewsEvent::EvidenceExported(Box::new(report)),
                now,
                tx,
            );
        }
        FeatureViewsCommand::SaveComplianceEvidence {
            share_id,
            dest_path,
        } => {
            apply_feature_views_event(
                state,
                FeatureViewsEvent::EvidenceSavedToDisk {
                    share_id,
                    dest_path,
                    verified_offline: true,
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::PreviewImport {
            format,
            bytes,
            password,
        } => {
            let vault_id = active_vault_id(state);
            match parse_import_bundle(
                format,
                bytes.expose_secret(),
                password.as_ref(),
                vault_id,
                now_ms,
            ) {
                Ok(bundle) => {
                    let preview = bundle.preview();
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::ImportPreviewReady(Box::new(preview)),
                        now,
                        tx,
                    );
                }
                Err(err) => {
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::Error {
                            message: err.to_string(),
                        },
                        now,
                        tx,
                    );
                }
            }
        }
        FeatureViewsCommand::PreviewAutoImport {
            explicit_format,
            file_name,
            bytes,
            password,
            csv_mapping,
        } => {
            let vault_id = active_vault_id(state);
            let detected = explicit_format
                .or_else(|| detect_import_format(bytes.expose_secret(), file_name.as_deref()))
                .unwrap_or(ImportFormat::GenericCsv);
            if detected == ImportFormat::GenericCsv
                && let Ok(csv_preview) =
                    inspect_generic_csv_with_mapping(bytes.expose_secret(), csv_mapping.as_deref())
            {
                apply_feature_views_event(
                    state,
                    FeatureViewsEvent::ImportCsvMappingReady(Box::new(csv_preview)),
                    now,
                    tx,
                );
            }
            match parse_with_registry(
                detected,
                bytes.expose_secret(),
                password.as_ref(),
                csv_mapping.as_deref(),
                vault_id,
                now_ms,
            ) {
                Ok(bundle) => {
                    let preview = bundle.preview();
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::ImportPreviewReady(Box::new(preview)),
                        now,
                        tx,
                    );
                }
                Err(err) => {
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::Error {
                            message: err.to_string(),
                        },
                        now,
                        tx,
                    );
                }
            }
        }
        FeatureViewsCommand::CommitPendingImport {
            format,
            bytes,
            password,
            folders_as_tags,
        }
        | FeatureViewsCommand::CommitMappedImport {
            format,
            bytes,
            password,
            folders_as_tags,
            csv_mapping: None,
        } => {
            let vault_id = active_vault_id(state);
            match parse_import_bundle(
                format,
                bytes.expose_secret(),
                password.as_ref(),
                vault_id,
                now_ms,
            ) {
                Ok(bundle) => {
                    let mut imported_items = 0usize;
                    let mut imported_attachments = 0usize;
                    let collections_requiring_shared_vaults: Vec<String> =
                        bundle.collections.iter().map(|c| c.name.clone()).collect();
                    let imported_folders = if folders_as_tags {
                        0
                    } else {
                        bundle.folders.len()
                    };
                    let skipped = bundle.skipped;
                    let warnings = bundle.warnings;

                    if let Some(unlocked) = state.unlocked_mut() {
                        for mut imported in bundle.items {
                            if folders_as_tags
                                && let Some(folder_name) = imported.folder_name.as_deref()
                                && !folder_name.trim().is_empty()
                                && !imported.item.metadata.tags.iter().any(|t| t == folder_name)
                            {
                                imported
                                    .item
                                    .metadata
                                    .tags
                                    .push(folder_name.trim().to_owned());
                            }
                            imported.item.sync_metadata_from_payload();
                            imported_attachments += imported.attachments.len();
                            let meta = imported.item.metadata.clone();
                            let id = meta.id;
                            unlocked
                                .items
                                .insert(0, VaultListEntry::from_metadata(meta));
                            unlocked.item_cache.insert(id, imported.item);
                            imported_items += 1;
                        }
                        unlocked.recompute_filtered();
                        let all_items: Vec<VaultItem> =
                            unlocked.item_cache.values().cloned().collect();
                        unlocked.feature_views.passkeys.entries =
                            collect_passkey_inventory(&all_items);
                    }

                    let report = ImportReport {
                        format,
                        imported_items,
                        imported_folders,
                        imported_attachments,
                        collections_requiring_shared_vaults,
                        skipped,
                        warnings,
                    };
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::ImportCommitted(Box::new(report)),
                        now,
                        tx,
                    );
                }
                Err(err) => {
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::Error {
                            message: err.to_string(),
                        },
                        now,
                        tx,
                    );
                }
            }
        }
        FeatureViewsCommand::CommitMappedImport {
            format,
            bytes,
            password,
            folders_as_tags,
            csv_mapping: Some(csv_mapping),
        } => {
            let vault_id = active_vault_id(state);
            match parse_with_registry(
                format,
                bytes.expose_secret(),
                password.as_ref(),
                Some(&csv_mapping),
                vault_id,
                now_ms,
            ) {
                Ok(bundle) => {
                    let report = ImportReport {
                        format,
                        imported_items: bundle.items.len(),
                        imported_folders: if folders_as_tags {
                            0
                        } else {
                            bundle.folders.len()
                        },
                        imported_attachments: 0,
                        collections_requiring_shared_vaults: Vec::new(),
                        skipped: bundle.skipped,
                        warnings: bundle.warnings,
                    };
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::ImportCommitted(Box::new(report)),
                        now,
                        tx,
                    );
                }
                Err(err) => {
                    apply_feature_views_event(
                        state,
                        FeatureViewsEvent::Error {
                            message: err.to_string(),
                        },
                        now,
                        tx,
                    );
                }
            }
        }
        FeatureViewsCommand::ExportVault {
            format,
            dest_path: _,
            password,
        } => {
            if format == ExportFormat::KeePassKdbx4
                && password
                    .as_ref()
                    .is_none_or(|p| p.expose_secret().is_empty())
            {
                apply_feature_views_event(
                    state,
                    FeatureViewsEvent::Error {
                        message: "Enter an export password to encrypt the KeePass KDBX 4.1 file."
                            .to_owned(),
                    },
                    now,
                    tx,
                );
                return;
            }
            let warnings = match format {
                ExportFormat::PrivateBaseBackup => vec![privatebase_backup_v1_warning()],
                ExportFormat::FidoCxf => vec![ImportWarning {
                    code: "cxf_unencrypted_export".to_owned(),
                    message:
                        "FIDO CXF JSON export is unencrypted. Protect or delete after transfer."
                            .to_owned(),
                }],
                ExportFormat::BitwardenJson
                | ExportFormat::BitwardenCsv
                | ExportFormat::GenericCsv => vec![ImportWarning {
                    code: "plaintext_export".to_owned(),
                    message:
                        "This export format is unencrypted plaintext. Move to secure storage or delete immediately after transfer."
                            .to_owned(),
                }],
                ExportFormat::KeePassKdbx4 => Vec::new(),
            };
            apply_feature_views_event(
                state,
                FeatureViewsEvent::VaultExported { format, warnings },
                now,
                tx,
            );
        }
        FeatureViewsCommand::RefreshPasskeys => {
            let items: Vec<VaultItem> = state
                .unlocked()
                .map(|u| u.item_cache.values().cloned().collect())
                .unwrap_or_default();
            let entries = collect_passkey_inventory(&items);
            apply_feature_views_event(state, FeatureViewsEvent::PasskeysLoaded(entries), now, tx);
        }
        FeatureViewsCommand::DeletePasskey {
            item_id,
            credential_id_hex,
        } => {
            apply_feature_views_event(
                state,
                FeatureViewsEvent::PasskeyDeleted {
                    item_id,
                    credential_id_hex,
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::ExportPasskeysMetadata { dest_path } => {
            let count = state
                .unlocked()
                .map_or(0, |u| u.feature_views.passkeys.entries.len());
            apply_feature_views_event(
                state,
                FeatureViewsEvent::PasskeysMetadataExported { dest_path, count },
                now,
                tx,
            );
        }
        FeatureViewsCommand::RefreshTravelMode => {}
        FeatureViewsCommand::SetVaultTravelSafe {
            vault_id,
            vault_name,
            safe,
        } => {
            let share_id = state.unlocked().and_then(|u| {
                u.feature_views
                    .travel_mode
                    .policies
                    .iter()
                    .find(|p| p.vault_id == vault_id)
                    .and_then(|p| p.share_id.clone())
            });
            apply_feature_views_event(
                state,
                FeatureViewsEvent::TravelPolicyUpdated(VaultTravelPolicy {
                    vault_id,
                    vault_name,
                    share_id,
                    safe_for_travel: safe,
                    updated_at_ms: now_ms,
                }),
                now,
                tx,
            );
        }
        FeatureViewsCommand::ToggleTravelMode { enable } => {
            let (next_state, summary) = if enable {
                let purged: Vec<PurgedVaultRecord> = state
                    .unlocked()
                    .map(|u| {
                        u.feature_views
                            .travel_mode
                            .policies
                            .iter()
                            .filter(|p| !p.safe_for_travel)
                            .map(|p| PurgedVaultRecord {
                                vault_id: p.vault_id,
                                vault_name: p.vault_name.clone(),
                                db_path: PathBuf::from(format!("{}.db", p.vault_id)),
                                share_id: p.share_id.clone(),
                                resync_peers: Vec::new(),
                                virtual_device_endpoint: None,
                                purged_at_ms: now_ms,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let count = purged.len();
                (
                    TravelModeState {
                        active: true,
                        activated_at_ms: Some(now_ms),
                        purged_vaults: purged,
                    },
                    format!(
                        "Travel Mode enabled ({count} non-travel vault(s) purged locally; zero CRDT tombstones)"
                    ),
                )
            } else {
                (
                    TravelModeState::default(),
                    "Travel Mode disabled; vaults queued for Private Base re-sync".to_owned(),
                )
            };
            apply_feature_views_event(
                state,
                FeatureViewsEvent::TravelModeToggled {
                    state: next_state,
                    summary,
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::RefreshEmergencyAccess => {}
        FeatureViewsCommand::InviteEmergencyGuardian {
            guardian_id,
            label,
            level,
            wait_secs,
        } => {
            let seq = state
                .unlocked()
                .map_or(1, |u| u.feature_views.emergency_access.grants.len() + 1)
                as u8;
            let grant = EmergencyGrantRecord {
                grant_id: Uuid::from_bytes([
                    0x71, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, seq,
                ]),
                vault_id: active_vault_id(state),
                guardian_id,
                guardian_label: label,
                access_level: level,
                wait_period_secs: wait_secs,
                status: EmergencyGrantStatus::Invited,
                created_at_ms: now_ms,
                confirmed_at_ms: None,
                requested_at_ms: None,
                request_expires_at_ms: None,
                resolved_at_ms: None,
                has_sealed_envelope: false,
            };
            apply_feature_views_event(
                state,
                FeatureViewsEvent::EmergencyGrantUpdated(grant),
                now,
                tx,
            );
        }
        FeatureViewsCommand::ApproveEmergencyGrant { grant_id } => {
            if let Some(mut grant) = state.unlocked().and_then(|u| {
                u.feature_views
                    .emergency_access
                    .grants
                    .iter()
                    .find(|g| g.grant_id == grant_id)
                    .cloned()
            }) {
                grant.status = EmergencyGrantStatus::Approved;
                grant.resolved_at_ms = Some(now_ms);
                apply_feature_views_event(
                    state,
                    FeatureViewsEvent::EmergencyGrantUpdated(grant),
                    now,
                    tx,
                );
            }
        }
        FeatureViewsCommand::RejectEmergencyGrant { grant_id } => {
            if let Some(mut grant) = state.unlocked().and_then(|u| {
                u.feature_views
                    .emergency_access
                    .grants
                    .iter()
                    .find(|g| g.grant_id == grant_id)
                    .cloned()
            }) {
                grant.status = EmergencyGrantStatus::Rejected;
                grant.resolved_at_ms = Some(now_ms);
                grant.has_sealed_envelope = false;
                apply_feature_views_event(
                    state,
                    FeatureViewsEvent::EmergencyGrantUpdated(grant),
                    now,
                    tx,
                );
            }
        }
        FeatureViewsCommand::RevokeEmergencyGrant { grant_id } => {
            if let Some(mut grant) = state.unlocked().and_then(|u| {
                u.feature_views
                    .emergency_access
                    .grants
                    .iter()
                    .find(|g| g.grant_id == grant_id)
                    .cloned()
            }) {
                grant.status = EmergencyGrantStatus::Revoked;
                grant.resolved_at_ms = Some(now_ms);
                grant.has_sealed_envelope = false;
                apply_feature_views_event(
                    state,
                    FeatureViewsEvent::EmergencyGrantUpdated(grant),
                    now,
                    tx,
                );
            }
        }
        FeatureViewsCommand::InspectRequestLink { url, password: _ } => {
            if url.trim().is_empty() {
                apply_feature_views_event(
                    state,
                    FeatureViewsEvent::Error {
                        message: "Paste a Request link URL to inspect.".to_owned(),
                    },
                    now,
                    tx,
                );
                return;
            }
            let prompt = OpenedRequestPrompt {
                title: "Vendor API Secret Request".to_owned(),
                message: Some(
                    "Encrypted directly to the requester's X-Wing public key.".to_owned(),
                ),
                requester_label: Some("Security Operations".to_owned()),
                fields: vec![arxiph_store::requests::RequestFieldSpec {
                    name: "api_token".to_owned(),
                    label: "API Token".to_owned(),
                    kind: arxiph_store::requests::RequestFieldKindDto::Secret,
                    required: true,
                }],
            };
            apply_feature_views_event(
                state,
                FeatureViewsEvent::RequestLinkInspected(Box::new(prompt)),
                now,
                tx,
            );
        }
        FeatureViewsCommand::RespondRequestLink {
            url: _,
            password: _,
            answers: _,
        } => {
            apply_feature_views_event(
                state,
                FeatureViewsEvent::RequestLinkSubmitted {
                    submission_id: "rs_demo_0001".to_owned(),
                    submissions_left: Some(0),
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::DownloadRequestFile {
            submission_id: _,
            field_name,
            dest_path,
        } => {
            apply_feature_views_event(
                state,
                FeatureViewsEvent::RequestFileDownloaded {
                    field_name,
                    dest_path,
                },
                now,
                tx,
            );
        }
        FeatureViewsCommand::DeleteRequestSubmission { submission_id } => {
            apply_feature_views_event(
                state,
                FeatureViewsEvent::RequestSubmissionDeleted { submission_id },
                now,
                tx,
            );
        }
    }
}

/// Submit the Create Shared Vault modal form and dispatch `CreateSharedVault`.
pub fn submit_create_shared_vault(state: &mut AppState, tx: &mut Tx) {
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let sv = &mut unlocked.feature_views.shared_vaults;
        let name = sv.create_name_edit.text.trim().to_owned();
        if name.is_empty() {
            sv.error_message = Some("Enter a name for the new Shared Vault.".to_owned());
            return;
        }
        let role = sv.create_role.clone();
        FeatureViewsCommand::CreateSharedVault { name, role }
    };
    dispatch_feature_views_command(state, cmd, tx);
}

/// Submit the Accept Shared Vault Invite modal form and dispatch `AcceptSharedVaultInvite`.
pub fn submit_accept_shared_invite(state: &mut AppState, tx: &mut Tx) {
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let sv = &mut unlocked.feature_views.shared_vaults;
        let uri = sv.accept_uri_edit.text.trim().to_owned();
        if uri.is_empty() {
            sv.error_message = Some("Paste a privatebase://share/v1/... invite URI.".to_owned());
            return;
        }
        let local_name = sv.accept_name_edit.text.trim().to_owned();
        FeatureViewsCommand::AcceptSharedVaultInvite {
            invite_uri: secret_string(uri),
            local_name,
        }
    };
    dispatch_feature_views_command(state, cmd, tx);
}

/// Submit the Invite Emergency Guardian modal form and dispatch `InviteEmergencyGuardian`.
pub fn submit_invite_emergency_guardian(state: &mut AppState, tx: &mut Tx) {
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let ea = &mut unlocked.feature_views.emergency_access;
        let guardian_id = ea.invite_guardian_id_edit.text.trim().to_owned();
        let label = ea.invite_label_edit.text.trim().to_owned();
        if guardian_id.is_empty() || label.is_empty() {
            ea.error_message =
                Some("Enter both a guardian identity and a display label.".to_owned());
            return;
        }
        let level = ea.invite_level;
        let wait_secs = ea.invite_wait_secs;
        ea.busy = true;
        ea.error_message = None;
        FeatureViewsCommand::InviteEmergencyGuardian {
            guardian_id,
            label,
            level,
            wait_secs,
        }
    };
    dispatch_feature_views_command(state, cmd, tx);
}

/// Submit the Shared Vault Invite Member modal form and dispatch `InviteSharedMember`.
pub fn submit_shared_invite(state: &mut AppState, tx: &mut Tx) {
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let sv = &mut unlocked.feature_views.shared_vaults;
        let Some(share_id) = sv
            .selected_share_id
            .clone()
            .or_else(|| sv.vaults.first().map(|v| v.share_id.clone()))
        else {
            sv.error_message = Some("Select a shared vault before inviting a member.".to_owned());
            return;
        };
        let raw_label = sv.invite_label_edit.text.trim().to_owned();
        let label = (!raw_label.is_empty()).then_some(raw_label);
        let role = sv.invite_role.clone();
        FeatureViewsCommand::InviteSharedMember {
            share_id,
            role,
            label,
        }
    };
    dispatch_feature_views_command(state, cmd, tx);
}

/// Trigger preview parsing of the currently loaded import source bytes.
pub fn submit_import_preview(state: &mut AppState, tx: &mut Tx) {
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let ie = &mut unlocked.feature_views.import_export;
        let Some(bytes) = ie.source_bytes.clone() else {
            ie.error_message = Some("Choose an export file to preview first.".to_owned());
            return;
        };
        let pw_text = ie.import_password_edit.text.clone();
        let password = (!pw_text.is_empty()).then(|| secret_string(pw_text));
        ie.busy = true;
        ie.error_message = None;
        FeatureViewsCommand::PreviewImport {
            format: ie.selected_import_format,
            bytes,
            password,
        }
    };
    dispatch_feature_views_command(state, cmd, tx);
}

/// Commit the currently previewed import source bytes into the open vault.
pub fn submit_import_commit(state: &mut AppState, tx: &mut Tx) {
    let has_worker = state.worker.is_some();
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let ie = &mut unlocked.feature_views.import_export;
        let bytes = if let Some(b) = ie.source_bytes.clone() {
            b
        } else if has_worker && ie.preview.is_some() {
            // Live worker cached the zeroizing import buffer off-UI-thread during `PreviewImport`.
            secret_bytes(Vec::new())
        } else {
            ie.error_message = Some("No pending import file loaded in memory.".to_owned());
            return;
        };
        let pw_text = ie.import_password_edit.text.clone();
        let password = (!pw_text.is_empty()).then(|| secret_string(pw_text));
        let folders_as_tags = ie.folders_as_tags;
        ie.busy = true;
        ie.error_message = None;
        FeatureViewsCommand::CommitPendingImport {
            format: ie.selected_import_format,
            bytes,
            password,
            folders_as_tags,
        }
    };
    dispatch_feature_views_command(state, cmd, tx);
}

fn active_vault_id(state: &AppState) -> VaultId {
    state
        .unlocked()
        .and_then(|u| u.items.first().map(|e| e.metadata.vault_id))
        .unwrap_or_else(|| VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]))
}

// ---------------------------------------------------------------------------
// Deterministic Wave 4 Headless Scenes (Section 9.1 — `FEATURE_VIEWS_SCENES`)
// ---------------------------------------------------------------------------

/// Mandatory Wave 4 + Wave 10 `W4-APP-VIEWS` headless scenes appended to `state::SCENES`.
pub const FEATURE_VIEWS_SCENES: &[SceneEntry] = &[
    ("views-watchtower", scene_views_watchtower),
    ("views-shared-vaults", scene_views_shared_vaults),
    ("views-import-export", scene_views_import_export),
    ("views-passkeys", scene_views_passkeys),
    ("views-travel-mode", scene_views_travel_mode),
    ("views-emergency-access", scene_views_emergency_access),
];

/// Post-quantum security level and Quantum exposure headless scenes.
pub const QUANTUM_SECURITY_SCENES: &[SceneEntry] = &[
    ("quantum-exposure-dark", scene_quantum_exposure_dark),
    ("quantum-exposure-light", scene_quantum_exposure_light),
    (
        "quantum-exposure-empty-dark",
        scene_quantum_exposure_empty_dark,
    ),
    (
        "quantum-exposure-empty-light",
        scene_quantum_exposure_empty_light,
    ),
    (
        "settings-security-cnsa-dark",
        scene_settings_security_cnsa_dark,
    ),
    (
        "settings-security-cnsa-light",
        scene_settings_security_cnsa_light,
    ),
    (
        "settings-security-blocked-dark",
        scene_settings_security_blocked_dark,
    ),
];

/// Scene `views-watchtower`: Unlocked dark workspace on `NavSection::Watchtower` showing overall
/// health score gauge, category counts (weak, reused, aged, insecure HTTP, expiring card, missing
/// 2FA), opt-in HIBP privacy notice, and selected finding inspector.
pub fn scene_views_watchtower(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let vault_id = unlocked.items.first().map_or_else(
        || VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]),
        |e| e.metadata.vault_id,
    );

    // Seed deterministic items exercising all 6 offline Watchtower categories cleanly.
    let aged_ms = SCENE_UNIX_MS.saturating_sub(420 * 86_400_000);
    let extra_items = [
        build_demo_login(
            vault_id,
            ItemId::new_v7(SCENE_UNIX_MS + 41, [0x91; 10]),
            "Legacy Staging Admin",
            "admin@legacy-staging.example",
            "password123",
            "http://staging-panel.example.com/login",
            aged_ms,
        ),
        build_demo_login(
            vault_id,
            ItemId::new_v7(SCENE_UNIX_MS + 42, [0x92; 10]),
            "Cloudflare Ops Portal",
            "ops@basedatum.dev",
            "SharedOpsPass!2024#99",
            "https://dash.cloudflare.com/login",
            SCENE_UNIX_MS.saturating_sub(30 * 86_400_000),
        ),
        build_demo_login(
            vault_id,
            ItemId::new_v7(SCENE_UNIX_MS + 43, [0x93; 10]),
            "Buildkite CI Mirror",
            "ops@basedatum.dev",
            "SharedOpsPass!2024#99",
            "https://buildkite.com/login",
            SCENE_UNIX_MS.saturating_sub(400 * 86_400_000),
        ),
        build_demo_expiring_card(
            vault_id,
            ItemId::new_v7(SCENE_UNIX_MS + 44, [0x94; 10]),
            "Operations Amex Corporate",
            1,
            2027,
        ),
    ];

    for item in extra_items.into_iter().flatten() {
        unlocked
            .items
            .push(VaultListEntry::from_metadata(item.metadata.clone()));
        unlocked.item_cache.insert(item.metadata.id, item);
    }

    let all_items: Vec<VaultItem> = unlocked.item_cache.values().cloned().collect();
    let report = WatchtowerEngine::new().audit_offline(
        &all_items,
        SCENE_UNIX_MS,
        &WatchtowerConfig::default(),
    );
    let pb_caps = probed_private_base_capabilities();
    let q_report =
        arxiph_watchtower::audit_quantum_exposure_with_capabilities(&all_items, &[], &pb_caps);
    unlocked.watchtower_summary = Some(report.summary.clone());
    unlocked.feature_views.watchtower.selected_finding_index =
        (!report.findings.is_empty()).then_some(0);
    unlocked.feature_views.watchtower.report = Some(report);
    unlocked.feature_views.watchtower.quantum_exposure = q_report;
    unlocked.nav = NavSection::Watchtower;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

fn build_quantum_exposure_populated_scene(state: &mut AppState, dark: bool) {
    state.set_theme_override(Some(ThemeOverride {
        dark,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let vault_id = unlocked.items.first().map_or_else(
        || VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]),
        |e| e.metadata.vault_id,
    );

    let legacy_pk = build_scene_passkey(
        vault_id,
        ItemId::new_v7(SCENE_UNIX_MS + 61, [0xa1; 10]),
        "GitHub Enterprise Passkey",
        "github.com",
        arxiph_core::passkey::PasskeyAlgorithm::Es256,
    );
    let rotatable_pk = build_scene_passkey(
        vault_id,
        ItemId::new_v7(SCENE_UNIX_MS + 62, [0xa2; 10]),
        "Arxiph Console Passkey",
        "arxiph.com",
        arxiph_core::passkey::PasskeyAlgorithm::Es256,
    );
    let pq_pk = build_scene_passkey(
        vault_id,
        ItemId::new_v7(SCENE_UNIX_MS + 63, [0xa3; 10]),
        "Post-Quantum Vault Passkey",
        "pq.arxiph.com",
        arxiph_core::passkey::PasskeyAlgorithm::MlDsa65,
    );
    let ssh_key = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(SCENE_UNIX_MS + 64, [0xa4; 10]),
            vault_id,
            arxiph_crypto::ItemType::SshKey,
            "Production Bastion Key",
            SCENE_UNIX_MS,
        ),
        arxiph_core::item::ItemPayload::new(arxiph_core::item::ItemContent::SshKey(
            arxiph_core::item::SshKeyItem {
                private_key: arxiph_crypto::secret::SecretString::from(
                    "-----BEGIN OPENSSH PRIVATE KEY-----".to_owned(),
                ),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISceneDemo ops@arxiph".to_owned(),
                fingerprint: "SHA256:sceneDemoFingerprint".to_owned(),
                key_type: Some(arxiph_core::item::SshKeyType::Ed25519),
                passphrase: None,
                comment: Some("ops@arxiph".to_owned()),
            },
        )),
    )
    .ok();

    for item in [legacy_pk, rotatable_pk, pq_pk, ssh_key]
        .into_iter()
        .flatten()
    {
        unlocked
            .items
            .push(VaultListEntry::from_metadata(item.metadata.clone()));
        unlocked.item_cache.insert(item.metadata.id, item);
    }

    let hw_keys = vec![arxiph_watchtower::HardwareUnlockKeyInfo {
        id: "yubikey-5c-demo".to_owned(),
        label: "YubiKey 5C NFC".to_owned(),
        rp_id: "unlock.arxiph.com".to_owned(),
    }];
    let all_items: Vec<VaultItem> = unlocked.item_cache.values().cloned().collect();
    let report = WatchtowerEngine::new().audit_offline(
        &all_items,
        SCENE_UNIX_MS,
        &WatchtowerConfig::default(),
    );
    let pb_posture = arxiph_store::probe_private_base_pq_posture();
    let pb_caps = arxiph_watchtower::PrivateBasePqCapabilities {
        ratchet_frame_pq: pb_posture.ratchet_frame_pq,
        relay_strict_pq_handshake: pb_posture.relay_strict_pq_handshake,
        iroh_strict_pq_transport: pb_posture.iroh_strict_pq_transport,
    };
    let q_report =
        arxiph_watchtower::audit_quantum_exposure_with_capabilities(&all_items, &hw_keys, &pb_caps);
    unlocked.watchtower_summary = Some(report.summary.clone());
    unlocked.feature_views.watchtower.report = Some(report);
    unlocked.feature_views.watchtower.quantum_exposure = q_report;
    unlocked.nav = NavSection::Watchtower;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

fn build_quantum_exposure_empty_scene(state: &mut AppState, dark: bool) {
    state.set_theme_override(Some(ThemeOverride {
        dark,
        increased_contrast: false,
    }));
    let mut unlocked = ZeroizingVaultState::new("CNSA 2.0 Vault");
    unlocked.security_level = arxiph_crypto::SecurityLevel::Cnsa2;
    let vault_id = VaultId::new_v7(SCENE_UNIX_MS, [0x20; 10]);

    let pq_pk = build_scene_passkey(
        vault_id,
        ItemId::new_v7(SCENE_UNIX_MS + 71, [0xb1; 10]),
        "Arxiph ML-DSA-65 Passkey",
        "arxiph.com",
        arxiph_core::passkey::PasskeyAlgorithm::MlDsa65,
    );
    let totp = arxiph_core::totp::TotpSecret::new(
        arxiph_crypto::secret::secret_bytes(b"12345678901234567890".to_vec()),
        arxiph_core::totp::TotpAlgorithm::Sha1,
        6,
        30,
        Some("Arxiph".to_owned()),
        Some("owner@arxiph.com".to_owned()),
    )
    .ok();
    let login = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(SCENE_UNIX_MS + 72, [0xb2; 10]),
            vault_id,
            arxiph_crypto::ItemType::Login,
            "Symmetric Login with TOTP",
            SCENE_UNIX_MS,
        ),
        arxiph_core::item::ItemPayload::new(arxiph_core::item::ItemContent::Login(Box::new(
            arxiph_core::item::LoginItem {
                username: Some("owner@arxiph.com".to_owned()),
                password: Some(arxiph_crypto::secret::SecretString::from(
                    "V7!qR9#mK2$pL8@xW4^zN6".to_owned(),
                )),
                totp,
                ..arxiph_core::item::LoginItem::default()
            },
        ))),
    )
    .ok();

    for item in [pq_pk, login].into_iter().flatten() {
        unlocked
            .items
            .push(VaultListEntry::from_metadata(item.metadata.clone()));
        unlocked.item_cache.insert(item.metadata.id, item);
    }

    let all_items: Vec<VaultItem> = unlocked.item_cache.values().cloned().collect();
    let report = WatchtowerEngine::new().audit_offline(
        &all_items,
        SCENE_UNIX_MS,
        &WatchtowerConfig::default(),
    );
    let pb_caps = probed_private_base_capabilities();
    let q_report =
        arxiph_watchtower::audit_quantum_exposure_with_capabilities(&all_items, &[], &pb_caps);
    unlocked.watchtower_summary = Some(report.summary.clone());
    unlocked.feature_views.watchtower.report = Some(report);
    unlocked.feature_views.watchtower.quantum_exposure = q_report;
    unlocked.nav = NavSection::Watchtower;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

fn build_scene_passkey(
    vault_id: VaultId,
    item_id: ItemId,
    title: &str,
    rp_id: &str,
    algorithm: arxiph_core::passkey::PasskeyAlgorithm,
) -> Option<VaultItem> {
    let stored = arxiph_core::passkey::StoredPasskey {
        credential_id: vec![0x42; 16],
        rp_id: rp_id.to_owned(),
        rp_name: Some(title.to_owned()),
        user_handle: Some(vec![1, 2, 3, 4]),
        user_name: Some("owner@arxiph.com".to_owned()),
        display_name: Some("Owner".to_owned()),
        algorithm,
        private_key: arxiph_crypto::secret::secret_bytes(vec![0u8; 32]),
        sign_count: 3,
        backup_flags: arxiph_core::passkey::BackupFlags::SYNCED_DEFAULT,
        created_at_ms: i64::try_from(SCENE_UNIX_MS).unwrap_or(0),
        prf_seeds: None,
    };
    VaultItem::new(
        ItemMetadata::new(
            item_id,
            vault_id,
            arxiph_crypto::ItemType::Passkey,
            title,
            SCENE_UNIX_MS,
        ),
        arxiph_core::item::ItemPayload::new(arxiph_core::item::ItemContent::Passkey(Box::new(
            arxiph_core::item::PasskeyItem {
                passkey: stored,
                uris: Vec::new(),
            },
        ))),
    )
    .ok()
}

pub fn scene_quantum_exposure_dark(state: &mut AppState) {
    build_quantum_exposure_populated_scene(state, true);
}

pub fn scene_quantum_exposure_light(state: &mut AppState) {
    build_quantum_exposure_populated_scene(state, false);
}

pub fn scene_quantum_exposure_empty_dark(state: &mut AppState) {
    build_quantum_exposure_empty_scene(state, true);
}

pub fn scene_quantum_exposure_empty_light(state: &mut AppState) {
    build_quantum_exposure_empty_scene(state, false);
}

pub fn scene_settings_security_cnsa_dark(state: &mut AppState) {
    build_quantum_exposure_populated_scene(state, true);
    state.set_settings_section(crate::state::SettingsSection::Security);
    if let Some(u) = state.unlocked_mut() {
        u.security_level = arxiph_crypto::SecurityLevel::Cnsa2;
        u.security_level_blocked = None;
        u.nav = NavSection::Settings;
    }
}

pub fn scene_settings_security_cnsa_light(state: &mut AppState) {
    build_quantum_exposure_populated_scene(state, false);
    state.set_settings_section(crate::state::SettingsSection::Security);
    if let Some(u) = state.unlocked_mut() {
        u.security_level = arxiph_crypto::SecurityLevel::Cnsa2;
        u.security_level_blocked = None;
        u.nav = NavSection::Settings;
    }
}

pub fn scene_settings_security_blocked_dark(state: &mut AppState) {
    build_quantum_exposure_populated_scene(state, true);
    state.set_settings_section(crate::state::SettingsSection::Security);
    if let Some(u) = state.unlocked_mut() {
        u.security_level = arxiph_crypto::SecurityLevel::Standard;
        u.security_level_blocked = Some((
            arxiph_crypto::SecurityLevel::Cnsa2,
            vec![
                "agent seat 'Claude Code Seat' (seat-claude-01) is enrolled at Standard (alg 0x01) and must be re-enrolled for CNSA 2.0 (alg 0x02)".to_owned(),
                "device 'Owner iPad' (dev-ipad-02) is enrolled at Standard (alg 0x01) and must be re-enrolled for CNSA 2.0 (alg 0x02)".to_owned(),
            ],
        ));
        u.nav = NavSection::Settings;
    }
}

/// Scene `views-shared-vaults`: Unlocked dark workspace on `NavSection::SharedVaults` showing
/// shared vaults list, member RBAC roles (`Owner`/`Admin`/`Editor`/`Viewer`), PQ X-Wing key
/// rotation status, `.pbevidence` export card, and personal-vault isolation notice.
pub fn scene_views_shared_vaults(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let eng_vault_id = VaultId::new_v7(SCENE_UNIX_MS + 51, [0x71; 10]);
    let fin_vault_id = VaultId::new_v7(SCENE_UNIX_MS + 52, [0x72; 10]);
    let eng_share_id = "sh_9f8e7d6c5b4a3210fedcba9876543210".to_owned();
    let fin_share_id = "sh_11223344556677889900aabbccddeeff".to_owned();

    unlocked.feature_views.shared_vaults.vaults = vec![
        SharedVaultSummary {
            vault_id: eng_vault_id,
            share_id: eng_share_id.clone(),
            name: "Engineering Production".to_owned(),
            my_role: VaultRole::Owner,
            member_count: 4,
            key_version: 3,
            tenant_id_hex: Some("tenant_bd_019f4a8c".to_owned()),
        },
        SharedVaultSummary {
            vault_id: fin_vault_id,
            share_id: fin_share_id,
            name: "Finance & Treasury".to_owned(),
            my_role: VaultRole::Editor,
            member_count: 3,
            key_version: 1,
            tenant_id_hex: None,
        },
    ];
    unlocked.feature_views.shared_vaults.selected_share_id = Some(eng_share_id.clone());
    unlocked.feature_views.shared_vaults.members = vec![
        SharedMemberInfo {
            member_id_hex: "a1b2c3d4e5f60718293a4b5c6d7e8f90".to_owned(),
            label: Some("Alice Example (You)".to_owned()),
            role: VaultRole::Owner,
            is_local: true,
        },
        SharedMemberInfo {
            member_id_hex: "b2c3d4e5f60718293a4b5c6d7e8f90a1".to_owned(),
            label: Some("Marcus Chen — Security Lead".to_owned()),
            role: VaultRole::Admin,
            is_local: false,
        },
        SharedMemberInfo {
            member_id_hex: "c3d4e5f60718293a4b5c6d7e8f90a1b2".to_owned(),
            label: Some("Priya Nair — Staff SRE".to_owned()),
            role: VaultRole::Editor,
            is_local: false,
        },
        SharedMemberInfo {
            member_id_hex: "d4e5f60718293a4b5c6d7e8f90a1b2c3".to_owned(),
            label: Some("External SOC Auditor".to_owned()),
            role: VaultRole::Viewer,
            is_local: false,
        },
    ];
    unlocked.feature_views.shared_vaults.last_rotation_report = Some(EvictionRotationReport {
        share_id: eng_share_id.clone(),
        removed_member_id_hex: "f0e1d2c3b4a5968778695a4b3c2d1e0f".to_owned(),
        security_level: arxiph_crypto::SecurityLevel::Cnsa2,
        wrap_alg_id: arxiph_crypto::SecurityLevel::Cnsa2.wrap_algorithm().as_u8(),
        signature_alg_id: arxiph_crypto::SecurityLevel::Cnsa2
            .signature_algorithm()
            .as_u8(),
        previous_key_version: 2,
        new_key_version: 3,
        items_rewrapped: 18,
        attachments_reencrypted: 4,
        recipient_envelopes: Vec::new(),
        pb_removal_summary: "member=f0e1d2c3 new_epoch=4 keeps_copies=false: epoch rotated"
            .to_owned(),
    });
    unlocked.feature_views.shared_vaults.last_evidence_report = Some(EvidenceExportReport {
        share_id: eng_share_id,
        period_start_unix_secs: SCENE_UNIX_SECS.saturating_sub(30 * 86_400),
        period_end_unix_secs: SCENE_UNIX_SECS,
        pack_bytes: b"{\"format\":\"pbevidence-v1\",\"records\":42}\n".to_vec(),
        verified_offline: true,
        summary_json: r#"{"records":42,"hash_chain":"blake3-ok","seal":"ml-dsa-65+ed25519"}"#
            .to_owned(),
    });
    unlocked.nav = NavSection::SharedVaults;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `views-import-export`: Unlocked dark workspace on `NavSection::ImportExport` showing
/// the Import/Export wizard at `ImportWizardStep::Preview` with Bitwarden import preview counts
/// (logins, cards, notes, SSH keys, passkeys, folders, collections, skipped items, warnings) and
/// Export options.
pub fn scene_views_import_export(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let mut counts_by_type = BTreeMap::new();
    counts_by_type.insert(ItemType::Login, 124);
    counts_by_type.insert(ItemType::Card, 6);
    counts_by_type.insert(ItemType::SecureNote, 19);
    counts_by_type.insert(ItemType::Identity, 2);
    counts_by_type.insert(ItemType::SshKey, 8);
    counts_by_type.insert(ItemType::Passkey, 5);

    let ie = &mut unlocked.feature_views.import_export;
    ie.step = ImportWizardStep::Preview;
    ie.selected_import_format = ImportFormat::BitwardenJson;
    ie.selected_export_format = ExportFormat::PrivateBaseBackup;
    ie.source_file_name = Some("bitwarden_export_20261230.json".to_owned());
    ie.preview = Some(ImportPreview {
        format: ImportFormat::BitwardenJson,
        total_items: 164,
        counts_by_type,
        folder_count: 9,
        collection_count: 3,
        attachment_count: 11,
        passkey_count: 9,
        skipped: vec![SkippedItem {
            index: 47,
            source_id: Some("bw-item-legacy-047".to_owned()),
            title: Some("Archived Empty Card Draft".to_owned()),
            reason: "Missing card number and cardholder metadata".to_owned(),
        }],
        warnings: vec![ImportWarning {
            code: "collections_require_shared_vaults".to_owned(),
            message: "3 Bitwarden organization collections detected; link or create Shared Vaults to preserve team boundaries."
                .to_owned(),
        }],
    });
    ie.last_export_warnings = vec![privatebase_backup_v1_warning()];

    unlocked.nav = NavSection::ImportExport;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `views-passkeys`: Unlocked dark workspace on `NavSection::Passkeys` showing stored
/// passkeys across Relying Parties with both a post-quantum `ML-DSA-65` passkey badge and a
/// classical `ES256` passkey badge, `sign_count`, backup flags (`BE`/`BS`), and PRF status.
pub fn scene_views_passkeys(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let github_item_id = unlocked.items.first().map_or_else(
        || ItemId::new_v7(SCENE_UNIX_MS + 10, [0x31; 10]),
        |e| e.metadata.id,
    );
    let stripe_item_id = unlocked
        .items
        .get(1)
        .map_or(github_item_id, |e| e.metadata.id);
    let basedatum_pk_id = ItemId::new_v7(SCENE_UNIX_MS + 61, [0xd1; 10]);
    let linear_pk_id = ItemId::new_v7(SCENE_UNIX_MS + 62, [0xd2; 10]);

    let pq_mldsa65 = StoredPasskey {
        credential_id: vec![
            0x9a, 0x7c, 0x41, 0x2e, 0x8b, 0x05, 0xf3, 0x19, 0x44, 0xc4, 0xc0, 0x65,
        ],
        rp_id: "basedatum.dev".to_owned(),
        rp_name: Some("BaseDatum Identity".to_owned()),
        user_handle: Some(b"user-alice-basedatum".to_vec()),
        user_name: Some("alice@basedatum.dev".to_owned()),
        display_name: Some("Alice Example".to_owned()),
        algorithm: PasskeyAlgorithm::MlDsa65,
        private_key: secret_bytes(vec![0u8; 32]),
        sign_count: 7,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms: SCENE_UNIX_MS as i64 - 14 * 86_400_000,
        prf_seeds: Some(PrfSeeds {
            cred_with_uv: secret_bytes(vec![0x42; 32]),
            cred_without_uv: None,
        }),
    };

    let pq_mldsa44 = StoredPasskey {
        credential_id: vec![0x51, 0x8d, 0x22, 0xaa, 0x7f, 0x30, 0x11, 0x48],
        rp_id: "cloud.privatebase.io".to_owned(),
        rp_name: Some("Private Base Console".to_owned()),
        user_handle: Some(b"user-alice-pb".to_vec()),
        user_name: Some("alice@basedatum.dev".to_owned()),
        display_name: Some("Alice Example".to_owned()),
        algorithm: PasskeyAlgorithm::MlDsa44,
        private_key: secret_bytes(vec![0u8; 32]),
        sign_count: 2,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms: SCENE_UNIX_MS as i64 - 5 * 86_400_000,
        prf_seeds: Some(PrfSeeds {
            cred_with_uv: secret_bytes(vec![0x24; 32]),
            cred_without_uv: None,
        }),
    };

    let classical_es256 = StoredPasskey {
        credential_id: vec![0x3b, 0xe9, 0x10, 0x77, 0xc2, 0x54, 0x99, 0x07],
        rp_id: "github.com".to_owned(),
        rp_name: Some("GitHub".to_owned()),
        user_handle: Some(b"gh-alice-1042".to_vec()),
        user_name: Some("alice@basedatum.dev".to_owned()),
        display_name: Some("Alice Example".to_owned()),
        algorithm: PasskeyAlgorithm::Es256,
        private_key: secret_bytes(vec![0u8; 32]),
        sign_count: 14,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms: SCENE_UNIX_MS as i64 - 45 * 86_400_000,
        prf_seeds: None,
    };

    let classical_eddsa = StoredPasskey {
        credential_id: vec![0x77, 0x12, 0x88, 0x34, 0xab, 0xcd, 0xef, 0x08],
        rp_id: "linear.app".to_owned(),
        rp_name: Some("Linear".to_owned()),
        user_handle: Some(b"lin-alice".to_vec()),
        user_name: Some("alice@basedatum.dev".to_owned()),
        display_name: Some("Alice Example".to_owned()),
        algorithm: PasskeyAlgorithm::EdDsa,
        private_key: secret_bytes(vec![0u8; 32]),
        sign_count: 3,
        backup_flags: BackupFlags::DEVICE_BOUND,
        created_at_ms: SCENE_UNIX_MS as i64 - 20 * 86_400_000,
        prf_seeds: None,
    };

    let entries = vec![
        PasskeyInventoryEntry {
            item_id: basedatum_pk_id,
            item_title: "BaseDatum SSO Passkey".to_owned(),
            passkey: pq_mldsa65,
        },
        PasskeyInventoryEntry {
            item_id: stripe_item_id,
            item_title: "Private Base Console Passkey".to_owned(),
            passkey: pq_mldsa44,
        },
        PasskeyInventoryEntry {
            item_id: github_item_id,
            item_title: "GitHub Enterprise".to_owned(),
            passkey: classical_es256,
        },
        PasskeyInventoryEntry {
            item_id: linear_pk_id,
            item_title: "Linear Workspace Passkey".to_owned(),
            passkey: classical_eddsa,
        },
    ];
    unlocked.feature_views.passkeys.selected_credential_id_hex = entries
        .first()
        .map(PasskeyInventoryEntry::credential_id_hex);
    unlocked.feature_views.passkeys.entries = entries;
    unlocked.nav = NavSection::Passkeys;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `views-travel-mode`: Unlocked dark workspace on `NavSection::TravelMode` showing
/// per-vault `safe_for_travel` policies and zero-tombstone local purge controls.
pub fn scene_views_travel_mode(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let personal_id = unlocked
        .items
        .first()
        .map(|e| e.metadata.vault_id)
        .unwrap_or_else(|| VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]));
    let work_id = VaultId::new_v7(SCENE_UNIX_MS + 100, [0x22; 10]);
    let family_id = VaultId::new_v7(SCENE_UNIX_MS + 200, [0x23; 10]);

    unlocked.feature_views.travel_mode.policies = vec![
        VaultTravelPolicy {
            vault_id: personal_id,
            vault_name: "Personal Vault".to_owned(),
            share_id: None,
            safe_for_travel: true,
            updated_at_ms: SCENE_UNIX_MS,
        },
        VaultTravelPolicy {
            vault_id: work_id,
            vault_name: "Infrastructure Prod".to_owned(),
            share_id: Some("share_infra_0001".to_owned()),
            safe_for_travel: false,
            updated_at_ms: SCENE_UNIX_MS - 3_600_000,
        },
        VaultTravelPolicy {
            vault_id: family_id,
            vault_name: "Family Vault".to_owned(),
            share_id: Some("share_family_0002".to_owned()),
            safe_for_travel: true,
            updated_at_ms: SCENE_UNIX_MS - 7_200_000,
        },
    ];
    unlocked.feature_views.travel_mode.state = TravelModeState::default();
    unlocked.nav = NavSection::TravelMode;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `views-emergency-access`: Unlocked dark workspace on `NavSection::EmergencyAccess`
/// showing trusted guardians, client-enforced CRDT wait periods (zero server escrow), and an
/// active recovery request awaiting owner decision.
pub fn scene_views_emergency_access(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let vault_id = unlocked
        .items
        .first()
        .map(|e| e.metadata.vault_id)
        .unwrap_or_else(|| VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]));
    let g1 = Uuid::from_bytes([0x71, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let g2 = Uuid::from_bytes([0x71, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let g3 = Uuid::from_bytes([0x71, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);

    unlocked.feature_views.emergency_access.grants = vec![
        EmergencyGrantRecord {
            grant_id: g1,
            vault_id,
            guardian_id: "privatebase://addr/v1/dana-guardian".to_owned(),
            guardian_label: "Dana Patel (Spouse)".to_owned(),
            access_level: EmergencyAccessLevel::Takeover,
            wait_period_secs: 7 * 86_400,
            status: EmergencyGrantStatus::RecoveryRequested,
            created_at_ms: SCENE_UNIX_MS - 30 * 86_400_000,
            confirmed_at_ms: Some(SCENE_UNIX_MS - 29 * 86_400_000),
            requested_at_ms: Some(SCENE_UNIX_MS - 12 * 3_600_000),
            request_expires_at_ms: Some(SCENE_UNIX_MS + 156 * 3_600_000),
            resolved_at_ms: None,
            has_sealed_envelope: true,
        },
        EmergencyGrantRecord {
            grant_id: g2,
            vault_id,
            guardian_id: "privatebase://addr/v1/marcus-executor".to_owned(),
            guardian_label: "Marcus Chen (Executor)".to_owned(),
            access_level: EmergencyAccessLevel::ViewOnly,
            wait_period_secs: 14 * 86_400,
            status: EmergencyGrantStatus::Confirmed,
            created_at_ms: SCENE_UNIX_MS - 60 * 86_400_000,
            confirmed_at_ms: Some(SCENE_UNIX_MS - 58 * 86_400_000),
            requested_at_ms: None,
            request_expires_at_ms: None,
            resolved_at_ms: None,
            has_sealed_envelope: true,
        },
        EmergencyGrantRecord {
            grant_id: g3,
            vault_id,
            guardian_id: "privatebase://addr/v1/priya-backup".to_owned(),
            guardian_label: "Priya Rao (Trusted Peer)".to_owned(),
            access_level: EmergencyAccessLevel::ViewOnly,
            wait_period_secs: 48 * 3_600,
            status: EmergencyGrantStatus::Invited,
            created_at_ms: SCENE_UNIX_MS - 2 * 86_400_000,
            confirmed_at_ms: None,
            requested_at_ms: None,
            request_expires_at_ms: None,
            resolved_at_ms: None,
            has_sealed_envelope: false,
        },
    ];
    unlocked.feature_views.emergency_access.selected_grant_id = Some(g1);
    unlocked.nav = NavSection::EmergencyAccess;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

fn build_demo_login(
    vault_id: VaultId,
    id: ItemId,
    title: &str,
    username: &str,
    password: &str,
    uri: &str,
    created_at_ms: u64,
) -> Option<VaultItem> {
    let meta = ItemMetadata::new(id, vault_id, ItemType::Login, title, created_at_ms);
    let login = LoginItem {
        username: Some(username.to_owned()),
        password: Some(SecretString::from(password)),
        uris: vec![LoginUri::new(uri, Some(MatchMode::Domain))],
        totp: None,
        passkeys: Vec::new(),
        password_history: Vec::new(),
    };
    let mut item =
        VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).ok()?;
    item.sync_metadata_from_payload();
    Some(item)
}

fn build_demo_expiring_card(
    vault_id: VaultId,
    id: ItemId,
    title: &str,
    exp_month: u8,
    exp_year: u16,
) -> Option<VaultItem> {
    let meta = ItemMetadata::new(id, vault_id, ItemType::Card, title, SCENE_UNIX_MS);
    let card = CardItem {
        cardholder_name: Some("Alice Example".to_owned()),
        brand: Some("Amex".to_owned()),
        last_four: Some("8001".to_owned()),
        exp_month: Some(exp_month),
        exp_year: Some(exp_year),
        ..CardItem::default()
    };
    let mut item =
        VaultItem::new(meta, ItemPayload::new(ItemContent::Card(Box::new(card)))).ok()?;
    item.sync_metadata_from_payload();
    Some(item)
}
