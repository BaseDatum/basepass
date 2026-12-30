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

use basepass_core::ItemType;
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::{
    CardItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem,
};
use basepass_core::passkey::{BackupFlags, PasskeyAlgorithm, PrfSeeds, StoredPasskey};
use basepass_core::uri::MatchMode;
use basepass_crypto::secret::{
    ExposeSecret, REDACTED, SecretBytes, SecretString, redacted_opt, secret_bytes, secret_string,
};
use basepass_import::backup::privatebase_backup_v1_warning;
use basepass_import::{
    BrowserFlavor, ExportFormat, ImportError, ImportFormat, ImportPreview, ImportReport,
    ImportWarning, ImportedVaultBundle, SkippedItem,
};
use basepass_store::{
    EvictionRotationReport, EvidenceExportReport, SharedMemberInfo, SharedVaultSummary, VaultRole,
};
use basepass_watchtower::{
    WatchtowerConfig, WatchtowerEngine, WatchtowerFinding, WatchtowerIssueKind, WatchtowerReport,
};
use rune::{LiveRegion, TextEdit, Tx};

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
            Self::Breached => report.summary.breached_count,
        }
    }
}

/// Watchtower dashboard state (offline audit + explicit opt-in padded HIBP scan).
#[derive(Default, Debug)]
pub struct WatchtowerViewState {
    pub report: Option<WatchtowerReport>,
    pub filter: WatchtowerFilter,
    pub selected_finding_index: Option<usize>,
    pub hibp_opt_in: bool,
    pub hibp_scanning: bool,
    pub last_hibp_error: Option<String>,
}

impl WatchtowerViewState {
    /// Reset transient Watchtower view state on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.report = None;
        self.filter = WatchtowerFilter::All;
        self.selected_finding_index = None;
        self.hibp_opt_in = false;
        self.hibp_scanning = false;
        self.last_hibp_error = None;
    }
}

/// Shared Vaults / Collections RBAC, member invite, eviction rotation, & `.pbevidence` state.
pub struct SharedVaultsViewState {
    pub vaults: Vec<SharedVaultSummary>,
    pub selected_share_id: Option<String>,
    pub members: Vec<SharedMemberInfo>,
    pub invite_modal_open: bool,
    pub invite_label_edit: TextEdit,
    pub invite_role: VaultRole,
    pub last_invite_uri: Option<SecretString>,
    pub last_rotation_report: Option<EvictionRotationReport>,
    pub last_evidence_report: Option<EvidenceExportReport>,
    pub error_message: Option<String>,
}

impl Default for SharedVaultsViewState {
    fn default() -> Self {
        Self {
            vaults: Vec::new(),
            selected_share_id: None,
            members: Vec::new(),
            invite_modal_open: false,
            invite_label_edit: TextEdit::new(String::new()),
            invite_role: VaultRole::Editor,
            last_invite_uri: None,
            last_rotation_report: None,
            last_evidence_report: None,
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

    /// Clear all shared vault lists, single-use invite URIs, and compliance pack bytes on lock.
    pub fn clear_and_zeroize(&mut self) {
        self.vaults.clear();
        self.selected_share_id = None;
        self.members.clear();
        self.reset_invite_modal();
        self.last_invite_uri = None;
        self.last_rotation_report = None;
        self.last_evidence_report = None;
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
            .field("invite_modal_open", &self.invite_modal_open)
            .field("invite_role", &self.invite_role)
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
    pub selected_import_format: ImportFormat,
    pub selected_export_format: ExportFormat,
    pub source_file_name: Option<String>,
    pub source_bytes: Option<SecretBytes>,
    pub import_password_edit: TextEdit,
    pub export_password_edit: TextEdit,
    pub folders_as_tags: bool,
    pub preview: Option<ImportPreview>,
    pub last_import_report: Option<ImportReport>,
    pub last_export_warnings: Vec<ImportWarning>,
    pub busy: bool,
    pub error_message: Option<String>,
}

impl Default for ImportExportViewState {
    fn default() -> Self {
        Self {
            step: ImportWizardStep::ChooseFormat,
            selected_import_format: ImportFormat::BitwardenJson,
            selected_export_format: ExportFormat::KeePassKdbx4,
            source_file_name: None,
            source_bytes: None,
            import_password_edit: TextEdit::new(String::new()).secure(),
            export_password_edit: TextEdit::new(String::new()).secure(),
            folders_as_tags: false,
            preview: None,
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
        self.source_file_name = None;
        self.source_bytes = None;
        self.import_password_edit.replace_text(String::new());
        self.preview = None;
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
/// badges).
pub struct PasskeysViewState {
    pub entries: Vec<PasskeyInventoryEntry>,
    pub selected_credential_id_hex: Option<String>,
    pub rp_filter_edit: TextEdit,
    pub pq_only_filter: bool,
}

impl Default for PasskeysViewState {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            selected_credential_id_hex: None,
            rp_filter_edit: TextEdit::new(String::new()),
            pq_only_filter: false,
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
            .finish()
    }
}

/// Aggregated Wave 4 feature-views state embedded on `ZeroizingVaultState`.
#[derive(Default, Debug)]
pub struct W4ViewsState {
    pub watchtower: WatchtowerViewState,
    pub shared_vaults: SharedVaultsViewState,
    pub import_export: ImportExportViewState,
    pub passkeys: PasskeysViewState,
}

impl W4ViewsState {
    /// Zeroize every password input, raw import bytes, invite URI, and sensitive preview on vault
    /// lock.
    pub fn clear_and_zeroize(&mut self) {
        self.watchtower.clear_and_zeroize();
        self.shared_vaults.clear_and_zeroize();
        self.import_export.clear_and_zeroize();
        self.passkeys.clear_and_zeroize();
    }
}

/// Dismiss any open Wave 4 modal (`shared-vaults/invite-modal`, etc.) on `Escape`.
pub fn dismiss_open_overlay(unlocked: &mut ZeroizingVaultState) -> bool {
    if unlocked.w4_views.shared_vaults.invite_modal_open {
        unlocked.w4_views.shared_vaults.reset_invite_modal();
        return true;
    }
    false
}

/// Off-UI-thread commands for T22 views.
pub enum W4ViewsCommand {
    RunOfflineWatchtower,
    RunOptInHibpScan,
    RefreshSharedVaults,
    InviteSharedMember {
        share_id: String,
        role: VaultRole,
        label: Option<String>,
    },
    ExportComplianceEvidence {
        share_id: String,
    },
    PreviewImport {
        format: ImportFormat,
        bytes: SecretBytes,
        password: Option<SecretString>,
    },
    CommitPendingImport {
        format: ImportFormat,
        bytes: SecretBytes,
        password: Option<SecretString>,
        folders_as_tags: bool,
    },
    ExportVault {
        format: ExportFormat,
        dest_path: PathBuf,
        password: Option<SecretString>,
    },
    RefreshPasskeys,
}

impl fmt::Debug for W4ViewsCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RunOfflineWatchtower => f.write_str("RunOfflineWatchtower"),
            Self::RunOptInHibpScan => f.write_str("RunOptInHibpScan"),
            Self::RefreshSharedVaults => f.write_str("RefreshSharedVaults"),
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
            Self::ExportComplianceEvidence { share_id } => f
                .debug_struct("ExportComplianceEvidence")
                .field("share_id", share_id)
                .finish(),
            Self::PreviewImport {
                format, password, ..
            } => f
                .debug_struct("PreviewImport")
                .field("format", format)
                .field("bytes", &REDACTED)
                .field("password", &redacted_opt(password))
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
        }
    }
}

/// Off-UI-thread events delivered back to `AppState` for T22 views.
pub enum W4ViewsEvent {
    WatchtowerUpdated(Box<WatchtowerReport>),
    HibpScanFailed {
        message: String,
    },
    SharedVaultsLoaded {
        vaults: Vec<SharedVaultSummary>,
        members: Vec<SharedMemberInfo>,
    },
    SharedInviteCreated {
        invite_uri: SecretString,
    },
    EvidenceExported(Box<EvidenceExportReport>),
    ImportPreviewReady(Box<ImportPreview>),
    ImportCommitted(Box<ImportReport>),
    VaultExported {
        format: ExportFormat,
        warnings: Vec<ImportWarning>,
    },
    PasskeysLoaded(Vec<PasskeyInventoryEntry>),
    Error {
        message: String,
    },
}

impl fmt::Debug for W4ViewsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WatchtowerUpdated(report) => f
                .debug_struct("WatchtowerUpdated")
                .field("health_score", &report.summary.health_score)
                .field("findings_len", &report.findings.len())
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
            Self::SharedInviteCreated { .. } => f
                .debug_struct("SharedInviteCreated")
                .field("invite_uri", &REDACTED)
                .finish(),
            Self::EvidenceExported(report) => f
                .debug_struct("EvidenceExported")
                .field("share_id", &report.share_id)
                .field("verified_offline", &report.verified_offline)
                .field("pack_bytes_len", &report.pack_bytes.len())
                .finish(),
            Self::ImportPreviewReady(preview) => f
                .debug_struct("ImportPreviewReady")
                .field("format", &preview.format)
                .field("total_items", &preview.total_items)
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
        ExportFormat::FidoCxf => "FIDO CXF JSON",
        ExportFormat::PrivateBaseBackup => "Private Base Backup",
    }
}

/// Stable kebab-case slug for an [`ExportFormat`].
#[must_use]
pub const fn export_format_slug(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::KeePassKdbx4 => "kdbx4",
        ExportFormat::FidoCxf => "fido-cxf",
        ExportFormat::PrivateBaseBackup => "privatebase-backup",
    }
}

/// Default suggested export filename for OS Save dialogs.
#[must_use]
pub const fn export_default_filename(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::KeePassKdbx4 => "basepass-export.kdbx",
        ExportFormat::FidoCxf => "basepass-export.cxf.json",
        ExportFormat::PrivateBaseBackup => "basepass-vault.privatebase-backup",
    }
}

/// Parse an inbound vault export strictly in RAM using `basepass-import`.
///
/// Surfaces [`basepass_import::BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`] cleanly for
/// account-restricted Bitwarden JSON exports even before a password is supplied.
pub fn parse_import_bundle(
    format: ImportFormat,
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let non_empty_password = password.filter(|pw| !pw.expose_secret().is_empty());
    match format {
        ImportFormat::BitwardenJson => {
            basepass_import::bitwarden::parse_bitwarden_json(bytes, vault_id, now_ms)
        }
        ImportFormat::BitwardenEncryptedJson => match non_empty_password {
            Some(pw) => basepass_import::bitwarden::parse_bitwarden_encrypted_json(
                bytes, pw, vault_id, now_ms,
            ),
            None => {
                // Probe unencrypted/account-restricted envelope first so account-restricted
                // exports surface BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE immediately.
                match basepass_import::bitwarden::parse_bitwarden_json(bytes, vault_id, now_ms) {
                    Err(ImportError::BitwardenAccountRestricted) => {
                        Err(ImportError::BitwardenAccountRestricted)
                    }
                    Err(ImportError::PasswordRequired { .. }) | Ok(_) => {
                        Err(ImportError::PasswordRequired {
                            format: ImportFormat::BitwardenEncryptedJson,
                        })
                    }
                    Err(other) => Err(other),
                }
            }
        },
        ImportFormat::BitwardenCsv => {
            basepass_import::bitwarden::parse_bitwarden_csv(bytes, vault_id, now_ms)
        }
        ImportFormat::BitwardenZip => basepass_import::bitwarden::parse_bitwarden_zip(
            bytes,
            non_empty_password,
            vault_id,
            now_ms,
        ),
        ImportFormat::GenericCsv => {
            basepass_import::csv_generic::parse_generic_csv(bytes, vault_id, now_ms)
        }
        ImportFormat::KeePassKdbx => basepass_import::keepass::import_kdbx(
            bytes,
            non_empty_password,
            None,
            vault_id,
            now_ms,
        ),
        ImportFormat::OnePassword1Pux => {
            basepass_import::onepassword::import_1pux(bytes, vault_id, now_ms)
        }
        ImportFormat::ProtonPassZip => {
            basepass_import::proton::import_proton_zip(bytes, vault_id, now_ms)
        }
        ImportFormat::DashlaneJson => {
            basepass_import::dashlane::import_dashlane_json(bytes, vault_id, now_ms)
        }
        ImportFormat::DashlaneCsv => {
            basepass_import::dashlane::import_dashlane_csv(bytes, vault_id, now_ms)
        }
        ImportFormat::BrowserCsv(flavor) => {
            basepass_import::browser_csv::import_browser_csv(bytes, flavor, vault_id, now_ms)
        }
        ImportFormat::FidoCxf => basepass_import::cxf::import_cxf_json(bytes, vault_id, now_ms),
        ImportFormat::PrivateBaseBackup => Err(ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            detail: "Private Base .privatebase-backup archives restore a complete vault via the Lock Screen Recovery Kit dialog."
                .to_owned(),
        }),
    }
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

/// Apply an off-UI-thread [`W4ViewsEvent`] delivered by `w4_views_worker` onto `AppState`.
pub fn apply_w4_views_event(state: &mut AppState, event: W4ViewsEvent, now: f64, tx: &mut Tx) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };

    match event {
        W4ViewsEvent::WatchtowerUpdated(report) => {
            unlocked.watchtower_summary = Some(report.summary.clone());
            let wt = &mut unlocked.w4_views.watchtower;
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
        W4ViewsEvent::HibpScanFailed { message } => {
            unlocked.w4_views.watchtower.hibp_scanning = false;
            unlocked.w4_views.watchtower.last_hibp_error = Some(message.clone());
            tx.announce(message, LiveRegion::Assertive);
        }
        W4ViewsEvent::SharedVaultsLoaded { vaults, members } => {
            let sv = &mut unlocked.w4_views.shared_vaults;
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
        W4ViewsEvent::SharedInviteCreated { invite_uri } => {
            let sv = &mut unlocked.w4_views.shared_vaults;
            sv.error_message = None;
            sv.last_invite_uri = Some(invite_uri);
            sv.reset_invite_modal();
            unlocked.set_toast("Shared vault invite link created", now, tx);
        }
        W4ViewsEvent::EvidenceExported(report) => {
            let sv = &mut unlocked.w4_views.shared_vaults;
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
        W4ViewsEvent::ImportPreviewReady(preview) => {
            let ie = &mut unlocked.w4_views.import_export;
            ie.busy = false;
            ie.error_message = None;
            let total = preview.total_items;
            ie.preview = Some(*preview);
            ie.step = ImportWizardStep::Preview;
            unlocked.set_toast(
                format!("Import preview ready ({total} item(s) detected)"),
                now,
                tx,
            );
        }
        W4ViewsEvent::ImportCommitted(report) => {
            let ie = &mut unlocked.w4_views.import_export;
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
        W4ViewsEvent::VaultExported { format, warnings } => {
            let ie = &mut unlocked.w4_views.import_export;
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
        W4ViewsEvent::PasskeysLoaded(entries) => {
            let pk = &mut unlocked.w4_views.passkeys;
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
        W4ViewsEvent::Error { message } => {
            unlocked.w4_views.watchtower.hibp_scanning = false;
            unlocked.w4_views.import_export.busy = false;
            match unlocked.nav {
                NavSection::SharedVaults => {
                    unlocked.w4_views.shared_vaults.error_message = Some(message.clone());
                }
                NavSection::ImportExport => {
                    unlocked.w4_views.import_export.error_message = Some(message.clone());
                }
                _ => {}
            }
            unlocked.set_toast(message, now, tx);
        }
    }
}

/// Dispatch a [`W4ViewsCommand`] to the background vault worker when attached, or execute a
/// deterministic in-memory transition in standalone/headless test mode (zero network, zero disk).
pub fn dispatch_w4_views_command(state: &mut AppState, cmd: W4ViewsCommand, tx: &mut Tx) {
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::W4Views(cmd));
        return;
    }

    let now = state.clock;
    let now_ms = state.unlocked().map_or(SCENE_UNIX_MS, |u| {
        u.totp_now_unix_secs.saturating_mul(1_000)
    });

    match cmd {
        W4ViewsCommand::RunOfflineWatchtower => {
            let items: Vec<VaultItem> = state
                .unlocked()
                .map(|u| u.item_cache.values().cloned().collect())
                .unwrap_or_default();
            let report =
                WatchtowerEngine::new().audit_offline(&items, now_ms, &WatchtowerConfig::default());
            apply_w4_views_event(
                state,
                W4ViewsEvent::WatchtowerUpdated(Box::new(report)),
                now,
                tx,
            );
        }
        W4ViewsCommand::RunOptInHibpScan => {
            let opted_in = state
                .unlocked()
                .is_some_and(|u| u.w4_views.watchtower.hibp_opt_in);
            if !opted_in {
                apply_w4_views_event(
                    state,
                    W4ViewsEvent::HibpScanFailed {
                        message: "Enable opt-in HIBP breach checks before running a network scan."
                            .to_owned(),
                    },
                    now,
                    tx,
                );
                return;
            }
            apply_w4_views_event(
                state,
                W4ViewsEvent::HibpScanFailed {
                    message: "HIBP network checks require a live vault worker connection (offline in headless mode)."
                        .to_owned(),
                },
                now,
                tx,
            );
        }
        W4ViewsCommand::RefreshSharedVaults => {}
        W4ViewsCommand::InviteSharedMember {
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
                let seq = unlocked.w4_views.shared_vaults.members.len() + 1;
                unlocked
                    .w4_views
                    .shared_vaults
                    .members
                    .push(SharedMemberInfo {
                        member_id_hex: format!("member_demo_{seq:04}"),
                        label: clean_label,
                        role,
                        is_local: false,
                    });
                if let Some(vault) = unlocked
                    .w4_views
                    .shared_vaults
                    .vaults
                    .iter_mut()
                    .find(|v| v.share_id == share_id)
                {
                    vault.member_count = vault.member_count.saturating_add(1);
                }
            }
            let uri = secret_string(format!("privatebase://share/v1/{share_id}#invite-demo"));
            apply_w4_views_event(
                state,
                W4ViewsEvent::SharedInviteCreated { invite_uri: uri },
                now,
                tx,
            );
        }
        W4ViewsCommand::ExportComplianceEvidence { share_id } => {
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
            apply_w4_views_event(
                state,
                W4ViewsEvent::EvidenceExported(Box::new(report)),
                now,
                tx,
            );
        }
        W4ViewsCommand::PreviewImport {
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
                    apply_w4_views_event(
                        state,
                        W4ViewsEvent::ImportPreviewReady(Box::new(preview)),
                        now,
                        tx,
                    );
                }
                Err(err) => {
                    apply_w4_views_event(
                        state,
                        W4ViewsEvent::Error {
                            message: err.to_string(),
                        },
                        now,
                        tx,
                    );
                }
            }
        }
        W4ViewsCommand::CommitPendingImport {
            format,
            bytes,
            password,
            folders_as_tags,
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
                        unlocked.w4_views.passkeys.entries = collect_passkey_inventory(&all_items);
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
                    apply_w4_views_event(
                        state,
                        W4ViewsEvent::ImportCommitted(Box::new(report)),
                        now,
                        tx,
                    );
                }
                Err(err) => {
                    apply_w4_views_event(
                        state,
                        W4ViewsEvent::Error {
                            message: err.to_string(),
                        },
                        now,
                        tx,
                    );
                }
            }
        }
        W4ViewsCommand::ExportVault {
            format,
            dest_path: _,
            password,
        } => {
            if format == ExportFormat::KeePassKdbx4
                && password
                    .as_ref()
                    .is_none_or(|p| p.expose_secret().is_empty())
            {
                apply_w4_views_event(
                    state,
                    W4ViewsEvent::Error {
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
                ExportFormat::KeePassKdbx4 => Vec::new(),
            };
            apply_w4_views_event(
                state,
                W4ViewsEvent::VaultExported { format, warnings },
                now,
                tx,
            );
        }
        W4ViewsCommand::RefreshPasskeys => {
            let items: Vec<VaultItem> = state
                .unlocked()
                .map(|u| u.item_cache.values().cloned().collect())
                .unwrap_or_default();
            let entries = collect_passkey_inventory(&items);
            apply_w4_views_event(state, W4ViewsEvent::PasskeysLoaded(entries), now, tx);
        }
    }
}

/// Submit the Shared Vault Invite Member modal form and dispatch `InviteSharedMember`.
pub fn submit_shared_invite(state: &mut AppState, tx: &mut Tx) {
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let sv = &mut unlocked.w4_views.shared_vaults;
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
        W4ViewsCommand::InviteSharedMember {
            share_id,
            role,
            label,
        }
    };
    dispatch_w4_views_command(state, cmd, tx);
}

/// Trigger preview parsing of the currently loaded import source bytes.
pub fn submit_import_preview(state: &mut AppState, tx: &mut Tx) {
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let ie = &mut unlocked.w4_views.import_export;
        let Some(bytes) = ie.source_bytes.clone() else {
            ie.error_message = Some("Choose an export file to preview first.".to_owned());
            return;
        };
        let pw_text = ie.import_password_edit.text.clone();
        let password = (!pw_text.is_empty()).then(|| secret_string(pw_text));
        ie.busy = true;
        ie.error_message = None;
        W4ViewsCommand::PreviewImport {
            format: ie.selected_import_format,
            bytes,
            password,
        }
    };
    dispatch_w4_views_command(state, cmd, tx);
}

/// Commit the currently previewed import source bytes into the open vault.
pub fn submit_import_commit(state: &mut AppState, tx: &mut Tx) {
    let has_worker = state.worker.is_some();
    let cmd = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let ie = &mut unlocked.w4_views.import_export;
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
        W4ViewsCommand::CommitPendingImport {
            format: ie.selected_import_format,
            bytes,
            password,
            folders_as_tags,
        }
    };
    dispatch_w4_views_command(state, cmd, tx);
}

fn active_vault_id(state: &AppState) -> VaultId {
    state
        .unlocked()
        .and_then(|u| u.items.first().map(|e| e.metadata.vault_id))
        .unwrap_or_else(|| VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]))
}

// ---------------------------------------------------------------------------
// Deterministic Wave 4 Headless Scenes (Section 9.1 — `W4_VIEWS_SCENES`)
// ---------------------------------------------------------------------------

/// Mandatory Wave 4 `W4-APP-VIEWS` headless scenes appended to `state::SCENES` by the integrator.
pub const W4_VIEWS_SCENES: &[SceneEntry] = &[
    ("views-watchtower", scene_views_watchtower),
    ("views-shared-vaults", scene_views_shared_vaults),
    ("views-import-export", scene_views_import_export),
    ("views-passkeys", scene_views_passkeys),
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
    unlocked.watchtower_summary = Some(report.summary.clone());
    unlocked.w4_views.watchtower.selected_finding_index =
        (!report.findings.is_empty()).then_some(0);
    unlocked.w4_views.watchtower.report = Some(report);
    unlocked.nav = NavSection::Watchtower;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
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

    unlocked.w4_views.shared_vaults.vaults = vec![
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
    unlocked.w4_views.shared_vaults.selected_share_id = Some(eng_share_id.clone());
    unlocked.w4_views.shared_vaults.members = vec![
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
    unlocked.w4_views.shared_vaults.last_rotation_report = Some(EvictionRotationReport {
        share_id: eng_share_id.clone(),
        removed_member_id_hex: "f0e1d2c3b4a5968778695a4b3c2d1e0f".to_owned(),
        previous_key_version: 2,
        new_key_version: 3,
        items_rewrapped: 18,
        recipient_envelopes: Vec::new(),
        pb_removal_summary: "member=f0e1d2c3 new_epoch=4 keeps_copies=false: epoch rotated"
            .to_owned(),
    });
    unlocked.w4_views.shared_vaults.last_evidence_report = Some(EvidenceExportReport {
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

    let ie = &mut unlocked.w4_views.import_export;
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
    unlocked.w4_views.passkeys.selected_credential_id_hex = entries
        .first()
        .map(PasskeyInventoryEntry::credential_id_hex);
    unlocked.w4_views.passkeys.entries = entries;
    unlocked.nav = NavSection::Passkeys;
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
