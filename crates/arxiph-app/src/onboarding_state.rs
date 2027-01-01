// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Guided first-run onboarding state machine, atomic per-vault stage persistence,
//! and deterministic headless scenes.
//!
//! Enforces by construction that a newly created vault cannot reach the unlocked
//! workspace until its 24-word Private Base Recovery Kit has been confirmed, and
//! persists the onboarding stage marker so a crash or quit after vault creation
//! resumes directly at the Recovery Kit step on next unlock.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use arxiph_core::strength::{StrengthScore, estimate_password_strength};
use arxiph_crypto::REDACTED;
use arxiph_crypto::secret::secret_string;
use arxiph_import::ImportFormat;
use arxiph_platform::recovery::RecoveryKitArtifact;
use arxiph_platform::unlock::KeystoreBackendStatus;
use rune::TextEdit;
use serde::{Deserialize, Serialize};

use crate::desktop::ctap_prompt;
use crate::feature_views_state::{ImportExportViewState, ImportWizardStep};
use crate::state::{
    AppState, ThemeOverride, VaultSession, ZeroizingVaultState, demo_recovery_kit_artifact,
};

/// Maximum persisted onboarding stage sidecar file size (`4 KiB`).
const MAX_STAGE_FILE_BYTES: u64 = 4 * 1024;

/// Total number of steps in the guided onboarding flow (steps 1–7 inside onboarding, step 8 done
/// in the workspace empty state).
pub const ONBOARDING_TOTAL_STEPS: usize = 8;

/// Persisted onboarding progression marker for a local vault database.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStage {
    /// Vault has not yet completed initial setup (fresh data dir or quit before master password
    /// creation).
    #[default]
    NotStarted,
    /// Master password has been configured and the vault exists on disk, but the mandatory
    /// 24-word Recovery Kit has NOT been confirmed yet. The workspace is strictly unreachable.
    RecoveryKitPending,
    /// The vault holds an account (joined from another device, or a legacy vault) but has no
    /// unlock method yet: the UI stays locked on a mandatory master-password creation step and
    /// the workspace is strictly unreachable.
    MasterPasswordRequired,
    /// Onboarding is finished (either the new account's Recovery Kit was confirmed, this device
    /// joined an existing account and created its master password, or the vault pre-dated
    /// guided onboarding) and a master password protects the vault.
    Complete,
}

impl OnboardingStage {
    /// Returns `true` when the workspace must stay blocked until the Recovery Kit is confirmed.
    #[must_use]
    pub const fn blocks_workspace(self) -> bool {
        !matches!(self, Self::Complete)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedOnboardingMarker {
    stage: OnboardingStage,
}

/// Resolve the per-vault onboarding marker sidecar path (`<db_path>.arxiph-onboarding`).
#[must_use]
pub fn onboarding_stage_path_for(db_path: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".arxiph-onboarding");
    PathBuf::from(os)
}

/// Load the persisted [`OnboardingStage`] sidecar for `db_path`, returning `None` if absent or
/// unreadable.
#[must_use]
pub fn load_onboarding_stage(db_path: &Path) -> Option<OnboardingStage> {
    let path = onboarding_stage_path_for(db_path);
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_STAGE_FILE_BYTES {
        return None;
    }
    let file = fs::File::open(&path).ok()?;
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_STAGE_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if (raw.len() as u64) > MAX_STAGE_FILE_BYTES {
        return None;
    }
    serde_json::from_slice::<PersistedOnboardingMarker>(&raw)
        .ok()
        .map(|m| m.stage)
}

/// Atomically persist `stage` beside `db_path` (`0o600` on Unix, temp file + `sync_all` + rename).
pub fn save_onboarding_stage(db_path: &Path, stage: OnboardingStage) -> Result<(), String> {
    let path = onboarding_stage_path_for(db_path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create onboarding marker directory: {err}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp_path = temp_sibling_path(&path);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let file = opts
        .open(&tmp_path)
        .map_err(|err| format!("failed to create temporary onboarding marker: {err}"))?;

    let marker = PersistedOnboardingMarker { stage };
    let write_res: Result<(), String> = (|| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, &marker)
            .map_err(|err| format!("failed to serialize onboarding marker: {err}"))?;
        writer
            .write_all(b"\n")
            .map_err(|err| format!("failed to finalize onboarding marker: {err}"))?;
        writer
            .flush()
            .map_err(|err| format!("failed to flush onboarding marker: {err}"))?;
        let inner = writer
            .into_inner()
            .map_err(|err| format!("failed to unwrap onboarding marker handle: {err}"))?;
        inner
            .sync_all()
            .map_err(|err| format!("failed to sync onboarding marker: {err}"))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to replace onboarding marker atomically: {err}"
        ));
    }

    Ok(())
}

fn temp_sibling_path(path: &Path) -> PathBuf {
    let pid = std::process::id();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("arxiph-onboarding");
    let tmp_name = format!(".{file_name}.{pid}.{stamp}.tmp");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

/// Resolve the effective [`OnboardingStage`] for an opened vault database.
///
/// Rules:
/// - Explicit `Complete` / `MasterPasswordRequired` sidecar: onboarded only when an unlock gate
///   exists; without one the vault (e.g. joined via QR approval or invite scan, or a legacy
///   keystore-only vault) must create a master password first (`MasterPasswordRequired`).
/// - Explicit `RecoveryKitPending` sidecar with an unlock gate: resumes at mandatory Step 4.
/// - Fresh / unconfigured vault (`!existed_before_open || !has_unlock_gate`) without a `Complete`
///   marker: starts guided onboarding at Step 1 (`NotStarted`).
/// - Pre-existing configured vault (`existed_before_open && has_unlock_gate`) with no sidecar:
///   treated as already onboarded (`Complete`) so existing vaults never see first-run onboarding.
#[must_use]
pub fn resolve_vault_onboarding_stage(
    db_path: &Path,
    existed_before_open: bool,
    has_unlock_gate: bool,
) -> OnboardingStage {
    match load_onboarding_stage(db_path) {
        Some(OnboardingStage::Complete | OnboardingStage::MasterPasswordRequired) => {
            if has_unlock_gate {
                OnboardingStage::Complete
            } else {
                OnboardingStage::MasterPasswordRequired
            }
        }
        Some(OnboardingStage::RecoveryKitPending) => {
            if has_unlock_gate {
                OnboardingStage::RecoveryKitPending
            } else {
                OnboardingStage::NotStarted
            }
        }
        Some(OnboardingStage::NotStarted) | None => {
            if !existed_before_open || !has_unlock_gate {
                OnboardingStage::NotStarted
            } else {
                OnboardingStage::Complete
            }
        }
    }
}

/// Fast, synchronous Frame-1 probe (zero SQLite I/O) used before `App::run()` to avoid any
/// startup race between Window Frame 1 and background `OpenVault`.
///
/// A `Complete` marker only counts when the `.privatebase-lock` envelope exists; otherwise the
/// vault has no unlock method and must create a master password first.
#[must_use]
pub fn vault_initial_onboarding_stage(db_path: &Path) -> OnboardingStage {
    let db_exists = db_path.exists();
    let has_lock_envelope = privatebase::sync_engine::app_lock::envelope_path_for(db_path).exists();
    match load_onboarding_stage(db_path) {
        Some(OnboardingStage::Complete | OnboardingStage::MasterPasswordRequired)
            if db_exists && has_lock_envelope =>
        {
            OnboardingStage::Complete
        }
        Some(OnboardingStage::Complete | OnboardingStage::MasterPasswordRequired) if db_exists => {
            OnboardingStage::MasterPasswordRequired
        }
        Some(OnboardingStage::RecoveryKitPending) if db_exists && has_lock_envelope => {
            OnboardingStage::RecoveryKitPending
        }
        Some(OnboardingStage::NotStarted) | None => {
            if !db_exists || !has_lock_envelope {
                OnboardingStage::NotStarted
            } else {
                OnboardingStage::Complete
            }
        }
        _ => OnboardingStage::NotStarted,
    }
}

/// Active step inside the guided first-run onboarding flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnboardingStep {
    /// Step 1: Welcome hero (eclipse mark, Arxiph wordmark, one-line value proposition).
    #[default]
    Welcome,
    /// Step 2: Choose between creating a new vault or joining from another device.
    ChoosePath,
    /// Step 2b: Join an existing account from another unlocked device via QR + 4-word SAS.
    JoinDevice,
    /// Step 3: Create and confirm master password with live strength meter and no-reset warning.
    MasterPassword,
    /// Step 4: Mandatory 24-word Recovery Kit display, QR + Save PDF, and 3-word confirmation.
    RecoveryKit,
    /// Step 5: Optional platform biometric / security-key unlock opt-in (hidden if unavailable).
    Biometrics,
    /// Step 6: Optional "Choose a handle" (newly created vaults only; skippable).
    Handle,
    /// Step 7: Optional Bitwarden export import with live preview and result count.
    Import,
}

impl OnboardingStep {
    /// 1-based display step number (`1..=7`; step 8 is Done in the workspace empty state).
    #[must_use]
    pub const fn step_number(self) -> usize {
        match self {
            Self::Welcome => 1,
            Self::ChoosePath | Self::JoinDevice => 2,
            Self::MasterPassword => 3,
            Self::RecoveryKit => 4,
            Self::Biometrics => 5,
            Self::Handle => 6,
            Self::Import => 7,
        }
    }

    /// Concise step title for accessibility announcements and progress descriptions.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Welcome => "Welcome",
            Self::ChoosePath => "Choose setup",
            Self::JoinDevice => "Join from another device",
            Self::MasterPassword => "Master password",
            Self::RecoveryKit => "Recovery Kit",
            Self::Biometrics => "Biometric unlock",
            Self::Handle => "Choose a handle",
            Self::Import => "Import vault",
        }
    }
}

/// Seconds a joined device waits for its first sync to say whether the account already has a
/// master password before it also offers creating one.
pub const FIRST_SYNC_TIMEOUT_SECS: f64 = 60.0;

/// What the mandatory master-password step of a joined device asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JoinPasswordMode {
    /// First sync has not told us yet whether another device has a master password.
    #[default]
    WaitingForSync,
    /// Still no answer after [`FIRST_SYNC_TIMEOUT_SECS`]: keep waiting, or create one anyway.
    WaitingTimedOut,
    /// The account's master password arrived: enter it (never create a second one).
    EnterExisting,
    /// First sync finished (or there is no other device) and no device has one: create it.
    CreateNew,
}

/// Decide the joined device's password step from first-sync progress.
///
/// The account password always wins once it is known. "Create" is offered only when first
/// sync has completed without one, when this device has no peer to wait for, or when the owner
/// explicitly chose to create one after the timeout (that password stays provisional until
/// first sync confirms the account had none; see the worker's `resolve_provisional_password`).
#[must_use]
pub fn decide_join_password_mode(
    progress: Option<&arxiph_store::FirstSyncProgress>,
    waited_secs: f64,
    create_anyway: bool,
) -> JoinPasswordMode {
    match progress {
        Some(p) if p.account_password_shared => JoinPasswordMode::EnterExisting,
        Some(p) if p.caught_up || p.known_peers == 0 => JoinPasswordMode::CreateNew,
        _ if create_anyway => JoinPasswordMode::CreateNew,
        _ if waited_secs >= FIRST_SYNC_TIMEOUT_SECS => JoinPasswordMode::WaitingTimedOut,
        _ => JoinPasswordMode::WaitingForSync,
    }
}

/// Owned Rune UI state while the guided first-run onboarding flow is active.
///
/// Every sensitive buffer (`password_edit`, `confirm_password_edit`, `confirm_word_edits`,
/// `recovery_artifact`, `import_state`, and `pending_vault`) is zeroized on confirm and on drop.
pub struct OnboardingState {
    pub step: OnboardingStep,
    pub vault_created: bool,
    pub joined_existing_account: bool,
    pub resumed_for_recovery_kit: bool,
    /// Mandatory master-password creation for a vault that already holds an account (joined
    /// device or legacy keystore-only vault): Back is disabled and no Recovery Kit is created.
    pub password_required_only: bool,
    /// The worker confirmed that a master password now protects the vault.
    pub master_password_set: bool,
    /// Another device already shared the account master password: this device enters it
    /// (verified against the synced envelope) instead of creating a new one.
    pub account_password_shared: bool,
    /// Joined device: what the master-password step asks for (see [`decide_join_password_mode`]).
    pub join_password_mode: JoinPasswordMode,
    /// Joined device: the owner chose to create a new master password after the wait timed out.
    pub create_password_anyway: bool,
    /// Joined device: items received so far by the first sync (shown while waiting).
    pub first_sync_items: u64,
    /// Joined device: a peer is connected right now.
    pub first_sync_connected: bool,

    // Step 3: Master password creation
    pub password_edit: TextEdit,
    pub confirm_password_edit: TextEdit,
    pub show_password: bool,
    pub show_confirm_password: bool,
    pub password_strength: Option<StrengthScore>,
    pub creating_vault: bool,

    // Step 4: Mandatory Recovery Kit
    pub recovery_artifact: Option<RecoveryKitArtifact>,
    pub confirm_word_edits: [TextEdit; 3],
    pub confirming_kit: bool,
    pub recovery_kit_confirmed: bool,
    pub pdf_saved_path: Option<PathBuf>,

    // Step 2b: Join from another device (QR approval + SAS)
    pub qr_request_uri: Option<String>,
    pub qr_sas_words: Option<[String; 4]>,
    pub join_request_pending: bool,
    /// Camera scan / paste-invite join (primary Step 2b path).
    pub scan: crate::invite_scan_state::PhoneScanView,

    // Step 5: Optional biometrics / hardware security key (default OFF)
    pub biometric_available: bool,
    pub biometric_label: String,
    pub biometric_enabled: bool,
    pub biometric_enrolling: bool,
    pub passkey_available: bool,
    pub passkey_enabled: bool,
    pub passkey_enrolling: bool,
    pub keystore_status: KeystoreBackendStatus,

    // Step 6: Optional handle claim (only offered for a newly created vault; a joined device
    // gets the account's handle through sync).
    pub handle_step_available: bool,
    pub handle: crate::contacts_state::HandleClaimForm,

    // Step 7: Optional Bitwarden import (reuses ImportExportViewState)
    pub import_state: ImportExportViewState,

    // Unlocked vault snapshot held safely off-screen until onboarding completes.
    pub pending_vault: Option<Box<ZeroizingVaultState>>,

    // Inline feedback messages
    pub error_message: Option<String>,
    pub status_message: Option<String>,
}

impl Default for OnboardingState {
    fn default() -> Self {
        Self::new_welcome(
            false,
            "Biometrics".to_owned(),
            ctap_prompt::is_passkey_prf_supported_on_platform(),
            KeystoreBackendStatus::NativeHardware,
        )
    }
}

impl OnboardingState {
    /// Construct fresh onboarding state starting at Step 1 (Welcome).
    #[must_use]
    pub fn new_welcome(
        biometric_available: bool,
        biometric_label: String,
        passkey_available: bool,
        keystore_status: KeystoreBackendStatus,
    ) -> Self {
        let mut import_state = ImportExportViewState::default();
        import_state.auto_detect_format = true;
        import_state.selected_import_format = ImportFormat::GenericCsv;
        Self {
            step: OnboardingStep::Welcome,
            vault_created: false,
            joined_existing_account: false,
            resumed_for_recovery_kit: false,
            password_required_only: false,
            master_password_set: false,
            account_password_shared: false,
            join_password_mode: JoinPasswordMode::WaitingForSync,
            create_password_anyway: false,
            first_sync_items: 0,
            first_sync_connected: false,
            password_edit: TextEdit::new(String::new()).secure(),
            confirm_password_edit: TextEdit::new(String::new()).secure(),
            show_password: false,
            show_confirm_password: false,
            password_strength: None,
            creating_vault: false,
            recovery_artifact: None,
            confirm_word_edits: [
                TextEdit::new(String::new()).secure(),
                TextEdit::new(String::new()).secure(),
                TextEdit::new(String::new()).secure(),
            ],
            confirming_kit: false,
            recovery_kit_confirmed: false,
            pdf_saved_path: None,
            qr_request_uri: None,
            qr_sas_words: None,
            join_request_pending: false,
            scan: crate::invite_scan_state::PhoneScanView::default(),
            biometric_available,
            biometric_label,
            biometric_enabled: false,
            biometric_enrolling: false,
            passkey_available,
            passkey_enabled: false,
            passkey_enrolling: false,
            keystore_status,
            handle_step_available: false,
            handle: crate::contacts_state::HandleClaimForm::default(),
            import_state,
            pending_vault: None,
            error_message: None,
            status_message: None,
        }
    }

    /// Construct onboarding state resuming directly at mandatory Step 4 (Recovery Kit) after an
    /// interrupted first-run launch unlocked the already-created vault.
    #[must_use]
    pub fn resume_at_recovery_kit(
        pending_vault: Box<ZeroizingVaultState>,
        biometric_available: bool,
        biometric_label: String,
        passkey_available: bool,
        keystore_status: KeystoreBackendStatus,
    ) -> Self {
        let mut state = Self::new_welcome(
            biometric_available,
            biometric_label,
            passkey_available,
            keystore_status,
        );
        state.step = OnboardingStep::RecoveryKit;
        state.vault_created = true;
        state.resumed_for_recovery_kit = true;
        state.pending_vault = Some(pending_vault);
        state
    }

    /// Construct onboarding state locked on the mandatory master-password step for a vault that
    /// already holds an account but has no unlock method (joined device or legacy vault).
    #[must_use]
    pub fn require_master_password(
        biometric_available: bool,
        biometric_label: String,
        passkey_available: bool,
        keystore_status: KeystoreBackendStatus,
    ) -> Self {
        let mut state = Self::new_welcome(
            biometric_available,
            biometric_label,
            passkey_available,
            keystore_status,
        );
        state.step = OnboardingStep::MasterPassword;
        state.joined_existing_account = true;
        state.password_required_only = true;
        state.status_message = None;
        state
    }

    /// Apply a joined device's password-step mode (status line and the enter-vs-create
    /// switch). Returns `true` when anything changed.
    pub fn apply_join_password_mode(&mut self, mode: JoinPasswordMode) -> bool {
        if self.join_password_mode == mode {
            return false;
        }
        self.join_password_mode = mode;
        self.account_password_shared = mode == JoinPasswordMode::EnterExisting;
        self.status_message = match mode {
            JoinPasswordMode::WaitingForSync | JoinPasswordMode::WaitingTimedOut => None,
            JoinPasswordMode::EnterExisting => Some(
                "Joined your account. Enter the master password you use on your other devices to open your vault here."
                    .to_owned(),
            ),
            JoinPasswordMode::CreateNew => Some(
                "Create a master password to protect this vault on this device. It is required before the vault can be opened."
                    .to_owned(),
            ),
        };
        true
    }

    /// Returns `true` when at least one optional platform unlock method (biometric or FIDO2
    /// passkey PRF) is available on this platform, so Step 5 should be shown.
    #[must_use]
    pub const fn has_platform_unlock_options(&self) -> bool {
        self.biometric_available || self.passkey_available
    }

    /// Returns `true` if the user is allowed to navigate back from the current step.
    ///
    /// On Step 4 (Recovery Kit), Back is strictly prohibited once the vault has been created or
    /// the Recovery Kit has been generated.
    #[must_use]
    pub const fn can_go_back(&self) -> bool {
        match self.step {
            OnboardingStep::Welcome => false,
            OnboardingStep::ChoosePath | OnboardingStep::JoinDevice => true,
            OnboardingStep::MasterPassword => !self.password_required_only,
            OnboardingStep::RecoveryKit => !self.vault_created && self.recovery_artifact.is_none(),
            OnboardingStep::Biometrics | OnboardingStep::Handle | OnboardingStep::Import => false,
        }
    }

    /// Returns `true` only when onboarding has satisfied the Recovery Kit invariant (or joined an
    /// existing account and created this device's master password) and is allowed to enter the
    /// unlocked workspace.
    #[must_use]
    pub const fn can_enter_workspace(&self) -> bool {
        (self.joined_existing_account && self.master_password_set) || self.recovery_kit_confirmed
    }

    /// Recompute live password strength for Step 3 without retaining plaintext copies.
    pub fn refresh_password_strength(&mut self) {
        if self.password_edit.text.is_empty() {
            self.password_strength = None;
            return;
        }
        let secret = secret_string(self.password_edit.text.clone());
        let report = estimate_password_strength(&secret, &["arxiph", "privatebase"]);
        self.password_strength = Some(report.score);
    }

    /// Wipe Step 3 master password input buffers immediately.
    pub fn wipe_password_buffers(&mut self) {
        self.password_edit.replace_text(String::new());
        self.confirm_password_edit.replace_text(String::new());
        self.password_edit.set_secure(true);
        self.confirm_password_edit.set_secure(true);
        self.show_password = false;
        self.show_confirm_password = false;
        self.password_strength = None;
    }

    /// Wipe all Step 4 Recovery Kit phrase, QR, PDF, and 3-word confirmation buffers immediately.
    pub fn wipe_recovery_phrase_buffers(&mut self) {
        if let Some(mut artifact) = self.recovery_artifact.take() {
            artifact.zeroize_pdf_bytes();
        }
        for edit in &mut self.confirm_word_edits {
            edit.replace_text(String::new());
        }
        self.confirming_kit = false;
    }

    /// Wipe every sensitive buffer held by onboarding state (called on completion and on `Drop`).
    pub fn wipe_all_secrets(&mut self) {
        self.wipe_password_buffers();
        self.wipe_recovery_phrase_buffers();
        self.import_state.clear_and_zeroize();
        self.handle.clear_and_zeroize();
        self.pending_vault = None;
        self.qr_request_uri = None;
        self.qr_sas_words = None;
        self.scan.wipe();
    }
}

impl Drop for OnboardingState {
    fn drop(&mut self) {
        self.wipe_all_secrets();
    }
}

impl fmt::Debug for OnboardingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnboardingState")
            .field("step", &self.step)
            .field("vault_created", &self.vault_created)
            .field("joined_existing_account", &self.joined_existing_account)
            .field("resumed_for_recovery_kit", &self.resumed_for_recovery_kit)
            .field("password_edit", &REDACTED)
            .field("confirm_password_edit", &REDACTED)
            .field("has_recovery_artifact", &self.recovery_artifact.is_some())
            .field("confirm_word_edits", &REDACTED)
            .field("recovery_kit_confirmed", &self.recovery_kit_confirmed)
            .field("biometric_available", &self.biometric_available)
            .field("biometric_enabled", &self.biometric_enabled)
            .field("passkey_available", &self.passkey_available)
            .field("passkey_enabled", &self.passkey_enabled)
            .field("has_pending_vault", &self.pending_vault.is_some())
            .field("error_message", &self.error_message)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Deterministic Headless Onboarding & Empty-Workspace Scenes
// ---------------------------------------------------------------------------

pub(crate) fn apply_dark_onboarding_theme(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
}

pub(crate) fn scene_onboarding_base() -> OnboardingState {
    OnboardingState::new_welcome(
        true,
        "Touch ID".to_owned(),
        true,
        KeystoreBackendStatus::NativeHardware,
    )
}

/// Scene `onboarding-welcome`: Step 1 Welcome screen.
pub fn scene_onboarding_welcome(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::NotStarted;
    state.session = VaultSession::Onboarding(Box::new(scene_onboarding_base()));
}

/// Scene `onboarding-welcome-unreadable`: Step 1 Welcome with the pre-fix `E2003` unreadable
/// leftover vault error callout (QA snapshot regression for first-open recovery).
pub fn scene_onboarding_welcome_unreadable(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::NotStarted;
    let mut ob = scene_onboarding_base();
    ob.error_message = Some(
        "unable to open vault: privatebase error (E2003): encrypted sqlite error: page/sidecar authentication failed"
            .to_owned(),
    );
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `onboarding-choose`: Step 2 Create or Join chooser.
pub fn scene_onboarding_choose(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::NotStarted;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::ChoosePath;
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `onboarding-join`: Step 2b Join from another device (Scan invite / Paste invite code /
/// Show this phone's code chooser).
pub fn scene_onboarding_join(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::NotStarted;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::JoinDevice;
    ob.scan.camera_available = true;
    ob.qr_request_uri = Some(
        "privatebase-recover://v1/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v"
            .to_owned(),
    );
    ob.qr_sas_words = Some([
        "amber".to_owned(),
        "cedar".to_owned(),
        "lotus".to_owned(),
        "river".to_owned(),
    ]);
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `onboarding-master-password`: Step 3 Master password setup with strength meter.
pub fn scene_onboarding_master_password(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::NotStarted;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::MasterPassword;
    ob.password_edit
        .replace_text("Obsidian-Faience-9482!".to_owned());
    ob.confirm_password_edit
        .replace_text("Obsidian-Faience-9482!".to_owned());
    ob.refresh_password_strength();
    state.session = VaultSession::Onboarding(Box::new(ob));
}

fn scene_joined_password_step(
    state: &mut AppState,
    dark: bool,
    progress: arxiph_store::FirstSyncProgress,
    waited_secs: f64,
    create_anyway: bool,
) {
    state.set_theme_override(Some(ThemeOverride {
        dark,
        increased_contrast: false,
    }));
    state.onboarding_stage = OnboardingStage::MasterPasswordRequired;
    // Headless scenes poll from clock 0: the wait started `waited_secs` before that.
    state.clock = 0.0;
    state.first_sync = Some(crate::state::FirstSyncUi {
        progress,
        started_at: -waited_secs,
        dismissed: false,
        timeout_reached: false,
    });
    let mut ob = OnboardingState::require_master_password(
        true,
        "Face ID".to_owned(),
        true,
        KeystoreBackendStatus::NativeHardware,
    );
    ob.create_password_anyway = create_anyway;
    state.session = VaultSession::Onboarding(Box::new(ob));
    state.refresh_join_password_mode(0.0);
}

fn joined_progress(items: u64, connected: bool) -> arxiph_store::FirstSyncProgress {
    arxiph_store::FirstSyncProgress {
        items_ready: items,
        known_peers: 2,
        any_peer_connected: connected,
        ..Default::default()
    }
}

/// Scene `onboarding-joined-syncing`: joined device waiting for first sync before the
/// master-password decision ("Syncing from your other device…").
pub fn scene_onboarding_joined_syncing(state: &mut AppState) {
    scene_joined_password_step(state, true, joined_progress(212, true), 8.0, false);
}

/// Scene `onboarding-joined-syncing-timeout`: still no answer after the timeout.
pub fn scene_onboarding_joined_syncing_timeout(state: &mut AppState) {
    scene_joined_password_step(state, true, joined_progress(0, false), 75.0, false);
}

/// Scene `onboarding-joined-enter-password`: the account password arrived; enter it.
pub fn scene_onboarding_joined_enter_password(state: &mut AppState) {
    let mut p = joined_progress(212, true);
    p.account_password_shared = true;
    scene_joined_password_step(state, true, p, 4.0, false);
}

/// Scene `onboarding-joined-enter-password-light`: same, Light Bone.
pub fn scene_onboarding_joined_enter_password_light(state: &mut AppState) {
    let mut p = joined_progress(212, true);
    p.account_password_shared = true;
    scene_joined_password_step(state, false, p, 4.0, false);
}

/// Scene `onboarding-joined-create-password`: first sync finished and no device has a master
/// password: the (long, wrapping) status banner plus Create.
pub fn scene_onboarding_joined_create_password(state: &mut AppState) {
    let mut p = joined_progress(212, true);
    p.caught_up = true;
    scene_joined_password_step(state, true, p, 20.0, false);
}

/// Scene `onboarding-joined-create-password-light`: same, Light Bone.
pub fn scene_onboarding_joined_create_password_light(state: &mut AppState) {
    let mut p = joined_progress(212, true);
    p.caught_up = true;
    scene_joined_password_step(state, false, p, 20.0, false);
}

/// Scene `onboarding-recovery-kit`: Step 4 Mandatory Recovery Kit (24 words + QR + 3-word confirm).
pub fn scene_onboarding_recovery_kit(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::RecoveryKitPending;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::RecoveryKit;
    ob.vault_created = true;
    ob.recovery_artifact = Some(demo_recovery_kit_artifact());
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `onboarding-biometrics`: Step 5 Optional biometric / security-key unlock.
pub fn scene_onboarding_biometrics(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::Complete;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::Biometrics;
    ob.vault_created = true;
    ob.recovery_kit_confirmed = true;
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `onboarding-import`: Step 6 Optional import from another password manager (auto-detect +
/// full importer-source registry + Skip).
pub fn scene_onboarding_import(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::Complete;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::Import;
    ob.vault_created = true;
    ob.recovery_kit_confirmed = true;
    ob.import_state.auto_detect_format = true;
    ob.import_state.selected_import_format = ImportFormat::GenericCsv;
    ob.import_state.step = ImportWizardStep::default();
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `onboarding-import-csv`: Step 6 Generic CSV column-mapping preview with masked secrets.
pub fn scene_onboarding_import_csv(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::Complete;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::Import;
    ob.vault_created = true;
    ob.recovery_kit_confirmed = true;
    ob.import_state.auto_detect_format = false;
    ob.import_state.selected_import_format = ImportFormat::GenericCsv;
    ob.import_state.detected_import_format = Some(ImportFormat::GenericCsv);
    ob.import_state.source_file_name = Some("passwords-export.csv".to_owned());
    ob.import_state.step = ImportWizardStep::Preview;
    let sample_csv = b"Service,Website,Email,Password,Notes\nAcme Cloud,https://acme.example,alice@acme.example,S3cr3tPass!,Production console\nMail Service,https://mail.example,alice@mail.example,AnotherP4ss!,Personal inbox\n";
    if let Ok(csv_preview) = arxiph_import::inspect_generic_csv(sample_csv) {
        ob.import_state.csv_column_mapping = csv_preview.column_kinds.clone();
        ob.import_state.csv_mapping_preview = Some(csv_preview);
    }
    let mut counts = std::collections::BTreeMap::new();
    counts.insert(arxiph_core::ItemType::Login, 2);
    ob.import_state.preview = Some(arxiph_import::ImportPreview {
        format: ImportFormat::GenericCsv,
        total_items: 2,
        counts_by_type: counts,
        folder_count: 0,
        collection_count: 0,
        attachment_count: 0,
        passkey_count: 0,
        skipped: Vec::new(),
        warnings: Vec::new(),
    });
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene `workspace-empty`: Step 7 Done — unlocked workspace with the guiding empty state.
pub fn scene_workspace_empty(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::Complete;
    let empty = ZeroizingVaultState::new("Personal Vault");
    state.session = VaultSession::Unlocked(Box::new(empty));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onboarding_stage_persists_and_resolves_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("personal.db");

        // Fresh directory -> NotStarted
        assert_eq!(load_onboarding_stage(&db), None);
        assert_eq!(
            resolve_vault_onboarding_stage(&db, false, false),
            OnboardingStage::NotStarted
        );

        // Persisting RecoveryKitPending -> resumes at RecoveryKitPending when lock gate exists
        save_onboarding_stage(&db, OnboardingStage::RecoveryKitPending).expect("save pending");
        assert_eq!(
            load_onboarding_stage(&db),
            Some(OnboardingStage::RecoveryKitPending)
        );
        assert_eq!(
            resolve_vault_onboarding_stage(&db, true, true),
            OnboardingStage::RecoveryKitPending
        );

        // Persisting Complete without a local lock gate (joined device / legacy vault) never
        // counts: the vault must create a master password first.
        save_onboarding_stage(&db, OnboardingStage::Complete).expect("save complete");
        assert_eq!(
            resolve_vault_onboarding_stage(&db, true, false),
            OnboardingStage::MasterPasswordRequired
        );
        assert_eq!(
            resolve_vault_onboarding_stage(&db, true, true),
            OnboardingStage::Complete
        );

        // Pre-existing vault with lock gate and NO sidecar -> Complete (never triggers onboarding)
        let legacy_db = dir.path().join("existing.db");
        assert_eq!(
            resolve_vault_onboarding_stage(&legacy_db, true, true),
            OnboardingStage::Complete
        );
    }

    #[test]
    fn recovery_kit_step_blocks_back_and_workspace_until_confirmed() {
        let mut ob = scene_onboarding_base();
        ob.step = OnboardingStep::RecoveryKit;
        assert!(ob.can_go_back());
        assert!(!ob.can_enter_workspace());

        ob.vault_created = true;
        ob.recovery_artifact = Some(demo_recovery_kit_artifact());
        assert!(!ob.can_go_back());
        assert!(!ob.can_enter_workspace());

        ob.wipe_recovery_phrase_buffers();
        assert!(ob.recovery_artifact.is_none());
        ob.recovery_kit_confirmed = true;
        assert!(ob.can_enter_workspace());
    }
}

#[cfg(test)]
mod join_password_tests {
    use super::*;
    use arxiph_store::FirstSyncProgress;

    fn progress(shared: bool, caught_up: bool, known_peers: usize) -> FirstSyncProgress {
        FirstSyncProgress {
            account_password_shared: shared,
            caught_up,
            known_peers,
            ..FirstSyncProgress::default()
        }
    }

    #[test]
    fn joined_device_never_offers_create_before_first_sync_answers() {
        // Right after the join nothing has synced yet (the owner's iPad): wait, don't create.
        assert_eq!(
            decide_join_password_mode(None, 0.0, false),
            JoinPasswordMode::WaitingForSync
        );
        assert_eq!(
            decide_join_password_mode(Some(&progress(false, false, 1)), 5.0, false),
            JoinPasswordMode::WaitingForSync
        );
        assert_eq!(
            decide_join_password_mode(Some(&progress(false, false, 1)), 61.0, false),
            JoinPasswordMode::WaitingTimedOut
        );
    }

    #[test]
    fn account_password_always_wins_once_it_arrives() {
        for waited in [0.0, 90.0] {
            for anyway in [false, true] {
                assert_eq!(
                    decide_join_password_mode(Some(&progress(true, false, 1)), waited, anyway),
                    JoinPasswordMode::EnterExisting
                );
            }
        }
        assert_eq!(
            decide_join_password_mode(Some(&progress(true, true, 1)), 0.0, false),
            JoinPasswordMode::EnterExisting
        );
    }

    #[test]
    fn create_only_after_first_sync_without_a_password_or_by_explicit_choice() {
        assert_eq!(
            decide_join_password_mode(Some(&progress(false, true, 1)), 3.0, false),
            JoinPasswordMode::CreateNew
        );
        // Legacy single-device vault: nobody to wait for.
        assert_eq!(
            decide_join_password_mode(Some(&progress(false, false, 0)), 0.0, false),
            JoinPasswordMode::CreateNew
        );
        assert_eq!(
            decide_join_password_mode(Some(&progress(false, false, 1)), 70.0, true),
            JoinPasswordMode::CreateNew
        );
    }

    #[test]
    fn applying_the_mode_switches_enter_vs_create_and_status_text() {
        let mut ob = OnboardingState::require_master_password(
            false,
            "Face ID".to_owned(),
            false,
            KeystoreBackendStatus::NativeHardware,
        );
        assert!(
            ob.status_message.is_none(),
            "no 'create' banner before sync answers"
        );
        assert!(ob.apply_join_password_mode(JoinPasswordMode::EnterExisting));
        assert!(ob.account_password_shared);
        assert!(!ob.apply_join_password_mode(JoinPasswordMode::EnterExisting));
        assert!(ob.apply_join_password_mode(JoinPasswordMode::CreateNew));
        assert!(!ob.account_password_shared);
        assert!(
            ob.status_message
                .as_deref()
                .is_some_and(|m| m.starts_with("Create a master password"))
        );
    }

    #[test]
    fn first_sync_screen_gates_until_caught_up_or_dismissed() {
        let mut fs = crate::state::FirstSyncUi {
            progress: progress(true, false, 2),
            started_at: 0.0,
            dismissed: false,
            timeout_reached: false,
        };
        assert!(fs.gates_workspace());
        assert!(!fs.timed_out(30.0));
        assert!(fs.timed_out(61.0));
        fs.dismissed = true;
        assert!(!fs.gates_workspace(), "Continue Anyway shows the list");
        fs.dismissed = false;
        fs.progress.caught_up = true;
        assert!(!fs.gates_workspace());
    }
}
