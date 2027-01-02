// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owned Rune UI state (`AppState`), zeroizing unlocked vault session (`ZeroizingVaultState`),
//! lock-screen state (`LockedState`), sidebar navigation (`NavSection`), and deterministic scene
//! fixtures for headless verification and `--scene` snapshots.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::Duration;

use arxiph_agent::{
    AgentAuditEntry, AgentModelDisclosure, AgentPlacement, ArxiphSeatScope, GrantSeatRequest,
    GrantedSeatInvite, SeatAccessMode, SeatGrantSummary, SeatProposalRecord, cloud_model_warning,
    cloud_model_warning_for_mode,
};
use arxiph_core::ItemType;
use arxiph_core::ids::{FolderId, ItemId, VaultId};
use arxiph_core::item::{
    ApiCredentialItem, CardItem, CustomField, CustomFieldValue, Folder, IdentityItem, ItemContent,
    ItemMetadata, ItemPayload, LoginItem, LoginUri, NoteFormat, SecureNoteItem, SshKeyItem,
    SshKeyType, VaultItem,
};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{ExposeSecret, REDACTED, SecretString, secret_string};
use arxiph_platform::recovery::RecoveryKitArtifact;
use arxiph_platform::unlock::KeystoreBackendStatus;
use arxiph_store::{
    ActivityAction, ActivityEvent, LiveSurface, PasswordHistorySnapshot, TagRecord,
    VaultSyncSummary,
};
use arxiph_theme::{Kit, KitEnv, KitTheme, metrics, motion};
use arxiph_watchtower::WatchtowerSummary;
use privatebase::{
    KeyGateSummary, KnownPeerRecord, LanPairingOffer, PendingPairingConfirmation,
    PlatformLockSignal, RecoveryDevice, RecoveryFactorInfo, RecoveryStatus,
};
use rune::{Latest, LiveRegion, PowerEvent, TextEdit, Tx, Waker};
use rune_kit_core::{PaneState, PopupBackdrop, TableState};
use uuid::Uuid;

use crate::config::PrivateBaseClientConfig;
use crate::desktop::ctap_prompt;
use crate::feature_views_state::{FeatureViewsEvent, ImportWizardStep};
use crate::onboarding_state::{OnboardingStage, OnboardingState, OnboardingStep};
use crate::worker::{
    UnlockedVaultSnapshot, VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox,
};

/// Default clipboard auto-clear timeout when copying secrets via `Tx::copy_secret`.
pub const SECRET_CLIPBOARD_CLEAR_SECS: u64 = 30;

/// Default deterministic timestamp used in headless scenes (`2026-12-30T00:00:00Z`).
pub const SCENE_UNIX_MS: u64 = 1_798_588_800_000;

/// Default deterministic TOTP evaluation timestamp used in headless scenes.
pub const SCENE_UNIX_SECS: u64 = SCENE_UNIX_MS / 1_000;

/// User theme preference exposed in `Settings -> Appearance` (Owner Ruling #5).
///
/// Defaults to [`ThemePreference::System`], following the operating system's dark/light
/// appearance while always preserving OS Increased Contrast settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThemePreference {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemePreference {
    /// Ordered preference variants matching the `Settings -> Appearance` segmented control.
    pub const ALL: [Self; 3] = [Self::System, Self::Dark, Self::Light];

    /// Zero-based segmented control index (`0` = System, `1` = Dark, `2` = Light).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::System => 0,
            Self::Dark => 1,
            Self::Light => 2,
        }
    }

    /// Resolve a segmented control index back to a [`ThemePreference`].
    #[must_use]
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Dark,
            2 => Self::Light,
            _ => Self::System,
        }
    }

    /// Human-readable label for accessibility and UI display.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

/// Active sub-section inside the unified Settings & About view (`views/settings.rs`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SettingsSection {
    #[default]
    Appearance,
    Security,
    Agents,
    SyncAndDevices,
    ImportExport,
    Account,
    About,
}

/// Explicit polarity and contrast override used by named headless scenes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeOverride {
    pub dark: bool,
    pub increased_contrast: bool,
}

/// Builds Arxiph's `Kit` with frosted overlay backdrop blur (`PopupBackdrop::frosted(12.0, 0.85)`).
#[must_use]
pub fn build_app_kit(env: &KitEnv) -> Kit {
    let mut kit = arxiph_theme::kit_for_env(env);
    kit.metrics.popup_backdrop = Some(PopupBackdrop::frosted(12.0, 0.85));
    kit
}

/// Builds the reactive Arxiph [`KitTheme`] following OS polarity and Increased Contrast.
#[must_use]
pub fn app_kit_theme() -> KitTheme {
    KitTheme::new(build_app_kit)
}

/// Builds a [`KitTheme`] honoring [`ThemePreference`] while preserving OS Increased Contrast.
#[must_use]
pub fn app_kit_theme_for_preference(pref: ThemePreference) -> KitTheme {
    match pref {
        ThemePreference::System => app_kit_theme(),
        ThemePreference::Dark => KitTheme::new(|env| {
            let mut forced = *env;
            forced.dark = true;
            build_app_kit(&forced)
        }),
        ThemePreference::Light => KitTheme::new(|env| {
            let mut forced = *env;
            forced.dark = false;
            build_app_kit(&forced)
        }),
    }
}

/// Builds a [`KitTheme`] pinned to an explicit polarity / Increased Contrast override (for `--scene`).
#[must_use]
pub fn app_kit_theme_override(ov: ThemeOverride) -> KitTheme {
    KitTheme::new(move |env| {
        let mut forced = *env;
        forced.dark = ov.dark;
        forced.increased_contrast = ov.increased_contrast;
        build_app_kit(&forced)
    })
}

/// Active sidebar navigation target in the unlocked 3-pane workspace.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NavSection {
    All,
    Favorites,
    Trash,
    ItemType(ItemType),
    Folder(FolderId),
    Tag(Uuid),
    SharedVault(String),
    AgentSeats,
    AuditTrail,
    Sends,
    Requests,
    Watchtower,
    SharedVaults,
    Contacts,
    ContactsInbox,
    ImportExport,
    Passkeys,
    Generator,
    Settings,
    TravelMode,
    EmergencyAccess,
}

impl NavSection {
    /// Stable kebab-case slug matching Section 8.4 `"sidebar/nav/{slug}"` widget keys.
    #[must_use]
    pub fn slug(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Favorites => "favorites",
            Self::Trash => "trash",
            Self::ItemType(ItemType::Login) => "logins",
            Self::ItemType(ItemType::SecureNote) => "notes",
            Self::ItemType(ItemType::Card) => "cards",
            Self::ItemType(ItemType::Identity) => "identities",
            Self::ItemType(ItemType::SshKey) => "ssh-keys",
            Self::ItemType(ItemType::ApiCredential) => "api-credentials",
            Self::ItemType(ItemType::Passkey) => "item-passkeys",
            Self::Folder(_) => "folder",
            Self::Tag(_) => "tag",
            Self::SharedVault(_) => "shared-vault",
            Self::AgentSeats => "seats",
            Self::AuditTrail => "audit",
            Self::Sends => "sends",
            Self::Requests => "requests",
            Self::Watchtower => "watchtower",
            Self::SharedVaults => "shared-vaults",
            Self::Contacts => "contacts",
            Self::ContactsInbox => "contacts-inbox",
            Self::ImportExport => "import-export",
            Self::Passkeys => "passkeys",
            Self::Generator => "generator",
            Self::Settings => "settings",
            Self::TravelMode => "travel-mode",
            Self::EmergencyAccess => "emergency-access",
        }
    }

    /// Human-readable heading for the active section.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::All => "All Items",
            Self::Favorites => "Favorites",
            Self::Trash => "Trash",
            Self::ItemType(ItemType::Login) => "Logins",
            Self::ItemType(ItemType::SecureNote) => "Secure Notes",
            Self::ItemType(ItemType::Card) => "Payment Cards",
            Self::ItemType(ItemType::Identity) => "Identities",
            Self::ItemType(ItemType::SshKey) => "SSH Keys",
            Self::ItemType(ItemType::ApiCredential) => "API Credentials",
            Self::ItemType(ItemType::Passkey) => "Passkeys",
            Self::Folder(_) => "Folder",
            Self::Tag(_) => "Tag",
            Self::SharedVault(_) => "Shared Vault",
            Self::AgentSeats => "Agent Seats",
            Self::AuditTrail => "Audit Trail",
            Self::Sends => "Sends",
            Self::Requests => "Requests",
            Self::Watchtower => "Watchtower",
            Self::SharedVaults => "Shared Vaults",
            Self::Contacts => crate::contacts_strings::NAV_CONTACTS,
            Self::ContactsInbox => crate::contacts_strings::NAV_INBOX,
            Self::ImportExport => "Import & Export",
            Self::Passkeys => "Passkeys",
            Self::Generator => "Generator",
            Self::Settings => "Settings",
            Self::TravelMode => "Travel Mode",
            Self::EmergencyAccess => "Emergency Access",
        }
    }
}

/// Active sub-tab inside the lock screen's Reset/Restore recovery modal (`SF-05`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LockRecoverySubTab {
    #[default]
    KitWords,
    BackupFile,
    QrApprove,
}

/// Active mode inside the lock screen's Recovery Kit dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryModalMode {
    /// Enter a 24-word Recovery Kit phrase to reset lock / recover offline.
    ResetLock,
    /// Display a generated Recovery Kit and verify 3 confirmation word positions.
    OnboardingConfirm,
}

/// Modal state for Recovery Kit onboarding and offline lock reset on the lock screen.
pub struct RecoveryOnboardingState {
    pub open: bool,
    pub mode: RecoveryModalMode,
    pub reset_subtab: LockRecoverySubTab,
    pub reset_words_edit: TextEdit,
    pub confirm_word_edits: [TextEdit; 3],
    pub artifact: Option<RecoveryKitArtifact>,
    pub confirmed: bool,
    pub error_message: Option<String>,
}

impl Default for RecoveryOnboardingState {
    fn default() -> Self {
        Self {
            open: false,
            mode: RecoveryModalMode::ResetLock,
            reset_subtab: LockRecoverySubTab::KitWords,
            reset_words_edit: TextEdit::new(String::new()).secure(),
            confirm_word_edits: [
                TextEdit::new(String::new()).secure(),
                TextEdit::new(String::new()).secure(),
                TextEdit::new(String::new()).secure(),
            ],
            artifact: None,
            confirmed: false,
            error_message: None,
        }
    }
}

impl RecoveryOnboardingState {
    /// Wipe all sensitive phrase buffers and close the dialog.
    pub fn clear_and_close(&mut self) {
        self.open = false;
        self.reset_subtab = LockRecoverySubTab::KitWords;
        self.reset_words_edit.replace_text(String::new());
        for edit in &mut self.confirm_word_edits {
            edit.replace_text(String::new());
        }
        if let Some(mut art) = self.artifact.take() {
            art.zeroize_pdf_bytes();
        }
        self.error_message = None;
    }
}

impl Drop for RecoveryOnboardingState {
    fn drop(&mut self) {
        self.clear_and_close();
    }
}

impl fmt::Debug for RecoveryOnboardingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryOnboardingState")
            .field("open", &self.open)
            .field("mode", &self.mode)
            .field("reset_words_edit", &REDACTED)
            .field("confirm_word_edits", &REDACTED)
            .field("has_artifact", &self.artifact.is_some())
            .field("confirmed", &self.confirmed)
            .field("error_message", &self.error_message)
            .finish()
    }
}

/// Duration (seconds) of the non-password unlock reveal animation on the lock screen.
///
/// The reveal (ring fills, mark settles) starts when the worker reports the unlock factor
/// verified (`WorkerEvent::UnlockVerified`), i.e. after the Touch ID / Face ID / Windows Hello
/// sheet or the security-key touch returns, never when the prompt is requested. It is purely
/// decorative: `VaultSession::Unlocked` replaces the lock screen the moment the vault opens.
pub const UNLOCK_ANIMATION_SECS: f64 = 0.52;

/// Period (seconds) of one corona revolution in the looping "working" phase of the unlock
/// animation, which runs from the unlock start until the vault opens or the unlock fails.
pub const UNLOCK_SPIN_PERIOD_SECS: f64 = 1.4;

/// Period (seconds) of one halo pulse in the looping "working" phase of the unlock animation.
pub const UNLOCK_PULSE_PERIOD_SECS: f64 = 1.6;

/// Poll wake interval while the non-password unlock animation is on screen (one 60 Hz frame).
pub const UNLOCK_FRAME_INTERVAL: Duration = Duration::from_millis(16);

/// Unlock path the user chose on the lock screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMethod {
    /// Master password path: the password prompt stays on screen.
    Password,
    /// OS biometrics (Touch ID / Windows Hello / platform-keychain sealed key).
    Biometric,
    /// FIDO2 security key (CTAP2 Passkey PRF).
    SecurityKey,
    /// Offline 24-word Recovery Kit reset.
    RecoveryKey,
}

impl UnlockMethod {
    /// `true` for every unlock path that does not ask for the master password.
    #[must_use]
    pub const fn is_non_password(self) -> bool {
        !matches!(self, Self::Password)
    }
}

/// Which lock-screen surface is shown right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockScreenMode {
    /// Master password prompt (plus the Touch ID / Security key / Recovery Kit entry points).
    Password,
    /// A non-password unlock is in flight: show the eclipse unlock animation instead of the
    /// master password prompt until the vault opens, the unlock fails or is cancelled.
    Unlocking(UnlockMethod),
}

/// Owned UI state while the vault is sealed on the Faience eclipse lock screen.
pub struct LockedState {
    /// Secure master-password editor (`TextEdit::secure()`; volatile-wiped on drop and clear).
    pub password_edit: TextEdit,
    /// First-run vault creation password confirmation (`TextEdit::secure()`).
    pub confirm_password_edit: TextEdit,
    pub is_first_run: bool,
    pub pending_recovery_kit_resume: bool,
    pub parked_updates_count: u64,
    pub backup_restore_path: Option<PathBuf>,
    pub qr_approval_request_uri: Option<String>,
    pub qr_approval_sas_words: Option<[String; 4]>,
    pub worker_startup_error: Option<String>,
    pub biometric_available: bool,
    pub biometric_label: String,
    pub passkey_available: bool,
    pub keystore_status: KeystoreBackendStatus,
    pub unlocking: bool,
    /// Which unlock path is in flight (`Some` exactly while `unlocking` is `true`).
    pub unlock_method: Option<UnlockMethod>,
    /// `AppSpec::poll` clock (seconds) at which the active non-password unlock animation began.
    pub unlock_anim_start: Option<f64>,
    /// `AppSpec::poll` clock (seconds) at which the worker reported the unlock factor verified
    /// (biometric sheet / security key returned); the reveal runs from here.
    pub unlock_reveal_start: Option<f64>,
    /// Linear `0.0..=1.0` progress of the reveal (`0.0` until the factor is verified).
    pub unlock_anim_progress: f32,
    /// Seconds since `unlock_anim_start`, stepped every frame in `poll`; drives the looping
    /// corona sweep and halo pulse until the vault opens or the unlock fails.
    pub unlock_anim_elapsed: f32,
    pub error_message: Option<String>,
    /// Start time (in `AppSpec::poll` seconds) of the active damped rejection shake.
    pub reject_shake_start: Option<f64>,
    /// End time (`start + AUTH_REJECT_SECS`) of the active damped rejection shake.
    pub reject_shake_until: Option<f64>,
    /// Current horizontal shake offset in points (`0.0` at rest).
    pub reject_shake_offset: f32,
    pub recovery_modal: RecoveryOnboardingState,
    /// The owner switched the lock field from the PIN to the master password.
    pub prefer_password: bool,
}

fn default_platform_biometric_label() -> String {
    #[cfg(target_os = "ios")]
    {
        crate::mobile_bridge::biometric_label_override().unwrap_or_else(|| "Face ID".to_owned())
    }
    #[cfg(target_os = "windows")]
    {
        "Windows Hello".to_owned()
    }
    #[cfg(not(any(target_os = "ios", target_os = "windows")))]
    {
        "Touch ID".to_owned()
    }
}

impl Default for LockedState {
    fn default() -> Self {
        Self {
            password_edit: TextEdit::new(String::new()).secure(),
            confirm_password_edit: TextEdit::new(String::new()).secure(),
            is_first_run: false,
            pending_recovery_kit_resume: false,
            parked_updates_count: 0,
            backup_restore_path: None,
            qr_approval_request_uri: None,
            qr_approval_sas_words: None,
            worker_startup_error: None,
            biometric_available: true,
            biometric_label: default_platform_biometric_label(),
            passkey_available: true,
            keystore_status: KeystoreBackendStatus::NativeHardware,
            unlocking: false,
            unlock_method: None,
            unlock_anim_start: None,
            unlock_reveal_start: None,
            unlock_anim_progress: 0.0,
            unlock_anim_elapsed: 0.0,
            error_message: None,
            reject_shake_start: None,
            reject_shake_until: None,
            reject_shake_offset: 0.0,
            recovery_modal: RecoveryOnboardingState::default(),
            prefer_password: false,
        }
    }
}

impl LockedState {
    /// Wipe any entered password bytes immediately and reset transient error/shake state.
    pub fn clear_password(&mut self) {
        self.password_edit.replace_text(String::new());
        self.confirm_password_edit.replace_text(String::new());
    }

    /// Enter the non-password unlock stage purely (no animation wake; used by scenes/tests).
    pub fn start_nonpassword_unlock(&mut self, method: UnlockMethod, now: f64) {
        self.unlocking = true;
        self.unlock_method = Some(method);
        self.error_message = None;
        self.unlock_anim_start = method.is_non_password().then_some(now);
        self.unlock_reveal_start = None;
        self.unlock_anim_progress = 0.0;
        self.unlock_anim_elapsed = 0.0;
    }

    /// Start an unlock along `method` at `now`, clearing stale failures and waking the first
    /// animation frame for non-password paths.
    pub fn begin_unlock(&mut self, method: UnlockMethod, now: f64, tx: &mut Tx) {
        self.start_nonpassword_unlock(method, now);
        if method.is_non_password() {
            tx.wake_after(UNLOCK_FRAME_INTERVAL);
        }
    }

    /// Record that the unlock factor was verified at `now` (pure; used by scenes/tests).
    ///
    /// Returns `true` when the reveal starts; `false` outside the non-password unlock stage or
    /// when it already started (a late or duplicate report never restarts it).
    pub fn set_unlock_verified(&mut self, now: f64) -> bool {
        if !matches!(self.view_mode(), LockScreenMode::Unlocking(_))
            || self.unlock_reveal_start.is_some()
        {
            return false;
        }
        self.unlock_reveal_start = Some(now);
        self.unlock_anim_progress = 0.0;
        true
    }

    /// The worker verified the unlock factor (`WorkerEvent::UnlockVerified`): start the reveal
    /// now that the OS biometric sheet / security-key prompt is gone, and wake the next frame.
    pub fn mark_unlock_verified(&mut self, now: f64, tx: &mut Tx) -> bool {
        let started = self.set_unlock_verified(now);
        if started {
            tx.wake_after(UNLOCK_FRAME_INTERVAL);
        }
        started
    }

    /// `true` once the worker verified the unlock factor and the vault is being opened.
    #[must_use]
    pub fn unlock_verified(&self) -> bool {
        self.unlock_reveal_start.is_some()
    }

    /// End an in-flight unlock (success, failure, cancellation or switching to the password
    /// path) without recording an error.
    pub fn clear_unlock_state(&mut self) {
        self.unlocking = false;
        self.unlock_method = None;
        self.unlock_anim_start = None;
        self.unlock_reveal_start = None;
        self.unlock_anim_progress = 0.0;
        self.unlock_anim_elapsed = 0.0;
    }

    /// Current lock-screen surface: the password prompt, or the non-password unlock animation.
    #[must_use]
    pub fn view_mode(&self) -> LockScreenMode {
        match self.unlock_method {
            Some(method) if self.unlocking && method.is_non_password() => {
                LockScreenMode::Unlocking(method)
            }
            _ => LockScreenMode::Password,
        }
    }

    /// Linear `0.0..=1.0` progress of the non-password unlock animation.
    #[must_use]
    pub fn unlock_anim_progress(&self) -> f32 {
        self.unlock_anim_progress.clamp(0.0, 1.0)
    }

    /// Eased (`ease-out cubic`) `0.0..=1.0` progress of the non-password unlock reveal.
    #[must_use]
    pub fn unlock_anim_eased(&self) -> f32 {
        let t = self.unlock_anim_progress();
        1.0 - (1.0 - t) * (1.0 - t) * (1.0 - t)
    }

    /// Seconds the non-password unlock animation has been running (drives the looping phase).
    #[must_use]
    pub fn unlock_anim_elapsed(&self) -> f32 {
        self.unlock_anim_elapsed.max(0.0)
    }

    /// Step the non-password unlock animation during `AppSpec::poll`.
    ///
    /// While the unlock stage is on screen the animation never settles: the reveal plays once the
    /// factor is verified and the corona / halo keep looping until the vault opens, the unlock
    /// fails or is cancelled. Every step therefore re-arms a one-frame wake, so frames keep
    /// coming however long the key unwrap, vault open and first snapshot take on the worker.
    /// Outside the unlock stage it returns `false` and arms nothing (zero work at rest).
    pub fn step_unlock_animation(&mut self, now: f64, tx: &mut Tx) -> bool {
        let Some(start) = self.unlock_anim_start else {
            return false;
        };
        if !matches!(self.view_mode(), LockScreenMode::Unlocking(_)) {
            return false;
        }
        let elapsed = (now - start).max(0.0) as f32;
        let mut changed = elapsed > self.unlock_anim_elapsed + f32::EPSILON;
        if changed {
            self.unlock_anim_elapsed = elapsed;
        }
        if let Some(reveal) = self.unlock_reveal_start {
            let target = (((now - reveal) / UNLOCK_ANIMATION_SECS).clamp(0.0, 1.0)) as f32;
            if target > self.unlock_anim_progress + f32::EPSILON {
                self.unlock_anim_progress = target;
                changed = true;
            }
        }
        tx.wake_after(UNLOCK_FRAME_INTERVAL);
        changed
    }

    /// Trigger the damped horizontal rejected-auth shake (`motion::AUTH_REJECT_SECS` = 0.28 s).
    pub fn trigger_reject_shake(&mut self, message: impl Into<String>, now: f64, tx: &mut Tx) {
        self.clear_unlock_state();
        self.error_message = Some(message.into());
        self.reject_shake_start = Some(now);
        self.reject_shake_until = Some(now + f64::from(motion::AUTH_REJECT_SECS));
        self.reject_shake_offset = 10.0;
        tx.wake_after(Duration::from_millis(16));
    }

    /// Step the damped horizontal shake during `AppSpec::poll`; returns `true` if offset changed.
    pub fn step_shake(&mut self, now: f64, tx: &mut Tx) -> bool {
        let (Some(start), Some(until)) = (self.reject_shake_start, self.reject_shake_until) else {
            return false;
        };
        if now >= until {
            self.reject_shake_start = None;
            self.reject_shake_until = None;
            self.reject_shake_offset = 0.0;
            return true;
        }
        let duration = (until - start).max(0.001);
        let progress = ((now - start) / duration).clamp(0.0, 1.0) as f32;
        let decay = 1.0 - progress;
        let wave = (progress * std::f32::consts::TAU * 3.0).sin();
        self.reject_shake_offset = wave * decay * 10.0;
        tx.wake_after(Duration::from_millis(16));
        true
    }
}

impl Drop for LockedState {
    fn drop(&mut self) {
        self.clear_password();
    }
}

impl fmt::Debug for LockedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedState")
            .field("password_edit", &REDACTED)
            .field("biometric_available", &self.biometric_available)
            .field("biometric_label", &self.biometric_label)
            .field("passkey_available", &self.passkey_available)
            .field("keystore_status", &self.keystore_status)
            .field("unlocking", &self.unlocking)
            .field("error_message", &self.error_message)
            .field("reject_shake_offset", &self.reject_shake_offset)
            .field("recovery_modal", &self.recovery_modal)
            .finish()
    }
}

/// Non-secret row record for the virtualized vault list (`El::virtual_rows`).
///
/// Precomputes `row_key` (`"list/item/{uuid}"`) and lowercased `search_haystack` once on load so
/// hot `El::virtual_rows` key/build callbacks perform **zero** `format!` allocations.
#[derive(Debug, Clone)]
pub struct VaultListEntry {
    pub metadata: ItemMetadata,
    pub row_key: String,
    pub type_label: &'static str,
    pub search_haystack: String,
}

impl VaultListEntry {
    /// Construct a pre-indexed list entry from non-secret [`ItemMetadata`].
    #[must_use]
    pub fn from_metadata(metadata: ItemMetadata) -> Self {
        let row_key = format!("list/item/{}", metadata.id);
        let type_label = item_type_short_label(metadata.item_type);
        let mut haystack = String::with_capacity(
            metadata.title.len()
                + metadata.subtitle.as_ref().map_or(0, String::len)
                + metadata.primary_domain.as_ref().map_or(0, String::len)
                + 16,
        );
        haystack.push_str(&metadata.title.to_ascii_lowercase());
        if let Some(sub) = &metadata.subtitle {
            haystack.push(' ');
            haystack.push_str(&sub.to_ascii_lowercase());
        }
        if let Some(domain) = &metadata.primary_domain {
            haystack.push(' ');
            haystack.push_str(&domain.to_ascii_lowercase());
        }
        for tag in &metadata.tags {
            haystack.push(' ');
            haystack.push_str(&tag.to_ascii_lowercase());
        }
        Self {
            metadata,
            row_key,
            type_label,
            search_haystack: haystack,
        }
    }
}

/// Short human-readable label for an [`ItemType`].
#[must_use]
pub const fn item_type_short_label(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "Login",
        ItemType::SecureNote => "Note",
        ItemType::Card => "Card",
        ItemType::Identity => "Identity",
        ItemType::SshKey => "SSH Key",
        ItemType::ApiCredential => "API Key",
        ItemType::Passkey => "Passkey",
    }
}

/// Active security confirmation modal inside `Settings -> Security` (`BL-04`, `SF-06`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecurityPromptKind {
    #[default]
    None,
    ChangeMasterPassword,
    EnrollBiometric,
    EnrollPin,
    /// Confirm the master password once so it can be shared before inviting a device.
    ShareAccountPassword,
    EnrollPasskeyPrf,
    ConfirmEraseCloudAccount,
}

/// Zeroizing modal state for in-app password confirmation dialogs (never reads master passwords
/// from clipboard history).
pub struct SecurityPromptModalState {
    pub kind: SecurityPromptKind,
    pub current_password_edit: TextEdit,
    pub new_password_edit: TextEdit,
    pub confirm_password_edit: TextEdit,
    pub error_message: Option<String>,
}

impl Default for SecurityPromptModalState {
    fn default() -> Self {
        Self {
            kind: SecurityPromptKind::None,
            current_password_edit: TextEdit::new(String::new()).secure(),
            new_password_edit: TextEdit::new(String::new()).secure(),
            confirm_password_edit: TextEdit::new(String::new()).secure(),
            error_message: None,
        }
    }
}

impl SecurityPromptModalState {
    /// Open `kind` after clearing any prior buffers.
    pub fn open(&mut self, kind: SecurityPromptKind) {
        self.clear_and_close();
        self.kind = kind;
    }

    /// Whether a security confirmation modal is currently open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        !matches!(self.kind, SecurityPromptKind::None)
    }

    /// Wipe all sensitive password fields and close the modal.
    pub fn clear_and_close(&mut self) {
        self.kind = SecurityPromptKind::None;
        self.current_password_edit.replace_text(String::new());
        self.new_password_edit.replace_text(String::new());
        self.confirm_password_edit.replace_text(String::new());
        self.error_message = None;
    }
}

impl Drop for SecurityPromptModalState {
    fn drop(&mut self) {
        self.clear_and_close();
    }
}

impl fmt::Debug for SecurityPromptModalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityPromptModalState")
            .field("kind", &self.kind)
            .field("current_password_edit", &REDACTED)
            .field("new_password_edit", &REDACTED)
            .field("confirm_password_edit", &REDACTED)
            .field("error_message", &self.error_message)
            .finish()
    }
}

/// In-memory editor buffers for the currently selected item in the detail inspector (all 7 types).
pub struct DetailDraft {
    pub item_id: Option<ItemId>,
    pub item_type: ItemType,
    pub editing: bool,
    /// `true` when editing a brand-new item that has never been persisted to the vault store.
    /// Pressing Cancel discards the draft completely without writing, syncing, trashing, or
    /// auditing it.
    pub is_new_unsaved: bool,
    /// Previously selected item before opening an unsaved new-item draft, restored on Cancel.
    pub previous_selected_id: Option<ItemId>,
    pub folder_id: Option<FolderId>,
    pub title_edit: TextEdit,
    pub username_edit: TextEdit,
    pub password_edit: TextEdit,
    pub totp_secret_edit: TextEdit,
    pub uri_edit: TextEdit,
    pub extra_uris: Vec<(TextEdit, MatchMode)>,
    pub tags_edit: TextEdit,
    pub custom_fields: Vec<(TextEdit, TextEdit, bool)>,
    pub notes_edit: TextEdit,
    // Card fields:
    pub cardholder_edit: TextEdit,
    pub card_brand_edit: TextEdit,
    pub card_number_edit: TextEdit,
    pub card_exp_month_edit: TextEdit,
    pub card_exp_year_edit: TextEdit,
    pub card_cvv_edit: TextEdit,
    pub card_pin_edit: TextEdit,
    pub card_billing_edit: TextEdit,
    // Identity fields:
    pub id_title_edit: TextEdit,
    pub id_first_edit: TextEdit,
    pub id_middle_edit: TextEdit,
    pub id_last_edit: TextEdit,
    pub id_company_edit: TextEdit,
    pub id_email_edit: TextEdit,
    pub id_phone_edit: TextEdit,
    pub id_address1_edit: TextEdit,
    pub id_city_edit: TextEdit,
    pub id_state_edit: TextEdit,
    pub id_postal_edit: TextEdit,
    pub id_country_edit: TextEdit,
    pub id_ssn_edit: TextEdit,
    pub id_passport_edit: TextEdit,
    pub id_license_edit: TextEdit,
    pub id_birth_date_edit: TextEdit,
    // SSH Key fields:
    pub ssh_private_key_edit: TextEdit,
    pub ssh_public_key_edit: TextEdit,
    pub ssh_fingerprint_edit: TextEdit,
    pub ssh_passphrase_edit: TextEdit,
    pub ssh_comment_edit: TextEdit,
    // API Credential extra fields:
    pub api_service_edit: TextEdit,
    pub api_secondary_secret_edit: TextEdit,
    pub api_scopes_edit: TextEdit,
    // Passkey read/edit metadata:
    pub passkey_rp_id: Option<String>,
    pub passkey_user_name: Option<String>,
}

impl Default for DetailDraft {
    fn default() -> Self {
        Self {
            item_id: None,
            item_type: ItemType::Login,
            editing: false,
            is_new_unsaved: false,
            previous_selected_id: None,
            folder_id: None,
            title_edit: TextEdit::new(String::new()),
            username_edit: TextEdit::new(String::new()),
            password_edit: TextEdit::new(String::new()).secure(),
            totp_secret_edit: TextEdit::new(String::new()).secure(),
            uri_edit: TextEdit::new(String::new()),
            extra_uris: Vec::new(),
            tags_edit: TextEdit::new(String::new()),
            custom_fields: Vec::new(),
            notes_edit: TextEdit::new(String::new()),
            cardholder_edit: TextEdit::new(String::new()),
            card_brand_edit: TextEdit::new(String::new()),
            card_number_edit: TextEdit::new(String::new()).secure(),
            card_exp_month_edit: TextEdit::new(String::new()),
            card_exp_year_edit: TextEdit::new(String::new()),
            card_cvv_edit: TextEdit::new(String::new()).secure(),
            card_pin_edit: TextEdit::new(String::new()).secure(),
            card_billing_edit: TextEdit::new(String::new()),
            id_title_edit: TextEdit::new(String::new()),
            id_first_edit: TextEdit::new(String::new()),
            id_middle_edit: TextEdit::new(String::new()),
            id_last_edit: TextEdit::new(String::new()),
            id_company_edit: TextEdit::new(String::new()),
            id_email_edit: TextEdit::new(String::new()),
            id_phone_edit: TextEdit::new(String::new()),
            id_address1_edit: TextEdit::new(String::new()),
            id_city_edit: TextEdit::new(String::new()),
            id_state_edit: TextEdit::new(String::new()),
            id_postal_edit: TextEdit::new(String::new()),
            id_country_edit: TextEdit::new(String::new()),
            id_ssn_edit: TextEdit::new(String::new()).secure(),
            id_passport_edit: TextEdit::new(String::new()).secure(),
            id_license_edit: TextEdit::new(String::new()).secure(),
            id_birth_date_edit: TextEdit::new(String::new()),
            ssh_private_key_edit: TextEdit::new(String::new()).secure(),
            ssh_public_key_edit: TextEdit::new(String::new()),
            ssh_fingerprint_edit: TextEdit::new(String::new()),
            ssh_passphrase_edit: TextEdit::new(String::new()).secure(),
            ssh_comment_edit: TextEdit::new(String::new()),
            api_service_edit: TextEdit::new(String::new()),
            api_secondary_secret_edit: TextEdit::new(String::new()).secure(),
            api_scopes_edit: TextEdit::new(String::new()),
            passkey_rp_id: None,
            passkey_user_name: None,
        }
    }
}

impl DetailDraft {
    /// Populate draft buffers from a decrypted [`VaultItem`].
    pub fn load_from_item(&mut self, item: &VaultItem) {
        self.clear_and_zeroize();
        self.item_id = Some(item.metadata.id);
        self.item_type = item.metadata.item_type;
        self.folder_id = item.metadata.folder_id;
        self.title_edit.replace_text(item.metadata.title.clone());
        self.tags_edit.replace_text(item.metadata.tags.join(", "));
        for cf in &item.payload.custom_fields {
            match &cf.value {
                CustomFieldValue::Text(v) => {
                    self.custom_fields.push((
                        TextEdit::new(cf.name.clone()),
                        TextEdit::new(v.clone()),
                        false,
                    ));
                }
                CustomFieldValue::Hidden(s) => {
                    self.custom_fields.push((
                        TextEdit::new(cf.name.clone()),
                        TextEdit::new(s.expose_secret().to_owned()).secure(),
                        true,
                    ));
                }
                CustomFieldValue::Boolean(b) => {
                    self.custom_fields.push((
                        TextEdit::new(cf.name.clone()),
                        TextEdit::new(b.to_string()),
                        false,
                    ));
                }
                CustomFieldValue::Linked(target) => {
                    self.custom_fields.push((
                        TextEdit::new(cf.name.clone()),
                        TextEdit::new(format!("{target:?}")),
                        false,
                    ));
                }
            }
        }
        match &item.payload.content {
            ItemContent::Login(login) => {
                if let Some(u) = &login.username {
                    self.username_edit.replace_text(u.clone());
                }
                if let Some(p) = &login.password {
                    self.password_edit
                        .replace_text(p.expose_secret().to_owned());
                }
                if let Some(totp) = &login.totp {
                    self.totp_secret_edit
                        .replace_text(totp.to_otpauth_uri().expose_secret().to_owned());
                }
                if let Some(first_uri) = login.uris.first() {
                    self.uri_edit.replace_text(first_uri.uri.clone());
                }
                for extra in login.uris.iter().skip(1) {
                    self.extra_uris.push((
                        TextEdit::new(extra.uri.clone()),
                        extra.match_mode.unwrap_or(MatchMode::Domain),
                    ));
                }
            }
            ItemContent::SecureNote(note) => {
                self.notes_edit
                    .replace_text(note.body.expose_secret().to_owned());
            }
            ItemContent::Card(card) => {
                if let Some(v) = &card.cardholder_name {
                    self.cardholder_edit.replace_text(v.clone());
                }
                if let Some(v) = &card.brand {
                    self.card_brand_edit.replace_text(v.clone());
                }
                if let Some(v) = &card.number {
                    self.card_number_edit
                        .replace_text(v.expose_secret().to_owned());
                }
                if let Some(m) = card.exp_month {
                    self.card_exp_month_edit.replace_text(m.to_string());
                }
                if let Some(y) = card.exp_year {
                    self.card_exp_year_edit.replace_text(y.to_string());
                }
                if let Some(v) = &card.security_code {
                    self.card_cvv_edit
                        .replace_text(v.expose_secret().to_owned());
                }
                if let Some(v) = &card.pin {
                    self.card_pin_edit
                        .replace_text(v.expose_secret().to_owned());
                }
                if let Some(v) = &card.billing_address {
                    self.card_billing_edit.replace_text(v.clone());
                }
            }
            ItemContent::Identity(id) => {
                if let Some(v) = &id.title {
                    self.id_title_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.first_name {
                    self.id_first_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.middle_name {
                    self.id_middle_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.last_name {
                    self.id_last_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.company {
                    self.id_company_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.email {
                    self.id_email_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.phone {
                    self.id_phone_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.address1 {
                    self.id_address1_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.city {
                    self.id_city_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.state {
                    self.id_state_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.postal_code {
                    self.id_postal_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.country {
                    self.id_country_edit.replace_text(v.clone());
                }
                if let Some(v) = &id.ssn {
                    self.id_ssn_edit.replace_text(v.expose_secret().to_owned());
                }
                if let Some(v) = &id.passport_number {
                    self.id_passport_edit
                        .replace_text(v.expose_secret().to_owned());
                }
                if let Some(v) = &id.license_number {
                    self.id_license_edit
                        .replace_text(v.expose_secret().to_owned());
                }
                if let Some(v) = &id.birth_date {
                    self.id_birth_date_edit.replace_text(v.clone());
                }
            }
            ItemContent::SshKey(ssh) => {
                self.ssh_private_key_edit
                    .replace_text(ssh.private_key.expose_secret().to_owned());
                self.ssh_public_key_edit
                    .replace_text(ssh.public_key.clone());
                self.ssh_fingerprint_edit
                    .replace_text(ssh.fingerprint.clone());
                if let Some(v) = &ssh.passphrase {
                    self.ssh_passphrase_edit
                        .replace_text(v.expose_secret().to_owned());
                }
                if let Some(v) = &ssh.comment {
                    self.ssh_comment_edit.replace_text(v.clone());
                }
            }
            ItemContent::ApiCredential(api) => {
                if let Some(v) = &api.service {
                    self.api_service_edit.replace_text(v.clone());
                }
                if let Some(key_id) = &api.key_id {
                    self.username_edit.replace_text(key_id.clone());
                }
                self.password_edit
                    .replace_text(api.secret.expose_secret().to_owned());
                if let Some(sec2) = &api.secondary_secret {
                    self.api_secondary_secret_edit
                        .replace_text(sec2.expose_secret().to_owned());
                }
                if !api.scopes.is_empty() {
                    self.api_scopes_edit.replace_text(api.scopes.join(", "));
                }
                if let Some(endpoint) = &api.endpoint {
                    self.uri_edit.replace_text(endpoint.clone());
                }
            }
            ItemContent::Passkey(pk) => {
                self.passkey_rp_id = Some(pk.passkey.rp_id.clone());
                self.passkey_user_name = pk.passkey.user_name.clone();
                if let Some(first_uri) = pk.uris.first() {
                    self.uri_edit.replace_text(first_uri.uri.clone());
                }
                for extra in pk.uris.iter().skip(1) {
                    self.extra_uris.push((
                        TextEdit::new(extra.uri.clone()),
                        extra.match_mode.unwrap_or(MatchMode::Domain),
                    ));
                }
            }
        }
        if !matches!(&item.payload.content, ItemContent::SecureNote(_))
            && let Some(notes) = &item.payload.notes
        {
            self.notes_edit
                .replace_text(notes.expose_secret().to_owned());
        }
    }

    /// Wipe every editor buffer immediately (volatile zeroization via `TextEdit::replace_text`).
    pub fn clear_and_zeroize(&mut self) {
        self.item_id = None;
        self.item_type = ItemType::Login;
        self.editing = false;
        self.is_new_unsaved = false;
        self.previous_selected_id = None;
        self.folder_id = None;
        self.title_edit.replace_text(String::new());
        self.username_edit.replace_text(String::new());
        self.password_edit.replace_text(String::new());
        self.totp_secret_edit.replace_text(String::new());
        self.uri_edit.replace_text(String::new());
        for (edit, _) in &mut self.extra_uris {
            edit.replace_text(String::new());
        }
        self.extra_uris.clear();
        self.tags_edit.replace_text(String::new());
        for (name, val, _) in &mut self.custom_fields {
            name.replace_text(String::new());
            val.replace_text(String::new());
        }
        self.custom_fields.clear();
        self.notes_edit.replace_text(String::new());
        self.cardholder_edit.replace_text(String::new());
        self.card_brand_edit.replace_text(String::new());
        self.card_number_edit.replace_text(String::new());
        self.card_exp_month_edit.replace_text(String::new());
        self.card_exp_year_edit.replace_text(String::new());
        self.card_cvv_edit.replace_text(String::new());
        self.card_pin_edit.replace_text(String::new());
        self.card_billing_edit.replace_text(String::new());
        self.id_title_edit.replace_text(String::new());
        self.id_first_edit.replace_text(String::new());
        self.id_middle_edit.replace_text(String::new());
        self.id_last_edit.replace_text(String::new());
        self.id_company_edit.replace_text(String::new());
        self.id_email_edit.replace_text(String::new());
        self.id_phone_edit.replace_text(String::new());
        self.id_address1_edit.replace_text(String::new());
        self.id_city_edit.replace_text(String::new());
        self.id_state_edit.replace_text(String::new());
        self.id_postal_edit.replace_text(String::new());
        self.id_country_edit.replace_text(String::new());
        self.id_ssn_edit.replace_text(String::new());
        self.id_passport_edit.replace_text(String::new());
        self.id_license_edit.replace_text(String::new());
        self.id_birth_date_edit.replace_text(String::new());
        self.ssh_private_key_edit.replace_text(String::new());
        self.ssh_public_key_edit.replace_text(String::new());
        self.ssh_fingerprint_edit.replace_text(String::new());
        self.ssh_passphrase_edit.replace_text(String::new());
        self.ssh_comment_edit.replace_text(String::new());
        self.api_service_edit.replace_text(String::new());
        self.api_secondary_secret_edit.replace_text(String::new());
        self.api_scopes_edit.replace_text(String::new());
        self.passkey_rp_id = None;
        self.passkey_user_name = None;
    }
}

impl Drop for DetailDraft {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for DetailDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetailDraft")
            .field("item_id", &self.item_id)
            .field("editing", &self.editing)
            .field("title_edit", &self.title_edit.text)
            .field("password_edit", &REDACTED)
            .field("notes_edit", &REDACTED)
            .finish()
    }
}

/// Execution / model disclosure preset selectable in the BP-48 Grant Agent Seat modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatExecutionPreset {
    /// Local agent on this device with a local on-device model (no cloud warning).
    LocalOnDevice,
    /// Local agent on user machine backed by a remote cloud LLM provider.
    RemoteCloudModel,
    /// Cloud-hosted agent operator backed by a remote cloud LLM provider.
    HostedCloudAgent,
    /// Unverified / unknown model location (triggers cloud model warning).
    UnknownModel,
}

impl SeatExecutionPreset {
    /// Human-readable label for the preset button.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LocalOnDevice => "Local model",
            Self::RemoteCloudModel => "Cloud model",
            Self::HostedCloudAgent => "Hosted cloud",
            Self::UnknownModel => "Unknown",
        }
    }

    /// Resolve to Private Base's frozen `AgentPlacement` and `AgentModelDisclosure` pair.
    #[must_use]
    pub fn to_privatebase_disclosure(
        self,
        provider_name: &str,
    ) -> (AgentPlacement, AgentModelDisclosure) {
        match self {
            Self::LocalOnDevice => (AgentPlacement::OnDevice, AgentModelDisclosure::Local),
            Self::RemoteCloudModel => (
                AgentPlacement::UserMachine,
                arxiph_agent::disclosure::remote_model_disclosure(provider_name),
            ),
            Self::HostedCloudAgent => (
                arxiph_agent::disclosure::hosted_placement(provider_name),
                arxiph_agent::disclosure::remote_model_disclosure(provider_name),
            ),
            Self::UnknownModel => (AgentPlacement::UserMachine, AgentModelDisclosure::Unknown),
        }
    }
}

/// Owned modal state for the BP-48 Grant Agent Seat dialog (`"seats/grant-modal"`).
pub struct SeatGrantModalState {
    pub open: bool,
    pub label_edit: TextEdit,
    pub provider_edit: TextEdit,
    pub scope_search_edit: TextEdit,
    pub selected_item_ids: Vec<ItemId>,
    pub ttl_secs: u64,
    pub allow_proposals: bool,
    pub include_attachments: bool,
    pub access_mode: SeatAccessMode,
    pub preset: SeatExecutionPreset,
    pub cloud_warning_acknowledged: bool,
    pub error_message: Option<String>,
}

impl Default for SeatGrantModalState {
    fn default() -> Self {
        Self {
            open: false,
            label_edit: TextEdit::new(String::new()),
            provider_edit: TextEdit::new(String::new()),
            scope_search_edit: TextEdit::new(String::new()),
            selected_item_ids: Vec::new(),
            ttl_secs: 3_600,
            allow_proposals: false,
            include_attachments: false,
            access_mode: SeatAccessMode::UseOnly,
            preset: SeatExecutionPreset::RemoteCloudModel,
            cloud_warning_acknowledged: false,
            error_message: None,
        }
    }
}

impl SeatGrantModalState {
    /// Compute the mandatory plain-language cloud model warning via
    /// `arxiph_agent::cloud_model_warning_for_mode`. Returns `None` in `UseOnly` mode.
    #[must_use]
    pub fn current_cloud_warning(&self) -> Option<String> {
        let provider_raw = self.provider_edit.text.trim();
        let provider = (!provider_raw.is_empty()).then_some(provider_raw);
        let (placement, disclosure) = self.preset.to_privatebase_disclosure(provider_raw);
        cloud_model_warning_for_mode(self.access_mode, &placement, &disclosure, provider)
    }

    /// Whether the modal form is valid and ready to grant a seat.
    #[must_use]
    pub fn can_submit(&self) -> bool {
        let label_ok = !self.label_edit.text.trim().is_empty();
        let scope_ok = !self.selected_item_ids.is_empty();
        let cloud_ok = self.current_cloud_warning().is_none() || self.cloud_warning_acknowledged;
        label_ok && scope_ok && cloud_ok
    }

    /// Build the `GrantSeatRequest` from the current modal form values.
    #[must_use]
    pub fn build_request(&self) -> GrantSeatRequest {
        let provider_raw = self.provider_edit.text.trim();
        let provider_display_name = (!provider_raw.is_empty()).then(|| provider_raw.to_owned());
        let (placement, model_disclosure) = self.preset.to_privatebase_disclosure(provider_raw);
        GrantSeatRequest {
            label: self.label_edit.text.trim().to_owned(),
            scope: ArxiphSeatScope {
                item_ids: self.selected_item_ids.clone(),
                allow_proposals: self.allow_proposals,
                include_attachments: self.include_attachments,
            },
            expires_in_secs: self.ttl_secs,
            placement,
            model_disclosure,
            provider_display_name,
            access_mode: self.access_mode,
            cloud_warning_acknowledged: self.cloud_warning_acknowledged,
            max_reads_per_minute: Some(60),
            max_rows_per_read: Some(100),
        }
    }

    /// Reset transient form fields when closing or locking.
    pub fn reset(&mut self) {
        self.open = false;
        self.label_edit.replace_text(String::new());
        self.provider_edit.replace_text(String::new());
        self.scope_search_edit.replace_text(String::new());
        self.selected_item_ids.clear();
        self.ttl_secs = 3_600;
        self.allow_proposals = false;
        self.include_attachments = false;
        self.access_mode = SeatAccessMode::UseOnly;
        self.preset = SeatExecutionPreset::RemoteCloudModel;
        self.cloud_warning_acknowledged = false;
        self.error_message = None;
    }
}

impl fmt::Debug for SeatGrantModalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeatGrantModalState")
            .field("open", &self.open)
            .field("label", &self.label_edit.text)
            .field("selected_items", &self.selected_item_ids.len())
            .field("ttl_secs", &self.ttl_secs)
            .field("allow_proposals", &self.allow_proposals)
            .field("access_mode", &self.access_mode)
            .field("preset", &self.preset)
            .field(
                "cloud_warning_acknowledged",
                &self.cloud_warning_acknowledged,
            )
            .finish()
    }
}

/// Unified metadata-only row rendered in the Audit Trail `Table` (combining vault activity and
/// BP-48 agent seat events; strictly zero secrets).
#[derive(Debug, Clone)]
pub struct AuditRow {
    pub row_key: String,
    pub occurred_at_ms: u64,
    pub time_label: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub is_agent: bool,
}

/// Owned unlocked vault state.
///
/// Replaced wholesale and dropped immediately upon locking (`VaultSession::Locked(..)`),
/// triggering [`Drop`] to zeroize every in-memory secret buffer, editor, and decrypted item.
pub struct ZeroizingVaultState {
    drop_token: Arc<()>,
    pub vault_name: String,
    pub nav: NavSection,
    pub categories_collapsed: bool,
    pub folders_collapsed: bool,
    pub tags_collapsed: bool,
    pub security_collapsed: bool,
    pub items: Vec<VaultListEntry>,
    pub filtered_indices: Vec<usize>,
    pub list_rev: u64,
    pub item_cache: HashMap<ItemId, VaultItem>,
    pub selected_id: Option<ItemId>,
    pub selected_item: Option<VaultItem>,
    pub selected_password_strength: Option<arxiph_core::strength::StrengthScore>,
    pub detail_draft: DetailDraft,
    pub revealed_fields: HashSet<String>,
    pub folders: Vec<Folder>,
    pub tags: Vec<TagRecord>,
    pub search_edit: TextEdit,
    pub seats: Vec<SeatGrantSummary>,
    pub selected_seat_id: Option<String>,
    pub proposals: Vec<SeatProposalRecord>,
    pub seat_modal: SeatGrantModalState,
    pub last_invite: Option<GrantedSeatInvite>,
    pub audit_entries: Vec<AgentAuditEntry>,
    pub activity_events: Vec<ActivityEvent>,
    pub audit_rows: Vec<AuditRow>,
    pub audit_table: TableState,
    pub watchtower_summary: Option<WatchtowerSummary>,
    pub security_level: arxiph_crypto::SecurityLevel,
    pub security_level_blocked: Option<(arxiph_crypto::SecurityLevel, Vec<String>)>,
    pub totp_now_unix_secs: u64,
    pub toast_message: Option<String>,
    /// The current toast reports a failure (alert icon instead of the check mark).
    pub toast_is_error: bool,
    pub toast_until: Option<f64>,
    pub sync_summary: Option<VaultSyncSummary>,
    /// "Sync now" was pressed and the worker has not answered yet.
    pub sync_now_running: bool,
    /// A Virtual Device connect ("Retry") is running; the next sync summary ends it.
    pub vd_connecting: bool,
    /// Outcome of the last "Sync now": `Ok(unix secs)` when it finished, `Err(message)`.
    pub sync_now_result: Option<Result<u64, String>>,
    pub sync_inspector_text: Option<String>,
    /// The Sync attention box shows its raw technical detail (support disclosure).
    pub sync_attention_details_open: bool,
    /// The selected item exists but its key or payload is still syncing (reload on refresh).
    pub selected_pending_sync: Option<ItemId>,
    pub pending_device_invite: Option<SecretString>,
    /// Animated fountain-coded invite QR + phone back-channel status.
    pub invite_broadcast: Option<crate::invite_scan_state::InviteBroadcastView>,
    /// Settings > Sync & Devices **Scan Device Invite** progress (receiving side of the invite).
    pub settings_invite_scan: Option<crate::invite_scan_state::PhoneScanView>,
    /// A camera QR scanner can take invite scans (iOS, desktop with a camera); gates every
    /// Settings Scan button.
    pub camera_scanner: bool,
    pub lan_pairing_offer: Option<LanPairingOffer>,
    pub pending_lan_confirmations: Vec<PendingPairingConfirmation>,
    pub known_peers: Vec<KnownPeerRecord>,
    pub recovery_status: Option<RecoveryStatus>,
    pub recovery_devices: Vec<RecoveryDevice>,
    /// Every device name of the account (Private Base), read through
    /// [`arxiph_store::device_names`]; a device without a name shows its short id.
    pub device_names: arxiph_store::DeviceNames,
    /// "This device" name field on Sync & devices.
    pub device_name_edit: TextEdit,
    /// The field holds an edit the user has not saved; incoming names do not overwrite it.
    pub device_name_dirty: bool,
    pub recovery_factors: Vec<RecoveryFactorInfo>,
    pub recovery_kit_modal: RecoveryOnboardingState,
    pub passkey_enrolling: bool,
    pub key_gates: Vec<KeyGateSummary>,
    pub password_history: Vec<PasswordHistorySnapshot>,
    pub paired_ipc_clients: Vec<(Uuid, String)>,
    pub create_item_picker_open: bool,
    pub pending_qr_approval: Option<(String, [String; 4])>,
    pub pinned_attachment_refs: HashSet<String>,
    pub security_prompt: SecurityPromptModalState,
    pub views: crate::views_state::ViewsState,
    pub feature_views: crate::feature_views_state::FeatureViewsState,
    pub contacts: crate::contacts_state::ContactsViewState,
    /// Sidebar folder naming dialog, action menu and delete confirmation.
    pub folder_ui: crate::folders_state::FolderUiState,
}

impl ZeroizingVaultState {
    /// Construct a fresh unlocked workspace state with canonical 3-pane widths.
    #[must_use]
    pub fn new(vault_name: impl Into<String>) -> Self {
        Self {
            drop_token: Arc::new(()),
            vault_name: vault_name.into(),
            nav: NavSection::All,
            categories_collapsed: false,
            folders_collapsed: false,
            tags_collapsed: false,
            security_collapsed: false,
            items: Vec::new(),
            filtered_indices: Vec::new(),
            list_rev: 1,
            item_cache: HashMap::new(),
            selected_id: None,
            selected_item: None,
            selected_password_strength: None,
            detail_draft: DetailDraft::default(),
            revealed_fields: HashSet::new(),
            folders: Vec::new(),
            tags: Vec::new(),
            search_edit: TextEdit::new(String::new()),
            seats: Vec::new(),
            selected_seat_id: None,
            proposals: Vec::new(),
            seat_modal: SeatGrantModalState::default(),
            last_invite: None,
            audit_entries: Vec::new(),
            activity_events: Vec::new(),
            audit_rows: Vec::new(),
            audit_table: TableState::new().key("audit/table"),
            watchtower_summary: None,
            security_level: arxiph_crypto::SecurityLevel::default(),
            security_level_blocked: None,
            totp_now_unix_secs: SCENE_UNIX_SECS,
            toast_message: None,
            toast_is_error: false,
            toast_until: None,
            sync_summary: None,
            sync_now_running: false,
            vd_connecting: false,
            sync_now_result: None,
            sync_inspector_text: None,
            sync_attention_details_open: false,
            selected_pending_sync: None,
            pending_device_invite: None,
            invite_broadcast: None,
            settings_invite_scan: None,
            camera_scanner: crate::mobile_bridge::has_invite_scanner(),
            lan_pairing_offer: None,
            pending_lan_confirmations: Vec::new(),
            known_peers: Vec::new(),
            recovery_status: None,
            recovery_devices: Vec::new(),
            device_names: arxiph_store::DeviceNames::default(),
            device_name_edit: TextEdit::new(String::new()),
            device_name_dirty: false,
            recovery_factors: Vec::new(),
            recovery_kit_modal: RecoveryOnboardingState::default(),
            passkey_enrolling: false,
            key_gates: Vec::new(),
            password_history: Vec::new(),
            paired_ipc_clients: Vec::new(),
            create_item_picker_open: false,
            pending_qr_approval: None,
            pinned_attachment_refs: HashSet::new(),
            security_prompt: SecurityPromptModalState::default(),
            views: crate::views_state::ViewsState::default(),
            feature_views: crate::feature_views_state::FeatureViewsState::default(),
            contacts: crate::contacts_state::ContactsViewState::default(),
            folder_ui: crate::folders_state::FolderUiState::default(),
        }
    }

    /// Construct from a background worker [`UnlockedVaultSnapshot`].
    #[must_use]
    pub fn from_snapshot(snapshot: UnlockedVaultSnapshot) -> Self {
        let mut st = Self::new(snapshot.vault_name.clone());
        st.apply_snapshot(snapshot);
        st
    }

    /// Return a weak probe that becomes dead (`upgrade().is_none()`) the instant this
    /// `ZeroizingVaultState` is dropped on vault lock.
    #[must_use]
    pub fn drop_probe(&self) -> Weak<()> {
        Arc::downgrade(&self.drop_token)
    }

    /// Forget decrypted items whose stored version (`rev`, `updated_at_ms`) no longer matches the
    /// loaded list, so a remote edit is never shown stale. Returns the selected item when it
    /// changed and is not being edited (the caller reloads it); a selected item that no longer
    /// exists is deselected.
    pub fn drop_changed_cached_items(&mut self) -> Option<ItemId> {
        let versions: HashMap<ItemId, (u64, u64)> = self
            .items
            .iter()
            .map(|e| (e.metadata.id, (e.metadata.rev, e.metadata.updated_at_ms)))
            .collect();
        let version = |item: &VaultItem| (item.metadata.rev, item.metadata.updated_at_ms);
        self.item_cache
            .retain(|id, item| versions.get(id) == Some(&version(item)));
        if self.detail_draft.editing {
            return None;
        }
        let selected = self.selected_item.as_ref()?;
        let id = selected.metadata.id;
        match versions.get(&id) {
            Some(current) if *current == version(selected) => None,
            Some(_) => Some(id),
            None => {
                self.selected_item = None;
                if self.selected_id == Some(id) {
                    self.selected_id = None;
                }
                None
            }
        }
    }

    /// Take the account's device names; the "This device" field follows this device's name
    /// unless it holds an unsaved edit.
    pub fn set_device_names(&mut self, names: arxiph_store::DeviceNames) {
        if !self.device_name_dirty {
            let own = names.own_name().unwrap_or_default();
            if self.device_name_edit.text != own {
                self.device_name_edit.replace_text(own.to_owned());
            }
        }
        self.device_names = names;
    }

    /// Display label for `device_hex`: name first, short id second.
    #[must_use]
    pub fn device_label(&self, device_hex: &str) -> arxiph_store::DeviceLabel {
        self.device_names.label_for(device_hex)
    }

    /// Apply a freshly loaded snapshot from the background worker and rebuild filtered indices.
    pub fn apply_snapshot(&mut self, snapshot: UnlockedVaultSnapshot) {
        self.vault_name = snapshot.vault_name;
        self.items = snapshot
            .items
            .into_iter()
            .map(VaultListEntry::from_metadata)
            .collect();
        self.folders = snapshot.folders;
        self.tags = snapshot.tags;
        self.seats = snapshot.seats;
        self.proposals = snapshot.proposals;
        self.audit_entries = snapshot.audit_entries;
        self.activity_events = snapshot.activity_events;
        self.watchtower_summary = snapshot.watchtower_summary;
        self.security_level = snapshot.security_level;
        self.feature_views.watchtower.quantum_exposure = snapshot.quantum_exposure;
        if snapshot.sync_summary.is_some() {
            self.sync_summary = snapshot.sync_summary;
        }
        self.set_device_names(snapshot.device_names);
        if snapshot.now_unix_secs > 0 {
            self.totp_now_unix_secs = snapshot.now_unix_secs;
        }
        self.rebuild_audit_rows();
        self.recompute_filtered();
    }

    /// Recompute cached `zxcvbn` password strength score whenever `selected_item` changes so
    /// `views/detail.rs` never runs synchronous `zxcvbn` inside `view()`.
    pub fn refresh_selected_strength(&mut self) {
        self.selected_password_strength = self.selected_item.as_ref().and_then(|item| {
            if let ItemContent::Login(login) = &item.payload.content
                && let Some(password) = &login.password
            {
                let user_inputs: Vec<&str> = login
                    .username
                    .as_deref()
                    .into_iter()
                    .chain(std::iter::once(item.metadata.title.as_str()))
                    .collect();
                Some(
                    arxiph_core::strength::estimate_password_strength(password, &user_inputs).score,
                )
            } else {
                None
            }
        });
    }

    /// Recompute `filtered_indices` from active `nav` and `search_edit.text` and bump `list_rev`.
    pub fn recompute_filtered(&mut self) {
        let needle = self.search_edit.text.trim().to_ascii_lowercase();
        let active_tag_name: Option<String> = match &self.nav {
            NavSection::Tag(tag_id) => self
                .tags
                .iter()
                .find(|t| t.id == *tag_id)
                .map(|t| t.name.clone()),
            _ => None,
        };
        let active_shared_vault_id: Option<VaultId> = match &self.nav {
            NavSection::SharedVault(vid) => VaultId::parse_str(vid).ok(),
            _ => None,
        };

        self.filtered_indices.clear();
        for (idx, entry) in self.items.iter().enumerate() {
            let meta = &entry.metadata;
            let matches_nav = match &self.nav {
                NavSection::All => !meta.is_deleted(),
                NavSection::Favorites => !meta.is_deleted() && meta.favorite,
                NavSection::Trash => meta.is_deleted(),
                NavSection::ItemType(kind) => !meta.is_deleted() && meta.item_type == *kind,
                NavSection::Folder(fid) => !meta.is_deleted() && meta.folder_id == Some(*fid),
                NavSection::Tag(_) => {
                    !meta.is_deleted()
                        && active_tag_name
                            .as_deref()
                            .is_some_and(|tn| meta.tags.iter().any(|t| t == tn))
                }
                NavSection::SharedVault(vid) => {
                    !meta.is_deleted()
                        && active_shared_vault_id.map_or_else(
                            || meta.vault_id.to_string() == *vid,
                            |parsed| meta.vault_id == parsed,
                        )
                }
                NavSection::AgentSeats
                | NavSection::AuditTrail
                | NavSection::Sends
                | NavSection::Requests
                | NavSection::Watchtower
                | NavSection::SharedVaults
                | NavSection::Contacts
                | NavSection::ContactsInbox
                | NavSection::ImportExport
                | NavSection::Passkeys
                | NavSection::Generator
                | NavSection::Settings
                | NavSection::TravelMode
                | NavSection::EmergencyAccess => false,
            };
            if !matches_nav {
                continue;
            }
            if !needle.is_empty() && !entry.search_haystack.contains(&needle) {
                continue;
            }
            self.filtered_indices.push(idx);
        }
        self.list_rev = self.list_rev.wrapping_add(1);
    }

    /// Rebuild unified metadata-only `audit_rows` sorted newest-first.
    pub fn rebuild_audit_rows(&mut self) {
        let mut rows = Vec::with_capacity(self.audit_entries.len() + self.activity_events.len());
        for (idx, entry) in self.audit_entries.iter().enumerate() {
            rows.push(AuditRow {
                row_key: format!("audit/agent/{}/{idx}", entry.grant_id),
                occurred_at_ms: entry.occurred_at_ms,
                time_label: format_relative_timestamp(
                    entry.occurred_at_ms,
                    self.totp_now_unix_secs * 1_000,
                ),
                actor: format!("Agent: {}", entry.label),
                action: entry.action.clone(),
                target: entry.target_summary.clone(),
                is_agent: true,
            });
        }
        for ev in &self.activity_events {
            rows.push(AuditRow {
                row_key: format!("audit/activity/{}", ev.id),
                occurred_at_ms: ev.occurred_at_ms,
                time_label: format_relative_timestamp(
                    ev.occurred_at_ms,
                    self.totp_now_unix_secs * 1_000,
                ),
                actor: format!(
                    "Device {}",
                    ev.actor_device_id.chars().take(12).collect::<String>()
                ),
                action: activity_action_label(ev.action).to_owned(),
                target: ev.item_id.map_or_else(
                    || "Vault".to_owned(),
                    |id| {
                        format!(
                            "Item {}",
                            id.to_string().chars().take(8).collect::<String>()
                        )
                    },
                ),
                is_agent: matches!(
                    ev.action,
                    ActivityAction::AgentSeatRead | ActivityAction::AgentSeatProposal
                ),
            });
        }
        rows.sort_by_key(|a| std::cmp::Reverse(a.occurred_at_ms));
        self.audit_rows = rows;
    }

    /// Count active (non-trashed) items across the vault.
    #[must_use]
    pub fn active_item_count(&self) -> usize {
        self.items
            .iter()
            .filter(|e| !e.metadata.is_deleted())
            .count()
    }

    /// Count favorite active items.
    #[must_use]
    pub fn favorite_count(&self) -> usize {
        self.items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.favorite)
            .count()
    }

    /// Count trashed items.
    #[must_use]
    pub fn trash_count(&self) -> usize {
        self.items
            .iter()
            .filter(|e| e.metadata.is_deleted())
            .count()
    }

    /// Count active items of a specific [`ItemType`].
    #[must_use]
    pub fn count_by_type(&self, kind: ItemType) -> usize {
        self.items
            .iter()
            .filter(|e| !e.metadata.is_deleted() && e.metadata.item_type == kind)
            .count()
    }

    /// Set a short-lived polite status toast message.
    pub fn set_toast(&mut self, msg: impl Into<String>, now: f64, tx: &mut Tx) {
        self.show_toast(msg.into(), false, now, tx);
    }

    /// Show a transient error toast (alert icon, assertive announcement).
    pub fn set_error_toast(&mut self, msg: impl Into<String>, now: f64, tx: &mut Tx) {
        self.show_toast(msg.into(), true, now, tx);
    }

    fn show_toast(&mut self, text: String, is_error: bool, now: f64, tx: &mut Tx) {
        // Longer messages stay up long enough to read (3 s, +1 s per 40 chars, max 8 s).
        let secs = (3.0 + text.chars().count() as f64 / 40.0).min(8.0);
        tx.announce(
            text.clone(),
            if is_error {
                LiveRegion::Assertive
            } else {
                LiveRegion::Polite
            },
        );
        self.toast_message = Some(text);
        self.toast_is_error = is_error;
        self.toast_until = Some(now + secs);
        tx.wake_after(Duration::from_secs_f64(secs));
    }
}

impl Drop for ZeroizingVaultState {
    fn drop(&mut self) {
        self.detail_draft.clear_and_zeroize();
        self.search_edit.replace_text(String::new());
        self.selected_item = None;
        self.selected_id = None;
        self.item_cache.clear();
        self.revealed_fields.clear();
        self.items.clear();
        self.filtered_indices.clear();
        self.seats.clear();
        self.proposals.clear();
        self.seat_modal.reset();
        self.last_invite = None;
        self.audit_entries.clear();
        self.activity_events.clear();
        self.audit_rows.clear();
        self.toast_message = None;
        self.sync_summary = None;
        self.sync_inspector_text = None;
        self.pending_device_invite = None;
        self.invite_broadcast = None;
        self.settings_invite_scan = None;
        self.lan_pairing_offer = None;
        self.pending_lan_confirmations.clear();
        self.known_peers.clear();
        self.recovery_status = None;
        self.recovery_devices.clear();
        self.device_names = arxiph_store::DeviceNames::default();
        self.device_name_edit.replace_text(String::new());
        self.device_name_dirty = false;
        self.recovery_factors.clear();
        self.recovery_kit_modal.clear_and_close();
        self.passkey_enrolling = false;
        self.key_gates.clear();
        self.password_history.clear();
        self.paired_ipc_clients.clear();
        self.create_item_picker_open = false;
        self.pending_qr_approval = None;
        self.pinned_attachment_refs.clear();
        self.security_prompt.clear_and_close();
        self.views.clear_and_zeroize();
        self.feature_views.clear_and_zeroize();
        self.contacts.clear_and_zeroize();
    }
}

impl fmt::Debug for ZeroizingVaultState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingVaultState")
            .field("vault_name", &self.vault_name)
            .field("nav", &self.nav)
            .field("items_len", &self.items.len())
            .field("filtered_len", &self.filtered_indices.len())
            .field("selected_id", &self.selected_id)
            .field("selected_item", &self.selected_item)
            .field("detail_draft", &self.detail_draft)
            .field("seats_len", &self.seats.len())
            .field("audit_rows_len", &self.audit_rows.len())
            .field("last_invite", &self.last_invite.as_ref().map(|_| REDACTED))
            .field("views", &self.views)
            .field("feature_views", &self.feature_views)
            .field("contacts", &self.contacts)
            .finish()
    }
}

/// Top-level vault session state machine: strictly [`Onboarding`](Self::Onboarding),
/// [`Locked`](Self::Locked), or [`Unlocked`](Self::Unlocked).
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum VaultSession {
    Onboarding(Box<OnboardingState>),
    Locked(LockedState),
    Unlocked(Box<ZeroizingVaultState>),
}

impl VaultSession {
    /// Returns `true` when the guided first-run onboarding flow is active.
    #[must_use]
    pub const fn is_onboarding(&self) -> bool {
        matches!(self, Self::Onboarding(_))
    }

    /// Returns `true` when the vault is currently locked.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        matches!(self, Self::Locked(_))
    }

    /// Returns `true` when the vault is currently unlocked in the workspace.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked(_))
    }
}

/// Single owned Rune application state for Arxiph.
pub struct AppState {
    pub theme: KitTheme,
    pub theme_preference: ThemePreference,
    pub theme_override: Option<ThemeOverride>,
    pub settings_section: SettingsSection,
    pub client_config: PrivateBaseClientConfig,
    pub vault_name: String,
    pub sidebar_pane: PaneState,
    pub detail_pane: PaneState,
    pub onboarding_stage: OnboardingStage,
    pub session: VaultSession,
    pub worker: Option<VaultWorkerHandle>,
    pub inbox: WorkerInbox,
    pub search_latest: Latest<Vec<usize>>,
    pub clock: f64,
    pub desktop: crate::desktop_state::DesktopState,
    pub responsive: crate::responsive_state::ResponsiveState,
    biometric_available: bool,
    biometric_label: String,
    keystore_status: KeystoreBackendStatus,
    /// A device PIN is enrolled and not disabled by wrong attempts (lock screen offers it).
    pub pin_unlock_available: bool,
    /// First sync of a freshly joined device (`None` once finished or on other devices).
    pub first_sync: Option<FirstSyncUi>,
    /// A biometric (Face ID / Touch ID) unlock gate is enrolled on the open vault. Reset while the
    /// vault is suspended; the worker republishes it after every vault open.
    pub biometric_unlock_enrolled: bool,
    /// A Passkey PRF (hardware security key) unlock gate is enrolled on the open vault (derived
    /// from stored vault metadata via `list_key_gates`, never by probing hardware).
    pub passkey_unlock_enrolled: bool,
    /// One-shot arm for the automatic biometric prompt: set at launch and whenever the mobile
    /// host suspends the vault (app backgrounded), consumed by the first prompt it triggers, so a
    /// cancelled prompt never loops and launch + foreground never prompt twice.
    pub auto_biometric_armed: bool,
    /// Security-key unlock attempt the worker is running for the lock screen, if any. Only this
    /// attempt's failure may reach the lock screen; results of superseded attempts are dropped.
    pub passkey_attempt: Option<PasskeyAttempt>,
    /// Id source for [`PasskeyAttempt::id`] (ids start at 1; the worker bridge starts at 0).
    pub next_passkey_attempt_id: u64,
    /// `AppSpec::poll` clock of the last automatic sync-status refresh while the Sync & Devices
    /// panel is visible (`None` while hidden so re-entry refreshes immediately).
    pub sync_status_polled_at: Option<f64>,
    /// User explicitly paused Private Base sync via the Pause Sync control (persisted in
    /// `settings.json`, default `false`).
    pub sync_paused: bool,
    /// Where the user was when the vault locked; the next unlock of the same vault puts them
    /// back (memory only, see [`crate::resume_state`]).
    pub resume: Option<crate::resume_state::ResumePoint>,
}

/// One security-key unlock ceremony started from the lock screen ([`AppState::passkey_attempt`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeyAttempt {
    /// Id the worker echoes back in `WorkerEvent::PasskeyUnlockFailed`.
    pub id: u64,
    /// Started by the user (button press, or engaged with by entering the PIN / picking an
    /// account), rather than by desktop Auto Unlock.
    pub user_initiated: bool,
    /// The user left the ceremony ("Use master password instead" or closing the key dialog); it
    /// may still unlock on a touch, but its failure is no longer reported.
    pub abandoned: bool,
}

impl PasskeyAttempt {
    /// Whether a failure of this attempt is shown on the lock screen.
    #[must_use]
    pub const fn reports_failure(&self) -> bool {
        self.user_initiated && !self.abandoned
    }
}

/// Automatic Sync & Devices status refresh interval while the panel is visible.
pub const SYNC_STATUS_POLL_SECS: f64 = 4.0;

/// Wake key for the Sync & Devices status refresh timer.
pub const SYNC_STATUS_WAKE_KEY: rune::WakeKey = rune::WakeKey::new(0x4250_5359_4E43_0001);

/// Wake key for the joined device's first-sync timeout.
pub const FIRST_SYNC_WAKE_KEY: rune::WakeKey = rune::WakeKey::new(0x4250_4653_594E_0001);

/// First sync of a freshly joined device, as shown on screen.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FirstSyncUi {
    /// Latest progress sample from the worker.
    pub progress: arxiph_store::FirstSyncProgress,
    /// Clock time of the first sample (the timeout counts from here).
    pub started_at: f64,
    /// The owner chose "Continue anyway" on the first-sync screen.
    pub dismissed: bool,
    /// The wait passed [`crate::onboarding_state::FIRST_SYNC_TIMEOUT_SECS`] (latched by `poll`
    /// so the screen rebuilds with the "Continue Anyway" path).
    pub timeout_reached: bool,
}

impl FirstSyncUi {
    /// `true` while the unlocked vault should show the first-sync screen instead of the list.
    #[must_use]
    pub fn gates_workspace(&self) -> bool {
        !self.dismissed && !self.progress.caught_up && self.progress.known_peers > 0
    }

    /// `true` once the first-sync wait passed the timeout.
    #[must_use]
    pub fn timed_out(&self, now: f64) -> bool {
        self.timeout_reached
            || now - self.started_at >= crate::onboarding_state::FIRST_SYNC_TIMEOUT_SECS
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new_locked("Personal Vault")
    }
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("vault_name", &self.vault_name)
            .field("client_config", &self.client_config)
            .field("theme_preference", &self.theme_preference)
            .field("theme_override", &self.theme_override)
            .field("settings_section", &self.settings_section)
            .field("onboarding_stage", &self.onboarding_stage)
            .field("session", &self.session)
            .field("desktop", &self.desktop)
            .field("responsive", &self.responsive)
            .field("has_worker", &self.worker.is_some())
            .field("clock", &self.clock)
            .finish()
    }
}

impl AppState {
    /// Construct a fresh locked `AppState` (zero background threads spawned until attached).
    #[must_use]
    pub fn new_locked(vault_name: impl Into<String>) -> Self {
        let name = vault_name.into();
        Self {
            theme: app_kit_theme(),
            theme_preference: ThemePreference::System,
            theme_override: None,
            settings_section: SettingsSection::Appearance,
            client_config: PrivateBaseClientConfig::default(),
            vault_name: name,
            sidebar_pane: PaneState::new(metrics::SIDEBAR_W)
                .range(metrics::SIDEBAR_MIN_W, metrics::SIDEBAR_MAX_W),
            detail_pane: PaneState::new(460.0).range(320.0, 720.0),
            onboarding_stage: OnboardingStage::Complete,
            session: VaultSession::Locked(LockedState::default()),
            worker: None,
            inbox: WorkerInbox::new(),
            search_latest: Latest::default(),
            clock: 0.0,
            desktop: crate::desktop_state::DesktopState::default(),
            responsive: crate::responsive_state::ResponsiveState::default(),
            biometric_available: true,
            biometric_label: default_platform_biometric_label(),
            keystore_status: KeystoreBackendStatus::NativeHardware,
            pin_unlock_available: false,
            first_sync: None,
            biometric_unlock_enrolled: false,
            passkey_unlock_enrolled: false,
            auto_biometric_armed: true,
            passkey_attempt: None,
            next_passkey_attempt_id: 0,
            sync_status_polled_at: None,
            sync_paused: false,
            resume: None,
        }
    }

    /// Construct an unlocked `AppState` directly from a [`ZeroizingVaultState`] (used by scenes
    /// and headless unit tests).
    #[must_use]
    pub fn new_unlocked(state: ZeroizingVaultState) -> Self {
        let vault_name = state.vault_name.clone();
        Self {
            theme: app_kit_theme(),
            theme_preference: ThemePreference::System,
            theme_override: None,
            settings_section: SettingsSection::Appearance,
            client_config: PrivateBaseClientConfig::default(),
            vault_name,
            sidebar_pane: PaneState::new(metrics::SIDEBAR_W)
                .range(metrics::SIDEBAR_MIN_W, metrics::SIDEBAR_MAX_W),
            detail_pane: PaneState::new(460.0).range(320.0, 720.0),
            onboarding_stage: OnboardingStage::Complete,
            session: VaultSession::Unlocked(Box::new(state)),
            worker: None,
            inbox: WorkerInbox::new(),
            search_latest: Latest::default(),
            clock: 0.0,
            desktop: crate::desktop_state::DesktopState::default(),
            responsive: crate::responsive_state::ResponsiveState::default(),
            biometric_available: true,
            biometric_label: default_platform_biometric_label(),
            keystore_status: KeystoreBackendStatus::NativeHardware,
            pin_unlock_available: false,
            first_sync: None,
            biometric_unlock_enrolled: false,
            passkey_unlock_enrolled: false,
            auto_biometric_armed: true,
            passkey_attempt: None,
            next_passkey_attempt_id: 0,
            sync_status_polled_at: None,
            sync_paused: false,
            resume: None,
        }
    }

    /// Override the client-side Private Base project configuration (app ID, publishable key,
    /// region, environment, auth issuer).
    #[must_use]
    pub fn with_client_config(mut self, config: PrivateBaseClientConfig) -> Self {
        self.client_config = config;
        self
    }

    /// Attach a spawned background [`VaultWorkerHandle`] (keeping all I/O off the UI thread).
    pub fn attach_worker(&mut self, handle: VaultWorkerHandle) {
        self.inbox = handle.inbox().clone();
        self.worker = Some(handle);
    }

    /// Attach the Rune `Waker` from `AppSpec::setup` to both the worker inbox and `Latest` slot.
    pub fn attach_waker(&mut self, waker: Waker) {
        self.inbox.set_waker(waker.clone());
        self.search_latest.set_waker(waker);
    }

    /// Current Appearance preference (`ThemePreference::System` default per Owner Ruling #5).
    #[must_use]
    pub const fn theme_preference(&self) -> ThemePreference {
        self.theme_preference
    }

    /// Update Appearance preference (`System` follows OS polarity; `Dark`/`Light` forces polarity
    /// while preserving OS Increased Contrast).
    pub fn set_theme_preference(&mut self, pref: ThemePreference, _tx: &mut Tx) {
        self.theme_preference = pref;
        self.theme_override = None;
        self.theme = app_kit_theme_for_preference(pref);
    }

    /// Active Settings sub-section.
    #[must_use]
    pub const fn settings_section(&self) -> SettingsSection {
        self.settings_section
    }

    /// Switch Settings sub-section (navigating to `NavSection::Settings` if unlocked).
    pub fn set_settings_section(&mut self, section: SettingsSection) {
        self.settings_section = section;
        if let Some(unlocked) = self.unlocked()
            && !matches!(unlocked.nav, NavSection::Settings)
        {
            self.select_nav(NavSection::Settings);
        }
    }

    /// Force an explicit theme polarity and Increased Contrast mode (used by `--scene` fixtures).
    pub fn set_theme_override(&mut self, ov: Option<ThemeOverride>) {
        self.theme_override = ov;
        self.theme = match ov {
            Some(forced) => {
                self.theme_preference = if forced.dark {
                    ThemePreference::Dark
                } else {
                    ThemePreference::Light
                };
                app_kit_theme_override(forced)
            }
            None => app_kit_theme_for_preference(self.theme_preference),
        };
    }

    /// Borrow [`OnboardingState`] if guided onboarding is active.
    #[must_use]
    pub fn onboarding(&self) -> Option<&OnboardingState> {
        match &self.session {
            VaultSession::Onboarding(ob) => Some(ob),
            VaultSession::Locked(_) | VaultSession::Unlocked(_) => None,
        }
    }

    /// Mutably borrow [`OnboardingState`] if guided onboarding is active.
    pub fn onboarding_mut(&mut self) -> Option<&mut OnboardingState> {
        match &mut self.session {
            VaultSession::Onboarding(ob) => Some(ob),
            VaultSession::Locked(_) | VaultSession::Unlocked(_) => None,
        }
    }

    /// Enter fresh guided onboarding at Step 1 (Welcome), clearing any active session.
    pub fn enter_onboarding_fresh(&mut self) {
        self.onboarding_stage = OnboardingStage::NotStarted;
        let ob = OnboardingState::new_welcome(
            self.biometric_available,
            self.biometric_label.clone(),
            ctap_prompt::is_passkey_prf_supported_on_platform(),
            self.keystore_status,
        );
        self.session = VaultSession::Onboarding(Box::new(ob));
    }

    /// Lock the UI on the mandatory master-password step for a vault that already holds an
    /// account but has no unlock method (joined device or legacy keystore-only vault). The
    /// workspace stays unreachable until the worker reports the password was configured.
    pub fn enter_master_password_required(&mut self) {
        self.onboarding_stage = OnboardingStage::MasterPasswordRequired;
        if let Some(ob) = self.onboarding_mut() {
            ob.step = OnboardingStep::MasterPassword;
            ob.joined_existing_account = true;
            ob.password_required_only = true;
            ob.master_password_set = false;
            ob.creating_vault = false;
            ob.join_request_pending = false;
            ob.error_message = None;
            ob.status_message = None;
            ob.create_password_anyway = false;
            self.refresh_join_password_mode(self.clock);
            return;
        }
        let ob = OnboardingState::require_master_password(
            self.biometric_available,
            self.biometric_label.clone(),
            ctap_prompt::is_passkey_prf_supported_on_platform(),
            self.keystore_status,
        );
        self.session = VaultSession::Onboarding(Box::new(ob));
        self.refresh_join_password_mode(self.clock);
    }

    /// Recompute what a joined device's mandatory password step asks for (wait for first sync,
    /// enter the account password, or create one). Returns `true` when it changed.
    pub fn refresh_join_password_mode(&mut self, now: f64) -> bool {
        let first_sync = self.first_sync.clone();
        let Some(ob) = self.onboarding_mut() else {
            return false;
        };
        if !ob.password_required_only || ob.master_password_set {
            return false;
        }
        let waited = first_sync.as_ref().map_or(0.0, |f| now - f.started_at);
        let mut changed = false;
        if let Some(f) = first_sync.as_ref() {
            let items = f.progress.items_ready + f.progress.items_syncing;
            if ob.first_sync_items != items
                || ob.first_sync_connected != f.progress.any_peer_connected
            {
                ob.first_sync_items = items;
                ob.first_sync_connected = f.progress.any_peer_connected;
                changed = true;
            }
        }
        let mode = crate::onboarding_state::decide_join_password_mode(
            first_sync.as_ref().map(|f| &f.progress),
            waited,
            ob.create_password_anyway,
        );
        ob.apply_join_password_mode(mode) || changed
    }
    ///
    /// On Step 4 (Recovery Kit), Back is strictly disabled once the vault has been created or the
    /// kit has been generated.
    pub fn onboarding_go_back(&mut self, tx: &mut Tx) {
        let mut cancel_qr = false;
        if let Some(ob) = self.onboarding_mut() {
            if !ob.can_go_back() {
                return;
            }
            ob.error_message = None;
            ob.status_message = None;
            match ob.step {
                OnboardingStep::ChoosePath => {
                    ob.step = OnboardingStep::Welcome;
                }
                OnboardingStep::JoinDevice => {
                    ob.qr_request_uri = None;
                    ob.qr_sas_words = None;
                    ob.join_request_pending = false;
                    ob.scan.reset();
                    ob.scan.wipe();
                    ob.scan.show_device_code = false;
                    ob.step = OnboardingStep::ChoosePath;
                    cancel_qr = true;
                }
                OnboardingStep::MasterPassword => {
                    ob.wipe_password_buffers();
                    ob.step = OnboardingStep::ChoosePath;
                }
                OnboardingStep::RecoveryKit => {
                    // Only reachable when `!ob.vault_created && ob.recovery_artifact.is_none()`.
                    ob.step = OnboardingStep::MasterPassword;
                }
                OnboardingStep::Welcome
                | OnboardingStep::Biometrics
                | OnboardingStep::Handle
                | OnboardingStep::Import => {}
            }
        }
        if cancel_qr && let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::CancelQrRecoveryRequest);
            let _ = worker.send(WorkerCommand::InviteScanCancel);
        }
        tx.announce("Returned to previous onboarding step", LiveRegion::Polite);
    }

    /// Enter Step 2b (Join from another device). Starts nothing on the network: the owner picks
    /// Scan invite, Paste invite code, or Show this device's code.
    pub fn enter_onboarding_join(&mut self, tx: &mut Tx) {
        if let Some(ob) = self.onboarding_mut() {
            ob.step = OnboardingStep::JoinDevice;
            ob.error_message = None;
            ob.status_message = None;
            ob.scan.reset();
            ob.scan.show_device_code = false;
            tx.announce("Join from another device", LiveRegion::Polite);
        }
    }

    /// Step 2b primary action: open the native camera scanner.
    pub fn start_invite_scan(&mut self, tx: &mut Tx) {
        let opened = crate::mobile_bridge::open_native_scanner_for_invite();
        if let Some(ob) = self.onboarding_mut() {
            ob.error_message = None;
            if opened {
                ob.scan.reset();
                ob.scan.phase = crate::invite_scan_state::PhoneScanPhase::Scanning;
                tx.announce(
                    "Camera open. Point it at the moving QR code.",
                    LiveRegion::Polite,
                );
            } else {
                ob.error_message = Some(
                    "This device has no camera scanner. Paste the invite code instead.".to_owned(),
                );
            }
        }
    }

    /// Settings > Sync & Devices **Scan Device Invite** / **Scan LAN Pairing QR**: start a fresh
    /// worker scan targeting `join_path` (this device's single default vault path via
    /// [`crate::resolve_mobile_vault_path`], with no file dialog), then open the camera scanner
    /// directly. Payloads go through the same `InviteScanSubmit` validation, 4-word SAS / 6-digit
    /// code, and join pipeline as onboarding.
    pub fn begin_settings_invite_scan(&mut self, join_path: std::path::PathBuf, tx: &mut Tx) {
        let Some(worker) = &self.worker else {
            return;
        };
        let _ = worker.send(WorkerCommand::InviteScanBegin { join_path });
        let opened = crate::mobile_bridge::open_native_scanner_for_invite();
        if !opened {
            let _ = worker.send(WorkerCommand::InviteScanCancel);
        }
        let now = self.clock;
        if let Some(unlocked) = self.unlocked_mut() {
            if opened {
                let mut view = crate::invite_scan_state::PhoneScanView::default();
                view.phase = crate::invite_scan_state::PhoneScanPhase::Scanning;
                unlocked.settings_invite_scan = Some(view);
                tx.announce(
                    "Camera open. Point it at the device invite QR.",
                    LiveRegion::Polite,
                );
            } else {
                unlocked.settings_invite_scan = None;
                unlocked.set_error_toast(
                    "This device has no camera scanner. Use Join with Clipboard Invite instead.",
                    now,
                    tx,
                );
            }
        }
    }

    /// **Join with Clipboard Invite** / **Join with Clipboard Code**: join at `join_path` (this
    /// device's single default vault path) from pasted `code` through the same `InviteScanSubmit`
    /// pipeline as onboarding. Accepts either a device invite (`Copy Invite` token or
    /// `privatebase-pair://` URI) or a Wi-Fi (LAN) pairing code (`privatebase-lan-pair://`),
    /// showing progress, 6-digit confirmation code, or any refusal/error in the Settings scan card.
    pub fn join_settings_with_code(
        &mut self,
        join_path: std::path::PathBuf,
        code: String,
        tx: &mut Tx,
    ) {
        let Some(worker) = &self.worker else {
            return;
        };
        let is_lan = code.starts_with(arxiph_core::contact_qr::LAN_PAIR_PREFIX);
        let _ = worker.send(WorkerCommand::InviteScanBegin { join_path });
        let _ = worker.send(WorkerCommand::InviteScanSubmit {
            payload: arxiph_crypto::secret::secret_bytes(code.into_bytes()),
            pasted: true,
        });
        if let Some(unlocked) = self.unlocked_mut() {
            let mut view = crate::invite_scan_state::PhoneScanView::default();
            view.phase = crate::invite_scan_state::PhoneScanPhase::Joining;
            unlocked.settings_invite_scan = Some(view);
        }
        tx.announce(
            if is_lan {
                "Contacting your other device over Wi-Fi"
            } else {
                "Joining Private Base account via invite"
            },
            LiveRegion::Polite,
        );
    }

    /// Cancel (or dismiss the result of) a Settings device-invite scan.
    pub fn cancel_settings_invite_scan(&mut self, tx: &mut Tx) {
        let active = self
            .unlocked_mut()
            .and_then(|u| u.settings_invite_scan.take());
        if let Some(view) = active
            && !matches!(
                view.phase,
                crate::invite_scan_state::PhoneScanPhase::Failed(_)
            )
            && let Some(worker) = &self.worker
        {
            let _ = worker.send(WorkerCommand::InviteScanCancel);
            tx.announce("Scan cancelled", LiveRegion::Polite);
        }
    }

    /// Abandon the current scan / SAS wait and return to the Step 2b chooser.
    pub fn cancel_invite_scan(&mut self, tx: &mut Tx) {
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::InviteScanCancel);
        }
        if let Some(ob) = self.onboarding_mut() {
            ob.scan.reset();
        }
        tx.announce("Scan cancelled", LiveRegion::Polite);
    }

    /// Step 2b fallback: join with a pasted invite code (desktop **Copy Invite** output, a
    /// `privatebase-pair://` URI, or any other form the scanner accepts).
    pub fn submit_pasted_invite(&mut self, tx: &mut Tx) {
        let Some(ob) = self.onboarding_mut() else {
            return;
        };
        let text = ob.scan.paste_edit.text.trim().to_owned();
        if text.is_empty() {
            ob.error_message =
                Some("Paste the invite code from your other device first.".to_owned());
            tx.announce("Invite code required", LiveRegion::Assertive);
            return;
        }
        ob.scan.wipe();
        ob.error_message = None;
        ob.scan.reset();
        ob.scan.phase = crate::invite_scan_state::PhoneScanPhase::Joining;
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::InviteScanSubmit {
                payload: arxiph_crypto::secret::secret_bytes(text.into_bytes()),
                pasted: true,
            });
            tx.announce("Checking invite code", LiveRegion::Polite);
        }
    }

    /// Step 2b secondary path: show this device's own approval QR for an unlocked device to
    /// approve (zero-secret device-approval recovery).
    pub fn start_onboarding_join(&mut self, tx: &mut Tx) {
        if let Some(ob) = self.onboarding_mut() {
            ob.step = OnboardingStep::JoinDevice;
            ob.error_message = None;
            ob.status_message = None;
            ob.join_request_pending = true;
            ob.scan.show_device_code = true;
        } else {
            return;
        }
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::StartQrRecoveryRequest);
            tx.announce("Generating device approval QR code", LiveRegion::Polite);
        } else if let Some(ob) = self.onboarding_mut() {
            // Standalone/headless preview without a live worker.
            ob.join_request_pending = false;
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
            tx.announce("Device approval QR code ready", LiveRegion::Polite);
        }
    }

    /// Submit Step 3 (Master password): validate non-empty matching passwords, wipe UI editors,
    /// configure the vault on the background worker, and advance into mandatory Step 4 (Recovery Kit).
    pub fn submit_onboarding_master_password(&mut self, tx: &mut Tx) {
        let password = {
            let Some(ob) = self.onboarding_mut() else {
                return;
            };
            if ob.step != OnboardingStep::MasterPassword || ob.creating_vault {
                return;
            }
            let pw = ob.password_edit.text.as_str();
            let confirm = ob.confirm_password_edit.text.as_str();
            if pw.is_empty() {
                ob.error_message = Some("Enter a master password to create your vault.".to_owned());
                tx.announce("Master password required", LiveRegion::Assertive);
                return;
            }
            // Entering the account's existing master password needs no confirmation field.
            let entering_shared = ob.password_required_only && ob.account_password_shared;
            if !entering_shared && pw != confirm {
                ob.error_message =
                    Some("Master passwords do not match. Re-enter both fields.".to_owned());
                tx.announce("Master passwords do not match", LiveRegion::Assertive);
                return;
            }
            let secret = secret_string(std::mem::take(&mut ob.password_edit.text));
            ob.wipe_password_buffers();
            ob.error_message = None;
            ob.creating_vault = true;
            secret
        };

        // A joined/legacy vault only needs its master password; a new vault continues to the
        // mandatory Recovery Kit step.
        if self.onboarding_stage != OnboardingStage::MasterPasswordRequired {
            self.onboarding_stage = OnboardingStage::RecoveryKitPending;
        }
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::UnlockPassword {
                password,
                configure_if_unset: true,
            });
            tx.announce("Creating encrypted vault", LiveRegion::Polite);
        } else {
            let vault_name = self.vault_name.clone();
            if let Some(ob) = self.onboarding_mut() {
                ob.creating_vault = false;
                ob.vault_created = true;
                ob.pending_vault = Some(Box::new(ZeroizingVaultState::new(vault_name)));
                ob.recovery_artifact = Some(demo_recovery_kit_artifact());
                ob.step = OnboardingStep::RecoveryKit;
                tx.instant();
                tx.announce(
                    "Vault created. Save and confirm your Recovery Kit to continue.",
                    LiveRegion::Polite,
                );
            }
        }
    }

    /// Submit Step 4 (Mandatory Recovery Kit 3-word confirmation).
    pub fn submit_onboarding_recovery_confirm(&mut self, tx: &mut Tx) {
        let answers = {
            let Some(ob) = self.onboarding_mut() else {
                return;
            };
            if ob.step != OnboardingStep::RecoveryKit || ob.confirming_kit {
                return;
            }
            let Some(artifact) = &ob.recovery_artifact else {
                ob.error_message = Some("Recovery Kit is still preparing.".to_owned());
                return;
            };
            let positions = artifact.confirmation_positions;
            let answers: [(u8, String); 3] = [
                (
                    positions[0],
                    ob.confirm_word_edits[0].text.trim().to_owned(),
                ),
                (
                    positions[1],
                    ob.confirm_word_edits[1].text.trim().to_owned(),
                ),
                (
                    positions[2],
                    ob.confirm_word_edits[2].text.trim().to_owned(),
                ),
            ];
            if answers.iter().any(|(_, w)| w.is_empty()) {
                ob.error_message = Some("Enter all three confirmation words.".to_owned());
                tx.announce(
                    "All three confirmation words are required",
                    LiveRegion::Assertive,
                );
                return;
            }
            ob.error_message = None;
            ob.confirming_kit = true;
            answers
        };

        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::ConfirmRecoveryKit { answers });
        } else {
            let matched = self.onboarding().is_some_and(|ob| {
                ob.recovery_artifact.as_ref().is_some_and(|artifact| {
                    let words: Vec<&str> =
                        artifact.words.expose_secret().split_whitespace().collect();
                    answers.iter().all(|(pos, ans)| {
                        let idx = usize::from(pos.saturating_sub(1));
                        words
                            .get(idx)
                            .is_some_and(|expected| expected.eq_ignore_ascii_case(ans))
                    })
                })
            });
            if matched {
                self.handle_onboarding_recovery_kit_confirmed(tx);
            } else if let Some(ob) = self.onboarding_mut() {
                ob.confirming_kit = false;
                ob.error_message = Some(
                    "One or more confirmation words did not match your Recovery Kit. Check the numbered words above and try again."
                        .to_owned(),
                );
                tx.announce("Confirmation words did not match", LiveRegion::Assertive);
            }
        }
    }

    fn handle_onboarding_recovery_kit_confirmed(&mut self, tx: &mut Tx) {
        self.onboarding_stage = OnboardingStage::Complete;
        if let Some(ob) = self.onboarding_mut() {
            ob.recovery_kit_confirmed = true;
            ob.wipe_recovery_phrase_buffers();
            ob.error_message = None;
            ob.status_message = Some("Recovery Kit confirmed.".to_owned());
            // A Recovery Kit is only created for a new vault; a joined device gets the
            // account's handle through sync and skips the handle step.
            ob.handle_step_available = !ob.joined_existing_account;
            if ob.has_platform_unlock_options() {
                ob.step = OnboardingStep::Biometrics;
                tx.announce(
                    "Recovery Kit confirmed. Optional biometric unlock step.",
                    LiveRegion::Polite,
                );
            } else if ob.handle_step_available {
                ob.step = OnboardingStep::Handle;
                tx.announce(
                    "Recovery Kit confirmed. Optional handle step.",
                    LiveRegion::Polite,
                );
            } else {
                ob.step = OnboardingStep::Import;
                tx.announce(
                    "Recovery Kit confirmed. Optional Bitwarden import step.",
                    LiveRegion::Polite,
                );
            }
        }
        tx.instant();
    }

    /// Opt in to platform biometric unlock on Step 5 (never enabled unless explicitly clicked).
    pub fn trigger_onboarding_biometric_enroll(&mut self, tx: &mut Tx) {
        if let Some(ob) = self.onboarding_mut() {
            if !ob.biometric_available || ob.biometric_enrolling || ob.biometric_enabled {
                return;
            }
            ob.error_message = None;
            ob.biometric_enrolling = true;
        } else {
            return;
        }
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::EnrollOnboardingBiometric);
            tx.announce("Enrolling biometric unlock", LiveRegion::Polite);
        } else if let Some(ob) = self.onboarding_mut() {
            ob.biometric_enrolling = false;
            ob.biometric_enabled = true;
            ob.status_message = Some(format!("{} enabled.", ob.biometric_label));
            tx.announce("Biometric unlock enabled", LiveRegion::Polite);
        }
    }

    /// Opt in to FIDO2 hardware security key (Passkey PRF) unlock on Step 5.
    pub fn trigger_onboarding_passkey_enroll(&mut self, tx: &mut Tx) {
        if let Some(ob) = self.onboarding_mut() {
            if !ob.passkey_available || ob.passkey_enrolling || ob.passkey_enabled {
                return;
            }
            ob.error_message = None;
            ob.passkey_enrolling = true;
            ob.status_message = Some("Touch your security key now".to_owned());
        } else {
            return;
        }
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::EnrollOnboardingPasskeyPrf {
                rp_id: ctap_prompt::ARXIPH_UNLOCK_RP_ID.to_owned(),
            });
            tx.announce("Touch your security key now", LiveRegion::Polite);
        } else if let Some(ob) = self.onboarding_mut() {
            ob.passkey_enrolling = false;
            ob.passkey_enabled = true;
            ob.status_message = Some("Hardware security key enrolled.".to_owned());
            tx.announce("Hardware security key enrolled", LiveRegion::Polite);
        }
    }

    /// Unified handler for [`WorkerEvent::RecoveryKitReady`] across onboarding Step 4, the
    /// lock-screen Recovery modal, and the unlocked Settings -> Security Recovery Center.
    pub(crate) fn handle_recovery_kit_ready(&mut self, artifact: RecoveryKitArtifact, tx: &mut Tx) {
        if let Some(ob) = self.onboarding_mut() {
            ob.recovery_artifact = Some(artifact);
            ob.error_message = None;
        } else if let Some(locked) = self.locked_mut() {
            locked.recovery_modal.artifact = Some(artifact);
            locked.recovery_modal.error_message = None;
        } else if let Some(unlocked) = self.unlocked_mut() {
            unlocked.recovery_kit_modal.clear_and_close();
            unlocked.recovery_kit_modal.open = true;
            unlocked.recovery_kit_modal.mode = RecoveryModalMode::OnboardingConfirm;
            unlocked.recovery_kit_modal.artifact = Some(artifact);
            unlocked.recovery_kit_modal.confirmed = false;
            unlocked.recovery_kit_modal.error_message = None;
            tx.announce(
                "Recovery Kit ready. Save all 24 words offline.",
                LiveRegion::Polite,
            );
        }
    }

    /// Unified handler for [`WorkerEvent::RecoveryKitConfirmed`] across all vault session modes.
    pub(crate) fn handle_recovery_kit_confirmed(&mut self, now: f64, tx: &mut Tx) {
        if self.session.is_onboarding() {
            self.handle_onboarding_recovery_kit_confirmed(tx);
        } else if let Some(locked) = self.locked_mut() {
            locked.recovery_modal.confirmed = true;
            locked.recovery_modal.clear_and_close();
            tx.announce("Recovery Kit confirmed", LiveRegion::Polite);
        } else if let Some(unlocked) = self.unlocked_mut() {
            unlocked.recovery_kit_modal.confirmed = true;
            unlocked.recovery_kit_modal.clear_and_close();
            unlocked.set_toast("Recovery Kit confirmed", now, tx);
            tx.announce("Recovery Kit confirmed", LiveRegion::Polite);
        }
    }

    /// Unified handler for [`WorkerEvent::RecoveryKitConfirmRejected`] across all vault session modes.
    pub(crate) fn handle_recovery_kit_confirm_rejected(&mut self, message: String, tx: &mut Tx) {
        if let Some(ob) = self.onboarding_mut() {
            ob.confirming_kit = false;
            ob.error_message = Some(message);
            tx.announce("Recovery Kit confirmation failed", LiveRegion::Assertive);
        } else if let Some(locked) = self.locked_mut() {
            locked.recovery_modal.error_message = Some(message);
            tx.announce("Recovery Kit confirmation failed", LiveRegion::Assertive);
        } else if let Some(unlocked) = self.unlocked_mut() {
            unlocked.recovery_kit_modal.error_message = Some(message);
            tx.announce("Recovery Kit confirmation failed", LiveRegion::Assertive);
        }
    }

    /// Submit 3-word Recovery Kit confirmation from the unlocked Recovery Center modal, sharing
    /// the exact same [`WorkerCommand::ConfirmRecoveryKit`] path as onboarding Step 4.
    pub fn submit_unlocked_recovery_kit_confirm(&mut self, tx: &mut Tx) {
        let answers = {
            let Some(unlocked) = self.unlocked_mut() else {
                return;
            };
            let modal = &mut unlocked.recovery_kit_modal;
            let Some(artifact) = &modal.artifact else {
                modal.error_message = Some("Recovery Kit is still preparing.".to_owned());
                return;
            };
            let pos = artifact.confirmation_positions;
            let answers = [
                (
                    pos[0],
                    modal.confirm_word_edits[0].text.trim().to_ascii_lowercase(),
                ),
                (
                    pos[1],
                    modal.confirm_word_edits[1].text.trim().to_ascii_lowercase(),
                ),
                (
                    pos[2],
                    modal.confirm_word_edits[2].text.trim().to_ascii_lowercase(),
                ),
            ];
            if answers.iter().any(|(_, w)| w.is_empty()) {
                modal.error_message =
                    Some("Enter all three confirmation words from your Recovery Kit.".to_owned());
                return;
            }
            modal.error_message = None;
            answers
        };

        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::ConfirmRecoveryKit { answers });
            tx.announce("Verifying Recovery Kit words", LiveRegion::Polite);
        } else {
            let matches_demo = self.unlocked().is_some_and(|u| {
                u.recovery_kit_modal.artifact.as_ref().is_some_and(|art| {
                    let words: Vec<&str> = art.words.expose_secret().split_whitespace().collect();
                    answers.iter().all(|(p, ans)| {
                        words
                            .get(usize::from(p.saturating_sub(1)))
                            .is_some_and(|w| w.eq_ignore_ascii_case(ans))
                    })
                })
            });
            if matches_demo {
                let now = self.clock;
                self.handle_recovery_kit_confirmed(now, tx);
            } else {
                self.handle_recovery_kit_confirm_rejected(
                    "One or more confirmation words do not match your Recovery Kit.".to_owned(),
                    tx,
                );
            }
        }
    }

    /// Advance from Step 5 (Biometrics) to Step 6 (Handle) when offered, else Step 7 (Import).
    pub fn advance_from_onboarding_biometrics(&mut self, tx: &mut Tx) {
        let mut to_handle = false;
        if let Some(ob) = self.onboarding_mut() {
            if ob.step != OnboardingStep::Biometrics {
                return;
            }
            ob.error_message = None;
            ob.status_message = None;
            to_handle = ob.handle_step_available;
            ob.step = if to_handle {
                OnboardingStep::Handle
            } else {
                OnboardingStep::Import
            };
        }
        if to_handle {
            tx.announce("Moved to optional handle step", LiveRegion::Polite);
        } else {
            tx.announce(
                "Moved to optional Bitwarden import step",
                LiveRegion::Polite,
            );
        }
    }

    /// Advance from Step 6 (Handle, claimed or skipped) to Step 7 (Import).
    pub fn advance_from_onboarding_handle(&mut self, tx: &mut Tx) {
        if let Some(ob) = self.onboarding_mut() {
            if ob.step != OnboardingStep::Handle {
                return;
            }
            ob.error_message = None;
            ob.status_message = None;
            ob.handle.confirm_change_open = false;
            ob.handle.confirm_release_open = false;
            ob.step = OnboardingStep::Import;
        }
        tx.announce(
            "Moved to optional Bitwarden import step",
            LiveRegion::Polite,
        );
    }

    /// Complete guided onboarding and enter Step 7 (Workspace).
    ///
    /// **Security invariant:** returns `false` and refuses to enter the workspace if the Recovery
    /// Kit has not been confirmed (unless the user joined an existing account via Step 2b).
    pub fn finish_onboarding(&mut self, tx: &mut Tx) -> bool {
        let can_finish = match &self.session {
            VaultSession::Onboarding(ob) => {
                ob.can_enter_workspace() && !self.onboarding_stage.blocks_workspace()
            }
            VaultSession::Locked(_) | VaultSession::Unlocked(_) => false,
        };
        if !can_finish {
            if let Some(ob) = self.onboarding_mut() {
                ob.error_message =
                    Some("Confirm your Recovery Kit before entering your vault.".to_owned());
            }
            tx.announce(
                "Recovery Kit must be confirmed before opening vault",
                LiveRegion::Assertive,
            );
            return false;
        }

        let mut pending = if let VaultSession::Onboarding(ob) = &mut self.session {
            ob.wipe_password_buffers();
            ob.wipe_recovery_phrase_buffers();
            ob.pending_vault.take()
        } else {
            None
        }
        .unwrap_or_else(|| Box::new(ZeroizingVaultState::new(self.vault_name.clone())));

        if let Some(first_idx) = pending.filtered_indices.first().copied()
            && let Some(first_id) = pending.items.get(first_idx).map(|e| e.metadata.id)
        {
            pending.selected_id = Some(first_id);
            if let Some(worker) = &self.worker {
                let _ = worker.send(WorkerCommand::LoadItem { item_id: first_id });
            }
        }

        self.onboarding_stage = OnboardingStage::Complete;
        self.session = VaultSession::Unlocked(pending);

        crate::desktop::tray::sync_active_tray_menu(
            true,
            &self.desktop.shortcuts.quick_access_accelerator,
            &self.desktop.shortcuts.lock_accelerator,
        );
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::CompleteOnboarding);
            let _ = worker.send(WorkerCommand::RefreshSyncStatus);
            let _ = worker.send(WorkerCommand::FeatureViews(
                crate::feature_views_state::FeatureViewsCommand::RefreshSharedVaults,
            ));
        }
        tx.instant();
        tx.announce("Vault ready", LiveRegion::Polite);
        true
    }

    /// Borrow [`LockedState`] if locked.
    #[must_use]
    pub const fn locked(&self) -> Option<&LockedState> {
        match &self.session {
            VaultSession::Locked(l) => Some(l),
            VaultSession::Onboarding(_) | VaultSession::Unlocked(_) => None,
        }
    }

    /// Mutably borrow [`LockedState`] if locked.
    pub const fn locked_mut(&mut self) -> Option<&mut LockedState> {
        match &mut self.session {
            VaultSession::Locked(l) => Some(l),
            VaultSession::Onboarding(_) | VaultSession::Unlocked(_) => None,
        }
    }

    /// Borrow [`ZeroizingVaultState`] if unlocked.
    #[must_use]
    pub fn unlocked(&self) -> Option<&ZeroizingVaultState> {
        match &self.session {
            VaultSession::Unlocked(u) => Some(u),
            VaultSession::Onboarding(_) | VaultSession::Locked(_) => None,
        }
    }

    /// Mutably borrow [`ZeroizingVaultState`] if unlocked.
    pub fn unlocked_mut(&mut self) -> Option<&mut ZeroizingVaultState> {
        match &mut self.session {
            VaultSession::Unlocked(u) => Some(u),
            VaultSession::Onboarding(_) | VaultSession::Locked(_) => None,
        }
    }

    /// Lock the vault immediately: drop and zeroize `ZeroizingVaultState`, cancel pending async
    /// work, notify the background worker, and snap the transition (`tx.instant()`) so no secret
    /// pixels fade out on screen.
    pub fn lock(&mut self, tx: &mut Tx) {
        self.search_latest.cancel();
        // A deliberate lock never auto-prompts biometrics; only launch, returning from the
        // background (`VaultSuspended`), or regaining desktop focus after locking/blurring arms
        // the automatic prompt.
        self.auto_biometric_armed = false;
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.desktop.auto_unlock_rearm_on_focus = !self.desktop.window_focused;
        }
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::Lock);
        }
        self.desktop.locked_pending_counts = self
            .unlocked()
            .map(|u| crate::desktop::tray_pending::pending_counts(&u.contacts))
            .unwrap_or_default();
        // Remember where the user was (and any open edit) for the next unlock.
        if let VaultSession::Unlocked(unlocked) = &mut self.session {
            self.resume = Some(crate::resume_state::ResumePoint::capture(
                unlocked,
                &self.responsive,
            ));
        }
        let mut locked = LockedState::default();
        locked.biometric_available = self.biometric_available;
        locked.biometric_label = self.biometric_label.clone();
        locked.keystore_status = self.keystore_status;
        locked.pending_recovery_kit_resume =
            self.onboarding_stage == OnboardingStage::RecoveryKitPending;
        // Replacing `VaultSession::Unlocked(Box<ZeroizingVaultState>)` immediately invokes
        // `ZeroizingVaultState::drop`, zeroizing every in-memory secret buffer.
        self.session = VaultSession::Locked(locked);
        self.desktop.on_vault_locked(tx);
        crate::desktop::tray::sync_active_tray_menu_for_state(self);
        self.responsive.reset_on_lock();
        tx.clear_secret_clipboard();
        tx.blur();
        tx.instant();
        tx.announce("Vault locked", LiveRegion::Polite);
    }

    /// Handle OS power / screen-lock events (`App::on_power`) respecting desktop security policy.
    pub fn handle_power_event(&mut self, event: PowerEvent, tx: &mut Tx) {
        if let Some(worker) = &self.worker {
            let signal = match event {
                PowerEvent::WillSleep => Some(PlatformLockSignal::SystemSleep),
                PowerEvent::ScreenLocked | PowerEvent::SessionInactive => {
                    Some(PlatformLockSignal::ScreenLocked)
                }
                _ => None,
            };
            if let Some(sig) = signal {
                let _ = worker.send(WorkerCommand::NotifyPlatformLockSignal { signal: sig });
            }
        }
        if self.desktop.security.should_lock_on_power(event) && self.session.is_unlocked() {
            self.lock(tx);
        }
    }

    /// Submit master-password unlock from the lock screen.
    pub fn submit_password_unlock(&mut self, tx: &mut Tx) {
        let now = self.clock;
        let pin_available = self.pin_unlock_available;
        let VaultSession::Locked(locked) = &mut self.session else {
            return;
        };
        if locked.worker_startup_error.is_some() {
            return;
        }
        let pin_mode = pin_available && !locked.prefer_password && !locked.is_first_run;
        if locked.password_edit.text.is_empty() {
            let prompt = if pin_mode {
                "Enter your PIN to unlock."
            } else {
                "Enter your master password to unlock."
            };
            locked.trigger_reject_shake(prompt, now, tx);
            tx.announce("Unlock secret required", LiveRegion::Assertive);
            return;
        }
        let configure_if_unset = locked.is_first_run;
        let password = secret_string(std::mem::take(&mut locked.password_edit.text));
        locked.password_edit.replace_text(String::new());
        locked.confirm_password_edit.replace_text(String::new());
        locked.begin_unlock(UnlockMethod::Password, now, tx);
        self.auto_biometric_armed = false;
        self.desktop.auto_unlock_rearm_on_focus = false;

        if pin_mode && let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::UnlockPin { pin: password });
            return;
        }
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::UnlockPassword {
                password,
                configure_if_unset,
            });
        } else {
            // Standalone / headless mode without a live DB worker: accept non-empty password
            // unless it equals `"wrong"` (allows deterministic rejection-shake testing).
            if password.expose_secret() == "wrong" {
                locked.trigger_reject_shake("Incorrect master password. Try again.", now, tx);
                tx.announce("Incorrect master password", LiveRegion::Assertive);
            } else {
                let demo = demo_vault_state(self.vault_name.clone());
                self.session = VaultSession::Unlocked(Box::new(demo));
                tx.instant();
                tx.announce("Vault unlocked", LiveRegion::Polite);
            }
        }
    }

    /// Trigger OS hardware biometric unlock from the lock screen.
    pub fn trigger_biometric_unlock(&mut self, tx: &mut Tx) {
        let now = self.clock;
        let VaultSession::Locked(locked) = &mut self.session else {
            return;
        };
        if locked.worker_startup_error.is_some() {
            return;
        }
        if !locked.biometric_available {
            locked.trigger_reject_shake("Biometric unlock is unavailable on this device.", now, tx);
            return;
        }
        locked.begin_unlock(UnlockMethod::Biometric, now, tx);
        self.auto_biometric_armed = false;
        self.desktop.auto_unlock_rearm_on_focus = false;
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::UnlockBiometric);
        } else {
            let demo = demo_vault_state(self.vault_name.clone());
            self.session = VaultSession::Unlocked(Box::new(demo));
            tx.instant();
            tx.announce("Vault unlocked with biometrics", LiveRegion::Polite);
        }
    }

    /// Trigger Passkey PRF hardware unlock from the lock screen (the user pressed the button).
    pub fn trigger_passkey_unlock(&mut self, tx: &mut Tx) {
        self.start_passkey_unlock(true, tx);
    }

    /// Start a security-key unlock ceremony; `user_initiated` is `false` for desktop Auto Unlock.
    ///
    /// Only one ceremony runs at a time. Auto Unlock never starts one while another is pending,
    /// and a press never stacks on a ceremony the user already started and is looking at. A press
    /// while any other ceremony is pending (background Auto Unlock, or one the user left) takes
    /// over: the worker cancels the older ceremony's pending prompt and the UI drops its result,
    /// so the press never fails because of the older request.
    pub fn start_passkey_unlock(&mut self, user_initiated: bool, tx: &mut Tx) {
        let VaultSession::Locked(locked) = &mut self.session else {
            return;
        };
        if locked.worker_startup_error.is_some() {
            return;
        }
        if let Some(pending) = self.passkey_attempt {
            let showing_user_ceremony = pending.reports_failure()
                && locked.view_mode() == LockScreenMode::Unlocking(UnlockMethod::SecurityKey);
            if !user_initiated || showing_user_ceremony {
                return;
            }
        }
        let now = self.clock;
        // Enter the non-password unlock stage first so the master password prompt is gone
        // from the very first frame of the security-key ceremony.
        locked.begin_unlock(UnlockMethod::SecurityKey, now, tx);
        self.auto_biometric_armed = false;
        self.desktop.auto_unlock_rearm_on_focus = false;
        if let Some(worker) = &self.worker {
            self.next_passkey_attempt_id += 1;
            let attempt = PasskeyAttempt {
                id: self.next_passkey_attempt_id,
                user_initiated,
                abandoned: false,
            };
            self.passkey_attempt = Some(attempt);
            let _ = worker.send(WorkerCommand::UnlockPasskeyPrf {
                rp_id: crate::desktop::ctap_prompt::ARXIPH_UNLOCK_RP_ID.to_owned(),
                attempt: attempt.id,
            });
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            crate::desktop::auto_unlock::focus_ctap_pin_if_window_focused(self, tx);
        } else {
            let demo = demo_vault_state(self.vault_name.clone());
            self.session = VaultSession::Unlocked(Box::new(demo));
            tx.instant();
            tx.announce("Vault unlocked with passkey", LiveRegion::Polite);
        }
    }

    /// A security-key unlock attempt ended without unlocking (`WorkerEvent::PasskeyUnlockFailed`).
    ///
    /// Results of superseded attempts are dropped. A background (Auto Unlock) or abandoned
    /// attempt ends quietly: the lock screen returns to the password prompt without an error, and
    /// no new ceremony starts until the next real focus gain or a press.
    fn handle_passkey_unlock_failed(
        &mut self,
        attempt: u64,
        failure: crate::desktop::ctap_prompt::PasskeyUnlockFailure,
        now: f64,
        tx: &mut Tx,
    ) {
        let Some(current) = self.passkey_attempt.filter(|a| a.id == attempt) else {
            tracing::debug!(
                attempt,
                "dropping the result of a superseded security-key unlock"
            );
            return;
        };
        self.passkey_attempt = None;
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        {
            self.desktop.auto_unlock_settle_until =
                now + crate::desktop::auto_unlock::AUTO_UNLOCK_SETTLE_SECS;
        }
        let Some(locked) = self.locked_mut() else {
            return;
        };
        if !current.reports_failure() {
            tracing::info!(
                attempt,
                ?failure,
                "background security-key unlock ended without unlocking"
            );
            if locked.view_mode() == LockScreenMode::Unlocking(UnlockMethod::SecurityKey) {
                locked.clear_unlock_state();
            }
            return;
        }
        let message = match failure {
            crate::desktop::ctap_prompt::PasskeyUnlockFailure::Cancelled => {
                crate::desktop::ctap_prompt::PASSKEY_TOUCH_TIMEOUT_MESSAGE.to_owned()
            }
            crate::desktop::ctap_prompt::PasskeyUnlockFailure::Failed(message) => message,
        };
        locked.trigger_reject_shake(message, now, tx);
        tx.announce("Unlock failed", LiveRegion::Assertive);
    }

    /// Leave the non-password unlock stage and show the master password prompt (cancels any
    /// active CTAP2 security-key prompt so the worker stops waiting for a touch).
    pub fn use_password_instead(&mut self, tx: &mut Tx) {
        if let Some(attempt) = self.passkey_attempt.as_mut() {
            attempt.abandoned = true;
        }
        let prompt = self.desktop.ctap_prompt.take();
        if let Some(mut prompt) = prompt {
            prompt.clear_pin();
            let prompt_id = prompt.prompt_id;
            if let Some(worker) = &self.worker {
                let _ = worker.send(WorkerCommand::Desktop(
                    crate::desktop_state::DesktopCommand::CancelCtapPrompt { prompt_id },
                ));
            }
        }
        if let Some(locked) = self.locked_mut() {
            locked.clear_unlock_state();
            locked.error_message = None;
        }
        tx.focus("lock/password", true);
        tx.announce("Enter your master password", LiveRegion::Polite);
    }

    /// Open the Recovery Kit onboarding / offline reset dialog on the lock screen.
    pub fn open_recovery_modal(&mut self, mode: RecoveryModalMode) {
        if let VaultSession::Locked(locked) = &mut self.session {
            locked.recovery_modal.open = true;
            locked.recovery_modal.mode = mode;
            locked.recovery_modal.error_message = None;
            if mode == RecoveryModalMode::OnboardingConfirm
                && locked.recovery_modal.artifact.is_none()
            {
                if let Some(worker) = &self.worker {
                    let _ = worker.send(WorkerCommand::PrepareRecoveryKit);
                } else {
                    locked.recovery_modal.artifact = Some(demo_recovery_kit_artifact());
                }
            }
        }
    }

    /// Submit either Recovery Kit offline lock reset or 3-word onboarding confirmation.
    pub fn submit_recovery_modal(&mut self, tx: &mut Tx) {
        let VaultSession::Locked(locked) = &mut self.session else {
            return;
        };
        if locked.worker_startup_error.is_some() {
            return;
        }
        match locked.recovery_modal.mode {
            RecoveryModalMode::ResetLock => {
                let raw = locked
                    .recovery_modal
                    .reset_words_edit
                    .text
                    .trim()
                    .to_owned();
                if raw.split_whitespace().count() < 12 {
                    locked.recovery_modal.error_message = Some(
                        "Enter all 24 BIP-39 Recovery Kit words separated by spaces.".to_owned(),
                    );
                    return;
                }
                let kit_words = secret_string(raw);
                locked
                    .recovery_modal
                    .reset_words_edit
                    .replace_text(String::new());
                locked.begin_unlock(UnlockMethod::RecoveryKey, self.clock, tx);
                if let Some(worker) = &self.worker {
                    let _ = worker.send(WorkerCommand::ResetLockWithRecoveryKit { kit_words });
                } else {
                    locked.recovery_modal.clear_and_close();
                    let demo = demo_vault_state(self.vault_name.clone());
                    self.session = VaultSession::Unlocked(Box::new(demo));
                    tx.instant();
                    tx.announce("Vault unlocked via Recovery Kit", LiveRegion::Polite);
                }
            }
            RecoveryModalMode::OnboardingConfirm => {
                let Some(artifact) = &locked.recovery_modal.artifact else {
                    locked.recovery_modal.error_message =
                        Some("Recovery Kit is still preparing.".to_owned());
                    return;
                };
                let positions = artifact.confirmation_positions;
                let answers: [(u8, String); 3] = [
                    (
                        positions[0],
                        locked.recovery_modal.confirm_word_edits[0]
                            .text
                            .trim()
                            .to_owned(),
                    ),
                    (
                        positions[1],
                        locked.recovery_modal.confirm_word_edits[1]
                            .text
                            .trim()
                            .to_owned(),
                    ),
                    (
                        positions[2],
                        locked.recovery_modal.confirm_word_edits[2]
                            .text
                            .trim()
                            .to_owned(),
                    ),
                ];
                if answers.iter().any(|(_, w)| w.is_empty()) {
                    locked.recovery_modal.error_message =
                        Some("Enter all three confirmation words.".to_owned());
                    return;
                }
                if let Some(worker) = &self.worker {
                    let _ = worker.send(WorkerCommand::ConfirmRecoveryKit { answers });
                } else {
                    // Verify against demo words offline.
                    let words: Vec<&str> =
                        artifact.words.expose_secret().split_whitespace().collect();
                    let all_match = answers.iter().all(|(pos, ans)| {
                        let idx = usize::from(pos.saturating_sub(1));
                        words
                            .get(idx)
                            .is_some_and(|expected| expected.eq_ignore_ascii_case(ans))
                    });
                    if all_match {
                        locked.recovery_modal.confirmed = true;
                        locked.recovery_modal.clear_and_close();
                        tx.announce("Recovery Kit confirmed", LiveRegion::Polite);
                    } else {
                        locked.recovery_modal.error_message =
                            Some("One or more confirmation words did not match.".to_owned());
                    }
                }
            }
        }
    }

    /// Switch active sidebar navigation section in the unlocked workspace.
    pub fn select_nav(&mut self, nav: NavSection) {
        self.responsive.on_nav_selected(&nav);
        let worker_cmd = self.nav_refresh_command(&nav);
        if let Some(unlocked) = self.unlocked_mut() {
            if matches!(&nav, NavSection::Generator) && unlocked.views.generator.preview.is_none() {
                unlocked.views.generator.regenerate();
            }
            unlocked.nav = nav;
            unlocked.recompute_filtered();
        }
        if let (Some(cmd), Some(worker)) = (worker_cmd, &self.worker) {
            let _ = worker.send(cmd);
        }
    }

    /// The worker command that loads what `nav` shows (`None` when the vault snapshot covers it).
    fn nav_refresh_command(&self, nav: &NavSection) -> Option<WorkerCommand> {
        let need_shared_refresh = matches!(nav, NavSection::SharedVault(_))
            && self
                .unlocked()
                .is_some_and(|u| u.feature_views.shared_vaults.vaults.is_empty());
        match nav {
            NavSection::Sends => Some(WorkerCommand::Views(
                crate::views_state::ViewsCommand::RefreshSends,
            )),
            NavSection::Requests => Some(WorkerCommand::Views(
                crate::views_state::ViewsCommand::RefreshRequests,
            )),
            NavSection::Watchtower => Some(WorkerCommand::FeatureViews(
                crate::feature_views_state::FeatureViewsCommand::RunOfflineWatchtower,
            )),
            NavSection::SharedVaults => Some(WorkerCommand::FeatureViews(
                crate::feature_views_state::FeatureViewsCommand::RefreshSharedVaults,
            )),
            NavSection::SharedVault(_) if need_shared_refresh => Some(WorkerCommand::FeatureViews(
                crate::feature_views_state::FeatureViewsCommand::RefreshSharedVaults,
            )),
            NavSection::Passkeys => Some(WorkerCommand::FeatureViews(
                crate::feature_views_state::FeatureViewsCommand::RefreshPasskeys,
            )),
            NavSection::TravelMode => Some(WorkerCommand::FeatureViews(
                crate::feature_views_state::FeatureViewsCommand::RefreshTravelMode,
            )),
            NavSection::EmergencyAccess => Some(WorkerCommand::FeatureViews(
                crate::feature_views_state::FeatureViewsCommand::RefreshEmergencyAccess,
            )),
            NavSection::Settings if self.settings_section == SettingsSection::SyncAndDevices => {
                Some(WorkerCommand::RefreshSyncStatus)
            }
            NavSection::Settings if self.settings_section == SettingsSection::Security => {
                Some(WorkerCommand::RefreshRecoveryCenter)
            }
            NavSection::Contacts | NavSection::ContactsInbox => Some(WorkerCommand::Contacts(
                crate::contacts_state::ContactsCommand::Refresh,
            )),
            NavSection::Settings if self.settings_section == SettingsSection::Account => Some(
                WorkerCommand::Contacts(crate::contacts_state::ContactsCommand::Refresh),
            ),
            _ => None,
        }
    }

    /// Select a vault item by its stable [`ItemId`] (never by list index).
    pub fn select_item(&mut self, item_id: ItemId, _tx: &mut Tx) {
        let mut need_worker_load = false;
        if let Some(unlocked) = self.unlocked_mut() {
            unlocked.selected_id = Some(item_id);
            unlocked.revealed_fields.clear();
            unlocked.views.attachments.clear_preview();
            unlocked.views.totp.show_qr_modal = false;
            if let Some(cached) = unlocked.item_cache.get(&item_id).cloned() {
                unlocked.detail_draft.load_from_item(&cached);
                unlocked.selected_item = Some(cached);
                unlocked.refresh_selected_strength();
            } else {
                unlocked.selected_password_strength = None;
                need_worker_load = true;
            }
        }
        if need_worker_load && let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::LoadItem { item_id });
        }
    }

    /// Toggle visibility of a named secret well in the detail inspector.
    pub fn toggle_reveal_field(&mut self, field_name: &str) {
        if let Some(unlocked) = self.unlocked_mut()
            && !unlocked.revealed_fields.remove(field_name)
        {
            unlocked.revealed_fields.insert(field_name.to_owned());
        }
    }

    /// Copy a secret string to the concealed, auto-clearing OS clipboard (`Tx::copy_secret`).
    pub fn copy_secret_value(&mut self, label: &str, value: &str, tx: &mut Tx) {
        let clear_secs = crate::desktop::security::configured_clipboard_clear_secs();
        crate::desktop::security::copy_secret_with_countdown(self, label, value, clear_secs, tx);
    }

    /// Desktop "Open & fill" action (Owner Ruling #3):
    /// 1. Validates and opens the selected login's primary `https://` URL via `tx.open_url(&url)`.
    /// 2. Copies the login password to the auto-clearing concealed clipboard via
    ///    `crate::desktop::security::copy_secret_with_countdown`.
    /// 3. Emits a polite toast summarizing both actions (or an honest error if no valid `https://`
    ///    URL is present).
    pub fn open_and_fill_selected(&mut self, tx: &mut Tx) {
        let now = self.clock;
        let extracted = self
            .unlocked()
            .and_then(|u| u.selected_item.as_ref())
            .map(|item| match &item.payload.content {
                ItemContent::Login(login) => {
                    let valid_https_url = login.uris.iter().find_map(|entry| {
                        let parsed = url::Url::parse(entry.uri.trim()).ok()?;
                        (parsed.scheme().eq_ignore_ascii_case("https") && parsed.has_host())
                            .then(|| parsed.to_string())
                    });
                    Ok((valid_https_url, login.password.clone()))
                }
                _ => Err("Open & fill is only available for Login items."),
            });

        let Some(extracted) = extracted else {
            return;
        };

        match extracted {
            Err(msg) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(msg, now, tx);
                }
            }
            Ok((None, _)) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast("No valid https:// website URL on this login.", now, tx);
                }
            }
            Ok((Some(url), password_opt)) => {
                let host = url::Url::parse(&url)
                    .ok()
                    .and_then(|u| u.host_str().map(ToOwned::to_owned))
                    .unwrap_or_else(|| "website".to_owned());
                if let Err(err) = tx.open_url_redacted(&url) {
                    if let Some(unlocked) = self.unlocked_mut() {
                        unlocked.set_toast(format!("Could not open {host}: {err}"), now, tx);
                    }
                    return;
                }
                if let Some(password) = password_opt {
                    let clear_secs = crate::desktop::security::configured_clipboard_clear_secs();
                    crate::desktop::security::copy_secret_with_countdown(
                        self,
                        &format!("{host} password"),
                        password.expose_secret(),
                        clear_secs,
                        tx,
                    );
                    if let Some(unlocked) = self.unlocked_mut() {
                        unlocked.set_toast(
                            format!("Opened {host} & copied password (clears in {clear_secs}s)"),
                            now,
                            tx,
                        );
                    }
                } else if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(
                        format!("Opened {host} (no password stored on item)"),
                        now,
                        tx,
                    );
                }
            }
        }
    }

    /// Toggle favorite flag on the currently selected item.
    pub fn toggle_selected_favorite(&mut self, tx: &mut Tx) {
        let now = self.clock;
        let mut save_item: Option<VaultItem> = None;
        if let Some(unlocked) = self.unlocked_mut()
            && let Some(item) = unlocked.selected_item.as_mut()
        {
            item.metadata.favorite = !item.metadata.favorite;
            let id = item.metadata.id;
            let fav = item.metadata.favorite;
            if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == id) {
                entry.metadata.favorite = fav;
            }
            unlocked.item_cache.insert(id, item.clone());
            save_item = Some(item.clone());
            unlocked.recompute_filtered();
            unlocked.set_toast(
                if fav {
                    "Added to Favorites"
                } else {
                    "Removed from Favorites"
                },
                now,
                tx,
            );
        }
        if let (Some(item), Some(worker)) = (save_item, &self.worker) {
            let _ = worker.send(WorkerCommand::SaveItem {
                item: Box::new(item),
            });
        }
    }

    /// Start editing a brand-new item purely in memory without persisting it to SQLite, syncing,
    /// or adding it to `unlocked.items` until the user explicitly presses Save.
    pub fn begin_new_item_draft(&mut self, mut item: VaultItem, tx: &mut Tx) {
        if let Some(unlocked) = self.unlocked_mut() {
            let prev_id = if unlocked.detail_draft.is_new_unsaved {
                unlocked.detail_draft.previous_selected_id
            } else {
                unlocked.selected_id
            };
            item.sync_metadata_from_payload();
            let item_id = item.metadata.id;
            unlocked.selected_id = Some(item_id);
            unlocked.selected_item = Some(item.clone());
            unlocked.detail_draft.load_from_item(&item);
            unlocked.detail_draft.editing = true;
            unlocked.detail_draft.is_new_unsaved = true;
            unlocked.detail_draft.previous_selected_id = prev_id;
            unlocked.revealed_fields.clear();
            unlocked.refresh_selected_strength();
            if matches!(unlocked.nav, NavSection::Trash) {
                unlocked.nav = NavSection::All;
                unlocked.recompute_filtered();
            }
        }
        tx.focus_when_shown("detail/edit-title", true);
    }

    /// Cancel detail editing.
    ///
    /// - If the item is a never-saved new draft (`detail_draft.is_new_unsaved`), discards it
    ///   completely (zeroing buffers, restoring the previous selection, and emitting zero DB,
    ///   Trash, audit, or sync operations).
    /// - If editing an existing saved item, drops unsaved field edits and returns to inspector
    ///   view.
    pub fn cancel_detail_edit(&mut self, tx: &mut Tx) {
        let mut need_worker_load: Option<ItemId> = None;
        let mut discarded_new = false;
        let mut no_selected_after_discard = false;

        if let Some(unlocked) = self.unlocked_mut() {
            if unlocked.detail_draft.is_new_unsaved {
                discarded_new = true;
                let restore_id = unlocked.detail_draft.previous_selected_id;
                unlocked.detail_draft.clear_and_zeroize();
                unlocked.revealed_fields.clear();

                let target_id = restore_id
                    .filter(|id| unlocked.items.iter().any(|e| e.metadata.id == *id))
                    .or_else(|| {
                        unlocked
                            .filtered_indices
                            .first()
                            .copied()
                            .and_then(|idx| unlocked.items.get(idx))
                            .map(|e| e.metadata.id)
                    });

                unlocked.selected_id = target_id;
                if let Some(id) = target_id {
                    if let Some(cached) = unlocked.item_cache.get(&id).cloned() {
                        unlocked.detail_draft.load_from_item(&cached);
                        unlocked.selected_item = Some(cached);
                        unlocked.refresh_selected_strength();
                    } else {
                        unlocked.selected_item = None;
                        unlocked.selected_password_strength = None;
                        need_worker_load = Some(id);
                    }
                } else {
                    unlocked.selected_item = None;
                    unlocked.selected_password_strength = None;
                    no_selected_after_discard = true;
                }
            } else {
                if let Some(current) = unlocked.selected_item.clone() {
                    unlocked.detail_draft.load_from_item(&current);
                }
                unlocked.detail_draft.editing = false;
            }
        }

        if discarded_new && no_selected_after_discard {
            self.responsive.back_to_list();
        }
        if let (Some(item_id), Some(worker)) = (need_worker_load, &self.worker) {
            let _ = worker.send(WorkerCommand::LoadItem { item_id });
        }
        tx.announce(
            if discarded_new {
                "Discarded new item draft"
            } else {
                "Cancelled item edits"
            },
            LiveRegion::Polite,
        );
    }

    /// Save changes from `detail_draft` back into the selected `VaultItem` and persist off-thread.
    pub fn save_detail_draft(&mut self, tx: &mut Tx) {
        let now = self.clock;
        let mut to_save: Option<VaultItem> = None;
        if let Some(unlocked) = self.unlocked_mut()
            && let Some(item) = unlocked.selected_item.as_mut()
        {
            let title = unlocked.detail_draft.title_edit.text.trim().to_owned();
            if !title.is_empty() {
                item.metadata.title = title;
            }
            item.metadata.folder_id = unlocked.detail_draft.folder_id;
            item.metadata.tags = unlocked
                .detail_draft
                .tags_edit
                .text
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            item.payload.custom_fields = unlocked
                .detail_draft
                .custom_fields
                .iter()
                .filter_map(|(name_edit, val_edit, is_hidden)| {
                    let name = name_edit.text.trim();
                    if name.is_empty() {
                        return None;
                    }
                    if *is_hidden {
                        Some(CustomField::hidden(
                            name,
                            secret_string(val_edit.text.clone()),
                        ))
                    } else {
                        Some(CustomField::text(name, val_edit.text.clone()))
                    }
                })
                .collect();
            let notes_text = unlocked.detail_draft.notes_edit.text.clone();
            match &mut item.payload.content {
                ItemContent::Login(login) => {
                    let u = unlocked.detail_draft.username_edit.text.trim().to_owned();
                    login.username = (!u.is_empty()).then_some(u);
                    let p = unlocked.detail_draft.password_edit.text.clone();
                    login.password = (!p.is_empty()).then(|| secret_string(p));
                    let totp_raw = unlocked
                        .detail_draft
                        .totp_secret_edit
                        .text
                        .trim()
                        .to_owned();
                    if totp_raw.is_empty() {
                        login.totp = None;
                    } else if let Ok(parsed) = parse_totp_draft(&totp_raw) {
                        login.totp = Some(parsed);
                    }
                    let mut uris = Vec::new();
                    let primary_uri = unlocked.detail_draft.uri_edit.text.trim().to_owned();
                    if !primary_uri.is_empty() {
                        let mode = login
                            .uris
                            .first()
                            .and_then(|u| u.match_mode)
                            .or(Some(MatchMode::Domain));
                        uris.push(LoginUri::new(primary_uri, mode));
                    }
                    for (edit, mode) in &unlocked.detail_draft.extra_uris {
                        let u = edit.text.trim();
                        if !u.is_empty() {
                            uris.push(LoginUri::new(u.to_owned(), Some(*mode)));
                        }
                    }
                    login.uris = uris;
                    item.payload.notes =
                        (!notes_text.is_empty()).then(|| secret_string(notes_text));
                }
                ItemContent::SecureNote(note) => {
                    note.body = secret_string(notes_text);
                }
                ItemContent::Card(card) => {
                    card.cardholder_name =
                        non_empty_trimmed(&unlocked.detail_draft.cardholder_edit.text);
                    card.brand = non_empty_trimmed(&unlocked.detail_draft.card_brand_edit.text);
                    let num = unlocked
                        .detail_draft
                        .card_number_edit
                        .text
                        .trim()
                        .to_owned();
                    card.number = (!num.is_empty()).then(|| secret_string(num));
                    card.exp_month = unlocked
                        .detail_draft
                        .card_exp_month_edit
                        .text
                        .trim()
                        .parse::<u8>()
                        .ok();
                    card.exp_year = unlocked
                        .detail_draft
                        .card_exp_year_edit
                        .text
                        .trim()
                        .parse::<u16>()
                        .ok();
                    let cvv = unlocked.detail_draft.card_cvv_edit.text.trim().to_owned();
                    card.security_code = (!cvv.is_empty()).then(|| secret_string(cvv));
                    let pin = unlocked.detail_draft.card_pin_edit.text.trim().to_owned();
                    card.pin = (!pin.is_empty()).then(|| secret_string(pin));
                    card.billing_address =
                        non_empty_trimmed(&unlocked.detail_draft.card_billing_edit.text);
                    item.payload.notes =
                        (!notes_text.is_empty()).then(|| secret_string(notes_text));
                }
                ItemContent::Identity(id) => {
                    id.title = non_empty_trimmed(&unlocked.detail_draft.id_title_edit.text);
                    id.first_name = non_empty_trimmed(&unlocked.detail_draft.id_first_edit.text);
                    id.middle_name = non_empty_trimmed(&unlocked.detail_draft.id_middle_edit.text);
                    id.last_name = non_empty_trimmed(&unlocked.detail_draft.id_last_edit.text);
                    id.company = non_empty_trimmed(&unlocked.detail_draft.id_company_edit.text);
                    id.email = non_empty_trimmed(&unlocked.detail_draft.id_email_edit.text);
                    id.phone = non_empty_trimmed(&unlocked.detail_draft.id_phone_edit.text);
                    id.address1 = non_empty_trimmed(&unlocked.detail_draft.id_address1_edit.text);
                    id.city = non_empty_trimmed(&unlocked.detail_draft.id_city_edit.text);
                    id.state = non_empty_trimmed(&unlocked.detail_draft.id_state_edit.text);
                    id.postal_code = non_empty_trimmed(&unlocked.detail_draft.id_postal_edit.text);
                    id.country = non_empty_trimmed(&unlocked.detail_draft.id_country_edit.text);
                    id.birth_date =
                        non_empty_trimmed(&unlocked.detail_draft.id_birth_date_edit.text);
                    let ssn = unlocked.detail_draft.id_ssn_edit.text.trim().to_owned();
                    id.ssn = (!ssn.is_empty()).then(|| secret_string(ssn));
                    let pass = unlocked
                        .detail_draft
                        .id_passport_edit
                        .text
                        .trim()
                        .to_owned();
                    id.passport_number = (!pass.is_empty()).then(|| secret_string(pass));
                    let lic = unlocked.detail_draft.id_license_edit.text.trim().to_owned();
                    id.license_number = (!lic.is_empty()).then(|| secret_string(lic));
                    item.payload.notes =
                        (!notes_text.is_empty()).then(|| secret_string(notes_text));
                }
                ItemContent::SshKey(ssh) => {
                    let priv_k = unlocked.detail_draft.ssh_private_key_edit.text.clone();
                    if !priv_k.is_empty() {
                        ssh.private_key = secret_string(priv_k);
                    }
                    ssh.public_key = unlocked
                        .detail_draft
                        .ssh_public_key_edit
                        .text
                        .trim()
                        .to_owned();
                    ssh.fingerprint = unlocked
                        .detail_draft
                        .ssh_fingerprint_edit
                        .text
                        .trim()
                        .to_owned();
                    let pp = unlocked.detail_draft.ssh_passphrase_edit.text.clone();
                    ssh.passphrase = (!pp.is_empty()).then(|| secret_string(pp));
                    ssh.comment = non_empty_trimmed(&unlocked.detail_draft.ssh_comment_edit.text);
                    item.payload.notes =
                        (!notes_text.is_empty()).then(|| secret_string(notes_text));
                }
                ItemContent::ApiCredential(api) => {
                    api.service = non_empty_trimmed(&unlocked.detail_draft.api_service_edit.text);
                    api.endpoint = non_empty_trimmed(&unlocked.detail_draft.uri_edit.text);
                    let kid = unlocked.detail_draft.username_edit.text.trim().to_owned();
                    api.key_id = (!kid.is_empty()).then_some(kid);
                    let sec = unlocked.detail_draft.password_edit.text.clone();
                    if !sec.is_empty() {
                        api.secret = secret_string(sec);
                    }
                    let sec2 = unlocked.detail_draft.api_secondary_secret_edit.text.clone();
                    api.secondary_secret = (!sec2.is_empty()).then(|| secret_string(sec2));
                    api.scopes = unlocked
                        .detail_draft
                        .api_scopes_edit
                        .text
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    item.payload.notes =
                        (!notes_text.is_empty()).then(|| secret_string(notes_text));
                }
                ItemContent::Passkey(pk) => {
                    let mut uris = Vec::new();
                    let primary_uri = unlocked.detail_draft.uri_edit.text.trim().to_owned();
                    if !primary_uri.is_empty() {
                        uris.push(LoginUri::new(primary_uri, Some(MatchMode::Domain)));
                    }
                    for (edit, mode) in &unlocked.detail_draft.extra_uris {
                        let u = edit.text.trim();
                        if !u.is_empty() {
                            uris.push(LoginUri::new(u.to_owned(), Some(*mode)));
                        }
                    }
                    pk.uris = uris;
                    item.payload.notes =
                        (!notes_text.is_empty()).then(|| secret_string(notes_text));
                }
            }
            item.sync_metadata_from_payload();
            let id = item.metadata.id;
            let updated_entry = VaultListEntry::from_metadata(item.metadata.clone());
            let saved_item = item.clone();
            let was_new = unlocked.detail_draft.is_new_unsaved;
            if let Some(slot) = unlocked.items.iter_mut().find(|e| e.metadata.id == id) {
                *slot = updated_entry;
            } else {
                unlocked.items.insert(0, updated_entry);
            }
            unlocked.selected_id = Some(id);
            unlocked.item_cache.insert(id, saved_item.clone());
            unlocked.detail_draft.editing = false;
            unlocked.detail_draft.is_new_unsaved = false;
            unlocked.detail_draft.previous_selected_id = None;
            unlocked.recompute_filtered();
            to_save = Some(saved_item);
            unlocked.refresh_selected_strength();
            unlocked.set_toast(
                if was_new {
                    "Item created"
                } else {
                    "Item saved"
                },
                now,
                tx,
            );
        }
        if let (Some(item), Some(worker)) = (to_save, &self.worker) {
            let _ = worker.send(WorkerCommand::SaveItem {
                item: Box::new(item),
            });
        }
    }

    /// Move the selected item to Trash (or restore it if already in Trash).
    pub fn trash_or_restore_selected(&mut self, tx: &mut Tx) {
        let now = self.clock;
        let mut cmd: Option<WorkerCommand> = None;
        if let Some(unlocked) = self.unlocked_mut()
            && let Some(item_id) = unlocked.selected_id
        {
            if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == item_id) {
                if entry.metadata.is_deleted() {
                    entry.metadata.deleted_at_ms = None;
                    cmd = Some(WorkerCommand::RestoreItem { item_id });
                    unlocked.set_toast("Item restored from Trash", now, tx);
                } else {
                    entry.metadata.deleted_at_ms = Some(unlocked.totp_now_unix_secs * 1_000);
                    cmd = Some(WorkerCommand::TrashItem { item_id });
                    unlocked.set_toast("Item moved to Trash", now, tx);
                }
            }
            unlocked.recompute_filtered();
        }
        if let (Some(command), Some(worker)) = (cmd, &self.worker) {
            let _ = worker.send(command);
        }
    }

    /// Open the BP-48 Grant Agent Seat modal pre-selecting the current item (or first active item).
    pub fn open_grant_seat_modal(&mut self) {
        if let Some(unlocked) = self.unlocked_mut() {
            unlocked.seat_modal.reset();
            unlocked.seat_modal.open = true;
            if let Some(sel) = unlocked.selected_id {
                unlocked.seat_modal.selected_item_ids.push(sel);
            } else if let Some(first) = unlocked.items.iter().find(|e| !e.metadata.is_deleted()) {
                unlocked
                    .seat_modal
                    .selected_item_ids
                    .push(first.metadata.id);
            }
        }
    }

    /// Submit a BP-48 Grant Agent Seat request, enforcing cloud model disclosure acknowledgment.
    pub fn submit_grant_seat(&mut self, tx: &mut Tx) {
        let now = self.clock;
        let mut req_to_send: Option<GrantSeatRequest> = None;
        let has_worker = self.worker.is_some();
        if let Some(unlocked) = self.unlocked_mut() {
            if unlocked.seat_modal.label_edit.text.trim().is_empty() {
                unlocked.seat_modal.error_message =
                    Some("Enter a descriptive label for this agent seat.".to_owned());
                return;
            }
            if unlocked.seat_modal.selected_item_ids.is_empty() {
                unlocked.seat_modal.error_message =
                    Some("Select at least one vault item to scope this seat.".to_owned());
                return;
            }
            if unlocked.seat_modal.current_cloud_warning().is_some()
                && !unlocked.seat_modal.cloud_warning_acknowledged
            {
                unlocked.seat_modal.error_message = Some(
                    "Acknowledge the cloud model warning before granting a remote/hosted seat."
                        .to_owned(),
                );
                return;
            }

            let req = unlocked.seat_modal.build_request();
            let warning = unlocked.seat_modal.current_cloud_warning();
            if has_worker {
                req_to_send = Some(req);
                unlocked.seat_modal.reset();
            } else {
                // Standalone / headless mode: create a local summary + audit entry immediately.
                let seq = unlocked.seats.len() + 1;
                let grant_id = format!("seat-demo-{seq:03}");
                let is_cloud_model = cloud_model_warning(
                    &req.placement,
                    &req.model_disclosure,
                    req.provider_display_name.as_deref(),
                )
                .is_some();
                let scope_count = req.scope.item_ids.len();
                let summary = SeatGrantSummary {
                    grant_id: grant_id.clone(),
                    label: req.label.clone(),
                    status: "active".to_owned(),
                    expires_at_unix_secs: unlocked.totp_now_unix_secs + req.expires_in_secs,
                    allow_proposals: req.scope.allow_proposals,
                    is_cloud_model,
                    access_mode: req.access_mode,
                    scope_description: format!("{scope_count} scoped item(s)"),
                };
                unlocked.seats.insert(0, summary.clone());
                unlocked.audit_entries.insert(
                    0,
                    AgentAuditEntry {
                        occurred_at_ms: unlocked.totp_now_unix_secs * 1_000,
                        grant_id: grant_id.clone(),
                        label: req.label,
                        action: "grant".to_owned(),
                        target_summary: summary.scope_description.clone(),
                    },
                );
                unlocked.last_invite = Some(GrantedSeatInvite {
                    grant: summary,
                    invite_url: format!("privatebase://agent/v1/{grant_id}"),
                    cloud_warning: warning,
                });
                unlocked.rebuild_audit_rows();
                unlocked.seat_modal.reset();
                unlocked.set_toast("Agent seat granted", now, tx);
            }
        }
        if let (Some(request), Some(worker)) = (req_to_send, &self.worker) {
            let _ = worker.send(WorkerCommand::GrantSeat {
                request: Box::new(request),
            });
        }
    }

    /// Revoke an active BP-48 agent seat by `grant_id`.
    pub fn revoke_seat(&mut self, grant_id: &str, tx: &mut Tx) {
        let now = self.clock;
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::RevokeSeat {
                grant_id: grant_id.to_owned(),
                wipe_advisory: true,
            });
            return;
        }
        if let Some(unlocked) = self.unlocked_mut() {
            let mut label = String::new();
            if let Some(seat) = unlocked.seats.iter_mut().find(|s| s.grant_id == grant_id) {
                seat.status = "revoked".to_owned();
                label = seat.label.clone();
            }
            if !label.is_empty() {
                unlocked.audit_entries.insert(
                    0,
                    AgentAuditEntry {
                        occurred_at_ms: unlocked.totp_now_unix_secs * 1_000,
                        grant_id: grant_id.to_owned(),
                        label,
                        action: "revoke".to_owned(),
                        target_summary: "Seat revoked by vault owner".to_owned(),
                    },
                );
                unlocked.rebuild_audit_rows();
                unlocked.set_toast("Agent seat revoked", now, tx);
            }
        }
    }

    /// Merge a pending agent write proposal.
    pub fn merge_proposal(&mut self, proposal_id: &str, tx: &mut Tx) {
        let now = self.clock;
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::MergeProposal {
                proposal_id: proposal_id.to_owned(),
            });
            return;
        }
        if let Some(unlocked) = self.unlocked_mut() {
            unlocked.set_toast(format!("Proposal {proposal_id} merged"), now, tx);
        }
    }

    /// Reject a pending agent write proposal.
    pub fn reject_proposal(&mut self, proposal_id: &str, tx: &mut Tx) {
        let now = self.clock;
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::RejectProposal {
                proposal_id: proposal_id.to_owned(),
                reason: Some("Rejected in Arxiph".to_owned()),
            });
            return;
        }
        if let Some(unlocked) = self.unlocked_mut() {
            unlocked.set_toast(format!("Proposal {proposal_id} rejected"), now, tx);
        }
    }

    /// Zero-allocation row key lookup for `El::virtual_rows` (`"list/item/{uuid}"`).
    #[must_use]
    pub fn virtual_row_key(&self, filtered_index: usize) -> Cow<'_, str> {
        self.unlocked()
            .and_then(|u| u.filtered_indices.get(filtered_index).copied())
            .and_then(|idx| self.unlocked().and_then(|u| u.items.get(idx)))
            .map_or(Cow::Borrowed("list/item/missing"), |entry| {
                Cow::Borrowed(entry.row_key.as_str())
            })
    }

    /// Frame poll hook (`AppSpec::poll`).
    ///
    /// Strictly returns `false` when idle so Arxiph consumes **0% idle CPU at rest**.
    pub fn poll(&mut self, now: f64, tx: &mut Tx) -> bool {
        let prev_clock = self.clock;
        self.clock = now;
        let mut changed = false;

        // 1. Drain background worker events (if any).
        let mut events = Vec::new();
        if self.inbox.drain_into(&mut events) {
            for ev in events {
                self.apply_worker_event(ev, now, tx);
                changed = true;
            }
        }

        // 1b. Launch / return-to-foreground automatic unlock (one-shot per arm).
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
        if crate::desktop::auto_unlock::maybe_auto_unlock(self, tx) {
            changed = true;
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        if self.maybe_auto_biometric_unlock(tx) {
            changed = true;
        }

        // 1b'. Joined device: the first-sync wait may have timed out.
        if self.refresh_join_password_mode(now) {
            changed = true;
        }
        if let Some(fs) = self.first_sync.as_mut()
            && !fs.timeout_reached
            && fs.gates_workspace()
            && fs.timed_out(now)
        {
            fs.timeout_reached = true;
            changed = true;
        }

        // 1c. Automatic Sync & Devices status refresh, only while that panel is visible.
        self.poll_sync_status(now, tx);

        // 2. Drain debounced `Latest` search results (if any).
        if let Some(indices) = self.search_latest.take()
            && let Some(unlocked) = self.unlocked_mut()
        {
            unlocked.filtered_indices = indices;
            unlocked.list_rev = unlocked.list_rev.wrapping_add(1);
            changed = true;
        }

        // 3. Step active lock-screen rejected-auth shake ONLY while active.
        if let Some(locked) = self.locked_mut()
            && locked.step_shake(now, tx)
        {
            changed = true;
        }

        // 3b. Step the non-password unlock reveal ONLY while it is still advancing.
        if let Some(locked) = self.locked_mut()
            && locked.step_unlock_animation(now, tx)
        {
            changed = true;
        }

        // 4. Expire transient status toast ONLY when a deadline is armed and reached.
        if let Some(unlocked) = self.unlocked_mut()
            && let Some(until) = unlocked.toast_until
            && now >= until
        {
            unlocked.toast_message = None;
            unlocked.toast_until = None;
            changed = true;
        }

        // 5. Poll desktop auto-lock idle threshold & concealed clipboard countdown.
        if crate::desktop::security::poll_auto_lock_and_clipboard(self, prev_clock, now, tx) {
            changed = true;
        }

        // 5b. Animated device-invite QR (10 fps) only while a live invite is cycling; workerless
        // scenes keep the frame they were built with so snapshots stay deterministic.
        if self.worker.is_some()
            && let Some(unlocked) = self.unlocked_mut()
            && let Some(view) = unlocked.invite_broadcast.as_mut()
            && view.step(now, tx)
        {
            changed = true;
        }

        // 6. Live wall-clock TOTP feeding (strictly skipped in headless/workerless scenes so
        // deterministic snapshots remain at `SCENE_UNIX_SECS` with 0% idle CPU).
        if self.worker.is_some()
            && !rune::is_headless()
            && let Some(unlocked) = self.unlocked_mut()
        {
            let selected_totp_period = unlocked.selected_item.as_ref().and_then(|item| match &item
                .payload
                .content
            {
                ItemContent::Login(login) => login.totp.as_ref().map(|t| t.period()),
                _ => None,
            });
            if let Some(period) = selected_totp_period {
                let now_dur = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let now_secs = now_dur.as_secs();
                unlocked.totp_now_unix_secs = now_secs;
                if unlocked.views.poll_live_totp(true, now_secs, period, tx) {
                    changed = true;
                }
                let rem_ms = 1_000_u64
                    .saturating_sub((now_dur.as_millis() % 1_000) as u64)
                    .max(50);
                tx.wake_after_key(
                    crate::views_state::TOTP_WAKE_KEY,
                    Duration::from_millis(rem_ms),
                );
            } else {
                let _ = unlocked.views.poll_live_totp(false, 0, 0, tx);
            }
        }

        changed
    }

    /// Start the Face ID / Touch ID prompt automatically when the app launches or returns to the
    /// foreground onto a locked vault that has biometric unlock enrolled.
    ///
    /// Fires at most once per arm ([`AppState::auto_biometric_armed`]); a cancelled or failed
    /// prompt leaves the normal lock screen (biometric retry button, PIN, master password).
    /// Returns `true` when the prompt was started.
    pub fn maybe_auto_biometric_unlock(&mut self, tx: &mut Tx) -> bool {
        if !self.auto_biometric_armed
            || !self.biometric_unlock_enrolled
            || self.worker.is_none()
            || self.onboarding_stage != OnboardingStage::Complete
        {
            return false;
        }
        let Some(locked) = self.locked() else {
            return false;
        };
        if !locked.biometric_available
            || locked.unlocking
            || locked.is_first_run
            || locked.pending_recovery_kit_resume
            || locked.worker_startup_error.is_some()
            || locked.recovery_modal.open
        {
            return false;
        }
        self.auto_biometric_armed = false;
        self.trigger_biometric_unlock(tx);
        true
    }

    /// `true` while the Sync & Devices panel is on screen in a visible window.
    #[must_use]
    pub fn sync_panel_visible(&self) -> bool {
        self.worker.is_some()
            && self.desktop.window_visible
            && !self.desktop.window_minimized
            && self.settings_section == SettingsSection::SyncAndDevices
            && self
                .unlocked()
                .is_some_and(|u| matches!(u.nav, NavSection::Settings))
    }

    /// Refresh sync status every [`SYNC_STATUS_POLL_SECS`] while the Sync & Devices panel is
    /// visible (no timer and no worker traffic while it is hidden).
    fn poll_sync_status(&mut self, now: f64, tx: &mut Tx) {
        if !self.sync_panel_visible() {
            if self.sync_status_polled_at.take().is_some() {
                tx.cancel_wake(SYNC_STATUS_WAKE_KEY);
            }
            return;
        }
        if self
            .sync_status_polled_at
            .is_some_and(|at| now - at < SYNC_STATUS_POLL_SECS)
        {
            return;
        }
        if let Some(worker) = &self.worker {
            let _ = worker.send(WorkerCommand::RefreshSyncStatus);
        }
        self.sync_status_polled_at = Some(now);
        tx.wake_after_key(
            SYNC_STATUS_WAKE_KEY,
            Duration::from_secs_f64(SYNC_STATUS_POLL_SECS),
        );
    }

    /// Record a first-sync sample of a joined device and advance the screens it drives.
    pub fn apply_first_sync_progress(
        &mut self,
        progress: arxiph_store::FirstSyncProgress,
        now: f64,
        tx: &mut Tx,
    ) {
        let caught_up = progress.caught_up;
        let unlocked = self.session.is_unlocked();
        let fs = self.first_sync.get_or_insert_with(|| FirstSyncUi {
            started_at: now,
            ..FirstSyncUi::default()
        });
        let was_gating = fs.gates_workspace();
        fs.progress = progress;
        if !fs.timed_out(now) && !caught_up {
            let remaining =
                crate::onboarding_state::FIRST_SYNC_TIMEOUT_SECS - (now - fs.started_at);
            tx.wake_after_key(
                FIRST_SYNC_WAKE_KEY,
                Duration::from_secs_f64(remaining.max(0.05)),
            );
        }
        if was_gating && caught_up && unlocked {
            tx.announce("Your vault finished syncing", LiveRegion::Polite);
        }
        self.refresh_join_password_mode(now);
    }

    /// The window (or app) came back to the foreground: refresh a visible Sync & Devices panel on
    /// the next poll instead of waiting for the timer.
    pub fn on_foreground(&mut self) {
        self.sync_status_polled_at = None;
    }

    fn apply_worker_event(&mut self, event: WorkerEvent, now: f64, tx: &mut Tx) {
        match event {
            WorkerEvent::VaultOpened {
                vault_name,
                is_locked,
                is_first_run,
                onboarding_stage,
                parked_updates_count,
                biometric_available,
                biometric_label,
                keystore_status,
            } => {
                self.vault_name = vault_name;
                self.biometric_available = biometric_available;
                self.biometric_label = biometric_label.clone();
                self.keystore_status = keystore_status;
                self.onboarding_stage = onboarding_stage;

                match onboarding_stage {
                    OnboardingStage::NotStarted => {
                        if let Some(ob) = self.onboarding_mut() {
                            ob.biometric_available = biometric_available;
                            ob.biometric_label = biometric_label;
                            ob.passkey_available =
                                ctap_prompt::is_passkey_prf_supported_on_platform();
                            ob.keystore_status = keystore_status;
                        } else {
                            self.enter_onboarding_fresh();
                        }
                    }
                    OnboardingStage::RecoveryKitPending => {
                        if self.session.is_unlocked() {
                            self.lock(tx);
                        }
                        if is_locked && !self.session.is_locked() {
                            let mut locked = LockedState::default();
                            locked.is_first_run = false;
                            locked.pending_recovery_kit_resume = true;
                            locked.parked_updates_count = parked_updates_count;
                            locked.biometric_available = biometric_available;
                            locked.biometric_label = biometric_label;
                            locked.keystore_status = keystore_status;
                            self.session = VaultSession::Locked(locked);
                        } else if let Some(locked) = self.locked_mut() {
                            locked.is_first_run = false;
                            locked.pending_recovery_kit_resume = true;
                            locked.parked_updates_count = parked_updates_count;
                            locked.biometric_available = biometric_available;
                            locked.biometric_label = biometric_label;
                            locked.keystore_status = keystore_status;
                        }
                    }
                    OnboardingStage::MasterPasswordRequired => {
                        if self.session.is_unlocked() {
                            self.lock(tx);
                        }
                        self.enter_master_password_required();
                        if let Some(ob) = self.onboarding_mut() {
                            ob.biometric_available = biometric_available;
                            ob.biometric_label = biometric_label;
                            ob.keystore_status = keystore_status;
                        }
                        tx.announce(
                            "A master password is required to open this vault",
                            LiveRegion::Polite,
                        );
                    }
                    OnboardingStage::Complete => {
                        // If we are finishing a Join-from-device flow, stay in Onboarding until
                        // the immediately following `Unlocked` event lands us in Step 7.
                        let joining = self.onboarding().is_some_and(|ob| {
                            ob.joined_existing_account || ob.step == OnboardingStep::JoinDevice
                        });
                        if !joining {
                            if is_locked {
                                if self.session.is_unlocked() {
                                    self.lock(tx);
                                }
                                if !self.session.is_locked() {
                                    self.session = VaultSession::Locked(LockedState::default());
                                }
                            }
                            if let Some(locked) = self.locked_mut() {
                                locked.is_first_run = is_first_run;
                                locked.pending_recovery_kit_resume = false;
                                locked.parked_updates_count = parked_updates_count;
                                locked.biometric_available = biometric_available;
                                locked.biometric_label = biometric_label;
                                locked.keystore_status = keystore_status;
                            }
                        }
                    }
                }
            }
            WorkerEvent::Unlocked(_)
                if self.onboarding_stage == OnboardingStage::MasterPasswordRequired
                    || self
                        .onboarding()
                        .is_some_and(|ob| ob.password_required_only && !ob.master_password_set) =>
            {
                // Hard invariant: a vault without a master password never reaches the
                // workspace. The worker only reports `Unlocked` after `MasterPasswordConfigured`.
                tracing::warn!("ignored Unlocked while master password creation is pending");
            }
            WorkerEvent::AccountPasswordStatus { shared } => {
                if shared {
                    if let Some(fs) = self.first_sync.as_mut() {
                        fs.progress.account_password_shared = true;
                    } else {
                        self.first_sync = Some(FirstSyncUi {
                            progress: arxiph_store::FirstSyncProgress {
                                account_password_shared: true,
                                ..Default::default()
                            },
                            started_at: now,
                            dismissed: false,
                            timeout_reached: false,
                        });
                    }
                }
                self.refresh_join_password_mode(now);
            }
            WorkerEvent::FirstSyncProgress(progress) => {
                self.apply_first_sync_progress(progress, now, tx);
            }
            WorkerEvent::ItemPendingSync { item_id } => {
                if let Some(unlocked) = self.unlocked_mut()
                    && unlocked.selected_id == Some(item_id)
                {
                    // Not an error: reloaded once the next sync change lands.
                    unlocked.selected_pending_sync = Some(item_id);
                }
            }
            WorkerEvent::AccountPasswordNeededForInvite => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked
                        .security_prompt
                        .open(SecurityPromptKind::ShareAccountPassword);
                    tx.announce(
                        "Confirm your master password to add a device",
                        LiveRegion::Polite,
                    );
                }
            }
            WorkerEvent::PinUnlockAvailability { available } => {
                // The lock screen offers the PIN first whenever it is available.
                self.pin_unlock_available = available;
            }
            WorkerEvent::BiometricEnrollmentChanged { enrolled, message } => {
                self.biometric_unlock_enrolled = enrolled;
                if !message.is_empty()
                    && let Some(unlocked) = self.unlocked_mut()
                {
                    unlocked.set_toast(message, now, tx);
                }
            }
            WorkerEvent::PasskeyEnrollmentChanged { enrolled } => {
                self.passkey_unlock_enrolled = enrolled;
            }
            WorkerEvent::BiometricEnrollmentFailed { message } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_error_toast(message, now, tx);
                } else if let Some(ob) = self.onboarding_mut() {
                    ob.biometric_enrolling = false;
                    ob.error_message = Some(message);
                }
            }
            WorkerEvent::PinEnrollmentChanged { enrolled } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(
                        if enrolled {
                            "PIN unlock enabled"
                        } else {
                            "PIN unlock removed"
                        },
                        now,
                        tx,
                    );
                }
            }
            WorkerEvent::MasterPasswordConfigured => {
                self.onboarding_stage = OnboardingStage::Complete;
                if let Some(ob) = self.onboarding_mut() {
                    ob.master_password_set = true;
                    ob.creating_vault = false;
                    ob.wipe_password_buffers();
                    ob.status_message = Some("Master password created.".to_owned());
                }
                tx.announce("Master password created", LiveRegion::Polite);
            }
            WorkerEvent::VaultSuspended { closed } => {
                if !closed {
                    tracing::warn!("vault database stayed open while suspending");
                }
                // Backgrounded: arm one automatic biometric prompt for the next foreground, and
                // wait for the worker to republish enrollment once the vault reopens.
                self.biometric_unlock_enrolled = false;
                self.passkey_unlock_enrolled = false;
                self.auto_biometric_armed = true;
            }
            WorkerEvent::Unlocked(mut snapshot) => {
                // Whichever attempt unlocked, no security-key result is pending any more.
                self.passkey_attempt = None;
                let proposal_requests = std::mem::take(&mut snapshot.agent_proposal_requests);
                let mut st = ZeroizingVaultState::from_snapshot(*snapshot);

                // Hard invariant: never enter the workspace while Recovery Kit confirmation is
                // pending (either newly created in Step 3 or resumed after a crash/quit).
                let joining_existing = self.onboarding().is_some_and(|ob| {
                    ob.joined_existing_account || ob.step == OnboardingStep::JoinDevice
                });
                let must_confirm_kit = !joining_existing
                    && (self.onboarding_stage == OnboardingStage::RecoveryKitPending
                        || self
                            .onboarding()
                            .is_some_and(|ob| !ob.recovery_kit_confirmed));

                if must_confirm_kit {
                    self.onboarding_stage = OnboardingStage::RecoveryKitPending;
                    let need_prepare = if let Some(ob) = self.onboarding_mut() {
                        ob.creating_vault = false;
                        ob.vault_created = true;
                        ob.step = OnboardingStep::RecoveryKit;
                        ob.pending_vault = Some(Box::new(st));
                        ob.error_message = None;
                        ob.recovery_artifact.is_none()
                    } else {
                        let ob = OnboardingState::resume_at_recovery_kit(
                            Box::new(st),
                            self.biometric_available,
                            self.biometric_label.clone(),
                            ctap_prompt::is_passkey_prf_supported_on_platform(),
                            self.keystore_status,
                        );
                        self.session = VaultSession::Onboarding(Box::new(ob));
                        true
                    };
                    if need_prepare && let Some(worker) = &self.worker {
                        let _ = worker.send(WorkerCommand::PrepareRecoveryKit);
                    }
                    tx.instant();
                    tx.announce(
                        "Save and confirm your Recovery Kit to continue",
                        LiveRegion::Polite,
                    );
                    return;
                }

                // Back where the user was before the lock (same vault only).
                let mut resume = self.resume.take().filter(|r| r.is_for(&st.vault_name));
                let restored = resume.as_mut().map(|r| r.apply_to(&mut st));
                let reload = if restored.is_some_and(|r| r.selection) {
                    st.selected_id.filter(|_| !st.detail_draft.is_new_unsaved)
                } else if let Some(first_idx) = st.filtered_indices.first().copied()
                    && let Some(first_id) = st.items.get(first_idx).map(|e| e.metadata.id)
                {
                    st.selected_id = Some(first_id);
                    Some(first_id)
                } else {
                    None
                };
                if let (Some(item_id), Some(worker)) = (reload, &self.worker) {
                    let _ = worker.send(WorkerCommand::LoadItem { item_id });
                }
                let resumed_nav = resume.is_some().then(|| st.nav.clone());
                self.onboarding_stage = OnboardingStage::Complete;
                self.session = VaultSession::Unlocked(Box::new(st));
                if let (Some(point), Some(restored), Some(nav)) = (&resume, restored, resumed_nav) {
                    point.apply_layout(&mut self.responsive, restored.selection);
                    if let (Some(cmd), Some(worker)) =
                        (self.nav_refresh_command(&nav), &self.worker)
                    {
                        let _ = worker.send(cmd);
                    }
                }
                drop(resume);
                // Unlocked by any method: a later manual lock must not auto-prompt biometrics.
                self.auto_biometric_armed = false;
                self.desktop.auto_unlock_rearm_on_focus = false;
                crate::desktop::agent_requests::sync_proposal_requests(self, proposal_requests);
                if let Some(worker) = &self.worker {
                    let _ = worker.send(WorkerCommand::RefreshSyncStatus);
                    let _ = worker.send(WorkerCommand::FeatureViews(
                        crate::feature_views_state::FeatureViewsCommand::RefreshSharedVaults,
                    ));
                    let _ = worker.send(WorkerCommand::Desktop(
                        crate::desktop_state::DesktopCommand::EnsureMcpToken,
                    ));
                    if self.desktop.mcp_server.enabled {
                        let host = self.desktop.mcp_server.host_edit.text.trim().to_owned();
                        let port_text = self.desktop.mcp_server.port_edit.text.trim().to_owned();
                        if let Ok(addr) =
                            crate::desktop::mcp_server::validate_mcp_bind_input(&host, &port_text)
                        {
                            let _ = worker.send(WorkerCommand::Desktop(
                                crate::desktop_state::DesktopCommand::StartMcpServer {
                                    host: addr.ip().to_string(),
                                    port: addr.port(),
                                },
                            ));
                        }
                    }
                }
                tx.instant();
                tx.announce("Vault unlocked", LiveRegion::Polite);
            }
            WorkerEvent::VaultRefreshed(mut snapshot) => {
                let proposal_requests = std::mem::take(&mut snapshot.agent_proposal_requests);
                if self.session.is_unlocked() {
                    crate::desktop::agent_requests::sync_proposal_requests(self, proposal_requests);
                }
                let worker = self.worker.clone();
                let passkeys_open =
                    matches!(self.unlocked().map(|u| &u.nav), Some(NavSection::Passkeys));
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.apply_snapshot(*snapshot);
                    // The open item changed on another device (or here): show the new version.
                    let changed = unlocked.drop_changed_cached_items();
                    // An item whose key or payload was still syncing: try again now.
                    let pending = unlocked
                        .selected_pending_sync
                        .take()
                        .filter(|id| unlocked.selected_id == Some(*id));
                    if let (Some(item_id), Some(worker)) = (changed.or(pending), &worker) {
                        let _ = worker.send(WorkerCommand::LoadItem { item_id });
                    }
                    // The Passkeys view lists decrypted passkey items: reload it while shown.
                    if passkeys_open && let Some(worker) = &worker {
                        let _ = worker.send(WorkerCommand::FeatureViews(
                            crate::feature_views_state::FeatureViewsCommand::RefreshPasskeys,
                        ));
                    }
                } else if let Some(ob) = self.onboarding_mut() {
                    if let Some(pending) = ob.pending_vault.as_mut() {
                        pending.apply_snapshot(*snapshot);
                    } else {
                        ob.pending_vault =
                            Some(Box::new(ZeroizingVaultState::from_snapshot(*snapshot)));
                    }
                }
            }
            WorkerEvent::VaultSecurityLevelUpdated {
                security_level,
                items_rewrapped,
            } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.security_level = security_level;
                    unlocked.security_level_blocked = None;
                    unlocked.set_toast(
                        format!(
                            "Vault security level set to {} ({items_rewrapped} item(s) re-wrapped)",
                            security_level.display_label()
                        ),
                        now,
                        tx,
                    );
                }
            }
            WorkerEvent::VaultSecurityLevelBlocked {
                target_level,
                participants,
            } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.security_level_blocked = Some((target_level, participants));
                    tx.announce(
                        format!(
                            "Cannot switch to {} until incompatible seats or devices are re-enrolled",
                            target_level.display_label()
                        ),
                        LiveRegion::Assertive,
                    );
                }
            }
            WorkerEvent::VaultLocked { .. } => {
                if self.session.is_unlocked() {
                    self.lock(tx);
                }
            }
            WorkerEvent::PasskeyUnlockFailed { attempt, failure } => {
                self.handle_passkey_unlock_failed(attempt, failure, now, tx);
            }
            WorkerEvent::UnlockRejected { message, .. } => {
                if let Some(locked) = self.locked_mut() {
                    locked.trigger_reject_shake(message, now, tx);
                    tx.announce("Unlock failed", LiveRegion::Assertive);
                } else if let Some(ob) = self.onboarding_mut() {
                    ob.creating_vault = false;
                    ob.error_message = Some(message);
                    tx.announce("Vault setup failed", LiveRegion::Assertive);
                }
            }
            WorkerEvent::ItemLoaded(item) => {
                if crate::contacts_dispatch::share_item_loaded(self, &item)
                    && let Some(unlocked) = self.unlocked_mut()
                {
                    unlocked
                        .item_cache
                        .insert(item.metadata.id, (*item).clone());
                }
                if let Some(unlocked) = self.unlocked_mut()
                    && unlocked.selected_id == Some(item.metadata.id)
                {
                    // An open edit of this item (kept across a lock) keeps the typed values.
                    let editing_this = unlocked.detail_draft.editing
                        && unlocked.detail_draft.item_id == Some(item.metadata.id);
                    if !editing_this {
                        unlocked.detail_draft.load_from_item(&item);
                    }
                    unlocked
                        .item_cache
                        .insert(item.metadata.id, (*item).clone());
                    unlocked.selected_item = Some(*item);
                    unlocked.refresh_selected_strength();
                }
            }
            WorkerEvent::ItemSaved { metadata } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    let updated = VaultListEntry::from_metadata(metadata.clone());
                    if let Some(slot) = unlocked
                        .items
                        .iter_mut()
                        .find(|e| e.metadata.id == metadata.id)
                    {
                        *slot = updated;
                    } else {
                        unlocked.items.insert(0, updated);
                    }
                    unlocked.recompute_filtered();
                }
            }
            WorkerEvent::RecoveryKitReady(artifact) => {
                self.handle_recovery_kit_ready(*artifact, tx);
            }
            WorkerEvent::RecoveryKitConfirmed => {
                self.handle_recovery_kit_confirmed(now, tx);
            }
            WorkerEvent::RecoveryKitConfirmRejected { message } => {
                self.handle_recovery_kit_confirm_rejected(message, tx);
            }
            WorkerEvent::OnboardingBiometricEnrolled => {
                self.biometric_unlock_enrolled = true;
                if let Some(ob) = self.onboarding_mut() {
                    ob.biometric_enrolling = false;
                    ob.biometric_enabled = true;
                    ob.error_message = None;
                    ob.status_message = Some(format!("{} enabled.", ob.biometric_label));
                    tx.announce("Biometric unlock enabled", LiveRegion::Polite);
                }
            }
            WorkerEvent::OnboardingPasskeyEnrolled => {
                self.passkey_unlock_enrolled = true;
                if let Some(ob) = self.onboarding_mut() {
                    ob.passkey_enrolling = false;
                    ob.passkey_enabled = true;
                    ob.error_message = None;
                    ob.status_message = Some("Hardware security key enrolled.".to_owned());
                    tx.announce("Hardware security key enrolled", LiveRegion::Polite);
                }
            }
            WorkerEvent::RecoveryResetSucceeded => {
                if let Some(locked) = self.locked_mut() {
                    locked.recovery_modal.clear_and_close();
                    locked.mark_unlock_verified(now, tx);
                }
            }
            WorkerEvent::UnlockVerified => {
                if let Some(locked) = self.locked_mut() {
                    locked.mark_unlock_verified(now, tx);
                }
            }
            WorkerEvent::SeatGranted(invite) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.last_invite = Some(*invite);
                    unlocked.set_toast("Agent seat granted", now, tx);
                }
            }
            WorkerEvent::SeatRevoked { grant_id } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    if let Some(seat) = unlocked.seats.iter_mut().find(|s| s.grant_id == grant_id) {
                        seat.status = "revoked".to_owned();
                    }
                    unlocked.set_toast("Agent seat revoked", now, tx);
                }
            }
            WorkerEvent::ProposalResolved { merged, .. } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(
                        if merged {
                            "Agent proposal merged"
                        } else {
                            "Agent proposal rejected"
                        },
                        now,
                        tx,
                    );
                }
            }
            WorkerEvent::PrimarySecretCopied { label, value } => {
                self.copy_secret_value(&label, value.expose_secret(), tx);
            }
            WorkerEvent::PasswordHistoryLoaded { item_id, snapshots } => {
                if let Some(unlocked) = self.unlocked_mut()
                    && unlocked.selected_id == Some(item_id)
                {
                    unlocked.password_history = snapshots;
                }
            }
            WorkerEvent::AttachmentDownloaded {
                file_name,
                dest_path,
            } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(
                        format!("Saved {file_name} to {}", dest_path.display()),
                        now,
                        tx,
                    );
                }
            }
            WorkerEvent::PrivateFileSaved { label, dest_path } => {
                let msg = format!("Saved {label} to {}", dest_path.display());
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(msg, now, tx);
                } else if let Some(ob) = self.onboarding_mut() {
                    ob.pdf_saved_path = Some(dest_path);
                    ob.status_message = Some(msg.clone());
                    tx.announce(msg, LiveRegion::Polite);
                } else {
                    tx.announce(msg, LiveRegion::Polite);
                }
            }
            WorkerEvent::SyncStatusUpdated(summary) => {
                if let Some(locked) = self.locked_mut() {
                    locked.parked_updates_count = summary.parked_updates;
                }
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.sync_summary = Some(*summary);
                    unlocked.vd_connecting = false;
                }
            }
            WorkerEvent::SyncNowFinished(result) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.sync_now_running = false;
                    let announce = match &result {
                        Ok(_) => "Sync finished".to_owned(),
                        Err(message) => message.clone(),
                    };
                    unlocked.sync_now_result = Some(result);
                    tx.announce(announce, LiveRegion::Polite);
                }
            }
            WorkerEvent::DeviceNamesUpdated(names) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_device_names(names);
                }
            }
            WorkerEvent::OwnDeviceNameSaved { name } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.device_name_dirty = false;
                    unlocked
                        .device_name_edit
                        .replace_text(name.clone().unwrap_or_default());
                    let msg = match name {
                        Some(name) => format!("This device is now called {name}"),
                        None => "This device's name was cleared".to_owned(),
                    };
                    unlocked.set_toast(msg, now, tx);
                }
            }
            WorkerEvent::SyncInspectorLoaded { report_text } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.sync_inspector_text = Some(report_text);
                    unlocked.set_toast("Loaded sync diagnostics report", now, tx);
                }
            }
            WorkerEvent::KnownPeersUpdated(peers) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.known_peers = peers;
                }
            }
            WorkerEvent::DeviceInviteCreated { invite_token } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.pending_device_invite = Some(invite_token);
                    unlocked.invite_broadcast = None;
                    unlocked.set_toast("Created single-use device invite", now, tx);
                }
            }
            WorkerEvent::InviteBroadcastReady { encoder } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    let mut view = crate::invite_scan_state::InviteBroadcastView::new(encoder);
                    let _ = view.step(now, tx);
                    unlocked.invite_broadcast = Some(view);
                }
            }
            WorkerEvent::InviteBroadcastUpdate(ev) => {
                if let Some(unlocked) = self.unlocked_mut()
                    && let Some(view) = unlocked.invite_broadcast.as_mut()
                {
                    view.apply(&ev);
                    match &ev {
                        arxiph_store::invite_transfer::BroadcastEvent::PhoneConnected => {
                            tx.announce("Phone connected; receiving invite", LiveRegion::Polite);
                        }
                        arxiph_store::invite_transfer::BroadcastEvent::SasReady { words } => {
                            tx.announce(
                                format!(
                                    "Phone received the invite. Check that it shows {}",
                                    words.join(" ")
                                ),
                                LiveRegion::Assertive,
                            );
                        }
                        _ => {}
                    }
                    if view.is_animating() {
                        let _ = view.step(now, tx);
                    } else {
                        tx.cancel_wake(crate::invite_scan_state::INVITE_QR_WAKE_KEY);
                    }
                }
            }
            WorkerEvent::InviteBroadcastConfirmed { approved } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    if let Some(view) = unlocked.invite_broadcast.as_mut() {
                        view.phase = if approved {
                            crate::invite_scan_state::BroadcastPhase::Linked
                        } else {
                            crate::invite_scan_state::BroadcastPhase::Rejected
                        };
                    }
                    if approved {
                        // The invite is spent; never leave it on screen or in memory.
                        unlocked.pending_device_invite = None;
                        unlocked.set_toast("Phone approved. It is joining your vault.", now, tx);
                    } else {
                        unlocked.set_toast("Rejected the phone. The invite stays unused.", now, tx);
                    }
                }
            }
            WorkerEvent::InviteScanUpdate(status) => {
                if let Some(unlocked) = self.unlocked_mut()
                    && let Some(scan) = unlocked.settings_invite_scan.as_mut()
                {
                    scan.apply_status(&status);
                    match &scan.phase {
                        crate::invite_scan_state::PhoneScanPhase::AwaitingConfirmation(words) => {
                            tx.announce(
                                format!(
                                    "Invite received. Check that your other device shows {}",
                                    words.join(" ")
                                ),
                                LiveRegion::Assertive,
                            );
                        }
                        crate::invite_scan_state::PhoneScanPhase::Failed(message) => {
                            tx.announce(message.clone(), LiveRegion::Assertive);
                        }
                        _ => {}
                    }
                }
                if let Some(ob) = self.onboarding_mut() {
                    ob.scan.apply_status(&status);
                    if let crate::invite_scan_state::PhoneScanPhase::AwaitingConfirmation(words) =
                        &ob.scan.phase
                    {
                        tx.announce(
                            format!(
                                "Invite received. Check that your other device shows {}",
                                words.join(" ")
                            ),
                            LiveRegion::Assertive,
                        );
                    }
                }
            }
            WorkerEvent::LanJoinCode(code) => {
                let phase = crate::invite_scan_state::PhoneScanPhase::ConfirmCode(code.clone());
                if let Some(unlocked) = self.unlocked_mut()
                    && let Some(scan) = unlocked.settings_invite_scan.as_mut()
                {
                    scan.phase = phase.clone();
                }
                if let Some(ob) = self.onboarding_mut() {
                    ob.scan.phase = phase;
                }
                tx.announce(
                    format!("Wi-Fi pairing code {code}. Confirm it on your other device."),
                    LiveRegion::Assertive,
                );
            }
            WorkerEvent::InviteScanJoined => {
                if self.session.is_unlocked() {
                    self.lock(tx);
                }
                if let Some(ob) = self.onboarding_mut() {
                    ob.scan.phase = crate::invite_scan_state::PhoneScanPhase::Joined;
                    ob.scan.wipe();
                    ob.error_message = None;
                }
                // The joined vault has no unlock method yet: creating this device's master
                // password is mandatory before the vault can be opened.
                self.enter_master_password_required();
                tx.announce(
                    "Joined your account. Syncing from your other device.",
                    LiveRegion::Polite,
                );
            }
            WorkerEvent::InviteScanCancelled => {
                if let Some(ob) = self.onboarding_mut() {
                    ob.scan.reset();
                }
                if let Some(unlocked) = self.unlocked_mut()
                    && unlocked.settings_invite_scan.as_ref().is_some_and(|scan| {
                        !matches!(
                            scan.phase,
                            crate::invite_scan_state::PhoneScanPhase::Failed(_)
                        )
                    })
                {
                    unlocked.settings_invite_scan = None;
                }
            }
            WorkerEvent::LanPairingOfferCreated(offer) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.lan_pairing_offer = Some(*offer);
                    unlocked.set_toast("LAN pairing QR ready", now, tx);
                }
            }
            WorkerEvent::LanPairingConfirmationsUpdated(pending) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.pending_lan_confirmations = pending;
                }
            }
            WorkerEvent::ParkStatusUpdated { parked_updates } => {
                if let Some(locked) = self.locked_mut() {
                    locked.parked_updates_count = parked_updates;
                }
                if let Some(unlocked) = self.unlocked_mut()
                    && let Some(summary) = unlocked.sync_summary.as_mut()
                {
                    summary.parked_updates = parked_updates;
                }
            }
            WorkerEvent::RecoveryStatusChanged(status) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.recovery_status = Some(*status);
                }
            }
            WorkerEvent::RecoveryCenterUpdated {
                status,
                devices,
                factors,
                key_gates,
            } => {
                self.biometric_unlock_enrolled = key_gates
                    .iter()
                    .any(|g| matches!(g.kind, privatebase::KeyGateKind::Biometric(_)));
                self.passkey_unlock_enrolled = key_gates
                    .iter()
                    .any(|g| matches!(g.kind, privatebase::KeyGateKind::PasskeyPrf));
                if let Some(unlocked) = self.unlocked_mut() {
                    let was_enrolling = unlocked.passkey_enrolling;
                    unlocked.passkey_enrolling = false;
                    unlocked.recovery_status = Some(*status);
                    unlocked.recovery_devices = devices;
                    unlocked.recovery_factors = factors;
                    unlocked.key_gates = key_gates;
                    if was_enrolling {
                        unlocked.set_toast("Hardware security key enrolled", now, tx);
                    }
                }
            }
            WorkerEvent::QrApprovalChallenge {
                request_code,
                sas_words,
            } => {
                if let Some(ob) = self.onboarding_mut() {
                    ob.join_request_pending = false;
                    ob.qr_request_uri = Some(request_code.clone());
                    ob.qr_sas_words = Some(sas_words.clone());
                    ob.error_message = None;
                }
                if let Some(locked) = self.locked_mut() {
                    locked.qr_approval_request_uri = Some(request_code.clone());
                    locked.qr_approval_sas_words = Some(sas_words.clone());
                }
                if let Some(unlocked) = self.unlocked_mut() {
                    let sas_joined = sas_words.join(" · ");
                    unlocked.pending_qr_approval = Some((request_code, sas_words));
                    unlocked.set_toast(format!("Verify 4-word SAS: {sas_joined}"), now, tx);
                }
            }
            WorkerEvent::QrRecoveryCompleted { device_id_hex } => {
                if let Some(ob) = self.onboarding_mut() {
                    ob.join_request_pending = false;
                    ob.qr_request_uri = None;
                    ob.qr_sas_words = None;
                }
                if self.onboarding().is_some() {
                    // Device approval delivers the account but no unlock method for this device.
                    self.enter_master_password_required();
                    if let Some(ob) = self.onboarding_mut() {
                        ob.status_message = Some(
                            "Device approved. Create a master password for this device to open your vault."
                                .to_owned(),
                        );
                    }
                }
                if let Some(locked) = self.locked_mut() {
                    locked.qr_approval_request_uri = None;
                    locked.qr_approval_sas_words = None;
                    locked.recovery_modal.clear_and_close();
                }
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.pending_qr_approval = None;
                    unlocked.set_toast(
                        format!(
                            "Approved device {}",
                            device_id_hex.chars().take(12).collect::<String>()
                        ),
                        now,
                        tx,
                    );
                }
            }
            WorkerEvent::AgentProposalArrived {
                proposal_id,
                seat_label,
            } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(
                        format!(
                            "Agent proposal arrived from {seat_label} ({})",
                            proposal_id.chars().take(8).collect::<String>()
                        ),
                        now,
                        tx,
                    );
                }
            }
            WorkerEvent::PairedIpcClientsUpdated(clients) => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.paired_ipc_clients = clients;
                }
            }
            WorkerEvent::ServerMetadataReportLoaded { summary } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(summary, now, tx);
                }
            }
            WorkerEvent::AccountErasureOutcome {
                dry_run,
                summary,
                receipt_json: _,
            } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.set_toast(
                        if dry_run {
                            format!("Dry run: {summary}")
                        } else {
                            summary
                        },
                        now,
                        tx,
                    );
                }
            }
            WorkerEvent::Views(ev) => {
                crate::views_state::apply_views_event(self, ev, now, tx);
            }
            WorkerEvent::Contacts(ev) => {
                crate::contacts_dispatch::apply_contacts_event(self, ev, now, tx);
            }
            WorkerEvent::ScannedPayload { payload } => {
                let bytes = payload.expose_secret().to_vec();
                if !crate::contacts_dispatch::route_scanned_payload(self, bytes, tx)
                    && let Some(worker) = &self.worker
                {
                    let _ = worker.send(WorkerCommand::InviteScanSubmit {
                        payload,
                        pasted: false,
                    });
                }
            }
            WorkerEvent::FeatureViews(ev) => {
                if let Some(ob) = self.onboarding_mut() {
                    match ev {
                        FeatureViewsEvent::ImportPreviewReady(preview) => {
                            let total = preview.total_items;
                            let detected = preview.format;
                            ob.import_state.busy = false;
                            ob.import_state.error_message = None;
                            ob.import_state.detected_import_format = Some(detected);
                            ob.import_state.selected_import_format = detected;
                            if detected != arxiph_import::ImportFormat::GenericCsv {
                                ob.import_state.csv_mapping_preview = None;
                                ob.import_state.csv_column_mapping.clear();
                            }
                            ob.import_state.preview = Some(*preview);
                            ob.import_state.step = ImportWizardStep::Preview;
                            ob.status_message = Some(format!(
                                "Detected {} — {} item{} ready to import",
                                crate::feature_views_state::import_format_label(detected),
                                total,
                                if total == 1 { "" } else { "s" },
                            ));
                            tx.announce(
                                format!("Import preview ready with {total} items"),
                                LiveRegion::Polite,
                            );
                        }
                        FeatureViewsEvent::ImportCsvMappingReady(mapping) => {
                            ob.import_state.csv_column_mapping = mapping.column_kinds.clone();
                            ob.import_state.csv_mapping_preview = Some(*mapping);
                        }
                        FeatureViewsEvent::ImportCommitted(report) => {
                            let imported = report.imported_items;
                            ob.import_state.busy = false;
                            ob.import_state.error_message = None;
                            ob.import_state.last_import_report = Some(*report);
                            ob.import_state.step = ImportWizardStep::Complete;
                            ob.import_state.source_bytes = None;
                            ob.import_state
                                .import_password_edit
                                .replace_text(String::new());
                            ob.status_message = Some(format!("Imported {imported} item(s)"));
                            tx.announce(
                                format!("Imported {imported} items into your vault"),
                                LiveRegion::Polite,
                            );
                        }
                        FeatureViewsEvent::Error { message } => {
                            ob.import_state.busy = false;
                            ob.import_state.error_message = Some(message.clone());
                            ob.error_message = Some(message);
                        }
                        _ => {}
                    }
                } else {
                    crate::feature_views_state::apply_feature_views_event(self, ev, now, tx);
                }
            }
            WorkerEvent::Desktop(ev) => {
                crate::desktop::apply_desktop_event(self, ev, now, tx);
            }
            WorkerEvent::LiveSurfaceChanged(surface) => {
                // Reload only what is on screen; an off-screen surface loads when opened.
                let on_screen = self.unlocked().is_some_and(|u| {
                    nav_live_surface(&u.nav, self.settings_section) == Some(surface)
                });
                if on_screen
                    && let Some(nav) = self.unlocked().map(|u| u.nav.clone())
                    && let (Some(cmd), Some(worker)) =
                        (self.nav_refresh_command(&nav), &self.worker)
                {
                    let _ = worker.send(cmd);
                }
            }
            WorkerEvent::Error { message } => {
                if let Some(unlocked) = self.unlocked_mut() {
                    unlocked.passkey_enrolling = false;
                    unlocked.set_toast(message, now, tx);
                } else if let Some(ob) = self.onboarding_mut() {
                    ob.creating_vault = false;
                    ob.confirming_kit = false;
                    ob.join_request_pending = false;
                    ob.biometric_enrolling = false;
                    ob.passkey_enrolling = false;
                    ob.error_message = Some(message);
                } else if let Some(locked) = self.locked_mut() {
                    if locked.unlocking {
                        locked.trigger_reject_shake(message, now, tx);
                    } else {
                        locked.error_message = Some(message);
                    }
                }
            }
        }
    }
}

/// The non-snapshot [`LiveSurface`] that `nav` displays (the vault snapshot reloads on its own).
fn nav_live_surface(nav: &NavSection, settings: SettingsSection) -> Option<LiveSurface> {
    match nav {
        NavSection::Sends => Some(LiveSurface::Sends),
        NavSection::Requests => Some(LiveSurface::Requests),
        NavSection::Contacts | NavSection::ContactsInbox => Some(LiveSurface::Contacts),
        NavSection::Settings if settings == SettingsSection::Account => Some(LiveSurface::Contacts),
        NavSection::EmergencyAccess => Some(LiveSurface::EmergencyAccess),
        NavSection::TravelMode => Some(LiveSurface::TravelMode),
        _ => None,
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn parse_totp_draft(raw: &str) -> Result<TotpSecret, arxiph_core::totp::TotpError> {
    if raw.to_ascii_lowercase().starts_with("otpauth://") {
        TotpSecret::from_otpauth_uri(raw)
    } else {
        TotpSecret::from_base32(raw, TotpAlgorithm::Sha1, 6, 30, None, None)
    }
}

fn activity_action_label(action: ActivityAction) -> &'static str {
    match action {
        ActivityAction::ItemViewed => "viewed",
        ActivityAction::PasswordCopied => "copied password",
        ActivityAction::TotpCopied => "copied TOTP",
        ActivityAction::Autofilled => "autofilled",
        ActivityAction::SendCreated => "created send",
        ActivityAction::RequestReceived => "received request",
        ActivityAction::VaultUnlocked => "unlocked vault",
        ActivityAction::AgentSeatRead => "agent read",
        ActivityAction::AgentSeatProposal => "agent proposal",
        ActivityAction::TravelModeEnabled => "enabled travel mode",
        ActivityAction::TravelModeDisabled => "disabled travel mode",
        ActivityAction::EmergencyAccessRequested => "requested emergency access",
        ActivityAction::EmergencyAccessResolved => "resolved emergency access",
        ActivityAction::EmergencyAccessCompleted => "completed emergency access",
        ActivityAction::SecurityLevelChanged => "changed vault security level",
        ActivityAction::HandleClaimed => "claimed a handle",
        ActivityAction::HandleChanged => "changed handle",
        ActivityAction::HandleReleased => "released handle",
        ActivityAction::ContactIdentityReset => "reset security code",
        ActivityAction::ContactAdded => "added a contact",
        ActivityAction::ContactVerified => "verified a contact",
        ActivityAction::ContactKeyChangeAccepted => "accepted a contact's new code",
        ActivityAction::ContactBlocked => "blocked a contact",
        ActivityAction::ContactRemoved => "removed a contact",
        ActivityAction::SharedWithContact => "shared with a contact",
        ActivityAction::ReceivedFromContact => "saved a share from a contact",
    }
}

fn format_relative_timestamp(event_ms: u64, now_ms: u64) -> String {
    let delta_secs = now_ms.saturating_sub(event_ms) / 1_000;
    if delta_secs < 60 {
        format!("{delta_secs}s ago")
    } else if delta_secs < 3_600 {
        format!("{}m ago", delta_secs / 60)
    } else if delta_secs < 86_400 {
        format!("{}h ago", delta_secs / 3_600)
    } else {
        format!("{}d ago", delta_secs / 86_400)
    }
}

// ---------------------------------------------------------------------------
// Deterministic Scene Fixtures (`--scene <name> --tree <path> --snap <path>`)
// ---------------------------------------------------------------------------

/// Named scene setup entry matching `AppSpec::scenes`.
pub type SceneEntry = (&'static str, fn(&mut AppState));

/// Registered named scenes for `AppSpec::scenes` (8 Wave 2 + 6 `W3-VIEWS` + 4 `W3-DESKTOP` + 4 `W4-VIEWS` + 4 `W4-RESPONSIVE` + 4 `W6-PHONE-UI` + 4 `W8-UI` = 34).
pub const SCENES: &[SceneEntry] = &[
    ("lock-dark", scene_lock_dark),
    (
        "lock-update-ready",
        crate::desktop_updater::scene_lock_update_ready,
    ),
    ("lock-light", scene_lock_light),
    ("lock-passkey-pending", scene_lock_passkey_pending),
    ("lock-unlock-animating", scene_lock_unlock_animating),
    (
        "lock-unlock-animating-light",
        scene_lock_unlock_animating_light,
    ),
    ("lock-passkey-failed", scene_lock_passkey_failed),
    ("lock-faceid-cancelled", scene_lock_faceid_cancelled),
    ("settings-sync-no-vd", scene_settings_sync_no_vd),
    ("settings-sync-vd-sign-in", scene_settings_sync_vd_sign_in),
    (
        "settings-sync-vd-connected",
        scene_settings_sync_vd_connected,
    ),
    (
        "settings-sync-scan",
        crate::invite_scan_state::scene_settings_sync_scan,
    ),
    (
        "settings-sync-scan-progress",
        crate::invite_scan_state::scene_settings_sync_scan_progress,
    ),
    (
        "settings-sync-scan-sas",
        crate::invite_scan_state::scene_settings_sync_scan_sas,
    ),
    (
        "settings-sync-scan-wrong-type",
        crate::invite_scan_state::scene_settings_sync_scan_wrong_type,
    ),
    (
        "settings-sync-lan-code",
        crate::invite_scan_state::scene_settings_sync_lan_code,
    ),
    (
        "onboarding-join-lan-code",
        crate::invite_scan_state::scene_onboarding_join_lan_code,
    ),
    ("settings-sync-lan-limited", scene_settings_sync_lan_limited),
    (
        "settings-sync-relay-account",
        scene_settings_sync_relay_account,
    ),
    (
        "settings-sync-relay-exempt",
        scene_settings_sync_relay_exempt,
    ),
    ("settings-sync-no-devices", scene_settings_sync_no_devices),
    ("settings-security-devices", scene_settings_security_devices),
    (
        "folders-name-dialog",
        crate::folders_state::scene_folders_name_dialog,
    ),
    (
        "folders-name-dialog-duplicate",
        crate::folders_state::scene_folders_name_dialog_duplicate,
    ),
    (
        "folders-rename-dialog",
        crate::folders_state::scene_folders_rename_dialog,
    ),
    ("folders-menu", crate::folders_state::scene_folders_menu),
    (
        "folders-delete-confirm",
        crate::folders_state::scene_folders_delete_confirm,
    ),
    (
        "folders-delete-confirm-empty",
        crate::folders_state::scene_folders_delete_confirm_empty,
    ),
    (
        "settings-sync-scan-camera",
        crate::desktop_scanner::scene_settings_sync_scan_camera,
    ),
    (
        "settings-sync-scan-camera-denied",
        crate::desktop_scanner::scene_settings_sync_scan_camera_denied,
    ),
    (
        "settings-sync-scan-no-camera",
        crate::desktop_scanner::scene_settings_sync_scan_no_camera,
    ),
    (
        "settings-about-update-downloading",
        crate::desktop_updater::scene_settings_about_update_downloading,
    ),
    (
        "settings-about-update-ready",
        crate::desktop_updater::scene_settings_about_update_ready,
    ),
    ("workspace-dark", scene_workspace_dark),
    ("workspace-light", scene_workspace_light),
    ("workspace-unstarred-dark", scene_workspace_unstarred_dark),
    ("workspace-unstarred-light", scene_workspace_unstarred_light),
    ("workspace-contrast", scene_workspace_contrast),
    ("workspace-10k", scene_workspace_10k),
    ("workspace-seats", scene_workspace_seats),
    ("seats-grant-use-only", scene_seats_grant_use_only),
    ("seats-grant-reveal-local", scene_seats_grant_reveal_local),
    ("seats-grant-reveal-cloud", scene_seats_grant_reveal_cloud),
    ("workspace-audit", scene_workspace_audit),
    ("views-totp", crate::views_state::scene_views_totp),
    ("views-generator", crate::views_state::scene_views_generator),
    (
        "views-attachments",
        crate::views_state::scene_views_attachments,
    ),
    ("views-sends", crate::views_state::scene_views_sends),
    ("views-sends-qr", crate::views_state::scene_views_sends_qr),
    (
        "views-sends-create-off",
        crate::views_state::scene_views_sends_create_off,
    ),
    (
        "views-sends-create-on",
        crate::views_state::scene_views_sends_create_on,
    ),
    (
        "views-sends-create-disabled",
        crate::views_state::scene_views_sends_create_disabled,
    ),
    (
        "views-sends-create-vd-sign-in",
        crate::views_state::scene_views_sends_create_vd_sign_in,
    ),
    (
        "views-sends-create-vd-unavailable",
        crate::views_state::scene_views_sends_create_vd_unavailable,
    ),
    ("views-requests", crate::views_state::scene_views_requests),
    (
        "desktop-quick-access",
        crate::desktop_state::scene_desktop_quick_access,
    ),
    (
        "desktop-security",
        crate::desktop_state::scene_desktop_security,
    ),
    (
        "desktop-ctap-prompt",
        crate::desktop_state::scene_desktop_ctap_prompt,
    ),
    (
        "desktop-ipc-approval",
        crate::desktop_state::scene_desktop_ipc_approval,
    ),
    (
        "desktop-agent-requests",
        crate::desktop_state::scene_desktop_agent_requests,
    ),
    (
        "settings-local-mcp",
        crate::desktop_state::scene_settings_local_mcp,
    ),
    (
        "settings-local-mcp-error",
        crate::desktop_state::scene_settings_local_mcp_error,
    ),
    (
        "settings-agents-proxy",
        crate::desktop_state::scene_settings_agents_proxy,
    ),
    (
        "settings-agents-connect",
        crate::desktop_state::scene_settings_agents_connect,
    ),
    (
        "settings-agents-diff-preview",
        crate::desktop_state::scene_settings_agents_diff_preview,
    ),
    (
        "agent-secret-approval",
        crate::desktop_state::scene_agent_secret_approval,
    ),
    (
        "workspace-audit-proxy",
        crate::desktop_state::scene_workspace_audit_proxy,
    ),
    ("sync-invite-qr", crate::desktop_state::scene_sync_invite_qr),
    (
        "sync-invite-animated",
        crate::invite_scan_state::scene_sync_invite_animated,
    ),
    (
        "sync-invite-progress",
        crate::invite_scan_state::scene_sync_invite_progress,
    ),
    (
        "sync-invite-sas",
        crate::invite_scan_state::scene_sync_invite_sas,
    ),
    (
        "views-watchtower",
        crate::feature_views_state::scene_views_watchtower,
    ),
    (
        "quantum-exposure-dark",
        crate::feature_views_state::scene_quantum_exposure_dark,
    ),
    (
        "quantum-exposure-light",
        crate::feature_views_state::scene_quantum_exposure_light,
    ),
    (
        "quantum-exposure-empty-dark",
        crate::feature_views_state::scene_quantum_exposure_empty_dark,
    ),
    (
        "quantum-exposure-empty-light",
        crate::feature_views_state::scene_quantum_exposure_empty_light,
    ),
    (
        "settings-security-cnsa-dark",
        crate::feature_views_state::scene_settings_security_cnsa_dark,
    ),
    (
        "settings-security-cnsa-light",
        crate::feature_views_state::scene_settings_security_cnsa_light,
    ),
    (
        "settings-security-blocked-dark",
        crate::feature_views_state::scene_settings_security_blocked_dark,
    ),
    (
        "views-shared-vaults",
        crate::feature_views_state::scene_views_shared_vaults,
    ),
    (
        "views-import-export",
        crate::feature_views_state::scene_views_import_export,
    ),
    (
        "views-passkeys",
        crate::feature_views_state::scene_views_passkeys,
    ),
    (
        "views-travel-mode",
        crate::feature_views_state::scene_views_travel_mode,
    ),
    (
        "views-emergency-access",
        crate::feature_views_state::scene_views_emergency_access,
    ),
    (
        "responsive-phone-list",
        crate::responsive_state::scene_responsive_phone_list,
    ),
    (
        "responsive-phone-detail",
        crate::responsive_state::scene_responsive_phone_detail,
    ),
    (
        "responsive-phone-drawer",
        crate::responsive_state::scene_responsive_phone_drawer,
    ),
    (
        "responsive-tablet-split",
        crate::responsive_state::scene_responsive_tablet_split,
    ),
    (
        "responsive-phone-watchtower",
        crate::responsive_state::scene_responsive_phone_watchtower,
    ),
    (
        "responsive-phone-import-export",
        crate::responsive_state::scene_responsive_phone_import_export,
    ),
    (
        "responsive-phone-audit",
        crate::responsive_state::scene_responsive_phone_audit,
    ),
    (
        "responsive-phone-passkeys",
        crate::responsive_state::scene_responsive_phone_passkeys,
    ),
    ("workspace-generator", scene_workspace_generator),
    ("workspace-settings", scene_workspace_settings),
    (
        "responsive-phone-generator",
        crate::responsive_state::scene_responsive_phone_generator,
    ),
    (
        "responsive-phone-settings",
        crate::responsive_state::scene_responsive_phone_settings,
    ),
    (
        "onboarding-welcome",
        crate::onboarding_state::scene_onboarding_welcome,
    ),
    (
        "onboarding-welcome-unreadable",
        crate::onboarding_state::scene_onboarding_welcome_unreadable,
    ),
    (
        "onboarding-choose",
        crate::onboarding_state::scene_onboarding_choose,
    ),
    (
        "onboarding-join",
        crate::onboarding_state::scene_onboarding_join,
    ),
    (
        "onboarding-join-scanning",
        crate::invite_scan_state::scene_onboarding_join_scanning,
    ),
    (
        "onboarding-join-sas",
        crate::invite_scan_state::scene_onboarding_join_sas,
    ),
    (
        "onboarding-join-failed",
        crate::invite_scan_state::scene_onboarding_join_failed,
    ),
    (
        "onboarding-join-device-code",
        crate::invite_scan_state::scene_onboarding_join_device_code,
    ),
    (
        "onboarding-master-password",
        crate::onboarding_state::scene_onboarding_master_password,
    ),
    (
        "onboarding-joined-syncing",
        crate::onboarding_state::scene_onboarding_joined_syncing,
    ),
    (
        "onboarding-joined-syncing-timeout",
        crate::onboarding_state::scene_onboarding_joined_syncing_timeout,
    ),
    (
        "onboarding-joined-enter-password",
        crate::onboarding_state::scene_onboarding_joined_enter_password,
    ),
    (
        "onboarding-joined-enter-password-light",
        crate::onboarding_state::scene_onboarding_joined_enter_password_light,
    ),
    (
        "onboarding-joined-create-password",
        crate::onboarding_state::scene_onboarding_joined_create_password,
    ),
    (
        "onboarding-joined-create-password-light",
        crate::onboarding_state::scene_onboarding_joined_create_password_light,
    ),
    ("first-sync", scene_first_sync),
    ("first-sync-timeout", scene_first_sync_timeout),
    (
        "onboarding-recovery-kit",
        crate::onboarding_state::scene_onboarding_recovery_kit,
    ),
    (
        "onboarding-biometrics",
        crate::onboarding_state::scene_onboarding_biometrics,
    ),
    (
        "onboarding-import",
        crate::onboarding_state::scene_onboarding_import,
    ),
    (
        "onboarding-import-csv",
        crate::onboarding_state::scene_onboarding_import_csv,
    ),
    (
        "workspace-empty",
        crate::onboarding_state::scene_workspace_empty,
    ),
    (
        "contacts-empty-signed-out",
        crate::contacts_scenes::scene_contacts_empty_signed_out,
    ),
    ("contacts-list", crate::contacts_scenes::scene_contacts_list),
    (
        "contacts-add-lookup",
        crate::contacts_scenes::scene_contacts_add_lookup,
    ),
    (
        "contacts-add-in-person",
        crate::contacts_scenes::scene_contacts_add_in_person,
    ),
    (
        "contacts-verify",
        crate::contacts_scenes::scene_contacts_verify,
    ),
    (
        "contacts-key-changed",
        crate::contacts_scenes::scene_contacts_key_changed,
    ),
    (
        "contacts-inbox",
        crate::contacts_scenes::scene_contacts_inbox,
    ),
    (
        "contacts-inbox-empty",
        crate::contacts_scenes::scene_contacts_inbox_empty,
    ),
    (
        "contacts-share-item",
        crate::contacts_scenes::scene_contacts_share_item,
    ),
    (
        "settings-account-signed-out",
        crate::contacts_scenes::scene_settings_account_signed_out,
    ),
    (
        "settings-account-handle",
        crate::contacts_scenes::scene_settings_account_handle,
    ),
    (
        "settings-account-claim",
        crate::contacts_scenes::scene_settings_account_claim,
    ),
    (
        "onboarding-handle",
        crate::contacts_scenes::scene_onboarding_handle,
    ),
    (
        "responsive-phone-contacts",
        crate::contacts_scenes::scene_responsive_phone_contacts,
    ),
    (
        "responsive-phone-contacts-inbox",
        crate::contacts_scenes::scene_responsive_phone_contacts_inbox,
    ),
    (
        "responsive-phone-contacts-verify",
        crate::contacts_scenes::scene_responsive_phone_contacts_verify,
    ),
    (
        "responsive-phone-settings-account",
        crate::contacts_scenes::scene_responsive_phone_settings_account,
    ),
    (
        "settings-account-synced-handle-signed-out",
        crate::contacts_scenes::scene_settings_account_synced_handle_signed_out,
    ),
    (
        "settings-account-publishing",
        crate::contacts_scenes::scene_settings_account_publishing,
    ),
    (
        "settings-security-kit-elsewhere-dark",
        crate::contacts_scenes::scene_settings_security_kit_elsewhere_dark,
    ),
    (
        "settings-security-kit-elsewhere-light",
        crate::contacts_scenes::scene_settings_security_kit_elsewhere_light,
    ),
    (
        "settings-security-kit-here",
        crate::contacts_scenes::scene_settings_security_kit_here,
    ),
    (
        "settings-security-kit-confirmed",
        crate::contacts_scenes::scene_settings_security_kit_confirmed,
    ),
    (
        "responsive-phone-sends-created",
        crate::contacts_scenes::scene_responsive_phone_sends_created,
    ),
    (
        "responsive-phone-sends-share-handle",
        crate::contacts_scenes::scene_responsive_phone_sends_share_handle,
    ),
];

/// Scene `lock-dark`: Faience eclipse lock screen in Dark Ink mode.
pub fn scene_lock_dark(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Locked(LockedState::default());
}

/// Scene `lock-light`: Faience eclipse lock screen in Light Bone mode.
pub fn scene_lock_light(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: false,
        increased_contrast: false,
    }));
    state.session = VaultSession::Locked(LockedState::default());
}

/// Scene `lock-passkey-pending`: security-key unlock in progress with the CTAP2 touch prompt
/// modal open; the master password prompt is replaced by the eclipse unlock animation.
pub fn scene_lock_passkey_pending(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut locked = LockedState::default();
    locked.start_nonpassword_unlock(UnlockMethod::SecurityKey, 0.0);
    state.session = VaultSession::Locked(locked);
    state.desktop = crate::desktop_state::DesktopState::default();
    state.desktop.ctap_prompt = Some(crate::desktop_state::CtapPromptState::new_touch(
        Uuid::from_bytes([0xd4; 16]),
        "arxiph.com",
    ));
}

/// Scene `lock-unlock-animating`: dark security-key unlock, key verified at `0.0`: the reveal
/// runs until `0.52` and the corona keeps looping afterwards (snap it with `--at 0.26` and
/// `--at 1.3`), master password prompt hidden.
pub fn scene_lock_unlock_animating(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut locked = LockedState::default();
    locked.start_nonpassword_unlock(UnlockMethod::SecurityKey, 0.0);
    locked.set_unlock_verified(0.0);
    state.session = VaultSession::Locked(locked);
    state.desktop = crate::desktop_state::DesktopState::default();
}

/// Scene `lock-unlock-animating-light`: light Touch ID unlock verified at `0.0`, reveal
/// mid-flight at `--at 0.26`, looping "opening vault" phase at `--at 1.3`.
pub fn scene_lock_unlock_animating_light(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: false,
        increased_contrast: false,
    }));
    let mut locked = LockedState::default();
    locked.biometric_label = "Touch ID".to_owned();
    locked.start_nonpassword_unlock(UnlockMethod::Biometric, 0.0);
    locked.set_unlock_verified(0.0);
    state.session = VaultSession::Locked(locked);
    state.desktop = crate::desktop_state::DesktopState::default();
}

/// Scene `lock-passkey-failed`: security-key unlock failed/cancelled -> master password prompt
/// with a clear error message.
pub fn scene_lock_passkey_failed(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut locked = LockedState::default();
    locked.error_message =
        Some(crate::desktop::ctap_prompt::PASSKEY_TOUCH_TIMEOUT_MESSAGE.to_owned());
    state.session = VaultSession::Locked(locked);
}

/// Scene `lock-faceid-cancelled`: the automatic Face ID prompt was cancelled -> normal lock
/// screen with a calm message, the Face ID retry button, and PIN / master password.
pub fn scene_lock_faceid_cancelled(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.biometric_label = "Face ID".to_owned();
    state.pin_unlock_available = true;
    let mut locked = LockedState::default();
    locked.biometric_label = "Face ID".to_owned();
    locked.error_message =
        Some("Face ID cancelled. Try again, or use your PIN or master password.".to_owned());
    state.session = VaultSession::Locked(locked);
    state.desktop = crate::desktop_state::DesktopState::default();
}

/// Scene `settings-sync-no-vd`: Settings › Sync & Devices on the normal free peer-to-peer setup
/// (two linked devices, no Virtual Device): healthy status, Virtual Device "Not set up".
pub fn scene_settings_sync_no_vd(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.client_config.virtual_device = None;
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.select_nav(NavSection::Settings);
    state.set_settings_section(SettingsSection::SyncAndDevices);
    state.desktop = crate::desktop_state::DesktopState::default();
}

/// Scene `settings-sync-vd-sign-in`: Sync & Devices signed out of Private Base: the hosted
/// Virtual Device reports `SignInRequired`, so the optional email sign-in (with the free-for-now
/// notice) is offered below the status card.
pub fn scene_settings_sync_vd_sign_in(state: &mut AppState) {
    scene_settings_sync_no_vd(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.account.configured = true;
        unlocked.contacts.account.signed_in = false;
        unlocked.contacts.account.methods.email_code = true;
        if let Some(summary) = unlocked.sync_summary.as_mut() {
            summary.virtual_device = arxiph_store::VirtualDeviceAccessStatus {
                access: arxiph_store::VirtualDeviceAccess::SignInRequired,
                endpoint: None,
                code: Some(5011),
                retry_after_unix_secs: None,
            };
        }
    }
}

/// Scene `settings-sync-vd-connected`: Sync & Devices signed in with the hosted Virtual Device
/// connected.
pub fn scene_settings_sync_vd_connected(state: &mut AppState) {
    scene_settings_sync_no_vd(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.account.configured = true;
        unlocked.contacts.account.signed_in = true;
        if let Some(summary) = unlocked.sync_summary.as_mut() {
            summary.virtual_device = arxiph_store::VirtualDeviceAccessStatus {
                access: arxiph_store::VirtualDeviceAccess::Connected,
                endpoint: Some("tls://vd.example.invalid:443".to_owned()),
                code: None,
                retry_after_unix_secs: None,
            };
            summary.virtual_device_endpoint = Some("tls://vd.example.invalid:443".to_owned());
        }
    }
}

fn scene_settings_sync_with(state: &mut AppState, edit: impl FnOnce(&mut VaultSyncSummary)) {
    scene_settings_sync_no_vd(state);
    if let Some(summary) = state.unlocked_mut().and_then(|u| u.sync_summary.as_mut()) {
        edit(summary);
    }
}

/// Scene `settings-sync-relay-account`: the relay reported the account balance (limit reached).
pub fn scene_settings_sync_relay_account(state: &mut AppState) {
    scene_settings_sync_with(state, |summary| {
        if let Some(bal) = summary.relay_balance.as_mut() {
            bal.source = arxiph_store::RelayBalanceSource::RelayAuthoritative;
            bal.used_bytes = bal.limit_bytes;
            bal.exhausted = true;
        }
    });
}

/// Scene `settings-sync-relay-exempt`: developer-app exempt account (no bar).
pub fn scene_settings_sync_relay_exempt(state: &mut AppState) {
    scene_settings_sync_with(state, |summary| {
        if let Some(bal) = summary.relay_balance.as_mut() {
            bal.source = arxiph_store::RelayBalanceSource::DeveloperAppExempt;
            bal.exempt = true;
            bal.limit_bytes = 0;
        }
    });
}

/// Scene `settings-sync-lan-limited`: Local network discovery limited because the owner turned
/// off Local Network access for Arxiph.
pub fn scene_settings_sync_lan_limited(state: &mut AppState) {
    scene_settings_sync_with(state, |summary| {
        summary.lan_discovery = arxiph_store::LanDiscoverySummary {
            health: arxiph_store::LanHealthState::Degraded,
            reason: Some(arxiph_store::LanReason::LocalNetworkDenied),
            peers_seen: 0,
            updated_unix_ms: SCENE_UNIX_MS,
        };
    });
}

/// Scene `settings-sync-no-devices`: no other device yet and no relay traffic recorded.
pub fn scene_settings_sync_no_devices(state: &mut AppState) {
    scene_settings_sync_with(state, |summary| {
        summary.devices.clear();
        summary.connected_peers = 0;
        summary.relay_balance = None;
    });
}

/// Scene `settings-security-devices`: Settings › Security with the Recovery Center's enrolled
/// devices: this device and one other are named (name first, short id second), a third has no
/// name yet and keeps its short id.
pub fn scene_settings_security_devices(state: &mut AppState) {
    use privatebase::sync_engine::DeviceId;
    scene_settings_sync_no_vd(state);
    state.set_settings_section(SettingsSection::Security);
    let ids = [[0xc4_u8; 32], [0x3f; 32], [0x9b; 32]];
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.recovery_devices = ids
            .iter()
            .enumerate()
            .map(|(idx, id)| RecoveryDevice {
                device_id: DeviceId::from_bytes(*id),
                is_this_device: idx == 0,
                active: true,
                pending_removal: None,
                device_name: None,
            })
            .collect();
        let hex = |id: &[u8; 32]| DeviceId::from_bytes(*id).to_string();
        unlocked.set_device_names(arxiph_store::DeviceNames {
            own_device_hex: hex(&ids[0]),
            by_device: [
                (hex(&ids[0]), "MacBook Pro".to_owned()),
                (hex(&ids[1]), "Sky's iPhone".to_owned()),
            ]
            .into_iter()
            .collect(),
        });
    }
}

/// Scene `workspace-dark`: 3-pane unlocked vault workspace in Dark Ink mode.
pub fn scene_workspace_dark(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
}

fn scene_first_sync_with(state: &mut AppState, waited_secs: f64, failing: bool) {
    scene_workspace_dark(state);
    state.clock = 0.0;
    state.first_sync = Some(FirstSyncUi {
        progress: arxiph_store::FirstSyncProgress {
            items_ready: 184,
            items_syncing: 28,
            known_peers: 2,
            any_peer_connected: true,
            caught_up: false,
            failing_peers: if failing {
                vec!["device 3f2a9c01: connection refused".to_owned()]
            } else {
                Vec::new()
            },
            account_password_shared: true,
        },
        started_at: -waited_secs,
        dismissed: false,
        timeout_reached: false,
    });
}

/// Scene `first-sync`: unlocked joined device still receiving its vault ("Syncing your
/// vault… N items") instead of a half-received list.
pub fn scene_first_sync(state: &mut AppState) {
    scene_first_sync_with(state, 12.0, false);
}

/// Scene `first-sync-timeout`: still syncing after the timeout, one peer failing (named), with
/// the "Continue Anyway" path.
pub fn scene_first_sync_timeout(state: &mut AppState) {
    scene_first_sync_with(state, 90.0, true);
}

/// Scene `workspace-light`: 3-pane unlocked vault workspace in Light Bone mode.
pub fn scene_workspace_light(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: false,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
}

/// Scene `workspace-unstarred-dark`: `workspace-dark` with the selected item not favorited.
pub fn scene_workspace_unstarred_dark(state: &mut AppState) {
    scene_workspace_dark(state);
    unstar_selected_scene_item(state);
}

/// Scene `workspace-unstarred-light`: `workspace-light` with the selected item not favorited.
pub fn scene_workspace_unstarred_light(state: &mut AppState) {
    scene_workspace_light(state);
    unstar_selected_scene_item(state);
}

fn unstar_selected_scene_item(state: &mut AppState) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };
    let Some(item) = unlocked.selected_item.as_mut() else {
        return;
    };
    item.metadata.favorite = false;
    let id = item.metadata.id;
    if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == id) {
        entry.metadata.favorite = false;
    }
    if let Some(cached) = unlocked.item_cache.get_mut(&id) {
        cached.metadata.favorite = false;
    }
    unlocked.recompute_filtered();
}

/// Scene `workspace-contrast`: 3-pane unlocked vault workspace in Increased Contrast mode.
pub fn scene_workspace_contrast(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: true,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
}

/// Scene `workspace-10k`: 10,000-item virtualized vault list (`El::virtual_rows`).
pub fn scene_workspace_10k(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(large_vault_state(10_000)));
}

/// Scene `workspace-seats`: BP-48 Agent Seats management panel with mode badges.
pub fn scene_workspace_seats(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::AgentSeats;
    unlocked.selected_seat_id = unlocked.seats.first().map(|s| s.grant_id.clone());
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

fn prepare_grant_seat_scene(
    state: &mut AppState,
    label: &str,
    access_mode: SeatAccessMode,
    preset: SeatExecutionPreset,
    provider: &str,
) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::AgentSeats;
    unlocked.recompute_filtered();
    unlocked.seat_modal.reset();
    unlocked.seat_modal.open = true;
    unlocked.seat_modal.label_edit.replace_text(label);
    unlocked.seat_modal.access_mode = access_mode;
    unlocked.seat_modal.preset = preset;
    unlocked.seat_modal.provider_edit.replace_text(provider);
    if let Some(first) = unlocked.items.first() {
        unlocked
            .seat_modal
            .selected_item_ids
            .push(first.metadata.id);
    }
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `seats-grant-use-only`: Grant AI Agent Seat modal in default Use-only mode (calm note).
pub fn scene_seats_grant_use_only(state: &mut AppState) {
    prepare_grant_seat_scene(
        state,
        "Claude Code",
        SeatAccessMode::UseOnly,
        SeatExecutionPreset::RemoteCloudModel,
        "Anthropic",
    );
}

/// Scene `seats-grant-reveal-local`: Grant AI Agent Seat modal in Reveal mode with Local model.
pub fn scene_seats_grant_reveal_local(state: &mut AppState) {
    prepare_grant_seat_scene(
        state,
        "Local Ollama",
        SeatAccessMode::Reveal,
        SeatExecutionPreset::LocalOnDevice,
        "",
    );
}

/// Scene `seats-grant-reveal-cloud`: Grant AI Agent Seat modal in Reveal mode with Cloud model warning.
pub fn scene_seats_grant_reveal_cloud(state: &mut AppState) {
    prepare_grant_seat_scene(
        state,
        "Claude Code",
        SeatAccessMode::Reveal,
        SeatExecutionPreset::RemoteCloudModel,
        "Anthropic",
    );
}

/// Scene `workspace-audit`: BP-48 unified Audit Trail table.
pub fn scene_workspace_audit(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::AuditTrail;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `workspace-generator`: Standalone desktop Password/Passphrase/PIN Generator view.
pub fn scene_workspace_generator(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let cfg = arxiph_core::generator::PasswordConfig::default();
    let entropy_bits = cfg.estimated_entropy_bits();
    let sample = SecretString::from("Faience-9482!Obsidian#77");
    let score = arxiph_core::strength::estimate_password_strength(&sample, &[]).score;
    unlocked.views.generator.config = arxiph_core::generator::GeneratorConfig::Password(cfg);
    unlocked.views.generator.preview = Some(arxiph_core::generator::GeneratedSecret {
        value: sample,
        entropy_bits,
    });
    unlocked.views.generator.preview_strength = Some(score);
    unlocked.nav = NavSection::Generator;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `workspace-settings`: Unified Settings & About view (`SettingsSection::Appearance`).
pub fn scene_workspace_settings(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.settings_section = SettingsSection::Appearance;
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Settings;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Build a deterministic demo [`ZeroizingVaultState`] containing all item types, folders, tags,
/// agent seats, and audit events (zero filesystem or network I/O).
#[must_use]
pub fn demo_vault_state(vault_name: impl Into<String>) -> ZeroizingVaultState {
    let vault_id = VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]);
    let folder_work = FolderId::new_v7(SCENE_UNIX_MS + 1, [0x21; 10]);
    let folder_infra = FolderId::new_v7(SCENE_UNIX_MS + 2, [0x22; 10]);

    let mut st = ZeroizingVaultState::new(vault_name);
    st.folders = vec![
        Folder {
            id: folder_work,
            vault_id,
            name: "Work".to_owned(),
            created_at_ms: SCENE_UNIX_MS,
            updated_at_ms: SCENE_UNIX_MS,
        },
        Folder {
            id: folder_infra,
            vault_id,
            name: "Infrastructure".to_owned(),
            created_at_ms: SCENE_UNIX_MS,
            updated_at_ms: SCENE_UNIX_MS,
        },
    ];
    st.tags = vec![
        TagRecord {
            id: Uuid::from_bytes([0xaa; 16]),
            name: "prod".to_owned(),
            color: None,
            created_at_ms: SCENE_UNIX_MS,
        },
        TagRecord {
            id: Uuid::from_bytes([0xbb; 16]),
            name: "critical".to_owned(),
            color: None,
            created_at_ms: SCENE_UNIX_MS,
        },
    ];

    let mut items = Vec::new();

    // 1. Login item with TOTP, password, URI, and notes.
    let login_id = ItemId::new_v7(SCENE_UNIX_MS + 10, [0x31; 10]);
    let totp = TotpSecret::from_base32(
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        arxiph_core::totp::TotpAlgorithm::Sha1,
        6,
        30,
        Some("GitHub".to_owned()),
        Some("alice@basedatum.dev".to_owned()),
    )
    .ok();
    let login = LoginItem {
        username: Some("alice@basedatum.dev".to_owned()),
        password: Some(SecretString::from("Faience-9482!Obsidian#77")),
        uris: vec![LoginUri::new(
            "https://github.com/login",
            Some(MatchMode::Domain),
        )],
        totp,
        passkeys: Vec::new(),
        password_history: Vec::new(),
    };
    let mut login_payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
    login_payload.notes = Some(SecretString::from(
        "Hardware security key backup enrolled.\nOrg admin recovery verified.",
    ));
    login_payload.custom_fields = vec![
        CustomField::text("SSO Org", "BaseDatum"),
        CustomField::hidden("Recovery PIN", "8492-1047"),
    ];
    let mut login_meta = ItemMetadata::new(
        login_id,
        vault_id,
        ItemType::Login,
        "GitHub Enterprise",
        SCENE_UNIX_MS,
    );
    login_meta.folder_id = Some(folder_work);
    login_meta.favorite = true;
    login_meta.tags = vec!["prod".to_owned(), "critical".to_owned()];
    if let Ok(mut item) = VaultItem::new(login_meta, login_payload) {
        item.sync_metadata_from_payload();
        items.push(item);
    }

    // 2. API Credential
    let api_id = ItemId::new_v7(SCENE_UNIX_MS + 11, [0x32; 10]);
    let api = ApiCredentialItem {
        service: Some("Stripe Production".to_owned()),
        endpoint: Some("https://api.stripe.com/v1".to_owned()),
        key_id: Some("pk_live_arxiph_99".to_owned()),
        secret: SecretString::from("sk_live_7821_Q9x!mP2$vL"),
        secondary_secret: Some(SecretString::from("whsec_4491_faience")),
        scopes: vec!["billing:read".to_owned(), "payouts:write".to_owned()],
        expires_at_ms: None,
        uris: vec![LoginUri::new("https://dashboard.stripe.com", None)],
    };
    let mut api_meta = ItemMetadata::new(
        api_id,
        vault_id,
        ItemType::ApiCredential,
        "Stripe Production API",
        SCENE_UNIX_MS,
    );
    api_meta.folder_id = Some(folder_infra);
    api_meta.tags = vec!["prod".to_owned()];
    if let Ok(mut item) =
        VaultItem::new(api_meta, ItemPayload::new(ItemContent::ApiCredential(api)))
    {
        item.sync_metadata_from_payload();
        items.push(item);
    }

    // 3. SSH Key
    let ssh_id = ItemId::new_v7(SCENE_UNIX_MS + 12, [0x33; 10]);
    let ssh = SshKeyItem {
        private_key: SecretString::from(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nDEMO-KEY-MATERIAL\n-----END OPENSSH PRIVATE KEY-----",
        ),
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIArxiphDemoKey alice@333".to_owned(),
        fingerprint: "SHA256:9f8a7c6b5e4d3c2b1a".to_owned(),
        key_type: Some(SshKeyType::Ed25519),
        passphrase: Some(SecretString::from("ssh-pass-0O1lI!42")),
        comment: Some("alice@333".to_owned()),
    };
    let mut ssh_meta = ItemMetadata::new(
        ssh_id,
        vault_id,
        ItemType::SshKey,
        "Production Bastion SSH",
        SCENE_UNIX_MS,
    );
    ssh_meta.folder_id = Some(folder_infra);
    if let Ok(mut item) = VaultItem::new(ssh_meta, ItemPayload::new(ItemContent::SshKey(ssh))) {
        item.sync_metadata_from_payload();
        items.push(item);
    }

    // 4. Secure Note
    let note_id = ItemId::new_v7(SCENE_UNIX_MS + 13, [0x34; 10]);
    let note = SecureNoteItem {
        body: SecretString::from(
            "Incident Response Checklist:\n1. Rotate compromised credentials\n2. Revoke affected AI agent seats\n3. Verify audit trail",
        ),
        format: NoteFormat::Markdown,
    };
    let note_meta = ItemMetadata::new(
        note_id,
        vault_id,
        ItemType::SecureNote,
        "Incident Response Runbook",
        SCENE_UNIX_MS,
    );
    if let Ok(mut item) = VaultItem::new(note_meta, ItemPayload::new(ItemContent::SecureNote(note)))
    {
        item.sync_metadata_from_payload();
        items.push(item);
    }

    // 5. Payment Card
    let card_id = ItemId::new_v7(SCENE_UNIX_MS + 14, [0x35; 10]);
    let card = CardItem {
        cardholder_name: Some("Alice Example".to_owned()),
        brand: Some("Visa".to_owned()),
        number: Some(SecretString::from("4111-1111-1111-4242")),
        last_four: Some("4242".to_owned()),
        exp_month: Some(12),
        exp_year: Some(2029),
        security_code: Some(SecretString::from("942")),
        pin: Some(SecretString::from("7391")),
        billing_address: Some("100 Faience Way, Zurich".to_owned()),
    };
    let card_meta = ItemMetadata::new(
        card_id,
        vault_id,
        ItemType::Card,
        "Corporate Travel Visa",
        SCENE_UNIX_MS,
    );
    if let Ok(mut item) = VaultItem::new(
        card_meta,
        ItemPayload::new(ItemContent::Card(Box::new(card))),
    ) {
        item.sync_metadata_from_payload();
        items.push(item);
    }

    // 6. Identity
    let identity_id = ItemId::new_v7(SCENE_UNIX_MS + 15, [0x36; 10]);
    let identity = IdentityItem {
        first_name: Some("Alice".to_owned()),
        last_name: Some("Example".to_owned()),
        company: Some("BaseDatum".to_owned()),
        email: Some("alice@basedatum.dev".to_owned()),
        phone: Some("+41 44 555 0199".to_owned()),
        passport_number: Some(SecretString::from("CH-99881122")),
        ..IdentityItem::default()
    };
    let id_meta = ItemMetadata::new(
        identity_id,
        vault_id,
        ItemType::Identity,
        "Alice Example — Primary",
        SCENE_UNIX_MS,
    );
    if let Ok(mut item) = VaultItem::new(
        id_meta,
        ItemPayload::new(ItemContent::Identity(Box::new(identity))),
    ) {
        item.sync_metadata_from_payload();
        items.push(item);
    }

    for item in items {
        st.items
            .push(VaultListEntry::from_metadata(item.metadata.clone()));
        st.item_cache.insert(item.metadata.id, item);
    }

    // Seed BP-48 Agent Seats & unified Audit Trail entries.
    st.seats = vec![
        SeatGrantSummary {
            grant_id: "seat-001".to_owned(),
            label: "CI Deploy Bot".to_owned(),
            status: "active".to_owned(),
            expires_at_unix_secs: SCENE_UNIX_SECS + 86_400,
            allow_proposals: false,
            is_cloud_model: false,
            access_mode: SeatAccessMode::UseOnly,
            scope_description: "1 scoped item (Stripe Production API)".to_owned(),
        },
        SeatGrantSummary {
            grant_id: "seat-002".to_owned(),
            label: "Cloud Coding Assistant".to_owned(),
            status: "active".to_owned(),
            expires_at_unix_secs: SCENE_UNIX_SECS + 3_600,
            allow_proposals: true,
            is_cloud_model: true,
            access_mode: SeatAccessMode::Reveal,
            scope_description: "2 scoped items (GitHub Enterprise, Production Bastion SSH)"
                .to_owned(),
        },
    ];

    st.audit_entries = vec![
        AgentAuditEntry {
            occurred_at_ms: SCENE_UNIX_MS.saturating_sub(120_000),
            grant_id: "seat-002".to_owned(),
            label: "Cloud Coding Assistant".to_owned(),
            action: "read".to_owned(),
            target_summary: "GitHub Enterprise".to_owned(),
        },
        AgentAuditEntry {
            occurred_at_ms: SCENE_UNIX_MS.saturating_sub(360_000),
            grant_id: "seat-001".to_owned(),
            label: "CI Deploy Bot".to_owned(),
            action: "grant".to_owned(),
            target_summary: "1 scoped item (read-only)".to_owned(),
        },
    ];
    st.activity_events = vec![ActivityEvent {
        id: Uuid::from_bytes([0xcc; 16]),
        item_id: Some(login_id),
        action: ActivityAction::VaultUnlocked,
        actor_device_id: "macbook-333-local".to_owned(),
        detail_json: r#"{"method":"password"}"#.to_owned(),
        occurred_at_ms: SCENE_UNIX_MS.saturating_sub(600_000),
    }];
    st.watchtower_summary = Some(WatchtowerSummary {
        total_items_scanned: 6,
        weak_count: 0,
        reused_count: 0,
        aged_count: 0,
        insecure_uri_count: 0,
        expiring_card_count: 0,
        missing_2fa_count: 0,
        breached_count: 0,
        passkey_available_count: 0,
        health_score: 100,
    });
    st.sync_summary = Some(VaultSyncSummary {
        badge: arxiph_store::SyncBadgeState::Synced,
        label: "Synced · Private Base · E2EE".to_owned(),
        is_sync_running: true,
        is_sync_paused: false,
        fully_synced: true,
        connected_peers: 1,
        pending_changes: 0,
        parked_updates: 0,
        local_peer_addr: Some("pb://demo-local-peer".to_owned()),
        virtual_device_endpoint: None,
        relay_balance: Some(arxiph_store::RelayBalanceSummary {
            source: arxiph_store::RelayBalanceSource::LocalEstimate,
            used_bytes: 38_400_000,
            limit_bytes: 1_000_000_000,
            exhausted: false,
            exempt: false,
            refill_at_unix_secs: Some(SCENE_UNIX_SECS + 12 * 86_400),
        }),
        devices: vec![
            arxiph_store::SyncDeviceRow {
                device_id_hex: "3f2a9c01d4e5f6a7b8c9d0e1f2a3b4c5".to_owned(),
                name: Some("Sky's iPhone".to_owned()),
                label: "Sky's iPhone".to_owned(),
                state: arxiph_store::DeviceLinkState::Synced,
                current_path: Some(arxiph_store::DevicePath::DirectLocalNetwork),
                last_path: Some(arxiph_store::DevicePath::DirectLocalNetwork),
                last_sync_unix_ms: Some(SCENE_UNIX_MS - 2 * 60_000),
            },
            arxiph_store::SyncDeviceRow {
                device_id_hex: "9b07e4aa11c2d3e4f5a6b7c8d9e0f1a2".to_owned(),
                name: None,
                label: "device 9b07e4aa".to_owned(),
                state: arxiph_store::DeviceLinkState::Offline,
                current_path: None,
                last_path: Some(arxiph_store::DevicePath::Relay),
                last_sync_unix_ms: Some(SCENE_UNIX_MS - 3 * 3_600_000),
            },
        ],
        is_stuck: false,
        blocking_conditions: Vec::new(),
        blocking_details: Vec::new(),
        finishing_first_sync: false,
        virtual_device: arxiph_store::VirtualDeviceAccessStatus::default(),
        lan_discovery: arxiph_store::LanDiscoverySummary {
            health: arxiph_store::LanHealthState::Active,
            reason: None,
            peers_seen: 1,
            updated_unix_ms: SCENE_UNIX_MS,
        },
    });
    st.set_device_names(arxiph_store::DeviceNames {
        own_device_hex: "c41d7e2a90b3f5d6e7a8b9c0d1e2f3a4".to_owned(),
        by_device: [
            ("c41d7e2a90b3f5d6e7a8b9c0d1e2f3a4", "MacBook Pro"),
            ("3f2a9c01d4e5f6a7b8c9d0e1f2a3b4c5", "Sky's iPhone"),
        ]
        .into_iter()
        .map(|(id, name)| (id.to_owned(), name.to_owned()))
        .collect(),
    });

    // Seed demo shared vaults under `VAULTS` (Owner Ruling #2: Personal, shared vaults, Trash).
    st.feature_views.shared_vaults.vaults = vec![
        arxiph_store::SharedVaultSummary {
            vault_id: VaultId::new_v7(SCENE_UNIX_MS + 41, [0x61; 10]),
            share_id: "sh_demo_family_0001".to_owned(),
            name: "Family".to_owned(),
            my_role: arxiph_store::VaultRole::Owner,
            member_count: 4,
            key_version: 2,
            tenant_id_hex: None,
        },
        arxiph_store::SharedVaultSummary {
            vault_id: VaultId::new_v7(SCENE_UNIX_MS + 42, [0x62; 10]),
            share_id: "sh_demo_ops_0002".to_owned(),
            name: "BaseDatum ops".to_owned(),
            my_role: arxiph_store::VaultRole::Admin,
            member_count: 6,
            key_version: 4,
            tenant_id_hex: Some("tenant_bd_019f4a8c".to_owned()),
        },
    ];

    st.rebuild_audit_rows();
    st.recompute_filtered();
    if let Some(first) = st.item_cache.get(&login_id).cloned() {
        st.selected_id = Some(login_id);
        st.detail_draft.load_from_item(&first);
        st.selected_item = Some(first);
        st.refresh_selected_strength();
    }
    st
}

/// Build a deterministic `count`-item [`ZeroizingVaultState`] for 10,000+ row virtualization
/// verification (`workspace-10k` scene & headless benchmarks).
#[must_use]
pub fn large_vault_state(count: usize) -> ZeroizingVaultState {
    let vault_id = VaultId::new_v7(SCENE_UNIX_MS, [0x50; 10]);
    let mut st = ZeroizingVaultState::new("Enterprise Vault (10k)");
    st.items = Vec::with_capacity(count);
    let mut first_id: Option<ItemId> = None;

    for i in 0..count {
        let mut rand = [0u8; 10];
        let bytes = (i as u64).to_be_bytes();
        rand[2..10].copy_from_slice(&bytes);
        let id = ItemId::new_v7(SCENE_UNIX_MS + (i as u64), rand);
        if i == 0 {
            first_id = Some(id);
        }
        let item_type = match i % 5 {
            0 => ItemType::Login,
            1 => ItemType::ApiCredential,
            2 => ItemType::SecureNote,
            3 => ItemType::SshKey,
            _ => ItemType::Card,
        };
        let mut meta = ItemMetadata::new(
            id,
            vault_id,
            item_type,
            format!("Service Account #{i:05}"),
            SCENE_UNIX_MS,
        );
        meta.subtitle = Some(format!("user{i}@example.com"));
        meta.primary_domain = Some("example.com".to_owned());
        meta.favorite = i % 250 == 0;
        st.items.push(VaultListEntry::from_metadata(meta));
    }

    if let Some(id) = first_id {
        let login = LoginItem {
            username: Some("user0@example.com".to_owned()),
            password: Some(SecretString::from("Bench-0O1lI-9482!@#")),
            uris: vec![LoginUri::new(
                "https://example.com/login",
                Some(MatchMode::Domain),
            )],
            totp: None,
            passkeys: Vec::new(),
            password_history: Vec::new(),
        };
        let mut meta = st.items[0].metadata.clone();
        meta.item_type = ItemType::Login;
        if let Ok(item) =
            VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login))))
        {
            st.selected_id = Some(id);
            st.detail_draft.load_from_item(&item);
            st.item_cache.insert(id, item.clone());
            st.selected_item = Some(item);
        }
    }

    st.recompute_filtered();
    st
}

pub fn demo_recovery_kit_artifact() -> RecoveryKitArtifact {
    RecoveryKitArtifact {
        fingerprint: "CX-KIT-7F9A-3C21-E840".to_owned(),
        created_at_unix_secs: SCENE_UNIX_SECS,
        confirmation_positions: [3, 11, 22],
        words: SecretString::from(
            "abandon ability able about above absent absorb abstract absurd abuse access accident \
             account accuse achieve acid acoustic acquire across act action actor actress actual",
        ),
        qr_text: SecretString::from("privatebase-kit:v1:demo-recovery-kit-payload"),
        pdf_bytes: Vec::new(),
    }
}
