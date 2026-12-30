// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Off-UI-thread vault worker bridging `BasePassVault`, `UnlockController`, `RecoveryService`,
//! `BasePassAgentManager`, `WatchtowerEngine`, and Private Base live `watch()` queries to the
//! Rune UI thread via lock-free-friendly message queues and `rune::Waker`.
//!
//! Strictly enforces `docs/memory.md`: **zero** file, SQLite, cryptographic KDF, or network I/O
//! ever executes on the UI frame thread.

use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use basepass_agent::{
    AgentAuditEntry, BasePassAgentManager, GrantSeatRequest, GrantedSeatInvite, SeatGrantSummary,
    SeatProposalRecord,
};
use basepass_core::ids::ItemId;
use basepass_core::item::{Folder, ItemMetadata, VaultItem};
use basepass_crypto::secret::{REDACTED, SecretString};
use basepass_platform::recovery::{RecoveryKitArtifact, RecoveryService};
use basepass_platform::unlock::{
    DesktopAdapterBundle, KdfTargetProfile, KeystoreBackendStatus, UnlockController, UnlockError,
    desktop_adapters,
};
use basepass_store::{
    ActivityEvent, BasePassVault, ItemChangeEvent, ItemFilter, PrivateBaseProjectConfig,
    StoreError, TagRecord, VaultOpenOptions, VaultProfile, VaultStore,
};
use basepass_watchtower::{WatchtowerConfig, WatchtowerEngine, WatchtowerSummary};
use privatebase::BiometricPromptOptions;
use privatebase::WatchEvent;
use rune::Waker;
use tokio::sync::mpsc;

/// Default Private Base service identifier used for OS keychain and biometric adapters.
pub const BASEPASS_SERVICE_NAME: &str = "io.basepass.vault";

/// Snapshot of unlocked vault collections delivered from the background worker to the UI thread.
pub struct UnlockedVaultSnapshot {
    pub vault_name: String,
    pub items: Vec<ItemMetadata>,
    pub folders: Vec<Folder>,
    pub tags: Vec<TagRecord>,
    pub seats: Vec<SeatGrantSummary>,
    pub proposals: Vec<SeatProposalRecord>,
    pub audit_entries: Vec<AgentAuditEntry>,
    pub activity_events: Vec<ActivityEvent>,
    pub watchtower_summary: Option<WatchtowerSummary>,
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
            .field("audit_entries", &self.audit_entries.len())
            .field("activity_events", &self.activity_events.len())
            .field("watchtower_summary", &self.watchtower_summary)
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
    /// Attempt FIDO2 CTAP2 Passkey PRF hardware security key unlock off the UI thread.
    UnlockPasskeyPrf { rp_id: String },
    /// Reset vault lock offline using a 24-word BIP-39 Recovery Kit phrase.
    ResetLockWithRecoveryKit { kit_words: SecretString },
    /// Prepare a fresh Recovery Kit artifact for onboarding display and 3-word confirmation.
    PrepareRecoveryKit,
    /// Confirm the pending Recovery Kit using 3 `(position, word)` answers.
    ConfirmRecoveryKit { answers: [(u8, String); 3] },
    /// Lock the underlying `BasePassVault` and evict in-memory secrets.
    Lock,
    /// Reload metadata lists, folders, tags, seats, proposals, and audit/activity logs.
    RefreshVault,
    /// Decrypt and load a single item by ID for the detail pane.
    LoadItem { item_id: ItemId },
    /// Persist an edited or newly created `VaultItem`.
    SaveItem { item: Box<VaultItem> },
    /// Soft-delete an item to Trash.
    TrashItem { item_id: ItemId },
    /// Restore a soft-deleted item from Trash.
    RestoreItem { item_id: ItemId },
    /// Permanently delete a trashed item.
    PurgeItem { item_id: ItemId },
    /// Grant a scoped, expiring AI agent seat via `BasePassAgentManager`.
    GrantSeat { request: Box<GrantSeatRequest> },
    /// Revoke an existing agent seat.
    RevokeSeat {
        grant_id: String,
        wipe_advisory: bool,
    },
    /// Merge an agent write proposal into the vault.
    MergeProposal { proposal_id: String },
    /// Reject an agent write proposal.
    RejectProposal {
        proposal_id: String,
        reason: Option<String>,
    },
    /// Wave 3 feature views command (attachments, Sends, Requests).
    Views(crate::views_state::ViewsCommand),
    /// Wave 4 feature views command (Watchtower, Shared Vaults, Import/Export, Passkeys).
    W4Views(crate::w4_views_state::W4ViewsCommand),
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
            Self::UnlockPasskeyPrf { rp_id } => f
                .debug_struct("UnlockPasskeyPrf")
                .field("rp_id", rp_id)
                .finish(),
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
            Self::Views(cmd) => f.debug_tuple("Views").field(cmd).finish(),
            Self::W4Views(cmd) => f.debug_tuple("W4Views").field(cmd).finish(),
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
        biometric_available: bool,
        biometric_label: String,
        keystore_status: KeystoreBackendStatus,
    },
    /// Vault unlocked and initial snapshot loaded.
    Unlocked(Box<UnlockedVaultSnapshot>),
    /// Vault snapshot refreshed after a write or live Private Base `watch()` update.
    VaultRefreshed(Box<UnlockedVaultSnapshot>),
    /// Vault transitioned to locked (user action, power signal, or live watch `WatchEvent::Locked`).
    VaultLocked { reason: String },
    /// Unlock attempt failed (wrong master password, biometric failure, or rate limit).
    UnlockRejected { message: String, rate_limited: bool },
    /// Single item loaded and decrypted for the detail inspector.
    ItemLoaded(Box<VaultItem>),
    /// Item persisted successfully.
    ItemSaved { metadata: ItemMetadata },
    /// Recovery Kit prepared for onboarding display and 3-word confirmation.
    RecoveryKitReady(Box<RecoveryKitArtifact>),
    /// Recovery Kit 3-word confirmation succeeded.
    RecoveryKitConfirmed,
    /// Recovery Kit reset-lock succeeded; vault is ready to unlock or unlocked.
    RecoveryResetSucceeded,
    /// Agent seat granted successfully; carries invite URL and optional cloud warning.
    SeatGranted(Box<GrantedSeatInvite>),
    /// Agent seat revoked.
    SeatRevoked { grant_id: String },
    /// Proposal merged or rejected.
    ProposalResolved { proposal_id: String, merged: bool },
    /// Wave 3 feature views event (attachments, Sends, Requests).
    Views(crate::views_state::ViewsEvent),
    /// Wave 4 feature views event (Watchtower, Shared Vaults, Import/Export, Passkeys).
    W4Views(crate::w4_views_state::W4ViewsEvent),
    /// Wave 3 desktop shell event (IPC server, IPC approval modal, CTAP prompts, tray).
    Desktop(crate::desktop_state::DesktopEvent),
    /// Non-fatal status or error message to surface in a toast/banner (never contains secrets).
    Error { message: String },
}

impl fmt::Debug for WorkerEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultOpened {
                vault_name,
                is_locked,
                biometric_available,
                biometric_label,
                keystore_status,
            } => f
                .debug_struct("VaultOpened")
                .field("vault_name", vault_name)
                .field("is_locked", is_locked)
                .field("biometric_available", biometric_available)
                .field("biometric_label", biometric_label)
                .field("keystore_status", keystore_status)
                .finish(),
            Self::Unlocked(snap) => f.debug_tuple("Unlocked").field(snap).finish(),
            Self::VaultRefreshed(snap) => f.debug_tuple("VaultRefreshed").field(snap).finish(),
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
            Self::Views(ev) => f.debug_tuple("Views").field(ev).finish(),
            Self::W4Views(ev) => f.debug_tuple("W4Views").field(ev).finish(),
            Self::Desktop(ev) => f.debug_tuple("Desktop").field(ev).finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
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
    inbox: WorkerInbox,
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
        let (tx, rx) = mpsc::unbounded_channel();
        let worker_inbox = inbox.clone();
        let cmd_loopback = tx.clone();

        std::thread::Builder::new()
            .name("basepass-vault-worker".to_owned())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        worker_inbox.push(WorkerEvent::Error {
                            message: format!("failed to start vault worker runtime: {err}"),
                        });
                        return;
                    }
                };
                rt.block_on(run_worker_loop(rx, cmd_loopback, worker_inbox));
            })?;

        Ok(Self { tx, inbox })
    }

    /// Enqueue a command for off-UI-thread execution.
    pub fn send(&self, cmd: WorkerCommand) -> bool {
        self.tx.send(cmd).is_ok()
    }

    /// Access the shared worker event inbox.
    #[must_use]
    pub fn inbox(&self) -> &WorkerInbox {
        &self.inbox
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
    vault: Option<Arc<BasePassVault>>,
    shared_vault: Arc<RwLock<Option<Arc<BasePassVault>>>>,
    vault_name: String,
    adapters: DesktopAdapterBundle,
    pending_recovery_kit: Option<privatebase::RecoveryKit>,
    watch_guard: Option<privatebase::WatchGuard>,
    change_task: Option<tokio::task::JoinHandle<()>>,
    watchtower: WatchtowerEngine,
    client_config: PrivateBaseProjectConfig,
    refresh_pending: Arc<AtomicBool>,
    ipc_approvals: Arc<crate::desktop::ipc_server::IpcApprovalBridge>,
    ipc_server: Option<crate::desktop::ipc_server::IpcServerHandle>,
    ssh_agent: Option<crate::desktop::ssh_agent::DesktopSshAgentHandle>,
    ctap_bridge: Arc<crate::desktop::ctap_prompt::CtapPromptBridge>,
}

fn schedule_refresh(cmd_tx: &mpsc::UnboundedSender<WorkerCommand>, refresh_pending: &AtomicBool) {
    if !refresh_pending.swap(true, Ordering::AcqRel) {
        let _ = cmd_tx.send(WorkerCommand::RefreshVault);
    }
}

async fn run_worker_loop(
    mut rx: mpsc::UnboundedReceiver<WorkerCommand>,
    cmd_tx: mpsc::UnboundedSender<WorkerCommand>,
    inbox: WorkerInbox,
) {
    let adapters = desktop_adapters(BASEPASS_SERVICE_NAME, None);
    let mut state = WorkerState {
        vault: None,
        shared_vault: Arc::new(RwLock::new(None)),
        vault_name: "Personal Vault".to_owned(),
        adapters,
        pending_recovery_kit: None,
        watch_guard: None,
        change_task: None,
        watchtower: WatchtowerEngine::new(),
        client_config: PrivateBaseProjectConfig::default(),
        refresh_pending: Arc::new(AtomicBool::new(false)),
        ipc_approvals: Arc::new(crate::desktop::ipc_server::IpcApprovalBridge::new()),
        ipc_server: None,
        ssh_agent: None,
        ctap_bridge: Arc::new(crate::desktop::ctap_prompt::CtapPromptBridge::new(
            inbox.clone(),
        )),
    };

    while let Some(cmd) = rx.recv().await {
        match cmd {
            WorkerCommand::Shutdown => {
                state.ipc_approvals.cancel_all();
                state.ctap_bridge.cancel_all();
                crate::w4_views_worker::clear_pending_import_bytes();
                if let Some(mut srv) = state.ipc_server.take() {
                    srv.stop(&inbox);
                }
                if let Some(mut ssh) = state.ssh_agent.take() {
                    ssh.stop(&inbox);
                }
                if let Some(task) = state.change_task.take() {
                    task.abort();
                }
                state.watch_guard = None;
                state.pending_recovery_kit = None;
                state.vault = None;
                if let Ok(mut slot) = state.shared_vault.write() {
                    *slot = None;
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
                handle_open_vault(&mut state, path, vault_name, profile, &cmd_tx, &inbox).await;
            }
            WorkerCommand::UnlockPassword {
                password,
                configure_if_unset,
            } => {
                handle_unlock_password(&mut state, &password, configure_if_unset, &inbox).await;
            }
            WorkerCommand::UnlockBiometric => {
                handle_unlock_biometric(&mut state, &inbox).await;
            }
            WorkerCommand::UnlockPasskeyPrf { rp_id } => {
                let Some(vault) = state.vault.as_ref().map(Arc::clone) else {
                    inbox.push(WorkerEvent::UnlockRejected {
                        message: "No vault database is open.".to_owned(),
                        rate_limited: false,
                    });
                    continue;
                };
                // Spawn onto its own task so `run_worker_loop` stays responsive to
                // `DesktopCommand::{SubmitCtapPin, SelectCtapAccount, CancelCtapPrompt}`!
                let bridge = Arc::clone(&state.ctap_bridge);
                let task_inbox = inbox.clone();
                let vault_name = state.vault_name.clone();
                let client_config = state.client_config.clone();
                tokio::spawn(async move {
                    match crate::desktop::ctap_prompt::run_passkey_prf_unlock(
                        Arc::clone(&vault),
                        bridge,
                        rp_id,
                    )
                    .await
                    {
                        Ok(()) => {
                            if let Err(err) = vault.on_unlocked() {
                                task_inbox.push(WorkerEvent::Error {
                                    message: format!(
                                        "unlocked vault but failed to initialize schema: {err}"
                                    ),
                                });
                                return;
                            }
                            let wt = WatchtowerEngine::new();
                            match load_snapshot(&vault, &vault_name, &wt, &client_config).await {
                                Ok(snapshot) => {
                                    task_inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
                                }
                                Err(err) => {
                                    task_inbox.push(WorkerEvent::Error {
                                        message: format!(
                                            "unlocked vault but failed to load items: {err}"
                                        ),
                                    });
                                }
                            }
                        }
                        Err(message) => {
                            task_inbox.push(WorkerEvent::UnlockRejected {
                                message,
                                rate_limited: false,
                            });
                        }
                    }
                });
            }
            WorkerCommand::ResetLockWithRecoveryKit { kit_words } => {
                handle_reset_lock_with_kit(&mut state, &kit_words, &inbox).await;
            }
            WorkerCommand::PrepareRecoveryKit => {
                handle_prepare_recovery_kit(&mut state, &inbox);
            }
            WorkerCommand::ConfirmRecoveryKit { answers } => {
                handle_confirm_recovery_kit(&mut state, &answers, &inbox);
            }
            WorkerCommand::Lock => {
                state.ipc_approvals.cancel_all();
                state.pending_recovery_kit = None;
                crate::w4_views_worker::clear_pending_import_bytes();
                if let Some(vault) = state.vault.as_ref() {
                    match vault.lock() {
                        Ok(_) => {
                            inbox.push(WorkerEvent::VaultLocked {
                                reason: "Vault locked".to_owned(),
                            });
                        }
                        Err(err) => {
                            inbox.push(WorkerEvent::Error {
                                message: format!("failed to lock vault: {err}"),
                            });
                        }
                    }
                }
            }
            WorkerCommand::RefreshVault => {
                state.refresh_pending.store(false, Ordering::Release);
                if let Some(vault) = state.vault.as_ref() {
                    if vault.is_locked() {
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
            WorkerCommand::GrantSeat { request } => {
                if let Some(vault) = state.vault.as_ref() {
                    let mgr = BasePassAgentManager::new(vault)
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
                    let mgr = BasePassAgentManager::new(vault)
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
                    let mgr = BasePassAgentManager::new(vault)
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
                    let mgr = BasePassAgentManager::new(vault)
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
            WorkerCommand::W4Views(w4_cmd) => {
                if crate::w4_views_worker::handle_w4_views_command(
                    state.vault.as_ref(),
                    w4_cmd,
                    &inbox,
                )
                .await
                {
                    schedule_refresh(&cmd_tx, &state.refresh_pending);
                }
            }
            WorkerCommand::Desktop(desktop_cmd) => {
                use crate::desktop_state::{DesktopCommand, DesktopEvent};
                match desktop_cmd {
                    DesktopCommand::StartIpcServer => {
                        if state.ipc_server.is_none() {
                            let server_res = match basepass_platform::ipc::PersistentIpcServerStore::load_or_create_default() {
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
                    DesktopCommand::RespondIpcApproval {
                        request_id,
                        approved,
                    } => {
                        state.ipc_approvals.resolve(request_id, approved);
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
}

async fn handle_open_vault(
    state: &mut WorkerState,
    path: PathBuf,
    vault_name: String,
    profile: VaultProfile,
    cmd_tx: &mpsc::UnboundedSender<WorkerCommand>,
    inbox: &WorkerInbox,
) {
    if let Some(task) = state.change_task.take() {
        task.abort();
    }
    state.watch_guard = None;

    let mut pb_opts = privatebase::Options::default();
    if let Some(store) = state.adapters.platform_key_store.clone() {
        pb_opts = pb_opts.platform_key_store(store);
    }
    let options = VaultOpenOptions::new(vault_name.clone())
        .with_profile(profile)
        .with_privatebase_options(pb_opts);

    let vault = match BasePassVault::open(&path, options).await {
        Ok(v) => Arc::new(v),
        Err(err) => {
            inbox.push(WorkerEvent::Error {
                message: format!("unable to open vault: {err}"),
            });
            return;
        }
    };

    // Wire live Private Base `watch()` reactive stream off the UI thread.
    if let Ok(watch) = vault.watch_items_query() {
        let refresh_tx = cmd_tx.clone();
        let refresh_flag = Arc::clone(&state.refresh_pending);
        let watch_inbox = inbox.clone();
        let guard = watch.on_event(move |event| match event {
            WatchEvent::Rows(_) => {
                schedule_refresh(&refresh_tx, &refresh_flag);
            }
            WatchEvent::Locked => {
                watch_inbox.push(WorkerEvent::VaultLocked {
                    reason: "Vault locked".to_owned(),
                });
            }
            WatchEvent::Failed(failure) => {
                watch_inbox.push(WorkerEvent::Error {
                    message: format!("live query paused (E{}): {}", failure.code, failure.message),
                });
            }
        });
        state.watch_guard = Some(guard);
    }

    // Wire `BasePassVault::subscribe_changes()` broadcast updates.
    if let Ok(mut rx_changes) = vault.subscribe_changes() {
        let refresh_tx = cmd_tx.clone();
        let refresh_flag = Arc::clone(&state.refresh_pending);
        let change_inbox = inbox.clone();
        state.change_task = Some(tokio::spawn(async move {
            loop {
                match rx_changes.recv().await {
                    Ok(ItemChangeEvent::VaultLocked) => {
                        change_inbox.push(WorkerEvent::VaultLocked {
                            reason: "Vault locked".to_owned(),
                        });
                    }
                    Ok(
                        ItemChangeEvent::VaultUnlocked
                        | ItemChangeEvent::ItemsChanged { .. }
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

    let is_locked = vault.is_locked();
    let biometric_available = matches!(
        state.adapters.biometric.availability(),
        privatebase::BiometricAvailability::Available
    );
    let biometric_label = biometric_platform_label(&state.adapters);
    let keystore_status = state.adapters.keystore_status;

    state.vault_name = vault_name.clone();
    state.vault = Some(Arc::clone(&vault));
    if let Ok(mut slot) = state.shared_vault.write() {
        *slot = Some(Arc::clone(&vault));
    }

    inbox.push(WorkerEvent::VaultOpened {
        vault_name: vault_name.clone(),
        is_locked,
        biometric_available,
        biometric_label,
        keystore_status,
    });

    if !is_locked
        && let Ok(snapshot) =
            load_snapshot(&vault, &vault_name, &state.watchtower, &state.client_config).await
    {
        inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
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
    inbox: &WorkerInbox,
) {
    let Some(vault) = state.vault.as_ref() else {
        inbox.push(WorkerEvent::UnlockRejected {
            message: "No vault database is open.".to_owned(),
            rate_limited: false,
        });
        return;
    };

    let pb = vault.privatebase();
    let unlock_res = match UnlockController::unlock_with_password(pb, password) {
        Ok(ev) => Ok(ev),
        Err(UnlockError::MethodNotConfigured) if configure_if_unset => {
            if let Err(cfg_err) = UnlockController::configure_master_password(
                pb,
                password,
                KdfTargetProfile::platform_default(),
            ) {
                Err(cfg_err)
            } else {
                UnlockController::unlock_with_password(pb, password)
            }
        }
        Err(err) => Err(err),
    };

    match unlock_res {
        Ok(_) => {
            if let Err(err) = vault.on_unlocked() {
                inbox.push(WorkerEvent::Error {
                    message: format!("unlocked vault but failed to initialize schema: {err}"),
                });
                return;
            }
            match load_snapshot(
                vault,
                &state.vault_name,
                &state.watchtower,
                &state.client_config,
            )
            .await
            {
                Ok(snapshot) => inbox.push(WorkerEvent::Unlocked(Box::new(snapshot))),
                Err(err) => inbox.push(WorkerEvent::Error {
                    message: format!("unlocked vault but failed to load items: {err}"),
                }),
            }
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

async fn handle_unlock_biometric(state: &mut WorkerState, inbox: &WorkerInbox) {
    let Some(vault) = state.vault.as_ref() else {
        inbox.push(WorkerEvent::UnlockRejected {
            message: "No vault database is open.".to_owned(),
            rate_limited: false,
        });
        return;
    };
    let prompt = BiometricPromptOptions {
        title: "Unlock BasePass".to_owned(),
        subtitle: Some(state.vault_name.clone()),
        reason: "Authenticate to unlock your encrypted BasePass vault".to_owned(),
        allow_device_credential_fallback: false,
    };
    match UnlockController::unlock_with_biometric(
        vault.privatebase(),
        &prompt,
        state.adapters.biometric.as_ref(),
    ) {
        Ok(_) => {
            if let Err(err) = vault.on_unlocked() {
                inbox.push(WorkerEvent::Error {
                    message: format!("unlocked vault but failed to initialize schema: {err}"),
                });
                return;
            }
            match load_snapshot(
                vault,
                &state.vault_name,
                &state.watchtower,
                &state.client_config,
            )
            .await
            {
                Ok(snapshot) => inbox.push(WorkerEvent::Unlocked(Box::new(snapshot))),
                Err(err) => inbox.push(WorkerEvent::Error {
                    message: format!("unlocked vault but failed to load items: {err}"),
                }),
            }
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

async fn handle_reset_lock_with_kit(
    state: &mut WorkerState,
    kit_words: &SecretString,
    inbox: &WorkerInbox,
) {
    let Some(vault) = state.vault.as_ref() else {
        inbox.push(WorkerEvent::UnlockRejected {
            message: "No vault database is open.".to_owned(),
            rate_limited: false,
        });
        return;
    };
    match RecoveryService::reset_lock_with_kit(vault.privatebase(), kit_words) {
        Ok(()) => {
            inbox.push(WorkerEvent::RecoveryResetSucceeded);
            if !vault.is_locked() {
                if let Err(err) = vault.on_unlocked() {
                    inbox.push(WorkerEvent::Error {
                        message: format!("recovered vault but failed to initialize schema: {err}"),
                    });
                    return;
                }
                if let Ok(snapshot) = load_snapshot(
                    vault,
                    &state.vault_name,
                    &state.watchtower,
                    &state.client_config,
                )
                .await
                {
                    inbox.push(WorkerEvent::Unlocked(Box::new(snapshot)));
                }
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
        Err(err) => inbox.push(WorkerEvent::Error {
            message: format!("unable to prepare Recovery Kit: {err}"),
        }),
    }
}

fn handle_confirm_recovery_kit(
    state: &mut WorkerState,
    answers: &[(u8, String); 3],
    inbox: &WorkerInbox,
) {
    let Some(vault) = state.vault.as_ref() else {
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
            inbox.push(WorkerEvent::RecoveryKitConfirmed);
        }
        Err(err) => inbox.push(WorkerEvent::Error {
            message: format!("Recovery Kit confirmation failed: {err}"),
        }),
    }
}

async fn load_snapshot(
    vault: &BasePassVault,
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

    let agent_mgr = BasePassAgentManager::new(vault).with_project_config(client_config.clone());
    let seats = agent_mgr.list_seats().unwrap_or_default();
    let proposals = agent_mgr.list_proposals().unwrap_or_default();
    let audit_entries = agent_mgr.audit_trail(100).unwrap_or_default();

    // Run offline Watchtower health summary strictly off the UI thread over a bounded sample
    // for instant unlock responsiveness (full vault scan happens asynchronously on demand).
    let mut decrypted_sample = Vec::new();
    for meta in items.iter().filter(|m| !m.is_deleted()).take(200) {
        if let Ok(item) = vault.get_item(meta.id).await {
            decrypted_sample.push(item);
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

    Ok(UnlockedVaultSnapshot {
        vault_name: vault_name.to_owned(),
        items,
        folders,
        tags,
        seats,
        proposals,
        audit_entries,
        activity_events,
        watchtower_summary,
        now_unix_secs: now_ms / 1_000,
    })
}

#[cfg(test)]
mod tests {
    use basepass_platform::unlock::UnlockError;
    use privatebase::error_codes;

    use super::format_unlock_error;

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
