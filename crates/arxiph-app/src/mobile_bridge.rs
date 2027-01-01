// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-Rust (`#![forbid(unsafe_code)]`) mobile host bridge connecting native iOS/Android host
//! services (App Group storage path, Face ID / Touch ID `BiometricProvider`, Apple Passkey PRF
//! `PasskeyAuthenticator`, iCloud Keychain `PlatformKeyStore`, backup exclusion, AutoFill
//! identity sync, APNs push wake, and background lock/sync triggers) to `arxiph-app`'s Rune UI
//! and background `VaultWorkerHandle`.
//!
//! On desktop targets no mobile host hooks are registered, so every accessor returns `None` and
//! desktop code paths execute unchanged.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use arxiph_platform::unlock::{DesktopAdapterBundle, KeystoreBackendStatus};
use privatebase::sync_engine::hosted_auth::PasskeyAuthenticator;
use privatebase::{BiometricProvider, PlatformKeyStore, UnsupportedBiometricProvider};

use arxiph_crypto::secret::secret_bytes;
use arxiph_store::invite_transfer::ScanStatus;

use crate::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent};

/// Native backup-exclusion callback (see [`MobileHostHooks::on_backup_exclude`]).
pub type BackupExcludeHook = Arc<dyn Fn(&Path) + Send + Sync>;
/// Native AutoFill identity sync callback (see [`MobileHostHooks::on_autofill_sync`]).
pub type AutoFillSyncHook = Arc<dyn Fn(Vec<AutoFillIdentitySummary>) + Send + Sync>;

/// Host-supplied native adapters and lifecycle callbacks registered by `arxiph-ios-host` (or a
/// future Android Rune host) before mounting the Rune view.
#[derive(Default, Clone)]
pub struct MobileHostHooks {
    /// Shared App Group / container vault SQLite file path (e.g.
    /// `<AppGroup>/Vaults/Personal.sqlite3`), matching `ArxiphCredentialProvider`.
    pub vault_path: Option<PathBuf>,
    /// Native OS biometric provider (Apple `LocalAuthentication` + `SecAccessControl`).
    pub biometric: Option<Arc<dyn BiometricProvider>>,
    /// Human-readable biometric label detected on this device (e.g. `"Face ID"`, `"Touch ID"`).
    pub biometric_label: Option<String>,
    /// Native platform Passkey PRF authenticator (`ASAuthorizationPlatformPublicKeyCredentialProvider`).
    pub passkey_authenticator: Option<Arc<dyn PasskeyAuthenticator>>,
    /// Native synchronizable platform recovery key store (Apple iCloud Keychain).
    pub platform_key_store: Option<Arc<dyn PlatformKeyStore>>,
    /// Native backup-exclusion hook invoked after opening or creating a vault so the SQLite file
    /// and Private Base sidecars are marked `isExcludedFromBackup = true`.
    pub on_backup_exclude: Option<BackupExcludeHook>,
    /// Native AutoFill identity sync hook invoked after unlock or item mutation so iOS
    /// `ASCredentialIdentityStore` stays synchronized with the vault.
    pub on_autofill_sync: Option<AutoFillSyncHook>,
    /// Present the native full-screen camera QR scanner (iOS AVFoundation / Android CameraX).
    /// Decoded payloads come back through [`submit_scanned_payload`].
    pub open_invite_scanner: Option<OpenScannerHook>,
    /// Native scanner overlay update (progress bar, SAS hand-off, failure, close).
    pub on_invite_scan_status: Option<ScanStatusHook>,
    /// The registered scanner serves only device-invite scans (the desktop camera panel):
    /// contacts keep their paste paths and [`open_native_scanner`] reports no scanner.
    pub invite_scanner_only: bool,
    /// Cheap camera-presence check (desktop); `None` means the scanner is always available.
    pub scanner_available: Option<ScannerAvailableHook>,
}

/// Host callback answering whether a camera is present right now (never prompts).
pub type ScannerAvailableHook = Arc<dyn Fn() -> bool + Send + Sync>;

/// Host callback presenting the native camera scanner.
pub type OpenScannerHook = Arc<dyn Fn() + Send + Sync>;

/// Host callback mirroring invite scan status into the native scanner overlay.
pub type ScanStatusHook = Arc<dyn Fn(&ScanStatus) + Send + Sync>;

/// Non-secret credential metadata forwarded to native iOS `ASCredentialIdentityStore` after
/// unlock or item CRUD. Never contains passwords, notes, or TOTP secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoFillIdentitySummary {
    pub item_id: String,
    pub username: String,
    pub domain: String,
}

static MOBILE_HOOKS: OnceLock<RwLock<MobileHostHooks>> = OnceLock::new();
static ACTIVE_WORKER: OnceLock<Mutex<Option<VaultWorkerHandle>>> = OnceLock::new();

fn hooks_lock() -> &'static RwLock<MobileHostHooks> {
    MOBILE_HOOKS.get_or_init(|| RwLock::new(MobileHostHooks::default()))
}

fn worker_lock() -> &'static Mutex<Option<VaultWorkerHandle>> {
    ACTIVE_WORKER.get_or_init(|| Mutex::new(None))
}

/// Register (or replace) the process-wide mobile host hooks.
pub fn register_hooks(hooks: MobileHostHooks) {
    if let Ok(mut guard) = hooks_lock().write() {
        *guard = hooks;
    }
}

/// Snapshot the currently registered mobile host hooks.
#[must_use]
pub fn current_hooks() -> MobileHostHooks {
    hooks_lock().read().map(|g| g.clone()).unwrap_or_default()
}

/// Return the host-configured vault database path if registered (e.g. App Group SQLite URL).
#[must_use]
pub fn configured_vault_path() -> Option<PathBuf> {
    hooks_lock().read().ok().and_then(|g| g.vault_path.clone())
}

/// Return the host-configured data directory (parent of `vault_path`) for sibling `settings.json`.
#[must_use]
pub fn configured_data_dir() -> Option<PathBuf> {
    configured_vault_path().and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Build an [`DesktopAdapterBundle`] from registered mobile native hooks when available.
#[must_use]
pub fn mobile_adapter_bundle() -> Option<DesktopAdapterBundle> {
    let hooks = current_hooks();
    if hooks.biometric.is_none() && hooks.platform_key_store.is_none() {
        return None;
    }
    let biometric = hooks
        .biometric
        .unwrap_or_else(|| Arc::new(UnsupportedBiometricProvider));
    Some(DesktopAdapterBundle {
        biometric,
        platform_key_store: hooks.platform_key_store,
        keystore_status: KeystoreBackendStatus::NativeHardware,
    })
}

/// Return the host-provided biometric display label (e.g. `"Face ID"`), if registered.
#[must_use]
pub fn biometric_label_override() -> Option<String> {
    hooks_lock()
        .read()
        .ok()
        .and_then(|g| g.biometric_label.clone())
}

/// Return the host-provided native Passkey PRF authenticator, if registered.
#[must_use]
pub fn passkey_authenticator() -> Option<Arc<dyn PasskeyAuthenticator>> {
    hooks_lock()
        .read()
        .ok()
        .and_then(|g| g.passkey_authenticator.clone())
}

/// Return `true` when the mobile host has registered a Passkey PRF authenticator that advertises
/// PRF support on this OS version.
#[must_use]
pub fn is_mobile_passkey_prf_available() -> bool {
    passkey_authenticator().is_some_and(|auth| {
        let caps = auth.capabilities();
        caps.available
            && caps.prf != privatebase::sync_engine::hosted_auth::PrfSupport::NotSupported
    })
}

/// Notify the native host to exclude `vault_path` and its Private Base sidecars from OS backups.
pub fn notify_backup_exclude(vault_path: &Path) {
    let hook = hooks_lock()
        .read()
        .ok()
        .and_then(|g| g.on_backup_exclude.clone());
    if let Some(cb) = hook {
        cb(vault_path);
    }
}

/// Notify the native host to refresh OS AutoFill credential identities (`ASCredentialIdentityStore`).
pub fn notify_autofill_sync(entries: Vec<AutoFillIdentitySummary>) {
    let hook = hooks_lock()
        .read()
        .ok()
        .and_then(|g| g.on_autofill_sync.clone());
    if let Some(cb) = hook {
        cb(entries);
    }
}

/// Register the live Rune app's [`VaultWorkerHandle`] so native lifecycle hooks (background lock,
/// APNs silent push wake, `BGAppRefreshTask` bounded sync) route straight into the active worker.
pub fn register_active_worker(worker: VaultWorkerHandle) {
    if let Ok(mut guard) = worker_lock().lock() {
        *guard = Some(worker);
    }
}

/// Dispatch a [`WorkerCommand`] to the active Rune worker if running.
pub fn send_worker_command(cmd: WorkerCommand) -> bool {
    let handle = worker_lock().lock().ok().and_then(|g| g.clone());
    handle.is_some_and(|w| w.send(cmd))
}

/// Lock and zeroize the active Rune vault immediately (called from Swift `didEnterBackground` /
/// privacy shield).
pub fn request_lock() -> bool {
    send_worker_command(WorkerCommand::Lock)
}

/// Register the APNs device token hex with the active Rune vault's Private Base push wake engine.
pub fn request_register_apns(token_hex: String, bundle_id: String, sandbox: bool) -> bool {
    send_worker_command(WorkerCommand::RegisterApnsPushWake {
        token_hex,
        bundle_id,
        sandbox,
    })
}

/// Send a command carrying an acknowledgement channel and block the calling (non-worker) thread
/// until the worker answers or `timeout` elapses. Returns `false` on timeout or no worker.
fn send_and_wait(
    make: impl FnOnce(std::sync::mpsc::SyncSender<bool>) -> WorkerCommand,
    timeout: Duration,
) -> bool {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if !send_worker_command(make(tx)) {
        return false;
    }
    rx.recv_timeout(timeout).unwrap_or(false)
}

/// Deliver an APNs silent-push JSON payload to the active Rune vault worker and block until it
/// is handled (a suspended vault is reopened locked for the wake and closed again). Call off the
/// main thread. Returns `true` when the wake synced changes.
pub fn request_handle_push_wake(payload_json: String, timeout: Duration) -> bool {
    send_and_wait(
        |ack| WorkerCommand::HandlePushWakeJson {
            payload_json,
            ack: Some(ack),
        },
        timeout,
    )
}

/// Run a bounded background catch-up sync (`sync_for_at_most`) on the active Rune worker and
/// block until it finishes (a suspended vault is reopened locked and closed again). Call off the
/// main thread.
pub fn request_bounded_sync(max_ms: u64) -> bool {
    send_and_wait(
        |ack| WorkerCommand::RunBoundedSync {
            max_ms,
            ack: Some(ack),
        },
        Duration::from_millis(max_ms).saturating_add(RESUME_ACK_TIMEOUT),
    )
}

/// Upper bound for the worker to lock, stop sync, and close the vault database. Closing alone
/// may take up to ~6 s (3 s for transient vault clones, 3 s close grace); iOS grants a
/// background task about 30 s, and the host keeps its assertion until this returns, so the
/// wait stays well inside that budget instead of giving up (and letting iOS suspend the app
/// with the database still open) after the first few seconds.
pub const SUSPEND_ACK_TIMEOUT: Duration = Duration::from_secs(20);

/// Upper bound for the worker to reopen a suspended vault.
pub const RESUME_ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Lock the vault, stop all sync, and close its SQLite database before the app is suspended
/// (prevents iOS `0xdead10cc` for files held open in the App Group container). The worker
/// handles the suspend ahead of any queued command, and the open vault is locked immediately
/// so an in-flight item scan stops at its next read. Blocks until the worker acknowledges;
/// call off the main thread inside a background task assertion. Returns `true` once the
/// database handle is closed.
pub fn request_suspend() -> bool {
    send_and_wait(
        |ack| WorkerCommand::Suspend { ack: Some(ack) },
        SUSPEND_ACK_TIMEOUT,
    )
}

/// Reopen a vault closed by [`request_suspend`] (it reopens sealed, so the UI shows the lock
/// screen). Blocks until the worker acknowledges.
pub fn request_resume() -> bool {
    send_and_wait(
        |ack| WorkerCommand::Resume { ack: Some(ack) },
        RESUME_ACK_TIMEOUT,
    )
}

/// Returns `true` when the host registered a camera QR scanner for every scan target (iOS):
/// contacts add / verify show their Scan buttons.
#[must_use]
pub fn has_native_scanner() -> bool {
    scanner_state().is_some_and(|invite_only| !invite_only)
}

/// Returns `true` when a camera QR scanner can take a device-invite scan (iOS, or a desktop
/// with a camera): gates Settings **Scan Device Invite** and onboarding **Scan Invite**.
#[must_use]
pub fn has_invite_scanner() -> bool {
    scanner_state().is_some()
}

/// `Some(invite_only)` when a scanner is registered and available.
fn scanner_state() -> Option<bool> {
    let (invite_only, available) = {
        let guard = hooks_lock().read().ok()?;
        guard.open_invite_scanner.as_ref()?;
        (guard.invite_scanner_only, guard.scanner_available.clone())
    };
    available.is_none_or(|f| f()).then_some(invite_only)
}

/// Who consumes payloads from the native camera scanner that is currently open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScanTarget {
    /// UI-routed scans (contacts add / verify): delivered through the UI inbox.
    Ui = 0,
    /// Step 2b device-invite join: delivered straight to the vault worker.
    DeviceInvite = 1,
}

static SCAN_TARGET: AtomicU8 = AtomicU8::new(ScanTarget::Ui as u8);

fn scan_target() -> ScanTarget {
    if SCAN_TARGET.load(Ordering::Acquire) == ScanTarget::DeviceInvite as u8 {
        ScanTarget::DeviceInvite
    } else {
        ScanTarget::Ui
    }
}

/// Ask the host to present its native camera scanner for the Step 2b device-invite join.
///
/// The scanner is a full-screen native view above the Rune surface; while it is up iOS detaches
/// the Rune view from its window, and a detached Rune view latches wakes without running
/// `poll`. Invite frames therefore go straight to the worker (see [`submit_scanned_payload`])
/// instead of waiting in the UI inbox until the scanner closes.
pub fn open_native_scanner_for_invite() -> bool {
    SCAN_TARGET.store(ScanTarget::DeviceInvite as u8, Ordering::Release);
    open_native_scanner_inner()
}

/// Ask the host to present its native camera scanner. Returns `false` when none is registered
/// or the registered scanner only takes device-invite scans.
pub fn open_native_scanner() -> bool {
    if !has_native_scanner() {
        return false;
    }
    SCAN_TARGET.store(ScanTarget::Ui as u8, Ordering::Release);
    open_native_scanner_inner()
}

fn open_native_scanner_inner() -> bool {
    let hook = hooks_lock()
        .read()
        .ok()
        .and_then(|g| g.open_invite_scanner.clone());
    match hook {
        Some(open) => {
            open();
            true
        }
        None => false,
    }
}

/// Forward a scan status to the native scanner overlay (no-op without a native scanner).
pub fn notify_invite_scan(status: &ScanStatus) {
    let hook = hooks_lock()
        .read()
        .ok()
        .and_then(|g| g.on_invite_scan_status.clone());
    if let Some(cb) = hook {
        cb(status);
    }
}

/// Scan entry point: hand one camera-decoded QR payload to the UI thread, which routes it to
/// contacts (add / verify) when a contacts scan is pending, else to the device-invite join flow.
pub fn submit_scanned_payload(payload: Vec<u8>) -> bool {
    let handle = worker_lock().lock().ok().and_then(|g| g.clone());
    let Some(worker) = handle else {
        return false;
    };
    route_scanned_payload(&worker, scan_target(), payload)
}

/// Deliver one scanned payload for `target`: invite frames go to the worker directly (it needs
/// no UI state and keeps running while the Rune view is covered by the scanner); UI-routed
/// scans go through the inbox.
fn route_scanned_payload(worker: &VaultWorkerHandle, target: ScanTarget, payload: Vec<u8>) -> bool {
    match target {
        ScanTarget::DeviceInvite => worker.send(WorkerCommand::InviteScanSubmit {
            payload: secret_bytes(payload),
            pasted: false,
        }),
        ScanTarget::Ui => {
            worker.inbox().push(WorkerEvent::ScannedPayload {
                payload: secret_bytes(payload),
            });
            true
        }
    }
}

/// Cancel the active invite scan (native scanner closed by the user).
pub fn cancel_invite_scan() -> bool {
    send_worker_command(WorkerCommand::InviteScanCancel)
}

#[cfg(test)]
mod scan_routing_tests {
    use super::*;
    use crate::worker::WorkerInbox;

    #[test]
    fn invite_frames_reach_the_worker_without_the_ui_poll() {
        let inbox = WorkerInbox::new();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = VaultWorkerHandle::with_command_channel(tx, inbox.clone());
        assert!(route_scanned_payload(
            &worker,
            ScanTarget::DeviceInvite,
            vec![1, 2, 3]
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerCommand::InviteScanSubmit { pasted: false, .. })
        ));
        let mut events = Vec::new();
        assert!(
            !inbox.drain_into(&mut events),
            "nothing waits in the UI inbox"
        );
    }

    #[test]
    fn ui_routed_scans_still_go_through_the_inbox() {
        let inbox = WorkerInbox::new();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = VaultWorkerHandle::with_command_channel(tx, inbox.clone());
        assert!(route_scanned_payload(&worker, ScanTarget::Ui, vec![9]));
        assert!(rx.try_recv().is_err());
        let mut events = Vec::new();
        assert!(inbox.drain_into(&mut events));
        assert!(matches!(
            events.as_slice(),
            [WorkerEvent::ScannedPayload { .. }]
        ));
    }
}
