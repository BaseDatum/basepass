// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Live FIDO2 CTAP2 hardware security key prompt bridge and lock-screen dialog.
//!
//! Bridges `privatebase_native::ctap::CtapUserInteraction` (invoked synchronously on Private
//! Base's `privatebase-hid` thread while an `arxiph-ctap-hid` job waits on it) to the Rune UI
//! thread via [`CtapPromptBridge`] and [`WorkerInbox`], without ever blocking the UI thread or
//! leaking PIN bytes in logs. A blocked callback is answered by the vault worker loop
//! (`DesktopCommand::SubmitCtapPin` and friends), which never calls into an authenticator itself.
//!
//! - When compiled with `--features fido2` on Linux or macOS, implements
//!   `privatebase_native::ctap::CtapUserInteraction` directly and drives
//!   `arxiph_platform::unlock::fido2_prf_authenticator` + `PasskeyPrfKeyGate`.
//! - On platforms or default builds without `fido2`, falls back gracefully with an informative
//!   rejection message (never panics, never deadlocks), while keeping [`CtapPromptBridge`] and the
//!   lock-screen dialog 100% testable across all OSes.

use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use arxiph_crypto::SecretString;
use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_ipc::generate_client_id;
use arxiph_store::ArxiphVault;
use arxiph_theme::{ArxiphExt, Kit, brand, icons, metrics};
use rune::{El, FocusGroupMove, LiveRegion, Tx, col, el, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, IconButton, IconButtonVariant, TextInput,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::desktop_state::{CtapPromptKind, CtapPromptState, DesktopCommand, DesktopEvent};
use crate::state::AppState;
use crate::views::components::{self, AvatarSize, PillTone};
use crate::worker::{WorkerCommand, WorkerEvent, WorkerInbox};

/// Default Relying Party ID used for Arxiph local Passkey PRF vault unlock.
pub const ARXIPH_UNLOCK_RP_ID: &str = "arxiph.com";

/// Returns `true` when USB/NFC FIDO2 CTAP2 Passkey PRF unlock is supported in this build.
///
/// Private Base's `privatebase-native::ctap` backend is intentionally disabled on Windows
/// (`cfg(not(target_os = "windows"))` because `authenticator` is Unix-only).
#[must_use]
pub fn is_passkey_prf_supported_on_platform() -> bool {
    #[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
    {
        true
    }
    #[cfg(target_os = "ios")]
    {
        crate::mobile_bridge::is_mobile_passkey_prf_available()
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        all(feature = "fido2", target_os = "linux")
    )))]
    {
        false
    }
}

/// Honest platform explanation when FIDO2 hardware security key PRF unlock is unavailable.
#[must_use]
pub const fn passkey_prf_unavailable_reason() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Hardware security key PRF unlock is not available on Windows yet. Unlock using Windows Hello or your master password."
    }
    #[cfg(target_os = "ios")]
    {
        "Passkey PRF unlock requires iOS 18 or later with a supported Apple Passkey. Unlock using Face ID, Touch ID, or your master password."
    }
    #[cfg(not(any(target_os = "windows", target_os = "ios")))]
    {
        "USB FIDO2 hardware security key unlock requires the optional `fido2` build feature on Linux. Unlock using your master password."
    }
}

/// Maximum duration a blocking CTAP2 prompt waits for user PIN / account selection before
/// cancelling cleanly (120 seconds).
pub const CTAP_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Plain lock-screen message when a security-key unlock the user started was cancelled on the key
/// or timed out waiting for the PIN or a touch.
pub const PASSKEY_TOUCH_TIMEOUT_MESSAGE: &str = "Security key not touched in time. Try again.";

/// Pause before re-opening the security key when a ceremony hit a stale HID device handle.
pub const PASSKEY_STALE_DEVICE_RETRY_DELAY: Duration = Duration::from_millis(300);

enum PendingCtapWaiter {
    Pin {
        prompt_id: Uuid,
        tx: mpsc::SyncSender<Option<Zeroizing<String>>>,
    },
    Account {
        prompt_id: Uuid,
        tx: mpsc::SyncSender<Option<usize>>,
    },
}

impl PendingCtapWaiter {
    fn prompt_id(&self) -> Uuid {
        match self {
            Self::Pin { prompt_id, .. } | Self::Account { prompt_id, .. } => *prompt_id,
        }
    }
}

/// Waiter slot plus the security-key unlock attempt currently allowed to prompt.
///
/// Both live under one lock so [`CtapPromptBridge::begin_attempt`] can never miss a waiter that a
/// superseded ceremony is about to install.
struct BridgeSlot {
    attempt: u64,
    waiter: Option<PendingCtapWaiter>,
}

/// Thread-safe synchronous bridge between a blocking FIDO2 CTAP2 thread and the Rune UI thread.
pub struct CtapPromptBridge {
    inbox: WorkerInbox,
    timeout: Duration,
    pending: Mutex<BridgeSlot>,
}

impl std::fmt::Debug for CtapPromptBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (active, attempt) = self
            .pending
            .lock()
            .map(|g| (g.waiter.is_some(), g.attempt))
            .unwrap_or((false, 0));
        f.debug_struct("CtapPromptBridge")
            .field("active_waiter", &active)
            .field("attempt", &attempt)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl CtapPromptBridge {
    /// Create a new CTAP prompt bridge wired to `inbox` with the default [`CTAP_PROMPT_TIMEOUT`].
    #[must_use]
    pub fn new(inbox: WorkerInbox) -> Self {
        Self::with_timeout(inbox, CTAP_PROMPT_TIMEOUT)
    }

    /// Create a CTAP prompt bridge with a custom timeout (useful for deterministic unit tests).
    #[must_use]
    pub fn with_timeout(inbox: WorkerInbox, timeout: Duration) -> Self {
        Self {
            inbox,
            timeout,
            pending: Mutex::new(BridgeSlot {
                attempt: 0,
                waiter: None,
            }),
        }
    }

    /// Make `attempt` the only security-key unlock attempt allowed to prompt.
    ///
    /// A PIN or account prompt still waiting for an older attempt is cancelled at once, so that
    /// ceremony ends and frees the single CTAP HID thread instead of holding it until its
    /// [`CTAP_PROMPT_TIMEOUT`]. Later prompts from the older attempt are refused.
    pub fn begin_attempt(&self, attempt: u64) {
        let taken = {
            let Ok(mut slot) = self.pending.lock() else {
                return;
            };
            slot.attempt = attempt;
            slot.waiter.take()
        };
        if taken.is_some() {
            cancel_waiter(taken);
            self.clear_prompt();
        }
    }

    /// Whether `attempt` is still the attempt allowed to prompt (not superseded).
    #[must_use]
    pub fn is_current_attempt(&self, attempt: u64) -> bool {
        self.pending
            .lock()
            .map(|slot| slot.attempt == attempt)
            .unwrap_or(false)
    }

    /// Non-blocking touch prompt sent to the lock screen (`CtapUserInteraction::prompt_touch`).
    pub fn prompt_touch_sync(&self, rp_id: &str) {
        self.prompt_touch_for(None, rp_id);
    }

    fn prompt_touch_for(&self, attempt: Option<u64>, rp_id: &str) {
        if attempt.is_some_and(|a| !self.is_current_attempt(a)) {
            return;
        }
        let prompt_id = generate_client_id().unwrap_or_else(|_| Uuid::nil());
        self.inbox
            .push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
                CtapPromptState::new_touch(prompt_id, rp_id),
            ))));
    }

    /// Blocking PIN prompt (`CtapUserInteraction::request_pin`).
    ///
    /// Returns `Some(Zeroizing<String>)` when submitted, or `None` on cancel, timeout, or drop.
    pub fn request_pin_sync(
        &self,
        rp_id: &str,
        retries_left: Option<u32>,
    ) -> Option<Zeroizing<String>> {
        self.request_pin_for(None, rp_id, retries_left)
    }

    fn request_pin_for(
        &self,
        attempt: Option<u64>,
        rp_id: &str,
        retries_left: Option<u32>,
    ) -> Option<Zeroizing<String>> {
        let prompt_id = generate_client_id().unwrap_or_else(|_| Uuid::nil());
        let (tx, rx) = mpsc::sync_channel(1);
        let prev = self.install_waiter(attempt, PendingCtapWaiter::Pin { prompt_id, tx })?;
        cancel_waiter(prev);

        self.inbox
            .push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
                CtapPromptState::new_pin(prompt_id, rp_id, retries_left),
            ))));

        let result = rx.recv_timeout(self.timeout).ok().flatten();
        self.clear_if_matches(prompt_id);
        self.clear_prompt();
        result
    }

    /// Blocking discoverable-account picker (`CtapUserInteraction::choose_account`).
    ///
    /// Returns `Some(index)` when a valid account index is chosen, or `None` on cancel/timeout.
    pub fn choose_account_sync(&self, rp_id: &str, accounts: &[String]) -> Option<usize> {
        self.choose_account_for(None, rp_id, accounts)
    }

    fn choose_account_for(
        &self,
        attempt: Option<u64>,
        rp_id: &str,
        accounts: &[String],
    ) -> Option<usize> {
        if accounts.is_empty() {
            return None;
        }
        let prompt_id = generate_client_id().unwrap_or_else(|_| Uuid::nil());
        let (tx, rx) = mpsc::sync_channel(1);
        let prev = self.install_waiter(attempt, PendingCtapWaiter::Account { prompt_id, tx })?;
        cancel_waiter(prev);

        self.inbox
            .push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(Some(
                CtapPromptState::new_choose_account(prompt_id, rp_id, accounts.to_vec()),
            ))));

        let chosen = rx
            .recv_timeout(self.timeout)
            .ok()
            .flatten()
            .filter(|&idx| idx < accounts.len());
        self.clear_if_matches(prompt_id);
        self.clear_prompt();
        chosen
    }

    /// Install `waiter`, returning the waiter it replaced; `None` when `attempt` was superseded
    /// (the caller must then answer "cancelled" without prompting).
    fn install_waiter(
        &self,
        attempt: Option<u64>,
        waiter: PendingCtapWaiter,
    ) -> Option<Option<PendingCtapWaiter>> {
        let mut slot = self.pending.lock().ok()?;
        if attempt.is_some_and(|a| a != slot.attempt) {
            return None;
        }
        Some(slot.waiter.replace(waiter))
    }

    /// Take the waiter if it belongs to `prompt_id`.
    fn take_matching(&self, prompt_id: Uuid) -> Option<PendingCtapWaiter> {
        let mut slot = self.pending.lock().ok()?;
        if slot
            .waiter
            .as_ref()
            .is_some_and(|w| w.prompt_id() == prompt_id)
        {
            slot.waiter.take()
        } else {
            None
        }
    }

    /// Deliver a user-entered FIDO2 PIN (or `None` to cancel) from the UI thread.
    pub fn submit_pin(&self, prompt_id: Uuid, pin: Option<SecretString>) -> bool {
        match self.take_matching(prompt_id) {
            Some(PendingCtapWaiter::Pin { tx, .. }) => {
                let z = pin.map(|s| Zeroizing::new(s.expose_secret().to_owned()));
                tx.send(z).is_ok()
            }
            other => {
                self.restore(other);
                false
            }
        }
    }

    /// Deliver the user's chosen discoverable account index (or `None` to cancel).
    pub fn select_account(&self, prompt_id: Uuid, index: Option<usize>) -> bool {
        match self.take_matching(prompt_id) {
            Some(PendingCtapWaiter::Account { tx, .. }) => tx.send(index).is_ok(),
            other => {
                self.restore(other);
                false
            }
        }
    }

    /// Put back a waiter taken by id whose kind did not match the reply.
    fn restore(&self, waiter: Option<PendingCtapWaiter>) {
        let Some(waiter) = waiter else {
            return;
        };
        if let Ok(mut slot) = self.pending.lock()
            && slot.waiter.is_none()
        {
            slot.waiter = Some(waiter);
        }
    }

    /// Cancel an active prompt matching `prompt_id`.
    pub fn cancel(&self, prompt_id: Uuid) -> bool {
        let taken = self.take_matching(prompt_id);
        let cancelled = taken.is_some();
        cancel_waiter(taken);
        self.clear_prompt();
        cancelled
    }

    /// Cancel any active waiter immediately (called on shutdown / drop).
    pub fn cancel_all(&self) {
        let taken = {
            let Ok(mut slot) = self.pending.lock() else {
                return;
            };
            slot.waiter.take()
        };
        cancel_waiter(taken);
        self.clear_prompt();
    }

    /// Notify the UI thread to dismiss any visible CTAP prompt modal.
    pub fn clear_prompt(&self) {
        self.inbox
            .push(WorkerEvent::Desktop(DesktopEvent::CtapPromptUpdated(None)));
    }

    fn clear_if_matches(&self, prompt_id: Uuid) {
        drop(self.take_matching(prompt_id));
    }
}

impl Drop for CtapPromptBridge {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.pending.lock() {
            cancel_waiter(slot.waiter.take());
        }
    }
}

fn cancel_waiter(waiter: Option<PendingCtapWaiter>) {
    match waiter {
        Some(PendingCtapWaiter::Pin { tx, .. }) => {
            let _ = tx.send(None);
        }
        Some(PendingCtapWaiter::Account { tx, .. }) => {
            let _ = tx.send(None);
        }
        None => {}
    }
}

/// [`CtapPromptBridge`] scoped to one security-key unlock attempt: once a newer attempt begins
/// ([`CtapPromptBridge::begin_attempt`]), this one stops prompting and answers every PIN or
/// account request with "cancelled", so a superseded background ceremony ends silently.
pub struct AttemptInteraction {
    bridge: Arc<CtapPromptBridge>,
    attempt: u64,
}

impl std::fmt::Debug for AttemptInteraction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptInteraction")
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

impl AttemptInteraction {
    /// Scope `bridge` to `attempt`.
    #[must_use]
    pub fn new(bridge: Arc<CtapPromptBridge>, attempt: u64) -> Self {
        Self { bridge, attempt }
    }

    /// The attempt id this interaction belongs to.
    #[must_use]
    pub fn attempt(&self) -> u64 {
        self.attempt
    }

    /// Blocking PIN prompt; `None` on cancel, timeout, or once superseded.
    #[must_use]
    pub fn request_pin(&self, rp_id: &str, retries_left: Option<u32>) -> Option<Zeroizing<String>> {
        self.bridge
            .request_pin_for(Some(self.attempt), rp_id, retries_left)
    }

    /// Show "touch your key" unless superseded.
    pub fn prompt_touch(&self, rp_id: &str) {
        self.bridge.prompt_touch_for(Some(self.attempt), rp_id);
    }

    /// Blocking account picker; `None` on cancel, timeout, or once superseded.
    #[must_use]
    pub fn choose_account(&self, rp_id: &str, accounts: &[String]) -> Option<usize> {
        self.bridge
            .choose_account_for(Some(self.attempt), rp_id, accounts)
    }
}

#[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
fn ctap_account_labels(accounts: &[privatebase_native::ctap::CtapAccount]) -> Vec<String> {
    accounts
        .iter()
        .map(|acc| {
            if acc.display_name.is_empty() || acc.display_name == acc.user_name {
                acc.user_name.clone()
            } else {
                format!("{} ({})", acc.display_name, acc.user_name)
            }
        })
        .collect()
}

#[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
impl privatebase_native::ctap::CtapUserInteraction for CtapPromptBridge {
    fn request_pin(&self, rp_id: &str, retries_left: Option<u32>) -> Option<Zeroizing<String>> {
        self.request_pin_sync(rp_id, retries_left)
    }

    fn prompt_touch(&self, rp_id: &str) {
        self.prompt_touch_sync(rp_id);
    }

    fn choose_account(
        &self,
        rp_id: &str,
        accounts: &[privatebase_native::ctap::CtapAccount],
    ) -> Option<usize> {
        self.choose_account_sync(rp_id, &ctap_account_labels(accounts))
    }
}

#[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
impl privatebase_native::ctap::CtapUserInteraction for AttemptInteraction {
    fn request_pin(&self, rp_id: &str, retries_left: Option<u32>) -> Option<Zeroizing<String>> {
        Self::request_pin(self, rp_id, retries_left)
    }

    fn prompt_touch(&self, rp_id: &str) {
        Self::prompt_touch(self, rp_id);
    }

    fn choose_account(
        &self,
        rp_id: &str,
        accounts: &[privatebase_native::ctap::CtapAccount],
    ) -> Option<usize> {
        Self::choose_account(self, rp_id, &ctap_account_labels(accounts))
    }
}

/// Diagnostic wrapper around any Private Base [`PasskeyAuthenticator`] that captures the exact
/// underlying CTAP2/HID [`PasskeyError`] before `PasskeyPrfKeyGate` or `device_keys` flattens it
/// into a generic code (such as `E3000` or `E7205`), and logs non-secret diagnostics via `tracing`.
///
/// It also memoises [`capabilities`](privatebase::sync_engine::hosted_auth::PasskeyAuthenticator::capabilities)
/// for [`CAPABILITIES_CACHE_TTL`]: a single unlock or enrolment asks several times (gate
/// availability, enrolment pre-check), and each answer is a full HID enumerate. Every ceremony
/// builds a fresh wrapper, so a key plugged in later is seen by the next attempt.
pub struct DiagnosticPasskeyAuthenticator {
    inner: Arc<dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator>,
    last_error: Arc<Mutex<Option<privatebase::sync_engine::hosted_auth::PasskeyError>>>,
    capabilities: Mutex<
        Option<(
            Instant,
            privatebase::sync_engine::hosted_auth::PasskeyCapabilities,
        )>,
    >,
}

/// How long [`DiagnosticPasskeyAuthenticator`] reuses a capability probe.
pub const CAPABILITIES_CACHE_TTL: Duration = Duration::from_secs(5);

impl std::fmt::Debug for DiagnosticPasskeyAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagnosticPasskeyAuthenticator").finish()
    }
}

impl DiagnosticPasskeyAuthenticator {
    /// Wrap `inner` to record any authenticator errors for user-facing diagnostic reporting.
    #[must_use]
    pub fn new(
        inner: Arc<dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator>,
    ) -> Self {
        Self {
            inner,
            last_error: Arc::new(Mutex::new(None)),
            capabilities: Mutex::new(None),
        }
    }

    /// Take the most recently captured underlying authenticator error, if any.
    #[must_use]
    pub fn take_last_error(&self) -> Option<privatebase::sync_engine::hosted_auth::PasskeyError> {
        self.last_error.lock().ok().and_then(|mut slot| slot.take())
    }

    fn record_error(
        &self,
        op: &'static str,
        err: &privatebase::sync_engine::hosted_auth::PasskeyError,
    ) {
        tracing::warn!(operation = op, error = ?err, "FIDO2 security key ceremony failed");
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = Some(err.clone());
        }
    }
}

impl privatebase::sync_engine::hosted_auth::PasskeyAuthenticator
    for DiagnosticPasskeyAuthenticator
{
    fn capabilities(&self) -> privatebase::sync_engine::hosted_auth::PasskeyCapabilities {
        let mut cached = self
            .capabilities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, caps)) = *cached
            && at.elapsed() < CAPABILITIES_CACHE_TTL
        {
            return caps;
        }
        let caps = self.inner.capabilities();
        tracing::info!(
            available = caps.available,
            prf = ?caps.prf,
            "probed FIDO2 security key capabilities"
        );
        *cached = Some((Instant::now(), caps));
        caps
    }

    fn create(
        &self,
        request_json: &str,
    ) -> Result<String, privatebase::sync_engine::hosted_auth::PasskeyError> {
        self.inner.create(request_json).inspect_err(|err| {
            self.record_error("create", err);
        })
    }

    fn get(
        &self,
        request_json: &str,
    ) -> Result<String, privatebase::sync_engine::hosted_auth::PasskeyError> {
        self.inner.get(request_json).inspect_err(|err| {
            self.record_error("get", err);
        })
    }
}

/// Create a fresh discoverable `hmac-secret` / WebAuthn PRF credential on `auth` for `rp_id`
/// prior to `PasskeyPrfKeyGate` double-ceremony enrollment.
///
/// `PasskeyPrfKeyGate::enroll_secret` only runs `get` ceremonies (never `create`), so enrolling a
/// fresh YubiKey or FIDO2 key that has no existing credential for `arxiph.com` would otherwise
/// fail with `CTAP2_ERR_NO_CREDENTIALS` (previously surfaced as bare `E3000`).
pub fn create_prf_credential_for_enrollment(
    auth: &dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator,
    rp_id: &str,
    vault_name: &str,
) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{URL_SAFE_NO_PAD, URL_SAFE_NO_PAD_INDIFFERENT};

    let caps = auth.capabilities();
    if !caps.available {
        return Err(
            "No FIDO2 security key detected. Connect your USB or NFC security key and try again."
                .to_owned(),
        );
    }
    if caps.prf == privatebase::sync_engine::hosted_auth::PrfSupport::NotSupported {
        return Err(
            "Connected security key does not advertise hmac-secret / WebAuthn PRF support. Use a FIDO2 key with hmac-secret (such as YubiKey 5)."
                .to_owned(),
        );
    }

    let challenge = Uuid::now_v7().into_bytes();
    let user_id = generate_client_id()
        .unwrap_or_else(|_| Uuid::now_v7())
        .into_bytes();
    let user_label = if vault_name.trim().is_empty() {
        "Arxiph Vault"
    } else {
        vault_name.trim()
    };

    let create_req = serde_json::json!({
        "rp": { "id": rp_id, "name": "Arxiph" },
        "user": {
            "id": URL_SAFE_NO_PAD.encode(user_id),
            "name": user_label,
            "displayName": user_label,
        },
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "pubKeyCredParams": [
            { "type": "public-key", "alg": -7 },
            { "type": "public-key", "alg": -8 }
        ],
        "authenticatorSelection": {
            "residentKey": "required",
            "userVerification": "required"
        },
        "extensions": {
            "prf": {}
        }
    });

    let req_json = create_req.to_string();
    tracing::info!(
        rp_id,
        "creating discoverable FIDO2 hmac-secret credential on security key"
    );
    let response_json = auth
        .create(&req_json)
        .map_err(|err| format_passkey_authenticator_error(&err))?;

    let parsed: serde_json::Value = serde_json::from_str(&response_json).map_err(|_| {
        "Security key returned a malformed registration response. Reinsert your key and retry."
            .to_owned()
    })?;

    if parsed
        .pointer("/clientExtensionResults/prf/enabled")
        .and_then(serde_json::Value::as_bool)
        == Some(false)
    {
        return Err(
            "This security key created a credential without hmac-secret / PRF support, so it cannot unlock a Arxiph vault."
                .to_owned(),
        );
    }

    let raw_id_b64 = parsed
        .get("rawId")
        .or_else(|| parsed.get("id"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "Security key registration did not include a credential ID.".to_owned())?;

    let cred_id = URL_SAFE_NO_PAD_INDIFFERENT
        .decode(raw_id_b64)
        .map_err(|_| "Security key returned an invalid base64url credential ID.".to_owned())?;
    if cred_id.is_empty() {
        return Err("Security key returned an empty credential ID.".to_owned());
    }
    tracing::info!(
        rp_id,
        cred_id_len = cred_id.len(),
        "created FIDO2 PRF credential"
    );
    Ok(cred_id)
}

/// Translate a raw [`PasskeyError`] from `CtapPasskeyAuthenticator` into a plain, actionable
/// message covering no key, missing PIN, wrong PIN, PIN blocked, touch timeout/cancel, missing
/// hmac-secret/PRF support, and missing credential.
#[must_use]
pub fn format_passkey_authenticator_error(
    err: &privatebase::sync_engine::hosted_auth::PasskeyError,
) -> String {
    use privatebase::sync_engine::hosted_auth::PasskeyError;
    match err {
        PasskeyError::Cancelled => PASSKEY_TOUCH_TIMEOUT_MESSAGE.to_owned(),
        PasskeyError::Unsupported(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("no security key") {
                "No FIDO2 security key detected. Plug in or tap your USB/NFC security key and try again."
                    .to_owned()
            } else if lower.contains("set a pin") {
                "Your security key does not have a FIDO2 PIN set. Set a PIN on the key (for example in YubiKey Manager) before enrolling it."
                    .to_owned()
            } else if lower.contains("requested option")
                || lower.contains("prf")
                || lower.contains("hmac")
            {
                "This security key does not support FIDO2 hmac-secret / WebAuthn PRF required for vault unlock."
                    .to_owned()
            } else {
                format!("Security key is not supported: {msg}")
            }
        }
        PasskeyError::Failed(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("incorrect") && lower.contains("pin") {
                "Incorrect security key PIN. Check your PIN and try again.".to_owned()
            } else if lower.contains("pin temporarily blocked") {
                "Security key PIN is temporarily blocked after too many wrong attempts. Unplug and reinsert your key, then try again."
                    .to_owned()
            } else if lower.contains("pin is blocked") {
                "Security key PIN is locked/blocked. Reset or unblock your FIDO2 PIN before trying again."
                    .to_owned()
            } else if lower.contains("no matching credential") {
                "No matching Arxiph credential was found on this security key. Make sure you plugged in the enrolled key or re-enroll it."
                    .to_owned()
            } else if lower.contains("exactly one security key") {
                "Multiple FIDO2 security keys are connected. Unplug extra keys so only one key is connected and try again."
                    .to_owned()
            } else if lower.contains("failed to open security key") {
                "Could not open the USB FIDO2 security key. On macOS grant Input Monitoring permission if prompted; on Linux check FIDO2 udev rules."
                    .to_owned()
            } else {
                format!("Security key ceremony failed: {msg}")
            }
        }
    }
}

/// Format an enrollment or unlock failure combining Private Base error codes with any captured
/// underlying CTAP2 [`PasskeyError`] so bare `E3000` is never shown to the user.
#[must_use]
pub fn format_passkey_enrollment_error(
    err: &arxiph_platform::unlock::UnlockError,
    captured_auth_err: Option<&privatebase::sync_engine::hosted_auth::PasskeyError>,
) -> String {
    use privatebase::error_codes;

    if let Some(auth_err) = captured_auth_err {
        return format_passkey_authenticator_error(auth_err);
    }

    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("master password") && lower.contains("required") {
        return "Confirm your current master password to enroll a security key.".to_owned();
    }
    if lower.contains("wrong master password")
        || err.privatebase_code() == Some(error_codes::WRONG_MASTER_PASSWORD)
    {
        return "Master password was incorrect (E7202). Enter your current master password and try again.".to_owned();
    }

    match err.privatebase_code() {
        Some(error_codes::PASSKEY_PRF_MISMATCH) => {
            "Security key returned an invalid, all-zero, or non-reproducible PRF output (E2006). Try a different FIDO2 key."
                .to_owned()
        }
        Some(error_codes::PASSKEY_SOLE_FACTOR_FORBIDDEN) => {
            "A security key cannot be the only unlock method (E2007). Configure a master password first."
                .to_owned()
        }
        Some(error_codes::BIOMETRIC_AUTH_FAILED) => {
            "Security key verification was cancelled, timed out, or failed on the authenticator (E7205). Re-touch your key and try again."
                .to_owned()
        }
        Some(error_codes::BIOMETRIC_UNAVAILABLE) => {
            "No compatible FIDO2 hmac-secret / PRF security key is available (E7204). Connect your key, ensure a FIDO2 PIN is set, and try again."
                .to_owned()
        }
        Some(error_codes::UNLOCK_METHOD_NOT_CONFIGURED) => {
            "Configure a master password before enrolling a security key (E7206).".to_owned()
        }
        Some(error_codes::CRYPTO) => {
            format!(
                "Security key enrollment failed ({raw}). Ensure your master password is correct, your key has a FIDO2 PIN set, and touch the key when prompted."
            )
        }
        _ => format!("Security key enrollment failed: {raw}"),
    }
}

/// Format a biometric (Touch ID / Windows Hello) enrollment or unlock failure, always surfacing
/// any Apple `OSStatus` / `LAError` / `TKError` code and explaining unsigned-build `-34018`
/// entitlement requirements plainly.
#[must_use]
pub fn format_biometric_error(action: &str, err: &arxiph_platform::unlock::UnlockError) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if raw.contains("-34018") || lower.contains("keychain-access-groups") {
        return format!(
            "{action} failed (OSStatus -34018, errSecMissingEntitlement): macOS Touch ID requires a signed Arxiph.app bundle with the keychain-access-groups entitlement. Ad-hoc or `cargo run` binaries cannot store data-protection keychain keys; build a signed bundle with scripts/package-macos.sh."
        );
    }
    if lower.contains("wrong master password")
        || err.privatebase_code() == Some(privatebase::error_codes::WRONG_MASTER_PASSWORD)
    {
        return format!(
            "{action} failed: master password was incorrect (E7202). Re-enter your master password and try again."
        );
    }
    if raw.contains("-25293") {
        return format!("{action} failed: biometric authentication failed (OSStatus -25293).");
    }
    if raw.contains("-25308") {
        return format!(
            "{action} failed: macOS keychain interaction is not allowed right now (OSStatus -25308)."
        );
    }
    if lower.contains("cancelled") || lower.contains("canceled") || raw.contains("-128") {
        return format!("{action} cancelled.");
    }
    if lower.contains("unsupported") && cfg!(target_os = "macos") {
        return format!(
            "{action} unavailable: {raw}. If running with ARXIPH_KEYSTORE=memory or an unsigned build, Touch ID is disabled; launch a signed Arxiph.app bundle (scripts/package-macos.sh)."
        );
    }
    format!("{action} failed: {raw}")
}

/// Map a vault unlock [`arxiph_store::StoreError`] from a Passkey PRF ceremony to a clear,
/// user-facing passkey failure message (explicitly handling Private Base `E2006` for
/// mismatched or all-zero PRF outputs).
#[cfg(any(
    test,
    target_os = "macos",
    target_os = "ios",
    all(feature = "fido2", target_os = "linux")
))]
#[must_use]
pub(crate) fn format_passkey_unlock_error(err: &arxiph_store::StoreError) -> String {
    use privatebase::error_codes;

    match err.privatebase_code() {
        Some(error_codes::PASSKEY_PRF_MISMATCH) => {
            "Passkey unlock failed: authenticator returned an invalid, all-zero, or mismatched PRF output (E2006). Try another passkey or unlock with your master password.".to_owned()
        }
        Some(error_codes::PASSKEY_SOLE_FACTOR_FORBIDDEN) => {
            "Passkey configuration failed: a passkey cannot be the sole unlock factor (E2007).".to_owned()
        }
        Some(error_codes::BIOMETRIC_AUTH_FAILED) => {
            "Passkey unlock failed or was cancelled on the authenticator (E7205).".to_owned()
        }
        Some(error_codes::BIOMETRIC_UNAVAILABLE) => {
            "Passkey PRF unlock is unavailable on this authenticator (E7204).".to_owned()
        }
        Some(error_codes::UNLOCK_METHOD_NOT_CONFIGURED) => {
            "No passkey unlock method is configured for this vault (E7206).".to_owned()
        }
        _ => match err {
            arxiph_store::StoreError::Passkey(inner) => format!("Passkey unlock failed: {inner}"),
            other => format!("Passkey unlock failed: {other}"),
        },
    }
}

/// Why a security-key unlock attempt ended without unlocking the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyUnlockFailure {
    /// The key was not touched in time, or the PIN / account prompt was cancelled or timed out.
    Cancelled,
    /// Any other failure, already phrased for the lock screen.
    Failed(String),
}

/// Result of one security-key unlock attempt ([`run_passkey_unlock_attempt`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyUnlockOutcome {
    /// The vault is unlocked; the worker finishes the unlock ([`WorkerCommand::CompleteUnlock`]).
    Unlocked,
    /// A newer attempt took over, or another attempt already unlocked the vault: report nothing.
    Superseded,
    /// The attempt ended without unlocking.
    Failed(PasskeyUnlockFailure),
}

/// Error from one security-key ceremony run by [`run_passkey_unlock_attempt`].
#[derive(Debug, Clone)]
pub enum PasskeyCeremonyError {
    /// The authenticator itself failed (captured before Private Base flattens it).
    Authenticator(privatebase::sync_engine::hosted_auth::PasskeyError),
    /// The key gate reported no usable authenticator (message phrased for the lock screen).
    Unavailable(String),
    /// Any other failure, phrased for the lock screen.
    Other(String),
}

impl PasskeyCeremonyError {
    /// Whether the failure looks like a stale HID device handle or enumeration (sleep/wake,
    /// USB re-enumeration), which a fresh open of the key usually fixes.
    #[must_use]
    pub fn is_stale_device(&self) -> bool {
        use privatebase::sync_engine::hosted_auth::PasskeyError;
        match self {
            Self::Authenticator(PasskeyError::Unsupported(msg)) => {
                msg.to_ascii_lowercase().contains("no security key")
            }
            Self::Authenticator(PasskeyError::Failed(msg)) => {
                let lower = msg.to_ascii_lowercase();
                lower.contains("failed to open security key")
                    || lower == "security key ceremony failed"
            }
            Self::Authenticator(PasskeyError::Cancelled) | Self::Other(_) => false,
            Self::Unavailable(_) => true,
        }
    }

    /// Map to the failure the lock screen reports.
    #[must_use]
    pub fn into_failure(self) -> PasskeyUnlockFailure {
        use privatebase::sync_engine::hosted_auth::PasskeyError;
        match self {
            Self::Authenticator(PasskeyError::Cancelled) => PasskeyUnlockFailure::Cancelled,
            Self::Authenticator(err) => {
                PasskeyUnlockFailure::Failed(format_passkey_authenticator_error(&err))
            }
            Self::Unavailable(msg) | Self::Other(msg) => PasskeyUnlockFailure::Failed(msg),
        }
    }
}

/// Run one security-key unlock attempt to completion on the calling (CTAP HID) thread.
///
/// `ceremony` performs one full unlock ceremony (open key, PIN, touch, PRF, unlock) prompting only
/// through the [`AttemptInteraction`] it is given. The attempt:
/// - ends as [`PasskeyUnlockOutcome::Superseded`] without running when a newer attempt began or
///   the vault is already unlocked (`still_locked` is `false`), and reports a failure of a
///   superseded ceremony as `Superseded` too, so only the current attempt ever reaches the UI;
/// - re-opens the key once after a stale-device failure ([`PasskeyCeremonyError::is_stale_device`]),
///   so the first unlock after a long idle or sleep/wake works without a second press.
pub fn run_passkey_unlock_attempt(
    bridge: &Arc<CtapPromptBridge>,
    attempt: u64,
    still_locked: impl Fn() -> bool,
    mut ceremony: impl FnMut(Arc<AttemptInteraction>) -> Result<(), PasskeyCeremonyError>,
) -> PasskeyUnlockOutcome {
    let interaction = Arc::new(AttemptInteraction::new(Arc::clone(bridge), attempt));
    let mut reopened = false;
    loop {
        if !bridge.is_current_attempt(attempt) || !still_locked() {
            return PasskeyUnlockOutcome::Superseded;
        }
        let err = match ceremony(Arc::clone(&interaction)) {
            Ok(()) => return PasskeyUnlockOutcome::Unlocked,
            Err(err) => err,
        };
        if !bridge.is_current_attempt(attempt) {
            return PasskeyUnlockOutcome::Superseded;
        }
        if !reopened && err.is_stale_device() {
            reopened = true;
            tracing::info!(
                attempt,
                error = ?err,
                "security key looked stale; re-opening it once"
            );
            std::thread::sleep(PASSKEY_STALE_DEVICE_RETRY_DELAY);
            continue;
        }
        return PasskeyUnlockOutcome::Failed(err.into_failure());
    }
}

/// Classify a failed `unlock_with_key_gate`, preferring the authenticator error captured by
/// [`DiagnosticPasskeyAuthenticator`].
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    all(feature = "fido2", target_os = "linux")
))]
fn passkey_ceremony_error(
    captured: Option<privatebase::sync_engine::hosted_auth::PasskeyError>,
    err: &arxiph_store::StoreError,
) -> PasskeyCeremonyError {
    if let Some(auth_err) = captured {
        return PasskeyCeremonyError::Authenticator(auth_err);
    }
    let message = format_passkey_unlock_error(err);
    if err.privatebase_code() == Some(privatebase::error_codes::BIOMETRIC_UNAVAILABLE) {
        PasskeyCeremonyError::Unavailable(message)
    } else {
        PasskeyCeremonyError::Other(message)
    }
}

/// Execute a live Passkey PRF hardware security key unlock attempt off the UI thread.
///
/// When compiled with `--features fido2` on Linux or macOS, drives `CtapPasskeyAuthenticator`
/// through `bridge` (scoped to `attempt`) and `ArxiphVault::unlock_with_key_gate` via
/// [`run_passkey_unlock_attempt`]. Otherwise returns a clean, actionable failure without
/// panicking or deadlocking.
pub async fn run_passkey_prf_unlock(
    vault: Arc<ArxiphVault>,
    bridge: Arc<CtapPromptBridge>,
    rp_id: String,
    attempt: u64,
) -> PasskeyUnlockOutcome {
    #[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
    {
        // Never `spawn_blocking`: hidapi must stay on its one long-lived thread (see
        // `hid_executor`).
        let join_res = super::hid_executor::ctap_hid_executor()
            .run(move || {
                let outcome = run_passkey_unlock_attempt(
                    &bridge,
                    attempt,
                    || arxiph_store::VaultStore::is_locked(&*vault),
                    |interaction| {
                        // A fresh authenticator per ceremony enumerates and opens the key again.
                        let raw_auth =
                            arxiph_platform::unlock::fido2_prf_authenticator(None, interaction);
                        let diag_auth = Arc::new(DiagnosticPasskeyAuthenticator::new(raw_auth));
                        let gate = privatebase::PasskeyPrfKeyGate::new(
                            "arxiph-fido2",
                            "FIDO2 Hardware Security Key",
                            rp_id.clone(),
                            Arc::clone(&diag_auth)
                                as Arc<
                                    dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator,
                                >,
                        )
                        .map_err(|err| {
                            PasskeyCeremonyError::Other(format!(
                                "failed to configure Passkey PRF gate: {err}"
                            ))
                        })?;
                        vault
                            .unlock_with_key_gate(&gate)
                            .map(|_| ())
                            .map_err(|err| {
                                passkey_ceremony_error(diag_auth.take_last_error(), &err)
                            })
                    },
                );
                // Still on the HID thread, so this clear can never land after the next
                // attempt's first prompt.
                bridge.clear_prompt();
                outcome
            })
            .await;
        match join_res {
            Ok(outcome) => outcome,
            Err(err) => PasskeyUnlockOutcome::Failed(PasskeyUnlockFailure::Failed(format!(
                "Passkey PRF unlock task aborted: {err}"
            ))),
        }
    }

    #[cfg(target_os = "ios")]
    {
        let Some(raw_auth) = crate::mobile_bridge::passkey_authenticator() else {
            return PasskeyUnlockOutcome::Failed(PasskeyUnlockFailure::Failed(
                passkey_prf_unavailable_reason().to_owned(),
            ));
        };
        let join_res = tokio::task::spawn_blocking(move || {
            run_passkey_unlock_attempt(
                &bridge,
                attempt,
                || arxiph_store::VaultStore::is_locked(&*vault),
                |_interaction| {
                    let diag_auth =
                        Arc::new(DiagnosticPasskeyAuthenticator::new(Arc::clone(&raw_auth)));
                    let gate = privatebase::PasskeyPrfKeyGate::new(
                        "arxiph.apple.passkey.prf.v1",
                        "Apple Passkey (PRF)",
                        rp_id.clone(),
                        Arc::clone(&diag_auth)
                            as Arc<dyn privatebase::sync_engine::hosted_auth::PasskeyAuthenticator>,
                    )
                    .map_err(|err| {
                        PasskeyCeremonyError::Other(format!(
                            "failed to configure Passkey PRF gate: {err}"
                        ))
                    })?;
                    vault
                        .unlock_with_key_gate(&gate)
                        .map(|_| ())
                        .map_err(|err| passkey_ceremony_error(diag_auth.take_last_error(), &err))
                },
            )
        })
        .await;
        match join_res {
            Ok(outcome) => outcome,
            Err(err) => PasskeyUnlockOutcome::Failed(PasskeyUnlockFailure::Failed(format!(
                "Passkey PRF unlock task aborted: {err}"
            ))),
        }
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        all(feature = "fido2", target_os = "linux")
    )))]
    {
        let _ = (vault, bridge, rp_id, attempt);
        PasskeyUnlockOutcome::Failed(PasskeyUnlockFailure::Failed(
            passkey_prf_unavailable_reason().to_owned(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Lock-Screen CTAP Prompt UI Handlers & Dialog (`"lock/ctap-dialog"`)
// ---------------------------------------------------------------------------

/// Stable Rune element key for the FIDO2 security-key client PIN entry input.
pub const CTAP_PIN_INPUT_KEY: &str = "ctap/pin-input";

/// Submit the entered FIDO2 client PIN from the lock-screen CTAP prompt modal.
pub fn submit_pin(state: &mut AppState, tx: &mut Tx) {
    let Some(prompt) = state.desktop.ctap_prompt.as_mut() else {
        return;
    };
    let rp_id = match &prompt.kind {
        CtapPromptKind::EnterPin { rp_id, .. } => rp_id.clone(),
        _ => return,
    };
    if prompt.pin_edit.text.is_empty() {
        tx.announce("Enter your security key PIN", LiveRegion::Assertive);
        return;
    }

    let prompt_id = prompt.prompt_id;
    let raw = std::mem::take(&mut prompt.pin_edit.text);
    // Entering the PIN takes over a background Auto Unlock ceremony: from here on its outcome is
    // the user's and is reported on the lock screen.
    if let Some(attempt) = state.passkey_attempt.as_mut() {
        attempt.user_initiated = true;
    }
    prompt.pin_edit.replace_text(String::new());
    let pin = secret_string(raw);

    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::SubmitCtapPin {
            prompt_id,
            pin: Some(pin),
        }));
        // Transition to TouchKey prompt while the hardware key awaits physical presence.
        state.desktop.ctap_prompt = Some(CtapPromptState::new_touch(prompt_id, rp_id));
    } else {
        state.desktop.ctap_prompt = Some(CtapPromptState::new_touch(prompt_id, rp_id));
    }
    tx.announce("PIN submitted; touch your security key", LiveRegion::Polite);
}

/// Confirm the selected discoverable account index in `CtapPromptKind::ChooseAccount`.
pub fn submit_selected_account(state: &mut AppState, tx: &mut Tx) {
    let Some(prompt) = state.desktop.ctap_prompt.take() else {
        return;
    };
    let index = prompt.selected_account_index;
    if let Some(attempt) = state.passkey_attempt.as_mut() {
        attempt.user_initiated = true;
    }
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::SelectCtapAccount {
            prompt_id: prompt.prompt_id,
            index: Some(index),
        }));
    }
    tx.announce("Account selected", LiveRegion::Polite);
}

/// Cancel the active CTAP2 prompt, wipe any entered PIN, and unblock the worker thread.
pub fn cancel_prompt(state: &mut AppState, tx: &mut Tx) {
    let Some(mut prompt) = state.desktop.ctap_prompt.take() else {
        return;
    };
    prompt.clear_pin();
    let prompt_id = prompt.prompt_id;
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::CancelCtapPrompt {
            prompt_id,
        }));
    }
    let now = state.clock;
    // The ceremony now ends on its own; its result must not surface a second time.
    let background = state.passkey_attempt.as_mut().map(|attempt| {
        attempt.abandoned = true;
        !attempt.user_initiated
    });
    if let Some(locked) = state.locked_mut() {
        if background != Some(true)
            && matches!(
                locked.view_mode(),
                crate::state::LockScreenMode::Unlocking(crate::state::UnlockMethod::SecurityKey)
            )
        {
            // Dropping out of the security-key ceremony returns to the master password prompt
            // with an explicit, actionable error instead of silently flipping views.
            locked.trigger_reject_shake(
                "Security key unlock was cancelled. Enter your master password or try again.",
                now,
                tx,
            );
        } else {
            locked.clear_unlock_state();
        }
    }
    tx.announce("Security key prompt cancelled", LiveRegion::Polite);
}

/// Mount the FIDO2 CTAP2 hardware security key prompt modal (`"lock/ctap-dialog"`) into `layer`.
pub fn dialog_view(state: &AppState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) {
    let Some(prompt) = &state.desktop.ctap_prompt else {
        return;
    };

    let rp_id = match &prompt.kind {
        CtapPromptKind::TouchKey { rp_id }
        | CtapPromptKind::EnterPin { rp_id, .. }
        | CtapPromptKind::ChooseAccount { rp_id, .. } => rp_id.as_str(),
    };

    let hairline = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    let header_bar = row()
        .key("ctap/header")
        .w_full()
        .px(16.0)
        .py(14.0)
        .gap(10.0)
        .items_center()
        .border_sides([0.0, 0.0, 1.0, 0.0], hairline)
        .child(
            brand::mark_xs(k.dark, 20.0)
                .key("ctap/brand-mark")
                .a11y_hidden(),
        )
        .child(
            col()
                .key("ctap/header-text")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Hardware Security Key")
                        .key("ctap/title")
                        .role("heading")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .truncate(),
                )
                .child(
                    text("FIDO2 CTAP2 Passkey PRF authentication")
                        .key("ctap/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .truncate(),
                ),
        )
        .child(
            IconButton::new(k.glyph.close)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Regular)
                .label("Close")
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| cancel_prompt(s, tx))
                .build(k)
                .key("ctap/close-btn"),
        );

    let rp_row = row()
        .key("ctap/rp-row")
        .w_full()
        .flex_wrap()
        .justify_between()
        .items_center()
        .gap(8.0)
        .child(
            components::status_pill(
                "ctap/rp-badge",
                format!("RP: {rp_id}"),
                Some(&icons::raw::KEY_ROUND),
                PillTone::Muted,
                k,
                ext,
            )
            .max_w_full(),
        )
        .child(
            components::status_pill(
                "ctap/proto-badge",
                "CTAP2 PRF",
                Some(&icons::raw::SHIELD_CHECK),
                PillTone::Accent,
                k,
                ext,
            )
            .max_w_full(),
        );

    let mut body = col()
        .key("ctap/body")
        .w_full()
        .px(16.0)
        .py(14.0)
        .gap(12.0)
        .child(rp_row);

    let footer = match &prompt.kind {
        CtapPromptKind::TouchKey { .. } => {
            let touch_card = components::field_card("ctap/touch-card")
                .gap(10.0)
                .child(
                    col()
                        .key("ctap/touch-content")
                        .w_full()
                        .py(8.0)
                        .items_center()
                        .gap(10.0)
                        .child(
                            el().key("ctap/touch-icon-well")
                                .size(48.0, 48.0)
                                .radius(24.0)
                                .fill(ext.primary_soft)
                                .center()
                                .child(
                                    icons::fingerprint_pattern(24.0, k.c.icon_accent)
                                        .key("ctap/touch-icon")
                                        .a11y_hidden(),
                                ),
                        )
                        .child(
                            text("Touch your security key")
                                .key("ctap/touch-title")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong),
                        )
                        .child(
                            text("Tap the sensor on your connected USB or NFC FIDO2 security key to unlock Arxiph.")
                                .key("ctap/touch-help")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext);

            body = body.child(touch_card);

            row().key("ctap/footer").gap(8.0).items_center().child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Outline)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| cancel_prompt(s, tx))
                    .build(k)
                    .key("ctap/cancel-btn"),
            )
        }
        CtapPromptKind::EnterPin { retries_left, .. } => {
            let pin_border = if k.is_increased_contrast() {
                k.c.border_strong
            } else {
                ext.border_control
            };

            let pin_guidance = if let Some(retries) = *retries_left {
                let low = retries <= 3;
                let callout = if low {
                    Callout::danger()
                } else {
                    Callout::warning()
                };
                callout
                    .title(if low {
                        "Low PIN Attempts Remaining"
                    } else {
                        "Security Key PIN Required"
                    })
                    .description(format!(
                        "Enter your FIDO2 client PIN ({retries} attempt(s) remaining), then touch your security key."
                    ))
                    .role("alert")
                    .build(k)
                    .key("ctap/pin-retries-callout")
            } else {
                text("Enter your FIDO2 security key PIN, then touch your key when prompted.")
                    .key("ctap/pin-help")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
            };

            let pin_input_h = if k.touch_controls() {
                metrics::LOCK_INPUT_H.max(metrics::TOUCH_TARGET_MIN)
            } else {
                metrics::LOCK_INPUT_H
            };
            let mut pin_input = TextInput::new(&prompt.pin_edit)
                .secure()
                .height(pin_input_h)
                .placeholder("Security key PIN")
                .label("Security key PIN")
                .width(None)
                .on_edit_opt(|s: &mut AppState| {
                    s.desktop.ctap_prompt.as_mut().map(|p| &mut p.pin_edit)
                })
                .on_submit(|s: &mut AppState, tx: &mut Tx| submit_pin(s, tx));
            if state.desktop.window_focused {
                pin_input = pin_input.autofocus();
            }
            let pin_input = pin_input
                .build(k)
                .key(CTAP_PIN_INPUT_KEY)
                .fill(ext.surface_muted)
                .border(1.0, pin_border)
                .radius(k.radius.md)
                .w_full();

            let pin_card = components::field_card("ctap/pin-card")
                .title("FIDO2 Client PIN")
                .gap(10.0)
                .child(pin_guidance)
                .child(
                    col()
                        .key("ctap/pin-field")
                        .w_full()
                        .gap(6.0)
                        .child(pin_input),
                )
                .build(k, ext);

            body = body.child(pin_card);

            row()
                .key("ctap/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| cancel_prompt(s, tx))
                        .build(k)
                        .key("ctap/cancel-btn"),
                )
                .child(
                    Button::new("Verify PIN")
                        .variant(ButtonVariant::Contrast)
                        .icon(&icons::raw::KEY_ROUND)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| submit_pin(s, tx))
                        .build(k)
                        .key("ctap/submit-pin-btn")
                        .default_button(),
                )
        }
        CtapPromptKind::ChooseAccount { accounts, .. } => {
            let mut list = col()
                .key("ctap/accounts-list")
                .role("listbox")
                .label("Discoverable passkey accounts")
                .focus_group()
                .w_full()
                .gap(6.0)
                .on_focus_group_move(|s: &mut AppState, mv: FocusGroupMove, _tx: &mut Tx| {
                    if let Some(p) = s.desktop.ctap_prompt.as_mut() {
                        p.selected_account_index = mv.index;
                    }
                });

            let row_min_h = metrics::TOUCH_TARGET_MIN;
            for (idx, account_label) in accounts.iter().enumerate() {
                let selected = idx == prompt.selected_account_index;
                let mut account_row = row()
                    .key(format!("ctap/account/{idx}"))
                    .w_full()
                    .min_h(row_min_h)
                    .px(10.0)
                    .py(8.0)
                    .gap(10.0)
                    .items_center()
                    .radius(k.radius.md)
                    .role("option")
                    .label(account_label.clone())
                    .a11y_selected(selected)
                    .focus_selected(selected)
                    .focusable(true)
                    .press_on_return()
                    .fill(if selected {
                        ext.primary_soft
                    } else {
                        k.c.layer_01
                    })
                    .hover_fill(if selected {
                        ext.primary_soft
                    } else {
                        k.c.hover
                    })
                    .on_press(move |s: &mut AppState| {
                        if let Some(p) = s.desktop.ctap_prompt.as_mut() {
                            p.selected_account_index = idx;
                        }
                    });

                if selected {
                    let accent_border = if k.is_increased_contrast() {
                        k.c.text_accent
                    } else {
                        k.c.bg_accent
                    };
                    let widths = if k.is_increased_contrast() {
                        [1.0, 1.0, 1.0, 2.0]
                    } else {
                        [0.0, 0.0, 0.0, 2.0]
                    };
                    account_row = account_row.border_sides(widths, accent_border);
                } else {
                    account_row = account_row.border(1.0, hairline);
                }

                account_row = account_row
                    .child(components::monogram_avatar(
                        format!("ctap/account/{idx}/avatar"),
                        account_label,
                        AvatarSize::Sm,
                        k,
                        ext,
                    ))
                    .child(
                        text(account_label.as_str())
                            .key("label")
                            .font(k.ty.ui_medium)
                            .color(k.c.text_strong)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    );

                if selected {
                    account_row = account_row.child(
                        icons::check(k.text_size(14.0), k.c.icon_accent)
                            .key("selected-icon")
                            .a11y_hidden(),
                    );
                }

                list = list.child(account_row);
            }

            let accounts_card = components::field_card("ctap/accounts-card")
                .title("Discoverable Accounts")
                .gap(10.0)
                .child(
                    text("Multiple discoverable passkeys were found on this security key. Choose the account to unlock:")
                        .key("ctap/accounts-help")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(list)
                .build(k, ext);

            body = body.child(accounts_card);

            row()
                .key("ctap/footer")
                .gap(8.0)
                .items_center()
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::Outline)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| cancel_prompt(s, tx))
                        .build(k)
                        .key("ctap/cancel-btn"),
                )
                .child(
                    Button::new("Continue")
                        .variant(ButtonVariant::Contrast)
                        .icon(&icons::raw::LOCK_OPEN)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| submit_selected_account(s, tx))
                        .build(k)
                        .key("ctap/select-account-btn")
                        .default_button(),
                )
        }
    };

    Dialog::new("lock/ctap-dialog", "Hardware Security Key")
        .content_key("lock/ctap-dialog")
        .description("FIDO2 CTAP2 Passkey PRF authentication.")
        .open(true)
        .header(false)
        .width(460.0)
        .fit()
        .body_padded(false)
        .body_scrollable(true)
        .child(header_bar)
        .child(body)
        .footer(footer)
        .on_close_tx(|s: &mut AppState, tx: &mut Tx| cancel_prompt(s, tx))
        .build(k, layer);
}

#[cfg(test)]
mod tests {
    use arxiph_store::StoreError;
    use privatebase::error_codes;

    use super::format_passkey_unlock_error;

    #[test]
    fn maps_e2006_and_passkey_app_lock_errors_to_passkey_failures() {
        let e2006 = StoreError::PrivateBase {
            code: error_codes::PASSKEY_PRF_MISMATCH,
            message: "all-zero PRF output".to_owned(),
        };
        let msg = format_passkey_unlock_error(&e2006);
        assert!(msg.contains("Passkey unlock failed"), "msg={msg}");
        assert!(msg.contains("E2006"), "msg={msg}");
        assert!(msg.contains("PRF"), "msg={msg}");

        let e2007 = StoreError::PrivateBase {
            code: error_codes::PASSKEY_SOLE_FACTOR_FORBIDDEN,
            message: "sole factor".to_owned(),
        };
        let sole_msg = format_passkey_unlock_error(&e2007);
        assert!(sole_msg.contains("Passkey"), "sole_msg={sole_msg}");
        assert!(sole_msg.contains("E2007"), "sole_msg={sole_msg}");
    }
}
