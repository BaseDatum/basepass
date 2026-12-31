// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owned desktop shell, security, tray, shortcut, Quick Access, IPC approval, and live CTAP2
//! prompt state for `cipharx-app` (BP-28 / Seam W3-S4), plus deterministic headless scenes.

use std::fmt;
use std::time::Duration;

use cipharx_crypto::SecretString;
use cipharx_crypto::secret::REDACTED;
use cipharx_ipc::PairingCode;
use rune::{TextEdit, Tx};
use rune_kit_core::ShortcutRecorderState;
use uuid::Uuid;

use crate::desktop;
use crate::state::{
    AppState, LockedState, SceneEntry, ThemeOverride, VaultSession, demo_vault_state,
};

/// Default auto-lock idle threshold (5 minutes).
pub const DEFAULT_AUTO_LOCK_IDLE_SECS: u64 = 300;

/// Default Quick Access global shortcut accelerator string (Rune `App::global_shortcut_named`).
pub const DEFAULT_QUICK_ACCESS_SHORTCUT: &str = "CmdOrCtrl+Shift+Space";
/// Stable desktop identifier for the Quick Access global shortcut.
pub const QUICK_ACCESS_SHORTCUT_ID: &str = "com.cipharx.quick-access";

/// Default global Lock Vault shortcut accelerator string.
pub const DEFAULT_LOCK_SHORTCUT: &str = "CmdOrCtrl+Shift+L";
/// Stable desktop identifier for the Lock Vault global shortcut.
pub const LOCK_SHORTCUT_ID: &str = "com.cipharx.lock-vault";

/// Screen-capture protection capability reported honestly per OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureProtectionSupport {
    /// macOS (`NSWindowSharingNone`) and Windows (`WDA_EXCLUDEFROMCAPTURE`).
    Supported,
    /// Linux X11/Wayland (no portable compositor-enforced capture exclusion).
    UnsupportedLinux,
}

impl CaptureProtectionSupport {
    /// Detect screen-capture protection capability for the current compilation target.
    #[must_use]
    pub const fn current_platform() -> Self {
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "android"))]
        {
            Self::Supported
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "android")))]
        {
            Self::UnsupportedLinux
        }
    }

    /// Short plain-text badge label describing OS capture-protection support.
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Supported => "OS Supported",
            Self::UnsupportedLinux => "Unavailable on Linux",
        }
    }

    /// Honest platform explanation rendered in the Desktop Security settings dialog.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::Supported => {
                "Enforced via native window flags (macOS NSWindowSharingNone / Windows WDA_EXCLUDEFROMCAPTURE)."
            }
            Self::UnsupportedLinux => {
                "Linux X11 and Wayland compositors do not provide a portable window capture-exclusion API; screen sharing may capture this window."
            }
        }
    }
}

/// Auto-lock & screen-capture configuration for the desktop app.
///
/// Note: Derives `PartialEq` (not `Eq`) because `last_idle_poll_at` is `f64`.
#[derive(Debug, Clone, PartialEq)]
pub struct DesktopSecurityState {
    pub auto_lock_enabled: bool,
    pub auto_lock_idle_secs: u64,
    pub lock_on_sleep: bool,
    pub lock_on_screen_lock: bool,
    pub exclude_from_capture: bool,
    pub capture_support: CaptureProtectionSupport,
    pub settings_modal_open: bool,
    pub last_idle_poll_at: f64,
}

/// Default screen-capture protection policy: enabled in release builds on platforms that support
/// window capture exclusion, and off by default in debug builds so developers can screenshot UI
/// issues without toggling it manually.
#[must_use]
pub const fn default_exclude_from_capture(support: CaptureProtectionSupport) -> bool {
    !cfg!(debug_assertions) && matches!(support, CaptureProtectionSupport::Supported)
}

impl Default for DesktopSecurityState {
    fn default() -> Self {
        let capture_support = CaptureProtectionSupport::current_platform();
        Self {
            auto_lock_enabled: true,
            auto_lock_idle_secs: DEFAULT_AUTO_LOCK_IDLE_SECS,
            lock_on_sleep: true,
            lock_on_screen_lock: true,
            exclude_from_capture: default_exclude_from_capture(capture_support),
            capture_support,
            settings_modal_open: false,
            last_idle_poll_at: 0.0,
        }
    }
}

impl DesktopSecurityState {
    /// Configured system-idle auto-lock threshold as a [`Duration`].
    #[must_use]
    pub const fn idle_threshold(&self) -> Duration {
        Duration::from_secs(self.auto_lock_idle_secs)
    }

    /// Returns `true` when `event` should trigger an immediate zeroizing vault lock under the
    /// current desktop security policy.
    #[must_use]
    pub const fn should_lock_on_power(&self, event: rune::PowerEvent) -> bool {
        match event {
            rune::PowerEvent::WillSleep => self.lock_on_sleep,
            rune::PowerEvent::ScreenLocked | rune::PowerEvent::SessionInactive => {
                self.lock_on_screen_lock
            }
            _ => false,
        }
    }
}

/// Active concealed clipboard countdown toast state (paired with `Tx::copy_secret`).
#[derive(Debug, Clone, PartialEq)]
pub struct ClipboardCountdownState {
    pub label: String,
    pub started_at: f64,
    pub expires_at: f64,
    pub total_secs: u64,
}

impl ClipboardCountdownState {
    /// Create a fresh countdown state starting at logical clock `now`.
    #[must_use]
    pub fn new(label: impl Into<String>, now: f64, total_secs: u64) -> Self {
        let clamped = total_secs.max(1);
        Self {
            label: label.into(),
            started_at: now,
            expires_at: now + (clamped as f64),
            total_secs: clamped,
        }
    }

    /// Whole seconds remaining until clipboard auto-clear (`0` when expired).
    #[must_use]
    pub fn remaining_secs(&self, now: f64) -> u64 {
        let rem = (self.expires_at - now).max(0.0);
        if rem <= 0.0 { 0 } else { rem.ceil() as u64 }
    }

    /// Remaining fraction in `0.0..=1.0` for rendering the countdown progress bar.
    #[must_use]
    pub fn progress(&self, now: f64) -> f32 {
        let total = (self.expires_at - self.started_at).max(1.0);
        ((self.expires_at - now) / total).clamp(0.0, 1.0) as f32
    }

    /// Returns `true` once `now` has reached or passed `expires_at`.
    #[must_use]
    pub fn is_expired(&self, now: f64) -> bool {
        now >= self.expires_at
    }
}

/// Shortcut configuration backed by Rune's `ShortcutRecorderState`.
#[derive(Debug, Clone)]
pub struct ShortcutConfigState {
    pub quick_access_accelerator: String,
    pub lock_accelerator: String,
    pub quick_access_recorder: ShortcutRecorderState,
    pub lock_recorder: ShortcutRecorderState,
}

impl Default for ShortcutConfigState {
    fn default() -> Self {
        let quick_parsed =
            desktop::shortcuts::parse_accelerator(DEFAULT_QUICK_ACCESS_SHORTCUT).ok();
        let lock_parsed = desktop::shortcuts::parse_accelerator(DEFAULT_LOCK_SHORTCUT).ok();
        Self {
            quick_access_accelerator: DEFAULT_QUICK_ACCESS_SHORTCUT.to_owned(),
            lock_accelerator: DEFAULT_LOCK_SHORTCUT.to_owned(),
            quick_access_recorder: ShortcutRecorderState::new(quick_parsed),
            lock_recorder: ShortcutRecorderState::new(lock_parsed),
        }
    }
}

/// Floating Quick Access overlay state (`"quick-access/overlay"`).
pub struct QuickAccessState {
    pub open: bool,
    pub query_edit: TextEdit,
    pub selected_index: usize,
    pub matched_indices: Vec<usize>,
}

impl Default for QuickAccessState {
    fn default() -> Self {
        Self {
            open: false,
            query_edit: TextEdit::new(String::new()),
            selected_index: 0,
            matched_indices: Vec::new(),
        }
    }
}

impl QuickAccessState {
    /// Wipe query buffer, reset selection, and close the Quick Access overlay.
    pub fn clear_and_close(&mut self) {
        self.open = false;
        self.query_edit.replace_text(String::new());
        self.selected_index = 0;
        self.matched_indices.clear();
    }
}

impl Drop for QuickAccessState {
    fn drop(&mut self) {
        self.clear_and_close();
    }
}

impl fmt::Debug for QuickAccessState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuickAccessState")
            .field("open", &self.open)
            .field("query_len", &self.query_edit.text.len())
            .field("selected_index", &self.selected_index)
            .field("matched_len", &self.matched_indices.len())
            .finish()
    }
}

/// Pending local IPC pairing or secret-access approval request from CLI / browser / MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcApprovalPrompt {
    pub request_id: Uuid,
    pub client_label: String,
    pub action_summary: String,
    /// 6-digit SAS code (`"NNN-NNN"`) during X-Wing pairing.
    pub sas_code: Option<String>,
    /// Prominent cloud-model warning banner when an AI agent backed by a remote/cloud LLM requests disclosure.
    pub cloud_warning: Option<String>,
}

impl IpcApprovalPrompt {
    /// Construct an X-Wing pairing approval prompt carrying a verified 6-digit SAS [`PairingCode`].
    #[must_use]
    pub fn for_pairing(
        request_id: Uuid,
        client_label: impl Into<String>,
        code: PairingCode,
    ) -> Self {
        Self {
            request_id,
            client_label: client_label.into(),
            action_summary: "Pair local client over post-quantum X-Wing (X25519 + ML-KEM-768)"
                .to_owned(),
            sas_code: Some(code.formatted()),
            cloud_warning: None,
        }
    }

    /// Construct an interactive secret-access approval prompt for an already-paired IPC client.
    #[must_use]
    pub fn for_secret_access(
        request_id: Uuid,
        client_label: impl Into<String>,
        action_summary: impl Into<String>,
    ) -> Self {
        Self {
            request_id,
            client_label: client_label.into(),
            action_summary: action_summary.into(),
            sas_code: None,
            cloud_warning: None,
        }
    }

    /// Construct a single-field AI agent disclosure approval prompt carrying seat, reason, and
    /// optional cloud-model warning banner.
    #[must_use]
    pub fn for_agent_disclosure(
        request_id: Uuid,
        client_label: impl Into<String>,
        action_summary: impl Into<String>,
        cloud_warning: Option<String>,
    ) -> Self {
        Self {
            request_id,
            client_label: client_label.into(),
            action_summary: action_summary.into(),
            sas_code: None,
            cloud_warning,
        }
    }
}

/// Active FIDO2 CTAP2 hardware security key prompt displayed on the lock screen during
/// live `trigger_passkey_unlock` (`privatebase_native::ctap::CtapUserInteraction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtapPromptKind {
    /// Waiting for physical touch on the USB/NFC security key.
    TouchKey { rp_id: String },
    /// Security key requires FIDO2 client PIN (`retries_left` from `get_pin_retries`).
    EnterPin {
        rp_id: String,
        retries_left: Option<u32>,
    },
    /// Multiple discoverable accounts found on key; user picks one index.
    ChooseAccount {
        rp_id: String,
        accounts: Vec<String>,
    },
}

/// Owned UI state for an active CTAP2 hardware security key prompt on the lock screen.
pub struct CtapPromptState {
    pub prompt_id: Uuid,
    pub kind: CtapPromptKind,
    /// Secure PIN input buffer (`TextEdit::new("").secure()`; volatile-wiped on drop/close).
    pub pin_edit: TextEdit,
    pub selected_account_index: usize,
}

impl CtapPromptState {
    /// Construct a touch-key prompt state.
    #[must_use]
    pub fn new_touch(prompt_id: Uuid, rp_id: impl Into<String>) -> Self {
        Self {
            prompt_id,
            kind: CtapPromptKind::TouchKey {
                rp_id: rp_id.into(),
            },
            pin_edit: TextEdit::new(String::new()).secure(),
            selected_account_index: 0,
        }
    }

    /// Construct a FIDO2 PIN entry prompt state.
    #[must_use]
    pub fn new_pin(prompt_id: Uuid, rp_id: impl Into<String>, retries_left: Option<u32>) -> Self {
        Self {
            prompt_id,
            kind: CtapPromptKind::EnterPin {
                rp_id: rp_id.into(),
                retries_left,
            },
            pin_edit: TextEdit::new(String::new()).secure(),
            selected_account_index: 0,
        }
    }

    /// Construct a discoverable account selection prompt state.
    #[must_use]
    pub fn new_choose_account(
        prompt_id: Uuid,
        rp_id: impl Into<String>,
        accounts: Vec<String>,
    ) -> Self {
        Self {
            prompt_id,
            kind: CtapPromptKind::ChooseAccount {
                rp_id: rp_id.into(),
                accounts,
            },
            pin_edit: TextEdit::new(String::new()).secure(),
            selected_account_index: 0,
        }
    }

    /// Wipe any entered PIN bytes immediately.
    pub fn clear_pin(&mut self) {
        self.pin_edit.replace_text(String::new());
    }
}

impl Drop for CtapPromptState {
    fn drop(&mut self) {
        self.clear_pin();
    }
}

impl fmt::Debug for CtapPromptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtapPromptState")
            .field("prompt_id", &self.prompt_id)
            .field("kind", &self.kind)
            .field("pin_edit", &REDACTED)
            .field("selected_account_index", &self.selected_account_index)
            .finish()
    }
}

/// Owned UI & runtime state for the Local HTTP MCP server card (`Settings -> Security`).
pub struct McpServerUiState {
    pub enabled: bool,
    pub running: bool,
    pub host_edit: TextEdit,
    pub port_edit: TextEdit,
    pub bound_addr: Option<String>,
    pub endpoint_url: Option<String>,
    pub last_error: Option<String>,
    pub bearer_token: Option<SecretString>,
    pub masked_token: String,
}

impl Default for McpServerUiState {
    fn default() -> Self {
        Self {
            enabled: false,
            running: false,
            host_edit: TextEdit::new(crate::desktop::mcp_server::DEFAULT_MCP_HTTP_HOST.to_owned()),
            port_edit: TextEdit::new(crate::desktop::mcp_server::DEFAULT_MCP_HTTP_PORT.to_string()),
            bound_addr: None,
            endpoint_url: None,
            last_error: None,
            bearer_token: None,
            masked_token: "Not generated".to_owned(),
        }
    }
}

impl McpServerUiState {
    /// Clear in-memory bearer token and runtime status when the vault locks.
    pub fn on_vault_locked(&mut self) {
        self.running = false;
        self.bound_addr = None;
        self.endpoint_url = None;
        self.bearer_token = None;
    }

    /// Current effective endpoint URL (live bound address if running, else configured preview).
    #[must_use]
    pub fn display_endpoint_url(&self) -> String {
        if let Some(url) = &self.endpoint_url {
            return url.clone();
        }
        let host = self.host_edit.text.trim();
        let port = self.port_edit.text.trim();
        if host.contains(':') && !host.starts_with('[') {
            format!("http://[{host}]:{port}/mcp")
        } else {
            format!("http://{host}:{port}/mcp")
        }
    }
}

impl Drop for McpServerUiState {
    fn drop(&mut self) {
        self.bearer_token = None;
    }
}

impl fmt::Debug for McpServerUiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServerUiState")
            .field("enabled", &self.enabled)
            .field("running", &self.running)
            .field("host", &self.host_edit.text)
            .field("port", &self.port_edit.text)
            .field("bound_addr", &self.bound_addr)
            .field("endpoint_url", &self.endpoint_url)
            .field("last_error", &self.last_error)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

/// Aggregated desktop shell, security, tray, shortcut, Quick Access, IPC, MCP, and CTAP state on `AppState`.
pub struct DesktopState {
    pub security: DesktopSecurityState,
    pub clipboard_countdown: Option<ClipboardCountdownState>,
    pub shortcuts: ShortcutConfigState,
    pub quick_access: QuickAccessState,
    pub pending_ipc_approval: Option<IpcApprovalPrompt>,
    pub ctap_prompt: Option<CtapPromptState>,
    pub tray_host_shown: Option<bool>,
    pub window_visible: bool,
    pub window_minimized: bool,
    pub keep_running_in_tray: bool,
    pub ipc_listening: bool,
    pub ssh_agent_listening: bool,
    pub ssh_agent_endpoint: Option<String>,
    pub mcp_server: McpServerUiState,
}

impl Default for DesktopState {
    fn default() -> Self {
        Self {
            security: DesktopSecurityState::default(),
            clipboard_countdown: None,
            shortcuts: ShortcutConfigState::default(),
            quick_access: QuickAccessState::default(),
            pending_ipc_approval: None,
            ctap_prompt: None,
            tray_host_shown: None,
            window_visible: true,
            window_minimized: false,
            keep_running_in_tray: true,
            ipc_listening: false,
            ssh_agent_listening: false,
            ssh_agent_endpoint: None,
            mcp_server: McpServerUiState::default(),
        }
    }
}

impl DesktopState {
    /// Clean transient unlocked-session desktop overlays and armed clipboard countdowns on lock.
    pub fn on_vault_locked(&mut self, tx: &mut Tx) {
        self.quick_access.clear_and_close();
        self.security.settings_modal_open = false;
        self.clipboard_countdown = None;
        self.mcp_server.on_vault_locked();
        if self
            .pending_ipc_approval
            .as_ref()
            .is_some_and(|prompt| prompt.sas_code.is_none())
        {
            self.pending_ipc_approval = None;
        }
        desktop::security::cancel_desktop_wakes(tx);
    }

    /// Returns `true` when closing the main window should hide/keep running instead of exiting.
    ///
    /// On Linux, avoids stranding the user when no StatusNotifierItem tray host is present
    /// (`tray_host_shown != Some(true)`).
    #[must_use]
    pub const fn should_keep_running_in_tray(&self) -> bool {
        self.keep_running_in_tray && matches!(self.tray_host_shown, Some(true))
    }
}

impl fmt::Debug for DesktopState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopState")
            .field("security", &self.security)
            .field("clipboard_countdown", &self.clipboard_countdown)
            .field("shortcuts", &self.shortcuts)
            .field("quick_access", &self.quick_access)
            .field("pending_ipc_approval", &self.pending_ipc_approval)
            .field("ctap_prompt", &self.ctap_prompt)
            .field("tray_host_shown", &self.tray_host_shown)
            .field("window_visible", &self.window_visible)
            .field("window_minimized", &self.window_minimized)
            .field("keep_running_in_tray", &self.keep_running_in_tray)
            .field("ipc_listening", &self.ipc_listening)
            .field("ssh_agent_listening", &self.ssh_agent_listening)
            .field("ssh_agent_endpoint", &self.ssh_agent_endpoint)
            .field("mcp_server", &self.mcp_server)
            .finish()
    }
}

/// Off-UI-thread desktop commands (IPC approvals, Local MCP server, & CTAP user interaction replies).
pub enum DesktopCommand {
    StartIpcServer,
    StopIpcServer,
    StartSshAgent,
    StopSshAgent,
    StartMcpServer {
        host: String,
        port: u16,
    },
    StopMcpServer,
    EnsureMcpToken,
    RotateMcpToken,
    RespondIpcApproval {
        request_id: Uuid,
        approved: bool,
    },
    SubmitCtapPin {
        prompt_id: Uuid,
        pin: Option<SecretString>,
    },
    SelectCtapAccount {
        prompt_id: Uuid,
        index: Option<usize>,
    },
    CancelCtapPrompt {
        prompt_id: Uuid,
    },
}

impl fmt::Debug for DesktopCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartIpcServer => f.write_str("StartIpcServer"),
            Self::StopIpcServer => f.write_str("StopIpcServer"),
            Self::StartSshAgent => f.write_str("StartSshAgent"),
            Self::StopSshAgent => f.write_str("StopSshAgent"),
            Self::StartMcpServer { host, port } => f
                .debug_struct("StartMcpServer")
                .field("host", host)
                .field("port", port)
                .finish(),
            Self::StopMcpServer => f.write_str("StopMcpServer"),
            Self::EnsureMcpToken => f.write_str("EnsureMcpToken"),
            Self::RotateMcpToken => f.write_str("RotateMcpToken"),
            Self::RespondIpcApproval {
                request_id,
                approved,
            } => f
                .debug_struct("RespondIpcApproval")
                .field("request_id", request_id)
                .field("approved", approved)
                .finish(),
            Self::SubmitCtapPin { prompt_id, pin } => f
                .debug_struct("SubmitCtapPin")
                .field("prompt_id", prompt_id)
                .field("pin", &pin.as_ref().map(|_| REDACTED))
                .finish(),
            Self::SelectCtapAccount { prompt_id, index } => f
                .debug_struct("SelectCtapAccount")
                .field("prompt_id", prompt_id)
                .field("index", index)
                .finish(),
            Self::CancelCtapPrompt { prompt_id } => f
                .debug_struct("CancelCtapPrompt")
                .field("prompt_id", prompt_id)
                .finish(),
        }
    }
}

/// Action emitted by the native system tray menu or icon activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayActionKind {
    ToggleWindow,
    ShowWindow,
    HideWindow,
    OpenQuickAccess,
    LockVault,
    Quit,
}

/// Events emitted by the IPC server, Local MCP server, tray, or CTAP worker to the UI thread.
#[allow(clippy::large_enum_variant)]
pub enum DesktopEvent {
    IpcServerStatus {
        listening: bool,
        detail: Option<String>,
    },
    IpcApprovalRequested(IpcApprovalPrompt),
    IpcApprovalCleared {
        request_id: Uuid,
    },
    IpcClipboardCopy {
        label: String,
        value: SecretString,
        concealed: bool,
        clear_after_secs: u64,
    },
    SshAgentStatus {
        listening: bool,
        endpoint_display: Option<String>,
        detail: Option<String>,
    },
    McpServerStatus {
        running: bool,
        bound_addr: Option<String>,
        endpoint_url: Option<String>,
        last_error: Option<String>,
    },
    McpTokenReady {
        token: SecretString,
        masked: String,
    },
    CtapPromptUpdated(Option<CtapPromptState>),
    TrayHostChanged {
        shown: bool,
    },
    TrayAction(TrayActionKind),
}

impl fmt::Debug for DesktopEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IpcServerStatus { listening, detail } => f
                .debug_struct("IpcServerStatus")
                .field("listening", listening)
                .field("detail", detail)
                .finish(),
            Self::IpcApprovalRequested(prompt) => {
                f.debug_tuple("IpcApprovalRequested").field(prompt).finish()
            }
            Self::IpcApprovalCleared { request_id } => f
                .debug_struct("IpcApprovalCleared")
                .field("request_id", request_id)
                .finish(),
            Self::IpcClipboardCopy {
                label,
                value: _,
                concealed,
                clear_after_secs,
            } => f
                .debug_struct("IpcClipboardCopy")
                .field("label", label)
                .field("value", &REDACTED)
                .field("concealed", concealed)
                .field("clear_after_secs", clear_after_secs)
                .finish(),
            Self::SshAgentStatus {
                listening,
                endpoint_display,
                detail,
            } => f
                .debug_struct("SshAgentStatus")
                .field("listening", listening)
                .field("endpoint_display", endpoint_display)
                .field("detail", detail)
                .finish(),
            Self::McpServerStatus {
                running,
                bound_addr,
                endpoint_url,
                last_error,
            } => f
                .debug_struct("McpServerStatus")
                .field("running", running)
                .field("bound_addr", bound_addr)
                .field("endpoint_url", endpoint_url)
                .field("last_error", last_error)
                .finish(),
            Self::McpTokenReady { token: _, masked } => f
                .debug_struct("McpTokenReady")
                .field("token", &REDACTED)
                .field("masked", masked)
                .finish(),
            Self::CtapPromptUpdated(prompt) => {
                f.debug_tuple("CtapPromptUpdated").field(prompt).finish()
            }
            Self::TrayHostChanged { shown } => f
                .debug_struct("TrayHostChanged")
                .field("shown", shown)
                .finish(),
            Self::TrayAction(action) => f.debug_tuple("TrayAction").field(action).finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// Named Headless Rune Scenes (Contract Section 9.2)
// ---------------------------------------------------------------------------

/// Named desktop scenes appended to `state::SCENES` by the integrator.
pub const DESKTOP_SCENES: &[SceneEntry] = &[
    ("desktop-quick-access", scene_desktop_quick_access),
    ("desktop-security", scene_desktop_security),
    ("desktop-ctap-prompt", scene_desktop_ctap_prompt),
    ("desktop-ipc-approval", scene_desktop_ipc_approval),
    ("settings-local-mcp", scene_settings_local_mcp),
    ("settings-local-mcp-error", scene_settings_local_mcp_error),
    ("sync-invite-qr", scene_sync_invite_qr),
];

/// Scene `desktop-quick-access`: Unlocked dark workspace with the floating Quick Access overlay
/// open, populated with filtered search results and highlighted keyboard selection.
pub fn scene_desktop_quick_access(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let unlocked = demo_vault_state("Personal Vault");
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    state.desktop = DesktopState::default();
    state.desktop.ipc_listening = true;
    state.desktop.quick_access.open = true;
    state
        .desktop
        .quick_access
        .query_edit
        .replace_text("prod".to_owned());
    desktop::quick_access::recompute_matches(state);
    state.desktop.quick_access.selected_index = 0;
}

/// Scene `desktop-security`: Unlocked dark workspace with the Desktop Security & Shortcuts modal
/// open and an active concealed clipboard countdown toast visible.
pub fn scene_desktop_security(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.desktop = DesktopState::default();
    state.desktop.ipc_listening = true;
    state.desktop.tray_host_shown = Some(true);
    state.desktop.security.settings_modal_open = true;
    state.desktop.clipboard_countdown = Some(ClipboardCountdownState {
        label: "GitHub Enterprise password".to_owned(),
        started_at: -8.0,
        expires_at: 22.0,
        total_secs: 30,
    });
}

/// Scene `desktop-ctap-prompt`: Locked Faience Eclipse screen with the FIDO2 CTAP2 hardware
/// security key prompt modal open (`EnterPin` + touch instructions).
pub fn scene_desktop_ctap_prompt(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut locked = LockedState::default();
    locked.unlocking = true;
    state.session = VaultSession::Locked(locked);
    state.desktop = DesktopState::default();
    state.desktop.ctap_prompt = Some(CtapPromptState::new_pin(
        Uuid::from_bytes([0xd1; 16]),
        "cipharx.com",
        Some(6),
    ));
}

/// Scene `desktop-ipc-approval`: Unlocked dark workspace with an incoming X-Wing IPC pairing
/// approval dialog showing client label, requested action, and 6-digit SAS code.
pub fn scene_desktop_ipc_approval(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.desktop = DesktopState::default();
    state.desktop.ipc_listening = true;
    state.desktop.pending_ipc_approval = Some(IpcApprovalPrompt {
        request_id: Uuid::from_bytes([0xe2; 16]),
        client_label: "cx CLI (macOS)".to_owned(),
        action_summary: "Pair local client over post-quantum X-Wing (X25519 + ML-KEM-768)"
            .to_owned(),
        sas_code: Some("482-917".to_owned()),
        cloud_warning: None,
    });
}

/// Scene `settings-local-mcp`: Unlocked Settings -> Security showing the Local MCP Server card
/// running on loopback `127.0.0.1:7460` with a masked bearer token and client config actions.
pub fn scene_settings_local_mcp(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let unlocked = demo_vault_state("Personal Vault");
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    state.select_nav(crate::state::NavSection::Settings);
    state.set_settings_section(crate::state::SettingsSection::Agents);
    state.desktop = DesktopState::default();
    state.desktop.mcp_server.enabled = true;
    state.desktop.mcp_server.running = true;
    state.desktop.mcp_server.bound_addr = Some("127.0.0.1:7460".to_owned());
    state.desktop.mcp_server.endpoint_url = Some("http://127.0.0.1:7460/mcp".to_owned());
    state.desktop.mcp_server.last_error = None;
    state.desktop.mcp_server.bearer_token = Some(cipharx_crypto::secret::secret_string(
        "pbseat_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
    ));
    state.desktop.mcp_server.masked_token = "pbseat_••••••••••••AAAA".to_owned();
}

/// Scene `settings-local-mcp-error`: Unlocked Settings -> Security showing an inline non-loopback
/// / port-in-use error callout on the Local MCP Server card.
pub fn scene_settings_local_mcp_error(state: &mut AppState) {
    scene_settings_local_mcp(state);
    state.desktop.mcp_server.enabled = false;
    state.desktop.mcp_server.running = false;
    state.desktop.mcp_server.bound_addr = None;
    state.desktop.mcp_server.endpoint_url = None;
    state
        .desktop
        .mcp_server
        .host_edit
        .replace_text("0.0.0.0".to_owned());
    state.desktop.mcp_server.last_error = Some(
        "Address '0.0.0.0' is not loopback. Only 127.0.0.1, ::1, or localhost is allowed."
            .to_owned(),
    );
}

/// Scene `sync-invite-qr`: Unlocked Settings -> Sync & Devices showing a post-quantum multi-frame
/// scannable device invite QR well with frame controls and copy action.
pub fn scene_sync_invite_qr(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    // Realistic ~4.8 KB post-quantum invite length (ML-DSA-65 + X-Wing payload) demonstrating
    // multi-frame scannable QR framing.
    let synthetic_pq_invite = "pqv2-".to_owned() + &"A1B2C3D4E5F6G7H8".repeat(300);
    unlocked.pending_device_invite =
        Some(cipharx_crypto::secret::secret_string(synthetic_pq_invite));
    unlocked.pending_device_invite_frame = 0;
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    state.select_nav(crate::state::NavSection::Settings);
    state.set_settings_section(crate::state::SettingsSection::SyncAndDevices);
    state.desktop = DesktopState::default();
}
