// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Owned desktop shell, security, tray, shortcut, Quick Access, IPC approval, and live CTAP2
//! prompt state for `arxiph-app` (BP-28 / Seam W3-S4), plus deterministic headless scenes.

use std::fmt;
use std::time::Duration;

use arxiph_crypto::SecretString;
use arxiph_crypto::secret::REDACTED;
use arxiph_ipc::PairingCode;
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
pub const QUICK_ACCESS_SHORTCUT_ID: &str = "com.arxiph.quick-access";

/// Default global Lock Vault shortcut accelerator string.
pub const DEFAULT_LOCK_SHORTCUT: &str = "CmdOrCtrl+Shift+L";
/// Stable desktop identifier for the Lock Vault global shortcut.
pub const LOCK_SHORTCUT_ID: &str = "com.arxiph.lock-vault";

/// Screen-capture protection capability reported honestly per OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureProtectionSupport {
    /// macOS (`NSWindowSharingNone`) and Windows (`WDA_EXCLUDEFROMCAPTURE`).
    Supported,
    /// iOS (`PrivacyShieldOverlay` blurs app switcher snapshots and screen recording/capture).
    IosPrivacyShield,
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
        #[cfg(target_os = "ios")]
        {
            Self::IosPrivacyShield
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "windows",
            target_os = "android",
            target_os = "ios"
        )))]
        {
            Self::UnsupportedLinux
        }
    }

    /// Short plain-text badge label describing OS capture-protection support.
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Supported => "OS Supported",
            Self::IosPrivacyShield => "Privacy Shield Active",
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
            Self::IosPrivacyShield => {
                "iOS enforces app-switcher and screen-recording protection automatically via Arxiph's native Privacy Shield overlay."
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
    /// Owner opted in to the synchronizable platform recovery key store (iCloud Keychain /
    /// OS platform key). Off by default.
    pub recovery_platform_key_opt_in: bool,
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
            recovery_platform_key_opt_in: false,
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
    /// Authenticated requester identity bound to this prompt (`client:<uuid>`, `pairing:<uuid>`,
    /// or `ssh:pid:<pid>`).
    pub requester_id: String,
    pub client_label: String,
    pub action_summary: String,
    /// 6-digit SAS code (`"NNN-NNN"`) during X-Wing pairing.
    pub sas_code: Option<String>,
    /// WebAuthn ceremony prompt that offers fresh master-password verification (`UV = 1`)
    /// in addition to a click-only User Presence approval.
    pub offers_user_verification: bool,
}

impl IpcApprovalPrompt {
    /// Construct an X-Wing pairing approval prompt carrying a verified 6-digit SAS [`PairingCode`].
    #[must_use]
    pub fn for_pairing(
        request_id: Uuid,
        requester_id: impl Into<String>,
        client_label: impl Into<String>,
        code: PairingCode,
    ) -> Self {
        Self {
            request_id,
            requester_id: requester_id.into(),
            client_label: client_label.into(),
            action_summary: "Pair local client over post-quantum X-Wing (X25519 + ML-KEM-768)"
                .to_owned(),
            sas_code: Some(code.formatted()),
            offers_user_verification: false,
        }
    }

    /// Construct an interactive secret-access approval prompt for an already-paired IPC client.
    #[must_use]
    pub fn for_secret_access(
        request_id: Uuid,
        requester_id: impl Into<String>,
        client_label: impl Into<String>,
        action_summary: impl Into<String>,
    ) -> Self {
        Self {
            request_id,
            requester_id: requester_id.into(),
            client_label: client_label.into(),
            action_summary: action_summary.into(),
            sas_code: None,
            offers_user_verification: false,
        }
    }

    /// Offer fresh master-password user verification on this prompt (WebAuthn ceremonies).
    #[must_use]
    pub const fn with_user_verification(mut self) -> Self {
        self.offers_user_verification = true;
        self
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

/// Active sub-view inside `Settings › Agents` so MCP, Proxy & Endpoints, and Connect Tools
/// each fit cleanly above the fold on desktop, tablet, and phone viewports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentsSubTab {
    #[default]
    LocalMcp,
    ProxyAndEndpoints,
    ConnectTools,
}

/// UI state for the local outbound HTTP(S) proxy (`Settings › Agents`).
pub struct OutboundProxyUiState {
    pub enabled: bool,
    pub running: bool,
    pub host_edit: TextEdit,
    pub port_edit: TextEdit,
    pub bound_addr: Option<String>,
    pub ca_pem_path: Option<String>,
    pub last_error: Option<String>,
    pub active_rules_count: usize,
}

impl Default for OutboundProxyUiState {
    fn default() -> Self {
        Self {
            enabled: false,
            running: false,
            host_edit: TextEdit::new(crate::desktop::agent_proxy::DEFAULT_PROXY_HOST.to_owned()),
            port_edit: TextEdit::new(crate::desktop::agent_proxy::DEFAULT_PROXY_PORT.to_string()),
            bound_addr: None,
            ca_pem_path: None,
            last_error: None,
            active_rules_count: 0,
        }
    }
}

impl OutboundProxyUiState {
    pub fn on_vault_locked(&mut self) {
        self.running = false;
        self.bound_addr = None;
    }
}

impl fmt::Debug for OutboundProxyUiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundProxyUiState")
            .field("enabled", &self.enabled)
            .field("running", &self.running)
            .field("host", &self.host_edit.text)
            .field("port", &self.port_edit.text)
            .field("bound_addr", &self.bound_addr)
            .field("ca_pem_path", &self.ca_pem_path)
            .field("last_error", &self.last_error)
            .finish()
    }
}

/// UI row describing one fixed-port non-HTTP protocol endpoint (Redis, Postgres, mTLS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolEndpointUiRow {
    pub id: String,
    pub name: String,
    pub protocol_label: String,
    pub local_addr: String,
    pub connection_uri: String,
    pub upstream_target: String,
    pub secret_ref: String,
    pub enabled: bool,
    pub listening: bool,
    pub collision_error: Option<String>,
}

/// Connection status of a supported AI tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolConnectUiStatus {
    NotConnected,
    Connected,
    ConfigChangedExternally,
}

/// UI row describing one AI tool's Connect / Disconnect state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolConnectUiRow {
    pub slug: String,
    pub display_name: String,
    pub target_path: String,
    pub cert_note: String,
    pub status: ToolConnectUiStatus,
    pub seat_label: Option<String>,
}

impl ToolConnectUiRow {
    /// Default un-probed placeholder rows for all 6 supported AI tools (never reads owner HOME).
    #[must_use]
    pub fn default_tool_rows() -> Vec<Self> {
        #[cfg(not(target_os = "ios"))]
        {
            arxiph_proxy::connect::AgentTool::ALL
                .into_iter()
                .map(|tool| Self {
                    slug: tool.slug().to_owned(),
                    display_name: tool.display_name().to_owned(),
                    target_path: match tool {
                        arxiph_proxy::connect::AgentTool::ClaudeCode => {
                            "~/.claude/settings.json".to_owned()
                        }
                        arxiph_proxy::connect::AgentTool::Codex => {
                            "~/.codex/config.toml".to_owned()
                        }
                        arxiph_proxy::connect::AgentTool::Cursor => "~/.cursor/mcp.json".to_owned(),
                        arxiph_proxy::connect::AgentTool::GeminiCli => {
                            "~/.gemini/settings.json".to_owned()
                        }
                        arxiph_proxy::connect::AgentTool::OpenCode => {
                            "~/.config/opencode/opencode.json".to_owned()
                        }
                        arxiph_proxy::connect::AgentTool::VsCode => {
                            "~/Library/Application Support/Code/User/mcp.json".to_owned()
                        }
                    },
                    cert_note: tool.cert_note().to_owned(),
                    status: ToolConnectUiStatus::NotConnected,
                    seat_label: None,
                })
                .collect()
        }
        #[cfg(target_os = "ios")]
        {
            Vec::new()
        }
    }
}

/// Diff preview modal shown before writing any AI tool configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectDiffPreviewModal {
    pub tool_slug: String,
    pub tool_name: String,
    pub target_path: String,
    pub diff_text: String,
    pub cert_note: String,
}

/// Owner decision on an interactive Agent Secret Approval Prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentApprovalChoice {
    ApproveOnce,
    ApproveSession,
    Deny,
}

/// Aggregated desktop shell, security, tray, shortcut, Quick Access, IPC, MCP, and CTAP state on `AppState`.
pub struct DesktopState {
    pub security: DesktopSecurityState,
    pub clipboard_countdown: Option<ClipboardCountdownState>,
    pub shortcuts: ShortcutConfigState,
    pub quick_access: QuickAccessState,
    /// FIFO queue of pending local IPC / OpenSSH approval prompts; the front entry is displayed
    /// in the approval modal and is never overwritten by subsequent arrivals.
    pub ipc_approvals: desktop::ipc_approval::IpcApprovalQueue,
    /// Secure master-password buffer for the active approval prompt's "Verify & Approve" action
    /// (wiped after every response and on lock).
    pub ipc_uv_password: TextEdit,
    /// Pending AI-agent requests shared by the in-window dialog, tray menu and notifications.
    pub agent_requests: desktop::agent_requests::AgentRequestQueue,
    /// Post a native notification when an agent request arrives while the window is hidden or
    /// unfocused (Settings: "Notify on agent requests").
    pub notify_agent_requests: bool,
    /// `(contact requests, inbox entries)` pending when the vault locked; the tray shows these
    /// counts (never names) until the next unlock.
    pub locked_pending_counts: (usize, usize),
    pub pending_connect_diff: Option<ConnectDiffPreviewModal>,
    pub ctap_prompt: Option<CtapPromptState>,
    pub tray_host_shown: Option<bool>,
    pub window_visible: bool,
    pub window_minimized: bool,
    /// Whether the main desktop window currently holds OS focus (`App::on_focus`).
    pub window_focused: bool,
    /// Armed when the desktop window loses focus while locked and idle (or locks while unfocused),
    /// so the next focus gain triggers one Auto Unlock attempt without looping after cancel.
    pub auto_unlock_rearm_on_focus: bool,
    /// `AppSpec::poll` clock until which window blurs do not re-arm Auto Unlock, set when a
    /// security-key ceremony ends so the focus bounce of its closing prompt is not mistaken for
    /// the user leaving and coming back.
    pub auto_unlock_settle_until: f64,
    pub keep_running_in_tray: bool,
    pub ipc_listening: bool,
    pub ssh_agent_listening: bool,
    pub ssh_agent_endpoint: Option<String>,
    pub mcp_server: McpServerUiState,
    pub agents_sub_tab: AgentsSubTab,
    pub outbound_proxy: OutboundProxyUiState,
    pub protocol_endpoints: Vec<ProtocolEndpointUiRow>,
    pub connect_tools: Vec<ToolConnectUiRow>,
    /// Desktop camera scanner panel (device-invite join).
    pub camera_scan: crate::desktop_scanner::CameraScanSheet,
    /// Self-update status and the automatic-check preference.
    pub update: crate::desktop_updater::UpdateUiState,
}

impl Default for DesktopState {
    fn default() -> Self {
        Self {
            security: DesktopSecurityState::default(),
            clipboard_countdown: None,
            shortcuts: ShortcutConfigState::default(),
            quick_access: QuickAccessState::default(),
            ipc_approvals: desktop::ipc_approval::IpcApprovalQueue::default(),
            ipc_uv_password: TextEdit::new(String::new()).secure(),
            agent_requests: desktop::agent_requests::AgentRequestQueue::default(),
            notify_agent_requests: true,
            locked_pending_counts: (0, 0),
            pending_connect_diff: None,
            ctap_prompt: None,
            tray_host_shown: None,
            window_visible: true,
            window_minimized: false,
            window_focused: false,
            auto_unlock_rearm_on_focus: false,
            auto_unlock_settle_until: f64::NEG_INFINITY,
            keep_running_in_tray: true,
            ipc_listening: false,
            ssh_agent_listening: false,
            ssh_agent_endpoint: None,
            mcp_server: McpServerUiState::default(),
            agents_sub_tab: AgentsSubTab::default(),
            outbound_proxy: OutboundProxyUiState::default(),
            protocol_endpoints: Vec::new(),
            connect_tools: ToolConnectUiRow::default_tool_rows(),
            camera_scan: crate::desktop_scanner::CameraScanSheet::default(),
            update: crate::desktop_updater::UpdateUiState::default(),
        }
    }
}

impl DesktopState {
    /// Clean transient unlocked-session desktop overlays and armed clipboard countdowns on lock.
    pub fn on_vault_locked(&mut self, tx: &mut Tx) {
        crate::desktop_scanner::close();
        self.camera_scan = crate::desktop_scanner::CameraScanSheet::default();
        self.quick_access.clear_and_close();
        self.security.settings_modal_open = false;
        self.clipboard_countdown = None;
        self.mcp_server.on_vault_locked();
        self.outbound_proxy.on_vault_locked();
        self.agent_requests.on_vault_locked();
        self.pending_connect_diff = None;
        for ep in &mut self.protocol_endpoints {
            ep.listening = false;
        }
        self.ipc_approvals.clear_non_pairing();
        self.ipc_uv_password.replace_text(String::new());
        desktop::security::cancel_desktop_wakes(tx);
    }

    /// Borrow the currently displayed (front) local IPC approval prompt, if any.
    #[must_use]
    pub fn pending_ipc_approval(&self) -> Option<&IpcApprovalPrompt> {
        self.ipc_approvals.current()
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
            .field("ipc_approvals", &self.ipc_approvals)
            .field("ctap_prompt", &self.ctap_prompt)
            .field("tray_host_shown", &self.tray_host_shown)
            .field("window_visible", &self.window_visible)
            .field("window_minimized", &self.window_minimized)
            .field("window_focused", &self.window_focused)
            .field("keep_running_in_tray", &self.keep_running_in_tray)
            .field("ipc_listening", &self.ipc_listening)
            .field("ssh_agent_listening", &self.ssh_agent_listening)
            .field("ssh_agent_endpoint", &self.ssh_agent_endpoint)
            .field("mcp_server", &self.mcp_server)
            .field("outbound_proxy", &self.outbound_proxy)
            .field("protocol_endpoints", &self.protocol_endpoints.len())
            .field("connect_tools", &self.connect_tools.len())
            .field("agent_requests", &self.agent_requests.len())
            .field("notify_agent_requests", &self.notify_agent_requests)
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
    StartOutboundProxy {
        host: String,
        port: u16,
    },
    StopOutboundProxy,
    ToggleProtocolEndpoint {
        endpoint_id: String,
    },
    PlanConnectTool {
        tool_slug: String,
    },
    ApplyConnectTool {
        tool_slug: String,
    },
    DisconnectTool {
        tool_slug: String,
    },
    RespondAgentApproval {
        request_id: Uuid,
        choice: AgentApprovalChoice,
    },
    RespondIpcApproval {
        request_id: Uuid,
        approved: bool,
    },
    /// Approve a WebAuthn prompt only if `password` verifies as the account master password;
    /// the worker then reports `user_verified = true` (`UV = 1`), otherwise denies.
    RespondIpcApprovalVerified {
        request_id: Uuid,
        password: SecretString,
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
            Self::StartOutboundProxy { host, port } => f
                .debug_struct("StartOutboundProxy")
                .field("host", host)
                .field("port", port)
                .finish(),
            Self::StopOutboundProxy => f.write_str("StopOutboundProxy"),
            Self::ToggleProtocolEndpoint { endpoint_id } => f
                .debug_struct("ToggleProtocolEndpoint")
                .field("endpoint_id", endpoint_id)
                .finish(),
            Self::PlanConnectTool { tool_slug } => f
                .debug_struct("PlanConnectTool")
                .field("tool_slug", tool_slug)
                .finish(),
            Self::ApplyConnectTool { tool_slug } => f
                .debug_struct("ApplyConnectTool")
                .field("tool_slug", tool_slug)
                .finish(),
            Self::DisconnectTool { tool_slug } => f
                .debug_struct("DisconnectTool")
                .field("tool_slug", tool_slug)
                .finish(),
            Self::RespondAgentApproval { request_id, choice } => f
                .debug_struct("RespondAgentApproval")
                .field("request_id", request_id)
                .field("choice", choice)
                .finish(),
            Self::RespondIpcApproval {
                request_id,
                approved,
            } => f
                .debug_struct("RespondIpcApproval")
                .field("request_id", request_id)
                .field("approved", approved)
                .finish(),
            Self::RespondIpcApprovalVerified { request_id, .. } => f
                .debug_struct("RespondIpcApprovalVerified")
                .field("request_id", request_id)
                .field("password", &REDACTED)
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
    /// Answer (or review) a pending agent request from its tray submenu.
    AgentRequest {
        request_id: Uuid,
        choice: desktop::agent_requests::AgentRequestChoice,
    },
    /// Locked-vault entry: open the window on the unlock flow for this request.
    UnlockToAnswer {
        request_id: Uuid,
    },
    /// Answer a contact request from its tray submenu (`token` from `tray_pending::tray_token`).
    ContactRequest {
        token: u64,
        action: desktop::tray_pending::PendingTrayAction,
    },
    /// Act on an Inbox entry from its tray submenu.
    InboxEntry {
        token: u64,
        action: desktop::tray_pending::PendingTrayAction,
    },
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
    OutboundProxyStatus {
        running: bool,
        bound_addr: Option<String>,
        ca_pem_path: Option<String>,
        last_error: Option<String>,
    },
    ProtocolEndpointsUpdated(Vec<ProtocolEndpointUiRow>),
    ConnectToolsUpdated(Vec<ToolConnectUiRow>),
    ConnectDiffReady(ConnectDiffPreviewModal),
    /// An agent request (secret use or disclosure) is awaiting the owner's answer.
    AgentRequestArrived(desktop::agent_requests::AgentRequest),
    /// An agent request left its bridge (answered, timed out, or cancelled).
    AgentRequestCleared {
        request_id: Uuid,
    },
    /// Open the main window on an agent request (notification click).
    AgentRequestReview {
        request_id: Uuid,
    },
    ProxyAuditRecorded {
        occurred_at_ms: u64,
        seat_label: String,
        action: String,
        target_summary: String,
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
            Self::OutboundProxyStatus {
                running,
                bound_addr,
                ca_pem_path,
                last_error,
            } => f
                .debug_struct("OutboundProxyStatus")
                .field("running", running)
                .field("bound_addr", bound_addr)
                .field("ca_pem_path", ca_pem_path)
                .field("last_error", last_error)
                .finish(),
            Self::ProtocolEndpointsUpdated(rows) => f
                .debug_tuple("ProtocolEndpointsUpdated")
                .field(&rows.len())
                .finish(),
            Self::ConnectToolsUpdated(rows) => f
                .debug_tuple("ConnectToolsUpdated")
                .field(&rows.len())
                .finish(),
            Self::ConnectDiffReady(modal) => {
                f.debug_tuple("ConnectDiffReady").field(modal).finish()
            }
            Self::AgentRequestArrived(request) => f
                .debug_struct("AgentRequestArrived")
                .field("request_id", &request.id)
                .field("kind", &request.kind)
                .finish(),
            Self::AgentRequestCleared { request_id } => f
                .debug_struct("AgentRequestCleared")
                .field("request_id", request_id)
                .finish(),
            Self::AgentRequestReview { request_id } => f
                .debug_struct("AgentRequestReview")
                .field("request_id", request_id)
                .finish(),
            Self::ProxyAuditRecorded {
                occurred_at_ms,
                seat_label,
                action,
                target_summary,
            } => f
                .debug_struct("ProxyAuditRecorded")
                .field("occurred_at_ms", occurred_at_ms)
                .field("seat_label", seat_label)
                .field("action", action)
                .field("target_summary", target_summary)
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
    ("desktop-agent-requests", scene_desktop_agent_requests),
    ("settings-local-mcp", scene_settings_local_mcp),
    ("settings-local-mcp-error", scene_settings_local_mcp_error),
    ("settings-agents-proxy", scene_settings_agents_proxy),
    ("settings-agents-connect", scene_settings_agents_connect),
    (
        "settings-agents-diff-preview",
        scene_settings_agents_diff_preview,
    ),
    ("agent-secret-approval", scene_agent_secret_approval),
    ("workspace-audit-proxy", scene_workspace_audit_proxy),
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
    locked.start_nonpassword_unlock(crate::state::UnlockMethod::SecurityKey, 0.0);
    state.session = VaultSession::Locked(locked);
    state.desktop = DesktopState::default();
    state.desktop.window_focused = true;
    state.desktop.ctap_prompt = Some(CtapPromptState::new_pin(
        Uuid::from_bytes([0xd1; 16]),
        "arxiph.com",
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
    let req_id = Uuid::from_bytes([0xe2; 16]);
    state.desktop.ipc_approvals.enqueue(IpcApprovalPrompt {
        request_id: req_id,
        requester_id: format!("pairing:{req_id}"),
        client_label: "arx CLI (macOS)".to_owned(),
        action_summary: "Pair local client over post-quantum X-Wing (X25519 + ML-KEM-768)"
            .to_owned(),
        sas_code: Some("482-917".to_owned()),
        offers_user_verification: false,
    });
}

/// Sample pending agent requests used by the `desktop-agent-requests` scene and tray tests: one
/// host-bound secret use and one proposal to save a new item.
#[must_use]
pub fn sample_agent_requests() -> Vec<desktop::agent_requests::AgentRequest> {
    use desktop::agent_requests::{AgentRequest, AgentRequestKind, AgentRequestSource};
    vec![
        AgentRequest {
            id: Uuid::from_bytes([0xa1; 16]),
            seat_label: "Claude Code".to_owned(),
            kind: AgentRequestKind::UseSecret,
            subject: "GitHub token".to_owned(),
            source: AgentRequestSource::Proxy {
                seat_id: "seat-claude".to_owned(),
                destination_host: "api.github.com".to_owned(),
                method: "POST".to_owned(),
                path: "/repos/arxiph/arxiph/issues".to_owned(),
                approval_mode_label: "Ask each time".to_owned(),
            },
        },
        AgentRequest {
            id: Uuid::from_bytes([0xa2; 16]),
            seat_label: "Codex".to_owned(),
            kind: AgentRequestKind::StoreItem,
            subject: "Stripe API".to_owned(),
            source: AgentRequestSource::Proposal {
                proposal_id_hex: "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2".to_owned(),
                host: Some("dashboard.stripe.com".to_owned()),
                field_names: vec!["title".to_owned(), "item_type".to_owned()],
            },
        },
    ]
}

/// Scene `desktop-agent-requests`: Unlocked dark workspace with two pending agent requests; the
/// approval dialog shows the host-bound secret-use request.
pub fn scene_desktop_agent_requests(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.desktop = DesktopState::default();
    for request in sample_agent_requests() {
        state.desktop.agent_requests.push(request);
    }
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
    state.desktop.mcp_server.bearer_token = Some(arxiph_crypto::secret::secret_string(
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
        Some(arxiph_crypto::secret::secret_string(synthetic_pq_invite));
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    state.select_nav(crate::state::NavSection::Settings);
    state.set_settings_section(crate::state::SettingsSection::SyncAndDevices);
    state.desktop = DesktopState::default();
}

/// Scene `settings-agents-proxy`: `Settings › Agents` on the `Proxy & Endpoints` sub-tab
/// showing the Local Outbound Proxy card (running on `127.0.0.1:7461` with local CA badge) and
/// Fixed Protocol Endpoints (Postgres, Redis, mTLS + inline collision callout).
pub fn scene_settings_agents_proxy(state: &mut AppState) {
    scene_settings_agents_connect(state);
    state.desktop.agents_sub_tab = AgentsSubTab::ProxyAndEndpoints;
}

/// Scene `settings-agents-connect`: `Settings › Agents` on the `Connect Tools` sub-tab showing
/// all 6 AI tool Connect rows (Claude Code, Codex, Cursor, Gemini CLI, OpenCode, VS Code) using
/// synthetic temp paths only.
pub fn scene_settings_agents_connect(state: &mut AppState) {
    scene_settings_local_mcp(state);
    state.desktop.agents_sub_tab = AgentsSubTab::ConnectTools;
    state.desktop.outbound_proxy.enabled = true;
    state.desktop.outbound_proxy.running = true;
    state.desktop.outbound_proxy.bound_addr = Some("127.0.0.1:7461".to_owned());
    state.desktop.outbound_proxy.ca_pem_path =
        Some("/tmp/arxiph-example/ca/arxiph-local-ca-a1b2c3d4.pem".to_owned());
    state.desktop.outbound_proxy.active_rules_count = 3;

    state.desktop.protocol_endpoints = vec![
        ProtocolEndpointUiRow {
            id: "ep-prod-db".to_owned(),
            name: "prod-db".to_owned(),
            protocol_label: "Postgres".to_owned(),
            local_addr: "127.0.0.1:15432".to_owned(),
            connection_uri: "postgres://127.0.0.1:15432/app".to_owned(),
            upstream_target: "db.internal.example:5432".to_owned(),
            secret_ref: "cx://Work/ProdPostgres/password".to_owned(),
            enabled: true,
            listening: true,
            collision_error: None,
        },
        ProtocolEndpointUiRow {
            id: "ep-prod-redis".to_owned(),
            name: "prod-redis".to_owned(),
            protocol_label: "Redis".to_owned(),
            local_addr: "127.0.0.1:16379".to_owned(),
            connection_uri: "redis://127.0.0.1:16379".to_owned(),
            upstream_target: "cache.internal.example:6379".to_owned(),
            secret_ref: "cx://Work/ProdRedis/password".to_owned(),
            enabled: true,
            listening: true,
            collision_error: None,
        },
        ProtocolEndpointUiRow {
            id: "ep-internal-mtls".to_owned(),
            name: "internal-mtls".to_owned(),
            protocol_label: "mTLS".to_owned(),
            local_addr: "127.0.0.1:18443".to_owned(),
            connection_uri: "tcp://127.0.0.1:18443".to_owned(),
            upstream_target: "api.mesh.example:443".to_owned(),
            secret_ref: "cx://Work/MeshCert/client-pem".to_owned(),
            enabled: true,
            listening: false,
            collision_error: Some(
                "Port 18443 on 127.0.0.1 is already in use by another process.".to_owned(),
            ),
        },
    ];

    let mut tools = ToolConnectUiRow::default_tool_rows();
    for t in &mut tools {
        t.target_path = t.target_path.replacen('~', "/tmp/arxiph-example-home", 1);
    }
    if let Some(claude) = tools.iter_mut().find(|t| t.slug == "claude-code") {
        claude.status = ToolConnectUiStatus::Connected;
        claude.seat_label = Some("Claude Code".to_owned());
    }
    if let Some(cursor) = tools.iter_mut().find(|t| t.slug == "cursor") {
        cursor.status = ToolConnectUiStatus::ConfigChangedExternally;
        cursor.seat_label = Some("Cursor".to_owned());
    }
    state.desktop.connect_tools = tools;
}

/// Scene `settings-agents-diff-preview`: `Settings › Agents` with the Connect Diff Preview Modal
/// open before writing (showing redacted proxy/MCP tokens and unified diff).
pub fn scene_settings_agents_diff_preview(state: &mut AppState) {
    scene_settings_agents_connect(state);
    state.desktop.pending_connect_diff = Some(ConnectDiffPreviewModal {
        tool_slug: "codex".to_owned(),
        tool_name: "Codex".to_owned(),
        target_path: "/tmp/arxiph-example-home/.codex/config.toml".to_owned(),
        diff_text: concat!(
            "--- /tmp/arxiph-example-home/.codex/config.toml\n",
            "+++ /tmp/arxiph-example-home/.codex/config.toml\n",
            "@@ -1,2 +1,14 @@\n",
            " model = \"o3\"\n",
            "+# BEGIN ARXIPH MANAGED\n",
            "+[mcp_servers.arxiph]\n",
            "+url = \"http://127.0.0.1:7460/mcp\"\n",
            "+Authorization = \"Bearer <arxiph-mcp-token>\"\n",
            "+[shell_environment_policy.set]\n",
            "+HTTPS_PROXY = \"http://seat:<seat-token>@127.0.0.1:7461\"\n",
            "+SSL_CERT_FILE = \"/tmp/arxiph-example/ca/arxiph-local-ca.pem\"\n",
            "+NODE_USE_ENV_PROXY = \"1\"\n",
            "+# END ARXIPH MANAGED\n",
        )
        .to_owned(),
        cert_note: "Managed by desktop Connect engine (desktop-only).".to_owned(),
    });
}

/// Scene `agent-secret-approval`: Unlocked dark workspace with the desktop Agent Secret Approval
/// Prompt open (seat, secret name, destination host, method/path, Approve Once/Session/Deny).
pub fn scene_agent_secret_approval(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.desktop = DesktopState::default();
    state.desktop.outbound_proxy.enabled = true;
    state.desktop.outbound_proxy.running = true;
    state
        .desktop
        .agent_requests
        .push(desktop::agent_requests::AgentRequest {
            id: Uuid::from_bytes([0xa4; 16]),
            seat_label: "Claude Code".to_owned(),
            kind: desktop::agent_requests::AgentRequestKind::UseSecret,
            subject: "OpenAI Production Key".to_owned(),
            source: desktop::agent_requests::AgentRequestSource::Proxy {
                seat_id: "seat-claude-code".to_owned(),
                destination_host: "api.openai.com".to_owned(),
                method: "POST".to_owned(),
                path: "/v1/responses".to_owned(),
                approval_mode_label: "Ask once per session".to_owned(),
            },
        });
}

/// Scene `workspace-audit-proxy`: Security › Audit showing metadata-only proxy injections,
/// 403 host-mismatch blocks, owner approvals, and protocol endpoint authentications (zero secrets).
pub fn scene_workspace_audit_proxy(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let now_ms = unlocked.totp_now_unix_secs * 1_000;
    unlocked.audit_entries.insert(
        0,
        arxiph_agent::AgentAuditEntry {
            occurred_at_ms: now_ms.saturating_sub(15_000),
            action: "proxy_blocked_403".to_owned(),
            grant_id: "seat-claude-code".to_owned(),
            label: "Claude Code".to_owned(),
            target_summary: "evil.example · OpenAI Key (403 unbound host)".to_owned(),
        },
    );
    unlocked.audit_entries.insert(
        1,
        arxiph_agent::AgentAuditEntry {
            occurred_at_ms: now_ms.saturating_sub(42_000),
            action: "proxy_inject".to_owned(),
            grant_id: "seat-claude-code".to_owned(),
            label: "Claude Code".to_owned(),
            target_summary: "api.openai.com · OpenAI Key (POST /v1/responses)".to_owned(),
        },
    );
    unlocked.audit_entries.insert(
        2,
        arxiph_agent::AgentAuditEntry {
            occurred_at_ms: now_ms.saturating_sub(68_000),
            action: "approval_granted".to_owned(),
            grant_id: "seat-claude-code".to_owned(),
            label: "Claude Code".to_owned(),
            target_summary: "api.openai.com · OpenAI Key (session approved)".to_owned(),
        },
    );
    unlocked.audit_entries.insert(
        3,
        arxiph_agent::AgentAuditEntry {
            occurred_at_ms: now_ms.saturating_sub(120_000),
            action: "endpoint_auth".to_owned(),
            grant_id: "seat-codex".to_owned(),
            label: "Codex".to_owned(),
            target_summary: "db.internal.example · prod-db (SCRAM-SHA-256)".to_owned(),
        },
    );
    unlocked.rebuild_audit_rows();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
    state.select_nav(crate::state::NavSection::AuditTrail);
    state.desktop = DesktopState::default();
}
