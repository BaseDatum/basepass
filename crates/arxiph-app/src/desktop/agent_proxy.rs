// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop runtime coordinator for the Arxiph agent secrets data plane (`arxiph-proxy`):
//! - Per-vault local CA (keys anchored in keystore; public PEM exported to app data dir; NEVER
//!   added to any system trust store).
//! - Loopback-only local outbound HTTP(S) proxy (`127.0.0.1:7461` default).
//! - Fixed-port non-HTTP protocol endpoints (Redis, Postgres SCRAM-SHA-256, mTLS).
//! - Interactive owner approval bridge feeding desktop approval modals.
//! - One-click Connect / diff preview / backup / Disconnect for Claude Code, Codex, Cursor,
//!   Gemini CLI, OpenCode, and VS Code.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arxiph_core::item::{ItemContent, VaultItem};
use arxiph_crypto::secret::{SecretString, secret_string};
use arxiph_proxy::ca::LocalCa;
use arxiph_proxy::connect::{
    AgentTool, ConnectConfig, ConnectPaths, ToolConnectStatus, apply_connect, disconnect,
    inspect_status, plan_connect,
};
use arxiph_proxy::endpoints::{
    EndpointRuntimeState, EndpointTlsOverrides, ProtocolEndpointConfig, ProtocolEndpointManager,
    ProtocolEndpointStore,
};
use arxiph_proxy::http_proxy::{
    OutboundProxyConfig, OutboundProxyHandle, validate_proxy_bind_input,
};
use arxiph_proxy::policy::{
    ApprovalDecision, ApprovalHandler, ApprovalMode, ApprovalRequest, InteractiveApprovalBridge,
    PolicyEngine, ProxyAuditAction, ProxyAuditEntry, ProxyAuditLog, SecretResolver,
};
use arxiph_store::{ArxiphVault, ItemFilter, VaultStore as _};
use privatebase::sync_engine::Keystore;
use uuid::Uuid;

use crate::desktop::agent_requests::{AgentRequest, AgentRequestKind, AgentRequestSource};
pub use crate::desktop::proxy_credentials::{
    delete_seat_proxy_token, delete_seat_proxy_token_in, format_seat_proxy_url,
    load_or_create_seat_proxy_token, load_or_create_seat_proxy_token_in, resolve_proxy_keystore,
};
use crate::desktop_state::{
    AgentApprovalChoice, DesktopEvent, ProtocolEndpointUiRow, ToolConnectUiRow, ToolConnectUiStatus,
};
use crate::worker::{WorkerEvent, WorkerInbox};

/// How long a host-bound injection waits for the owner before it is denied.
pub const AGENT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Map a proxy [`ApprovalRequest`] onto the shared agent request queue entry (names only).
#[must_use]
pub fn agent_request_from_proxy(req: ApprovalRequest) -> AgentRequest {
    AgentRequest {
        id: req.request_id,
        seat_label: req.seat_label,
        kind: AgentRequestKind::UseSecret,
        subject: req.secret_name,
        source: AgentRequestSource::Proxy {
            seat_id: req.seat_id,
            destination_host: req.destination_host,
            method: req.method,
            path: req.path,
            approval_mode_label: match req.approval_mode {
                ApprovalMode::Always => "Always",
                ApprovalMode::AskEachTime => "Ask each time",
                ApprovalMode::AskOncePerSession => "Ask once per session",
            }
            .to_owned(),
        },
    }
}

/// [`ApprovalHandler`] around the interactive bridge that tells the UI when a request leaves the
/// bridge (answered, timed out or cancelled), so the dialog and tray drop it.
struct QueueClearingApprovalHandler {
    bridge: Arc<InteractiveApprovalBridge>,
    inbox: WorkerInbox,
}

impl ApprovalHandler for QueueClearingApprovalHandler {
    fn request_approval(
        &self,
        request: ApprovalRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ApprovalDecision> + Send + '_>> {
        let request_id = request.request_id;
        let decision = self.bridge.request_approval(request);
        Box::pin(async move {
            let decision = decision.await;
            self.inbox
                .push(WorkerEvent::Desktop(DesktopEvent::AgentRequestCleared {
                    request_id,
                }));
            decision
        })
    }
}

/// Build the owner-approval pipeline used by the outbound proxy and protocol endpoints: prompts
/// go to `inbox` as [`DesktopEvent::AgentRequestArrived`], and every request that leaves the
/// bridge posts [`DesktopEvent::AgentRequestCleared`]. Returns the bridge (to resolve answers)
/// and the handler to give the [`PolicyEngine`].
#[must_use]
pub fn approval_pipeline(
    inbox: WorkerInbox,
    timeout: Duration,
) -> (Arc<InteractiveApprovalBridge>, Arc<dyn ApprovalHandler>) {
    let inbox_prompt = inbox.clone();
    let bridge = Arc::new(InteractiveApprovalBridge::new(
        Arc::new(move |req| {
            inbox_prompt.push(WorkerEvent::Desktop(DesktopEvent::AgentRequestArrived(
                agent_request_from_proxy(req),
            )));
        }),
        timeout,
    ));
    let handler = Arc::new(QueueClearingApprovalHandler {
        bridge: Arc::clone(&bridge),
        inbox,
    });
    (bridge, handler)
}

/// Deliver an owner answer to the bridge. Returns `true` if a waiting request took it.
pub fn resolve_bridge_approval(
    bridge: &InteractiveApprovalBridge,
    request_id: Uuid,
    choice: AgentApprovalChoice,
) -> bool {
    let decision = match choice {
        AgentApprovalChoice::ApproveOnce => ApprovalDecision::ApproveOnce,
        AgentApprovalChoice::ApproveSession => ApprovalDecision::ApproveSession,
        AgentApprovalChoice::Deny => ApprovalDecision::Deny,
    };
    bridge.resolve(request_id, decision)
}

/// Default loopback bind host for the local outbound HTTP(S) proxy.
pub const DEFAULT_PROXY_HOST: &str = arxiph_proxy::DEFAULT_PROXY_HOST;
/// Default loopback bind port for the local outbound HTTP(S) proxy.
pub const DEFAULT_PROXY_PORT: u16 = arxiph_proxy::DEFAULT_PROXY_PORT;

/// Validate user-entered loopback bind host and port strings for the outbound proxy card.
pub fn validate_proxy_bind_strings(host: &str, port_str: &str) -> Result<SocketAddr, String> {
    let port: u16 = port_str.trim().parse().map_err(|_| {
        format!(
            "Port '{}' must be an integer between 1 and 65535.",
            port_str.trim()
        )
    })?;
    validate_proxy_bind_input(host, port)
}

/// Resolve the active Arxiph app data directory, honoring `ARXIPH_DATA_DIR`.
#[must_use]
pub fn app_data_dir() -> PathBuf {
    let base = arxiph_platform::default_personal_vault_path();
    base.parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Resolve injectable `ConnectPaths` for tool Connect/Disconnect actions.
///
/// Honors `ARXIPH_CONNECT_HOME` (used by automated tests) before falling back to `HOME`.
pub fn resolve_connect_paths(data_dir: &Path) -> Result<ConnectPaths, String> {
    let home = if let Ok(override_home) = std::env::var("ARXIPH_CONNECT_HOME")
        && !override_home.trim().is_empty()
    {
        PathBuf::from(override_home)
    } else if let Ok(env_home) = std::env::var("HOME")
        && !env_home.trim().is_empty()
    {
        PathBuf::from(env_home)
    } else {
        return Err("Unable to determine home directory for tool configuration.".to_owned());
    };
    Ok(ConnectPaths::new(home, data_dir.join("agent-connect")))
}

/// Parse an [`AgentTool`] from its canonical slug (`claude-code`, `codex`, etc.).
#[must_use]
pub fn tool_from_slug(slug: &str) -> Option<AgentTool> {
    AgentTool::ALL.into_iter().find(|t| t.slug() == slug)
}

/// Inspect live connection status for all 6 AI tools under `paths`.
#[must_use]
pub fn inspect_all_tool_rows(paths: &ConnectPaths) -> Vec<ToolConnectUiRow> {
    AgentTool::ALL
        .into_iter()
        .map(|tool| {
            let target = paths.config_path(tool).to_string_lossy().into_owned();
            let (status, seat_label) = match inspect_status(tool, paths) {
                ToolConnectStatus::NotConnected => (ToolConnectUiStatus::NotConnected, None),
                ToolConnectStatus::Connected { seat_label, .. } => {
                    (ToolConnectUiStatus::Connected, Some(seat_label))
                }
                ToolConnectStatus::ConfigChangedExternally { seat_label, .. } => (
                    ToolConnectUiStatus::ConfigChangedExternally,
                    Some(seat_label),
                ),
            };
            ToolConnectUiRow {
                slug: tool.slug().to_owned(),
                display_name: tool.display_name().to_owned(),
                target_path: target,
                cert_note: tool.cert_note().to_owned(),
                status,
                seat_label,
            }
        })
        .collect()
}

/// Plan a Connect diff preview without touching disk.
pub fn build_connect_plan(
    tool: AgentTool,
    paths: &ConnectPaths,
    mcp_url: &str,
    mcp_bearer: &SecretString,
    proxy_addr: &str,
    proxy_token: &SecretString,
    ca_pem_path: &Path,
) -> Result<arxiph_proxy::connect::ConnectPlan, String> {
    let seat_id = format!("seat-{}", tool.slug());
    let proxy_url = format_seat_proxy_url(proxy_addr, proxy_token)?;
    let cfg = ConnectConfig {
        seat_id,
        seat_label: tool.display_name().to_owned(),
        mcp_url: mcp_url.to_owned(),
        mcp_bearer_token: mcp_bearer.clone(),
        proxy_url,
        ca_pem_path: ca_pem_path.to_path_buf(),
    };
    plan_connect(tool, paths, &cfg)
}

/// Apply a Connect plan with automatic byte-for-byte backup.
pub fn execute_connect(
    tool: AgentTool,
    paths: &ConnectPaths,
    mcp_url: &str,
    mcp_bearer: &SecretString,
    proxy_addr: &str,
    proxy_token: &SecretString,
    ca_pem_path: &Path,
) -> Result<arxiph_proxy::connect::ConnectPlan, String> {
    let seat_id = format!("seat-{}", tool.slug());
    let proxy_url = format_seat_proxy_url(proxy_addr, proxy_token)?;
    let cfg = ConnectConfig {
        seat_id,
        seat_label: tool.display_name().to_owned(),
        mcp_url: mcp_url.to_owned(),
        mcp_bearer_token: mcp_bearer.clone(),
        proxy_url,
        ca_pem_path: ca_pem_path.to_path_buf(),
    };
    apply_connect(tool, paths, &cfg)
}

/// Disconnect and restore a tool's original configuration byte-for-byte.
pub fn execute_disconnect(tool: AgentTool, paths: &ConnectPaths) -> Result<(), String> {
    disconnect(tool, paths)
}

/// Vault-backed [`SecretResolver`] resolving `cx://<vault>/<item>/<field>` references against an
/// unlocked [`ArxiphVault`].
struct VaultSecretResolver {
    vault: Arc<ArxiphVault>,
    rt: tokio::runtime::Handle,
    locked: Mutex<bool>,
}

impl VaultSecretResolver {
    fn new(vault: Arc<ArxiphVault>, rt: tokio::runtime::Handle) -> Self {
        Self {
            vault,
            rt,
            locked: Mutex::new(false),
        }
    }

    fn mark_locked(&self) {
        if let Ok(mut l) = self.locked.lock() {
            *l = true;
        }
    }
}

impl SecretResolver for VaultSecretResolver {
    fn resolve(&self, secret_ref: &str) -> Result<SecretString, String> {
        if self.is_locked() {
            return Err("Arxiph vault is locked".to_owned());
        }
        let rest = secret_ref
            .strip_prefix("cx://")
            .ok_or_else(|| format!("invalid secret reference '{secret_ref}'"))?;
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() < 3 {
            return Err(format!(
                "secret reference '{secret_ref}' must be cx://<vault>/<item>/<field>"
            ));
        }
        let item_title = parts[1];
        let field_name = parts[2];
        let vault = Arc::clone(&self.vault);
        let items = tokio::task::block_in_place(|| {
            self.rt
                .block_on(async move { vault.list_items(&ItemFilter::default()).await })
        })
        .map_err(|e| format!("vault lookup failed: {e}"))?;

        let meta = items
            .into_iter()
            .find(|m| m.title.eq_ignore_ascii_case(item_title))
            .ok_or_else(|| format!("vault item '{item_title}' not found"))?;
        let vault2 = Arc::clone(&self.vault);
        let item: VaultItem = tokio::task::block_in_place(|| {
            self.rt
                .block_on(async move { vault2.get_item(meta.id).await })
        })
        .map_err(|e| format!("failed to load item '{item_title}': {e}"))?;

        extract_item_field(&item, field_name)
            .ok_or_else(|| format!("field '{field_name}' not found on item '{item_title}'"))
    }

    fn is_locked(&self) -> bool {
        self.locked.lock().map(|l| *l).unwrap_or(true)
    }
}

fn extract_item_field(item: &VaultItem, field: &str) -> Option<SecretString> {
    let lower = field.trim().to_ascii_lowercase();
    match &item.payload.content {
        ItemContent::ApiCredential(api) => match lower.as_str() {
            "secret" | "api-key" | "apikey" | "credential" | "password" | "token" => {
                Some(api.secret.clone())
            }
            "secondary" | "secondary_secret" => api.secondary_secret.clone(),
            "key_id" => api.key_id.clone().map(secret_string),
            _ => None,
        },
        ItemContent::Login(login) => match lower.as_str() {
            "password" | "secret" => login.password.clone(),
            "username" => login.username.clone().map(secret_string),
            _ => None,
        },
        ItemContent::SecureNote(note) => match lower.as_str() {
            "body" | "note" | "secret" => Some(note.body.clone()),
            _ => None,
        },
        _ => None,
    }
    .or_else(|| {
        item.payload
            .custom_fields
            .iter()
            .find(|cf| cf.name.eq_ignore_ascii_case(field))
            .and_then(|cf| match &cf.value {
                arxiph_core::item::CustomFieldValue::Hidden(s) => Some(s.clone()),
                arxiph_core::item::CustomFieldValue::Text(s) => Some(secret_string(s.clone())),
                _ => None,
            })
    })
}

/// Live desktop runtime handle owning the outbound proxy, local CA, approval bridge, and fixed
/// protocol endpoints while a vault is unlocked.
pub struct DesktopAgentProxyRuntime {
    ca: Arc<LocalCa>,
    proxy: Option<OutboundProxyHandle>,
    endpoints: Option<ProtocolEndpointManager>,
    endpoint_configs: Vec<ProtocolEndpointConfig>,
    approval_bridge: Arc<InteractiveApprovalBridge>,
    policy: Arc<PolicyEngine>,
    resolver: Arc<VaultSecretResolver>,
}

impl DesktopAgentProxyRuntime {
    /// Start the per-vault local CA, outbound HTTP(S) proxy, and any saved fixed-port protocol
    /// endpoints for `vault` using the resolved OS keystore (honoring `ARXIPH_KEYSTORE`).
    pub async fn start(
        bind_addr: SocketAddr,
        vault: Arc<ArxiphVault>,
        vault_id: &str,
        data_dir: &Path,
        inbox: WorkerInbox,
    ) -> Result<Self, String> {
        let ks = resolve_proxy_keystore()?;
        Self::start_with_keystore(bind_addr, vault, vault_id, data_dir, inbox, ks.as_ref()).await
    }

    /// Keystore-injectable core of [`Self::start`] for hermetic tests.
    pub async fn start_with_keystore(
        bind_addr: SocketAddr,
        vault: Arc<ArxiphVault>,
        vault_id: &str,
        data_dir: &Path,
        inbox: WorkerInbox,
        keystore: &dyn Keystore,
    ) -> Result<Self, String> {
        let ca_dir = data_dir.join("ca");
        let ca = Arc::new(
            LocalCa::load_or_create(keystore, vault_id, &ca_dir)
                .map_err(|e| format!("Failed initializing local proxy CA: {e}"))?,
        );

        let (approval_bridge, approval_handler) =
            approval_pipeline(inbox.clone(), AGENT_APPROVAL_TIMEOUT);

        let inbox_audit = inbox.clone();
        let audit_log = Arc::new(ProxyAuditLog::with_sink(
            500,
            Arc::new(move |entry: &ProxyAuditEntry| {
                let action_label = match entry.action {
                    ProxyAuditAction::Injected => "proxy_inject",
                    ProxyAuditAction::BlockedHostMismatch => "proxy_blocked_403",
                    ProxyAuditAction::BlockedUnauthorized => "proxy_denied",
                    ProxyAuditAction::BlockedExpired => "proxy_expired",
                    ProxyAuditAction::BlockedLocked => "proxy_locked",
                    ProxyAuditAction::ApprovalGranted => "approval_granted",
                    ProxyAuditAction::ApprovalDenied => "approval_denied",
                    ProxyAuditAction::ProtocolAuthenticated => "endpoint_auth",
                    ProxyAuditAction::ClassicalTlsFallback => "proxy_classical_tls",
                    ProxyAuditAction::BlockedClassicalTls => "proxy_tls_refused",
                };
                inbox_audit.push(WorkerEvent::Desktop(DesktopEvent::ProxyAuditRecorded {
                    occurred_at_ms: entry.timestamp_unix_secs.saturating_mul(1_000),
                    seat_label: entry.seat_label.clone(),
                    action: action_label.to_owned(),
                    target_summary: format!(
                        "{} -> {} {} ({})",
                        entry.secret_name, entry.method, entry.destination_host, entry.detail
                    ),
                }));
            }),
        ));

        let security_level = vault
            .security_level()
            .unwrap_or(arxiph_crypto::SecurityLevel::Standard);
        let policy = Arc::new(PolicyEngine::new(approval_handler, audit_log));
        let resolver = Arc::new(VaultSecretResolver::new(
            vault,
            tokio::runtime::Handle::current(),
        ));

        let proxy = OutboundProxyHandle::start(
            OutboundProxyConfig {
                bind_addr,
                security_level,
                ..OutboundProxyConfig::loopback(bind_addr.port())
            },
            Arc::clone(&ca),
            Arc::clone(&policy),
            Arc::clone(&resolver) as Arc<dyn SecretResolver>,
        )
        .await?;

        let endpoint_configs = ProtocolEndpointStore::load(data_dir, vault_id).unwrap_or_default();
        let endpoints = ProtocolEndpointManager::start_all(
            &endpoint_configs,
            Arc::clone(&policy),
            Arc::clone(&resolver) as Arc<dyn SecretResolver>,
            EndpointTlsOverrides {
                security_level,
                ..EndpointTlsOverrides::default()
            },
        )
        .await;

        let ui_rows = endpoint_rows_for_ui(&endpoint_configs, &endpoints);
        inbox.push(WorkerEvent::Desktop(DesktopEvent::OutboundProxyStatus {
            running: true,
            bound_addr: Some(proxy.bound_addr().to_string()),
            ca_pem_path: Some(ca.ca_pem_path().to_string_lossy().into_owned()),
            last_error: None,
        }));
        inbox.push(WorkerEvent::Desktop(
            DesktopEvent::ProtocolEndpointsUpdated(ui_rows),
        ));

        Ok(Self {
            ca,
            proxy: Some(proxy),
            endpoints: Some(endpoints),
            endpoint_configs,
            approval_bridge,
            policy,
            resolver,
        })
    }

    /// Deliver the owner's answer for `request_id`. Returns `true` if a waiting request took
    /// it (a second answer for the same request returns `false`).
    pub fn resolve_approval(&self, request_id: Uuid, choice: AgentApprovalChoice) -> bool {
        resolve_bridge_approval(&self.approval_bridge, request_id, choice)
    }

    /// The live policy engine (seat grants and secret rules).
    #[doc(hidden)]
    #[must_use]
    pub fn policy(&self) -> &Arc<PolicyEngine> {
        &self.policy
    }

    #[must_use]
    pub fn ca_pem_path(&self) -> &Path {
        self.ca.ca_pem_path()
    }

    #[must_use]
    pub fn bound_addr_string(&self) -> Option<String> {
        self.proxy.as_ref().map(|p| p.bound_addr().to_string())
    }

    #[must_use]
    pub fn endpoint_configs(&self) -> &[ProtocolEndpointConfig] {
        &self.endpoint_configs
    }

    pub fn stop(mut self, inbox: &WorkerInbox) {
        self.resolver.mark_locked();
        self.approval_bridge.cancel_all();
        self.policy.clear_session_approvals();
        if let Some(p) = self.proxy.take() {
            p.stop();
        }
        if let Some(e) = self.endpoints.take() {
            e.stop_all();
        }
        inbox.push(WorkerEvent::Desktop(DesktopEvent::OutboundProxyStatus {
            running: false,
            bound_addr: None,
            ca_pem_path: Some(self.ca.ca_pem_path().to_string_lossy().into_owned()),
            last_error: None,
        }));
    }
}

fn endpoint_rows_for_ui(
    configs: &[ProtocolEndpointConfig],
    mgr: &ProtocolEndpointManager,
) -> Vec<ProtocolEndpointUiRow> {
    configs
        .iter()
        .map(|cfg| {
            let (listening, collision_error) = match mgr.statuses().get(&cfg.id) {
                Some(EndpointRuntimeState::Listening { .. }) => (true, None),
                Some(EndpointRuntimeState::PortCollision { message, .. })
                | Some(EndpointRuntimeState::Error { message }) => (false, Some(message.clone())),
                _ => (false, None),
            };
            ProtocolEndpointUiRow {
                id: cfg.id.clone(),
                name: cfg.name.clone(),
                protocol_label: cfg.protocol.label().to_owned(),
                local_addr: format!("{}:{}", cfg.local_host, cfg.local_port),
                connection_uri: cfg.local_connection_uri(),
                upstream_target: format!("{}:{}", cfg.upstream_host, cfg.upstream_port),
                secret_ref: cfg.secret_ref.clone(),
                enabled: cfg.enabled,
                listening,
                collision_error,
            }
        })
        .collect()
}
