// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! iOS-safe stubs for desktop-only local daemon modules (`mcp_server`, `ipc_server`, `ssh_agent`,
//! `agent_proxy`) that cannot bind local sockets or edit desktop CLI configs inside the iOS app
//! sandbox.
//!
//! Keeps shared UI state, validation helpers, and formatting routines compiling cleanly without
//! pulling `rmcp`, `axum`, `arxiph-mcp`, `arxiph-proxy`, or desktop `interprocess`/`nix` IPC
//! dependencies into iOS binaries.

pub mod mcp_server {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::Path;

    use serde_json::json;

    /// Default loopback bind host for the desktop HTTP MCP server.
    pub const DEFAULT_MCP_HTTP_HOST: &str = "127.0.0.1";
    /// Default loopback bind port for the desktop HTTP MCP server.
    pub const DEFAULT_MCP_HTTP_PORT: u16 = 7460;

    /// Derive a stable per-vault settings key from a vault database path.
    #[must_use]
    pub fn vault_settings_key(vault_path: &Path) -> String {
        let canonical =
            std::fs::canonicalize(vault_path).unwrap_or_else(|_| vault_path.to_path_buf());
        canonical.to_string_lossy().into_owned()
    }

    /// Validate a loopback bind host and port string.
    pub fn validate_mcp_bind_input(host: &str, port_str: &str) -> Result<SocketAddr, String> {
        let trimmed_host = host.trim();
        if trimmed_host.is_empty() {
            return Err(
                "Address is required. Use a loopback address: 127.0.0.1, ::1, or localhost."
                    .to_owned(),
            );
        }
        let ip: IpAddr = if trimmed_host.eq_ignore_ascii_case("localhost") {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else if let Ok(parsed) = trimmed_host.parse::<IpAddr>() {
            if !parsed.is_loopback() {
                return Err(format!(
                    "Address '{trimmed_host}' is not loopback. Only 127.0.0.1, ::1, or localhost is allowed."
                ));
            }
            parsed
        } else {
            let unbracketed = trimmed_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'));
            if let Some(inner) = unbracketed
                && let Ok(parsed) = inner.parse::<Ipv6Addr>()
                && parsed.is_loopback()
            {
                IpAddr::V6(parsed)
            } else {
                return Err(format!(
                    "Address '{trimmed_host}' is not loopback. Only 127.0.0.1, ::1, or localhost is allowed."
                ));
            }
        };
        let port = port_str.trim().parse::<u16>().map_err(|_| {
            format!(
                "Port '{}' is invalid. Enter a number between 0 and 65535.",
                port_str.trim()
            )
        })?;
        Ok(SocketAddr::new(ip, port))
    }

    /// Mask a bearer token for UI display.
    #[must_use]
    pub fn mask_bearer_token(token: &str) -> String {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return "Not generated".to_owned();
        }
        let suffix: String = trimmed
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if trimmed.starts_with("pbseat_") {
            format!("pbseat_••••••••••••{suffix}")
        } else {
            format!("••••••••••••{suffix}")
        }
    }

    /// Render a desktop MCP client configuration snippet.
    #[must_use]
    pub fn render_mcp_client_config_json(endpoint_url: &str, bearer_token: &str) -> String {
        let cfg = json!({
            "mcpServers": {
                "arxiph": {
                    "url": endpoint_url,
                    "headers": {
                        "Authorization": format!("Bearer {bearer_token}")
                    }
                }
            }
        });
        serde_json::to_string_pretty(&cfg).unwrap_or_default()
    }

    /// Unavailable stub on iOS (sandbox prohibits background localhost daemon sockets for external
    /// desktop CLI processes).
    #[derive(Debug)]
    pub struct DesktopMcpServerHandle;

    impl DesktopMcpServerHandle {
        pub async fn stop(self, _inbox: &crate::worker::WorkerInbox) {}
    }
}

pub mod ipc_server {
    use arxiph_theme::{ArxiphExt, Kit};
    use rune::{El, Tx};
    use uuid::Uuid;

    use crate::state::AppState;

    /// Timeout for an interactive secret-access approval modal.
    pub const SECRET_APPROVAL_TIMEOUT_SECS: u64 = 60;

    /// No-op approval bridge on iOS (inter-process Unix sockets are disallowed by iOS sandbox;
    /// iOS AutoFill uses `ArxiphCredentialProvider` + App Group instead).
    #[derive(Debug, Default)]
    pub struct IpcApprovalBridge;

    impl IpcApprovalBridge {
        #[must_use]
        pub fn new() -> Self {
            Self
        }

        pub fn resolve(&self, _request_id: Uuid, _approved: bool) -> bool {
            false
        }

        pub fn resolve_verified(
            &self,
            _request_id: Uuid,
            _approved: bool,
            _user_verified: bool,
        ) -> bool {
            false
        }

        pub fn cancel_all(&self) {}
    }

    #[derive(Debug)]
    pub struct IpcServerHandle;

    pub fn respond_approval_for(
        state: &mut AppState,
        request_id: Uuid,
        _approved: bool,
        _tx: &mut Tx,
    ) -> bool {
        state
            .desktop
            .ipc_approvals
            .take_if_active(request_id)
            .is_some()
    }

    pub fn respond_approval(state: &mut AppState, _approved: bool, _tx: &mut Tx) {
        state.desktop.ipc_approvals.clear();
    }

    pub fn approval_dialog_view(
        _state: &AppState,
        _k: &Kit,
        _ext: &ArxiphExt,
        _layer: &mut Vec<El>,
    ) {
    }
}

pub mod ssh_agent {
    #[derive(Debug)]
    pub struct DesktopSshAgentHandle;
}

pub mod agent_proxy {
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};

    /// Default loopback bind host for the desktop outbound proxy.
    pub const DEFAULT_PROXY_HOST: &str = "127.0.0.1";
    /// Default loopback bind port for the desktop outbound proxy.
    pub const DEFAULT_PROXY_PORT: u16 = 7461;

    /// Validate user-entered loopback bind host and port strings for the outbound proxy card.
    pub fn validate_proxy_bind_strings(host: &str, port_str: &str) -> Result<SocketAddr, String> {
        let port: u16 = port_str.trim().parse().map_err(|_| {
            format!(
                "Port '{}' must be an integer between 1 and 65535.",
                port_str.trim()
            )
        })?;
        if port == 0 {
            return Err("Port '0' must be an integer between 1 and 65535.".to_owned());
        }
        super::mcp_server::validate_mcp_bind_input(host, port_str)
    }

    /// Resolve the active app data directory.
    #[must_use]
    pub fn app_data_dir() -> PathBuf {
        if let Some(dir) = crate::mobile_bridge::configured_data_dir() {
            return dir;
        }
        let base = arxiph_platform::default_personal_vault_path();
        base.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    #[derive(Debug)]
    pub struct DesktopAgentProxyRuntime;

    impl DesktopAgentProxyRuntime {
        pub fn stop(self, _inbox: &crate::worker::WorkerInbox) {}
    }
}
