// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! AI tool Connect / Disconnect helpers for desktop.
//!
//! Security invariants:
//! - Every connected AI tool is written a unique keystore-minted 256-bit per-seat proxy token
//!   (`arxpx_...`, [`crate::desktop::proxy_credentials`]) inside its proxy URL.
//! - Never falls back to hardcoded literal tokens: empty MCP bearer tokens and missing, static,
//!   or malformed proxy tokens fail closed before any config is planned or written.

use std::path::{Path, PathBuf};

use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_proxy::connect::{
    AgentTool, ConnectConfig, ConnectPaths, ToolConnectStatus, apply_connect, disconnect,
    inspect_status, plan_connect,
};

use crate::desktop::proxy_credentials::format_seat_proxy_url;
use crate::desktop_state::{ToolConnectUiRow, ToolConnectUiStatus};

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

fn build_connect_config(
    tool: AgentTool,
    mcp_url: &str,
    mcp_bearer: &SecretString,
    proxy_addr: &str,
    proxy_token: &SecretString,
    ca_pem_path: &Path,
) -> Result<ConnectConfig, String> {
    if mcp_bearer.expose_secret().trim().is_empty() {
        return Err("MCP bearer token must not be empty.".to_owned());
    }
    let seat_id = format!("seat-{}", tool.slug());
    let proxy_url = format_seat_proxy_url(proxy_addr, proxy_token)?;
    Ok(ConnectConfig {
        seat_id,
        seat_label: tool.display_name().to_owned(),
        mcp_url: mcp_url.to_owned(),
        mcp_bearer_token: mcp_bearer.clone(),
        proxy_url,
        ca_pem_path: ca_pem_path.to_path_buf(),
    })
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
    let cfg = build_connect_config(
        tool,
        mcp_url,
        mcp_bearer,
        proxy_addr,
        proxy_token,
        ca_pem_path,
    )?;
    plan_connect(tool, paths, &cfg)
}

/// Apply a Connect plan with automatic atomic `0o600` write and byte-for-byte backup.
pub fn execute_connect(
    tool: AgentTool,
    paths: &ConnectPaths,
    mcp_url: &str,
    mcp_bearer: &SecretString,
    proxy_addr: &str,
    proxy_token: &SecretString,
    ca_pem_path: &Path,
) -> Result<arxiph_proxy::connect::ConnectPlan, String> {
    let cfg = build_connect_config(
        tool,
        mcp_url,
        mcp_bearer,
        proxy_addr,
        proxy_token,
        ca_pem_path,
    )?;
    apply_connect(tool, paths, &cfg)
}

/// Disconnect and restore a tool's original configuration byte-for-byte.
pub fn execute_disconnect(tool: AgentTool, paths: &ConnectPaths) -> Result<(), String> {
    disconnect(tool, paths)
}

#[cfg(test)]
mod tests {
    use arxiph_crypto::secret::secret_string;
    use privatebase::sync_engine::InMemoryKeystore;

    use super::*;
    use crate::desktop::proxy_credentials::{
        PROXY_SEAT_TOKEN_PREFIX, load_or_create_seat_proxy_token_in,
    };

    #[test]
    fn seat_proxy_tokens_are_unique_csprng_and_reject_empty_credentials() {
        let ks = InMemoryKeystore::new();
        let t_claude =
            load_or_create_seat_proxy_token_in(&ks, "vault-alpha", "seat-claude-code", false)
                .expect("claude token");
        let t_claude_again =
            load_or_create_seat_proxy_token_in(&ks, "vault-alpha", "seat-claude-code", false)
                .expect("claude token stable");
        let t_codex = load_or_create_seat_proxy_token_in(&ks, "vault-alpha", "seat-codex", false)
            .expect("codex token");

        assert_eq!(t_claude.expose_secret(), t_claude_again.expose_secret());
        assert_ne!(t_claude.expose_secret(), t_codex.expose_secret());
        assert!(
            t_claude
                .expose_secret()
                .starts_with(PROXY_SEAT_TOKEN_PREFIX)
        );
        assert!(t_claude.expose_secret().len() >= 49);
        assert!(!t_claude.expose_secret().contains("arxiph-local"));
        assert!(!t_claude.expose_secret().contains("local-mcp-token"));

        let rotated =
            load_or_create_seat_proxy_token_in(&ks, "vault-alpha", "seat-claude-code", true)
                .expect("rotated token");
        assert_ne!(t_claude.expose_secret(), rotated.expose_secret());

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = ConnectPaths::new(tmp.path().join("home"), tmp.path().join("state"));
        let ca_pem = tmp.path().join("ca.pem");
        assert!(
            build_connect_plan(
                AgentTool::ClaudeCode,
                &paths,
                "http://127.0.0.1:7460/mcp",
                &secret_string(String::new()),
                "127.0.0.1:7461",
                &t_claude,
                &ca_pem,
            )
            .is_err()
        );
        assert!(
            execute_connect(
                AgentTool::ClaudeCode,
                &paths,
                "http://127.0.0.1:7460/mcp",
                &secret_string("pbseat_valid_test_token".to_owned()),
                "127.0.0.1:7461",
                &secret_string(String::new()),
                &ca_pem,
            )
            .is_err()
        );
        // A static shared credential is refused before any config is planned.
        assert!(
            build_connect_plan(
                AgentTool::ClaudeCode,
                &paths,
                "http://127.0.0.1:7460/mcp",
                &secret_string("pbseat_valid_test_token".to_owned()),
                "127.0.0.1:7461",
                &secret_string("arxiph-local".to_owned()),
                &ca_pem,
            )
            .is_err()
        );
    }
}
