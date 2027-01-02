// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Per-seat CSPRNG proxy token management and AI tool Connect / Disconnect helpers for desktop.
//!
//! Security invariants:
//! - Every connected AI tool receives a unique 256-bit CSPRNG proxy token (`pxy_...`) backed by
//!   the OS keystore (honoring `ARXIPH_KEYSTORE=memory` / `throwaway:<path>` in tests).
//! - Never falls back to hardcoded literal tokens (fails closed if keystore access fails).

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_string};
use arxiph_platform::unlock::{KeystoreSelection, keystore_selection_from_env};
use arxiph_proxy::connect::{
    AgentTool, ConnectConfig, ConnectPaths, ToolConnectStatus, apply_connect, disconnect,
    inspect_status, plan_connect,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use privatebase::sync_engine::{InMemoryKeystore, Keystore};
use zeroize::Zeroizing;

use crate::desktop_state::{ToolConnectUiRow, ToolConnectUiStatus};

const PROXY_TOKEN_KEYSTORE_SERVICE: &str = "com.arxiph.proxy.seat-token";

fn memory_keystore() -> Arc<InMemoryKeystore> {
    static MEM: OnceLock<Arc<InMemoryKeystore>> = OnceLock::new();
    Arc::clone(MEM.get_or_init(|| Arc::new(InMemoryKeystore::new())))
}

fn resolve_proxy_token_keystore() -> Result<Arc<dyn Keystore>, String> {
    match keystore_selection_from_env() {
        KeystoreSelection::Memory => Ok(memory_keystore()),
        KeystoreSelection::ThrowawayFile(path) => {
            #[cfg(target_os = "macos")]
            {
                Ok(Arc::new(
                    arxiph_platform::unlock::ThrowawayFileKeystore::new(
                        PROXY_TOKEN_KEYSTORE_SERVICE,
                        path,
                    ),
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                Ok(memory_keystore())
            }
        }
        KeystoreSelection::OsDefault => privatebase::sync_engine::default_os_keystore()
            .map(|ks| Arc::new(ks) as Arc<dyn Keystore>)
            .map_err(|err| format!("OS keystore unavailable for proxy seat token: {err}")),
    }
}

/// Derive a stable, non-secret per-vault, per-seat keystore slot identifier for a proxy token.
#[must_use]
pub fn proxy_token_keystore_slot(vault_key: &str, seat_id: &str) -> String {
    let mut input = Vec::with_capacity(vault_key.len() + 1 + seat_id.len());
    input.extend_from_slice(vault_key.as_bytes());
    input.push(0);
    input.extend_from_slice(seat_id.as_bytes());
    let digest = arxiph_crypto::keyed_domain_digest("arxiph.v1.proxy-seat-token.slot", &input);
    let mut hex_prefix = String::with_capacity(32);
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_prefix, "{byte:02x}");
    }
    format!("{PROXY_TOKEN_KEYSTORE_SERVICE}.v1.{hex_prefix}")
}

/// Load (or create) a 256-bit CSPRNG per-seat proxy token (`pxy_...`) from the active keystore.
/// Fails closed if keystore access fails (never returns a hardcoded fallback token).
pub fn load_or_create_seat_proxy_token(
    vault_key: &str,
    seat_id: &str,
    rotate: bool,
) -> Result<SecretString, String> {
    let ks = resolve_proxy_token_keystore()?;
    load_or_create_seat_proxy_token_in(ks.as_ref(), vault_key, seat_id, rotate)
}

/// Keystore-injectable core of [`load_or_create_seat_proxy_token`] for hermetic tests.
pub fn load_or_create_seat_proxy_token_in(
    keystore: &dyn Keystore,
    vault_key: &str,
    seat_id: &str,
    rotate: bool,
) -> Result<SecretString, String> {
    if vault_key.trim().is_empty() || seat_id.trim().is_empty() {
        return Err("vault_key and seat_id must not be empty".to_owned());
    }
    let slot = proxy_token_keystore_slot(vault_key, seat_id);
    if rotate {
        keystore
            .delete_key(&slot)
            .map_err(|err| format!("failed to rotate proxy seat token in keystore: {err}"))?;
    }
    let key = keystore
        .get_or_create_key(&slot)
        .map_err(|err| format!("failed to access proxy seat token in keystore: {err}"))?;
    let mut raw_token = Zeroizing::new(format!("pxy_{}", URL_SAFE_NO_PAD.encode(key.as_bytes())));
    Ok(secret_string(std::mem::take(&mut *raw_token)))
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
    if proxy_token.expose_secret().trim().is_empty() {
        return Err("Per-seat proxy token must not be empty.".to_owned());
    }
    let seat_id = format!("seat-{}", tool.slug());
    let mut proxy_url_raw = Zeroizing::new(format!(
        "http://seat:{}@{proxy_addr}",
        proxy_token.expose_secret()
    ));
    Ok(ConnectConfig {
        seat_id,
        seat_label: tool.display_name().to_owned(),
        mcp_url: mcp_url.to_owned(),
        mcp_bearer_token: mcp_bearer.clone(),
        proxy_url: secret_string(std::mem::take(&mut *proxy_url_raw)),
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
    use super::*;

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
        assert!(t_claude.expose_secret().starts_with("pxy_"));
        assert!(t_claude.expose_secret().len() >= 47);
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
    }
}
