// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! One-click "Connect" engine for AI coding tools (`Settings › Agents`).
//!
//! Supported tools:
//! - Claude Code (`~/.claude/settings.json`)
//! - Codex (`~/.codex/config.toml`)
//! - Cursor (`~/.cursor/mcp.json`)
//! - Gemini CLI (`~/.gemini/settings.json`)
//! - OpenCode (`~/.config/opencode/opencode.json`)
//! - VS Code (`mcp.json` under the VS Code user profile directory)
//!
//! Safety invariants:
//! - Always computes a diff preview BEFORE writing (`plan_connect`).
//! - Stores an exact byte-for-byte backup of the pre-existing file (or records that no file
//!   existed) plus a BLAKE3 hash of the written config.
//! - `disconnect` restores the original file **byte-for-byte** (or removes the newly created
//!   file).
//! - `inspect_status` detects external modifications (`ConfigChangedExternally`).
//! - `ConnectPaths` is always injectable so tests and headless snaps point strictly at a temp
//!   directory and NEVER touch the owner's real tool configs.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cipharx_crypto::secret::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ca::proxy_and_ca_env_vars;

/// Supported AI tools with one-click Connect / Disconnect support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTool {
    ClaudeCode,
    Codex,
    Cursor,
    GeminiCli,
    OpenCode,
    VsCode,
}

impl AgentTool {
    /// All 6 supported AI tools in canonical display order.
    pub const ALL: [Self; 6] = [
        Self::ClaudeCode,
        Self::Codex,
        Self::Cursor,
        Self::GeminiCli,
        Self::OpenCode,
        Self::VsCode,
    ];

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::GeminiCli => "gemini-cli",
            Self::OpenCode => "opencode",
            Self::VsCode => "vscode",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::Cursor => "Cursor",
            Self::GeminiCli => "Gemini CLI",
            Self::OpenCode => "OpenCode",
            Self::VsCode => "VS Code",
        }
    }

    /// Per-tool certificate store / pinning note surfaced in Settings › Agents.
    #[must_use]
    pub const fn cert_note(self) -> &'static str {
        match self {
            Self::ClaudeCode => {
                "Node.js runtime honors NODE_EXTRA_CA_CERTS and NODE_USE_ENV_PROXY=1; child shells inherit SSL_CERT_FILE."
            }
            Self::Codex => {
                "Rust/OpenSSL HTTP stack honors SSL_CERT_FILE and HTTPS_PROXY; spawned shell tools inherit all CA env vars."
            }
            Self::Cursor => {
                "Electron/Chromium pins Anthropic/OpenAI webviews unless launched with proxy env; MCP server and terminal sessions honor proxy + CA vars."
            }
            Self::GeminiCli => {
                "Node.js fetch honors NODE_EXTRA_CA_CERTS and NODE_USE_ENV_PROXY=1; Python/curl child tools honor REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE."
            }
            Self::OpenCode => {
                "Go/Bun/Node subprocesses honor SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, and HTTPS_PROXY."
            }
            Self::VsCode => {
                "Extension host and integrated terminals honor NODE_EXTRA_CA_CERTS and HTTPS_PROXY; built-in Electron updater uses its own pinned certs."
            }
        }
    }
}

/// Injectable filesystem roots for tool configs and CiphArx backup metadata.
#[derive(Debug, Clone)]
pub struct ConnectPaths {
    pub home_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl ConnectPaths {
    #[must_use]
    pub fn new(home_dir: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            home_dir: home_dir.into(),
            state_dir: state_dir.into(),
        }
    }

    /// Target config file path for `tool` under `self.home_dir`.
    #[must_use]
    pub fn config_path(&self, tool: AgentTool) -> PathBuf {
        match tool {
            AgentTool::ClaudeCode => self.home_dir.join(".claude").join("settings.json"),
            AgentTool::Codex => self.home_dir.join(".codex").join("config.toml"),
            AgentTool::Cursor => self.home_dir.join(".cursor").join("mcp.json"),
            AgentTool::GeminiCli => self.home_dir.join(".gemini").join("settings.json"),
            AgentTool::OpenCode => self
                .home_dir
                .join(".config")
                .join("opencode")
                .join("opencode.json"),
            AgentTool::VsCode => {
                #[cfg(target_os = "macos")]
                {
                    self.home_dir
                        .join("Library")
                        .join("Application Support")
                        .join("Code")
                        .join("User")
                        .join("mcp.json")
                }
                #[cfg(not(target_os = "macos"))]
                {
                    self.home_dir
                        .join(".config")
                        .join("Code")
                        .join("User")
                        .join("mcp.json")
                }
            }
        }
    }

    #[must_use]
    pub fn backup_path(&self, tool: AgentTool) -> PathBuf {
        self.state_dir
            .join("connect-backups")
            .join(format!("{}.json", tool.slug()))
    }
}

/// Values written into an AI tool's configuration by `apply_connect`.
#[derive(Clone)]
pub struct ConnectConfig {
    pub seat_id: String,
    pub seat_label: String,
    /// Loopback HTTP MCP endpoint (e.g. `http://127.0.0.1:8787/mcp`).
    pub mcp_url: String,
    /// Per-seat MCP bearer token (never logged or included in redacted previews).
    pub mcp_bearer_token: SecretString,
    /// Loopback outbound proxy URL including seat token (e.g. `http://seat:<tok>@127.0.0.1:7461`).
    pub proxy_url: SecretString,
    /// Exported public local CA certificate PEM path.
    pub ca_pem_path: PathBuf,
}

impl std::fmt::Debug for ConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectConfig")
            .field("seat_id", &self.seat_id)
            .field("seat_label", &self.seat_label)
            .field("mcp_url", &self.mcp_url)
            .field("ca_pem_path", &self.ca_pem_path)
            .finish()
    }
}

/// Computed Connect plan shown to the user as a diff preview BEFORE writing.
#[derive(Debug, Clone)]
pub struct ConnectPlan {
    pub tool: AgentTool,
    pub target_path: PathBuf,
    pub existed_before: bool,
    pub proposed_contents: String,
    /// Safe unified diff preview with bearer & proxy tokens redacted (safe for UI & snaps).
    pub redacted_diff_preview: String,
}

/// Live connection state of one AI tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ToolConnectStatus {
    NotConnected,
    Connected {
        seat_label: String,
        target_path: String,
    },
    ConfigChangedExternally {
        seat_label: String,
        target_path: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConnectBackupRecord {
    tool: AgentTool,
    target_path: String,
    seat_id: String,
    seat_label: String,
    existed_before: bool,
    original_bytes_b64: Option<String>,
    written_blake3: String,
}

const CODEX_BEGIN_MARKER: &str = "# BEGIN CIPHARX MANAGED";
const CODEX_END_MARKER: &str = "# END CIPHARX MANAGED";

/// Build a Connect plan including the exact proposed file contents and a redacted unified diff.
pub fn plan_connect(
    tool: AgentTool,
    paths: &ConnectPaths,
    cfg: &ConnectConfig,
) -> Result<ConnectPlan, String> {
    let target_path = paths.config_path(tool);
    let existed_before = target_path.exists();
    let existing_text = if existed_before {
        fs::read_to_string(&target_path)
            .map_err(|e| format!("failed to read {}: {e}", target_path.display()))?
    } else {
        String::new()
    };

    let proposed_contents = render_tool_config(tool, &existing_text, cfg, false)?;
    let proposed_redacted = render_tool_config(tool, &existing_text, cfg, true)?;
    let existing_redacted = redact_known_tokens(&existing_text, cfg);
    let redacted_diff_preview =
        unified_diff_preview(&target_path, &existing_redacted, &proposed_redacted);

    Ok(ConnectPlan {
        tool,
        target_path,
        existed_before,
        proposed_contents,
        redacted_diff_preview,
    })
}

/// Apply the Connect plan: back up the exact pre-existing bytes first, write the updated config
/// with `0o600` permissions, and record its BLAKE3 hash for external-change detection.
pub fn apply_connect(
    tool: AgentTool,
    paths: &ConnectPaths,
    cfg: &ConnectConfig,
) -> Result<ConnectPlan, String> {
    let plan = plan_connect(tool, paths, cfg)?;
    let backup_path = paths.backup_path(tool);

    // Preserve the original pre-CiphArx backup if already connected and re-applying.
    let (existed_before, original_bytes_b64) = if backup_path.exists() {
        let raw = fs::read_to_string(&backup_path)
            .map_err(|e| format!("failed to read existing backup: {e}"))?;
        let existing: ConnectBackupRecord =
            serde_json::from_str(&raw).map_err(|e| format!("invalid backup record: {e}"))?;
        (existing.existed_before, existing.original_bytes_b64)
    } else if plan.target_path.exists() {
        let orig = fs::read(&plan.target_path).map_err(|e| {
            format!(
                "failed to read original {}: {e}",
                plan.target_path.display()
            )
        })?;
        (true, Some(STANDARD.encode(orig)))
    } else {
        (false, None)
    };

    if let Some(parent) = plan.target_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    write_private_file(&plan.target_path, plan.proposed_contents.as_bytes())?;

    let written_blake3 = blake3::hash(plan.proposed_contents.as_bytes())
        .to_hex()
        .to_string();

    let record = ConnectBackupRecord {
        tool,
        target_path: plan.target_path.to_string_lossy().into_owned(),
        seat_id: cfg.seat_id.clone(),
        seat_label: cfg.seat_label.clone(),
        existed_before,
        original_bytes_b64,
        written_blake3,
    };

    if let Some(parent) = backup_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create backup dir {}: {e}", parent.display()))?;
    }
    let rec_json = serde_json::to_string_pretty(&record)
        .map_err(|e| format!("failed to serialize backup record: {e}"))?;
    write_private_file(&backup_path, rec_json.as_bytes())?;

    Ok(plan)
}

/// Undo Connect by restoring the original file byte-for-byte (or deleting it if CiphArx created it).
pub fn disconnect(tool: AgentTool, paths: &ConnectPaths) -> Result<(), String> {
    let backup_path = paths.backup_path(tool);
    if !backup_path.exists() {
        return Err(format!("{} is not connected.", tool.display_name()));
    }
    let raw = fs::read_to_string(&backup_path)
        .map_err(|e| format!("failed to read backup record: {e}"))?;
    let record: ConnectBackupRecord =
        serde_json::from_str(&raw).map_err(|e| format!("invalid backup record: {e}"))?;

    let target = PathBuf::from(&record.target_path);
    if record.existed_before {
        let orig_b64 = record
            .original_bytes_b64
            .ok_or_else(|| "backup record missing original file bytes".to_owned())?;
        let orig_bytes = STANDARD
            .decode(orig_b64)
            .map_err(|e| format!("corrupt backup bytes: {e}"))?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(&target, orig_bytes)
            .map_err(|e| format!("failed to restore {}: {e}", target.display()))?;
    } else if target.exists() {
        fs::remove_file(&target)
            .map_err(|e| format!("failed to remove {}: {e}", target.display()))?;
    }

    let _ = fs::remove_file(&backup_path);
    Ok(())
}

/// Inspect whether `tool` is not connected, cleanly connected, or modified outside CiphArx.
#[must_use]
pub fn inspect_status(tool: AgentTool, paths: &ConnectPaths) -> ToolConnectStatus {
    let backup_path = paths.backup_path(tool);
    let Ok(raw) = fs::read_to_string(&backup_path) else {
        return ToolConnectStatus::NotConnected;
    };
    let Ok(record) = serde_json::from_str::<ConnectBackupRecord>(&raw) else {
        return ToolConnectStatus::NotConnected;
    };

    let target = PathBuf::from(&record.target_path);
    let Ok(current_bytes) = fs::read(&target) else {
        return ToolConnectStatus::ConfigChangedExternally {
            seat_label: record.seat_label,
            target_path: record.target_path,
        };
    };
    let current_hash = blake3::hash(&current_bytes).to_hex().to_string();
    if current_hash == record.written_blake3 {
        ToolConnectStatus::Connected {
            seat_label: record.seat_label,
            target_path: record.target_path,
        }
    } else {
        ToolConnectStatus::ConfigChangedExternally {
            seat_label: record.seat_label,
            target_path: record.target_path,
        }
    }
}

fn render_tool_config(
    tool: AgentTool,
    existing_text: &str,
    cfg: &ConnectConfig,
    redact_tokens: bool,
) -> Result<String, String> {
    let bearer = if redact_tokens {
        "<cipharx-mcp-token>".to_owned()
    } else {
        cfg.mcp_bearer_token.expose_secret().to_owned()
    };
    let proxy = if redact_tokens {
        mask_proxy_url(cfg.proxy_url.expose_secret())
    } else {
        cfg.proxy_url.expose_secret().to_owned()
    };
    let mut env_vars = proxy_and_ca_env_vars(&proxy, &cfg.ca_pem_path);
    env_vars.insert("CIPHARX_SEAT".to_owned(), cfg.seat_id.clone());

    match tool {
        AgentTool::Codex => Ok(render_codex_toml(existing_text, cfg, &bearer, &env_vars)),
        AgentTool::ClaudeCode | AgentTool::Cursor | AgentTool::GeminiCli => {
            render_standard_mcp_json(existing_text, "mcpServers", cfg, &bearer, &env_vars)
        }
        AgentTool::OpenCode => render_opencode_json(existing_text, cfg, &bearer, &env_vars),
        AgentTool::VsCode => render_vscode_mcp_json(existing_text, cfg, &bearer, &env_vars),
    }
}

fn render_standard_mcp_json(
    existing_text: &str,
    servers_key: &str,
    cfg: &ConnectConfig,
    bearer: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
) -> Result<String, String> {
    let mut root = parse_json_object(existing_text)?;
    let servers = root
        .entry(servers_key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = servers.as_object_mut() {
        map.insert(
            "cipharx".to_owned(),
            json!({
                "type": "http",
                "url": cfg.mcp_url,
                "headers": {
                    "Authorization": format!("Bearer {bearer}")
                },
                "seat": cfg.seat_id,
            }),
        );
    }
    let env_obj = root
        .entry("env".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = env_obj.as_object_mut() {
        for (k, v) in env_vars {
            map.insert(k.clone(), Value::String(v.clone()));
        }
    }
    serde_json::to_string_pretty(&Value::Object(root))
        .map(|s| format!("{s}\n"))
        .map_err(|e| format!("JSON serialize error: {e}"))
}

fn render_opencode_json(
    existing_text: &str,
    cfg: &ConnectConfig,
    bearer: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
) -> Result<String, String> {
    let mut root = parse_json_object(existing_text)?;
    let mcp = root
        .entry("mcp".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = mcp.as_object_mut() {
        map.insert(
            "cipharx".to_owned(),
            json!({
                "type": "remote",
                "url": cfg.mcp_url,
                "enabled": true,
                "headers": {
                    "Authorization": format!("Bearer {bearer}")
                },
                "seat": cfg.seat_id,
            }),
        );
    }
    let env_obj = root
        .entry("env".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = env_obj.as_object_mut() {
        for (k, v) in env_vars {
            map.insert(k.clone(), Value::String(v.clone()));
        }
    }
    serde_json::to_string_pretty(&Value::Object(root))
        .map(|s| format!("{s}\n"))
        .map_err(|e| format!("JSON serialize error: {e}"))
}

fn render_vscode_mcp_json(
    existing_text: &str,
    cfg: &ConnectConfig,
    bearer: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
) -> Result<String, String> {
    let mut root = parse_json_object(existing_text)?;
    let servers = root
        .entry("servers".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = servers.as_object_mut() {
        map.insert(
            "cipharx".to_owned(),
            json!({
                "type": "http",
                "url": cfg.mcp_url,
                "headers": {
                    "Authorization": format!("Bearer {bearer}")
                },
                "env": env_vars,
            }),
        );
    }
    serde_json::to_string_pretty(&Value::Object(root))
        .map(|s| format!("{s}\n"))
        .map_err(|e| format!("JSON serialize error: {e}"))
}

fn render_codex_toml(
    existing_text: &str,
    cfg: &ConnectConfig,
    bearer: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
) -> String {
    let mut block = String::new();
    block.push_str(CODEX_BEGIN_MARKER);
    block.push('\n');
    block.push_str("[mcp_servers.cipharx]\n");
    block.push_str(&format!("url = {:?}\n", cfg.mcp_url));
    block.push_str(&format!("seat = {:?}\n", cfg.seat_id));
    block.push_str("[mcp_servers.cipharx.http_headers]\n");
    block.push_str(&format!(
        "Authorization = {:?}\n",
        format!("Bearer {bearer}")
    ));
    block.push_str("\n[shell_environment_policy.set]\n");
    for (k, v) in env_vars {
        block.push_str(&format!("{k} = {v:?}\n"));
    }
    block.push_str(CODEX_END_MARKER);
    block.push('\n');

    if let (Some(start), Some(end)) = (
        existing_text.find(CODEX_BEGIN_MARKER),
        existing_text.find(CODEX_END_MARKER),
    ) && end >= start
    {
        let after_end = end + CODEX_END_MARKER.len();
        let tail = existing_text[after_end..].trim_start_matches('\n');
        let prefix = existing_text[..start].trim_end_matches('\n');
        let mut out = String::new();
        if !prefix.is_empty() {
            out.push_str(prefix);
            out.push_str("\n\n");
        }
        out.push_str(&block);
        if !tail.is_empty() {
            out.push('\n');
            out.push_str(tail);
        }
        return out;
    }

    if existing_text.trim().is_empty() {
        block
    } else {
        format!("{}\n\n{block}", existing_text.trim_end_matches('\n'))
    }
}

fn parse_json_object(raw: &str) -> Result<Map<String, Value>, String> {
    if raw.trim().is_empty() {
        return Ok(Map::new());
    }
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("existing config is not valid JSON: {e}"))?;
    val.as_object()
        .cloned()
        .ok_or_else(|| "existing config root must be a JSON object".to_owned())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn mask_proxy_url(raw: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(raw)
        && parsed.password().is_some()
    {
        let _ = parsed.set_password(Some("<seat-token>"));
        return parsed.to_string();
    }
    raw.to_owned()
}

fn redact_known_tokens(text: &str, cfg: &ConnectConfig) -> String {
    let mut out = text.to_owned();
    let mcp_tok = cfg.mcp_bearer_token.expose_secret();
    if !mcp_tok.is_empty() {
        out = out.replace(mcp_tok, "<cipharx-mcp-token>");
    }
    let proxy_raw = cfg.proxy_url.expose_secret();
    if !proxy_raw.is_empty() {
        out = out.replace(proxy_raw, &mask_proxy_url(proxy_raw));
    }
    out
}

fn unified_diff_preview(path: &Path, old_text: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let mut out = format!("--- {}\n+++ {}\n", path.display(), path.display());
    if old_lines.is_empty() {
        out.push_str(&format!("@@ -0,0 +1,{} @@\n", new_lines.len()));
        for line in new_lines {
            out.push('+');
            out.push_str(line);
            out.push('\n');
        }
        return out;
    }

    // Simple line-level prefix/suffix diff for clean readable previews.
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid_end = old_lines.len() - suffix;
    let new_mid_end = new_lines.len() - suffix;
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        prefix + 1,
        old_mid_end - prefix,
        prefix + 1,
        new_mid_end - prefix
    ));
    let ctx_start = prefix.saturating_sub(2);
    for line in &old_lines[ctx_start..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[prefix..old_mid_end] {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in &new_lines[prefix..new_mid_end] {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    let ctx_end = (old_mid_end + 2).min(old_lines.len());
    for line in &old_lines[old_mid_end..ctx_end] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    out
}
