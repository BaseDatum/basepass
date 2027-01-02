// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tool-specific configuration renderers (Claude Code, Codex, Cursor, Gemini CLI, OpenCode,
//! VS Code), token redaction, and unified diff previews for [`crate::connect`].

use std::collections::BTreeMap;
use std::path::Path;

use arxiph_crypto::secret::ExposeSecret;
use serde_json::{Map, Value, json};

use crate::ca::proxy_and_ca_env_vars;
use crate::connect::{AgentTool, ConnectConfig};

const CODEX_BEGIN_MARKER: &str = "# BEGIN ARXIPH MANAGED";
const CODEX_END_MARKER: &str = "# END ARXIPH MANAGED";

pub(crate) fn render_tool_config(
    tool: AgentTool,
    existing_text: &str,
    cfg: &ConnectConfig,
    redact_tokens: bool,
) -> Result<String, String> {
    let bearer = if redact_tokens {
        "<arxiph-mcp-token>".to_owned()
    } else {
        cfg.mcp_bearer_token.expose_secret().to_owned()
    };
    let proxy = if redact_tokens {
        mask_proxy_url(cfg.proxy_url.expose_secret())
    } else {
        cfg.proxy_url.expose_secret().to_owned()
    };
    let mut env_vars = proxy_and_ca_env_vars(&proxy, &cfg.ca_pem_path);
    env_vars.insert("ARXIPH_SEAT".to_owned(), cfg.seat_id.clone());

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
    env_vars: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut root = parse_json_object(existing_text)?;
    let servers = root
        .entry(servers_key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = servers.as_object_mut() {
        map.insert(
            "arxiph".to_owned(),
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
    env_vars: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut root = parse_json_object(existing_text)?;
    let mcp = root
        .entry("mcp".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = mcp.as_object_mut() {
        map.insert(
            "arxiph".to_owned(),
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
    env_vars: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut root = parse_json_object(existing_text)?;
    let servers = root
        .entry("servers".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(map) = servers.as_object_mut() {
        map.insert(
            "arxiph".to_owned(),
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
    env_vars: &BTreeMap<String, String>,
) -> String {
    let mut block = String::new();
    block.push_str(CODEX_BEGIN_MARKER);
    block.push('\n');
    block.push_str("[mcp_servers.arxiph]\n");
    block.push_str(&format!("url = {:?}\n", cfg.mcp_url));
    block.push_str(&format!("seat = {:?}\n", cfg.seat_id));
    block.push_str("[mcp_servers.arxiph.http_headers]\n");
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

fn mask_proxy_url(raw: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(raw)
        && parsed.password().is_some()
    {
        let _ = parsed.set_password(Some("<seat-token>"));
        return parsed.to_string();
    }
    raw.to_owned()
}

pub(crate) fn redact_known_tokens(text: &str, cfg: &ConnectConfig) -> String {
    let mut out = text.to_owned();
    let mcp_tok = cfg.mcp_bearer_token.expose_secret();
    if !mcp_tok.is_empty() {
        out = out.replace(mcp_tok, "<arxiph-mcp-token>");
    }
    let proxy_raw = cfg.proxy_url.expose_secret();
    if !proxy_raw.is_empty() {
        out = out.replace(proxy_raw, &mask_proxy_url(proxy_raw));
    }
    out
}

pub(crate) fn unified_diff_preview(path: &Path, old_text: &str, new_text: &str) -> String {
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
