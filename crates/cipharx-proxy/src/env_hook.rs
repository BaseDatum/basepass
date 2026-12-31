// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `.cipharx` project manifest parser, `.env` `cx://` reference checker, and direnv-style shell
//! hooks (`zsh`, `bash`, `fish`, `powershell`).
//!
//! Security invariants:
//! - `cx env check` checks resolution and grant status **without ever returning or printing raw
//!   secret values**.
//! - Shell hooks export proxy, CA, endpoint, and `cx://` reference variables when entering a
//!   directory with a `.cipharx` file, unset them cleanly when leaving, and leave shells with no
//!   `.cipharx` file completely untouched.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ca::proxy_and_ca_env_vars;
use crate::policy::{PolicyEngine, SecretResolver};

/// Name of the direnv-style project manifest file checked by the shell hook.
pub const CIPHARX_PROJECT_FILE: &str = ".cipharx";
/// Environment variable tracking keys exported by the previous `cx hook eval` run.
pub const HOOK_TRACKING_VAR: &str = "CIPHARX_HOOK_VARS";

/// Supported shells for `cx hook <shell>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookShell {
    Zsh,
    Bash,
    Fish,
    PowerShell,
}

impl HookShell {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zsh" => Ok(Self::Zsh),
            "bash" => Ok(Self::Bash),
            "fish" => Ok(Self::Fish),
            "powershell" | "pwsh" | "ps1" => Ok(Self::PowerShell),
            other => Err(format!(
                "Unsupported shell '{other}'. Expected one of: zsh, bash, fish, powershell."
            )),
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Zsh => "zsh",
            Self::Bash => "bash",
            Self::Fish => "fish",
            Self::PowerShell => "powershell",
        }
    }
}

/// Parsed `.cipharx` project manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipharxProjectManifest {
    pub seat: Option<String>,
    pub proxy: Option<String>,
    pub ca: Option<String>,
    pub endpoints: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
}

impl CipharxProjectManifest {
    /// Parse a `.cipharx` file (supports `[endpoints]` and `[env]` sections plus top-level keys).
    pub fn parse(contents: &str) -> Result<Self, String> {
        let mut manifest = Self::default();
        let mut section = String::new();

        for (idx, raw_line) in contents.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(format!(
                    "line {}: expected 'key = value', got '{line}'",
                    idx + 1
                ));
            };
            let key = raw_k.trim();
            let val = strip_quotes(raw_v.trim());
            match section.as_str() {
                "" => match key {
                    "seat" => manifest.seat = Some(val),
                    "proxy" => manifest.proxy = Some(val),
                    "ca" => manifest.ca = Some(val),
                    other => {
                        manifest.env.insert(other.to_owned(), val);
                    }
                },
                "endpoints" => {
                    manifest.endpoints.insert(key.to_owned(), val);
                }
                "env" | "references" => {
                    manifest.env.insert(key.to_owned(), val);
                }
                other => {
                    return Err(format!("line {}: unknown section '[{other}]'", idx + 1));
                }
            }
        }
        Ok(manifest)
    }

    /// Compute all non-secret environment variables declared by this manifest.
    #[must_use]
    pub fn to_env_map(&self) -> BTreeMap<String, String> {
        let mut vars = BTreeMap::new();
        if let Some(seat) = &self.seat {
            vars.insert("CIPHARX_SEAT".to_owned(), seat.clone());
        }
        if let (Some(proxy), Some(ca)) = (&self.proxy, &self.ca) {
            vars.extend(proxy_and_ca_env_vars(proxy, Path::new(ca)));
        } else {
            if let Some(proxy) = &self.proxy {
                vars.insert("HTTPS_PROXY".to_owned(), proxy.clone());
                vars.insert("HTTP_PROXY".to_owned(), proxy.clone());
                vars.insert("NODE_USE_ENV_PROXY".to_owned(), "1".to_owned());
            }
            if let Some(ca) = &self.ca {
                vars.insert("SSL_CERT_FILE".to_owned(), ca.clone());
                vars.insert("NODE_EXTRA_CA_CERTS".to_owned(), ca.clone());
                vars.insert("REQUESTS_CA_BUNDLE".to_owned(), ca.clone());
                vars.insert("CURL_CA_BUNDLE".to_owned(), ca.clone());
                vars.insert("GIT_SSL_CAINFO".to_owned(), ca.clone());
            }
        }
        for (k, v) in &self.endpoints {
            vars.insert(k.clone(), v.clone());
        }
        for (k, v) in &self.env {
            vars.insert(k.clone(), v.clone());
        }
        vars
    }
}

fn strip_quotes(val: &str) -> String {
    if val.len() >= 2
        && ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
    {
        val[1..val.len() - 1].to_owned()
    } else {
        val.to_owned()
    }
}

/// Walk `start_dir` upward (stopping at `stop_at` if provided) to find the nearest `.cipharx` file.
#[must_use]
pub fn find_cipharx_file(start_dir: &Path, stop_at: Option<&Path>) -> Option<PathBuf> {
    let mut current = start_dir;
    loop {
        let candidate = current.join(CIPHARX_PROJECT_FILE);
        if candidate.is_file() {
            return Some(candidate);
        }
        if stop_at.is_some_and(|bound| bound == current) {
            return None;
        }
        let parent = current.parent()?;
        current = parent;
    }
}

/// Render the shell init snippet printed by `cx hook <shell>`.
#[must_use]
pub fn render_shell_hook(shell: HookShell) -> String {
    match shell {
        HookShell::Zsh => r#"_cipharx_hook() {
  local _cx_out
  _cx_out="$(command cx hook eval --shell zsh 2>/dev/null)" || return 0
  [ -n "$_cx_out" ] && eval "$_cx_out"
}
typeset -ag chpwd_functions
if (( ${chpwd_functions[(I)_cipharx_hook]} == 0 )); then
  chpwd_functions+=(_cipharx_hook)
fi
_cipharx_hook
"#
        .to_owned(),
        HookShell::Bash => r#"_cipharx_hook() {
  local _cx_out
  _cx_out="$(command cx hook eval --shell bash 2>/dev/null)" || return 0
  [ -n "$_cx_out" ] && eval "$_cx_out"
}
case ";${PROMPT_COMMAND:-};" in
  *";_cipharx_hook;"*) ;;
  *) PROMPT_COMMAND="_cipharx_hook${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
_cipharx_hook
"#
        .to_owned(),
        HookShell::Fish => r#"function _cipharx_hook --on-variable PWD
  set -l _cx_out (command cx hook eval --shell fish 2>/dev/null | string collect)
  if test -n "$_cx_out"
    eval $_cx_out
  end
end
_cipharx_hook
"#
        .to_owned(),
        HookShell::PowerShell => r#"function Invoke-CiphArxHook {
  $out = & cx hook eval --shell powershell 2>$null | Out-String
  if (-not [string]::IsNullOrWhiteSpace($out)) {
    Invoke-Expression $out
  }
}
if (-not (Test-Path function:__cipharx_orig_prompt)) {
  Copy-Item function:prompt function:__cipharx_orig_prompt
  function prompt {
    Invoke-CiphArxHook
    __cipharx_orig_prompt
  }
}
Invoke-CiphArxHook
"#
        .to_owned(),
    }
}

/// Output of evaluating the shell hook for a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookEvalResult {
    pub manifest_path: Option<PathBuf>,
    pub exported_vars: BTreeMap<String, String>,
    pub unset_vars: Vec<String>,
    /// Shell commands to `eval` (empty string when no `.cipharx` and nothing to clean up).
    pub shell_script: String,
}

/// Evaluate the shell hook for `cwd`, given `prev_exported_vars` from `CIPHARX_HOOK_VARS`.
///
/// - Entering a directory with `.cipharx`: exports proxy/CA/endpoint/ref variables and updates
///   `CIPHARX_HOOK_VARS`.
/// - Leaving to a directory without `.cipharx`: unsets all previously exported variables and
///   unsets `CIPHARX_HOOK_VARS`.
/// - In a directory without `.cipharx` and empty `prev_exported_vars`: emits an empty script
///   (shell completely untouched).
pub fn eval_hook_for_dir(
    cwd: &Path,
    stop_at: Option<&Path>,
    prev_exported_vars: &[String],
    shell: HookShell,
) -> Result<HookEvalResult, String> {
    let manifest_path = find_cipharx_file(cwd, stop_at);
    let Some(path) = manifest_path else {
        if prev_exported_vars.is_empty() {
            return Ok(HookEvalResult {
                manifest_path: None,
                exported_vars: BTreeMap::new(),
                unset_vars: Vec::new(),
                shell_script: String::new(),
            });
        }
        let mut unsets = prev_exported_vars.to_vec();
        unsets.push(HOOK_TRACKING_VAR.to_owned());
        let script = render_shell_mutations(&BTreeMap::new(), &unsets, shell);
        return Ok(HookEvalResult {
            manifest_path: None,
            exported_vars: BTreeMap::new(),
            unset_vars: unsets,
            shell_script: script,
        });
    };

    let raw =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let manifest = CipharxProjectManifest::parse(&raw)?;
    let mut exported = manifest.to_env_map();

    let tracked_keys: Vec<String> = exported.keys().cloned().collect();
    if !tracked_keys.is_empty() {
        exported.insert(HOOK_TRACKING_VAR.to_owned(), tracked_keys.join(","));
    }

    let unset_vars: Vec<String> = prev_exported_vars
        .iter()
        .filter(|k| !exported.contains_key(*k))
        .cloned()
        .collect();

    let shell_script = render_shell_mutations(&exported, &unset_vars, shell);
    Ok(HookEvalResult {
        manifest_path: Some(path),
        exported_vars: exported,
        unset_vars,
        shell_script,
    })
}

fn render_shell_mutations(
    exports: &BTreeMap<String, String>,
    unsets: &[String],
    shell: HookShell,
) -> String {
    let mut out = String::new();
    for key in unsets {
        if !is_safe_env_name(key) {
            continue;
        }
        match shell {
            HookShell::Zsh | HookShell::Bash => out.push_str(&format!("unset {key}\n")),
            HookShell::Fish => out.push_str(&format!("set -e {key}\n")),
            HookShell::PowerShell => out.push_str(&format!(
                "Remove-Item -ErrorAction SilentlyContinue Env:{key}\n"
            )),
        }
    }
    for (key, val) in exports {
        if !is_safe_env_name(key) {
            continue;
        }
        match shell {
            HookShell::Zsh | HookShell::Bash => {
                out.push_str(&format!("export {key}={}\n", posix_single_quote(val)));
            }
            HookShell::Fish => {
                out.push_str(&format!("set -gx {key} {}\n", posix_single_quote(val)));
            }
            HookShell::PowerShell => {
                out.push_str(&format!("$env:{key} = {}\n", ps_single_quote(val)));
            }
        }
    }
    out
}

fn is_safe_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn posix_single_quote(val: &str) -> String {
    format!("'{}'", val.replace('\'', "'\"'\"'"))
}

fn ps_single_quote(val: &str) -> String {
    format!("'{}'", val.replace('\'', "''"))
}

/// Kind of reference discovered by `cx env check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvRefKind {
    SecretReference,
    LocalEndpoint,
}

/// Status row returned by `cx env check` (NEVER contains raw secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvCheckRow {
    pub env_key: String,
    pub reference: String,
    pub kind: EnvRefKind,
    pub resolves: bool,
    pub granted: bool,
    pub bound_hosts: Vec<String>,
    pub detail: String,
}

/// Inspect a `.env` file's `cx://` references and local loopback endpoint URLs, verifying
/// resolution and seat grant status without ever returning or printing secret values.
#[must_use]
pub fn check_env_contents(
    env_contents: &str,
    resolver: &dyn SecretResolver,
    policy: &PolicyEngine,
    seat_id: Option<&str>,
) -> Vec<EnvCheckRow> {
    let mut rows = Vec::new();
    for raw_line in env_contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let env_key = k.trim().to_owned();
        let val = strip_quotes(v.trim());

        if val.starts_with("cx://") {
            let resolves = resolver.resolve(&val).is_ok();
            let rule = policy.find_rule_by_ref(&val);
            let bound_hosts = rule
                .as_ref()
                .map(|r| r.hosts.iter().map(|h| h.0.clone()).collect())
                .unwrap_or_default();
            let granted = match (&rule, seat_id) {
                (Some(r), Some(sid)) => policy.seat_allows_rule(sid, &r.id),
                (Some(_), None) => true,
                (None, _) => false,
            };
            let detail = match (resolves, rule.is_some(), granted) {
                (true, true, true) => "resolves and granted".to_owned(),
                (true, true, false) => "resolves, but seat is not granted this rule".to_owned(),
                (true, false, _) => {
                    "resolves in vault, but no host-bound proxy rule configured".to_owned()
                }
                (false, _, _) if resolver.is_locked() => "vault is locked".to_owned(),
                (false, _, _) => "reference does not resolve in unlocked vault".to_owned(),
            };
            rows.push(EnvCheckRow {
                env_key,
                reference: val,
                kind: EnvRefKind::SecretReference,
                resolves,
                granted,
                bound_hosts,
                detail,
            });
        } else if is_local_protocol_endpoint_uri(&val) {
            rows.push(EnvCheckRow {
                env_key,
                reference: val,
                kind: EnvRefKind::LocalEndpoint,
                resolves: true,
                granted: true,
                bound_hosts: vec!["127.0.0.1".to_owned()],
                detail: "local loopback protocol endpoint (no embedded password)".to_owned(),
            });
        }
    }
    rows
}

fn is_local_protocol_endpoint_uri(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    (lower.starts_with("postgres://")
        || lower.starts_with("postgresql://")
        || lower.starts_with("redis://")
        || lower.starts_with("rediss://"))
        && (lower.contains("127.0.0.1") || lower.contains("localhost") || lower.contains("[::1]"))
}
