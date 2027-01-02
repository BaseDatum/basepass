// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `.arxiph` project manifest parser, `.env` `cx://` reference checker, and direnv-style shell
//! hooks (`zsh`, `bash`, `fish`, `powershell`).
//!
//! Security invariants:
//! - `arx env check` checks resolution and grant status **without ever returning or printing raw
//!   secret values**.
//! - Shell hooks **fail closed** on any `.arxiph` file that has not been explicitly approved via
//!   `arx hook allow` (canonical path + BLAKE3 content hash stored in owner-only `0o600` state),
//!   and require re-approval whenever the file's contents change.
//! - Only safe variable names are permitted — `PATH`, `LD_*`, `DYLD_*`, shell startup/prompt
//!   variables, and arbitrary proxy/CA overrides are unconditionally refused.
//! - Shell quoting safely handles hostile values across `bash`, `zsh`, `fish`, and `powershell`.

pub mod policy;
pub mod quote;
pub mod trust;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ca::proxy_and_ca_env_vars;
use crate::policy::{PolicyEngine, SecretResolver};

pub use policy::{
    is_allowed_hook_env_name, is_valid_env_identifier, validate_ca_path, validate_env_value,
    validate_loopback_endpoint_url, validate_loopback_proxy_url, validate_manifest,
    validate_seat_name,
};
pub use quote::{fish_single_quote, posix_single_quote, ps_single_quote};
pub use trust::{
    HOOK_TRUST_STORE_FILENAME, HookTrustStatus, HookTrustStore, MAX_ARXIPH_MANIFEST_BYTES,
};

use quote::render_shell_mutations;
use trust::read_and_hash_manifest;

/// Name of the direnv-style project manifest file checked by the shell hook.
pub const ARXIPH_PROJECT_FILE: &str = ".arxiph";
/// Environment variable tracking keys exported by the previous `arx hook eval` run.
pub const HOOK_TRACKING_VAR: &str = "ARXIPH_HOOK_VARS";

/// Supported shells for `arx hook <shell>`.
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

/// Parsed `.arxiph` project manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArxiphProjectManifest {
    pub seat: Option<String>,
    pub proxy: Option<String>,
    pub ca: Option<String>,
    pub endpoints: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
}

impl ArxiphProjectManifest {
    /// Parse a `.arxiph` file (supports `[endpoints]` and `[env]` sections plus top-level keys).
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

    /// Validate this manifest against security policy and compute all non-secret environment
    /// variables it declares. Fails closed on any forbidden variable, non-loopback proxy or
    /// endpoint, or unauthorized CA path.
    pub fn to_validated_env_map(
        &self,
        allowed_ca_dir: Option<&Path>,
    ) -> Result<BTreeMap<String, String>, String> {
        validate_manifest(self, allowed_ca_dir)?;
        let mut vars = BTreeMap::new();
        if let Some(seat) = &self.seat {
            vars.insert("ARXIPH_SEAT".to_owned(), seat.clone());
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
        Ok(vars)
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

/// Walk `start_dir` upward (stopping at `stop_at` if provided) to find the nearest `.arxiph` file.
#[must_use]
pub fn find_arxiph_file(start_dir: &Path, stop_at: Option<&Path>) -> Option<PathBuf> {
    let mut current = start_dir;
    loop {
        let candidate = current.join(ARXIPH_PROJECT_FILE);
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

/// Render the shell init snippet printed by `arx hook <shell>`.
#[must_use]
pub fn render_shell_hook(shell: HookShell) -> String {
    match shell {
        HookShell::Zsh => r#"_arxiph_hook() {
  local _arx_out
  _arx_out="$(command arx hook eval --shell zsh)" || return 0
  [ -n "$_arx_out" ] && eval "$_arx_out"
}
typeset -ag chpwd_functions
if (( ${chpwd_functions[(I)_arxiph_hook]} == 0 )); then
  chpwd_functions+=(_arxiph_hook)
fi
_arxiph_hook
"#
        .to_owned(),
        HookShell::Bash => r#"_arxiph_hook() {
  local _arx_out
  _arx_out="$(command arx hook eval --shell bash)" || return 0
  [ -n "$_arx_out" ] && eval "$_arx_out"
}
case ";${PROMPT_COMMAND:-};" in
  *";_arxiph_hook;"*) ;;
  *) PROMPT_COMMAND="_arxiph_hook${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
_arxiph_hook
"#
        .to_owned(),
        HookShell::Fish => r#"function _arxiph_hook --on-variable PWD
  set -l _arx_out (command arx hook eval --shell fish | string collect)
  if test -n "$_arx_out"
    eval $_arx_out
  end
end
_arxiph_hook
"#
        .to_owned(),
        HookShell::PowerShell => r#"function Invoke-ArxiphHook {
  $out = & arx hook eval --shell powershell | Out-String
  if (-not [string]::IsNullOrWhiteSpace($out)) {
    Invoke-Expression $out
  }
}
if (-not (Test-Path function:__arxiph_orig_prompt)) {
  Copy-Item function:prompt function:__arxiph_orig_prompt
  function prompt {
    Invoke-ArxiphHook
    __arxiph_orig_prompt
  }
}
Invoke-ArxiphHook
"#
        .to_owned(),
    }
}

/// Output of evaluating the shell hook for a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookEvalResult {
    pub manifest_path: Option<PathBuf>,
    pub trust_status: HookTrustStatus,
    pub exported_vars: BTreeMap<String, String>,
    pub unset_vars: Vec<String>,
    /// Shell commands to `eval` (empty string when no `.arxiph` and nothing to clean up, or when
    /// `.arxiph` is untrusted/modified and nothing was previously exported).
    pub shell_script: String,
    /// Optional stderr notice explaining why a `.arxiph` manifest was not evaluated.
    pub notice: Option<String>,
}

/// Evaluate the shell hook for `cwd`, enforcing explicit hashed trust approval via `trust_store`.
///
/// - Entering a directory with an **approved** `.arxiph`: validates manifest policy, exports
///   permitted proxy/CA/endpoint/ref variables, and updates `ARXIPH_HOOK_VARS`.
/// - Entering a directory with an **untrusted or modified** `.arxiph`: fails closed — exports
///   nothing, unsets any previously exported variables, and returns a notice instructing the user
///   to run `arx hook allow`.
/// - Leaving to a directory without `.arxiph`: unsets all previously exported variables and
///   unsets `ARXIPH_HOOK_VARS`.
/// - In a directory without `.arxiph` and empty `prev_exported_vars`: emits an empty script
///   (shell completely untouched).
pub fn eval_hook_for_dir(
    cwd: &Path,
    stop_at: Option<&Path>,
    prev_exported_vars: &[String],
    shell: HookShell,
    trust_store: &HookTrustStore,
) -> Result<HookEvalResult, String> {
    let manifest_path = find_arxiph_file(cwd, stop_at);
    let Some(path) = manifest_path else {
        return cleanup_only_result(None, HookTrustStatus::NoManifest, prev_exported_vars, shell, None);
    };

    let (canonical_path, raw_bytes, content_hash) = read_and_hash_manifest(&path)?;
    let trust_status = trust_store.check_hash(&canonical_path, &content_hash)?;
    match trust_status {
        HookTrustStatus::Approved => {}
        HookTrustStatus::Untrusted => {
            let notice = format!(
                "arx hook: '{}' is not approved; run `arx hook allow` to trust this .arxiph file.",
                canonical_path.display()
            );
            return cleanup_only_result(
                Some(canonical_path),
                HookTrustStatus::Untrusted,
                prev_exported_vars,
                shell,
                Some(notice),
            );
        }
        HookTrustStatus::Modified => {
            let notice = format!(
                "arx hook: '{}' changed since approval; run `arx hook allow` to re-approve.",
                canonical_path.display()
            );
            return cleanup_only_result(
                Some(canonical_path),
                HookTrustStatus::Modified,
                prev_exported_vars,
                shell,
                Some(notice),
            );
        }
        HookTrustStatus::NoManifest => {
            return Err("unexpected NoManifest trust state for existing .arxiph".to_owned());
        }
    }

    let raw = std::str::from_utf8(&raw_bytes)
        .map_err(|e| format!("failed decoding {} as UTF-8: {e}", canonical_path.display()))?;
    let manifest = ArxiphProjectManifest::parse(raw)?;
    let mut exported = manifest.to_validated_env_map(trust_store.allowed_ca_dir())?;

    let tracked_keys: Vec<String> = exported.keys().cloned().collect();
    if !tracked_keys.is_empty() {
        exported.insert(HOOK_TRACKING_VAR.to_owned(), tracked_keys.join(","));
    }

    let unset_vars: Vec<String> = prev_exported_vars
        .iter()
        .filter(|k| !exported.contains_key(*k))
        .cloned()
        .collect();

    let shell_script = render_shell_mutations(&exported, &unset_vars, shell)?;
    Ok(HookEvalResult {
        manifest_path: Some(canonical_path),
        trust_status: HookTrustStatus::Approved,
        exported_vars: exported,
        unset_vars,
        shell_script,
        notice: None,
    })
}

fn cleanup_only_result(
    manifest_path: Option<PathBuf>,
    trust_status: HookTrustStatus,
    prev_exported_vars: &[String],
    shell: HookShell,
    notice: Option<String>,
) -> Result<HookEvalResult, String> {
    if prev_exported_vars.is_empty() {
        return Ok(HookEvalResult {
            manifest_path,
            trust_status,
            exported_vars: BTreeMap::new(),
            unset_vars: Vec::new(),
            shell_script: String::new(),
            notice,
        });
    }
    let mut unsets = prev_exported_vars.to_vec();
    unsets.push(HOOK_TRACKING_VAR.to_owned());
    let script = render_shell_mutations(&BTreeMap::new(), &unsets, shell)?;
    Ok(HookEvalResult {
        manifest_path,
        trust_status,
        exported_vars: BTreeMap::new(),
        unset_vars: unsets,
        shell_script: script,
        notice,
    })
}

/// Kind of reference discovered by `arx env check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvRefKind {
    SecretReference,
    LocalEndpoint,
}

/// Status row returned by `arx env check` (NEVER contains raw secret values).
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
