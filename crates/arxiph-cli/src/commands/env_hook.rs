// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CLI commands for `arx env check` and `arx hook <zsh|bash|fish|powershell|eval>`.
//!
//! Security invariants:
//! - `arx env check` resolves `cx://` references solely to report whether each reference resolves
//!   and is granted to the seat; it **never** prints, logs, or serializes raw secret values.
//! - `arx hook` generates and evaluates direnv-style `.arxiph` directory hooks that leave shells
//!   without a `.arxiph` file completely untouched.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use arxiph_agent::ArxiphAgentManager;
use arxiph_proxy::env_hook::{
    ARXIPH_PROJECT_FILE, EnvCheckRow, EnvRefKind, HOOK_TRACKING_VAR, HookShell, HookTrustStatus,
    HookTrustStore, eval_hook_for_dir, find_arxiph_file, render_shell_hook,
};
use arxiph_store::ArxiphVault;
use clap::{Args, Subcommand};

use crate::commands::secret_ref::{parse_secret_reference, resolve_secret_reference};
use crate::exit::{CliError, CommandOutput};
use crate::session::{now_unix_secs, open_and_unlock_vault, resolve_vault_path};

/// Arguments for `arx env <subcommand>`.
#[derive(Debug, Args)]
pub struct EnvArgs {
    #[command(subcommand)]
    pub command: EnvCommand,
}

/// Supported `arx env` subcommands.
#[derive(Debug, Subcommand)]
pub enum EnvCommand {
    /// Inspect a `.env` file's `cx://` references and local protocol endpoints without printing values.
    Check {
        /// Path to the dotenv file to inspect (default: `.env`).
        #[arg(default_value = ".env")]
        file: PathBuf,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Optional agent seat label or grant ID to verify grant coverage against.
        #[arg(long)]
        seat: Option<String>,
        /// Emit structured JSON output (never includes secret values).
        #[arg(long)]
        json: bool,
    },
}

/// Arguments for `arx hook <shell | eval>`.
#[derive(Debug, Args)]
pub struct HookArgs {
    #[command(subcommand)]
    pub command: HookCommand,
}

/// Supported `arx hook` subcommands.
#[derive(Debug, Subcommand)]
pub enum HookCommand {
    /// Print the Zsh shell hook (`eval "$(arx hook zsh)"`).
    Zsh,
    /// Print the Bash shell hook (`eval "$(arx hook bash)"`).
    Bash,
    /// Print the Fish shell hook (`arx hook fish | source`).
    Fish,
    /// Print the PowerShell hook (`arx hook powershell | Out-String | Invoke-Expression`).
    #[command(visible_alias = "pwsh")]
    Powershell,
    /// Explicitly approve a `.arxiph` file by recording its canonical path and BLAKE3 hash.
    Allow {
        /// Directory or `.arxiph` file to approve (defaults to current working directory).
        path: Option<PathBuf>,
    },
    /// Revoke trust approval for a `.arxiph` file.
    #[command(visible_alias = "revoke")]
    Deny {
        /// Directory or `.arxiph` file to revoke (defaults to current working directory).
        path: Option<PathBuf>,
    },
    /// Show trust approval status for the nearest `.arxiph` file.
    Status {
        /// Directory or `.arxiph` file to inspect (defaults to current working directory).
        path: Option<PathBuf>,
    },
    /// Evaluate the nearest approved `.arxiph` file for the current directory and emit shell export/unset statements.
    Eval {
        /// Target shell syntax (`zsh`, `bash`, `fish`, `powershell`).
        #[arg(long, default_value = "zsh")]
        shell: String,
        /// Directory to evaluate (defaults to current working directory).
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

/// Execute `arx env <subcommand>`.
pub async fn run_env_command(args: EnvArgs) -> Result<CommandOutput, CliError> {
    match args.command {
        EnvCommand::Check {
            file,
            vault,
            seat,
            json,
        } => {
            let vault_path = resolve_vault_path(vault.as_deref())?;
            let open_vault = open_and_unlock_vault(&vault_path, true).await?;
            let res =
                execute_env_check(&open_vault, &file, seat.as_deref(), json, now_unix_secs()).await;
            open_vault.close().await;
            res
        }
    }
}

/// Testable core implementation of `arx env check` against an already-open [`ArxiphVault`].
pub async fn execute_env_check(
    vault: &ArxiphVault,
    file: &Path,
    seat: Option<&str>,
    json: bool,
    now_secs: u64,
) -> Result<CommandOutput, CliError> {
    let contents = fs::read_to_string(file).map_err(|err| {
        CliError::general(format!(
            "failed reading env file '{}': {err}",
            file.display()
        ))
    })?;

    let seats = ArxiphAgentManager::new(vault)
        .list_seats()
        .unwrap_or_default();
    let matched_seat = seat.and_then(|wanted| {
        seats.iter().find(|s| {
            s.status == "active"
                && (s.grant_id.eq_ignore_ascii_case(wanted) || s.label.eq_ignore_ascii_case(wanted))
        })
    });

    let mut rows = Vec::new();
    for raw_line in contents.lines() {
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
            let resolves = match parse_secret_reference(&val) {
                Ok(parsed) => match resolve_secret_reference(vault, &parsed, now_secs).await {
                    Ok(secret) => {
                        // Drop & zeroize immediately; NEVER print or serialize value.
                        drop(secret);
                        true
                    }
                    Err(_) => false,
                },
                Err(_) => false,
            };
            let granted = match seat {
                Some(_) => matched_seat.is_some() && resolves,
                None => resolves,
            };
            let detail = match (resolves, seat, matched_seat.is_some()) {
                (true, Some(s), true) => format!("resolves; active seat '{s}' found"),
                (true, Some(s), false) => format!("resolves, but active seat '{s}' was not found"),
                (true, None, _) => "resolves in unlocked vault".to_owned(),
                (false, _, _) => "reference does not resolve in unlocked vault".to_owned(),
            };
            rows.push(EnvCheckRow {
                env_key,
                reference: val,
                kind: EnvRefKind::SecretReference,
                resolves,
                granted,
                bound_hosts: Vec::new(),
                detail,
            });
        } else if is_local_endpoint(&val) {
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

    if json {
        let rendered = serde_json::to_string_pretty(&rows).map_err(|err| {
            CliError::general(format!("failed serializing env check JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(rendered));
    }

    if rows.is_empty() {
        return Ok(CommandOutput::stdout(format!(
            "No cx:// references or local protocol endpoints found in '{}'.",
            file.display()
        )));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<24}  {:<10}  {:<8}  {:<8}  REFERENCE",
        "ENV_KEY", "KIND", "RESOLVES", "GRANTED"
    );
    for row in &rows {
        let kind = match row.kind {
            EnvRefKind::SecretReference => "cx-ref",
            EnvRefKind::LocalEndpoint => "endpoint",
        };
        let _ = writeln!(
            out,
            "{:<24}  {:<10}  {:<8}  {:<8}  {} ({})",
            row.env_key,
            kind,
            if row.resolves { "yes" } else { "no" },
            if row.granted { "yes" } else { "no" },
            row.reference,
            row.detail,
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

/// Resolve the default per-user [`HookTrustStore`] inside the Arxiph local data directory.
pub fn default_hook_trust_store() -> Result<HookTrustStore, CliError> {
    let base_dir = dirs::data_local_dir().ok_or_else(|| {
        CliError::general("could not determine local data directory for hook trust store")
    })?;
    Ok(HookTrustStore::in_data_dir(
        &base_dir.join(arxiph_platform::ARXIPH_DATA_DIR),
    ))
}

/// Execute `arx hook <shell | allow | deny | status | eval>`.
pub fn run_hook_command(args: HookArgs) -> Result<CommandOutput, CliError> {
    match &args.command {
        HookCommand::Zsh => Ok(CommandOutput::stdout(render_shell_hook(HookShell::Zsh))),
        HookCommand::Bash => Ok(CommandOutput::stdout(render_shell_hook(HookShell::Bash))),
        HookCommand::Fish => Ok(CommandOutput::stdout(render_shell_hook(HookShell::Fish))),
        HookCommand::Powershell => Ok(CommandOutput::stdout(render_shell_hook(
            HookShell::PowerShell,
        ))),
        HookCommand::Allow { .. }
        | HookCommand::Deny { .. }
        | HookCommand::Status { .. }
        | HookCommand::Eval { .. } => {
            let trust_store = default_hook_trust_store()?;
            run_hook_command_with_store(args, &trust_store)
        }
    }
}

/// Execute `arx hook <subcommand>` against an explicit [`HookTrustStore`] (used by tests and CLI).
pub fn run_hook_command_with_store(
    args: HookArgs,
    trust_store: &HookTrustStore,
) -> Result<CommandOutput, CliError> {
    match args.command {
        HookCommand::Zsh => Ok(CommandOutput::stdout(render_shell_hook(HookShell::Zsh))),
        HookCommand::Bash => Ok(CommandOutput::stdout(render_shell_hook(HookShell::Bash))),
        HookCommand::Fish => Ok(CommandOutput::stdout(render_shell_hook(HookShell::Fish))),
        HookCommand::Powershell => Ok(CommandOutput::stdout(render_shell_hook(
            HookShell::PowerShell,
        ))),
        HookCommand::Allow { path } => {
            let manifest_path = resolve_target_manifest(path)?;
            let (canonical, hash) = trust_store
                .allow_manifest(&manifest_path)
                .map_err(CliError::usage)?;
            Ok(CommandOutput::stdout(format!(
                "Approved {} (blake3:{})",
                canonical.display(),
                &hash[..16]
            )))
        }
        HookCommand::Deny { path } => {
            let manifest_path = resolve_target_manifest(path)?;
            let removed = trust_store
                .deny_manifest(&manifest_path)
                .map_err(CliError::general)?;
            if removed {
                Ok(CommandOutput::stdout(format!(
                    "Revoked approval for {}",
                    manifest_path.display()
                )))
            } else {
                Ok(CommandOutput::stdout(format!(
                    "No existing approval found for {}",
                    manifest_path.display()
                )))
            }
        }
        HookCommand::Status { path } => {
            let manifest_path = resolve_target_manifest(path)?;
            let (canonical, status, hash) = trust_store
                .check_manifest(&manifest_path)
                .map_err(CliError::general)?;
            let label = match status {
                HookTrustStatus::Approved => "approved",
                HookTrustStatus::Untrusted => "untrusted",
                HookTrustStatus::Modified => "modified (re-approval required)",
                HookTrustStatus::NoManifest => "not found",
            };
            Ok(CommandOutput::stdout(format!(
                "{}: {} (blake3:{})",
                canonical.display(),
                label,
                &hash[..16]
            )))
        }
        HookCommand::Eval { shell, dir } => {
            let parsed_shell = HookShell::parse(&shell).map_err(CliError::usage)?;
            let cwd = match dir {
                Some(d) => d,
                None => std::env::current_dir().map_err(|e| {
                    CliError::general(format!("failed determining current directory: {e}"))
                })?,
            };
            let prev: Vec<String> = std::env::var(HOOK_TRACKING_VAR)
                .ok()
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let result = eval_hook_for_dir(&cwd, None, &prev, parsed_shell, trust_store)
                .map_err(CliError::general)?;
            match result.notice {
                Some(notice) => Ok(CommandOutput::with_notice(result.shell_script, notice)),
                None => Ok(CommandOutput::stdout(result.shell_script)),
            }
        }
    }
}

fn resolve_target_manifest(path: Option<PathBuf>) -> Result<PathBuf, CliError> {
    let target = match path {
        Some(p) => p,
        None => std::env::current_dir().map_err(|e| {
            CliError::general(format!("failed determining current directory: {e}"))
        })?,
    };
    if target.is_dir() {
        return find_arxiph_file(&target, None).ok_or_else(|| {
            CliError::usage(format!(
                "no {ARXIPH_PROJECT_FILE} file found in '{}' or any parent directory",
                target.display()
            ))
        });
    }
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if name != ARXIPH_PROJECT_FILE {
        return Err(CliError::usage(format!(
            "expected a directory or '{ARXIPH_PROJECT_FILE}' file, got '{}'",
            target.display()
        )));
    }
    if !target.exists() {
        return Err(CliError::usage(format!(
            "manifest '{}' does not exist",
            target.display()
        )));
    }
    Ok(target)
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

fn is_local_endpoint(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    (lower.starts_with("postgres://")
        || lower.starts_with("postgresql://")
        || lower.starts_with("redis://")
        || lower.starts_with("rediss://"))
        && (lower.contains("127.0.0.1") || lower.contains("localhost") || lower.contains("[::1]"))
}
