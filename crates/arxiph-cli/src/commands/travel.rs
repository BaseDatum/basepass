// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx travel <status|enable|disable|mark-safe>` command wrapping
//! `arxiph_store::travel::TravelModeManager` (`§4.8`).
//!
//! Travel Mode removes non-travel-safe local SQLite files and sidecars **without** issuing SQL
//! `DELETE` tombstones, so remote Private Base replicas and peer devices retain every item intact.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use arxiph_core::ids::VaultId;
use arxiph_store::travel::{ManagedLocalVault, PurgedVaultRecord, TravelModeManager};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore as _};
use clap::{Args, Subcommand};

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    default_privatebase_options, now_unix_ms, open_and_unlock_vault, prompt_confirm,
    resolve_vault_path, stdin_is_interactive, style_heading,
};

/// Default filename beside `personal.db` storing the secret-free device-local Travel Mode manifest.
pub const TRAVEL_STATE_FILENAME: &str = "travel-mode-state.json";

/// Top-level arguments for `arx travel <subcommand>`.
#[derive(Debug, Args)]
pub struct TravelArgs {
    #[command(subcommand)]
    pub command: TravelCommand,
}

/// Supported `arx travel` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum TravelCommand {
    /// Show Travel Mode active state, purged vaults awaiting re-sync, and per-vault policies.
    Status {
        /// Path to the personal Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Optional override path for the device-local Travel Mode state manifest.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Enable Travel Mode and locally purge every managed vault not marked safe for travel
    /// (zero CRDT delete tombstones).
    Enable {
        /// Path to the personal Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Optional override path for the device-local Travel Mode state manifest.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Additional local vault database paths managed on this device (repeatable).
        #[arg(long = "secondary-vault")]
        secondary_vaults: Vec<PathBuf>,
        /// Allow purging every local vault (even if zero travel-safe vaults remain locally).
        #[arg(long)]
        allow_purge_all: bool,
        /// Confirm enabling Travel Mode without interactive prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Disable Travel Mode and re-open purged local vault replicas to re-sync from Private Base.
    Disable {
        /// Path to the personal Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Optional override path for the device-local Travel Mode state manifest.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Optional path to an off-device JSON restore manifest (array of `PurgedVaultRecord`
        /// or `TravelPurgeReport` captured from `arx travel enable --json`).
        #[arg(long)]
        restore_manifest: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Mark a vault as safe or unsafe for travel in the synced `travel_mode_policies` table.
    #[command(name = "mark-safe")]
    MarkSafe {
        /// Vault UUID to configure (defaults to the opened personal vault ID).
        #[arg(long)]
        vault_id: Option<String>,
        /// Human-readable vault name (defaults to `personal` when `--vault-id` is omitted).
        #[arg(long)]
        name: Option<String>,
        /// Optional share ID when marking a Shared Vault.
        #[arg(long)]
        share_id: Option<String>,
        /// Mark the vault as safe (`true`) or unsafe (`false`) for travel.
        #[arg(long)]
        safe: bool,
        /// Path to the personal Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Optional override path for the device-local Travel Mode state manifest.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx travel <subcommand>`.
pub async fn run_travel(args: TravelArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let state_path = resolve_travel_state_path(&vault_path, state_file_of(&args.command));
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_travel(
        &vault,
        &vault_path,
        &state_path,
        args.command,
        now_unix_ms(),
        stdin_is_interactive(),
    )
    .await;
    vault.close().await;
    outcome
}

/// Testable core implementation of `arx travel` against an already-open [`ArxiphVault`].
pub async fn execute_travel(
    vault: &ArxiphVault,
    vault_path: &Path,
    state_path: &Path,
    command: TravelCommand,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    let manager = TravelModeManager::new(vault, state_path);
    manager.ensure_schema()?;

    match command {
        TravelCommand::Status { json, .. } => {
            let state = manager.load_state()?;
            let policies = manager.list_policies()?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "state": state,
                    "policies": policies,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing travel status JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Travel Mode Status"));
            let _ = writeln!(
                out,
                "  Active:        {}",
                if state.active { "yes" } else { "no" }
            );
            let _ = writeln!(out, "  Purged Local:  {}", state.purged_vaults.len());
            let _ = writeln!(out, "  Policies:      {}", policies.len());
            for p in &policies {
                let _ = writeln!(
                    out,
                    "    {} ({}) — safe_for_travel={}",
                    p.vault_name, p.vault_id, p.safe_for_travel
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        TravelCommand::Enable {
            secondary_vaults,
            allow_purge_all,
            yes,
            json,
            ..
        } => {
            if !yes {
                if allow_prompt && stdin_is_interactive() {
                    let ok = prompt_confirm(
                        "Enable Travel Mode and remove non-safe local vault files from this device? \
                         (Zero CRDT tombstones are issued; remote Private Base copies stay intact.)",
                        false,
                    )?;
                    if !ok {
                        return Err(CliError::usage("Travel Mode activation canceled by user"));
                    }
                } else {
                    return Err(CliError::usage(
                        "enabling Travel Mode requires --yes in non-interactive mode",
                    ));
                }
            }

            let mut managed = vec![ManagedLocalVault {
                vault_id: vault.vault_id(),
                vault_name: vault_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("personal")
                    .to_owned(),
                db_path: vault_path.to_path_buf(),
                share_id: None,
                resync_peers: Vec::new(),
                virtual_device_endpoint: None,
                handle: None,
            }];

            for sec_path in secondary_vaults {
                let sec_vault = open_and_unlock_vault(&sec_path, allow_prompt).await?;
                let sec_id = sec_vault.vault_id();
                let sec_name = sec_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("shared")
                    .to_owned();
                managed.push(ManagedLocalVault {
                    vault_id: sec_id,
                    vault_name: sec_name,
                    db_path: sec_path,
                    share_id: None,
                    resync_peers: Vec::new(),
                    virtual_device_endpoint: None,
                    handle: Some(sec_vault),
                });
            }

            let report = manager
                .enable_travel_mode_with_options(managed, now_ms, allow_purge_all)
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&report).map_err(|err| {
                    CliError::general(format!("failed serializing travel enable JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Travel Mode enabled: kept {} safe vault(s), locally purged {} vault(s) ({} file(s) removed; zero CRDT delete tombstones).",
                report.kept_vault_ids.len(),
                report.purged_vaults.len(),
                report.files_removed
            )))
        }
        TravelCommand::Disable {
            restore_manifest,
            json,
            ..
        } => {
            let restore_records = match restore_manifest {
                Some(path) => load_restore_manifest(&path)?,
                None => Vec::new(),
            };
            let report = manager
                .disable_travel_mode(&restore_records, now_ms, |rec| {
                    let mut pb_opts = default_privatebase_options();
                    if let Some(ref vd) = rec.virtual_device_endpoint {
                        pb_opts = pb_opts.virtual_device(vd.clone());
                    }
                    VaultOpenOptions::new(rec.vault_name.clone())
                        .with_profile(VaultProfile::platform_default())
                        .with_privatebase_options(pb_opts)
                })
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&report).map_err(|err| {
                    CliError::general(format!("failed serializing travel disable JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Travel Mode disabled: {} vault(s) restored, {} pending background re-sync.",
                report.restored_vault_ids.len(),
                report.pending_resync_vault_ids.len()
            )))
        }
        TravelCommand::MarkSafe {
            vault_id,
            name,
            share_id,
            safe,
            json,
            ..
        } => {
            let target_id = match vault_id.as_deref() {
                Some(raw) => VaultId::parse_str(raw.trim())
                    .map_err(|err| CliError::usage(format!("invalid --vault-id '{raw}': {err}")))?,
                None => vault.vault_id(),
            };
            let target_name = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("personal");
            let policy = manager.set_vault_safe_for_travel(
                target_id,
                target_name,
                share_id.as_deref(),
                safe,
                now_ms,
            )?;
            if json {
                let text = serde_json::to_string_pretty(&policy).map_err(|err| {
                    CliError::general(format!("failed serializing travel policy JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Updated Travel Mode policy for '{}' ({}): safe_for_travel={}.",
                policy.vault_name, policy.vault_id, policy.safe_for_travel
            )))
        }
    }
}

fn load_restore_manifest(path: &Path) -> Result<Vec<PurgedVaultRecord>, CliError> {
    let raw = std::fs::read(path).map_err(|err| {
        CliError::general(format!(
            "failed reading Travel Mode restore manifest '{}': {err}",
            path.display()
        ))
    })?;
    if let Ok(records) = serde_json::from_slice::<Vec<PurgedVaultRecord>>(&raw) {
        return Ok(records);
    }
    let report: arxiph_store::TravelPurgeReport = serde_json::from_slice(&raw).map_err(|err| {
        CliError::usage(format!(
            "invalid Travel Mode restore manifest '{}': {err}",
            path.display()
        ))
    })?;
    Ok(report.purged_vaults)
}

fn resolve_travel_state_path(vault_path: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(TRAVEL_STATE_FILENAME)
}

fn vault_path_of(cmd: &TravelCommand) -> Option<&Path> {
    match cmd {
        TravelCommand::Status { vault, .. }
        | TravelCommand::Enable { vault, .. }
        | TravelCommand::Disable { vault, .. }
        | TravelCommand::MarkSafe { vault, .. } => vault.as_deref(),
    }
}

fn state_file_of(cmd: &TravelCommand) -> Option<&Path> {
    match cmd {
        TravelCommand::Status { state_file, .. }
        | TravelCommand::Enable { state_file, .. }
        | TravelCommand::Disable { state_file, .. }
        | TravelCommand::MarkSafe { state_file, .. } => state_file.as_deref(),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        travel: TravelArgs,
    }

    #[test]
    fn clap_parses_all_travel_subcommands() {
        for argv in [
            vec!["arx", "status", "--json"],
            vec!["arx", "enable", "--yes"],
            vec!["arx", "disable"],
            vec!["arx", "mark-safe", "--safe", "--name", "Personal"],
        ] {
            TestCli::try_parse_from(argv).expect("parse travel subcommand");
        }
    }
}
