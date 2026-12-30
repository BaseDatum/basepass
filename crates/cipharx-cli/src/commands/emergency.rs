// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx emergency <list|invite|revoke>` command wrapping
//! `cipharx_store::emergency::EmergencyAccessManager` (`§4.8`, `T40`).
//!
//! ## Zero-Escrow Architecture
//! CiphArx never uses server-side key escrow. Emergency Access waiting periods (`1h..=30d`) are
//! enforced client-side by the guardian's and owner's CiphArx apps over the synced Private Base
//! CRDT grant table, and the vault owner can reject or revoke any pending request during the
//! waiting period.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use cipharx_store::CipharxVault;
use cipharx_store::emergency::{
    DEFAULT_EMERGENCY_WAIT_SECS, EmergencyAccessLevel, EmergencyAccessManager,
    EmergencyGrantRecord, MAX_EMERGENCY_WAIT_SECS, MIN_EMERGENCY_WAIT_SECS,
};
use clap::{Args, Subcommand, ValueEnum};
use uuid::Uuid;

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_ms, open_and_unlock_vault, resolve_vault_path, style_dim, style_heading,
};

/// Plain-language architecture notice required by owner ruling (zero key escrow).
pub const EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE: &str = "Note: Waiting periods are enforced by the guardian's and owner's CiphArx apps over the CRDT grant table, not by a server. You can reject or revoke an active request at any time during the waiting period.";

/// Top-level arguments for `cx emergency <subcommand>`.
#[derive(Debug, Args)]
pub struct EmergencyArgs {
    #[command(subcommand)]
    pub command: EmergencyCommand,
}

/// CLI access-level selector mapped onto [`EmergencyAccessLevel`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliEmergencyLevel {
    #[default]
    #[value(name = "view")]
    ViewOnly,
    #[value(name = "takeover")]
    Takeover,
}

impl From<CliEmergencyLevel> for EmergencyAccessLevel {
    fn from(value: CliEmergencyLevel) -> Self {
        match value {
            CliEmergencyLevel::ViewOnly => Self::ViewOnly,
            CliEmergencyLevel::Takeover => Self::Takeover,
        }
    }
}

/// Supported `cx emergency` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum EmergencyCommand {
    /// List Emergency Access guardian grants for this vault (metadata only).
    List {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Invite a trusted guardian with a client-enforced waiting period (`1h..=30d`).
    Invite {
        /// Guardian identifier (e.g. share address, email, or handle).
        #[arg(long = "guardian-id")]
        guardian_id: String,
        /// Human-readable guardian display label.
        #[arg(long)]
        label: String,
        /// Access level granted once approved or wait period elapses (`view` or `takeover`).
        #[arg(long, value_enum, default_value_t = CliEmergencyLevel::ViewOnly)]
        level: CliEmergencyLevel,
        /// Waiting period in seconds (`3600..=2592000`; default: 7 days = 604800).
        #[arg(long, default_value_t = DEFAULT_EMERGENCY_WAIT_SECS)]
        wait_secs: u64,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Permanently revoke an Emergency Access guardian grant and wipe its sealed envelope.
    Revoke {
        /// Emergency grant UUID from `cx emergency list`.
        grant_id: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `cx emergency <subcommand>`.
pub async fn run_emergency(args: EmergencyArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_emergency(&vault, args.command, now_unix_ms());
    vault.close().await;
    outcome
}

/// Testable core implementation of `cx emergency` against an already-open [`CipharxVault`].
pub fn execute_emergency(
    vault: &CipharxVault,
    command: EmergencyCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    let manager = EmergencyAccessManager::new(vault);
    manager.ensure_schema()?;

    match command {
        EmergencyCommand::List { json, .. } => {
            let grants = manager.list_grants()?;
            format_grant_list(&grants, json)
        }
        EmergencyCommand::Invite {
            guardian_id,
            label,
            level,
            wait_secs,
            json,
            ..
        } => {
            if !(MIN_EMERGENCY_WAIT_SECS..=MAX_EMERGENCY_WAIT_SECS).contains(&wait_secs) {
                return Err(CliError::usage(format!(
                    "--wait-secs ({wait_secs}) must be between {MIN_EMERGENCY_WAIT_SECS} (1h) and {MAX_EMERGENCY_WAIT_SECS} (30d)"
                )));
            }
            let record =
                manager.invite_guardian(&guardian_id, &label, level.into(), wait_secs, now_ms)?;
            if json {
                let doc = serde_json::json!({
                    "grant": record,
                    "enforcement_note": EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE,
                });
                let text = serde_json::to_string_pretty(&doc).map_err(|err| {
                    CliError::general(format!("failed serializing emergency invite JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Invited Emergency Guardian"));
            let _ = writeln!(out, "  Grant ID:     {}", record.grant_id);
            let _ = writeln!(
                out,
                "  Guardian:     {} ({})",
                record.guardian_label, record.guardian_id
            );
            let _ = writeln!(out, "  Access Level: {}", record.access_level.as_str());
            let _ = writeln!(out, "  Wait Period:  {}s", record.wait_period_secs);
            let _ = write!(
                out,
                "  {}",
                style_dim(EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE)
            );
            Ok(CommandOutput::stdout(out))
        }
        EmergencyCommand::Revoke { grant_id, json, .. } => {
            let id = Uuid::parse_str(grant_id.trim()).map_err(|err| {
                CliError::usage(format!("invalid emergency grant UUID '{grant_id}': {err}"))
            })?;
            let revoked = manager.revoke_grant(id, now_ms)?;
            if json {
                let text = serde_json::to_string_pretty(&revoked).map_err(|err| {
                    CliError::general(format!("failed serializing emergency revoke JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Revoked Emergency Access grant {} ({}) and wiped its sealed envelope.",
                revoked.grant_id, revoked.guardian_label
            )))
        }
    }
}

fn format_grant_list(
    grants: &[EmergencyGrantRecord],
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let doc = serde_json::json!({
            "grants": grants,
            "enforcement_note": EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE,
        });
        let text = serde_json::to_string_pretty(&doc).map_err(|err| {
            CliError::general(format!("failed serializing emergency list JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(text));
    }

    if grants.is_empty() {
        return Ok(CommandOutput::stdout(format!(
            "No Emergency Access guardians configured.\n{}",
            style_dim(EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE)
        )));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        style_heading(&format!(
            "{:<36}  {:<18}  {:<10}  {:<10}  GUARDIAN",
            "GRANT ID", "STATUS", "LEVEL", "WAIT"
        ))
    );
    for g in grants {
        let _ = writeln!(
            out,
            "{:<36}  {:<18}  {:<10}  {:<10}  {} ({})",
            g.grant_id,
            g.status.as_str(),
            g.access_level.as_str(),
            format!("{}s", g.wait_period_secs),
            g.guardian_label,
            g.guardian_id
        );
    }
    let _ = write!(
        out,
        "\n{}",
        style_dim(EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE)
    );
    Ok(CommandOutput::stdout(out))
}

fn vault_path_of(cmd: &EmergencyCommand) -> Option<&Path> {
    match cmd {
        EmergencyCommand::List { vault, .. }
        | EmergencyCommand::Invite { vault, .. }
        | EmergencyCommand::Revoke { vault, .. } => vault.as_deref(),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        emergency: EmergencyArgs,
    }

    #[test]
    fn clap_parses_all_emergency_subcommands_and_note_avoids_escrow_language() {
        for argv in [
            vec!["cx", "list", "--json"],
            vec![
                "cx",
                "invite",
                "--guardian-id",
                "alice@example.com",
                "--label",
                "Alice",
                "--level",
                "takeover",
                "--wait-secs",
                "86400",
            ],
            vec!["cx", "revoke", "01960000-0000-7000-8000-000000000001"],
        ] {
            TestCli::try_parse_from(argv).expect("parse emergency subcommand");
        }

        assert!(EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE.contains("enforced by"));
        assert!(EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE.contains("revoke"));
        assert!(!EMERGENCY_ACCESS_APP_ENFORCEMENT_NOTE.contains("escrow"));
    }
}
