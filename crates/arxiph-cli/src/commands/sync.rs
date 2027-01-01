// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx sync <status|inspect|now|invite|join|lan-offer|lan-join|peers>` command wrapping
//! `arxiph-store`'s Private Base sync, device linking, and offline LAN pairing APIs (`§4.2`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use clap::{Args, Subcommand, ValueEnum};
use privatebase::LanPairingPurpose;

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    default_privatebase_options, ensure_master_password_configured, open_and_unlock_vault,
    resolve_vault_path, style_dim, style_heading,
};

/// Top-level arguments for `arx sync <subcommand>`.
#[derive(Debug, Args)]
pub struct SyncArgs {
    #[command(subcommand)]
    pub command: SyncCommand,
}

/// Offline LAN pairing purpose selector for `arx sync lan-offer`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliLanPairingPurpose {
    #[default]
    #[value(name = "enrol")]
    EnrolDevice,
    #[value(name = "reconnect")]
    Reconnect,
    #[value(name = "share")]
    AcceptShare,
}

impl From<CliLanPairingPurpose> for LanPairingPurpose {
    fn from(value: CliLanPairingPurpose) -> Self {
        match value {
            CliLanPairingPurpose::EnrolDevice => Self::EnrolDevice,
            CliLanPairingPurpose::Reconnect => Self::Reconnect,
            CliLanPairingPurpose::AcceptShare => Self::AcceptShare,
        }
    }
}

/// Supported `arx sync` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum SyncCommand {
    /// Display real-time Private Base sync status, peer counts, parked updates, and relay balance.
    Status {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output (`VaultSyncSummary`).
        #[arg(long)]
        json: bool,
    },
    /// Inspect detailed Private Base sync diagnostics, devices, WAL health, and blocking causes.
    Inspect {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output (`SyncInspectorReport`).
        #[arg(long)]
        json: bool,
    },
    /// Flush local changes to and catch up from the configured Virtual Device immediately.
    Now {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output (`VaultSyncSummary`).
        #[arg(long)]
        json: bool,
    },
    /// Mint a single-use device enrolment invite token (`PrivateBase::invite`) to link another device.
    Invite {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Join an existing Arxiph account on this device using a single-use device invite token.
    Join {
        /// Single-use device enrolment invite token from `arx sync invite`.
        token: String,
        /// Target local vault database path (defaults to OS Arxiph data directory).
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Create a single-use 300-second offline LAN pairing payload (`privatebase-lan-pair://v1/...`).
    #[command(name = "lan-offer")]
    LanOffer {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Pairing purpose (`enrol`, `reconnect`, or `share`).
        #[arg(long, value_enum, default_value_t = CliLanPairingPurpose::EnrolDevice)]
        purpose: CliLanPairingPurpose,
        /// Emit structured JSON output (`LanPairingOffer`).
        #[arg(long)]
        json: bool,
    },
    /// Enrol this device offline over LAN using a `privatebase-lan-pair://v1/...` payload.
    #[command(name = "lan-join")]
    LanJoin {
        /// Offline LAN pairing payload string (`privatebase-lan-pair://v1/...`).
        payload: String,
        /// Optional confirmation timeout in milliseconds.
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List permanently paired known peers recorded in Private Base `_privatebase_known_peers`.
    Peers {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output (`Vec<KnownPeerRecord>`).
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx sync <subcommand>`.
pub async fn run_sync(args: SyncArgs) -> Result<CommandOutput, CliError> {
    match args.command {
        SyncCommand::Join { token, vault, json } => {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("device invite token must not be empty"));
            }
            let vault_path = resolve_vault_path(vault.as_deref())?;
            let vault_name = vault_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("personal")
                .to_owned();
            let options = VaultOpenOptions::new(vault_name)
                .with_profile(VaultProfile::platform_default())
                .with_privatebase_options(default_privatebase_options());

            let joined = ArxiphVault::join_with_invite(&vault_path, trimmed, options).await?;
            // A joined vault has no unlock method: creating its master password is mandatory.
            if let Err(err) = ensure_master_password_configured(&joined, true) {
                joined.close().await;
                return Err(err);
            }
            let summary = joined.sync_summary()?;
            joined.close().await;

            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "vault_path": vault_path.display().to_string(),
                    "sync": summary,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing sync join JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Joined vault at '{}' ({}; {} peer(s)).",
                vault_path.display(),
                summary.label,
                summary.connected_peers
            )))
        }
        SyncCommand::LanJoin {
            payload,
            timeout_ms,
            json,
        } => {
            let trimmed = payload.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("LAN pairing payload must not be empty"));
            }
            let result = ArxiphVault::accept_lan_pairing_enrol(trimmed, timeout_ms).await?;
            let remote_peer_hex = hex::encode(result.remote_peer_id.as_bytes());
            if json {
                let doc = serde_json::json!({
                    "purpose": result.purpose.as_str(),
                    "remote_peer_id": remote_peer_hex,
                    "database_name": result.database_name,
                    "enrolled": result.joined_credentials.is_some(),
                });
                let text = serde_json::to_string_pretty(&doc).map_err(|err| {
                    CliError::general(format!("failed serializing lan-join JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Completed offline LAN pairing ({}) with peer {}.",
                result.purpose.as_str(),
                remote_peer_hex
            )))
        }
        other => {
            let vault_path = resolve_vault_path(vault_path_of(&other))?;
            let vault = open_and_unlock_vault(&vault_path, true).await?;
            let outcome = execute_sync(&vault, other).await;
            vault.close().await;
            outcome
        }
    }
}

/// Testable core implementation of `arx sync` against an already-open [`ArxiphVault`].
pub async fn execute_sync(
    vault: &ArxiphVault,
    command: SyncCommand,
) -> Result<CommandOutput, CliError> {
    match command {
        SyncCommand::Status { json, .. } => {
            let summary = vault.sync_summary()?;
            format_sync_summary(&summary, json)
        }
        SyncCommand::Inspect { json, .. } => {
            let report = vault.inspect_sync_report()?;
            if json {
                let text = serde_json::to_string_pretty(&report).map_err(|err| {
                    CliError::general(format!("failed serializing sync inspector JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Sync Inspector Report"));
            let _ = writeln!(out, "  Database:        {}", report.database_name);
            let _ = writeln!(out, "  Local Device:    {}", report.local_device_id);
            let _ = writeln!(out, "  Fully Synced:    {}", report.fully_synced);
            let _ = writeln!(out, "  Stuck:           {}", report.is_stuck);
            let _ = writeln!(out, "  Queued Local:    {}", report.queued_local_changes);
            let _ = writeln!(out, "  Parked Changes:  {}", report.parked_changes);
            let _ = writeln!(
                out,
                "  Missing Blobs:   {} ({} bytes)",
                report.missing_blobs, report.missing_blob_bytes
            );
            let _ = writeln!(out, "  Known Devices:   {}", report.devices.len());
            if !report.why_not_syncing.is_empty() {
                let _ = writeln!(out, "  Blocking Causes: {}", report.why_not_syncing.len());
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        SyncCommand::Now { json, .. } => {
            let summary = vault.sync_now_virtual_device().await?;
            format_sync_summary(&summary, json)
        }
        SyncCommand::Invite { json, .. } => {
            let invite = vault.create_device_invite()?;
            if json {
                let doc = serde_json::json!({
                    "invite_token": invite.expose_secret(),
                });
                let text = serde_json::to_string_pretty(&doc).map_err(|err| {
                    CliError::general(format!("failed serializing device invite JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                style_heading("Single-use device enrolment invite:")
            );
            let _ = writeln!(out, "  {}", invite.expose_secret());
            let _ = write!(
                out,
                "  {}",
                style_dim("Run `arx sync join <TOKEN>` on the new device; keep this token secret.")
            );
            Ok(CommandOutput::stdout(out))
        }
        SyncCommand::LanOffer { purpose, json, .. } => {
            let offer = vault.create_lan_pairing_offer(purpose.into())?;
            if json {
                let text = serde_json::to_string_pretty(&offer).map_err(|err| {
                    CliError::general(format!("failed serializing LAN offer JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Offline LAN Pairing Offer"));
            let _ = writeln!(out, "  Purpose:    {}", offer.purpose.as_str());
            let _ = writeln!(out, "  Peer Addr:  {}", offer.peer_addr_compact);
            let _ = writeln!(
                out,
                "  Expires At: {} (unix secs)",
                offer.expires_at_unix_secs
            );
            let _ = writeln!(out, "  Payload:    {}", offer.payload);
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        SyncCommand::Peers { json, .. } => {
            let peers = vault.known_peers()?;
            if json {
                let text = serde_json::to_string_pretty(&peers).map_err(|err| {
                    CliError::general(format!("failed serializing peers JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if peers.is_empty() {
                return Ok(CommandOutput::stdout("No paired peers recorded."));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Known Paired Peers"));
            for p in &peers {
                let _ = writeln!(
                    out,
                    "  {}  ({})  last_seen={}",
                    p.peer_addr_compact,
                    p.purpose.as_str(),
                    p.last_seen_unix_secs
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        SyncCommand::Join { .. } | SyncCommand::LanJoin { .. } => Err(CliError::usage(
            "join and lan-join operate before a local vault is opened; invoke via `arx sync join` / `arx sync lan-join`",
        )),
    }
}

fn format_sync_summary(
    summary: &arxiph_store::VaultSyncSummary,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(summary).map_err(|err| {
            CliError::general(format!("failed serializing sync summary JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(text));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("Private Base Sync Status"));
    let _ = writeln!(out, "  State:           {}", summary.label);
    let _ = writeln!(out, "  Sync Running:    {}", summary.is_sync_running);
    let _ = writeln!(out, "  Fully Synced:    {}", summary.fully_synced);
    let _ = writeln!(out, "  Connected Peers: {}", summary.connected_peers);
    let _ = writeln!(out, "  Pending Changes: {}", summary.pending_changes);
    let _ = writeln!(out, "  Parked Updates:  {}", summary.parked_updates);
    if let Some(ref addr) = summary.local_peer_addr {
        let _ = writeln!(out, "  This Device:     {addr}");
    }
    if let Some(ref vd) = summary.virtual_device_endpoint {
        let _ = writeln!(out, "  Virtual Device:  {vd}");
    }
    if let Some(bal) = &summary.relay_balance {
        let _ = writeln!(out, "  {}:", bal.title());
        if bal.scope() != arxiph_store::RelayBalanceScope::Exempt {
            let _ = writeln!(
                out,
                "    {} of {} used",
                format_bytes(bal.used_bytes),
                format_bytes(bal.limit_bytes)
            );
        }
        let _ = writeln!(out, "    {}", bal.note());
        if let Some(refill) = bal.refill_label() {
            let _ = writeln!(out, "    {refill}");
        }
    }
    let _ = writeln!(out, "  Devices Syncing:");
    if summary.devices.is_empty() {
        let _ = writeln!(out, "    No other device connected yet.");
    }
    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(u64::MAX);
    for device in &summary.devices {
        let path = device
            .last_path
            .map_or(String::new(), |p| format!(" · last link: {}", p.label()));
        let _ = writeln!(
            out,
            "    {}: {}{path} · {}",
            device.device_label().inline(),
            device.state.label(),
            device.last_sync_label(now_ms)
        );
    }
    for cond in &summary.blocking_conditions {
        let _ = writeln!(out, "  Attention:       {cond}");
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

/// Human byte size (`1.5 MB`, decimal units).
fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn vault_path_of(cmd: &SyncCommand) -> Option<&Path> {
    match cmd {
        SyncCommand::Status { vault, .. }
        | SyncCommand::Inspect { vault, .. }
        | SyncCommand::Now { vault, .. }
        | SyncCommand::Invite { vault, .. }
        | SyncCommand::Join { vault, .. }
        | SyncCommand::LanOffer { vault, .. }
        | SyncCommand::Peers { vault, .. } => vault.as_deref(),
        SyncCommand::LanJoin { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        sync: SyncArgs,
    }

    #[test]
    fn clap_parses_all_sync_subcommands() {
        for argv in [
            vec!["arx", "status", "--json"],
            vec!["arx", "inspect"],
            vec!["arx", "now"],
            vec!["arx", "invite"],
            vec!["arx", "join", "privatebase://invite/v1/test"],
            vec!["arx", "lan-offer", "--purpose", "enrol"],
            vec!["arx", "lan-join", "privatebase-lan-pair://v1/test"],
            vec!["arx", "peers"],
        ] {
            TestCli::try_parse_from(argv).expect("parse sync subcommand");
        }
    }
}
