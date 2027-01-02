// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx shared <list|create|accept|invite|members|set-role|evict|leave|evidence>` command
//! wrapping `arxiph_store::shared::{SharedVaultManager, rbac}` (`§4.2`, `§4.8`, `G05`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use arxiph_crypto::recipient::RecipientPublicKey;
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_store::ArxiphVault;
use arxiph_store::shared::rbac::{
    create_shared_vault_with_id, leave_shared_vault, list_pending_share_offers,
    list_rejected_writes,
};
use arxiph_store::shared::{
    SharedVaultManager, VaultRole, allocate_shared_vault_db_path, is_personal_vault_name,
    is_personal_vault_path,
};
use clap::{Args, Subcommand, ValueEnum};
use privatebase::evidence::Period;
use privatebase::shares::{AcceptShareDestination, ShareMode, ShareOptions};
use privatebase::sync_engine::EngineDatabaseAccess as _;

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    DEFAULT_SECRET_FILE_MODE, now_unix_secs, open_and_unlock_vault, resolve_vault_path, style_dim,
    style_heading, write_secret_file_atomic,
};

/// Top-level arguments for `arx shared <subcommand>`.
#[derive(Debug, Args)]
pub struct SharedArgs {
    #[command(subcommand)]
    pub command: SharedCommand,
}

/// CLI role selector mapped onto [`VaultRole`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliVaultRole {
    #[value(name = "owner")]
    Owner,
    #[value(name = "admin")]
    Admin,
    #[default]
    #[value(name = "editor")]
    Editor,
    #[value(name = "viewer")]
    Viewer,
}

impl From<CliVaultRole> for VaultRole {
    fn from(value: CliVaultRole) -> Self {
        match value {
            CliVaultRole::Owner => Self::Owner,
            CliVaultRole::Admin => Self::Admin,
            CliVaultRole::Editor => Self::Editor,
            CliVaultRole::Viewer => Self::Viewer,
        }
    }
}

/// Supported `arx shared` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum SharedCommand {
    /// List active Shared Vaults and any pending incoming share offers.
    List {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Create a new roles-mode Shared Vault and print its share ID and single-use invite URI.
    Create {
        /// Display label / hint for the new Shared Vault.
        #[arg(long)]
        name: String,
        /// Initial invitee role (`owner`, `admin`, `editor`, `viewer`; default: `editor`).
        #[arg(long, value_enum, default_value_t = CliVaultRole::Editor)]
        role: CliVaultRole,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Accept a single-use `privatebase://share/v1/...` Shared Vault invite URI.
    Accept {
        /// Single-use share invite URI.
        invite_uri: String,
        /// Local database name for the accepted Shared Vault (e.g. `team-ops`).
        #[arg(long)]
        name: String,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Invite an additional member to an existing Shared Vault (`<= 50` members).
    Invite {
        /// Shared Vault `share_id`.
        share_id: String,
        /// Role assigned to the invited member (`owner`, `admin`, `editor`, `viewer`).
        #[arg(long, value_enum, default_value_t = CliVaultRole::Editor)]
        role: CliVaultRole,
        /// Optional member label hint.
        #[arg(long)]
        label: Option<String>,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List active members, roles, and any rejected writes for a Shared Vault.
    Members {
        /// Shared Vault `share_id`.
        share_id: String,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Update an existing member's RBAC role in a Shared Vault.
    #[command(name = "set-role")]
    SetRole {
        /// Shared Vault `share_id`.
        share_id: String,
        /// Hex member ID from `arx shared members`.
        member_id: String,
        /// New role (`owner`, `admin`, `editor`, `viewer`).
        #[arg(long, value_enum)]
        role: CliVaultRole,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Evict a member from a Shared Vault, rotate VaultItemKey and per-item/attachment keys,
    /// re-encrypt all item bodies and attachments, and seal level-matched PQ key handoffs.
    Evict {
        /// Shared Vault `share_id`.
        share_id: String,
        /// Hex member ID from `arx shared members`.
        member_id: String,
        /// Request advisory wipe of the removed member's local copy.
        #[arg(long)]
        wipe: bool,
        /// Explicit recipient public key for a remaining member (`<member_id_hex>=<pk_hex>`).
        /// When omitted, registered keys are loaded from `vault_key_participants`.
        #[arg(long = "recipient-key")]
        recipient_keys: Vec<String>,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Voluntarily leave a Shared Vault (refused for the last remaining Owner).
    Leave {
        /// Shared Vault `share_id`.
        share_id: String,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Export and offline-verify a tamper-evident `.pbevidence` compliance pack for a Shared Vault.
    Evidence {
        /// Shared Vault `share_id`.
        share_id: String,
        /// Destination path for the verified `.pbevidence` JSONL pack (`0600` on Unix).
        #[arg(long)]
        out: PathBuf,
        /// Trailing window in whole UTC days ending now (mutually exclusive with `--quarter`).
        #[arg(long, conflicts_with = "quarter")]
        days: Option<u64>,
        /// Calendar quarter in `YYYY-Q[1-4]` format (e.g. `2026-Q1`).
        #[arg(long, conflicts_with = "days")]
        quarter: Option<String>,
        /// Path to a JSON file containing pinned hybrid (Ed25519 + ML-DSA-65) time-attestor
        /// verifying keys required for offline evidence verification.
        #[arg(long)]
        attestor_keys: Option<PathBuf>,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx shared <subcommand>`.
pub async fn run_shared(args: SharedArgs) -> Result<CommandOutput, CliError> {
    let (vault_path, create_parent) = resolve_shared_command_vault_path(&args.command)?;
    if create_parent
        && let Some(parent) = vault_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            CliError::general(format!(
                "failed creating shared vaults directory '{}': {err}",
                parent.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_shared(&vault, args.command, now_unix_secs()).await;
    vault.close().await;
    outcome
}

/// Resolve the SQLite vault path for a `SharedCommand`, ensuring `create` and `accept` never
/// operate on `personal.db`.
///
/// Returns `(path, create_parent_dir)`. When `--vault` is omitted on `create` or `accept` and the
/// default vault path points to `personal.db`, allocates a dedicated non-personal SQLite database
/// under `<data_dir>/shared/`. Explicit `--vault personal.db` is unconditionally refused.
fn resolve_shared_command_vault_path(cmd: &SharedCommand) -> Result<(PathBuf, bool), CliError> {
    match cmd {
        SharedCommand::Create { name, vault, .. } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("--name must not be empty"));
            }
            resolve_dedicated_shared_path(vault.as_deref(), trimmed, "shared directly")
        }
        SharedCommand::Accept { name, vault, .. } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("--name must not be empty"));
            }
            if is_personal_vault_name(trimmed) {
                return Err(CliError::usage(
                    "--name cannot be 'personal' or 'personal.db'",
                ));
            }
            resolve_dedicated_shared_path(vault.as_deref(), trimmed, "used as a shared vault")
        }
        _ => Ok((resolve_vault_path(vault_path_of(cmd))?, false)),
    }
}

fn resolve_dedicated_shared_path(
    explicit: Option<&Path>,
    display_name: &str,
    action_desc: &str,
) -> Result<(PathBuf, bool), CliError> {
    if explicit.is_none() {
        let default_path = resolve_vault_path(None)?;
        return resolve_dedicated_shared_path_with_default(
            None,
            &default_path,
            display_name,
            action_desc,
        );
    }
    resolve_dedicated_shared_path_with_default(
        explicit,
        Path::new(""),
        display_name,
        action_desc,
    )
}

fn resolve_dedicated_shared_path_with_default(
    explicit: Option<&Path>,
    default_path: &Path,
    display_name: &str,
    action_desc: &str,
) -> Result<(PathBuf, bool), CliError> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(CliError::usage("--vault path must not be empty"));
        }
        if is_personal_vault_path(path) {
            return Err(CliError::usage(format!(
                "personal.db cannot be {action_desc}; omit --vault to allocate a dedicated shared vault database or pass a non-personal --vault path"
            )));
        }
        return Ok((path.to_path_buf(), false));
    }

    if is_personal_vault_path(default_path) {
        let base_dir = default_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dedicated = allocate_shared_vault_db_path(base_dir, display_name)?;
        return Ok((dedicated, true));
    }
    Ok((default_path.to_path_buf(), false))
}

/// Testable core implementation of `arx shared` against an already-open [`ArxiphVault`].
pub async fn execute_shared(
    vault: &ArxiphVault,
    command: SharedCommand,
    now_secs: u64,
) -> Result<CommandOutput, CliError> {
    let manager = SharedVaultManager::new(vault);
    match command {
        SharedCommand::List { json, .. } => {
            let shares = vault
                .privatebase()
                .shares()
                .map_err(arxiph_store::StoreError::from_privatebase)?;
            let pending = list_pending_share_offers(vault)?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "shares": shares,
                    "pending_offers": pending,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing shared vaults JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if shares.is_empty() && pending.is_empty() {
                return Ok(CommandOutput::stdout("No shared vaults or pending offers."));
            }
            let mut out = String::new();
            if !shares.is_empty() {
                let _ = writeln!(out, "{}", style_heading("Shared Vaults"));
                for s in &shares {
                    let _ = writeln!(out, "  {}  ({:?})", s.id.to_hex(), s.state);
                }
            }
            if !pending.is_empty() {
                let _ = writeln!(out, "{}", style_heading("Pending Share Offers"));
                for offer in &pending {
                    let _ = writeln!(out, "  {offer:?}");
                }
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        SharedCommand::Create {
            name, role, json, ..
        } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("--name must not be empty"));
            }
            let vault_role: VaultRole = role.into();
            let options = ShareOptions {
                mode: if vault_role.can_write_items() {
                    ShareMode::Edit
                } else {
                    ShareMode::Read
                },
                display_hint: Some(trimmed.to_owned()),
                role: Some(vault_role.to_privatebase()),
                ..ShareOptions::default()
            };
            let (share_id, invite_uri) = create_shared_vault_with_id(vault, options).await?;
            let vault_db_path = vault
                .privatebase()
                .database()
                .ok()
                .map(|db| db.db_path().display().to_string());
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "share_id": share_id,
                    "name": trimmed,
                    "role": vault_role,
                    "vault_path": vault_db_path,
                    "invite_uri": invite_uri.expose_secret(),
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing shared create JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Created Shared Vault"));
            let _ = writeln!(out, "  Name:       {trimmed}");
            let _ = writeln!(out, "  Share ID:   {share_id}");
            if let Some(ref db_path) = vault_db_path {
                let _ = writeln!(out, "  Vault DB:   {db_path}");
            }
            let _ = writeln!(out, "  Invite URI: {}", invite_uri.expose_secret());
            let _ = write!(
                out,
                "  {}",
                style_dim("Share this single-use invite URI securely with the intended recipient.")
            );
            Ok(CommandOutput::stdout(out))
        }
        SharedCommand::Accept {
            invite_uri,
            name,
            json,
            ..
        } => {
            let trimmed_name = name.trim();
            if trimmed_name.is_empty() {
                return Err(CliError::usage("--name must not be empty"));
            }
            if is_personal_vault_name(trimmed_name) {
                return Err(CliError::usage(
                    "--name cannot be 'personal' or 'personal.db'",
                ));
            }
            let dest = AcceptShareDestination::database(trimmed_name);
            let info = manager
                .accept_shared_vault_invite(invite_uri.trim(), dest)
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&info).map_err(|err| {
                    CliError::general(format!("failed serializing accept share JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Accepted Shared Vault '{}' (share_id={}).",
                trimmed_name,
                info.id.to_hex()
            )))
        }
        SharedCommand::Invite {
            share_id,
            role,
            label,
            json,
            ..
        } => {
            let vault_role: VaultRole = role.into();
            let invite_uri = manager
                .invite_member(share_id.trim(), vault_role.clone(), label.as_deref())
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "share_id": share_id.trim(),
                    "role": vault_role,
                    "invite_uri": invite_uri,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing invite JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Minted single-use invite for share {}:\n  {invite_uri}",
                share_id.trim()
            )))
        }
        SharedCommand::Members { share_id, json, .. } => {
            let sid = share_id.trim();
            let members = manager.list_members(sid)?;
            let rejected = list_rejected_writes(vault, sid)?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "share_id": sid,
                    "members": members,
                    "rejected_writes": rejected,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing members JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if members.is_empty() {
                return Ok(CommandOutput::stdout("No members found for this share."));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading(&format!("Members of {sid}")));
            for m in &members {
                let me = if m.is_local { " (you)" } else { "" };
                let lbl = m.label.as_deref().unwrap_or("-");
                let _ = writeln!(out, "  {}  {:?}  {lbl}{me}", m.member_id_hex, m.role);
            }
            if !rejected.is_empty() {
                let _ = writeln!(out, "  Rejected writes recorded: {}", rejected.len());
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        SharedCommand::SetRole {
            share_id,
            member_id,
            role,
            json,
            ..
        } => {
            let updated = manager
                .set_member_role(share_id.trim(), member_id.trim(), role.into())
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&updated).map_err(|err| {
                    CliError::general(format!("failed serializing set-role JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Updated member {} to {:?} in share {}.",
                updated.member_id_hex,
                updated.role,
                share_id.trim()
            )))
        }
        SharedCommand::Evict {
            share_id,
            member_id,
            wipe,
            recipient_keys,
            json,
            ..
        } => {
            let sid = share_id.trim();
            let mid = member_id.trim();
            let now_ms = now_secs.saturating_mul(1_000);
            let security_level = vault.security_level()?;
            let recipients = if recipient_keys.is_empty() {
                vault.resolve_share_recipient_keys(sid, mid)?
            } else {
                parse_recipient_key_specs(&recipient_keys)?
            };
            let issuer_sk = vault.load_or_create_signing_key(security_level, now_ms)?;
            let report = manager
                .evict_member_and_rotate_keys_with_options(
                    sid,
                    mid,
                    &recipients,
                    &issuer_sk,
                    now_ms,
                    wipe,
                )
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&report).map_err(|err| {
                    CliError::general(format!("failed serializing evict JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Evicted member {} from share {} (v{} -> v{}, {} item(s) rotated, {} attachment(s) re-encrypted, {} envelope(s), {}).\n{}",
                report.removed_member_id_hex,
                report.share_id,
                report.previous_key_version,
                report.new_key_version,
                report.items_rewrapped,
                report.attachments_reencrypted,
                report.recipient_envelopes.len(),
                report.security_level.display_label(),
                report.pb_removal_summary
            )))
        }
        SharedCommand::Leave { share_id, json, .. } => {
            let sid = share_id.trim();
            leave_shared_vault(vault, sid).await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "share_id": sid,
                    "left": true,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing leave JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!("Left Shared Vault {sid}.")))
        }
        SharedCommand::Evidence {
            share_id,
            out,
            days,
            quarter,
            attestor_keys,
            json,
            ..
        } => {
            if out.as_os_str().is_empty() {
                return Err(CliError::usage("--out path must not be empty"));
            }
            let period = resolve_evidence_period(days, quarter.as_deref(), now_secs)?;
            let verify_opts = match attestor_keys.as_deref() {
                Some(path) => {
                    let keys = arxiph_store::evidence_verify::time::load_attestor_keys_file(path)
                        .map_err(|err| {
                            CliError::usage(format!("failed loading --attestor-keys: {err}"))
                        })?;
                    arxiph_store::evidence_verify::VerifyOptions {
                        attestor_keys: keys,
                        ..arxiph_store::evidence_verify::VerifyOptions::default()
                    }
                }
                None => arxiph_store::evidence_verify::VerifyOptions::default(),
            };
            let report = manager
                .export_and_verify_evidence(share_id.trim(), period, &verify_opts)
                .await?;
            write_secret_file_atomic(&out, &report.pack_bytes, Some(DEFAULT_SECRET_FILE_MODE))?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "share_id": report.share_id,
                    "period_start_unix_secs": report.period_start_unix_secs,
                    "period_end_unix_secs": report.period_end_unix_secs,
                    "verified_offline": report.verified_offline,
                    "bytes": report.pack_bytes.len(),
                    "out": out.display().to_string(),
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing evidence JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Exported and offline-verified .pbevidence pack for share {} ({} bytes) -> '{}'.",
                report.share_id,
                report.pack_bytes.len(),
                out.display()
            )))
        }
    }
}

fn parse_recipient_key_specs(
    specs: &[String],
) -> Result<Vec<(String, RecipientPublicKey)>, CliError> {
    let mut out = Vec::with_capacity(specs.len());
    for raw in specs {
        let Some((member_raw, pk_hex)) = raw.split_once('=') else {
            return Err(CliError::usage(format!(
                "invalid --recipient-key '{raw}'; expected <member_id_hex>=<recipient_pk_hex>"
            )));
        };
        let member = member_raw.trim();
        if member.is_empty() {
            return Err(CliError::usage(
                "--recipient-key member_id_hex must not be empty",
            ));
        }
        let pk_bytes = hex::decode(pk_hex.trim()).map_err(|err| {
            CliError::usage(format!(
                "invalid hex public key in --recipient-key for '{member}': {err}"
            ))
        })?;
        let pk = RecipientPublicKey::from_bytes(&pk_bytes).map_err(|err| {
            CliError::usage(format!(
                "invalid PQ recipient public key for '{member}': {err}"
            ))
        })?;
        out.push((member.to_owned(), pk));
    }
    Ok(out)
}

fn resolve_evidence_period(
    days: Option<u64>,
    quarter: Option<&str>,
    now_secs: u64,
) -> Result<Period, CliError> {
    if let Some(q_str) = quarter {
        let trimmed = q_str.trim();
        let Some((year_s, q_s)) = trimmed
            .split_once("-Q")
            .or_else(|| trimmed.split_once("-q"))
        else {
            return Err(CliError::usage(format!(
                "invalid --quarter '{q_str}'; expected YYYY-Q1..YYYY-Q4"
            )));
        };
        let year: i32 = year_s
            .parse()
            .map_err(|_| CliError::usage(format!("invalid year in --quarter '{q_str}'")))?;
        let q: u8 = q_s
            .parse()
            .map_err(|_| CliError::usage(format!("invalid quarter in --quarter '{q_str}'")))?;
        if !(1..=4).contains(&q) {
            return Err(CliError::usage(format!(
                "quarter must be 1..=4 in '{q_str}'"
            )));
        }
        return Ok(Period::quarter(year, q));
    }

    let window_days = days.unwrap_or(30);
    if window_days == 0 {
        return Err(CliError::usage("--days must be greater than zero"));
    }
    Ok(Period::last_days(window_days, now_secs))
}

fn vault_path_of(cmd: &SharedCommand) -> Option<&Path> {
    match cmd {
        SharedCommand::List { vault, .. }
        | SharedCommand::Create { vault, .. }
        | SharedCommand::Accept { vault, .. }
        | SharedCommand::Invite { vault, .. }
        | SharedCommand::Members { vault, .. }
        | SharedCommand::SetRole { vault, .. }
        | SharedCommand::Evict { vault, .. }
        | SharedCommand::Leave { vault, .. }
        | SharedCommand::Evidence { vault, .. } => vault.as_deref(),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        shared: SharedArgs,
    }

    #[test]
    fn clap_parses_all_shared_subcommands() {
        for argv in [
            vec!["arx", "list", "--json"],
            vec!["arx", "create", "--name", "Team Ops", "--role", "admin"],
            vec![
                "arx",
                "accept",
                "privatebase://share/v1/abc",
                "--name",
                "ops",
            ],
            vec!["arx", "invite", "share-1", "--role", "viewer"],
            vec!["arx", "members", "share-1"],
            vec!["arx", "set-role", "share-1", "deadbeef", "--role", "editor"],
            vec!["arx", "evict", "share-1", "deadbeef", "--wipe"],
            vec![
                "arx",
                "evict",
                "share-1",
                "deadbeef",
                "--recipient-key",
                "cafebabe=0200",
                "--json",
            ],
            vec!["arx", "leave", "share-1"],
            vec![
                "arx",
                "evidence",
                "share-1",
                "--out",
                "/tmp/audit.pbevidence",
                "--quarter",
                "2026-Q1",
            ],
        ] {
            TestCli::try_parse_from(argv).expect("parse shared subcommand");
        }
    }

    #[test]
    fn resolve_evidence_period_parses_quarters_and_days() {
        let q = resolve_evidence_period(None, Some("2026-Q1"), 1_800_000_000).unwrap();
        assert_eq!(q, Period::quarter(2026, 1));

        let d = resolve_evidence_period(Some(7), None, 1_800_000_000).unwrap();
        assert_eq!(d, Period::last_days(7, 1_800_000_000));

        assert!(resolve_evidence_period(None, Some("2026-Q5"), 1_800_000_000).is_err());
        assert!(resolve_evidence_period(Some(0), None, 1_800_000_000).is_err());
    }

    #[test]
    fn resolve_shared_command_vault_path_refuses_personal_and_allocates_dedicated_db() {
        let personal_create = SharedCommand::Create {
            name: "Team Ops".to_owned(),
            role: CliVaultRole::Editor,
            vault: Some(PathBuf::from("/tmp/arxiph/personal.db")),
            json: false,
        };
        assert!(resolve_shared_command_vault_path(&personal_create).is_err());

        let personal_accept = SharedCommand::Accept {
            invite_uri: "privatebase://share/v1/abc".to_owned(),
            name: "ops".to_owned(),
            vault: Some(PathBuf::from("/tmp/arxiph/personal.db")),
            json: false,
        };
        assert!(resolve_shared_command_vault_path(&personal_accept).is_err());

        let personal_name_accept = SharedCommand::Accept {
            invite_uri: "privatebase://share/v1/abc".to_owned(),
            name: "personal".to_owned(),
            vault: Some(PathBuf::from("/tmp/arxiph/team.db")),
            json: false,
        };
        assert!(resolve_shared_command_vault_path(&personal_name_accept).is_err());

        let explicit_team = SharedCommand::Create {
            name: "Team Ops".to_owned(),
            role: CliVaultRole::Viewer,
            vault: Some(PathBuf::from("/tmp/arxiph/team-ops.db")),
            json: false,
        };
        let (path, create_parent) =
            resolve_shared_command_vault_path(&explicit_team).expect("explicit non-personal db");
        assert_eq!(path, PathBuf::from("/tmp/arxiph/team-ops.db"));
        assert!(!create_parent);

        let (allocated, alloc_parent) = resolve_dedicated_shared_path_with_default(
            None,
            Path::new("/tmp/arxiph/personal.db"),
            "Team Ops",
            "shared directly",
        )
        .expect("omitting --vault allocates dedicated shared db");
        assert!(alloc_parent);
        assert!(allocated.starts_with(Path::new("/tmp/arxiph/shared")));
        assert!(!is_personal_vault_path(&allocated));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn execute_shared_create_refuses_personal_db_and_allowlists_dedicated_db() {
        use std::sync::Arc;
        use std::time::Duration;

        use arxiph_store::shared::{
            PERSONAL_VAULT_DB_NAME, SHARED_VAULT_ALLOWED_TABLES, SHARED_VAULT_ITEM_TABLES,
        };
        use arxiph_store::{VaultOpenOptions, VaultProfile};
        use privatebase::roles::Writers;
        use privatebase::sync_engine::share::setup::{
            InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
            detach_share_runtime,
        };
        use privatebase::{LockConfig, Options, QuickstartKeystore};
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let hub = InMemoryRendezvousHub::new();

        let personal = ArxiphVault::open(
            tmp.path().join(PERSONAL_VAULT_DB_NAME),
            VaultOpenOptions::new("Personal")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::off())
                .with_privatebase_options(
                    Options::new()
                        .database_name("main")
                        .keystore(QuickstartKeystore::InMemoryTest)
                        .key_slot("cli-a1-personal")
                        .listen_addr("127.0.0.1:0".parse().expect("loopback"))
                        .lan_discovery(false)
                        .ephemeral(true),
                ),
        )
        .await
        .expect("open personal.db");

        let err = execute_shared(
            &personal,
            SharedCommand::Create {
                name: "Leaked Personal".to_owned(),
                role: CliVaultRole::Editor,
                vault: None,
                json: true,
            },
            1_800_000_000,
        )
        .await
        .expect_err("arx shared create must refuse personal.db");
        assert!(
            err.message.contains("personal.db"),
            "expected personal.db refusal, got: {}",
            err.message
        );
        assert!(personal.privatebase().shares().expect("shares").is_empty());

        let dedicated = ArxiphVault::open(
            tmp.path().join("team-cli.db"),
            VaultOpenOptions::new("Team CLI")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::off())
                .with_privatebase_options(
                    Options::new()
                        .database_name("team_cli")
                        .keystore(QuickstartKeystore::InMemoryTest)
                        .key_slot("cli-a1-team")
                        .listen_addr("127.0.0.1:0".parse().expect("loopback"))
                        .lan_discovery(false)
                        .ephemeral(true),
                ),
        )
        .await
        .expect("open dedicated shared vault");
        configure_share_setup(
            &dedicated.privatebase().database().expect("db"),
            ShareSetupConfig {
                app_id: [0xC1; 16],
                relay_hint: "relay://cli-a1.local:4433".to_owned(),
                handshake_timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(10),
                mailbox_transport: Some(Arc::clone(&hub) as Arc<dyn ShareMailboxTransport>),
                ..ShareSetupConfig::default()
            },
        );

        let out = execute_shared(
            &dedicated,
            SharedCommand::Create {
                name: "Team CLI".to_owned(),
                role: CliVaultRole::Viewer,
                vault: None,
                json: true,
            },
            1_800_000_000,
        )
        .await
        .expect("dedicated shared vault create succeeds");
        let parsed: serde_json::Value =
            serde_json::from_str(&out.stdout).expect("valid JSON output");
        let share_id = parsed["share_id"].as_str().expect("share_id");
        let perms = dedicated
            .privatebase()
            .permissions(share_id)
            .expect("permissions");

        let mut expected_tables: Vec<String> = SHARED_VAULT_ALLOWED_TABLES
            .iter()
            .map(|t| (*t).to_owned())
            .collect();
        expected_tables.sort();
        assert_eq!(perms.tables, expected_tables);
        assert_eq!(perms.writers.get("vault_meta"), Some(&Writers::Owner));
        for &table in SHARED_VAULT_ITEM_TABLES {
            assert_eq!(perms.writers.get(table), Some(&Writers::Editor));
        }

        detach_share_runtime(&dedicated.privatebase().database().expect("db"));
        dedicated.close().await;
        personal.close().await;
    }

    #[test]
    fn parse_recipient_key_specs_validates_hex_and_key_encoding() {
        let sk = arxiph_crypto::recipient::RecipientSecretKey::from_seed_cnsa2(&[0x44; 32]);
        let pk = sk.public_key();
        let valid_spec = format!("deadbeef={}", hex::encode(pk.to_bytes()));
        let parsed = parse_recipient_key_specs(&[valid_spec]).expect("parse valid spec");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "deadbeef");
        assert_eq!(parsed[0].1, pk);

        assert!(parse_recipient_key_specs(&["missing_equals".to_owned()]).is_err());
        assert!(parse_recipient_key_specs(&["=0200".to_owned()]).is_err());
        assert!(parse_recipient_key_specs(&["member=not-hex!".to_owned()]).is_err());
        assert!(parse_recipient_key_specs(&["member=0200".to_owned()]).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_shared_evict_rotates_keys_reencrypts_items_and_attachments_and_fails_closed() {
        use std::sync::Arc;
        use std::time::Duration;

        use arxiph_core::ItemType;
        use arxiph_core::ids::ItemId;
        use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
        use arxiph_crypto::recipient::RecipientSecretKey;
        use arxiph_crypto::secret::{SecretString, secret_bytes};
        use arxiph_store::{
            EnrolledParticipant, ParticipantKind, VaultOpenOptions, VaultProfile, VaultStore as _,
        };
        use privatebase::roles::Role;
        use privatebase::sync_engine::share::setup::{
            InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup,
            detach_share_runtime, run_live_claim_responder,
        };
        use privatebase::{LockConfig, Options, QuickstartKeystore};
        use tempfile::TempDir;

        let dir = TempDir::new().expect("tempdir");
        let hub = Arc::new(InMemoryRendezvousHub::new());
        let open_member = |slot: &str| {
            let opts = Options::new()
                .database_name("cli-team")
                .keystore(QuickstartKeystore::InMemoryTest)
                .key_slot(slot)
                .listen_addr("127.0.0.1:0".parse().expect("loopback"))
                .lan_discovery(false)
                .ephemeral(true);
            VaultOpenOptions::new("CLI Team")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::off())
                .with_privatebase_options(opts)
                .allow_unprotected_for_tests()
                .with_security_level(arxiph_crypto::SecurityLevel::Cnsa2)
        };
        let cfg_hub = |v: &ArxiphVault| {
            configure_share_setup(
                &v.privatebase().database().expect("db"),
                ShareSetupConfig {
                    app_id: [0xC3; 16],
                    relay_hint: "relay://cli-shared-evict.local:4433".to_owned(),
                    handshake_timeout: Duration::from_secs(5),
                    poll_interval: Duration::from_millis(10),
                    mailbox_transport: Some(Arc::clone(&hub) as Arc<dyn ShareMailboxTransport>),
                    ..ShareSetupConfig::default()
                },
            );
        };

        let alice = ArxiphVault::open(dir.path().join("alice.db"), open_member("cli-a"))
            .await
            .expect("open alice");
        let bob = ArxiphVault::open(dir.path().join("bob.db"), open_member("cli-b"))
            .await
            .expect("open bob");
        let carol = ArxiphVault::open(dir.path().join("carol.db"), open_member("cli-c"))
            .await
            .expect("open carol");
        cfg_hub(&alice);
        cfg_hub(&bob);
        cfg_hub(&carol);

        let now_secs = 1_798_588_800_u64;
        let now_ms = now_secs * 1_000;
        let item_id = ItemId::new_v7(now_ms, [0x12; 10]);
        let item = VaultItem::new(
            ItemMetadata::new(item_id, alice.vault_id(), ItemType::Login, "CLI Secret", now_ms),
            ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
                username: Some("ops@example.com".to_owned()),
                password: Some(SecretString::from("cli-rotated-password")),
                ..LoginItem::default()
            }))),
        )
        .expect("valid item");
        alice.put_item(&item, now_ms).await.expect("put item");
        let att_meta = alice
            .put_attachment(
                item_id,
                "token.bin",
                Some("application/octet-stream"),
                &secret_bytes(b"cli-attachment-bytes".to_vec()),
                now_ms + 1,
            )
            .await
            .expect("put attachment");

        let invite_bob = alice
            .privatebase()
            .create_share(ShareOptions {
                role: Some(Role::editor()),
                display_hint: Some("CLI Team".to_owned()),
                ..ShareOptions::default()
            })
            .await
            .expect("create share");
        let bob_accept = tokio::spawn({
            let pb = Arc::clone(bob.privatebase());
            let uri = invite_bob.clone();
            async move { pb.accept_share(&uri, AcceptShareDestination::database("cli-team")).await }
        });
        let _ = run_live_claim_responder(
            &alice.privatebase().database().expect("alice db"),
            Duration::from_secs(5),
        )
        .await;
        let bob_share = bob_accept.await.expect("join").expect("bob accept");
        let share_id = bob_share.id.to_hex();

        let invite_carol = alice
            .privatebase()
            .create_invite(&share_id, Role::editor(), Some("Carol"))
            .await
            .expect("invite carol");
        let carol_accept = tokio::spawn({
            let pb = Arc::clone(carol.privatebase());
            let uri = invite_carol.clone();
            async move { pb.accept_share(&uri, AcceptShareDestination::database("cli-team")).await }
        });
        let _ = run_live_claim_responder(
            &alice.privatebase().database().expect("alice db"),
            Duration::from_secs(5),
        )
        .await;
        let _ = carol_accept.await.expect("join").expect("carol accept");

        let members = alice.privatebase().members(&share_id).expect("members");
        let non_local: Vec<String> = members
            .iter()
            .filter(|m| !m.is_me)
            .map(|m| m.member_id.to_hex())
            .collect();
        assert_eq!(non_local.len(), 2);
        let remaining_id = non_local[0].clone();
        let evicted_id = non_local[1].clone();

        // 1. Without registered recipient key or --recipient-key, CLI eviction MUST fail closed.
        let fail_res = execute_shared(
            &alice,
            SharedCommand::Evict {
                share_id: share_id.clone(),
                member_id: evicted_id.clone(),
                wipe: true,
                recipient_keys: Vec::new(),
                vault: None,
                json: true,
            },
            now_secs + 10,
        )
        .await;
        assert!(
            fail_res.is_err(),
            "CLI arx shared evict must fail closed when remaining member has no registered key"
        );

        // 2. Register remaining member's CNSA 2.0 key and evict via CLI command.
        let remaining_sk = RecipientSecretKey::from_seed_cnsa2(&[0x91; 32]);
        alice
            .register_participant(
                &EnrolledParticipant::new(
                    remaining_id.clone(),
                    "Remaining Member",
                    ParticipantKind::Member,
                    remaining_sk.public_key(),
                ),
                now_ms + 500,
            )
            .expect("register remaining member");

        let out = execute_shared(
            &alice,
            SharedCommand::Evict {
                share_id: share_id.clone(),
                member_id: evicted_id.clone(),
                wipe: true,
                recipient_keys: Vec::new(),
                vault: None,
                json: true,
            },
            now_secs + 20,
        )
        .await
        .expect("CLI eviction with rotation succeeds");

        let report: arxiph_store::EvictionRotationReport =
            serde_json::from_str(&out.stdout).expect("parse EvictionRotationReport JSON");
        assert_eq!(report.previous_key_version, 1);
        assert_eq!(report.new_key_version, 2);
        assert_eq!(report.items_rewrapped, 1);
        assert_eq!(report.attachments_reencrypted, 1);
        assert_eq!(report.wrap_alg_id, 0x02);
        assert_eq!(report.signature_alg_id, 0x12);
        assert_eq!(report.recipient_envelopes.len(), 1);

        let loaded = alice.get_item(item_id).await.expect("get rotated item");
        assert_eq!(loaded.metadata.key_version, 2);
        let att_after = alice
            .read_attachment(item_id, att_meta.id)
            .await
            .expect("read re-encrypted attachment");
        assert_eq!(att_after.expose_secret(), b"cli-attachment-bytes");

        detach_share_runtime(&alice.privatebase().database().expect("alice db"));
        detach_share_runtime(&bob.privatebase().database().expect("bob db"));
        detach_share_runtime(&carol.privatebase().database().expect("carol db"));
        carol.close().await;
        bob.close().await;
        alice.close().await;
    }
}
