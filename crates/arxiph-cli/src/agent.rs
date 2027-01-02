// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CLI `arx seats` (visible alias: `agent`) subcommand for granting, confirming, listing,
//! extending, revoking, reviewing proposals, and auditing AI agent seats (BP-48 / BP-23).
//!
//! Plainly displays `CLOUD MODEL WARNING:` whenever an agent seat allows revealing secret values
//! to a cloud-hosted (or unknown) model and requires `--acknowledge-cloud` before issuing the
//! grant. Seats default to `--access-mode use-only` (use without revealing through Arxiph's local
//! proxy or SSH agent). Supports `--seat-key` (`pbseatpk1_...`) bound via
//! [`ArxiphAgentManager::grant_seat_for_key`] for `arxiph-mcp` pairing.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use arxiph_agent::disclosure::remote_model_disclosure;
use arxiph_agent::{
    AgentAuditEntry, AgentModelDisclosure, AgentPlacement, ArxiphAgentManager, ArxiphSeatScope,
    GrantSeatRequest, GrantedSeatInvite, SeatAccessMode, SeatGrantSummary, SeatProposalRecord,
    cloud_model_warning_for_mode, use_only_refusal_message,
};
use arxiph_core::ids::ItemId;
use arxiph_platform::ipc::{
    IpcConnection, MCP_PAIRING_FILENAME, PairedCredentialFile, default_client_credentials_path,
    default_ipc_endpoint, pair_client_over_connection,
};
use arxiph_store::ArxiphVault;
use clap::{Args, Subcommand, ValueEnum};

use crate::exit::{CliError, CliExitCode, CommandOutput};
use crate::session::{now_unix_secs, open_and_unlock_vault, resolve_vault_path};

/// Environment variable identifying the active AI agent seat (set by `arx agent launch`).
pub const ENV_ARXIPH_SEAT: &str = "ARXIPH_SEAT";

/// CLI flag representation of [`SeatAccessMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum AccessModeArg {
    /// Use secrets without revealing raw values (default; proxy / SSH agent only).
    #[default]
    #[value(name = "use-only", alias = "use_only")]
    UseOnly,
    /// Allow reading raw secret values (subject to owner approval & cloud-model warning).
    #[value(name = "reveal")]
    Reveal,
}

impl AccessModeArg {
    /// Convert to [`SeatAccessMode`].
    #[must_use]
    pub const fn into_mode(self) -> SeatAccessMode {
        match self {
            Self::UseOnly => SeatAccessMode::UseOnly,
            Self::Reveal => SeatAccessMode::Reveal,
        }
    }
}

/// Read the active AI agent seat identifier from `ARXIPH_SEAT`, if set and non-empty.
#[must_use]
pub fn active_seat_from_env() -> Option<String> {
    std::env::var(ENV_ARXIPH_SEAT)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Resolve the active AI agent seat selector from an explicit `--seat` flag or `ARXIPH_SEAT`.
#[must_use]
pub fn resolve_active_seat(explicit: Option<&str>) -> Option<String> {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(active_seat_from_env)
}

/// Enforce the active agent seat's [`SeatAccessMode`] before a CLI command reads or reveals a
/// raw secret value, writing every refusal and every reveal to the vault audit log.
///
/// When neither `explicit_seat` nor `ARXIPH_SEAT` is set (direct human CLI usage), returns
/// `Ok(())` without modifying behavior.
pub async fn enforce_cli_seat_secret_access(
    vault: &ArxiphVault,
    explicit_seat: Option<&str>,
    item_id: Option<ItemId>,
    field_kind: &str,
    command_name: &str,
) -> Result<(), CliError> {
    let Some(seat_selector) = resolve_active_seat(explicit_seat) else {
        return Ok(());
    };

    let manager = ArxiphAgentManager::new(vault);
    let seat_opt = manager.find_seat(&seat_selector)?;
    match seat_opt {
        Some(seat) if seat.status == "active" && seat.access_mode.allows_reveal() => {
            let _ = manager
                .record_secret_access_audit(
                    &seat.grant_id,
                    &seat.label,
                    seat.access_mode,
                    item_id,
                    Some(field_kind),
                    "cli",
                    true,
                    Some(command_name),
                )
                .await;
            Ok(())
        }
        Some(seat) if seat.status == "active" => {
            let _ = manager
                .record_secret_access_audit(
                    &seat.grant_id,
                    &seat.label,
                    seat.access_mode,
                    item_id,
                    Some(field_kind),
                    "cli",
                    false,
                    Some(command_name),
                )
                .await;
            Err(CliError::new(
                CliExitCode::PlanOrPolicyDenied,
                use_only_refusal_message(&seat.label, Some(field_kind)),
            ))
        }
        Some(seat) => {
            let _ = manager
                .record_secret_access_audit(
                    &seat.grant_id,
                    &seat.label,
                    seat.access_mode,
                    item_id,
                    Some(field_kind),
                    "cli",
                    false,
                    Some("seat_not_active"),
                )
                .await;
            Err(CliError::new(
                CliExitCode::PlanOrPolicyDenied,
                format!(
                    "Agent seat '{}' is {} and cannot read secret values.",
                    seat.label, seat.status
                ),
            ))
        }
        None => {
            let _ = manager
                .record_secret_access_audit(
                    &seat_selector,
                    &seat_selector,
                    SeatAccessMode::UseOnly,
                    item_id,
                    Some(field_kind),
                    "cli",
                    false,
                    Some("unknown_seat_fail_closed"),
                )
                .await;
            Err(CliError::new(
                CliExitCode::PlanOrPolicyDenied,
                use_only_refusal_message(&seat_selector, Some(field_kind)),
            ))
        }
    }
}

/// Top-level arguments for `arx seats <subcommand>` (and `arxiph agent <subcommand>`).
#[derive(Debug, Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    pub command: AgentCommand,
}

/// Supported `arx seats` / `arxiph agent` subcommands.
#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Grant a scoped, expiring, revocable seat to an AI agent over named vault items.
    Grant {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Human-readable agent label.
        #[arg(long)]
        label: String,
        /// Vault item UUIDs included in this seat's scope (repeatable).
        #[arg(long = "item")]
        item_ids: Vec<String>,
        /// Seat lifetime in seconds (default: 3600).
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        /// Allow the agent seat to create reviewable change proposals.
        #[arg(long)]
        allow_propose: bool,
        /// Secret access mode: `use-only` (default, use via proxy/SSH without revealing) or `reveal`.
        #[arg(long = "access-mode", value_enum, default_value_t = AccessModeArg::UseOnly)]
        access_mode: AccessModeArg,
        /// Cloud model provider name (or `"local"` / `"unknown"`).
        #[arg(long)]
        cloud_provider: Option<String>,
        /// Explicitly acknowledge the cloud-model disclosure warning.
        #[arg(long)]
        acknowledge_cloud: bool,
        /// Bind the grant to a specific `pbseatpk1_...` public key (e.g., `arxiph-mcp`).
        #[arg(long = "seat-key")]
        seat_key: Option<String>,
    },
    /// Confirm a claimed agent seat grant after verifying its 6-digit safety code.
    Confirm {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// 32-character lowercase hex grant ID.
        #[arg(long)]
        grant_id: String,
    },
    /// List all agent seat grants in a vault (active, expired, and revoked).
    List {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Extend an active agent seat grant's expiration.
    Extend {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// 32-character lowercase hex grant ID.
        #[arg(long)]
        grant_id: String,
        /// Additional lifetime in seconds from now (mutually exclusive with `--expires-at`).
        #[arg(long, conflicts_with = "expires_at")]
        ttl_secs: Option<u64>,
        /// Explicit new Unix expiration timestamp in seconds.
        #[arg(long, conflicts_with = "ttl_secs")]
        expires_at: Option<u64>,
    },
    /// Revoke an active agent seat grant and rotate its scope share keys.
    Revoke {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// 32-character lowercase hex grant ID.
        #[arg(long)]
        grant_id: String,
        /// Skip advisory wipe (leaves existing open proposals reviewable).
        #[arg(long)]
        no_wipe: bool,
    },
    /// List change proposals submitted by agent seats.
    Proposals {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Merge clean operations from an agent seat proposal into the vault.
    Merge {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// 32-character lowercase hex proposal ID.
        #[arg(long)]
        proposal_id: String,
    },
    /// Reject an agent seat proposal without modifying vault items.
    Reject {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// 32-character lowercase hex proposal ID.
        #[arg(long)]
        proposal_id: String,
        /// Optional rejection reason (bounded to 512 bytes).
        #[arg(long)]
        reason: Option<String>,
    },
    /// Display the metadata-only audit trail for agent seat activity in a vault.
    Audit {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Maximum audit entries to display (default: 50).
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Launch an agent command with Arxiph seat, local outbound proxy, local CA, and `.arxiph`
    /// endpoint/reference variables configured (child MCP servers inherit this environment).
    Launch {
        /// Agent seat ID or label (sets `ARXIPH_SEAT`).
        seat: String,
        /// Local outbound proxy URL (default: `http://127.0.0.1:7461` or from `.arxiph`).
        #[arg(long)]
        proxy: Option<String>,
        /// Path to the exported Arxiph local CA PEM certificate (never in system trust store).
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Optional `.arxiph` project manifest path (auto-discovered from current dir if omitted).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Command and arguments to execute after `--`.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Pair `arxiph-mcp` with the running Arxiph desktop app over post-quantum X-Wing IPC.
    #[command(name = "pair-mcp")]
    PairMcp {
        /// Optional MCP seat directory (accepted for workflow ergonomics; credentials are saved
        /// to the canonical OS path unless `--ipc-credentials` is passed).
        #[arg(long)]
        seat_dir: Option<PathBuf>,
        /// Explicit output path for `mcp-pairing.json` (defaults to canonical OS credentials path).
        #[arg(long, alias = "out")]
        ipc_credentials: Option<PathBuf>,
        /// Human-readable client label displayed in the desktop pairing modal.
        #[arg(long)]
        label: Option<String>,
    },
}

/// Execute a `arx seats` / `arxiph agent` subcommand and return structured output.
pub async fn run_agent_command(args: AgentArgs) -> Result<CommandOutput, CliError> {
    if let AgentCommand::Launch {
        seat,
        proxy,
        ca,
        manifest,
        command,
    } = args.command
    {
        return run_agent_launch(
            &seat,
            proxy.as_deref(),
            ca.as_deref(),
            manifest.as_deref(),
            &command,
        );
    }
    if let AgentCommand::PairMcp {
        seat_dir,
        ipc_credentials,
        label,
    } = args.command
    {
        return run_pair_mcp(
            seat_dir.as_deref(),
            ipc_credentials.as_deref(),
            label.as_deref(),
        )
        .await;
    }

    let vault_path = resolve_vault_path(vault_path_for(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_agent_command(&vault, args.command).await;
    vault.close().await;
    outcome
}

/// Pair `arxiph-mcp` with the running Arxiph desktop app over authenticated X-Wing IPC and
/// persist owner-only (`0600`) credentials to the canonical path (or `--ipc-credentials`).
pub async fn run_pair_mcp(
    seat_dir: Option<&Path>,
    ipc_credentials: Option<&Path>,
    label: Option<&str>,
) -> Result<CommandOutput, CliError> {
    let creds_path = match ipc_credentials {
        Some(explicit) => {
            if explicit.as_os_str().is_empty() {
                return Err(CliError::usage("--ipc-credentials path must not be empty"));
            }
            explicit.to_path_buf()
        }
        None => default_client_credentials_path(MCP_PAIRING_FILENAME).map_err(|err| {
            CliError::general(format!(
                "failed resolving canonical MCP IPC credentials path: {err}"
            ))
        })?,
    };

    let endpoint = default_ipc_endpoint()
        .map_err(|err| CliError::general(format!("desktop IPC endpoint unavailable: {err}")))?;
    let mut conn = IpcConnection::connect(&endpoint).await.map_err(|err| {
        CliError::general(format!(
            "failed connecting to Arxiph desktop IPC ({err}); ensure Arxiph desktop is running"
        ))
    })?;

    let client_label = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Arxiph MCP Server (arxiph-mcp)")
        .to_owned();

    let creds = pair_client_over_connection(&mut conn, client_label, |code| {
        eprintln!(
            "Confirm pairing code {} in Arxiph desktop to authorize arxiph-mcp...",
            code.formatted()
        );
    })
    .await
    .map_err(|err| CliError::auth(format!("MCP desktop IPC pairing failed: {err}")))?;

    PairedCredentialFile::new(&creds_path)
        .save(&creds)
        .map_err(|err| {
            CliError::general(format!(
                "failed saving MCP pairing credentials to '{}': {err}",
                creds_path.display()
            ))
        })?;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Paired arxiph-mcp with Arxiph desktop IPC.\n  Client ID:   {}\n  Credentials: {}",
        creds.client_id,
        creds_path.display()
    );
    if let Some(dir) = seat_dir
        && ipc_credentials.is_none()
    {
        let _ = writeln!(
            out,
            "  Note:        credentials stored at canonical OS path; run `arxiph-mcp --seat-dir {}` and it will pick them up automatically.",
            dir.display()
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

/// Launch an agent process with Arxiph seat, local outbound proxy, local CA PEM variables,
/// and `.arxiph` non-secret references/endpoints inherited by child MCP servers.
pub fn run_agent_launch(
    seat: &str,
    proxy: Option<&str>,
    ca: Option<&Path>,
    manifest: Option<&Path>,
    command: &[String],
) -> Result<CommandOutput, CliError> {
    let (program, program_args) = command
        .split_first()
        .ok_or_else(|| CliError::usage("arx agent launch requires a command after `--`"))?;

    let mut env_vars = std::collections::BTreeMap::new();
    match manifest {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(|err| {
                CliError::general(format!(
                    "failed reading .arxiph manifest '{}': {err}",
                    path.display()
                ))
            })?;
            let parsed = arxiph_proxy::env_hook::ArxiphProjectManifest::parse(&raw)
                .map_err(CliError::usage)?;
            let validated = parsed.to_validated_env_map(None).map_err(CliError::usage)?;
            env_vars.extend(validated);
        }
        None => {
            if let Some(mpath) = std::env::current_dir()
                .ok()
                .and_then(|cwd| arxiph_proxy::env_hook::find_arxiph_file(&cwd, None))
            {
                let trust_store = crate::commands::env_hook::default_hook_trust_store()?;
                let validated = trust_store
                    .load_approved_env_map(&mpath)
                    .map_err(CliError::usage)?;
                env_vars.extend(validated);
            }
        }
    }

    env_vars.insert("ARXIPH_SEAT".to_owned(), seat.to_owned());
    let effective_proxy = proxy.map(ToOwned::to_owned).unwrap_or_else(|| {
        env_vars.get("HTTPS_PROXY").cloned().unwrap_or_else(|| {
            format!(
                "http://{}:{}",
                arxiph_proxy::DEFAULT_PROXY_HOST,
                arxiph_proxy::DEFAULT_PROXY_PORT
            )
        })
    });
    if let Some(ca_path) = ca {
        env_vars.extend(arxiph_proxy::ca::proxy_and_ca_env_vars(
            &effective_proxy,
            ca_path,
        ));
    } else {
        env_vars.insert("HTTPS_PROXY".to_owned(), effective_proxy.clone());
        env_vars.insert("HTTP_PROXY".to_owned(), effective_proxy);
        env_vars.insert("NODE_USE_ENV_PROXY".to_owned(), "1".to_owned());
    }

    let output = std::process::Command::new(program)
        .args(program_args)
        .envs(&env_vars)
        .output()
        .map_err(|err| CliError::general(format!("failed launching '{program}': {err}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout)
        .trim_end_matches('\n')
        .to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr)
        .trim_end_matches('\n')
        .to_owned();

    if output.status.success() {
        Ok(if stderr.is_empty() {
            CommandOutput::stdout(stdout)
        } else {
            CommandOutput::with_notice(stdout, stderr)
        })
    } else {
        let code = output.status.code().unwrap_or(1);
        Err(CliError::new(
            CliExitCode::GeneralError,
            format!(
                "launched command '{program}' exited with status {code}{}",
                if stderr.is_empty() {
                    String::new()
                } else {
                    format!(": {stderr}")
                }
            ),
        ))
    }
}

fn vault_path_for(cmd: &AgentCommand) -> Option<&Path> {
    match cmd {
        AgentCommand::Grant { vault, .. }
        | AgentCommand::Confirm { vault, .. }
        | AgentCommand::List { vault, .. }
        | AgentCommand::Extend { vault, .. }
        | AgentCommand::Revoke { vault, .. }
        | AgentCommand::Proposals { vault, .. }
        | AgentCommand::Merge { vault, .. }
        | AgentCommand::Reject { vault, .. }
        | AgentCommand::Audit { vault, .. } => vault.as_deref(),
        AgentCommand::PairMcp { .. } | AgentCommand::Launch { .. } => None,
    }
}

/// Testable core implementation of `arx seats` / `arxiph agent` against an already-open vault.
pub async fn execute_agent_command(
    vault: &ArxiphVault,
    command: AgentCommand,
) -> Result<CommandOutput, CliError> {
    let manager = ArxiphAgentManager::new(vault);
    match command {
        AgentCommand::Grant {
            label,
            item_ids,
            ttl_secs,
            allow_propose,
            access_mode,
            cloud_provider,
            acknowledge_cloud,
            seat_key,
            ..
        } => {
            let parsed_ids = parse_item_ids(&item_ids)?;
            let placement = AgentPlacement::OnDevice;
            let access_mode = access_mode.into_mode();
            let (model_disclosure, provider_display_name) =
                resolve_model_disclosure(cloud_provider.as_deref());

            let warning = cloud_model_warning_for_mode(
                access_mode,
                &placement,
                &model_disclosure,
                provider_display_name.as_deref(),
            );
            if let Some(ref text) = warning
                && !acknowledge_cloud
            {
                return Err(CliError::new(
                    CliExitCode::PlanOrPolicyDenied,
                    format!(
                        "{text}\nRe-run with --acknowledge-cloud to confirm granting a \
                         cloud-backed agent seat with value reveal access."
                    ),
                )
                .with_warning(text.clone()));
            }

            let req = GrantSeatRequest {
                label,
                scope: ArxiphSeatScope {
                    item_ids: parsed_ids,
                    allow_proposals: allow_propose,
                    include_attachments: false,
                },
                expires_in_secs: ttl_secs,
                placement,
                model_disclosure,
                provider_display_name,
                access_mode,
                cloud_warning_acknowledged: acknowledge_cloud,
                max_reads_per_minute: None,
                max_rows_per_read: None,
            };

            let invite = match seat_key.as_deref().map(str::trim) {
                Some(pk) if !pk.is_empty() => manager.grant_seat_for_key(req, pk).await?,
                Some(_) => {
                    return Err(CliError::usage("--seat-key must not be empty"));
                }
                None => manager.grant_seat(req).await?,
            };

            let stdout = format_grant_output(&invite);
            Ok(match invite.cloud_warning {
                Some(notice) => CommandOutput::with_notice(stdout, notice),
                None => CommandOutput::stdout(stdout),
            })
        }
        AgentCommand::Confirm { grant_id, .. } => {
            manager.confirm_seat(&grant_id).await?;
            Ok(CommandOutput::stdout(format!(
                "Confirmed agent seat {grant_id}; sealed welcome bundle posted."
            )))
        }
        AgentCommand::List { json, .. } => {
            let seats = manager.list_seats()?;
            if json {
                let text = serde_json::to_string_pretty(&seats).map_err(|err| {
                    CliError::general(format!("failed serializing seat list JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format_seat_list(&seats)))
        }
        AgentCommand::Extend {
            grant_id,
            ttl_secs,
            expires_at,
            ..
        } => {
            let new_expires_at = match (expires_at, ttl_secs) {
                (Some(ts), _) => ts,
                (None, Some(0)) => {
                    return Err(CliError::usage("--ttl-secs must be greater than zero"));
                }
                (None, Some(delta)) => now_unix_secs().saturating_add(delta),
                (None, None) => now_unix_secs().saturating_add(3_600),
            };
            let updated = manager.extend_seat(&grant_id, new_expires_at).await?;
            Ok(CommandOutput::stdout(format!(
                "Extended agent seat {} ({}) until {} (unix secs).",
                updated.grant_id, updated.label, updated.expires_at_unix_secs
            )))
        }
        AgentCommand::Revoke {
            grant_id, no_wipe, ..
        } => {
            let wipe = !no_wipe;
            manager.revoke_seat(&grant_id, wipe).await?;
            let wipe_note = if wipe {
                "advisory wipe requested"
            } else {
                "existing open proposals left reviewable"
            };
            Ok(CommandOutput::stdout(format!(
                "Revoked agent seat {grant_id} ({wipe_note})."
            )))
        }
        AgentCommand::Proposals { json, .. } => {
            let proposals = manager.list_proposals()?;
            if json {
                let rows: Vec<serde_json::Value> = proposals
                    .iter()
                    .map(|p| {
                        serde_json::json!({
                            "proposal_id": hex::encode(p.proposal_id),
                            "share_id": p.share_id.to_hex(),
                            "seat_seq": p.seat_seq,
                            "created_at_unix_secs": p.created_at_unix_secs,
                            "state": p.state.as_str(),
                            "op_result_count": p.op_results.len(),
                        })
                    })
                    .collect();
                let text = serde_json::to_string_pretty(&rows).map_err(|err| {
                    CliError::general(format!("failed serializing proposals JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format_proposals(&proposals)))
        }
        AgentCommand::Merge { proposal_id, .. } => {
            manager.merge_proposal(&proposal_id).await?;
            Ok(CommandOutput::stdout(format!(
                "Merged agent proposal {proposal_id}."
            )))
        }
        AgentCommand::Reject {
            proposal_id,
            reason,
            ..
        } => {
            manager
                .reject_proposal(&proposal_id, reason.as_deref())
                .await?;
            Ok(CommandOutput::stdout(format!(
                "Rejected agent proposal {proposal_id}."
            )))
        }
        AgentCommand::Audit { limit, json, .. } => {
            let entries = manager.audit_trail(limit)?;
            if json {
                let text = serde_json::to_string_pretty(&entries).map_err(|err| {
                    CliError::general(format!("failed serializing audit JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format_audit_entries(&entries)))
        }
        AgentCommand::Launch {
            seat,
            proxy,
            ca,
            manifest,
            command,
        } => run_agent_launch(
            &seat,
            proxy.as_deref(),
            ca.as_deref(),
            manifest.as_deref(),
            &command,
        ),
        AgentCommand::PairMcp {
            seat_dir,
            ipc_credentials,
            label,
        } => {
            run_pair_mcp(
                seat_dir.as_deref(),
                ipc_credentials.as_deref(),
                label.as_deref(),
            )
            .await
        }
    }
}

fn parse_item_ids(raw_ids: &[String]) -> Result<Vec<ItemId>, CliError> {
    if raw_ids.is_empty() {
        return Err(CliError::usage(
            "at least one --item <UUID> is required to scope an agent seat",
        ));
    }
    let mut parsed = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let id = ItemId::parse_str(raw.trim())
            .map_err(|err| CliError::usage(format!("invalid --item UUID '{raw}': {err}")))?;
        parsed.push(id);
    }
    Ok(parsed)
}

fn resolve_model_disclosure(
    cloud_provider: Option<&str>,
) -> (AgentModelDisclosure, Option<String>) {
    match cloud_provider {
        None => (AgentModelDisclosure::Local, None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("local") {
                (AgentModelDisclosure::Local, None)
            } else if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
                (AgentModelDisclosure::Unknown, None)
            } else {
                (remote_model_disclosure(trimmed), Some(trimmed.to_owned()))
            }
        }
    }
}

fn format_grant_output(invite: &GrantedSeatInvite) -> String {
    let mut out = String::new();
    if let Some(ref warning) = invite.cloud_warning {
        let _ = writeln!(out, "{warning}");
    }
    let _ = writeln!(out, "Granted agent seat:");
    let _ = writeln!(out, "  Grant ID: {}", invite.grant.grant_id);
    let _ = writeln!(out, "  Label:    {}", invite.grant.label);
    let _ = writeln!(out, "  Status:   {}", invite.grant.status);
    let _ = writeln!(out, "  Access:   {}", invite.grant.access_mode.as_str());
    let _ = writeln!(out, "  Scope:    {}", invite.grant.scope_description);
    let _ = writeln!(
        out,
        "  Expires:  {} (unix secs)",
        invite.grant.expires_at_unix_secs
    );
    let _ = writeln!(
        out,
        "  Cloud:    {}",
        if invite.grant.is_cloud_model {
            "yes"
        } else {
            "no"
        }
    );
    let _ = write!(
        out,
        "  Invite:   {} (single-use bearer capability; do not log)",
        invite.invite_url
    );
    out
}

fn format_seat_list(seats: &[SeatGrantSummary]) -> String {
    if seats.is_empty() {
        return "No agent seats granted.".to_owned();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<32}  {:<8}  {:<8}  {:<5}  {:<10}  {:<24}  LABEL",
        "GRANT_ID", "STATUS", "ACCESS", "CLOUD", "EXPIRES", "SCOPE"
    );
    for seat in seats {
        let _ = writeln!(
            out,
            "{:<32}  {:<8}  {:<8}  {:<5}  {:<10}  {:<24}  {}",
            seat.grant_id,
            seat.status,
            seat.access_mode.as_str(),
            if seat.is_cloud_model { "yes" } else { "no" },
            seat.expires_at_unix_secs,
            seat.scope_description,
            seat.label
        );
    }
    out.trim_end_matches('\n').to_owned()
}

fn format_proposals(proposals: &[SeatProposalRecord]) -> String {
    if proposals.is_empty() {
        return "No agent seat proposals found.".to_owned();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<32}  {:<10}  {:<6}  {:<12}  SHARE_ID",
        "PROPOSAL_ID", "STATE", "SEQ", "CREATED"
    );
    for p in proposals {
        let _ = writeln!(
            out,
            "{:<32}  {:<10}  {:<6}  {:<12}  {}",
            hex::encode(p.proposal_id),
            p.state.as_str(),
            p.seat_seq,
            p.created_at_unix_secs,
            p.share_id.to_hex()
        );
    }
    out.trim_end_matches('\n').to_owned()
}

fn format_audit_entries(entries: &[AgentAuditEntry]) -> String {
    if entries.is_empty() {
        return "No agent seat audit entries recorded.".to_owned();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<15}  {:<8}  {:<32}  {:<20}  TARGET",
        "OCCURRED_MS", "ACTION", "GRANT_ID", "LABEL"
    );
    for entry in entries {
        let _ = writeln!(
            out,
            "{:<15}  {:<8}  {:<32}  {:<20}  {}",
            entry.occurred_at_ms, entry.action, entry.grant_id, entry.label, entry.target_summary
        );
    }
    out.trim_end_matches('\n').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arxiph_agent::CLOUD_MODEL_DISCLOSURE_PREFIX;
    use arxiph_crypto::secret_string;
    use arxiph_store::{VaultOpenOptions, VaultProfile};
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: TestTop,
    }

    #[derive(Debug, Subcommand)]
    enum TestTop {
        #[command(visible_alias = "agent")]
        Seats(AgentArgs),
    }

    #[test]
    fn clap_parses_all_seats_and_agent_alias_subcommands() {
        let item_id = ItemId::new_v7(1_767_052_800_000, [3; 10]).to_string();

        // Backward-compatible Wave 2 `arxiph agent grant ...` syntax.
        let parsed = TestCli::try_parse_from([
            "arxiph",
            "agent",
            "grant",
            "--vault",
            "/tmp/personal.db",
            "--label",
            "Claude Code",
            "--item",
            &item_id,
            "--ttl-secs",
            "7200",
            "--allow-propose",
            "--cloud-provider",
            "Anthropic",
            "--acknowledge-cloud",
            "--seat-key",
            "pbseatpk1_examplekey",
        ])
        .expect("parse grant");
        let TestTop::Seats(args) = parsed.command;
        match args.command {
            AgentCommand::Grant {
                vault,
                label,
                item_ids,
                ttl_secs,
                allow_propose,
                access_mode,
                cloud_provider,
                acknowledge_cloud,
                seat_key,
            } => {
                assert_eq!(vault, Some(PathBuf::from("/tmp/personal.db")));
                assert_eq!(label, "Claude Code");
                assert_eq!(item_ids, vec![item_id]);
                assert_eq!(ttl_secs, 7200);
                assert!(allow_propose);
                assert_eq!(access_mode, AccessModeArg::UseOnly);
                assert_eq!(cloud_provider.as_deref(), Some("Anthropic"));
                assert!(acknowledge_cloud);
                assert_eq!(seat_key.as_deref(), Some("pbseatpk1_examplekey"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        for argv in [
            vec!["arx", "seats", "list", "--vault", "v.db"],
            vec![
                "arx",
                "seats",
                "confirm",
                "--grant-id",
                "00112233445566778899aabbccddeeff",
            ],
            vec![
                "arx",
                "seats",
                "extend",
                "--grant-id",
                "00112233445566778899aabbccddeeff",
                "--ttl-secs",
                "1800",
            ],
            vec![
                "arx",
                "seats",
                "revoke",
                "--vault",
                "v.db",
                "--grant-id",
                "00112233445566778899aabbccddeeff",
            ],
            vec!["arx", "seats", "proposals", "--json"],
            vec![
                "arx",
                "seats",
                "merge",
                "--proposal-id",
                "00112233445566778899aabbccddeeff",
            ],
            vec![
                "arx",
                "seats",
                "reject",
                "--proposal-id",
                "00112233445566778899aabbccddeeff",
                "--reason",
                "stale",
            ],
            vec![
                "arxiph", "agent", "audit", "--vault", "v.db", "--limit", "25",
            ],
        ] {
            TestCli::try_parse_from(argv).expect("parse seats/agent subcommand");
        }
        let parsed = TestCli::try_parse_from([
            "arx",
            "seats",
            "pair-mcp",
            "--seat-dir",
            "/tmp/seat",
            "--label",
            "Claude Desktop",
        ])
        .expect("parse seats pair-mcp");
        let TestTop::Seats(args) = parsed.command;
        assert!(matches!(
            args.command,
            AgentCommand::PairMcp {
                seat_dir: Some(_),
                label: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn resolve_model_disclosure_distinguishes_local_unknown_and_remote() {
        assert_eq!(
            resolve_model_disclosure(None),
            (AgentModelDisclosure::Local, None)
        );
        assert_eq!(
            resolve_model_disclosure(Some("local")),
            (AgentModelDisclosure::Local, None)
        );
        assert_eq!(
            resolve_model_disclosure(Some("unknown")),
            (AgentModelDisclosure::Unknown, None)
        );
        let (remote, name) = resolve_model_disclosure(Some("Anthropic"));
        assert!(matches!(remote, AgentModelDisclosure::Remote { .. }));
        assert_eq!(name.as_deref(), Some("Anthropic"));
    }

    #[test]
    fn formatters_render_cloud_warning_and_empty_states() {
        assert_eq!(format_seat_list(&[]), "No agent seats granted.");
        assert_eq!(format_proposals(&[]), "No agent seat proposals found.");
        assert_eq!(
            format_audit_entries(&[]),
            "No agent seat audit entries recorded."
        );

        let invite = GrantedSeatInvite {
            grant: SeatGrantSummary {
                grant_id: "00112233445566778899aabbccddeeff".to_owned(),
                label: "Cloud Helper".to_owned(),
                status: "active".to_owned(),
                expires_at_unix_secs: 1_800_000_000,
                allow_proposals: false,
                is_cloud_model: true,
                access_mode: SeatAccessMode::Reveal,
                scope_description: "1 item (read-only)".to_owned(),
            },
            invite_url: "privatebase://agent/v1/test".to_owned(),
            cloud_warning: Some(format!(
                "{CLOUD_MODEL_DISCLOSURE_PREFIX} Secrets will be sent to a cloud-hosted model provider."
            )),
        };
        let rendered = format_grant_output(&invite);
        assert!(rendered.contains(CLOUD_MODEL_DISCLOSURE_PREFIX));
        assert!(rendered.contains("Cloud:    yes"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_grant_cloud_disclosure_seat_key_list_audit_and_revoke_flow() {
        use arxiph_agent::{AgentSeat, SeatOptions};
        use arxiph_core::item::{
            ItemContent, ItemMetadata, ItemPayload, SecureNoteItem, VaultItem,
        };
        use arxiph_crypto::ItemType;
        use arxiph_store::VaultStore;

        let tmp = tempfile::TempDir::new().expect("create temp test dir");
        let db_path = tmp.path().join("personal.db");
        let pb_opts = privatebase::Options::new()
            .keystore(privatebase::QuickstartKeystore::InMemoryTest)
            .lan_discovery(false)
            .network_enabled(false)
            .ephemeral(true);
        let vault = ArxiphVault::open(
            &db_path,
            VaultOpenOptions::new("personal")
                .allow_unprotected_for_tests()
                .with_profile(VaultProfile::Desktop)
                .with_privatebase_options(pb_opts),
        )
        .await
        .expect("open test vault");

        let now_ms = 1_767_052_800_000_u64;
        let item_id = ItemId::new_v7(now_ms, [5; 10]);
        let meta = ItemMetadata::new(
            item_id,
            vault.vault_id(),
            ItemType::SecureNote,
            "Runbook",
            now_ms,
        );
        let note = SecureNoteItem {
            body: secret_string("deploy steps".to_owned()),
            ..SecureNoteItem::default()
        };
        let item = VaultItem::new(meta, ItemPayload::new(ItemContent::SecureNote(note)))
            .expect("valid note item");
        vault.put_item(&item, now_ms).await.expect("put item");

        // Default UseOnly cloud grant succeeds WITHOUT `--acknowledge-cloud` and emits no warning.
        let use_only_granted = execute_agent_command(
            &vault,
            AgentCommand::Grant {
                vault: Some(db_path.clone()),
                label: "Use-Only Cloud Bot".to_owned(),
                item_ids: vec![item_id.to_string()],
                ttl_secs: 3600,
                allow_propose: false,
                access_mode: AccessModeArg::UseOnly,
                cloud_provider: Some("OpenAI".to_owned()),
                acknowledge_cloud: false,
                seat_key: None,
            },
        )
        .await
        .expect("default UseOnly cloud grant must succeed without cloud acknowledgment");
        assert!(use_only_granted.stdout.contains("Access:   use_only"));
        assert!(
            !use_only_granted
                .stdout
                .contains(CLOUD_MODEL_DISCLOSURE_PREFIX)
        );

        // Unacknowledged Reveal + cloud grant must fail with PlanOrPolicyDenied and CLOUD MODEL WARNING.
        let unack = execute_agent_command(
            &vault,
            AgentCommand::Grant {
                vault: Some(db_path.clone()),
                label: "Cloud Bot".to_owned(),
                item_ids: vec![item_id.to_string()],
                ttl_secs: 3600,
                allow_propose: false,
                access_mode: AccessModeArg::Reveal,
                cloud_provider: Some("OpenAI".to_owned()),
                acknowledge_cloud: false,
                seat_key: None,
            },
        )
        .await
        .expect_err("reveal cloud grant without acknowledgment must fail");
        assert_eq!(unack.exit_code, CliExitCode::PlanOrPolicyDenied);
        assert!(unack.message.contains(CLOUD_MODEL_DISCLOSURE_PREFIX));
        assert!(
            unack
                .stderr_warning
                .as_deref()
                .is_some_and(|w| w.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX))
        );

        // Acknowledged Reveal + cloud grant bound to an explicit PQ `--seat-key` succeeds.
        let seat = AgentSeat::create(SeatOptions::default()).expect("create seat key");
        let seat_pk = seat.public_key().expect("export seat public key");
        seat.close();

        let granted = execute_agent_command(
            &vault,
            AgentCommand::Grant {
                vault: Some(db_path.clone()),
                label: "Cloud Bot".to_owned(),
                item_ids: vec![item_id.to_string()],
                ttl_secs: 3600,
                allow_propose: false,
                access_mode: AccessModeArg::Reveal,
                cloud_provider: Some("OpenAI".to_owned()),
                acknowledge_cloud: true,
                seat_key: Some(seat_pk),
            },
        )
        .await
        .expect("acknowledged cloud grant with --seat-key");
        assert!(granted.stdout.contains("Granted agent seat:"));
        assert!(granted.stdout.contains("Access:   reveal"));
        assert!(granted.stdout.contains(CLOUD_MODEL_DISCLOSURE_PREFIX));

        let grant_id = ArxiphAgentManager::new(&vault)
            .list_seats()
            .expect("list seats")
            .into_iter()
            .find(|s| s.label == "Cloud Bot")
            .expect("find Cloud Bot grant")
            .grant_id;

        let listed = execute_agent_command(
            &vault,
            AgentCommand::List {
                vault: Some(db_path.clone()),
                json: false,
            },
        )
        .await
        .expect("cli list");
        assert!(listed.stdout.contains(&grant_id));
        assert!(listed.stdout.contains("Cloud Bot"));

        let extended = execute_agent_command(
            &vault,
            AgentCommand::Extend {
                vault: Some(db_path.clone()),
                grant_id: grant_id.clone(),
                ttl_secs: Some(7200),
                expires_at: None,
            },
        )
        .await
        .expect("cli extend");
        assert!(extended.stdout.contains(&grant_id));

        let proposals = execute_agent_command(
            &vault,
            AgentCommand::Proposals {
                vault: Some(db_path.clone()),
                json: false,
            },
        )
        .await
        .expect("cli proposals");
        assert_eq!(proposals.stdout, "No agent seat proposals found.");

        let audited = execute_agent_command(
            &vault,
            AgentCommand::Audit {
                vault: Some(db_path.clone()),
                limit: 20,
                json: false,
            },
        )
        .await
        .expect("cli audit");
        assert!(audited.stdout.contains(&grant_id));

        let revoked = execute_agent_command(
            &vault,
            AgentCommand::Revoke {
                vault: Some(db_path),
                grant_id: grant_id.clone(),
                no_wipe: false,
            },
        )
        .await
        .expect("cli revoke");
        assert!(revoked.stdout.contains(&grant_id));

        vault.close().await;
    }
}
