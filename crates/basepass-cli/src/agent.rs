// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CLI `basepass agent` subcommand for granting, listing, revoking, and auditing AI agent seats.
//!
//! Wired into `crates/basepass-cli/src/main.rs` by the Wave 2 integrator. Plainly displays
//! `CLOUD MODEL WARNING:` whenever an agent's model runs in the cloud (or is unknown) and
//! requires `--acknowledge-cloud` before issuing the grant.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use basepass_agent::disclosure::remote_model_disclosure;
use basepass_agent::{
    AgentAuditEntry, AgentModelDisclosure, AgentPlacement, BasePassAgentManager, BasePassSeatScope,
    GrantSeatRequest, GrantedSeatInvite, SeatGrantSummary, cloud_model_warning,
};
use basepass_core::ids::ItemId;
use basepass_crypto::secret_string;
use basepass_store::{BasePassVault, VaultOpenOptions, VaultProfile, VaultStore as _};
use clap::{Args, Subcommand};

/// Environment variable consulted when opening a locked vault non-interactively from CLI.
const ENV_MASTER_PASSWORD: &str = "BASEPASS_MASTER_PASSWORD";

/// Top-level arguments for `basepass agent <subcommand>`.
#[derive(Debug, Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    pub command: AgentCommand,
}

/// Supported `basepass agent` subcommands (BP-48).
#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Grant a scoped, expiring, revocable seat to an AI agent over named vault items.
    Grant {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long = "item")]
        item_ids: Vec<String>,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        #[arg(long)]
        allow_propose: bool,
        #[arg(long)]
        cloud_provider: Option<String>,
        #[arg(long)]
        acknowledge_cloud: bool,
    },
    /// List all agent seat grants in a vault (active, expired, and revoked).
    List {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Revoke an active agent seat grant and rotate its scope share keys.
    Revoke {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        grant_id: String,
    },
    /// Display the metadata-only audit trail for agent seat activity in a vault.
    Audit {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

/// Execute a `basepass agent` subcommand and print user-facing output to stdout/stderr.
pub async fn run_agent_command(args: AgentArgs) -> Result<(), String> {
    let vault_path = vault_path_for(&args.command).to_path_buf();
    let vault = open_and_unlock_vault(&vault_path).await?;
    let outcome = execute_agent_command(&vault, args.command).await;
    vault.close().await;

    match outcome {
        Ok(rendered) => {
            if let Some(warning) = rendered.stderr_warning {
                eprintln!("{warning}");
            }
            println!("{}", rendered.stdout);
            Ok(())
        }
        Err(err) => {
            if let Some(warning) = err.stderr_warning {
                eprintln!("{warning}");
            }
            Err(err.message)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommandOutput {
    stdout: String,
    stderr_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommandError {
    message: String,
    stderr_warning: Option<String>,
}

impl From<String> for CommandError {
    fn from(message: String) -> Self {
        Self {
            message,
            stderr_warning: None,
        }
    }
}

fn vault_path_for(cmd: &AgentCommand) -> &Path {
    match cmd {
        AgentCommand::Grant { vault, .. }
        | AgentCommand::List { vault }
        | AgentCommand::Revoke { vault, .. }
        | AgentCommand::Audit { vault, .. } => vault.as_path(),
    }
}

async fn open_and_unlock_vault(vault_path: &Path) -> Result<BasePassVault, String> {
    let vault_name = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("personal")
        .to_owned();

    let options = VaultOpenOptions::new(vault_name)
        .with_profile(VaultProfile::platform_default())
        .with_privatebase_options(privatebase::Options::new());

    let vault = BasePassVault::open(vault_path, options)
        .await
        .map_err(|err| format!("failed to open vault '{}': {err}", vault_path.display()))?;

    if vault.is_locked() {
        match std::env::var(ENV_MASTER_PASSWORD) {
            Ok(raw_pw) if !raw_pw.is_empty() => {
                let password = secret_string(raw_pw);
                if let Err(err) = vault.unlock_with_password(&password) {
                    vault.close().await;
                    return Err(format!("failed to unlock vault: {err}"));
                }
            }
            _ => {
                vault.close().await;
                return Err(format!(
                    "vault '{}' is locked; unlock it first or set {ENV_MASTER_PASSWORD} \
                     for non-interactive CLI access",
                    vault_path.display()
                ));
            }
        }
    }

    Ok(vault)
}

async fn execute_agent_command(
    vault: &BasePassVault,
    command: AgentCommand,
) -> Result<CommandOutput, CommandError> {
    let manager = BasePassAgentManager::new(vault);
    match command {
        AgentCommand::Grant {
            label,
            item_ids,
            ttl_secs,
            allow_propose,
            cloud_provider,
            acknowledge_cloud,
            ..
        } => {
            let parsed_ids = parse_item_ids(&item_ids)?;
            let placement = AgentPlacement::OnDevice;
            let (model_disclosure, provider_display_name) =
                resolve_model_disclosure(cloud_provider.as_deref());

            let warning = cloud_model_warning(
                &placement,
                &model_disclosure,
                provider_display_name.as_deref(),
            );
            if let Some(ref text) = warning
                && !acknowledge_cloud
            {
                return Err(CommandError {
                    message: format!(
                        "{text}\nRe-run with --acknowledge-cloud to confirm granting a \
                         cloud-backed agent seat."
                    ),
                    stderr_warning: Some(text.clone()),
                });
            }

            let req = GrantSeatRequest {
                label,
                scope: BasePassSeatScope {
                    item_ids: parsed_ids,
                    allow_proposals: allow_propose,
                    include_attachments: false,
                },
                expires_in_secs: ttl_secs,
                placement,
                model_disclosure,
                provider_display_name,
                cloud_warning_acknowledged: acknowledge_cloud,
                max_reads_per_minute: None,
                max_rows_per_read: None,
            };

            let invite = manager
                .grant_seat(req)
                .await
                .map_err(|err| CommandError::from(format!("failed to grant agent seat: {err}")))?;

            Ok(CommandOutput {
                stdout: format_grant_output(&invite),
                stderr_warning: invite.cloud_warning.clone(),
            })
        }
        AgentCommand::List { .. } => {
            let seats = manager
                .list_seats()
                .map_err(|err| CommandError::from(format!("failed to list agent seats: {err}")))?;
            Ok(CommandOutput {
                stdout: format_seat_list(&seats),
                stderr_warning: None,
            })
        }
        AgentCommand::Revoke { grant_id, .. } => {
            manager
                .revoke_seat(&grant_id, true)
                .await
                .map_err(|err| CommandError::from(format!("failed to revoke agent seat: {err}")))?;
            Ok(CommandOutput {
                stdout: format!("Revoked agent seat {grant_id} (advisory wipe requested)."),
                stderr_warning: None,
            })
        }
        AgentCommand::Audit { limit, .. } => {
            let entries = manager.audit_trail(limit).map_err(|err| {
                CommandError::from(format!("failed to read agent audit log: {err}"))
            })?;
            Ok(CommandOutput {
                stdout: format_audit_entries(&entries),
                stderr_warning: None,
            })
        }
    }
}

fn parse_item_ids(raw_ids: &[String]) -> Result<Vec<ItemId>, CommandError> {
    if raw_ids.is_empty() {
        return Err(CommandError::from(
            "at least one --item <UUID> is required to scope an agent seat".to_owned(),
        ));
    }
    let mut parsed = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let id = ItemId::parse_str(raw.trim())
            .map_err(|err| CommandError::from(format!("invalid --item UUID '{raw}': {err}")))?;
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
        "{:<32}  {:<8}  {:<5}  {:<10}  {:<24}  LABEL",
        "GRANT_ID", "STATUS", "CLOUD", "EXPIRES", "SCOPE"
    );
    for seat in seats {
        let _ = writeln!(
            out,
            "{:<32}  {:<8}  {:<5}  {:<10}  {:<24}  {}",
            seat.grant_id,
            seat.status,
            if seat.is_cloud_model { "yes" } else { "no" },
            seat.expires_at_unix_secs,
            seat.scope_description,
            seat.label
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
    use basepass_agent::CLOUD_MODEL_DISCLOSURE_PREFIX;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: TestTop,
    }

    #[derive(Debug, Subcommand)]
    enum TestTop {
        Agent(AgentArgs),
    }

    #[test]
    fn clap_parses_all_agent_subcommands() {
        let item_id = ItemId::new_v7(1_767_052_800_000, [3; 10]).to_string();

        let parsed = TestCli::try_parse_from([
            "basepass",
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
        ])
        .expect("parse grant");
        let TestTop::Agent(args) = parsed.command;
        match args.command {
            AgentCommand::Grant {
                vault,
                label,
                item_ids,
                ttl_secs,
                allow_propose,
                cloud_provider,
                acknowledge_cloud,
            } => {
                assert_eq!(vault, PathBuf::from("/tmp/personal.db"));
                assert_eq!(label, "Claude Code");
                assert_eq!(item_ids, vec![item_id]);
                assert_eq!(ttl_secs, 7200);
                assert!(allow_propose);
                assert_eq!(cloud_provider.as_deref(), Some("Anthropic"));
                assert!(acknowledge_cloud);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let list = TestCli::try_parse_from(["basepass", "agent", "list", "--vault", "v.db"])
            .expect("parse list");
        assert!(matches!(
            list.command,
            TestTop::Agent(AgentArgs {
                command: AgentCommand::List { .. }
            })
        ));

        let revoke = TestCli::try_parse_from([
            "basepass",
            "agent",
            "revoke",
            "--vault",
            "v.db",
            "--grant-id",
            "00112233445566778899aabbccddeeff",
        ])
        .expect("parse revoke");
        assert!(matches!(
            revoke.command,
            TestTop::Agent(AgentArgs {
                command: AgentCommand::Revoke { .. }
            })
        ));

        let audit = TestCli::try_parse_from([
            "basepass", "agent", "audit", "--vault", "v.db", "--limit", "25",
        ])
        .expect("parse audit");
        assert!(matches!(
            audit.command,
            TestTop::Agent(AgentArgs {
                command: AgentCommand::Audit { limit: 25, .. }
            })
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
    async fn cli_grant_cloud_disclosure_list_audit_and_revoke_flow() {
        use basepass_core::item::{
            ItemContent, ItemMetadata, ItemPayload, SecureNoteItem, VaultItem,
        };
        use basepass_crypto::ItemType;
        use basepass_store::VaultStore;

        let tmp = tempfile::TempDir::new().expect("create temp test dir");
        let db_path = tmp.path().join("personal.db");
        let pb_opts = privatebase::Options::new()
            .keystore(privatebase::QuickstartKeystore::InMemoryTest)
            .lan_discovery(false)
            .network_enabled(false)
            .ephemeral(true);
        let vault = BasePassVault::open(
            &db_path,
            VaultOpenOptions::new("personal")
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

        // Unacknowledged cloud grant must fail with CLOUD MODEL WARNING.
        let unack = execute_agent_command(
            &vault,
            AgentCommand::Grant {
                vault: db_path.clone(),
                label: "Cloud Bot".to_owned(),
                item_ids: vec![item_id.to_string()],
                ttl_secs: 3600,
                allow_propose: false,
                cloud_provider: Some("OpenAI".to_owned()),
                acknowledge_cloud: false,
            },
        )
        .await
        .expect_err("cloud grant without acknowledgment must fail");
        assert!(unack.message.contains(CLOUD_MODEL_DISCLOSURE_PREFIX));
        assert!(
            unack
                .stderr_warning
                .as_deref()
                .is_some_and(|w| w.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX))
        );

        // Acknowledged cloud grant succeeds and surfaces warning.
        let granted = execute_agent_command(
            &vault,
            AgentCommand::Grant {
                vault: db_path.clone(),
                label: "Cloud Bot".to_owned(),
                item_ids: vec![item_id.to_string()],
                ttl_secs: 3600,
                allow_propose: false,
                cloud_provider: Some("OpenAI".to_owned()),
                acknowledge_cloud: true,
            },
        )
        .await
        .expect("acknowledged cloud grant");
        assert!(granted.stdout.contains("Granted agent seat:"));
        assert!(granted.stdout.contains(CLOUD_MODEL_DISCLOSURE_PREFIX));

        let grant_id = BasePassAgentManager::new(&vault)
            .list_seats()
            .expect("list seats")[0]
            .grant_id
            .clone();

        let listed = execute_agent_command(
            &vault,
            AgentCommand::List {
                vault: db_path.clone(),
            },
        )
        .await
        .expect("cli list");
        assert!(listed.stdout.contains(&grant_id));
        assert!(listed.stdout.contains("Cloud Bot"));

        let audited = execute_agent_command(
            &vault,
            AgentCommand::Audit {
                vault: db_path.clone(),
                limit: 20,
            },
        )
        .await
        .expect("cli audit");
        assert!(audited.stdout.contains(&grant_id));

        let revoked = execute_agent_command(
            &vault,
            AgentCommand::Revoke {
                vault: db_path,
                grant_id: grant_id.clone(),
            },
        )
        .await
        .expect("cli revoke");
        assert!(revoked.stdout.contains(&grant_id));

        vault.close().await;
    }
}
