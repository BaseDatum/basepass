// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx ssh <agent|status|keygen|allowed-signers|git-config>` command wrapping `cipharx-ssh`
//! (`§4.3`, `§4.8`, `G26`).
//!
//! Runs the OS-hardened local OpenSSH agent (`0600` Unix socket / user-SID Windows named pipe)
//! with mandatory per-use owner approval, generates software Ed25519 / ECDSA P-256 SSH keypairs
//! sealed directly into the CiphArx vault, and renders OpenSSH `allowed_signers` & Git SSH
//! commit-signing configuration snippets.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use cipharx_core::ItemType;
use cipharx_core::ids::ItemId;
use cipharx_core::item::{ItemContent, ItemMetadata, ItemPayload, VaultItem};
use cipharx_ssh::keys::{SshKeygenAlgorithm, generate_ssh_keypair};
use cipharx_ssh::{
    SshAgentEndpoint, SshAgentServerHandle, SshApprovalGate, SshSignApprovalRequest,
    default_ssh_agent_endpoint, parse_vault_ssh_public_key, render_allowed_signers,
    render_git_ssh_signing_config,
};
use cipharx_store::{CipharxVault, ItemFilter, VaultStore as _};
use clap::{Args, Subcommand, ValueEnum};

use crate::commands::resolve_item_id;
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    generate_uuid_v7, now_unix_ms, open_and_unlock_vault, prompt_confirm, resolve_vault_path,
    stdin_is_interactive, style_dim, style_heading, write_secret_file_atomic,
};

/// Top-level arguments for `cx ssh <subcommand>`.
#[derive(Debug, Args)]
pub struct SshArgs {
    #[command(subcommand)]
    pub command: SshCommand,
}

/// Supported software SSH key generation algorithms (`§4.3`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliSshAlgorithm {
    #[default]
    #[value(name = "ed25519")]
    Ed25519,
    #[value(name = "ecdsa-p256")]
    EcdsaP256,
}

impl From<CliSshAlgorithm> for SshKeygenAlgorithm {
    fn from(value: CliSshAlgorithm) -> Self {
        match value {
            CliSshAlgorithm::Ed25519 => Self::Ed25519,
            CliSshAlgorithm::EcdsaP256 => Self::EcdsaP256,
        }
    }
}

/// Supported `cx ssh` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum SshCommand {
    /// Start the foreground local OpenSSH agent backed by your unlocked CiphArx vault
    /// (with fail-closed per-use owner approval on every sign request).
    Agent {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Optional custom Unix socket path (or Windows named pipe name).
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Show the CiphArx SSH agent endpoint (`SSH_AUTH_SOCK`) and vault SSH key inventory.
    Status {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Generate a new Ed25519 or ECDSA P-256 SSH keypair and seal it directly into the vault.
    Keygen {
        /// Title for the new SSH key item in the vault.
        #[arg(long)]
        title: String,
        /// Key algorithm (`ed25519` or `ecdsa-p256`; default: `ed25519`).
        #[arg(long, value_enum, default_value_t = CliSshAlgorithm::Ed25519)]
        algorithm: CliSshAlgorithm,
        /// Optional OpenSSH public key comment (e.g. `alice@workstation`).
        #[arg(long)]
        comment: Option<String>,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output (public metadata only; private key stays sealed in vault).
        #[arg(long)]
        json: bool,
    },
    /// Render an OpenSSH `allowed_signers` file for a vault SSH key (for Git commit verification).
    #[command(name = "allowed-signers")]
    AllowedSigners {
        /// SSH key item UUID or title.
        key: String,
        /// Principal email address bound to the key (e.g. `alice@example.com`).
        #[arg(long)]
        principal: String,
        /// Optional file path to write `allowed_signers` (defaults to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Print a `~/.gitconfig` snippet enabling Git SSH commit and tag signing for a vault SSH key.
    #[command(name = "git-config")]
    GitConfig {
        /// SSH key item UUID or title.
        key: String,
        /// Path to your OpenSSH `allowed_signers` file (default: `~/.ssh/allowed_signers`).
        #[arg(long, default_value = "~/.ssh/allowed_signers")]
        allowed_signers: PathBuf,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
    },
}

/// Fail-closed interactive terminal approval gate for foreground `cx ssh agent`.
struct TerminalSshApprovalGate;

#[cipharx_ssh::async_trait]
impl SshApprovalGate for TerminalSshApprovalGate {
    async fn request_sign_approval(&self, req: &SshSignApprovalRequest) -> bool {
        if !stdin_is_interactive() {
            eprintln!(
                "cx ssh agent: denied sign request for '{}' ({}) — non-interactive terminal (fail-closed).",
                req.key_title, req.fingerprint
            );
            return false;
        }
        let pid_label = req
            .peer_pid
            .map(|p| format!("pid {p}"))
            .unwrap_or_else(|| "unknown pid".to_owned());
        let prompt = format!(
            "Approve SSH {:?} signature using '{}' ({}) from {pid_label} [sha256={}]?",
            req.purpose,
            req.key_title,
            req.fingerprint,
            &req.data_sha256_hex[..req.data_sha256_hex.len().min(16)]
        );
        tokio::task::spawn_blocking(move || prompt_confirm(&prompt, false).unwrap_or(false))
            .await
            .unwrap_or(false)
    }
}

/// Execute `cx ssh <subcommand>`.
pub async fn run_ssh(args: SshArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;

    if let SshCommand::Agent { socket, .. } = args.command {
        #[cfg(windows)]
        let endpoint =
            socket.map(|p| SshAgentEndpoint::NamedPipe(p.to_string_lossy().into_owned()));
        #[cfg(not(windows))]
        let endpoint = socket.map(SshAgentEndpoint::UnixPath);
        let vault_arc = Arc::new(vault);
        let vault_slot = Arc::new(RwLock::new(Some(Arc::clone(&vault_arc))));
        let gate: Arc<dyn SshApprovalGate> = Arc::new(TerminalSshApprovalGate);

        let mut handle = SshAgentServerHandle::start(endpoint, Arc::clone(&vault_slot), gate)
            .map_err(|err| CliError::general(format!("failed starting SSH agent: {err}")))?;
        let sock_value = handle.endpoint().ssh_auth_sock_value();
        eprintln!("CiphArx OpenSSH agent listening (Ctrl+C to stop).");
        eprintln!("  export SSH_AUTH_SOCK=\"{sock_value}\"");

        let _ = tokio::signal::ctrl_c().await;
        handle.stop();
        if let Ok(mut guard) = vault_slot.write() {
            *guard = None;
        }
        if let Ok(owned) = Arc::try_unwrap(vault_arc) {
            owned.close().await;
        }
        return Ok(CommandOutput::stdout("CiphArx OpenSSH agent stopped."));
    }

    let outcome = execute_ssh(&vault, args.command, now_unix_ms()).await;
    vault.close().await;
    outcome
}

/// Testable core implementation of non-daemon `cx ssh` subcommands against an already-open vault.
pub async fn execute_ssh(
    vault: &CipharxVault,
    command: SshCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    match command {
        SshCommand::Status { json, .. } => {
            let endpoint = default_ssh_agent_endpoint()
                .ok()
                .map(|ep| ep.ssh_auth_sock_value());
            let socket_active = endpoint.as_deref().is_some_and(|p| Path::new(p).exists());

            let metas = vault
                .list_items(&ItemFilter {
                    item_type: Some(ItemType::SshKey),
                    ..ItemFilter::default()
                })
                .await?;
            let mut key_rows = Vec::with_capacity(metas.len());
            for meta in metas {
                let item = vault.get_item(meta.id).await?;
                if let ItemContent::SshKey(ref ssh) = item.payload.content {
                    let parsed = parse_vault_ssh_public_key(meta.id, &meta.title, ssh).ok();
                    key_rows.push(serde_json::json!({
                        "id": meta.id,
                        "title": meta.title,
                        "fingerprint": parsed.as_ref().map(|p| p.fingerprint.as_str()).unwrap_or(&ssh.fingerprint),
                        "algorithm": parsed.as_ref().map(|p| p.algorithm.as_str()),
                    }));
                }
            }

            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "default_ssh_auth_sock": endpoint,
                    "socket_present": socket_active,
                    "key_count": key_rows.len(),
                    "keys": key_rows,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing SSH status JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }

            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("CiphArx OpenSSH Agent Status"));
            let _ = writeln!(
                out,
                "  Default Socket: {}",
                endpoint
                    .as_deref()
                    .unwrap_or("(unsupported on this platform)")
            );
            let _ = writeln!(
                out,
                "  Socket Present: {}",
                if socket_active {
                    "yes"
                } else {
                    "no (start desktop app or `cx ssh agent`)"
                }
            );
            let _ = writeln!(out, "  Vault SSH Keys: {}", key_rows.len());
            for row in &key_rows {
                let _ = writeln!(
                    out,
                    "    {}  {}  {}",
                    row["id"].as_str().unwrap_or(""),
                    row["title"].as_str().unwrap_or(""),
                    style_dim(row["fingerprint"].as_str().unwrap_or(""))
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        SshCommand::Keygen {
            title,
            algorithm,
            comment,
            json,
            ..
        } => {
            let trimmed_title = title.trim();
            if trimmed_title.is_empty() {
                return Err(CliError::usage("--title must not be empty"));
            }
            let ssh_item = generate_ssh_keypair(algorithm.into(), comment.as_deref())
                .map_err(|err| CliError::general(format!("SSH keygen failed: {err}")))?;
            let public_key = ssh_item.public_key.clone();
            let fingerprint = ssh_item.fingerprint.clone();

            let item_id = ItemId::from_uuid(generate_uuid_v7(now_ms)?);
            let meta = ItemMetadata::new(
                item_id,
                vault.vault_id(),
                ItemType::SshKey,
                trimmed_title,
                now_ms,
            );
            let mut item = VaultItem::new(meta, ItemPayload::new(ItemContent::SshKey(ssh_item)))
                .map_err(|err| CliError::usage(format!("invalid SSH key item: {err}")))?;
            item.sync_metadata_from_payload();
            let saved = vault.put_item(&item, now_ms).await?;

            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "id": saved.id,
                    "title": saved.title,
                    "fingerprint": fingerprint,
                    "public_key": public_key,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing SSH keygen JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Generated and Sealed SSH Keypair"));
            let _ = writeln!(out, "  ID:          {}", saved.id);
            let _ = writeln!(out, "  Title:       {}", saved.title);
            let _ = writeln!(out, "  Fingerprint: {fingerprint}");
            let _ = writeln!(out, "  Public Key:  {public_key}");
            let _ = write!(
                out,
                "  {}",
                style_dim(
                    "Private key is sealed inside your encrypted vault and never printed to stdout."
                )
            );
            Ok(CommandOutput::stdout(out))
        }
        SshCommand::AllowedSigners {
            key,
            principal,
            out,
            ..
        } => {
            let public_key = load_ssh_public_key(vault, &key).await?;
            let rendered = render_allowed_signers(&principal, &public_key).map_err(|err| {
                CliError::usage(format!("failed rendering allowed_signers: {err}"))
            })?;
            if let Some(dest) = out {
                write_secret_file_atomic(&dest, rendered.as_bytes(), Some(0o644))?;
                return Ok(CommandOutput::stdout(format!(
                    "Wrote OpenSSH allowed_signers to '{}'.",
                    dest.display()
                )));
            }
            Ok(CommandOutput::stdout(rendered.trim_end_matches('\n')))
        }
        SshCommand::GitConfig {
            key,
            allowed_signers,
            ..
        } => {
            let public_key = load_ssh_public_key(vault, &key).await?;
            let sock = default_ssh_agent_endpoint()
                .ok()
                .map(|ep| ep.ssh_auth_sock_value());
            let snippet =
                render_git_ssh_signing_config(&public_key, &allowed_signers, sock.as_deref());
            Ok(CommandOutput::stdout(snippet.trim_end_matches('\n')))
        }
        SshCommand::Agent { .. } => Err(CliError::usage(
            "run `cx ssh agent` directly from the CLI entrypoint",
        )),
    }
}

async fn load_ssh_public_key(vault: &CipharxVault, selector: &str) -> Result<String, CliError> {
    let item_id = resolve_item_id(vault, selector).await?;
    let item = vault.get_item(item_id).await?;
    let ItemContent::SshKey(ref ssh) = item.payload.content else {
        return Err(CliError::usage(format!(
            "item '{}' ({}) is not an SSH key",
            item.metadata.title, item.metadata.id
        )));
    };
    let parsed = parse_vault_ssh_public_key(item.metadata.id, &item.metadata.title, ssh)
        .map_err(|err| CliError::usage(format!("invalid SSH key item: {err}")))?;
    Ok(parsed.public_key_openssh)
}

fn vault_path_of(cmd: &SshCommand) -> Option<&Path> {
    match cmd {
        SshCommand::Agent { vault, .. }
        | SshCommand::Status { vault, .. }
        | SshCommand::Keygen { vault, .. }
        | SshCommand::AllowedSigners { vault, .. }
        | SshCommand::GitConfig { vault, .. } => vault.as_deref(),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        ssh: SshArgs,
    }

    #[test]
    fn clap_parses_all_ssh_subcommands() {
        for argv in [
            vec!["cx", "agent"],
            vec!["cx", "status", "--json"],
            vec![
                "cx",
                "keygen",
                "--title",
                "Work Laptop",
                "--algorithm",
                "ed25519",
                "--comment",
                "alice@work",
            ],
            vec![
                "cx",
                "allowed-signers",
                "Work Laptop",
                "--principal",
                "alice@example.com",
            ],
            vec!["cx", "git-config", "Work Laptop"],
        ] {
            TestCli::try_parse_from(argv).expect("parse ssh subcommand");
        }
    }
}
