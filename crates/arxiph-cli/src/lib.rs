// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Rune-free command-line interface (`arx` / `arxiph`) for Arxiph (Wave 3 Seam W3-S2).
//!
//! Provides terminal and automation workflows for unlocking vaults (over post-quantum X-Wing
//! desktop IPC or ephemeral `CX_SESSION` environment tokens with zero session files on disk),
//! listing/reading/adding/editing vault items with default secret masking, evaluating live TOTP
//! codes, copying secrets via concealed auto-clear clipboard, managing Sends and Requests,
//! administering AI agent seats (`arx seats` / `arxiph agent`), registering browser native
//! messaging host manifests, and generating shell completions.

#![forbid(unsafe_code)]

pub mod agent;
pub mod browser;
pub mod clipboard;
pub mod commands;
pub mod exit;
pub mod session;

use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::{CommandFactory as _, Parser, Subcommand};

pub use clipboard::{
    CLIPBOARD_HASH_DOMAIN, ClipboardBackend, ClipboardCopyReport, ClipboardError,
    DEFAULT_CLIPBOARD_CLEAR_SECS, clear_if_digest_matches, clipboard_digest,
    copy_secret_with_auto_clear,
};
pub use commands::secret_ref::{
    SECRET_REF_SCHEME, SecretReference, parse_secret_reference, resolve_field_on_item,
    resolve_secret_reference,
};
pub use exit::{CliError, CliExitCode, CommandOutput};

/// Top-level `arx` / `arxiph` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "arx",
    version,
    about = "End-to-end encrypted password manager CLI built on Private Base"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// All top-level `arx` subcommands (Seam W3-S2).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Unlock a Arxiph vault (desktop X-Wing IPC biometric/passphrase or ephemeral CX_SESSION).
    Unlock(commands::vault::UnlockArgs),
    /// Lock desktop vaults via IPC or clear local session guidance.
    Lock(commands::vault::LockArgs),
    /// Print version, IPC protocol version, desktop IPC reachability, and vault lock state.
    Status(commands::vault::StatusArgs),
    /// List non-secret vault item metadata.
    List(commands::items::ListArgs),
    /// Fetch a vault item (secrets masked by default unless `--reveal` or `--field` is passed).
    Get(commands::items::GetArgs),
    /// Create a new vault item (secrets via `--password-stdin`, `--generate`, or masked prompt).
    Add(commands::items::AddArgs),
    /// Edit an existing vault item while preserving password history.
    Edit(commands::items::EditArgs),
    /// Delete a vault item (moves to Trash by default; `--permanent` purges).
    Delete(commands::items::DeleteArgs),
    /// List, restore, purge, or empty trashed vault items.
    Trash(commands::items::TrashArgs),
    /// Generate a cryptographically random password, passphrase, PIN, or username/alias.
    Generate(commands::generate::GenerateArgs),
    /// Inspect sync status, link devices, pair offline over LAN, and manage peers.
    Sync(commands::sync::SyncArgs),
    /// Manage Account Recovery Kit, enrolled devices, 72h removal, and `.privatebase-backup` files.
    Recovery(commands::recovery::RecoveryArgs),
    /// Create, join, and administer Shared Vaults, RBAC members, and `.pbevidence` compliance packs.
    #[command(visible_alias = "vaults")]
    Shared(commands::shared::SharedArgs),
    /// Manage Travel Mode safe-vault policies and local purge/re-sync state.
    Travel(commands::travel::TravelArgs),
    /// Manage Emergency Access guardians (client-enforced wait period, zero key escrow).
    Emergency(commands::emergency::EmergencyArgs),
    /// Run the local OpenSSH agent, generate SSH keypairs, and print Git SSHSIG configuration.
    Ssh(commands::ssh::SshArgs),
    /// Create, list, rename, and delete vault folders.
    Folders(commands::org::FoldersArgs),
    /// Create, list, and delete vault tags.
    Tags(commands::org::TagsArgs),
    /// List, upload, download, delete, and pin encrypted item attachments.
    Attachments(commands::org::AttachmentsArgs),
    /// List and restore password history entries for an item.
    History(commands::org::HistoryArgs),
    /// List and delete stored WebAuthn passkeys.
    Passkey(commands::passkey::PasskeyArgs),
    /// Read a secret value directly by `cx://<vault>/<item>/<field>` reference URI.
    Read(commands::secret_ref::ReadArgs),
    /// Inject `{{ cx://... }}` placeholders in a template file or stdin.
    Inject(commands::inject::InjectArgs),
    /// Run a child command with `cx://` secrets injected via environment variables and masked output.
    ///
    /// Security caveat: A shell-capable AI agent given raw secret values through `arx run` can read
    /// or exfiltrate them. Prefer `cx://` references via the Arxiph local outbound proxy, fixed
    /// local protocol endpoints, `arx hook`, or `arx agent launch` so agents never see raw values.
    Run(commands::run_cmd::RunArgs),
    /// Inspect `.env` files for `cx://` references and local protocol endpoints (`arx env check`).
    Env(commands::env_hook::EnvArgs),
    /// Print or evaluate direnv-style `.arxiph` shell hooks (`zsh`, `bash`, `fish`, `powershell`).
    Hook(commands::env_hook::HookArgs),
    /// Audit vault security health offline (with optional `--hibp` k-anonymity breach scan).
    Health(commands::health::HealthArgs),
    /// Import items from Bitwarden, KeePass KDBX, 1Password 1PUX, Proton, Dashlane, browser CSV, CXF, or Private Base backup.
    Import(commands::portability::ImportArgs),
    /// Export vault items to encrypted KDBX4, FIDO CXF JSON, or Private Base backup.
    Export(commands::portability::ExportArgs),
    /// Create, list, revoke, and clean up ephemeral Arxiph Sends.
    Sends(commands::sends::SendsArgs),
    /// Create, list, poll, inspect, import, and revoke post-quantum Data Requests.
    Requests(commands::requests::RequestsArgs),
    /// Sign in to a Private Base account on this device (needed for handles).
    Account(commands::account::AccountArgs),
    /// Claim, change, release, and inspect your handle and contact link.
    Handle(commands::handle::HandleArgs),
    /// Add, verify, and manage contacts; read your contacts Inbox.
    #[command(visible_alias = "contact")]
    Contacts(commands::contacts::ContactsArgs),
    /// Share an item, shared vault, or Request with a contact or @handle.
    Share(commands::share::ShareArgs),
    /// Manage scoped AI agent seats, proposals, and metadata-only audit activity.
    #[command(visible_alias = "agent")]
    Seats(agent::AgentArgs),
    /// Register or uninstall WebExtension native messaging host manifests.
    Browser(browser::BrowserArgs),
    /// Generate shell completion scripts (`bash`, `zsh`, `fish`, `powershell`, `elvish`).
    Completions(commands::completions::CompletionsArgs),
    /// Hidden detached clipboard auto-clear helper (reads salt/digest/delay from stdin).
    #[command(name = "__clipboard-clear", hide = true)]
    ClipboardClear,
}

/// Parse arguments from `std::env::args_os()`, execute the selected command, print output, and
/// return the frozen [`CliExitCode`].
pub async fn run_from_env() -> CliExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let is_help_or_version = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = err.print();
            return if is_help_or_version {
                CliExitCode::Success
            } else {
                CliExitCode::UsageOrValidation
            };
        }
    };

    run_cli(cli).await
}

/// Parse arguments from `std::env::args_os()`, execute the selected command, print output, and
/// return the process [`ExitCode`] (preserving exact child exit codes for `arx run`).
pub async fn run_from_env_exit_code() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let is_help_or_version = matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            );
            let _ = err.print();
            return if is_help_or_version {
                CliExitCode::Success.into()
            } else {
                CliExitCode::UsageOrValidation.into()
            };
        }
    };

    run_cli_exit_code(cli).await
}

/// Dispatch a parsed [`Cli`] command, printing stdout/stderr and returning its [`ExitCode`]
/// (preserving exact child exit codes for `arx run` and exact newline semantics for `arx read` / `arx inject`).
pub async fn run_cli_exit_code(cli: Cli) -> ExitCode {
    if let Some(Command::Run(args)) = cli.command {
        return match commands::run_cmd::run_command_process(&args).await {
            Ok(outcome) => {
                let byte = u8::try_from(outcome.exit_code).unwrap_or(1);
                ExitCode::from(byte)
            }
            Err(err) => {
                emit_cli_error(&err);
                err.exit_code.into()
            }
        };
    }

    let raw_stdout_mode = match &cli.command {
        Some(Command::Read(args)) => args.no_newline && args.out_file.is_none(),
        Some(Command::Inject(args)) => args.out_file.is_none(),
        _ => false,
    };

    match dispatch_cli(cli).await {
        Ok(output) => {
            emit_command_output(&output, raw_stdout_mode);
            CliExitCode::Success.into()
        }
        Err(err) => {
            emit_cli_error(&err);
            err.exit_code.into()
        }
    }
}

/// Dispatch a parsed [`Cli`] command, printing stdout/stderr and returning its [`CliExitCode`].
pub async fn run_cli(cli: Cli) -> CliExitCode {
    let raw_stdout_mode = match &cli.command {
        Some(Command::Read(args)) => args.no_newline && args.out_file.is_none(),
        Some(Command::Inject(args)) => args.out_file.is_none(),
        _ => false,
    };

    let result = dispatch_cli(cli).await;
    match result {
        Ok(output) => {
            emit_command_output(&output, raw_stdout_mode);
            CliExitCode::Success
        }
        Err(err) => {
            emit_cli_error(&err);
            err.exit_code
        }
    }
}

fn emit_command_output(output: &CommandOutput, raw_stdout: bool) {
    if let Some(ref notice) = output.stderr_notice
        && !notice.is_empty()
    {
        eprintln!("{notice}");
    }
    if !output.stdout.is_empty() {
        if raw_stdout {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(output.stdout.as_bytes());
            let _ = stdout.flush();
        } else {
            println!("{}", output.stdout);
        }
    }
}

fn emit_cli_error(err: &CliError) {
    if let Some(ref warning) = err.stderr_warning
        && !warning.is_empty()
    {
        eprintln!("{warning}");
    }
    eprintln!("arx: {}", err.message);
}

/// Dispatch a parsed [`Cli`] command and return its structured [`CommandOutput`] or [`CliError`].
pub async fn dispatch_cli(cli: Cli) -> Result<CommandOutput, CliError> {
    match cli.command {
        None => {
            commands::vault::run_status(commands::vault::StatusArgs {
                vault: None,
                json: false,
            })
            .await
        }
        Some(Command::Status(args)) => commands::vault::run_status(args).await,
        Some(Command::Unlock(args)) => commands::vault::run_unlock(args).await,
        Some(Command::Lock(args)) => commands::vault::run_lock(args).await,
        Some(Command::List(args)) => commands::items::run_list(args).await,
        Some(Command::Get(args)) => commands::items::run_get(args).await,
        Some(Command::Add(args)) => commands::items::run_add(args).await,
        Some(Command::Edit(args)) => commands::items::run_edit(args).await,
        Some(Command::Delete(args)) => commands::items::run_delete(args).await,
        Some(Command::Trash(args)) => commands::items::run_trash(args).await,
        Some(Command::Generate(args)) => commands::generate::run_generate(args),
        Some(Command::Sync(args)) => commands::sync::run_sync(args).await,
        Some(Command::Recovery(args)) => commands::recovery::run_recovery(args).await,
        Some(Command::Shared(args)) => commands::shared::run_shared(args).await,
        Some(Command::Travel(args)) => commands::travel::run_travel(args).await,
        Some(Command::Emergency(args)) => commands::emergency::run_emergency(args).await,
        Some(Command::Ssh(args)) => commands::ssh::run_ssh(args).await,
        Some(Command::Folders(args)) => commands::org::run_folders(args).await,
        Some(Command::Tags(args)) => commands::org::run_tags(args).await,
        Some(Command::Attachments(args)) => commands::org::run_attachments(args).await,
        Some(Command::History(args)) => commands::org::run_history(args).await,
        Some(Command::Passkey(args)) => commands::passkey::run_passkey(args).await,
        Some(Command::Read(args)) => commands::secret_ref::run_read(args).await,
        Some(Command::Inject(args)) => commands::inject::run_inject(args).await,
        Some(Command::Run(args)) => commands::run_cmd::run_cmd(args).await,
        Some(Command::Env(args)) => commands::env_hook::run_env_command(args).await,
        Some(Command::Hook(args)) => commands::env_hook::run_hook_command(args),
        Some(Command::Health(args)) => commands::health::run_health(args).await,
        Some(Command::Import(args)) => commands::portability::run_import(args).await,
        Some(Command::Export(args)) => commands::portability::run_export(args).await,
        Some(Command::Sends(args)) => commands::sends::run_sends(args).await,
        Some(Command::Requests(args)) => commands::requests::run_requests(args).await,
        Some(Command::Account(args)) => commands::account::run_account(args).await,
        Some(Command::Handle(args)) => commands::handle::run_handle(args).await,
        Some(Command::Contacts(args)) => commands::contacts::run_contacts(args).await,
        Some(Command::Share(args)) => commands::share::run_share(args).await,
        Some(Command::Seats(args)) => agent::run_agent_command(args).await,
        Some(Command::Browser(args)) => browser::run_browser_command(args),
        Some(Command::Completions(args)) => {
            let mut cmd = Cli::command();
            commands::completions::run_completions(args, &mut cmd)
        }
        Some(Command::ClipboardClear) => {
            let _ = clipboard::run_detached_clear_worker_from_stdin()?;
            Ok(CommandOutput::stdout(String::new()))
        }
    }
}
