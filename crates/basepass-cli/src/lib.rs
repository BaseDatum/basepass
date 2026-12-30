// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Rune-free command-line interface (`bp` / `basepass`) for BasePass (Wave 3 Seam W3-S2).
//!
//! Provides terminal and automation workflows for unlocking vaults (over post-quantum X-Wing
//! desktop IPC or ephemeral `BP_SESSION` environment tokens with zero session files on disk),
//! listing/reading/adding/editing vault items with default secret masking, evaluating live TOTP
//! codes, copying secrets via concealed auto-clear clipboard, managing Sends and Requests,
//! administering AI agent seats (`bp seats` / `basepass agent`), registering browser native
//! messaging host manifests, and generating shell completions.

#![forbid(unsafe_code)]

pub mod agent;
pub mod browser;
pub mod clipboard;
pub mod commands;
pub mod exit;
pub mod session;

use clap::{CommandFactory as _, Parser, Subcommand};

pub use clipboard::{
    CLIPBOARD_HASH_DOMAIN, ClipboardBackend, ClipboardCopyReport, ClipboardError,
    DEFAULT_CLIPBOARD_CLEAR_SECS, clear_if_digest_matches, clipboard_digest,
    copy_secret_with_auto_clear,
};
pub use exit::{CliError, CliExitCode, CommandOutput};

/// Top-level `bp` / `basepass` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "bp",
    version,
    about = "End-to-end encrypted password manager CLI built on Private Base"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// All top-level `bp` subcommands (Seam W3-S2).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Unlock a BasePass vault (desktop X-Wing IPC biometric/passphrase or ephemeral BP_SESSION).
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
    /// Create, list, revoke, and clean up ephemeral BasePass Sends.
    Sends(commands::sends::SendsArgs),
    /// Create, list, poll, inspect, import, and revoke post-quantum Data Requests.
    Requests(commands::requests::RequestsArgs),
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

/// Dispatch a parsed [`Cli`] command, printing stdout/stderr and returning its [`CliExitCode`].
pub async fn run_cli(cli: Cli) -> CliExitCode {
    let result = dispatch_cli(cli).await;
    match result {
        Ok(output) => {
            if let Some(notice) = output.stderr_notice
                && !notice.is_empty()
            {
                eprintln!("{notice}");
            }
            if !output.stdout.is_empty() {
                println!("{}", output.stdout);
            }
            CliExitCode::Success
        }
        Err(err) => {
            if let Some(warning) = err.stderr_warning
                && !warning.is_empty()
            {
                eprintln!("{warning}");
            }
            eprintln!("bp: {}", err.message);
            err.exit_code
        }
    }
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
        Some(Command::Sends(args)) => commands::sends::run_sends(args).await,
        Some(Command::Requests(args)) => commands::requests::run_requests(args).await,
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
