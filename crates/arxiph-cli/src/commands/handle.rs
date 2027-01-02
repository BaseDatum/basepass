// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx handle <status|check|claim|change|release|link|reset-identity>` command
//! wrapping `arxiph_store::contacts::HandleService`.
//!
//! Also provides [`cli_error_from_contacts`] (shared with `commands::contacts` and
//! `commands::share`) for frozen exit-code mapping of handle/contact errors without
//! leaking handles, contact IDs, security codes, or link URLs in stderr diagnostics.

use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use arxiph_core::handles::{check_claimable_by_human, display_agent_address, display_handle};
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_store::contacts::{
    ContactLinkInfo, ContactsAuth, ContactsSetup, HandleCheck, HandleDirectoryStatus,
    HandleService, HandlesAlarm, MyHandleSummary, configure_contacts, user_message,
};
use arxiph_store::{ArxiphVault, PrivateBaseProjectConfig, StoreError};
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::exit::{CliError, CliExitCode, CommandOutput};
use crate::session::{
    now_unix_ms, open_and_unlock_vault, prompt_confirm, resolve_vault_path, stdin_is_interactive,
    style_dim, style_heading, style_warn,
};

/// Top-level arguments for `arx handle <subcommand>`.
#[derive(Debug, Args)]
pub struct HandleArgs {
    #[command(subcommand)]
    pub command: HandleCommand,
}

/// Supported `arx handle` subcommands.
#[derive(Subcommand)]
pub enum HandleCommand {
    /// Show your handle, publication state, agent address, and directory status.
    Status {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Check whether a handle is available to claim.
    Check {
        handle: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Claim a handle for this Private Base account.
    Claim {
        handle: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Change your active handle (your old handle is held for you for 30 days).
    Change {
        handle: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Release your active handle (held for you for 30 days).
    Release {
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show, reset, or turn off your resettable contact link.
    Link {
        #[arg(long, conflicts_with = "delete")]
        reset: bool,
        #[arg(long, conflicts_with = "reset")]
        delete: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Reset your contact security code (every contact will be asked to verify you again).
    #[command(name = "reset-identity")]
    ResetIdentity {
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

impl fmt::Debug for HandleCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status { vault, json } => f
                .debug_struct("Status")
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::Check { vault, json, .. } => f
                .debug_struct("Check")
                .field("handle", &"[REDACTED]")
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::Claim { vault, json, .. } => f
                .debug_struct("Claim")
                .field("handle", &"[REDACTED]")
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::Change {
                yes, vault, json, ..
            } => f
                .debug_struct("Change")
                .field("handle", &"[REDACTED]")
                .field("yes", yes)
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::Release { yes, vault, json } => f
                .debug_struct("Release")
                .field("yes", yes)
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::Link {
                reset,
                delete,
                vault,
                json,
            } => f
                .debug_struct("Link")
                .field("reset", reset)
                .field("delete", delete)
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::ResetIdentity { yes, vault, json } => f
                .debug_struct("ResetIdentity")
                .field("yes", yes)
                .field("vault", vault)
                .field("json", json)
                .finish(),
        }
    }
}

/// Build the default CLI [`ContactsSetup`] from [`PrivateBaseProjectConfig::from_env`]
/// and `PRIVATEBASE_HANDLES_URL` (hosted auth without a CLI passkey authenticator).
#[must_use]
pub(crate) fn default_contacts_setup() -> ContactsSetup {
    let cfg = PrivateBaseProjectConfig::from_env();
    let handles_base_url = arxiph_store::contacts::setup::handles_base_url_from_env();
    ContactsSetup {
        app_id_hex: cfg.app_id,
        publishable_key: cfg.publishable_key,
        handles_base_url,
        auth: ContactsAuth::Hosted { passkey: None },
    }
}

/// Map a handles/contacts [`StoreError`] to a [`CliError`] using the frozen §11.6
/// exit-code table and secret-free [`user_message`] strings.
#[must_use]
pub(crate) fn cli_error_from_contacts(err: StoreError) -> CliError {
    let message = user_message(&err);
    let exit_code = match (&err, err.privatebase_code()) {
        (_, Some(6211 | 7200 | 7201))
        | (
            StoreError::Locked
            | StoreError::SecretHandleInvalidated
            | StoreError::UnlockMethodNotConfigured,
            _,
        ) => CliExitCode::VaultLockedOrAuth,
        (_, Some(6205 | 6216)) | (StoreError::NotFound { .. }, _) => CliExitCode::NotFound,
        (_, Some(6212)) => CliExitCode::ClipboardOrIpcUnavailable,
        (_, Some(6208..=6210 | 6217..=6219 | 6221))
        | (StoreError::SendPlanRequired { .. } | StoreError::ContactOwnerChanged, _) => {
            CliExitCode::PlanOrPolicyDenied
        }
        (StoreError::Validation(_), _) | (_, Some(6201)) => CliExitCode::UsageOrValidation,
        _ => CliExitCode::GeneralError,
    };
    CliError::new(exit_code, message)
}

/// Execute `arx handle <subcommand>`.
pub async fn run_handle(args: HandleArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    if let Err(err) = configure_contacts(&vault, default_contacts_setup()) {
        vault.close().await;
        return Err(cli_error_from_contacts(err));
    }
    let result =
        execute_handle_with_prompt(&vault, args.command, now_unix_ms(), stdin_is_interactive())
            .await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx handle` against an already-open [`ArxiphVault`].
///
/// Always runs non-interactively (never prompts on global TTY stdin).
pub async fn execute_handle(
    vault: &ArxiphVault,
    command: HandleCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_handle_with_prompt(vault, command, now_ms, false).await
}

async fn execute_handle_with_prompt(
    vault: &ArxiphVault,
    command: HandleCommand,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    let service = HandleService::new(vault);
    match command {
        HandleCommand::Status { json, .. } => {
            // A claimed handle stays unpublished until a directory check runs; do one now when
            // it would change the answer. Offline or signed out, show the local state.
            let (mine, directory) = match service.confirm_published().await {
                Ok(refreshed) => refreshed,
                Err(_) => (
                    service.mine().map_err(cli_error_from_contacts)?,
                    service
                        .directory_status()
                        .map_err(cli_error_from_contacts)?,
                ),
            };
            let agent_address = mine.as_ref().map(|m| display_agent_address(&m.handle));
            format_handle_status(mine.as_ref(), agent_address.as_deref(), &directory, json)
        }
        HandleCommand::Check { handle, json, .. } => {
            let result = service
                .check(&handle)
                .await
                .map_err(cli_error_from_contacts)?;
            format_handle_check(&handle, &result, json)
        }
        HandleCommand::Claim { handle, json, .. } => {
            let summary = service
                .claim(&handle, now_ms)
                .await
                .map_err(cli_error_from_contacts)?;
            format_my_handle("Claimed", &summary, json)
        }
        HandleCommand::Change {
            handle, yes, json, ..
        } => {
            let _ =
                check_claimable_by_human(&handle).map_err(|err| CliError::usage(err.message()))?;
            confirm_action(
                "Change your handle? Your contacts keep you. Your old handle is held for you for 30 days.",
                yes,
                allow_prompt,
                "changing your handle",
            )?;
            let summary = service
                .change(&handle, now_ms)
                .await
                .map_err(cli_error_from_contacts)?;
            format_my_handle("Changed handle to", &summary, json)
        }
        HandleCommand::Release { yes, json, .. } => {
            confirm_action(
                "Release your handle? People won't find you by it. Only you can reclaim it for the next 30 days.",
                yes,
                allow_prompt,
                "releasing your handle",
            )?;
            service
                .release(now_ms)
                .await
                .map_err(cli_error_from_contacts)?;
            if json {
                return json_output(&serde_json::json!({ "released": true }));
            }
            Ok(CommandOutput::stdout(
                "Released your handle. Only you can reclaim it for the next 30 days.",
            ))
        }
        HandleCommand::Link {
            reset,
            delete,
            json,
            ..
        } => {
            if reset && delete {
                return Err(CliError::usage(
                    "--reset and --delete cannot be used together.",
                ));
            }
            if delete {
                service
                    .delete_contact_link()
                    .await
                    .map_err(cli_error_from_contacts)?;
                if json {
                    return json_output(&serde_json::json!({ "deleted": true }));
                }
                return Ok(CommandOutput::stdout("Turned off your contact link."));
            }
            let info = if reset {
                service
                    .reset_contact_link()
                    .await
                    .map_err(cli_error_from_contacts)?
            } else {
                service
                    .contact_link()
                    .await
                    .map_err(cli_error_from_contacts)?
            };
            format_contact_link(&info, reset, json)
        }
        HandleCommand::ResetIdentity { yes, json, .. } => {
            confirm_action(
                "Reset your security code? Every contact will be asked to verify you again. Do this if you think one of your devices was compromised.",
                yes,
                allow_prompt,
                "resetting your security code",
            )?;
            service
                .reset_contact_identity(now_ms)
                .await
                .map_err(cli_error_from_contacts)?;
            if json {
                return json_output(&serde_json::json!({ "reset": true }));
            }
            Ok(CommandOutput::stdout(
                "Reset your security code. Your contacts will be asked to verify you again.",
            ))
        }
    }
}

fn confirm_action(
    prompt: &str,
    yes: bool,
    allow_prompt: bool,
    action_label: &str,
) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    if allow_prompt && stdin_is_interactive() {
        let confirmed = prompt_confirm(prompt, false)?;
        if !confirmed {
            return Err(CliError::usage("operation canceled by user"));
        }
        return Ok(());
    }
    Err(CliError::usage(format!(
        "{action_label} requires --yes in non-interactive mode"
    )))
}

fn json_output<T: Serialize>(value: &T) -> Result<CommandOutput, CliError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| CliError::general(format!("failed serializing JSON output: {err}")))?;
    Ok(CommandOutput::stdout(text))
}

fn vault_path_of(command: &HandleCommand) -> Option<&Path> {
    match command {
        HandleCommand::Status { vault, .. }
        | HandleCommand::Check { vault, .. }
        | HandleCommand::Claim { vault, .. }
        | HandleCommand::Change { vault, .. }
        | HandleCommand::Release { vault, .. }
        | HandleCommand::Link { vault, .. }
        | HandleCommand::ResetIdentity { vault, .. } => vault.as_deref(),
    }
}

fn alarm_message(alarm: HandlesAlarm) -> &'static str {
    match alarm {
        HandlesAlarm::BindingUnexpected => {
            "Your handle was changed from outside your devices. If you didn't do this, reset your security code and contact Arxiph support."
        }
        HandlesAlarm::DirectoryInconsistent => {
            "The handle directory gave inconsistent answers. New lookups are paused."
        }
        HandlesAlarm::Moderated => "Arxiph changed your handle for a policy reason.",
        HandlesAlarm::Suspended => "Your handle was suspended.",
    }
}

fn format_handle_status(
    mine: Option<&MyHandleSummary>,
    agent_address: Option<&str>,
    directory: &HandleDirectoryStatus,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        return json_output(&serde_json::json!({
            "handle": mine.map(|m| display_handle(&m.handle)),
            "my_handle": mine,
            "published": mine.map(|m| m.published),
            "agent_address": agent_address,
            "directory": {
                "last_check_unix_secs": directory.last_check_unix_secs,
                "alarm": directory.alarm,
                "lookups_left": directory.lookups_left,
            },
        }));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("Your handle"));
    match mine {
        Some(summary) => {
            let disp = display_handle(&summary.handle);
            let state = if summary.published {
                "published"
            } else {
                "Publishing…"
            };
            let _ = writeln!(out, "  Handle:        {disp} ({state})");
        }
        None => {
            let _ = writeln!(out, "  Handle:        (none)");
        }
    }
    match agent_address {
        Some(addr) => {
            let _ = writeln!(out, "  Agent address: {addr}");
        }
        None => {
            let _ = writeln!(
                out,
                "  Agent address: {}",
                style_dim("Claim a handle to get an agent address.")
            );
        }
    }
    match (directory.alarm, directory.last_check_unix_secs) {
        (Some(alarm), _) => {
            let _ = writeln!(out, "  Directory:     {}", style_warn(alarm_message(alarm)));
        }
        (None, Some(_)) => {
            let _ = writeln!(out, "  Directory:     Verified");
        }
        (None, None) => {
            let _ = writeln!(out, "  Directory:     {}", style_dim("Not checked yet"));
        }
    }
    if directory.last_check_unix_secs.is_none() {
        let _ = write!(out, "  Lookups:       {}", style_dim("Not loaded yet"));
    } else if directory.lookups_left == 0 {
        let _ = write!(out, "  Lookups:       fetched on your next lookup");
    } else {
        let _ = write!(
            out,
            "  Lookups:       {} ready on this device",
            directory.lookups_left
        );
    }
    Ok(CommandOutput::stdout(out))
}

fn format_handle_check(
    input: &str,
    result: &HandleCheck,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        return json_output(result);
    }

    let label = check_claimable_by_human(input)
        .map(|canonical| display_handle(&canonical))
        .unwrap_or_else(|_| "That handle".to_owned());
    let line = match result {
        HandleCheck::Available => format!("{label} is available."),
        HandleCheck::Taken => format!("{label} is taken."),
        HandleCheck::Unavailable => format!("{label} isn't available."),
        HandleCheck::Invalid { message } => message.clone(),
    };
    Ok(CommandOutput::stdout(line))
}

fn format_my_handle(
    verb: &str,
    summary: &MyHandleSummary,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        return json_output(summary);
    }

    let disp = display_handle(&summary.handle);
    let agent = display_agent_address(&summary.handle);
    let suffix = if summary.published {
        ""
    } else {
        " (Publishing…)"
    };
    let mut out = String::new();
    let _ = writeln!(out, "{verb} {disp}{suffix}.");
    let _ = write!(out, "Agent address: {agent}");
    Ok(CommandOutput::stdout(out))
}

fn format_contact_link(
    info: &ContactLinkInfo,
    was_reset: bool,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let doc = if was_reset {
            serde_json::json!({
                "url": info.url.expose_secret(),
                "created_at_unix_secs": info.created_at_unix_secs,
                "reset": true,
            })
        } else {
            serde_json::json!({
                "url": info.url.expose_secret(),
                "created_at_unix_secs": info.created_at_unix_secs,
            })
        };
        return json_output(&doc);
    }

    let mut out = String::new();
    let heading = if was_reset {
        "Reset contact link (old copies no longer work)"
    } else {
        "Contact link"
    };
    let _ = writeln!(out, "{}", style_heading(heading));
    let _ = writeln!(out, "  URL: {}", info.url.expose_secret());
    let _ = write!(
        out,
        "  {}",
        style_dim("Anyone with this link can send you a contact request.")
    );
    Ok(CommandOutput::stdout(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb_err(code: u32) -> StoreError {
        StoreError::PrivateBase {
            code,
            message: "internal detail that must not surface".to_owned(),
        }
    }

    #[test]
    fn cli_error_from_contacts_maps_frozen_exit_codes() {
        assert_eq!(
            cli_error_from_contacts(pb_err(6211)).exit_code,
            CliExitCode::VaultLockedOrAuth
        );
        assert_eq!(
            cli_error_from_contacts(StoreError::Locked).exit_code,
            CliExitCode::VaultLockedOrAuth
        );
        assert_eq!(
            cli_error_from_contacts(pb_err(6205)).exit_code,
            CliExitCode::NotFound
        );
        assert_eq!(
            cli_error_from_contacts(pb_err(6216)).exit_code,
            CliExitCode::NotFound
        );
        let nf = cli_error_from_contacts(StoreError::NotFound {
            kind: "contact",
            id: "deadbeefdeadbeefdeadbeefdeadbeef".to_owned(),
        });
        assert_eq!(nf.exit_code, CliExitCode::NotFound);
        assert!(!nf.message.contains("deadbeef"));

        assert_eq!(
            cli_error_from_contacts(pb_err(6212)).exit_code,
            CliExitCode::ClipboardOrIpcUnavailable
        );
        for code in [6208, 6209, 6210, 6217, 6218, 6219, 6221] {
            assert_eq!(
                cli_error_from_contacts(pb_err(code)).exit_code,
                CliExitCode::PlanOrPolicyDenied,
                "expected PlanOrPolicyDenied for E{code}"
            );
        }
        assert_eq!(
            cli_error_from_contacts(StoreError::ContactOwnerChanged).exit_code,
            CliExitCode::PlanOrPolicyDenied
        );
        assert_eq!(
            cli_error_from_contacts(pb_err(6201)).exit_code,
            CliExitCode::UsageOrValidation
        );
        assert_eq!(
            cli_error_from_contacts(StoreError::Validation("Enter a handle.".to_owned())).exit_code,
            CliExitCode::UsageOrValidation
        );
        for code in [
            6200, 6202, 6203, 6204, 6206, 6207, 6213, 6214, 6215, 6220, 6222, 6223, 6224, 6225,
            6226, 6227,
        ] {
            assert_eq!(
                cli_error_from_contacts(pb_err(code)).exit_code,
                CliExitCode::GeneralError,
                "expected GeneralError for E{code}"
            );
        }
    }
}
