// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx account <status|signin|signout>` command wrapping
//! `arxiph_store::contacts::AccountService`.
//!
//! Private Base hosted-auth sign-in is optional and per-device: the local vault
//! never depends on this account, and signing out keeps the vault, handle, and
//! contacts intact while stopping directory calls on this device.

use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use arxiph_crypto::secret::secret_string;
use arxiph_store::ArxiphVault;
use arxiph_store::contacts::{AccountService, AccountStatus, EmailCodeStarted, configure_contacts};
use clap::{Args, Subcommand};
use zeroize::Zeroize as _;

use crate::commands::handle::{cli_error_from_contacts, default_contacts_setup};
use crate::exit::{CliError, CommandOutput};
use crate::session::{open_and_unlock_vault, resolve_vault_path, style_dim, style_heading};

/// Top-level arguments for `arx account <subcommand>`.
#[derive(Debug, Args)]
pub struct AccountArgs {
    #[command(subcommand)]
    pub command: AccountCommand,
}

/// Supported `arx account` subcommands.
#[derive(Subcommand)]
pub enum AccountCommand {
    /// Show Private Base account sign-in status and available sign-in methods.
    Status {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Email one-time code sign-in. Without --code: sends the code and prints the otp id.
    Signin {
        /// Email address for one-time code sign-in.
        #[arg(long)]
        email: String,
        /// OTP identifier returned by an earlier `arx account signin --email ...` call.
        #[arg(long)]
        otp_id: Option<String>,
        /// One-time verification code received by email (requires `--otp-id`).
        #[arg(long)]
        code: Option<String>,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Sign out of Private Base on this device only (keeps your vault, handle, and contacts).
    Signout {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

impl fmt::Debug for AccountCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status { vault, json } => f
                .debug_struct("Status")
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::Signin {
                email: _,
                otp_id,
                code,
                vault,
                json,
            } => f
                .debug_struct("Signin")
                .field("email", &"[REDACTED]")
                .field("otp_id", &otp_id.as_ref().map(|_| "[REDACTED]"))
                .field("code", &code.as_ref().map(|_| "[REDACTED]"))
                .field("vault", vault)
                .field("json", json)
                .finish(),
            Self::Signout { vault, json } => f
                .debug_struct("Signout")
                .field("vault", vault)
                .field("json", json)
                .finish(),
        }
    }
}

/// Execute `arx account <subcommand>`.
pub async fn run_account(args: AccountArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    if let Err(err) = configure_contacts(&vault, default_contacts_setup()) {
        vault.close().await;
        return Err(cli_error_from_contacts(err));
    }
    let result = execute_account(&vault, args.command).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx account` against an already-open [`ArxiphVault`].
pub async fn execute_account(
    vault: &ArxiphVault,
    command: AccountCommand,
) -> Result<CommandOutput, CliError> {
    let service = AccountService::new(vault);
    match command {
        AccountCommand::Status { json, .. } => {
            let status = service.status().await.map_err(cli_error_from_contacts)?;
            format_account_status(&status, json)
        }
        AccountCommand::Signin {
            email,
            otp_id,
            code,
            json,
            ..
        } => match (otp_id, code) {
            (Some(raw_otp_id), Some(mut raw_code)) => {
                let trimmed_otp_id = raw_otp_id.trim();
                if trimmed_otp_id.is_empty() {
                    raw_code.zeroize();
                    return Err(CliError::usage("--otp-id must not be empty."));
                }
                let trimmed_code = raw_code.trim().to_owned();
                raw_code.zeroize();
                if trimmed_code.is_empty() {
                    return Err(CliError::usage("Enter the code from your email."));
                }
                let secret_code = secret_string(trimmed_code);
                let status = service
                    .verify_email_code(trimmed_otp_id, &secret_code)
                    .await
                    .map_err(cli_error_from_contacts)?;
                if json {
                    let text = serde_json::to_string_pretty(&status).map_err(|err| {
                        CliError::general(format!("failed serializing account JSON: {err}"))
                    })?;
                    return Ok(CommandOutput::stdout(text));
                }
                Ok(CommandOutput::stdout(
                    "Signed in to Private Base on this device.",
                ))
            }
            (None, Some(mut raw_code)) => {
                raw_code.zeroize();
                Err(CliError::usage(
                    "--otp-id is required when verifying a code with --code.",
                ))
            }
            (Some(_), None) => Err(CliError::usage("--code is required when passing --otp-id.")),
            (None, None) => {
                let started = service
                    .start_email_sign_in(&email)
                    .await
                    .map_err(cli_error_from_contacts)?;
                format_email_code_started(&started, json)
            }
        },
        AccountCommand::Signout { json, .. } => {
            let status = service.sign_out().await.map_err(cli_error_from_contacts)?;
            if json {
                let text = serde_json::to_string_pretty(&status).map_err(|err| {
                    CliError::general(format!("failed serializing account JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(
                "Signed out of Private Base on this device. Your vault, handle, and contacts are kept.",
            ))
        }
    }
}

fn vault_path_of(command: &AccountCommand) -> Option<&Path> {
    match command {
        AccountCommand::Status { vault, .. }
        | AccountCommand::Signin { vault, .. }
        | AccountCommand::Signout { vault, .. } => vault.as_deref(),
    }
}

fn format_account_status(status: &AccountStatus, as_json: bool) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(status).map_err(|err| {
            CliError::general(format!("failed serializing account status JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(text));
    }

    let mut methods = Vec::new();
    if status.methods.passkey {
        methods.push("passkey");
    }
    if status.methods.email_code {
        methods.push("email code");
    }
    let methods_label = if methods.is_empty() {
        "none".to_owned()
    } else {
        methods.join(", ")
    };

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("Private Base account"));
    let _ = writeln!(
        out,
        "  Configured:            {}",
        if status.configured { "yes" } else { "no" }
    );
    let _ = writeln!(
        out,
        "  Status:                {}",
        if status.signed_in {
            "Signed in on this device"
        } else {
            "Signed out on this device"
        }
    );
    if status.signed_in {
        let _ = writeln!(
            out,
            "  Account:               {}",
            status.email.as_deref().unwrap_or("Passkey")
        );
    }
    let _ = writeln!(out, "  Sign-in methods:       {methods_label}");
    let _ = writeln!(
        out,
        "  Passkey authenticator: {}",
        if status.passkey_authenticator {
            "available"
        } else {
            "unavailable"
        }
    );
    if !status.signed_in {
        let _ = writeln!(
            out,
            "  {}",
            style_dim("Your vault never depends on this account.")
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_email_code_started(
    started: &EmailCodeStarted,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(started).map_err(|err| {
            CliError::general(format!("failed serializing email sign-in JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(text));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("Verification code sent"));
    let _ = writeln!(out, "  OTP ID:       {}", started.otp_id);
    let _ = writeln!(out, "  Expires at:   {}", started.expires_at_unix_secs);
    let _ = writeln!(out, "  Resend after: {}s", started.resend_after_secs);
    let _ = writeln!(
        out,
        "  {}",
        style_dim(
            "Finish sign-in with: arx account signin --email <EMAIL> --otp-id <OTP_ID> --code <CODE>"
        )
    );
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

#[cfg(test)]
mod tests {
    use arxiph_store::contacts::SignInMethods;

    use super::*;

    fn signed_in(email: Option<&str>) -> AccountStatus {
        AccountStatus {
            configured: true,
            signed_in: true,
            methods: SignInMethods {
                passkey: true,
                email_code: true,
            },
            passkey_authenticator: true,
            email: email.map(str::to_owned),
        }
    }

    #[test]
    fn status_shows_signed_in_email() {
        let out = format_account_status(&signed_in(Some("sky@example.com")), false)
            .expect("format status");
        assert!(out.stdout.contains("Signed in on this device"));
        assert!(
            out.stdout
                .contains("Account:               sky@example.com")
        );

        let json = format_account_status(&signed_in(Some("sky@example.com")), true)
            .expect("format status json");
        let doc: serde_json::Value = serde_json::from_str(&json.stdout).expect("parse json");
        assert_eq!(doc["email"], "sky@example.com");
    }

    #[test]
    fn status_labels_passkey_account_without_email() {
        let out = format_account_status(&signed_in(None), false).expect("format status");
        assert!(out.stdout.contains("Account:               Passkey"));

        let signed_out = AccountStatus {
            signed_in: false,
            ..signed_in(None)
        };
        let out = format_account_status(&signed_out, false).expect("format status");
        assert!(out.stdout.contains("Signed out on this device"));
        assert!(!out.stdout.contains("Account:"));
    }
}
