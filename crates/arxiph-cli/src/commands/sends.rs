// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx sends <create|list|revoke|cleanup>` command wrapping `arxiph_store::sends::SendService`.
//!
//! Maps `StoreError::SendPlanRequired` (`E6012`) to `CliExitCode::PlanOrPolicyDenied` (`6`) with
//! a plain-language explanation.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use arxiph_core::item::ItemContent;
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_bytes};
use arxiph_store::sends::{
    CreateSendRequest, CreatedSend, SendCleanupReport, SendKind, SendRecord, SendService,
    SendStatus,
};
use arxiph_store::{ArxiphVault, VaultStore as _};
use clap::{Args, Subcommand};
use privatebase::{Expiry, LinkAvailability, LinkPassword};
use uuid::Uuid;

use crate::commands::resolve_item_id;
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_ms, open_and_unlock_vault, prompt_masked_secret, read_secret_from_stdin,
    resolve_vault_path, stdin_is_interactive, style_dim, style_heading,
};

/// Top-level arguments for `arx sends <subcommand>`.
#[derive(Debug, Args)]
pub struct SendsArgs {
    #[command(subcommand)]
    pub command: SendsCommand,
}

/// Supported `arx sends` subcommands.
#[derive(Debug, Subcommand)]
pub enum SendsCommand {
    /// Create a frozen one-way Send link (`text`, `credential`, or `file`).
    Create {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Human-readable Send name.
        #[arg(long)]
        name: String,
        /// Send kind (`text`, `credential`, `file`).
        #[arg(long, default_value = "text")]
        kind: String,
        /// Read secret text or credential password from stdin.
        #[arg(long)]
        text_stdin: bool,
        /// Copy selected fields from an existing vault item (UUID or title) for a credential Send.
        #[arg(long)]
        from_item: Option<String>,
        /// Username to include in a `credential` Send.
        #[arg(long)]
        username: Option<String>,
        /// Local file path to seal and attach for a `file` Send.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional MIME type for a `file` Send.
        #[arg(long)]
        mime: Option<String>,
        /// Expiry policy (`30m`, `24h`, `7d`, `never`; default `7d`).
        #[arg(long)]
        expires: Option<String>,
        /// Optional maximum number of opens before expiry.
        #[arg(long)]
        max_opens: Option<u32>,
        /// Generate a 5-word BIP-39 access passphrase for this Send.
        #[arg(long, conflicts_with = "password_stdin")]
        generate_password: bool,
        /// Read a custom access password for this Send from piped stdin (`LinkPassword::Custom`).
        #[arg(long, conflicts_with_all = ["generate_password", "text_stdin"])]
        password_stdin: bool,
        /// Hide sender metadata in the Send viewer.
        #[arg(long)]
        hide_sender: bool,
        /// Store this Send on the Private Base Virtual Device so it opens while your devices are
        /// offline (requires a paid Virtual Device plan). Default is free peer-to-peer from your
        /// own devices.
        #[arg(long)]
        offline: bool,
        /// Custom viewer base URL override (defaults to `https://link.arxiph.com/s/`).
        #[arg(long)]
        link_base: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List all Sends recorded in the vault.
    List {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Revoke an active Send and hard-delete its ephemeral payload row.
    Revoke {
        /// Send UUID to revoke.
        id: String,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Mark expired Sends and hard-delete lingering ephemeral `send_payloads` rows.
    Cleanup {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx sends <subcommand>`.
pub async fn run_sends(args: SendsArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let service = SendService::new(&vault);
    let result = execute_sends_with_service_and_prompt(
        &vault,
        &service,
        args.command,
        None,
        now_unix_ms(),
        stdin_is_interactive(),
    )
    .await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx sends` accepting an explicit [`SendService`] and optional
/// pre-read `stdin_secret`.
///
/// Always runs non-interactively (never prompts on global TTY stdin).
pub async fn execute_sends_with_service(
    vault: &ArxiphVault,
    service: &SendService<'_>,
    command: SendsCommand,
    stdin_secret: Option<SecretString>,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_sends_with_service_and_prompt(vault, service, command, stdin_secret, now_ms, false)
        .await
}

async fn execute_sends_with_service_and_prompt(
    vault: &ArxiphVault,
    service: &SendService<'_>,
    command: SendsCommand,
    stdin_secret: Option<SecretString>,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    match command {
        SendsCommand::Create {
            name,
            kind,
            text_stdin,
            from_item,
            username,
            file,
            mime,
            expires,
            max_opens,
            generate_password,
            password_stdin,
            hide_sender,
            offline,
            link_base,
            json,
            ..
        } => {
            let parsed_kind = parse_send_kind(&kind)?;
            let parsed_expiry = match expires.as_deref() {
                Some(raw) => {
                    Expiry::parse(raw.trim()).map_err(|err| CliError::usage(err.to_string()))?
                }
                None => Expiry::Default,
            };
            if password_stdin && text_stdin {
                return Err(CliError::usage(
                    "--password-stdin cannot be combined with --text-stdin",
                ));
            }
            let password_mode = if generate_password {
                LinkPassword::Generate
            } else if password_stdin {
                let custom = read_secret_from_stdin()?;
                LinkPassword::Custom(custom.expose_secret().to_owned())
            } else {
                LinkPassword::None
            };

            let mut req = CreateSendRequest {
                name,
                kind: parsed_kind,
                source_item_id: None,
                text: None,
                username,
                password: None,
                notes: None,
                file_name: None,
                file_mime: mime,
                file_bytes: None,
                hide_sender,
                expires: parsed_expiry,
                password_mode,
                max_opens,
                link_base,
                available_offline: offline,
            };

            match parsed_kind {
                SendKind::Text => {
                    let text = if let Some(sec) = stdin_secret {
                        sec
                    } else if text_stdin {
                        read_secret_from_stdin()?
                    } else if allow_prompt && stdin_is_interactive() {
                        prompt_masked_secret("Send secret text:")?
                    } else {
                        return Err(CliError::usage(
                            "Send secret text requires --text-stdin or an interactive terminal (TTY)",
                        ));
                    };
                    req.text = Some(text);
                }
                SendKind::Credential => {
                    if let Some(selector) = from_item {
                        let item_id = resolve_item_id(vault, &selector).await?;
                        let item = vault.get_item(item_id).await?;
                        req.source_item_id = Some(item.metadata.id);
                        if let ItemContent::Login(login) = item.payload.content {
                            if req.username.is_none() {
                                req.username = login.username;
                            }
                            req.password = login.password;
                        }
                        req.notes = item.payload.notes;
                    } else if let Some(sec) = stdin_secret {
                        req.password = Some(sec);
                    } else if text_stdin {
                        req.password = Some(read_secret_from_stdin()?);
                    } else if req.username.is_none() {
                        if allow_prompt && stdin_is_interactive() {
                            req.password = Some(prompt_masked_secret("Credential password:")?);
                        } else {
                            return Err(CliError::usage(
                                "Credential Send requires --from-item, --text-stdin, --username, or an interactive terminal (TTY)",
                            ));
                        }
                    }
                }
                SendKind::File => {
                    let file_path = file.ok_or_else(|| {
                        CliError::usage("--file <PATH> is required when --kind file")
                    })?;
                    let file_name = file_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|n| !n.is_empty())
                        .ok_or_else(|| CliError::usage("invalid --file path"))?
                        .to_owned();
                    let raw_bytes = fs::read(&file_path).map_err(|err| {
                        CliError::general(format!(
                            "failed reading file '{}': {err}",
                            file_path.display()
                        ))
                    })?;
                    req.file_name = Some(file_name);
                    req.file_bytes = Some(secret_bytes(raw_bytes));
                }
            }

            let created = service.create(req, now_ms).await?;
            format_created_send(&created, json)
        }
        SendsCommand::List { json, .. } => {
            let sends = service.list()?;
            format_send_list(&sends, json)
        }
        SendsCommand::Revoke { id, json, .. } => {
            let send_id = Uuid::parse_str(id.trim())
                .map_err(|err| CliError::usage(format!("invalid Send UUID '{id}': {err}")))?;
            let report = service.revoke(send_id, now_ms).await?;
            if json {
                let doc = serde_json::json!({
                    "id": send_id,
                    "stopped_serving": report.stopped_serving,
                    "store_copy_deleted": report.store_copy_deleted,
                    "members_revoked": report.members_revoked,
                    "note": report.note,
                });
                let text = serde_json::to_string_pretty(&doc).map_err(|err| {
                    CliError::general(format!("failed serializing revoke JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Revoked Send {send_id}.\n{}",
                report.note
            )))
        }
        SendsCommand::Cleanup { json, .. } => {
            let report = service.cleanup_expired(now_ms).await?;
            format_cleanup_report(&report, json)
        }
    }
}

fn vault_path_of(cmd: &SendsCommand) -> Option<&std::path::Path> {
    match cmd {
        SendsCommand::Create { vault, .. }
        | SendsCommand::List { vault, .. }
        | SendsCommand::Revoke { vault, .. }
        | SendsCommand::Cleanup { vault, .. } => vault.as_deref(),
    }
}

fn parse_send_kind(raw: &str) -> Result<SendKind, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "text" => Ok(SendKind::Text),
        "credential" | "login" => Ok(SendKind::Credential),
        "file" => Ok(SendKind::File),
        other => Err(CliError::usage(format!(
            "unsupported Send kind '{other}'; expected one of: text, credential, file"
        ))),
    }
}

fn format_availability(avail: LinkAvailability) -> &'static str {
    match avail {
        LinkAvailability::Anytime => "anytime (Virtual Device / offline store)",
        LinkAvailability::WhileYourDevicesAreOnline => "while your devices are online",
        LinkAvailability::SameNetworkOnly => "same network only",
    }
}

fn format_send_status(status: SendStatus) -> &'static str {
    match status {
        SendStatus::Active => "active",
        SendStatus::Expired => "expired",
        SendStatus::Revoked => "revoked",
    }
}

fn format_send_kind(kind: SendKind) -> &'static str {
    match kind {
        SendKind::Text => "text",
        SendKind::Credential => "credential",
        SendKind::File => "file",
    }
}

fn format_created_send(created: &CreatedSend, as_json: bool) -> Result<CommandOutput, CliError> {
    if as_json {
        let doc = serde_json::json!({
            "record": created.record,
            "url": created.url.expose_secret(),
            "generated_password": created.generated_password.as_ref().map(ExposeSecret::expose_secret),
            "availability": created.availability,
            "warnings": created.warnings,
        });
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing Send JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("Created Send:"));
    let _ = writeln!(out, "  ID:           {}", created.record.id);
    let _ = writeln!(out, "  Name:         {}", created.record.name);
    let _ = writeln!(
        out,
        "  Kind:         {}",
        format_send_kind(created.record.kind)
    );
    let _ = writeln!(
        out,
        "  Availability: {}",
        format_availability(created.availability)
    );
    if created.availability != LinkAvailability::Anytime {
        let _ = writeln!(
            out,
            "  Note:         Opens only while one of your devices is online."
        );
    }
    let _ = writeln!(
        out,
        "  URL:          {} {}",
        created.url.expose_secret(),
        style_dim("(bearer capability; share only with intended recipient)")
    );
    if let Some(ref pw) = created.generated_password {
        let _ = writeln!(out, "  Passphrase:   {}", pw.expose_secret());
    }
    for warning in &created.warnings {
        let _ = writeln!(out, "  Warning:      {warning}");
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_send_list(sends: &[SendRecord], as_json: bool) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(sends)
            .map_err(|err| CliError::general(format!("failed serializing Sends JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }
    if sends.is_empty() {
        return Ok(CommandOutput::stdout("No Sends found."));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        style_heading(&format!(
            "{:<36}  {:<10}  {:<8}  {:<9}  NAME",
            "ID", "KIND", "STATUS", "OPENS"
        ))
    );
    for s in sends {
        let opens = match s.max_opens {
            Some(max) => format!("{}/{max}", s.opens),
            None => s.opens.to_string(),
        };
        let _ = writeln!(
            out,
            "{:<36}  {:<10}  {:<8}  {:<9}  {}",
            s.id,
            format_send_kind(s.kind),
            format_send_status(s.status),
            opens,
            s.name
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_cleanup_report(
    report: &SendCleanupReport,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let doc = serde_json::json!({
            "expired_marked": report.expired_marked,
            "payloads_deleted": report.payloads_deleted,
        });
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing cleanup JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }

    Ok(CommandOutput::stdout(format!(
        "Cleaned up Sends: {} marked expired, {} ephemeral payload(s) deleted.",
        report.expired_marked, report.payloads_deleted
    )))
}
