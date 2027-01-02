// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx contacts` subcommands wrapping `arxiph_store::contacts::{ContactsService, InboxService}`
//! (§6, §7.4, §8.2, §11.6).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use arxiph_core::contact_qr::{ContactQrPayload, classify_contact_payload};
use arxiph_core::handles::{
    MSG_NOT_A_CONTACT_PAYLOAD, display_agent_address, display_handle, format_security_code,
    security_code_groups,
};
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_store::ArxiphVault;
use arxiph_store::contacts::directory::LookupCache;
use arxiph_store::contacts::{
    ConnectRequestSummary, ContactStatus, ContactSummary, ContactsService, InboxEntry,
    InboxEntryKind, InboxService, LookupStatus, LookupView, TrustState, configure_contacts,
};
use clap::{Args, Subcommand};

use crate::commands::handle::cli_error_from_contacts;
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_ms, open_and_unlock_vault, prompt_confirm, read_secret_from_stdin, resolve_vault_path,
    stdin_is_interactive, style_dim, style_heading,
};

/// Top-level arguments for `arx contacts <subcommand>` (alias: `arx contact`).
#[derive(Debug, Args)]
pub struct ContactsArgs {
    #[command(subcommand)]
    pub command: ContactsCommand,
}

/// Supported `arx contacts` subcommands (§11.6).
#[derive(Debug, Subcommand)]
pub enum ContactsCommand {
    /// List active contacts.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add a contact by `@handle`, contact link, or in-person LAN QR payload.
    Add {
        /// Target `@handle`, contact link, or LAN pairing payload.
        target: String,
        /// Optional introductory message (up to 280 UTF-8 bytes).
        #[arg(long)]
        intro: Option<String>,
        /// Send the contact request without prompting for confirmation.
        #[arg(long)]
        yes: bool,
        /// Explicitly confirm connecting to a handle whose owner changed after verifying the
        /// new owner's 60-digit security code (`--yes` alone never bypasses takeover protection).
        #[arg(long)]
        confirm_owner_change: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List pending incoming contact requests.
    Requests {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Accept an incoming contact request.
    Accept {
        contact: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Silently decline an incoming contact request.
    Decline {
        contact: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Block a contact by identity key (persists across handle changes).
    Block {
        contact: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Unblock a previously blocked contact.
    Unblock {
        contact: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a contact (notifies them; previously shared items remain).
    Remove {
        contact: String,
        /// Confirm removal without an interactive prompt.
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set or clear a synced local nickname for a contact (omit nickname to clear).
    Rename {
        contact: String,
        nickname: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Display a contact's 60-digit security code (12 groups of 5, 4 per line).
    Code {
        contact: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Mark a contact as verified via scanned QR (`--qr`) or manual comparison (`--confirm`).
    Verify {
        contact: String,
        /// Scanned `privatebase-contact-verify:v1:...` QR payload.
        #[arg(long)]
        qr: Option<String>,
        /// Confirm that you manually compared all 60 security-code digits.
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Acknowledge a contact's changed security code without marking them verified.
    #[command(name = "ack-key")]
    AckKey {
        contact: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List contact requests and shared items/requests/vault invites in your Inbox.
    Inbox {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Save an incoming item or Send delivery from Inbox into your vault.
    Save {
        entry: String,
        /// Read a Send access password from piped stdin.
        #[arg(long)]
        password_stdin: bool,
        /// Print a `arx seats grant` command (use-only) after saving; never grants silently.
        #[arg(long)]
        grant_agent: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Dismiss an entry from your Inbox.
    Dismiss {
        entry: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx contacts <subcommand>`.
pub async fn run_contacts(args: ContactsArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    if let Err(err) = configure_contacts(&vault, crate::commands::handle::default_contacts_setup())
    {
        vault.close().await;
        return Err(cli_error_from_contacts(err));
    }
    let result = execute_contacts(&vault, args.command, now_unix_ms()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx contacts` against an already-open [`ArxiphVault`].
pub async fn execute_contacts(
    vault: &ArxiphVault,
    command: ContactsCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    let service = ContactsService::new(vault);
    match command {
        ContactsCommand::List { json, .. } => {
            let contacts = service.list().map_err(cli_error_from_contacts)?;
            format_contacts_list(&contacts, json)
        }
        ContactsCommand::Add {
            target,
            intro,
            yes,
            confirm_owner_change,
            json,
            ..
        } => {
            execute_add(
                &service,
                &target,
                intro.as_deref(),
                yes,
                confirm_owner_change,
                json,
                now_ms,
            )
            .await
        }
        ContactsCommand::Requests { json, .. } => {
            let requests = service.requests().map_err(cli_error_from_contacts)?;
            format_requests_list(&requests, json)
        }
        ContactsCommand::Accept { contact, json, .. } => {
            let resolved = resolve_contact(&service, &contact)?;
            let updated = service
                .accept_request(&resolved.contact_id, now_ms)
                .await
                .map_err(cli_error_from_contacts)?;
            contact_output(
                &updated,
                json,
                format!("Accepted contact request from {}.", updated.display_name()),
            )
        }
        ContactsCommand::Decline { contact, json, .. } => {
            let resolved = resolve_contact(&service, &contact)?;
            service
                .decline_request(&resolved.contact_id)
                .map_err(cli_error_from_contacts)?;
            if json {
                return to_pretty_json(&serde_json::json!({
                    "contact_id": resolved.contact_id,
                    "declined": true,
                }));
            }
            Ok(CommandOutput::stdout(format!(
                "Declined contact request from {}.",
                resolved.display_name()
            )))
        }
        ContactsCommand::Block { contact, json, .. } => {
            let resolved = resolve_contact(&service, &contact)?;
            let updated = service
                .block(&resolved.contact_id, now_ms)
                .map_err(cli_error_from_contacts)?;
            contact_output(
                &updated,
                json,
                format!("Blocked {}.", updated.display_name()),
            )
        }
        ContactsCommand::Unblock { contact, json, .. } => {
            let resolved = resolve_contact(&service, &contact)?;
            let updated = service
                .unblock(&resolved.contact_id)
                .map_err(cli_error_from_contacts)?;
            contact_output(
                &updated,
                json,
                format!("Unblocked {}.", updated.display_name()),
            )
        }
        ContactsCommand::Remove {
            contact, yes, json, ..
        } => {
            let resolved = resolve_contact(&service, &contact)?;
            if !yes
                && !prompt_confirm(
                    "Remove this contact? They will be told you removed them.",
                    false,
                )?
            {
                return Ok(CommandOutput::stdout("Canceled."));
            }
            service
                .remove(&resolved.contact_id, now_ms)
                .await
                .map_err(cli_error_from_contacts)?;
            if json {
                return to_pretty_json(&serde_json::json!({
                    "contact_id": resolved.contact_id,
                    "removed": true,
                }));
            }
            Ok(CommandOutput::stdout(format!(
                "Removed {}.",
                resolved.display_name()
            )))
        }
        ContactsCommand::Rename {
            contact,
            nickname,
            json,
            ..
        } => {
            let resolved = resolve_contact(&service, &contact)?;
            let updated = service
                .set_nickname(&resolved.contact_id, nickname.as_deref(), now_ms)
                .map_err(cli_error_from_contacts)?;
            let msg = if updated.nickname.is_some() {
                format!("Renamed contact to {}.", updated.display_name())
            } else {
                format!("Cleared nickname for {}.", updated.display_name())
            };
            contact_output(&updated, json, msg)
        }
        ContactsCommand::Code { contact, json, .. } => {
            let resolved = resolve_contact(&service, &contact)?;
            let (digits, qr_payload) = service
                .security_code(&resolved.contact_id)
                .map_err(cli_error_from_contacts)?;
            let formatted = format_security_code_or_raw(&digits);
            if json {
                return to_pretty_json(&serde_json::json!({
                    "contact_id": resolved.contact_id,
                    "display_name": resolved.display_name(),
                    "trust": resolved.trust,
                    "groups": security_code_groups(&digits),
                    "code": formatted,
                    "qr_payload": qr_payload.expose_secret(),
                }));
            }
            Ok(CommandOutput::stdout(format!(
                "Security code for {}:\n{formatted}",
                resolved.display_name()
            )))
        }
        ContactsCommand::Verify {
            contact,
            qr,
            confirm,
            json,
            ..
        } => {
            let trimmed_qr = qr.as_deref().map(str::trim);
            if let Some("") = trimmed_qr {
                return Err(CliError::usage("QR payload must not be empty."));
            }
            if trimmed_qr.is_none() && !confirm {
                return Err(CliError::usage(
                    "Pass --qr <PAYLOAD> or --confirm to verify a contact.",
                ));
            }
            let resolved = resolve_contact(&service, &contact)?;
            let updated = service
                .mark_verified(&resolved.contact_id, trimmed_qr, now_ms)
                .map_err(cli_error_from_contacts)?;
            contact_output(
                &updated,
                json,
                format!("{} is verified.", updated.display_name()),
            )
        }
        ContactsCommand::AckKey { contact, json, .. } => {
            let resolved = resolve_contact(&service, &contact)?;
            let updated = service
                .acknowledge_key_change(&resolved.contact_id, now_ms)
                .map_err(cli_error_from_contacts)?;
            contact_output(
                &updated,
                json,
                format!(
                    "Accepted new security code for {}. Verify their code before sharing secrets.",
                    updated.display_name()
                ),
            )
        }
        ContactsCommand::Inbox { json, .. } => {
            let entries = InboxService::new(vault)
                .list()
                .map_err(cli_error_from_contacts)?;
            format_inbox_list(&entries, json)
        }
        ContactsCommand::Save {
            entry,
            password_stdin,
            grant_agent,
            json,
            ..
        } => execute_save(vault, &entry, password_stdin, grant_agent, json, now_ms).await,
        ContactsCommand::Dismiss { entry, json, .. } => {
            let entry_id = entry.trim();
            if entry_id.is_empty() {
                return Err(CliError::usage("Inbox entry id must not be empty."));
            }
            InboxService::new(vault)
                .dismiss(entry_id)
                .map_err(cli_error_from_contacts)?;
            if json {
                return to_pretty_json(&serde_json::json!({
                    "entry_id": entry_id,
                    "dismissed": true,
                }));
            }
            Ok(CommandOutput::stdout("Dismissed inbox entry."))
        }
    }
}

async fn execute_add(
    service: &ContactsService<'_>,
    target: &str,
    intro: Option<&str>,
    yes: bool,
    confirm_owner_change: bool,
    json: bool,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    match classify_contact_payload(target.trim().as_bytes()) {
        ContactQrPayload::LanPairing(payload) => {
            let contact = service
                .scan_lan(&payload, now_ms)
                .await
                .map_err(cli_error_from_contacts)?;
            contact_output(
                &contact,
                json,
                format!(
                    "Added {}. You're verified because you met in person.",
                    contact.display_name()
                ),
            )
        }
        ContactQrPayload::Handle(handle_input) => {
            let mut cache = LookupCache::default();
            let lookup = service
                .lookup_handle(&handle_input, &mut cache)
                .await
                .map_err(cli_error_from_contacts)?;
            finish_lookup_add(
                service,
                lookup,
                &mut cache,
                intro,
                yes,
                confirm_owner_change,
                json,
                now_ms,
            )
            .await
        }
        ContactQrPayload::ContactLink(url) => {
            let mut cache = LookupCache::default();
            let lookup = service
                .open_contact_link(&url, &mut cache)
                .await
                .map_err(cli_error_from_contacts)?;
            finish_lookup_add(
                service,
                lookup,
                &mut cache,
                intro,
                yes,
                confirm_owner_change,
                json,
                now_ms,
            )
            .await
        }
        ContactQrPayload::VerifyCode(_) | ContactQrPayload::NotContact => {
            Err(CliError::usage(MSG_NOT_A_CONTACT_PAYLOAD))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_lookup_add(
    service: &ContactsService<'_>,
    lookup: LookupView,
    cache: &mut LookupCache,
    intro: Option<&str>,
    yes: bool,
    confirm_owner_change: bool,
    json: bool,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    let target_label = lookup
        .handle
        .as_deref()
        .map(display_handle)
        .unwrap_or_else(|| "this contact".to_owned());

    match lookup.status {
        LookupStatus::KnownContact => {
            if json {
                return to_pretty_json(&serde_json::json!({
                    "status": lookup.status,
                    "contact_id": lookup.existing_contact_id,
                    "handle": lookup.handle,
                    "for_agent": lookup.for_agent,
                }));
            }
            return Ok(CommandOutput::stdout(format!(
                "{target_label} is already your contact."
            )));
        }
        LookupStatus::Rotated | LookupStatus::KeyChanged => {
            return Err(CliError::policy_denied(
                "This contact's security code changed. Review it before sharing.",
            ));
        }
        LookupStatus::Unavailable => {
            return Err(CliError::not_found(
                "No one has that handle. Check the spelling, or ask them for their contact link.",
            ));
        }
        LookupStatus::New | LookupStatus::OwnerChanged => {}
    }

    let formatted_code = format_security_code_or_raw(&lookup.security_code);
    let agent_note = if lookup.for_agent
        && let Some(ref canonical) = lookup.handle
    {
        let agent = display_agent_address(canonical);
        Some(format!(
            "{agent} is {target_label}'s agent address. You're adding {target_label}; \
             things you send to {agent} go to them for approval."
        ))
    } else {
        None
    };

    let contact = if lookup.status == LookupStatus::OwnerChanged {
        // Never allow plain `--yes` to silently connect after handle takeover; require either
        // `--confirm-owner-change` or explicit interactive re-verification defaulting to false.
        if !confirm_owner_change {
            if !yes && !json && stdin_is_interactive() {
                println!(
                    "WARNING: {target_label} now belongs to someone else. \
                     Your existing contact isn't affected."
                );
                if let Some(ref note) = agent_note {
                    println!("{note}");
                }
                println!("New owner security code:\n{formatted_code}");
                if !prompt_confirm(
                    "Did you verify this 60-digit security code with the new owner and want to send a contact request?",
                    false,
                )? {
                    return Ok(CommandOutput::stdout("Canceled."));
                }
            } else {
                let _ = cache.take(lookup.lookup_id);
                return Err(CliError::policy_denied(format!(
                    "{target_label} now belongs to someone else. \
                     Verify the new owner's 60-digit security code and re-run with --confirm-owner-change to connect.\n\
                     New owner security code:\n{formatted_code}"
                )));
            }
        }
        service
            .connect_owner_changed_lookup(
                lookup.lookup_id,
                &lookup.security_code,
                intro,
                cache,
                now_ms,
            )
            .await
            .map_err(cli_error_from_contacts)?
    } else {
        if !yes {
            if stdin_is_interactive() && !json {
                println!("Found {target_label}.");
                if let Some(ref note) = agent_note {
                    println!("{note}");
                }
                println!("Security code:\n{formatted_code}");
            }
            if !prompt_confirm("Send contact request?", true)? {
                return Ok(CommandOutput::stdout("Canceled."));
            }
        }
        service
            .connect_lookup(lookup.lookup_id, intro, cache, now_ms)
            .await
            .map_err(cli_error_from_contacts)?
    };

    if json {
        return to_pretty_json(&contact);
    }
    let mut out = String::new();
    if yes || confirm_owner_change {
        let _ = writeln!(out, "Security code:\n{formatted_code}");
    }
    if let Some(ref note) = agent_note {
        let _ = writeln!(out, "{note}");
    }
    let _ = write!(out, "Request sent to {target_label}.");
    Ok(CommandOutput::stdout(out))
}

async fn execute_save(
    vault: &ArxiphVault,
    entry: &str,
    password_stdin: bool,
    grant_agent: bool,
    json: bool,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    let entry_id = entry.trim();
    if entry_id.is_empty() {
        return Err(CliError::usage("Inbox entry id must not be empty."));
    }
    let password = if password_stdin {
        Some(read_secret_from_stdin()?)
    } else {
        None
    };
    let item_id = InboxService::new(vault)
        .save_to_vault(entry_id, password.as_ref(), None, now_ms)
        .await
        .map_err(cli_error_from_contacts)?;
    let grant_command = grant_agent.then(|| {
        format!(
            "arx seats grant --label <agent-label> --item {item_id} \
             --access-mode use-only --ttl-secs {}",
            arxiph_agent::agent_handle::AGENT_DELIVERY_EXPIRES_IN_SECS
        )
    });
    if json {
        let mut doc = serde_json::json!({ "entry_id": entry_id, "item_id": item_id });
        if let Some(ref cmd) = grant_command {
            doc["grant_command"] = serde_json::Value::String(cmd.clone());
        }
        return to_pretty_json(&doc);
    }
    let mut out = format!("Saved to your vault ({item_id}).");
    if let Some(cmd) = grant_command {
        let _ = write!(
            out,
            "\nTo grant this item to an agent (use-only), run:\n  {cmd}"
        );
    }
    Ok(CommandOutput::stdout(out))
}

fn resolve_contact(
    service: &ContactsService<'_>,
    contact: &str,
) -> Result<ContactSummary, CliError> {
    service
        .resolve_ref(contact)
        .map_err(cli_error_from_contacts)
}

fn contact_output(
    contact: &ContactSummary,
    as_json: bool,
    text: String,
) -> Result<CommandOutput, CliError> {
    if as_json {
        to_pretty_json(contact)
    } else {
        Ok(CommandOutput::stdout(text))
    }
}

fn vault_path_of(cmd: &ContactsCommand) -> Option<&Path> {
    match cmd {
        ContactsCommand::List { vault, .. }
        | ContactsCommand::Add { vault, .. }
        | ContactsCommand::Requests { vault, .. }
        | ContactsCommand::Accept { vault, .. }
        | ContactsCommand::Decline { vault, .. }
        | ContactsCommand::Block { vault, .. }
        | ContactsCommand::Unblock { vault, .. }
        | ContactsCommand::Remove { vault, .. }
        | ContactsCommand::Rename { vault, .. }
        | ContactsCommand::Code { vault, .. }
        | ContactsCommand::Verify { vault, .. }
        | ContactsCommand::AckKey { vault, .. }
        | ContactsCommand::Inbox { vault, .. }
        | ContactsCommand::Save { vault, .. }
        | ContactsCommand::Dismiss { vault, .. } => vault.as_deref(),
    }
}

fn format_security_code_or_raw(digits: &str) -> String {
    let formatted = format_security_code(digits, 4);
    if formatted.is_empty() {
        digits.to_owned()
    } else {
        formatted
    }
}

fn format_status(status: ContactStatus) -> &'static str {
    match status {
        ContactStatus::WaitingForThem => "waiting",
        ContactStatus::WantsToConnect => "request",
        ContactStatus::Connected => "connected",
        ContactStatus::Declined => "declined",
        ContactStatus::Blocked => "blocked",
        ContactStatus::Removed => "removed",
    }
}

fn format_trust(trust: TrustState) -> &'static str {
    match trust {
        TrustState::Unverified => "not verified",
        TrustState::Verified => "verified",
        TrustState::KeyChanged => "key changed",
    }
}

fn format_inbox_kind(kind: InboxEntryKind) -> &'static str {
    match kind {
        InboxEntryKind::ConnectRequest => "connect_request",
        InboxEntryKind::Item => "item",
        InboxEntryKind::Send => "send",
        InboxEntryKind::Request => "request",
        InboxEntryKind::SharedVaultInvite => "shared_vault_invite",
        InboxEntryKind::Link => "link",
    }
}

fn format_contacts_list(
    contacts: &[ContactSummary],
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        return to_pretty_json(contacts);
    }
    if contacts.is_empty() {
        return Ok(CommandOutput::stdout("No contacts yet."));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        style_heading(&format!(
            "{:<20}  {:<18}  {:<10}  {:<12}  ID",
            "NAME", "HANDLE", "STATUS", "TRUST"
        ))
    );
    for c in contacts {
        let handle = c
            .handle
            .as_deref()
            .map(display_handle)
            .unwrap_or_else(|| "-".to_owned());
        let _ = writeln!(
            out,
            "{:<20}  {:<18}  {:<10}  {:<12}  {}",
            c.display_name(),
            handle,
            format_status(c.status),
            format_trust(c.trust),
            c.contact_id
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_requests_list(
    requests: &[ConnectRequestSummary],
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        // Omit `security_code` from non-code JSON listings (§11.6).
        let rows: Vec<serde_json::Value> = requests
            .iter()
            .map(|req| {
                serde_json::json!({
                    "contact": req.contact,
                    "intro": req.intro,
                    "received_at_unix_secs": req.received_at_unix_secs,
                })
            })
            .collect();
        return to_pretty_json(&rows);
    }
    if requests.is_empty() {
        return Ok(CommandOutput::stdout("No pending contact requests."));
    }
    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("Incoming Contact Requests"));
    for req in requests {
        let checked = if req.contact.handle_checked {
            " [handle checked]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {}  ({}){checked}",
            req.contact.display_name(),
            req.contact.contact_id
        );
        if let Some(ref intro) = req.intro
            && !intro.trim().is_empty()
        {
            let _ = writeln!(out, "    Message: {intro}");
        }
    }
    let _ = write!(
        out,
        "{}",
        style_dim("Inspect a security code with `arx contacts code <contact>`.")
    );
    Ok(CommandOutput::stdout(out))
}

fn format_inbox_list(entries: &[InboxEntry], as_json: bool) -> Result<CommandOutput, CliError> {
    if as_json {
        let rows: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "id": e.id,
                    "kind": e.kind,
                    "from": e.from,
                    "for_agent": e.for_agent,
                    "title": e.title,
                    "message": e.message,
                    "received_at_unix_secs": e.received_at_unix_secs,
                })
            })
            .collect();
        return to_pretty_json(&rows);
    }
    if entries.is_empty() {
        return Ok(CommandOutput::stdout("Nothing here yet."));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        style_heading(&format!(
            "{:<32}  {:<19}  {:<18}  TITLE",
            "ID", "KIND", "FROM"
        ))
    );
    for e in entries {
        let agent_tag = if e.for_agent {
            " [for your agents]"
        } else {
            ""
        };
        let title = e.title.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "{:<32}  {:<19}  {:<18}  {title}{agent_tag}",
            e.id,
            format_inbox_kind(e.kind),
            e.from.display_name()
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

pub(crate) fn to_pretty_json<T: serde::Serialize + ?Sized>(
    value: &T,
) -> Result<CommandOutput, CliError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| CliError::general(format!("failed serializing JSON output: {err}")))?;
    Ok(CommandOutput::stdout(text))
}
