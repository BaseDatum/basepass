// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx requests <create|list|poll|submissions|import|revoke>` command wrapping
//! `cipharx_store::requests::RequestService`.
//!
//! Displays the v1 32 KiB inline attachment limit note ([`MAX_REQUEST_SUBMISSION_BYTES`]) on
//! `create` and masks decrypted text answers in `submissions` unless `--reveal` is passed.

use std::fmt::Write as _;
use std::path::PathBuf;

use cipharx_crypto::secret::ExposeSecret;
use cipharx_store::CipharxVault;
use cipharx_store::requests::responder::{
    delete_request_submission_record, inspect_external_request_link, submit_external_request_link,
};
use cipharx_store::requests::{
    CreateDataRequest, CreatedDataRequest, DataRequestRecord, MAX_REQUEST_SUBMISSION_BYTES,
    RequestFieldKindDto, RequestFieldSpec, RequestService, RequestStatus, RequestSubmissionRecord,
    SubmittedAnswerValue,
};
use clap::{Args, Subcommand};
use privatebase::{Expiry, LinkPassword};
use uuid::Uuid;

use crate::commands::{MASKED_SECRET, parse_item_type, resolve_folder_id};
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_ms, open_and_unlock_vault, prompt_masked_secret, prompt_text, read_secret_from_stdin,
    resolve_vault_path, stdin_is_interactive, style_dim, style_heading,
};

/// Top-level arguments for `cx requests <subcommand>`.
#[derive(Debug, Args)]
pub struct RequestsArgs {
    #[command(subcommand)]
    pub command: RequestsCommand,
}

/// Supported `cx requests` subcommands.
#[derive(Debug, Subcommand)]
pub enum RequestsCommand {
    /// Create a post-quantum X-Wing sensitive-data Request link (`LINK_FLAG_COLLECT`).
    Create {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Request title shown to the responder.
        #[arg(long)]
        title: String,
        /// Optional instructions shown to the responder.
        #[arg(long)]
        message: Option<String>,
        /// Optional requester display label.
        #[arg(long)]
        requester_label: Option<String>,
        /// Prompt field spec `name:label[:text|secret|multiline|file][:required|optional]` (repeatable).
        #[arg(long = "field")]
        fields: Vec<String>,
        /// Optional target folder name or UUID for imported submissions.
        #[arg(long)]
        folder: Option<String>,
        /// Expiry policy (`30m`, `24h`, `7d`; max 30d; default `7d`).
        #[arg(long)]
        expires: Option<String>,
        /// Maximum submissions accepted before fulfillment (default: 1).
        #[arg(long, default_value_t = 1)]
        max_submissions: u32,
        /// Disable automatic link revocation once `max_submissions` is reached.
        #[arg(long)]
        no_auto_revoke: bool,
        /// Generate a 5-word BIP-39 access passphrase for responders.
        #[arg(long, conflicts_with = "password_stdin")]
        generate_password: bool,
        /// Read a custom access password for responders from piped stdin (`LinkPassword::Custom`).
        #[arg(long, conflicts_with = "generate_password")]
        password_stdin: bool,
        /// Custom portal base URL override (defaults to `https://link.cipharx.com/s/`).
        #[arg(long)]
        link_base: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List all sensitive-data Requests in the vault.
    List {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Poll sealed submissions from the Virtual Device / local intake and unwrap with X-Wing `sk_req`.
    Poll {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List decrypted submissions stored locally for a Request (masked unless `--reveal`).
    Submissions {
        /// Request UUID.
        request_id: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Reveal secret text answers (masked as `••••••••` by default).
        #[arg(long)]
        reveal: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Import a received submission into `vault_items` (sealing inline files as `BlobRef`s).
    Import {
        /// Submission UUID.
        submission_id: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Title for the newly imported vault item.
        #[arg(long)]
        title: String,
        /// Target item type (`login`, `note`, `card`, `identity`, `ssh`, `api`).
        #[arg(long = "type", default_value = "note")]
        item_type: String,
        /// Target folder name or UUID (defaults to the parent Request's target folder).
        #[arg(long)]
        folder: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a Request link (optionally purging keys and stored submissions with `--purge`).
    Revoke {
        /// Request UUID to revoke.
        request_id: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Crypto-shred request keys and delete stored local submissions.
        #[arg(long)]
        purge: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Open a Request link natively via Private Base `open_request_link` and submit encrypted answers.
    Respond {
        /// Shareable Data Request link URL (`https://link.cipharx.com/s/...#1...`).
        url: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Read the optional Request link access password from piped stdin.
        #[arg(long)]
        password_stdin: bool,
        /// Field answers as `name=value` (repeatable; interactive prompts fill remaining fields on a TTY).
        #[arg(long = "answer")]
        answers: Vec<String>,
        /// Inspect and print the Request form fields without submitting answers.
        #[arg(long)]
        inspect_only: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Delete a stored Request submission record from synced Private Base storage.
    #[command(name = "delete-submission")]
    DeleteSubmission {
        /// Submission ID (`rs_...` or UUID).
        submission_id: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `cx requests <subcommand>`.
pub async fn run_requests(args: RequestsArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_requests(&vault, args.command, now_unix_ms()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `cx requests` against an already-open [`CipharxVault`].
pub async fn execute_requests(
    vault: &CipharxVault,
    command: RequestsCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    let service = RequestService::new(vault);
    match command {
        RequestsCommand::Create {
            title,
            message,
            requester_label,
            fields,
            folder,
            expires,
            max_submissions,
            no_auto_revoke,
            generate_password,
            password_stdin,
            link_base,
            json,
            ..
        } => {
            let parsed_fields = parse_request_fields(&fields)?;
            let target_folder_id = match folder.as_deref() {
                Some(sel) => Some(resolve_folder_id(vault, sel).await?),
                None => None,
            };
            let parsed_expiry = match expires.as_deref() {
                Some(raw) => {
                    Expiry::parse(raw.trim()).map_err(|err| CliError::usage(err.to_string()))?
                }
                None => Expiry::Default,
            };
            let password_mode = if generate_password {
                LinkPassword::Generate
            } else if password_stdin {
                let custom = read_secret_from_stdin()?;
                LinkPassword::Custom(custom.expose_secret().to_owned())
            } else {
                LinkPassword::None
            };

            let req = CreateDataRequest {
                title,
                message,
                requester_label,
                fields: parsed_fields,
                target_folder_id,
                expires: parsed_expiry,
                password_mode,
                max_submissions,
                auto_revoke_on_fulfilled: !no_auto_revoke,
                link_base,
            };
            let created = service.create(req, now_ms).await?;
            format_created_request(&created, json)
        }
        RequestsCommand::List { json, .. } => {
            let requests = service.list()?;
            format_request_list(&requests, json)
        }
        RequestsCommand::Poll { json, .. } => {
            let received = service.poll_submissions(now_ms).await?;
            if json {
                let ids: Vec<serde_json::Value> = received
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "id": s.id,
                            "request_id": s.request_id,
                            "pb_submission_id": s.pb_submission_id,
                            "responder_label": s.responder_label,
                            "answer_count": s.answers.len(),
                            "received_at_ms": s.received_at_ms,
                        })
                    })
                    .collect();
                let doc = serde_json::json!({
                    "received_count": received.len(),
                    "submissions": ids,
                });
                let text = serde_json::to_string_pretty(&doc).map_err(|err| {
                    CliError::general(format!("failed serializing poll JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if received.is_empty() {
                return Ok(CommandOutput::stdout(
                    "No new request submissions received.",
                ));
            }
            Ok(CommandOutput::stdout(format!(
                "Received and unwrapped {} new submission(s). Inspect with `cx requests submissions <REQUEST_ID>`.",
                received.len()
            )))
        }
        RequestsCommand::Submissions {
            request_id,
            reveal,
            json,
            ..
        } => {
            let req_uuid = Uuid::parse_str(request_id.trim()).map_err(|err| {
                CliError::usage(format!("invalid Request UUID '{request_id}': {err}"))
            })?;
            let subs = service.list_submissions(req_uuid)?;
            format_submissions(&subs, reveal, json)
        }
        RequestsCommand::Import {
            submission_id,
            title,
            item_type,
            folder,
            json,
            ..
        } => {
            let sub_uuid = Uuid::parse_str(submission_id.trim()).map_err(|err| {
                CliError::usage(format!("invalid Submission UUID '{submission_id}': {err}"))
            })?;
            let parsed_type = parse_item_type(&item_type)?;
            let folder_id = match folder.as_deref() {
                Some(sel) => Some(resolve_folder_id(vault, sel).await?),
                None => None,
            };
            let meta = service
                .import_submission_as_item(sub_uuid, parsed_type, title, folder_id, now_ms)
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&meta).map_err(|err| {
                    CliError::general(format!("failed serializing imported item JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Imported submission {sub_uuid} as {} item '{}' ({})",
                meta.item_type, meta.title, meta.id
            )))
        }
        RequestsCommand::Revoke {
            request_id,
            purge,
            json,
            ..
        } => {
            let req_uuid = Uuid::parse_str(request_id.trim()).map_err(|err| {
                CliError::usage(format!("invalid Request UUID '{request_id}': {err}"))
            })?;
            let report = service.revoke(req_uuid, purge, now_ms).await?;
            if json {
                let doc = serde_json::json!({
                    "id": req_uuid,
                    "stopped_intake": report.stopped_intake,
                    "store_copy_deleted": report.store_copy_deleted,
                    "pulled_before_delete": report.pulled_before_delete,
                    "purged": report.purged,
                    "note": report.note,
                });
                let text = serde_json::to_string_pretty(&doc).map_err(|err| {
                    CliError::general(format!("failed serializing revoke JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Revoked Request {req_uuid} (purged: {}).\n{}",
                report.purged, report.note
            )))
        }
        RequestsCommand::Respond {
            url,
            password_stdin,
            answers,
            inspect_only,
            json,
            ..
        } => {
            let password = if password_stdin {
                Some(read_secret_from_stdin()?)
            } else {
                None
            };
            let prompt =
                inspect_external_request_link(vault, url.trim(), password.as_ref()).await?;
            if inspect_only {
                if json {
                    let text = serde_json::to_string_pretty(&prompt).map_err(|err| {
                        CliError::general(format!("failed serializing request prompt JSON: {err}"))
                    })?;
                    return Ok(CommandOutput::stdout(text));
                }
                let mut out = String::new();
                let _ = writeln!(out, "{}", style_heading(&prompt.title));
                if let Some(ref requester) = prompt.requester_label {
                    let _ = writeln!(out, "  Requester: {requester}");
                }
                if let Some(ref msg) = prompt.message {
                    let _ = writeln!(out, "  Message:   {msg}");
                }
                for f in &prompt.fields {
                    let req_tag = if f.required { "required" } else { "optional" };
                    let _ = writeln!(
                        out,
                        "  Field:     {} ({}, {:?}, {req_tag})",
                        f.name, f.label, f.kind
                    );
                }
                return Ok(CommandOutput::stdout(out.trim_end_matches('\n')));
            }

            let mut parsed_answers: Vec<(String, String)> = parse_key_value_answers(&answers)?;
            if stdin_is_interactive() {
                for field in &prompt.fields {
                    let already_provided = parsed_answers.iter().any(|(k, _)| k == &field.name);
                    if already_provided {
                        continue;
                    }
                    let label = format!("{}:", field.label);
                    let value = match field.kind {
                        RequestFieldKindDto::Secret => {
                            let sec = prompt_masked_secret(&label)?;
                            sec.expose_secret().to_owned()
                        }
                        _ => prompt_text(&label, None)?,
                    };
                    if !value.is_empty() || field.required {
                        parsed_answers.push((field.name.clone(), value));
                    }
                }
            }
            if parsed_answers.is_empty() {
                return Err(CliError::usage(
                    "no answers supplied; pass --answer name=value or run interactively (or pass --inspect-only)",
                ));
            }

            let receipt =
                submit_external_request_link(vault, url.trim(), password.as_ref(), parsed_answers)
                    .await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "submission_id": receipt.submission_id,
                    "submissions_left": receipt.submissions_left,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing submission receipt JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let left_note = match receipt.submissions_left {
                Some(n) => format!(" ({n} submission(s) remaining)"),
                None => String::new(),
            };
            Ok(CommandOutput::stdout(format!(
                "Submitted encrypted response (submission_id={}){left_note}.",
                receipt.submission_id
            )))
        }
        RequestsCommand::DeleteSubmission {
            submission_id,
            json,
            ..
        } => {
            let trimmed = submission_id.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("submission_id must not be empty"));
            }
            delete_request_submission_record(vault, trimmed)?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "submission_id": trimmed,
                    "deleted": true,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing delete-submission JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Deleted request submission {trimmed}."
            )))
        }
    }
}

fn parse_key_value_answers(raw: &[String]) -> Result<Vec<(String, String)>, CliError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(CliError::usage(format!(
                "invalid --answer '{entry}'; expected name=value"
            )));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(CliError::usage("answer field name must not be empty"));
        }
        out.push((key.to_owned(), v.to_owned()));
    }
    Ok(out)
}

/// Parse `--field` specifications (`name:label[:kind][:required|optional]`).
///
/// When `raw_fields` is empty, defaults to a single required secret field (`secret:Secret Value`).
pub fn parse_request_fields(raw_fields: &[String]) -> Result<Vec<RequestFieldSpec>, CliError> {
    if raw_fields.is_empty() {
        return Ok(vec![RequestFieldSpec {
            name: "secret".to_owned(),
            label: "Secret Value".to_owned(),
            kind: RequestFieldKindDto::Secret,
            required: true,
        }]);
    }

    let mut parsed = Vec::with_capacity(raw_fields.len());
    for entry in raw_fields {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() < 2 || parts.len() > 4 {
            return Err(CliError::usage(format!(
                "invalid --field '{entry}'; expected format name:label[:text|secret|multiline|file][:required|optional]"
            )));
        }
        let name = parts[0].trim().to_owned();
        let label = parts[1].trim().to_owned();
        let kind = if let Some(raw_kind) = parts.get(2) {
            match raw_kind.trim().to_ascii_lowercase().as_str() {
                "text" => RequestFieldKindDto::Text,
                "secret" => RequestFieldKindDto::Secret,
                "multiline" => RequestFieldKindDto::Multiline,
                "file" => RequestFieldKindDto::File,
                other => {
                    return Err(CliError::usage(format!(
                        "unsupported request field kind '{other}'; expected text, secret, multiline, or file"
                    )));
                }
            }
        } else {
            RequestFieldKindDto::Secret
        };
        let required = if let Some(raw_req) = parts.get(3) {
            match raw_req.trim().to_ascii_lowercase().as_str() {
                "required" | "true" | "yes" => true,
                "optional" | "false" | "no" => false,
                other => {
                    return Err(CliError::usage(format!(
                        "invalid field requirement '{other}'; expected required or optional"
                    )));
                }
            }
        } else {
            true
        };

        parsed.push(RequestFieldSpec {
            name,
            label,
            kind,
            required,
        });
    }
    Ok(parsed)
}

fn vault_path_of(cmd: &RequestsCommand) -> Option<&std::path::Path> {
    match cmd {
        RequestsCommand::Create { vault, .. }
        | RequestsCommand::List { vault, .. }
        | RequestsCommand::Poll { vault, .. }
        | RequestsCommand::Submissions { vault, .. }
        | RequestsCommand::Import { vault, .. }
        | RequestsCommand::Revoke { vault, .. }
        | RequestsCommand::Respond { vault, .. }
        | RequestsCommand::DeleteSubmission { vault, .. } => vault.as_deref(),
    }
}

fn format_request_status(status: RequestStatus) -> &'static str {
    match status {
        RequestStatus::Open => "open",
        RequestStatus::Fulfilled => "fulfilled",
        RequestStatus::Expired => "expired",
        RequestStatus::Revoked => "revoked",
    }
}

fn inline_attachment_limit_note() -> String {
    format!(
        "Note: v1 inline file attachments are limited to {MAX_REQUEST_SUBMISSION_BYTES} bytes (32 KiB max submission envelope)."
    )
}

fn format_created_request(
    created: &CreatedDataRequest,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    let limit_note = inline_attachment_limit_note();
    if as_json {
        let doc = serde_json::json!({
            "record": created.record,
            "url": created.url.expose_secret(),
            "generated_password": created.generated_password.as_ref().map(ExposeSecret::expose_secret),
            "availability": created.availability,
            "max_submission_bytes": MAX_REQUEST_SUBMISSION_BYTES,
            "inline_attachment_note": limit_note,
            "warnings": created.warnings,
        });
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing Request JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("Created Data Request:"));
    let _ = writeln!(out, "  ID:      {}", created.record.id);
    let _ = writeln!(out, "  Title:   {}", created.record.title);
    let _ = writeln!(out, "  Fields:  {}", created.record.fields.len());
    let _ = writeln!(
        out,
        "  URL:     {} {}",
        created.url.expose_secret(),
        style_dim("(X-Wing pk_req sealed in manifest; sk_req stays in your vault)")
    );
    if let Some(ref pw) = created.generated_password {
        let _ = writeln!(out, "  Passphr: {}", pw.expose_secret());
    }
    let _ = writeln!(out, "  {}", style_dim(&limit_note));
    for warning in &created.warnings {
        let _ = writeln!(out, "  Warning: {warning}");
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_request_list(
    requests: &[DataRequestRecord],
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(requests)
            .map_err(|err| CliError::general(format!("failed serializing Requests JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }
    if requests.is_empty() {
        return Ok(CommandOutput::stdout("No Data Requests found."));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        style_heading(&format!(
            "{:<36}  {:<10}  {:<11}  TITLE",
            "ID", "STATUS", "SUBMISSIONS"
        ))
    );
    for req in requests {
        let counts = format!("{}/{}", req.submission_count, req.max_submissions);
        let _ = writeln!(
            out,
            "{:<36}  {:<10}  {:<11}  {}",
            req.id,
            format_request_status(req.status),
            counts,
            req.title
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_submissions(
    subs: &[RequestSubmissionRecord],
    reveal: bool,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let rows: Vec<serde_json::Value> = subs
            .iter()
            .map(|sub| {
                let answers: Vec<serde_json::Value> = sub
                    .answers
                    .iter()
                    .map(|ans| match &ans.value {
                        SubmittedAnswerValue::Text(sec) => serde_json::json!({
                            "name": ans.name,
                            "kind": "text",
                            "value": if reveal { sec.expose_secret() } else { MASKED_SECRET },
                        }),
                        SubmittedAnswerValue::File { name, mime, bytes } => serde_json::json!({
                            "name": ans.name,
                            "kind": "file",
                            "file_name": name,
                            "mime": mime,
                            "size_bytes": bytes.expose_secret().len(),
                        }),
                    })
                    .collect();
                serde_json::json!({
                    "id": sub.id,
                    "request_id": sub.request_id,
                    "responder_label": sub.responder_label,
                    "imported_item_id": sub.imported_item_id,
                    "received_at_ms": sub.received_at_ms,
                    "answers": answers,
                })
            })
            .collect();
        let text = serde_json::to_string_pretty(&rows).map_err(|err| {
            CliError::general(format!("failed serializing submissions JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(text));
    }

    if subs.is_empty() {
        return Ok(CommandOutput::stdout(
            "No submissions received for this Request.",
        ));
    }

    let mut out = String::new();
    for sub in subs {
        let _ = writeln!(out, "Submission {}", sub.id);
        if let Some(ref responder) = sub.responder_label {
            let _ = writeln!(out, "  Responder: {responder}");
        }
        if let Some(imported) = sub.imported_item_id {
            let _ = writeln!(out, "  Imported:  {imported}");
        }
        for ans in &sub.answers {
            match &ans.value {
                SubmittedAnswerValue::Text(sec) => {
                    let display = if reveal {
                        sec.expose_secret()
                    } else {
                        MASKED_SECRET
                    };
                    let _ = writeln!(out, "  {}: {display}", ans.name);
                }
                SubmittedAnswerValue::File { name, mime, bytes } => {
                    let _ = writeln!(
                        out,
                        "  {}: [file '{}' ({}, {} bytes)]",
                        ans.name,
                        name,
                        mime,
                        bytes.expose_secret().len()
                    );
                }
            }
        }
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}
