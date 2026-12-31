// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault organization, attachment, and password-history CLI subcommands (`§4.8`, `G13`):
//! - `arx folders <list|create|rename|delete>`
//! - `arx tags <list|create|delete>`
//! - `arx attachments <list|upload|download|delete|pin>`
//! - `arx history <list|restore>`

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use arxiph_core::ids::{AttachmentId, FolderId};
use arxiph_core::item::Folder;
use arxiph_crypto::secret::{ExposeSecret as _, secret_bytes};
use arxiph_store::{ArxiphVault, TagRecord, VaultStore as _};
use clap::{Args, Subcommand};
use uuid::Uuid;

use crate::commands::{MASKED_SECRET, resolve_folder_id, resolve_item_id};
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    DEFAULT_SECRET_FILE_MODE, generate_uuid_v7, now_unix_ms, open_and_unlock_vault,
    resolve_vault_path, style_dim, style_heading, write_secret_file_atomic,
};

// ---------------------------------------------------------------------------
// Folders (`arx folders`)
// ---------------------------------------------------------------------------

/// Top-level arguments for `arx folders <list|create|rename|delete>`.
#[derive(Debug, Args)]
pub struct FoldersArgs {
    #[command(subcommand)]
    pub command: FoldersCommand,
}

/// Supported `arx folders` subcommands.
#[derive(Debug, Subcommand)]
pub enum FoldersCommand {
    /// List active vault folders.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a new folder.
    Create {
        name: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Rename an existing folder by UUID or current name.
    Rename {
        folder: String,
        new_name: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Soft-delete a folder and detach any items referencing it.
    Delete {
        folder: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx folders <subcommand>`.
pub async fn run_folders(args: FoldersArgs) -> Result<CommandOutput, CliError> {
    let vault_override = match &args.command {
        FoldersCommand::List { vault, .. }
        | FoldersCommand::Create { vault, .. }
        | FoldersCommand::Rename { vault, .. }
        | FoldersCommand::Delete { vault, .. } => vault.as_deref(),
    };
    let vault_path = resolve_vault_path(vault_override)?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_folders(&vault, args.command, now_unix_ms()).await;
    vault.close().await;
    outcome
}

/// Testable core implementation of `arx folders`.
pub async fn execute_folders(
    vault: &ArxiphVault,
    command: FoldersCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    match command {
        FoldersCommand::List { json, .. } => {
            let folders = vault.list_folders().await?;
            if json {
                let text = serde_json::to_string_pretty(&folders).map_err(|err| {
                    CliError::general(format!("failed serializing folders JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if folders.is_empty() {
                return Ok(CommandOutput::stdout("No folders found."));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading(&format!("{:<36}  NAME", "ID")));
            for f in &folders {
                let _ = writeln!(out, "{:<36}  {}", f.id, f.name);
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        FoldersCommand::Create { name, json, .. } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("folder name must not be empty"));
            }
            let folder = Folder {
                id: FolderId::from_uuid(generate_uuid_v7(now_ms)?),
                vault_id: vault.vault_id(),
                name: trimmed.to_owned(),
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            };
            vault.upsert_folder(&folder).await?;
            if json {
                let text = serde_json::to_string_pretty(&folder).map_err(|err| {
                    CliError::general(format!("failed serializing folder JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Created folder '{}' ({}).",
                folder.name, folder.id
            )))
        }
        FoldersCommand::Rename {
            folder,
            new_name,
            json,
            ..
        } => {
            let trimmed_new = new_name.trim();
            if trimmed_new.is_empty() {
                return Err(CliError::usage("new folder name must not be empty"));
            }
            let folder_id = resolve_folder_id(vault, &folder).await?;
            let existing = vault
                .list_folders()
                .await?
                .into_iter()
                .find(|f| f.id == folder_id)
                .ok_or_else(|| CliError::not_found(format!("folder {folder_id} not found")))?;
            let updated = Folder {
                id: existing.id,
                vault_id: existing.vault_id,
                name: trimmed_new.to_owned(),
                created_at_ms: existing.created_at_ms,
                updated_at_ms: now_ms,
            };
            vault.upsert_folder(&updated).await?;
            if json {
                let text = serde_json::to_string_pretty(&updated).map_err(|err| {
                    CliError::general(format!("failed serializing folder JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Renamed folder {} to '{}'.",
                updated.id, updated.name
            )))
        }
        FoldersCommand::Delete { folder, json, .. } => {
            let folder_id = resolve_folder_id(vault, &folder).await?;
            vault.delete_folder(folder_id, now_ms).await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "id": folder_id,
                    "deleted": true,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing folder delete JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Deleted folder {folder_id}."
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// Tags (`arx tags`)
// ---------------------------------------------------------------------------

/// Top-level arguments for `arx tags <list|create|delete>`.
#[derive(Debug, Args)]
pub struct TagsArgs {
    #[command(subcommand)]
    pub command: TagsCommand,
}

/// Supported `arx tags` subcommands.
#[derive(Debug, Subcommand)]
pub enum TagsCommand {
    /// List all defined tags in the vault.
    List {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Create a new tag definition.
    Create {
        name: String,
        #[arg(long)]
        color: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a tag definition by UUID or name (and remove its item associations).
    Delete {
        tag: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx tags <subcommand>`.
pub async fn run_tags(args: TagsArgs) -> Result<CommandOutput, CliError> {
    let vault_override = match &args.command {
        TagsCommand::List { vault, .. }
        | TagsCommand::Create { vault, .. }
        | TagsCommand::Delete { vault, .. } => vault.as_deref(),
    };
    let vault_path = resolve_vault_path(vault_override)?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_tags(&vault, args.command, now_unix_ms()).await;
    vault.close().await;
    outcome
}

/// Testable core implementation of `arx tags`.
pub async fn execute_tags(
    vault: &ArxiphVault,
    command: TagsCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    match command {
        TagsCommand::List { json, .. } => {
            let tags = vault.list_tags().await?;
            if json {
                let text = serde_json::to_string_pretty(&tags).map_err(|err| {
                    CliError::general(format!("failed serializing tags JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if tags.is_empty() {
                return Ok(CommandOutput::stdout("No tags found."));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading(&format!("{:<36}  NAME", "ID")));
            for t in &tags {
                let _ = writeln!(out, "{:<36}  {}", t.id, t.name);
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        TagsCommand::Create {
            name, color, json, ..
        } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("tag name must not be empty"));
            }
            let record = TagRecord {
                id: generate_uuid_v7(now_ms)?,
                name: trimmed.to_owned(),
                color,
                created_at_ms: now_ms,
            };
            vault.upsert_tag(&record).await?;
            if json {
                let text = serde_json::to_string_pretty(&record).map_err(|err| {
                    CliError::general(format!("failed serializing tag JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Created tag '{}' ({}).",
                record.name, record.id
            )))
        }
        TagsCommand::Delete { tag, json, .. } => {
            let trimmed = tag.trim();
            let tag_id = if let Ok(id) = Uuid::parse_str(trimmed) {
                id
            } else {
                let tags = vault.list_tags().await?;
                tags.into_iter()
                    .find(|t| t.name.eq_ignore_ascii_case(trimmed))
                    .map(|t| t.id)
                    .ok_or_else(|| CliError::not_found(format!("tag '{trimmed}' not found")))?
            };
            vault.delete_tag(tag_id)?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "id": tag_id,
                    "deleted": true,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing tag delete JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!("Deleted tag {tag_id}.")))
        }
    }
}

// ---------------------------------------------------------------------------
// Attachments (`arx attachments`)
// ---------------------------------------------------------------------------

/// Top-level arguments for `arx attachments <list|upload|download|delete|pin>`.
#[derive(Debug, Args)]
pub struct AttachmentsArgs {
    #[command(subcommand)]
    pub command: AttachmentsCommand,
}

/// Supported `arx attachments` subcommands (`§4.8`, `§4.2`).
#[derive(Debug, Subcommand)]
pub enum AttachmentsCommand {
    /// List encrypted file attachments on an item (with local blob availability & pin state).
    List {
        /// Item UUID or title.
        item: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Encrypt and attach a local file to an item as a sealed Private Base blob.
    Upload {
        /// Item UUID or title.
        item: String,
        /// Path to the local file to attach.
        file: PathBuf,
        /// Optional MIME type (e.g. `application/pdf`).
        #[arg(long)]
        mime: Option<String>,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Decrypt and download an item's attachment to a local file (`0600` on Unix).
    Download {
        /// Item UUID or title.
        item: String,
        /// Attachment UUID or file name.
        attachment: String,
        /// Destination file path.
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    /// Delete an attachment from an item.
    Delete {
        /// Item UUID or title.
        item: String,
        /// Attachment UUID or file name.
        attachment: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Pin or unpin an attachment's sealed blob locally so GC never evicts it (`--unpin` to unpin).
    Pin {
        /// Item UUID or title.
        item: String,
        /// Attachment UUID or file name.
        attachment: String,
        /// Unpin instead of pinning locally.
        #[arg(long)]
        unpin: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx attachments <subcommand>`.
pub async fn run_attachments(args: AttachmentsArgs) -> Result<CommandOutput, CliError> {
    let vault_override = match &args.command {
        AttachmentsCommand::List { vault, .. }
        | AttachmentsCommand::Upload { vault, .. }
        | AttachmentsCommand::Download { vault, .. }
        | AttachmentsCommand::Delete { vault, .. }
        | AttachmentsCommand::Pin { vault, .. } => vault.as_deref(),
    };
    let vault_path = resolve_vault_path(vault_override)?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_attachments(&vault, args.command, now_unix_ms()).await;
    vault.close().await;
    outcome
}

/// Testable core implementation of `arx attachments`.
pub async fn execute_attachments(
    vault: &ArxiphVault,
    command: AttachmentsCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    match command {
        AttachmentsCommand::List { item, json, .. } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let full = vault.get_item(item_id).await?;
            let rows: Vec<serde_json::Value> = full
                .metadata
                .attachments
                .iter()
                .map(|att| {
                    let blob_status = vault
                        .attachment_blob_status(&att.key_ref)
                        .map(|s| format!("{s:?}"))
                        .unwrap_or_else(|_| "unknown".to_owned());
                    let pinned = vault.is_attachment_pinned(&att.key_ref).unwrap_or(false);
                    serde_json::json!({
                        "id": att.id,
                        "file_name": att.file_name,
                        "mime_type": att.mime_type,
                        "size_bytes": att.size_bytes,
                        "key_ref": att.key_ref,
                        "blob_status": blob_status,
                        "pinned": pinned,
                    })
                })
                .collect();

            if json {
                let text = serde_json::to_string_pretty(&rows).map_err(|err| {
                    CliError::general(format!("failed serializing attachments JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if rows.is_empty() {
                return Ok(CommandOutput::stdout("No attachments on this item."));
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                style_heading(&format!(
                    "{:<36}  {:<10}  {:<10}  FILE",
                    "ID", "SIZE", "PINNED"
                ))
            );
            for row in &rows {
                let _ = writeln!(
                    out,
                    "{:<36}  {:<10}  {:<10}  {} {}",
                    row["id"].as_str().unwrap_or(""),
                    row["size_bytes"].as_u64().unwrap_or(0),
                    if row["pinned"].as_bool().unwrap_or(false) {
                        "pinned"
                    } else {
                        "unpinned"
                    },
                    row["file_name"].as_str().unwrap_or(""),
                    style_dim(&format!("[{}]", row["blob_status"].as_str().unwrap_or("")))
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        AttachmentsCommand::Upload {
            item,
            file,
            mime,
            json,
            ..
        } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let file_name = file
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .ok_or_else(|| CliError::usage("invalid attachment file path"))?
                .to_owned();
            let bytes = fs::read(&file).map_err(|err| {
                CliError::general(format!("failed reading '{}': {err}", file.display()))
            })?;
            let data = secret_bytes(bytes);
            let meta = vault
                .put_attachment(item_id, &file_name, mime.as_deref(), &data, now_ms)
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&meta).map_err(|err| {
                    CliError::general(format!("failed serializing attachment JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Attached '{}' ({} bytes, id={}) to item {item_id}.",
                meta.file_name, meta.size_bytes, meta.id
            )))
        }
        AttachmentsCommand::Download {
            item,
            attachment,
            out,
            ..
        } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let att_meta = resolve_attachment_meta(vault, item_id, &attachment).await?;
            let data = vault.read_attachment(item_id, att_meta.id).await?;
            write_secret_file_atomic(&out, data.expose_secret(), Some(DEFAULT_SECRET_FILE_MODE))?;
            Ok(CommandOutput::stdout(format!(
                "Downloaded '{}' ({} bytes) -> '{}'.",
                att_meta.file_name,
                data.expose_secret().len(),
                out.display()
            )))
        }
        AttachmentsCommand::Delete {
            item,
            attachment,
            json,
            ..
        } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let att_meta = resolve_attachment_meta(vault, item_id, &attachment).await?;
            vault.delete_attachment(item_id, att_meta.id).await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "item_id": item_id,
                    "attachment_id": att_meta.id,
                    "deleted": true,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing attachment delete JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Deleted attachment '{}' ({}) from item {item_id}.",
                att_meta.file_name, att_meta.id
            )))
        }
        AttachmentsCommand::Pin {
            item,
            attachment,
            unpin,
            json,
            ..
        } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let att_meta = resolve_attachment_meta(vault, item_id, &attachment).await?;
            let pinned = !unpin;
            vault.set_attachment_pinned(&att_meta.key_ref, pinned)?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "item_id": item_id,
                    "attachment_id": att_meta.id,
                    "key_ref": att_meta.key_ref,
                    "pinned": pinned,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing attachment pin JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "{} attachment '{}' ({}).",
                if pinned { "Pinned" } else { "Unpinned" },
                att_meta.file_name,
                att_meta.id
            )))
        }
    }
}

async fn resolve_attachment_meta(
    vault: &ArxiphVault,
    item_id: arxiph_core::ids::ItemId,
    selector: &str,
) -> Result<arxiph_core::item::AttachmentMeta, CliError> {
    let trimmed = selector.trim();
    let full = vault.get_item(item_id).await?;
    if let Ok(att_id) = AttachmentId::parse_str(trimmed) {
        return full
            .metadata
            .attachments
            .into_iter()
            .find(|a| a.id == att_id)
            .ok_or_else(|| CliError::not_found(format!("attachment {att_id} not found")));
    }
    let mut matches: Vec<_> = full
        .metadata
        .attachments
        .into_iter()
        .filter(|a| a.file_name.eq_ignore_ascii_case(trimmed))
        .collect();
    match matches.len() {
        0 => Err(CliError::not_found(format!(
            "no attachment named '{trimmed}' on item {item_id}"
        ))),
        1 => Ok(matches.remove(0)),
        n => Err(CliError::usage(format!(
            "ambiguous attachment name '{trimmed}' matched {n} files; pass an attachment UUID"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Password History (`arx history`)
// ---------------------------------------------------------------------------

/// Top-level arguments for `arx history <list|restore>`.
#[derive(Debug, Args)]
pub struct HistoryArgs {
    #[command(subcommand)]
    pub command: HistoryCommand,
}

/// Supported `arx history` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum HistoryCommand {
    /// List historical password versions captured in `privatebase_col_history` for an item
    /// (masked by default unless `--reveal` is passed).
    List {
        /// Item UUID or title.
        item: String,
        /// Maximum entries to display (default: 20).
        #[arg(long, default_value_t = 20)]
        limit: u32,
        /// Reveal historical password values (masked as `••••••••` by default).
        #[arg(long)]
        reveal: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Restore a historical password version (by 1-based index from `list` or 32-hex `entry_id`).
    Restore {
        /// Item UUID or title.
        item: String,
        /// 1-based version number from `arx history list` or explicit 32-hex `entry_id`.
        version: String,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx history <subcommand>`.
pub async fn run_history(args: HistoryArgs) -> Result<CommandOutput, CliError> {
    let vault_override = match &args.command {
        HistoryCommand::List { vault, .. } | HistoryCommand::Restore { vault, .. } => {
            vault.as_deref()
        }
    };
    let vault_path = resolve_vault_path(vault_override)?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_history(&vault, args.command, now_unix_ms()).await;
    vault.close().await;
    outcome
}

/// Testable core implementation of `arx history`.
pub async fn execute_history(
    vault: &ArxiphVault,
    command: HistoryCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    match command {
        HistoryCommand::List {
            item,
            limit,
            reveal,
            json,
            ..
        } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let entries = vault.list_password_history(item_id, Some(limit)).await?;
            if json {
                let rows: Vec<serde_json::Value> = entries
                    .iter()
                    .enumerate()
                    .map(|(idx, e)| {
                        serde_json::json!({
                            "version": idx + 1,
                            "entry_id": e.entry_id,
                            "hlc_physical_ms": e.hlc_physical_ms,
                            "author_device_id": e.author_device_id,
                            "password": if reveal { e.password.expose_secret() } else { MASKED_SECRET },
                        })
                    })
                    .collect();
                let text = serde_json::to_string_pretty(&rows).map_err(|err| {
                    CliError::general(format!("failed serializing history JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if entries.is_empty() {
                return Ok(CommandOutput::stdout(
                    "No password history recorded for this item.",
                ));
            }
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                style_heading(&format!(
                    "{:<4}  {:<32}  {:<15}  PASSWORD",
                    "#", "ENTRY ID", "TIMESTAMP (MS)"
                ))
            );
            for (idx, e) in entries.iter().enumerate() {
                let pw = if reveal {
                    e.password.expose_secret()
                } else {
                    MASKED_SECRET
                };
                let _ = writeln!(
                    out,
                    "{:<4}  {:<32}  {:<15}  {pw}",
                    idx + 1,
                    e.entry_id,
                    e.hlc_physical_ms
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        HistoryCommand::Restore {
            item,
            version,
            json,
            ..
        } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let trimmed = version.trim();
            let entry_id = if let Ok(one_based) = trimmed.parse::<usize>() {
                if one_based == 0 {
                    return Err(CliError::usage(
                        "version index is 1-based (pass 1 for most recent historical entry)",
                    ));
                }
                let entries = vault.list_password_history(item_id, None).await?;
                entries
                    .get(one_based - 1)
                    .map(|e| e.entry_id.clone())
                    .ok_or_else(|| {
                        CliError::not_found(format!(
                            "password history version #{one_based} does not exist (item has {} entries)",
                            entries.len()
                        ))
                    })?
            } else {
                trimmed.to_owned()
            };

            vault
                .restore_password_history(item_id, &entry_id, now_ms)
                .await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "item_id": item_id,
                    "restored_entry_id": entry_id,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing history restore JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Restored password history entry {entry_id} for item {item_id}."
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct FoldersCli {
        #[command(flatten)]
        folders: FoldersArgs,
    }

    #[derive(Debug, Parser)]
    struct TagsCli {
        #[command(flatten)]
        tags: TagsArgs,
    }

    #[derive(Debug, Parser)]
    struct AttachmentsCli {
        #[command(flatten)]
        attachments: AttachmentsArgs,
    }

    #[derive(Debug, Parser)]
    struct HistoryCli {
        #[command(flatten)]
        history: HistoryArgs,
    }

    #[test]
    fn clap_parses_all_org_subcommands() {
        for argv in [
            vec!["arx", "list"],
            vec!["arx", "create", "Work"],
            vec!["arx", "rename", "Work", "Work 2"],
            vec!["arx", "delete", "Work 2"],
        ] {
            FoldersCli::try_parse_from(argv).expect("parse folders");
        }
        for argv in [
            vec!["arx", "list"],
            vec!["arx", "create", "prod"],
            vec!["arx", "delete", "prod"],
        ] {
            TagsCli::try_parse_from(argv).expect("parse tags");
        }
        for argv in [
            vec!["arx", "list", "GitHub"],
            vec!["arx", "upload", "GitHub", "/tmp/key.pem"],
            vec![
                "arx",
                "download",
                "GitHub",
                "key.pem",
                "--out",
                "/tmp/out.pem",
            ],
            vec!["arx", "delete", "GitHub", "key.pem"],
            vec!["arx", "pin", "GitHub", "key.pem", "--unpin"],
        ] {
            AttachmentsCli::try_parse_from(argv).expect("parse attachments");
        }
        for argv in [
            vec!["arx", "list", "GitHub", "--reveal"],
            vec!["arx", "restore", "GitHub", "1"],
        ] {
            HistoryCli::try_parse_from(argv).expect("parse history");
        }
    }
}
