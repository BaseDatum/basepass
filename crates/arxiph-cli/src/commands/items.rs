// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx list`, `arx get`, `arx add`, and `arx edit` vault item commands.
//!
//! ## Secret hygiene invariants
//! - `arx list` prints **non-secret metadata only** (never passwords, notes, CVVs, or keys).
//! - `arx get` masks all secrets (`••••••••`) by default unless `--reveal` or `--field <NAME>` is passed.
//! - `--copy` uses concealed OS clipboard with salted BLAKE3 auto-clear (never echoes copied
//!   secrets to stdout unless `--reveal` is also requested).
//! - `arx add` / `arx edit` never accept passwords on argv (`--password-stdin`, `--generate`, or
//!   interactive `inquire` zero-echo prompt only).

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use arxiph_core::ItemType;
use arxiph_core::generator::{
    GeneratorConfig, PassphraseConfig, PasswordConfig, generate as generate_secret,
};
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    ApiCredentialItem, CardItem, CustomFieldValue, IdentityItem, ItemContent, ItemMetadata,
    ItemPayload, LoginItem, LoginUri, NoteFormat, PasswordHistoryEntry, SecureNoteItem, SshKeyItem,
    VaultItem,
};
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_string};
use arxiph_ipc::{ItemPayload as IpcItemPayload, ItemQueryFilter, ItemSummary as IpcItemSummary};
use arxiph_store::{ArxiphVault, ItemFilter, SearchQuery, VaultStore as _};
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::agent::{enforce_cli_seat_secret_access, resolve_active_seat};
use crate::clipboard::{DEFAULT_CLIPBOARD_CLEAR_SECS, copy_secret_with_auto_clear};
use crate::commands::{
    MASKED_SECRET, parse_item_type, resolve_folder_id, resolve_item_id, resolve_or_create_tag_ids,
};
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    generate_uuid_v7, now_unix_ms, now_unix_secs, open_and_unlock_vault, prompt_confirm,
    prompt_masked_secret, prompt_text, read_secret_from_stdin, resolve_vault_path,
    stdin_is_interactive, style_dim, style_heading, try_ipc_item_get, try_ipc_item_query,
    try_ipc_totp_code,
};

/// Arguments for `arx list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Filter by item type (`login`, `note`, `card`, `identity`, `ssh`, `api`, `passkey`).
    #[arg(long = "type")]
    pub item_type: Option<String>,
    /// Filter by folder name or UUID.
    #[arg(long)]
    pub folder: Option<String>,
    /// Filter by tag name (case-insensitive).
    #[arg(long)]
    pub tag: Option<String>,
    /// Show favorite items only.
    #[arg(long)]
    pub favorites: bool,
    /// Show trashed (soft-deleted) items only.
    #[arg(long)]
    pub trash: bool,
    /// Filter using unlocked RAM search query.
    #[arg(long)]
    pub search: Option<String>,
    /// Emit structured JSON output (non-secret metadata only).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `arx get`.
#[derive(Debug, Args)]
pub struct GetArgs {
    /// Item UUID or title.
    pub id_or_title: String,
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Extract and output a single named field (reveals that field).
    #[arg(long)]
    pub field: Option<String>,
    /// Reveal secret values in output (secrets are masked as `••••••••` by default).
    #[arg(long)]
    pub reveal: bool,
    /// Evaluate and display the live RFC 6238 / Steam Guard TOTP code.
    #[arg(long)]
    pub totp: bool,
    /// Copy the primary secret (or `--field` / `--totp`) to the concealed OS clipboard.
    #[arg(long)]
    pub copy: bool,
    /// Seconds before the detached worker auto-clears the clipboard (default: 30, 0 disables).
    #[arg(long, default_value_t = DEFAULT_CLIPBOARD_CLEAR_SECS)]
    pub clear_after: u64,
    /// Emit structured JSON output (secrets masked unless `--reveal` is passed).
    #[arg(long)]
    pub json: bool,
    /// Optional AI agent seat ID or label (overrides `ARXIPH_SEAT` for access-mode enforcement).
    #[arg(long)]
    pub seat: Option<String>,
}

/// Generator customization flags accepted alongside `--generate` on `arx add` / `arx edit`.
#[derive(Debug, Default, Clone, Args)]
pub struct ItemGenerateFlags {
    /// Generated password length in characters (default: 20).
    #[arg(long = "gen-length")]
    pub length: Option<usize>,
    /// Exclude uppercase letters when generating a password.
    #[arg(long = "gen-no-uppercase")]
    pub no_uppercase: bool,
    /// Exclude lowercase letters when generating a password.
    #[arg(long = "gen-no-lowercase")]
    pub no_lowercase: bool,
    /// Exclude decimal digits when generating a password.
    #[arg(long = "gen-no-digits")]
    pub no_digits: bool,
    /// Exclude punctuation symbols when generating a password.
    #[arg(long = "gen-no-symbols")]
    pub no_symbols: bool,
    /// Exclude visually ambiguous characters (`I`, `l`, `1`, `O`, `0`).
    #[arg(long = "gen-exclude-ambiguous")]
    pub exclude_ambiguous: bool,
    /// Generate an EFF Diceware passphrase instead of a random character password.
    #[arg(long = "gen-passphrase")]
    pub passphrase: bool,
    /// Word count when `--gen-passphrase` is set (default: 6).
    #[arg(long = "gen-words")]
    pub words: Option<usize>,
    /// Word separator when `--gen-passphrase` is set (default: `-`).
    #[arg(long = "gen-separator")]
    pub separator: Option<String>,
}

impl ItemGenerateFlags {
    fn build_config(&self) -> GeneratorConfig {
        if self.passphrase {
            let mut cfg = PassphraseConfig::default();
            if let Some(words) = self.words {
                cfg.word_count = words;
            }
            if let Some(ref sep) = self.separator {
                cfg.separator = sep.clone();
            }
            GeneratorConfig::Passphrase(cfg)
        } else {
            let mut cfg = PasswordConfig::default();
            if let Some(length) = self.length {
                cfg.length = length;
            }
            if self.no_uppercase {
                cfg.uppercase = false;
            }
            if self.no_lowercase {
                cfg.lowercase = false;
            }
            if self.no_digits {
                cfg.digits = false;
            }
            if self.no_symbols {
                cfg.symbols = false;
            }
            if self.exclude_ambiguous {
                cfg.exclude_ambiguous = true;
            }
            GeneratorConfig::Password(cfg)
        }
    }
}

/// Arguments for `arx add`.
#[derive(Debug, Args)]
pub struct AddArgs {
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Item type (`login`, `note`, `card`, `identity`, `ssh`, `api`).
    #[arg(long = "type", default_value = "login")]
    pub item_type: String,
    /// Item title (prompted interactively on a TTY when omitted).
    #[arg(long)]
    pub title: Option<String>,
    /// Username / email (for login or identity items).
    #[arg(long)]
    pub username: Option<String>,
    /// Read the primary secret (password / note body / API secret) from stdin.
    #[arg(long, conflicts_with = "generate")]
    pub password_stdin: bool,
    /// Generate a cryptographically random password or passphrase using `arxiph-core::generator`.
    #[arg(long, conflicts_with = "password_stdin")]
    pub generate: bool,
    /// Optional password/passphrase generator customization flags.
    #[command(flatten)]
    pub gen_flags: ItemGenerateFlags,
    /// Associated URI (repeatable).
    #[arg(long = "uri")]
    pub uris: Vec<String>,
    /// Non-interactive notes text (for sensitive notes prefer stdin/prompt).
    #[arg(long)]
    pub notes: Option<String>,
    /// Folder name or UUID.
    #[arg(long)]
    pub folder: Option<String>,
    /// Tag name (repeatable; created automatically if not present).
    #[arg(long = "tag")]
    pub tags: Vec<String>,
    /// Mark item as favorite.
    #[arg(long)]
    pub favorite: bool,
}

/// Arguments for `arx edit`.
#[derive(Debug, Args)]
pub struct EditArgs {
    /// Item UUID or title.
    pub id_or_title: String,
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Updated item title.
    #[arg(long)]
    pub title: Option<String>,
    /// Updated username.
    #[arg(long)]
    pub username: Option<String>,
    /// Read replacement password / primary secret from stdin (preserves password history).
    #[arg(long, conflicts_with = "generate")]
    pub password_stdin: bool,
    /// Generate a replacement password or passphrase (preserves password history).
    #[arg(long, conflicts_with = "password_stdin")]
    pub generate: bool,
    /// Optional password/passphrase generator customization flags.
    #[command(flatten)]
    pub gen_flags: ItemGenerateFlags,
    /// Replace item URIs (repeatable).
    #[arg(long = "uri")]
    pub uris: Vec<String>,
    /// Updated notes text.
    #[arg(long)]
    pub notes: Option<String>,
    /// Set or clear favorite status (`true` / `false`).
    #[arg(long)]
    pub favorite: Option<bool>,
    /// Replace item tags (repeatable).
    #[arg(long = "tag")]
    pub tags: Vec<String>,
}

/// Arguments for `arx delete` (soft-trash by default; `--permanent` purges irreversibly).
#[derive(Debug, Args)]
pub struct DeleteArgs {
    /// Item UUID or title.
    pub id_or_title: String,
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Permanently purge the item instead of moving it to Trash.
    #[arg(long)]
    pub permanent: bool,
    /// Confirm permanent deletion without interactive prompt.
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `arx trash <list|restore|purge|empty>`.
#[derive(Debug, Args)]
pub struct TrashArgs {
    #[command(subcommand)]
    pub command: TrashCommand,
}

/// Subcommands under `arx trash`.
#[derive(Debug, Subcommand)]
pub enum TrashCommand {
    /// List soft-deleted items currently in Trash.
    List {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Restore a soft-deleted item from Trash.
    Restore {
        /// Trashed item UUID or title.
        id_or_title: String,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Permanently purge one item from Trash.
    Purge {
        /// Trashed item UUID or title.
        id_or_title: String,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Confirm permanent purge without interactive prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Permanently purge every item currently in Trash.
    Empty {
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Confirm emptying Trash without interactive prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx list` (prefers unlocked Desktop IPC when `--vault` is omitted and filters are IPC-compatible).
pub async fn run_list(args: ListArgs) -> Result<CommandOutput, CliError> {
    if args.vault.is_none()
        && !args.favorites
        && !args.trash
        && args.tag.is_none()
        && args.folder.is_none()
    {
        let ipc_type = match args.item_type.as_deref() {
            Some(raw) => Some(parse_item_type(raw)?),
            None => None,
        };
        let filter = ItemQueryFilter {
            uri: None,
            text: args.search.clone(),
            item_type: ipc_type,
            folder_id: None,
            limit: None,
        };
        if let Some((_vault_id, ipc_items)) = try_ipc_item_query(filter).await? {
            return format_ipc_item_list(&ipc_items, args.json);
        }
    }

    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_list(&vault, &args).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx list` against an already-open [`ArxiphVault`].
pub async fn execute_list(vault: &ArxiphVault, args: &ListArgs) -> Result<CommandOutput, CliError> {
    let item_type = match args.item_type.as_deref() {
        Some(raw) => Some(parse_item_type(raw)?),
        None => None,
    };
    let folder_id = match args.folder.as_deref() {
        Some(selector) => Some(resolve_folder_id(vault, selector).await?),
        None => None,
    };

    let filter = ItemFilter {
        item_type,
        folder_id,
        tag: args.tag.clone(),
        favorites_only: args.favorites,
        include_trashed: args.trash,
        trashed_only: args.trash,
    };

    let items: Vec<ItemMetadata> = if let Some(ref query_text) = args.search {
        vault
            .search(&SearchQuery {
                text: query_text.clone(),
                filter,
                limit: None,
            })
            .await?
            .into_iter()
            .map(|hit| hit.metadata)
            .collect()
    } else {
        vault.list_items(&filter).await?
    };

    format_item_list(&items, args.json)
}

/// Execute `arx get` (prefers unlocked Desktop IPC when `--vault` is omitted).
pub async fn run_get(args: GetArgs) -> Result<CommandOutput, CliError> {
    if args.vault.is_none()
        && let Some(output) = try_run_get_via_ipc(&args).await?
    {
        return Ok(output);
    }

    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_get(&vault, &args, now_unix_secs()).await;
    vault.close().await;
    result
}

async fn try_run_get_via_ipc(args: &GetArgs) -> Result<Option<CommandOutput>, CliError> {
    let query = ItemQueryFilter {
        text: None,
        ..ItemQueryFilter::default()
    };
    let Some((vault_id, summaries)) = try_ipc_item_query(query).await? else {
        return Ok(None);
    };

    let selector = args.id_or_title.trim();
    let matched = if let Ok(uuid) = uuid::Uuid::parse_str(selector) {
        summaries.into_iter().find(|s| s.item_id == uuid)
    } else {
        let mut exact: Vec<IpcItemSummary> = summaries
            .into_iter()
            .filter(|s| s.title.eq_ignore_ascii_case(selector))
            .collect();
        if exact.len() == 1 { exact.pop() } else { None }
    };

    let Some(summary) = matched else {
        return Ok(None);
    };

    let active_seat = resolve_active_seat(args.seat.as_deref());

    if args.totp {
        let Some((code, remaining_secs, period_secs)) =
            try_ipc_totp_code(vault_id, summary.item_id, active_seat.clone()).await?
        else {
            return Ok(None);
        };
        if args.copy {
            let report = copy_secret_with_auto_clear(&code, Duration::from_secs(args.clear_after))?;
            if args.reveal {
                return Ok(Some(CommandOutput::with_notice(
                    code.expose_secret().to_owned(),
                    format_copy_notice("TOTP code", &report),
                )));
            }
            return Ok(Some(CommandOutput::stdout(format_copy_notice(
                "TOTP code",
                &report,
            ))));
        }
        if args.json {
            let doc = serde_json::json!({
                "id": summary.item_id,
                "title": summary.title,
                "code": code.expose_secret(),
                "remaining_secs": remaining_secs,
                "period_secs": period_secs,
            });
            let text = serde_json::to_string_pretty(&doc)
                .map_err(|err| CliError::general(format!("failed serializing TOTP JSON: {err}")))?;
            return Ok(Some(CommandOutput::stdout(text)));
        }
        return Ok(Some(CommandOutput::stdout(format!(
            "{}  ({}s / {}s remaining)",
            code.expose_secret(),
            remaining_secs,
            period_secs
        ))));
    }

    // For full typed fields (card/identity/custom TOTP/etc.) with `--field`, fall back cleanly
    // when IPC doesn't expose a requested non-standard field.
    let include_secrets = args.reveal || args.copy || args.field.is_some();
    let Some(payload) =
        try_ipc_item_get(vault_id, summary.item_id, include_secrets, active_seat).await?
    else {
        return Ok(None);
    };

    if let Some(ref field_name) = args.field {
        let Some(value) = extract_ipc_named_field(&payload, field_name) else {
            return Ok(None);
        };
        if args.copy {
            let report =
                copy_secret_with_auto_clear(&value, Duration::from_secs(args.clear_after))?;
            if args.reveal {
                return Ok(Some(CommandOutput::with_notice(
                    value.expose_secret().to_owned(),
                    format_copy_notice(field_name, &report),
                )));
            }
            return Ok(Some(CommandOutput::stdout(format_copy_notice(
                field_name, &report,
            ))));
        }
        return Ok(Some(CommandOutput::stdout(
            value.expose_secret().to_owned(),
        )));
    }

    if args.copy {
        let Some(secret) = payload.password.clone().or_else(|| payload.notes.clone()) else {
            return Ok(None);
        };
        let report = copy_secret_with_auto_clear(&secret, Duration::from_secs(args.clear_after))?;
        let notice = format_copy_notice("secret", &report);
        if args.reveal || args.json {
            let rendered = format_ipc_item_detail(&payload, args.reveal, args.json)?;
            return Ok(Some(CommandOutput::with_notice(rendered, notice)));
        }
        return Ok(Some(CommandOutput::stdout(notice)));
    }

    let rendered = format_ipc_item_detail(&payload, args.reveal, args.json)?;
    Ok(Some(CommandOutput::stdout(rendered)))
}

fn extract_ipc_named_field(payload: &IpcItemPayload, field_name: &str) -> Option<SecretString> {
    match field_name.trim().to_ascii_lowercase().as_str() {
        "title" => Some(secret_string(payload.summary.title.clone())),
        "username" => payload.username.clone().map(secret_string),
        "password" => payload.password.clone(),
        "notes" => payload.notes.clone(),
        "ssh_public_key" | "public_key" => payload.ssh_public_key.clone().map(secret_string),
        other => payload
            .fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(other))
            .map(|f| f.value.clone()),
    }
}

fn format_ipc_item_list(
    items: &[IpcItemSummary],
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(items).map_err(|err| {
            CliError::general(format!("failed serializing IPC item list JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(text));
    }
    if items.is_empty() {
        return Ok(CommandOutput::stdout("No items found."));
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        style_heading(&format!(
            "{:<36}  {:<14}  {:<28}  SUBTITLE / URI",
            "ID", "TYPE", "TITLE"
        ))
    );
    for meta in items {
        let detail = meta
            .subtitle
            .as_deref()
            .or_else(|| meta.uris.first().map(String::as_str))
            .unwrap_or("");
        let _ = writeln!(
            out,
            "{:<36}  {:<14}   {:<27}  {}",
            meta.item_id,
            meta.item_type,
            meta.title,
            style_dim(detail)
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_ipc_item_detail(
    payload: &IpcItemPayload,
    reveal: bool,
    as_json: bool,
) -> Result<String, CliError> {
    if as_json {
        let doc = serde_json::json!({
            "id": payload.summary.item_id,
            "type": payload.summary.item_type,
            "title": payload.summary.title,
            "username": payload.username,
            "password": payload.password.as_ref().map(|p| mask_or_reveal(p, reveal)),
            "notes": payload.notes.as_ref().map(|n| mask_or_reveal(n, reveal)),
            "uris": payload.summary.uris,
            "has_totp": payload.summary.has_totp,
            "has_passkey": payload.summary.has_passkey,
            "ssh_public_key": payload.ssh_public_key,
        });
        return serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing IPC item JSON: {err}")));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading(&payload.summary.title));
    let _ = writeln!(out, "  ID:       {}", payload.summary.item_id);
    let _ = writeln!(out, "  Type:     {}", payload.summary.item_type);
    if let Some(ref u) = payload.username {
        let _ = writeln!(out, "  Username: {u}");
    }
    if let Some(ref p) = payload.password {
        let _ = writeln!(out, "  Password: {}", mask_or_reveal(p, reveal));
    }
    if !payload.summary.uris.is_empty() {
        let _ = writeln!(out, "  URIs:     {}", payload.summary.uris.join(", "));
    }
    if let Some(ref n) = payload.notes {
        let _ = writeln!(out, "  Notes:    {}", mask_or_reveal(n, reveal));
    }
    if let Some(ref pk) = payload.ssh_public_key {
        let _ = writeln!(out, "  SSH Pub:  {pk}");
    }
    Ok(out.trim_end_matches('\n').to_owned())
}

/// Testable core implementation of `arx get` against an already-open [`ArxiphVault`].
pub async fn execute_get(
    vault: &ArxiphVault,
    args: &GetArgs,
    now_secs: u64,
) -> Result<CommandOutput, CliError> {
    let item_id = resolve_item_id(vault, &args.id_or_title).await?;
    if args.totp || args.reveal || args.copy || args.field.is_some() {
        let field_kind = if args.totp {
            "totp"
        } else if let Some(ref field_name) = args.field {
            field_name.as_str()
        } else {
            "secret"
        };
        enforce_cli_seat_secret_access(
            vault,
            args.seat.as_deref(),
            Some(item_id),
            field_kind,
            "arx get",
        )
        .await?;
    }
    let item = vault.get_item(item_id).await?;

    if args.totp {
        let totp = extract_totp_secret(&item).ok_or_else(|| {
            CliError::not_found(format!(
                "item '{}' does not have a TOTP authenticator configured",
                item.metadata.title
            ))
        })?;
        let code = totp
            .code_at(now_secs)
            .map_err(|err| CliError::general(format!("failed computing TOTP code: {err}")))?;
        let period = totp.period();

        if args.copy {
            let report =
                copy_secret_with_auto_clear(&code.code, Duration::from_secs(args.clear_after))?;
            if args.reveal {
                return Ok(CommandOutput::with_notice(
                    code.code.expose_secret().to_owned(),
                    format_copy_notice("TOTP code", &report),
                ));
            }
            return Ok(CommandOutput::stdout(format_copy_notice(
                "TOTP code",
                &report,
            )));
        }

        if args.json {
            let doc = serde_json::json!({
                "id": item.metadata.id,
                "title": item.metadata.title,
                "code": code.code.expose_secret(),
                "remaining_secs": code.remaining_secs,
                "period_secs": period,
            });
            let text = serde_json::to_string_pretty(&doc)
                .map_err(|err| CliError::general(format!("failed serializing TOTP JSON: {err}")))?;
            return Ok(CommandOutput::stdout(text));
        }

        return Ok(CommandOutput::stdout(format!(
            "{}  ({}s / {}s remaining)",
            code.code.expose_secret(),
            code.remaining_secs,
            period
        )));
    }

    if let Some(ref field_name) = args.field {
        let value = extract_named_field(&item, field_name, now_secs)?;
        if args.copy {
            let report =
                copy_secret_with_auto_clear(&value, Duration::from_secs(args.clear_after))?;
            if args.reveal {
                return Ok(CommandOutput::with_notice(
                    value.expose_secret().to_owned(),
                    format_copy_notice(field_name, &report),
                ));
            }
            return Ok(CommandOutput::stdout(format_copy_notice(
                field_name, &report,
            )));
        }
        return Ok(CommandOutput::stdout(value.expose_secret().to_owned()));
    }

    if args.copy {
        let secret = extract_primary_secret(&item).ok_or_else(|| {
            CliError::not_found(format!(
                "item '{}' has no primary secret to copy; pass --field <NAME>",
                item.metadata.title
            ))
        })?;
        let report = copy_secret_with_auto_clear(&secret, Duration::from_secs(args.clear_after))?;
        let notice = format_copy_notice("secret", &report);
        if args.reveal || args.json {
            let rendered = format_item_detail(&item, args.reveal, args.json)?;
            return Ok(CommandOutput::with_notice(rendered, notice));
        }
        return Ok(CommandOutput::stdout(notice));
    }

    let rendered = format_item_detail(&item, args.reveal, args.json)?;
    Ok(CommandOutput::stdout(rendered))
}

/// Execute `arx add`.
pub async fn run_add(args: AddArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result =
        execute_add_with_prompt(&vault, args, None, now_unix_ms(), stdin_is_interactive()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx add` accepting an optional pre-read `stdin_secret`.
///
/// Always runs non-interactively (never prompts on global TTY stdin).
pub async fn execute_add(
    vault: &ArxiphVault,
    args: AddArgs,
    stdin_secret: Option<SecretString>,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_add_with_prompt(vault, args, stdin_secret, now_ms, false).await
}

async fn execute_add_with_prompt(
    vault: &ArxiphVault,
    args: AddArgs,
    stdin_secret: Option<SecretString>,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    let item_type = parse_item_type(&args.item_type)?;
    if item_type == ItemType::Passkey {
        return Err(CliError::usage(
            "passkey items are created via WebAuthn registration (browser extension or desktop app), not `arx add`",
        ));
    }

    let title = match args.title {
        Some(t) if !t.trim().is_empty() => t.trim().to_owned(),
        Some(_) => return Err(CliError::usage("--title must not be empty")),
        None if allow_prompt && stdin_is_interactive() => {
            let prompted = prompt_text("Item title:", None)?;
            if prompted.trim().is_empty() {
                return Err(CliError::usage("item title must not be empty"));
            }
            prompted.trim().to_owned()
        }
        None => {
            return Err(CliError::usage(
                "missing required --title in non-interactive mode",
            ));
        }
    };

    let folder_id = match args.folder.as_deref() {
        Some(sel) => Some(resolve_folder_id(vault, sel).await?),
        None => None,
    };

    let secret_value: Option<SecretString> = if args.generate {
        let generated = generate_secret(&args.gen_flags.build_config())
            .map_err(|err| CliError::usage(format!("password generator failed: {err}")))?;
        Some(generated.value)
    } else if args.password_stdin {
        match stdin_secret {
            Some(sec) => Some(sec),
            None => Some(read_secret_from_stdin()?),
        }
    } else if matches!(
        item_type,
        ItemType::Login | ItemType::SecureNote | ItemType::ApiCredential
    ) {
        if allow_prompt && stdin_is_interactive() {
            let label = match item_type {
                ItemType::Login => "Password (leave blank to skip):",
                ItemType::SecureNote => "Note body:",
                ItemType::ApiCredential => "API secret:",
                _ => "Secret:",
            };
            let sec = prompt_masked_secret(label)?;
            if sec.expose_secret().is_empty() {
                None
            } else {
                Some(sec)
            }
        } else {
            None
        }
    } else {
        None
    };

    let uris: Vec<LoginUri> = args
        .uris
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| LoginUri::new(u, None))
        .collect();

    let content = match item_type {
        ItemType::Login => ItemContent::Login(Box::new(LoginItem {
            username: args.username.clone(),
            password: secret_value,
            uris,
            ..LoginItem::default()
        })),
        ItemType::SecureNote => {
            let body = secret_value
                .or_else(|| args.notes.clone().map(secret_string))
                .unwrap_or_else(|| secret_string(String::new()));
            ItemContent::SecureNote(SecureNoteItem {
                body,
                format: NoteFormat::Markdown,
            })
        }
        ItemType::Card => ItemContent::Card(Box::new(CardItem {
            cardholder_name: args.username.clone(),
            number: secret_value,
            ..CardItem::default()
        })),
        ItemType::Identity => ItemContent::Identity(Box::new(IdentityItem {
            username: args.username.clone(),
            ..IdentityItem::default()
        })),
        ItemType::SshKey => ItemContent::SshKey(SshKeyItem {
            private_key: secret_value.unwrap_or_else(|| secret_string(String::new())),
            ..SshKeyItem::default()
        }),
        ItemType::ApiCredential => ItemContent::ApiCredential(ApiCredentialItem {
            service: args.username.clone(),
            secret: secret_value.unwrap_or_else(|| secret_string(String::new())),
            uris,
            ..ApiCredentialItem::default()
        }),
        ItemType::Passkey => unreachable!("rejected above"),
    };

    let mut payload = ItemPayload::new(content);
    if item_type != ItemType::SecureNote
        && let Some(notes) = args.notes
    {
        payload.notes = Some(secret_string(notes));
    }

    let item_id = ItemId::from_uuid(generate_uuid_v7(now_ms)?);
    let mut meta = ItemMetadata::new(item_id, vault.vault_id(), item_type, &title, now_ms);
    meta.folder_id = folder_id;
    meta.favorite = args.favorite;

    let (tag_ids, tag_names) = resolve_or_create_tag_ids(vault, &args.tags, now_ms).await?;
    meta.tags = tag_names;

    let mut item = VaultItem::new(meta, payload)
        .map_err(|err| CliError::usage(format!("invalid item: {err}")))?;
    item.sync_metadata_from_payload();

    let saved = vault.put_item(&item, now_ms).await?;
    if !tag_ids.is_empty() {
        vault.set_item_tags(saved.id, &tag_ids).await?;
    }

    Ok(CommandOutput::stdout(format!(
        "Created {} item '{}' ({})",
        saved.item_type, saved.title, saved.id
    )))
}

/// Execute `arx edit`.
pub async fn run_edit(args: EditArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_edit(&vault, args, None, now_unix_ms()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx edit` preserving password history.
pub async fn execute_edit(
    vault: &ArxiphVault,
    args: EditArgs,
    stdin_secret: Option<SecretString>,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    let item_id = resolve_item_id(vault, &args.id_or_title).await?;
    let mut item = vault.get_item(item_id).await?;

    if let Some(title) = args.title {
        let trimmed = title.trim();
        if trimmed.is_empty() {
            return Err(CliError::usage("--title must not be empty"));
        }
        item.metadata.title = trimmed.to_owned();
    }

    if let Some(fav) = args.favorite {
        item.metadata.favorite = fav;
    }

    let replacement_secret: Option<SecretString> = if args.generate {
        let generated = generate_secret(&args.gen_flags.build_config())
            .map_err(|err| CliError::usage(format!("password generator failed: {err}")))?;
        Some(generated.value)
    } else if args.password_stdin {
        match stdin_secret {
            Some(sec) => Some(sec),
            None => Some(read_secret_from_stdin()?),
        }
    } else {
        None
    };

    let new_uris: Option<Vec<LoginUri>> = if args.uris.is_empty() {
        None
    } else {
        Some(
            args.uris
                .iter()
                .map(String::as_str)
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(|u| LoginUri::new(u, None))
                .collect(),
        )
    };

    match &mut item.payload.content {
        ItemContent::Login(login) => {
            if let Some(user) = args.username {
                login.username = Some(user.clone());
                item.metadata.subtitle = Some(user);
            }
            if let Some(new_pw) = replacement_secret {
                // Preserve prior password in payload history (in addition to Private Base
                // secret-column history maintained by `vault.put_item`).
                if let Some(old_pw) = login.password.take()
                    && !old_pw.expose_secret().is_empty()
                    && old_pw.expose_secret() != new_pw.expose_secret()
                {
                    login
                        .password_history
                        .push(PasswordHistoryEntry::new(old_pw, now_ms));
                }
                login.password = Some(new_pw);
            }
            if let Some(uris) = new_uris {
                login.uris = uris;
            }
        }
        ItemContent::SecureNote(note) => {
            if let Some(new_body) = replacement_secret {
                note.body = new_body;
            } else if let Some(ref notes) = args.notes {
                note.body = secret_string(notes.clone());
            }
        }
        ItemContent::Card(card) => {
            if let Some(holder) = args.username {
                card.cardholder_name = Some(holder);
            }
            if let Some(new_num) = replacement_secret {
                card.number = Some(new_num);
                card.last_four = card.display_last_four();
            }
        }
        ItemContent::Identity(ident) => {
            if let Some(user) = args.username {
                ident.username = Some(user);
            }
        }
        ItemContent::SshKey(ssh) => {
            if let Some(new_key) = replacement_secret {
                ssh.private_key = new_key;
            }
        }
        ItemContent::ApiCredential(api) => {
            if let Some(svc) = args.username {
                api.service = Some(svc);
            }
            if let Some(new_sec) = replacement_secret {
                api.secret = new_sec;
            }
            if let Some(uris) = new_uris {
                api.uris = uris;
            }
        }
        ItemContent::Passkey(pk) => {
            if let Some(uris) = new_uris {
                pk.uris = uris;
            }
        }
    }

    if let Some(notes) = args.notes
        && !matches!(item.payload.content, ItemContent::SecureNote(_))
    {
        item.payload.notes = Some(secret_string(notes));
    }

    let tag_update = if !args.tags.is_empty() {
        let (tag_ids, tag_names) = resolve_or_create_tag_ids(vault, &args.tags, now_ms).await?;
        item.metadata.tags = tag_names;
        Some(tag_ids)
    } else {
        None
    };

    item.sync_metadata_from_payload();
    let updated = vault.put_item(&item, now_ms).await?;
    if let Some(tag_ids) = tag_update {
        vault.set_item_tags(updated.id, &tag_ids).await?;
    }

    Ok(CommandOutput::stdout(format!(
        "Updated {} item '{}' ({}) [rev {}]",
        updated.item_type, updated.title, updated.id, updated.rev
    )))
}

/// Execute `arx delete`.
pub async fn run_delete(args: DeleteArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result =
        execute_delete_with_prompt(&vault, &args, now_unix_ms(), stdin_is_interactive()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx delete` against an already-open [`ArxiphVault`].
pub async fn execute_delete(
    vault: &ArxiphVault,
    args: &DeleteArgs,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_delete_with_prompt(vault, args, now_ms, false).await
}

async fn execute_delete_with_prompt(
    vault: &ArxiphVault,
    args: &DeleteArgs,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    let item_id = if args.permanent {
        resolve_item_id_including_trash(vault, &args.id_or_title).await?
    } else {
        resolve_item_id(vault, &args.id_or_title).await?
    };

    if args.permanent {
        confirm_destructive(
            &format!("Permanently purge item {item_id}? This cannot be undone."),
            args.yes,
            allow_prompt,
        )?;
        vault.purge_item(item_id).await?;
        if args.json {
            let text = serde_json::to_string_pretty(&serde_json::json!({
                "id": item_id,
                "action": "purged",
            }))
            .map_err(|err| CliError::general(format!("failed serializing delete JSON: {err}")))?;
            return Ok(CommandOutput::stdout(text));
        }
        return Ok(CommandOutput::stdout(format!(
            "Permanently purged item {item_id}."
        )));
    }

    vault.trash_item(item_id, now_ms).await?;
    if args.json {
        let text = serde_json::to_string_pretty(&serde_json::json!({
            "id": item_id,
            "action": "trashed",
        }))
        .map_err(|err| CliError::general(format!("failed serializing delete JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }
    Ok(CommandOutput::stdout(format!(
        "Moved item {item_id} to Trash. Restore with `arx trash restore {item_id}`."
    )))
}

/// Execute `arx trash <list|restore|purge|empty>`.
pub async fn run_trash(args: TrashArgs) -> Result<CommandOutput, CliError> {
    let vault_override = match &args.command {
        TrashCommand::List { vault, .. }
        | TrashCommand::Restore { vault, .. }
        | TrashCommand::Purge { vault, .. }
        | TrashCommand::Empty { vault, .. } => vault.as_deref(),
    };
    let vault_path = resolve_vault_path(vault_override)?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result =
        execute_trash_with_prompt(&vault, args.command, now_unix_ms(), stdin_is_interactive())
            .await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx trash` against an already-open [`ArxiphVault`].
pub async fn execute_trash(
    vault: &ArxiphVault,
    command: TrashCommand,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_trash_with_prompt(vault, command, now_ms, false).await
}

async fn execute_trash_with_prompt(
    vault: &ArxiphVault,
    command: TrashCommand,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    match command {
        TrashCommand::List { json, .. } => {
            let items = vault
                .list_items(&ItemFilter {
                    include_trashed: true,
                    trashed_only: true,
                    ..ItemFilter::default()
                })
                .await?;
            format_item_list(&items, json)
        }
        TrashCommand::Restore {
            id_or_title, json, ..
        } => {
            let item_id = resolve_trashed_item_id(vault, &id_or_title).await?;
            vault.restore_item(item_id, now_ms).await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "id": item_id,
                    "action": "restored",
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing restore JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Restored item {item_id} from Trash."
            )))
        }
        TrashCommand::Purge {
            id_or_title,
            yes,
            json,
            ..
        } => {
            let item_id = resolve_trashed_item_id(vault, &id_or_title).await?;
            confirm_destructive(
                &format!("Permanently purge trashed item {item_id}? This cannot be undone."),
                yes,
                allow_prompt,
            )?;
            vault.purge_item(item_id).await?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "id": item_id,
                    "action": "purged",
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing purge JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Permanently purged item {item_id}."
            )))
        }
        TrashCommand::Empty { yes, json, .. } => {
            let trashed = vault
                .list_items(&ItemFilter {
                    include_trashed: true,
                    trashed_only: true,
                    ..ItemFilter::default()
                })
                .await?;
            if trashed.is_empty() {
                if json {
                    return Ok(CommandOutput::stdout("{\"purged_count\":0}"));
                }
                return Ok(CommandOutput::stdout("Trash is already empty."));
            }
            confirm_destructive(
                &format!(
                    "Permanently purge all {} item(s) in Trash? This cannot be undone.",
                    trashed.len()
                ),
                yes,
                allow_prompt,
            )?;
            let mut purged_ids = Vec::with_capacity(trashed.len());
            for meta in trashed {
                vault.purge_item(meta.id).await?;
                purged_ids.push(meta.id);
            }
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "purged_count": purged_ids.len(),
                    "purged_ids": purged_ids,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing empty JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Emptied Trash: permanently purged {} item(s).",
                purged_ids.len()
            )))
        }
    }
}

fn confirm_destructive(prompt: &str, yes: bool, allow_prompt: bool) -> Result<(), CliError> {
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
    Err(CliError::usage(
        "permanent deletion requires --yes in non-interactive mode",
    ))
}

async fn resolve_trashed_item_id(vault: &ArxiphVault, selector: &str) -> Result<ItemId, CliError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("item selector must not be empty"));
    }
    if let Ok(id) = ItemId::parse_str(trimmed) {
        return Ok(id);
    }
    let trashed = vault
        .list_items(&ItemFilter {
            include_trashed: true,
            trashed_only: true,
            ..ItemFilter::default()
        })
        .await?;
    let mut matches: Vec<ItemMetadata> = trashed
        .into_iter()
        .filter(|m| m.title.eq_ignore_ascii_case(trimmed))
        .collect();
    match matches.len() {
        0 => Err(CliError::not_found(format!(
            "no trashed item matching '{trimmed}'"
        ))),
        1 => Ok(matches.remove(0).id),
        n => Err(CliError::usage(format!(
            "ambiguous trashed item title '{trimmed}' matched {n} items; pass an explicit UUID"
        ))),
    }
}

async fn resolve_item_id_including_trash(
    vault: &ArxiphVault,
    selector: &str,
) -> Result<ItemId, CliError> {
    match resolve_item_id(vault, selector).await {
        Ok(id) => Ok(id),
        Err(_) => resolve_trashed_item_id(vault, selector).await,
    }
}

#[derive(Serialize)]
struct ListItemJson<'a> {
    id: ItemId,
    item_type: ItemType,
    title: &'a str,
    subtitle: Option<&'a str>,
    primary_domain: Option<&'a str>,
    folder_id: Option<arxiph_core::ids::FolderId>,
    tags: &'a [String],
    favorite: bool,
    updated_at_ms: u64,
}

fn format_item_list(items: &[ItemMetadata], as_json: bool) -> Result<CommandOutput, CliError> {
    if as_json {
        let rows: Vec<ListItemJson<'_>> = items
            .iter()
            .map(|m| ListItemJson {
                id: m.id,
                item_type: m.item_type,
                title: &m.title,
                subtitle: m.subtitle.as_deref(),
                primary_domain: m.primary_domain.as_deref(),
                folder_id: m.folder_id,
                tags: &m.tags,
                favorite: m.favorite,
                updated_at_ms: m.updated_at_ms,
            })
            .collect();
        let json = serde_json::to_string_pretty(&rows).map_err(|err| {
            CliError::general(format!("failed serializing item list JSON: {err}"))
        })?;
        return Ok(CommandOutput::stdout(json));
    }

    if items.is_empty() {
        return Ok(CommandOutput::stdout("No items found."));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        style_heading(&format!(
            "{:<36}  {:<14}  {:<28}  SUBTITLE / DOMAIN",
            "ID", "TYPE", "TITLE"
        ))
    );
    for meta in items {
        let fav = if meta.favorite { "*" } else { " " };
        let detail = meta
            .subtitle
            .as_deref()
            .or(meta.primary_domain.as_deref())
            .unwrap_or("");
        let _ = writeln!(
            out,
            "{:<36}  {:<14}  {}{:<27}  {}",
            meta.id,
            meta.item_type,
            fav,
            meta.title,
            style_dim(detail)
        );
    }
    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn mask_or_reveal(secret: &SecretString, reveal: bool) -> &str {
    if reveal {
        secret.expose_secret()
    } else {
        MASKED_SECRET
    }
}

fn format_item_detail(item: &VaultItem, reveal: bool, as_json: bool) -> Result<String, CliError> {
    if as_json {
        let mut fields = serde_json::Map::new();
        match &item.payload.content {
            ItemContent::Login(login) => {
                if let Some(ref u) = login.username {
                    fields.insert("username".to_owned(), serde_json::json!(u));
                }
                if let Some(ref p) = login.password {
                    fields.insert(
                        "password".to_owned(),
                        serde_json::json!(mask_or_reveal(p, reveal)),
                    );
                }
                if !login.uris.is_empty() {
                    let uris: Vec<&str> = login.uris.iter().map(|u| u.uri.as_str()).collect();
                    fields.insert("uris".to_owned(), serde_json::json!(uris));
                }
                fields.insert(
                    "has_totp".to_owned(),
                    serde_json::json!(login.totp.is_some()),
                );
                fields.insert(
                    "password_history_count".to_owned(),
                    serde_json::json!(login.password_history.len()),
                );
            }
            ItemContent::SecureNote(note) => {
                fields.insert(
                    "body".to_owned(),
                    serde_json::json!(mask_or_reveal(&note.body, reveal)),
                );
            }
            ItemContent::Card(card) => {
                if let Some(ref h) = card.cardholder_name {
                    fields.insert("cardholder_name".to_owned(), serde_json::json!(h));
                }
                if let Some(ref b) = card.brand {
                    fields.insert("brand".to_owned(), serde_json::json!(b));
                }
                if let Some(ref n) = card.number {
                    fields.insert(
                        "number".to_owned(),
                        serde_json::json!(mask_or_reveal(n, reveal)),
                    );
                }
                if let Some(ref cvv) = card.security_code {
                    fields.insert(
                        "security_code".to_owned(),
                        serde_json::json!(mask_or_reveal(cvv, reveal)),
                    );
                }
                if let Some(ref pin) = card.pin {
                    fields.insert(
                        "pin".to_owned(),
                        serde_json::json!(mask_or_reveal(pin, reveal)),
                    );
                }
            }
            ItemContent::Identity(ident) => {
                if let Some(full) = ident.full_name() {
                    fields.insert("full_name".to_owned(), serde_json::json!(full));
                }
                if let Some(ref email) = ident.email {
                    fields.insert("email".to_owned(), serde_json::json!(email));
                }
                if let Some(ref phone) = ident.phone {
                    fields.insert("phone".to_owned(), serde_json::json!(phone));
                }
                if let Some(ref ssn) = ident.ssn {
                    fields.insert(
                        "ssn".to_owned(),
                        serde_json::json!(mask_or_reveal(ssn, reveal)),
                    );
                }
                if let Some(ref pp) = ident.passport_number {
                    fields.insert(
                        "passport_number".to_owned(),
                        serde_json::json!(mask_or_reveal(pp, reveal)),
                    );
                }
                if let Some(ref lic) = ident.license_number {
                    fields.insert(
                        "license_number".to_owned(),
                        serde_json::json!(mask_or_reveal(lic, reveal)),
                    );
                }
            }
            ItemContent::SshKey(ssh) => {
                fields.insert("public_key".to_owned(), serde_json::json!(ssh.public_key));
                fields.insert("fingerprint".to_owned(), serde_json::json!(ssh.fingerprint));
                fields.insert(
                    "private_key".to_owned(),
                    serde_json::json!(mask_or_reveal(&ssh.private_key, reveal)),
                );
                if let Some(ref pass) = ssh.passphrase {
                    fields.insert(
                        "passphrase".to_owned(),
                        serde_json::json!(mask_or_reveal(pass, reveal)),
                    );
                }
            }
            ItemContent::ApiCredential(api) => {
                if let Some(ref svc) = api.service {
                    fields.insert("service".to_owned(), serde_json::json!(svc));
                }
                if let Some(ref ep) = api.endpoint {
                    fields.insert("endpoint".to_owned(), serde_json::json!(ep));
                }
                if let Some(ref kid) = api.key_id {
                    fields.insert("key_id".to_owned(), serde_json::json!(kid));
                }
                fields.insert(
                    "secret".to_owned(),
                    serde_json::json!(mask_or_reveal(&api.secret, reveal)),
                );
                if let Some(ref sec2) = api.secondary_secret {
                    fields.insert(
                        "secondary_secret".to_owned(),
                        serde_json::json!(mask_or_reveal(sec2, reveal)),
                    );
                }
            }
            ItemContent::Passkey(pk) => {
                fields.insert("rp_id".to_owned(), serde_json::json!(pk.passkey.rp_id));
                if let Some(ref u) = pk.passkey.user_name {
                    fields.insert("user_name".to_owned(), serde_json::json!(u));
                }
            }
        }
        if let Some(ref notes) = item.payload.notes {
            fields.insert(
                "notes".to_owned(),
                serde_json::json!(mask_or_reveal(notes, reveal)),
            );
        }
        if !item.payload.custom_fields.is_empty() {
            let mut cf_map = serde_json::Map::new();
            for cf in &item.payload.custom_fields {
                let val = match &cf.value {
                    CustomFieldValue::Text(s) => serde_json::json!(s),
                    CustomFieldValue::Hidden(sec) => serde_json::json!(mask_or_reveal(sec, reveal)),
                    CustomFieldValue::Boolean(b) => serde_json::json!(b),
                    CustomFieldValue::Linked(target) => serde_json::json!(target),
                };
                cf_map.insert(cf.name.clone(), val);
            }
            fields.insert(
                "custom_fields".to_owned(),
                serde_json::Value::Object(cf_map),
            );
        }

        let doc = serde_json::json!({
            "id": item.metadata.id,
            "item_type": item.metadata.item_type,
            "title": item.metadata.title,
            "favorite": item.metadata.favorite,
            "tags": item.metadata.tags,
            "rev": item.metadata.rev,
            "fields": fields,
        });
        return serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing item JSON: {err}")));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} ({})",
        style_heading(&item.metadata.title),
        item.metadata.item_type
    );
    let _ = writeln!(out, "  ID:       {}", item.metadata.id);
    if !item.metadata.tags.is_empty() {
        let _ = writeln!(out, "  Tags:     {}", item.metadata.tags.join(", "));
    }
    if item.metadata.favorite {
        let _ = writeln!(out, "  Favorite: yes");
    }

    match &item.payload.content {
        ItemContent::Login(login) => {
            if let Some(ref u) = login.username {
                let _ = writeln!(out, "  Username: {u}");
            }
            if let Some(ref p) = login.password {
                let _ = writeln!(out, "  Password: {}", mask_or_reveal(p, reveal));
            }
            for uri in &login.uris {
                let _ = writeln!(out, "  URI:      {}", uri.uri);
            }
            if login.totp.is_some() {
                let _ = writeln!(
                    out,
                    "  TOTP:     configured (use --totp to generate live code)"
                );
            }
        }
        ItemContent::SecureNote(note) => {
            let _ = writeln!(out, "  Body:     {}", mask_or_reveal(&note.body, reveal));
        }
        ItemContent::Card(card) => {
            if let Some(ref h) = card.cardholder_name {
                let _ = writeln!(out, "  Holder:   {h}");
            }
            if let Some(ref b) = card.brand {
                let _ = writeln!(out, "  Brand:    {b}");
            }
            if let Some(ref n) = card.number {
                let _ = writeln!(out, "  Number:   {}", mask_or_reveal(n, reveal));
            }
            if let (Some(m), Some(y)) = (card.exp_month, card.exp_year) {
                let _ = writeln!(out, "  Expires:  {m:02}/{y}");
            }
            if let Some(ref cvv) = card.security_code {
                let _ = writeln!(out, "  CVV:      {}", mask_or_reveal(cvv, reveal));
            }
            if let Some(ref pin) = card.pin {
                let _ = writeln!(out, "  PIN:      {}", mask_or_reveal(pin, reveal));
            }
        }
        ItemContent::Identity(ident) => {
            if let Some(full) = ident.full_name() {
                let _ = writeln!(out, "  Name:     {full}");
            }
            if let Some(ref e) = ident.email {
                let _ = writeln!(out, "  Email:    {e}");
            }
            if let Some(ref p) = ident.phone {
                let _ = writeln!(out, "  Phone:    {p}");
            }
            if let Some(ref ssn) = ident.ssn {
                let _ = writeln!(out, "  SSN:      {}", mask_or_reveal(ssn, reveal));
            }
            if let Some(ref pp) = ident.passport_number {
                let _ = writeln!(out, "  Passport: {}", mask_or_reveal(pp, reveal));
            }
            if let Some(ref lic) = ident.license_number {
                let _ = writeln!(out, "  License:  {}", mask_or_reveal(lic, reveal));
            }
        }
        ItemContent::SshKey(ssh) => {
            let _ = writeln!(out, "  Public:   {}", ssh.public_key);
            let _ = writeln!(out, "  FP:       {}", ssh.fingerprint);
            let _ = writeln!(
                out,
                "  Private:  {}",
                mask_or_reveal(&ssh.private_key, reveal)
            );
            if let Some(ref pass) = ssh.passphrase {
                let _ = writeln!(out, "  Passphr:  {}", mask_or_reveal(pass, reveal));
            }
        }
        ItemContent::ApiCredential(api) => {
            if let Some(ref svc) = api.service {
                let _ = writeln!(out, "  Service:  {svc}");
            }
            if let Some(ref ep) = api.endpoint {
                let _ = writeln!(out, "  Endpoint: {ep}");
            }
            if let Some(ref kid) = api.key_id {
                let _ = writeln!(out, "  Key ID:   {kid}");
            }
            let _ = writeln!(out, "  Secret:   {}", mask_or_reveal(&api.secret, reveal));
            if let Some(ref sec2) = api.secondary_secret {
                let _ = writeln!(out, "  Secret 2: {}", mask_or_reveal(sec2, reveal));
            }
        }
        ItemContent::Passkey(pk) => {
            let _ = writeln!(out, "  RP ID:    {}", pk.passkey.rp_id);
            if let Some(ref u) = pk.passkey.user_name {
                let _ = writeln!(out, "  User:     {u}");
            }
        }
    }

    if let Some(ref notes) = item.payload.notes {
        let _ = writeln!(out, "  Notes:    {}", mask_or_reveal(notes, reveal));
    }

    for cf in &item.payload.custom_fields {
        let rendered = match &cf.value {
            CustomFieldValue::Text(s) => s.clone(),
            CustomFieldValue::Hidden(sec) => mask_or_reveal(sec, reveal).to_owned(),
            CustomFieldValue::Boolean(b) => b.to_string(),
            CustomFieldValue::Linked(target) => format!("{target:?}"),
        };
        let _ = writeln!(out, "  {}: {}", cf.name, rendered);
    }

    Ok(out.trim_end_matches('\n').to_owned())
}

fn extract_totp_secret(item: &VaultItem) -> Option<&arxiph_core::totp::TotpSecret> {
    match &item.payload.content {
        ItemContent::Login(login) => login.totp.as_ref(),
        _ => None,
    }
}

fn extract_primary_secret(item: &VaultItem) -> Option<SecretString> {
    match &item.payload.content {
        ItemContent::Login(login) => login.password.clone(),
        ItemContent::SecureNote(note) => Some(note.body.clone()),
        ItemContent::Card(card) => card.number.clone().or_else(|| card.security_code.clone()),
        ItemContent::Identity(ident) => ident
            .ssn
            .clone()
            .or_else(|| ident.passport_number.clone())
            .or_else(|| ident.license_number.clone()),
        ItemContent::SshKey(ssh) => Some(ssh.private_key.clone()),
        ItemContent::ApiCredential(api) => Some(api.secret.clone()),
        ItemContent::Passkey(_) => None,
    }
}

fn extract_named_field(
    item: &VaultItem,
    field: &str,
    now_secs: u64,
) -> Result<SecretString, CliError> {
    let key = field.trim().to_ascii_lowercase();
    if key == "title" {
        return Ok(secret_string(item.metadata.title.clone()));
    }
    if key == "notes" {
        return item
            .payload
            .notes
            .clone()
            .ok_or_else(|| CliError::not_found("field 'notes' is not set on this item"));
    }
    if key == "totp" {
        let totp = extract_totp_secret(item)
            .ok_or_else(|| CliError::not_found("item has no TOTP secret configured"))?;
        let code = totp
            .code_at(now_secs)
            .map_err(|err| CliError::general(format!("failed computing TOTP code: {err}")))?;
        return Ok(code.code);
    }

    let built_in: Option<SecretString> = match (&item.payload.content, key.as_str()) {
        (ItemContent::Login(l), "username" | "user") => l.username.clone().map(secret_string),
        (ItemContent::Login(l), "password" | "pass") => l.password.clone(),
        (ItemContent::Login(l), "uri" | "url") => {
            l.uris.first().map(|u| secret_string(u.uri.clone()))
        }
        (ItemContent::SecureNote(n), "body" | "text") => Some(n.body.clone()),
        (ItemContent::Card(c), "number" | "card_number") => c.number.clone(),
        (ItemContent::Card(c), "cvv" | "cvc" | "security_code") => c.security_code.clone(),
        (ItemContent::Card(c), "pin") => c.pin.clone(),
        (ItemContent::Card(c), "cardholder" | "cardholder_name") => {
            c.cardholder_name.clone().map(secret_string)
        }
        (ItemContent::Card(c), "brand") => c.brand.clone().map(secret_string),
        (ItemContent::Identity(i), "username") => i.username.clone().map(secret_string),
        (ItemContent::Identity(i), "email") => i.email.clone().map(secret_string),
        (ItemContent::Identity(i), "phone") => i.phone.clone().map(secret_string),
        (ItemContent::Identity(i), "ssn") => i.ssn.clone(),
        (ItemContent::Identity(i), "passport" | "passport_number") => i.passport_number.clone(),
        (ItemContent::Identity(i), "license" | "license_number") => i.license_number.clone(),
        (ItemContent::SshKey(s), "private_key") => Some(s.private_key.clone()),
        (ItemContent::SshKey(s), "public_key") => Some(secret_string(s.public_key.clone())),
        (ItemContent::SshKey(s), "fingerprint") => Some(secret_string(s.fingerprint.clone())),
        (ItemContent::SshKey(s), "passphrase") => s.passphrase.clone(),
        (ItemContent::ApiCredential(a), "service") => a.service.clone().map(secret_string),
        (ItemContent::ApiCredential(a), "endpoint") => a.endpoint.clone().map(secret_string),
        (ItemContent::ApiCredential(a), "key_id") => a.key_id.clone().map(secret_string),
        (ItemContent::ApiCredential(a), "secret" | "token" | "password") => Some(a.secret.clone()),
        (ItemContent::ApiCredential(a), "secondary_secret") => a.secondary_secret.clone(),
        (ItemContent::Passkey(p), "rp_id") => Some(secret_string(p.passkey.rp_id.clone())),
        (ItemContent::Passkey(p), "user_name" | "username") => {
            p.passkey.user_name.clone().map(secret_string)
        }
        _ => None,
    };

    if let Some(found) = built_in {
        return Ok(found);
    }

    for cf in &item.payload.custom_fields {
        if cf.name.eq_ignore_ascii_case(field.trim()) {
            return match &cf.value {
                CustomFieldValue::Text(s) => Ok(secret_string(s.clone())),
                CustomFieldValue::Hidden(sec) => Ok(sec.clone()),
                CustomFieldValue::Boolean(b) => Ok(secret_string(b.to_string())),
                CustomFieldValue::Linked(target) => Ok(secret_string(format!("{target:?}"))),
            };
        }
    }

    Err(CliError::not_found(format!(
        "field '{field}' was not found on item '{}'",
        item.metadata.title
    )))
}

fn format_copy_notice(label: &str, report: &crate::clipboard::ClipboardCopyReport) -> String {
    let concealed = if report.concealed_hint_applied {
        "concealed"
    } else {
        "standard"
    };
    if report.detached_clear_scheduled {
        format!(
            "Copied {label} to clipboard ({concealed}); auto-clearing in {}s if unchanged.",
            report.clear_after_secs
        )
    } else {
        format!("Copied {label} to clipboard ({concealed}; auto-clear disabled).")
    }
}
