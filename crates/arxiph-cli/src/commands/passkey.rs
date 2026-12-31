// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx passkey <list|delete>` command for inspecting and removing stored WebAuthn passkeys (`§4.8`).
//!
//! Displays strictly non-secret passkey metadata (`item_id`, `rp_id`, `user_name`,
//! `credential_id_hex`, `sign_count`, `algorithm`) — private COSE keys and PRF seeds are never
//! printed or exported.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use arxiph_core::item::ItemContent;
use arxiph_store::{ArxiphVault, ItemFilter, VaultStore as _};
use clap::{Args, Subcommand};

use crate::commands::resolve_item_id;
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_ms, open_and_unlock_vault, prompt_confirm, resolve_vault_path, stdin_is_interactive,
    style_dim, style_heading,
};

/// Top-level arguments for `arx passkey <list|delete>`.
#[derive(Debug, Args)]
pub struct PasskeyArgs {
    #[command(subcommand)]
    pub command: PasskeyCommand,
}

/// Supported `arx passkey` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum PasskeyCommand {
    /// List stored WebAuthn passkeys (standalone passkey items and passkeys attached to logins).
    List {
        /// Optional Relying Party ID filter (e.g. `github.com`).
        #[arg(long = "rp-id")]
        rp_id: Option<String>,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Delete a stored passkey from a vault item (or trash a standalone passkey item).
    Delete {
        /// Owning vault item UUID or title.
        item: String,
        /// Hex-encoded credential ID (required when a Login item has multiple passkeys).
        #[arg(long = "credential-id")]
        credential_id: Option<String>,
        /// Confirm deletion without interactive prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Path to a local Arxiph vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx passkey <subcommand>`.
pub async fn run_passkey(args: PasskeyArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome =
        execute_passkey(&vault, args.command, now_unix_ms(), stdin_is_interactive()).await;
    vault.close().await;
    outcome
}

/// Testable core implementation of `arx passkey` against an already-open [`ArxiphVault`].
pub async fn execute_passkey(
    vault: &ArxiphVault,
    command: PasskeyCommand,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    match command {
        PasskeyCommand::List { rp_id, json, .. } => {
            let rp_filter = rp_id.as_deref().map(|s| s.trim().to_ascii_lowercase());
            let metas = vault.list_items(&ItemFilter::default()).await?;
            let mut rows = Vec::new();

            for meta in metas {
                let item = vault.get_item(meta.id).await?;
                match &item.payload.content {
                    ItemContent::Passkey(pk) => {
                        let stored = &pk.passkey;
                        if rp_filter
                            .as_deref()
                            .is_some_and(|rp| !stored.rp_id.eq_ignore_ascii_case(rp))
                        {
                            continue;
                        }
                        rows.push(serde_json::json!({
                            "item_id": meta.id,
                            "item_title": meta.title,
                            "kind": "standalone",
                            "rp_id": stored.rp_id,
                            "rp_name": stored.rp_name,
                            "user_name": stored.user_name,
                            "credential_id_hex": hex::encode(&stored.credential_id),
                            "sign_count": stored.sign_count,
                        }));
                    }
                    ItemContent::Login(login) => {
                        for stored in &login.passkeys {
                            if rp_filter
                                .as_deref()
                                .is_some_and(|rp| !stored.rp_id.eq_ignore_ascii_case(rp))
                            {
                                continue;
                            }
                            rows.push(serde_json::json!({
                                "item_id": meta.id,
                                "item_title": meta.title,
                                "kind": "attached_login",
                                "rp_id": stored.rp_id,
                                "rp_name": stored.rp_name,
                                "user_name": stored.user_name,
                                "credential_id_hex": hex::encode(&stored.credential_id),
                                "sign_count": stored.sign_count,
                            }));
                        }
                    }
                    _ => {}
                }
            }

            if json {
                let text = serde_json::to_string_pretty(&rows).map_err(|err| {
                    CliError::general(format!("failed serializing passkeys JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if rows.is_empty() {
                return Ok(CommandOutput::stdout("No stored passkeys found."));
            }

            let mut out = String::new();
            let _ = writeln!(
                out,
                "{}",
                style_heading(&format!(
                    "{:<36}  {:<24}  {:<24}  CREDENTIAL ID",
                    "ITEM ID", "RP ID", "USER"
                ))
            );
            for row in &rows {
                let cred = row["credential_id_hex"].as_str().unwrap_or("");
                let short_cred = &cred[..cred.len().min(16)];
                let _ = writeln!(
                    out,
                    "{:<36}  {:<24}  {:<24}  {}",
                    row["item_id"].as_str().unwrap_or(""),
                    row["rp_id"].as_str().unwrap_or(""),
                    row["user_name"].as_str().unwrap_or("-"),
                    style_dim(short_cred)
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        PasskeyCommand::Delete {
            item,
            credential_id,
            yes,
            json,
            ..
        } => {
            let item_id = resolve_item_id(vault, &item).await?;
            let mut full = vault.get_item(item_id).await?;

            if !yes {
                if allow_prompt && stdin_is_interactive() {
                    let ok = prompt_confirm(
                        &format!(
                            "Delete passkey from '{}' ({})? Make sure you have another way to sign in.",
                            full.metadata.title, item_id
                        ),
                        false,
                    )?;
                    if !ok {
                        return Err(CliError::usage("passkey deletion canceled by user"));
                    }
                } else {
                    return Err(CliError::usage(
                        "passkey deletion requires --yes in non-interactive mode",
                    ));
                }
            }

            match &mut full.payload.content {
                ItemContent::Passkey(pk) => {
                    if let Some(ref expected_hex) = credential_id {
                        let actual_hex = hex::encode(&pk.passkey.credential_id);
                        if !actual_hex.eq_ignore_ascii_case(expected_hex.trim()) {
                            return Err(CliError::not_found(format!(
                                "credential ID '{}' does not match standalone passkey item {}",
                                expected_hex.trim(),
                                item_id
                            )));
                        }
                    }
                    vault.trash_item(item_id, now_ms).await?;
                    if json {
                        let text = serde_json::to_string_pretty(&serde_json::json!({
                            "item_id": item_id,
                            "action": "trashed_standalone_passkey",
                        }))
                        .map_err(|err| {
                            CliError::general(format!(
                                "failed serializing passkey delete JSON: {err}"
                            ))
                        })?;
                        return Ok(CommandOutput::stdout(text));
                    }
                    Ok(CommandOutput::stdout(format!(
                        "Moved standalone passkey item '{}' ({item_id}) to Trash.",
                        full.metadata.title
                    )))
                }
                ItemContent::Login(login) => {
                    if login.passkeys.is_empty() {
                        return Err(CliError::not_found(format!(
                            "login '{}' ({item_id}) has no attached passkeys",
                            full.metadata.title
                        )));
                    }
                    let removed_hex = match credential_id.as_deref().map(str::trim) {
                        Some(target) if !target.is_empty() => {
                            let before = login.passkeys.len();
                            login.passkeys.retain(|pk| {
                                !hex::encode(&pk.credential_id).eq_ignore_ascii_case(target)
                            });
                            if login.passkeys.len() == before {
                                return Err(CliError::not_found(format!(
                                    "no passkey with credential ID '{target}' on item {item_id}"
                                )));
                            }
                            target.to_ascii_lowercase()
                        }
                        _ if login.passkeys.len() == 1 => {
                            let removed = login.passkeys.remove(0);
                            hex::encode(removed.credential_id)
                        }
                        _ => {
                            return Err(CliError::usage(
                                "item has multiple attached passkeys; pass --credential-id <HEX>",
                            ));
                        }
                    };
                    full.sync_metadata_from_payload();
                    vault.put_item(&full, now_ms).await?;
                    if json {
                        let text = serde_json::to_string_pretty(&serde_json::json!({
                            "item_id": item_id,
                            "removed_credential_id_hex": removed_hex,
                        }))
                        .map_err(|err| {
                            CliError::general(format!(
                                "failed serializing passkey delete JSON: {err}"
                            ))
                        })?;
                        return Ok(CommandOutput::stdout(text));
                    }
                    Ok(CommandOutput::stdout(format!(
                        "Removed passkey {removed_hex} from login '{}' ({item_id}).",
                        full.metadata.title
                    )))
                }
                _ => Err(CliError::usage(format!(
                    "item '{}' ({item_id}) is not a passkey or login item",
                    full.metadata.title
                ))),
            }
        }
    }
}

fn vault_path_of(cmd: &PasskeyCommand) -> Option<&Path> {
    match cmd {
        PasskeyCommand::List { vault, .. } | PasskeyCommand::Delete { vault, .. } => {
            vault.as_deref()
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        passkey: PasskeyArgs,
    }

    #[test]
    fn clap_parses_all_passkey_subcommands() {
        for argv in [
            vec!["arx", "list", "--rp-id", "github.com", "--json"],
            vec![
                "arx",
                "delete",
                "GitHub",
                "--credential-id",
                "deadbeef",
                "--yes",
            ],
        ] {
            TestCli::try_parse_from(argv).expect("parse passkey subcommand");
        }
    }
}
