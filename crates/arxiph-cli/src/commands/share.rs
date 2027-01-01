// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx share --to <@handle|@handle-agent|contact-ref> (--item|--shared-vault|--request-title)`
//! command wrapping `arxiph_store::contacts::ShareService` (§7, §8.1–§8.2, §11.6).

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::PathBuf;

use arxiph_core::item::{ItemContent, VaultItem};
use arxiph_crypto::secret::ExposeSecret as _;
use arxiph_store::contacts::directory::LookupCache;
use arxiph_store::contacts::share::apply_item_share_defaults;
use arxiph_store::contacts::{
    ContactsService, DeliveryState, ShareRecipient, ShareService, ShareSubject,
    ShareToContactRequest, configure_contacts,
};
use arxiph_store::requests::{CreateDataRequest, RequestFieldKindDto, RequestFieldSpec};
use arxiph_store::sends::{CreateSendRequest, SendKind};
use arxiph_store::shared::{SharedVaultManager, VaultRole};
use arxiph_store::{ArxiphVault, PrivateBaseProjectConfig, VaultStore as _};
use clap::Args;
use privatebase::{Expiry, LinkPassword};

use crate::commands::contacts::to_pretty_json;
use crate::commands::handle::cli_error_from_contacts;
use crate::commands::handle::default_contacts_setup;
use crate::commands::requests::parse_request_fields;
use crate::commands::resolve_item_id;
use crate::commands::shared::CliVaultRole;
use crate::exit::{CliError, CommandOutput};
use crate::session::{now_unix_ms, open_and_unlock_vault, resolve_vault_path};

/// Arguments for `arx share` (§11.6).
#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("subject")
        .required(true)
        .args(["item", "vault_share", "request_title"])
))]
pub struct ShareArgs {
    /// Recipient `@handle`, `@handle-agent`, or existing contact reference.
    #[arg(long)]
    pub to: String,
    /// Vault item ID or title to share as a one-time copy (Login, Secure Note, or API Credential).
    #[arg(long)]
    pub item: Option<String>,
    /// Shared Vault `share_id` to invite the recipient to.
    #[arg(long = "shared-vault")]
    pub vault_share: Option<String>,
    /// Role assigned when inviting to `--shared-vault` (`owner`, `admin`, `editor`, `viewer`).
    #[arg(long, value_enum, default_value_t = CliVaultRole::Editor)]
    pub role: CliVaultRole,
    /// Create and deliver a Data Request with this title.
    #[arg(long)]
    pub request_title: Option<String>,
    /// Prompt field for `--request-title` (`"Label"` or `"Label:secret"`, repeatable).
    #[arg(long = "field")]
    pub request_fields: Vec<String>,
    /// Optional short message included inside the end-to-end encrypted envelope.
    #[arg(long)]
    pub message: Option<String>,
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Execute `arx share`.
pub async fn run_share(args: ShareArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    if let Err(err) = configure_contacts(&vault, default_contacts_setup()) {
        vault.close().await;
        return Err(cli_error_from_contacts(err));
    }
    let result = execute_share(&vault, args, now_unix_ms()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx share` against an already-open [`ArxiphVault`].
pub async fn execute_share(
    vault: &ArxiphVault,
    args: ShareArgs,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    let subject_count = usize::from(args.item.is_some())
        + usize::from(args.vault_share.is_some())
        + usize::from(args.request_title.is_some());
    if subject_count != 1 {
        return Err(CliError::usage(
            "Specify exactly one of --item, --shared-vault, or --request-title.",
        ));
    }

    let to = args.to.trim();
    if to.is_empty() {
        return Err(CliError::usage("Enter a recipient handle or contact."));
    }

    let recipient = if to.starts_with('@') || arxiph_agent::is_agent_address(to) {
        ShareRecipient::Handle {
            input: to.to_owned(),
        }
    } else {
        let contact = ContactsService::new(vault)
            .resolve_ref(to)
            .map_err(cli_error_from_contacts)?;
        ShareRecipient::Contact {
            contact_id: contact.contact_id,
        }
    };

    let vd_configured = PrivateBaseProjectConfig::from_env()
        .virtual_device
        .is_some();

    let subject = if let Some(selector) = args.item {
        let item_id = resolve_item_id(vault, &selector).await?;
        let item = vault
            .get_item(item_id)
            .await
            .map_err(CliError::from_store)?;
        let req = build_item_send_request(&item, vd_configured)?;
        ShareSubject::NewSend {
            request: Box::new(req),
        }
    } else if let Some(share_id) = args.vault_share {
        let sid = share_id.trim();
        if sid.is_empty() {
            return Err(CliError::usage("--shared-vault must not be empty."));
        }
        let name = SharedVaultManager::new(vault)
            .summarize_shared_vault(sid, None)
            .map(|summary| summary.name)
            .unwrap_or_else(|_| sid.to_owned());
        let role: VaultRole = args.role.into();
        ShareSubject::SharedVault {
            share_id: sid.to_owned(),
            name,
            role,
        }
    } else if let Some(title) = args.request_title {
        let trimmed_title = title.trim();
        if trimmed_title.is_empty() {
            return Err(CliError::usage("--request-title must not be empty."));
        }
        let fields = parse_share_request_fields(&args.request_fields)?;
        let request = CreateDataRequest {
            title: trimmed_title.to_owned(),
            message: args.message.clone(),
            requester_label: None,
            fields,
            target_folder_id: None,
            expires: Expiry::Default,
            password_mode: LinkPassword::None,
            max_submissions: 1,
            auto_revoke_on_fulfilled: true,
            link_base: None,
        };
        ShareSubject::NewRequest {
            request: Box::new(request),
        }
    } else {
        return Err(CliError::usage(
            "Specify exactly one of --item, --shared-vault, or --request-title.",
        ));
    };

    let mut cache = LookupCache::default();
    let outcome = ShareService::new(vault)
        .share(
            ShareToContactRequest {
                recipient,
                subject,
                message: args.message,
            },
            &mut cache,
            now_ms,
        )
        .await
        .map_err(cli_error_from_contacts)?;

    if args.json {
        return to_pretty_json(&serde_json::json!({
            "delivery": outcome.delivery,
            "contact": outcome.contact,
        }));
    }

    let name = outcome.contact.display_name();
    let mut out = String::new();
    match outcome.delivery.state {
        DeliveryState::Sent => {
            let _ = writeln!(out, "Shared with {name}.");
            if !vd_configured {
                let _ = writeln!(
                    out,
                    "Note: {name} needs to open Arxiph within about an hour to receive this. \
                     Without a Virtual Device nothing is stored for them."
                );
            }
        }
        DeliveryState::QueuedUntilAccepted => {
            let _ = writeln!(
                out,
                "{name} hasn't accepted your request yet. It will be sent when they do."
            );
        }
    }
    if outcome.delivery.for_agent {
        let _ = writeln!(
            out,
            "This goes to {name} for approval before any of their agents can use it."
        );
    }
    let _ = write!(out, "Delivery ID: {}", outcome.delivery.id);
    Ok(CommandOutput::stdout(out))
}

fn base_item_send_request(item: &VaultItem, kind: SendKind) -> CreateSendRequest {
    CreateSendRequest {
        name: item.metadata.title.clone(),
        kind,
        source_item_id: Some(item.metadata.id),
        text: None,
        username: None,
        password: None,
        notes: None,
        file_name: None,
        file_mime: None,
        file_bytes: None,
        hide_sender: false,
        expires: Expiry::Default,
        password_mode: LinkPassword::None,
        max_opens: None,
        link_base: None,
        available_offline: false,
    }
}

fn build_item_send_request(
    item: &VaultItem,
    vd_configured: bool,
) -> Result<CreateSendRequest, CliError> {
    let mut req = match &item.payload.content {
        ItemContent::Login(login) => {
            let mut r = base_item_send_request(item, SendKind::Credential);
            r.username = login.username.clone();
            r.password = login.password.clone();
            r.notes = item.payload.notes.clone();
            r
        }
        ItemContent::ApiCredential(api) => {
            let mut r = base_item_send_request(item, SendKind::Credential);
            r.username = api.key_id.clone();
            r.password = Some(api.secret.clone());
            r.notes = item.payload.notes.clone();
            r
        }
        ItemContent::SecureNote(note) => {
            let mut r = base_item_send_request(item, SendKind::Text);
            r.text = if !note.body.expose_secret().is_empty() {
                Some(note.body.clone())
            } else {
                item.payload.notes.clone()
            };
            r
        }
        ItemContent::Card(_)
        | ItemContent::Identity(_)
        | ItemContent::SshKey(_)
        | ItemContent::Passkey(_) => {
            return Err(CliError::usage(
                "Only logins, notes and API credentials can be shared with contacts for now.",
            ));
        }
    };

    apply_item_share_defaults(&mut req, vd_configured);
    Ok(req)
}

fn parse_share_request_fields(raw_fields: &[String]) -> Result<Vec<RequestFieldSpec>, CliError> {
    if raw_fields.is_empty() {
        return Ok(vec![RequestFieldSpec {
            name: "secret".to_owned(),
            label: "Secret Value".to_owned(),
            kind: RequestFieldKindDto::Secret,
            required: true,
        }]);
    }

    let mut specs = Vec::with_capacity(raw_fields.len());
    let mut used_names = HashSet::with_capacity(raw_fields.len());
    for (idx, entry) in raw_fields.iter().enumerate() {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err(CliError::usage("--field must not be empty."));
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        let spec = match parts.as_slice() {
            [raw_label] => {
                let label = raw_label.trim();
                if label.is_empty() {
                    return Err(CliError::usage("--field label must not be empty."));
                }
                let name = unique_field_name(label, idx, &mut used_names);
                RequestFieldSpec {
                    name,
                    label: label.to_owned(),
                    kind: RequestFieldKindDto::Text,
                    required: true,
                }
            }
            [first, second] => {
                let first_trimmed = first.trim();
                let second_trimmed = second.trim();
                if first_trimmed.is_empty() || second_trimmed.is_empty() {
                    return Err(CliError::usage(
                        "Invalid --field specification; expected \"Label\" or \"Label:secret\".",
                    ));
                }
                if let Some(kind) = parse_field_kind(second_trimmed) {
                    let name = unique_field_name(first_trimmed, idx, &mut used_names);
                    RequestFieldSpec {
                        name,
                        label: first_trimmed.to_owned(),
                        kind,
                        required: true,
                    }
                } else {
                    let name = unique_field_name(first_trimmed, idx, &mut used_names);
                    RequestFieldSpec {
                        name,
                        label: second_trimmed.to_owned(),
                        kind: RequestFieldKindDto::Secret,
                        required: true,
                    }
                }
            }
            _ => {
                let mut parsed = parse_request_fields(&[trimmed.to_owned()])?;
                let mut spec = parsed.remove(0);
                spec.name = unique_field_name(&spec.name, idx, &mut used_names);
                spec
            }
        };
        specs.push(spec);
    }
    Ok(specs)
}

fn parse_field_kind(raw: &str) -> Option<RequestFieldKindDto> {
    match raw.to_ascii_lowercase().as_str() {
        "text" => Some(RequestFieldKindDto::Text),
        "secret" => Some(RequestFieldKindDto::Secret),
        "multiline" => Some(RequestFieldKindDto::Multiline),
        "file" => Some(RequestFieldKindDto::File),
        _ => None,
    }
}

fn unique_field_name(raw: &str, idx: usize, used: &mut HashSet<String>) -> String {
    let mut base = String::with_capacity(raw.len());
    let mut last_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
            last_underscore = false;
        } else if !last_underscore && !base.is_empty() {
            base.push('_');
            last_underscore = true;
        }
    }
    while base.ends_with('_') {
        base.pop();
    }
    if base.is_empty() {
        base = format!("field_{}", idx + 1);
    }
    if used.insert(base.clone()) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}_{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}
