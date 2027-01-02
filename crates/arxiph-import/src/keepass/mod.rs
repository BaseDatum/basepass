// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! KeePass `.kdb` / `.kdbx` (v3 and v4) importer and KDBX4 exporter.
//!
//! Built directly on `keepass 0.18.14` (`save_kdbx4`). All parsing and export happen strictly in
//! memory; decrypted bytes are never written to disk.
//!
//! # Approved Classical Exception
//! KeePass KDB/KDBX3/KDBX4 uses classical outer ciphers (AES-256-CBC, Twofish, ChaCha20), inner
//! stream ciphers (Salsa20, ChaCha20), and KDFs (AES-KDF, Argon2d, Argon2id) mandated by the
//! external KeePass file format specification for import/export interoperability.

mod guard;

use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::time::Duration;

use arxiph_core::ItemType;
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    ApiCredentialItem, CardItem, CustomField, CustomFieldValue, IdentityItem, ItemContent,
    ItemMetadata, ItemPayload, LinkedFieldTarget, LoginItem, LoginUri, NoteFormat, PasskeyItem,
    PasswordHistoryEntry, SecureNoteItem, SshKeyItem, SshKeyType, VaultItem,
};
use arxiph_core::passkey::StoredPasskey;
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::{ExposeSecret, SecretBytes, SecretString, secret_bytes, secret_string};
use keepass::DatabaseKey;
use keepass::config::KdfConfig;
use keepass::db::{Database, Entry, EntryRef, GroupRef, Times, Value, fields};
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use zeroize::Zeroize;

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{
    ImportFormat, ImportWarning, ImportedAttachment, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem,
};
use crate::util::{derive_item_id, infer_mime_type, parse_totp, sanitize_totp_label};

/// Maximum millisecond timestamp safe to add to Unix epoch in `chrono::NaiveDateTime` (year 9999).
const MAX_SAFE_TIMESTAMP_MS: u64 = 253_402_300_799_000;

/// Reserved Arxiph round-trip custom field keys written during KDBX4 export.
const BP_ITEM_TYPE: &str = "Arxiph:ItemType";
const BP_NOTE_FORMAT: &str = "Arxiph:NoteFormat";
const BP_EXTRA_NOTES: &str = "Arxiph:ExtraNotes";
const BP_FAVORITE: &str = "Arxiph:Favorite";
const BP_REPROMPT: &str = "Arxiph:Reprompt";
const BP_PASSKEYS: &str = "Arxiph:Passkeys";
const BP_PASSKEY_STANDALONE: &str = "Arxiph:Passkey";
const BP_URI_PREFIX: &str = "Arxiph:Uri:";
const BP_URI_MODE_PREFIX: &str = "Arxiph:UriMode:";
const BP_FIELD_BOOL_PREFIX: &str = "Arxiph:FieldBool:";
const BP_FIELD_LINKED_PREFIX: &str = "Arxiph:FieldLinked:";

/// Import a KeePass `.kdb`, `.kdbx` v3, or `.kdbx` v4 database from raw in-memory bytes.
///
/// Preserves folder hierarchy, standard and custom fields (including protected/hidden fields),
/// TOTP configurations (`otp`, KeePass 2.x `TimeOtp-*`, TrayTOTP/KP2A `TOTP Seed`/`TOTP Settings`),
/// additional URLs, entry password history, tags, timestamps, and binary attachments.
pub fn import_kdbx(
    bytes: &[u8],
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_keepass_kdbx_with_limits(
        bytes,
        password,
        keyfile,
        vault_id,
        now_ms,
        ImportLimits::default(),
    )
}

/// Internal KeePass KDB/KDBX importer parameterized by [`ImportLimits`] for deterministic
/// resource-cap enforcement and fast unit testing.
pub(crate) fn parse_keepass_kdbx_with_limits(
    bytes: &[u8],
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    if bytes.is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::KeePassKdbx,
            detail: "KeePass database input is empty".to_owned(),
        });
    }

    limits.check_input_len(bytes.len(), ImportFormat::KeePassKdbx)?;

    if password.is_none() && keyfile.is_none() {
        return Err(ImportError::PasswordRequired {
            format: ImportFormat::KeePassKdbx,
        });
    }

    // Enforce outer header limits, KDF ceilings, and bounded GZip decompression BEFORE
    // delegating to `keepass::Database::parse` (remediates FUZZ-02).
    guard::prevalidate_keepass(bytes, password, keyfile, &limits)?;

    let mut key = DatabaseKey::new();
    if let Some(pw) = password {
        key = key.with_password(pw.expose_secret());
    }
    if let Some(kf) = keyfile {
        let mut cursor = Cursor::new(kf.expose_secret());
        key = key
            .with_keyfile(&mut cursor)
            .map_err(|err| ImportError::MalformedInput {
                format: ImportFormat::KeePassKdbx,
                detail: format!("failed to read KeePass keyfile: {err}"),
            })?;
    }

    let db = Database::parse(bytes, key).map_err(map_open_error)?;

    let recycle_bin_uuid = if db.meta.recyclebin_enabled == Some(true) {
        db.meta.recyclebin_uuid
    } else {
        None
    };

    let mut ctx = ImportContext {
        vault_id,
        now_ms,
        limits,
        recycle_bin_uuid,
        folders: Vec::new(),
        items: Vec::new(),
        skipped: Vec::new(),
        warnings: Vec::new(),
        group_count: 0,
        entry_counter: 0,
        total_attachment_bytes: 0,
    };

    let root = db.root();
    walk_group(&root, None, true, 0, &mut ctx)?;

    Ok(ImportedVaultBundle {
        format: ImportFormat::KeePassKdbx,
        folders: ctx.folders,
        collections: Vec::new(),
        items: ctx.items,
        skipped: ctx.skipped,
        warnings: ctx.warnings,
    })
}

/// Export Arxiph [`VaultItem`] records and their attachments to a KDBX 4.1 encrypted byte buffer.
///
/// Uses `keepass 0.18.14` (`save_kdbx4`) with Argon2id KDF parameters compliant with
/// [`crate::limits::MAX_KDBX_ARGON2_ITERATIONS`] and stores all secret fields using KeePass's
/// protected inner stream (`Value::Protected`). Non-login item types and Arxiph metadata
/// (favorite, reprompt, URI match modes, boolean/linked custom fields, stored passkeys) are
/// encoded cleanly so re-importing via [`import_kdbx`] round-trips without field loss.
pub fn export_kdbx(
    items: &[VaultItem],
    attachments: &HashMap<ItemId, Vec<ImportedAttachment>>,
    password: &SecretString,
    now_ms: u64,
) -> Result<SecretBytes, ImportError> {
    if password.expose_secret().is_empty() {
        return Err(ImportError::PasswordRequired {
            format: ImportFormat::KeePassKdbx,
        });
    }

    let mut db = Database::new();
    // Override keepass-rs's default 50-iteration 1 MiB Argon2d config with stronger, compliant
    // Argon2id parameters (16 MiB, 4 iterations <= MAX_KDBX_ARGON2_ITERATIONS, 4 lanes).
    if let KdfConfig::Argon2 { version, .. } = db.config.kdf_config {
        db.config.kdf_config = KdfConfig::Argon2id {
            iterations: 4,
            memory: 16 * 1024 * 1024,
            parallelism: 4,
            version,
        };
    }
    db.meta.database_name = Some("Arxiph Export".to_owned());
    db.meta.generator = Some("Arxiph".to_owned());
    db.root_mut().name = "Arxiph".to_owned();

    for item in items {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();

        entry.set_unprotected(fields::TITLE, item.metadata.title.clone());
        entry.tags = item.metadata.tags.clone();

        if item.metadata.favorite {
            entry.set_unprotected(BP_FAVORITE, "true");
        }
        if item.metadata.reprompt {
            entry.set_unprotected(BP_REPROMPT, "true");
        }

        let created_ms = if item.metadata.created_at_ms > 0 {
            item.metadata.created_at_ms
        } else {
            now_ms
        };
        let updated_ms = if item.metadata.updated_at_ms > 0 {
            item.metadata.updated_at_ms
        } else {
            now_ms
        };
        set_entry_times(&mut entry.times, created_ms, updated_ms);

        if let Some(notes) = &item.payload.notes
            && !notes.expose_secret().is_empty()
        {
            match &item.payload.content {
                ItemContent::SecureNote(_) => {
                    entry.set_protected(BP_EXTRA_NOTES, notes.expose_secret().to_owned());
                }
                _ => {
                    entry.set_protected(fields::NOTES, notes.expose_secret().to_owned());
                }
            }
        }

        match &item.payload.content {
            ItemContent::Login(login) => {
                export_login_fields(&mut entry, login)?;
            }
            ItemContent::SecureNote(note) => {
                entry.set_unprotected(BP_ITEM_TYPE, "secure_note");
                let fmt_str = match note.format {
                    NoteFormat::PlainText => "plain_text",
                    NoteFormat::Markdown => "markdown",
                };
                entry.set_unprotected(BP_NOTE_FORMAT, fmt_str);
                entry.set_protected(fields::NOTES, note.body.expose_secret().to_owned());
            }
            ItemContent::Card(card) => {
                entry.set_unprotected(BP_ITEM_TYPE, "card");
                if let Some(name) = &card.cardholder_name {
                    entry.set_unprotected("Cardholder Name", name.clone());
                }
                if let Some(brand) = &card.brand {
                    entry.set_unprotected("Card Brand", brand.clone());
                }
                if let Some(number) = &card.number {
                    entry.set_protected("Card Number", number.expose_secret().to_owned());
                }
                if let Some(last_four) = &card.last_four {
                    entry.set_unprotected("Card Last Four", last_four.clone());
                }
                if let Some(month) = card.exp_month {
                    entry.set_unprotected("Expiry Month", month.to_string());
                }
                if let Some(year) = card.exp_year {
                    entry.set_unprotected("Expiry Year", year.to_string());
                }
                if let Some(cvv) = &card.security_code {
                    entry.set_protected("Security Code", cvv.expose_secret().to_owned());
                }
                if let Some(pin) = &card.pin {
                    entry.set_protected("PIN", pin.expose_secret().to_owned());
                }
                if let Some(addr) = &card.billing_address {
                    entry.set_unprotected("Billing Address", addr.clone());
                }
            }
            ItemContent::Identity(id) => {
                entry.set_unprotected(BP_ITEM_TYPE, "identity");
                set_opt_unprotected(&mut entry, "Identity Title", &id.title);
                set_opt_unprotected(&mut entry, "First Name", &id.first_name);
                set_opt_unprotected(&mut entry, "Middle Name", &id.middle_name);
                set_opt_unprotected(&mut entry, "Last Name", &id.last_name);
                set_opt_unprotected(&mut entry, "Company", &id.company);
                set_opt_unprotected(&mut entry, fields::USERNAME, &id.username);
                set_opt_unprotected(&mut entry, "Email", &id.email);
                set_opt_unprotected(&mut entry, "Phone", &id.phone);
                set_opt_unprotected(&mut entry, "Address 1", &id.address1);
                set_opt_unprotected(&mut entry, "Address 2", &id.address2);
                set_opt_unprotected(&mut entry, "Address 3", &id.address3);
                set_opt_unprotected(&mut entry, "City", &id.city);
                set_opt_unprotected(&mut entry, "State", &id.state);
                set_opt_unprotected(&mut entry, "Postal Code", &id.postal_code);
                set_opt_unprotected(&mut entry, "Country", &id.country);
                set_opt_protected(&mut entry, "SSN", &id.ssn);
                set_opt_protected(&mut entry, "Passport Number", &id.passport_number);
                set_opt_protected(&mut entry, "License Number", &id.license_number);
                set_opt_unprotected(&mut entry, "Birth Date", &id.birth_date);
            }
            ItemContent::SshKey(ssh) => {
                entry.set_unprotected(BP_ITEM_TYPE, "ssh_key");
                entry.set_protected("Private Key", ssh.private_key.expose_secret().to_owned());
                entry.set_unprotected("Public Key", ssh.public_key.clone());
                entry.set_unprotected("Fingerprint", ssh.fingerprint.clone());
                if let Some(kt) = &ssh.key_type
                    && let Ok(encoded) = serde_json::to_string(kt)
                {
                    entry.set_unprotected("Key Type", encoded);
                }
                set_opt_protected(&mut entry, "Passphrase", &ssh.passphrase);
                set_opt_unprotected(&mut entry, "Comment", &ssh.comment);
            }
            ItemContent::ApiCredential(api) => {
                entry.set_unprotected(BP_ITEM_TYPE, "api_credential");
                set_opt_unprotected(&mut entry, "Service", &api.service);
                set_opt_unprotected(&mut entry, "Endpoint", &api.endpoint);
                set_opt_unprotected(&mut entry, "Key ID", &api.key_id);
                entry.set_protected(fields::PASSWORD, api.secret.expose_secret().to_owned());
                set_opt_protected(&mut entry, "Secondary Secret", &api.secondary_secret);
                if !api.scopes.is_empty()
                    && let Ok(encoded) = serde_json::to_string(&api.scopes)
                {
                    entry.set_unprotected("Scopes", encoded);
                }
                if let Some(exp) = api.expires_at_ms {
                    entry.set_unprotected("Expires At", exp.to_string());
                }
                export_uris(&mut entry, &api.uris);
            }
            ItemContent::Passkey(pk) => {
                entry.set_unprotected(BP_ITEM_TYPE, "passkey");
                entry.set_unprotected(fields::URL, format!("https://{}", pk.passkey.rp_id));
                if let Some(user) = &pk.passkey.user_name {
                    entry.set_unprotected(fields::USERNAME, user.clone());
                }
                export_uris(&mut entry, &pk.uris);
                let mut json_str = serde_json::to_string(&pk.passkey).map_err(|err| {
                    ImportError::MalformedInput {
                        format: ImportFormat::KeePassKdbx,
                        detail: format!("failed to encode passkey for KDBX export: {err}"),
                    }
                })?;
                entry.set_protected(BP_PASSKEY_STANDALONE, json_str.clone());
                json_str.zeroize();
            }
        }

        // Custom fields
        for cf in &item.payload.custom_fields {
            match &cf.value {
                CustomFieldValue::Text(val) => {
                    entry.set_unprotected(cf.name.clone(), val.clone());
                }
                CustomFieldValue::Hidden(secret) => {
                    entry.set_protected(cf.name.clone(), secret.expose_secret().to_owned());
                }
                CustomFieldValue::Boolean(flag) => {
                    entry.set_unprotected(
                        format!("{BP_FIELD_BOOL_PREFIX}{}", cf.name),
                        if *flag { "true" } else { "false" },
                    );
                }
                CustomFieldValue::Linked(target) => {
                    if let Ok(encoded) = serde_json::to_string(target) {
                        entry.set_unprotected(
                            format!("{BP_FIELD_LINKED_PREFIX}{}", cf.name),
                            encoded,
                        );
                    }
                }
            }
        }

        // Binary attachments (stored protected inside KDBX4 inner header)
        if let Some(item_atts) = attachments.get(&item.metadata.id) {
            for att in item_atts {
                entry.add_attachment(
                    att.file_name.clone(),
                    Value::protected(att.bytes.expose_secret().to_vec()),
                );
            }
        }
    }

    let mut out = Vec::new();
    let save_key = DatabaseKey::new().with_password(password.expose_secret());
    if let Err(err) = db.save(&mut out, save_key) {
        out.zeroize();
        return Err(ImportError::MalformedInput {
            format: ImportFormat::KeePassKdbx,
            detail: format!("failed to write KDBX4 database: {err}"),
        });
    }

    Ok(secret_bytes(out))
}

fn export_login_fields(
    entry: &mut keepass::db::EntryMut<'_>,
    login: &LoginItem,
) -> Result<(), ImportError> {
    if let Some(user) = &login.username {
        entry.set_unprotected(fields::USERNAME, user.clone());
    }
    if let Some(pw) = &login.password {
        entry.set_protected(fields::PASSWORD, pw.expose_secret().to_owned());
    }
    export_uris(entry, &login.uris);
    if let Some(totp) = &login.totp {
        let uri = totp.to_otpauth_uri();
        entry.set_protected(fields::OTP, uri.expose_secret().to_owned());
    }
    if !login.passkeys.is_empty() {
        let mut encoded =
            serde_json::to_string(&login.passkeys).map_err(|err| ImportError::MalformedInput {
                format: ImportFormat::KeePassKdbx,
                detail: format!("failed to encode login passkeys for KDBX export: {err}"),
            })?;
        entry.set_protected(BP_PASSKEYS, encoded.clone());
        encoded.zeroize();
    }

    // Store password history as real KeePass History entries (oldest-first inserted so newest is at index 0)
    if !login.password_history.is_empty() {
        let base_snapshot: Entry = (**entry).clone();
        let history = entry.history.get_or_insert_default();
        for hist_pw in login.password_history.iter().rev() {
            let mut snapshot = base_snapshot.clone();
            snapshot.set_protected(
                fields::PASSWORD,
                hist_pw.password.expose_secret().to_owned(),
            );
            set_modification_time(&mut snapshot.times, hist_pw.last_used_at_ms);
            history.add_entry(snapshot);
        }
    }

    Ok(())
}

fn export_uris(entry: &mut keepass::db::EntryMut<'_>, uris: &[LoginUri]) {
    for (idx, login_uri) in uris.iter().enumerate() {
        if idx == 0 {
            entry.set_unprotected(fields::URL, login_uri.uri.clone());
        } else {
            entry.set_unprotected(format!("{BP_URI_PREFIX}{idx}"), login_uri.uri.clone());
        }
        if let Some(mode) = login_uri.match_mode
            && let Ok(mode_str) = serde_json::to_string(&mode)
        {
            entry.set_unprotected(format!("{BP_URI_MODE_PREFIX}{idx}"), mode_str);
        }
    }
}

fn set_opt_unprotected(entry: &mut keepass::db::EntryMut<'_>, key: &str, value: &Option<String>) {
    if let Some(v) = value {
        entry.set_unprotected(key, v.clone());
    }
}

fn set_opt_protected(
    entry: &mut keepass::db::EntryMut<'_>,
    key: &str,
    value: &Option<SecretString>,
) {
    if let Some(v) = value {
        entry.set_protected(key, v.expose_secret().to_owned());
    }
}

struct ImportContext {
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
    recycle_bin_uuid: Option<uuid::Uuid>,
    folders: Vec<ImportedFolder>,
    items: Vec<ImportedItem>,
    skipped: Vec<SkippedItem>,
    warnings: Vec<ImportWarning>,
    group_count: usize,
    entry_counter: usize,
    total_attachment_bytes: usize,
}

fn walk_group(
    group: &GroupRef<'_>,
    parent_folder_name: Option<&str>,
    is_root: bool,
    depth: usize,
    ctx: &mut ImportContext,
) -> Result<(), ImportError> {
    ctx.limits
        .check_group_depth(depth, ImportFormat::KeePassKdbx)?;

    if !is_root {
        ctx.group_count = ctx.group_count.saturating_add(1);
        ctx.limits
            .check_group_count(ctx.group_count, ImportFormat::KeePassKdbx)?;
    }

    if let Some(bin_uuid) = ctx.recycle_bin_uuid
        && group.id().uuid() == bin_uuid
    {
        for entry in group.entries() {
            let idx = ctx.entry_counter;
            ctx.entry_counter = ctx.entry_counter.saturating_add(1);
            ctx.limits
                .check_entry_count(ctx.entry_counter, ImportFormat::KeePassKdbx)?;
            ctx.skipped.push(SkippedItem {
                index: idx,
                source_id: Some(entry.id().to_string()),
                title: entry.get_title().map(str::to_owned),
                reason: "entry is in KeePass Recycle Bin".to_owned(),
            });
        }
        return Ok(());
    }

    let current_folder_name: Option<String> = if is_root {
        None
    } else {
        let trimmed = group.name.trim();
        if trimmed.is_empty() {
            parent_folder_name.map(str::to_owned)
        } else {
            let full_path = match parent_folder_name {
                Some(parent) => format!("{parent}/{trimmed}"),
                None => trimmed.to_owned(),
            };
            ctx.folders.push(ImportedFolder {
                source_id: Some(group.id().to_string()),
                name: full_path.clone(),
                parent_name: parent_folder_name.map(str::to_owned),
            });
            Some(full_path)
        }
    };

    for entry in group.entries() {
        let idx = ctx.entry_counter;
        ctx.entry_counter = ctx.entry_counter.saturating_add(1);
        ctx.limits
            .check_entry_count(ctx.entry_counter, ImportFormat::KeePassKdbx)?;
        import_entry(&entry, idx, current_folder_name.as_deref(), ctx)?;
    }

    for child in group.groups() {
        walk_group(
            &child,
            current_folder_name.as_deref(),
            false,
            depth + 1,
            ctx,
        )?;
    }

    Ok(())
}

fn import_entry(
    entry: &EntryRef<'_>,
    index: usize,
    folder_name: Option<&str>,
    ctx: &mut ImportContext,
) -> Result<(), ImportError> {
    let source_id = entry.id().to_string();
    let raw_title = entry.get_title().unwrap_or("").trim();
    let item_type_hint = entry.get(BP_ITEM_TYPE);

    // Collect binary attachments with per-attachment and cumulative memory caps
    let mut attachments = Vec::new();
    for (att_name, att_ref) in entry.attachments_named() {
        let raw_bytes = att_ref.data.get();
        ctx.limits.track_attachment(
            &mut ctx.total_attachment_bytes,
            raw_bytes.len(),
            ImportFormat::KeePassKdbx,
        )?;
        let file_name = if att_name.trim().is_empty() {
            format!("attachment-{}.bin", att_ref.id().id())
        } else {
            att_name.to_owned()
        };
        attachments.push(ImportedAttachment {
            mime_type: infer_mime_type(&file_name).map(str::to_owned),
            file_name,
            bytes: secret_bytes(raw_bytes.clone()),
        });
    }

    let (content, item_type, consumed_keys, notes_override) = match item_type_hint {
        Some("secure_note") => import_secure_note(entry),
        Some("card") => import_card(entry, &mut ctx.warnings),
        Some("identity") => import_identity(entry),
        Some("ssh_key") => import_ssh_key(entry),
        Some("api_credential") => import_api_credential(entry),
        Some("passkey") => import_standalone_passkey(entry, ctx.now_ms, &mut ctx.warnings)?,
        _ => {
            // Heuristic: if no username, password, URL, TOTP, or history, and notes exist -> SecureNote
            let has_login_fields = entry.get_username().is_some_and(|s| !s.is_empty())
                || entry.get_password().is_some_and(|s| !s.is_empty())
                || entry.get_url().is_some_and(|s| !s.is_empty())
                || entry.override_url.as_deref().is_some_and(|s| !s.is_empty())
                || has_any_totp_field(entry)
                || entry
                    .history
                    .as_ref()
                    .is_some_and(|h| !h.get_entries().is_empty());
            let has_notes = entry.get(fields::NOTES).is_some_and(|s| !s.is_empty());

            if !has_login_fields && has_notes {
                import_secure_note(entry)
            } else {
                import_login(entry, ctx.now_ms, &mut ctx.warnings)
            }
        }
    };

    let default_title = match item_type {
        ItemType::Login => "Untitled Login",
        ItemType::SecureNote => "Untitled Note",
        ItemType::Card => "Untitled Card",
        ItemType::Identity => "Untitled Identity",
        ItemType::SshKey => "Untitled SSH Key",
        ItemType::ApiCredential => "Untitled API Credential",
        ItemType::Passkey => "Untitled Passkey",
    };
    let title = if raw_title.is_empty() {
        default_title.to_owned()
    } else {
        raw_title.to_owned()
    };

    let notes = notes_override.or_else(|| {
        entry
            .get(fields::NOTES)
            .filter(|s| !s.is_empty())
            .map(|s| secret_string(s.to_owned()))
    });

    let custom_fields = extract_custom_fields(entry, &consumed_keys);

    let mut payload = ItemPayload::new(content);
    payload.notes = notes;
    payload.custom_fields = custom_fields;

    let created_at_ms = times_creation_ms(&entry.times).unwrap_or(ctx.now_ms);
    let updated_at_ms = times_modification_ms(&entry.times).unwrap_or(created_at_ms);

    let item_id = derive_item_id(ctx.vault_id, "keepass", index, &source_id, ctx.now_ms);
    let mut meta = ItemMetadata::new(item_id, ctx.vault_id, item_type, title, created_at_ms);
    meta.updated_at_ms = updated_at_ms;
    meta.tags = entry.tags.clone();
    meta.favorite = entry
        .get(BP_FAVORITE)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    meta.reprompt = entry
        .get(BP_REPROMPT)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    let mut item = VaultItem::new(meta, payload).map_err(|err| ImportError::MalformedInput {
        format: ImportFormat::KeePassKdbx,
        detail: format!("invalid KeePass entry {source_id}: {err}"),
    })?;
    item.sync_metadata_from_payload();

    ctx.items.push(ImportedItem {
        item,
        folder_name: folder_name.map(str::to_owned),
        collection_names: Vec::new(),
        attachments,
    });

    Ok(())
}

fn import_login(
    entry: &EntryRef<'_>,
    now_ms: u64,
    warnings: &mut Vec<ImportWarning>,
) -> (ItemContent, ItemType, HashSet<String>, Option<SecretString>) {
    let mut consumed = base_consumed_keys();
    let username = entry
        .get_username()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let password = entry
        .get_password()
        .filter(|s| !s.is_empty())
        .map(|s| secret_string(s.to_owned()));

    let uris = collect_uris(entry, &mut consumed);
    let totp = extract_totp(entry, &mut consumed, warnings);

    // Password history from KeePass Entry::history
    let mut password_history = Vec::new();
    if let Some(history) = &entry.history {
        for hist in history.get_entries() {
            if let Some(old_pw) = hist.get_password().filter(|s| !s.is_empty()) {
                let ts_ms = times_modification_ms(&hist.times).unwrap_or(now_ms);
                let is_dup = password_history
                    .iter()
                    .any(|existing: &PasswordHistoryEntry| {
                        existing.password.expose_secret() == old_pw
                            && existing.last_used_at_ms == ts_ms
                    });
                if !is_dup {
                    password_history.push(PasswordHistoryEntry::new(
                        secret_string(old_pw.to_owned()),
                        ts_ms,
                    ));
                }
            }
        }
    }

    // Stored passkeys round-tripped via Arxiph:Passkeys
    let mut passkeys = Vec::new();
    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
    if let Some(raw_pks) = entry.get(BP_PASSKEYS) {
        consumed.insert(BP_PASSKEYS.to_owned());
        match serde_json::from_str::<Vec<StoredPasskey>>(raw_pks) {
            Ok(decoded) => {
                for mut pk in decoded {
                    pk.created_at_ms = pk.created_at_ms.clamp(0, now_i64);
                    if pk.sign_count == u32::MAX {
                        warnings.push(ImportWarning {
                            code: "keepass_invalid_passkey_field".to_owned(),
                            message: "Skipped KeePass passkey with exhausted sign_count (u32::MAX)"
                                .to_owned(),
                        });
                        continue;
                    }
                    if let Err(err) = pk.validate() {
                        warnings.push(ImportWarning {
                            code: "keepass_invalid_passkey_field".to_owned(),
                            message: format!("Skipped invalid KeePass passkey: {err}"),
                        });
                        continue;
                    }
                    passkeys.push(pk);
                }
            }
            Err(_) => warnings.push(ImportWarning {
                code: "keepass_invalid_passkey_field".to_owned(),
                message: "Could not decode Arxiph:Passkeys field on KeePass entry".to_owned(),
            }),
        }
    }

    let login = LoginItem {
        username,
        password,
        uris,
        totp,
        passkeys,
        password_history,
    };
    (
        ItemContent::Login(Box::new(login)),
        ItemType::Login,
        consumed,
        None,
    )
}

fn import_secure_note(
    entry: &EntryRef<'_>,
) -> (ItemContent, ItemType, HashSet<String>, Option<SecretString>) {
    let mut consumed = base_consumed_keys();
    consumed.insert(BP_NOTE_FORMAT.to_owned());
    consumed.insert(BP_EXTRA_NOTES.to_owned());

    let format = match entry.get(BP_NOTE_FORMAT) {
        Some("plain_text") => NoteFormat::PlainText,
        _ => NoteFormat::Markdown,
    };
    let body = secret_string(entry.get(fields::NOTES).unwrap_or("").to_owned());
    let extra_notes = entry
        .get(BP_EXTRA_NOTES)
        .filter(|s| !s.is_empty())
        .map(|s| secret_string(s.to_owned()));

    let note = SecureNoteItem { body, format };
    (
        ItemContent::SecureNote(note),
        ItemType::SecureNote,
        consumed,
        extra_notes,
    )
}

fn import_card(
    entry: &EntryRef<'_>,
    warnings: &mut Vec<ImportWarning>,
) -> (ItemContent, ItemType, HashSet<String>, Option<SecretString>) {
    let mut consumed = base_consumed_keys();
    for k in [
        "Cardholder Name",
        "Card Brand",
        "Card Number",
        "Card Last Four",
        "Expiry Month",
        "Expiry Year",
        "Security Code",
        "PIN",
        "Billing Address",
    ] {
        consumed.insert(k.to_owned());
    }

    let exp_month = entry
        .get("Expiry Month")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .and_then(|m| {
            if (1..=12).contains(&m) {
                Some(m)
            } else {
                warnings.push(ImportWarning {
                    code: "keepass_invalid_card_month".to_owned(),
                    message: format!("Ignored out-of-range card expiry month {m}"),
                });
                None
            }
        });
    let exp_year = entry
        .get("Expiry Year")
        .and_then(|s| s.trim().parse::<u16>().ok());

    let card = CardItem {
        cardholder_name: entry.get("Cardholder Name").map(str::to_owned),
        brand: entry.get("Card Brand").map(str::to_owned),
        number: entry
            .get("Card Number")
            .map(|s| secret_string(s.to_owned())),
        last_four: entry.get("Card Last Four").map(str::to_owned),
        exp_month,
        exp_year,
        security_code: entry
            .get("Security Code")
            .map(|s| secret_string(s.to_owned())),
        pin: entry.get("PIN").map(|s| secret_string(s.to_owned())),
        billing_address: entry.get("Billing Address").map(str::to_owned),
    };
    (
        ItemContent::Card(Box::new(card)),
        ItemType::Card,
        consumed,
        None,
    )
}

fn import_identity(
    entry: &EntryRef<'_>,
) -> (ItemContent, ItemType, HashSet<String>, Option<SecretString>) {
    let mut consumed = base_consumed_keys();
    for k in [
        "Identity Title",
        "First Name",
        "Middle Name",
        "Last Name",
        "Company",
        "Email",
        "Phone",
        "Address 1",
        "Address 2",
        "Address 3",
        "City",
        "State",
        "Postal Code",
        "Country",
        "SSN",
        "Passport Number",
        "License Number",
        "Birth Date",
    ] {
        consumed.insert(k.to_owned());
    }

    let id = IdentityItem {
        title: entry.get("Identity Title").map(str::to_owned),
        first_name: entry.get("First Name").map(str::to_owned),
        middle_name: entry.get("Middle Name").map(str::to_owned),
        last_name: entry.get("Last Name").map(str::to_owned),
        company: entry.get("Company").map(str::to_owned),
        username: entry.get_username().map(str::to_owned),
        email: entry.get("Email").map(str::to_owned),
        phone: entry.get("Phone").map(str::to_owned),
        address1: entry.get("Address 1").map(str::to_owned),
        address2: entry.get("Address 2").map(str::to_owned),
        address3: entry.get("Address 3").map(str::to_owned),
        city: entry.get("City").map(str::to_owned),
        state: entry.get("State").map(str::to_owned),
        postal_code: entry.get("Postal Code").map(str::to_owned),
        country: entry.get("Country").map(str::to_owned),
        ssn: entry.get("SSN").map(|s| secret_string(s.to_owned())),
        passport_number: entry
            .get("Passport Number")
            .map(|s| secret_string(s.to_owned())),
        license_number: entry
            .get("License Number")
            .map(|s| secret_string(s.to_owned())),
        birth_date: entry.get("Birth Date").map(str::to_owned),
    };
    (
        ItemContent::Identity(Box::new(id)),
        ItemType::Identity,
        consumed,
        None,
    )
}

fn import_ssh_key(
    entry: &EntryRef<'_>,
) -> (ItemContent, ItemType, HashSet<String>, Option<SecretString>) {
    let mut consumed = base_consumed_keys();
    for k in [
        "Private Key",
        "Public Key",
        "Fingerprint",
        "Key Type",
        "Passphrase",
        "Comment",
    ] {
        consumed.insert(k.to_owned());
    }

    let key_type = entry
        .get("Key Type")
        .and_then(|s| serde_json::from_str::<SshKeyType>(s).ok());
    let ssh = SshKeyItem {
        private_key: secret_string(entry.get("Private Key").unwrap_or("").to_owned()),
        public_key: entry.get("Public Key").unwrap_or("").to_owned(),
        fingerprint: entry.get("Fingerprint").unwrap_or("").to_owned(),
        key_type,
        passphrase: entry.get("Passphrase").map(|s| secret_string(s.to_owned())),
        comment: entry.get("Comment").map(str::to_owned),
    };
    (ItemContent::SshKey(ssh), ItemType::SshKey, consumed, None)
}

fn import_api_credential(
    entry: &EntryRef<'_>,
) -> (ItemContent, ItemType, HashSet<String>, Option<SecretString>) {
    let mut consumed = base_consumed_keys();
    for k in [
        "Service",
        "Endpoint",
        "Key ID",
        "Secondary Secret",
        "Scopes",
        "Expires At",
    ] {
        consumed.insert(k.to_owned());
    }

    let scopes = entry
        .get("Scopes")
        .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
        .unwrap_or_default();
    let expires_at_ms = entry.get("Expires At").and_then(|s| s.parse::<u64>().ok());
    let uris = collect_uris(entry, &mut consumed);

    let api = ApiCredentialItem {
        service: entry.get("Service").map(str::to_owned),
        endpoint: entry.get("Endpoint").map(str::to_owned),
        key_id: entry.get("Key ID").map(str::to_owned),
        secret: secret_string(entry.get_password().unwrap_or("").to_owned()),
        secondary_secret: entry
            .get("Secondary Secret")
            .map(|s| secret_string(s.to_owned())),
        scopes,
        expires_at_ms,
        uris,
    };
    (
        ItemContent::ApiCredential(api),
        ItemType::ApiCredential,
        consumed,
        None,
    )
}

fn import_standalone_passkey(
    entry: &EntryRef<'_>,
    now_ms: u64,
    warnings: &mut Vec<ImportWarning>,
) -> Result<(ItemContent, ItemType, HashSet<String>, Option<SecretString>), ImportError> {
    let mut consumed = base_consumed_keys();
    consumed.insert(BP_PASSKEY_STANDALONE.to_owned());
    let uris = collect_uris(entry, &mut consumed);

    let Some(raw) = entry.get(BP_PASSKEY_STANDALONE) else {
        warnings.push(ImportWarning {
            code: "keepass_missing_passkey_payload".to_owned(),
            message: "KeePass entry marked as Arxiph passkey was missing payload".to_owned(),
        });
        return Ok(import_secure_note(entry));
    };

    let mut passkey: StoredPasskey =
        serde_json::from_str(raw).map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::KeePassKdbx,
            detail: format!("invalid Arxiph:Passkey payload: {err}"),
        })?;
    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
    passkey.created_at_ms = passkey.created_at_ms.clamp(0, now_i64);
    if passkey.sign_count == u32::MAX {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::KeePassKdbx,
            detail: "Arxiph:Passkey has exhausted sign_count (u32::MAX)".to_owned(),
        });
    }
    passkey
        .validate()
        .map_err(|err| ImportError::MalformedInput {
            format: ImportFormat::KeePassKdbx,
            detail: format!("invalid Arxiph:Passkey: {err}"),
        })?;

    Ok((
        ItemContent::Passkey(Box::new(PasskeyItem { passkey, uris })),
        ItemType::Passkey,
        consumed,
        None,
    ))
}

fn base_consumed_keys() -> HashSet<String> {
    let mut set = HashSet::new();
    for k in [
        fields::TITLE,
        fields::USERNAME,
        fields::PASSWORD,
        fields::URL,
        fields::NOTES,
        BP_ITEM_TYPE,
        BP_FAVORITE,
        BP_REPROMPT,
    ] {
        set.insert(k.to_owned());
    }
    set
}

fn collect_uris(entry: &EntryRef<'_>, consumed: &mut HashSet<String>) -> Vec<LoginUri> {
    let mut uris = Vec::new();
    let mode_for_idx = |idx: usize| -> Option<MatchMode> {
        let key = format!("{BP_URI_MODE_PREFIX}{idx}");
        entry
            .get(&key)
            .and_then(|s| serde_json::from_str::<MatchMode>(s).ok())
    };

    if let Some(url) = entry.get_url().filter(|s| !s.trim().is_empty()) {
        uris.push(LoginUri::new(url.trim(), mode_for_idx(0)));
        consumed.insert(format!("{BP_URI_MODE_PREFIX}0"));
    }

    // Collect numbered Arxiph:Uri:* fields in numeric order
    let mut indexed_uris: Vec<(usize, String)> = Vec::new();
    for (key, val) in &entry.fields {
        if let Some(suffix) = key.strip_prefix(BP_URI_PREFIX)
            && let Ok(idx) = suffix.parse::<usize>()
        {
            consumed.insert(key.clone());
            consumed.insert(format!("{BP_URI_MODE_PREFIX}{idx}"));
            let trimmed = val.get().trim();
            if !trimmed.is_empty() {
                indexed_uris.push((idx, trimmed.to_owned()));
            }
        } else if key.starts_with(BP_URI_MODE_PREFIX) {
            consumed.insert(key.clone());
        } else if let Some(suffix) = key.strip_prefix("KP2A_URL_")
            && suffix.chars().all(|c| c.is_ascii_digit())
        {
            consumed.insert(key.clone());
            let trimmed = val.get().trim();
            if !trimmed.is_empty() && !uris.iter().any(|u| u.uri == trimmed) {
                uris.push(LoginUri::new(trimmed, None));
            }
        }
    }
    indexed_uris.sort_by_key(|(idx, _)| *idx);
    for (idx, uri) in indexed_uris {
        if !uris.iter().any(|u| u.uri == uri) {
            uris.push(LoginUri::new(uri, mode_for_idx(idx)));
        }
    }

    if let Some(override_url) = entry.override_url.as_deref().map(str::trim)
        && !override_url.is_empty()
        && !uris.iter().any(|u| u.uri == override_url)
    {
        uris.push(LoginUri::new(override_url, None));
    }

    uris
}

fn has_any_totp_field(entry: &EntryRef<'_>) -> bool {
    entry.get(fields::OTP).is_some()
        || entry.get("TimeOtp-Secret-Base32").is_some()
        || entry.get("TimeOtp-Secret").is_some()
        || entry.get("TOTP Seed").is_some()
}

fn extract_totp(
    entry: &EntryRef<'_>,
    consumed: &mut HashSet<String>,
    warnings: &mut Vec<ImportWarning>,
) -> Option<TotpSecret> {
    // 1. Standard KeePassXC / otpauth URI field ("otp")
    if let Some(raw_otp) = entry
        .get(fields::OTP)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(totp) = parse_totp(raw_otp, entry.get_title(), entry.get_username()) {
            consumed.insert(fields::OTP.to_owned());
            return Some(totp);
        }
        warnings.push(ImportWarning {
            code: "keepass_unparsed_totp".to_owned(),
            message: format!(
                "Could not parse 'otp' field on entry '{}'; preserved as hidden custom field",
                entry.get_title().unwrap_or("Untitled")
            ),
        });
        return None;
    }

    // 2. KeePass 2.x native TimeOtp-* fields
    if let Some(secret_b32) = entry
        .get("TimeOtp-Secret-Base32")
        .or_else(|| entry.get("TimeOtp-Secret"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let digits = entry
            .get("TimeOtp-Length")
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(6);
        let period = entry
            .get("TimeOtp-Period")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(30);
        let algorithm = match entry.get("TimeOtp-Algorithm").map(str::trim) {
            Some("HMAC-SHA-256") | Some("SHA256") => TotpAlgorithm::Sha256,
            Some("HMAC-SHA-512") | Some("SHA512") => TotpAlgorithm::Sha512,
            _ => TotpAlgorithm::Sha1,
        };
        let issuer = sanitize_totp_label(entry.get_title());
        let account = sanitize_totp_label(entry.get_username());

        if let Ok(totp) =
            TotpSecret::from_base32(secret_b32, algorithm, digits, period, issuer, account)
        {
            for k in [
                "TimeOtp-Secret-Base32",
                "TimeOtp-Secret",
                "TimeOtp-Length",
                "TimeOtp-Period",
                "TimeOtp-Algorithm",
            ] {
                consumed.insert(k.to_owned());
            }
            return Some(totp);
        }
    }

    // 3. TrayTOTP / KeePass2Android "TOTP Seed" + "TOTP Settings" ("30;6" or "30;S")
    if let Some(seed) = entry
        .get("TOTP Seed")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut period = 30u32;
        let mut digits = 6u8;
        let mut algorithm = TotpAlgorithm::Sha1;
        if let Some(settings) = entry.get("TOTP Settings") {
            let mut parts = settings.split(';');
            if let Some(p) = parts.next().and_then(|s| s.trim().parse::<u32>().ok()) {
                period = p;
            }
            if let Some(d_str) = parts.next().map(str::trim) {
                if d_str.eq_ignore_ascii_case("S") {
                    algorithm = TotpAlgorithm::Steam;
                    digits = 5;
                } else if let Ok(d) = d_str.parse::<u8>() {
                    digits = d;
                }
            }
        }
        let issuer = sanitize_totp_label(entry.get_title());
        let account = sanitize_totp_label(entry.get_username());

        if let Ok(totp) = TotpSecret::from_base32(seed, algorithm, digits, period, issuer, account)
        {
            consumed.insert("TOTP Seed".to_owned());
            consumed.insert("TOTP Settings".to_owned());
            return Some(totp);
        }
    }

    None
}

fn extract_custom_fields(entry: &EntryRef<'_>, consumed: &HashSet<String>) -> Vec<CustomField> {
    let mut keys: Vec<&String> = entry.fields.keys().collect();
    keys.sort();

    let mut out = Vec::new();
    for key in keys {
        if consumed.contains(key) {
            continue;
        }
        let Some(val) = entry.fields.get(key) else {
            continue;
        };

        if let Some(name) = key.strip_prefix(BP_FIELD_BOOL_PREFIX) {
            let flag = val.get().eq_ignore_ascii_case("true");
            out.push(CustomField::boolean(name, flag));
            continue;
        }
        if let Some(name) = key.strip_prefix(BP_FIELD_LINKED_PREFIX)
            && let Ok(target) = serde_json::from_str::<LinkedFieldTarget>(val.get())
        {
            out.push(CustomField::linked(name, target));
            continue;
        }

        match val {
            Value::Protected(_) => {
                out.push(CustomField::hidden(
                    key.clone(),
                    secret_string(val.get().clone()),
                ));
            }
            Value::Unprotected(plain) => {
                out.push(CustomField::text(key.clone(), plain.clone()));
            }
        }
    }

    out
}

fn map_open_error(err: DatabaseOpenError) -> ImportError {
    match err {
        DatabaseOpenError::Key(DatabaseKeyError::EmptyKey) => ImportError::PasswordRequired {
            format: ImportFormat::KeePassKdbx,
        },
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey)
        | DatabaseOpenError::Cryptography(_) => ImportError::InvalidCredentials {
            format: ImportFormat::KeePassKdbx,
        },
        DatabaseOpenError::UnsupportedVersion => {
            ImportError::UnsupportedCipher("unsupported KeePass database version".to_owned())
        }
        other => ImportError::MalformedInput {
            format: ImportFormat::KeePassKdbx,
            detail: other.to_string(),
        },
    }
}

fn times_creation_ms(times: &Times) -> Option<u64> {
    times
        .creation
        .and_then(|dt| u64::try_from(dt.and_utc().timestamp_millis()).ok())
}

fn times_modification_ms(times: &Times) -> Option<u64> {
    times
        .last_modification
        .and_then(|dt| u64::try_from(dt.and_utc().timestamp_millis()).ok())
}

fn set_entry_times(times: &mut Times, created_ms: u64, updated_ms: u64) {
    let created =
        Times::epoch() + Duration::from_secs(created_ms.min(MAX_SAFE_TIMESTAMP_MS) / 1000);
    let updated =
        Times::epoch() + Duration::from_secs(updated_ms.min(MAX_SAFE_TIMESTAMP_MS) / 1000);
    times.creation = Some(created);
    times.last_modification = Some(updated);
    times.last_access = Some(updated);
}

fn set_modification_time(times: &mut Times, updated_ms: u64) {
    let updated =
        Times::epoch() + Duration::from_secs(updated_ms.min(MAX_SAFE_TIMESTAMP_MS) / 1000);
    times.last_modification = Some(updated);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{MAX_KDBX_HEADER_FIELD_BYTES, MAX_KDBX_HEADER_TOTAL_BYTES};

    const TEST_NOW_MS: u64 = 1_767_052_800_000;

    fn test_vault_id() -> VaultId {
        VaultId::new_v7(TEST_NOW_MS, [0x77; 10])
    }

    fn fast_test_db() -> Database {
        let mut db = Database::new();
        if let KdfConfig::Argon2 { version, .. } = db.config.kdf_config {
            db.config.kdf_config = KdfConfig::Argon2id {
                iterations: 1,
                memory: 64 * 1024,
                parallelism: 1,
                version,
            };
        }
        db
    }

    fn build_kdbx4_with_kdf(
        kdf_uuid: [u8; 16],
        memory: u64,
        iterations: u64,
        parallelism: u32,
    ) -> Vec<u8> {
        let mut vd = Vec::new();
        vd.extend_from_slice(&0x0100u16.to_le_bytes());
        // $UUID
        vd.push(0x42);
        vd.extend_from_slice(&5u32.to_le_bytes());
        vd.extend_from_slice(b"$UUID");
        vd.extend_from_slice(&16u32.to_le_bytes());
        vd.extend_from_slice(&kdf_uuid);
        // S (32-byte salt)
        vd.push(0x42);
        vd.extend_from_slice(&1u32.to_le_bytes());
        vd.push(b'S');
        vd.extend_from_slice(&32u32.to_le_bytes());
        vd.extend_from_slice(&[0x11u8; 32]);
        // M (u64)
        vd.push(0x05);
        vd.extend_from_slice(&1u32.to_le_bytes());
        vd.push(b'M');
        vd.extend_from_slice(&8u32.to_le_bytes());
        vd.extend_from_slice(&memory.to_le_bytes());
        // I (u64)
        vd.push(0x05);
        vd.extend_from_slice(&1u32.to_le_bytes());
        vd.push(b'I');
        vd.extend_from_slice(&8u32.to_le_bytes());
        vd.extend_from_slice(&iterations.to_le_bytes());
        // P (u32)
        vd.push(0x04);
        vd.extend_from_slice(&1u32.to_le_bytes());
        vd.push(b'P');
        vd.extend_from_slice(&4u32.to_le_bytes());
        vd.extend_from_slice(&parallelism.to_le_bytes());
        // V (u32 = 0x13)
        vd.push(0x04);
        vd.extend_from_slice(&1u32.to_le_bytes());
        vd.push(b'V');
        vd.extend_from_slice(&4u32.to_le_bytes());
        vd.extend_from_slice(&0x13u32.to_le_bytes());
        // End of VariantDictionary
        vd.push(0x00);

        let mut out = Vec::new();
        // Signature + version 4.1
        out.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a]);
        out.extend_from_slice(&0xb54b_fb67u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        // CipherID = AES256
        out.push(2);
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&[
            0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
            0x5a, 0xff,
        ]);
        // CompressionFlags = GZip (1)
        out.push(3);
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        // MasterSeed
        out.push(4);
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&[0x22u8; 32]);
        // EncryptionIV
        out.push(7);
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&[0x33u8; 16]);
        // KdfParameters
        out.push(11);
        out.extend_from_slice(&(vd.len() as u32).to_le_bytes());
        out.extend_from_slice(&vd);
        // End of outer header
        out.push(0);
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    #[test]
    fn rejects_kdbx4_gzip_decompression_bomb_before_database_parse() {
        let mut db = fast_test_db();
        // A 128 KiB repeated note compresses inside GZip to < 1 KiB.
        let large_note = "A".repeat(128 * 1024);
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Compressible Entry");
            e.set_unprotected(fields::NOTES, large_note);
        });

        let pw = SecretString::from("gzip-bomb-pw");
        let mut raw = Vec::new();
        db.save(&mut raw, DatabaseKey::new().with_password("gzip-bomb-pw"))
            .expect("save KDBX4");

        // Tight 16 KiB decompressed limit trips our bounded GzDecoder pre-check immediately.
        let limits = ImportLimits {
            max_kdbx_decompressed_bytes: 16 * 1024,
            ..ImportLimits::default()
        };
        let err = parse_keepass_kdbx_with_limits(
            &raw,
            Some(&pw),
            None,
            test_vault_id(),
            TEST_NOW_MS,
            limits,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            }
        ));

        // Wrong password still surfaces InvalidCredentials cleanly.
        let wrong = SecretString::from("wrong-pw");
        let err_pw = parse_keepass_kdbx_with_limits(
            &raw,
            Some(&wrong),
            None,
            test_vault_id(),
            TEST_NOW_MS,
            limits,
        )
        .unwrap_err();
        assert!(matches!(
            err_pw,
            ImportError::InvalidCredentials {
                format: ImportFormat::KeePassKdbx
            }
        ));

        // Sufficient decompressed limit succeeds cleanly.
        let ok = parse_keepass_kdbx_with_limits(
            &raw,
            Some(&pw),
            None,
            test_vault_id(),
            TEST_NOW_MS,
            ImportLimits::default(),
        )
        .expect("normal cap succeeds");
        assert_eq!(ok.items.len(), 1);
    }

    #[test]
    fn rejects_kdbx4_excessive_kdf_and_oversized_header_fields() {
        let argon2id_uuid = [
            0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0,
            0xa1, 0xe6,
        ];
        let pw = SecretString::from("pw");

        // Memory > 256 MiB
        let high_mem = build_kdbx4_with_kdf(argon2id_uuid, 512 * 1024 * 1024, 2, 1);
        assert!(matches!(
            import_kdbx(&high_mem, Some(&pw), None, test_vault_id(), TEST_NOW_MS),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Iterations > 32
        let high_iters = build_kdbx4_with_kdf(argon2id_uuid, 64 * 1024, 33, 1);
        assert!(matches!(
            import_kdbx(&high_iters, Some(&pw), None, test_vault_id(), TEST_NOW_MS),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Parallelism > 16
        let high_par = build_kdbx4_with_kdf(argon2id_uuid, 256 * 1024, 2, 17);
        assert!(matches!(
            import_kdbx(&high_par, Some(&pw), None, test_vault_id(), TEST_NOW_MS),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Oversized header field (> MAX_KDBX_HEADER_FIELD_BYTES)
        let mut oversized_field = Vec::new();
        oversized_field.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a]);
        oversized_field.extend_from_slice(&0xb54b_fb67u32.to_le_bytes());
        oversized_field.extend_from_slice(&1u16.to_le_bytes());
        oversized_field.extend_from_slice(&4u16.to_le_bytes());
        oversized_field.push(1); // COMMENT
        oversized_field
            .extend_from_slice(&((MAX_KDBX_HEADER_FIELD_BYTES as u32) + 1).to_le_bytes());
        assert!(matches!(
            import_kdbx(
                &oversized_field,
                Some(&pw),
                None,
                test_vault_id(),
                TEST_NOW_MS
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Cumulative outer header > MAX_KDBX_HEADER_TOTAL_BYTES
        let mut oversized_total = Vec::new();
        oversized_total.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a]);
        oversized_total.extend_from_slice(&0xb54b_fb67u32.to_le_bytes());
        oversized_total.extend_from_slice(&1u16.to_le_bytes());
        oversized_total.extend_from_slice(&4u16.to_le_bytes());
        for _ in 0..3 {
            oversized_total.push(1); // COMMENT of 900 KiB each (2.7 MiB > 2 MiB)
            oversized_total.extend_from_slice(&(900 * 1024u32).to_le_bytes());
            oversized_total.resize(oversized_total.len() + 900 * 1024, 0u8);
        }
        assert!(oversized_total.len() > MAX_KDBX_HEADER_TOTAL_BYTES);
        assert!(matches!(
            import_kdbx(
                &oversized_total,
                Some(&pw),
                None,
                test_vault_id(),
                TEST_NOW_MS
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));
    }

    #[test]
    fn rejects_kdb1_and_kdbx3_excessive_rounds_and_counts() {
        let pw = SecretString::from("pw");

        // KDB1 with transform_rounds = u32::MAX
        let mut kdb1 = vec![0u8; 124];
        kdb1[0..4].copy_from_slice(&[0x03, 0xd9, 0xa2, 0x9a]);
        kdb1[4..8].copy_from_slice(&0xb54b_fb65u32.to_le_bytes());
        kdb1[48..52].copy_from_slice(&1u32.to_le_bytes());
        kdb1[52..56].copy_from_slice(&1u32.to_le_bytes());
        kdb1[120..124].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            import_kdbx(&kdb1, Some(&pw), None, test_vault_id(), TEST_NOW_MS),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // KDBX3 with TransformRounds = u64::MAX
        let mut kdbx3 = Vec::new();
        kdbx3.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a]);
        kdbx3.extend_from_slice(&0xb54b_fb67u32.to_le_bytes());
        kdbx3.extend_from_slice(&1u16.to_le_bytes());
        kdbx3.extend_from_slice(&3u16.to_le_bytes());
        kdbx3.push(6); // TransformRounds
        kdbx3.extend_from_slice(&8u16.to_le_bytes());
        kdbx3.extend_from_slice(&u64::MAX.to_le_bytes());
        kdbx3.push(0);
        kdbx3.extend_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            import_kdbx(&kdbx3, Some(&pw), None, test_vault_id(), TEST_NOW_MS),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));
    }

    #[test]
    fn enforces_keepass_group_depth_entry_count_and_attachment_caps() {
        let mut db = fast_test_db();
        let mut parent_id = db.root().id();
        for level in 1..=8 {
            let child_id = db
                .group_mut(parent_id)
                .expect("parent")
                .add_group()
                .edit(|g| g.name = format!("Level-{level}"))
                .id();
            parent_id = child_id;
        }
        for i in 0..3 {
            db.group_mut(parent_id)
                .expect("leaf")
                .add_entry()
                .edit(|e| {
                    e.set_unprotected(fields::TITLE, format!("Item-{i}"));
                    e.add_attachment(format!("att-{i}.bin"), Value::protected(vec![0x5Au8; 1024]));
                });
        }

        let pw = SecretString::from("caps-pw");
        let mut raw = Vec::new();
        db.save(&mut raw, DatabaseKey::new().with_password("caps-pw"))
            .expect("save KDBX4");

        // Group depth cap (FUZZ-06): 8 levels exceeds max_group_depth = 5
        assert!(matches!(
            parse_keepass_kdbx_with_limits(
                &raw,
                Some(&pw),
                None,
                test_vault_id(),
                TEST_NOW_MS,
                ImportLimits {
                    max_group_depth: 5,
                    ..ImportLimits::default()
                },
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Group count cap: 8 groups exceeds max_groups = 4
        assert!(matches!(
            parse_keepass_kdbx_with_limits(
                &raw,
                Some(&pw),
                None,
                test_vault_id(),
                TEST_NOW_MS,
                ImportLimits {
                    max_groups: 4,
                    ..ImportLimits::default()
                },
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Entry count cap: 3 entries exceeds max_entries = 2
        assert!(matches!(
            parse_keepass_kdbx_with_limits(
                &raw,
                Some(&pw),
                None,
                test_vault_id(),
                TEST_NOW_MS,
                ImportLimits {
                    max_entries: 2,
                    ..ImportLimits::default()
                },
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Single attachment cap: 1024 B exceeds 512 B
        assert!(matches!(
            parse_keepass_kdbx_with_limits(
                &raw,
                Some(&pw),
                None,
                test_vault_id(),
                TEST_NOW_MS,
                ImportLimits {
                    max_single_attachment_bytes: 512,
                    ..ImportLimits::default()
                },
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Cumulative attachment cap: 3 * 1024 = 3072 B exceeds 2048 B
        assert!(matches!(
            parse_keepass_kdbx_with_limits(
                &raw,
                Some(&pw),
                None,
                test_vault_id(),
                TEST_NOW_MS,
                ImportLimits {
                    max_total_attachment_bytes: 2048,
                    ..ImportLimits::default()
                },
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::KeePassKdbx,
                ..
            })
        ));

        // Normal caps succeed
        let ok = parse_keepass_kdbx_with_limits(
            &raw,
            Some(&pw),
            None,
            test_vault_id(),
            TEST_NOW_MS,
            ImportLimits::default(),
        )
        .expect("default caps succeed");
        assert_eq!(ok.items.len(), 3);
        assert_eq!(ok.folders.len(), 8);
    }
}
