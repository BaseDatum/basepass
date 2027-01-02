// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared-vault scope allowlist, personal-vault isolation, and least-privilege `Writers` policy.
//!
//! Enforces fail-closed boundaries for Arxiph Shared Vaults:
//! - `personal.db` (or any vault named `"personal"` / `"personal.db"`) can never be shared or
//!   used as a shared-vault accept destination.
//! - Shared vaults export **only** the explicit 9-table allowlist ([`SHARED_VAULT_ALLOWED_TABLES`])
//!   via `ShareTarget::Tables`; every other table (including `account_password_envelope`,
//!   `emergency_access_grants`, `travel_mode_policies`, `activity_events`, `sends`,
//!   `send_payloads`, `data_requests`, `data_request_submissions`, `contact_labels`,
//!   `contact_deliveries`, and Private Base `privatebase_request_links` /
//!   `privatebase_link_submissions`) is excluded by default.
//! - `vault_meta` is pinned to [`Writers::Owner`] so neither `Viewer`, `Editor`, `Custom`, nor
//!   `Admin` can mutate vault key metadata or loosen its write rule.

use std::path::{Path, PathBuf};

use privatebase::roles::{PermissionsChange, Role, Writers};
use privatebase::shares::{
    AcceptShareDestination, ShareMode, ShareOptions, ShareTarget, ShareTargetExt as _,
};
use privatebase::sync_engine::EngineDatabaseAccess as _;

use crate::shared::tenant::{is_personal_vault_name, is_personal_vault_path};
use crate::util::{new_uuid_v7, system_now_ms};
use crate::{ArxiphVault, StoreError};

/// Subdirectory beside `personal.db` holding dedicated Shared Vault SQLite databases.
pub const SHARED_VAULTS_SUBDIR: &str = "shared";

/// Canonical refusal message when any shared-vault creation or acceptance targets `personal.db`.
pub const PERSONAL_VAULT_SHARE_REFUSAL: &str =
    "personal.db cannot be shared directly; create a dedicated shared vault database instead";

/// Shared-vault item/collection tables writable by `Editor` (and above) unless narrowed further.
pub const SHARED_VAULT_ITEM_TABLES: &[&str] = &[
    "folders",
    "vault_items",
    "item_custom_fields",
    "item_uris",
    "item_passkeys",
    "item_attachments",
    "tags",
    "item_tags",
];

/// Complete explicit allowlist of synced tables permitted in an Arxiph Shared Vault.
///
/// Every other table in the SQLite database is excluded by default (fail closed).
pub const SHARED_VAULT_ALLOWED_TABLES: &[&str] = &[
    "vault_meta",
    "folders",
    "vault_items",
    "item_custom_fields",
    "item_uris",
    "item_passkeys",
    "item_attachments",
    "tags",
    "item_tags",
];

const VAULT_META_TABLE: &str = "vault_meta";
const MAX_SLUG_LEN: usize = 32;

/// Return `true` iff `table` is in [`SHARED_VAULT_ALLOWED_TABLES`] (case-insensitive).
#[must_use]
pub fn is_allowed_shared_vault_table(table: &str) -> bool {
    let trimmed = table.trim();
    SHARED_VAULT_ALLOWED_TABLES
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
}

/// Return `true` iff `table` matches an exact canonical lowercase entry in
/// [`SHARED_VAULT_ALLOWED_TABLES`]. Rejects case-variant keys (e.g. `"VAULT_META"`) that could
/// shadow a canonical rule in a case-sensitive `BTreeMap`.
#[must_use]
fn is_canonical_allowed_table(table: &str) -> bool {
    SHARED_VAULT_ALLOWED_TABLES.contains(&table)
}

/// Return `true` iff `table` matches an exact canonical lowercase entry in
/// [`SHARED_VAULT_ITEM_TABLES`].
#[must_use]
fn is_canonical_item_table(table: &str) -> bool {
    SHARED_VAULT_ITEM_TABLES.contains(&table)
}

/// Refuse sharing or accepting a shared vault on `personal.db` (or logical name `"personal"`).
pub fn ensure_not_personal_vault_for_sharing(vault: &ArxiphVault) -> Result<(), StoreError> {
    let pb = vault.privatebase();
    if is_personal_vault_name(pb.database_name()) {
        return Err(StoreError::Validation(
            PERSONAL_VAULT_SHARE_REFUSAL.to_owned(),
        ));
    }

    vault.ensure_unlocked()?;
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    if is_personal_vault_path(db.db_path()) {
        return Err(StoreError::Validation(
            PERSONAL_VAULT_SHARE_REFUSAL.to_owned(),
        ));
    }
    Ok(())
}

/// Allocate a dedicated, non-personal SQLite path under `<base_dir>/shared/` for a new Shared
/// Vault named `display_name`.
pub fn allocate_shared_vault_db_path(
    base_dir: &Path,
    display_name: &str,
) -> Result<PathBuf, StoreError> {
    let trimmed = display_name.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Validation(
            "shared vault name must not be empty".to_owned(),
        ));
    }

    let slug = sanitize_vault_slug(trimmed);
    let id = new_uuid_v7(system_now_ms())?;
    let hex_id = id.simple().to_string();
    let short_id = &hex_id[..12];
    let path = base_dir
        .join(SHARED_VAULTS_SUBDIR)
        .join(format!("{slug}-{short_id}.db"));

    if is_personal_vault_path(&path) {
        return Err(StoreError::Validation(
            PERSONAL_VAULT_SHARE_REFUSAL.to_owned(),
        ));
    }
    Ok(path)
}

fn sanitize_vault_slug(display_name: &str) -> String {
    let mut slug = String::with_capacity(MAX_SLUG_LEN);
    let mut last_dash = false;
    for ch in display_name.chars() {
        if slug.len() >= MAX_SLUG_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() || is_personal_vault_name(trimmed) {
        "vault".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Build the explicit-allowlist [`ShareTarget::Tables`] for `database_name`.
///
/// Never produces `ShareTarget::AllTables` and refuses empty or personal database names.
pub(crate) fn build_shared_vault_target(database_name: &str) -> Result<ShareTarget, StoreError> {
    let trimmed = database_name.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Validation(
            "shared vault database_name must not be empty".to_owned(),
        ));
    }
    if is_personal_vault_name(trimmed) {
        return Err(StoreError::Validation(
            PERSONAL_VAULT_SHARE_REFUSAL.to_owned(),
        ));
    }
    Ok(ShareTarget::tables(
        trimmed,
        SHARED_VAULT_ALLOWED_TABLES.iter().copied(),
    ))
}

/// Validate and harden [`ShareOptions`] to enforce least-privilege shared-vault RBAC.
///
/// Fails closed if the caller attempts to:
/// - enable `allow_outside_refs`,
/// - reference any table outside [`SHARED_VAULT_ALLOWED_TABLES`] (or a non-canonical case
///   variant such as `"VAULT_META"`) in `writers`, `readers`, or `roles`,
/// - loosen `vault_meta` below [`Writers::Owner`] or hide `vault_meta` via `readers`, or
/// - grant a custom role write access to `vault_meta` or any non-item table.
///
/// Explicitly populates `writers` for all 9 allowlisted tables (`vault_meta` -> `Writers::Owner`,
/// item tables -> `Writers::Editor` unless caller supplied a stricter rule) and ensures
/// `Role::Viewer` uses `ShareMode::Read`.
pub(crate) fn harden_share_options(mut options: ShareOptions) -> Result<ShareOptions, StoreError> {
    if options.allow_outside_refs {
        return Err(StoreError::Validation(
            "shared vaults cannot enable allow_outside_refs".to_owned(),
        ));
    }

    for (table, rule) in &options.writers {
        validate_writer_rule(table, *rule)?;
    }
    for table in options.readers.keys() {
        validate_reader_table(table)?;
    }
    for (role_name, tables) in &options.roles {
        validate_custom_role_tables(role_name, tables)?;
    }

    options
        .writers
        .insert(VAULT_META_TABLE.to_owned(), Writers::Owner);
    for &table in SHARED_VAULT_ITEM_TABLES {
        options
            .writers
            .entry(table.to_owned())
            .or_insert(Writers::Editor);
    }

    if options.role == Some(Role::Viewer) {
        options.mode = ShareMode::Read;
    }

    Ok(options)
}

/// Validate a [`PermissionsChange`] before forwarding to `PrivateBase::set_permissions`.
pub(crate) fn validate_permissions_change(change: &PermissionsChange) -> Result<(), StoreError> {
    for (table, rule) in &change.writers {
        validate_writer_rule(table, *rule)?;
    }
    for (table, reader_opt) in &change.readers {
        if !is_canonical_allowed_table(table) {
            return Err(StoreError::Validation(format!(
                "table '{table}' is not allowed in a shared vault"
            )));
        }
        if table == VAULT_META_TABLE && reader_opt.is_some() {
            return Err(StoreError::Validation(
                "vault_meta must remain readable by all shared vault members".to_owned(),
            ));
        }
    }
    for (role_name, maybe_tables) in &change.roles {
        if let Some(tables) = maybe_tables {
            validate_custom_role_tables(role_name, tables)?;
        }
    }
    Ok(())
}

/// Validate that an [`AcceptShareDestination`] never targets the reserved personal vault.
pub(crate) fn validate_accept_destination(
    destination: &AcceptShareDestination,
) -> Result<(), StoreError> {
    match destination {
        AcceptShareDestination::Database { database, .. } => {
            let trimmed = database.trim();
            if trimmed.is_empty() {
                return Err(StoreError::Validation(
                    "shared vault destination database name must not be empty".to_owned(),
                ));
            }
            if is_personal_vault_name(trimmed) {
                return Err(StoreError::Validation(
                    PERSONAL_VAULT_SHARE_REFUSAL.to_owned(),
                ));
            }
            Ok(())
        }
        AcceptShareDestination::Path(path) => {
            if is_personal_vault_path(path) {
                return Err(StoreError::Validation(
                    PERSONAL_VAULT_SHARE_REFUSAL.to_owned(),
                ));
            }
            Ok(())
        }
    }
}

/// Validate `vault` and `options` and produce the explicit-allowlist `(ShareTarget, ShareOptions)`
/// ready for `PrivateBase::share` or `PrivateBase::share_with_id`.
pub(crate) fn prepare_shared_vault_creation(
    vault: &ArxiphVault,
    options: ShareOptions,
) -> Result<(ShareTarget, ShareOptions), StoreError> {
    ensure_not_personal_vault_for_sharing(vault)?;
    let hardened = harden_share_options(options)?;
    let target = build_shared_vault_target(vault.privatebase().database_name())?;
    Ok((target, hardened))
}

fn validate_writer_rule(table: &str, rule: Writers) -> Result<(), StoreError> {
    if !is_canonical_allowed_table(table) {
        return Err(StoreError::Validation(format!(
            "table '{table}' is not allowed in a shared vault"
        )));
    }
    if table == VAULT_META_TABLE && rule != Writers::Owner {
        return Err(StoreError::Validation(
            "vault_meta requires Writers::Owner in shared vaults".to_owned(),
        ));
    }
    Ok(())
}

fn validate_reader_table(table: &str) -> Result<(), StoreError> {
    if !is_canonical_allowed_table(table) {
        return Err(StoreError::Validation(format!(
            "table '{table}' is not allowed in a shared vault"
        )));
    }
    if table == VAULT_META_TABLE {
        return Err(StoreError::Validation(
            "vault_meta must remain readable by all shared vault members".to_owned(),
        ));
    }
    Ok(())
}

fn validate_custom_role_tables(role_name: &str, tables: &[String]) -> Result<(), StoreError> {
    for table in tables {
        if !is_canonical_item_table(table) {
            return Err(StoreError::Validation(format!(
                "custom role '{role_name}' cannot grant write access to table '{table}'"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
