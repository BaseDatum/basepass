// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Enterprise Private Base tenant (`tenant-v1`) hooks with unconditional personal-vault isolation.
//!
//! BasePass enforces a hard privacy boundary: `personal.db` (or any vault whose database name or
//! file basename is `"personal"` / `"personal.db"`) can **never** be escrowed, governed, or
//! anchored to an enterprise tenant.

use std::path::Path;

use privatebase::shares::ShareKind;
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::sync_engine::share::registry::resolve_share_row;
use privatebase::tenant::{CreateTenantOptions, TenantAction, TenantSummary};

use crate::shared::PERSONAL_VAULT_DB_NAME;
use crate::shared::rbac::validate_non_empty;
use crate::{BasePassVault, StoreError};

/// Canonical error message returned whenever a tenant operation targets `personal.db`.
pub(crate) const PERSONAL_VAULT_TENANT_REFUSAL: &str =
    "personal.db cannot be escrowed or anchored to an enterprise tenant";

/// Options for anchoring a Shared Vault to an enterprise Private Base tenant (`tenant-v1`).
/// Personal vaults (`PERSONAL_VAULT_DB_NAME`) are unconditionally refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantAnchorOptions {
    pub tenant_id_hex: String,
    pub require_key_log: bool,
}

/// Return `true` if `name` identifies the reserved personal vault (`"personal.db"` or `"personal"`,
/// case-insensitive).
#[must_use]
pub(crate) fn is_personal_vault_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case(PERSONAL_VAULT_DB_NAME) || trimmed.eq_ignore_ascii_case("personal")
}

/// Return `true` if `path`'s filename or stem identifies the reserved personal vault.
#[must_use]
pub(crate) fn is_personal_vault_path(path: &Path) -> bool {
    let file_name_matches = path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(is_personal_vault_name);
    let file_stem_matches = path
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(is_personal_vault_name);
    file_name_matches || file_stem_matches
}

/// Enforce the personal-vault isolation boundary before any enterprise tenant operation.
///
/// Inspects both `pb.database_name()` (available even while locked) and the underlying database
/// path basename (`SyncedDatabase::db_path()`). Unconditionally refuses `personal.db` / `"personal"`
/// with `StoreError::Validation("personal.db cannot be escrowed or anchored to an enterprise tenant")`.
pub(crate) fn ensure_not_personal_vault(vault: &BasePassVault) -> Result<(), StoreError> {
    let pb = vault.privatebase();
    if is_personal_vault_name(pb.database_name()) {
        return Err(StoreError::Validation(
            PERSONAL_VAULT_TENANT_REFUSAL.to_owned(),
        ));
    }

    vault.ensure_unlocked()?;
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    if is_personal_vault_path(db.db_path()) {
        return Err(StoreError::Validation(
            PERSONAL_VAULT_TENANT_REFUSAL.to_owned(),
        ));
    }
    Ok(())
}

/// Create an enterprise tenant (`pb.tenant().create`), unconditionally refusing `personal.db`.
pub(crate) fn create_enterprise_tenant(
    vault: &BasePassVault,
    options: CreateTenantOptions,
) -> Result<TenantSummary, StoreError> {
    ensure_not_personal_vault(vault)?;
    let _ = validate_non_empty(&options.name, "tenant name")?;
    vault
        .privatebase()
        .tenant()
        .create(options)
        .map_err(StoreError::from_privatebase)
}

/// Anchor a Shared Vault (never `personal.db`) to an enterprise tenant via
/// [`TenantAction::AnchorShare`].
///
/// When the local keyholder satisfies the tenant's quorum threshold (e.g., 1-of-1), this helper
/// proposes, approves, commits, and verifies the share anchor atomically and returns the updated
/// [`TenantSummary`]. When additional offline keyholder approvals are required, it leaves the
/// locally approved proposal pending in the tenant governance log and returns the current
/// [`TenantSummary`].
pub(crate) fn anchor_shared_vault_to_tenant(
    vault: &BasePassVault,
    share_id: &str,
    anchor: &TenantAnchorOptions,
) -> Result<TenantSummary, StoreError> {
    ensure_not_personal_vault(vault)?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    let tenant_id_hex = validate_non_empty(&anchor.tenant_id_hex, "tenant_id_hex")?;

    let pb = vault.privatebase();
    if anchor.require_key_log {
        let key_log = pb
            .tenant()
            .key_log_status(tenant_id_hex)
            .map_err(StoreError::from_privatebase)?;
        if key_log.halted || key_log.alert_count > 0 {
            return Err(StoreError::Validation(format!(
                "cannot anchor shared vault '{share_id}': tenant key log is halted ({}) or has {} unresolved alert(s)",
                key_log.halted, key_log.alert_count
            )));
        }
    }

    let db = pb.database().map_err(StoreError::from_privatebase)?;
    let row = db
        .with_connection(|conn| resolve_share_row(conn, share_id))
        .map_err(StoreError::from_privatebase)?;
    if row.kind != ShareKind::Data {
        return Err(StoreError::Validation(
            "only data-backed shared vaults may be anchored to an enterprise tenant".to_owned(),
        ));
    }
    let genesis_entry = row.share_log.first().ok_or_else(|| {
        StoreError::Schema("shared vault share_log has no genesis entry".to_owned())
    })?;
    let resolved_share_id = row.share_id;
    let share_genesis_hash = genesis_entry.entry_hash;

    let prop = pb
        .tenant()
        .propose(
            tenant_id_hex,
            TenantAction::AnchorShare {
                share_id: resolved_share_id,
                share_genesis_hash,
            },
            None,
        )
        .map_err(StoreError::from_privatebase)?;

    let approved = pb
        .tenant()
        .approve(tenant_id_hex, &prop.proposal_id_hex)
        .map_err(StoreError::from_privatebase)?;

    if approved.approvals_count >= approved.required_threshold {
        let summary = pb
            .tenant()
            .commit(tenant_id_hex, &prop.proposal_id_hex)
            .map_err(StoreError::from_privatebase)?;
        pb.tenant()
            .anchor_share(
                tenant_id_hex,
                &resolved_share_id.to_hex(),
                &prop.proposal_hash_hex,
            )
            .map_err(StoreError::from_privatebase)?;
        return Ok(summary);
    }

    pb.tenant()
        .status(tenant_id_hex)
        .map_err(StoreError::from_privatebase)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn personal_vault_name_and_path_detection_is_strict_and_case_insensitive() {
        assert!(is_personal_vault_name("personal.db"));
        assert!(is_personal_vault_name("PERSONAL.DB"));
        assert!(is_personal_vault_name("personal"));
        assert!(is_personal_vault_name("  Personal  "));
        assert!(!is_personal_vault_name("team.db"));
        assert!(!is_personal_vault_name("engineering"));
        assert!(!is_personal_vault_name("personal-shared.db"));

        assert!(is_personal_vault_path(Path::new("/var/data/personal.db")));
        assert!(is_personal_vault_path(Path::new("/tmp/Personal.DB")));
        assert!(is_personal_vault_path(Path::new("personal.db")));
        assert!(is_personal_vault_path(Path::new("/tmp/personal.sqlite")));
        assert!(!is_personal_vault_path(Path::new(
            "/var/data/team-vault.db"
        )));
        assert!(!is_personal_vault_path(Path::new(
            "/personal/team-vault.db"
        )));
    }
}
