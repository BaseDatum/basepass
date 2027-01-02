// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Strict singleton reader and key accessor for `vault_meta` (A3 defense against multi-row
//! CRDT injection and `vault_id` substitution).

use arxiph_core::ids::VaultId;
use arxiph_crypto::{SecurityLevel, VaultItemKey};
use privatebase::QueryRowExt as _;

use crate::error::StoreError;
use crate::schema::VAULT_META_SINGLETON_KEY;
use crate::vault::{ArxiphVault, vault_id_from_database_id};

/// Validated contents of the single canonical `vault_meta` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultMetaRow {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub key_version: u32,
    pub security_level: SecurityLevel,
}

/// Read and strictly validate the single `vault_meta` row.
///
/// Fails closed with [`StoreError::Schema`] when:
/// - more than one row exists in `vault_meta` (multi-row CRDT injection),
/// - the row's `singleton` primary key is not [`VAULT_META_SINGLETON_KEY`],
/// - `vault_id` does not match this vault's own deterministic [`VaultId`] derived from
///   `pb.database_id()`,
/// - `key_version` is out of valid `u32` (`>= 1`) range, or
/// - `security_level` is missing or unrecognized.
pub(crate) fn load_vault_meta_row(vault: &ArxiphVault) -> Result<Option<VaultMetaRow>, StoreError> {
    let res = vault
        .privatebase()
        .query(
            "SELECT singleton, vault_id, vault_name, key_version, security_level FROM vault_meta",
            (),
        )
        .map_err(StoreError::from_privatebase)?;

    if res.rows.is_empty() {
        return Ok(None);
    }
    if res.rows.len() != 1 {
        return Err(StoreError::Schema(format!(
            "vault_meta must contain a single singleton row, found {}",
            res.rows.len()
        )));
    }

    let row = &res.rows[0];
    let singleton = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("vault_meta.singleton is not TEXT".to_owned()))?;
    if singleton != VAULT_META_SINGLETON_KEY {
        return Err(StoreError::Schema(format!(
            "vault_meta.singleton must be '{VAULT_META_SINGLETON_KEY}', got '{singleton}'"
        )));
    }

    let id_str = row
        .as_str(1)
        .ok_or_else(|| StoreError::Schema("vault_meta.vault_id is not TEXT".to_owned()))?;
    let vault_id = VaultId::parse_str(id_str)
        .map_err(|e| StoreError::Schema(format!("invalid vault_meta.vault_id: {e}")))?;

    let expected_vault_id = vault_id_from_database_id(vault.privatebase().database_id());
    if vault_id != expected_vault_id {
        return Err(StoreError::Schema(format!(
            "vault_meta.vault_id ({vault_id}) does not match this vault's id ({expected_vault_id})"
        )));
    }

    let vault_name = row.as_str(2).unwrap_or("").to_owned();
    let key_ver_i64 = row
        .as_i64(3)
        .ok_or_else(|| StoreError::Schema("vault_meta.key_version is not INTEGER".to_owned()))?;
    if key_ver_i64 < 1 {
        return Err(StoreError::Schema(format!(
            "vault_meta.key_version ({key_ver_i64}) must be >= 1"
        )));
    }
    let key_version = u32::try_from(key_ver_i64)
        .map_err(|_| StoreError::Schema("vault_meta.key_version out of u32 range".to_owned()))?;

    let level_raw = row
        .as_str(4)
        .ok_or_else(|| StoreError::Schema("vault_meta.security_level is not TEXT".to_owned()))?;
    let security_level = SecurityLevel::parse_str(level_raw).ok_or_else(|| {
        StoreError::Schema(format!("invalid vault_meta.security_level '{level_raw}'"))
    })?;

    Ok(Some(VaultMetaRow {
        vault_id,
        vault_name,
        key_version,
        security_level,
    }))
}

/// Read `vault_meta.vault_item_key` for the validated singleton row via a zeroizing `SecretHandle`.
pub(crate) fn read_vault_item_key(
    vault: &ArxiphVault,
    expected_vault_id: VaultId,
) -> Result<VaultItemKey, StoreError> {
    let Some(meta) = load_vault_meta_row(vault)? else {
        return Err(StoreError::NotYetSynced("vault key".to_owned()));
    };
    if meta.vault_id != expected_vault_id {
        return Err(StoreError::Schema(format!(
            "vault_meta.vault_id ({}) does not match expected vault_id ({expected_vault_id})",
            meta.vault_id
        )));
    }

    let handle = vault
        .privatebase()
        .get_secret("vault_meta", (VAULT_META_SINGLETON_KEY,), "vault_item_key")
        .map_err(StoreError::from_privatebase)?
        .ok_or_else(|| StoreError::Schema("vault_meta.vault_item_key is missing".to_owned()))?;
    let raw = handle
        .reveal_bytes()
        .map_err(StoreError::from_privatebase)?;
    let vik = VaultItemKey::try_from_slice(raw.as_slice())?;
    drop(raw);
    handle.close();
    Ok(vik)
}
