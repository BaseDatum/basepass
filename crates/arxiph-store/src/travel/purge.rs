// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Travel Mode selective local vault purge (zero CRDT delete tombstones, delegating to Private
//! Base `purge_local_replica` for atomic SQLite, WAL/SHM, sidecar, message-store, catalog, and
//! per-database keystore wiping) (`T39`).
//!
//! Border-inspection deniability (`A6` / `A7 #7`):
//! - Enabling Travel Mode NEVER writes a plaintext purged-vault inventory (`travel-mode.json`) to
//!   disk and removes any pre-existing state file at `state_file_path`.
//! - Enabling Travel Mode NEVER appends `purged_vault_ids` or `TravelModeEnabled` into
//!   `personal.db`'s `activity_events`.
//! - Every purged vault's open handle MUST close cleanly (`close_with_grace == true`) and its
//!   local replica MUST exist and be wiped by Private Base `purge_local_replica` (fail closed if
//!   the path is absent or still held open).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use arxiph_core::ids::VaultId;
use privatebase::{LocalReplicaPurgeOptions, PrivateBase, QuickstartKeystore};
use serde::{Deserialize, Serialize};

use crate::travel::policy::{
    VaultTravelPolicy, ensure_schema, is_vault_safe_for_travel, list_policies,
};
use crate::travel::restore::remove_file_if_present;
use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Grace period given to transient `Arc<PrivateBase>` clones (watch/blob tasks) to drop before
/// failing closed on a still-open vault handle during Travel Mode purge.
const HANDLE_CLOSE_GRACE: Duration = Duration::from_millis(500);

/// Strictly non-secret record of a vault purged from this device during Travel Mode.
///
/// Returned in memory to the caller (for off-device safekeeping on a trusted peer/backup);
/// NEVER persisted in plaintext on the traveling device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgedVaultRecord {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub db_path: PathBuf,
    pub share_id: Option<String>,
    pub resync_peers: Vec<String>,
    pub virtual_device_endpoint: Option<String>,
    pub purged_at_ms: u64,
}

/// In-memory Travel Mode state view (never persisted as a plaintext purged-vault inventory on
/// disk while Travel Mode is active).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelModeState {
    pub active: bool,
    pub activated_at_ms: Option<u64>,
    pub purged_vaults: Vec<PurgedVaultRecord>,
}

/// Descriptor passed to [`crate::travel::TravelModeManager::enable_travel_mode`] for one local
/// vault replica.
pub struct ManagedLocalVault {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub db_path: PathBuf,
    pub share_id: Option<String>,
    pub resync_peers: Vec<String>,
    pub virtual_device_endpoint: Option<String>,
    /// Open vault handle to close cleanly before purging the local replica (when not travel-safe).
    pub handle: Option<ArxiphVault>,
}

impl fmt::Debug for ManagedLocalVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedLocalVault")
            .field("vault_id", &self.vault_id)
            .field("vault_name", &self.vault_name)
            .field("db_path", &self.db_path)
            .field("share_id", &self.share_id)
            .field("resync_peers_count", &self.resync_peers.len())
            .field(
                "has_virtual_device",
                &self.virtual_device_endpoint.is_some(),
            )
            .field("has_handle", &self.handle.is_some())
            .finish()
    }
}

/// Summary report returned after enabling Travel Mode and purging non-travel vaults locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelPurgeReport {
    pub kept_vault_ids: Vec<VaultId>,
    pub purged_vaults: Vec<PurgedVaultRecord>,
    pub files_removed: usize,
}

/// Summary report returned after disabling Travel Mode and re-syncing purged vaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelRestoreReport {
    pub restored_vault_ids: Vec<VaultId>,
    pub pending_resync_vault_ids: Vec<VaultId>,
}

/// Enable Travel Mode: close non-travel vault handles cleanly and purge their local replicas via
/// Private Base `purge_local_replica` (SQLite, WAL/SHM/journal, sidecars, `.blobs`, parked spool,
/// message store, catalog entry, and per-database keystore slots) WITHOUT SQL `DELETE`s, WITHOUT
/// persisting a plaintext purged-vault inventory on disk, and WITHOUT logging `purged_vault_ids`
/// into `personal.db`'s `activity_events`.
pub(crate) async fn enable_travel_mode_with_options(
    personal_vault: &ArxiphVault,
    state_file_path: &Path,
    managed_vaults: Vec<ManagedLocalVault>,
    now_ms: u64,
    allow_purge_all: bool,
) -> Result<TravelPurgeReport, StoreError> {
    personal_vault.ensure_unlocked()?;
    ensure_schema(personal_vault.privatebase())?;

    let policies: HashMap<VaultId, VaultTravelPolicy> = list_policies(personal_vault)?
        .into_iter()
        .map(|p| (p.vault_id, p))
        .collect();
    let personal_id = personal_vault.vault_id();
    let personal_is_safe = policies.get(&personal_id).is_none_or(|p| p.safe_for_travel);

    let mut seen_ids = HashSet::with_capacity(managed_vaults.len());
    let mut seen_paths = HashSet::with_capacity(managed_vaults.len());
    let mut managed_includes_personal = false;
    for mv in &managed_vaults {
        if mv.vault_name.trim().is_empty() {
            return Err(StoreError::Validation(
                "managed vault_name must not be empty".to_owned(),
            ));
        }
        if mv.db_path.as_os_str().is_empty() {
            return Err(StoreError::Validation(format!(
                "managed vault {} has an empty db_path",
                mv.vault_id
            )));
        }
        if mv.db_path == state_file_path {
            return Err(StoreError::Validation(
                "managed vault db_path must not collide with travel mode state file".to_owned(),
            ));
        }
        if !seen_ids.insert(mv.vault_id) {
            return Err(StoreError::Validation(format!(
                "duplicate vault_id {} in managed_vaults",
                mv.vault_id
            )));
        }
        if !seen_paths.insert(mv.db_path.clone()) {
            return Err(StoreError::Validation(format!(
                "duplicate db_path '{}' in managed_vaults",
                mv.db_path.display()
            )));
        }
        if mv.vault_id == personal_id {
            managed_includes_personal = true;
        }
    }

    let mut to_keep = Vec::new();
    let mut to_purge = Vec::new();
    for mv in managed_vaults {
        if is_vault_safe_for_travel(&mv, personal_id, &policies) {
            to_keep.push(mv);
        } else {
            to_purge.push(mv);
        }
    }

    let any_safe_vault_remains =
        !to_keep.is_empty() || (!managed_includes_personal && personal_is_safe);
    if !allow_purge_all && !any_safe_vault_remains {
        return Err(StoreError::Validation(
            "refusing to purge the last remaining safe vault in Travel Mode; keep at least one \
             vault marked safe_for_travel = true or opt in explicitly"
                .to_owned(),
        ));
    }

    let kept_vault_ids: Vec<VaultId> = to_keep.iter().map(|v| v.vault_id).collect();
    let fallback_keystore = personal_vault.lock_controller().keystore();
    let mut files_removed = 0usize;
    let mut newly_purged = Vec::with_capacity(to_purge.len());

    for mut vault in to_purge {
        let mut purge_opts = LocalReplicaPurgeOptions::default();
        let mut target_keystore = fallback_keystore.clone();

        let mut handle_was_closed = false;
        if let Some(handle) = vault.handle.take() {
            purge_opts.database_name = Some(handle.privatebase().database_name().to_owned());
            purge_opts.database_id = Some(handle.privatebase().database_id());
            if let Some(ks) = handle.lock_controller().keystore() {
                target_keystore = Some(ks);
            }
            if !handle.close_with_grace(HANDLE_CLOSE_GRACE).await {
                return Err(StoreError::Validation(format!(
                    "cannot purge vault '{}' ({}): database handle is still open elsewhere",
                    vault.vault_name, vault.vault_id
                )));
            }
            handle_was_closed = true;
        }

        let run_purge = || match target_keystore.as_ref() {
            Some(ks) => privatebase::sync_engine::purge_local_replica(
                &vault.db_path,
                &purge_opts,
                Some(ks.as_ref()),
            )
            .map_err(StoreError::from_privatebase),
            None => {
                let default_ks = default_quickstart_keystore();
                PrivateBase::purge_local_replica_with_options(
                    &vault.db_path,
                    &purge_opts,
                    &default_ks,
                )
                .map_err(StoreError::from_privatebase)
            }
        };
        let pb_report = {
            let mut attempt = 0u32;
            loop {
                match run_purge() {
                    Ok(report) => break report,
                    // `PrivateBase::close` aborts internal sync/restart tasks and signals the
                    // live-query reader thread asynchronously. Only when we just closed the sole
                    // `ArxiphVault` handle cleanly (`handle_was_closed == true`), wait briefly for
                    // those unwinding internal SQLite handles (`E1009`) to finish dropping; an
                    // external live handle still fails closed immediately.
                    Err(StoreError::PrivateBase { code: 1009, .. })
                        if handle_was_closed && attempt < 120 =>
                    {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                    #[cfg(windows)]
                    Err(StoreError::Io(ref err))
                        if matches!(err.raw_os_error(), Some(32 | 33)) && attempt < 120 =>
                    {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                    #[cfg(windows)]
                    Err(StoreError::PrivateBase { ref message, .. })
                        if (message.contains("os error 32") || message.contains("os error 33"))
                            && attempt < 120 =>
                    {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        };

        let extra_removed = purge_extra_sidecars(&vault.db_path)?;
        let removed = pb_report
            .files_removed
            .len()
            .saturating_add(pb_report.dirs_removed.len())
            .saturating_add(extra_removed);

        if pb_report.already_absent && extra_removed == 0 {
            return Err(StoreError::Validation(format!(
                "cannot purge vault '{}' ({}): no local replica found at '{}'",
                vault.vault_name,
                vault.vault_id,
                vault.db_path.display()
            )));
        }

        files_removed = files_removed.saturating_add(removed);
        newly_purged.push(PurgedVaultRecord {
            vault_id: vault.vault_id,
            vault_name: vault.vault_name,
            db_path: vault.db_path,
            share_id: vault.share_id,
            resync_peers: vault.resync_peers,
            virtual_device_endpoint: vault.virtual_device_endpoint,
            purged_at_ms: now_ms,
        });
    }

    // Never persist a plaintext Travel Mode state or purged-vault inventory on disk; remove any
    // pre-existing legacy state file so the traveling device leaves zero Travel Mode footprint.
    let _ = remove_file_if_present(state_file_path)?;

    Ok(TravelPurgeReport {
        kept_vault_ids,
        purged_vaults: newly_purged,
        files_removed,
    })
}

fn default_quickstart_keystore() -> QuickstartKeystore {
    if std::env::var("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .ok()
        .as_deref()
        .map(str::trim)
        == Some("in-memory-test")
    {
        QuickstartKeystore::InMemoryTest
    } else {
        QuickstartKeystore::OsDefault
    }
}

/// Remove any remaining `<db_filename>.privatebase-*` companion sidecars not already removed by
/// `purge_local_replica` (for example `.privatebase-adopt.json`). Never follows symlinks.
fn purge_extra_sidecars(db_path: &Path) -> Result<usize, StoreError> {
    let mut removed = 0usize;
    let (Some(parent), Some(base_name)) = (
        db_path.parent(),
        db_path.file_name().and_then(|n| n.to_str()),
    ) else {
        return Ok(0);
    };
    if !parent.is_dir() {
        return Ok(0);
    }

    let sidecar_prefix = format!("{base_name}.privatebase-");
    for entry_res in fs::read_dir(parent)? {
        let entry = entry_res?;
        let entry_name = entry.file_name();
        let Some(name_str) = entry_name.to_str() else {
            continue;
        };
        if !name_str.starts_with(&sidecar_prefix) {
            continue;
        }
        let entry_path = entry.path();
        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(StoreError::Io(err)),
        };
        if meta.file_type().is_dir() {
            fs::remove_dir_all(&entry_path)?;
            removed = removed.saturating_add(1);
        } else if remove_file_if_present(&entry_path)? {
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}
