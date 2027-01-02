// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Travel Mode selective local vault purge and Private Base re-sync (`T39`, Seam W4-S4).
//!
//! Safety invariants:
//! - **Zero CRDT delete tombstones:** Enabling Travel Mode closes non-travel [`ArxiphVault`]
//!   handles and removes local SQLite files (`.db`, `-wal`, `-shm`, `-journal`, `.privatebase*`
//!   sidecars, and `.blobs`) without issuing SQL `DELETE` statements so remote Private Base
//!   replicas and peer devices keep 100% of items intact.
//! - **Safe-by-default personal vault:** `personal.db` defaults to `safe_for_travel = true`,
//!   while secondary/shared vaults default to `safe_for_travel = false` (configurable per vault
//!   in the synced `travel_mode_policies` table). Purging the last remaining safe vault is
//!   refused unless explicitly opted in.
//! - **Secret-free manifest:** The local state file stores only re-sync coordinates (vault ID,
//!   path, peers, VD endpoint) with owner-only `0o600` permissions on Unix and zero secret bytes.

pub mod audit;
pub mod policy;
pub mod purge;
pub mod restore;

use std::fmt;
use std::path::{Path, PathBuf};

use arxiph_core::ids::VaultId;

use crate::{ArxiphVault, StoreError, VaultStore as _};

pub use audit::{
    SignedTravelAuditManifest, TRAVEL_AUDIT_SIG_CONTEXT, sign_travel_audit_manifest,
    verify_travel_audit_manifest,
};
pub use policy::{
    TRAVEL_MODE_DDL, TRAVEL_MODE_TABLE, VaultTravelPolicy, ensure_schema, travel_mode_merge_rules,
    validate_travel_mode_table,
};
pub use purge::{
    ManagedLocalVault, PurgedVaultRecord, TravelModeState, TravelPurgeReport, TravelRestoreReport,
};

/// Selective local vault purge and re-sync manager for Travel Mode (`T39`).
///
/// Safety invariants:
/// - **Zero CRDT delete tombstones:** Enabling Travel Mode closes non-travel [`ArxiphVault`]
///   handles and removes local SQLite files (`.db`, `-wal`, `-shm`, `-journal`, `.privatebase*`
///   sidecars) WITHOUT issuing SQL `DELETE` statements, so remote Private Base replicas and
///   other synced devices retain 100% of items untouched.
/// - **Refuses purging the last remaining safe vault** unless at least one vault stays local
///   (or caller explicitly calls [`Self::enable_travel_mode_with_options`] with
///   `allow_purge_all: true`).
/// - **Re-sync:** Disabling Travel Mode re-opens each purged vault with `PrivateBase::open_with`
///   (using stored `resync_peers` / `virtual_device_endpoint` / caller-supplied
///   [`crate::VaultOpenOptions`] builder) and verifies restored state cleanly.
pub struct TravelModeManager<'a> {
    personal_vault: &'a ArxiphVault,
    state_file_path: PathBuf,
}

impl fmt::Debug for TravelModeManager<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TravelModeManager")
            .field("personal_vault_id", &self.personal_vault.vault_id())
            .field("state_file_path", &self.state_file_path)
            .finish()
    }
}

impl<'a> TravelModeManager<'a> {
    /// Construct a [`TravelModeManager`] backed by `personal_vault` and storing device-local
    /// Travel Mode coordinates at `state_file_path`.
    #[must_use]
    pub fn new(personal_vault: &'a ArxiphVault, state_file_path: impl Into<PathBuf>) -> Self {
        Self {
            personal_vault,
            state_file_path: state_file_path.into(),
        }
    }

    /// Borrow the configured device-local Travel Mode state manifest path.
    #[must_use]
    pub fn state_file_path(&self) -> &Path {
        &self.state_file_path
    }

    /// Idempotently initialize and register the CRDT-compliant `travel_mode_policies` table.
    pub fn ensure_schema(&self) -> Result<(), StoreError> {
        self.personal_vault.ensure_unlocked()?;
        policy::ensure_schema(self.personal_vault.privatebase())
    }

    /// Set whether `vault_id` is marked `safe_for_travel` in `travel_mode_policies`.
    pub fn set_vault_safe_for_travel(
        &self,
        vault_id: VaultId,
        vault_name: &str,
        share_id: Option<&str>,
        safe_for_travel: bool,
        now_ms: u64,
    ) -> Result<VaultTravelPolicy, StoreError> {
        policy::set_vault_safe_for_travel(
            self.personal_vault,
            vault_id,
            vault_name,
            share_id,
            safe_for_travel,
            now_ms,
        )
    }

    /// List all persisted per-vault Travel Mode policies from `travel_mode_policies`.
    pub fn list_policies(&self) -> Result<Vec<VaultTravelPolicy>, StoreError> {
        policy::list_policies(self.personal_vault)
    }

    /// Load the device-local Travel Mode manifest from disk (returning default inactive state if
    /// not yet created).
    pub fn load_state(&self) -> Result<TravelModeState, StoreError> {
        restore::load_state_file(&self.state_file_path)
    }

    /// Enable Travel Mode and locally purge every vault not marked `safe_for_travel`, refusing to
    /// purge the last remaining safe vault on the device.
    pub async fn enable_travel_mode(
        &self,
        managed_vaults: Vec<ManagedLocalVault>,
        now_ms: u64,
    ) -> Result<TravelPurgeReport, StoreError> {
        purge::enable_travel_mode_with_options(
            self.personal_vault,
            &self.state_file_path,
            managed_vaults,
            now_ms,
            false,
        )
        .await
    }

    /// Enable Travel Mode with explicit `allow_purge_all` override when the caller intentionally
    /// opts into removing every local vault from this device.
    pub async fn enable_travel_mode_with_options(
        &self,
        managed_vaults: Vec<ManagedLocalVault>,
        now_ms: u64,
        allow_purge_all: bool,
    ) -> Result<TravelPurgeReport, StoreError> {
        purge::enable_travel_mode_with_options(
            self.personal_vault,
            &self.state_file_path,
            managed_vaults,
            now_ms,
            allow_purge_all,
        )
        .await
    }

    /// Disable Travel Mode, re-opening each caller-supplied purged vault record (from an
    /// off-device or remote restore source) via `open_for_resync` to trigger Private Base re-sync
    /// and cleanly closing the reopened handles once initialized on disk.
    pub async fn disable_travel_mode<F>(
        &self,
        purged_vaults: &[PurgedVaultRecord],
        now_ms: u64,
        open_for_resync: F,
    ) -> Result<TravelRestoreReport, StoreError>
    where
        F: FnMut(&PurgedVaultRecord) -> crate::VaultOpenOptions,
    {
        let (report, reopened_vaults) = restore::disable_travel_mode_open(
            self.personal_vault,
            &self.state_file_path,
            purged_vaults,
            now_ms,
            open_for_resync,
        )
        .await?;
        for vault in reopened_vaults {
            vault.close().await;
        }
        Ok(report)
    }

    /// Disable Travel Mode and return the live re-opened [`ArxiphVault`] handles alongside
    /// the [`TravelRestoreReport`] (useful when keeping P2P/VD sync sessions running immediately).
    pub async fn disable_travel_mode_open<F>(
        &self,
        purged_vaults: &[PurgedVaultRecord],
        now_ms: u64,
        open_for_resync: F,
    ) -> Result<(TravelRestoreReport, Vec<ArxiphVault>), StoreError>
    where
        F: FnMut(&PurgedVaultRecord) -> crate::VaultOpenOptions,
    {
        restore::disable_travel_mode_open(
            self.personal_vault,
            &self.state_file_path,
            purged_vaults,
            now_ms,
            open_for_resync,
        )
        .await
    }
}
