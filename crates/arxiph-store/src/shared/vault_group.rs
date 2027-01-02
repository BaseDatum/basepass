// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Atomic multi-vault [`VaultGroup`] built on Private Base [`LockGroup`].
//!
//! Unites `personal.db` and all open Shared Vaults under one [`LockConfig`] and one atomic
//! lock/unlock boundary so Arxiph never operates in a mixed locked/unlocked multi-vault session.

use std::fmt;
use std::sync::Arc;

use arxiph_core::ids::VaultId;
use arxiph_crypto::SecretString;
use arxiph_crypto::secret::ExposeSecret as _;
use privatebase::{
    DatabaseId, InMemoryKeystore, Keystore, LockConfig, LockGroup, LockReason, MultiDbFailure,
};

use crate::{ArxiphVault, StoreError, VaultStore as _};

/// Report returned by atomic multi-vault `LockGroup` lock/unlock operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultGroupLockReport {
    pub affected_vault_ids: Vec<VaultId>,
    pub skipped_vault_ids: Vec<VaultId>,
}

/// Atomic multi-vault session container uniting `personal.db` and all open Shared Vaults
/// under a single Private Base `LockGroup` (no mixed locked/unlocked multi-vault sessions).
pub struct VaultGroup {
    personal: Arc<ArxiphVault>,
    shared: Vec<Arc<ArxiphVault>>,
    lock_group: LockGroup,
}

impl fmt::Debug for VaultGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shared_ids: Vec<VaultId> = self.shared.iter().map(|v| v.vault_id()).collect();
        f.debug_struct("VaultGroup")
            .field("personal_vault_id", &self.personal.vault_id())
            .field("shared_vault_ids", &shared_ids)
            .field("lock_group_members", &self.lock_group.member_count())
            .finish()
    }
}

impl VaultGroup {
    /// Construct a [`VaultGroup`] rooted at `personal` and governed by `lock_config`.
    pub fn new(personal: Arc<ArxiphVault>, lock_config: LockConfig) -> Result<Self, StoreError> {
        let lock_group = LockGroup::new();
        let cfg_report = lock_group
            .set_lock_config(lock_config)
            .map_err(StoreError::from_privatebase)?;
        ensure_no_failures(&cfg_report.failed)?;
        lock_group
            .add_member(
                personal.privatebase().database_id(),
                personal.lock_controller(),
            )
            .map_err(StoreError::from_privatebase)?;
        Ok(Self {
            personal,
            shared: Vec::new(),
            lock_group,
        })
    }

    /// Register a Shared Vault into this group and bind it to the shared [`LockGroup`].
    ///
    /// Refuses registering the personal vault itself as a shared vault. Re-registering an
    /// already-registered shared `VaultId` replaces its handle idempotently.
    pub fn register_shared(&mut self, vault: Arc<ArxiphVault>) -> Result<(), StoreError> {
        let new_vid = vault.vault_id();
        let new_db_id = vault.privatebase().database_id();
        if new_vid == self.personal.vault_id()
            || new_db_id == self.personal.privatebase().database_id()
        {
            return Err(StoreError::Validation(
                "personal vault is already the root of this VaultGroup".to_owned(),
            ));
        }

        self.lock_group
            .add_member(new_db_id, vault.lock_controller())
            .map_err(StoreError::from_privatebase)?;

        if let Some(existing) = self
            .shared
            .iter_mut()
            .find(|v| v.vault_id() == new_vid || v.privatebase().database_id() == new_db_id)
        {
            *existing = vault;
        } else {
            self.shared.push(vault);
        }
        Ok(())
    }

    /// Unregister a Shared Vault by `vault_id`, detaching it from the underlying [`LockGroup`].
    pub fn unregister_shared(&mut self, vault_id: VaultId) -> Option<Arc<ArxiphVault>> {
        let pos = self.shared.iter().position(|v| v.vault_id() == vault_id)?;
        let removed = self.shared.remove(pos);
        self.lock_group
            .remove_member(removed.privatebase().database_id());
        Some(removed)
    }

    /// Borrow the personal vault handle.
    #[must_use]
    pub fn personal(&self) -> &Arc<ArxiphVault> {
        &self.personal
    }

    /// Borrow the slice of registered Shared Vault handles.
    #[must_use]
    pub fn shared_vaults(&self) -> &[Arc<ArxiphVault>] {
        &self.shared
    }

    /// Borrow the underlying Private Base [`LockGroup`].
    #[must_use]
    pub fn lock_group(&self) -> &LockGroup {
        &self.lock_group
    }

    /// Atomically lock `personal.db` and every registered Shared Vault via Private Base
    /// [`LockGroup::lock_all`], wiping all in-memory search indexes.
    pub fn lock_all(&self) -> Result<VaultGroupLockReport, StoreError> {
        // If a member enrolled a master password after `new`/`register_shared`, apply the group's
        // enabled `LockConfig` to any unlocked, not-yet-enabled member before locking.
        let cfg = self.lock_group.lock_config();
        if cfg.enabled {
            for vault in self.all_vaults() {
                if !vault.is_locked() && !vault.lock_controller().is_enabled() {
                    let has_gates = vault
                        .privatebase()
                        .list_key_gates()
                        .is_ok_and(|gates| !gates.is_empty());
                    if has_gates {
                        let _ = vault.privatebase().set_lock_config(cfg.clone());
                    }
                }
            }
        }

        let pb_report = self.lock_group.lock_all(LockReason::Manual);

        // Immediately wipe in-memory search indexes on every vault that locked.
        for (db_id, _) in &pb_report.transitioned {
            if let Some(vault) = self.vault_for_database_id(*db_id) {
                vault.clear_search_index();
            }
        }
        for db_id in &pb_report.unchanged {
            if let Some(vault) = self.vault_for_database_id(*db_id)
                && vault.is_locked()
            {
                vault.clear_search_index();
            }
        }

        ensure_no_failures(&pb_report.failed)?;
        Ok(self.map_lock_report(
            &pb_report.transitioned,
            &pb_report.unchanged,
            &pb_report.skipped,
        ))
    }

    /// Atomically unlock `personal.db` and every locked Shared Vault using `password`.
    ///
    /// Enforces the no-mixed-session invariant: if any member fails to unlock (for example wrong
    /// password `E7202` or rate limit `E7203`), every vault unlocked during this sweep is
    /// immediately re-locked and its search index wiped before returning the error.
    pub fn unlock_all_with_password(
        &self,
        password: &SecretString,
    ) -> Result<VaultGroupLockReport, StoreError> {
        let fallback_storage = InMemoryKeystore::new();
        let personal_ks = self.personal.lock_controller().keystore();
        let fallback: &dyn Keystore = personal_ks.as_deref().unwrap_or(&fallback_storage);

        let staged: Vec<(Arc<ArxiphVault>, crate::park_drain::StagedParkSlot)> = self
            .all_vaults()
            .filter_map(|v| {
                let slot = v.stage_park_store_for_unlock()?;
                Some((Arc::clone(v), slot))
            })
            .collect();

        let pb_report = self.lock_group.unlock_all_with_password(
            password.expose_secret().as_bytes(),
            false,
            fallback,
        );

        if !pb_report.failed.is_empty() {
            for (v, slot) in staged {
                v.restore_staged_park_slot(slot);
            }
            // Roll back any vaults unlocked during this sweep to preserve atomic lock state.
            for (db_id, _) in &pb_report.transitioned {
                if let Some(vault) = self.vault_for_database_id(*db_id) {
                    let _ = vault.lock();
                    vault.clear_search_index();
                }
            }
            ensure_no_failures(&pb_report.failed)?;
        } else {
            for (_, slot) in staged {
                slot.commit();
            }
        }

        // Rehydrate schema, vault_id, and RAM search indexes for every newly unlocked vault.
        for (db_id, _) in &pb_report.transitioned {
            if let Some(vault) = self.vault_for_database_id(*db_id)
                && let Err(err) = vault.on_unlocked()
            {
                for (rollback_id, _) in &pb_report.transitioned {
                    if let Some(v) = self.vault_for_database_id(*rollback_id) {
                        let _ = v.lock();
                        v.clear_search_index();
                    }
                }
                return Err(err);
            }
        }

        Ok(self.map_lock_report(
            &pb_report.transitioned,
            &pb_report.unchanged,
            &pb_report.skipped,
        ))
    }

    fn all_vaults(&self) -> impl Iterator<Item = &Arc<ArxiphVault>> {
        std::iter::once(&self.personal).chain(self.shared.iter())
    }

    fn vault_for_database_id(&self, db_id: DatabaseId) -> Option<&Arc<ArxiphVault>> {
        self.all_vaults()
            .find(|vault| vault.privatebase().database_id() == db_id)
    }

    fn vault_id_for_database_id(&self, db_id: DatabaseId) -> VaultId {
        self.vault_for_database_id(db_id).map_or_else(
            || crate::vault::vault_id_from_database_id(db_id),
            |v| v.vault_id(),
        )
    }

    fn map_lock_report(
        &self,
        transitioned: &[(DatabaseId, privatebase::LockStateEvent)],
        unchanged: &[DatabaseId],
        skipped: &[privatebase::SkippedDatabase],
    ) -> VaultGroupLockReport {
        let mut affected_vault_ids = Vec::with_capacity(transitioned.len());
        for (db_id, _) in transitioned {
            affected_vault_ids.push(self.vault_id_for_database_id(*db_id));
        }

        let mut skipped_vault_ids = Vec::with_capacity(skipped.len() + unchanged.len());
        for entry in skipped {
            skipped_vault_ids.push(self.vault_id_for_database_id(entry.database_id));
        }
        for db_id in unchanged {
            skipped_vault_ids.push(self.vault_id_for_database_id(*db_id));
        }

        VaultGroupLockReport {
            affected_vault_ids,
            skipped_vault_ids,
        }
    }
}

fn ensure_no_failures(failures: &[MultiDbFailure]) -> Result<(), StoreError> {
    let Some(first) = failures.first() else {
        return Ok(());
    };
    let summary = failures
        .iter()
        .map(|f| format!("{}: [E{}] {}", f.database_name, f.code, f.message))
        .collect::<Vec<_>>()
        .join("; ");
    Err(StoreError::PrivateBase {
        code: first.code,
        message: format!("vault group operation failed: {summary}"),
    })
}
