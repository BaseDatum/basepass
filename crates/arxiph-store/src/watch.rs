// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reactive change notifications, Private Base `watch()` SQL queries, and lock-state
//! cache-eviction listener.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use privatebase::{
    LockState, LockStateEvent, LockStateListener, PrivateBase, Watch, WatchEvent, WatchGuard,
};
use tokio::sync::broadcast;

use crate::error::StoreError;
use crate::search::InMemorySearchIndex;

/// Broadcast channel capacity for [`ItemChangeEvent`] notifications.
pub(crate) const CHANGE_CHANNEL_CAPACITY: usize = 256;

/// Non-secret SQL projection watched by [`crate::ArxiphVault::watch_items_query`].
///
/// Deliberately excludes all declared secret columns so Private Base's live-query engine
/// accepts the query without `E1000` (`refuse_secret_column_reads`).
pub const WATCH_ITEMS_SQL: &str = "SELECT id, item_type, folder_id, title, subtitle, icon_hint, \
     favorite, reprompt, has_totp, key_version, rev, use_count, last_used_at_ms, \
     password_changed_at_ms, created_at_ms, updated_at_ms, trashed_at_ms \
     FROM vault_items \
     ORDER BY updated_at_ms DESC, id ASC";

/// Minimal non-secret SQL projection used internally to detect remote/local mutations to
/// `vault_items` and mark the unlocked RAM search index dirty.
const INTERNAL_ITEMS_WATCH_SQL: &str =
    "SELECT id, rev, updated_at_ms, trashed_at_ms FROM vault_items";

/// High-level change events broadcast by [`crate::ArxiphVault::subscribe_changes`].
#[derive(Debug, Clone)]
pub enum ItemChangeEvent {
    /// Vault locked; all in-RAM secret handles and search cache entries have been evicted.
    VaultLocked,
    /// Vault unlocked; callers should refresh views and re-subscribe to any blob streams.
    VaultUnlocked,
    /// One or more vault items were inserted, updated, trashed, restored, or purged.
    ItemsChanged { revision: u64 },
    /// Folders were created, renamed, or deleted.
    FoldersChanged,
    /// Tags or item-tag assignments changed.
    TagsChanged,
    /// Sends were created, updated, expired, or revoked.
    SendsChanged,
    /// Data Requests or submissions changed.
    RequestsChanged,
    /// A metadata-only vault activity event was recorded.
    ActivityRecorded,
    /// A sealed blob finished arriving from a peer device.
    BlobArrived { blob_id: String },
    /// Contact nicknames or the share-by-handle delivery log changed.
    ContactsChanged,
}

/// Lock-state listener that immediately zeroizes and evicts the in-memory search index on
/// lock and broadcasts [`ItemChangeEvent::VaultLocked`] / [`ItemChangeEvent::VaultUnlocked`].
pub(crate) struct VaultLockListener {
    search_index: Arc<RwLock<InMemorySearchIndex>>,
    changes_tx: broadcast::Sender<ItemChangeEvent>,
}

impl VaultLockListener {
    pub(crate) fn new(
        search_index: Arc<RwLock<InMemorySearchIndex>>,
        changes_tx: broadcast::Sender<ItemChangeEvent>,
    ) -> Self {
        Self {
            search_index,
            changes_tx,
        }
    }
}

impl LockStateListener for VaultLockListener {
    fn on_lock_state_change(&self, event: LockStateEvent) {
        match event.state {
            LockState::Locked => {
                let mut idx = self
                    .search_index
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                idx.clear();
                let _ = self.changes_tx.send(ItemChangeEvent::VaultLocked);
            }
            LockState::Unlocked => {
                let mut idx = self
                    .search_index
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                idx.mark_dirty();
                let _ = self.changes_tx.send(ItemChangeEvent::VaultUnlocked);
            }
            LockState::Unlocking => {}
        }
    }
}

/// Open a caller-owned Private Base [`Watch`] stream over non-secret `vault_items` columns.
pub(crate) fn watch_items_query(pb: &PrivateBase) -> Result<Watch, StoreError> {
    pb.watch(WATCH_ITEMS_SQL, ())
        .map_err(StoreError::from_privatebase)
}

/// Install an internal [`WatchGuard`] on `vault_items` so remote CRDT updates mark the RAM
/// search index dirty and emit [`ItemChangeEvent::ItemsChanged`].
pub(crate) fn install_internal_items_watch(
    pb: &PrivateBase,
    search_index: Arc<RwLock<InMemorySearchIndex>>,
    changes_tx: broadcast::Sender<ItemChangeEvent>,
    revision: Arc<AtomicU64>,
) -> Option<WatchGuard> {
    let watch = pb.watch(INTERNAL_ITEMS_WATCH_SQL, ()).ok()?;
    let mut seen_initial = false;
    let guard = watch.on_event(move |event| match event {
        WatchEvent::Rows(_) => {
            // Always mark the RAM search index dirty even on the initial snapshot so rows
            // synced between `initialize_unlocked` and watch activation are never missed.
            let mut idx = search_index
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            idx.mark_dirty();
            drop(idx);
            if !seen_initial {
                seen_initial = true;
                return;
            }
            let rev = revision.fetch_add(1, Ordering::AcqRel) + 1;
            let _ = changes_tx.send(ItemChangeEvent::ItemsChanged { revision: rev });
        }
        WatchEvent::Locked => {
            let mut idx = search_index
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            idx.clear();
        }
        WatchEvent::Failed(_) => {}
    });
    Some(guard)
}
