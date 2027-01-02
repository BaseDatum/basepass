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

/// Reduced broadcast channel capacity for memory-bound mobile / AutoFill extension profiles.
pub(crate) const MOBILE_CHANGE_CHANNEL_CAPACITY: usize = 16;

/// Non-secret SQL projection watched by [`crate::ArxiphVault::watch_items_query`].
///
/// Deliberately excludes all declared secret columns so Private Base's live-query engine
/// accepts the query without `E1000` (`refuse_secret_column_reads`).
pub const WATCH_ITEMS_SQL: &str = "SELECT id, item_type, folder_id, title, subtitle, icon_hint, \
     favorite, reprompt, has_totp, key_version, rev, use_count, last_used_at_ms, \
     password_changed_at_ms, created_at_ms, updated_at_ms, trashed_at_ms \
     FROM vault_items \
     ORDER BY updated_at_ms DESC, id ASC";

/// A group of displayed data kept live by one Private Base `watch()` query.
///
/// Each surface's SQL is a `UNION ALL` of non-secret projections over every synced table the
/// surface reads, so a row inserted, changed or deleted by sync (or locally) changes the watched
/// result and fires the watch. Secret columns are never selected (`E1000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LiveSurface {
    /// The unlocked vault snapshot: item list and detail (URIs, custom fields, passkeys,
    /// attachments), folders, folder membership and counts, tags, favourites, trash, search,
    /// activity feed, vault name and security level.
    Vault,
    /// Sends list.
    Sends,
    /// Sensitive-data Requests and their submissions.
    Requests,
    /// Contact nicknames and the share-by-handle delivery log.
    Contacts,
    /// Emergency Access grants.
    EmergencyAccess,
    /// Travel Mode policies.
    TravelMode,
    /// Device names (Private Base `_privatebase_device_names`, see [`crate::device_names`]):
    /// device lists, Sync & devices, and the recovery center's enrolled devices. The engine
    /// creates the table on the first name write, so this watch installs after that.
    DeviceNames,
    /// This account's handle (claimed, published, released), the handle directory monitor
    /// cache (last check, alarm) and the blind-token wallet, all kept by Private Base in its
    /// `_privatebase_handle_*` tables. Fires when a monitor run marks the handle published,
    /// when another device's claim syncs in, and when lookups spend or refill tokens.
    Handles,
}

impl LiveSurface {
    /// Every surface, in install order.
    pub const ALL: [Self; 8] = [
        Self::Vault,
        Self::Sends,
        Self::Requests,
        Self::Contacts,
        Self::EmergencyAccess,
        Self::TravelMode,
        Self::DeviceNames,
        Self::Handles,
    ];

    /// The non-secret watch SQL for this surface.
    #[must_use]
    pub const fn watch_sql(self) -> &'static str {
        match self {
            Self::Vault => VAULT_SURFACE_WATCH_SQL,
            Self::Sends => SENDS_SURFACE_WATCH_SQL,
            Self::Requests => REQUESTS_SURFACE_WATCH_SQL,
            Self::Contacts => CONTACTS_SURFACE_WATCH_SQL,
            Self::EmergencyAccess => EMERGENCY_SURFACE_WATCH_SQL,
            Self::TravelMode => TRAVEL_SURFACE_WATCH_SQL,
            Self::DeviceNames => DEVICE_NAMES_WATCH_SQL,
            Self::Handles => HANDLES_SURFACE_WATCH_SQL,
        }
    }
}

const VAULT_SURFACE_WATCH_SQL: &str = "\
SELECT 'vault_items' AS t, id AS k, rev || '|' || updated_at_ms || '|' || trashed_at_ms || '|' \
    || IFNULL(folder_id, '') || '|' || title || '|' || IFNULL(subtitle, '') || '|' || favorite \
    || '|' || item_type || '|' || created_at_ms || '|' || key_version AS v FROM vault_items \
UNION ALL SELECT 'folders', id, name || '|' || updated_at_ms || '|' || trashed_at_ms || '|' \
    || created_at_ms || '|' || sort_order FROM folders \
UNION ALL SELECT 'tags', id, name || '|' || IFNULL(color, '') || '|' || created_at_ms FROM tags \
UNION ALL SELECT 'item_tags', item_id || '/' || tag_id, '' FROM item_tags \
UNION ALL SELECT 'item_uris', id, item_id || '|' || uri || '|' || match_type || '|' || sort_order \
    FROM item_uris \
UNION ALL SELECT 'item_custom_fields', id, item_id || '|' || field_type || '|' || label || '|' \
    || value_plain || '|' || sort_order || '|' || updated_at_ms FROM item_custom_fields \
UNION ALL SELECT 'item_passkeys', id, item_id || '|' || rp_id || '|' || IFNULL(user_name, '') \
    || '|' || sign_count || '|' || last_used_at_ms FROM item_passkeys \
UNION ALL SELECT 'item_attachments', id, item_id || '|' || file_name || '|' || size_bytes || '|' \
    || created_at_ms FROM item_attachments \
UNION ALL SELECT 'vault_meta', singleton, vault_id || '|' || vault_name || '|' || security_level \
    || '|' || key_version || '|' || updated_at_ms FROM vault_meta \
UNION ALL SELECT * FROM (SELECT 'activity_events', id, action || '|' || occurred_at_ms \
    FROM activity_events ORDER BY occurred_at_ms DESC, id DESC LIMIT 100)";

const SENDS_SURFACE_WATCH_SQL: &str = "\
SELECT 'sends' AS t, id AS k, name || '|' || status || '|' || opens || '|' || IFNULL(max_opens, '') \
    || '|' || IFNULL(expires_at_ms, '') || '|' || revoked_at_ms || '|' || created_at_ms AS v \
    FROM sends \
UNION ALL SELECT 'send_payloads', id, title || '|' || created_at_ms FROM send_payloads";

const REQUESTS_SURFACE_WATCH_SQL: &str = "\
SELECT 'data_requests' AS t, id AS k, title || '|' || status || '|' || submission_count || '|' \
    || expires_at_ms || '|' || revoked_at_ms || '|' || created_at_ms AS v FROM data_requests \
UNION ALL SELECT 'data_request_submissions', id, request_id || '|' || IFNULL(imported_item_id, '') \
    || '|' || received_at_ms FROM data_request_submissions";

const CONTACTS_SURFACE_WATCH_SQL: &str = "\
SELECT 'contact_labels' AS t, * FROM (SELECT rowid AS k, '' AS v FROM contact_labels) \
UNION ALL SELECT 'contact_deliveries', rowid, '' FROM contact_deliveries";

const EMERGENCY_SURFACE_WATCH_SQL: &str = "SELECT rowid FROM emergency_access_grants";

const TRAVEL_SURFACE_WATCH_SQL: &str = "SELECT rowid FROM travel_mode_policies";

const DEVICE_NAMES_WATCH_SQL: &str = "SELECT hex(device_id) AS k, name || '|' || updated_at_unix_ms AS v FROM _privatebase_device_names";
/// Private Base's handle state, directory-monitor cache and token wallet (created by
/// `handles().configure()`). The blobs are selected so any rewrite changes the result, even
/// within the same second (`updated_at_unix_secs` alone would not).
const HANDLES_SURFACE_WATCH_SQL: &str = "\
SELECT 'state' AS t, app_id AS k, state_blob AS v FROM _privatebase_handle_state \
UNION ALL SELECT 'log_cache', app_id, cache_blob FROM _privatebase_handle_log_cache \
UNION ALL SELECT 'tokens', app_id, COUNT(*) FROM _privatebase_handle_tokens GROUP BY app_id";

/// Open a caller-owned Private Base [`Watch`] over `surface`'s synced tables.
pub(crate) fn watch_surface(pb: &PrivateBase, surface: LiveSurface) -> Result<Watch, StoreError> {
    pb.watch(surface.watch_sql(), ())
        .map_err(StoreError::from_privatebase)
}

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
