// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Frozen [`VaultStore`] persistence trait and shared query filter types (Seam W2-S1).

use serde::{Deserialize, Serialize};

use arxiph_core::ItemType;
use arxiph_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
use arxiph_core::item::{AttachmentMeta, Folder, ItemMetadata, VaultItem};
use arxiph_core::passkey::StoredPasskey;
use arxiph_core::uri::MatchMode;
use arxiph_crypto::SecretBytes;

pub use crate::activity::{ActivityAction, ActivityEvent};
pub use crate::error::StoreError;
pub use crate::history::PasswordHistorySnapshot;
pub use crate::search::{SearchHit, SearchQuery};
pub use crate::tags::TagRecord;
pub use crate::trash::{TRASH_RETENTION_MS, TrashPurgeReport};
pub use crate::watch::ItemChangeEvent;

/// Filter criteria for listing or searching vault items.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemFilter {
    /// Restrict results to one canonical [`ItemType`].
    pub item_type: Option<ItemType>,
    /// Restrict results to items assigned to a specific folder.
    pub folder_id: Option<FolderId>,
    /// Restrict results to items carrying a tag matching this name (case-insensitive).
    pub tag: Option<String>,
    /// Return only items marked as favorites.
    pub favorites_only: bool,
    /// Include soft-deleted (trashed) items alongside active items.
    pub include_trashed: bool,
    /// Return only soft-deleted (trashed) items (takes precedence over `include_trashed`).
    pub trashed_only: bool,
}

impl ItemFilter {
    /// Evaluate whether `meta` satisfies this filter.
    #[must_use]
    pub fn matches_metadata(&self, meta: &ItemMetadata) -> bool {
        if self.trashed_only {
            if !meta.is_deleted() {
                return false;
            }
        } else if !self.include_trashed && meta.is_deleted() {
            return false;
        }

        if let Some(expected_type) = self.item_type
            && meta.item_type != expected_type
        {
            return false;
        }

        if let Some(expected_folder) = self.folder_id
            && meta.folder_id != Some(expected_folder)
        {
            return false;
        }

        if self.favorites_only && !meta.favorite {
            return false;
        }

        if let Some(ref required_tag) = self.tag
            && !meta
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case(required_tag))
        {
            return false;
        }

        true
    }
}

/// Core async persistence interface implemented by [`crate::ArxiphVault`].
#[async_trait::async_trait]
pub trait VaultStore: Send + Sync {
    /// Return the stable [`VaultId`] for this vault (callable while locked).
    fn vault_id(&self) -> VaultId;

    /// Return `true` while the vault is locked and key material is evicted from RAM.
    fn is_locked(&self) -> bool;

    /// List non-secret [`ItemMetadata`] headers matching `filter`.
    async fn list_items(&self, filter: &ItemFilter) -> Result<Vec<ItemMetadata>, StoreError>;

    /// Load and decrypt a complete [`VaultItem`] by `id`.
    async fn get_item(&self, id: ItemId) -> Result<VaultItem, StoreError>;

    /// Insert or update `item`, encrypting its secret payload and syncing indexed metadata.
    async fn put_item(&self, item: &VaultItem, now_ms: u64) -> Result<ItemMetadata, StoreError>;

    /// Soft-delete an item into Trash, stamping `trashed_at_ms = now_ms`.
    async fn trash_item(&self, id: ItemId, now_ms: u64) -> Result<(), StoreError>;

    /// Restore a soft-deleted item from Trash.
    async fn restore_item(&self, id: ItemId, now_ms: u64) -> Result<(), StoreError>;

    /// Permanently delete an item, its child records, and its column history.
    async fn purge_item(&self, id: ItemId) -> Result<(), StoreError>;

    /// Permanently delete items and folders whose trash age reached [`TRASH_RETENTION_MS`].
    async fn purge_expired_trash(&self, now_ms: u64) -> Result<TrashPurgeReport, StoreError>;

    /// Query the unlocked in-memory search index (zero on-disk FTS5).
    async fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, StoreError>;

    /// Match active vault items against `target_uri` using per-URI modes or `default_mode`.
    async fn match_uri(
        &self,
        target_uri: &str,
        default_mode: MatchMode,
    ) -> Result<Vec<ItemMetadata>, StoreError>;

    /// List active (non-trashed) folders.
    async fn list_folders(&self) -> Result<Vec<Folder>, StoreError>;

    /// Create or update a folder.
    async fn upsert_folder(&self, folder: &Folder) -> Result<(), StoreError>;

    /// Delete a folder (replicated delete) and unfile the items in it; the items are kept.
    async fn delete_folder(&self, id: FolderId, now_ms: u64) -> Result<(), StoreError>;

    /// List all defined tags.
    async fn list_tags(&self) -> Result<Vec<TagRecord>, StoreError>;

    /// Create or update a tag definition.
    async fn upsert_tag(&self, tag: &TagRecord) -> Result<(), StoreError>;

    /// Replace the tag assignments for `item_id`.
    async fn set_item_tags(
        &self,
        item_id: ItemId,
        tag_ids: &[uuid::Uuid],
    ) -> Result<(), StoreError>;

    /// Encrypt and store a file attachment for `item_id` as a sealed Private Base blob.
    async fn put_attachment(
        &self,
        item_id: ItemId,
        file_name: &str,
        mime_type: Option<&str>,
        data: &SecretBytes,
        now_ms: u64,
    ) -> Result<AttachmentMeta, StoreError>;

    /// Read and decrypt a file attachment back into zeroizing [`SecretBytes`].
    async fn read_attachment(
        &self,
        item_id: ItemId,
        attachment_id: AttachmentId,
    ) -> Result<SecretBytes, StoreError>;

    /// Delete a file attachment row from `item_id`.
    async fn delete_attachment(
        &self,
        item_id: ItemId,
        attachment_id: AttachmentId,
    ) -> Result<(), StoreError>;

    /// List historical passwords captured in `privatebase_col_history` for `item_id`.
    async fn list_password_history(
        &self,
        item_id: ItemId,
        limit: Option<u32>,
    ) -> Result<Vec<PasswordHistorySnapshot>, StoreError>;

    /// Restore a historical password entry back into `item_id` (updating both secret column
    /// and sealed item payload).
    async fn restore_password_history(
        &self,
        item_id: ItemId,
        entry_id: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// List stored WebAuthn passkeys bound to `rp_id`.
    async fn list_passkeys_for_rp(&self, rp_id: &str) -> Result<Vec<StoredPasskey>, StoreError>;

    /// Save a newly created WebAuthn passkey bound to `item_id`.
    async fn save_passkey(
        &self,
        item_id: ItemId,
        passkey: &StoredPasskey,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    /// Update an existing WebAuthn passkey (enforcing monotone `sign_count`).
    async fn update_passkey(&self, passkey: &StoredPasskey, now_ms: u64) -> Result<(), StoreError>;

    /// Record a metadata-only vault activity event (strictly zero secrets).
    async fn record_activity(&self, event: &ActivityEvent) -> Result<(), StoreError>;

    /// List recent vault activity events, newest first.
    async fn list_activity(&self, limit: usize) -> Result<Vec<ActivityEvent>, StoreError>;
}
