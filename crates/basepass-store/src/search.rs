// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unlocked-only, zeroizing in-memory search index (zero on-disk FTS5).
//!
//! All indexed strings live strictly in RAM while the vault is unlocked and are explicitly
//! zeroized and cleared whenever the vault locks or drops.

use std::collections::BTreeMap;

use zeroize::{Zeroize, Zeroizing};

use basepass_core::ids::ItemId;
use basepass_core::item::ItemMetadata;

use crate::traits::ItemFilter;

/// Query specification for [`crate::VaultStore::search`].
#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    /// Free-text search string (case-insensitive whitespace-tokenized prefix/substring match).
    pub text: String,
    /// Structured metadata filter applied before scoring.
    pub filter: ItemFilter,
    /// Optional cap on returned hits.
    pub limit: Option<usize>,
}

/// Ranked search hit pairing non-secret [`ItemMetadata`] with a relevance score.
#[derive(Debug, Clone)]
pub struct SearchHit {
    /// Non-secret metadata header for the matched vault item.
    pub metadata: ItemMetadata,
    /// Higher score indicates a stronger match.
    pub score: u32,
}

struct IndexedEntry {
    metadata: ItemMetadata,
    title_lower: Zeroizing<String>,
    subtitle_lower: Zeroizing<String>,
    domain_lower: Zeroizing<String>,
    uris_lower: Vec<Zeroizing<String>>,
    tags_lower: Vec<Zeroizing<String>>,
}

impl IndexedEntry {
    fn from_metadata(metadata: ItemMetadata) -> Self {
        let title_lower = Zeroizing::new(metadata.title.to_lowercase());
        let subtitle_lower = Zeroizing::new(
            metadata
                .subtitle
                .as_deref()
                .map(str::to_lowercase)
                .unwrap_or_default(),
        );
        let domain_lower = Zeroizing::new(
            metadata
                .primary_domain
                .as_deref()
                .map(str::to_lowercase)
                .unwrap_or_default(),
        );
        let uris_lower = metadata
            .uris
            .iter()
            .map(|u| Zeroizing::new(u.uri.to_lowercase()))
            .collect();
        let tags_lower = metadata
            .tags
            .iter()
            .map(|t| Zeroizing::new(t.to_lowercase()))
            .collect();

        Self {
            metadata,
            title_lower,
            subtitle_lower,
            domain_lower,
            uris_lower,
            tags_lower,
        }
    }

    fn zeroize_metadata(&mut self) {
        self.metadata.title.zeroize();
        if let Some(ref mut s) = self.metadata.subtitle {
            s.zeroize();
        }
        if let Some(ref mut d) = self.metadata.primary_domain {
            d.zeroize();
        }
        for tag in &mut self.metadata.tags {
            tag.zeroize();
        }
        self.metadata.tags.clear();
        for uri in &mut self.metadata.uris {
            uri.uri.zeroize();
        }
        self.metadata.uris.clear();
        for att in &mut self.metadata.attachments {
            att.file_name.zeroize();
            if let Some(ref mut mime) = att.mime_type {
                mime.zeroize();
            }
            att.key_ref.zeroize();
        }
        self.metadata.attachments.clear();
    }

    fn score_tokens(&self, tokens: &[String]) -> Option<u32> {
        if tokens.is_empty() {
            let bonus = u32::from(self.metadata.favorite);
            return Some(1 + bonus);
        }

        let mut total: u32 = 0;
        for token in tokens {
            let mut token_score: u32 = 0;
            if self.title_lower.as_str() == token.as_str() {
                token_score = token_score.saturating_add(100);
            } else if self.title_lower.starts_with(token.as_str()) {
                token_score = token_score.saturating_add(60);
            } else if self.title_lower.contains(token.as_str()) {
                token_score = token_score.saturating_add(40);
            }

            if !self.domain_lower.is_empty() {
                if self.domain_lower.as_str() == token.as_str() {
                    token_score = token_score.saturating_add(35);
                } else if self.domain_lower.contains(token.as_str()) {
                    token_score = token_score.saturating_add(25);
                }
            }

            if !self.subtitle_lower.is_empty() && self.subtitle_lower.contains(token.as_str()) {
                token_score = token_score.saturating_add(25);
            }

            if self.tags_lower.iter().any(|t| t.as_str() == token.as_str()) {
                token_score = token_score.saturating_add(30);
            } else if self.tags_lower.iter().any(|t| t.contains(token.as_str())) {
                token_score = token_score.saturating_add(20);
            }

            if self.uris_lower.iter().any(|u| u.contains(token.as_str())) {
                token_score = token_score.saturating_add(15);
            }

            if token_score == 0 {
                return None;
            }
            total = total.saturating_add(token_score);
        }

        if self.metadata.favorite {
            total = total.saturating_add(5);
        }
        Some(total)
    }
}

impl Drop for IndexedEntry {
    fn drop(&mut self) {
        self.zeroize_metadata();
        self.title_lower.zeroize();
        self.subtitle_lower.zeroize();
        self.domain_lower.zeroize();
        for u in &mut self.uris_lower {
            u.zeroize();
        }
        for t in &mut self.tags_lower {
            t.zeroize();
        }
    }
}

/// Zeroizing RAM-only search index for unlocked vault items.
///
/// Cleared and zeroized immediately when the owning [`crate::BasePassVault`] locks.
#[derive(Default)]
pub struct InMemorySearchIndex {
    entries: BTreeMap<ItemId, IndexedEntry>,
    dirty: bool,
}

impl std::fmt::Debug for InMemorySearchIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemorySearchIndex")
            .field("entry_count", &self.entries.len())
            .field("dirty", &self.dirty)
            .finish()
    }
}

impl InMemorySearchIndex {
    /// Construct an empty index marked dirty so the first read hydrates from SQLite.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            dirty: true,
        }
    }

    /// Number of currently indexed items in RAM.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` if no items are currently cached in RAM.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return `true` if the index needs hydration from SQLite before serving queries.
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Mark the index stale (e.g., after remote sync or unlock) without dropping existing data.
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Zeroize and evict all indexed entries from RAM (invoked immediately on vault lock).
    pub fn clear(&mut self) {
        for mut entry in std::mem::take(&mut self.entries).into_values() {
            entry.zeroize_metadata();
        }
        self.dirty = true;
    }

    /// Replace the entire index with `items` and mark it clean.
    pub fn rebuild(&mut self, items: Vec<ItemMetadata>) {
        self.clear();
        for meta in items {
            let id = meta.id;
            self.entries.insert(id, IndexedEntry::from_metadata(meta));
        }
        self.dirty = false;
    }

    /// Insert or update a single item in the index.
    pub fn upsert(&mut self, metadata: ItemMetadata) {
        let id = metadata.id;
        self.entries
            .insert(id, IndexedEntry::from_metadata(metadata));
    }

    /// Remove an item from the index and zeroize its buffered fields.
    pub fn remove(&mut self, id: ItemId) {
        if let Some(mut entry) = self.entries.remove(&id) {
            entry.zeroize_metadata();
        }
    }

    /// List items matching `filter`, ordered by `updated_at_ms DESC, title ASC, id ASC`.
    #[must_use]
    pub fn list(&self, filter: &ItemFilter) -> Vec<ItemMetadata> {
        let mut results: Vec<ItemMetadata> = self
            .entries
            .values()
            .filter(|entry| filter.matches_metadata(&entry.metadata))
            .map(|entry| entry.metadata.clone())
            .collect();
        results.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.id.cmp(&b.id))
        });
        results
    }

    /// Execute a filtered, scored search over the unlocked RAM index.
    #[must_use]
    pub fn search(&self, query: &SearchQuery) -> Vec<SearchHit> {
        let tokens: Vec<String> = query
            .text
            .split_whitespace()
            .map(str::to_lowercase)
            .filter(|s| !s.is_empty())
            .collect();

        let mut hits: Vec<SearchHit> = self
            .entries
            .values()
            .filter(|entry| query.filter.matches_metadata(&entry.metadata))
            .filter_map(|entry| {
                let score = entry.score_tokens(&tokens)?;
                Some(SearchHit {
                    metadata: entry.metadata.clone(),
                    score,
                })
            })
            .collect();

        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.metadata.updated_at_ms.cmp(&a.metadata.updated_at_ms))
                .then_with(|| a.metadata.title.cmp(&b.metadata.title))
                .then_with(|| a.metadata.id.cmp(&b.metadata.id))
        });

        if let Some(limit) = query.limit {
            hits.truncate(limit);
        }
        hits
    }
}

impl Drop for InMemorySearchIndex {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use basepass_core::ItemType;
    use basepass_core::ids::{ItemId, VaultId};
    use basepass_core::item::{ItemMetadata, LoginUri};

    use super::*;

    fn make_meta(id_byte: u8, title: &str, domain: Option<&str>, updated: u64) -> ItemMetadata {
        let vault_id = VaultId::new_v7(1_700_000_000_000, [1; 10]);
        let item_id = ItemId::new_v7(1_700_000_000_000 + u64::from(id_byte), [id_byte; 10]);
        let mut meta = ItemMetadata::new(item_id, vault_id, ItemType::Login, title, updated);
        meta.primary_domain = domain.map(str::to_owned);
        if let Some(d) = domain {
            meta.uris.push(LoginUri::new(format!("https://{d}"), None));
        }
        meta
    }

    #[test]
    fn search_ranks_exact_title_above_substring_and_respects_filters() {
        let mut index = InMemorySearchIndex::new();
        let mut gh = make_meta(1, "GitHub", Some("github.com"), 100);
        gh.tags.push("dev".to_owned());
        gh.favorite = true;

        let mut gh_corp = make_meta(2, "GitHub Enterprise SSO", Some("corp.example.com"), 200);
        gh_corp.tags.push("work".to_owned());

        let mut trashed = make_meta(3, "GitHub Old", Some("github.com"), 300);
        trashed.deleted_at_ms = Some(250);

        index.rebuild(vec![gh.clone(), gh_corp.clone(), trashed.clone()]);
        assert_eq!(index.len(), 3);
        assert!(!index.is_dirty());

        let hits = index.search(&SearchQuery {
            text: "github".to_owned(),
            filter: ItemFilter::default(),
            limit: None,
        });
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].metadata.id, gh.id);
        assert_eq!(hits[1].metadata.id, gh_corp.id);

        let trashed_hits = index.search(&SearchQuery {
            text: "github".to_owned(),
            filter: ItemFilter {
                trashed_only: true,
                ..ItemFilter::default()
            },
            limit: None,
        });
        assert_eq!(trashed_hits.len(), 1);
        assert_eq!(trashed_hits[0].metadata.id, trashed.id);

        index.clear();
        assert!(index.is_empty());
        assert!(index.is_dirty());
    }
}
