// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Where the user was when the vault locked ([`ResumePoint`]), so any unlock (master password,
//! PIN, Face ID / Touch ID, security key, passkey) puts them back: same section, folder or tag,
//! search, open item, and an unsaved edit with its typed values.
//!
//! Held only in memory on [`crate::AppState`] while locked, never written to disk. Revealed
//! fields are not kept (a revealed password comes back masked). Editor buffers are zeroized
//! when the point is dropped. A process restart starts at the vault, as before.

use std::fmt;

use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::VaultItem;

use crate::responsive_state::{MobilePane, MobileTab, ResponsiveState};
use crate::state::{DetailDraft, NavSection, ZeroizingVaultState};

/// Navigation and in-progress edit captured at lock time.
pub struct ResumePoint {
    vault_name: String,
    nav: NavSection,
    selected_id: Option<ItemId>,
    search_text: String,
    /// The item editor, only while an edit was open.
    draft: Option<DetailDraft>,
    /// The never-saved item behind a new-item draft.
    new_item: Option<VaultItem>,
    mobile_pane: MobilePane,
    mobile_tab: MobileTab,
    mobile_kind_filter: Option<ItemType>,
    mobile_favorites_only: bool,
}

/// What [`ResumePoint::apply_to`] put back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restored {
    /// The open item still exists and is selected again (load it when `true` and it is saved).
    pub selection: bool,
}

impl ResumePoint {
    /// Capture `unlocked` (moving out an open edit) and the phone layout before the lock.
    #[must_use]
    pub fn capture(unlocked: &mut ZeroizingVaultState, responsive: &ResponsiveState) -> Self {
        let draft = unlocked
            .detail_draft
            .editing
            .then(|| std::mem::take(&mut unlocked.detail_draft));
        let new_item = if draft.as_ref().is_some_and(|d| d.is_new_unsaved) {
            unlocked.selected_item.take()
        } else {
            None
        };
        Self {
            vault_name: unlocked.vault_name.clone(),
            nav: unlocked.nav.clone(),
            selected_id: unlocked.selected_id,
            search_text: unlocked.search_edit.text.clone(),
            draft,
            new_item,
            mobile_pane: responsive.mobile_pane,
            mobile_tab: responsive.mobile_tab,
            mobile_kind_filter: responsive.mobile_kind_filter,
            mobile_favorites_only: responsive.mobile_favorites_only,
        }
    }

    /// `true` when this point belongs to the vault named `vault_name`.
    #[must_use]
    pub fn is_for(&self, vault_name: &str) -> bool {
        self.vault_name == vault_name
    }

    /// The section to show again (a deleted folder or tag falls back to all items).
    #[must_use]
    pub fn nav_for(&self, st: &ZeroizingVaultState) -> NavSection {
        match &self.nav {
            NavSection::Folder(id) if !st.folders.iter().any(|f| f.id == *id) => NavSection::All,
            NavSection::Tag(id) if !st.tags.iter().any(|t| t.id == *id) => NavSection::All,
            nav => nav.clone(),
        }
    }

    /// Put the section, search, selection, and edit back onto a freshly unlocked `st`. An item
    /// that no longer exists is skipped quietly (the caller selects the list's first item).
    pub fn apply_to(&mut self, st: &mut ZeroizingVaultState) -> Restored {
        st.nav = self.nav_for(st);
        st.search_edit
            .replace_text(std::mem::take(&mut self.search_text));
        st.recompute_filtered();

        if let Some(item) = self.new_item.take()
            && let Some(draft) = self.draft.take()
        {
            st.selected_id = Some(item.metadata.id);
            st.selected_item = Some(item);
            st.detail_draft = draft;
            st.refresh_selected_strength();
            return Restored { selection: true };
        }
        let Some(id) = self
            .selected_id
            .filter(|id| st.items.iter().any(|e| e.metadata.id == *id))
        else {
            return Restored { selection: false };
        };
        st.selected_id = Some(id);
        if let Some(draft) = self.draft.take().filter(|d| d.item_id == Some(id)) {
            st.detail_draft = draft;
        }
        Restored { selection: true }
    }

    /// Put the phone layout back (`selection`: the open item came back, so its pane may show).
    pub fn apply_layout(&self, responsive: &mut ResponsiveState, selection: bool) {
        responsive.mobile_tab = self.mobile_tab;
        responsive.mobile_kind_filter = self.mobile_kind_filter;
        responsive.mobile_favorites_only = self.mobile_favorites_only;
        responsive.mobile_pane = if selection || self.mobile_pane == MobilePane::List {
            self.mobile_pane
        } else {
            MobilePane::List
        };
    }
}

impl Drop for ResumePoint {
    fn drop(&mut self) {
        if let Some(draft) = self.draft.as_mut() {
            draft.clear_and_zeroize();
        }
        self.search_text.clear();
    }
}

impl fmt::Debug for ResumePoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumePoint")
            .field("nav", &self.nav)
            .field("has_selection", &self.selected_id.is_some())
            .field("has_draft", &self.draft.is_some())
            .field("has_new_item", &self.new_item.is_some())
            .finish_non_exhaustive()
    }
}
