// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Responsive breakpoint classification, mobile/tablet shell state (`ResponsiveState`), lock-screen
//! width adaptation, and deterministic named headless scenes (`RESPONSIVE_SCENES`) for
//! `arxiph-app` (T23 / Seam W4-S6).
//!
//! Viewport tiers derived from `Cx::window_width()` (logical points):
//! - [`LayoutClass::Compact`] (`< 640 pt`): phone single-pane push stack (`List` <-> `Detail`),
//!   bottom tab bar, slide-over navigation `Drawer`, bottom actions `Sheet`, and `SwipeRow` rows.
//! - [`LayoutClass::Medium`] (`640..1024 pt`): tablet 2-pane split (main + detail inspector) with
//!   sidebar collapsed into a slide-over `Drawer`.
//! - [`LayoutClass::Expanded`] (`>= 1024 pt`): desktop 3-pane `SplitView` (untouched).

use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use rune_kit_core::{DrawerState, SheetState, SwipeState};

use crate::state::{
    AppState, NavSection, SceneEntry, ThemeOverride, VaultSession, demo_vault_state,
};

/// Upper bound (exclusive) in logical points for [`LayoutClass::Compact`] (phone) viewports.
pub const COMPACT_MAX_WIDTH: f32 = 640.0;

/// Upper bound (exclusive) in logical points for [`LayoutClass::Medium`] (tablet) viewports.
pub const MEDIUM_MAX_WIDTH: f32 = 1024.0;

/// Minimum touch target size on Compact / Medium viewports (WCAG 2.5.5 / Apple HIG / Material).
pub const MOBILE_TOUCH_TARGET_PT: f32 = 44.0;

/// Canonical phone headless verification viewport size (`--size 390x844`).
pub const PHONE_VIEWPORT_SIZE: (f32, f32) = (390.0, 844.0);

/// Narrow phone floor headless verification viewport size (`--size 320x568`).
pub const PHONE_FLOOR_VIEWPORT_SIZE: (f32, f32) = (320.0, 568.0);

/// Canonical tablet headless verification viewport size (`--size 820x1180`).
pub const TABLET_VIEWPORT_SIZE: (f32, f32) = (820.0, 1180.0);

/// Desktop lock-screen card width in logical points (matching `views/lock_screen.rs`).
const DESKTOP_LOCK_CARD_WIDTH: f32 = 420.0;

/// Total horizontal outer gutter of `lock/root` (`padding(24.0)` on left and right).
const LOCK_ROOT_HORIZONTAL_GUTTER: f32 = 48.0;

/// Responsive layout tier derived from `Cx::window_width()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutClass {
    /// Phone (`< 640 pt`): single-pane stack (`List` <-> `Detail`), bottom tab bar, slide-over
    /// `Drawer`, `SwipeRow` actions.
    Compact,
    /// Tablet (`640..1024 pt`): 2-pane split (main + inspector) with slide-over `Drawer` for
    /// sidebar navigation.
    Medium,
    /// Desktop (`>= 1024 pt`): existing 3-pane `SplitView` (sidebar + list + detail).
    Expanded,
}

/// Active push-stack pane in [`LayoutClass::Compact`] (phone) mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MobilePane {
    #[default]
    List,
    Detail,
}

/// Primary bottom-bar tab buckets in [`LayoutClass::Compact`] (phone) mode (Wave 10 §5.C).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MobileTab {
    #[default]
    Vault,
    Generator,
    Sends,
    Watchtower,
    Settings,
}

impl MobileTab {
    /// All 5 primary phone bottom tabs in left-to-right display order.
    pub const ALL: [Self; 5] = [
        Self::Vault,
        Self::Generator,
        Self::Sends,
        Self::Watchtower,
        Self::Settings,
    ];

    /// Stable kebab-case slug used for `"responsive/tab/{slug}"` widget keys.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Generator => "generator",
            Self::Sends => "sends",
            Self::Watchtower => "watchtower",
            Self::Settings => "settings",
        }
    }

    /// Concise human-readable label rendered under the tab icon.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Vault => "Vault",
            Self::Generator => "Generator",
            Self::Sends => "Sends",
            Self::Watchtower => "Watchtower",
            Self::Settings => "Settings",
        }
    }

    /// Default [`NavSection`] activated when tapping this bottom tab.
    #[must_use]
    pub const fn default_nav(self) -> NavSection {
        match self {
            Self::Vault => NavSection::All,
            Self::Generator => NavSection::Generator,
            Self::Sends => NavSection::Sends,
            Self::Watchtower => NavSection::Watchtower,
            Self::Settings => NavSection::Settings,
        }
    }

    /// Map any [`NavSection`] to its owning primary phone tab bucket.
    ///
    /// Borrows `&NavSection` so `NavSection::SharedVault(String)` (Seam W8-S3) never requires
    /// cloning when computing the active tab.
    #[must_use]
    pub fn for_nav(nav: &NavSection) -> Self {
        match nav {
            NavSection::All
            | NavSection::Favorites
            | NavSection::Trash
            | NavSection::ItemType(_)
            | NavSection::Folder(_)
            | NavSection::Tag(_)
            | NavSection::SharedVault(_)
            | NavSection::Passkeys => Self::Vault,
            NavSection::Generator => Self::Generator,
            NavSection::Sends
            | NavSection::Requests
            | NavSection::SharedVaults
            | NavSection::Contacts
            | NavSection::ContactsInbox => Self::Sends,
            NavSection::Watchtower => Self::Watchtower,
            NavSection::Settings
            | NavSection::ImportExport
            | NavSection::AgentSeats
            | NavSection::AuditTrail
            | NavSection::TravelMode
            | NavSection::EmergencyAccess => Self::Settings,
        }
    }
}

/// Owned responsive shell state embedded on `AppState` (`pub responsive: ResponsiveState`).
#[derive(Debug, Default)]
pub struct ResponsiveState {
    pub nav_drawer: DrawerState,
    pub actions_sheet: SheetState,
    pub swipe_state: SwipeState<ItemId>,
    pub mobile_pane: MobilePane,
    pub mobile_tab: MobileTab,
    pub mobile_search_open: bool,
    /// Quiet horizontal kind-filter chip selection on phone vault lists (`All`, `Favorites`,
    /// `Logins`, `Passkeys`, `SSH`, `Cards`, `Notes`, `API`). `None` shows all items in the
    /// active vault section (unless `mobile_favorites_only` is set).
    pub mobile_kind_filter: Option<ItemType>,
    /// Whether the phone vault list `Favorites` filter chip is active.
    pub mobile_favorites_only: bool,
    /// Optional explicit override for unit tests; live & CLI `--size` scenes use `None` (driven
    /// by `cx.window_width()`).
    pub forced_class: Option<LayoutClass>,
}

impl ResponsiveState {
    /// Open the slide-over navigation [`Drawer`](rune_kit_core::Drawer).
    pub fn open_nav_drawer(&mut self) {
        drop(self.actions_sheet.close());
        drop(self.swipe_state.close());
        drop(self.swipe_state.close_context_menu());
        drop(self.nav_drawer.open());
    }

    /// Close the slide-over navigation [`Drawer`](rune_kit_core::Drawer).
    pub fn close_nav_drawer(&mut self) {
        drop(self.nav_drawer.close());
    }

    /// Push the phone single-pane navigation stack to [`MobilePane::Detail`].
    pub fn open_detail(&mut self) {
        drop(self.nav_drawer.close());
        drop(self.swipe_state.close());
        drop(self.swipe_state.close_context_menu());
        self.mobile_pane = MobilePane::Detail;
    }

    /// Pop the phone single-pane navigation stack back to [`MobilePane::List`].
    pub fn back_to_list(&mut self) {
        drop(self.actions_sheet.close());
        self.mobile_pane = MobilePane::List;
    }

    /// Open the compact bottom actions [`Sheet`](rune_kit_core::Sheet).
    pub fn open_actions_sheet(&mut self) {
        drop(self.nav_drawer.close());
        drop(self.actions_sheet.open());
    }

    /// Close the compact bottom actions [`Sheet`](rune_kit_core::Sheet).
    pub fn close_actions_sheet(&mut self) {
        drop(self.actions_sheet.close());
    }

    /// Synchronize responsive shell state after switching [`NavSection`] (for example from a
    /// `SidebarRow` inside the navigation drawer).
    pub fn on_nav_selected(&mut self, nav: &NavSection) {
        self.close_nav_drawer();
        self.close_actions_sheet();
        drop(self.swipe_state.close());
        drop(self.swipe_state.close_context_menu());
        self.mobile_tab = MobileTab::for_nav(nav);
        self.mobile_pane = MobilePane::List;
        self.mobile_kind_filter = None;
        self.mobile_favorites_only = false;
    }

    /// Dismiss the topmost open responsive overlay (actions sheet, navigation drawer, swipe
    /// context menu, open swipe row, or collapsible mobile search bar).
    ///
    /// Returns `true` when an overlay was dismissed so `on_key_capture` consumes `Escape`.
    pub fn dismiss_overlays(&mut self) -> bool {
        if self.actions_sheet.is_open() {
            drop(self.actions_sheet.close());
            return true;
        }
        if self.nav_drawer.is_visible() {
            drop(self.nav_drawer.close());
            return true;
        }
        if self.swipe_state.context_menu().is_some() {
            drop(self.swipe_state.close_context_menu());
            return true;
        }
        if self.swipe_state.open_row().is_some() {
            drop(self.swipe_state.close());
            return true;
        }
        if self.mobile_search_open {
            self.mobile_search_open = false;
            return true;
        }
        false
    }

    /// Reset all session-bound responsive overlays and navigation state immediately on vault lock.
    pub fn reset_on_lock(&mut self) {
        drop(self.nav_drawer.close());
        drop(self.actions_sheet.close());
        drop(self.swipe_state.close());
        drop(self.swipe_state.close_context_menu());
        self.mobile_pane = MobilePane::List;
        self.mobile_tab = MobileTab::Vault;
        self.mobile_search_open = false;
        self.mobile_kind_filter = None;
        self.mobile_favorites_only = false;
    }
}

/// Classify a viewport width (in logical points) into [`LayoutClass`].
///
/// Non-finite widths fall back safely to [`LayoutClass::Expanded`].
#[must_use]
pub fn layout_class(window_width: f32) -> LayoutClass {
    if !window_width.is_finite() {
        return LayoutClass::Expanded;
    }
    if window_width < COMPACT_MAX_WIDTH {
        LayoutClass::Compact
    } else if window_width < MEDIUM_MAX_WIDTH {
        LayoutClass::Medium
    } else {
        LayoutClass::Expanded
    }
}

/// Resolve effective [`LayoutClass`] honoring `forced` if set, else [`layout_class(window_width)`].
#[must_use]
pub fn effective_layout_class(window_width: f32, forced: Option<LayoutClass>) -> LayoutClass {
    forced.unwrap_or_else(|| layout_class(window_width))
}

/// Compute safe lock-screen card width so `lock_screen::view` never overflows on 390 pt phones
/// (or narrower windows with horizontal safe-area insets).
///
/// `safe_area` follows Rune's `[top, right, bottom, left]` inset order.
#[must_use]
pub fn adapt_lock_screen_width(window_width: f32, safe_area: [f32; 4]) -> f32 {
    if !window_width.is_finite() || window_width <= 0.0 {
        return DESKTOP_LOCK_CARD_WIDTH;
    }
    let safe_right = if safe_area[1].is_finite() {
        safe_area[1].max(0.0)
    } else {
        0.0
    };
    let safe_left = if safe_area[3].is_finite() {
        safe_area[3].max(0.0)
    } else {
        0.0
    };
    let available = (window_width - safe_left - safe_right - LOCK_ROOT_HORIZONTAL_GUTTER).max(0.0);
    available.min(DESKTOP_LOCK_CARD_WIDTH)
}

// ---------------------------------------------------------------------------
// Named Headless Rune Scenes (Contract Section 9.2)
// ---------------------------------------------------------------------------

/// Named Wave 4 + Wave 6 + Wave 8 responsive scenes appended to `state::SCENES` by the integrator.
///
/// Preserves the 4 Wave 4 scenes at indices `0..4`, the 4 Wave 6 compact phone feature scenes at
/// indices `4..8`, and appends the 2 Wave 8 compact phone scenes (`responsive-phone-generator`,
/// `responsive-phone-settings`) at indices `8..10`.
///
/// Each scene keeps `forced_class = None` so it renders in its target responsive tier under
/// `--size 390x844` / `--size 820x1180` AND renders cleanly with 0 overflows at
/// `DEFAULT_WINDOW_SIZE` (`1180x740`).
pub const RESPONSIVE_SCENES: &[SceneEntry] = &[
    ("responsive-phone-list", scene_responsive_phone_list),
    ("responsive-phone-detail", scene_responsive_phone_detail),
    ("responsive-phone-drawer", scene_responsive_phone_drawer),
    ("responsive-tablet-split", scene_responsive_tablet_split),
    (
        "responsive-phone-watchtower",
        scene_responsive_phone_watchtower,
    ),
    (
        "responsive-phone-import-export",
        scene_responsive_phone_import_export,
    ),
    ("responsive-phone-audit", scene_responsive_phone_audit),
    ("responsive-phone-passkeys", scene_responsive_phone_passkeys),
    (
        "responsive-phone-generator",
        scene_responsive_phone_generator,
    ),
    ("responsive-phone-settings", scene_responsive_phone_settings),
];

/// Scene `responsive-phone-list`: Unlocked workspace in phone `Compact` layout showing the
/// mobile top bar, `SwipeRow`-enabled item list, and bottom navigation tab bar. Honors host/CLI
/// `--dark` / `--light` theme polarity.
pub fn scene_responsive_phone_list(state: &mut AppState) {
    state.set_theme_override(None);
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Vault;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-detail`: Unlocked dark workspace in phone `Compact` layout pushed to
/// `MobilePane::Detail` showing the Back header bar and Resend-style Secret Wells.
pub fn scene_responsive_phone_detail(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::Detail;
    state.responsive.mobile_tab = MobileTab::Vault;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-drawer`: Unlocked dark workspace in phone `Compact` layout with the
/// slide-over navigation `Drawer` open over the vault list.
pub fn scene_responsive_phone_drawer(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Vault;
    // Snap drawer immediately on frame 0 in deterministic headless snapshots (zero idle animation).
    state.responsive.nav_drawer.set_reduced_motion(true);
    state.responsive.open_nav_drawer();
    state.responsive.forced_class = None;
}

/// Scene `responsive-tablet-split`: Unlocked dark workspace in tablet `Medium` 2-pane split
/// layout (main list + detail inspector, sidebar collapsed into `Drawer` trigger).
pub fn scene_responsive_tablet_split(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Vault;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-watchtower`: Unlocked dark workspace on `NavSection::Watchtower` in
/// phone `Compact` layout (`390x844`) with health score card, filter chips, opt-in HIBP privacy
/// card, finding cards, and inspector push trigger.
pub fn scene_responsive_phone_watchtower(state: &mut AppState) {
    crate::feature_views_state::scene_views_watchtower(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Watchtower;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-import-export`: Unlocked dark workspace on `NavSection::ImportExport`
/// in phone `Compact` layout (`390x844`) verifying Bitwarden dry-run preview and `"Export Vault"`
/// inspector push -> `MobilePane::Detail`.
pub fn scene_responsive_phone_import_export(state: &mut AppState) {
    crate::feature_views_state::scene_views_import_export(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Settings;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-audit`: Unlocked dark workspace on `NavSection::AuditTrail` in phone
/// `Compact` layout (`390x844`) verifying compact card list replaces the 4-column desktop table
/// with zero horizontal overflow.
pub fn scene_responsive_phone_audit(state: &mut AppState) {
    crate::state::scene_workspace_audit(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Settings;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-passkeys`: Unlocked dark workspace on `NavSection::Passkeys` in phone
/// `Compact` layout (`390x844`) verifying post-quantum `ML-DSA-65` + classical passkey cards and
/// inspector push.
pub fn scene_responsive_phone_passkeys(state: &mut AppState) {
    crate::feature_views_state::scene_views_passkeys(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Vault;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-generator`: Unlocked dark workspace on `NavSection::Generator` in phone
/// `Compact` layout (`390x844`) verifying the standalone Generator tab view and bottom navigation.
pub fn scene_responsive_phone_generator(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut vault = demo_vault_state("Personal Vault");
    let cfg = arxiph_core::generator::PasswordConfig::default();
    let entropy_bits = cfg.estimated_entropy_bits();
    let sample = arxiph_crypto::secret::SecretString::from("Faience-9482!Obsidian#77");
    let score = arxiph_core::strength::estimate_password_strength(&sample, &[]).score;
    vault.views.generator.config = arxiph_core::generator::GeneratorConfig::Password(cfg);
    vault.views.generator.preview = Some(arxiph_core::generator::GeneratedSecret {
        value: sample,
        entropy_bits,
    });
    vault.views.generator.preview_strength = Some(score);
    vault.nav = NavSection::Generator;
    state.session = VaultSession::Unlocked(Box::new(vault));
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Generator;
    state.responsive.forced_class = None;
}

/// Scene `responsive-phone-settings`: Unlocked dark workspace on `NavSection::Settings` in phone
/// `Compact` layout (`390x844`) verifying the unified Settings & About tab view and bottom
/// navigation.
pub fn scene_responsive_phone_settings(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut vault = demo_vault_state("Personal Vault");
    vault.nav = NavSection::Settings;
    state.session = VaultSession::Unlocked(Box::new(vault));
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Settings;
    state.responsive.forced_class = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_class_thresholds_match_frozen_contract() {
        assert_eq!(layout_class(320.0), LayoutClass::Compact);
        assert_eq!(layout_class(PHONE_VIEWPORT_SIZE.0), LayoutClass::Compact);
        assert_eq!(layout_class(639.9), LayoutClass::Compact);
        assert_eq!(layout_class(COMPACT_MAX_WIDTH), LayoutClass::Medium);
        assert_eq!(layout_class(TABLET_VIEWPORT_SIZE.0), LayoutClass::Medium);
        assert_eq!(layout_class(1023.9), LayoutClass::Medium);
        assert_eq!(layout_class(MEDIUM_MAX_WIDTH), LayoutClass::Expanded);
        assert_eq!(layout_class(1180.0), LayoutClass::Expanded);
        assert_eq!(layout_class(f32::NAN), LayoutClass::Expanded);
        assert_eq!(layout_class(f32::INFINITY), LayoutClass::Expanded);
    }

    #[test]
    fn effective_layout_class_honors_forced_override() {
        assert_eq!(
            effective_layout_class(1180.0, Some(LayoutClass::Compact)),
            LayoutClass::Compact
        );
        assert_eq!(
            effective_layout_class(390.0, Some(LayoutClass::Expanded)),
            LayoutClass::Expanded
        );
        assert_eq!(effective_layout_class(820.0, None), LayoutClass::Medium);
    }

    #[test]
    fn adapt_lock_screen_width_clamps_for_phones_and_safe_areas() {
        assert_eq!(adapt_lock_screen_width(1180.0, [0.0; 4]), 420.0);
        assert_eq!(adapt_lock_screen_width(820.0, [0.0; 4]), 420.0);
        assert_eq!(
            adapt_lock_screen_width(390.0, [59.0, 0.0, 34.0, 0.0]),
            342.0
        );
        assert_eq!(
            adapt_lock_screen_width(390.0, [0.0, 44.0, 21.0, 44.0]),
            254.0
        );
        assert_eq!(adapt_lock_screen_width(320.0, [0.0; 4]), 272.0);
        assert_eq!(adapt_lock_screen_width(f32::NAN, [0.0; 4]), 420.0);
        assert_eq!(
            adapt_lock_screen_width(390.0, [f32::NAN, -10.0, 0.0, f32::INFINITY]),
            342.0
        );
    }

    #[test]
    fn responsive_state_overlay_dismiss_priority_and_lock_reset() {
        let mut st = ResponsiveState::default();
        assert!(!st.dismiss_overlays());

        st.mobile_search_open = true;
        st.open_nav_drawer();
        assert!(st.nav_drawer.is_open());

        // Drawer dismisses before search bar.
        assert!(st.dismiss_overlays());
        assert!(!st.nav_drawer.is_open());
        assert!(st.mobile_search_open);

        // Next dismiss closes search bar.
        assert!(st.dismiss_overlays());
        assert!(!st.mobile_search_open);
        assert!(!st.dismiss_overlays());

        // Actions sheet takes top priority over everything else.
        st.open_detail();
        assert_eq!(st.mobile_pane, MobilePane::Detail);
        st.open_actions_sheet();
        assert!(st.actions_sheet.is_open());
        assert!(st.dismiss_overlays());
        assert!(!st.actions_sheet.is_open());

        // Reset on lock clears overlays, search, filter chip, pane, and tab.
        st.open_detail();
        st.open_actions_sheet();
        st.mobile_tab = MobileTab::Settings;
        st.mobile_search_open = true;
        st.mobile_kind_filter = Some(ItemType::Login);
        st.mobile_favorites_only = true;
        st.reset_on_lock();
        assert!(!st.nav_drawer.is_open());
        assert!(!st.actions_sheet.is_open());
        assert_eq!(st.mobile_pane, MobilePane::List);
        assert_eq!(st.mobile_tab, MobileTab::Vault);
        assert!(!st.mobile_search_open);
        assert_eq!(st.mobile_kind_filter, None);
        assert!(!st.mobile_favorites_only);
    }

    #[test]
    fn mobile_tab_nav_mapping_is_consistent() {
        for tab in MobileTab::ALL {
            let nav = tab.default_nav();
            assert_eq!(MobileTab::for_nav(&nav), tab);
            assert!(!tab.slug().is_empty());
            assert!(!tab.label().is_empty());
        }
        assert_eq!(
            MobileTab::for_nav(&NavSection::SharedVault("family-vault".to_owned())),
            MobileTab::Vault
        );
        assert_eq!(
            MobileTab::for_nav(&NavSection::Watchtower),
            MobileTab::Watchtower
        );
        assert_eq!(
            MobileTab::for_nav(&NavSection::TravelMode),
            MobileTab::Settings
        );
        assert_eq!(
            MobileTab::for_nav(&NavSection::EmergencyAccess),
            MobileTab::Settings
        );
    }

    #[test]
    fn on_nav_selected_clears_kind_filter_and_syncs_tab() {
        let mut st = ResponsiveState {
            mobile_kind_filter: Some(ItemType::Card),
            mobile_favorites_only: true,
            ..Default::default()
        };
        st.open_detail();

        st.on_nav_selected(&NavSection::Generator);
        assert_eq!(st.mobile_tab, MobileTab::Generator);
        assert_eq!(st.mobile_pane, MobilePane::List);
        assert_eq!(st.mobile_kind_filter, None);
        assert!(!st.mobile_favorites_only);
    }
}
