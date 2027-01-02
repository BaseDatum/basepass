// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure Rune view tree for Arxiph: Faience eclipse lock screen, 3-pane vault workspace,
//! Resend-style Secret Wells, BP-48 Agent Seats management, and unified Audit Trail.

pub mod account_settings;
pub mod agent_secrets;
pub mod attachments;
pub mod audit;
pub mod camera_scan;
pub mod components;
pub mod contacts;
pub mod contacts_inbox;
pub mod contacts_modals;
pub mod detail;
pub mod emergency_access;
pub mod first_sync;
pub mod generator;
pub mod import_export;
pub mod lock_screen;
pub mod onboarding;
pub mod passkeys;
pub mod recovery_center;
pub mod requests;
pub mod responsive;
pub mod seats;
pub mod sends;
pub mod settings;
pub mod share_to_contact;
pub mod shared_vaults;
pub mod sidebar;
pub mod sync_diagnostics;
pub mod sync_scan;
pub mod totp_well;
pub mod travel_mode;
pub mod watchtower;
pub mod workspace;

use arxiph_theme::{ArxiphExt, KitCx};
use rune::{Cx, El, col};

use crate::state::{AppState, VaultSession};

/// Root pure Rune view function (`fn(&AppState, &mut Cx<AppState>) -> El`).
///
/// Scopes Arxiph's reactive [`KitTheme`](arxiph_theme::KitTheme), dispatches cleanly between
/// [`VaultSession::Locked`] and [`VaultSession::Unlocked`], and mounts all dialogs/overlays at the
/// root via [`rune_kit_core::root`] so popovers and modals escape clipping ancestors.
#[must_use]
pub fn view(state: &AppState, cx: &mut Cx<AppState>) -> El {
    cx.with_kit(&state.theme, |cx| {
        let kit = cx.kit();
        let ext = kit.ext::<ArxiphExt>();
        let mut layer: Vec<El> = Vec::new();

        let body = match &state.session {
            VaultSession::Onboarding(ob) => onboarding::view(state, ob, cx, &kit, &ext, &mut layer),
            VaultSession::Locked(locked) => {
                lock_screen::view(state, locked, cx, &kit, &ext, &mut layer)
            }
            VaultSession::Unlocked(_)
                if let Some(fs) = state.first_sync.as_ref().filter(|f| f.gates_workspace()) =>
            {
                first_sync::view(state, fs, cx, &kit, &ext)
            }
            VaultSession::Unlocked(unlocked) => {
                workspace::view(state, unlocked, cx, &kit, &ext, &mut layer)
            }
        };

        // The sidebar carries the update affordance once unlocked; before that, float it.
        let body = match state.desktop.update.ready_version() {
            Some(version) if !matches!(state.session, VaultSession::Unlocked(_)) => col()
                .key("app/update-host")
                .w_full()
                .h_full()
                .child(body.grow(1.0).min_h(0.0))
                .child(
                    sidebar::update_ready_button(version, false, &kit)
                        .key("app/update-ready")
                        .w(220.0)
                        .fill(kit.c.layer_02)
                        .pin(None, None, Some(16.0), Some(16.0)),
                ),
            _ => body,
        };

        camera_scan::mount(state, &kit, &ext, &mut layer);
        rune_kit_core::root(body, layer)
    })
}
