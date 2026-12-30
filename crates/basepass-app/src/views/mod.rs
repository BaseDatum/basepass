// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure Rune view tree for BasePass: Faience eclipse lock screen, 3-pane vault workspace,
//! Resend-style Secret Wells, BP-48 Agent Seats management, and unified Audit Trail.

pub mod attachments;
pub mod audit;
pub mod components;
pub mod detail;
pub mod generator;
pub mod import_export;
pub mod lock_screen;
pub mod passkeys;
pub mod requests;
pub mod responsive;
pub mod seats;
pub mod sends;
pub mod settings;
pub mod shared_vaults;
pub mod sidebar;
pub mod totp_well;
pub mod watchtower;
pub mod workspace;

use basepass_theme::{BasePassExt, KitCx};
use rune::{Cx, El};

use crate::state::{AppState, VaultSession};

/// Root pure Rune view function (`fn(&AppState, &mut Cx<AppState>) -> El`).
///
/// Scopes BasePass's reactive [`KitTheme`](basepass_theme::KitTheme), dispatches cleanly between
/// [`VaultSession::Locked`] and [`VaultSession::Unlocked`], and mounts all dialogs/overlays at the
/// root via [`rune_kit_core::root`] so popovers and modals escape clipping ancestors.
#[must_use]
pub fn view(state: &AppState, cx: &mut Cx<AppState>) -> El {
    cx.with_kit(&state.theme, |cx| {
        let kit = cx.kit();
        let ext = kit.ext::<BasePassExt>();
        let mut layer: Vec<El> = Vec::new();

        let body = match &state.session {
            VaultSession::Locked(locked) => {
                lock_screen::view(state, locked, cx.titlebar_inset(), &kit, &ext, &mut layer)
            }
            VaultSession::Unlocked(unlocked) => {
                workspace::view(state, unlocked, cx, &kit, &ext, &mut layer)
            }
        };

        rune_kit_core::root(body, layer)
    })
}
