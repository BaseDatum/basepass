// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fresh master-password user verification for desktop WebAuthn approval prompts.
//!
//! Security invariants:
//! - The UI never decides `UV = 1`: it only forwards the typed password to the worker, which
//!   verifies it with Argon2id against the account password envelope and reports
//!   `user_verified = true` through [`crate::desktop::ipc_server::IpcApprovalBridge`] only on an
//!   exact match. A wrong or unavailable password denies the request (fail closed).
//! - The secure password buffer is wiped after every response, including Deny and dialog close.

use arxiph_crypto::secret::secret_string;
use arxiph_theme::{ArxiphExt, Kit, metrics};
use rune::{El, LiveRegion, Tx, col, text};
use rune_kit_core::TextInput;
use uuid::Uuid;

use crate::desktop_state::DesktopCommand;
use crate::state::AppState;
use crate::worker::WorkerCommand;

const UV_PASSWORD_INPUT_KEY: &str = "desktop/ipc-uv-password";

/// Wipe the secure "Verify & Approve" master-password buffer.
pub fn clear_uv_password(state: &mut AppState) {
    state.desktop.ipc_uv_password.replace_text(String::new());
}

/// Approve the active WebAuthn prompt `request_id` with fresh master-password verification.
///
/// Returns `false` (no-op) when the password field is empty, when `request_id` is not the active
/// prompt, or when the active prompt does not offer user verification.
pub fn respond_approval_verified_for(state: &mut AppState, request_id: Uuid, tx: &mut Tx) -> bool {
    let offers_uv = state
        .desktop
        .ipc_approvals
        .current()
        .is_some_and(|p| p.request_id == request_id && p.offers_user_verification);
    if !offers_uv {
        return false;
    }
    if state.desktop.ipc_uv_password.text.is_empty() {
        tx.announce("Enter your master password", LiveRegion::Assertive);
        return false;
    }
    let Some(prompt) = state.desktop.ipc_approvals.take_if_active(request_id) else {
        return false;
    };
    let password = secret_string(std::mem::take(&mut state.desktop.ipc_uv_password.text));
    clear_uv_password(state);
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Desktop(
            DesktopCommand::RespondIpcApprovalVerified {
                request_id: prompt.request_id,
                password,
            },
        ));
    }
    tx.announce(
        format!(
            "Verifying master password for the request from {}",
            prompt.client_label
        ),
        LiveRegion::Polite,
    );
    true
}

/// Password field and guidance shown on WebAuthn prompts that offer user verification.
pub fn user_verification_section(
    state: &AppState,
    k: &Kit,
    ext: &ArxiphExt,
    bound_request_id: Uuid,
) -> El {
    let input_h = if k.touch_controls() {
        metrics::LOCK_INPUT_H.max(metrics::TOUCH_TARGET_MIN)
    } else {
        metrics::LOCK_INPUT_H
    };
    let mut input = TextInput::new(&state.desktop.ipc_uv_password)
        .secure()
        .height(input_h)
        .placeholder("Master password")
        .label("Master password")
        .width(None)
        .on_edit(|s: &mut AppState| &mut s.desktop.ipc_uv_password)
        .on_submit(move |s: &mut AppState, tx: &mut Tx| {
            let _ = respond_approval_verified_for(s, bound_request_id, tx);
        });
    if state.desktop.window_focused {
        input = input.autofocus();
    }
    col()
        .key("desktop/ipc-uv-section")
        .w_full()
        .gap(6.0)
        .child(
            text(
                "Sites that require user verification need your master password. \
                 \"Approve\" alone only confirms presence and cannot satisfy them.",
            )
            .key("desktop/ipc-uv-help")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        )
        .child(
            input
                .build(k)
                .key(UV_PASSWORD_INPUT_KEY)
                .fill(ext.surface_muted)
                .radius(k.radius.md)
                .w_full(),
        )
}
