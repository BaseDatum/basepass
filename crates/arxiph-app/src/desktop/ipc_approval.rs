// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! FIFO queue and modal view for local IPC / OpenSSH approval prompts.
//!
//! Security invariants:
//! - Every approval prompt is bound to a unique non-nil `request_id` and its authenticated
//!   `requester_id`.
//! - Incoming requests are queued in FIFO order behind the currently displayed prompt and NEVER
//!   overwrite what the user is reviewing (prevents approval-modal hijacking by same-UID
//!   `PairStart` or `SSH_AUTH_SOCK` requests).
//! - Approve / Deny callbacks explicitly bind the displayed `request_id`; stale or mismatched
//!   clicks are ignored without disturbing the active prompt.

use std::collections::VecDeque;

use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, LiveRegion, Tx, col, row, text};
use rune_kit_core::{Badge, BadgeVariant, Button, ButtonVariant, Callout, Dialog};
use uuid::Uuid;

use crate::desktop_state::{DesktopCommand, IpcApprovalPrompt};
use crate::state::AppState;
use crate::worker::WorkerCommand;

/// Maximum number of local IPC / OpenSSH approval prompts allowed in the FIFO queue at once.
pub const MAX_QUEUED_IPC_APPROVALS: usize = 32;

/// FIFO queue of pending local IPC pairing and secret-access approval prompts.
///
/// The front element is the single prompt currently displayed in the approval dialog. Subsequent
/// requests queue behind it and never replace the active prompt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpcApprovalQueue {
    entries: VecDeque<IpcApprovalPrompt>,
}

impl IpcApprovalQueue {
    /// Append `prompt` to the back of the FIFO queue.
    ///
    /// Returns `false` (fail-closed) if `prompt.request_id` is nil, `prompt.requester_id` is
    /// empty, an entry with the same `request_id` is already queued, or the queue has reached
    /// [`MAX_QUEUED_IPC_APPROVALS`]. Never replaces the active front prompt.
    pub fn enqueue(&mut self, prompt: IpcApprovalPrompt) -> bool {
        if prompt.request_id.is_nil() || prompt.requester_id.trim().is_empty() {
            return false;
        }
        if self
            .entries
            .iter()
            .any(|existing| existing.request_id == prompt.request_id)
        {
            return false;
        }
        if self.entries.len() >= MAX_QUEUED_IPC_APPROVALS {
            return false;
        }
        self.entries.push_back(prompt);
        true
    }

    /// Borrow the currently displayed (front) approval prompt, if any.
    #[must_use]
    pub fn current(&self) -> Option<&IpcApprovalPrompt> {
        self.entries.front()
    }

    /// Return `true` when no IPC approval prompts are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total number of queued IPC approval prompts (including the active one).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Number of additional prompts waiting behind the currently displayed one.
    #[must_use]
    pub fn queued_behind(&self) -> usize {
        self.entries.len().saturating_sub(1)
    }

    /// Pop and return the active front prompt ONLY if its `request_id` matches `expected_id`.
    ///
    /// Stale, out-of-order, or mismatched IDs leave the queue completely untouched and return
    /// `None`.
    pub fn take_if_active(&mut self, expected_id: Uuid) -> Option<IpcApprovalPrompt> {
        if self
            .entries
            .front()
            .is_some_and(|front| front.request_id == expected_id)
        {
            self.entries.pop_front()
        } else {
            None
        }
    }

    /// Remove any prompt matching `request_id` (active or queued), e.g. on timeout or revocation.
    pub fn remove(&mut self, request_id: Uuid) -> Option<IpcApprovalPrompt> {
        let idx = self
            .entries
            .iter()
            .position(|entry| entry.request_id == request_id)?;
        self.entries.remove(idx)
    }

    /// Drop all non-pairing (secret-access / SSH / passkey) prompts when the vault locks while
    /// keeping any pending X-Wing SAS pairing prompts intact.
    pub fn clear_non_pairing(&mut self) {
        self.entries.retain(|prompt| prompt.sas_code.is_some());
    }

    /// Drop every queued approval prompt.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Deliver the user's Approve/Deny choice strictly for `request_id` if and only if it is the
/// currently displayed prompt at the front of `state.desktop.ipc_approvals`.
///
/// Returns `true` when `request_id` matched the active prompt and was dispatched; returns `false`
/// (no-op) if `request_id` is stale or queued behind another prompt.
pub fn respond_approval_for(
    state: &mut AppState,
    request_id: Uuid,
    approved: bool,
    tx: &mut Tx,
) -> bool {
    let Some(prompt) = state.desktop.ipc_approvals.take_if_active(request_id) else {
        return false;
    };
    super::ipc_approval_uv::clear_uv_password(state);
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::RespondIpcApproval {
            request_id: prompt.request_id,
            approved,
        }));
    }
    let msg = if approved {
        format!("Approved local IPC request from {}", prompt.client_label)
    } else {
        format!("Denied local IPC request from {}", prompt.client_label)
    };
    let now = state.clock;
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.set_toast(msg.clone(), now, tx);
    } else {
        tx.announce(msg, LiveRegion::Polite);
    }
    true
}

/// Deliver the user's Approve/Deny choice for the currently displayed front IPC approval prompt.
pub fn respond_approval(state: &mut AppState, approved: bool, tx: &mut Tx) {
    let Some(active_id) = state.desktop.ipc_approvals.current().map(|p| p.request_id) else {
        return;
    };
    let _ = respond_approval_for(state, active_id, approved, tx);
}

/// Mount the currently active local IPC pairing / secret-access approval dialog into `layer`.
pub fn approval_dialog_view(state: &AppState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) {
    let Some(prompt) = state.desktop.ipc_approvals.current() else {
        return;
    };

    let bound_request_id = prompt.request_id;
    let queued_behind = state.desktop.ipc_approvals.queued_behind();
    let is_pairing = prompt.sas_code.is_some();
    let title = if is_pairing {
        "Pair Local Client (X-Wing IPC)"
    } else {
        "Approve Secret Access Request"
    };

    let badge_label = if queued_behind > 0 {
        format!(
            "{} (+{queued_behind} queued)",
            if is_pairing {
                "X-Wing Pairing"
            } else {
                "Authenticated IPC"
            }
        )
    } else if is_pairing {
        "X-Wing Pairing".to_owned()
    } else {
        "Authenticated IPC".to_owned()
    };

    let mut body = col()
        .key("desktop/ipc-approval-body")
        .w_full()
        .gap(12.0)
        .child(
            row()
                .key("desktop/ipc-client-row")
                .w_full()
                .justify_between()
                .items_center()
                .gap(8.0)
                .child(
                    row()
                        .key("desktop/ipc-client-id")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(8.0)
                        .items_center()
                        .child(icons::terminal(16.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(prompt.client_label.clone())
                                .key("label")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    Badge::new(badge_label)
                        .variant(BadgeVariant::Accent)
                        .icon(&icons::raw::SHIELD_CHECK)
                        .build(k)
                        .key("desktop/ipc-kind-badge"),
                ),
        )
        .child(
            text(prompt.action_summary.clone())
                .key("desktop/ipc-action-summary")
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        );

    if let Some(code) = &prompt.sas_code {
        body = body.child(
            col()
                .key("desktop/ipc-sas-well")
                .w_full()
                .padding(16.0)
                .items_center()
                .gap(6.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_03)
                .border(
                    1.0,
                    if k.is_increased_contrast() {
                        k.c.border_strong
                    } else {
                        k.c.border_base
                    },
                )
                .child(
                    text("6-Digit Verification Code (SAS)")
                        .key("desktop/ipc-sas-heading")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text(code.clone())
                        .key("desktop/ipc-sas-code")
                        .font(ext.totp_hero)
                        .color(k.c.text_accent),
                )
                .child(
                    text("Confirm this exact code is shown in your CLI or browser extension before approving.")
                        .key("desktop/ipc-sas-help")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    } else {
        body = body.child(
            Callout::warning()
                .title("Verify Request Origin")
                .description("Approving authorizes ONLY this single requested operation for this local process over an encrypted X-Wing session.")
                .build(k)
                .key("desktop/ipc-secret-warning"),
        );
    }

    let offers_uv = prompt.offers_user_verification;
    if offers_uv {
        body = body.child(super::ipc_approval_uv::user_verification_section(
            state,
            k,
            ext,
            bound_request_id,
        ));
    }

    let approve_btn = Button::new(if is_pairing {
        "Approve Pairing"
    } else {
        "Approve Access"
    })
    .variant(if offers_uv {
        ButtonVariant::Outline
    } else {
        ButtonVariant::Contrast
    })
    .icon(&icons::raw::SHIELD_CHECK)
    .press_on_return(!offers_uv)
    .on_press(move |s: &mut AppState, tx: &mut Tx| {
        let _ = respond_approval_for(s, bound_request_id, true, tx);
    })
    .build(k)
    .key("desktop/ipc-approve-btn");
    let approve_btn = if offers_uv {
        approve_btn
    } else {
        approve_btn.default_button()
    };

    let mut footer = row()
        .key("desktop/ipc-approval-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Deny")
                .variant(ButtonVariant::Outline)
                .icon(&icons::raw::X)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    let _ = respond_approval_for(s, bound_request_id, false, tx);
                })
                .build(k)
                .key("desktop/ipc-deny-btn"),
        )
        .child(approve_btn);
    if offers_uv {
        footer = footer.child(
            Button::new("Verify & Approve")
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::SHIELD_CHECK)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    let _ = super::ipc_approval_uv::respond_approval_verified_for(
                        s,
                        bound_request_id,
                        tx,
                    );
                })
                .build(k)
                .key("desktop/ipc-verify-approve-btn")
                .default_button(),
        );
    }

    Dialog::new("desktop/ipc-approval-dialog", title)
        .content_key("desktop/ipc-approval-dialog")
        .description("Local OS-authenticated client request over Arxiph IPC.")
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(footer)
        .on_close_tx(move |s: &mut AppState, tx: &mut Tx| {
            let _ = respond_approval_for(s, bound_request_id, false, tx);
        })
        .build(k, layer);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt(byte: u8, requester: &str, label: &str, sas: Option<&str>) -> IpcApprovalPrompt {
        IpcApprovalPrompt {
            request_id: Uuid::from_bytes([byte; 16]),
            requester_id: requester.to_owned(),
            client_label: label.to_owned(),
            action_summary: format!("Action for {label}"),
            sas_code: sas.map(ToOwned::to_owned),
            offers_user_verification: false,
        }
    }

    #[test]
    fn second_request_never_overwrites_active_modal_and_mismatched_id_is_rejected() {
        let mut queue = IpcApprovalQueue::default();
        let legit = prompt(0x11, "client:legit", "Legit CLI", None);
        let hijack = prompt(0x22, "pairing:rogue", "Rogue PairStart", Some("999-888"));

        assert!(queue.enqueue(legit.clone()));
        assert!(queue.enqueue(hijack.clone()));

        // Active prompt MUST remain the first one the user is reading.
        assert_eq!(queue.current(), Some(&legit));
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.queued_behind(), 1);

        // Answering with the hijack request_id while legit is displayed MUST fail closed.
        assert!(queue.take_if_active(hijack.request_id).is_none());
        assert_eq!(queue.current(), Some(&legit));
        assert_eq!(queue.len(), 2);

        // Answering with legit's exact request_id resolves ONLY legit and advances to hijack.
        assert_eq!(queue.take_if_active(legit.request_id), Some(legit));
        assert_eq!(queue.current(), Some(&hijack));
        assert_eq!(queue.len(), 1);

        // Duplicate answer for already-resolved legit is a no-op.
        assert!(queue.take_if_active(Uuid::from_bytes([0x11; 16])).is_none());
        assert_eq!(queue.current(), Some(&hijack));
    }

    #[test]
    fn queue_rejects_nil_id_empty_requester_duplicates_and_overflow() {
        let mut queue = IpcApprovalQueue::default();
        assert!(!queue.enqueue(IpcApprovalPrompt {
            request_id: Uuid::nil(),
            requester_id: "client:a".to_owned(),
            client_label: "A".to_owned(),
            action_summary: "Nil id".to_owned(),
            sas_code: None,
            offers_user_verification: false,
        }));
        assert!(!queue.enqueue(prompt(0x01, "   ", "Empty requester", None)));

        let first = prompt(0x01, "client:a", "A", None);
        assert!(queue.enqueue(first.clone()));
        assert!(!queue.enqueue(first));

        for idx in 2..=MAX_QUEUED_IPC_APPROVALS {
            assert!(queue.enqueue(prompt(idx as u8, "client:bulk", "Bulk", None)));
        }
        assert_eq!(queue.len(), MAX_QUEUED_IPC_APPROVALS);
        assert!(!queue.enqueue(prompt(0xFF, "client:overflow", "Overflow", None)));
        assert_eq!(queue.len(), MAX_QUEUED_IPC_APPROVALS);
    }

    #[test]
    fn vault_lock_clears_secret_prompts_while_keeping_pairing_prompts() {
        let mut queue = IpcApprovalQueue::default();
        let secret = prompt(0x10, "client:a", "CLI", None);
        let pair = prompt(0x20, "pairing:b", "New CLI", Some("123-456"));
        assert!(queue.enqueue(secret));
        assert!(queue.enqueue(pair.clone()));

        queue.clear_non_pairing();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.current(), Some(&pair));
    }
}
