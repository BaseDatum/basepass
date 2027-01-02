// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop shell orchestration for `arxiph-app` (BP-28 / Seam W3-S4):
//! - Auto-lock idle/power policy, OS capture protection, concealed clipboard countdown (`security`)
//! - Native system tray icon, menu, and Linux SNI host-presence safeguard (`tray`)
//! - Global shortcuts, `ShortcutRecorder`, native menus, and OS window chrome (`shortcuts`)
//! - Floating Quick Access search & copy overlay (`quick_access`)
//! - Local post-quantum X-Wing IPC server & pairing/secret approval dialog (`ipc_server`)
//! - Live FIDO2 CTAP2 hardware security key prompt bridge & lock-screen modal (`ctap_prompt`)

#[cfg(not(target_os = "ios"))]
mod agent_connect;
#[cfg(not(target_os = "ios"))]
pub mod agent_proxy;
pub mod agent_requests;
pub mod auto_unlock;
pub mod ctap_prompt;
pub mod hid_executor;
#[cfg(target_os = "ios")]
mod ios_stubs;
pub mod ipc_approval;
pub mod ipc_approval_uv;
#[cfg(not(target_os = "ios"))]
pub mod ipc_server;
#[cfg(not(target_os = "ios"))]
pub mod mcp_server;
#[cfg(not(target_os = "ios"))]
pub mod proxy_credentials;
pub mod quick_access;
pub mod security;
pub mod shortcuts;
#[cfg(not(target_os = "ios"))]
pub mod ssh_agent;
pub mod tray;
pub mod tray_pending;

#[cfg(target_os = "ios")]
pub use ios_stubs::{agent_proxy, ipc_server, mcp_server, ssh_agent};

use arxiph_theme::{ArxiphExt, Kit};
use rune::{App, El, Key, KeyEvent, LiveRegion, Tx};

use crate::desktop_state::{DesktopEvent, TrayActionKind};
use crate::state::{AppState, ZeroizingVaultState};

/// Configure desktop-shell hooks (chrome, global shortcuts, native menus, close-request policy)
/// on a [`rune::App<AppState>`] builder.
///
/// On headless CLI audit/help invocations (`--scene`, `--list-scenes`, `--list-keys`, `--tree`,
/// `--snap`, `--script`, `--trace`, `--strip`, `--video`, `--help`, `-h`, or
/// `rune::is_headless()`), only window chrome is configured — global shortcuts, native menus,
/// and tray close-request interception are skipped so headless runs stay pure and side-effect-free.
#[must_use]
pub fn configure_app_desktop_shell(app: App<AppState>) -> App<AppState> {
    configure_app_desktop_shell_with_shortcuts(
        app,
        crate::desktop_state::DEFAULT_QUICK_ACCESS_SHORTCUT,
        crate::desktop_state::DEFAULT_LOCK_SHORTCUT,
    )
}

/// Configure desktop-shell hooks using persisted shortcut accelerators from `AppState`.
#[must_use]
pub fn configure_app_desktop_shell_with_shortcuts(
    app: App<AppState>,
    quick_accel: &str,
    lock_accel: &str,
) -> App<AppState> {
    let app = app.chrome(shortcuts::desktop_chrome());
    if rune::is_headless() || is_headless_cli_invocation() {
        return app;
    }
    let quick_accel = if quick_accel.trim().is_empty() {
        crate::desktop_state::DEFAULT_QUICK_ACCESS_SHORTCUT
    } else {
        quick_accel.trim()
    };
    let lock_accel = if lock_accel.trim().is_empty() {
        crate::desktop_state::DEFAULT_LOCK_SHORTCUT
    } else {
        lock_accel.trim()
    };
    let app = app
        .on_close_request(tray::handle_close_request)
        .on_close(tray::handle_window_closed)
        .on_focus(tray::handle_window_focus)
        .on_reopen(tray::handle_app_reopen);
    let app = shortcuts::register_global_shortcuts(app, quick_accel, lock_accel);
    shortcuts::register_native_menus(app)
}

/// Return `true` when the process was launched for a headless Rune tooling/audit/help
/// invocation (works with or without `--features tooling`).
#[must_use]
pub fn is_headless_cli_invocation() -> bool {
    if rune::is_headless() {
        return true;
    }
    std::env::args_os()
        .skip(1)
        .any(|arg| is_headless_cli_arg(&arg.to_string_lossy()))
}

fn is_headless_cli_arg(arg: &str) -> bool {
    matches!(
        arg,
        "--scene"
            | "--list-scenes"
            | "--list-keys"
            | "--tree"
            | "--snap"
            | "--script"
            | "--trace"
            | "--strip"
            | "--video"
            | "--help"
            | "-h"
    ) || arg.starts_with("--scene=")
        || arg.starts_with("--tree=")
        || arg.starts_with("--snap=")
        || arg.starts_with("--script=")
        || arg.starts_with("--trace=")
        || arg.starts_with("--strip=")
        || arg.starts_with("--video=")
}

/// Mount all active unlocked-workspace desktop overlays (Quick Access, Desktop Security &
/// Shortcuts settings modal, IPC approval dialog, and concealed clipboard countdown toast) into
/// the root Rune overlay `layer`.
pub fn mount_workspace_overlays(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    bottom_toast_offset: f32,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    if state.desktop.quick_access.open {
        quick_access::overlay_view(state, unlocked, k, ext, layer);
    }
    if state.desktop.security.settings_modal_open {
        security::settings_modal_view(state, k, ext, layer);
    }
    if state.desktop.ipc_approvals.current().is_some() {
        ipc_server::approval_dialog_view(state, k, ext, layer);
    }
    if state.desktop.agent_requests.presented().is_some() {
        crate::views::agent_secrets::agent_approval_dialog_view(state, k, ext, layer);
    }
    if state.desktop.pending_connect_diff.is_some() {
        crate::views::agent_secrets::connect_diff_dialog_view(state, k, ext, layer);
    }
    if state.desktop.clipboard_countdown.is_some() {
        security::clipboard_countdown_toast_at(state, bottom_toast_offset, k, ext, layer);
    }
}

/// Apply a [`DesktopEvent`] delivered from the background worker, IPC server, CTAP bridge, or
/// system tray to [`AppState`].
pub fn apply_desktop_event(state: &mut AppState, event: DesktopEvent, now: f64, tx: &mut Tx) {
    match event {
        DesktopEvent::IpcServerStatus { listening, detail } => {
            state.desktop.ipc_listening = listening;
            if let Some(msg) = detail
                && let Some(unlocked) = state.unlocked_mut()
            {
                unlocked.set_toast(msg, now, tx);
            }
        }
        DesktopEvent::IpcApprovalRequested(prompt) => {
            let was_empty = state.desktop.ipc_approvals.is_empty();
            let request_id = prompt.request_id;
            let announcement = format!(
                "Local IPC request from {}: {}",
                prompt.client_label, prompt.action_summary
            );
            if !state.desktop.ipc_approvals.enqueue(prompt) {
                if !request_id.is_nil()
                    && let Some(worker) = &state.worker
                {
                    let _ = worker.send(crate::worker::WorkerCommand::Desktop(
                        crate::desktop_state::DesktopCommand::RespondIpcApproval {
                            request_id,
                            approved: false,
                        },
                    ));
                }
            } else if was_empty {
                tx.focus_window("main");
                tx.announce(announcement, LiveRegion::Assertive);
            } else {
                let queued = state.desktop.ipc_approvals.queued_behind();
                tx.announce(
                    format!("Queued local IPC request ({queued} waiting behind active prompt)"),
                    LiveRegion::Polite,
                );
            }
        }
        DesktopEvent::IpcApprovalCleared { request_id } => {
            let was_active = state
                .desktop
                .ipc_approvals
                .current()
                .is_some_and(|p| p.request_id == request_id);
            state.desktop.ipc_approvals.remove(request_id);
            if was_active
                && let Some(next) = state.desktop.ipc_approvals.current()
            {
                tx.announce(
                    format!(
                        "Next local IPC request from {}: {}",
                        next.client_label, next.action_summary
                    ),
                    LiveRegion::Assertive,
                );
            }
        }
        DesktopEvent::IpcClipboardCopy {
            label,
            value,
            concealed: _,
            clear_after_secs,
        } => {
            use arxiph_crypto::secret::ExposeSecret;
            security::copy_secret_with_countdown(
                state,
                &label,
                value.expose_secret(),
                clear_after_secs,
                tx,
            );
        }
        DesktopEvent::SshAgentStatus {
            listening,
            endpoint_display,
            detail,
        } => {
            state.desktop.ssh_agent_listening = listening;
            state.desktop.ssh_agent_endpoint = endpoint_display;
            if let Some(msg) = detail
                && let Some(unlocked) = state.unlocked_mut()
            {
                unlocked.set_toast(msg, now, tx);
            }
        }
        DesktopEvent::McpServerStatus {
            running,
            bound_addr,
            endpoint_url,
            last_error,
        } => {
            state.desktop.mcp_server.running = running;
            state.desktop.mcp_server.bound_addr = bound_addr;
            state.desktop.mcp_server.endpoint_url = endpoint_url;
            state.desktop.mcp_server.last_error = last_error.clone();
            if !running && last_error.is_some() {
                state.desktop.mcp_server.enabled = false;
            }
            if let Some(err) = last_error {
                tx.announce(err, LiveRegion::Assertive);
            }
        }
        DesktopEvent::McpTokenReady { token, masked } => {
            state.desktop.mcp_server.bearer_token = Some(token);
            state.desktop.mcp_server.masked_token = masked;
        }
        DesktopEvent::OutboundProxyStatus {
            running,
            bound_addr,
            ca_pem_path,
            last_error,
        } => {
            state.desktop.outbound_proxy.running = running;
            state.desktop.outbound_proxy.bound_addr = bound_addr;
            if ca_pem_path.is_some() {
                state.desktop.outbound_proxy.ca_pem_path = ca_pem_path;
            }
            state.desktop.outbound_proxy.last_error = last_error.clone();
            if !running && last_error.is_some() {
                state.desktop.outbound_proxy.enabled = false;
            }
            if let Some(err) = last_error {
                tx.announce(err, LiveRegion::Assertive);
            }
        }
        DesktopEvent::ProtocolEndpointsUpdated(rows) => {
            state.desktop.protocol_endpoints = rows;
        }
        DesktopEvent::ConnectToolsUpdated(rows) => {
            state.desktop.connect_tools = rows;
        }
        DesktopEvent::ConnectDiffReady(modal) => {
            state.desktop.pending_connect_diff = Some(modal);
        }
        DesktopEvent::AgentRequestArrived(request) => {
            agent_requests::handle_request_arrived(state, request, tx);
        }
        DesktopEvent::AgentRequestCleared { request_id } => {
            agent_requests::handle_request_cleared(state, request_id);
        }
        DesktopEvent::AgentRequestReview { request_id } => {
            agent_requests::review_request(state, request_id, tx);
        }
        DesktopEvent::ProxyAuditRecorded {
            occurred_at_ms,
            seat_label,
            action,
            target_summary,
        } => {
            if let Some(unlocked) = state.unlocked_mut() {
                if action == "proxy_classical_tls" {
                    let host = target_summary
                        .split("-> ")
                        .nth(1)
                        .and_then(|rest| rest.split_whitespace().nth(1))
                        .unwrap_or("upstream")
                        .to_owned();
                    let entry_id = format!("upstream-tls/{}", host.to_ascii_lowercase());
                    let entry = arxiph_watchtower::QuantumExposureEntry {
                        id: entry_id.clone(),
                        item_id: None,
                        title: format!("Upstream TLS: {host} (Outbound Proxy)"),
                        algorithm_label: "TLS 1.3 classical fallback".to_owned(),
                        badge: arxiph_watchtower::QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
                        reason: format!(
                            "{target_summary}. Switch to CNSA 2.0 or enable per-endpoint require_pq to refuse classical peers."
                        ),
                        can_rotate: false,
                        rotate_label: None,
                        kind: arxiph_watchtower::QuantumExposureKind::ClassicalUpstreamTls {
                            host,
                            negotiated_group: "classical".to_owned(),
                            source: "Outbound Proxy".to_owned(),
                        },
                    };
                    let list = &mut unlocked
                        .feature_views
                        .watchtower
                        .quantum_exposure
                        .platform_exceptions;
                    if let Some(existing) = list.iter_mut().find(|e| e.id == entry_id) {
                        *existing = entry;
                    } else {
                        list.push(entry);
                    }
                }
                unlocked.audit_entries.insert(
                    0,
                    arxiph_agent::AgentAuditEntry {
                        occurred_at_ms,
                        action,
                        grant_id: seat_label.clone(),
                        label: seat_label,
                        target_summary,
                    },
                );
                unlocked.rebuild_audit_rows();
            }
        }
        DesktopEvent::CtapPromptUpdated(prompt) => {
            let is_enter_pin = prompt.as_ref().is_some_and(|p| {
                matches!(
                    p.kind,
                    crate::desktop_state::CtapPromptKind::EnterPin { .. }
                )
            });
            let announcement = prompt.as_ref().map(|p| match &p.kind {
                crate::desktop_state::CtapPromptKind::TouchKey { rp_id } => {
                    format!("Touch your security key to unlock {rp_id}")
                }
                crate::desktop_state::CtapPromptKind::EnterPin { rp_id, .. } => {
                    format!("Enter security key PIN for {rp_id}")
                }
                crate::desktop_state::CtapPromptKind::ChooseAccount { rp_id, .. } => {
                    format!("Choose a passkey account for {rp_id}")
                }
            });
            state.desktop.ctap_prompt = prompt;
            #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
            if is_enter_pin {
                auto_unlock::focus_ctap_pin_if_window_focused(state, tx);
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
            let _ = is_enter_pin;
            if let Some(msg) = announcement {
                tx.announce(msg, LiveRegion::Assertive);
            }
        }
        DesktopEvent::TrayHostChanged { shown } => {
            state.desktop.tray_host_shown = Some(shown);
            tray::sync_active_tray_menu_for_state(state);
        }
        DesktopEvent::TrayAction(action) => match action {
            TrayActionKind::ToggleWindow => {
                tray::toggle_main_window(state, tx);
            }
            TrayActionKind::ShowWindow => {
                tray::show_main_window(state, tx);
            }
            TrayActionKind::HideWindow => {
                tray::hide_main_window(state, tx);
            }
            TrayActionKind::OpenQuickAccess => {
                tray::show_main_window(state, tx);
                quick_access::open(state, tx);
            }
            TrayActionKind::LockVault => {
                if state.session.is_unlocked() {
                    state.lock(tx);
                }
            }
            TrayActionKind::AgentRequest { request_id, choice } => {
                agent_requests::respond_agent_request(state, request_id, choice, tx);
            }
            TrayActionKind::UnlockToAnswer { request_id } => {
                agent_requests::review_request(state, request_id, tx);
            }
            TrayActionKind::ContactRequest { token, action } => {
                tray_pending::respond_contact_request(state, token, action, tx);
            }
            TrayActionKind::InboxEntry { token, action } => {
                tray_pending::respond_inbox_entry(state, token, action, tx);
            }
            TrayActionKind::Quit => {
                if state.session.is_unlocked() {
                    state.lock(tx);
                }
                tx.quit();
            }
        },
    }
}

/// Capture-phase keyboard handler for desktop overlays and shortcuts (`App::on_key_capture`).
///
/// Returns `true` when the key event was consumed by an active desktop overlay or shortcut.
pub fn handle_capture_key(state: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let primary = ev.mods.primary();

    // `Cmd/Ctrl + ,` opens the unified Settings view (`NavSection::Settings`) when unlocked
    // (Contract §5.9 / W8 Seam Blocker B7).
    if primary
        && !ev.mods.alt
        && !ev.mods.shift
        && matches!(ev.key, Key::Text(ref t) if t == ",")
        && state.session.is_unlocked()
    {
        if state.desktop.security.settings_modal_open {
            security::close_settings_modal(state);
        }
        state.select_nav(crate::state::NavSection::Settings);
        return true;
    }

    // `Cmd/Ctrl + Shift + Space` toggles Quick Access in-window as well as globally.
    if primary
        && ev.mods.shift
        && !ev.mods.alt
        && matches!(ev.key, Key::Text(ref t) if t == " ")
        && state.session.is_unlocked()
    {
        quick_access::toggle(state, tx);
        return true;
    }

    // Keyboard navigation while Quick Access overlay is open (before focused TextInput).
    if state.desktop.quick_access.open {
        match ev.key {
            Key::Escape => {
                quick_access::close(state, tx);
                return true;
            }
            Key::Down => {
                quick_access::move_selection(state, 1);
                return true;
            }
            Key::Up => {
                quick_access::move_selection(state, -1);
                return true;
            }
            Key::Enter => {
                quick_access::activate_selected(state, tx);
                return true;
            }
            _ => {}
        }
    }

    if ev.key == Key::Escape {
        if state.desktop.ctap_prompt.is_some() {
            ctap_prompt::cancel_prompt(state, tx);
            return true;
        }
        if let Some(active_id) = state.desktop.ipc_approvals.current().map(|p| p.request_id) {
            let _ = ipc_server::respond_approval_for(state, active_id, false, tx);
            return true;
        }
        if state.desktop.agent_requests.presented().is_some() {
            crate::views::agent_secrets::dismiss_agent_request_dialog(state, tx);
            return true;
        }
        if state.desktop.pending_connect_diff.is_some() {
            state.desktop.pending_connect_diff = None;
            return true;
        }
        if state.desktop.security.settings_modal_open {
            security::close_settings_modal(state);
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::is_headless_cli_arg;

    #[test]
    fn headless_cli_arg_matches_all_rune_tooling_flags() {
        for flag in [
            "--scene",
            "--scene=workspace-dark",
            "--list-scenes",
            "--list-keys",
            "--tree",
            "--tree=out.json",
            "--snap",
            "--snap=out.png",
            "--script",
            "--script=flow.txt",
            "--trace",
            "--trace=out.json",
            "--strip",
            "--strip=out.png",
            "--video",
            "--video=out.mp4",
            "--help",
            "-h",
        ] {
            assert!(
                is_headless_cli_arg(flag),
                "expected headless CLI flag to match: {flag}"
            );
        }
        assert!(!is_headless_cli_arg("--vault"));
        assert!(!is_headless_cli_arg("workspace-dark"));
    }
}
