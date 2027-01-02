// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Settings › Agents data-plane cards and approval/diff modals:
//! - Local Outbound Proxy card (loopback bind `127.0.0.1:7461`, per-vault local CA path, never
//!   added to system trust store, status pill, inline error callout).
//! - Fixed Protocol Endpoints card (Redis, Postgres, mTLS stable localhost addresses, collision &
//!   locked-vault indicators).
//! - One-click Connect AI Tools card (Claude Code, Codex, Cursor, Gemini CLI, OpenCode, VS Code)
//!   with status pills, per-tool certificate/pinning notes, Diff Preview modal before writing,
//!   and Disconnect/undo.
//! - Desktop agent request modal over the shared agent request queue (use / save / suggest).

use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, LiveRegion, Tx, col, el, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Dialog, Switch, TextInput,
};

use crate::desktop::agent_proxy::validate_proxy_bind_strings;
use crate::desktop::agent_requests::{
    AgentRequestChoice, AgentRequestKind, AgentRequestSource, respond_agent_request,
};
use crate::desktop::security::persist_app_settings_async;
use crate::desktop_state::{DesktopCommand, ToolConnectUiStatus};
use crate::state::AppState;
use crate::views::components::field_card::{field_card, field_row};
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::worker::WorkerCommand;

#[inline]
fn row_hairline(key: &str, k: &Kit) -> El {
    el().key(key)
        .w_full()
        .h(1.0)
        .fill(if k.is_increased_contrast() {
            k.c.border_base
        } else {
            k.c.border_muted
        })
        .a11y_hidden()
}

/// Local Outbound HTTP(S) Proxy card under `Settings › Agents`.
#[must_use]
pub fn build_local_proxy_card(
    state: &AppState,
    _has_worker: bool,
    compact: bool,
    label_w: f32,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let proxy = &state.desktop.outbound_proxy;
    let status_el = if proxy.running {
        status_pill(
            "settings/proxy-status-pill",
            "Running (Loopback)",
            Some(&icons::raw::SHIELD_CHECK),
            PillTone::Success,
            k,
            ext,
        )
    } else if proxy.last_error.is_some() {
        status_pill(
            "settings/proxy-status-pill",
            "Error",
            Some(&icons::raw::TRIANGLE_ALERT),
            PillTone::Danger,
            k,
            ext,
        )
    } else {
        status_pill(
            "settings/proxy-status-pill",
            "Stopped",
            Some(&icons::raw::WIFI_OFF),
            PillTone::Muted,
            k,
            ext,
        )
    };

    let status_block = col()
        .key("settings/proxy-status-copy")
        .w_full()
        .gap(4.0)
        .items_start()
        .child(status_el)
        .child(
            text(if let Some(bound) = &proxy.bound_addr {
                format!(
                    "Listening on http://{bound} · {} host-bound rule(s) active",
                    proxy.active_rules_count
                )
            } else {
                format!(
                    "Configured bind: http://{}:{}",
                    proxy.host_edit.text.trim(),
                    proxy.port_edit.text.trim()
                )
            })
            .key("settings/proxy-endpoint-text")
            .font(ext.secret_mono)
            .color(k.c.text_faint)
            .wrap()
            .w_full(),
        );

    let toggle_switch = Switch::new(proxy.enabled)
        .key("settings/proxy-enabled-switch")
        .label("Run local outbound HTTP(S) proxy while vault is unlocked")
        .hide_label()
        .on_toggle(|s: &mut AppState| {
            let next_enabled = !s.desktop.outbound_proxy.enabled;
            if next_enabled {
                match validate_proxy_bind_strings(
                    &s.desktop.outbound_proxy.host_edit.text,
                    &s.desktop.outbound_proxy.port_edit.text,
                ) {
                    Ok(addr) => {
                        s.desktop.outbound_proxy.enabled = true;
                        s.desktop.outbound_proxy.last_error = None;
                        persist_app_settings_async(s);
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::Desktop(
                                DesktopCommand::StartOutboundProxy {
                                    host: addr.ip().to_string(),
                                    port: addr.port(),
                                },
                            ));
                        } else {
                            s.desktop.outbound_proxy.running = true;
                            s.desktop.outbound_proxy.bound_addr = Some(addr.to_string());
                        }
                    }
                    Err(err) => {
                        s.desktop.outbound_proxy.enabled = false;
                        s.desktop.outbound_proxy.running = false;
                        s.desktop.outbound_proxy.last_error = Some(err);
                    }
                }
            } else {
                s.desktop.outbound_proxy.enabled = false;
                s.desktop.outbound_proxy.last_error = None;
                persist_app_settings_async(s);
                if let Some(worker) = &s.worker {
                    let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::StopOutboundProxy));
                } else {
                    s.desktop.outbound_proxy.running = false;
                    s.desktop.outbound_proxy.bound_addr = None;
                }
            }
        })
        .build(k);

    let enable_row = row()
        .key("settings/proxy-enabled-row")
        .w_full()
        .items_center()
        .justify_between()
        .gap(12.0)
        .child(
            text("Inject host-bound credentials on outbound requests while unlocked")
                .key("settings/proxy-enabled-label")
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(toggle_switch);

    let host_input = TextInput::new(&proxy.host_edit)
        .label("Outbound proxy host")
        .placeholder("127.0.0.1")
        .width(if compact { None } else { Some(170.0) })
        .on_edit(|s: &mut AppState| &mut s.desktop.outbound_proxy.host_edit)
        .build(k)
        .key("settings/proxy-host-input");

    let port_input = TextInput::new(&proxy.port_edit)
        .label("Outbound proxy port")
        .placeholder("7461")
        .width(if compact { None } else { Some(100.0) })
        .on_edit(|s: &mut AppState| &mut s.desktop.outbound_proxy.port_edit)
        .build(k)
        .key("settings/proxy-port-input");

    let apply_btn = Button::new(if proxy.running {
        "Apply & Restart"
    } else {
        "Apply"
    })
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Small)
    .press_on_return(true)
    .on_press(|s: &mut AppState, tx: &mut Tx| {
        match validate_proxy_bind_strings(
            &s.desktop.outbound_proxy.host_edit.text,
            &s.desktop.outbound_proxy.port_edit.text,
        ) {
            Ok(addr) => {
                s.desktop.outbound_proxy.last_error = None;
                persist_app_settings_async(s);
                if s.desktop.outbound_proxy.enabled {
                    if let Some(worker) = &s.worker {
                        let _ = worker.send(WorkerCommand::Desktop(
                            DesktopCommand::StartOutboundProxy {
                                host: addr.ip().to_string(),
                                port: addr.port(),
                            },
                        ));
                    } else {
                        s.desktop.outbound_proxy.running = true;
                        s.desktop.outbound_proxy.bound_addr = Some(addr.to_string());
                    }
                }
                tx.announce(
                    format!("Saved outbound proxy bind address {addr}"),
                    LiveRegion::Polite,
                );
            }
            Err(err) => {
                s.desktop.outbound_proxy.last_error = Some(err.clone());
                tx.announce(err, LiveRegion::Assertive);
            }
        }
    })
    .build(k)
    .key("settings/proxy-apply-btn");

    let bind_controls = col()
        .key("settings/proxy-bind-wrap")
        .w_full()
        .gap(6.0)
        .child(
            row()
                .key("settings/proxy-bind-inputs")
                .w_full()
                .gap(8.0)
                .items_center()
                .flex_wrap()
                .child(host_input)
                .child(port_input)
                .child(apply_btn),
        )
        .child(
            text("Loopback only (127.0.0.1, ::1, or localhost). Decrypts TLS only for hosts with a bound rule; all other hosts pass through as a blind CONNECT tunnel.")
                .key("settings/proxy-bind-help")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let ca_block = col()
        .key("settings/proxy-ca-wrap")
        .w_full()
        .gap(4.0)
        .items_start()
        .child(
            Badge::new("Per-Vault Local CA · Never in System Trust Store")
                .variant(BadgeVariant::Accent)
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("settings/proxy-ca-badge"),
        )
        .child(
            text(
                proxy
                    .ca_pem_path
                    .as_deref()
                    .unwrap_or("Generated on unlock inside app data directory"),
            )
            .key("settings/proxy-ca-path")
            .font(ext.secret_mono)
            .color(k.c.text_faint)
            .wrap()
            .w_full(),
        )
        .child(
            text("Exposed only via SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO, and NODE_USE_ENV_PROXY=1.")
                .key("settings/proxy-ca-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let mut card = field_card("settings/local-proxy-card")
        .title("Local Outbound Proxy")
        .gap(10.0)
        .child(enable_row)
        .child(row_hairline("settings/proxy-div-0", k))
        .child(
            field_row("settings/proxy-status-row", "Status", status_block)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/proxy-div-1", k))
        .child(
            field_row("settings/proxy-bind-row", "Bind Address", bind_controls)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        )
        .child(row_hairline("settings/proxy-div-2", k))
        .child(
            field_row("settings/proxy-ca-row", "Local CA", ca_block)
                .label_width(label_w)
                .stacked(compact)
                .build(k),
        );

    if let Some(err) = &proxy.last_error {
        card = card.child(
            Callout::danger()
                .title("Outbound proxy error")
                .description(err.clone())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .build(k)
                .key("settings/proxy-error-callout")
                .w_full(),
        );
    }

    card.build(k, ext)
}

/// Fixed-port non-HTTP protocol endpoints card (Redis, Postgres, mTLS) under `Settings › Agents`.
#[must_use]
pub fn build_protocol_endpoints_card(
    state: &AppState,
    _has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut card = field_card("settings/protocol-endpoints-card")
        .title("Local Protocol Endpoints")
        .gap(10.0)
        .child(
            text("Stable localhost ports per vault for Redis (AUTH), Postgres (SCRAM-SHA-256), and mTLS. Agents connect without passwords while Arxiph authenticates upstream and refuses connections while locked.")
                .key("settings/endpoints-intro")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if state.desktop.protocol_endpoints.is_empty() {
        card = card.child(
            text("No fixed protocol endpoints configured for this vault yet.")
                .key("settings/endpoints-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
        return card.build(k, ext);
    }

    for (idx, ep) in state.desktop.protocol_endpoints.iter().enumerate() {
        if idx > 0 {
            card = card.child(row_hairline(&format!("settings/ep-div-{idx}"), k));
        }
        let pill = if ep.collision_error.is_some() {
            status_pill(
                format!("settings/ep-pill-{idx}"),
                "Port Collision",
                Some(&icons::raw::TRIANGLE_ALERT),
                PillTone::Danger,
                k,
                ext,
            )
        } else if ep.listening {
            status_pill(
                format!("settings/ep-pill-{idx}"),
                "Listening",
                Some(&icons::raw::SHIELD_CHECK),
                PillTone::Success,
                k,
                ext,
            )
        } else {
            status_pill(
                format!("settings/ep-pill-{idx}"),
                "Stopped",
                Some(&icons::raw::WIFI_OFF),
                PillTone::Muted,
                k,
                ext,
            )
        };

        let ep_id = ep.id.clone();
        let toggle_btn = Button::new(if ep.enabled { "Disable" } else { "Enable" })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .press_on_return(true)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                if let Some(worker) = &s.worker {
                    let _ = worker.send(WorkerCommand::Desktop(
                        DesktopCommand::ToggleProtocolEndpoint {
                            endpoint_id: ep_id.clone(),
                        },
                    ));
                } else if let Some(row_mut) = s
                    .desktop
                    .protocol_endpoints
                    .iter_mut()
                    .find(|e| e.id == ep_id)
                {
                    row_mut.enabled = !row_mut.enabled;
                    row_mut.listening = row_mut.enabled && row_mut.collision_error.is_none();
                }
                tx.announce("Updated protocol endpoint state", LiveRegion::Polite);
            })
            .build(k)
            .key(format!("settings/ep-toggle-{idx}"));

        let info_col = col()
            .key(format!("settings/ep-info-{idx}"))
            .grow(1.0)
            .min_w(0.0)
            .gap(3.0)
            .child(
                row()
                    .key(format!("settings/ep-head-{idx}"))
                    .w_full()
                    .gap(8.0)
                    .items_center()
                    .flex_wrap()
                    .child(
                        text(ep.name.clone())
                            .key(format!("settings/ep-name-{idx}"))
                            .font(k.ty.ui_medium)
                            .color(k.c.text_strong),
                    )
                    .child(
                        Badge::new(ep.protocol_label.clone())
                            .variant(BadgeVariant::Subtle)
                            .build(k)
                            .key(format!("settings/ep-proto-{idx}")),
                    )
                    .child(pill),
            )
            .child(
                text(format!("{}  →  {}", ep.connection_uri, ep.upstream_target))
                    .key(format!("settings/ep-uri-{idx}"))
                    .font(ext.secret_mono)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .child(
                text(format!("Credential ref: {}", ep.secret_ref))
                    .key(format!("settings/ep-ref-{idx}"))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            );

        let ep_row = if compact {
            col()
                .key(format!("settings/ep-row-{idx}"))
                .w_full()
                .gap(8.0)
                .items_start()
                .child(info_col)
                .child(toggle_btn)
        } else {
            row()
                .key(format!("settings/ep-row-{idx}"))
                .w_full()
                .gap(12.0)
                .items_center()
                .justify_between()
                .child(info_col)
                .child(toggle_btn)
        };
        card = card.child(ep_row);

        if let Some(collision) = &ep.collision_error {
            card = card.child(
                Callout::danger()
                    .title(format!("Port collision on {}", ep.local_addr))
                    .description(collision.clone())
                    .icon(&icons::raw::TRIANGLE_ALERT)
                    .build(k)
                    .key(format!("settings/ep-collision-{idx}"))
                    .w_full(),
            );
        }
    }

    card.build(k, ext)
}

/// One-click Connect AI Tools card (Claude Code, Codex, Cursor, Gemini CLI, OpenCode, VS Code).
#[must_use]
pub fn build_connect_tools_card(
    state: &AppState,
    _has_worker: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut card = field_card("settings/connect-tools-card")
        .title("Connect AI Tools")
        .gap(10.0)
        .child(
            text("Configure each agent tool's MCP server, loopback proxy, and local CA variables in one click. Arxiph previews the exact diff before writing, backs up the original file, and restores it byte-for-byte on Disconnect.")
                .key("settings/connect-intro")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    for (idx, tool) in state.desktop.connect_tools.iter().enumerate() {
        if idx > 0 {
            card = card.child(row_hairline(&format!("settings/tool-div-{idx}"), k));
        }

        let (status_text, status_tone) = match tool.status {
            ToolConnectUiStatus::Connected => ("Connected", PillTone::Success),
            ToolConnectUiStatus::ConfigChangedExternally => {
                ("Changed Outside Arxiph", PillTone::Warning)
            }
            ToolConnectUiStatus::NotConnected => ("Not Connected", PillTone::Muted),
        };
        let pill = status_pill(
            format!("settings/tool-pill-{idx}"),
            status_text,
            Some(match tool.status {
                ToolConnectUiStatus::Connected => &icons::raw::SHIELD_CHECK,
                ToolConnectUiStatus::ConfigChangedExternally => &icons::raw::TRIANGLE_ALERT,
                ToolConnectUiStatus::NotConnected => &icons::raw::TERMINAL,
            }),
            status_tone,
            k,
            ext,
        );

        let slug_connect = tool.slug.clone();
        let slug_disconnect = tool.slug.clone();
        let tool_name = tool.display_name.clone();
        let target_path = tool.target_path.clone();
        let cert_note = tool.cert_note.clone();
        let is_connected = tool.status != ToolConnectUiStatus::NotConnected;

        let mut actions = row()
            .key(format!("settings/tool-actions-{idx}"))
            .gap(6.0)
            .items_center()
            .flex_wrap()
            .child(
                Button::new(if is_connected { "Review Diff" } else { "Connect" })
                    .variant(if is_connected {
                        ButtonVariant::Outline
                    } else {
                        ButtonVariant::Contrast
                    })
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::Desktop(
                                DesktopCommand::PlanConnectTool {
                                    tool_slug: slug_connect.clone(),
                                },
                            ));
                        } else {
                            // Pure UI fallback for headless interactive preview without worker.
                            s.desktop.pending_connect_diff =
                                Some(crate::desktop_state::ConnectDiffPreviewModal {
                                    tool_slug: slug_connect.clone(),
                                    tool_name: tool_name.clone(),
                                    target_path: target_path.clone(),
                                    diff_text: format!(
                                        "--- {target_path}\n+++ {target_path}\n+ mcp: http://127.0.0.1:7460/mcp\n+ HTTPS_PROXY=http://seat:<seat-token>@127.0.0.1:7461\n+ NODE_USE_ENV_PROXY=1\n"
                                    ),
                                    cert_note: cert_note.clone(),
                                });
                        }
                        tx.announce("Opening config diff preview", LiveRegion::Polite);
                    })
                    .build(k)
                    .key(format!("settings/tool-connect-{idx}")),
            );

        if is_connected {
            actions = actions.child(
                Button::new("Disconnect")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(WorkerCommand::Desktop(
                                DesktopCommand::DisconnectTool {
                                    tool_slug: slug_disconnect.clone(),
                                },
                            ));
                        } else if let Some(row_mut) = s
                            .desktop
                            .connect_tools
                            .iter_mut()
                            .find(|t| t.slug == slug_disconnect)
                        {
                            row_mut.status = ToolConnectUiStatus::NotConnected;
                            row_mut.seat_label = None;
                        }
                        tx.announce("Disconnected tool and restored backup", LiveRegion::Polite);
                    })
                    .build(k)
                    .key(format!("settings/tool-disconnect-{idx}")),
            );
        }

        let info_col = col()
            .key(format!("settings/tool-info-{idx}"))
            .grow(1.0)
            .min_w(0.0)
            .gap(3.0)
            .child(
                row()
                    .key(format!("settings/tool-head-{idx}"))
                    .w_full()
                    .gap(8.0)
                    .items_center()
                    .flex_wrap()
                    .child(
                        text(tool.display_name.clone())
                            .key(format!("settings/tool-name-{idx}"))
                            .font(k.ty.ui_medium)
                            .color(k.c.text_strong),
                    )
                    .child(pill),
            )
            .child(
                text(tool.target_path.clone())
                    .key(format!("settings/tool-path-{idx}"))
                    .font(ext.secret_mono)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            )
            .child(
                text(tool.cert_note.clone())
                    .key(format!("settings/tool-note-{idx}"))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            );

        let tool_row = if compact {
            col()
                .key(format!("settings/tool-row-{idx}"))
                .w_full()
                .gap(8.0)
                .items_start()
                .child(info_col)
                .child(actions)
        } else {
            row()
                .key(format!("settings/tool-row-{idx}"))
                .w_full()
                .gap(12.0)
                .items_center()
                .justify_between()
                .child(info_col)
                .child(actions)
        };
        card = card.child(tool_row);
    }

    card.build(k, ext)
}

/// Diff Preview Modal shown BEFORE `Connect` writes any tool configuration file.
pub fn connect_diff_dialog_view(state: &AppState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) {
    let Some(preview) = &state.desktop.pending_connect_diff else {
        return;
    };
    let slug = preview.tool_slug.clone();
    let title = format!("Connect {} — Review Config Diff", preview.tool_name);

    let body = col()
        .key("desktop/connect-diff-body")
        .w_full()
        .gap(10.0)
        .child(
            text(format!("Target file: {}", preview.target_path))
                .key("desktop/connect-diff-target")
                .font(ext.secret_mono)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            col()
                .key("desktop/connect-diff-well")
                .w_full()
                .padding(12.0)
                .radius(k.radius.md)
                .fill(k.c.layer_03)
                .border(1.0, k.c.border_base)
                .child(
                    text(preview.diff_text.clone())
                        .key("desktop/connect-diff-text")
                        .font(ext.secret_mono)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            text(preview.cert_note.clone())
                .key("desktop/connect-diff-cert-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    let footer = row()
        .key("desktop/connect-diff-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    s.desktop.pending_connect_diff = None;
                })
                .build(k)
                .key("desktop/connect-diff-cancel"),
        )
        .child(
            Button::new("Backup & Write Config")
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::SHIELD_CHECK)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.desktop.pending_connect_diff = None;
                    if let Some(worker) = &s.worker {
                        let _ =
                            worker.send(WorkerCommand::Desktop(DesktopCommand::ApplyConnectTool {
                                tool_slug: slug.clone(),
                            }));
                    } else if let Some(row_mut) =
                        s.desktop.connect_tools.iter_mut().find(|t| t.slug == slug)
                    {
                        row_mut.status = ToolConnectUiStatus::Connected;
                        row_mut.seat_label = Some(row_mut.display_name.clone());
                    }
                    tx.announce("Wrote tool config with backup", LiveRegion::Polite);
                })
                .build(k)
                .key("desktop/connect-diff-confirm")
                .default_button(),
        );

    Dialog::new("desktop/connect-diff-dialog", title)
        .content_key("desktop/connect-diff-dialog")
        .description(
            "Original file is backed up before writing and restored byte-for-byte on Disconnect.",
        )
        .open(true)
        .width(560.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            s.desktop.pending_connect_diff = None;
        })
        .build(k, layer);
}

/// Close the agent request dialog: a live secret-use request is denied (as before); a reviewed
/// proposal simply stays pending in the vault and the tray.
pub fn dismiss_agent_request_dialog(state: &mut AppState, tx: &mut Tx) {
    let Some(request) = state.desktop.agent_requests.presented() else {
        return;
    };
    let id = request.id;
    if matches!(request.source, AgentRequestSource::Proposal { .. }) {
        state.desktop.agent_requests.unfocus();
    } else {
        respond_agent_request(state, id, AgentRequestChoice::Deny, tx);
    }
}

/// Agent request modal for the presented queue entry (seat, secret or item, destination, and the
/// kind's choices). Reads the same queue as the tray menu.
pub fn agent_approval_dialog_view(state: &AppState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) {
    let Some(request) = state.desktop.agent_requests.presented() else {
        return;
    };
    let request_id = request.id;

    let detail_row = |key_id: &str, label: &str, value: String, mono: bool| {
        row()
            .key(key_id)
            .w_full()
            .justify_between()
            .items_center()
            .gap(12.0)
            .child(
                text(label)
                    .key(format!("{key_id}/lbl"))
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted),
            )
            .child(
                text(value)
                    .key(format!("{key_id}/val"))
                    .font(if mono {
                        ext.secret_mono
                    } else {
                        k.ty.ui_medium
                    })
                    .color(k.c.text_strong)
                    .wrap(),
            )
    };

    let (title, description, badge, subject_label) = match (&request.source, request.kind) {
        (
            AgentRequestSource::Proxy {
                approval_mode_label,
                ..
            },
            _,
        ) => (
            "Approve Agent Secret Injection",
            "An agent seat requested host-bound credential injection through Arxiph.",
            approval_mode_label.clone(),
            "Secret",
        ),
        (AgentRequestSource::IpcDisclosure { .. }, _) => (
            "Approve Agent Secret Request",
            "An agent seat asked Arxiph to disclose one secret field.",
            "Ask each time".to_owned(),
            "Item",
        ),
        (AgentRequestSource::Proposal { .. }, AgentRequestKind::StoreItem) => (
            "Save Item From Agent",
            "An agent seat proposed saving a new item to this vault.",
            "Proposal".to_owned(),
            "Item",
        ),
        (AgentRequestSource::Proposal { .. }, _) => (
            "Review Agent Suggestion",
            "An agent seat proposed changing an item in this vault.",
            "Proposal".to_owned(),
            "Item",
        ),
    };

    let mut well = col()
        .key("desktop/agent-approval-well")
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_03)
        .border(1.0, k.c.border_base)
        .child(detail_row(
            "desktop/agent-approval-secret",
            subject_label,
            request.subject.clone(),
            false,
        ));
    let note = match &request.source {
        AgentRequestSource::Proxy {
            destination_host,
            method,
            path,
            ..
        } => {
            well = well
                .child(detail_row(
                    "desktop/agent-approval-host",
                    "Destination host",
                    destination_host.clone(),
                    true,
                ))
                .child(detail_row(
                    "desktop/agent-approval-req",
                    "Request",
                    format!("{method} {path}"),
                    true,
                ));
            "Arxiph injects the credential directly into the outbound request to this bound host. The agent never receives the raw secret value."
        }
        AgentRequestSource::IpcDisclosure {
            client_label,
            field_label,
            reason,
            ..
        } => {
            well = well
                .child(detail_row(
                    "desktop/agent-approval-field",
                    "Field",
                    field_label.clone(),
                    true,
                ))
                .child(detail_row(
                    "desktop/agent-approval-client",
                    "Client",
                    client_label.clone(),
                    false,
                ));
            if !reason.is_empty() {
                well = well.child(detail_row(
                    "desktop/agent-approval-reason",
                    "Reason",
                    reason.clone(),
                    false,
                ));
            }
            "Allowing sends this one field to the agent once."
        }
        AgentRequestSource::Proposal {
            host, field_names, ..
        } => {
            if let Some(host) = host {
                well = well.child(detail_row(
                    "desktop/agent-approval-host",
                    "Website",
                    host.clone(),
                    true,
                ));
            }
            if !field_names.is_empty() {
                well = well.child(detail_row(
                    "desktop/agent-approval-fields",
                    "Fields",
                    field_names.join(", "),
                    true,
                ));
            }
            "Saving merges the agent's proposal through the same path as Agent Seats. Secret fields are never part of agent proposals."
        }
    };

    let mut body = col()
        .key("desktop/agent-approval-body")
        .w_full()
        .gap(12.0)
        .child(
            row()
                .key("desktop/agent-approval-header")
                .w_full()
                .justify_between()
                .items_center()
                .gap(8.0)
                .child(
                    row()
                        .key("desktop/agent-approval-seat")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(8.0)
                        .items_center()
                        .child(icons::bot(16.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(request.seat_label.clone())
                                .key("label")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    Badge::new(badge)
                        .variant(BadgeVariant::Accent)
                        .icon(&icons::raw::SHIELD_CHECK)
                        .build(k)
                        .key("desktop/agent-approval-mode"),
                ),
        )
        .child(well);
    if let AgentRequestSource::IpcDisclosure {
        cloud_warning: Some(warn),
        ..
    } = &request.source
    {
        body = body.child(
            Callout::danger()
                .title("Cloud AI Model Disclosure Warning")
                .description(warn.clone())
                .icon(&icons::raw::SHIELD_ALERT)
                .role("alert")
                .build(k)
                .key("desktop/agent-approval-cloud-warning"),
        );
    }
    body = body.child(
        text(note)
            .key("desktop/agent-approval-note")
            .font(k.ty.text_xsmall)
            .color(k.c.text_faint)
            .wrap()
            .w_full(),
    );

    let mut footer = row()
        .key("desktop/agent-approval-footer")
        .w_full()
        .gap(8.0)
        .items_center()
        .justify_end()
        .flex_wrap();
    let choices = request.choices();
    let primary = choices
        .iter()
        .rev()
        .copied()
        .find(|c| *c != AgentRequestChoice::Deny && *c != AgentRequestChoice::Review);
    for &choice in choices {
        if choice == AgentRequestChoice::Review {
            continue;
        }
        let key = match choice {
            AgentRequestChoice::AllowOnce => "desktop/agent-approval-once",
            AgentRequestChoice::AllowSession => "desktop/agent-approval-session",
            AgentRequestChoice::Save => "desktop/agent-approval-save",
            AgentRequestChoice::Deny | AgentRequestChoice::Review => "desktop/agent-approval-deny",
        };
        let is_primary = Some(choice) == primary;
        let mut button = Button::new(choice.label())
            .variant(if is_primary {
                ButtonVariant::Contrast
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .press_on_return(true)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                respond_agent_request(s, request_id, choice, tx);
            });
        if choice == AgentRequestChoice::Deny {
            button = button.icon(&icons::raw::X);
        } else if is_primary {
            button = button.icon(&icons::raw::SHIELD_CHECK);
        }
        let mut built = button.build(k).key(key);
        if is_primary {
            built = built.default_button();
        }
        footer = footer.child(built);
    }

    Dialog::new("desktop/agent-approval-dialog", title)
        .content_key("desktop/agent-approval-dialog")
        .description(description)
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(footer)
        .on_close_tx(|s: &mut AppState, tx: &mut Tx| {
            dismiss_agent_request_dialog(s, tx);
        })
        .build(k, layer);
}
