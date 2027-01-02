// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for desktop reliability fixes and the Local HTTP MCP server:
//! - Loopback-only validation, port-in-use detection, real HTTP listener on/off + bearer auth,
//!   vault-lock auto-stop, and keystore token rotation (`ARXIPH_KEYSTORE=memory`).
//! - FIDO2 security key credential creation before PRF `get` + plain CTAP2/biometric error
//!   reporting (no bare `E3000`; Apple `OSStatus -34018` surfaced clearly).
//! - Real Private Base `create_device_invite()` measurement + scannable QR / multi-frame output.
//! - Menu bar / tray Show/Hide state machine transitions and label synchronization.
//! - Rotating log sink (never logging secret values).

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arxiph_app::desktop::ctap_prompt::{
    DiagnosticPasskeyAuthenticator, create_prf_credential_for_enrollment, format_biometric_error,
    format_passkey_authenticator_error, format_passkey_enrollment_error,
};
use arxiph_app::desktop::mcp_server::{
    DesktopMcpServerHandle, load_or_create_bearer_token_in, mask_bearer_token,
    render_mcp_client_config_json, validate_mcp_bind_input,
};
use arxiph_app::desktop::tray::{
    TrayWindowAction, build_tray_menu, decide_tray_toggle, tray_toggle_label,
};
use arxiph_app::desktop_state::{DesktopCommand, DesktopEvent};
use arxiph_app::logging::RotatingLogSink;
use arxiph_app::settings_store::{McpServerPersistedConfig, PersistedAppSettings};
use arxiph_app::state::AppState;
use arxiph_app::views::sync_diagnostics::{InviteQrPlan, encode_device_invite_qr};
use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_platform::unlock::UnlockError;
use arxiph_store::{ArxiphVault, PrivateBaseProjectConfig, VaultOpenOptions, VaultProfile};
use privatebase::sync_engine::InMemoryKeystore;
use privatebase::sync_engine::hosted_auth::{
    PasskeyAuthenticator, PasskeyCapabilities, PasskeyError, PrfSupport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn wait_for_event<F>(inbox: &WorkerInbox, timeout: Duration, mut pred: F) -> Option<WorkerEvent>
where
    F: FnMut(&WorkerEvent) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    while Instant::now() < deadline {
        buf.clear();
        inbox.drain_into(&mut buf);
        for ev in buf.drain(..) {
            if pred(&ev) {
                return Some(ev);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

async fn raw_http_post_status(addr: SocketAddr, auth_header: Option<&str>) -> u16 {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect to local MCP HTTP server");
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write http req");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read http resp");
    let head = String::from_utf8_lossy(&resp);
    let status_line = head.lines().next().unwrap_or("");
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

#[test]
fn local_mcp_bind_validation_rejects_non_loopback_and_invalid_ports() {
    assert_eq!(
        validate_mcp_bind_input("127.0.0.1", "7460").expect("default loopback"),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7460)
    );
    assert_eq!(
        validate_mcp_bind_input("localhost", "0").expect("localhost ephemeral port"),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    );
    assert!(validate_mcp_bind_input("::1", "7460").is_ok());
    assert!(validate_mcp_bind_input("[::1]", "0").is_ok());

    for bad_host in [
        "0.0.0.0",
        "::",
        "192.168.1.42",
        "10.0.0.1",
        "example.com",
        "",
    ] {
        let err = validate_mcp_bind_input(bad_host, "7460")
            .expect_err(&format!("non-loopback host '{bad_host}' must be rejected"));
        assert!(
            err.to_ascii_lowercase().contains("loopback")
                || err.to_ascii_lowercase().contains("required"),
            "unexpected error for '{bad_host}': {err}"
        );
    }

    assert!(validate_mcp_bind_input("127.0.0.1", "99999").is_err());
    assert!(validate_mcp_bind_input("127.0.0.1", "abc").is_err());
    assert!(validate_mcp_bind_input("127.0.0.1", "").is_err());
}

#[tokio::test]
async fn local_mcp_server_reports_port_in_use_starts_authenticates_and_stops_on_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("mcp-test.db");

    // 1. Occupy a loopback port so we can verify inline port-in-use error reporting.
    let occupied_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind busy port");
    let busy_port = occupied_listener.local_addr().expect("busy addr").port();

    // 2. Open and unlock a real vault through the real worker loop (memory keystore only).
    let inbox = WorkerInbox::new();
    let worker = VaultWorkerHandle::spawn_with_keystore(
        inbox.clone(),
        arxiph_platform::unlock::KeystoreSelection::Memory,
    )
    .expect("spawn worker");
    assert!(worker.send(WorkerCommand::OpenVault {
        path: db_path.clone(),
        vault_name: "Test MCP Vault".to_owned(),
        profile: VaultProfile::Desktop,
        client_config: PrivateBaseProjectConfig::default(),
    }));
    assert!(
        wait_for_event(&inbox, Duration::from_secs(10), |ev| {
            matches!(ev, WorkerEvent::VaultOpened { .. })
        })
        .is_some(),
        "expected VaultOpened"
    );

    assert!(worker.send(WorkerCommand::UnlockPassword {
        password: secret_string("mcp-test-passphrase-123!".to_owned()),
        configure_if_unset: true,
    }));
    assert!(
        wait_for_event(&inbox, Duration::from_secs(15), |ev| {
            matches!(ev, WorkerEvent::Unlocked(_))
        })
        .is_some(),
        "expected Unlocked"
    );

    // 3. Port-in-use check: starting on busy_port fails inline with a clear port-in-use message.
    assert!(
        worker.send(WorkerCommand::Desktop(DesktopCommand::StartMcpServer {
            host: "127.0.0.1".to_owned(),
            port: busy_port,
        }))
    );
    let busy_ev = wait_for_event(&inbox, Duration::from_secs(10), |ev| {
        matches!(
            ev,
            WorkerEvent::Desktop(DesktopEvent::McpServerStatus {
                running: false,
                last_error: Some(_),
                ..
            })
        )
    })
    .expect("expected port-in-use error event");
    if let WorkerEvent::Desktop(DesktopEvent::McpServerStatus { last_error, .. }) = busy_ev {
        let msg = last_error.unwrap_or_default();
        assert!(
            msg.to_ascii_lowercase().contains("already in use")
                || msg.contains(&busy_port.to_string()),
            "expected port-in-use error, got: {msg}"
        );
    }
    drop(occupied_listener);

    // 4. Switch ON with port 0 (auto free loopback port): starts real listener & emits bearer token.
    assert!(
        worker.send(WorkerCommand::Desktop(DesktopCommand::StartMcpServer {
            host: "127.0.0.1".to_owned(),
            port: 0,
        }))
    );

    let mut token_opt = None;
    let mut bound_addr_opt = None;
    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline && (token_opt.is_none() || bound_addr_opt.is_none()) {
        buf.clear();
        inbox.drain_into(&mut buf);
        for ev in buf.drain(..) {
            match ev {
                WorkerEvent::Desktop(DesktopEvent::McpTokenReady { token, masked }) => {
                    assert!(masked.starts_with("pbseat_"));
                    assert!(!masked.contains(token.expose_secret()));
                    token_opt = Some(token);
                }
                WorkerEvent::Desktop(DesktopEvent::McpServerStatus {
                    running: true,
                    bound_addr: Some(addr),
                    endpoint_url: Some(url),
                    last_error: None,
                }) => {
                    assert!(url.starts_with("http://127.0.0.1:"));
                    assert!(url.ends_with("/mcp"));
                    bound_addr_opt = Some(addr.parse::<SocketAddr>().expect("valid SocketAddr"));
                }
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let token = token_opt.expect("expected McpTokenReady");
    let bound_addr = bound_addr_opt.expect("expected running McpServerStatus");
    assert!(bound_addr.ip().is_loopback());
    assert_ne!(bound_addr.port(), 0);

    // 5. Verify live HTTP bearer auth: unauthenticated and wrong token get 401; real token is NOT 401.
    let unauth_status = raw_http_post_status(bound_addr, None).await;
    assert_eq!(unauth_status, 401, "missing bearer token must be rejected");
    let wrong_status = raw_http_post_status(
        bound_addr,
        Some("Bearer pbseat_wrongwrongwrongwrongwrongwrongwrongwrong123"),
    )
    .await;
    assert_eq!(wrong_status, 401, "wrong bearer token must be rejected");

    let valid_status = raw_http_post_status(
        bound_addr,
        Some(&format!("Bearer {}", token.expose_secret())),
    )
    .await;
    assert_ne!(
        valid_status, 401,
        "valid bearer token must pass HTTP auth (got HTTP {valid_status})"
    );

    // 6. Verify token rotation replaces bearer token and restarts listener.
    assert!(worker.send(WorkerCommand::Desktop(DesktopCommand::RotateMcpToken)));
    let mut rotated_token = None;
    let mut restarted = false;
    let rot_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < rot_deadline && (rotated_token.is_none() || !restarted) {
        buf.clear();
        inbox.drain_into(&mut buf);
        for ev in buf.drain(..) {
            match ev {
                WorkerEvent::Desktop(DesktopEvent::McpTokenReady { token: t, .. }) => {
                    rotated_token = Some(t);
                }
                WorkerEvent::Desktop(DesktopEvent::McpServerStatus { running: true, .. }) => {
                    restarted = true;
                }
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let new_token = rotated_token.expect("expected rotated token");
    assert_ne!(token.expose_secret(), new_token.expose_secret());
    assert!(
        restarted,
        "expected MCP server to restart after token rotation"
    );
    let old_after_rotate = raw_http_post_status(
        bound_addr,
        Some(&format!("Bearer {}", token.expose_secret())),
    )
    .await;
    assert_eq!(
        old_after_rotate, 401,
        "old bearer token must be rejected after rotation"
    );

    // 7. Locking the vault stops the HTTP MCP listener immediately.
    assert!(worker.send(WorkerCommand::Lock));
    assert!(
        wait_for_event(&inbox, Duration::from_secs(10), |ev| {
            matches!(
                ev,
                WorkerEvent::Desktop(DesktopEvent::McpServerStatus { running: false, .. })
            )
        })
        .is_some(),
        "locking vault must stop local MCP server"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        tokio::net::TcpStream::connect(bound_addr).await.is_err(),
        "MCP TCP port must no longer accept connections after vault lock"
    );

    let _ = worker.send(WorkerCommand::Shutdown);
}

#[tokio::test]
async fn local_mcp_direct_handle_stop_and_per_vault_settings_persistence() {
    let ks = InMemoryKeystore::new();
    let (tok, verifier) =
        load_or_create_bearer_token_in(&ks, "/tmp/vault-a.db", false).expect("create token");
    let cfg_json = render_mcp_client_config_json("http://127.0.0.1:7460/mcp", tok.expose_secret());
    assert!(cfg_json.contains("\"http://127.0.0.1:7460/mcp\""));
    assert!(cfg_json.contains(&format!("Bearer {}", tok.expose_secret())));
    assert!(mask_bearer_token(tok.expose_secret()).starts_with("pbseat_"));

    // Verify DesktopMcpServerHandle starts and stops cleanly against a real vault.
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("direct-mcp.db");
    let vault = Arc::new(
        ArxiphVault::open(
            &db_path,
            VaultOpenOptions::new("Direct Vault").with_privatebase_options(
                privatebase::Options::new()
                    .keystore(privatebase::QuickstartKeystore::InMemoryTest)
                    .lan_discovery(false),
            ),
        )
        .await
        .expect("open vault"),
    );
    vault
        .privatebase()
        .configure_master_password("direct-mcp-test-pw!")
        .expect("set pw");
    vault
        .privatebase()
        .unlock_with_password("direct-mcp-test-pw!")
        .expect("unlock");
    vault.on_unlocked().expect("schema");

    let inbox = WorkerInbox::new();
    let handle = DesktopMcpServerHandle::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&vault),
        "Direct Vault".to_owned(),
        verifier,
        inbox.clone(),
    )
    .await
    .expect("start handle");
    let addr = handle.bound_addr();
    assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
    handle.stop(&inbox).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());

    // Per-vault persistence round-trip
    let mut app_state = AppState::default();
    app_state.desktop.mcp_server.enabled = true;
    app_state
        .desktop
        .mcp_server
        .host_edit
        .replace_text("::1".to_owned());
    app_state
        .desktop
        .mcp_server
        .port_edit
        .replace_text("7474".to_owned());
    let persisted = PersistedAppSettings::from_app_state_for_vault(&app_state, Some(&db_path));
    let raw = serde_json::to_string(&persisted).expect("serialize settings");
    assert!(
        !raw.contains("pbseat_"),
        "bearer token must never be written to settings.json"
    );
    let reloaded: PersistedAppSettings = serde_json::from_str(&raw).expect("deserialize settings");

    let mut target_state = AppState::default();
    reloaded.apply_to_app_state_for_vault(&mut target_state, Some(&db_path));
    assert!(target_state.desktop.mcp_server.enabled);
    assert_eq!(target_state.desktop.mcp_server.host_edit.text, "::1");
    assert_eq!(target_state.desktop.mcp_server.port_edit.text, "7474");

    // A different vault path does not inherit another vault's enabled MCP server.
    let other_path = dir.path().join("other-vault.db");
    let mut other_state = AppState::default();
    reloaded.apply_to_app_state_for_vault(&mut other_state, Some(&other_path));
    assert!(!other_state.desktop.mcp_server.enabled);
    assert_eq!(
        McpServerPersistedConfig::default().bind_port,
        arxiph_app::desktop::mcp_server::DEFAULT_MCP_HTTP_PORT
    );
}

struct StubPasskeyAuth {
    caps: PasskeyCapabilities,
    create_result: Mutex<Result<String, PasskeyError>>,
    get_result: Mutex<Result<String, PasskeyError>>,
}

impl PasskeyAuthenticator for StubPasskeyAuth {
    fn capabilities(&self) -> PasskeyCapabilities {
        self.caps
    }
    fn create(&self, _request_json: &str) -> Result<String, PasskeyError> {
        self.create_result.lock().unwrap().clone()
    }
    fn get(&self, _request_json: &str) -> Result<String, PasskeyError> {
        self.get_result.lock().unwrap().clone()
    }
}

#[test]
fn security_key_enrollment_creates_credential_and_maps_ctap_and_biometric_errors() {
    // 1. Fresh YubiKey 5 create() succeeds and returns credential ID bytes.
    let ok_auth = Arc::new(StubPasskeyAuth {
        caps: PasskeyCapabilities {
            available: true,
            prf: PrfSupport::Supported,
        },
        create_result: Mutex::new(Ok(serde_json::json!({
            "rawId": "AQIDBAUGBwgJCgsMDQ4PEA",
            "clientExtensionResults": { "prf": { "enabled": true } }
        })
        .to_string())),
        get_result: Mutex::new(Err(PasskeyError::Cancelled)),
    });
    let diag = DiagnosticPasskeyAuthenticator::new(ok_auth);
    let cred_id = create_prf_credential_for_enrollment(&diag, "arxiph.com", "Personal")
        .expect("fresh security key credential registration should succeed");
    assert_eq!(
        cred_id,
        vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );

    // 2. Key that creates a credential without PRF/hmac-secret is rejected clearly.
    let no_prf_auth = Arc::new(StubPasskeyAuth {
        caps: PasskeyCapabilities {
            available: true,
            prf: PrfSupport::Unknown,
        },
        create_result: Mutex::new(Ok(serde_json::json!({
            "rawId": "AQIDBA",
            "clientExtensionResults": { "prf": { "enabled": false } }
        })
        .to_string())),
        get_result: Mutex::new(Err(PasskeyError::Cancelled)),
    });
    let err = create_prf_credential_for_enrollment(no_prf_auth.as_ref(), "arxiph.com", "Personal")
        .expect_err("non-PRF credential must fail");
    assert!(
        err.to_ascii_lowercase().contains("hmac-secret")
            || err.to_ascii_lowercase().contains("prf")
    );

    // 3. DiagnosticPasskeyAuthenticator captures underlying PasskeyError and formats plain messages.
    let err_cases = [
        (
            PasskeyError::Unsupported("no security key detected".to_owned()),
            "No FIDO2 security key",
        ),
        (
            PasskeyError::Unsupported("set a PIN on your security key".to_owned()),
            "PIN set",
        ),
        (
            PasskeyError::Failed("incorrect security key PIN".to_owned()),
            "Incorrect security key PIN",
        ),
        (
            PasskeyError::Failed("security key PIN is blocked".to_owned()),
            "blocked",
        ),
        (PasskeyError::Cancelled, "not touched in time"),
        (
            PasskeyError::Failed("no matching credential on security key".to_owned()),
            "No matching Arxiph credential",
        ),
    ];
    for (pe, needle) in err_cases {
        let msg = format_passkey_authenticator_error(&pe);
        assert!(
            msg.contains(needle),
            "expected '{needle}' in formatted error for {pe:?}, got: {msg}"
        );
        assert!(
            !msg.contains("E3000"),
            "formatted error must never be bare E3000: {msg}"
        );

        let dummy_unlock = UnlockError::PrivateBase {
            code: privatebase::error_codes::CRYPTO,
            message: "opaque".to_owned(),
        };
        let combined = format_passkey_enrollment_error(&dummy_unlock, Some(&pe));
        assert!(combined.contains(needle));
    }

    // 4. Touch ID OSStatus -34018 explains signed .app bundle & scripts/package-macos.sh clearly.
    let bio_err = UnlockError::BiometricUnavailable(
        "SecKeyCreateRandomKey failed with OSStatus -34018 (errSecMissingEntitlement)".to_owned(),
    );
    let formatted_bio = format_biometric_error("Biometric enrollment", &bio_err);
    assert!(formatted_bio.contains("-34018"));
    assert!(formatted_bio.contains("keychain-access-groups"));
    assert!(formatted_bio.contains("scripts/package-macos.sh"));
}

#[tokio::test]
async fn real_privatebase_device_invite_produces_scannable_qr_plan() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("invite-qr.db");
    let vault = ArxiphVault::open(
        &db_path,
        VaultOpenOptions::new("Invite QR Vault").with_privatebase_options(
            privatebase::Options::new()
                .keystore(privatebase::QuickstartKeystore::InMemoryTest)
                .lan_discovery(false),
        ),
    )
    .await
    .expect("open vault");
    vault
        .privatebase()
        .configure_master_password("invite-qr-test-passphrase!")
        .expect("set pw");
    vault
        .privatebase()
        .unlock_with_password("invite-qr-test-passphrase!")
        .expect("unlock");
    vault.on_unlocked().expect("schema");

    let invite = vault
        .create_device_invite()
        .expect("create real device invite");
    let token_len = invite.expose_secret().len();
    assert!(
        token_len > 100,
        "real Private Base invite must be non-trivial (got {token_len} bytes)"
    );

    match encode_device_invite_qr(&invite) {
        InviteQrPlan::Single {
            matrix,
            token_bytes,
            encoded_bytes,
            used_raw_bytes,
        } => {
            eprintln!(
                "measured real device invite: {token_bytes} chars -> single QR ({encoded_bytes} B, raw={used_raw_bytes}, {}x{} modules)",
                matrix.size(),
                matrix.size()
            );
            assert_eq!(token_bytes, token_len);
            assert!(matrix.size() >= 21, "single QR matrix must be valid");
        }
        InviteQrPlan::MultiFrame {
            frames,
            token_bytes,
        } => {
            eprintln!(
                "measured real device invite: {token_bytes} chars -> {} scannable QR frames (first frame {}x{} modules)",
                frames.len(),
                frames[0].size(),
                frames[0].size()
            );
            assert_eq!(token_bytes, token_len);
            assert!(
                frames.len() >= 2,
                "multi-frame PQ invite must emit >= 2 scannable frames"
            );
            for frame in &frames {
                assert!(
                    frame.size() >= 21 && frame.size() <= 177,
                    "each QR frame must be a valid scannable QR version (size={})",
                    frame.size()
                );
            }
        }
        InviteQrPlan::TooLarge { reason, .. } => {
            panic!(
                "real Private Base device invite ({token_len} bytes) must encode via single or multi-frame QR, not fail: {reason}"
            );
        }
    }
}

#[test]
fn tray_show_hide_state_machine_and_labels_stay_in_sync() {
    // Visible, non-minimized -> Toggle hides; menu says "Hide Arxiph"
    assert_eq!(decide_tray_toggle(true, false), TrayWindowAction::Hide);
    assert_eq!(tray_toggle_label(true, false), "Hide Arxiph");

    // Hidden -> Toggle shows; menu says "Show Arxiph"
    assert_eq!(decide_tray_toggle(false, false), TrayWindowAction::Show);
    assert_eq!(tray_toggle_label(false, false), "Show Arxiph");

    // Visible but minimized -> Toggle restores/shows; menu says "Show Arxiph"
    assert_eq!(decide_tray_toggle(true, true), TrayWindowAction::Show);
    assert_eq!(tray_toggle_label(true, true), "Show Arxiph");

    let shown_menu = build_tray_menu(
        true,
        true,
        false,
        "CmdOrCtrl+Shift+Space",
        "CmdOrCtrl+Shift+L",
        &Default::default(),
    );
    assert!(format!("{:?}", shown_menu[0]).contains("Hide Arxiph"));
    let hidden_menu = build_tray_menu(
        true,
        false,
        false,
        "CmdOrCtrl+Shift+Space",
        "CmdOrCtrl+Shift+L",
        &Default::default(),
    );
    assert!(format!("{:?}", hidden_menu[0]).contains("Show Arxiph"));

    // Keep-running-in-tray policy respects both setting and tray-host presence
    let mut state = AppState::default();
    state.desktop.keep_running_in_tray = true;
    state.desktop.tray_host_shown = Some(true);
    assert!(state.desktop.should_keep_running_in_tray());

    state.desktop.keep_running_in_tray = false;
    assert!(!state.desktop.should_keep_running_in_tray());

    state.desktop.keep_running_in_tray = true;
    state.desktop.tray_host_shown = Some(false);
    assert!(!state.desktop.should_keep_running_in_tray());
}

#[test]
fn rotating_log_sink_rotates_and_writes_to_temp_dir() {
    use tracing_subscriber::fmt::MakeWriter;
    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join("logs/arxiph.log");
    let sink = RotatingLogSink::open(&log_path, 1024, 2).expect("open rotating log sink");
    let mut writer = sink.make_writer();
    for idx in 0..40 {
        writeln!(writer, "arxiph-log-entry-{idx:02}-non-secret-diagnostic").expect("write");
    }
    writer.flush().expect("flush");
    assert!(log_path.is_file());
    assert!(dir.path().join("logs/arxiph.log.1").is_file());
}

// ---------------------------------------------------------------------------
// Agent requests in the menu bar / tray (shared queue with the in-window dialog)
// ---------------------------------------------------------------------------

mod agent_tray {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use arxiph_app::desktop::agent_proxy::{
        AGENT_APPROVAL_TIMEOUT, DesktopAgentProxyRuntime, approval_pipeline,
        resolve_bridge_approval,
    };
    use arxiph_app::desktop::agent_requests::{
        self, AgentRequest, AgentRequestChoice, AgentRequestKind, AgentRequestSource,
    };
    use arxiph_app::desktop::tray::{
        self, TrayAgentEntry, TrayPendingModel, agent_menu_id, build_tray_menu, map_tray_event,
        tray_agent_entries, tray_title_for_count, tray_tooltip_for_count,
    };
    use arxiph_app::desktop_state::{
        AgentApprovalChoice, DesktopCommand, DesktopEvent, TrayActionKind, sample_agent_requests,
    };
    use arxiph_app::settings_store::PersistedAppSettings;
    use arxiph_app::state::{AppState, VaultSession, demo_vault_state};
    use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent, WorkerInbox};
    use arxiph_app::{DEFAULT_WINDOW_SIZE, build_app};
    use arxiph_crypto::secret::secret_string;
    use arxiph_proxy::policy::{
        ApprovalMode, HostPattern, InjectionMode, PolicyEngine, ProxyAuditLog, SeatGrant,
        SecretRule,
    };
    use arxiph_store::{ArxiphVault, VaultOpenOptions};
    use rune::{Env, Runtime, TrayEvent, TrayItem};
    use tokio::sync::mpsc;
    use uuid::Uuid;

    /// Proxy bearer token of the test seat: a real secret that must never reach any label.
    const SEAT_TOKEN: &str = "pxy_SENTINEL-secret-token-7f3a9c";

    fn menu_text(items: &[TrayItem], depth: usize, out: &mut String) {
        for item in items {
            let pad = "  ".repeat(depth);
            match item {
                TrayItem::Action { label, enabled, .. } => {
                    out.push_str(&format!(
                        "{pad}{label}{}\n",
                        if *enabled { "" } else { "  [disabled]" }
                    ));
                }
                TrayItem::Submenu { label, items, .. } => {
                    out.push_str(&format!("{pad}{label} >\n"));
                    menu_text(items, depth + 1, out);
                }
                TrayItem::Separator => out.push_str(&format!("{pad}---\n")),
                TrayItem::KeyEquivalent { item, .. } => {
                    menu_text(std::slice::from_ref(&**item), depth, out);
                }
                _ => {}
            }
        }
    }

    fn dump(vault_unlocked: bool, entries: &[TrayAgentEntry]) -> String {
        dump_model(
            vault_unlocked,
            &TrayPendingModel {
                agents: entries.to_vec(),
                ..TrayPendingModel::default()
            },
        )
    }

    fn dump_model(vault_unlocked: bool, model: &TrayPendingModel) -> String {
        let items = build_tray_menu(
            vault_unlocked,
            false,
            false,
            "CmdOrCtrl+Shift+Space",
            "CmdOrCtrl+Shift+L",
            model,
        );
        let mut out = String::new();
        menu_text(&items, 0, &mut out);
        out
    }

    fn unlocked_runtime(worker: Option<VaultWorkerHandle>) -> Runtime<AppState> {
        let mut state = AppState::default();
        state.session = VaultSession::Unlocked(Box::new(demo_vault_state("Personal Vault")));
        if let Some(w) = worker {
            state.attach_worker(w);
        }
        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
        rt.frame(0.0);
        rt
    }

    fn command_channel() -> (VaultWorkerHandle, mpsc::UnboundedReceiver<WorkerCommand>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            VaultWorkerHandle::with_command_channel(tx, WorkerInbox::new()),
            rx,
        )
    }

    fn tray_pick(rt: &mut Runtime<AppState>, id: Uuid, action: &str) {
        let ev = map_tray_event(&TrayEvent::Menu(agent_menu_id(id, action)))
            .expect("agent menu id maps to a desktop event");
        rt.update(move |s, tx| arxiph_app::desktop::apply_desktop_event(s, ev, 0.0, tx));
    }

    fn drain_commands(rx: &mut mpsc::UnboundedReceiver<WorkerCommand>) -> Vec<WorkerCommand> {
        let mut out = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            out.push(cmd);
        }
        out
    }

    /// Poll `inbox` until `pred` matches, keeping every other event in `seen`.
    async fn wait_inbox(
        inbox: &WorkerInbox,
        seen: &mut Vec<WorkerEvent>,
        mut pred: impl FnMut(&WorkerEvent) -> bool,
    ) -> WorkerEvent {
        if let Some(pos) = seen.iter().position(&mut pred) {
            return seen.remove(pos);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut buf = Vec::new();
        while Instant::now() < deadline {
            buf.clear();
            inbox.drain_into(&mut buf);
            let mut hit = None;
            for ev in buf.drain(..) {
                if hit.is_none() && pred(&ev) {
                    hit = Some(ev);
                } else {
                    seen.push(ev);
                }
            }
            if let Some(ev) = hit {
                return ev;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for inbox event; saw {seen:?}");
    }

    fn proxy_fixture(policy: &PolicyEngine, mode: ApprovalMode) -> (SeatGrant, SecretRule) {
        let rule = SecretRule {
            id: "rule-github".to_owned(),
            name: "GitHub token".to_owned(),
            secret_ref: "cx://personal/GitHub/token".to_owned(),
            hosts: vec![HostPattern("api.github.com".to_owned())],
            path_prefix: None,
            injection: InjectionMode::Header {
                name: "Authorization".to_owned(),
                template: "Bearer {v}".to_owned(),
            },
        };
        let grant = SeatGrant {
            seat_id: "seat-claude".to_owned(),
            seat_label: "Claude Code".to_owned(),
            proxy_token: secret_string(SEAT_TOKEN.to_owned()),
            rule_ids: vec![rule.id.clone()],
            approval_mode: mode,
            expires_at_unix_secs: None,
        };
        policy.add_rule(rule.clone());
        policy.add_grant(grant.clone());
        (grant, rule)
    }

    #[test]
    fn tray_menu_lists_agent_requests_with_count_choices_and_locked_view() {
        let mut queue = agent_requests::AgentRequestQueue::default();
        for r in sample_agent_requests() {
            queue.push(r);
        }
        let ids: Vec<Uuid> = queue.iter().map(|r| r.id).collect();

        let unlocked = dump(true, &tray_agent_entries(&queue, true));
        println!("--- tray menu, 2 pending, unlocked ---\n{unlocked}");
        assert!(unlocked.starts_with("Agent requests (2)  [disabled]\n"));
        assert!(unlocked.contains(
            "Claude Code wants to use GitHub token >\n  Allow once\n  Allow for this session\n  Deny\n"
        ));
        assert!(
            unlocked.contains(
                "Codex wants to save Stripe API >\n  Save\n  Review in Arxiph…\n  Deny\n"
            )
        );
        let header_end = unlocked.find("---").expect("section separator");
        assert!(unlocked[header_end..].contains("Show Arxiph"));

        // Menu ids round-trip into tray actions carrying the request id and choice.
        assert!(matches!(
            map_tray_event(&TrayEvent::Menu(agent_menu_id(ids[0], "session"))),
            Some(DesktopEvent::TrayAction(TrayActionKind::AgentRequest {
                request_id,
                choice: AgentRequestChoice::AllowSession,
            })) if request_id == ids[0]
        ));
        assert!(map_tray_event(&TrayEvent::Menu(agent_menu_id(ids[0], "bogus"))).is_none());

        // Locked: counts and "Unlock to answer" only, never seat labels or item names.
        queue.on_vault_locked();
        let locked_entries = tray_agent_entries(&queue, false);
        let locked = dump(false, &locked_entries);
        println!("--- tray menu, locked ---\n{locked}");
        assert!(locked.starts_with("Agent requests (1)  [disabled]\n"));
        assert!(locked.contains("Request to save an item >\n  Unlock to answer\n"));
        for name in ["Claude", "Codex", "Stripe", "GitHub"] {
            assert!(!locked.contains(name), "locked menu leaked {name}");
        }
        assert!(matches!(
            map_tray_event(&TrayEvent::Menu(agent_menu_id(ids[1], "unlock"))),
            Some(DesktopEvent::TrayAction(TrayActionKind::UnlockToAnswer { request_id }))
                if request_id == ids[1]
        ));

        // Count beside the icon and in the tooltip.
        assert_eq!(tray_tooltip_for_count(0), "Arxiph");
        assert_eq!(tray_tooltip_for_count(2), "Arxiph: 2 pending");
        if cfg!(target_os = "macos") {
            assert_eq!(tray_title_for_count(2), "2");
            assert_eq!(tray_title_for_count(0), "");
        } else {
            assert_eq!(tray_title_for_count(2), "Arxiph (2)");
        }
        assert_eq!(dump(true, &[]).lines().next(), Some("Show Arxiph"));
    }

    #[test]
    fn locked_vault_tray_answer_opens_unlock_flow_and_resolves_nothing() {
        let (worker, mut rx) = command_channel();
        let mut state = AppState::default();
        state.attach_worker(worker);
        assert!(!state.session.is_unlocked());
        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
        rt.frame(0.0);
        let proposal = sample_agent_requests().remove(1);
        let id = proposal.id;
        rt.update(move |s, _| {
            s.desktop.agent_requests.push(proposal);
        });
        rt.update(|s, _| s.desktop.window_visible = false);
        tray_pick(&mut rt, id, "save");
        assert!(
            rt.state.desktop.agent_requests.contains(id),
            "still pending"
        );
        assert!(
            drain_commands(&mut rx).is_empty(),
            "locked vault must not merge"
        );
        assert!(
            rt.state.desktop.window_visible,
            "unlock flow opened the window"
        );
    }

    #[test]
    fn dialog_and_tray_share_the_queue_and_resolve_once() {
        let (worker, mut rx) = command_channel();
        let mut rt = unlocked_runtime(Some(worker));
        let reqs = sample_agent_requests();
        let use_id = reqs[0].id;
        rt.update(move |s, tx| {
            for r in reqs {
                agent_requests::handle_request_arrived(s, r, tx);
            }
        });
        rt.frame(1.0 / 60.0);
        assert!(rt.find("desktop/agent-approval-dialog").is_some());
        assert_eq!(
            tray::active_tray_pending_model().agents.len(),
            2,
            "tray model follows the queue"
        );
        assert_eq!(
            tray_agent_entries(&rt.state.desktop.agent_requests, true).len(),
            2
        );

        // Dialog answers first; the tray click that raced it is a no-op.
        rt.click("desktop/agent-approval-once");
        tray_pick(&mut rt, use_id, "deny");
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 1, "exactly one answer dispatched: {cmds:?}");
        assert!(matches!(
            &cmds[0],
            WorkerCommand::Desktop(DesktopCommand::RespondAgentApproval {
                request_id,
                choice: AgentApprovalChoice::ApproveOnce,
            }) if *request_id == use_id
        ));
        rt.frame(2.0 / 60.0);
        assert!(
            rt.find("desktop/agent-approval-dialog").is_none(),
            "proposals open in the dialog only on review"
        );
        assert_eq!(rt.state.desktop.agent_requests.len(), 1);
    }

    #[test]
    fn bridge_resolves_exactly_once_when_dialog_and_tray_race() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let inbox = WorkerInbox::new();
            let (bridge, handler) = approval_pipeline(inbox.clone(), AGENT_APPROVAL_TIMEOUT);
            let policy = Arc::new(PolicyEngine::new(handler, Arc::new(ProxyAuditLog::new(16))));
            let (grant, rule) = proxy_fixture(&policy, ApprovalMode::AskEachTime);
            let p = Arc::clone(&policy);
            let pending = tokio::spawn(async move {
                p.authorize_rule_use(&grant, &rule, "api.github.com", "GET", "/user")
                    .await
            });
            let mut seen = Vec::new();
            let WorkerEvent::Desktop(DesktopEvent::AgentRequestArrived(req)) =
                wait_inbox(&inbox, &mut seen, |e| {
                    matches!(e, WorkerEvent::Desktop(DesktopEvent::AgentRequestArrived(_)))
                })
                .await
            else {
                unreachable!()
            };

            // Dialog (approve) and tray (deny) answer on two threads at once.
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let spawn_answer = |choice| {
                let bridge = Arc::clone(&bridge);
                let barrier = Arc::clone(&barrier);
                let id = req.id;
                std::thread::spawn(move || {
                    barrier.wait();
                    resolve_bridge_approval(&bridge, id, choice)
                })
            };
            let dialog = spawn_answer(AgentApprovalChoice::ApproveOnce);
            let tray = spawn_answer(AgentApprovalChoice::Deny);
            let wins = [dialog.join().unwrap(), tray.join().unwrap()];
            assert_eq!(wins.iter().filter(|w| **w).count(), 1, "{wins:?}");
            let outcome = pending.await.expect("join");
            assert_eq!(outcome.is_ok(), wins[0], "the winning answer decides");
            wait_inbox(&inbox, &mut seen, |e| {
                matches!(e, WorkerEvent::Desktop(DesktopEvent::AgentRequestCleared { request_id }) if *request_id == req.id)
            })
            .await;
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_request_leaves_queue_and_menu() {
        let inbox = WorkerInbox::new();
        let (bridge, handler) = approval_pipeline(inbox.clone(), Duration::from_millis(80));
        let policy = Arc::new(PolicyEngine::new(handler, Arc::new(ProxyAuditLog::new(16))));
        let (grant, rule) = proxy_fixture(&policy, ApprovalMode::AskOncePerSession);
        let p = Arc::clone(&policy);
        let pending = tokio::spawn(async move {
            p.authorize_rule_use(&grant, &rule, "api.github.com", "GET", "/user")
                .await
        });
        let mut seen = Vec::new();
        let arrived = wait_inbox(&inbox, &mut seen, |e| {
            matches!(
                e,
                WorkerEvent::Desktop(DesktopEvent::AgentRequestArrived(_))
            )
        })
        .await;
        let WorkerEvent::Desktop(arrived) = arrived else {
            unreachable!()
        };
        let mut queue_rt = unlocked_runtime(None);
        queue_rt.update(move |s, tx| arxiph_app::desktop::apply_desktop_event(s, arrived, 0.0, tx));
        assert_eq!(queue_rt.state.desktop.agent_requests.len(), 1);

        assert!(pending.await.expect("join").is_err(), "timeout denies");
        let cleared = wait_inbox(&inbox, &mut seen, |e| {
            matches!(
                e,
                WorkerEvent::Desktop(DesktopEvent::AgentRequestCleared { .. })
            )
        })
        .await;
        let WorkerEvent::Desktop(cleared) = cleared else {
            unreachable!()
        };
        let DesktopEvent::AgentRequestCleared { request_id } = &cleared else {
            unreachable!()
        };
        let request_id = *request_id;
        queue_rt.update(move |s, tx| arxiph_app::desktop::apply_desktop_event(s, cleared, 0.0, tx));
        assert!(queue_rt.state.desktop.agent_requests.is_empty());
        assert!(tray_agent_entries(&queue_rt.state.desktop.agent_requests, true).is_empty());
        assert!(
            !resolve_bridge_approval(&bridge, request_id, AgentApprovalChoice::ApproveOnce),
            "a late answer after timeout resolves nothing"
        );
    }

    #[test]
    fn proposal_save_and_deny_use_the_seats_merge_and_reject_path() {
        let (worker, mut rx) = command_channel();
        let mut rt = unlocked_runtime(Some(worker));
        let store = sample_agent_requests().remove(1);
        let suggest = AgentRequest {
            id: Uuid::from_bytes([0xb3; 16]),
            kind: AgentRequestKind::SuggestItem,
            subject: "GitHub".to_owned(),
            source: AgentRequestSource::Proposal {
                proposal_id_hex: "b3".repeat(16),
                host: Some("github.com".to_owned()),
                field_names: vec!["subtitle".to_owned()],
            },
            ..store.clone()
        };
        let (store_id, suggest_id) = (store.id, suggest.id);
        rt.update(move |s, _| {
            agent_requests::sync_proposal_requests(s, vec![store, suggest]);
        });

        tray_pick(&mut rt, store_id, "review");
        rt.frame(1.0 / 60.0);
        assert!(
            rt.find("desktop/agent-approval-dialog").is_some(),
            "review opens it"
        );
        assert!(rt.find("desktop/agent-approval-save").is_some());
        assert!(drain_commands(&mut rx).is_empty(), "review answers nothing");

        tray_pick(&mut rt, store_id, "save");
        tray_pick(&mut rt, suggest_id, "deny");
        tray_pick(&mut rt, suggest_id, "deny");
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 2, "{cmds:?}");
        assert!(
            matches!(&cmds[0], WorkerCommand::MergeProposal { proposal_id } if proposal_id == &"a2".repeat(16))
        );
        assert!(
            matches!(&cmds[1], WorkerCommand::RejectProposal { proposal_id, .. } if proposal_id == &"b3".repeat(16))
        );
        assert!(rt.state.desktop.agent_requests.is_empty());
    }

    #[test]
    fn notifications_only_when_backgrounded_and_enabled_with_names_only() {
        agent_requests::record_notifications_for_tests();
        let mut rt = unlocked_runtime(None);
        let mut reqs = sample_agent_requests().into_iter();
        let first = reqs.next().unwrap();
        let second = reqs.next().unwrap();

        rt.update(|s, _| {
            s.desktop.window_visible = true;
            s.desktop.window_focused = true;
        });
        rt.update(move |s, tx| agent_requests::handle_request_arrived(s, first, tx));
        assert!(
            agent_requests::take_recorded_notifications().is_empty(),
            "focused window"
        );

        rt.update(|s, _| s.desktop.window_visible = false);
        let second_id = second.id;
        rt.update(move |s, tx| agent_requests::handle_request_arrived(s, second, tx));
        let posted = agent_requests::take_recorded_notifications();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0].0, agent_requests::notification_id(second_id));
        assert_eq!(posted[0].1, "Agent wants to save an item (2 pending)");
        assert_eq!(posted[0].2, "Codex wants to save Stripe API");

        rt.update(|s, _| s.desktop.notify_agent_requests = false);
        let mut third = sample_agent_requests().remove(0);
        third.id = Uuid::from_bytes([0xc1; 16]);
        rt.update(move |s, tx| agent_requests::handle_request_arrived(s, third, tx));
        assert!(
            agent_requests::take_recorded_notifications().is_empty(),
            "toggle off"
        );

        // A notification click opens the window on that request.
        rt.update(move |s, tx| {
            arxiph_app::desktop::apply_desktop_event(
                s,
                DesktopEvent::AgentRequestReview {
                    request_id: second_id,
                },
                0.0,
                tx,
            );
        });
        assert!(rt.state.desktop.window_visible);
        assert_eq!(
            rt.state.desktop.agent_requests.presented().map(|r| r.id),
            Some(second_id)
        );

        // Setting persists next to keep_running_in_tray and defaults on.
        assert!(PersistedAppSettings::default().notify_agent_requests);
        let raw = serde_json::to_string(&PersistedAppSettings::from_app_state(&rt.state))
            .expect("serialize");
        assert!(raw.contains("\"notify_agent_requests\":false"));
        let mut restored = AppState::default();
        serde_json::from_str::<PersistedAppSettings>(&raw)
            .expect("deserialize")
            .apply_to_app_state(&mut restored);
        assert!(!restored.desktop.notify_agent_requests);
    }

    /// End to end: an agent seat's host-bound secret use goes through the real desktop proxy
    /// runtime (`DesktopAgentProxyRuntime` approval pipeline + audit sink), is answered from the
    /// tray event handler, and the worker's delivery path resolves it in the policy engine.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn e2e_proxy_use_request_answered_from_tray() {
        agent_requests::record_notifications_for_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = Arc::new(
            ArxiphVault::open(
                &dir.path().join("tray-e2e.db"),
                VaultOpenOptions::new("Tray Vault").with_privatebase_options(
                    privatebase::Options::new()
                        .keystore(privatebase::QuickstartKeystore::InMemoryTest)
                        .lan_discovery(false),
                ),
            )
            .await
            .expect("open vault"),
        );
        vault
            .privatebase()
            .configure_master_password("tray-e2e-test-pw!")
            .expect("set pw");
        vault
            .privatebase()
            .unlock_with_password("tray-e2e-test-pw!")
            .expect("unlock");
        vault.on_unlocked().expect("schema");

        let inbox = WorkerInbox::new();
        let proxy_ks = privatebase::sync_engine::InMemoryKeystore::new();
        let proxy = DesktopAgentProxyRuntime::start_with_keystore(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&vault),
            "tray-e2e",
            dir.path(),
            inbox.clone(),
            &proxy_ks,
        )
        .await
        .expect("start proxy runtime");
        let (grant, rule) = proxy_fixture(proxy.policy(), ApprovalMode::AskEachTime);
        let policy = Arc::clone(proxy.policy());
        let pending = tokio::spawn(async move {
            policy
                .authorize_rule_use(&grant, &rule, "api.github.com", "POST", "/graphql")
                .await
        });

        let mut seen = Vec::new();
        let WorkerEvent::Desktop(arrived) = wait_inbox(&inbox, &mut seen, |e| {
            matches!(
                e,
                WorkerEvent::Desktop(DesktopEvent::AgentRequestArrived(_))
            )
        })
        .await
        else {
            unreachable!()
        };
        let DesktopEvent::AgentRequestArrived(req) = &arrived else {
            unreachable!()
        };
        let request_id = req.id;
        assert_eq!(req.summary(), "Claude Code wants to use GitHub token");

        let (worker, mut rx) = command_channel();
        let mut rt = unlocked_runtime(Some(worker));
        rt.update(|s, _| {
            s.desktop.window_visible = false;
            s.desktop.window_focused = false;
        });
        rt.update(move |s, tx| arxiph_app::desktop::apply_desktop_event(s, arrived, 0.0, tx));
        let entries = tray_agent_entries(&rt.state.desktop.agent_requests, true);
        let menu = dump(true, &entries);
        let posted = agent_requests::take_recorded_notifications();
        assert_eq!(posted.len(), 1);

        // Answer from the tray menu: "Allow once".
        tray_pick(&mut rt, request_id, "once");
        let cmds = drain_commands(&mut rx);
        assert_eq!(cmds.len(), 1);
        let WorkerCommand::Desktop(DesktopCommand::RespondAgentApproval {
            request_id: got_id,
            choice,
        }) = cmds[0]
        else {
            panic!("unexpected command {:?}", cmds[0]);
        };
        assert_eq!(got_id, request_id);
        // What the worker does with `RespondAgentApproval`.
        assert!(proxy.resolve_approval(got_id, choice));
        assert!(pending.await.expect("join").is_ok(), "allowed once");

        // Same audit path as the dialog: policy audit sink -> ProxyAuditRecorded.
        let audit = wait_inbox(&inbox, &mut seen, |e| {
            matches!(e, WorkerEvent::Desktop(DesktopEvent::ProxyAuditRecorded { action, .. }) if action == "approval_granted")
        })
        .await;
        wait_inbox(&inbox, &mut seen, |e| {
            matches!(e, WorkerEvent::Desktop(DesktopEvent::AgentRequestCleared { request_id: id }) if *id == request_id)
        })
        .await;

        // A second answer (dialog or tray) is a no-op everywhere.
        tray_pick(&mut rt, request_id, "deny");
        assert!(drain_commands(&mut rx).is_empty());
        assert!(!proxy.resolve_approval(request_id, AgentApprovalChoice::Deny));
        assert!(rt.state.desktop.agent_requests.is_empty());

        // The seat's proxy token (a real secret) never reaches any surface.
        let surfaces = format!(
            "{menu}{posted:?}{:?}{audit:?}{}",
            rt.state.desktop.agent_requests,
            tray_tooltip_for_count(entries.len())
        );
        assert!(!surfaces.contains(SEAT_TOKEN));
        proxy.stop(&inbox);
    }
}

// ---------------------------------------------------------------------------
// Contact requests and Inbox entries in the menu bar / tray
// ---------------------------------------------------------------------------

mod pending_tray {
    use arxiph_app::contacts_scenes::scene_contacts_list;
    use arxiph_app::contacts_state::{ContactsCommand, ContactsEvent};
    use arxiph_app::desktop::tray::{
        TRAY_MENU_CONTACT_PREFIX, TRAY_MENU_INBOX_PREFIX, TrayPendingModel, build_tray_menu,
        map_tray_event, pending_menu_id, tray_pending_model,
    };
    use arxiph_app::desktop::tray_pending::{PendingTrayAction, tray_token};
    use arxiph_app::desktop_state::{DesktopEvent, TrayActionKind, sample_agent_requests};
    use arxiph_app::state::{AppState, NavSection};
    use arxiph_app::worker::{VaultWorkerHandle, WorkerCommand, WorkerInbox};
    use arxiph_app::{DEFAULT_WINDOW_SIZE, build_app};
    use arxiph_store::contacts::{InboxEntry, InboxEntryKind};
    use rune::{Env, Runtime, TrayEvent, TrayItem};
    use tokio::sync::mpsc;

    const ERIN: &str = "51515151515151515151515151515105";
    const PLAIN_SEND: &str = "env-send-05";
    const LOCKED_SEND: &str = "env-send-pw-06";

    fn menu_text(items: &[TrayItem], depth: usize, out: &mut String) {
        for item in items {
            let pad = "  ".repeat(depth);
            match item {
                TrayItem::Action { label, enabled, .. } => out.push_str(&format!(
                    "{pad}{label}{}\n",
                    if *enabled { "" } else { "  [disabled]" }
                )),
                TrayItem::Submenu { label, items, .. } => {
                    out.push_str(&format!("{pad}{label} >\n"));
                    menu_text(items, depth + 1, out);
                }
                TrayItem::Separator => out.push_str(&format!("{pad}---\n")),
                TrayItem::KeyEquivalent { item, .. } => {
                    menu_text(std::slice::from_ref(&**item), depth, out);
                }
                _ => {}
            }
        }
    }

    fn dump(state: &AppState) -> String {
        let model: TrayPendingModel = tray_pending_model(state);
        let items = build_tray_menu(
            state.session.is_unlocked(),
            true,
            false,
            "CmdOrCtrl+Shift+Space",
            "CmdOrCtrl+Shift+L",
            &model,
        );
        let mut out = String::new();
        menu_text(&items, 0, &mut out);
        out
    }

    /// Unlocked contacts scene (one contact request from @erin, Inbox with a connect request,
    /// an item, an agent Send and a vault invite and a data request) plus a plain Send and a
    /// password-protected Send, with two agent requests pending.
    fn runtime() -> (Runtime<AppState>, mpsc::UnboundedReceiver<WorkerCommand>) {
        let mut state = AppState::default();
        scene_contacts_list(&mut state);
        let (tx, rx) = mpsc::unbounded_channel();
        state.attach_worker(VaultWorkerHandle::with_command_channel(
            tx,
            WorkerInbox::new(),
        ));
        for r in sample_agent_requests() {
            state.desktop.agent_requests.push(r);
        }
        let u = state.unlocked_mut().expect("unlocked scene");
        let from = u.contacts.inbox[1].from.clone();
        for (id, title) in [(PLAIN_SEND, "Wi-Fi password"), (LOCKED_SEND, "Bank PIN")] {
            u.contacts.inbox.push(InboxEntry {
                id: id.to_owned(),
                kind: InboxEntryKind::Send,
                from: from.clone(),
                for_agent: false,
                title: Some(title.to_owned()),
                message: Some("hunter2-never-shown".to_owned()),
                received_at_unix_secs: 1,
            });
        }
        u.contacts.inbox_password_entry_id = Some(LOCKED_SEND.to_owned());
        let mut rt = build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
        rt.frame(0.0);
        (rt, rx)
    }

    fn pick(rt: &mut Runtime<AppState>, prefix: &str, id: &str, action: PendingTrayAction) {
        let ev = map_tray_event(&TrayEvent::Menu(pending_menu_id(
            prefix,
            tray_token(id),
            action,
        )))
        .expect("pending menu id maps");
        rt.update(move |s, tx| arxiph_app::desktop::apply_desktop_event(s, ev, 0.0, tx));
    }

    fn commands(rx: &mut mpsc::UnboundedReceiver<WorkerCommand>) -> Vec<ContactsCommand> {
        let mut out = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            if let WorkerCommand::Contacts(c) = cmd {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn tray_lists_contact_requests_and_every_inbox_kind_after_agent_requests() {
        let (rt, _rx) = runtime();
        let menu = dump(&rt.state);
        println!("--- tray menu, unlocked: agents + contacts + inbox ---\n{menu}");

        let agents = menu.find("Agent requests (2)").expect("agent section");
        let contacts = menu.find("Contact requests (1)").expect("contact section");
        let inbox = menu.find("Inbox (6)").expect("inbox section");
        let show = menu.find("Hide Arxiph").expect("window items");
        assert!(agents < contacts && contacts < inbox && inbox < show);

        assert!(menu.contains("@erin wants to connect >\n  Accept\n  Decline\n  Open in Arxiph\n"));
        assert_eq!(
            menu.matches("@erin wants to connect").count(),
            1,
            "a connect request is listed once (Contact requests, not again under Inbox)"
        );
        assert!(menu.contains(
            "Alice Mercer (@alice) sent GitHub Enterprise >\n  Save to vault\n  Open in Arxiph\n  Dismiss\n"
        ));
        assert!(menu.contains(
            "@bob sent CI Deploy Token for an agent >\n  Save and give to an agent…\n  Save to vault\n  Open in Arxiph\n  Dismiss\n"
        ));
        assert!(menu.contains(
            "Alice Mercer (@alice) invited you to Engineering Ops >\n  Join vault\n  Open in Arxiph\n  Dismiss\n"
        ));
        assert!(
            menu.contains(
                "requests Vendor SSH Public Key >\n  Answer\n  Open in Arxiph\n  Dismiss\n"
            )
        );
        assert!(
            menu.contains("sent Wi-Fi password >\n  Save to vault\n  Open in Arxiph\n  Dismiss\n")
        );
        // A Send whose link asked for a password never prompts in the tray.
        assert!(menu.contains("sent Bank PIN >\n  Open in Arxiph\n  Dismiss\n"));
        assert!(!menu.to_lowercase().contains("password:"));
        assert!(!menu.contains("hunter2"), "messages are never shown");

        // Combined count beside the icon.
        assert_eq!(tray_pending_model(&rt.state).total(), 2 + 1 + 6);
    }

    #[test]
    fn contact_request_accept_and_decline_use_the_contacts_commands() {
        let (mut rt, mut rx) = runtime();
        pick(
            &mut rt,
            TRAY_MENU_CONTACT_PREFIX,
            ERIN,
            PendingTrayAction::Accept,
        );
        pick(
            &mut rt,
            TRAY_MENU_CONTACT_PREFIX,
            ERIN,
            PendingTrayAction::Decline,
        );
        let cmds = commands(&mut rx);
        assert_eq!(cmds.len(), 2);
        assert!(
            matches!(&cmds[0], ContactsCommand::AcceptRequest { contact_id } if contact_id == ERIN)
        );
        assert!(
            matches!(&cmds[1], ContactsCommand::DeclineRequest { contact_id } if contact_id == ERIN)
        );

        // Open in Arxiph selects the contact and never accepts.
        pick(
            &mut rt,
            TRAY_MENU_CONTACT_PREFIX,
            ERIN,
            PendingTrayAction::OpenInArxiph,
        );
        assert!(
            commands(&mut rx)
                .iter()
                .all(|c| !matches!(c, ContactsCommand::AcceptRequest { .. }))
        );
        let u = rt.state.unlocked().unwrap();
        assert_eq!(u.contacts.selected_contact_id.as_deref(), Some(ERIN));
        assert!(matches!(u.nav, NavSection::Contacts));
    }

    #[test]
    fn inbox_actions_save_grant_join_answer_and_dismiss_use_the_inbox_commands() {
        let (mut rt, mut rx) = runtime();
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            "env-item-01",
            PendingTrayAction::SaveToVault,
        );
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            "env-agent-02",
            PendingTrayAction::SaveAndGrant,
        );
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            "offer-vault-03",
            PendingTrayAction::JoinVault,
        );
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            "env-req-04",
            PendingTrayAction::Answer,
        );
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            PLAIN_SEND,
            PendingTrayAction::Dismiss,
        );
        // Not offered for an item: ignored.
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            "env-item-01",
            PendingTrayAction::JoinVault,
        );
        let cmds = commands(&mut rx);
        assert_eq!(cmds.len(), 5, "{cmds:?}");
        assert!(
            matches!(&cmds[0], ContactsCommand::SaveInboxEntry { entry_id, password: None, grant_to_agent: false } if entry_id == "env-item-01")
        );
        assert!(
            matches!(&cmds[1], ContactsCommand::SaveInboxEntry { entry_id, password: None, grant_to_agent: true } if entry_id == "env-agent-02")
        );
        assert!(
            matches!(&cmds[2], ContactsCommand::JoinInboxVault { entry_id, local_name } if entry_id == "offer-vault-03" && local_name == "Engineering Ops")
        );
        assert!(
            matches!(&cmds[3], ContactsCommand::AnswerInboxRequest { entry_id } if entry_id == "env-req-04")
        );
        assert!(
            matches!(&cmds[4], ContactsCommand::DismissInboxEntry { entry_id } if entry_id == PLAIN_SEND)
        );
    }

    #[test]
    fn send_entries_save_and_password_protected_send_only_opens_arxiph() {
        let (mut rt, mut rx) = runtime();

        // Password-protected Send: Save is not offered; Open in Arxiph goes to the Inbox.
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            LOCKED_SEND,
            PendingTrayAction::SaveToVault,
        );
        assert!(
            commands(&mut rx).is_empty(),
            "never saves without the password"
        );
        rt.update(|s, _| s.desktop.window_visible = false);
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            LOCKED_SEND,
            PendingTrayAction::OpenInArxiph,
        );
        assert!(
            commands(&mut rx)
                .iter()
                .all(|c| !matches!(c, ContactsCommand::SaveInboxEntry { .. })),
            "opening only navigates (and refreshes the Inbox)"
        );
        assert!(rt.state.desktop.window_visible);
        let u = rt.state.unlocked().unwrap();
        assert!(matches!(u.nav, NavSection::ContactsInbox));
        assert_eq!(u.contacts.selected_inbox_id.as_deref(), Some(LOCKED_SEND));

        // Plain Send: Save goes out with no password; when Private Base answers E7804 the entry
        // switches to "Open in Arxiph" in the tray.
        pick(
            &mut rt,
            TRAY_MENU_INBOX_PREFIX,
            PLAIN_SEND,
            PendingTrayAction::SaveToVault,
        );
        let cmds = commands(&mut rx);
        assert!(
            matches!(&cmds[..], [ContactsCommand::SaveInboxEntry { entry_id, password: None, .. }] if entry_id == PLAIN_SEND)
        );
        rt.update(|s, tx| {
            arxiph_app::contacts_dispatch::apply_contacts_event(
                s,
                ContactsEvent::Error {
                    message: "E7804 password required".to_owned(),
                    code: Some(7804),
                },
                0.0,
                tx,
            );
        });
        let menu = dump(&rt.state);
        assert!(
            menu.contains("sent Wi-Fi password >\n  Open in Arxiph\n  Dismiss\n"),
            "{menu}"
        );
    }

    #[test]
    fn locked_vault_shows_counts_only_and_unlock_to_review() {
        let (mut rt, mut rx) = runtime();
        rt.update(|s, tx| s.lock(tx));
        let _ = commands(&mut rx);
        let menu = dump(&rt.state);
        println!("--- tray menu, locked ---\n{menu}");
        assert!(menu.contains("Contact requests (1)  [disabled]\nUnlock to review\n"));
        assert!(menu.contains("Inbox (6)  [disabled]\nUnlock to review\n"));
        for name in [
            "erin",
            "alice",
            "bob",
            "GitHub",
            "Engineering",
            "Wi-Fi",
            "Bank",
            "Codex",
            "Stripe",
        ] {
            assert!(!menu.contains(name), "locked tray leaked {name}:\n{menu}");
        }
        assert_eq!(
            tray_pending_model(&rt.state).total(),
            1 + 1 + 6,
            "proposal + counts"
        );
        assert!(matches!(
            map_tray_event(&TrayEvent::Menu("arxiph.tray.unlock-review".to_owned())),
            Some(DesktopEvent::TrayAction(TrayActionKind::ShowWindow))
        ));

        // A stale tray click while locked answers nothing and opens the unlock flow.
        rt.update(|s, _| s.desktop.window_visible = false);
        pick(
            &mut rt,
            TRAY_MENU_CONTACT_PREFIX,
            ERIN,
            PendingTrayAction::Accept,
        );
        assert!(commands(&mut rx).is_empty());
        assert!(rt.state.desktop.window_visible);
    }
}

#[cfg(not(target_os = "ios"))]
#[test]
fn desktop_tool_connect_uses_distinct_per_seat_proxy_tokens_and_rejects_static_credential() {
    use arxiph_app::desktop::agent_proxy::{
        build_connect_plan, delete_seat_proxy_token_in, execute_connect,
        load_or_create_seat_proxy_token_in,
    };
    use arxiph_proxy::connect::{AgentTool, ConnectPaths};

    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = ConnectPaths::new(tmp.path().join("home"), tmp.path().join("state"));
    let ca_pem = tmp.path().join("ca").join("arxiph-local-ca.pem");
    let ks = InMemoryKeystore::new();
    let (mcp_tok, _) =
        load_or_create_bearer_token_in(&ks, "/tmp/vault.db", false).expect("mcp token");

    // Static shared credential ("arxiph-local") MUST be rejected fail-closed.
    let static_tok = secret_string("arxiph-local".to_owned());
    assert!(
        build_connect_plan(
            AgentTool::ClaudeCode,
            &paths,
            "http://127.0.0.1:7460/mcp",
            &mcp_tok,
            "127.0.0.1:7461",
            &static_tok,
            &ca_pem,
        )
        .is_err(),
        "static arxiph-local proxy credential must be rejected"
    );

    // Distinct tools MUST receive distinct 256-bit keystore-minted proxy tokens.
    let claude_tok =
        load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code", false)
            .expect("claude proxy token");
    let codex_tok = load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-codex", false)
        .expect("codex proxy token");
    assert_ne!(claude_tok.expose_secret(), codex_tok.expose_secret());
    assert_ne!(claude_tok.expose_secret(), "arxiph-local");

    let claude_plan = execute_connect(
        AgentTool::ClaudeCode,
        &paths,
        "http://127.0.0.1:7460/mcp",
        &mcp_tok,
        "127.0.0.1:7461",
        &claude_tok,
        &ca_pem,
    )
    .expect("connect claude");
    let codex_plan = execute_connect(
        AgentTool::Codex,
        &paths,
        "http://127.0.0.1:7460/mcp",
        &mcp_tok,
        "127.0.0.1:7461",
        &codex_tok,
        &ca_pem,
    )
    .expect("connect codex");

    assert!(
        claude_plan
            .proposed_contents
            .contains(claude_tok.expose_secret())
    );
    // The CA file is legitimately named `arxiph-local-ca.pem`; the static credential must never
    // appear as the proxy URL password.
    assert!(!claude_plan.proposed_contents.contains(":arxiph-local@"));
    assert!(
        codex_plan
            .proposed_contents
            .contains(codex_tok.expose_secret())
    );
    assert!(!codex_plan.proposed_contents.contains(":arxiph-local@"));
    assert!(
        !codex_plan
            .proposed_contents
            .contains(claude_tok.expose_secret())
    );

    // Deleting the seat token (as Disconnect does) forces a fresh token on next connect.
    delete_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code")
        .expect("delete claude proxy token");
    let refreshed =
        load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code", false)
            .expect("mint fresh claude proxy token");
    assert_ne!(refreshed.expose_secret(), claude_tok.expose_secret());
}
