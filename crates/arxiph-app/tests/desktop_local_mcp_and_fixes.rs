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
        (PasskeyError::Cancelled, "cancelled or timed out"),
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
    );
    assert!(format!("{:?}", shown_menu[0]).contains("Hide Arxiph"));
    let hidden_menu = build_tray_menu(
        true,
        false,
        false,
        "CmdOrCtrl+Shift+Space",
        "CmdOrCtrl+Shift+L",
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
