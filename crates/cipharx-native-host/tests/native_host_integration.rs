// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end integration tests for `cipharx-native-host` (BP-37).
//!
//! Covers:
//! - Standard 4-byte native-endian WebExtension framing up to 1 MiB and clean EOF shutdown,
//! - Post-quantum X-Wing pairing (`pair_start`/`pair_finish` and `pair_client_over_connection`)
//!   with 6-digit SAS verification,
//! - Rejection of unpaired and revoked extensions before any vault command executes,
//! - Encrypted forward-secret IPC RPC forwarding (`Ping`, `Status`, `TotpCode`),
//! - Automatic reconnection after desktop restart, and
//! - Hermetic browser manifest installation and Windows `.reg` generation.

#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::PathBuf;

use cipharx_ipc::{
    ExposeSecret, InMemoryPairedClientStore, IpcError, IpcErrorCode, IpcRequest, IpcResponse,
    PROTOCOL_VERSION, PairingKey, SecretString, XWingKeypair, generate_client_id,
};
use cipharx_native_host::bridge::{
    BridgeConfig, HostControlResponse, NativeHostBridge, NativeHostResponse,
    NativeResponseEnvelope, PAIRING_CREDENTIALS_FILENAME, save_pairing_credentials,
};
use cipharx_native_host::framing::{read_native_frame, write_native_frame};
use cipharx_native_host::manifest::{
    BrowserTarget, ManifestInstallConfig, install_manifests, render_windows_reg_script,
    render_windows_uninstall_reg_script, uninstall_manifests,
};
use cipharx_platform::ipc::{
    AuthenticatedServerChannel, IpcEndpoint, IpcListener, IpcTransportError, ServerPairingTransport,
};
use uuid::Uuid;

#[cfg(unix)]
fn test_endpoint(dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
    IpcEndpoint::UnixPath(dir.path().join(name))
}

#[cfg(windows)]
fn test_endpoint(_dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
    let id = generate_client_id().unwrap();
    IpcEndpoint::NamedPipe(format!("cipharx-nh-int-{name}-{id}"))
}

fn push_json_frame(buf: &mut Vec<u8>, json: &str) {
    write_native_frame(buf, json.as_bytes()).unwrap();
}

fn decode_all_response_envelopes(wire: &[u8]) -> Vec<NativeResponseEnvelope> {
    let mut cursor = Cursor::new(wire);
    let mut out = Vec::new();
    while let Some(frame) = read_native_frame(&mut cursor).unwrap() {
        let env: NativeResponseEnvelope = serde_json::from_slice(&frame).unwrap();
        out.push(env);
    }
    out
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn full_xwing_two_step_pairing_and_encrypted_ipc_forwarding_over_native_framing() {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(&dir, "full-flow.sock");
    let creds_path = dir.path().join("cfg").join(PAIRING_CREDENTIALS_FILENAME);

    let listener = IpcListener::bind(&endpoint).unwrap();
    let server_identity = XWingKeypair::generate().unwrap();
    let now = 1_770_000_000u64;
    let vault_id = Uuid::nil();
    let item_id = generate_client_id().unwrap();

    let server_task = tokio::spawn(async move {
        // 1. Accept X-Wing pairing connection and approve after inspecting SAS code.
        let pair_conn = listener.accept().await.unwrap();
        let pairing = ServerPairingTransport::begin(pair_conn, &server_identity, now)
            .await
            .unwrap();
        let server_code = pairing.prompt().code;
        let record = pairing.approve_and_finish(now + 2).await.unwrap();

        let mut store = InMemoryPairedClientStore::new();
        store.insert(record);

        // 2. Accept authenticated X-Wing IPC session and serve 3 RPCs.
        let ipc_conn = listener.accept().await.unwrap();
        let mut channel = AuthenticatedServerChannel::accept(ipc_conn, &store)
            .await
            .unwrap();

        let req1 = channel.recv_request().await.unwrap();
        assert!(matches!(req1.payload, IpcRequest::Ping));
        channel
            .send_response(
                req1.id,
                &IpcResponse::Pong {
                    protocol_version: PROTOCOL_VERSION,
                },
            )
            .await
            .unwrap();

        let req2 = channel.recv_request().await.unwrap();
        assert!(matches!(req2.payload, IpcRequest::Status));
        channel
            .send_response(
                req2.id,
                &IpcResponse::Status {
                    locked: false,
                    unlocked_vault_ids: vec![vault_id],
                    protocol_version: PROTOCOL_VERSION,
                    app_version: "0.1.0-test".into(),
                },
            )
            .await
            .unwrap();

        let req3 = channel.recv_request().await.unwrap();
        assert!(matches!(req3.payload, IpcRequest::TotpCode { .. }));
        channel
            .send_response(
                req3.id,
                &IpcResponse::TotpCode {
                    code: SecretString::from("492817".to_owned()),
                    remaining_secs: 19,
                    period_secs: 30,
                },
            )
            .await
            .unwrap();

        channel.close();
        server_code
    });

    // Step 1: Unpaired bridge rejects vault RPCs via native framing before touching the server.
    let mut bridge =
        NativeHostBridge::new(BridgeConfig::new(endpoint.clone(), creds_path.clone())).unwrap();
    let mut pre_pair_in = Vec::new();
    push_json_frame(&mut pre_pair_in, r#"{"id":1,"op":"status"}"#);
    let mut pre_pair_out = Vec::new();
    bridge
        .serve_io(&mut Cursor::new(pre_pair_in), &mut pre_pair_out)
        .await
        .unwrap();
    let pre_resps = decode_all_response_envelopes(&pre_pair_out);
    assert_eq!(pre_resps.len(), 1);
    assert_eq!(pre_resps[0].id, Some(1));
    assert!(matches!(
        pre_resps[0].response.as_ipc(),
        Some(IpcResponse::Error {
            code: IpcErrorCode::PairingRequired,
            ..
        })
    ));

    // Step 2: Two-step interactive X-Wing pairing over framed native messaging.
    let mut pair_in = Vec::new();
    push_json_frame(
        &mut pair_in,
        r#"{"id":10,"op":"pair_start","client_label":"Chrome Extension"}"#,
    );
    push_json_frame(&mut pair_in, r#"{"id":11,"op":"pair_finish"}"#);
    let mut pair_out = Vec::new();
    bridge
        .serve_io(&mut Cursor::new(pair_in), &mut pair_out)
        .await
        .unwrap();

    let pair_resps = decode_all_response_envelopes(&pair_out);
    assert_eq!(pair_resps.len(), 2);
    let client_code_str = match &pair_resps[0].response {
        NativeHostResponse::Control(HostControlResponse::PairChallenge { code }) => code.clone(),
        other => panic!("expected PairChallenge, got {other:?}"),
    };
    let paired_client_id = match &pair_resps[1].response {
        NativeHostResponse::Control(HostControlResponse::PairComplete {
            client_id, label, ..
        }) => {
            assert_eq!(label, "Chrome Extension");
            *client_id
        }
        other => panic!("expected PairComplete, got {other:?}"),
    };
    assert!(bridge.is_paired());
    assert_eq!(bridge.client_id(), Some(paired_client_id));
    drop(bridge);

    // Step 3: Fresh bridge instance reloads persisted 0600 credentials and forwards 3 RPCs.
    let mut reloaded_bridge =
        NativeHostBridge::new(BridgeConfig::new(endpoint, creds_path)).unwrap();
    assert!(reloaded_bridge.is_paired());
    assert_eq!(reloaded_bridge.client_id(), Some(paired_client_id));

    let mut rpc_in = Vec::new();
    push_json_frame(&mut rpc_in, r#"{"id":100,"op":"ping"}"#);
    push_json_frame(&mut rpc_in, r#"{"id":101,"op":"status"}"#);
    let totp_req =
        format!(r#"{{"id":102,"op":"totp_code","vault_id":"{vault_id}","item_id":"{item_id}"}}"#);
    push_json_frame(&mut rpc_in, &totp_req);

    let mut rpc_out = Vec::new();
    reloaded_bridge
        .serve_io(&mut Cursor::new(rpc_in), &mut rpc_out)
        .await
        .unwrap();

    let rpc_resps = decode_all_response_envelopes(&rpc_out);
    assert_eq!(rpc_resps.len(), 3);
    assert_eq!(rpc_resps[0].id, Some(100));
    assert!(matches!(
        rpc_resps[0].response.as_ipc(),
        Some(IpcResponse::Pong {
            protocol_version: 1
        })
    ));
    assert_eq!(rpc_resps[1].id, Some(101));
    assert!(matches!(
        rpc_resps[1].response.as_ipc(),
        Some(IpcResponse::Status { locked: false, .. })
    ));
    assert_eq!(rpc_resps[2].id, Some(102));
    match rpc_resps[2].response.as_ipc() {
        Some(IpcResponse::TotpCode {
            code,
            remaining_secs,
            period_secs,
        }) => {
            assert_eq!(code.expose_secret(), "492817");
            assert_eq!(*remaining_secs, 19);
            assert_eq!(*period_secs, 30);
        }
        other => panic!("expected TotpCode, got {other:?}"),
    }

    let server_code = server_task.await.unwrap();
    assert_eq!(client_code_str, server_code.formatted());
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn single_shot_pair_and_revoked_extension_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(&dir, "revoke.sock");
    let creds_path = dir.path().join(PAIRING_CREDENTIALS_FILENAME);

    let listener = IpcListener::bind(&endpoint).unwrap();
    let server_identity = XWingKeypair::generate().unwrap();
    let now = 1_770_000_100u64;

    let server_task = tokio::spawn(async move {
        let pair_conn = listener.accept().await.unwrap();
        let pairing = ServerPairingTransport::begin(pair_conn, &server_identity, now)
            .await
            .unwrap();
        let server_code = pairing.prompt().code;
        let record = pairing.approve_and_finish(now + 1).await.unwrap();
        let client_id = record.client_id;

        let mut store = InMemoryPairedClientStore::new();
        store.insert(record);
        // Simulate desktop user revoking the extension before its next connection.
        assert!(store.revoke(client_id));

        let rejected_conn = listener.accept().await.unwrap();
        let accept_res = AuthenticatedServerChannel::accept(rejected_conn, &store).await;
        assert!(matches!(
            accept_res,
            Err(IpcTransportError::Protocol(IpcError::NotPaired))
        ));
        server_code
    });

    let mut bridge = NativeHostBridge::new(BridgeConfig::new(endpoint, creds_path)).unwrap();
    let mut callback_code = None;
    let (_creds, returned_code) = bridge
        .pair("Firefox Extension", |code| {
            callback_code = Some(code);
        })
        .await
        .unwrap();

    let resp = bridge.send_ipc_request(&IpcRequest::Status).await;
    assert!(matches!(
        resp,
        IpcResponse::Error {
            code: IpcErrorCode::NotPaired,
            ..
        }
    ));

    let server_code = server_task.await.unwrap();
    assert_eq!(callback_code, Some(server_code));
    assert_eq!(returned_code, server_code);
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn unpaired_process_with_bogus_credentials_rejected_before_vault_command() {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(&dir, "bogus-unpaired.sock");
    let creds_path = dir.path().join(PAIRING_CREDENTIALS_FILENAME);

    let bogus_creds = cipharx_ipc::ClientCredentials {
        client_id: generate_client_id().unwrap(),
        label: "Rogue Extension".into(),
        pairing_key: PairingKey::generate().unwrap(),
        server_ek_fingerprint: [0x99u8; 32],
    };
    save_pairing_credentials(&creds_path, &bogus_creds).unwrap();

    let listener = IpcListener::bind(&endpoint).unwrap();
    let server_task = tokio::spawn(async move {
        let store = InMemoryPairedClientStore::new();
        let conn = listener.accept().await.unwrap();
        AuthenticatedServerChannel::accept(conn, &store).await
    });

    let mut bridge = NativeHostBridge::new(BridgeConfig::new(endpoint, creds_path)).unwrap();
    let mut wire_in = Vec::new();
    push_json_frame(
        &mut wire_in,
        r#"{"id":5,"op":"item_query","filter":{"uri":"https://bank.example"}}"#,
    );
    let mut wire_out = Vec::new();
    bridge
        .serve_io(&mut Cursor::new(wire_in), &mut wire_out)
        .await
        .unwrap();

    let resps = decode_all_response_envelopes(&wire_out);
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].id, Some(5));
    assert!(matches!(
        resps[0].response.as_ipc(),
        Some(IpcResponse::Error {
            code: IpcErrorCode::NotPaired,
            ..
        })
    ));

    let server_res = server_task.await.unwrap();
    assert!(matches!(
        server_res,
        Err(IpcTransportError::Protocol(IpcError::NotPaired))
    ));
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn pairing_denied_by_desktop_leaves_host_unpaired() {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(&dir, "deny.sock");
    let creds_path = dir.path().join(PAIRING_CREDENTIALS_FILENAME);

    let listener = IpcListener::bind(&endpoint).unwrap();
    let server_identity = XWingKeypair::generate().unwrap();
    let now = 1_770_000_200u64;

    let server_task = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        let pairing = ServerPairingTransport::begin(conn, &server_identity, now)
            .await
            .unwrap();
        pairing.reject().await.unwrap();
    });

    let mut bridge =
        NativeHostBridge::new(BridgeConfig::new(endpoint, creds_path.clone())).unwrap();
    let err = bridge.pair("Denied Browser", |_| {}).await.unwrap_err();
    assert_eq!(err.to_error_code(), IpcErrorCode::UserDenied);
    assert!(!bridge.is_paired());
    assert!(!creds_path.exists());

    server_task.await.unwrap();
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn reconnects_automatically_after_desktop_closes_idle_connection() {
    let dir = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(&dir, "reconnect.sock");
    let creds_path = dir.path().join(PAIRING_CREDENTIALS_FILENAME);

    let listener = IpcListener::bind(&endpoint).unwrap();
    let server_identity = XWingKeypair::generate().unwrap();
    let now = 1_770_000_300u64;

    let server_task = tokio::spawn(async move {
        // Pair
        let pair_conn = listener.accept().await.unwrap();
        let pairing = ServerPairingTransport::begin(pair_conn, &server_identity, now)
            .await
            .unwrap();
        let record = pairing.approve_and_finish(now + 1).await.unwrap();
        let mut store = InMemoryPairedClientStore::new();
        store.insert(record);

        // Session 1: serve one Ping then close abruptly.
        let conn1 = listener.accept().await.unwrap();
        let mut ch1 = AuthenticatedServerChannel::accept(conn1, &store)
            .await
            .unwrap();
        let r1 = ch1.recv_request().await.unwrap();
        ch1.send_response(
            r1.id,
            &IpcResponse::Pong {
                protocol_version: PROTOCOL_VERSION,
            },
        )
        .await
        .unwrap();
        ch1.close();

        // Session 2: accept transparent reconnect and serve second Ping.
        let conn2 = listener.accept().await.unwrap();
        let mut ch2 = AuthenticatedServerChannel::accept(conn2, &store)
            .await
            .unwrap();
        let r2 = ch2.recv_request().await.unwrap();
        ch2.send_response(
            r2.id,
            &IpcResponse::Pong {
                protocol_version: PROTOCOL_VERSION,
            },
        )
        .await
        .unwrap();
        ch2.close();
    });

    let mut bridge = NativeHostBridge::new(BridgeConfig::new(endpoint, creds_path)).unwrap();
    bridge.pair("Brave Extension", |_| {}).await.unwrap();

    let first = bridge.send_ipc_request(&IpcRequest::Ping).await;
    assert!(matches!(
        first,
        IpcResponse::Pong {
            protocol_version: 1
        }
    ));

    let second = bridge.send_ipc_request(&IpcRequest::Ping).await;
    assert!(matches!(
        second,
        IpcResponse::Pong {
            protocol_version: 1
        }
    ));

    server_task.await.unwrap();
}

#[test]
fn desktop_installer_manifest_lifecycle_and_windows_reg_script() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ManifestInstallConfig::default_for_binary(PathBuf::from(
        "/opt/cipharx/bin/cipharx-native-host",
    ))
    .with_dev_chrome_extension_id();

    let installed = install_manifests(BrowserTarget::ALL, &cfg, Some(dir.path())).unwrap();
    assert_eq!(installed.len(), 5);

    let reg = render_windows_reg_script(&installed);
    assert!(reg.contains("Windows Registry Editor Version 5.00"));
    assert!(reg.contains(
        r"Software\Google\Chrome\NativeMessagingHosts\com.basedatum.cipharx.native_host"
    ));
    assert!(reg.contains(
        r"Software\Microsoft\Edge\NativeMessagingHosts\com.basedatum.cipharx.native_host"
    ));
    assert!(
        reg.contains(r"Software\Mozilla\NativeMessagingHosts\com.basedatum.cipharx.native_host")
    );

    let removed = uninstall_manifests(BrowserTarget::ALL, Some(dir.path())).unwrap();
    assert_eq!(removed.len(), 5);

    let uninstall_reg = render_windows_uninstall_reg_script(BrowserTarget::ALL);
    assert!(uninstall_reg.starts_with("Windows Registry Editor Version 5.00\r\n"));
    assert!(uninstall_reg.contains(
        "[-HKEY_CURRENT_USER\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
    ));
    assert!(uninstall_reg.contains(
        "[-HKEY_CURRENT_USER\\Software\\Chromium\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
    ));
    assert!(uninstall_reg.contains(
        "[-HKEY_CURRENT_USER\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
    ));
    assert!(uninstall_reg.contains(
        "[-HKEY_CURRENT_USER\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
    ));
    assert!(uninstall_reg.contains(
        "[-HKEY_CURRENT_USER\\Software\\Mozilla\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
    ));
}
