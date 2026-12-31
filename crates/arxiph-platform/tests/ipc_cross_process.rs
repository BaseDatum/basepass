// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-process local IPC integration tests (Linux, macOS, Windows).
//!
//! Spawns the current test binary as an isolated child OS process to verify:
//! 1. Real cross-process Unix domain socket (`0600`) / Windows named pipe (user-SID DACL)
//!    communication with OS peer credential checks (`SO_PEERCRED` / `LOCAL_PEERCRED` +
//!    `LOCAL_PEERPID` / `GetNamedPipeClientProcessId` + `TokenUser` `EqualSid`).
//! 2. Full post-quantum X-Wing authenticated session handshake and encrypted RPC exchange
//!    across OS process boundaries.
//! 3. Rejection of unpaired child processes before any vault command executes.

#![cfg(all(feature = "ipc", any(unix, windows)))]

use std::env;
use std::process::Command;

use arxiph_ipc::{
    ClientCredentials, ExposeSecret, InMemoryPairedClientStore, IpcError, IpcErrorCode, IpcRequest,
    IpcResponse, PROTOCOL_VERSION, PairedClientRecord, PairingKey, SecretString,
    generate_client_id,
};
use arxiph_platform::ipc::{
    AuthenticatedClientChannel, AuthenticatedServerChannel, IpcEndpoint, IpcListener,
    IpcTransportError,
};
use uuid::Uuid;

const ENV_MODE: &str = "ARXIPH_IPC_TEST_MODE";
const ENV_ENDPOINT: &str = "ARXIPH_IPC_TEST_ENDPOINT";
const ENV_CLIENT_ID: &str = "ARXIPH_IPC_TEST_CLIENT_ID";
const ENV_KEY_HEX: &str = "ARXIPH_IPC_TEST_KEY_HEX";

fn encode_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "expected 64 hex chars");
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16).expect("valid hex") as u8;
        let lo = (chunk[1] as char).to_digit(16).expect("valid hex") as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

fn endpoint_from_env(raw: &str) -> IpcEndpoint {
    #[cfg(unix)]
    {
        IpcEndpoint::UnixPath(std::path::PathBuf::from(raw))
    }
    #[cfg(windows)]
    {
        IpcEndpoint::NamedPipe(raw.to_owned())
    }
}

fn endpoint_to_env(ep: &IpcEndpoint) -> String {
    match ep {
        IpcEndpoint::UnixPath(p) => p.to_string_lossy().into_owned(),
        IpcEndpoint::NamedPipe(n) => n.clone(),
    }
}

/// Child-process worker entry point invoked by [`cross_process_authenticated_ipc_and_unpaired_rejection`].
///
/// When invoked directly by `cargo test` without `ARXIPH_IPC_TEST_MODE` set, returns immediately.
#[tokio::test]
async fn cross_process_child_worker() {
    let Ok(mode) = env::var(ENV_MODE) else {
        return;
    };

    let endpoint = endpoint_from_env(&env::var(ENV_ENDPOINT).expect("endpoint env var"));
    let client_id =
        Uuid::parse_str(&env::var(ENV_CLIENT_ID).expect("client_id env var")).expect("valid uuid");
    let key_bytes = decode_hex_32(&env::var(ENV_KEY_HEX).expect("key env var"));

    let creds = ClientCredentials {
        client_id,
        label: "cross-process-child".into(),
        pairing_key: PairingKey::from_bytes(key_bytes),
        server_ek_fingerprint: [0x5Au8; 32],
    };

    match mode.as_str() {
        "paired" => {
            let mut client = AuthenticatedClientChannel::connect(&endpoint, &creds)
                .await
                .expect("paired child connects and completes X-Wing handshake");

            let pong = client
                .request(1, &IpcRequest::Ping)
                .await
                .expect("ping roundtrip succeeds");
            assert_eq!(pong.id, 1);
            assert!(matches!(
                pong.payload,
                IpcResponse::Pong {
                    protocol_version: 1
                }
            ));

            let totp = client
                .request(
                    2,
                    &IpcRequest::TotpCode {
                        vault_id: Uuid::nil(),
                        item_id: Uuid::nil(),
                        seat_id: None,
                    },
                )
                .await
                .expect("totp roundtrip succeeds");
            assert_eq!(totp.id, 2);
            match totp.payload {
                IpcResponse::TotpCode {
                    code,
                    remaining_secs,
                    period_secs,
                } => {
                    assert_eq!(code.expose_secret(), "654321");
                    assert_eq!(remaining_secs, 22);
                    assert_eq!(period_secs, 30);
                }
                other => panic!("unexpected response: {other:?}"),
            }

            client.close();
        }
        "unpaired" => {
            let res = AuthenticatedClientChannel::connect(&endpoint, &creds).await;
            assert!(
                matches!(
                    res,
                    Err(IpcTransportError::Protocol(IpcError::RemoteError {
                        code: IpcErrorCode::NotPaired,
                        ..
                    }))
                ),
                "expected NotPaired rejection, got {res:?}"
            );
        }
        other => panic!("unknown test mode: {other}"),
    }
}

#[tokio::test]
async fn cross_process_authenticated_ipc_and_unpaired_rejection() {
    // Guard against re-running the parent test inside a child worker invocation.
    if env::var_os(ENV_MODE).is_some() {
        return;
    }

    let tmp_dir = tempfile::tempdir().expect("create tempdir");
    #[cfg(unix)]
    let endpoint = IpcEndpoint::UnixPath(tmp_dir.path().join("xproc.sock"));
    #[cfg(windows)]
    let endpoint = {
        let _ = &tmp_dir;
        IpcEndpoint::NamedPipe(format!("arxiph-xproc-{}", generate_client_id().unwrap()))
    };

    let listener = IpcListener::bind(&endpoint).expect("bind IPC listener");

    let paired_client_id = generate_client_id().expect("generate client id");
    let paired_key = PairingKey::generate().expect("generate pairing key");
    let paired_key_hex = encode_hex(paired_key.expose_bytes());

    let mut store = InMemoryPairedClientStore::new();
    store.insert(PairedClientRecord {
        client_id: paired_client_id,
        label: "cross-process-child".into(),
        pairing_key: paired_key,
        server_ek_fingerprint: [0x5Au8; 32],
        paired_at_unix_secs: 1_770_000_000,
    });

    let exe = env::current_exe().expect("resolve current test binary");
    let ep_str = endpoint_to_env(&endpoint);

    // --- Part 1: Paired child process succeeds and reports its real OS PID ---
    let mut paired_child = Command::new(&exe)
        .args(["--exact", "cross_process_child_worker", "--nocapture"])
        .env(ENV_MODE, "paired")
        .env(ENV_ENDPOINT, &ep_str)
        .env(ENV_CLIENT_ID, paired_client_id.to_string())
        .env(ENV_KEY_HEX, &paired_key_hex)
        .spawn()
        .expect("spawn paired child process");
    let expected_child_pid = paired_child.id();

    let conn = listener.accept().await.expect("accept paired child");
    assert_eq!(
        conn.peer_identity().pid,
        Some(expected_child_pid),
        "OS peer credential PID must match spawned child process"
    );

    let mut server_channel = AuthenticatedServerChannel::accept(conn, &store)
        .await
        .expect("server completes X-Wing handshake with paired child");
    assert_eq!(server_channel.client_id(), paired_client_id);

    let req1 = server_channel.recv_request().await.expect("recv ping");
    assert_eq!(req1.id, 1);
    assert!(matches!(req1.payload, IpcRequest::Ping));
    server_channel
        .send_response(
            1,
            &IpcResponse::Pong {
                protocol_version: PROTOCOL_VERSION,
            },
        )
        .await
        .expect("send pong");

    let req2 = server_channel.recv_request().await.expect("recv totp");
    assert_eq!(req2.id, 2);
    assert!(matches!(req2.payload, IpcRequest::TotpCode { .. }));
    server_channel
        .send_response(
            2,
            &IpcResponse::TotpCode {
                code: SecretString::from("654321"),
                remaining_secs: 22,
                period_secs: 30,
            },
        )
        .await
        .expect("send totp");

    server_channel.close();

    let status = paired_child.wait().expect("wait for paired child");
    assert!(status.success(), "paired child failed with {status}");

    // --- Part 2: Unpaired child process is rejected before any vault command executes ---
    let rogue_id = generate_client_id().expect("generate rogue id");
    let rogue_key = PairingKey::generate().expect("generate rogue key");
    let rogue_key_hex = encode_hex(rogue_key.expose_bytes());

    let mut unpaired_child = Command::new(&exe)
        .args(["--exact", "cross_process_child_worker", "--nocapture"])
        .env(ENV_MODE, "unpaired")
        .env(ENV_ENDPOINT, &ep_str)
        .env(ENV_CLIENT_ID, rogue_id.to_string())
        .env(ENV_KEY_HEX, &rogue_key_hex)
        .spawn()
        .expect("spawn unpaired child process");

    let conn2 = listener.accept().await.expect("accept unpaired child");
    let server_res = AuthenticatedServerChannel::accept(conn2, &store).await;
    assert!(
        matches!(
            server_res,
            Err(IpcTransportError::Protocol(IpcError::NotPaired))
        ),
        "unpaired child must be rejected with NotPaired, got {server_res:?}"
    );

    let status2 = unpaired_child.wait().expect("wait for unpaired child");
    assert!(
        status2.success(),
        "unpaired child test helper failed with {status2}"
    );
}
