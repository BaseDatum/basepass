// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end hardening integration tests for Wave 4 `S1` (persistent desktop IPC server
//! X-Wing identity + paired-client store) and `S6` (`ClipboardCopy`, `PasskeyCreate`,
//! `PasskeyGet`, and `SshSign` policy-gated desktop IPC handlers).

#![forbid(unsafe_code)]
#![cfg(any(unix, windows))]

use std::sync::{Arc, RwLock};
use std::time::Duration;

use arxiph_app::desktop::ipc_server::{IpcApprovalBridge, IpcServerHandle};
use arxiph_app::desktop_state::{DesktopEvent, IpcApprovalPrompt};
use arxiph_app::worker::{WorkerEvent, WorkerInbox};
use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, SshKeyItem, SshKeyType, VaultItem,
};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_ipc::{
    ClientCredentials, IpcError, IpcErrorCode, IpcRequest, IpcResponse, PROTOCOL_VERSION,
    UserVerificationRequirement,
};
use arxiph_platform::ipc::{
    AuthenticatedClientChannel, CLI_PAIRING_FILENAME, DEFAULT_IPC_SERVER_STORE_FILENAME,
    IpcConnection, IpcEndpoint, IpcTransportError, PairedCredentialFile, PersistentIpcServerStore,
    pair_client_over_connection,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultStore};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use privatebase::{InMemoryKeystore, Keystore};

/// In-memory keystore (never the host keychain), offline, test-only unprotected vault options.
fn hermetic_unprotected_options(name: &str) -> VaultOpenOptions {
    VaultOpenOptions::new(name)
        .with_lock_config(privatebase::LockConfig::off())
        .with_privatebase_options(
            privatebase::Options::new()
                .keystore(privatebase::QuickstartKeystore::InMemoryTest)
                .network_enabled(false)
                .lan_discovery(false)
                .ephemeral(true),
        )
}

fn temp_ipc_endpoint(dir: &tempfile::TempDir, name: &str) -> IpcEndpoint {
    #[cfg(unix)]
    {
        IpcEndpoint::UnixPath(dir.path().join(name))
    }
    #[cfg(windows)]
    {
        let slug = name.trim_end_matches(".sock");
        IpcEndpoint::NamedPipe(format!("arxiph-test-w4-{slug}-{}", std::process::id()))
    }
}

async fn wait_for_prompt(inbox: &WorkerInbox) -> IpcApprovalPrompt {
    let mut events = Vec::new();
    for _ in 0..150 {
        events.clear();
        if inbox.drain_into(&mut events) {
            for ev in events.drain(..) {
                if let WorkerEvent::Desktop(DesktopEvent::IpcApprovalRequested(prompt)) = ev {
                    return prompt;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for IpcApprovalRequested");
}

async fn pair_test_client(
    ep: &IpcEndpoint,
    label: &str,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> ClientCredentials {
    let inbox_clone = inbox.clone();
    let approvals_clone = Arc::clone(approvals);
    let resolver = tokio::spawn(async move {
        let prompt = wait_for_prompt(&inbox_clone).await;
        assert!(prompt.sas_code.is_some());
        assert!(approvals_clone.resolve(prompt.request_id, true));
    });

    let mut conn = IpcConnection::connect(ep)
        .await
        .expect("connect for pairing");
    let creds = pair_client_over_connection(&mut conn, label, |_| {})
        .await
        .expect("pairing must succeed");
    resolver.await.expect("pairing resolver");
    creds
}

fn push_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("ssh string fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

/// Build a valid RFC 8032 §7.1 Ed25519 OpenSSH private key PEM, OpenSSH public key line,
/// and canonical `SHA256:...` fingerprint without external test keygen dependencies.
fn rfc8032_ed25519_openssh_keypair() -> (String, String, String) {
    // RFC 8032 §7.1 Test Vector 1 (secret seed -> public key).
    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const PUBKEY: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];

    let mut pub_blob = Vec::new();
    push_ssh_string(&mut pub_blob, b"ssh-ed25519");
    push_ssh_string(&mut pub_blob, &PUBKEY);

    let public_key_line = format!("ssh-ed25519 {} test@arxiph", STANDARD.encode(&pub_blob));
    let fingerprint =
        arxiph_ssh::compute_ssh_fingerprint(&public_key_line).expect("compute ssh fingerprint");

    let mut priv_section = Vec::new();
    priv_section.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    priv_section.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    push_ssh_string(&mut priv_section, b"ssh-ed25519");
    push_ssh_string(&mut priv_section, &PUBKEY);
    let mut seed_and_pub = Vec::with_capacity(64);
    seed_and_pub.extend_from_slice(&SEED);
    seed_and_pub.extend_from_slice(&PUBKEY);
    push_ssh_string(&mut priv_section, &seed_and_pub);
    push_ssh_string(&mut priv_section, b"test@arxiph");
    let mut pad = 1u8;
    while !priv_section.len().is_multiple_of(8) {
        priv_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut key_file = Vec::new();
    key_file.extend_from_slice(b"openssh-key-v1\0");
    push_ssh_string(&mut key_file, b"none");
    push_ssh_string(&mut key_file, b"none");
    push_ssh_string(&mut key_file, b"");
    key_file.extend_from_slice(&1u32.to_be_bytes());
    push_ssh_string(&mut key_file, &pub_blob);
    push_ssh_string(&mut key_file, &priv_section);

    let b64 = STANDARD.encode(&key_file);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).expect("ascii base64"));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    (pem, public_key_line, fingerprint)
}

fn build_git_sshsig_payload() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(arxiph_ssh::SSHSIG_MAGIC_PREAMBLE);
    push_ssh_string(&mut out, arxiph_ssh::GIT_SSHSIG_NAMESPACE.as_bytes());
    push_ssh_string(&mut out, b"");
    push_ssh_string(&mut out, b"sha512");
    push_ssh_string(&mut out, &[0xAB; 64]);
    out
}

#[tokio::test]
async fn s1_persistent_ipc_server_survives_restart_while_vault_is_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store_path = dir.path().join(DEFAULT_IPC_SERVER_STORE_FILENAME);
    let cred_path = dir.path().join(CLI_PAIRING_FILENAME);
    let keystore: Arc<dyn Keystore> = Arc::new(InMemoryKeystore::new());

    // Boot 1: vault is locked (None).
    let store1 = Arc::new(RwLock::new(
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&keystore))
            .expect("init persistent store"),
    ));
    let expected_server_fp = store1
        .read()
        .expect("read store1")
        .server_identity()
        .public_key()
        .fingerprint();

    let vault_slot: Arc<RwLock<Option<Arc<ArxiphVault>>>> = Arc::new(RwLock::new(None));
    let inbox1 = WorkerInbox::new();
    let approvals1 = Arc::new(IpcApprovalBridge::new());
    let ep1 = temp_ipc_endpoint(&dir, "s1-boot1.sock");

    let mut server1 = IpcServerHandle::start_persistent(
        Some(ep1.clone()),
        Arc::clone(&vault_slot),
        inbox1.clone(),
        Arc::clone(&approvals1),
        Arc::clone(&store1),
    )
    .expect("start persistent server boot 1");

    let creds = pair_test_client(&ep1, "arx CLI", &inbox1, &approvals1).await;
    assert_eq!(creds.server_ek_fingerprint, expected_server_fp);

    // Persist client credentials using the shared S3 PairedCredentialFile helper.
    PairedCredentialFile::new(&cred_path)
        .save(&creds)
        .expect("save client credentials");

    server1.stop(&inbox1);
    drop(server1);
    drop(store1);

    // Boot 2: reload encrypted store from disk; vault is STILL locked.
    let store2 = Arc::new(RwLock::new(
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&keystore))
            .expect("reload persistent store"),
    ));
    assert_eq!(
        store2
            .read()
            .expect("read store2")
            .server_identity()
            .public_key()
            .fingerprint(),
        expected_server_fp,
        "desktop X-Wing server identity must remain stable across restarts"
    );

    let inbox2 = WorkerInbox::new();
    let approvals2 = Arc::new(IpcApprovalBridge::new());
    let ep2 = temp_ipc_endpoint(&dir, "s1-boot2.sock");
    let mut server2 = IpcServerHandle::start_persistent(
        Some(ep2.clone()),
        Arc::clone(&vault_slot),
        inbox2.clone(),
        Arc::clone(&approvals2),
        Arc::clone(&store2),
    )
    .expect("start persistent server boot 2");

    // Previously paired client connects immediately without re-pairing while vault is locked.
    let reloaded_creds = PairedCredentialFile::new(&cred_path)
        .load()
        .expect("load credentials")
        .expect("credentials present");
    let mut client = AuthenticatedClientChannel::connect(&ep2, &reloaded_creds)
        .await
        .expect("connect using persisted pairing across restart");

    let ping = client
        .request(1, &IpcRequest::Ping)
        .await
        .expect("ping across restart");
    assert!(matches!(
        ping.payload,
        IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION
        }
    ));

    let status = client
        .request(2, &IpcRequest::Status)
        .await
        .expect("status while vault locked");
    assert!(matches!(
        status.payload,
        IpcResponse::Status { locked: true, .. }
    ));
    client.close();

    // Revoking the client in PersistentIpcServerStore immediately blocks new connections.
    assert!(
        store2
            .write()
            .expect("write store2")
            .revoke_and_persist(reloaded_creds.client_id)
            .expect("revoke client")
    );
    let revoked_res = AuthenticatedClientChannel::connect(&ep2, &reloaded_creds).await;
    assert!(matches!(
        revoked_res,
        Err(IpcTransportError::Protocol(IpcError::RemoteError {
            code: IpcErrorCode::NotPaired,
            ..
        }))
    ));

    server2.stop(&inbox2);
}

#[tokio::test]
async fn s6_clipboard_copy_enforces_approval_and_clamps_clear_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_slot: Arc<RwLock<Option<Arc<ArxiphVault>>>> = Arc::new(RwLock::new(None));
    let inbox = WorkerInbox::new();
    let approvals = Arc::new(IpcApprovalBridge::new());
    let ep = temp_ipc_endpoint(&dir, "s6-clipboard.sock");

    let mut server = IpcServerHandle::start(
        Some(ep.clone()),
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    )
    .expect("start server");

    let creds = pair_test_client(&ep, "arx CLI", &inbox, &approvals).await;
    let mut client = AuthenticatedClientChannel::connect(&ep, &creds)
        .await
        .expect("connect");

    // 1. Denial fails closed and emits zero IpcClipboardCopy events.
    {
        let inbox_deny = inbox.clone();
        let approvals_deny = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_deny).await;
            assert!(prompt.action_summary.contains("30s"));
            assert!(approvals_deny.resolve(prompt.request_id, false));
        });

        let resp = client
            .request(
                1,
                &IpcRequest::ClipboardCopy {
                    value: SecretString::from("TopSecret-Deny-Me"),
                    concealed: true,
                    clear_after_secs: None,
                },
            )
            .await
            .expect("rpc response");
        resolver.await.expect("resolver");
        assert!(matches!(
            resp.payload,
            IpcResponse::Error {
                code: IpcErrorCode::UserDenied,
                ..
            }
        ));

        let mut drained = Vec::new();
        let _ = inbox.drain_into(&mut drained);
        assert!(
            !drained.iter().any(|e| matches!(
                e,
                WorkerEvent::Desktop(DesktopEvent::IpcClipboardCopy { .. })
            )),
            "denied ClipboardCopy must not emit IpcClipboardCopy"
        );
    }

    // 2. Approved requests clamp clear_after_secs into 1..=300 (default 30).
    for (req_id, requested, expected) in [
        (2u64, None, 30u32),
        (3u64, Some(0u32), 1u32),
        (4u64, Some(9_999u32), 300u32),
    ] {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            assert!(approvals_ok.resolve_verified(prompt.request_id, true, true));
        });

        let secret_val = format!("ClipboardSecret-{req_id}");
        let resp = client
            .request(
                req_id,
                &IpcRequest::ClipboardCopy {
                    value: SecretString::from(secret_val.clone()),
                    concealed: true,
                    clear_after_secs: requested,
                },
            )
            .await
            .expect("rpc response");
        resolver.await.expect("resolver");

        assert!(matches!(
            resp.payload,
            IpcResponse::ClipboardCopied {
                clear_after_secs: Some(s)
            } if s == expected
        ));

        let mut events = Vec::new();
        let _ = inbox.drain_into(&mut events);
        let copy_ev = events.into_iter().find_map(|ev| match ev {
            WorkerEvent::Desktop(DesktopEvent::IpcClipboardCopy {
                label,
                value,
                concealed,
                clear_after_secs,
            }) => Some((label, value, concealed, clear_after_secs)),
            _ => None,
        });
        let (label, value, concealed, clear_after_secs) =
            copy_ev.expect("approved ClipboardCopy must emit DesktopEvent::IpcClipboardCopy");
        assert!(label.contains("arx CLI"));
        assert_eq!(value.expose_secret(), secret_val);
        assert!(concealed);
        assert_eq!(clear_after_secs, u64::from(expected));
    }

    client.close();
    server.stop(&inbox);
}

#[tokio::test]
async fn s6_passkey_create_and_get_enforce_rp_id_approval_pq_preference_and_sign_count() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("passkey-ipc.db");
    let vault = Arc::new(
        ArxiphVault::open(&db_path, hermetic_unprotected_options("Passkey IPC Vault"))
            .await
            .expect("open vault"),
    );

    // Start locked first to verify fail-closed VaultLocked check.
    let vault_slot = Arc::new(RwLock::new(None));
    let inbox = WorkerInbox::new();
    let approvals = Arc::new(IpcApprovalBridge::new());
    let ep = temp_ipc_endpoint(&dir, "s6-passkey.sock");

    let mut server = IpcServerHandle::start(
        Some(ep.clone()),
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    )
    .expect("start server");

    let creds = pair_test_client(&ep, "Arxiph Browser Extension", &inbox, &approvals).await;
    let mut client = AuthenticatedClientChannel::connect(&ep, &creds)
        .await
        .expect("connect");

    let challenge = URL_SAFE_NO_PAD.encode(b"challenge-bytes-0123456789abcdef");
    let user_id = URL_SAFE_NO_PAD.encode(b"alice-user-handle-42");
    let prf_salt_1 = URL_SAFE_NO_PAD.encode(b"prf-salt-one-32-bytes-0123456789");
    let prf_salt_2 = URL_SAFE_NO_PAD.encode(b"prf-salt-two-32-bytes-9876543210");

    // 1. Locked vault fails closed with VaultLocked without prompting.
    let locked_resp = client
        .request(
            1,
            &IpcRequest::PasskeyCreate {
                origin: "https://app.example.com".into(),
                rp_id: "example.com".into(),
                rp_name: Some("Example".into()),
                user_id_b64: user_id.clone(),
                user_name: "alice@example.com".into(),
                user_display_name: Some("Alice".into()),
                challenge_b64: challenge.clone(),
                client_data_hash_b64: None,
                pub_key_cred_params: vec![-7, -49],
                exclude_credential_ids_b64: Vec::new(),
                user_verification: UserVerificationRequirement::Required,
                discoverable: true,
                prf_eval_first_b64: None,
            },
        )
        .await
        .expect("locked response");
    assert!(matches!(
        locked_resp.payload,
        IpcResponse::Error {
            code: IpcErrorCode::VaultLocked,
            ..
        }
    ));

    // Unlock vault in slot.
    *vault_slot.write().expect("write vault slot") = Some(Arc::clone(&vault));

    // 2. Invalid RP IDs / PSL / non-HTTPS origins fail with InvalidRequest before prompting.
    for (req_id, bad_origin, bad_rp) in [
        (2u64, "https://evil.com", "example.com"),
        (3u64, "https://app.co.uk", "co.uk"),
        (4u64, "http://example.com", "example.com"),
    ] {
        let bad_resp = client
            .request(
                req_id,
                &IpcRequest::PasskeyCreate {
                    origin: bad_origin.into(),
                    rp_id: bad_rp.into(),
                    rp_name: None,
                    user_id_b64: user_id.clone(),
                    user_name: "alice@example.com".into(),
                    user_display_name: None,
                    challenge_b64: challenge.clone(),
                    client_data_hash_b64: None,
                    pub_key_cred_params: vec![-7],
                    exclude_credential_ids_b64: Vec::new(),
                    user_verification: UserVerificationRequirement::Preferred,
                    discoverable: true,
                    prf_eval_first_b64: None,
                },
            )
            .await
            .expect("bad rp response");
        assert!(
            matches!(
                bad_resp.payload,
                IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    ..
                }
            ),
            "expected InvalidRequest for origin={bad_origin}, rp_id={bad_rp}, got {:?}",
            bad_resp.payload
        );
    }

    // 3. PasskeyGet with no stored credential returns NotFound before prompting.
    let missing_resp = client
        .request(
            5,
            &IpcRequest::PasskeyGet {
                origin: "https://app.example.com".into(),
                rp_id: "example.com".into(),
                challenge_b64: challenge.clone(),
                client_data_hash_b64: None,
                allow_credential_ids_b64: Vec::new(),
                user_verification: UserVerificationRequirement::Preferred,
                prf_eval_first_b64: None,
                prf_eval_second_b64: None,
            },
        )
        .await
        .expect("missing passkey response");
    assert!(matches!(
        missing_resp.payload,
        IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            ..
        }
    ));

    // 4. Denied PasskeyCreate fails closed with UserDenied and stores nothing.
    {
        let inbox_deny = inbox.clone();
        let approvals_deny = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_deny).await;
            assert!(prompt.action_summary.contains("example.com"));
            assert!(approvals_deny.resolve(prompt.request_id, false));
        });
        let deny_resp = client
            .request(
                6,
                &IpcRequest::PasskeyCreate {
                    origin: "https://app.example.com".into(),
                    rp_id: "example.com".into(),
                    rp_name: Some("Example".into()),
                    user_id_b64: user_id.clone(),
                    user_name: "alice@example.com".into(),
                    user_display_name: Some("Alice".into()),
                    challenge_b64: challenge.clone(),
                    client_data_hash_b64: None,
                    pub_key_cred_params: vec![-7, -49],
                    exclude_credential_ids_b64: Vec::new(),
                    user_verification: UserVerificationRequirement::Required,
                    discoverable: true,
                    prf_eval_first_b64: Some(prf_salt_1.clone()),
                },
            )
            .await
            .expect("denied create response");
        resolver.await.expect("resolver");
        assert!(matches!(
            deny_resp.payload,
            IpcResponse::Error {
                code: IpcErrorCode::UserDenied,
                ..
            }
        ));
        assert!(
            vault
                .list_passkeys_for_rp("example.com")
                .await
                .expect("list passkeys")
                .is_empty()
        );
    }

    // 5. Approved PasskeyCreate offering ES256 (-7) and PQ ML-DSA-65 (-49) prefers ML-DSA-65
    //    and evaluates PRF on creation.
    let (created_cred_id, created_prf_first) = {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            assert!(prompt.action_summary.contains("alice@example.com"));
            assert!(approvals_ok.resolve_verified(prompt.request_id, true, true));
        });

        let create_resp = client
            .request(
                7,
                &IpcRequest::PasskeyCreate {
                    origin: "https://app.example.com".into(),
                    rp_id: "example.com".into(),
                    rp_name: Some("Example".into()),
                    user_id_b64: user_id.clone(),
                    user_name: "alice@example.com".into(),
                    user_display_name: Some("Alice".into()),
                    challenge_b64: challenge.clone(),
                    client_data_hash_b64: None,
                    pub_key_cred_params: vec![-7, -49],
                    exclude_credential_ids_b64: Vec::new(),
                    user_verification: UserVerificationRequirement::Required,
                    discoverable: true,
                    prf_eval_first_b64: Some(prf_salt_1.clone()),
                },
            )
            .await
            .expect("approved create response");
        resolver.await.expect("resolver");

        match create_resp.payload {
            IpcResponse::PasskeyCreated {
                credential_id_b64,
                attestation_object_b64,
                client_data_json_b64,
                public_key_b64,
                algorithm,
                transports,
                prf_enabled,
                prf_first_b64,
            } => {
                assert_eq!(algorithm, -49, "must prefer PQ ML-DSA-65 when offered");
                assert_eq!(transports, vec!["internal", "hybrid"]);
                assert!(
                    !URL_SAFE_NO_PAD
                        .decode(&credential_id_b64)
                        .expect("cred id")
                        .is_empty()
                );
                assert!(
                    !URL_SAFE_NO_PAD
                        .decode(&attestation_object_b64)
                        .expect("attestation")
                        .is_empty()
                );
                assert!(
                    !URL_SAFE_NO_PAD
                        .decode(&public_key_b64)
                        .expect("spki der")
                        .is_empty()
                );
                let client_data: serde_json::Value = serde_json::from_slice(
                    &URL_SAFE_NO_PAD
                        .decode(&client_data_json_b64)
                        .expect("clientDataJSON"),
                )
                .expect("valid JSON");
                assert_eq!(client_data["type"], "webauthn.create");
                assert_eq!(client_data["challenge"], challenge);
                assert_eq!(client_data["origin"], "https://app.example.com");
                assert_eq!(client_data["crossOrigin"], false);
                assert!(prf_enabled);
                let prf_first = prf_first_b64
                    .expect("prf_first_b64 must be returned")
                    .expose_secret()
                    .to_owned();
                assert_eq!(
                    URL_SAFE_NO_PAD.decode(&prf_first).expect("prf bytes").len(),
                    32
                );
                (credential_id_b64, prf_first)
            }
            other => panic!("expected PasskeyCreated, got {other:?}"),
        }
    };

    // 6. Approved PasskeyGet asserts twice, preserving deterministic PRF output and
    //    incrementing monotone sign_count (1 -> 2) in vault storage.
    for (req_id, expected_sign_count) in [(8u64, 1u32), (9u64, 2u32)] {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            assert!(prompt.action_summary.contains("example.com"));
            assert!(approvals_ok.resolve_verified(prompt.request_id, true, true));
        });

        let get_resp = client
            .request(
                req_id,
                &IpcRequest::PasskeyGet {
                    origin: "https://app.example.com".into(),
                    rp_id: "example.com".into(),
                    challenge_b64: challenge.clone(),
                    client_data_hash_b64: None,
                    allow_credential_ids_b64: vec![created_cred_id.clone()],
                    user_verification: UserVerificationRequirement::Required,
                    prf_eval_first_b64: Some(prf_salt_1.clone()),
                    prf_eval_second_b64: Some(prf_salt_2.clone()),
                },
            )
            .await
            .expect("approved get response");
        resolver.await.expect("resolver");

        match get_resp.payload {
            IpcResponse::PasskeyAssertion {
                credential_id_b64,
                authenticator_data_b64,
                client_data_json_b64,
                signature_b64,
                user_handle_b64,
                prf_first_b64,
                prf_second_b64,
            } => {
                assert_eq!(credential_id_b64, created_cred_id);
                let auth_data = URL_SAFE_NO_PAD
                    .decode(&authenticator_data_b64)
                    .expect("authData");
                assert!(auth_data.len() >= 37);
                let wire_sign_count = u32::from_be_bytes([
                    auth_data[33],
                    auth_data[34],
                    auth_data[35],
                    auth_data[36],
                ]);
                assert_eq!(wire_sign_count, expected_sign_count);

                let sig_bytes = URL_SAFE_NO_PAD.decode(&signature_b64).expect("signature");
                assert!(!sig_bytes.is_empty());

                let client_data: serde_json::Value = serde_json::from_slice(
                    &URL_SAFE_NO_PAD
                        .decode(&client_data_json_b64)
                        .expect("clientDataJSON"),
                )
                .expect("valid JSON");
                assert_eq!(client_data["type"], "webauthn.get");
                assert_eq!(client_data["origin"], "https://app.example.com");

                if let Some(uh) = user_handle_b64 {
                    assert_eq!(uh, user_id);
                }

                let prf1 = prf_first_b64
                    .expect("prf_first_b64")
                    .expose_secret()
                    .to_owned();
                let prf2 = prf_second_b64
                    .expect("prf_second_b64")
                    .expose_secret()
                    .to_owned();
                assert_eq!(prf1, created_prf_first);
                assert_ne!(prf1, prf2);
            }
            other => panic!("expected PasskeyAssertion, got {other:?}"),
        }

        let stored = vault
            .list_passkeys_for_rp("example.com")
            .await
            .expect("list passkeys");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].sign_count, expected_sign_count);
    }

    // 6b. Presence-only click approval (no biometric/password UV) MUST fail closed for
    //     UV=Required or PRF requests, and MUST set UV=0 (never UV=1) when UV=Discouraged.
    {
        let inbox_up = inbox.clone();
        let approvals_up = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_up).await;
            assert!(approvals_up.resolve(prompt.request_id, true));
        });
        let denied_uv = client
            .request(
                10,
                &IpcRequest::PasskeyGet {
                    origin: "https://app.example.com".into(),
                    rp_id: "example.com".into(),
                    challenge_b64: challenge.clone(),
                    client_data_hash_b64: None,
                    allow_credential_ids_b64: vec![created_cred_id.clone()],
                    user_verification: UserVerificationRequirement::Required,
                    prf_eval_first_b64: None,
                    prf_eval_second_b64: None,
                },
            )
            .await
            .expect("unverified UV=Required response");
        resolver.await.expect("resolver");
        assert!(
            matches!(
                denied_uv.payload,
                IpcResponse::Error {
                    code: IpcErrorCode::UserDenied,
                    ..
                }
            ),
            "click-only approval without UV must fail closed when UV=Required: {:?}",
            denied_uv.payload
        );

        let inbox_disc = inbox.clone();
        let approvals_disc = Arc::clone(&approvals);
        let resolver_disc = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_disc).await;
            assert!(approvals_disc.resolve(prompt.request_id, true));
        });
        let disc_resp = client
            .request(
                11,
                &IpcRequest::PasskeyGet {
                    origin: "https://app.example.com".into(),
                    rp_id: "example.com".into(),
                    challenge_b64: challenge.clone(),
                    client_data_hash_b64: None,
                    allow_credential_ids_b64: vec![created_cred_id.clone()],
                    user_verification: UserVerificationRequirement::Discouraged,
                    prf_eval_first_b64: None,
                    prf_eval_second_b64: None,
                },
            )
            .await
            .expect("UP-only discouraged response");
        resolver_disc.await.expect("resolver");
        match disc_resp.payload {
            IpcResponse::PasskeyAssertion {
                authenticator_data_b64,
                ..
            } => {
                let auth_data = URL_SAFE_NO_PAD
                    .decode(&authenticator_data_b64)
                    .expect("authData");
                assert!(auth_data.len() >= 37);
                assert_ne!(auth_data[32] & 0x01, 0, "UP flag must be 1");
                assert_eq!(
                    auth_data[32] & 0x04,
                    0,
                    "UV flag MUST be 0 without real user verification"
                );
            }
            other => panic!("expected PasskeyAssertion, got {other:?}"),
        }
    }

    client.close();
    server.stop(&inbox);
}

#[tokio::test]
async fn s6_ssh_sign_enforces_fingerprint_approval_and_signs_git_payload() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("ssh-ipc.db");
    let vault = Arc::new(
        ArxiphVault::open(&db_path, hermetic_unprotected_options("SSH IPC Vault"))
            .await
            .expect("open vault"),
    );

    let (pem, pub_key_line, fingerprint) = rfc8032_ed25519_openssh_keypair();
    let item_id = ItemId::new_v7(1_798_588_900_000, [0x77; 10]);
    let ssh_item = SshKeyItem {
        private_key: SecretString::from(pem.clone()),
        public_key: pub_key_line,
        fingerprint: fingerprint.clone(),
        key_type: Some(SshKeyType::Ed25519),
        passphrase: None,
        comment: None,
    };
    let meta = ItemMetadata::new(
        item_id,
        vault.vault_id(),
        ItemType::SshKey,
        "Prod Deploy Key",
        1_798_588_900_000,
    );
    let mut item =
        VaultItem::new(meta, ItemPayload::new(ItemContent::SshKey(ssh_item))).expect("vault item");
    item.sync_metadata_from_payload();
    vault
        .put_item(&item, 1_798_588_900_000)
        .await
        .expect("store ssh item");

    let vault_slot = Arc::new(RwLock::new(Some(Arc::clone(&vault))));
    let inbox = WorkerInbox::new();
    let approvals = Arc::new(IpcApprovalBridge::new());
    let ep = temp_ipc_endpoint(&dir, "s6-ssh.sock");

    let mut server = IpcServerHandle::start(
        Some(ep.clone()),
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    )
    .expect("start server");

    let creds = pair_test_client(&ep, "Arxiph SSH Agent", &inbox, &approvals).await;
    let mut client = AuthenticatedClientChannel::connect(&ep, &creds)
        .await
        .expect("connect");

    let git_payload = build_git_sshsig_payload();
    let git_payload_b64 = STANDARD_NO_PAD.encode(&git_payload);

    // 1. Wrong fingerprint fails closed with InvalidRequest before prompting.
    let mismatch_resp = client
        .request(
            1,
            &IpcRequest::SshSign {
                vault_id: vault.vault_id().as_uuid(),
                item_id: item_id.as_uuid(),
                key_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                data_b64: git_payload_b64.clone(),
                flags: 0,
                reason: Some("git commit".into()),
            },
        )
        .await
        .expect("mismatch response");
    assert!(matches!(
        mismatch_resp.payload,
        IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            ..
        }
    ));

    // 2. Unknown item_id returns NotFound before prompting.
    let missing_resp = client
        .request(
            2,
            &IpcRequest::SshSign {
                vault_id: vault.vault_id().as_uuid(),
                item_id: uuid::Uuid::nil(),
                key_fingerprint: fingerprint.clone(),
                data_b64: git_payload_b64.clone(),
                flags: 0,
                reason: None,
            },
        )
        .await
        .expect("missing response");
    assert!(matches!(
        missing_resp.payload,
        IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            ..
        }
    ));

    // 3. Denied SshSign returns UserDenied.
    {
        let inbox_deny = inbox.clone();
        let approvals_deny = Arc::clone(&approvals);
        let fp_check = fingerprint.clone();
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_deny).await;
            assert!(prompt.action_summary.contains("Prod Deploy Key"));
            assert!(prompt.action_summary.contains(&fp_check));
            assert!(prompt.action_summary.contains("Git commit/tag signing"));
            assert!(approvals_deny.resolve(prompt.request_id, false));
        });

        let deny_resp = client
            .request(
                3,
                &IpcRequest::SshSign {
                    vault_id: vault.vault_id().as_uuid(),
                    item_id: item_id.as_uuid(),
                    key_fingerprint: fingerprint.clone(),
                    data_b64: git_payload_b64.clone(),
                    flags: 0,
                    reason: Some("Sign release commit".into()),
                },
            )
            .await
            .expect("deny response");
        resolver.await.expect("resolver");
        assert!(matches!(
            deny_resp.payload,
            IpcResponse::Error {
                code: IpcErrorCode::UserDenied,
                ..
            }
        ));
    }

    // 4. Approved SshSign returns valid OpenSSH signature and never returns private key bytes.
    {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            assert!(prompt.action_summary.contains("Sign release commit"));
            assert!(approvals_ok.resolve(prompt.request_id, true));
        });

        let ok_resp = client
            .request(
                4,
                &IpcRequest::SshSign {
                    vault_id: vault.vault_id().as_uuid(),
                    item_id: item_id.as_uuid(),
                    key_fingerprint: fingerprint.clone(),
                    data_b64: git_payload_b64,
                    flags: 0,
                    reason: Some("Sign release commit".into()),
                },
            )
            .await
            .expect("sign response");
        resolver.await.expect("resolver");

        match ok_resp.payload {
            IpcResponse::SshSigned {
                algorithm,
                signature_b64,
            } => {
                assert_eq!(algorithm, "ssh-ed25519");
                let sig_bytes = STANDARD_NO_PAD
                    .decode(&signature_b64)
                    .expect("valid base64 signature");
                assert!(!sig_bytes.is_empty());
                assert!(
                    !signature_b64.contains("OPENSSH PRIVATE KEY"),
                    "private key material must never appear in SshSigned"
                );
                assert!(!pem.contains(&signature_b64));
            }
            other => panic!("expected SshSigned, got {other:?}"),
        }
    }

    client.close();
    server.stop(&inbox);
}

#[tokio::test]
async fn passkey_client_data_hash_signs_directly_and_validates_exclusivity() {
    use passkey_types::ctap2::AuthenticatorData;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("passkey-hash-ipc.db");
    let vault = Arc::new(
        ArxiphVault::open(
            &db_path,
            hermetic_unprotected_options("Passkey Hash IPC Vault"),
        )
        .await
        .expect("open vault"),
    );

    let vault_slot = Arc::new(RwLock::new(Some(Arc::clone(&vault))));
    let inbox = WorkerInbox::new();
    let approvals = Arc::new(IpcApprovalBridge::new());
    let ep = temp_ipc_endpoint(&dir, "w5-passkey-hash.sock");

    let mut server = IpcServerHandle::start(
        Some(ep.clone()),
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    )
    .expect("start server");

    let creds = pair_test_client(&ep, "Windows Plugin", &inbox, &approvals).await;
    let mut client = AuthenticatedClientChannel::connect(&ep, &creds)
        .await
        .expect("connect");

    let create_hash = [0x42u8; 32];
    let assert_hash = [0x55u8; 32];
    let user_id = URL_SAFE_NO_PAD.encode(b"win-plugin-user-1");

    // 1. Both challenge_b64 and client_data_hash_b64 rejected before prompting.
    let both_resp = client
        .request(
            1,
            &IpcRequest::PasskeyCreate {
                origin: "https://example.com".into(),
                rp_id: "example.com".into(),
                rp_name: Some("Example".into()),
                user_id_b64: user_id.clone(),
                user_name: "win@example.com".into(),
                user_display_name: None,
                challenge_b64: URL_SAFE_NO_PAD.encode(b"raw-challenge"),
                client_data_hash_b64: Some(URL_SAFE_NO_PAD.encode(create_hash)),
                pub_key_cred_params: vec![-49, -7],
                exclude_credential_ids_b64: Vec::new(),
                user_verification: UserVerificationRequirement::Required,
                discoverable: true,
                prf_eval_first_b64: None,
            },
        )
        .await
        .expect("both response");
    assert!(matches!(
        both_resp.payload,
        IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            ..
        }
    ));

    // 2. Non-32-byte client_data_hash_b64 rejected before prompting.
    let short_resp = client
        .request(
            2,
            &IpcRequest::PasskeyCreate {
                origin: "https://example.com".into(),
                rp_id: "example.com".into(),
                rp_name: Some("Example".into()),
                user_id_b64: user_id.clone(),
                user_name: "win@example.com".into(),
                user_display_name: None,
                challenge_b64: String::new(),
                client_data_hash_b64: Some(URL_SAFE_NO_PAD.encode([0x11u8; 16])),
                pub_key_cred_params: vec![-49, -7],
                exclude_credential_ids_b64: Vec::new(),
                user_verification: UserVerificationRequirement::Required,
                discoverable: true,
                prf_eval_first_b64: None,
            },
        )
        .await
        .expect("short hash response");
    assert!(matches!(
        short_resp.payload,
        IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            ..
        }
    ));

    // 3. Valid 32-byte client_data_hash_b64 create + assertion verifies directly against exact digest.
    let created_cred_id = {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            assert!(approvals_ok.resolve_verified(prompt.request_id, true, true));
        });
        let resp = client
            .request(
                3,
                &IpcRequest::PasskeyCreate {
                    origin: "https://example.com".into(),
                    rp_id: "example.com".into(),
                    rp_name: Some("Example".into()),
                    user_id_b64: user_id,
                    user_name: "win@example.com".into(),
                    user_display_name: Some("Win User".into()),
                    challenge_b64: String::new(),
                    client_data_hash_b64: Some(URL_SAFE_NO_PAD.encode(create_hash)),
                    pub_key_cred_params: vec![-49, -7],
                    exclude_credential_ids_b64: Vec::new(),
                    user_verification: UserVerificationRequirement::Required,
                    discoverable: true,
                    prf_eval_first_b64: None,
                },
            )
            .await
            .expect("create response");
        resolver.await.expect("resolver");
        match resp.payload {
            IpcResponse::PasskeyCreated {
                credential_id_b64,
                client_data_json_b64,
                algorithm,
                ..
            } => {
                assert_eq!(algorithm, -49);
                assert!(client_data_json_b64.is_empty());
                credential_id_b64
            }
            other => panic!("expected PasskeyCreated, got {other:?}"),
        }
    };

    {
        let inbox_ok = inbox.clone();
        let approvals_ok = Arc::clone(&approvals);
        let resolver = tokio::spawn(async move {
            let prompt = wait_for_prompt(&inbox_ok).await;
            assert!(approvals_ok.resolve_verified(prompt.request_id, true, true));
        });
        let resp = client
            .request(
                4,
                &IpcRequest::PasskeyGet {
                    origin: "https://example.com".into(),
                    rp_id: "example.com".into(),
                    challenge_b64: String::new(),
                    client_data_hash_b64: Some(URL_SAFE_NO_PAD.encode(assert_hash)),
                    allow_credential_ids_b64: vec![created_cred_id.clone()],
                    user_verification: UserVerificationRequirement::Required,
                    prf_eval_first_b64: None,
                    prf_eval_second_b64: None,
                },
            )
            .await
            .expect("get response");
        resolver.await.expect("resolver");
        match resp.payload {
            IpcResponse::PasskeyAssertion {
                authenticator_data_b64,
                client_data_json_b64,
                signature_b64,
                ..
            } => {
                assert!(client_data_json_b64.is_empty());
                let auth_data_bytes = URL_SAFE_NO_PAD
                    .decode(&authenticator_data_b64)
                    .expect("authData");
                let sig_bytes = URL_SAFE_NO_PAD.decode(&signature_b64).expect("signature");
                let auth_data =
                    AuthenticatorData::from_slice(&auth_data_bytes).expect("valid authData");
                let stored = vault
                    .list_passkeys_for_rp("example.com")
                    .await
                    .expect("list passkeys");
                stored[0]
                    .verify_assertion(&auth_data, &assert_hash, &sig_bytes)
                    .expect(
                        "signature must verify directly against exact pre-hashed clientDataHash",
                    );
            }
            other => panic!("expected PasskeyAssertion, got {other:?}"),
        }
    }

    client.close();
    server.stop(&inbox);
}

#[tokio::test]
async fn item_get_and_totp_reject_trashed_and_cancel_on_lock() {
    use arxiph_core::item::LoginItem;
    use arxiph_core::totp::TotpSecret;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sec01-ipc.db");
    // Production lock policy: IPC Lock must really seal a password-protected vault.
    let vault = Arc::new(
        ArxiphVault::open(
            &db_path,
            VaultOpenOptions::new("SEC01 IPC Vault").with_privatebase_options(
                privatebase::Options::new()
                    .keystore(privatebase::QuickstartKeystore::InMemoryTest)
                    .network_enabled(false)
                    .lan_discovery(false)
                    .ephemeral(true),
            ),
        )
        .await
        .expect("open vault"),
    );
    vault
        .configure_master_password(
            &SecretString::from("SEC01-IPC-Master-Pass!2026"),
            privatebase::KdfProfile::MobileLowMemory,
        )
        .expect("configure master password");

    let active_id = ItemId::new_v7(1_798_588_950_000, [0xA1; 10]);
    let trashed_id = ItemId::new_v7(1_798_588_951_000, [0xA2; 10]);
    let totp = TotpSecret::from_otpauth_uri(
        "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    )
    .expect("valid totp");

    for (id, title) in [(active_id, "Active Login"), (trashed_id, "Trashed Login")] {
        let login = LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(SecretString::from("TopSecret-SEC01-2026!")),
            totp: Some(totp.clone()),
            ..LoginItem::default()
        };
        let meta = ItemMetadata::new(
            id,
            vault.vault_id(),
            ItemType::Login,
            title,
            1_798_588_950_000,
        );
        let mut item = VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login))))
            .expect("item");
        item.sync_metadata_from_payload();
        vault
            .put_item(&item, 1_798_588_950_000)
            .await
            .expect("put item");
    }
    vault
        .trash_item(trashed_id, 1_798_588_952_000)
        .await
        .expect("trash item");

    let vault_slot = Arc::new(RwLock::new(Some(Arc::clone(&vault))));
    let inbox = WorkerInbox::new();
    let approvals = Arc::new(IpcApprovalBridge::new());
    let ep = temp_ipc_endpoint(&dir, "w5-sec01.sock");

    let mut server = IpcServerHandle::start(
        Some(ep.clone()),
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    )
    .expect("start server");

    let creds = pair_test_client(&ep, "arx CLI", &inbox, &approvals).await;
    let mut client1 = AuthenticatedClientChannel::connect(&ep, &creds)
        .await
        .expect("connect client1");
    let mut client2 = AuthenticatedClientChannel::connect(&ep, &creds)
        .await
        .expect("connect client2");

    // 1. Trashed items must return NotFound on ItemGet and TotpCode without prompting.
    let trashed_get = client1
        .request(
            1,
            &IpcRequest::ItemGet {
                vault_id: vault.vault_id().as_uuid(),
                item_id: trashed_id.as_uuid(),
                include_secrets: true,
                seat_id: None,
            },
        )
        .await
        .expect("trashed ItemGet");
    assert!(matches!(
        trashed_get.payload,
        IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            ..
        }
    ));

    let trashed_totp = client1
        .request(
            2,
            &IpcRequest::TotpCode {
                vault_id: vault.vault_id().as_uuid(),
                item_id: trashed_id.as_uuid(),
                seat_id: None,
            },
        )
        .await
        .expect("trashed TotpCode");
    assert!(matches!(
        trashed_totp.payload,
        IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            ..
        }
    ));

    // 2. Locking via IPC while an ItemGet secret approval prompt is pending must immediately
    //    cancel the prompt (SEC-02) and fail closed with VaultLocked (SEC-01).
    let req_task = tokio::spawn(async move {
        let resp = client1
            .request(
                3,
                &IpcRequest::ItemGet {
                    vault_id: vault.vault_id().as_uuid(),
                    item_id: active_id.as_uuid(),
                    include_secrets: true,
                    seat_id: None,
                },
            )
            .await
            .expect("item get during lock");
        client1.close();
        resp.payload
    });

    let _pending_prompt = wait_for_prompt(&inbox).await;
    let lock_resp = client2
        .request(10, &IpcRequest::Lock { vault_id: None })
        .await
        .expect("lock rpc");
    assert!(matches!(lock_resp.payload, IpcResponse::Locked));

    let item_get_payload = req_task.await.expect("join req_task");
    assert!(
        matches!(
            item_get_payload,
            IpcResponse::Error {
                code: IpcErrorCode::VaultLocked | IpcErrorCode::UserDenied,
                ..
            }
        ),
        "in-flight ItemGet must fail closed when vault locks, got {item_get_payload:?}"
    );

    client2.close();
    server.stop(&inbox);
}

#[tokio::test]
async fn revoking_paired_client_immediately_drops_live_sessions_and_pending_approvals() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_slot: Arc<RwLock<Option<Arc<ArxiphVault>>>> = Arc::new(RwLock::new(None));
    let inbox = WorkerInbox::new();
    let approvals = Arc::new(IpcApprovalBridge::new());
    let ep = temp_ipc_endpoint(&dir, "revoke-live.sock");

    let mut server = IpcServerHandle::start(
        Some(ep.clone()),
        Arc::clone(&vault_slot),
        inbox.clone(),
        Arc::clone(&approvals),
    )
    .expect("start server");

    let creds_revoked = pair_test_client(&ep, "Compromised Extension", &inbox, &approvals).await;
    let creds_keep = pair_test_client(&ep, "Trusted CLI", &inbox, &approvals).await;
    let creds_inflight = pair_test_client(&ep, "Inflight Client", &inbox, &approvals).await;
    let creds_direct = pair_test_client(&ep, "Direct Store Revoke", &inbox, &approvals).await;

    let mut live_revoked = AuthenticatedClientChannel::connect(&ep, &creds_revoked)
        .await
        .expect("connect revoked client");
    let mut live_keep = AuthenticatedClientChannel::connect(&ep, &creds_keep)
        .await
        .expect("connect kept client");
    let mut live_inflight = AuthenticatedClientChannel::connect(&ep, &creds_inflight)
        .await
        .expect("connect inflight client");
    let mut live_direct = AuthenticatedClientChannel::connect(&ep, &creds_direct)
        .await
        .expect("connect direct-store client");

    // 1. All active sessions work before revocation.
    assert!(matches!(
        live_revoked
            .request(1, &IpcRequest::Ping)
            .await
            .expect("ping before revoke")
            .payload,
        IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION
        }
    ));

    // 2. Revoking `creds_revoked` drops its already-open session immediately; sibling session stays up.
    assert!(
        server
            .revoke_paired_client(creds_revoked.client_id)
            .expect("revoke paired client")
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    let after_revoke = live_revoked.request(2, &IpcRequest::Ping).await;
    assert!(
        after_revoke.is_err(),
        "revoked client must not succeed on an already-open session: {after_revoke:?}"
    );
    assert!(matches!(
        live_keep
            .request(1, &IpcRequest::Ping)
            .await
            .expect("kept client still active")
            .payload,
        IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION
        }
    ));

    // 3. Revoking a client with an in-flight approval modal immediately aborts the RPC and clears
    //    its pending approval without ever completing the operation.
    let inflight_task = tokio::spawn(async move {
        live_inflight
            .request(
                1,
                &IpcRequest::ClipboardCopy {
                    value: SecretString::from("Revoked-Client-Secret"),
                    concealed: true,
                    clear_after_secs: Some(30),
                },
            )
            .await
    });
    let pending_prompt = wait_for_prompt(&inbox).await;
    assert_eq!(
        pending_prompt.requester_id,
        format!("client:{}", creds_inflight.client_id)
    );
    assert!(
        server
            .revoke_paired_client(creds_inflight.client_id)
            .expect("revoke inflight client")
    );
    let inflight_res = tokio::time::timeout(Duration::from_secs(3), inflight_task)
        .await
        .expect("inflight RPC must abort promptly on revocation")
        .expect("join inflight task");
    assert!(
        inflight_res.is_err(),
        "in-flight RPC from revoked client must fail closed, got {inflight_res:?}"
    );

    // 4. Direct store revocation (bypassing handle broadcast) is still caught on the next RPC.
    assert!(
        server
            .paired_clients()
            .write()
            .expect("lock store")
            .revoke(creds_direct.client_id)
    );
    let direct_res = live_direct.request(1, &IpcRequest::Ping).await;
    assert!(
        matches!(
            direct_res,
            Err(IpcTransportError::Protocol(IpcError::RemoteError {
                code: IpcErrorCode::NotPaired,
                ..
            }))
        ),
        "direct store revocation must reject next RPC on open session with NotPaired, got {direct_res:?}"
    );

    live_keep.close();
    server.stop(&inbox);
}
