// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop Built-in MCP Server (`basepass-mcp`) E2E test suite (`W7-S6` / Board T34).
//!
//! Exercises the real `rmcp =3.17.0` `BasePassMcpHandler` over stdio duplex JSON-RPC and
//! loopback-only Streamable HTTP backed by a real encrypted `BasePassVault` + `BasePassAgentManager`
//! + `BasePassAgentRuntime`:
//! - Read-only metadata queries (`basepass_seat_status`, `basepass_list_scoped_items`,
//!   `basepass_audit_summary`) never expose raw passwords, TOTP secrets, API secrets, SSH private
//!   keys, or hidden custom fields.
//! - `basepass_request_secret` fails closed under default `DenyAllApprover`, fails closed when the
//!   owner denies, rejects out-of-scope items (`E8507`) without ever prompting the owner, and
//!   discloses only the explicitly approved single field (`Password`, `Totp`, `ApiSecret`,
//!   `CustomField`) while recording tamper-evident read receipts and secret-free `activity_events`.
//! - **Vault lock -> fail-closed:** locking `BasePassVault` causes `basepass_request_secret` to
//!   fail closed (`BASEPASS_SECRET_UNAVAILABLE`) even when the approval policy approves, leaking
//!   zero secret bytes; unlocking restores approved single-field disclosure immediately.
//! - **Seat revocation -> fail-closed:** revoking the seat rejects all tool calls with `E8504`.
//! - **Loopback-only Streamable HTTP (`serve_http`):** refuses non-loopback binds (`0.0.0.0` and
//!   routable IPv4 even with `allow_non_loopback: true`), enforces `Host` and `Origin` checks
//!   (`403`), requires constant-time BLAKE3 `pbseat_...` bearer auth (`401` with
//!   `WWW-Authenticate: Bearer` when missing/invalid, `200` advertising `basepass-mcp` when valid).

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use agent_seat::mcp::{SeatAuthError, SeatBearerToken, SeatHttpConfig};
use basepass_agent::{
    AgentModelDisclosure, AgentPlacement, BasePassAgentManager, BasePassAgentRuntime,
    BasePassSeatScope, GrantSeatRequest, SeatKeystoreMode, SeatOptions,
};
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::{
    ApiCredentialItem, CustomField, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri,
    SshKeyItem, SshKeyType, VaultItem,
};
use basepass_core::totp::TotpSecret;
use basepass_crypto::{ItemType, secret_string};
use basepass_mcp::{
    BASEPASS_MCP_SERVER_NAME, BasePassMcpHandler, CallbackApprover, DisclosureDecision, McpError,
    TOOL_BASEPASS_AUDIT_SUMMARY, TOOL_BASEPASS_LIST_SCOPED_ITEMS,
    TOOL_BASEPASS_PROPOSE_ITEM_UPDATE, TOOL_BASEPASS_REQUEST_SECRET, TOOL_BASEPASS_SEAT_STATUS,
    serve_http, serve_io,
};
use basepass_store::{ActivityAction, BasePassVault, VaultOpenOptions, VaultProfile, VaultStore};
use privatebase::{LockConfig, Options, QuickstartKeystore};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const MASTER_PASSWORD: &str = "w7-e2e-mcp-master-password-2026!";
const SECRET_LOGIN_PASSWORD: &str = "W7_MCP_IN_SCOPE_PASSWORD_9182!";
const SECRET_OUT_OF_SCOPE_PASSWORD: &str = "W7_MCP_OUT_OF_SCOPE_SECRET_7741!";
const SECRET_API_TOKEN: &str = "sk_live_w7_mcp_secret_token_6620";
const SECRET_CUSTOM_PIN: &str = "947261";
const SECRET_SSH_PRIVATE_KEY_SENTINEL: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nW7_E2E_MCP_SSH_PRIVATE_SENTINEL_NEVER_EXPOSE\n-----END OPENSSH PRIVATE KEY-----";
const SECRET_TOTP_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

async fn open_e2e_vault(tmp: &TempDir) -> Arc<BasePassVault> {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot("w7-e2e-mcp-slot")
        .lan_discovery(false)
        .network_enabled(false)
        .ephemeral(true);
    let opts = VaultOpenOptions::new("personal")
        .with_profile(VaultProfile::Desktop)
        .with_lock_config(LockConfig::never())
        .with_privatebase_options(pb_opts);
    let vault = BasePassVault::open(tmp.path().join("personal.db"), opts)
        .await
        .expect("open e2e mcp vault");
    vault
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure master password");
    Arc::new(vault)
}

fn make_login_item(
    vault_id: VaultId,
    seed: u8,
    title: &str,
    username: &str,
    password: &str,
    uri: &str,
    with_totp: bool,
) -> VaultItem {
    let id = ItemId::new_v7(TEST_NOW_MS + u64::from(seed), [seed; 10]);
    let mut metadata = ItemMetadata::new(id, vault_id, ItemType::Login, title, TEST_NOW_MS);
    metadata.subtitle = Some(username.to_owned());
    metadata.uris = vec![LoginUri::new(uri, None)];

    let totp = with_totp.then(|| {
        TotpSecret::from_otpauth_uri(&format!(
            "otpauth://totp/BasePass:{username}?secret={SECRET_TOTP_SEED}&issuer=BasePass"
        ))
        .expect("valid totp")
    });

    let login = LoginItem {
        username: Some(username.to_owned()),
        password: Some(secret_string(password.to_owned())),
        uris: vec![LoginUri::new(uri, None)],
        totp,
        ..LoginItem::default()
    };

    let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
    payload.custom_fields = vec![CustomField::hidden("Deploy PIN", SECRET_CUSTOM_PIN)];
    VaultItem::new(metadata, payload).expect("valid login item")
}

fn make_api_item(vault_id: VaultId, seed: u8, title: &str, secret: &str) -> VaultItem {
    let id = ItemId::new_v7(TEST_NOW_MS + u64::from(seed), [seed; 10]);
    let metadata = ItemMetadata::new(id, vault_id, ItemType::ApiCredential, title, TEST_NOW_MS);
    let api = ApiCredentialItem {
        service: Some("Deploy Registry".to_owned()),
        key_id: Some("pk_w7_e2e_public_id".to_owned()),
        secret: secret_string(secret.to_owned()),
        ..ApiCredentialItem::default()
    };
    VaultItem::new(metadata, ItemPayload::new(ItemContent::ApiCredential(api)))
        .expect("valid api item")
}

fn make_ssh_item(vault_id: VaultId, seed: u8, title: &str) -> VaultItem {
    let id = ItemId::new_v7(TEST_NOW_MS + u64::from(seed), [seed; 10]);
    let metadata = ItemMetadata::new(id, vault_id, ItemType::SshKey, title, TEST_NOW_MS);
    let ssh = SshKeyItem {
        private_key: secret_string(SECRET_SSH_PRIVATE_KEY_SENTINEL.to_owned()),
        public_key:
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockW7E2EMcpPublicKeyOnly dev@basepass.app"
                .to_owned(),
        fingerprint: "SHA256:W7E2EMcpMockFingerprint1234567890".to_owned(),
        key_type: Some(SshKeyType::Ed25519),
        passphrase: None,
        comment: Some("dev@basepass.app".to_owned()),
    };
    VaultItem::new(metadata, ItemPayload::new(ItemContent::SshKey(ssh))).expect("valid ssh item")
}

async fn grant_and_activate_seat(
    tmp: &TempDir,
    vault: &BasePassVault,
    seat_name: &str,
    item_ids: Vec<ItemId>,
) -> Arc<BasePassAgentRuntime> {
    let manager = BasePassAgentManager::new(vault);
    let runtime = Arc::new(
        BasePassAgentRuntime::create(SeatOptions {
            data_dir: Some(tmp.path().join(seat_name)),
            keystore: SeatKeystoreMode::InMemory,
            placement: AgentPlacement::OnDevice,
            mailbox: None,
        })
        .await
        .expect("create runtime"),
    );
    let seat_pk = runtime.public_key().expect("seat pk");
    let invite = manager
        .grant_seat_for_key(
            GrantSeatRequest {
                label: "W7 E2E MCP Seat".to_owned(),
                scope: BasePassSeatScope {
                    item_ids,
                    allow_proposals: true,
                    include_attachments: false,
                },
                expires_in_secs: 3_600,
                placement: AgentPlacement::OnDevice,
                model_disclosure: AgentModelDisclosure::Local,
                provider_display_name: None,
                cloud_warning_acknowledged: false,
                max_reads_per_minute: Some(120),
                max_rows_per_read: Some(50),
            },
            &seat_pk,
        )
        .await
        .expect("grant seat");
    runtime.claim(&invite.invite_url).await.expect("claim");
    manager
        .confirm_seat(&invite.grant.grant_id)
        .await
        .expect("confirm seat");
    assert!(
        runtime.accept_welcome().await.expect("accept welcome"),
        "welcome must activate seat"
    );
    assert!(
        runtime
            .refresh_from(vault)
            .expect("refresh seat")
            .scopes_refreshed
            >= 1
    );
    runtime
}

fn assert_no_secrets_present(haystack: &str, context: &str) {
    for secret in [
        MASTER_PASSWORD,
        SECRET_LOGIN_PASSWORD,
        SECRET_OUT_OF_SCOPE_PASSWORD,
        SECRET_API_TOKEN,
        SECRET_CUSTOM_PIN,
        SECRET_SSH_PRIVATE_KEY_SENTINEL,
        "W7_E2E_MCP_SSH_PRIVATE_SENTINEL_NEVER_EXPOSE",
        SECRET_TOTP_SEED,
    ] {
        assert!(
            !haystack.contains(secret),
            "[{context}] leaked sensitive material ({secret})"
        );
    }
}

async fn raw_http_post(addr: SocketAddr, extra_headers: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    let req = format!(
        "POST /mcp HTTP/1.1\r\n{extra_headers}Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write request");
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .await
        .expect("read response");
    resp
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_desktop_mcp_stdio_metadata_secret_approval_lock_fail_closed_and_revoke() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_e2e_vault(&tmp).await;
    let vault_id = vault.vault_id();

    let scoped_login = make_login_item(
        vault_id,
        1,
        "Staging Deploy",
        "deploy-ci",
        SECRET_LOGIN_PASSWORD,
        "https://staging.basepass.app",
        true,
    );
    let scoped_api = make_api_item(vault_id, 2, "Container Registry", SECRET_API_TOKEN);
    let scoped_ssh = make_ssh_item(vault_id, 3, "Build Signing SSH Key");
    let out_of_scope_login = make_login_item(
        vault_id,
        4,
        "Personal Banking",
        "owner@basepass.app",
        SECRET_OUT_OF_SCOPE_PASSWORD,
        "https://bank.example.com",
        false,
    );

    for (idx, item) in [&scoped_login, &scoped_api, &scoped_ssh, &out_of_scope_login]
        .into_iter()
        .enumerate()
    {
        vault
            .put_item(item, TEST_NOW_MS + idx as u64)
            .await
            .expect("put item");
    }

    let runtime = grant_and_activate_seat(
        &tmp,
        &vault,
        "w7-e2e-mcp-seat",
        vec![
            scoped_login.metadata.id,
            scoped_api.metadata.id,
            scoped_ssh.metadata.id,
        ],
    )
    .await;

    // 1. Default fail-closed handler over real rmcp stdio duplex JSON-RPC:
    //    - `initialize` + `tools/list` advertise BasePass tools
    //    - Read-only metadata tools return strictly secret-free responses
    //    - `basepass_request_secret` fails closed under default DenyAllApprover
    let fail_closed = BasePassMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .build();

    let (client_io, server_io) = tokio::io::duplex(32_768);
    let (server_r, server_w) = tokio::io::split(server_io);
    let (client_r, mut client_w) = tokio::io::split(client_io);
    let ct = CancellationToken::new();

    let task_ct = ct.clone();
    let server_handler = fail_closed.clone();
    let server_task = tokio::spawn(async move {
        let running = serve_io(server_handler, server_r, server_w, task_ct).await?;
        let _ = running.waiting().await;
        Ok::<_, McpError>(())
    });

    let mut lines = BufReader::new(client_r).lines();

    let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"w7-e2e-client","version":"1.0"}}}"#;
    client_w
        .write_all(format!("{init_req}\n").as_bytes())
        .await
        .expect("send initialize");
    let init_line = lines.next_line().await.expect("line").expect("some");
    let init_resp: Value = serde_json::from_str(&init_line).expect("json");
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        BASEPASS_MCP_SERVER_NAME
    );

    client_w
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .expect("send initialized");

    client_w
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
        .await
        .expect("send tools/list");
    let tools_line = lines.next_line().await.expect("line").expect("some");
    let tools_resp: Value = serde_json::from_str(&tools_line).expect("json");
    let tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    for expected in [
        TOOL_BASEPASS_SEAT_STATUS,
        TOOL_BASEPASS_LIST_SCOPED_ITEMS,
        TOOL_BASEPASS_REQUEST_SECRET,
        TOOL_BASEPASS_PROPOSE_ITEM_UPDATE,
        TOOL_BASEPASS_AUDIT_SUMMARY,
    ] {
        assert!(tool_names.contains(&expected), "missing tool {expected}");
    }

    // Read-only metadata queries over stdio MUST never expose any raw secret or out-of-scope item
    let list_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": TOOL_BASEPASS_LIST_SCOPED_ITEMS,
            "arguments": {}
        }
    });
    client_w
        .write_all(format!("{list_call}\n").as_bytes())
        .await
        .expect("send list call");
    let list_line = lines.next_line().await.expect("line").expect("some");
    assert_no_secrets_present(&list_line, "stdio list_scoped_items");
    assert!(
        !list_line.contains("Personal Banking"),
        "out-of-scope item must never appear in list_scoped_items"
    );
    let list_resp: Value = serde_json::from_str(&list_line).expect("json");
    assert_eq!(list_resp["result"]["isError"], json!(false));
    assert_eq!(
        list_resp["result"]["structuredContent"]["items"]
            .as_array()
            .expect("items")
            .len(),
        3
    );

    let status_call = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": TOOL_BASEPASS_SEAT_STATUS,
            "arguments": {}
        }
    });
    client_w
        .write_all(format!("{status_call}\n").as_bytes())
        .await
        .expect("send status call");
    let status_line = lines.next_line().await.expect("line").expect("some");
    assert_no_secrets_present(&status_line, "stdio seat_status");

    // Default DenyAllApprover MUST fail closed on basepass_request_secret
    let deny_call = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": TOOL_BASEPASS_REQUEST_SECRET,
            "arguments": {
                "item_id": scoped_login.metadata.id.to_string(),
                "field": { "kind": "password" },
                "reason": "Automated check without approval"
            }
        }
    });
    client_w
        .write_all(format!("{deny_call}\n").as_bytes())
        .await
        .expect("send default deny call");
    let deny_line = lines.next_line().await.expect("line").expect("some");
    assert_no_secrets_present(&deny_line, "stdio default deny");
    let deny_resp: Value = serde_json::from_str(&deny_line).expect("json");
    assert_eq!(deny_resp["result"]["isError"], json!(true));
    assert_eq!(
        deny_resp["result"]["structuredContent"]["name"],
        json!("BASEPASS_DISCLOSURE_DENIED")
    );

    ct.cancel();
    drop(client_w);
    drop(lines);
    let _ = server_task.await;

    // 2. Owner-approved handler: out-of-scope blocked before prompt, denial fails closed,
    //    approval reveals single field, AND locking vault fails closed even when policy approves!
    let allow_flag = Arc::new(AtomicBool::new(false));
    let prompt_count = Arc::new(AtomicUsize::new(0));
    let allow_c = Arc::clone(&allow_flag);
    let count_c = Arc::clone(&prompt_count);
    let approver = Arc::new(CallbackApprover::new(move |_req| {
        count_c.fetch_add(1, Ordering::SeqCst);
        if allow_c.load(Ordering::SeqCst) {
            Ok(DisclosureDecision::Approved { ttl_secs: 30 })
        } else {
            Ok(DisclosureDecision::Denied {
                reason: "Owner denied in E2E test".to_owned(),
            })
        }
    }));

    let handler = BasePassMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .with_approver(approver)
        .build();

    // 2a. Out-of-scope secret request -> E8507 WITHOUT prompting owner
    let mut oos_args = Map::new();
    oos_args.insert(
        "item_id".into(),
        json!(out_of_scope_login.metadata.id.to_string()),
    );
    oos_args.insert("field".into(), json!({ "kind": "password" }));
    oos_args.insert("reason".into(), json!("Try out-of-scope item"));
    let oos_res = handler
        .call_tool_direct(TOOL_BASEPASS_REQUEST_SECRET, Some(oos_args))
        .await
        .expect("structured oos error");
    assert_eq!(oos_res.is_error, Some(true));
    assert_eq!(
        oos_res.structured_content.as_ref().expect("sc")["code"],
        json!("E8507")
    );
    assert_eq!(
        prompt_count.load(Ordering::SeqCst),
        0,
        "out-of-scope item must fail before invoking owner approval prompt"
    );
    assert_no_secrets_present(&format!("{oos_res:?}"), "out-of-scope refusal");

    // 2b. Owner denial fails closed
    let mut pw_args = Map::new();
    pw_args.insert(
        "item_id".into(),
        json!(scoped_login.metadata.id.to_string()),
    );
    pw_args.insert("field".into(), json!({ "kind": "password" }));
    pw_args.insert("reason".into(), json!("Deploy staging service"));
    let denied_res = handler
        .call_tool_direct(TOOL_BASEPASS_REQUEST_SECRET, Some(pw_args.clone()))
        .await
        .expect("structured denied error");
    assert_eq!(denied_res.is_error, Some(true));
    assert_eq!(
        denied_res.structured_content.as_ref().expect("sc")["name"],
        json!("BASEPASS_DISCLOSURE_DENIED")
    );
    assert_eq!(prompt_count.load(Ordering::SeqCst), 1);
    assert_no_secrets_present(&format!("{denied_res:?}"), "owner denied");

    // 2c. Owner approval reveals ONLY the single requested field
    allow_flag.store(true, Ordering::SeqCst);
    let approved_pw = handler
        .call_tool_direct(TOOL_BASEPASS_REQUEST_SECRET, Some(pw_args.clone()))
        .await
        .expect("approved password");
    assert_eq!(approved_pw.is_error, Some(false));
    let approved_sc = approved_pw.structured_content.expect("sc");
    assert_eq!(approved_sc["value"], json!(SECRET_LOGIN_PASSWORD));
    assert_eq!(approved_sc["lease_ttl_secs"], json!(30));
    let approved_json = approved_sc.to_string();
    assert!(!approved_json.contains(SECRET_CUSTOM_PIN));
    assert!(!approved_json.contains(SECRET_TOTP_SEED));
    assert!(!approved_json.contains(SECRET_API_TOKEN));

    // Approved API secret reveal
    let mut api_args = Map::new();
    api_args.insert("item_id".into(), json!(scoped_api.metadata.id.to_string()));
    api_args.insert("field".into(), json!({ "kind": "api_secret" }));
    api_args.insert("reason".into(), json!("Push container image"));
    let approved_api = handler
        .call_tool_direct(TOOL_BASEPASS_REQUEST_SECRET, Some(api_args))
        .await
        .expect("approved api secret");
    assert_eq!(approved_api.is_error, Some(false));
    assert_eq!(
        approved_api.structured_content.expect("sc")["value"],
        json!(SECRET_API_TOKEN)
    );

    // 2d. Vault lock -> fail-closed EVEN WHEN owner approver approves
    vault.lock().expect("lock vault");
    assert!(vault.is_locked());
    let locked_res = handler
        .call_tool_direct(TOOL_BASEPASS_REQUEST_SECRET, Some(pw_args.clone()))
        .await
        .expect("locked structured error");
    assert_eq!(
        locked_res.is_error,
        Some(true),
        "locked vault must fail closed on secret disclosure"
    );
    assert_eq!(
        locked_res.structured_content.as_ref().expect("sc")["name"],
        json!("BASEPASS_SECRET_UNAVAILABLE")
    );
    assert_no_secrets_present(&format!("{locked_res:?}"), "locked vault secret refusal");

    // Unlock restores approved secret disclosure immediately
    vault
        .unlock_with_password(&secret_string(MASTER_PASSWORD.to_owned()))
        .expect("unlock vault");
    let unlocked_res = handler
        .call_tool_direct(TOOL_BASEPASS_REQUEST_SECRET, Some(pw_args))
        .await
        .expect("unlocked approved password");
    assert_eq!(unlocked_res.is_error, Some(false));
    assert_eq!(
        unlocked_res.structured_content.expect("sc")["value"],
        json!(SECRET_LOGIN_PASSWORD)
    );

    // Audit summary and vault activity_events are strictly secret-free
    let audit_res = handler
        .call_tool_direct(TOOL_BASEPASS_AUDIT_SUMMARY, Some(Map::new()))
        .await
        .expect("audit summary");
    assert_eq!(audit_res.is_error, Some(false));
    assert_no_secrets_present(&format!("{audit_res:?}"), "audit_summary");

    let activities = vault.list_activity(50).await.expect("list activity");
    assert!(
        activities
            .iter()
            .any(|a| a.action == ActivityAction::AgentSeatRead)
    );
    assert_no_secrets_present(&format!("{activities:?}"), "vault activity_events");

    // 3. Seat revocation -> immediate fail-closed (E8504)
    runtime.seat_runtime().mark_revoked(false);
    let rev_res = handler
        .call_tool_direct(TOOL_BASEPASS_LIST_SCOPED_ITEMS, Some(Map::new()))
        .await
        .expect("revoked structured error");
    assert_eq!(rev_res.is_error, Some(true));
    assert_eq!(
        rev_res.structured_content.expect("sc")["code"],
        json!("E8504")
    );

    drop(handler);
    drop(fail_closed);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.close().await;
    }
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_desktop_mcp_http_enforces_loopback_only_host_origin_and_bearer_auth() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_e2e_vault(&tmp).await;
    let scoped_login = make_login_item(
        vault.vault_id(),
        10,
        "Loopback Staging",
        "http-bot",
        SECRET_LOGIN_PASSWORD,
        "https://staging.basepass.app",
        false,
    );
    vault
        .put_item(&scoped_login, TEST_NOW_MS)
        .await
        .expect("put item");

    let runtime = grant_and_activate_seat(
        &tmp,
        &vault,
        "w7-e2e-mcp-http",
        vec![scoped_login.metadata.id],
    )
    .await;
    let handler = BasePassMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .build();

    let grant_id = handler.backend().grant_snapshot().grant_id;
    let (token, verifier) = SeatBearerToken::generate(grant_id).expect("generate bearer token");
    let raw_token = token.expose_secret().to_owned();

    // Non-loopback binds MUST ALWAYS be refused — even with `allow_non_loopback: true`.
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    ] {
        let cfg = SeatHttpConfig {
            bind_addr: SocketAddr::new(bad_ip, 0),
            allow_non_loopback: true,
            ..SeatHttpConfig::default()
        };
        let err = serve_http(handler.clone(), verifier.clone(), cfg)
            .await
            .err()
            .expect("non-loopback bind must fail");
        assert!(
            matches!(
                err,
                McpError::Auth(SeatAuthError::NonLoopbackBindRefused { .. })
            ),
            "expected NonLoopbackBindRefused for {bad_ip}, got {err:?}"
        );
    }

    // Valid loopback bind on 127.0.0.1:0
    let server = serve_http(
        handler.clone(),
        verifier,
        SeatHttpConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            allow_non_loopback: false,
            legacy_session_mode: false,
            ..SeatHttpConfig::default()
        },
    )
    .await
    .expect("start loopback http server");
    let addr = server.local_addr().expect("local addr");
    assert!(addr.ip().is_loopback());

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"w7-http-client","version":"1.0"}}}"#;

    // 1. Disallowed Host header -> 403
    let bad_host = raw_http_post(
        addr,
        &format!("Host: attacker.example\r\nAuthorization: Bearer {raw_token}\r\n"),
        init_body,
    )
    .await;
    assert!(bad_host.starts_with("HTTP/1.1 403"), "got: {bad_host}");

    // 2. Disallowed Origin header -> 403
    let bad_origin = raw_http_post(
        addr,
        &format!(
            "Host: {addr}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {raw_token}\r\n"
        ),
        init_body,
    )
    .await;
    assert!(bad_origin.starts_with("HTTP/1.1 403"), "got: {bad_origin}");

    // 3. Missing bearer token -> 401 with WWW-Authenticate: Bearer
    let missing_auth = raw_http_post(addr, &format!("Host: {addr}\r\n"), init_body).await;
    assert!(
        missing_auth.starts_with("HTTP/1.1 401"),
        "got: {missing_auth}"
    );
    assert!(
        missing_auth
            .to_ascii_lowercase()
            .contains("www-authenticate: bearer")
    );

    // 4. Wrong bearer token -> 401
    let wrong_auth = raw_http_post(
        addr,
        &format!("Host: {addr}\r\nAuthorization: Bearer pbseat_wrong_token_value\r\n"),
        init_body,
    )
    .await;
    assert!(wrong_auth.starts_with("HTTP/1.1 401"), "got: {wrong_auth}");

    // 5. Valid loopback Host + valid pbseat_ bearer token -> 200 advertising basepass-mcp
    let ok = raw_http_post(
        addr,
        &format!("Host: {addr}\r\nAuthorization: Bearer {raw_token}\r\n"),
        init_body,
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200"), "got: {ok}");
    assert!(ok.contains(BASEPASS_MCP_SERVER_NAME));
    assert_no_secrets_present(&ok, "loopback http initialize");

    server.shutdown().await.expect("clean http shutdown");

    drop(handler);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.close().await;
    }
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}
