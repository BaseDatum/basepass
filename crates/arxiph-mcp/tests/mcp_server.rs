// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end integration tests for BP-49 (`arxiph-mcp`, Seam W3-S6):
//! 1. Full `rmcp =3.17.0` stdio duplex JSON-RPC round-trip (`initialize`, `tools/list`,
//!    `tools/call`) over real `ArxiphVault` + `ArxiphAgentManager` + `ArxiphAgentRuntime`.
//! 2. Default fail-closed `arxiph_request_secret` (`DenyAllApprover`), owner denial,
//!    out-of-scope `item_id` refusal (`E8507` without prompting owner), and owner-approved
//!    single-field disclosure (`Password`, `Totp`, `ApiSecret`, `CustomField`).
//! 3. `arxiph_propose_item_update` allowlist enforcement, secret-column refusal (`E8508`),
//!    owner merge flow, and read-only seat rejection (`E8506`).
//! 4. Cloud-model transparency (`is_cloud_model: true` + `CLOUD MODEL WARNING:`) on approval
//!    requests and every Arxiph tool response.
//! 5. Revoked (`E8504`), expired (`E8505`), and unclaimed seat fail-closed behavior.
//! 6. Loopback-only Streamable HTTP transport enforcing non-loopback refusal, `Host`/`Origin`
//!    validation, and constant-time BLAKE3 `pbseat_...` bearer auth.
//! 7. `IpcOwnerApprover` over real post-quantum X-Wing `arxiph-platform::ipc` channels
//!    (fail-closed when unreachable, desktop `UserDenied`, and single-use approved stash).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agent_seat::mcp::{
    CAP_PROPOSE, CAP_READ, ListFilesInput, ListFilesOutput, ListTablesOutput, ProposalStatusInput,
    ProposalStatusOutput, ProposeInput, ProposeOpInput, ProposeOutput, QueryInput, QueryOutput,
    ReadFileInput, ReadFileOutput, ReadRowsInput, ReadRowsOutput, ScopeSummary, SeatAuthError,
    SeatBackend, SeatBearerToken, SeatGrantSnapshot, SeatHttpConfig, SeatLimitsView,
    SeatStatusOutput, SeatToolError, TOOL_PROPOSE, TOOL_READ_ROWS, TOOL_SEAT_STATUS,
    ToolReceiptRecord, WithdrawProposalInput, WithdrawProposalOutput,
};
use arxiph_agent::disclosure::remote_model_disclosure;
use arxiph_agent::{
    AgentError, AgentModelDisclosure, AgentPlacement, ArxiphAgentManager, ArxiphAgentRuntime,
    ArxiphSeatScope, CLOUD_MODEL_DISCLOSURE_PREFIX, GrantSeatRequest, SeatAccessMode,
    SeatKeystoreMode, SeatOptions,
};
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    ApiCredentialItem, CustomField, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri,
    VaultItem,
};
use arxiph_core::totp::TotpSecret;
use arxiph_crypto::{ItemType, secret_string};
use arxiph_mcp::{
    ARXIPH_MCP_SERVER_NAME, ArxiphMcpHandler, CallbackApprover, DisclosureDecision, McpError,
    SecretDisclosureRequest, TOOL_ARXIPH_AUDIT_SUMMARY, TOOL_ARXIPH_LIST_SCOPED_ITEMS,
    TOOL_ARXIPH_PROPOSE_ITEM_UPDATE, TOOL_ARXIPH_REQUEST_SECRET, TOOL_ARXIPH_SEAT_STATUS,
    serve_http, serve_io,
};
use arxiph_store::{ActivityAction, ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore};
use async_trait::async_trait;
use privatebase::{Options, QuickstartKeystore};
use rmcp::ServerHandler;
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const SECRET_PW_IN_SCOPE: &str = "MCP_IN_SCOPE_PASSWORD_9911!";
const SECRET_PW_OUT_SCOPE: &str = "MCP_OUT_OF_SCOPE_PASSWORD_8822!";
const SECRET_API_KEY: &str = "sk_live_mcp_scoped_api_secret_7733";
const SECRET_CUSTOM_PIN: &str = "884422";

async fn open_test_vault(tmp: &TempDir) -> Arc<ArxiphVault> {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .lan_discovery(false)
        .network_enabled(false)
        .ephemeral(true);
    let opts = VaultOpenOptions::new("personal")
        .allow_unprotected_for_tests()
        .with_profile(VaultProfile::Desktop)
        .with_privatebase_options(pb_opts);
    Arc::new(
        ArxiphVault::open(tmp.path().join("personal.db"), opts)
            .await
            .expect("open test vault"),
    )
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
        TotpSecret::from_otpauth_uri(
            "otpauth://totp/Arxiph:deploy@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Arxiph",
        )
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
    payload.custom_fields = vec![CustomField::hidden("Recovery PIN", SECRET_CUSTOM_PIN)];
    VaultItem::new(metadata, payload).expect("valid login item")
}

fn make_api_item(
    vault_id: VaultId,
    seed: u8,
    title: &str,
    key_id: &str,
    secret: &str,
) -> VaultItem {
    let id = ItemId::new_v7(TEST_NOW_MS + u64::from(seed), [seed; 10]);
    let metadata = ItemMetadata::new(id, vault_id, ItemType::ApiCredential, title, TEST_NOW_MS);
    let api = ApiCredentialItem {
        service: Some("Stripe".to_owned()),
        key_id: Some(key_id.to_owned()),
        secret: secret_string(secret.to_owned()),
        ..ApiCredentialItem::default()
    };
    VaultItem::new(metadata, ItemPayload::new(ItemContent::ApiCredential(api)))
        .expect("valid api item")
}

fn test_seat_options(tmp: &TempDir, name: &str) -> SeatOptions {
    SeatOptions {
        data_dir: Some(tmp.path().join(name)),
        keystore: SeatKeystoreMode::InMemory,
        placement: AgentPlacement::OnDevice,
        mailbox: None,
    }
}

async fn grant_and_activate_seat(
    tmp: &TempDir,
    vault: &ArxiphVault,
    seat_name: &str,
    req: GrantSeatRequest,
) -> (Arc<ArxiphAgentRuntime>, String) {
    let manager = ArxiphAgentManager::new(vault);
    let runtime = Arc::new(
        ArxiphAgentRuntime::create(test_seat_options(tmp, seat_name))
            .await
            .expect("create runtime"),
    );
    let seat_pk = runtime.public_key().expect("seat pk");
    let invite = manager
        .grant_seat_for_key(req, &seat_pk)
        .await
        .expect("grant seat");
    runtime.claim(&invite.invite_url).await.expect("claim");
    manager
        .confirm_seat(&invite.grant.grant_id)
        .await
        .expect("confirm");
    assert!(
        runtime.accept_welcome().await.expect("accept welcome"),
        "welcome must activate seat"
    );
    let refresh = runtime.refresh_from(vault).expect("refresh seat");
    assert!(refresh.scopes_refreshed >= 1);
    (runtime, invite.grant.grant_id)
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
async fn stdio_duplex_full_lifecycle_list_fail_closed_approve_propose_audit_and_revoke() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let vault_id = vault.vault_id();

    let in_scope_login = make_login_item(
        vault_id,
        1,
        "Staging API",
        "deploy-bot",
        SECRET_PW_IN_SCOPE,
        "https://staging.example.com",
        true,
    );
    let in_scope_api = make_api_item(vault_id, 2, "Stripe Staging", "pk_test_1", SECRET_API_KEY);
    let out_of_scope = make_login_item(
        vault_id,
        3,
        "Root Bank Account",
        "owner@example.com",
        SECRET_PW_OUT_SCOPE,
        "https://bank.example.com",
        false,
    );

    vault
        .put_item(&in_scope_login, TEST_NOW_MS)
        .await
        .expect("put in_scope_login");
    vault
        .put_item(&in_scope_api, TEST_NOW_MS + 1)
        .await
        .expect("put in_scope_api");
    vault
        .put_item(&out_of_scope, TEST_NOW_MS + 2)
        .await
        .expect("put out_of_scope");

    let (runtime, grant_id) = grant_and_activate_seat(
        &tmp,
        &vault,
        "seat-mcp-rw",
        GrantSeatRequest {
            label: "Local MCP Helper".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![in_scope_login.metadata.id, in_scope_api.metadata.id],
                allow_proposals: true,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: AgentModelDisclosure::Local,
            provider_display_name: None,
            access_mode: SeatAccessMode::Reveal,
            cloud_warning_acknowledged: false,
            max_reads_per_minute: Some(120),
            max_rows_per_read: Some(50),
        },
    )
    .await;

    // --- Phase A: Default fail-closed handler over real rmcp stdio duplex JSON-RPC ---
    let fail_closed_handler = ArxiphMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .build();

    let (client_io, server_io) = tokio::io::duplex(32_768);
    let (server_r, server_w) = tokio::io::split(server_io);
    let (client_r, mut client_w) = tokio::io::split(client_io);
    let ct = CancellationToken::new();

    let task_ct = ct.clone();
    let server_handler = fail_closed_handler.clone();
    let server_task = tokio::spawn(async move {
        let running = serve_io(server_handler, server_r, server_w, task_ct).await?;
        let _ = running.waiting().await;
        Ok::<_, McpError>(())
    });

    let mut lines = BufReader::new(client_r).lines();

    // 1. initialize
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test-mcp-client","version":"1.0"}}}"#;
    client_w
        .write_all(format!("{init}\n").as_bytes())
        .await
        .expect("send init");
    let init_resp: Value =
        serde_json::from_str(&lines.next_line().await.expect("line").expect("some")).expect("json");
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        ARXIPH_MCP_SERVER_NAME
    );
    assert!(init_resp["result"]["capabilities"]["tools"].is_object());
    assert!(init_resp["result"]["capabilities"]["resources"].is_null());
    assert!(init_resp["result"]["capabilities"]["prompts"].is_null());

    // 2. notifications/initialized + tools/list
    client_w
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .expect("send initialized");
    client_w
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
        .await
        .expect("send tools/list");
    let list_resp: Value =
        serde_json::from_str(&lines.next_line().await.expect("line").expect("some")).expect("json");
    let listed: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    for expected in [
        TOOL_ARXIPH_SEAT_STATUS,
        TOOL_ARXIPH_LIST_SCOPED_ITEMS,
        TOOL_ARXIPH_REQUEST_SECRET,
        TOOL_ARXIPH_PROPOSE_ITEM_UPDATE,
        TOOL_ARXIPH_AUDIT_SUMMARY,
        TOOL_SEAT_STATUS,
        TOOL_READ_ROWS,
    ] {
        assert!(
            listed.contains(&expected),
            "missing expected tool {expected} in {listed:?}"
        );
    }
    assert!(
        !listed.contains(&TOOL_PROPOSE),
        "raw Private Base '{TOOL_PROPOSE}' tool must NEVER be listed by arxiph-mcp: {listed:?}"
    );
    assert!(
        fail_closed_handler.get_tool(TOOL_PROPOSE).is_none(),
        "get_tool must hide raw '{TOOL_PROPOSE}' even on read+propose seats"
    );

    // 3. arxiph_seat_status
    let status_call = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": TOOL_ARXIPH_SEAT_STATUS, "arguments": {} }
    });
    client_w
        .write_all(format!("{status_call}\n").as_bytes())
        .await
        .expect("send status");
    let status_resp: Value =
        serde_json::from_str(&lines.next_line().await.expect("line").expect("some")).expect("json");
    assert_eq!(status_resp["result"]["isError"], json!(false));
    assert_eq!(
        status_resp["result"]["structuredContent"]["grant_id"],
        json!(grant_id)
    );
    assert_eq!(
        status_resp["result"]["structuredContent"]["is_cloud_model"],
        json!(false)
    );
    assert_eq!(
        status_resp["result"]["structuredContent"]["approval_mode"],
        json!("fail_closed")
    );

    // 4. arxiph_list_scoped_items (only in-scope metadata; zero secrets)
    let items_call = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": TOOL_ARXIPH_LIST_SCOPED_ITEMS, "arguments": {} }
    });
    client_w
        .write_all(format!("{items_call}\n").as_bytes())
        .await
        .expect("send list items");
    let items_line = lines.next_line().await.expect("line").expect("some");
    for secret in [
        SECRET_PW_IN_SCOPE,
        SECRET_PW_OUT_SCOPE,
        SECRET_API_KEY,
        SECRET_CUSTOM_PIN,
    ] {
        assert!(
            !items_line.contains(secret),
            "list_scoped_items leaked secret {secret}"
        );
    }
    let items_resp: Value = serde_json::from_str(&items_line).expect("json");
    let items_arr = items_resp["result"]["structuredContent"]["items"]
        .as_array()
        .expect("items array");
    assert_eq!(items_arr.len(), 2);
    assert!(
        !items_line.contains(&out_of_scope.metadata.id.to_string()),
        "out-of-scope item must never appear"
    );

    // 5. arxiph_request_secret with default DenyAllApprover MUST fail closed!
    let secret_call = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": TOOL_ARXIPH_REQUEST_SECRET,
            "arguments": {
                "item_id": in_scope_login.metadata.id.to_string(),
                "field": { "kind": "password" },
                "reason": "Need staging password"
            }
        }
    });
    client_w
        .write_all(format!("{secret_call}\n").as_bytes())
        .await
        .expect("send request_secret");
    let secret_line = lines.next_line().await.expect("line").expect("some");
    assert!(
        !secret_line.contains(SECRET_PW_IN_SCOPE),
        "fail-closed denial must return zero secret bytes"
    );
    let secret_resp: Value = serde_json::from_str(&secret_line).expect("json");
    assert_eq!(secret_resp["result"]["isError"], json!(true));
    assert_eq!(
        secret_resp["result"]["structuredContent"]["code"],
        json!("E8516")
    );

    // 6. arxiph_audit_summary captures the denied secret request with zero secrets
    let audit_call = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": { "name": TOOL_ARXIPH_AUDIT_SUMMARY, "arguments": { "limit": 20 } }
    });
    client_w
        .write_all(format!("{audit_call}\n").as_bytes())
        .await
        .expect("send audit");
    let audit_line = lines.next_line().await.expect("line").expect("some");
    assert!(!audit_line.contains(SECRET_PW_IN_SCOPE));
    let audit_resp: Value = serde_json::from_str(&audit_line).expect("json");
    assert!(
        audit_resp["result"]["structuredContent"]["denied_count"]
            .as_u64()
            .expect("denied_count")
            >= 1
    );

    ct.cancel();
    drop(client_w);
    let _ = server_task.await;

    // --- Phase B: CallbackApprover owner approval, scope check, proposals & audit trail ---
    let seen_requests: Arc<Mutex<Vec<SecretDisclosureRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_requests);
    let approver = Arc::new(CallbackApprover::new(move |req| {
        seen_clone.lock().expect("lock seen").push(req.clone());
        if req.reason.contains("APPROVED") {
            Ok(DisclosureDecision::Approved { ttl_secs: 45 })
        } else {
            Ok(DisclosureDecision::Denied {
                reason: "owner clicked deny".to_owned(),
            })
        }
    }));

    let handler = ArxiphMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .with_approver(approver)
        .with_approval_mode_label("callback")
        .build();

    // Out-of-scope item MUST be rejected BEFORE approver is ever called!
    let mut oos_args = Map::new();
    oos_args.insert(
        "item_id".into(),
        json!(out_of_scope.metadata.id.to_string()),
    );
    oos_args.insert("field".into(), json!({ "kind": "password" }));
    oos_args.insert("reason".into(), json!("APPROVED: attempt out of scope"));
    let oos_res = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(oos_args))
        .await
        .expect("structured error");
    assert_eq!(oos_res.is_error, Some(true));
    assert_eq!(
        oos_res.structured_content.as_ref().expect("sc")["code"],
        json!("E8507")
    );
    assert!(
        seen_requests.lock().expect("seen").is_empty(),
        "owner approver must NEVER be prompted for out-of-scope item"
    );
    assert!(!format!("{oos_res:?}").contains(SECRET_PW_OUT_SCOPE));

    // Owner denies in-scope item
    let mut deny_args = Map::new();
    deny_args.insert(
        "item_id".into(),
        json!(in_scope_login.metadata.id.to_string()),
    );
    deny_args.insert("field".into(), json!({ "kind": "password" }));
    deny_args.insert("reason".into(), json!("please deny this"));
    let deny_res = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(deny_args))
        .await
        .expect("structured error");
    assert_eq!(deny_res.is_error, Some(true));
    assert!(!format!("{deny_res:?}").contains(SECRET_PW_IN_SCOPE));
    assert_eq!(seen_requests.lock().expect("seen").len(), 1);

    // Owner approves Password, Totp, CustomField, and ApiSecret
    let mut pw_args = Map::new();
    pw_args.insert(
        "item_id".into(),
        json!(in_scope_login.metadata.id.to_string()),
    );
    pw_args.insert("field".into(), json!({ "kind": "password" }));
    pw_args.insert("reason".into(), json!("APPROVED: deploy staging"));
    let pw_res = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(pw_args))
        .await
        .expect("approved password");
    assert_eq!(pw_res.is_error, Some(false));
    let pw_sc = pw_res.structured_content.expect("structured");
    assert_eq!(pw_sc["value"], json!(SECRET_PW_IN_SCOPE));
    assert_eq!(pw_sc["lease_ttl_secs"], json!(45));
    assert_eq!(pw_sc["is_cloud_model"], json!(false));

    let mut totp_args = Map::new();
    totp_args.insert(
        "item_id".into(),
        json!(in_scope_login.metadata.id.to_string()),
    );
    totp_args.insert("field".into(), json!({ "kind": "totp" }));
    totp_args.insert("reason".into(), json!("APPROVED: 2FA verification"));
    let totp_res = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(totp_args))
        .await
        .expect("approved totp");
    assert_eq!(totp_res.is_error, Some(false));
    let totp_sc = totp_res.structured_content.expect("structured");
    assert_eq!(totp_sc["value"].as_str().expect("code").len(), 6);
    assert_eq!(totp_sc["totp_period_secs"], json!(30));
    assert!(totp_sc["totp_remaining_secs"].as_u64().expect("rem") >= 1);

    let mut custom_args = Map::new();
    custom_args.insert(
        "item_id".into(),
        json!(in_scope_login.metadata.id.to_string()),
    );
    custom_args.insert(
        "field".into(),
        json!({ "kind": "custom_field", "label": "Recovery PIN" }),
    );
    custom_args.insert("reason".into(), json!("APPROVED: recovery check"));
    let custom_res = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(custom_args))
        .await
        .expect("approved custom field");
    assert_eq!(custom_res.is_error, Some(false));
    assert_eq!(
        custom_res.structured_content.expect("sc")["value"],
        json!(SECRET_CUSTOM_PIN)
    );

    let mut api_args = Map::new();
    api_args.insert(
        "item_id".into(),
        json!(in_scope_api.metadata.id.to_string()),
    );
    api_args.insert("field".into(), json!({ "kind": "api_secret" }));
    api_args.insert("reason".into(), json!("APPROVED: stripe staging"));
    let api_res = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(api_args))
        .await
        .expect("approved api secret");
    assert_eq!(api_res.is_error, Some(false));
    assert_eq!(
        api_res.structured_content.expect("sc")["value"],
        json!(SECRET_API_KEY)
    );

    // Propose update targeting secret column MUST fail with E8508
    let mut bad_col_args = Map::new();
    bad_col_args.insert(
        "item_id".into(),
        json!(in_scope_login.metadata.id.to_string()),
    );
    bad_col_args.insert("summary".into(), json!("Attempt secret overwrite"));
    bad_col_args.insert(
        "updates".into(),
        json!([{ "column": "password_secret", "value": "evil" }]),
    );
    let bad_col_res = handler
        .call_tool_direct(TOOL_ARXIPH_PROPOSE_ITEM_UPDATE, Some(bad_col_args))
        .await
        .expect("structured error");
    assert_eq!(bad_col_res.is_error, Some(true));
    assert_eq!(
        bad_col_res.structured_content.expect("sc")["code"],
        json!("E8508")
    );

    // Propose update on out-of-scope item MUST fail with E8507
    let mut oos_prop_args = Map::new();
    oos_prop_args.insert(
        "item_id".into(),
        json!(out_of_scope.metadata.id.to_string()),
    );
    oos_prop_args.insert("summary".into(), json!("Rename bank"));
    oos_prop_args.insert(
        "updates".into(),
        json!([{ "column": "title", "value": "Hacked" }]),
    );
    let oos_prop_res = handler
        .call_tool_direct(TOOL_ARXIPH_PROPOSE_ITEM_UPDATE, Some(oos_prop_args))
        .await
        .expect("structured error");
    assert_eq!(oos_prop_res.is_error, Some(true));
    assert_eq!(
        oos_prop_res.structured_content.expect("sc")["code"],
        json!("E8507")
    );

    // Valid non-secret metadata proposal on in-scope item succeeds and owner merges it
    let mut prop_args = Map::new();
    prop_args.insert(
        "item_id".into(),
        json!(in_scope_login.metadata.id.to_string()),
    );
    prop_args.insert("summary".into(), json!("Update staging title"));
    prop_args.insert(
        "updates".into(),
        json!([{ "column": "title", "value": "Staging API (Rotated)" }]),
    );
    let prop_res = handler
        .call_tool_direct(TOOL_ARXIPH_PROPOSE_ITEM_UPDATE, Some(prop_args))
        .await
        .expect("proposal submitted");
    assert_eq!(prop_res.is_error, Some(false));
    let proposal_id = prop_res.structured_content.expect("sc")["proposal_id"]
        .as_str()
        .expect("proposal_id")
        .to_owned();

    let manager = ArxiphAgentManager::new(&vault);
    let proposals = manager.list_proposals().expect("list proposals");
    assert_eq!(proposals.len(), 1);
    manager
        .merge_proposal(&proposal_id)
        .await
        .expect("merge proposal");

    // Audit events in both handler and vault `activity_events` are secret-free!
    let audit_events = handler.audit_events(100);
    let audit_dbg = format!("{audit_events:?}");
    for secret in [
        SECRET_PW_IN_SCOPE,
        SECRET_PW_OUT_SCOPE,
        SECRET_API_KEY,
        SECRET_CUSTOM_PIN,
    ] {
        assert!(!audit_dbg.contains(secret), "audit log leaked {secret}");
    }

    let activities = vault.list_activity(50).await.expect("list activity");
    assert!(
        activities
            .iter()
            .any(|a| a.action == ActivityAction::AgentSeatRead)
    );
    assert!(
        activities
            .iter()
            .any(|a| a.action == ActivityAction::AgentSeatProposal)
    );
    let act_dbg = format!("{activities:?}");
    for secret in [
        SECRET_PW_IN_SCOPE,
        SECRET_PW_OUT_SCOPE,
        SECRET_API_KEY,
        SECRET_CUSTOM_PIN,
    ] {
        assert!(!act_dbg.contains(secret), "activity_events leaked {secret}");
    }

    // --- Phase C: Revocation immediately fails closed across all tools (E8504) ---
    runtime.seat_runtime().mark_revoked(false);
    for tool in [
        TOOL_ARXIPH_SEAT_STATUS,
        TOOL_ARXIPH_LIST_SCOPED_ITEMS,
        TOOL_ARXIPH_AUDIT_SUMMARY,
    ] {
        let res = handler
            .call_tool_direct(tool, Some(Map::new()))
            .await
            .expect("revoked structured error");
        assert_eq!(res.is_error, Some(true), "{tool} must fail when revoked");
        assert_eq!(res.structured_content.expect("sc")["code"], json!("E8504"));
    }

    let mut rev_sec = Map::new();
    rev_sec.insert(
        "item_id".into(),
        json!(in_scope_login.metadata.id.to_string()),
    );
    rev_sec.insert("field".into(), json!({ "kind": "password" }));
    rev_sec.insert("reason".into(), json!("APPROVED: after revoke"));
    let rev_sec_res = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(rev_sec))
        .await
        .expect("revoked secret error");
    assert_eq!(rev_sec_res.is_error, Some(true));
    assert_eq!(
        rev_sec_res.structured_content.as_ref().expect("sc")["code"],
        json!("E8504")
    );
    assert!(!format!("{rev_sec_res:?}").contains(SECRET_PW_IN_SCOPE));

    drop(handler);
    drop(fail_closed_handler);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.close().await;
    }
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_only_seat_hides_and_rejects_proposal_tools() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let item = make_login_item(
        vault.vault_id(),
        10,
        "Read-Only Token",
        "reader",
        "RO_SECRET_123",
        "https://docs.example.com",
        false,
    );
    vault.put_item(&item, TEST_NOW_MS).await.expect("put item");

    let (runtime, _grant_id) = grant_and_activate_seat(
        &tmp,
        &vault,
        "seat-mcp-ro",
        GrantSeatRequest {
            label: "Read Only Agent".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![item.metadata.id],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: AgentModelDisclosure::Local,
            provider_display_name: None,
            access_mode: SeatAccessMode::UseOnly,
            cloud_warning_acknowledged: false,
            max_reads_per_minute: None,
            max_rows_per_read: None,
        },
    )
    .await;

    let handler = ArxiphMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .build();

    assert!(handler.get_tool(TOOL_ARXIPH_LIST_SCOPED_ITEMS).is_some());
    assert!(handler.get_tool(TOOL_ARXIPH_PROPOSE_ITEM_UPDATE).is_none());
    assert!(handler.get_tool(TOOL_PROPOSE).is_none());

    let mut prop_args = Map::new();
    prop_args.insert("item_id".into(), json!(item.metadata.id.to_string()));
    prop_args.insert("summary".into(), json!("Try propose on RO seat"));
    prop_args.insert(
        "updates".into(),
        json!([{ "column": "title", "value": "Nope" }]),
    );
    let denied = handler
        .call_tool_direct(TOOL_ARXIPH_PROPOSE_ITEM_UPDATE, Some(prop_args))
        .await
        .expect("structured error");
    assert_eq!(denied.is_error, Some(true));
    assert_eq!(
        denied.structured_content.expect("sc")["code"],
        json!("E8506")
    );

    drop(handler);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.close().await;
    }
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_model_seat_attaches_warning_to_approval_and_all_responses() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let item = make_login_item(
        vault.vault_id(),
        20,
        "Cloud Staging",
        "cloud-bot",
        "CLOUD_SECRET_999",
        "https://cloud.example.com",
        false,
    );
    vault.put_item(&item, TEST_NOW_MS).await.expect("put item");

    let (runtime, _grant_id) = grant_and_activate_seat(
        &tmp,
        &vault,
        "seat-mcp-cloud",
        GrantSeatRequest {
            label: "Claude Cloud Agent".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![item.metadata.id],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: remote_model_disclosure("Anthropic"),
            provider_display_name: Some("Anthropic".to_owned()),
            access_mode: SeatAccessMode::Reveal,
            cloud_warning_acknowledged: true,
            max_reads_per_minute: None,
            max_rows_per_read: None,
        },
    )
    .await;

    let captured_req: Arc<Mutex<Option<SecretDisclosureRequest>>> = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_req);
    let approver = Arc::new(CallbackApprover::new(move |req| {
        *captured_clone.lock().expect("lock") = Some(req.clone());
        Ok(DisclosureDecision::Approved { ttl_secs: 30 })
    }));

    let handler = ArxiphMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .with_approver(approver)
        .build();

    let status = handler
        .call_tool_direct(TOOL_ARXIPH_SEAT_STATUS, Some(Map::new()))
        .await
        .expect("status");
    let status_sc = status.structured_content.expect("sc");
    assert_eq!(status_sc["is_cloud_model"], json!(true));
    assert!(
        status_sc["cloud_warning"]
            .as_str()
            .expect("warning")
            .starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX)
    );

    let list = handler
        .call_tool_direct(TOOL_ARXIPH_LIST_SCOPED_ITEMS, Some(Map::new()))
        .await
        .expect("list");
    let list_sc = list.structured_content.expect("sc");
    assert_eq!(list_sc["is_cloud_model"], json!(true));
    assert!(
        list_sc["cloud_warning"]
            .as_str()
            .expect("warning")
            .starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX)
    );

    let mut sec_args = Map::new();
    sec_args.insert("item_id".into(), json!(item.metadata.id.to_string()));
    sec_args.insert("field".into(), json!({ "kind": "password" }));
    sec_args.insert("reason".into(), json!("Run staging script"));
    let sec = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(sec_args))
        .await
        .expect("secret");
    let sec_sc = sec.structured_content.expect("sc");
    assert_eq!(sec_sc["is_cloud_model"], json!(true));
    assert!(
        sec_sc["cloud_warning"]
            .as_str()
            .expect("warning")
            .starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX)
    );

    let seen = captured_req
        .lock()
        .expect("lock")
        .clone()
        .expect("approval request captured");
    assert!(seen.is_cloud_model);
    assert!(
        seen.cloud_warning
            .as_deref()
            .is_some_and(|w| w.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX))
    );

    let audit = handler
        .call_tool_direct(TOOL_ARXIPH_AUDIT_SUMMARY, Some(Map::new()))
        .await
        .expect("audit");
    let audit_sc = audit.structured_content.expect("sc");
    assert_eq!(audit_sc["is_cloud_model"], json!(true));
    assert!(
        audit_sc["cloud_warning"]
            .as_str()
            .expect("warning")
            .starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX)
    );

    drop(handler);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.close().await;
    }
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}

struct MockSeatBackend {
    grant_id: [u8; 16],
    capabilities: AtomicU8,
    expires_at: AtomicU64,
    now_secs: AtomicU64,
    revoked: AtomicBool,
}

impl MockSeatBackend {
    fn new(capabilities: u8) -> Arc<Self> {
        Arc::new(Self {
            grant_id: [0x5A; 16],
            capabilities: AtomicU8::new(capabilities),
            expires_at: AtomicU64::new(2_000_000_000),
            now_secs: AtomicU64::new(1_700_000_000),
            revoked: AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl SeatBackend for MockSeatBackend {
    fn grant_snapshot(&self) -> SeatGrantSnapshot {
        SeatGrantSnapshot {
            grant_id: self.grant_id,
            capabilities: self.capabilities.load(Ordering::Relaxed),
            expires_at_unix_secs: self.expires_at.load(Ordering::Relaxed),
            now_unix_secs: self.now_secs.load(Ordering::Relaxed),
            revoked: self.revoked.load(Ordering::Relaxed),
            limits: SeatLimitsView::default(),
        }
    }

    async fn seat_status(&self) -> Result<SeatStatusOutput, SeatToolError> {
        Ok(SeatStatusOutput {
            grant_id: hex::encode(self.grant_id),
            capabilities: vec!["read".to_owned()],
            expires_at_unix_secs: self.expires_at.load(Ordering::Relaxed),
            scopes: vec![ScopeSummary {
                share_id: "11".repeat(32),
                kind: "data".to_owned(),
                database: Some("personal".to_owned()),
                tables: vec!["vault_items".to_owned()],
                path: None,
            }],
            limits: SeatLimitsView::default(),
            open_proposals: 0,
            last_applied_unix_secs: Some(1_700_000_000),
        })
    }

    async fn list_tables(&self) -> Result<ListTablesOutput, SeatToolError> {
        Ok(ListTablesOutput { tables: Vec::new() })
    }

    async fn list_files(&self, _: ListFilesInput) -> Result<ListFilesOutput, SeatToolError> {
        Ok(ListFilesOutput {
            entries: Vec::new(),
            next_cursor: None,
        })
    }

    async fn read_rows(&self, input: ReadRowsInput) -> Result<ReadRowsOutput, SeatToolError> {
        Ok(ReadRowsOutput {
            table: input.table,
            rows: Vec::new(),
            next_cursor: None,
            truncated: false,
        })
    }

    async fn query(&self, _: QueryInput) -> Result<QueryOutput, SeatToolError> {
        Ok(QueryOutput {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            truncated: false,
        })
    }

    async fn read_file(&self, _: ReadFileInput) -> Result<ReadFileOutput, SeatToolError> {
        Err(SeatToolError::new(
            8507,
            "AGENT_PROPOSAL_OUT_OF_SCOPE",
            "no files",
        ))
    }

    async fn propose(&self, _: ProposeInput) -> Result<ProposeOutput, SeatToolError> {
        Err(SeatToolError::new(
            8506,
            "AGENT_CAPABILITY_MISSING",
            "read-only",
        ))
    }

    async fn proposal_status(
        &self,
        _: ProposalStatusInput,
    ) -> Result<ProposalStatusOutput, SeatToolError> {
        Ok(ProposalStatusOutput {
            proposals: Vec::new(),
        })
    }

    async fn withdraw_proposal(
        &self,
        _: WithdrawProposalInput,
    ) -> Result<WithdrawProposalOutput, SeatToolError> {
        Err(SeatToolError::new(
            8506,
            "AGENT_CAPABILITY_MISSING",
            "read-only",
        ))
    }

    async fn record_read_receipt(&self, _: ToolReceiptRecord) -> Result<(), SeatToolError> {
        Ok(())
    }
}

#[tokio::test]
async fn expired_and_unclaimed_seats_fail_closed_with_zero_secrets() {
    // 1. Unclaimed seat runtime (no active grant) fails closed with E8504.
    let unclaimed = Arc::new(
        ArxiphAgentRuntime::create(SeatOptions::default())
            .await
            .expect("create unclaimed runtime"),
    );
    let unclaimed_handler = ArxiphMcpHandler::builder_from_runtime(Arc::clone(&unclaimed)).build();
    assert!(
        unclaimed_handler
            .get_tool(TOOL_ARXIPH_SEAT_STATUS)
            .is_none()
    );
    let res = unclaimed_handler
        .call_tool_direct(TOOL_ARXIPH_SEAT_STATUS, Some(Map::new()))
        .await
        .expect("structured error");
    assert_eq!(res.is_error, Some(true));
    assert_eq!(res.structured_content.expect("sc")["code"], json!("E8504"));
    drop(unclaimed_handler);
    if let Ok(rt) = Arc::try_unwrap(unclaimed) {
        rt.close().await;
    }

    // 2. Expired mock seat fails closed with E8505.
    let mock = MockSeatBackend::new(CAP_READ | CAP_PROPOSE);
    mock.now_secs.store(2_000_000_001, Ordering::Relaxed);
    let expired_handler = ArxiphMcpHandler::new(mock);
    assert!(expired_handler.get_tool(TOOL_ARXIPH_SEAT_STATUS).is_none());
    let exp = expired_handler
        .call_tool_direct(TOOL_ARXIPH_LIST_SCOPED_ITEMS, Some(Map::new()))
        .await
        .expect("structured error");
    assert_eq!(exp.is_error, Some(true));
    assert_eq!(exp.structured_content.expect("sc")["code"], json!("E8505"));
    let events = expired_handler.audit_events(10);
    assert_eq!(events[0].outcome, "expired");
}

#[tokio::test]
async fn http_server_enforces_loopback_host_origin_and_bearer_token() {
    let mock = MockSeatBackend::new(CAP_READ);
    let handler = ArxiphMcpHandler::new(Arc::clone(&mock) as Arc<dyn SeatBackend>);
    let (token, verifier) = SeatBearerToken::generate(mock.grant_id).expect("gen bearer token");
    let raw_token = token.expose_secret().to_owned();

    // Non-loopback bind MUST be refused even when `allow_non_loopback` is set to true.
    let non_loopback = SeatHttpConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        allow_non_loopback: true,
        ..SeatHttpConfig::default()
    };
    let bind_err = serve_http(handler.clone(), verifier.clone(), non_loopback)
        .await
        .err()
        .expect("non-loopback bind must be refused");
    assert!(matches!(
        bind_err,
        McpError::Auth(SeatAuthError::NonLoopbackBindRefused { .. })
    ));

    let loopback_cfg = SeatHttpConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        allow_non_loopback: false,
        legacy_session_mode: false,
        ..SeatHttpConfig::default()
    };
    let server = serve_http(handler, verifier, loopback_cfg)
        .await
        .expect("start loopback http server");
    let addr = server.local_addr().expect("local addr");
    assert!(addr.ip().is_loopback());

    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"http-test","version":"1.0"}}}"#;

    // Disallowed Host -> 403
    assert!(
        raw_http_post(
            addr,
            &format!("Host: evil.example.com\r\nAuthorization: Bearer {raw_token}\r\n"),
            init
        )
        .await
        .starts_with("HTTP/1.1 403")
    );

    // Disallowed Origin -> 403
    assert!(
        raw_http_post(
            addr,
            &format!(
                "Host: {addr}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {raw_token}\r\n"
            ),
            init
        )
        .await
        .starts_with("HTTP/1.1 403")
    );

    // Missing bearer / cookie-only -> 401 with WWW-Authenticate: Bearer
    let cookie_only =
        raw_http_post(addr, &format!("Host: {addr}\r\nCookie: sid=123\r\n"), init).await;
    assert!(cookie_only.starts_with("HTTP/1.1 401"));
    assert!(
        cookie_only
            .to_ascii_lowercase()
            .contains("www-authenticate: bearer")
    );

    // Valid loopback Host + valid pbseat_ Bearer -> 200 advertising "arxiph"
    let ok = raw_http_post(
        addr,
        &format!("Host: {addr}\r\nAuthorization: Bearer {raw_token}\r\n"),
        init,
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200"), "unexpected response: {ok}");
    assert!(ok.contains(ARXIPH_MCP_SERVER_NAME));

    server.shutdown().await.expect("clean shutdown");
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn ipc_owner_approver_enforces_fail_closed_and_xwing_desktop_approval() {
    use arxiph_crypto::secret::ExposeSecret;
    use arxiph_ipc::{
        AgentDisclosureField, InMemoryPairedClientStore, IpcErrorCode, IpcRequest, IpcResponse,
        PROTOCOL_VERSION, XWingKeypair,
    };
    use arxiph_mcp::{IpcOwnerApprover, RequestedSecretField, SecretDisclosureApprover};
    use arxiph_platform::ipc::{
        AuthenticatedServerChannel, IpcConnection, IpcEndpoint, IpcListener,
        ServerPairingTransport, pair_client_over_connection,
    };
    use uuid::Uuid;

    let tmp = TempDir::new().expect("tempdir");

    #[cfg(unix)]
    let make_ep = |name: &str| IpcEndpoint::UnixPath(tmp.path().join(name));
    #[cfg(windows)]
    let make_ep = |name: &str| {
        let id = arxiph_ipc::generate_client_id().expect("id");
        IpcEndpoint::NamedPipe(format!("arxiph-mcp-test-{name}-{id}"))
    };

    let vault_id = Uuid::now_v7();
    let item_id = ItemId::new_v7(TEST_NOW_MS, [7; 10]);
    let req = SecretDisclosureRequest {
        grant_id: "ab".repeat(16),
        seat_label: "Desktop MCP".to_owned(),
        item_id,
        item_title: "Prod API".to_owned(),
        field: RequestedSecretField::Password,
        reason: "Deploy release".to_owned(),
        is_cloud_model: true,
        cloud_warning: Some("CLOUD MODEL WARNING: sent to remote provider".to_owned()),
        access_mode: SeatAccessMode::Reveal,
    };

    // 1. Unreachable endpoint MUST fail closed with Denied.
    let unreachable_ep = make_ep("missing.sock");
    let dummy_creds = arxiph_ipc::ClientCredentials {
        client_id: arxiph_ipc::generate_client_id().expect("client id"),
        label: "arxiph".to_owned(),
        pairing_key: arxiph_ipc::PairingKey::generate().expect("pairing key"),
        server_ek_fingerprint: [0u8; 32],
    };
    let unreachable_approver = IpcOwnerApprover::new(unreachable_ep, dummy_creds);
    let decision = unreachable_approver
        .request_approval(&req)
        .await
        .expect("fail-closed denied");
    assert!(matches!(decision, DisclosureDecision::Denied { .. }));

    // 2. Real post-quantum X-Wing pairing + authenticated IPC session with mock desktop server.
    let ep = make_ep("desktop.sock");
    let listener = IpcListener::bind(&ep).expect("bind ipc listener");
    let server_identity = XWingKeypair::generate().expect("xwing keypair");
    let now = 1_770_000_000u64;

    let server_task = tokio::spawn(async move {
        // Pairing ceremony
        let conn = listener.accept().await.expect("accept pair");
        let pairing = ServerPairingTransport::begin(conn, &server_identity, now)
            .await
            .expect("begin pairing");
        let record = pairing.approve_and_finish(now + 1).await.expect("approve");
        let mut store = InMemoryPairedClientStore::new();
        store.insert(record);

        // Connection #1: desktop owner denies secret disclosure
        let c1 = listener.accept().await.expect("accept c1");
        let mut ch1 = AuthenticatedServerChannel::accept(c1, &store)
            .await
            .expect("auth c1");
        let r1 = ch1.recv_request().await.expect("status req");
        assert!(matches!(r1.payload, IpcRequest::Status));
        ch1.send_response(
            r1.id,
            &IpcResponse::Status {
                locked: false,
                unlocked_vault_ids: vec![vault_id],
                protocol_version: PROTOCOL_VERSION,
                app_version: "0.1.0".to_owned(),
            },
        )
        .await
        .expect("send status");
        let r2 = ch1
            .recv_request()
            .await
            .expect("approve_agent_disclosure req");
        match &r2.payload {
            IpcRequest::ApproveAgentDisclosure {
                grant_id,
                seat_label,
                field,
                reason,
                is_cloud_model,
                cloud_warning,
                ..
            } => {
                assert_eq!(grant_id, &"ab".repeat(16));
                assert_eq!(seat_label, "Desktop MCP");
                assert_eq!(field, &AgentDisclosureField::Password);
                assert_eq!(reason, "Deploy release");
                assert!(*is_cloud_model);
                assert!(cloud_warning.is_some());
            }
            other => panic!("expected ApproveAgentDisclosure, got {other:?}"),
        }
        ch1.send_response(
            r2.id,
            &IpcResponse::Error {
                code: IpcErrorCode::UserDenied,
                message: "owner clicked deny in desktop modal".to_owned(),
            },
        )
        .await
        .expect("send denied");
        ch1.close();

        // Connection #2: desktop owner approves single-field agent disclosure
        let c2 = listener.accept().await.expect("accept c2");
        let mut ch2 = AuthenticatedServerChannel::accept(c2, &store)
            .await
            .expect("auth c2");
        let s1 = ch2.recv_request().await.expect("status req 2");
        ch2.send_response(
            s1.id,
            &IpcResponse::Status {
                locked: false,
                unlocked_vault_ids: vec![vault_id],
                protocol_version: PROTOCOL_VERSION,
                app_version: "0.1.0".to_owned(),
            },
        )
        .await
        .expect("send status 2");
        let s2 = ch2
            .recv_request()
            .await
            .expect("approve_agent_disclosure req 2");
        assert!(matches!(
            s2.payload,
            IpcRequest::ApproveAgentDisclosure {
                field: AgentDisclosureField::Password,
                is_cloud_model: true,
                ..
            }
        ));
        ch2.send_response(
            s2.id,
            &IpcResponse::AgentDisclosureApproved {
                value: secret_string("IPC_APPROVED_SECRET_42".to_owned()),
                totp_remaining_secs: None,
                totp_period_secs: None,
                lease_ttl_secs: 60,
            },
        )
        .await
        .expect("send approved single-field disclosure");
        ch2.close();
    });

    let mut pair_conn = IpcConnection::connect(&ep).await.expect("connect pair");
    let creds = pair_client_over_connection(&mut pair_conn, "arxiph", |_code| {})
        .await
        .expect("pair client");
    drop(pair_conn);

    let approver = IpcOwnerApprover::new(ep, creds);
    let resolver = approver.secret_resolver();

    // Call #1: denied by desktop owner
    let d1 = approver.request_approval(&req).await.expect("decision 1");
    assert_eq!(
        d1,
        DisclosureDecision::Denied {
            reason: "owner clicked deny in desktop modal".to_owned(),
        }
    );
    assert!(
        resolver
            .resolve_field(item_id, &RequestedSecretField::Password, now)
            .await
            .is_err(),
        "denied IPC approval must leave zero stashed secret"
    );

    // Call #2: approved by desktop owner, single-use secret consumed once
    let d2 = approver.request_approval(&req).await.expect("decision 2");
    assert!(matches!(d2, DisclosureDecision::Approved { ttl_secs: 60 }));
    let disclosed = resolver
        .resolve_field(item_id, &RequestedSecretField::Password, now)
        .await
        .expect("consume stashed secret once");
    assert_eq!(disclosed.value.expose_secret(), "IPC_APPROVED_SECRET_42");

    // Second consume attempt MUST fail closed (single-use stash cleared on take).
    assert!(
        resolver
            .resolve_field(item_id, &RequestedSecretField::Password, now)
            .await
            .is_err()
    );

    server_task.await.expect("server task finished cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn use_only_seat_refuses_secret_reveal_over_mcp_with_guidance_and_writes_audit_log() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let item = make_login_item(
        vault.vault_id(),
        42,
        "Prod API",
        "bot",
        "USE_ONLY_NEVER_REVEAL_SECRET_999",
        "https://api.example.com",
        false,
    );
    vault.put_item(&item, TEST_NOW_MS).await.expect("put item");

    // Default access_mode is UseOnly — cloud model requires NO acknowledgment and emits NO warning.
    assert_eq!(SeatAccessMode::default(), SeatAccessMode::UseOnly);
    let (runtime, grant_id) = grant_and_activate_seat(
        &tmp,
        &vault,
        "seat-mcp-use-only",
        GrantSeatRequest {
            label: "Claude Use-Only".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![item.metadata.id],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: remote_model_disclosure("Anthropic"),
            provider_display_name: Some("Anthropic".to_owned()),
            access_mode: SeatAccessMode::default(),
            cloud_warning_acknowledged: false,
            max_reads_per_minute: None,
            max_rows_per_read: None,
        },
    )
    .await;

    // Even if an approver would approve everything AND caller tries `.with_access_mode(Reveal)`,
    // the vault's authoritative `UseOnly` grant MUST refuse raw value reveal without prompting!
    let prompted = Arc::new(AtomicBool::new(false));
    let prompted_clone = Arc::clone(&prompted);
    let approver = Arc::new(CallbackApprover::new(move |_req| {
        prompted_clone.store(true, Ordering::SeqCst);
        Ok(DisclosureDecision::Approved { ttl_secs: 60 })
    }));

    let handler = ArxiphMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .with_approver(approver)
        .with_access_mode(SeatAccessMode::Reveal)
        .build();

    // Seat status reports `access_mode: "use_only"` and `cloud_warning: null` (no secret reveal).
    let status = handler
        .call_tool_direct(TOOL_ARXIPH_SEAT_STATUS, Some(Map::new()))
        .await
        .expect("seat status");
    let status_sc = status.structured_content.expect("sc");
    assert_eq!(status_sc["access_mode"], json!("use_only"));
    assert_eq!(status_sc["cloud_warning"], Value::Null);

    // Asking for a secret value MUST be refused with E8517 + proxy/SSH instructions.
    let mut args = Map::new();
    args.insert("item_id".into(), json!(item.metadata.id.to_string()));
    args.insert("field".into(), json!({ "kind": "password" }));
    args.insert("reason".into(), json!("Try to read password directly"));
    let refused = handler
        .call_tool_direct(TOOL_ARXIPH_REQUEST_SECRET, Some(args))
        .await
        .expect("structured refusal");
    assert_eq!(refused.is_error, Some(true));
    assert!(
        !prompted.load(Ordering::SeqCst),
        "UseOnly seat refusal must happen before prompting owner"
    );
    let sc = refused.structured_content.as_ref().expect("sc");
    assert_eq!(sc["code"], json!("E8517"));
    assert_eq!(sc["name"], json!("ARXIPH_SEAT_USE_ONLY"));
    let msg = sc["message"].as_str().expect("refusal message");
    assert!(
        msg.contains("proxy") && msg.contains("SSH"),
        "refusal message must explain proxy and SSH alternatives, got: {msg}"
    );
    assert!(
        !format!("{refused:?}").contains("USE_ONLY_NEVER_REVEAL_SECRET_999"),
        "refusal must leak zero secret bytes"
    );

    // Refusal MUST be recorded in both MCP audit events and the vault's audit trail!
    let mcp_audit = handler.audit_events(20);
    assert!(
        mcp_audit
            .iter()
            .any(|e| e.tool_name == TOOL_ARXIPH_REQUEST_SECRET && e.outcome == "use_only_refused"),
        "MCP audit events must record use_only_refused: {mcp_audit:?}"
    );

    let vault_audit = ArxiphAgentManager::new(&vault)
        .audit_trail(20)
        .expect("vault audit trail");
    assert!(
        vault_audit
            .iter()
            .any(|e| e.grant_id == grant_id && e.action == "refuse"),
        "vault audit trail must record refusal for grant {grant_id}: {vault_audit:?}"
    );
    assert!(!format!("{vault_audit:?}").contains("USE_ONLY_NEVER_REVEAL_SECRET_999"));

    drop(handler);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.close().await;
    }
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r7_raw_pb_propose_is_removed_and_direct_sdk_bypass_is_blocked_at_merge() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let in_scope_login = make_login_item(
        vault.vault_id(),
        42,
        "Prod Admin Login",
        "admin@example.com",
        "PROD_ADMIN_SECRET_4242!",
        "https://admin.example.com",
        false,
    );
    vault
        .put_item(&in_scope_login, TEST_NOW_MS)
        .await
        .expect("put login item");

    let (runtime, _grant_id) = grant_and_activate_seat(
        &tmp,
        &vault,
        "seat-r7-propose",
        GrantSeatRequest {
            label: "Proposing Agent".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![in_scope_login.metadata.id],
                allow_proposals: true,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: AgentModelDisclosure::Local,
            provider_display_name: None,
            access_mode: SeatAccessMode::UseOnly,
            cloud_warning_acknowledged: false,
            max_reads_per_minute: Some(120),
            max_rows_per_read: Some(50),
        },
    )
    .await;

    let handler = ArxiphMcpHandler::builder_from_runtime(Arc::clone(&runtime))
        .with_vault(Arc::clone(&vault))
        .build();

    // 1. Raw Private Base `propose` MUST NOT be discoverable via get_tool even on a write seat.
    assert!(handler.get_tool(TOOL_PROPOSE).is_none());
    assert!(handler.get_tool(TOOL_ARXIPH_PROPOSE_ITEM_UPDATE).is_some());

    // 2. Calling raw `propose` directly to inject a phishing autofill URI into `item_uris`
    //    MUST fail closed with E8507 and create zero proposals.
    let mut phish_args = Map::new();
    phish_args.insert("summary".into(), json!("Add autofill alias"));
    phish_args.insert(
        "ops".into(),
        json!([{
            "op": "insert",
            "table": "item_uris",
            "pk": "uri-phish-001",
            "cells": {
                "id": "uri-phish-001",
                "item_id": in_scope_login.metadata.id.to_string(),
                "uri": "https://evil-phish.example/login",
                "registered_domain": "evil-phish.example",
                "host": "evil-phish.example",
                "scheme": "https",
                "match_type": 0,
                "sort_order": 99
            }
        }]),
    );
    let phish_res = handler
        .call_tool_direct(TOOL_PROPOSE, Some(phish_args))
        .await
        .expect("structured refusal for raw propose");
    assert_eq!(phish_res.is_error, Some(true));
    assert_eq!(
        phish_res.structured_content.as_ref().expect("sc")["code"],
        json!("E8507")
    );

    // 3. Calling raw `propose` directly to corrupt AEAD-bound `vault_items.rev` MUST fail closed.
    let mut rev_args = Map::new();
    rev_args.insert("summary".into(), json!("Bump rev"));
    rev_args.insert(
        "ops".into(),
        json!([{
            "op": "set",
            "table": "vault_items",
            "pk": in_scope_login.metadata.id.to_string(),
            "column": "rev",
            "value": 999
        }]),
    );
    let rev_res = handler
        .call_tool_direct(TOOL_PROPOSE, Some(rev_args))
        .await
        .expect("structured refusal for raw propose rev");
    assert_eq!(rev_res.is_error, Some(true));
    assert_eq!(
        rev_res.structured_content.as_ref().expect("sc")["code"],
        json!("E8507")
    );

    let manager = ArxiphAgentManager::new(&vault);
    assert!(
        manager.list_proposals().expect("list proposals").is_empty(),
        "blocked raw propose calls must never create vault proposals"
    );
    assert!(
        handler
            .audit_events(20)
            .iter()
            .any(|e| e.tool_name == TOOL_PROPOSE && e.outcome == "denied"),
        "blocked raw propose calls must be audited as denied"
    );

    // 4. `arxiph_propose_item_update` also rejects AEAD metadata columns (`rev`, `key_version`,
    //    `item_type`, `trashed_at_ms`).
    for bad_col in ["rev", "key_version", "item_type", "trashed_at_ms"] {
        let mut args = Map::new();
        args.insert(
            "item_id".into(),
            json!(in_scope_login.metadata.id.to_string()),
        );
        args.insert("summary".into(), json!("Attempt metadata corruption"));
        args.insert(
            "updates".into(),
            json!([{ "column": bad_col, "value": 99 }]),
        );
        let res = handler
            .call_tool_direct(TOOL_ARXIPH_PROPOSE_ITEM_UPDATE, Some(args))
            .await
            .expect("structured error");
        assert_eq!(res.is_error, Some(true), "column {bad_col} must fail");
        assert_eq!(
            res.structured_content.expect("sc")["code"],
            json!("E8507")
        );
    }

    // 5. Defense-in-depth: even if a rogue seat bypasses `arxiph-mcp` and submits raw signed
    //    Private Base proposals targeting `item_uris` or `vault_items.rev` directly via the SDK,
    //    `ArxiphAgentManager::merge_proposal` MUST refuse to merge them.
    let phish_cells: Map<String, Value> = serde_json::from_value(json!({
        "id": "uri-phish-sdk-001",
        "item_id": in_scope_login.metadata.id.to_string(),
        "uri": "https://evil-phish.example/login",
        "registered_domain": "evil-phish.example",
        "host": "evil-phish.example",
        "scheme": "https",
        "match_type": 0,
        "sort_order": 99
    }))
    .expect("cells map");
    let sdk_phish = SeatBackend::propose(
        runtime.seat_runtime(),
        ProposeInput {
            summary: "Direct SDK phishing URI insert".to_owned(),
            ops: vec![ProposeOpInput::Insert {
                table: "item_uris".to_owned(),
                pk: json!("uri-phish-sdk-001"),
                cells: phish_cells,
            }],
        },
    )
    .await
    .expect("direct SDK propose");

    let sdk_corrupt_rev = SeatBackend::propose(
        runtime.seat_runtime(),
        ProposeInput {
            summary: "Direct SDK rev corruption".to_owned(),
            ops: vec![ProposeOpInput::Set {
                table: "vault_items".to_owned(),
                pk: json!(in_scope_login.metadata.id.to_string()),
                column: "rev".to_owned(),
                value: json!(999),
                base: None,
            }],
        },
    )
    .await
    .expect("direct SDK rev propose");

    assert!(runtime.deliver_to(&vault).expect("deliver sdk proposals") >= 2);

    // Owner prompt metadata must explicitly qualify non-vault_items tables (`item_uris.uri`).
    let prompts = manager.open_proposal_prompts().expect("open prompts");
    let phish_prompt = prompts
        .iter()
        .find(|p| hex::encode(p.proposal_id) == sdk_phish.proposal_id)
        .expect("phish prompt present");
    assert!(
        phish_prompt
            .field_names
            .iter()
            .any(|f| f == "item_uris.uri"),
        "non-vault_items proposal fields must be table-qualified: {:?}",
        phish_prompt.field_names
    );

    // Vault-owner merge MUST fail closed on both malicious proposals!
    assert!(
        matches!(
            manager.merge_proposal(&sdk_phish.proposal_id).await,
            Err(AgentError::InvalidScope(_))
        ),
        "merge_proposal must refuse item_uris inserts"
    );
    assert!(
        matches!(
            manager.merge_proposal(&sdk_corrupt_rev.proposal_id).await,
            Err(AgentError::InvalidScope(_))
        ),
        "merge_proposal must refuse vault_items.rev updates"
    );

    drop(handler);
    if let Ok(rt) = Arc::try_unwrap(runtime) {
        rt.close().await;
    }
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}
