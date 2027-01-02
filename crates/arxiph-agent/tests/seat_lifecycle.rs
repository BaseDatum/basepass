// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end integration tests for BP-48 (`arxiph-agent`):
//! 1. Grant, list, confirm, and revoke seats via `ArxiphAgentManager`.
//! 2. Scoped seat reads ONLY in-scope vault items (with secret columns withheld); out-of-scope
//!    items and forbidden tables (`vault_meta`, `send_payloads`, `folders`, `activity_events`)
//!    fail with Private Base `agent-seat` errors (`E8507`).
//! 3. Proposal creation, delivery, review, merge/reject, and status mirroring (`E8506` on
//!    read-only seats).
//! 4. Cloud-model disclosure warning enforcement (`CLOUD MODEL WARNING:`) and rejection when
//!    unacknowledged.
//! 5. Unified metadata-only audit trail containing grant, read, proposal, merge/reject, and
//!    revoke activity with zero leaked secrets.
//! 6. Locked vault refuses all seat management operations with `E7200`.
//! 7. Wave 3 BP-49 MCP seam (`SeatMcpHandler` / `SeatToolRouter`) mounts cleanly on
//!    `ArxiphAgentRuntime::as_seat_backend()`.

use agent_seat::mcp::{
    CAP_PROPOSE, CAP_READ, MCP_SERVER_NAME, ProposeInput, ProposeOpInput, ReadRowsInput,
    SeatToolRouter, TOOL_LIST_FILES, TOOL_LIST_TABLES, TOOL_PROPOSAL_STATUS, TOOL_PROPOSE,
    TOOL_QUERY, TOOL_READ_FILE, TOOL_READ_ROWS, TOOL_SEAT_STATUS, TOOL_WITHDRAW_PROPOSAL,
};
use arxiph_agent::disclosure::{hosted_placement, remote_model_disclosure};
use arxiph_agent::{
    AgentError, AgentModelDisclosure, AgentPlacement, ArxiphAgentManager, ArxiphAgentRuntime,
    ArxiphSeatScope, CLOUD_MODEL_DISCLOSURE_PREFIX, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
    GrantSeatRequest, SeatAccessMode, SeatBackend, SeatKeystoreMode, SeatOptions,
    cloud_model_warning, cloud_model_warning_for_mode,
};
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem};
use arxiph_crypto::{ItemType, secret_string};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore};
use privatebase::agents::ProposalState;
use privatebase::{Options, QuickstartKeystore};
use rmcp::ServerHandler;
use serde_json::{Map, json};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const SECRET_PW_IN_SCOPE: &str = "IN_SCOPE_SUPER_SECRET_PASSWORD_9911";
const SECRET_PW_OUT_SCOPE: &str = "OUT_OF_SCOPE_SUPER_SECRET_PASSWORD_8822";

async fn open_test_vault(tmp: &TempDir) -> ArxiphVault {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .lan_discovery(false)
        .network_enabled(false)
        .ephemeral(true);
    let opts = VaultOpenOptions::new("personal")
        .allow_unprotected_for_tests()
        .with_profile(VaultProfile::Desktop)
        .with_privatebase_options(pb_opts);
    ArxiphVault::open(tmp.path().join("personal.db"), opts)
        .await
        .expect("open test vault")
}

fn make_login_item(
    vault_id: VaultId,
    seed: u8,
    title: &str,
    username: &str,
    password: &str,
    uri: &str,
) -> VaultItem {
    let id = ItemId::new_v7(TEST_NOW_MS + u64::from(seed), [seed; 10]);
    let mut metadata = ItemMetadata::new(id, vault_id, ItemType::Login, title, TEST_NOW_MS);
    metadata.subtitle = Some(username.to_owned());
    metadata.uris = vec![LoginUri::new(uri, None)];

    let login = LoginItem {
        username: Some(username.to_owned()),
        password: Some(secret_string(password.to_owned())),
        uris: vec![LoginUri::new(uri, None)],
        ..LoginItem::default()
    };

    let payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
    VaultItem::new(metadata, payload).expect("valid login item")
}

fn test_seat_options(tmp: &TempDir, name: &str) -> SeatOptions {
    SeatOptions {
        data_dir: Some(tmp.path().join(name)),
        keystore: SeatKeystoreMode::InMemory,
        placement: AgentPlacement::OnDevice,
        mailbox: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grant_read_scoped_items_reject_out_of_scope_propose_audit_and_revoke() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let vault_id = vault.vault_id();

    let in_scope = make_login_item(
        vault_id,
        1,
        "Staging API",
        "deploy-bot",
        SECRET_PW_IN_SCOPE,
        "https://staging.example.com",
    );
    let out_of_scope = make_login_item(
        vault_id,
        2,
        "Root Bank Account",
        "owner@example.com",
        SECRET_PW_OUT_SCOPE,
        "https://bank.example.com",
    );

    vault
        .put_item(&in_scope, TEST_NOW_MS)
        .await
        .expect("put in_scope item");
    vault
        .put_item(&out_of_scope, TEST_NOW_MS + 1)
        .await
        .expect("put out_of_scope item");

    let manager = ArxiphAgentManager::new(&vault);
    let runtime = ArxiphAgentRuntime::create(test_seat_options(&tmp, "seat-rw"))
        .await
        .expect("create runtime");
    let seat_pk = runtime.public_key().expect("seat pk");

    let invite = manager
        .grant_seat_for_key(
            GrantSeatRequest {
                label: "Local Dev Helper".to_owned(),
                scope: ArxiphSeatScope {
                    item_ids: vec![in_scope.metadata.id],
                    allow_proposals: true,
                    include_attachments: false,
                },
                expires_in_secs: 3_600,
                placement: AgentPlacement::OnDevice,
                model_disclosure: AgentModelDisclosure::Local,
                provider_display_name: None,
                access_mode: SeatAccessMode::UseOnly,
                cloud_warning_acknowledged: false,
                max_reads_per_minute: Some(60),
                max_rows_per_read: Some(50),
            },
            &seat_pk,
        )
        .await
        .expect("grant seat");

    assert_eq!(invite.grant.status, "active");
    assert_eq!(invite.grant.access_mode, SeatAccessMode::UseOnly);
    assert!(!invite.grant.is_cloud_model);
    assert!(invite.cloud_warning.is_none());

    // Claim -> confirm -> welcome -> refresh (P1 local delivery).
    let claim = runtime
        .claim_with_safety_code(&invite.invite_url)
        .await
        .expect("claim");
    assert_eq!(
        claim.app_id, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
        "granted agent seat invite must carry Arxiph's real Private Base app_id"
    );
    manager
        .confirm_seat(&invite.grant.grant_id)
        .await
        .expect("confirm");
    assert!(
        runtime.accept_welcome().await.expect("accept welcome"),
        "welcome must activate seat"
    );
    let refresh = runtime.refresh_from(&vault).expect("refresh seat");
    assert!(refresh.scopes_refreshed >= 1);
    assert!(refresh.rows >= 1);

    // BP-49 MCP seam check: handler advertises `privatebase-seat` and all 9 tools.
    let handler = runtime.mcp_handler();
    let server_info = handler.get_info();
    assert_eq!(server_info.server_info.name, MCP_SERVER_NAME);
    assert!(server_info.capabilities.tools.is_some());
    assert!(server_info.capabilities.resources.is_none());
    assert!(server_info.capabilities.prompts.is_none());
    let tool_names: Vec<String> = SeatToolRouter::visible_tools(CAP_READ | CAP_PROPOSE)
        .into_iter()
        .map(|t| t.name.into_owned())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            TOOL_SEAT_STATUS,
            TOOL_LIST_TABLES,
            TOOL_LIST_FILES,
            TOOL_READ_ROWS,
            TOOL_QUERY,
            TOOL_READ_FILE,
            TOOL_PROPOSE,
            TOOL_PROPOSAL_STATUS,
            TOOL_WITHDRAW_PROPOSAL,
        ]
    );

    // Seat reads `vault_items` via MCP router (which also records a signed read receipt).
    let mut read_args = Map::new();
    read_args.insert("table".to_owned(), json!("vault_items"));
    let dispatched =
        SeatToolRouter::dispatch(runtime.seat_runtime(), TOOL_READ_ROWS, Some(read_args))
            .await
            .expect("dispatch read_rows");
    assert_ne!(dispatched.is_error, Some(true));

    // Direct SeatBackend read proves ONLY in_scope item is visible and secrets are withheld.
    let read_out = SeatBackend::read_rows(
        runtime.seat_runtime(),
        ReadRowsInput {
            table: "vault_items".to_owned(),
            pk: None,
            cursor: None,
            limit: Some(50),
        },
    )
    .await
    .expect("read in-scope vault_items");
    assert_eq!(read_out.rows.len(), 1);
    assert_eq!(
        read_out.rows[0].values.get("id"),
        Some(&json!(in_scope.metadata.id.to_string()))
    );
    assert_eq!(
        read_out.rows[0].values.get("title"),
        Some(&json!("Staging API"))
    );
    // Secret columns must never be present in the seat's read-only copy.
    for secret_col in [
        "password_secret",
        "payload_secret",
        "totp_secret",
        "notes_secret",
        "wrapped_item_key",
    ] {
        assert!(
            !read_out.rows[0].values.contains_key(secret_col),
            "secret column {secret_col} must be withheld"
        );
    }

    // Out-of-scope tables MUST fail with Private Base agent-seat error E8507.
    for forbidden in ["vault_meta", "send_payloads", "folders", "activity_events"] {
        let err = SeatBackend::read_rows(
            runtime.seat_runtime(),
            ReadRowsInput {
                table: forbidden.to_owned(),
                pk: None,
                cursor: None,
                limit: Some(10),
            },
        )
        .await
        .expect_err("out-of-scope table read must fail");
        assert_eq!(
            err.error_code, 8507,
            "expected E8507 OutOfScope for {forbidden}, got {err:?}"
        );
    }

    // Seat proposes an update to the in-scope item title using the row's base clock.
    let title_base = read_out.rows[0].base.columns.get("title").cloned();
    let proposed = SeatBackend::propose(
        runtime.seat_runtime(),
        ProposeInput {
            summary: "Rename staging API item".to_owned(),
            ops: vec![ProposeOpInput::Set {
                table: "vault_items".to_owned(),
                pk: json!(in_scope.metadata.id.to_string()),
                column: "title".to_owned(),
                value: json!("Staging API v2"),
                base: title_base,
            }],
        },
    )
    .await
    .expect("seat propose");

    // Flush read receipts + deliver proposal and receipts to the vault.
    runtime.flush_receipts().expect("flush receipts");
    let delivered = runtime.deliver_to(&vault).expect("deliver to vault");
    assert!(delivered >= 1);

    // Owner sees proposal and merges it.
    let proposals = manager.list_proposals().expect("list proposals");
    assert_eq!(proposals.len(), 1);
    assert_eq!(hex::encode(proposals[0].proposal_id), proposed.proposal_id);
    assert_eq!(proposals[0].state, ProposalState::Open);

    // Owner prompt metadata (menu bar / tray): the targeted item and column names only; the
    // proposed new title is a row value of an update and must not be carried.
    let prompts = manager.open_proposal_prompts().expect("proposal prompts");
    assert_eq!(prompts.len(), 1);
    assert_eq!(hex::encode(prompts[0].proposal_id), proposed.proposal_id);
    assert!(!prompts[0].creates_item);
    assert_eq!(prompts[0].item_ids, vec![in_scope.metadata.id.to_string()]);
    assert_eq!(prompts[0].field_names, vec!["title".to_owned()]);
    assert_eq!(prompts[0].proposed_title, None);
    assert!(!format!("{prompts:?}").contains("Staging API v2"));

    manager
        .merge_proposal(&proposed.proposal_id)
        .await
        .expect("merge proposal");

    let updated = runtime
        .sync_status_from(&vault)
        .expect("sync proposal status");
    assert_eq!(updated, 1);

    // Seat proposes a second update and owner rejects it cleanly.
    let rejected_prop = SeatBackend::propose(
        runtime.seat_runtime(),
        ProposeInput {
            summary: "Unwanted title change".to_owned(),
            ops: vec![ProposeOpInput::Set {
                table: "vault_items".to_owned(),
                pk: json!(in_scope.metadata.id.to_string()),
                column: "title".to_owned(),
                value: json!("Should Not Apply"),
                base: None,
            }],
        },
    )
    .await
    .expect("seat second propose");
    assert_eq!(runtime.deliver_to(&vault).expect("deliver second"), 1);
    manager
        .reject_proposal(&rejected_prop.proposal_id, Some("unneeded edit"))
        .await
        .expect("reject proposal");
    assert_eq!(
        runtime
            .sync_status_from(&vault)
            .expect("sync rejected status"),
        1
    );

    // List seats shows the active grant.
    let listed = manager.list_seats().expect("list seats");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].grant_id, invite.grant.grant_id);
    assert_eq!(listed[0].label, "Local Dev Helper");
    assert_eq!(listed[0].status, "active");
    assert_eq!(listed[0].access_mode, SeatAccessMode::UseOnly);

    // Revoke seat and verify status transitions to revoked.
    manager
        .revoke_seat(&invite.grant.grant_id, true)
        .await
        .expect("revoke seat");
    let after_revoke = manager.list_seats().expect("list seats after revoke");
    assert_eq!(after_revoke[0].status, "revoked");

    // Audit trail reflects grant, read, merge, reject, and revoke with ZERO leaked secrets.
    let audit = manager.audit_trail(50).expect("audit trail");
    assert!(!audit.is_empty(), "audit trail must contain seat activity");
    let actions: Vec<&str> = audit.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"grant"), "missing grant in {actions:?}");
    assert!(actions.contains(&"read"), "missing read in {actions:?}");
    assert!(actions.contains(&"merge"), "missing merge in {actions:?}");
    assert!(actions.contains(&"reject"), "missing reject in {actions:?}");
    assert!(actions.contains(&"revoke"), "missing revoke in {actions:?}");

    let rendered_audit = format!("{audit:?}");
    assert!(!rendered_audit.contains(SECRET_PW_IN_SCOPE));
    assert!(!rendered_audit.contains(SECRET_PW_OUT_SCOPE));
    assert!(!rendered_audit.contains(&invite.invite_url));

    runtime.close().await;
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_only_seat_rejects_proposals_with_e8506() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let item = make_login_item(
        vault.vault_id(),
        9,
        "Docs Token",
        "reader",
        "READ_ONLY_SECRET_7733",
        "https://docs.example.com",
    );
    vault.put_item(&item, TEST_NOW_MS).await.expect("put item");

    let manager = ArxiphAgentManager::new(&vault);
    let runtime = ArxiphAgentRuntime::create(test_seat_options(&tmp, "seat-ro"))
        .await
        .expect("create runtime");
    let seat_pk = runtime.public_key().expect("seat pk");

    let invite = manager
        .grant_seat_for_key(
            GrantSeatRequest {
                label: "Read Only Reader".to_owned(),
                scope: ArxiphSeatScope {
                    item_ids: vec![item.metadata.id],
                    allow_proposals: false,
                    include_attachments: false,
                },
                expires_in_secs: 3_600,
                placement: AgentPlacement::OnDevice,
                model_disclosure: AgentModelDisclosure::Local,
                provider_display_name: None,
                access_mode: SeatAccessMode::default(),
                cloud_warning_acknowledged: false,
                max_reads_per_minute: None,
                max_rows_per_read: None,
            },
            &seat_pk,
        )
        .await
        .expect("grant read-only seat");

    runtime.claim(&invite.invite_url).await.expect("claim");
    manager
        .confirm_seat(&invite.grant.grant_id)
        .await
        .expect("confirm");
    assert!(runtime.accept_welcome().await.expect("welcome"));

    // Read-only MCP tool visibility excludes proposal tools.
    let ro_tools: Vec<String> = SeatToolRouter::visible_tools(CAP_READ)
        .into_iter()
        .map(|t| t.name.into_owned())
        .collect();
    assert!(!ro_tools.contains(&TOOL_PROPOSE.to_owned()));

    // Dispatching `propose` fails with E8506 (capability missing).
    let denied = SeatToolRouter::dispatch(runtime.seat_runtime(), TOOL_PROPOSE, Some(Map::new()))
        .await
        .expect("dispatch returns structured tool error");
    assert_eq!(denied.is_error, Some(true));
    let body = denied.structured_content.expect("structured error");
    assert_eq!(body["code"], "E8506");

    runtime.close().await;
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_disclosure_required_before_granting_remote_or_hosted_seats() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let item = make_login_item(
        vault.vault_id(),
        12,
        "Cloud Item",
        "cloud-user",
        "CLOUD_SECRET_1122",
        "https://cloud.example.com",
    );
    vault.put_item(&item, TEST_NOW_MS).await.expect("put item");

    let manager = ArxiphAgentManager::new(&vault);
    let remote = remote_model_disclosure("Anthropic");

    let warning = cloud_model_warning(&AgentPlacement::OnDevice, &remote, Some("Anthropic"))
        .expect("remote model warning");
    assert!(warning.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX));
    assert_eq!(
        cloud_model_warning_for_mode(
            SeatAccessMode::UseOnly,
            &AgentPlacement::OnDevice,
            &remote,
            Some("Anthropic")
        ),
        None,
        "UseOnly seats do not emit cloud disclosure warning"
    );

    // Default UseOnly + Remote Cloud grant succeeds WITHOUT cloud_warning_acknowledged.
    let use_only_cloud = manager
        .grant_seat(GrantSeatRequest {
            label: "Claude Use-Only Agent".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![item.metadata.id],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: remote,
            provider_display_name: Some("Anthropic".to_owned()),
            access_mode: SeatAccessMode::default(),
            cloud_warning_acknowledged: false,
            max_reads_per_minute: None,
            max_rows_per_read: None,
        })
        .await
        .expect("default UseOnly cloud seat must succeed without cloud ack");
    assert_eq!(use_only_cloud.grant.access_mode, SeatAccessMode::UseOnly);
    assert!(use_only_cloud.grant.is_cloud_model);
    assert!(use_only_cloud.cloud_warning.is_none());

    // Unacknowledged Reveal + remote model grant MUST be rejected.
    let err = manager
        .grant_seat(GrantSeatRequest {
            label: "Claude Agent".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![item.metadata.id],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: remote,
            provider_display_name: Some("Anthropic".to_owned()),
            access_mode: SeatAccessMode::Reveal,
            cloud_warning_acknowledged: false,
            max_reads_per_minute: None,
            max_rows_per_read: None,
        })
        .await
        .expect_err("unacknowledged cloud reveal model must fail");
    assert!(matches!(err, AgentError::CloudDisclosureNotAcknowledged));

    // Unacknowledged Reveal + hosted placement MUST also fail with CloudDisclosureNotAcknowledged.
    let hosted_err = manager
        .grant_seat(GrantSeatRequest {
            label: "Hosted Runner".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![item.metadata.id],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: hosted_placement("Cloud Runner"),
            model_disclosure: AgentModelDisclosure::Local,
            provider_display_name: Some("Cloud Runner".to_owned()),
            access_mode: SeatAccessMode::Reveal,
            cloud_warning_acknowledged: false,
            max_reads_per_minute: None,
            max_rows_per_read: None,
        })
        .await
        .expect_err("unacknowledged hosted reveal placement must fail");
    assert!(matches!(
        hosted_err,
        AgentError::CloudDisclosureNotAcknowledged
    ));

    // Once acknowledged, Reveal + OnDevice + Remote succeeds and carries the cloud warning + flag.
    let granted = manager
        .grant_seat(GrantSeatRequest {
            label: "Claude Agent".to_owned(),
            scope: ArxiphSeatScope {
                item_ids: vec![item.metadata.id],
                allow_proposals: false,
                include_attachments: false,
            },
            expires_in_secs: 3_600,
            placement: AgentPlacement::OnDevice,
            model_disclosure: remote,
            provider_display_name: Some("Anthropic".to_owned()),
            access_mode: SeatAccessMode::Reveal,
            cloud_warning_acknowledged: true,
            max_reads_per_minute: None,
            max_rows_per_read: None,
        })
        .await
        .expect("acknowledged cloud reveal model should succeed");
    assert_eq!(granted.grant.access_mode, SeatAccessMode::Reveal);
    assert!(granted.grant.is_cloud_model);
    assert!(
        granted
            .cloud_warning
            .as_deref()
            .is_some_and(|w| w.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX))
    );

    // Persisted access modes round-trip through list_seats().
    let listed = manager.list_seats().expect("list seats");
    assert_eq!(
        listed
            .iter()
            .find(|s| s.grant_id == use_only_cloud.grant.grant_id)
            .map(|s| s.access_mode),
        Some(SeatAccessMode::UseOnly)
    );
    assert_eq!(
        listed
            .iter()
            .find(|s| s.grant_id == granted.grant.grant_id)
            .map(|s| s.access_mode),
        Some(SeatAccessMode::Reveal)
    );

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_vault_refuses_seat_management_with_e7200() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_test_vault(&tmp).await;
    let pw = secret_string("correct-horse-battery-staple-2026".to_owned());
    vault
        .privatebase()
        .configure_master_password("correct-horse-battery-staple-2026")
        .expect("configure password");
    vault.lock().expect("lock vault");

    let manager = ArxiphAgentManager::new(&vault);
    assert_eq!(
        manager.list_seats().expect_err("locked list").error_code(),
        Some(7200)
    );
    assert_eq!(
        manager
            .list_proposals()
            .expect_err("locked proposals")
            .error_code(),
        Some(7200)
    );
    assert_eq!(
        manager
            .audit_trail(10)
            .expect_err("locked audit")
            .error_code(),
        Some(7200)
    );
    assert_eq!(
        manager
            .revoke_seat("00112233445566778899aabbccddeeff", true)
            .await
            .expect_err("locked revoke")
            .error_code(),
        Some(7200)
    );

    vault.unlock_with_password(&pw).expect("unlock");
    vault.close().await;
}
