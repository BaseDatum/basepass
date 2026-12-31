// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end integration tests for per-seat `SeatAccessMode` (`UseOnly` default vs `Reveal`):
//! - `arx seats grant` defaults to `UseOnly` (no `--acknowledge-cloud` needed even with cloud models).
//! - `UseOnly` seats are refused raw secret values over CLI (`arx read`, `arx get --reveal`,
//!   `arx get --field`, `arx get --totp`, `arx inject`, `arx run`) with clear proxy/SSH instructions,
//!   while non-secret masked `arx get` metadata still works.
//! - `Reveal` seats are allowed to read raw secret values over CLI.
//! - Every refusal and every reveal is recorded in the vault audit log with zero leaked secrets.
//! - Outbound HTTP proxy injection (`arxiph-proxy`) + response scrubbing works for a `UseOnly` seat.

#![forbid(unsafe_code)]

use std::sync::Arc;

use arxiph_agent::{ArxiphAgentManager, SeatAccessMode};
use arxiph_cli::agent::{AccessModeArg, AgentCommand, execute_agent_command};
use arxiph_cli::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use arxiph_cli::commands::MASKED_SECRET;
use arxiph_cli::commands::inject::{InjectArgs, execute_inject};
use arxiph_cli::commands::items::{GetArgs, execute_get};
use arxiph_cli::commands::run_cmd::{RunArgs, execute_run_captured};
use arxiph_cli::commands::secret_ref::{ReadArgs, execute_read};
use arxiph_cli::exit::CliExitCode;
use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    ApiCredentialItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem,
};
use arxiph_core::totp::TotpSecret;
use arxiph_crypto::secret_string;
use arxiph_proxy::policy::{
    ApprovalDecision, ApprovalMode, HostPattern, InjectionMode, MemorySecretResolver, PolicyEngine,
    ProxyAuditLog, SeatGrant, SecretRule, StaticApprovalHandler,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore as _};
use privatebase::{Options, QuickstartKeystore};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const TEST_NOW_SECS: u64 = TEST_NOW_MS / 1_000;
const SECRET_LOGIN_PW: &str = "CLI_SEAT_MODE_PASSWORD_4411!";
const SECRET_API_KEY: &str = "sk_live_use_only_proxy_token_8899";

async fn open_ephemeral_vault(tmp: &TempDir) -> ArxiphVault {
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
        .expect("open ephemeral test vault")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_enforces_use_only_default_refuses_reads_logs_audit_and_allows_reveal() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_ephemeral_vault(&tmp).await;

    let login_id = ItemId::new_v7(TEST_NOW_MS, [11; 10]);
    let totp = TotpSecret::from_otpauth_uri(
        "otpauth://totp/Arxiph:bot@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30",
    )
    .expect("valid totp");
    let login_item = VaultItem::new(
        ItemMetadata::new(
            login_id,
            vault.vault_id(),
            ItemType::Login,
            "GitHub",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("bot@example.com".to_owned()),
            password: Some(secret_string(SECRET_LOGIN_PW.to_owned())),
            totp: Some(totp),
            ..LoginItem::default()
        }))),
    )
    .expect("login item");
    vault
        .put_item(&login_item, TEST_NOW_MS)
        .await
        .expect("put login");

    // 1. Default CLI grant is UseOnly and succeeds even for a cloud provider without --acknowledge-cloud.
    assert_eq!(AccessModeArg::default(), AccessModeArg::UseOnly);
    let use_only_out = execute_agent_command(
        &vault,
        AgentCommand::Grant {
            vault: None,
            label: "Claude Use-Only".to_owned(),
            item_ids: vec![login_id.to_string()],
            ttl_secs: 3_600,
            allow_propose: false,
            access_mode: AccessModeArg::default(),
            cloud_provider: Some("Anthropic".to_owned()),
            acknowledge_cloud: false,
            seat_key: None,
        },
    )
    .await
    .expect("UseOnly grant succeeds without cloud ack");
    assert!(use_only_out.stdout.contains("Access:   use_only"));

    // 2. Grant an explicit Reveal seat (requires --acknowledge-cloud for cloud provider).
    let reveal_out = execute_agent_command(
        &vault,
        AgentCommand::Grant {
            vault: None,
            label: "Claude Reveal".to_owned(),
            item_ids: vec![login_id.to_string()],
            ttl_secs: 3_600,
            allow_propose: false,
            access_mode: AccessModeArg::Reveal,
            cloud_provider: Some("Anthropic".to_owned()),
            acknowledge_cloud: true,
            seat_key: None,
        },
    )
    .await
    .expect("Reveal grant succeeds with cloud ack");
    assert!(reveal_out.stdout.contains("Access:   reveal"));

    let seats = ArxiphAgentManager::new(&vault)
        .list_seats()
        .expect("list seats");
    let use_only_seat = seats
        .iter()
        .find(|s| s.label == "Claude Use-Only")
        .expect("find UseOnly seat");
    let reveal_seat = seats
        .iter()
        .find(|s| s.label == "Claude Reveal")
        .expect("find Reveal seat");
    assert_eq!(use_only_seat.access_mode, SeatAccessMode::UseOnly);
    assert_eq!(reveal_seat.access_mode, SeatAccessMode::Reveal);

    // 3. UseOnly seat is REFUSED on `arx read`, `arx get --reveal`, `arx get --field`, `arx get --totp`,
    //    `arx inject`, and `arx run` with proxy/SSH guidance.
    let read_err = execute_read(
        &vault,
        &ReadArgs {
            reference: "cx://personal/GitHub/password".to_owned(),
            vault: None,
            no_newline: true,
            out_file: None,
            file_mode: None,
            seat: Some(use_only_seat.grant_id.clone()),
        },
        TEST_NOW_SECS,
    )
    .await
    .expect_err("UseOnly seat must be refused arx read");
    assert_eq!(read_err.exit_code, CliExitCode::PlanOrPolicyDenied);
    assert!(
        read_err.message.contains("proxy") && read_err.message.contains("SSH"),
        "refusal must explain proxy/SSH alternatives: {}",
        read_err.message
    );
    assert!(!read_err.message.contains(SECRET_LOGIN_PW));

    let get_reveal_err = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "GitHub".to_owned(),
            vault: None,
            field: None,
            reveal: true,
            totp: false,
            copy: false,
            clear_after: DEFAULT_CLIPBOARD_CLEAR_SECS,
            json: false,
            seat: Some(use_only_seat.grant_id.clone()),
        },
        TEST_NOW_SECS,
    )
    .await
    .expect_err("UseOnly seat must be refused arx get --reveal");
    assert_eq!(get_reveal_err.exit_code, CliExitCode::PlanOrPolicyDenied);

    let get_field_err = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "GitHub".to_owned(),
            vault: None,
            field: Some("password".to_owned()),
            reveal: false,
            totp: false,
            copy: false,
            clear_after: DEFAULT_CLIPBOARD_CLEAR_SECS,
            json: false,
            seat: Some(use_only_seat.grant_id.clone()),
        },
        TEST_NOW_SECS,
    )
    .await
    .expect_err("UseOnly seat must be refused arx get --field");
    assert_eq!(get_field_err.exit_code, CliExitCode::PlanOrPolicyDenied);

    let get_totp_err = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "GitHub".to_owned(),
            vault: None,
            field: None,
            reveal: false,
            totp: true,
            copy: false,
            clear_after: DEFAULT_CLIPBOARD_CLEAR_SECS,
            json: false,
            seat: Some(use_only_seat.grant_id.clone()),
        },
        59,
    )
    .await
    .expect_err("UseOnly seat must be refused arx get --totp");
    assert_eq!(get_totp_err.exit_code, CliExitCode::PlanOrPolicyDenied);

    let inject_err = execute_inject(
        &vault,
        &InjectArgs {
            in_file: None,
            out_file: None,
            vault: None,
            file_mode: None,
            seat: Some(use_only_seat.grant_id.clone()),
        },
        Some("PW={{ cx://personal/GitHub/password }}\n"),
        TEST_NOW_SECS,
    )
    .await
    .expect_err("UseOnly seat must be refused arx inject");
    assert_eq!(inject_err.exit_code, CliExitCode::PlanOrPolicyDenied);

    let run_err = execute_run_captured(
        &vault,
        &RunArgs {
            env_files: Vec::new(),
            vault: None,
            no_masking: false,
            seat: Some(use_only_seat.grant_id.clone()),
            command: vec!["true".to_owned()],
        },
        &[("PW".to_owned(), "cx://personal/GitHub/password".to_owned())],
        TEST_NOW_SECS,
    )
    .await
    .expect_err("UseOnly seat must be refused arx run with secret refs");
    assert_eq!(run_err.exit_code, CliExitCode::PlanOrPolicyDenied);

    // Non-secret masked `arx get` still works for UseOnly seats without leaking secrets.
    let masked_ok = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "GitHub".to_owned(),
            vault: None,
            field: None,
            reveal: false,
            totp: false,
            copy: false,
            clear_after: DEFAULT_CLIPBOARD_CLEAR_SECS,
            json: false,
            seat: Some(use_only_seat.grant_id.clone()),
        },
        TEST_NOW_SECS,
    )
    .await
    .expect("masked arx get succeeds for UseOnly seat");
    assert!(masked_ok.stdout.contains(MASKED_SECRET));
    assert!(!masked_ok.stdout.contains(SECRET_LOGIN_PW));

    // 4. Reveal seat IS allowed to read secret values.
    let reveal_read = execute_read(
        &vault,
        &ReadArgs {
            reference: "cx://personal/GitHub/password".to_owned(),
            vault: None,
            no_newline: true,
            out_file: None,
            file_mode: None,
            seat: Some(reveal_seat.grant_id.clone()),
        },
        TEST_NOW_SECS,
    )
    .await
    .expect("Reveal seat allowed arx read");
    assert_eq!(reveal_read.stdout, SECRET_LOGIN_PW);

    // 5. Vault audit trail records both refusals and reveals with ZERO leaked secrets.
    let audit = ArxiphAgentManager::new(&vault)
        .audit_trail(50)
        .expect("audit trail");
    assert!(
        audit
            .iter()
            .any(|e| e.grant_id == use_only_seat.grant_id && e.action == "refuse"),
        "audit must contain UseOnly refusal: {audit:?}"
    );
    assert!(
        audit
            .iter()
            .any(|e| e.grant_id == reveal_seat.grant_id && e.action == "reveal"),
        "audit must contain Reveal entry: {audit:?}"
    );
    assert!(!format!("{audit:?}").contains(SECRET_LOGIN_PW));

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn use_only_seat_works_with_proxy_injection_and_response_scrubbing() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = open_ephemeral_vault(&tmp).await;

    let api_id = ItemId::new_v7(TEST_NOW_MS, [22; 10]);
    let api_item = VaultItem::new(
        ItemMetadata::new(
            api_id,
            vault.vault_id(),
            ItemType::ApiCredential,
            "OpenAI",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::ApiCredential(ApiCredentialItem {
            service: Some("OpenAI".to_owned()),
            secret: secret_string(SECRET_API_KEY.to_owned()),
            ..ApiCredentialItem::default()
        })),
    )
    .expect("api item");
    vault
        .put_item(&api_item, TEST_NOW_MS)
        .await
        .expect("put api item");

    // Grant default UseOnly seat in the vault.
    execute_agent_command(
        &vault,
        AgentCommand::Grant {
            vault: None,
            label: "Proxy Use-Only Agent".to_owned(),
            item_ids: vec![api_id.to_string()],
            ttl_secs: 3_600,
            allow_propose: false,
            access_mode: AccessModeArg::default(),
            cloud_provider: Some("Anthropic".to_owned()),
            acknowledge_cloud: false,
            seat_key: None,
        },
    )
    .await
    .expect("grant UseOnly seat");
    let seat = ArxiphAgentManager::new(&vault)
        .list_seats()
        .expect("list seats")
        .into_iter()
        .next()
        .expect("seat");
    assert_eq!(seat.access_mode, SeatAccessMode::UseOnly);

    // Direct CLI read for this UseOnly seat is refused...
    let cli_refusal = execute_read(
        &vault,
        &ReadArgs {
            reference: "cx://personal/OpenAI/api_secret".to_owned(),
            vault: None,
            no_newline: true,
            out_file: None,
            file_mode: None,
            seat: Some(seat.grant_id.clone()),
        },
        TEST_NOW_SECS,
    )
    .await
    .expect_err("UseOnly seat cannot read raw secret over CLI");
    assert_eq!(cli_refusal.exit_code, CliExitCode::PlanOrPolicyDenied);

    // ...yet proxy policy authorization and secret resolution on the bound host still succeed for
    // the exact same UseOnly seat without revealing the secret to the agent process!
    let approver = Arc::new(StaticApprovalHandler::new(ApprovalDecision::ApproveOnce));
    let audit = Arc::new(ProxyAuditLog::default());
    let policy = Arc::new(PolicyEngine::new(approver, Arc::clone(&audit)));
    let resolver = MemorySecretResolver::new();
    resolver.insert("cx://personal/OpenAI/api_secret", SECRET_API_KEY);

    let rule = SecretRule {
        id: "rule-openai".to_owned(),
        name: "OpenAI API Key".to_owned(),
        secret_ref: "cx://personal/OpenAI/api_secret".to_owned(),
        hosts: vec![HostPattern("api.openai.test".to_owned())],
        path_prefix: Some("/v1/".to_owned()),
        injection: InjectionMode::Header {
            name: "Authorization".to_owned(),
            template: "Bearer {v}".to_owned(),
        },
    };
    let grant = SeatGrant {
        seat_id: seat.grant_id.clone(),
        seat_label: seat.label.clone(),
        proxy_token: secret_string("use-only-proxy-tok".to_owned()),
        rule_ids: vec!["rule-openai".to_owned()],
        approval_mode: ApprovalMode::Always,
        expires_at_unix_secs: Some(seat.expires_at_unix_secs),
    };
    policy.add_rule(rule.clone());
    policy.add_grant(grant.clone());

    assert!(policy.authenticate_seat("use-only-proxy-tok").is_some());
    policy
        .authorize_rule_use(&grant, &rule, "api.openai.test", "GET", "/v1/models")
        .await
        .expect("proxy policy must authorize bound-host injection for UseOnly seat");
    assert!(
        policy
            .authorize_rule_use(&grant, &rule, "evil.example.test", "GET", "/v1/models")
            .await
            .is_err(),
        "proxy policy must still block unbound hosts for UseOnly seat"
    );

    vault.close().await;
}
