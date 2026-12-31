// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for `arx env check`, `arx hook <shell|eval>`, `arx agent launch`, and the
//! `arx run` security caveat documentation.

use std::fs;

use arxiph_cli::commands::env_hook::{HookArgs, HookCommand, execute_env_check, run_hook_command};
use arxiph_cli::{Cli, Command, dispatch_cli};
use arxiph_core::item::{ApiCredentialItem, ItemContent, ItemMetadata, ItemPayload, VaultItem};
use arxiph_crypto::{ItemType, secret_string};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore as _};
use clap::{CommandFactory as _, Parser as _};

#[tokio::test]
async fn cx_env_check_resolves_references_and_never_prints_secret_values() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("work.db");
    let pb_opts = privatebase::Options::new()
        .keystore(privatebase::QuickstartKeystore::InMemoryTest)
        .lan_discovery(false)
        .network_enabled(false)
        .ephemeral(true);
    let vault = ArxiphVault::open(
        &db_path,
        VaultOpenOptions::new("work")
            .allow_unprotected_for_tests()
            .with_profile(VaultProfile::Desktop)
            .with_privatebase_options(pb_opts),
    )
    .await
    .expect("open test vault");

    let secret_value = "sk-live-DO-NOT-PRINT-IN-ENV-CHECK-777";
    let now_ms = 1_767_052_800_000_u64;
    let item_id = arxiph_core::ids::ItemId::new_v7(now_ms, [9; 10]);
    let meta = ItemMetadata::new(
        item_id,
        vault.vault_id(),
        ItemType::ApiCredential,
        "OpenAI",
        now_ms,
    );
    let api_item = ApiCredentialItem {
        secret: secret_string(secret_value.to_owned()),
        ..ApiCredentialItem::default()
    };
    let item = VaultItem::new(meta, ItemPayload::new(ItemContent::ApiCredential(api_item)))
        .expect("valid api item");
    vault.put_item(&item, now_ms).await.expect("put item");

    let env_path = tmp.path().join(".env");
    fs::write(
        &env_path,
        "OPENAI_API_KEY=cx://work/OpenAI/secret\nMISSING_KEY=cx://work/Nope/password\nDATABASE_URL=postgres://127.0.0.1:15432/app\n",
    )
    .expect("write .env");

    let table = execute_env_check(&vault, &env_path, None, false, 1_767_052_800)
        .await
        .expect("env check table");
    assert!(table.stdout.contains("OPENAI_API_KEY"));
    assert!(table.stdout.contains("DATABASE_URL"));
    assert!(table.stdout.contains("yes"));
    assert!(table.stdout.contains("no"));
    assert!(
        !table.stdout.contains(secret_value),
        "arx env check must NEVER print secret values"
    );

    let json_out = execute_env_check(&vault, &env_path, None, true, 1_767_052_800)
        .await
        .expect("env check json");
    assert!(
        !json_out.stdout.contains(secret_value),
        "arx env check --json must NEVER serialize secret values"
    );
    let parsed: serde_json::Value = serde_json::from_str(&json_out.stdout).expect("valid JSON");
    let arr = parsed.as_array().expect("JSON array");
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["resolves"], serde_json::Value::Bool(true));
    assert_eq!(arr[1]["resolves"], serde_json::Value::Bool(false));
    assert_eq!(
        arr[2]["kind"],
        serde_json::Value::String("local_endpoint".to_owned())
    );

    vault.close().await;
}

#[test]
fn cx_hook_supports_all_shells_and_eval_directory_scoping() {
    for shell_cmd in [
        HookCommand::Zsh,
        HookCommand::Bash,
        HookCommand::Fish,
        HookCommand::Powershell,
    ] {
        let out = run_hook_command(HookArgs { command: shell_cmd }).expect("hook init");
        assert!(out.stdout.contains("arx hook eval"));
    }

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join(".arxiph"),
        "seat = claude-code\nproxy = http://seat:tok@127.0.0.1:7461\nca = /tmp/ca.pem\n[endpoints]\nDATABASE_URL = postgres://127.0.0.1:15432/app\n",
    )
    .unwrap();

    let out = run_hook_command(HookArgs {
        command: HookCommand::Eval {
            shell: "zsh".to_owned(),
            dir: Some(proj),
        },
    })
    .expect("hook eval");
    assert!(out.stdout.contains("export ARXIPH_SEAT='claude-code'"));
    assert!(
        out.stdout
            .contains("export DATABASE_URL='postgres://127.0.0.1:15432/app'")
    );
    assert!(out.stdout.contains("export NODE_USE_ENV_PROXY='1'"));
}

#[tokio::test]
async fn cx_agent_launch_inherits_seat_proxy_ca_and_references_and_run_documents_caveat() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let manifest = tmp.path().join(".arxiph");
    let ca_pem = tmp.path().join("local-ca.pem");
    fs::write(
        &ca_pem,
        "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    fs::write(
        &manifest,
        "[env]\nOPENAI_API_KEY = cx://Work/OpenAI/api-key\n[endpoints]\nREDIS_URL = redis://127.0.0.1:16379\n",
    )
    .unwrap();

    let cli = Cli::try_parse_from([
        "arx",
        "agent",
        "launch",
        "claude-code",
        "--proxy",
        "http://seat:tok@127.0.0.1:7461",
        "--ca",
        ca_pem.to_str().unwrap(),
        "--manifest",
        manifest.to_str().unwrap(),
        "--",
        "sh",
        "-c",
        "printf '%s|%s|%s|%s|%s' \"$ARXIPH_SEAT\" \"$HTTPS_PROXY\" \"$NODE_USE_ENV_PROXY\" \"$OPENAI_API_KEY\" \"$REDIS_URL\"",
    ])
    .expect("parse arx agent launch");
    assert!(matches!(cli.command, Some(Command::Seats(_))));
    let out = dispatch_cli(cli).await.expect("run arx agent launch");
    assert_eq!(
        out.stdout,
        "claude-code|http://seat:tok@127.0.0.1:7461|1|cx://Work/OpenAI/api-key|redis://127.0.0.1:16379"
    );

    // Verify `arx run --help` explicitly documents the shell-capable agent caveat.
    let mut cmd = Cli::command();
    let run_sub = cmd.find_subcommand_mut("run").expect("run subcommand");
    let help = run_sub.render_long_help().to_string();
    assert!(
        help.contains("shell-capable") && help.contains("proxy"),
        "arx run help must document the shell-capable agent caveat: {help}"
    );
}
