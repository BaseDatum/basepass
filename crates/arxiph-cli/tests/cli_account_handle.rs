// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for `arx account` and `arx handle` (lane H-07, contract §14).
//!
//! All tests use `privatebase::QuickstartKeystore::InMemoryTest` or `ARXIPH_KEYSTORE=memory`
//! and never touch the host OS keychain.

use std::process::{Command as ProcessCommand, Stdio};

use arxiph_cli::commands::account::{AccountArgs, AccountCommand, execute_account};
use arxiph_cli::commands::handle::{HandleArgs, HandleCommand, execute_handle};
use arxiph_cli::{Cli, CliExitCode, Command};
use arxiph_core::handles::{MSG_AGENT_ADDRESS_NOT_CLAIMABLE, MSG_AGENT_SUFFIX_RESERVED};
use arxiph_core::project::{DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY};
use arxiph_store::contacts::{ContactsAuth, ContactsSetup, configure_contacts};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile};
use clap::{CommandFactory as _, Parser as _};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_798_588_800_000;

async fn open_ephemeral_vault() -> (TempDir, ArxiphVault) {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("personal.db");
    let pb_opts = privatebase::Options::new()
        .keystore(privatebase::QuickstartKeystore::InMemoryTest)
        .lan_discovery(false)
        .network_enabled(false)
        .ephemeral(true);
    let vault = ArxiphVault::open(
        &db_path,
        VaultOpenOptions::new("personal")
            .allow_unprotected_for_tests()
            .with_profile(VaultProfile::Desktop)
            .with_privatebase_options(pb_opts),
    )
    .await
    .expect("open ephemeral vault");
    configure_contacts(
        &vault,
        ContactsSetup {
            app_id_hex: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
            publishable_key: DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY.to_owned(),
            handles_base_url: None,
            auth: ContactsAuth::None,
        },
    )
    .expect("configure offline contacts");
    (dir, vault)
}

#[test]
fn parser_accepts_account_and_handle_subcommands() {
    Cli::command().debug_assert();

    let cases: &[&[&str]] = &[
        &["arx", "account", "status"],
        &[
            "arx",
            "account",
            "status",
            "--json",
            "--vault",
            "/tmp/personal.db",
        ],
        &["arx", "account", "signin", "--email", "alice@example.com"],
        &[
            "arx",
            "account",
            "signin",
            "--email",
            "alice@example.com",
            "--otp-id",
            "otp_12345",
            "--code",
            "654321",
            "--json",
        ],
        &["arx", "account", "signout"],
        &["arx", "account", "signout", "--json"],
        &["arx", "handle", "status"],
        &["arx", "handle", "status", "--json"],
        &["arx", "handle", "check", "@sky"],
        &["arx", "handle", "check", "sky", "--json"],
        &["arx", "handle", "claim", "@sky"],
        &["arx", "handle", "claim", "sky", "--json"],
        &["arx", "handle", "change", "@newsky", "--yes"],
        &["arx", "handle", "change", "newsky", "--yes", "--json"],
        &["arx", "handle", "release", "--yes"],
        &["arx", "handle", "release", "--yes", "--json"],
        &["arx", "handle", "link"],
        &["arx", "handle", "link", "--reset", "--json"],
        &["arx", "handle", "link", "--delete", "--json"],
        &["arx", "handle", "reset-identity", "--yes"],
        &["arx", "handle", "reset-identity", "--yes", "--json"],
    ];

    for argv in cases {
        Cli::try_parse_from(*argv).unwrap_or_else(|err| panic!("failed to parse {argv:?}: {err}"));
    }

    let account_parsed =
        Cli::try_parse_from(["arx", "account", "status", "--json"]).expect("parse account status");
    assert!(matches!(
        account_parsed.command,
        Some(Command::Account(AccountArgs {
            command: AccountCommand::Status { json: true, .. }
        }))
    ));

    let handle_parsed = Cli::try_parse_from(["arx", "handle", "reset-identity", "--yes"])
        .expect("parse handle reset-identity");
    assert!(matches!(
        handle_parsed.command,
        Some(Command::Handle(HandleArgs {
            command: HandleCommand::ResetIdentity { yes: true, .. }
        }))
    ));

    // Debug impls redact email, otp_id, code, and handle.
    let signin_dbg = format!(
        "{:?}",
        AccountCommand::Signin {
            email: "alice@example.com".to_owned(),
            otp_id: Some("otp_secret_99".to_owned()),
            code: Some("987654".to_owned()),
            vault: None,
            json: false,
        }
    );
    assert!(!signin_dbg.contains("alice@example.com"));
    assert!(!signin_dbg.contains("otp_secret_99"));
    assert!(!signin_dbg.contains("987654"));
    assert!(signin_dbg.contains("[REDACTED]"));

    let claim_dbg = format!(
        "{:?}",
        HandleCommand::Claim {
            handle: "secret_handle".to_owned(),
            vault: None,
            json: false,
        }
    );
    assert!(!claim_dbg.contains("secret_handle"));
    assert!(claim_dbg.contains("[REDACTED]"));
}

#[test]
fn handle_link_reset_and_delete_conflict() {
    let err = Cli::try_parse_from(["arx", "handle", "link", "--reset", "--delete"])
        .expect_err("--reset and --delete must conflict");
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

    let rev = Cli::try_parse_from(["arx", "handle", "link", "--delete", "--reset"])
        .expect_err("--delete and --reset must conflict");
    assert_eq!(rev.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handle_status_signed_out_json() {
    let (_dir, vault) = open_ephemeral_vault().await;

    let out = execute_handle(
        &vault,
        HandleCommand::Status {
            vault: None,
            json: true,
        },
        TEST_NOW_MS,
    )
    .await
    .expect("handle status --json");

    let doc: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("parse handle status JSON");
    assert!(doc["my_handle"].is_null());
    assert!(doc["handle"].is_null());
    assert!(doc["published"].is_null());
    assert!(doc["agent_address"].is_null());
    assert!(doc["directory"].is_object());
    assert!(doc["directory"]["alarm"].is_null());
    assert_eq!(doc["directory"]["lookups_left"], 0);
    assert!(doc["directory"]["last_check_unix_secs"].is_null());

    let text_out = execute_handle(
        &vault,
        HandleCommand::Status {
            vault: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect("handle status text");
    assert!(text_out.stdout.contains("Your handle"));
    // Never checked: no fake "OK" directory and no zero quota that is really unknown.
    assert!(text_out.stdout.contains("Not checked yet"));
    assert!(text_out.stdout.contains("Not loaded yet"));
    assert!(!text_out.stdout.contains("Lookups left"));

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handle_claim_agent_suffix_exits_usage() {
    let (_dir, vault) = open_ephemeral_vault().await;

    let err = execute_handle(
        &vault,
        HandleCommand::Claim {
            handle: "sky_agent".to_owned(),
            vault: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect_err("_agent suffix must fail before network");
    assert_eq!(err.exit_code, CliExitCode::UsageOrValidation);
    assert_eq!(err.message, MSG_AGENT_SUFFIX_RESERVED);
    assert!(!err.message.contains("sky_agent"));

    let addr_err = execute_handle(
        &vault,
        HandleCommand::Claim {
            handle: "@sky-agent".to_owned(),
            vault: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect_err("-agent address must fail before network");
    assert_eq!(addr_err.exit_code, CliExitCode::UsageOrValidation);
    assert_eq!(addr_err.message, MSG_AGENT_ADDRESS_NOT_CLAIMABLE);
    assert!(!addr_err.message.contains("sky-agent"));

    let change_err = execute_handle(
        &vault,
        HandleCommand::Change {
            handle: "bob_agent".to_owned(),
            yes: true,
            vault: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect_err("change to _agent must fail before network");
    assert_eq!(change_err.exit_code, CliExitCode::UsageOrValidation);

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_signin_requires_email() {
    let parse_err = Cli::try_parse_from(["arx", "account", "signin"])
        .expect_err("arx account signin must require --email");
    assert_eq!(
        parse_err.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );

    let (_dir, vault) = open_ephemeral_vault().await;

    for bad_email in ["", "   ", "not-an-email"] {
        let err = execute_account(
            &vault,
            AccountCommand::Signin {
                email: bad_email.to_owned(),
                otp_id: None,
                code: None,
                vault: None,
                json: false,
            },
        )
        .await
        .expect_err("invalid email must be rejected");
        assert_eq!(err.exit_code, CliExitCode::UsageOrValidation);
    }

    let missing_otp = execute_account(
        &vault,
        AccountCommand::Signin {
            email: "alice@example.com".to_owned(),
            otp_id: None,
            code: Some("123456".to_owned()),
            vault: None,
            json: false,
        },
    )
    .await
    .expect_err("--code without --otp-id must fail");
    assert_eq!(missing_otp.exit_code, CliExitCode::UsageOrValidation);

    let missing_code = execute_account(
        &vault,
        AccountCommand::Signin {
            email: "alice@example.com".to_owned(),
            otp_id: Some("otp_1".to_owned()),
            code: None,
            vault: None,
            json: false,
        },
    )
    .await
    .expect_err("--otp-id without --code must fail");
    assert_eq!(missing_code.exit_code, CliExitCode::UsageOrValidation);

    vault.close().await;
}

#[test]
fn account_status_subprocess_uses_memory_keystore() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("account-subproc.db");
    let arx_bin = env!("CARGO_BIN_EXE_arx");

    let output = ProcessCommand::new(arx_bin)
        .args(["account", "status", "--json", "--vault"])
        .arg(&db_path)
        .env("ARXIPH_KEYSTORE", "memory")
        .env_remove("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .env_remove("CX_SESSION")
        .env("ARXIPH_MASTER_PASSWORD", "Subproc-Account-Pass!2026")
        .env("ARXIPH_NON_INTERACTIVE", "1")
        .env("ARXIPH_PRIVATEBASE_RELAY_URL", "off")
        .env("PRIVATEBASE_AUTH_BASE_URL", "http://127.0.0.1:1")
        .env("PRIVATEBASE_HANDLES_URL", "http://127.0.0.1:1")
        .stdin(Stdio::null())
        .output()
        .expect("spawn arx account status");

    assert!(
        output.status.success(),
        "arx account status failed (code={:?}): stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("parse account status JSON");
    assert_eq!(doc["configured"], true);
    assert_eq!(doc["signed_in"], false);
    assert_eq!(doc["methods"]["email_code"], true);
    assert_eq!(doc["passkey_authenticator"], false);
}
