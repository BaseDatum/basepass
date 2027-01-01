// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for `arx contacts` and `arx share` (Lane H-08, §11.6, §14).
//!
//! All tests use in-memory keystores (`QuickstartKeystore::InMemoryTest`) and ephemeral temp
//! vaults — never touching the OS keychain (§0 rule 9).

use arxiph_cli::commands::contacts::{ContactsCommand, execute_contacts};
use arxiph_cli::commands::share::{ShareArgs, execute_share};
use arxiph_cli::commands::shared::CliVaultRole;
use arxiph_cli::{Cli, CliExitCode, Command};
use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_core::project::{DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY};
use arxiph_crypto::secret::secret_string;
use arxiph_store::contacts::{ContactsAuth, ContactsSetup, configure_contacts};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore as _};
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
    .expect("configure signed-out contacts");
    (dir, vault)
}

#[test]
fn parser_accepts_contacts_and_share() {
    Cli::command().debug_assert();

    let contact_cases: &[&[&str]] = &[
        &["arx", "contacts", "list", "--json"],
        &["arx", "contact", "list"],
        &[
            "arx",
            "contacts",
            "add",
            "@alice",
            "--intro",
            "Hello",
            "--yes",
            "--json",
        ],
        &["arx", "contacts", "requests", "--json"],
        &["arx", "contacts", "accept", "@alice"],
        &["arx", "contacts", "decline", "@alice"],
        &["arx", "contacts", "block", "@alice"],
        &["arx", "contacts", "unblock", "@alice"],
        &["arx", "contacts", "remove", "@alice", "--yes"],
        &["arx", "contacts", "rename", "@alice", "Alice"],
        &["arx", "contacts", "rename", "@alice"],
        &["arx", "contacts", "code", "@alice", "--json"],
        &["arx", "contacts", "verify", "@alice", "--confirm"],
        &[
            "arx",
            "contacts",
            "verify",
            "@alice",
            "--qr",
            "privatebase-contact-verify:v1:abc",
        ],
        &["arx", "contacts", "ack-key", "@alice"],
        &["arx", "contacts", "inbox", "--json"],
        &[
            "arx",
            "contacts",
            "save",
            "env-1",
            "--password-stdin",
            "--grant-agent",
            "--json",
        ],
        &["arx", "contacts", "dismiss", "env-1"],
    ];

    for argv in contact_cases {
        let parsed = Cli::try_parse_from(*argv)
            .unwrap_or_else(|err| panic!("failed to parse {argv:?}: {err}"));
        assert!(
            matches!(parsed.command, Some(Command::Contacts(_))),
            "expected Command::Contacts for {argv:?}"
        );
    }

    let share_cases: &[&[&str]] = &[
        &[
            "arx",
            "share",
            "--to",
            "@alice",
            "--item",
            "GitHub",
            "--message",
            "Staging login",
        ],
        &[
            "arx",
            "share",
            "--to",
            "@alice",
            "--shared-vault",
            "share-1",
            "--role",
            "viewer",
            "--json",
        ],
        &[
            "arx",
            "share",
            "--to",
            "@alice-agent",
            "--request-title",
            "API Token",
            "--field",
            "Service",
            "--field",
            "Token:secret",
        ],
    ];

    for argv in share_cases {
        let parsed = Cli::try_parse_from(*argv)
            .unwrap_or_else(|err| panic!("failed to parse {argv:?}: {err}"));
        assert!(
            matches!(parsed.command, Some(Command::Share(_))),
            "expected Command::Share for {argv:?}"
        );
    }
}

#[test]
fn share_requires_exactly_one_subject() {
    let invalid_cases: &[&[&str]] = &[
        // Missing subject.
        &["arx", "share", "--to", "@alice"],
        // Two subjects.
        &[
            "arx",
            "share",
            "--to",
            "@alice",
            "--item",
            "GitHub",
            "--shared-vault",
            "share-1",
        ],
        &[
            "arx",
            "share",
            "--to",
            "@alice",
            "--item",
            "GitHub",
            "--request-title",
            "API Key",
        ],
        &[
            "arx",
            "share",
            "--to",
            "@alice",
            "--shared-vault",
            "share-1",
            "--request-title",
            "API Key",
        ],
        // Three subjects.
        &[
            "arx",
            "share",
            "--to",
            "@alice",
            "--item",
            "GitHub",
            "--shared-vault",
            "share-1",
            "--request-title",
            "API Key",
        ],
    ];

    for argv in invalid_cases {
        assert!(
            Cli::try_parse_from(*argv).is_err(),
            "expected subject ArgGroup rejection for {argv:?}"
        );
    }

    for valid in [
        &["arx", "share", "--to", "@alice", "--item", "GitHub"][..],
        &["arx", "share", "--to", "@alice", "--shared-vault", "share-1"][..],
        &[
            "arx",
            "share",
            "--to",
            "@alice",
            "--request-title",
            "API Key",
        ][..],
    ] {
        Cli::try_parse_from(valid).unwrap_or_else(|err| panic!("expected valid {valid:?}: {err}"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contacts_list_empty_json() {
    let (_dir, vault) = open_ephemeral_vault().await;
    let out = execute_contacts(
        &vault,
        ContactsCommand::List {
            vault: None,
            json: true,
        },
        TEST_NOW_MS,
    )
    .await
    .expect("contacts list --json");
    let parsed: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("valid JSON output from contacts list");
    assert_eq!(parsed, serde_json::json!([]));
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contacts_verify_requires_qr_or_confirm() {
    let (_dir, vault) = open_ephemeral_vault().await;
    let err = execute_contacts(
        &vault,
        ContactsCommand::Verify {
            contact: "@alice".to_owned(),
            qr: None,
            confirm: false,
            vault: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect_err("verify without --qr or --confirm must fail");
    assert_eq!(err.exit_code, CliExitCode::UsageOrValidation);
    assert!(
        !err.message.contains("alice"),
        "error message must not echo handle"
    );
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_to_unknown_handle_signed_out_exits_auth() {
    let (_dir, vault) = open_ephemeral_vault().await;

    let item_id = ItemId::new_v7(TEST_NOW_MS, [7; 10]);
    let item = VaultItem::new(
        ItemMetadata::new(
            item_id,
            vault.vault_id(),
            ItemType::Login,
            "Staging",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("ops@example.com".to_owned()),
            password: Some(secret_string("st4g1ng-pass!".to_owned())),
            ..LoginItem::default()
        }))),
    )
    .expect("build login item");
    vault
        .put_item(&item, TEST_NOW_MS)
        .await
        .expect("store login item");

    let err = execute_share(
        &vault,
        ShareArgs {
            to: "@unknown_person".to_owned(),
            item: Some(item_id.to_string()),
            vault_share: None,
            role: CliVaultRole::Editor,
            request_title: None,
            request_fields: Vec::new(),
            message: None,
            vault: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect_err("share to unknown handle while signed out must fail with auth exit code");
    assert_eq!(err.exit_code, CliExitCode::VaultLockedOrAuth);
    assert!(
        !err.message.contains("unknown_person"),
        "error message must not echo handle"
    );
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_shared_vault_to_agent_address_exits_usage() {
    let (_dir, vault) = open_ephemeral_vault().await;
    let err = execute_share(
        &vault,
        ShareArgs {
            to: "@sky-agent".to_owned(),
            item: None,
            vault_share: Some("share-vault-1".to_owned()),
            role: CliVaultRole::Editor,
            request_title: None,
            request_fields: Vec::new(),
            message: None,
            vault: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect_err("sharing a shared vault to an agent address must fail with usage exit code");
    assert_eq!(err.exit_code, CliExitCode::UsageOrValidation);
    assert!(
        err.message.contains("shared vaults"),
        "expected agent shared-vault refusal message, got: {}",
        err.message
    );
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contacts_inbox_empty_json() {
    let (_dir, vault) = open_ephemeral_vault().await;
    let out = execute_contacts(
        &vault,
        ContactsCommand::Inbox {
            vault: None,
            json: true,
        },
        TEST_NOW_MS,
    )
    .await
    .expect("contacts inbox --json");
    let parsed: serde_json::Value =
        serde_json::from_str(&out.stdout).expect("valid JSON output from contacts inbox");
    assert_eq!(parsed, serde_json::json!([]));
    vault.close().await;
}
