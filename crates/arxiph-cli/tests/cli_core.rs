// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end integration tests for `arxiph-cli` (`arx` / `arxiph`, Seam W3-S2).
//!
//! Verifies:
//! 1. Clap CLI definition integrity (`Cli::command().debug_assert()`) and all frozen subcommands
//!    including `seats` / `agent` alias, hidden `__clipboard-clear`, and shell completions.
//! 2. Frozen exit code mapping (`CliExitCode::Success..=PlanOrPolicyDenied`, including `E6012` -> `6`).
//! 3. Concealed clipboard salted BLAKE3 digest verification (`clear_if_digest_matches` clears
//!    matching secrets and preserves user-overwritten clipboards without secrets on argv).
//! 4. Ephemeral `CX_SESSION` token lifecycle (no session file written to disk; expiry enforced).
//! 5. Vault CRUD via CLI handlers (`add`, `list` metadata-only, `get` masked vs `--reveal` vs
//!    `--field` vs `--totp`, `edit` preserving password history, folders, tags, search, JSON).
//! 6. `sends` create/list/revoke/cleanup and `E6012` (`StoreError::SendPlanRequired`) -> exit `6`.
//! 7. `requests` create (32 KiB inline attachment note), list, submissions masking vs `--reveal`,
//!    import as vault item, and revoke.
//! 8. `browser` `install` and `uninstall` roundtrip.
//! 9. `completions` generation for all 5 shells (`bash`, `zsh`, `fish`, `powershell`, `elvish`).

use std::sync::{Arc, Mutex};

use arxiph_cli::browser::{run_browser_install_with_options, run_browser_uninstall};
use arxiph_cli::clipboard::{
    CLIPBOARD_HASH_DOMAIN, ClipboardBackend, ClipboardError, DEFAULT_CLIPBOARD_CLEAR_SECS,
    clear_if_digest_matches, clipboard_digest, format_clear_payload, parse_clear_payload,
};
use arxiph_cli::commands::MASKED_SECRET;
use arxiph_cli::commands::completions::render_completions;
use arxiph_cli::commands::items::{
    AddArgs, EditArgs, GetArgs, ListArgs, execute_add, execute_edit, execute_get, execute_list,
};
use arxiph_cli::commands::requests::{RequestsCommand, execute_requests};
use arxiph_cli::commands::sends::{SendsCommand, execute_sends_with_service};
use arxiph_cli::session::{
    CX_SESSION_PREFIX, DEFAULT_SESSION_TTL_SECS, decode_cx_session_token_with_keystore,
    encode_cx_session_token_with_keystore,
};
use arxiph_cli::{Cli, CliError, CliExitCode, Command};
use arxiph_core::ids::{FolderId, ItemId};
use arxiph_core::item::{Folder, ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_core::totp::TotpSecret;
use arxiph_crypto::ItemType;
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_string};
use arxiph_store::requests::{
    MAX_REQUEST_SUBMISSION_BYTES, RequestService, SubmittedAnswer, SubmittedAnswerValue,
};
use arxiph_store::sends::{SendService, VdShareLinkBackend};
use arxiph_store::{ArxiphVault, StoreError, VaultOpenOptions, VaultProfile, VaultStore as _};
use clap::{CommandFactory as _, Parser as _};
use clap_complete::Shell;
use privatebase::{
    LinkAvailability, LinkOptions, LinkReach, LinkTarget, OpenLinkOptions, OpenedLink,
    RevokeLinkOptions, RevokeLinkReport, ShareLink,
};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const TEST_NOW_SECS: u64 = 1_767_052_800;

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
    (dir, vault)
}

#[test]
fn cli_definition_passes_clap_debug_assert_and_parses_all_subcommands() {
    Cli::command().debug_assert();

    let cases: &[&[&str]] = &[
        &["arx", "unlock", "--no-ipc", "--raw"],
        &["arx", "lock", "--no-ipc"],
        &["arx", "status", "--json"],
        &["arx", "list", "--type", "login", "--favorites", "--json"],
        &[
            "arx",
            "get",
            "GitHub",
            "--reveal",
            "--copy",
            "--clear-after",
            "15",
        ],
        &["arx", "get", "GitHub", "--totp"],
        &[
            "arx",
            "add",
            "--title",
            "GitHub",
            "--username",
            "alice",
            "--generate",
            "--tag",
            "dev",
        ],
        &[
            "arx",
            "edit",
            "GitHub",
            "--title",
            "GitHub Prod",
            "--favorite",
            "true",
        ],
        &[
            "arx",
            "sends",
            "create",
            "--name",
            "Quick Note",
            "--text-stdin",
        ],
        &[
            "arx",
            "sends",
            "create",
            "--name",
            "Offline Note",
            "--text-stdin",
            "--offline",
        ],
        &["arx", "sends", "list", "--json"],
        &["arx", "sends", "cleanup"],
        &["arx", "requests", "list", "--json"],
        &["arx", "requests", "poll"],
        &["arx", "seats", "list"],
        &["arxiph", "agent", "list"],
        &["arx", "seats", "proposals", "--json"],
        &["arx", "browser", "install", "--browser", "firefox"],
        &["arx", "browser", "uninstall", "--browser", "chrome"],
        &["arx", "completions", "zsh"],
        &["arx", "__clipboard-clear"],
    ];

    for argv in cases {
        Cli::try_parse_from(*argv).unwrap_or_else(|err| panic!("failed to parse {argv:?}: {err}"));
    }

    let hidden = Cli::try_parse_from(["arx", "__clipboard-clear"]).expect("parse hidden clear");
    assert!(matches!(hidden.command, Some(Command::ClipboardClear)));
}

#[test]
fn completions_generate_non_empty_scripts_for_all_five_shells() {
    let shells = [
        Shell::Bash,
        Shell::Zsh,
        Shell::Fish,
        Shell::PowerShell,
        Shell::Elvish,
    ];
    for shell in shells {
        let mut cmd = Cli::command();
        let script = render_completions(shell, &mut cmd).expect("render shell completions");
        assert!(
            !script.trim().is_empty(),
            "empty completion script for {shell:?}"
        );
        assert!(
            script.contains("arx"),
            "completion script for {shell:?} should reference binary name 'arx'"
        );
    }
}

#[test]
fn concealed_clipboard_digest_and_conditional_clear_invariants() {
    struct MemoryClipboard {
        value: Option<String>,
        clears: usize,
    }

    impl ClipboardBackend for MemoryClipboard {
        fn set_concealed_text(&mut self, text: &SecretString) -> Result<bool, ClipboardError> {
            self.value = Some(text.expose_secret().to_owned());
            Ok(true)
        }

        fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
            Ok(self.value.clone())
        }

        fn clear(&mut self) -> Result<(), ClipboardError> {
            self.value = None;
            self.clears += 1;
            Ok(())
        }
    }

    assert_eq!(DEFAULT_CLIPBOARD_CLEAR_SECS, 30);
    assert_eq!(CLIPBOARD_HASH_DOMAIN, "Arxiph 2026 cli clipboard-clear v1");

    let secret = secret_string("s3cr3t-v@ult-token!".to_owned());
    let salt = [0x42u8; 32];
    let digest = clipboard_digest(&salt, secret.expose_secret());

    // Wire payload sent to detached `__clipboard-clear` stdin must NEVER contain the secret.
    let wire = format_clear_payload(&salt, &digest, DEFAULT_CLIPBOARD_CLEAR_SECS);
    assert!(!wire.contains(secret.expose_secret()));
    let (p_salt, p_digest, p_secs) = parse_clear_payload(&wire).expect("parse clear payload");
    assert_eq!(p_salt, salt);
    assert_eq!(p_digest, digest);
    assert_eq!(p_secs, DEFAULT_CLIPBOARD_CLEAR_SECS);

    let mut clip = MemoryClipboard {
        value: None,
        clears: 0,
    };
    clip.set_concealed_text(&secret).expect("set secret");

    // Matching secret is cleared.
    assert!(clear_if_digest_matches(&mut clip, &salt, &digest).expect("clear matching"));
    assert_eq!(clip.clears, 1);
    assert!(clip.value.is_none());

    // User's replacement copy is preserved untouched.
    clip.value = Some("user-copied-something-else".to_owned());
    assert!(!clear_if_digest_matches(&mut clip, &salt, &digest).expect("preserve non-matching"));
    assert_eq!(clip.clears, 1);
    assert_eq!(clip.value.as_deref(), Some("user-copied-something-else"));
}

#[test]
fn ephemeral_cx_session_token_writes_no_file_and_enforces_ttl() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("personal.db");
    let pw = secret_string("my-master-passphrase-123".to_owned());

    let ks = privatebase::InMemoryKeystore::new();
    let token = encode_cx_session_token_with_keystore(
        &pw,
        Some(&vault_path),
        TEST_NOW_SECS,
        DEFAULT_SESSION_TTL_SECS,
        &ks,
    )
    .expect("encode CX_SESSION");
    assert!(token.expose_secret().starts_with(CX_SESSION_PREFIX));

    // Confirm zero session files were created in the directory.
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read tempdir")
        .collect();
    assert!(
        entries.is_empty(),
        "CX_SESSION must not create any session file"
    );

    let decoded = decode_cx_session_token_with_keystore(&token, TEST_NOW_SECS + 10, &ks)
        .expect("decode valid token");
    assert_eq!(decoded.password.expose_secret(), "my-master-passphrase-123");
    assert_eq!(decoded.vault_path.as_deref(), Some(vault_path.as_path()));

    let err = decode_cx_session_token_with_keystore(
        &token,
        TEST_NOW_SECS + DEFAULT_SESSION_TTL_SECS,
        &ks,
    )
    .err()
    .expect("expired token must fail");
    assert_eq!(err.exit_code, CliExitCode::VaultLockedOrAuth);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_add_list_get_masking_totp_and_edit_password_history_flow() {
    let (_dir, vault) = open_ephemeral_vault().await;

    // Create a folder so `--folder` name resolution is exercised.
    let folder = Folder {
        id: FolderId::new_v7(TEST_NOW_MS, [9; 10]),
        vault_id: vault.vault_id(),
        name: "Engineering".to_owned(),
        created_at_ms: TEST_NOW_MS,
        updated_at_ms: TEST_NOW_MS,
    };
    vault.upsert_folder(&folder).await.expect("create folder");

    // 1. Add a login item via stdin secret.
    let added = execute_add(
        &vault,
        AddArgs {
            vault: None,
            item_type: "login".to_owned(),
            title: Some("GitHub".to_owned()),
            username: Some("alice@example.com".to_owned()),
            password_stdin: true,
            generate: false,
            gen_flags: Default::default(),
            uris: vec!["https://github.com/login".to_owned()],
            notes: Some("recovery-codes-note".to_owned()),
            folder: Some("Engineering".to_owned()),
            tags: vec!["dev".to_owned()],
            favorite: true,
        },
        Some(secret_string("initial-pw-111!".to_owned())),
        TEST_NOW_MS,
    )
    .await
    .expect("bp add login");
    assert!(added.stdout.contains("Created login item 'GitHub'"));
    assert!(!added.stdout.contains("initial-pw-111!"));

    // 2. List must return metadata only and NEVER leak secrets.
    let listed = execute_list(
        &vault,
        &ListArgs {
            vault: None,
            item_type: Some("login".to_owned()),
            folder: Some("Engineering".to_owned()),
            tag: Some("dev".to_owned()),
            favorites: true,
            trash: false,
            search: Some("github".to_owned()),
            json: true,
        },
    )
    .await
    .expect("bp list");
    assert!(listed.stdout.contains("GitHub"));
    assert!(!listed.stdout.contains("initial-pw-111!"));
    assert!(!listed.stdout.contains("recovery-codes-note"));

    // 3. `arx get` without `--reveal` masks secrets (`••••••••`).
    let masked = execute_get(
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
            seat: None,
        },
        TEST_NOW_SECS,
    )
    .await
    .expect("bp get masked");
    assert!(masked.stdout.contains(MASKED_SECRET));
    assert!(!masked.stdout.contains("initial-pw-111!"));
    assert!(!masked.stdout.contains("recovery-codes-note"));

    // 4. `arx get --reveal` exposes secrets explicitly.
    let revealed = execute_get(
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
            seat: None,
        },
        TEST_NOW_SECS,
    )
    .await
    .expect("bp get --reveal");
    assert!(revealed.stdout.contains("initial-pw-111!"));
    assert!(revealed.stdout.contains("recovery-codes-note"));

    // 5. `arx get --field password` returns the raw field value directly.
    let field_pw = execute_get(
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
            seat: None,
        },
        TEST_NOW_SECS,
    )
    .await
    .expect("bp get --field password");
    assert_eq!(field_pw.stdout, "initial-pw-111!");

    // 6. `arx edit` rotates password and preserves previous password in history.
    let edited = execute_edit(
        &vault,
        EditArgs {
            id_or_title: "GitHub".to_owned(),
            vault: None,
            title: None,
            username: None,
            password_stdin: true,
            generate: false,
            gen_flags: Default::default(),
            uris: Vec::new(),
            notes: None,
            favorite: None,
            tags: Vec::new(),
        },
        Some(secret_string("rotated-pw-222!".to_owned())),
        TEST_NOW_MS + 5_000,
    )
    .await
    .expect("bp edit password");
    assert!(edited.stdout.contains("Updated login item 'GitHub'"));
    assert!(!edited.stdout.contains("rotated-pw-222!"));

    let items = vault.list_items(&Default::default()).await.expect("list");
    let full = vault.get_item(items[0].id).await.expect("get edited item");
    match &full.payload.content {
        ItemContent::Login(login) => {
            assert_eq!(
                login.password.as_ref().map(ExposeSecret::expose_secret),
                Some("rotated-pw-222!")
            );
            assert_eq!(login.password_history.len(), 1);
            assert_eq!(
                login.password_history[0].password.expose_secret(),
                "initial-pw-111!"
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // 7. `arx get --totp` computes live RFC 6238 TOTP code.
    let totp_id = ItemId::new_v7(TEST_NOW_MS + 10_000, [7; 10]);
    let totp = TotpSecret::from_otpauth_uri(
        "otpauth://totp/Arxiph:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30",
    )
    .expect("valid RFC 6238 test secret");
    let totp_item = VaultItem::new(
        ItemMetadata::new(
            totp_id,
            vault.vault_id(),
            ItemType::Login,
            "RFC-TOTP",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice@example.com".to_owned()),
            totp: Some(totp),
            ..LoginItem::default()
        }))),
    )
    .expect("valid TOTP item");
    vault
        .put_item(&totp_item, TEST_NOW_MS)
        .await
        .expect("put totp item");

    // RFC 6238 Appendix B vector at t=59s for SHA-1 8-digit = "94287082".
    let totp_out = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "RFC-TOTP".to_owned(),
            vault: None,
            field: None,
            reveal: false,
            totp: true,
            copy: false,
            clear_after: DEFAULT_CLIPBOARD_CLEAR_SECS,
            json: false,
            seat: None,
        },
        59,
    )
    .await
    .expect("bp get --totp");
    assert!(totp_out.stdout.starts_with("94287082"));

    vault.close().await;
}

struct MockVdBackend {
    fail_plan_required: bool,
    observed_reaches: Arc<Mutex<Vec<LinkReach>>>,
}

impl MockVdBackend {
    fn new(fail_plan_required: bool) -> Arc<Self> {
        Arc::new(Self {
            fail_plan_required,
            observed_reaches: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn observed_reaches(&self) -> Vec<LinkReach> {
        self.observed_reaches
            .lock()
            .expect("lock observed_reaches")
            .clone()
    }
}

#[async_trait::async_trait]
impl VdShareLinkBackend for MockVdBackend {
    async fn create_vd_stored_link(
        &self,
        target: LinkTarget,
        options: LinkOptions,
    ) -> Result<ShareLink, StoreError> {
        self.observed_reaches
            .lock()
            .expect("lock observed_reaches")
            .push(options.reach);
        if self.fail_plan_required && options.reach == LinkReach::Auto {
            return Err(StoreError::SendPlanRequired {
                code: 6012,
                message: "Virtual Device offline share links require an active paid plan"
                    .to_owned(),
            });
        }
        let base = options
            .link_base
            .unwrap_or_else(|| arxiph_store::sends::DEFAULT_SEND_LINK_BASE.to_owned());
        let base_trimmed = base.trim_end_matches('/');
        let expires_at_ms = options.expires.resolve(TEST_NOW_MS).unwrap_or(None);
        let availability = if options.reach == LinkReach::Devices {
            LinkAvailability::WhileYourDevicesAreOnline
        } else {
            LinkAvailability::Anytime
        };
        Ok(ShareLink {
            id: "lk_00112233445566778899aabbccddeeff".to_owned(),
            url: format!("{base_trimmed}/#1mockfragmentkey"),
            lan_url: None,
            password: None,
            target,
            mode: options.mode,
            live: options.live,
            expires_at_ms,
            max_opens: options.max_opens,
            opens: 0,
            availability,
            warnings: Vec::new(),
            created_at_ms: TEST_NOW_MS,
            revoked_at_ms: None,
            share_id: None,
            members_joined: 0,
        })
    }

    async fn resolve_vd_stored_link(
        &self,
        _url: &str,
        _options: OpenLinkOptions,
    ) -> Result<OpenedLink, StoreError> {
        Err(StoreError::Validation("unused in CLI mock".to_owned()))
    }

    async fn revoke_vd_stored_link(
        &self,
        _id_or_url: &str,
        _options: RevokeLinkOptions,
    ) -> Result<RevokeLinkReport, StoreError> {
        Ok(RevokeLinkReport {
            stopped_serving: true,
            store_copy_deleted: true,
            members_revoked: 0,
            note: "Revoking stops new opens and future updates.".to_owned(),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_sends_create_list_revoke_cleanup_and_e6012_exit_code_6() {
    let (_dir, vault) = open_ephemeral_vault().await;

    // 1. Default Send (no `--offline`) uses free peer-to-peer devices even on an unpaid account
    //    and prints the device-online note.
    let unpaid_backend = MockVdBackend::new(true);
    let unpaid_service = SendService::with_backend(&vault, unpaid_backend.clone());
    let free_created = execute_sends_with_service(
        &vault,
        &unpaid_service,
        SendsCommand::Create {
            vault: None,
            name: "Free Device Note".to_owned(),
            kind: "text".to_owned(),
            text_stdin: true,
            from_item: None,
            username: None,
            file: None,
            mime: None,
            expires: Some("24h".to_owned()),
            max_opens: Some(1),
            generate_password: false,
            password_stdin: false,
            hide_sender: false,
            offline: false,
            link_base: None,
            json: false,
        },
        Some(secret_string("free-p2p-secret".to_owned())),
        TEST_NOW_MS,
    )
    .await
    .expect("default CLI Send must succeed without paid VD plan");
    assert!(
        free_created
            .stdout
            .contains("Opens only while one of your devices is online."),
        "free Send CLI output must include device-online note: {}",
        free_created.stdout
    );
    assert_eq!(unpaid_backend.observed_reaches(), vec![LinkReach::Devices]);

    // 2. Opt-in `--offline` on an unpaid VD account (E6012) maps to CliExitCode::PlanOrPolicyDenied (6)
    //    and suggests dropping `--offline`.
    let err: CliError = execute_sends_with_service(
        &vault,
        &unpaid_service,
        SendsCommand::Create {
            vault: None,
            name: "Secret Note".to_owned(),
            kind: "text".to_owned(),
            text_stdin: true,
            from_item: None,
            username: None,
            file: None,
            mime: None,
            expires: Some("24h".to_owned()),
            max_opens: Some(1),
            generate_password: false,
            password_stdin: false,
            hide_sender: false,
            offline: true,
            link_base: None,
            json: false,
        },
        Some(secret_string("burn-after-reading".to_owned())),
        TEST_NOW_MS,
    )
    .await
    .expect_err("E6012 must fail closed on --offline");
    assert_eq!(err.exit_code, CliExitCode::PlanOrPolicyDenied);
    assert!(err.message.contains("E6012"));
    assert!(
        err.message.contains("--offline"),
        "E6012 CLI error must suggest dropping --offline: {}",
        err.message
    );
    assert_eq!(
        unpaid_backend.observed_reaches(),
        vec![LinkReach::Devices, LinkReach::Auto]
    );

    // 3. Paid mock VD with `--offline` succeeds across create -> list -> revoke -> cleanup.
    let paid_backend = MockVdBackend::new(false);
    let paid_service = SendService::with_backend(&vault, paid_backend.clone());
    let created = execute_sends_with_service(
        &vault,
        &paid_service,
        SendsCommand::Create {
            vault: None,
            name: "Onboarding Secret".to_owned(),
            kind: "text".to_owned(),
            text_stdin: true,
            from_item: None,
            username: None,
            file: None,
            mime: None,
            expires: Some("24h".to_owned()),
            max_opens: Some(1),
            generate_password: false,
            password_stdin: false,
            hide_sender: false,
            offline: true,
            link_base: None,
            json: true,
        },
        Some(secret_string("welcome-secret-xyz".to_owned())),
        TEST_NOW_MS,
    )
    .await
    .expect("bp sends create --offline");
    assert_eq!(paid_backend.observed_reaches(), vec![LinkReach::Auto]);
    let created_json: serde_json::Value =
        serde_json::from_str(&created.stdout).expect("parse created send JSON");
    let send_id = created_json["record"]["id"]
        .as_str()
        .expect("record.id")
        .to_owned();

    let listed = execute_sends_with_service(
        &vault,
        &paid_service,
        SendsCommand::List {
            vault: None,
            json: false,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect("bp sends list");
    assert!(listed.stdout.contains(&send_id));
    assert!(listed.stdout.contains("Onboarding Secret"));

    let revoked = execute_sends_with_service(
        &vault,
        &paid_service,
        SendsCommand::Revoke {
            id: send_id.clone(),
            vault: None,
            json: false,
        },
        None,
        TEST_NOW_MS + 1_000,
    )
    .await
    .expect("bp sends revoke");
    assert!(revoked.stdout.contains(&send_id));

    let cleaned = execute_sends_with_service(
        &vault,
        &paid_service,
        SendsCommand::Cleanup {
            vault: None,
            json: false,
        },
        None,
        TEST_NOW_MS + 2_000,
    )
    .await
    .expect("bp sends cleanup");
    assert!(cleaned.stdout.contains("Cleaned up Sends"));

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_requests_create_note_submissions_masking_import_and_revoke() {
    let (_dir, vault) = open_ephemeral_vault().await;

    // 1. Create a Data Request and verify 32 KiB inline attachment note is displayed.
    let created = execute_requests(
        &vault,
        RequestsCommand::Create {
            vault: None,
            title: "Production API Key".to_owned(),
            message: Some("Submit key securely".to_owned()),
            requester_label: Some("Ops".to_owned()),
            fields: vec!["api_key:API Key:secret:required".to_owned()],
            folder: None,
            expires: Some("24h".to_owned()),
            max_submissions: 1,
            no_auto_revoke: true,
            generate_password: false,
            password_stdin: false,
            link_base: None,
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect("bp requests create");
    assert!(created.stdout.contains("32 KiB"));
    assert!(
        created
            .stdout
            .contains(&MAX_REQUEST_SUBMISSION_BYTES.to_string())
    );

    let requests = RequestService::new(&vault).list().expect("list requests");
    assert_eq!(requests.len(), 1);
    let req_id = requests[0].id;

    // 2. Ingest a decrypted submission and verify CLI masks by default & reveals with `--reveal`.
    let sub = RequestService::new(&vault)
        .ingest_decrypted_submission(
            req_id,
            "sub_test_001",
            Some("Partner".to_owned()),
            vec![SubmittedAnswer {
                name: "api_key".to_owned(),
                value: SubmittedAnswerValue::Text(secret_string("sk_live_partner_999".to_owned())),
            }],
            TEST_NOW_MS + 1_000,
            TEST_NOW_MS + 1_000,
        )
        .await
        .expect("ingest decrypted submission");

    let masked = execute_requests(
        &vault,
        RequestsCommand::Submissions {
            request_id: req_id.to_string(),
            vault: None,
            reveal: false,
            json: false,
        },
        TEST_NOW_MS + 2_000,
    )
    .await
    .expect("bp requests submissions masked");
    assert!(masked.stdout.contains(MASKED_SECRET));
    assert!(!masked.stdout.contains("sk_live_partner_999"));

    let revealed = execute_requests(
        &vault,
        RequestsCommand::Submissions {
            request_id: req_id.to_string(),
            vault: None,
            reveal: true,
            json: false,
        },
        TEST_NOW_MS + 2_000,
    )
    .await
    .expect("bp requests submissions revealed");
    assert!(revealed.stdout.contains("sk_live_partner_999"));

    // 3. Import submission as vault item.
    let imported = execute_requests(
        &vault,
        RequestsCommand::Import {
            submission_id: sub.id.to_string(),
            vault: None,
            title: "Partner Stripe Key".to_owned(),
            item_type: "api".to_owned(),
            folder: None,
            json: false,
        },
        TEST_NOW_MS + 3_000,
    )
    .await
    .expect("bp requests import");
    assert!(imported.stdout.contains("Imported submission"));
    assert!(imported.stdout.contains("Partner Stripe Key"));

    // 4. Revoke request.
    let revoked = execute_requests(
        &vault,
        RequestsCommand::Revoke {
            request_id: req_id.to_string(),
            vault: None,
            purge: true,
            json: false,
        },
        TEST_NOW_MS + 4_000,
    )
    .await
    .expect("bp requests revoke");
    assert!(revoked.stdout.contains("Revoked Request"));

    vault.close().await;
}

#[test]
fn browser_install_and_uninstall_roundtrip_via_public_api() {
    let dir = TempDir::new().expect("tempdir");
    let fake_bin = dir.path().join("arxiph-native-host");
    std::fs::write(&fake_bin, b"").expect("write dummy binary");

    let installed = run_browser_install_with_options(
        Some(fake_bin),
        &["chrome".to_owned(), "firefox".to_owned()],
        &["abcdefghijklmnopabcdefghijklmnop".to_owned()],
        false,
        Some(dir.path()),
    )
    .expect("install manifests");
    assert_eq!(installed.len(), 2);

    let removed = run_browser_uninstall(
        &["chrome".to_owned(), "firefox".to_owned()],
        Some(dir.path()),
    )
    .expect("uninstall manifests");
    assert_eq!(removed.len(), 2);
}
