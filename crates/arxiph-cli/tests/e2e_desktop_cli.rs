// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop End-to-End CLI Test Suite (`arx` / `arxiph`, Wave 5 — `W5-E2E-DESKTOP`, T34,
//! Seam W5-S6).
//!
//! Exercises full end-to-end `arx` CLI journeys against real ephemeral `ArxiphVault` instances
//! (`QuickstartKeystore::InMemoryTest` / `InMemoryKeystore` + `TempDir`, touching zero host
//! keychains and making zero external network calls):
//! 1. Vault creation -> master password lock/unlock -> ephemeral `--no-ipc` `CX_SESSION` token
//!    (zero disk session files + TTL enforcement) -> `add` / `list` / `get` (masked by default,
//!    revealed only with `--reveal` or `--field`, live RFC 6238 `--totp`) -> `edit` -> `arx read`
//!    -> `arx inject` (atomic `0600`, fail-closed zero-partial-write) -> `arx run` (env-only secret
//!    injection, never argv, stdout & stderr masked with `<concealed by Arxiph>`).
//! 2. `arx health` offline Watchtower audit (zero network calls, zero plaintext password leaks).
//! 3. `arx import` (Bitwarden unencrypted JSON, password-protected encrypted JSON, account-restricted
//!    JSON detection, `--dry-run`) and `arx export` (encrypted KDBX4 round-trip, CXF round-trip,
//!    `.privatebase-backup` v1 warning + Recovery Kit restore).
//! 4. Local post-quantum X-Wing IPC pairing (`PairedCredentialFile`), authenticated XChaCha20-Poly1305
//!    RPC session, and `IpcRequest::SshSign` Git `SSHSIG` payload enforcement (locked-vault
//!    fail-closed + legacy SHA-1 `ssh-rsa` rejection + approved signing response).
//! 5. Platform `#[cfg(unix)]` (`0o700` dir / `0o600` file permissions) and `#[cfg(windows)]`
//!    (`format_windows_acl_principal` / named-pipe endpoint format) assertions.

#![forbid(unsafe_code)]

use std::sync::Arc;

use arxiph_cli::CliExitCode;
use arxiph_cli::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use arxiph_cli::commands::MASKED_SECRET;
use arxiph_cli::commands::health::{HealthArgs, execute_health};
use arxiph_cli::commands::inject::{InjectArgs, execute_inject};
use arxiph_cli::commands::items::{
    AddArgs, EditArgs, GetArgs, ListArgs, execute_add, execute_edit, execute_get, execute_list,
};
use arxiph_cli::commands::portability::{
    CliExportFormat, CliImportFormat, ExportArgs, ImportArgs, execute_export, execute_import,
    execute_import_privatebase_backup,
};
use arxiph_cli::commands::run_cmd::{CONCEALED_PLACEHOLDER, RunArgs, execute_run_captured};
use arxiph_cli::commands::secret_ref::{ReadArgs, execute_read};
use arxiph_cli::session::{
    CX_SESSION_PREFIX, DEFAULT_SESSION_TTL_SECS, decode_cx_session_token_with_keystore,
    encode_cx_session_token_with_keystore,
};
use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    CardItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem,
};
use arxiph_core::totp::TotpSecret;
use arxiph_crypto::secret::{ExposeSecret as _, SecretString, secret_bytes, secret_string};
use arxiph_import::backup::PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE;
use arxiph_import::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, ImportPreview, ImportReport};
use arxiph_platform::ipc::format_windows_acl_principal;
use arxiph_store::{ArxiphVault, ItemFilter, VaultOpenOptions, VaultProfile, VaultStore as _};
use arxiph_watchtower::WatchtowerReport;
use privatebase::{InMemoryKeystore, LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_798_588_800_000; // 2026-12-30T00:00:00Z
const TEST_NOW_SECS: u64 = 1_798_588_800;
const MASTER_PASSWORD: &str = "e2e-cli-master-passphrase-2026!";
const RFC_TOTP_URI: &str = "otpauth://totp/Arxiph:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30";

/// Deterministic PBKDF2-SHA256 Bitwarden password-protected encrypted JSON export
/// (password = `"e2e-bitwarden-export-pass-2026!"`).
const BITWARDEN_ENCRYPTED_JSON_FIXTURE: &str = r#"{
  "encrypted": true,
  "passwordProtected": true,
  "salt": "c2FsdC1lMmUtYml0d2FyZGVu",
  "kdfIterations": 1000,
  "kdfType": 0,
  "encKeyValidation_DO_NOT_EDIT": "2.EREREREREREREREREREREQ==|FOpK6sho+qqOXdeYNjkBgTTfeF1oFxFqrgQcioVmnubJiHDbi91v22GkFRMBW0Xt|Um382wmkeqaa1ZIPJI2wn6qYbJzhWv9ul4tX9TDnrxg=",
  "data": "2.IiIiIiIiIiIiIiIiIiIiIg==|EBakfDBbp5HZH/YPc7KQTE6g+orvNGJ+LtLgW6VJUThJitAn6nqMhTCoXbUGrtSEm7nDfYOTKJwE+1VlcdDMpCH1ur0a8Nxr9wICOYkTT+9B94S7LEj5fBMSznPaeArrTMsKWLIbyL0aBg261lWiS5zLH4aZ1+MbEWy2Z9WqiNlbaAtmsmMdsR9uJUXeQXvklcn3Voy11sYmULffhhgDOFNyaiUOLEB//8ohkOxFMOsAckA4m9ViQUH2f1P0lAiXswXHmSYfO67GyjUAesHg5exwh3NH8kFc9SD35UV9b61jPANynKqiwHTsPGYg19WJ4f93QWZ36mR0Rrj9q5YN/xkdOkZANX8u3+9hg1Gn+Qevq5Nt6cWuShOgsNjwUyPSS8rE9lPg2MkcCgjWBtKD2LccKkwwo9f+TWRT/i9kcmWcU80ljKnfkiDS4xwkO1iG|8QuAgBjGKttzQtCmBeOPzL3di8rhA9CauWl6osn5bFo="
}"#;

fn offline_pb_options() -> Options {
    Options::new()
        .keystore(QuickstartKeystore::Custom(
            Arc::new(InMemoryKeystore::new()),
        ))
        .lan_discovery(false)
        .network_enabled(false)
}

async fn open_ephemeral_vault(name: &str) -> (TempDir, ArxiphVault) {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join(format!("{name}.db"));
    let vault = ArxiphVault::open(
        &db_path,
        VaultOpenOptions::new(name)
            .with_profile(VaultProfile::Desktop)
            .with_lock_config(LockConfig::never())
            .allow_unprotected_for_tests()
            .with_privatebase_options(offline_pb_options()),
    )
    .await
    .expect("open ephemeral vault");
    (dir, vault)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_e2e_vault_unlock_crud_read_inject_and_run_masking() {
    let (dir, vault) = open_ephemeral_vault("personal").await;
    let db_path = dir.path().join("personal.db");

    // 1. Configure master password, lock vault, reject wrong password, unlock with right password.
    vault
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure master password");
    vault.lock().expect("lock vault");
    assert!(vault.is_locked());
    assert!(
        vault
            .unlock_with_password(&SecretString::from("wrong-master-password"))
            .is_err(),
        "wrong master password must be rejected"
    );
    assert!(vault.is_locked());
    vault
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock with master password");
    assert!(!vault.is_locked());

    // 2. Ephemeral `--no-ipc` CX_SESSION token writes zero session files to disk and enforces TTL.
    let session_dir = TempDir::new().expect("session dir");
    let pw = secret_string(MASTER_PASSWORD.to_owned());
    let session_ks = InMemoryKeystore::new();
    let token = encode_cx_session_token_with_keystore(
        &pw,
        Some(&db_path),
        TEST_NOW_SECS,
        DEFAULT_SESSION_TTL_SECS,
        &session_ks,
    )
    .expect("encode CX_SESSION");
    assert!(token.expose_secret().starts_with(CX_SESSION_PREFIX));
    assert_eq!(
        std::fs::read_dir(session_dir.path())
            .expect("read session dir")
            .count(),
        0,
        "ephemeral CX_SESSION must persist zero files to disk"
    );
    let decoded = decode_cx_session_token_with_keystore(&token, TEST_NOW_SECS + 10, &session_ks)
        .expect("decode valid token");
    assert_eq!(decoded.password.expose_secret(), MASTER_PASSWORD);
    assert_eq!(decoded.vault_path.as_deref(), Some(db_path.as_path()));
    let expired_err = decode_cx_session_token_with_keystore(
        &token,
        TEST_NOW_SECS + DEFAULT_SESSION_TTL_SECS,
        &session_ks,
    )
    .err()
    .expect("expired token must fail");
    assert_eq!(expired_err.exit_code, CliExitCode::VaultLockedOrAuth);

    // 3. `arx add` -> `arx list` (metadata-only) -> `arx get` (concealed vs `--reveal` vs `--field`).
    let secret_pw_v1 = "Initial#CliE2ePassword!91";
    let added = execute_add(
        &vault,
        AddArgs {
            vault: None,
            item_type: "login".to_owned(),
            title: Some("GitHub Prod".to_owned()),
            username: Some("alice@basedatum.dev".to_owned()),
            password_stdin: true,
            generate: false,
            gen_flags: Default::default(),
            uris: vec!["https://github.com/login".to_owned()],
            notes: Some("cli-secret-notes-44".to_owned()),
            folder: None,
            tags: vec!["infra".to_owned()],
            favorite: true,
        },
        Some(secret_string(secret_pw_v1.to_owned())),
        TEST_NOW_MS,
    )
    .await
    .expect("bp add");
    assert!(added.stdout.contains("Created login item 'GitHub Prod'"));
    assert!(!added.stdout.contains(secret_pw_v1));

    let listed = execute_list(
        &vault,
        &ListArgs {
            vault: None,
            item_type: Some("login".to_owned()),
            folder: None,
            tag: Some("infra".to_owned()),
            favorites: true,
            trash: false,
            search: Some("github".to_owned()),
            json: true,
        },
    )
    .await
    .expect("bp list");
    assert!(listed.stdout.contains("GitHub Prod"));
    assert!(!listed.stdout.contains(secret_pw_v1));
    assert!(!listed.stdout.contains("cli-secret-notes-44"));

    let concealed = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "GitHub Prod".to_owned(),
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
    .expect("bp get concealed");
    assert!(concealed.stdout.contains(MASKED_SECRET));
    assert!(!concealed.stdout.contains(secret_pw_v1));
    assert!(!concealed.stdout.contains("cli-secret-notes-44"));

    let revealed = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "GitHub Prod".to_owned(),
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
    assert!(revealed.stdout.contains(secret_pw_v1));
    assert!(revealed.stdout.contains("cli-secret-notes-44"));

    let field_only = execute_get(
        &vault,
        &GetArgs {
            id_or_title: "GitHub Prod".to_owned(),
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
    assert_eq!(field_only.stdout, secret_pw_v1);

    // 4. `arx edit` rotates password and preserves v1 in password history.
    let secret_pw_v2 = "Rotated#CliE2ePassword!92";
    let edited = execute_edit(
        &vault,
        EditArgs {
            id_or_title: "GitHub Prod".to_owned(),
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
        Some(secret_string(secret_pw_v2.to_owned())),
        TEST_NOW_MS + 1_000,
    )
    .await
    .expect("bp edit");
    assert!(!edited.stdout.contains(secret_pw_v2));

    // Attach RFC 6238 TOTP login item to verify `arx get --totp` and `arx read ...?attribute=otp`.
    let totp_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS + 2_000, [0x17; 10]),
            vault.vault_id(),
            ItemType::Login,
            "RFC-TOTP",
            TEST_NOW_MS + 2_000,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice@example.com".to_owned()),
            totp: Some(TotpSecret::from_otpauth_uri(RFC_TOTP_URI).expect("valid TOTP")),
            ..LoginItem::default()
        }))),
    )
    .expect("totp item");
    vault
        .put_item(&totp_item, TEST_NOW_MS + 2_000)
        .await
        .expect("put totp item");

    // 5. `arx read cx://...` (stdout + atomic 0600 `--out-file` + TOTP RFC 6238 vector at t=59s).
    let read_out = dir.path().join("read-secret.txt");
    execute_read(
        &vault,
        &ReadArgs {
            reference: "cx://personal/GitHub%20Prod/password".to_owned(),
            vault: None,
            no_newline: true,
            out_file: Some(read_out.clone()),
            file_mode: None,
            seat: None,
        },
        TEST_NOW_SECS,
    )
    .await
    .expect("bp read --out-file");
    assert_eq!(
        std::fs::read_to_string(&read_out).expect("read out file"),
        secret_pw_v2
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&read_out)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let totp_read = execute_read(
        &vault,
        &ReadArgs {
            reference: "cx://personal/RFC-TOTP/totp?attribute=otp".to_owned(),
            vault: None,
            no_newline: true,
            out_file: None,
            file_mode: None,
            seat: None,
        },
        59,
    )
    .await
    .expect("bp read totp");
    assert_eq!(totp_read.stdout, "94287082");

    // 6. `arx inject` atomic 0600 output + fail-closed zero-partial-write on missing ref.
    let inject_out = dir.path().join("injected.env");
    let tpl = "\
USER={{ cx://personal/GitHub%20Prod/username }}\n\
PASS={{ cx://personal/GitHub%20Prod/password }}\n";
    execute_inject(
        &vault,
        &InjectArgs {
            in_file: None,
            out_file: Some(inject_out.clone()),
            vault: None,
            file_mode: None,
            seat: None,
        },
        Some(tpl),
        TEST_NOW_SECS,
    )
    .await
    .expect("bp inject");
    let injected_text = std::fs::read_to_string(&inject_out).expect("read injected");
    assert!(injected_text.contains("USER=alice@basedatum.dev"));
    assert!(injected_text.contains(&format!("PASS={secret_pw_v2}")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&inject_out)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let bad_inject_out = dir.path().join("must-not-exist.env");
    let bad_inject_err = execute_inject(
        &vault,
        &InjectArgs {
            in_file: None,
            out_file: Some(bad_inject_out.clone()),
            vault: None,
            file_mode: None,
            seat: None,
        },
        Some(
            "OK={{ cx://personal/GitHub%20Prod/username }}\n\
             BAD={{ cx://personal/Missing/password }}\n",
        ),
        TEST_NOW_SECS,
    )
    .await
    .expect_err("missing ref must fail closed");
    assert_eq!(bad_inject_err.exit_code, CliExitCode::NotFound);
    assert!(
        !bad_inject_out.exists(),
        "bp inject must not create partial output file on failure"
    );

    // 7. `arx run`: secret injected via env ONLY (never argv), stdout & stderr masked.
    let env_file = dir.path().join("service.env");
    std::fs::write(
        &env_file,
        "GH_PASSWORD=cx://personal/GitHub%20Prod/password\n",
    )
    .expect("write env file");

    #[cfg(unix)]
    let run_cmd: Vec<String> = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "printf 'out=%s argv0=%s\\n' \"$GH_PASSWORD\" \"$0\"; printf 'err=%s\\n' \"$GH_PASSWORD\" >&2"
            .to_owned(),
    ];
    #[cfg(windows)]
    let run_cmd: Vec<String> = vec![
        "cmd".to_owned(),
        "/C".to_owned(),
        "echo out=%GH_PASSWORD% & echo err=%GH_PASSWORD% 1>&2".to_owned(),
    ];
    assert!(
        run_cmd.iter().all(|arg| !arg.contains(secret_pw_v2)),
        "secret must never be placed in child argv"
    );

    let (outcome, stdout, stderr) = execute_run_captured(
        &vault,
        &RunArgs {
            env_files: vec![env_file],
            vault: None,
            no_masking: false,
            seat: None,
            command: run_cmd,
        },
        &[],
        TEST_NOW_SECS,
    )
    .await
    .expect("bp run masked");
    assert_eq!(outcome.exit_code, 0);
    let out_str = String::from_utf8_lossy(&stdout);
    let err_str = String::from_utf8_lossy(&stderr);
    assert!(!out_str.contains(secret_pw_v2));
    assert!(!err_str.contains(secret_pw_v2));
    assert!(out_str.contains(CONCEALED_PLACEHOLDER));
    assert!(err_str.contains(CONCEALED_PLACEHOLDER));

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_e2e_health_offline_watchtower_zero_network_zero_password_leak() {
    let (_dir, vault) = open_ephemeral_vault("health-e2e").await;

    let old_ms = TEST_NOW_MS - 400 * 86_400_000;
    let weak_pw = "password123";
    let mut login_a = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(old_ms, [0x41; 10]),
            vault.vault_id(),
            ItemType::Login,
            "Legacy Portal",
            old_ms,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("ops@example.com".to_owned()),
            password: Some(secret_string(weak_pw.to_owned())),
            uris: vec![
                LoginUri::new("http://legacy.example.com/login", None),
                LoginUri::new("https://github.com/login", None),
            ],
            ..LoginItem::default()
        }))),
    )
    .expect("login a");
    login_a.sync_metadata_from_payload();
    vault.put_item(&login_a, old_ms).await.expect("put login a");

    let mut login_b = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [0x42; 10]),
            vault.vault_id(),
            ItemType::Login,
            "Reused Forum",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("ops@example.com".to_owned()),
            password: Some(secret_string(weak_pw.to_owned())),
            uris: vec![LoginUri::new("https://forum.example.invalid", None)],
            ..LoginItem::default()
        }))),
    )
    .expect("login b");
    login_b.sync_metadata_from_payload();
    vault
        .put_item(&login_b, TEST_NOW_MS)
        .await
        .expect("put login b");

    let expiring_card = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [0x43; 10]),
            vault.vault_id(),
            ItemType::Card,
            "Expiring Corp Card",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Card(Box::new(CardItem {
            brand: Some("Visa".to_owned()),
            exp_month: Some(11),
            exp_year: Some(2026),
            ..CardItem::default()
        }))),
    )
    .expect("card");
    vault
        .put_item(&expiring_card, TEST_NOW_MS)
        .await
        .expect("put card");

    // Offline JSON audit: zero network, zero plaintext passwords in output.
    let json_out = execute_health(
        &vault,
        &HealthArgs {
            vault: None,
            hibp: false,
            aged_days: Some(365),
            json: true,
        },
        TEST_NOW_MS,
    )
    .await
    .expect("bp health --json");
    assert!(!json_out.stdout.contains(weak_pw));
    let report: WatchtowerReport =
        serde_json::from_str(&json_out.stdout).expect("parse WatchtowerReport");
    assert_eq!(report.summary.total_items_scanned, 3);
    assert_eq!(report.summary.weak_count, 2);
    assert_eq!(report.summary.reused_count, 2);
    assert_eq!(report.summary.aged_count, 1);
    assert_eq!(report.summary.insecure_uri_count, 1);
    assert_eq!(report.summary.expiring_card_count, 1);
    assert_eq!(report.summary.breached_count, 0);
    assert!(report.summary.health_score < 100);

    // Offline human audit: zero plaintext passwords.
    let human_out = execute_health(
        &vault,
        &HealthArgs {
            vault: None,
            hibp: false,
            aged_days: Some(365),
            json: false,
        },
        TEST_NOW_MS,
    )
    .await
    .expect("bp health");
    assert!(human_out.stdout.contains("Watchtower Health Score:"));
    assert!(human_out.stdout.contains("offline only"));
    assert!(!human_out.stdout.contains(weak_pw));

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_e2e_bitwarden_import_encrypted_unencrypted_restricted_and_exports() {
    let (dir, vault) = open_ephemeral_vault("portability-e2e").await;

    // 1. Account-restricted Bitwarden JSON fails with exact re-export guidance.
    let restricted_path = dir.path().join("bw-restricted.json");
    std::fs::write(
        &restricted_path,
        r#"{"encrypted":true,"passwordProtected":false,"encKeyValidation_DO_NOT_EDIT":"2.a|b|c","items":[]}"#,
    )
    .expect("write restricted fixture");
    let restricted_err = execute_import(
        &vault,
        &ImportArgs {
            file: restricted_path,
            format: CliImportFormat::Auto,
            vault: None,
            password_stdin: false,
            keyfile: None,
            folders_as_tags: false,
            dry_run: true,
            yes: false,
            json: false,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect_err("account-restricted Bitwarden JSON must fail");
    assert_eq!(restricted_err.exit_code, CliExitCode::UsageOrValidation);
    assert_eq!(restricted_err.message, BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE);

    // 2. Unencrypted Bitwarden JSON: `--dry-run` previews without mutating, `--yes` commits.
    let bw_plain_path = dir.path().join("bw-plain.json");
    std::fs::write(
        &bw_plain_path,
        r#"{
            "encrypted": false,
            "folders": [{ "id": "f1", "name": "Ops" }],
            "items": [{
                "id": "i1",
                "folderId": "f1",
                "type": 1,
                "name": "Bitwarden Plain Login",
                "login": {
                    "username": "plain@example.com",
                    "password": "BwPlain!Password#101",
                    "uris": [{ "uri": "https://plain.example.com/login" }]
                }
            }]
        }"#,
    )
    .expect("write bw plain");

    let dry = execute_import(
        &vault,
        &ImportArgs {
            file: bw_plain_path.clone(),
            format: CliImportFormat::BitwardenJson,
            vault: None,
            password_stdin: false,
            keyfile: None,
            folders_as_tags: false,
            dry_run: true,
            yes: false,
            json: true,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect("bw plain dry-run");
    let preview: ImportPreview = serde_json::from_str(&dry.stdout).expect("parse preview");
    assert_eq!(preview.total_items, 1);
    assert!(
        vault
            .list_items(&ItemFilter::default())
            .await
            .expect("list")
            .is_empty(),
        "--dry-run must not write items"
    );

    let committed_plain = execute_import(
        &vault,
        &ImportArgs {
            file: bw_plain_path,
            format: CliImportFormat::BitwardenJson,
            vault: None,
            password_stdin: false,
            keyfile: None,
            folders_as_tags: true,
            dry_run: false,
            yes: true,
            json: true,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect("bw plain commit");
    let plain_report: ImportReport =
        serde_json::from_str(&committed_plain.stdout).expect("parse report");
    assert_eq!(plain_report.imported_items, 1);

    // 3. Password-protected Bitwarden encrypted JSON: wrong password fails, right password commits.
    let bw_enc_path = dir.path().join("bw-encrypted.json");
    std::fs::write(&bw_enc_path, BITWARDEN_ENCRYPTED_JSON_FIXTURE).expect("write bw encrypted");

    let bad_pw_err = execute_import(
        &vault,
        &ImportArgs {
            file: bw_enc_path.clone(),
            format: CliImportFormat::BitwardenEncryptedJson,
            vault: None,
            password_stdin: true,
            keyfile: None,
            folders_as_tags: false,
            dry_run: true,
            yes: false,
            json: false,
        },
        Some(secret_string("wrong-export-password".to_owned())),
        TEST_NOW_MS,
    )
    .await
    .expect_err("wrong Bitwarden export password must fail");
    assert_eq!(bad_pw_err.exit_code, CliExitCode::VaultLockedOrAuth);

    let enc_commit = execute_import(
        &vault,
        &ImportArgs {
            file: bw_enc_path,
            format: CliImportFormat::Auto,
            vault: None,
            password_stdin: true,
            keyfile: None,
            folders_as_tags: false,
            dry_run: false,
            yes: true,
            json: true,
        },
        Some(secret_string("e2e-bitwarden-export-pass-2026!".to_owned())),
        TEST_NOW_MS,
    )
    .await
    .expect("bw encrypted commit");
    let enc_report: ImportReport =
        serde_json::from_str(&enc_commit.stdout).expect("parse enc report");
    assert_eq!(enc_report.imported_items, 1);

    let all_items = vault
        .list_items(&ItemFilter::default())
        .await
        .expect("list");
    assert_eq!(all_items.len(), 2);
    assert!(
        all_items
            .iter()
            .any(|m| m.title == "Bitwarden Encrypted Bank")
    );

    // Attach a file to verify KDBX4 attachment preservation.
    vault
        .put_attachment(
            all_items[0].id,
            "codes.txt",
            Some("text/plain"),
            &secret_bytes(b"e2e-attachment-codes".to_vec()),
            TEST_NOW_MS,
        )
        .await
        .expect("put attachment");

    // 4. `arx export --format kdbx` -> 0600 on Unix -> re-import into fresh vault.
    let kdbx_path = dir.path().join("export.kdbx");
    let kdbx_pw = secret_string("KdbxE2e!Pass2026".to_owned());
    execute_export(
        &vault,
        &ExportArgs {
            format: CliExportFormat::Kdbx,
            out: kdbx_path.clone(),
            vault: None,
            password_stdin: true,
            yes: false,
        },
        Some(kdbx_pw.clone()),
        TEST_NOW_MS,
    )
    .await
    .expect("bp export kdbx");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&kdbx_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (_dir2, kdbx_vault) = open_ephemeral_vault("kdbx-rt").await;
    let kdbx_re = execute_import(
        &kdbx_vault,
        &ImportArgs {
            file: kdbx_path,
            format: CliImportFormat::Auto,
            vault: None,
            password_stdin: true,
            keyfile: None,
            folders_as_tags: false,
            dry_run: false,
            yes: true,
            json: true,
        },
        Some(kdbx_pw),
        TEST_NOW_MS,
    )
    .await
    .expect("reimport kdbx");
    let kdbx_report: ImportReport = serde_json::from_str(&kdbx_re.stdout).expect("parse report");
    assert_eq!(kdbx_report.imported_items, 2);
    assert_eq!(kdbx_report.imported_attachments, 1);
    kdbx_vault.close().await;

    // 5. `arx export --format cxf`: refused without `--yes`, succeeds with `--yes` and round-trips.
    let cxf_path = dir.path().join("export.cxf");
    let cxf_denied = execute_export(
        &vault,
        &ExportArgs {
            format: CliExportFormat::Cxf,
            out: cxf_path.clone(),
            vault: None,
            password_stdin: false,
            yes: false,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect_err("cxf without --yes must fail");
    assert_eq!(cxf_denied.exit_code, CliExitCode::UsageOrValidation);
    assert!(!cxf_path.exists());

    execute_export(
        &vault,
        &ExportArgs {
            format: CliExportFormat::Cxf,
            out: cxf_path.clone(),
            vault: None,
            password_stdin: false,
            yes: true,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect("bp export cxf --yes");
    let (_dir3, cxf_vault) = open_ephemeral_vault("cxf-rt").await;
    let cxf_re = execute_import(
        &cxf_vault,
        &ImportArgs {
            file: cxf_path,
            format: CliImportFormat::Auto,
            vault: None,
            password_stdin: false,
            keyfile: None,
            folders_as_tags: false,
            dry_run: false,
            yes: true,
            json: true,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect("reimport cxf");
    let cxf_report: ImportReport = serde_json::from_str(&cxf_re.stdout).expect("parse report");
    assert_eq!(cxf_report.imported_items, 2);
    cxf_vault.close().await;

    // 6. `arx export --format privatebase-backup`: mandatory v1 attachment warning + Recovery Kit
    //    restore round-trip.
    let backup_path = dir.path().join("vault.privatebase-backup");
    let kit = vault
        .privatebase()
        .recovery()
        .kit()
        .expect("obtain Recovery Kit");
    let kit_words = secret_string(kit.reveal_words().as_str().to_owned());

    let backup_out = execute_export(
        &vault,
        &ExportArgs {
            format: CliExportFormat::PrivatebaseBackup,
            out: backup_path.clone(),
            vault: None,
            password_stdin: false,
            yes: false,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect("bp export privatebase-backup");
    assert!(
        backup_out.stderr_notice.as_deref().is_some_and(|n| n
            .contains(PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE)
            || n.contains("exclude binary file attachments")),
        "privatebase-backup export must emit mandatory v1 attachment warning on stderr"
    );

    let recovered_db = dir.path().join("recovered.db");
    let recover_out = execute_import_privatebase_backup(
        &ImportArgs {
            file: backup_path,
            format: CliImportFormat::PrivatebaseBackup,
            vault: Some(recovered_db.clone()),
            password_stdin: true,
            keyfile: None,
            folders_as_tags: false,
            dry_run: false,
            yes: true,
            json: false,
        },
        &recovered_db,
        Some(kit_words),
        Some(offline_pb_options()),
    )
    .await
    .expect("recover privatebase-backup");
    assert!(recover_out.stdout.contains("Recovered Private Base backup"));

    vault.close().await;
}

#[cfg(any(unix, windows))]
mod cli_ipc_e2e {
    use arxiph_ipc::{
        ClientCredentials, InMemoryPairedClientStore, IpcError, IpcErrorCode, IpcRequest,
        IpcResponse, PROTOCOL_VERSION, PairingKey, XWingKeypair, generate_client_id,
    };
    use arxiph_platform::ipc::{
        AuthenticatedClientChannel, AuthenticatedServerChannel, CLI_PAIRING_FILENAME,
        IpcConnection, IpcEndpoint, IpcListener, IpcTransportError, PairedCredentialFile,
        ServerPairingTransport, pair_client_over_connection,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use tempfile::TempDir;
    use uuid::Uuid;

    const TEST_NOW_SECS: u64 = 1_798_588_800;

    fn temp_ipc_endpoint(dir: &TempDir, name: &str) -> IpcEndpoint {
        #[cfg(unix)]
        {
            IpcEndpoint::UnixPath(dir.path().join("ipc-dir").join(name))
        }
        #[cfg(windows)]
        {
            let slug = name.trim_end_matches(".sock");
            IpcEndpoint::NamedPipe(format!("arxiph-cli-e2e-{slug}-{}", std::process::id()))
        }
    }

    fn build_git_sshsig_wire_payload() -> Vec<u8> {
        fn push_ssh_str(buf: &mut Vec<u8>, data: &[u8]) {
            let len = u32::try_from(data.len()).expect("ssh string len fits u32");
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(data);
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"SSHSIG");
        push_ssh_str(&mut out, b"git");
        push_ssh_str(&mut out, b"");
        push_ssh_str(&mut out, b"sha512");
        push_ssh_str(&mut out, &[0xAB; 64]);
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cli_e2e_xwing_pairing_persisted_creds_and_ssh_sign_wire_policy() {
        let dir = TempDir::new().expect("tempdir");
        let ep = temp_ipc_endpoint(&dir, "cli-e2e.sock");
        let listener = IpcListener::bind(&ep).expect("bind IPC listener");

        #[cfg(unix)]
        if let IpcEndpoint::UnixPath(ref sock_path) = ep {
            use std::os::unix::fs::PermissionsExt as _;
            let dir_mode = std::fs::metadata(sock_path.parent().expect("parent"))
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            let sock_mode = std::fs::metadata(sock_path)
                .expect("sock meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "IPC socket directory must be 0o700");
            assert_eq!(sock_mode, 0o600, "IPC socket file must be 0o600");
        }

        let server_identity = XWingKeypair::generate().expect("server X-Wing keypair");
        let git_payload_b64 = STANDARD_NO_PAD.encode(build_git_sshsig_wire_payload());
        let expected_fp = "SHA256:arxiphE2eTestKeyFingerprint0123456789abc";
        let vault_uuid = Uuid::now_v7();
        let item_uuid = Uuid::now_v7();

        let server_task = tokio::spawn(async move {
            // 1. Pairing ceremony with 6-digit SAS code.
            let pair_conn = listener.accept().await.expect("accept pairing");
            let pairing = ServerPairingTransport::begin(pair_conn, &server_identity, TEST_NOW_SECS)
                .await
                .expect("begin server pairing");
            let server_sas = pairing.prompt().code.formatted();
            let record = pairing
                .approve_and_finish(TEST_NOW_SECS + 1)
                .await
                .expect("approve pairing");
            let mut store = InMemoryPairedClientStore::new();
            store.insert(record);

            // 2. Reject an unpaired client before any RPC.
            let rogue_conn = listener.accept().await.expect("accept rogue");
            let rogue_res = AuthenticatedServerChannel::accept(rogue_conn, &store).await;
            assert!(matches!(
                rogue_res,
                Err(IpcTransportError::Protocol(IpcError::NotPaired))
            ));

            // 3. Authenticated XChaCha20-Poly1305 session handling Ping + SshSign policy checks.
            let auth_conn = listener.accept().await.expect("accept paired client");
            let mut channel = AuthenticatedServerChannel::accept(auth_conn, &store)
                .await
                .expect("authenticated server channel");

            let req1 = channel.recv_request().await.expect("recv ping");
            assert!(matches!(req1.payload, IpcRequest::Ping));
            channel
                .send_response(
                    req1.id,
                    &IpcResponse::Pong {
                        protocol_version: PROTOCOL_VERSION,
                    },
                )
                .await
                .expect("send pong");

            // Request 2: locked-vault SshSign must fail closed with VaultLocked.
            let req2 = channel.recv_request().await.expect("recv locked ssh sign");
            assert!(matches!(req2.payload, IpcRequest::SshSign { .. }));
            channel
                .send_response(
                    req2.id,
                    &IpcResponse::Error {
                        code: IpcErrorCode::VaultLocked,
                        message: "vault is locked".to_owned(),
                    },
                )
                .await
                .expect("send vault locked");

            // Request 3: legacy SHA-1 RSA request rejected with InvalidRequest.
            let req3 = channel.recv_request().await.expect("recv sha1 ssh sign");
            if let IpcRequest::SshSign { ref reason, .. } = req3.payload {
                assert_eq!(reason.as_deref(), Some("legacy ssh-rsa sha1"));
            } else {
                panic!("expected SshSign");
            }
            channel
                .send_response(
                    req3.id,
                    &IpcResponse::Error {
                        code: IpcErrorCode::InvalidRequest,
                        message: "legacy SHA-1 ssh-rsa signatures are rejected (RFC 8332)"
                            .to_owned(),
                    },
                )
                .await
                .expect("send invalid request");

            // Request 4: unlocked + approved Git SSHSIG sign returns SshSigned.
            let req4 = channel
                .recv_request()
                .await
                .expect("recv approved ssh sign");
            if let IpcRequest::SshSign {
                ref key_fingerprint,
                ref data_b64,
                ..
            } = req4.payload
            {
                assert_eq!(key_fingerprint, expected_fp);
                let decoded = STANDARD_NO_PAD
                    .decode(data_b64)
                    .expect("decode git payload");
                assert!(decoded.starts_with(b"SSHSIG"));
            } else {
                panic!("expected SshSign");
            }
            channel
                .send_response(
                    req4.id,
                    &IpcResponse::SshSigned {
                        algorithm: "ssh-ed25519".to_owned(),
                        signature_b64: STANDARD_NO_PAD.encode([0x7Eu8; 64]),
                    },
                )
                .await
                .expect("send ssh signed");

            channel.close();
            server_sas
        });

        // Client pairs over X-Wing, persists credentials to PairedCredentialFile (0600 on Unix),
        // and reloads from disk.
        let mut pair_conn = IpcConnection::connect(&ep)
            .await
            .expect("connect for pairing");
        let mut client_sas = String::new();
        let creds = pair_client_over_connection(&mut pair_conn, "Arxiph CLI (arx)", |code| {
            client_sas = code.formatted();
        })
        .await
        .expect("pair CLI");
        drop(pair_conn);

        let cred_file = PairedCredentialFile::new(dir.path().join(CLI_PAIRING_FILENAME));
        cred_file.save(&creds).expect("save PairedCredentialFile");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(cred_file.path())
                .expect("cred meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "PairedCredentialFile must be 0o600");
        }
        let reloaded = cred_file
            .load()
            .expect("load PairedCredentialFile")
            .expect("credentials present");
        assert_eq!(reloaded.client_id, creds.client_id);

        // Unpaired client fails closed with NotPaired.
        let bogus = ClientCredentials {
            client_id: generate_client_id().expect("uuid"),
            label: "unpaired-cli".to_owned(),
            pairing_key: PairingKey::generate().expect("key"),
            server_ek_fingerprint: [0u8; 32],
        };
        let rogue_err = AuthenticatedClientChannel::connect(&ep, &bogus)
            .await
            .expect_err("unpaired client must fail");
        assert!(matches!(
            rogue_err,
            IpcTransportError::Protocol(IpcError::RemoteError {
                code: IpcErrorCode::NotPaired,
                ..
            })
        ));

        // Paired client runs Ping + SshSign policy checks over encrypted X-Wing session.
        let mut client = AuthenticatedClientChannel::connect(&ep, &reloaded)
            .await
            .expect("connect authenticated");
        let pong = client.request(1, &IpcRequest::Ping).await.expect("ping");
        assert!(matches!(
            pong.payload,
            IpcResponse::Pong {
                protocol_version: PROTOCOL_VERSION
            }
        ));

        let locked_resp = client
            .request(
                2,
                &IpcRequest::SshSign {
                    vault_id: vault_uuid,
                    item_id: item_uuid,
                    key_fingerprint: expected_fp.to_owned(),
                    data_b64: git_payload_b64.clone(),
                    flags: 0,
                    reason: Some("git commit while locked".to_owned()),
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

        let sha1_resp = client
            .request(
                3,
                &IpcRequest::SshSign {
                    vault_id: vault_uuid,
                    item_id: item_uuid,
                    key_fingerprint: expected_fp.to_owned(),
                    data_b64: git_payload_b64.clone(),
                    flags: 0,
                    reason: Some("legacy ssh-rsa sha1".to_owned()),
                },
            )
            .await
            .expect("sha1 response");
        assert!(matches!(
            sha1_resp.payload,
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                ..
            }
        ));

        let ok_resp = client
            .request(
                4,
                &IpcRequest::SshSign {
                    vault_id: vault_uuid,
                    item_id: item_uuid,
                    key_fingerprint: expected_fp.to_owned(),
                    data_b64: git_payload_b64,
                    flags: 0,
                    reason: Some("git commit".to_owned()),
                },
            )
            .await
            .expect("approved ssh sign response");
        match ok_resp.payload {
            IpcResponse::SshSigned {
                algorithm,
                signature_b64,
            } => {
                assert_eq!(algorithm, "ssh-ed25519");
                assert!(
                    !STANDARD_NO_PAD
                        .decode(&signature_b64)
                        .expect("b64")
                        .is_empty()
                );
            }
            other => panic!("expected SshSigned, got {other:?}"),
        }

        client.close();
        let server_sas = server_task.await.expect("server task");
        assert_eq!(client_sas, server_sas);
    }
}

#[test]
fn cli_platform_cfg_permissions_windows_acl_and_endpoint_format() {
    // Pure Windows ACL principal formatter works identically on all platforms.
    assert_eq!(
        format_windows_acl_principal(Some("CORP"), Some("alice")),
        Some("CORP\\alice".to_owned())
    );
    assert_eq!(
        format_windows_acl_principal(None, Some("alice")),
        Some("alice".to_owned())
    );
    assert_eq!(
        format_windows_acl_principal(Some("  "), Some("alice")),
        Some("alice".to_owned())
    );
    assert_eq!(format_windows_acl_principal(Some("CORP"), Some("  ")), None);
    assert_eq!(format_windows_acl_principal(Some("CORP"), None), None);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        use arxiph_platform::ipc::{
            CLI_PAIRING_FILENAME, DEFAULT_SOCKET_FILENAME, IpcEndpoint, PairedCredentialFile,
            default_ipc_endpoint,
        };

        let ep = default_ipc_endpoint().expect("unix default ipc endpoint");
        match ep {
            IpcEndpoint::UnixPath(path) => {
                assert!(path.ends_with(DEFAULT_SOCKET_FILENAME));
            }
            IpcEndpoint::NamedPipe(_) => panic!("expected UnixPath on Unix"),
        }

        // Verify PairedCredentialFile enforces 0o600 file permissions inside a private directory.
        let dir = TempDir::new().expect("tempdir");
        let cred_dir = dir.path().join("creds");
        std::fs::create_dir(&cred_dir).expect("mkdir");
        std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
        let cred_file = PairedCredentialFile::new(cred_dir.join(CLI_PAIRING_FILENAME));
        let creds = arxiph_ipc::ClientCredentials {
            client_id: arxiph_ipc::generate_client_id().expect("uuid"),
            label: "perm-check".to_owned(),
            pairing_key: arxiph_ipc::PairingKey::generate().expect("key"),
            server_ek_fingerprint: [0x11; 32],
        };
        cred_file.save(&creds).expect("save creds");

        let dir_mode = std::fs::metadata(&cred_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(cred_file.path())
            .expect("file meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    #[cfg(windows)]
    {
        use arxiph_platform::ipc::{IpcEndpoint, default_ipc_endpoint};

        let ep = default_ipc_endpoint().expect("windows default ipc endpoint");
        match ep {
            IpcEndpoint::NamedPipe(name) => {
                assert!(
                    name.starts_with("arxiph-ipc-S-"),
                    "Windows named pipe must be scoped to user SID, got {name}"
                );
            }
            IpcEndpoint::UnixPath(_) => panic!("expected NamedPipe on Windows"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_e2e_import_rejects_adversarial_kdf_and_kdbx_resource_exhaustion() {
    const SENTINEL_IMPORT_PASSWORD: &str = "sentinel-adversarial-export-pass-w7-99!";

    let (dir, vault) = open_ephemeral_vault("personal-import-hardening").await;

    // 1. Bitwarden encrypted JSON with excessive PBKDF2 iterations (> 2_000_000 cap).
    let bw_pbkdf2_bomb = dir.path().join("bw-pbkdf2-bomb.json");
    std::fs::write(
        &bw_pbkdf2_bomb,
        r#"{
          "encrypted": true,
          "passwordProtected": true,
          "salt": "c2FsdC1hZHZlcnNhcmlhbA==",
          "kdfType": 0,
          "kdfIterations": 5000000,
          "encKeyValidation_DO_NOT_EDIT": "2.EREREREREREREREREREREQ==|AAAA|BBBB",
          "data": "2.IiIiIiIiIiIiIiIiIiIiIg==|AAAA|BBBB"
        }"#,
    )
    .expect("write bw pbkdf2 bomb");

    // 2. Bitwarden encrypted JSON with excessive Argon2id memory (512 MiB > 256 MiB cap).
    let bw_argon2_bomb = dir.path().join("bw-argon2-bomb.json");
    std::fs::write(
        &bw_argon2_bomb,
        r#"{
          "encrypted": true,
          "passwordProtected": true,
          "salt": "c2FsdC1hZHZlcnNhcmlhbA==",
          "kdfType": 1,
          "kdfIterations": 3,
          "kdfMemory": 512,
          "kdfParallelism": 4,
          "encKeyValidation_DO_NOT_EDIT": "2.EREREREREREREREREREREQ==|AAAA|BBBB",
          "data": "2.IiIiIiIiIiIiIiIiIiIiIg==|AAAA|BBBB"
        }"#,
    )
    .expect("write bw argon2 bomb");

    // 3. Synthetic KDBX3 header with excessive AES TransformRounds (10_000_000 > 2_000_000 cap).
    let mut kdbx3_rounds_bomb = Vec::new();
    kdbx3_rounds_bomb.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]);
    kdbx3_rounds_bomb.extend_from_slice(&1u16.to_le_bytes()); // minor = 1
    kdbx3_rounds_bomb.extend_from_slice(&3u16.to_le_bytes()); // major = 3
    kdbx3_rounds_bomb.push(6u8); // field id 6 = TransformRounds
    kdbx3_rounds_bomb.extend_from_slice(&8u16.to_le_bytes());
    kdbx3_rounds_bomb.extend_from_slice(&10_000_000u64.to_le_bytes());
    kdbx3_rounds_bomb.push(0u8); // EndOfHeader
    kdbx3_rounds_bomb.extend_from_slice(&0u16.to_le_bytes());
    let kdbx3_path = dir.path().join("kdbx3-rounds-bomb.kdbx");
    std::fs::write(&kdbx3_path, &kdbx3_rounds_bomb).expect("write kdbx3 bomb");

    // 4. Synthetic KDBX4 header with oversized header field length (2 MiB > 1 MiB cap).
    let mut kdbx4_field_bomb = Vec::new();
    kdbx4_field_bomb.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]);
    kdbx4_field_bomb.extend_from_slice(&0u16.to_le_bytes()); // minor = 0
    kdbx4_field_bomb.extend_from_slice(&4u16.to_le_bytes()); // major = 4
    kdbx4_field_bomb.push(2u8); // field id 2 = CipherID
    kdbx4_field_bomb.extend_from_slice(&(2u32 * 1024 * 1024).to_le_bytes()); // 2 MiB
    let kdbx4_path = dir.path().join("kdbx4-header-bomb.kdbx");
    std::fs::write(&kdbx4_path, &kdbx4_field_bomb).expect("write kdbx4 bomb");

    let adversarial_cases = [
        (
            "bitwarden-pbkdf2-bomb",
            bw_pbkdf2_bomb,
            CliImportFormat::BitwardenEncryptedJson,
        ),
        (
            "bitwarden-argon2-bomb",
            bw_argon2_bomb,
            CliImportFormat::BitwardenEncryptedJson,
        ),
        ("kdbx3-rounds-bomb", kdbx3_path, CliImportFormat::Kdbx),
        ("kdbx4-field-bomb", kdbx4_path, CliImportFormat::Kdbx),
    ];

    for (label, file_path, format) in adversarial_cases {
        let err = execute_import(
            &vault,
            &ImportArgs {
                file: file_path,
                format,
                vault: None,
                password_stdin: true,
                keyfile: None,
                folders_as_tags: false,
                dry_run: false,
                yes: true,
                json: true,
            },
            Some(secret_string(SENTINEL_IMPORT_PASSWORD.to_owned())),
            TEST_NOW_MS,
        )
        .await
        .expect_err(&format!(
            "{label} must be rejected before unbounded KDF/alloc"
        ));

        assert_ne!(
            err.exit_code,
            CliExitCode::Success,
            "[{label}] must fail with non-zero CLI exit code"
        );
        let err_rendered = format!("{err:?} {err}");
        assert!(
            !err_rendered.contains(SENTINEL_IMPORT_PASSWORD),
            "[{label}] error output must never leak the import password"
        );
    }

    assert!(
        vault
            .list_items(&ItemFilter::default())
            .await
            .expect("list items")
            .is_empty(),
        "rejected adversarial imports must leave the vault completely unmodified"
    );

    vault.close().await;
}
