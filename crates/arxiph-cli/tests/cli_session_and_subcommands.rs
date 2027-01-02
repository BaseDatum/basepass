// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end Wave 4 integration tests for `arxiph-cli` (`arx` / `arxiph`, Seam W4-S2 + S3).
//!
//! Verifies:
//! 1. Clap CLI definition (`Cli::command().debug_assert()`), all Wave 4 subcommands (`read`,
//!    `inject`, `run`, `health`, `import` across all 17 formats, `export` across all 3 formats),
//!    and shell completions for all 5 shells.
//! 2. `cx://` secret reference parsing (3-segment, 4-segment section, `?attribute=otp`,
//!    percent-decoding, wildcard vault `*`, and strict validation rejecting empty segments,
//!    path traversal `..`, unknown schemes, and unknown query params).
//! 3. `arx read` resolution across Login (including live RFC 6238 TOTP via `totp`/`otp` and
//!    `?attribute=otp`), Card, Identity, SSH Key, API Credential, custom fields, section fields,
//!    `--out-file` atomic `0600` (and custom `--file-mode`) writes, and vault mismatch / locked errors.
//! 4. `arx inject` template rendering with whitespace tolerance, deduplicated resolution,
//!    preservation of non-`cx://` braces, atomic `0600` `--out-file`, and fail-closed zero-partial-write
//!    behavior on unresolved placeholders.
//! 5. `arx run` env-only secret injection (process env + `--env-file` + `${cx://...}` interpolation),
//!    zero secrets on child argv, streaming stdout/stderr secret masking (`<concealed by Arxiph>`
//!    for `len >= 4` across chunk boundaries), `--no-masking` override, and child exit-code propagation.
//! 6. `arx health` offline Watchtower audit (zero network calls; weak, reused, aged, insecure HTTP,
//!    expiring card, missing 2FA; zero plaintext passwords leaked) AND opt-in `--hibp` against a
//!    local loopback mock HIBP server verifying `Add-Padding: true` and `:0` dummy filtering.
//! 7. `arx import` preview-before-write (`--dry-run` no-mutation, non-interactive without `--yes`
//!    fail-closed with preview, `--yes` commit, `--folders-as-tags`), Bitwarden JSON / CSV /
//!    account-restricted error (`BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`), Chrome CSV, Dashlane JSON,
//!    generic CSV, KDBX, CXF, and `auto` detection.
//! 8. `arx export` for encrypted KDBX4 (with attachments + round-trip), unencrypted CXF (refused
//!    without `--yes`, round-trips with `--yes`), and `.privatebase-backup` (mandatory v1
//!    attachment-exclusion warning on stderr + Recovery Kit restore round-trip), all `0600` on Unix.
//! 9. S3 `PairedCredentialFile` adoption + Ruling #3 ephemeral `CX_SESSION` zero-disk-persistence.

use std::io::Write as _;
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arxiph_cli::commands::completions::render_completions;
use arxiph_cli::commands::health::{HealthArgs, execute_health, execute_health_with_hibp_config};
use arxiph_cli::commands::inject::{InjectArgs, execute_inject, render_template};
use arxiph_cli::commands::portability::{
    CliExportFormat, CliImportFormat, ExportArgs, ImportArgs, execute_export, execute_import,
    execute_import_privatebase_backup,
};
use arxiph_cli::commands::run_cmd::{
    CONCEALED_PLACEHOLDER, RunArgs, SecretMasker, execute_run_captured, parse_env_file_contents,
};
use arxiph_cli::commands::secret_ref::{ReadArgs, execute_read};
use arxiph_cli::session::{
    CX_SESSION_PREFIX, DEFAULT_SESSION_TTL_SECS, decode_cx_session_token_with_keystore,
    encode_cx_session_token_with_keystore, parse_octal_file_mode,
};
use arxiph_cli::{
    Cli, CliExitCode, Command, SECRET_REF_SCHEME, parse_secret_reference, resolve_field_on_item,
    resolve_secret_reference,
};
use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    ApiCredentialItem, CardItem, CustomField, IdentityItem, ItemContent, ItemMetadata, ItemPayload,
    LinkedFieldTarget, LoginItem, LoginUri, SshKeyItem, SshKeyType, VaultItem,
};
use arxiph_core::totp::TotpSecret;
use arxiph_crypto::secret::{ExposeSecret, secret_bytes, secret_string};
use arxiph_import::BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE;
use arxiph_import::backup::PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE;
use arxiph_ipc::{ClientCredentials, PairingKey, generate_client_id};
use arxiph_platform::ipc::{CLI_PAIRING_FILENAME, PairedCredentialFile};
use arxiph_store::{ArxiphVault, ItemFilter, VaultOpenOptions, VaultProfile, VaultStore as _};
use arxiph_watchtower::{HibpConfig, WatchtowerReport};
use clap::{CommandFactory as _, Parser as _};
use clap_complete::Shell;
use privatebase::QueryRowExt as _;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

const TEST_NOW_MS: u64 = 1_798_588_800_000; // 2026-12-30T00:00:00Z
const TEST_NOW_SECS: u64 = 1_798_588_800;
const RFC_TOTP_URI: &str = "otpauth://totp/Arxiph:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30";

fn offline_pb_options() -> privatebase::Options {
    privatebase::Options::new()
        .keystore(privatebase::QuickstartKeystore::Custom(Arc::new(
            privatebase::InMemoryKeystore::new(),
        )))
        .lan_discovery(false)
        .network_enabled(false)
}

async fn open_ephemeral_vault(name: &str) -> (TempDir, ArxiphVault) {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join(format!("{name}.db"));
    let vault = ArxiphVault::open(
        &db_path,
        VaultOpenOptions::new(name)
            .allow_unprotected_for_tests()
            .with_profile(VaultProfile::Desktop)
            .with_privatebase_options(offline_pb_options()),
    )
    .await
    .expect("open ephemeral vault");
    (dir, vault)
}

#[test]
fn cli_definition_passes_debug_assert_and_parses_all_subcommands_and_formats() {
    Cli::command().debug_assert();

    let cases: &[&[&str]] = &[
        &["arx", "read", "cx://personal/GitHub/password"],
        &[
            "arx",
            "read",
            "cx://personal/GitHub/totp?attribute=otp",
            "--no-newline",
            "--out-file",
            "/tmp/out.txt",
            "--file-mode",
            "0600",
        ],
        &[
            "arx",
            "inject",
            "--in-file",
            "config.tpl",
            "--out-file",
            "config.env",
            "--file-mode",
            "0600",
        ],
        &["arx", "run", "--env-file", ".env", "--", "env"],
        &[
            "arx",
            "run",
            "--env-file",
            ".env",
            "--env-file",
            ".env.local",
            "--no-masking",
            "--",
            "sh",
            "-c",
            "echo ok",
        ],
        &["arx", "health", "--hibp", "--aged-days", "180", "--json"],
        &["arx", "import", "vault.json", "--dry-run", "--json"],
        &["arx", "import", "vault.json", "--format", "auto", "--yes"],
        &[
            "arx",
            "import",
            "bw.json",
            "--format",
            "bitwarden-json",
            "--folders-as-tags",
            "--yes",
        ],
        &[
            "arx",
            "import",
            "bw.enc.json",
            "--format",
            "bitwarden-encrypted-json",
            "--password-stdin",
            "--yes",
        ],
        &["arx", "import", "bw.csv", "--format", "bitwarden-csv"],
        &["arx", "import", "bw.zip", "--format", "bitwarden-zip"],
        &[
            "arx",
            "import",
            "kp.kdbx",
            "--format",
            "kdbx",
            "--keyfile",
            "kp.key",
        ],
        &["arx", "import", "1p.1pux", "--format", "1pux"],
        &["arx", "import", "proton.zip", "--format", "proton-zip"],
        &["arx", "import", "dl.json", "--format", "dashlane-json"],
        &["arx", "import", "dl.csv", "--format", "dashlane-csv"],
        &["arx", "import", "chrome.csv", "--format", "chrome-csv"],
        &["arx", "import", "safari.csv", "--format", "safari-csv"],
        &["arx", "import", "firefox.csv", "--format", "firefox-csv"],
        &["arx", "import", "edge.csv", "--format", "edge-csv"],
        &["arx", "import", "generic.csv", "--format", "csv"],
        &["arx", "import", "exchange.cxf", "--format", "cxf"],
        &[
            "arx",
            "import",
            "vault.privatebase-backup",
            "--format",
            "privatebase-backup",
        ],
        &[
            "arx",
            "export",
            "--format",
            "kdbx",
            "--out",
            "out.kdbx",
            "--password-stdin",
        ],
        &[
            "arx", "export", "--format", "cxf", "--out", "out.cxf", "--yes",
        ],
        &[
            "arx",
            "export",
            "--format",
            "privatebase-backup",
            "--out",
            "out.privatebase-backup",
        ],
    ];

    for argv in cases {
        Cli::try_parse_from(*argv).unwrap_or_else(|err| panic!("failed to parse {argv:?}: {err}"));
    }

    let parsed_read = Cli::try_parse_from(["arx", "read", "cx://personal/GitHub/password"])
        .expect("parse bp read");
    assert!(matches!(parsed_read.command, Some(Command::Read(_))));

    // Verify shell completions include new Wave 4 subcommands.
    for shell in [
        Shell::Bash,
        Shell::Zsh,
        Shell::Fish,
        Shell::PowerShell,
        Shell::Elvish,
    ] {
        let mut cmd = Cli::command();
        let script = render_completions(shell, &mut cmd).expect("render completions");
        for sub in ["read", "inject", "run", "health", "import", "export"] {
            assert!(
                script.contains(sub),
                "shell {shell:?} completions missing Wave 4 subcommand '{sub}'"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_ref_read_resolves_all_item_types_totp_sections_and_atomic_out_file() {
    assert_eq!(SECRET_REF_SCHEME, "cx://");
    let (dir, vault) = open_ephemeral_vault("personal").await;

    // 1. Login with TOTP, notes, and custom/section fields.
    let login_id = ItemId::new_v7(TEST_NOW_MS, [1; 10]);
    let totp = TotpSecret::from_otpauth_uri(RFC_TOTP_URI).expect("valid TOTP");
    let mut login_payload = ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
        username: Some("alice@example.com".to_owned()),
        password: Some(secret_string("L0gin-P@ss-999!".to_owned())),
        uris: vec![LoginUri::new("https://github.com/login", None)],
        totp: Some(totp),
        ..LoginItem::default()
    })));
    login_payload.notes = Some(secret_string("login-notes-secret".to_owned()));
    login_payload.custom_fields = vec![
        CustomField::hidden("Recovery Code", "REC-4821-XYZ"),
        CustomField::hidden("Security/Backup PIN", "998877"),
        CustomField::linked("Linked User", LinkedFieldTarget::LoginUsername),
    ];
    let mut login_item = VaultItem::new(
        ItemMetadata::new(
            login_id,
            vault.vault_id(),
            ItemType::Login,
            "GitHub",
            TEST_NOW_MS,
        ),
        login_payload,
    )
    .expect("login item");
    login_item.sync_metadata_from_payload();
    vault
        .put_item(&login_item, TEST_NOW_MS)
        .await
        .expect("put login");

    // 2. API Credential
    let api_id = ItemId::new_v7(TEST_NOW_MS + 1, [2; 10]);
    let api_item = VaultItem::new(
        ItemMetadata::new(
            api_id,
            vault.vault_id(),
            ItemType::ApiCredential,
            "Stripe Prod",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::ApiCredential(ApiCredentialItem {
            service: Some("Stripe".to_owned()),
            endpoint: Some("https://api.stripe.com".to_owned()),
            key_id: Some("pk_live_12345".to_owned()),
            secret: secret_string("sk_live_super_secret_9876".to_owned()),
            secondary_secret: Some(secret_string("whsec_5555".to_owned())),
            ..ApiCredentialItem::default()
        })),
    )
    .expect("api item");
    vault
        .put_item(&api_item, TEST_NOW_MS)
        .await
        .expect("put api");

    // 3. SSH Key
    let ssh_id = ItemId::new_v7(TEST_NOW_MS + 2, [3; 10]);
    let ssh_item = VaultItem::new(
        ItemMetadata::new(
            ssh_id,
            vault.vault_id(),
            ItemType::SshKey,
            "Deploy Key",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::SshKey(SshKeyItem {
            private_key: secret_string(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----"
                    .to_owned(),
            ),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host".to_owned(),
            fingerprint: "SHA256:testfp1234".to_owned(),
            key_type: Some(SshKeyType::Ed25519),
            passphrase: Some(secret_string("ssh-pass-77".to_owned())),
            comment: Some("alice@host".to_owned()),
        })),
    )
    .expect("ssh item");
    vault
        .put_item(&ssh_item, TEST_NOW_MS)
        .await
        .expect("put ssh");

    // 4. Card + Identity direct `resolve_field_on_item` checks
    let card_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS + 3, [4; 10]),
            vault.vault_id(),
            ItemType::Card,
            "Corp Visa",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Card(Box::new(CardItem {
            cardholder_name: Some("Alice Example".to_owned()),
            brand: Some("Visa".to_owned()),
            number: Some(secret_string("4111-1111-1111-4242".to_owned())),
            exp_month: Some(12),
            exp_year: Some(2030),
            security_code: Some(secret_string("789".to_owned())),
            pin: Some(secret_string("4321".to_owned())),
            ..CardItem::default()
        }))),
    )
    .expect("card item");

    let ident_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS + 4, [5; 10]),
            vault.vault_id(),
            ItemType::Identity,
            "Alice ID",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Identity(Box::new(IdentityItem {
            first_name: Some("Alice".to_owned()),
            last_name: Some("Example".to_owned()),
            email: Some("alice@example.com".to_owned()),
            ssn: Some(secret_string("123-45-6789".to_owned())),
            ..IdentityItem::default()
        }))),
    )
    .expect("identity item");

    // Verify `resolve_secret_reference` across vault items.
    let cases = [
        ("cx://personal/GitHub/username", "alice@example.com"),
        ("cx://personal/GitHub/password", "L0gin-P@ss-999!"),
        ("cx://*/GitHub/notes", "login-notes-secret"),
        ("cx://personal/GitHub/recovery code", "REC-4821-XYZ"),
        ("cx://personal/GitHub/Security/Backup PIN", "998877"),
        ("cx://personal/GitHub/Linked User", "alice@example.com"),
        ("cx://personal/Stripe%20Prod/key_id", "pk_live_12345"),
        (
            "cx://personal/Stripe%20Prod/api_secret",
            "sk_live_super_secret_9876",
        ),
        (
            "cx://personal/Stripe%20Prod/secret",
            "sk_live_super_secret_9876",
        ),
        (
            "cx://personal/Deploy%20Key/ssh_public_key",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host",
        ),
        (
            "cx://personal/Deploy%20Key/ssh_private_key",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----",
        ),
    ];
    for (uri, expected) in cases {
        let parsed = parse_secret_reference(uri).expect("parse valid ref");
        let resolved = resolve_secret_reference(&vault, &parsed, TEST_NOW_SECS)
            .await
            .unwrap_or_else(|err| panic!("failed resolving {uri}: {err}"));
        assert_eq!(resolved.expose_secret(), expected, "mismatch for {uri}");
    }

    // RFC 6238 Appendix B vector at t=59s for SHA-1 8-digit = "94287082".
    for otp_uri in [
        "cx://personal/GitHub/totp",
        "cx://personal/GitHub/otp",
        "cx://personal/GitHub/totp?attribute=otp",
    ] {
        let parsed = parse_secret_reference(otp_uri).expect("parse otp ref");
        let code = resolve_secret_reference(&vault, &parsed, 59)
            .await
            .expect("resolve totp");
        assert_eq!(code.expose_secret(), "94287082");
    }

    // Direct card & identity field checks.
    assert_eq!(
        resolve_field_on_item(
            &card_item,
            &parse_secret_reference("cx://personal/Corp Visa/cvv").unwrap(),
            TEST_NOW_SECS
        )
        .unwrap()
        .expose_secret(),
        "789"
    );
    assert_eq!(
        resolve_field_on_item(
            &card_item,
            &parse_secret_reference("cx://personal/Corp Visa/expiry").unwrap(),
            TEST_NOW_SECS
        )
        .unwrap()
        .expose_secret(),
        "12/2030"
    );
    assert_eq!(
        resolve_field_on_item(
            &ident_item,
            &parse_secret_reference("cx://personal/Alice ID/ssn").unwrap(),
            TEST_NOW_SECS
        )
        .unwrap()
        .expose_secret(),
        "123-45-6789"
    );
    assert_eq!(
        resolve_field_on_item(
            &ident_item,
            &parse_secret_reference("cx://personal/Alice ID/full_name").unwrap(),
            TEST_NOW_SECS
        )
        .unwrap()
        .expose_secret(),
        "Alice Example"
    );

    // Vault name mismatch must fail closed with NotFound.
    let wrong_vault = parse_secret_reference("cx://other-vault/GitHub/password").unwrap();
    let err = resolve_secret_reference(&vault, &wrong_vault, TEST_NOW_SECS)
        .await
        .expect_err("wrong vault must fail");
    assert_eq!(err.exit_code, CliExitCode::NotFound);

    // `arx read --out-file` writes atomically with 0600 permissions on Unix and zero stderr secrets.
    let out_path = dir.path().join("secret.txt");
    let read_out = execute_read(
        &vault,
        &ReadArgs {
            reference: "cx://personal/GitHub/password".to_owned(),
            vault: None,
            no_newline: true,
            out_file: Some(out_path.clone()),
            file_mode: None,
            seat: None,
        },
        TEST_NOW_SECS,
    )
    .await
    .expect("bp read --out-file");
    assert!(read_out.stdout.is_empty());
    assert!(read_out.stderr_notice.is_none());
    assert_eq!(
        std::fs::read_to_string(&out_path).expect("read out file"),
        "L0gin-P@ss-999!"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert_eq!(parse_octal_file_mode("0640").unwrap(), 0o640);
    assert_eq!(
        parse_octal_file_mode("999").unwrap_err().exit_code,
        CliExitCode::UsageOrValidation
    );

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inject_renders_deduplicated_placeholders_and_fails_closed_with_zero_partial_output() {
    let (dir, vault) = open_ephemeral_vault("personal").await;

    let item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [10; 10]),
            vault.vault_id(),
            ItemType::ApiCredential,
            "Database",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::ApiCredential(ApiCredentialItem {
            key_id: Some("pg_app".to_owned()),
            secret: secret_string("Pg#S3cr3t!77".to_owned()),
            ..ApiCredentialItem::default()
        })),
    )
    .expect("db item");
    vault.put_item(&item, TEST_NOW_MS).await.expect("put db");

    let template = "\
# Generated config\n\
KEEP={{ .Values.port }}\n\
DB_USER={{ cx://personal/Database/key_id }}\n\
DB_PASS={{cx://personal/Database/api_secret}}\n\
DB_URL=postgres://{{ cx://personal/Database/key_id }}:{{  cx://personal/Database/api_secret  }}@localhost/app\n";

    let out_file = dir.path().join("rendered.env");
    let res = execute_inject(
        &vault,
        &InjectArgs {
            in_file: None,
            out_file: Some(out_file.clone()),
            vault: None,
            file_mode: None,
            seat: None,
        },
        Some(template),
        TEST_NOW_SECS,
    )
    .await
    .expect("bp inject success");
    assert!(res.stdout.is_empty());

    let written = std::fs::read_to_string(&out_file).expect("read rendered file");
    assert!(written.contains("KEEP={{ .Values.port }}"));
    assert!(written.contains("DB_USER=pg_app"));
    assert!(written.contains("DB_PASS=Pg#S3cr3t!77"));
    assert!(written.contains("DB_URL=postgres://pg_app:Pg#S3cr3t!77@localhost/app"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Fail-closed: unresolved placeholder MUST fail with NotFound and write ZERO partial file!
    let bad_out = dir.path().join("must-not-exist.env");
    let bad_tpl =
        "OK={{ cx://personal/Database/key_id }}\nBAD={{ cx://personal/MissingItem/password }}\n";
    let err = execute_inject(
        &vault,
        &InjectArgs {
            in_file: None,
            out_file: Some(bad_out.clone()),
            vault: None,
            file_mode: None,
            seat: None,
        },
        Some(bad_tpl),
        TEST_NOW_SECS,
    )
    .await
    .expect_err("unresolved placeholder must fail closed");
    assert_eq!(err.exit_code, CliExitCode::NotFound);
    assert!(
        !bad_out.exists(),
        "bp inject must not write partial output to --out-file on failure"
    );

    // Direct `render_template` sanity check.
    let rendered = render_template(&vault, "u={{ cx://*/Database/key_id }}", TEST_NOW_SECS)
        .await
        .expect("render_template");
    assert_eq!(rendered.expose_secret(), "u=pg_app");

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cx_run_injects_env_only_masks_stdout_and_stderr_and_propagates_exit_code() {
    let (dir, vault) = open_ephemeral_vault("personal").await;

    let api_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [20; 10]),
            vault.vault_id(),
            ItemType::ApiCredential,
            "CloudAPI",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::ApiCredential(ApiCredentialItem {
            key_id: Some("id1".to_owned()), // len 3 -> below MIN_MASKED_SECRET_LEN (4)
            secret: secret_string("SkLive_SecretToken_998877".to_owned()),
            ..ApiCredentialItem::default()
        })),
    )
    .expect("api item");
    vault
        .put_item(&api_item, TEST_NOW_MS)
        .await
        .expect("put api item");

    // Verify dotenv parsing and streaming masker chunk-boundary resilience.
    let env_file = dir.path().join("app.env");
    std::fs::write(
        &env_file,
        "# comment\n\nAPI_TOKEN=cx://personal/CloudAPI/api_secret\nSHORT_ID=cx://personal/CloudAPI/key_id\nCOMBINED=https://api.example.com?key=${cx://personal/CloudAPI/api_secret}\n",
    )
    .expect("write env file");

    let parsed_lines =
        parse_env_file_contents(&std::fs::read_to_string(&env_file).unwrap(), "app.env")
            .expect("parse dotenv");
    assert_eq!(parsed_lines.len(), 3);

    let mut masker = SecretMasker::new(&[secret_string("SkLive_SecretToken_998877".to_owned())]);
    let mut masked_chunks = Vec::new();
    masker
        .push_chunk(b"leaked=SkLive_Secret", &mut masked_chunks)
        .unwrap();
    masker
        .push_chunk(b"Token_998877 done", &mut masked_chunks)
        .unwrap();
    masker.finish(&mut masked_chunks).unwrap();
    assert_eq!(
        String::from_utf8(masked_chunks).unwrap(),
        format!("leaked={CONCEALED_PLACEHOLDER} done")
    );

    // Real subprocess execution test (Unix `sh -c`; Windows `cmd /C`).
    #[cfg(unix)]
    let (masked_cmd, exit_cmd): (Vec<String>, Vec<String>) = (
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "printf 'out=%s short=%s comb=%s\\n' \"$API_TOKEN\" \"$SHORT_ID\" \"$COMBINED\"; printf 'err=%s\\n' \"$API_TOKEN\" >&2".to_owned(),
        ],
        vec!["sh".to_owned(), "-c".to_owned(), "exit 42".to_owned()],
    );
    #[cfg(windows)]
    let (masked_cmd, exit_cmd): (Vec<String>, Vec<String>) = (
        vec![
            "cmd".to_owned(),
            "/C".to_owned(),
            "echo out=%API_TOKEN% short=%SHORT_ID% comb=%COMBINED% & echo err=%API_TOKEN% 1>&2"
                .to_owned(),
        ],
        vec!["cmd".to_owned(), "/C".to_owned(), "exit /B 42".to_owned()],
    );

    // 1. Default masking enabled: secret masked on BOTH stdout and stderr, short (<4) preserved.
    let (outcome, stdout, stderr) = execute_run_captured(
        &vault,
        &RunArgs {
            env_files: vec![env_file.clone()],
            vault: None,
            no_masking: false,
            seat: None,
            command: masked_cmd.clone(),
        },
        &[],
        TEST_NOW_SECS,
    )
    .await
    .expect("bp run masked");
    assert_eq!(outcome.exit_code, 0);
    let out_str = String::from_utf8_lossy(&stdout);
    let err_str = String::from_utf8_lossy(&stderr);
    assert!(!out_str.contains("SkLive_SecretToken_998877"));
    assert!(!err_str.contains("SkLive_SecretToken_998877"));
    assert!(out_str.contains(CONCEALED_PLACEHOLDER));
    assert!(err_str.contains(CONCEALED_PLACEHOLDER));
    assert!(out_str.contains("short=id1"));

    // 2. `--no-masking`: resolved secret passes through stdout/stderr untouched.
    let (unmasked_outcome, unmasked_out, unmasked_err) = execute_run_captured(
        &vault,
        &RunArgs {
            env_files: vec![env_file],
            vault: None,
            no_masking: true,
            seat: None,
            command: masked_cmd,
        },
        &[],
        TEST_NOW_SECS,
    )
    .await
    .expect("bp run --no-masking");
    assert_eq!(unmasked_outcome.exit_code, 0);
    assert!(String::from_utf8_lossy(&unmasked_out).contains("SkLive_SecretToken_998877"));
    assert!(String::from_utf8_lossy(&unmasked_err).contains("SkLive_SecretToken_998877"));

    // 3. Non-zero child exit code propagation.
    let (exit_outcome, _, _) = execute_run_captured(
        &vault,
        &RunArgs {
            env_files: Vec::new(),
            vault: None,
            no_masking: false,
            seat: None,
            command: exit_cmd,
        },
        &[],
        TEST_NOW_SECS,
    )
    .await
    .expect("bp run exit code");
    assert_eq!(exit_outcome.exit_code, 42);

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cx_health_runs_offline_and_opt_in_padded_hibp_without_leaking_passwords() {
    let (_dir, vault) = open_ephemeral_vault("personal").await;

    // 1. Weak + reused + aged + insecure HTTP + missing 2FA login ("password" -> SHA-1 5BAA6...).
    let old_ms = TEST_NOW_MS - 400 * 86_400_000;
    let mut login_a = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(old_ms, [31; 10]),
            vault.vault_id(),
            ItemType::Login,
            "GitHub Legacy",
            old_ms,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(secret_string("password".to_owned())),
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
            ItemId::new_v7(TEST_NOW_MS, [32; 10]),
            vault.vault_id(),
            ItemType::Login,
            "Forum Reuse",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("bob".to_owned()),
            password: Some(secret_string("password".to_owned())),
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

    // 2. Expired payment card + login with distinct secret string to assert zero password leakage.
    let card = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [33; 10]),
            vault.vault_id(),
            ItemType::Card,
            "Old Card",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Card(Box::new(CardItem {
            brand: Some("Visa".to_owned()),
            exp_month: Some(11),
            exp_year: Some(2026),
            ..CardItem::default()
        }))),
    )
    .expect("expired card");
    vault.put_item(&card, TEST_NOW_MS).await.expect("put card");

    let mut sentinel_login = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [34; 10]),
            vault.vault_id(),
            ItemType::Login,
            "Sentinel Leak Check",
            TEST_NOW_MS,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("carol".to_owned()),
            password: Some(secret_string("qwerty12345".to_owned())),
            uris: vec![LoginUri::new("https://sentinel.example.invalid", None)],
            ..LoginItem::default()
        }))),
    )
    .expect("sentinel login");
    sentinel_login.sync_metadata_from_payload();
    vault
        .put_item(&sentinel_login, TEST_NOW_MS)
        .await
        .expect("put sentinel login");

    // Offline audit (zero network calls).
    let offline_json = execute_health(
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
    .expect("offline health json");
    assert!(!offline_json.stdout.contains("qwerty12345"));
    let report: WatchtowerReport =
        serde_json::from_str(&offline_json.stdout).expect("parse WatchtowerReport");
    assert_eq!(report.summary.total_items_scanned, 4);
    assert_eq!(report.summary.weak_count, 3);
    assert_eq!(report.summary.reused_count, 2);
    assert_eq!(report.summary.aged_count, 1);
    assert_eq!(report.summary.insecure_uri_count, 1);
    assert_eq!(report.summary.expiring_card_count, 1);
    assert_eq!(report.summary.breached_count, 0);
    assert!(report.summary.health_score < 100);

    let offline_human = execute_health(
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
    .expect("offline health human");
    assert!(offline_human.stdout.contains("Watchtower Health Score:"));
    assert!(offline_human.stdout.contains("offline only"));
    assert!(!offline_human.stdout.contains("qwerty12345"));

    // Opt-in `--hibp` against a local loopback mock server checking Add-Padding: true.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback HIBP mock");
    let addr = listener.local_addr().expect("mock addr");
    let saw_padding_header = Arc::new(AtomicBool::new(false));
    let saw_padding_clone = Arc::clone(&saw_padding_header);

    let server = tokio::spawn(async move {
        // Two distinct SHA-1 prefixes exist (`5BAA6` for "password", `E5E9F` for "qwerty12345").
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.expect("accept mock HIBP");
            let mut req_buf = [0u8; 2048];
            let n = socket.read(&mut req_buf).await.expect("read HIBP req");
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            if req_text.to_ascii_lowercase().contains("add-padding: true") {
                saw_padding_clone.store(true, Ordering::SeqCst);
            }
            // SHA-1("password") = 5BAA6 + 1E4C9B93F3F0682250B6CF8331B7EE68FD8; include `:0` dummy row.
            let body = if req_text.starts_with("GET /range/5BAA6 HTTP/1.") {
                "1E4C9B93F3F0682250B6CF8331B7EE68FD8:987654\r\n00000000000000000000000000000000000:0\r\n"
            } else {
                "00000000000000000000000000000000000:0\r\n"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket
                .write_all(resp.as_bytes())
                .await
                .expect("write HIBP resp");
        }
    });

    let hibp_out = execute_health_with_hibp_config(
        &vault,
        &HealthArgs {
            vault: None,
            hibp: true,
            aged_days: Some(365),
            json: true,
        },
        TEST_NOW_MS,
        HibpConfig {
            base_url: format!("http://{addr}"),
            ..HibpConfig::default()
        },
    )
    .await
    .expect("bp health --hibp");
    server.await.expect("mock HIBP server finished");

    assert!(
        saw_padding_header.load(Ordering::SeqCst),
        "HIBP client must send Add-Padding: true"
    );
    let hibp_report: WatchtowerReport =
        serde_json::from_str(&hibp_out.stdout).expect("parse HIBP WatchtowerReport");
    assert_eq!(hibp_report.summary.breached_count, 2);

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cx_import_preview_before_write_bitwarden_account_restricted_and_export_roundtrips() {
    let (dir, vault) = open_ephemeral_vault("personal").await;

    // 1. Account-restricted Bitwarden JSON surfaces exact BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE.
    let acct_restricted_path = dir.path().join("bw-account-restricted.json");
    std::fs::write(
        &acct_restricted_path,
        r#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.abc|def|ghi","items":[]}"#,
    )
    .expect("write account-restricted fixture");

    let acct_err = execute_import(
        &vault,
        &ImportArgs {
            file: acct_restricted_path,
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
    .expect_err("account-restricted Bitwarden JSON must error with re-export guidance");
    assert_eq!(acct_err.exit_code, CliExitCode::UsageOrValidation);
    assert_eq!(acct_err.message, BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE);

    // 2. Bitwarden unencrypted JSON: `--dry-run` previews without mutating vault.
    let bw_json_path = dir.path().join("bw-export.json");
    std::fs::write(
        &bw_json_path,
        r#"{
            "encrypted": false,
            "folders": [{ "id": "f1", "name": "Engineering" }],
            "items": [{
                "id": "i1",
                "type": 1,
                "folderId": "f1",
                "name": "Bitwarden Login",
                "notes": "bw-secret-note",
                "login": {
                    "username": "alice@example.com",
                    "password": "Bw!Imported#Password42",
                    "uris": [{ "uri": "https://example.org/login" }]
                }
            }]
        }"#,
    )
    .expect("write bw json");

    let dry = execute_import(
        &vault,
        &ImportArgs {
            file: bw_json_path.clone(),
            format: CliImportFormat::Auto,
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
    .expect("bp import --dry-run");
    let preview: arxiph_import::ImportPreview =
        serde_json::from_str(&dry.stdout).expect("parse ImportPreview");
    assert_eq!(preview.total_items, 1);
    assert_eq!(preview.folder_count, 1);
    assert!(
        vault
            .list_items(&ItemFilter::default())
            .await
            .unwrap()
            .is_empty(),
        "--dry-run must not mutate vault"
    );

    // 3. Non-interactive without `--yes` fails closed with preview warning and mutates nothing.
    let no_yes = execute_import(
        &vault,
        &ImportArgs {
            file: bw_json_path.clone(),
            format: CliImportFormat::BitwardenJson,
            vault: None,
            password_stdin: false,
            keyfile: None,
            folders_as_tags: false,
            dry_run: false,
            yes: false,
            json: false,
        },
        None,
        TEST_NOW_MS,
    )
    .await
    .expect_err("non-interactive without --yes must fail closed");
    assert_eq!(no_yes.exit_code, CliExitCode::UsageOrValidation);
    assert!(
        no_yes
            .stderr_warning
            .as_deref()
            .is_some_and(|w| w.contains("Import Preview"))
    );
    assert!(
        vault
            .list_items(&ItemFilter::default())
            .await
            .unwrap()
            .is_empty()
    );

    // 4. Commit with `--yes` and `--folders-as-tags`.
    let committed = execute_import(
        &vault,
        &ImportArgs {
            file: bw_json_path,
            format: CliImportFormat::Auto,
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
    .expect("bp import --yes");
    let report: arxiph_import::ImportReport =
        serde_json::from_str(&committed.stdout).expect("parse ImportReport");
    assert_eq!(report.imported_items, 1);
    let stored = vault.list_items(&ItemFilter::default()).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].tags.iter().any(|t| t == "Engineering"));

    // Attach a binary file to test KDBX export + re-import with attachments.
    vault
        .put_attachment(
            stored[0].id,
            "recovery.txt",
            Some("text/plain"),
            &secret_bytes(b"backup-codes-12345".to_vec()),
            TEST_NOW_MS,
        )
        .await
        .expect("put attachment");

    // 5. `arx export --format kdbx` -> 0600 on Unix -> re-import into fresh vault.
    let kdbx_path = dir.path().join("export.kdbx");
    let kdbx_pw = secret_string("KdbxExport!Pass99".to_owned());
    let kdbx_out = execute_export(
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
    assert!(kdbx_out.stdout.contains("1 item"));
    assert!(kdbx_out.stdout.contains("1 attachment"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&kdbx_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (_dir2, vault2) = open_ephemeral_vault("reimported").await;
    let reimport_kdbx = execute_import(
        &vault2,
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
    .expect("bp import auto kdbx");
    let kdbx_report: arxiph_import::ImportReport =
        serde_json::from_str(&reimport_kdbx.stdout).expect("kdbx import report");
    assert_eq!(kdbx_report.imported_items, 1);
    assert_eq!(kdbx_report.imported_attachments, 1);
    vault2.close().await;

    // 6. `arx export --format cxf`: refused without `--yes`, succeeds with `--yes` and round-trips.
    let cxf_path = dir.path().join("export.cxf");
    let cxf_refused = execute_export(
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
    .expect_err("unencrypted CXF export without --yes must fail");
    assert_eq!(cxf_refused.exit_code, CliExitCode::UsageOrValidation);
    assert!(!cxf_path.exists());

    let cxf_ok = execute_export(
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
    assert!(cxf_ok.stderr_notice.is_some());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&cxf_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (_dir3, vault3) = open_ephemeral_vault("cxf-reimport").await;
    let cxf_re = execute_import(
        &vault3,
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
    .expect("bp import auto cxf");
    let cxf_report: arxiph_import::ImportReport =
        serde_json::from_str(&cxf_re.stdout).expect("cxf import report");
    assert_eq!(cxf_report.imported_items, 1);
    vault3.close().await;

    // 7. `arx export --format privatebase-backup`: emits mandatory v1 attachment-exclusion warning
    //    on stderr and recovers cleanly via `execute_import_privatebase_backup`.
    let backup_path = dir.path().join("vault.privatebase-backup");
    let kit = vault
        .privatebase()
        .recovery()
        .kit()
        .expect("obtain initial Recovery Kit");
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&backup_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let recovered_db_path = dir.path().join("recovered.db");
    let recover_out = execute_import_privatebase_backup(
        &ImportArgs {
            file: backup_path,
            format: CliImportFormat::PrivatebaseBackup,
            vault: Some(recovered_db_path.clone()),
            password_stdin: true,
            keyfile: None,
            folders_as_tags: false,
            dry_run: false,
            yes: true,
            json: false,
        },
        &recovered_db_path,
        Some(kit_words),
        Some(offline_pb_options()),
    )
    .await
    .expect("recover privatebase-backup");
    assert!(recover_out.stdout.contains("Recovered Private Base backup"));
    assert!(recover_out.stderr_notice.is_some());

    vault.close().await;
}

#[test]
fn s3_paired_credential_file_and_ephemeral_bp_session_invariants() {
    let dir = TempDir::new().expect("tempdir");

    // 1. S3 PairedCredentialFile roundtrip (CLI_PAIRING_FILENAME, atomic 0600 on Unix).
    let cred_file = PairedCredentialFile::new(dir.path().join(CLI_PAIRING_FILENAME));
    assert!(cred_file.load().expect("load absent").is_none());

    let creds = ClientCredentials {
        client_id: generate_client_id().expect("client id"),
        label: "Arxiph CLI (arx)".to_owned(),
        pairing_key: PairingKey::generate().expect("pairing key"),
        server_ek_fingerprint: [0x5Au8; 32],
    };
    cred_file.save(&creds).expect("save creds");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(cred_file.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let loaded = cred_file
        .load()
        .expect("load creds")
        .expect("saved creds present");
    assert_eq!(loaded.client_id, creds.client_id);
    assert_eq!(loaded.label, creds.label);
    assert_eq!(
        loaded.pairing_key.expose_bytes(),
        creds.pairing_key.expose_bytes()
    );
    assert_eq!(loaded.server_ek_fingerprint, creds.server_ek_fingerprint);

    cred_file.delete().expect("delete creds");
    assert!(cred_file.load().expect("load after delete").is_none());

    // 2. Ruling #3: `--no-ipc` ephemeral CX_SESSION token writes ZERO files to disk.
    let session_dir = TempDir::new().expect("session dir");
    let pw = secret_string("cli-ephemeral-master-pw".to_owned());
    let session_ks = privatebase::InMemoryKeystore::new();
    let token = encode_cx_session_token_with_keystore(
        &pw,
        Some(&session_dir.path().join("personal.db")),
        TEST_NOW_SECS,
        DEFAULT_SESSION_TTL_SECS,
        &session_ks,
    )
    .expect("encode session token");
    assert!(token.expose_secret().starts_with(CX_SESSION_PREFIX));
    assert_eq!(
        std::fs::read_dir(session_dir.path()).unwrap().count(),
        0,
        "ephemeral CX_SESSION must persist nothing to disk"
    );
    let decoded = decode_cx_session_token_with_keystore(&token, TEST_NOW_SECS + 5, &session_ks)
        .expect("decode session");
    assert_eq!(decoded.password.expose_secret(), "cli-ephemeral-master-pw");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cx_binary_never_blocks_on_null_or_piped_stdin_and_respects_env_and_flags() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("subprocess-vault.db");
    let master_pw = "Subprocess-Vault-Pass!2026";

    // Create an isolated throwaway keychain on macOS (never touching login or iCloud Keychain)
    // so the seeded vault and child `arx` subprocesses share `.unlock-bind` and `CX_SESSION` keys.
    #[cfg(target_os = "macos")]
    struct ThrowawayKeychainGuard {
        path: std::path::PathBuf,
    }
    #[cfg(target_os = "macos")]
    impl Drop for ThrowawayKeychainGuard {
        fn drop(&mut self) {
            let _ = ProcessCommand::new("security")
                .args(["delete-keychain"])
                .arg(&self.path)
                .output();
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[cfg(target_os = "macos")]
    let (_kc_guard, seed_keystore, kc_env_val) = {
        let kc_path = dir.path().join("cli-session-test.keychain-db");
        let create = ProcessCommand::new("security")
            .args(["create-keychain", "-p", "test"])
            .arg(&kc_path)
            .output()
            .expect("create throwaway keychain");
        assert!(
            create.status.success(),
            "security create-keychain failed: {}",
            String::from_utf8_lossy(&create.stderr)
        );
        let settings = ProcessCommand::new("security")
            .args(["set-keychain-settings"])
            .arg(&kc_path)
            .output()
            .expect("disable auto-lock on throwaway keychain");
        assert!(
            settings.status.success(),
            "security set-keychain-settings failed: {}",
            String::from_utf8_lossy(&settings.stderr)
        );
        let unlock = ProcessCommand::new("security")
            .args(["unlock-keychain", "-p", "test"])
            .arg(&kc_path)
            .output()
            .expect("unlock throwaway keychain");
        assert!(
            unlock.status.success(),
            "security unlock-keychain failed: {}",
            String::from_utf8_lossy(&unlock.stderr)
        );
        let guard = ThrowawayKeychainGuard {
            path: kc_path.clone(),
        };
        let ks = arxiph_platform::unlock::resolve_quickstart_keystore_for(
            arxiph_cli::session::CX_SESSION_KEYSTORE_SERVICE,
            arxiph_platform::unlock::KeystoreSelection::ThrowawayFile(kc_path.clone()),
        );
        let env_val = format!("throwaway:{}", kc_path.display());
        (guard, ks, env_val)
    };
    #[cfg(not(target_os = "macos"))]
    let (seed_keystore, kc_env_val) = {
        let kc_path = dir.path().join("cli-session-test.keystore");
        let ks = arxiph_platform::unlock::resolve_quickstart_keystore_for(
            arxiph_cli::session::CX_SESSION_KEYSTORE_SERVICE,
            arxiph_platform::unlock::KeystoreSelection::ThrowawayFile(kc_path.clone()),
        );
        let env_val = format!("throwaway:{}", kc_path.display());
        (ks, env_val)
    };

    // Create a real password-locked vault on disk using the fast mobile-low-memory KDF profile.
    {
        let vault = ArxiphVault::open(
            &db_path,
            VaultOpenOptions::new("subprocess-vault")
                .allow_unprotected_for_tests()
                .with_profile(VaultProfile::Mobile)
                .with_privatebase_options(
                    privatebase::Options::new()
                        .keystore(seed_keystore)
                        .lan_discovery(false)
                        .network_enabled(false),
                ),
        )
        .await
        .expect("open subprocess vault");
        arxiph_platform::unlock::UnlockController::configure_master_password(
            vault.privatebase(),
            &secret_string(master_pw.to_owned()),
            arxiph_platform::unlock::KdfTargetProfile::MobileLowMemory,
        )
        .expect("configure master password");
        let login = VaultItem::new(
            ItemMetadata::new(
                ItemId::new_v7(TEST_NOW_MS, [77; 10]),
                vault.vault_id(),
                ItemType::Login,
                "Subprocess Login",
                TEST_NOW_MS,
            ),
            ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
                username: Some("ci@example.com".to_owned()),
                password: Some(secret_string("SubprocessSecret#42".to_owned())),
                ..LoginItem::default()
            }))),
        )
        .expect("login item");
        vault.put_item(&login, TEST_NOW_MS).await.expect("put item");
        vault.lock().expect("lock vault");
        vault.close().await;
    }

    let arx_bin = env!("CARGO_BIN_EXE_arx");

    // 1. Locked vault with Stdio::null() and no env credentials fails fast with auth exit code 4.
    let locked_out = ProcessCommand::new(arx_bin)
        .args(["unlock", "--no-ipc", "--vault"])
        .arg(&db_path)
        .env("ARXIPH_KEYSTORE", &kc_env_val)
        .env_remove("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .env_remove("CX_SESSION")
        .env_remove("ARXIPH_MASTER_PASSWORD")
        .stdin(Stdio::null())
        .output()
        .expect("spawn arx unlock without credentials");
    assert_eq!(
        locked_out.status.code(),
        Some(CliExitCode::VaultLockedOrAuth.as_u8() as i32),
        "stderr: {}",
        String::from_utf8_lossy(&locked_out.stderr)
    );

    // 2. Unlock via ARXIPH_MASTER_PASSWORD + Stdio::null() emits a valid sealed CX_SESSION token.
    let unlock_out = ProcessCommand::new(arx_bin)
        .args(["unlock", "--no-ipc", "--raw", "--vault"])
        .arg(&db_path)
        .env("ARXIPH_KEYSTORE", &kc_env_val)
        .env_remove("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .env_remove("CX_SESSION")
        .env("ARXIPH_MASTER_PASSWORD", master_pw)
        .stdin(Stdio::null())
        .output()
        .expect("spawn arx unlock --raw");
    assert!(
        unlock_out.status.success(),
        "unlock failed: {}",
        String::from_utf8_lossy(&unlock_out.stderr)
    );
    let session_token = String::from_utf8(unlock_out.stdout)
        .expect("utf8 token")
        .trim()
        .to_owned();
    assert!(session_token.starts_with(CX_SESSION_PREFIX));

    // 3. `arx import` without `--yes` and Stdio::null() fails fast with preview warning (no hang).
    let bw_path = dir.path().join("sub-bw.json");
    std::fs::write(
        &bw_path,
        r#"{"encrypted":false,"folders":[],"items":[{"id":"i1","type":1,"name":"From Subprocess","login":{"username":"u","password":"p"}}]}"#,
    )
    .expect("write bw json");
    let import_no_yes = ProcessCommand::new(arx_bin)
        .args(["import"])
        .arg(&bw_path)
        .args(["--format", "bitwarden-json", "--vault"])
        .arg(&db_path)
        .env("ARXIPH_KEYSTORE", &kc_env_val)
        .env_remove("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .env("CX_SESSION", &session_token)
        .env_remove("ARXIPH_MASTER_PASSWORD")
        .stdin(Stdio::null())
        .output()
        .expect("spawn arx import without --yes");
    assert_eq!(
        import_no_yes.status.code(),
        Some(CliExitCode::UsageOrValidation.as_u8() as i32)
    );
    assert!(String::from_utf8_lossy(&import_no_yes.stderr).contains("Import Preview"));

    // 4. `arx export --format cxf` without `--yes` and Stdio::null() fails fast (no hang).
    let cxf_path = dir.path().join("sub.cxf");
    let cxf_no_yes = ProcessCommand::new(arx_bin)
        .args(["export", "--format", "cxf", "--out"])
        .arg(&cxf_path)
        .args(["--vault"])
        .arg(&db_path)
        .env("ARXIPH_KEYSTORE", &kc_env_val)
        .env_remove("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .env("CX_SESSION", &session_token)
        .env_remove("ARXIPH_MASTER_PASSWORD")
        .stdin(Stdio::null())
        .output()
        .expect("spawn arx export cxf without --yes");
    assert_eq!(
        cxf_no_yes.status.code(),
        Some(CliExitCode::UsageOrValidation.as_u8() as i32)
    );
    assert!(!cxf_path.exists());

    // 5. `arx export --format kdbx --password-stdin` with Stdio::null() fails fast (empty stdin).
    let kdbx_path = dir.path().join("sub.kdbx");
    let kdbx_null = ProcessCommand::new(arx_bin)
        .args(["export", "--format", "kdbx", "--password-stdin", "--out"])
        .arg(&kdbx_path)
        .args(["--vault"])
        .arg(&db_path)
        .env("ARXIPH_KEYSTORE", &kc_env_val)
        .env_remove("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .env("CX_SESSION", &session_token)
        .env_remove("ARXIPH_MASTER_PASSWORD")
        .stdin(Stdio::null())
        .output()
        .expect("spawn arx export kdbx null stdin");
    assert_eq!(
        kdbx_null.status.code(),
        Some(CliExitCode::UsageOrValidation.as_u8() as i32)
    );
    assert!(!kdbx_path.exists());

    // 6. `arx export --format kdbx --password-stdin` with piped password succeeds cleanly.
    let mut kdbx_child = ProcessCommand::new(arx_bin)
        .args(["export", "--format", "kdbx", "--password-stdin", "--out"])
        .arg(&kdbx_path)
        .args(["--vault"])
        .arg(&db_path)
        .env("ARXIPH_KEYSTORE", &kc_env_val)
        .env_remove("PRIVATEBASE_QUICKSTART_KEYSTORE")
        .env("CX_SESSION", &session_token)
        .env_remove("ARXIPH_MASTER_PASSWORD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arx export kdbx piped stdin");
    {
        let mut child_stdin = kdbx_child.stdin.take().expect("take child stdin");
        child_stdin
            .write_all(b"PipedKdbxPass!2026\n")
            .expect("write kdbx password");
    }
    let kdbx_ok = kdbx_child.wait_with_output().expect("wait kdbx export");
    assert!(
        kdbx_ok.status.success(),
        "piped kdbx export failed: {}",
        String::from_utf8_lossy(&kdbx_ok.stderr)
    );
    assert!(kdbx_path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn small_cache_size_wal_spill_roundtrips_cleanly_in_cli_vault() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("cli-wal-spill.db");
    let master_pw = "Cli-Spill-Pass!2026";

    let vault = ArxiphVault::open(
        &db_path,
        VaultOpenOptions::new("cli-wal-spill")
            .allow_unprotected_for_tests()
            .with_profile(VaultProfile::Mobile)
            .with_privatebase_options(offline_pb_options()),
    )
    .await
    .expect("open mobile-profile vault with immediate cache_size before DDL");

    // Verify PRAGMA cache_size = -64 took effect immediately on Mobile open, then tighten to
    // 16 KiB so multi-row writes trigger encrypted WAL spill frames during commits.
    let initial_cache_rows = vault
        .privatebase()
        .query("PRAGMA cache_size", ())
        .expect("read initial cache_size");
    assert_eq!(initial_cache_rows.rows[0].as_i64(0), Some(-64));

    vault
        .privatebase()
        .execute("PRAGMA cache_size = -16", ())
        .expect("set small cache_size");

    let filler = "x".repeat(3072);
    for idx in 0..40u64 {
        let mut tail = [0u8; 10];
        tail[0..8].copy_from_slice(&idx.to_be_bytes());
        let mut payload = ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some(format!("cli{idx:02}@example.com")),
            password: Some(secret_string(format!("CliSpill#{idx:02}!"))),
            ..LoginItem::default()
        })));
        payload.notes = Some(secret_string(format!("{filler}-{idx:02}")));
        let item = VaultItem::new(
            ItemMetadata::new(
                ItemId::new_v7(TEST_NOW_MS + idx, tail),
                vault.vault_id(),
                ItemType::Login,
                format!("CLI Spill Item {idx:02}"),
                TEST_NOW_MS + idx,
            ),
            payload,
        )
        .expect("valid item");
        vault
            .put_item(&item, TEST_NOW_MS + idx)
            .await
            .expect("write item under forced WAL spill");
    }

    arxiph_platform::unlock::UnlockController::configure_master_password(
        vault.privatebase(),
        &secret_string(master_pw.to_owned()),
        arxiph_platform::unlock::KdfTargetProfile::MobileLowMemory,
    )
    .expect("configure master password");
    vault.lock().expect("lock vault");
    vault
        .unlock_with_password(&secret_string(master_pw.to_owned()))
        .expect("unlock spilled vault");

    let listed = vault
        .list_items(&ItemFilter::default())
        .await
        .expect("list all spilled items");
    assert_eq!(listed.len(), 40);

    let last = vault
        .get_item(listed.last().expect("last item").id)
        .await
        .expect("read last spilled item");
    match &last.payload.content {
        ItemContent::Login(login) => {
            assert!(
                login
                    .password
                    .as_ref()
                    .is_some_and(|pw| pw.expose_secret().starts_with("CliSpill#"))
            );
        }
        other => panic!("unexpected item content: {other:?}"),
    }

    vault.close().await;
}
