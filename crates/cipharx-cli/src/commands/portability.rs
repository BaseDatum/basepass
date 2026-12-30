// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx import` and `cx export` full vault portability commands (Wave 4 Seam W4-S2).
//!
//! ## Supported Import Formats
//! `auto`, `bitwarden-json`, `bitwarden-encrypted-json`, `bitwarden-csv`, `bitwarden-zip`,
//! `kdbx`, `1pux`, `proton-zip`, `dashlane-json`, `dashlane-csv`, `chrome-csv`, `safari-csv`,
//! `firefox-csv`, `edge-csv`, `csv`, `cxf`, and `privatebase-backup`.
//!
//! ## Supported Export Formats
//! - `kdbx`: Encrypted KeePass KDBX 4.1 database (password via `--password-stdin` or masked TTY prompt).
//! - `cxf`: Unencrypted FIDO CXF JSON (requires `--yes` or interactive confirmation).
//! - `privatebase-backup`: Post-quantum signed & encrypted `.privatebase-backup` archive (surfaces
//!   the mandatory v1 attachment-exclusion warning on stderr).
//!
//! ## Security Invariants
//! - Source import bytes are read strictly into zeroizing RAM buffers; decrypted export data is
//!   never written to disk during import.
//! - Every import computes [`ImportPreview`] **before** committing; `--dry-run` exits `0` without
//!   mutating the vault, interactive TTY prompts via `inquire::Confirm` unless `--yes` is passed,
//!   and non-interactive invocations without `--yes` print the preview and fail closed.
//! - Account-restricted Bitwarden JSON surfaces [`BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`] verbatim.
//! - Exported files are written with owner-only `0600` permissions on Unix.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use cipharx_core::ids::{ItemId, VaultId};
use cipharx_core::item::VaultItem;
use cipharx_crypto::secret::{ExposeSecret, SecretBytes, SecretString, secret_bytes};
use cipharx_import::backup::{
    export_privatebase_backup_with_warnings, privatebase_backup_v1_warning,
    recover_privatebase_backup_with_options, recover_privatebase_backup_with_warnings,
};
use cipharx_import::bitwarden::{
    parse_bitwarden_csv, parse_bitwarden_encrypted_json, parse_bitwarden_json, parse_bitwarden_zip,
};
use cipharx_import::browser_csv::import_browser_csv;
use cipharx_import::csv_generic::parse_generic_csv;
use cipharx_import::cxf::{export_cxf_json, import_cxf_json};
use cipharx_import::dashlane::{import_dashlane_csv, import_dashlane_json};
use cipharx_import::export::bitwarden::{export_bitwarden_csv, export_bitwarden_json};
use cipharx_import::export::csv::export_generic_csv;
use cipharx_import::keepass::{export_kdbx, import_kdbx};
use cipharx_import::onepassword::import_1pux;
use cipharx_import::proton::import_proton_zip;
use cipharx_import::{
    BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, BrowserFlavor, ImportCommitOptions, ImportError,
    ImportFormat, ImportPreview, ImportReport, ImportWarning, ImportedAttachment,
    ImportedVaultBundle, commit_import,
};
use cipharx_store::{CipharxVault, ItemFilter, VaultStore as _};
use clap::{Args, ValueEnum};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    DEFAULT_SECRET_FILE_MODE, now_unix_ms, open_and_unlock_vault, prompt_confirm,
    prompt_masked_secret, read_secret_from_stdin, resolve_vault_path, stdin_is_interactive,
    style_dim, style_heading, style_warn, write_secret_file_atomic,
};

/// CLI `--format` selector for `cx import`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliImportFormat {
    /// Detect format automatically from file extension, magic bytes, JSON structure, or CSV headers.
    #[default]
    #[value(name = "auto")]
    Auto,
    /// Unencrypted Bitwarden personal or organization JSON export.
    #[value(name = "bitwarden-json")]
    BitwardenJson,
    /// Password-protected Bitwarden encrypted JSON export (PBKDF2-SHA256 or Argon2id).
    #[value(name = "bitwarden-encrypted-json")]
    BitwardenEncryptedJson,
    /// Bitwarden personal or organization CSV export.
    #[value(name = "bitwarden-csv")]
    BitwardenCsv,
    /// Bitwarden ZIP archive (`data.json` + `attachments/`).
    #[value(name = "bitwarden-zip")]
    BitwardenZip,
    /// KeePass `.kdb` / `.kdbx` v3 or v4 database.
    #[value(name = "kdbx")]
    Kdbx,
    /// 1Password `.1pux` ZIP export.
    #[value(name = "1pux")]
    OnePux,
    /// Proton Pass ZIP or unencrypted JSON export.
    #[value(name = "proton-zip")]
    ProtonZip,
    /// Dashlane JSON export.
    #[value(name = "dashlane-json")]
    DashlaneJson,
    /// Dashlane CSV export.
    #[value(name = "dashlane-csv")]
    DashlaneCsv,
    /// Google Chrome CSV password export.
    #[value(name = "chrome-csv")]
    ChromeCsv,
    /// Apple Safari CSV password export.
    #[value(name = "safari-csv")]
    SafariCsv,
    /// Mozilla Firefox CSV password export.
    #[value(name = "firefox-csv")]
    FirefoxCsv,
    /// Microsoft Edge CSV password export.
    #[value(name = "edge-csv")]
    EdgeCsv,
    /// Generic CSV credential export.
    #[value(name = "csv")]
    Csv,
    /// FIDO Alliance Credential Exchange Format (CXF) JSON.
    #[value(name = "cxf")]
    Cxf,
    /// Portable Private Base `.privatebase-backup` archive (requires 24-word Recovery Kit).
    #[value(name = "privatebase-backup")]
    PrivatebaseBackup,
}

/// CLI `--format` selector for `cx export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliExportFormat {
    /// Encrypted KeePass KDBX 4.1 archive.
    #[value(name = "kdbx")]
    Kdbx,
    /// Unencrypted FIDO Credential Exchange Format (CXF) JSON.
    #[value(name = "cxf")]
    Cxf,
    /// Post-quantum signed and encrypted `.privatebase-backup` archive.
    #[value(name = "privatebase-backup")]
    PrivatebaseBackup,
    /// Unencrypted Bitwarden personal JSON export (`bitwarden-json`).
    #[value(name = "bitwarden-json")]
    BitwardenJson,
    /// Unencrypted Bitwarden CSV export (`bitwarden-csv`).
    #[value(name = "bitwarden-csv")]
    BitwardenCsv,
    /// Unencrypted generic RFC 4180 CSV export (`generic-csv`).
    #[value(name = "generic-csv")]
    GenericCsv,
}

/// Arguments for `cx import`.
#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Path to the vault export file to import.
    pub file: PathBuf,
    /// Input export format (`auto` detects format automatically).
    #[arg(long, value_enum, default_value_t = CliImportFormat::Auto)]
    pub format: CliImportFormat,
    /// Path to the destination CiphArx vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Read the import archive password (or 24-word Recovery Kit) from stdin.
    #[arg(long)]
    pub password_stdin: bool,
    /// Optional KeePass keyfile path (used with `--format kdbx`).
    #[arg(long)]
    pub keyfile: Option<PathBuf>,
    /// Import source folders as CiphArx item tags instead of folders.
    #[arg(long)]
    pub folders_as_tags: bool,
    /// Parse and print the import preview without mutating the vault.
    #[arg(long)]
    pub dry_run: bool,
    /// Skip interactive confirmation prompt and commit after previewing.
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Emit structured JSON output (`ImportPreview` on `--dry-run`, `ImportReport` on commit).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `cx export`.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Outbound export format (`kdbx`, `cxf`, `privatebase-backup`, `bitwarden-json`, `bitwarden-csv`, or `generic-csv`).
    #[arg(long, value_enum)]
    pub format: CliExportFormat,
    /// Destination file path (written with `0600` owner-only permissions on Unix).
    #[arg(long)]
    pub out: PathBuf,
    /// Path to the source CiphArx vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Read the KDBX export password from stdin (never pass export passwords on argv).
    #[arg(long)]
    pub password_stdin: bool,
    /// Confirm unencrypted CXF export without interactive prompt.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// Execute `cx import`.
pub async fn run_import(args: ImportArgs) -> Result<CommandOutput, CliError> {
    if args.file.as_os_str().is_empty() {
        return Err(CliError::usage("import file path must not be empty"));
    }

    let is_pb_backup = args.format == CliImportFormat::PrivatebaseBackup
        || (args.format == CliImportFormat::Auto
            && has_extension_ci(&args.file, "privatebase-backup"));

    if is_pb_backup {
        let target_db_path = resolve_vault_path(args.vault.as_deref())?;
        let stdin_kit = if args.password_stdin && !args.dry_run {
            Some(read_secret_from_stdin()?)
        } else {
            None
        };
        return execute_import_privatebase_backup_with_prompt(
            &args,
            &target_db_path,
            stdin_kit,
            None,
            stdin_is_interactive(),
        )
        .await;
    }

    let stdin_password = if args.password_stdin {
        Some(read_secret_from_stdin()?)
    } else {
        None
    };

    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_import_with_prompt(
        &vault,
        &args,
        stdin_password,
        now_unix_ms(),
        stdin_is_interactive(),
    )
    .await;
    vault.close().await;
    result
}

/// Testable core implementation of `cx import` against an already-open [`CipharxVault`].
///
/// Always runs non-interactively (never prompts on global TTY stdin).
pub async fn execute_import(
    vault: &CipharxVault,
    args: &ImportArgs,
    stdin_password: Option<SecretString>,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_import_with_prompt(vault, args, stdin_password, now_ms, false).await
}

async fn execute_import_with_prompt(
    vault: &CipharxVault,
    args: &ImportArgs,
    stdin_password: Option<SecretString>,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    if args.file.as_os_str().is_empty() {
        return Err(CliError::usage("import file path must not be empty"));
    }

    if args.format == CliImportFormat::PrivatebaseBackup {
        return Err(CliError::usage(
            "privatebase-backup imports recover a standalone vault file; invoke `cx import <FILE> --format privatebase-backup --vault <TARGET_DB>`",
        ));
    }

    // Read source bytes strictly into zeroizing RAM; never write decrypted export data to disk.
    let raw_bytes = Zeroizing::new(fs::read(&args.file).map_err(|err| {
        CliError::general(format!(
            "failed reading import file '{}': {err}",
            args.file.display()
        ))
    })?);

    let keyfile_bytes: Option<SecretBytes> = match args.keyfile.as_deref() {
        Some(kf_path) => {
            let kf_raw = fs::read(kf_path).map_err(|err| {
                CliError::general(format!(
                    "failed reading KeePass keyfile '{}': {err}",
                    kf_path.display()
                ))
            })?;
            Some(secret_bytes(kf_raw))
        }
        None => None,
    };

    let vault_id = vault.vault_id();
    let mut password = stdin_password;

    let bundle = match parse_import_bundle(
        &raw_bytes,
        &args.file,
        args.format,
        password.as_ref(),
        keyfile_bytes.as_ref(),
        vault_id,
        now_ms,
    ) {
        Ok(b) => b,
        Err(ImportError::PasswordRequired { format }) if password.is_none() => {
            if allow_prompt && stdin_is_interactive() {
                let prompted =
                    prompt_masked_secret(&format!("Password to decrypt {format:?} export:"))?;
                password = Some(prompted);
                parse_import_bundle(
                    &raw_bytes,
                    &args.file,
                    args.format,
                    password.as_ref(),
                    keyfile_bytes.as_ref(),
                    vault_id,
                    now_ms,
                )
                .map_err(map_import_error)?
            } else {
                return Err(CliError::auth(format!(
                    "password required to decrypt {format:?} export; pass --password-stdin or run interactively"
                )));
            }
        }
        Err(err) => return Err(map_import_error(err)),
    };

    drop(raw_bytes);
    drop(keyfile_bytes);
    drop(password);

    // Always compute ImportPreview BEFORE committing.
    let preview = bundle.preview();

    if args.dry_run {
        return format_import_preview(&preview, args.json);
    }

    if !args.yes {
        let preview_text = render_import_preview_human(&preview);
        if allow_prompt && stdin_is_interactive() {
            eprintln!("{preview_text}");
            let confirmed = prompt_confirm("Commit this import into the vault?", false)?;
            if !confirmed {
                return Err(CliError::usage("import canceled by user"));
            }
        } else {
            return Err(CliError::usage(
                "import requires --yes in non-interactive mode (or pass --dry-run to preview without writing)",
            )
            .with_warning(preview_text));
        }
    }

    let options = ImportCommitOptions {
        folders_as_tags: args.folders_as_tags,
        target_folder_id: None,
    };
    let report = commit_import(vault, bundle, &options, now_ms)
        .await
        .map_err(map_import_error)?;

    format_import_report(&report, args.json)
}

/// Testable implementation of `cx import --format privatebase-backup`.
///
/// Always runs non-interactively (never prompts on global TTY stdin).
pub async fn execute_import_privatebase_backup(
    args: &ImportArgs,
    target_db_path: &Path,
    stdin_kit: Option<SecretString>,
    privatebase_options: Option<privatebase::Options>,
) -> Result<CommandOutput, CliError> {
    execute_import_privatebase_backup_with_prompt(
        args,
        target_db_path,
        stdin_kit,
        privatebase_options,
        false,
    )
    .await
}

async fn execute_import_privatebase_backup_with_prompt(
    args: &ImportArgs,
    target_db_path: &Path,
    stdin_kit: Option<SecretString>,
    privatebase_options: Option<privatebase::Options>,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    let meta = fs::metadata(&args.file).map_err(|err| {
        CliError::general(format!(
            "failed inspecting backup file '{}': {err}",
            args.file.display()
        ))
    })?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(CliError::usage(format!(
            "backup file '{}' is empty or not a regular file",
            args.file.display()
        )));
    }

    let warning = privatebase_backup_v1_warning();
    let preview = ImportPreview {
        format: ImportFormat::PrivateBaseBackup,
        total_items: 0,
        counts_by_type: BTreeMap::new(),
        folder_count: 0,
        collection_count: 0,
        attachment_count: 0,
        passkey_count: 0,
        skipped: Vec::new(),
        warnings: vec![warning.clone()],
    };

    if args.dry_run {
        return format_import_preview(&preview, args.json);
    }

    if !args.yes {
        let preview_text = render_import_preview_human(&preview);
        if allow_prompt && stdin_is_interactive() {
            eprintln!("{preview_text}");
            let confirmed = prompt_confirm(
                &format!(
                    "Recover Private Base backup into '{}'?",
                    target_db_path.display()
                ),
                false,
            )?;
            if !confirmed {
                return Err(CliError::usage("backup recovery canceled by user"));
            }
        } else {
            return Err(CliError::usage(
                "privatebase-backup import requires --yes in non-interactive mode (or pass --dry-run to preview)",
            )
            .with_warning(preview_text));
        }
    }

    let kit_words = match stdin_kit {
        Some(kit) => kit,
        None if allow_prompt && stdin_is_interactive() => {
            prompt_masked_secret("Recovery Kit (24 words or privatebase-kit:v1:...):")?
        }
        None => {
            return Err(CliError::auth(
                "24-word Recovery Kit required to restore .privatebase-backup; pass --password-stdin or run interactively",
            ));
        }
    };

    let (recovered_db, warnings) = match privatebase_options {
        Some(opts) => {
            recover_privatebase_backup_with_options(&args.file, target_db_path, &kit_words, opts)
                .await
                .map_err(map_import_error)?
        }
        None => recover_privatebase_backup_with_warnings(&args.file, target_db_path, &kit_words)
            .await
            .map_err(map_import_error)?,
    };
    let db_name = recovered_db.database_name().to_owned();
    recovered_db.close().await;

    let notice = format_warnings_notice(&warnings);
    if args.json {
        let doc = serde_json::json!({
            "format": ImportFormat::PrivateBaseBackup,
            "recovered_path": target_db_path.display().to_string(),
            "database_name": db_name,
            "warnings": warnings,
        });
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing recovery JSON: {err}")))?;
        return Ok(match notice {
            Some(n) => CommandOutput::with_notice(text, n),
            None => CommandOutput::stdout(text),
        });
    }

    let msg = format!(
        "Recovered Private Base backup '{}' into '{}'.",
        db_name,
        target_db_path.display()
    );
    Ok(match notice {
        Some(n) => CommandOutput::with_notice(msg, n),
        None => CommandOutput::stdout(msg),
    })
}

/// Execute `cx export`.
pub async fn run_export(args: ExportArgs) -> Result<CommandOutput, CliError> {
    if args.out.as_os_str().is_empty() {
        return Err(CliError::usage("--out path must not be empty"));
    }

    let stdin_password = if args.password_stdin && args.format == CliExportFormat::Kdbx {
        Some(read_secret_from_stdin()?)
    } else {
        None
    };

    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_export_with_prompt(
        &vault,
        &args,
        stdin_password,
        now_unix_ms(),
        stdin_is_interactive(),
    )
    .await;
    vault.close().await;
    result
}

/// Testable core implementation of `cx export` against an already-open [`CipharxVault`].
///
/// Always runs non-interactively (never prompts on global TTY stdin).
pub async fn execute_export(
    vault: &CipharxVault,
    args: &ExportArgs,
    stdin_password: Option<SecretString>,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_export_with_prompt(vault, args, stdin_password, now_ms, false).await
}

async fn execute_export_with_prompt(
    vault: &CipharxVault,
    args: &ExportArgs,
    stdin_password: Option<SecretString>,
    now_ms: u64,
    allow_prompt: bool,
) -> Result<CommandOutput, CliError> {
    if args.out.as_os_str().is_empty() {
        return Err(CliError::usage("--out path must not be empty"));
    }

    match args.format {
        CliExportFormat::Kdbx => {
            let export_password = match stdin_password {
                Some(pw) => pw,
                None if allow_prompt && stdin_is_interactive() => {
                    prompt_masked_secret("Password to encrypt exported KDBX 4 archive:")?
                }
                None => {
                    return Err(CliError::usage(
                        "KDBX export requires a password via --password-stdin or an interactive TTY prompt",
                    ));
                }
            };
            if export_password.expose_secret().is_empty() {
                return Err(CliError::usage("KDBX export password must not be empty"));
            }

            let items = load_all_active_items(vault).await?;
            let attachments = load_item_attachments(vault, &items).await?;
            let kdbx_bytes = export_kdbx(&items, &attachments, &export_password, now_ms)
                .map_err(map_import_error)?;
            write_secret_file_atomic(
                &args.out,
                kdbx_bytes.expose_secret(),
                Some(DEFAULT_SECRET_FILE_MODE),
            )?;

            let att_count: usize = attachments.values().map(Vec::len).sum();
            Ok(CommandOutput::stdout(format!(
                "Exported {} item{} and {} attachment{} to KDBX4 file '{}'.",
                items.len(),
                if items.len() == 1 { "" } else { "s" },
                att_count,
                if att_count == 1 { "" } else { "s" },
                args.out.display()
            )))
        }
        CliExportFormat::Cxf => {
            if !args.yes {
                if allow_prompt && stdin_is_interactive() {
                    let confirmed = prompt_confirm(
                        "FIDO CXF export writes UNENCRYPTED JSON containing plaintext secrets. Continue?",
                        false,
                    )?;
                    if !confirmed {
                        return Err(CliError::usage("unencrypted CXF export canceled by user"));
                    }
                } else {
                    return Err(CliError::usage(
                        "FIDO CXF export is unencrypted JSON; pass --yes to confirm writing plaintext secrets to disk",
                    ));
                }
            }

            let items = load_all_active_items(vault).await?;
            let cxf_bytes =
                export_cxf_json(&items, "CiphArx CLI", now_ms).map_err(map_import_error)?;
            write_secret_file_atomic(
                &args.out,
                cxf_bytes.expose_secret(),
                Some(DEFAULT_SECRET_FILE_MODE),
            )?;

            Ok(CommandOutput::with_notice(
                format!(
                    "Exported {} item{} to FIDO CXF JSON file '{}'.",
                    items.len(),
                    if items.len() == 1 { "" } else { "s" },
                    args.out.display()
                ),
                "Warning: FIDO CXF JSON is unencrypted; protect or securely delete this file after transfer.",
            ))
        }
        CliExportFormat::BitwardenJson
        | CliExportFormat::BitwardenCsv
        | CliExportFormat::GenericCsv => {
            let label = match args.format {
                CliExportFormat::BitwardenJson => "Bitwarden JSON",
                CliExportFormat::BitwardenCsv => "Bitwarden CSV",
                CliExportFormat::GenericCsv => "generic CSV",
                _ => unreachable!(),
            };
            if !args.yes {
                if allow_prompt && stdin_is_interactive() {
                    let confirmed = prompt_confirm(
                        &format!(
                            "{label} export writes UNENCRYPTED plaintext secrets to disk. Continue?"
                        ),
                        false,
                    )?;
                    if !confirmed {
                        return Err(CliError::usage(format!(
                            "unencrypted {label} export canceled by user"
                        )));
                    }
                } else {
                    return Err(CliError::usage(format!(
                        "{label} export is unencrypted plaintext; pass --yes to confirm writing plaintext secrets to disk"
                    )));
                }
            }

            let items = load_all_active_items(vault).await?;
            let bytes = match args.format {
                CliExportFormat::BitwardenJson => {
                    let folders = vault.list_folders().await?;
                    export_bitwarden_json(&items, &folders).map_err(map_import_error)?
                }
                CliExportFormat::BitwardenCsv => {
                    let folders = vault.list_folders().await?;
                    export_bitwarden_csv(&items, &folders).map_err(map_import_error)?
                }
                CliExportFormat::GenericCsv => {
                    export_generic_csv(&items).map_err(map_import_error)?
                }
                _ => unreachable!(),
            };
            write_secret_file_atomic(
                &args.out,
                bytes.expose_secret(),
                Some(DEFAULT_SECRET_FILE_MODE),
            )?;

            Ok(CommandOutput::with_notice(
                format!(
                    "Exported {} item{} to {label} file '{}'.",
                    items.len(),
                    if items.len() == 1 { "" } else { "s" },
                    args.out.display()
                ),
                format!(
                    "Warning: {label} is unencrypted plaintext; protect or securely delete this file after transfer."
                ),
            ))
        }
        CliExportFormat::PrivatebaseBackup => {
            if let Ok(meta) = fs::symlink_metadata(&args.out) {
                if meta.file_type().is_symlink() {
                    return Err(CliError::usage(format!(
                        "refusing to write backup through symlink '{}'",
                        args.out.display()
                    )));
                }
                if meta.is_dir() {
                    return Err(CliError::usage(format!(
                        "output path '{}' is a directory",
                        args.out.display()
                    )));
                }
            }
            if let Some(parent) = args.out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|err| {
                    CliError::general(format!(
                        "failed creating parent directory '{}': {err}",
                        parent.display()
                    ))
                })?;
            }

            let (report, warnings) =
                export_privatebase_backup_with_warnings(vault.privatebase(), &args.out)
                    .map_err(map_import_error)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(
                    &args.out,
                    fs::Permissions::from_mode(DEFAULT_SECRET_FILE_MODE),
                )
                .map_err(|err| {
                    CliError::general(format!(
                        "failed setting 0600 permissions on '{}': {err}",
                        args.out.display()
                    ))
                })?;
            }

            let warning_notice = format_warnings_notice(&warnings)
                .unwrap_or_else(|| privatebase_backup_v1_warning().message);
            Ok(CommandOutput::with_notice(
                format!(
                    "Exported Private Base backup '{}' ({} bytes) to '{}'.",
                    report.database_name,
                    report.bytes,
                    report.path.display()
                ),
                warning_notice,
            ))
        }
    }
}

/// Parse raw import bytes in memory according to `format` (or auto-detecting when `Auto`).
pub fn parse_import_bundle(
    bytes: &[u8],
    source_path: &Path,
    format: CliImportFormat,
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    match format {
        CliImportFormat::Auto => {
            parse_import_bundle_auto(bytes, source_path, password, keyfile, vault_id, now_ms)
        }
        CliImportFormat::BitwardenJson => parse_bitwarden_json(bytes, vault_id, now_ms),
        CliImportFormat::BitwardenEncryptedJson => {
            let pw = password.ok_or(ImportError::PasswordRequired {
                format: ImportFormat::BitwardenEncryptedJson,
            })?;
            parse_bitwarden_encrypted_json(bytes, pw, vault_id, now_ms)
        }
        CliImportFormat::BitwardenCsv => parse_bitwarden_csv(bytes, vault_id, now_ms),
        CliImportFormat::BitwardenZip => parse_bitwarden_zip(bytes, password, vault_id, now_ms),
        CliImportFormat::Kdbx => import_kdbx(bytes, password, keyfile, vault_id, now_ms),
        CliImportFormat::OnePux => import_1pux(bytes, vault_id, now_ms),
        CliImportFormat::ProtonZip => import_proton_zip(bytes, vault_id, now_ms),
        CliImportFormat::DashlaneJson => import_dashlane_json(bytes, vault_id, now_ms),
        CliImportFormat::DashlaneCsv => import_dashlane_csv(bytes, vault_id, now_ms),
        CliImportFormat::ChromeCsv => {
            import_browser_csv(bytes, BrowserFlavor::Chrome, vault_id, now_ms)
        }
        CliImportFormat::SafariCsv => {
            import_browser_csv(bytes, BrowserFlavor::Safari, vault_id, now_ms)
        }
        CliImportFormat::FirefoxCsv => {
            import_browser_csv(bytes, BrowserFlavor::Firefox, vault_id, now_ms)
        }
        CliImportFormat::EdgeCsv => {
            import_browser_csv(bytes, BrowserFlavor::Edge, vault_id, now_ms)
        }
        CliImportFormat::Csv => parse_generic_csv(bytes, vault_id, now_ms),
        CliImportFormat::Cxf => import_cxf_json(bytes, vault_id, now_ms),
        CliImportFormat::PrivatebaseBackup => Err(ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            detail: "privatebase-backup must be restored via recover_privatebase_backup".to_owned(),
        }),
    }
}

/// Non-secret structural probe for auto-detecting JSON export formats without allocating
/// any secret string values.
#[derive(Deserialize)]
struct JsonFormatProbe {
    #[serde(default)]
    encrypted: Option<bool>,
    #[serde(default, rename = "passwordProtected")]
    password_protected: Option<bool>,
    #[serde(default)]
    items: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    folders: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    collections: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    accounts: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    exporter: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    vaults: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "AUTHENTIFIANT")]
    dashlane_authentifiant: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "PAYMENTMEAN_CREDITCARD")]
    dashlane_cards: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "PAYMENTMEANS")]
    dashlane_payment_means: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "SECURENOTE")]
    dashlane_notes: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    credentials: Option<serde::de::IgnoredAny>,
}

fn parse_import_bundle_auto(
    bytes: &[u8],
    source_path: &Path,
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    // 1. KeePass KDB / KDBX magic bytes (0x03D9A29A) or `.kdbx` / `.kdb` extension.
    if bytes.starts_with(&[0x03, 0xD9, 0xA2, 0x9A])
        || has_extension_ci(source_path, "kdbx")
        || has_extension_ci(source_path, "kdb")
    {
        return import_kdbx(bytes, password, keyfile, vault_id, now_ms);
    }

    // 2. 1Password `.1pux` archive by extension.
    if has_extension_ci(source_path, "1pux") {
        return import_1pux(bytes, vault_id, now_ms);
    }

    // 3. OpenPGP armored or `.pgp`/`.gpg` archive (surfaces actionable Proton Pass guidance).
    if has_extension_ci(source_path, "pgp")
        || has_extension_ci(source_path, "gpg")
        || bytes.starts_with(b"-----BEGIN PGP")
    {
        return import_proton_zip(bytes, vault_id, now_ms);
    }

    // 4. ZIP archives (`PK\x03\x04` / `PK\x05\x06` or `.zip` extension): 1PUX vs Bitwarden vs Proton.
    if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || bytes.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || has_extension_ci(source_path, "zip")
    {
        match import_1pux(bytes, vault_id, now_ms) {
            Ok(bundle) => return Ok(bundle),
            Err(
                err @ (ImportError::ArchiveLimitExceeded(_)
                | ImportError::ResourceLimitExceeded { .. }),
            ) => return Err(err),
            Err(_) => {}
        }
        match parse_bitwarden_zip(bytes, password, vault_id, now_ms) {
            Ok(bw_bundle) => {
                if bw_bundle.items.is_empty()
                    && bw_bundle.folders.is_empty()
                    && bw_bundle.collections.is_empty()
                {
                    match import_proton_zip(bytes, vault_id, now_ms) {
                        Ok(proton_bundle)
                            if !proton_bundle.items.is_empty()
                                || !proton_bundle.folders.is_empty() =>
                        {
                            return Ok(proton_bundle);
                        }
                        Err(err @ ImportError::UnsupportedCipher(_)) => return Err(err),
                        _ => {}
                    }
                }
                return Ok(bw_bundle);
            }
            Err(
                err @ (ImportError::PasswordRequired { .. }
                | ImportError::InvalidCredentials { .. }
                | ImportError::BitwardenAccountRestricted
                | ImportError::ArchiveLimitExceeded(_)
                | ImportError::ResourceLimitExceeded { .. }),
            ) => return Err(err),
            Err(_) => {
                return import_proton_zip(bytes, vault_id, now_ms);
            }
        }
    }

    // 5. JSON exports (`{...}` or `.json` / `.cxf` extension).
    let trimmed = strip_utf8_bom_and_ws(bytes);
    if trimmed.starts_with(b"{")
        || has_extension_ci(source_path, "json")
        || has_extension_ci(source_path, "cxf")
    {
        if let Ok(probe) = serde_json::from_slice::<JsonFormatProbe>(trimmed) {
            if probe.encrypted == Some(true) {
                if probe.password_protected == Some(true) {
                    return match password {
                        Some(pw) => parse_bitwarden_encrypted_json(bytes, pw, vault_id, now_ms),
                        None => Err(ImportError::PasswordRequired {
                            format: ImportFormat::BitwardenEncryptedJson,
                        }),
                    };
                }
                if probe.vaults.is_some() {
                    return import_proton_zip(bytes, vault_id, now_ms);
                }
                // Account-restricted Bitwarden JSON -> surfaces BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE.
                return parse_bitwarden_json(bytes, vault_id, now_ms);
            }
            if probe.accounts.is_some() || probe.exporter.is_some() {
                return import_cxf_json(bytes, vault_id, now_ms);
            }
            if probe.vaults.is_some() {
                return import_proton_zip(bytes, vault_id, now_ms);
            }
            if probe.dashlane_authentifiant.is_some()
                || probe.dashlane_cards.is_some()
                || probe.dashlane_payment_means.is_some()
                || probe.dashlane_notes.is_some()
                || (probe.credentials.is_some() && probe.items.is_none())
            {
                return import_dashlane_json(bytes, vault_id, now_ms);
            }
            if probe.items.is_some() || probe.folders.is_some() || probe.collections.is_some() {
                return parse_bitwarden_json(bytes, vault_id, now_ms);
            }
        }
        if has_extension_ci(source_path, "cxf") {
            return import_cxf_json(bytes, vault_id, now_ms);
        }
        return parse_bitwarden_json(bytes, vault_id, now_ms);
    }

    // 6. CSV dialects detected strictly from non-secret header column names.
    match detect_csv_format(trimmed) {
        CliImportFormat::BitwardenCsv => parse_bitwarden_csv(bytes, vault_id, now_ms),
        CliImportFormat::DashlaneCsv => import_dashlane_csv(bytes, vault_id, now_ms),
        CliImportFormat::FirefoxCsv => {
            import_browser_csv(bytes, BrowserFlavor::Firefox, vault_id, now_ms)
        }
        CliImportFormat::SafariCsv => {
            import_browser_csv(bytes, BrowserFlavor::Safari, vault_id, now_ms)
        }
        CliImportFormat::ChromeCsv => {
            import_browser_csv(bytes, BrowserFlavor::AutoDetect, vault_id, now_ms)
        }
        _ => parse_generic_csv(bytes, vault_id, now_ms),
    }
}

fn detect_csv_format(trimmed: &[u8]) -> CliImportFormat {
    let first_line = trimmed
        .split(|&b| b == b'\n' || b == b'\r')
        .find(|line| !line.iter().all(u8::is_ascii_whitespace))
        .unwrap_or_default();

    let Ok(header_str) = std::str::from_utf8(first_line) else {
        return CliImportFormat::Csv;
    };

    let cols: HashSet<String> = header_str
        .split(',')
        .map(|h| h.trim().trim_matches('"').trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    if cols.contains("login_username")
        || cols.contains("login_password")
        || (cols.contains("type")
            && cols.contains("name")
            && (cols.contains("folder")
                || cols.contains("collections")
                || cols.contains("login_uri")))
    {
        return CliImportFormat::BitwardenCsv;
    }

    if cols.contains("otpsecret")
        || cols.contains("username2")
        || cols.contains("cc_number")
        || (cols.contains("domain") && cols.contains("category"))
        || (cols.contains("content") && cols.contains("title") && cols.contains("category"))
    {
        return CliImportFormat::DashlaneCsv;
    }

    if cols.contains("httprealm")
        || cols.contains("formactionorigin")
        || cols.contains("timepasswordchanged")
    {
        return CliImportFormat::FirefoxCsv;
    }

    if cols.contains("otpauth")
        || (cols.contains("title") && cols.contains("notes") && cols.contains("url"))
    {
        return CliImportFormat::SafariCsv;
    }

    if cols.contains("url") && cols.contains("username") && cols.contains("password") {
        return CliImportFormat::ChromeCsv;
    }

    CliImportFormat::Csv
}

fn has_extension_ci(path: &Path, expected_ext: &str) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected_ext))
}

fn strip_utf8_bom_and_ws(bytes: &[u8]) -> &[u8] {
    let without_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let first_non_ws = without_bom
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(without_bom.len());
    &without_bom[first_non_ws..]
}

async fn load_all_active_items(vault: &CipharxVault) -> Result<Vec<VaultItem>, CliError> {
    let metas = vault.list_items(&ItemFilter::default()).await?;
    let mut items = Vec::with_capacity(metas.len());
    for meta in metas {
        let item = vault.get_item(meta.id).await?;
        items.push(item);
    }
    Ok(items)
}

async fn load_item_attachments(
    vault: &CipharxVault,
    items: &[VaultItem],
) -> Result<HashMap<ItemId, Vec<ImportedAttachment>>, CliError> {
    let mut map: HashMap<ItemId, Vec<ImportedAttachment>> = HashMap::new();
    for item in items {
        if item.metadata.attachments.is_empty() {
            continue;
        }
        let mut list = Vec::with_capacity(item.metadata.attachments.len());
        for att in &item.metadata.attachments {
            let bytes = vault.read_attachment(item.metadata.id, att.id).await?;
            list.push(ImportedAttachment {
                file_name: att.file_name.clone(),
                mime_type: att.mime_type.clone(),
                bytes,
            });
        }
        map.insert(item.metadata.id, list);
    }
    Ok(map)
}

fn format_import_preview(
    preview: &ImportPreview,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(preview).map_err(|err| {
            CliError::general(format!("failed serializing import preview JSON: {err}"))
        })?;
        let notice = format_warnings_notice(&preview.warnings);
        return Ok(match notice {
            Some(n) => CommandOutput::with_notice(text, n),
            None => CommandOutput::stdout(text),
        });
    }
    Ok(CommandOutput::stdout(render_import_preview_human(preview)))
}

fn render_import_preview_human(preview: &ImportPreview) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} ({:?})",
        style_heading("Import Preview"),
        preview.format
    );
    let _ = writeln!(out, "  Items to import: {}", preview.total_items);
    for (item_type, count) in &preview.counts_by_type {
        let _ = writeln!(out, "    {item_type:<16} {count}");
    }
    let _ = writeln!(out, "  Folders:         {}", preview.folder_count);
    let _ = writeln!(out, "  Collections:     {}", preview.collection_count);
    let _ = writeln!(out, "  Attachments:     {}", preview.attachment_count);
    let _ = writeln!(out, "  Passkeys:        {}", preview.passkey_count);
    let _ = writeln!(out, "  Skipped:         {}", preview.skipped.len());

    if !preview.skipped.is_empty() {
        let _ = writeln!(out, "  Skipped details:");
        for sk in preview.skipped.iter().take(10) {
            let title = sk.title.as_deref().unwrap_or("<untitled>");
            let _ = writeln!(out, "    - #{}: {} ({})", sk.index, title, sk.reason);
        }
        if preview.skipped.len() > 10 {
            let _ = writeln!(
                out,
                "    ... and {} more skipped item(s)",
                preview.skipped.len() - 10
            );
        }
    }

    if !preview.warnings.is_empty() {
        let _ = writeln!(out, "  {}:", style_warn("Warnings"));
        for w in &preview.warnings {
            let _ = writeln!(out, "    - [{}] {}", style_dim(&w.code), w.message);
        }
    }

    out.trim_end_matches('\n').to_owned()
}

fn format_import_report(report: &ImportReport, as_json: bool) -> Result<CommandOutput, CliError> {
    let notice = format_warnings_notice(&report.warnings);
    if as_json {
        let text = serde_json::to_string_pretty(report).map_err(|err| {
            CliError::general(format!("failed serializing import report JSON: {err}"))
        })?;
        return Ok(match notice {
            Some(n) => CommandOutput::with_notice(text, n),
            None => CommandOutput::stdout(text),
        });
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} ({:?})",
        style_heading("Import Complete"),
        report.format
    );
    let _ = writeln!(out, "  Imported items:       {}", report.imported_items);
    let _ = writeln!(out, "  Imported folders:     {}", report.imported_folders);
    let _ = writeln!(
        out,
        "  Imported attachments: {}",
        report.imported_attachments
    );
    if !report.collections_requiring_shared_vaults.is_empty() {
        let _ = writeln!(
            out,
            "  Collections -> shared vaults: {}",
            report.collections_requiring_shared_vaults.join(", ")
        );
    }
    if !report.skipped.is_empty() {
        let _ = writeln!(out, "  Skipped items:        {}", report.skipped.len());
    }

    let trimmed = out.trim_end_matches('\n').to_owned();
    Ok(match notice {
        Some(n) => CommandOutput::with_notice(trimmed, n),
        None => CommandOutput::stdout(trimmed),
    })
}

fn format_warnings_notice(warnings: &[ImportWarning]) -> Option<String> {
    if warnings.is_empty() {
        return None;
    }
    let lines: Vec<String> = warnings
        .iter()
        .map(|w| format!("Warning [{}]: {}", w.code, w.message))
        .collect();
    Some(lines.join("\n"))
}

fn map_import_error(err: ImportError) -> CliError {
    match err {
        ImportError::BitwardenAccountRestricted => {
            CliError::usage(BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE)
        }
        ImportError::PasswordRequired { format } => CliError::auth(format!(
            "password required to decrypt {format:?} export; pass --password-stdin or run interactively"
        )),
        ImportError::InvalidCredentials { format } => CliError::auth(format!(
            "wrong password or corrupted MAC while decrypting {format:?} export"
        )),
        ImportError::UnsupportedCipher(msg) => CliError::usage(msg),
        ImportError::MalformedInput { format, detail } => {
            CliError::usage(format!("invalid {format:?} input: {detail}"))
        }
        ImportError::ArchiveLimitExceeded(msg) => {
            CliError::usage(format!("archive safety limit exceeded: {msg}"))
        }
        ImportError::ResourceLimitExceeded { format, detail } => {
            CliError::usage(format!("{format} resource limit exceeded: {detail}"))
        }
        ImportError::Store(store_err) => CliError::from_store(store_err),
        ImportError::Io(io_err) => CliError::general(format!("I/O error: {io_err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_header_auto_detector_distinguishes_dialects() {
        assert_eq!(
            detect_csv_format(
                b"folder,favorite,type,name,notes,login_uri,login_username,login_password\n"
            ),
            CliImportFormat::BitwardenCsv
        );
        assert_eq!(
            detect_csv_format(b"username,username2,title,password,note,url,category,otpSecret\n"),
            CliImportFormat::DashlaneCsv
        );
        assert_eq!(
            detect_csv_format(b"url,username,password,httpRealm,formActionOrigin,guid\n"),
            CliImportFormat::FirefoxCsv
        );
        assert_eq!(
            detect_csv_format(b"Title,URL,Username,Password,Notes,OTPAuth\n"),
            CliImportFormat::SafariCsv
        );
        assert_eq!(
            detect_csv_format(b"name,url,username,password,note\n"),
            CliImportFormat::ChromeCsv
        );
        assert_eq!(
            detect_csv_format(b"service,account,secret\n"),
            CliImportFormat::Csv
        );
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFF_u32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn build_store_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data, declared_uncompressed_override) in entries {
            let name_bytes = name.as_bytes();
            let crc = crc32_ieee(data);
            let comp_len = u32::try_from(data.len()).expect("test entry fits u32");
            let uncomp_len = declared_uncompressed_override.unwrap_or(comp_len);
            let local_offset = u32::try_from(out.len()).expect("test zip offset fits u32");

            out.extend_from_slice(&0x0403_4B50_u32.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0_u16.to_le_bytes()); // flags
            out.extend_from_slice(&0_u16.to_le_bytes()); // method = STORE
            out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&(u16::try_from(name_bytes.len()).unwrap()).to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4B50_u32.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0_u16.to_le_bytes()); // flags
            central.extend_from_slice(&0_u16.to_le_bytes()); // method = STORE
            central.extend_from_slice(&0_u16.to_le_bytes()); // mod time
            central.extend_from_slice(&0_u16.to_le_bytes()); // mod date
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&comp_len.to_le_bytes());
            central.extend_from_slice(&uncomp_len.to_le_bytes());
            central.extend_from_slice(&(u16::try_from(name_bytes.len()).unwrap()).to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes()); // extra len
            central.extend_from_slice(&0_u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0_u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0_u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0_u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let cd_offset = u32::try_from(out.len()).expect("cd offset fits u32");
        let cd_size = u32::try_from(central.len()).expect("cd size fits u32");
        let count = u16::try_from(entries.len()).expect("entry count fits u16");
        out.extend_from_slice(&central);

        out.extend_from_slice(&0x0605_4B50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0_u16.to_le_bytes()); // cd start disk
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // comment len
        out
    }

    #[test]
    fn zip_auto_detect_surfaces_resource_and_archive_limit_errors_immediately() {
        let vault_id = VaultId::new_v7(1_700_000_000_000, [7; 10]);
        let now_ms = 1_700_000_000_000;
        let source_path = Path::new("export.zip");

        // 1. Bitwarden encrypted ZIP exceeding PBKDF2 ceiling must NOT fall through to Proton.
        let bw_data = br#"{
            "encrypted": true,
            "passwordProtected": true,
            "salt": "test-salt",
            "kdfIterations": 5000000,
            "kdfType": 0,
            "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
            "data": "2.AAAA|BBBB|CCCC"
        }"#;
        let bw_zip = build_store_zip(&[("data.json", bw_data, None)]);
        let pw = SecretString::from("test-password".to_owned());
        let bw_err =
            parse_import_bundle_auto(&bw_zip, source_path, Some(&pw), None, vault_id, now_ms)
                .expect_err("Bitwarden ZIP KDF cap must fail");
        assert!(
            matches!(
                bw_err,
                ImportError::ResourceLimitExceeded {
                    format: ImportFormat::BitwardenEncryptedJson,
                    ..
                }
            ),
            "expected ResourceLimitExceeded from Bitwarden ZIP, got: {bw_err:?}"
        );
        let cli_err = map_import_error(bw_err);
        assert!(
            cli_err
                .to_string()
                .to_ascii_lowercase()
                .contains("resource limit exceeded"),
            "unexpected CLI error formatting: {cli_err}"
        );

        // 2. 1PUX ZIP exceeding group cap (5,001 vaults) must NOT fall through to Bitwarden/Proton.
        let mut onepux_json = String::from(r#"{"accounts":[{"vaults":["#);
        for i in 0..=cipharx_import::MAX_IMPORT_GROUPS {
            if i > 0 {
                onepux_json.push(',');
            }
            let _ = write!(
                onepux_json,
                r#"{{"attrs":{{"uuid":"v-{i}","name":"Vault {i}"}},"items":[]}}"#
            );
        }
        onepux_json.push_str(r#"]}],"version":3}"#);
        let onepux_zip = build_store_zip(&[("export.data", onepux_json.as_bytes(), None)]);
        let onepux_err =
            parse_import_bundle_auto(&onepux_zip, source_path, None, None, vault_id, now_ms)
                .expect_err("1PUX ZIP group cap must fail");
        assert!(
            matches!(
                onepux_err,
                ImportError::ResourceLimitExceeded {
                    format: ImportFormat::OnePassword1Pux,
                    ..
                }
            ),
            "expected ResourceLimitExceeded from 1PUX ZIP, got: {onepux_err:?}"
        );

        // 3. Oversized declared ZIP entry must fail immediately with ArchiveLimitExceeded.
        let forged_size = u32::try_from(cipharx_import::MAX_SINGLE_ATTACHMENT_BYTES + 1024)
            .expect("forged size fits u32");
        let bomb_zip = build_store_zip(&[("export.data", b"{}", Some(forged_size))]);
        let bomb_err =
            parse_import_bundle_auto(&bomb_zip, source_path, None, None, vault_id, now_ms)
                .expect_err("oversized ZIP entry must fail");
        assert!(
            matches!(bomb_err, ImportError::ArchiveLimitExceeded(_)),
            "expected ArchiveLimitExceeded, got: {bomb_err:?}"
        );
    }
}
