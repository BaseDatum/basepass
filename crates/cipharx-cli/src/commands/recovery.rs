// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx recovery <status|kit|confirm|replace|devices|remove-device|object-removal|export-backup|restore-backup>`
//! command wrapping `cipharx_platform::recovery::{RecoveryService, center}` and Private Base
//! `PrivateBase::recover_with` (`§4.6`, `§4.8`, `G14`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use cipharx_crypto::secret::{ExposeSecret as _, SecretString};
use cipharx_import::backup::privatebase_backup_v1_warning;
use cipharx_platform::recovery::center::{
    export_recovery_backup, list_recovery_devices, list_recovery_factors, recovery_status,
    replace_recovery_kit,
};
use cipharx_platform::recovery::{RecoveryKitArtifact, RecoveryService};
use cipharx_store::CipharxVault;
use clap::{Args, Subcommand};
use privatebase::{DeviceRemovalOutcome, PrivateBase, Recover};

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    DEFAULT_SECRET_FILE_MODE, default_privatebase_options, open_and_unlock_vault,
    prompt_masked_secret, read_secret_from_stdin, resolve_vault_path, stdin_is_interactive,
    style_dim, style_heading, write_secret_file_atomic,
};

/// Top-level arguments for `cx recovery <subcommand>`.
#[derive(Debug, Args)]
pub struct RecoveryArgs {
    #[command(subcommand)]
    pub command: RecoveryCommand,
}

/// Supported `cx recovery` subcommands (`§4.8`).
#[derive(Debug, Subcommand)]
pub enum RecoveryCommand {
    /// Inspect account recoverability level, enrolled factors, off-device copies, and pending removals.
    Status {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Display the unconfirmed 24-word Recovery Kit (and optionally save its printable A4 PDF).
    Kit {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Optional path to write the rendered A4 Recovery Kit PDF (`0600` on Unix).
        #[arg(long)]
        pdf_out: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Confirm the 3 challenged word positions (`--word POS=WORD`, repeatable) of the Recovery Kit.
    Confirm {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Confirmation answers as `POS=WORD` (3 entries matching `kit` challenge positions).
        #[arg(long = "word", required = true)]
        words: Vec<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Rotate/replace the 24-word Recovery Kit using the current Recovery Kit words.
    Replace {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Read the current 24-word Recovery Kit phrase from piped stdin.
        #[arg(long)]
        kit_stdin: bool,
        /// Optional path to write the replacement A4 Recovery Kit PDF (`0600` on Unix).
        #[arg(long)]
        pdf_out: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List enrolled devices recorded in the account membership log and any pending removals.
    Devices {
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Remove a device immediately (with `--kit-stdin`) or schedule a 72-hour delayed removal.
    #[command(name = "remove-device")]
    RemoveDevice {
        /// Hex device ID from `cx recovery devices`.
        device_id: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Authorize immediate removal by reading the 24-word Recovery Kit from piped stdin.
        #[arg(long)]
        kit_stdin: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Object to a pending 72-hour delayed device removal by its 64-hex request ID.
    #[command(name = "object-removal")]
    ObjectRemoval {
        /// 64-hex pending removal request ID.
        request_id: String,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Export an encrypted, signed `.privatebase-backup` recovery archive.
    #[command(name = "export-backup")]
    ExportBackup {
        /// Destination file path for the `.privatebase-backup` archive.
        #[arg(long)]
        out: PathBuf,
        /// Path to a local CiphArx vault database.
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Restore a vault from a `.privatebase-backup` file using a 24-word Recovery Kit.
    #[command(name = "restore-backup")]
    RestoreBackup {
        /// Path to the `.privatebase-backup` archive to restore from.
        file: PathBuf,
        /// Destination vault database path (defaults to OS CiphArx data directory).
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Read the 24-word Recovery Kit phrase from piped stdin.
        #[arg(long)]
        kit_stdin: bool,
        /// Allow replacing an existing non-empty local account (moved aside, never deleted).
        #[arg(long)]
        replace_local: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `cx recovery <subcommand>`.
pub async fn run_recovery(args: RecoveryArgs) -> Result<CommandOutput, CliError> {
    if let RecoveryCommand::RestoreBackup {
        file,
        vault,
        kit_stdin,
        replace_local,
        json,
    } = args.command
    {
        return run_restore_backup(&file, vault.as_deref(), kit_stdin, replace_local, json).await;
    }

    let vault_path = resolve_vault_path(vault_path_of(&args.command))?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let outcome = execute_recovery(&vault, args.command).await;
    vault.close().await;
    outcome
}

async fn run_restore_backup(
    backup_file: &Path,
    vault_override: Option<&Path>,
    kit_stdin: bool,
    replace_local: bool,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if !backup_file.is_file() {
        return Err(CliError::not_found(format!(
            "backup file not found: '{}'",
            backup_file.display()
        )));
    }
    let kit_words = read_kit_secret(kit_stdin, "24-word Recovery Kit phrase:")?;
    let target_path = resolve_vault_path(vault_override)?;

    let recover = Recover::kit(kit_words.expose_secret())
        .backup(backup_file)
        .replace_local(replace_local);
    let recovered = PrivateBase::recover_with(&target_path, recover, default_privatebase_options())
        .await
        .map_err(|err| CliError::auth(format!("failed restoring Private Base backup: {err}")))?;
    let db_name = recovered.database_name().to_owned();
    recovered.close().await;

    let warning = privatebase_backup_v1_warning().message;
    if as_json {
        let doc = serde_json::json!({
            "restored_path": target_path.display().to_string(),
            "database_name": db_name,
            "warning": warning,
        });
        let text = serde_json::to_string_pretty(&doc).map_err(|err| {
            CliError::general(format!("failed serializing restore-backup JSON: {err}"))
        })?;
        return Ok(CommandOutput::with_notice(text, warning));
    }

    Ok(CommandOutput::with_notice(
        format!(
            "Restored vault '{db_name}' into '{}' from '{}'.",
            target_path.display(),
            backup_file.display()
        ),
        warning,
    ))
}

/// Testable core implementation of `cx recovery` against an already-open [`CipharxVault`].
pub async fn execute_recovery(
    vault: &CipharxVault,
    command: RecoveryCommand,
) -> Result<CommandOutput, CliError> {
    let pb = vault.privatebase();
    match command {
        RecoveryCommand::Status { json, .. } => {
            let status = recovery_status(pb).map_err(map_unlock_err)?;
            let factors = list_recovery_factors(pb).map_err(map_unlock_err)?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "status": status,
                    "factors": factors,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing recovery status JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Recovery Center Status"));
            let _ = writeln!(out, "  Level:              {:?}", status.level);
            let _ = writeln!(out, "  Next Step:          {}", status.next_step_text);
            let _ = writeln!(out, "  Kit Confirmed:      {}", status.kit_saved);
            let _ = writeln!(out, "  Kit Available Here: {}", status.kit_available_here);
            let _ = writeln!(out, "  Full Factors:       {}", status.full_factor_count);
            let _ = writeln!(out, "  Platform Key:       {:?}", status.platform_key);
            let _ = writeln!(out, "  Other Devices:      {}", status.other_active_devices);
            let _ = writeln!(out, "  Virtual Device:     {}", status.virtual_device_copy);
            let _ = writeln!(out, "  Enrolled Factors:   {}", factors.len());
            if !status.pending_removals.is_empty() {
                let _ = writeln!(
                    out,
                    "  Pending Removals:   {}",
                    status.pending_removals.len()
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        RecoveryCommand::Kit { pdf_out, json, .. } => {
            let (_kit, mut artifact) = RecoveryService::prepare_kit(pb).map_err(map_unlock_err)?;
            format_and_maybe_save_kit(&mut artifact, pdf_out.as_deref(), json)
        }
        RecoveryCommand::Confirm { words, json, .. } => {
            let answers = parse_confirmation_words(&words)?;
            let (kit, mut artifact) = RecoveryService::prepare_kit(pb).map_err(map_unlock_err)?;
            artifact.zeroize_pdf_bytes();
            let refs: Vec<(u8, &str)> = answers.iter().map(|(p, w)| (*p, w.as_str())).collect();
            RecoveryService::confirm_kit(pb, &kit, &refs).map_err(map_unlock_err)?;
            if json {
                return Ok(CommandOutput::stdout("{\"confirmed\":true}"));
            }
            Ok(CommandOutput::stdout(
                "Recovery Kit confirmed and recorded in your account membership log.",
            ))
        }
        RecoveryCommand::Replace {
            kit_stdin,
            pdf_out,
            json,
            ..
        } => {
            let current_words = read_kit_secret(kit_stdin, "Current 24-word Recovery Kit phrase:")?;
            let (_new_kit, mut artifact) =
                replace_recovery_kit(pb, &current_words).map_err(map_unlock_err)?;
            format_and_maybe_save_kit(&mut artifact, pdf_out.as_deref(), json)
        }
        RecoveryCommand::Devices { json, .. } => {
            let devices = list_recovery_devices(pb).map_err(map_unlock_err)?;
            if json {
                let text = serde_json::to_string_pretty(&devices).map_err(|err| {
                    CliError::general(format!("failed serializing devices JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            if devices.is_empty() {
                return Ok(CommandOutput::stdout("No devices recorded."));
            }
            let mut out = String::new();
            let _ = writeln!(out, "{}", style_heading("Enrolled Account Devices"));
            for dev in &devices {
                let this_tag = if dev.is_this_device {
                    " (this device)"
                } else {
                    ""
                };
                let state = if dev.active { "active" } else { "removed" };
                let pending = dev
                    .pending_removal
                    .as_ref()
                    .map(|p| format!(" [removal pending: {}]", hex::encode(p.request_id)))
                    .unwrap_or_default();
                let _ = writeln!(out, "  {}  {state}{this_tag}{pending}", dev.device_id);
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        RecoveryCommand::RemoveDevice {
            device_id,
            kit_stdin,
            json,
            ..
        } => {
            let trimmed = device_id.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("device_id must not be empty"));
            }
            let kit = if kit_stdin {
                Some(read_secret_from_stdin()?)
            } else {
                None
            };
            let outcome = RecoveryService::remove_device_delayed(pb, trimmed, kit.as_ref())
                .map_err(map_unlock_err)?;
            if json {
                let text = serde_json::to_string_pretty(&outcome).map_err(|err| {
                    CliError::general(format!("failed serializing remove-device JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            match outcome {
                DeviceRemovalOutcome::Removed {
                    device_id,
                    rotated_key_generation,
                } => Ok(CommandOutput::stdout(format!(
                    "Removed device {device_id} immediately (key_generation={rotated_key_generation:?})."
                ))),
                DeviceRemovalOutcome::Scheduled { removal } => Ok(CommandOutput::stdout(format!(
                    "Scheduled 72-hour delayed removal for device {} (request_id={}, effective_at={}).",
                    removal.target_device_id,
                    hex::encode(removal.request_id),
                    removal.effective_at_unix_secs
                ))),
            }
        }
        RecoveryCommand::ObjectRemoval {
            request_id, json, ..
        } => {
            let trimmed = request_id.trim();
            if trimmed.is_empty() {
                return Err(CliError::usage("request_id must not be empty"));
            }
            RecoveryService::object_to_device_removal(pb, trimmed).map_err(map_unlock_err)?;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "request_id": trimmed,
                    "objected": true,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing object-removal JSON: {err}"))
                })?;
                return Ok(CommandOutput::stdout(text));
            }
            Ok(CommandOutput::stdout(format!(
                "Recorded objection to pending device removal {trimmed}."
            )))
        }
        RecoveryCommand::ExportBackup { out, json, .. } => {
            if out.as_os_str().is_empty() {
                return Err(CliError::usage("--out path must not be empty"));
            }
            let report = export_recovery_backup(pb, &out).map_err(map_unlock_err)?;
            let warning = privatebase_backup_v1_warning().message;
            if json {
                let text = serde_json::to_string_pretty(&serde_json::json!({
                    "report": report,
                    "warning": warning,
                }))
                .map_err(|err| {
                    CliError::general(format!("failed serializing export-backup JSON: {err}"))
                })?;
                return Ok(CommandOutput::with_notice(text, warning));
            }
            Ok(CommandOutput::with_notice(
                format!(
                    "Exported encrypted Private Base backup '{}' ({} bytes).",
                    report.path.display(),
                    report.bytes
                ),
                warning,
            ))
        }
        RecoveryCommand::RestoreBackup { .. } => Err(CliError::usage(
            "restore-backup runs before opening a vault; invoke via `cx recovery restore-backup`",
        )),
    }
}

fn format_and_maybe_save_kit(
    artifact: &mut RecoveryKitArtifact,
    pdf_out: Option<&Path>,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if let Some(path) = pdf_out {
        write_secret_file_atomic(path, &artifact.pdf_bytes, Some(DEFAULT_SECRET_FILE_MODE))?;
    }
    artifact.zeroize_pdf_bytes();

    if as_json {
        let doc = serde_json::json!({
            "fingerprint": artifact.fingerprint,
            "created_at_unix_secs": artifact.created_at_unix_secs,
            "confirmation_positions": artifact.confirmation_positions,
            "words": artifact.words.expose_secret(),
            "qr_text": artifact.qr_text.expose_secret(),
            "pdf_saved_to": pdf_out.map(|p| p.display().to_string()),
        });
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing kit JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", style_heading("CiphArx Recovery Kit"));
    let _ = writeln!(out, "  Fingerprint:  {}", artifact.fingerprint);
    let _ = writeln!(out, "  24 Words:     {}", artifact.words.expose_secret());
    let _ = writeln!(
        out,
        "  Confirm Pos:  #{}, #{}, #{}",
        artifact.confirmation_positions[0],
        artifact.confirmation_positions[1],
        artifact.confirmation_positions[2]
    );
    if let Some(path) = pdf_out {
        let _ = writeln!(out, "  PDF Saved:    {}", path.display());
    }
    let _ = write!(
        out,
        "  {}",
        style_dim(
            "Store this Recovery Kit offline; confirm with `cx recovery confirm --word POS=WORD ...`."
        )
    );
    Ok(CommandOutput::stdout(out))
}

fn read_kit_secret(from_stdin: bool, prompt: &str) -> Result<SecretString, CliError> {
    if from_stdin {
        return read_secret_from_stdin();
    }
    if stdin_is_interactive() {
        return prompt_masked_secret(prompt);
    }
    Err(CliError::usage(
        "Recovery Kit phrase requires --kit-stdin in non-interactive mode",
    ))
}

fn parse_confirmation_words(raw: &[String]) -> Result<Vec<(u8, String)>, CliError> {
    if raw.len() != 3 {
        return Err(CliError::usage(
            "expected exactly 3 --word POS=WORD confirmation entries",
        ));
    }
    let mut out = Vec::with_capacity(3);
    for entry in raw {
        let Some((pos_s, word_s)) = entry.split_once('=') else {
            return Err(CliError::usage(format!(
                "invalid --word '{entry}'; expected POS=WORD (e.g. 3=abandon)"
            )));
        };
        let pos: u8 = pos_s.trim().parse().map_err(|_| {
            CliError::usage(format!(
                "invalid word position '{pos_s}'; expected integer in 1..=24"
            ))
        })?;
        if !(1..=24).contains(&pos) {
            return Err(CliError::usage(format!(
                "word position {pos} out of range (expected 1..=24)"
            )));
        }
        let word = word_s.trim().to_ascii_lowercase();
        if word.is_empty() {
            return Err(CliError::usage("confirmation word must not be empty"));
        }
        out.push((pos, word));
    }
    Ok(out)
}

fn map_unlock_err(err: cipharx_platform::unlock::UnlockError) -> CliError {
    CliError::auth(err.to_string())
}

fn vault_path_of(cmd: &RecoveryCommand) -> Option<&Path> {
    match cmd {
        RecoveryCommand::Status { vault, .. }
        | RecoveryCommand::Kit { vault, .. }
        | RecoveryCommand::Confirm { vault, .. }
        | RecoveryCommand::Replace { vault, .. }
        | RecoveryCommand::Devices { vault, .. }
        | RecoveryCommand::RemoveDevice { vault, .. }
        | RecoveryCommand::ObjectRemoval { vault, .. }
        | RecoveryCommand::ExportBackup { vault, .. }
        | RecoveryCommand::RestoreBackup { vault, .. } => vault.as_deref(),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        recovery: RecoveryArgs,
    }

    #[test]
    fn clap_parses_all_recovery_subcommands() {
        for argv in [
            vec!["cx", "status", "--json"],
            vec!["cx", "kit", "--pdf-out", "/tmp/kit.pdf"],
            vec![
                "cx",
                "confirm",
                "--word",
                "1=abandon",
                "--word",
                "5=ability",
                "--word",
                "12=able",
            ],
            vec!["cx", "replace", "--kit-stdin"],
            vec!["cx", "devices"],
            vec!["cx", "remove-device", "deadbeef"],
            vec!["cx", "object-removal", "cafebabe"],
            vec![
                "cx",
                "export-backup",
                "--out",
                "/tmp/out.privatebase-backup",
            ],
            vec![
                "cx",
                "restore-backup",
                "/tmp/in.privatebase-backup",
                "--kit-stdin",
            ],
        ] {
            TestCli::try_parse_from(argv).expect("parse recovery subcommand");
        }
    }

    #[test]
    fn parse_confirmation_words_validates_bounds_and_count() {
        let parsed = parse_confirmation_words(&[
            "1=Abandon".to_owned(),
            "12=ability".to_owned(),
            "24=able".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                (1, "abandon".to_owned()),
                (12, "ability".to_owned()),
                (24, "able".to_owned()),
            ]
        );
        assert!(parse_confirmation_words(&["1=a".to_owned()]).is_err());
        assert!(
            parse_confirmation_words(&["0=a".to_owned(), "2=b".to_owned(), "3=c".to_owned(),])
                .is_err()
        );
    }
}
