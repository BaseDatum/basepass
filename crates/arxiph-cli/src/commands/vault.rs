// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx unlock`, `arx lock`, and `arx status` command implementations.

use std::fmt::Write as _;
use std::path::PathBuf;

use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore as _};
use clap::Args;
use serde::Serialize;

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    DEFAULT_SESSION_TTL_SECS, ENV_CX_SESSION, connect_desktop_ipc, decode_cx_session_token,
    default_privatebase_options, encode_cx_session_token, ensure_master_password_configured,
    ipc_lock_desktop, ipc_unlock_desktop, now_unix_secs, probe_desktop_ipc,
    resolve_master_password_for_cli, resolve_vault_path, revoke_cx_session_token, style_dim,
    style_heading,
};

/// Arguments for `arx unlock`.
#[derive(Debug, Args)]
pub struct UnlockArgs {
    /// Path to a local Arxiph vault database (defaults to OS Arxiph data directory).
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Skip desktop IPC and unlock locally using CX_SESSION / ARXIPH_MASTER_PASSWORD / prompt.
    #[arg(long)]
    pub no_ipc: bool,
    /// Emit only the ephemeral CX_SESSION token on stdout (for `export CX_SESSION=$(arx unlock --no-ipc --raw)`).
    #[arg(long)]
    pub raw: bool,
}

/// Arguments for `arx lock`.
#[derive(Debug, Args)]
pub struct LockArgs {
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Skip desktop IPC and clear local session guidance only.
    #[arg(long)]
    pub no_ipc: bool,
}

/// Arguments for `arx status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Path to a local Arxiph vault database to inspect when desktop IPC is unreachable.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Structured status output serialized by `arx status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    pub binary_version: String,
    pub ipc_protocol_version: u16,
    pub desktop_ipc_reachable: bool,
    pub desktop_ipc_paired: bool,
    pub desktop_app_version: Option<String>,
    pub vault_path: String,
    pub vault_lock_state: String,
    pub cx_session_present: bool,
}

/// Execute `arx unlock [--vault <PATH>] [--no-ipc] [--raw]`.
pub async fn run_unlock(args: UnlockArgs) -> Result<CommandOutput, CliError> {
    if !args.no_ipc
        && let Some(mut channel) = connect_desktop_ipc(true).await?
    {
        let unlock_res = ipc_unlock_desktop(&mut channel).await;
        channel.close();
        let vault_ids = unlock_res?;
        if args.raw {
            return Ok(CommandOutput::stdout(String::new()));
        }
        return Ok(CommandOutput::stdout(format!(
            "Unlocked Arxiph desktop session ({} vault{}).",
            vault_ids.len(),
            if vault_ids.len() == 1 { "" } else { "s" }
        )));
    }

    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault_name = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("personal")
        .to_owned();

    let options = VaultOpenOptions::new(vault_name)
        .with_profile(VaultProfile::platform_default())
        .with_privatebase_options(default_privatebase_options());
    let vault = ArxiphVault::open(&vault_path, options)
        .await
        .map_err(CliError::from_store)?;

    let created = match ensure_master_password_configured(&vault, true) {
        Ok(created) => created,
        Err(err) => {
            vault.close().await;
            return Err(err);
        }
    };
    let password = created
        .map(Ok)
        .unwrap_or_else(|| resolve_master_password_for_cli("Master password:", true));
    let session_password = match (vault.is_locked(), password) {
        (true, Ok(pw)) => {
            if let Err(err) = vault.unlock_with_password(&pw) {
                vault.close().await;
                return Err(CliError::auth(format!("failed to unlock vault: {err}")));
            }
            Some(pw)
        }
        (true, Err(err)) => {
            vault.close().await;
            return Err(err);
        }
        (false, Ok(pw)) => Some(pw),
        (false, Err(_)) => None,
    };
    vault.close().await;

    // Owner Ruling #3: emit ONLY an ephemeral CX_SESSION env token (--raw); never write a session file.
    if args.raw {
        let Some(pw) = session_password else {
            return Err(CliError::auth(
                "vault has no password gate and no password was supplied; pass ARXIPH_MASTER_PASSWORD or unlock interactively to mint a CX_SESSION token",
            ));
        };
        let token = encode_cx_session_token(
            &pw,
            Some(&vault_path),
            now_unix_secs(),
            DEFAULT_SESSION_TTL_SECS,
        )?;
        use arxiph_crypto::secret::ExposeSecret as _;
        return Ok(CommandOutput::stdout(token.expose_secret().to_owned()));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} Vault unlocked ({}).",
        style_heading("OK"),
        vault_path.display()
    );
    let _ = write!(
        out,
        "{} No session file is written to disk. For shell automation, run:\n  export {ENV_CX_SESSION}=\"$(arx unlock --no-ipc --raw)\"",
        style_dim("Note:")
    );
    Ok(CommandOutput::stdout(out))
}

/// Execute `arx lock [--vault <PATH>] [--no-ipc]`.
pub async fn run_lock(args: LockArgs) -> Result<CommandOutput, CliError> {
    if !args.no_ipc
        && let Some(mut channel) = connect_desktop_ipc(false).await?
    {
        let res = ipc_lock_desktop(&mut channel).await;
        channel.close();
        res?;
        return Ok(CommandOutput::stdout(
            "Locked Arxiph desktop vaults via authenticated IPC.",
        ));
    }

    let raw_env_session = std::env::var(ENV_CX_SESSION)
        .ok()
        .filter(|v| !v.trim().is_empty());

    let vault_note = args
        .vault
        .as_deref()
        .map(|p| format!(" ({})", p.display()))
        .unwrap_or_default();

    if let Some(raw) = raw_env_session {
        let token = arxiph_crypto::secret_string(raw);
        let revoked = revoke_cx_session_token(&token).unwrap_or(false);
        let key_note = if revoked {
            "Ephemeral session key purged from keystore."
        } else {
            "Local CLI session cleared."
        };
        Ok(CommandOutput::stdout(format!(
            "{key_note}{vault_note} No session file exists on disk; unset the environment token in your shell:\n  unset {ENV_CX_SESSION}"
        )))
    } else {
        Ok(CommandOutput::stdout(format!(
            "Vault session locked{vault_note}. (No local session file exists on disk.)"
        )))
    }
}

/// Execute `arx status [--vault <PATH>] [--json]`.
pub async fn run_status(args: StatusArgs) -> Result<CommandOutput, CliError> {
    let ipc = probe_desktop_ipc().await;
    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let cx_session_present = std::env::var(ENV_CX_SESSION)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .is_some_and(|raw| {
            let sec = arxiph_crypto::secret_string(raw);
            decode_cx_session_token(&sec, now_unix_secs()).is_ok()
        });

    let vault_lock_state = if let Some(locked) = ipc.locked {
        if locked {
            "locked".to_owned()
        } else {
            format!("unlocked ({} desktop vault(s))", ipc.unlocked_vault_count)
        }
    } else if !vault_path.exists() {
        "not_initialized".to_owned()
    } else if cx_session_present {
        "unlocked (ephemeral CX_SESSION)".to_owned()
    } else {
        "locked".to_owned()
    };

    let report = StatusReport {
        binary_version: env!("CARGO_PKG_VERSION").to_owned(),
        ipc_protocol_version: arxiph_ipc::PROTOCOL_VERSION,
        desktop_ipc_reachable: ipc.reachable,
        desktop_ipc_paired: ipc.paired,
        desktop_app_version: ipc.desktop_app_version,
        vault_path: vault_path.display().to_string(),
        vault_lock_state,
        cx_session_present,
    };

    format_status_report(&report, args.json)
}

/// Format a [`StatusReport`] as human-readable text or JSON.
pub fn format_status_report(
    report: &StatusReport,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let json = serde_json::to_string_pretty(report)
            .map_err(|err| CliError::general(format!("failed serializing status JSON: {err}")))?;
        return Ok(CommandOutput::stdout(json));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "arxiph {} (ipc v{})",
        report.binary_version, report.ipc_protocol_version
    );
    let _ = writeln!(
        out,
        "  Desktop IPC: {}",
        if report.desktop_ipc_reachable {
            if report.desktop_ipc_paired {
                "reachable (paired)"
            } else {
                "reachable (not paired)"
            }
        } else {
            "unreachable"
        }
    );
    if let Some(ref app_ver) = report.desktop_app_version {
        let _ = writeln!(out, "  Desktop App: {app_ver}");
    }
    let _ = writeln!(out, "  Vault Path:  {}", report.vault_path);
    let _ = write!(out, "  Vault State: {}", report.vault_lock_state);
    Ok(CommandOutput::stdout(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_report_formats_human_and_json_cleanly() {
        let report = StatusReport {
            binary_version: "0.1.0".to_owned(),
            ipc_protocol_version: arxiph_ipc::PROTOCOL_VERSION,
            desktop_ipc_reachable: false,
            desktop_ipc_paired: false,
            desktop_app_version: None,
            vault_path: "/tmp/personal.db".to_owned(),
            vault_lock_state: "locked".to_owned(),
            cx_session_present: false,
        };

        let human = format_status_report(&report, false).unwrap();
        assert!(human.stdout.contains("arxiph 0.1.0 (ipc v1)"));
        assert!(human.stdout.contains("Desktop IPC: unreachable"));
        assert!(human.stdout.contains("Vault State: locked"));

        let json_out = format_status_report(&report, true).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_out.stdout).unwrap();
        assert_eq!(parsed["ipc_protocol_version"], 1);
        assert_eq!(parsed["desktop_ipc_reachable"], false);
        assert_eq!(parsed["vault_lock_state"], "locked");
    }
}
