// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx inject` template secret injection command (Wave 4 Seam W4-S2).
//!
//! Scans input templates from `--in-file` or `stdin` for `{{ cx://... }}` placeholders
//! (tolerating optional inner whitespace), resolves every distinct secret reference once,
//! and writes rendered output atomically to `--out-file` (`0600` default on Unix) or `stdout`.
//!
//! ## Fail-Closed Invariant
//! Any malformed or unresolved `{{ cx://... }}` placeholder fails closed with
//! [`crate::exit::CliExitCode::UsageOrValidation`] or [`crate::exit::CliExitCode::NotFound`]
//! before any output is emitted — writing **zero** partial bytes to `--out-file`.

use std::collections::HashMap;
use std::fs;
use std::io::{self, IsTerminal as _, Read as _};
use std::path::PathBuf;

use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_string};
use arxiph_store::ArxiphVault;
use clap::Args;
use zeroize::Zeroizing;

use crate::agent::enforce_cli_seat_secret_access;
use crate::commands::secret_ref::{
    SECRET_REF_SCHEME, SecretReference, parse_secret_reference, resolve_secret_reference,
};
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_secs, open_and_unlock_vault, parse_octal_file_mode, resolve_vault_path,
    write_secret_file_atomic,
};

/// Arguments for `arx inject`.
#[derive(Debug, Args)]
pub struct InjectArgs {
    /// Path to template input file (reads from stdin when omitted).
    #[arg(long = "in-file", short = 'i')]
    pub in_file: Option<PathBuf>,
    /// Write rendered output atomically to a file instead of stdout.
    #[arg(long = "out-file", short = 'o')]
    pub out_file: Option<PathBuf>,
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Unix file permission mode in octal for `--out-file` (default: 0600).
    #[arg(long = "file-mode")]
    pub file_mode: Option<String>,
    /// Optional AI agent seat ID or label (overrides `ARXIPH_SEAT` for access-mode enforcement).
    #[arg(long)]
    pub seat: Option<String>,
}

/// A parsed `{{ cx://... }}` placeholder span discovered inside a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplatePlaceholder {
    /// Trimmed canonical `cx://...` reference string (used as deduplication cache key).
    pub raw_ref: String,
    /// Parsed structured secret reference.
    pub reference: SecretReference,
    /// Byte offset of the opening `{{`.
    pub start: usize,
    /// Byte offset immediately after the closing `}}`.
    pub end: usize,
}

/// Scan `template` for all `{{ cx://... }}` placeholders (tolerating optional inner whitespace).
///
/// Non-Arxiph double-brace expressions (e.g. `{{ .Values.port }}`) are preserved verbatim,
/// while malformed or unclosed `{{ cx://...` placeholders fail closed with
/// [`crate::exit::CliExitCode::UsageOrValidation`].
pub fn scan_template_placeholders(template: &str) -> Result<Vec<TemplatePlaceholder>, CliError> {
    let mut placeholders = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_open) = template[cursor..].find("{{") {
        let open = cursor + rel_open;
        let after_open = open + 2;

        let Some(rel_close) = template[after_open..].find("}}") else {
            let tail_trimmed = template[after_open..].trim_start();
            if tail_trimmed.starts_with(SECRET_REF_SCHEME) {
                return Err(CliError::usage(
                    "unclosed '{{ cx://...' placeholder in template (missing closing '}}')",
                ));
            }
            break;
        };

        let close = after_open + rel_close;
        let inner = template[after_open..close].trim();
        let end = close + 2;

        if inner.starts_with(SECRET_REF_SCHEME) {
            let reference = parse_secret_reference(inner)?;
            placeholders.push(TemplatePlaceholder {
                raw_ref: inner.to_owned(),
                reference,
                start: open,
                end,
            });
        }

        cursor = end;
    }

    Ok(placeholders)
}

/// Resolve every distinct `{{ cx://... }}` placeholder in `template` once and return the
/// rendered output inside a zeroizing [`SecretString`].
pub async fn render_template(
    vault: &ArxiphVault,
    template: &str,
    now_unix_secs: u64,
) -> Result<SecretString, CliError> {
    let placeholders = scan_template_placeholders(template)?;
    if placeholders.is_empty() {
        return Ok(secret_string(template.to_owned()));
    }

    let mut cache: HashMap<String, SecretString> = HashMap::new();
    for ph in &placeholders {
        if !cache.contains_key(&ph.raw_ref) {
            let resolved = resolve_secret_reference(vault, &ph.reference, now_unix_secs).await?;
            cache.insert(ph.raw_ref.clone(), resolved);
        }
    }

    let mut rendered = Zeroizing::new(String::with_capacity(template.len() + 128));
    let mut last = 0usize;
    for ph in &placeholders {
        rendered.push_str(&template[last..ph.start]);
        let secret = cache.get(&ph.raw_ref).ok_or_else(|| {
            CliError::not_found(format!(
                "secret reference '{}' could not be resolved",
                ph.raw_ref
            ))
        })?;
        rendered.push_str(secret.expose_secret());
        last = ph.end;
    }
    rendered.push_str(&template[last..]);

    Ok(secret_string(std::mem::take(&mut *rendered)))
}

/// Execute `arx inject`.
pub async fn run_inject(args: InjectArgs) -> Result<CommandOutput, CliError> {
    if let Some(ref mode_str) = args.file_mode {
        let _ = parse_octal_file_mode(mode_str)?;
    }

    let template = read_template_source(args.in_file.as_deref())?;
    // Fail fast on syntax errors before opening/unlocking vault.
    let placeholders = scan_template_placeholders(&template)?;

    if placeholders.is_empty() {
        let mode = match args.file_mode.as_deref() {
            Some(raw) => Some(parse_octal_file_mode(raw)?),
            None => None,
        };
        return emit_rendered(&template, args.out_file.as_deref(), mode);
    }

    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_inject(&vault, &args, Some(&template), now_unix_secs()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx inject` against an already-open [`ArxiphVault`].
pub async fn execute_inject(
    vault: &ArxiphVault,
    args: &InjectArgs,
    stdin_template: Option<&str>,
    now_unix_secs: u64,
) -> Result<CommandOutput, CliError> {
    let mode = match args.file_mode.as_deref() {
        Some(raw) => Some(parse_octal_file_mode(raw)?),
        None => None,
    };

    let owned_template;
    let template: &str = match stdin_template {
        Some(t) => t,
        None => {
            owned_template = read_template_source(args.in_file.as_deref())?;
            owned_template.as_str()
        }
    };

    let placeholders = scan_template_placeholders(template)?;
    if !placeholders.is_empty() {
        enforce_cli_seat_secret_access(
            vault,
            args.seat.as_deref(),
            None,
            "template_secrets",
            "arx inject",
        )
        .await?;
    }

    let rendered = render_template(vault, template, now_unix_secs).await?;
    emit_rendered(rendered.expose_secret(), args.out_file.as_deref(), mode)
}

fn read_template_source(in_file: Option<&std::path::Path>) -> Result<String, CliError> {
    match in_file {
        Some(path) => {
            if path.as_os_str().is_empty() {
                return Err(CliError::usage("--in-file path must not be empty"));
            }
            fs::read_to_string(path).map_err(|err| {
                CliError::general(format!(
                    "failed reading template file '{}': {err}",
                    path.display()
                ))
            })
        }
        None => {
            if io::stdin().is_terminal() {
                return Err(CliError::usage(
                    "arx inject without --in-file requires piped template input on stdin (stdin is a TTY); pass --in-file <PATH> or pipe stdin",
                ));
            }
            let mut buf = String::new();
            io::stdin().read_to_string(&mut buf).map_err(|err| {
                CliError::general(format!("failed reading template from stdin: {err}"))
            })?;
            Ok(buf)
        }
    }
}

fn emit_rendered(
    rendered: &str,
    out_file: Option<&std::path::Path>,
    mode: Option<u32>,
) -> Result<CommandOutput, CliError> {
    if let Some(path) = out_file {
        write_secret_file_atomic(path, rendered.as_bytes(), mode)?;
        return Ok(CommandOutput::stdout(String::new()));
    }
    Ok(CommandOutput::stdout(rendered.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit::CliExitCode;

    #[test]
    fn scans_bp_placeholders_and_preserves_other_braces() {
        let tpl = "host={{ .Values.host }}\nuser={{cx://personal/DB/username}}\npass={{  cx://personal/DB/password  }}\n";
        let found = scan_template_placeholders(tpl).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].raw_ref, "cx://personal/DB/username");
        assert_eq!(found[1].raw_ref, "cx://personal/DB/password");
    }

    #[test]
    fn rejects_unclosed_or_malformed_bp_placeholders() {
        let unclosed = scan_template_placeholders("token={{ cx://personal/API/secret")
            .expect_err("unclosed placeholder must fail");
        assert_eq!(unclosed.exit_code, CliExitCode::UsageOrValidation);

        let bad_ref = scan_template_placeholders("token={{ cx://personal/../secret }}")
            .expect_err("traversal placeholder must fail");
        assert_eq!(bad_ref.exit_code, CliExitCode::UsageOrValidation);
    }
}
