// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx health` Watchtower offline vault hygiene audit and opt-in padded HIBP scan (Wave 4 Seam W4-S2).
//!
//! ## Privacy & Security Invariants
//! - Runs 100% offline by default (`WatchtowerEngine::audit_offline` — zero network calls).
//! - HIBP breach checks occur **only** when `--hibp` is explicitly passed, using 5-character
//!   uppercase SHA-1 k-anonymity prefixes + `Add-Padding: true` over post-quantum `rustls` TLS
//!   (`X25519MLKEM768`).
//! - Emits metadata-only findings and never prints plaintext passwords, card PANs, or secret hashes.

use std::fmt::Write as _;
use std::path::PathBuf;

use cipharx_core::item::VaultItem;
use cipharx_store::{CipharxVault, ItemFilter, VaultStore as _};
use cipharx_watchtower::{
    HibpClient, HibpConfig, IssueSeverity, WatchtowerConfig, WatchtowerEngine, WatchtowerError,
    WatchtowerFinding, WatchtowerIssueKind, WatchtowerReport,
};
use clap::Args;

use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_ms, open_and_unlock_vault, resolve_vault_path, style_dim, style_heading, style_warn,
};

/// Arguments for `cx health`.
#[derive(Debug, Args)]
pub struct HealthArgs {
    /// Path to a local CiphArx vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Opt in to Have I Been Pwned k-anonymity breach checking (5-char SHA-1 prefix, Add-Padding: true, PQ TLS).
    #[arg(long)]
    pub hibp: bool,
    /// Minimum password age in days before flagging aged passwords (default: 365; 0 disables).
    #[arg(long = "aged-days")]
    pub aged_days: Option<u64>,
    /// Emit structured JSON output (`WatchtowerReport`, strictly metadata-only).
    #[arg(long)]
    pub json: bool,
}

/// Execute `cx health`.
pub async fn run_health(args: HealthArgs) -> Result<CommandOutput, CliError> {
    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_health(&vault, &args, now_unix_ms()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `cx health` against an already-open [`CipharxVault`].
pub async fn execute_health(
    vault: &CipharxVault,
    args: &HealthArgs,
    now_ms: u64,
) -> Result<CommandOutput, CliError> {
    execute_health_with_hibp_config(vault, args, now_ms, HibpConfig::default()).await
}

/// Testable implementation of `cx health` allowing an explicit [`HibpConfig`] (e.g. local
/// loopback mock HIBP server in integration tests).
pub async fn execute_health_with_hibp_config(
    vault: &CipharxVault,
    args: &HealthArgs,
    now_ms: u64,
    hibp_config: HibpConfig,
) -> Result<CommandOutput, CliError> {
    let active_meta = vault.list_items(&ItemFilter::default()).await?;
    let mut items: Vec<VaultItem> = Vec::with_capacity(active_meta.len());
    for meta in active_meta {
        let item = vault.get_item(meta.id).await?;
        items.push(item);
    }

    let mut config = WatchtowerConfig::default();
    if let Some(days) = args.aged_days {
        config.aged_threshold_days = days;
    }

    let mut report = WatchtowerEngine::new().audit_offline(&items, now_ms, &config);

    if args.hibp {
        let client = HibpClient::new(hibp_config).map_err(map_watchtower_error)?;
        let breached = client
            .audit_items(&items)
            .await
            .map_err(map_watchtower_error)?;
        report.merge_findings(breached);
    }

    format_health_report(&report, args.hibp, args.json)
}

/// Format a [`WatchtowerReport`] as structured JSON or human-readable terminal output.
pub fn format_health_report(
    report: &WatchtowerReport,
    hibp_enabled: bool,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    if as_json {
        let text = serde_json::to_string_pretty(report)
            .map_err(|err| CliError::general(format!("failed serializing health JSON: {err}")))?;
        return Ok(CommandOutput::stdout(text));
    }

    let s = &report.summary;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {}/100  ({})",
        style_heading("Watchtower Health Score:"),
        s.health_score,
        style_dim(&format!(
            "{} active item{} scanned",
            s.total_items_scanned,
            if s.total_items_scanned == 1 { "" } else { "s" }
        ))
    );
    let _ = writeln!(
        out,
        "  HIBP Breach Check: {}",
        if hibp_enabled {
            "enabled (k-anonymity 5-char SHA-1 prefix, Add-Padding: true, PQ TLS)"
        } else {
            "offline only (pass --hibp to opt in to breach checks)"
        }
    );
    let _ = writeln!(out, "  Summary:");
    let _ = writeln!(out, "    Breached passwords: {}", s.breached_count);
    let _ = writeln!(out, "    Weak passwords:     {}", s.weak_count);
    let _ = writeln!(out, "    Reused passwords:   {}", s.reused_count);
    let _ = writeln!(out, "    Aged passwords:     {}", s.aged_count);
    let _ = writeln!(out, "    Insecure HTTP URIs: {}", s.insecure_uri_count);
    let _ = writeln!(out, "    Expiring cards:     {}", s.expiring_card_count);
    let _ = writeln!(out, "    Missing 2FA:        {}", s.missing_2fa_count);
    let _ = writeln!(out, "    Passkey available:  {}", s.passkey_available_count);

    if report.findings.is_empty() {
        let _ = write!(out, "\nNo security issues found.");
        return Ok(CommandOutput::stdout(out));
    }

    let _ = writeln!(
        out,
        "\n{} ({}):",
        style_heading("Findings"),
        report.findings.len()
    );
    for finding in &report.findings {
        let badge = format_severity_badge(finding.severity);
        let detail = describe_finding(finding);
        let _ = writeln!(
            out,
            "  {badge}  {} ({}) — {detail}",
            finding.item_title,
            style_dim(&finding.item_id.to_string())
        );
    }

    Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
}

fn format_severity_badge(severity: IssueSeverity) -> String {
    match severity {
        IssueSeverity::Critical => style_warn("[CRITICAL]"),
        IssueSeverity::Warning => style_warn("[WARNING] "),
        IssueSeverity::Info => style_dim("[INFO]    "),
    }
}

fn describe_finding(finding: &WatchtowerFinding) -> String {
    match &finding.issue {
        WatchtowerIssueKind::WeakPassword { score, warning } => match warning {
            Some(msg) if !msg.is_empty() => format!("weak password (score {score}/4): {msg}"),
            _ => format!("weak password (score {score}/4); replace with a generated passphrase"),
        },
        WatchtowerIssueKind::ReusedPassword {
            reuse_group_id,
            count,
        } => format!("reused password shared across {count} items (group {reuse_group_id})"),
        WatchtowerIssueKind::AgedPassword { age_days } => {
            format!("password is {age_days} days old; consider rotating")
        }
        WatchtowerIssueKind::InsecureHttpUri { uri } => {
            format!("insecure plaintext HTTP URI ({uri}); switch to HTTPS")
        }
        WatchtowerIssueKind::ExpiringCard {
            exp_month,
            exp_year,
            expired,
        } => {
            if *expired {
                format!("payment card expired ({exp_month:02}/{exp_year})")
            } else {
                format!("payment card expiring soon ({exp_month:02}/{exp_year})")
            }
        }
        WatchtowerIssueKind::MissingTwoFactor { domain, docs_url } => match docs_url {
            Some(url) if !url.is_empty() => {
                format!("two-factor authentication available for {domain} ({url})")
            }
            _ => format!("two-factor authentication available for {domain}"),
        },
        WatchtowerIssueKind::PasskeyAvailable { domain, docs_url } => match docs_url {
            Some(url) if !url.is_empty() => {
                format!("passkey sign-in available for {domain} ({url}); upgrade from password")
            }
            _ => format!("passkey sign-in available for {domain}; upgrade from password"),
        },
        WatchtowerIssueKind::BreachedPassword { prevalence } => {
            format!(
                "password found in public breach datasets ({prevalence} occurrences); rotate immediately"
            )
        }
    }
}

fn map_watchtower_error(err: WatchtowerError) -> CliError {
    match err {
        WatchtowerError::Http(msg) => CliError::general(format!("Watchtower HIBP error: {msg}")),
        WatchtowerError::InvalidResponse(msg) => {
            CliError::general(format!("invalid HIBP response: {msg}"))
        }
        WatchtowerError::Directory(msg) => {
            CliError::general(format!("Watchtower directory error: {msg}"))
        }
    }
}
