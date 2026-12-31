// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Offline Watchtower vault health audit engine (zero network calls, `wasm32`-clean).
//!
//! Runs all six local hygiene checks without touching the network, filesystem, or system
//! clock:
//! 1. Weak passwords (`arxiph_core::strength` / `zxcvbn` with item contextual `user_inputs`)
//! 2. Reused passwords (grouped by ephemeral per-audit keyed BLAKE3 digest)
//! 3. Aged credentials (exceeding [`WatchtowerConfig::aged_threshold_days`])
//! 4. Insecure `http://` login URIs (excluding loopback development origins)
//! 5. Expiring and expired payment cards (end-of-month proleptic Gregorian boundary)
//! 6. Missing 2FA on logins whose domains are in the bundled [`TwoFactorDirectory`]

pub mod passkeys;
pub mod quantum;

pub use passkeys::{check_passkey_adoption, collect_passkey_domains};
pub use quantum::{
    ClassicalUpstreamTlsInfo, HardwareUnlockKeyInfo, PENDING_PRIVATE_BASE_LABEL,
    PrivateBasePqCapabilities, QUANTUM_EXPOSURE_CLASSICAL_BADGE, QUANTUM_EXPOSURE_EMPTY_STATE,
    QUANTUM_EXPOSURE_SECTION_TITLE, QUANTUM_EXPOSURE_TOOLTIP, QuantumExposureEntry,
    QuantumExposureKind, QuantumExposureReport, audit_quantum_exposure,
    audit_quantum_exposure_with_capabilities, audit_quantum_exposure_with_upstream_tls,
    private_base_platform_exceptions, private_base_platform_exceptions_for,
};

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use arxiph_core::ids::ItemId;
use arxiph_core::item::{CardItem, ItemContent, LoginItem, LoginUri, VaultItem};
use arxiph_core::strength::estimate_password_strength;
use arxiph_core::uri::{MatchMode, extract_primary_domain};
use arxiph_crypto::secret::ExposeSecret;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::directory::TwoFactorDirectory;

const MS_PER_DAY: u64 = 86_400_000;
const REUSE_FALLBACK_KDF_CONTEXT: &str = "Arxiph 2026 watchtower reuse salt fallback v1";

/// Severity tier assigned to a [`WatchtowerFinding`].
///
/// Ordered from most severe ([`Self::Critical`]) to least severe ([`Self::Info`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Critical,
    Warning,
    Info,
}

/// Specific vault hygiene or breach issue detected for an item.
///
/// Never embeds plaintext passwords, card PANs, CVVs, or unsalted password hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchtowerIssueKind {
    WeakPassword {
        score: u8,
        warning: Option<String>,
    },
    ReusedPassword {
        reuse_group_id: String,
        count: usize,
    },
    AgedPassword {
        age_days: u64,
    },
    InsecureHttpUri {
        uri: String,
    },
    ExpiringCard {
        exp_month: u8,
        exp_year: u16,
        expired: bool,
    },
    MissingTwoFactor {
        domain: String,
        docs_url: Option<String>,
    },
    BreachedPassword {
        prevalence: u64,
    },
    PasskeyAvailable {
        domain: String,
        docs_url: Option<String>,
    },
}

/// A single actionable Watchtower finding linked to a vault item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerFinding {
    pub item_id: ItemId,
    pub item_title: String,
    pub severity: IssueSeverity,
    pub issue: WatchtowerIssueKind,
}

/// Aggregate counts and overall `0..=100` vault health score for a [`WatchtowerReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerSummary {
    pub total_items_scanned: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub aged_count: usize,
    pub insecure_uri_count: usize,
    pub expiring_card_count: usize,
    pub missing_2fa_count: usize,
    pub breached_count: usize,
    #[serde(default)]
    pub passkey_available_count: usize,
    pub health_score: u8,
}

/// Complete output of a Watchtower audit run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchtowerReport {
    pub generated_at_ms: u64,
    pub summary: WatchtowerSummary,
    pub findings: Vec<WatchtowerFinding>,
}

impl WatchtowerReport {
    /// Merge additional findings (for example [`WatchtowerIssueKind::BreachedPassword`]
    /// produced by an opt-in HIBP scan) into this report, re-sorting deterministically and
    /// recomputing [`Self::summary`].
    pub fn merge_findings(&mut self, extra_findings: Vec<WatchtowerFinding>) {
        self.findings.extend(extra_findings);
        sort_findings(&mut self.findings);
        self.summary = compute_summary(self.summary.total_items_scanned, &self.findings);
    }
}

/// Threshold configuration for offline Watchtower checks.
#[derive(Debug, Clone)]
pub struct WatchtowerConfig {
    /// Minimum password age in days before flagging [`WatchtowerIssueKind::AgedPassword`].
    pub aged_threshold_days: u64,
    /// Lead-time horizon in days before a card's expiration date to flag it as expiring soon.
    pub card_expiring_horizon_days: u64,
    /// Maximum `zxcvbn` score (`0..=4`) considered weak (default `1`, i.e. score `<= 1`).
    pub weak_score_max: u8,
}

impl Default for WatchtowerConfig {
    fn default() -> Self {
        Self {
            aged_threshold_days: 365,
            card_expiring_horizon_days: 60,
            weak_score_max: 1,
        }
    }
}

/// Offline Watchtower audit engine backed by a bundled [`TwoFactorDirectory`].
#[derive(Debug, Clone)]
pub struct WatchtowerEngine {
    directory: TwoFactorDirectory,
}

impl Default for WatchtowerEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchtowerEngine {
    /// Construct a [`WatchtowerEngine`] using the compile-time bundled 2FA directory.
    #[must_use]
    pub fn new() -> Self {
        Self {
            directory: TwoFactorDirectory::bundled(),
        }
    }

    /// Construct a [`WatchtowerEngine`] with a caller-supplied [`TwoFactorDirectory`].
    #[must_use]
    pub fn with_directory(directory: TwoFactorDirectory) -> Self {
        Self { directory }
    }

    /// Borrow the underlying [`TwoFactorDirectory`].
    #[must_use]
    pub fn directory(&self) -> &TwoFactorDirectory {
        &self.directory
    }

    /// Runs all 6 offline checks with ZERO network calls.
    ///
    /// Soft-deleted (trashed) items are skipped so Trash entries do not pollute active vault
    /// health metrics or reuse counts.
    #[must_use]
    pub fn audit_offline(
        &self,
        items: &[VaultItem],
        now_ms: u64,
        config: &WatchtowerConfig,
    ) -> WatchtowerReport {
        let mut findings = Vec::new();
        let mut total_items_scanned = 0usize;

        // Fresh ephemeral 256-bit key for local password-reuse grouping.
        // Zeroized on drop so reuse group IDs cannot be reversed across audits.
        let mut reuse_salt = Zeroizing::new([0u8; 32]);
        if getrandom::fill(reuse_salt.as_mut_slice()).is_err() {
            let fallback = blake3::derive_key(REUSE_FALLBACK_KDF_CONTEXT, &now_ms.to_le_bytes());
            reuse_salt.copy_from_slice(&fallback);
        }

        let passkey_domains = passkeys::collect_passkey_domains(items);
        let mut reuse_groups: BTreeMap<[u8; 32], Vec<(ItemId, String)>> = BTreeMap::new();

        for item in items {
            if item.metadata.is_deleted() {
                continue;
            }
            total_items_scanned += 1;

            match &item.payload.content {
                ItemContent::Login(login) => {
                    self.audit_login_item(
                        item,
                        login,
                        now_ms,
                        config,
                        &reuse_salt,
                        &passkey_domains,
                        &mut reuse_groups,
                        &mut findings,
                    );
                }
                ItemContent::Card(card) => {
                    audit_card_item(item, card, now_ms, config, &mut findings);
                }
                ItemContent::SecureNote(_)
                | ItemContent::Identity(_)
                | ItemContent::SshKey(_)
                | ItemContent::ApiCredential(_)
                | ItemContent::Passkey(_) => {}
            }
        }

        // Emit ReusedPassword findings for every group shared by 2+ active login items.
        for (digest, members) in reuse_groups {
            if members.len() >= 2 {
                let reuse_group_id = hex::encode(&digest[..16]);
                let count = members.len();
                for (item_id, item_title) in members {
                    findings.push(WatchtowerFinding {
                        item_id,
                        item_title,
                        severity: IssueSeverity::Warning,
                        issue: WatchtowerIssueKind::ReusedPassword {
                            reuse_group_id: reuse_group_id.clone(),
                            count,
                        },
                    });
                }
            }
        }

        sort_findings(&mut findings);
        let summary = compute_summary(total_items_scanned, &findings);

        WatchtowerReport {
            generated_at_ms: now_ms,
            summary,
            findings,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_login_item(
        &self,
        item: &VaultItem,
        login: &LoginItem,
        now_ms: u64,
        config: &WatchtowerConfig,
        reuse_salt: &[u8; 32],
        passkey_domains: &HashSet<String>,
        reuse_groups: &mut BTreeMap<[u8; 32], Vec<(ItemId, String)>>,
        findings: &mut Vec<WatchtowerFinding>,
    ) {
        let uris: &[LoginUri] = if login.uris.is_empty() {
            &item.metadata.uris
        } else {
            &login.uris
        };

        if let Some(password) = login.password.as_ref()
            && !password.expose_secret().is_empty()
        {
            // 1. Weak password check (zxcvbn via arxiph-core::strength with user_inputs).
            let mut owned_inputs: Vec<String> = Vec::new();
            let push_tokens = |text: &str, out: &mut Vec<String>| {
                for label in text.split(['.', '@', '/', ' ']) {
                    let trimmed = label.trim();
                    if trimmed.len() >= 3 {
                        out.push(trimmed.to_owned());
                    }
                }
                for token in text.split(|c: char| !c.is_alphanumeric()) {
                    if token.len() >= 3 {
                        out.push(token.to_owned());
                    }
                }
            };
            push_tokens(&item.metadata.title, &mut owned_inputs);
            if let Some(primary_domain) = item.metadata.primary_domain.as_deref() {
                push_tokens(primary_domain, &mut owned_inputs);
            }
            for entry in uris {
                if let Some(domain) = extract_primary_domain(&entry.uri) {
                    push_tokens(&domain, &mut owned_inputs);
                    owned_inputs.push(domain);
                }
            }
            if let Some(username) = login.username.as_deref() {
                push_tokens(username, &mut owned_inputs);
                if let Some((local_part, _)) = username.split_once('@')
                    && !local_part.is_empty()
                {
                    owned_inputs.push(local_part.to_owned());
                }
            }

            let mut user_inputs: Vec<&str> = Vec::with_capacity(owned_inputs.len() + 3);
            if !item.metadata.title.trim().is_empty() {
                user_inputs.push(item.metadata.title.as_str());
            }
            if let Some(username) = login.username.as_deref()
                && !username.trim().is_empty()
            {
                user_inputs.push(username);
            }
            if let Some(primary_domain) = item.metadata.primary_domain.as_deref()
                && !primary_domain.trim().is_empty()
            {
                user_inputs.push(primary_domain);
            }
            for owned in &owned_inputs {
                user_inputs.push(owned.as_str());
            }

            let strength = estimate_password_strength(password, &user_inputs);
            let score = strength.score.as_u8();
            if score <= config.weak_score_max {
                let severity = if score == 0 {
                    IssueSeverity::Critical
                } else {
                    IssueSeverity::Warning
                };
                findings.push(WatchtowerFinding {
                    item_id: item.metadata.id,
                    item_title: item.metadata.title.clone(),
                    severity,
                    issue: WatchtowerIssueKind::WeakPassword {
                        score,
                        warning: strength.feedback.warning,
                    },
                });
            }

            // 2. Reused password grouping (ephemeral per-audit keyed BLAKE3 digest).
            let mut hasher = Zeroizing::new(blake3::Hasher::new_keyed(reuse_salt));
            hasher.update(password.expose_secret().as_bytes());
            let digest = *hasher.finalize().as_bytes();
            reuse_groups
                .entry(digest)
                .or_default()
                .push((item.metadata.id, item.metadata.title.clone()));

            // 3. Aged password check.
            if config.aged_threshold_days > 0 {
                let last_set_ms = login
                    .password_history
                    .iter()
                    .map(|entry| entry.last_used_at_ms)
                    .max()
                    .unwrap_or_else(|| {
                        item.metadata.updated_at_ms.max(item.metadata.created_at_ms)
                    });
                let age_days = now_ms.saturating_sub(last_set_ms) / MS_PER_DAY;
                if age_days >= config.aged_threshold_days {
                    findings.push(WatchtowerFinding {
                        item_id: item.metadata.id,
                        item_title: item.metadata.title.clone(),
                        severity: IssueSeverity::Info,
                        issue: WatchtowerIssueKind::AgedPassword { age_days },
                    });
                }
            }
        }

        // 4. Insecure http:// login URIs (excluding loopback hosts).
        let mut seen_insecure_uris = HashSet::new();
        for entry in uris {
            if matches!(
                entry.match_mode,
                Some(MatchMode::Never | MatchMode::RegularExpression)
            ) {
                continue;
            }
            if is_insecure_http_uri(&entry.uri) && seen_insecure_uris.insert(entry.uri.as_str()) {
                findings.push(WatchtowerFinding {
                    item_id: item.metadata.id,
                    item_title: item.metadata.title.clone(),
                    severity: IssueSeverity::Warning,
                    issue: WatchtowerIssueKind::InsecureHttpUri {
                        uri: entry.uri.clone(),
                    },
                });
            }
        }

        // 6. Missing 2FA on 2FA-capable domains (skipped if TOTP, attached passkey, or standalone
        // passkey for the domain is configured).
        let covered_by_standalone_passkey = {
            let mut covered = false;
            for entry in uris {
                if matches!(
                    entry.match_mode,
                    Some(MatchMode::Never | MatchMode::RegularExpression)
                ) {
                    continue;
                }
                if let Some(host) = extract_host_for_directory(&entry.uri)
                    && (passkey_domains.contains(&host)
                        || arxiph_core::uri::registrable_domain(&host)
                            .is_some_and(|reg| passkey_domains.contains(&reg)))
                {
                    covered = true;
                    break;
                }
            }
            if !covered && let Some(primary) = item.metadata.primary_domain.as_deref() {
                let norm = primary.trim().trim_end_matches('.').to_ascii_lowercase();
                if passkey_domains.contains(&norm)
                    || arxiph_core::uri::registrable_domain(&norm)
                        .is_some_and(|reg| passkey_domains.contains(&reg))
                {
                    covered = true;
                }
            }
            covered
        };

        if login.totp.is_none() && login.passkeys.is_empty() && !covered_by_standalone_passkey {
            let matched_entry = uris
                .iter()
                .filter(|entry| {
                    !matches!(
                        entry.match_mode,
                        Some(MatchMode::Never | MatchMode::RegularExpression)
                    )
                })
                .find_map(|entry| {
                    extract_host_for_directory(&entry.uri)
                        .and_then(|host| self.directory.lookup(&host))
                })
                .or_else(|| {
                    item.metadata
                        .primary_domain
                        .as_deref()
                        .and_then(|domain| self.directory.lookup(domain))
                });

            if let Some(entry) = matched_entry
                && !passkey_domains.contains(&entry.domain)
            {
                findings.push(WatchtowerFinding {
                    item_id: item.metadata.id,
                    item_title: item.metadata.title.clone(),
                    severity: IssueSeverity::Info,
                    issue: WatchtowerIssueKind::MissingTwoFactor {
                        domain: entry.domain.clone(),
                        docs_url: entry.docs_url.clone(),
                    },
                });
            }
        }

        // 7. Passkey adoption opportunity on passkey-capable domains.
        if let Some(passkey_finding) =
            passkeys::check_passkey_adoption(item, login, passkey_domains)
        {
            findings.push(passkey_finding);
        }
    }
}

/// 5. Expiring / expired payment card check.
///
/// Payment cards remain valid through the final instant of their expiration month and expire
/// at `00:00:00.000 UTC` on day 1 of the following month.
fn audit_card_item(
    item: &VaultItem,
    card: &CardItem,
    now_ms: u64,
    config: &WatchtowerConfig,
    findings: &mut Vec<WatchtowerFinding>,
) {
    let (Some(exp_month), Some(exp_year)) = (card.exp_month, card.exp_year) else {
        return;
    };
    if !(1..=12).contains(&exp_month) || exp_year == 0 {
        return;
    }

    let (next_year, next_month) = if exp_month == 12 {
        (i64::from(exp_year) + 1, 1u8)
    } else {
        (i64::from(exp_year), exp_month + 1)
    };
    let boundary_days = days_from_civil(next_year, next_month, 1);

    let expired = if boundary_days < 0 {
        true
    } else {
        let boundary_ms = (boundary_days as u64).saturating_mul(MS_PER_DAY);
        if now_ms >= boundary_ms {
            true
        } else {
            let remaining_ms = boundary_ms - now_ms;
            let horizon_ms = config.card_expiring_horizon_days.saturating_mul(MS_PER_DAY);
            if remaining_ms > horizon_ms {
                return;
            }
            false
        }
    };

    let severity = if expired {
        IssueSeverity::Warning
    } else {
        IssueSeverity::Info
    };

    findings.push(WatchtowerFinding {
        item_id: item.metadata.id,
        item_title: item.metadata.title.clone(),
        severity,
        issue: WatchtowerIssueKind::ExpiringCard {
            exp_month,
            exp_year,
            expired,
        },
    });
}

/// Convert a proleptic Gregorian calendar date `(year, month 1..=12, day 1..=31)` to days
/// since the Unix epoch (`1970-01-01` = 0) using Howard Hinnant's `days_from_civil` formula.
pub(crate) fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Returns `true` if `raw_uri` uses plaintext `http://` targeting a non-loopback host.
fn is_insecure_http_uri(raw_uri: &str) -> bool {
    let trimmed = raw_uri.trim();
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    match parsed.host() {
        Some(Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            lower != "localhost" && !lower.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => !ip.is_loopback(),
        Some(Host::Ipv6(ip)) => !ip.is_loopback(),
        None => false,
    }
}

/// Extract a lowercase hostname suitable for [`TwoFactorDirectory::lookup`].
fn extract_host_for_directory(raw_uri: &str) -> Option<String> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed).ok()?
    } else {
        let mut with_scheme = String::with_capacity("https://".len() + trimmed.len());
        with_scheme.push_str("https://");
        with_scheme.push_str(trimmed);
        Url::parse(&with_scheme).ok()?
    };

    if matches!(parsed.scheme(), "androidapp" | "iosapp") {
        return None;
    }

    match parsed.host()? {
        Host::Domain(domain) => {
            let stripped = domain.trim_end_matches('.');
            if stripped.is_empty() || stripped.parse::<IpAddr>().is_ok() {
                None
            } else {
                Some(stripped.to_ascii_lowercase())
            }
        }
        Host::Ipv4(_) | Host::Ipv6(_) => None,
    }
}

pub(crate) fn sort_findings(findings: &mut [WatchtowerFinding]) {
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.item_id.cmp(&b.item_id))
            .then_with(|| a.item_title.cmp(&b.item_title))
            .then_with(|| issue_sort_rank(&a.issue).cmp(&issue_sort_rank(&b.issue)))
    });
}

const fn issue_sort_rank(issue: &WatchtowerIssueKind) -> u8 {
    match issue {
        WatchtowerIssueKind::BreachedPassword { .. } => 0,
        WatchtowerIssueKind::WeakPassword { .. } => 1,
        WatchtowerIssueKind::ReusedPassword { .. } => 2,
        WatchtowerIssueKind::InsecureHttpUri { .. } => 3,
        WatchtowerIssueKind::ExpiringCard { .. } => 4,
        WatchtowerIssueKind::AgedPassword { .. } => 5,
        WatchtowerIssueKind::MissingTwoFactor { .. } => 6,
        WatchtowerIssueKind::PasskeyAvailable { .. } => 7,
    }
}

pub(crate) fn compute_summary(
    total_items_scanned: usize,
    findings: &[WatchtowerFinding],
) -> WatchtowerSummary {
    let mut summary = WatchtowerSummary {
        total_items_scanned,
        ..WatchtowerSummary::default()
    };

    let mut raw_penalty: u64 = 0;

    for finding in findings {
        match &finding.issue {
            WatchtowerIssueKind::WeakPassword { score, .. } => {
                summary.weak_count += 1;
                raw_penalty = raw_penalty.saturating_add(if *score == 0 { 15 } else { 10 });
            }
            WatchtowerIssueKind::ReusedPassword { .. } => {
                summary.reused_count += 1;
                raw_penalty = raw_penalty.saturating_add(10);
            }
            WatchtowerIssueKind::AgedPassword { .. } => {
                summary.aged_count += 1;
                raw_penalty = raw_penalty.saturating_add(4);
            }
            WatchtowerIssueKind::InsecureHttpUri { .. } => {
                summary.insecure_uri_count += 1;
                raw_penalty = raw_penalty.saturating_add(8);
            }
            WatchtowerIssueKind::ExpiringCard { expired, .. } => {
                summary.expiring_card_count += 1;
                raw_penalty = raw_penalty.saturating_add(if *expired { 8 } else { 4 });
            }
            WatchtowerIssueKind::MissingTwoFactor { .. } => {
                summary.missing_2fa_count += 1;
                raw_penalty = raw_penalty.saturating_add(3);
            }
            WatchtowerIssueKind::BreachedPassword { .. } => {
                summary.breached_count += 1;
                raw_penalty = raw_penalty.saturating_add(25);
            }
            WatchtowerIssueKind::PasskeyAvailable { .. } => {
                summary.passkey_available_count += 1;
            }
        }
    }

    summary.health_score = if total_items_scanned == 0 || raw_penalty == 0 {
        100
    } else {
        let denom = (total_items_scanned as u64).saturating_mul(25).max(100);
        let scaled_penalty = raw_penalty
            .saturating_mul(100)
            .checked_div(denom)
            .unwrap_or(100)
            .clamp(1, 100);
        100u8.saturating_sub(scaled_penalty as u8)
    };

    summary
}

#[cfg(test)]
mod tests {
    use arxiph_core::ItemType;
    use arxiph_core::ids::{ItemId, VaultId};
    use arxiph_core::item::{
        CardItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri,
        PasswordHistoryEntry, VaultItem,
    };
    use arxiph_core::totp::TotpSecret;
    use arxiph_core::uri::MatchMode;
    use arxiph_crypto::secret::SecretString;

    use super::{
        IssueSeverity, MS_PER_DAY, WatchtowerConfig, WatchtowerEngine, WatchtowerFinding,
        WatchtowerIssueKind, days_from_civil, is_insecure_http_uri,
    };

    const NOW_2026_12_30_MS: u64 = 1_798_588_800_000; // 2026-12-30T00:00:00Z

    fn vault_id() -> VaultId {
        VaultId::new_v7(NOW_2026_12_30_MS, [1; 10])
    }

    fn make_login(
        seed: u8,
        title: &str,
        username: Option<&str>,
        password: Option<&str>,
        uris: Vec<LoginUri>,
        created_at_ms: u64,
    ) -> VaultItem {
        let id = ItemId::new_v7(created_at_ms, [seed; 10]);
        let meta = ItemMetadata::new(id, vault_id(), ItemType::Login, title, created_at_ms);
        let login = LoginItem {
            username: username.map(str::to_owned),
            password: password.map(SecretString::from),
            uris,
            ..LoginItem::default()
        };
        let mut item =
            VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).unwrap();
        item.sync_metadata_from_payload();
        item
    }

    fn make_card(seed: u8, title: &str, exp_month: u8, exp_year: u16) -> VaultItem {
        let id = ItemId::new_v7(NOW_2026_12_30_MS, [seed; 10]);
        let meta = ItemMetadata::new(id, vault_id(), ItemType::Card, title, NOW_2026_12_30_MS);
        let card = CardItem {
            brand: Some("Visa".to_owned()),
            exp_month: Some(exp_month),
            exp_year: Some(exp_year),
            ..CardItem::default()
        };
        VaultItem::new(meta, ItemPayload::new(ItemContent::Card(Box::new(card)))).unwrap()
    }

    #[test]
    fn civil_date_conversion_matches_known_epoch_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        assert_eq!(days_from_civil(2024, 3, 1), 19_783);
        assert_eq!(days_from_civil(2026, 12, 30), 20_817);
        assert_eq!(
            (days_from_civil(2026, 12, 30) as u64) * MS_PER_DAY,
            NOW_2026_12_30_MS
        );
    }

    #[test]
    fn insecure_http_uri_distinguishes_remote_from_loopback_and_https() {
        assert!(is_insecure_http_uri("http://example.com/login"));
        assert!(is_insecure_http_uri("HTTP://bank.example.org:8080/signin"));
        assert!(is_insecure_http_uri("http://192.168.1.1/admin"));
        assert!(!is_insecure_http_uri("https://example.com/login"));
        assert!(!is_insecure_http_uri("http://localhost:3000/login"));
        assert!(!is_insecure_http_uri("http://app.localhost:8080/"));
        assert!(!is_insecure_http_uri("http://127.0.0.1:8080/"));
        assert!(!is_insecure_http_uri("http://[::1]:8080/"));
        assert!(!is_insecure_http_uri("androidapp://com.example.app"));
        assert!(!is_insecure_http_uri("example.com"));
    }

    #[test]
    fn weak_password_check_uses_contextual_user_inputs() {
        let engine = WatchtowerEngine::new();
        // Without contextual inputs, `"acme-widgets"` is 3 tokens (score >= 2);
        // with the item's domain/username/title context, zxcvbn penalizes it to <= 1.
        assert!(
            arxiph_core::strength::estimate_str_strength("acme-widgets", &[])
                .score
                .as_u8()
                >= 2
        );
        let item = make_login(
            1,
            "Acme Portal",
            Some("alice@acme-widgets.example"),
            Some("acme-widgets"),
            vec![LoginUri::new("https://acme-widgets.example/login", None)],
            NOW_2026_12_30_MS,
        );

        let report = engine.audit_offline(&[item], NOW_2026_12_30_MS, &WatchtowerConfig::default());
        assert_eq!(report.summary.weak_count, 1);
        assert!(report.findings.iter().any(|f| matches!(
            &f.issue,
            WatchtowerIssueKind::WeakPassword { score, .. } if *score <= 1
        )));
    }

    #[test]
    fn reused_passwords_share_salted_group_id_and_never_leak_plaintext() {
        let engine = WatchtowerEngine::new();
        let shared = "Tr0ub4dor!9x#Qv2mK8$pL4";
        let a = make_login(
            1,
            "Site A",
            Some("alice"),
            Some(shared),
            vec![LoginUri::new("https://a.example.invalid", None)],
            NOW_2026_12_30_MS,
        );
        let b = make_login(
            2,
            "Site B",
            Some("bob"),
            Some(shared),
            vec![LoginUri::new("https://b.example.invalid", None)],
            NOW_2026_12_30_MS,
        );
        let unique = make_login(
            3,
            "Site C",
            Some("carol"),
            Some("Z9$qR7!mN2@wX5#vB8&cK3"),
            vec![LoginUri::new("https://c.example.invalid", None)],
            NOW_2026_12_30_MS,
        );

        let report = engine.audit_offline(
            &[a, b, unique],
            NOW_2026_12_30_MS,
            &WatchtowerConfig::default(),
        );
        assert_eq!(report.summary.reused_count, 2);

        let reused: Vec<&WatchtowerFinding> = report
            .findings
            .iter()
            .filter(|f| matches!(f.issue, WatchtowerIssueKind::ReusedPassword { .. }))
            .collect();
        assert_eq!(reused.len(), 2);

        let (group_a, count_a) = match &reused[0].issue {
            WatchtowerIssueKind::ReusedPassword {
                reuse_group_id,
                count,
            } => (reuse_group_id.as_str(), *count),
            other => panic!("unexpected issue: {other:?}"),
        };
        let (group_b, count_b) = match &reused[1].issue {
            WatchtowerIssueKind::ReusedPassword {
                reuse_group_id,
                count,
            } => (reuse_group_id.as_str(), *count),
            other => panic!("unexpected issue: {other:?}"),
        };
        assert_eq!(group_a, group_b);
        assert_eq!(count_a, 2);
        assert_eq!(count_b, 2);

        // Plaintext password must never appear in serialized report or Debug output.
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(shared));
        assert!(!format!("{report:?}").contains(shared));
    }

    #[test]
    fn aged_password_prefers_password_history_timestamp() {
        let engine = WatchtowerEngine::new();
        let old_ms = NOW_2026_12_30_MS - 400 * MS_PER_DAY;
        let recent_ms = NOW_2026_12_30_MS - 10 * MS_PER_DAY;

        let mut rotated_recently = make_login(
            1,
            "Recently Rotated",
            Some("alice"),
            Some("Z9$qR7!mN2@wX5#vB8&cK3"),
            vec![LoginUri::new("https://a.example.invalid", None)],
            old_ms,
        );
        if let ItemContent::Login(login) = &mut rotated_recently.payload.content {
            login
                .password_history
                .push(PasswordHistoryEntry::new("old-pw", recent_ms));
        }

        let stale = make_login(
            2,
            "Stale Account",
            Some("alice"),
            Some("Y8%pT6!kM3@zW4#nC9&dJ2"),
            vec![LoginUri::new("https://b.example.invalid", None)],
            old_ms,
        );

        let report = engine.audit_offline(
            &[rotated_recently, stale],
            NOW_2026_12_30_MS,
            &WatchtowerConfig::default(),
        );
        assert_eq!(report.summary.aged_count, 1);
        assert!(report.findings.iter().any(|f| {
            f.item_title == "Stale Account"
                && matches!(f.issue, WatchtowerIssueKind::AgedPassword { age_days: 400 })
        }));
    }

    #[test]
    fn card_expiry_detects_expired_expiring_soon_and_healthy_cards() {
        let engine = WatchtowerEngine::new();
        // On 2026-12-30:
        // - 11/2026 expired at 2026-12-01 (expired = true)
        // - 01/2027 expires at 2027-02-01 (33 days away <= 60-day horizon -> expired = false)
        // - 12/2028 expires at 2029-01-01 (healthy -> no finding)
        let expired = make_card(1, "Old Card", 11, 2026);
        let soon = make_card(2, "Soon Card", 1, 2027);
        let healthy = make_card(3, "Fresh Card", 12, 2028);

        let report = engine.audit_offline(
            &[expired, soon, healthy],
            NOW_2026_12_30_MS,
            &WatchtowerConfig::default(),
        );
        assert_eq!(report.summary.expiring_card_count, 2);
        assert!(report.findings.iter().any(|f| {
            f.item_title == "Old Card"
                && f.severity == IssueSeverity::Warning
                && f.issue
                    == WatchtowerIssueKind::ExpiringCard {
                        exp_month: 11,
                        exp_year: 2026,
                        expired: true,
                    }
        }));
        assert!(report.findings.iter().any(|f| {
            f.item_title == "Soon Card"
                && f.severity == IssueSeverity::Info
                && f.issue
                    == WatchtowerIssueKind::ExpiringCard {
                        exp_month: 1,
                        exp_year: 2027,
                        expired: false,
                    }
        }));
    }

    #[test]
    fn missing_two_factor_skipped_when_totp_configured() {
        let engine = WatchtowerEngine::new();
        let without_2fa = make_login(
            1,
            "GitHub Personal",
            Some("alice"),
            Some("Z9$qR7!mN2@wX5#vB8&cK3"),
            vec![LoginUri::new("https://github.com/login", None)],
            NOW_2026_12_30_MS,
        );
        let mut with_2fa = make_login(
            2,
            "GitHub Work",
            Some("alice-work"),
            Some("Y8%pT6!kM3@zW4#nC9&dJ2"),
            vec![LoginUri::new("https://github.com/login", None)],
            NOW_2026_12_30_MS,
        );
        let totp = TotpSecret::from_otpauth_uri(
            "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
        )
        .unwrap();
        if let ItemContent::Login(login) = &mut with_2fa.payload.content {
            login.totp = Some(totp);
        }

        let report = engine.audit_offline(
            &[without_2fa, with_2fa],
            NOW_2026_12_30_MS,
            &WatchtowerConfig::default(),
        );
        assert_eq!(report.summary.missing_2fa_count, 1);
        assert!(report.findings.iter().any(|f| {
            f.item_title == "GitHub Personal"
                && matches!(
                    &f.issue,
                    WatchtowerIssueKind::MissingTwoFactor {
                        domain,
                        docs_url: Some(_),
                    } if domain == "github.com"
                )
        }));
    }

    #[test]
    fn trashed_items_are_excluded_from_audit_and_match_mode_never_ignored() {
        let engine = WatchtowerEngine::new();
        let mut trashed = make_login(
            1,
            "Deleted Weak Login",
            Some("alice"),
            Some("password"),
            vec![LoginUri::new("http://github.com/login", None)],
            NOW_2026_12_30_MS - 500 * MS_PER_DAY,
        );
        trashed.metadata.deleted_at_ms = Some(NOW_2026_12_30_MS);

        let ignored_uri = make_login(
            2,
            "Ignored URI Login",
            Some("alice"),
            Some("Z9$qR7!mN2@wX5#vB8&cK3"),
            vec![LoginUri::new(
                "http://legacy.example.invalid",
                Some(MatchMode::Never),
            )],
            NOW_2026_12_30_MS,
        );

        let report = engine.audit_offline(
            &[trashed, ignored_uri],
            NOW_2026_12_30_MS,
            &WatchtowerConfig::default(),
        );
        assert_eq!(report.summary.total_items_scanned, 1);
        assert!(report.findings.is_empty());
        assert_eq!(report.summary.health_score, 100);
    }
}
