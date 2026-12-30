// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bundled offline directory of websites known to support two-factor authentication (2FA).
//!
//! Embedded at compile time via `include_str!` so [`TwoFactorDirectory::bundled`] performs
//! zero filesystem I/O and zero network requests and stays `wasm32-unknown-unknown`-clean.

use std::collections::HashMap;

use basepass_core::uri::registrable_domain;
use serde::{Deserialize, Serialize};

use crate::error::WatchtowerError;

/// Static JSON payload bundled at compile time.
pub const BUNDLED_TWO_FACTOR_DIRECTORY_JSON: &str = include_str!("two_factor_directory.json");

/// A single 2FA-capable service entry in the directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorEntry {
    /// Canonical lowercase domain name (e.g. `"github.com"` or `"aws.amazon.com"`).
    pub domain: String,
    /// Human-readable service name.
    pub name: String,
    /// Supported 2FA methods (e.g. `"totp"`, `"webauthn"`, `"sms"`, `"email"`).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Official vendor documentation link for enabling 2FA, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docs_url: Option<String>,
    /// Additional domains that share this service's 2FA enrollment flow.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_domains: Vec<String>,
}

/// Offline lookup index of 2FA-capable domains.
#[derive(Debug, Clone)]
pub struct TwoFactorDirectory {
    entries: Vec<TwoFactorEntry>,
    by_domain: HashMap<String, usize>,
}

impl Default for TwoFactorDirectory {
    fn default() -> Self {
        Self::bundled()
    }
}

impl TwoFactorDirectory {
    /// Construct an empty directory (useful for tests).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            by_domain: HashMap::new(),
        }
    }

    /// Load the compile-time bundled 2FA directory with zero I/O or network calls.
    #[must_use]
    pub fn bundled() -> Self {
        Self::from_json_str(BUNDLED_TWO_FACTOR_DIRECTORY_JSON).unwrap_or_else(|_| Self::empty())
    }

    /// Parse and index a 2FA directory from a JSON array of [`TwoFactorEntry`] objects.
    pub fn from_json_str(json: &str) -> Result<Self, WatchtowerError> {
        let raw_entries: Vec<TwoFactorEntry> = serde_json::from_str(json)
            .map_err(|err| WatchtowerError::Directory(format!("failed to parse JSON: {err}")))?;

        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut by_domain = HashMap::with_capacity(raw_entries.len());

        for mut entry in raw_entries {
            let Some(primary) = normalize_lookup_key(&entry.domain) else {
                return Err(WatchtowerError::Directory(
                    "directory entry has empty or invalid domain".to_owned(),
                ));
            };
            if entry.name.trim().is_empty() {
                return Err(WatchtowerError::Directory(format!(
                    "directory entry for `{primary}` has empty name"
                )));
            }
            entry.domain = primary.clone();

            let mut normalized_additional = Vec::with_capacity(entry.additional_domains.len());
            for alias in &entry.additional_domains {
                if let Some(norm) = normalize_lookup_key(alias) {
                    normalized_additional.push(norm);
                }
            }
            entry.additional_domains = normalized_additional;

            let idx = entries.len();
            by_domain.entry(primary).or_insert(idx);
            for alias in &entry.additional_domains {
                by_domain.entry(alias.clone()).or_insert(idx);
            }
            entries.push(entry);
        }

        Ok(Self { entries, by_domain })
    }

    /// Number of canonical service entries in this directory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the directory contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a hostname or domain in the directory.
    ///
    /// Checks exact host match first (so more specific services such as `aws.amazon.com`
    /// match before `amazon.com`), then progressively strips leftmost labels down to the
    /// registrable domain (eTLD+1) computed via `basepass_core::uri::registrable_domain`.
    #[must_use]
    pub fn lookup(&self, host_or_domain: &str) -> Option<&TwoFactorEntry> {
        let normalized = normalize_lookup_key(host_or_domain)?;

        // Walk from the most specific host down to its registrable eTLD+1.
        let mut candidate = normalized.as_str();
        loop {
            if let Some(&idx) = self.by_domain.get(candidate) {
                return self.entries.get(idx);
            }
            let Some((_, rest)) = candidate.split_once('.') else {
                break;
            };
            // Stop before descending into a bare public suffix (e.g. "co.uk" or "com").
            if registrable_domain(rest).is_none() {
                break;
            }
            candidate = rest;
        }

        // Final fallback via PSL eTLD+1 (handles IDN/punycode normalization).
        let reg = registrable_domain(&normalized)?;
        let &idx = self.by_domain.get(&reg)?;
        self.entries.get(idx)
    }
}

fn normalize_lookup_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{BUNDLED_TWO_FACTOR_DIRECTORY_JSON, TwoFactorDirectory, TwoFactorEntry};

    #[test]
    fn bundled_directory_parses_cleanly_without_duplicates() {
        let raw: Vec<TwoFactorEntry> =
            serde_json::from_str(BUNDLED_TWO_FACTOR_DIRECTORY_JSON).unwrap();
        assert!(
            raw.len() >= 100,
            "bundled directory should cover at least 100 major services"
        );

        let mut seen = HashSet::new();
        for entry in &raw {
            assert!(!entry.domain.is_empty());
            assert_eq!(entry.domain, entry.domain.to_ascii_lowercase());
            assert!(
                seen.insert(entry.domain.clone()),
                "duplicate primary domain in bundled directory: {}",
                entry.domain
            );
            assert!(
                !entry.methods.is_empty(),
                "entry {} must declare at least one 2FA method",
                entry.domain
            );
            if let Some(url) = &entry.docs_url {
                assert!(
                    url.starts_with("https://"),
                    "docs_url for {} must be HTTPS: {url}",
                    entry.domain
                );
            }
        }

        let dir = TwoFactorDirectory::from_json_str(BUNDLED_TWO_FACTOR_DIRECTORY_JSON).unwrap();
        assert_eq!(dir.len(), raw.len());
        assert!(!dir.is_empty());
    }

    #[test]
    fn lookup_matches_exact_subdomains_aliases_and_more_specific_hosts() {
        let dir = TwoFactorDirectory::bundled();

        // Exact and subdomain match
        let gh = dir.lookup("github.com").unwrap();
        assert_eq!(gh.domain, "github.com");
        assert!(gh.docs_url.is_some());

        let gh_sub = dir.lookup("API.SUB.GITHUB.COM.").unwrap();
        assert_eq!(gh_sub.domain, "github.com");

        // Specific subdomain beats apex domain
        let aws = dir.lookup("us-east-1.console.aws.amazon.com").unwrap();
        assert_eq!(aws.domain, "aws.amazon.com");
        let retail = dir.lookup("www.amazon.com").unwrap();
        assert_eq!(retail.domain, "amazon.com");

        // Additional domain alias
        let twitter = dir.lookup("mobile.twitter.com").unwrap();
        assert_eq!(twitter.domain, "x.com");

        let proton = dir.lookup("account.protonmail.com").unwrap();
        assert_eq!(proton.domain, "proton.me");

        // Unknown domain and bare public suffix return None
        assert!(dir.lookup("example-unlisted-domain.invalid").is_none());
        assert!(dir.lookup("co.uk").is_none());
        assert!(dir.lookup("com").is_none());
        assert!(dir.lookup("").is_none());
    }

    #[test]
    fn malformed_json_returns_directory_error() {
        assert!(TwoFactorDirectory::from_json_str("{not valid json").is_err());
        assert!(TwoFactorDirectory::from_json_str(r#"[{"domain":"","name":"Bad"}]"#).is_err());
        assert!(
            TwoFactorDirectory::from_json_str(r#"[{"domain":"example.com","name":"   "}]"#)
                .is_err()
        );
    }
}
