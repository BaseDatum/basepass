// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `latest.json`: a signed envelope around the release manifest.
//!
//! ```json
//! {
//!   "schema": 2,
//!   "manifest": "{\"product\":\"arxiph\",\"version\":\"0.1.1\",\"pub_date\":\"...\",\"expires_at\":\"...\",...}",
//!   "signatures": { "minisign": "untrusted comment: ...", "ml_dsa_65": "<base64>" }
//! }
//! ```
//!
//! `manifest` is a JSON document carried as a string so the signed bytes are exactly the bytes
//! on the wire (no canonicalisation). Both signatures cover those bytes; only after both verify
//! is the inner [`Manifest`] parsed and checked for freshness (`expires_at`). Each
//! [`PlatformAsset`] then carries its own size, SHA-256, SHA-512 and hybrid signatures for the
//! payload download.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::verify::{MANIFEST_CONTEXT, TrustedKeys};

/// Envelope schema understood by this build (v2 adds mandatory signed `expires_at`).
pub const SCHEMA: u32 = 2;
/// Product name every manifest must carry.
pub const PRODUCT: &str = "arxiph";
/// Upper bound on a `latest.json` body.
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
/// Default release manifest validity window (30 days).
pub const DEFAULT_MANIFEST_TTL_SECS: u64 = 30 * 24 * 60 * 60;
/// Maximum accepted manifest validity window (`expires_at - pub_date <= 90 days`).
pub const MAX_MANIFEST_TTL_SECS: u64 = 90 * 24 * 60 * 60;
/// Maximum allowed clock skew for `pub_date` in the future (24 hours).
pub const MAX_PUB_DATE_FUTURE_SKEW_SECS: u64 = 24 * 60 * 60;

/// `latest.json` as published on the release.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedManifest {
    pub schema: u32,
    /// The signed manifest JSON, verbatim.
    pub manifest: String,
    pub signatures: HybridSignature,
}

/// A minisign + ML-DSA-65 signature pair over the same message.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridSignature {
    /// minisign signature file text.
    #[serde(default)]
    pub minisign: String,
    /// Base64 ML-DSA-65 signature.
    #[serde(default)]
    pub ml_dsa_65: String,
}

/// The release described by a verified `latest.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub product: String,
    pub version: String,
    pub tag: String,
    pub pub_date: String,
    /// RFC 3339 UTC expiry timestamp (`YYYY-MM-DDTHH:MM:SSZ`); manifests at or past this time
    /// are rejected to defeat update freeze attacks.
    pub expires_at: String,
    pub notes_url: String,
    /// Platform key (see [`crate::install::platform_key`]) to payload.
    pub platforms: BTreeMap<String, PlatformAsset>,
}

/// One downloadable update payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformAsset {
    /// Release asset file name.
    pub name: String,
    pub url: String,
    pub size: u64,
    /// Lowercase hex.
    pub sha256: String,
    /// Lowercase hex; ML-DSA signs these 64 raw bytes.
    pub sha512: String,
    pub signature: HybridSignature,
}

impl Manifest {
    /// The parsed release version.
    pub fn semver(&self) -> Result<Version, UpdateError> {
        Version::parse(&self.version)
            .map_err(|err| UpdateError::Manifest(format!("version {:?}: {err}", self.version)))
    }

    /// Parsed UTC Unix seconds for `expires_at`.
    pub fn expires_at_unix_secs(&self) -> Result<u64, UpdateError> {
        parse_rfc3339_utc(&self.expires_at)
    }
}

/// Parse `latest.json`, verify both manifest signatures, then parse and validate the manifest
/// (including `expires_at` freshness against the current wall clock).
///
/// `payload_url_prefix`: when set, every payload URL must start with it (production pins the
/// GitHub release download path of BaseDatum/arxiph).
pub fn parse_verified(
    body: &[u8],
    keys: &TrustedKeys,
    payload_url_prefix: Option<&str>,
) -> Result<Manifest, UpdateError> {
    parse_verified_at(body, keys, payload_url_prefix, current_unix_secs())
}

/// Like [`parse_verified`], validating `pub_date` and `expires_at` against an explicit
/// `now_unix_secs` timestamp (useful for deterministic expiry testing).
pub fn parse_verified_at(
    body: &[u8],
    keys: &TrustedKeys,
    payload_url_prefix: Option<&str>,
    now_unix_secs: u64,
) -> Result<Manifest, UpdateError> {
    if body.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::Manifest(format!(
            "latest.json is {} bytes (limit {MAX_MANIFEST_BYTES})",
            body.len()
        )));
    }
    let envelope: SignedManifest = serde_json::from_slice(body)
        .map_err(|err| UpdateError::Manifest(format!("latest.json is not valid: {err}")))?;
    if envelope.schema != SCHEMA {
        return Err(UpdateError::Manifest(format!(
            "unsupported latest.json schema {} (this build reads {SCHEMA})",
            envelope.schema
        )));
    }
    if envelope.signatures.minisign.trim().is_empty()
        || envelope.signatures.ml_dsa_65.trim().is_empty()
    {
        return Err(UpdateError::Signature(
            "latest.json is missing one of its two signatures".to_owned(),
        ));
    }
    keys.verify_bytes(
        MANIFEST_CONTEXT,
        envelope.manifest.as_bytes(),
        &envelope.signatures.minisign,
        &envelope.signatures.ml_dsa_65,
    )?;
    let manifest: Manifest = serde_json::from_str(&envelope.manifest)
        .map_err(|err| UpdateError::Manifest(format!("signed manifest is not valid: {err}")))?;
    validate(&manifest, payload_url_prefix, now_unix_secs)?;
    Ok(manifest)
}

fn validate(
    manifest: &Manifest,
    payload_url_prefix: Option<&str>,
    now_unix_secs: u64,
) -> Result<(), UpdateError> {
    if manifest.product != PRODUCT {
        return Err(UpdateError::Manifest(format!(
            "manifest is for {:?}, not {PRODUCT}",
            manifest.product
        )));
    }
    manifest.semver()?;
    let pub_secs = parse_rfc3339_utc(&manifest.pub_date)?;
    let exp_secs = parse_rfc3339_utc(&manifest.expires_at)?;
    if exp_secs <= pub_secs {
        return Err(UpdateError::Manifest(
            "manifest expires_at must be strictly after pub_date".to_owned(),
        ));
    }
    if exp_secs - pub_secs > MAX_MANIFEST_TTL_SECS {
        return Err(UpdateError::Manifest(format!(
            "manifest validity window ({}s) exceeds maximum {MAX_MANIFEST_TTL_SECS}s",
            exp_secs - pub_secs
        )));
    }
    if pub_secs > now_unix_secs.saturating_add(MAX_PUB_DATE_FUTURE_SKEW_SECS) {
        return Err(UpdateError::Manifest(format!(
            "manifest pub_date {} is too far in the future",
            manifest.pub_date
        )));
    }
    if now_unix_secs >= exp_secs {
        return Err(UpdateError::Manifest(format!(
            "update manifest expired at {}",
            manifest.expires_at
        )));
    }
    for (key, asset) in &manifest.platforms {
        let bad = |what: &str| UpdateError::Manifest(format!("platform {key}: {what}"));
        if asset.size == 0 {
            return Err(bad("empty payload"));
        }
        if !is_lower_hex(&asset.sha256, 64) || !is_lower_hex(&asset.sha512, 128) {
            return Err(bad("malformed digest"));
        }
        if asset.name.is_empty() || asset.name.contains(['/', '\\']) || asset.name.starts_with('.')
        {
            return Err(bad("invalid asset name"));
        }
        match payload_url_prefix {
            Some(prefix) if !asset.url.starts_with(prefix) => {
                return Err(bad("payload URL outside the release download path"));
            }
            _ => {}
        }
        if !(asset.url.starts_with("https://") || is_loopback_http(&asset.url)) {
            return Err(bad("payload URL must be https"));
        }
    }
    Ok(())
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `http://127.0.0.1…` / `http://localhost…` / `http://[::1]…` (mock servers in tests).
pub(crate) fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let host = host.rsplit_once(':').map_or(host, |(h, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// Whether `remote` is an update for `current`: strictly newer by semver precedence.
/// Equal or older versions (replayed or rolled-back manifests) are never installed.
#[must_use]
pub fn is_newer(current: &Version, remote: &Version) -> bool {
    remote > current
}

/// Format a Unix timestamp (seconds) as canonical RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let (days, rem) = (unix_secs / 86_400, unix_secs % 86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Strictly parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix seconds.
pub fn parse_rfc3339_utc(raw: &str) -> Result<u64, UpdateError> {
    let bad = || UpdateError::Manifest(format!("invalid RFC 3339 UTC timestamp {raw:?}"));
    if !raw.is_ascii() {
        return Err(bad());
    }
    let b = raw.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(bad());
    }
    let year: i64 = raw[0..4].parse().map_err(|_| bad())?;
    let month: u32 = raw[5..7].parse().map_err(|_| bad())?;
    let day: u32 = raw[8..10].parse().map_err(|_| bad())?;
    let hour: u32 = raw[11..13].parse().map_err(|_| bad())?;
    let minute: u32 = raw[14..16].parse().map_err(|_| bad())?;
    let second: u32 = raw[17..19].parse().map_err(|_| bad())?;
    if year < 1970
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }
    let days = days_from_civil(year, month, day);
    let days_u64 = u64::try_from(days).map_err(|_| bad())?;
    days_u64
        .checked_mul(86_400)
        .and_then(|s| {
            s.checked_add(u64::from(hour) * 3600 + u64::from(minute) * 60 + u64::from(second))
        })
        .ok_or_else(bad)
}

pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_utc_round_trips_and_validates_calendar_bounds() {
        for ts in [0u64, 951_782_400, 1_798_848_000, 2_000_000_000] {
            let formatted = format_rfc3339_utc(ts);
            assert_eq!(parse_rfc3339_utc(&formatted).unwrap(), ts, "{formatted}");
        }
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert!(parse_rfc3339_utc("2024-02-29T23:59:59Z").is_ok());
        assert!(parse_rfc3339_utc("2025-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc("2027-13-01T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc("2027-01-01T24:00:00Z").is_err());
        assert!(parse_rfc3339_utc("2027-01-01T00:00:00+00:00").is_err());
    }
}
