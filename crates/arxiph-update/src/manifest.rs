// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `latest.json`: a signed envelope around the release manifest.
//!
//! ```json
//! {
//!   "schema": 1,
//!   "manifest": "{\"product\":\"arxiph\",\"version\":\"0.1.1\",...}",
//!   "signatures": { "minisign": "untrusted comment: ...", "ml_dsa_65": "<base64>" }
//! }
//! ```
//!
//! `manifest` is a JSON document carried as a string so the signed bytes are exactly the bytes
//! on the wire (no canonicalisation). Both signatures cover those bytes; only after both verify
//! is the inner [`Manifest`] parsed. Each [`PlatformAsset`] then carries its own size, SHA-256,
//! SHA-512 and hybrid signatures for the payload download.

use std::collections::BTreeMap;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::verify::{MANIFEST_CONTEXT, TrustedKeys};

/// Envelope schema understood by this build.
pub const SCHEMA: u32 = 1;
/// Product name every manifest must carry.
pub const PRODUCT: &str = "arxiph";
/// Upper bound on a `latest.json` body.
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;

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
}

/// Parse `latest.json`, verify both manifest signatures, then parse and validate the manifest.
///
/// `payload_url_prefix`: when set, every payload URL must start with it (production pins the
/// GitHub release download path of BaseDatum/arxiph).
pub fn parse_verified(
    body: &[u8],
    keys: &TrustedKeys,
    payload_url_prefix: Option<&str>,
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
    validate(&manifest, payload_url_prefix)?;
    Ok(manifest)
}

fn validate(manifest: &Manifest, payload_url_prefix: Option<&str>) -> Result<(), UpdateError> {
    if manifest.product != PRODUCT {
        return Err(UpdateError::Manifest(format!(
            "manifest is for {:?}, not {PRODUCT}",
            manifest.product
        )));
    }
    manifest.semver()?;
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
