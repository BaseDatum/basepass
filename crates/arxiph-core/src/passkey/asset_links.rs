// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Android Digital Asset Links (DAL) verification for native Android WebAuthn origins.
//!
//! Android Credential Manager delegates Relying Party authorization for native Android apps to
//! third-party credential providers. A native app origin (`android:apk-key-hash:<base64url>`)
//! MUST ONLY be accepted after verifying that `https://<rp_id>/.well-known/assetlinks.json`
//! explicitly grants `delegate_permission/common.get_login_creds` to the calling app's exact
//! `package_name` and SHA-256 signing certificate fingerprint.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use url::Url;

use super::PasskeyError;

/// Required Digital Asset Links relation authorizing an Android app to use a Relying Party's
/// login credentials / WebAuthn passkeys.
pub const ANDROID_LOGIN_CREDS_RELATION: &str = "delegate_permission/common.get_login_creds";

/// Required Digital Asset Links target namespace for native Android applications.
const ANDROID_APP_NAMESPACE: &str = "android_app";

/// Maximum `assetlinks.json` document size accepted (256 KiB DoS guard).
pub const MAX_ASSET_LINKS_JSON_BYTES: usize = 256 * 1024;

/// Maximum Android package name length.
const MAX_PACKAGE_NAME_LEN: usize = 255;

/// Expected byte length of an APK signing certificate SHA-256 digest.
const CERT_SHA256_LEN: usize = 32;

#[derive(Deserialize)]
struct AssetLinkStatement {
    #[serde(default)]
    relation: Vec<String>,
    target: Option<AssetLinkTarget>,
}

#[derive(Deserialize)]
struct AssetLinkTarget {
    namespace: Option<String>,
    package_name: Option<String>,
    #[serde(default)]
    sha256_cert_fingerprints: Vec<String>,
}

/// Cryptographically bound, DAL-verified association between a WebAuthn Relying Party ID and
/// a native Android application (`package_name` + APK signing certificate SHA-256 digest).
///
/// Fields are private so an instance can only be constructed by [`Self::verify`], ensuring no
/// caller can pass an unverified `android:apk-key-hash:` origin into [`super::PasskeyAuthenticator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAndroidAssetLink {
    rp_id: String,
    package_name: String,
    cert_sha256: [u8; CERT_SHA256_LEN],
    origin: Url,
}

impl VerifiedAndroidAssetLink {
    /// Verify that `asset_links_json` (fetched over HTTPS from
    /// `https://<rp_id>/.well-known/assetlinks.json` without redirects) explicitly authorizes
    /// `package_name` signed by `cert_sha256` for `delegate_permission/common.get_login_creds`.
    ///
    /// Fails closed on invalid `rp_id` (including `localhost` and public suffixes), malformed
    /// `package_name`, non-32-byte `cert_sha256`, oversized or invalid JSON, or any missing
    /// matching statement.
    pub fn verify(
        rp_id: &str,
        package_name: &str,
        cert_sha256: &[u8],
        asset_links_json: &str,
    ) -> Result<Self, PasskeyError> {
        let normalized_rp_id = rp_id.trim().to_ascii_lowercase();
        if normalized_rp_id.is_empty()
            || normalized_rp_id == "localhost"
            || !crate::uri::is_valid_rp_id_syntax(&normalized_rp_id)
        {
            return Err(PasskeyError::AndroidAssetLinkFailed(format!(
                "invalid Relying Party ID '{rp_id}' for Digital Asset Links verification"
            )));
        }

        if !is_valid_android_package_name(package_name) {
            return Err(PasskeyError::AndroidAssetLinkFailed(
                "invalid Android calling package name".to_owned(),
            ));
        }

        let cert_digest: [u8; CERT_SHA256_LEN] = cert_sha256.try_into().map_err(|_| {
            PasskeyError::AndroidAssetLinkFailed(format!(
                "Android signing certificate SHA-256 must be {CERT_SHA256_LEN} bytes, got {}",
                cert_sha256.len()
            ))
        })?;

        if asset_links_json.is_empty() || asset_links_json.len() > MAX_ASSET_LINKS_JSON_BYTES {
            return Err(PasskeyError::AndroidAssetLinkFailed(
                "assetlinks.json is empty or exceeds maximum allowed size".to_owned(),
            ));
        }

        let statements: Vec<AssetLinkStatement> =
            serde_json::from_str(asset_links_json).map_err(|_| {
                PasskeyError::AndroidAssetLinkFailed(
                    "failed to parse assetlinks.json statement array".to_owned(),
                )
            })?;

        let matched = statements.iter().any(|stmt| {
            let has_relation = stmt
                .relation
                .iter()
                .any(|rel| rel == ANDROID_LOGIN_CREDS_RELATION);
            if !has_relation {
                return false;
            }
            let Some(target) = &stmt.target else {
                return false;
            };
            if target.namespace.as_deref() != Some(ANDROID_APP_NAMESPACE) {
                return false;
            }
            if target.package_name.as_deref() != Some(package_name) {
                return false;
            }
            target
                .sha256_cert_fingerprints
                .iter()
                .filter_map(|fp| parse_colon_hex_sha256(fp))
                .any(|parsed| parsed == cert_digest)
        });

        if !matched {
            return Err(PasskeyError::AndroidAssetLinkFailed(format!(
                "no matching Digital Asset Links statement for package '{package_name}' on RP '{normalized_rp_id}'"
            )));
        }

        let origin_str = format!(
            "android:apk-key-hash:{}",
            URL_SAFE_NO_PAD.encode(cert_digest)
        );
        let origin = Url::parse(&origin_str).map_err(|_| {
            PasskeyError::AndroidAssetLinkFailed(
                "failed to construct canonical Android origin".to_owned(),
            )
        })?;

        Ok(Self {
            rp_id: normalized_rp_id,
            package_name: package_name.to_owned(),
            cert_sha256: cert_digest,
            origin,
        })
    }

    /// Lowercase normalized Relying Party ID verified by this link.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Verified Android application package name.
    #[must_use]
    pub fn package_name(&self) -> &str {
        &self.package_name
    }

    /// Verified 32-byte APK signing certificate SHA-256 digest.
    #[must_use]
    pub const fn cert_sha256(&self) -> &[u8; CERT_SHA256_LEN] {
        &self.cert_sha256
    }

    /// Canonical FIDO / WebAuthn native Android origin (`android:apk-key-hash:<base64url>`).
    #[must_use]
    pub const fn origin(&self) -> &Url {
        &self.origin
    }
}

/// Validate Android application package name syntax (`a.b`, ASCII identifier segments).
fn is_valid_android_package_name(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > MAX_PACKAGE_NAME_LEN || !pkg.contains('.') {
        return false;
    }
    pkg.split('.').all(|segment| {
        let mut bytes = segment.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        first.is_ascii_alphabetic() && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// Parse a strict colon-separated 32-byte SHA-256 hex fingerprint (`AA:BB:...:FF`, 95 chars).
fn parse_colon_hex_sha256(raw: &str) -> Option<[u8; CERT_SHA256_LEN]> {
    let bytes = raw.as_bytes();
    if bytes.len() != CERT_SHA256_LEN * 3 - 1 {
        return None;
    }
    let mut out = [0u8; CERT_SHA256_LEN];
    for (idx, slot) in out.iter_mut().enumerate() {
        let offset = idx * 3;
        if idx > 0 && bytes[offset - 1] != b':' {
            return None;
        }
        let hi = hex_nibble(bytes[offset])?;
        let lo = hex_nibble(bytes[offset + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
