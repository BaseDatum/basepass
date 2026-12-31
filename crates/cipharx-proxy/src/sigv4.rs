// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request re-signing via the audited `aws-sigv4`
//! crate.
//!
//! When an agent signs an AWS request with a placeholder access key ID, the proxy detects the
//! `Authorization: AWS4-HMAC-SHA256 ...` header on a bound host, strips the placeholder signature,
//! and re-signs the HTTP request using real credentials resolved from the unlocked CiphArx vault.

use std::time::SystemTime;

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    SignableBody, SignableRequest, SigningParams, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use cipharx_crypto::secret::{ExposeSecret, SecretString};
use sha2::{Digest as _, Sha256};

/// Detect whether an `Authorization` header value carries an AWS SigV4 signature.
#[must_use]
pub fn is_aws_sigv4_authorization(value: &str) -> bool {
    value.trim_start().starts_with("AWS4-HMAC-SHA256")
}

/// Parse `(region, service)` from an existing `Authorization: AWS4-HMAC-SHA256 Credential=.../<date>/<region>/<service>/aws4_request` header.
#[must_use]
pub fn parse_sigv4_scope(auth_header: &str) -> Option<(String, String)> {
    let cred_start = auth_header.find("Credential=")? + "Credential=".len();
    let rest = &auth_header[cred_start..];
    let cred_end = rest.find(',').unwrap_or(rest.len());
    let parts: Vec<&str> = rest[..cred_end].trim().split('/').collect();
    // <access_key>/<yyyymmdd>/<region>/<service>/aws4_request
    if parts.len() >= 5 && parts[4] == "aws4_request" {
        Some((parts[2].to_owned(), parts[3].to_owned()))
    } else {
        None
    }
}

/// Re-sign an HTTP request's headers in-place using real AWS credentials via `aws-sigv4`.
///
/// Strips any prior placeholder `authorization`, `x-amz-date`, and `x-amz-content-sha256`
/// headers before signing, then inserts fresh signed headers.
#[allow(clippy::too_many_arguments)]
pub fn resign_aws_sigv4(
    method: &str,
    full_uri: &str,
    headers: &mut Vec<(String, String)>,
    body: &[u8],
    access_key_id: &str,
    secret_access_key: &SecretString,
    session_token: Option<&SecretString>,
    region: &str,
    service: &str,
    signing_time: SystemTime,
) -> Result<(), String> {
    // Strip stale agent placeholder signature headers.
    headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("authorization")
            && !k.eq_ignore_ascii_case("x-amz-date")
            && !k.eq_ignore_ascii_case("x-amz-content-sha256")
            && !k.eq_ignore_ascii_case("x-amz-security-token")
            && !k.eq_ignore_ascii_case("proxy-authorization")
    });

    // Compute SHA-256 payload digest for x-amz-content-sha256 (required by S3 and accepted by AWS services).
    let payload_hash = hex_encode(&Sha256::digest(body));
    headers.push(("x-amz-content-sha256".to_owned(), payload_hash));

    let creds = Credentials::new(
        access_key_id,
        secret_access_key.expose_secret(),
        session_token.map(|t| t.expose_secret().to_owned()),
        None,
        "cipharx-proxy",
    );
    let identity = creds.into();
    let mut settings = SigningSettings::default();
    settings.payload_checksum_kind = aws_sigv4::http_request::PayloadChecksumKind::XAmzSha256;

    let signing_params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(signing_time)
        .settings(settings)
        .build()
        .map_err(|e| format!("failed to build AWS SigV4 signing params: {e}"))?;

    let header_pairs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let signable = SignableRequest::new(
        method,
        full_uri,
        header_pairs.into_iter(),
        SignableBody::Bytes(body),
    )
    .map_err(|e| format!("failed to build SignableRequest: {e}"))?;

    let (instructions, _signature) = sign(signable, &SigningParams::V4(signing_params))
        .map_err(|e| format!("AWS SigV4 signing failed: {e}"))?
        .into_parts();

    for (name, value) in instructions.headers() {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.to_owned(), value.to_owned()));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipharx_crypto::secret::secret_string;
    use std::time::Duration;

    #[test]
    fn resign_replaces_placeholder_signature_with_deterministic_aws_sigv4() {
        let mut headers = vec![
            ("host".to_owned(), "s3.us-east-1.amazonaws.com".to_owned()),
            (
                "authorization".to_owned(),
                "AWS4-HMAC-SHA256 Credential=PLACEHOLDER/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef".to_owned(),
            ),
        ];
        assert!(is_aws_sigv4_authorization(&headers[1].1));
        assert_eq!(
            parse_sigv4_scope(&headers[1].1),
            Some(("us-east-1".to_owned(), "s3".to_owned()))
        );

        let ts = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        resign_aws_sigv4(
            "GET",
            "https://s3.us-east-1.amazonaws.com/my-bucket/key.txt",
            &mut headers,
            b"",
            "TESTKEYID00000000001",
            &secret_string("test-sigv4-synthetic-secret-key-unit".to_owned()),
            None,
            "us-east-1",
            "s3",
            ts,
        )
        .expect("resign");

        let auth = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
            .expect("authorization header present");
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=TESTKEYID00000000001/20250101/us-east-1/s3/aws4_request"
        ));
        assert!(!auth.contains("PLACEHOLDER"));
        assert!(!auth.contains("deadbeef"));
        assert!(
            headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-amz-date"))
        );
    }
}
