// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native Request Link responder and submission deletion helpers (`Seam W10-S2`).
//!
//! Wraps Private Base's `PrivateBase::open_request_link` and
//! `PrivateBase::delete_request_submission` so desktop/CLI users can inspect and answer
//! external sensitive-data request links natively without leaving Arxiph.

use arxiph_crypto::secret::{ExposeSecret, SecretString};
use link_core::{CollectAnswerV1, CollectValueV1};
use privatebase::{
    OpenLinkOptions, QueryRowExt as _, RequestField, RequestFieldKind, RequestSubmitReceipt,
};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::link_fetch::{
    open_untrusted_request_link, submit_untrusted_request_link, validate_untrusted_link_url,
};
use crate::requests::{RequestFieldKindDto, RequestFieldSpec};
use crate::vault::ArxiphVault;
use crate::watch::ItemChangeEvent;

/// Verified prompt metadata returned after opening an external Private Base Request Link.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenedRequestPrompt {
    pub title: String,
    pub message: Option<String>,
    pub requester_label: Option<String>,
    pub fields: Vec<RequestFieldSpec>,
}

/// Open and verify an external Private Base Request Link URL and return its signed form prompt.
pub async fn inspect_external_request_link(
    vault: &ArxiphVault,
    url: &str,
    password: Option<&SecretString>,
) -> Result<OpenedRequestPrompt, StoreError> {
    vault.ensure_unlocked()?;
    let trimmed = validate_request_url(url)?;
    let options = build_open_options(password);
    let (_client, manifest) = open_untrusted_request_link(trimmed, &options).await?;

    Ok(OpenedRequestPrompt {
        title: manifest.title,
        message: manifest.message,
        requester_label: manifest.requester_label,
        fields: manifest
            .fields
            .into_iter()
            .map(RequestField::from)
            .map(pb_field_to_spec)
            .collect(),
    })
}

/// Open, verify, seal (`X-Wing` hybrid PQ), and submit textual answers to an external Request Link.
pub async fn submit_external_request_link(
    vault: &ArxiphVault,
    url: &str,
    password: Option<&SecretString>,
    answers: Vec<(String, String)>,
) -> Result<RequestSubmitReceipt, StoreError> {
    vault.ensure_unlocked()?;
    let trimmed = validate_request_url(url)?;
    let options = build_open_options(password);
    let timeout = options.timeout;
    let (mut client, _manifest) = open_untrusted_request_link(trimmed, &options).await?;

    let collect_answers: Vec<CollectAnswerV1> = answers
        .into_iter()
        .map(|(name, value)| CollectAnswerV1 {
            name,
            value: CollectValueV1::Text(value),
        })
        .collect();

    submit_untrusted_request_link(&mut client, collect_answers, timeout).await
}

/// Delete a stored request submission from Private Base and Arxiph's `data_request_submissions`.
///
/// Accepts either a Arxiph `data_request_submissions.id` UUID or a Private Base submission ID
/// (`rs_<32 hex chars>`).
pub fn delete_request_submission_record(
    vault: &ArxiphVault,
    submission_id: &str,
) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let trimmed = submission_id.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Validation(
            "submission_id must not be empty".to_owned(),
        ));
    }

    let pb = vault.privatebase();
    let local = pb
        .query(
            "SELECT id, pb_submission_id FROM data_request_submissions \
             WHERE id = ?1 OR pb_submission_id = ?1 LIMIT 1",
            (trimmed,),
        )
        .map_err(StoreError::from_privatebase)?;

    if let Some(row) = local.rows.first() {
        let local_id = row
            .as_str(0)
            .ok_or_else(|| {
                StoreError::Schema("data_request_submissions.id is not TEXT".to_owned())
            })?
            .to_owned();
        let pb_sub_id = row.as_str(1).unwrap_or_default().trim().to_owned();

        if pb_sub_id.starts_with("rs_")
            && let Err(err) = pb.delete_request_submission(&pb_sub_id)
            && privatebase::error_code(&err) != privatebase::error_codes::LINK_NOT_FOUND
        {
            return Err(StoreError::from_privatebase(err));
        }

        pb.execute(
            "DELETE FROM data_request_submissions WHERE id = ?1",
            (&local_id,),
        )
        .map_err(StoreError::from_privatebase)?;
    } else {
        pb.delete_request_submission(trimmed)
            .map_err(StoreError::from_privatebase)?;
    }

    vault.notify_change(ItemChangeEvent::RequestsChanged);
    Ok(())
}

fn validate_request_url(url: &str) -> Result<&str, StoreError> {
    let trimmed = url.trim();
    // Syntactic hardening (no control chars/whitespace, no userinfo, https or loopback http)
    // followed by the R8 untrusted-link policy (https only, decodable fragment, public hints).
    // Loopback `http://` passes the first check but is refused by the second: a request link
    // is always fetched through `SafeLinkFetch`, which never dials loopback.
    crate::sends::payload::validate_https_or_loopback_http_url(trimmed, true, "request link URL")?;
    validate_untrusted_link_url(trimmed)?;
    Ok(trimmed)
}

fn build_open_options(password: Option<&SecretString>) -> OpenLinkOptions {
    OpenLinkOptions {
        password: password.map(|p| p.expose_secret().to_owned()),
        ..OpenLinkOptions::default()
    }
}

fn pb_field_to_spec(field: RequestField) -> RequestFieldSpec {
    let kind = match field.kind {
        RequestFieldKind::Text => RequestFieldKindDto::Text,
        RequestFieldKind::Secret => RequestFieldKindDto::Secret,
        RequestFieldKind::Multiline => RequestFieldKindDto::Multiline,
        RequestFieldKind::File => RequestFieldKindDto::File,
    };
    RequestFieldSpec {
        name: field.name,
        label: field.label,
        kind,
        required: field.required,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pb_field_to_spec_maps_all_four_field_kinds() {
        let cases = [
            (RequestFieldKind::Text, RequestFieldKindDto::Text),
            (RequestFieldKind::Secret, RequestFieldKindDto::Secret),
            (RequestFieldKind::Multiline, RequestFieldKindDto::Multiline),
            (RequestFieldKind::File, RequestFieldKindDto::File),
        ];
        for (pb_kind, expected_kind) in cases {
            let spec = pb_field_to_spec(RequestField {
                name: "field_a".to_owned(),
                label: "Field A".to_owned(),
                kind: pb_kind,
                required: true,
            });
            assert_eq!(spec.kind, expected_kind);
            assert_eq!(spec.name, "field_a");
            assert_eq!(spec.label, "Field A");
            assert!(spec.required);
        }
    }

    #[test]
    fn validate_request_url_rejects_empty_ssrf_and_accepts_public_https_link() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        use link_core::{
            LINK_FLAG_COLLECT, LinkFragmentV1, LinkHint, RelayHint, StoreHint, encode_link_url,
        };

        assert!(validate_request_url("").is_err());
        assert!(validate_request_url("   ").is_err());
        assert!(validate_request_url("http://link.arxiph.com/s/#1xyz").is_err());

        let valid_frag = LinkFragmentV1 {
            secret: [0x11; 32],
            link_fpr: [0x22; 16],
            flags: LINK_FLAG_COLLECT,
            expires_min: 0,
            hints: vec![
                LinkHint::Relay(RelayHint {
                    ws_url: "wss://relay.privatebase.io/v1".to_owned(),
                    inbox: [0x33; 16],
                })
                .to_raw()
                .expect("encode relay hint"),
            ],
        };
        let valid_url =
            encode_link_url("https://link.arxiph.com/s/", &valid_frag).expect("encode valid url");
        let padded = format!("  {valid_url}  ");
        assert_eq!(validate_request_url(&padded).unwrap(), valid_url);

        // Plaintext HTTP store, loopback LAN, metadata IP, and ws:// relay must all fail closed.
        for bad_hint in [
            LinkHint::Lan(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47474)),
            LinkHint::Lan(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                80,
            )),
            LinkHint::Store(StoreHint {
                base_url: "http://127.0.0.1:8080/l/v1".to_owned(),
            }),
            LinkHint::Store(StoreHint {
                base_url: "https://169.254.169.254/latest/meta-data".to_owned(),
            }),
            LinkHint::Relay(RelayHint {
                ws_url: "ws://relay.privatebase.io/v1".to_owned(),
                inbox: [0x44; 16],
            }),
        ] {
            let bad_frag = LinkFragmentV1 {
                secret: [0x11; 32],
                link_fpr: [0x22; 16],
                flags: LINK_FLAG_COLLECT,
                expires_min: 0,
                hints: vec![bad_hint.to_raw().expect("encode bad hint")],
            };
            let bad_url =
                encode_link_url("https://link.arxiph.com/s/", &bad_frag).expect("encode bad url");
            assert!(
                validate_request_url(&bad_url).is_err(),
                "expected SSRF request link to be rejected"
            );
        }
    }

    #[test]
    fn validate_request_url_rejects_empty_non_loopback_http_and_bad_schemes() {
        for bad in [
            "",
            "   ",
            "http://evil.example.com/s/abc#1xyz",
            "http://192.168.1.10:47474/s/abc#1xyz",
            "http://0.0.0.0:8080/s/abc#1xyz",
            "http://127.0.0.1@evil.example.com/s/abc#1xyz",
            "http://localhost.evil.example.com/s/abc#1xyz",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://example.com/s/abc",
            "HTTP://evil.example.com/s/abc",
        ] {
            assert!(
                validate_request_url(bad).is_err(),
                "expected request URL {bad:?} to be refused"
            );
        }

        // R8: request links are fetched via `SafeLinkFetch`, so loopback `http://` is refused
        // as well, and a bare `https://` URL without a decodable link fragment is refused.
        for bad in [
            "http://127.0.0.1:8080/s/abc#1xyz",
            "http://localhost:3000/s/abc#1xyz",
            "http://[::1]:8080/s/abc#1xyz",
            "https://link.arxiph.com/s/abc#1xyz",
        ] {
            assert!(
                validate_request_url(bad).is_err(),
                "expected request URL {bad:?} to be refused"
            );
        }
    }
}
