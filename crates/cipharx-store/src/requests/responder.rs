// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native Request Link responder and submission deletion helpers (`Seam W10-S2`).
//!
//! Wraps Private Base's `PrivateBase::open_request_link` and
//! `PrivateBase::delete_request_submission` so desktop/CLI users can inspect and answer
//! external sensitive-data request links natively without leaving CiphArx.

use cipharx_crypto::secret::{ExposeSecret, SecretString};
use privatebase::{
    OpenLinkOptions, QueryRowExt as _, RequestAnswer, RequestField, RequestFieldKind,
    RequestSubmitReceipt, RequestValue,
};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::requests::{RequestFieldKindDto, RequestFieldSpec};
use crate::vault::CipharxVault;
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
    vault: &CipharxVault,
    url: &str,
    password: Option<&SecretString>,
) -> Result<OpenedRequestPrompt, StoreError> {
    vault.ensure_unlocked()?;
    let trimmed = validate_request_url(url)?;
    let opened = vault
        .privatebase()
        .open_request_link(trimmed, build_open_options(password))
        .await
        .map_err(StoreError::from_privatebase)?;

    Ok(OpenedRequestPrompt {
        title: opened.title().to_owned(),
        message: opened.message().map(str::to_owned),
        requester_label: opened.requester_label().map(str::to_owned),
        fields: opened.fields().into_iter().map(pb_field_to_spec).collect(),
    })
}

/// Open, verify, seal (`X-Wing` hybrid PQ), and submit textual answers to an external Request Link.
pub async fn submit_external_request_link(
    vault: &CipharxVault,
    url: &str,
    password: Option<&SecretString>,
    answers: Vec<(String, String)>,
) -> Result<RequestSubmitReceipt, StoreError> {
    vault.ensure_unlocked()?;
    let trimmed = validate_request_url(url)?;
    let mut opened = vault
        .privatebase()
        .open_request_link(trimmed, build_open_options(password))
        .await
        .map_err(StoreError::from_privatebase)?;

    let pb_answers: Vec<RequestAnswer> = answers
        .into_iter()
        .map(|(name, value)| RequestAnswer {
            name,
            value: RequestValue::Text(value),
        })
        .collect();

    opened
        .submit(pb_answers)
        .await
        .map_err(StoreError::from_privatebase)
}

/// Delete a stored request submission from Private Base and CiphArx's `data_request_submissions`.
///
/// Accepts either a CiphArx `data_request_submissions.id` UUID or a Private Base submission ID
/// (`rs_<32 hex chars>`).
pub fn delete_request_submission_record(
    vault: &CipharxVault,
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
    if trimmed.is_empty() {
        return Err(StoreError::Validation(
            "request link URL must not be empty".to_owned(),
        ));
    }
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
    fn validate_request_url_rejects_empty_or_whitespace() {
        assert!(validate_request_url("").is_err());
        assert!(validate_request_url("   ").is_err());
        assert_eq!(
            validate_request_url("  https://link.cipharx.com/s/abc#1xyz  ").unwrap(),
            "https://link.cipharx.com/s/abc#1xyz"
        );
    }
}
