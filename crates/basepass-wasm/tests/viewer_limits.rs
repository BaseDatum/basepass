// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Regression tests for `basepass-wasm::viewer` pre-deserialization resource caps (FUZZ-16).

use basepass_wasm::viewer::{
    MAX_MANIFEST_BYTES, MAX_REQUEST_ANSWERS_JSON_BYTES, inspect_request_manifest_json,
    inspect_request_manifest_with_password_json, open_send_bundle_at_json, open_send_bundle_json,
    seal_request_submission_from_sealed_json, seal_request_submission_json,
};

#[test]
fn viewer_rejects_oversized_manifest_bytes_before_deserialization() {
    let oversized_manifest = vec![0xABu8; MAX_MANIFEST_BYTES + 1];

    let err_seal = seal_request_submission_json(&oversized_manifest, "[]", 0)
        .expect_err("oversized verified manifest must be rejected before postcard/JSON decode");
    assert!(
        err_seal.contains("E7812:") && err_seal.contains("exceeds maximum allowed"),
        "unexpected error: {err_seal}"
    );

    let err_sealed =
        seal_request_submission_from_sealed_json("#1invalid", &oversized_manifest, None, "[]", 0)
            .expect_err("oversized sealed manifest must fail before fragment/decode work");
    assert!(
        err_sealed.contains("E7812:") && err_sealed.contains("exceeds maximum allowed"),
        "unexpected error: {err_sealed}"
    );

    let err_inspect = inspect_request_manifest_json("#1invalid", &oversized_manifest)
        .expect_err("inspect_request_manifest_json must enforce MAX_MANIFEST_BYTES");
    assert!(
        err_inspect.contains("E7812:") && err_inspect.contains("exceeds maximum allowed"),
        "unexpected error: {err_inspect}"
    );

    let err_inspect_pw = inspect_request_manifest_with_password_json(
        "#1invalid",
        &oversized_manifest,
        Some("pw".to_owned()),
    )
    .expect_err("inspect_request_manifest_with_password_json must enforce MAX_MANIFEST_BYTES");
    assert!(
        err_inspect_pw.contains("E7812:") && err_inspect_pw.contains("exceeds maximum allowed"),
        "unexpected error: {err_inspect_pw}"
    );

    let err_send = open_send_bundle_json("#1invalid", &oversized_manifest, b"", None)
        .expect_err("open_send_bundle_json must enforce MAX_MANIFEST_BYTES");
    assert!(
        err_send.contains("E7812:") && err_send.contains("exceeds maximum allowed"),
        "unexpected error: {err_send}"
    );

    let err_send_at = open_send_bundle_at_json("#1invalid", &oversized_manifest, b"", None, 1_000)
        .expect_err("open_send_bundle_at_json must enforce MAX_MANIFEST_BYTES");
    assert!(
        err_send_at.contains("E7812:") && err_send_at.contains("exceeds maximum allowed"),
        "unexpected error: {err_send_at}"
    );
}

#[test]
fn viewer_rejects_oversized_answers_json_before_deserialization() {
    let oversized_answers = "x".repeat(MAX_REQUEST_ANSWERS_JSON_BYTES + 1);

    let err_seal = seal_request_submission_json(b"{}", &oversized_answers, 0)
        .expect_err("oversized answers_json must be rejected before serde_json decode");
    assert!(
        err_seal.contains("E7814:") && err_seal.contains("exceeds maximum allowed"),
        "unexpected error: {err_seal}"
    );

    let err_sealed =
        seal_request_submission_from_sealed_json("#1invalid", b"{}", None, &oversized_answers, 0)
            .expect_err(
                "seal_request_submission_from_sealed_json must reject oversized answers_json",
            );
    assert!(
        err_sealed.contains("E7814:") && err_sealed.contains("exceeds maximum allowed"),
        "unexpected error: {err_sealed}"
    );
}

#[test]
fn viewer_allows_inputs_up_to_exact_cap_to_reach_normal_parser_errors() {
    let boundary_manifest = vec![0xFFu8; MAX_MANIFEST_BYTES];
    let err = seal_request_submission_json(&boundary_manifest, "[]", 0)
        .expect_err("invalid postcard/JSON bytes should fail at deserialization, not cap");
    assert!(
        !err.contains("exceeds maximum allowed"),
        "exact boundary size should not trigger size cap: {err}"
    );
}
