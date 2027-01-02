// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tamper-evident `.pbevidence` compliance pack export and offline verification.
//!
//! Exports signed `.pbevidence` JSON Lines packs from a Private Base roles-mode Shared Vault via
//! `pb.evidence().export(share_id, period)` and immediately verifies the exported pack offline
//! using `evidence_verify::verify_pack_jsonl` (zero network, zero SQLite, verifying the BLAKE3
//! record hash chain and ML-DSA-65 + Ed25519 composite `pack.seal` signature).

pub use evidence_verify::VerifyOptions;
use evidence_verify::{EXIT_PASS, VerificationOutcome, verify_pack_jsonl};
use privatebase::evidence::Period;
use serde::{Deserialize, Serialize};

use crate::shared::rbac::validate_non_empty;
use crate::{ArxiphVault, StoreError};

/// Result of exporting and offline-verifying a `.pbevidence` compliance pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceExportReport {
    pub share_id: String,
    pub period_start_unix_secs: u64,
    pub period_end_unix_secs: u64,
    pub pack_bytes: Vec<u8>,
    pub verified_offline: bool,
    pub summary_json: String,
}

fn ensure_trust_roots(options: &VerifyOptions) -> Result<(), StoreError> {
    if options.attestor_keys.is_empty() {
        return Err(StoreError::Validation(
            "offline evidence pack verification requires at least one pinned attestor verifying key"
                .to_owned(),
        ));
    }
    Ok(())
}

fn ensure_passing_outcome(
    outcome: VerificationOutcome,
    options: &VerifyOptions,
) -> Result<VerificationOutcome, StoreError> {
    ensure_trust_roots(options)?;
    let exception_count = outcome.findings.total_exceptions();
    if outcome.exit_code != EXIT_PASS || exception_count > 0 {
        return Err(StoreError::Validation(format!(
            "offline evidence pack verification failed closed: exit_code={}, exceptions={exception_count}",
            outcome.exit_code
        )));
    }
    Ok(outcome)
}

/// Verify raw `.pbevidence` JSONL bytes completely offline (zero network, zero SQLite).
///
/// Fails closed if `options.attestor_keys` is empty, if the pack fails integrity/signature
/// verification, or if `evidence_verify` reports any exceptions (`exit_code != EXIT_PASS`).
pub fn verify_evidence_pack_offline(
    pack_bytes: &[u8],
    options: &VerifyOptions,
) -> Result<VerificationOutcome, StoreError> {
    ensure_trust_roots(options)?;
    let jsonl = std::str::from_utf8(pack_bytes).map_err(|err| {
        StoreError::Validation(format!("evidence pack is not valid UTF-8 JSONL: {err}"))
    })?;
    let outcome = verify_pack_jsonl(jsonl, options).map_err(|err| {
        StoreError::Validation(format!("offline evidence pack verification failed: {err}"))
    })?;
    ensure_passing_outcome(outcome, options)
}

/// Export a `.pbevidence` compliance pack for `share_id` over `period` and verify it offline
/// via `evidence_verify` against the caller's pinned `options`.
///
/// Fails closed when `options.attestor_keys` is empty or when verification reports any
/// exceptions or integrity failures.
pub(crate) async fn export_and_verify_evidence(
    vault: &ArxiphVault,
    share_id: &str,
    period: Period,
    options: &VerifyOptions,
) -> Result<EvidenceExportReport, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;

    let pack = vault
        .privatebase()
        .evidence()
        .export(share_id, period)
        .await
        .map_err(StoreError::from_privatebase)?;

    let outcome = verify_evidence_pack_offline(pack.jsonl().as_bytes(), options)?;
    let verified_offline = outcome.exit_code == EXIT_PASS
        && outcome.findings.total_exceptions() == 0
        && !options.attestor_keys.is_empty();

    let summary_json = serde_json::to_string(&outcome.findings).map_err(|err| {
        StoreError::Schema(format!("serialize verified evidence findings: {err}"))
    })?;

    let resolved_share_id = pack.share_id.to_hex();
    let period_start_unix_secs = pack.period.from_unix;
    let period_end_unix_secs = pack.period.to_unix;
    let pack_bytes = pack.into_jsonl().into_bytes();

    Ok(EvidenceExportReport {
        share_id: resolved_share_id,
        period_start_unix_secs,
        period_end_unix_secs,
        pack_bytes,
        verified_offline,
        summary_json,
    })
}

#[cfg(test)]
mod tests {
    use arxiph_crypto::signature::signing_key_from_seeds_deterministic;
    use evidence_verify::EXIT_EXCEPTIONS;
    use evidence_verify::findings::{
        AccessFindings, ControlException, ControlFindings, ControlRuleSummary, EvidenceFindingsV1,
        FINDINGS_SCHEMA_V1, FindingsPeriod, RejectionFindings, VerificationMeta,
    };

    use super::*;

    fn pinned_verify_options() -> VerifyOptions {
        let sk = signing_key_from_seeds_deterministic([0x41; 32], [0x42; 32])
            .expect("deterministic attestor key");
        VerifyOptions {
            attestor_keys: vec![sk.verifying_key().clone()],
            ..VerifyOptions::default()
        }
    }

    fn sample_findings(with_exception: bool) -> EvidenceFindingsV1 {
        let controls = if with_exception {
            vec![ControlFindings {
                table: "vault_items".to_owned(),
                rule: ControlRuleSummary {
                    state_column: None,
                    approvals: 1,
                    approver: vec!["admin".to_owned()],
                    not_author: true,
                    executor: "editor".to_owned(),
                    windowed: None,
                },
                population: 1,
                passed: 0,
                external_count: None,
                exceptions: vec![ControlException {
                    code: "control_self_approval".to_owned(),
                    chain_hash: None,
                    executor_member_id: None,
                    detail: "author self-approved controlled op".to_owned(),
                }],
            }]
        } else {
            Vec::new()
        };
        EvidenceFindingsV1 {
            schema: FINDINGS_SCHEMA_V1.to_owned(),
            pack_id: "pack-1".to_owned(),
            share_id: "aa".repeat(32),
            period: FindingsPeriod {
                from: "2026-01-01T00:00:00Z".to_owned(),
                to: "2026-01-02T00:00:00Z".to_owned(),
                coverage_from: None,
            },
            verification: VerificationMeta {
                level: 1,
                integrity: "ok".to_owned(),
                completeness: "anchored".to_owned(),
                time: "attested".to_owned(),
            },
            access: AccessFindings::default(),
            controls,
            control_changes: Vec::new(),
            rejections: RejectionFindings::default(),
            warnings: Vec::new(),
            info: Vec::new(),
            writes: None,
        }
    }

    #[test]
    fn offline_verifier_rejects_empty_roots_and_malformed_packs() {
        let empty_opts = VerifyOptions::default();
        assert!(verify_evidence_pack_offline(b"", &empty_opts).is_err());

        let pinned_opts = pinned_verify_options();
        assert!(verify_evidence_pack_offline(b"", &pinned_opts).is_err());
        assert!(verify_evidence_pack_offline(b"not valid jsonl\n", &pinned_opts).is_err());
        assert!(verify_evidence_pack_offline(&[0xff, 0xfe], &pinned_opts).is_err());
    }

    #[test]
    fn verification_fails_closed_on_exceptions_or_empty_trust_roots() {
        let pinned_opts = pinned_verify_options();
        let empty_opts = VerifyOptions::default();

        let clean_outcome = VerificationOutcome {
            findings: sample_findings(false),
            exit_code: EXIT_PASS,
        };
        assert!(
            ensure_passing_outcome(clean_outcome.clone(), &empty_opts).is_err(),
            "empty attestor trust roots must fail closed"
        );
        assert!(
            ensure_passing_outcome(clean_outcome, &pinned_opts).is_ok(),
            "clean pack with pinned attestor root must pass"
        );

        let exception_outcome = VerificationOutcome {
            findings: sample_findings(true),
            exit_code: EXIT_EXCEPTIONS,
        };
        assert!(
            ensure_passing_outcome(exception_outcome, &pinned_opts).is_err(),
            "EXIT_EXCEPTIONS must never be marked verified_offline"
        );

        let mismatched_exit_outcome = VerificationOutcome {
            findings: sample_findings(true),
            exit_code: EXIT_PASS,
        };
        assert!(
            ensure_passing_outcome(mismatched_exit_outcome, &pinned_opts).is_err(),
            "non-zero findings exceptions must fail closed regardless of exit_code"
        );
    }
}
