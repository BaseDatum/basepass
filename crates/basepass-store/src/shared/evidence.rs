// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tamper-evident `.pbevidence` compliance pack export and offline verification.
//!
//! Exports signed `.pbevidence` JSON Lines packs from a Private Base roles-mode Shared Vault via
//! `pb.evidence().export(share_id, period)` and immediately verifies the exported pack offline
//! using `evidence_verify::verify_pack_jsonl` (zero network, zero SQLite, verifying the BLAKE3
//! record hash chain and ML-DSA-65 + Ed25519 composite `pack.seal` signature).

use evidence_verify::{
    EXIT_EXCEPTIONS, EXIT_PASS, VerificationOutcome, VerifyOptions, verify_pack_jsonl,
};
use privatebase::evidence::Period;
use serde::{Deserialize, Serialize};

use crate::shared::rbac::validate_non_empty;
use crate::{BasePassVault, StoreError};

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

/// Verify raw `.pbevidence` JSONL bytes completely offline (zero network, zero SQLite).
pub fn verify_evidence_pack_offline(
    pack_bytes: &[u8],
    options: &VerifyOptions,
) -> Result<VerificationOutcome, StoreError> {
    let jsonl = std::str::from_utf8(pack_bytes).map_err(|err| {
        StoreError::Validation(format!("evidence pack is not valid UTF-8 JSONL: {err}"))
    })?;
    verify_pack_jsonl(jsonl, options).map_err(|err| {
        StoreError::Validation(format!("offline evidence pack verification failed: {err}"))
    })
}

/// Export a `.pbevidence` compliance pack for `share_id` over `period` and verify it offline
/// via `evidence_verify`.
pub(crate) async fn export_and_verify_evidence(
    vault: &BasePassVault,
    share_id: &str,
    period: Period,
) -> Result<EvidenceExportReport, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;

    let pack = vault
        .privatebase()
        .evidence()
        .export(share_id, period)
        .await
        .map_err(StoreError::from_privatebase)?;

    let outcome = verify_pack_jsonl(pack.jsonl(), &VerifyOptions::default()).map_err(|err| {
        StoreError::Validation(format!("offline evidence pack verification failed: {err}"))
    })?;
    let verified_offline = outcome.exit_code == EXIT_PASS || outcome.exit_code == EXIT_EXCEPTIONS;
    if !verified_offline {
        return Err(StoreError::Validation(format!(
            "offline evidence pack verification returned non-passing exit code {}",
            outcome.exit_code
        )));
    }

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
    use super::*;

    #[test]
    fn offline_verifier_rejects_empty_and_malformed_packs() {
        let opts = VerifyOptions::default();
        assert!(verify_evidence_pack_offline(b"", &opts).is_err());
        assert!(verify_evidence_pack_offline(b"not valid jsonl\n", &opts).is_err());
        assert!(verify_evidence_pack_offline(&[0xff, 0xfe], &opts).is_err());
    }
}
