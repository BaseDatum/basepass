// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum Emergency Access & guardian recovery (`T40`, Seam W4-S4).
//!
//! 100% client-side over Private Base synced SQLite (`emergency_access_grants`) with:
//! - Independent per-guardian **HPKE X-Wing (`X25519 + ML-KEM-768`)** sealed envelopes
//!   (`alg_id = 0x01`) stored in the declared secret column `sealed_envelope_secret`.
//! - **RFC 10073 `ML-DSA-65 + Ed25519` composite signatures** on every guardian envelope
//!   manifest and every recovery transition (`request` / `approve` / `reject` / `revoke`).
//! - Individually configurable waiting periods (`1h..=30d`), deterministic wait-period
//!   expiration, owner early approval, owner rejection/revocation (wiping the stored envelope),
//!   and CRDT `ColumnMergeRule::Ranked` convergence where `Rejected` and `Revoked` outrank
//!   concurrent auto-approvals.

pub mod crypto;
pub mod grant;
pub mod resolution;
pub mod schema;
pub mod store;

use std::fmt;

use arxiph_crypto::SecurityLevel;
use arxiph_crypto::recipient::{RecipientPublicKey, RecipientSecretKey};
use arxiph_crypto::signature::{VaultSigningKey, VaultVerifyingKey};
use uuid::Uuid;

use crate::{ArxiphVault, StoreError, VaultStore as _};

pub use crypto::{
    EMERGENCY_SIG_CONTEXT, EMERGENCY_WRAP_ALG_MLKEM1024_V2, EMERGENCY_WRAP_ALG_XWING_V1,
    EmergencyAccessLevel, EmergencyGrantStatus, EmergencyRecoverySecret, PqEmergencyEnvelope,
    SignedEmergencyTransition, open_emergency_envelope, sign_emergency_transition,
    verify_emergency_transition,
};
pub use grant::{
    DEFAULT_EMERGENCY_WAIT_SECS, MAX_EMERGENCY_REQUEST_SKEW_MS, MAX_EMERGENCY_WAIT_SECS,
    MIN_EMERGENCY_WAIT_SECS,
};
pub use schema::{
    EMERGENCY_ACCESS_DDL, EMERGENCY_ACCESS_INDEX_DDL, EMERGENCY_ACCESS_TABLE,
    EMERGENCY_GRANT_STATUS_RANK_ORDER, EMERGENCY_SEALED_ENVELOPE_COLUMN,
    emergency_access_merge_rules, ensure_schema, validate_emergency_access_table,
};
pub use store::EmergencyGrantRecord;

/// Manager for post-quantum Emergency Access & guardian recovery (`T40`).
pub struct EmergencyAccessManager<'a> {
    vault: &'a ArxiphVault,
}

impl fmt::Debug for EmergencyAccessManager<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmergencyAccessManager")
            .field("vault_id", &self.vault.vault_id())
            .finish()
    }
}

impl<'a> EmergencyAccessManager<'a> {
    /// Construct an [`EmergencyAccessManager`] operating on `vault`.
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        Self { vault }
    }

    /// Idempotently create and register `emergency_access_grants` (9-rule CRDT compliant,
    /// `ColumnMergeRule::Ranked` on `status`, `sealed_envelope_secret` declared as secret column).
    pub fn ensure_schema(&self) -> Result<(), StoreError> {
        self.vault.ensure_unlocked()?;
        schema::ensure_schema(self.vault.privatebase())
    }

    /// Invite a guardian (`status = Invited`), validating wait period bounds (`1h..=30d`).
    pub fn invite_guardian(
        &self,
        guardian_id: &str,
        guardian_label: &str,
        access_level: EmergencyAccessLevel,
        wait_period_secs: u64,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError> {
        grant::invite_guardian(
            self.vault,
            guardian_id,
            guardian_label,
            access_level,
            wait_period_secs,
            now_ms,
        )
    }

    /// Confirm an invited guardian once their PQ [`RecipientPublicKey`] and level-bound
    /// [`VaultVerifyingKey`] are verified, pinning `guardian_vk`, sealing
    /// [`EmergencyRecoverySecret`] and signing the manifest under the vault's active
    /// [`SecurityLevel`] suite (`ML-KEM-1024 + ML-DSA-87` on `CNSA 2.0`, `X-Wing + ML-DSA-65/Ed25519`
    /// on `Standard`).
    pub fn confirm_guardian_and_seal(
        &self,
        grant_id: Uuid,
        guardian_pk: &RecipientPublicKey,
        guardian_vk: &VaultVerifyingKey,
        recovery_secret: &EmergencyRecoverySecret,
        grantor_signing_key: &VaultSigningKey,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError> {
        grant::confirm_guardian_and_seal(
            self.vault,
            grant_id,
            guardian_pk,
            guardian_vk,
            recovery_secret,
            grantor_signing_key,
            now_ms,
        )
    }

    /// Pin or rotate a guardian's level-bound verifying key on `grant_id` so subsequent
    /// [`Self::submit_recovery_request`] calls require that exact signing key.
    pub fn pin_guardian_verifying_key(
        &self,
        grant_id: Uuid,
        guardian_vk: &VaultVerifyingKey,
    ) -> Result<(), StoreError> {
        grant::pin_guardian_verifying_key(self.vault, grant_id, guardian_vk)
    }

    /// List all Emergency Access grants for this vault (strictly metadata-only).
    pub fn list_grants(&self) -> Result<Vec<EmergencyGrantRecord>, StoreError> {
        store::list_grants(self.vault)
    }

    /// Fetch a single Emergency Access grant record by `grant_id` (metadata-only).
    pub fn get_grant(&self, grant_id: Uuid) -> Result<EmergencyGrantRecord, StoreError> {
        self.vault.ensure_unlocked()?;
        store::load_grant(self.vault, grant_id)
    }

    /// Record a signed guardian emergency access request (`Confirmed -> RecoveryRequested`),
    /// requiring a pinned guardian verifying key, verifying `transition` with ML-DSA-65 + Ed25519,
    /// and starting `wait_period_secs` from the owner's local receipt time `now_ms`.
    pub fn submit_recovery_request(
        &self,
        transition: &SignedEmergencyTransition,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError> {
        grant::submit_recovery_request(self.vault, transition, now_ms)
    }

    /// Owner rejects an active recovery request (`RecoveryRequested -> Rejected`) and wipes the
    /// stored sealed envelope.
    pub fn reject_recovery_request(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError> {
        resolution::reject_recovery_request(self.vault, grant_id, now_ms)
    }

    /// Owner approves a pending request immediately (`RecoveryRequested -> Approved`), bypassing
    /// the remaining waiting period.
    pub fn approve_recovery_request_early(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError> {
        resolution::approve_recovery_request_early(self.vault, grant_id, now_ms)
    }

    /// Owner permanently revokes a guardian grant (`* -> Revoked`) and wipes its sealed envelope.
    pub fn revoke_grant(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError> {
        resolution::revoke_grant(self.vault, grant_id, now_ms)
    }

    /// Evaluate wait-period expiration at `now_ms`: transitions `RecoveryRequested -> Approved`
    /// ONLY when `now_ms >= request_expires_at_ms` (never approves `Rejected` or `Revoked`!).
    pub fn evaluate_wait_periods(
        &self,
        now_ms: u64,
    ) -> Result<Vec<EmergencyGrantRecord>, StoreError> {
        resolution::evaluate_wait_periods(self.vault, now_ms)
    }

    /// Release the PQ sealed [`PqEmergencyEnvelope`] ONLY if `status == Approved` (or wait period
    /// has elapsed at `now_ms`), refusing early release, `Rejected`, or `Revoked` grants.
    pub fn release_envelope(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<PqEmergencyEnvelope, StoreError> {
        resolution::release_envelope(self.vault, grant_id, now_ms)
    }

    /// Offline guardian-side verification & decryption:
    /// 1. Enforces `envelope.security_level.meets(expected_min_level)`.
    /// 2. Verifies the level-bound signature (`ML-DSA-87` or `ML-DSA-65 + Ed25519`) against
    ///    `expected_grantor_vk`.
    /// 3. Unwraps the HPKE envelope with `guardian_sk` checking domain AAD.
    /// 4. Zeroizes intermediate buffers on drop.
    pub fn open_emergency_envelope(
        envelope: &PqEmergencyEnvelope,
        guardian_sk: &RecipientSecretKey,
        expected_grantor_vk: &VaultVerifyingKey,
        expected_min_level: SecurityLevel,
    ) -> Result<EmergencyRecoverySecret, StoreError> {
        crypto::open_emergency_envelope(
            envelope,
            guardian_sk,
            expected_grantor_vk,
            expected_min_level,
        )
    }
}
