// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wire types and constants for level-polymorphic post-quantum Emergency Access (`T40`).

use std::fmt;

use arxiph_core::ids::VaultId;
use arxiph_crypto::recipient::{RecipientPublicKey, RecipientWrapAlgorithm, RecipientWrappedKey};
use arxiph_crypto::secret::{REDACTED, SecretString, redacted_opt};
use arxiph_crypto::signature::{VaultSignature, VaultSigningKey, VaultVerifyingKey};
use arxiph_crypto::{SYMMETRIC_KEY_LEN, SecurityLevel, VaultItemKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Algorithm ID byte for Standard X-Wing guardian key wrapping (`0x01`).
pub const EMERGENCY_WRAP_ALG_XWING_V1: u8 = 0x01;

/// Algorithm ID byte for CNSA 2.0 ML-KEM-1024 guardian key wrapping (`0x02`).
pub const EMERGENCY_WRAP_ALG_MLKEM1024_V2: u8 = 0x02;

/// Domain context for level-bound signatures (`ML-DSA-87` on CNSA 2.0, `ML-DSA-65 + Ed25519`
/// on Standard) on Emergency Access manifests & transitions.
pub const EMERGENCY_SIG_CONTEXT: &str = "Arxiph 2026 emergency-access v2";

pub(crate) const SEALED_RECOVERY_PAYLOAD_VERSION_V1: u8 = 1;

const _: () = assert!(
    EMERGENCY_WRAP_ALG_XWING_V1 == RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8()
);
const _: () = assert!(
    EMERGENCY_WRAP_ALG_MLKEM1024_V2 == RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm.as_u8()
);
const _: () =
    assert!(EMERGENCY_SIG_CONTEXT.len() <= arxiph_crypto::signature::MAX_TAGGED_CONTEXT_LEN);

/// Access level granted to an emergency guardian upon approval or wait-period expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyAccessLevel {
    /// Guardian may inspect/export vault contents read-only.
    ViewOnly,
    /// Guardian receives full vault recovery takeover material (`VaultItemKey` + recovery secret).
    Takeover,
}

impl EmergencyAccessLevel {
    /// Return canonical `snake_case` SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ViewOnly => "view_only",
            Self::Takeover => "takeover",
        }
    }

    /// Parse canonical `snake_case` SQL representation.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "view_only" => Some(Self::ViewOnly),
            "takeover" => Some(Self::Takeover),
            _ => None,
        }
    }

    /// Stable 1-byte wire code bound into HPKE AAD and signature transcripts.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::ViewOnly => 0x01,
            Self::Takeover => 0x02,
        }
    }
}

/// Strict monotone lifecycle state for an Emergency Access guardian grant.
///
/// Configured with Private Base `ColumnMergeRule::Ranked` in `ensure_schema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyGrantStatus {
    Invited,
    Confirmed,
    RecoveryRequested,
    Approved,
    Completed,
    Rejected,
    Revoked,
}

impl EmergencyGrantStatus {
    /// Return canonical `snake_case` SQL representation matching the CRDT `RankTable`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invited => "invited",
            Self::Confirmed => "confirmed",
            Self::RecoveryRequested => "recovery_requested",
            Self::Approved => "approved",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }

    /// Parse canonical `snake_case` SQL representation.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "invited" => Some(Self::Invited),
            "confirmed" => Some(Self::Confirmed),
            "recovery_requested" => Some(Self::RecoveryRequested),
            "approved" => Some(Self::Approved),
            "completed" => Some(Self::Completed),
            "rejected" => Some(Self::Rejected),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// Secret payload sealed inside a guardian's PQ envelope (redacted in `Debug`, zeroized on drop).
#[derive(Clone)]
pub struct EmergencyRecoverySecret {
    pub vault_id: VaultId,
    pub access_level: EmergencyAccessLevel,
    pub vault_item_key: VaultItemKey,
    /// Optional 24-word Recovery Kit or takeover secret (populated only for `Takeover`).
    pub recovery_kit_words: Option<SecretString>,
    /// Optional encrypted vault backup hint / share invite URI.
    pub vault_share_hint: Option<SecretString>,
}

impl ZeroizeOnDrop for EmergencyRecoverySecret {}

impl fmt::Debug for EmergencyRecoverySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmergencyRecoverySecret")
            .field("vault_id", &self.vault_id)
            .field("access_level", &self.access_level)
            .field("vault_item_key", &REDACTED)
            .field(
                "recovery_kit_words",
                &redacted_opt(&self.recovery_kit_words),
            )
            .field("vault_share_hint", &redacted_opt(&self.vault_share_hint))
            .finish()
    }
}

/// Post-quantum sealed & level-bound signed Emergency Access bundle delivered to a guardian.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqEmergencyEnvelope {
    /// Recipient KEM wrapping algorithm id (`0x01` = X-Wing, `0x02` = ML-KEM-1024).
    pub alg_id: u8,
    /// Manifest signature algorithm id (`0x01` = ML-DSA-65+Ed25519, `0x12` = ML-DSA-87).
    pub signature_alg_id: u8,
    /// Vault security level governing this emergency access grant.
    pub security_level: SecurityLevel,
    pub grant_id: Uuid,
    pub vault_id: VaultId,
    pub guardian_id: String,
    pub access_level: EmergencyAccessLevel,
    pub wait_period_secs: u64,
    pub issued_at_ms: u64,
    pub wrapped_payload: RecipientWrappedKey,
    pub grantor_verifying_key: VaultVerifyingKey,
    pub manifest_signature: VaultSignature,
}

/// Signed request/decision receipt verified under the vault's [`SecurityLevel`] signature suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEmergencyTransition {
    /// Vault security level governing this transition signature.
    pub security_level: SecurityLevel,
    pub grant_id: Uuid,
    pub action: String,
    pub actor_id: String,
    pub occurred_at_ms: u64,
    pub signer_verifying_key: VaultVerifyingKey,
    pub signature: VaultSignature,
}

/// Internal versioned plaintext serialized strictly inside the HPKE ciphertext.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct SealedRecoveryPayloadV1 {
    #[zeroize(skip)]
    pub v: u8,
    #[zeroize(skip)]
    pub vault_id: VaultId,
    #[zeroize(skip)]
    pub access_level: EmergencyAccessLevel,
    pub vault_item_key: [u8; SYMMETRIC_KEY_LEN],
    pub recovery_kit_words: Option<String>,
    pub vault_share_hint: Option<String>,
}

/// Internal parameter bundle for [`super::seal_emergency_envelope`].
pub(crate) struct SealEnvelopeParams<'a> {
    pub security_level: SecurityLevel,
    pub grant_id: Uuid,
    pub vault_id: VaultId,
    pub guardian_id: &'a str,
    pub access_level: EmergencyAccessLevel,
    pub wait_period_secs: u64,
    pub issued_at_ms: u64,
    pub guardian_pk: &'a RecipientPublicKey,
    pub recovery_secret: &'a EmergencyRecoverySecret,
    pub grantor_signing_key: &'a VaultSigningKey,
}
