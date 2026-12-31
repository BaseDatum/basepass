// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault post-quantum cryptographic security levels (`Standard` vs `CNSA 2.0`).
//!
//! New Arxiph vaults default to [`SecurityLevel::Cnsa2`] (NIST Category 5 / CNSA 2.0):
//! - Key encapsulation / recipient wrapping: pure FIPS 203 **ML-KEM-1024** HPKE
//!   (`HKDF-SHA384` + `AES-256-GCM`, `alg_id = 0x02`).
//! - Vault & handoff signatures: pure FIPS 204 **ML-DSA-87** (`alg_id = 0x12`).
//! - Transport (where Arxiph controls TLS): TLS 1.3 with `SECP384R1MLKEM1024` / `MLKEM1024`
//!   and `TLS_AES_256_GCM_SHA384`.
//!
//! [`SecurityLevel::Standard`] uses NIST Category 3 hybrid post-quantum primitives:
//! - Key encapsulation / recipient wrapping: HPKE **X-Wing** (`X25519 + ML-KEM-768`,
//!   `alg_id = 0x01`) via Private Base `sealed-envelope`.
//! - Signatures: RFC 10073 composite **ML-DSA-65 + Ed25519** (`alg_id = 0x01`).
//! - Transport: TLS 1.3 hybrid post-quantum (`X25519MLKEM768` / `SECP384R1MLKEM1024` /
//!   `SECP256R1MLKEM768` / `MLKEM1024` / `MLKEM768`), refusing classical-only peers.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::recipient::RecipientWrapAlgorithm;
use crate::signature::SignatureAlgorithm;

/// Cryptographic security level configured per Arxiph vault.
///
/// New vaults default to [`SecurityLevel::Cnsa2`]. Shared vaults always resolve to the
/// stricter level across their members (`Cnsa2` dominates `Standard`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum SecurityLevel {
    /// NIST Level 3 hybrid post-quantum profile: HPKE X-Wing (`X25519 + ML-KEM-768`,
    /// `alg_id = 0x01`) and RFC 10073 composite `ML-DSA-65 + Ed25519` (`alg_id = 0x01`).
    #[serde(rename = "standard")]
    Standard,
    /// NIST Level 5 / CNSA 2.0 profile (default for new vaults): pure FIPS 203
    /// `ML-KEM-1024` HPKE (`HKDF-SHA384` + `AES-256-GCM`, `alg_id = 0x02`) and pure
    /// FIPS 204 `ML-DSA-87` signatures (`alg_id = 0x12`), eliminating X25519/Ed25519/P-256.
    #[default]
    #[serde(rename = "cnsa_2_0")]
    Cnsa2,
}

impl SecurityLevel {
    /// Canonical SQL / JSON / CLI string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Cnsa2 => "cnsa_2_0",
        }
    }

    /// Parse a canonical SQL / JSON / CLI string into [`SecurityLevel`].
    #[must_use]
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "standard" => Some(Self::Standard),
            "cnsa_2_0" | "cnsa2" | "cnsa-2.0" | "cnsa 2.0" => Some(Self::Cnsa2),
            _ => None,
        }
    }

    /// Human-readable label shown in settings and security views.
    #[must_use]
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Cnsa2 => "CNSA 2.0",
        }
    }

    /// Short algorithm summary for UI badges and audit reports.
    #[must_use]
    pub const fn algorithm_summary(self) -> &'static str {
        match self {
            Self::Standard => "ML-KEM-768 (X-Wing) / ML-DSA-65 + Ed25519",
            Self::Cnsa2 => "ML-KEM-1024 / ML-DSA-87",
        }
    }

    /// Return `true` when this level is [`SecurityLevel::Cnsa2`].
    #[must_use]
    pub const fn is_cnsa2(self) -> bool {
        matches!(self, Self::Cnsa2)
    }

    /// Return `true` when `self` satisfies or exceeds `required`.
    #[must_use]
    pub const fn meets(self, required: Self) -> bool {
        match (self, required) {
            (Self::Cnsa2, _) | (Self::Standard, Self::Standard) => true,
            (Self::Standard, Self::Cnsa2) => false,
        }
    }

    /// Return the stricter of two security levels (used for shared vault policy convergence).
    #[must_use]
    pub const fn strictest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Cnsa2, _) | (_, Self::Cnsa2) => Self::Cnsa2,
            (Self::Standard, Self::Standard) => Self::Standard,
        }
    }

    /// Recipient key-wrapping algorithm mandated by this security level.
    #[must_use]
    pub const fn wrap_algorithm(self) -> RecipientWrapAlgorithm {
        match self {
            Self::Standard => RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305,
            Self::Cnsa2 => RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm,
        }
    }

    /// Digital signature algorithm mandated by this security level.
    #[must_use]
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Standard => SignatureAlgorithm::MlDsa65Ed25519,
            Self::Cnsa2 => SignatureAlgorithm::MlDsa87,
        }
    }
}

impl fmt::Display for SecurityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_level_is_cnsa2_and_strictest_dominates() {
        assert_eq!(SecurityLevel::default(), SecurityLevel::Cnsa2);
        assert!(SecurityLevel::Cnsa2.is_cnsa2());
        assert!(!SecurityLevel::Standard.is_cnsa2());

        assert!(SecurityLevel::Cnsa2.meets(SecurityLevel::Cnsa2));
        assert!(SecurityLevel::Cnsa2.meets(SecurityLevel::Standard));
        assert!(SecurityLevel::Standard.meets(SecurityLevel::Standard));
        assert!(!SecurityLevel::Standard.meets(SecurityLevel::Cnsa2));

        assert_eq!(
            SecurityLevel::Standard.strictest(SecurityLevel::Cnsa2),
            SecurityLevel::Cnsa2
        );
        assert_eq!(
            SecurityLevel::Cnsa2.strictest(SecurityLevel::Standard),
            SecurityLevel::Cnsa2
        );
        assert_eq!(
            SecurityLevel::Standard.strictest(SecurityLevel::Standard),
            SecurityLevel::Standard
        );

        assert_eq!(
            SecurityLevel::parse_str(SecurityLevel::Cnsa2.as_str()),
            Some(SecurityLevel::Cnsa2)
        );
        assert_eq!(
            SecurityLevel::parse_str(SecurityLevel::Standard.as_str()),
            Some(SecurityLevel::Standard)
        );
        assert_eq!(SecurityLevel::parse_str("unknown"), None);
    }

    #[test]
    fn level_maps_to_expected_algorithm_ids() {
        assert_eq!(SecurityLevel::Standard.wrap_algorithm().as_u8(), 0x01);
        assert_eq!(SecurityLevel::Standard.signature_algorithm().as_u8(), 0x01);
        assert_eq!(SecurityLevel::Cnsa2.wrap_algorithm().as_u8(), 0x02);
        assert_eq!(SecurityLevel::Cnsa2.signature_algorithm().as_u8(), 0x12);
    }
}
