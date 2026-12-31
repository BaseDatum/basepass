// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Vault security health analysis (Watchtower) and opt-in padded HIBP breach checking.
//!
//! ## Offline Engine (Always Available, `wasm32`-Clean)
//! [`WatchtowerEngine::audit_offline`] evaluates all six offline hygiene checks with zero
//! network calls, zero filesystem I/O, and zero system-clock reads:
//! 1. **Weak passwords** via `arxiph-core`'s `zxcvbn` estimator with contextual `user_inputs`.
//! 2. **Reused passwords** grouped by an ephemeral per-audit keyed BLAKE3 digest.
//! 3. **Aged credentials** past the configured rotation threshold.
//! 4. **Insecure `http://` login URIs** (excluding loopback development origins).
//! 5. **Expiring and expired payment cards** using proleptic Gregorian end-of-month boundaries.
//! 6. **Missing 2FA** on logins whose domains appear in the bundled static 2FA directory.
//!
//! ## Opt-In HIBP Range API (`feature = "hibp"`, enabled by default)
//! [`hibp::HibpClient`] queries Have I Been Pwned strictly via 5-character uppercase SHA-1
//! k-anonymity prefixes over post-quantum `rustls` TLS (`X25519MLKEM768`), setting
//! `Add-Padding: true` and ignoring `:0` dummy padding entries. The `sha1` crate is strictly
//! confined to [`hibp`] and is never used for any vault cryptography.

#![forbid(unsafe_code)]

pub mod directory;
pub mod error;
#[cfg(feature = "hibp")]
pub mod hibp;
pub mod offline;

pub use directory::{TwoFactorDirectory, TwoFactorEntry};
pub use error::WatchtowerError;
#[cfg(feature = "hibp")]
pub use hibp::{
    HIBP_ADD_PADDING_HEADER, HIBP_DEFAULT_BASE_URL, HIBP_USER_AGENT, HibpCheckResult, HibpClient,
    HibpConfig, HibpTlsObservation,
};
pub use offline::{
    ClassicalUpstreamTlsInfo, HardwareUnlockKeyInfo, IssueSeverity, PENDING_PRIVATE_BASE_LABEL,
    PrivateBasePqCapabilities, QUANTUM_EXPOSURE_CLASSICAL_BADGE, QUANTUM_EXPOSURE_EMPTY_STATE,
    QUANTUM_EXPOSURE_SECTION_TITLE, QUANTUM_EXPOSURE_TOOLTIP, QuantumExposureEntry,
    QuantumExposureKind, QuantumExposureReport, WatchtowerConfig, WatchtowerEngine,
    WatchtowerFinding, WatchtowerIssueKind, WatchtowerReport, WatchtowerSummary,
    audit_quantum_exposure, audit_quantum_exposure_with_capabilities,
    audit_quantum_exposure_with_upstream_tls, check_passkey_adoption, collect_passkey_domains,
    private_base_platform_exceptions, private_base_platform_exceptions_for,
};
