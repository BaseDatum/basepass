// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Offline password strength estimation built on [`zxcvbn`].
//!
//! Runs completely offline with zero network calls and works identically on
//! native platforms and `wasm32`. Reports deliberately omit matched password
//! token substrings so no secret material ever appears in [`StrengthReport`],
//! feedback strings, logs, or serialized UI view-models.

use core::f64::consts::LOG2_10;

use cipharx_crypto::secret::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zxcvbn::Score as ZxcvbnScore;

/// Discrete 0–4 password strength rating matching `zxcvbn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum StrengthScore {
    /// Too guessable: <= 10^3 guesses.
    VeryWeak = 0,
    /// Very guessable: <= 10^6 guesses.
    Weak = 1,
    /// Somewhat guessable: <= 10^8 guesses.
    Fair = 2,
    /// Safely unguessable: <= 10^10 guesses.
    Strong = 3,
    /// Very unguessable: > 10^10 guesses.
    VeryStrong = 4,
}

impl StrengthScore {
    /// Numeric score in `0..=4`.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Human-readable rating label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::VeryWeak => "Very Weak",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Strong => "Strong",
            Self::VeryStrong => "Very Strong",
        }
    }

    /// Returns `true` when the password should be flagged as weak (`score < 3`).
    pub const fn is_weak(self) -> bool {
        (self as u8) < (Self::Strong as u8)
    }
}

impl From<ZxcvbnScore> for StrengthScore {
    fn from(score: ZxcvbnScore) -> Self {
        match u8::from(score) {
            0 => Self::VeryWeak,
            1 => Self::Weak,
            2 => Self::Fair,
            3 => Self::Strong,
            _ => Self::VeryStrong,
        }
    }
}

/// Human-readable crack-time estimates across four attacker models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrackTimeDisplay {
    /// Online attack against a rate-limited login endpoint (100 guesses/hour).
    pub online_throttling_100_per_hour: String,
    /// Online attack without rate limiting (10 guesses/second).
    pub online_no_throttling_10_per_second: String,
    /// Offline attack against a slow KDF such as Argon2id/bcrypt/scrypt (10^4 guesses/second).
    pub offline_slow_hashing_1e4_per_second: String,
    /// Offline attack against a fast unsalted/salted hash (10^10 guesses/second).
    pub offline_fast_hashing_1e10_per_second: String,
}

/// Actionable feedback strings produced for weak passwords (score <= 2).
///
/// All strings come from `zxcvbn`'s fixed warning and suggestion enums and
/// never echo the evaluated password.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StrengthFeedback {
    /// Short explanation of the primary weakness, if any.
    pub warning: Option<String>,
    /// Ordered suggestions for strengthening the password.
    pub suggestions: Vec<String>,
}

/// Non-secret offline strength assessment of a candidate password.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrengthReport {
    /// Overall strength score (`0..=4`).
    pub score: StrengthScore,
    /// Estimated guesses needed to crack (saturates at `u64::MAX`).
    pub guesses: u64,
    /// Unsaturated base-10 order of magnitude of estimated guesses (`0.0` for empty input).
    pub guesses_log10: f64,
    /// Approximate equivalent entropy in bits (`guesses_log10 * log2(10)`).
    pub entropy_bits: f64,
    /// Human-readable crack-time estimates across four attack scenarios.
    pub crack_times: CrackTimeDisplay,
    /// Verbal feedback populated when `score <= StrengthScore::Fair`.
    pub feedback: StrengthFeedback,
}

/// Estimate the strength of a [`SecretString`] password offline.
///
/// Pass contextual non-secret strings (such as username, email address, site
/// name, or domain) in `user_inputs` so passwords reusing them are penalized.
pub fn estimate_password_strength(password: &SecretString, user_inputs: &[&str]) -> StrengthReport {
    estimate_str_strength(password.expose_secret(), user_inputs)
}

/// Estimate the strength of a password `&str` offline.
///
/// Prefer [`estimate_password_strength`] when holding a [`SecretString`].
pub fn estimate_str_strength(password: &str, user_inputs: &[&str]) -> StrengthReport {
    let entropy = zxcvbn::zxcvbn(password, user_inputs);
    let score = StrengthScore::from(entropy.score());
    let guesses = entropy.guesses();

    let raw_log10 = entropy.guesses_log10();
    let guesses_log10 = if raw_log10.is_finite() && raw_log10 > 0.0 {
        raw_log10
    } else {
        0.0
    };
    let entropy_bits = guesses_log10 * LOG2_10;

    let ct = entropy.crack_times();
    let crack_times = CrackTimeDisplay {
        online_throttling_100_per_hour: ct.online_throttling_100_per_hour().to_string(),
        online_no_throttling_10_per_second: ct.online_no_throttling_10_per_second().to_string(),
        offline_slow_hashing_1e4_per_second: ct.offline_slow_hashing_1e4_per_second().to_string(),
        offline_fast_hashing_1e10_per_second: ct.offline_fast_hashing_1e10_per_second().to_string(),
    };

    let feedback = match entropy.feedback() {
        Some(fb) => StrengthFeedback {
            warning: fb.warning().map(|w| w.to_string()),
            suggestions: fb.suggestions().iter().map(|s| s.to_string()).collect(),
        },
        None => StrengthFeedback::default(),
    };

    StrengthReport {
        score,
        guesses,
        guesses_log10,
        entropy_bits,
        crack_times,
        feedback,
    }
}

#[cfg(all(test, feature = "generator"))]
mod tests {
    use super::*;
    use crate::generator::{
        PassphraseConfig, PasswordConfig, generate_passphrase, generate_password,
    };

    #[test]
    fn empty_password_is_very_weak_and_json_round_trips() {
        let report = estimate_str_strength("", &[]);
        assert_eq!(report.score, StrengthScore::VeryWeak);
        assert_eq!(report.score.as_u8(), 0);
        assert!(report.score.is_weak());
        assert_eq!(report.guesses, 0);
        assert_eq!(report.guesses_log10, 0.0);
        assert_eq!(report.entropy_bits, 0.0);
        assert!(!report.feedback.suggestions.is_empty());

        let json = serde_json::to_string(&report).expect("serializes cleanly");
        let back: StrengthReport = serde_json::from_str(&json).expect("deserializes cleanly");
        assert_eq!(report, back);
    }

    #[test]
    fn common_password_scores_very_weak_with_feedback() {
        let report = estimate_str_strength("password", &[]);
        assert_eq!(report.score, StrengthScore::VeryWeak);
        assert!(report.score.is_weak());
        assert_eq!(
            report.feedback.warning.as_deref(),
            Some("This is a top-10 common password.")
        );
        assert!(!report.feedback.suggestions.is_empty());
    }

    #[test]
    fn user_inputs_penalize_contextual_passwords() {
        let candidate = SecretString::from("cipharx-alice-2026");
        let without_context = estimate_password_strength(&candidate, &[]);
        let with_context =
            estimate_password_strength(&candidate, &["cipharx", "alice@example.com"]);
        assert!(with_context.guesses <= without_context.guesses);
        assert!(with_context.score <= without_context.score);
    }

    #[test]
    fn report_never_leaks_secret_value() {
        let secret = SecretString::from("zx9Q!mKp7#vL2$wR4");
        let report = estimate_password_strength(&secret, &["example.com"]);
        let debug_str = format!("{report:?}");
        let json_str = serde_json::to_string(&report).expect("serializes");
        assert!(!debug_str.contains(secret.expose_secret()));
        assert!(!json_str.contains(secret.expose_secret()));
    }

    #[test]
    fn generated_password_and_passphrase_rate_very_strong() {
        let pw = generate_password(&PasswordConfig::default()).expect("valid password");
        let pw_report = estimate_password_strength(&pw, &[]);
        assert_eq!(pw_report.score, StrengthScore::VeryStrong);
        assert!(!pw_report.score.is_weak());
        assert!(pw_report.feedback.warning.is_none());

        let phrase = generate_passphrase(&PassphraseConfig::default()).expect("valid passphrase");
        let phrase_report = estimate_password_strength(&phrase, &[]);
        assert_eq!(phrase_report.score, StrengthScore::VeryStrong);
        assert!(!phrase_report.score.is_weak());
    }

    #[test]
    fn saturated_long_password_keeps_finite_log10_and_entropy() {
        let report = estimate_str_strength("!QASW@#EDFR$%TGHY^&UJKI*(OL9876", &[]);
        assert_eq!(report.score, StrengthScore::VeryStrong);
        assert_eq!(report.guesses, u64::MAX);
        assert!(report.guesses_log10.is_finite());
        assert!(report.guesses_log10 > 19.0);
        assert!(report.entropy_bits > 64.0);
    }
}
