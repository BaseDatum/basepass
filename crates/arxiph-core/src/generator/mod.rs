// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cryptographically secure password, passphrase, and PIN generation.
//!
//! All randomness comes from the OS CSPRNG via `getrandom` (`wasm_js` on
//! `wasm32`) using modulo-bias-free rejection sampling and unbiased
//! Fisher-Yates shuffling. Generated values are returned in zeroizing
//! [`SecretString`] wrappers with redacted `Debug`.

#[cfg(feature = "passphrase")]
pub mod passphrase;
pub mod password;
pub mod pin;
mod rng;
#[cfg(feature = "passphrase")]
pub mod username;

use core::fmt;

use arxiph_crypto::secret::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "passphrase")]
pub use passphrase::{
    MAX_SEPARATOR_LEN, MAX_WORD_COUNT, PassphraseConfig, WordCasing, Wordlist, generate_passphrase,
};
pub use password::{
    AMBIGUOUS_CHARS, DEFAULT_SYMBOLS, DIGITS, LOWERCASE, MAX_PASSWORD_LENGTH, PasswordConfig,
    UPPERCASE, generate_password,
};
pub use pin::{MAX_PIN_LENGTH, PinConfig, generate_pin};
#[cfg(feature = "passphrase")]
pub use username::{MAX_USERNAME_WORDS, UsernameConfig, UsernameStrategy, generate_username};

/// Errors produced by password, passphrase, or PIN generation.
///
/// Error messages never contain generated secrets or sensitive input.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum GeneratorError {
    /// Requested length or word count is outside the permitted range.
    #[error("length {length} is outside allowed range {min}..={max}")]
    InvalidLength {
        length: usize,
        min: usize,
        max: usize,
    },
    /// No character classes or words were available in the sampling pool.
    #[error("character or word pool cannot be empty")]
    EmptyPool,
    /// Pool size exceeded 32-bit uniform sampling limits.
    #[error("sampling pool size {size} exceeds supported bound")]
    PoolTooLarge { size: usize },
    /// A disabled character class was configured with a non-zero minimum count.
    #[error("character class '{class}' is disabled but has a non-zero minimum count")]
    DisabledClassHasMinimum { class: &'static str },
    /// Sum of required per-class minimums exceeds the requested total length.
    #[error("password length {length} is shorter than required minimum character count {required}")]
    LengthShorterThanMinimums { length: usize, required: usize },
    /// Custom symbol set was empty or contained non-symbol / non-ASCII characters.
    #[error("custom symbol set must be non-empty ASCII printable punctuation")]
    InvalidCustomSymbols,
    /// Passphrase separator exceeded the maximum allowed byte length.
    #[error("passphrase separator length {len} exceeds maximum {max} bytes")]
    SeparatorTooLong { len: usize, max: usize },
    /// The underlying OS CSPRNG failed to supply entropy.
    #[error("OS CSPRNG entropy source is unavailable")]
    EntropyUnavailable,
}

/// Unified generator configuration covering all supported secret kinds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GeneratorConfig {
    /// Random character password.
    Password(PasswordConfig),
    /// EFF Diceware passphrase.
    #[cfg(feature = "passphrase")]
    Passphrase(PassphraseConfig),
    /// Numeric PIN.
    Pin(PinConfig),
}

impl GeneratorConfig {
    /// Validate the configuration without generating a secret.
    pub fn validate(&self) -> Result<(), GeneratorError> {
        match self {
            Self::Password(cfg) => cfg.validate(),
            #[cfg(feature = "passphrase")]
            Self::Passphrase(cfg) => cfg.validate(),
            Self::Pin(cfg) => cfg.validate(),
        }
    }

    /// Theoretical Shannon entropy in bits for this configuration.
    pub fn estimated_entropy_bits(&self) -> f64 {
        match self {
            Self::Password(cfg) => cfg.estimated_entropy_bits(),
            #[cfg(feature = "passphrase")]
            Self::Passphrase(cfg) => cfg.estimated_entropy_bits(),
            Self::Pin(cfg) => cfg.estimated_entropy_bits(),
        }
    }
}

/// A generated secret together with its theoretical entropy estimate in bits.
#[derive(Clone)]
pub struct GeneratedSecret {
    /// Generated secret value (zeroized on drop, redacted in `Debug`).
    pub value: SecretString,
    /// Theoretical Shannon entropy of the generator configuration in bits.
    pub entropy_bits: f64,
}

impl fmt::Debug for GeneratedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedSecret")
            .field("value", &arxiph_crypto::secret::REDACTED)
            .field("entropy_bits", &self.entropy_bits)
            .finish()
    }
}

/// Generate a secret according to a unified [`GeneratorConfig`].
pub fn generate(config: &GeneratorConfig) -> Result<GeneratedSecret, GeneratorError> {
    let entropy_bits = config.estimated_entropy_bits();
    let value = match config {
        GeneratorConfig::Password(cfg) => generate_password(cfg)?,
        #[cfg(feature = "passphrase")]
        GeneratorConfig::Passphrase(cfg) => generate_passphrase(cfg)?,
        GeneratorConfig::Pin(cfg) => generate_pin(cfg)?,
    };
    Ok(GeneratedSecret {
        value,
        entropy_bits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arxiph_crypto::secret::ExposeSecret;
    use std::collections::HashSet;

    #[test]
    fn default_password_meets_all_class_constraints() {
        let cfg = PasswordConfig::default();
        assert!(cfg.estimated_entropy_bits() > 120.0);

        for _ in 0..200 {
            let pw = generate_password(&cfg).expect("default config is valid");
            let s = pw.expose_secret();
            assert_eq!(s.len(), 20);
            assert!(s.bytes().any(|b| UPPERCASE.as_bytes().contains(&b)));
            assert!(s.bytes().any(|b| LOWERCASE.as_bytes().contains(&b)));
            assert!(s.bytes().any(|b| DIGITS.as_bytes().contains(&b)));
            assert!(s.bytes().any(|b| DEFAULT_SYMBOLS.as_bytes().contains(&b)));
        }
    }

    #[test]
    fn password_respects_explicit_minimum_counts() {
        let cfg = PasswordConfig {
            length: 16,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
            require_each_enabled: true,
            min_uppercase: 3,
            min_lowercase: 4,
            min_digits: 5,
            min_symbols: 2,
            custom_symbols: None,
        };

        for _ in 0..200 {
            let pw = generate_password(&cfg).expect("valid config");
            let s = pw.expose_secret();
            assert_eq!(s.len(), 16);
            assert!(s.bytes().all(|b| !AMBIGUOUS_CHARS.as_bytes().contains(&b)));
            assert!(s.bytes().filter(|b| b.is_ascii_uppercase()).count() >= 3);
            assert!(s.bytes().filter(|b| b.is_ascii_lowercase()).count() >= 4);
            assert!(s.bytes().filter(|b| b.is_ascii_digit()).count() >= 5);
            assert!(
                s.bytes()
                    .filter(|b| DEFAULT_SYMBOLS.as_bytes().contains(b))
                    .count()
                    >= 2
            );
        }
    }

    #[test]
    fn password_rejects_invalid_configurations() {
        // Length 0
        assert!(matches!(
            generate_password(&PasswordConfig {
                length: 0,
                ..Default::default()
            }),
            Err(GeneratorError::InvalidLength { .. })
        ));

        // Length > MAX_PASSWORD_LENGTH
        assert!(matches!(
            generate_password(&PasswordConfig {
                length: MAX_PASSWORD_LENGTH + 1,
                ..Default::default()
            }),
            Err(GeneratorError::InvalidLength { .. })
        ));

        // All classes disabled
        assert_eq!(
            generate_password(&PasswordConfig {
                uppercase: false,
                lowercase: false,
                digits: false,
                symbols: false,
                ..Default::default()
            })
            .unwrap_err(),
            GeneratorError::EmptyPool
        );

        // Minimum set on disabled class
        assert_eq!(
            generate_password(&PasswordConfig {
                symbols: false,
                min_symbols: 1,
                ..Default::default()
            })
            .unwrap_err(),
            GeneratorError::DisabledClassHasMinimum { class: "symbols" }
        );

        // Length shorter than sum of required minimums
        assert_eq!(
            generate_password(&PasswordConfig {
                length: 3,
                ..Default::default()
            })
            .unwrap_err(),
            GeneratorError::LengthShorterThanMinimums {
                length: 3,
                required: 4,
            }
        );

        // Invalid custom symbols (alphanumeric or whitespace)
        assert_eq!(
            generate_password(&PasswordConfig {
                custom_symbols: Some("abc".to_owned()),
                ..Default::default()
            })
            .unwrap_err(),
            GeneratorError::InvalidCustomSymbols
        );
    }

    #[test]
    fn password_supports_custom_symbols_and_disabling_classes() {
        let cfg = PasswordConfig {
            length: 24,
            uppercase: false,
            lowercase: true,
            digits: false,
            symbols: true,
            exclude_ambiguous: false,
            require_each_enabled: true,
            min_uppercase: 0,
            min_lowercase: 0,
            min_digits: 0,
            min_symbols: 4,
            custom_symbols: Some("!@#".to_owned()),
        };

        let pw = generate_password(&cfg).expect("valid config");
        let s = pw.expose_secret();
        assert_eq!(s.len(), 24);
        assert!(
            s.bytes()
                .all(|b| b.is_ascii_lowercase() || b"!@#".contains(&b))
        );
        assert!(s.bytes().filter(|b| b"!@#".contains(b)).count() >= 4);
    }

    #[test]
    fn password_character_distribution_is_unbiased() {
        // Sample 26,000 lowercase characters (expected 1,000 per letter).
        // Chi-squared with df = 25: 99.999% critical value is ~62.0.
        let cfg = PasswordConfig {
            length: 260,
            uppercase: false,
            lowercase: true,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
            require_each_enabled: false,
            min_uppercase: 0,
            min_lowercase: 0,
            min_digits: 0,
            min_symbols: 0,
            custom_symbols: None,
        };

        let mut counts = [0_usize; 26];
        for _ in 0..100 {
            let pw = generate_password(&cfg).expect("valid config");
            for b in pw.expose_secret().bytes() {
                assert!(b.is_ascii_lowercase());
                counts[(b - b'a') as usize] += 1;
            }
        }

        let expected = 1000.0_f64;
        let chi_sq: f64 = counts
            .iter()
            .map(|&c| {
                let diff = (c as f64) - expected;
                (diff * diff) / expected
            })
            .sum();
        assert!(
            chi_sq < 75.0,
            "character distribution failed chi-squared uniformity check: chi_sq={chi_sq:.2}"
        );
    }

    #[test]
    fn password_positional_distribution_is_unbiased_with_minimums() {
        // 1 required digit + 9 lowercase letters -> digit should appear roughly uniformly across all 10 slots.
        let cfg = PasswordConfig {
            length: 10,
            uppercase: false,
            lowercase: true,
            digits: true,
            symbols: false,
            exclude_ambiguous: false,
            require_each_enabled: false,
            min_uppercase: 0,
            min_lowercase: 9,
            min_digits: 1,
            min_symbols: 0,
            custom_symbols: None,
        };

        let mut digit_positions = [0_usize; 10];
        let trials = 5_000;
        for _ in 0..trials {
            let pw = generate_password(&cfg).expect("valid config");
            let pos = pw
                .expose_secret()
                .bytes()
                .position(|b| b.is_ascii_digit())
                .expect("at least one digit");
            digit_positions[pos] += 1;
        }

        let expected = (trials as f64) / 10.0;
        let chi_sq: f64 = digit_positions
            .iter()
            .map(|&c| {
                let diff = (c as f64) - expected;
                (diff * diff) / expected
            })
            .sum();
        assert!(
            chi_sq < 45.0,
            "Fisher-Yates shuffle positional check failed: chi_sq={chi_sq:.2}, counts={digit_positions:?}"
        );
    }

    #[cfg(feature = "passphrase")]
    #[test]
    fn eff_wordlists_have_expected_sizes_and_entries() {
        assert_eq!(Wordlist::EffLarge.len(), 7776);
        assert_eq!(Wordlist::EffLarge.words()[0], "abacus");
        assert_eq!(Wordlist::EffLarge.words()[7775], "zoom");

        assert_eq!(Wordlist::EffShort.len(), 1296);
        assert_eq!(Wordlist::EffShort.words()[0], "acid");
        assert_eq!(Wordlist::EffShort.words()[1295], "zoom");

        assert_eq!(Wordlist::EffShortAutocomplete.len(), 1296);
        assert_eq!(Wordlist::EffShortAutocomplete.words()[0], "aardvark");
        assert_eq!(Wordlist::EffShortAutocomplete.words()[1295], "zucchini");
    }

    #[cfg(feature = "passphrase")]
    #[test]
    fn passphrase_generation_casing_separator_and_number() {
        let large_set: HashSet<&str> = Wordlist::EffLarge.words().iter().copied().collect();

        // Default separator ("-") smoke check.
        let default_cfg = PassphraseConfig::default();
        assert!((default_cfg.estimated_entropy_bits() - 6.0 * 7776.0_f64.log2()).abs() < 1e-9);
        let default_phrase = generate_passphrase(&default_cfg).expect("default passphrase config");
        assert!(default_phrase.expose_secret().contains('-'));

        // Use "|" as separator when splitting into words since EFF Large includes
        // hyphenated words (e.g. "yo-yo", "t-shirt").
        let cfg = PassphraseConfig {
            word_count: 6,
            wordlist: Wordlist::EffLarge,
            separator: "|".to_owned(),
            casing: WordCasing::Lowercase,
            include_number: false,
        };
        let phrase = generate_passphrase(&cfg).expect("valid passphrase config");
        let parts: Vec<&str> = phrase.expose_secret().split('|').collect();
        assert_eq!(parts.len(), 6);
        for w in &parts {
            assert!(large_set.contains(w), "unexpected word: {w}");
        }

        // TitleCase + include_number + custom separator
        let cfg_num = PassphraseConfig {
            word_count: 5,
            wordlist: Wordlist::EffLarge,
            separator: ".".to_owned(),
            casing: WordCasing::TitleCase,
            include_number: true,
        };
        let phrase_num = generate_passphrase(&cfg_num).expect("valid passphrase config");
        let parts: Vec<&str> = phrase_num.expose_secret().split('.').collect();
        assert_eq!(parts.len(), 5);
        let mut digit_words = 0;
        for w in &parts {
            assert!(
                w.chars().next().is_some_and(|c| c.is_ascii_uppercase()),
                "expected TitleCase: {w}"
            );
            if w.bytes().last().is_some_and(|b| b.is_ascii_digit()) {
                digit_words += 1;
                let base = w[..w.len() - 1].to_ascii_lowercase();
                assert!(large_set.contains(base.as_str()));
            } else {
                let base = w.to_ascii_lowercase();
                assert!(large_set.contains(base.as_str()));
            }
        }
        assert_eq!(digit_words, 1);

        // Uppercase
        let cfg_upper = PassphraseConfig {
            word_count: 4,
            wordlist: Wordlist::EffShort,
            separator: " ".to_owned(),
            casing: WordCasing::Uppercase,
            include_number: false,
        };
        let phrase_upper = generate_passphrase(&cfg_upper).expect("valid config");
        assert!(
            phrase_upper
                .expose_secret()
                .chars()
                .all(|c| c == ' ' || c == '-' || c.is_ascii_uppercase())
        );
    }

    #[cfg(feature = "passphrase")]
    #[test]
    fn passphrase_wordlist_distribution_is_unbiased() {
        // Bucket EFF Large words into 16 equal bins of 486 words each (16 * 486 = 7776).
        // Draw 16,000 words (expected 1,000 per bin); df = 15, critical value @ 99.999% is ~47.
        let index_map: std::collections::HashMap<&str, usize> = Wordlist::EffLarge
            .words()
            .iter()
            .enumerate()
            .map(|(i, &w)| (w, i))
            .collect();

        let cfg = PassphraseConfig {
            word_count: 40,
            wordlist: Wordlist::EffLarge,
            separator: "|".to_owned(),
            casing: WordCasing::Lowercase,
            include_number: false,
        };

        let mut bins = [0_usize; 16];
        for _ in 0..400 {
            let phrase = generate_passphrase(&cfg).expect("valid config");
            for word in phrase.expose_secret().split('|') {
                let idx = *index_map.get(word).expect("word must be in EFF Large");
                bins[idx / 486] += 1;
            }
        }

        let expected = 1000.0_f64;
        let chi_sq: f64 = bins
            .iter()
            .map(|&c| {
                let diff = (c as f64) - expected;
                (diff * diff) / expected
            })
            .sum();
        assert!(
            chi_sq < 60.0,
            "EFF Large wordlist distribution failed chi-squared check: chi_sq={chi_sq:.2}"
        );
    }

    #[test]
    fn pin_generation_and_distribution() {
        assert!(matches!(
            generate_pin(&PinConfig { length: 0 }),
            Err(GeneratorError::InvalidLength { .. })
        ));
        assert!(matches!(
            generate_pin(&PinConfig {
                length: MAX_PIN_LENGTH + 1
            }),
            Err(GeneratorError::InvalidLength { .. })
        ));

        let cfg = PinConfig { length: 50 };
        let mut counts = [0_usize; 10];
        for _ in 0..200 {
            let pin = generate_pin(&cfg).expect("valid PIN config");
            let s = pin.expose_secret();
            assert_eq!(s.len(), 50);
            for b in s.bytes() {
                assert!(b.is_ascii_digit());
                counts[(b - b'0') as usize] += 1;
            }
        }

        let expected = 1000.0_f64;
        let chi_sq: f64 = counts
            .iter()
            .map(|&c| {
                let diff = (c as f64) - expected;
                (diff * diff) / expected
            })
            .sum();
        assert!(
            chi_sq < 45.0,
            "PIN digit distribution failed chi-squared check: chi_sq={chi_sq:.2}"
        );
    }

    #[test]
    fn generated_secret_debug_is_redacted() {
        let secret =
            generate(&GeneratorConfig::Password(PasswordConfig::default())).expect("generates");
        let debug = format!("{secret:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(secret.value.expose_secret()));
    }
}
