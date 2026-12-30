// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! EFF Diceware passphrase generator with unbiased OS CSPRNG sampling.

use basepass_crypto::secret::SecretString;
use diceware_wordlists::{EFF_LONG_WORDLIST, EFF_SHORT_WORDLIST_1, EFF_SHORT_WORDLIST_2_0};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::generator::GeneratorError;
use crate::generator::rng::{OsRng, RandomBytes, uniform_index};

/// Maximum permitted word count for a generated passphrase.
pub const MAX_WORD_COUNT: usize = 64;

/// Maximum permitted byte length for a passphrase word separator.
pub const MAX_SEPARATOR_LEN: usize = 16;

/// Official EFF wordlist used for Diceware passphrase generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Wordlist {
    /// EFF Large Wordlist (7,776 words, ~12.925 bits/word).
    #[default]
    EffLarge,
    /// EFF Short Wordlist #1 (1,296 short words, ~10.340 bits/word).
    EffShort,
    /// EFF Short Wordlist #2 with unique 3-character prefixes (1,296 words, ~10.340 bits/word).
    EffShortAutocomplete,
}

impl Wordlist {
    /// Underlying static word slice.
    pub fn words(self) -> &'static [&'static str] {
        match self {
            Self::EffLarge => &EFF_LONG_WORDLIST,
            Self::EffShort => &EFF_SHORT_WORDLIST_1,
            Self::EffShortAutocomplete => &EFF_SHORT_WORDLIST_2_0,
        }
    }

    /// Number of words in this wordlist.
    pub fn len(self) -> usize {
        self.words().len()
    }

    /// Returns `true` if the wordlist is empty (always `false` for built-in EFF lists).
    pub fn is_empty(self) -> bool {
        self.words().is_empty()
    }

    /// Theoretical Shannon entropy per word in bits (`log2(len)`).
    pub fn bits_per_word(self) -> f64 {
        (self.len() as f64).log2()
    }
}

/// Casing transformation applied to each word in a generated passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordCasing {
    /// Keep words lowercase (`"abacus-beaker-..."`).
    #[default]
    Lowercase,
    /// Capitalize the first ASCII letter of each word (`"Abacus-Beaker-..."`).
    TitleCase,
    /// Uppercase every word (`"ABACUS-BEAKER-..."`).
    Uppercase,
}

/// Configuration for EFF Diceware passphrase generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseConfig {
    /// Number of words in the passphrase (1..=64, default 6).
    pub word_count: usize,
    /// Wordlist to draw from (default `Wordlist::EffLarge`).
    pub wordlist: Wordlist,
    /// Separator inserted between words (default `"-"`, max 16 bytes).
    pub separator: String,
    /// Word casing style (default `WordCasing::Lowercase`).
    pub casing: WordCasing,
    /// If `true`, append a uniform random digit (`0`–`9`) to one randomly chosen word.
    pub include_number: bool,
}

impl Default for PassphraseConfig {
    fn default() -> Self {
        Self {
            word_count: 6,
            wordlist: Wordlist::EffLarge,
            separator: "-".to_owned(),
            casing: WordCasing::Lowercase,
            include_number: false,
        }
    }
}

impl PassphraseConfig {
    /// Validate this passphrase configuration.
    pub fn validate(&self) -> Result<(), GeneratorError> {
        if self.word_count == 0 || self.word_count > MAX_WORD_COUNT {
            return Err(GeneratorError::InvalidLength {
                length: self.word_count,
                min: 1,
                max: MAX_WORD_COUNT,
            });
        }
        if self.separator.len() > MAX_SEPARATOR_LEN {
            return Err(GeneratorError::SeparatorTooLong {
                len: self.separator.len(),
                max: MAX_SEPARATOR_LEN,
            });
        }
        if self.wordlist.is_empty() {
            return Err(GeneratorError::EmptyPool);
        }
        Ok(())
    }

    /// Theoretical Shannon entropy of the passphrase in bits.
    ///
    /// Returns `0.0` if the configuration is invalid.
    pub fn estimated_entropy_bits(&self) -> f64 {
        if self.validate().is_err() {
            return 0.0;
        }
        let base = (self.word_count as f64) * self.wordlist.bits_per_word();
        if self.include_number {
            base + (10.0_f64 * (self.word_count as f64)).log2()
        } else {
            base
        }
    }
}

/// Generate a cryptographically random EFF Diceware passphrase using the OS CSPRNG.
pub fn generate_passphrase(config: &PassphraseConfig) -> Result<SecretString, GeneratorError> {
    let mut rng = OsRng;
    generate_passphrase_with_rng(config, &mut rng)
}

pub(crate) fn generate_passphrase_with_rng<R: RandomBytes>(
    config: &PassphraseConfig,
    rng: &mut R,
) -> Result<SecretString, GeneratorError> {
    config.validate()?;
    let words = config.wordlist.words();

    let number_target = if config.include_number {
        let pos = uniform_index(config.word_count, rng)?;
        let digit = uniform_index(10, rng)?;
        Some((pos, (b'0' + digit as u8) as char))
    } else {
        None
    };

    // Pre-allocate conservatively (max EFF word length is 9 chars) to avoid heap copies.
    let estimated_cap = config
        .word_count
        .saturating_mul(10 + config.separator.len())
        .saturating_add(1);
    let mut out = Zeroizing::new(String::with_capacity(estimated_cap));

    for i in 0..config.word_count {
        if i > 0 {
            out.push_str(&config.separator);
        }
        let idx = uniform_index(words.len(), rng)?;
        let word = words[idx];
        push_cased_word(&mut out, word, config.casing);
        if let Some((pos, digit_char)) = number_target
            && i == pos
        {
            out.push(digit_char);
        }
    }

    Ok(SecretString::from(core::mem::take(&mut *out)))
}

fn push_cased_word(out: &mut String, word: &str, casing: WordCasing) {
    match casing {
        WordCasing::Lowercase => out.push_str(word),
        WordCasing::Uppercase => {
            for ch in word.chars() {
                out.push(ch.to_ascii_uppercase());
            }
        }
        WordCasing::TitleCase => {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                out.push_str(chars.as_str());
            }
        }
    }
}
