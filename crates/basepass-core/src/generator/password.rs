// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Random character password generator with per-class minimum guarantees
//! and ambiguity filtering.

use basepass_crypto::secret::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::generator::GeneratorError;
use crate::generator::rng::{OsRng, RandomBytes, shuffle, uniform_index};

/// ASCII uppercase letters (`A`–`Z`).
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// ASCII lowercase letters (`a`–`z`).
pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";

/// ASCII decimal digits (`0`–`9`).
pub const DIGITS: &str = "0123456789";

/// Default ASCII symbol pool (shell/URL-friendly printable punctuation).
pub const DEFAULT_SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.<>?";

/// Visually ambiguous characters excluded when `exclude_ambiguous` is set.
pub const AMBIGUOUS_CHARS: &str = "Il1O0";

/// Maximum permitted length for a generated random password.
pub const MAX_PASSWORD_LENGTH: usize = 1024;

/// Configuration for random character password generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordConfig {
    /// Total password length in characters (1..=1024, default 20).
    pub length: usize,
    /// Include uppercase ASCII letters (`A`–`Z`).
    pub uppercase: bool,
    /// Include lowercase ASCII letters (`a`–`z`).
    pub lowercase: bool,
    /// Include ASCII digits (`0`–`9`).
    pub digits: bool,
    /// Include ASCII symbols (`DEFAULT_SYMBOLS` or `custom_symbols`).
    pub symbols: bool,
    /// Exclude visually ambiguous characters (`I`, `l`, `1`, `O`, `0`).
    pub exclude_ambiguous: bool,
    /// Require at least one character from every enabled character class.
    ///
    /// When `true` (the default), each enabled class has an effective minimum
    /// of `max(1, min_<class>)`. Set to `false` with zero minimums for pure
    /// unconstrained i.i.d. sampling across the combined pool.
    pub require_each_enabled: bool,
    /// Explicit minimum number of uppercase characters (0 = use `require_each_enabled`).
    pub min_uppercase: usize,
    /// Explicit minimum number of lowercase characters (0 = use `require_each_enabled`).
    pub min_lowercase: usize,
    /// Explicit minimum number of digit characters (0 = use `require_each_enabled`).
    pub min_digits: usize,
    /// Explicit minimum number of symbol characters (0 = use `require_each_enabled`).
    pub min_symbols: usize,
    /// Optional custom ASCII symbol set replacing `DEFAULT_SYMBOLS` when `symbols` is enabled.
    pub custom_symbols: Option<String>,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            require_each_enabled: true,
            min_uppercase: 0,
            min_lowercase: 0,
            min_digits: 0,
            min_symbols: 0,
            custom_symbols: None,
        }
    }
}

struct PreparedPools {
    classes: Vec<(Vec<u8>, usize)>,
    combined: Vec<u8>,
}

impl PasswordConfig {
    /// Validate this configuration without generating a password.
    pub fn validate(&self) -> Result<(), GeneratorError> {
        let _ = self.prepare_pools()?;
        Ok(())
    }

    /// Approximate theoretical Shannon entropy in bits (`length * log2(pool_size)`).
    ///
    /// Returns `0.0` if the configuration is invalid. Note that per-class minimum
    /// constraints slightly narrow the exact search space relative to `pool_size^length`;
    /// for typical lengths (`>= 12`) the difference is under 1 bit.
    pub fn estimated_entropy_bits(&self) -> f64 {
        match self.prepare_pools() {
            Ok(pools) if !pools.combined.is_empty() => {
                (self.length as f64) * (pools.combined.len() as f64).log2()
            }
            _ => 0.0,
        }
    }

    fn prepare_pools(&self) -> Result<PreparedPools, GeneratorError> {
        if self.length == 0 || self.length > MAX_PASSWORD_LENGTH {
            return Err(GeneratorError::InvalidLength {
                length: self.length,
                min: 1,
                max: MAX_PASSWORD_LENGTH,
            });
        }

        if !self.uppercase && self.min_uppercase > 0 {
            return Err(GeneratorError::DisabledClassHasMinimum { class: "uppercase" });
        }
        if !self.lowercase && self.min_lowercase > 0 {
            return Err(GeneratorError::DisabledClassHasMinimum { class: "lowercase" });
        }
        if !self.digits && self.min_digits > 0 {
            return Err(GeneratorError::DisabledClassHasMinimum { class: "digits" });
        }
        if !self.symbols && self.min_symbols > 0 {
            return Err(GeneratorError::DisabledClassHasMinimum { class: "symbols" });
        }

        let floor = usize::from(self.require_each_enabled);
        let mut classes: Vec<(Vec<u8>, usize)> = Vec::with_capacity(4);

        if self.uppercase {
            let pool = filter_pool(UPPERCASE.as_bytes(), self.exclude_ambiguous);
            classes.push((pool, self.min_uppercase.max(floor)));
        }
        if self.lowercase {
            let pool = filter_pool(LOWERCASE.as_bytes(), self.exclude_ambiguous);
            classes.push((pool, self.min_lowercase.max(floor)));
        }
        if self.digits {
            let pool = filter_pool(DIGITS.as_bytes(), self.exclude_ambiguous);
            classes.push((pool, self.min_digits.max(floor)));
        }
        if self.symbols {
            let raw_symbols = match self.custom_symbols.as_deref() {
                Some(custom) => {
                    if custom.is_empty()
                        || !custom
                            .bytes()
                            .all(|b| b.is_ascii_graphic() && !b.is_ascii_alphanumeric())
                    {
                        return Err(GeneratorError::InvalidCustomSymbols);
                    }
                    custom.as_bytes()
                }
                None => DEFAULT_SYMBOLS.as_bytes(),
            };
            let pool = filter_pool(raw_symbols, self.exclude_ambiguous);
            if pool.is_empty() {
                return Err(GeneratorError::InvalidCustomSymbols);
            }
            classes.push((pool, self.min_symbols.max(floor)));
        }

        let mut combined = Vec::with_capacity(96);
        let mut total_min: usize = 0;

        for (pool, min_count) in &classes {
            if pool.is_empty() {
                return Err(GeneratorError::EmptyPool);
            }
            total_min = total_min.saturating_add(*min_count);
            for &b in pool {
                if !combined.contains(&b) {
                    combined.push(b);
                }
            }
        }

        if combined.is_empty() {
            return Err(GeneratorError::EmptyPool);
        }

        if total_min > self.length {
            return Err(GeneratorError::LengthShorterThanMinimums {
                length: self.length,
                required: total_min,
            });
        }

        Ok(PreparedPools { classes, combined })
    }
}

fn filter_pool(source: &[u8], exclude_ambiguous: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(source.len());
    for &b in source {
        if exclude_ambiguous && AMBIGUOUS_CHARS.as_bytes().contains(&b) {
            continue;
        }
        if !out.contains(&b) {
            out.push(b);
        }
    }
    out
}

/// Generate a cryptographically random password using the OS CSPRNG.
pub fn generate_password(config: &PasswordConfig) -> Result<SecretString, GeneratorError> {
    let mut rng = OsRng;
    generate_password_with_rng(config, &mut rng)
}

pub(crate) fn generate_password_with_rng<R: RandomBytes>(
    config: &PasswordConfig,
    rng: &mut R,
) -> Result<SecretString, GeneratorError> {
    let pools = config.prepare_pools()?;
    let mut buf = Zeroizing::new(Vec::with_capacity(config.length));

    for (class_pool, required) in &pools.classes {
        for _ in 0..*required {
            let idx = uniform_index(class_pool.len(), rng)?;
            buf.push(class_pool[idx]);
        }
    }

    while buf.len() < config.length {
        let idx = uniform_index(pools.combined.len(), rng)?;
        buf.push(pools.combined[idx]);
    }

    shuffle(&mut buf, rng)?;

    let raw = core::mem::take(&mut *buf);
    match String::from_utf8(raw) {
        Ok(password) => Ok(SecretString::from(password)),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(GeneratorError::InvalidCustomSymbols)
        }
    }
}
