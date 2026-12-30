// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Numeric PIN generator using unbiased CSPRNG sampling.

use basepass_crypto::secret::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::generator::GeneratorError;
use crate::generator::rng::{OsRng, RandomBytes, uniform_index};

/// Maximum permitted length for a generated numeric PIN.
pub const MAX_PIN_LENGTH: usize = 64;

/// Configuration for numeric PIN generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinConfig {
    /// Number of decimal digits (1..=64, default 6).
    pub length: usize,
}

impl Default for PinConfig {
    fn default() -> Self {
        Self { length: 6 }
    }
}

impl PinConfig {
    /// Validate this PIN configuration.
    pub fn validate(&self) -> Result<(), GeneratorError> {
        if self.length == 0 || self.length > MAX_PIN_LENGTH {
            return Err(GeneratorError::InvalidLength {
                length: self.length,
                min: 1,
                max: MAX_PIN_LENGTH,
            });
        }
        Ok(())
    }

    /// Theoretical Shannon entropy in bits (`length * log2(10)`).
    ///
    /// Returns `0.0` if the configuration is invalid.
    pub fn estimated_entropy_bits(&self) -> f64 {
        if self.validate().is_err() {
            return 0.0;
        }
        (self.length as f64) * 10.0_f64.log2()
    }
}

/// Generate a cryptographically random numeric PIN using the OS CSPRNG.
pub fn generate_pin(config: &PinConfig) -> Result<SecretString, GeneratorError> {
    let mut rng = OsRng;
    generate_pin_with_rng(config, &mut rng)
}

pub(crate) fn generate_pin_with_rng<R: RandomBytes>(
    config: &PinConfig,
    rng: &mut R,
) -> Result<SecretString, GeneratorError> {
    config.validate()?;
    let mut buf = Zeroizing::new(Vec::with_capacity(config.length));

    for _ in 0..config.length {
        let digit = uniform_index(10, rng)?;
        buf.push(b'0' + digit as u8);
    }

    let raw = core::mem::take(&mut *buf);
    match String::from_utf8(raw) {
        Ok(pin) => Ok(SecretString::from(pin)),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(GeneratorError::EntropyUnavailable)
        }
    }
}
