// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cryptographically random username and email-alias generator (`Seam W10-S1` / `G26`).
//!
//! Uses [`crate::generator::rng`] (unbiased OS CSPRNG rejection sampling over `getrandom`)
//! and the bundled EFF Large wordlist (`Wordlist::EffLarge`). Pure Rust, zero network I/O,
//! and `wasm32-unknown-unknown`-clean.

use core::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::generator::GeneratorError;
use crate::generator::passphrase::Wordlist;
use crate::generator::rng::{OsRng, RandomBytes, uniform_index};

/// Maximum number of random words allowed in a plus-alias tag or catch-all local prefix.
pub const MAX_USERNAME_WORDS: usize = 8;

/// Maximum email/domain string length permitted by RFC 5321.
const MAX_EMAIL_LEN: usize = 254;

/// Strategy for generating a unique username or email alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum UsernameStrategy {
    /// Random EFF dictionary word with optional capitalization and 4-digit numeric suffix.
    RandomWord {
        include_number: bool,
        capitalize: bool,
    },
    /// RFC 5322 subaddressed alias (`local+word1-word2@domain`).
    PlusAlias {
        base_email: String,
        tag_words: usize,
    },
    /// Catch-all custom-domain address (`word1-word2@domain`).
    CatchAllDomain { domain: String, prefix_words: usize },
}

/// Configuration for [`generate_username`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsernameConfig {
    pub strategy: UsernameStrategy,
}

impl Default for UsernameConfig {
    fn default() -> Self {
        Self {
            strategy: UsernameStrategy::RandomWord {
                include_number: true,
                capitalize: true,
            },
        }
    }
}

impl UsernameConfig {
    /// Validate this username generation configuration without drawing entropy.
    pub fn validate(&self) -> Result<(), GeneratorError> {
        match &self.strategy {
            UsernameStrategy::RandomWord { .. } => Ok(()),
            UsernameStrategy::PlusAlias {
                base_email,
                tag_words,
            } => {
                validate_word_count(*tag_words)?;
                let _ = split_valid_email(base_email)?;
                Ok(())
            }
            UsernameStrategy::CatchAllDomain {
                domain,
                prefix_words,
            } => {
                validate_word_count(*prefix_words)?;
                let _ = validate_domain(domain)?;
                Ok(())
            }
        }
    }
}

/// Generate a unique username or email alias according to `config` using the OS CSPRNG.
pub fn generate_username(config: &UsernameConfig) -> Result<String, GeneratorError> {
    let mut rng = OsRng;
    generate_username_with_rng(config, &mut rng)
}

pub(crate) fn generate_username_with_rng<R: RandomBytes>(
    config: &UsernameConfig,
    rng: &mut R,
) -> Result<String, GeneratorError> {
    let words = Wordlist::EffLarge.words();
    if words.is_empty() {
        return Err(GeneratorError::EmptyPool);
    }

    match &config.strategy {
        UsernameStrategy::RandomWord {
            include_number,
            capitalize,
        } => {
            let word = words[uniform_index(words.len(), rng)?];
            let mut out = String::with_capacity(word.len() + if *include_number { 4 } else { 0 });
            push_word(&mut out, word, *capitalize);
            if *include_number {
                let suffix = uniform_index(10_000, rng)?;
                write!(&mut out, "{suffix:04}").ok();
            }
            Ok(out)
        }
        UsernameStrategy::PlusAlias {
            base_email,
            tag_words,
        } => {
            validate_word_count(*tag_words)?;
            let (local, domain) = split_valid_email(base_email)?;
            let estimated = local.len() + 1 + tag_words.saturating_mul(10) + 1 + domain.len();
            let mut out = String::with_capacity(estimated);
            out.push_str(local);
            out.push(if local.contains('+') { '-' } else { '+' });
            push_joined_words(&mut out, words, *tag_words, '-', rng)?;
            out.push('@');
            out.push_str(&domain);
            Ok(out)
        }
        UsernameStrategy::CatchAllDomain {
            domain,
            prefix_words,
        } => {
            validate_word_count(*prefix_words)?;
            let normalized_domain = validate_domain(domain)?;
            let estimated = prefix_words.saturating_mul(10) + 1 + normalized_domain.len();
            let mut out = String::with_capacity(estimated);
            push_joined_words(&mut out, words, *prefix_words, '-', rng)?;
            out.push('@');
            out.push_str(&normalized_domain);
            Ok(out)
        }
    }
}

fn validate_word_count(count: usize) -> Result<(), GeneratorError> {
    if count == 0 || count > MAX_USERNAME_WORDS {
        return Err(GeneratorError::InvalidLength {
            length: count,
            min: 1,
            max: MAX_USERNAME_WORDS,
        });
    }
    Ok(())
}

fn split_valid_email(raw: &str) -> Result<(&str, String), GeneratorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_LEN {
        return Err(GeneratorError::InvalidLength {
            length: trimmed.len(),
            min: 3,
            max: MAX_EMAIL_LEN,
        });
    }
    let Some((local, domain_raw)) = trimmed.split_once('@') else {
        return Err(GeneratorError::EmptyPool);
    };
    if local.is_empty()
        || domain_raw.contains('@')
        || local
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(GeneratorError::EmptyPool);
    }
    let domain = validate_domain(domain_raw)?;
    Ok((local, domain))
}

fn validate_domain(raw: &str) -> Result<String, GeneratorError> {
    let trimmed = raw.trim().trim_start_matches('@').trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_LEN {
        return Err(GeneratorError::InvalidLength {
            length: trimmed.len(),
            min: 3,
            max: MAX_EMAIL_LEN,
        });
    }
    if !trimmed.contains('.')
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.contains('@')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(GeneratorError::EmptyPool);
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn push_word(out: &mut String, word: &str, capitalize: bool) {
    if !capitalize {
        out.push_str(word);
        return;
    }
    let mut chars = word.chars();
    if let Some(first) = chars.next() {
        out.push(first.to_ascii_uppercase());
        out.push_str(chars.as_str());
    }
}

fn push_joined_words<R: RandomBytes>(
    out: &mut String,
    words: &[&str],
    count: usize,
    sep: char,
    rng: &mut R,
) -> Result<(), GeneratorError> {
    for idx in 0..count {
        if idx > 0 {
            out.push(sep);
        }
        let word = words[uniform_index(words.len(), rng)?];
        out.push_str(word);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedRng {
        values: Vec<u32>,
        cursor: usize,
    }

    impl FixedRng {
        fn new(values: &[u32]) -> Self {
            Self {
                values: values.to_vec(),
                cursor: 0,
            }
        }
    }

    impl RandomBytes for FixedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), GeneratorError> {
            if self.cursor >= self.values.len() || dest.len() != 4 {
                return Err(GeneratorError::EntropyUnavailable);
            }
            dest.copy_from_slice(&self.values[self.cursor].to_le_bytes());
            self.cursor += 1;
            Ok(())
        }
    }

    #[test]
    fn random_word_supports_capitalization_and_numeric_suffix() {
        let mut rng = FixedRng::new(&[0, 42]);
        let cfg = UsernameConfig {
            strategy: UsernameStrategy::RandomWord {
                include_number: true,
                capitalize: true,
            },
        };
        let username = generate_username_with_rng(&cfg, &mut rng).expect("valid random word");
        assert_eq!(username, "Abacus0042");

        let mut rng_plain = FixedRng::new(&[0]);
        let plain_cfg = UsernameConfig {
            strategy: UsernameStrategy::RandomWord {
                include_number: false,
                capitalize: false,
            },
        };
        let plain =
            generate_username_with_rng(&plain_cfg, &mut rng_plain).expect("valid plain word");
        assert_eq!(plain, "abacus");
    }

    #[test]
    fn plus_alias_formats_rfc5322_subaddress_and_validates_inputs() {
        let mut rng = FixedRng::new(&[0, 7775]);
        let cfg = UsernameConfig {
            strategy: UsernameStrategy::PlusAlias {
                base_email: "  Alice@Example.COM ".to_owned(),
                tag_words: 2,
            },
        };
        let alias = generate_username_with_rng(&cfg, &mut rng).expect("valid plus alias");
        assert_eq!(alias, "Alice+abacus-zoom@example.com");

        let bad_email = UsernameConfig {
            strategy: UsernameStrategy::PlusAlias {
                base_email: "not-an-email".to_owned(),
                tag_words: 1,
            },
        };
        assert!(generate_username(&bad_email).is_err());

        let zero_words = UsernameConfig {
            strategy: UsernameStrategy::PlusAlias {
                base_email: "alice@example.com".to_owned(),
                tag_words: 0,
            },
        };
        assert!(matches!(
            generate_username(&zero_words),
            Err(GeneratorError::InvalidLength { length: 0, .. })
        ));
    }

    #[test]
    fn catch_all_domain_generates_lowercase_domain_and_rejects_invalid_domains() {
        let mut rng = FixedRng::new(&[0, 7775]);
        let cfg = UsernameConfig {
            strategy: UsernameStrategy::CatchAllDomain {
                domain: "@MyDomain.Example.".to_owned(),
                prefix_words: 2,
            },
        };
        let addr = generate_username_with_rng(&cfg, &mut rng).expect("valid catch-all");
        assert_eq!(addr, "abacus-zoom@mydomain.example");

        let invalid = UsernameConfig {
            strategy: UsernameStrategy::CatchAllDomain {
                domain: "localhost".to_owned(),
                prefix_words: 2,
            },
        };
        assert!(generate_username(&invalid).is_err());
    }

    #[test]
    fn username_config_serde_roundtrips_tagged_strategy() {
        let cfg = UsernameConfig::default();
        let json = serde_json::to_string(&cfg).expect("serialize");
        assert!(json.contains("\"strategy\":\"random_word\""));
        let decoded: UsernameConfig = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, cfg);
    }
}
