// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `arx generate <password|passphrase|pin|username>` command powered by `arxiph-core::generator`.
//!
//! Supports full length, charset, ambiguity, EFF Diceware wordlist, casing, separator, numeric
//! PIN, and username alias generation (`RandomWord`, `PlusAlias`, `CatchAllDomain`), with optional
//! concealed clipboard copy (`--copy`) and JSON metadata output (`--json`).

use std::time::Duration;

use arxiph_core::generator::username::{UsernameConfig, UsernameStrategy, generate_username};
use arxiph_core::generator::{
    GeneratorConfig, PassphraseConfig, PasswordConfig, PinConfig, WordCasing, Wordlist,
    generate as generate_secret,
};
use arxiph_crypto::secret::{ExposeSecret, secret_string};
use clap::{Args, Subcommand, ValueEnum};

use crate::clipboard::{DEFAULT_CLIPBOARD_CLEAR_SECS, copy_secret_with_auto_clear};
use crate::exit::{CliError, CommandOutput};

/// Top-level arguments for `arx generate [password|passphrase|pin|username]`.
#[derive(Debug, Args)]
pub struct GenerateArgs {
    #[command(subcommand)]
    pub command: Option<GenerateCommand>,
}

/// CLI selector for EFF Diceware wordlists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliWordlist {
    #[default]
    #[value(name = "eff-large")]
    EffLarge,
    #[value(name = "eff-short")]
    EffShort,
    #[value(name = "eff-short-autocomplete")]
    EffShortAutocomplete,
}

impl From<CliWordlist> for Wordlist {
    fn from(value: CliWordlist) -> Self {
        match value {
            CliWordlist::EffLarge => Self::EffLarge,
            CliWordlist::EffShort => Self::EffShort,
            CliWordlist::EffShortAutocomplete => Self::EffShortAutocomplete,
        }
    }
}

/// CLI selector for Diceware passphrase word casing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliWordCasing {
    #[default]
    #[value(name = "lowercase")]
    Lowercase,
    #[value(name = "title")]
    TitleCase,
    #[value(name = "uppercase")]
    Uppercase,
}

impl From<CliWordCasing> for WordCasing {
    fn from(value: CliWordCasing) -> Self {
        match value {
            CliWordCasing::Lowercase => Self::Lowercase,
            CliWordCasing::TitleCase => Self::TitleCase,
            CliWordCasing::Uppercase => Self::Uppercase,
        }
    }
}

/// CLI selector for username generation strategy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CliUsernameStrategy {
    #[default]
    #[value(name = "random-word")]
    RandomWord,
    #[value(name = "plus-alias")]
    PlusAlias,
    #[value(name = "catch-all")]
    CatchAll,
}

/// Supported `arx generate` subcommands.
#[derive(Debug, Subcommand)]
pub enum GenerateCommand {
    /// Generate a cryptographically random character password.
    Password {
        /// Total password length in characters (1..=1024, default: 20).
        #[arg(long, short = 'l', default_value_t = 20)]
        length: usize,
        /// Exclude uppercase ASCII letters (`A-Z`).
        #[arg(long)]
        no_uppercase: bool,
        /// Exclude lowercase ASCII letters (`a-z`).
        #[arg(long)]
        no_lowercase: bool,
        /// Exclude decimal digits (`0-9`).
        #[arg(long)]
        no_digits: bool,
        /// Exclude punctuation symbols.
        #[arg(long)]
        no_symbols: bool,
        /// Exclude visually ambiguous characters (`I`, `l`, `1`, `O`, `0`).
        #[arg(long)]
        exclude_ambiguous: bool,
        /// Do not require at least one character from each enabled character class.
        #[arg(long)]
        no_require_each: bool,
        /// Explicit minimum uppercase count.
        #[arg(long, default_value_t = 0)]
        min_uppercase: usize,
        /// Explicit minimum lowercase count.
        #[arg(long, default_value_t = 0)]
        min_lowercase: usize,
        /// Explicit minimum digit count.
        #[arg(long, default_value_t = 0)]
        min_digits: usize,
        /// Explicit minimum symbol count.
        #[arg(long, default_value_t = 0)]
        min_symbols: usize,
        /// Custom ASCII punctuation symbol set replacing the default pool.
        #[arg(long)]
        custom_symbols: Option<String>,
        /// Copy generated password to concealed OS clipboard with auto-clear.
        #[arg(long)]
        copy: bool,
        /// Seconds before auto-clearing the clipboard when `--copy` is set (0 disables).
        #[arg(long, default_value_t = DEFAULT_CLIPBOARD_CLEAR_SECS)]
        clear_after: u64,
        /// Emit structured JSON output including entropy estimate.
        #[arg(long)]
        json: bool,
    },
    /// Generate a cryptographically random EFF Diceware passphrase.
    Passphrase {
        /// Number of Diceware words (1..=64, default: 6).
        #[arg(long, short = 'w', default_value_t = 6)]
        words: usize,
        /// EFF wordlist (`eff-large`, `eff-short`, `eff-short-autocomplete`).
        #[arg(long, value_enum, default_value_t = CliWordlist::EffLarge)]
        wordlist: CliWordlist,
        /// Word separator string (default: `-`).
        #[arg(long, short = 's', default_value = "-")]
        separator: String,
        /// Word casing style (`lowercase`, `title`, `uppercase`).
        #[arg(long, value_enum, default_value_t = CliWordCasing::Lowercase)]
        casing: CliWordCasing,
        /// Append a random decimal digit (`0-9`) to one randomly chosen word.
        #[arg(long)]
        include_number: bool,
        /// Copy generated passphrase to concealed OS clipboard with auto-clear.
        #[arg(long)]
        copy: bool,
        /// Seconds before auto-clearing the clipboard when `--copy` is set (0 disables).
        #[arg(long, default_value_t = DEFAULT_CLIPBOARD_CLEAR_SECS)]
        clear_after: u64,
        /// Emit structured JSON output including entropy estimate.
        #[arg(long)]
        json: bool,
    },
    /// Generate a cryptographically random numeric PIN.
    Pin {
        /// Number of decimal digits (1..=64, default: 6).
        #[arg(long, short = 'l', default_value_t = 6)]
        length: usize,
        /// Copy generated PIN to concealed OS clipboard with auto-clear.
        #[arg(long)]
        copy: bool,
        /// Seconds before auto-clearing the clipboard when `--copy` is set (0 disables).
        #[arg(long, default_value_t = DEFAULT_CLIPBOARD_CLEAR_SECS)]
        clear_after: u64,
        /// Emit structured JSON output including entropy estimate.
        #[arg(long)]
        json: bool,
    },
    /// Generate a privacy-preserving username or email alias (`random-word`, `plus-alias`, `catch-all`).
    Username {
        /// Generation strategy (`random-word`, `plus-alias`, `catch-all`).
        #[arg(long, value_enum, default_value_t = CliUsernameStrategy::RandomWord)]
        strategy: CliUsernameStrategy,
        /// Base email address required for `--strategy plus-alias` (e.g. `alice@example.com`).
        #[arg(long)]
        email: Option<String>,
        /// Custom domain required for `--strategy catch-all` (e.g. `example.com`).
        #[arg(long)]
        domain: Option<String>,
        /// Word count for `plus-alias` / `catch-all` tags (default: 2).
        #[arg(long, default_value_t = 2)]
        words: usize,
        /// Append random digits when using `random-word`.
        #[arg(long)]
        include_number: bool,
        /// Capitalize the generated word when using `random-word`.
        #[arg(long)]
        capitalize: bool,
        /// Copy generated username to concealed OS clipboard with auto-clear.
        #[arg(long)]
        copy: bool,
        /// Seconds before auto-clearing the clipboard when `--copy` is set (0 disables).
        #[arg(long, default_value_t = DEFAULT_CLIPBOARD_CLEAR_SECS)]
        clear_after: u64,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Execute `arx generate`.
pub fn run_generate(args: GenerateArgs) -> Result<CommandOutput, CliError> {
    let command = args.command.unwrap_or(GenerateCommand::Password {
        length: 20,
        no_uppercase: false,
        no_lowercase: false,
        no_digits: false,
        no_symbols: false,
        exclude_ambiguous: false,
        no_require_each: false,
        min_uppercase: 0,
        min_lowercase: 0,
        min_digits: 0,
        min_symbols: 0,
        custom_symbols: None,
        copy: false,
        clear_after: DEFAULT_CLIPBOARD_CLEAR_SECS,
        json: false,
    });

    match command {
        GenerateCommand::Password {
            length,
            no_uppercase,
            no_lowercase,
            no_digits,
            no_symbols,
            exclude_ambiguous,
            no_require_each,
            min_uppercase,
            min_lowercase,
            min_digits,
            min_symbols,
            custom_symbols,
            copy,
            clear_after,
            json,
        } => {
            let cfg = PasswordConfig {
                length,
                uppercase: !no_uppercase,
                lowercase: !no_lowercase,
                digits: !no_digits,
                symbols: !no_symbols,
                exclude_ambiguous,
                require_each_enabled: !no_require_each,
                min_uppercase,
                min_lowercase,
                min_digits,
                min_symbols,
                custom_symbols,
            };
            let generated = generate_secret(&GeneratorConfig::Password(cfg))
                .map_err(|err| CliError::usage(format!("invalid password options: {err}")))?;
            emit_generated_value(
                "password",
                generated.value.expose_secret(),
                Some(generated.entropy_bits),
                copy,
                clear_after,
                json,
            )
        }
        GenerateCommand::Passphrase {
            words,
            wordlist,
            separator,
            casing,
            include_number,
            copy,
            clear_after,
            json,
        } => {
            let cfg = PassphraseConfig {
                word_count: words,
                wordlist: wordlist.into(),
                separator,
                casing: casing.into(),
                include_number,
            };
            let generated = generate_secret(&GeneratorConfig::Passphrase(cfg))
                .map_err(|err| CliError::usage(format!("invalid passphrase options: {err}")))?;
            emit_generated_value(
                "passphrase",
                generated.value.expose_secret(),
                Some(generated.entropy_bits),
                copy,
                clear_after,
                json,
            )
        }
        GenerateCommand::Pin {
            length,
            copy,
            clear_after,
            json,
        } => {
            let cfg = PinConfig { length };
            let generated = generate_secret(&GeneratorConfig::Pin(cfg))
                .map_err(|err| CliError::usage(format!("invalid PIN options: {err}")))?;
            emit_generated_value(
                "pin",
                generated.value.expose_secret(),
                Some(generated.entropy_bits),
                copy,
                clear_after,
                json,
            )
        }
        GenerateCommand::Username {
            strategy,
            email,
            domain,
            words,
            include_number,
            capitalize,
            copy,
            clear_after,
            json,
        } => {
            let strat = match strategy {
                CliUsernameStrategy::RandomWord => UsernameStrategy::RandomWord {
                    include_number,
                    capitalize,
                },
                CliUsernameStrategy::PlusAlias => {
                    let base_email = email
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CliError::usage(
                                "--email <ADDRESS> is required with --strategy plus-alias",
                            )
                        })?;
                    UsernameStrategy::PlusAlias {
                        base_email,
                        tag_words: words,
                    }
                }
                CliUsernameStrategy::CatchAll => {
                    let dom = domain
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CliError::usage(
                                "--domain <DOMAIN> is required with --strategy catch-all",
                            )
                        })?;
                    UsernameStrategy::CatchAllDomain {
                        domain: dom,
                        prefix_words: words,
                    }
                }
            };
            let username = generate_username(&UsernameConfig { strategy: strat })
                .map_err(|err| CliError::usage(format!("username generation failed: {err}")))?;
            emit_generated_value("username", &username, None, copy, clear_after, json)
        }
    }
}

fn emit_generated_value(
    kind: &str,
    value: &str,
    entropy_bits: Option<f64>,
    copy: bool,
    clear_after: u64,
    as_json: bool,
) -> Result<CommandOutput, CliError> {
    let copy_notice = if copy {
        let report = copy_secret_with_auto_clear(
            &secret_string(value.to_owned()),
            Duration::from_secs(clear_after),
        )?;
        Some(if report.detached_clear_scheduled {
            format!(
                "Copied generated {kind} to concealed clipboard (auto-clear in {}s).",
                report.clear_after_secs
            )
        } else {
            format!("Copied generated {kind} to concealed clipboard.")
        })
    } else {
        None
    };

    if as_json {
        let doc = serde_json::json!({
            "kind": kind,
            "value": value,
            "entropy_bits": entropy_bits,
            "copied": copy,
        });
        let text = serde_json::to_string_pretty(&doc)
            .map_err(|err| CliError::general(format!("failed serializing generate JSON: {err}")))?;
        return Ok(match copy_notice {
            Some(notice) => CommandOutput::with_notice(text, notice),
            None => CommandOutput::stdout(text),
        });
    }

    if let Some(notice) = copy_notice {
        return Ok(CommandOutput::stdout(notice));
    }

    Ok(CommandOutput::stdout(value.to_owned()))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        generate: GenerateArgs,
    }

    #[test]
    fn generate_password_passphrase_and_pin_produce_valid_outputs() {
        let pw_cli =
            TestCli::try_parse_from(["arx", "password", "--length", "24", "--no-symbols"]).unwrap();
        let pw_out = run_generate(pw_cli.generate).unwrap();
        assert_eq!(pw_out.stdout.len(), 24);
        assert!(pw_out.stdout.chars().all(|c| c.is_ascii_alphanumeric()));

        let phrase_cli = TestCli::try_parse_from([
            "arx",
            "passphrase",
            "--words",
            "5",
            "--separator",
            ".",
            "--casing",
            "title",
        ])
        .unwrap();
        let phrase_out = run_generate(phrase_cli.generate).unwrap();
        assert_eq!(phrase_out.stdout.split('.').count(), 5);

        let pin_cli = TestCli::try_parse_from(["arx", "pin", "--length", "8", "--json"]).unwrap();
        let pin_out = run_generate(pin_cli.generate).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&pin_out.stdout).unwrap();
        assert_eq!(parsed["kind"], "pin");
        assert_eq!(parsed["value"].as_str().unwrap().len(), 8);
    }

    #[test]
    fn generate_username_validates_required_strategy_flags() {
        let missing_email =
            TestCli::try_parse_from(["arx", "username", "--strategy", "plus-alias"]).unwrap();
        assert!(run_generate(missing_email.generate).is_err());

        let missing_domain =
            TestCli::try_parse_from(["arx", "username", "--strategy", "catch-all"]).unwrap();
        assert!(run_generate(missing_domain.generate).is_err());
    }
}
