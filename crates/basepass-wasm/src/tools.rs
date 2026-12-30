// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! TOTP evaluation, CSPRNG secret generation, offline `zxcvbn` password strength estimation,
//! and offline Watchtower vault hygiene auditing for browser callers.

use basepass_core::generator::{
    GeneratorConfig, PassphraseConfig, PasswordConfig, PinConfig, WordCasing, Wordlist, generate,
};
use basepass_core::item::{ItemMetadata, ItemPayload, VaultItem};
use basepass_core::strength::estimate_str_strength;
use basepass_core::totp::TotpSecret;
use basepass_crypto::secret::ExposeSecret;
use basepass_watchtower::{WatchtowerConfig, WatchtowerEngine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize)]
struct TotpCodeJson<'a> {
    code: &'a str,
    remaining_secs: u32,
    period: u32,
}

#[derive(Serialize)]
struct GeneratedSecretJson<'a> {
    value: &'a str,
    entropy_bits: f64,
}

/// Flexible generator config DTO allowing callers to omit optional fields for canonical defaults.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum GeneratorConfigInput {
    Password {
        #[serde(default = "default_pw_length")]
        length: usize,
        #[serde(default = "default_true")]
        uppercase: bool,
        #[serde(default = "default_true")]
        lowercase: bool,
        #[serde(default = "default_true")]
        digits: bool,
        #[serde(default = "default_true")]
        symbols: bool,
        #[serde(default)]
        exclude_ambiguous: bool,
        #[serde(default = "default_true")]
        require_each_enabled: bool,
        #[serde(default)]
        min_uppercase: usize,
        #[serde(default)]
        min_lowercase: usize,
        #[serde(default)]
        min_digits: usize,
        #[serde(default)]
        min_symbols: usize,
        #[serde(default)]
        custom_symbols: Option<String>,
    },
    Passphrase {
        #[serde(default = "default_word_count")]
        word_count: usize,
        #[serde(default)]
        wordlist: Wordlist,
        #[serde(default = "default_separator")]
        separator: String,
        #[serde(default)]
        casing: WordCasing,
        #[serde(default)]
        include_number: bool,
    },
    Pin {
        #[serde(default = "default_pin_length")]
        length: usize,
    },
}

const fn default_true() -> bool {
    true
}

const fn default_pw_length() -> usize {
    20
}

const fn default_word_count() -> usize {
    6
}

fn default_separator() -> String {
    "-".to_owned()
}

const fn default_pin_length() -> usize {
    6
}

impl From<GeneratorConfigInput> for GeneratorConfig {
    fn from(input: GeneratorConfigInput) -> Self {
        match input {
            GeneratorConfigInput::Password {
                length,
                uppercase,
                lowercase,
                digits,
                symbols,
                exclude_ambiguous,
                require_each_enabled,
                min_uppercase,
                min_lowercase,
                min_digits,
                min_symbols,
                custom_symbols,
            } => Self::Password(PasswordConfig {
                length,
                uppercase,
                lowercase,
                digits,
                symbols,
                exclude_ambiguous,
                require_each_enabled,
                min_uppercase,
                min_lowercase,
                min_digits,
                min_symbols,
                custom_symbols,
            }),
            GeneratorConfigInput::Passphrase {
                word_count,
                wordlist,
                separator,
                casing,
                include_number,
            } => Self::Passphrase(PassphraseConfig {
                word_count,
                wordlist,
                separator,
                casing,
                include_number,
            }),
            GeneratorConfigInput::Pin { length } => Self::Pin(PinConfig { length }),
        }
    }
}

#[derive(Deserialize)]
struct AuditItemInput {
    metadata: ItemMetadata,
    payload: ItemPayload,
}

#[derive(Deserialize)]
struct AuditConfigInput {
    #[serde(default)]
    aged_threshold_days: Option<u64>,
    #[serde(default)]
    card_expiring_horizon_days: Option<u64>,
    #[serde(default)]
    weak_score_max: Option<u8>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AuditItemsInput {
    Array(Vec<AuditItemInput>),
    Envelope {
        items: Vec<AuditItemInput>,
        #[serde(default)]
        config: Option<AuditConfigInput>,
    },
}

/// Evaluate a TOTP / Steam Guard code from an `otpauth://` URI at `unix_secs`.
///
/// Returns JSON `{"code": "...", "remaining_secs": u32, "period": u32}` and zeroizes all
/// intermediate secret material on drop.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn totp_code_from_uri(otpauth_uri: &str, unix_secs: u64) -> Result<String, String> {
    let secret = TotpSecret::from_otpauth_uri(otpauth_uri).map_err(|err| err.to_string())?;
    let generated = secret.code_at(unix_secs).map_err(|err| err.to_string())?;
    let payload = TotpCodeJson {
        code: generated.code.expose_secret(),
        remaining_secs: generated.remaining_secs,
        period: secret.period(),
    };
    let json = serde_json::to_string(&payload)
        .map_err(|err| format!("failed to serialize TOTP response: {err}"))?;
    drop(generated);
    drop(secret);
    Ok(json)
}

/// Generate a cryptographically secure password, passphrase, or PIN from a JSON
/// [`GeneratorConfig`] (`{"kind": "password"|"passphrase"|"pin", ...}`).
///
/// Returns JSON `{"value": "...", "entropy_bits": f64}` and zeroizes intermediate secret buffers.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn generate_secret_json(config_json: &str) -> Result<String, String> {
    let parsed: GeneratorConfigInput = serde_json::from_str(config_json)
        .map_err(|err| format!("invalid generator config JSON: {err}"))?;
    let config: GeneratorConfig = parsed.into();
    let generated = generate(&config).map_err(|err| err.to_string())?;
    let payload = GeneratedSecretJson {
        value: generated.value.expose_secret(),
        entropy_bits: generated.entropy_bits,
    };
    let json = serde_json::to_string(&payload)
        .map_err(|err| format!("failed to serialize generated secret: {err}"))?;
    drop(generated);
    Ok(json)
}

/// Estimate the offline strength of `password` using `zxcvbn` with optional contextual
/// `user_inputs_json` (JSON array of strings, or empty string for none).
///
/// Returns a serialized [`basepass_core::strength::StrengthReport`] containing zero secret text.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn estimate_strength_json(password: &str, user_inputs_json: &str) -> Result<String, String> {
    let owned_inputs: Vec<String> = if user_inputs_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(user_inputs_json)
            .map_err(|err| format!("invalid user_inputs JSON array: {err}"))?
    };
    let refs: Vec<&str> = owned_inputs.iter().map(String::as_str).collect();
    let password_copy = Zeroizing::new(password.to_owned());
    let report = estimate_str_strength(password_copy.as_str(), &refs);
    drop(password_copy);
    serde_json::to_string(&report)
        .map_err(|err| format!("failed to serialize strength report: {err}"))
}

/// Run the 100% offline Watchtower hygiene audit over a JSON array of vault items
/// (`[{"metadata": ..., "payload": ...}, ...]`) or an envelope
/// (`{"items": [...], "config": {...}}`) at explicit timestamp `now_ms`.
///
/// Performs zero network calls and returns a serialized [`basepass_watchtower::WatchtowerReport`].
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn audit_items_offline_json(items_json: &str, now_ms: u64) -> Result<String, String> {
    let parsed: AuditItemsInput = serde_json::from_str(items_json)
        .map_err(|err| format!("invalid audit items JSON ({:?})", err.classify()))?;

    let (raw_items, cfg_override) = match parsed {
        AuditItemsInput::Array(items) => (items, None),
        AuditItemsInput::Envelope { items, config } => (items, config),
    };

    let mut config = WatchtowerConfig::default();
    if let Some(ov) = cfg_override {
        if let Some(days) = ov.aged_threshold_days {
            config.aged_threshold_days = days;
        }
        if let Some(days) = ov.card_expiring_horizon_days {
            config.card_expiring_horizon_days = days;
        }
        if let Some(max_score) = ov.weak_score_max {
            config.weak_score_max = max_score;
        }
    }

    let mut items = Vec::with_capacity(raw_items.len());
    for entry in raw_items {
        let mut item =
            VaultItem::new(entry.metadata, entry.payload).map_err(|err| err.to_string())?;
        item.sync_metadata_from_payload();
        items.push(item);
    }

    let engine = WatchtowerEngine::new();
    let report = engine.audit_offline(&items, now_ms, &config);
    drop(items);

    serde_json::to_string(&report)
        .map_err(|err| format!("failed to serialize watchtower report: {err}"))
}
