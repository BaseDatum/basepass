// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! TOTP (RFC 6238), HOTP (RFC 4226), Steam Guard, and `otpauth://` URI support.
//!
//! Built on `totp-rs` (`zeroize`, `otpauth`, `steam`). All timestamps are
//! supplied explicitly by the caller (`unix_secs: u64`); this module never
//! reads the system clock and is fully `wasm32`-clean.
//!
//! Secret key material is stored in [`SecretBox<[u8]>`] and generated codes are
//! returned in [`SecretString`]. `Debug` output is redacted and error values
//! never include secret bytes or raw `otpauth://` URIs.

use core::fmt;

use arxiph_crypto::secret::{
    ExposeSecret, SecretBox, SecretBytes, SecretString, secret_bytes, secret_string,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;
use zeroize::Zeroizing;

/// Default TOTP digit count per RFC 6238 / RFC 4226.
pub const DEFAULT_DIGITS: u8 = 6;

/// Default TOTP time-step period in seconds per RFC 6238.
pub const DEFAULT_PERIOD_SECS: u32 = 30;

/// Fixed digit count for Steam Guard tokens.
pub const STEAM_DIGITS: u8 = 5;

/// Hash/formatting algorithm used for TOTP/HOTP generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    /// HMAC-SHA1 (RFC 6238 / RFC 4226 default).
    #[default]
    #[serde(rename = "SHA1", alias = "sha1", alias = "Sha1")]
    Sha1,
    /// HMAC-SHA256 (RFC 6238).
    #[serde(rename = "SHA256", alias = "sha256", alias = "Sha256")]
    Sha256,
    /// HMAC-SHA512 (RFC 6238).
    #[serde(rename = "SHA512", alias = "sha512", alias = "Sha512")]
    Sha512,
    /// Valve Steam Guard (HMAC-SHA1 with 5-character custom alphanumeric alphabet).
    #[serde(rename = "STEAM", alias = "steam", alias = "Steam")]
    Steam,
}

impl TotpAlgorithm {
    /// Canonical uppercase URI/wire name for this algorithm.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
            Self::Steam => "STEAM",
        }
    }

    /// Recommended generated secret length in bytes per RFC 6238 §4.
    pub const fn recommended_secret_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Steam => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn to_totp_rs(self) -> totp_rs::Algorithm {
        match self {
            Self::Sha1 => totp_rs::Algorithm::SHA1,
            Self::Sha256 => totp_rs::Algorithm::SHA256,
            Self::Sha512 => totp_rs::Algorithm::SHA512,
            Self::Steam => totp_rs::Algorithm::Steam,
        }
    }

    fn from_totp_rs(alg: totp_rs::Algorithm) -> Result<Self, TotpError> {
        match alg {
            totp_rs::Algorithm::SHA1 => Ok(Self::Sha1),
            totp_rs::Algorithm::SHA256 => Ok(Self::Sha256),
            totp_rs::Algorithm::SHA512 => Ok(Self::Sha512),
            totp_rs::Algorithm::Steam => Ok(Self::Steam),
            _ => Err(TotpError::UnsupportedAlgorithm),
        }
    }
}

impl fmt::Display for TotpAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors produced when constructing, parsing, or evaluating a [`TotpSecret`].
///
/// Error messages never include raw secret bytes, Base32 seeds, or full URIs.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum TotpError {
    /// The shared secret was empty.
    #[error("TOTP secret cannot be empty")]
    EmptySecret,
    /// The Base32-encoded secret could not be decoded.
    #[error("invalid Base32 TOTP secret")]
    InvalidBase32Secret,
    /// The digit count is invalid for the selected algorithm.
    #[error("invalid TOTP digit count {digits} for algorithm {algorithm}")]
    InvalidDigits {
        algorithm: TotpAlgorithm,
        digits: u8,
    },
    /// The TOTP period was zero or out of supported range.
    #[error("TOTP period must be between 1 and {} seconds", u32::MAX)]
    InvalidPeriod,
    /// The issuer contains a forbidden `:` delimiter.
    #[error("TOTP issuer cannot contain ':'")]
    InvalidIssuer,
    /// The account label contains a forbidden `:` delimiter.
    #[error("TOTP account name cannot contain ':'")]
    InvalidAccount,
    /// URI scheme was not `otpauth`.
    #[error("expected otpauth:// URI scheme")]
    InvalidScheme,
    /// URI host was not `totp` or `steam`.
    #[error("unsupported otpauth URI type (expected 'totp' or 'steam')")]
    UnsupportedOtpType,
    /// URI query specified an unsupported hash algorithm.
    #[error("unsupported TOTP algorithm")]
    UnsupportedAlgorithm,
    /// URI did not include a `secret` parameter.
    #[error("otpauth URI is missing required 'secret' parameter")]
    MissingSecret,
    /// Issuer in the URI label path contradicted the `issuer` query parameter.
    #[error("otpauth URI issuer in path does not match issuer query parameter")]
    IssuerMismatch,
    /// URI could not be parsed or had a malformed parameter.
    #[error("malformed otpauth URI")]
    InvalidUri,
    /// OS CSPRNG failed when generating a new TOTP secret.
    #[error("OS CSPRNG entropy source is unavailable")]
    EntropyUnavailable,
}

/// A generated TOTP code together with the seconds remaining in its time step.
#[derive(Clone)]
pub struct TotpCode {
    /// Formatted OTP code (e.g. `"123456"` or 5-character Steam Guard code).
    pub code: SecretString,
    /// Remaining validity in seconds (`1..=period`) within the current time window.
    pub remaining_secs: u32,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &arxiph_crypto::secret::REDACTED)
            .field("remaining_secs", &self.remaining_secs)
            .finish()
    }
}

/// Stored TOTP credential configuration and zeroizing shared secret.
///
/// Serializes `secret` as unpadded RFC 4648 Base32 in human-readable formats
/// (JSON) and as raw bytes in binary formats (e.g. `postcard`) for inclusion
/// inside encrypted vault payloads.
#[derive(Clone, Serialize, Deserialize)]
pub struct TotpSecret {
    #[serde(with = "serde_secret_bytes")]
    secret: SecretBox<[u8]>,
    #[serde(default)]
    algorithm: TotpAlgorithm,
    #[serde(default = "default_digits")]
    digits: u8,
    #[serde(default = "default_period")]
    period: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account: Option<String>,
}

const fn default_digits() -> u8 {
    DEFAULT_DIGITS
}

const fn default_period() -> u32 {
    DEFAULT_PERIOD_SECS
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSecret")
            .field("secret", &arxiph_crypto::secret::REDACTED)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish()
    }
}

impl TotpSecret {
    /// Construct and validate a [`TotpSecret`] from raw secret bytes.
    pub fn new(
        secret: SecretBytes,
        algorithm: TotpAlgorithm,
        digits: u8,
        period: u32,
        issuer: Option<String>,
        account: Option<String>,
    ) -> Result<Self, TotpError> {
        let issuer = normalize_optional_label(issuer);
        let account = normalize_optional_label(account);
        let value = Self {
            secret,
            algorithm,
            digits,
            period,
            issuer,
            account,
        };
        value.validate()?;
        Ok(value)
    }

    /// Construct and validate a [`TotpSecret`] from a Base32-encoded seed.
    ///
    /// Accepts case-insensitive RFC 4648 Base32 with optional whitespace,
    /// hyphens, and trailing `=` padding.
    pub fn from_base32(
        secret_b32: &str,
        algorithm: TotpAlgorithm,
        digits: u8,
        period: u32,
        issuer: Option<String>,
        account: Option<String>,
    ) -> Result<Self, TotpError> {
        let bytes = decode_base32_secret(secret_b32)?;
        Self::new(bytes, algorithm, digits, period, issuer, account)
    }

    /// Convenience constructor for a Steam Guard TOTP secret (5 chars, 30s period).
    pub fn steam(secret: SecretBytes, account: Option<String>) -> Result<Self, TotpError> {
        Self::new(
            secret,
            TotpAlgorithm::Steam,
            STEAM_DIGITS,
            DEFAULT_PERIOD_SECS,
            Some("Steam".to_owned()),
            account,
        )
    }

    /// Generate a fresh random [`TotpSecret`] using the OS CSPRNG.
    ///
    /// Uses RFC 6238 recommended key lengths: 20 bytes for SHA-1/Steam,
    /// 32 bytes for SHA-256, and 64 bytes for SHA-512.
    pub fn generate(
        algorithm: TotpAlgorithm,
        issuer: Option<String>,
        account: Option<String>,
    ) -> Result<Self, TotpError> {
        let mut raw = vec![0_u8; algorithm.recommended_secret_len()];
        getrandom::fill(&mut raw).map_err(|_| TotpError::EntropyUnavailable)?;
        let digits = match algorithm {
            TotpAlgorithm::Steam => STEAM_DIGITS,
            _ => DEFAULT_DIGITS,
        };
        let issuer = match (algorithm, issuer) {
            (TotpAlgorithm::Steam, None) => Some("Steam".to_owned()),
            (_, other) => other,
        };
        Self::new(
            secret_bytes(raw),
            algorithm,
            digits,
            DEFAULT_PERIOD_SECS,
            issuer,
            account,
        )
    }

    /// Parse an `otpauth://totp/...` or `otpauth://steam/...` URI.
    ///
    /// Accepts legacy 80-bit (10-byte) secrets, lowercase Base32, and padded
    /// Base32 seeds commonly emitted by real-world 2FA providers while still
    /// rejecting empty secrets, invalid digit counts, zero periods, and
    /// conflicting issuers.
    pub fn from_otpauth_uri(uri: &str) -> Result<Self, TotpError> {
        let parsed = match totp_rs::Totp::from_url_unchecked(uri) {
            Ok(totp) => totp,
            Err(totp_rs::TotpError::InvalidSecret) => {
                if let Some(normalized) = normalize_uri_secret_param(uri) {
                    totp_rs::Totp::from_url_unchecked(normalized.as_str())
                        .map_err(map_totp_rs_error)?
                } else {
                    return Err(TotpError::InvalidBase32Secret);
                }
            }
            Err(err) => return Err(map_totp_rs_error(err)),
        };

        let algorithm = TotpAlgorithm::from_totp_rs(parsed.algorithm())?;
        let digits = parsed.digits();
        let period = u32::try_from(parsed.step()).map_err(|_| TotpError::InvalidPeriod)?;
        let raw_secret = parsed.secret().as_bytes().to_vec();
        let issuer = parsed.issuer().map(str::to_owned);
        let account = if parsed.account_name().is_empty() {
            None
        } else {
            Some(parsed.account_name().to_owned())
        };

        Self::new(
            secret_bytes(raw_secret),
            algorithm,
            digits,
            period,
            issuer,
            account,
        )
    }

    /// Export this credential as an `otpauth://` URI wrapped in [`SecretString`].
    pub fn to_otpauth_uri(&self) -> SecretString {
        let can_delegate = self
            .account
            .as_deref()
            .is_some_and(|a| !a.is_empty() && !a.contains(':'))
            && self.issuer.as_deref().is_none_or(|i| !i.contains(':'));

        if can_delegate
            && self.period > 0
            && let Ok(totp) = self.build_totp_rs(self.period)
            && let Ok(url) = totp.to_url()
        {
            return secret_string(url);
        }

        // Fallback for credentials with an empty/unset account label so export
        // remains infallible and round-trips cleanly through `from_otpauth_uri`.
        let host = match self.algorithm {
            TotpAlgorithm::Steam => "steam",
            _ => "totp",
        };
        let b32 = Zeroizing::new(totp_rs::Secret::from(self.secret.expose_secret()).to_base32());
        let account_enc = self
            .account
            .as_deref()
            .map(percent_encode_unreserved)
            .unwrap_or_default();
        let issuer_enc = self
            .issuer
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(percent_encode_unreserved);

        let mut uri = Zeroizing::new(String::with_capacity(96 + b32.len()));
        uri.push_str("otpauth://");
        uri.push_str(host);
        uri.push('/');
        match (&issuer_enc, account_enc.is_empty()) {
            (Some(issuer), false) => {
                uri.push_str(issuer);
                uri.push(':');
                uri.push_str(&account_enc);
            }
            (Some(_), true) => {}
            (None, _) => {
                uri.push_str(&account_enc);
            }
        }
        uri.push_str("?secret=");
        uri.push_str(b32.as_str());

        if self.digits != DEFAULT_DIGITS {
            use core::fmt::Write as _;
            let _ = write!(&mut *uri, "&digits={}", self.digits);
        }
        if self.algorithm != TotpAlgorithm::Sha1 {
            let wire_alg = match self.algorithm {
                TotpAlgorithm::Steam => "SHA1",
                other => other.as_str(),
            };
            uri.push_str("&algorithm=");
            uri.push_str(wire_alg);
        }
        if let Some(issuer) = issuer_enc.as_deref() {
            uri.push_str("&issuer=");
            uri.push_str(issuer);
        }
        if self.period != DEFAULT_PERIOD_SECS {
            use core::fmt::Write as _;
            let _ = write!(&mut *uri, "&period={}", self.period);
        }

        secret_string(core::mem::take(&mut *uri))
    }

    /// Generate the TOTP code and remaining validity window at `unix_secs`.
    pub fn code_at(&self, unix_secs: u64) -> Result<TotpCode, TotpError> {
        self.validate()?;
        let totp = self.build_totp_rs(self.period)?;
        let token = totp.generate(unix_secs);
        let period_u64 = u64::from(self.period);
        let remaining_secs = (period_u64 - (unix_secs % period_u64)) as u32;
        Ok(TotpCode {
            code: SecretString::from(token.to_string()),
            remaining_secs,
        })
    }

    /// Generate an RFC 4226 HOTP code for an explicit counter value via `totp-rs`.
    pub fn code_for_counter(&self, counter: u64) -> Result<SecretString, TotpError> {
        self.validate()?;
        let totp = self.build_totp_rs(1)?;
        let token = totp.generate(counter);
        Ok(SecretString::from(token.to_string()))
    }

    /// Verify a candidate OTP code at `unix_secs` allowing `skew_steps` before/after.
    ///
    /// Returns `Ok(Some(matched_step))` when valid using constant-time token
    /// comparison inside `totp-rs`, or `Ok(None)` when invalid.
    pub fn verify_at(
        &self,
        code: &str,
        unix_secs: u64,
        skew_steps: u16,
    ) -> Result<Option<u64>, TotpError> {
        self.validate()?;
        let totp = totp_rs::Builder::new()
            .with_algorithm(self.algorithm.to_totp_rs())
            .with_digits(self.digits)
            .with_step_duration(u64::from(self.period))
            .with_skew(skew_steps)
            .with_secret(self.secret.expose_secret())
            .build_noncompliant();
        Ok(totp.check(code, unix_secs))
    }

    /// Constant-time equality comparison across secret material and metadata.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let lhs = totp_rs::Secret::from(self.secret.expose_secret());
        let rhs = totp_rs::Secret::from(other.secret.expose_secret());
        lhs == rhs
            && self.algorithm == other.algorithm
            && self.digits == other.digits
            && self.period == other.period
            && self.issuer == other.issuer
            && self.account == other.account
    }

    /// Hash/formatting algorithm.
    pub const fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    /// Number of characters/digits in generated codes.
    pub const fn digits(&self) -> u8 {
        self.digits
    }

    /// Time-step period in seconds.
    pub const fn period(&self) -> u32 {
        self.period
    }

    /// Optional issuer label (e.g. `"GitHub"`).
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Optional account label (e.g. `"alice@example.com"`).
    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// Borrow the raw secret key material.
    pub fn secret_bytes(&self) -> &SecretBytes {
        &self.secret
    }

    /// Encode the shared secret as unpadded RFC 4648 Base32 inside [`SecretString`].
    pub fn secret_base32(&self) -> SecretString {
        let sec = totp_rs::Secret::from(self.secret.expose_secret());
        SecretString::from(sec.to_base32())
    }

    /// Validate all invariants before invoking `totp-rs` code generation.
    pub fn validate(&self) -> Result<(), TotpError> {
        if self.secret.expose_secret().is_empty() {
            return Err(TotpError::EmptySecret);
        }
        if self.period == 0 {
            return Err(TotpError::InvalidPeriod);
        }
        match self.algorithm {
            TotpAlgorithm::Sha1 | TotpAlgorithm::Sha256 | TotpAlgorithm::Sha512 => {
                if !(6..=8).contains(&self.digits) {
                    return Err(TotpError::InvalidDigits {
                        algorithm: self.algorithm,
                        digits: self.digits,
                    });
                }
            }
            TotpAlgorithm::Steam => {
                if self.digits != STEAM_DIGITS {
                    return Err(TotpError::InvalidDigits {
                        algorithm: self.algorithm,
                        digits: self.digits,
                    });
                }
            }
        }
        if self.issuer.as_deref().is_some_and(|s| s.contains(':')) {
            return Err(TotpError::InvalidIssuer);
        }
        if self.account.as_deref().is_some_and(|s| s.contains(':')) {
            return Err(TotpError::InvalidAccount);
        }
        Ok(())
    }

    fn build_totp_rs(&self, step_secs: u32) -> Result<totp_rs::Totp, TotpError> {
        if step_secs == 0 {
            return Err(TotpError::InvalidPeriod);
        }
        let mut builder = totp_rs::Builder::new()
            .with_algorithm(self.algorithm.to_totp_rs())
            .with_digits(self.digits)
            .with_step_duration(u64::from(step_secs))
            .with_secret(self.secret.expose_secret())
            .with_issuer(self.issuer.as_deref());
        if let Some(account) = self.account.as_deref() {
            builder = builder.with_account_name(account);
        }
        Ok(builder.build_noncompliant())
    }
}

fn normalize_optional_label(label: Option<String>) -> Option<String> {
    label.filter(|s| !s.is_empty())
}

fn decode_base32_secret(input: &str) -> Result<SecretBytes, TotpError> {
    let mut normalized = Zeroizing::new(String::with_capacity(input.len()));
    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        normalized.push(ch.to_ascii_uppercase());
    }
    while normalized.ends_with('=') {
        normalized.pop();
    }
    if normalized.is_empty() {
        return Err(TotpError::EmptySecret);
    }
    let decoded = totp_rs::Secret::try_from_base32(normalized.as_str())
        .map_err(|_| TotpError::InvalidBase32Secret)?;
    if decoded.as_bytes().is_empty() {
        return Err(TotpError::EmptySecret);
    }
    Ok(secret_bytes(decoded.as_bytes().to_vec()))
}

fn normalize_uri_secret_param(uri: &str) -> Option<Zeroizing<String>> {
    let (prefix, query) = uri.split_once('?')?;
    let mut out = Zeroizing::new(String::with_capacity(uri.len()));
    out.push_str(prefix);
    out.push('?');

    let mut found = false;
    for (idx, part) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((key, val)) = part.split_once('=')
            && key == "secret"
        {
            found = true;
            out.push_str("secret=");
            let mut clean = Zeroizing::new(String::with_capacity(val.len()));
            let bytes = val.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    let code = &bytes[i + 1..i + 3];
                    if code.eq_ignore_ascii_case(b"3d") || code == b"20" {
                        i += 3;
                        continue;
                    }
                }
                let ch = val[i..].chars().next().unwrap();
                i += ch.len_utf8();
                if ch.is_ascii_whitespace() || ch == '-' {
                    continue;
                }
                clean.push(ch.to_ascii_uppercase());
            }
            while clean.ends_with('=') {
                clean.pop();
            }
            out.push_str(clean.as_str());
        } else {
            out.push_str(part);
        }
    }

    found.then_some(out)
}

fn percent_encode_unreserved(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn map_totp_rs_error(err: totp_rs::TotpError) -> TotpError {
    match err {
        totp_rs::TotpError::InvalidScheme { .. } => TotpError::InvalidScheme,
        totp_rs::TotpError::InvalidHost { .. } => TotpError::UnsupportedOtpType,
        totp_rs::TotpError::InvalidAlgorithm { .. } => TotpError::UnsupportedAlgorithm,
        totp_rs::TotpError::InvalidSecret => TotpError::InvalidBase32Secret,
        totp_rs::TotpError::SecretNotSet => TotpError::MissingSecret,
        totp_rs::TotpError::InvalidStepZero | totp_rs::TotpError::StepParse { .. } => {
            TotpError::InvalidPeriod
        }
        totp_rs::TotpError::InvalidDigits { digits } => TotpError::InvalidDigits {
            algorithm: TotpAlgorithm::Sha1,
            digits,
        },
        totp_rs::TotpError::InvalidIssuer { .. } => TotpError::InvalidIssuer,
        totp_rs::TotpError::InvalidAccountName { .. } => TotpError::InvalidAccount,
        totp_rs::TotpError::IssuerMismatch { .. } => TotpError::IssuerMismatch,
        _ => TotpError::InvalidUri,
    }
}

mod serde_secret_bytes {
    use super::*;

    pub fn serialize<S>(value: &SecretBox<[u8]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            let sec = totp_rs::Secret::from(value.expose_secret());
            let encoded = Zeroizing::new(sec.to_base32());
            serializer.serialize_str(encoded.as_str())
        } else {
            serializer.serialize_bytes(value.expose_secret())
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SecretBox<[u8]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SecretBytesVisitor;

        impl<'de> de::Visitor<'de> for SecretBytesVisitor {
            type Value = SecretBox<[u8]>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Base32-encoded TOTP secret string or raw secret bytes")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_base32_secret(v).map_err(|_| E::custom("invalid Base32 TOTP secret"))
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v.is_empty() {
                    return Err(E::custom("TOTP secret cannot be empty"));
                }
                Ok(secret_bytes(v.to_vec()))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v.is_empty() {
                    return Err(E::custom("TOTP secret cannot be empty"));
                }
                Ok(secret_bytes(v))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: de::SeqAccess<'de>,
            {
                let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(20));
                while let Some(b) = seq.next_element::<u8>()? {
                    bytes.push(b);
                }
                if bytes.is_empty() {
                    return Err(de::Error::custom("TOTP secret cannot be empty"));
                }
                Ok(secret_bytes(bytes))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_any(SecretBytesVisitor)
        } else {
            deserializer.deserialize_bytes(SecretBytesVisitor)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET_SHA1: &[u8] = b"12345678901234567890";
    const RFC_SECRET_SHA256: &[u8] = b"12345678901234567890123456789012";
    const RFC_SECRET_SHA512: &[u8] =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc_4226_appendix_d_hotp_vectors() {
        let totp = TotpSecret::new(
            secret_bytes(RFC_SECRET_SHA1.to_vec()),
            TotpAlgorithm::Sha1,
            6,
            30,
            None,
            None,
        )
        .expect("valid secret");

        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];

        for (counter, &exp) in expected.iter().enumerate() {
            let code = totp
                .code_for_counter(counter as u64)
                .expect("HOTP generation succeeds");
            assert_eq!(code.expose_secret(), exp, "mismatch at counter={counter}");
        }
    }

    #[test]
    fn rfc_6238_appendix_b_totp_vectors_sha1_sha256_sha512() {
        let sha1 = TotpSecret::new(
            secret_bytes(RFC_SECRET_SHA1.to_vec()),
            TotpAlgorithm::Sha1,
            8,
            30,
            None,
            None,
        )
        .expect("valid SHA1 secret");
        let sha256 = TotpSecret::new(
            secret_bytes(RFC_SECRET_SHA256.to_vec()),
            TotpAlgorithm::Sha256,
            8,
            30,
            None,
            None,
        )
        .expect("valid SHA256 secret");
        let sha512 = TotpSecret::new(
            secret_bytes(RFC_SECRET_SHA512.to_vec()),
            TotpAlgorithm::Sha512,
            8,
            30,
            None,
            None,
        )
        .expect("valid SHA512 secret");

        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        for (ts, exp1, exp256, exp512) in vectors {
            let c1 = sha1.code_at(ts).expect("SHA1 code");
            let c256 = sha256.code_at(ts).expect("SHA256 code");
            let c512 = sha512.code_at(ts).expect("SHA512 code");

            assert_eq!(c1.code.expose_secret(), exp1, "SHA1 mismatch at t={ts}");
            assert_eq!(
                c256.code.expose_secret(),
                exp256,
                "SHA256 mismatch at t={ts}"
            );
            assert_eq!(
                c512.code.expose_secret(),
                exp512,
                "SHA512 mismatch at t={ts}"
            );

            let expected_remaining = (30 - (ts % 30)) as u32;
            assert_eq!(c1.remaining_secs, expected_remaining);
            assert!(
                sha1.verify_at(exp1, ts, 0)
                    .expect("verify succeeds")
                    .is_some()
            );
        }
    }

    #[test]
    fn steam_guard_vectors_and_uri_round_trip() {
        let steam = TotpSecret::steam(
            secret_bytes(RFC_SECRET_SHA1.to_vec()),
            Some("player1".to_owned()),
        )
        .expect("valid Steam secret");

        let vectors = [
            (59, "PV9M4"),
            (1_234_567_890, "VHHQY"),
            (1_700_000_000, "R87JJ"),
        ];
        for (ts, expected) in vectors {
            let code = steam.code_at(ts).expect("Steam code");
            assert_eq!(
                code.code.expose_secret(),
                expected,
                "Steam mismatch at t={ts}"
            );
            assert_eq!(code.remaining_secs, (30 - (ts % 30)) as u32);
            assert!(
                steam
                    .verify_at(expected, ts, 0)
                    .expect("Steam verify")
                    .is_some()
            );
        }

        let uri = steam.to_otpauth_uri();
        assert!(uri.expose_secret().starts_with("otpauth://steam/"));
        let reparsed = TotpSecret::from_otpauth_uri(uri.expose_secret()).expect("Steam URI parses");
        assert!(steam.ct_eq(&reparsed));
    }

    #[test]
    fn otpauth_uri_parsing_round_trip_and_edge_cases() {
        // Canonical Google Authenticator 80-bit (10-byte) example URI with padding & lowercase.
        let legacy_uri =
            "otpauth://totp/Example:alice@google.com?secret=jbswy3dpehpk3pxp====&issuer=Example";
        let legacy = TotpSecret::from_otpauth_uri(legacy_uri).expect("accepts 80-bit padded URI");
        assert_eq!(legacy.algorithm(), TotpAlgorithm::Sha1);
        assert_eq!(legacy.digits(), 6);
        assert_eq!(legacy.period(), 30);
        assert_eq!(legacy.issuer(), Some("Example"));
        assert_eq!(legacy.account(), Some("alice@google.com"));
        assert_eq!(legacy.secret_base32().expose_secret(), "JBSWY3DPEHPK3PXP");

        // SHA-256 8-digit 60s period round-trip.
        let full_uri = "otpauth://totp/Arxiph:alice%40example.com?secret=KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ&digits=8&algorithm=SHA256&issuer=Arxiph&period=60";
        let parsed = TotpSecret::from_otpauth_uri(full_uri).expect("parses SHA256 URI");
        assert_eq!(parsed.algorithm(), TotpAlgorithm::Sha256);
        assert_eq!(parsed.digits(), 8);
        assert_eq!(parsed.period(), 60);
        assert_eq!(parsed.issuer(), Some("Arxiph"));
        assert_eq!(parsed.account(), Some("alice@example.com"));

        let exported = parsed.to_otpauth_uri();
        let reparsed =
            TotpSecret::from_otpauth_uri(exported.expose_secret()).expect("round-trips URI");
        assert!(parsed.ct_eq(&reparsed));

        // Account-less secret still exports and round-trips cleanly.
        let bare = TotpSecret::from_base32(
            "KRSX G5CT MVRX EZLU KN2X AZLS KNSW G4TF OQ==",
            TotpAlgorithm::Sha1,
            6,
            30,
            None,
            None,
        )
        .expect("parses spaced/padded Base32");
        let bare_uri = bare.to_otpauth_uri();
        let bare_back =
            TotpSecret::from_otpauth_uri(bare_uri.expose_secret()).expect("round-trips bare URI");
        assert!(bare.ct_eq(&bare_back));
    }

    #[test]
    fn otpauth_uri_rejects_invalid_inputs_without_leaking_secret() {
        let sensitive_seed = "JBSWY3DPEHPK3PXP";
        let bad_cases = [
            format!("https://totp/Test:user?secret={sensitive_seed}"),
            format!("otpauth://hotp/Test:user?secret={sensitive_seed}"),
            "otpauth://totp/Test:user".to_owned(),
            format!("otpauth://totp/Test:user?secret={sensitive_seed}&algorithm=MD5"),
            format!("otpauth://totp/Test:user?secret={sensitive_seed}&period=0"),
            format!("otpauth://totp/Test:user?secret={sensitive_seed}&digits=9"),
            format!("otpauth://totp/IssuerA:user?secret={sensitive_seed}&issuer=IssuerB"),
        ];

        for uri in &bad_cases {
            let err = TotpSecret::from_otpauth_uri(uri).unwrap_err();
            let msg = format!("{err} | {err:?}");
            assert!(
                !msg.contains(sensitive_seed),
                "error leaked secret material: {msg}"
            );
        }
    }

    #[test]
    fn serde_json_round_trip_and_redacted_debug() {
        let orig = TotpSecret::generate(
            TotpAlgorithm::Sha256,
            Some("Arxiph".to_owned()),
            Some("user@example.com".to_owned()),
        )
        .expect("generates SHA256 TOTP");
        assert_eq!(orig.secret_bytes().expose_secret().len(), 32);

        let b32 = orig.secret_base32();
        let debug = format!("{orig:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(b32.expose_secret()));

        let code = orig.code_at(1_700_000_000).expect("code succeeds");
        let code_debug = format!("{code:?}");
        assert!(code_debug.contains("[REDACTED]"));
        assert!(!code_debug.contains(code.code.expose_secret()));

        let json = serde_json::to_string(&orig).expect("serializes to JSON");
        let back: TotpSecret = serde_json::from_str(&json).expect("deserializes from JSON");
        assert!(orig.ct_eq(&back));
    }

    #[test]
    fn remaining_secs_window_boundaries() {
        let totp = TotpSecret::new(
            secret_bytes(RFC_SECRET_SHA1.to_vec()),
            TotpAlgorithm::Sha1,
            6,
            30,
            None,
            None,
        )
        .expect("valid secret");

        assert_eq!(totp.code_at(0).expect("t=0").remaining_secs, 30);
        assert_eq!(totp.code_at(1).expect("t=1").remaining_secs, 29);
        assert_eq!(totp.code_at(29).expect("t=29").remaining_secs, 1);
        assert_eq!(totp.code_at(30).expect("t=30").remaining_secs, 30);
    }

    #[test]
    fn otpauth_uri_normalizes_encoded_secret_and_fallback_roundtrips() {
        let uri = "otpauth://totp/Arxiph:user?secret=jbsw%20y3dp-ehpk%203pxp%3D%3d&issuer=Arxiph";
        let parsed = TotpSecret::from_otpauth_uri(uri).expect("normalized URI parses");
        assert_eq!(parsed.secret_base32().expose_secret(), "JBSWY3DPEHPK3PXP");

        // Fallback URI builder (empty account + non-default digits/algorithm/period/issuer)
        let fallback = TotpSecret::new(
            secret_bytes(RFC_SECRET_SHA1.to_vec()),
            TotpAlgorithm::Sha256,
            8,
            60,
            Some("Arxiph".to_owned()),
            None,
        )
        .expect("valid fallback TOTP");
        let exported = fallback.to_otpauth_uri();
        let reimported =
            TotpSecret::from_otpauth_uri(exported.expose_secret()).expect("fallback round-trips");
        assert!(fallback.ct_eq(&reimported));
        assert_eq!(reimported.digits(), 8);
        assert_eq!(reimported.period(), 60);
        assert_eq!(reimported.algorithm(), TotpAlgorithm::Sha256);
    }
}
