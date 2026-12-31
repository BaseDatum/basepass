// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx://` secret reference grammar and `arx read` command implementation (Wave 4 Seam W4-S2).
//!
//! ## URI Grammar
//! - 3-segment: `cx://<vault>/<item>/<field>`
//! - 4-segment: `cx://<vault>/<item>/<section>/<field>`
//! - Optional query parameter: `?attribute=otp` (computes a live RFC 6238 / Steam Guard TOTP code)
//!
//! ## Security Invariants
//! - Rejects empty segments, path traversal (`.` / `..`), NUL/control bytes, and unknown schemes
//!   with [`crate::exit::CliExitCode::UsageOrValidation`].
//! - Never writes secret bytes to stderr or logs.
//! - `--out-file` writes atomically with `0600` default owner-only permissions on Unix.

use std::path::PathBuf;

use arxiph_core::item::{CustomFieldValue, ItemContent, LinkedFieldTarget, VaultItem};
use arxiph_core::totp::{DEFAULT_DIGITS, DEFAULT_PERIOD_SECS, TotpAlgorithm, TotpSecret};
use arxiph_crypto::SecretString;
use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_store::{ArxiphVault, StoreError, VaultStore as _};
use clap::Args;
use privatebase::QueryRowExt as _;

use crate::agent::enforce_cli_seat_secret_access;
use crate::commands::resolve_item_id;
use crate::exit::{CliError, CommandOutput};
use crate::session::{
    now_unix_secs, open_and_unlock_vault, parse_octal_file_mode, resolve_vault_path,
    write_secret_file_atomic,
};

/// Canonical Arxiph secret reference URI scheme (`op://`-style):
/// `cx://<vault>/<item>/<field>` or `cx://<vault>/<item>/<section>/<field>`.
/// Optional query parameter `?attribute=otp` computes a live TOTP code.
pub const SECRET_REF_SCHEME: &str = "cx://";

/// Parsed `cx://` secret reference (strictly non-secret locator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretReference {
    pub vault: String,
    pub item: String,
    pub section: Option<String>,
    pub field: String,
    pub totp_attribute: bool,
}

/// Arguments for `arx read`.
#[derive(Debug, Args)]
pub struct ReadArgs {
    /// Secret reference URI (`cx://<vault>/<item>/<field>` or `cx://<vault>/<item>/<section>/<field>`).
    pub reference: String,
    /// Path to a local Arxiph vault database.
    #[arg(long)]
    pub vault: Option<PathBuf>,
    /// Suppress trailing newline when writing the secret to stdout.
    #[arg(long, short = 'n')]
    pub no_newline: bool,
    /// Write the resolved secret atomically to a file instead of stdout.
    #[arg(long = "out-file", short = 'o')]
    pub out_file: Option<PathBuf>,
    /// Unix file permission mode in octal for `--out-file` (default: 0600).
    #[arg(long = "file-mode")]
    pub file_mode: Option<String>,
    /// Optional AI agent seat ID or label (overrides `ARXIPH_SEAT` for access-mode enforcement).
    #[arg(long)]
    pub seat: Option<String>,
}

/// Parse a `cx://<vault>/<item>/<field>` (or 4-segment `section/field`) reference URI.
/// Rejects empty segments, path traversal (`..`), and unknown schemes with `CliExitCode::UsageOrValidation`.
pub fn parse_secret_reference(raw: &str) -> Result<SecretReference, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("secret reference URI must not be empty"));
    }

    let Some(rest) = trimmed.strip_prefix(SECRET_REF_SCHEME) else {
        return Err(CliError::usage(format!(
            "invalid secret reference '{trimmed}': expected scheme '{SECRET_REF_SCHEME}'"
        )));
    };

    if rest.contains('#') {
        return Err(CliError::usage(
            "secret reference URI must not contain a '#' fragment",
        ));
    }

    let (path_part, query_part) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };

    let mut totp_attribute = false;
    if let Some(query) = query_part {
        if query.is_empty() {
            return Err(CliError::usage(
                "secret reference query string must not be empty",
            ));
        }
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                return Err(CliError::usage(format!(
                    "malformed secret reference query parameter '{pair}'; expected key=value"
                )));
            };
            if key.eq_ignore_ascii_case("attribute") {
                if value.eq_ignore_ascii_case("otp") || value.eq_ignore_ascii_case("totp") {
                    totp_attribute = true;
                } else {
                    return Err(CliError::usage(format!(
                        "unsupported secret reference attribute '{value}'; supported: otp"
                    )));
                }
            } else {
                return Err(CliError::usage(format!(
                    "unsupported secret reference query parameter '{key}'"
                )));
            }
        }
    }

    let raw_segments: Vec<&str> = path_part.split('/').collect();
    if raw_segments.len() != 3 && raw_segments.len() != 4 {
        return Err(CliError::usage(
            "secret reference must have 3 or 4 path segments: cx://<vault>/<item>/<field> or cx://<vault>/<item>/<section>/<field>",
        ));
    }

    let mut decoded_segments = Vec::with_capacity(raw_segments.len());
    for (idx, seg) in raw_segments.iter().enumerate() {
        let decoded = validate_and_decode_segment(seg, idx)?;
        decoded_segments.push(decoded);
    }

    let (vault, item, section, field) = match decoded_segments.len() {
        3 => {
            let mut iter = decoded_segments.into_iter();
            let vault = iter
                .next()
                .ok_or_else(|| CliError::usage("missing vault segment"))?;
            let item = iter
                .next()
                .ok_or_else(|| CliError::usage("missing item segment"))?;
            let field = iter
                .next()
                .ok_or_else(|| CliError::usage("missing field segment"))?;
            (vault, item, None, field)
        }
        4 => {
            let mut iter = decoded_segments.into_iter();
            let vault = iter
                .next()
                .ok_or_else(|| CliError::usage("missing vault segment"))?;
            let item = iter
                .next()
                .ok_or_else(|| CliError::usage("missing item segment"))?;
            let section = iter
                .next()
                .ok_or_else(|| CliError::usage("missing section segment"))?;
            let field = iter
                .next()
                .ok_or_else(|| CliError::usage("missing field segment"))?;
            (vault, item, Some(section), field)
        }
        _ => {
            return Err(CliError::usage(
                "secret reference must have 3 or 4 path segments",
            ));
        }
    };

    Ok(SecretReference {
        vault,
        item,
        section,
        field,
        totp_attribute,
    })
}

/// Resolve a field from a decrypted [`VaultItem`] (supports `username`, `password`, `totp`/`otp`,
/// `notes`, `api_secret`/`secret`, `key_id`, `ssh_public_key`, `ssh_private_key`, card fields,
/// identity fields, and case-insensitive custom field labels).
pub fn resolve_field_on_item(
    item: &VaultItem,
    reference: &SecretReference,
    now_unix_secs: u64,
) -> Result<SecretString, CliError> {
    let field_raw = reference.field.trim();
    if field_raw.is_empty() {
        return Err(CliError::usage("secret reference field must not be empty"));
    }

    let normalized_field = normalize_field_key(field_raw);

    // 1. Live TOTP computation (`?attribute=otp` or `totp`/`otp` field name).
    if reference.totp_attribute || is_totp_field_key(&normalized_field) {
        if let Some(code) = resolve_totp_field(item, reference, &normalized_field, now_unix_secs)? {
            return Ok(code);
        }
        if reference.totp_attribute {
            return Err(CliError::not_found(format!(
                "TOTP attribute not available for field '{}' on item '{}'",
                reference.field, item.metadata.title
            )));
        }
    }

    // 2. If a section is specified, prefer section-scoped custom fields first
    //    (e.g. `Section/Field`, `Section.Field`, `Section: Field`).
    if let Some(ref section) = reference.section {
        if let Some(found) = find_sectioned_custom_field(item, section, field_raw) {
            return Ok(found);
        }
        if !is_builtin_section_alias(section) {
            // Also tolerate direct custom field label match if no sectioned prefix exists
            // only when section matches a standard category; otherwise reject unknown section.
            return Err(CliError::not_found(format!(
                "field '{section}/{}' was not found on item '{}'",
                reference.field, item.metadata.title
            )));
        }
    }

    // 3. Built-in fields by item type.
    if let Some(found) = resolve_builtin_field(item, &normalized_field) {
        return Ok(found);
    }

    // 4. Case-insensitive custom field label match.
    if let Some(found) = find_custom_field(item, field_raw) {
        return Ok(found);
    }

    Err(CliError::not_found(format!(
        "field '{}' was not found on item '{}'",
        reference.field, item.metadata.title
    )))
}

/// Resolve a [`SecretReference`] against an open [`ArxiphVault`] (verifying vault name/ID match
/// when `reference.vault != "*"` and resolving `reference.item` via `commands::resolve_item_id`).
pub async fn resolve_secret_reference(
    vault: &ArxiphVault,
    reference: &SecretReference,
    now_unix_secs: u64,
) -> Result<SecretString, CliError> {
    if vault.is_locked() {
        return Err(CliError::from_store(StoreError::Locked));
    }

    if !vault_matches_selector(vault, &reference.vault) {
        return Err(CliError::not_found(format!(
            "vault '{}' does not match opened vault (pass --vault <PATH> or use '*' as vault selector)",
            reference.vault
        )));
    }

    let item_id = resolve_item_id(vault, &reference.item).await?;
    let item = vault.get_item(item_id).await?;
    resolve_field_on_item(&item, reference, now_unix_secs)
}

/// Execute `arx read`.
pub async fn run_read(args: ReadArgs) -> Result<CommandOutput, CliError> {
    // Validate reference & file mode before opening/unlocking vault.
    let _ = parse_secret_reference(&args.reference)?;
    if let Some(ref mode_str) = args.file_mode {
        let _ = parse_octal_file_mode(mode_str)?;
    }

    let vault_path = resolve_vault_path(args.vault.as_deref())?;
    let vault = open_and_unlock_vault(&vault_path, true).await?;
    let result = execute_read(&vault, &args, now_unix_secs()).await;
    vault.close().await;
    result
}

/// Testable core implementation of `arx read` against an already-open [`ArxiphVault`].
pub async fn execute_read(
    vault: &ArxiphVault,
    args: &ReadArgs,
    now_unix_secs: u64,
) -> Result<CommandOutput, CliError> {
    let reference = parse_secret_reference(&args.reference)?;
    let mode = match args.file_mode.as_deref() {
        Some(raw) => Some(parse_octal_file_mode(raw)?),
        None => None,
    };

    let audit_item_id = if !vault.is_locked() && vault_matches_selector(vault, &reference.vault) {
        resolve_item_id(vault, &reference.item).await.ok()
    } else {
        None
    };
    enforce_cli_seat_secret_access(
        vault,
        args.seat.as_deref(),
        audit_item_id,
        &reference.field,
        "arx read",
    )
    .await?;

    let secret = resolve_secret_reference(vault, &reference, now_unix_secs).await?;

    if let Some(ref out_path) = args.out_file {
        write_secret_file_atomic(out_path, secret.expose_secret().as_bytes(), mode)?;
        return Ok(CommandOutput::stdout(String::new()));
    }

    Ok(CommandOutput::stdout(secret.expose_secret().to_owned()))
}

fn validate_and_decode_segment(raw: &str, segment_index: usize) -> Result<String, CliError> {
    let label = match segment_index {
        0 => "vault",
        1 => "item",
        2 => "field/section",
        _ => "field",
    };

    if raw.is_empty() || raw.trim().is_empty() {
        return Err(CliError::usage(format!(
            "secret reference {label} segment must not be empty"
        )));
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(CliError::usage(format!(
            "secret reference {label} segment must not contain path traversal ('..')"
        )));
    }

    let decoded = percent_decode_segment(raw)?;
    if decoded.is_empty() || decoded.trim().is_empty() {
        return Err(CliError::usage(format!(
            "secret reference {label} segment must not be empty"
        )));
    }
    if decoded == "." || decoded == ".." || decoded.contains("..") {
        return Err(CliError::usage(format!(
            "secret reference {label} segment must not contain path traversal ('..')"
        )));
    }
    if decoded.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(CliError::usage(format!(
            "secret reference {label} segment contains disallowed control characters"
        )));
    }

    Ok(decoded)
}

fn percent_decode_segment(raw: &str) -> Result<String, CliError> {
    if !raw.contains('%') {
        return Ok(raw.to_owned());
    }

    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CliError::usage(format!(
                    "truncated percent-encoding in secret reference segment '{raw}'"
                )));
            }
            let hi = decode_hex_nibble(bytes[i + 1]).ok_or_else(|| {
                CliError::usage(format!(
                    "invalid percent-encoding in secret reference segment '{raw}'"
                ))
            })?;
            let lo = decode_hex_nibble(bytes[i + 2]).ok_or_else(|| {
                CliError::usage(format!(
                    "invalid percent-encoding in secret reference segment '{raw}'"
                ))
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).map_err(|_| {
        CliError::usage(format!(
            "percent-decoded secret reference segment '{raw}' is not valid UTF-8"
        ))
    })
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_field_key(raw: &str) -> String {
    raw.trim()
        .chars()
        .map(|c| match c {
            '-' | ' ' => '_',
            other => other.to_ascii_lowercase(),
        })
        .collect()
}

fn is_totp_field_key(normalized: &str) -> bool {
    matches!(
        normalized,
        "totp" | "otp" | "one_time_password" | "onetimepassword" | "authenticator"
    )
}

fn is_builtin_section_alias(section: &str) -> bool {
    let norm = normalize_field_key(section);
    matches!(
        norm.as_str(),
        "default"
            | "details"
            | "login"
            | "credentials"
            | "card"
            | "payment"
            | "identity"
            | "address"
            | "ssh"
            | "ssh_key"
            | "api"
            | "api_credential"
            | "passkey"
            | "notes"
            | "security"
            | "custom"
            | "custom_fields"
    )
}

fn resolve_totp_field(
    item: &VaultItem,
    reference: &SecretReference,
    normalized_field: &str,
    now_unix_secs: u64,
) -> Result<Option<SecretString>, CliError> {
    // When the field targets the item's primary TOTP (or generic `totp`/`otp` field),
    // compute directly from `LoginItem::totp`.
    if is_totp_field_key(normalized_field)
        && let ItemContent::Login(login) = &item.payload.content
        && let Some(ref totp) = login.totp
    {
        let code = totp
            .code_at(now_unix_secs)
            .map_err(|err| CliError::general(format!("failed computing TOTP code: {err}")))?;
        return Ok(Some(code.code));
    }

    // If a specific custom field holds an `otpauth://` URI or TOTP secret, evaluate it.
    let candidate = if let Some(ref section) = reference.section {
        find_sectioned_custom_field(item, section, &reference.field)
            .or_else(|| find_custom_field(item, &reference.field))
    } else {
        find_custom_field(item, &reference.field)
    };

    if let Some(secret_val) = candidate {
        let raw = secret_val.expose_secret().trim();
        let totp = if raw.starts_with("otpauth://") {
            TotpSecret::from_otpauth_uri(raw)
        } else {
            TotpSecret::from_base32(
                raw,
                TotpAlgorithm::Sha1,
                DEFAULT_DIGITS,
                DEFAULT_PERIOD_SECS,
                None,
                None,
            )
        }
        .map_err(|err| {
            CliError::usage(format!(
                "field '{}' is not a valid TOTP secret: {err}",
                reference.field
            ))
        })?;
        let code = totp
            .code_at(now_unix_secs)
            .map_err(|err| CliError::general(format!("failed computing TOTP code: {err}")))?;
        return Ok(Some(code.code));
    }

    // Fallback: if `?attribute=otp` was passed against a login item with a configured TOTP
    // (e.g. `cx://personal/GitHub/one-time-password?attribute=otp`), return the item's TOTP.
    if reference.totp_attribute
        && let ItemContent::Login(login) = &item.payload.content
        && let Some(ref totp) = login.totp
    {
        let code = totp
            .code_at(now_unix_secs)
            .map_err(|err| CliError::general(format!("failed computing TOTP code: {err}")))?;
        return Ok(Some(code.code));
    }

    Ok(None)
}

fn resolve_builtin_field(item: &VaultItem, key: &str) -> Option<SecretString> {
    if key == "title" || key == "name" {
        return Some(secret_string(item.metadata.title.clone()));
    }
    if key == "notes" || key == "notes_plain" || key == "note" {
        if let Some(ref notes) = item.payload.notes {
            return Some(notes.clone());
        }
        if let ItemContent::SecureNote(note) = &item.payload.content {
            return Some(note.body.clone());
        }
        return None;
    }

    match (&item.payload.content, key) {
        // Login
        (ItemContent::Login(l), "username" | "user") => l.username.clone().map(secret_string),
        (ItemContent::Login(l), "password" | "pass") => l.password.clone(),
        (ItemContent::Login(l), "uri" | "url" | "website") => {
            l.uris.first().map(|u| secret_string(u.uri.clone()))
        }
        (ItemContent::Login(l), "totp_uri" | "otpauth") => {
            l.totp.as_ref().map(|t| t.to_otpauth_uri())
        }

        // Secure Note
        (ItemContent::SecureNote(n), "body" | "text" | "content") => Some(n.body.clone()),

        // Payment Card
        (ItemContent::Card(c), "cardholder" | "cardholder_name" | "name_on_card") => {
            c.cardholder_name.clone().map(secret_string)
        }
        (ItemContent::Card(c), "brand" | "card_brand") => c.brand.clone().map(secret_string),
        (ItemContent::Card(c), "number" | "card_number" | "pan") => c.number.clone(),
        (ItemContent::Card(c), "last_four" | "last4") => c.display_last_four().map(secret_string),
        (ItemContent::Card(c), "exp_month" | "expiry_month" | "expiration_month") => {
            c.exp_month.map(|m| secret_string(format!("{m:02}")))
        }
        (ItemContent::Card(c), "exp_year" | "expiry_year" | "expiration_year") => {
            c.exp_year.map(|y| secret_string(y.to_string()))
        }
        (ItemContent::Card(c), "expiry" | "expiration") => match (c.exp_month, c.exp_year) {
            (Some(m), Some(y)) => Some(secret_string(format!("{m:02}/{y}"))),
            _ => None,
        },
        (ItemContent::Card(c), "cvv" | "cvc" | "cid" | "security_code") => c.security_code.clone(),
        (ItemContent::Card(c), "pin") => c.pin.clone(),
        (ItemContent::Card(c), "billing_address") => c.billing_address.clone().map(secret_string),

        // Identity
        (ItemContent::Identity(i), "full_name") => i.full_name().map(secret_string),
        (ItemContent::Identity(i), "first_name") => i.first_name.clone().map(secret_string),
        (ItemContent::Identity(i), "middle_name") => i.middle_name.clone().map(secret_string),
        (ItemContent::Identity(i), "last_name") => i.last_name.clone().map(secret_string),
        (ItemContent::Identity(i), "identity_title" | "prefix") => {
            i.title.clone().map(secret_string)
        }
        (ItemContent::Identity(i), "company" | "organization") => {
            i.company.clone().map(secret_string)
        }
        (ItemContent::Identity(i), "username" | "user") => i.username.clone().map(secret_string),
        (ItemContent::Identity(i), "email") => i.email.clone().map(secret_string),
        (ItemContent::Identity(i), "phone") => i.phone.clone().map(secret_string),
        (ItemContent::Identity(i), "address1" | "address") => i.address1.clone().map(secret_string),
        (ItemContent::Identity(i), "address2") => i.address2.clone().map(secret_string),
        (ItemContent::Identity(i), "address3") => i.address3.clone().map(secret_string),
        (ItemContent::Identity(i), "city") => i.city.clone().map(secret_string),
        (ItemContent::Identity(i), "state") => i.state.clone().map(secret_string),
        (ItemContent::Identity(i), "postal_code" | "zip") => {
            i.postal_code.clone().map(secret_string)
        }
        (ItemContent::Identity(i), "country") => i.country.clone().map(secret_string),
        (ItemContent::Identity(i), "ssn") => i.ssn.clone(),
        (ItemContent::Identity(i), "passport" | "passport_number") => i.passport_number.clone(),
        (ItemContent::Identity(i), "license" | "license_number") => i.license_number.clone(),
        (ItemContent::Identity(i), "birth_date" | "dob") => i.birth_date.clone().map(secret_string),

        // SSH Key
        (ItemContent::SshKey(s), "ssh_private_key" | "private_key") => Some(s.private_key.clone()),
        (ItemContent::SshKey(s), "ssh_public_key" | "public_key") => {
            Some(secret_string(s.public_key.clone()))
        }
        (ItemContent::SshKey(s), "fingerprint" | "ssh_fingerprint") => {
            Some(secret_string(s.fingerprint.clone()))
        }
        (ItemContent::SshKey(s), "passphrase") => s.passphrase.clone(),
        (ItemContent::SshKey(s), "comment") => s.comment.clone().map(secret_string),

        // API Credential
        (ItemContent::ApiCredential(a), "service") => a.service.clone().map(secret_string),
        (ItemContent::ApiCredential(a), "endpoint" | "url" | "uri") => a
            .endpoint
            .clone()
            .or_else(|| a.uris.first().map(|u| u.uri.clone()))
            .map(secret_string),
        (ItemContent::ApiCredential(a), "key_id" | "api_key_id" | "client_id" | "username") => {
            a.key_id.clone().map(secret_string)
        }
        (
            ItemContent::ApiCredential(a),
            "api_secret" | "secret" | "token" | "password" | "credential",
        ) => Some(a.secret.clone()),
        (ItemContent::ApiCredential(a), "secondary_secret" | "webhook_secret") => {
            a.secondary_secret.clone()
        }

        // Passkey
        (ItemContent::Passkey(p), "rp_id") => Some(secret_string(p.passkey.rp_id.clone())),
        (ItemContent::Passkey(p), "rp_name") => p.passkey.rp_name.clone().map(secret_string),
        (ItemContent::Passkey(p), "user_name" | "username") => {
            p.passkey.user_name.clone().map(secret_string)
        }
        (ItemContent::Passkey(p), "display_name") => {
            p.passkey.display_name.clone().map(secret_string)
        }

        _ => None,
    }
}

fn resolve_linked_field(item: &VaultItem, target: &LinkedFieldTarget) -> Option<SecretString> {
    let key = match target {
        LinkedFieldTarget::LoginUsername => "username",
        LinkedFieldTarget::LoginPassword => "password",
        LinkedFieldTarget::CardCardholderName => "cardholder_name",
        LinkedFieldTarget::CardExpMonth => "exp_month",
        LinkedFieldTarget::CardExpYear => "exp_year",
        LinkedFieldTarget::CardSecurityCode => "security_code",
        LinkedFieldTarget::CardBrand => "brand",
        LinkedFieldTarget::CardNumber => "number",
        LinkedFieldTarget::IdentityTitle => "identity_title",
        LinkedFieldTarget::IdentityMiddleName => "middle_name",
        LinkedFieldTarget::IdentityAddress1 => "address1",
        LinkedFieldTarget::IdentityAddress2 => "address2",
        LinkedFieldTarget::IdentityAddress3 => "address3",
        LinkedFieldTarget::IdentityCity => "city",
        LinkedFieldTarget::IdentityState => "state",
        LinkedFieldTarget::IdentityPostalCode => "postal_code",
        LinkedFieldTarget::IdentityCountry => "country",
        LinkedFieldTarget::IdentityCompany => "company",
        LinkedFieldTarget::IdentityEmail => "email",
        LinkedFieldTarget::IdentityPhone => "phone",
        LinkedFieldTarget::IdentitySsn => "ssn",
        LinkedFieldTarget::IdentityUsername => "username",
        LinkedFieldTarget::IdentityPassportNumber => "passport_number",
        LinkedFieldTarget::IdentityLicenseNumber => "license_number",
        LinkedFieldTarget::IdentityFirstName => "first_name",
        LinkedFieldTarget::IdentityLastName => "last_name",
        LinkedFieldTarget::IdentityFullName => "full_name",
        LinkedFieldTarget::Other(other) => return Some(secret_string(other.clone())),
    };
    resolve_builtin_field(item, key)
}

fn extract_custom_field_value(item: &VaultItem, value: &CustomFieldValue) -> Option<SecretString> {
    match value {
        CustomFieldValue::Text(s) => Some(secret_string(s.clone())),
        CustomFieldValue::Hidden(sec) => Some(sec.clone()),
        CustomFieldValue::Boolean(b) => Some(secret_string(b.to_string())),
        CustomFieldValue::Linked(target) => resolve_linked_field(item, target)
            .or_else(|| Some(secret_string(format!("{target:?}")))),
    }
}

fn find_sectioned_custom_field(
    item: &VaultItem,
    section: &str,
    field: &str,
) -> Option<SecretString> {
    let sec = section.trim();
    let fld = field.trim();
    let candidates = [
        format!("{sec}/{fld}"),
        format!("{sec}.{fld}"),
        format!("{sec}: {fld}"),
        format!("{sec}:{fld}"),
    ];
    for cf in &item.payload.custom_fields {
        let cf_name = cf.name.trim();
        if candidates
            .iter()
            .any(|cand| cf_name.eq_ignore_ascii_case(cand))
        {
            return extract_custom_field_value(item, &cf.value);
        }
    }
    None
}

fn find_custom_field(item: &VaultItem, field: &str) -> Option<SecretString> {
    let fld = field.trim();
    for cf in &item.payload.custom_fields {
        if cf.name.trim().eq_ignore_ascii_case(fld) {
            return extract_custom_field_value(item, &cf.value);
        }
    }
    None
}

fn vault_matches_selector(vault: &ArxiphVault, selector: &str) -> bool {
    if selector == "*" {
        return true;
    }
    if vault.vault_id().to_string().eq_ignore_ascii_case(selector) {
        return true;
    }
    if vault
        .privatebase()
        .database_name()
        .eq_ignore_ascii_case(selector)
    {
        return true;
    }
    if let Ok(res) = vault.privatebase().query(
        "SELECT vault_name FROM vault_meta ORDER BY created_at_ms ASC, vault_id ASC LIMIT 1",
        (),
    ) && let Some(row) = res.rows.first()
        && let Some(meta_name) = row.as_str(0)
        && meta_name.eq_ignore_ascii_case(selector)
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit::CliExitCode;

    #[test]
    fn parse_valid_three_and_four_segment_references() {
        let r3 = parse_secret_reference("cx://personal/GitHub/password").unwrap();
        assert_eq!(r3.vault, "personal");
        assert_eq!(r3.item, "GitHub");
        assert_eq!(r3.section, None);
        assert_eq!(r3.field, "password");
        assert!(!r3.totp_attribute);

        let r4 = parse_secret_reference("cx://Work/AWS%20Prod/Credentials/api_secret").unwrap();
        assert_eq!(r4.vault, "Work");
        assert_eq!(r4.item, "AWS Prod");
        assert_eq!(r4.section.as_deref(), Some("Credentials"));
        assert_eq!(r4.field, "api_secret");
        assert!(!r4.totp_attribute);

        let otp = parse_secret_reference("cx://*/GitHub/totp?attribute=otp").unwrap();
        assert_eq!(otp.vault, "*");
        assert!(otp.totp_attribute);
    }

    #[test]
    fn parse_rejects_invalid_schemes_empty_segments_and_traversal() {
        for bad in [
            "",
            "op://personal/GitHub/password",
            "https://personal/GitHub/password",
            "cx://personal/GitHub",
            "cx://personal/GitHub/a/b/c",
            "cx:///GitHub/password",
            "cx://personal//password",
            "cx://personal/GitHub/",
            "cx://personal/../password",
            "cx://personal/GitHub/..",
            "cx://personal/GitHub/%2e%2e",
            "cx://personal/GitHub/password?unknown=1",
            "cx://personal/GitHub/password?attribute=nope",
            "cx://personal/GitHub/password#frag",
        ] {
            let err = parse_secret_reference(bad)
                .err()
                .unwrap_or_else(|| panic!("expected error for '{bad}'"));
            assert_eq!(err.exit_code, CliExitCode::UsageOrValidation);
        }
    }
}
