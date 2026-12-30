// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Portable generic RFC 4180 CSV vault exporter with spreadsheet formula-injection neutralization
//! (`Seam W10-S3` / `G26`).
//!
//! Strictly in-memory: all intermediate buffers are wrapped in [`zeroize::Zeroizing`] and
//! returned as [`cipharx_crypto::SecretBytes`].

use std::borrow::Cow;
use std::fmt::Write as _;

use cipharx_core::ItemType;
use cipharx_core::item::{ItemContent, LoginUri, VaultItem};
use cipharx_crypto::secret::{ExposeSecret, SecretBytes, secret_bytes};
use zeroize::Zeroizing;

use crate::error::ImportError;

/// Canonical header row for generic CSV vault exports.
const GENERIC_CSV_HEADERS: [&str; 9] = [
    "type", "name", "url", "username", "password", "totp", "notes", "tags", "favorite",
];

/// Neutralize spreadsheet formula-injection payloads (OWASP CSV Injection) on untrusted text
/// cells by prepending a single quote `'` when the cell starts with (or begins after leading
/// ASCII whitespace with) `=`, `+`, `-`, `@`, `\t`, or `\r`.
///
/// Safe ordinary text is borrowed zero-copy via [`Cow::Borrowed`].
#[must_use]
pub(crate) fn neutralize_csv_injection(value: &str) -> Cow<'_, str> {
    let first_non_space = value.bytes().find(|&b| b != b' ');
    let starts_dangerous = value
        .as_bytes()
        .first()
        .is_some_and(|&b| is_formula_trigger(b))
        || first_non_space.is_some_and(is_formula_trigger);

    if starts_dangerous {
        let mut escaped = String::with_capacity(value.len() + 1);
        escaped.push('\'');
        escaped.push_str(value);
        Cow::Owned(escaped)
    } else {
        Cow::Borrowed(value)
    }
}

const fn is_formula_trigger(byte: u8) -> bool {
    matches!(byte, b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
}

/// Export CiphArx [`VaultItem`]s to a portable RFC 4180 CSV byte buffer strictly in RAM
/// (`Seam W10-S3` / `G26`).
///
/// Applies [`neutralize_csv_injection`] to plain metadata columns (`name`, `url`, `username`,
/// `notes`, `tags`) while preserving `password` and `totp` verbatim so exported credentials are
/// never silently corrupted.
pub fn export_generic_csv(items: &[VaultItem]) -> Result<SecretBytes, ImportError> {
    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
    writer
        .write_record(GENERIC_CSV_HEADERS)
        .map_err(csv_io_err)?;

    for item in items {
        let item_type = item_type_slug(item.item_type());
        let tags = item.metadata.tags.join(", ");
        let favorite = if item.metadata.favorite { "1" } else { "0" };

        let (url, username, password, totp, notes) = extract_generic_row(item);

        let safe_name = neutralize_csv_injection(&item.metadata.title);
        let safe_url = neutralize_csv_injection(&url);
        let safe_username = neutralize_csv_injection(&username);
        let safe_notes = Zeroizing::new(neutralize_csv_injection(&notes).into_owned());
        let safe_tags = neutralize_csv_injection(&tags);

        writer
            .write_record([
                item_type,
                safe_name.as_ref(),
                safe_url.as_ref(),
                safe_username.as_ref(),
                password.as_str(),
                totp.as_str(),
                safe_notes.as_str(),
                safe_tags.as_ref(),
                favorite,
            ])
            .map_err(csv_io_err)?;
    }

    let mut raw = Zeroizing::new(
        writer
            .into_inner()
            .map_err(|err| ImportError::Io(err.into_error()))?,
    );
    Ok(secret_bytes(std::mem::take(&mut *raw)))
}

fn item_type_slug(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "login",
        ItemType::SecureNote => "secure_note",
        ItemType::Card => "card",
        ItemType::Identity => "identity",
        ItemType::SshKey => "ssh_key",
        ItemType::ApiCredential => "api_credential",
        ItemType::Passkey => "passkey",
    }
}

fn extract_generic_row(
    item: &VaultItem,
) -> (
    String,
    String,
    Zeroizing<String>,
    Zeroizing<String>,
    Zeroizing<String>,
) {
    let base_notes = item
        .payload
        .notes
        .as_ref()
        .map(ExposeSecret::expose_secret)
        .unwrap_or("");

    match &item.payload.content {
        ItemContent::Login(login) => {
            let url = primary_uri(&login.uris, &item.metadata.uris);
            let username = login.username.clone().unwrap_or_default();
            let password = Zeroizing::new(
                login
                    .password
                    .as_ref()
                    .map(|p| p.expose_secret().to_owned())
                    .unwrap_or_default(),
            );
            let totp = Zeroizing::new(
                login
                    .totp
                    .as_ref()
                    .map(|t| t.to_otpauth_uri().expose_secret().to_owned())
                    .unwrap_or_default(),
            );
            (
                url,
                username,
                password,
                totp,
                Zeroizing::new(base_notes.to_owned()),
            )
        }
        ItemContent::SecureNote(note) => {
            let mut combined = Zeroizing::new(note.body.expose_secret().to_owned());
            if !base_notes.is_empty() && base_notes != combined.as_str() {
                if !combined.is_empty() {
                    combined.push_str("\n\n");
                }
                combined.push_str(base_notes);
            }
            (
                String::new(),
                String::new(),
                Zeroizing::new(String::new()),
                Zeroizing::new(String::new()),
                combined,
            )
        }
        ItemContent::Card(card) => {
            let mut notes = Zeroizing::new(String::new());
            if let Some(ref holder) = card.cardholder_name {
                writeln!(&mut *notes, "Cardholder: {holder}").ok();
            }
            if let Some(ref brand) = card.brand {
                writeln!(&mut *notes, "Brand: {brand}").ok();
            }
            if let Some(ref number) = card.number {
                writeln!(&mut *notes, "Number: {}", number.expose_secret()).ok();
            }
            if let (Some(m), Some(y)) = (card.exp_month, card.exp_year) {
                writeln!(&mut *notes, "Expires: {m:02}/{y}").ok();
            }
            if let Some(ref code) = card.security_code {
                writeln!(&mut *notes, "CVV: {}", code.expose_secret()).ok();
            }
            if let Some(ref pin) = card.pin {
                writeln!(&mut *notes, "PIN: {}", pin.expose_secret()).ok();
            }
            if !base_notes.is_empty() {
                notes.push_str(base_notes);
            }
            (
                String::new(),
                card.cardholder_name.clone().unwrap_or_default(),
                Zeroizing::new(String::new()),
                Zeroizing::new(String::new()),
                notes,
            )
        }
        ItemContent::Identity(id) => {
            let mut notes = Zeroizing::new(String::new());
            if let Some(name) = id.full_name() {
                writeln!(&mut *notes, "Name: {name}").ok();
            }
            if let Some(ref email) = id.email {
                writeln!(&mut *notes, "Email: {email}").ok();
            }
            if let Some(ref phone) = id.phone {
                writeln!(&mut *notes, "Phone: {phone}").ok();
            }
            if let Some(ref ssn) = id.ssn {
                writeln!(&mut *notes, "SSN: {}", ssn.expose_secret()).ok();
            }
            if let Some(ref passport) = id.passport_number {
                writeln!(&mut *notes, "Passport: {}", passport.expose_secret()).ok();
            }
            if let Some(ref license) = id.license_number {
                writeln!(&mut *notes, "License: {}", license.expose_secret()).ok();
            }
            if !base_notes.is_empty() {
                notes.push_str(base_notes);
            }
            (
                String::new(),
                id.username
                    .clone()
                    .or_else(|| id.email.clone())
                    .unwrap_or_default(),
                Zeroizing::new(String::new()),
                Zeroizing::new(String::new()),
                notes,
            )
        }
        ItemContent::SshKey(ssh) => {
            let mut notes = Zeroizing::new(String::new());
            writeln!(&mut *notes, "Fingerprint: {}", ssh.fingerprint).ok();
            writeln!(&mut *notes, "Public Key: {}", ssh.public_key).ok();
            writeln!(
                &mut *notes,
                "Private Key:\n{}",
                ssh.private_key.expose_secret()
            )
            .ok();
            if !base_notes.is_empty() {
                notes.push_str(base_notes);
            }
            (
                String::new(),
                ssh.comment.clone().unwrap_or_default(),
                Zeroizing::new(String::new()),
                Zeroizing::new(String::new()),
                notes,
            )
        }
        ItemContent::ApiCredential(api) => {
            let url = api
                .endpoint
                .clone()
                .unwrap_or_else(|| primary_uri(&api.uris, &item.metadata.uris));
            let username = api.key_id.clone().unwrap_or_default();
            let password = Zeroizing::new(api.secret.expose_secret().to_owned());
            let mut notes = Zeroizing::new(String::new());
            if let Some(ref svc) = api.service {
                writeln!(&mut *notes, "Service: {svc}").ok();
            }
            if let Some(ref sec) = api.secondary_secret {
                writeln!(&mut *notes, "Secondary Secret: {}", sec.expose_secret()).ok();
            }
            if !api.scopes.is_empty() {
                writeln!(&mut *notes, "Scopes: {}", api.scopes.join(", ")).ok();
            }
            if !base_notes.is_empty() {
                notes.push_str(base_notes);
            }
            (
                url,
                username,
                password,
                Zeroizing::new(String::new()),
                notes,
            )
        }
        ItemContent::Passkey(pk) => {
            let url = primary_uri(&pk.uris, &item.metadata.uris);
            let username = pk.passkey.user_name.clone().unwrap_or_default();
            let mut notes = Zeroizing::new(format!("Passkey RP ID: {}", pk.passkey.rp_id));
            if !base_notes.is_empty() {
                notes.push('\n');
                notes.push_str(base_notes);
            }
            (
                url,
                username,
                Zeroizing::new(String::new()),
                Zeroizing::new(String::new()),
                notes,
            )
        }
    }
}

fn primary_uri(primary: &[LoginUri], fallback: &[LoginUri]) -> String {
    let list = if primary.is_empty() {
        fallback
    } else {
        primary
    };
    list.first().map(|u| u.uri.clone()).unwrap_or_default()
}

fn csv_io_err(err: csv::Error) -> ImportError {
    ImportError::Io(std::io::Error::other(format!(
        "failed to write generic CSV export: {err}"
    )))
}

#[cfg(test)]
mod tests {
    use cipharx_core::ids::{ItemId, VaultId};
    use cipharx_core::item::{ItemMetadata, ItemPayload, LoginItem};
    use cipharx_crypto::secret::SecretString;

    use super::*;

    const NOW_MS: u64 = 1_798_588_800_000;

    #[test]
    fn neutralize_csv_injection_prefixes_formula_triggers_and_borrows_safe_text() {
        assert_eq!(neutralize_csv_injection("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(
            neutralize_csv_injection("+cmd|' /C calc'!A0"),
            "'+cmd|' /C calc'!A0"
        );
        assert_eq!(neutralize_csv_injection("-2+3"), "'-2+3");
        assert_eq!(neutralize_csv_injection("@SUM(1,2)"), "'@SUM(1,2)");
        assert_eq!(neutralize_csv_injection("\t=1+1"), "'\t=1+1");
        assert_eq!(neutralize_csv_injection("  =1+1"), "'  =1+1");
        assert!(matches!(
            neutralize_csv_injection("Normal Title"),
            Cow::Borrowed("Normal Title")
        ));
    }

    #[test]
    fn export_generic_csv_writes_rfc4180_and_preserves_passwords() {
        let vault_id = VaultId::new_v7(NOW_MS, [1; 10]);
        let mut meta = ItemMetadata::new(
            ItemId::new_v7(NOW_MS, [2; 10]),
            vault_id,
            ItemType::Login,
            "Acme, \"Corp\"",
            NOW_MS,
        );
        meta.tags = vec!["work".to_owned(), "prod".to_owned()];
        meta.favorite = true;

        let login = LoginItem {
            username: Some("alice@acme.example".to_owned()),
            password: Some(SecretString::from("+KeepExact=Password!")),
            uris: vec![LoginUri::new("https://acme.example/login", None)],
            ..LoginItem::default()
        };
        let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
        payload.notes = Some(SecretString::from("line 1\nline 2"));
        let item = VaultItem::new(meta, payload).expect("valid login");

        let exported = export_generic_csv(&[item]).expect("generic csv export");
        let mut reader = csv::ReaderBuilder::new().from_reader(exported.expose_secret());
        let headers: Vec<String> = reader
            .headers()
            .expect("headers")
            .iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(headers, GENERIC_CSV_HEADERS);

        let rows: Vec<csv::StringRecord> = reader
            .records()
            .collect::<Result<Vec<_>, _>>()
            .expect("valid rfc4180 rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(&rows[0][0], "login");
        assert_eq!(&rows[0][1], "Acme, \"Corp\"");
        assert_eq!(&rows[0][2], "https://acme.example/login");
        assert_eq!(&rows[0][3], "alice@acme.example");
        assert_eq!(&rows[0][4], "+KeepExact=Password!");
        assert_eq!(&rows[0][6], "line 1\nline 2");
        assert_eq!(&rows[0][7], "work, prod");
        assert_eq!(&rows[0][8], "1");
    }
}
