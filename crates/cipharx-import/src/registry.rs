// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Importer-source registry, non-secret structural format auto-detection, and unified parser
//! dispatch for every external password-manager and browser format supported by `cipharx-import`.
//!
//! New third-party formats plug into [`IMPORTER_SOURCES`] in one place so onboarding, Settings,
//! and CLI import flows stay automatically in sync without hardcoding any single manager.

use std::collections::HashSet;
use std::path::Path;

use cipharx_core::ids::VaultId;
use cipharx_crypto::secret::{ExposeSecret, SecretString};
use serde::Deserialize;

use crate::csv_generic::{CsvColumnKind, parse_generic_csv, parse_generic_csv_with_mapping};
use crate::error::ImportError;
use crate::model::{BrowserFlavor, ImportFormat, ImportedVaultBundle};
use crate::zip_guard::SafeZipContents;

/// Broad grouping for entries in [`IMPORTER_SOURCES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImporterCategory {
    PasswordManager,
    Browser,
    GenericStandard,
}

/// Static metadata describing one working inbound importer source plugged into CiphArx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImporterSourceDescriptor {
    /// Stable kebab-case identifier for widget keys and CLI/config references.
    pub id: &'static str,
    /// Underlying [`ImportFormat`] handled by this entry.
    pub format: ImportFormat,
    /// Full human-readable display name.
    pub name: &'static str,
    /// Concise display label for compact source-selector chips.
    pub short_name: &'static str,
    /// High-level source category.
    pub category: ImporterCategory,
    /// File extensions commonly associated with this format (lowercase, no leading dot).
    pub extensions: &'static [&'static str],
    /// Whether this format accepts or requires a decryption password.
    pub uses_password: bool,
    /// Whether this format supports interactive column-mapping preview before commit.
    pub supports_column_mapping: bool,
    /// Short honest summary of what this importer parses.
    pub note: &'static str,
}

/// Canonical registry of every external password-manager, browser, and portable format that
/// `cipharx-import` implements and tests end-to-end.
///
/// (`ImportFormat::PrivateBaseBackup` is intentionally excluded because it restores a complete
/// CiphArx/Private Base vault via the Lock Screen Recovery Kit dialog rather than importing from
/// another password manager.)
pub const IMPORTER_SOURCES: &[ImporterSourceDescriptor] = &[
    ImporterSourceDescriptor {
        id: "generic-csv",
        format: ImportFormat::GenericCsv,
        name: "Generic CSV",
        short_name: "Generic CSV",
        category: ImporterCategory::GenericStandard,
        extensions: &["csv", "tsv"],
        uses_password: false,
        supports_column_mapping: true,
        note: "Any password manager or spreadsheet CSV with column-mapping preview",
    },
    ImporterSourceDescriptor {
        id: "browser-auto",
        format: ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect),
        name: "Browser CSV (Chrome, Safari, Firefox, Edge)",
        short_name: "Browser CSV",
        category: ImporterCategory::Browser,
        extensions: &["csv"],
        uses_password: false,
        supports_column_mapping: false,
        note: "Auto-detects Chrome, Safari / Apple Passwords, Firefox, and Edge CSV exports",
    },
    ImporterSourceDescriptor {
        id: "1password-1pux",
        format: ImportFormat::OnePassword1Pux,
        name: "1Password (.1pux)",
        short_name: "1Password",
        category: ImporterCategory::PasswordManager,
        extensions: &["1pux"],
        uses_password: false,
        supports_column_mapping: false,
        note: "Unencrypted 1Password .1pux archive (logins, cards, notes, identities, SSH, attachments)",
    },
    ImporterSourceDescriptor {
        id: "keepass-kdbx",
        format: ImportFormat::KeePassKdbx,
        name: "KeePass (.kdbx)",
        short_name: "KeePass",
        category: ImporterCategory::PasswordManager,
        extensions: &["kdbx", "kdb"],
        uses_password: true,
        supports_column_mapping: false,
        note: "Encrypted KeePass 2.x / KeePassXC database (KDBX 3.1 and 4.x)",
    },
    ImporterSourceDescriptor {
        id: "bitwarden-json",
        format: ImportFormat::BitwardenJson,
        name: "Bitwarden JSON",
        short_name: "Bitwarden JSON",
        category: ImporterCategory::PasswordManager,
        extensions: &["json"],
        uses_password: false,
        supports_column_mapping: false,
        note: "Personal or organization unencrypted Bitwarden JSON export",
    },
    ImporterSourceDescriptor {
        id: "bitwarden-encrypted-json",
        format: ImportFormat::BitwardenEncryptedJson,
        name: "Bitwarden Encrypted JSON",
        short_name: "Bitwarden Enc. JSON",
        category: ImporterCategory::PasswordManager,
        extensions: &["json"],
        uses_password: true,
        supports_column_mapping: false,
        note: "Password-protected Bitwarden JSON export (PBKDF2 / Argon2id)",
    },
    ImporterSourceDescriptor {
        id: "bitwarden-csv",
        format: ImportFormat::BitwardenCsv,
        name: "Bitwarden CSV",
        short_name: "Bitwarden CSV",
        category: ImporterCategory::PasswordManager,
        extensions: &["csv"],
        uses_password: false,
        supports_column_mapping: false,
        note: "Personal or organization Bitwarden CSV export",
    },
    ImporterSourceDescriptor {
        id: "bitwarden-zip",
        format: ImportFormat::BitwardenZip,
        name: "Bitwarden ZIP",
        short_name: "Bitwarden ZIP",
        category: ImporterCategory::PasswordManager,
        extensions: &["zip"],
        uses_password: true,
        supports_column_mapping: false,
        note: "Bitwarden ZIP archive with data.json and attachments",
    },
    ImporterSourceDescriptor {
        id: "proton-zip",
        format: ImportFormat::ProtonPassZip,
        name: "Proton Pass (.zip / .json)",
        short_name: "Proton Pass",
        category: ImporterCategory::PasswordManager,
        extensions: &["zip", "json"],
        uses_password: false,
        supports_column_mapping: false,
        note: "Unencrypted Proton Pass ZIP or data.json export (including passkeys)",
    },
    ImporterSourceDescriptor {
        id: "dashlane-json",
        format: ImportFormat::DashlaneJson,
        name: "Dashlane JSON",
        short_name: "Dashlane JSON",
        category: ImporterCategory::PasswordManager,
        extensions: &["json"],
        uses_password: false,
        supports_column_mapping: false,
        note: "Dashlane JSON export (logins, cards, notes, identities)",
    },
    ImporterSourceDescriptor {
        id: "dashlane-csv",
        format: ImportFormat::DashlaneCsv,
        name: "Dashlane CSV",
        short_name: "Dashlane CSV",
        category: ImporterCategory::PasswordManager,
        extensions: &["csv"],
        uses_password: false,
        supports_column_mapping: false,
        note: "Dashlane CSV export",
    },
    ImporterSourceDescriptor {
        id: "fido-cxf",
        format: ImportFormat::FidoCxf,
        name: "FIDO CXF (.cxf / .json)",
        short_name: "FIDO CXF",
        category: ImporterCategory::GenericStandard,
        extensions: &["cxf", "json"],
        uses_password: false,
        supports_column_mapping: false,
        note: "FIDO Alliance Credential Exchange Format (including passkeys)",
    },
];

/// Return all registered third-party importer sources.
#[must_use]
pub const fn all_importer_sources() -> &'static [ImporterSourceDescriptor] {
    IMPORTER_SOURCES
}

/// Look up a registered [`ImporterSourceDescriptor`] by [`ImportFormat`].
#[must_use]
pub fn find_importer_source(format: ImportFormat) -> Option<&'static ImporterSourceDescriptor> {
    let lookup = match format {
        ImportFormat::BrowserCsv(_) => ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect),
        other => other,
    };
    IMPORTER_SOURCES.iter().find(|entry| entry.format == lookup)
}

/// Non-secret structural JSON probe used strictly for format detection without allocating secret
/// field values.
#[derive(Deserialize)]
struct JsonFormatProbe {
    #[serde(default)]
    encrypted: Option<bool>,
    #[serde(default, rename = "passwordProtected")]
    password_protected: Option<bool>,
    #[serde(default)]
    items: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    folders: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    collections: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    accounts: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    exporter: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    vaults: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "AUTHENTIFIANT")]
    dashlane_authentifiant: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "PAYMENTMEAN_CREDITCARD")]
    dashlane_cards: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "PAYMENTMEANS")]
    dashlane_payment_means: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "SECURENOTE")]
    dashlane_notes: Option<serde::de::IgnoredAny>,
    #[serde(default, rename = "SECURE_NOTES")]
    dashlane_secure_notes: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    credentials: Option<serde::de::IgnoredAny>,
}

/// Detect the most specific [`ImportFormat`] from file magic bytes, archive entry names, JSON
/// top-level keys, CSV column headers, and optional filename extension.
///
/// Performs strictly non-secret structural inspection in memory and returns `None` only when
/// `bytes` is empty or binary garbage with no recognized format.
#[must_use]
pub fn detect_import_format(bytes: &[u8], file_name: Option<&str>) -> Option<ImportFormat> {
    if bytes.is_empty() {
        return None;
    }

    let ext = file_name
        .and_then(|n| Path::new(n).extension().and_then(|e| e.to_str()))
        .map(str::to_ascii_lowercase);
    let ext_is = |target: &str| ext.as_deref() == Some(target);

    // 1. KeePass KDB / KDBX magic bytes (0x03D9A29A) or `.kdbx` / `.kdb` extension.
    if bytes.starts_with(&[0x03, 0xD9, 0xA2, 0x9A]) || ext_is("kdbx") || ext_is("kdb") {
        return Some(ImportFormat::KeePassKdbx);
    }

    // 2. 1Password `.1pux` extension.
    if ext_is("1pux") {
        return Some(ImportFormat::OnePassword1Pux);
    }

    // 3. OpenPGP armored or `.pgp`/`.gpg` archive (routes to Proton Pass actionable error).
    if ext_is("pgp") || ext_is("gpg") || bytes.starts_with(b"-----BEGIN PGP") {
        return Some(ImportFormat::ProtonPassZip);
    }

    // 4. ZIP archives: inspect entry names to distinguish 1Password `.1pux`, Proton Pass, and
    //    Bitwarden ZIP exports cleanly.
    if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || bytes.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || ext_is("zip")
    {
        if let Ok(zip_contents) = SafeZipContents::read_all(bytes, ImportFormat::BitwardenZip) {
            if zip_contents.get("export.data").is_some()
                || zip_contents.find_by_suffix("/export.data").is_some()
            {
                return Some(ImportFormat::OnePassword1Pux);
            }
            if let Some(data_json) = zip_contents
                .get("Proton Pass/data.json")
                .or_else(|| zip_contents.get("data.json"))
                .or_else(|| zip_contents.find_by_suffix("/data.json").map(|(_, v)| v))
                && let Ok(probe) = serde_json::from_slice::<JsonFormatProbe>(strip_utf8_bom_and_ws(
                    data_json.expose_secret(),
                ))
            {
                if probe.vaults.is_some() {
                    return Some(ImportFormat::ProtonPassZip);
                }
                if probe.items.is_some()
                    || probe.folders.is_some()
                    || probe.collections.is_some()
                    || probe.encrypted.is_some()
                {
                    return Some(ImportFormat::BitwardenZip);
                }
            }
            if zip_contents
                .entries
                .keys()
                .any(|k| k.to_ascii_lowercase().contains("proton"))
            {
                return Some(ImportFormat::ProtonPassZip);
            }
        }
        return Some(ImportFormat::BitwardenZip);
    }

    // 5. JSON documents (`{...}` or `.json` / `.cxf` extension).
    let trimmed = strip_utf8_bom_and_ws(bytes);
    if trimmed.starts_with(b"{") || ext_is("json") || ext_is("cxf") {
        if let Ok(probe) = serde_json::from_slice::<JsonFormatProbe>(trimmed) {
            if probe.encrypted == Some(true) {
                if probe.password_protected == Some(true) {
                    return Some(ImportFormat::BitwardenEncryptedJson);
                }
                if probe.vaults.is_some() {
                    return Some(ImportFormat::ProtonPassZip);
                }
                return Some(ImportFormat::BitwardenJson);
            }
            if probe.accounts.is_some() || probe.exporter.is_some() {
                return Some(ImportFormat::FidoCxf);
            }
            if probe.vaults.is_some() {
                return Some(ImportFormat::ProtonPassZip);
            }
            if probe.dashlane_authentifiant.is_some()
                || probe.dashlane_cards.is_some()
                || probe.dashlane_payment_means.is_some()
                || probe.dashlane_notes.is_some()
                || probe.dashlane_secure_notes.is_some()
                || (probe.credentials.is_some() && probe.items.is_none())
            {
                return Some(ImportFormat::DashlaneJson);
            }
            if probe.items.is_some() || probe.folders.is_some() || probe.collections.is_some() {
                return Some(ImportFormat::BitwardenJson);
            }
        }
        if ext_is("cxf") {
            return Some(ImportFormat::FidoCxf);
        }
        if trimmed.starts_with(b"{") {
            return Some(ImportFormat::BitwardenJson);
        }
    }

    // 6. Delimited CSV / TSV text exports detected from non-secret header columns.
    detect_csv_dialect(trimmed)
}

fn detect_csv_dialect(trimmed: &[u8]) -> Option<ImportFormat> {
    let first_line = trimmed
        .split(|&b| b == b'\n' || b == b'\r')
        .find(|line| !line.iter().all(u8::is_ascii_whitespace))?;

    let header_str = std::str::from_utf8(first_line).ok()?;
    if header_str.contains('\0') {
        return None;
    }

    let delimiter = if !header_str.contains(',') && header_str.contains('\t') {
        '\t'
    } else if !header_str.contains(',') && header_str.contains(';') {
        ';'
    } else {
        ','
    };

    let raw_cols: Vec<String> = header_str
        .split(delimiter)
        .map(|h| h.trim().trim_matches('"').trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if raw_cols.is_empty() {
        return None;
    }
    let cols: HashSet<&str> = raw_cols.iter().map(String::as_str).collect();

    // Bitwarden CSV signature
    if cols.contains("login_username")
        || cols.contains("login_password")
        || (cols.contains("type")
            && cols.contains("name")
            && (cols.contains("folder")
                || cols.contains("collections")
                || cols.contains("login_uri")))
    {
        return Some(ImportFormat::BitwardenCsv);
    }

    // Dashlane CSV signature
    if cols.contains("otpsecret")
        || cols.contains("username2")
        || cols.contains("username3")
        || (cols.contains("username")
            && cols.contains("password")
            && cols.contains("category")
            && cols.contains("url"))
    {
        return Some(ImportFormat::DashlaneCsv);
    }

    // Firefox CSV signature
    if cols.contains("httprealm")
        || cols.contains("formactionorigin")
        || cols.contains("timecreated")
    {
        return Some(ImportFormat::BrowserCsv(BrowserFlavor::Firefox));
    }

    // Safari / Apple Passwords CSV signature
    if cols.contains("otpauth")
        && cols.contains("title")
        && cols.contains("url")
        && cols.contains("username")
    {
        return Some(ImportFormat::BrowserCsv(BrowserFlavor::Safari));
    }

    // Chrome / Edge CSV exact signature (`name,url,username,password` with optional `note`)
    if cols.contains("name")
        && cols.contains("url")
        && cols.contains("username")
        && cols.contains("password")
        && cols.len() <= 5
        && raw_cols.iter().all(|c| {
            matches!(
                c.as_str(),
                "name" | "url" | "username" | "password" | "note"
            )
        })
    {
        return Some(ImportFormat::BrowserCsv(BrowserFlavor::Chrome));
    }

    // Generic CSV fallback (supports arbitrary headers + column-mapping preview)
    Some(ImportFormat::GenericCsv)
}

fn strip_utf8_bom_and_ws(bytes: &[u8]) -> &[u8] {
    let mut slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    while let Some((&first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

/// Parse an external password-manager or browser export in memory through the unified importer
/// registry, honoring an optional `csv_mapping` override for [`ImportFormat::GenericCsv`].
pub fn parse_with_registry(
    format: ImportFormat,
    bytes: &[u8],
    password: Option<&SecretString>,
    csv_mapping: Option<&[CsvColumnKind]>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let non_empty_password = password.filter(|pw| !pw.expose_secret().is_empty());
    match format {
        ImportFormat::BitwardenJson => {
            crate::bitwarden::parse_bitwarden_json(bytes, vault_id, now_ms)
        }
        ImportFormat::BitwardenEncryptedJson => match non_empty_password {
            Some(pw) => {
                crate::bitwarden::parse_bitwarden_encrypted_json(bytes, pw, vault_id, now_ms)
            }
            None => match crate::bitwarden::parse_bitwarden_json(bytes, vault_id, now_ms) {
                Err(ImportError::BitwardenAccountRestricted) => {
                    Err(ImportError::BitwardenAccountRestricted)
                }
                Err(ImportError::PasswordRequired { .. }) | Ok(_) => {
                    Err(ImportError::PasswordRequired {
                        format: ImportFormat::BitwardenEncryptedJson,
                    })
                }
                Err(other) => Err(other),
            },
        },
        ImportFormat::BitwardenCsv => {
            crate::bitwarden::parse_bitwarden_csv(bytes, vault_id, now_ms)
        }
        ImportFormat::BitwardenZip => {
            crate::bitwarden::parse_bitwarden_zip(bytes, non_empty_password, vault_id, now_ms)
        }
        ImportFormat::GenericCsv => match csv_mapping.filter(|m| !m.is_empty()) {
            Some(mapping) => parse_generic_csv_with_mapping(bytes, mapping, vault_id, now_ms),
            None => parse_generic_csv(bytes, vault_id, now_ms),
        },
        ImportFormat::KeePassKdbx => {
            crate::keepass::import_kdbx(bytes, non_empty_password, None, vault_id, now_ms)
        }
        ImportFormat::OnePassword1Pux => crate::onepassword::import_1pux(bytes, vault_id, now_ms),
        ImportFormat::ProtonPassZip => crate::proton::import_proton_zip(bytes, vault_id, now_ms),
        ImportFormat::DashlaneJson => crate::dashlane::import_dashlane_json(bytes, vault_id, now_ms),
        ImportFormat::DashlaneCsv => crate::dashlane::import_dashlane_csv(bytes, vault_id, now_ms),
        ImportFormat::BrowserCsv(flavor) => {
            crate::browser_csv::import_browser_csv(bytes, flavor, vault_id, now_ms)
        }
        ImportFormat::FidoCxf => crate::cxf::import_cxf_json(bytes, vault_id, now_ms),
        ImportFormat::PrivateBaseBackup => Err(ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            detail: "Private Base .privatebase-backup archives restore a complete vault via the Lock Screen Recovery Kit dialog."
                .to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write as _};

    use cipharx_core::ItemType;
    use cipharx_core::ids::VaultId;
    use cipharx_core::item::ItemContent;
    use cipharx_crypto::secret::ExposeSecret;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::csv_generic::{CSV_PREVIEW_SECRET_MASK, inspect_generic_csv};

    const NOW_MS: u64 = 1_767_052_800_000;

    fn test_vault_id() -> VaultId {
        VaultId::new_v7(NOW_MS, [0x24; 10])
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut cur);
            for (name, data) in entries {
                w.start_file(*name, SimpleFileOptions::default())
                    .expect("start entry");
                w.write_all(data).expect("write entry");
            }
            w.finish().expect("finish zip");
        }
        cur.into_inner()
    }

    #[test]
    fn registry_lists_all_supported_non_backup_sources_with_unique_ids() {
        let sources = all_importer_sources();
        assert!(sources.len() >= 10);
        let ids: HashSet<&str> = sources.iter().map(|s| s.id).collect();
        assert_eq!(ids.len(), sources.len());
        assert!(
            sources
                .iter()
                .any(|s| s.format == ImportFormat::GenericCsv && s.supports_column_mapping)
        );
        assert!(
            sources
                .iter()
                .any(|s| s.format == ImportFormat::OnePassword1Pux)
        );
        assert!(
            sources
                .iter()
                .any(|s| s.format == ImportFormat::KeePassKdbx)
        );
        assert!(
            sources
                .iter()
                .any(|s| s.format == ImportFormat::ProtonPassZip)
        );
        assert!(
            sources
                .iter()
                .any(|s| s.format == ImportFormat::DashlaneJson)
        );
        assert!(
            sources
                .iter()
                .any(|s| s.format == ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect))
        );
        assert!(sources.iter().any(|s| s.format == ImportFormat::FidoCxf));
        assert!(
            sources
                .iter()
                .all(|s| s.format != ImportFormat::PrivateBaseBackup)
        );
    }

    #[test]
    fn auto_detect_identifies_every_major_password_manager_and_browser_format() {
        // KeePass magic
        assert_eq!(
            detect_import_format(
                &[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5],
                Some("vault.kdbx")
            ),
            Some(ImportFormat::KeePassKdbx)
        );
        // 1Password 1PUX ZIP
        let onepux = make_zip(&[("export.data", br#"{"accounts":[]}"#)]);
        assert_eq!(
            detect_import_format(&onepux, Some("export.zip")),
            Some(ImportFormat::OnePassword1Pux)
        );
        // Proton Pass JSON
        assert_eq!(
            detect_import_format(br#"{"encrypted":false,"vaults":{}}"#, Some("data.json")),
            Some(ImportFormat::ProtonPassZip)
        );
        // Dashlane JSON
        assert_eq!(
            detect_import_format(br#"{"AUTHENTIFIANT":[]}"#, Some("dashlane.json")),
            Some(ImportFormat::DashlaneJson)
        );
        // FIDO CXF JSON
        assert_eq!(
            detect_import_format(
                br#"{"version":{"major":0,"minor":0},"exporter":"Other","accounts":[]}"#,
                Some("export.cxf")
            ),
            Some(ImportFormat::FidoCxf)
        );
        // Bitwarden JSON & Encrypted JSON
        assert_eq!(
            detect_import_format(br#"{"encrypted":false,"items":[]}"#, Some("export.json")),
            Some(ImportFormat::BitwardenJson)
        );
        assert_eq!(
            detect_import_format(
                br#"{"encrypted":true,"passwordProtected":true,"data":"abc"}"#,
                Some("enc.json")
            ),
            Some(ImportFormat::BitwardenEncryptedJson)
        );
        // Bitwarden CSV
        assert_eq!(
            detect_import_format(b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n", Some("a.csv")),
            Some(ImportFormat::BitwardenCsv)
        );
        // Firefox, Safari, Chrome Browser CSV
        assert_eq!(
            detect_import_format(
                b"url,username,password,httpRealm,formActionOrigin,guid,timeCreated\n",
                Some("ff.csv")
            ),
            Some(ImportFormat::BrowserCsv(BrowserFlavor::Firefox))
        );
        assert_eq!(
            detect_import_format(
                b"Title,URL,Username,Password,Notes,OTPAuth\n",
                Some("safari.csv")
            ),
            Some(ImportFormat::BrowserCsv(BrowserFlavor::Safari))
        );
        assert_eq!(
            detect_import_format(b"name,url,username,password,note\n", Some("chrome.csv")),
            Some(ImportFormat::BrowserCsv(BrowserFlavor::Chrome))
        );
        // Generic CSV with custom columns
        assert_eq!(
            detect_import_format(
                b"Service Name,Portal Link,Acct,Secret Key,Team\n",
                Some("custom.csv")
            ),
            Some(ImportFormat::GenericCsv)
        );
    }

    #[test]
    fn generic_csv_preview_masks_secrets_and_mapping_override_is_honored() {
        let csv = b"Service,Portal,LoginUser,SecretValue,EnvTag\nAcme Prod,https://acme.example,alice@acme.example,Sup3r-S3cr3t!,prod\n";
        let preview = inspect_generic_csv(csv).expect("inspect generic csv");
        assert_eq!(preview.delimiter, ',');
        assert_eq!(preview.total_rows, 1);
        assert_eq!(
            preview.headers,
            vec!["Service", "Portal", "LoginUser", "SecretValue", "EnvTag"]
        );
        assert_eq!(preview.column_kinds[0], CsvColumnKind::Title);

        // Explicitly map non-standard headers (`Portal` -> Url, `LoginUser` -> Username,
        // `SecretValue` -> Password, `EnvTag` -> Tags).
        let custom_map = vec![
            CsvColumnKind::Title,
            CsvColumnKind::Url,
            CsvColumnKind::Username,
            CsvColumnKind::Password,
            CsvColumnKind::Tags,
        ];
        let masked_preview =
            crate::csv_generic::inspect_generic_csv_with_mapping(csv, Some(&custom_map))
                .expect("masked preview");
        assert_eq!(masked_preview.sample_rows[0][0], "Acme Prod");
        assert_eq!(masked_preview.sample_rows[0][3], CSV_PREVIEW_SECRET_MASK);
        assert!(!masked_preview.sample_rows[0][3].contains("Sup3r"));

        let bundle = parse_with_registry(
            ImportFormat::GenericCsv,
            csv,
            None,
            Some(&custom_map),
            test_vault_id(),
            NOW_MS,
        )
        .expect("parse generic csv with custom mapping");
        assert_eq!(bundle.items.len(), 1);
        let item = &bundle.items[0].item;
        assert_eq!(item.metadata.item_type, ItemType::Login);
        assert_eq!(item.metadata.title, "Acme Prod");
        assert_eq!(item.metadata.tags, vec!["prod"]);
        if let ItemContent::Login(login) = &item.payload.content {
            assert_eq!(login.username.as_deref(), Some("alice@acme.example"));
            assert_eq!(
                login.password.as_ref().map(ExposeSecret::expose_secret),
                Some("Sup3r-S3cr3t!")
            );
            assert_eq!(login.uris.len(), 1);
            assert_eq!(login.uris[0].uri, "https://acme.example");
        } else {
            panic!("expected Login item");
        }
    }
}
