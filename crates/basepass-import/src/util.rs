// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared internal parsing and normalization helpers for `basepass-import`.
//!
//! Consolidates UTF-8 BOM stripping, deterministic item ID derivation, TOTP URI/Base32/Steam
//! parsing, flexible Base64 decoding, MIME type inference, OpenSSH key type parsing, card
//! expiry parsing, and dependency-free ISO-8601 / RFC 3339 timestamp parsing.

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::SshKeyType;
use basepass_core::totp::{
    DEFAULT_DIGITS, DEFAULT_PERIOD_SECS, STEAM_DIGITS, TotpAlgorithm, TotpError, TotpSecret,
};
use basepass_crypto::keyed_domain_digest;
use zeroize::Zeroizing;

/// Strip an optional UTF-8 byte-order mark (`EF BB BF`) from the beginning of `bytes`.
#[must_use]
pub(crate) fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

/// Deterministically derive a UUIDv7 [`ItemId`] for an imported record using BLAKE3 domain
/// separation (`"BasePass 2026 import item id v1"`).
#[must_use]
pub(crate) fn derive_item_id(
    vault_id: VaultId,
    format_tag: &str,
    index: usize,
    source_seed: &str,
    now_ms: u64,
) -> ItemId {
    let mut input = Vec::with_capacity(64 + source_seed.len());
    input.extend_from_slice(vault_id.as_uuid().as_bytes());
    input.extend_from_slice(format_tag.as_bytes());
    input.extend_from_slice(&(index as u64).to_be_bytes());
    input.extend_from_slice(&now_ms.to_be_bytes());
    input.extend_from_slice(source_seed.as_bytes());

    let digest = keyed_domain_digest("BasePass 2026 import item id v1", &input);
    let mut rand = [0u8; 10];
    rand.copy_from_slice(&digest[..10]);
    ItemId::new_v7(now_ms, rand)
}

/// Parse a TOTP specification (`otpauth://...`, `steam://...`, or raw Base32 secret).
///
/// Normalizes mixed-case `otpauth://` / `steam://` schemes inside a [`Zeroizing`] buffer and
/// sanitizes fallback issuer/account labels so `:` never breaks `otpauth://` formatting.
pub(crate) fn parse_totp(
    raw: &str,
    default_issuer: Option<&str>,
    default_account: Option<&str>,
) -> Result<TotpSecret, TotpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TotpError::EmptySecret);
    }

    if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
    {
        let normalized = if trimmed.starts_with("otpauth://") {
            Zeroizing::new(trimmed.to_owned())
        } else {
            Zeroizing::new(format!("otpauth://{}", &trimmed[10..]))
        };
        return TotpSecret::from_otpauth_uri(&normalized);
    }

    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("steam://"))
    {
        let seed = trimmed[8..].trim();
        return TotpSecret::from_base32(
            seed,
            TotpAlgorithm::Steam,
            STEAM_DIGITS,
            DEFAULT_PERIOD_SECS,
            Some("Steam".to_owned()),
            sanitize_totp_label(default_account),
        );
    }

    TotpSecret::from_base32(
        trimmed,
        TotpAlgorithm::Sha1,
        DEFAULT_DIGITS,
        DEFAULT_PERIOD_SECS,
        sanitize_totp_label(default_issuer),
        sanitize_totp_label(default_account),
    )
}

/// Sanitize an optional TOTP issuer or account label, replacing `:` with spaces and trimming.
#[must_use]
pub(crate) fn sanitize_totp_label(label: Option<&str>) -> Option<String> {
    let cleaned: String = label?.trim().replace(':', " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Decode Base64 / Base64URL payloads with or without `=` padding.
#[must_use]
pub(crate) fn decode_base64_flexible(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .ok()
}

/// Infer a canonical MIME media type from an attachment filename extension.
#[must_use]
pub(crate) fn infer_mime_type(file_name: &str) -> Option<&'static str> {
    let (_, ext) = file_name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "log" => Some("text/plain"),
        "md" => Some("text/markdown"),
        "csv" => Some("text/csv"),
        "json" => Some("application/json"),
        "pdf" => Some("application/pdf"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "svg" => Some("image/svg+xml"),
        "pem" | "crt" | "cer" | "pub" => Some("application/x-pem-file"),
        "key" => Some("application/octet-stream"),
        "zip" => Some("application/zip"),
        _ => None,
    }
}

/// Parse an OpenSSH key algorithm string or short key-type label into [`SshKeyType`].
#[must_use]
pub(crate) fn parse_ssh_key_type(raw: &str) -> Option<SshKeyType> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(match trimmed.to_ascii_lowercase().as_str() {
        "ed25519" | "ssh-ed25519" => SshKeyType::Ed25519,
        "rsa" | "ssh-rsa" => SshKeyType::Rsa,
        "ecdsa-p256" | "ecdsa-sha2-nistp256" => SshKeyType::EcdsaP256,
        "ecdsa-p384" | "ecdsa-sha2-nistp384" => SshKeyType::EcdsaP384,
        "ecdsa-p521" | "ecdsa-sha2-nistp521" => SshKeyType::EcdsaP521,
        "sk-ssh-ed25519@openssh.com" => SshKeyType::SkEd25519,
        "sk-ecdsa-sha2-nistp256@openssh.com" => SshKeyType::SkEcdsaP256,
        _ => SshKeyType::Other(trimmed.to_owned()),
    })
}

/// Extract `(key_type, comment)` from an OpenSSH public key line (`"<alg> <base64> [comment...]"`).
#[must_use]
pub(crate) fn parse_openssh_public_key_meta(
    public_key: &str,
) -> (Option<SshKeyType>, Option<String>) {
    let mut parts = public_key.split_whitespace();
    let Some(alg) = parts.next() else {
        return (None, None);
    };
    let key_type = parse_ssh_key_type(alg);
    // Skip base64 key blob; remaining tokens form the comment.
    let _blob = parts.next();
    let comment_parts: Vec<&str> = parts.collect();
    let comment = if comment_parts.is_empty() {
        None
    } else {
        Some(comment_parts.join(" "))
    };
    (key_type, comment)
}

/// Parse a card expiration string in `YYYYMM`, `YYYY-MM`, `YYYY/MM`, `MM/YYYY`, `MM/YY`,
/// `MM-YYYY`, or `MM-YY` format into `(exp_month, exp_year)`.
#[must_use]
pub(crate) fn parse_card_expiry(raw: &str) -> (Option<u8>, Option<u16>) {
    let trimmed = raw.trim();
    // 1PUX monthYear is often 6-digit YYYYMM (e.g. "203012").
    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let year = trimmed[..4].parse::<u16>().ok();
        let month = trimmed[4..]
            .parse::<u8>()
            .ok()
            .filter(|m| (1..=12).contains(m));
        return (month, year);
    }
    if let Some((a, b)) = trimmed.split_once('-').or_else(|| trimmed.split_once('/'))
        && let (Ok(first), Ok(second)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
    {
        if first > 31 {
            let month = u8::try_from(second).ok().filter(|m| (1..=12).contains(m));
            return (month, Some(first));
        }
        let year = if second < 100 { 2000 + second } else { second };
        let month = u8::try_from(first).ok().filter(|m| (1..=12).contains(m));
        return (month, Some(year));
    }
    (None, None)
}

/// Parse an ISO-8601 / RFC 3339 timestamp string into Unix epoch milliseconds.
///
/// Returns `None` if the string is malformed or represents a date before `1970-01-01T00:00:00Z`.
#[must_use]
pub(crate) fn parse_iso8601_ms(input: &str) -> Option<u64> {
    let s = input.trim();
    // Minimum valid length: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes) or "YYYY-MM-DDTHH:MM:SS" (19 bytes)
    if s.len() < 19 || !s.is_ascii() {
        return None;
    }

    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }

    let mut rest = &s[19..];

    // Optional fractional seconds (e.g. ".5", ".536", ".5361234")
    let mut millis: u64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        let frac_str = &after_dot[..frac_len];
        let mut scale = 100u64;
        for b in frac_str.bytes().take(3) {
            millis += u64::from(b - b'0') * scale;
            scale /= 10;
        }
        rest = &after_dot[frac_len..];
    }

    // Optional timezone offset ("Z" / "z" / "+HH:MM" / "-HH:MM" / "+HHMM" / "-HHMM")
    let tz_offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("z") {
        0
    } else if let Some(sign) = rest.as_bytes().first().copied()
        && matches!(sign, b'+' | b'-')
    {
        let tz = &rest[1..];
        let (tz_h, tz_m) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
            (tz[0..2].parse::<i64>().ok()?, tz[3..5].parse::<i64>().ok()?)
        } else if tz.len() == 4 {
            (tz[0..2].parse::<i64>().ok()?, tz[2..4].parse::<i64>().ok()?)
        } else {
            return None;
        };
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        let offset = tz_h * 3600 + tz_m * 60;
        if sign == b'+' { offset } else { -offset }
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs_in_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59));
    let unix_secs = days
        .checked_mul(86_400)?
        .checked_add(secs_in_day)?
        .checked_sub(tz_offset_secs)?;
    if unix_secs < 0 {
        return None;
    }
    let unix_ms = (unix_secs as u64).checked_mul(1_000)?.checked_add(millis)?;
    Some(unix_ms)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days inverse: days since `1970-01-01`.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_utf8_bom_strips_only_bom_prefix() {
        assert_eq!(strip_utf8_bom(b"\xEF\xBB\xBFhello"), b"hello");
        assert_eq!(strip_utf8_bom(b"hello"), b"hello");
        assert_eq!(strip_utf8_bom(b""), b"");
    }

    #[test]
    fn derive_item_id_is_deterministic_and_distinct_per_input() {
        let vault_id = VaultId::new_v7(1_767_052_800_000, [7; 10]);
        let a = derive_item_id(vault_id, "proton", 0, "seed-a", 1_767_052_800_000);
        let a_again = derive_item_id(vault_id, "proton", 0, "seed-a", 1_767_052_800_000);
        let b = derive_item_id(vault_id, "proton", 1, "seed-a", 1_767_052_800_000);
        assert_eq!(a, a_again);
        assert_ne!(a, b);
    }

    #[test]
    fn parse_totp_handles_otpauth_steam_and_raw_base32() {
        let otpauth = parse_totp(
            "OTPAUTH://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            None,
            None,
        )
        .expect("mixed-case otpauth");
        assert_eq!(otpauth.algorithm(), TotpAlgorithm::Sha1);

        let steam = parse_totp("steam://JBSWY3DPEHPK3PXP", Some("Ignored"), Some("gamer"))
            .expect("steam URI");
        assert_eq!(steam.algorithm(), TotpAlgorithm::Steam);
        assert_eq!(steam.digits(), STEAM_DIGITS);

        let raw = parse_totp("JBSWY3DPEHPK3PXP", Some("Work: Portal"), Some("alice"))
            .expect("raw base32");
        assert_eq!(raw.issuer(), Some("Work  Portal"));
        assert_eq!(raw.account(), Some("alice"));
    }

    #[test]
    fn parse_totp_handles_multibyte_utf8_without_panicking() {
        // FUZZ-01 regression: multi-byte UTF-8 where byte offsets 8 or 10 fall mid-codepoint.
        assert!(parse_totp("€€€€", None, None).is_err());
        assert!(parse_totp("€€€", None, None).is_err());
        assert!(parse_totp("🔐🔐🔐🔐", None, None).is_err());
        assert!(parse_totp("otpauth://€€", None, None).is_err());
        assert!(parse_totp("steam://€€", None, None).is_err());
    }

    #[test]
    fn decode_base64_flexible_handles_standard_and_urlsafe_variants() {
        assert_eq!(decode_base64_flexible(""), None);
        assert_eq!(decode_base64_flexible("   "), None);
        assert_eq!(
            decode_base64_flexible("aGVsbG8=").as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            decode_base64_flexible("aGVsbG8").as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            decode_base64_flexible("-_8").as_deref(),
            Some(&[0xFB, 0xFF][..])
        );
    }

    #[test]
    fn infer_mime_type_and_ssh_key_parsers_cover_canonical_formats() {
        assert_eq!(infer_mime_type("recovery.txt"), Some("text/plain"));
        assert_eq!(infer_mime_type("export.csv"), Some("text/csv"));
        assert_eq!(
            infer_mime_type("client.pem"),
            Some("application/x-pem-file")
        );
        assert_eq!(
            infer_mime_type("id_ed25519.pub"),
            Some("application/x-pem-file")
        );
        assert_eq!(infer_mime_type("noext"), None);

        assert_eq!(parse_ssh_key_type("ed25519"), Some(SshKeyType::Ed25519));
        assert_eq!(
            parse_ssh_key_type("sk-ssh-ed25519@openssh.com"),
            Some(SshKeyType::SkEd25519)
        );
        let (kt, comment) =
            parse_openssh_public_key_meta("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 alice@workstation");
        assert_eq!(kt, Some(SshKeyType::Ed25519));
        assert_eq!(comment.as_deref(), Some("alice@workstation"));
    }

    #[test]
    fn parse_card_expiry_handles_yyyymm_mm_yy_and_iso_formats() {
        assert_eq!(parse_card_expiry("203012"), (Some(12), Some(2030)));
        assert_eq!(parse_card_expiry("2029-04"), (Some(4), Some(2029)));
        assert_eq!(parse_card_expiry("07/28"), (Some(7), Some(2028)));
        assert_eq!(parse_card_expiry("11/2031"), (Some(11), Some(2031)));
        assert_eq!(parse_card_expiry("invalid"), (None, None));
    }

    #[test]
    fn parses_unix_epoch_and_bitwarden_timestamps() {
        assert_eq!(parse_iso8601_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_ms("1970-01-01T00:00:00.123Z"), Some(123));
        assert_eq!(
            parse_iso8601_ms("2024-10-20T19:45:35.536Z"),
            Some(1_729_453_535_536)
        );
        // Sub-millisecond 7-digit fractions (.NET DateTime ticks from Bitwarden)
        assert_eq!(
            parse_iso8601_ms("2024-10-20T19:45:35.5369876Z"),
            Some(1_729_453_535_536)
        );
        // Single fractional digit (.5 => 500ms)
        assert_eq!(parse_iso8601_ms("1970-01-01T00:00:01.5Z"), Some(1_500));
        // Positive and negative timezone offsets
        assert_eq!(parse_iso8601_ms("1970-01-01T02:00:00+02:00"), Some(0));
        assert_eq!(
            parse_iso8601_ms("1970-01-01T00:00:00-01:00"),
            Some(3_600_000)
        );
    }

    #[test]
    fn rejects_invalid_dates_and_pre_epoch() {
        assert_eq!(parse_iso8601_ms(""), None);
        assert_eq!(parse_iso8601_ms("2023-02-29T00:00:00Z"), None);
        assert_eq!(
            parse_iso8601_ms("2024-02-29T00:00:00Z"),
            Some(1_709_164_800_000)
        );
        assert_eq!(parse_iso8601_ms("1969-12-31T23:59:59Z"), None);
        assert_eq!(parse_iso8601_ms("not-a-timestamp"), None);
    }
}
