// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Minimal, dependency-free RFC 3339 / ISO-8601 UTC timestamp parser for Bitwarden exports.
//!
//! Bitwarden exports timestamps such as `"2024-10-20T19:45:35.536Z"` or
//! `"2024-10-20T19:45:35.5361234Z"` or `"2024-10-20T19:45:35+02:00"`.

/// Parse an ISO-8601 / RFC 3339 timestamp string into Unix epoch milliseconds.
///
/// Returns `None` if the string is malformed or represents a date before 1970-01-01T00:00:00Z.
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

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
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
    use super::parse_iso8601_ms;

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
