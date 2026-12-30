// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deterministic rounded-square monogram avatars for vault list rows (`32x32 pt`) and detail
//! headers (`44x44 pt`), colored purely from canonical `Kit` / `BasePassExt` tokens.

use basepass_theme::{BasePassExt, Kit, fonts, metrics};
use rune::{Color, El, TextStyle, el, text};

/// Typography for `AvatarSize::Sm` (`13 pt` Space Grotesk 600).
const AVATAR_TEXT_SM: TextStyle = TextStyle::new(13.0, 600.0).family(fonts::DISPLAY).lh(16.0);

/// Typography for `AvatarSize::Lg` (`17 pt` Space Grotesk 600).
const AVATAR_TEXT_LG: TextStyle = TextStyle::new(17.0, 600.0).family(fonts::DISPLAY).lh(20.0);

/// Number of harmonious semantic surface/ink pairs cycled by [`avatar_palette_index`].
const AVATAR_PALETTE_COUNT: usize = 5;

/// Corner radius for `AvatarSize::Sm` (`32x32` list row squircle).
const AVATAR_RADIUS_SM: f32 = 8.0;

/// Corner radius for `AvatarSize::Lg` (`44x44` detail header squircle).
const AVATAR_RADIUS_LG: f32 = 12.0;

/// FNV-1a 64-bit offset basis for deterministic palette selection.
const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime.
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Visual size preset for [`monogram_avatar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarSize {
    /// List row squircle: `32 x 32 pt`, `radius: 8.0`, `13 pt` Space Grotesk 600.
    Sm,
    /// Detail header squircle: `44 x 44 pt`, `radius: 12.0`, `17 pt` Space Grotesk 600.
    Lg,
}

/// Deterministic 1-2 letter uppercase monogram extracted from an item title or domain.
#[must_use]
pub fn monogram_initials(title: &str) -> String {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return "?".to_owned();
    }

    let cleaned = strip_url_scaffolding(trimmed);
    let mut words = cleaned
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty());

    let Some(first) = words.next() else {
        return "?".to_owned();
    };

    if let Some(second) = words.next() {
        let mut out = String::with_capacity(4);
        if let Some(c0) = first.chars().next() {
            push_uppercase_initial(&mut out, c0);
        }
        if let Some(c1) = second.chars().next() {
            push_uppercase_initial(&mut out, c1);
        }
        return if out.is_empty() { "?".to_owned() } else { out };
    }

    // Single token: prefer camelCase/PascalCase inner uppercase (e.g. "GitHub" -> "GH",
    // "BasePass" -> "BP"), otherwise use the first two characters (e.g. "Stripe" -> "ST").
    let mut chars = first.chars();
    let Some(c0) = chars.next() else {
        return "?".to_owned();
    };

    let mut out = String::with_capacity(4);
    push_uppercase_initial(&mut out, c0);

    let mut second_char: Option<char> = None;
    let mut saw_lower = c0.is_lowercase();
    let mut camel_upper: Option<char> = None;

    for ch in chars {
        if second_char.is_none() {
            second_char = Some(ch);
        }
        if saw_lower && ch.is_uppercase() {
            camel_upper = Some(ch);
            break;
        }
        if ch.is_lowercase() {
            saw_lower = true;
        }
    }

    if let Some(c1) = camel_upper.or(second_char) {
        push_uppercase_initial(&mut out, c1);
    }

    out
}

/// Render a rounded-square monogram avatar tile (a11y-hidden; parent row provides accessible name).
#[must_use]
#[inline]
pub fn monogram_avatar(
    key: impl Into<String>,
    title: &str,
    size: AvatarSize,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    monogram_avatar_inner(key.into(), title, size, k, ext)
}

fn monogram_avatar_inner(
    key: String,
    title: &str,
    size: AvatarSize,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let (dim, radius, style) = match size {
        AvatarSize::Sm => (metrics::AVATAR_SM, AVATAR_RADIUS_SM, AVATAR_TEXT_SM),
        AvatarSize::Lg => (metrics::AVATAR_LG, AVATAR_RADIUS_LG, AVATAR_TEXT_LG),
    };

    let (bg, fg, border) = avatar_colors(avatar_palette_index(title), k, ext);
    let initials = monogram_initials(title);
    let label_key = format!("{key}/initials");

    el().key(key)
        .w(dim)
        .h(dim)
        .min_w(dim)
        .min_h(dim)
        .radius(radius)
        .fill(bg)
        .border(1.0, border)
        .center()
        .a11y_hidden()
        .child(
            text(initials)
                .key(label_key)
                .font(k.text(style))
                .color(fg)
                .nowrap(),
        )
}

/// Strip URL scheme, `www.` prefix, path/query, and TLD when `input` is a bare domain/URL.
fn strip_url_scaffolding(input: &str) -> &str {
    if input.chars().any(char::is_whitespace) {
        return input;
    }

    let without_scheme = strip_ascii_prefix_ignore_case(input, "https://")
        .or_else(|| strip_ascii_prefix_ignore_case(input, "http://"))
        .unwrap_or(input);
    let without_www =
        strip_ascii_prefix_ignore_case(without_scheme, "www.").unwrap_or(without_scheme);
    let host = without_www
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or(without_www);

    if host.contains('.') {
        host.split('.').find(|seg| !seg.is_empty()).unwrap_or(host)
    } else {
        host
    }
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn push_uppercase_initial(out: &mut String, ch: char) {
    if let Some(upper) = ch.to_uppercase().next() {
        out.push(upper);
    }
}

/// Deterministic FNV-1a bucket in `0..AVATAR_PALETTE_COUNT`, case-insensitive on ASCII.
fn avatar_palette_index(title: &str) -> usize {
    let mut hash = FNV1A_OFFSET_BASIS;
    for byte in title.trim().bytes() {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    (hash % (AVATAR_PALETTE_COUNT as u64)) as usize
}

/// Select one of 5 harmonious semantic `(fill, ink, border)` triples from `Kit` / `BasePassExt`.
fn avatar_colors(bucket: usize, k: &Kit, ext: &BasePassExt) -> (Color, Color, Color) {
    let ic = k.is_increased_contrast();
    match bucket {
        0 => (
            ext.primary_soft,
            k.c.text_accent,
            if ic {
                k.c.text_accent
            } else {
                k.alpha(k.c.text_accent, 0.25)
            },
        ),
        1 => (
            k.c.success.bg,
            k.c.success.fg,
            if ic {
                k.c.success.border
            } else {
                k.alpha(k.c.success.border, 0.30)
            },
        ),
        2 => (
            k.c.info.bg,
            k.c.info.fg,
            if ic {
                k.c.info.border
            } else {
                k.alpha(k.c.info.border, 0.30)
            },
        ),
        3 => (
            k.c.warning.bg,
            k.c.warning.fg,
            if ic {
                k.c.warning.border
            } else {
                k.alpha(k.c.warning.border, 0.30)
            },
        ),
        _ => (
            k.c.layer_02,
            k.c.text_strong,
            if ic {
                k.c.border_strong
            } else {
                k.c.border_muted
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monogram_initials_handles_titles_camel_case_domains_and_fallbacks() {
        assert_eq!(monogram_initials("GitHub"), "GH");
        assert_eq!(monogram_initials("BasePass"), "BP");
        assert_eq!(monogram_initials("Stripe"), "ST");
        assert_eq!(monogram_initials("Private Base console"), "PB");
        assert_eq!(monogram_initials("Apple ID"), "AI");
        assert_eq!(monogram_initials("https://www.github.com/login"), "GI");
        assert_eq!(monogram_initials("vault.basepass.io"), "VA");
        assert_eq!(monogram_initials("X"), "X");
        assert_eq!(monogram_initials(""), "?");
        assert_eq!(monogram_initials("   ---   "), "?");
    }

    #[test]
    fn avatar_palette_index_is_deterministic_and_case_insensitive() {
        let a = avatar_palette_index("GitHub");
        let b = avatar_palette_index("  github  ");
        assert_eq!(a, b);
        assert!(a < AVATAR_PALETTE_COUNT);
    }
}
