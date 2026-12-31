// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Defense-in-depth response body scrubbing.
//!
//! Replaces any injected secret value (raw bytes, standard Base64, URL-safe Base64 padded &
//! unpadded, and RFC 3986 percent-encoded form) that appears in an HTTP response body with its
//! `cx://` reference. Host binding (`403 Forbidden` on unbound hosts) remains the primary security
//! boundary; scrubbing is defense in depth.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use cipharx_crypto::secret::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// Minimum byte length eligible for response scrubbing (avoid corrupting tiny 1-3 byte tokens).
const MIN_SCRUB_LEN: usize = 4;

/// Scrub every occurrence of each `(secret_ref, secret_value)` (raw, base64 variants, and
/// URL-encoded forms) from `body`, replacing matches with `secret_ref`.
#[must_use]
pub fn scrub_response_body(body: &[u8], injected: &[(String, SecretString)]) -> Vec<u8> {
    if body.is_empty() || injected.is_empty() {
        return body.to_vec();
    }

    let mut replacements: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)> = Vec::new();
    for (reference, secret) in injected {
        let raw = secret.expose_secret().as_bytes();
        if raw.len() < MIN_SCRUB_LEN {
            continue;
        }
        let rep = reference.as_bytes().to_vec();
        let candidates = [
            Zeroizing::new(raw.to_vec()),
            Zeroizing::new(STANDARD.encode(raw).into_bytes()),
            Zeroizing::new(STANDARD_NO_PAD.encode(raw).into_bytes()),
            Zeroizing::new(URL_SAFE.encode(raw).into_bytes()),
            Zeroizing::new(URL_SAFE_NO_PAD.encode(raw).into_bytes()),
            Zeroizing::new(percent_encode_upper(raw)),
            Zeroizing::new(percent_encode_lower(raw)),
        ];
        for cand in candidates {
            if cand.len() >= MIN_SCRUB_LEN
                && !replacements
                    .iter()
                    .any(|(existing, _)| existing.as_slice() == cand.as_slice())
            {
                replacements.push((cand, rep.clone()));
            }
        }
    }

    // Replace longest needles first so encoded forms match completely before substrings.
    replacements.sort_by_key(|(needle, _)| std::cmp::Reverse(needle.len()));

    let mut current = body.to_vec();
    for (needle, replacement) in &replacements {
        current = replace_all_bytes(&current, needle.as_slice(), replacement.as_slice());
    }
    current
}

fn percent_encode_upper(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn percent_encode_lower(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(hex_lower(b >> 4));
            out.push(hex_lower(b & 0x0f));
        }
    }
    out
}

const fn hex_upper(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'A' + (nibble - 10),
    }
}

const fn hex_lower(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'a' + (nibble - 10),
    }
}

fn replace_all_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipharx_crypto::secret::secret_string;

    #[test]
    fn scrubs_raw_base64_and_url_encoded_secrets_from_responses() {
        let raw = "sk-live/abc+123=secret!";
        let b64 = STANDARD.encode(raw.as_bytes());
        let url_enc = String::from_utf8(percent_encode_upper(raw.as_bytes())).unwrap();
        let body = format!(r#"{{"echo":"{raw}","b64":"{b64}","qs":"{url_enc}"}}"#);

        let scrubbed = scrub_response_body(
            body.as_bytes(),
            &[(
                "cx://Work/OpenAI/api-key".to_owned(),
                secret_string(raw.to_owned()),
            )],
        );
        let text = String::from_utf8(scrubbed).unwrap();
        assert!(!text.contains(raw));
        assert!(!text.contains(&b64));
        assert!(!text.contains(&url_enc));
        assert_eq!(text.matches("cx://Work/OpenAI/api-key").count(), 3);
    }
}
