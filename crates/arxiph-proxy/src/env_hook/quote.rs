// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shell-specific safe quoting and export/unset script rendering for `arx hook eval`.
//!
//! Security invariants:
//! - POSIX shells (`bash`, `zsh`): single-quoted strings with `'` escaped as `'\''` (never opens
//!   a double-quoted segment).
//! - `fish`: inside single quotes, Fish interprets BOTH `\\` and `\'` as escape sequences;
//!   escaping `\` -> `\\` BEFORE `'` -> `\'` prevents single-quote breakout and command
//!   substitution inside `eval`.
//! - PowerShell: single-quoted strings with ASCII `'` and PowerShell's Unicode curly single-quote
//!   delimiters (`U+2018`..`U+201B`) doubled.
//! - NUL bytes (`\0`) and disallowed variable names are unconditionally rejected.

use std::collections::BTreeMap;

use super::HookShell;
use super::policy::is_allowed_shell_mutation_name;

/// Render shell `unset` and `export`/`set` statements for `shell`.
///
/// Fails closed if any export key is disallowed by [`is_allowed_shell_mutation_name`] or any
/// value contains a NUL byte (`\0`). Unset keys failing the allowlist are silently skipped so
/// tampered `ARXIPH_HOOK_VARS` can never unset `PATH`, `HOME`, or shell internals.
pub(crate) fn render_shell_mutations(
    exports: &BTreeMap<String, String>,
    unsets: &[String],
    shell: HookShell,
) -> Result<String, String> {
    let mut out = String::new();
    for key in unsets {
        if !is_allowed_shell_mutation_name(key) {
            continue;
        }
        match shell {
            HookShell::Zsh | HookShell::Bash => out.push_str(&format!("unset {key}\n")),
            HookShell::Fish => out.push_str(&format!("set -e {key}\n")),
            HookShell::PowerShell => out.push_str(&format!(
                "Remove-Item -ErrorAction SilentlyContinue Env:{key}\n"
            )),
        }
    }
    for (key, val) in exports {
        if !is_allowed_shell_mutation_name(key) {
            return Err(format!(
                "refusing to emit shell export for forbidden variable '{key}'"
            ));
        }
        if val.contains('\0') {
            return Err(format!(
                "refusing to emit shell export for '{key}': value contains NUL byte"
            ));
        }
        match shell {
            HookShell::Zsh | HookShell::Bash => {
                out.push_str(&format!("export {key}={}\n", posix_single_quote(val)));
            }
            HookShell::Fish => {
                out.push_str(&format!("set -gx {key} {}\n", fish_single_quote(val)));
            }
            HookShell::PowerShell => {
                out.push_str(&format!("$env:{key} = {}\n", ps_single_quote(val)));
            }
        }
    }
    Ok(out)
}

/// Quote `val` safely as a literal single-quoted string for POSIX shells (`bash`, `zsh`).
#[must_use]
pub fn posix_single_quote(val: &str) -> String {
    format!("'{}'", val.replace('\'', "'\\''"))
}

/// Quote `val` safely as a literal single-quoted string for Fish shell.
///
/// Unlike POSIX `sh`, Fish interprets `\\` and `\'` inside single quotes. Escaping `\` first and
/// then `'` guarantees no input byte sequence can escape the single-quoted literal or trigger
/// Fish command substitution `(...)`.
#[must_use]
pub fn fish_single_quote(val: &str) -> String {
    let escaped = val.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

/// Quote `val` safely as a literal single-quoted string for PowerShell.
///
/// Doubles ASCII `'` as well as Unicode smart single-quote characters (`\u{2018}`..`\u{201B}`)
/// that PowerShell recognizes as string delimiters.
#[must_use]
pub fn ps_single_quote(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('\'');
    for ch in val.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a Fish single-quoted literal produced by [`fish_single_quote`] using Fish's exact
    /// single-quote lexer rules (`\\` -> `\`, `\'` -> `'`, everything else literal; outer `'`
    /// must close at the very last byte with zero unquoted tail).
    fn fish_unquote_strict(quoted: &str) -> Result<String, String> {
        let mut chars = quoted.chars();
        if chars.next() != Some('\'') {
            return Err("missing opening single quote".to_owned());
        }
        let mut decoded = String::new();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some('\\') => decoded.push('\\'),
                    Some('\'') => decoded.push('\''),
                    Some(other) => {
                        decoded.push('\\');
                        decoded.push(other);
                    }
                    None => return Err("dangling backslash".to_owned()),
                },
                '\'' => {
                    closed = true;
                    break;
                }
                other => decoded.push(other),
            }
        }
        if !closed {
            return Err("unterminated single quote".to_owned());
        }
        if chars.next().is_some() {
            return Err(
                "unexpected unquoted characters after closing quote (breakout!)".to_owned(),
            );
        }
        Ok(decoded)
    }

    /// Parse a POSIX single-quoted expression produced by [`posix_single_quote`] (`'...'` chunks
    /// separated only by `\'`, with zero double-quoted or unquoted command-substitution regions).
    fn posix_unquote_strict(quoted: &str) -> Result<String, String> {
        let mut bytes = quoted.as_bytes();
        let mut decoded = Vec::new();
        if bytes.is_empty() {
            return Err("empty".to_owned());
        }
        while !bytes.is_empty() {
            if bytes[0] == b'\'' {
                bytes = &bytes[1..];
                let Some(end) = bytes.iter().position(|&b| b == b'\'') else {
                    return Err("unterminated single quote".to_owned());
                };
                decoded.extend_from_slice(&bytes[..end]);
                bytes = &bytes[end + 1..];
            } else if bytes.starts_with(b"\\'") {
                decoded.push(b'\'');
                bytes = &bytes[2..];
            } else {
                return Err(format!(
                    "unexpected unquoted token: {:?}",
                    String::from_utf8_lossy(bytes)
                ));
            }
        }
        String::from_utf8(decoded).map_err(|e| e.to_string())
    }

    #[test]
    fn hostile_values_round_trip_without_breakout_in_bash_zsh_fish_and_powershell() {
        let hostile_values = [
            "plain",
            "$(whoami)",
            "`id`",
            "$HOME/$PATH",
            "a'b",
            "a\\'$(id)'",
            "foo\\'(whoami)\\'",
            "trailing-backslash\\",
            "\\\\\\'(touch /tmp/pwn)'",
            "\"; rm -rf /; \"",
            "foo; (id); bar",
            "line1\nwhoami",
            "smart\u{2019}; Start-Process calc",
        ];

        for val in hostile_values {
            let fish = fish_single_quote(val);
            let fish_decoded = fish_unquote_strict(&fish)
                .unwrap_or_else(|e| panic!("fish breakout for {val:?} -> {fish}: {e}"));
            assert_eq!(fish_decoded, val, "fish round-trip mismatch for {val:?}");

            let posix = posix_single_quote(val);
            let posix_decoded = posix_unquote_strict(&posix)
                .unwrap_or_else(|e| panic!("posix breakout for {val:?} -> {posix}: {e}"));
            assert_eq!(posix_decoded, val, "posix round-trip mismatch for {val:?}");

            let ps = ps_single_quote(val);
            assert!(ps.starts_with('\'') && ps.ends_with('\''));
        }

        // Verify the exact R6 Fish breakout payload cannot open a double-quoted segment.
        let r6_payload = r#"x\'(id)\'"#;
        let fish_out = fish_single_quote(r6_payload);
        assert!(
            !fish_out.contains('"'),
            "fish quoting must never inject double-quoted segments: {fish_out}"
        );
        assert_eq!(fish_unquote_strict(&fish_out).unwrap(), r6_payload);
    }

    #[test]
    fn render_shell_mutations_refuses_forbidden_vars_and_nul_bytes() {
        let mut bad_export = BTreeMap::new();
        bad_export.insert("LD_PRELOAD".to_owned(), "/evil.so".to_owned());
        assert!(render_shell_mutations(&bad_export, &[], HookShell::Bash).is_err());

        let mut nul_export = BTreeMap::new();
        nul_export.insert("SAFE_VAR".to_owned(), "abc\0def".to_owned());
        assert!(render_shell_mutations(&nul_export, &[], HookShell::Fish).is_err());

        // Tampered ARXIPH_HOOK_VARS must never unset PATH or HOME.
        let unsets = vec![
            "PATH".to_owned(),
            "HOME".to_owned(),
            "OPENAI_API_KEY".to_owned(),
        ];
        let rendered = render_shell_mutations(&BTreeMap::new(), &unsets, HookShell::Zsh).unwrap();
        assert!(!rendered.contains("unset PATH"));
        assert!(!rendered.contains("unset HOME"));
        assert!(rendered.contains("unset OPENAI_API_KEY"));
    }
}
