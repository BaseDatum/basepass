// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Concealed clipboard copy and hash-verified auto-clear for `cx` CLI (Seam W3-S2).
//!
//! ## Security invariants
//! - Copies secrets with platform history/monitoring exclusion hints:
//!   - **macOS:** `arboard::SetExtApple::exclude_from_history` (`org.nspasteboard.ConcealedType`).
//!   - **Windows:** `arboard::SetExtWindows::exclude_from_monitoring`
//!     (`ExcludeClipboardContentFromMonitorProcessing`).
//!   - **Linux:** `arboard` (`wayland-data-control` feature) with
//!     `arboard::SetExtLinux::exclude_from_history` (`x-kde-passwordManagerHint=secret`).
//! - Auto-clear spawns a detached `cx __clipboard-clear` child process and delivers only
//!   `salt_hex digest_hex delay_secs` over **stdin** — never placing secrets, salts, or
//!   digests on argv (`ps`-visible).
//! - Ownership verification computes a salted BLAKE3 digest under [`CLIPBOARD_HASH_DOMAIN`]
//!   and compares digests in constant time (`subtle::ConstantTimeEq`). If the user copied
//!   different text before the timer elapsed, their new clipboard content is left untouched.

use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::process::{Command, Stdio};
use std::time::Duration;

use cipharx_crypto::secret::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Default auto-clear timeout for copied CLI secrets (30 seconds).
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

/// Domain separation context for BLAKE3 clipboard ownership verification.
pub const CLIPBOARD_HASH_DOMAIN: &str = "Cipharx 2026 cli clipboard-clear v1";

/// Maximum permitted auto-clear delay in seconds (24 hours) for the detached clear helper.
pub const MAX_CLIPBOARD_CLEAR_SECS: u64 = 86_400;

/// Hidden internal subcommand name spawned for detached auto-clear.
pub const DETACHED_CLEAR_SUBCOMMAND: &str = "__clipboard-clear";

/// Secret-free error type for OS clipboard operations and detached clear scheduling.
#[derive(Debug, Error)]
pub enum ClipboardError {
    /// OS clipboard is unavailable in this environment (e.g., headless SSH or mobile target).
    #[error("system clipboard is unavailable: {0}")]
    Unavailable(String),

    /// Failed to write a secret to the OS clipboard.
    #[error("failed to write secret to clipboard: {0}")]
    WriteFailed(String),

    /// Failed to read current clipboard contents for digest verification.
    #[error("failed to read clipboard contents: {0}")]
    ReadFailed(String),

    /// Failed to clear the OS clipboard.
    #[error("failed to clear clipboard: {0}")]
    ClearFailed(String),

    /// OS CSPRNG failed while generating the per-copy verification salt.
    #[error("OS CSPRNG failed while preparing clipboard digest salt")]
    RngFailed,

    /// Invalid or malformed stdin payload passed to the detached clear helper.
    #[error("invalid clipboard clear payload: {0}")]
    InvalidClearPayload(String),

    /// Failed to spawn or communicate with the detached clear worker.
    #[error("failed to schedule detached clipboard clear: {0}")]
    SpawnFailed(String),
}

/// Result of copying a secret to the OS clipboard with concealed/history-exclusion flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardCopyReport {
    pub clear_after_secs: u64,
    pub concealed_hint_applied: bool,
    pub detached_clear_scheduled: bool,
}

/// Platform-abstracted clipboard backend (enables deterministic unit tests without display servers).
pub trait ClipboardBackend: Send + Sync {
    /// Write `text` to the clipboard using concealed/history-exclusion metadata where supported.
    ///
    /// Returns `Ok(true)` when a platform history/monitoring exclusion hint was applied.
    fn set_concealed_text(&mut self, text: &SecretString) -> Result<bool, ClipboardError>;

    /// Read current UTF-8 text from the clipboard, returning `Ok(None)` if empty or non-text.
    fn get_text(&mut self) -> Result<Option<String>, ClipboardError>;

    /// Clear all contents from the clipboard.
    fn clear(&mut self) -> Result<(), ClipboardError>;
}

/// Compute salted BLAKE3 digest of `text` so the detached clear worker verifies ownership
/// without ever holding or receiving the plaintext secret on its command line.
#[must_use]
pub fn clipboard_digest(salt: &[u8; 32], text: &str) -> [u8; 32] {
    let mut material = Zeroizing::new(Vec::with_capacity(salt.len().saturating_add(text.len())));
    material.extend_from_slice(salt);
    material.extend_from_slice(text.as_bytes());
    cipharx_crypto::keyed_domain_digest(CLIPBOARD_HASH_DOMAIN, &material)
}

/// Copy `secret` using `arboard 3.7.0`:
/// - macOS: `arboard::SetExtApple::exclude_from_history`
/// - Windows: `arboard::SetExtWindows::exclude_from_monitoring`
/// - Linux: `arboard` (`wayland-data-control` feature) + detached clear helper
///
/// Schedules auto-clear after `clear_after` (passing only `salt_hex` + `digest_hex` + `secs` via
/// stdin — NEVER the secret on argv). If clipboard contents changed before timeout, leaves
/// the user's new copy untouched!
pub fn copy_secret_with_auto_clear(
    secret: &SecretString,
    clear_after: Duration,
) -> Result<ClipboardCopyReport, ClipboardError> {
    let mut backend = ArboardBackend::new()?;
    let concealed_hint_applied = backend.set_concealed_text(secret)?;
    let clear_after_secs = clear_after.as_secs();

    let detached_clear_scheduled = if clear_after_secs > 0 {
        let mut salt = [0u8; 32];
        if getrandom::fill(&mut salt).is_err() {
            salt.zeroize();
            return Err(ClipboardError::RngFailed);
        }
        let digest = clipboard_digest(&salt, secret.expose_secret());
        let scheduled = spawn_detached_clear_helper(&salt, &digest, clear_after_secs)?;
        salt.zeroize();
        scheduled
    } else {
        false
    };

    Ok(ClipboardCopyReport {
        clear_after_secs,
        concealed_hint_applied,
        detached_clear_scheduled,
    })
}

/// Pure conditional clear routine invoked by the detached `__clipboard-clear` subcommand and tests:
/// returns `Ok(true)` if the clipboard matched `(salt, expected_digest)` and was cleared,
/// `Ok(false)` if the user copied something else in the meantime.
pub fn clear_if_digest_matches(
    backend: &mut dyn ClipboardBackend,
    salt: &[u8; 32],
    expected_digest: &[u8; 32],
) -> Result<bool, ClipboardError> {
    let current = match backend.get_text()? {
        Some(text) if !text.is_empty() => Zeroizing::new(text),
        _ => return Ok(false),
    };

    let actual_digest = clipboard_digest(salt, current.as_str());
    if bool::from(actual_digest.ct_eq(expected_digest)) {
        backend.clear()?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Encode the stdin payload sent to the detached `cx __clipboard-clear` worker.
///
/// Format: `<64-hex-salt> <64-hex-digest> <delay-secs>\n` (strictly zero plaintext secret).
#[must_use]
pub fn format_clear_payload(salt: &[u8; 32], digest: &[u8; 32], delay_secs: u64) -> String {
    format!(
        "{} {} {delay_secs}\n",
        hex::encode(salt),
        hex::encode(digest)
    )
}

/// Parse the stdin payload consumed by the detached `cx __clipboard-clear` worker.
pub fn parse_clear_payload(input: &str) -> Result<([u8; 32], [u8; 32], u64), ClipboardError> {
    let mut parts = input.split_whitespace();
    let salt_hex = parts
        .next()
        .ok_or_else(|| ClipboardError::InvalidClearPayload("missing salt_hex".to_owned()))?;
    let digest_hex = parts
        .next()
        .ok_or_else(|| ClipboardError::InvalidClearPayload("missing digest_hex".to_owned()))?;
    let delay_raw = parts
        .next()
        .ok_or_else(|| ClipboardError::InvalidClearPayload("missing delay_secs".to_owned()))?;
    if parts.next().is_some() {
        return Err(ClipboardError::InvalidClearPayload(
            "unexpected extra fields in clear payload".to_owned(),
        ));
    }

    let salt = decode_hex_32(salt_hex, "salt_hex")?;
    let digest = decode_hex_32(digest_hex, "digest_hex")?;
    let delay_secs = delay_raw.parse::<u64>().map_err(|_| {
        ClipboardError::InvalidClearPayload("invalid delay_secs integer".to_owned())
    })?;
    if delay_secs > MAX_CLIPBOARD_CLEAR_SECS {
        return Err(ClipboardError::InvalidClearPayload(format!(
            "delay_secs exceeds maximum {MAX_CLIPBOARD_CLEAR_SECS}s"
        )));
    }

    Ok((salt, digest, delay_secs))
}

/// Execute the detached `cx __clipboard-clear` worker: read `(salt, digest, delay_secs)` from
/// stdin, sleep `delay_secs`, and clear the OS clipboard iff its salted BLAKE3 digest still matches.
pub fn run_detached_clear_worker_from_stdin() -> Result<bool, ClipboardError> {
    if io::stdin().is_terminal() {
        return Err(ClipboardError::InvalidClearPayload(
            "cannot read detached clipboard clear payload from an interactive terminal (TTY)"
                .to_owned(),
        ));
    }
    let mut buf = String::new();
    io::stdin()
        .take(512)
        .read_to_string(&mut buf)
        .map_err(|err| {
            ClipboardError::InvalidClearPayload(format!("failed reading stdin: {err}"))
        })?;

    let (mut salt, digest, delay_secs) = parse_clear_payload(&buf)?;
    if delay_secs > 0 {
        std::thread::sleep(Duration::from_secs(delay_secs));
    }

    let mut backend = ArboardBackend::new()?;
    let cleared = clear_if_digest_matches(&mut backend, &salt, &digest);
    salt.zeroize();
    cleared
}

fn decode_hex_32(raw: &str, field: &str) -> Result<[u8; 32], ClipboardError> {
    if raw.len() != 64 {
        return Err(ClipboardError::InvalidClearPayload(format!(
            "{field} must be 64 hex characters"
        )));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw, &mut out).map_err(|_| {
        ClipboardError::InvalidClearPayload(format!("{field} is not valid hexadecimal"))
    })?;
    Ok(out)
}

fn spawn_detached_clear_helper(
    salt: &[u8; 32],
    digest: &[u8; 32],
    delay_secs: u64,
) -> Result<bool, ClipboardError> {
    let exe = std::env::current_exe().map_err(|err| {
        ClipboardError::SpawnFailed(format!("cannot locate current executable: {err}"))
    })?;

    let mut child = Command::new(exe)
        .arg(DETACHED_CLEAR_SUBCOMMAND)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| ClipboardError::SpawnFailed(err.to_string()))?;

    let payload = format_clear_payload(salt, digest, delay_secs);
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes()).map_err(|err| {
            ClipboardError::SpawnFailed(format!("failed writing clear payload: {err}"))
        })?;
        stdin.flush().map_err(|err| {
            ClipboardError::SpawnFailed(format!("failed flushing clear payload: {err}"))
        })?;
    } else {
        return Err(ClipboardError::SpawnFailed(
            "detached clear helper stdin pipe was not captured".to_owned(),
        ));
    }

    // Intentionally detach `child` without waiting so the CLI returns immediately.
    drop(child);
    Ok(true)
}

/// Desktop OS clipboard backend backed by `arboard 3.7.0`.
#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )
))]
pub struct ArboardBackend {
    inner: arboard::Clipboard,
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )
))]
impl ArboardBackend {
    /// Open a handle to the active desktop OS clipboard.
    pub fn new() -> Result<Self, ClipboardError> {
        let inner = arboard::Clipboard::new()
            .map_err(|err| ClipboardError::Unavailable(err.to_string()))?;
        Ok(Self { inner })
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "windows",
    all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )
))]
impl ClipboardBackend for ArboardBackend {
    fn set_concealed_text(&mut self, text: &SecretString) -> Result<bool, ClipboardError> {
        #[cfg(target_os = "macos")]
        {
            use arboard::SetExtApple as _;
            self.inner
                .set()
                .exclude_from_history()
                .text(text.expose_secret())
                .map_err(|err| ClipboardError::WriteFailed(err.to_string()))?;
            Ok(true)
        }

        #[cfg(windows)]
        {
            use arboard::SetExtWindows as _;
            self.inner
                .set()
                .exclude_from_monitoring()
                .text(text.expose_secret())
                .map_err(|err| ClipboardError::WriteFailed(err.to_string()))?;
            Ok(true)
        }

        #[cfg(all(
            unix,
            not(any(target_os = "macos", target_os = "ios", target_os = "android"))
        ))]
        {
            use arboard::SetExtLinux as _;
            self.inner
                .set()
                .exclude_from_history()
                .text(text.expose_secret())
                .map_err(|err| ClipboardError::WriteFailed(err.to_string()))?;
            Ok(true)
        }
    }

    fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
        match self.inner.get_text() {
            Ok(text) => Ok(Some(text)),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(err) => Err(ClipboardError::ReadFailed(err.to_string())),
        }
    }

    fn clear(&mut self) -> Result<(), ClipboardError> {
        self.inner
            .clear()
            .map_err(|err| ClipboardError::ClearFailed(err.to_string()))
    }
}

/// Fallback backend on non-desktop targets (iOS/Android/etc.) where `arboard` is excluded.
#[cfg(not(any(
    target_os = "macos",
    target_os = "windows",
    all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )
)))]
pub struct ArboardBackend;

#[cfg(not(any(
    target_os = "macos",
    target_os = "windows",
    all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )
)))]
impl ArboardBackend {
    pub fn new() -> Result<Self, ClipboardError> {
        Err(ClipboardError::Unavailable(
            "desktop clipboard is not supported on this target platform".to_owned(),
        ))
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "windows",
    all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )
)))]
impl ClipboardBackend for ArboardBackend {
    fn set_concealed_text(&mut self, _text: &SecretString) -> Result<bool, ClipboardError> {
        Err(ClipboardError::Unavailable(
            "desktop clipboard is not supported on this target platform".to_owned(),
        ))
    }

    fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
        Err(ClipboardError::Unavailable(
            "desktop clipboard is not supported on this target platform".to_owned(),
        ))
    }

    fn clear(&mut self) -> Result<(), ClipboardError> {
        Err(ClipboardError::Unavailable(
            "desktop clipboard is not supported on this target platform".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use cipharx_crypto::secret_string;

    use super::*;

    struct MockClipboard {
        contents: Option<String>,
        concealed_calls: usize,
        clear_calls: usize,
    }

    impl MockClipboard {
        fn new() -> Self {
            Self {
                contents: None,
                concealed_calls: 0,
                clear_calls: 0,
            }
        }
    }

    impl ClipboardBackend for MockClipboard {
        fn set_concealed_text(&mut self, text: &SecretString) -> Result<bool, ClipboardError> {
            self.contents = Some(text.expose_secret().to_owned());
            self.concealed_calls += 1;
            Ok(true)
        }

        fn get_text(&mut self) -> Result<Option<String>, ClipboardError> {
            Ok(self.contents.clone())
        }

        fn clear(&mut self) -> Result<(), ClipboardError> {
            self.contents = None;
            self.clear_calls += 1;
            Ok(())
        }
    }

    #[test]
    fn clipboard_digest_is_salted_and_deterministic() {
        let salt_a = [0x11u8; 32];
        let salt_b = [0x22u8; 32];
        let d1 = clipboard_digest(&salt_a, "hunter2");
        let d2 = clipboard_digest(&salt_a, "hunter2");
        let d3 = clipboard_digest(&salt_b, "hunter2");
        let d4 = clipboard_digest(&salt_a, "hunter3");

        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_ne!(d1, d4);
    }

    #[test]
    fn clear_if_digest_matches_clears_matching_secret_only() {
        let mut clip = MockClipboard::new();
        let secret = secret_string("super-secret-password-99!".to_owned());
        let salt = [0xABu8; 32];
        let digest = clipboard_digest(&salt, secret.expose_secret());

        assert!(clip.set_concealed_text(&secret).unwrap());
        assert_eq!(clip.concealed_calls, 1);

        let cleared = clear_if_digest_matches(&mut clip, &salt, &digest).unwrap();
        assert!(cleared);
        assert_eq!(clip.clear_calls, 1);
        assert!(clip.get_text().unwrap().is_none());

        // Calling again on an empty clipboard is a no-op returning Ok(false).
        assert!(!clear_if_digest_matches(&mut clip, &salt, &digest).unwrap());
        assert_eq!(clip.clear_calls, 1);
    }

    #[test]
    fn clear_if_digest_matches_preserves_user_overwritten_clipboard() {
        let mut clip = MockClipboard::new();
        let secret = secret_string("old-secret-pw".to_owned());
        let salt = [0x5Au8; 32];
        let digest = clipboard_digest(&salt, secret.expose_secret());

        clip.set_concealed_text(&secret).unwrap();
        // User copies something else before the 30s timeout expires.
        clip.contents = Some("https://docs.rs/cipharx".to_owned());

        let cleared = clear_if_digest_matches(&mut clip, &salt, &digest).unwrap();
        assert!(!cleared);
        assert_eq!(clip.clear_calls, 0);
        assert_eq!(
            clip.get_text().unwrap().as_deref(),
            Some("https://docs.rs/cipharx")
        );
    }

    #[test]
    fn clear_payload_roundtrip_contains_no_secret_and_rejects_malformed() {
        let salt = [0x3Cu8; 32];
        let secret = "my-plaintext-secret-must-not-appear";
        let digest = clipboard_digest(&salt, secret);
        let wire = format_clear_payload(&salt, &digest, DEFAULT_CLIPBOARD_CLEAR_SECS);
        assert!(!wire.contains(secret));

        let (parsed_salt, parsed_digest, parsed_delay) = parse_clear_payload(&wire).unwrap();
        assert_eq!(parsed_salt, salt);
        assert_eq!(parsed_digest, digest);
        assert_eq!(parsed_delay, DEFAULT_CLIPBOARD_CLEAR_SECS);

        assert!(parse_clear_payload("short").is_err());
        assert!(parse_clear_payload("zz bb 30").is_err());
        let too_long = format_clear_payload(&salt, &digest, MAX_CLIPBOARD_CLEAR_SECS + 1);
        assert!(parse_clear_payload(&too_long).is_err());
    }
}
