// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keystore-backed per-seat proxy credentials and keystore selection for the desktop outbound
//! agent proxy (`arxiph-proxy`).
//!
//! Security invariants:
//! - Honors `ARXIPH_KEYSTORE` (`memory` or `throwaway:<path>` in tests; OS keystore by default),
//!   never silently substituting an ephemeral in-memory keystore in production.
//! - Mints a unique 256-bit CSPRNG proxy token (`arxpx_<43 base64url chars>`) per `(vault, seat)`
//!   in the keystore instead of a shared static credential.
//! - Rejects static, short, or malformed tokens fail-closed.

use std::sync::{Arc, OnceLock};

use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_string};
use arxiph_platform::unlock::{KeystoreSelection, keystore_selection_from_env};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use privatebase::sync_engine::{InMemoryKeystore, Keystore};
use zeroize::Zeroizing;

/// Keystore service namespace for desktop outbound proxy credentials & CA slots.
const PROXY_KEYSTORE_SERVICE: &str = "com.arxiph.proxy.credentials";

/// Prefix identifying a keystore-minted 256-bit per-seat proxy credential.
pub const PROXY_SEAT_TOKEN_PREFIX: &str = "arxpx_";

/// Minimum valid length of a generated per-seat proxy token (`"arxpx_"` + 43 base64url chars).
const MIN_PROXY_TOKEN_LEN: usize = 49;

/// Process-local in-memory keystore shared across lock/unlock cycles when `ARXIPH_KEYSTORE=memory`.
fn memory_keystore() -> Arc<InMemoryKeystore> {
    static MEM: OnceLock<Arc<InMemoryKeystore>> = OnceLock::new();
    Arc::clone(MEM.get_or_init(|| Arc::new(InMemoryKeystore::new())))
}

/// Resolve the active [`Keystore`] for desktop proxy CA and per-seat proxy tokens, honoring
/// `ARXIPH_KEYSTORE=memory` / `throwaway:<path>` in tests and using the OS keystore by default.
pub fn resolve_proxy_keystore() -> Result<Arc<dyn Keystore>, String> {
    match keystore_selection_from_env() {
        KeystoreSelection::Memory => Ok(memory_keystore()),
        KeystoreSelection::ThrowawayFile(path) => {
            #[cfg(target_os = "macos")]
            {
                Ok(Arc::new(
                    arxiph_platform::unlock::ThrowawayFileKeystore::new(
                        PROXY_KEYSTORE_SERVICE,
                        path,
                    ),
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                Ok(memory_keystore())
            }
        }
        KeystoreSelection::OsDefault => privatebase::sync_engine::default_os_keystore()
            .map(|ks| Arc::new(ks) as Arc<dyn Keystore>)
            .map_err(|err| format!("OS keystore unavailable for local proxy credentials: {err}")),
    }
}

/// Derive a stable, non-secret per-`(vault, seat)` keystore slot identifier.
#[must_use]
pub fn proxy_seat_token_keystore_slot(vault_key: &str, seat_id: &str) -> String {
    let input = format!("{vault_key}\0{seat_id}");
    let digest =
        arxiph_crypto::keyed_domain_digest("arxiph.v1.proxy-seat-token.slot", input.as_bytes());
    let mut hex_prefix = String::with_capacity(32);
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_prefix, "{byte:02x}");
    }
    format!("{PROXY_KEYSTORE_SERVICE}.seat.v1.{hex_prefix}")
}

/// Load (or create) the 256-bit per-seat proxy credential for `(vault_key, seat_id)` from the
/// active keystore.
pub fn load_or_create_seat_proxy_token(
    vault_key: &str,
    seat_id: &str,
    rotate: bool,
) -> Result<SecretString, String> {
    let ks = resolve_proxy_keystore()?;
    load_or_create_seat_proxy_token_in(ks.as_ref(), vault_key, seat_id, rotate)
}

/// Keystore-injectable core of [`load_or_create_seat_proxy_token`] for hermetic tests.
pub fn load_or_create_seat_proxy_token_in(
    keystore: &dyn Keystore,
    vault_key: &str,
    seat_id: &str,
    rotate: bool,
) -> Result<SecretString, String> {
    let vault_clean = vault_key.trim();
    let seat_clean = seat_id.trim();
    if vault_clean.is_empty() || seat_clean.is_empty() {
        return Err("vault_key and seat_id must not be empty".to_owned());
    }
    let slot = proxy_seat_token_keystore_slot(vault_clean, seat_clean);
    if rotate {
        keystore
            .delete_key(&slot)
            .map_err(|err| format!("failed to rotate proxy seat token in keystore: {err}"))?;
    }
    let key = keystore
        .get_or_create_key(&slot)
        .map_err(|err| format!("failed to access proxy seat token in keystore: {err}"))?;
    let mut raw = Zeroizing::new(format!(
        "{PROXY_SEAT_TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(key.as_bytes())
    ));
    validate_seat_proxy_token(raw.as_str())?;
    Ok(secret_string(std::mem::take(&mut *raw)))
}

/// Delete a tool's persisted per-seat proxy token from the active keystore (e.g. on Disconnect).
pub fn delete_seat_proxy_token(vault_key: &str, seat_id: &str) -> Result<(), String> {
    let ks = resolve_proxy_keystore()?;
    delete_seat_proxy_token_in(ks.as_ref(), vault_key, seat_id)
}

/// Keystore-injectable core of [`delete_seat_proxy_token`].
pub fn delete_seat_proxy_token_in(
    keystore: &dyn Keystore,
    vault_key: &str,
    seat_id: &str,
) -> Result<(), String> {
    let vault_clean = vault_key.trim();
    let seat_clean = seat_id.trim();
    if vault_clean.is_empty() || seat_clean.is_empty() {
        return Err("vault_key and seat_id must not be empty".to_owned());
    }
    let slot = proxy_seat_token_keystore_slot(vault_clean, seat_clean);
    keystore
        .delete_key(&slot)
        .map_err(|err| format!("failed to delete proxy seat token in keystore: {err}"))
}

/// Validate that `token` is a keystore-minted 256-bit `arxpx_...` token (never a static fallback).
pub fn validate_seat_proxy_token(token: &str) -> Result<(), String> {
    if token.len() < MIN_PROXY_TOKEN_LEN || !token.starts_with(PROXY_SEAT_TOKEN_PREFIX) {
        return Err("proxy seat token must be a keystore-minted 256-bit arxpx_ token".to_owned());
    }
    let body = &token[PROXY_SEAT_TOKEN_PREFIX.len()..];
    if !body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("proxy seat token contains invalid characters".to_owned());
    }
    Ok(())
}

/// Format an authenticated loopback proxy URL `http://seat:<token>@<proxy_addr>`, failing closed
/// on any missing, static, or malformed credential or proxy address.
pub fn format_seat_proxy_url(
    proxy_addr: &str,
    proxy_token: &SecretString,
) -> Result<SecretString, String> {
    let addr = proxy_addr.trim();
    if addr.is_empty()
        || addr.contains('@')
        || addr.contains('/')
        || addr.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(format!("invalid local proxy address '{addr}'"));
    }
    let tok = proxy_token.expose_secret();
    validate_seat_proxy_token(tok)?;
    Ok(secret_string(format!("http://seat:{tok}@{addr}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mints_distinct_per_seat_proxy_tokens_and_rejects_static_credential() {
        let ks = InMemoryKeystore::new();
        let claude =
            load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code", false)
                .expect("claude token");
        let codex = load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-codex", false)
            .expect("codex token");

        assert_ne!(claude.expose_secret(), codex.expose_secret());
        assert_ne!(claude.expose_secret(), "arxiph-local");
        assert!(claude.expose_secret().starts_with(PROXY_SEAT_TOKEN_PREFIX));
        assert!(codex.expose_secret().starts_with(PROXY_SEAT_TOKEN_PREFIX));

        // Deterministic reload until rotated or deleted.
        let claude_again =
            load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code", false)
                .expect("reload claude");
        assert_eq!(claude.expose_secret(), claude_again.expose_secret());

        let rotated =
            load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code", true)
                .expect("rotate claude");
        assert_ne!(claude.expose_secret(), rotated.expose_secret());

        delete_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code").expect("delete token");
        let after_delete =
            load_or_create_seat_proxy_token_in(&ks, "/tmp/vault.db", "seat-claude-code", false)
                .expect("recreate after delete");
        assert_ne!(rotated.expose_secret(), after_delete.expose_secret());

        // Static shared credential MUST fail closed.
        let static_cred = secret_string("arxiph-local".to_owned());
        assert!(format_seat_proxy_url("127.0.0.1:7461", &static_cred).is_err());

        let url = format_seat_proxy_url("127.0.0.1:7461", &after_delete).expect("valid url");
        assert_eq!(
            url.expose_secret(),
            format!(
                "http://seat:{}@127.0.0.1:7461",
                after_delete.expose_secret()
            )
        );
    }
}
