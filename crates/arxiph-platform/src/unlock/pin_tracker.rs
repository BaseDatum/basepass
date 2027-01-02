// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Keystore-authenticated, rollback-resistant wrong-PIN attempt counter ([`PinAttemptTracker`]).
//!
//! Security invariants:
//! - Every counter state is authenticated by a 256-bit random MAC key wrapped under a unique
//!   single-use slot in the OS [`Keystore`] (`OsKeystore` / `ThrowawayFileKeystore` /
//!   `InMemoryKeystore`), binding the vault path tag, slot ID, and attempt count.
//! - On every failed PIN attempt (`record_failure`), the previous keystore slot is deleted
//!   *before* writing the incremented counter under a fresh slot, cryptographically invalidating
//!   any filesystem snapshot or copied backup of an earlier counter file.
//! - Missing, deleted, truncated, malformed, cross-vault, rolled-back, or unauthenticated counter
//!   files **fail closed** as exhausted ([`MAX_PIN_ATTEMPTS`]), requiring the master password.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use privatebase::sync_engine::{LocalDbKey, WrappedLocalKey};
use privatebase::{InMemoryKeystore, Keystore};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize as _;

use super::adapters::{KeystoreSelection, keystore_selection_from_env};
use super::pin::MAX_PIN_ATTEMPTS;

const PIN_ATTEMPTS_KEYSTORE_SERVICE: &str = "com.arxiph.pin-attempts";
const SLOT_PREFIX: &str = "arxiph.pin.v1.";
const RECORD_MAGIC: &[u8; 4] = b"APIN";
const RECORD_VERSION_V1: u8 = 1;
const MAX_RECORD_BYTES: usize = 4096;
const MAX_SLOT_LEN: usize = 256;
const MAC_LEN: usize = 32;
const VAULT_TAG_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const VAULT_TAG_DOMAIN: &str = "arxiph.v1.pin-attempts.vault-tag";
const RECORD_MAC_DOMAIN: &str = "arxiph.v1.pin-attempts.mac";

static SHARED_MEMORY_PIN_KEYSTORE: OnceLock<Arc<InMemoryKeystore>> = OnceLock::new();

fn shared_memory_keystore() -> Arc<dyn Keystore> {
    Arc::clone(SHARED_MEMORY_PIN_KEYSTORE.get_or_init(|| Arc::new(InMemoryKeystore::new())))
}

/// Resolve a [`Keystore`] for PIN attempt tracking honoring an explicit [`KeystoreSelection`].
///
/// Always returns an isolated [`InMemoryKeystore`] for [`KeystoreSelection::Memory`], a macOS
/// throwaway file keychain for [`KeystoreSelection::ThrowawayFile`], and the host [`OsKeystore`]
/// for [`KeystoreSelection::OsDefault`] (or in-memory during unit tests so tests never touch the
/// host user's real keychain).
#[must_use]
pub fn resolve_pin_keystore(selection: &KeystoreSelection) -> Arc<dyn Keystore> {
    match selection {
        KeystoreSelection::Memory => Arc::new(InMemoryKeystore::new()),
        KeystoreSelection::ThrowawayFile(path) => {
            #[cfg(target_os = "macos")]
            {
                Arc::new(super::adapters::ThrowawayFileKeystore::new(
                    PIN_ATTEMPTS_KEYSTORE_SERVICE,
                    path.clone(),
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                Arc::new(InMemoryKeystore::new())
            }
        }
        KeystoreSelection::OsDefault => {
            #[cfg(all(not(test), not(target_arch = "wasm32")))]
            {
                Arc::new(privatebase::sync_engine::OsKeystore::new(
                    PIN_ATTEMPTS_KEYSTORE_SERVICE,
                ))
            }
            #[cfg(any(test, target_arch = "wasm32"))]
            {
                Arc::new(InMemoryKeystore::new())
            }
        }
    }
}

fn resolve_default_pin_keystore() -> Arc<dyn Keystore> {
    match keystore_selection_from_env() {
        KeystoreSelection::Memory => shared_memory_keystore(),
        KeystoreSelection::ThrowawayFile(path) => {
            #[cfg(target_os = "macos")]
            {
                Arc::new(super::adapters::ThrowawayFileKeystore::new(
                    PIN_ATTEMPTS_KEYSTORE_SERVICE,
                    path,
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                shared_memory_keystore()
            }
        }
        KeystoreSelection::OsDefault => {
            #[cfg(all(not(test), not(target_arch = "wasm32")))]
            {
                Arc::new(privatebase::sync_engine::OsKeystore::new(
                    PIN_ATTEMPTS_KEYSTORE_SERVICE,
                ))
            }
            #[cfg(any(test, target_arch = "wasm32"))]
            {
                shared_memory_keystore()
            }
        }
    }
}

/// Keystore-authenticated wrong-PIN attempt counter stored beside the vault database
/// (`<db>.arxiph-pin-attempts`) with per-step slot rotation in the OS [`Keystore`].
#[derive(Clone)]
pub struct PinAttemptTracker {
    path: PathBuf,
    vault_tag: [u8; VAULT_TAG_LEN],
    vault_tag_hex: String,
    keystore: Arc<dyn Keystore>,
}

impl fmt::Debug for PinAttemptTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinAttemptTracker")
            .field("path", &self.path)
            .field("vault_tag", &self.vault_tag_hex)
            .finish_non_exhaustive()
    }
}

impl PinAttemptTracker {
    /// Tracker for the vault database at `db_path` using the process's configured keystore.
    #[must_use]
    pub fn for_vault(db_path: &Path) -> Self {
        Self::with_keystore(db_path, resolve_default_pin_keystore())
    }

    /// Tracker for the vault database at `db_path` backed by an explicit [`Keystore`].
    #[must_use]
    pub fn with_keystore(db_path: &Path, keystore: Arc<dyn Keystore>) -> Self {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(".arxiph-pin-attempts");
        let normalized = normalize_vault_path(db_path);
        let full_digest = arxiph_crypto::keyed_domain_digest(
            VAULT_TAG_DOMAIN,
            normalized.as_os_str().as_encoded_bytes(),
        );
        let mut vault_tag = [0u8; VAULT_TAG_LEN];
        vault_tag.copy_from_slice(&full_digest[..VAULT_TAG_LEN]);
        let vault_tag_hex = hex_encode(&vault_tag);
        Self {
            path: os.into(),
            vault_tag,
            vault_tag_hex,
            keystore,
        }
    }

    /// Consecutive wrong PIN entries recorded so far.
    ///
    /// **Fails closed**: returns [`MAX_PIN_ATTEMPTS`] whenever the counter file is missing,
    /// deleted, corrupted, tampered with, copied from another vault, or rolled back to a
    /// revoked keystore slot.
    #[must_use]
    pub fn failed_attempts(&self) -> u32 {
        self.read_verified()
            .map_or(MAX_PIN_ATTEMPTS, |(attempts, _)| attempts)
    }

    /// `true` once [`MAX_PIN_ATTEMPTS`] wrong PINs were entered or when the counter cannot be
    /// authenticated (missing, deleted, tampered, or rolled back).
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.failed_attempts() >= MAX_PIN_ATTEMPTS
    }

    /// Record one wrong PIN attempt, invalidating the previous keystore slot so old counter
    /// snapshots cannot be replayed. Returns remaining attempts (`0` when exhausted).
    pub fn record_failure(&self) -> io::Result<u32> {
        let Some((current, old_slot)) = self.read_verified() else {
            self.delete_existing_slot();
            return Ok(0);
        };
        if current >= MAX_PIN_ATTEMPTS {
            return Ok(0);
        }
        let next = current.saturating_add(1).min(MAX_PIN_ATTEMPTS);
        // Revoke the previous slot BEFORE writing the incremented file so even a crash or
        // snapshot restore can never roll the counter back.
        let _ = self.keystore.delete_key(&old_slot);
        self.write_authenticated(next)?;
        Ok(MAX_PIN_ATTEMPTS.saturating_sub(next))
    }

    /// Initialize or reset the counter to `0` after PIN enrollment, successful PIN unlock,
    /// or a verified master-password unlock while PIN remains enrolled.
    pub fn reset(&self) -> io::Result<()> {
        self.delete_existing_slot();
        self.write_authenticated(0)
    }

    /// Permanently clear the counter file and its keystore slot when the PIN gate is removed.
    pub fn clear(&self) -> io::Result<()> {
        self.delete_existing_slot();
        match fs::remove_file(&self.path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    fn expected_slot_prefix(&self) -> String {
        format!("{SLOT_PREFIX}{}.", self.vault_tag_hex)
    }

    fn delete_existing_slot(&self) {
        if let Ok(bytes) = fs::read(&self.path)
            && bytes.len() <= MAX_RECORD_BYTES
            && let Some(decoded) = decode_record(&bytes)
            && decoded.slot.starts_with(&self.expected_slot_prefix())
        {
            let _ = self.keystore.delete_key(&decoded.slot);
        }
    }

    fn read_verified(&self) -> Option<(u32, String)> {
        let bytes = fs::read(&self.path).ok()?;
        if bytes.len() > MAX_RECORD_BYTES {
            return None;
        }
        let decoded = decode_record(&bytes)?;
        if !decoded.slot.starts_with(&self.expected_slot_prefix()) {
            return None;
        }
        let wrapped = WrappedLocalKey {
            version: decoded.wrapped_version,
            backend: self.keystore.backend_kind(),
            key_slot: decoded.slot,
            wrapped_bytes: decoded.wrapped_bytes,
        };
        let mac_key = self.keystore.unwrap_key(&wrapped).ok()?;
        let expected_mac =
            compute_record_mac(mac_key.as_bytes(), &self.vault_tag, decoded.attempts, &wrapped);
        if !bool::from(expected_mac.ct_eq(&decoded.mac)) {
            return None;
        }
        Some((decoded.attempts.min(MAX_PIN_ATTEMPTS), wrapped.key_slot))
    }

    fn write_authenticated(&self, attempts: u32) -> io::Result<()> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce)
            .map_err(|err| io::Error::other(format!("PIN counter CSPRNG failed: {err}")))?;
        let slot = format!("{}{}", self.expected_slot_prefix(), hex_encode(&nonce));

        let mut raw_mac_key = [0u8; 32];
        getrandom::fill(&mut raw_mac_key)
            .map_err(|err| io::Error::other(format!("PIN counter MAC key CSPRNG failed: {err}")))?;
        let mac_key = LocalDbKey::from_bytes(raw_mac_key);
        raw_mac_key.zeroize();

        let wrapped = self.keystore.wrap_key(&slot, &mac_key).map_err(|err| {
            io::Error::other(format!("PIN attempt counter keystore wrap failed: {err}"))
        })?;
        let mac = compute_record_mac(mac_key.as_bytes(), &self.vault_tag, attempts, &wrapped);
        let encoded = encode_record(attempts, &wrapped, &mac)?;

        if let Err(err) = write_private_atomic(&self.path, &encoded, &nonce) {
            let _ = self.keystore.delete_key(&slot);
            return Err(err);
        }
        Ok(())
    }
}

struct DecodedRecord {
    attempts: u32,
    wrapped_version: u16,
    slot: String,
    wrapped_bytes: Vec<u8>,
    mac: [u8; MAC_LEN],
}

fn encode_record(
    attempts: u32,
    wrapped: &WrappedLocalKey,
    mac: &[u8; MAC_LEN],
) -> io::Result<Vec<u8>> {
    let slot_bytes = wrapped.key_slot.as_bytes();
    let slot_len = u16::try_from(slot_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PIN slot exceeds u16"))?;
    let wrapped_len = u32::try_from(wrapped.wrapped_bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "wrapped key exceeds u32"))?;

    let total = 4 + 1 + 4 + 2 + 2 + slot_bytes.len() + 4 + wrapped.wrapped_bytes.len() + MAC_LEN;
    if total > MAX_RECORD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PIN attempt counter record exceeds maximum size",
        ));
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(RECORD_MAGIC);
    out.push(RECORD_VERSION_V1);
    out.extend_from_slice(&attempts.to_be_bytes());
    out.extend_from_slice(&wrapped.version.to_be_bytes());
    out.extend_from_slice(&slot_len.to_be_bytes());
    out.extend_from_slice(slot_bytes);
    out.extend_from_slice(&wrapped_len.to_be_bytes());
    out.extend_from_slice(&wrapped.wrapped_bytes);
    out.extend_from_slice(mac);
    Ok(out)
}

fn decode_record(bytes: &[u8]) -> Option<DecodedRecord> {
    let min_len = 4 + 1 + 4 + 2 + 2 + 4 + MAC_LEN;
    if bytes.len() < min_len || &bytes[0..4] != RECORD_MAGIC || bytes[4] != RECORD_VERSION_V1 {
        return None;
    }
    let attempts = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
    let wrapped_version = u16::from_be_bytes([bytes[9], bytes[10]]);
    let slot_len = usize::from(u16::from_be_bytes([bytes[11], bytes[12]]));
    if slot_len == 0 || slot_len > MAX_SLOT_LEN {
        return None;
    }
    let slot_end = 13usize.checked_add(slot_len)?;
    let wrapped_len_end = slot_end.checked_add(4)?;
    if wrapped_len_end > bytes.len() {
        return None;
    }
    let slot = std::str::from_utf8(&bytes[13..slot_end]).ok()?.to_owned();
    let wrapped_len = usize::try_from(u32::from_be_bytes([
        bytes[slot_end],
        bytes[slot_end + 1],
        bytes[slot_end + 2],
        bytes[slot_end + 3],
    ]))
    .ok()?;
    let wrapped_end = wrapped_len_end.checked_add(wrapped_len)?;
    let mac_end = wrapped_end.checked_add(MAC_LEN)?;
    if mac_end != bytes.len() {
        return None;
    }
    let wrapped_bytes = bytes[wrapped_len_end..wrapped_end].to_vec();
    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(&bytes[wrapped_end..mac_end]);
    Some(DecodedRecord {
        attempts,
        wrapped_version,
        slot,
        wrapped_bytes,
        mac,
    })
}

fn compute_record_mac(
    mac_key: &[u8; 32],
    vault_tag: &[u8; VAULT_TAG_LEN],
    attempts: u32,
    wrapped: &WrappedLocalKey,
) -> [u8; MAC_LEN] {
    let slot_bytes = wrapped.key_slot.as_bytes();
    let slot_len = slot_bytes.len() as u16;
    let wrapped_len = wrapped.wrapped_bytes.len() as u32;
    let mut input =
        Vec::with_capacity(32 + VAULT_TAG_LEN + 4 + 2 + 2 + slot_bytes.len() + 4 + wrapped.wrapped_bytes.len());
    input.extend_from_slice(mac_key);
    input.extend_from_slice(vault_tag);
    input.extend_from_slice(&attempts.to_be_bytes());
    input.extend_from_slice(&wrapped.version.to_be_bytes());
    input.extend_from_slice(&slot_len.to_be_bytes());
    input.extend_from_slice(slot_bytes);
    input.extend_from_slice(&wrapped_len.to_be_bytes());
    input.extend_from_slice(&wrapped.wrapped_bytes);
    let mac = arxiph_crypto::keyed_domain_digest(RECORD_MAC_DOMAIN, &input);
    input.zeroize();
    mac
}

fn normalize_vault_path(db_path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (db_path.parent(), db_path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    db_path.to_path_buf()
}

fn write_private_atomic(path: &Path, bytes: &[u8], nonce: &[u8; NONCE_LEN]) -> io::Result<()> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", hex_encode(&nonce[..8])));
    let tmp_path = PathBuf::from(tmp_os);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let write_res = (|| -> io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_test_tracker(dir: &tempfile::TempDir, name: &str, ks: Arc<InMemoryKeystore>) -> PinAttemptTracker {
        PinAttemptTracker::with_keystore(&dir.path().join(name), ks)
    }

    #[test]
    fn missing_and_deleted_counter_files_fail_closed_as_exhausted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ks = Arc::new(InMemoryKeystore::new());
        let tracker = new_test_tracker(&dir, "v.db", ks);

        // Missing counter file before enrollment/reset MUST fail closed as exhausted.
        assert!(tracker.is_exhausted());
        assert_eq!(tracker.failed_attempts(), MAX_PIN_ATTEMPTS);

        // After enrollment (`reset`), attempts start at 0.
        tracker.reset().expect("reset initializes counter");
        assert!(!tracker.is_exhausted());
        assert_eq!(tracker.failed_attempts(), 0);

        // Record 2 failures, then simulate an attacker deleting the sibling file.
        assert_eq!(tracker.record_failure().expect("fail 1"), MAX_PIN_ATTEMPTS - 1);
        assert_eq!(tracker.record_failure().expect("fail 2"), MAX_PIN_ATTEMPTS - 2);
        fs::remove_file(&tracker.path).expect("attacker deletes counter file");

        // Deleting the file MUST lock PIN unlock instead of resetting attempts to 0.
        assert!(tracker.is_exhausted());
        assert_eq!(tracker.failed_attempts(), MAX_PIN_ATTEMPTS);
    }

    #[test]
    fn tampering_rollback_and_cross_vault_copy_all_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ks = Arc::new(InMemoryKeystore::new());
        let tracker_a = new_test_tracker(&dir, "vault_a.db", Arc::clone(&ks));
        let tracker_b = new_test_tracker(&dir, "vault_b.db", ks);

        tracker_a.reset().expect("init vault A");
        let snapshot_at_zero = fs::read(&tracker_a.path).expect("snapshot at 0");

        // 1. Cross-vault transplant: copying vault A's valid 0-attempt file to vault B fails closed.
        fs::write(&tracker_b.path, &snapshot_at_zero).expect("copy to vault B");
        assert!(tracker_b.is_exhausted());
        assert_eq!(tracker_b.failed_attempts(), MAX_PIN_ATTEMPTS);

        // 2. Snapshot rollback: after 1 wrong PIN, restoring the copied 0-attempt file fails closed
        //    because the old keystore slot was deleted on `record_failure`.
        assert_eq!(tracker_a.record_failure().expect("fail 1"), MAX_PIN_ATTEMPTS - 1);
        fs::write(&tracker_a.path, &snapshot_at_zero).expect("restore old snapshot");
        assert!(tracker_a.is_exhausted());
        assert_eq!(tracker_a.failed_attempts(), MAX_PIN_ATTEMPTS);

        // 3. Plaintext overwrite (`"0"`): fails closed.
        tracker_a.reset().expect("re-reset");
        fs::write(&tracker_a.path, b"0").expect("overwrite with plaintext 0");
        assert!(tracker_a.is_exhausted());
        assert_eq!(tracker_a.failed_attempts(), MAX_PIN_ATTEMPTS);
    }

    #[test]
    fn attempt_tracker_exhausts_after_max_failures_resets_and_clears() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ks = Arc::new(InMemoryKeystore::new());
        let tracker = new_test_tracker(&dir, "v.db", ks);
        tracker.reset().expect("enroll reset");

        for i in 1..=MAX_PIN_ATTEMPTS {
            assert!(!tracker.is_exhausted());
            assert_eq!(
                tracker.record_failure().expect("record"),
                MAX_PIN_ATTEMPTS - i
            );
        }
        assert!(tracker.is_exhausted());
        assert_eq!(tracker.failed_attempts(), MAX_PIN_ATTEMPTS);

        tracker.reset().expect("reset");
        assert_eq!(tracker.failed_attempts(), 0);
        assert!(!tracker.is_exhausted());

        tracker.clear().expect("clear");
        assert!(tracker.is_exhausted());
    }
}
