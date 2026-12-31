// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Account-wide master password shared by every device of the account.
//!
//! Each device keeps its own Private Base `.privatebase-lock` master-password slot (its local
//! database key differs per device and is bound to that device's keystore). What syncs is a
//! password **envelope**: Argon2id parameters + salt and a random 32-byte account check key
//! sealed with XChaCha20-Poly1305 under the Argon2id-derived key. It never contains the
//! password or a plain hash. It travels in the synced `account_password_envelope` table, i.e.
//! encrypted at rest and over the PQ-encrypted Private Base sync channel.
//!
//! A device proves it knows the account password by opening the envelope, then configures (or
//! rotates) its local Private Base slot with that same password. A device that sets the first
//! password (or changes it) publishes a fresh envelope; last-writer-wins propagates changes.

use argon2::{Algorithm, Argon2, Params, Version};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use privatebase::{KdfProfile, PrivateBase, QueryRowExt as _};
use zeroize::Zeroizing;

use crate::error::StoreError;

/// Synced table holding the single account password envelope row.
pub const ACCOUNT_PASSWORD_TABLE: &str = "account_password_envelope";

/// CRDT DDL: one row (`id = 'account'`); the whole envelope is one blob column so concurrent
/// changes resolve last-writer-wins without mixing fields of two envelopes.
pub const ACCOUNT_PASSWORD_DDL: &str = "CREATE TABLE IF NOT EXISTS account_password_envelope (
    id TEXT PRIMARY KEY NOT NULL,
    envelope BLOB NOT NULL DEFAULT x'',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
)";

const ROW_ID: &str = "account";
const ENVELOPE_VERSION_V1: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const CHECK_KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + 4 * 3 + SALT_LEN + NONCE_LEN;
const ENVELOPE_LEN: usize = HEADER_LEN + CHECK_KEY_LEN + TAG_LEN;
const AAD_CONTEXT: &[u8] = b"arxiph.v1.account-password-envelope";

fn kdf_key(
    password: &SecretString,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let params = Params::new(m_kib, t, p, Some(32))
        .map_err(|e| StoreError::Validation(format!("invalid password KDF parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.expose_secret().as_bytes(), salt, key.as_mut())
        .map_err(|e| StoreError::Validation(format!("password KDF failed: {e}")))?;
    Ok(key)
}

fn aad(header: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_CONTEXT.len() + header.len());
    out.extend_from_slice(AAD_CONTEXT);
    out.extend_from_slice(header);
    out
}

/// Seal a new envelope for `password` with a fresh salt and check key.
pub fn seal_envelope(password: &SecretString, profile: KdfProfile) -> Result<Vec<u8>, StoreError> {
    let record = profile
        .params()
        .map_err(|e| StoreError::Validation(format!("password KDF profile: {e}")))?;
    let mut nonce = [0u8; NONCE_LEN];
    let mut check_key = Zeroizing::new([0u8; CHECK_KEY_LEN]);
    getrandom::fill(&mut nonce).map_err(|e| StoreError::Validation(e.to_string()))?;
    getrandom::fill(check_key.as_mut()).map_err(|e| StoreError::Validation(e.to_string()))?;

    let mut out = Vec::with_capacity(ENVELOPE_LEN);
    out.push(ENVELOPE_VERSION_V1);
    out.extend_from_slice(&record.memory_kib.to_le_bytes());
    out.extend_from_slice(&record.time_cost.to_le_bytes());
    out.extend_from_slice(&record.parallelism.to_le_bytes());
    out.extend_from_slice(&record.salt);
    out.extend_from_slice(&nonce);

    let key = kdf_key(
        password,
        record.memory_kib,
        record.time_cost,
        record.parallelism,
        &record.salt,
    )?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| StoreError::Validation("invalid password key length".to_owned()))?;
    let xnonce = XNonce::try_from(&nonce[..])
        .map_err(|_| StoreError::Validation("invalid nonce length".to_owned()))?;
    let ct = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: check_key.as_ref(),
                aad: &aad(&out),
            },
        )
        .map_err(|_| StoreError::Validation("failed to seal password envelope".to_owned()))?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Return `true` when `password` opens `envelope` (the account master password).
pub fn verify_envelope(envelope: &[u8], password: &SecretString) -> Result<bool, StoreError> {
    if envelope.len() != ENVELOPE_LEN || envelope[0] != ENVELOPE_VERSION_V1 {
        return Err(StoreError::Schema(
            "unsupported account password envelope".to_owned(),
        ));
    }
    let word = |i: usize| {
        let mut b = [0u8; 4];
        b.copy_from_slice(&envelope[1 + 4 * i..5 + 4 * i]);
        u32::from_le_bytes(b)
    };
    let salt = &envelope[13..13 + SALT_LEN];
    let nonce = &envelope[13 + SALT_LEN..HEADER_LEN];
    let key = kdf_key(password, word(0), word(1), word(2), salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| StoreError::Validation("invalid password key length".to_owned()))?;
    let xnonce = XNonce::try_from(nonce)
        .map_err(|_| StoreError::Validation("invalid nonce length".to_owned()))?;
    let opened = cipher.decrypt(
        &xnonce,
        Payload {
            msg: &envelope[HEADER_LEN..],
            aad: &aad(&envelope[..HEADER_LEN]),
        },
    );
    Ok(opened.map(Zeroizing::new).is_ok())
}

/// Idempotently create and register the synced envelope table.
pub fn ensure_schema(pb: &PrivateBase) -> Result<(), StoreError> {
    pb.execute(ACCOUNT_PASSWORD_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.sync_table(ACCOUNT_PASSWORD_TABLE)
        .map_err(StoreError::from_privatebase)?;
    Ok(())
}

/// Read the synced envelope, if any device published one (`None` while sealed or absent).
pub fn load_envelope(pb: &PrivateBase) -> Result<Option<Vec<u8>>, StoreError> {
    if pb.is_locked() {
        return Ok(None);
    }
    let res = pb
        .query(
            "SELECT envelope FROM account_password_envelope WHERE id = ?1",
            (ROW_ID,),
        )
        .map_err(StoreError::from_privatebase)?;
    Ok(res
        .rows
        .first()
        .and_then(|row| row.as_bytes(0))
        .map(<[u8]>::to_vec))
}

/// Publish `envelope` as the account password envelope (UPDATE-then-INSERT, never REPLACE).
pub fn store_envelope(pb: &PrivateBase, envelope: &[u8], now_ms: u64) -> Result<(), StoreError> {
    let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let updated = pb
        .execute(
            "UPDATE account_password_envelope SET envelope = ?1, updated_at_ms = ?2 WHERE id = ?3",
            (envelope.to_vec(), now, ROW_ID),
        )
        .map_err(StoreError::from_privatebase)?;
    if updated == 0 {
        pb.execute(
            "INSERT INTO account_password_envelope (id, envelope, updated_at_ms) VALUES (?1, ?2, ?3)",
            (ROW_ID, envelope.to_vec(), now),
        )
        .map_err(StoreError::from_privatebase)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_opens_only_with_the_same_password_and_hides_it() {
        let pw = SecretString::from("Account-Master-Pass!2026");
        let env = seal_envelope(&pw, KdfProfile::MobileLowMemory).expect("seal");
        assert_eq!(env.len(), ENVELOPE_LEN);
        assert!(verify_envelope(&env, &pw).expect("verify"));
        assert!(!verify_envelope(&env, &SecretString::from("other")).expect("verify"));
        let needle = pw.expose_secret().as_bytes();
        assert!(!env.windows(needle.len()).any(|w| w == needle));
        let again = seal_envelope(&pw, KdfProfile::MobileLowMemory).expect("seal");
        assert_ne!(env, again, "fresh salt, nonce, and check key per envelope");
    }
}
