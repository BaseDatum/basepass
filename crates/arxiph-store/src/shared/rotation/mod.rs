// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-eviction `VaultItemKey` rotation, fresh per-item `ItemKey` generation, full item-body
//! and attachment re-encryption, and atomic SQLite commit.
//!
//! - Uses the vault's active [`SecurityLevel`] suite (`ML-KEM-1024` + `ML-DSA-87` on `CNSA 2.0`,
//!   `X-Wing` + `ML-DSA-65/Ed25519` on `Standard`).
//! - Generates a **brand-new random 256-bit `ItemKey`** for every item and a **brand-new random
//!   256-bit file key** for every attachment, decrypting and re-encrypting every `payload_secret`
//!   and every attachment blob so an evicted member who saved prior `ItemKey`s cannot decrypt any
//!   post-eviction ciphertexts.
//! - Commits all rotated item keys, re-encrypted item bodies, re-encrypted attachments,
//!   `vault_meta.vault_item_key`, and persisted `vault_key_handoffs` inside **one atomic SQLite
//!   transaction** (`BEGIN IMMEDIATE ... COMMIT`).

mod envelope;
mod reencrypt;

use std::collections::BTreeSet;

use arxiph_crypto::recipient::RecipientPublicKey;
use arxiph_crypto::signature::VaultSigningKey;
use arxiph_crypto::{CryptoError, SecurityLevel, VaultKey, derive_vault_item_key};
use privatebase::roles::RemoveOptions;
use privatebase::{SyncEngineError, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::shared::rbac::validate_non_empty;
use crate::util::u64_to_i64;
use crate::{ArxiphVault, StoreError};

pub use envelope::{PqVaultKeyEnvelope, open_vault_key_envelope, seal_vault_key_envelope};
use reencrypt::{prepare_rotated_attachments, prepare_rotated_items};

/// Report returned after evicting a member, rotating `VaultItemKey`, generating fresh per-item
/// and per-attachment keys, re-encrypting all item bodies and attachments, and attesting PQ
/// recipient envelopes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionRotationReport {
    pub share_id: String,
    pub removed_member_id_hex: String,
    pub security_level: SecurityLevel,
    pub wrap_alg_id: u8,
    pub signature_alg_id: u8,
    pub previous_key_version: u32,
    pub new_key_version: u32,
    pub items_rewrapped: usize,
    pub attachments_reencrypted: usize,
    pub recipient_envelopes: Vec<PqVaultKeyEnvelope>,
    pub pb_removal_summary: String,
}

/// Evict `member_id_hex` via Private Base `remove_member` (`ask_to_wipe: true`), rotate
/// `vault_meta.vault_item_key`, generate fresh `ItemKey`s and attachment keys, re-encrypt every
/// item body and attachment, and atomically commit with level-matched [`PqVaultKeyEnvelope`]s.
pub(crate) async fn evict_member_and_rotate_keys(
    vault: &ArxiphVault,
    share_id: &str,
    member_id_hex: &str,
    remaining_recipients: &[(String, RecipientPublicKey)],
    issuer_signing_key: &VaultSigningKey,
    now_ms: u64,
) -> Result<EvictionRotationReport, StoreError> {
    evict_member_and_rotate_keys_with_options(
        vault,
        share_id,
        member_id_hex,
        remaining_recipients,
        issuer_signing_key,
        now_ms,
        true,
    )
    .await
}

/// Same as [`evict_member_and_rotate_keys`], allowing callers (such as CLI `arx shared evict`)
/// to pass `ask_to_wipe`.
pub(crate) async fn evict_member_and_rotate_keys_with_options(
    vault: &ArxiphVault,
    share_id: &str,
    member_id_hex: &str,
    remaining_recipients: &[(String, RecipientPublicKey)],
    issuer_signing_key: &VaultSigningKey,
    now_ms: u64,
    ask_to_wipe: bool,
) -> Result<EvictionRotationReport, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    let removed_id = validate_non_empty(member_id_hex, "member_id_hex")?;
    let now_i64 = u64_to_i64(now_ms, "vault_meta.updated_at_ms")?;

    // 1. Enforce the vault's active SecurityLevel on both the issuer signer and every recipient.
    let security_level = vault.security_level()?;
    let expected_sig_alg = security_level.signature_algorithm();
    if issuer_signing_key.alg_id() != expected_sig_alg.as_u8() {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            issuer_signing_key.alg_id(),
        )));
    }

    let pb = vault.privatebase();
    let current_members = pb
        .members(share_id)
        .map_err(StoreError::from_privatebase)?;
    let expected_remaining: BTreeSet<String> = current_members
        .iter()
        .filter(|m| !m.is_me)
        .map(|m| m.member_id.to_hex().to_ascii_lowercase())
        .filter(|hex| !hex.eq_ignore_ascii_case(removed_id))
        .collect();

    let mut seen_recipients = BTreeSet::new();
    for (recipient_hex, recipient_pk) in remaining_recipients {
        let trimmed = validate_non_empty(recipient_hex, "recipient_member_id_hex")?;
        if trimmed.eq_ignore_ascii_case(removed_id) {
            return Err(StoreError::Validation(
                "cannot issue rotated vault key envelope to evicted member".to_owned(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if !seen_recipients.insert(lower) {
            return Err(StoreError::Validation(format!(
                "duplicate recipient_member_id_hex '{trimmed}'"
            )));
        }
        recipient_pk.validate()?;
        if !recipient_pk.security_level()?.meets(security_level) {
            return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
                recipient_pk.alg_id,
            )));
        }
    }

    // Fail closed if any remaining non-local member was omitted (e.g. caller passed `&[]`).
    let missing: Vec<String> = expected_remaining
        .iter()
        .filter(|member| !seen_recipients.contains(*member))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(StoreError::Validation(format!(
            "missing recipient public key(s) for remaining share member(s): {}",
            missing.join(", ")
        )));
    }

    // 2. Load current VaultItemKey and generate a fresh VaultItemKey (key_version + 1).
    let (vault_id, old_vik, old_key_ver) = vault.ensure_vault_meta(now_ms)?;
    let new_key_ver = old_key_ver
        .checked_add(1)
        .ok_or_else(|| StoreError::Validation("vault key_version overflow".to_owned()))?;

    let fresh_vault_key = VaultKey::try_generate()?;
    let new_vik = derive_vault_item_key(&fresh_vault_key, vault_id.as_uuid());
    drop(fresh_vault_key);

    // 3. Pre-compute fresh ItemKeys + re-encrypted item bodies and attachment blobs before
    //    mutating any SQLite rows.
    let rotated_items = prepare_rotated_items(vault, vault_id, &old_vik, &new_vik, new_key_ver)?;
    let rotated_attachments =
        prepare_rotated_attachments(vault, vault_id, &old_vik, &new_vik, new_key_ver)?;

    // 4. Seal level-matched recipient PQ envelopes before evicting or writing.
    let mut recipient_envelopes = Vec::with_capacity(remaining_recipients.len());
    for (recipient_hex, recipient_pk) in remaining_recipients {
        let env = seal_vault_key_envelope(
            security_level,
            vault_id,
            new_key_ver,
            recipient_hex,
            recipient_pk,
            &new_vik,
            issuer_signing_key,
        )?;
        recipient_envelopes.push(env);
    }

    // 5. Evict the member in Private Base (rotates share epoch keys immediately).
    let pb_report = pb
        .remove_member(share_id, removed_id, RemoveOptions { ask_to_wipe })
        .await
        .map_err(StoreError::from_privatebase)?;
    let pb_removal_summary = format!(
        "member={} new_epoch={} keeps_copies={}: {}",
        pb_report.member_id.to_hex(),
        pb_report.new_epoch,
        pb_report.keeps_copies,
        pb_report.explanation
    );

    // 6. Commit all rotated item keys, item bodies, attachments, vault_meta, and handoffs in
    //    ONE atomic SQLite transaction (either everything rotates or nothing does).
    let new_key_ver_i64 = i64::from(new_key_ver);
    let vault_id_str = vault_id.to_string();
    let new_vik_bytes = Zeroizing::new(new_vik.as_bytes().to_vec());
    pb.transaction(|tx| {
        for entry in &rotated_items {
            let affected = tx.execute(
                "UPDATE vault_items \
                 SET key_version = ?1, rev = ?2, updated_at_ms = ?3, \
                     wrapped_item_key = ?4, payload_secret = ?5 \
                 WHERE id = ?6",
                params![
                    new_key_ver_i64,
                    entry.new_rev_i64,
                    now_i64,
                    entry.new_wrapped_blob.as_slice(),
                    entry.new_payload_blob.as_slice(),
                    entry.id_str.as_str(),
                ],
            )?;
            if affected != 1 {
                return Err(SyncEngineError::InvalidArgument(format!(
                    "expected 1 vault_items row for '{}' during rotation, updated {affected}",
                    entry.id_str
                )));
            }
        }
        for att in &rotated_attachments {
            let affected = tx.execute(
                "UPDATE item_attachments \
                 SET blob_ref = ?1, wrapped_file_key = ?2 \
                 WHERE id = ?3",
                params![
                    &att.new_blob_ref,
                    att.new_wrapped_file_key.as_slice(),
                    att.id_str.as_str(),
                ],
            )?;
            if affected != 1 {
                return Err(SyncEngineError::InvalidArgument(format!(
                    "expected 1 item_attachments row for '{}' during rotation, updated {affected}",
                    att.id_str
                )));
            }
        }
        let meta_affected = tx.execute(
            "UPDATE vault_meta \
             SET key_version = ?1, updated_at_ms = ?2, vault_item_key = ?3 \
             WHERE singleton = ?4 AND vault_id = ?5",
            params![
                new_key_ver_i64,
                now_i64,
                new_vik_bytes.as_slice(),
                crate::schema::VAULT_META_SINGLETON_KEY,
                vault_id_str.as_str(),
            ],
        )?;
        if meta_affected != 1 {
            return Err(SyncEngineError::InvalidArgument(format!(
                "expected 1 vault_meta row for '{vault_id_str}' during rotation, updated {meta_affected}"
            )));
        }
        crate::key_handoffs::persist_rotation_handoffs_in_tx(
            tx,
            &recipient_envelopes,
            removed_id,
            now_i64,
        )?;
        Ok(())
    })
    .map_err(StoreError::from_privatebase)?;

    drop(new_vik_bytes);
    drop(old_vik);
    drop(new_vik);

    vault.mark_search_dirty();
    vault.emit_items_changed();

    Ok(EvictionRotationReport {
        share_id: share_id.to_owned(),
        removed_member_id_hex: pb_report.member_id.to_hex(),
        security_level,
        wrap_alg_id: security_level.wrap_algorithm().as_u8(),
        signature_alg_id: expected_sig_alg.as_u8(),
        previous_key_version: old_key_ver,
        new_key_version: new_key_ver,
        items_rewrapped: rotated_items.len(),
        attachments_reencrypted: rotated_attachments.len(),
        recipient_envelopes,
        pb_removal_summary,
    })
}
