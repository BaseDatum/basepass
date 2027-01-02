// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Persistent per-level vault signing keys and synced key-handoff envelope storage.

use arxiph_core::ids::VaultId;
use arxiph_crypto::signature::VaultSigningKey;
use arxiph_crypto::{SecurityLevel, VaultKey};
use crdt_merge::TableMergeRules;
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{PrivateBase, QueryRowExt as _, SyncEngineError, SyncTableOptions, Tx, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::StoreError;
#[cfg(feature = "full")]
use crate::key_handoffs::participant_storage_key;
use crate::key_handoffs::{
    LOCAL_SIGNING_KEYS_TABLE, VAULT_KEY_HANDOFF_SECRET_COLUMN, VAULT_KEY_HANDOFFS_TABLE,
    VAULT_KEY_PARTICIPANTS_TABLE,
};
#[cfg(feature = "full")]
use crate::security_level::ParticipantKind;
use crate::security_level::VaultKeyHandoffEnvelope;
use crate::util::{i64_to_u64, u64_to_i64};
use crate::vault::ArxiphVault;

const VAULT_KEY_PARTICIPANTS_DDL: &str = "CREATE TABLE IF NOT EXISTS vault_key_participants (
    participant_key TEXT PRIMARY KEY NOT NULL,
    participant_id TEXT NOT NULL DEFAULT '',
    participant_kind TEXT NOT NULL DEFAULT 'device',
    label TEXT NOT NULL DEFAULT '',
    wrap_public_key BLOB NOT NULL DEFAULT X'',
    max_supported_level TEXT NOT NULL DEFAULT 'standard',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
)";

const VAULT_KEY_HANDOFFS_DDL: &str = "CREATE TABLE IF NOT EXISTS vault_key_handoffs (
    handoff_id TEXT PRIMARY KEY NOT NULL,
    vault_id TEXT NOT NULL DEFAULT '',
    handoff_kind TEXT NOT NULL DEFAULT 'security_level',
    key_version INTEGER NOT NULL DEFAULT 1,
    security_level TEXT NOT NULL DEFAULT 'cnsa_2_0',
    recipient_id TEXT NOT NULL DEFAULT '',
    wrap_alg_id INTEGER NOT NULL DEFAULT 2,
    signature_alg_id INTEGER NOT NULL DEFAULT 18,
    envelope_secret BLOB NOT NULL DEFAULT X'',
    created_at_ms INTEGER NOT NULL DEFAULT 0
)";

const LOCAL_SIGNING_KEYS_DDL: &str = "CREATE TABLE IF NOT EXISTS _arxiph_local_signing_keys (
    security_level TEXT PRIMARY KEY NOT NULL,
    signing_seed BLOB NOT NULL DEFAULT X'',
    verifying_key BLOB NOT NULL DEFAULT X'',
    created_at_ms INTEGER NOT NULL DEFAULT 0
)";

/// Idempotently create and register `vault_key_participants`, `vault_key_handoffs`, and
/// local-only `_arxiph_local_signing_keys`.
pub fn ensure_schema(pb: &PrivateBase) -> Result<(), StoreError> {
    pb.execute(VAULT_KEY_PARTICIPANTS_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.execute(VAULT_KEY_HANDOFFS_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    pb.execute(LOCAL_SIGNING_KEYS_DDL, ())
        .map_err(StoreError::from_privatebase)?;
    let db = pb.database().map_err(StoreError::from_privatebase)?;
    let sync_opts = SyncTableOptions::default();
    let rules = TableMergeRules::default();
    db.sync_table_with_rules(VAULT_KEY_PARTICIPANTS_TABLE, &sync_opts, &rules)
        .map_err(StoreError::from_privatebase)?;
    db.sync_table_with_rules(VAULT_KEY_HANDOFFS_TABLE, &sync_opts, &rules)
        .map_err(StoreError::from_privatebase)?;
    pb.declare_secret_column(VAULT_KEY_HANDOFFS_TABLE, VAULT_KEY_HANDOFF_SECRET_COLUMN)
        .map_err(StoreError::from_privatebase)?;
    Ok(())
}

/// Non-secret metadata view of one persisted key-handoff envelope in `vault_key_handoffs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredKeyHandoff {
    pub handoff_id: String,
    pub vault_id: VaultId,
    pub handoff_kind: String,
    pub key_version: u32,
    pub security_level: SecurityLevel,
    pub recipient_id: String,
    pub wrap_alg_id: u8,
    pub signature_alg_id: u8,
    pub created_at_ms: u64,
}

impl ArxiphVault {
    /// Load or create this device's persistent [`VaultSigningKey`] for `level` inside the
    /// encrypted local database (never synced).
    pub fn load_or_create_signing_key(
        &self,
        level: SecurityLevel,
        now_ms: u64,
    ) -> Result<VaultSigningKey, StoreError> {
        self.ensure_unlocked()?;
        let pb = self.privatebase();
        let sql = format!(
            "SELECT signing_seed FROM {LOCAL_SIGNING_KEYS_TABLE} WHERE security_level = ?1 LIMIT 1"
        );
        let res = pb
            .query(&sql, (level.as_str(),))
            .map_err(StoreError::from_privatebase)?;

        if let Some(row) = res.rows.first() {
            let raw = row.as_blob(0).ok_or_else(|| {
                StoreError::Schema("_arxiph_local_signing_keys.signing_seed is not BLOB".to_owned())
            })?;
            let seed: [u8; 32] = raw.try_into().map_err(|_| {
                StoreError::Schema(
                    "_arxiph_local_signing_keys.signing_seed must be 32 bytes".to_owned(),
                )
            })?;
            let seed = Zeroizing::new(seed);
            return Ok(VaultSigningKey::from_seed_deterministic(level, *seed)?);
        }

        let seed_key = VaultKey::try_generate()?;
        let signing_key = VaultSigningKey::from_seed_deterministic(level, *seed_key.as_bytes())?;
        let vk_bytes = signing_key.verifying_key().to_bytes();
        let now_i64 = u64_to_i64(now_ms, "_arxiph_local_signing_keys.created_at_ms")?;

        let insert_sql = format!(
            "INSERT INTO {LOCAL_SIGNING_KEYS_TABLE} ( \
                security_level, signing_seed, verifying_key, created_at_ms \
             ) VALUES (?1, ?2, ?3, ?4)"
        );
        pb.execute(
            &insert_sql,
            params![
                level.as_str(),
                seed_key.as_bytes().as_slice(),
                vk_bytes.as_slice(),
                now_i64,
            ],
        )
        .map_err(StoreError::from_privatebase)?;
        drop(seed_key);

        Ok(signing_key)
    }

    /// List persisted key-handoff metadata records (optionally filtered to one `key_version`).
    pub fn list_key_handoffs(
        &self,
        key_version: Option<u32>,
    ) -> Result<Vec<StoredKeyHandoff>, StoreError> {
        self.ensure_unlocked()?;
        let pb = self.privatebase();
        let res = if let Some(kv) = key_version {
            pb.query(
                "SELECT handoff_id, vault_id, handoff_kind, key_version, security_level, \
                        recipient_id, wrap_alg_id, signature_alg_id, created_at_ms \
                 FROM vault_key_handoffs WHERE key_version = ?1 \
                 ORDER BY created_at_ms ASC, handoff_id ASC",
                (i64::from(kv),),
            )
        } else {
            pb.query(
                "SELECT handoff_id, vault_id, handoff_kind, key_version, security_level, \
                        recipient_id, wrap_alg_id, signature_alg_id, created_at_ms \
                 FROM vault_key_handoffs \
                 ORDER BY key_version ASC, created_at_ms ASC, handoff_id ASC",
                (),
            )
        }
        .map_err(StoreError::from_privatebase)?;

        let mut out = Vec::with_capacity(res.rows.len());
        for row in &res.rows {
            let handoff_id = row
                .as_str(0)
                .ok_or_else(|| StoreError::Schema("handoff_id is not TEXT".to_owned()))?
                .to_owned();
            let vid_str = row
                .as_str(1)
                .ok_or_else(|| StoreError::Schema("vault_id is not TEXT".to_owned()))?;
            let vault_id = VaultId::parse_str(vid_str)
                .map_err(|e| StoreError::Schema(format!("invalid handoff vault_id: {e}")))?;
            let handoff_kind = row.as_str(2).unwrap_or("security_level").to_owned();
            let kv_i64 = row.as_i64(3).unwrap_or(1);
            let key_version = u32::try_from(kv_i64).map_err(|_| {
                StoreError::Schema("handoff key_version out of u32 range".to_owned())
            })?;
            let level_str = row.as_str(4).unwrap_or("cnsa_2_0");
            let security_level = SecurityLevel::parse_str(level_str).ok_or_else(|| {
                StoreError::Schema(format!("invalid handoff security_level '{level_str}'"))
            })?;
            let recipient_id = row.as_str(5).unwrap_or_default().to_owned();
            let wrap_alg_id = u8::try_from(row.as_i64(6).unwrap_or(0)).map_err(|_| {
                StoreError::Schema("handoff wrap_alg_id out of u8 range".to_owned())
            })?;
            let signature_alg_id = u8::try_from(row.as_i64(7).unwrap_or(0)).map_err(|_| {
                StoreError::Schema("handoff signature_alg_id out of u8 range".to_owned())
            })?;
            let created_at_ms = i64_to_u64(row.as_i64(8).unwrap_or(0), "created_at_ms")?;
            out.push(StoredKeyHandoff {
                handoff_id,
                vault_id,
                handoff_kind,
                key_version,
                security_level,
                recipient_id,
                wrap_alg_id,
                signature_alg_id,
                created_at_ms,
            });
        }
        Ok(out)
    }

    /// Read a persisted [`VaultKeyHandoffEnvelope`] from `vault_key_handoffs.envelope_secret`.
    pub fn read_level_handoff_envelope(
        &self,
        handoff_id: &str,
    ) -> Result<VaultKeyHandoffEnvelope, StoreError> {
        self.ensure_unlocked()?;
        let raw = self.read_handoff_secret_bytes(handoff_id)?;
        serde_json::from_slice(&raw)
            .map_err(|err| StoreError::Schema(format!("decode VaultKeyHandoffEnvelope: {err}")))
    }

    /// Read a persisted [`crate::shared::PqVaultKeyEnvelope`] from `vault_key_handoffs.envelope_secret`.
    #[cfg(feature = "full")]
    pub fn read_rotation_handoff_envelope(
        &self,
        handoff_id: &str,
    ) -> Result<crate::shared::PqVaultKeyEnvelope, StoreError> {
        self.ensure_unlocked()?;
        let raw = self.read_handoff_secret_bytes(handoff_id)?;
        serde_json::from_slice(&raw)
            .map_err(|err| StoreError::Schema(format!("decode PqVaultKeyEnvelope: {err}")))
    }

    fn read_handoff_secret_bytes(&self, handoff_id: &str) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let handle = self
            .privatebase()
            .get_secret(
                VAULT_KEY_HANDOFFS_TABLE,
                (handoff_id,),
                VAULT_KEY_HANDOFF_SECRET_COLUMN,
            )
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(|| StoreError::NotFound {
                kind: "key_handoff",
                id: handoff_id.to_owned(),
            })?;
        let raw = handle
            .reveal_bytes()
            .map_err(StoreError::from_privatebase)?;
        let out = Zeroizing::new(raw.to_vec());
        drop(raw);
        handle.close();
        Ok(out)
    }
}

pub(crate) fn persist_level_handoffs_in_tx(
    tx: &Tx,
    envelopes: &[VaultKeyHandoffEnvelope],
    now_i64: i64,
) -> Result<(), SyncEngineError> {
    for env in envelopes {
        let handoff_id = format!(
            "level:{}:v{}:{}",
            env.vault_id, env.key_version, env.recipient_id
        );
        let encoded = serde_json::to_vec(env).map_err(|err| {
            SyncEngineError::InvalidArgument(format!("encode VaultKeyHandoffEnvelope: {err}"))
        })?;
        upsert_handoff_row_in_tx(
            tx,
            &handoff_id,
            &env.vault_id.to_string(),
            "security_level",
            i64::from(env.key_version),
            env.security_level.as_str(),
            &env.recipient_id,
            i64::from(env.alg_id),
            i64::from(env.signature_alg_id),
            encoded.as_slice(),
            now_i64,
        )?;
    }
    Ok(())
}

#[cfg(feature = "full")]
pub(crate) fn persist_rotation_handoffs_in_tx(
    tx: &Tx,
    envelopes: &[crate::shared::PqVaultKeyEnvelope],
    evicted_member_id_hex: &str,
    now_i64: i64,
) -> Result<(), SyncEngineError> {
    let evicted_key = participant_storage_key(ParticipantKind::Member, evicted_member_id_hex);
    tx.execute(
        "DELETE FROM vault_key_participants WHERE participant_key = ?1",
        (&evicted_key,),
    )?;
    for env in envelopes {
        let handoff_id = format!(
            "evict:{}:v{}:{}",
            env.vault_id, env.key_version, env.recipient_member_id_hex
        );
        let encoded = serde_json::to_vec(env).map_err(|err| {
            SyncEngineError::InvalidArgument(format!("encode PqVaultKeyEnvelope: {err}"))
        })?;
        upsert_handoff_row_in_tx(
            tx,
            &handoff_id,
            &env.vault_id.to_string(),
            "eviction_rotation",
            i64::from(env.key_version),
            env.security_level.as_str(),
            &env.recipient_member_id_hex,
            i64::from(env.alg_id),
            i64::from(env.signature_alg_id),
            encoded.as_slice(),
            now_i64,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn upsert_handoff_row_in_tx(
    tx: &Tx,
    handoff_id: &str,
    vault_id: &str,
    handoff_kind: &str,
    key_version: i64,
    security_level: &str,
    recipient_id: &str,
    wrap_alg_id: i64,
    signature_alg_id: i64,
    envelope_bytes: &[u8],
    created_at_ms: i64,
) -> Result<(), SyncEngineError> {
    let exists = tx.query(
        "SELECT handoff_id FROM vault_key_handoffs WHERE handoff_id = ?1",
        (handoff_id,),
    )?;
    if exists.rows.is_empty() {
        tx.execute(
            "INSERT INTO vault_key_handoffs ( \
                handoff_id, vault_id, handoff_kind, key_version, security_level, \
                recipient_id, wrap_alg_id, signature_alg_id, envelope_secret, created_at_ms \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                handoff_id,
                vault_id,
                handoff_kind,
                key_version,
                security_level,
                recipient_id,
                wrap_alg_id,
                signature_alg_id,
                envelope_bytes,
                created_at_ms,
            ],
        )?;
    } else {
        tx.execute(
            "UPDATE vault_key_handoffs \
             SET vault_id = ?1, handoff_kind = ?2, key_version = ?3, security_level = ?4, \
                 recipient_id = ?5, wrap_alg_id = ?6, signature_alg_id = ?7, \
                 envelope_secret = ?8, created_at_ms = ?9 \
             WHERE handoff_id = ?10",
            params![
                vault_id,
                handoff_kind,
                key_version,
                security_level,
                recipient_id,
                wrap_alg_id,
                signature_alg_id,
                envelope_bytes,
                created_at_ms,
                handoff_id,
            ],
        )?;
    }
    Ok(())
}
