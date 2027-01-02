// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Enrolled participant key registry, persistent per-level vault signing keys, and
//! synced key-handoff envelope storage (`vault_key_participants`, `vault_key_handoffs`,
//! `_arxiph_local_signing_keys`).

mod storage;

use std::collections::BTreeMap;

use arxiph_crypto::SecurityLevel;
use arxiph_crypto::recipient::RecipientPublicKey;
use privatebase::{QueryRowExt as _, params};

use crate::error::StoreError;
use crate::security_level::{EnrolledParticipant, ParticipantKind};
use crate::util::u64_to_i64;
use crate::vault::ArxiphVault;

pub use storage::{StoredKeyHandoff, ensure_schema};
pub(crate) use storage::persist_level_handoffs_in_tx;
#[cfg(feature = "full")]
pub(crate) use storage::persist_rotation_handoffs_in_tx;

/// Synced CRDT table storing enrolled recipient public keys for devices, agent seats, and members.
pub const VAULT_KEY_PARTICIPANTS_TABLE: &str = "vault_key_participants";

/// Synced CRDT table storing sealed PQ key-handoff envelopes (`envelope_secret` is a secret column).
pub const VAULT_KEY_HANDOFFS_TABLE: &str = "vault_key_handoffs";

/// Declared Private Base secret column on [`VAULT_KEY_HANDOFFS_TABLE`].
pub const VAULT_KEY_HANDOFF_SECRET_COLUMN: &str = "envelope_secret";

/// Local-only (never synced) table holding this device's per-level persistent vault signing seeds.
pub(crate) const LOCAL_SIGNING_KEYS_TABLE: &str = "_arxiph_local_signing_keys";

pub(crate) fn participant_storage_key(kind: ParticipantKind, id: &str) -> String {
    format!("{}:{}", kind_to_sql(kind), id.trim().to_ascii_lowercase())
}

fn kind_to_sql(kind: ParticipantKind) -> &'static str {
    match kind {
        ParticipantKind::Device => "device",
        ParticipantKind::AgentSeat => "agent_seat",
        ParticipantKind::Member => "member",
    }
}

fn kind_from_sql(raw: &str) -> Option<ParticipantKind> {
    match raw {
        "device" => Some(ParticipantKind::Device),
        "agent_seat" => Some(ParticipantKind::AgentSeat),
        "member" => Some(ParticipantKind::Member),
        _ => None,
    }
}

fn unenrolled_participant(
    kind: ParticipantKind,
    id: String,
    label: String,
) -> EnrolledParticipant {
    EnrolledParticipant {
        id,
        label,
        kind,
        wrap_public_key: RecipientPublicKey {
            alg_id: 0x00,
            public_key: Vec::new(),
        },
        max_supported_level: SecurityLevel::Standard,
    }
}

fn insert_or_mark_unenrolled(
    merged: &mut BTreeMap<String, EnrolledParticipant>,
    registered: &BTreeMap<String, EnrolledParticipant>,
    kind: ParticipantKind,
    id: String,
    label: String,
) {
    let key = participant_storage_key(kind, &id);
    if merged.contains_key(&key) {
        return;
    }
    if let Some(found) = registered.get(&key) {
        merged.insert(key, found.clone());
    } else {
        merged.insert(key, unenrolled_participant(kind, id, label));
    }
}

impl ArxiphVault {
    /// Register or update an enrolled participant's verified recipient wrapping key.
    pub fn register_participant(
        &self,
        participant: &EnrolledParticipant,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let trimmed_id = participant.id.trim();
        if trimmed_id.is_empty() {
            return Err(StoreError::Validation(
                "participant.id must not be empty".to_owned(),
            ));
        }
        participant.wrap_public_key.validate()?;
        let key_level = participant.wrap_public_key.security_level()?;
        if !key_level.meets(participant.max_supported_level) {
            return Err(StoreError::Validation(format!(
                "participant '{}' declares max_supported_level {} exceeding key alg 0x{:02x}",
                trimmed_id,
                participant.max_supported_level.display_label(),
                participant.wrap_public_key.alg_id
            )));
        }

        let pk_key = participant_storage_key(participant.kind, trimmed_id);
        let pk_bytes = participant.wrap_public_key.to_bytes();
        let now_i64 = u64_to_i64(now_ms, "vault_key_participants.updated_at_ms")?;
        let label = participant.label.trim();
        let effective_label = if label.is_empty() { trimmed_id } else { label };
        let pb = self.privatebase();

        let exists = pb
            .query(
                "SELECT participant_key FROM vault_key_participants WHERE participant_key = ?1",
                (&pk_key,),
            )
            .map_err(StoreError::from_privatebase)?;
        if exists.rows.is_empty() {
            pb.execute(
                "INSERT INTO vault_key_participants ( \
                    participant_key, participant_id, participant_kind, label, \
                    wrap_public_key, max_supported_level, updated_at_ms \
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    pk_key.as_str(),
                    trimmed_id,
                    kind_to_sql(participant.kind),
                    effective_label,
                    pk_bytes.as_slice(),
                    participant.max_supported_level.as_str(),
                    now_i64,
                ],
            )
            .map_err(StoreError::from_privatebase)?;
        } else {
            pb.execute(
                "UPDATE vault_key_participants \
                 SET participant_id = ?1, participant_kind = ?2, label = ?3, \
                     wrap_public_key = ?4, max_supported_level = ?5, updated_at_ms = ?6 \
                 WHERE participant_key = ?7",
                params![
                    trimmed_id,
                    kind_to_sql(participant.kind),
                    effective_label,
                    pk_bytes.as_slice(),
                    participant.max_supported_level.as_str(),
                    now_i64,
                    pk_key.as_str(),
                ],
            )
            .map_err(StoreError::from_privatebase)?;
        }
        Ok(())
    }

    /// Remove a participant key registration (for example after revoking a device or seat).
    pub fn remove_participant(
        &self,
        kind: ParticipantKind,
        participant_id: &str,
    ) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let key = participant_storage_key(kind, participant_id);
        self.privatebase()
            .execute(
                "DELETE FROM vault_key_participants WHERE participant_key = ?1",
                (&key,),
            )
            .map_err(StoreError::from_privatebase)?;
        Ok(())
    }

    /// List all participants currently registered in `vault_key_participants`.
    pub fn list_registered_participants(&self) -> Result<Vec<EnrolledParticipant>, StoreError> {
        self.ensure_unlocked()?;
        let res = self
            .privatebase()
            .query(
                "SELECT participant_id, participant_kind, label, wrap_public_key, max_supported_level \
                 FROM vault_key_participants \
                 ORDER BY participant_key ASC",
                (),
            )
            .map_err(StoreError::from_privatebase)?;

        let mut out = Vec::with_capacity(res.rows.len());
        for row in &res.rows {
            let id = row
                .as_str(0)
                .ok_or_else(|| StoreError::Schema("participant_id is not TEXT".to_owned()))?
                .to_owned();
            let kind_str = row
                .as_str(1)
                .ok_or_else(|| StoreError::Schema("participant_kind is not TEXT".to_owned()))?;
            let kind = kind_from_sql(kind_str).ok_or_else(|| {
                StoreError::Schema(format!("unknown participant_kind '{kind_str}'"))
            })?;
            let label = row.as_str(2).unwrap_or(&id).to_owned();
            let raw_pk = row.as_bytes(3).unwrap_or(&[]);
            let wrap_public_key = RecipientPublicKey::from_bytes(raw_pk).unwrap_or_else(|_| {
                RecipientPublicKey {
                    alg_id: 0x00,
                    public_key: Vec::new(),
                }
            });
            let max_level_str = row.as_str(4).unwrap_or("standard");
            let max_supported_level =
                SecurityLevel::parse_str(max_level_str).unwrap_or(SecurityLevel::Standard);
            out.push(EnrolledParticipant {
                id,
                label,
                kind,
                wrap_public_key,
                max_supported_level,
            });
        }
        Ok(out)
    }

    /// Collect every real device, active agent seat, and shared-vault member known to this vault.
    ///
    /// Any enrolled device, active seat, or non-local shared-vault member missing a registered
    /// recipient public key in `vault_key_participants` is returned as an unenrolled placeholder
    /// that fails closed in [`Self::check_participants_for_security_level`].
    pub fn collect_enrolled_participants(
        &self,
        active_seats: &[(String, String)],
    ) -> Result<Vec<EnrolledParticipant>, StoreError> {
        self.ensure_unlocked()?;
        let registered: BTreeMap<String, EnrolledParticipant> = self
            .list_registered_participants()?
            .into_iter()
            .map(|p| (participant_storage_key(p.kind, &p.id), p))
            .collect();

        let mut merged: BTreeMap<String, EnrolledParticipant> = BTreeMap::new();

        for (grant_id, label) in active_seats {
            insert_or_mark_unenrolled(
                &mut merged,
                &registered,
                ParticipantKind::AgentSeat,
                grant_id.clone(),
                label.clone(),
            );
        }

        if let Ok(devices) = self.privatebase().device_history().devices() {
            for dev in devices {
                if dev.is_this_device || !dev.active {
                    continue;
                }
                let dev_hex = dev.device_id.to_string();
                let label = dev.device_name.unwrap_or_else(|| dev_hex.clone());
                insert_or_mark_unenrolled(
                    &mut merged,
                    &registered,
                    ParticipantKind::Device,
                    dev_hex,
                    label,
                );
            }
        }

        #[cfg(feature = "sync")]
        {
            if let Ok(peers) = self.known_peers() {
                for peer in peers {
                    let dev_hex = peer
                        .device_id
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| hex::encode(peer.peer_id.as_bytes()));
                    let label = dev_hex.clone();
                    insert_or_mark_unenrolled(
                        &mut merged,
                        &registered,
                        ParticipantKind::Device,
                        dev_hex,
                        label,
                    );
                }
            }
            if let Ok(shares) = self.privatebase().shares() {
                for share in shares {
                    let sid = share.id.to_hex();
                    if let Ok(members) = self.privatebase().members(&sid) {
                        for m in members {
                            if m.is_me {
                                continue;
                            }
                            let mid = m.member_id.to_hex();
                            let label = m.label.unwrap_or_else(|| mid.clone());
                            insert_or_mark_unenrolled(
                                &mut merged,
                                &registered,
                                ParticipantKind::Member,
                                mid,
                                label,
                            );
                        }
                    }
                }
            }
        }

        for (key, participant) in registered {
            merged.entry(key).or_insert(participant);
        }

        Ok(merged.into_values().collect())
    }

    /// Resolve registered recipient keys for all remaining non-local members of `share_id`
    /// excluding `evicted_member_id_hex`. Fails closed if any remaining member lacks a
    /// registered key satisfying this vault's [`SecurityLevel`].
    #[cfg(feature = "full")]
    pub fn resolve_share_recipient_keys(
        &self,
        share_id: &str,
        evicted_member_id_hex: &str,
    ) -> Result<Vec<(String, RecipientPublicKey)>, StoreError> {
        self.ensure_unlocked()?;
        let security_level = self.security_level()?;
        let evicted = evicted_member_id_hex.trim();
        let members = self
            .privatebase()
            .members(share_id.trim())
            .map_err(StoreError::from_privatebase)?;
        let registered: BTreeMap<String, EnrolledParticipant> = self
            .list_registered_participants()?
            .into_iter()
            .filter(|p| p.kind == ParticipantKind::Member)
            .map(|p| (p.id.trim().to_ascii_lowercase(), p))
            .collect();

        let mut recipients = Vec::new();
        let mut missing_or_incompatible = Vec::new();
        for m in members {
            let member_hex = m.member_id.to_hex();
            if m.is_me || member_hex.eq_ignore_ascii_case(evicted) {
                continue;
            }
            let key_lookup = member_hex.to_ascii_lowercase();
            match registered.get(&key_lookup) {
                Some(p) if p.supports(security_level) => {
                    recipients.push((member_hex, p.wrap_public_key.clone()));
                }
                Some(p) => {
                    let reason = p.incompatibility_reason(security_level).unwrap_or_else(|| {
                        format!("member {member_hex} cannot meet {security_level}")
                    });
                    missing_or_incompatible.push(reason);
                }
                None => {
                    let label = m.label.as_deref().unwrap_or(&member_hex);
                    missing_or_incompatible.push(format!(
                        "member '{label}' ({member_hex}) has no registered {} recipient key",
                        security_level.display_label()
                    ));
                }
            }
        }

        if !missing_or_incompatible.is_empty() {
            return Err(StoreError::Validation(format!(
                "cannot rotate shared vault keys without compatible recipient keys for all remaining members: {}",
                missing_or_incompatible.join("; ")
            )));
        }
        Ok(recipients)
    }
}
