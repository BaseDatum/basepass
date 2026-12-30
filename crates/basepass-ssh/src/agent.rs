// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `ssh_agent_lib::agent::Session` implementation backed by an unlocked [`BasePassVault`]
//! and a mandatory fail-closed per-use [`SshApprovalGate`] (`Seam W4-S3`).

use std::fmt;
use std::sync::{Arc, RwLock};

use basepass_core::ItemType;
use basepass_core::ids::ItemId;
use basepass_core::item::ItemContent;
use basepass_store::{BasePassVault, ItemFilter, VaultStore};
use sha2::{Digest as _, Sha256};
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, AddSmartcardKeyConstrained, Extension, Identity,
    PublicCredential, RemoveIdentity, SignRequest, SmartcardKey,
};
use ssh_key::{PublicKey, Signature};

use crate::keys::{
    SshPublicKeyEntry, SshSignPurpose, classify_ssh_sign_payload, parse_vault_ssh_public_key,
    sign_ssh_payload_signature,
};

/// Metadata-only per-use approval prompt presented to the vault owner before EVERY SSH signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSignApprovalRequest {
    pub item_id: ItemId,
    pub key_title: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub purpose: SshSignPurpose,
    pub peer_pid: Option<u32>,
    pub data_sha256_hex: String,
}

/// Fail-closed per-use owner approval gate invoked before every SSH signature.
#[async_trait::async_trait]
pub trait SshApprovalGate: Send + Sync {
    async fn request_sign_approval(&self, req: &SshSignApprovalRequest) -> bool;
}

/// `ssh_agent_lib::agent::Session` implementation backed by `Arc<RwLock<Option<Arc<BasePassVault>>>>`
/// and a mandatory per-use [`SshApprovalGate`].
///
/// Security invariants:
/// - Vault locked -> `request_identities()` returns `Ok(vec![])` (zero error spam, zero keys)
///   and `sign()` fails closed with `AgentError::Failure`.
/// - Private keys are NEVER cached in RAM between requests; each approved `sign()` decrypts the
///   single matching `SshKeyItem` transiently from the unlocked vault, signs, and drops/zeroizes.
/// - `add_identity` / `remove_identity` / `remove_all_identities` return `AgentError::Failure`
///   (keys are managed strictly inside BasePass vaults).
#[derive(Clone)]
pub struct BasePassSshAgent {
    vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>,
    approval_gate: Arc<dyn SshApprovalGate>,
    peer_pid: Option<u32>,
}

impl fmt::Debug for BasePassSshAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasePassSshAgent")
            .field("peer_pid", &self.peer_pid)
            .finish_non_exhaustive()
    }
}

impl BasePassSshAgent {
    /// Construct a new OpenSSH agent session backed by `vault_slot` and `approval_gate`.
    #[must_use]
    pub fn new(
        vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>,
        approval_gate: Arc<dyn SshApprovalGate>,
    ) -> Self {
        Self {
            vault_slot,
            approval_gate,
            peer_pid: None,
        }
    }

    /// Attach the verified OS peer process ID (`SO_PEERCRED` / `LOCAL_PEERPID` /
    /// `GetNamedPipeClientProcessId`) for display in owner approval prompts.
    #[must_use]
    pub fn with_peer_pid(mut self, peer_pid: Option<u32>) -> Self {
        self.peer_pid = peer_pid;
        self
    }

    /// Read the currently open, unlocked vault handle without holding any lock across `.await`.
    fn unlocked_vault(&self) -> Option<Arc<BasePassVault>> {
        let vault = self
            .vault_slot
            .read()
            .ok()
            .and_then(|guard| guard.clone())?;
        if vault.is_locked() {
            return None;
        }
        Some(vault)
    }

    /// Locate the non-secret public metadata of the active vault SSH key matching `target`.
    ///
    /// Every fetched `VaultItem` is dropped inside this helper so zero private key material
    /// lingers in RAM while awaiting owner approval.
    async fn find_matching_public_entry(
        vault: &BasePassVault,
        target: &ssh_key::public::KeyData,
    ) -> Option<SshPublicKeyEntry> {
        let filter = ItemFilter {
            item_type: Some(ItemType::SshKey),
            ..ItemFilter::default()
        };
        let metas = vault.list_items(&filter).await.ok()?;
        for meta in metas {
            if meta.is_deleted() {
                continue;
            }
            let Ok(item) = vault.get_item(meta.id).await else {
                if vault.is_locked() {
                    return None;
                }
                continue;
            };
            if item.metadata.is_deleted() {
                continue;
            }
            let ItemContent::SshKey(ssh) = &item.payload.content else {
                continue;
            };
            let Ok(entry) = parse_vault_ssh_public_key(item.metadata.id, &item.metadata.title, ssh)
            else {
                continue;
            };
            if let Ok(pk) = PublicKey::from_openssh(&entry.public_key_openssh)
                && pk.key_data() == target
            {
                return Some(entry);
            }
        }
        None
    }
}

#[ssh_agent_lib::async_trait]
impl Session for BasePassSshAgent {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        let Some(vault) = self.unlocked_vault() else {
            return Ok(Vec::new());
        };

        let filter = ItemFilter {
            item_type: Some(ItemType::SshKey),
            ..ItemFilter::default()
        };
        let Ok(metas) = vault.list_items(&filter).await else {
            return Ok(Vec::new());
        };

        let mut identities = Vec::new();
        for meta in metas {
            if meta.is_deleted() {
                continue;
            }
            let Ok(item) = vault.get_item(meta.id).await else {
                if vault.is_locked() {
                    return Ok(Vec::new());
                }
                continue;
            };
            if item.metadata.is_deleted() {
                continue;
            }
            let ItemContent::SshKey(ssh) = &item.payload.content else {
                continue;
            };
            let Ok(entry) = parse_vault_ssh_public_key(item.metadata.id, &item.metadata.title, ssh)
            else {
                continue;
            };
            let Ok(pk) = PublicKey::from_openssh(&entry.public_key_openssh) else {
                continue;
            };
            identities.push(Identity {
                credential: PublicCredential::Key(pk.key_data().clone()),
                comment: entry.comment,
            });
        }

        Ok(identities)
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let Some(vault) = self.unlocked_vault() else {
            return Err(AgentError::Failure);
        };

        let requested_key_data = request.credential.key_data();
        let Some(matched) = Self::find_matching_public_entry(&vault, requested_key_data).await
        else {
            return Err(AgentError::Failure);
        };

        // Drop vault reference before prompting; re-verify unlock status after owner responds.
        drop(vault);

        let purpose = classify_ssh_sign_payload(&request.data);
        let data_sha256_hex = hex::encode(Sha256::digest(&request.data));
        let approval_req = SshSignApprovalRequest {
            item_id: matched.item_id,
            key_title: matched.title,
            fingerprint: matched.fingerprint,
            algorithm: matched.algorithm,
            purpose,
            peer_pid: self.peer_pid,
            data_sha256_hex,
        };

        if !self
            .approval_gate
            .request_sign_approval(&approval_req)
            .await
        {
            return Err(AgentError::Failure);
        }

        // Re-verify the vault remained open and unlocked across the owner approval wait.
        let Some(vault_after) = self.unlocked_vault() else {
            return Err(AgentError::Failure);
        };

        // Fetch and decrypt ONLY the single matching SSH key transiently, sign, and drop.
        let fresh_item = vault_after
            .get_item(matched.item_id)
            .await
            .map_err(|_| AgentError::Failure)?;
        if fresh_item.metadata.is_deleted() {
            return Err(AgentError::Failure);
        }
        let ItemContent::SshKey(ssh) = &fresh_item.payload.content else {
            return Err(AgentError::Failure);
        };

        // Verify the item's public key still matches the requested key before signing.
        let fresh_entry =
            parse_vault_ssh_public_key(fresh_item.metadata.id, &fresh_item.metadata.title, ssh)
                .map_err(|_| AgentError::Failure)?;
        let fresh_pk = PublicKey::from_openssh(&fresh_entry.public_key_openssh)
            .map_err(|_| AgentError::Failure)?;
        if fresh_pk.key_data() != requested_key_data {
            return Err(AgentError::Failure);
        }

        let signature = sign_ssh_payload_signature(ssh, &request.data, request.flags)
            .map_err(|_| AgentError::Failure)?;
        drop(fresh_item);

        Ok(signature)
    }

    async fn add_identity(&mut self, _identity: AddIdentity) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn add_identity_constrained(
        &mut self,
        _identity: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn remove_identity(&mut self, _identity: RemoveIdentity) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn add_smartcard_key(&mut self, _key: SmartcardKey) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn add_smartcard_key_constrained(
        &mut self,
        _key: AddSmartcardKeyConstrained,
    ) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn remove_smartcard_key(&mut self, _key: SmartcardKey) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn lock(&mut self, _key: String) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn unlock(&mut self, _key: String) -> Result<(), AgentError> {
        Err(AgentError::Failure)
    }

    async fn extension(&mut self, _extension: Extension) -> Result<Option<Extension>, AgentError> {
        Err(AgentError::ExtensionFailure)
    }
}
