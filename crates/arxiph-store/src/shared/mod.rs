// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared Vaults / Collections, Role-Based Access Control (`roles-v1`), post-eviction
//! post-quantum key rotation, atomic multi-vault [`VaultGroup`] locking, enterprise tenant
//! hooks (`tenant-v1`), and offline-verifiable `.pbevidence` compliance export (BP-21, Seam W3-S1).

pub mod evidence;
pub mod policy;
pub mod rbac;
pub mod rotation;
pub mod tenant;
pub mod vault_group;

use arxiph_crypto::recipient::{RecipientPublicKey, RecipientSecretKey};
use arxiph_crypto::signature::{VaultSigningKey, VaultVerifyingKey};
use arxiph_crypto::{SecurityLevel, VaultItemKey};
use privatebase::evidence::Period;
use privatebase::roles::{Action, Permissions, PermissionsChange};
use privatebase::shares::{AcceptShareDestination, ShareInfo, ShareOptions};
use privatebase::tenant::{CreateTenantOptions, TenantSummary};

use crate::{ArxiphVault, StoreError};

pub use evidence::{EvidenceExportReport, VerifyOptions, verify_evidence_pack_offline};
pub use policy::{
    PERSONAL_VAULT_SHARE_REFUSAL, SHARED_VAULT_ALLOWED_TABLES, SHARED_VAULT_ITEM_TABLES,
    SHARED_VAULTS_SUBDIR, allocate_shared_vault_db_path, ensure_not_personal_vault_for_sharing,
    is_allowed_shared_vault_table,
};
pub use rbac::{
    SharedMemberInfo, SharedVaultSummary, VaultRole, create_shared_vault_with_id,
    leave_shared_vault, list_pending_share_offers, list_rejected_writes,
    rotate_shares_after_device_removal,
};
pub use rotation::{
    EvictionRotationReport, PqVaultKeyEnvelope, open_vault_key_envelope, seal_vault_key_envelope,
};
pub use tenant::{TenantAnchorOptions, is_personal_vault_name, is_personal_vault_path};
pub use vault_group::{VaultGroup, VaultGroupLockReport};

/// Maximum members permitted in a single Arxiph Shared Vault / Collection.
pub const MAX_SHARED_VAULT_MEMBERS: usize = 50;

/// Reserved filename / database name for the user's personal vault (never tenant-escrowed).
pub const PERSONAL_VAULT_DB_NAME: &str = "personal.db";

/// Algorithm ID byte for Standard X-Wing recipient-wrapped shared vault key handoffs.
pub const SHARED_VAULT_WRAP_ALG_XWING_V1: u8 = 0x01;

/// Algorithm ID byte for CNSA 2.0 ML-KEM-1024 recipient-wrapped shared vault key handoffs.
pub const SHARED_VAULT_WRAP_ALG_MLKEM1024_V2: u8 = 0x02;

/// Domain tag signed with vault security-level keys (`ML-DSA-87` on CNSA 2.0, `ML-DSA-65 + Ed25519`
/// on Standard) on `VaultItemKey` rotation receipts.
pub const KEY_ROTATION_RECEIPT_DOMAIN: &str = "Arxiph 2026 shared-vault key-rotation v2";

/// High-level manager for Shared Vaults, RBAC, post-eviction PQ key rotation,
/// agent-seat role enforcement, Enterprise Tenant hooks, and `.pbevidence` export.
#[derive(Debug, Clone, Copy)]
pub struct SharedVaultManager<'a> {
    vault: &'a ArxiphVault,
}

impl<'a> SharedVaultManager<'a> {
    /// Construct a [`SharedVaultManager`] operating on `vault`.
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        Self { vault }
    }

    /// Share the allowlisted item tables of this dedicated non-personal vault in Private Base
    /// `roles-v1` mode. Returns a single-use `privatebase://share/v1/...` invite URI.
    pub async fn create_shared_vault_invite(
        &self,
        options: ShareOptions,
    ) -> Result<String, StoreError> {
        rbac::create_shared_vault_invite(self.vault, options).await
    }

    /// Accept a shared-vault invite into a local database destination.
    pub async fn accept_shared_vault_invite(
        &self,
        invite_uri: &str,
        destination: AcceptShareDestination,
    ) -> Result<ShareInfo, StoreError> {
        rbac::accept_shared_vault_invite(self.vault, invite_uri, destination).await
    }

    /// Invite an additional member with a Arxiph [`VaultRole`]; enforces `<= MAX_SHARED_VAULT_MEMBERS` (50).
    pub async fn invite_member(
        &self,
        share_id: &str,
        role: VaultRole,
        label: Option<&str>,
    ) -> Result<String, StoreError> {
        rbac::invite_member(self.vault, share_id, role, label).await
    }

    /// List members and evaluated Arxiph roles for `share_id`.
    pub fn list_members(&self, share_id: &str) -> Result<Vec<SharedMemberInfo>, StoreError> {
        rbac::list_members(self.vault, share_id)
    }

    /// Return the local user's effective [`VaultRole`] in `share_id`.
    pub fn my_role(&self, share_id: &str) -> Result<VaultRole, StoreError> {
        rbac::my_role(self.vault, share_id)
    }

    /// Check whether the local member may perform `action` on `table` (delegates to `pb.can`).
    pub fn can_perform(
        &self,
        share_id: &str,
        action: Action,
        table: &str,
    ) -> Result<bool, StoreError> {
        rbac::can_perform(self.vault, share_id, action, table)
    }

    /// Guard for AI agent seat grants on shared vaults: returns `Ok(())` only for `Owner`/`Admin`
    /// (and rejects `Viewer`/`Editor` with `StoreError::Validation`).
    pub fn ensure_can_manage_agent_seats(&self, share_id: &str) -> Result<(), StoreError> {
        rbac::ensure_can_manage_agent_seats(self.vault, share_id)
    }

    /// Update a member's role in `share_id`.
    pub async fn set_member_role(
        &self,
        share_id: &str,
        member_id_hex: &str,
        role: VaultRole,
    ) -> Result<SharedMemberInfo, StoreError> {
        rbac::set_member_role(self.vault, share_id, member_id_hex, role).await
    }

    /// Configure table-level permissions / custom roles (`pb.set_permissions`).
    pub async fn set_permissions(
        &self,
        share_id: &str,
        change: PermissionsChange,
    ) -> Result<Permissions, StoreError> {
        rbac::set_permissions(self.vault, share_id, change).await
    }

    /// Summarize a Shared Vault's identity, role, member count, key version, and optional tenant.
    pub fn summarize_shared_vault(
        &self,
        share_id: &str,
        tenant_id_hex: Option<String>,
    ) -> Result<SharedVaultSummary, StoreError> {
        rbac::summarize_shared_vault(self.vault, share_id, tenant_id_hex)
    }

    /// Evict `member_id_hex` via `pb.remove_member`, immediately rotate `vault_meta.vault_item_key`
    /// (`key_version + 1`), generate fresh per-item `ItemKey`s and per-attachment keys, re-encrypt
    /// every item body and attachment atomically, and produce level-matched [`PqVaultKeyEnvelope`]s
    /// (`ML-KEM-1024 + ML-DSA-87` on `CNSA 2.0`, `X-Wing + ML-DSA-65/Ed25519` on `Standard`).
    pub async fn evict_member_and_rotate_keys(
        &self,
        share_id: &str,
        member_id_hex: &str,
        remaining_recipients: &[(String, RecipientPublicKey)],
        issuer_signing_key: &VaultSigningKey,
        now_ms: u64,
    ) -> Result<EvictionRotationReport, StoreError> {
        rotation::evict_member_and_rotate_keys(
            self.vault,
            share_id,
            member_id_hex,
            remaining_recipients,
            issuer_signing_key,
            now_ms,
        )
        .await
    }

    /// Evict `member_id_hex` with explicit `ask_to_wipe` option, performing full key rotation,
    /// item/attachment re-encryption, and level-matched envelope sealing.
    pub async fn evict_member_and_rotate_keys_with_options(
        &self,
        share_id: &str,
        member_id_hex: &str,
        remaining_recipients: &[(String, RecipientPublicKey)],
        issuer_signing_key: &VaultSigningKey,
        now_ms: u64,
        ask_to_wipe: bool,
    ) -> Result<EvictionRotationReport, StoreError> {
        rotation::evict_member_and_rotate_keys_with_options(
            self.vault,
            share_id,
            member_id_hex,
            remaining_recipients,
            issuer_signing_key,
            now_ms,
            ask_to_wipe,
        )
        .await
    }

    /// Verify and unwrap a [`PqVaultKeyEnvelope`] for a remaining recipient, enforcing
    /// `expected_min_level` and pinned `expected_issuer_vk`.
    pub fn open_vault_key_envelope(
        envelope: &PqVaultKeyEnvelope,
        recipient_sk: &RecipientSecretKey,
        expected_min_level: SecurityLevel,
        expected_issuer_vk: &VaultVerifyingKey,
    ) -> Result<VaultItemKey, StoreError> {
        rotation::open_vault_key_envelope(
            envelope,
            recipient_sk,
            expected_min_level,
            expected_issuer_vk,
        )
    }

    /// Create an enterprise tenant (`pb.tenant().create`), refusing if `self.vault` is `personal.db`.
    pub fn create_enterprise_tenant(
        &self,
        options: CreateTenantOptions,
    ) -> Result<TenantSummary, StoreError> {
        tenant::create_enterprise_tenant(self.vault, options)
    }

    /// Anchor a Shared Vault (never `personal.db`) to an enterprise tenant via `TenantAction`.
    pub fn anchor_shared_vault_to_tenant(
        &self,
        share_id: &str,
        anchor: &TenantAnchorOptions,
    ) -> Result<TenantSummary, StoreError> {
        tenant::anchor_shared_vault_to_tenant(self.vault, share_id, anchor)
    }

    /// Export a `.pbevidence` compliance pack via `pb.evidence().export(share_id, period)` and
    /// verify it offline with `evidence_verify` against the caller's pinned `options` (zero
    /// network, zero SQLite). Fails closed if `options.attestor_keys` is empty or any exception
    /// is reported.
    pub async fn export_and_verify_evidence(
        &self,
        share_id: &str,
        period: Period,
        options: &VerifyOptions,
    ) -> Result<EvidenceExportReport, StoreError> {
        evidence::export_and_verify_evidence(self.vault, share_id, period, options).await
    }

    /// Share the allowlisted item tables of this dedicated non-personal vault and return both
    /// the share ID and the single-use invite URI.
    pub async fn create_shared_vault_with_id(
        &self,
        options: ShareOptions,
    ) -> Result<(String, arxiph_crypto::secret::SecretString), StoreError> {
        rbac::create_shared_vault_with_id(self.vault, options).await
    }

    /// Leave a shared vault as a non-owner member.
    pub async fn leave_shared_vault(&self, share_id: &str) -> Result<(), StoreError> {
        rbac::leave_shared_vault(self.vault, share_id).await
    }

    /// List pending incoming share offers not yet accepted.
    pub fn list_pending_share_offers(
        &self,
    ) -> Result<Vec<privatebase::shares::PendingShareOffer>, StoreError> {
        rbac::list_pending_share_offers(self.vault)
    }

    /// List writes rejected by RBAC enforcement for `share_id`.
    pub fn list_rejected_writes(
        &self,
        share_id: &str,
    ) -> Result<Vec<privatebase::roles::RejectedWrite>, StoreError> {
        rbac::list_rejected_writes(self.vault, share_id)
    }

    /// Rotate share keys across all shared vaults after removing a lost or compromised device.
    pub async fn rotate_shares_after_device_removal(&self) -> Result<Vec<String>, StoreError> {
        rbac::rotate_shares_after_device_removal(self.vault).await
    }
}
