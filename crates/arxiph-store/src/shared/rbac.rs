// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Role-Based Access Control (RBAC) for Arxiph Shared Vaults backed by Private Base `roles-v1`.

use arxiph_core::ids::VaultId;
use arxiph_crypto::secret::SecretString;
use privatebase::roles::{
    Action, InviteOptions, Member, Permissions, PermissionsChange, RejectedWrite, Role,
};
use privatebase::shares::{AcceptShareDestination, PendingShareOffer, ShareInfo, ShareOptions};
use serde::{Deserialize, Serialize};

use crate::shared::MAX_SHARED_VAULT_MEMBERS;
use crate::shared::policy::{
    ensure_not_personal_vault_for_sharing, is_allowed_shared_vault_table,
    prepare_shared_vault_creation, validate_accept_destination, validate_permissions_change,
};
use crate::{ArxiphVault, StoreError};

/// Arxiph RBAC roles mapped 1:1 onto Private Base `roles-v1` (`privatebase::roles::Role`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VaultRole {
    Owner,
    Admin,
    Editor,
    Custom { name: String },
    Viewer,
}

impl VaultRole {
    /// Convert to Private Base's `privatebase::roles::Role`.
    #[must_use]
    pub fn to_privatebase(&self) -> Role {
        match self {
            Self::Owner => Role::Owner,
            Self::Admin => Role::Admin,
            Self::Editor => Role::Editor,
            Self::Custom { name } => Role::Custom(name.clone()),
            Self::Viewer => Role::Viewer,
        }
    }

    /// Convert from Private Base's `privatebase::roles::Role`.
    #[must_use]
    pub fn from_privatebase(role: &Role) -> Self {
        match role {
            Role::Owner => Self::Owner,
            Role::Admin => Self::Admin,
            Role::Editor => Self::Editor,
            Role::Viewer => Self::Viewer,
            Role::Custom(name) => Self::Custom { name: name.clone() },
        }
    }

    /// Returns `true` if this role unconditionally permits creating, editing, or deleting vault
    /// items.
    ///
    /// Custom roles are fail-closed here because their write scope is table-specific; callers
    /// evaluating a [`VaultRole::Custom`] member should additionally check
    /// [`crate::shared::SharedVaultManager::can_perform`] on `"vault_items"`.
    #[must_use]
    pub fn can_write_items(&self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Editor)
    }

    /// Returns `true` if this role may grant or revoke AI agent seats on this shared vault.
    #[must_use]
    pub fn can_manage_agent_seats(&self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }
}

/// Summary of a Shared Vault / Collection managed alongside `personal.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedVaultSummary {
    pub vault_id: VaultId,
    pub share_id: String,
    pub name: String,
    pub my_role: VaultRole,
    pub member_count: usize,
    pub key_version: u32,
    pub tenant_id_hex: Option<String>,
}

/// Public member entry inside a Shared Vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMemberInfo {
    pub member_id_hex: String,
    pub label: Option<String>,
    pub role: VaultRole,
    pub is_local: bool,
}

impl SharedMemberInfo {
    /// Convert a Private Base [`Member`] into a Arxiph [`SharedMemberInfo`].
    #[must_use]
    pub fn from_privatebase(member: &Member) -> Self {
        Self {
            member_id_hex: member.member_id.to_hex(),
            label: member.label.clone(),
            role: VaultRole::from_privatebase(&member.role),
            is_local: member.is_me,
        }
    }
}

/// Enforce the Arxiph Shared Vault member cap (`MAX_SHARED_VAULT_MEMBERS`).
pub(crate) fn ensure_member_cap(current_member_count: usize) -> Result<(), StoreError> {
    if current_member_count >= MAX_SHARED_VAULT_MEMBERS {
        return Err(StoreError::Validation(format!(
            "shared vault member limit reached ({MAX_SHARED_VAULT_MEMBERS} maximum)"
        )));
    }
    Ok(())
}

/// Share the allowlisted item tables of a dedicated non-personal `vault` in Private Base
/// `roles-v1` mode.
///
/// Refuses `personal.db`, exports only [`crate::shared::SHARED_VAULT_ALLOWED_TABLES`] via
/// `ShareTarget::Tables` (never `ShareTarget::AllTables`), and pins `vault_meta` to
/// `Writers::Owner`.
pub(crate) async fn create_shared_vault_invite(
    vault: &ArxiphVault,
    options: ShareOptions,
) -> Result<String, StoreError> {
    let (target, hardened) = prepare_shared_vault_creation(vault, options)?;
    vault
        .privatebase()
        .share(target, hardened)
        .await
        .map_err(StoreError::from_privatebase)
}

/// Share the allowlisted item tables of a dedicated non-personal `vault` in Private Base
/// `roles-v1` mode and return both the 64-character hex `share_id` and the sealed invite URI
/// (`Seam W10-S2` / `G05`).
pub async fn create_shared_vault_with_id(
    vault: &ArxiphVault,
    options: ShareOptions,
) -> Result<(String, SecretString), StoreError> {
    let (target, hardened) = prepare_shared_vault_creation(vault, options)?;
    let (share_id, invite_uri) = vault
        .privatebase()
        .share_with_id(target, hardened)
        .await
        .map_err(StoreError::from_privatebase)?;
    Ok((share_id, SecretString::from(invite_uri)))
}

/// Voluntarily leave a shared vault (`Seam W10-S2` / `G05`).
///
/// Private Base refuses with `E7908` if the local account is the last remaining owner.
pub async fn leave_shared_vault(vault: &ArxiphVault, share_id: &str) -> Result<(), StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    vault
        .privatebase()
        .leave_share(share_id)
        .await
        .map_err(StoreError::from_privatebase)
}

/// List incoming addressed share offers awaiting acceptance (`Seam W10-S2`).
pub fn list_pending_share_offers(
    vault: &ArxiphVault,
) -> Result<Vec<PendingShareOffer>, StoreError> {
    vault.ensure_unlocked()?;
    vault
        .privatebase()
        .pending_shares()
        .map_err(StoreError::from_privatebase)
}

/// List local rejected or unwound writes recorded by Private Base RBAC for `share_id` (`Seam W10-S2`).
pub fn list_rejected_writes(
    vault: &ArxiphVault,
    share_id: &str,
) -> Result<Vec<RejectedWrite>, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    vault
        .privatebase()
        .rejected_writes(share_id)
        .map_err(StoreError::from_privatebase)
}

/// Rotate this account's share member keys (and epoch keys for owned shares) after removing a
/// compromised or lost device, returning the rotated share IDs as hex strings (`Seam W10-S2`).
pub async fn rotate_shares_after_device_removal(
    vault: &ArxiphVault,
) -> Result<Vec<String>, StoreError> {
    vault.ensure_unlocked()?;
    let rotated = vault
        .privatebase()
        .rotate_shares_after_device_removal()
        .await
        .map_err(StoreError::from_privatebase)?;
    Ok(rotated.into_iter().map(|id| id.to_hex()).collect())
}

/// Accept a shared-vault invite URI into a dedicated non-personal `vault` and `destination`.
pub(crate) async fn accept_shared_vault_invite(
    vault: &ArxiphVault,
    invite_uri: &str,
    destination: AcceptShareDestination,
) -> Result<ShareInfo, StoreError> {
    ensure_not_personal_vault_for_sharing(vault)?;
    validate_accept_destination(&destination)?;
    let trimmed = invite_uri.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Validation(
            "shared vault invite URI must not be empty".to_owned(),
        ));
    }
    let info = vault
        .privatebase()
        .accept_share(trimmed, destination)
        .await
        .map_err(StoreError::from_privatebase)?;
    vault.mark_search_dirty();
    Ok(info)
}

/// Invite an additional member with `role`, enforcing `<= MAX_SHARED_VAULT_MEMBERS` (50).
pub(crate) async fn invite_member(
    vault: &ArxiphVault,
    share_id: &str,
    role: VaultRole,
    label: Option<&str>,
) -> Result<String, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;

    let members = list_members(vault, share_id)?;
    ensure_member_cap(members.len())?;

    let mut opts = InviteOptions::role(role.to_privatebase());
    if let Some(hint) = label.map(str::trim).filter(|s| !s.is_empty()) {
        opts.display_hint = Some(hint.to_owned());
    }
    vault
        .privatebase()
        .invite_to_share(share_id, opts)
        .await
        .map_err(StoreError::from_privatebase)
}

/// List members and evaluated Arxiph roles for `share_id`.
pub(crate) fn list_members(
    vault: &ArxiphVault,
    share_id: &str,
) -> Result<Vec<SharedMemberInfo>, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    let members = vault
        .privatebase()
        .members(share_id)
        .map_err(StoreError::from_privatebase)?;
    Ok(members
        .iter()
        .map(SharedMemberInfo::from_privatebase)
        .collect())
}

/// Return the local user's effective [`VaultRole`] in `share_id`.
pub(crate) fn my_role(vault: &ArxiphVault, share_id: &str) -> Result<VaultRole, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    let role = vault
        .privatebase()
        .my_role(share_id)
        .map_err(StoreError::from_privatebase)?;
    Ok(VaultRole::from_privatebase(&role))
}

/// Check whether the local member may perform `action` on `table`.
///
/// Fails closed (`Ok(false)`) for table actions targeting any table outside
/// [`crate::shared::SHARED_VAULT_ALLOWED_TABLES`] or outside the share's active table list.
pub(crate) fn can_perform(
    vault: &ArxiphVault,
    share_id: &str,
    action: Action,
    table: &str,
) -> Result<bool, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    if matches!(
        action,
        Action::Read | Action::Insert | Action::Update | Action::Delete
    ) {
        if !is_allowed_shared_vault_table(table) {
            return Ok(false);
        }
        let perms = vault
            .privatebase()
            .permissions(share_id)
            .map_err(StoreError::from_privatebase)?;
        if !perms
            .tables
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(table))
        {
            return Ok(false);
        }
    }
    vault
        .privatebase()
        .can(share_id, action, table, None)
        .map_err(StoreError::from_privatebase)
}

/// Guard for AI agent seat grants on shared vaults (`Owner`/`Admin` only).
pub(crate) fn ensure_can_manage_agent_seats(
    vault: &ArxiphVault,
    share_id: &str,
) -> Result<(), StoreError> {
    let role = my_role(vault, share_id)?;
    if role.can_manage_agent_seats() {
        return Ok(());
    }
    Err(StoreError::Validation(format!(
        "role '{role:?}' cannot manage AI agent seats on shared vault '{share_id}' (Owner or Admin required)"
    )))
}

/// Update an existing member's role in `share_id`.
///
/// Promoting a member to [`VaultRole::Owner`] delegates to Private Base's `add_owner`; all other
/// roles delegate to `set_role`.
pub(crate) async fn set_member_role(
    vault: &ArxiphVault,
    share_id: &str,
    member_id_hex: &str,
    role: VaultRole,
) -> Result<SharedMemberInfo, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    let member_id_hex = validate_non_empty(member_id_hex, "member_id_hex")?;

    let member = if role == VaultRole::Owner {
        vault
            .privatebase()
            .add_owner(share_id, member_id_hex)
            .await
            .map_err(StoreError::from_privatebase)?
    } else {
        vault
            .privatebase()
            .set_role(share_id, member_id_hex, role.to_privatebase())
            .await
            .map_err(StoreError::from_privatebase)?
    };
    Ok(SharedMemberInfo::from_privatebase(&member))
}

/// Configure table-level permissions and custom roles for `share_id`.
///
/// Fails closed if `change` references any table outside
/// [`crate::shared::SHARED_VAULT_ALLOWED_TABLES`], loosens `vault_meta` below `Writers::Owner`,
/// or grants a custom role write access to `vault_meta`.
pub(crate) async fn set_permissions(
    vault: &ArxiphVault,
    share_id: &str,
    change: PermissionsChange,
) -> Result<Permissions, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    validate_permissions_change(&change)?;
    vault
        .privatebase()
        .set_permissions(share_id, change)
        .await
        .map_err(StoreError::from_privatebase)
}

/// Build a [`SharedVaultSummary`] for `share_id` on `vault`.
pub(crate) fn summarize_shared_vault(
    vault: &ArxiphVault,
    share_id: &str,
    tenant_id_hex: Option<String>,
) -> Result<SharedVaultSummary, StoreError> {
    vault.ensure_unlocked()?;
    let share_id = validate_non_empty(share_id, "share_id")?;
    let role = my_role(vault, share_id)?;
    let members = list_members(vault, share_id)?;
    let (vault_id, key_version) = vault
        .load_vault_meta_header()?
        .unwrap_or((crate::VaultStore::vault_id(vault), 1));
    let name =
        read_vault_name(vault)?.unwrap_or_else(|| vault.privatebase().database_name().to_owned());
    Ok(SharedVaultSummary {
        vault_id,
        share_id: share_id.to_owned(),
        name,
        my_role: role,
        member_count: members.len(),
        key_version,
        tenant_id_hex,
    })
}

fn read_vault_name(vault: &ArxiphVault) -> Result<Option<String>, StoreError> {
    use privatebase::QueryRowExt as _;

    let res = vault
        .privatebase()
        .query(
            "SELECT vault_name FROM vault_meta ORDER BY created_at_ms ASC, vault_id ASC LIMIT 1",
            (),
        )
        .map_err(StoreError::from_privatebase)?;
    Ok(res
        .rows
        .first()
        .and_then(|row| row.as_str(0))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned))
}

pub(crate) fn validate_non_empty<'a>(
    value: &'a str,
    field: &'static str,
) -> Result<&'a str, StoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(StoreError::Validation(format!("{field} must not be empty")));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_role_roundtrips_with_privatebase_roles_and_predicates() {
        let cases = [
            (VaultRole::Owner, Role::Owner, true, true),
            (VaultRole::Admin, Role::Admin, true, true),
            (VaultRole::Editor, Role::Editor, true, false),
            (
                VaultRole::Custom {
                    name: "auditor".to_owned(),
                },
                Role::Custom("auditor".to_owned()),
                false,
                false,
            ),
            (VaultRole::Viewer, Role::Viewer, false, false),
        ];
        for (vault_role, pb_role, can_write, can_seats) in cases {
            assert_eq!(vault_role.to_privatebase(), pb_role);
            assert_eq!(VaultRole::from_privatebase(&pb_role), vault_role);
            assert_eq!(vault_role.can_write_items(), can_write);
            assert_eq!(vault_role.can_manage_agent_seats(), can_seats);

            let json = serde_json::to_string(&vault_role).expect("serialize VaultRole");
            let decoded: VaultRole = serde_json::from_str(&json).expect("deserialize VaultRole");
            assert_eq!(decoded, vault_role);
        }
    }

    #[test]
    fn member_cap_enforces_exact_fifty_member_limit() {
        assert!(ensure_member_cap(0).is_ok());
        assert!(ensure_member_cap(MAX_SHARED_VAULT_MEMBERS - 1).is_ok());
        let at_cap = ensure_member_cap(MAX_SHARED_VAULT_MEMBERS)
            .expect_err("50 members must reject new invites");
        assert!(matches!(at_cap, StoreError::Validation(_)));
        let over_cap = ensure_member_cap(MAX_SHARED_VAULT_MEMBERS + 5)
            .expect_err("above cap must reject new invites");
        assert!(matches!(over_cap, StoreError::Validation(_)));
    }
}
