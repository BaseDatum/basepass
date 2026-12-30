// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Scoped single-field secret resolution with mandatory zeroization and debug redaction.
//!
//! Never exposes raw `ItemKey`, `VaultItemKey`, SSH private keys, or passkey private keys.

use std::fmt;
use std::sync::Arc;

use basepass_core::ids::ItemId;
use basepass_core::item::{CustomFieldValue, ItemContent, LinkedFieldTarget, VaultItem};
use basepass_crypto::secret::{REDACTED, SecretString, secret_string};
use basepass_ipc::ItemPayload as IpcItemPayload;
use basepass_store::{BasePassVault, VaultStore as _};

use crate::approval::RequestedSecretField;
use crate::error::McpError;

/// Single disclosed secret field held in a zeroizing [`SecretString`] with redacted [`fmt::Debug`].
#[derive(Clone)]
pub struct DisclosedSecret {
    /// Disclosed field value (zeroized on drop; never formatted in `Debug`).
    pub value: SecretString,
    /// Remaining validity window in seconds for live `Totp` disclosures.
    pub totp_remaining_secs: Option<u32>,
    /// Time-step period in seconds for live `Totp` disclosures.
    pub totp_period_secs: Option<u32>,
}

impl DisclosedSecret {
    /// Construct a plain single-field secret disclosure.
    #[must_use]
    pub const fn new(value: SecretString) -> Self {
        Self {
            value,
            totp_remaining_secs: None,
            totp_period_secs: None,
        }
    }

    /// Construct a live TOTP disclosure with remaining validity metadata.
    #[must_use]
    pub const fn totp(code: SecretString, remaining_secs: u32, period_secs: u32) -> Self {
        Self {
            value: code,
            totp_remaining_secs: Some(remaining_secs),
            totp_period_secs: Some(period_secs),
        }
    }
}

impl fmt::Debug for DisclosedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisclosedSecret")
            .field("value", &REDACTED)
            .field("totp_remaining_secs", &self.totp_remaining_secs)
            .field("totp_period_secs", &self.totp_period_secs)
            .finish()
    }
}

/// Resolves a single approved [`RequestedSecretField`] for an in-scope vault item.
///
/// Only invoked AFTER:
/// 1. `SeatToolRouter::check_grant_active` succeeds,
/// 2. `item_id` is verified to exist inside the seat's granted read-only scope copy, and
/// 3. [`crate::approval::SecretDisclosureApprover::request_approval`] returns `Approved`.
#[async_trait::async_trait]
pub trait SecretFieldResolver: Send + Sync {
    async fn resolve_field(
        &self,
        item_id: ItemId,
        field: &RequestedSecretField,
        now_unix_secs: u64,
    ) -> Result<DisclosedSecret, McpError>;
}

/// Default fail-closed resolver used when neither a local unlocked vault nor an authenticated
/// desktop IPC channel is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllSecretResolver;

#[async_trait::async_trait]
impl SecretFieldResolver for DenyAllSecretResolver {
    async fn resolve_field(
        &self,
        _item_id: ItemId,
        _field: &RequestedSecretField,
        _now_unix_secs: u64,
    ) -> Result<DisclosedSecret, McpError> {
        Err(McpError::SecretUnavailable(
            "no unlocked vault or authenticated desktop IPC secret provider is attached".to_owned(),
        ))
    }
}

/// In-process [`SecretFieldResolver`] backed by a local [`BasePassVault`].
///
/// Decrypts the single in-scope item via `BasePassVault::get_item`, extracts ONLY the requested
/// field into [`DisclosedSecret`], and immediately drops the rest of the [`VaultItem`] so all
/// unrequested secrets are zeroized.
pub struct VaultSecretResolver {
    vault: Arc<BasePassVault>,
}

impl VaultSecretResolver {
    /// Wrap an open [`BasePassVault`] for scoped single-field disclosure.
    #[must_use]
    pub const fn new(vault: Arc<BasePassVault>) -> Self {
        Self { vault }
    }
}

impl fmt::Debug for VaultSecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSecretResolver")
            .field("vault_id", &self.vault.vault_id())
            .field("is_locked", &self.vault.is_locked())
            .finish()
    }
}

#[async_trait::async_trait]
impl SecretFieldResolver for VaultSecretResolver {
    async fn resolve_field(
        &self,
        item_id: ItemId,
        field: &RequestedSecretField,
        now_unix_secs: u64,
    ) -> Result<DisclosedSecret, McpError> {
        if self.vault.is_locked() {
            return Err(McpError::SecretUnavailable(
                "vault is locked; unlock the vault before disclosing secrets".to_owned(),
            ));
        }
        let item = self.vault.get_item(item_id).await?;
        extract_field_from_vault_item(&item, field, now_unix_secs)
    }
}

/// Extract ONLY the requested field from a decrypted [`VaultItem`].
///
/// Never exposes raw `ItemKey`, `VaultItemKey`, SSH private keys, or passkey private keys.
pub fn extract_field_from_vault_item(
    item: &VaultItem,
    field: &RequestedSecretField,
    now_unix_secs: u64,
) -> Result<DisclosedSecret, McpError> {
    if item.metadata.is_deleted() {
        return Err(McpError::SecretUnavailable(
            "trashed vault items cannot be disclosed to agent seats".to_owned(),
        ));
    }

    match field {
        RequestedSecretField::Username => {
            let username = match &item.payload.content {
                ItemContent::Login(login) => login.username.as_ref(),
                ItemContent::Identity(id) => id.username.as_ref(),
                ItemContent::ApiCredential(api) => api.key_id.as_ref(),
                _ => None,
            }
            .ok_or_else(|| {
                McpError::SecretUnavailable("item has no username/key_id field".to_owned())
            })?;
            Ok(DisclosedSecret::new(secret_string(username.clone())))
        }
        RequestedSecretField::Password => {
            let password = match &item.payload.content {
                ItemContent::Login(login) => login.password.as_ref(),
                ItemContent::SshKey(ssh) => ssh.passphrase.as_ref(),
                _ => None,
            }
            .ok_or_else(|| McpError::SecretUnavailable("item has no password field".to_owned()))?;
            Ok(DisclosedSecret::new(password.clone()))
        }
        RequestedSecretField::Totp => {
            let totp = match &item.payload.content {
                ItemContent::Login(login) => login.totp.as_ref(),
                _ => None,
            }
            .ok_or_else(|| {
                McpError::SecretUnavailable("item has no TOTP authenticator configured".to_owned())
            })?;
            let generated = totp
                .code_at(now_unix_secs)
                .map_err(|err| McpError::SecretUnavailable(format!("TOTP error: {err}")))?;
            Ok(DisclosedSecret::totp(
                generated.code,
                generated.remaining_secs,
                totp.period(),
            ))
        }
        RequestedSecretField::ApiSecret => match &item.payload.content {
            ItemContent::ApiCredential(api) => Ok(DisclosedSecret::new(api.secret.clone())),
            _ => Err(McpError::SecretUnavailable(
                "item is not an API credential".to_owned(),
            )),
        },
        RequestedSecretField::SshPublicKey => match &item.payload.content {
            ItemContent::SshKey(ssh) if !ssh.public_key.trim().is_empty() => {
                Ok(DisclosedSecret::new(secret_string(ssh.public_key.clone())))
            }
            _ => Err(McpError::SecretUnavailable(
                "item has no SSH public key".to_owned(),
            )),
        },
        RequestedSecretField::CustomField { label } => {
            let needle = label.trim();
            if needle.is_empty() {
                return Err(McpError::SecretUnavailable(
                    "custom field label must not be empty".to_owned(),
                ));
            }
            let matched = item
                .payload
                .custom_fields
                .iter()
                .find(|cf| cf.name.eq_ignore_ascii_case(needle))
                .ok_or_else(|| {
                    McpError::SecretUnavailable(format!(
                        "custom field '{needle}' not found on item"
                    ))
                })?;

            match &matched.value {
                CustomFieldValue::Text(v) => Ok(DisclosedSecret::new(secret_string(v.clone()))),
                CustomFieldValue::Hidden(v) => Ok(DisclosedSecret::new(v.clone())),
                CustomFieldValue::Boolean(b) => {
                    Ok(DisclosedSecret::new(secret_string(b.to_string())))
                }
                CustomFieldValue::Linked(target) => match target {
                    LinkedFieldTarget::LoginUsername => extract_field_from_vault_item(
                        item,
                        &RequestedSecretField::Username,
                        now_unix_secs,
                    ),
                    LinkedFieldTarget::LoginPassword => extract_field_from_vault_item(
                        item,
                        &RequestedSecretField::Password,
                        now_unix_secs,
                    ),
                    _ => Err(McpError::SecretUnavailable(format!(
                        "linked custom field '{needle}' targets a non-disclosable field"
                    ))),
                },
            }
        }
    }
}

/// Extract ONLY the requested field from a decrypted desktop [`IpcItemPayload`].
pub fn extract_field_from_ipc_payload(
    payload: &IpcItemPayload,
    field: &RequestedSecretField,
) -> Result<DisclosedSecret, McpError> {
    match field {
        RequestedSecretField::Username => payload
            .username
            .as_ref()
            .map(|u| DisclosedSecret::new(secret_string(u.clone())))
            .ok_or_else(|| {
                McpError::SecretUnavailable("IPC item payload has no username".to_owned())
            }),
        RequestedSecretField::Password => payload
            .password
            .as_ref()
            .map(|p| DisclosedSecret::new(p.clone()))
            .ok_or_else(|| {
                McpError::SecretUnavailable("IPC item payload has no password".to_owned())
            }),
        RequestedSecretField::Totp => Err(McpError::SecretUnavailable(
            "TOTP codes must be requested via IpcRequest::TotpCode".to_owned(),
        )),
        RequestedSecretField::ApiSecret => {
            if let Some(secret) = payload.password.as_ref() {
                return Ok(DisclosedSecret::new(secret.clone()));
            }
            payload
                .fields
                .iter()
                .find(|f| {
                    f.name.eq_ignore_ascii_case("secret")
                        || f.name.eq_ignore_ascii_case("api_secret")
                        || f.name.eq_ignore_ascii_case("token")
                })
                .map(|f| DisclosedSecret::new(f.value.clone()))
                .ok_or_else(|| {
                    McpError::SecretUnavailable("IPC item payload has no API secret".to_owned())
                })
        }
        RequestedSecretField::SshPublicKey => payload
            .ssh_public_key
            .as_ref()
            .filter(|pk| !pk.trim().is_empty())
            .map(|pk| DisclosedSecret::new(secret_string(pk.clone())))
            .ok_or_else(|| {
                McpError::SecretUnavailable("IPC item payload has no SSH public key".to_owned())
            }),
        RequestedSecretField::CustomField { label } => {
            let needle = label.trim();
            if needle.is_empty() {
                return Err(McpError::SecretUnavailable(
                    "custom field label must not be empty".to_owned(),
                ));
            }
            payload
                .fields
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(needle))
                .map(|f| DisclosedSecret::new(f.value.clone()))
                .ok_or_else(|| {
                    McpError::SecretUnavailable(format!(
                        "custom field '{needle}' not found in IPC item payload"
                    ))
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use basepass_core::ids::VaultId;
    use basepass_core::item::{
        ApiCredentialItem, CustomField, ItemMetadata, ItemPayload, LoginItem, SshKeyItem,
        SshKeyType,
    };
    use basepass_core::totp::TotpSecret;
    use basepass_crypto::ItemType;
    use basepass_crypto::secret::ExposeSecret;

    use super::*;

    fn test_ids() -> (VaultId, ItemId) {
        (
            VaultId::new_v7(1_767_052_800_000, [1; 10]),
            ItemId::new_v7(1_767_052_800_001, [2; 10]),
        )
    }

    #[test]
    fn disclosed_secret_debug_redacts_value() {
        let s = DisclosedSecret::new(secret_string("TOP_SECRET_VALUE_999".to_owned()));
        let dbg = format!("{s:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("TOP_SECRET_VALUE_999"));
    }

    #[test]
    fn extracts_login_password_username_totp_and_custom_fields() {
        let (vault_id, item_id) = test_ids();
        let totp = TotpSecret::from_otpauth_uri(
            "otpauth://totp/BasePass:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=BasePass",
        )
        .expect("valid totp");
        let login = LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(secret_string("hunter2-secret".to_owned())),
            totp: Some(totp),
            ..LoginItem::default()
        };
        let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
        payload.custom_fields = vec![
            CustomField::hidden("Recovery PIN", "884422"),
            CustomField::text("Env", "staging"),
        ];
        let meta = ItemMetadata::new(
            item_id,
            vault_id,
            ItemType::Login,
            "Staging",
            1_767_052_800_000,
        );
        let item = VaultItem::new(meta, payload).expect("valid login item");

        let user = extract_field_from_vault_item(&item, &RequestedSecretField::Username, 59)
            .expect("username");
        assert_eq!(user.value.expose_secret(), "alice@example.com");

        let pw = extract_field_from_vault_item(&item, &RequestedSecretField::Password, 59)
            .expect("password");
        assert_eq!(pw.value.expose_secret(), "hunter2-secret");

        let code =
            extract_field_from_vault_item(&item, &RequestedSecretField::Totp, 59).expect("totp");
        assert_eq!(code.value.expose_secret(), "287082");
        assert_eq!(code.totp_remaining_secs, Some(1));
        assert_eq!(code.totp_period_secs, Some(30));

        let custom = extract_field_from_vault_item(
            &item,
            &RequestedSecretField::CustomField {
                label: "recovery pin".to_owned(),
            },
            59,
        )
        .expect("custom field");
        assert_eq!(custom.value.expose_secret(), "884422");
    }

    #[test]
    fn extracts_api_secret_and_ssh_public_key_never_private_key() {
        let (vault_id, item_id) = test_ids();
        let api = ApiCredentialItem {
            service: Some("Stripe".to_owned()),
            key_id: Some("pk_test_123".to_owned()),
            secret: secret_string("sk_test_super_secret".to_owned()),
            ..ApiCredentialItem::default()
        };
        let api_item = VaultItem::new(
            ItemMetadata::new(
                item_id,
                vault_id,
                ItemType::ApiCredential,
                "Stripe",
                1_767_052_800_000,
            ),
            ItemPayload::new(ItemContent::ApiCredential(api)),
        )
        .expect("valid api item");
        let sec = extract_field_from_vault_item(&api_item, &RequestedSecretField::ApiSecret, 0)
            .expect("api secret");
        assert_eq!(sec.value.expose_secret(), "sk_test_super_secret");

        let ssh = SshKeyItem {
            private_key: secret_string("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET".to_owned()),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host".to_owned(),
            fingerprint: "SHA256:test".to_owned(),
            key_type: Some(SshKeyType::Ed25519),
            passphrase: None,
            comment: None,
        };
        let ssh_item = VaultItem::new(
            ItemMetadata::new(
                item_id,
                vault_id,
                ItemType::SshKey,
                "Deploy Key",
                1_767_052_800_000,
            ),
            ItemPayload::new(ItemContent::SshKey(ssh)),
        )
        .expect("valid ssh item");
        let pubkey =
            extract_field_from_vault_item(&ssh_item, &RequestedSecretField::SshPublicKey, 0)
                .expect("ssh public key");
        assert_eq!(
            pubkey.value.expose_secret(),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host"
        );
        // Password on SSH item without passphrase must fail closed.
        assert!(
            extract_field_from_vault_item(&ssh_item, &RequestedSecretField::Password, 0).is_err()
        );
    }
}
