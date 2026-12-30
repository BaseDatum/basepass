// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Frozen owner-approval and scoped-disclosure seam for `basepass-mcp` (Seam W3-S6).
//!
//! `basepass-mcp` is strictly fail-closed by default: when desktop IPC is unreachable or
//! unpaired, [`DenyAllApprover`] and [`IpcOwnerApprover`] deny every secret disclosure
//! request and return zero secret bytes. There is no auto-approve flag.

use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use basepass_core::ids::ItemId;
use basepass_crypto::secret::{ExposeSecret, SecretString, serde_helpers as crypto_secret_serde};
use basepass_ipc::{
    AgentDisclosureField, ClientCredentials, IpcErrorCode, IpcRequest, IpcResponse,
    KEM_ALG_XWING_V1, PROTOCOL_VERSION, PairingKey,
};
use basepass_platform::ipc::{AuthenticatedClientChannel, IpcEndpoint, default_ipc_endpoint};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::McpError;
use crate::secrets::{DisclosedSecret, SecretFieldResolver};

/// Default single-disclosure lease TTL returned when desktop IPC approves a secret request.
pub const DEFAULT_DISCLOSURE_TTL_SECS: u64 = 60;

/// Secret field an agent may request disclosure for within its active seat scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RequestedSecretField {
    Username,
    Password,
    Totp,
    ApiSecret,
    SshPublicKey,
    CustomField { label: String },
}

impl RequestedSecretField {
    /// Return a secret-free canonical field kind label for audit events and receipt digests.
    #[must_use]
    pub fn audit_label(&self) -> String {
        match self {
            Self::Username => "username".to_owned(),
            Self::Password => "password".to_owned(),
            Self::Totp => "totp".to_owned(),
            Self::ApiSecret => "api_secret".to_owned(),
            Self::SshPublicKey => "ssh_public_key".to_owned(),
            Self::CustomField { label } => format!("custom_field:{}", label.trim()),
        }
    }
}

/// Metadata-only disclosure approval request presented to the vault owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDisclosureRequest {
    pub grant_id: String,
    pub seat_label: String,
    pub item_id: ItemId,
    pub item_title: String,
    pub field: RequestedSecretField,
    pub reason: String,
    pub is_cloud_model: bool,
    pub cloud_warning: Option<String>,
}

/// Owner decision returned by a [`SecretDisclosureApprover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisclosureDecision {
    /// Approved for single scoped disclosure (with optional lease TTL in seconds).
    Approved { ttl_secs: u64 },
    /// Explicitly denied by the vault owner or policy.
    Denied { reason: String },
}

/// Trait abstracting owner approval for `basepass_request_secret`:
/// - Production desktop mode: [`IpcOwnerApprover`] routes over authenticated X-Wing
///   `basepass-ipc` to `basepass-app`'s `IpcApprovalPrompt` modal.
/// - Headless / test mode: [`CallbackApprover`] / [`DenyAllApprover`] (default fail-closed!).
#[async_trait::async_trait]
pub trait SecretDisclosureApprover: Send + Sync {
    async fn request_approval(
        &self,
        req: &SecretDisclosureRequest,
    ) -> Result<DisclosureDecision, McpError>;
}

/// Secret-free audit record emitted on every MCP tool call (both approved and denied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuditEvent {
    pub occurred_at_ms: u64,
    pub grant_id: String,
    pub seat_label: String,
    pub tool_name: String,
    pub item_id: Option<ItemId>,
    pub field_kind: Option<String>,
    pub outcome: String, // "allowed" | "denied" | "out_of_scope" | "rate_limited" | "expired" | "revoked"
    pub reason: Option<String>,
}

/// Default fail-closed approver: denies every secret disclosure request with zero secret bytes.
#[derive(Debug, Clone)]
pub struct DenyAllApprover {
    reason: String,
}

impl Default for DenyAllApprover {
    fn default() -> Self {
        Self::new()
    }
}

impl DenyAllApprover {
    /// Create a fail-closed approver with the standard denial explanation.
    #[must_use]
    pub fn new() -> Self {
        Self {
            reason:
                "desktop IPC owner approval is unavailable; secret disclosure denied (fail-closed)"
                    .to_owned(),
        }
    }

    /// Create a fail-closed approver with a custom non-secret denial reason.
    #[must_use]
    pub fn with_reason(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

#[async_trait::async_trait]
impl SecretDisclosureApprover for DenyAllApprover {
    async fn request_approval(
        &self,
        _req: &SecretDisclosureRequest,
    ) -> Result<DisclosureDecision, McpError> {
        Ok(DisclosureDecision::Denied {
            reason: self.reason.clone(),
        })
    }
}

type ApprovalCallback =
    Arc<dyn Fn(&SecretDisclosureRequest) -> Result<DisclosureDecision, McpError> + Send + Sync>;

/// Test and embedder approver delegating each metadata-only [`SecretDisclosureRequest`]
/// to a caller-supplied callback.
#[derive(Clone)]
pub struct CallbackApprover {
    callback: ApprovalCallback,
}

impl CallbackApprover {
    /// Construct a [`CallbackApprover`] from a thread-safe decision function.
    #[must_use]
    pub fn new<F>(callback: F) -> Self
    where
        F: Fn(&SecretDisclosureRequest) -> Result<DisclosureDecision, McpError>
            + Send
            + Sync
            + 'static,
    {
        Self {
            callback: Arc::new(callback),
        }
    }
}

impl fmt::Debug for CallbackApprover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackApprover").finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl SecretDisclosureApprover for CallbackApprover {
    async fn request_approval(
        &self,
        req: &SecretDisclosureRequest,
    ) -> Result<DisclosureDecision, McpError> {
        (self.callback)(req)
    }
}

struct StashedIpcSecret {
    item_id: ItemId,
    field: RequestedSecretField,
    secret: DisclosedSecret,
}

/// Production desktop owner approver routing over post-quantum X-Wing `basepass-ipc`
/// (`AuthenticatedClientChannel`) to `basepass-app`'s local IPC server.
///
/// Strictly fail-closed: if credentials are absent, the desktop socket/named pipe is
/// unreachable, OS peer credentials mismatch, the vault is locked, or the owner clicks
/// Deny, returns [`DisclosureDecision::Denied`] with zero secret bytes.
pub struct IpcOwnerApprover {
    endpoint: Option<IpcEndpoint>,
    credentials: Option<ClientCredentials>,
    vault_id: Option<Uuid>,
    lease_ttl_secs: u64,
    stashed_secret: Arc<Mutex<Option<StashedIpcSecret>>>,
}

impl fmt::Debug for IpcOwnerApprover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcOwnerApprover")
            .field("endpoint", &self.endpoint)
            .field("paired", &self.credentials.is_some())
            .field("vault_id", &self.vault_id)
            .field("lease_ttl_secs", &self.lease_ttl_secs)
            .finish()
    }
}

impl IpcOwnerApprover {
    /// Construct an [`IpcOwnerApprover`] targeting an explicit [`IpcEndpoint`] and pinned
    /// X-Wing [`ClientCredentials`].
    #[must_use]
    pub fn new(endpoint: IpcEndpoint, credentials: ClientCredentials) -> Self {
        Self {
            endpoint: Some(endpoint),
            credentials: Some(credentials),
            vault_id: None,
            lease_ttl_secs: DEFAULT_DISCLOSURE_TTL_SECS,
            stashed_secret: Arc::new(Mutex::new(None)),
        }
    }

    /// Construct an [`IpcOwnerApprover`] using the OS default desktop IPC endpoint and
    /// optional credentials loaded from disk. If either is unavailable, all approvals fail closed.
    #[must_use]
    pub fn with_default_endpoint(credentials: Option<ClientCredentials>) -> Self {
        Self {
            endpoint: default_ipc_endpoint().ok(),
            credentials,
            vault_id: None,
            lease_ttl_secs: DEFAULT_DISCLOSURE_TTL_SECS,
            stashed_secret: Arc::new(Mutex::new(None)),
        }
    }

    /// Pin a specific desktop vault UUID instead of auto-selecting the first unlocked vault.
    #[must_use]
    pub const fn with_vault_id(mut self, vault_id: Uuid) -> Self {
        self.vault_id = Some(vault_id);
        self
    }

    /// Override the lease TTL reported in [`DisclosureDecision::Approved`].
    #[must_use]
    pub const fn with_lease_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.lease_ttl_secs = ttl_secs;
        self
    }

    /// Return a paired single-use [`SecretFieldResolver`] that consumes the secret field
    /// returned by the approved desktop IPC round-trip (avoiding double prompts and zeroizing
    /// immediately on read or drop).
    #[must_use]
    pub fn secret_resolver(&self) -> Arc<dyn SecretFieldResolver> {
        Arc::new(IpcStashedSecretResolver {
            stashed_secret: Arc::clone(&self.stashed_secret),
        })
    }

    fn clear_stash(&self) {
        let mut guard = self
            .stashed_secret
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = None;
    }

    fn store_stash(&self, item_id: ItemId, field: RequestedSecretField, secret: DisclosedSecret) {
        let mut guard = self
            .stashed_secret
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some(StashedIpcSecret {
            item_id,
            field,
            secret,
        });
    }
}

#[async_trait::async_trait]
impl SecretDisclosureApprover for IpcOwnerApprover {
    async fn request_approval(
        &self,
        req: &SecretDisclosureRequest,
    ) -> Result<DisclosureDecision, McpError> {
        self.clear_stash();

        let (Some(endpoint), Some(creds)) = (&self.endpoint, &self.credentials) else {
            return Ok(DisclosureDecision::Denied {
                reason: "desktop IPC is not paired or unavailable on this platform; secret disclosure denied (fail-closed)"
                    .to_owned(),
            });
        };

        let mut channel = match AuthenticatedClientChannel::connect(endpoint, creds).await {
            Ok(ch) => ch,
            Err(_) => {
                return Ok(DisclosureDecision::Denied {
                    reason:
                        "desktop IPC server is unreachable; secret disclosure denied (fail-closed)"
                            .to_owned(),
                });
            }
        };

        let vault_id = match self.vault_id {
            Some(id) => id,
            None => match channel.request(1, &IpcRequest::Status).await {
                Ok(env) => match env.payload {
                    IpcResponse::Status {
                        locked: false,
                        unlocked_vault_ids,
                        ..
                    } => match unlocked_vault_ids.first().copied() {
                        Some(id) => id,
                        None => {
                            channel.close();
                            return Ok(DisclosureDecision::Denied {
                                reason:
                                    "desktop app has no unlocked vault; secret disclosure denied"
                                        .to_owned(),
                            });
                        }
                    },
                    IpcResponse::Status { locked: true, .. } => {
                        channel.close();
                        return Ok(DisclosureDecision::Denied {
                            reason: "desktop vault is locked; unlock BasePass before approving secret disclosure"
                                .to_owned(),
                        });
                    }
                    IpcResponse::Error { message, .. } => {
                        channel.close();
                        return Ok(DisclosureDecision::Denied { reason: message });
                    }
                    _ => {
                        channel.close();
                        return Ok(DisclosureDecision::Denied {
                            reason: "unexpected desktop IPC status response (fail-closed)"
                                .to_owned(),
                        });
                    }
                },
                Err(_) => {
                    channel.close();
                    return Ok(DisclosureDecision::Denied {
                        reason: "desktop IPC status query failed (fail-closed)".to_owned(),
                    });
                }
            },
        };

        let ipc_req = IpcRequest::ApproveAgentDisclosure {
            vault_id,
            item_id: req.item_id.as_uuid(),
            grant_id: req.grant_id.clone(),
            seat_label: req.seat_label.clone(),
            field: to_ipc_disclosure_field(&req.field),
            reason: req.reason.clone(),
            is_cloud_model: req.is_cloud_model,
            cloud_warning: req.cloud_warning.clone(),
        };

        let decision = match channel.request(2, &ipc_req).await {
            Ok(env) => match env.payload {
                IpcResponse::AgentDisclosureApproved {
                    value,
                    totp_remaining_secs,
                    totp_period_secs,
                    lease_ttl_secs,
                } => {
                    let disclosed = match (totp_remaining_secs, totp_period_secs) {
                        (Some(rem), Some(period)) => DisclosedSecret::totp(value, rem, period),
                        _ => DisclosedSecret::new(value),
                    };
                    self.store_stash(req.item_id, req.field.clone(), disclosed);
                    DisclosureDecision::Approved {
                        ttl_secs: lease_ttl_secs.min(self.lease_ttl_secs).max(1),
                    }
                }
                IpcResponse::Error { code, message } => {
                    let detail = match code {
                        IpcErrorCode::UserDenied => {
                            if message.trim().is_empty() {
                                "vault owner denied secret disclosure on desktop".to_owned()
                            } else {
                                message
                            }
                        }
                        IpcErrorCode::VaultLocked => {
                            "desktop vault is locked; secret disclosure denied".to_owned()
                        }
                        _ => message,
                    };
                    DisclosureDecision::Denied { reason: detail }
                }
                _ => DisclosureDecision::Denied {
                    reason: "unexpected desktop IPC response (fail-closed)".to_owned(),
                },
            },
            Err(_) => DisclosureDecision::Denied {
                reason: "desktop IPC approval request failed (fail-closed)".to_owned(),
            },
        };

        channel.close();
        Ok(decision)
    }
}

fn to_ipc_disclosure_field(field: &RequestedSecretField) -> AgentDisclosureField {
    match field {
        RequestedSecretField::Username => AgentDisclosureField::Username,
        RequestedSecretField::Password => AgentDisclosureField::Password,
        RequestedSecretField::Totp => AgentDisclosureField::Totp,
        RequestedSecretField::ApiSecret => AgentDisclosureField::ApiSecret,
        RequestedSecretField::SshPublicKey => AgentDisclosureField::SshPublicKey,
        RequestedSecretField::CustomField { label } => AgentDisclosureField::CustomField {
            label: label.clone(),
        },
    }
}

struct IpcStashedSecretResolver {
    stashed_secret: Arc<Mutex<Option<StashedIpcSecret>>>,
}

#[async_trait::async_trait]
impl SecretFieldResolver for IpcStashedSecretResolver {
    async fn resolve_field(
        &self,
        item_id: ItemId,
        field: &RequestedSecretField,
        _now_unix_secs: u64,
    ) -> Result<DisclosedSecret, McpError> {
        let taken = {
            let mut guard = self
                .stashed_secret
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.take()
        };
        match taken {
            Some(stashed) if stashed.item_id == item_id && stashed.field == *field => {
                Ok(stashed.secret)
            }
            _ => Err(McpError::SecretUnavailable(
                "no approved desktop IPC secret available for this request".to_owned(),
            )),
        }
    }
}

/// Persisted JSON layout compatible with `basepass-native-host`'s X-Wing IPC pairing file.
#[derive(Serialize, Deserialize)]
struct StoredIpcPairingFile {
    v: u16,
    kem_alg_id: u8,
    client_id: Uuid,
    label: String,
    #[serde(with = "crypto_secret_serde::secret_string")]
    pairing_key_b64: SecretString,
    server_ek_fingerprint_b64: String,
}

/// Load pinned X-Wing desktop IPC [`ClientCredentials`] from `path`.
///
/// Never logs or exposes the decoded [`PairingKey`]. Rejects version or algorithm mismatches.
pub fn load_ipc_credentials(path: &Path) -> Result<ClientCredentials, McpError> {
    let raw = fs::read(path)?;
    let mut raw_zeroizing = zeroize::Zeroizing::new(raw);
    let parsed: StoredIpcPairingFile = serde_json::from_slice(&raw_zeroizing).map_err(|err| {
        McpError::InvalidConfiguration(format!("invalid IPC pairing file: {err}"))
    })?;
    raw_zeroizing.zeroize();

    if parsed.v != PROTOCOL_VERSION {
        return Err(McpError::InvalidConfiguration(format!(
            "unsupported IPC pairing file version {}",
            parsed.v
        )));
    }
    if parsed.kem_alg_id != KEM_ALG_XWING_V1 {
        return Err(McpError::InvalidConfiguration(format!(
            "unsupported IPC KEM algorithm 0x{:02x}",
            parsed.kem_alg_id
        )));
    }

    let mut key_bytes = STANDARD_NO_PAD
        .decode(parsed.pairing_key_b64.expose_secret())
        .map_err(|_| McpError::InvalidConfiguration("invalid base64 pairing_key_b64".to_owned()))?;
    let key_arr: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
        key_bytes.zeroize();
        McpError::InvalidConfiguration("pairing_key_b64 must decode to 32 bytes".to_owned())
    })?;
    key_bytes.zeroize();

    let fp_bytes = STANDARD_NO_PAD
        .decode(&parsed.server_ek_fingerprint_b64)
        .map_err(|_| {
            McpError::InvalidConfiguration("invalid base64 server_ek_fingerprint_b64".to_owned())
        })?;
    let server_ek_fingerprint: [u8; 32] = fp_bytes.try_into().map_err(|_| {
        McpError::InvalidConfiguration(
            "server_ek_fingerprint_b64 must decode to 32 bytes".to_owned(),
        )
    })?;

    Ok(ClientCredentials {
        client_id: parsed.client_id,
        label: parsed.label,
        pairing_key: PairingKey::from_bytes(key_arr),
        server_ek_fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> SecretDisclosureRequest {
        SecretDisclosureRequest {
            grant_id: "00112233445566778899aabbccddeeff".to_owned(),
            seat_label: "Test Agent".to_owned(),
            item_id: ItemId::new_v7(1_767_052_800_000, [3; 10]),
            item_title: "Staging API".to_owned(),
            field: RequestedSecretField::Password,
            reason: "Authenticate staging deployment".to_owned(),
            is_cloud_model: false,
            cloud_warning: None,
        }
    }

    #[tokio::test]
    async fn deny_all_approver_always_fails_closed() {
        let approver = DenyAllApprover::default();
        let decision = approver
            .request_approval(&sample_request())
            .await
            .expect("returns denied decision");
        assert!(matches!(decision, DisclosureDecision::Denied { .. }));
    }

    #[tokio::test]
    async fn unpaired_ipc_approver_always_fails_closed() {
        let approver = IpcOwnerApprover::with_default_endpoint(None);
        let decision = approver
            .request_approval(&sample_request())
            .await
            .expect("returns denied decision");
        assert!(matches!(decision, DisclosureDecision::Denied { .. }));
    }

    #[test]
    fn requested_secret_field_serde_uses_tagged_snake_case() {
        let json = serde_json::to_value(&RequestedSecretField::ApiSecret).expect("serialize");
        assert_eq!(json, serde_json::json!({ "kind": "api_secret" }));

        let custom = serde_json::to_value(&RequestedSecretField::CustomField {
            label: "Client Secret".to_owned(),
        })
        .expect("serialize custom");
        assert_eq!(
            custom,
            serde_json::json!({ "kind": "custom_field", "label": "Client Secret" })
        );
    }
}
