// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Frozen owner-approval and scoped-disclosure seam for `arxiph-mcp` (Seam W3-S6).
//!
//! `arxiph-mcp` is strictly fail-closed by default: when desktop IPC is unreachable or
//! unpaired, [`DenyAllApprover`] and [`IpcOwnerApprover`] deny every secret disclosure
//! request and return zero secret bytes. There is no auto-approve flag.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use arxiph_agent::SeatAccessMode;
use arxiph_core::ids::ItemId;
use arxiph_ipc::{
    AgentDisclosureField, ClientCredentials, IpcErrorCode, IpcRequest, IpcResponse,
    SeatAccessMode as IpcSeatAccessMode,
};
use arxiph_platform::ipc::{
    AuthenticatedClientChannel, IpcEndpoint, IpcTransportError, PairedCredentialFile,
    default_ipc_endpoint,
};
use rmcp::schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
    #[serde(default)]
    pub access_mode: SeatAccessMode,
}

/// Owner decision returned by a [`SecretDisclosureApprover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisclosureDecision {
    /// Approved for single scoped disclosure (with optional lease TTL in seconds).
    Approved { ttl_secs: u64 },
    /// Explicitly denied by the vault owner or policy.
    Denied { reason: String },
}

/// Trait abstracting owner approval for `arxiph_request_secret`:
/// - Production desktop mode: [`IpcOwnerApprover`] routes over authenticated X-Wing
///   `arxiph-ipc` to `arxiph-app`'s `IpcApprovalPrompt` modal.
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

type StashedSecretMap = HashMap<(ItemId, String), VecDeque<DisclosedSecret>>;

/// Production desktop owner approver routing over post-quantum X-Wing `arxiph-ipc`
/// (`AuthenticatedClientChannel`) to `arxiph-app`'s local IPC server.
///
/// Strictly fail-closed: if credentials are absent, the desktop socket/named pipe is
/// unreachable, OS peer credentials mismatch, the vault is locked, or the owner clicks
/// Deny, returns [`DisclosureDecision::Denied`] with zero secret bytes.
pub struct IpcOwnerApprover {
    endpoint: Option<IpcEndpoint>,
    credentials: Option<ClientCredentials>,
    vault_id: Option<Uuid>,
    lease_ttl_secs: u64,
    stashed_secrets: Arc<Mutex<StashedSecretMap>>,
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
            stashed_secrets: Arc::new(Mutex::new(HashMap::new())),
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
            stashed_secrets: Arc::new(Mutex::new(HashMap::new())),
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
            stashed_secrets: Arc::clone(&self.stashed_secrets),
        })
    }

    fn store_stash(&self, item_id: ItemId, field: &RequestedSecretField, secret: DisclosedSecret) {
        let mut guard = self
            .stashed_secrets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .entry((item_id, field.audit_label()))
            .or_default()
            .push_back(secret);
    }
}

#[async_trait::async_trait]
impl SecretDisclosureApprover for IpcOwnerApprover {
    async fn request_approval(
        &self,
        req: &SecretDisclosureRequest,
    ) -> Result<DisclosureDecision, McpError> {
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
                            reason: "desktop vault is locked; unlock Arxiph before approving secret disclosure"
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
            access_mode: to_ipc_access_mode(req.access_mode),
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
                    self.store_stash(req.item_id, &req.field, disclosed);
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

fn to_ipc_access_mode(mode: SeatAccessMode) -> IpcSeatAccessMode {
    match mode {
        SeatAccessMode::UseOnly => IpcSeatAccessMode::UseOnly,
        SeatAccessMode::Reveal => IpcSeatAccessMode::Reveal,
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
    stashed_secrets: Arc<Mutex<StashedSecretMap>>,
}

#[async_trait::async_trait]
impl SecretFieldResolver for IpcStashedSecretResolver {
    async fn resolve_field(
        &self,
        item_id: ItemId,
        field: &RequestedSecretField,
        _now_unix_secs: u64,
    ) -> Result<DisclosedSecret, McpError> {
        let key = (item_id, field.audit_label());
        let taken = {
            let mut guard = self
                .stashed_secrets
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let popped = guard.get_mut(&key).and_then(VecDeque::pop_front);
            if guard.get(&key).is_some_and(VecDeque::is_empty) {
                guard.remove(&key);
            }
            popped
        };
        taken.ok_or_else(|| {
            McpError::SecretUnavailable(
                "no approved desktop IPC secret available for this request".to_owned(),
            )
        })
    }
}

/// Load pinned X-Wing desktop IPC [`ClientCredentials`] from `path`.
///
/// Delegates to [`PairedCredentialFile`] in `arxiph-platform::ipc`, enforcing owner-only
/// permissions on Unix, symlink rejection, schema/KEM validation, and zeroized secret buffers.
pub fn load_ipc_credentials(path: &Path) -> Result<ClientCredentials, McpError> {
    match PairedCredentialFile::new(path).load() {
        Ok(Some(creds)) => Ok(creds),
        Ok(None) => Err(McpError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("IPC pairing credentials file not found: {}", path.display()),
        ))),
        Err(IpcTransportError::Io(err)) => Err(McpError::Io(err)),
        Err(IpcTransportError::Credentials(msg)) => Err(McpError::InvalidConfiguration(msg)),
        Err(other) => Err(McpError::IpcTransport(other)),
    }
}

#[cfg(test)]
mod tests {
    use arxiph_ipc::{PairingKey, generate_client_id};
    use arxiph_platform::ipc::MCP_PAIRING_FILENAME;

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
            access_mode: SeatAccessMode::Reveal,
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

    #[test]
    fn load_ipc_credentials_uses_shared_paired_credential_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(MCP_PAIRING_FILENAME);

        // Missing file maps cleanly to NotFound I/O error.
        let missing = load_ipc_credentials(&path);
        assert!(matches!(
            missing,
            Err(McpError::Io(ref err)) if err.kind() == std::io::ErrorKind::NotFound
        ));

        let creds = ClientCredentials {
            client_id: generate_client_id().unwrap(),
            label: "Arxiph MCP Server".into(),
            pairing_key: PairingKey::generate().unwrap(),
            server_ek_fingerprint: [0x33; 32],
        };
        PairedCredentialFile::new(&path).save(&creds).unwrap();

        let loaded = load_ipc_credentials(&path).unwrap();
        assert_eq!(loaded.client_id, creds.client_id);
        assert_eq!(loaded.label, creds.label);
        assert_eq!(
            loaded.pairing_key.expose_bytes(),
            creds.pairing_key.expose_bytes()
        );
        assert_eq!(loaded.server_ek_fingerprint, creds.server_ek_fingerprint);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = load_ipc_credentials(&path).unwrap_err();
            assert!(matches!(err, McpError::InvalidConfiguration(_)));
        }
    }

    #[tokio::test]
    async fn stashed_secrets_isolate_concurrent_requests_per_item_and_field() {
        use arxiph_crypto::secret::{ExposeSecret, secret_string};

        let approver = IpcOwnerApprover::with_default_endpoint(None);
        let resolver = approver.secret_resolver();

        let item_a = ItemId::new_v7(1_767_052_800_000, [1; 10]);
        let item_b = ItemId::new_v7(1_767_052_800_001, [2; 10]);

        approver.store_stash(
            item_a,
            &RequestedSecretField::Password,
            DisclosedSecret::new(secret_string("secret-a".to_owned())),
        );
        approver.store_stash(
            item_b,
            &RequestedSecretField::Password,
            DisclosedSecret::new(secret_string("secret-b".to_owned())),
        );

        // Resolving item B must not clobber or consume item A's stashed secret.
        let resolved_b = resolver
            .resolve_field(item_b, &RequestedSecretField::Password, 0)
            .await
            .expect("resolve item B");
        assert_eq!(resolved_b.value.expose_secret(), "secret-b");

        let resolved_a = resolver
            .resolve_field(item_a, &RequestedSecretField::Password, 0)
            .await
            .expect("resolve item A");
        assert_eq!(resolved_a.value.expose_secret(), "secret-a");

        // Second consume of item A must fail (single-use).
        assert!(
            resolver
                .resolve_field(item_a, &RequestedSecretField::Password, 0)
                .await
                .is_err()
        );
    }
}
