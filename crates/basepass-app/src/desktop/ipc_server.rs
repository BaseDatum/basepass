// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated local IPC server (`basepass-platform::ipc` + `basepass-ipc`) and desktop
//! pairing / secret-access approval modal.
//!
//! Security model:
//! - Every OS socket (`0600` inside `0700` dir) or Windows named pipe (user-SID DACL) verifies OS
//!   peer UID/SID (`SO_PEERCRED` / `LOCAL_PEERCRED` / `GetNamedPipeClientProcessId`) before
//!   reading wire byte 0.
//! - Pairing uses **X-Wing (`X25519 + ML-KEM-768`)** with a 6-digit SAS code verified in the
//!   desktop approval modal (`IpcApprovalPrompt`); unapproved or timed-out pairings fail closed.
//! - Authenticated sessions use per-connection forward-secret X-Wing handshakes and
//!   XChaCha20-Poly1305 encrypted RPC frames with strict monotonic sequence numbers.
//! - Secret-disclosing RPCs (`ItemGet { include_secrets: true }`, `TotpCode`) require explicit
//!   owner approval through [`IpcApprovalBridge`] and fail closed on denial, timeout, or lock.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use basepass_core::ids::{FolderId, ItemId};
use basepass_core::item::{
    CustomFieldValue, ItemContent, ItemMetadata, LinkedFieldTarget, VaultItem,
};
use basepass_core::uri::MatchMode;
use basepass_crypto::secret::{SecretString, secret_string};
use basepass_ipc::{
    AgentDisclosureField, DEFAULT_PAIRING_TTL_SECS, InMemoryPairedClientStore, IpcErrorCode,
    IpcRequest, IpcResponse, ItemField, ItemPayload, ItemSummary, PROTOCOL_VERSION,
    PairedClientRecord, ServerHandshake, ServerPairing, UnlockMethod, WireFrame, WirePayload,
    XWingKeypair, generate_client_id,
};
use basepass_platform::ipc::{
    IpcConnection, IpcEndpoint, IpcListener, IpcTransportError, default_ipc_endpoint,
};
use basepass_store::{BasePassVault, ItemFilter, VaultStore};
use basepass_theme::{BasePassExt, Kit, icons};
use rune::{El, LiveRegion, Tx, col, row, text};
use rune_kit_core::{Badge, BadgeVariant, Button, ButtonVariant, Callout, Dialog};
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

use crate::desktop_state::{DesktopCommand, DesktopEvent, IpcApprovalPrompt};
use crate::state::AppState;
use crate::worker::{WorkerCommand, WorkerEvent, WorkerInbox};

/// Timeout for an interactive secret-access approval modal before failing closed.
pub const SECRET_APPROVAL_TIMEOUT_SECS: u64 = 60;

/// Thread-safe bridge correlating pending desktop IPC approval modals with awaiting IPC handler
/// tasks on the background Tokio worker.
#[derive(Default)]
pub struct IpcApprovalBridge {
    waiters: Mutex<HashMap<Uuid, oneshot::Sender<bool>>>,
}

impl std::fmt::Debug for IpcApprovalBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.waiters.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("IpcApprovalBridge")
            .field("pending_waiters", &count)
            .finish()
    }
}

impl IpcApprovalBridge {
    /// Create a fresh empty approval bridge.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new pending approval waiter for `request_id` and return the receiver that
    /// resolves to `true` (approved) or `false` (denied).
    #[must_use]
    pub fn register(&self, request_id: Uuid) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.waiters.lock() {
            map.insert(request_id, tx);
        }
        rx
    }

    /// Deliver the desktop user's approval decision (`true` = Approve, `false` = Deny).
    ///
    /// Returns `true` if a waiting IPC handler received the decision.
    pub fn resolve(&self, request_id: Uuid, approved: bool) -> bool {
        let sender = {
            let Ok(mut map) = self.waiters.lock() else {
                return false;
            };
            map.remove(&request_id)
        };
        match sender {
            Some(tx) => tx.send(approved).is_ok(),
            None => false,
        }
    }

    /// Remove and deny a pending waiter (used on timeout or disconnect).
    pub fn cancel(&self, request_id: Uuid) {
        let sender = {
            let Ok(mut map) = self.waiters.lock() else {
                return;
            };
            map.remove(&request_id)
        };
        if let Some(tx) = sender {
            let _ = tx.send(false);
        }
    }

    /// Deny and drop every pending waiter (used on server shutdown or vault lock).
    pub fn cancel_all(&self) {
        let drained: Vec<oneshot::Sender<bool>> = {
            let Ok(mut map) = self.waiters.lock() else {
                return;
            };
            map.drain().map(|(_, tx)| tx).collect()
        };
        for tx in drained {
            let _ = tx.send(false);
        }
    }
}

/// Handle to a running background local IPC server task.
pub struct IpcServerHandle {
    endpoint: IpcEndpoint,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    paired_clients: Arc<RwLock<InMemoryPairedClientStore>>,
}

impl std::fmt::Debug for IpcServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcServerHandle")
            .field("endpoint", &self.endpoint)
            .field("running", &self.task.is_some())
            .finish()
    }
}

impl IpcServerHandle {
    /// Bind the local IPC listener (default OS endpoint when `endpoint` is `None`) and spawn the
    /// background Tokio accept loop.
    pub fn start(
        endpoint: Option<IpcEndpoint>,
        vault: Arc<RwLock<Option<Arc<BasePassVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<IpcApprovalBridge>,
    ) -> Result<Self, IpcTransportError> {
        let paired_clients = Arc::new(RwLock::new(InMemoryPairedClientStore::new()));
        Self::start_with_store(endpoint, vault, inbox, approvals, paired_clients)
    }

    /// Bind and spawn the background IPC server sharing an explicit [`InMemoryPairedClientStore`].
    pub fn start_with_store(
        endpoint: Option<IpcEndpoint>,
        vault: Arc<RwLock<Option<Arc<BasePassVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<IpcApprovalBridge>,
        paired_clients: Arc<RwLock<InMemoryPairedClientStore>>,
    ) -> Result<Self, IpcTransportError> {
        let resolved = match endpoint {
            Some(ep) => ep,
            None => default_ipc_endpoint()?,
        };
        let listener = IpcListener::bind(&resolved)?;
        let server_identity = Arc::new(XWingKeypair::generate()?);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let loop_inbox = inbox.clone();
        let loop_store = Arc::clone(&paired_clients);
        let loop_approvals = Arc::clone(&approvals);

        let task = tokio::spawn(async move {
            loop {
                let accept_res = tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };

                let conn = match accept_res {
                    Ok(conn) => conn,
                    Err(_) => continue,
                };

                let conn_identity = Arc::clone(&server_identity);
                let conn_store = Arc::clone(&loop_store);
                let conn_vault = Arc::clone(&vault);
                let conn_inbox = loop_inbox.clone();
                let conn_approvals = Arc::clone(&loop_approvals);

                tokio::spawn(async move {
                    handle_connection(
                        conn,
                        conn_identity,
                        conn_store,
                        conn_vault,
                        conn_inbox,
                        conn_approvals,
                    )
                    .await;
                });
            }
        });

        inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcServerStatus {
            listening: true,
            detail: None,
        }));

        Ok(Self {
            endpoint: resolved,
            shutdown_tx,
            task: Some(task),
            paired_clients,
        })
    }

    /// Borrow the bound [`IpcEndpoint`].
    #[must_use]
    pub const fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Borrow the shared paired-client store (for inspection or revocation).
    #[must_use]
    pub const fn paired_clients(&self) -> &Arc<RwLock<InMemoryPairedClientStore>> {
        &self.paired_clients
    }

    /// Stop the local IPC server cleanly.
    pub fn stop(&mut self, inbox: &WorkerInbox) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcServerStatus {
            listening: false,
            detail: Some("Local IPC server stopped".to_owned()),
        }));
    }
}

impl Drop for IpcServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn handle_connection(
    mut conn: IpcConnection,
    server_identity: Arc<XWingKeypair>,
    paired_clients: Arc<RwLock<InMemoryPairedClientStore>>,
    vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>,
    inbox: WorkerInbox,
    approvals: Arc<IpcApprovalBridge>,
) {
    let first = match conn.recv_wire().await {
        Ok(frame) => frame,
        Err(_) => return,
    };

    match &first.payload {
        WirePayload::PairStart { .. } => {
            handle_pairing_connection(
                conn,
                first,
                &server_identity,
                &paired_clients,
                &inbox,
                &approvals,
            )
            .await;
        }
        WirePayload::ClientHello { .. } => {
            handle_authenticated_connection(
                conn,
                first,
                &paired_clients,
                &vault_slot,
                &inbox,
                &approvals,
            )
            .await;
        }
        _ => {
            let _ = conn
                .send_wire(&WireFrame::error(
                    IpcErrorCode::InvalidFrame,
                    "expected pair_start or client_hello",
                ))
                .await;
        }
    }
}

async fn handle_pairing_connection(
    mut conn: IpcConnection,
    start_frame: WireFrame,
    server_identity: &XWingKeypair,
    paired_clients: &Arc<RwLock<InMemoryPairedClientStore>>,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) {
    let now = now_unix_secs();
    let (mut pairing, challenge) = match ServerPairing::handle_start(
        server_identity,
        &start_frame,
        now,
        DEFAULT_PAIRING_TTL_SECS,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = conn
                .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                .await;
            return;
        }
    };

    if conn.send_wire(&challenge).await.is_err() {
        return;
    }

    let prompt = pairing.prompt();
    let request_id = generate_client_id().unwrap_or_else(|_| Uuid::nil());
    let decision_rx = approvals.register(request_id);

    inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalRequested(
        IpcApprovalPrompt::for_pairing(request_id, prompt.client_label, prompt.code),
    )));

    let approved = matches!(
        tokio::time::timeout(Duration::from_secs(DEFAULT_PAIRING_TTL_SECS), decision_rx).await,
        Ok(Ok(true))
    );

    approvals.cancel(request_id);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalCleared {
        request_id,
    }));

    if !approved {
        let _ = conn
            .send_wire(&WireFrame::error(
                IpcErrorCode::UserDenied,
                "pairing rejected by user",
            ))
            .await;
        return;
    }

    let confirm_now = now_unix_secs();
    if let Err(err) = pairing.approve(confirm_now) {
        let _ = conn
            .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
            .await;
        return;
    }

    let confirm_frame = match conn.recv_wire().await {
        Ok(frame) => frame,
        Err(_) => return,
    };

    let (record, complete_frame) = match pairing.handle_confirm(&confirm_frame, now_unix_secs()) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = conn
                .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                .await;
            return;
        }
    };

    insert_paired_record(paired_clients, record);
    let _ = conn.send_wire(&complete_frame).await;
}

fn insert_paired_record(
    store: &Arc<RwLock<InMemoryPairedClientStore>>,
    record: PairedClientRecord,
) {
    if let Ok(mut guard) = store.write() {
        guard.insert(record);
    }
}

async fn handle_authenticated_connection(
    mut conn: IpcConnection,
    hello_frame: WireFrame,
    paired_clients: &Arc<RwLock<InMemoryPairedClientStore>>,
    vault_slot: &Arc<RwLock<Option<Arc<BasePassVault>>>>,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) {
    // Take a short-lived snapshot of the paired-client store so we never hold a lock across `.await`.
    let store_snapshot = {
        let Ok(guard) = paired_clients.read() else {
            let _ = conn
                .send_wire(&WireFrame::error(
                    IpcErrorCode::Internal,
                    "paired client store unavailable",
                ))
                .await;
            return;
        };
        guard.clone()
    };

    let (handshake, server_hello) =
        match ServerHandshake::accept_hello(&store_snapshot, &hello_frame) {
            Ok(pair) => pair,
            Err(err) => {
                let _ = conn
                    .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                    .await;
                return;
            }
        };

    let client_label = handshake.client_label().to_owned();
    if conn.send_wire(&server_hello).await.is_err() {
        return;
    }

    let finish_frame = match conn.recv_wire().await {
        Ok(frame) => frame,
        Err(_) => return,
    };

    let mut session = match handshake.finish(&finish_frame) {
        Ok(session) => session,
        Err(err) => {
            let _ = conn
                .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                .await;
            return;
        }
    };

    loop {
        let wire = match conn.recv_wire().await {
            Ok(frame) => frame,
            Err(_) => break,
        };
        let env = match session.open_request(&wire) {
            Ok(env) => env,
            Err(err) => {
                let _ = conn
                    .send_wire(&WireFrame::error(err.error_code(), err.to_string()))
                    .await;
                break;
            }
        };

        let response =
            dispatch_rpc_request(env.payload, &client_label, vault_slot, inbox, approvals).await;

        let sealed = match session.seal_response(env.id, &response) {
            Ok(frame) => frame,
            Err(_) => break,
        };
        if conn.send_wire(&sealed).await.is_err() {
            break;
        }
    }

    session.close();
}

async fn request_owner_approval_prompt(
    prompt: IpcApprovalPrompt,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> bool {
    let request_id = prompt.request_id;
    let rx = approvals.register(request_id);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalRequested(
        prompt,
    )));

    let approved = matches!(
        tokio::time::timeout(Duration::from_secs(SECRET_APPROVAL_TIMEOUT_SECS), rx).await,
        Ok(Ok(true))
    );

    approvals.cancel(request_id);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalCleared {
        request_id,
    }));
    approved
}

async fn request_owner_approval(
    client_label: &str,
    action_summary: String,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> bool {
    let request_id = generate_client_id().unwrap_or_else(|_| Uuid::nil());
    request_owner_approval_prompt(
        IpcApprovalPrompt::for_secret_access(request_id, client_label, action_summary),
        inbox,
        approvals,
    )
    .await
}

fn current_vault(slot: &Arc<RwLock<Option<Arc<BasePassVault>>>>) -> Option<Arc<BasePassVault>> {
    slot.read().ok().and_then(|g| g.clone())
}

async fn dispatch_rpc_request(
    req: IpcRequest,
    client_label: &str,
    vault_slot: &Arc<RwLock<Option<Arc<BasePassVault>>>>,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION,
        },
        IpcRequest::Status => {
            let vault = current_vault(vault_slot);
            let (locked, unlocked_vault_ids) = match vault {
                Some(v) if !v.is_locked() => (false, vec![v.vault_id().as_uuid()]),
                _ => (true, Vec::new()),
            };
            IpcResponse::Status {
                locked,
                unlocked_vault_ids,
                protocol_version: PROTOCOL_VERSION,
                app_version: env!("CARGO_PKG_VERSION").to_owned(),
            }
        }
        IpcRequest::Lock { .. } => {
            if let Some(vault) = current_vault(vault_slot) {
                let _ = vault.lock();
            }
            inbox.push(WorkerEvent::VaultLocked {
                reason: format!("Vault locked by local client ({client_label})"),
            });
            IpcResponse::Locked
        }
        IpcRequest::Unlock { method, .. } => {
            let Some(vault) = current_vault(vault_slot) else {
                return IpcResponse::Error {
                    code: IpcErrorCode::NotFound,
                    message: "no vault database is open".to_owned(),
                };
            };
            if !vault.is_locked() {
                return IpcResponse::Unlocked {
                    vault_ids: vec![vault.vault_id().as_uuid()],
                };
            }
            match method {
                UnlockMethod::Passphrase { passphrase } => {
                    match vault.unlock_with_password(&passphrase) {
                        Ok(_) => IpcResponse::Unlocked {
                            vault_ids: vec![vault.vault_id().as_uuid()],
                        },
                        Err(_) => IpcResponse::Error {
                            code: IpcErrorCode::UserDenied,
                            message: "passphrase unlock failed".to_owned(),
                        },
                    }
                }
                UnlockMethod::Biometric { .. } | UnlockMethod::Interactive => IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "interactive unlock required in BasePass desktop window".to_owned(),
                },
            }
        }
        IpcRequest::ItemQuery { filter, .. } => {
            let Some(vault) = current_vault(vault_slot) else {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is not open".to_owned(),
                };
            };
            if vault.is_locked() {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is locked".to_owned(),
                };
            }

            let raw_items = if let Some(ref target_uri) = filter.uri {
                vault.match_uri(target_uri, MatchMode::Domain).await
            } else {
                let store_filter = ItemFilter {
                    item_type: filter.item_type,
                    folder_id: filter.folder_id.map(FolderId::from_uuid),
                    ..ItemFilter::default()
                };
                vault.list_items(&store_filter).await
            };

            match raw_items {
                Ok(mut metas) => {
                    if let Some(expected_type) = filter.item_type {
                        metas.retain(|m| m.item_type == expected_type);
                    }
                    if let Some(expected_folder) = filter.folder_id {
                        metas.retain(|m| m.folder_id.map(|f| f.as_uuid()) == Some(expected_folder));
                    }
                    if let Some(ref query_text) = filter.text {
                        let needle = query_text.trim().to_ascii_lowercase();
                        if !needle.is_empty() {
                            metas.retain(|m| {
                                m.title.to_ascii_lowercase().contains(&needle)
                                    || m.subtitle
                                        .as_deref()
                                        .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
                                    || m.primary_domain
                                        .as_deref()
                                        .is_some_and(|d| d.to_ascii_lowercase().contains(&needle))
                                    || m.tags
                                        .iter()
                                        .any(|t| t.to_ascii_lowercase().contains(&needle))
                            });
                        }
                    }
                    if let Some(limit) = filter.limit {
                        metas.truncate(limit as usize);
                    }
                    let items = metas.iter().map(metadata_to_summary).collect();
                    IpcResponse::ItemQueryResult { items }
                }
                Err(_) => IpcResponse::Error {
                    code: IpcErrorCode::Internal,
                    message: "failed to query vault items".to_owned(),
                },
            }
        }
        IpcRequest::ItemGet {
            item_id,
            include_secrets,
            ..
        } => {
            let Some(vault) = current_vault(vault_slot) else {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is not open".to_owned(),
                };
            };
            if vault.is_locked() {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is locked".to_owned(),
                };
            }

            let item = match vault.get_item(ItemId::from_uuid(item_id)).await {
                Ok(item) => item,
                Err(_) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::NotFound,
                        message: "vault item not found".to_owned(),
                    };
                }
            };

            if include_secrets {
                let approved = request_owner_approval(
                    client_label,
                    format!("Read decrypted secrets for \"{}\"", item.metadata.title),
                    inbox,
                    approvals,
                )
                .await;
                if !approved {
                    return IpcResponse::Error {
                        code: IpcErrorCode::UserDenied,
                        message: "secret access denied by vault owner".to_owned(),
                    };
                }
            }

            IpcResponse::ItemDetail {
                item: vault_item_to_ipc_payload(&item, include_secrets),
            }
        }
        IpcRequest::TotpCode { item_id, .. } => {
            let Some(vault) = current_vault(vault_slot) else {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is not open".to_owned(),
                };
            };
            if vault.is_locked() {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is locked".to_owned(),
                };
            }

            let item = match vault.get_item(ItemId::from_uuid(item_id)).await {
                Ok(item) => item,
                Err(_) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::NotFound,
                        message: "vault item not found".to_owned(),
                    };
                }
            };

            let totp = match &item.payload.content {
                ItemContent::Login(login) => login.totp.clone(),
                _ => None,
            };
            let Some(totp_secret) = totp else {
                return IpcResponse::Error {
                    code: IpcErrorCode::NotFound,
                    message: "item has no configured TOTP secret".to_owned(),
                };
            };

            let approved = request_owner_approval(
                client_label,
                format!("Generate live TOTP code for \"{}\"", item.metadata.title),
                inbox,
                approvals,
            )
            .await;
            if !approved {
                return IpcResponse::Error {
                    code: IpcErrorCode::UserDenied,
                    message: "TOTP access denied by vault owner".to_owned(),
                };
            }

            match totp_secret.code_at(now_unix_secs()) {
                Ok(code) => IpcResponse::TotpCode {
                    code: code.code,
                    remaining_secs: code.remaining_secs,
                    period_secs: totp_secret.period(),
                },
                Err(_) => IpcResponse::Error {
                    code: IpcErrorCode::Internal,
                    message: "failed to compute TOTP code".to_owned(),
                },
            }
        }
        IpcRequest::ApproveAgentDisclosure {
            item_id,
            grant_id,
            seat_label,
            field,
            reason,
            is_cloud_model,
            cloud_warning,
            ..
        } => {
            let Some(vault) = current_vault(vault_slot) else {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is not open".to_owned(),
                };
            };
            if vault.is_locked() {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is locked".to_owned(),
                };
            }

            let item = match vault.get_item(ItemId::from_uuid(item_id)).await {
                Ok(item) if !item.metadata.is_deleted() => item,
                _ => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::NotFound,
                        message: "vault item not found".to_owned(),
                    };
                }
            };

            // Verify requested field exists before prompting the owner; drop extracted bytes
            // immediately so no secret lingers across the approval wait.
            if let Err(err_msg) = extract_agent_disclosure_field(&item, &field, now_unix_secs()) {
                return IpcResponse::Error {
                    code: IpcErrorCode::NotFound,
                    message: err_msg,
                };
            }

            let field_label = agent_disclosure_field_label(&field);
            let short_grant: String = grant_id.chars().take(12).collect();
            let reason_clean = reason.trim();
            let action_summary = if reason_clean.is_empty() {
                format!(
                    "AI agent seat \"{seat_label}\" (grant {short_grant}) requests `{field_label}` for \"{}\".",
                    item.metadata.title
                )
            } else {
                format!(
                    "AI agent seat \"{seat_label}\" (grant {short_grant}) requests `{field_label}` for \"{}\". Reason: {reason_clean}",
                    item.metadata.title
                )
            };

            let effective_cloud_warning = if is_cloud_model {
                Some(cloud_warning.unwrap_or_else(|| {
                    "CLOUD MODEL WARNING: Approving sends this secret to an AI agent backed by a remote cloud LLM provider."
                        .to_owned()
                }))
            } else {
                cloud_warning
            };

            let request_id = generate_client_id().unwrap_or_else(|_| Uuid::nil());
            let prompt = IpcApprovalPrompt::for_agent_disclosure(
                request_id,
                format!("{client_label} · {seat_label}"),
                action_summary,
                effective_cloud_warning,
            );
            let approved = request_owner_approval_prompt(prompt, inbox, approvals).await;
            if !approved {
                if current_vault(vault_slot).is_none_or(|v| v.is_locked()) {
                    return IpcResponse::Error {
                        code: IpcErrorCode::VaultLocked,
                        message: "vault locked while awaiting agent disclosure approval".to_owned(),
                    };
                }
                return IpcResponse::Error {
                    code: IpcErrorCode::UserDenied,
                    message: "agent secret disclosure denied by vault owner".to_owned(),
                };
            }

            // Re-verify vault is still open and unlocked before returning single-field secret.
            let Some(vault_after) = current_vault(vault_slot) else {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is not open".to_owned(),
                };
            };
            if vault_after.is_locked() {
                return IpcResponse::Error {
                    code: IpcErrorCode::VaultLocked,
                    message: "vault is locked".to_owned(),
                };
            }

            let fresh_item = match vault_after.get_item(ItemId::from_uuid(item_id)).await {
                Ok(item) if !item.metadata.is_deleted() => item,
                _ => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::NotFound,
                        message: "vault item not found".to_owned(),
                    };
                }
            };

            match extract_agent_disclosure_field(&fresh_item, &field, now_unix_secs()) {
                Ok((value, totp_remaining_secs, totp_period_secs)) => {
                    IpcResponse::AgentDisclosureApproved {
                        value,
                        totp_remaining_secs,
                        totp_period_secs,
                        lease_ttl_secs: SECRET_APPROVAL_TIMEOUT_SECS,
                    }
                }
                Err(err_msg) => IpcResponse::Error {
                    code: IpcErrorCode::NotFound,
                    message: err_msg,
                },
            }
        }
        IpcRequest::ClipboardCopy { .. }
        | IpcRequest::PasskeyCreate { .. }
        | IpcRequest::PasskeyGet { .. }
        | IpcRequest::SshSign { .. } => IpcResponse::Error {
            code: IpcErrorCode::PermissionDenied,
            message: "operation requires an explicit desktop policy handler".to_owned(),
        },
    }
}

fn metadata_to_summary(meta: &ItemMetadata) -> ItemSummary {
    ItemSummary {
        vault_id: meta.vault_id.as_uuid(),
        item_id: meta.id.as_uuid(),
        item_type: meta.item_type,
        title: meta.title.clone(),
        subtitle: meta.subtitle.clone(),
        uris: meta.uris.iter().map(|u| u.uri.clone()).collect(),
        has_totp: false,
        has_passkey: meta.item_type == basepass_core::ItemType::Passkey,
        folder_id: meta.folder_id.map(|f| f.as_uuid()),
        updated_at_unix_secs: meta.updated_at_ms / 1_000,
    }
}

fn vault_item_to_ipc_payload(item: &VaultItem, include_secrets: bool) -> ItemPayload {
    let mut summary = metadata_to_summary(&item.metadata);
    let mut username = None;
    let mut password = None;
    let mut ssh_public_key = None;

    match &item.payload.content {
        ItemContent::Login(login) => {
            summary.has_totp = login.totp.is_some();
            summary.has_passkey = !login.passkeys.is_empty();
            username = login.username.clone();
            if include_secrets {
                password = login.password.clone();
            }
        }
        ItemContent::ApiCredential(api) => {
            username = api.key_id.clone();
            if include_secrets {
                password = Some(api.secret.clone());
            }
        }
        ItemContent::SshKey(ssh) => {
            ssh_public_key = Some(ssh.public_key.clone());
            if include_secrets {
                password = Some(ssh.private_key.clone());
            }
        }
        ItemContent::SecureNote(note) => {
            if include_secrets {
                password = Some(note.body.clone());
            }
        }
        ItemContent::Card(card) => {
            username = card.cardholder_name.clone();
            if include_secrets {
                password = card.number.clone();
            }
        }
        ItemContent::Identity(id) => {
            username = id.email.clone();
        }
        ItemContent::Passkey(pk) => {
            summary.has_passkey = true;
            username = pk.passkey.user_name.clone();
        }
    }

    let notes = if include_secrets {
        item.payload.notes.clone()
    } else {
        None
    };

    let fields = item
        .payload
        .custom_fields
        .iter()
        .filter_map(|cf| match &cf.value {
            CustomFieldValue::Text(v) => Some(ItemField {
                name: cf.name.clone(),
                secret: false,
                value: SecretString::from(v.clone()),
            }),
            CustomFieldValue::Boolean(b) => Some(ItemField {
                name: cf.name.clone(),
                secret: false,
                value: SecretString::from(b.to_string()),
            }),
            CustomFieldValue::Hidden(secret) if include_secrets => Some(ItemField {
                name: cf.name.clone(),
                secret: true,
                value: secret.clone(),
            }),
            CustomFieldValue::Hidden(_) | CustomFieldValue::Linked(_) => None,
        })
        .collect();

    ItemPayload {
        summary,
        username,
        password,
        notes,
        fields,
        ssh_public_key,
    }
}

fn agent_disclosure_field_label(field: &AgentDisclosureField) -> String {
    match field {
        AgentDisclosureField::Username => "username".to_owned(),
        AgentDisclosureField::Password => "password".to_owned(),
        AgentDisclosureField::Totp => "totp".to_owned(),
        AgentDisclosureField::ApiSecret => "api_secret".to_owned(),
        AgentDisclosureField::SshPublicKey => "ssh_public_key".to_owned(),
        AgentDisclosureField::CustomField { label } => format!("custom_field:{}", label.trim()),
    }
}

/// Extract ONLY the single requested [`AgentDisclosureField`] from `item`.
///
/// Never exposes raw `ItemKey`, `VaultItemKey`, SSH private keys, passkey private keys, or
/// unrelated fields.
fn extract_agent_disclosure_field(
    item: &VaultItem,
    field: &AgentDisclosureField,
    now_secs: u64,
) -> Result<(SecretString, Option<u32>, Option<u32>), String> {
    if item.metadata.is_deleted() {
        return Err("trashed vault items cannot be disclosed to agent seats".to_owned());
    }
    match field {
        AgentDisclosureField::Username => {
            let username = match &item.payload.content {
                ItemContent::Login(login) => login.username.as_ref(),
                ItemContent::Identity(id) => id.username.as_ref(),
                ItemContent::ApiCredential(api) => api.key_id.as_ref(),
                _ => None,
            }
            .ok_or_else(|| "item has no username/key_id field".to_owned())?;
            Ok((secret_string(username.clone()), None, None))
        }
        AgentDisclosureField::Password => {
            let password = match &item.payload.content {
                ItemContent::Login(login) => login.password.as_ref(),
                ItemContent::SshKey(ssh) => ssh.passphrase.as_ref(),
                _ => None,
            }
            .ok_or_else(|| "item has no password field".to_owned())?;
            Ok((password.clone(), None, None))
        }
        AgentDisclosureField::Totp => {
            let totp = match &item.payload.content {
                ItemContent::Login(login) => login.totp.as_ref(),
                _ => None,
            }
            .ok_or_else(|| "item has no configured TOTP secret".to_owned())?;
            let generated = totp
                .code_at(now_secs)
                .map_err(|err| format!("failed to compute TOTP code: {err}"))?;
            Ok((
                generated.code,
                Some(generated.remaining_secs),
                Some(totp.period()),
            ))
        }
        AgentDisclosureField::ApiSecret => match &item.payload.content {
            ItemContent::ApiCredential(api) => Ok((api.secret.clone(), None, None)),
            _ => Err("item is not an API credential".to_owned()),
        },
        AgentDisclosureField::SshPublicKey => match &item.payload.content {
            ItemContent::SshKey(ssh) if !ssh.public_key.trim().is_empty() => {
                Ok((secret_string(ssh.public_key.clone()), None, None))
            }
            _ => Err("item has no SSH public key".to_owned()),
        },
        AgentDisclosureField::CustomField { label } => {
            let needle = label.trim();
            if needle.is_empty() {
                return Err("custom field label must not be empty".to_owned());
            }
            let matched = item
                .payload
                .custom_fields
                .iter()
                .find(|cf| cf.name.eq_ignore_ascii_case(needle))
                .ok_or_else(|| format!("custom field '{needle}' not found on item"))?;
            match &matched.value {
                CustomFieldValue::Text(v) => Ok((secret_string(v.clone()), None, None)),
                CustomFieldValue::Hidden(v) => Ok((v.clone(), None, None)),
                CustomFieldValue::Boolean(b) => Ok((secret_string(b.to_string()), None, None)),
                CustomFieldValue::Linked(target) => match target {
                    LinkedFieldTarget::LoginUsername => extract_agent_disclosure_field(
                        item,
                        &AgentDisclosureField::Username,
                        now_secs,
                    ),
                    LinkedFieldTarget::LoginPassword => extract_agent_disclosure_field(
                        item,
                        &AgentDisclosureField::Password,
                        now_secs,
                    ),
                    _ => Err(format!(
                        "linked custom field '{needle}' targets a non-disclosable field"
                    )),
                },
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Desktop UI Approval Dialog (`"desktop/ipc-approval-dialog"`)
// ---------------------------------------------------------------------------

/// Deliver the user's Approve/Deny choice for `state.desktop.pending_ipc_approval` to the
/// background IPC server and close the modal.
pub fn respond_approval(state: &mut AppState, approved: bool, tx: &mut Tx) {
    let Some(prompt) = state.desktop.pending_ipc_approval.take() else {
        return;
    };
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::RespondIpcApproval {
            request_id: prompt.request_id,
            approved,
        }));
    }
    let msg = if approved {
        format!("Approved local IPC request from {}", prompt.client_label)
    } else {
        format!("Denied local IPC request from {}", prompt.client_label)
    };
    let now = state.clock;
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.set_toast(msg.clone(), now, tx);
    } else {
        tx.announce(msg, LiveRegion::Polite);
    }
}

/// Mount the incoming local IPC pairing / secret-access approval dialog into `layer`.
pub fn approval_dialog_view(state: &AppState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) {
    let Some(prompt) = &state.desktop.pending_ipc_approval else {
        return;
    };

    let is_pairing = prompt.sas_code.is_some();
    let title = if is_pairing {
        "Pair Local Client (X-Wing IPC)"
    } else {
        "Approve Secret Access Request"
    };

    let mut body = col()
        .key("desktop/ipc-approval-body")
        .w_full()
        .gap(12.0)
        .child(
            row()
                .key("desktop/ipc-client-row")
                .w_full()
                .justify_between()
                .items_center()
                .gap(8.0)
                .child(
                    row()
                        .key("desktop/ipc-client-id")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(8.0)
                        .items_center()
                        .child(icons::terminal(16.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(prompt.client_label.clone())
                                .key("label")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    Badge::new(if is_pairing {
                        "X-Wing Pairing"
                    } else {
                        "Authenticated IPC"
                    })
                    .variant(BadgeVariant::Accent)
                    .icon(&icons::raw::SHIELD_CHECK)
                    .build(k)
                    .key("desktop/ipc-kind-badge"),
                ),
        )
        .child(
            text(prompt.action_summary.clone())
                .key("desktop/ipc-action-summary")
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        );

    if let Some(code) = &prompt.sas_code {
        body = body.child(
            col()
                .key("desktop/ipc-sas-well")
                .w_full()
                .padding(16.0)
                .items_center()
                .gap(6.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_03)
                .border_gradient(1.0, ext.rim_specular, k.c.border_strong)
                .child(
                    text("6-Digit Verification Code (SAS)")
                        .key("desktop/ipc-sas-heading")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text(code.clone())
                        .key("desktop/ipc-sas-code")
                        .font(ext.totp_hero)
                        .color(k.c.text_accent),
                )
                .child(
                    text("Confirm this exact code is shown in your CLI or browser extension before approving.")
                        .key("desktop/ipc-sas-help")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    } else {
        if let Some(cloud_warn) = &prompt.cloud_warning {
            body = body.child(
                Callout::danger()
                    .title("Cloud AI Model Disclosure Warning")
                    .description(cloud_warn.clone())
                    .icon(&icons::raw::SHIELD_ALERT)
                    .role("alert")
                    .build(k)
                    .key("desktop/ipc-cloud-warning"),
            );
        }
        body = body.child(
            Callout::warning()
                .title("Verify Request Origin")
                .description("Approving releases ONLY the requested field to this local process over an encrypted X-Wing session.")
                .build(k)
                .key("desktop/ipc-secret-warning"),
        );
    }

    let footer = row()
        .key("desktop/ipc-approval-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Deny")
                .variant(ButtonVariant::Outline)
                .icon(&icons::raw::X)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| respond_approval(s, false, tx))
                .build(k)
                .key("desktop/ipc-deny-btn"),
        )
        .child(
            Button::new(if is_pairing {
                "Approve Pairing"
            } else {
                "Approve Access"
            })
            .variant(ButtonVariant::Contrast)
            .icon(&icons::raw::SHIELD_CHECK)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| respond_approval(s, true, tx))
            .build(k)
            .key("desktop/ipc-approve-btn")
            .default_button(),
        );

    Dialog::new("desktop/ipc-approval-dialog", title)
        .content_key("desktop/ipc-approval-dialog")
        .description("Local OS-authenticated client request over BasePass IPC.")
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(footer)
        .on_close_tx(|s: &mut AppState, tx: &mut Tx| respond_approval(s, false, tx))
        .build(k, layer);
}
