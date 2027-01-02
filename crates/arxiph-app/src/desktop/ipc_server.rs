// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated local IPC server (`arxiph-platform::ipc` + `arxiph-ipc`) and desktop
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

use arxiph_agent::{
    ArxiphAgentManager, SeatAccessMode as AgentSeatAccessMode, use_only_refusal_message,
};
use arxiph_core::ids::{FolderId, ItemId};
use arxiph_core::item::{
    CustomFieldValue, ItemContent, ItemMetadata, LinkedFieldTarget, VaultItem,
};
use arxiph_core::passkey::{
    ArxiphCredentialStore, PasskeyAuthenticator, PasskeyAuthenticatorConfig, PasskeyError,
    StaticUserValidation, prf_inputs_from_raw_salts, validate_client_data_hash, validate_rp_id,
};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{SecretString, secret_string};
use arxiph_ipc::{
    AgentDisclosureField, DEFAULT_PAIRING_TTL_SECS, InMemoryPairedClientStore, IpcErrorCode,
    IpcRequest, IpcResponse, ItemField, ItemPayload, ItemSummary, PROTOCOL_VERSION,
    PairedClientRecord, SeatAccessMode as IpcSeatAccessMode, ServerHandshake, ServerPairing,
    UnlockMethod, UserVerificationRequirement, WireFrame, WirePayload, XWingKeypair,
    generate_client_id,
};
use arxiph_platform::ipc::{
    IpcConnection, IpcEndpoint, IpcListener, IpcTransportError, PersistentIpcServerStore,
    default_ipc_endpoint,
};
use arxiph_ssh::{
    SshAgentError, SshSignPurpose, classify_ssh_sign_payload, compute_ssh_fingerprint,
    sign_ssh_payload,
};
use arxiph_store::{ArxiphVault, ItemFilter, StoreError, VaultPasskeyStorage, VaultStore};
use arxiph_theme::{ArxiphExt, Kit, icons};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use passkey_crypto::PublicKeyT;
use passkey_crypto::coset::RegisteredLabelWithPrivate;
use passkey_crypto::hash::Sha256Backend;
use passkey_crypto::iana::{self, EnumI64};
use passkey_crypto::rust_crypto::{RustCryptoPublicKey, RustCryptoSha2};
use passkey_types::Bytes as PasskeyBytes;
use passkey_types::ctap2::{Ctap2Error, StatusCode, get_assertion, make_credential};
use passkey_types::webauthn;
use rune::{El, LiveRegion, Tx, col, row, text};
use rune_kit_core::{Badge, BadgeVariant, Button, ButtonVariant, Callout, Dialog};
use serde::Serialize;
use tokio::sync::{oneshot, watch};
use url::Url;
use uuid::Uuid;

use crate::desktop::agent_requests::{AgentRequest, AgentRequestKind, AgentRequestSource};
use crate::desktop_state::{DesktopCommand, DesktopEvent, IpcApprovalPrompt};
use crate::state::AppState;
use crate::worker::{WorkerCommand, WorkerEvent, WorkerInbox};

/// Timeout for an interactive secret-access approval modal before failing closed.
pub const SECRET_APPROVAL_TIMEOUT_SECS: u64 = 60;

/// Default auto-clear countdown for IPC-initiated clipboard copies (seconds).
const DEFAULT_IPC_CLIPBOARD_CLEAR_SECS: u32 = 30;
/// Minimum allowed IPC clipboard auto-clear countdown (seconds).
const MIN_IPC_CLIPBOARD_CLEAR_SECS: u32 = 1;
/// Maximum allowed IPC clipboard auto-clear countdown (seconds).
const MAX_IPC_CLIPBOARD_CLEAR_SECS: u32 = 300;
/// Maximum decoded SSH signing payload size accepted over IPC (1 MiB).
const MAX_SSH_SIGN_DATA_BYTES: usize = 1024 * 1024;

/// Owner approval outcome delivered by [`IpcApprovalBridge`].
///
/// `user_verified` is `true` ONLY when the user completed a fresh biometric or master-password
/// verification step for the ceremony (never set for click-only User Presence prompts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcApprovalDecision {
    pub approved: bool,
    pub user_verified: bool,
}

/// Thread-safe bridge correlating pending desktop IPC approval modals with awaiting IPC handler
/// tasks on the background Tokio worker.
#[derive(Default)]
pub struct IpcApprovalBridge {
    waiters: Mutex<HashMap<Uuid, oneshot::Sender<bool>>>,
    uv_waiters: Mutex<HashMap<Uuid, oneshot::Sender<IpcApprovalDecision>>>,
}

impl std::fmt::Debug for IpcApprovalBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.waiters.lock().map(|m| m.len()).unwrap_or(0)
            + self.uv_waiters.lock().map(|m| m.len()).unwrap_or(0);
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

    /// Register a pending approval waiter that distinguishes User Presence (`user_verified = false`)
    /// from fresh biometric/password User Verification (`user_verified = true`).
    #[must_use]
    pub fn register_with_uv(&self, request_id: Uuid) -> oneshot::Receiver<IpcApprovalDecision> {
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.uv_waiters.lock() {
            map.insert(request_id, tx);
        }
        rx
    }

    /// Deliver the desktop user's click-only approval decision (`true` = Approve UP-only,
    /// `false` = Deny). Never asserts WebAuthn `UV = 1`.
    ///
    /// Returns `true` if a waiting IPC handler received the decision.
    pub fn resolve(&self, request_id: Uuid, approved: bool) -> bool {
        self.resolve_verified(request_id, approved, false)
    }

    /// Deliver the desktop user's approval decision along with whether fresh biometric or
    /// master-password user verification succeeded during this ceremony.
    pub fn resolve_verified(
        &self,
        request_id: Uuid,
        approved: bool,
        user_verified: bool,
    ) -> bool {
        let bool_sender = self
            .waiters
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&request_id));
        if let Some(tx) = bool_sender {
            return tx.send(approved).is_ok();
        }
        let uv_sender = self
            .uv_waiters
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&request_id));
        match uv_sender {
            Some(tx) => tx
                .send(IpcApprovalDecision {
                    approved,
                    user_verified: approved && user_verified,
                })
                .is_ok(),
            None => false,
        }
    }

    /// Remove and deny a pending waiter (used on timeout or disconnect).
    pub fn cancel(&self, request_id: Uuid) {
        if let Some(tx) = self
            .waiters
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&request_id))
        {
            let _ = tx.send(false);
        }
        if let Some(tx) = self
            .uv_waiters
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&request_id))
        {
            let _ = tx.send(IpcApprovalDecision {
                approved: false,
                user_verified: false,
            });
        }
    }

    /// Deny and drop every pending waiter (used on server shutdown or vault lock).
    pub fn cancel_all(&self) {
        let drained: Vec<oneshot::Sender<bool>> = self
            .waiters
            .lock()
            .map(|mut map| map.drain().map(|(_, tx)| tx).collect())
            .unwrap_or_default();
        for tx in drained {
            let _ = tx.send(false);
        }
        let drained_uv: Vec<oneshot::Sender<IpcApprovalDecision>> = self
            .uv_waiters
            .lock()
            .map(|mut map| map.drain().map(|(_, tx)| tx).collect())
            .unwrap_or_default();
        for tx in drained_uv {
            let _ = tx.send(IpcApprovalDecision {
                approved: false,
                user_verified: false,
            });
        }
    }
}

/// Backing paired-client store for the running local IPC server.
#[derive(Clone)]
enum ServerClientStore {
    InMemory(Arc<RwLock<InMemoryPairedClientStore>>),
    Persistent {
        persistent: Arc<RwLock<PersistentIpcServerStore>>,
        mirror: Arc<RwLock<InMemoryPairedClientStore>>,
    },
}

impl ServerClientStore {
    fn snapshot(&self) -> Result<InMemoryPairedClientStore, IpcTransportError> {
        match self {
            Self::InMemory(store) => store.read().map(|guard| guard.clone()).map_err(|_| {
                IpcTransportError::Credentials("paired client store lock poisoned".into())
            }),
            Self::Persistent { persistent, .. } => persistent
                .read()
                .map(|guard| guard.snapshot())
                .map_err(|_| {
                    IpcTransportError::Credentials("persistent IPC store lock poisoned".into())
                }),
        }
    }

    fn insert(&self, record: PairedClientRecord) -> Result<(), IpcTransportError> {
        match self {
            Self::InMemory(store) => {
                let mut guard = store.write().map_err(|_| {
                    IpcTransportError::Credentials("paired client store lock poisoned".into())
                })?;
                guard.insert(record);
                Ok(())
            }
            Self::Persistent { persistent, mirror } => {
                {
                    let mut guard = persistent.write().map_err(|_| {
                        IpcTransportError::Credentials("persistent IPC store lock poisoned".into())
                    })?;
                    guard.insert_and_persist(record.clone())?;
                }
                if let Ok(mut guard) = mirror.write() {
                    guard.insert(record);
                }
                Ok(())
            }
        }
    }

    fn list_clients(&self) -> Vec<(Uuid, String)> {
        match self {
            Self::Persistent { persistent, .. } => persistent
                .read()
                .map(|guard| {
                    guard
                        .list_clients()
                        .into_iter()
                        .map(|c| (c.client_id, c.label))
                        .collect()
                })
                .unwrap_or_default(),
            Self::InMemory(store) => store
                .read()
                .map(|guard| {
                    guard
                        .list_clients()
                        .into_iter()
                        .map(|c| (c.client_id, c.label))
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    fn revoke(&self, client_id: Uuid) -> Result<bool, IpcTransportError> {
        match self {
            Self::InMemory(store) => {
                let mut guard = store.write().map_err(|_| {
                    IpcTransportError::Credentials("paired client store lock poisoned".into())
                })?;
                Ok(guard.revoke(client_id))
            }
            Self::Persistent { persistent, mirror } => {
                let removed = {
                    let mut guard = persistent.write().map_err(|_| {
                        IpcTransportError::Credentials("persistent IPC store lock poisoned".into())
                    })?;
                    guard.revoke_and_persist(client_id)?
                };
                if removed && let Ok(mut guard) = mirror.write() {
                    guard.revoke(client_id);
                }
                Ok(removed)
            }
        }
    }
}

/// Handle to a running background local IPC server task.
pub struct IpcServerHandle {
    endpoint: IpcEndpoint,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    store_backend: ServerClientStore,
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
        vault: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<IpcApprovalBridge>,
    ) -> Result<Self, IpcTransportError> {
        let paired_clients = Arc::new(RwLock::new(InMemoryPairedClientStore::new()));
        Self::start_with_store(endpoint, vault, inbox, approvals, paired_clients)
    }

    /// Bind and spawn the background IPC server sharing an explicit [`InMemoryPairedClientStore`].
    pub fn start_with_store(
        endpoint: Option<IpcEndpoint>,
        vault: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<IpcApprovalBridge>,
        paired_clients: Arc<RwLock<InMemoryPairedClientStore>>,
    ) -> Result<Self, IpcTransportError> {
        let server_identity = Arc::new(XWingKeypair::generate()?);
        let store_backend = ServerClientStore::InMemory(Arc::clone(&paired_clients));
        Self::spawn_server(
            endpoint,
            server_identity,
            store_backend,
            paired_clients,
            vault,
            inbox,
            approvals,
        )
    }

    /// Start the local IPC server using a persistent OS-keystore-backed
    /// [`PersistentIpcServerStore`] so paired CLI/browser/MCP clients survive desktop
    /// restarts (`S1`).
    pub fn start_persistent(
        endpoint: Option<IpcEndpoint>,
        vault: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<IpcApprovalBridge>,
        store: Arc<RwLock<PersistentIpcServerStore>>,
    ) -> Result<Self, IpcTransportError> {
        let (server_identity, initial_snapshot) = {
            let guard = store.read().map_err(|_| {
                IpcTransportError::Credentials("persistent IPC store lock poisoned".into())
            })?;
            (Arc::new(guard.server_identity()), guard.snapshot())
        };
        let mirror = Arc::new(RwLock::new(initial_snapshot));
        let store_backend = ServerClientStore::Persistent {
            persistent: store,
            mirror: Arc::clone(&mirror),
        };
        Self::spawn_server(
            endpoint,
            server_identity,
            store_backend,
            mirror,
            vault,
            inbox,
            approvals,
        )
    }

    fn spawn_server(
        endpoint: Option<IpcEndpoint>,
        server_identity: Arc<XWingKeypair>,
        store_backend: ServerClientStore,
        paired_clients: Arc<RwLock<InMemoryPairedClientStore>>,
        vault: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<IpcApprovalBridge>,
    ) -> Result<Self, IpcTransportError> {
        let resolved = match endpoint {
            Some(ep) => ep,
            None => default_ipc_endpoint()?,
        };
        let listener = IpcListener::bind(&resolved)?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let loop_inbox = inbox.clone();
        let loop_approvals = Arc::clone(&approvals);

        let loop_store_backend = store_backend.clone();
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
                let conn_store = loop_store_backend.clone();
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
        inbox.push(WorkerEvent::PairedIpcClientsUpdated(
            store_backend.list_clients(),
        ));

        Ok(Self {
            endpoint: resolved,
            shutdown_tx,
            task: Some(task),
            store_backend,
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

    /// List currently paired local IPC clients (`(client_id, label)`).
    #[must_use]
    pub fn list_paired_clients(&self) -> Vec<(Uuid, String)> {
        self.store_backend.list_clients()
    }

    /// Revoke a paired local IPC client by ID and persist the updated store.
    pub fn revoke_paired_client(&self, client_id: Uuid) -> Result<bool, IpcTransportError> {
        self.store_backend.revoke(client_id)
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

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

async fn handle_connection(
    mut conn: IpcConnection,
    server_identity: Arc<XWingKeypair>,
    paired_clients: ServerClientStore,
    vault_slot: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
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
    paired_clients: &ServerClientStore,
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

    if let Err(err) = paired_clients.insert(record) {
        let _ = conn
            .send_wire(&WireFrame::error(
                IpcErrorCode::Internal,
                format!("failed to persist paired client record: {err}"),
            ))
            .await;
        return;
    }
    inbox.push(WorkerEvent::PairedIpcClientsUpdated(
        paired_clients.list_clients(),
    ));
    let _ = conn.send_wire(&complete_frame).await;
}

async fn handle_authenticated_connection(
    mut conn: IpcConnection,
    hello_frame: WireFrame,
    paired_clients: &ServerClientStore,
    vault_slot: &Arc<RwLock<Option<Arc<ArxiphVault>>>>,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) {
    // Take a short-lived snapshot of the paired-client store so we never hold a lock across `.await`.
    let store_snapshot = match paired_clients.snapshot() {
        Ok(snap) => snap,
        Err(_) => {
            let _ = conn
                .send_wire(&WireFrame::error(
                    IpcErrorCode::Internal,
                    "paired client store unavailable",
                ))
                .await;
            return;
        }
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

async fn request_owner_approval_with_uv(
    client_label: &str,
    action_summary: String,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> IpcApprovalDecision {
    let request_id = generate_client_id().unwrap_or_else(|_| Uuid::nil());
    let prompt = IpcApprovalPrompt::for_secret_access(request_id, client_label, action_summary);
    let rx = approvals.register_with_uv(request_id);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalRequested(
        prompt,
    )));

    let decision = match tokio::time::timeout(
        Duration::from_secs(SECRET_APPROVAL_TIMEOUT_SECS),
        rx,
    )
    .await
    {
        Ok(Ok(dec)) => dec,
        _ => IpcApprovalDecision {
            approved: false,
            user_verified: false,
        },
    };

    approvals.cancel(request_id);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalCleared {
        request_id,
    }));
    decision
}

/// Queue an AI-agent secret request in the shared agent request queue (dialog, tray,
/// notification) and wait for the owner's answer on `approvals`. Times out after
/// [`SECRET_APPROVAL_TIMEOUT_SECS`] like every other IPC approval.
async fn request_agent_owner_approval(
    request: AgentRequest,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> bool {
    let request_id = request.id;
    let rx = approvals.register(request_id);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::AgentRequestArrived(
        request,
    )));
    let approved = matches!(
        tokio::time::timeout(Duration::from_secs(SECRET_APPROVAL_TIMEOUT_SECS), rx).await,
        Ok(Ok(true))
    );
    approvals.cancel(request_id);
    inbox.push(WorkerEvent::Desktop(DesktopEvent::AgentRequestCleared {
        request_id,
    }));
    approved
}

/// Ask the owner to approve a secret read: through the agent request queue when an agent seat
/// made it, else through the local IPC approval dialog.
async fn request_secret_read_approval(
    client_label: &str,
    agent_seat: Option<&(String, String)>,
    item_title: &str,
    field_label: &str,
    action_summary: String,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> bool {
    match agent_seat {
        Some((_, seat_label)) => {
            let request_id = generate_client_id().unwrap_or_else(|_| Uuid::now_v7());
            request_agent_owner_approval(
                AgentRequest {
                    id: request_id,
                    seat_label: seat_label.clone(),
                    kind: AgentRequestKind::UseSecret,
                    subject: item_title.to_owned(),
                    source: AgentRequestSource::IpcDisclosure {
                        client_label: client_label.to_owned(),
                        field_label: field_label.to_owned(),
                        reason: String::new(),
                        cloud_warning: None,
                    },
                },
                inbox,
                approvals,
            )
            .await
        }
        None => request_owner_approval(client_label, action_summary, inbox, approvals).await,
    }
}

fn current_vault(slot: &Arc<RwLock<Option<Arc<ArxiphVault>>>>) -> Option<Arc<ArxiphVault>> {
    slot.read().ok().and_then(|g| g.clone())
}

const fn ipc_to_agent_access_mode(mode: IpcSeatAccessMode) -> AgentSeatAccessMode {
    match mode {
        IpcSeatAccessMode::UseOnly => AgentSeatAccessMode::UseOnly,
        IpcSeatAccessMode::Reveal => AgentSeatAccessMode::Reveal,
    }
}

/// Resolve and enforce a seat's [`AgentSeatAccessMode`] for `ItemGet` / `TotpCode` IPC calls
/// carrying a `seat_id`. Returns `Ok(Some((grant_id, label)))` when the seat is active and
/// explicitly allows revealing values, or `Err(IpcResponse)` (with audit entry written) when the
/// seat is `UseOnly`, inactive, or unknown.
async fn check_ipc_seat_reveal_policy(
    vault: &ArxiphVault,
    seat_selector: &str,
    item_id: ItemId,
    field_kind: &str,
    reason: &str,
) -> Result<(String, String), Box<IpcResponse>> {
    let mgr = ArxiphAgentManager::new(vault);
    let found = mgr.find_seat(seat_selector).ok().flatten();
    match found {
        Some(seat) if seat.status == "active" && seat.access_mode.allows_reveal() => {
            Ok((seat.grant_id, seat.label))
        }
        Some(seat) if seat.status == "active" => {
            let _ = mgr
                .record_secret_access_audit(
                    &seat.grant_id,
                    &seat.label,
                    seat.access_mode,
                    Some(item_id),
                    Some(field_kind),
                    "ipc",
                    false,
                    Some(reason),
                )
                .await;
            Err(Box::new(IpcResponse::Error {
                code: IpcErrorCode::PermissionDenied,
                message: use_only_refusal_message(&seat.label, Some(field_kind)),
            }))
        }
        Some(seat) => {
            let _ = mgr
                .record_secret_access_audit(
                    &seat.grant_id,
                    &seat.label,
                    seat.access_mode,
                    Some(item_id),
                    Some(field_kind),
                    "ipc",
                    false,
                    Some("seat_not_active"),
                )
                .await;
            Err(Box::new(IpcResponse::Error {
                code: IpcErrorCode::PermissionDenied,
                message: format!(
                    "Agent seat '{}' is {} and cannot read secret values.",
                    seat.label, seat.status
                ),
            }))
        }
        None => {
            let _ = mgr
                .record_secret_access_audit(
                    seat_selector,
                    seat_selector,
                    AgentSeatAccessMode::UseOnly,
                    Some(item_id),
                    Some(field_kind),
                    "ipc",
                    false,
                    Some("unknown_seat_fail_closed"),
                )
                .await;
            Err(Box::new(IpcResponse::Error {
                code: IpcErrorCode::PermissionDenied,
                message: use_only_refusal_message(seat_selector, Some(field_kind)),
            }))
        }
    }
}

async fn dispatch_rpc_request(
    req: IpcRequest,
    client_label: &str,
    vault_slot: &Arc<RwLock<Option<Arc<ArxiphVault>>>>,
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
            approvals.cancel_all();
            if let Some(vault) = current_vault(vault_slot) {
                match vault.lock() {
                    // A vault with no unlock method already refuses every data operation.
                    Ok(_) | Err(StoreError::UnlockMethodNotConfigured) => {}
                    Err(err) => {
                        return IpcResponse::Error {
                            code: IpcErrorCode::Internal,
                            message: format!("failed to lock vault: {err}"),
                        };
                    }
                }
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
                    message: "interactive unlock required in Arxiph desktop window".to_owned(),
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
            seat_id,
            ..
        } => {
            let vault = match require_unlocked_vault(vault_slot) {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };

            let target_id = ItemId::from_uuid(item_id);
            let metas = match vault.list_items(&ItemFilter::default()).await {
                Ok(list) => list,
                Err(StoreError::Locked) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::VaultLocked,
                        message: "vault is locked".to_owned(),
                    };
                }
                Err(_) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::Internal,
                        message: "failed to query vault item metadata".to_owned(),
                    };
                }
            };
            let Some(meta) = metas
                .into_iter()
                .find(|m| m.id == target_id && !m.is_deleted())
            else {
                return IpcResponse::Error {
                    code: IpcErrorCode::NotFound,
                    message: "vault item not found".to_owned(),
                };
            };
            let item_title = meta.title;

            // Enforce per-seat access mode before prompting the vault owner.
            let active_reveal_seat: Option<(String, String)> =
                if include_secrets && let Some(ref seat_sel) = seat_id {
                    match check_ipc_seat_reveal_policy(
                        &vault,
                        seat_sel,
                        target_id,
                        "item_secrets",
                        "ipc_item_get",
                    )
                    .await
                    {
                        Ok(pair) => Some(pair),
                        Err(err_resp) => return *err_resp,
                    }
                } else {
                    None
                };
            drop(vault);

            if include_secrets {
                let approved = request_secret_read_approval(
                    client_label,
                    active_reveal_seat.as_ref(),
                    &item_title,
                    "item_secrets",
                    format!("Read decrypted secrets for \"{item_title}\""),
                    inbox,
                    approvals,
                )
                .await;
                if !approved {
                    if let Some((ref gid, ref slabel)) = active_reveal_seat
                        && let Some(v) = current_vault(vault_slot)
                        && !v.is_locked()
                    {
                        let _ = ArxiphAgentManager::new(&v)
                            .record_secret_access_audit(
                                gid,
                                slabel,
                                AgentSeatAccessMode::Reveal,
                                Some(target_id),
                                Some("item_secrets"),
                                "ipc",
                                false,
                                Some("owner_denied"),
                            )
                            .await;
                    }
                    if current_vault(vault_slot).is_none_or(|v| v.is_locked()) {
                        return IpcResponse::Error {
                            code: IpcErrorCode::VaultLocked,
                            message: "vault locked while awaiting secret access approval"
                                .to_owned(),
                        };
                    }
                    return IpcResponse::Error {
                        code: IpcErrorCode::UserDenied,
                        message: "secret access denied by vault owner".to_owned(),
                    };
                }
            }

            let vault_after = match require_unlocked_vault(vault_slot) {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };

            let item = match vault_after.get_item(target_id).await {
                Ok(item) if !item.metadata.is_deleted() => item,
                Err(StoreError::Locked) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::VaultLocked,
                        message: "vault is locked".to_owned(),
                    };
                }
                _ => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::NotFound,
                        message: "vault item not found".to_owned(),
                    };
                }
            };

            if include_secrets && let Some((ref gid, ref slabel)) = active_reveal_seat {
                let _ = ArxiphAgentManager::new(&vault_after)
                    .record_secret_access_audit(
                        gid,
                        slabel,
                        AgentSeatAccessMode::Reveal,
                        Some(target_id),
                        Some("item_secrets"),
                        "ipc",
                        true,
                        Some("ipc_item_get"),
                    )
                    .await;
            }

            IpcResponse::ItemDetail {
                item: vault_item_to_ipc_payload(&item, include_secrets),
            }
        }
        IpcRequest::TotpCode {
            item_id, seat_id, ..
        } => {
            let vault = match require_unlocked_vault(vault_slot) {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };

            let target_id = ItemId::from_uuid(item_id);
            let metas = match vault.list_items(&ItemFilter::default()).await {
                Ok(list) => list,
                Err(StoreError::Locked) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::VaultLocked,
                        message: "vault is locked".to_owned(),
                    };
                }
                Err(_) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::Internal,
                        message: "failed to query vault item metadata".to_owned(),
                    };
                }
            };
            let Some(meta) = metas
                .into_iter()
                .find(|m| m.id == target_id && !m.is_deleted())
            else {
                return IpcResponse::Error {
                    code: IpcErrorCode::NotFound,
                    message: "vault item not found".to_owned(),
                };
            };
            let item_title = meta.title;

            let active_reveal_seat: Option<(String, String)> = if let Some(ref seat_sel) = seat_id {
                match check_ipc_seat_reveal_policy(
                    &vault,
                    seat_sel,
                    target_id,
                    "totp",
                    "ipc_totp_code",
                )
                .await
                {
                    Ok(pair) => Some(pair),
                    Err(err_resp) => return *err_resp,
                }
            } else {
                None
            };
            drop(vault);

            let approved = request_secret_read_approval(
                client_label,
                active_reveal_seat.as_ref(),
                &item_title,
                "totp",
                format!("Generate live TOTP code for \"{item_title}\""),
                inbox,
                approvals,
            )
            .await;
            if !approved {
                if let Some((ref gid, ref slabel)) = active_reveal_seat
                    && let Some(v) = current_vault(vault_slot)
                    && !v.is_locked()
                {
                    let _ = ArxiphAgentManager::new(&v)
                        .record_secret_access_audit(
                            gid,
                            slabel,
                            AgentSeatAccessMode::Reveal,
                            Some(target_id),
                            Some("totp"),
                            "ipc",
                            false,
                            Some("owner_denied"),
                        )
                        .await;
                }
                if current_vault(vault_slot).is_none_or(|v| v.is_locked()) {
                    return IpcResponse::Error {
                        code: IpcErrorCode::VaultLocked,
                        message: "vault locked while awaiting TOTP access approval".to_owned(),
                    };
                }
                return IpcResponse::Error {
                    code: IpcErrorCode::UserDenied,
                    message: "TOTP access denied by vault owner".to_owned(),
                };
            }

            let vault_after = match require_unlocked_vault(vault_slot) {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };

            let item = match vault_after.get_item(target_id).await {
                Ok(item) if !item.metadata.is_deleted() => item,
                Err(StoreError::Locked) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::VaultLocked,
                        message: "vault is locked".to_owned(),
                    };
                }
                _ => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::NotFound,
                        message: "vault item not found".to_owned(),
                    };
                }
            };

            let totp = match &item.payload.content {
                ItemContent::Login(login) => login.totp.as_ref(),
                _ => None,
            };
            let Some(totp_secret) = totp else {
                return IpcResponse::Error {
                    code: IpcErrorCode::NotFound,
                    message: "item has no configured TOTP secret".to_owned(),
                };
            };

            match totp_secret.code_at(now_unix_secs()) {
                Ok(code) => {
                    if let Some((ref gid, ref slabel)) = active_reveal_seat {
                        let _ = ArxiphAgentManager::new(&vault_after)
                            .record_secret_access_audit(
                                gid,
                                slabel,
                                AgentSeatAccessMode::Reveal,
                                Some(target_id),
                                Some("totp"),
                                "ipc",
                                true,
                                Some("ipc_totp_code"),
                            )
                            .await;
                    }
                    IpcResponse::TotpCode {
                        code: code.code,
                        remaining_secs: code.remaining_secs,
                        period_secs: totp_secret.period(),
                    }
                }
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
            access_mode,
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

            let target_item_id = ItemId::from_uuid(item_id);
            let field_label = agent_disclosure_field_label(&field);

            // Authoritative per-seat access mode enforcement: a vault-recorded `UseOnly` seat
            // can NEVER be escalated to `Reveal` by a client wire message, and the default is
            // `UseOnly` (use without revealing).
            let wire_mode = ipc_to_agent_access_mode(access_mode);
            let mgr = ArxiphAgentManager::new(&vault);
            let effective_mode = match mgr.seat_access_mode_opt(&grant_id) {
                Ok(Some(AgentSeatAccessMode::UseOnly)) => AgentSeatAccessMode::UseOnly,
                Ok(Some(AgentSeatAccessMode::Reveal)) => wire_mode,
                Ok(None) | Err(_) => wire_mode,
            };

            if effective_mode.is_use_only() {
                let _ = mgr
                    .record_secret_access_audit(
                        &grant_id,
                        &seat_label,
                        AgentSeatAccessMode::UseOnly,
                        Some(target_item_id),
                        Some(&field_label),
                        "ipc",
                        false,
                        Some(reason.trim()).filter(|s| !s.is_empty()),
                    )
                    .await;
                return IpcResponse::Error {
                    code: IpcErrorCode::PermissionDenied,
                    message: use_only_refusal_message(&seat_label, Some(&field_label)),
                };
            }

            let item = match vault.get_item(target_item_id).await {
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

            let reason_clean = reason.trim();
            let effective_cloud_warning = if is_cloud_model {
                Some(cloud_warning.unwrap_or_else(|| {
                    "CLOUD MODEL WARNING: Approving sends this secret to an AI agent backed by a remote cloud LLM provider."
                        .to_owned()
                }))
            } else {
                cloud_warning
            };

            let request_id = generate_client_id().unwrap_or_else(|_| Uuid::now_v7());
            let request = AgentRequest {
                id: request_id,
                seat_label: seat_label.clone(),
                kind: AgentRequestKind::UseSecret,
                subject: item.metadata.title.clone(),
                source: AgentRequestSource::IpcDisclosure {
                    client_label: client_label.to_owned(),
                    field_label: field_label.clone(),
                    reason: reason_clean.to_owned(),
                    cloud_warning: effective_cloud_warning,
                },
            };
            drop(item);
            let approved = request_agent_owner_approval(request, inbox, approvals).await;
            if !approved {
                if let Some(v) = current_vault(vault_slot)
                    && !v.is_locked()
                {
                    let _ = ArxiphAgentManager::new(&v)
                        .record_secret_access_audit(
                            &grant_id,
                            &seat_label,
                            AgentSeatAccessMode::Reveal,
                            Some(target_item_id),
                            Some(&field_label),
                            "ipc",
                            false,
                            Some("owner_denied"),
                        )
                        .await;
                }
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

            let fresh_item = match vault_after.get_item(target_item_id).await {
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
                    let _ = ArxiphAgentManager::new(&vault_after)
                        .record_secret_access_audit(
                            &grant_id,
                            &seat_label,
                            AgentSeatAccessMode::Reveal,
                            Some(target_item_id),
                            Some(&field_label),
                            "ipc",
                            true,
                            Some(reason_clean).filter(|s| !s.is_empty()),
                        )
                        .await;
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
        IpcRequest::ClipboardCopy {
            value,
            concealed,
            clear_after_secs,
        } => {
            handle_clipboard_copy(
                value,
                concealed,
                clear_after_secs,
                client_label,
                inbox,
                approvals,
            )
            .await
        }
        IpcRequest::PasskeyCreate {
            origin,
            rp_id,
            rp_name,
            user_id_b64,
            user_name,
            user_display_name,
            challenge_b64,
            client_data_hash_b64,
            pub_key_cred_params,
            exclude_credential_ids_b64,
            user_verification,
            discoverable,
            prf_eval_first_b64,
        } => {
            handle_passkey_create(
                PasskeyCreateInput {
                    origin,
                    rp_id,
                    rp_name,
                    user_id_b64,
                    user_name,
                    user_display_name,
                    challenge_b64,
                    client_data_hash_b64,
                    pub_key_cred_params,
                    exclude_credential_ids_b64,
                    user_verification,
                    discoverable,
                    prf_eval_first_b64,
                },
                client_label,
                vault_slot,
                inbox,
                approvals,
            )
            .await
        }
        IpcRequest::PasskeyGet {
            origin,
            rp_id,
            challenge_b64,
            client_data_hash_b64,
            allow_credential_ids_b64,
            user_verification,
            prf_eval_first_b64,
            prf_eval_second_b64,
        } => {
            handle_passkey_get(
                PasskeyGetInput {
                    origin,
                    rp_id,
                    challenge_b64,
                    client_data_hash_b64,
                    allow_credential_ids_b64,
                    user_verification,
                    prf_eval_first_b64,
                    prf_eval_second_b64,
                },
                client_label,
                vault_slot,
                inbox,
                approvals,
            )
            .await
        }
        IpcRequest::SshSign {
            vault_id: _,
            item_id,
            key_fingerprint,
            data_b64,
            flags,
            reason,
        } => {
            handle_ssh_sign(
                item_id,
                key_fingerprint,
                data_b64,
                flags,
                reason,
                client_label,
                vault_slot,
                inbox,
                approvals,
            )
            .await
        }
    }
}

/// Canonical WebAuthn §5.8.1.1 `CollectedClientData` serialized in specification field order.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WebAuthnClientData<'a> {
    #[serde(rename = "type")]
    ty: &'a str,
    challenge: &'a str,
    origin: &'a str,
    cross_origin: bool,
}

struct PasskeyCreateInput {
    origin: String,
    rp_id: String,
    rp_name: Option<String>,
    user_id_b64: String,
    user_name: String,
    user_display_name: Option<String>,
    challenge_b64: String,
    client_data_hash_b64: Option<String>,
    pub_key_cred_params: Vec<i32>,
    exclude_credential_ids_b64: Vec<String>,
    user_verification: UserVerificationRequirement,
    discoverable: bool,
    prf_eval_first_b64: Option<String>,
}

struct PasskeyGetInput {
    origin: String,
    rp_id: String,
    challenge_b64: String,
    client_data_hash_b64: Option<String>,
    allow_credential_ids_b64: Vec<String>,
    user_verification: UserVerificationRequirement,
    prf_eval_first_b64: Option<String>,
    prf_eval_second_b64: Option<String>,
}

/// Decode base64url (preferred by WebAuthn/extensions) or standard base64 without accepting garbage.
fn decode_base64_flexible(raw: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("base64 field must not be empty");
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| "invalid base64 encoding")
}

fn require_unlocked_vault(
    vault_slot: &Arc<RwLock<Option<Arc<ArxiphVault>>>>,
) -> Result<Arc<ArxiphVault>, Box<IpcResponse>> {
    let Some(vault) = current_vault(vault_slot) else {
        return Err(Box::new(IpcResponse::Error {
            code: IpcErrorCode::VaultLocked,
            message: "vault is not open".to_owned(),
        }));
    };
    if vault.is_locked() {
        return Err(Box::new(IpcResponse::Error {
            code: IpcErrorCode::VaultLocked,
            message: "vault is locked".to_owned(),
        }));
    }
    Ok(vault)
}

fn parse_and_validate_webauthn_origin(
    origin: &str,
    rp_id: &str,
) -> Result<(Url, String, String), Box<IpcResponse>> {
    let origin_url = Url::parse(origin).map_err(|_| {
        Box::new(IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "invalid WebAuthn origin URL".to_owned(),
        })
    })?;
    if validate_rp_id(rp_id, &origin_url).is_err() {
        return Err(Box::new(IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: format!("RP ID \"{rp_id}\" is not valid for origin \"{origin}\""),
        }));
    }
    let canonical_origin = origin_url.origin().ascii_serialization();
    if canonical_origin == "null" {
        return Err(Box::new(IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "opaque WebAuthn origin is not permitted".to_owned(),
        }));
    }
    Ok((origin_url, canonical_origin, rp_id.to_ascii_lowercase()))
}

fn build_client_data_json(
    ceremony_type: &str,
    challenge_bytes: &[u8],
    canonical_origin: &str,
) -> Result<(Vec<u8>, [u8; 32]), Box<IpcResponse>> {
    let challenge_b64url = URL_SAFE_NO_PAD.encode(challenge_bytes);
    let data = WebAuthnClientData {
        ty: ceremony_type,
        challenge: &challenge_b64url,
        origin: canonical_origin,
        cross_origin: false,
    };
    let json_bytes = serde_json::to_vec(&data).map_err(|_| {
        Box::new(IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message: "failed to serialize WebAuthn clientDataJSON".to_owned(),
        })
    })?;
    let hash = RustCryptoSha2::sha256(&json_bytes);
    Ok((json_bytes, hash))
}

fn resolve_ipc_client_data(
    ceremony_type: &str,
    canonical_origin: &str,
    challenge_b64: &str,
    client_data_hash_b64: Option<&str>,
) -> Result<(Vec<u8>, [u8; 32]), Box<IpcResponse>> {
    let challenge_empty = challenge_b64.trim().is_empty();
    let hash_opt = client_data_hash_b64.filter(|s| !s.trim().is_empty());
    match (challenge_empty, hash_opt) {
        (false, Some(_)) => Err(Box::new(IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "specify either challenge_b64 or client_data_hash_b64, not both".to_owned(),
        })),
        (true, None) => Err(Box::new(IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "either challenge_b64 or client_data_hash_b64 is required".to_owned(),
        })),
        (false, None) => {
            let challenge_bytes = decode_base64_flexible(challenge_b64).map_err(|msg| {
                Box::new(IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: format!("invalid challenge_b64: {msg}"),
                })
            })?;
            build_client_data_json(ceremony_type, &challenge_bytes, canonical_origin)
        }
        (true, Some(hash_raw)) => {
            let raw = decode_base64_flexible(hash_raw).map_err(|msg| {
                Box::new(IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: format!("invalid client_data_hash_b64: {msg}"),
                })
            })?;
            let hash = validate_client_data_hash(&raw).map_err(|err| {
                Box::new(IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: err.to_string(),
                })
            })?;
            Ok((Vec::new(), hash))
        }
    }
}

fn map_passkey_error_to_ipc(err: &PasskeyError) -> IpcResponse {
    match err {
        PasskeyError::InvalidRpId { .. } | PasskeyError::InvalidClientDataHash(_) => {
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: err.to_string(),
            }
        }
        PasskeyError::Ctap2(StatusCode::Known(Ctap2Error::NoCredentials)) => IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            message: "no matching passkey found in vault".to_owned(),
        },
        PasskeyError::Ctap2(StatusCode::Known(Ctap2Error::CredentialExcluded)) => {
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: "a passkey for this account already exists in the vault".to_owned(),
            }
        }
        PasskeyError::Ctap2(StatusCode::Known(Ctap2Error::UnsupportedAlgorithm)) => {
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: "none of the requested passkey algorithms are supported".to_owned(),
            }
        }
        PasskeyError::Ctap2(StatusCode::Known(
            Ctap2Error::OperationDenied | Ctap2Error::UserActionTimeout,
        )) => IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "passkey operation denied".to_owned(),
        },
        PasskeyError::SignCountOverflow => IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message: "passkey signature counter overflow".to_owned(),
        },
        _ => IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message: "passkey operation failed".to_owned(),
        },
    }
}

async fn handle_clipboard_copy(
    value: SecretString,
    concealed: bool,
    clear_after_secs: Option<u32>,
    client_label: &str,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> IpcResponse {
    let secs = clear_after_secs
        .unwrap_or(DEFAULT_IPC_CLIPBOARD_CLEAR_SECS)
        .clamp(MIN_IPC_CLIPBOARD_CLEAR_SECS, MAX_IPC_CLIPBOARD_CLEAR_SECS);
    let summary = format!("Copy secret to concealed clipboard (auto-clear in {secs}s)");

    if !request_owner_approval(client_label, summary, inbox, approvals).await {
        // Explicit drop immediately zeroizes `SecretString` without touching the clipboard.
        drop(value);
        return IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "clipboard copy denied by user".to_owned(),
        };
    }

    inbox.push(WorkerEvent::Desktop(DesktopEvent::IpcClipboardCopy {
        label: format!("{client_label} secret"),
        value,
        concealed,
        clear_after_secs: u64::from(secs),
    }));

    IpcResponse::ClipboardCopied {
        clear_after_secs: Some(secs),
    }
}

async fn handle_passkey_create(
    input: PasskeyCreateInput,
    client_label: &str,
    vault_slot: &Arc<RwLock<Option<Arc<ArxiphVault>>>>,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> IpcResponse {
    if let Err(err_resp) = require_unlocked_vault(vault_slot) {
        return *err_resp;
    }

    let (origin_url, canonical_origin, rp_id_lower) =
        match parse_and_validate_webauthn_origin(&input.origin, &input.rp_id) {
            Ok(parts) => parts,
            Err(err_resp) => return *err_resp,
        };

    if input.user_name.trim().is_empty() {
        return IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "passkey user_name must not be empty".to_owned(),
        };
    }

    let user_id_bytes = match decode_base64_flexible(&input.user_id_b64) {
        Ok(b) if !b.is_empty() && b.len() <= 64 => b,
        Ok(_) => {
            return IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: "passkey user_id must be between 1 and 64 bytes".to_owned(),
            };
        }
        Err(msg) => {
            return IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: format!("invalid user_id_b64: {msg}"),
            };
        }
    };

    let (client_data_json, client_data_hash) = match resolve_ipc_client_data(
        "webauthn.create",
        &canonical_origin,
        &input.challenge_b64,
        input.client_data_hash_b64.as_deref(),
    ) {
        Ok(pair) => pair,
        Err(err_resp) => return *err_resp,
    };

    let mut exclude_descriptors = Vec::with_capacity(input.exclude_credential_ids_b64.len());
    for raw_id in &input.exclude_credential_ids_b64 {
        match decode_base64_flexible(raw_id) {
            Ok(id_bytes) => exclude_descriptors.push(webauthn::PublicKeyCredentialDescriptor {
                ty: webauthn::PublicKeyCredentialType::PublicKey,
                id: PasskeyBytes::from(id_bytes),
                transports: None,
            }),
            Err(msg) => {
                return IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: format!("invalid exclude_credential_ids_b64 entry: {msg}"),
                };
            }
        }
    }

    let prf_first_bytes = match &input.prf_eval_first_b64 {
        Some(raw) => match decode_base64_flexible(raw) {
            Ok(bytes) => Some(bytes),
            Err(msg) => {
                return IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: format!("invalid prf_eval_first_b64: {msg}"),
                };
            }
        },
        None => None,
    };

    let default_config = PasskeyAuthenticatorConfig::default();
    let requested_params: Vec<webauthn::PublicKeyCredentialParameters> =
        if input.pub_key_cred_params.is_empty() {
            default_config
                .algorithms
                .iter()
                .copied()
                .map(webauthn::PublicKeyCredentialParameters::from)
                .collect()
        } else {
            let mut recognized: Vec<iana::Algorithm> = input
                .pub_key_cred_params
                .iter()
                .filter_map(|&alg| iana::Algorithm::from_i64(i64::from(alg)))
                .collect();
            // Prefer post-quantum ML-DSA algorithms first when the relying party offers them.
            recognized.sort_by_key(|alg| match alg {
                iana::Algorithm::ML_DSA_65 => 0u8,
                iana::Algorithm::ML_DSA_44 => 1u8,
                iana::Algorithm::ML_DSA_87 => 2u8,
                _ => 3u8,
            });
            if recognized.is_empty() {
                return IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: "no recognized COSE algorithm in pub_key_cred_params".to_owned(),
                };
            }
            recognized
                .into_iter()
                .map(webauthn::PublicKeyCredentialParameters::from)
                .collect()
        };

    let summary = format!(
        "Create passkey for \"{rp_id_lower}\" ({}) on {}",
        input.user_name, input.origin
    );
    let decision = request_owner_approval_with_uv(client_label, summary, inbox, approvals).await;
    if !decision.approved {
        if current_vault(vault_slot).is_none_or(|v| v.is_locked()) {
            return IpcResponse::Error {
                code: IpcErrorCode::VaultLocked,
                message: "vault locked while awaiting passkey creation approval".to_owned(),
            };
        }
        return IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "passkey creation denied by user".to_owned(),
        };
    }

    let uv_required = matches!(
        input.user_verification,
        UserVerificationRequirement::Required
    );
    let prf_requested = prf_first_bytes.is_some();
    if (uv_required || prf_requested) && !decision.user_verified {
        return IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "passkey creation requires fresh biometric or password user verification"
                .to_owned(),
        };
    }

    let vault_after = match require_unlocked_vault(vault_slot) {
        Ok(v) => v,
        Err(err_resp) => return *err_resp,
    };

    let now_ms = now_unix_ms();
    let mut storage = VaultPasskeyStorage::new(Arc::clone(&vault_after));
    storage.set_now_ms(now_ms);
    storage.set_origin(Some(canonical_origin));

    let effective_uv = decision.user_verified
        && !matches!(
            input.user_verification,
            UserVerificationRequirement::Discouraged
        );
    let user_validation = if effective_uv {
        StaticUserValidation::verified()
    } else {
        StaticUserValidation::presence_only()
    };

    let mut authenticator = match PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(storage),
        user_validation,
        default_config,
    ) {
        Ok(auth) => auth,
        Err(err) => return map_passkey_error_to_ipc(&err),
    };

    let extensions = prf_first_bytes.map(|first| make_credential::ExtensionInputs {
        hmac_secret: Some(true),
        hmac_secret_mc: None,
        prf: Some(prf_inputs_from_raw_salts(&first, None)),
    });

    let uv = match input.user_verification {
        UserVerificationRequirement::Required => true,
        UserVerificationRequirement::Preferred => effective_uv,
        UserVerificationRequirement::Discouraged => false,
    };
    let make_req = make_credential::Request {
        client_data_hash: PasskeyBytes::from(client_data_hash.as_slice()),
        rp: make_credential::PublicKeyCredentialRpEntity {
            id: rp_id_lower,
            name: input.rp_name,
        },
        user: webauthn::PublicKeyCredentialUserEntity {
            id: PasskeyBytes::from(user_id_bytes),
            name: input.user_name.clone(),
            display_name: input.user_display_name.unwrap_or(input.user_name),
        },
        pub_key_cred_params: requested_params,
        exclude_list: if exclude_descriptors.is_empty() {
            None
        } else {
            Some(exclude_descriptors)
        },
        extensions,
        options: make_credential::Options {
            rk: input.discoverable,
            up: true,
            uv,
        },
        pin_auth: None,
        pin_protocol: None,
    };

    let now_ms_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let response = match authenticator
        .make_credential(&origin_url, make_req, now_ms_i64)
        .await
    {
        Ok(resp) => resp,
        Err(err) => return map_passkey_error_to_ipc(&err),
    };

    let Some(attested) = response.auth_data.attested_credential_data.as_ref() else {
        return IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message: "passkey authenticator response omitted attested credential data".to_owned(),
        };
    };

    let algorithm = match attested.key.alg {
        Some(RegisteredLabelWithPrivate::Assigned(alg)) => match i32::try_from(alg.to_i64()) {
            Ok(v) => v,
            Err(_) => {
                return IpcResponse::Error {
                    code: IpcErrorCode::Internal,
                    message: "COSE algorithm identifier out of i32 range".to_owned(),
                };
            }
        },
        Some(RegisteredLabelWithPrivate::PrivateUse(v)) => match i32::try_from(v) {
            Ok(val) => val,
            Err(_) => {
                return IpcResponse::Error {
                    code: IpcErrorCode::Internal,
                    message: "private COSE algorithm identifier out of i32 range".to_owned(),
                };
            }
        },
        _ => {
            return IpcResponse::Error {
                code: IpcErrorCode::Internal,
                message: "passkey credential missing numeric COSE algorithm".to_owned(),
            };
        }
    };

    let public_key_der = match RustCryptoPublicKey::der_from_cose_key(&attested.key) {
        Ok(der) => der,
        Err(_) => {
            return IpcResponse::Error {
                code: IpcErrorCode::Internal,
                message: "failed to encode passkey public key as SubjectPublicKeyInfo DER"
                    .to_owned(),
            };
        }
    };

    let (prf_enabled, prf_first_b64) = match response
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|ext| ext.prf.as_ref())
    {
        Some(prf_out) => {
            let first = prf_out
                .results
                .as_ref()
                .map(|vals| secret_string(URL_SAFE_NO_PAD.encode(vals.first)));
            (prf_out.enabled, first)
        }
        None => (false, None),
    };

    let attestation_bytes = response.as_webauthn_bytes();

    IpcResponse::PasskeyCreated {
        credential_id_b64: URL_SAFE_NO_PAD.encode(attested.credential_id()),
        attestation_object_b64: URL_SAFE_NO_PAD.encode(attestation_bytes.as_slice()),
        client_data_json_b64: URL_SAFE_NO_PAD.encode(&client_data_json),
        public_key_b64: URL_SAFE_NO_PAD.encode(&public_key_der),
        algorithm,
        transports: vec!["internal".to_owned(), "hybrid".to_owned()],
        prf_enabled,
        prf_first_b64,
    }
}

async fn handle_passkey_get(
    input: PasskeyGetInput,
    client_label: &str,
    vault_slot: &Arc<RwLock<Option<Arc<ArxiphVault>>>>,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> IpcResponse {
    let vault = match require_unlocked_vault(vault_slot) {
        Ok(v) => v,
        Err(err_resp) => return *err_resp,
    };

    let (origin_url, canonical_origin, rp_id_lower) =
        match parse_and_validate_webauthn_origin(&input.origin, &input.rp_id) {
            Ok(parts) => parts,
            Err(err_resp) => return *err_resp,
        };

    let (client_data_json, client_data_hash) = match resolve_ipc_client_data(
        "webauthn.get",
        &canonical_origin,
        &input.challenge_b64,
        input.client_data_hash_b64.as_deref(),
    ) {
        Ok(pair) => pair,
        Err(err_resp) => return *err_resp,
    };

    let mut allow_ids: Vec<Vec<u8>> = Vec::with_capacity(input.allow_credential_ids_b64.len());
    for raw_id in &input.allow_credential_ids_b64 {
        match decode_base64_flexible(raw_id) {
            Ok(bytes) => allow_ids.push(bytes),
            Err(msg) => {
                return IpcResponse::Error {
                    code: IpcErrorCode::InvalidRequest,
                    message: format!("invalid allow_credential_ids_b64 entry: {msg}"),
                };
            }
        }
    }

    let prf_inputs = match (&input.prf_eval_first_b64, &input.prf_eval_second_b64) {
        (Some(first_raw), second_opt) => {
            let first = match decode_base64_flexible(first_raw) {
                Ok(b) => b,
                Err(msg) => {
                    return IpcResponse::Error {
                        code: IpcErrorCode::InvalidRequest,
                        message: format!("invalid prf_eval_first_b64: {msg}"),
                    };
                }
            };
            let second = match second_opt {
                Some(sec_raw) => match decode_base64_flexible(sec_raw) {
                    Ok(b) => Some(b),
                    Err(msg) => {
                        return IpcResponse::Error {
                            code: IpcErrorCode::InvalidRequest,
                            message: format!("invalid prf_eval_second_b64: {msg}"),
                        };
                    }
                },
                None => None,
            };
            Some(prf_inputs_from_raw_salts(&first, second.as_deref()))
        }
        (None, Some(_)) => {
            return IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: "prf_eval_second_b64 requires prf_eval_first_b64".to_owned(),
            };
        }
        (None, None) => None,
    };

    // Verify at least one matching passkey exists before prompting the vault owner.
    let candidates = match vault.list_passkeys_for_rp(&rp_id_lower).await {
        Ok(list) => list,
        Err(StoreError::Locked) => {
            return IpcResponse::Error {
                code: IpcErrorCode::VaultLocked,
                message: "vault is locked".to_owned(),
            };
        }
        Err(_) => {
            return IpcResponse::Error {
                code: IpcErrorCode::Internal,
                message: "failed to query passkeys from vault".to_owned(),
            };
        }
    };

    let has_matching = if allow_ids.is_empty() {
        !candidates.is_empty()
    } else {
        candidates.iter().any(|cand| {
            allow_ids
                .iter()
                .any(|id| cand.credential_id.as_slice() == id.as_slice())
        })
    };
    if !has_matching {
        return IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            message: format!("no matching passkey found for \"{rp_id_lower}\""),
        };
    }

    let summary = format!(
        "Sign in with passkey for \"{rp_id_lower}\" on {}",
        input.origin
    );
    let decision = request_owner_approval_with_uv(client_label, summary, inbox, approvals).await;
    if !decision.approved {
        if current_vault(vault_slot).is_none_or(|v| v.is_locked()) {
            return IpcResponse::Error {
                code: IpcErrorCode::VaultLocked,
                message: "vault locked while awaiting passkey sign-in approval".to_owned(),
            };
        }
        return IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "passkey sign-in denied by user".to_owned(),
        };
    }

    let uv_required = matches!(
        input.user_verification,
        UserVerificationRequirement::Required
    );
    let prf_requested = prf_inputs.is_some();
    if (uv_required || prf_requested) && !decision.user_verified {
        return IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "passkey sign-in requires fresh biometric or password user verification"
                .to_owned(),
        };
    }

    let vault_after = match require_unlocked_vault(vault_slot) {
        Ok(v) => v,
        Err(err_resp) => return *err_resp,
    };

    let mut storage = VaultPasskeyStorage::new(Arc::clone(&vault_after));
    storage.set_now_ms(now_unix_ms());
    storage.set_origin(Some(canonical_origin));

    let effective_uv = decision.user_verified
        && !matches!(
            input.user_verification,
            UserVerificationRequirement::Discouraged
        );
    let user_validation = if effective_uv {
        StaticUserValidation::verified()
    } else {
        StaticUserValidation::presence_only()
    };

    let mut authenticator = match PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(storage),
        user_validation,
        PasskeyAuthenticatorConfig::default(),
    ) {
        Ok(auth) => auth,
        Err(err) => return map_passkey_error_to_ipc(&err),
    };

    let single_allow_id = if allow_ids.len() == 1 {
        allow_ids.first().cloned()
    } else {
        None
    };

    let allow_list = if allow_ids.is_empty() {
        None
    } else {
        Some(
            allow_ids
                .into_iter()
                .map(|id| webauthn::PublicKeyCredentialDescriptor {
                    ty: webauthn::PublicKeyCredentialType::PublicKey,
                    id: PasskeyBytes::from(id),
                    transports: None,
                })
                .collect(),
        )
    };

    let extensions = prf_inputs.map(|prf| get_assertion::ExtensionInputs {
        hmac_secret: None,
        prf: Some(prf),
    });

    let uv = match input.user_verification {
        UserVerificationRequirement::Required => true,
        UserVerificationRequirement::Preferred => effective_uv,
        UserVerificationRequirement::Discouraged => false,
    };
    let get_req = get_assertion::Request {
        rp_id: rp_id_lower,
        client_data_hash: PasskeyBytes::from(client_data_hash.as_slice()),
        allow_list,
        extensions,
        options: get_assertion::Options { up: true, uv },
        pin_auth: None,
        pin_protocol: None,
    };

    let response = match authenticator.get_assertion(&origin_url, get_req).await {
        Ok(resp) => resp,
        Err(err) => return map_passkey_error_to_ipc(&err),
    };

    let credential_id_bytes: Vec<u8> = match response.credential.as_ref() {
        Some(desc) => desc.id.to_vec(),
        None => match single_allow_id {
            Some(id) => id,
            None => {
                return IpcResponse::Error {
                    code: IpcErrorCode::Internal,
                    message: "passkey assertion response omitted credential identifier".to_owned(),
                };
            }
        },
    };

    let (prf_first_b64, prf_second_b64) = match response
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|ext| ext.prf.as_ref())
    {
        Some(prf_out) => (
            Some(secret_string(URL_SAFE_NO_PAD.encode(prf_out.results.first))),
            prf_out
                .results
                .second
                .map(|sec| secret_string(URL_SAFE_NO_PAD.encode(sec))),
        ),
        None => (None, None),
    };

    IpcResponse::PasskeyAssertion {
        credential_id_b64: URL_SAFE_NO_PAD.encode(&credential_id_bytes),
        authenticator_data_b64: URL_SAFE_NO_PAD.encode(response.auth_data.to_vec()),
        client_data_json_b64: URL_SAFE_NO_PAD.encode(&client_data_json),
        signature_b64: URL_SAFE_NO_PAD.encode(response.signature.as_slice()),
        user_handle_b64: response
            .user
            .as_ref()
            .map(|u| URL_SAFE_NO_PAD.encode(u.id.as_slice())),
        prf_first_b64,
        prf_second_b64,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_ssh_sign(
    item_id: Uuid,
    key_fingerprint: String,
    data_b64: String,
    flags: u32,
    reason: Option<String>,
    client_label: &str,
    vault_slot: &Arc<RwLock<Option<Arc<ArxiphVault>>>>,
    inbox: &WorkerInbox,
    approvals: &Arc<IpcApprovalBridge>,
) -> IpcResponse {
    let vault = match require_unlocked_vault(vault_slot) {
        Ok(v) => v,
        Err(err_resp) => return *err_resp,
    };

    let item = match vault.get_item(ItemId::from_uuid(item_id)).await {
        Ok(item) if !item.metadata.is_deleted() => item,
        _ => {
            return IpcResponse::Error {
                code: IpcErrorCode::NotFound,
                message: "SSH key item not found".to_owned(),
            };
        }
    };

    let ItemContent::SshKey(ssh) = &item.payload.content else {
        return IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            message: "vault item is not an SSH key".to_owned(),
        };
    };

    let expected_fp = key_fingerprint.trim();
    if expected_fp.is_empty() || !ssh_fingerprint_matches(ssh, expected_fp) {
        return IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "SSH key fingerprint does not match requested vault item".to_owned(),
        };
    }

    let data_bytes = match decode_base64_flexible(&data_b64) {
        Ok(bytes) if bytes.len() <= MAX_SSH_SIGN_DATA_BYTES => bytes,
        Ok(_) => {
            return IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: "SSH signing payload exceeds maximum allowed size".to_owned(),
            };
        }
        Err(msg) => {
            return IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: format!("invalid data_b64: {msg}"),
            };
        }
    };

    let purpose_label = match classify_ssh_sign_payload(&data_bytes) {
        SshSignPurpose::GitSigning => "Git commit/tag signing (SSHSIG)".to_owned(),
        SshSignPurpose::SshSig { namespace } => format!("SSHSIG ({namespace})"),
        SshSignPurpose::SshAuthentication => "SSH authentication".to_owned(),
        SshSignPurpose::Unknown => "SSH signature".to_owned(),
    };

    let reason_clean = reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    let summary = match reason_clean {
        Some(why) => format!(
            "Sign {purpose_label} with SSH key \"{}\" ({expected_fp}). Reason: {why}",
            item.metadata.title
        ),
        None => format!(
            "Sign {purpose_label} with SSH key \"{}\" ({expected_fp}).",
            item.metadata.title
        ),
    };

    // Drop the decrypted SSH item before waiting on owner interaction.
    drop(item);

    if !request_owner_approval(client_label, summary, inbox, approvals).await {
        if current_vault(vault_slot).is_none_or(|v| v.is_locked()) {
            return IpcResponse::Error {
                code: IpcErrorCode::VaultLocked,
                message: "vault locked while awaiting SSH signing approval".to_owned(),
            };
        }
        return IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "SSH signing denied by user".to_owned(),
        };
    }

    let vault_after = match require_unlocked_vault(vault_slot) {
        Ok(v) => v,
        Err(err_resp) => return *err_resp,
    };

    let fresh_item = match vault_after.get_item(ItemId::from_uuid(item_id)).await {
        Ok(item) if !item.metadata.is_deleted() => item,
        _ => {
            return IpcResponse::Error {
                code: IpcErrorCode::NotFound,
                message: "SSH key item not found".to_owned(),
            };
        }
    };

    let ItemContent::SshKey(fresh_ssh) = &fresh_item.payload.content else {
        return IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            message: "vault item is not an SSH key".to_owned(),
        };
    };

    if !ssh_fingerprint_matches(fresh_ssh, expected_fp) {
        return IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "SSH key fingerprint changed before signing".to_owned(),
        };
    }

    match sign_ssh_payload(fresh_ssh, &data_bytes, flags) {
        Ok(signed) => IpcResponse::SshSigned {
            algorithm: signed.algorithm,
            signature_b64: STANDARD_NO_PAD.encode(&signed.wire_signature),
        },
        Err(SshAgentError::VaultLocked) => IpcResponse::Error {
            code: IpcErrorCode::VaultLocked,
            message: "vault is locked".to_owned(),
        },
        Err(SshAgentError::KeyNotFound) => IpcResponse::Error {
            code: IpcErrorCode::NotFound,
            message: "SSH key not found".to_owned(),
        },
        Err(SshAgentError::UserDenied) => IpcResponse::Error {
            code: IpcErrorCode::UserDenied,
            message: "SSH signing denied".to_owned(),
        },
        Err(SshAgentError::InvalidKey(_) | SshAgentError::PassphraseRequired) => {
            IpcResponse::Error {
                code: IpcErrorCode::InvalidRequest,
                message: "SSH key cannot sign this request (invalid key or missing passphrase)"
                    .to_owned(),
            }
        }
        Err(
            SshAgentError::SigningFailed(_) | SshAgentError::Transport(_) | SshAgentError::Io(_),
        ) => IpcResponse::Error {
            code: IpcErrorCode::Internal,
            message: "SSH signing failed".to_owned(),
        },
    }
}

fn ssh_fingerprint_matches(ssh: &arxiph_core::item::SshKeyItem, expected_fp: &str) -> bool {
    let stored = ssh.fingerprint.trim();
    if !stored.is_empty() {
        return stored == expected_fp;
    }
    compute_ssh_fingerprint(&ssh.public_key)
        .map(|computed| computed.trim() == expected_fp)
        .unwrap_or(false)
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
        has_passkey: meta.item_type == arxiph_core::ItemType::Passkey,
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
pub fn approval_dialog_view(state: &AppState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) {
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
                .border(
                    1.0,
                    if k.is_increased_contrast() {
                        k.c.border_strong
                    } else {
                        k.c.border_base
                    },
                )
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
        body = body.child(
            Callout::warning()
                .title("Verify Request Origin")
                .description("Approving authorizes ONLY this single requested operation for this local process over an encrypted X-Wing session.")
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
        .description("Local OS-authenticated client request over Arxiph IPC.")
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
