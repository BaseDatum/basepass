// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Authenticated local IPC bridge between `basepass-win-plugin` and the unlocked
//! BasePass desktop application.
//!
//! Uses `basepass-platform::ipc` (X-Wing `X25519 + ML-KEM-768` pairing and forward-secret
//! `XChaCha20-Poly1305` encrypted sessions over Windows user-SID named pipes / Unix
//! `0600` domain sockets). Never reads BasePass vault SQLite files directly.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicU64, Ordering};

use basepass_ipc::{
    ClientCredentials, IpcError, IpcErrorCode, IpcRequest, IpcResponse, PairingCode,
};
use basepass_platform::ipc::{
    AuthenticatedClientChannel, IpcConnection, IpcEndpoint, IpcTransportError,
    PairedCredentialFile, default_ipc_endpoint, pair_client_over_connection,
};
use tokio::sync::Mutex;

use crate::ctap::map_ipc_error_code;
use crate::{
    BASEPASS_WIN_PLUGIN_CLIENT_LABEL, DesktopPasskeyBridge, PluginLockStatus,
    WIN_PLUGIN_PAIRING_FILENAME, WinPluginError,
};

/// Production [`DesktopPasskeyBridge`] communicating with `basepass-app` over
/// [`AuthenticatedClientChannel`] and persisting pairing credentials via
/// [`PairedCredentialFile`].
pub struct IpcDesktopPasskeyBridge {
    endpoint: IpcEndpoint,
    credential_file: PairedCredentialFile,
    client_label: String,
    next_request_id: AtomicU64,
    channel: Mutex<Option<AuthenticatedClientChannel>>,
}

impl IpcDesktopPasskeyBridge {
    /// Construct a bridge targeting an explicit [`IpcEndpoint`] and [`PairedCredentialFile`].
    #[must_use]
    pub fn new(endpoint: IpcEndpoint, credential_file: PairedCredentialFile) -> Self {
        Self {
            endpoint,
            credential_file,
            client_label: BASEPASS_WIN_PLUGIN_CLIENT_LABEL.to_owned(),
            next_request_id: AtomicU64::new(1),
            channel: Mutex::new(None),
        }
    }

    /// Construct a bridge using the OS default local IPC endpoint and
    /// `<config_dir>/basepass/win-plugin-ipc-pairing.json`.
    pub fn with_defaults() -> Result<Self, WinPluginError> {
        let endpoint = default_ipc_endpoint().map_err(map_transport_error)?;
        let credential_file = PairedCredentialFile::default_for(WIN_PLUGIN_PAIRING_FILENAME)
            .map_err(map_transport_error)?;
        Ok(Self::new(endpoint, credential_file))
    }

    /// Borrow the target local IPC endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Borrow the persisted pairing credentials store.
    #[must_use]
    pub const fn credential_file(&self) -> &PairedCredentialFile {
        &self.credential_file
    }

    /// Return `true` if persisted X-Wing pairing credentials exist and pass security checks.
    pub fn is_paired(&self) -> Result<bool, WinPluginError> {
        self.credential_file
            .load()
            .map(|opt| opt.is_some())
            .map_err(map_transport_error)
    }

    /// Execute the interactive X-Wing pairing ceremony with the local BasePass desktop app
    /// and atomically persist the resulting [`ClientCredentials`].
    pub async fn pair_with_desktop<F>(
        &self,
        on_code: F,
    ) -> Result<ClientCredentials, WinPluginError>
    where
        F: FnOnce(PairingCode),
    {
        let mut conn = IpcConnection::connect(&self.endpoint)
            .await
            .map_err(map_transport_error)?;
        let creds = pair_client_over_connection(&mut conn, self.client_label.clone(), on_code)
            .await
            .map_err(map_transport_error)?;
        self.credential_file
            .save(&creds)
            .map_err(map_transport_error)?;
        self.close().await;
        Ok(creds)
    }

    /// Close any active IPC session (zeroizing ephemeral session keys) and delete persisted
    /// pairing credentials from disk.
    pub async fn unpair(&self) -> Result<(), WinPluginError> {
        self.close().await;
        self.credential_file.delete().map_err(map_transport_error)
    }

    /// Explicitly close the cached encrypted IPC channel, zeroizing ephemeral session keys.
    pub async fn close(&self) {
        let mut guard = self.channel.lock().await;
        if let Some(ch) = guard.take() {
            ch.close();
        }
    }

    async fn send_rpc(&self, req: &IpcRequest) -> Result<IpcResponse, WinPluginError> {
        let creds = self
            .credential_file
            .load()
            .map_err(map_transport_error)?
            .ok_or_else(|| {
                WinPluginError::VaultUnavailable(
                    "Windows passkey plugin is not paired with BasePass desktop".to_owned(),
                )
            })?;

        let mut guard = self.channel.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                let connected = AuthenticatedClientChannel::connect(&self.endpoint, &creds)
                    .await
                    .map_err(map_transport_error)?;
                *guard = Some(connected);
            }

            let req_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
            let Some(channel) = guard.as_mut() else {
                return Err(WinPluginError::Ipc(
                    "IPC channel missing immediately after connect".to_owned(),
                ));
            };

            match channel.request(req_id, req).await {
                Ok(envelope) => {
                    if envelope.id != req_id {
                        if let Some(stale) = guard.take() {
                            stale.close();
                        }
                        return Err(WinPluginError::Ipc(format!(
                            "IPC response correlation ID mismatch (expected {req_id}, got {})",
                            envelope.id
                        )));
                    }
                    return Ok(envelope.payload);
                }
                Err(err) if attempt == 0 && is_reconnectable(&err) => {
                    if let Some(stale) = guard.take() {
                        stale.close();
                    }
                    continue;
                }
                Err(err) => {
                    if let Some(stale) = guard.take() {
                        stale.close();
                    }
                    return Err(map_transport_error(err));
                }
            }
        }

        Err(WinPluginError::Ipc(
            "IPC request failed after reconnect retry".to_owned(),
        ))
    }
}

#[async_trait::async_trait]
impl DesktopPasskeyBridge for IpcDesktopPasskeyBridge {
    async fn status(&self) -> Result<PluginLockStatus, WinPluginError> {
        let resp = self.send_rpc(&IpcRequest::Status).await?;
        match resp {
            IpcResponse::Status {
                locked: false,
                unlocked_vault_ids,
                ..
            } if !unlocked_vault_ids.is_empty() => Ok(PluginLockStatus::Unlocked),
            IpcResponse::Status { .. }
            | IpcResponse::Locked
            | IpcResponse::Error {
                code:
                    IpcErrorCode::VaultLocked | IpcErrorCode::NotPaired | IpcErrorCode::PairingRequired,
                ..
            } => Ok(PluginLockStatus::Locked),
            IpcResponse::Error { code, message } => Err(map_ipc_error_code(code, &message)),
            _ => Err(WinPluginError::Ipc(
                "unexpected IPC response to Status query".to_owned(),
            )),
        }
    }

    async fn make_credential(&self, req: IpcRequest) -> Result<IpcResponse, WinPluginError> {
        if !matches!(req, IpcRequest::PasskeyCreate { .. }) {
            return Err(WinPluginError::InvalidCbor(
                "make_credential bridge requires IpcRequest::PasskeyCreate".to_owned(),
            ));
        }
        self.send_rpc(&req).await
    }

    async fn get_assertion(&self, req: IpcRequest) -> Result<IpcResponse, WinPluginError> {
        if !matches!(req, IpcRequest::PasskeyGet { .. }) {
            return Err(WinPluginError::InvalidCbor(
                "get_assertion bridge requires IpcRequest::PasskeyGet".to_owned(),
            ));
        }
        self.send_rpc(&req).await
    }
}

fn is_reconnectable(err: &IpcTransportError) -> bool {
    match err {
        IpcTransportError::Disconnected => true,
        IpcTransportError::Io(io_err) => matches!(
            io_err.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

fn map_transport_error(err: IpcTransportError) -> WinPluginError {
    match err {
        IpcTransportError::UnsupportedPlatform => WinPluginError::UnsupportedPlatform,
        IpcTransportError::Protocol(IpcError::NotPaired | IpcError::PairingNotApproved) => {
            WinPluginError::VaultUnavailable(
                "BasePass Windows passkey plugin is not paired with desktop".to_owned(),
            )
        }
        IpcTransportError::Protocol(IpcError::RemoteError { code, message }) => {
            map_ipc_error_code(code, &message)
        }
        IpcTransportError::Io(io_err)
            if matches!(
                io_err.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            WinPluginError::VaultUnavailable(format!(
                "BasePass desktop app IPC endpoint is unavailable: {io_err}"
            ))
        }
        other => WinPluginError::Ipc(other.to_string()),
    }
}
