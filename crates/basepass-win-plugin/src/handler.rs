// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform plugin authenticator ceremony orchestration, request signature
//! verification seam, and in-flight transaction cancellation.
//!
//! Pure Rust with zero `unsafe` code so the entire ceremony state machine can be
//! verified exhaustively on macOS, Linux, and Windows via any [`DesktopPasskeyBridge`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::ctap::{
    decode_ctap_get_assertion_to_ipc, decode_ctap_make_credential_to_ipc,
    encode_ipc_passkey_assertion_to_ctap, encode_ipc_passkey_created_to_ctap,
};
use crate::{
    BASEPASS_PLUGIN_DISPLAY_NAME, BASEPASS_PLUGIN_RP_ID, DesktopPasskeyBridge, PluginLockStatus,
    WinPluginError,
};

/// Configuration passed to Windows 11 `WebAuthNPluginAddAuthenticator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddAuthenticatorConfig {
    /// Human-readable provider name shown in Windows Settings -> Accounts -> Passkeys.
    pub plugin_name: String,
    /// Relying Party identifier associated with the plugin registration.
    pub plugin_rp_id: String,
    /// Relative or absolute path to the light-theme plugin logo asset.
    pub light_theme_logo: String,
    /// Relative or absolute path to the dark-theme plugin logo asset.
    pub dark_theme_logo: String,
    /// Whether the plugin supports silent credential enumeration/operations.
    pub support_silent_operation: bool,
}

impl Default for AddAuthenticatorConfig {
    fn default() -> Self {
        Self {
            plugin_name: BASEPASS_PLUGIN_DISPLAY_NAME.to_owned(),
            plugin_rp_id: BASEPASS_PLUGIN_RP_ID.to_owned(),
            light_theme_logo: "Assets\\Square44x44Logo.png".to_owned(),
            dark_theme_logo: "Assets\\Square44x44Logo.png".to_owned(),
            support_silent_operation: false,
        }
    }
}

/// Non-secret passkey metadata entry synchronized with Windows CredUI via
/// `WebAuthNPluginAuthenticatorAddCredentials` / `RemoveCredentials`.
///
/// Contains **zero** private key material or PRF seeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialMetadataEntry {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
}

/// Platform-agnostic mirror of Microsoft's `WEBAUTHN_PLUGIN_OPERATION_REQUEST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginOperationRequest {
    /// Unique transaction ID assigned by Windows `webauthn.dll` (used by `CancelOperation`).
    pub transaction_id: Uuid,
    /// Canonical WebAuthn origin (`https://<rp_id>` or `http://localhost`).
    pub origin: String,
    /// Raw CTAP2 CBOR request map bytes (`pbEncodedRequest`).
    pub encoded_request: Vec<u8>,
    /// Optional Windows operation-request signature (`pbRequestSignature`).
    pub request_signature: Vec<u8>,
}

/// Platform-agnostic mirror of Microsoft's `WEBAUTHN_PLUGIN_OPERATION_RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginOperationResponse {
    /// Raw CTAP2 CBOR response map bytes (`pbEncodedResponse`).
    pub encoded_response: Vec<u8>,
}

/// Verifies the Windows `webauthn.dll` operation-request signature (`pbRequestSignature`)
/// before a plugin ceremony is forwarded to BasePass desktop IPC.
pub trait RequestSignatureVerifier: Send + Sync {
    fn verify(
        &self,
        transaction_id: Uuid,
        encoded_request: &[u8],
        signature: &[u8],
    ) -> Result<(), WinPluginError>;
}

/// Structural fail-closed verifier requiring a non-empty request signature byte slice.
///
/// Use this as a minimum guard when full CNG ECDSA P-256 verification against the
/// `pbOpSigningPubKey` returned by `WebAuthNPluginAddAuthenticator` is wired externally.
#[derive(Debug, Default, Clone, Copy)]
pub struct RequireNonEmptySignatureVerifier;

impl RequestSignatureVerifier for RequireNonEmptySignatureVerifier {
    fn verify(
        &self,
        _transaction_id: Uuid,
        encoded_request: &[u8],
        signature: &[u8],
    ) -> Result<(), WinPluginError> {
        if encoded_request.is_empty() {
            return Err(WinPluginError::InvalidRequestSignature(
                "cannot verify signature over empty request".to_owned(),
            ));
        }
        if signature.is_empty() {
            return Err(WinPluginError::InvalidRequestSignature(
                "missing Windows plugin operation request signature".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Active transaction registry guard that ensures cancelled or completed transaction IDs
/// are always removed from the in-flight map, even on early return or panic.
struct ActiveTransactionGuard {
    tx_id: Uuid,
    active: Arc<Mutex<HashMap<Uuid, watch::Sender<bool>>>>,
}

impl Drop for ActiveTransactionGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.active.lock() {
            map.remove(&self.tx_id);
        }
    }
}

/// Platform-agnostic `IPluginAuthenticator` request handler backed by a [`DesktopPasskeyBridge`].
pub struct PluginAuthenticatorHandler<B: DesktopPasskeyBridge> {
    bridge: Arc<B>,
    signature_verifier: Option<Arc<dyn RequestSignatureVerifier>>,
    active_transactions: Arc<Mutex<HashMap<Uuid, watch::Sender<bool>>>>,
}

impl<B: DesktopPasskeyBridge> PluginAuthenticatorHandler<B> {
    /// Construct a new handler delegating passkey operations to `bridge`.
    #[must_use]
    pub fn new(bridge: Arc<B>) -> Self {
        Self {
            bridge,
            signature_verifier: None,
            active_transactions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attach a [`RequestSignatureVerifier`] enforced before any CTAP2 operation runs.
    #[must_use]
    pub fn with_signature_verifier(mut self, verifier: Arc<dyn RequestSignatureVerifier>) -> Self {
        self.signature_verifier = Some(verifier);
        self
    }

    /// Query desktop vault lock state for `IPluginAuthenticator::GetLockStatus`.
    ///
    /// Strictly **fail-closed**: any IPC error, unpaired state, or closed desktop app
    /// reports [`PluginLockStatus::Locked`].
    pub async fn get_lock_status(&self) -> PluginLockStatus {
        self.bridge
            .status()
            .await
            .unwrap_or(PluginLockStatus::Locked)
    }

    /// Handle an `IPluginAuthenticator::MakeCredential` ceremony.
    pub async fn make_credential(
        &self,
        req: PluginOperationRequest,
    ) -> Result<PluginOperationResponse, WinPluginError> {
        self.verify_signature(&req)?;
        let ipc_req = decode_ctap_make_credential_to_ipc(&req.origin, &req.encoded_request)?;

        let (_guard, mut cancel_rx) = self.register_transaction(req.transaction_id)?;
        let ipc_resp = tokio::select! {
            res = self.bridge.make_credential(ipc_req) => res?,
            cancelled = wait_for_cancel(&mut cancel_rx) => {
                if cancelled {
                    return Err(WinPluginError::UserCancelled);
                }
                return Err(WinPluginError::Ipc("cancellation channel closed unexpectedly".to_owned()));
            }
        };

        let encoded_response = encode_ipc_passkey_created_to_ctap(&ipc_resp)?;
        Ok(PluginOperationResponse { encoded_response })
    }

    /// Handle an `IPluginAuthenticator::GetAssertion` ceremony.
    pub async fn get_assertion(
        &self,
        req: PluginOperationRequest,
    ) -> Result<PluginOperationResponse, WinPluginError> {
        self.verify_signature(&req)?;
        let ipc_req = decode_ctap_get_assertion_to_ipc(&req.origin, &req.encoded_request)?;

        let (_guard, mut cancel_rx) = self.register_transaction(req.transaction_id)?;
        let ipc_resp = tokio::select! {
            res = self.bridge.get_assertion(ipc_req) => res?,
            cancelled = wait_for_cancel(&mut cancel_rx) => {
                if cancelled {
                    return Err(WinPluginError::UserCancelled);
                }
                return Err(WinPluginError::Ipc("cancellation channel closed unexpectedly".to_owned()));
            }
        };

        let encoded_response = encode_ipc_passkey_assertion_to_ctap(&ipc_resp)?;
        Ok(PluginOperationResponse { encoded_response })
    }

    /// Signal cancellation for an in-flight ceremony (`IPluginAuthenticator::CancelOperation`).
    ///
    /// Returns `true` if a matching active transaction was found and signalled.
    #[must_use]
    pub fn cancel_operation(&self, transaction_id: Uuid) -> bool {
        let Ok(map) = self.active_transactions.lock() else {
            return false;
        };
        if let Some(tx) = map.get(&transaction_id) {
            let _ = tx.send(true);
            true
        } else {
            false
        }
    }

    /// Return the number of currently in-flight passkey ceremonies.
    #[must_use]
    pub fn active_operation_count(&self) -> usize {
        self.active_transactions
            .lock()
            .map(|map| map.len())
            .unwrap_or(0)
    }

    fn verify_signature(&self, req: &PluginOperationRequest) -> Result<(), WinPluginError> {
        if let Some(verifier) = &self.signature_verifier {
            verifier.verify(
                req.transaction_id,
                &req.encoded_request,
                &req.request_signature,
            )?;
        }
        Ok(())
    }

    fn register_transaction(
        &self,
        tx_id: Uuid,
    ) -> Result<(ActiveTransactionGuard, watch::Receiver<bool>), WinPluginError> {
        let mut map = self
            .active_transactions
            .lock()
            .map_err(|_| WinPluginError::Ipc("active transaction lock poisoned".to_owned()))?;
        if map.contains_key(&tx_id) {
            return Err(WinPluginError::InvalidCbor(format!(
                "duplicate active transaction_id {tx_id}"
            )));
        }
        let (tx, rx) = watch::channel(false);
        map.insert(tx_id, tx);
        Ok((
            ActiveTransactionGuard {
                tx_id,
                active: Arc::clone(&self.active_transactions),
            },
            rx,
        ))
    }
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) -> bool {
    if *rx.borrow() {
        return true;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return true;
        }
    }
    false
}
