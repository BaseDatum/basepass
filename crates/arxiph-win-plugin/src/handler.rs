// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-platform plugin authenticator ceremony orchestration, bounded replay protection,
//! request signature verification seam, and authenticated in-flight transaction cancellation.
//!
//! Pure Rust with zero `unsafe` code so the entire ceremony state machine can be
//! verified exhaustively on macOS, Linux, and Windows via any [`DesktopPasskeyBridge`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use uuid::Uuid;

use crate::ctap::{
    decode_ctap_get_assertion_to_ipc, decode_ctap_make_credential_to_ipc,
    encode_ipc_passkey_assertion_to_ctap, encode_ipc_passkey_created_to_ctap,
};
use crate::{
    ARXIPH_PLUGIN_DISPLAY_NAME, ARXIPH_PLUGIN_RP_ID, DesktopPasskeyBridge, PluginLockStatus,
    WinPluginError,
};

pub use crate::signature::{
    FailClosedSignatureVerifier, RequestSignatureVerifier, RequireNonEmptySignatureVerifier,
    normalize_ecdsa_p256_signature, parse_spki_p256_uncompressed, validate_uv_hwnd_non_null,
};

/// Maximum number of recent transaction IDs and request digests tracked in the replay cache.
const MAX_REPLAY_CACHE_ENTRIES: usize = 4096;

/// Domain separation label for BLAKE3 request-payload replay digests.
const REQUEST_REPLAY_DIGEST_DOMAIN: &str = "arxiph.v1.win-plugin.request-replay";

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
            plugin_name: ARXIPH_PLUGIN_DISPLAY_NAME.to_owned(),
            plugin_rp_id: ARXIPH_PLUGIN_RP_ID.to_owned(),
            light_theme_logo: "Assets\\Square44x44Logo.light.png".to_owned(),
            dark_theme_logo: "Assets\\Square44x44Logo.dark.png".to_owned(),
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
    /// Windows operation-request signature (`pbRequestSignature`).
    pub request_signature: Vec<u8>,
}

/// Platform-agnostic mirror of Microsoft's `WEBAUTHN_PLUGIN_OPERATION_RESPONSE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginOperationResponse {
    /// Raw CTAP2 CBOR response map bytes (`pbEncodedResponse`).
    pub encoded_response: Vec<u8>,
}

#[derive(Default)]
struct TransactionState {
    active: HashMap<Uuid, watch::Sender<bool>>,
    seen_tx_set: HashSet<Uuid>,
    seen_tx_order: VecDeque<Uuid>,
    seen_req_set: HashSet<[u8; 32]>,
    seen_req_order: VecDeque<[u8; 32]>,
}

impl TransactionState {
    fn check_not_replayed(
        &self,
        tx_id: Uuid,
        request_digest: [u8; 32],
    ) -> Result<(), WinPluginError> {
        if tx_id.is_nil() {
            return Err(WinPluginError::InvalidRequestSignature(
                "nil transaction_id is not permitted".to_owned(),
            ));
        }
        if self.active.contains_key(&tx_id) || self.seen_tx_set.contains(&tx_id) {
            return Err(WinPluginError::InvalidRequestSignature(format!(
                "replayed transaction_id {tx_id}"
            )));
        }
        if self.seen_req_set.contains(&request_digest) {
            return Err(WinPluginError::InvalidRequestSignature(
                "replayed Windows plugin operation request payload".to_owned(),
            ));
        }
        Ok(())
    }

    fn record_seen(&mut self, tx_id: Uuid, request_digest: [u8; 32]) {
        if self.seen_tx_set.insert(tx_id) {
            self.seen_tx_order.push_back(tx_id);
            while self.seen_tx_order.len() > MAX_REPLAY_CACHE_ENTRIES {
                if let Some(oldest) = self.seen_tx_order.pop_front() {
                    self.seen_tx_set.remove(&oldest);
                }
            }
        }
        if self.seen_req_set.insert(request_digest) {
            self.seen_req_order.push_back(request_digest);
            while self.seen_req_order.len() > MAX_REPLAY_CACHE_ENTRIES {
                if let Some(oldest) = self.seen_req_order.pop_front() {
                    self.seen_req_set.remove(&oldest);
                }
            }
        }
    }
}

/// Active transaction registry guard that removes the transaction from `active` on drop while
/// preserving its replay-cache entries so completed/cancelled ceremonies cannot be replayed.
struct ActiveTransactionGuard {
    tx_id: Uuid,
    state: Arc<Mutex<TransactionState>>,
}

impl Drop for ActiveTransactionGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.active.remove(&self.tx_id);
        }
    }
}

/// Platform-agnostic `IPluginAuthenticator` request handler backed by a [`DesktopPasskeyBridge`].
pub struct PluginAuthenticatorHandler<B: DesktopPasskeyBridge> {
    bridge: Arc<B>,
    signature_verifier: Arc<dyn RequestSignatureVerifier>,
    transactions: Arc<Mutex<TransactionState>>,
}

impl<B: DesktopPasskeyBridge> PluginAuthenticatorHandler<B> {
    /// Construct a new fail-closed handler delegating passkey operations to `bridge`.
    ///
    /// Rejects all operations and cancellations until a cryptographic
    /// [`RequestSignatureVerifier`] is attached via [`Self::with_signature_verifier`].
    #[must_use]
    pub fn new(bridge: Arc<B>) -> Self {
        Self::new_fail_closed(bridge)
    }

    /// Construct a fail-closed handler that rejects all operations until a cryptographic
    /// [`RequestSignatureVerifier`] is attached via [`Self::with_signature_verifier`].
    #[must_use]
    pub fn new_fail_closed(bridge: Arc<B>) -> Self {
        Self {
            bridge,
            signature_verifier: Arc::new(FailClosedSignatureVerifier),
            transactions: Arc::new(Mutex::new(TransactionState::default())),
        }
    }

    /// Attach a [`RequestSignatureVerifier`] enforced before any CTAP2 operation or cancellation runs.
    #[must_use]
    pub fn with_signature_verifier(mut self, verifier: Arc<dyn RequestSignatureVerifier>) -> Self {
        self.signature_verifier = verifier;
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

        let (_guard, mut cancel_rx) =
            self.register_transaction(req.transaction_id, &req.encoded_request)?;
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

        let (_guard, mut cancel_rx) =
            self.register_transaction(req.transaction_id, &req.encoded_request)?;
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

    /// Verify `request_signature` and signal cancellation for an in-flight ceremony
    /// (`IPluginAuthenticator::CancelOperation`).
    ///
    /// Fails closed with [`WinPluginError::InvalidRequestSignature`] when `transaction_id` is nil
    /// or `request_signature` does not verify against the configured [`RequestSignatureVerifier`].
    pub fn cancel_operation(
        &self,
        transaction_id: Uuid,
        request_signature: &[u8],
    ) -> Result<bool, WinPluginError> {
        if transaction_id.is_nil() {
            return Err(WinPluginError::InvalidRequestSignature(
                "nil transaction_id is not permitted in CancelOperation".to_owned(),
            ));
        }
        self.signature_verifier
            .verify_cancel(transaction_id, request_signature)?;

        let guard = self
            .transactions
            .lock()
            .map_err(|_| WinPluginError::Ipc("active transaction lock poisoned".to_owned()))?;
        if let Some(tx) = guard.active.get(&transaction_id) {
            let _ = tx.send(true);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Return the number of currently in-flight passkey ceremonies.
    #[must_use]
    pub fn active_operation_count(&self) -> usize {
        self.transactions
            .lock()
            .map(|guard| guard.active.len())
            .unwrap_or(0)
    }

    /// Verify request authenticity and ensure neither `transaction_id` nor `encoded_request` has
    /// already been observed (read-only replay check; consumed atomically in `register_transaction`).
    pub(crate) fn verify_signature(
        &self,
        req: &PluginOperationRequest,
    ) -> Result<(), WinPluginError> {
        if req.transaction_id.is_nil() {
            return Err(WinPluginError::InvalidRequestSignature(
                "nil transaction_id is not permitted".to_owned(),
            ));
        }
        self.signature_verifier.verify(
            req.transaction_id,
            &req.encoded_request,
            &req.request_signature,
        )?;
        let digest = request_replay_digest(&req.encoded_request);
        let guard = self
            .transactions
            .lock()
            .map_err(|_| WinPluginError::Ipc("active transaction lock poisoned".to_owned()))?;
        guard.check_not_replayed(req.transaction_id, digest)
    }

    fn register_transaction(
        &self,
        tx_id: Uuid,
        encoded_request: &[u8],
    ) -> Result<(ActiveTransactionGuard, watch::Receiver<bool>), WinPluginError> {
        let digest = request_replay_digest(encoded_request);
        let mut guard = self
            .transactions
            .lock()
            .map_err(|_| WinPluginError::Ipc("active transaction lock poisoned".to_owned()))?;
        guard.check_not_replayed(tx_id, digest)?;
        guard.record_seen(tx_id, digest);
        let (tx, rx) = watch::channel(false);
        guard.active.insert(tx_id, tx);
        Ok((
            ActiveTransactionGuard {
                tx_id,
                state: Arc::clone(&self.transactions),
            },
            rx,
        ))
    }
}

fn request_replay_digest(encoded_request: &[u8]) -> [u8; 32] {
    arxiph_crypto::keyed_domain_digest(REQUEST_REPLAY_DIGEST_DOMAIN, encoded_request)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::DER_SPKI_P256_UNCOMPRESSED_PREFIX;

    #[test]
    fn default_config_uses_distinct_light_and_dark_theme_logos() {
        let cfg = AddAuthenticatorConfig::default();
        assert_ne!(cfg.light_theme_logo, cfg.dark_theme_logo);
        assert!(cfg.light_theme_logo.contains("light"));
        assert!(cfg.dark_theme_logo.contains("dark"));
    }

    #[test]
    fn parse_spki_p256_accepts_der_sec1_and_cng_blobs() {
        let x = [0x11u8; 32];
        let y = [0x22u8; 32];

        let mut spki = Vec::from(DER_SPKI_P256_UNCOMPRESSED_PREFIX.as_slice());
        spki.extend_from_slice(&x);
        spki.extend_from_slice(&y);
        assert_eq!(parse_spki_p256_uncompressed(&spki).unwrap(), (x, y));

        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        assert_eq!(parse_spki_p256_uncompressed(&sec1).unwrap(), (x, y));

        let mut cng = Vec::with_capacity(72);
        cng.extend_from_slice(b"ECS1");
        cng.extend_from_slice(&32u32.to_le_bytes());
        cng.extend_from_slice(&x);
        cng.extend_from_slice(&y);
        assert_eq!(parse_spki_p256_uncompressed(&cng).unwrap(), (x, y));

        assert!(parse_spki_p256_uncompressed(&[0x04; 10]).is_err());
        let mut all_zero = vec![0x04];
        all_zero.extend_from_slice(&[0u8; 64]);
        assert!(parse_spki_p256_uncompressed(&all_zero).is_err());
    }

    #[test]
    fn normalize_ecdsa_p256_signature_converts_der_and_raw() {
        let mut raw = [0u8; 64];
        raw[..32].fill(0xAA);
        raw[32..].fill(0x55);
        assert_eq!(normalize_ecdsa_p256_signature(&raw).unwrap(), raw);

        // DER encoding of r = 0xAA..AA (needs 0x00 sign byte) and s = 0x55..55.
        let mut der = vec![0x30, 69, 0x02, 33, 0x00];
        der.extend_from_slice(&[0xAA; 32]);
        der.extend_from_slice(&[0x02, 32]);
        der.extend_from_slice(&[0x55; 32]);
        assert_eq!(normalize_ecdsa_p256_signature(&der).unwrap(), raw);

        assert!(normalize_ecdsa_p256_signature(&[]).is_err());
        assert!(normalize_ecdsa_p256_signature(&[0x30, 0x02, 0x02, 0x00]).is_err());
    }

    #[test]
    fn fail_closed_verifier_always_rejects_operations_and_cancels() {
        let verifier = FailClosedSignatureVerifier;
        let err = verifier
            .verify(Uuid::now_v7(), b"request", &[0xAB; 64])
            .expect_err("fail-closed verifier must reject operation");
        assert!(matches!(err, WinPluginError::InvalidRequestSignature(_)));

        let cancel_err = verifier
            .verify_cancel(Uuid::now_v7(), &[0xAB; 64])
            .expect_err("fail-closed verifier must reject cancel");
        assert!(matches!(
            cancel_err,
            WinPluginError::InvalidRequestSignature(_)
        ));
    }

    #[test]
    fn validate_uv_hwnd_non_null_fails_closed_on_null() {
        assert!(matches!(
            validate_uv_hwnd_non_null(true),
            Err(WinPluginError::UserVerificationFailed(_))
        ));
        assert!(validate_uv_hwnd_non_null(false).is_ok());
    }
}
