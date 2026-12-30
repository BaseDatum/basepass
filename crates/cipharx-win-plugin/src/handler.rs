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
    CIPHARX_PLUGIN_DISPLAY_NAME, CIPHARX_PLUGIN_RP_ID, DesktopPasskeyBridge, PluginLockStatus,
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
            plugin_name: CIPHARX_PLUGIN_DISPLAY_NAME.to_owned(),
            plugin_rp_id: CIPHARX_PLUGIN_RP_ID.to_owned(),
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
/// before a plugin ceremony is forwarded to CiphArx desktop IPC.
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

/// Fail-closed verifier that rejects every operation when no `pbOpSigningPubKey` is registered.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedSignatureVerifier;

impl RequestSignatureVerifier for FailClosedSignatureVerifier {
    fn verify(
        &self,
        _transaction_id: Uuid,
        _encoded_request: &[u8],
        _signature: &[u8],
    ) -> Result<(), WinPluginError> {
        Err(WinPluginError::InvalidRequestSignature(
            "Windows plugin operation-signing public key is not registered; run --register first"
                .to_owned(),
        ))
    }
}

/// Canonical DER SubjectPublicKeyInfo (SPKI) prefix for an uncompressed NIST P-256 EC public key:
/// `SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 }, BIT STRING (65 bytes, 0 unused bits) }`.
const DER_SPKI_P256_UNCOMPRESSED_PREFIX: &[u8; 27] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// Windows CNG `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` (`"ECS1"` = `0x31534345` LE).
const BCRYPT_ECDSA_PUBLIC_P256_MAGIC_LE: [u8; 4] = *b"ECS1";

/// Parse an ECDSA P-256 operation-signing public key returned by `WebAuthNPluginAddAuthenticator`
/// into its 32-byte affine `(x, y)` coordinates.
///
/// Accepts:
/// - Standard 91-byte DER SPKI (`SubjectPublicKeyInfo`) with uncompressed P-256 point (`0x04 || x || y`)
/// - Raw 65-byte uncompressed SEC1 point (`0x04 || x || y`)
/// - 72-byte Windows CNG `BCRYPT_ECCPUBLIC_BLOB` (`"ECS1" || u32_le(32) || x || y`)
pub fn parse_spki_p256_uncompressed(
    key_bytes: &[u8],
) -> Result<([u8; 32], [u8; 32]), WinPluginError> {
    let xy: &[u8] = if key_bytes.len() == DER_SPKI_P256_UNCOMPRESSED_PREFIX.len() + 64
        && key_bytes.starts_with(DER_SPKI_P256_UNCOMPRESSED_PREFIX)
    {
        &key_bytes[DER_SPKI_P256_UNCOMPRESSED_PREFIX.len()..]
    } else if key_bytes.len() == 65 && key_bytes[0] == 0x04 {
        &key_bytes[1..]
    } else if key_bytes.len() == 72
        && key_bytes[0..4] == BCRYPT_ECDSA_PUBLIC_P256_MAGIC_LE
        && u32::from_le_bytes([key_bytes[4], key_bytes[5], key_bytes[6], key_bytes[7]]) == 32
    {
        &key_bytes[8..]
    } else {
        return Err(WinPluginError::InvalidRequestSignature(format!(
            "unsupported pbOpSigningPubKey format ({} bytes; expected 91-byte DER P-256 SPKI, 65-byte SEC1, or 72-byte CNG ECCPUBLICBLOB)",
            key_bytes.len()
        )));
    };

    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&xy[..32]);
    y.copy_from_slice(&xy[32..64]);
    if x.iter().all(|&b| b == 0) && y.iter().all(|&b| b == 0) {
        return Err(WinPluginError::InvalidRequestSignature(
            "pbOpSigningPubKey point is all-zero".to_owned(),
        ));
    }
    Ok((x, y))
}

/// Normalize an ECDSA P-256 signature from either raw IEEE P1363 64-byte `(r || s)` or ASN.1 DER
/// `SEQUENCE { INTEGER r, INTEGER s }` into the fixed 64-byte `(r || s)` layout required by
/// Windows CNG `BCryptVerifySignature`.
pub fn normalize_ecdsa_p256_signature(signature: &[u8]) -> Result<[u8; 64], WinPluginError> {
    if signature.len() == 64 {
        let mut out = [0u8; 64];
        out.copy_from_slice(signature);
        return Ok(out);
    }

    if signature.len() < 8 || signature[0] != 0x30 {
        return Err(WinPluginError::InvalidRequestSignature(format!(
            "invalid ECDSA P-256 signature length or DER header ({} bytes)",
            signature.len()
        )));
    }
    let seq_len = usize::from(signature[1]);
    if seq_len & 0x80 != 0 || 2 + seq_len != signature.len() {
        return Err(WinPluginError::InvalidRequestSignature(
            "malformed ASN.1 DER SEQUENCE length in ECDSA signature".to_owned(),
        ));
    }

    let (r, rest) = parse_der_p256_integer(&signature[2..])?;
    let (s, trailing) = parse_der_p256_integer(rest)?;
    if !trailing.is_empty() {
        return Err(WinPluginError::InvalidRequestSignature(
            "unexpected trailing bytes in DER ECDSA signature".to_owned(),
        ));
    }

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r);
    out[32..64].copy_from_slice(&s);
    Ok(out)
}

fn parse_der_p256_integer(input: &[u8]) -> Result<([u8; 32], &[u8]), WinPluginError> {
    if input.len() < 3 || input[0] != 0x02 {
        return Err(WinPluginError::InvalidRequestSignature(
            "expected ASN.1 DER INTEGER tag in ECDSA signature".to_owned(),
        ));
    }
    let len = usize::from(input[1]);
    if len == 0 || (len & 0x80) != 0 || 2 + len > input.len() {
        return Err(WinPluginError::InvalidRequestSignature(
            "invalid ASN.1 DER INTEGER length in ECDSA signature".to_owned(),
        ));
    }
    let raw = &input[2..2 + len];
    // Strip a single canonical leading 0x00 sign-padding byte if present.
    let trimmed = if raw.len() == 33 && raw[0] == 0x00 {
        &raw[1..]
    } else {
        raw
    };
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(WinPluginError::InvalidRequestSignature(format!(
            "DER ECDSA integer scalar length {} out of P-256 range",
            trimmed.len()
        )));
    }
    let mut fixed = [0u8; 32];
    fixed[32 - trimmed.len()..].copy_from_slice(trimmed);
    Ok((fixed, &input[2 + len..]))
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

    /// Construct a fail-closed handler that rejects all operations until a cryptographic
    /// [`RequestSignatureVerifier`] is attached via [`Self::with_signature_verifier`].
    #[must_use]
    pub fn new_fail_closed(bridge: Arc<B>) -> Self {
        Self {
            bridge,
            signature_verifier: Some(Arc::new(FailClosedSignatureVerifier)),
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

    pub(crate) fn verify_signature(
        &self,
        req: &PluginOperationRequest,
    ) -> Result<(), WinPluginError> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn fail_closed_verifier_always_rejects() {
        let verifier = FailClosedSignatureVerifier;
        let err = verifier
            .verify(Uuid::nil(), b"request", &[0xAB; 64])
            .expect_err("fail-closed verifier must reject");
        assert!(matches!(err, WinPluginError::InvalidRequestSignature(_)));
    }
}
