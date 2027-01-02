// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Request signature verification traits, ECDSA P-256 key/signature parsers, and UV window
//! handle guards for `arxiph-win-plugin`.

use uuid::Uuid;

use crate::WinPluginError;

/// Verify that `WEBAUTHN_PLUGIN_OPERATION_REQUEST.hWnd` is non-null before running Windows Hello
/// user verification.
///
/// Fails closed with [`WinPluginError::UserVerificationFailed`] if `hwnd_is_null` is `true` so a
/// local COM caller can never pass `h_wnd == NULL` to skip Windows Hello UV.
pub fn validate_uv_hwnd_non_null(hwnd_is_null: bool) -> Result<(), WinPluginError> {
    if hwnd_is_null {
        return Err(WinPluginError::UserVerificationFailed(
            "WEBAUTHN_PLUGIN_OPERATION_REQUEST.hWnd is null; refusing to skip Windows Hello user verification"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Verifies the Windows `webauthn.dll` operation-request signature (`pbRequestSignature`)
/// before a plugin ceremony or cancellation is acted upon.
pub trait RequestSignatureVerifier: Send + Sync {
    /// Verify `pbRequestSignature` on `MakeCredential` / `GetAssertion`.
    fn verify(
        &self,
        transaction_id: Uuid,
        encoded_request: &[u8],
        signature: &[u8],
    ) -> Result<(), WinPluginError>;

    /// Verify `pbRequestSignature` on `CancelOperation`.
    fn verify_cancel(
        &self,
        transaction_id: Uuid,
        signature: &[u8],
    ) -> Result<(), WinPluginError>;
}

/// Structural fail-closed verifier requiring a non-empty request signature byte slice and a
/// non-nil `transaction_id`.
///
/// Intended for cross-platform unit tests; production Windows builds use
/// `CngP256SignatureVerifier` backed by `WebAuthNPluginGetOperationSigningPublicKey`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RequireNonEmptySignatureVerifier;

impl RequestSignatureVerifier for RequireNonEmptySignatureVerifier {
    fn verify(
        &self,
        transaction_id: Uuid,
        encoded_request: &[u8],
        signature: &[u8],
    ) -> Result<(), WinPluginError> {
        if transaction_id.is_nil() {
            return Err(WinPluginError::InvalidRequestSignature(
                "nil transaction_id is not permitted".to_owned(),
            ));
        }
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

    fn verify_cancel(
        &self,
        transaction_id: Uuid,
        signature: &[u8],
    ) -> Result<(), WinPluginError> {
        if transaction_id.is_nil() {
            return Err(WinPluginError::InvalidRequestSignature(
                "nil transaction_id is not permitted in CancelOperation".to_owned(),
            ));
        }
        if signature.is_empty() {
            return Err(WinPluginError::InvalidRequestSignature(
                "missing Windows plugin CancelOperation request signature".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fail-closed verifier that rejects every operation and cancellation when no cryptographic
/// `pbOpSigningPubKey` verifier is attached.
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
            "Windows plugin operation-signing public key is not configured; run --register first"
                .to_owned(),
        ))
    }

    fn verify_cancel(
        &self,
        _transaction_id: Uuid,
        _signature: &[u8],
    ) -> Result<(), WinPluginError> {
        Err(WinPluginError::InvalidRequestSignature(
            "Windows plugin operation-signing public key is not configured; refusing CancelOperation"
                .to_owned(),
        ))
    }
}

/// Canonical DER SubjectPublicKeyInfo (SPKI) prefix for an uncompressed NIST P-256 EC public key:
/// `SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 }, BIT STRING (65 bytes, 0 unused bits) }`.
pub(crate) const DER_SPKI_P256_UNCOMPRESSED_PREFIX: &[u8; 27] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// Windows CNG `BCRYPT_ECDSA_PUBLIC_P256_MAGIC` (`"ECS1"` = `0x31534345` LE).
const BCRYPT_ECDSA_PUBLIC_P256_MAGIC_LE: [u8; 4] = *b"ECS1";

/// Parse an ECDSA P-256 operation-signing public key returned by `webauthn.dll` into its
/// 32-byte affine `(x, y)` coordinates.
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
