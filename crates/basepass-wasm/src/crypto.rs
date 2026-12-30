// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Per-item XChaCha20-Poly1305 AEAD sealing/opening, HPKE X-Wing (`X25519 + ML-KEM-768`)
//! recipient wrapping, and ML-DSA-65 + Ed25519 composite signature verification.

use basepass_crypto::recipient::{
    RecipientPublicKey, RecipientWrapAlgorithm, XWING_PUBLIC_KEY_LEN, wrap_for_recipient,
};
use basepass_crypto::secret::ExposeSecret;
use basepass_crypto::signature::{
    HybridSignature, HybridVerifyingKey, TaggedSignature, TaggedVerifyingKey,
    validate_hybrid_verifying_key, verify_composite, verify_tagged,
};
use basepass_crypto::{CryptoError, ItemKey, ItemType, SealedPayload, open_item, seal_item};
use serde_json::Value;
use uuid::Uuid;

use crate::decode_b64_flexible;

/// RFC 10073 maximum composite signature context byte length.
const MAX_COMPOSITE_CONTEXT_LEN: usize = 255;

fn parse_item_context(
    item_key_b64: &str,
    vault_id: &str,
    item_id: &str,
    item_type: u8,
) -> Result<(ItemKey, Uuid, Uuid, ItemType), String> {
    let raw_key = decode_b64_flexible(item_key_b64)?;
    let key = ItemKey::try_from_slice(raw_key.as_slice()).map_err(|err| err.to_string())?;
    drop(raw_key);

    let vault_uuid =
        Uuid::parse_str(vault_id.trim()).map_err(|_| "invalid vault_id UUID".to_owned())?;
    let item_uuid =
        Uuid::parse_str(item_id.trim()).map_err(|_| "invalid item_id UUID".to_owned())?;
    let parsed_type = ItemType::try_from(item_type).map_err(|err| err.to_string())?;

    Ok((key, vault_uuid, item_uuid, parsed_type))
}

/// Seal a vault item's plaintext bytes under `item_key_b64` with XChaCha20-Poly1305 and
/// canonical BasePass AAD (`0x02 || vault_id || item_id || item_type || rev (BE)`).
///
/// Returns a JSON-serialized [`SealedPayload`].
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn seal_item_payload(
    item_key_b64: &str,
    vault_id: &str,
    item_id: &str,
    item_type: u8,
    rev: u64,
    plaintext: &[u8],
) -> Result<String, String> {
    let (key, vault_uuid, item_uuid, parsed_type) =
        parse_item_context(item_key_b64, vault_id, item_id, item_type)?;
    let sealed = seal_item(&key, vault_uuid, item_uuid, parsed_type, rev, plaintext)
        .map_err(|err| err.to_string())?;
    drop(key);

    serde_json::to_string(&sealed)
        .map_err(|err| format!("failed to serialize sealed payload: {err}"))
}

/// Authenticate and open a JSON-serialized [`SealedPayload`] under `item_key_b64` for
/// `(vault_id, item_id, item_type, rev)`.
///
/// Fails closed on any key, vault, item, type, revision, nonce, or ciphertext mismatch.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn open_item_payload(
    item_key_b64: &str,
    vault_id: &str,
    item_id: &str,
    item_type: u8,
    rev: u64,
    sealed_json: &str,
) -> Result<Vec<u8>, String> {
    let (key, vault_uuid, item_uuid, parsed_type) =
        parse_item_context(item_key_b64, vault_id, item_id, item_type)?;
    let sealed: SealedPayload = serde_json::from_str(sealed_json)
        .map_err(|err| format!("invalid sealed payload JSON: {err}"))?;
    let opened = open_item(&key, vault_uuid, item_uuid, parsed_type, rev, &sealed)
        .map_err(|err| err.to_string())?;
    drop(key);

    Ok(opened.expose_secret().to_vec())
}

/// Wrap `plaintext` to a recipient's post-quantum hybrid X-Wing (`X25519 + ML-KEM-768`)
/// public key with domain-separated `aad`.
///
/// Accepts either a 1,217-byte algorithm-tagged [`RecipientPublicKey`] (`0x01 || x_wing_ek`)
/// or a raw 1,216-byte X-Wing encapsulation key, Base64-encoded. Returns a JSON-serialized
/// [`basepass_crypto::RecipientWrappedKey`].
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn wrap_for_recipient_xwing(
    recipient_pk_b64: &str,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<String, String> {
    let raw_pk = decode_b64_flexible(recipient_pk_b64)?;
    let pk = if raw_pk.len() == 1 + XWING_PUBLIC_KEY_LEN {
        RecipientPublicKey::from_bytes(raw_pk.as_slice()).map_err(|err| err.to_string())?
    } else if raw_pk.len() == XWING_PUBLIC_KEY_LEN {
        RecipientPublicKey {
            alg_id: RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305.as_u8(),
            public_key: raw_pk.to_vec(),
        }
    } else {
        return Err(format!(
            "invalid X-Wing recipient public key length: expected {} or {} bytes, got {}",
            XWING_PUBLIC_KEY_LEN,
            1 + XWING_PUBLIC_KEY_LEN,
            raw_pk.len()
        ));
    };

    let wrapped = wrap_for_recipient(&pk, plaintext, aad).map_err(|err| err.to_string())?;
    serde_json::to_string(&wrapped)
        .map_err(|err| format!("failed to serialize recipient wrapped key: {err}"))
}

enum ParsedVerifyingKey {
    Tagged(TaggedVerifyingKey),
    Hybrid(HybridVerifyingKey),
}

enum ParsedSignature {
    Tagged(TaggedSignature),
    Hybrid(HybridSignature),
}

fn parse_verifying_key_json(verifying_key_json: &str) -> Result<ParsedVerifyingKey, String> {
    let val: Value = serde_json::from_str(verifying_key_json)
        .map_err(|err| format!("invalid verifying key JSON: {err}"))?;
    if val.get("alg_id").is_some() {
        let vk: TaggedVerifyingKey = serde_json::from_value(val)
            .map_err(|err| format!("invalid TaggedVerifyingKey JSON: {err}"))?;
        let _ = vk.algorithm().map_err(|err| err.to_string())?;
        validate_hybrid_verifying_key(&vk.key)
            .map_err(|_| "invalid hybrid verifying key component lengths".to_owned())?;
        Ok(ParsedVerifyingKey::Tagged(vk))
    } else {
        let vk: HybridVerifyingKey = serde_json::from_value(val)
            .map_err(|err| format!("invalid HybridVerifyingKey JSON: {err}"))?;
        validate_hybrid_verifying_key(&vk)
            .map_err(|_| "invalid hybrid verifying key component lengths".to_owned())?;
        Ok(ParsedVerifyingKey::Hybrid(vk))
    }
}

fn parse_signature_and_context(
    signature_json: &str,
    explicit_context: Option<&[u8]>,
) -> Result<(ParsedSignature, Vec<u8>), String> {
    let val: Value = serde_json::from_str(signature_json)
        .map_err(|err| format!("invalid signature JSON: {err}"))?;

    let has_ctx = val.get("context").is_some();
    let has_ctx_b64 = val.get("context_b64").is_some();
    if has_ctx && has_ctx_b64 {
        return Err("signature JSON cannot specify both 'context' and 'context_b64'".to_owned());
    }

    let (sig_val, embedded_ctx) = if has_ctx || has_ctx_b64 {
        let ctx_bytes = if let Some(ctx_val) = val.get("context") {
            let s = ctx_val
                .as_str()
                .ok_or_else(|| "signature 'context' must be a UTF-8 string".to_owned())?;
            s.as_bytes().to_vec()
        } else if let Some(ctx_b64_val) = val.get("context_b64") {
            let s = ctx_b64_val
                .as_str()
                .ok_or_else(|| "signature 'context_b64' must be a base64 string".to_owned())?;
            decode_b64_flexible(s)?.to_vec()
        } else {
            Vec::new()
        };
        let inner = val
            .get("signature")
            .cloned()
            .ok_or_else(|| "context-wrapped signature JSON missing 'signature' field".to_owned())?;
        (inner, Some(ctx_bytes))
    } else {
        (val, None)
    };

    let ctx = match (explicit_context, embedded_ctx) {
        (Some(explicit), _) => explicit.to_vec(),
        (None, Some(embedded)) => embedded,
        (None, None) => Vec::new(),
    };

    let parsed_sig = if sig_val.get("alg_id").is_some() {
        let sig: TaggedSignature = serde_json::from_value(sig_val)
            .map_err(|err| format!("invalid TaggedSignature JSON: {err}"))?;
        let _ = sig.algorithm().map_err(|err| err.to_string())?;
        ParsedSignature::Tagged(sig)
    } else {
        let sig: HybridSignature = serde_json::from_value(sig_val)
            .map_err(|err| format!("invalid HybridSignature JSON: {err}"))?;
        ParsedSignature::Hybrid(sig)
    };

    Ok((parsed_sig, ctx))
}

/// Verify an RFC 10073 strict AND-gate ML-DSA-65 + Ed25519 composite signature with an explicit
/// domain-separation `context`.
///
/// Accepts both algorithm-tagged (`TaggedVerifyingKey` + `TaggedSignature`) and untagged
/// (`HybridVerifyingKey` + `HybridSignature`) JSON encodings. Returns `Ok(true)` if both
/// ML-DSA-65 and Ed25519 verify, `Ok(false)` on cryptographic mismatch, and `Err(...)` on
/// malformed inputs or unsupported algorithm IDs.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_hybrid_signature_with_context(
    verifying_key_json: &str,
    context: &[u8],
    message: &[u8],
    signature_json: &str,
) -> Result<bool, String> {
    let parsed_vk = parse_verifying_key_json(verifying_key_json)?;
    let (parsed_sig, effective_ctx) = parse_signature_and_context(signature_json, Some(context))?;
    verify_parsed(parsed_vk, &effective_ctx, message, parsed_sig)
}

/// Verify an RFC 10073 strict AND-gate ML-DSA-65 + Ed25519 composite signature over `message`.
///
/// Accepts both algorithm-tagged (`TaggedVerifyingKey` + `TaggedSignature`) and untagged
/// (`HybridVerifyingKey` + `HybridSignature`) JSON encodings, plus an optional envelope
/// `{"context": "...", "signature": ...}` / `{"context_b64": "...", "signature": ...}` when a
/// non-empty domain-separation context was signed.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_hybrid_signature(
    verifying_key_json: &str,
    message: &[u8],
    signature_json: &str,
) -> Result<bool, String> {
    let parsed_vk = parse_verifying_key_json(verifying_key_json)?;
    let (parsed_sig, effective_ctx) = parse_signature_and_context(signature_json, None)?;
    verify_parsed(parsed_vk, &effective_ctx, message, parsed_sig)
}

fn verify_parsed(
    vk: ParsedVerifyingKey,
    context: &[u8],
    message: &[u8],
    sig: ParsedSignature,
) -> Result<bool, String> {
    match (vk, sig) {
        (ParsedVerifyingKey::Tagged(vk), ParsedSignature::Tagged(sig)) => {
            match verify_tagged(&vk, context, message, &sig) {
                Ok(()) => Ok(true),
                Err(CryptoError::Signature) => Ok(false),
                Err(other) => Err(other.to_string()),
            }
        }
        (ParsedVerifyingKey::Hybrid(vk), ParsedSignature::Hybrid(sig)) => {
            if context.len() > MAX_COMPOSITE_CONTEXT_LEN {
                return Err(format!(
                    "signature context length {} exceeds maximum of {} bytes",
                    context.len(),
                    MAX_COMPOSITE_CONTEXT_LEN
                ));
            }
            match verify_composite(&vk, context, message, &sig) {
                Ok(()) => Ok(true),
                Err(_) => Ok(false),
            }
        }
        _ => Err(
            "verifying key and signature format mismatch (tagged vs untagged hybrid)".to_owned(),
        ),
    }
}
