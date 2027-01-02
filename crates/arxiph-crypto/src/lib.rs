// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Thin, `#![forbid(unsafe_code)]`, wasm32-clean cryptographic wrappers for Arxiph built
//! exclusively on audited primitives and Private Base's `sealed-envelope` crate.
//!
//! ## Modules & Frozen Seams
//! - [`secret`] (Seam S1): Redacted, zeroize-on-drop secret containers (`SecretBox`,
//!   `SecretString`, `SecretBytes`, `secret_bytes`, `ExposeSecret`, `ExposeSecretMut`).
//! - [`item`] (Seam S2): Per-vault [`VaultItemKey`] derivation, per-item random 256-bit
//!   [`ItemKey`] wrapping (`XChaCha20-Poly1305`), item payload AEAD, and per-attachment key
//!   derivation.
//! - [`recipient`]: Post-quantum hybrid recipient key wrapping via Private Base's HPKE X-Wing
//!   (`X25519 + ML-KEM-768`), tagged with a 1-byte [`RecipientWrapAlgorithm`] identifier.
//! - [`signature`]: Post-quantum hybrid composite signatures (`ML-DSA-65 + Ed25519`, RFC 10073)
//!   re-exported from Private Base `sealed-envelope`, plus 1-byte algorithm-tagged wrappers.
//! - [`error`]: Secret-free [`CryptoError`].
//!
//! ## BLAKE3 Key Derivation Context Strings
//! - [`VAULT_ITEM_KEY_CONTEXT`]: `"Arxiph 2026 vault item key v1"`
//!   — input: `vault_key (32 B) || vault_id (16 B)`
//! - [`ITEM_PAYLOAD_KEY_CONTEXT`]: `"Arxiph 2026 item payload key v1"`
//!   — input: `item_key (32 B)`
//! - [`ATTACHMENT_KEY_CONTEXT`]: `"Arxiph 2026 attachment key v1"`
//!   — input: `item_key (32 B) || attachment_id (16 B)`
//! - [`ATTACHMENT_PAYLOAD_KEY_CONTEXT`]: `"Arxiph 2026 attachment payload key v1"`
//!   — input: `attachment_key (32 B)`
//!
//! ## AEAD Associated Data (AAD) Byte Layouts
//! All integers are big-endian and every AAD starts with a 1-byte domain tag:
//! - Item key wrap (`37` B): `0x01 || vault_id (16 B) || item_id (16 B) || key_ver (u32 BE)`
//! - Item payload (`42` B): `0x02 || vault_id (16 B) || item_id (16 B) || item_type (u8) || rev (u64 BE)`
//! - Attachment payload (`49` B): `0x03 || vault_id (16 B) || item_id (16 B) || attachment_id (16 B)`
//! - Recipient vault-key wrap (`17` B caller AAD): `0x04 || vault_id (16 B)`

#![forbid(unsafe_code)]

pub mod error;
pub mod item;
pub mod profile;
pub mod recipient;
pub mod secret;
pub mod signature;

pub use chacha20poly1305::XChaCha20Poly1305;
pub use sealed_envelope;

pub use error::CryptoError;
pub use item::{
    AAD_DOMAIN_ATTACHMENT_PAYLOAD, AAD_DOMAIN_ITEM_PAYLOAD, AAD_DOMAIN_WRAP_ITEM_KEY, AEAD_TAG_LEN,
    ATTACHMENT_KEY_CONTEXT, ATTACHMENT_PAYLOAD_AAD_LEN, ATTACHMENT_PAYLOAD_KEY_CONTEXT,
    ITEM_PAYLOAD_AAD_LEN, ITEM_PAYLOAD_KEY_CONTEXT, ItemKey, ItemType, SYMMETRIC_KEY_LEN,
    SealedPayload, VAULT_ITEM_KEY_CONTEXT, VaultItemKey, VaultKey, WRAP_ITEM_KEY_AAD_LEN,
    WrappedItemKey, XCHACHA20_NONCE_LEN, attachment_key, attachment_payload_aad,
    derive_vault_item_key, item_payload_aad, open_attachment, open_attachment_with_key, open_item,
    seal_attachment, seal_attachment_with_key, seal_item, unwrap_item_key, unwrap_item_key_with,
    wrap_item_key, wrap_item_key_aad, wrap_item_key_with,
};
pub use profile::SecurityLevel;
pub use recipient::{
    ML_KEM_1024_ENCAPPED_KEY_LEN, ML_KEM_1024_PUBLIC_KEY_LEN, ML_KEM_1024_SECRET_SEED_LEN,
    PINNED_XWING_DRAFT_VERSION, RecipientPublicKey, RecipientSecretKey, RecipientWrapAlgorithm,
    RecipientWrappedKey, XWING_ENCAPPED_KEY_LEN, XWING_PUBLIC_KEY_LEN, unwrap_from_recipient,
    unwrap_item_key_from_recipient, unwrap_vault_key_from_recipient, wrap_for_recipient,
    wrap_item_key_for_recipient, wrap_vault_key_for_recipient,
};
pub use secret::{
    CloneableSecret, ExposeSecret, ExposeSecretMut, REDACTED, Redacted, SecretBox, SecretBytes,
    SecretSlice, SecretString, SerializableSecret, secret_bytes, secret_string,
};
pub use signature::{
    COMPOSITE_SIG_STANDARD, ED25519_SIGNATURE_LEN, ED25519_VERIFYING_KEY_LEN,
    HYBRID_KEY_ID_KDF_CONTEXT, HYBRID_SEED_BYTES, HybridSignature, HybridSignerHandle,
    HybridSigningKey, HybridVerifyingKey, MAX_TAGGED_CONTEXT_LEN, ML_DSA_65_SIGNATURE_LEN,
    ML_DSA_65_VERIFYING_KEY_LEN, ML_DSA_87_SEED_LEN, ML_DSA_87_SIGNATURE_LEN,
    ML_DSA_87_VERIFYING_KEY_LEN, SignatureAlgorithm, TaggedSignature, TaggedVerifyingKey,
    VaultSignature, VaultSigningKey, VaultVerifyingKey, generate_signing_key, hybrid_key_id_v2,
    sign_composite, sign_tagged, sign_vault, signing_key_from_seeds_deterministic,
    validate_hybrid_verifying_key, verify_composite, verify_tagged, verify_vault,
};

/// Compute a 32-byte domain-separated BLAKE3 digest over `data`.
#[must_use]
pub fn keyed_domain_digest(context: &str, data: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, data)
}
