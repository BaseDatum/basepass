// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Per-vault and per-item symmetric AEAD cryptography (Frozen Seam S2).
//!
//! ## Cryptographic Construction
//! - **Cipher:** `XChaCha20-Poly1305` (256-bit key, random 192-bit / 24-byte CSPRNG nonce
//!   from `getrandom`, 128-bit Poly1305 tag). Symmetric 256-bit AEAD is already quantum-safe
//!   (Grover leaves 128 bits of post-quantum security).
//! - **KDF:** `BLAKE3::derive_key` with globally unique, hardcoded domain separation contexts:
//!   - [`VAULT_ITEM_KEY_CONTEXT`]: `"Arxiph 2026 vault item key v1"` over
//!     `vault_key (32 B) || vault_id (16 B)` -> 32-byte [`VaultItemKey`].
//!   - [`ITEM_PAYLOAD_KEY_CONTEXT`]: `"Arxiph 2026 item payload key v1"` over
//!     `item_key (32 B)` -> 32-byte item payload AEAD subkey.
//!   - [`ATTACHMENT_KEY_CONTEXT`]: `"Arxiph 2026 attachment key v1"` over
//!     `item_key (32 B) || attachment_id (16 B)` -> 32-byte attachment [`ItemKey`].
//!   - [`ATTACHMENT_PAYLOAD_KEY_CONTEXT`]: `"Arxiph 2026 attachment payload key v1"` over
//!     `attachment_key (32 B)` -> 32-byte attachment payload AEAD subkey.
//!
//! ## Exact AAD Byte Layouts (Big-Endian Integers)
//! Every AAD begins with a 1-byte domain tag followed by fixed-width fields so cross-domain,
//! cross-vault, cross-item, cross-type, cross-revision, and cross-key-version ciphertext
//! transplants fail closed:
//! - **Item key wrap** (`37` bytes, [`wrap_item_key_aad`]):
//!   `0x01 (1 B) || vault_id (16 B) || item_id (16 B) || key_ver (u32 BE, 4 B)`
//! - **Item payload** (`42` bytes, [`item_payload_aad`]):
//!   `0x02 (1 B) || vault_id (16 B) || item_id (16 B) || item_type (u8, 1 B) || rev (u64 BE, 8 B)`
//! - **Attachment payload** (`49` bytes, [`attachment_payload_aad`]):
//!   `0x03 (1 B) || vault_id (16 B) || item_id (16 B) || attachment_id (16 B)`

use core::fmt;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload, array::Array};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::secret::{REDACTED, SecretBytes, secret_bytes};

/// Symmetric key length in bytes (256 bits).
pub const SYMMETRIC_KEY_LEN: usize = 32;

/// XChaCha20-Poly1305 nonce length in bytes (192 bits).
pub const XCHACHA20_NONCE_LEN: usize = 24;

/// Poly1305 authentication tag length in bytes (128 bits).
pub const AEAD_TAG_LEN: usize = 16;

/// 1-byte AAD domain tag for wrapping a per-item [`ItemKey`] under a vault key.
pub const AAD_DOMAIN_WRAP_ITEM_KEY: u8 = 0x01;

/// 1-byte AAD domain tag for sealing an item's secret payload under its [`ItemKey`].
pub const AAD_DOMAIN_ITEM_PAYLOAD: u8 = 0x02;

/// 1-byte AAD domain tag for sealing an attachment payload under its derived attachment key.
pub const AAD_DOMAIN_ATTACHMENT_PAYLOAD: u8 = 0x03;

/// Exact byte length of [`wrap_item_key_aad`] (`1 + 16 + 16 + 4`).
pub const WRAP_ITEM_KEY_AAD_LEN: usize = 37;

/// Exact byte length of [`item_payload_aad`] (`1 + 16 + 16 + 1 + 8`).
pub const ITEM_PAYLOAD_AAD_LEN: usize = 42;

/// Exact byte length of [`attachment_payload_aad`] (`1 + 16 + 16 + 16`).
pub const ATTACHMENT_PAYLOAD_AAD_LEN: usize = 49;

/// BLAKE3 `derive_key` context for deriving a vault's [`VaultItemKey`] from
/// `(VaultKey, vault_id)`.
pub const VAULT_ITEM_KEY_CONTEXT: &str = "Arxiph 2026 vault item key v1";

/// BLAKE3 `derive_key` context for deriving the item payload AEAD subkey from [`ItemKey`].
pub const ITEM_PAYLOAD_KEY_CONTEXT: &str = "Arxiph 2026 item payload key v1";

/// BLAKE3 `derive_key` context for deriving a per-attachment [`ItemKey`] from
/// `(ItemKey, attachment_id)`.
pub const ATTACHMENT_KEY_CONTEXT: &str = "Arxiph 2026 attachment key v1";

/// BLAKE3 `derive_key` context for deriving the attachment payload AEAD subkey from a
/// per-attachment [`ItemKey`].
pub const ATTACHMENT_PAYLOAD_KEY_CONTEXT: &str = "Arxiph 2026 attachment payload key v1";

/// 256-bit root key of one Arxiph vault, obtained from the Private Base unlock flow.
///
/// Automatically zeroized on drop. Both [`fmt::Debug`] and [`fmt::Display`] are redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; SYMMETRIC_KEY_LEN]);

impl VaultKey {
    /// Construct a [`VaultKey`] from 32 raw key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SYMMETRIC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Construct a [`VaultKey`] from a byte slice, rejecting any length other than 32 bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; SYMMETRIC_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: SYMMETRIC_KEY_LEN,
                    actual: slice.len(),
                })?;
        Ok(Self(arr))
    }

    /// Generate a fresh random 256-bit [`VaultKey`] using the platform CSPRNG.
    pub fn try_generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; SYMMETRIC_KEY_LEN];
        if getrandom::fill(&mut bytes).is_err() {
            bytes.zeroize();
            return Err(CryptoError::Rng);
        }
        Ok(Self(bytes))
    }

    /// Generate a fresh random 256-bit [`VaultKey`] using the platform CSPRNG.
    ///
    /// Prefer [`Self::try_generate`] in callers that can propagate [`CryptoError::Rng`].
    ///
    /// # Panics
    /// Panics if the platform CSPRNG fails to supply 32 random bytes.
    #[must_use]
    pub fn generate() -> Self {
        match Self::try_generate() {
            Ok(key) => key,
            Err(_) => panic!("platform CSPRNG failed while generating VaultKey"),
        }
    }

    /// Borrow the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SYMMETRIC_KEY_LEN] {
        &self.0
    }

    /// Derive the domain-separated [`VaultItemKey`] bound to `vault_id`.
    #[must_use]
    pub fn derive_vault_item_key(&self, vault_id: Uuid) -> VaultItemKey {
        derive_vault_item_key(self, vault_id)
    }
}

impl ConstantTimeEq for VaultKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for VaultKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for VaultKey {}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultKey({REDACTED})")
    }
}

impl fmt::Display for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// 256-bit vault-scoped item-key wrapping key derived from `(&VaultKey, vault_id)` via
/// `BLAKE3::derive_key` with [`VAULT_ITEM_KEY_CONTEXT`].
///
/// Automatically zeroized on drop. Both [`fmt::Debug`] and [`fmt::Display`] are redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemKey([u8; SYMMETRIC_KEY_LEN]);

impl VaultItemKey {
    /// Construct a [`VaultItemKey`] from 32 raw key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SYMMETRIC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Construct a [`VaultItemKey`] from a byte slice, rejecting any length other than 32 bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; SYMMETRIC_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: SYMMETRIC_KEY_LEN,
                    actual: slice.len(),
                })?;
        Ok(Self(arr))
    }

    /// Borrow the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SYMMETRIC_KEY_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for VaultItemKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for VaultItemKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for VaultItemKey {}

impl fmt::Debug for VaultItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultItemKey({REDACTED})")
    }
}

impl fmt::Display for VaultItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// 256-bit random per-item symmetric key (or per-attachment derived subkey).
///
/// Automatically zeroized on drop. Both [`fmt::Debug`] and [`fmt::Display`] are redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ItemKey([u8; SYMMETRIC_KEY_LEN]);

impl ItemKey {
    /// Construct an [`ItemKey`] from 32 raw key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; SYMMETRIC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Construct an [`ItemKey`] from a byte slice, rejecting any length other than 32 bytes.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; SYMMETRIC_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: SYMMETRIC_KEY_LEN,
                    actual: slice.len(),
                })?;
        Ok(Self(arr))
    }

    /// Generate a fresh random 256-bit [`ItemKey`] from the OS / WebCrypto CSPRNG.
    pub fn try_generate() -> Result<Self, CryptoError> {
        let mut bytes = [0u8; SYMMETRIC_KEY_LEN];
        if getrandom::fill(&mut bytes).is_err() {
            bytes.zeroize();
            return Err(CryptoError::Rng);
        }
        Ok(Self(bytes))
    }

    /// Generate a fresh random 256-bit [`ItemKey`] from the OS / WebCrypto CSPRNG.
    ///
    /// Prefer [`Self::try_generate`] in callers that can propagate [`CryptoError::Rng`].
    ///
    /// # Panics
    /// Panics if the platform CSPRNG fails to supply 32 random bytes.
    #[must_use]
    pub fn generate() -> Self {
        match Self::try_generate() {
            Ok(key) => key,
            Err(_) => panic!("platform CSPRNG failed while generating ItemKey"),
        }
    }

    /// Borrow the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SYMMETRIC_KEY_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for ItemKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for ItemKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for ItemKey {}

impl fmt::Debug for ItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ItemKey({REDACTED})")
    }
}

impl fmt::Display for ItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Canonical vault item category code bound into item payload AEAD associated data.
///
/// Discriminants `1..=7` are wire-stable and never reused or renumbered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ItemType {
    /// Website or application username/password login credential.
    Login = 1,
    /// Freeform encrypted Markdown or text note.
    SecureNote = 2,
    /// Payment card or bank account details.
    Card = 3,
    /// Personal identity, address, passport, or driver's license record.
    Identity = 4,
    /// Stored SSH key pair.
    SshKey = 5,
    /// API token, database connection string, or environment secret set.
    ApiCredential = 6,
    /// Stored WebAuthn / FIDO2 passkey credential.
    Passkey = 7,
}

impl ItemType {
    /// All canonical [`ItemType`] variants in ascending numeric code order.
    pub const ALL: [Self; 7] = [
        Self::Login,
        Self::SecureNote,
        Self::Card,
        Self::Identity,
        Self::SshKey,
        Self::ApiCredential,
        Self::Passkey,
    ];

    /// Return the stable 1-byte wire discriminant (`1..=7`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a stable 1-byte wire discriminant (`1..=7`).
    #[must_use]
    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Login),
            2 => Some(Self::SecureNote),
            3 => Some(Self::Card),
            4 => Some(Self::Identity),
            5 => Some(Self::SshKey),
            6 => Some(Self::ApiCredential),
            7 => Some(Self::Passkey),
            _ => None,
        }
    }

    /// Return the canonical `snake_case` name of this item type.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SecureNote => "secure_note",
            Self::Card => "card",
            Self::Identity => "identity",
            Self::SshKey => "ssh_key",
            Self::ApiCredential => "api_credential",
            Self::Passkey => "passkey",
        }
    }
}

impl From<ItemType> for u8 {
    fn from(value: ItemType) -> Self {
        value.as_u8()
    }
}

impl TryFrom<u8> for ItemType {
    type Error = CryptoError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        Self::from_u8(code).ok_or(CryptoError::InvalidItemType(code))
    }
}

impl fmt::Display for ItemType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-item [`ItemKey`] wrapped under a vault's [`VaultItemKey`] using `XChaCha20-Poly1305`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedItemKey {
    /// Monotonic key-wrapping version bound into AAD (`u32` big-endian).
    pub key_ver: u32,
    /// Fresh 192-bit CSPRNG nonce.
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    /// `XChaCha20-Poly1305` ciphertext (32-byte wrapped key + 16-byte Poly1305 tag = 48 bytes).
    pub ciphertext: Vec<u8>,
}

/// `XChaCha20-Poly1305` authenticated ciphertext for a sealed item or attachment payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedPayload {
    /// Fresh 192-bit CSPRNG nonce.
    pub nonce: [u8; XCHACHA20_NONCE_LEN],
    /// Ciphertext including trailing 16-byte Poly1305 authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Derive a vault's 256-bit [`VaultItemKey`] from `(vault, vault_id)` using
/// `BLAKE3::derive_key` with [`VAULT_ITEM_KEY_CONTEXT`].
///
/// Input key material is `vault.as_bytes() (32 B) || vault_id.as_bytes() (16 B)`.
#[must_use]
pub fn derive_vault_item_key(vault: &VaultKey, vault_id: Uuid) -> VaultItemKey {
    let mut hasher = blake3::Hasher::new_derive_key(VAULT_ITEM_KEY_CONTEXT);
    hasher.update(vault.as_bytes());
    hasher.update(vault_id.as_bytes());
    let mut hash = hasher.finalize();
    hasher.zeroize();
    let mut derived = *hash.as_bytes();
    hash.zeroize();
    let key = VaultItemKey::from_bytes(derived);
    derived.zeroize();
    key
}

/// Build the 37-byte AAD for wrapping/unwrapping an [`ItemKey`]:
/// `0x01 || vault_id (16 B) || item_id (16 B) || key_ver (u32 BE)`.
#[must_use]
pub fn wrap_item_key_aad(
    vault_id: Uuid,
    item_id: Uuid,
    key_ver: u32,
) -> [u8; WRAP_ITEM_KEY_AAD_LEN] {
    let mut aad = [0u8; WRAP_ITEM_KEY_AAD_LEN];
    aad[0] = AAD_DOMAIN_WRAP_ITEM_KEY;
    aad[1..17].copy_from_slice(vault_id.as_bytes());
    aad[17..33].copy_from_slice(item_id.as_bytes());
    aad[33..37].copy_from_slice(&key_ver.to_be_bytes());
    aad
}

/// Build the 42-byte AAD for sealing/opening an item payload:
/// `0x02 || vault_id (16 B) || item_id (16 B) || item_type (1 B) || rev (u64 BE)`.
#[must_use]
pub fn item_payload_aad(
    vault_id: Uuid,
    item_id: Uuid,
    item_type: ItemType,
    rev: u64,
) -> [u8; ITEM_PAYLOAD_AAD_LEN] {
    let mut aad = [0u8; ITEM_PAYLOAD_AAD_LEN];
    aad[0] = AAD_DOMAIN_ITEM_PAYLOAD;
    aad[1..17].copy_from_slice(vault_id.as_bytes());
    aad[17..33].copy_from_slice(item_id.as_bytes());
    aad[33] = item_type.as_u8();
    aad[34..42].copy_from_slice(&rev.to_be_bytes());
    aad
}

/// Build the 49-byte AAD for sealing/opening an attachment payload:
/// `0x03 || vault_id (16 B) || item_id (16 B) || attachment_id (16 B)`.
#[must_use]
pub fn attachment_payload_aad(
    vault_id: Uuid,
    item_id: Uuid,
    attachment_id: Uuid,
) -> [u8; ATTACHMENT_PAYLOAD_AAD_LEN] {
    let mut aad = [0u8; ATTACHMENT_PAYLOAD_AAD_LEN];
    aad[0] = AAD_DOMAIN_ATTACHMENT_PAYLOAD;
    aad[1..17].copy_from_slice(vault_id.as_bytes());
    aad[17..33].copy_from_slice(item_id.as_bytes());
    aad[33..49].copy_from_slice(attachment_id.as_bytes());
    aad
}

/// Derive a fresh random 24-byte `XChaCha20-Poly1305` nonce from the platform CSPRNG.
fn random_xnonce() -> Result<[u8; XCHACHA20_NONCE_LEN], CryptoError> {
    let mut nonce = [0u8; XCHACHA20_NONCE_LEN];
    if getrandom::fill(&mut nonce).is_err() {
        return Err(CryptoError::Rng);
    }
    Ok(nonce)
}

/// Encrypt `plaintext` under a 256-bit `key_bytes` and `aad` with `XChaCha20-Poly1305` and a
/// fresh 24-byte CSPRNG nonce.
fn xchacha_seal(
    key_bytes: &[u8; SYMMETRIC_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; XCHACHA20_NONCE_LEN], Vec<u8>), CryptoError> {
    let nonce_bytes = random_xnonce()?;
    let mut key_arr: chacha20poly1305::Key = Array(*key_bytes);
    let cipher = XChaCha20Poly1305::new(&key_arr);
    key_arr.as_mut_slice().zeroize();

    let nonce: chacha20poly1305::XNonce = Array(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    Ok((nonce_bytes, ciphertext))
}

/// Authenticate and decrypt `ciphertext` under a 256-bit `key_bytes`, `nonce_bytes`, and `aad`
/// using `XChaCha20-Poly1305`.
fn xchacha_open(
    key_bytes: &[u8; SYMMETRIC_KEY_LEN],
    nonce_bytes: [u8; XCHACHA20_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CryptoError::Aead);
    }
    let mut key_arr: chacha20poly1305::Key = Array(*key_bytes);
    let cipher = XChaCha20Poly1305::new(&key_arr);
    key_arr.as_mut_slice().zeroize();

    let nonce: chacha20poly1305::XNonce = Array(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

/// Wrap a per-item [`ItemKey`] under a pre-derived [`VaultItemKey`].
///
/// Produces bit-for-bit compatible output with [`wrap_item_key`] when `vault_item_key` was
/// derived via [`derive_vault_item_key`] for the same `vault_id`.
pub fn wrap_item_key_with(
    vault_item_key: &VaultItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    key_ver: u32,
    key: &ItemKey,
) -> Result<WrappedItemKey, CryptoError> {
    let aad = wrap_item_key_aad(vault_id, item_id, key_ver);
    let (nonce, ciphertext) = xchacha_seal(vault_item_key.as_bytes(), &aad, key.as_bytes())?;
    Ok(WrappedItemKey {
        key_ver,
        nonce,
        ciphertext,
    })
}

/// Unwrap a [`WrappedItemKey`] using a pre-derived [`VaultItemKey`].
///
/// Fails closed with [`CryptoError::Aead`] if the key, `vault_id`, `item_id`, `key_ver`,
/// nonce, or ciphertext tag does not match.
pub fn unwrap_item_key_with(
    vault_item_key: &VaultItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    w: &WrappedItemKey,
) -> Result<ItemKey, CryptoError> {
    let aad = wrap_item_key_aad(vault_id, item_id, w.key_ver);
    let mut plaintext = xchacha_open(vault_item_key.as_bytes(), w.nonce, &aad, &w.ciphertext)?;
    if plaintext.len() != SYMMETRIC_KEY_LEN {
        let actual = plaintext.len();
        plaintext.zeroize();
        return Err(CryptoError::InvalidKeyLength {
            expected: SYMMETRIC_KEY_LEN,
            actual,
        });
    }
    let mut key = ItemKey([0u8; SYMMETRIC_KEY_LEN]);
    key.0.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(key)
}

/// Wrap a per-item [`ItemKey`] under `vault` for `(vault_id, item_id, key_ver)`.
///
/// Internally derives the vault's [`VaultItemKey`] via [`derive_vault_item_key`] and seals
/// `key` with `XChaCha20-Poly1305` and AAD `0x01 || vault_id || item_id || key_ver (BE)`.
pub fn wrap_item_key(
    vault: &VaultKey,
    vault_id: Uuid,
    item_id: Uuid,
    key_ver: u32,
    key: &ItemKey,
) -> Result<WrappedItemKey, CryptoError> {
    let vault_item_key = derive_vault_item_key(vault, vault_id);
    wrap_item_key_with(&vault_item_key, vault_id, item_id, key_ver, key)
}

/// Unwrap a [`WrappedItemKey`] under `vault` for `(vault_id, item_id)`.
///
/// Fails closed if `vault`, `vault_id`, `item_id`, `w.key_ver`, `w.nonce`, or `w.ciphertext`
/// has been modified or transplanted from another vault, item, or key version.
pub fn unwrap_item_key(
    vault: &VaultKey,
    vault_id: Uuid,
    item_id: Uuid,
    w: &WrappedItemKey,
) -> Result<ItemKey, CryptoError> {
    let vault_item_key = derive_vault_item_key(vault, vault_id);
    unwrap_item_key_with(&vault_item_key, vault_id, item_id, w)
}

/// Seal an item's secret payload bytes under `key` with AAD
/// `0x02 || vault_id || item_id || item_type || rev (BE)`.
///
/// Derives a dedicated payload AEAD subkey via `BLAKE3::derive_key` with
/// [`ITEM_PAYLOAD_KEY_CONTEXT`] so item payload encryption is domain-separated from
/// attachment key derivation.
pub fn seal_item(
    key: &ItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    item_type: ItemType,
    rev: u64,
    plaintext: &[u8],
) -> Result<SealedPayload, CryptoError> {
    let payload_key = Zeroizing::new(blake3::derive_key(ITEM_PAYLOAD_KEY_CONTEXT, key.as_bytes()));
    let aad = item_payload_aad(vault_id, item_id, item_type, rev);
    let (nonce, ciphertext) = xchacha_seal(&payload_key, &aad, plaintext)?;
    Ok(SealedPayload { nonce, ciphertext })
}

/// Authenticate and open a [`SealedPayload`] under `key` for
/// `(vault_id, item_id, item_type, rev)`.
///
/// Returns the decrypted plaintext moved directly into a zeroize-on-drop [`SecretBytes`]
/// container. Fails closed on any cross-vault, cross-item, cross-type, or cross-revision
/// transplant, or any ciphertext/nonce tampering.
pub fn open_item(
    key: &ItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    item_type: ItemType,
    rev: u64,
    sealed: &SealedPayload,
) -> Result<SecretBytes, CryptoError> {
    let payload_key = Zeroizing::new(blake3::derive_key(ITEM_PAYLOAD_KEY_CONTEXT, key.as_bytes()));
    let aad = item_payload_aad(vault_id, item_id, item_type, rev);
    let plaintext = xchacha_open(&payload_key, sealed.nonce, &aad, &sealed.ciphertext)?;
    Ok(secret_bytes(plaintext))
}

/// Derive a deterministic 256-bit per-attachment [`ItemKey`] from `(item, attachment_id)`
/// using `BLAKE3::derive_key` with [`ATTACHMENT_KEY_CONTEXT`]
/// (`"Arxiph 2026 attachment key v1"`).
///
/// Input key material is `item.as_bytes() (32 B) || attachment_id.as_bytes() (16 B)`.
#[must_use]
pub fn attachment_key(item: &ItemKey, attachment_id: Uuid) -> ItemKey {
    let mut hasher = blake3::Hasher::new_derive_key(ATTACHMENT_KEY_CONTEXT);
    hasher.update(item.as_bytes());
    hasher.update(attachment_id.as_bytes());
    let mut hash = hasher.finalize();
    hasher.zeroize();
    let mut derived = *hash.as_bytes();
    hash.zeroize();
    let key = ItemKey::from_bytes(derived);
    derived.zeroize();
    key
}

/// Seal an attachment's plaintext bytes directly under an independent per-attachment
/// 256-bit `file_key` with AAD `0x03 || vault_id || item_id || attachment_id`.
///
/// Derives a dedicated attachment payload AEAD subkey via `BLAKE3::derive_key` with
/// [`ATTACHMENT_PAYLOAD_KEY_CONTEXT`].
pub fn seal_attachment_with_key(
    file_key: &ItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    attachment_id: Uuid,
    plaintext: &[u8],
) -> Result<SealedPayload, CryptoError> {
    let subkey = Zeroizing::new(blake3::derive_key(
        ATTACHMENT_PAYLOAD_KEY_CONTEXT,
        file_key.as_bytes(),
    ));
    let aad = attachment_payload_aad(vault_id, item_id, attachment_id);
    let (nonce, ciphertext) = xchacha_seal(&subkey, &aad, plaintext)?;
    Ok(SealedPayload { nonce, ciphertext })
}

/// Authenticate and open a sealed attachment payload directly under its independent
/// per-attachment 256-bit `file_key` for `(vault_id, item_id, attachment_id)`.
pub fn open_attachment_with_key(
    file_key: &ItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    attachment_id: Uuid,
    sealed: &SealedPayload,
) -> Result<SecretBytes, CryptoError> {
    let subkey = Zeroizing::new(blake3::derive_key(
        ATTACHMENT_PAYLOAD_KEY_CONTEXT,
        file_key.as_bytes(),
    ));
    let aad = attachment_payload_aad(vault_id, item_id, attachment_id);
    let plaintext = xchacha_open(&subkey, sealed.nonce, &aad, &sealed.ciphertext)?;
    Ok(secret_bytes(plaintext))
}

/// Seal an attachment's plaintext bytes under the derived per-attachment key from
/// [`attachment_key`] with AAD `0x03 || vault_id || item_id || attachment_id`.
pub fn seal_attachment(
    item: &ItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    attachment_id: Uuid,
    plaintext: &[u8],
) -> Result<SealedPayload, CryptoError> {
    let derived = attachment_key(item, attachment_id);
    seal_attachment_with_key(&derived, vault_id, item_id, attachment_id, plaintext)
}

/// Authenticate and open a sealed attachment payload under the derived per-attachment key
/// for `(vault_id, item_id, attachment_id)`.
pub fn open_attachment(
    item: &ItemKey,
    vault_id: Uuid,
    item_id: Uuid,
    attachment_id: Uuid,
    sealed: &SealedPayload,
) -> Result<SecretBytes, CryptoError> {
    let derived = attachment_key(item, attachment_id);
    open_attachment_with_key(&derived, vault_id, item_id, attachment_id, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::ExposeSecret;

    fn uuid_from(tag: u8) -> Uuid {
        Uuid::from_bytes([tag; 16])
    }

    #[test]
    fn item_type_stable_codes_and_serde() {
        let expected = [
            (ItemType::Login, 1u8, "\"login\""),
            (ItemType::SecureNote, 2u8, "\"secure_note\""),
            (ItemType::Card, 3u8, "\"card\""),
            (ItemType::Identity, 4u8, "\"identity\""),
            (ItemType::SshKey, 5u8, "\"ssh_key\""),
            (ItemType::ApiCredential, 6u8, "\"api_credential\""),
            (ItemType::Passkey, 7u8, "\"passkey\""),
        ];

        assert_eq!(ItemType::ALL.len(), expected.len());
        for (variant, code, json) in expected {
            assert_eq!(variant.as_u8(), code);
            assert_eq!(u8::from(variant), code);
            assert_eq!(ItemType::from_u8(code), Some(variant));
            assert_eq!(ItemType::try_from(code), Ok(variant));
            assert_eq!(serde_json::to_string(&variant).unwrap(), json);
            assert_eq!(serde_json::from_str::<ItemType>(json).unwrap(), variant);
        }

        assert_eq!(ItemType::from_u8(0), None);
        assert_eq!(ItemType::from_u8(8), None);
        assert_eq!(ItemType::try_from(0), Err(CryptoError::InvalidItemType(0)));
        assert_eq!(
            ItemType::try_from(255),
            Err(CryptoError::InvalidItemType(255))
        );
    }

    #[test]
    fn aad_layouts_match_frozen_big_endian_spec() {
        let vault_id = Uuid::from_bytes([
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ]);
        let item_id = Uuid::from_bytes([
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
            0x1f, 0x20,
        ]);

        let wrap_aad = wrap_item_key_aad(vault_id, item_id, 0x0102_0304);
        assert_eq!(wrap_aad.len(), 37);
        assert_eq!(wrap_aad[0], 0x01);
        assert_eq!(&wrap_aad[1..17], vault_id.as_bytes());
        assert_eq!(&wrap_aad[17..33], item_id.as_bytes());
        assert_eq!(&wrap_aad[33..37], &[0x01, 0x02, 0x03, 0x04]);

        let payload_aad =
            item_payload_aad(vault_id, item_id, ItemType::Passkey, 0x0102_0304_0506_0708);
        assert_eq!(payload_aad.len(), 42);
        assert_eq!(payload_aad[0], 0x02);
        assert_eq!(&payload_aad[1..17], vault_id.as_bytes());
        assert_eq!(&payload_aad[17..33], item_id.as_bytes());
        assert_eq!(payload_aad[33], 7);
        assert_eq!(
            &payload_aad[34..42],
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
    }

    #[test]
    fn wrap_and_unwrap_item_key_roundtrip_and_transplants_fail_closed() {
        let vault_a = VaultKey::from_bytes([0x11u8; 32]);
        let vault_b = VaultKey::from_bytes([0x22u8; 32]);
        let vault_id_a = uuid_from(0x01);
        let vault_id_b = uuid_from(0x02);
        let item_id_a = uuid_from(0x03);
        let item_id_b = uuid_from(0x04);
        let item_key = ItemKey::generate();

        let wrapped = wrap_item_key(&vault_a, vault_id_a, item_id_a, 1, &item_key).unwrap();
        assert_eq!(wrapped.key_ver, 1);
        assert_eq!(wrapped.ciphertext.len(), SYMMETRIC_KEY_LEN + AEAD_TAG_LEN);

        // Unwrap matches both via VaultKey and via pre-derived VaultItemKey.
        let unwrapped = unwrap_item_key(&vault_a, vault_id_a, item_id_a, &wrapped).unwrap();
        assert_eq!(unwrapped, item_key);
        let vik = vault_a.derive_vault_item_key(vault_id_a);
        let unwrapped_vik = unwrap_item_key_with(&vik, vault_id_a, item_id_a, &wrapped).unwrap();
        assert_eq!(unwrapped_vik, item_key);

        // Serde round-trip preserves wrapped key.
        let json = serde_json::to_string(&wrapped).unwrap();
        let decoded: WrappedItemKey = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, wrapped);

        // Cross-vault key failure.
        assert_eq!(
            unwrap_item_key(&vault_b, vault_id_a, item_id_a, &wrapped),
            Err(CryptoError::Aead)
        );
        // Cross-vault_id transplant failure.
        assert_eq!(
            unwrap_item_key(&vault_a, vault_id_b, item_id_a, &wrapped),
            Err(CryptoError::Aead)
        );
        // Cross-item transplant failure.
        assert_eq!(
            unwrap_item_key(&vault_a, vault_id_a, item_id_b, &wrapped),
            Err(CryptoError::Aead)
        );
        // Cross-key_ver transplant failure.
        let mut wrong_ver = wrapped.clone();
        wrong_ver.key_ver = 2;
        assert_eq!(
            unwrap_item_key(&vault_a, vault_id_a, item_id_a, &wrong_ver),
            Err(CryptoError::Aead)
        );
        // Tampered ciphertext failure.
        let mut bad_ct = wrapped.clone();
        bad_ct.ciphertext[0] ^= 0x01;
        assert_eq!(
            unwrap_item_key(&vault_a, vault_id_a, item_id_a, &bad_ct),
            Err(CryptoError::Aead)
        );
        // Tampered nonce failure.
        let mut bad_nonce = wrapped.clone();
        bad_nonce.nonce[0] ^= 0x80;
        assert_eq!(
            unwrap_item_key(&vault_a, vault_id_a, item_id_a, &bad_nonce),
            Err(CryptoError::Aead)
        );
        // Truncated ciphertext failure.
        let mut short_ct = wrapped;
        short_ct.ciphertext.truncate(8);
        assert_eq!(
            unwrap_item_key(&vault_a, vault_id_a, item_id_a, &short_ct),
            Err(CryptoError::Aead)
        );
    }

    #[test]
    fn seal_and_open_item_roundtrip_and_transplants_fail_closed() {
        let key_a = ItemKey::generate();
        let key_b = ItemKey::generate();
        let vault_a = uuid_from(0x10);
        let vault_b = uuid_from(0x11);
        let item_a = uuid_from(0x20);
        let item_b = uuid_from(0x21);
        let plaintext = b"{\"password\":\"hunter2-not-really\"}";

        let sealed = seal_item(&key_a, vault_a, item_a, ItemType::Login, 42, plaintext).unwrap();
        assert_eq!(sealed.ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);

        let opened = open_item(&key_a, vault_a, item_a, ItemType::Login, 42, &sealed).unwrap();
        assert_eq!(opened.expose_secret(), plaintext);

        // Serde round-trip preserves sealed payload.
        let json = serde_json::to_string(&sealed).unwrap();
        let decoded: SealedPayload = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, sealed);

        // Wrong key.
        assert_eq!(
            open_item(&key_b, vault_a, item_a, ItemType::Login, 42, &sealed).unwrap_err(),
            CryptoError::Aead
        );
        // Cross-vault transplant.
        assert_eq!(
            open_item(&key_a, vault_b, item_a, ItemType::Login, 42, &sealed).unwrap_err(),
            CryptoError::Aead
        );
        // Cross-item transplant.
        assert_eq!(
            open_item(&key_a, vault_a, item_b, ItemType::Login, 42, &sealed).unwrap_err(),
            CryptoError::Aead
        );
        // Cross-type transplant.
        for other_type in ItemType::ALL {
            if other_type != ItemType::Login {
                assert_eq!(
                    open_item(&key_a, vault_a, item_a, other_type, 42, &sealed).unwrap_err(),
                    CryptoError::Aead
                );
            }
        }
        // Cross-revision transplant.
        assert_eq!(
            open_item(&key_a, vault_a, item_a, ItemType::Login, 41, &sealed).unwrap_err(),
            CryptoError::Aead
        );
        assert_eq!(
            open_item(&key_a, vault_a, item_a, ItemType::Login, 43, &sealed).unwrap_err(),
            CryptoError::Aead
        );
        // Tampered tag/ciphertext.
        let mut tampered = sealed.clone();
        let last = tampered.ciphertext.len() - 1;
        tampered.ciphertext[last] ^= 0x01;
        assert_eq!(
            open_item(&key_a, vault_a, item_a, ItemType::Login, 42, &tampered).unwrap_err(),
            CryptoError::Aead
        );
    }

    #[test]
    fn attachment_key_derivation_and_sealing_isolate_attachments() {
        let item_key = ItemKey::from_bytes([0x5au8; 32]);
        let vault_id = uuid_from(0x30);
        let item_id = uuid_from(0x31);
        let att_a = uuid_from(0x32);
        let att_b = uuid_from(0x33);

        // Deterministic and exact BLAKE3 derive_key check.
        let k_a1 = attachment_key(&item_key, att_a);
        let k_a2 = attachment_key(&item_key, att_a);
        let k_b = attachment_key(&item_key, att_b);
        assert_eq!(k_a1, k_a2);
        assert_ne!(k_a1, k_b);
        assert_ne!(k_a1, item_key);

        let mut expected_ikm = [0u8; 48];
        expected_ikm[..32].copy_from_slice(item_key.as_bytes());
        expected_ikm[32..].copy_from_slice(att_a.as_bytes());
        let expected_raw = blake3::derive_key("Arxiph 2026 attachment key v1", &expected_ikm);
        assert_eq!(k_a1.as_bytes(), &expected_raw);

        // Verify all four canonical Arxiph 2026 KDF contexts are active and distinct.
        assert_eq!(VAULT_ITEM_KEY_CONTEXT, "Arxiph 2026 vault item key v1");
        assert_eq!(ITEM_PAYLOAD_KEY_CONTEXT, "Arxiph 2026 item payload key v1");
        assert_eq!(ATTACHMENT_KEY_CONTEXT, "Arxiph 2026 attachment key v1");
        assert_eq!(
            ATTACHMENT_PAYLOAD_KEY_CONTEXT,
            "Arxiph 2026 attachment payload key v1"
        );
        let vk = VaultKey::from_bytes([0x11u8; 32]);
        let mut vk_ikm = [0u8; 48];
        vk_ikm[..32].copy_from_slice(vk.as_bytes());
        vk_ikm[32..].copy_from_slice(vault_id.as_bytes());
        assert_eq!(
            derive_vault_item_key(&vk, vault_id).as_bytes(),
            &blake3::derive_key("Arxiph 2026 vault item key v1", &vk_ikm)
        );

        // Attachment AEAD round-trip and cross-attachment transplant rejection.
        let sealed = seal_attachment(&item_key, vault_id, item_id, att_a, b"ssh-cert").unwrap();
        let opened = open_attachment(&item_key, vault_id, item_id, att_a, &sealed).unwrap();
        assert_eq!(opened.expose_secret(), b"ssh-cert");

        assert_eq!(
            open_attachment(&item_key, vault_id, item_id, att_b, &sealed).unwrap_err(),
            CryptoError::Aead
        );
        assert_eq!(
            open_attachment(&item_key, vault_id, uuid_from(0x99), att_a, &sealed).unwrap_err(),
            CryptoError::Aead
        );
    }

    #[test]
    fn key_types_redact_debug_and_display() {
        let raw = [0xab_u8; 32];
        let hex_lower = "ab".repeat(32);
        let hex_upper = "AB".repeat(32);

        let vk = VaultKey::from_bytes(raw);
        let vik = VaultItemKey::from_bytes(raw);
        let ik = ItemKey::from_bytes(raw);

        for formatted in [
            format!("{vk:?}"),
            format!("{vk}"),
            format!("{vik:?}"),
            format!("{vik}"),
            format!("{ik:?}"),
            format!("{ik}"),
        ] {
            assert!(formatted.contains(REDACTED));
            assert!(!formatted.contains(&hex_lower));
            assert!(!formatted.contains(&hex_upper));
            assert!(!formatted.contains("171")); // 0xab in decimal
        }
    }

    #[test]
    fn try_from_slice_rejects_wrong_lengths() {
        assert_eq!(
            VaultKey::try_from_slice(&[0u8; 31]),
            Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 31
            })
        );
        assert_eq!(
            VaultItemKey::try_from_slice(&[0u8; 33]),
            Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 33
            })
        );
        assert_eq!(
            ItemKey::try_from_slice(&[]),
            Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: 0
            })
        );
    }
}
