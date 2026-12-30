// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Post-quantum hybrid cryptography helpers for CiphArx local IPC.
//!
//! Uses X-Wing (`X25519 + ML-KEM-768`, rejecting non-contributory X25519 points via
//! [`x_wing::DecapsulationKeyRejectNonContrib`]), BLAKE3 for domain-separated KDFs and
//! keyed MACs, and `secrecy`/`zeroize` for all secret material.

use core::convert::Infallible;
use core::fmt;
use std::collections::HashMap;

use cipharx_crypto::secret::{ExposeSecret, SecretBox};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use x_wing::kem::common::rand_core::{TryCryptoRng, TryRng, utils as rand_utils};
use x_wing::{
    CIPHERTEXT_SIZE, Ciphertext, DECAPSULATION_KEY_SIZE, DecapsulationKeyRejectNonContrib,
    Decapsulator, ENCAPSULATION_KEY_SIZE, Encapsulate, EncapsulationKey, KeyExport, TryDecapsulate,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::IpcError;
use crate::{KEM_ALG_XWING_V1, PROTOCOL_VERSION};

const EPHEMERAL_RNG_CONTEXT: &str = "Cipharx 2026 IPC ephemeral rng v1";
const SERVER_FINGERPRINT_CONTEXT: &str = "Cipharx 2026 IPC server ek fingerprint v1";
const CLIENT_HELLO_MAC_DOMAIN: &[u8] = b"Cipharx 2026 IPC client_hello v1";

/// Infallible CSPRNG stream backed by a BLAKE3 XOF seeded from OS / WASM entropy (`getrandom`).
pub(crate) struct EphemeralRng(blake3::OutputReader);

impl EphemeralRng {
    pub(crate) fn from_os_entropy() -> Result<Self, IpcError> {
        let mut seed = [0u8; 32];
        if let Err(err) = getrandom::fill(&mut seed) {
            seed.zeroize();
            return Err(IpcError::Rng(err.to_string()));
        }
        let mut hasher = blake3::Hasher::new_derive_key(EPHEMERAL_RNG_CONTEXT);
        hasher.update(&seed);
        seed.zeroize();
        Ok(Self(hasher.finalize_xof()))
    }
}

impl TryRng for EphemeralRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rand_utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rand_utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for EphemeralRng {}

/// Generate `N` cryptographically secure random bytes via `getrandom`.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], IpcError> {
    let mut out = [0u8; N];
    if let Err(err) = getrandom::fill(&mut out) {
        out.zeroize();
        return Err(IpcError::Rng(err.to_string()));
    }
    Ok(out)
}

/// Generate a fresh random UUID v4-formatted identifier without touching the system clock.
///
/// Works on both native platforms and `wasm32`.
pub fn generate_client_id() -> Result<Uuid, IpcError> {
    let mut bytes = random_bytes::<16>()?;
    // RFC 9562 version 4 & variant 1 bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(bytes))
}

/// Public X-Wing encapsulation key (1,216 bytes) tagged with its algorithm ID.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey {
    alg_id: u8,
    inner: EncapsulationKey,
}

impl XWingPublicKey {
    /// Parse an X-Wing encapsulation key from `(alg_id, bytes)`.
    pub fn from_bytes(alg_id: u8, bytes: &[u8]) -> Result<Self, IpcError> {
        if alg_id != KEM_ALG_XWING_V1 {
            return Err(IpcError::UnsupportedAlgorithm(alg_id));
        }
        if bytes.len() != ENCAPSULATION_KEY_SIZE {
            return Err(IpcError::InvalidCryptoMaterial(
                "X-Wing encapsulation key must be 1216 bytes",
            ));
        }
        let inner = EncapsulationKey::try_from(bytes).map_err(|_| {
            IpcError::InvalidCryptoMaterial("invalid X-Wing encapsulation key encoding")
        })?;
        Ok(Self { alg_id, inner })
    }

    /// Algorithm identifier byte ([`KEM_ALG_XWING_V1`]).
    #[must_use]
    pub const fn alg_id(&self) -> u8 {
        self.alg_id
    }

    /// Serialize the 1,216-byte encapsulation key.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().as_slice().to_vec()
    }

    /// Compute the 32-byte domain-separated BLAKE3 fingerprint of `alg_id || ek`.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        server_ek_fingerprint(self.alg_id, self.inner.to_bytes().as_slice())
    }

    /// Encapsulate a fresh 32-byte post-quantum hybrid shared secret to this public key.
    pub(crate) fn encapsulate(&self) -> Result<(Vec<u8>, SecretBox<[u8; 32]>), IpcError> {
        let mut rng = EphemeralRng::from_os_entropy()?;
        let (ct, mut ss) = self.inner.encapsulate_with_rng(&mut rng);
        let ct_bytes = ct.as_slice().to_vec();
        let secret = SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.copy_from_slice(ss.as_slice());
        });
        ss.as_mut_slice().zeroize();
        Ok((ct_bytes, secret))
    }
}

impl fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fp = self.fingerprint();
        write!(
            f,
            "XWingPublicKey(alg=0x{:02x}, fp={:02x}{:02x}{:02x}{:02x}..)",
            self.alg_id, fp[0], fp[1], fp[2], fp[3]
        )
    }
}

/// Secret X-Wing decapsulation key pair (rejecting non-contributory X25519 points).
///
/// The underlying 32-byte seed inside [`DecapsulationKeyRejectNonContrib`] is zeroized on drop.
pub struct XWingKeypair {
    alg_id: u8,
    dk: DecapsulationKeyRejectNonContrib,
    pk: XWingPublicKey,
}

impl XWingKeypair {
    /// Generate a fresh X-Wing keypair from OS / WASM entropy.
    pub fn generate() -> Result<Self, IpcError> {
        let mut seed = random_bytes::<DECAPSULATION_KEY_SIZE>()?;
        let kp = Self::from_seed(seed);
        seed.zeroize();
        Ok(kp)
    }

    /// Deterministically derive an X-Wing keypair from a 32-byte seed.
    ///
    /// Production callers should prefer [`Self::generate`] unless restoring a persisted
    /// server identity from secure OS storage.
    #[must_use]
    pub fn from_seed(mut seed: [u8; DECAPSULATION_KEY_SIZE]) -> Self {
        let dk = DecapsulationKeyRejectNonContrib::from(seed);
        seed.zeroize();
        let pk = XWingPublicKey {
            alg_id: KEM_ALG_XWING_V1,
            inner: dk.encapsulation_key().clone(),
        };
        Self {
            alg_id: KEM_ALG_XWING_V1,
            dk,
            pk,
        }
    }

    /// Algorithm identifier byte ([`KEM_ALG_XWING_V1`]).
    #[must_use]
    pub const fn alg_id(&self) -> u8 {
        self.alg_id
    }

    /// Borrow the corresponding public encapsulation key.
    #[must_use]
    pub const fn public_key(&self) -> &XWingPublicKey {
        &self.pk
    }

    /// Export the 32-byte decapsulation seed inside a zeroizing [`SecretBox`].
    #[must_use]
    pub fn export_seed(&self) -> SecretBox<[u8; DECAPSULATION_KEY_SIZE]> {
        let mut raw = self.dk.to_bytes();
        let secret = SecretBox::init_with_mut(|dst: &mut [u8; DECAPSULATION_KEY_SIZE]| {
            dst.copy_from_slice(raw.as_slice());
        });
        raw.as_mut_slice().zeroize();
        secret
    }

    /// Decapsulate an X-Wing ciphertext, rejecting non-contributory X25519 points.
    pub(crate) fn decapsulate(&self, ct_bytes: &[u8]) -> Result<SecretBox<[u8; 32]>, IpcError> {
        if ct_bytes.len() != CIPHERTEXT_SIZE {
            return Err(IpcError::InvalidCryptoMaterial(
                "X-Wing ciphertext must be 1120 bytes",
            ));
        }
        let mut ct = Ciphertext::default();
        ct.as_mut_slice().copy_from_slice(ct_bytes);
        let mut ss = self
            .dk
            .try_decapsulate(&ct)
            .map_err(|_| IpcError::HandshakeFailed)?;
        let secret = SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.copy_from_slice(ss.as_slice());
        });
        ss.as_mut_slice().zeroize();
        Ok(secret)
    }
}

impl fmt::Debug for XWingKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "XWingKeypair({:?}, {})",
            self.pk,
            cipharx_crypto::secret::REDACTED
        )
    }
}

/// Long-term 256-bit per-client pairing secret pinned in the vault after user confirmation.
///
/// Redacted in `Debug`/`Display` and automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PairingKey(SecretBox<[u8; 32]>);

impl PairingKey {
    /// Wrap 32 raw secret bytes into a [`PairingKey`], zeroizing the stack copy.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let secret = SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.copy_from_slice(&bytes);
        });
        bytes.zeroize();
        Self(secret)
    }

    /// Generate a random 256-bit pairing key (useful for tests or out-of-band provisioning).
    pub fn generate() -> Result<Self, IpcError> {
        let bytes = random_bytes::<32>()?;
        Ok(Self::from_bytes(bytes))
    }

    /// Borrow the raw 32-byte key material explicitly.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

impl Clone for PairingKey {
    fn clone(&self) -> Self {
        let secret = SecretBox::init_with_mut(|dst: &mut [u8; 32]| {
            dst.copy_from_slice(self.0.expose_secret());
        });
        Self(secret)
    }
}

impl fmt::Debug for PairingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PairingKey({})", cipharx_crypto::secret::REDACTED)
    }
}

/// One-time human-readable 6-digit Short Authentication String (`NNN-NNN`) displayed during
/// pairing so the user can verify both endpoints agree on the X-Wing key exchange.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PairingCode(u32);

impl PairingCode {
    /// Derive a 6-digit (`000_000..=999_999`) SAS pairing code from a 32-byte BLAKE3 digest.
    #[must_use]
    pub(crate) fn from_digest(digest: &[u8; 32]) -> Self {
        let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        Self(raw % 1_000_000)
    }

    /// Numeric value in `0..=999_999`.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Format as `"NNN-NNN"` (e.g. `"482-917"`).
    #[must_use]
    pub fn formatted(self) -> String {
        format!("{:03}-{:03}", self.0 / 1000, self.0 % 1000)
    }
}

impl fmt::Display for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:03}-{:03}", self.0 / 1000, self.0 % 1000)
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PairingCode({:03}-{:03})", self.0 / 1000, self.0 % 1000)
    }
}

/// Credentials held by a paired client (CLI, browser extension, SSH agent bridge, passkey plugin).
#[derive(Clone)]
pub struct ClientCredentials {
    pub client_id: Uuid,
    pub label: String,
    pub pairing_key: PairingKey,
    pub server_ek_fingerprint: [u8; 32],
}

impl fmt::Debug for ClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentials")
            .field("client_id", &self.client_id)
            .field("label", &self.label)
            .field("pairing_key", &cipharx_crypto::secret::REDACTED)
            .finish()
    }
}

/// Server-side record pinned in the CiphArx vault for one approved client.
#[derive(Clone)]
pub struct PairedClientRecord {
    pub client_id: Uuid,
    pub label: String,
    pub pairing_key: PairingKey,
    pub server_ek_fingerprint: [u8; 32],
    pub paired_at_unix_secs: u64,
}

impl fmt::Debug for PairedClientRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedClientRecord")
            .field("client_id", &self.client_id)
            .field("label", &self.label)
            .field("pairing_key", &cipharx_crypto::secret::REDACTED)
            .field("paired_at_unix_secs", &self.paired_at_unix_secs)
            .finish()
    }
}

/// Read-only lookup trait for pinned paired clients (implemented by the vault store in wave 2).
pub trait PairedClientStore {
    /// Look up the pinned pairing record for `client_id`, or `None` if unpaired/revoked.
    fn get_paired_client(&self, client_id: Uuid) -> Option<PairedClientRecord>;
}

/// In-memory [`PairedClientStore`] suitable for tests and ephemeral desktop state.
#[derive(Debug, Default, Clone)]
pub struct InMemoryPairedClientStore {
    clients: HashMap<Uuid, PairedClientRecord>,
}

impl InMemoryPairedClientStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a pinned client record.
    pub fn insert(&mut self, record: PairedClientRecord) {
        self.clients.insert(record.client_id, record);
    }

    /// Revoke a paired client by ID, returning `true` if it existed.
    pub fn revoke(&mut self, client_id: Uuid) -> bool {
        self.clients.remove(&client_id).is_some()
    }

    /// Return all paired client records in deterministic order (`label`, then `client_id`).
    #[must_use]
    pub fn list_clients(&self) -> Vec<PairedClientRecord> {
        let mut records: Vec<PairedClientRecord> = self.clients.values().cloned().collect();
        records.sort_by(|a, b| {
            a.label
                .cmp(&b.label)
                .then_with(|| a.client_id.cmp(&b.client_id))
        });
        records
    }

    /// Number of currently paired clients.
    #[must_use]
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// Whether no clients are currently paired.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }
}

impl PairedClientStore for InMemoryPairedClientStore {
    fn get_paired_client(&self, client_id: Uuid) -> Option<PairedClientRecord> {
        self.clients.get(&client_id).cloned()
    }
}

/// Compute the 32-byte domain-separated fingerprint of `(alg_id, server_ek)`.
#[must_use]
pub fn server_ek_fingerprint(alg_id: u8, server_ek: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(SERVER_FINGERPRINT_CONTEXT);
    hasher.update(&[alg_id]);
    hasher.update(server_ek);
    *hasher.finalize().as_bytes()
}

/// Constant-time comparison of two 32-byte MAC tags or digests.
#[must_use]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Compute the pre-handshake `ClientHello` authenticator MAC under `pairing_key`.
#[must_use]
pub(crate) fn compute_client_hello_mac(
    pairing_key: &PairingKey,
    alg_id: u8,
    client_id: Uuid,
    client_nonce: &[u8; 32],
    client_eph_ek: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(pairing_key.expose_bytes());
    hasher.update(CLIENT_HELLO_MAC_DOMAIN);
    hasher.update(&PROTOCOL_VERSION.to_be_bytes());
    hasher.update(&[alg_id]);
    hasher.update(client_id.as_bytes());
    hasher.update(client_nonce);
    hasher.update(client_eph_ek);
    *hasher.finalize().as_bytes()
}

/// Update a BLAKE3 hasher with a length-prefixed slice (`u32` big-endian length || bytes)
/// to prevent transcript concatenation ambiguity.
pub(crate) fn update_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(data);
}
