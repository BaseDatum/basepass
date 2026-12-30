// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Encrypted, OS-keystore-protected persistence for the desktop IPC server identity
//! (`XWingKeypair`) and paired local clients (`PairedClientRecord`) (`S1`).
//!
//! Stored separately from `CipharxVault` so paired local clients (`cx`, browser native host,
//! MCP server, SSH agent) survive desktop restarts **and** remain authenticated while the
//! vault is locked (allowing `cx status` and `cx unlock` before unlock).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use cipharx_crypto::secret::ExposeSecret;
use cipharx_ipc::{
    InMemoryPairedClientStore, KEM_ALG_XWING_V1, PairedClientRecord, PairedClientStore, PairingKey,
    XWingKeypair,
};
use encrypted_sqlite::Keystore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ipc::IpcTransportError;
use crate::ipc::credentials::{
    default_client_credentials_path, read_file_bounded_zeroizing, verify_existing_secure_file,
    write_secure_file_atomic,
};

/// Default encrypted desktop IPC state filename under `<config_dir>/cipharx/`.
pub const DEFAULT_IPC_SERVER_STORE_FILENAME: &str = "desktop-ipc-store.enc";

/// OS keystore service name for the desktop IPC server wrapping key.
pub const DESKTOP_IPC_STORE_KEYSTORE_SERVICE: &str = "com.basedatum.cipharx.ipc";

/// OS keystore device-bound slot name (`Keystore::get_or_create_device_bound_secret`, M12).
pub const DESKTOP_IPC_STORE_KEYSTORE_SLOT: &str = "desktop-ipc-server-wrap-key-v1";

/// AEAD associated data domain binding `desktop-ipc-store.enc` ciphertext.
pub const DESKTOP_IPC_STORE_AAD: &[u8] = b"Cipharx 2026 desktop-ipc-store v1";

/// Ciphertext wire format version (`version (u16 BE = 1)`).
const SERVER_STORE_CIPHERTEXT_VERSION: u16 = 1;

/// Inner JSON schema version.
const SERVER_STORE_JSON_VERSION: u16 = 1;

/// XChaCha20-Poly1305 nonce length in bytes.
const NONCE_LEN: usize = 24;

/// Poly1305 authentication tag length in bytes.
const TAG_LEN: usize = 16;

/// Header length: `version (2 B) || nonce (24 B)`.
const HEADER_LEN: usize = 2 + NONCE_LEN;

/// Minimum valid ciphertext size (`version || nonce || tag`).
const MIN_CIPHERTEXT_LEN: usize = HEADER_LEN + TAG_LEN;

/// Maximum encrypted store file size read into memory (4 MiB).
const MAX_SERVER_STORE_BYTES: u64 = 4 * 1024 * 1024;

/// Fallback local wrap-key filename used only on headless Linux when Secret Service is
/// unavailable.
#[cfg(target_os = "linux")]
const HEADLESS_LINUX_WRAP_KEY_FILENAME: &str = "desktop-ipc-wrap.key";

/// Non-secret summary of a paired local IPC client (for Settings UI and audit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedClientSummary {
    pub client_id: Uuid,
    pub label: String,
    pub paired_at_unix_secs: u64,
}

/// Encrypted, OS-keystore-protected store holding the desktop IPC server's persistent
/// X-Wing identity keypair (32-byte seed) and all paired local client records (`S1`).
///
/// Ciphertext layout on disk (`0o600` atomic write inside `0o700` dir):
/// `version (u16 BE = 1) || nonce (24 B) || XChaCha20-Poly1305(json_state, AAD = DESKTOP_IPC_STORE_AAD)`
/// sealed under a 256-bit key obtained from `Keystore::get_or_create_device_bound_secret`.
/// On headless Linux without Secret Service, degrades cleanly with a `0o600` local wrap-key
/// file (`desktop-ipc-wrap.key`) in the `0o700` config dir so CI/headless desktops never crash.
pub struct PersistentIpcServerStore {
    path: PathBuf,
    wrap_key: Zeroizing<[u8; 32]>,
    server_seed: Zeroizing<[u8; 32]>,
    clients: BTreeMap<Uuid, PairedClientRecord>,
}

impl fmt::Debug for PersistentIpcServerStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fp = self.server_identity().public_key().fingerprint();
        f.debug_struct("PersistentIpcServerStore")
            .field("path", &self.path)
            .field("wrap_key", &"<REDACTED>")
            .field("server_seed", &"<REDACTED>")
            .field(
                "server_ek_fingerprint",
                &format!("{:02x}{:02x}{:02x}{:02x}..", fp[0], fp[1], fp[2], fp[3]),
            )
            .field("client_count", &self.clients.len())
            .finish()
    }
}

impl PersistentIpcServerStore {
    /// Load or initialize the store at the default OS config path backed by `OsKeystore`
    /// (with clean headless Linux fallback).
    pub fn load_or_create_default() -> Result<Self, IpcTransportError> {
        let path = default_client_credentials_path(DEFAULT_IPC_SERVER_STORE_FILENAME)?;

        #[cfg(not(target_arch = "wasm32"))]
        {
            let keystore = encrypted_sqlite::OsKeystore::new(DESKTOP_IPC_STORE_KEYSTORE_SERVICE);
            match keystore.get_or_create_device_bound_secret(DESKTOP_IPC_STORE_KEYSTORE_SLOT) {
                Ok(local_key) => {
                    let wrap_key = Zeroizing::new(*local_key.as_bytes());
                    Self::load_or_create_with_wrap_key(path, wrap_key)
                }
                Err(err) => {
                    #[cfg(target_os = "linux")]
                    {
                        if matches!(
                            err,
                            encrypted_sqlite::EncryptedSqliteError::NonMigratingKeystoreUnavailable(
                                _
                            ) | encrypted_sqlite::EncryptedSqliteError::Keystore(_)
                        ) {
                            let fallback_path = path
                                .parent()
                                .map(|dir| dir.join(HEADLESS_LINUX_WRAP_KEY_FILENAME))
                                .ok_or_else(|| {
                                    IpcTransportError::SecuritySetup(
                                        "IPC server store path has no parent directory for headless Linux wrap key"
                                            .into(),
                                    )
                                })?;
                            let wrap_key = load_or_create_local_wrap_key(&fallback_path)?;
                            return Self::load_or_create_with_wrap_key(path, wrap_key);
                        }
                    }

                    Err(IpcTransportError::SecuritySetup(format!(
                        "OS keystore unavailable for desktop IPC store: {err}"
                    )))
                }
            }
        }

        #[cfg(target_arch = "wasm32")]
        {
            let _ = path;
            Err(IpcTransportError::UnsupportedPlatform)
        }
    }

    /// Load or initialize the store at an explicit `path` backed by a caller-supplied
    /// [`Keystore`] (e.g., `Arc::new(encrypted_sqlite::InMemoryKeystore::new())` in tests).
    pub fn load_or_create_with_keystore(
        path: impl Into<PathBuf>,
        keystore: Arc<dyn Keystore>,
    ) -> Result<Self, IpcTransportError> {
        let local_key = keystore
            .get_or_create_device_bound_secret(DESKTOP_IPC_STORE_KEYSTORE_SLOT)
            .map_err(|err| {
                IpcTransportError::SecuritySetup(format!(
                    "failed to obtain desktop IPC store wrapping key: {err}"
                ))
            })?;
        let wrap_key = Zeroizing::new(*local_key.as_bytes());
        Self::load_or_create_with_wrap_key(path.into(), wrap_key)
    }

    /// Return the path to the encrypted store file on disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Derive and return the persistent desktop server [`XWingKeypair`].
    #[must_use]
    pub fn server_identity(&self) -> XWingKeypair {
        XWingKeypair::from_seed(*self.server_seed)
    }

    /// Insert or update a [`PairedClientRecord`] and atomically persist the encrypted store.
    ///
    /// Rolls back the in-memory mutation if atomic disk persistence fails.
    pub fn insert_and_persist(
        &mut self,
        record: PairedClientRecord,
    ) -> Result<(), IpcTransportError> {
        if record.label.trim().is_empty() {
            return Err(IpcTransportError::Credentials(
                "paired client label must not be empty".into(),
            ));
        }

        let client_id = record.client_id;
        let previous = self.clients.insert(client_id, record);
        if let Err(err) = self.persist() {
            if let Some(prev) = previous {
                self.clients.insert(client_id, prev);
            } else {
                self.clients.remove(&client_id);
            }
            return Err(err);
        }
        Ok(())
    }

    /// Revoke a paired client by ID and atomically persist the encrypted store.
    ///
    /// Returns `Ok(true)` if a client was removed, `Ok(false)` if `client_id` was not paired.
    /// Rolls back the in-memory removal if atomic disk persistence fails.
    pub fn revoke_and_persist(&mut self, client_id: Uuid) -> Result<bool, IpcTransportError> {
        let Some(removed) = self.clients.remove(&client_id) else {
            return Ok(false);
        };

        if let Err(err) = self.persist() {
            self.clients.insert(client_id, removed);
            return Err(err);
        }
        Ok(true)
    }

    /// List non-secret metadata for all currently paired clients.
    #[must_use]
    pub fn list_clients(&self) -> Vec<PairedClientSummary> {
        let mut out: Vec<PairedClientSummary> = self
            .clients
            .values()
            .map(|rec| PairedClientSummary {
                client_id: rec.client_id,
                label: rec.label.clone(),
                paired_at_unix_secs: rec.paired_at_unix_secs,
            })
            .collect();
        out.sort_by_key(|item| (item.paired_at_unix_secs, item.client_id));
        out
    }

    /// Clone a read-only in-memory snapshot for lock-free handshake verification across `.await`.
    #[must_use]
    pub fn snapshot(&self) -> InMemoryPairedClientStore {
        let mut snap = InMemoryPairedClientStore::new();
        for record in self.clients.values() {
            snap.insert(record.clone());
        }
        snap
    }

    fn load_or_create_with_wrap_key(
        path: PathBuf,
        wrap_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, IpcTransportError> {
        match fs::symlink_metadata(&path) {
            Ok(_) => Self::load_existing(path, wrap_key),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let keypair = XWingKeypair::generate()?;
                let exported = keypair.export_seed();
                let server_seed = Zeroizing::new(*exported.expose_secret());
                let store = Self {
                    path,
                    wrap_key,
                    server_seed,
                    clients: BTreeMap::new(),
                };
                store.persist()?;
                Ok(store)
            }
            Err(err) => Err(IpcTransportError::Io(err)),
        }
    }

    fn load_existing(
        path: PathBuf,
        wrap_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, IpcTransportError> {
        verify_existing_secure_file(&path, MAX_SERVER_STORE_BYTES)?;
        let raw = read_file_bounded_zeroizing(&path, MAX_SERVER_STORE_BYTES)?;
        let plaintext = open_store_ciphertext(&wrap_key, raw.as_slice())?;
        let stored: StoredServerState =
            serde_json::from_slice(plaintext.as_slice()).map_err(|err| {
                IpcTransportError::Credentials(format!(
                    "failed to decode desktop IPC server store payload: {err}"
                ))
            })?;

        let (server_seed, clients) = stored.into_parts()?;
        Ok(Self {
            path,
            wrap_key,
            server_seed,
            clients,
        })
    }

    fn persist(&self) -> Result<(), IpcTransportError> {
        let stored = StoredServerState::from_parts(&self.server_seed, &self.clients);
        let plaintext = Zeroizing::new(serde_json::to_vec(&stored).map_err(|err| {
            IpcTransportError::Credentials(format!(
                "failed to serialize desktop IPC server store: {err}"
            ))
        })?);

        let sealed = seal_store_ciphertext(&self.wrap_key, plaintext.as_slice())?;
        write_secure_file_atomic(&self.path, &sealed)
    }
}

impl PairedClientStore for PersistentIpcServerStore {
    fn get_paired_client(&self, client_id: Uuid) -> Option<PairedClientRecord> {
        self.clients.get(&client_id).cloned()
    }
}

/// Seal `plaintext` into `version (u16 BE = 1) || nonce (24 B) || XChaCha20-Poly1305(plaintext, AAD)`.
fn seal_store_ciphertext(
    wrap_key: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, IpcTransportError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|err| {
        IpcTransportError::SecuritySetup(format!(
            "CSPRNG failed while generating desktop IPC store nonce: {err}"
        ))
    })?;

    let mut key_copy = Zeroizing::new(*wrap_key);
    let cipher = XChaCha20Poly1305::new(&Key::from(*key_copy));
    key_copy.zeroize();

    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: DESKTOP_IPC_STORE_AAD,
            },
        )
        .map_err(|_| {
            IpcTransportError::SecuritySetup("AEAD encryption of desktop IPC store failed".into())
        })?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&SERVER_STORE_CIPHERTEXT_VERSION.to_be_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Authenticate and decrypt `version || nonce || ciphertext` under `wrap_key` and `DESKTOP_IPC_STORE_AAD`.
fn open_store_ciphertext(
    wrap_key: &[u8; 32],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, IpcTransportError> {
    if blob.len() < MIN_CIPHERTEXT_LEN {
        return Err(IpcTransportError::Credentials(
            "desktop IPC store file is truncated or corrupted".into(),
        ));
    }

    let version = u16::from_be_bytes([blob[0], blob[1]]);
    if version != SERVER_STORE_CIPHERTEXT_VERSION {
        return Err(IpcTransportError::Credentials(format!(
            "unsupported desktop IPC store ciphertext version {version}"
        )));
    }

    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&blob[2..HEADER_LEN]);
    let ciphertext = &blob[HEADER_LEN..];

    let mut key_copy = Zeroizing::new(*wrap_key);
    let cipher = XChaCha20Poly1305::new(&Key::from(*key_copy));
    key_copy.zeroize();

    let plaintext = cipher
        .decrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: DESKTOP_IPC_STORE_AAD,
            },
        )
        .map_err(|_| {
            IpcTransportError::Credentials(
                "desktop IPC store authentication failed (wrong keystore key or tampered file)"
                    .into(),
            )
        })?;

    Ok(Zeroizing::new(plaintext))
}

/// Load or create a `0o600` local 256-bit wrap key on headless Linux systems without
/// D-Bus Secret Service.
#[cfg(target_os = "linux")]
fn load_or_create_local_wrap_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, IpcTransportError> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            verify_existing_secure_file(path, 32)?;
            let raw = read_file_bounded_zeroizing(path, 32)?;
            if raw.len() != 32 {
                return Err(IpcTransportError::Credentials(format!(
                    "headless Linux IPC wrap key must be 32 bytes, got {}",
                    raw.len()
                )));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(raw.as_slice());
            Ok(key)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut key = Zeroizing::new([0u8; 32]);
            getrandom::fill(key.as_mut()).map_err(|err| {
                IpcTransportError::SecuritySetup(format!(
                    "CSPRNG failed while generating headless Linux IPC wrap key: {err}"
                ))
            })?;
            write_secure_file_atomic(path, key.as_slice())?;
            Ok(key)
        }
        Err(err) => Err(IpcTransportError::Io(err)),
    }
}

/// Plaintext JSON schema encrypted inside `desktop-ipc-store.enc`.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredServerState {
    v: u16,
    kem_alg_id: u8,
    server_seed_b64: String,
    clients: Vec<StoredPairedClient>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPairedClient {
    #[zeroize(skip)]
    client_id: Uuid,
    label: String,
    pairing_key_b64: String,
    server_ek_fingerprint_b64: String,
    paired_at_unix_secs: u64,
}

type LoadedServerState = (Zeroizing<[u8; 32]>, BTreeMap<Uuid, PairedClientRecord>);

impl StoredServerState {
    fn from_parts(server_seed: &[u8; 32], clients: &BTreeMap<Uuid, PairedClientRecord>) -> Self {
        let records = clients
            .values()
            .map(|rec| StoredPairedClient {
                client_id: rec.client_id,
                label: rec.label.clone(),
                pairing_key_b64: STANDARD_NO_PAD.encode(rec.pairing_key.expose_bytes()),
                server_ek_fingerprint_b64: STANDARD_NO_PAD.encode(rec.server_ek_fingerprint),
                paired_at_unix_secs: rec.paired_at_unix_secs,
            })
            .collect();

        Self {
            v: SERVER_STORE_JSON_VERSION,
            kem_alg_id: KEM_ALG_XWING_V1,
            server_seed_b64: STANDARD_NO_PAD.encode(server_seed),
            clients: records,
        }
    }

    fn into_parts(self) -> Result<LoadedServerState, IpcTransportError> {
        if self.v != SERVER_STORE_JSON_VERSION {
            return Err(IpcTransportError::Credentials(format!(
                "unsupported desktop IPC store JSON schema version {}",
                self.v
            )));
        }
        if self.kem_alg_id != KEM_ALG_XWING_V1 {
            return Err(IpcTransportError::Credentials(format!(
                "unsupported desktop IPC store KEM algorithm id 0x{:02x} (expected X-Wing 0x{:02x})",
                self.kem_alg_id, KEM_ALG_XWING_V1
            )));
        }

        let seed_bytes =
            Zeroizing::new(STANDARD_NO_PAD.decode(&self.server_seed_b64).map_err(|_| {
                IpcTransportError::Credentials("invalid base64 encoding for server_seed_b64".into())
            })?);
        if seed_bytes.len() != 32 {
            return Err(IpcTransportError::Credentials(format!(
                "desktop IPC server X-Wing seed must be 32 bytes, got {}",
                seed_bytes.len()
            )));
        }
        let mut server_seed = Zeroizing::new([0u8; 32]);
        server_seed.copy_from_slice(&seed_bytes);

        let mut clients = BTreeMap::new();
        for entry in &self.clients {
            if entry.label.trim().is_empty() {
                return Err(IpcTransportError::Credentials(
                    "paired client entry has an empty label".into(),
                ));
            }
            let key_bytes = Zeroizing::new(
                STANDARD_NO_PAD
                    .decode(&entry.pairing_key_b64)
                    .map_err(|_| {
                        IpcTransportError::Credentials(
                            "invalid base64 encoding for client pairing_key_b64".into(),
                        )
                    })?,
            );
            if key_bytes.len() != 32 {
                return Err(IpcTransportError::Credentials(format!(
                    "client pairing key must be 32 bytes, got {}",
                    key_bytes.len()
                )));
            }
            let mut key_arr = Zeroizing::new([0u8; 32]);
            key_arr.copy_from_slice(&key_bytes);

            let fp_bytes = STANDARD_NO_PAD
                .decode(&entry.server_ek_fingerprint_b64)
                .map_err(|_| {
                    IpcTransportError::Credentials(
                        "invalid base64 encoding for client server_ek_fingerprint_b64".into(),
                    )
                })?;
            let server_ek_fingerprint: [u8; 32] = fp_bytes.try_into().map_err(|v: Vec<u8>| {
                IpcTransportError::Credentials(format!(
                    "client server_ek_fingerprint must be 32 bytes, got {}",
                    v.len()
                ))
            })?;

            if clients
                .insert(
                    entry.client_id,
                    PairedClientRecord {
                        client_id: entry.client_id,
                        label: entry.label.clone(),
                        pairing_key: PairingKey::from_bytes(*key_arr),
                        server_ek_fingerprint,
                        paired_at_unix_secs: entry.paired_at_unix_secs,
                    },
                )
                .is_some()
            {
                return Err(IpcTransportError::Credentials(format!(
                    "duplicate paired client_id {} in desktop IPC store",
                    entry.client_id
                )));
            }
        }

        Ok((server_seed, clients))
    }
}
