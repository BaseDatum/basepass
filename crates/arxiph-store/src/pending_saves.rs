// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Durable post-quantum sealed pending-save queue for AutoFill extensions.
//!
//! When an OS AutoFill credential provider extension (such as iOS `ASCredentialProviderViewController`)
//! receives a system save-password request while the vault is locked, it cannot write directly to
//! the encrypted SQLite database. Instead, it seals the login payload under the vault's
//! post-quantum public key (`<db_path>.arxiph-save-pk`, derived deterministically from
//! `(VaultItemKey, vault_id)` using FIPS 203 ML-KEM-1024 for CNSA 2.0 vaults or HPKE X-Wing for
//! Standard vaults) and atomically writes an envelope into `<db_path>.arxiph-pending-saves/`.
//!
//! No plaintext credentials or site metadata ever touch disk. On the next unlock, a background task
//! launched *after* unlock returns opens each sealed envelope in chronological UUIDv7 order and
//! persists it into `vault_items` via [`ArxiphVault::save_login`] (with full Private Base CRDT
//! change capture so it syncs to all other devices).

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use arxiph_core::ItemType;
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, PasswordHistoryEntry, VaultItem,
};
use arxiph_core::uri::{MatchMode, extract_primary_domain};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_crypto::{
    RecipientPublicKey, RecipientSecretKey, RecipientWrapAlgorithm, RecipientWrappedKey,
    SecurityLevel, VaultItemKey, unwrap_from_recipient, wrap_for_recipient,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::StoreError;
use crate::traits::VaultStore as _;
use crate::util::{new_uuid_v7, system_now_ms};
use crate::vault::ArxiphVault;

/// Sidecar filename suffix holding the vault's post-quantum public key for sealing locked saves.
pub const PENDING_SAVE_PK_SUFFIX: &str = ".arxiph-save-pk";

/// Sidecar directory suffix holding post-quantum sealed pending-save envelopes queued while locked.
pub const PENDING_SAVES_DIR_SUFFIX: &str = ".arxiph-pending-saves";

/// File format version for `<db_path>.arxiph-save-pk` and `<entry_id>.sealed`.
const PENDING_SAVE_FORMAT_VERSION: u8 = 1;

/// BLAKE3 derive-key context for deriving the vault's pending-save `RecipientSecretKey` seed from
/// `(VaultItemKey, vault_id)`.
const PENDING_SAVE_KEY_KDF_CONTEXT: &str = "Arxiph 2027 pending save sealing key v1";

/// Domain separation prefix bound into HPKE AAD for sealed pending-save envelopes.
const PENDING_SAVE_ENVELOPE_AAD_DOMAIN: &[u8] = b"Arxiph 2027 pending save envelope v1";

/// Outcome of [`ArxiphVault::save_login`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveLoginAction {
    /// No login for this site and username existed; a new login item was created.
    Created,
    /// An existing login for this site and username got the new password (the previous one moved
    /// into its password history).
    Updated,
    /// An existing login for this site and username already stored this exact password.
    Unchanged,
}

/// Non-secret summary returned by [`ArxiphVault::save_login`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedLogin {
    /// Created or updated vault item id.
    pub item_id: ItemId,
    /// Whether the login was created, updated, or already current.
    pub action: SaveLoginAction,
    /// Human-readable item title.
    pub title: String,
    /// Stored username (`None` when empty).
    pub username: Option<String>,
    /// Normalized registrable domain (eTLD+1) of the saved URI, when present.
    pub primary_domain: Option<String>,
}

/// Non-secret summary returned by [`queue_sealed_login_save`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedLoginSave {
    /// Chronological UUIDv7 identifier of the queued sealed envelope.
    pub entry_id: Uuid,
    /// Human-readable fallback title derived from `title` / URI.
    pub title: String,
    /// Trimmed username (`None` when empty).
    pub username: Option<String>,
    /// Normalized registrable domain (eTLD+1) of the saved URI, when present.
    pub primary_domain: Option<String>,
}

/// Summary of draining queued sealed logins after unlock ([`ArxiphVault::drain_pending_saves`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingSaveDrainReport {
    /// Number of queued sealed logins decrypted and committed into the vault.
    pub ingested: usize,
    /// Number of queued files rejected because they were corrupt, tampered, or mismatched.
    pub failed: usize,
    /// Number of sealed files left untouched (e.g. if the vault locked mid-drain).
    pub remaining: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingSavePublicKeyFile {
    version: u8,
    vault_id: String,
    alg_id: u8,
    public_key_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SealedPendingSaveFile {
    version: u8,
    entry_id: String,
    vault_id: String,
    alg_id: u8,
    encapped_key_b64: String,
    ciphertext_b64: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PendingSavePlaintext {
    uri: String,
    username: Option<String>,
    password: String,
    title: Option<String>,
    saved_at_ms: u64,
}

/// Return the sidecar path storing the vault's public sealing key (`<db_path>.arxiph-save-pk`).
#[must_use]
pub fn pending_save_public_key_path(db_path: &Path) -> PathBuf {
    append_suffix(db_path, PENDING_SAVE_PK_SUFFIX)
}

/// Return the sidecar directory holding sealed pending saves (`<db_path>.arxiph-pending-saves`).
#[must_use]
pub fn pending_saves_dir(db_path: &Path) -> PathBuf {
    append_suffix(db_path, PENDING_SAVES_DIR_SUFFIX)
}

/// Fast existence check for `<db_path>.arxiph-save-pk`.
#[must_use]
pub fn has_pending_save_public_key(db_path: &Path) -> bool {
    pending_save_public_key_path(db_path).is_file()
}

/// Count how many `*.sealed` envelopes are currently queued for `db_path`.
#[must_use]
pub fn pending_saves_count(db_path: &Path) -> usize {
    list_sealed_files(&pending_saves_dir(db_path))
        .map(|files| files.len())
        .unwrap_or(0)
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn algorithm_for_level(level: SecurityLevel) -> RecipientWrapAlgorithm {
    match level {
        SecurityLevel::Standard => RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305,
        SecurityLevel::Cnsa2 => RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm,
    }
}

fn derive_pending_save_seed(vik: &VaultItemKey, vault_id: VaultId) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(PENDING_SAVE_KEY_KDF_CONTEXT);
    hasher.update(vik.as_bytes());
    hasher.update(vault_id.as_uuid().as_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn derive_pending_save_secret_key(
    vik: &VaultItemKey,
    vault_id: VaultId,
    level: SecurityLevel,
) -> RecipientSecretKey {
    let seed = derive_pending_save_seed(vik, vault_id);
    RecipientSecretKey::from_seed_for_level(level, &seed)
}

fn pending_save_aad(vault_id: VaultId, entry_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PENDING_SAVE_ENVELOPE_AAD_DOMAIN.len() + 1 + 16 + 16);
    aad.extend_from_slice(PENDING_SAVE_ENVELOPE_AAD_DOMAIN);
    aad.push(PENDING_SAVE_FORMAT_VERSION);
    aad.extend_from_slice(vault_id.as_uuid().as_bytes());
    aad.extend_from_slice(entry_id.as_bytes());
    aad
}

fn load_public_key_file(path: &Path) -> Result<(VaultId, RecipientPublicKey), StoreError> {
    let raw = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::NotFound {
                kind: "pending_save_key",
                id: path.display().to_string(),
            });
        }
        Err(err) => return Err(StoreError::Io(err)),
    };
    let parsed: PendingSavePublicKeyFile = serde_json::from_slice(&raw).map_err(|err| {
        StoreError::Schema(format!("invalid pending-save public key file: {err}"))
    })?;
    if parsed.version != PENDING_SAVE_FORMAT_VERSION {
        return Err(StoreError::Schema(format!(
            "unsupported pending-save public key version {}",
            parsed.version
        )));
    }
    let vault_id = VaultId::parse_str(&parsed.vault_id)
        .map_err(|err| StoreError::Schema(format!("invalid pending-save vault_id: {err}")))?;
    let public_key_bytes = BASE64.decode(&parsed.public_key_b64).map_err(|err| {
        StoreError::Schema(format!("invalid pending-save public_key base64: {err}"))
    })?;
    let pk = RecipientPublicKey {
        alg_id: parsed.alg_id,
        public_key: public_key_bytes,
    };
    pk.validate()?;
    Ok((vault_id, pk))
}

fn write_file_atomic_private(dest: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() && !parent.exists() {
        create_private_dir(parent)?;
    }

    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand).map_err(|_| StoreError::Crypto(arxiph_crypto::CryptoError::Rng))?;
    let suffix = format!(
        ".tmp-{}-{:016x}",
        std::process::id(),
        u64::from_be_bytes(rand)
    );
    let tmp = append_suffix(dest, &suffix);

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
    }
    let mut file = open_opts.open(&tmp)?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::Io(err));
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn list_sealed_files(dir: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(StoreError::Io(err)),
    };
    let mut files = Vec::new();
    for entry in read_dir {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("sealed") && path.is_file() {
            files.push(path);
        }
    }
    // Filenames are `<uuidv7>.sealed`, so lexicographic sorting preserves chronological order.
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(files)
}

fn clean_opt(value: Option<&str>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Usernames captured by a save-password prompt match stored logins trimmed and
/// ASCII-case-insensitively (`Alice@Example.com` and `alice@example.com` are one account);
/// an absent username only matches a login without one.
fn save_usernames_match(stored: Option<&str>, saved: Option<&str>) -> bool {
    let stored = stored.map(str::trim).filter(|s| !s.is_empty());
    match (stored, saved) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// Make `password` the login's current password, moving a different previous password into its
/// password history (Private Base also keeps its own secret-column history on `put_item`).
fn replace_login_password(
    login: &mut LoginItem,
    password: SecretString,
    now_ms: u64,
) -> SaveLoginAction {
    match login.password.take() {
        Some(old) if old.expose_secret() == password.expose_secret() => {
            login.password = Some(old);
            SaveLoginAction::Unchanged
        }
        old => {
            if let Some(old) = old.filter(|pw| !pw.expose_secret().is_empty()) {
                login
                    .password_history
                    .push(PasswordHistoryEntry::new(old, now_ms));
            }
            login.password = Some(password);
            SaveLoginAction::Updated
        }
    }
}

/// Seal a login captured while the vault is locked and write it durably into
/// `<db_path>.arxiph-pending-saves/<entry_id>.sealed`.
///
/// Requires `<db_path>.arxiph-save-pk` (published once on unlock by
/// [`ArxiphVault::ensure_pending_save_public_key`]). Never opens SQLite, never touches the OS
/// keychain, never runs Argon2id, and never writes any plaintext credential or site metadata to
/// disk.
pub fn queue_sealed_login_save(
    db_path: &Path,
    uri: &str,
    username: &str,
    password: &SecretString,
    title: Option<&str>,
    now_ms: u64,
) -> Result<QueuedLoginSave, StoreError> {
    let uri = uri.trim().to_owned();
    if uri.is_empty() {
        return Err(StoreError::Validation(
            "save_login requires a website or app URI".to_owned(),
        ));
    }
    if password.expose_secret().is_empty() {
        return Err(StoreError::Validation(
            "saved password must not be empty".to_owned(),
        ));
    }

    let pk_path = pending_save_public_key_path(db_path);
    let (vault_id, pk) = load_public_key_file(&pk_path)?;

    let effective_now = if now_ms == 0 { system_now_ms() } else { now_ms };
    let entry_id = new_uuid_v7(effective_now)?;
    let clean_username = clean_opt(Some(username));
    let clean_title = clean_opt(title);
    let primary_domain = extract_primary_domain(&uri);
    let display_title = clean_title
        .clone()
        .or_else(|| primary_domain.clone())
        .unwrap_or_else(|| uri.clone());

    let plaintext = PendingSavePlaintext {
        uri,
        username: clean_username.clone(),
        password: password.expose_secret().to_owned(),
        title: clean_title,
        saved_at_ms: effective_now,
    };
    let encoded = Zeroizing::new(serde_json::to_vec(&plaintext).map_err(|err| {
        StoreError::Schema(format!("failed to serialize pending save payload: {err}"))
    })?);
    drop(plaintext);

    let aad = pending_save_aad(vault_id, entry_id);
    let wrapped = wrap_for_recipient(&pk, encoded.as_slice(), &aad)?;
    drop(encoded);

    let envelope = SealedPendingSaveFile {
        version: PENDING_SAVE_FORMAT_VERSION,
        entry_id: entry_id.to_string(),
        vault_id: vault_id.to_string(),
        alg_id: wrapped.alg_id,
        encapped_key_b64: BASE64.encode(&wrapped.encapped_key),
        ciphertext_b64: BASE64.encode(&wrapped.ciphertext),
    };
    let envelope_bytes = serde_json::to_vec(&envelope).map_err(|err| {
        StoreError::Schema(format!(
            "failed to encode sealed pending save envelope: {err}"
        ))
    })?;

    let queue_dir = pending_saves_dir(db_path);
    create_private_dir(&queue_dir)?;
    let file_path = queue_dir.join(format!("{entry_id}.sealed"));
    write_file_atomic_private(&file_path, &envelope_bytes)?;

    Ok(QueuedLoginSave {
        entry_id,
        title: display_title,
        username: clean_username,
        primary_domain,
    })
}

impl ArxiphVault {
    /// Save a login captured by a platform save-password prompt (iOS AutoFill
    /// `ASSavePasswordRequest` or post-unlock pending-save ingestion) at `now_ms`.
    ///
    /// Looks up non-trashed logins for `uri` using registrable-domain matching
    /// (`MatchMode::Domain`), then picks the one whose username matches `username` (trimmed,
    /// ASCII-case-insensitive). A match gets `password` as its current password with the previous
    /// one appended to its password history; a match already holding `password` is left untouched.
    /// Without a match a new login item is created, titled `title` or, when empty, the URI's
    /// registrable domain. Writes go through [`VaultStore::put_item`] with full Private Base CRDT
    /// change capture so the item syncs to all other devices.
    pub async fn save_login(
        &self,
        uri: &str,
        username: &str,
        password: &SecretString,
        title: Option<&str>,
        now_ms: u64,
    ) -> Result<SavedLogin, StoreError> {
        self.ensure_unlocked()?;
        let uri = uri.trim().to_owned();
        if uri.is_empty() {
            return Err(StoreError::Validation(
                "save_login requires a website or app URI".to_owned(),
            ));
        }
        if password.expose_secret().is_empty() {
            return Err(StoreError::Validation(
                "saved password must not be empty".to_owned(),
            ));
        }
        let username = clean_opt(Some(username));
        let effective_now = if now_ms == 0 { system_now_ms() } else { now_ms };

        let candidates = self.match_uri(&uri, MatchMode::Domain).await?;
        let mut existing = None;
        for meta in candidates {
            if meta.is_deleted() || meta.item_type != ItemType::Login {
                continue;
            }
            let item = self.get_item(meta.id).await?;
            if let ItemContent::Login(login) = &item.payload.content
                && save_usernames_match(login.username.as_deref(), username.as_deref())
            {
                existing = Some(item);
                break;
            }
        }

        let (mut item, action) = match existing {
            Some(mut item) => {
                let action = match &mut item.payload.content {
                    ItemContent::Login(login) => {
                        replace_login_password(login, password.clone(), effective_now)
                    }
                    _ => {
                        return Err(StoreError::Schema(
                            "save_login matched a non-login item".to_owned(),
                        ));
                    }
                };
                (item, action)
            }
            None => {
                let primary_domain = extract_primary_domain(&uri);
                let title = clean_opt(title)
                    .or_else(|| primary_domain.clone())
                    .unwrap_or_else(|| uri.clone());
                let uris = vec![LoginUri::new(uri, None)];
                let login = LoginItem {
                    username: username.clone(),
                    password: Some(password.clone()),
                    uris: uris.clone(),
                    totp: None,
                    passkeys: Vec::new(),
                    password_history: Vec::new(),
                };
                let mut meta = ItemMetadata::new(
                    ItemId::from_uuid(new_uuid_v7(effective_now)?),
                    self.vault_id(),
                    ItemType::Login,
                    title,
                    effective_now,
                );
                meta.subtitle = username;
                meta.uris = uris;
                meta.primary_domain = primary_domain;
                let item = VaultItem {
                    metadata: meta,
                    payload: ItemPayload::new(ItemContent::Login(Box::new(login))),
                };
                (item, SaveLoginAction::Created)
            }
        };

        let saved = if action == SaveLoginAction::Unchanged {
            item.metadata
        } else {
            item.metadata.updated_at_ms = effective_now;
            self.put_item(&item, effective_now).await?
        };

        let primary_domain = saved.primary_domain.clone().or_else(|| {
            saved
                .uris
                .iter()
                .find_map(|u| extract_primary_domain(&u.uri))
        });
        Ok(SavedLogin {
            item_id: saved.id,
            action,
            title: saved.title,
            username: match &item.payload.content {
                ItemContent::Login(login) => login.username.clone(),
                _ => None,
            },
            primary_domain,
        })
    }

    /// Ensure `<db_path>.arxiph-save-pk` exists and matches this unlocked vault's `(vault_id,
    /// security_level)` so locked AutoFill extensions can seal pending saves to this vault.
    ///
    /// Fast no-op (`Ok(false)`) when the sidecar is already current, when no filesystem path is
    /// associated with this handle, or when `vault_meta` has not synced yet on a freshly joined
    /// device. Returns `Ok(true)` when a new or upgraded public key file was written.
    pub fn ensure_pending_save_public_key(&self) -> Result<bool, StoreError> {
        self.ensure_unlocked()?;
        let Some(db_path) = self.db_path() else {
            return Ok(false);
        };
        let Some((vault_id, _key_ver)) = self.load_vault_meta_header()? else {
            // Freshly joined vault awaiting first sync: wait for the real account `vault_meta`.
            return Ok(false);
        };
        let level = self.security_level()?;
        let expected_alg = algorithm_for_level(level);
        let pk_path = pending_save_public_key_path(db_path);

        if let Ok((existing_vid, existing_pk)) = load_public_key_file(&pk_path)
            && existing_vid == vault_id
            && existing_pk.alg_id == expected_alg.as_u8()
        {
            return Ok(false);
        }

        let vik = self.read_vault_item_key(vault_id)?;
        let sk = derive_pending_save_secret_key(&vik, vault_id, level);
        let pk = sk.public_key();
        let file_doc = PendingSavePublicKeyFile {
            version: PENDING_SAVE_FORMAT_VERSION,
            vault_id: vault_id.to_string(),
            alg_id: pk.alg_id,
            public_key_b64: BASE64.encode(&pk.public_key),
        };
        let bytes = serde_json::to_vec(&file_doc).map_err(|err| {
            StoreError::Schema(format!("failed to encode pending-save public key: {err}"))
        })?;
        write_file_atomic_private(&pk_path, &bytes)?;
        Ok(true)
    }

    /// Decrypt and ingest every `*.sealed` login queued while locked for this vault, in
    /// chronological UUIDv7 order.
    ///
    /// Designed to run in a background task *after* unlock returns so unlock latency is never
    /// affected. Each entry is removed only after [`Self::save_login`] durably commits it to
    /// SQLite (with CRDT change capture for sync). If the vault locks mid-drain, remaining files
    /// are left intact for the next unlock.
    pub async fn drain_pending_saves(&self) -> Result<PendingSaveDrainReport, StoreError> {
        self.ensure_unlocked()?;
        let Some(db_path) = self.db_path() else {
            return Ok(PendingSaveDrainReport::default());
        };
        let queue_dir = pending_saves_dir(db_path);
        let files = list_sealed_files(&queue_dir)?;
        if files.is_empty() {
            return Ok(PendingSaveDrainReport::default());
        }

        let (vault_id, vik, _key_ver) = match self.require_vault_meta() {
            Ok(meta) => meta,
            Err(StoreError::NotYetSynced(_)) => {
                return Ok(PendingSaveDrainReport {
                    ingested: 0,
                    failed: 0,
                    remaining: files.len(),
                });
            }
            Err(err) => return Err(err),
        };

        let mut report = PendingSaveDrainReport::default();
        let mut sk_cnsa2: Option<RecipientSecretKey> = None;
        let mut sk_standard: Option<RecipientSecretKey> = None;

        for (idx, path) in files.iter().enumerate() {
            if self.is_locked() {
                report.remaining = files.len().saturating_sub(idx);
                break;
            }

            let raw = match fs::read(path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "unable to read sealed pending save; will retry on next unlock"
                    );
                    report.remaining = report.remaining.saturating_add(1);
                    continue;
                }
            };

            let envelope: SealedPendingSaveFile = match serde_json::from_slice(&raw) {
                Ok(doc) => doc,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "quarantining malformed pending-save envelope"
                    );
                    quarantine_invalid_sealed_file(path);
                    report.failed = report.failed.saturating_add(1);
                    continue;
                }
            };

            if envelope.version != PENDING_SAVE_FORMAT_VERSION {
                tracing::warn!(
                    path = %path.display(),
                    version = envelope.version,
                    "skipping pending-save envelope with unsupported version"
                );
                report.failed = report.failed.saturating_add(1);
                continue;
            }

            let (entry_id, entry_vault_id, alg) = match (
                Uuid::parse_str(&envelope.entry_id),
                VaultId::parse_str(&envelope.vault_id),
                RecipientWrapAlgorithm::from_u8(envelope.alg_id),
            ) {
                (Ok(eid), Ok(vid), Ok(alg)) => (eid, vid, alg),
                _ => {
                    tracing::warn!(
                        path = %path.display(),
                        "quarantining pending-save envelope with invalid header fields"
                    );
                    quarantine_invalid_sealed_file(path);
                    report.failed = report.failed.saturating_add(1);
                    continue;
                }
            };

            if entry_vault_id != vault_id {
                tracing::warn!(
                    path = %path.display(),
                    "pending-save envelope targets a different vault_id; refusing to ingest"
                );
                report.failed = report.failed.saturating_add(1);
                continue;
            }

            let (Ok(encapped_key), Ok(ciphertext)) = (
                BASE64.decode(&envelope.encapped_key_b64),
                BASE64.decode(&envelope.ciphertext_b64),
            ) else {
                tracing::warn!(
                    path = %path.display(),
                    "quarantining pending-save envelope with invalid base64"
                );
                quarantine_invalid_sealed_file(path);
                report.failed = report.failed.saturating_add(1);
                continue;
            };

            let wrapped = RecipientWrappedKey {
                alg_id: envelope.alg_id,
                encapped_key,
                ciphertext,
            };
            let sk = match alg.security_level() {
                SecurityLevel::Cnsa2 => sk_cnsa2.get_or_insert_with(|| {
                    derive_pending_save_secret_key(&vik, vault_id, SecurityLevel::Cnsa2)
                }),
                SecurityLevel::Standard => sk_standard.get_or_insert_with(|| {
                    derive_pending_save_secret_key(&vik, vault_id, SecurityLevel::Standard)
                }),
            };

            let aad = pending_save_aad(vault_id, entry_id);
            let opened = match unwrap_from_recipient(sk, &wrapped, &aad) {
                Ok(bytes) => bytes,
                Err(_) => {
                    tracing::warn!(
                        path = %path.display(),
                        "quarantining tampered or undecryptable pending-save envelope"
                    );
                    quarantine_invalid_sealed_file(path);
                    report.failed = report.failed.saturating_add(1);
                    continue;
                }
            };

            let payload: PendingSavePlaintext = match serde_json::from_slice(opened.expose_secret())
            {
                Ok(p) => p,
                Err(_) => {
                    tracing::warn!(
                        path = %path.display(),
                        "quarantining pending-save envelope with invalid decrypted payload"
                    );
                    quarantine_invalid_sealed_file(path);
                    report.failed = report.failed.saturating_add(1);
                    continue;
                }
            };
            drop(opened);

            let secret_pw = SecretString::from(payload.password.clone());
            let save_res = self
                .save_login(
                    &payload.uri,
                    payload.username.as_deref().unwrap_or(""),
                    &secret_pw,
                    payload.title.as_deref(),
                    payload.saved_at_ms,
                )
                .await;
            drop(secret_pw);
            drop(payload);

            match save_res {
                Ok(_) => {
                    if let Err(err) = fs::remove_file(path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "ingested pending save but failed to remove sealed file"
                        );
                    }
                    report.ingested = report.ingested.saturating_add(1);
                }
                Err(StoreError::Locked | StoreError::SecretHandleInvalidated) => {
                    report.remaining = files.len().saturating_sub(idx);
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "failed to ingest decrypted pending save; keeping sealed file"
                    );
                    report.failed = report.failed.saturating_add(1);
                }
            }
        }

        Ok(report)
    }
}

fn quarantine_invalid_sealed_file(path: &Path) {
    let invalid = path.with_extension("invalid");
    let _ = fs::rename(path, invalid);
}
