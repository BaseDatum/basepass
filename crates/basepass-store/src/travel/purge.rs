// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Travel Mode selective local vault purge (zero CRDT delete tombstones), device-local
//! secret-free state manifest I/O, re-sync restoration, and post-quantum audit manifests.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use basepass_core::ids::VaultId;
use basepass_crypto::CryptoError;
use basepass_crypto::signature::{
    HybridSigningKey, SignatureAlgorithm, TaggedSignature, TaggedVerifyingKey, sign_tagged,
    validate_hybrid_verifying_key, verify_tagged,
};
use serde::{Deserialize, Serialize};

use crate::activity::{ActivityAction, ActivityEvent, record_activity};
use crate::travel::policy::{
    VaultTravelPolicy, ensure_schema, is_vault_safe_for_travel, list_policies,
};
use crate::util::{local_device_id_string, new_uuid_v7};
use crate::{BasePassVault, StoreError, VaultOpenOptions, VaultStore as _};

/// Domain context for post-quantum ML-DSA-65 + Ed25519 Travel Mode audit manifests.
pub const TRAVEL_AUDIT_SIG_CONTEXT: &str = "BasePass 2026 travel-mode-audit v1";

const _: () =
    assert!(TRAVEL_AUDIT_SIG_CONTEXT.len() <= basepass_crypto::signature::MAX_TAGGED_CONTEXT_LEN);

/// Known companion file suffixes written beside a Private Base encrypted SQLite database.
const LOCAL_VAULT_FILE_SUFFIXES: &[&str] = &[
    "-wal",
    "-shm",
    "-journal",
    ".privatebase-lock",
    ".privatebase-park-cred",
    ".privatebase-recovery",
    ".privatebase-kit-pending",
    ".privatebase-account.json",
    ".privatebase-adopt.json",
    ".privatebase-auth",
    ".privatebase-auth-seen",
];

/// Known companion directory suffixes written beside a Private Base encrypted SQLite database.
const LOCAL_VAULT_DIR_SUFFIXES: &[&str] = &[".privatebase-parked", ".blobs"];

/// Strictly non-secret local record of a vault purged from this device during Travel Mode.
///
/// Never stores passwords, vault keys, or item contents — only the coordinates needed to
/// re-sync the vault from Private Base when Travel Mode is turned off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgedVaultRecord {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub db_path: PathBuf,
    pub share_id: Option<String>,
    pub resync_peers: Vec<String>,
    pub virtual_device_endpoint: Option<String>,
    pub purged_at_ms: u64,
}

/// Persisted device-local Travel Mode state manifest (strictly secret-free JSON, `0o600` on Unix).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelModeState {
    pub active: bool,
    pub activated_at_ms: Option<u64>,
    pub purged_vaults: Vec<PurgedVaultRecord>,
}

/// Descriptor passed to [`crate::travel::TravelModeManager::enable_travel_mode`] for one local
/// vault replica.
pub struct ManagedLocalVault {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub db_path: PathBuf,
    pub share_id: Option<String>,
    pub resync_peers: Vec<String>,
    pub virtual_device_endpoint: Option<String>,
    /// Open vault handle to close cleanly before deleting local files (when not safe for travel).
    pub handle: Option<BasePassVault>,
}

impl fmt::Debug for ManagedLocalVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedLocalVault")
            .field("vault_id", &self.vault_id)
            .field("vault_name", &self.vault_name)
            .field("db_path", &self.db_path)
            .field("share_id", &self.share_id)
            .field("resync_peers_count", &self.resync_peers.len())
            .field(
                "has_virtual_device",
                &self.virtual_device_endpoint.is_some(),
            )
            .field("has_handle", &self.handle.is_some())
            .finish()
    }
}

/// Summary report returned after enabling Travel Mode and purging non-travel vaults locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelPurgeReport {
    pub kept_vault_ids: Vec<VaultId>,
    pub purged_vaults: Vec<PurgedVaultRecord>,
    pub files_removed: usize,
}

/// Summary report returned after disabling Travel Mode and re-syncing purged vaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelRestoreReport {
    pub restored_vault_ids: Vec<VaultId>,
    pub pending_resync_vault_ids: Vec<VaultId>,
}

/// Post-quantum ML-DSA-65 + Ed25519 signed audit manifest attesting a Travel Mode purge or
/// restore transition (strictly metadata-only, zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTravelAuditManifest {
    pub action: String,
    pub occurred_at_ms: u64,
    pub kept_vault_ids: Vec<VaultId>,
    pub purged_vault_ids: Vec<VaultId>,
    pub files_removed: usize,
    pub signer_verifying_key: TaggedVerifyingKey,
    pub signature: TaggedSignature,
}

/// Sign a strictly metadata-only Travel Mode purge or restore manifest using
/// ML-DSA-65 + Ed25519 composite keys (`SignatureAlgorithm::MlDsa65Ed25519 = 0x01`).
pub fn sign_travel_audit_manifest(
    action: &str,
    occurred_at_ms: u64,
    kept_vault_ids: &[VaultId],
    purged_vault_ids: &[VaultId],
    files_removed: usize,
    signing_key: &HybridSigningKey,
) -> Result<SignedTravelAuditManifest, StoreError> {
    validate_travel_audit_action(action)?;
    let signer_verifying_key =
        TaggedVerifyingKey::from_hybrid(signing_key.verifying_key().clone())?;
    let transcript = build_travel_audit_transcript(
        action,
        occurred_at_ms,
        kept_vault_ids,
        purged_vault_ids,
        files_removed,
        &signer_verifying_key,
    )?;
    let signature = sign_tagged(
        signing_key,
        TRAVEL_AUDIT_SIG_CONTEXT.as_bytes(),
        &transcript,
    )?;

    Ok(SignedTravelAuditManifest {
        action: action.to_owned(),
        occurred_at_ms,
        kept_vault_ids: kept_vault_ids.to_vec(),
        purged_vault_ids: purged_vault_ids.to_vec(),
        files_removed,
        signer_verifying_key,
        signature,
    })
}

/// Verify an ML-DSA-65 + Ed25519 [`SignedTravelAuditManifest`] against `expected_vk`.
pub fn verify_travel_audit_manifest(
    manifest: &SignedTravelAuditManifest,
    expected_vk: &TaggedVerifyingKey,
) -> Result<(), StoreError> {
    validate_travel_audit_action(&manifest.action)?;
    if expected_vk.algorithm()? != SignatureAlgorithm::MlDsa65Ed25519 {
        return Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(
            expected_vk.alg_id,
        )));
    }
    validate_hybrid_verifying_key(&expected_vk.key)
        .map_err(|_| StoreError::Crypto(CryptoError::InvalidEncoding))?;
    if manifest.signer_verifying_key != *expected_vk {
        return Err(StoreError::Crypto(CryptoError::Signature));
    }
    let transcript = build_travel_audit_transcript(
        &manifest.action,
        manifest.occurred_at_ms,
        &manifest.kept_vault_ids,
        &manifest.purged_vault_ids,
        manifest.files_removed,
        &manifest.signer_verifying_key,
    )?;
    verify_tagged(
        expected_vk,
        TRAVEL_AUDIT_SIG_CONTEXT.as_bytes(),
        &transcript,
        &manifest.signature,
    )?;
    Ok(())
}

fn validate_travel_audit_action(action: &str) -> Result<(), StoreError> {
    match action {
        "enable" | "disable" => Ok(()),
        other => Err(StoreError::Validation(format!(
            "unsupported travel audit action '{other}' (expected 'enable' or 'disable')"
        ))),
    }
}

fn build_travel_audit_transcript(
    action: &str,
    occurred_at_ms: u64,
    kept_vault_ids: &[VaultId],
    purged_vault_ids: &[VaultId],
    files_removed: usize,
    signer_vk: &TaggedVerifyingKey,
) -> Result<Vec<u8>, StoreError> {
    let vk_bytes = signer_vk.to_concat_bytes()?;
    let action_bytes = action.as_bytes();
    let action_len = u32::try_from(action_bytes.len())
        .map_err(|_| StoreError::Validation("travel audit action exceeds u32 length".to_owned()))?;
    let kept_len = u32::try_from(kept_vault_ids.len())
        .map_err(|_| StoreError::Validation("kept_vault_ids exceeds u32 length".to_owned()))?;
    let purged_len = u32::try_from(purged_vault_ids.len())
        .map_err(|_| StoreError::Validation("purged_vault_ids exceeds u32 length".to_owned()))?;
    let files_u64 = u64::try_from(files_removed)
        .map_err(|_| StoreError::Validation("files_removed exceeds u64".to_owned()))?;
    let vk_len = u32::try_from(vk_bytes.len())
        .map_err(|_| StoreError::Validation("signer_vk exceeds u32 length".to_owned()))?;

    let mut out = Vec::with_capacity(
        16 + 4
            + action_bytes.len()
            + 8
            + 4
            + kept_vault_ids.len() * 16
            + 4
            + purged_vault_ids.len() * 16
            + 8
            + 4
            + vk_bytes.len(),
    );
    out.extend_from_slice(b"travel-audit-v1!");
    out.extend_from_slice(&action_len.to_be_bytes());
    out.extend_from_slice(action_bytes);
    out.extend_from_slice(&occurred_at_ms.to_be_bytes());
    out.extend_from_slice(&kept_len.to_be_bytes());
    for vid in kept_vault_ids {
        out.extend_from_slice(vid.as_uuid().as_bytes());
    }
    out.extend_from_slice(&purged_len.to_be_bytes());
    for vid in purged_vault_ids {
        out.extend_from_slice(vid.as_uuid().as_bytes());
    }
    out.extend_from_slice(&files_u64.to_be_bytes());
    out.extend_from_slice(&vk_len.to_be_bytes());
    out.extend_from_slice(&vk_bytes);
    Ok(out)
}

/// Read the device-local [`TravelModeState`] JSON manifest from `state_file_path`.
///
/// Returns [`TravelModeState::default`] when the file does not exist yet. Rejects symlinks.
pub(crate) fn load_state_file(state_file_path: &Path) -> Result<TravelModeState, StoreError> {
    let meta = match fs::symlink_metadata(state_file_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TravelModeState::default());
        }
        Err(err) => return Err(StoreError::Io(err)),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(StoreError::Validation(format!(
            "travel mode state path '{}' must be a regular non-symlink file",
            state_file_path.display()
        )));
    }

    const MAX_TRAVEL_STATE_FILE_BYTES: u64 = 1024 * 1024;
    if meta.len() > MAX_TRAVEL_STATE_FILE_BYTES {
        return Err(StoreError::Validation(format!(
            "travel mode state file '{}' exceeds maximum size of {MAX_TRAVEL_STATE_FILE_BYTES} bytes",
            state_file_path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(StoreError::Validation(format!(
                "travel mode state file '{}' has insecure permissions 0o{mode:03o} (expected 0o600)",
                state_file_path.display()
            )));
        }
    }

    let mut raw = Vec::new();
    let file = fs::File::open(state_file_path)?;
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_TRAVEL_STATE_FILE_BYTES + 1),
        &mut raw,
    )?;
    if (raw.len() as u64) > MAX_TRAVEL_STATE_FILE_BYTES {
        return Err(StoreError::Validation(format!(
            "travel mode state file '{}' exceeds maximum size of {MAX_TRAVEL_STATE_FILE_BYTES} bytes",
            state_file_path.display()
        )));
    }
    serde_json::from_slice(&raw)
        .map_err(|err| StoreError::Schema(format!("invalid travel mode state JSON: {err}")))
}

/// Atomically persist `state` to `state_file_path` (`0o600` inside `0o700` dir on Unix).
pub(crate) fn save_state_file(
    state_file_path: &Path,
    state: &TravelModeState,
) -> Result<(), StoreError> {
    if let Ok(meta) = fs::symlink_metadata(state_file_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(StoreError::Validation(format!(
            "travel mode state path '{}' must not be a symlink or directory",
            state_file_path.display()
        )));
    }

    let parent = state_file_path.parent().ok_or_else(|| {
        StoreError::Validation("travel mode state path has no parent directory".to_owned())
    })?;
    ensure_private_dir(parent)?;

    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|err| StoreError::Schema(format!("encode travel mode state JSON: {err}")))?;

    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand)
        .map_err(|_| StoreError::Crypto(basepass_crypto::CryptoError::Rng))?;
    let file_stem = state_file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("travel-mode.json");
    let tmp_path = parent.join(format!(".{file_stem}.{}.tmp", hex::encode(rand)));

    let write_res = (|| -> Result<(), StoreError> {
        let mut file = open_private_new_file(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, state_file_path)?;
        enforce_private_file_mode(state_file_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn ensure_private_dir(dir: &Path) -> Result<(), StoreError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(StoreError::Validation(format!(
                "travel mode state parent '{}' is not a real directory",
                dir.display()
            )));
        }
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    Ok(())
}

fn open_private_new_file(path: &Path) -> Result<fs::File, StoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

fn enforce_private_file_mode(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Enable Travel Mode: close non-travel vault handles and remove their local SQLite, WAL/SHM,
/// journal, `.privatebase*` sidecar, and `.blobs` files WITHOUT issuing SQL `DELETE` statements.
pub(crate) async fn enable_travel_mode_with_options(
    personal_vault: &BasePassVault,
    state_file_path: &Path,
    managed_vaults: Vec<ManagedLocalVault>,
    now_ms: u64,
    allow_purge_all: bool,
) -> Result<TravelPurgeReport, StoreError> {
    personal_vault.ensure_unlocked()?;
    ensure_schema(personal_vault)?;

    let policies: HashMap<VaultId, VaultTravelPolicy> = list_policies(personal_vault)?
        .into_iter()
        .map(|p| (p.vault_id, p))
        .collect();
    let personal_id = personal_vault.vault_id();
    let personal_is_safe = policies.get(&personal_id).is_none_or(|p| p.safe_for_travel);

    // Reject duplicate vault IDs or colliding local DB paths before mutating anything on disk.
    let mut seen_ids = HashSet::with_capacity(managed_vaults.len());
    let mut seen_paths = HashSet::with_capacity(managed_vaults.len());
    let mut managed_includes_personal = false;
    for mv in &managed_vaults {
        if mv.vault_name.trim().is_empty() {
            return Err(StoreError::Validation(
                "managed vault_name must not be empty".to_owned(),
            ));
        }
        if mv.db_path.as_os_str().is_empty() {
            return Err(StoreError::Validation(format!(
                "managed vault {} has an empty db_path",
                mv.vault_id
            )));
        }
        if mv.db_path == state_file_path {
            return Err(StoreError::Validation(
                "managed vault db_path must not collide with travel mode state file".to_owned(),
            ));
        }
        if !seen_ids.insert(mv.vault_id) {
            return Err(StoreError::Validation(format!(
                "duplicate vault_id {} in managed_vaults",
                mv.vault_id
            )));
        }
        if !seen_paths.insert(mv.db_path.clone()) {
            return Err(StoreError::Validation(format!(
                "duplicate db_path '{}' in managed_vaults",
                mv.db_path.display()
            )));
        }
        if mv.vault_id == personal_id {
            managed_includes_personal = true;
        }
    }

    let mut to_keep = Vec::new();
    let mut to_purge = Vec::new();
    for mv in managed_vaults {
        if is_vault_safe_for_travel(&mv, personal_id, &policies) {
            to_keep.push(mv);
        } else {
            to_purge.push(mv);
        }
    }

    // Refuse purging the last remaining safe vault unless explicitly opted in.
    let any_safe_vault_remains =
        !to_keep.is_empty() || (!managed_includes_personal && personal_is_safe);
    if !allow_purge_all && !any_safe_vault_remains {
        return Err(StoreError::Validation(
            "refusing to purge the last remaining safe vault in Travel Mode; keep at least one \
             vault marked safe_for_travel = true or opt in explicitly"
                .to_owned(),
        ));
    }

    let kept_vault_ids: Vec<VaultId> = to_keep.iter().map(|v| v.vault_id).collect();
    let purging_personal = to_purge.iter().any(|v| v.vault_id == personal_id);

    // If the personal vault itself is opted into purge_all, record activity while still open.
    if purging_personal {
        let planned_ids: Vec<String> = to_purge.iter().map(|v| v.vault_id.to_string()).collect();
        record_travel_activity(
            personal_vault,
            ActivityAction::TravelModeEnabled,
            now_ms,
            serde_json::json!({
                "kept_count": kept_vault_ids.len(),
                "purged_count": planned_ids.len(),
                "purged_vault_ids": planned_ids,
            }),
        );
    }

    let mut files_removed = 0usize;
    let mut newly_purged = Vec::with_capacity(to_purge.len());

    for mut vault in to_purge {
        // Close handle first so SQLite flushes and releases file handles without SQL DELETEs.
        if let Some(handle) = vault.handle.take() {
            handle.close().await;
        }

        let removed = purge_local_vault_files(&vault.db_path)?;
        files_removed = files_removed.saturating_add(removed);

        newly_purged.push(PurgedVaultRecord {
            vault_id: vault.vault_id,
            vault_name: vault.vault_name,
            db_path: vault.db_path,
            share_id: vault.share_id,
            resync_peers: vault.resync_peers,
            virtual_device_endpoint: vault.virtual_device_endpoint,
            purged_at_ms: now_ms,
        });
    }

    // Merge into device-local secret-free manifest (replacing older records for same vault_id).
    let mut state = load_state_file(state_file_path)?;
    let newly_purged_ids: HashSet<VaultId> = newly_purged.iter().map(|r| r.vault_id).collect();
    state
        .purged_vaults
        .retain(|existing| !newly_purged_ids.contains(&existing.vault_id));
    state.purged_vaults.extend(newly_purged.iter().cloned());
    state.active = true;
    state.activated_at_ms = Some(now_ms);
    save_state_file(state_file_path, &state)?;

    if !purging_personal {
        let purged_ids: Vec<String> = newly_purged
            .iter()
            .map(|r| r.vault_id.to_string())
            .collect();
        record_travel_activity(
            personal_vault,
            ActivityAction::TravelModeEnabled,
            now_ms,
            serde_json::json!({
                "kept_count": kept_vault_ids.len(),
                "purged_count": purged_ids.len(),
                "purged_vault_ids": purged_ids,
                "files_removed": files_removed,
            }),
        );
    }

    Ok(TravelPurgeReport {
        kept_vault_ids,
        purged_vaults: newly_purged,
        files_removed,
    })
}

/// Disable Travel Mode and re-open each purged vault for Private Base re-sync, returning both
/// the [`TravelRestoreReport`] and the live re-opened [`BasePassVault`] handles.
pub(crate) async fn disable_travel_mode_open<F>(
    personal_vault: &BasePassVault,
    state_file_path: &Path,
    now_ms: u64,
    mut open_for_resync: F,
) -> Result<(TravelRestoreReport, Vec<BasePassVault>), StoreError>
where
    F: FnMut(&PurgedVaultRecord) -> VaultOpenOptions,
{
    personal_vault.ensure_unlocked()?;

    let mut state = load_state_file(state_file_path)?;
    if !state.active && state.purged_vaults.is_empty() {
        return Ok((
            TravelRestoreReport {
                restored_vault_ids: Vec::new(),
                pending_resync_vault_ids: Vec::new(),
            },
            Vec::new(),
        ));
    }

    let mut restored_vault_ids = Vec::new();
    let mut pending_resync_vault_ids = Vec::new();
    let mut remaining_purged = Vec::new();
    let mut opened_vaults = Vec::new();

    for record in &state.purged_vaults {
        let mut open_opts = open_for_resync(record);

        // Merge stored peer/VD resync coordinates when networking is enabled.
        if open_opts.privatebase_options.network_enabled {
            for peer in &record.resync_peers {
                let trimmed = peer.trim();
                if !trimmed.is_empty()
                    && !open_opts
                        .privatebase_options
                        .peers
                        .iter()
                        .any(|p| p == trimmed)
                {
                    open_opts.privatebase_options.peers.push(trimmed.to_owned());
                }
            }
            if open_opts.privatebase_options.virtual_device.is_none()
                && let Some(ref vd) = record.virtual_device_endpoint
            {
                let trimmed = vd.trim();
                if !trimmed.is_empty() {
                    open_opts.privatebase_options.virtual_device = Some(trimmed.to_owned());
                }
            }
        }

        if let Some(parent) = record.db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        match BasePassVault::open(&record.db_path, open_opts).await {
            Ok(reopened) => {
                restored_vault_ids.push(record.vault_id);
                opened_vaults.push(reopened);
            }
            Err(_) => {
                pending_resync_vault_ids.push(record.vault_id);
                remaining_purged.push(record.clone());
            }
        }
    }

    state.active = false;
    state.activated_at_ms = None;
    state.purged_vaults = remaining_purged;
    save_state_file(state_file_path, &state)?;

    let restored_ids_str: Vec<String> =
        restored_vault_ids.iter().map(ToString::to_string).collect();
    let pending_ids_str: Vec<String> = pending_resync_vault_ids
        .iter()
        .map(ToString::to_string)
        .collect();
    record_travel_activity(
        personal_vault,
        ActivityAction::TravelModeDisabled,
        now_ms,
        serde_json::json!({
            "restored_vault_ids": restored_ids_str,
            "pending_resync_vault_ids": pending_ids_str,
        }),
    );

    Ok((
        TravelRestoreReport {
            restored_vault_ids,
            pending_resync_vault_ids,
        },
        opened_vaults,
    ))
}

/// Remove `db_path` and all associated SQLite / Private Base companion files and directories
/// strictly locally without issuing any SQL `DELETE` statements.
pub(crate) fn purge_local_vault_files(db_path: &Path) -> Result<usize, StoreError> {
    let mut removed = 0usize;

    // 1. Primary DB file and known companion files.
    let mut file_candidates = Vec::with_capacity(1 + LOCAL_VAULT_FILE_SUFFIXES.len());
    file_candidates.push(db_path.to_path_buf());
    for suffix in LOCAL_VAULT_FILE_SUFFIXES {
        file_candidates.push(append_path_suffix(db_path, suffix));
    }

    for path in file_candidates {
        if remove_file_if_present(&path)? {
            removed = removed.saturating_add(1);
        }
    }

    // 2. Known companion directories (`.blobs`, `.privatebase-parked`).
    for suffix in LOCAL_VAULT_DIR_SUFFIXES {
        let dir_path = append_path_suffix(db_path, suffix);
        removed = removed.saturating_add(remove_dir_tree_if_present(&dir_path)?);
    }

    // 3. Any additional `<db_filename>.privatebase-*` sidecar files or directories in parent dir.
    if let (Some(parent), Some(base_name)) = (
        db_path.parent(),
        db_path.file_name().and_then(|n| n.to_str()),
    ) && parent.is_dir()
    {
        let sidecar_prefix = format!("{base_name}.privatebase-");
        for entry_res in fs::read_dir(parent)? {
            let entry = entry_res?;
            let entry_name = entry.file_name();
            let Some(name_str) = entry_name.to_str() else {
                continue;
            };
            if !name_str.starts_with(&sidecar_prefix) {
                continue;
            }
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(StoreError::Io(err)),
            };
            if meta.file_type().is_dir() {
                removed = removed.saturating_add(remove_dir_tree_if_present(&entry_path)?);
            } else if remove_file_if_present(&entry_path)? {
                removed = removed.saturating_add(1);
            }
        }
    }

    Ok(removed)
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn remove_file_if_present(path: &Path) -> Result<bool, StoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(StoreError::Io(err)),
    }
}

fn remove_dir_tree_if_present(dir: &Path) -> Result<usize, StoreError> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(StoreError::Io(err)),
    };
    if !meta.file_type().is_dir() {
        return Ok(usize::from(remove_file_if_present(dir)?));
    }

    let file_count = count_files_recursive(dir)?;
    fs::remove_dir_all(dir)?;
    Ok(file_count.max(1))
}

fn count_files_recursive(dir: &Path) -> Result<usize, StoreError> {
    let mut count = 0usize;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            count = count.saturating_add(1);
        } else if meta.file_type().is_dir() {
            count = count.saturating_add(count_files_recursive(&path)?);
        } else {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

fn record_travel_activity(
    vault: &BasePassVault,
    action: ActivityAction,
    now_ms: u64,
    detail: serde_json::Value,
) {
    if let Ok(event_id) = new_uuid_v7(now_ms) {
        let event = ActivityEvent {
            id: event_id,
            item_id: None,
            action,
            actor_device_id: local_device_id_string(vault.privatebase()),
            detail_json: detail.to_string(),
            occurred_at_ms: now_ms,
        };
        let _ = record_activity(vault, &event);
    }
}
