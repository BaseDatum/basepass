// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unified, atomic, owner-only persisted client pairing credentials file (`S3`).
//!
//! Replaces duplicated JSON load/save/ACL logic across `basepass-cli`, `basepass-native-host`,
//! `basepass-mcp`, and `basepass-ssh`.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use basepass_ipc::{ClientCredentials, KEM_ALG_XWING_V1, PairingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ipc::IpcTransportError;

/// Subdirectory under the user config directory storing BasePass IPC pairing files.
pub const PAIRING_CREDENTIALS_DIR_NAME: &str = "basepass";

/// Canonical per-client pairing credential filenames.
pub const CLI_PAIRING_FILENAME: &str = "cli-ipc-pairing.json";
pub const NATIVE_HOST_PAIRING_FILENAME: &str = "native-host-pairing.json";
pub const MCP_PAIRING_FILENAME: &str = "mcp-ipc-pairing.json";
pub const SSH_AGENT_PAIRING_FILENAME: &str = "ssh-agent-ipc-pairing.json";

/// Schema version for on-disk client pairing credentials JSON.
const PAIRING_FILE_VERSION: u16 = 1;

/// Maximum credential file size read into memory (64 KiB).
const MAX_CREDENTIAL_FILE_BYTES: u64 = 64 * 1024;

/// Maximum random filename collision retries when creating an atomic sibling temp file.
const MAX_TEMP_FILE_ATTEMPTS: usize = 8;

/// Resolve the OS default config path `<config_dir>/basepass/<filename>`.
pub fn default_client_credentials_path(filename: &str) -> Result<PathBuf, IpcTransportError> {
    validate_config_filename(filename)?;

    #[cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))]
    {
        let base = dirs::config_dir().ok_or_else(|| {
            IpcTransportError::Credentials(
                "cannot resolve OS config directory for BasePass IPC credentials".into(),
            )
        })?;
        Ok(base.join(PAIRING_CREDENTIALS_DIR_NAME).join(filename))
    }

    #[cfg(not(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android")))))]
    {
        let _ = filename;
        Err(IpcTransportError::UnsupportedPlatform)
    }
}

/// Validate a filename placed directly beneath `<config_dir>/basepass/`.
fn validate_config_filename(filename: &str) -> Result<(), IpcTransportError> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
    {
        return Err(IpcTransportError::Credentials(
            "IPC credentials filename must be a plain file name without path separators".into(),
        ));
    }
    Ok(())
}

/// Unified, atomic, owner-only persisted client pairing credentials file (`S3`).
///
/// On-disk JSON schema (canonical v1, compatible with `native-host` and `mcp`):
/// `{"v": 1, "kem_alg_id": 1, "client_id": "<uuid>", "label": "...",
///   "pairing_key_b64": "<STANDARD_NO_PAD>", "server_ek_fingerprint_b64": "<STANDARD_NO_PAD>"}`
///
/// Security invariants enforced on every caller (CLI, native-host, MCP, SSH bridge):
/// - Unix: parent dir created/enforced `0o700` (not symlink); atomic temp file created with
///   `O_CREAT | O_EXCL` + `mode(0o600)`, `sync_all()`, atomic `rename`, post-rename `0o600`.
///   On `load()`, rejects symlinks, non-regular files, and any `(mode & 0o077) != 0`.
/// - Windows: atomic sibling temp file + `icacls.exe /inheritance:r /grant:r "<principal>:(F)"`
///   via [`format_windows_acl_principal`] (`USERDOMAIN`, `USERNAME`), failing closed on error
///   (zero `unsafe`).
/// - All serialized JSON and decoded key buffers live in `Zeroizing<...>` and wipe on drop.
#[derive(Debug, Clone)]
pub struct PairedCredentialFile {
    path: PathBuf,
}

impl PairedCredentialFile {
    /// Wrap an explicit filesystem path as a persisted pairing credentials file.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Construct a [`PairedCredentialFile`] at `<config_dir>/basepass/<filename>`.
    pub fn default_for(filename: &str) -> Result<Self, IpcTransportError> {
        Ok(Self::new(default_client_credentials_path(filename)?))
    }

    /// Return the underlying file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load persisted [`ClientCredentials`] from disk.
    ///
    /// Returns `Ok(None)` when the credentials file does not exist. Fails closed on symlinks,
    /// non-regular files, world/group-accessible Unix permissions, malformed JSON, wrong schema
    /// version, wrong KEM algorithm ID, empty labels, or wrong key/fingerprint lengths.
    pub fn load(&self) -> Result<Option<ClientCredentials>, IpcTransportError> {
        match fs::symlink_metadata(&self.path) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(IpcTransportError::Io(err)),
        }

        verify_existing_secure_file(&self.path, MAX_CREDENTIAL_FILE_BYTES)?;

        let raw = read_file_bounded_zeroizing(&self.path, MAX_CREDENTIAL_FILE_BYTES)?;
        let stored: StoredPairingFile = serde_json::from_slice(raw.as_slice()).map_err(|err| {
            IpcTransportError::Credentials(format!("failed to parse pairing credentials: {err}"))
        })?;

        stored.into_client_credentials()
    }

    /// Atomically persist [`ClientCredentials`] to disk with owner-only permissions.
    pub fn save(&self, creds: &ClientCredentials) -> Result<(), IpcTransportError> {
        if creds.label.trim().is_empty() {
            return Err(IpcTransportError::Credentials(
                "client label must not be empty".into(),
            ));
        }

        let stored = StoredPairingFile::from_client_credentials(creds);
        let serialized = Zeroizing::new(serde_json::to_vec_pretty(&stored).map_err(|err| {
            IpcTransportError::Credentials(format!(
                "failed to serialize pairing credentials: {err}"
            ))
        })?);

        write_secure_file_atomic(&self.path, serialized.as_slice())
    }

    /// Delete the persisted credentials file if present (idempotent on `NotFound`).
    pub fn delete(&self) -> Result<(), IpcTransportError> {
        delete_secure_file(&self.path)
    }
}

/// Cross-platform pure helper formatting Windows `icacls.exe` principal
/// (`"{domain}\\{user}"` or `"{user}"`).
#[must_use]
pub fn format_windows_acl_principal(
    domain: Option<&str>,
    username: Option<&str>,
) -> Option<String> {
    let user = username?.trim();
    if user.is_empty() {
        return None;
    }
    match domain.map(str::trim).filter(|d| !d.is_empty()) {
        Some(dom) => Some(format!("{dom}\\{user}")),
        None => Some(user.to_owned()),
    }
}

/// On-disk JSON representation of [`ClientCredentials`].
///
/// All secret fields are wiped on drop and redacted in [`fmt::Debug`].
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredPairingFile {
    v: u16,
    kem_alg_id: u8,
    #[zeroize(skip)]
    client_id: Uuid,
    label: String,
    pairing_key_b64: String,
    server_ek_fingerprint_b64: String,
}

impl fmt::Debug for StoredPairingFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPairingFile")
            .field("v", &self.v)
            .field("kem_alg_id", &self.kem_alg_id)
            .field("client_id", &self.client_id)
            .field("label", &self.label)
            .field("pairing_key_b64", &"<REDACTED>")
            .field("server_ek_fingerprint_b64", &self.server_ek_fingerprint_b64)
            .finish()
    }
}

impl StoredPairingFile {
    fn from_client_credentials(creds: &ClientCredentials) -> Self {
        Self {
            v: PAIRING_FILE_VERSION,
            kem_alg_id: KEM_ALG_XWING_V1,
            client_id: creds.client_id,
            label: creds.label.clone(),
            pairing_key_b64: STANDARD_NO_PAD.encode(creds.pairing_key.expose_bytes()),
            server_ek_fingerprint_b64: STANDARD_NO_PAD.encode(creds.server_ek_fingerprint),
        }
    }

    fn into_client_credentials(self) -> Result<Option<ClientCredentials>, IpcTransportError> {
        if self.v != PAIRING_FILE_VERSION {
            return Err(IpcTransportError::Credentials(format!(
                "unsupported pairing credentials schema version {}",
                self.v
            )));
        }
        if self.kem_alg_id != KEM_ALG_XWING_V1 {
            return Err(IpcTransportError::Credentials(format!(
                "unsupported KEM algorithm id 0x{:02x} (expected X-Wing 0x{:02x})",
                self.kem_alg_id, KEM_ALG_XWING_V1
            )));
        }
        if self.label.trim().is_empty() {
            return Err(IpcTransportError::Credentials(
                "pairing credentials label must not be empty".into(),
            ));
        }

        let key_bytes =
            Zeroizing::new(STANDARD_NO_PAD.decode(&self.pairing_key_b64).map_err(|_| {
                IpcTransportError::Credentials("invalid base64 encoding for pairing_key_b64".into())
            })?);
        let mut key_arr = Zeroizing::new([0u8; 32]);
        if key_bytes.len() != 32 {
            return Err(IpcTransportError::Credentials(format!(
                "pairing key must be 32 bytes, got {}",
                key_bytes.len()
            )));
        }
        key_arr.copy_from_slice(&key_bytes);

        let fp_bytes = STANDARD_NO_PAD
            .decode(&self.server_ek_fingerprint_b64)
            .map_err(|_| {
                IpcTransportError::Credentials(
                    "invalid base64 encoding for server_ek_fingerprint_b64".into(),
                )
            })?;
        let server_ek_fingerprint: [u8; 32] = fp_bytes.try_into().map_err(|v: Vec<u8>| {
            IpcTransportError::Credentials(format!(
                "server_ek_fingerprint must be 32 bytes, got {}",
                v.len()
            ))
        })?;

        Ok(Some(ClientCredentials {
            client_id: self.client_id,
            label: self.label.clone(),
            pairing_key: PairingKey::from_bytes(*key_arr),
            server_ek_fingerprint,
        }))
    }
}

/// Ensure a parent configuration directory exists, is not a symlink, and on Unix is owned
/// by the current effective UID with strict `0o700` permissions.
pub(crate) fn ensure_secure_config_dir(dir: &Path) -> Result<(), IpcTransportError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::fs::{DirBuilder, Permissions};
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        if !dir.exists() {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
        }

        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(IpcTransportError::Credentials(
                "IPC credentials directory must be a real directory, not a symlink".into(),
            ));
        }

        let expected_uid = nix::unistd::geteuid().as_raw();
        if meta.uid() != expected_uid {
            return Err(IpcTransportError::Credentials(
                "IPC credentials directory is not owned by the current user".into(),
            ));
        }

        if (meta.mode() & 0o777) != 0o700 {
            fs::set_permissions(dir, Permissions::from_mode(0o700))?;
        }
    }

    #[cfg(not(unix))]
    {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(IpcTransportError::Credentials(
                "IPC credentials directory must be a real directory, not a symlink".into(),
            ));
        }
        #[cfg(windows)]
        {
            tighten_windows_file_acl(dir)?;
        }
    }

    Ok(())
}

/// Verify that an existing sensitive IPC file is a regular file (never a symlink), within
/// `max_bytes`, and on Unix is restricted to owner-only permissions (`(mode & 0o077) == 0`).
pub(crate) fn verify_existing_secure_file(
    path: &Path,
    max_bytes: u64,
) -> Result<(), IpcTransportError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(IpcTransportError::Credentials(
            "refusing to read IPC file through a symlink".into(),
        ));
    }
    if !meta.is_file() {
        return Err(IpcTransportError::Credentials(
            "IPC file path must point to a regular file".into(),
        ));
    }
    if meta.len() > max_bytes {
        return Err(IpcTransportError::Credentials(format!(
            "IPC file exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let expected_uid = nix::unistd::geteuid().as_raw();
        if meta.uid() != expected_uid {
            return Err(IpcTransportError::Credentials(
                "refusing to load IPC file not owned by the current user".into(),
            ));
        }

        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(IpcTransportError::Credentials(format!(
                "refusing to load IPC file with insecure permissions 0o{mode:03o} (expected 0o600)"
            )));
        }
    }

    Ok(())
}

/// Read a file into a [`Zeroizing`] buffer while enforcing an upper bound on bytes read,
/// refusing symlinks (`O_NOFOLLOW` on Unix) and re-checking open-FD ownership/permissions.
pub(crate) fn read_file_bounded_zeroizing(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, IpcTransportError> {
    let file = {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(path)?
    };
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IpcTransportError::Credentials(
            "IPC file path must point to a regular non-symlink file".into(),
        ));
    }
    if meta.len() > max_bytes {
        return Err(IpcTransportError::Credentials(format!(
            "IPC file exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let expected_uid = nix::unistd::geteuid().as_raw();
        if meta.uid() != expected_uid {
            return Err(IpcTransportError::Credentials(
                "refusing to read IPC file not owned by the current user".into(),
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(IpcTransportError::Credentials(format!(
                "refusing to read IPC file with insecure permissions 0o{mode:03o} (expected 0o600)"
            )));
        }
    }

    let mut buf = Zeroizing::new(Vec::new());
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(IpcTransportError::Credentials(format!(
            "IPC file exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

/// Atomically write `bytes` to `path` via a randomly named sibling temp file with owner-only
/// permissions (`0o600` on Unix; protected user-only `icacls.exe` DACL on Windows).
pub(crate) fn write_secure_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), IpcTransportError> {
    let parent = path.parent().ok_or_else(|| {
        IpcTransportError::Credentials("IPC file path has no parent directory".into())
    })?;
    ensure_secure_config_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(IpcTransportError::Credentials(
                "refusing to overwrite an IPC file symlink".into(),
            ));
        }
        if !meta.is_file() {
            return Err(IpcTransportError::Credentials(
                "IPC file target exists and is not a regular file".into(),
            ));
        }
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("ipc-file");

    let (tmp_path, mut tmp_file) = create_unique_secure_temp_file(parent, base_name)?;

    let write_res = (|| -> Result<(), IpcTransportError> {
        // Tighten ACL before writing secret bytes on Windows so no window exists with inherited ACLs.
        #[cfg(windows)]
        tighten_file_permissions(&tmp_path)?;

        tmp_file.write_all(bytes)?;
        tmp_file.sync_all()?;
        drop(tmp_file);

        tighten_file_permissions(&tmp_path)?;
        fs::rename(&tmp_path, path)?;
        tighten_file_permissions(path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Delete a file if present, rejecting symlinks and treating `NotFound` as success.
pub(crate) fn delete_secure_file(path: &Path) -> Result<(), IpcTransportError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(IpcTransportError::Credentials(
                    "refusing to delete an IPC file symlink".into(),
                ));
            }
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(IpcTransportError::Io(err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(IpcTransportError::Io(err)),
    }
}

/// Create a fresh sibling temporary file using `O_CREAT | O_EXCL` (`create_new(true)`)
/// and owner-only `0o600` mode on Unix.
fn create_unique_secure_temp_file(
    parent: &Path,
    base_name: &str,
) -> Result<(PathBuf, fs::File), IpcTransportError> {
    for _ in 0..MAX_TEMP_FILE_ATTEMPTS {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|err| {
            IpcTransportError::Credentials(format!(
                "CSPRNG failed while creating IPC temp file: {err}"
            ))
        })?;

        let suffix = encode_lower_hex(&nonce);
        let candidate = parent.join(format!(".{base_name}.tmp.{suffix}"));

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(IpcTransportError::Io(err)),
        }
    }

    Err(IpcTransportError::Credentials(
        "exhausted attempts to allocate unique temporary IPC file".into(),
    ))
}

/// Enforce owner-only filesystem permissions on `path`.
fn tighten_file_permissions(path: &Path) -> Result<(), IpcTransportError> {
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    #[cfg(windows)]
    {
        tighten_windows_file_acl(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Apply a protected user-only DACL via `%SystemRoot%\System32\icacls.exe` pinned to the
/// current process token user SID (never spoofable `USERNAME`/`USERDOMAIN` env vars or `PATH`).
///
/// Fails closed if the current user SID cannot be queried or `icacls.exe` exits non-zero.
#[cfg(windows)]
fn tighten_windows_file_acl(path: &Path) -> Result<(), IpcTransportError> {
    use std::process::Command;

    let sid = crate::ipc::security::current_process_user_sid_string()?;
    let icacls_path = PathBuf::from(
        std::env::var_os("SystemRoot").unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows")),
    )
    .join(r"System32\icacls.exe");

    let grant = format!("*{sid}:(F)");
    let output = Command::new(&icacls_path)
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(&grant)
        .output()
        .map_err(|err| {
            IpcTransportError::SecuritySetup(format!("failed to invoke icacls.exe: {err}"))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(IpcTransportError::SecuritySetup(format!(
            "icacls.exe failed with status {}: {}",
            output.status,
            stderr.trim()
        )));
    }

    Ok(())
}

/// Encode bytes as lowercase hex without requiring the `hex` crate.
fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_pairing_file_debug_redacts_secret_key() {
        let stored = StoredPairingFile {
            v: PAIRING_FILE_VERSION,
            kem_alg_id: KEM_ALG_XWING_V1,
            client_id: Uuid::from_u128(0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00),
            label: "unit-test-client".into(),
            pairing_key_b64: "SUPER_SECRET_PAIRING_KEY_MATERIAL_DO_NOT_LEAK".into(),
            server_ek_fingerprint_b64: "PUBLIC_FINGERPRINT".into(),
        };

        let dbg = format!("{stored:?}");
        assert!(dbg.contains("<REDACTED>"));
        assert!(!dbg.contains("SUPER_SECRET_PAIRING_KEY_MATERIAL"));
        assert!(dbg.contains("unit-test-client"));
    }

    #[test]
    fn validate_config_filename_rejects_traversal() {
        assert!(validate_config_filename("").is_err());
        assert!(validate_config_filename(".").is_err());
        assert!(validate_config_filename("..").is_err());
        assert!(validate_config_filename("../escape.json").is_err());
        assert!(validate_config_filename("sub/file.json").is_err());
        assert!(validate_config_filename("sub\\file.json").is_err());
        assert!(validate_config_filename("cli-ipc-pairing.json").is_ok());
    }
}
