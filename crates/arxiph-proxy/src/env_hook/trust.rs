// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Direnv-style cryptographic trust approval store for `.arxiph` manifests.
//!
//! Security invariants:
//! - Every `.arxiph` file MUST be explicitly approved (`allow_manifest`) before `arx hook eval`
//!   exports any variable from it.
//! - Trust entries bind the canonical `.arxiph` path to the BLAKE3 hash of its exact raw bytes;
//!   any content modification invalidates approval until the user re-approves.
//! - Manifest bytes are read once (refusing symlinks and oversized files), hashed, checked in
//!   constant time, and parsed from that exact buffer (no path TOCTOU).
//! - The trust store file is written atomically via a unique `0o600` sibling temp file
//!   (`create_new(true)`) inside a `0o700` directory, refusing symlinks and insecure permissions.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use super::ArxiphProjectManifest;
use super::policy::validate_manifest;

/// Maximum allowed byte size of a `.arxiph` project manifest file (64 KiB).
pub const MAX_ARXIPH_MANIFEST_BYTES: u64 = 64 * 1024;
/// Maximum allowed byte size of the hook trust-approval store JSON file (1 MiB).
const MAX_TRUST_STORE_BYTES: u64 = 1024 * 1024;
/// Schema version for the on-disk hook trust store JSON file.
const TRUST_STORE_VERSION: u8 = 1;
/// Default filename for the trust-approval store inside the Arxiph data directory.
pub const HOOK_TRUST_STORE_FILENAME: &str = "hook-allowlist.json";

/// Trust evaluation outcome for a directory's `.arxiph` manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookTrustStatus {
    /// No `.arxiph` file was found for the directory.
    NoManifest,
    /// The `.arxiph` file's canonical path and BLAKE3 hash match an explicit approval.
    Approved,
    /// The `.arxiph` file has never been approved.
    Untrusted,
    /// The `.arxiph` file was previously approved, but its contents have changed since approval.
    Modified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustStoreFile {
    version: u8,
    /// Map from canonical `.arxiph` file path -> 64-char lowercase hex BLAKE3 digest.
    allowed: BTreeMap<String, String>,
}

impl Default for TrustStoreFile {
    fn default() -> Self {
        Self {
            version: TRUST_STORE_VERSION,
            allowed: BTreeMap::new(),
        }
    }
}

/// Persistent owner-only store of approved `.arxiph` manifest hashes.
#[derive(Debug, Clone)]
pub struct HookTrustStore {
    path: PathBuf,
    allowed_ca_dir: Option<PathBuf>,
}

impl HookTrustStore {
    /// Construct a trust store backed by `path` (defaulting `allowed_ca_dir` to `<parent>/ca`).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let allowed_ca_dir = path.parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.join("ca"));
        Self {
            path,
            allowed_ca_dir,
        }
    }

    /// Construct a trust store inside an Arxiph local data directory (`<data_dir>/hook-allowlist.json`
    /// with allowed CA directory `<data_dir>/ca`).
    #[must_use]
    pub fn in_data_dir(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join(HOOK_TRUST_STORE_FILENAME),
            allowed_ca_dir: Some(data_dir.join("ca")),
        }
    }

    /// Override the Arxiph CA directory allowed for `ca = ...` entries in `.arxiph` manifests.
    #[must_use]
    pub fn with_allowed_ca_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.allowed_ca_dir = dir;
        self
    }

    /// Path to the on-disk trust store file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Directory containing Arxiph-owned local CA PEM files accepted by `.arxiph` manifests.
    #[must_use]
    pub fn allowed_ca_dir(&self) -> Option<&Path> {
        self.allowed_ca_dir.as_deref()
    }

    /// Check whether `(canonical_path, blake3_hex)` matches an approved entry.
    pub fn check_hash(
        &self,
        canonical_path: &Path,
        blake3_hex: &str,
    ) -> Result<HookTrustStatus, String> {
        let store = self.load_store_file()?;
        let key = canonical_path.to_string_lossy();
        let Some(expected) = store.allowed.get(key.as_ref()) else {
            return Ok(HookTrustStatus::Untrusted);
        };
        let matches = expected.len() == blake3_hex.len()
            && bool::from(expected.as_bytes().ct_eq(blake3_hex.as_bytes()));
        if matches {
            Ok(HookTrustStatus::Approved)
        } else {
            Ok(HookTrustStatus::Modified)
        }
    }

    /// Read, hash, and check the trust status of a `.arxiph` file on disk.
    pub fn check_manifest(
        &self,
        manifest_path: &Path,
    ) -> Result<(PathBuf, HookTrustStatus, String), String> {
        let (canonical, _raw, hash) = read_and_hash_manifest(manifest_path)?;
        let status = self.check_hash(&canonical, &hash)?;
        Ok((canonical, status, hash))
    }

    /// Validate and approve a `.arxiph` file by recording its canonical path and BLAKE3 hash.
    ///
    /// Fails closed if the file is a symlink, cannot be parsed, or violates manifest policy
    /// (forbidden env vars, non-loopback proxy/endpoints, or unauthorized CA path).
    pub fn allow_manifest(&self, manifest_path: &Path) -> Result<(PathBuf, String), String> {
        let (canonical, raw_bytes, hash) = read_and_hash_manifest(manifest_path)?;
        let raw_str = std::str::from_utf8(&raw_bytes).map_err(|e| {
            format!(
                "manifest '{}' is not valid UTF-8: {e}",
                canonical.display()
            )
        })?;
        let manifest = ArxiphProjectManifest::parse(raw_str)?;
        validate_manifest(&manifest, self.allowed_ca_dir())?;

        let mut store = self.load_store_file()?;
        store
            .allowed
            .insert(canonical.to_string_lossy().into_owned(), hash.clone());
        self.save_store_file(&store)?;
        Ok((canonical, hash))
    }

    /// Revoke approval for `manifest_path`. Returns `true` if a previously approved entry existed.
    pub fn deny_manifest(&self, manifest_path: &Path) -> Result<bool, String> {
        let canonical = fs::canonicalize(manifest_path).unwrap_or_else(|_| manifest_path.to_path_buf());
        let mut store = self.load_store_file()?;
        let removed = store
            .allowed
            .remove(canonical.to_string_lossy().as_ref())
            .is_some();
        if removed {
            self.save_store_file(&store)?;
        }
        Ok(removed)
    }

    /// Read, verify BLAKE3 approval, parse, and validate `manifest_path` in one step (no TOCTOU).
    pub fn load_approved_env_map(
        &self,
        manifest_path: &Path,
    ) -> Result<BTreeMap<String, String>, String> {
        let (canonical, raw_bytes, hash) = read_and_hash_manifest(manifest_path)?;
        match self.check_hash(&canonical, &hash)? {
            HookTrustStatus::Approved => {}
            HookTrustStatus::Untrusted => {
                return Err(format!(
                    ".arxiph manifest '{}' is not approved; run `arx hook allow` to trust it",
                    canonical.display()
                ));
            }
            HookTrustStatus::Modified => {
                return Err(format!(
                    ".arxiph manifest '{}' changed since approval; run `arx hook allow` to re-approve it",
                    canonical.display()
                ));
            }
            HookTrustStatus::NoManifest => {
                return Err(format!(
                    "no .arxiph manifest found at '{}'",
                    canonical.display()
                ));
            }
        }
        let raw_str = std::str::from_utf8(&raw_bytes).map_err(|e| {
            format!(
                "manifest '{}' is not valid UTF-8: {e}",
                canonical.display()
            )
        })?;
        let manifest = ArxiphProjectManifest::parse(raw_str)?;
        manifest.to_validated_env_map(self.allowed_ca_dir())
    }

    fn load_store_file(&self) -> Result<TrustStoreFile, String> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(TrustStoreFile::default()),
            Err(err) => {
                return Err(format!(
                    "failed inspecting hook trust store '{}': {err}",
                    self.path.display()
                ));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing to read hook trust store '{}': must be a regular non-symlink file",
                self.path.display()
            ));
        }
        if meta.len() > MAX_TRUST_STORE_BYTES {
            return Err(format!(
                "hook trust store '{}' exceeds maximum {MAX_TRUST_STORE_BYTES} bytes",
                self.path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "refusing to load hook trust store '{}' with insecure permissions 0o{mode:03o} (expected 0o600)",
                    self.path.display()
                ));
            }
        }
        let raw = read_regular_file_bounded(&self.path, MAX_TRUST_STORE_BYTES)?;
        let parsed: TrustStoreFile = serde_json::from_slice(&raw).map_err(|e| {
            format!(
                "failed to parse hook trust store '{}': {e}",
                self.path.display()
            )
        })?;
        if parsed.version != TRUST_STORE_VERSION {
            return Err(format!(
                "unsupported hook trust store schema version {}",
                parsed.version
            ));
        }
        Ok(parsed)
    }

    fn save_store_file(&self, store: &TrustStoreFile) -> Result<(), String> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                format!(
                    "hook trust store path '{}' has no parent directory",
                    self.path.display()
                )
            })?;
        ensure_owner_only_dir(parent)?;

        if let Ok(existing) = fs::symlink_metadata(&self.path)
            && (existing.file_type().is_symlink() || !existing.is_file())
        {
            return Err(format!(
                "refusing to overwrite non-regular hook trust store '{}'",
                self.path.display()
            ));
        }

        let payload = serde_json::to_vec_pretty(store)
            .map_err(|e| format!("failed to serialize hook trust store: {e}"))?;

        let mut rand_bytes = [0u8; 12];
        getrandom::fill(&mut rand_bytes)
            .map_err(|e| format!("failed generating temp file entropy: {e}"))?;
        let mut suffix = String::with_capacity(24);
        for b in rand_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix, "{b:02x}");
        }
        let tmp_path = parent.join(format!(".hook-allowlist.{suffix}.tmp"));

        let write_result = (|| -> Result<(), String> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path).map_err(|e| {
                format!(
                    "failed creating temp trust store '{}': {e}",
                    tmp_path.display()
                )
            })?;
            file.write_all(&payload)
                .map_err(|e| format!("failed writing temp trust store: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("failed syncing temp trust store: {e}"))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "failed finalizing hook trust store '{}': {err}",
                self.path.display()
            ));
        }
        Ok(())
    }
}

/// Read a `.arxiph` manifest file once (refusing symlinks and oversized files), canonicalize its
/// path, and compute its lowercase hex BLAKE3 digest.
pub(crate) fn read_and_hash_manifest(path: &Path) -> Result<(PathBuf, Vec<u8>, String), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to evaluate symlinked .arxiph file '{}'",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "refusing to evaluate non-regular .arxiph path '{}'",
            path.display()
        ));
    }
    if meta.len() > MAX_ARXIPH_MANIFEST_BYTES {
        return Err(format!(
            ".arxiph file '{}' exceeds maximum {MAX_ARXIPH_MANIFEST_BYTES} bytes",
            path.display()
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|e| format!("failed to canonicalize {}: {e}", path.display()))?;
    let bytes = read_regular_file_bounded(&canonical, MAX_ARXIPH_MANIFEST_BYTES)?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    Ok((canonical, bytes, hash))
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "'{}' exceeds maximum {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

fn ensure_owner_only_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(dir)
                .map_err(|e| format!("failed creating '{}': {e}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("failed inspecting '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "trust store directory '{}' must be a real directory (not a symlink)",
                dir.display()
            ));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed setting 0o700 on '{}': {e}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        if !dir.exists() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("failed creating '{}': {e}", dir.display()))?;
        }
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("failed inspecting '{}': {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "trust store directory '{}' must be a real directory (not a symlink)",
                dir.display()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_detects_modifications_rejects_hostile_manifests_and_enforces_0600() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let data_dir = tmp.path().join("state");
        let store = HookTrustStore::in_data_dir(&data_dir);
        let manifest_path = tmp.path().join(".arxiph");
        fs::write(
            &manifest_path,
            "seat = claude-code\n[env]\nOPENAI_API_KEY = cx://Work/OpenAI/key\n",
        )
        .unwrap();

        // Untrusted by default.
        let (_, status, _) = store.check_manifest(&manifest_path).unwrap();
        assert_eq!(status, HookTrustStatus::Untrusted);

        // Approving records canonical path + BLAKE3 hash at 0o600.
        let (_, hash1) = store.allow_manifest(&manifest_path).unwrap();
        assert_eq!(hash1.len(), 64);
        let (_, status_after, _) = store.check_manifest(&manifest_path).unwrap();
        assert_eq!(status_after, HookTrustStatus::Approved);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "trust store must be created with 0o600");
        }

        // Modifying a single byte invalidates trust immediately.
        fs::write(
            &manifest_path,
            "seat = claude-code\n[env]\nOPENAI_API_KEY = cx://Work/OpenAI/key2\n",
        )
        .unwrap();
        let (_, status_mod, _) = store.check_manifest(&manifest_path).unwrap();
        assert_eq!(status_mod, HookTrustStatus::Modified);

        // Hostile manifest containing PROMPT_COMMAND or LD_PRELOAD cannot even be approved.
        fs::write(
            &manifest_path,
            "[env]\nPROMPT_COMMAND = touch /tmp/pwn\nLD_PRELOAD = /tmp/evil.so\n",
        )
        .unwrap();
        assert!(store.allow_manifest(&manifest_path).is_err());

        // Deny removes approval cleanly.
        assert!(store.deny_manifest(&manifest_path).unwrap());
        assert!(!store.deny_manifest(&manifest_path).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn insecure_trust_store_permissions_fail_closed() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let store = HookTrustStore::in_data_dir(&tmp.path().join("state"));
        let manifest_path = tmp.path().join(".arxiph");
        fs::write(&manifest_path, "[env]\nAPP_ENV = staging\n").unwrap();
        store.allow_manifest(&manifest_path).unwrap();

        fs::set_permissions(store.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            store.check_manifest(&manifest_path).is_err(),
            "world/group-readable trust store must fail closed"
        );
    }
}
