// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Structured diagnostic logging for `cipharx-app`: stderr + size-rotating owner-only log file
//! inside the CiphArx data directory (`<data_dir>/logs/cipharx.log`).
//!
//! Secret hygiene invariant: callers must never pass master passwords, recovery phrases, private
//! keys, invite tokens, or bearer tokens to tracing macros; only non-secret metadata (byte lengths,
//! OSStatus codes, error categories, loopback bind addresses, and window state transitions) is
//! emitted.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Maximum bytes per active log file before rotation (`2 MiB`).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// Number of rotated backup log files retained (`cipharx.log.1` .. `cipharx.log.3`).
pub const DEFAULT_MAX_ROTATED_FILES: usize = 3;

/// Default tracing filter when `RUST_LOG` is unset.
pub const DEFAULT_LOG_FILTER: &str = "info,cipharx_app=info,cipharx_store=info,cipharx_platform=info,cipharx_mcp=info,privatebase=info";

static INIT_ONCE: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Resolve the active log file path (`<data_dir>/logs/cipharx.log`), honoring `CIPHARX_DATA_DIR`.
#[must_use]
pub fn default_log_file_path() -> PathBuf {
    let base = cipharx_platform::default_personal_vault_path();
    let data_dir = base
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    data_dir.join("logs").join("cipharx.log")
}

/// Initialize global tracing once (stderr + size-rotating log file under the CiphArx data dir).
///
/// Safe to call multiple times; subsequent calls return the previously initialized log path.
/// Never fails hard if the log file cannot be opened (falls back to stderr-only logging).
pub fn init_logging() -> Option<PathBuf> {
    INIT_ONCE
        .get_or_init(|| init_logging_at(&default_log_file_path()))
        .clone()
}

fn init_logging_at(log_path: &Path) -> Option<PathBuf> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));

    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(io::stderr)
        .with_target(true)
        .compact();

    match RotatingLogSink::open(log_path, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_ROTATED_FILES) {
        Ok(sink) => {
            let file_layer = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_target(true)
                .with_writer(sink);
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .with(file_layer)
                .try_init();
            Some(log_path.to_path_buf())
        }
        Err(_) => {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .try_init();
            None
        }
    }
}

struct RotatingLogInner {
    path: PathBuf,
    file: File,
    written: u64,
    max_bytes: u64,
    max_backups: usize,
}

impl RotatingLogInner {
    fn open(path: &Path, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let file = open_log_file(path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path: path.to_path_buf(),
            file,
            written,
            max_bytes: max_bytes.max(1024),
            max_backups,
        })
    }

    fn rotate_if_needed(&mut self, incoming: usize) -> io::Result<()> {
        if self.written.saturating_add(incoming as u64) <= self.max_bytes {
            return Ok(());
        }
        let _ = self.file.flush();
        if self.max_backups > 0 {
            for idx in (1..=self.max_backups).rev() {
                let dst = backup_path(&self.path, idx);
                if idx == self.max_backups {
                    let _ = fs::remove_file(&dst);
                }
                if idx > 1 {
                    let src = backup_path(&self.path, idx - 1);
                    if src.exists() {
                        let _ = fs::rename(&src, &dst);
                    }
                }
            }
            let first_backup = backup_path(&self.path, 1);
            let _ = fs::rename(&self.path, &first_backup);
        } else {
            let _ = fs::remove_file(&self.path);
        }
        self.file = open_log_file(&self.path)?;
        self.written = 0;
        Ok(())
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = self.rotate_if_needed(buf.len());
        let n = self.file.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush_file(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn open_log_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn backup_path(base: &Path, index: usize) -> PathBuf {
    let name = base
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cipharx.log");
    let rotated = format!("{name}.{index}");
    match base.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(rotated),
        _ => PathBuf::from(rotated),
    }
}

/// Cloneable thread-safe size-rotating log sink implementing `tracing_subscriber::fmt::MakeWriter`.
#[derive(Clone)]
pub struct RotatingLogSink {
    inner: Arc<Mutex<RotatingLogInner>>,
}

impl RotatingLogSink {
    /// Open or create a rotating log file at `path`.
    pub fn open(path: &Path, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        let inner = RotatingLogInner::open(path, max_bytes, max_backups)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }
}

/// Per-event writer guard referencing [`RotatingLogSink`].
pub struct RotatingLogGuard {
    inner: Arc<Mutex<RotatingLogInner>>,
}

impl Write for RotatingLogGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.flush_file()
    }
}

impl<'a> MakeWriter<'a> for RotatingLogSink {
    type Writer = RotatingLogGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingLogGuard {
            inner: Arc::clone(&self.inner),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_log_sink_creates_rotates_and_restricts_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("logs").join("cipharx.log");
        let sink = RotatingLogSink::open(&log_path, 1024, 2).expect("open rotating log");

        let chunk = "cipharx diagnostic line without secrets\n".repeat(40);
        for _ in 0..3 {
            let mut w = sink.make_writer();
            w.write_all(chunk.as_bytes()).expect("write");
            w.flush().expect("flush");
        }

        assert!(log_path.is_file(), "active log file must exist");
        assert!(
            backup_path(&log_path, 1).is_file(),
            "first rotated backup must exist"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&log_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "log file must be owner-readable/writable only");
        }
    }
}
