// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Where the running app lives, how its payload is unpacked next to it, and the swap.
//!
//! | Platform | Payload (release asset) | Install kind | Swap |
//! | --- | --- | --- | --- |
//! | macOS arm64 | `Arxiph-macos-arm64.app.tar.gz` (`Arxiph.app/`) | [`InstallKind::MacBundle`] | codesign + Gatekeeper check of the staged bundle, then one atomic directory exchange (`renamex_np(RENAME_SWAP)`) |
//! | Linux AppImage | `Arxiph-linux-<arch>.AppImage` | [`InstallKind::AppImage`] | `rename(2)` over `$APPIMAGE` |
//! | Linux tarball | `Arxiph-linux-<arch>.tar.gz` (`arxiph/arxiph-app`, `arxiph/arx`) | [`InstallKind::Portable`] | `rename(2)` per binary |
//! | Windows | `Arxiph-windows-<arch>.zip` (`Arxiph/arxiph-app.exe`, `Arxiph/arx.exe`) | [`InstallKind::Portable`] | at restart: running exe renamed to `.old` (allowed while it runs), staged exe renamed in; `.old` removed on next launch |
//!
//! Distro packages (`/usr`, Flatpak, Snap, Nix) are [`InstallKind::Unsupported`]: the package
//! manager owns those files. Everything is staged beside its target (same filesystem, so the
//! final step is a rename) and only after the payload's signatures verified; a failed swap is
//! rolled back, so the app on disk is always either the old or the new complete build.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use crate::UpdateError;
use crate::manifest::current_unix_secs;
use crate::staged_integrity::{self, StagedEntryDigest};

/// Apple Developer ID team that must have signed a macOS update.
pub const APPLE_TEAM_ID: &str = "8H548FVL95";
/// Bundle identifier of the macOS app.
pub const MACOS_BUNDLE_ID: &str = "com.arxiph.macos";

/// Atomically exchange two paths (both must exist). Supplied by the platform crate, which may
/// use OS calls; `Err(Unsupported)` makes [`apply`] fall back to a rename pair with rollback.
pub type ExchangeFn = fn(&Path, &Path) -> io::Result<()>;

/// How the running copy of Arxiph was installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallKind {
    /// `…/Arxiph.app` (macOS).
    MacBundle { bundle: PathBuf },
    /// A Linux AppImage at `appimage` (`$APPIMAGE`).
    AppImage { appimage: PathBuf },
    /// Loose binaries in `dir` (Linux tarball, Windows zip): `app` is the running executable's
    /// file name; `arx` the CLI beside it.
    Portable { dir: PathBuf, app: String },
    /// This copy can't update itself (package manager, dev build, …).
    Unsupported { reason: String },
}

/// Detect the install kind of the running process.
#[must_use]
pub fn detect_current() -> InstallKind {
    let exe = match std::env::current_exe().and_then(|p| p.canonicalize()) {
        Ok(exe) => exe,
        Err(err) => {
            return InstallKind::Unsupported {
                reason: format!("cannot locate the running app: {err}"),
            };
        }
    };
    let appimage = std::env::var_os("APPIMAGE").map(PathBuf::from);
    let sandboxed = std::env::var_os("FLATPAK_ID").is_some() || std::env::var_os("SNAP").is_some();
    detect(&exe, appimage.as_deref(), sandboxed)
}

/// Pure detection from the executable path (and, on Linux, `$APPIMAGE` / sandbox markers).
#[must_use]
pub fn detect(exe: &Path, appimage: Option<&Path>, sandboxed: bool) -> InstallKind {
    let unsupported = |reason: &str| InstallKind::Unsupported {
        reason: reason.to_owned(),
    };
    if cfg!(target_os = "macos") {
        let bundle = exe
            .parent()
            .filter(|p| p.ends_with("Contents/MacOS"))
            .and_then(Path::parent)
            .and_then(Path::parent)
            .filter(|p| p.extension().is_some_and(|e| e == "app"));
        return match bundle {
            Some(bundle) => InstallKind::MacBundle {
                bundle: bundle.to_path_buf(),
            },
            None => unsupported("Arxiph is not running from an app bundle"),
        };
    }
    if cfg!(target_os = "linux") {
        if sandboxed {
            return unsupported("Arxiph was installed as a Flatpak or Snap; update it there");
        }
        if let Some(appimage) = appimage {
            return InstallKind::AppImage {
                appimage: appimage.to_path_buf(),
            };
        }
        if ["/usr/", "/nix/", "/snap/", "/gnu/"]
            .iter()
            .any(|p| exe.starts_with(p))
        {
            return unsupported("Arxiph was installed by a package manager; update it there");
        }
    }
    if !(cfg!(target_os = "linux") || cfg!(windows)) {
        return unsupported("self-update is not available on this platform");
    }
    match (exe.parent(), exe.file_name().and_then(|n| n.to_str())) {
        (Some(dir), Some(app)) => InstallKind::Portable {
            dir: dir.to_path_buf(),
            app: app.to_owned(),
        },
        _ => unsupported("cannot locate the running app"),
    }
}

/// `latest.json` platform key for this build and install kind.
#[must_use]
pub fn platform_key(kind: &InstallKind) -> Option<String> {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(windows) {
        "windows"
    } else {
        return None;
    };
    let arch = std::env::consts::ARCH;
    match kind {
        InstallKind::Unsupported { .. } => None,
        InstallKind::AppImage { .. } => Some(format!("{os}-{arch}-appimage")),
        InstallKind::MacBundle { .. } | InstallKind::Portable { .. } => {
            Some(format!("{os}-{arch}"))
        }
    }
}

impl InstallKind {
    /// Directory the update is staged in and swapped into.
    fn install_dir(&self) -> Option<&Path> {
        match self {
            Self::MacBundle { bundle } => bundle.parent(),
            Self::AppImage { appimage } => appimage.parent(),
            Self::Portable { dir, .. } => Some(dir),
            Self::Unsupported { .. } => None,
        }
    }

    /// Fail early (before downloading) when this user can't write where the app lives.
    pub fn check_writable(&self) -> Result<(), UpdateError> {
        if let Self::Unsupported { reason } = self {
            return Err(UpdateError::Unsupported(reason.clone()));
        }
        let Some(dir) = self.install_dir() else {
            return Err(UpdateError::Unsupported(
                "cannot locate the install folder".to_owned(),
            ));
        };
        let probe = dir.join(format!(".arxiph-update-probe-{}", std::process::id()));
        match File::create_new(&probe) {
            Ok(_) => {
                let _ = fs::remove_file(&probe);
                Ok(())
            }
            Err(err) => Err(UpdateError::Unsupported(format!(
                "Arxiph can't write to {} ({err}); download the update from arxiph.com",
                dir.display()
            ))),
        }
    }

    fn staging_dir(&self) -> Option<PathBuf> {
        self.install_dir().map(|d| d.join(STAGING_DIR))
    }
}

/// Hidden folder beside the install that holds an unpacked update until restart.
const STAGING_DIR: &str = ".arxiph-update";
/// Suffix of the pre-update copy of a running Windows executable.
const OLD_SUFFIX: &str = ".old";

/// An unpacked, verified update waiting for [`apply`].
#[derive(Clone, Debug)]
pub struct Staged {
    pub version: String,
    /// `(staged path, install path)`, applied in order.
    pub swaps: Vec<(PathBuf, PathBuf)>,
    /// What to start after the swap.
    pub relaunch: PathBuf,
    staging: PathBuf,
    directory: bool,
    /// Integrity digests captured at staging time and re-verified immediately before swap.
    expected_digests: Vec<StagedEntryDigest>,
    /// Optional manifest expiry bound re-checked immediately before swap.
    expires_at_unix_secs: Option<u64>,
}

/// Remove what an earlier update left behind (staging folder, Windows `.old` executables).
/// Runs at startup, before any check.
pub fn cleanup(kind: &InstallKind) {
    if let Some(staging) = kind.staging_dir()
        && staging.exists()
    {
        match fs::remove_dir_all(&staging) {
            Ok(()) => {
                tracing::info!(target: "arxiph_update", path = %staging.display(), "removed leftover update staging")
            }
            Err(err) => {
                tracing::warn!(target: "arxiph_update", path = %staging.display(), error = %err, "could not remove update staging")
            }
        }
    }
    if let InstallKind::Portable { dir, app } = kind {
        for name in [app.as_str(), arx_name()] {
            let old = dir.join(format!("{name}{OLD_SUFFIX}"));
            if old.exists() {
                let _ = fs::remove_file(&old);
            }
        }
    }
}

fn arx_name() -> &'static str {
    if cfg!(windows) { "arx.exe" } else { "arx" }
}

/// Unpack the verified `payload` beside the install. Replaces any earlier staging.
pub fn stage(kind: &InstallKind, payload: &Path, version: &str) -> Result<Staged, UpdateError> {
    stage_inner(kind, payload, None, version, None)
}

/// Unpack `payload` after re-verifying its SHA-256 against `expected_payload_sha256`, capture
/// per-entry digests of every staged file/bundle, and bind the manifest `expires_at_unix_secs`
/// so [`apply`] fails closed on TOCTOU modification or manifest expiry.
pub fn stage_verified(
    kind: &InstallKind,
    payload: &Path,
    expected_payload_sha256: &str,
    version: &str,
    expires_at_unix_secs: u64,
) -> Result<Staged, UpdateError> {
    stage_inner(
        kind,
        payload,
        Some(expected_payload_sha256),
        version,
        Some(expires_at_unix_secs),
    )
}

fn stage_inner(
    kind: &InstallKind,
    payload: &Path,
    expected_payload_sha256: Option<&str>,
    version: &str,
    expires_at_unix_secs: Option<u64>,
) -> Result<Staged, UpdateError> {
    if let Some(expected_sha) = expected_payload_sha256 {
        staged_integrity::verify_file_sha256_hex(payload, expected_sha)?;
    }
    let staging = kind
        .staging_dir()
        .ok_or_else(|| UpdateError::Unsupported("this install can't update itself".to_owned()))?;
    if let Ok(meta) = fs::symlink_metadata(&staging) {
        if meta.file_type().is_symlink() {
            fs::remove_file(&staging)?;
        } else if meta.file_type().is_dir() {
            fs::remove_dir_all(&staging)?;
        } else {
            fs::remove_file(&staging)?;
        }
    }
    fs::create_dir_all(&staging)?;
    staged_integrity::restrict_staging_dir(&staging)?;
    let mut staged = match kind {
        InstallKind::MacBundle { bundle } => {
            unpack_tar_gz(payload, &staging, "Arxiph.app", &Extract::Tree)?;
            let new_bundle = staging.join("Arxiph.app");
            if !new_bundle.join("Contents/Info.plist").is_file() {
                return Err(UpdateError::Install(
                    "payload has no Arxiph.app bundle".to_owned(),
                ));
            }
            verify_macos_signature(&new_bundle)?;
            Staged {
                version: version.to_owned(),
                swaps: vec![(new_bundle, bundle.clone())],
                relaunch: bundle.clone(),
                staging,
                directory: true,
                expected_digests: Vec::new(),
                expires_at_unix_secs,
            }
        }
        InstallKind::AppImage { appimage } => {
            let new = staging.join("Arxiph.AppImage");
            fs::copy(payload, &new)?;
            set_executable(&new)?;
            Staged {
                version: version.to_owned(),
                swaps: vec![(new, appimage.clone())],
                relaunch: appimage.clone(),
                staging,
                directory: false,
                expected_digests: Vec::new(),
                expires_at_unix_secs,
            }
        }
        InstallKind::Portable { dir, app } => {
            let wanted = [app.as_str(), arx_name()];
            if cfg!(windows) {
                unpack_zip(payload, &staging, "Arxiph", &wanted)?;
            } else {
                unpack_tar_gz(payload, &staging, "arxiph", &Extract::Files(&wanted))?;
            }
            let mut swaps = Vec::new();
            // CLI first, app last: the app is the file whose presence marks a finished update.
            for name in [arx_name(), app.as_str()] {
                let new = staging.join(name);
                if new.is_file() {
                    set_executable(&new)?;
                    swaps.push((new, dir.join(name)));
                }
            }
            if !swaps
                .iter()
                .any(|(_, target)| target.ends_with(app.as_str()))
            {
                return Err(UpdateError::Install(format!("payload has no {app}")));
            }
            Staged {
                version: version.to_owned(),
                swaps,
                relaunch: dir.join(app),
                staging,
                directory: false,
                expected_digests: Vec::new(),
                expires_at_unix_secs,
            }
        }
        InstallKind::Unsupported { reason } => {
            return Err(UpdateError::Unsupported(reason.clone()));
        }
    };
    let mut digests = Vec::with_capacity(staged.swaps.len());
    for (new_path, _) in &staged.swaps {
        digests.push(staged_integrity::compute_entry_digest(
            new_path,
            staged.directory,
        )?);
    }
    staged.expected_digests = digests;
    tracing::info!(target: "arxiph_update", version, staging = %staged.staging.display(), "update staged");
    Ok(staged)
}

/// Re-verify staged artifact integrity and manifest freshness, then swap the staged files in.
/// On any failure every completed swap is undone.
pub fn apply(staged: &Staged, exchange: ExchangeFn) -> Result<(), UpdateError> {
    if let Some(exp) = staged.expires_at_unix_secs
        && current_unix_secs() >= exp
    {
        return Err(UpdateError::Manifest(
            "staged update manifest has expired; re-check for updates".to_owned(),
        ));
    }
    staged_integrity::verify_staging_dir(&staged.staging)?;
    if staged.swaps.is_empty() || staged.swaps.len() != staged.expected_digests.len() {
        return Err(UpdateError::Integrity(
            "staged update is missing integrity digests".to_owned(),
        ));
    }
    for ((new, _), expected) in staged.swaps.iter().zip(staged.expected_digests.iter()) {
        staged_integrity::verify_entry_digest(new, expected)?;
        if staged.directory {
            verify_macos_signature(new)?;
        }
    }

    let mut done: Vec<(&Path, &Path, Undo)> = Vec::new();
    for (new, target) in &staged.swaps {
        match swap_one(new, target, staged, exchange) {
            Ok(undo) => done.push((new, target, undo)),
            Err(err) => {
                for (new, target, undo) in done.into_iter().rev() {
                    undo.run(new, target, exchange);
                }
                return Err(err);
            }
        }
    }
    tracing::info!(target: "arxiph_update", version = %staged.version, "update installed");
    Ok(())
}

enum Undo {
    /// `new` now holds the old content: exchange again.
    Exchange,
    /// Old content moved to this path; move it back over `target`.
    RenameBack(PathBuf),
}

impl Undo {
    fn run(self, new: &Path, target: &Path, exchange: ExchangeFn) {
        let result = match self {
            Self::Exchange => exchange(new, target),
            Self::RenameBack(old) => fs::rename(&old, target),
        };
        if let Err(err) = result {
            tracing::error!(target: "arxiph_update", path = %target.display(), error = %err, "update rollback failed");
        }
    }
}

fn swap_one(
    new: &Path,
    target: &Path,
    staged: &Staged,
    exchange: ExchangeFn,
) -> Result<Undo, UpdateError> {
    if !target.exists() {
        fs::rename(new, target)?;
        return Ok(Undo::RenameBack(new.to_path_buf()));
    }
    if staged.directory || cfg!(unix) {
        match exchange(new, target) {
            Ok(()) => return Ok(Undo::Exchange),
            Err(err) if err.kind() == io::ErrorKind::Unsupported => {}
            Err(err) => return Err(err.into()),
        }
    }
    if !staged.directory && cfg!(unix) {
        // rename(2) replaces a file atomically; the running process keeps its inode.
        let backup = staged.staging.join(format!(
            "{}{OLD_SUFFIX}",
            target.file_name().and_then(|n| n.to_str()).unwrap_or("app")
        ));
        fs::hard_link(target, &backup).or_else(|_| fs::copy(target, &backup).map(|_| ()))?;
        fs::rename(new, target)?;
        return Ok(Undo::RenameBack(backup));
    }
    // Windows (running exe can be renamed, not replaced) and the directory fallback.
    let old = if staged.directory {
        staged.staging.join("previous")
    } else {
        let mut name = target.as_os_str().to_owned();
        name.push(OLD_SUFFIX);
        PathBuf::from(name)
    };
    if old.exists() {
        if old.is_dir() {
            fs::remove_dir_all(&old)?;
        } else {
            fs::remove_file(&old)?;
        }
    }
    fs::rename(target, &old)?;
    if let Err(err) = fs::rename(new, target) {
        let _ = fs::rename(&old, target);
        return Err(err.into());
    }
    Ok(Undo::RenameBack(old))
}

/// Start the updated app once process `pid` (this one) has exited.
pub fn relaunch_after_exit(staged: &Staged, pid: u32) -> Result<(), UpdateError> {
    let target = &staged.relaunch;
    let mut cmd = if cfg!(windows) {
        let script = format!(
            "Wait-Process -Id {pid} -ErrorAction SilentlyContinue; Start-Process -FilePath '{}'",
            target.display().to_string().replace('\'', "''")
        );
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ]);
        cmd
    } else {
        // `open` starts the app through LaunchServices with launchd's environment, so the
        // `ARXIPH_*` overrides this process runs with (data dir, keystore, update URL) are
        // forwarded explicitly; `-n` starts this bundle even if another copy of the app runs.
        let launch = if cfg!(target_os = "macos") {
            r#"exec /usr/bin/open -n "$@""#
        } else {
            r#"exec "$1" >/dev/null 2>&1"#
        };
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(format!(
                r#"while kill -0 "$0" 2>/dev/null; do sleep 0.2; done; {launch}"#
            ))
            .arg(pid.to_string());
        if cfg!(target_os = "macos") {
            for (key, value) in std::env::vars_os() {
                if key.to_str().is_some_and(|k| k.starts_with("ARXIPH_")) {
                    let mut pair = key;
                    pair.push("=");
                    pair.push(value);
                    cmd.arg("--env").arg(pair);
                }
            }
        }
        cmd.arg(target);
        cmd
    };
    hide_console(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| UpdateError::Install(format!("cannot schedule relaunch: {err}")))?;
    Ok(())
}

#[cfg(windows)]
fn hide_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_cmd: &mut Command) {}

#[cfg(unix)]
fn set_executable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// What [`unpack_tar_gz`] extracts.
enum Extract<'a> {
    /// The whole tree, `root/` prefix kept (macOS bundle).
    Tree,
    /// Only these regular files directly under `root/`, written flat into `dest`.
    Files(&'a [&'a str]),
}

/// `true` when `rel` is a plain relative path (no root, no `..`).
fn is_contained(rel: &Path) -> bool {
    rel.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// Extract entries under `root/` of a `.tar.gz` into `dest` per `what`. Every entry must lie
/// under `root/`; absolute paths, `..`, links escaping the tree, and device/fifo entries reject
/// the whole payload.
fn unpack_tar_gz(
    archive: &Path,
    dest: &Path,
    root: &str,
    what: &Extract<'_>,
) -> Result<(), UpdateError> {
    let gz = flate2::read::GzDecoder::new(File::open(archive)?);
    let mut tar = tar::Archive::new(gz);
    tar.set_preserve_permissions(true);
    tar.set_unpack_xattrs(false);
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if !is_contained(&path) {
            return Err(UpdateError::Install(format!(
                "payload entry {} escapes the archive",
                path.display()
            )));
        }
        let Ok(rel) = path.strip_prefix(root) else {
            return Err(UpdateError::Install(format!(
                "payload entry {} is outside {root}/",
                path.display()
            )));
        };
        let kind = entry.header().entry_type();
        match kind {
            tar::EntryType::Regular | tar::EntryType::Directory => {}
            tar::EntryType::Symlink => {
                let target = entry.link_name()?.unwrap_or_default().into_owned();
                if !is_contained(&target) && !link_stays_inside(rel, &target) {
                    return Err(UpdateError::Install(format!(
                        "payload link {} points outside the bundle",
                        path.display()
                    )));
                }
            }
            tar::EntryType::XGlobalHeader | tar::EntryType::XHeader => continue,
            other => {
                return Err(UpdateError::Install(format!(
                    "payload entry {} has unsupported type {other:?}",
                    path.display()
                )));
            }
        }
        if rel.as_os_str().is_empty() {
            continue;
        }
        match what {
            Extract::Tree => {
                entry.unpack_in(dest)?;
            }
            Extract::Files(names) => {
                if kind == tar::EntryType::Regular
                    && let Some(name) = rel.to_str().filter(|r| names.contains(r))
                {
                    entry.unpack(dest.join(name))?;
                }
            }
        }
    }
    Ok(())
}

/// A relative symlink with `..` still resolves inside the tree rooted at the archive root.
fn link_stays_inside(link: &Path, target: &Path) -> bool {
    if target.has_root() {
        return false;
    }
    let mut depth: i64 = link.components().count() as i64 - 1;
    for c in target.components() {
        match c {
            Component::ParentDir => depth -= 1,
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            _ => return false,
        }
        if depth < 0 {
            return false;
        }
    }
    true
}

/// Extract `root/<name>` for each wanted name of a zip into `dest/<name>`.
fn unpack_zip(archive: &Path, dest: &Path, root: &str, wanted: &[&str]) -> Result<(), UpdateError> {
    let mut zip = zip::ZipArchive::new(File::open(archive)?)
        .map_err(|err| UpdateError::Install(format!("payload is not a zip: {err}")))?;
    for name in wanted {
        let entry_name = format!("{root}/{name}");
        let mut entry = match zip.by_name(&entry_name) {
            Ok(entry) => entry,
            Err(zip::result::ZipError::FileNotFound) => continue,
            Err(err) => return Err(UpdateError::Install(format!("{entry_name}: {err}"))),
        };
        let mut out = File::create_new(dest.join(name))?;
        io::copy(&mut entry, &mut out)?;
        out.sync_all()?;
    }
    Ok(())
}

/// The staged bundle must be Developer ID signed by [`APPLE_TEAM_ID`] as [`MACOS_BUNDLE_ID`],
/// intact (`--deep --strict`), and accepted by Gatekeeper (notarized).
fn verify_macos_signature(bundle: &Path) -> Result<(), UpdateError> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let requirement = format!(
        "=identifier \"{MACOS_BUNDLE_ID}\" and anchor apple generic \
         and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
         and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
         and certificate leaf[subject.OU] = \"{APPLE_TEAM_ID}\""
    );
    run_check(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "--verbose=2", "-R"])
            .arg(&requirement)
            .arg(bundle),
        "code signature",
    )?;
    run_check(
        Command::new("/usr/sbin/spctl")
            .args(["--assess", "--type", "execute", "--verbose=2"])
            .arg(bundle),
        "Gatekeeper assessment",
    )
}

fn run_check(cmd: &mut Command, what: &str) -> Result<(), UpdateError> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|err| UpdateError::Install(format!("{what}: {err}")))?;
    if out.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&out.stderr);
    Err(UpdateError::Signature(format!(
        "{what} of the update failed: {}",
        detail.trim()
    )))
}
