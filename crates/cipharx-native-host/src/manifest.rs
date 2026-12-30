// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! WebExtension Native Messaging Host manifest rendering and installation.
//!
//! Generates `com.basedatum.cipharx.native_host.json` for Chromium-family browsers (Chrome, Chromium,
//! Brave, Edge) and Firefox, installs them into each OS's canonical user-level directory
//! (or an isolated `override_root` for hermetic tests), and provides Windows HKCU registry
//! helpers (`.reg` generation cross-platform + safe `reg.exe` registration on Windows).

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde_json::{Value, json};

use crate::NATIVE_HOST_NAME;

/// Canonical manifest filename installed for every supported browser.
pub const NATIVE_HOST_MANIFEST_FILENAME: &str = "com.basedatum.cipharx.native_host.json";

/// Human-readable description written into native messaging manifests.
pub const NATIVE_HOST_DESCRIPTION: &str = "CiphArx native messaging host";

/// Explicit development-only Chrome WebExtension ID (32 characters in `[a-p]`).
///
/// **Never** installed by default. Pass `--chrome-extension-id <ID>` (or `CIPHARX_CHROME_EXTENSION_ID`
/// / `CIPHARX_CHROME_EXTENSION_IDS`) for published Chrome Web Store installs, or opt in explicitly
/// via `--dev-extension-id` / [`ManifestInstallConfig::with_dev_chrome_extension_id`] for local
/// unpacked extension development.
pub const DEV_CHROME_EXTENSION_ID: &str = "bapebapebapebapebapebapebapebape";

/// Canonical Firefox WebExtension add-on identifier.
///
/// Overridable via [`ManifestInstallConfig::firefox_extension_ids`] or the
/// `CIPHARX_FIREFOX_EXTENSION_IDS` environment variable in `cx browser install`.
pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "cipharx@cipharx.com";

/// Supported desktop browser targets for WebExtension native messaging registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserTarget {
    Chrome,
    Chromium,
    Brave,
    Edge,
    Firefox,
}

impl BrowserTarget {
    /// All supported desktop browser targets in canonical installation order.
    pub const ALL: &'static [Self] = &[
        Self::Chrome,
        Self::Chromium,
        Self::Brave,
        Self::Edge,
        Self::Firefox,
    ];

    /// Canonical lowercase CLI identifier for this browser.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Brave => "brave",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
        }
    }

    /// Returns `true` when this browser uses the Firefox `allowed_extensions` manifest schema.
    #[must_use]
    pub const fn is_firefox(self) -> bool {
        matches!(self, Self::Firefox)
    }

    /// Windows `HKEY_CURRENT_USER` registry key path for this browser's native messaging host.
    #[must_use]
    pub const fn windows_registry_key(self) -> &'static str {
        match self {
            Self::Chrome => {
                r"Software\Google\Chrome\NativeMessagingHosts\com.basedatum.cipharx.native_host"
            }
            Self::Chromium => {
                r"Software\Chromium\NativeMessagingHosts\com.basedatum.cipharx.native_host"
            }
            Self::Brave => {
                r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.basedatum.cipharx.native_host"
            }
            Self::Edge => {
                r"Software\Microsoft\Edge\NativeMessagingHosts\com.basedatum.cipharx.native_host"
            }
            Self::Firefox => {
                r"Software\Mozilla\NativeMessagingHosts\com.basedatum.cipharx.native_host"
            }
        }
    }
}

impl fmt::Display for BrowserTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BrowserTarget {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chrome" | "google-chrome" => Ok(Self::Chrome),
            "chromium" => Ok(Self::Chromium),
            "brave" | "brave-browser" => Ok(Self::Brave),
            "edge" | "microsoft-edge" | "msedge" => Ok(Self::Edge),
            "firefox" | "mozilla" => Ok(Self::Firefox),
            other => Err(format!(
                "unsupported browser '{other}'; expected one of: chrome, chromium, brave, edge, firefox"
            )),
        }
    }
}

/// Target desktop OS layout for resolving relative native messaging manifest paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestOs {
    Linux,
    MacOs,
    Windows,
}

impl ManifestOs {
    /// Detect the active desktop manifest OS layout at compile time.
    #[must_use]
    pub const fn current() -> Option<Self> {
        #[cfg(target_os = "macos")]
        {
            Some(Self::MacOs)
        }
        #[cfg(target_os = "windows")]
        {
            Some(Self::Windows)
        }
        #[cfg(all(
            unix,
            not(target_os = "macos"),
            not(target_os = "ios"),
            not(target_os = "android")
        ))]
        {
            Some(Self::Linux)
        }
        #[cfg(any(target_os = "ios", target_os = "android", not(any(unix, windows))))]
        {
            None
        }
    }
}

/// Configuration used to render and install WebExtension native messaging manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestInstallConfig {
    pub binary_path: PathBuf,
    pub chrome_extension_ids: Vec<String>,
    pub firefox_extension_ids: Vec<String>,
}

impl ManifestInstallConfig {
    /// Construct a manifest install configuration pointing at `binary_path`.
    ///
    /// Leaves `chrome_extension_ids` empty by default so Chromium-family manifests never silently
    /// authorize a hardcoded placeholder extension ID; callers targeting Chromium browsers must
    /// supply explicit IDs via [`Self::with_chrome_extension_ids`] or opt into local unpacked
    /// development via [`Self::with_dev_chrome_extension_id`].
    #[must_use]
    pub fn default_for_binary(binary_path: PathBuf) -> Self {
        Self {
            binary_path,
            chrome_extension_ids: Vec::new(),
            firefox_extension_ids: vec![DEFAULT_FIREFOX_EXTENSION_ID.to_owned()],
        }
    }

    /// Replace `chrome_extension_ids` with an explicit list of extension IDs or origins.
    #[must_use]
    pub fn with_chrome_extension_ids<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.chrome_extension_ids = ids.into_iter().map(Into::into).collect();
        self
    }

    /// Explicitly opt into [`DEV_CHROME_EXTENSION_ID`] for local unpacked Chromium development.
    #[must_use]
    pub fn with_dev_chrome_extension_id(mut self) -> Self {
        if !self
            .chrome_extension_ids
            .iter()
            .any(|id| id.trim() == DEV_CHROME_EXTENSION_ID)
        {
            self.chrome_extension_ids
                .push(DEV_CHROME_EXTENSION_ID.to_owned());
        }
        self
    }
}

/// Validate a Chromium WebExtension ID (32 lowercase letters in `[a-p]`, optionally wrapped in
/// `chrome-extension://<id>/`).
pub fn validate_chrome_extension_id(raw: &str) -> io::Result<String> {
    let trimmed = raw.trim();
    let id = trimmed
        .strip_prefix("chrome-extension://")
        .map(|rest| rest.trim_end_matches('/'))
        .unwrap_or(trimmed);
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid Chrome extension ID '{raw}'; expected 32 lowercase characters in [a-p] \
                 (or chrome-extension://<id>/)"
            ),
        ));
    }
    Ok(id.to_owned())
}

/// Result record for one installed browser native messaging manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledManifest {
    pub browser: BrowserTarget,
    pub manifest_path: PathBuf,
}

fn format_chrome_origin(id: &str) -> String {
    let trimmed = id.trim();
    if trimmed.starts_with("chrome-extension://") {
        if trimmed.ends_with('/') {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/")
        }
    } else {
        format!("chrome-extension://{trimmed}/")
    }
}

/// Render a Chromium-family (`Chrome`, `Chromium`, `Brave`, `Edge`) native messaging manifest.
#[must_use]
pub fn render_chromium_manifest(cfg: &ManifestInstallConfig) -> Value {
    let allowed_origins: Vec<String> = cfg
        .chrome_extension_ids
        .iter()
        .filter(|id| !id.trim().is_empty())
        .map(|id| format_chrome_origin(id))
        .collect();

    json!({
        "name": NATIVE_HOST_NAME,
        "description": NATIVE_HOST_DESCRIPTION,
        "path": cfg.binary_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": allowed_origins,
    })
}

/// Render a Firefox native messaging manifest.
#[must_use]
pub fn render_firefox_manifest(cfg: &ManifestInstallConfig) -> Value {
    let allowed_extensions: Vec<String> = cfg
        .firefox_extension_ids
        .iter()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
        .collect();

    json!({
        "name": NATIVE_HOST_NAME,
        "description": NATIVE_HOST_DESCRIPTION,
        "path": cfg.binary_path.to_string_lossy(),
        "type": "stdio",
        "allowed_extensions": allowed_extensions,
    })
}

/// Render the appropriate manifest JSON for `browser`.
#[must_use]
pub fn render_manifest_for_browser(browser: BrowserTarget, cfg: &ManifestInstallConfig) -> Value {
    if browser.is_firefox() {
        render_firefox_manifest(cfg)
    } else {
        render_chromium_manifest(cfg)
    }
}

/// Return the canonical relative manifest path for `(browser, os)`.
///
/// - On Linux and macOS, the path is relative to `$HOME` (or `override_root`).
/// - On Windows, the path is relative to `%LOCALAPPDATA%` (or `override_root`), giving each
///   browser its own `com.basedatum.cipharx.native_host.json` referenced by its HKCU registry key.
#[must_use]
pub fn manifest_relative_path(browser: BrowserTarget, os: ManifestOs) -> PathBuf {
    match (os, browser) {
        (ManifestOs::Linux, BrowserTarget::Chrome) => PathBuf::from(
            ".config/google-chrome/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::Linux, BrowserTarget::Chromium) => PathBuf::from(
            ".config/chromium/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::Linux, BrowserTarget::Brave) => PathBuf::from(
            ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::Linux, BrowserTarget::Edge) => PathBuf::from(
            ".config/microsoft-edge/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::Linux, BrowserTarget::Firefox) => {
            PathBuf::from(".mozilla/native-messaging-hosts/com.basedatum.cipharx.native_host.json")
        }
        (ManifestOs::MacOs, BrowserTarget::Chrome) => PathBuf::from(
            "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::MacOs, BrowserTarget::Chromium) => PathBuf::from(
            "Library/Application Support/Chromium/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::MacOs, BrowserTarget::Brave) => PathBuf::from(
            "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::MacOs, BrowserTarget::Edge) => PathBuf::from(
            "Library/Application Support/Microsoft Edge/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::MacOs, BrowserTarget::Firefox) => PathBuf::from(
            "Library/Application Support/Mozilla/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
        ),
        (ManifestOs::Windows, browser) => PathBuf::from("CiphArx")
            .join("NativeMessagingHosts")
            .join(browser.as_str())
            .join(NATIVE_HOST_MANIFEST_FILENAME),
    }
}

fn default_install_root(os: ManifestOs) -> io::Result<PathBuf> {
    #[cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))]
    {
        match os {
            ManifestOs::Linux | ManifestOs::MacOs => dirs::home_dir().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "unable to determine user home directory for native messaging manifests",
                )
            }),
            ManifestOs::Windows => dirs::data_local_dir().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "unable to determine LOCALAPPDATA directory for native messaging manifests",
                )
            }),
        }
    }

    #[cfg(not(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android")))))]
    {
        let _ = os;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native messaging manifest installation is unsupported on this platform",
        ))
    }
}

/// Install WebExtension native messaging manifests for each browser in `targets`.
///
/// When `override_root` is `Some(dir)`, all manifests are written hermetically under `dir`
/// without touching `$HOME` or the Windows registry.
pub fn install_manifests(
    targets: &[BrowserTarget],
    cfg: &ManifestInstallConfig,
    override_root: Option<&Path>,
) -> io::Result<Vec<InstalledManifest>> {
    if cfg.binary_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native messaging host binary_path must not be empty",
        ));
    }

    if targets.iter().any(|browser| !browser.is_firefox()) {
        let non_empty: Vec<&str> = cfg
            .chrome_extension_ids
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .collect();
        if non_empty.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Chromium native messaging manifest requires an explicit extension ID; pass \
                 --chrome-extension-id <ID>, set CIPHARX_CHROME_EXTENSION_ID, or pass \
                 --dev-extension-id for local unpacked development",
            ));
        }
        for id in non_empty {
            let _ = validate_chrome_extension_id(id)?;
        }
    }

    let os = ManifestOs::current().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "native messaging manifest installation is unsupported on this platform",
        )
    })?;

    let root = match override_root {
        Some(dir) => dir.to_path_buf(),
        None => default_install_root(os)?,
    };

    let mut installed = Vec::with_capacity(targets.len());

    for &browser in targets {
        let manifest_path = root.join(manifest_relative_path(browser, os));
        if let Some(parent) = manifest_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Refuse to follow a symlink at the target manifest location.
        if let Ok(meta) = fs::symlink_metadata(&manifest_path)
            && meta.file_type().is_symlink()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "refusing to write native messaging manifest through symlink: {}",
                    manifest_path.display()
                ),
            ));
        }

        let manifest_value = render_manifest_for_browser(browser, cfg);
        let mut rendered = serde_json::to_string_pretty(&manifest_value)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        rendered.push('\n');

        fs::write(&manifest_path, rendered.as_bytes())?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644))?;
        }

        #[cfg(windows)]
        if override_root.is_none() {
            register_windows_hkcu_key(browser, &manifest_path)?;
        }

        installed.push(InstalledManifest {
            browser,
            manifest_path,
        });
    }

    Ok(installed)
}

/// Remove previously installed native messaging manifests for `targets`.
///
/// Missing files are ignored cleanly. On Windows, when `override_root` is `None`, also removes
/// each browser's `HKEY_CURRENT_USER` registry key via [`unregister_windows_hkcu_key`].
/// Returns the manifest file paths that were actually removed.
pub fn uninstall_manifests(
    targets: &[BrowserTarget],
    override_root: Option<&Path>,
) -> io::Result<Vec<PathBuf>> {
    let os = ManifestOs::current().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "native messaging manifest removal is unsupported on this platform",
        )
    })?;

    let root = match override_root {
        Some(dir) => dir.to_path_buf(),
        None => default_install_root(os)?,
    };

    let mut removed = Vec::new();
    for &browser in targets {
        let manifest_path = root.join(manifest_relative_path(browser, os));
        match fs::remove_file(&manifest_path) {
            Ok(()) => removed.push(manifest_path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        #[cfg(windows)]
        if override_root.is_none() {
            unregister_windows_hkcu_key(browser)?;
        }
    }

    Ok(removed)
}

/// Render a Windows Registry Editor (`.reg`) script registering HKCU native messaging keys
/// for every installed manifest.
///
/// Suitable for Windows installers (MSI / WiX / NSIS) and offline verification on any OS.
#[must_use]
pub fn render_windows_reg_script(installed: &[InstalledManifest]) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n");

    for entry in installed {
        let escaped_path = entry
            .manifest_path
            .to_string_lossy()
            .replace('\\', r"\\")
            .replace('"', r#"\""#);
        out.push_str("\r\n[HKEY_CURRENT_USER\\");
        out.push_str(entry.browser.windows_registry_key());
        out.push_str("]\r\n@=\"");
        out.push_str(&escaped_path);
        out.push_str("\"\r\n");
    }

    out
}

/// Render a Windows Registry Editor (`.reg`) script deleting HKCU native messaging keys
/// for every browser in `targets` using `[-HKEY_CURRENT_USER\...]` removal syntax.
///
/// Suitable for Windows uninstallers (MSI / WiX / NSIS) and offline verification on any OS.
#[must_use]
pub fn render_windows_uninstall_reg_script(targets: &[BrowserTarget]) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n");

    for &browser in targets {
        out.push_str("\r\n[-HKEY_CURRENT_USER\\");
        out.push_str(browser.windows_registry_key());
        out.push_str("]\r\n");
    }

    out
}

/// Register the `HKEY_CURRENT_USER` native messaging registry key for `browser` on Windows
/// using `reg.exe` without `unsafe` Win32 bindings.
#[cfg(windows)]
pub fn register_windows_hkcu_key(browser: BrowserTarget, manifest_path: &Path) -> io::Result<()> {
    let full_key = format!("HKCU\\{}", browser.windows_registry_key());
    let status = std::process::Command::new("reg.exe")
        .args([
            "add",
            &full_key,
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            &manifest_path.to_string_lossy(),
            "/f",
        ])
        .status()?;

    if !status.success() {
        return Err(io::Error::other(format!(
            "reg.exe failed to register native messaging key '{full_key}' (status: {status})"
        )));
    }

    Ok(())
}

/// Delete the `HKEY_CURRENT_USER` native messaging registry key for `browser` on Windows
/// using `reg.exe` without `unsafe` Win32 bindings.
///
/// Missing keys are ignored cleanly so repeated uninstall calls remain idempotent.
#[cfg(windows)]
pub fn unregister_windows_hkcu_key(browser: BrowserTarget) -> io::Result<()> {
    let full_key = format!("HKCU\\{}", browser.windows_registry_key());
    let output = std::process::Command::new("reg.exe")
        .args(["delete", &full_key, "/f"])
        .output()?;

    if output.status.success() {
        return Ok(());
    }

    // Verify whether the key is simply absent (locale-independent check).
    let query = std::process::Command::new("reg.exe")
        .args(["query", &full_key])
        .output()?;
    if !query.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "reg.exe failed to delete native messaging key '{full_key}' (status: {}): {}",
        output.status,
        stderr.trim()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> ManifestInstallConfig {
        ManifestInstallConfig {
            binary_path: PathBuf::from("/usr/local/bin/cipharx-native-host"),
            chrome_extension_ids: vec![
                DEV_CHROME_EXTENSION_ID.to_owned(),
                "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned(),
            ],
            firefox_extension_ids: vec![DEFAULT_FIREFOX_EXTENSION_ID.to_owned()],
        }
    }

    #[test]
    fn render_chromium_manifest_formats_allowed_origins_without_double_prefix() {
        let cfg = sample_config();
        let rendered = render_chromium_manifest(&cfg);

        assert_eq!(rendered["name"], NATIVE_HOST_NAME);
        assert_eq!(rendered["description"], NATIVE_HOST_DESCRIPTION);
        assert_eq!(rendered["path"], "/usr/local/bin/cipharx-native-host");
        assert_eq!(rendered["type"], "stdio");
        assert!(rendered.get("allowed_extensions").is_none());

        let origins = rendered["allowed_origins"].as_array().unwrap();
        assert_eq!(origins.len(), 2);
        assert_eq!(
            origins[0],
            format!("chrome-extension://{DEV_CHROME_EXTENSION_ID}/")
        );
        assert_eq!(
            origins[1],
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );
    }

    #[test]
    fn render_firefox_manifest_uses_allowed_extensions_only() {
        let cfg = sample_config();
        let rendered = render_firefox_manifest(&cfg);

        assert_eq!(rendered["name"], NATIVE_HOST_NAME);
        assert_eq!(rendered["description"], NATIVE_HOST_DESCRIPTION);
        assert_eq!(rendered["path"], "/usr/local/bin/cipharx-native-host");
        assert_eq!(rendered["type"], "stdio");
        assert!(rendered.get("allowed_origins").is_none());

        let exts = rendered["allowed_extensions"].as_array().unwrap();
        assert_eq!(exts, &[json!(DEFAULT_FIREFOX_EXTENSION_ID)]);
    }

    #[test]
    fn canonical_relative_paths_match_contract_section_8_2_verbatim() {
        // Linux paths
        assert_eq!(
            manifest_relative_path(BrowserTarget::Chrome, ManifestOs::Linux),
            PathBuf::from(
                ".config/google-chrome/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Chromium, ManifestOs::Linux),
            PathBuf::from(
                ".config/chromium/NativeMessagingHosts/com.basedatum.cipharx.native_host.json"
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Brave, ManifestOs::Linux),
            PathBuf::from(
                ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Edge, ManifestOs::Linux),
            PathBuf::from(
                ".config/microsoft-edge/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Firefox, ManifestOs::Linux),
            PathBuf::from(".mozilla/native-messaging-hosts/com.basedatum.cipharx.native_host.json")
        );

        // macOS paths
        assert_eq!(
            manifest_relative_path(BrowserTarget::Chrome, ManifestOs::MacOs),
            PathBuf::from(
                "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Chromium, ManifestOs::MacOs),
            PathBuf::from(
                "Library/Application Support/Chromium/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Brave, ManifestOs::MacOs),
            PathBuf::from(
                "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Edge, ManifestOs::MacOs),
            PathBuf::from(
                "Library/Application Support/Microsoft Edge/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );
        assert_eq!(
            manifest_relative_path(BrowserTarget::Firefox, ManifestOs::MacOs),
            PathBuf::from(
                "Library/Application Support/Mozilla/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
            )
        );

        // Windows HKCU registry keys
        assert_eq!(
            BrowserTarget::Chrome.windows_registry_key(),
            r"Software\Google\Chrome\NativeMessagingHosts\com.basedatum.cipharx.native_host"
        );
        assert_eq!(
            BrowserTarget::Edge.windows_registry_key(),
            r"Software\Microsoft\Edge\NativeMessagingHosts\com.basedatum.cipharx.native_host"
        );
        assert_eq!(
            BrowserTarget::Firefox.windows_registry_key(),
            r"Software\Mozilla\NativeMessagingHosts\com.basedatum.cipharx.native_host"
        );
    }

    #[test]
    fn install_and_uninstall_manifests_hermetically_in_override_root() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = sample_config();

        let installed = install_manifests(BrowserTarget::ALL, &cfg, Some(dir.path())).unwrap();
        assert_eq!(installed.len(), BrowserTarget::ALL.len());

        for entry in &installed {
            assert!(entry.manifest_path.starts_with(dir.path()));
            assert!(entry.manifest_path.is_file());
            assert_eq!(
                entry.manifest_path.file_name().and_then(|n| n.to_str()),
                Some(NATIVE_HOST_MANIFEST_FILENAME)
            );

            let raw = fs::read_to_string(&entry.manifest_path).unwrap();
            let parsed: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(parsed["name"], NATIVE_HOST_NAME);
            assert_eq!(parsed["type"], "stdio");
            assert_eq!(parsed["path"], "/usr/local/bin/cipharx-native-host");
            if entry.browser.is_firefox() {
                assert!(parsed.get("allowed_extensions").is_some());
                assert!(parsed.get("allowed_origins").is_none());
            } else {
                assert!(parsed.get("allowed_origins").is_some());
                assert!(parsed.get("allowed_extensions").is_none());
            }
        }

        let removed = uninstall_manifests(BrowserTarget::ALL, Some(dir.path())).unwrap();
        assert_eq!(removed.len(), BrowserTarget::ALL.len());
        for entry in &installed {
            assert!(!entry.manifest_path.exists());
        }
    }

    #[test]
    fn install_manifests_rejects_empty_binary_path() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ManifestInstallConfig {
            binary_path: PathBuf::new(),
            chrome_extension_ids: vec![DEV_CHROME_EXTENSION_ID.to_owned()],
            firefox_extension_ids: vec![DEFAULT_FIREFOX_EXTENSION_ID.to_owned()],
        };
        let err = install_manifests(&[BrowserTarget::Chrome], &cfg, Some(dir.path())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn install_manifests_refuses_missing_chrome_extension_id_for_chromium_targets() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ManifestInstallConfig::default_for_binary(PathBuf::from(
            "/usr/local/bin/cipharx-native-host",
        ));
        assert!(cfg.chrome_extension_ids.is_empty());

        let err = install_manifests(&[BrowserTarget::Chrome], &cfg, Some(dir.path())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--chrome-extension-id"));

        // Firefox-only install still succeeds without a Chrome extension ID.
        let ff = install_manifests(&[BrowserTarget::Firefox], &cfg, Some(dir.path())).unwrap();
        assert_eq!(ff.len(), 1);

        // Explicit dev opt-in succeeds for Chromium targets.
        let dev_cfg = cfg.with_dev_chrome_extension_id();
        let installed =
            install_manifests(&[BrowserTarget::Chrome], &dev_cfg, Some(dir.path())).unwrap();
        assert_eq!(installed.len(), 1);
    }

    #[test]
    fn render_windows_reg_script_escapes_backslashes_and_lists_hkcu_keys() {
        let entries = vec![
            InstalledManifest {
                browser: BrowserTarget::Chrome,
                manifest_path: PathBuf::from(
                    r"C:\Users\Alice\AppData\Local\CiphArx\NativeMessagingHosts\chrome\com.basedatum.cipharx.native_host.json",
                ),
            },
            InstalledManifest {
                browser: BrowserTarget::Edge,
                manifest_path: PathBuf::from(
                    r"C:\Users\Alice\AppData\Local\CiphArx\NativeMessagingHosts\edge\com.basedatum.cipharx.native_host.json",
                ),
            },
            InstalledManifest {
                browser: BrowserTarget::Firefox,
                manifest_path: PathBuf::from(
                    r"C:\Users\Alice\AppData\Local\CiphArx\NativeMessagingHosts\firefox\com.basedatum.cipharx.native_host.json",
                ),
            },
        ];

        let script = render_windows_reg_script(&entries);
        assert!(script.starts_with("Windows Registry Editor Version 5.00\r\n"));
        assert!(script.contains(
            "[HKEY_CURRENT_USER\\Software\\Google\\Chrome\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
        ));
        assert!(script.contains(
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
        ));
        assert!(script.contains(
            "[HKEY_CURRENT_USER\\Software\\Mozilla\\NativeMessagingHosts\\com.basedatum.cipharx.native_host]\r\n"
        ));
        assert!(script.contains(
            r#"@="C:\\Users\\Alice\\AppData\\Local\\CiphArx\\NativeMessagingHosts\\chrome\\com.basedatum.cipharx.native_host.json""#
        ));
    }

    #[test]
    fn render_windows_uninstall_reg_script_emits_hkcu_key_deletions() {
        let script = render_windows_uninstall_reg_script(BrowserTarget::ALL);
        assert!(script.starts_with("Windows Registry Editor Version 5.00\r\n"));
        for &browser in BrowserTarget::ALL {
            let expected = format!(
                "[-HKEY_CURRENT_USER\\{}]\r\n",
                browser.windows_registry_key()
            );
            assert!(
                script.contains(&expected),
                "uninstall script missing deletion entry for {browser}"
            );
        }
    }

    #[test]
    fn browser_target_from_str_parses_aliases_and_rejects_unknown() {
        assert_eq!(
            BrowserTarget::from_str("Chrome").unwrap(),
            BrowserTarget::Chrome
        );
        assert_eq!(
            BrowserTarget::from_str("google-chrome").unwrap(),
            BrowserTarget::Chrome
        );
        assert_eq!(
            BrowserTarget::from_str("chromium").unwrap(),
            BrowserTarget::Chromium
        );
        assert_eq!(
            BrowserTarget::from_str("brave").unwrap(),
            BrowserTarget::Brave
        );
        assert_eq!(
            BrowserTarget::from_str("microsoft-edge").unwrap(),
            BrowserTarget::Edge
        );
        assert_eq!(
            BrowserTarget::from_str("firefox").unwrap(),
            BrowserTarget::Firefox
        );
        assert!(BrowserTarget::from_str("netscape").is_err());
    }
}
