// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Atomic, owner-readable (`0o600` on Unix) persistence for non-secret desktop preferences
//! (`<config_dir>/arxiph/settings.json`).
//!
//! Strictly stores non-secret UI and transport preferences (theme, auto-lock timings, screen
//! capture flag, clipboard countdown, HIBP opt-in, global shortcut strings, and optional
//! Private Base relay / Virtual Device endpoint overrides). Never persists master passwords,
//! recovery kits, session keys, or vault secrets.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::desktop_state::{
    CaptureProtectionSupport, DEFAULT_AUTO_LOCK_IDLE_SECS, DEFAULT_LOCK_SHORTCUT,
    DEFAULT_QUICK_ACCESS_SHORTCUT, default_exclude_from_capture,
};
use crate::state::{AppState, SECRET_CLIPBOARD_CLEAR_SECS, ThemePreference};

/// Maximum settings file size accepted on read (`64 KiB`) to defend against malformed files.
const MAX_SETTINGS_FILE_BYTES: u64 = 64 * 1024;

/// Per-vault non-secret settings for the in-app loopback HTTP MCP server.
///
/// The bearer token is NEVER stored here; it lives exclusively in the OS keystore
/// (`ARXIPH_KEYSTORE=memory` in tests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpServerPersistedConfig {
    pub enabled: bool,
    pub bind_host: String,
    pub bind_port: u16,
}

impl Default for McpServerPersistedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_host: crate::desktop::mcp_server::DEFAULT_MCP_HTTP_HOST.to_owned(),
            bind_port: crate::desktop::mcp_server::DEFAULT_MCP_HTTP_PORT,
        }
    }
}

/// Non-secret persisted desktop settings (`§4.5` frozen seam).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedAppSettings {
    #[serde(with = "theme_pref_serde")]
    pub theme: ThemePreference,
    pub auto_lock_enabled: bool,
    pub auto_lock_idle_secs: u64,
    pub lock_on_sleep: bool,
    pub lock_on_screen_lock: bool,
    pub exclude_from_capture: bool,
    pub clipboard_clear_secs: u64,
    pub hibp_opt_in: bool,
    pub quick_access_accelerator: String,
    pub lock_accelerator: String,
    pub relay_endpoint: Option<String>,
    pub virtual_device_endpoint: Option<String>,
    pub keep_running_in_tray: bool,
    /// Post a native notification when an agent request arrives while the window is hidden or
    /// unfocused (default on).
    pub notify_agent_requests: bool,
    pub vault_mcp_configs: BTreeMap<String, McpServerPersistedConfig>,
    pub vault_proxy_configs: BTreeMap<String, McpServerPersistedConfig>,
    /// Opt-in for the synchronizable platform recovery key store (default off).
    pub recovery_platform_key_opt_in: bool,
    /// Check GitHub Releases for app updates on launch and every 6 h (default on).
    pub auto_update_check: bool,
    /// User explicitly paused Private Base sync (`Pause Sync` button). Default `false`; never set
    /// by lifecycle lock, background suspend, or app teardown.
    pub sync_paused: bool,
}

impl Default for PersistedAppSettings {
    fn default() -> Self {
        let capture_support = CaptureProtectionSupport::current_platform();
        Self {
            theme: ThemePreference::System,
            auto_lock_enabled: true,
            auto_lock_idle_secs: DEFAULT_AUTO_LOCK_IDLE_SECS,
            lock_on_sleep: true,
            lock_on_screen_lock: true,
            exclude_from_capture: default_exclude_from_capture(capture_support),
            clipboard_clear_secs: SECRET_CLIPBOARD_CLEAR_SECS,
            hibp_opt_in: false,
            quick_access_accelerator: DEFAULT_QUICK_ACCESS_SHORTCUT.to_owned(),
            lock_accelerator: DEFAULT_LOCK_SHORTCUT.to_owned(),
            relay_endpoint: None,
            virtual_device_endpoint: None,
            keep_running_in_tray: true,
            notify_agent_requests: true,
            vault_mcp_configs: BTreeMap::new(),
            vault_proxy_configs: BTreeMap::new(),
            recovery_platform_key_opt_in: false,
            auto_update_check: true,
            sync_paused: false,
        }
    }
}

impl PersistedAppSettings {
    /// Snapshot the current non-secret preferences from [`AppState`] and runtime clipboard config.
    #[must_use]
    pub fn from_app_state(state: &AppState) -> Self {
        let vault_path = crate::resolve_mobile_vault_path();
        Self::from_app_state_for_vault(state, Some(&vault_path))
    }

    /// Snapshot non-secret preferences from [`AppState`], storing the per-vault Local MCP server
    /// settings under `vault_path` while preserving other vaults' entries.
    #[must_use]
    pub fn from_app_state_for_vault(state: &AppState, vault_path: Option<&Path>) -> Self {
        let loaded_prev = load_persisted_settings(&default_settings_path());
        let mut existing = loaded_prev.vault_mcp_configs;
        let mut existing_proxy = loaded_prev.vault_proxy_configs;
        if let Some(vp) = vault_path {
            let key = crate::desktop::mcp_server::vault_settings_key(vp);
            let port = state
                .desktop
                .mcp_server
                .port_edit
                .text
                .trim()
                .parse::<u16>()
                .unwrap_or(crate::desktop::mcp_server::DEFAULT_MCP_HTTP_PORT);
            let host = state.desktop.mcp_server.host_edit.text.trim();
            let safe_host =
                if crate::desktop::mcp_server::validate_mcp_bind_input(host, "0").is_ok() {
                    host.to_owned()
                } else {
                    crate::desktop::mcp_server::DEFAULT_MCP_HTTP_HOST.to_owned()
                };
            existing.insert(
                key.clone(),
                McpServerPersistedConfig {
                    enabled: state.desktop.mcp_server.enabled,
                    bind_host: safe_host,
                    bind_port: port,
                },
            );

            let proxy_port = state
                .desktop
                .outbound_proxy
                .port_edit
                .text
                .trim()
                .parse::<u16>()
                .unwrap_or(crate::desktop::agent_proxy::DEFAULT_PROXY_PORT);
            let proxy_host = state.desktop.outbound_proxy.host_edit.text.trim();
            let safe_proxy_host =
                if crate::desktop::agent_proxy::validate_proxy_bind_strings(proxy_host, "7461")
                    .is_ok()
                {
                    proxy_host.to_owned()
                } else {
                    crate::desktop::agent_proxy::DEFAULT_PROXY_HOST.to_owned()
                };
            existing_proxy.insert(
                key,
                McpServerPersistedConfig {
                    enabled: state.desktop.outbound_proxy.enabled,
                    bind_host: safe_proxy_host,
                    bind_port: proxy_port,
                },
            );
        }
        Self {
            theme: state.theme_preference,
            auto_lock_enabled: state.desktop.security.auto_lock_enabled,
            auto_lock_idle_secs: state.desktop.security.auto_lock_idle_secs,
            lock_on_sleep: state.desktop.security.lock_on_sleep,
            lock_on_screen_lock: state.desktop.security.lock_on_screen_lock,
            exclude_from_capture: state.desktop.security.exclude_from_capture,
            clipboard_clear_secs: crate::desktop::security::configured_clipboard_clear_secs(),
            hibp_opt_in: state
                .unlocked()
                .is_some_and(|u| u.feature_views.watchtower.hibp_opt_in),
            quick_access_accelerator: state.desktop.shortcuts.quick_access_accelerator.clone(),
            lock_accelerator: state.desktop.shortcuts.lock_accelerator.clone(),
            // The built-in default relay is not persisted, so a future default change applies.
            relay_endpoint: state
                .client_config
                .relay_endpoint
                .clone()
                .filter(|relay| relay != arxiph_store::DEFAULT_PRIVATEBASE_RELAY_URL),
            virtual_device_endpoint: state.client_config.virtual_device.clone(),
            keep_running_in_tray: state.desktop.keep_running_in_tray,
            notify_agent_requests: state.desktop.notify_agent_requests,
            vault_mcp_configs: existing,
            vault_proxy_configs: existing_proxy,
            recovery_platform_key_opt_in: state.desktop.security.recovery_platform_key_opt_in,
            auto_update_check: state.desktop.update.auto_check,
            sync_paused: state.sync_paused,
        }
    }

    /// Apply loaded preferences onto [`AppState`] (clamping values to safe bounds and preserving
    /// platform screen-capture capabilities).
    pub fn apply_to_app_state(&self, state: &mut AppState) {
        self.apply_to_app_state_for_vault(state, None);
    }

    /// Apply loaded preferences onto [`AppState`], including per-vault Local MCP settings for
    /// `vault_path`.
    pub fn apply_to_app_state_for_vault(&self, state: &mut AppState, vault_path: Option<&Path>) {
        state.theme_preference = self.theme;
        state.theme_override = None;
        state.theme = crate::state::app_kit_theme_for_preference(self.theme);
        state.desktop.security.auto_lock_enabled = self.auto_lock_enabled;
        state.desktop.security.auto_lock_idle_secs = self.auto_lock_idle_secs.clamp(30, 86_400);
        state.desktop.security.lock_on_sleep = self.lock_on_sleep;
        state.desktop.security.lock_on_screen_lock = self.lock_on_screen_lock;
        state.desktop.security.recovery_platform_key_opt_in = self.recovery_platform_key_opt_in;
        state.desktop.keep_running_in_tray = self.keep_running_in_tray;
        state.desktop.update.auto_check = self.auto_update_check;
        state.sync_paused = self.sync_paused;
        state.desktop.notify_agent_requests = self.notify_agent_requests;
        if state.desktop.security.capture_support == CaptureProtectionSupport::Supported {
            state.desktop.security.exclude_from_capture = self.exclude_from_capture;
        } else {
            state.desktop.security.exclude_from_capture = false;
        }

        let clear_secs = self.clipboard_clear_secs.clamp(5, 300);
        crate::desktop::security::set_configured_clipboard_clear_secs(clear_secs);

        if let Some(unlocked) = state.unlocked_mut() {
            unlocked.feature_views.watchtower.hibp_opt_in = self.hibp_opt_in;
        }

        if !self.quick_access_accelerator.trim().is_empty() {
            state.desktop.shortcuts.quick_access_accelerator =
                self.quick_access_accelerator.trim().to_owned();
        }
        if !self.lock_accelerator.trim().is_empty() {
            state.desktop.shortcuts.lock_accelerator = self.lock_accelerator.trim().to_owned();
        }

        // Preserve explicit environment variable overrides while applying persisted endpoints when
        // no environment override was supplied (without either, the built-in default relay from
        // `PrivateBaseClientConfig::from_env` stays).
        let relay_env_override = std::env::var(arxiph_store::ENV_PRIVATEBASE_RELAY_URL)
            .is_ok_and(|v| !v.trim().is_empty());
        if !relay_env_override
            && let Some(persisted) = normalize_optional_endpoint(&self.relay_endpoint)
        {
            state.client_config.relay_endpoint = Some(persisted);
        }
        if state.client_config.virtual_device.is_none() {
            state.client_config.virtual_device =
                normalize_optional_endpoint(&self.virtual_device_endpoint);
        }

        if let Some(vp) = vault_path {
            let key = crate::desktop::mcp_server::vault_settings_key(vp);
            if let Some(mcp_cfg) = self.vault_mcp_configs.get(&key) {
                state.desktop.mcp_server.enabled = mcp_cfg.enabled;
                if crate::desktop::mcp_server::validate_mcp_bind_input(
                    &mcp_cfg.bind_host,
                    &mcp_cfg.bind_port.to_string(),
                )
                .is_ok()
                {
                    state
                        .desktop
                        .mcp_server
                        .host_edit
                        .replace_text(mcp_cfg.bind_host.clone());
                    state
                        .desktop
                        .mcp_server
                        .port_edit
                        .replace_text(mcp_cfg.bind_port.to_string());
                }
            }
            if let Some(proxy_cfg) = self.vault_proxy_configs.get(&key) {
                state.desktop.outbound_proxy.enabled = proxy_cfg.enabled;
                if crate::desktop::agent_proxy::validate_proxy_bind_strings(
                    &proxy_cfg.bind_host,
                    &proxy_cfg.bind_port.to_string(),
                )
                .is_ok()
                {
                    state
                        .desktop
                        .outbound_proxy
                        .host_edit
                        .replace_text(proxy_cfg.bind_host.clone());
                    state
                        .desktop
                        .outbound_proxy
                        .port_edit
                        .replace_text(proxy_cfg.bind_port.to_string());
                }
            }
        }
    }
}

/// Resolve the default OS per-user settings path (`<config_dir>/arxiph/settings.json`).
#[must_use]
pub fn default_settings_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("ARXIPH_DATA_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join("settings.json");
    }
    if let Some(dir) = crate::mobile_bridge::configured_data_dir() {
        return dir.join("settings.json");
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("arxiph")
                .join("settings.json");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("arxiph").join("settings.json");
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("arxiph").join("settings.json");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("arxiph")
                .join("settings.json");
        }
    }

    PathBuf::from("arxiph-settings.json")
}

/// Load persisted desktop settings from `path`, falling back cleanly to [`PersistedAppSettings::default`]
/// if the file does not exist, exceeds the safety size cap, or contains invalid JSON.
#[must_use]
pub fn load_persisted_settings(path: &Path) -> PersistedAppSettings {
    let Ok(meta) = fs::metadata(path) else {
        return PersistedAppSettings::default();
    };
    if !meta.is_file() || meta.len() > MAX_SETTINGS_FILE_BYTES {
        return PersistedAppSettings::default();
    }
    let Ok(file) = fs::File::open(path) else {
        return PersistedAppSettings::default();
    };
    let mut raw = Vec::with_capacity(meta.len() as usize);
    if file
        .take(MAX_SETTINGS_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .is_err()
        || (raw.len() as u64) > MAX_SETTINGS_FILE_BYTES
    {
        return PersistedAppSettings::default();
    }
    serde_json::from_slice::<PersistedAppSettings>(&raw).unwrap_or_default()
}

/// Atomically persist `settings` to `path` with owner-only permissions (`0o600` file, `0o700`
/// parent directory on Unix).
pub fn save_persisted_settings(path: &Path, settings: &PersistedAppSettings) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create settings directory: {err}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp_path = temp_sibling_path(path);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let file = opts
        .open(&tmp_path)
        .map_err(|err| format!("failed to create temporary settings file: {err}"))?;

    let write_res: Result<(), String> = (|| {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, settings)
            .map_err(|err| format!("failed to serialize settings: {err}"))?;
        writer
            .write_all(b"\n")
            .map_err(|err| format!("failed to finalize settings file: {err}"))?;
        writer
            .flush()
            .map_err(|err| format!("failed to flush settings file: {err}"))?;
        let inner = writer
            .into_inner()
            .map_err(|err| format!("failed to unwrap settings file handle: {err}"))?;
        inner
            .sync_all()
            .map_err(|err| format!("failed to sync settings file: {err}"))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace settings file atomically: {err}"));
    }

    Ok(())
}

fn temp_sibling_path(path: &Path) -> PathBuf {
    let pid = std::process::id();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");
    let tmp_name = format!(".{file_name}.{pid}.{stamp}.tmp");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn normalize_optional_endpoint(raw: &Option<String>) -> Option<String> {
    raw.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

mod theme_pref_serde {
    use super::*;

    pub fn serialize<S>(pref: &ThemePreference, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let label = match pref {
            ThemePreference::System => "system",
            ThemePreference::Dark => "dark",
            ThemePreference::Light => "light",
        };
        serializer.serialize_str(label)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<ThemePreference, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.trim().to_ascii_lowercase().as_str() {
            "dark" => ThemePreference::Dark,
            "light" => ThemePreference::Light,
            _ => ThemePreference::System,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_save_and_load_preserves_all_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("settings.json");

        let expected = PersistedAppSettings {
            theme: ThemePreference::Dark,
            auto_lock_enabled: false,
            auto_lock_idle_secs: 900,
            lock_on_sleep: true,
            lock_on_screen_lock: false,
            exclude_from_capture: false,
            clipboard_clear_secs: 60,
            hibp_opt_in: true,
            quick_access_accelerator: "CmdOrCtrl+Alt+Space".to_owned(),
            lock_accelerator: "CmdOrCtrl+Alt+L".to_owned(),
            relay_endpoint: Some("https://relay.example.invalid".to_owned()),
            virtual_device_endpoint: Some("vd.example.invalid:443".to_owned()),
            keep_running_in_tray: true,
            notify_agent_requests: false,
            recovery_platform_key_opt_in: true,
            auto_update_check: false,
            sync_paused: true,
            vault_mcp_configs: BTreeMap::from([(
                "/tmp/personal.db".to_owned(),
                McpServerPersistedConfig {
                    enabled: true,
                    bind_host: "127.0.0.1".to_owned(),
                    bind_port: 7460,
                },
            )]),
            vault_proxy_configs: BTreeMap::from([(
                "/tmp/personal.db".to_owned(),
                McpServerPersistedConfig {
                    enabled: true,
                    bind_host: "127.0.0.1".to_owned(),
                    bind_port: 7461,
                },
            )]),
        };

        save_persisted_settings(&path, &expected).expect("save settings");
        let loaded = load_persisted_settings(&path);
        assert_eq!(loaded, expected);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn missing_or_corrupt_file_returns_default_without_panicking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.json");
        assert_eq!(
            load_persisted_settings(&missing),
            PersistedAppSettings::default()
        );

        let corrupt = dir.path().join("corrupt.json");
        fs::write(&corrupt, b"{ not valid json").expect("write corrupt");
        assert_eq!(
            load_persisted_settings(&corrupt),
            PersistedAppSettings::default()
        );
    }
}
