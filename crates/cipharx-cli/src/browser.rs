// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cx browser <install|uninstall>` CLI subcommands for WebExtension native messaging host
//! manifest registration and removal.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use cipharx_native_host::manifest::{
    BrowserTarget, InstalledManifest, ManifestInstallConfig, install_manifests, uninstall_manifests,
};

use crate::exit::{CliError, CommandOutput};

#[cfg(windows)]
const NATIVE_HOST_BINARY_NAME: &str = "cipharx-native-host.exe";

#[cfg(not(windows))]
const NATIVE_HOST_BINARY_NAME: &str = "cipharx-native-host";

/// Arguments for the `browser` CLI subcommand group.
#[derive(Debug, clap::Args)]
pub struct BrowserArgs {
    #[command(subcommand)]
    pub command: BrowserCommand,
}

/// Subcommands under `cx browser`.
#[derive(Debug, clap::Subcommand)]
pub enum BrowserCommand {
    /// Register WebExtension native messaging host manifests for installed browsers.
    Install {
        /// Explicit path to the `cipharx-native-host` binary.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Target browser(s): `chrome`, `chromium`, `brave`, `edge`, `firefox` (repeatable or CSV).
        #[arg(long = "browser")]
        browsers: Vec<String>,
        /// Chromium WebExtension ID(s) to authorize in `allowed_origins` (repeatable or CSV;
        /// also read from `CIPHARX_CHROME_EXTENSION_ID` / `CIPHARX_CHROME_EXTENSION_IDS`).
        #[arg(long = "chrome-extension-id")]
        chrome_extension_ids: Vec<String>,
        /// Explicitly opt into the unpacked development Chrome extension ID for local testing.
        #[arg(long = "dev-extension-id")]
        dev_extension_id: bool,
    },
    /// Remove installed WebExtension native messaging host manifests (and Windows HKCU keys).
    Uninstall {
        /// Target browser(s): `chrome`, `chromium`, `brave`, `edge`, `firefox` (defaults to all).
        #[arg(long = "browser")]
        browsers: Vec<String>,
    },
}

/// Execute a `cx browser` subcommand.
pub fn run_browser_command(args: BrowserArgs) -> Result<CommandOutput, CliError> {
    match args.command {
        BrowserCommand::Install {
            binary,
            browsers,
            chrome_extension_ids,
            dev_extension_id,
        } => {
            let installed = run_browser_install_with_options(
                binary,
                &browsers,
                &chrome_extension_ids,
                dev_extension_id,
                None,
            )?;
            let mut out = String::new();
            for entry in &installed {
                let _ = writeln!(
                    out,
                    "Installed {} native messaging manifest: {}",
                    entry.browser,
                    entry.manifest_path.display()
                );
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
        BrowserCommand::Uninstall { browsers } => {
            let removed = run_browser_uninstall(&browsers, None)?;
            if removed.is_empty() {
                return Ok(CommandOutput::stdout(
                    "No installed CiphArx native messaging manifests were found.",
                ));
            }
            let mut out = String::new();
            for path in &removed {
                let _ = writeln!(out, "Removed native messaging manifest: {}", path.display());
            }
            Ok(CommandOutput::stdout(out.trim_end_matches('\n')))
        }
    }
}

/// Install browser native messaging manifests, optionally hermetically under `override_root`.
pub fn run_browser_install(
    binary: Option<PathBuf>,
    browsers: &[String],
    override_root: Option<&Path>,
) -> Result<Vec<InstalledManifest>, CliError> {
    run_browser_install_with_options(binary, browsers, &[], false, override_root)
}

/// Install browser native messaging manifests with explicit Chrome extension ID / dev opt-in
/// controls, optionally hermetically under `override_root`.
pub fn run_browser_install_with_options(
    binary: Option<PathBuf>,
    browsers: &[String],
    chrome_extension_ids: &[String],
    dev_extension_id: bool,
    override_root: Option<&Path>,
) -> Result<Vec<InstalledManifest>, CliError> {
    let targets = resolve_browser_targets(browsers)?;
    let binary_path = resolve_native_host_binary(binary)?;
    let cfg = build_manifest_config(binary_path, chrome_extension_ids, dev_extension_id);

    install_manifests(&targets, &cfg, override_root).map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidInput {
            CliError::usage(err.to_string())
        } else {
            CliError::general(format!(
                "failed to install native messaging manifests: {err}"
            ))
        }
    })
}

/// Remove browser native messaging manifests, optionally hermetically under `override_root`.
pub fn run_browser_uninstall(
    browsers: &[String],
    override_root: Option<&Path>,
) -> Result<Vec<PathBuf>, CliError> {
    let targets = resolve_browser_targets(browsers)?;
    uninstall_manifests(&targets, override_root).map_err(|err| {
        CliError::general(format!(
            "failed to uninstall native messaging manifests: {err}"
        ))
    })
}

fn resolve_browser_targets(raw_browsers: &[String]) -> Result<Vec<BrowserTarget>, CliError> {
    if raw_browsers.is_empty() {
        return Ok(BrowserTarget::ALL.to_vec());
    }

    let mut targets = Vec::new();
    for entry in raw_browsers {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let target = BrowserTarget::from_str(trimmed).map_err(CliError::usage)?;
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }

    if targets.is_empty() {
        return Err(CliError::usage(
            "at least one browser must be specified (chrome, chromium, brave, edge, firefox)",
        ));
    }

    Ok(targets)
}

fn resolve_native_host_binary(override_binary: Option<PathBuf>) -> Result<PathBuf, CliError> {
    if let Some(path) = override_binary {
        if path.as_os_str().is_empty() {
            return Err(CliError::usage("--binary path must not be empty"));
        }
        if path.is_absolute() {
            return Ok(path);
        }
        if let Ok(canon) = fs::canonicalize(&path) {
            return Ok(canon);
        }
        let cwd = std::env::current_dir().map_err(|err| {
            CliError::general(format!("failed to resolve current directory: {err}"))
        })?;
        return Ok(cwd.join(path));
    }

    // 1. Prefer a sibling `cipharx-native-host` next to the running `cx` CLI binary.
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(NATIVE_HOST_BINARY_NAME);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }

    // 2. Search `PATH` for an installed `cipharx-native-host` binary.
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(NATIVE_HOST_BINARY_NAME);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(CliError::not_found(format!(
        "could not locate '{NATIVE_HOST_BINARY_NAME}' next to the cx CLI or on PATH; pass --binary <PATH>"
    )))
}

fn build_manifest_config(
    binary_path: PathBuf,
    cli_chrome_ids: &[String],
    dev_extension_id: bool,
) -> ManifestInstallConfig {
    let mut cfg = ManifestInstallConfig::default_for_binary(binary_path);

    let mut resolved_chrome_ids: Vec<String> = Vec::new();
    for entry in cli_chrome_ids {
        for id in split_non_empty_csv(entry) {
            if !resolved_chrome_ids.contains(&id) {
                resolved_chrome_ids.push(id);
            }
        }
    }

    if resolved_chrome_ids.is_empty() {
        for var in [
            "CIPHARX_CHROME_EXTENSION_ID",
            "CIPHARX_CHROME_EXTENSION_IDS",
        ] {
            if let Ok(raw) = std::env::var(var) {
                for id in split_non_empty_csv(&raw) {
                    if !resolved_chrome_ids.contains(&id) {
                        resolved_chrome_ids.push(id);
                    }
                }
            }
        }
    }

    if !resolved_chrome_ids.is_empty() {
        cfg.chrome_extension_ids = resolved_chrome_ids;
    }

    if dev_extension_id {
        cfg = cfg.with_dev_chrome_extension_id();
    }

    if let Ok(raw) = std::env::var("CIPHARX_FIREFOX_EXTENSION_IDS") {
        let parsed = split_non_empty_csv(&raw);
        if !parsed.is_empty() {
            cfg.firefox_extension_ids = parsed;
        }
    }

    cfg
}

fn split_non_empty_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use cipharx_native_host::manifest::NATIVE_HOST_MANIFEST_FILENAME;
    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        browser: BrowserArgs,
    }

    #[test]
    fn clap_parses_browser_install_and_uninstall_options() {
        let default_cli = TestCli::try_parse_from(["cx", "install"]).unwrap();
        match default_cli.browser.command {
            BrowserCommand::Install {
                binary,
                browsers,
                chrome_extension_ids,
                dev_extension_id,
            } => {
                assert!(binary.is_none());
                assert!(browsers.is_empty());
                assert!(chrome_extension_ids.is_empty());
                assert!(!dev_extension_id);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let explicit_cli = TestCli::try_parse_from([
            "cx",
            "install",
            "--binary",
            "/usr/local/bin/cipharx-native-host",
            "--browser",
            "chrome",
            "--browser",
            "firefox",
            "--chrome-extension-id",
            "abcdefghijklmnopabcdefghijklmnop",
            "--dev-extension-id",
        ])
        .unwrap();
        match explicit_cli.browser.command {
            BrowserCommand::Install {
                binary,
                browsers,
                chrome_extension_ids,
                dev_extension_id,
            } => {
                assert_eq!(
                    binary,
                    Some(PathBuf::from("/usr/local/bin/cipharx-native-host"))
                );
                assert_eq!(browsers, vec!["chrome".to_owned(), "firefox".to_owned()]);
                assert_eq!(
                    chrome_extension_ids,
                    vec!["abcdefghijklmnopabcdefghijklmnop".to_owned()]
                );
                assert!(dev_extension_id);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let uninstall_cli =
            TestCli::try_parse_from(["cx", "uninstall", "--browser", "firefox"]).unwrap();
        match uninstall_cli.browser.command {
            BrowserCommand::Uninstall { browsers } => {
                assert_eq!(browsers, vec!["firefox".to_owned()]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn resolve_targets_defaults_to_all_and_deduplicates() {
        let all = resolve_browser_targets(&[]).unwrap();
        assert_eq!(all, BrowserTarget::ALL);

        let subset = resolve_browser_targets(&[
            "chrome,firefox".to_owned(),
            "Chrome".to_owned(),
            "edge".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            subset,
            vec![
                BrowserTarget::Chrome,
                BrowserTarget::Firefox,
                BrowserTarget::Edge
            ]
        );
    }

    #[test]
    fn resolve_targets_rejects_unknown_browser() {
        let err = resolve_browser_targets(&["safari-legacy".to_owned()]).unwrap_err();
        assert!(err.message.contains("unsupported browser"));
    }

    #[test]
    fn run_browser_install_and_uninstall_hermetically() {
        let root = tempfile::TempDir::new().unwrap();
        let binary = root.path().join(NATIVE_HOST_BINARY_NAME);
        fs::write(&binary, b"").unwrap();

        // Missing Chrome extension ID must fail when targeting Chromium browsers.
        let missing_id = run_browser_install_with_options(
            Some(binary.clone()),
            &["chrome".to_owned()],
            &[],
            false,
            Some(root.path()),
        );
        assert!(missing_id.is_err());

        let installed = run_browser_install_with_options(
            Some(binary.clone()),
            &["chrome".to_owned(), "firefox".to_owned()],
            &["abcdefghijklmnopabcdefghijklmnop".to_owned()],
            false,
            Some(root.path()),
        )
        .unwrap();

        assert_eq!(installed.len(), 2);
        assert_eq!(installed[0].browser, BrowserTarget::Chrome);
        assert_eq!(installed[1].browser, BrowserTarget::Firefox);

        for entry in &installed {
            assert!(entry.manifest_path.starts_with(root.path()));
            assert!(entry.manifest_path.is_file());
            assert_eq!(
                entry.manifest_path.file_name().and_then(|n| n.to_str()),
                Some(NATIVE_HOST_MANIFEST_FILENAME)
            );
            let content = fs::read_to_string(&entry.manifest_path).unwrap();
            assert!(content.contains("com.basedatum.cipharx.native_host"));
        }

        let removed = run_browser_uninstall(
            &["chrome".to_owned(), "firefox".to_owned()],
            Some(root.path()),
        )
        .unwrap();
        assert_eq!(removed.len(), 2);
        for entry in &installed {
            assert!(!entry.manifest_path.exists());
        }
    }
}
