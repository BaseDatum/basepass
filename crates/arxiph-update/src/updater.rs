// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The background update controller: one thread, one small Tokio runtime, a command channel in
//! and an [`UpdateStatus`] snapshot out.
//!
//! Checks run shortly after launch and then every [`CHECK_INTERVAL`] while automatic checks are
//! on, and on demand ([`Updater::check_now`]). A newer verified release is downloaded and staged
//! without asking; the UI then offers "Restart to update" ([`Updater::restart_to_update`]),
//! which swaps the staged build in, schedules the relaunch and reports
//! [`UpdatePhase::Restarting`] so the UI can lock and quit.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use semver::Version;
use tokio::sync::mpsc;

use crate::UpdateError;
use crate::download::{self, DownloadPolicy};
use crate::install::{self, ExchangeFn, InstallKind, Staged};
use crate::manifest::{self, Manifest};
use crate::verify::TrustedKeys;

/// Production manifest: the `latest.json` asset of the latest (non-prerelease) GitHub Release.
pub const MANIFEST_URL: &str =
    "https://github.com/BaseDatum/arxiph/releases/latest/download/latest.json";
/// Every production payload URL must start with this.
pub const RELEASE_DOWNLOAD_PREFIX: &str = "https://github.com/BaseDatum/arxiph/releases/download/";
/// Test-only manifest override. When set, it is the only endpoint (no fallback to production)
/// and payload URLs are not pinned to the GitHub release path; signatures are still required.
pub const URL_ENV: &str = "ARXIPH_UPDATE_URL";
/// Interval between automatic checks.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Delay of the first automatic check after launch.
pub const FIRST_CHECK_DELAY: Duration = Duration::from_secs(20);
/// Random spread added to each automatic check so installs don't poll in lockstep.
const JITTER_SECS: u64 = 15 * 60;

/// Where an update stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdatePhase {
    /// No check has run yet.
    Idle,
    Checking,
    /// The manifest verified and names no newer version.
    UpToDate,
    Downloading {
        version: String,
        received: u64,
        total: u64,
    },
    /// Downloaded and verified; unpacking and checking beside the install.
    Preparing {
        version: String,
    },
    /// Staged; "Restart to update" installs it.
    Ready {
        version: String,
    },
    Installing {
        version: String,
    },
    /// Installed and relaunch scheduled: the app should lock and quit now.
    Restarting {
        version: String,
    },
    /// A newer version exists but this copy can't replace itself (package manager, read-only
    /// folder); `reason` tells the user what to do.
    ManualUpdate {
        version: String,
        reason: String,
    },
    Failed {
        message: String,
    },
}

/// What the UI shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateStatus {
    pub phase: UpdatePhase,
    pub current_version: String,
    pub auto_check: bool,
    pub last_checked: Option<SystemTime>,
    /// Bumped on every change; the UI re-renders only when it moves.
    pub generation: u64,
}

/// Everything the controller needs; [`UpdaterConfig::for_this_app`] builds the production one.
pub struct UpdaterConfig {
    pub manifest_url: String,
    pub payload_url_prefix: Option<String>,
    pub current_version: Version,
    pub auto_check: bool,
    pub first_check_delay: Duration,
    pub check_interval: Duration,
    /// Downloads land here (`<data dir>/updates`).
    pub work_dir: PathBuf,
    pub install: InstallKind,
    pub keys: TrustedKeys,
    pub policy: DownloadPolicy,
    pub exchange: ExchangeFn,
}

impl UpdaterConfig {
    /// Production configuration for the running app. `current_version` is the version this
    /// build was released as (e.g. `0.1.1` or `0.1.1-rc.1`).
    pub fn for_this_app(
        current_version: &str,
        work_dir: PathBuf,
        auto_check: bool,
        exchange: ExchangeFn,
    ) -> Result<Self, UpdateError> {
        let current_version = Version::parse(current_version).map_err(|err| {
            UpdateError::Manifest(format!("app version {current_version:?}: {err}"))
        })?;
        let override_url = std::env::var(URL_ENV).ok().filter(|u| !u.trim().is_empty());
        let (manifest_url, payload_url_prefix) = match override_url {
            Some(url) => {
                tracing::warn!(target: "arxiph_update", url, "update manifest URL overridden by {URL_ENV} (testing only)");
                (url, None)
            }
            None => (
                MANIFEST_URL.to_owned(),
                Some(RELEASE_DOWNLOAD_PREFIX.to_owned()),
            ),
        };
        Ok(Self {
            manifest_url,
            payload_url_prefix,
            current_version,
            auto_check,
            first_check_delay: FIRST_CHECK_DELAY,
            check_interval: CHECK_INTERVAL,
            work_dir,
            install: install::detect_current(),
            keys: TrustedKeys::release()?,
            policy: DownloadPolicy::default(),
            exchange,
        })
    }
}

enum Command {
    CheckNow,
    SetAuto(bool),
    Restart,
}

/// Handle to the update thread. Dropping it stops the thread.
pub struct Updater {
    tx: mpsc::UnboundedSender<Command>,
    shared: Arc<Mutex<UpdateStatus>>,
}

type Notify = Arc<dyn Fn() + Send + Sync>;

impl Updater {
    /// Start the update thread. `notify` is called (from that thread) after every status change.
    pub fn spawn(config: UpdaterConfig, notify: Notify) -> std::io::Result<Self> {
        let shared = Arc::new(Mutex::new(UpdateStatus {
            phase: UpdatePhase::Idle,
            current_version: config.current_version.to_string(),
            auto_check: config.auto_check,
            last_checked: None,
            generation: 0,
        }));
        let (tx, rx) = mpsc::unbounded_channel();
        let worker = Worker {
            shared: Arc::clone(&shared),
            notify,
            staged: None,
            config,
        };
        std::thread::Builder::new()
            .name("arxiph-updater".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        tracing::error!(target: "arxiph_update", error = %err, "updater runtime failed to start");
                        return;
                    }
                };
                runtime.block_on(worker.run(rx));
            })?;
        Ok(Self { tx, shared })
    }

    /// Current status snapshot.
    #[must_use]
    pub fn status(&self) -> UpdateStatus {
        self.shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Check (and download) now, regardless of the automatic setting.
    pub fn check_now(&self) {
        let _ = self.tx.send(Command::CheckNow);
    }

    /// Turn automatic checks on or off.
    pub fn set_auto_check(&self, enabled: bool) {
        let _ = self.tx.send(Command::SetAuto(enabled));
    }

    /// Install the staged update and schedule the relaunch; on success the status becomes
    /// [`UpdatePhase::Restarting`] and the app must quit.
    pub fn restart_to_update(&self) {
        let _ = self.tx.send(Command::Restart);
    }
}

struct Worker {
    shared: Arc<Mutex<UpdateStatus>>,
    notify: Notify,
    staged: Option<Staged>,
    config: UpdaterConfig,
}

impl Worker {
    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Command>) {
        install::cleanup(&self.config.install);
        tracing::info!(
            target: "arxiph_update",
            version = %self.config.current_version,
            install = ?self.config.install,
            manifest = %self.config.manifest_url,
            auto_check = self.config.auto_check,
            "updater started"
        );
        let mut next_check = self
            .config
            .auto_check
            .then(|| tokio::time::Instant::now() + self.config.first_check_delay);
        loop {
            let due = async {
                match next_check {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    None => break,
                    Some(Command::CheckNow) => self.check().await,
                    Some(Command::SetAuto(enabled)) => {
                        self.config.auto_check = enabled;
                        self.update(|s| s.auto_check = enabled);
                        next_check = enabled.then(|| tokio::time::Instant::now() + self.config.first_check_delay);
                        tracing::info!(target: "arxiph_update", enabled, "automatic update checks changed");
                    }
                    Some(Command::Restart) => self.restart(),
                },
                () = due => {
                    self.check().await;
                    next_check = Some(tokio::time::Instant::now() + self.config.check_interval + jitter());
                }
            }
        }
    }

    fn update(&self, f: impl FnOnce(&mut UpdateStatus)) {
        {
            let mut status = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            f(&mut status);
            status.generation += 1;
        }
        (self.notify)();
    }

    fn set_phase(&self, phase: UpdatePhase) {
        self.update(|s| s.phase = phase);
    }

    fn ready_version(&self) -> Option<&str> {
        self.staged.as_ref().map(|s| s.version.as_str())
    }

    async fn check(&mut self) {
        if self.ready_version().is_none() {
            self.set_phase(UpdatePhase::Checking);
        }
        let outcome = self.check_inner().await;
        self.update(|s| s.last_checked = Some(SystemTime::now()));
        match outcome {
            Ok(phase) => self.set_phase(phase),
            Err(err) => {
                tracing::warn!(target: "arxiph_update", error = %err, "update check failed");
                let phase = match self.ready_version() {
                    Some(version) => UpdatePhase::Ready {
                        version: version.to_owned(),
                    },
                    None => UpdatePhase::Failed {
                        message: err.to_string(),
                    },
                };
                self.set_phase(phase);
            }
        }
    }

    async fn check_inner(&mut self) -> Result<UpdatePhase, UpdateError> {
        let cfg = &self.config;
        let https_only = !download::allows_plain_http(&cfg.manifest_url);
        let client = download::build_client(&cfg.policy, https_only)?;
        tracing::info!(target: "arxiph_update", url = %cfg.manifest_url, "checking for updates");
        let body = download::fetch_manifest(&client, &cfg.manifest_url, &cfg.policy).await?;
        let manifest =
            manifest::parse_verified(&body, &cfg.keys, cfg.payload_url_prefix.as_deref())?;
        let remote = manifest.semver()?;
        if !manifest::is_newer(&cfg.current_version, &remote) {
            tracing::info!(target: "arxiph_update", current = %cfg.current_version, latest = %remote, "up to date");
            return Ok(UpdatePhase::UpToDate);
        }
        let version = remote.to_string();
        if self.ready_version() == Some(version.as_str()) {
            return Ok(UpdatePhase::Ready { version });
        }
        tracing::info!(target: "arxiph_update", current = %cfg.current_version, latest = %remote, "update available");
        let Some(key) = install::platform_key(&cfg.install) else {
            let reason = match &cfg.install {
                InstallKind::Unsupported { reason } => reason.clone(),
                _ => "this platform has no automatic updates".to_owned(),
            };
            return Ok(UpdatePhase::ManualUpdate { version, reason });
        };
        if let Err(err) = cfg.install.check_writable() {
            return Ok(UpdatePhase::ManualUpdate {
                version,
                reason: err.to_string(),
            });
        }
        let Some(asset) = manifest.platforms.get(&key).cloned() else {
            return Err(UpdateError::Manifest(format!(
                "release {version} has no {key} build"
            )));
        };
        let staged = self
            .download_and_stage(&client, &manifest, &asset, &version)
            .await?;
        self.staged = Some(staged);
        Ok(UpdatePhase::Ready { version })
    }

    async fn download_and_stage(
        &self,
        client: &reqwest::Client,
        manifest: &Manifest,
        asset: &manifest::PlatformAsset,
        version: &str,
    ) -> Result<Staged, UpdateError> {
        let cfg = &self.config;
        tokio::fs::create_dir_all(&cfg.work_dir).await?;
        let dest = cfg.work_dir.join(format!("{}.partial", asset.name));
        tracing::info!(
            target: "arxiph_update",
            version,
            tag = %manifest.tag,
            url = %asset.url,
            size = asset.size,
            "downloading update"
        );
        let mut last_reported = (0u64, std::time::Instant::now());
        let mut progress = |received: u64, total: u64| {
            // Repaint at most ~10 times a second or per 1 %, and always at the ends.
            let step = total / 100;
            let now = std::time::Instant::now();
            if received == 0
                || received == total
                || received.saturating_sub(last_reported.0) >= step.max(1)
                    && now.duration_since(last_reported.1) >= Duration::from_millis(100)
            {
                last_reported = (received, now);
                self.set_phase(UpdatePhase::Downloading {
                    version: version.to_owned(),
                    received,
                    total,
                });
            }
        };
        let result =
            download::download_payload(client, asset, &cfg.keys, &dest, &cfg.policy, &mut progress)
                .await;
        if let Err(err) = result {
            let _ = tokio::fs::remove_file(&dest).await;
            return Err(err);
        }
        tracing::info!(target: "arxiph_update", version, "update downloaded; size, SHA-256, SHA-512, minisign and ML-DSA-65 verified");
        self.set_phase(UpdatePhase::Preparing {
            version: version.to_owned(),
        });
        let install = cfg.install.clone();
        let version_owned = version.to_owned();
        let payload = dest.clone();
        let expected_sha256 = asset.sha256.clone();
        let expires_at_unix_secs = manifest.expires_at_unix_secs()?;
        let staged = tokio::task::spawn_blocking(move || {
            install::stage_verified(
                &install,
                &payload,
                &expected_sha256,
                &version_owned,
                expires_at_unix_secs,
            )
        })
        .await
        .map_err(|err| UpdateError::Install(format!("staging task: {err}")))?;
        let _ = tokio::fs::remove_file(&dest).await;
        staged
    }

    fn restart(&mut self) {
        let Some(staged) = self.staged.take() else {
            tracing::warn!(target: "arxiph_update", "restart requested with no staged update");
            return;
        };
        let version = staged.version.clone();
        self.set_phase(UpdatePhase::Installing {
            version: version.clone(),
        });
        let result = install::apply(&staged, self.config.exchange)
            .and_then(|()| install::relaunch_after_exit(&staged, std::process::id()));
        match result {
            Ok(()) => {
                tracing::info!(target: "arxiph_update", version, "update installed; relaunching");
                self.set_phase(UpdatePhase::Restarting { version });
            }
            Err(err) => {
                tracing::error!(target: "arxiph_update", version, error = %err, "installing the update failed");
                install::cleanup(&self.config.install);
                self.set_phase(UpdatePhase::Failed {
                    message: err.to_string(),
                });
            }
        }
    }
}

fn jitter() -> Duration {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    Duration::from_secs(nanos % JITTER_SECS)
}
