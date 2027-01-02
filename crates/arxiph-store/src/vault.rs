// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! [`ArxiphVault`] handle, [`VaultProfile`], [`VaultOpenOptions`], `VaultStore`
//! implementation, and [`VaultPasskeyStorage`] adapter over [`privatebase::PrivateBase`].

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arxiph_core::ItemType;
use arxiph_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
use arxiph_core::item::{
    AttachmentMeta, Folder, ItemContent, ItemMetadata, ItemPayload, LoginUri, PasskeyItem,
    VaultItem,
};
use arxiph_core::passkey::{PasskeyError, PasskeyStorage, StoredPasskey};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{ExposeSecret, SecretBytes, SecretString};
use arxiph_crypto::{
    ItemKey, SYMMETRIC_KEY_LEN, SealedPayload, SecurityLevel, VaultItemKey, VaultKey,
    WrappedItemKey, XCHACHA20_NONCE_LEN, derive_vault_item_key,
};
use privatebase::{
    BiometricPromptOptions, BiometricProvider, DatabaseId, KdfProfile, KeyGate, LockConfig,
    LockController, LockScope, LockStateEvent, LockStateSubscription, LockedSyncMode, Options,
    PrivateBase, SecretValue, Watch, WatchGuard,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use crate::activity::{self, ActivityEvent};
use crate::attachments;
use crate::error::StoreError;
use crate::folders;
use crate::history::{self, PasswordHistorySnapshot};
use crate::items;
use crate::schema;
use crate::search::{InMemorySearchIndex, SearchHit, SearchQuery};
use crate::tags::{self, TagRecord};
use crate::traits::{ItemFilter, VaultStore};
use crate::trash::{self, TrashPurgeReport};
use crate::util::system_now_ms;
pub(crate) use crate::util::{i64_to_u64, new_uuid_v7, u64_to_i64};
use crate::watch::{
    self, CHANGE_CHANNEL_CAPACITY, ItemChangeEvent, MOBILE_CHANGE_CHANNEL_CAPACITY,
    VaultLockListener, install_internal_items_watch,
};

/// Binary format version byte for encoded [`WrappedItemKey`] and [`SealedPayload`] blobs.
const CRYPTO_BLOB_VERSION_V1: u8 = 0x01;

pub use arxiph_core::project::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, DEFAULT_PRIVATEBASE_RELAY_URL,
    ENV_LINK_HOST, ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_ENVIRONMENT,
    ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, ENV_PRIVATEBASE_RELAY_URL,
    ENV_PRIVATEBASE_VD_ADDR,
};

/// Browser relay WebSocket URL for link relay hints derived from the configured sync relay.
pub(crate) fn link_relay_ws_url_for(options: &Options) -> Option<String> {
    options
        .relay_endpoint
        .as_deref()
        .and_then(arxiph_core::project::hosted_relay_ws_url)
}

/// Public client-side Private Base project configuration for Arxiph.
///
/// Contains only public project identifiers (never any secret key). Defaults to the
/// canonical Arxiph production project and `https://link.arxiph.com` link host, and can be
/// overridden via environment variables (`ARXIPH_PRIVATEBASE_APP_ID`,
/// `ARXIPH_PRIVATEBASE_PUBLISHABLE_KEY`, `ARXIPH_PRIVATEBASE_REGION`,
/// `ARXIPH_PRIVATEBASE_ENVIRONMENT`, `ARXIPH_PRIVATEBASE_RELAY_URL`,
/// `ARXIPH_PRIVATEBASE_VD_ADDR`, `ARXIPH_LINK_HOST`) or explicit field assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateBaseProjectConfig {
    /// 32-char lowercase hex Private Base project ID.
    pub app_id: String,
    /// Public Private Base publishable key (`pb_pub_...`).
    pub publishable_key: String,
    /// Deployment region (e.g. `"eu-central"`).
    pub region: String,
    /// Deployment environment (e.g. `"production"`).
    pub environment: String,
    /// Bare hostname serving Arxiph Send and Request links (default `"link.arxiph.com"`).
    #[serde(default = "default_link_host_string")]
    pub link_host: String,
    /// Optional explicit Private Base relay endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_endpoint: Option<String>,
    /// Optional explicit Private Base Virtual Device endpoint address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_device: Option<String>,
}

fn default_link_host_string() -> String {
    DEFAULT_LINK_HOST.to_owned()
}

impl Default for PrivateBaseProjectConfig {
    fn default() -> Self {
        Self {
            app_id: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
            publishable_key: DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY.to_owned(),
            region: DEFAULT_PRIVATEBASE_REGION.to_owned(),
            environment: DEFAULT_PRIVATEBASE_ENVIRONMENT.to_owned(),
            link_host: DEFAULT_LINK_HOST.to_owned(),
            relay_endpoint: None,
            virtual_device: None,
        }
    }
}

impl PrivateBaseProjectConfig {
    /// Load project configuration using canonical Arxiph production defaults, applying
    /// non-empty `ARXIPH_PRIVATEBASE_*` and `ARXIPH_LINK_HOST` environment overrides when present.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Hermetic resolver accepting a custom lookup function (used by unit/integration tests
    /// without mutating global process environment state).
    #[must_use]
    pub fn from_env_with<F>(mut lookup: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut read = |name: &str| -> Option<String> {
            lookup(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let mut cfg = Self::default();
        if let Some(v) = read(ENV_PRIVATEBASE_APP_ID) {
            cfg.app_id = v;
        }
        if let Some(v) = read(ENV_PRIVATEBASE_PUBLISHABLE_KEY) {
            cfg.publishable_key = v;
        }
        if let Some(v) = read(ENV_PRIVATEBASE_REGION) {
            cfg.region = v;
        }
        if let Some(v) = read(ENV_PRIVATEBASE_ENVIRONMENT) {
            cfg.environment = v;
        }
        if let Some(v) = read(ENV_LINK_HOST)
            .or_else(|| read(crate::viewer_branding::ENV_PRIVATEBASE_VIEWER_HOST))
        {
            cfg.link_host = v;
        }
        // Production defaults to the canonical Private Base relay (`off`/`none` disables relays).
        cfg.relay_endpoint = match read(ENV_PRIVATEBASE_RELAY_URL) {
            Some(v) if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") => None,
            Some(v) => Some(v),
            None => Some(DEFAULT_PRIVATEBASE_RELAY_URL.to_owned()),
        };
        if let Some(v) = read(ENV_PRIVATEBASE_VD_ADDR) {
            cfg.virtual_device = Some(v);
        }
        cfg
    }

    /// Apply `relay_endpoint`, `virtual_device`, `lan_discovery`, and `relay_presence_discovery`
    /// onto [`privatebase::Options`] (`QuickstartOptions`). LAN discovery follows
    /// [`crate::lan_discovery_enabled`] (on for every app platform; iOS behind
    /// [`crate::IOS_LAN_DISCOVERY`]).
    #[must_use]
    pub fn apply_to_privatebase_options(
        &self,
        mut opts: privatebase::Options,
    ) -> privatebase::Options {
        if let Some(relay) = self
            .relay_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            opts = opts.relay(relay);
        }
        if let Some(vd) = self
            .virtual_device
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            opts = opts.virtual_device(vd);
        }
        opts.lan_discovery(crate::lan_discovery_enabled())
            .relay_presence_discovery(true)
    }

    /// Resolve the canonical Send/Request viewer base URL (`https://<link_host>/s/`).
    #[must_use]
    pub fn link_base_url(&self) -> String {
        let host = self.link_host.trim().trim_end_matches('/');
        if host.is_empty() {
            DEFAULT_LINK_BASE_URL.to_owned()
        } else if host.starts_with("https://") || host.starts_with("http://") {
            if host.ends_with("/s") {
                format!("{host}/")
            } else {
                format!("{host}/s/")
            }
        } else {
            format!("https://{}/s/", host.to_ascii_lowercase())
        }
    }

    /// Decode [`Self::app_id`] into its 16-byte Private Base application identifier.
    pub fn app_id_bytes(&self) -> Result<[u8; 16], StoreError> {
        let mut out = [0u8; 16];
        hex::decode_to_slice(self.app_id.trim(), &mut out).map_err(|err| {
            StoreError::Validation(format!(
                "invalid Private Base app_id (expected 32 hex chars): {err}"
            ))
        })?;
        Ok(out)
    }
}

/// Logical Private Base database name used for the app's single local vault.
///
/// Private Base derives the OS-keystore key slot from `(vault path, database name)`
/// (`privatebase-{stem}-{database_name}-{hash(path)}`). Every UI/extension entry point that
/// opens the local vault MUST use this same database name, or it looks up a different key
/// slot, generates a fresh at-rest key, and fails to decrypt existing pages (`E2003`).
pub const LOCAL_VAULT_DATABASE_NAME: &str = "main";

/// Device resource profile selecting blob fetch policy and Argon2id KDF defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultProfile {
    /// Desktop profile: `BlobFetchPolicy::Eager`, `KdfProfile::Standard` (64 MiB Argon2id).
    Desktop,
    /// Mobile/extension profile: `BlobFetchPolicy::OnDemand` (128 MiB budget),
    /// `KdfProfile::MobileLowMemory` (19 MiB Argon2id).
    Mobile,
}

impl VaultProfile {
    /// Return the compile-time default [`VaultProfile`] for the current target platform.
    #[must_use]
    pub const fn platform_default() -> Self {
        #[cfg(any(target_os = "ios", target_os = "android"))]
        {
            Self::Mobile
        }
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        {
            Self::Desktop
        }
    }
}

/// Arxiph's default app-lock policy: whole-database lock with a 15-minute idle timeout, locking
/// on app background, screen lock, and system sleep, parking inbound sync while locked.
///
/// User auto-lock settings (`ApplyLockConfig`) refine the idle timeout and OS triggers; the gate
/// itself always stays enabled.
#[must_use]
pub fn default_lock_config() -> LockConfig {
    LockConfig::notes_app()
        .scope(LockScope::WholeDatabase)
        .idle_timeout(Some(Duration::from_secs(15 * 60)))
        .lock_on_background(true)
        .lock_on_screen_lock(true)
        .lock_on_system_sleep(true)
        .locked_sync_mode(LockedSyncMode::receive_and_park_default())
}

/// Whether `options` explicitly opt out of the unlock-method invariant in a test build.
///
/// Only test builds (`insecure-unprotected-vaults`, enabled from dev-dependencies) may keep a
/// vault with no unlock method usable, and only with an explicit [`LockConfig::off`] or
/// [`VaultOpenOptions::insecure_allow_unprotected`]. Production builds ignore both and always
/// gate such vaults behind master-password creation.
const fn allows_unprotected(lock_config: &LockConfig, insecure_allow_unprotected: bool) -> bool {
    cfg!(feature = "insecure-unprotected-vaults")
        && (!lock_config.enabled || insecure_allow_unprotected)
}

/// Configuration for opening a [`ArxiphVault`].
#[derive(Debug, Clone)]
pub struct VaultOpenOptions {
    /// Resource profile (`Desktop` eager blobs vs `Mobile` on-demand 128 MiB budget).
    pub profile: VaultProfile,
    /// Human-readable vault name stored in `vault_meta` on initial creation.
    pub vault_name: String,
    /// Cryptographic security level written to `vault_meta` on initial creation
    /// (defaults to [`SecurityLevel::Cnsa2`]).
    pub security_level: SecurityLevel,
    /// When `true`, strictly enforce PQ TLS (`tls://`/`https://`/`wss://`) for configured relay
    /// and Virtual Device sync endpoints even on loopback, refusing plaintext `tcp://` links.
    pub require_pq_transport: bool,
    /// App-lock policy (defaults to [`default_lock_config`]).
    pub lock_config: LockConfig,
    /// TEST BUILDS ONLY: keep a vault without any unlock method usable. Ignored unless the
    /// `insecure-unprotected-vaults` feature (enabled from dev-dependencies) is on.
    pub insecure_allow_unprotected: bool,
    /// Underlying Private Base database options (keystore, networking, invites, peers).
    pub privatebase_options: Options,
}

impl Default for VaultOpenOptions {
    fn default() -> Self {
        Self {
            profile: VaultProfile::platform_default(),
            vault_name: "Personal".to_owned(),
            security_level: SecurityLevel::default(),
            require_pq_transport: false,
            lock_config: default_lock_config(),
            insecure_allow_unprotected: false,
            privatebase_options: Options::default(),
        }
    }
}

impl VaultOpenOptions {
    /// Construct [`VaultOpenOptions`] with a custom vault name and platform defaults.
    #[must_use]
    pub fn new(vault_name: impl Into<String>) -> Self {
        Self {
            vault_name: vault_name.into(),
            ..Self::default()
        }
    }

    /// Override the [`VaultProfile`].
    #[must_use]
    pub const fn with_profile(mut self, profile: VaultProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Override the initial [`SecurityLevel`] used when creating a new vault.
    #[must_use]
    pub const fn with_security_level(mut self, security_level: SecurityLevel) -> Self {
        self.security_level = security_level;
        self
    }

    /// Enforce strict PQ TLS transport (refusing plaintext relay/Virtual Device URLs even on
    /// loopback) when opening or joining a synced vault.
    #[must_use]
    pub const fn with_require_pq_transport(mut self, require_pq_transport: bool) -> Self {
        self.require_pq_transport = require_pq_transport;
        self
    }

    /// Override the [`LockConfig`].
    #[must_use]
    pub fn with_lock_config(mut self, lock_config: LockConfig) -> Self {
        self.lock_config = lock_config;
        self
    }

    /// TEST BUILDS ONLY: keep a vault without any unlock method usable.
    #[cfg(feature = "insecure-unprotected-vaults")]
    #[must_use]
    pub const fn allow_unprotected_for_tests(mut self) -> Self {
        self.insecure_allow_unprotected = true;
        self
    }

    /// Override the underlying [`privatebase::Options`].
    #[must_use]
    pub fn with_privatebase_options(mut self, privatebase_options: Options) -> Self {
        self.privatebase_options = privatebase_options;
        self
    }
}

/// Encrypted local-first Arxiph vault backed by [`privatebase::PrivateBase`].
///
/// Holds zero decrypted `VaultItemKey` or `ItemKey` material across calls: keys are read
/// transiently via Private Base `SecretHandle`s inside zeroizing wrappers and dropped
/// immediately after each cryptographic operation. On lock, Private Base evicts all SQLite
/// and sync keys from RAM and our lock listener immediately wipes the in-memory search index.
pub struct ArxiphVault {
    pb: Arc<PrivateBase>,
    profile: VaultProfile,
    /// `true` for local-only mobile extension opens (`VaultProfile::Mobile` with
    /// `network_enabled = false`), which use the strict 64 KiB SQLite page-cache budget to stay
    /// inside iOS's 30 MiB AutoFill Jetsam ceiling.
    low_memory_mobile_cache: bool,
    vault_name: String,
    initial_security_level: SecurityLevel,
    vault_id: RwLock<VaultId>,
    desired_lock_config: RwLock<LockConfig>,
    /// Test-only explicit opt-out of the unlock-method invariant (see [`allows_unprotected`]).
    allow_unprotected: bool,
    /// Test-only opt-in allowing loopback LAN-only link opens in local integration tests.
    #[cfg(feature = "insecure-unprotected-vaults")]
    allow_loopback_links: AtomicBool,
    /// `true` while the database is open with no unlock method: the handle reports locked and
    /// refuses every data operation until a master password is configured.
    setup_required: Arc<AtomicBool>,
    /// `true` when the handle opened sealed and sync started before the first unlock (the blob
    /// fetch scheduler cannot start while sealed and needs a sync restart after unlock).
    #[cfg(feature = "sync")]
    sync_started_sealed: AtomicBool,
    /// `true` only when the user explicitly paused sync (or the handle was opened with
    /// `network_enabled = false`). Lifecycle seal/unlock/teardown never sets this flag.
    sync_paused: AtomicBool,
    search_index: Arc<RwLock<InMemorySearchIndex>>,
    changes_tx: broadcast::Sender<ItemChangeEvent>,
    revision: Arc<AtomicU64>,
    blob_bridge_active: Arc<AtomicBool>,
    /// Filesystem path of the encrypted SQLite database when opened from disk (`None` for
    /// in-memory or `from_privatebase` handles).
    db_path: std::sync::OnceLock<PathBuf>,
    /// O(1) unlock staging and continuous batched background drainer for parked updates.
    park_drainer: crate::park_drain::ParkDrainCoordinator,
    /// Browser relay WebSocket URL for link relay hints, derived from the sync relay endpoint
    /// at open (`None` when no hosted relay is configured).
    link_relay_ws_url: std::sync::OnceLock<Option<String>>,
    /// Set once `contacts::configure_contacts` has configured hosted auth and the handles engine
    /// on this handle (Private Base accepts that configuration only once per handle).
    #[cfg(feature = "full")]
    contacts_setup: std::sync::OnceLock<()>,
    /// Set as soon as `pb.handles().configure()` succeeded on this handle, so a setup that
    /// failed later (auth, engine build) retries without a second `configure()` (`E1000`).
    #[cfg(feature = "full")]
    handles_configured: std::sync::OnceLock<()>,
    /// When this process may next ask Private Base to connect the hosted Virtual Device
    /// ([`crate::virtual_device::VdConnectGate`]).
    vd_gate: std::sync::Mutex<crate::virtual_device::VdConnectGate>,
    _lock_sub: Option<LockStateSubscription>,
    _items_watch: Option<WatchGuard>,
}

impl fmt::Debug for ArxiphVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArxiphVault")
            .field("vault_id", &self.vault_id())
            .field("profile", &self.profile)
            .field("is_locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

impl ArxiphVault {
    /// Open or create an encrypted Arxiph vault at `path`.
    ///
    /// When the database opens unlocked, idempotently initializes all 14 CRDT tables,
    /// merge rules, secret columns, history depths, and sealed blob policies, and primes
    /// the in-memory search index. When the database opens sealed (a local lock gate exists
    /// on disk), returns cleanly in the locked state until unlocked.
    ///
    /// A vault with no unlock method (fresh, joined, or a legacy vault keyed only by the OS
    /// keystore) is never handed out unlocked: it reports [`VaultStore::is_locked`] and every
    /// data operation fails with [`StoreError::UnlockMethodNotConfigured`] until
    /// [`Self::configure_master_password`] succeeds.
    pub async fn open(
        path: impl AsRef<Path>,
        options: VaultOpenOptions,
    ) -> Result<Self, StoreError> {
        crate::security_level::validate_sync_transport_policy(
            options.security_level,
            options.require_pq_transport,
            &options.privatebase_options,
        )?;
        let is_join = options.privatebase_options.invite.is_some();
        let sync_paused = !options.privatebase_options.network_enabled;
        let install_items_watch =
            options.profile != VaultProfile::Mobile || options.privatebase_options.network_enabled;
        let relay_ws_url = link_relay_ws_url_for(&options.privatebase_options);
        let db_path = path.as_ref().to_path_buf();
        let pb = Arc::new(
            PrivateBase::open_with(&db_path, options.privatebase_options)
                .await
                .map_err(StoreError::from_privatebase)?,
        );
        let vault = Self::build_from_privatebase_with_level(
            pb,
            options.profile,
            options.vault_name,
            options.security_level,
            options.lock_config,
            options.insecure_allow_unprotected,
            !is_join,
            install_items_watch,
        )?;
        vault.set_db_path(db_path);
        vault.set_sync_paused_flag(sync_paused);
        vault.set_link_relay_ws_url(relay_ws_url);
        Ok(vault)
    }

    /// Record the filesystem path of this vault's SQLite database file.
    pub(crate) fn set_db_path(&self, path: PathBuf) {
        let _ = self.db_path.set(path);
    }

    /// Return the filesystem path of this vault's SQLite database file, when opened from disk.
    #[must_use]
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.get().map(PathBuf::as_path)
    }

    /// Record the browser relay WebSocket URL used for Send/Request link relay hints and apply
    /// it to the open handle's [`privatebase::LinkConfig`] (re-applied on every unlock).
    pub(crate) fn set_link_relay_ws_url(&self, relay_ws_url: Option<String>) {
        let _ = self.link_relay_ws_url.set(relay_ws_url);
        if !self.pb.is_locked() {
            self.apply_link_relay_ws_url();
        }
    }

    /// Set `LinkConfig.relay_ws_url` when it is unset, so links made with no Virtual Device are
    /// relay-reachable (`WhileYourDevicesAreOnline`) instead of LAN only.
    fn apply_link_relay_ws_url(&self) {
        #[cfg(feature = "full")]
        if let Some(Some(ws_url)) = self.link_relay_ws_url.get()
            && let Ok(mut link_cfg) = self.pb.link_config()
            && link_cfg.relay_ws_url.is_none()
        {
            link_cfg.relay_ws_url = Some(ws_url.clone());
            let _ = self.pb.set_link_config(link_cfg);
        }
    }

    /// Wrap an already-open [`Arc<PrivateBase>`] handle as a [`ArxiphVault`].
    ///
    /// Safe to call whether `pb` is currently unlocked or opened sealed.
    pub fn from_privatebase(
        pb: Arc<PrivateBase>,
        profile: VaultProfile,
    ) -> Result<Self, StoreError> {
        let vault_name = pb.database_name().to_owned();
        let vault = Self::build_from_privatebase(
            pb,
            profile,
            vault_name,
            default_lock_config(),
            false,
            false,
        )?;
        #[cfg(feature = "sync")]
        if !vault.pb.is_locked() && !vault.pb.is_sync_running() {
            vault.set_sync_paused_flag(true);
        }
        Ok(vault)
    }

    /// Wrap an already-open [`Arc<PrivateBase>`] handle returned by device-approval recovery with
    /// the caller's [`VaultOpenOptions`] (preserving the live `SyncService` and approver peer
    /// address instead of closing and reopening the database).
    pub fn from_recovered_privatebase(
        pb: Arc<PrivateBase>,
        options: VaultOpenOptions,
    ) -> Result<Self, StoreError> {
        let relay_ws_url = link_relay_ws_url_for(&options.privatebase_options);
        let vault = Self::build_from_privatebase(
            pb,
            options.profile,
            options.vault_name,
            options.lock_config,
            options.insecure_allow_unprotected,
            false,
        )?;
        vault.set_link_relay_ws_url(relay_ws_url);
        Ok(vault)
    }

    /// TEST BUILDS ONLY: permit loopback LAN-only link opens on this vault handle.
    #[cfg(feature = "insecure-unprotected-vaults")]
    pub fn set_allow_loopback_links_for_tests(&self, allow: bool) {
        self.allow_loopback_links.store(allow, Ordering::Relaxed);
    }

    #[cfg(feature = "full")]
    pub(crate) fn loopback_links_allowed(&self) -> bool {
        #[cfg(feature = "insecure-unprotected-vaults")]
        {
            self.allow_loopback_links.load(Ordering::Relaxed)
        }
        #[cfg(not(feature = "insecure-unprotected-vaults"))]
        {
            false
        }
    }

    pub(crate) fn build_from_privatebase(
        pb: Arc<PrivateBase>,
        profile: VaultProfile,
        vault_name: String,
        desired_lock_config: LockConfig,
        insecure_allow_unprotected: bool,
        eager_init_meta: bool,
    ) -> Result<Self, StoreError> {
        Self::build_from_privatebase_with_level(
            pb,
            profile,
            vault_name,
            SecurityLevel::default(),
            desired_lock_config,
            insecure_allow_unprotected,
            eager_init_meta,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_from_privatebase_with_level(
        pb: Arc<PrivateBase>,
        profile: VaultProfile,
        vault_name: String,
        initial_security_level: SecurityLevel,
        desired_lock_config: LockConfig,
        insecure_allow_unprotected: bool,
        eager_init_meta: bool,
        install_items_watch: bool,
    ) -> Result<Self, StoreError> {
        let fallback_id = vault_id_from_database_id(pb.database_id());
        let search_index = Arc::new(RwLock::new(InMemorySearchIndex::new()));
        let channel_cap = if profile == VaultProfile::Mobile {
            MOBILE_CHANGE_CHANNEL_CAPACITY
        } else {
            CHANGE_CHANNEL_CAPACITY
        };
        let (changes_tx, _) = broadcast::channel(channel_cap);
        let revision = Arc::new(AtomicU64::new(0));

        let listener = Arc::new(VaultLockListener::new(
            Arc::clone(&search_index),
            changes_tx.clone(),
        ));
        let lock_sub = pb.subscribe_lock_state(listener);

        let allow_unprotected =
            allows_unprotected(&desired_lock_config, insecure_allow_unprotected);
        // Outside the explicit test opt-out a disabled policy would leave the vault unlockable
        // forever once a password exists: always fall back to the default app lock.
        let desired_lock_config = if desired_lock_config.enabled || allow_unprotected {
            desired_lock_config
        } else {
            default_lock_config()
        };
        let opened_sealed = pb.is_locked();
        #[cfg(feature = "sync")]
        let sync_started_sealed = opened_sealed && pb.is_sync_running();

        let setup_required = Arc::new(AtomicBool::new(false));
        let park_drainer = crate::park_drain::ParkDrainCoordinator::new(
            &pb,
            Arc::clone(&search_index),
            changes_tx.clone(),
            Arc::clone(&revision),
            Arc::clone(&setup_required),
        );

        let low_memory_mobile_cache = profile == VaultProfile::Mobile && !install_items_watch;
        let mut vault = Self {
            pb,
            profile,
            low_memory_mobile_cache,
            vault_name,
            initial_security_level,
            vault_id: RwLock::new(fallback_id),
            desired_lock_config: RwLock::new(desired_lock_config),
            allow_unprotected,
            #[cfg(feature = "insecure-unprotected-vaults")]
            allow_loopback_links: AtomicBool::new(false),
            setup_required,
            #[cfg(feature = "sync")]
            sync_started_sealed: AtomicBool::new(sync_started_sealed),
            sync_paused: AtomicBool::new(false),
            search_index,
            changes_tx,
            revision,
            blob_bridge_active: Arc::new(AtomicBool::new(false)),
            db_path: std::sync::OnceLock::new(),
            park_drainer,
            link_relay_ws_url: std::sync::OnceLock::new(),
            #[cfg(feature = "full")]
            contacts_setup: std::sync::OnceLock::new(),
            #[cfg(feature = "full")]
            handles_configured: std::sync::OnceLock::new(),
            vd_gate: std::sync::Mutex::new(crate::virtual_device::VdConnectGate::default()),
            _lock_sub: Some(lock_sub),
            _items_watch: None,
        };

        if !opened_sealed {
            vault.initialize_unlocked(eager_init_meta)?;
            vault.refresh_unlock_method_state();
            if !vault.requires_unlock_method_setup() {
                vault.apply_lock_config_if_ready()?;
                vault.trigger_park_drain();
            }
        }

        // Synced vaults keep the RAM search index (which `list_items` and `search` read) fresh
        // through a Private Base watch on `vault_items`: without it, rows arriving by sync stay
        // invisible until the next unlock rebuilds the index. Local-only mobile extensions
        // (`VaultProfile::Mobile` with `network_enabled = false`) receive no remote sync writes
        // and already update `search_index` on local mutations, so skipping the watch avoids
        // opening a second encrypted SQLite reader connection and `NativeHubDriver` thread inside
        // the 30 MiB iOS AutoFill Jetsam budget.
        if install_items_watch {
            vault._items_watch = install_internal_items_watch(
                &vault.pb,
                Arc::clone(&vault.search_index),
                vault.changes_tx.clone(),
                Arc::clone(&vault.revision),
            );
        }

        Ok(vault)
    }

    /// Borrow the underlying [`Arc<PrivateBase>`] handle.
    #[must_use]
    pub fn privatebase(&self) -> &Arc<PrivateBase> {
        &self.pb
    }

    /// Return the database's [`LockController`] (callable while locked).
    #[must_use]
    pub fn lock_controller(&self) -> Arc<LockController> {
        self.pb.lock_controller()
    }

    /// Virtual Device connect backoff shared by every caller on this handle.
    #[cfg_attr(not(feature = "sync"), allow(dead_code))]
    pub(crate) fn vd_gate(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::virtual_device::VdConnectGate> {
        self.vd_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// One-shot marker for [`crate::contacts::configure_contacts`].
    #[cfg(feature = "full")]
    pub(crate) fn contacts_setup_cell(&self) -> &std::sync::OnceLock<()> {
        &self.contacts_setup
    }

    /// One-shot marker for this handle's single `pb.handles().configure()`.
    #[cfg(feature = "full")]
    pub(crate) fn handles_configured_cell(&self) -> &std::sync::OnceLock<()> {
        &self.handles_configured
    }

    /// `pb.handles()` once handles/contacts are attached ([`crate::contacts::configure_contacts`]).
    ///
    /// Fails with [`StoreError::Locked`] while locked and [`StoreError::ContactsNotAttached`]
    /// before the attach: Private Base builds its engines on the first handles/contacts call,
    /// and a build before the attach has no hosted auth and rejects the later `configure()`.
    #[cfg(feature = "full")]
    pub(crate) fn pb_handles(&self) -> Result<privatebase::Handles<'_>, StoreError> {
        self.ensure_contacts_attached()?;
        Ok(self.pb.handles())
    }

    /// `pb.contacts()` once handles/contacts are attached (see [`Self::pb_handles`]).
    #[cfg(feature = "full")]
    pub(crate) fn pb_contacts(&self) -> Result<privatebase::Contacts<'_>, StoreError> {
        self.ensure_contacts_attached()?;
        Ok(self.pb.contacts())
    }

    /// Unlocked and handles/contacts attached on this handle.
    #[cfg(feature = "full")]
    pub(crate) fn ensure_contacts_attached(&self) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        if self.contacts_setup.get().is_none() {
            return Err(StoreError::ContactsNotAttached);
        }
        Ok(())
    }

    pub(crate) fn blob_bridge_active(&self) -> &Arc<AtomicBool> {
        &self.blob_bridge_active
    }

    /// Return `true` when the user explicitly paused sync on this handle (or the vault was
    /// opened with networking disabled). Never flipped by lock/suspend lifecycle teardown.
    #[must_use]
    pub fn is_sync_paused(&self) -> bool {
        self.sync_paused.load(Ordering::Acquire)
    }

    pub(crate) fn set_sync_paused_flag(&self, paused: bool) {
        self.sync_paused.store(paused, Ordering::Release);
    }

    /// Return this vault's configured [`VaultProfile`].
    #[must_use]
    pub const fn profile(&self) -> VaultProfile {
        self.profile
    }

    /// Read this vault's configured [`SecurityLevel`] from the singleton `vault_meta` row
    /// (defaults to [`SecurityLevel::Cnsa2`] when uninitialized).
    pub fn security_level(&self) -> Result<SecurityLevel, StoreError> {
        self.ensure_unlocked()?;
        match crate::vault_meta::load_vault_meta_row(self)? {
            Some(row) => Ok(row.security_level),
            None => Ok(self.initial_security_level),
        }
    }

    /// Read this vault's human-readable name from the singleton `vault_meta` row.
    pub fn vault_name(&self) -> Result<Option<String>, StoreError> {
        self.ensure_unlocked()?;
        Ok(crate::vault_meta::load_vault_meta_row(self)?
            .map(|row| row.vault_name)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty()))
    }

    /// Lock the vault, evicting all Private Base encryption keys from RAM, invalidating
    /// live `SecretHandle`s (`E7201`), preserving configured `ReceiveAndPark` spooling,
    /// and immediately zeroizing the in-memory search index.
    ///
    /// Fails with [`StoreError::UnlockMethodNotConfigured`] when the vault has no unlock method
    /// (it already refuses all data access and cannot be sealed until a password exists).
    pub fn lock(&self) -> Result<LockStateEvent, StoreError> {
        self.clear_search_index();
        if self.requires_unlock_method_setup() {
            return Err(StoreError::UnlockMethodNotConfigured);
        }
        let desired = self.desired_lock_config();
        if !self.pb.lock_config().enabled && desired.enabled {
            self.pb
                .set_lock_config(desired)
                .map_err(StoreError::from_privatebase)?;
        }
        let event = self.pb.lock().map_err(StoreError::from_privatebase)?;
        self.clear_search_index();
        Ok(event)
    }

    /// Return `true` while this vault has no unlock method and therefore refuses all data
    /// access until [`Self::configure_master_password`] succeeds.
    ///
    /// While the flag is set it is re-validated on every call, so a gate configured directly on
    /// the underlying [`PrivateBase`] handle (`UnlockController`, recovery reset) lifts it.
    #[must_use]
    pub fn requires_unlock_method_setup(&self) -> bool {
        if !self.setup_required.load(Ordering::Acquire) {
            return false;
        }
        self.refresh_unlock_method_state();
        self.setup_required.load(Ordering::Acquire)
    }

    /// Return `true` when a master password, biometric slot, or key gate is enrolled.
    #[must_use]
    pub fn has_unlock_method(&self) -> bool {
        self.pb.unlock_status().is_ok_and(|status| {
            status.has_master_password || status.has_biometric || status.enrolled_gate_count > 0
        })
    }

    /// Re-evaluate the unlock-method invariant after a gate was configured directly on the
    /// underlying [`PrivateBase`] handle (e.g. via `arxiph-platform`'s `UnlockController`).
    pub fn refresh_unlock_method_state(&self) {
        let required = !self.allow_unprotected && !self.pb.is_locked() && !self.has_unlock_method();
        self.setup_required.store(required, Ordering::Release);
        if required {
            self.clear_search_index();
        }
    }

    /// Configure this device's master-password slot for a vault that has none yet.
    ///
    /// The master password is account-wide: when another device already published the account
    /// password envelope, `password` must open it ([`StoreError::WrongAccountPassword`]
    /// otherwise), so the same password unlocks every device. When no envelope exists yet, this
    /// device's password becomes the account password and its envelope is published. Private
    /// Base removes the raw OS-keystore database key slot once the password-wrapped envelope is
    /// durable, then the configured app-lock policy is applied.
    pub fn configure_master_password(
        &self,
        password: &SecretString,
        profile: KdfProfile,
    ) -> Result<(), StoreError> {
        if password.expose_secret().is_empty() {
            return Err(StoreError::Validation(
                "master password must not be empty".to_owned(),
            ));
        }
        if self.pb.is_locked() {
            return Err(StoreError::Locked);
        }
        let shared = self.account_password_envelope()?;
        if let Some(envelope) = shared.as_deref()
            && !crate::account_password::verify_envelope(envelope, password)?
        {
            return Err(StoreError::WrongAccountPassword);
        }
        self.pb
            .configure_master_password_with(password.expose_secret(), profile)
            .map_err(StoreError::from_privatebase)?;
        if shared.is_none() {
            self.publish_account_password(password, profile)?;
        }
        self.on_unlocked()
    }

    /// Account password envelope synced from any device (`None` until one device set it).
    pub fn account_password_envelope(&self) -> Result<Option<Vec<u8>>, StoreError> {
        crate::account_password::load_envelope(&self.pb)
    }

    /// `Some(true)` when `password` is the account master password, `Some(false)` when another
    /// device set a different one, `None` when no device published it yet.
    pub fn verify_account_password(
        &self,
        password: &SecretString,
    ) -> Result<Option<bool>, StoreError> {
        self.account_password_envelope()?
            .map(|env| crate::account_password::verify_envelope(&env, password))
            .transpose()
    }

    /// Publish a fresh account password envelope for `password` (first password on the account,
    /// or a password change); it syncs to every device.
    pub fn publish_account_password(
        &self,
        password: &SecretString,
        profile: KdfProfile,
    ) -> Result<(), StoreError> {
        if self.pb.is_locked() {
            return Err(StoreError::Locked);
        }
        let envelope = crate::account_password::seal_envelope(password, profile)?;
        crate::account_password::store_envelope(&self.pb, &envelope, system_now_ms())
    }

    /// Return the app-lock policy applied whenever an unlock method exists.
    #[must_use]
    pub fn desired_lock_config(&self) -> LockConfig {
        self.desired_lock_config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replace the app-lock policy (user auto-lock settings). Applied immediately when an
    /// unlock method exists, otherwise as soon as the master password is created. The gate
    /// itself can never be disabled outside the explicit test opt-out.
    pub fn set_desired_lock_config(&self, mut config: LockConfig) -> Result<(), StoreError> {
        if !config.enabled && !self.allow_unprotected {
            config.enabled = true;
        }
        *self
            .desired_lock_config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = config;
        if self.requires_unlock_method_setup() {
            return Ok(());
        }
        self.apply_lock_config_if_ready()
    }

    /// Restart background sync once after the first unlock of a handle that opened sealed, so
    /// sync services that cannot start while sealed (the blob fetch scheduler) come up.
    #[cfg(feature = "sync")]
    pub async fn restart_sync_after_first_unlock(&self) -> Result<(), StoreError> {
        if self.pb.is_locked() || !self.sync_started_sealed.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        if !self.pb.is_sync_running() {
            return Ok(());
        }
        self.pb.stop_sync().await;
        self.start_sync().await
    }

    /// Execute a Private Base unlock call (`unlock_with_password`, `unlock_with_biometric`,
    /// `unlock_with_key_gate`) without synchronously draining disk-parked `.orchpk2` batches on
    /// the unlock critical path.
    ///
    /// Stages `<db_path>.privatebase-parked` in O(1) via `fs::rename` before running `unlock_fn`,
    /// restores it cleanly if `unlock_fn` returns `Err`, and commits it for continuous batched
    /// background draining on `Ok` (kicked off by [`Self::on_unlocked`]).
    pub fn unlock_privatebase_with<T, E>(
        &self,
        unlock_fn: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let staged = self.park_drainer.stage_for_unlock();
        match unlock_fn() {
            Ok(val) => {
                if let Some(slot) = staged {
                    slot.commit();
                }
                Ok(val)
            }
            Err(err) => {
                if let Some(slot) = staged {
                    slot.restore(&self.park_drainer);
                }
                Err(err)
            }
        }
    }

    #[cfg(feature = "full")]
    pub(crate) fn stage_park_store_for_unlock(&self) -> Option<crate::park_drain::StagedParkSlot> {
        self.park_drainer.stage_for_unlock()
    }

    #[cfg(feature = "full")]
    pub(crate) fn restore_staged_park_slot(&self, slot: crate::park_drain::StagedParkSlot) {
        slot.restore(&self.park_drainer);
    }

    pub(crate) fn park_status_with_deferred(
        &self,
        base: privatebase::ParkStatusSnapshot,
    ) -> privatebase::ParkStatusSnapshot {
        self.park_drainer.park_status(base)
    }

    /// Wake (or start) the continuous background parked-update drainer without blocking.
    pub fn trigger_park_drain(&self) {
        if !self.is_locked() {
            self.park_drainer.trigger();
        }
    }

    /// Unlock a locked vault using the configured master password.
    pub fn unlock_with_password(
        &self,
        password: &SecretString,
    ) -> Result<LockStateEvent, StoreError> {
        let event = self
            .unlock_privatebase_with(|| self.pb.unlock_with_password(password.expose_secret()))
            .map_err(StoreError::from_privatebase)?;
        self.on_unlocked()?;
        Ok(event)
    }

    /// Unlock a locked vault using an enrolled composable [`KeyGate`] (e.g. passkey PRF).
    pub fn unlock_with_key_gate(&self, gate: &dyn KeyGate) -> Result<LockStateEvent, StoreError> {
        let event = self
            .unlock_privatebase_with(|| self.pb.unlock_with_key_gate(gate))
            .map_err(StoreError::from_privatebase)?;
        self.on_unlocked()?;
        Ok(event)
    }

    /// Unlock a locked vault using the configured platform [`BiometricProvider`].
    pub fn unlock_with_biometric(
        &self,
        prompt: &BiometricPromptOptions,
        provider: &dyn BiometricProvider,
    ) -> Result<LockStateEvent, StoreError> {
        let event = self
            .unlock_privatebase_with(|| self.pb.unlock_with_biometric(prompt, provider))
            .map_err(StoreError::from_privatebase)?;
        self.on_unlocked()?;
        Ok(event)
    }

    /// Subscribe to vault-level [`ItemChangeEvent`] notifications.
    pub fn subscribe_changes(&self) -> Result<broadcast::Receiver<ItemChangeEvent>, StoreError> {
        Ok(self.changes_tx.subscribe())
    }

    /// Open a reactive Private Base [`Watch`] stream over non-secret `vault_items` columns.
    pub fn watch_items_query(&self) -> Result<Watch, StoreError> {
        watch::watch_items_query(&self.pb)
    }

    /// Open a Private Base [`Watch`] over every synced table `surface` displays; it fires when a
    /// row is inserted, changed or deleted there, locally or by sync.
    pub fn watch_surface(&self, surface: watch::LiveSurface) -> Result<Watch, StoreError> {
        watch::watch_surface(&self.pb, surface)
    }

    /// Create a folder named `name` (trimmed); refuses an empty, over-long, or already used name
    /// (case-insensitive) with [`StoreError::Validation`].
    pub fn create_folder(&self, name: &str, now_ms: u64) -> Result<Folder, StoreError> {
        folders::create_folder(self, name, now_ms)
    }

    /// Rename folder `id` to `name` (trimmed); refuses a name another folder already has
    /// (case-insensitive) with [`StoreError::Validation`].
    pub fn rename_folder(
        &self,
        id: FolderId,
        name: &str,
        now_ms: u64,
    ) -> Result<Folder, StoreError> {
        folders::rename_folder(self, id, name, now_ms)
    }

    /// Return the static slice of all 14 synced Arxiph table names.
    #[must_use]
    pub fn schema_tables() -> &'static [&'static str] {
        schema::SYNCED_TABLES
    }

    /// Emit a [`ItemChangeEvent`] to all subscribers (used internally and by Sends/Requests).
    pub fn notify_change(&self, event: ItemChangeEvent) {
        let _ = self.changes_tx.send(event);
    }

    pub(crate) fn changes_sender(&self) -> broadcast::Sender<ItemChangeEvent> {
        self.changes_tx.clone()
    }

    /// Number of items currently resident in the unlocked RAM search index (always `0` when
    /// locked).
    #[must_use]
    pub fn search_index_len(&self) -> usize {
        self.search_index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Gracefully stop internal watches, zeroize in-RAM search state, and close the
    /// underlying [`PrivateBase`] handle.
    ///
    /// Returns `true` when the database handle was closed; `false` when another owner still
    /// shares the [`PrivateBase`] handle (only background sync is stopped then).
    pub async fn close(self) -> bool {
        self.close_with_grace(Duration::ZERO).await
    }

    /// Like [`Self::close`], but waits up to `grace` for transient clones of the underlying
    /// [`PrivateBase`] handle (in-flight watch callbacks, blob bridge tasks) to drop so the
    /// SQLite file is really closed (required before iOS suspends the process).
    pub async fn close_with_grace(mut self, grace: Duration) -> bool {
        self.park_drainer.stop();
        self._items_watch.take();
        self._lock_sub.take();
        self.clear_search_index();
        let deadline = tokio::time::Instant::now() + grace;
        let mut pb = self.pb;
        loop {
            match Arc::try_unwrap(pb) {
                Ok(owned) => {
                    owned.close().await;
                    return true;
                }
                Err(shared) => {
                    #[cfg(feature = "sync")]
                    shared.stop_sync().await;
                    match Arc::try_unwrap(shared) {
                        Ok(owned) => {
                            owned.close().await;
                            return true;
                        }
                        Err(still_shared) => {
                            if tokio::time::Instant::now() >= deadline {
                                return false;
                            }
                            pb = still_shared;
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
            }
        }
    }

    // ---- Internal helpers ----

    pub(crate) fn ensure_unlocked(&self) -> Result<(), StoreError> {
        if self.pb.is_locked() {
            return Err(StoreError::Locked);
        }
        if self.requires_unlock_method_setup() {
            return Err(StoreError::UnlockMethodNotConfigured);
        }
        Ok(())
    }

    pub(crate) fn emit_items_changed(&self) {
        let rev = self.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self
            .changes_tx
            .send(ItemChangeEvent::ItemsChanged { revision: rev });
    }

    pub(crate) fn clear_search_index(&self) {
        let mut idx = self
            .search_index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idx.clear();
    }

    pub(crate) fn mark_search_dirty(&self) {
        let mut idx = self
            .search_index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idx.mark_dirty();
    }

    pub(crate) fn update_search_entry(&self, metadata: ItemMetadata) {
        let mut idx = self
            .search_index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !idx.is_dirty() {
            idx.upsert(metadata);
        }
    }

    pub(crate) fn remove_search_entry(&self, id: ItemId) {
        let mut idx = self
            .search_index
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idx.remove(id);
    }

    pub(crate) fn ensure_search_index_hydrated(&self) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        let is_dirty = self
            .search_index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_dirty();
        if is_dirty {
            let all_items = items::load_all_metadata(self)?;
            let mut idx = self
                .search_index
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            idx.rebuild(all_items);
        }
        Ok(())
    }

    fn initialize_unlocked(&self, eager_init_meta: bool) -> Result<(), StoreError> {
        schema::initialize_schema_with_cache(&self.pb, self.profile, self.low_memory_mobile_cache)?;
        #[cfg(feature = "full")]
        if let Ok(mut link_cfg) = self.pb.link_config()
            && (link_cfg.hosted_viewer_host.is_none() || link_cfg.branded_viewer.is_none())
            && (link_cfg.link_base.is_empty() || link_cfg.link_base == link_core::DEFAULT_LINK_BASE)
        {
            // Send and Request links: `https://link.arxiph.com/s/b/<app_id>/<key_id>/` so the
            // stock viewer renders Arxiph's signed branded release.
            if link_cfg.hosted_viewer_host.is_none() {
                link_cfg.hosted_viewer_host = Some(DEFAULT_LINK_HOST.to_owned());
            }
            if link_cfg.branded_viewer.is_none() {
                link_cfg.branded_viewer = crate::viewer_branding::BrandedViewerConfig::from_env()
                    .branded_pin(&PrivateBaseProjectConfig::from_env())
                    .ok()
                    .flatten();
            }
            let _ = self.pb.set_link_config(link_cfg);
        }
        self.apply_link_relay_ws_url();
        if let Some((vault_id, _key_ver)) = self.load_vault_meta_header()? {
            self.set_cached_vault_id(vault_id);
        } else if eager_init_meta {
            let now_ms = system_now_ms();
            let _ = self.ensure_vault_meta(now_ms)?;
        }
        // Keep the in-RAM search index lazy on unlock for both Desktop and Mobile so unlock
        // never blocks scanning all vault items, URIs, custom fields, passkeys, and tags.
        self.mark_search_dirty();
        Ok(())
    }

    fn apply_lock_config_if_ready(&self) -> Result<(), StoreError> {
        let desired = self.desired_lock_config();
        if !desired.enabled {
            // Test-only unprotected opt-out: never override a gate configured directly on the
            // Private Base handle.
            if !self.has_unlock_method() {
                self.pb
                    .set_lock_config(desired)
                    .map_err(StoreError::from_privatebase)?;
            }
            return Ok(());
        }
        if self.has_unlock_method() {
            self.pb
                .set_lock_config(desired)
                .map_err(StoreError::from_privatebase)?;
        }
        Ok(())
    }

    /// Finalize Arxiph schema, secret-column, merge-rule, blob-policy, and `vault_id`
    /// initialization immediately after unlocking the underlying [`PrivateBase`] handle
    /// directly (for example via `arxiph-platform`'s `UnlockController` or `RecoveryService`),
    /// then start background parked-update draining without blocking unlock return.
    pub fn on_unlocked(&self) -> Result<(), StoreError> {
        self.initialize_unlocked(false)?;
        self.refresh_unlock_method_state();
        if !self.requires_unlock_method_setup() {
            self.apply_lock_config_if_ready()?;
            self.trigger_park_drain();
        }
        Ok(())
    }

    fn set_cached_vault_id(&self, id: VaultId) {
        let mut guard = self
            .vault_id
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = id;
    }

    /// Read `(vault_id, key_version)` from the singleton `vault_meta` row if initialized.
    pub(crate) fn load_vault_meta_header(&self) -> Result<Option<(VaultId, u32)>, StoreError> {
        Ok(
            crate::vault_meta::load_vault_meta_row(self)?
                .map(|row| (row.vault_id, row.key_version)),
        )
    }

    /// Load or create the single `vault_meta` row and return `(vault_id, VaultItemKey, key_ver)`.
    ///
    /// The returned [`VaultItemKey`] is zeroized on drop and is never cached on `self`.
    pub(crate) fn ensure_vault_meta(
        &self,
        now_ms: u64,
    ) -> Result<(VaultId, VaultItemKey, u32), StoreError> {
        self.ensure_unlocked()?;
        if let Some((vault_id, key_ver)) = self.load_vault_meta_header()? {
            self.set_cached_vault_id(vault_id);
            let vik = self.read_vault_item_key(vault_id)?;
            return Ok((vault_id, vik, key_ver));
        }

        let vault_id = vault_id_from_database_id(self.pb.database_id());
        self.set_cached_vault_id(vault_id);
        let vault_key = VaultKey::try_generate()?;
        let vault_item_key = derive_vault_item_key(&vault_key, vault_id.as_uuid());
        let id_str = vault_id.to_string();
        let now_i64 = u64_to_i64(now_ms, "vault_meta.created_at_ms")?;

        self.pb
            .execute(
                "INSERT INTO vault_meta \
                 (vault_id, vault_name, key_version, security_level, created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                (
                    &id_str,
                    &self.vault_name,
                    1_i64,
                    self.initial_security_level.as_str(),
                    now_i64,
                    now_i64,
                ),
            )
            .map_err(StoreError::from_privatebase)?;
        self.pb
            .set_secret(
                "vault_meta",
                (&id_str,),
                "vault_item_key",
                SecretValue::blob(vault_item_key.as_bytes().to_vec()),
            )
            .map_err(StoreError::from_privatebase)?;

        Ok((vault_id, vault_item_key, 1))
    }

    /// Read `vault_meta.vault_item_key` for an existing `vault_id` via a zeroizing `SecretHandle`.
    pub(crate) fn read_vault_item_key(
        &self,
        vault_id: VaultId,
    ) -> Result<VaultItemKey, StoreError> {
        crate::vault_meta::read_vault_item_key(self, vault_id)
    }

    /// Load `(vault_id, VaultItemKey, key_ver)` requiring `vault_meta` to already exist.
    pub(crate) fn require_vault_meta(&self) -> Result<(VaultId, VaultItemKey, u32), StoreError> {
        self.ensure_unlocked()?;
        let Some((vault_id, key_ver)) = self.load_vault_meta_header()? else {
            // On a joined device the vault key row arrives with the first sync.
            return Err(StoreError::NotYetSynced("vault key".to_owned()));
        };
        self.set_cached_vault_id(vault_id);
        let vik = self.read_vault_item_key(vault_id)?;
        Ok((vault_id, vik, key_ver))
    }

    /// Unwrap an item's [`ItemKey`] from `vault_items.wrapped_item_key`.
    pub(crate) fn unwrap_stored_item_key(
        &self,
        vault_id: VaultId,
        vault_item_key: &VaultItemKey,
        item_id: ItemId,
    ) -> Result<ItemKey, StoreError> {
        let id_str = item_id.to_string();
        let handle = self
            .pb
            .get_secret("vault_items", (&id_str,), "wrapped_item_key")
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(|| StoreError::NotFound {
                kind: "item",
                id: id_str.clone(),
            })?;
        let raw = handle
            .reveal_bytes()
            .map_err(StoreError::from_privatebase)?;
        if raw.as_slice().is_empty() {
            // The row synced before its wrapped key (columns arrive independently).
            return Err(StoreError::NotYetSynced(format!("item {id_str} key")));
        }
        let wrapped = decode_wrapped_item_key(raw.as_slice())?;
        drop(raw);
        handle.close();
        arxiph_crypto::unwrap_item_key_with(
            vault_item_key,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            &wrapped,
        )
        .map_err(StoreError::Crypto)
    }

    /// Unwrap an attachment's independent per-attachment [`ItemKey`] from
    /// `item_attachments.wrapped_file_key`.
    pub(crate) fn unwrap_stored_attachment_key(
        &self,
        vault_id: VaultId,
        vault_item_key: &VaultItemKey,
        attachment_id: AttachmentId,
    ) -> Result<ItemKey, StoreError> {
        let id_str = attachment_id.to_string();
        let handle = self
            .pb
            .get_secret("item_attachments", (&id_str,), "wrapped_file_key")
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(|| StoreError::NotFound {
                kind: "attachment",
                id: id_str.clone(),
            })?;
        let raw = handle
            .reveal_bytes()
            .map_err(StoreError::from_privatebase)?;
        if raw.as_slice().is_empty() {
            return Err(StoreError::NotYetSynced(format!("attachment {id_str} key")));
        }
        let wrapped = decode_wrapped_item_key(raw.as_slice())?;
        drop(raw);
        handle.close();
        arxiph_crypto::unwrap_item_key_with(
            vault_item_key,
            vault_id.as_uuid(),
            attachment_id.as_uuid(),
            &wrapped,
        )
        .map_err(StoreError::Crypto)
    }
}

#[async_trait::async_trait]
impl VaultStore for ArxiphVault {
    fn vault_id(&self) -> VaultId {
        *self
            .vault_id
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_locked(&self) -> bool {
        self.pb.is_locked() || self.requires_unlock_method_setup()
    }

    async fn list_items(&self, filter: &ItemFilter) -> Result<Vec<ItemMetadata>, StoreError> {
        self.ensure_search_index_hydrated()?;
        let idx = self
            .search_index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(idx.list(filter))
    }

    async fn get_item(&self, id: ItemId) -> Result<VaultItem, StoreError> {
        items::get_item(self, id)
    }

    async fn put_item(&self, item: &VaultItem, now_ms: u64) -> Result<ItemMetadata, StoreError> {
        items::put_item(self, item, now_ms)
    }

    async fn trash_item(&self, id: ItemId, now_ms: u64) -> Result<(), StoreError> {
        trash::trash_item(self, id, now_ms)
    }

    async fn restore_item(&self, id: ItemId, now_ms: u64) -> Result<(), StoreError> {
        trash::restore_item(self, id, now_ms)
    }

    async fn purge_item(&self, id: ItemId) -> Result<(), StoreError> {
        trash::purge_item(self, id)
    }

    async fn purge_expired_trash(&self, now_ms: u64) -> Result<TrashPurgeReport, StoreError> {
        trash::purge_expired_trash(self, now_ms)
    }

    async fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, StoreError> {
        self.ensure_search_index_hydrated()?;
        let idx = self
            .search_index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(idx.search(query))
    }

    async fn match_uri(
        &self,
        target_uri: &str,
        default_mode: MatchMode,
    ) -> Result<Vec<ItemMetadata>, StoreError> {
        items::match_uri(self, target_uri, default_mode)
    }

    async fn list_folders(&self) -> Result<Vec<Folder>, StoreError> {
        folders::list_folders(self)
    }

    async fn upsert_folder(&self, folder: &Folder) -> Result<(), StoreError> {
        folders::upsert_folder(self, folder)
    }

    async fn delete_folder(&self, id: FolderId, now_ms: u64) -> Result<(), StoreError> {
        folders::delete_folder(self, id, now_ms)
    }

    async fn list_tags(&self) -> Result<Vec<TagRecord>, StoreError> {
        tags::list_tags(self)
    }

    async fn upsert_tag(&self, tag: &TagRecord) -> Result<(), StoreError> {
        tags::upsert_tag(self, tag)
    }

    async fn set_item_tags(
        &self,
        item_id: ItemId,
        tag_ids: &[uuid::Uuid],
    ) -> Result<(), StoreError> {
        tags::set_item_tags(self, item_id, tag_ids)
    }

    async fn put_attachment(
        &self,
        item_id: ItemId,
        file_name: &str,
        mime_type: Option<&str>,
        data: &SecretBytes,
        now_ms: u64,
    ) -> Result<AttachmentMeta, StoreError> {
        attachments::put_attachment(self, item_id, file_name, mime_type, data, now_ms)
    }

    async fn read_attachment(
        &self,
        item_id: ItemId,
        attachment_id: AttachmentId,
    ) -> Result<SecretBytes, StoreError> {
        attachments::read_attachment(self, item_id, attachment_id)
    }

    async fn delete_attachment(
        &self,
        item_id: ItemId,
        attachment_id: AttachmentId,
    ) -> Result<(), StoreError> {
        attachments::delete_attachment(self, item_id, attachment_id)
    }

    async fn list_password_history(
        &self,
        item_id: ItemId,
        limit: Option<u32>,
    ) -> Result<Vec<PasswordHistorySnapshot>, StoreError> {
        history::list_password_history(self, item_id, limit)
    }

    async fn restore_password_history(
        &self,
        item_id: ItemId,
        entry_id: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        history::restore_password_history(self, item_id, entry_id, now_ms)
    }

    async fn list_passkeys_for_rp(&self, rp_id: &str) -> Result<Vec<StoredPasskey>, StoreError> {
        items::list_passkeys_for_rp(self, rp_id)
    }

    async fn save_passkey(
        &self,
        item_id: ItemId,
        passkey: &StoredPasskey,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        items::save_passkey(self, item_id, passkey, now_ms)
    }

    async fn update_passkey(&self, passkey: &StoredPasskey, now_ms: u64) -> Result<(), StoreError> {
        items::update_passkey(self, passkey, now_ms)
    }

    async fn record_activity(&self, event: &ActivityEvent) -> Result<(), StoreError> {
        activity::record_activity(self, event)
    }

    async fn list_activity(&self, limit: usize) -> Result<Vec<ActivityEvent>, StoreError> {
        activity::list_activity(self, limit)
    }
}

/// [`PasskeyStorage`] adapter bridging `arxiph_core::passkey::ArxiphCredentialStore`
/// directly onto an [`Arc<ArxiphVault>`].
#[derive(Clone)]
pub struct VaultPasskeyStorage {
    vault: Arc<ArxiphVault>,
    target_item_id: Option<ItemId>,
    origin: Option<String>,
    now_ms: u64,
}

impl fmt::Debug for VaultPasskeyStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPasskeyStorage")
            .field("vault_id", &self.vault.vault_id())
            .field("target_item_id", &self.target_item_id)
            .field("origin", &self.origin)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

impl VaultPasskeyStorage {
    /// Construct a [`VaultPasskeyStorage`] that creates standalone [`ItemType::Passkey`]
    /// vault items when [`PasskeyStorage::save`] is called without a target item.
    #[must_use]
    pub fn new(vault: Arc<ArxiphVault>) -> Self {
        Self {
            vault,
            target_item_id: None,
            origin: None,
            now_ms: 0,
        }
    }

    /// Construct a [`VaultPasskeyStorage`] bound to an existing `item_id`.
    #[must_use]
    pub fn with_item(vault: Arc<ArxiphVault>, item_id: ItemId, now_ms: u64) -> Self {
        Self {
            vault,
            target_item_id: Some(item_id),
            origin: None,
            now_ms,
        }
    }

    /// Set the caller-supplied Unix millisecond timestamp stamped on writes.
    pub fn set_now_ms(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// Set an optional WebAuthn origin URL recorded on newly created standalone passkey items.
    pub fn set_origin(&mut self, origin: Option<String>) {
        self.origin = origin;
    }

    /// Bind or clear the target [`ItemId`] for newly saved passkeys.
    pub fn set_target_item_id(&mut self, item_id: Option<ItemId>) {
        self.target_item_id = item_id;
    }

    /// Borrow the underlying [`Arc<ArxiphVault>`].
    #[must_use]
    pub fn vault(&self) -> &Arc<ArxiphVault> {
        &self.vault
    }
}

#[async_trait::async_trait]
impl PasskeyStorage for VaultPasskeyStorage {
    async fn list_for_rp(&self, rp_id: &str) -> Result<Vec<StoredPasskey>, PasskeyError> {
        self.vault
            .list_passkeys_for_rp(rp_id)
            .await
            .map_err(store_err_to_passkey_err)
    }

    async fn save(&mut self, passkey: StoredPasskey) -> Result<(), PasskeyError> {
        let ts_ms = if self.now_ms > 0 {
            self.now_ms
        } else {
            u64::try_from(passkey.created_at_ms).unwrap_or(0)
        };
        if let Some(item_id) = self.target_item_id {
            self.vault
                .save_passkey(item_id, &passkey, ts_ms)
                .await
                .map_err(store_err_to_passkey_err)
        } else {
            let item_uuid = new_uuid_v7(ts_ms).map_err(store_err_to_passkey_err)?;
            let item_id = ItemId::from_uuid(item_uuid);
            let title = passkey
                .rp_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&passkey.rp_id)
                .to_owned();
            let mut meta = ItemMetadata::new(
                item_id,
                self.vault.vault_id(),
                ItemType::Passkey,
                title,
                ts_ms,
            );
            meta.subtitle = passkey
                .user_name
                .clone()
                .or_else(|| passkey.display_name.clone());
            let uri_str = self
                .origin
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("https://{}", passkey.rp_id));
            let uri = LoginUri::new(uri_str, Some(MatchMode::Domain));
            let payload = ItemPayload::new(ItemContent::Passkey(Box::new(PasskeyItem {
                passkey,
                uris: vec![uri],
            })));
            let mut item =
                VaultItem::new(meta, payload).map_err(|e| PasskeyError::Storage(e.to_string()))?;
            item.sync_metadata_from_payload();
            self.vault
                .put_item(&item, ts_ms)
                .await
                .map_err(store_err_to_passkey_err)?;
            Ok(())
        }
    }

    async fn update(&mut self, passkey: &StoredPasskey) -> Result<(), PasskeyError> {
        self.vault
            .update_passkey(passkey, self.now_ms)
            .await
            .map_err(store_err_to_passkey_err)
    }
}

fn store_err_to_passkey_err(err: StoreError) -> PasskeyError {
    match err {
        StoreError::Passkey(pk) => pk,
        other => PasskeyError::Storage(other.to_string()),
    }
}

// ---- Shared internal utilities ----

/// Derive a deterministic RFC 4122 UUID [`VaultId`] from a Private Base [`DatabaseId`].
///
/// Works even when the database opened sealed so [`VaultStore::vault_id`] is always stable
/// across lock/unlock transitions and across joining devices.
pub(crate) fn vault_id_from_database_id(db_id: DatabaseId) -> VaultId {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&db_id.as_bytes()[..16]);
    // Set RFC 4122 variant and v7 version bits so the derived UUID is canonically formatted.
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    VaultId::from_uuid(uuid::Uuid::from_bytes(bytes))
}

/// Encode [`WrappedItemKey`] into canonical bytes: `0x01 || key_ver (u32 BE) || nonce (24) || ct`.
pub(crate) fn encode_wrapped_item_key(w: &WrappedItemKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + XCHACHA20_NONCE_LEN + w.ciphertext.len());
    out.push(CRYPTO_BLOB_VERSION_V1);
    out.extend_from_slice(&w.key_ver.to_be_bytes());
    out.extend_from_slice(&w.nonce);
    out.extend_from_slice(&w.ciphertext);
    out
}

/// Decode canonical [`WrappedItemKey`] bytes produced by [`encode_wrapped_item_key`].
pub(crate) fn decode_wrapped_item_key(bytes: &[u8]) -> Result<WrappedItemKey, StoreError> {
    const MIN_LEN: usize = 1 + 4 + XCHACHA20_NONCE_LEN + arxiph_crypto::AEAD_TAG_LEN;
    if bytes.len() < MIN_LEN || bytes[0] != CRYPTO_BLOB_VERSION_V1 {
        return Err(StoreError::Schema(
            "corrupted or unsupported wrapped_item_key encoding".to_owned(),
        ));
    }
    let key_ver = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let mut nonce = [0u8; XCHACHA20_NONCE_LEN];
    nonce.copy_from_slice(&bytes[5..5 + XCHACHA20_NONCE_LEN]);
    let ciphertext = bytes[5 + XCHACHA20_NONCE_LEN..].to_vec();
    Ok(WrappedItemKey {
        key_ver,
        nonce,
        ciphertext,
    })
}

/// Encode [`SealedPayload`] into canonical bytes: `0x01 || nonce (24) || ciphertext`.
pub(crate) fn encode_sealed_payload(s: &SealedPayload) -> Zeroizing<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + XCHACHA20_NONCE_LEN + s.ciphertext.len());
    out.push(CRYPTO_BLOB_VERSION_V1);
    out.extend_from_slice(&s.nonce);
    out.extend_from_slice(&s.ciphertext);
    Zeroizing::new(out)
}

/// Decode canonical [`SealedPayload`] bytes produced by [`encode_sealed_payload`].
pub(crate) fn decode_sealed_payload(bytes: &[u8]) -> Result<SealedPayload, StoreError> {
    const MIN_LEN: usize = 1 + XCHACHA20_NONCE_LEN + arxiph_crypto::AEAD_TAG_LEN;
    if bytes.len() < MIN_LEN || bytes[0] != CRYPTO_BLOB_VERSION_V1 {
        return Err(StoreError::Schema(
            "corrupted or unsupported sealed payload encoding".to_owned(),
        ));
    }
    let mut nonce = [0u8; XCHACHA20_NONCE_LEN];
    nonce.copy_from_slice(&bytes[1..1 + XCHACHA20_NONCE_LEN]);
    let ciphertext = bytes[1 + XCHACHA20_NONCE_LEN..].to_vec();
    Ok(SealedPayload { nonce, ciphertext })
}

/// Verify that `SYMMETRIC_KEY_LEN` matches 32 bytes at compile time.
const _: () = assert!(SYMMETRIC_KEY_LEN == 32);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_privatebase_project_config_matches_production_constants() {
        let cfg = PrivateBaseProjectConfig::default();
        assert_eq!(cfg.app_id, "16b298ce987a15b1100107555f7a8ca2");
        assert_eq!(
            cfg.app_id_bytes().expect("valid default app_id"),
            DEFAULT_PRIVATEBASE_APP_ID_BYTES
        );
        assert_eq!(
            cfg.publishable_key,
            "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"
        );
        assert_eq!(cfg.region, "eu-central");
        assert_eq!(cfg.environment, "production");
        assert_eq!(cfg.link_host, DEFAULT_LINK_HOST);
        assert_eq!(cfg.relay_endpoint, None);
        assert_eq!(cfg.virtual_device, None);

        let from_env = PrivateBaseProjectConfig::from_env_with(|_| None);
        assert_eq!(
            from_env.relay_endpoint.as_deref(),
            Some(DEFAULT_PRIVATEBASE_RELAY_URL)
        );
        assert!(DEFAULT_PRIVATEBASE_RELAY_URL.starts_with("tls://"));
        assert!(DEFAULT_PRIVATEBASE_RELAY_URL.ends_with(":7443"));
        let disabled = PrivateBaseProjectConfig::from_env_with(|key| {
            (key == ENV_PRIVATEBASE_RELAY_URL).then(|| "off".to_owned())
        });
        assert_eq!(disabled.relay_endpoint, None);
    }

    #[test]
    fn project_config_from_env_with_overrides_and_applies_privatebase_options() {
        let full = PrivateBaseProjectConfig::from_env_with(|key| match key {
            ENV_PRIVATEBASE_APP_ID => Some("0123456789abcdef0123456789abcdef".to_owned()),
            ENV_PRIVATEBASE_PUBLISHABLE_KEY => Some("pb_pub_test_override".to_owned()),
            ENV_PRIVATEBASE_REGION => Some("us-east".to_owned()),
            ENV_PRIVATEBASE_ENVIRONMENT => Some("staging".to_owned()),
            ENV_PRIVATEBASE_RELAY_URL => Some("https://relay.example.test".to_owned()),
            ENV_PRIVATEBASE_VD_ADDR => Some("https://vd.example.test".to_owned()),
            ENV_LINK_HOST => Some("links.example.test".to_owned()),
            _ => None,
        });
        assert_eq!(full.app_id, "0123456789abcdef0123456789abcdef");
        assert_eq!(
            full.app_id_bytes().expect("valid hex"),
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ]
        );
        assert_eq!(full.publishable_key, "pb_pub_test_override");
        assert_eq!(full.region, "us-east");
        assert_eq!(full.environment, "staging");
        assert_eq!(full.link_host, "links.example.test");
        assert_eq!(
            full.relay_endpoint.as_deref(),
            Some("https://relay.example.test")
        );
        assert_eq!(
            full.virtual_device.as_deref(),
            Some("https://vd.example.test")
        );

        let opts = full.apply_to_privatebase_options(Options::default());
        assert_eq!(
            opts.relay_endpoint.as_deref(),
            Some("https://relay.example.test")
        );
        assert_eq!(
            opts.virtual_device.as_deref(),
            Some("https://vd.example.test")
        );
        assert!(opts.lan_discovery);
        assert!(opts.relay_presence_discovery);
    }
}
