// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! [`BasePassVault`] handle, [`VaultProfile`], [`VaultOpenOptions`], `VaultStore`
//! implementation, and [`VaultPasskeyStorage`] adapter over [`privatebase::PrivateBase`].

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use basepass_core::ItemType;
use basepass_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
use basepass_core::item::{
    AttachmentMeta, Folder, ItemContent, ItemMetadata, ItemPayload, LoginUri, PasskeyItem,
    VaultItem,
};
use basepass_core::passkey::{PasskeyError, PasskeyStorage, StoredPasskey};
use basepass_core::uri::MatchMode;
use basepass_crypto::secret::{ExposeSecret, SecretBytes, SecretString};
use basepass_crypto::{
    ItemKey, SYMMETRIC_KEY_LEN, SealedPayload, VaultItemKey, VaultKey, WrappedItemKey,
    XCHACHA20_NONCE_LEN, derive_vault_item_key,
};
use privatebase::{
    BiometricPromptOptions, BiometricProvider, DatabaseId, KeyGate, LockConfig, LockController,
    LockScope, LockStateEvent, LockStateSubscription, LockedSyncMode, Options, PrivateBase,
    QueryRowExt, SecretValue, Watch, WatchGuard,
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
use crate::watch::{
    self, CHANGE_CHANNEL_CAPACITY, ItemChangeEvent, VaultLockListener, install_internal_items_watch,
};

/// Binary format version byte for encoded [`WrappedItemKey`] and [`SealedPayload`] blobs.
const CRYPTO_BLOB_VERSION_V1: u8 = 0x01;

/// Canonical production Private Base project ID (hex) for BasePass.
pub const DEFAULT_PRIVATEBASE_APP_ID: &str = "16b298ce987a15b1100107555f7a8ca2";

/// Canonical production Private Base project ID as 16 raw bytes.
pub const DEFAULT_PRIVATEBASE_APP_ID_BYTES: [u8; 16] = [
    0x16, 0xb2, 0x98, 0xce, 0x98, 0x7a, 0x15, 0xb1, 0x10, 0x01, 0x07, 0x55, 0x5f, 0x7a, 0x8c, 0xa2,
];

/// Canonical production Private Base publishable key for BasePass (public, client-safe).
pub const DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY: &str =
    "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e";

/// Canonical Private Base region for BasePass production.
pub const DEFAULT_PRIVATEBASE_REGION: &str = "eu-central";

/// Canonical Private Base deployment environment for BasePass.
pub const DEFAULT_PRIVATEBASE_ENVIRONMENT: &str = "production";

/// Canonical Private Base hosted-auth issuer URL for BasePass.
pub const DEFAULT_PRIVATEBASE_AUTH_ISSUER: &str =
    "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2";

/// Canonical Private Base hosted-auth JWKS endpoint URL for BasePass.
pub const DEFAULT_PRIVATEBASE_JWKS_URL: &str = "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2/.well-known/jwks.json";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_APP_ID`].
pub const ENV_PRIVATEBASE_APP_ID: &str = "BASEPASS_PRIVATEBASE_APP_ID";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`].
pub const ENV_PRIVATEBASE_PUBLISHABLE_KEY: &str = "BASEPASS_PRIVATEBASE_PUBLISHABLE_KEY";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_REGION`].
pub const ENV_PRIVATEBASE_REGION: &str = "BASEPASS_PRIVATEBASE_REGION";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_ENVIRONMENT`].
pub const ENV_PRIVATEBASE_ENVIRONMENT: &str = "BASEPASS_PRIVATEBASE_ENVIRONMENT";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_AUTH_ISSUER`].
pub const ENV_PRIVATEBASE_AUTH_ISSUER: &str = "BASEPASS_PRIVATEBASE_AUTH_ISSUER";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_JWKS_URL`].
pub const ENV_PRIVATEBASE_JWKS_URL: &str = "BASEPASS_PRIVATEBASE_JWKS_URL";

/// Public client-side Private Base project configuration for BasePass.
///
/// Contains only public project identifiers (never any secret key). Defaults to the
/// canonical BasePass production project and can be overridden via environment variables
/// (`BASEPASS_PRIVATEBASE_APP_ID`, `BASEPASS_PRIVATEBASE_PUBLISHABLE_KEY`,
/// `BASEPASS_PRIVATEBASE_REGION`, `BASEPASS_PRIVATEBASE_ENVIRONMENT`,
/// `BASEPASS_PRIVATEBASE_AUTH_ISSUER`, `BASEPASS_PRIVATEBASE_JWKS_URL`) or explicit field
/// assignment.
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
    /// Hosted authentication issuer URL.
    pub auth_issuer: String,
    /// Hosted authentication JWKS URL.
    pub jwks_url: String,
}

impl Default for PrivateBaseProjectConfig {
    fn default() -> Self {
        Self {
            app_id: DEFAULT_PRIVATEBASE_APP_ID.to_owned(),
            publishable_key: DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY.to_owned(),
            region: DEFAULT_PRIVATEBASE_REGION.to_owned(),
            environment: DEFAULT_PRIVATEBASE_ENVIRONMENT.to_owned(),
            auth_issuer: DEFAULT_PRIVATEBASE_AUTH_ISSUER.to_owned(),
            jwks_url: DEFAULT_PRIVATEBASE_JWKS_URL.to_owned(),
        }
    }
}

impl PrivateBaseProjectConfig {
    /// Load project configuration using canonical BasePass production defaults, applying
    /// non-empty `BASEPASS_PRIVATEBASE_*` environment overrides when present.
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
        let app_id_overridden = if let Some(v) = read(ENV_PRIVATEBASE_APP_ID) {
            cfg.app_id = v;
            true
        } else {
            false
        };
        if let Some(v) = read(ENV_PRIVATEBASE_PUBLISHABLE_KEY) {
            cfg.publishable_key = v;
        }
        if let Some(v) = read(ENV_PRIVATEBASE_REGION) {
            cfg.region = v;
        }
        if let Some(v) = read(ENV_PRIVATEBASE_ENVIRONMENT) {
            cfg.environment = v;
        }
        if let Some(v) = read(ENV_PRIVATEBASE_AUTH_ISSUER) {
            let trimmed = v.trim_end_matches('/').to_owned();
            cfg.jwks_url = format!("{trimmed}/.well-known/jwks.json");
            cfg.auth_issuer = trimmed;
        } else if app_id_overridden {
            cfg.auth_issuer = format!("https://api.privatebase.io/v1/auth/apps/{}", cfg.app_id);
            cfg.jwks_url = format!("{}/.well-known/jwks.json", cfg.auth_issuer);
        }
        if let Some(v) = read(ENV_PRIVATEBASE_JWKS_URL) {
            cfg.jwks_url = v;
        }
        cfg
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

/// Configuration for opening a [`BasePassVault`].
#[derive(Debug, Clone)]
pub struct VaultOpenOptions {
    /// Resource profile (`Desktop` eager blobs vs `Mobile` on-demand 128 MiB budget).
    pub profile: VaultProfile,
    /// Human-readable vault name stored in `vault_meta` on initial creation.
    pub vault_name: String,
    /// App-lock policy (defaults to [`LockScope::WholeDatabase`] +
    /// [`LockedSyncMode::receive_and_park_default`]).
    pub lock_config: LockConfig,
    /// Underlying Private Base database options (keystore, networking, invites, peers).
    pub privatebase_options: Options,
}

impl Default for VaultOpenOptions {
    fn default() -> Self {
        Self {
            profile: VaultProfile::platform_default(),
            vault_name: "Personal".to_owned(),
            lock_config: LockConfig::never()
                .scope(LockScope::WholeDatabase)
                .locked_sync_mode(LockedSyncMode::receive_and_park_default()),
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

    /// Override the [`LockConfig`].
    #[must_use]
    pub fn with_lock_config(mut self, lock_config: LockConfig) -> Self {
        self.lock_config = lock_config;
        self
    }

    /// Override the underlying [`privatebase::Options`].
    #[must_use]
    pub fn with_privatebase_options(mut self, privatebase_options: Options) -> Self {
        self.privatebase_options = privatebase_options;
        self
    }
}

/// Encrypted local-first BasePass vault backed by [`privatebase::PrivateBase`].
///
/// Holds zero decrypted `VaultItemKey` or `ItemKey` material across calls: keys are read
/// transiently via Private Base `SecretHandle`s inside zeroizing wrappers and dropped
/// immediately after each cryptographic operation. On lock, Private Base evicts all SQLite
/// and sync keys from RAM and our lock listener immediately wipes the in-memory search index.
pub struct BasePassVault {
    pb: Arc<PrivateBase>,
    profile: VaultProfile,
    vault_name: String,
    vault_id: RwLock<VaultId>,
    desired_lock_config: LockConfig,
    search_index: Arc<RwLock<InMemorySearchIndex>>,
    changes_tx: broadcast::Sender<ItemChangeEvent>,
    revision: Arc<AtomicU64>,
    _lock_sub: Option<LockStateSubscription>,
    _items_watch: Option<WatchGuard>,
}

impl fmt::Debug for BasePassVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasePassVault")
            .field("vault_id", &self.vault_id())
            .field("profile", &self.profile)
            .field("is_locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

impl BasePassVault {
    /// Open or create an encrypted BasePass vault at `path`.
    ///
    /// When the database opens unlocked, idempotently initializes all 14 CRDT tables,
    /// merge rules, secret columns, history depths, and sealed blob policies, and primes
    /// the in-memory search index. When the database opens sealed (a local lock gate exists
    /// on disk), returns cleanly in the locked state until unlocked.
    pub async fn open(
        path: impl AsRef<Path>,
        options: VaultOpenOptions,
    ) -> Result<Self, StoreError> {
        let is_join = options.privatebase_options.invite.is_some();
        let pb = Arc::new(
            PrivateBase::open_with(path, options.privatebase_options)
                .await
                .map_err(StoreError::from_privatebase)?,
        );
        Self::build_from_privatebase(
            pb,
            options.profile,
            options.vault_name,
            options.lock_config,
            !is_join,
        )
    }

    /// Wrap an already-open [`Arc<PrivateBase>`] handle as a [`BasePassVault`].
    ///
    /// Safe to call whether `pb` is currently unlocked or opened sealed.
    pub fn from_privatebase(
        pb: Arc<PrivateBase>,
        profile: VaultProfile,
    ) -> Result<Self, StoreError> {
        let vault_name = pb.database_name().to_owned();
        let default_lock = LockConfig::never()
            .scope(LockScope::WholeDatabase)
            .locked_sync_mode(LockedSyncMode::receive_and_park_default());
        Self::build_from_privatebase(pb, profile, vault_name, default_lock, false)
    }

    fn build_from_privatebase(
        pb: Arc<PrivateBase>,
        profile: VaultProfile,
        vault_name: String,
        desired_lock_config: LockConfig,
        eager_init_meta: bool,
    ) -> Result<Self, StoreError> {
        let fallback_id = vault_id_from_database_id(pb.database_id());
        let search_index = Arc::new(RwLock::new(InMemorySearchIndex::new()));
        let (changes_tx, _) = broadcast::channel(CHANGE_CHANNEL_CAPACITY);
        let revision = Arc::new(AtomicU64::new(0));

        let listener = Arc::new(VaultLockListener::new(
            Arc::clone(&search_index),
            changes_tx.clone(),
        ));
        let lock_sub = pb.subscribe_lock_state(listener);

        let mut vault = Self {
            pb,
            profile,
            vault_name,
            vault_id: RwLock::new(fallback_id),
            desired_lock_config,
            search_index,
            changes_tx,
            revision,
            _lock_sub: Some(lock_sub),
            _items_watch: None,
        };

        if !vault.pb.is_locked() {
            vault.initialize_unlocked(eager_init_meta)?;
            vault.apply_lock_config_if_ready()?;
        }

        vault._items_watch = install_internal_items_watch(
            &vault.pb,
            Arc::clone(&vault.search_index),
            vault.changes_tx.clone(),
            Arc::clone(&vault.revision),
        );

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

    /// Return this vault's configured [`VaultProfile`].
    #[must_use]
    pub const fn profile(&self) -> VaultProfile {
        self.profile
    }

    /// Lock the vault, evicting all Private Base encryption keys from RAM, invalidating
    /// live `SecretHandle`s (`E7201`), preserving configured `ReceiveAndPark` spooling,
    /// and immediately zeroizing the in-memory search index.
    pub fn lock(&self) -> Result<LockStateEvent, StoreError> {
        if !self.pb.lock_config().enabled && self.desired_lock_config.enabled {
            self.pb
                .set_lock_config(self.desired_lock_config.clone())
                .map_err(StoreError::from_privatebase)?;
        }
        let event = self.pb.lock().map_err(StoreError::from_privatebase)?;
        self.clear_search_index();
        Ok(event)
    }

    /// Unlock a locked vault using the configured master password.
    pub fn unlock_with_password(
        &self,
        password: &SecretString,
    ) -> Result<LockStateEvent, StoreError> {
        let event = self
            .pb
            .unlock_with_password(password.expose_secret())
            .map_err(StoreError::from_privatebase)?;
        self.on_unlocked()?;
        Ok(event)
    }

    /// Unlock a locked vault using an enrolled composable [`KeyGate`] (e.g. passkey PRF).
    pub fn unlock_with_key_gate(&self, gate: &dyn KeyGate) -> Result<LockStateEvent, StoreError> {
        let event = self
            .pb
            .unlock_with_key_gate(gate)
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
            .pb
            .unlock_with_biometric(prompt, provider)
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

    /// Return the static slice of all 14 synced BasePass table names.
    #[must_use]
    pub fn schema_tables() -> &'static [&'static str] {
        schema::SYNCED_TABLES
    }

    /// Emit a [`ItemChangeEvent`] to all subscribers (used internally and by Sends/Requests).
    pub fn notify_change(&self, event: ItemChangeEvent) {
        let _ = self.changes_tx.send(event);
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
    pub async fn close(mut self) {
        self._items_watch.take();
        self._lock_sub.take();
        self.clear_search_index();
        match Arc::try_unwrap(self.pb) {
            Ok(pb) => pb.close().await,
            Err(shared) => {
                shared.stop_sync().await;
            }
        }
    }

    // ---- Internal helpers ----

    pub(crate) fn ensure_unlocked(&self) -> Result<(), StoreError> {
        if self.pb.is_locked() {
            return Err(StoreError::Locked);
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
        schema::initialize_schema(&self.pb, self.profile)?;
        if let Some((vault_id, _key_ver)) = self.load_vault_meta_header()? {
            self.set_cached_vault_id(vault_id);
        } else if eager_init_meta {
            let now_ms = system_now_ms();
            let _ = self.ensure_vault_meta(now_ms)?;
        }
        self.mark_search_dirty();
        let _ = self.ensure_search_index_hydrated();
        Ok(())
    }

    fn apply_lock_config_if_ready(&self) -> Result<(), StoreError> {
        if !self.desired_lock_config.enabled {
            self.pb
                .set_lock_config(self.desired_lock_config.clone())
                .map_err(StoreError::from_privatebase)?;
            return Ok(());
        }
        let gates = self
            .pb
            .list_key_gates()
            .map_err(StoreError::from_privatebase)?;
        if !gates.is_empty() {
            self.pb
                .set_lock_config(self.desired_lock_config.clone())
                .map_err(StoreError::from_privatebase)?;
        }
        Ok(())
    }

    /// Finalize BasePass schema, secret-column, merge-rule, blob-policy, and `vault_id`
    /// initialization immediately after unlocking the underlying [`PrivateBase`] handle
    /// directly (for example via `basepass-platform`'s `UnlockController` or `RecoveryService`).
    pub fn on_unlocked(&self) -> Result<(), StoreError> {
        self.initialize_unlocked(false)?;
        Ok(())
    }

    fn set_cached_vault_id(&self, id: VaultId) {
        let mut guard = self
            .vault_id
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = id;
    }

    /// Read `(vault_id, key_version)` from `vault_meta` if initialized.
    pub(crate) fn load_vault_meta_header(&self) -> Result<Option<(VaultId, u32)>, StoreError> {
        let res = self
            .pb
            .query(
                "SELECT vault_id, key_version FROM vault_meta ORDER BY created_at_ms ASC, vault_id ASC LIMIT 1",
                (),
            )
            .map_err(StoreError::from_privatebase)?;
        let Some(row) = res.rows.first() else {
            return Ok(None);
        };
        let id_str = row
            .as_str(0)
            .ok_or_else(|| StoreError::Schema("vault_meta.vault_id is not TEXT".to_owned()))?;
        let vault_id = VaultId::parse_str(id_str)
            .map_err(|e| StoreError::Schema(format!("invalid vault_meta.vault_id: {e}")))?;
        let key_ver_i64 = row.as_i64(1).unwrap_or(1);
        let key_ver = u32::try_from(key_ver_i64).map_err(|_| {
            StoreError::Schema("vault_meta.key_version out of u32 range".to_owned())
        })?;
        Ok(Some((vault_id, key_ver)))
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

        let vault_id = self.vault_id();
        let vault_key = VaultKey::try_generate()?;
        let vault_item_key = derive_vault_item_key(&vault_key, vault_id.as_uuid());
        let id_str = vault_id.to_string();
        let now_i64 = u64_to_i64(now_ms, "vault_meta.created_at_ms")?;

        self.pb
            .execute(
                "INSERT INTO vault_meta (vault_id, vault_name, key_version, created_at_ms, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                (&id_str, &self.vault_name, 1_i64, now_i64, now_i64),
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
        let id_str = vault_id.to_string();
        let handle = self
            .pb
            .get_secret("vault_meta", (&id_str,), "vault_item_key")
            .map_err(StoreError::from_privatebase)?
            .ok_or_else(|| StoreError::Schema("vault_meta.vault_item_key is missing".to_owned()))?;
        let raw = handle
            .reveal_bytes()
            .map_err(StoreError::from_privatebase)?;
        let vik = VaultItemKey::try_from_slice(raw.as_slice())?;
        drop(raw);
        handle.close();
        Ok(vik)
    }

    /// Load `(vault_id, VaultItemKey, key_ver)` requiring `vault_meta` to already exist.
    pub(crate) fn require_vault_meta(&self) -> Result<(VaultId, VaultItemKey, u32), StoreError> {
        self.ensure_unlocked()?;
        let Some((vault_id, key_ver)) = self.load_vault_meta_header()? else {
            return Err(StoreError::Schema(
                "vault_meta is not initialized yet".to_owned(),
            ));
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
        let wrapped = decode_wrapped_item_key(raw.as_slice())?;
        drop(raw);
        handle.close();
        basepass_crypto::unwrap_item_key_with(
            vault_item_key,
            vault_id.as_uuid(),
            item_id.as_uuid(),
            &wrapped,
        )
        .map_err(StoreError::Crypto)
    }
}

#[async_trait::async_trait]
impl VaultStore for BasePassVault {
    fn vault_id(&self) -> VaultId {
        *self
            .vault_id
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_locked(&self) -> bool {
        self.pb.is_locked()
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

/// [`PasskeyStorage`] adapter bridging `basepass_core::passkey::BasePassCredentialStore`
/// directly onto an [`Arc<BasePassVault>`].
#[derive(Clone)]
pub struct VaultPasskeyStorage {
    vault: Arc<BasePassVault>,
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
    pub fn new(vault: Arc<BasePassVault>) -> Self {
        Self {
            vault,
            target_item_id: None,
            origin: None,
            now_ms: 0,
        }
    }

    /// Construct a [`VaultPasskeyStorage`] bound to an existing `item_id`.
    #[must_use]
    pub fn with_item(vault: Arc<BasePassVault>, item_id: ItemId, now_ms: u64) -> Self {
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

    /// Borrow the underlying [`Arc<BasePassVault>`].
    #[must_use]
    pub fn vault(&self) -> &Arc<BasePassVault> {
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

/// Generate a fresh RFC 9562 UUIDv7 using caller-supplied `unix_ms` and OS CSPRNG entropy.
pub(crate) fn new_uuid_v7(unix_ms: u64) -> Result<uuid::Uuid, StoreError> {
    let mut rand = [0u8; 10];
    getrandom::fill(&mut rand)
        .map_err(|_| StoreError::Crypto(basepass_crypto::CryptoError::Rng))?;
    Ok(uuid::Builder::from_unix_timestamp_millis(unix_ms, &rand).into_uuid())
}

/// Convert `u64` to SQLite `INTEGER` (`i64`) without silent truncation.
pub(crate) fn u64_to_i64(value: u64, field: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Validation(format!("{field} exceeds SQLite i64::MAX")))
}

/// Convert SQLite `INTEGER` (`i64`) to `u64`, rejecting negative values.
pub(crate) fn i64_to_u64(value: i64, field: &'static str) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| StoreError::Schema(format!("negative {field} ({value}) in database")))
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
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
    const MIN_LEN: usize = 1 + 4 + XCHACHA20_NONCE_LEN + basepass_crypto::AEAD_TAG_LEN;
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
    const MIN_LEN: usize = 1 + XCHACHA20_NONCE_LEN + basepass_crypto::AEAD_TAG_LEN;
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
        assert_eq!(
            cfg.auth_issuer,
            "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2"
        );
        assert_eq!(
            cfg.jwks_url,
            "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2/.well-known/jwks.json"
        );
    }

    #[test]
    fn project_config_from_env_with_overrides_and_derives_issuer_and_jwks() {
        let app_only = PrivateBaseProjectConfig::from_env_with(|key| match key {
            ENV_PRIVATEBASE_APP_ID => Some("00112233445566778899aabbccddeeff".to_owned()),
            _ => None,
        });
        assert_eq!(app_only.app_id, "00112233445566778899aabbccddeeff");
        assert_eq!(
            app_only.app_id_bytes().expect("valid hex"),
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert_eq!(
            app_only.auth_issuer,
            "https://api.privatebase.io/v1/auth/apps/00112233445566778899aabbccddeeff"
        );
        assert_eq!(
            app_only.jwks_url,
            "https://api.privatebase.io/v1/auth/apps/00112233445566778899aabbccddeeff/.well-known/jwks.json"
        );

        let full = PrivateBaseProjectConfig::from_env_with(|key| match key {
            ENV_PRIVATEBASE_APP_ID => Some("0123456789abcdef0123456789abcdef".to_owned()),
            ENV_PRIVATEBASE_PUBLISHABLE_KEY => Some("pb_pub_test_override".to_owned()),
            ENV_PRIVATEBASE_REGION => Some("us-east".to_owned()),
            ENV_PRIVATEBASE_ENVIRONMENT => Some("staging".to_owned()),
            ENV_PRIVATEBASE_AUTH_ISSUER => Some("https://staging.example.test/auth/".to_owned()),
            ENV_PRIVATEBASE_JWKS_URL => Some("https://staging.example.test/custom-jwks".to_owned()),
            _ => None,
        });
        assert_eq!(full.app_id, "0123456789abcdef0123456789abcdef");
        assert_eq!(full.publishable_key, "pb_pub_test_override");
        assert_eq!(full.region, "us-east");
        assert_eq!(full.environment, "staging");
        assert_eq!(full.auth_issuer, "https://staging.example.test/auth");
        assert_eq!(full.jwks_url, "https://staging.example.test/custom-jwks");
    }
}
