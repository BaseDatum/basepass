// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UniFFI vault handle ([`FfiVaultHandle`]) exposing mobile-bounded lock/unlock, URI/eTLD+1
//! credential lookup, credential reveal, TOTP generation, and stored passkey ceremonies.

// UniFFI 0.31 `#[derive(uniffi::Object)]` and `#[uniffi::export]` expand to sibling
// `unsafe extern "C" fn` and `unsafe impl FfiConverterArc` items. Aside from those macro
// expansions, the only handwritten `unsafe` in this module is the Apple-only
// `malloc_zone_pressure_relief(NULL, 0)` call inside `release_apple_malloc_pressure()`.
#![allow(unsafe_code)]

use std::fmt;
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arxiph_core::generator::{PasswordConfig, generate_password};
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, NoteFormat, SecureNoteItem,
    VaultItem,
};
use arxiph_core::totp::{DEFAULT_DIGITS, DEFAULT_PERIOD_SECS, TotpAlgorithm, TotpSecret};
use arxiph_core::uri::{MatchMode, extract_primary_domain};
use arxiph_crypto::ItemType;
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_platform::unlock::{KdfTargetProfile, UnlockController};
use arxiph_store::{
    ArxiphVault, ItemFilter, SaveLoginAction, SearchQuery, VaultOpenOptions, VaultPasskeyStorage,
    VaultProfile, VaultStore, default_lock_config, has_pending_save_public_key,
    queue_sealed_login_save as store_queue_sealed_login_save,
};
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{BiometricPromptOptions, Options, PasskeyPrfKeyGate};

use crate::adapters::{
    ForeignBiometricProvider, ForeignPasskeyAuthenticator, registered_platform_key_store,
};
use crate::callbacks::{FfiBiometricProvider, FfiPasskeyAuthenticator};
use crate::config::FfiClientConfig;
use crate::error::{FfiError, map_privatebase_code, map_store_error, map_unlock_error};
use crate::passkey::{
    run_get_assertion, run_get_assertion_android_native, run_get_assertion_with_client_data_hash,
    run_make_credential, run_make_credential_android_native,
    run_make_credential_with_client_data_hash,
};
#[cfg(not(feature = "sync"))]
use crate::sync::sync_disabled_error;
use crate::sync::vault_park_status_count;
#[cfg(feature = "sync")]
use crate::sync::{
    build_mobile_synced_open_options, configure_vault_push_wake, handle_vault_push_wake_json,
    map_sync_status, run_sync_for_at_most_ms,
};
use crate::types::{
    FfiCredentialMatch, FfiCredentialSecret, FfiItemDraft, FfiItemSummary,
    FfiPasskeyAssertionAndroidNativeRequest, FfiPasskeyAssertionRequest,
    FfiPasskeyAssertionResponse, FfiPasskeyAssertionWithHashRequest,
    FfiPasskeyCreateAndroidNativeRequest, FfiPasskeyCreateRequest, FfiPasskeyCreateResponse,
    FfiPasskeyCreateWithHashRequest, FfiSaveLoginAction, FfiSaveLoginResult, FfiSyncStatus,
    FfiSyncWindowReport, FfiTotpCode, FfiWakeConfig,
};

/// Mobile-safe UniFFI handle wrapping an open [`ArxiphVault`].
///
/// Configured with [`VaultProfile::Mobile`] (`BlobFetchPolicy::OnDemand` 128 MiB cache cap,
/// `KdfTargetProfile::MobileLowMemory` 19 MiB Argon2id, and `network_enabled = false` on
/// extension open) to stay well within iOS/Android autofill extension `<25 MiB` RSS budgets.
#[derive(uniffi::Object)]
pub struct FfiVaultHandle {
    vault: RwLock<Option<Arc<ArxiphVault>>>,
}

impl fmt::Debug for FfiVaultHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let is_open = self
            .vault
            .read()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        f.debug_struct("FfiVaultHandle")
            .field("is_open", &is_open)
            .finish()
    }
}

impl FfiVaultHandle {
    /// Wrap an already-open [`ArxiphVault`] (for Rust callers and hermetic integration tests).
    #[must_use]
    pub fn from_vault(vault: Arc<ArxiphVault>) -> Arc<Self> {
        release_apple_malloc_pressure();
        Arc::new(Self {
            vault: RwLock::new(Some(vault)),
        })
    }

    /// Borrow a cloned [`Arc<ArxiphVault>`] without holding the handle lock across `.await`.
    pub fn vault_arc(&self) -> Result<Arc<ArxiphVault>, FfiError> {
        let guard = self.vault.read().map_err(|_| FfiError::Internal {
            detail: "vault handle lock poisoned".to_owned(),
        })?;
        guard.as_ref().cloned().ok_or_else(|| FfiError::Internal {
            detail: "vault handle has been closed".to_owned(),
        })
    }
}

/// Private Base options of the local-only mobile open (the iOS AutoFill extension and other
/// memory-bound hosts): no networking, so no LAN discovery, no Local Network prompt and no mDNS
/// memory in a process near its 30 MiB limit.
pub(crate) fn local_only_privatebase_options(keystore: privatebase::QuickstartKeystore) -> Options {
    Options {
        // Must match arxiph-app's vault worker (`LOCAL_VAULT_DATABASE_NAME`): Private Base
        // derives the OS-keystore key slot from `(path, database_name)`.
        database_name: arxiph_store::LOCAL_VAULT_DATABASE_NAME.to_owned(),
        keystore,
        lan_discovery: false,
        network_enabled: false,
        relay_presence_discovery: false,
        #[cfg(feature = "sync")]
        wake: privatebase::sync_engine::push_wake::Wake::Off,
        platform_key_store: registered_platform_key_store(),
        ..Options::default()
    }
}

/// [`FfiVaultHandle::open_mobile`] with an explicit keystore (tests use
/// `QuickstartKeystore::InMemoryTest` so they never touch the host keychain).
pub(crate) async fn open_mobile_with_keystore(
    db_path: String,
    vault_name: String,
    keystore: privatebase::QuickstartKeystore,
) -> Result<Arc<FfiVaultHandle>, FfiError> {
    let trimmed_path = db_path.trim();
    if trimmed_path.is_empty() {
        return Err(FfiError::Platform {
            detail: "vault database path must not be empty".to_owned(),
        });
    }

    let resolved_name = if vault_name.trim().is_empty() {
        "Personal".to_owned()
    } else {
        vault_name.trim().to_owned()
    };

    let privatebase_options = local_only_privatebase_options(keystore);

    let open_options = VaultOpenOptions {
        profile: VaultProfile::Mobile,
        vault_name: resolved_name,
        lock_config: default_lock_config(),
        privatebase_options,
        ..VaultOpenOptions::default()
    };
    let owned_path = trimmed_path.to_owned();
    let existed_before_open = std::path::Path::new(&owned_path).exists();

    let vault = if !cfg!(debug_assertions) && existed_before_open {
        // In release/release-small, open existing sealed vaults directly on the caller's
        // runtime so AutoFill extensions allocate zero extra threads or stack prior to
        // Argon2id unlock. In debug builds (and for brand-new vaults running PQ account
        // keygen), unoptimized ML-DSA verify/keygen frames exceed Swift's 512 KiB
        // cooperative thread stack on iOS Simulator, so run on a bounded PQ stack thread.
        ArxiphVault::open(&owned_path, open_options)
            .await
            .map_err(map_store_error)?
    } else {
        let path_for_open = owned_path.clone();
        run_on_pq_stack(async move {
            ArxiphVault::open(&path_for_open, open_options)
                .await
                .map_err(map_store_error)
        })
        .await?
    };
    let vault = reject_unprotected_existing_vault(vault, existed_before_open).await?;

    release_apple_malloc_pressure();
    Ok(FfiVaultHandle::from_vault(Arc::new(vault)))
}

/// Enforce the unlock-method invariant at the FFI boundary: an existing vault with no unlock
/// method is never handed to a foreign caller (AutoFill, widgets, fallback coordinator) at all.
/// A vault this call just created is returned in its setup-required state so the owner app can
/// create the master password; it refuses all data access until then.
async fn reject_unprotected_existing_vault(
    vault: ArxiphVault,
    existed_before_open: bool,
) -> Result<ArxiphVault, FfiError> {
    if existed_before_open && vault.requires_unlock_method_setup() {
        vault.close().await;
        return Err(FfiError::UnlockMethodNotConfigured);
    }
    Ok(vault)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(debug_assertions)]
const MOBILE_PQ_WORKER_STACK_BYTES: usize = 2 * 1024 * 1024; // 2 MiB in debug
#[cfg(not(debug_assertions))]
const MOBILE_PQ_WORKER_STACK_BYTES: usize = 512 * 1024; // 512 KiB in release/release-small

#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn release_apple_malloc_pressure() {
    // SAFETY: `malloc_zone_pressure_relief` is a documented Darwin libmalloc C ABI function
    // (`<malloc/malloc.h>`) linked via libSystem on all Apple targets.
    unsafe extern "C" {
        fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
    }
    // SAFETY: Passing `NULL` for `zone` and `0` for `goal` synchronously purges unused/freed
    // magazine pages across all default malloc zones back to the Mach VM without invalidating
    // any live allocations.
    unsafe {
        let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

#[cfg(not(target_vendor = "apple"))]
#[inline]
fn release_apple_malloc_pressure() {}

/// Best-effort SQLite page-cache trim (`PRAGMA shrink_memory;`) for mobile/extension vaults.
///
/// Ignores `Locked` or closed database errors cleanly so callers can invoke this around lock,
/// unlock, and close transitions.
fn shrink_mobile_sqlite_memory(vault: &ArxiphVault) {
    if let Ok(db) = vault.privatebase().database() {
        let _ = db.with_connection(|conn| {
            let _ = conn.execute_batch("PRAGMA shrink_memory;");
            Ok(())
        });
    }
}

/// Execute a PQ-heavy ceremony or vault-creation future on a short-lived OS thread with an
/// explicit stack size (`512 KiB` in release / `release-small`, `2 MiB` in debug).
///
/// Reuses the caller's multi-threaded Tokio runtime when available (preserving any background
/// tasks spawned during synced open/join) or builds a lightweight `current_thread` runtime
/// dropped immediately on completion so no permanent worker threads remain during Argon2id
/// unlock or after `close()`.
async fn run_on_pq_stack<F, T>(fut: F) -> Result<T, FfiError>
where
    F: Future<Output = Result<T, FfiError>> + Send + 'static,
    T: Send + 'static,
{
    let parent_multi_thread = tokio::runtime::Handle::try_current()
        .ok()
        .filter(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = std::thread::Builder::new()
        .name("arxiph-ffi-pq".to_owned())
        .stack_size(MOBILE_PQ_WORKER_STACK_BYTES)
        .spawn(move || {
            let outcome = if let Some(rt_handle) = parent_multi_thread {
                rt_handle.block_on(fut)
            } else {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(fut),
                    Err(err) => Err(FfiError::Platform {
                        detail: format!("failed to build mobile PQ current-thread runtime: {err}"),
                    }),
                }
            };
            let _ = tx.send(outcome);
        })
        .map_err(|err| FfiError::Platform {
            detail: format!("failed to spawn mobile PQ worker thread: {err}"),
        })?;

    let result = rx.await.map_err(|err| FfiError::Internal {
        detail: format!("mobile PQ worker thread terminated unexpectedly: {err}"),
    })?;
    let _ = handle.join();
    result
}

fn biometric_prompt_options(prompt: String) -> BiometricPromptOptions {
    let reason = if prompt.trim().is_empty() {
        "Authenticate to unlock Arxiph vault".to_owned()
    } else {
        prompt
    };
    BiometricPromptOptions {
        title: "Unlock Arxiph".to_owned(),
        subtitle: None,
        reason,
        allow_device_credential_fallback: false,
    }
}

fn item_type_to_str(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "login",
        ItemType::SecureNote => "secure_note",
        ItemType::Card => "card",
        ItemType::Identity => "identity",
        ItemType::SshKey => "ssh_key",
        ItemType::ApiCredential => "api_credential",
        ItemType::Passkey => "passkey",
    }
}

fn parse_item_type(raw: &str) -> Result<ItemType, FfiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "login" => Ok(ItemType::Login),
        "secure_note" | "note" => Ok(ItemType::SecureNote),
        "card" => Ok(ItemType::Card),
        "identity" => Ok(ItemType::Identity),
        "ssh_key" | "ssh" => Ok(ItemType::SshKey),
        "api_credential" | "api" => Ok(ItemType::ApiCredential),
        "passkey" => Ok(ItemType::Passkey),
        other => Err(FfiError::Platform {
            detail: format!("unsupported item_type '{other}'"),
        }),
    }
}

fn summary_from_metadata(meta: ItemMetadata) -> FfiItemSummary {
    let primary_domain = meta.primary_domain.clone().or_else(|| {
        meta.uris
            .iter()
            .find_map(|u| extract_primary_domain(&u.uri))
    });
    FfiItemSummary {
        item_id: meta.id.to_string(),
        vault_id: meta.vault_id.to_string(),
        item_type: item_type_to_str(meta.item_type).to_owned(),
        title: meta.title,
        subtitle: meta.subtitle,
        primary_domain,
        favorite: meta.favorite,
        has_totp: meta.has_totp,
        has_passkey: meta.has_passkey,
        updated_at_ms: meta.updated_at_ms,
        deleted_at_ms: meta.deleted_at_ms,
    }
}

fn parse_totp_input(
    raw: &str,
    issuer_hint: Option<String>,
    account_hint: Option<String>,
) -> Result<TotpSecret, FfiError> {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        TotpSecret::from_otpauth_uri(trimmed).map_err(|err| FfiError::InvalidCredentials {
            detail: format!("invalid TOTP URI: {err}"),
        })
    } else {
        TotpSecret::from_base32(
            trimmed,
            TotpAlgorithm::Sha1,
            DEFAULT_DIGITS,
            DEFAULT_PERIOD_SECS,
            issuer_hint,
            account_hint,
        )
        .map_err(|err| FfiError::InvalidCredentials {
            detail: format!("invalid TOTP secret: {err}"),
        })
    }
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn clean_secret_opt(value: Option<String>) -> Option<SecretString> {
    value.filter(|s| !s.is_empty()).map(SecretString::from)
}

/// Allocate a fresh UUIDv7 item id stamped at `now_ms`.
fn new_item_id(now_ms: u64) -> Result<ItemId, FfiError> {
    let mut rand = [0u8; 10];
    getrandom::fill(&mut rand).map_err(|err| FfiError::Platform {
        detail: format!("OS CSPRNG unavailable for ItemId generation: {err}"),
    })?;
    Ok(ItemId::new_v7(now_ms, rand))
}

fn map_save_login_action(action: SaveLoginAction) -> FfiSaveLoginAction {
    match action {
        SaveLoginAction::Created => FfiSaveLoginAction::Created,
        SaveLoginAction::Updated => FfiSaveLoginAction::Updated,
        SaveLoginAction::Unchanged => FfiSaveLoginAction::Unchanged,
    }
}

/// Seal a login captured while the vault is locked and enqueue it durably beside `db_path`
/// (`<db_path>.arxiph-pending-saves/<entry_id>.sealed`) without opening SQLite, touching the OS
/// keychain, or running Argon2id.
///
/// Offloads post-quantum HPKE encapsulation (`ML-KEM-1024` / X-Wing) off Swift's 512 KiB
/// cooperative stack. Returns [`FfiError::Locked`] if `<db_path>.arxiph-save-pk` has not been
/// published yet (a vault that has never been unlocked since upgrading must unlock once first).
#[uniffi::export(async_runtime = "tokio")]
pub async fn queue_sealed_login_save(
    db_path: String,
    uri: String,
    username: String,
    password: String,
    title: Option<String>,
    now_ms: u64,
) -> Result<FfiSaveLoginResult, FfiError> {
    let trimmed_path = db_path.trim().to_owned();
    if trimmed_path.is_empty() {
        return Err(FfiError::Platform {
            detail: "vault database path must not be empty".to_owned(),
        });
    }
    let trimmed_uri = uri.trim().to_owned();
    if trimmed_uri.is_empty() {
        return Err(FfiError::Platform {
            detail: "save_login requires a website or app URI".to_owned(),
        });
    }
    let secret_password = SecretString::from(password);
    if secret_password.expose_secret().is_empty() {
        return Err(FfiError::InvalidCredentials {
            detail: "saved password must not be empty".to_owned(),
        });
    }
    let effective_now = if now_ms == 0 {
        current_unix_ms()
    } else {
        now_ms
    };
    let queued = run_on_pq_stack(async move {
        let path = std::path::PathBuf::from(trimmed_path);
        store_queue_sealed_login_save(
            &path,
            &trimmed_uri,
            &username,
            &secret_password,
            title.as_deref(),
            effective_now,
        )
        .map_err(|err| match err {
            arxiph_store::StoreError::NotFound {
                kind: "pending_save_key",
                ..
            } => FfiError::Locked,
            other => map_store_error(other),
        })
    })
    .await?;
    release_apple_malloc_pressure();
    Ok(FfiSaveLoginResult {
        item_id: queued.entry_id.to_string(),
        action: FfiSaveLoginAction::Queued,
        title: queued.title,
        username: queued.username,
        primary_domain: queued.primary_domain,
    })
}

/// Fast existence check for `<db_path>.arxiph-save-pk`, indicating whether locked AutoFill saves
/// can be sealed to the vault without unlocking first.
#[uniffi::export]
#[must_use]
pub fn has_pending_save_sealing_key(db_path: String) -> bool {
    let trimmed = db_path.trim();
    !trimmed.is_empty() && has_pending_save_public_key(std::path::Path::new(trimmed))
}

#[uniffi::export(async_runtime = "tokio")]
impl FfiVaultHandle {
    /// Open or create a mobile-profile Arxiph vault at `db_path`.
    ///
    /// Configures `WholeDatabase` lock scope with `ReceiveAndPark` spooling, on-demand sealed
    /// blobs, and local-only startup (`network_enabled = false`, `lan_discovery = false`) so
    /// iOS/Android autofill extensions remain below the `<25 MiB` RSS ceiling.
    #[uniffi::constructor]
    pub async fn open_mobile(db_path: String, vault_name: String) -> Result<Arc<Self>, FfiError> {
        open_mobile_with_keystore(
            db_path,
            vault_name,
            privatebase::QuickstartKeystore::OsDefault,
        )
        .await
    }

    /// Open or create a mobile-profile Arxiph vault at `db_path` with background Private Base
    /// sync enabled (LAN discovery, relay presence, optional virtual device, push wake; Seam §4.7).
    ///
    /// Intended for the main mobile app process; autofill extensions must continue calling
    /// [`Self::open_mobile`] to stay under the `<25 MiB` RSS budget.
    #[uniffi::constructor]
    pub async fn open_mobile_synced(
        db_path: String,
        vault_name: String,
        config: FfiClientConfig,
    ) -> Result<Arc<Self>, FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            let _ = (db_path, vault_name, config);
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let trimmed_path = db_path.trim();
            if trimmed_path.is_empty() {
                return Err(FfiError::Platform {
                    detail: "vault database path must not be empty".to_owned(),
                });
            }
            let resolved_name = if vault_name.trim().is_empty() {
                "Personal".to_owned()
            } else {
                vault_name.trim().to_owned()
            };

            let open_options = build_mobile_synced_open_options(resolved_name, &config);
            let owned_path = trimmed_path.to_owned();
            let existed_before_open = std::path::Path::new(&owned_path).exists();
            let vault = if !cfg!(debug_assertions) && existed_before_open {
                ArxiphVault::open(&owned_path, open_options)
                    .await
                    .map_err(map_store_error)?
            } else {
                let path_for_open = owned_path.clone();
                run_on_pq_stack(async move {
                    ArxiphVault::open(&path_for_open, open_options)
                        .await
                        .map_err(map_store_error)
                })
                .await?
            };
            let vault = reject_unprotected_existing_vault(vault, existed_before_open).await?;

            release_apple_malloc_pressure();
            Ok(Self::from_vault(Arc::new(vault)))
        }
    }

    /// Join an existing Private Base account on this mobile device using a single-use device
    /// enrolment invite (`create_device_invite`) and open the synced vault at `db_path` (Seam §4.7).
    ///
    /// The joined vault has no unlock method yet: it reports locked and refuses data access until
    /// [`Self::configure_master_password_mobile`] succeeds.
    #[uniffi::constructor]
    pub async fn join_mobile(
        db_path: String,
        vault_name: String,
        invite: String,
        config: FfiClientConfig,
    ) -> Result<Arc<Self>, FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            let _ = (db_path, vault_name, invite, config);
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let trimmed_path = db_path.trim();
            if trimmed_path.is_empty() {
                return Err(FfiError::Platform {
                    detail: "vault database path must not be empty".to_owned(),
                });
            }
            let trimmed_invite = invite.trim();
            if trimmed_invite.is_empty() {
                return Err(FfiError::InvalidCredentials {
                    detail: "device invite token must not be empty".to_owned(),
                });
            }
            let resolved_name = if vault_name.trim().is_empty() {
                "Personal".to_owned()
            } else {
                vault_name.trim().to_owned()
            };

            let open_options = build_mobile_synced_open_options(resolved_name, &config);
            let owned_path = trimmed_path.to_owned();
            let owned_invite = trimmed_invite.to_owned();
            let vault = run_on_pq_stack(async move {
                ArxiphVault::join_with_invite(&owned_path, &owned_invite, open_options)
                    .await
                    .map_err(map_store_error)
            })
            .await?;

            release_apple_malloc_pressure();
            Ok(Self::from_vault(Arc::new(vault)))
        }
    }

    /// Return `true` if the vault is currently locked, has no unlock method yet, or has been
    /// closed.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.vault_arc().map(|v| v.is_locked()).unwrap_or(true)
    }

    /// Return `true` while the vault has no unlock method and must get a master password before
    /// it can be used.
    #[must_use]
    pub fn requires_master_password_setup(&self) -> bool {
        self.vault_arc()
            .map(|v| v.requires_unlock_method_setup())
            .unwrap_or(false)
    }

    /// Lock the vault immediately, evicting decryption keys and zeroizing the RAM search index.
    pub fn lock(&self) -> Result<(), FfiError> {
        let vault = self.vault_arc()?;
        shrink_mobile_sqlite_memory(&vault);
        let result = vault.lock().map(|_| ()).map_err(map_store_error);
        release_apple_malloc_pressure();
        result
    }

    /// Configure the vault's master password using the mobile low-memory Argon2id profile
    /// (`19 MiB, t=4, p=1` — `KdfTargetProfile::MobileLowMemory`).
    pub fn configure_master_password_mobile(&self, password: String) -> Result<(), FfiError> {
        let secret_password = SecretString::from(password);
        if secret_password.expose_secret().is_empty() {
            return Err(FfiError::InvalidCredentials {
                detail: "master password must not be empty".to_owned(),
            });
        }
        let vault = self.vault_arc()?;
        // Account-wide password: verified against (or published as) the synced envelope.
        let result = vault
            .configure_master_password(
                &secret_password,
                KdfTargetProfile::MobileLowMemory.to_privatebase(),
            )
            .map_err(map_store_error);
        if result.is_ok() {
            shrink_mobile_sqlite_memory(&vault);
        }
        release_apple_malloc_pressure();
        result
    }

    /// Unlock the vault with the user's master password.
    pub fn unlock_with_password(&self, password: String) -> Result<(), FfiError> {
        let secret_password = SecretString::from(password);
        if secret_password.expose_secret().is_empty() {
            return Err(FfiError::InvalidCredentials {
                detail: "master password must not be empty".to_owned(),
            });
        }
        let vault = self.vault_arc()?;
        // Purge any transient open/startup pages before the 19 MiB Argon2id arena is allocated.
        release_apple_malloc_pressure();
        let unlock_res = vault
            .unlock_privatebase_with(|| {
                vault
                    .privatebase()
                    .unlock_with_password(secret_password.expose_secret())
            })
            .map_err(|err| map_store_error(arxiph_store::StoreError::from_privatebase(err)));
        // Immediately reclaim the 19 MiB Argon2id arena back to Mach VM BEFORE `on_unlocked()`
        // allocates SQLite page buffers and CRDT schema metadata so the two peaks never overlap.
        release_apple_malloc_pressure();
        unlock_res?;
        let init_res = vault.on_unlocked().map_err(map_store_error);
        if init_res.is_ok() {
            shrink_mobile_sqlite_memory(&vault);
        }
        release_apple_malloc_pressure();
        init_res
    }

    /// Enroll platform biometric unlock using the host [`FfiBiometricProvider`] callback.
    pub fn configure_biometric_mobile(
        &self,
        current_password: String,
        prompt: String,
        provider: Box<dyn FfiBiometricProvider>,
    ) -> Result<(), FfiError> {
        let secret_password = SecretString::from(current_password);
        let vault = self.vault_arc()?;
        let adapter = ForeignBiometricProvider::new(provider);
        let prompt_opts = biometric_prompt_options(prompt);
        let result = UnlockController::configure_biometric(
            vault.privatebase(),
            &secret_password,
            &prompt_opts,
            &adapter,
        )
        .map_err(map_unlock_error);
        release_apple_malloc_pressure();
        result
    }

    /// Unlock the vault using the host [`FfiBiometricProvider`] callback.
    pub fn unlock_with_biometric(
        &self,
        prompt: String,
        provider: Box<dyn FfiBiometricProvider>,
    ) -> Result<(), FfiError> {
        let vault = self.vault_arc()?;
        let adapter = ForeignBiometricProvider::new(provider);
        let prompt_opts = biometric_prompt_options(prompt);
        let result = vault
            .unlock_with_biometric(&prompt_opts, &adapter)
            .map(|_| ())
            .map_err(|err| match map_store_error(err) {
                FfiError::Internal { detail }
                    if detail.contains("expected 32")
                        || detail.contains("invalid factor material") =>
                {
                    FfiError::InvalidCredentials { detail }
                }
                other => other,
            });
        if result.is_ok() {
            shrink_mobile_sqlite_memory(&vault);
        }
        release_apple_malloc_pressure();
        result
    }

    /// Enroll a WebAuthn Passkey PRF unlock gate via the host [`FfiPasskeyAuthenticator`]
    /// callback (enforces M22 double-ceremony reproducibility `E2006` and sole-factor check `E2007`).
    pub fn enroll_passkey_prf(
        &self,
        gate_id: String,
        display_name: String,
        rp_id: String,
        authenticator: Box<dyn FfiPasskeyAuthenticator>,
        current_password: Option<String>,
    ) -> Result<(), FfiError> {
        let vault = self.vault_arc()?;
        let adapter = Arc::new(ForeignPasskeyAuthenticator::new(authenticator));
        let gate = PasskeyPrfKeyGate::new(gate_id, display_name, rp_id, adapter)
            .map_err(|err| map_privatebase_code(privatebase::error_code(&err), err.to_string()))?;
        let secret_pw = current_password.map(SecretString::from);
        let result =
            UnlockController::enroll_passkey_prf(vault.privatebase(), &gate, secret_pw.as_ref())
                .map(|_| ())
                .map_err(map_unlock_error);
        release_apple_malloc_pressure();
        result
    }

    /// Unlock the vault with a previously enrolled WebAuthn Passkey PRF gate.
    pub fn unlock_with_passkey_prf(
        &self,
        gate_id: String,
        display_name: String,
        rp_id: String,
        authenticator: Box<dyn FfiPasskeyAuthenticator>,
    ) -> Result<(), FfiError> {
        let vault = self.vault_arc()?;
        let adapter = Arc::new(ForeignPasskeyAuthenticator::new(authenticator));
        let gate = PasskeyPrfKeyGate::new(gate_id, display_name, rp_id, adapter)
            .map_err(|err| map_privatebase_code(privatebase::error_code(&err), err.to_string()))?;
        let result = vault
            .unlock_with_key_gate(&gate)
            .map(|_| ())
            .map_err(map_store_error);
        if result.is_ok() {
            shrink_mobile_sqlite_memory(&vault);
        }
        release_apple_malloc_pressure();
        result
    }

    /// Look up non-secret credential candidates matching `uri` using eTLD+1 registrable-domain
    /// matching (`MatchMode::Domain`).
    pub async fn lookup_for_uri(&self, uri: String) -> Result<Vec<FfiCredentialMatch>, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let matched_meta = vault
            .match_uri(&uri, MatchMode::Domain)
            .await
            .map_err(map_store_error)?;

        let mut results = Vec::with_capacity(matched_meta.len());
        for meta in matched_meta {
            if meta.is_deleted() {
                continue;
            }
            let item = vault.get_item(meta.id).await.map_err(map_store_error)?;
            let (username, has_totp, has_passkey) = match &item.payload.content {
                ItemContent::Login(login) => (
                    login.username.clone().or_else(|| meta.subtitle.clone()),
                    login.totp.is_some(),
                    !login.passkeys.is_empty(),
                ),
                ItemContent::Passkey(pk) => (
                    pk.passkey
                        .user_name
                        .clone()
                        .or_else(|| pk.passkey.display_name.clone())
                        .or_else(|| meta.subtitle.clone()),
                    false,
                    true,
                ),
                ItemContent::ApiCredential(api) => (
                    api.key_id.clone().or_else(|| meta.subtitle.clone()),
                    false,
                    false,
                ),
                _ => (meta.subtitle.clone(), false, false),
            };

            let primary_domain = meta.primary_domain.clone().or_else(|| {
                meta.uris
                    .iter()
                    .find_map(|u| extract_primary_domain(&u.uri))
            });

            results.push(FfiCredentialMatch {
                item_id: meta.id.to_string(),
                vault_id: meta.vault_id.to_string(),
                title: meta.title,
                username,
                primary_domain,
                has_totp,
                has_passkey,
            });
        }

        shrink_mobile_sqlite_memory(&vault);
        Ok(results)
    }

    /// Decrypt and return the autofill secret fields (and optional live TOTP code at
    /// `now_unix_secs`) for `item_id`.
    pub async fn reveal_credential(
        &self,
        item_id: String,
        now_unix_secs: u64,
    ) -> Result<FfiCredentialSecret, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let parsed_id = ItemId::parse_str(item_id.trim()).map_err(|_| FfiError::NotFound {
            detail: format!("invalid item_id '{item_id}'"),
        })?;
        let item = vault.get_item(parsed_id).await.map_err(map_store_error)?;
        if item.metadata.is_deleted() {
            return Err(FfiError::NotFound {
                detail: format!("item {parsed_id} not found"),
            });
        }

        match &item.payload.content {
            ItemContent::Login(login) => {
                let (totp_code, totp_remaining_secs) = match &login.totp {
                    Some(totp) => {
                        let generated =
                            totp.code_at(now_unix_secs)
                                .map_err(|err| FfiError::Internal {
                                    detail: err.to_string(),
                                })?;
                        (
                            Some(generated.code.expose_secret().to_owned()),
                            Some(generated.remaining_secs),
                        )
                    }
                    None => (None, None),
                };
                Ok(FfiCredentialSecret {
                    item_id: parsed_id.to_string(),
                    username: login.username.clone(),
                    password: login
                        .password
                        .as_ref()
                        .map(|pw| pw.expose_secret().to_owned()),
                    totp_code,
                    totp_remaining_secs,
                })
            }
            ItemContent::ApiCredential(api) => Ok(FfiCredentialSecret {
                item_id: parsed_id.to_string(),
                username: api.key_id.clone(),
                password: Some(api.secret.expose_secret().to_owned()),
                totp_code: None,
                totp_remaining_secs: None,
            }),
            ItemContent::Passkey(pk) => Ok(FfiCredentialSecret {
                item_id: parsed_id.to_string(),
                username: pk
                    .passkey
                    .user_name
                    .clone()
                    .or_else(|| pk.passkey.display_name.clone()),
                password: None,
                totp_code: None,
                totp_remaining_secs: None,
            }),
            _ => Ok(FfiCredentialSecret {
                item_id: parsed_id.to_string(),
                username: item.metadata.subtitle.clone(),
                password: None,
                totp_code: None,
                totp_remaining_secs: None,
            }),
        }
    }

    /// Generate the current TOTP code and remaining validity window at `now_unix_secs` for
    /// `item_id`.
    pub async fn generate_totp(
        &self,
        item_id: String,
        now_unix_secs: u64,
    ) -> Result<FfiTotpCode, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let parsed_id = ItemId::parse_str(item_id.trim()).map_err(|_| FfiError::NotFound {
            detail: format!("invalid item_id '{item_id}'"),
        })?;
        let item = vault.get_item(parsed_id).await.map_err(map_store_error)?;
        if item.metadata.is_deleted() {
            return Err(FfiError::NotFound {
                detail: format!("item {parsed_id} not found"),
            });
        }

        let totp = match &item.payload.content {
            ItemContent::Login(login) => login.totp.as_ref(),
            _ => None,
        }
        .ok_or_else(|| FfiError::NotFound {
            detail: format!("item {parsed_id} does not contain a TOTP secret"),
        })?;

        let generated = totp
            .code_at(now_unix_secs)
            .map_err(|err| FfiError::Internal {
                detail: err.to_string(),
            })?;

        Ok(FfiTotpCode {
            code: generated.code.expose_secret().to_owned(),
            remaining_secs: generated.remaining_secs,
            period_secs: totp.period(),
        })
    }

    /// Create and persist a synced WebAuthn passkey in the vault at timestamp `now_ms`.
    pub async fn passkey_make_credential(
        &self,
        req: FfiPasskeyCreateRequest,
        now_ms: i64,
    ) -> Result<FfiPasskeyCreateResponse, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let now_ms_u64 = u64::try_from(now_ms).unwrap_or(0);
        let vault_for_shrink = Arc::clone(&vault);
        let result = run_on_pq_stack(async move {
            let mut storage = VaultPasskeyStorage::new(vault);
            storage.set_now_ms(now_ms_u64);
            storage.set_origin(Some(req.origin.clone()));
            run_make_credential(storage, req, now_ms).await
        })
        .await;
        shrink_mobile_sqlite_memory(&vault_for_shrink);
        release_apple_malloc_pressure();
        result
    }

    /// Produce a WebAuthn assertion signature using a stored passkey in the vault and advance
    /// its monotone `sign_count`.
    pub async fn passkey_get_assertion(
        &self,
        req: FfiPasskeyAssertionRequest,
    ) -> Result<FfiPasskeyAssertionResponse, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let vault_for_shrink = Arc::clone(&vault);
        let result = run_on_pq_stack(async move {
            let mut storage = VaultPasskeyStorage::new(vault);
            storage.set_now_ms(current_unix_ms());
            storage.set_origin(Some(req.origin.clone()));
            run_get_assertion(storage, req).await
        })
        .await;
        shrink_mobile_sqlite_memory(&vault_for_shrink);
        release_apple_malloc_pressure();
        result
    }

    /// Create and persist a synced WebAuthn passkey using a caller-supplied pre-hashed 32-byte
    /// SHA-256 `clientDataHash` (for Apple AutoFill and Android Credential Manager browsers).
    pub async fn passkey_make_credential_with_client_data_hash(
        &self,
        req: FfiPasskeyCreateWithHashRequest,
        now_ms: i64,
    ) -> Result<FfiPasskeyCreateResponse, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let now_ms_u64 = u64::try_from(now_ms).unwrap_or(0);
        let vault_for_shrink = Arc::clone(&vault);
        let result = run_on_pq_stack(async move {
            let mut storage = VaultPasskeyStorage::new(vault);
            storage.set_now_ms(now_ms_u64);
            storage.set_origin(Some(req.origin.clone()));
            run_make_credential_with_client_data_hash(storage, req, now_ms).await
        })
        .await;
        shrink_mobile_sqlite_memory(&vault_for_shrink);
        release_apple_malloc_pressure();
        result
    }

    /// Produce a WebAuthn assertion signature over a caller-supplied pre-hashed 32-byte
    /// SHA-256 `clientDataHash` and advance the passkey's monotone `sign_count`.
    pub async fn passkey_get_assertion_with_client_data_hash(
        &self,
        req: FfiPasskeyAssertionWithHashRequest,
    ) -> Result<FfiPasskeyAssertionResponse, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let vault_for_shrink = Arc::clone(&vault);
        let result = run_on_pq_stack(async move {
            let mut storage = VaultPasskeyStorage::new(vault);
            storage.set_now_ms(current_unix_ms());
            storage.set_origin(Some(req.origin.clone()));
            run_get_assertion_with_client_data_hash(storage, req).await
        })
        .await;
        shrink_mobile_sqlite_memory(&vault_for_shrink);
        release_apple_malloc_pressure();
        result
    }

    /// Create and persist a synced WebAuthn passkey for a native Android app whose Digital Asset
    /// Links proof (`assetlinks.json`) authorizes `req.rp_id`.
    pub async fn passkey_make_credential_android_native(
        &self,
        req: FfiPasskeyCreateAndroidNativeRequest,
        now_ms: i64,
    ) -> Result<FfiPasskeyCreateResponse, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let now_ms_u64 = u64::try_from(now_ms).unwrap_or(0);
        let vault_for_shrink = Arc::clone(&vault);
        let result = run_on_pq_stack(async move {
            let mut storage = VaultPasskeyStorage::new(vault);
            storage.set_now_ms(now_ms_u64);
            storage.set_origin(None);
            run_make_credential_android_native(storage, req, now_ms).await
        })
        .await;
        shrink_mobile_sqlite_memory(&vault_for_shrink);
        release_apple_malloc_pressure();
        result
    }

    /// Produce a WebAuthn assertion signature for a native Android app whose Digital Asset Links
    /// proof (`assetlinks.json`) authorizes `req.rp_id`.
    pub async fn passkey_get_assertion_android_native(
        &self,
        req: FfiPasskeyAssertionAndroidNativeRequest,
    ) -> Result<FfiPasskeyAssertionResponse, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }

        let vault_for_shrink = Arc::clone(&vault);
        let result = run_on_pq_stack(async move {
            let mut storage = VaultPasskeyStorage::new(vault);
            storage.set_now_ms(current_unix_ms());
            storage.set_origin(None);
            run_get_assertion_android_native(storage, req).await
        })
        .await;
        shrink_mobile_sqlite_memory(&vault_for_shrink);
        release_apple_malloc_pressure();
        result
    }

    /// Change the configured master password after verifying `current_password`, applying the
    /// mobile low-memory Argon2id profile (`19 MiB, t=4, p=1`) while keeping other unlock gates
    /// intact (Seam §4.7).
    pub fn change_master_password_mobile(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), FfiError> {
        let current = SecretString::from(current_password);
        let next = SecretString::from(new_password);
        if current.expose_secret().is_empty() || next.expose_secret().is_empty() {
            return Err(FfiError::InvalidCredentials {
                detail: "current and new master passwords must not be empty".to_owned(),
            });
        }
        let vault = self.vault_arc()?;
        release_apple_malloc_pressure();
        let result = UnlockController::change_master_password(
            vault.privatebase(),
            &current,
            &next,
            KdfTargetProfile::MobileLowMemory,
        )
        .map_err(map_unlock_error);
        if result.is_ok() {
            shrink_mobile_sqlite_memory(&vault);
        }
        release_apple_malloc_pressure();
        result
    }

    /// Remove the configured biometric unlock slot using the host [`FfiBiometricProvider`]
    /// callback (Seam §4.7).
    pub fn remove_biometric_mobile(
        &self,
        provider: Box<dyn FfiBiometricProvider>,
    ) -> Result<(), FfiError> {
        let vault = self.vault_arc()?;
        let adapter = ForeignBiometricProvider::new(provider);
        let result = UnlockController::remove_biometric(vault.privatebase(), &adapter)
            .map_err(map_unlock_error);
        release_apple_malloc_pressure();
        result
    }

    /// List non-secret vault item summaries (optionally including soft-deleted Trash items; Seam §4.7).
    pub async fn list_items(&self, include_trashed: bool) -> Result<Vec<FfiItemSummary>, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }
        let filter = ItemFilter {
            include_trashed,
            ..ItemFilter::default()
        };
        let items = vault.list_items(&filter).await.map_err(map_store_error)?;
        shrink_mobile_sqlite_memory(&vault);
        Ok(items.into_iter().map(summary_from_metadata).collect())
    }

    /// Search active vault items via the unlocked in-memory index (zero on-disk FTS5; Seam §4.7).
    pub async fn search_items(
        &self,
        query: String,
        limit: u32,
    ) -> Result<Vec<FfiItemSummary>, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }
        let search_query = SearchQuery {
            text: query,
            filter: ItemFilter::default(),
            limit: if limit == 0 {
                None
            } else {
                Some(limit as usize)
            },
        };
        let hits = vault.search(&search_query).await.map_err(map_store_error)?;
        shrink_mobile_sqlite_memory(&vault);
        Ok(hits
            .into_iter()
            .map(|hit| summary_from_metadata(hit.metadata))
            .collect())
    }

    /// Load and decrypt an item into an editable [`FfiItemDraft`] (Seam §4.7).
    pub async fn get_item_draft(&self, item_id: String) -> Result<FfiItemDraft, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }
        let parsed_id = ItemId::parse_str(item_id.trim()).map_err(|_| FfiError::NotFound {
            detail: format!("invalid item_id '{item_id}'"),
        })?;
        let item = vault.get_item(parsed_id).await.map_err(map_store_error)?;
        let meta = item.metadata;
        let payload = item.payload;

        let (username, password, urls, totp_uri, notes) = match payload.content {
            ItemContent::Login(login) => {
                let urls = if !login.uris.is_empty() {
                    login.uris.into_iter().map(|u| u.uri).collect()
                } else {
                    meta.uris.into_iter().map(|u| u.uri).collect()
                };
                let totp_uri = login
                    .totp
                    .map(|t| t.to_otpauth_uri().expose_secret().to_owned());
                (
                    login.username.or(meta.subtitle),
                    login.password.map(|pw| pw.expose_secret().to_owned()),
                    urls,
                    totp_uri,
                    payload.notes.map(|n| n.expose_secret().to_owned()),
                )
            }
            ItemContent::SecureNote(note) => {
                let body = note.body.expose_secret().to_owned();
                let resolved_notes = if body.is_empty() {
                    payload.notes.map(|n| n.expose_secret().to_owned())
                } else {
                    Some(body)
                };
                (
                    None,
                    None,
                    meta.uris.into_iter().map(|u| u.uri).collect(),
                    None,
                    resolved_notes,
                )
            }
            ItemContent::ApiCredential(api) => (
                api.key_id.or(meta.subtitle),
                Some(api.secret.expose_secret().to_owned()),
                meta.uris.into_iter().map(|u| u.uri).collect(),
                None,
                payload.notes.map(|n| n.expose_secret().to_owned()),
            ),
            ItemContent::Passkey(pk) => (
                pk.passkey
                    .user_name
                    .or(pk.passkey.display_name)
                    .or(meta.subtitle),
                None,
                meta.uris.into_iter().map(|u| u.uri).collect(),
                None,
                payload.notes.map(|n| n.expose_secret().to_owned()),
            ),
            _ => (
                meta.subtitle,
                None,
                meta.uris.into_iter().map(|u| u.uri).collect(),
                None,
                payload.notes.map(|n| n.expose_secret().to_owned()),
            ),
        };

        shrink_mobile_sqlite_memory(&vault);
        Ok(FfiItemDraft {
            item_id: Some(parsed_id.to_string()),
            item_type: item_type_to_str(meta.item_type).to_owned(),
            title: meta.title,
            username,
            password,
            urls,
            totp_uri,
            notes,
            tags: meta.tags,
            favorite: meta.favorite,
        })
    }

    /// Create or update a vault item from [`FfiItemDraft`] at `now_ms` (Seam §4.7).
    pub async fn put_item_draft(
        &self,
        draft: FfiItemDraft,
        now_ms: u64,
    ) -> Result<FfiItemSummary, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }
        let title = draft.title.trim().to_owned();
        if title.is_empty() {
            return Err(FfiError::InvalidCredentials {
                detail: "item title must not be empty".to_owned(),
            });
        }
        let effective_now = if now_ms == 0 {
            current_unix_ms()
        } else {
            now_ms
        };
        let requested_type = parse_item_type(&draft.item_type)?;

        let existing = match clean_opt(draft.item_id) {
            Some(id_str) => {
                let parsed_id = ItemId::parse_str(&id_str).map_err(|_| FfiError::NotFound {
                    detail: format!("invalid item_id '{id_str}'"),
                })?;
                match vault.get_item(parsed_id).await {
                    Ok(item) => Some(item),
                    Err(arxiph_store::StoreError::NotFound { .. }) => None,
                    Err(err) => return Err(map_store_error(err)),
                }
            }
            None => None,
        };

        let item_id = match &existing {
            Some(item) => item.metadata.id,
            None => new_item_id(effective_now)?,
        };

        let uris: Vec<LoginUri> = draft
            .urls
            .into_iter()
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())
            .map(|u| LoginUri::new(u, None))
            .collect();
        let primary_domain = uris.iter().find_map(|u| extract_primary_domain(&u.uri));
        let username = clean_opt(draft.username);
        let tags: Vec<String> = draft
            .tags
            .into_iter()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();

        let (mut meta, payload) = match requested_type {
            ItemType::SecureNote => {
                let body = SecretString::from(draft.notes.unwrap_or_default());
                let content = ItemContent::SecureNote(SecureNoteItem {
                    body,
                    format: NoteFormat::Markdown,
                });
                let mut payload = ItemPayload::new(content);
                if let Some(prev) = &existing {
                    payload.custom_fields = prev.payload.custom_fields.clone();
                }
                let mut meta = match existing {
                    Some(prev) => prev.metadata,
                    None => ItemMetadata::new(
                        item_id,
                        vault.vault_id(),
                        ItemType::SecureNote,
                        title.clone(),
                        effective_now,
                    ),
                };
                meta.item_type = ItemType::SecureNote;
                meta.title = title;
                meta.subtitle = None;
                meta.uris = uris;
                meta.primary_domain = primary_domain;
                meta.has_totp = false;
                meta.has_passkey = false;
                (meta, payload)
            }
            ItemType::Login => {
                let prev_login = existing
                    .as_ref()
                    .and_then(|item| match &item.payload.content {
                        ItemContent::Login(login) => Some(login),
                        _ => None,
                    });
                let totp = match clean_opt(draft.totp_uri) {
                    Some(raw) => Some(parse_totp_input(
                        &raw,
                        Some(title.clone()),
                        username.clone(),
                    )?),
                    None => None,
                };
                let passkeys = prev_login.map(|l| l.passkeys.clone()).unwrap_or_default();
                let password_history = prev_login
                    .map(|l| l.password_history.clone())
                    .unwrap_or_default();
                let has_totp = totp.is_some();
                let has_passkey = !passkeys.is_empty();

                let login = LoginItem {
                    username: username.clone(),
                    password: clean_secret_opt(draft.password),
                    uris: uris.clone(),
                    totp,
                    passkeys,
                    password_history,
                };
                let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
                payload.notes = clean_secret_opt(draft.notes);
                if let Some(prev) = &existing {
                    payload.custom_fields = prev.payload.custom_fields.clone();
                }

                let mut meta = match existing {
                    Some(prev) => prev.metadata,
                    None => ItemMetadata::new(
                        item_id,
                        vault.vault_id(),
                        ItemType::Login,
                        title.clone(),
                        effective_now,
                    ),
                };
                meta.item_type = ItemType::Login;
                meta.title = title;
                meta.subtitle = username;
                meta.uris = uris;
                meta.primary_domain = primary_domain;
                meta.has_totp = has_totp;
                meta.has_passkey = has_passkey;
                (meta, payload)
            }
            other => {
                return Err(FfiError::Platform {
                    detail: format!(
                        "item type {other:?} cannot be edited via FfiItemDraft without losing type-specific fields"
                    ),
                });
            }
        };

        meta.favorite = draft.favorite;
        meta.tags = tags;
        meta.updated_at_ms = effective_now;
        meta.deleted_at_ms = None;

        let item = VaultItem {
            metadata: meta,
            payload,
        };
        let saved = vault
            .put_item(&item, effective_now)
            .await
            .map_err(map_store_error)?;
        shrink_mobile_sqlite_memory(&vault);
        release_apple_malloc_pressure();
        Ok(summary_from_metadata(saved))
    }

    /// Save a login captured by the platform's save-password prompt (iOS AutoFill
    /// `ASSavePasswordRequest`) at `now_ms`.
    ///
    /// Looks up non-trashed logins for `uri` with the same registrable-domain matching the
    /// AutoFill fill path uses, then picks the one whose username matches `username`
    /// (trimmed, ASCII-case-insensitive). A match gets `password` as its current password with
    /// the previous one appended to its password history; a match already holding `password`
    /// is left untouched. Without a match a new login item is created, titled `title` or, when
    /// that is empty, the URI's registrable domain.
    pub async fn save_login(
        &self,
        uri: String,
        username: String,
        password: String,
        title: Option<String>,
        now_ms: u64,
    ) -> Result<FfiSaveLoginResult, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }
        let uri = uri.trim().to_owned();
        if uri.is_empty() {
            return Err(FfiError::Platform {
                detail: "save_login requires a website or app URI".to_owned(),
            });
        }
        let password = SecretString::from(password);
        if password.expose_secret().is_empty() {
            return Err(FfiError::InvalidCredentials {
                detail: "saved password must not be empty".to_owned(),
            });
        }
        let effective_now = if now_ms == 0 {
            current_unix_ms()
        } else {
            now_ms
        };

        let saved = vault
            .save_login(&uri, &username, &password, title.as_deref(), effective_now)
            .await
            .map_err(map_store_error)?;

        // Ensure `<db_path>.arxiph-save-pk` exists after an unlocked save so future locked
        // AutoFill saves can seal durably without prompting for unlock.
        if let Some(db_path) = vault.db_path()
            && !has_pending_save_public_key(db_path)
        {
            let pk_vault = Arc::clone(&vault);
            let _ = run_on_pq_stack(async move {
                let _ = pk_vault.ensure_pending_save_public_key();
                Ok(())
            })
            .await;
        }

        shrink_mobile_sqlite_memory(&vault);
        release_apple_malloc_pressure();

        Ok(FfiSaveLoginResult {
            item_id: saved.item_id.to_string(),
            action: map_save_login_action(saved.action),
            title: saved.title,
            username: saved.username,
            primary_domain: saved.primary_domain,
        })
    }

    /// Save a login immediately when unlocked, or seal and enqueue it durably under the vault's
    /// post-quantum public key when locked (`FfiSaveLoginAction::Queued`).
    pub async fn save_login_or_queue(
        &self,
        uri: String,
        username: String,
        password: String,
        title: Option<String>,
        now_ms: u64,
    ) -> Result<FfiSaveLoginResult, FfiError> {
        let vault = self.vault_arc()?;
        if !vault.is_locked() {
            return self
                .save_login(uri, username, password, title, now_ms)
                .await;
        }
        let db_path = vault
            .db_path()
            .ok_or(FfiError::Locked)?
            .to_string_lossy()
            .into_owned();
        drop(vault);
        queue_sealed_login_save(db_path, uri, username, password, title, now_ms).await
    }

    /// Publish the vault's post-quantum pending-save sealing key (once) and ingest any logins
    /// queued while locked. Intended to be called from a background task *after* unlock returns
    /// so unlock latency is never affected.
    ///
    /// Returns the number of queued logins ingested into the vault.
    pub async fn drain_pending_saves(&self) -> Result<u32, FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }
        let vault_for_drain = Arc::clone(&vault);
        let report = run_on_pq_stack(async move {
            let _ = vault_for_drain.ensure_pending_save_public_key();
            vault_for_drain
                .drain_pending_saves()
                .await
                .map_err(map_store_error)
        })
        .await?;
        shrink_mobile_sqlite_memory(&vault);
        release_apple_malloc_pressure();
        Ok(u32::try_from(report.ingested).unwrap_or(u32::MAX))
    }

    /// Soft-delete (`permanent == false`) or permanently purge (`permanent == true`) an item
    /// at `now_ms` (Seam §4.7).
    pub async fn delete_item(
        &self,
        item_id: String,
        permanent: bool,
        now_ms: u64,
    ) -> Result<(), FfiError> {
        let vault = self.vault_arc()?;
        if vault.is_locked() {
            return Err(FfiError::Locked);
        }
        let parsed_id = ItemId::parse_str(item_id.trim()).map_err(|_| FfiError::NotFound {
            detail: format!("invalid item_id '{item_id}'"),
        })?;
        if permanent {
            vault.purge_item(parsed_id).await.map_err(map_store_error)?;
        } else {
            let effective_now = if now_ms == 0 {
                current_unix_ms()
            } else {
                now_ms
            };
            vault
                .trash_item(parsed_id, effective_now)
                .await
                .map_err(map_store_error)?;
        }
        shrink_mobile_sqlite_memory(&vault);
        Ok(())
    }

    /// Generate a cryptographically random password via `arxiph-core::generator` (Seam §4.7).
    pub fn generate_password_mobile(&self, length: u32, symbols: bool) -> Result<String, FfiError> {
        let cfg = PasswordConfig {
            length: length as usize,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols,
            exclude_ambiguous: false,
            require_each_enabled: true,
            min_uppercase: 0,
            min_lowercase: 0,
            min_digits: 0,
            min_symbols: 0,
            custom_symbols: None,
        };
        let generated = generate_password(&cfg).map_err(|err| FfiError::Internal {
            detail: err.to_string(),
        })?;
        Ok(generated.expose_secret().to_owned())
    }

    /// Create a single-use device enrolment invite token for linking another device (Seam §4.7).
    pub fn create_device_invite(&self) -> Result<String, FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let vault = self.vault_arc()?;
            vault
                .create_device_invite()
                .map(|invite| invite.expose_secret().to_owned())
                .map_err(map_store_error)
        }
    }

    /// Return the current sync observability snapshot for mobile UI status badges (Seam §4.7).
    pub fn sync_status(&self) -> Result<FfiSyncStatus, FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let vault = self.vault_arc()?;
            let snapshot = vault.sync_summary().map_err(map_store_error)?;
            Ok(map_sync_status(&snapshot))
        }
    }

    /// Start background peer-to-peer and virtual-device synchronization (Seam §4.7).
    pub async fn start_sync(&self) -> Result<(), FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let vault = self.vault_arc()?;
            vault.start_sync().await.map_err(map_store_error)
        }
    }

    /// Stop background peer-to-peer and virtual-device synchronization (Seam §4.7).
    pub async fn stop_sync(&self) -> Result<(), FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let vault = self.vault_arc()?;
            vault.stop_sync().await.map_err(map_store_error)
        }
    }

    /// Execute a bounded, resumable catch-up window for at most `max_ms` milliseconds
    /// (designed for iOS `BGAppRefreshTask` and Android `WorkManager`; Seam §4.7).
    pub async fn sync_for_at_most_ms(&self, max_ms: u64) -> Result<FfiSyncWindowReport, FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            let _ = max_ms;
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let vault = self.vault_arc()?;
            let report = run_sync_for_at_most_ms(&vault, max_ms).await;
            shrink_mobile_sqlite_memory(&vault);
            release_apple_malloc_pressure();
            report
        }
    }

    /// Register or disable encrypted push wake-up (APNs, FCM, UnifiedPush, or Off; Seam §4.7).
    pub fn configure_push_wake(&self, cfg: FfiWakeConfig) -> Result<(), FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            let _ = cfg;
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let vault = self.vault_arc()?;
            configure_vault_push_wake(&vault, cfg)
        }
    }

    /// Handle an inbound silent push notification JSON payload (APNs `userInfo` or FCM `data`).
    ///
    /// Returns `Ok(true)` when new data was synced, `Ok(false)` when not a Private Base wake,
    /// locked, or already converged (Seam §4.7).
    pub async fn handle_push_wake_json(&self, payload_json: String) -> Result<bool, FfiError> {
        #[cfg(not(feature = "sync"))]
        {
            let _ = payload_json;
            Err(sync_disabled_error())
        }
        #[cfg(feature = "sync")]
        {
            let vault = self.vault_arc()?;
            let result = handle_vault_push_wake_json(&vault, &payload_json).await;
            shrink_mobile_sqlite_memory(&vault);
            release_apple_malloc_pressure();
            result
        }
    }

    /// Return the count of raw encrypted sync batches currently parked while locked (Seam §4.7).
    pub fn park_status_count(&self) -> Result<u64, FfiError> {
        let vault = self.vault_arc()?;
        vault_park_status_count(&vault)
    }

    /// Lock and close the vault handle, releasing all in-memory key material and SQLite handles.
    ///
    /// Renamed to `shutdown` in generated Kotlin bindings (via `uniffi.toml`) to avoid
    /// colliding with `AutoCloseable.close`.
    pub async fn close(&self) {
        let taken = match self.vault.write() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(vault_arc) = taken {
            shrink_mobile_sqlite_memory(&vault_arc);
            let _ = vault_arc.lock();
            if let Ok(vault) = Arc::try_unwrap(vault_arc) {
                vault.close().await;
            }
        }
        release_apple_malloc_pressure();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn autofill_local_open_keeps_lan_discovery_off() {
        let opts = super::local_only_privatebase_options(QuickstartKeystore::InMemoryTest);
        assert!(!opts.lan_discovery);
        assert!(!opts.network_enabled);
        assert!(!opts.relay_presence_discovery);
    }

    use super::*;
    use privatebase::QuickstartKeystore;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_mobile_refuses_existing_vault_without_unlock_method() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy.db");
        let path_str = db_path.to_string_lossy().into_owned();

        // A legacy vault keyed only by the keystore (no master password, biometric, or gate).
        let legacy = ArxiphVault::open(
            &db_path,
            VaultOpenOptions {
                profile: VaultProfile::Mobile,
                privatebase_options: Options {
                    database_name: arxiph_store::LOCAL_VAULT_DATABASE_NAME.to_owned(),
                    keystore: QuickstartKeystore::InMemoryTest,
                    lan_discovery: false,
                    network_enabled: false,
                    relay_presence_discovery: false,
                    ..Options::default()
                },
                ..VaultOpenOptions::default()
            },
        )
        .await
        .expect("create legacy vault");
        assert!(legacy.requires_unlock_method_setup());
        assert!(legacy.close().await, "legacy vault database closes");

        let err = open_mobile_with_keystore(
            path_str.clone(),
            "Personal".to_owned(),
            QuickstartKeystore::InMemoryTest,
        )
        .await
        .expect_err("FFI must refuse an existing vault without an unlock method");
        assert!(
            matches!(err, FfiError::UnlockMethodNotConfigured),
            "{err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn new_ffi_vault_stays_locked_until_master_password_then_reopens_locked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path_str = dir.path().join("fresh.db").to_string_lossy().into_owned();

        let handle = open_mobile_with_keystore(
            path_str.clone(),
            "Personal".to_owned(),
            QuickstartKeystore::InMemoryTest,
        )
        .await
        .expect("create fresh vault");
        assert!(handle.requires_master_password_setup());
        assert!(
            handle.is_locked(),
            "a vault without unlock method is never unlocked"
        );
        assert!(matches!(
            handle.lock(),
            Err(FfiError::UnlockMethodNotConfigured)
        ));
        let vault = handle.vault_arc().expect("vault");
        assert!(matches!(
            vault.list_items(&ItemFilter::default()).await,
            Err(arxiph_store::StoreError::UnlockMethodNotConfigured)
        ));
        drop(vault);

        handle
            .configure_master_password_mobile("Correct-Horse-Mobile-2026!".to_owned())
            .expect("configure master password");
        assert!(!handle.requires_master_password_setup());
        assert!(!handle.is_locked());
        handle.close().await;

        let reopened = open_mobile_with_keystore(
            path_str,
            "Personal".to_owned(),
            QuickstartKeystore::InMemoryTest,
        )
        .await
        .expect("password-protected vault reopens");
        assert!(reopened.is_locked(), "cold start must open locked");
        reopened
            .unlock_with_password("Correct-Horse-Mobile-2026!".to_owned())
            .expect("unlock with password");
        assert!(!reopened.is_locked());
        reopened.close().await;
    }

    const SAVE_MASTER_PASSWORD: &str = "Save-Login-Master-2026!";

    /// Fresh password-protected vault in a temp dir with an in-memory keystore (never the host
    /// keychain), returned unlocked.
    async fn unlocked_save_vault(dir: &tempfile::TempDir) -> Arc<FfiVaultHandle> {
        let handle = open_mobile_with_keystore(
            dir.path().join("save.db").to_string_lossy().into_owned(),
            "Personal".to_owned(),
            QuickstartKeystore::InMemoryTest,
        )
        .await
        .expect("create vault");
        handle
            .configure_master_password_mobile(SAVE_MASTER_PASSWORD.to_owned())
            .expect("configure master password");
        handle
    }

    async fn stored_login(handle: &FfiVaultHandle, item_id: &str) -> LoginItem {
        let vault = handle.vault_arc().expect("vault");
        let item = vault
            .get_item(ItemId::parse_str(item_id).expect("item id"))
            .await
            .expect("get item");
        match item.payload.content {
            ItemContent::Login(login) => *login,
            _ => panic!("expected a login item"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn save_login_creates_new_login_found_by_autofill_lookup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle = unlocked_save_vault(&dir).await;

        let saved = handle
            .save_login(
                "https://accounts.example.com/signup".to_owned(),
                " alice@example.com ".to_owned(),
                "first-Secret-1".to_owned(),
                None,
                1_767_000_000_000,
            )
            .await
            .expect("save new login");
        assert_eq!(saved.action, FfiSaveLoginAction::Created);
        assert_eq!(saved.title, "example.com");
        assert_eq!(saved.username.as_deref(), Some("alice@example.com"));
        assert_eq!(saved.primary_domain.as_deref(), Some("example.com"));

        let matches = handle
            .lookup_for_uri("https://www.example.com/login".to_owned())
            .await
            .expect("lookup");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].item_id, saved.item_id);
        let secret = handle
            .reveal_credential(saved.item_id.clone(), 1_767_000_000)
            .await
            .expect("reveal");
        assert_eq!(secret.username.as_deref(), Some("alice@example.com"));
        assert_eq!(secret.password.as_deref(), Some("first-Secret-1"));

        let titled = handle
            .save_login(
                "https://example.org".to_owned(),
                String::new(),
                "pin-only".to_owned(),
                Some("Example Org".to_owned()),
                1_767_000_000_001,
            )
            .await
            .expect("save titled login without username");
        assert_eq!(titled.action, FfiSaveLoginAction::Created);
        assert_eq!(titled.title, "Example Org");
        assert_eq!(titled.username, None);
        handle.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn save_login_updates_same_site_and_username_keeping_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle = unlocked_save_vault(&dir).await;

        let created = handle
            .save_login(
                "https://example.com".to_owned(),
                "alice@example.com".to_owned(),
                "old-Secret-1".to_owned(),
                Some("Example".to_owned()),
                1_767_000_000_000,
            )
            .await
            .expect("create");

        // Password change on another subdomain, username in different case: same account.
        let updated = handle
            .save_login(
                "https://login.example.com/change-password".to_owned(),
                "Alice@Example.com".to_owned(),
                "new-Secret-2".to_owned(),
                Some("Ignored On Update".to_owned()),
                1_767_000_100_000,
            )
            .await
            .expect("update");
        assert_eq!(updated.action, FfiSaveLoginAction::Updated);
        assert_eq!(updated.item_id, created.item_id);
        assert_eq!(updated.title, "Example");

        let login = stored_login(&handle, &created.item_id).await;
        assert_eq!(
            login
                .password
                .as_ref()
                .map(|p| p.expose_secret().to_owned()),
            Some("new-Secret-2".to_owned())
        );
        assert_eq!(login.password_history.len(), 1);
        assert_eq!(
            login.password_history[0].password.expose_secret(),
            "old-Secret-1"
        );
        assert_eq!(login.password_history[0].last_used_at_ms, 1_767_000_100_000);

        // Saving the current password again changes nothing.
        let unchanged = handle
            .save_login(
                "https://example.com".to_owned(),
                "alice@example.com".to_owned(),
                "new-Secret-2".to_owned(),
                None,
                1_767_000_200_000,
            )
            .await
            .expect("unchanged");
        assert_eq!(unchanged.action, FfiSaveLoginAction::Unchanged);
        assert_eq!(unchanged.item_id, created.item_id);
        assert_eq!(
            stored_login(&handle, &created.item_id)
                .await
                .password_history
                .len(),
            1
        );

        // A different username on the same site is a separate account.
        let other = handle
            .save_login(
                "https://example.com".to_owned(),
                "bob@example.com".to_owned(),
                "bob-Secret-3".to_owned(),
                None,
                1_767_000_300_000,
            )
            .await
            .expect("second account");
        assert_eq!(other.action, FfiSaveLoginAction::Created);
        assert_ne!(other.item_id, created.item_id);

        let matches = handle
            .lookup_for_uri("https://example.com".to_owned())
            .await
            .expect("lookup");
        assert_eq!(matches.len(), 2);
        handle.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn save_login_refused_when_locked_or_empty_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let handle = unlocked_save_vault(&dir).await;

        let empty = handle
            .save_login(
                "https://example.com".to_owned(),
                "alice".to_owned(),
                String::new(),
                None,
                1,
            )
            .await
            .expect_err("empty password rejected");
        assert!(
            matches!(empty, FfiError::InvalidCredentials { .. }),
            "{empty:?}"
        );
        let no_uri = handle
            .save_login(
                "  ".to_owned(),
                "alice".to_owned(),
                "pw".to_owned(),
                None,
                1,
            )
            .await
            .expect_err("empty uri rejected");
        assert!(matches!(no_uri, FfiError::Platform { .. }), "{no_uri:?}");

        // A cancelled save request never reaches the vault; a locked vault refuses the write.
        handle.lock().expect("lock");
        let locked = handle
            .save_login(
                "https://example.com".to_owned(),
                "alice".to_owned(),
                "pw".to_owned(),
                None,
                1,
            )
            .await
            .expect_err("locked vault refuses save");
        assert!(matches!(locked, FfiError::Locked), "{locked:?}");

        handle
            .unlock_with_password(SAVE_MASTER_PASSWORD.to_owned())
            .expect("unlock");
        assert!(
            handle
                .list_items(true)
                .await
                .expect("list items")
                .is_empty(),
            "rejected saves must not create items"
        );
        handle.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ffi_extension_unlocked_save_opens_same_app_vault_with_sync_capture() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("Personal.sqlite3");
        let path_str = db_path.to_string_lossy().into_owned();

        // 1. Main app creates the vault with `LOCAL_VAULT_DATABASE_NAME` ("main") and sets the
        //    master password, then locks and closes (as on iOS background suspension).
        let app_vault = ArxiphVault::open(
            &db_path,
            VaultOpenOptions {
                profile: VaultProfile::Mobile,
                vault_name: "Personal".to_owned(),
                lock_config: default_lock_config(),
                privatebase_options: Options {
                    database_name: arxiph_store::LOCAL_VAULT_DATABASE_NAME.to_owned(),
                    keystore: QuickstartKeystore::InMemoryTest,
                    lan_discovery: false,
                    network_enabled: false,
                    relay_presence_discovery: false,
                    ..Options::default()
                },
                ..VaultOpenOptions::default()
            },
        )
        .await
        .expect("app opens vault");
        app_vault
            .configure_master_password(
                &SecretString::from(SAVE_MASTER_PASSWORD),
                KdfTargetProfile::MobileLowMemory.to_privatebase(),
            )
            .expect("set master password");
        assert!(app_vault.close().await);

        // 2. AutoFill extension opens the exact same file via FFI, unlocks, saves a password,
        //    and closes.
        let ext = open_mobile_with_keystore(
            path_str.clone(),
            "Personal".to_owned(),
            QuickstartKeystore::InMemoryTest,
        )
        .await
        .expect("extension opens shared vault");
        assert!(ext.is_locked());
        ext.unlock_with_password(SAVE_MASTER_PASSWORD.to_owned())
            .expect("extension unlocks");
        let saved = ext
            .save_login(
                "https://app.example.io/signin".to_owned(),
                "owner@example.io".to_owned(),
                "ext-unlocked-secret-1!".to_owned(),
                Some("Example IO".to_owned()),
                1_767_052_800_000,
            )
            .await
            .expect("extension saves login");
        assert_eq!(saved.action, FfiSaveLoginAction::Created);
        assert!(
            has_pending_save_sealing_key(path_str.clone()),
            "unlocked extension save must ensure the sealing public key exists for future locked saves"
        );
        ext.close().await;

        // 3. Main app reopens the same vault, unlocks, sees the item, and confirms Private Base
        //    SQLite CRDT change capture recorded the write for sync.
        let app_reopened = ArxiphVault::open(
            &db_path,
            VaultOpenOptions {
                profile: VaultProfile::Mobile,
                vault_name: "Personal".to_owned(),
                lock_config: default_lock_config(),
                privatebase_options: Options {
                    database_name: arxiph_store::LOCAL_VAULT_DATABASE_NAME.to_owned(),
                    keystore: QuickstartKeystore::InMemoryTest,
                    lan_discovery: false,
                    network_enabled: false,
                    relay_presence_discovery: false,
                    ..Options::default()
                },
                ..VaultOpenOptions::default()
            },
        )
        .await
        .expect("app reopens shared vault");
        app_reopened
            .unlock_with_password(&SecretString::from(SAVE_MASTER_PASSWORD))
            .expect("app unlocks");
        let item_id = ItemId::parse_str(&saved.item_id).expect("valid item id");
        let loaded = app_reopened
            .get_item(item_id)
            .await
            .expect("item saved by extension must appear in app vault");
        assert_eq!(loaded.metadata.title, "Example IO");
        match &loaded.payload.content {
            ItemContent::Login(login) => {
                assert_eq!(login.username.as_deref(), Some("owner@example.io"));
                assert_eq!(
                    login.password.as_ref().map(ExposeSecret::expose_secret),
                    Some("ext-unlocked-secret-1!")
                );
            }
            other => panic!("expected login item, got {other:?}"),
        }

        // Confirm Private Base change-capture triggers recorded the item rows for sync.
        let db = app_reopened.privatebase().database().expect("db");
        let captured_rows = db
            .with_connection(|conn| {
                let count: i64 = conn.query_row(
                    "SELECT COUNT(*) \
                     FROM _privatebase_clock AS c \
                     JOIN _privatebase_tables AS t ON t.tbl_id = c.tbl_id \
                     WHERE t.table_name = 'vault_items' AND c.row_hlc > 0",
                    [],
                    |row| row.get(0),
                )?;
                Ok(count)
            })
            .expect("query _privatebase_clock");
        assert!(
            captured_rows > 0,
            "extension write must be captured in _privatebase_clock for sync"
        );
        app_reopened.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ffi_locked_extension_save_queues_sealed_and_ingests_after_unlock_without_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("Personal.sqlite3");
        let path_str = db_path.to_string_lossy().into_owned();

        let handle = open_mobile_with_keystore(
            path_str.clone(),
            "Personal".to_owned(),
            QuickstartKeystore::InMemoryTest,
        )
        .await
        .expect("open vault");
        handle
            .configure_master_password_mobile(SAVE_MASTER_PASSWORD.to_owned())
            .expect("configure password");
        // Post-unlock background drain on first unlock publishes the PQ sealing public key.
        assert_eq!(
            handle.drain_pending_saves().await.expect("initial drain"),
            0
        );
        assert!(has_pending_save_sealing_key(path_str.clone()));
        handle.lock().expect("lock vault");

        // 1. Save via `save_login_or_queue` on a locked handle -> durably queued sealed.
        let queued1 = handle
            .save_login_or_queue(
                "https://shop.example.com/register".to_owned(),
                "buyer@example.com".to_owned(),
                "Locked-First-Password-1!".to_owned(),
                Some("Example Shop".to_owned()),
                1_767_052_800_000,
            )
            .await
            .expect("locked save_login_or_queue succeeds");
        assert_eq!(queued1.action, FfiSaveLoginAction::Queued);
        assert_eq!(queued1.title, "Example Shop");

        // 2. Save via top-level `queue_sealed_login_save` (no SQLite handle opened at all!)
        //    updating the password for the same site/username.
        let queued2 = queue_sealed_login_save(
            path_str.clone(),
            "https://account.example.com/change".to_owned(),
            "Buyer@Example.com".to_owned(),
            "Locked-Second-Password-2!".to_owned(),
            None,
            1_767_052_801_000,
        )
        .await
        .expect("top-level queue_sealed_login_save succeeds");
        assert_eq!(queued2.action, FfiSaveLoginAction::Queued);

        // Verify zero plaintext on disk in the pending-saves queue directory.
        let queue_dir = arxiph_store::pending_saves_dir(&db_path);
        for entry in std::fs::read_dir(&queue_dir).expect("read queue dir") {
            let raw = std::fs::read(entry.expect("entry").path()).expect("read sealed");
            let text = String::from_utf8_lossy(&raw);
            assert!(!text.contains("Locked-First-Password-1!"));
            assert!(!text.contains("Locked-Second-Password-2!"));
            assert!(!text.contains("buyer@example.com"));
            assert!(!text.contains("Example Shop"));
        }

        // 3. Unlock returns immediately without synchronously draining the queue.
        handle
            .unlock_with_password(SAVE_MASTER_PASSWORD.to_owned())
            .expect("unlock");
        assert!(
            handle
                .list_items(false)
                .await
                .expect("list immediately after unlock")
                .is_empty(),
            "unlock must not synchronously block to drain queued saves"
        );

        // 4. Background drain after unlock ingests both saves in order and captures sync changes.
        let ingested = handle
            .drain_pending_saves()
            .await
            .expect("post-unlock drain");
        assert_eq!(ingested, 2);

        let items = handle.list_items(false).await.expect("list after drain");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Example Shop");

        let login = stored_login(&handle, &items[0].item_id).await;
        assert_eq!(
            login.password.as_ref().map(ExposeSecret::expose_secret),
            Some("Locked-Second-Password-2!")
        );
        assert_eq!(login.password_history.len(), 1);
        assert_eq!(
            login.password_history[0].password.expose_secret(),
            "Locked-First-Password-1!"
        );

        // Verify Private Base CRDT change capture recorded the ingested item.
        let vault = handle.vault_arc().expect("vault");
        let db = vault.privatebase().database().expect("db");
        let captured_rows = db
            .with_connection(|conn| {
                let count: i64 = conn.query_row(
                    "SELECT COUNT(*) \
                     FROM _privatebase_clock AS c \
                     JOIN _privatebase_tables AS t ON t.tbl_id = c.tbl_id \
                     WHERE t.table_name = 'vault_items' AND c.row_hlc > 0",
                    [],
                    |row| row.get(0),
                )?;
                Ok(count)
            })
            .expect("query _privatebase_clock");
        assert!(
            captured_rows > 0,
            "ingested queued login must be captured in _privatebase_clock for sync"
        );
        drop(vault);
        handle.close().await;
    }
}
