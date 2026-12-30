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

use cipharx_core::ids::ItemId;
use cipharx_core::item::ItemContent;
use cipharx_core::uri::{MatchMode, extract_primary_domain};
use cipharx_crypto::secret::{ExposeSecret, SecretString};
use cipharx_platform::unlock::{KdfTargetProfile, UnlockController};
use cipharx_store::{
    CipharxVault, VaultOpenOptions, VaultPasskeyStorage, VaultProfile, VaultStore,
};
use privatebase::sync_engine::EngineDatabaseAccess as _;
use privatebase::{
    BiometricPromptOptions, LockConfig, LockScope, LockedSyncMode, Options, PasskeyPrfKeyGate,
};

use crate::adapters::{
    ForeignBiometricProvider, ForeignPasskeyAuthenticator, registered_platform_key_store,
};
use crate::callbacks::{FfiBiometricProvider, FfiPasskeyAuthenticator};
use crate::error::{FfiError, map_privatebase_code, map_store_error, map_unlock_error};
use crate::passkey::{
    run_get_assertion, run_get_assertion_with_client_data_hash, run_make_credential,
    run_make_credential_with_client_data_hash,
};
use crate::types::{
    FfiCredentialMatch, FfiCredentialSecret, FfiPasskeyAssertionRequest,
    FfiPasskeyAssertionResponse, FfiPasskeyAssertionWithHashRequest, FfiPasskeyCreateRequest,
    FfiPasskeyCreateResponse, FfiPasskeyCreateWithHashRequest, FfiTotpCode,
};

/// Mobile-safe UniFFI handle wrapping an open [`CipharxVault`].
///
/// Configured with [`VaultProfile::Mobile`] (`BlobFetchPolicy::OnDemand` 128 MiB cache cap,
/// `KdfTargetProfile::MobileLowMemory` 19 MiB Argon2id, and `network_enabled = false` on
/// extension open) to stay well within iOS/Android autofill extension `<25 MiB` RSS budgets.
#[derive(uniffi::Object)]
pub struct FfiVaultHandle {
    vault: RwLock<Option<Arc<CipharxVault>>>,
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
    /// Wrap an already-open [`CipharxVault`] (for Rust callers and hermetic integration tests).
    #[must_use]
    pub fn from_vault(vault: Arc<CipharxVault>) -> Arc<Self> {
        release_apple_malloc_pressure();
        Arc::new(Self {
            vault: RwLock::new(Some(vault)),
        })
    }

    /// Borrow a cloned [`Arc<CipharxVault>`] without holding the handle lock across `.await`.
    pub fn vault_arc(&self) -> Result<Arc<CipharxVault>, FfiError> {
        let guard = self.vault.read().map_err(|_| FfiError::Internal {
            detail: "vault handle lock poisoned".to_owned(),
        })?;
        guard.as_ref().cloned().ok_or_else(|| FfiError::Internal {
            detail: "vault handle has been closed".to_owned(),
        })
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(debug_assertions)]
const MOBILE_PQ_WORKER_STACK_BYTES: usize = 1024 * 1024; // 1 MiB in debug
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
fn shrink_mobile_sqlite_memory(vault: &CipharxVault) {
    if let Ok(db) = vault.privatebase().database() {
        let _ = db.with_connection(|conn| {
            let _ = conn.execute_batch("PRAGMA shrink_memory;");
            Ok(())
        });
    }
}

/// Execute a PQ-heavy passkey ceremony future on a short-lived OS thread with an explicit stack
/// size (`512 KiB` in release / `release-small`, `1 MiB` in debug) and a lightweight
/// `current_thread` Tokio runtime that is dropped immediately when the call completes.
///
/// Unlike a permanent `static OnceLock<Runtime>`, this leaves zero resident worker threads,
/// thread stacks, or malloc magazines alive during Argon2id unlock or after `close()`.
async fn run_on_pq_stack<F, T>(fut: F) -> Result<T, FfiError>
where
    F: Future<Output = Result<T, FfiError>> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = std::thread::Builder::new()
        .name("cipharx-ffi-pq".to_owned())
        .stack_size(MOBILE_PQ_WORKER_STACK_BYTES)
        .spawn(move || {
            let outcome = match tokio::runtime::Builder::new_current_thread().build() {
                Ok(rt) => rt.block_on(fut),
                Err(err) => Err(FfiError::Platform {
                    detail: format!("failed to build mobile PQ current-thread runtime: {err}"),
                }),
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
        "Authenticate to unlock CiphArx vault".to_owned()
    } else {
        prompt
    };
    BiometricPromptOptions {
        title: "Unlock CiphArx".to_owned(),
        subtitle: None,
        reason,
        allow_device_credential_fallback: false,
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl FfiVaultHandle {
    /// Open or create a mobile-profile CiphArx vault at `db_path`.
    ///
    /// Configures `WholeDatabase` lock scope with `ReceiveAndPark` spooling, on-demand sealed
    /// blobs, and local-only startup (`network_enabled = false`, `lan_discovery = false`) so
    /// iOS/Android autofill extensions remain below the `<25 MiB` RSS ceiling.
    #[uniffi::constructor]
    pub async fn open_mobile(db_path: String, vault_name: String) -> Result<Arc<Self>, FfiError> {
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

        let mut lock_config = LockConfig::never();
        lock_config.scope = LockScope::WholeDatabase;
        lock_config.lock_on_background = true;
        lock_config.lock_on_screen_lock = true;
        lock_config.locked_sync_mode = LockedSyncMode::receive_and_park_default();

        let privatebase_options = Options {
            database_name: resolved_name.clone(),
            lan_discovery: false,
            network_enabled: false,
            relay_presence_discovery: false,
            wake: privatebase::Wake::Off,
            platform_key_store: registered_platform_key_store(),
            ..Options::default()
        };

        let open_options = VaultOpenOptions {
            profile: VaultProfile::Mobile,
            vault_name: resolved_name,
            lock_config,
            privatebase_options,
        };
        let owned_path = trimmed_path.to_owned();

        // Open directly on the caller's runtime so no extra worker thread or runtime is
        // allocated prior to Argon2id unlock (existing sealed vaults perform no ML-DSA signing
        // during open, and ml-dsa 0.1.3's boxed signing matrix fits cleanly in ~160 KiB).
        let vault = CipharxVault::open(&owned_path, open_options)
            .await
            .map_err(map_store_error)?;

        release_apple_malloc_pressure();
        Ok(Self::from_vault(Arc::new(vault)))
    }

    /// Return `true` if the vault is currently locked or has been closed.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.vault_arc().map(|v| v.is_locked()).unwrap_or(true)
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
        let result = UnlockController::configure_master_password(
            vault.privatebase(),
            &secret_password,
            KdfTargetProfile::MobileLowMemory,
        )
        .map_err(map_unlock_error);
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
            .privatebase()
            .unlock_with_password(secret_password.expose_secret())
            .map_err(|err| map_store_error(cipharx_store::StoreError::from_privatebase(err)));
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
            .map_err(map_store_error);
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
