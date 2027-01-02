// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Runtime-agnostic `CredentialStore` adapter bridging Arxiph vault storage to
//! `passkey-authenticator`.

use std::collections::BTreeMap;
use std::fmt;

use passkey_authenticator::{CredentialStore, DiscoverabilitySupport, StoreInfo};
use passkey_types::Passkey;
use passkey_types::ctap2::make_credential::{
    Options, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity,
};
use passkey_types::ctap2::{Ctap2Error, StatusCode};
use passkey_types::webauthn::PublicKeyCredentialDescriptor;

use super::{BackupFlags, PasskeyError, StoredPasskey};

/// Storage backend trait for persisting and querying Arxiph [`StoredPasskey`] records.
///
/// Implementations may wrap encrypted vault storage (`arxiph-store`), mobile UniFFI
/// callbacks, browser IndexedDB/OPFS stores, or [`InMemoryPasskeyStorage`] for tests.
/// All methods are runtime-agnostic (`async_trait` without any Tokio dependency).
#[async_trait::async_trait]
pub trait PasskeyStorage: Send + Sync {
    /// Lists all stored passkeys bound to `rp_id` (already normalized to ASCII lowercase).
    ///
    /// Returning credentials newest-first (`created_at_ms` descending) is recommended;
    /// [`ArxiphCredentialStore`] also enforces newest-first ordering.
    async fn list_for_rp(&self, rp_id: &str) -> Result<Vec<StoredPasskey>, PasskeyError>;

    /// Saves a newly created passkey.
    ///
    /// Per CTAP2 / WebAuthn Level 3, if a discoverable credential with the same `(rp_id,
    /// user_handle)` already exists, implementations MUST overwrite it.
    async fn save(&mut self, passkey: StoredPasskey) -> Result<(), PasskeyError>;

    /// Updates an existing passkey (for example after incrementing `sign_count`).
    ///
    /// Implementations MUST reject any `sign_count` regression (`new < existing`) with
    /// [`PasskeyError::SignCountRegression`].
    async fn update(&mut self, passkey: &StoredPasskey) -> Result<(), PasskeyError>;
}

/// Deterministic in-memory [`PasskeyStorage`] implementation (zero I/O, `wasm32`-clean).
///
/// Enforces WebAuthn discoverable-credential replacement on `(rp_id, user_handle)` and
/// monotone `sign_count` updates.
#[derive(Debug, Default, Clone)]
pub struct InMemoryPasskeyStorage {
    by_id: BTreeMap<Vec<u8>, StoredPasskey>,
}

impl InMemoryPasskeyStorage {
    /// Creates an empty in-memory passkey store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored passkeys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Returns `true` if no passkeys are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Looks up a passkey by its exact credential ID.
    #[must_use]
    pub fn get_by_id(&self, credential_id: &[u8]) -> Option<&StoredPasskey> {
        self.by_id.get(credential_id)
    }

    /// Removes a passkey by its exact credential ID.
    pub fn remove_by_id(&mut self, credential_id: &[u8]) -> Option<StoredPasskey> {
        self.by_id.remove(credential_id)
    }

    /// Iterates over all stored passkeys.
    pub fn iter(&self) -> impl Iterator<Item = &StoredPasskey> {
        self.by_id.values()
    }

    /// Inserts a pre-built [`StoredPasskey`] directly (validating invariants and applying
    /// `(rp_id, user_handle)` replacement).
    pub fn insert(&mut self, passkey: StoredPasskey) -> Result<(), PasskeyError> {
        passkey.validate()?;
        self.save_sync(passkey);
        Ok(())
    }

    fn save_sync(&mut self, mut passkey: StoredPasskey) {
        passkey.rp_id = passkey.rp_id.to_ascii_lowercase();
        if let Some(ref user_handle) = passkey.user_handle {
            let rp_id = passkey.rp_id.clone();
            let uh = user_handle.clone();
            self.by_id.retain(|_, existing| {
                !(existing.rp_id.eq_ignore_ascii_case(&rp_id)
                    && existing.user_handle.as_deref() == Some(uh.as_slice()))
            });
        }
        self.by_id.insert(passkey.credential_id.clone(), passkey);
    }
}

#[async_trait::async_trait]
impl PasskeyStorage for InMemoryPasskeyStorage {
    async fn list_for_rp(&self, rp_id: &str) -> Result<Vec<StoredPasskey>, PasskeyError> {
        let mut matches: Vec<StoredPasskey> = self
            .by_id
            .values()
            .filter(|cred| cred.rp_id.eq_ignore_ascii_case(rp_id))
            .cloned()
            .collect();
        matches.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });
        Ok(matches)
    }

    async fn save(&mut self, passkey: StoredPasskey) -> Result<(), PasskeyError> {
        passkey.validate()?;
        self.save_sync(passkey);
        Ok(())
    }

    async fn update(&mut self, passkey: &StoredPasskey) -> Result<(), PasskeyError> {
        passkey.validate()?;
        let existing = self
            .by_id
            .get(&passkey.credential_id)
            .ok_or(PasskeyError::CredentialNotFound)?;
        if passkey.sign_count < existing.sign_count {
            return Err(PasskeyError::SignCountRegression {
                current: existing.sign_count,
                attempted: passkey.sign_count,
            });
        }
        self.by_id
            .insert(passkey.credential_id.clone(), passkey.clone());
        Ok(())
    }
}

/// Arxiph adapter implementing `passkey_authenticator::CredentialStore` over any
/// [`PasskeyStorage`] backend.
pub struct ArxiphCredentialStore<B> {
    backend: B,
    backup_flags: BackupFlags,
    discoverability: DiscoverabilitySupport,
    now_ms: i64,
}

impl<B: fmt::Debug> fmt::Debug for ArxiphCredentialStore<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let discoverability = match self.discoverability {
            DiscoverabilitySupport::Full => "Full",
            DiscoverabilitySupport::OnlyNonDiscoverable => "OnlyNonDiscoverable",
            DiscoverabilitySupport::ForcedDiscoverable => "ForcedDiscoverable",
        };
        f.debug_struct("ArxiphCredentialStore")
            .field("backend", &self.backend)
            .field("backup_flags", &self.backup_flags)
            .field("discoverability", &discoverability)
            .field("now_ms", &self.now_ms)
            .finish()
    }
}

impl<B: PasskeyStorage> ArxiphCredentialStore<B> {
    /// Wraps `backend` with Arxiph defaults: discoverable credentials (`ForcedDiscoverable`)
    /// and synced passkey backup flags (`BE = 1, BS = 1`).
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            backup_flags: BackupFlags::SYNCED_DEFAULT,
            discoverability: DiscoverabilitySupport::ForcedDiscoverable,
            now_ms: 0,
        }
    }

    /// Sets the backup flags stamped on newly created credentials.
    pub fn with_backup_flags(mut self, backup_flags: BackupFlags) -> Result<Self, PasskeyError> {
        backup_flags.validate()?;
        self.backup_flags = backup_flags;
        Ok(self)
    }

    /// Sets the discoverability mode reported to `passkey-authenticator`.
    #[must_use]
    pub fn with_discoverability(mut self, discoverability: DiscoverabilitySupport) -> Self {
        self.discoverability = discoverability;
        self
    }

    /// Sets the caller-supplied Unix epoch millisecond timestamp used for new credentials.
    pub fn set_now_ms(&mut self, now_ms: i64) {
        self.now_ms = now_ms;
    }

    /// Returns the configured backup flags stamped on newly saved credentials.
    #[must_use]
    pub const fn backup_flags(&self) -> BackupFlags {
        self.backup_flags
    }

    /// Borrows the underlying [`PasskeyStorage`] backend.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Mutably borrows the underlying [`PasskeyStorage`] backend.
    #[must_use]
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Consumes this adapter and returns the underlying storage backend.
    #[must_use]
    pub fn into_backend(self) -> B {
        self.backend
    }

    /// Returns `true` when at least one valid matching credential exists for `(ids, rp_id)` and
    /// every valid matching credential has exhausted its `u32` signature counter (`u32::MAX`).
    pub(crate) async fn all_valid_matches_exhausted_sign_count(
        &self,
        ids: Option<&[PublicKeyCredentialDescriptor]>,
        rp_id: &str,
    ) -> bool {
        let normalized_rp = rp_id.to_ascii_lowercase();
        let Ok(candidates) = self.backend.list_for_rp(&normalized_rp).await else {
            return false;
        };
        let matched: Vec<StoredPasskey> = match ids {
            Some(descriptors) if !descriptors.is_empty() => candidates
                .into_iter()
                .filter(|cred| {
                    descriptors
                        .iter()
                        .any(|d| d.is_known() && d.id.as_slice() == cred.credential_id.as_slice())
                })
                .collect(),
            _ => candidates,
        };
        let valid: Vec<StoredPasskey> = matched
            .into_iter()
            .filter(|cred| cred.validate().is_ok())
            .collect();
        !valid.is_empty() && valid.iter().all(|cred| cred.sign_count == u32::MAX)
    }
}

#[async_trait::async_trait]
impl<B: PasskeyStorage> CredentialStore for ArxiphCredentialStore<B> {
    type PasskeyItem = StoredPasskey;

    async fn find_credentials(
        &self,
        ids: Option<&[PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        user_handle: Option<&[u8]>,
    ) -> Result<Vec<Self::PasskeyItem>, StatusCode> {
        let normalized_rp = rp_id.to_ascii_lowercase();
        let candidates = self
            .backend
            .list_for_rp(&normalized_rp)
            .await
            .map_err(map_storage_error)?;

        let mut matched: Vec<StoredPasskey> = match ids {
            Some(descriptors) if !descriptors.is_empty() => candidates
                .into_iter()
                .filter(|cred| {
                    descriptors
                        .iter()
                        .any(|d| d.is_known() && d.id.as_slice() == cred.credential_id.as_slice())
                })
                .collect(),
            _ => match user_handle {
                Some(uh) => candidates
                    .into_iter()
                    .filter(|cred| cred.user_handle.as_deref() == Some(uh))
                    .collect(),
                None => candidates,
            },
        };

        let had_matches = !matched.is_empty();
        matched.retain(|cred| cred.validate().is_ok());
        if matched.is_empty() {
            return Err(if had_matches {
                Ctap2Error::InvalidCredential.into()
            } else {
                Ctap2Error::NoCredentials.into()
            });
        }

        // Skip exhausted credentials (sign_count == u32::MAX) so one poisoned row cannot DoS
        // other legitimate credentials for the same RP or overflow `u32::MAX + 1` on selection.
        matched.retain(|cred| cred.sign_count < u32::MAX);
        if matched.is_empty() {
            return Err(Ctap2Error::InvalidParameter.into());
        }

        matched.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });

        Ok(matched)
    }

    async fn save_credential(
        &mut self,
        cred: Passkey,
        user: PublicKeyCredentialUserEntity,
        rp: PublicKeyCredentialRpEntity,
        _options: Options,
    ) -> Result<(), StatusCode> {
        let mut stored = StoredPasskey::from_passkey(cred, self.now_ms, rp.name, self.backup_flags)
            .map_err(map_storage_error)?;

        if stored.user_handle.is_none() && !user.id.is_empty() {
            stored.user_handle = Some(user.id.into());
        }
        if stored.user_name.is_none() {
            stored.user_name = user.name;
        }
        if stored.display_name.is_none() {
            stored.display_name = user.display_name;
        }

        self.backend.save(stored).await.map_err(map_storage_error)
    }

    async fn update_credential(&mut self, cred: &Self::PasskeyItem) -> Result<(), StatusCode> {
        self.backend.update(cred).await.map_err(map_storage_error)
    }

    async fn get_info(&self) -> StoreInfo {
        StoreInfo {
            discoverability: match self.discoverability {
                DiscoverabilitySupport::Full => DiscoverabilitySupport::Full,
                DiscoverabilitySupport::OnlyNonDiscoverable => {
                    DiscoverabilitySupport::OnlyNonDiscoverable
                }
                DiscoverabilitySupport::ForcedDiscoverable => {
                    DiscoverabilitySupport::ForcedDiscoverable
                }
            },
        }
    }
}

fn map_storage_error(err: PasskeyError) -> StatusCode {
    match err {
        PasskeyError::CredentialNotFound => Ctap2Error::NoCredentials.into(),
        PasskeyError::InvalidPrivateKey
        | PasskeyError::InvalidCredentialId(_)
        | PasskeyError::InvalidBackupFlags
        | PasskeyError::InvalidPrfSeedLength(_) => Ctap2Error::InvalidCredential.into(),
        PasskeyError::UnsupportedAlgorithm(_) => Ctap2Error::UnsupportedAlgorithm.into(),
        PasskeyError::SignCountRegression { .. }
        | PasskeyError::SignCountOverflow
        | PasskeyError::InvalidClientDataHash(_) => Ctap2Error::InvalidParameter.into(),
        PasskeyError::Ctap2(code) => code,
        PasskeyError::InvalidRpId { .. }
        | PasskeyError::AndroidAssetLinkFailed(_)
        | PasskeyError::PrfNotSupported
        | PasskeyError::PrfUserVerificationRequired
        | PasskeyError::SignatureVerificationFailed
        | PasskeyError::Storage(_) => Ctap2Error::Other.into(),
    }
}
