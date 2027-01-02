// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end integration tests for the Rune-free `arxiph-ffi` UniFFI facade (BP-31).
//!
//! Exercises mobile low-memory Argon2id (19 MiB, t=4, p=1) lock/unlock, foreign
//! `FfiBiometricProvider` and `FfiPlatformKeyStore` callbacks, eTLD+1 URI lookup,
//! secret-redacted credential reveal, RFC 6238 TOTP code generation, and synced WebAuthn
//! passkey registration/assertion (PQ ML-DSA-65 + ES256 fallback) with zero network access.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{REDACTED, SecretString, secret_bytes};
use arxiph_ffi::{
    DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, FfiAppleKeychainSharing,
    FfiBiometricProvider, FfiError, FfiKeychainSharingRole, FfiPasskeyAssertionRequest,
    FfiPasskeyCreateRequest, FfiPlatformKeyAvailability, FfiPlatformKeyKind, FfiPlatformKeyStore,
    FfiVaultHandle, arxiph_ffi_version, configure_apple_keychain_sharing,
    current_apple_keychain_sharing, default_client_config, register_platform_key_store,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore};
use passkey_crypto::hash::Sha256Backend;
use passkey_crypto::rust_crypto::RustCryptoSha2;
use passkey_types::ctap2::AuthenticatorData;
use privatebase::{KdfProfile, LockConfig, LockScope, LockedSyncMode, Options, QuickstartKeystore};
use tempfile::TempDir;

/// Hermetic mobile-profile vault helper using `QuickstartKeystore::InMemoryTest` so tests
/// never touch the host OS keychain or network.
async fn open_test_mobile_handle() -> (TempDir, Arc<ArxiphVault>, Arc<FfiVaultHandle>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("personal.db");

    let mut lock_config = LockConfig::never();
    lock_config.scope = LockScope::WholeDatabase;
    lock_config.lock_on_background = true;
    lock_config.lock_on_screen_lock = true;
    lock_config.locked_sync_mode = LockedSyncMode::receive_and_park_default();

    let pb_opts = Options {
        database_name: "Personal".to_owned(),
        keystore: QuickstartKeystore::InMemoryTest,
        lan_discovery: false,
        network_enabled: false,
        ephemeral: true,
        ..Options::default()
    };

    let vault = Arc::new(
        ArxiphVault::open(
            &db_path,
            VaultOpenOptions {
                profile: VaultProfile::Mobile,
                vault_name: "Personal".to_owned(),
                lock_config,
                insecure_allow_unprotected: true,
                privatebase_options: pb_opts,
                ..VaultOpenOptions::default()
            },
        )
        .await
        .expect("open test mobile vault"),
    );
    let handle = FfiVaultHandle::from_vault(Arc::clone(&vault));
    (dir, vault, handle)
}

#[derive(Default)]
struct InMemoryBiometricCallback {
    available: bool,
    fail_unseal: bool,
    blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl InMemoryBiometricCallback {
    fn shared_store(&self) -> Arc<Mutex<HashMap<String, Vec<u8>>>> {
        Arc::clone(&self.blobs)
    }
}

impl FfiBiometricProvider for InMemoryBiometricCallback {
    fn is_available(&self) -> bool {
        self.available
    }

    fn seal_secret(
        &self,
        label: String,
        _prompt: String,
        secret: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        let mut sealed = b"bio-v1:".to_vec();
        sealed.extend_from_slice(&secret);
        self.blobs
            .lock()
            .expect("bio lock")
            .insert(label, sealed.clone());
        Ok(sealed)
    }

    fn unseal_secret(
        &self,
        label: String,
        _prompt: String,
        sealed: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        if self.fail_unseal {
            return Err(FfiError::InvalidCredentials {
                detail: "biometric authentication cancelled by user".to_owned(),
            });
        }
        let stored = self.blobs.lock().expect("bio lock").get(&label).cloned();
        if stored.as_deref() != Some(sealed.as_slice()) {
            return Err(FfiError::InvalidCredentials {
                detail: "biometric blob mismatch".to_owned(),
            });
        }
        Ok(sealed
            .strip_prefix(b"bio-v1:")
            .expect("bio prefix")
            .to_vec())
    }

    fn delete_secret(&self, label: String) -> Result<(), FfiError> {
        self.blobs.lock().expect("bio lock").remove(&label);
        Ok(())
    }
}

#[derive(Default)]
struct InMemoryPlatformStoreCallback {
    items: Mutex<HashMap<String, Vec<u8>>>,
}

impl FfiPlatformKeyStore for InMemoryPlatformStoreCallback {
    fn kind(&self) -> FfiPlatformKeyKind {
        FfiPlatformKeyKind::Test
    }

    fn availability(&self) -> FfiPlatformKeyAvailability {
        FfiPlatformKeyAvailability::Available
    }

    fn store_item(&self, label: String, value: Vec<u8>) -> Result<(), FfiError> {
        self.items.lock().expect("store lock").insert(label, value);
        Ok(())
    }

    fn load_item(&self, label: String) -> Result<Option<Vec<u8>>, FfiError> {
        Ok(self.items.lock().expect("store lock").get(&label).cloned())
    }

    fn list_labels(&self) -> Result<Vec<String>, FfiError> {
        Ok(self
            .items
            .lock()
            .expect("store lock")
            .keys()
            .cloned()
            .collect())
    }

    fn delete_item(&self, label: String) -> Result<(), FfiError> {
        self.items.lock().expect("store lock").remove(&label);
        Ok(())
    }

    fn os_backup_eligible(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn mobile_password_kdf_19mib_and_biometric_lock_unlock_lifecycle() {
    let (_dir, vault, handle) = open_test_mobile_handle().await;
    assert_eq!(arxiph_ffi_version(), env!("CARGO_PKG_VERSION"));
    assert!(!handle.is_locked());

    // Configure master password via mobile low-memory Argon2id (19 MiB, t=4, p=1).
    handle
        .configure_master_password_mobile("correct-mobile-horse-99!".to_owned())
        .expect("configure mobile master password");

    let status = vault
        .privatebase()
        .unlock_status()
        .expect("read unlock status");
    assert!(status.has_master_password);
    assert_eq!(
        status.password_kdf,
        Some(KdfProfile::MobileLowMemory.cost())
    );
    assert_eq!(
        status.password_kdf.expect("kdf cost").memory_kib,
        19_456,
        "mobile FFI must always use 19 MiB Argon2id profile"
    );

    // Enroll biometric unlock through the FfiBiometricProvider callback interface.
    let bio_enroll = InMemoryBiometricCallback {
        available: true,
        fail_unseal: false,
        blobs: Arc::new(Mutex::new(HashMap::new())),
    };
    let shared_blobs = bio_enroll.shared_store();
    handle
        .configure_biometric_mobile(
            "correct-mobile-horse-99!".to_owned(),
            "Enable Face ID for Arxiph".to_owned(),
            Box::new(bio_enroll),
        )
        .expect("configure biometric unlock");

    // Lock vault and verify fail-closed gating across autofill/TOTP/passkey APIs.
    handle.lock().expect("lock vault");
    assert!(handle.is_locked());
    assert!(matches!(
        handle
            .lookup_for_uri("https://example.com".to_owned())
            .await,
        Err(FfiError::Locked)
    ));
    assert!(matches!(
        handle
            .generate_totp(
                "01940000-0000-7000-8000-000000000001".to_owned(),
                1_767_052_800
            )
            .await,
        Err(FfiError::Locked)
    ));

    // Wrong password must fail cleanly without unlocking.
    let wrong_pw = handle
        .unlock_with_password("wrong-password".to_owned())
        .expect_err("wrong master password must fail");
    assert!(matches!(wrong_pw, FfiError::InvalidCredentials { .. }));
    assert!(handle.is_locked());

    // Correct password unlocks the vault.
    handle
        .unlock_with_password("correct-mobile-horse-99!".to_owned())
        .expect("unlock with password");
    assert!(!handle.is_locked());

    // Lock again and test denied then approved biometric unlock.
    handle.lock().expect("lock vault again");
    assert!(handle.is_locked());

    let bio_denied = InMemoryBiometricCallback {
        available: true,
        fail_unseal: true,
        blobs: Arc::clone(&shared_blobs),
    };
    assert!(matches!(
        handle.unlock_with_biometric("Unlock Arxiph".to_owned(), Box::new(bio_denied)),
        Err(FfiError::InvalidCredentials { .. })
    ));
    assert!(handle.is_locked());

    let bio_ok = InMemoryBiometricCallback {
        available: true,
        fail_unseal: false,
        blobs: shared_blobs,
    };
    handle
        .unlock_with_biometric("Unlock Arxiph".to_owned(), Box::new(bio_ok))
        .expect("unlock with biometric");
    assert!(!handle.is_locked());

    // Clean shutdown closes the vault and makes handle report locked.
    handle.close().await;
    assert!(handle.is_locked());
}

#[tokio::test]
async fn uri_etld_lookup_credential_reveal_and_rfc6238_totp() {
    let (_dir, vault, handle) = open_test_mobile_handle().await;
    let now_ms = 1_767_052_800_000u64;

    // RFC 6238 Appendix B SHA-1 20-byte test secret ("12345678901234567890"), 8 digits, 30s.
    let totp = TotpSecret::new(
        secret_bytes(b"12345678901234567890".to_vec()),
        TotpAlgorithm::Sha1,
        8,
        30,
        Some("BBC".to_owned()),
        Some("alice@bbc.co.uk".to_owned()),
    )
    .expect("valid RFC 6238 TOTP secret");

    let bbc_id = ItemId::new_v7(now_ms, [1; 10]);
    let bbc_login = LoginItem {
        username: Some("alice@bbc.co.uk".to_owned()),
        password: Some(SecretString::from("bbc-secret-pw-42!")),
        uris: vec![LoginUri::new(
            "https://login.bbc.co.uk/auth",
            Some(MatchMode::Domain),
        )],
        totp: Some(totp),
        passkeys: Vec::new(),
        password_history: Vec::new(),
    };
    let mut bbc_item = VaultItem::new(
        ItemMetadata::new(
            bbc_id,
            vault.vault_id(),
            ItemType::Login,
            "BBC Account",
            now_ms,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(bbc_login))),
    )
    .expect("valid BBC item");
    bbc_item.sync_metadata_from_payload();
    vault.put_item(&bbc_item, now_ms).await.expect("store BBC");

    let other_id = ItemId::new_v7(now_ms + 1, [2; 10]);
    let other_login = LoginItem {
        username: Some("bob@example.org".to_owned()),
        password: Some(SecretString::from("other-secret-pw")),
        uris: vec![LoginUri::new(
            "https://portal.example.org/login",
            Some(MatchMode::Domain),
        )],
        totp: None,
        passkeys: Vec::new(),
        password_history: Vec::new(),
    };
    let mut other_item = VaultItem::new(
        ItemMetadata::new(
            other_id,
            vault.vault_id(),
            ItemType::Login,
            "Example Org",
            now_ms + 1,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(other_login))),
    )
    .expect("valid other item");
    other_item.sync_metadata_from_payload();
    vault
        .put_item(&other_item, now_ms + 1)
        .await
        .expect("store other");

    // eTLD+1 subdomain match: `news.bbc.co.uk` matches `login.bbc.co.uk` and excludes `example.org`.
    let matches = handle
        .lookup_for_uri("https://news.bbc.co.uk/settings".to_owned())
        .await
        .expect("lookup_for_uri");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].item_id, bbc_id.to_string());
    assert_eq!(matches[0].title, "BBC Account");
    assert_eq!(matches[0].username.as_deref(), Some("alice@bbc.co.uk"));
    assert_eq!(matches[0].primary_domain.as_deref(), Some("bbc.co.uk"));
    assert!(matches[0].has_totp);
    assert!(!matches[0].has_passkey);

    // Reveal credential at RFC 6238 vector timestamp t=59 -> "94287082", remaining=1s.
    let secret = handle
        .reveal_credential(bbc_id.to_string(), 59)
        .await
        .expect("reveal_credential");
    assert_eq!(secret.username.as_deref(), Some("alice@bbc.co.uk"));
    assert_eq!(secret.password.as_deref(), Some("bbc-secret-pw-42!"));
    assert_eq!(secret.totp_code.as_deref(), Some("94287082"));
    assert_eq!(secret.totp_remaining_secs, Some(1));

    // Debug output on FfiCredentialSecret must never leak password or TOTP code.
    let dbg = format!("{secret:?}");
    assert!(dbg.contains(REDACTED));
    assert!(!dbg.contains("bbc-secret-pw-42!"));
    assert!(!dbg.contains("94287082"));

    // Dedicated generate_totp matches RFC 6238 vector at t=1_111_111_109 -> "07081804".
    let totp_code = handle
        .generate_totp(bbc_id.to_string(), 1_111_111_109)
        .await
        .expect("generate_totp");
    assert_eq!(totp_code.code, "07081804");
    assert_eq!(totp_code.period_secs, 30);
    // 1_111_111_109 % 30 == 29 -> 30 - 29 == 1 second remaining in the step.
    assert_eq!(totp_code.remaining_secs, 1);

    // Item without TOTP returns FfiError::NotFound.
    let no_totp = handle
        .generate_totp(other_id.to_string(), 59)
        .await
        .expect_err("item without TOTP must return NotFound");
    assert!(matches!(no_totp, FfiError::NotFound { .. }));

    handle.close().await;
}

#[tokio::test]
async fn passkey_make_credential_and_get_assertion_over_vault_handle() {
    let (_dir, vault, handle) = open_test_mobile_handle().await;
    let created_ms = 1_767_052_900_000i64;

    // Register a post-quantum ML-DSA-65 (-49) passkey directly through FfiVaultHandle.
    let create_res = handle
        .passkey_make_credential(
            FfiPasskeyCreateRequest {
                origin: "https://auth.example.com".to_owned(),
                rp_id: "example.com".to_owned(),
                rp_name: Some("Example Cloud".to_owned()),
                user_id: b"user-handle-01".to_vec(),
                user_name: "alice@example.com".to_owned(),
                user_display_name: "Alice".to_owned(),
                challenge: b"registration-challenge-1234567890".to_vec(),
                pub_key_cred_params: vec![-49, -7],
                user_verification_required: true,
                user_verified: true,
            },
            created_ms,
        )
        .await
        .expect("passkey_make_credential succeeds");

    assert_eq!(create_res.algorithm, -49);
    assert!(!create_res.credential_id.is_empty());
    assert!(!create_res.attestation_object.is_empty());

    // URI lookup finds the newly persisted passkey item with `has_passkey == true`.
    let matches = handle
        .lookup_for_uri("https://dashboard.example.com/signin".to_owned())
        .await
        .expect("lookup passkey item by eTLD+1");
    assert_eq!(matches.len(), 1);
    assert!(matches[0].has_passkey);
    assert_eq!(matches[0].username.as_deref(), Some("alice@example.com"));

    // Run two consecutive assertions and verify signature & monotone sign_count persistence.
    let assert1 = handle
        .passkey_get_assertion(FfiPasskeyAssertionRequest {
            origin: "https://dashboard.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            challenge: b"assertion-challenge-one".to_vec(),
            allow_credential_ids: vec![],
            user_verification_required: true,
                user_verified: true,
        })
        .await
        .expect("first assertion succeeds");
    assert_eq!(assert1.credential_id, create_res.credential_id);
    assert_eq!(
        assert1.user_handle.as_deref(),
        Some(b"user-handle-01".as_slice())
    );

    let stored_after_1 = vault
        .list_passkeys_for_rp("example.com")
        .await
        .expect("list passkeys");
    assert_eq!(stored_after_1.len(), 1);
    assert_eq!(stored_after_1[0].sign_count, 1);

    let auth_data_1 =
        AuthenticatorData::from_slice(&assert1.authenticator_data).expect("parse auth_data 1");
    let hash_1 = RustCryptoSha2::sha256(&assert1.client_data_json);
    stored_after_1[0]
        .verify_assertion(&auth_data_1, &hash_1, &assert1.signature)
        .expect("ML-DSA-65 assertion 1 verifies");

    let assert2 = handle
        .passkey_get_assertion(FfiPasskeyAssertionRequest {
            origin: "https://dashboard.example.com".to_owned(),
            rp_id: "example.com".to_owned(),
            challenge: b"assertion-challenge-two".to_vec(),
            allow_credential_ids: vec![create_res.credential_id.clone()],
            user_verification_required: true,
                user_verified: true,
        })
        .await
        .expect("second assertion succeeds");
    assert_eq!(assert2.credential_id, create_res.credential_id);

    let stored_after_2 = vault
        .list_passkeys_for_rp("example.com")
        .await
        .expect("list passkeys after 2");
    assert_eq!(stored_after_2[0].sign_count, 2);

    // Register & clear platform key store callback without panicking, and verify invalid
    // Apple keychain access group validation alongside `current_apple_keychain_sharing` parity.
    register_platform_key_store(Some(Box::new(InMemoryPlatformStoreCallback::default())));
    register_platform_key_store(None);
    assert!(matches!(
        configure_apple_keychain_sharing(
            "$(AppIdentifierPrefix)com.arxiph.shared".to_owned(),
            FfiKeychainSharingRole::Reader
        ),
        Err(FfiError::Platform { .. })
    ));
    let current_sharing: Option<FfiAppleKeychainSharing> = current_apple_keychain_sharing();
    assert_eq!(current_sharing, None);

    // Verify real Arxiph Private Base project client defaults (no placeholder IDs or secrets).
    let client_cfg = default_client_config();
    assert_eq!(client_cfg.app_id, DEFAULT_PRIVATEBASE_APP_ID);
    assert_eq!(client_cfg.app_id, "16b298ce987a15b1100107555f7a8ca2");
    assert_eq!(
        client_cfg.publishable_key,
        DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY
    );
    assert_eq!(
        client_cfg.publishable_key,
        "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"
    );
    assert_eq!(client_cfg.region, DEFAULT_PRIVATEBASE_REGION);
    assert_eq!(client_cfg.environment, DEFAULT_PRIVATEBASE_ENVIRONMENT);

    handle.close().await;
}
