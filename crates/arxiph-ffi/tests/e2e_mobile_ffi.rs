// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Mobile end-to-end integration test suite for `arxiph-ffi` (T35 / Seam W5-S7).
//!
//! Exercises complete Rune-free mobile FFI user journeys over `FfiVaultHandle`, foreign
//! callback interfaces (`FfiBiometricProvider`, `FfiPasskeyAuthenticator`,
//! `FfiPlatformKeyStore`), Apple Keychain Access Group validation, and public-only
//! `FfiClientConfig` defaults without touching host keychains or network interfaces.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    ApiCredentialItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem,
};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{REDACTED, SecretString, secret_bytes};
use arxiph_ffi::{
    APPLE_APP_GROUP_ID, APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY,
    DEFAULT_PRIVATEBASE_REGION, FfiAppleKeychainSharing, FfiBiometricProvider, FfiError,
    FfiKeychainSharingRole, FfiPasskeyAssertionRequest, FfiPasskeyAssertionWithHashRequest,
    FfiPasskeyAuthenticator, FfiPasskeyCreateRequest, FfiPasskeyCreateWithHashRequest,
    FfiPlatformKeyAvailability, FfiPlatformKeyKind, FfiPlatformKeyStore, FfiVaultHandle,
    ForeignPlatformKeyStore, arxiph_ffi_version, configure_apple_keychain_sharing,
    current_apple_keychain_sharing, default_client_config, register_platform_key_store,
    resolve_client_config,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passkey_crypto::hash::Sha256Backend;
use passkey_crypto::rust_crypto::RustCryptoSha2;
use passkey_types::ctap2::AuthenticatorData;
use privatebase::{
    KdfProfile, LockConfig, LockScope, LockedSyncMode, Options, PlatformKeyAvailability,
    PlatformKeyStore, QueryRowExt as _, QuickstartKeystore,
};
use serde_json::{Value, json};
use tempfile::TempDir;

/// Open a hermetic mobile-profile vault backed by `QuickstartKeystore::InMemoryTest` so tests
/// never touch the host OS keychain or network.
async fn open_hermetic_mobile_vault() -> (TempDir, Arc<ArxiphVault>, Arc<FfiVaultHandle>) {
    let dir = tempfile::tempdir().expect("create temp dir");
    let db_path = dir.path().join("mobile-e2e.db");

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
        .expect("open hermetic mobile vault"),
    );
    let handle = FfiVaultHandle::from_vault(Arc::clone(&vault));
    (dir, vault, handle)
}

#[derive(Clone, Copy)]
enum BiometricMode {
    Allow,
    Denied,
    ShortUnseal,
}

struct MockBiometricProvider {
    available: bool,
    mode: BiometricMode,
    blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl MockBiometricProvider {
    fn new(
        available: bool,
        mode: BiometricMode,
        blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    ) -> Self {
        Self {
            available,
            mode,
            blobs,
        }
    }
}

impl FfiBiometricProvider for MockBiometricProvider {
    fn is_available(&self) -> bool {
        self.available
    }

    fn seal_secret(
        &self,
        label: String,
        _prompt: String,
        secret: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        let mut sealed = b"mobile-bio-v1:".to_vec();
        sealed.extend_from_slice(&secret);
        self.blobs
            .lock()
            .expect("biometric store lock")
            .insert(label, sealed.clone());
        Ok(sealed)
    }

    fn unseal_secret(
        &self,
        label: String,
        _prompt: String,
        sealed: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        match self.mode {
            BiometricMode::Denied => {
                return Err(FfiError::InvalidCredentials {
                    detail: "Face ID / BiometricPrompt cancelled by user".to_owned(),
                });
            }
            BiometricMode::ShortUnseal => return Ok(vec![0xAB; 16]),
            BiometricMode::Allow => {}
        }
        let stored = self
            .blobs
            .lock()
            .expect("biometric store lock")
            .get(&label)
            .cloned();
        if stored.as_deref() != Some(sealed.as_slice()) {
            return Err(FfiError::InvalidCredentials {
                detail: "biometric sealed blob mismatch".to_owned(),
            });
        }
        Ok(sealed
            .strip_prefix(b"mobile-bio-v1:")
            .expect("sealed prefix")
            .to_vec())
    }

    fn delete_secret(&self, label: String) -> Result<(), FfiError> {
        self.blobs
            .lock()
            .expect("biometric store lock")
            .remove(&label);
        Ok(())
    }
}

#[derive(Clone)]
enum PrfStep {
    Reproducible,
    Cancelled,
    NoPrfOutput,
    ZeroPrfOutput,
    DifferentKey([u8; 32]),
    DifferentCredential(Vec<u8>),
}

struct MockPrfState {
    supports_prf: bool,
    credential_id: Vec<u8>,
    prf_key: [u8; 32],
    steps: VecDeque<PrfStep>,
    recorded_requests: Vec<Value>,
}

struct MockPasskeyPrfAuthenticator {
    state: Arc<Mutex<MockPrfState>>,
}

impl MockPasskeyPrfAuthenticator {
    fn new(
        supports_prf: bool,
        credential_id: &[u8],
        prf_key: [u8; 32],
        steps: impl IntoIterator<Item = PrfStep>,
    ) -> (Self, Arc<Mutex<MockPrfState>>) {
        let state = Arc::new(Mutex::new(MockPrfState {
            supports_prf,
            credential_id: credential_id.to_vec(),
            prf_key,
            steps: steps.into_iter().collect(),
            recorded_requests: Vec::new(),
        }));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }

    fn derive_prf_output(key: &[u8; 32], salt: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(key.len() + salt.len());
        input.extend_from_slice(key);
        input.extend_from_slice(salt);
        RustCryptoSha2::sha256(&input)
    }
}

impl FfiPasskeyAuthenticator for MockPasskeyPrfAuthenticator {
    fn supports_prf(&self) -> bool {
        self.state.lock().expect("prf state lock").supports_prf
    }

    fn create_credential_json(&self, _request_json: String) -> Result<String, FfiError> {
        Err(FfiError::Platform {
            detail: "create_credential_json is not invoked by PasskeyPrfKeyGate".to_owned(),
        })
    }

    fn get_assertion_json(&self, request_json: String) -> Result<String, FfiError> {
        let parsed: Value = serde_json::from_str(&request_json).expect("valid WebAuthn get JSON");
        let (step, default_cred_id, default_key) = {
            let mut guard = self.state.lock().expect("prf state lock");
            guard.recorded_requests.push(parsed.clone());
            (
                guard.steps.pop_front().unwrap_or(PrfStep::Reproducible),
                guard.credential_id.clone(),
                guard.prf_key,
            )
        };

        let salt_b64 = parsed["extensions"]["prf"]["eval"]["first"]
            .as_str()
            .expect("extensions.prf.eval.first salt present");
        let salt = URL_SAFE_NO_PAD
            .decode(salt_b64)
            .expect("valid base64url PRF salt");

        let (cred_id, prf_bytes) = match step {
            PrfStep::Cancelled => {
                return Err(FfiError::Passkey {
                    detail: "User cancelled platform passkey sheet".to_owned(),
                });
            }
            PrfStep::NoPrfOutput => {
                let id_b64 = URL_SAFE_NO_PAD.encode(&default_cred_id);
                return Ok(json!({
                    "id": id_b64,
                    "rawId": id_b64,
                    "type": "public-key",
                    "response": {},
                    "clientExtensionResults": {
                        "prf": { "enabled": false }
                    }
                })
                .to_string());
            }
            PrfStep::ZeroPrfOutput => (default_cred_id, [0u8; 32]),
            PrfStep::Reproducible => (
                default_cred_id,
                Self::derive_prf_output(&default_key, &salt),
            ),
            PrfStep::DifferentKey(other_key) => {
                (default_cred_id, Self::derive_prf_output(&other_key, &salt))
            }
            PrfStep::DifferentCredential(other_cred) => {
                (other_cred, Self::derive_prf_output(&default_key, &salt))
            }
        };

        let id_b64 = URL_SAFE_NO_PAD.encode(&cred_id);
        let prf_b64 = URL_SAFE_NO_PAD.encode(prf_bytes);
        Ok(json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {},
            "clientExtensionResults": {
                "prf": {
                    "enabled": true,
                    "results": { "first": prf_b64 }
                }
            }
        })
        .to_string())
    }
}

#[derive(Default)]
struct InMemoryPlatformKeyStore {
    available: bool,
    items: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl FfiPlatformKeyStore for InMemoryPlatformKeyStore {
    fn kind(&self) -> FfiPlatformKeyKind {
        FfiPlatformKeyKind::Test
    }

    fn availability(&self) -> FfiPlatformKeyAvailability {
        if self.available {
            FfiPlatformKeyAvailability::Available
        } else {
            FfiPlatformKeyAvailability::Unavailable
        }
    }

    fn store_item(&self, label: String, value: Vec<u8>) -> Result<(), FfiError> {
        self.items
            .lock()
            .expect("platform store lock")
            .insert(label, value);
        Ok(())
    }

    fn load_item(&self, label: String) -> Result<Option<Vec<u8>>, FfiError> {
        Ok(self
            .items
            .lock()
            .expect("platform store lock")
            .get(&label)
            .cloned())
    }

    fn list_labels(&self) -> Result<Vec<String>, FfiError> {
        Ok(self
            .items
            .lock()
            .expect("platform store lock")
            .keys()
            .cloned()
            .collect())
    }

    fn delete_item(&self, label: String) -> Result<(), FfiError> {
        self.items
            .lock()
            .expect("platform store lock")
            .remove(&label);
        Ok(())
    }

    fn os_backup_eligible(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn mobile_master_password_19mib_biometric_and_lock_lifecycle() {
    assert_eq!(arxiph_ffi_version(), env!("CARGO_PKG_VERSION"));

    // Empty database path must fail cleanly before touching OS keystore.
    let empty_path_err = FfiVaultHandle::open_mobile("   ".to_owned(), "Personal".to_owned())
        .await
        .expect_err("blank db_path must be rejected");
    assert!(matches!(empty_path_err, FfiError::Platform { .. }));

    let (_dir, vault, handle) = open_hermetic_mobile_vault().await;
    assert!(!handle.is_locked());

    // Blank password must be rejected before running Argon2id.
    let empty_pw_err = handle
        .configure_master_password_mobile(String::new())
        .expect_err("empty master password must fail");
    assert!(matches!(empty_pw_err, FfiError::InvalidCredentials { .. }));

    // Configure master password via MobileLowMemory Argon2id (19 MiB, t=4, p=1).
    let master_pw = "mobile-faience-vault-pass-2026!";
    handle
        .configure_master_password_mobile(master_pw.to_owned())
        .expect("configure 19 MiB mobile master password");

    let status = vault
        .privatebase()
        .unlock_status()
        .expect("read unlock status");
    assert!(status.has_master_password);
    let cost = status.password_kdf.expect("password KDF recorded");
    assert_eq!(cost, KdfProfile::MobileLowMemory.cost());
    assert_eq!(cost.memory_kib, 19_456);
    assert_eq!(cost.time_cost, 4);
    assert_eq!(cost.parallelism, 1);

    // Biometric enrollment with unavailable hardware must fail cleanly with Platform error.
    let blobs = Arc::new(Mutex::new(HashMap::new()));
    let unavailable_bio =
        MockBiometricProvider::new(false, BiometricMode::Allow, Arc::clone(&blobs));
    let unavail_err = handle
        .configure_biometric_mobile(
            master_pw.to_owned(),
            "Enable Biometrics".to_owned(),
            Box::new(unavailable_bio),
        )
        .expect_err("unavailable biometric hardware must fail");
    assert!(matches!(unavail_err, FfiError::Platform { .. }));

    // Biometric enrollment with available hardware succeeds.
    let avail_bio = MockBiometricProvider::new(true, BiometricMode::Allow, Arc::clone(&blobs));
    handle
        .configure_biometric_mobile(
            master_pw.to_owned(),
            "Enable Face ID / BiometricPrompt".to_owned(),
            Box::new(avail_bio),
        )
        .expect("biometric enroll succeeds");

    // Lock vault and assert every credential / passkey operation fails closed with Locked.
    handle.lock().expect("lock mobile vault");
    assert!(handle.is_locked());

    assert!(matches!(
        handle
            .lookup_for_uri("https://example.com".to_owned())
            .await,
        Err(FfiError::Locked)
    ));
    assert!(matches!(
        handle
            .reveal_credential(
                "01940000-0000-7000-8000-000000000001".to_owned(),
                1_767_052_800
            )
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
    assert!(matches!(
        handle
            .passkey_make_credential(
                FfiPasskeyCreateRequest {
                    origin: "https://example.com".to_owned(),
                    rp_id: "example.com".to_owned(),
                    rp_name: None,
                    user_id: b"u1".to_vec(),
                    user_name: "u1@example.com".to_owned(),
                    user_display_name: "U1".to_owned(),
                    challenge: b"locked-challenge".to_vec(),
                    pub_key_cred_params: vec![-49, -7],
                    user_verification_required: true,
                user_verified: true,
                },
                1_767_052_800_000,
            )
            .await,
        Err(FfiError::Locked)
    ));
    assert!(matches!(
        handle
            .passkey_get_assertion(FfiPasskeyAssertionRequest {
                origin: "https://example.com".to_owned(),
                rp_id: "example.com".to_owned(),
                challenge: b"locked-assertion".to_vec(),
                allow_credential_ids: vec![],
                user_verification_required: true,
                user_verified: true,
            })
            .await,
        Err(FfiError::Locked)
    ));

    // Empty and wrong master passwords keep the vault locked.
    assert!(matches!(
        handle.unlock_with_password(String::new()),
        Err(FfiError::InvalidCredentials { .. })
    ));
    assert!(matches!(
        handle.unlock_with_password("wrong-mobile-password".to_owned()),
        Err(FfiError::InvalidCredentials { .. })
    ));
    assert!(handle.is_locked());

    // Valid master password unlocks the vault.
    handle
        .unlock_with_password(master_pw.to_owned())
        .expect("unlock with master password");
    assert!(!handle.is_locked());

    // Lock again and test denied, corrupted-length, and approved biometric unlocks.
    handle.lock().expect("lock before biometric tests");
    assert!(handle.is_locked());

    let denied_bio = MockBiometricProvider::new(true, BiometricMode::Denied, Arc::clone(&blobs));
    assert!(matches!(
        handle.unlock_with_biometric("Unlock Arxiph".to_owned(), Box::new(denied_bio)),
        Err(FfiError::InvalidCredentials { .. })
    ));
    assert!(handle.is_locked());

    let short_bio =
        MockBiometricProvider::new(true, BiometricMode::ShortUnseal, Arc::clone(&blobs));
    assert!(matches!(
        handle.unlock_with_biometric("Unlock Arxiph".to_owned(), Box::new(short_bio)),
        Err(FfiError::InvalidCredentials { .. })
    ));
    assert!(handle.is_locked());

    let ok_bio = MockBiometricProvider::new(true, BiometricMode::Allow, Arc::clone(&blobs));
    handle
        .unlock_with_biometric("Unlock Arxiph".to_owned(), Box::new(ok_bio))
        .expect("unlock with valid biometric");
    assert!(!handle.is_locked());

    // Clean close drops vault reference, reports locked, and refuses post-close operations.
    assert!(format!("{handle:?}").contains("is_open: true"));
    handle.close().await;
    assert!(handle.is_locked());
    assert!(format!("{handle:?}").contains("is_open: false"));
    assert!(
        handle
            .lookup_for_uri("https://example.com".to_owned())
            .await
            .is_err()
    );
    assert!(handle.vault_arc().is_err());
}

#[tokio::test]
async fn mobile_passkey_prf_enroll_unlock_e2006_and_e2007() {
    let (_dir, _vault, handle) = open_hermetic_mobile_vault().await;
    let cred_id = b"mobile-prf-cred-01";
    let prf_key = [0x42u8; 32];

    // M22 E2007: enrolling a Passkey PRF gate as the sole unlock factor (before any master
    // password exists) MUST be refused.
    let (sole_auth, _) = MockPasskeyPrfAuthenticator::new(true, cred_id, prf_key, []);
    let sole_err = handle
        .enroll_passkey_prf(
            "pk-sole".to_owned(),
            "Sole Passkey".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(sole_auth),
            None,
        )
        .expect_err("sole-factor passkey PRF enrollment must be refused (E2007)");
    assert!(matches!(sole_err, FfiError::Passkey { .. }));

    // Configure mobile 19 MiB master password so a non-passkey gate exists.
    let master_pw = "mobile-prf-backup-pw-2026!";
    handle
        .configure_master_password_mobile(master_pw.to_owned())
        .expect("configure master password");

    // Authenticator without PRF support fails with Platform error.
    let (no_prf_support, _) = MockPasskeyPrfAuthenticator::new(false, cred_id, prf_key, []);
    let no_prf_err = handle
        .enroll_passkey_prf(
            "pk-no-prf".to_owned(),
            "No PRF".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(no_prf_support),
            Some(master_pw.to_owned()),
        )
        .expect_err("authenticator without PRF support must fail");
    assert!(matches!(no_prf_err, FfiError::Platform { .. }));

    // M22 E2006: non-reproducible PRF output across the two enrollment ceremonies MUST fail.
    let (mismatch_auth, _) = MockPasskeyPrfAuthenticator::new(
        true,
        cred_id,
        prf_key,
        [PrfStep::Reproducible, PrfStep::DifferentKey([0x99u8; 32])],
    );
    let mismatch_err = handle
        .enroll_passkey_prf(
            "pk-mismatch".to_owned(),
            "Flaky PRF".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(mismatch_auth),
            Some(master_pw.to_owned()),
        )
        .expect_err("non-reproducible PRF output must fail (E2006)");
    assert!(matches!(mismatch_err, FfiError::Passkey { .. }));

    // All-zero 32-byte PRF output MUST be rejected with E2006 -> FfiError::Passkey and never enrolled.
    let (zero_auth, _) = MockPasskeyPrfAuthenticator::new(
        true,
        cred_id,
        prf_key,
        [PrfStep::ZeroPrfOutput, PrfStep::ZeroPrfOutput],
    );
    let zero_err = handle
        .enroll_passkey_prf(
            "pk-zero".to_owned(),
            "Zero PRF".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(zero_auth),
            Some(master_pw.to_owned()),
        )
        .expect_err("all-zero PRF output must fail with E2006");
    assert!(
        matches!(zero_err, FfiError::Passkey { .. }),
        "expected FfiError::Passkey (E2006) for all-zero PRF output, got: {zero_err:?}"
    );

    // Invalid gate_id format rejected before touching authenticator.
    let (unused_auth, unused_state) = MockPasskeyPrfAuthenticator::new(true, cred_id, prf_key, []);
    let bad_gate_err = handle
        .enroll_passkey_prf(
            "Invalid Gate/ID".to_owned(),
            "Invalid".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(unused_auth),
            Some(master_pw.to_owned()),
        )
        .expect_err("invalid gate_id must fail");
    assert!(matches!(bad_gate_err, FfiError::Internal { .. }));
    assert!(
        unused_state
            .lock()
            .expect("state lock")
            .recorded_requests
            .is_empty()
    );

    // Reproducible PRF authenticator succeeds and runs exactly two UV=required ceremonies.
    let (enroll_auth, enroll_state) = MockPasskeyPrfAuthenticator::new(
        true,
        cred_id,
        prf_key,
        [PrfStep::Reproducible, PrfStep::Reproducible],
    );
    handle
        .enroll_passkey_prf(
            "pk-mobile-primary".to_owned(),
            "iPhone / Android Passkey".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(enroll_auth),
            Some(master_pw.to_owned()),
        )
        .expect("reproducible passkey PRF enrollment succeeds");

    {
        let reqs = &enroll_state.lock().expect("state lock").recorded_requests;
        assert_eq!(reqs.len(), 2, "M22 enrollment must run two PRF ceremonies");
        for req in reqs {
            assert_eq!(req["rpId"], "arxiph.com");
            assert_eq!(req["userVerification"], "required");
        }
    }

    // Lock vault and test negative and positive PRF unlock flows.
    handle.lock().expect("lock vault");
    assert!(handle.is_locked());

    // Wrong RP ID must be rejected without unlocking.
    let (wrong_rp_auth, _) = MockPasskeyPrfAuthenticator::new(true, cred_id, prf_key, []);
    let wrong_rp_err = handle
        .unlock_with_passkey_prf(
            "pk-mobile-primary".to_owned(),
            "iPhone / Android Passkey".to_owned(),
            "phishing.invalid".to_owned(),
            Box::new(wrong_rp_auth),
        )
        .expect_err("mismatched RP ID must not unlock");
    assert!(matches!(
        wrong_rp_err,
        FfiError::Platform { .. } | FfiError::InvalidCredentials { .. }
    ));
    assert!(handle.is_locked());

    // User cancellation keeps vault locked.
    let (cancel_auth, _) =
        MockPasskeyPrfAuthenticator::new(true, cred_id, prf_key, [PrfStep::Cancelled]);
    assert!(
        handle
            .unlock_with_passkey_prf(
                "pk-mobile-primary".to_owned(),
                "iPhone / Android Passkey".to_owned(),
                "arxiph.com".to_owned(),
                Box::new(cancel_auth),
            )
            .is_err()
    );
    assert!(handle.is_locked());

    // Missing PRF output keeps vault locked.
    let (no_out_auth, _) =
        MockPasskeyPrfAuthenticator::new(true, cred_id, prf_key, [PrfStep::NoPrfOutput]);
    assert!(
        handle
            .unlock_with_passkey_prf(
                "pk-mobile-primary".to_owned(),
                "iPhone / Android Passkey".to_owned(),
                "arxiph.com".to_owned(),
                Box::new(no_out_auth),
            )
            .is_err()
    );
    assert!(handle.is_locked());

    // Wrong credential ID keeps vault locked.
    let (wrong_cred_auth, _) = MockPasskeyPrfAuthenticator::new(
        true,
        cred_id,
        prf_key,
        [PrfStep::DifferentCredential(b"other-cred-99".to_vec())],
    );
    assert!(
        handle
            .unlock_with_passkey_prf(
                "pk-mobile-primary".to_owned(),
                "iPhone / Android Passkey".to_owned(),
                "arxiph.com".to_owned(),
                Box::new(wrong_cred_auth),
            )
            .is_err()
    );
    assert!(handle.is_locked());

    // Correct reproducible PRF unlock succeeds and unlocks the vault.
    let (unlock_auth, unlock_state) =
        MockPasskeyPrfAuthenticator::new(true, cred_id, prf_key, [PrfStep::Reproducible]);
    handle
        .unlock_with_passkey_prf(
            "pk-mobile-primary".to_owned(),
            "iPhone / Android Passkey".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(unlock_auth),
        )
        .expect("unlock with enrolled passkey PRF succeeds");
    assert!(!handle.is_locked());
    assert_eq!(
        unlock_state
            .lock()
            .expect("state lock")
            .recorded_requests
            .len(),
        1
    );

    handle.close().await;
    assert!(handle.is_locked());
}

#[tokio::test]
async fn mobile_uri_lookup_reveal_redaction_and_totp_vectors() {
    let (_dir, vault, handle) = open_hermetic_mobile_vault().await;
    let now_ms = 1_767_052_800_000u64;

    // 1. Active login on eTLD+1 domain (`co.uk`) with RFC 6238 SHA-1 TOTP.
    let sha1_totp = TotpSecret::new(
        secret_bytes(b"12345678901234567890".to_vec()),
        TotpAlgorithm::Sha1,
        8,
        30,
        Some("AcmeUK".to_owned()),
        Some("alice@acme.co.uk".to_owned()),
    )
    .expect("valid SHA-1 TOTP");
    let active_id = ItemId::new_v7(now_ms, [0x11; 10]);
    let mut active_item = VaultItem::new(
        ItemMetadata::new(
            active_id,
            vault.vault_id(),
            ItemType::Login,
            "Acme UK Portal",
            now_ms,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice@acme.co.uk".to_owned()),
            password: Some(SecretString::from("acme-uk-secret-99!")),
            uris: vec![LoginUri::new(
                "https://accounts.acme.co.uk/signin",
                Some(MatchMode::Domain),
            )],
            totp: Some(sha1_totp),
            passkeys: Vec::new(),
            password_history: Vec::new(),
        }))),
    )
    .expect("construct active login");
    active_item.sync_metadata_from_payload();
    vault
        .put_item(&active_item, now_ms)
        .await
        .expect("persist active login");

    // 2. Soft-deleted (trashed) login on the same domain — must be excluded from lookup_for_uri.
    let trashed_id = ItemId::new_v7(now_ms + 1, [0x22; 10]);
    let mut trashed_item = VaultItem::new(
        ItemMetadata::new(
            trashed_id,
            vault.vault_id(),
            ItemType::Login,
            "Old Acme UK Login",
            now_ms + 1,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("legacy@acme.co.uk".to_owned()),
            password: Some(SecretString::from("retired-password")),
            uris: vec![LoginUri::new(
                "https://legacy.acme.co.uk/login",
                Some(MatchMode::Domain),
            )],
            totp: None,
            passkeys: Vec::new(),
            password_history: Vec::new(),
        }))),
    )
    .expect("construct trashed login");
    trashed_item.sync_metadata_from_payload();
    vault
        .put_item(&trashed_item, now_ms + 1)
        .await
        .expect("persist trashed login");
    vault
        .trash_item(trashed_id, now_ms + 2)
        .await
        .expect("trash old login");

    // 3. Separate login with RFC 6238 SHA-256 TOTP.
    let sha256_totp = TotpSecret::new(
        secret_bytes(b"12345678901234567890123456789012".to_vec()),
        TotpAlgorithm::Sha256,
        8,
        30,
        Some("Bank".to_owned()),
        Some("carol@bank.example".to_owned()),
    )
    .expect("valid SHA-256 TOTP");
    let bank_id = ItemId::new_v7(now_ms + 3, [0x33; 10]);
    let mut bank_item = VaultItem::new(
        ItemMetadata::new(
            bank_id,
            vault.vault_id(),
            ItemType::Login,
            "Bank Vault",
            now_ms + 3,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("carol@bank.example".to_owned()),
            password: Some(SecretString::from("bank-pw-2026!")),
            uris: vec![LoginUri::new(
                "https://online.bank.example/auth",
                Some(MatchMode::Domain),
            )],
            totp: Some(sha256_totp),
            passkeys: Vec::new(),
            password_history: Vec::new(),
        }))),
    )
    .expect("construct bank login");
    bank_item.sync_metadata_from_payload();
    vault
        .put_item(&bank_item, now_ms + 3)
        .await
        .expect("persist bank login");

    // 4. API credential item to verify ApiCredential reveal + Debug redaction.
    let api_id = ItemId::new_v7(now_ms + 4, [0x44; 10]);
    let mut api_item = VaultItem::new(
        ItemMetadata::new(
            api_id,
            vault.vault_id(),
            ItemType::ApiCredential,
            "Cloud API Token",
            now_ms + 4,
        ),
        ItemPayload::new(ItemContent::ApiCredential(ApiCredentialItem {
            service: Some("Cloud".to_owned()),
            endpoint: Some("https://api.cloud.example".to_owned()),
            key_id: Some("ak_live_mobile_01".to_owned()),
            secret: SecretString::from("secret-api-token-never-log-me"),
            secondary_secret: None,
            scopes: vec!["read".to_owned()],
            expires_at_ms: None,
            uris: vec![LoginUri::new(
                "https://api.cloud.example/v1",
                Some(MatchMode::Domain),
            )],
        })),
    )
    .expect("construct API credential");
    api_item.sync_metadata_from_payload();
    vault
        .put_item(&api_item, now_ms + 4)
        .await
        .expect("persist API credential");

    // eTLD+1 subdomain match returns only the active acme.co.uk item (excludes trashed & other domains).
    let uk_matches = handle
        .lookup_for_uri("https://mobile.acme.co.uk/oauth/authorize".to_owned())
        .await
        .expect("lookup acme.co.uk");
    assert_eq!(uk_matches.len(), 1);
    assert_eq!(uk_matches[0].item_id, active_id.to_string());
    assert_eq!(uk_matches[0].username.as_deref(), Some("alice@acme.co.uk"));
    assert_eq!(uk_matches[0].primary_domain.as_deref(), Some("acme.co.uk"));
    assert!(uk_matches[0].has_totp);
    assert!(!uk_matches[0].has_passkey);

    // Reveal login credential and verify RFC 6238 SHA-1 vector at t=59 ("94287082").
    let revealed_login = handle
        .reveal_credential(active_id.to_string(), 59)
        .await
        .expect("reveal active login");
    assert_eq!(revealed_login.username.as_deref(), Some("alice@acme.co.uk"));
    assert_eq!(
        revealed_login.password.as_deref(),
        Some("acme-uk-secret-99!")
    );
    assert_eq!(revealed_login.totp_code.as_deref(), Some("94287082"));
    assert_eq!(revealed_login.totp_remaining_secs, Some(1));

    let login_dbg = format!("{revealed_login:?}");
    assert!(login_dbg.contains(REDACTED));
    assert!(!login_dbg.contains("acme-uk-secret-99!"));
    assert!(!login_dbg.contains("94287082"));

    // Verify RFC 6238 SHA-256 vector at t=59 ("46119246") and t=1_111_111_109 ("68084774") + Debug redaction.
    let totp_59 = handle
        .generate_totp(bank_id.to_string(), 59)
        .await
        .expect("generate SHA-256 TOTP at t=59");
    assert_eq!(totp_59.code, "46119246");
    assert_eq!(totp_59.remaining_secs, 1);
    assert_eq!(totp_59.period_secs, 30);

    let totp_dbg = format!("{totp_59:?}");
    assert!(totp_dbg.contains(REDACTED));
    assert!(!totp_dbg.contains("46119246"));

    let totp_111 = handle
        .generate_totp(bank_id.to_string(), 1_111_111_109)
        .await
        .expect("generate SHA-256 TOTP at t=1_111_111_109");
    assert_eq!(totp_111.code, "68084774");

    // Reveal API credential and verify redaction.
    let revealed_api = handle
        .reveal_credential(api_id.to_string(), 59)
        .await
        .expect("reveal API credential");
    assert_eq!(revealed_api.username.as_deref(), Some("ak_live_mobile_01"));
    assert_eq!(
        revealed_api.password.as_deref(),
        Some("secret-api-token-never-log-me")
    );
    assert_eq!(revealed_api.totp_code, None);
    let api_dbg = format!("{revealed_api:?}");
    assert!(api_dbg.contains(REDACTED));
    assert!(!api_dbg.contains("secret-api-token-never-log-me"));

    // Invalid item_id returns NotFound cleanly.
    assert!(matches!(
        handle.reveal_credential("not-a-uuid".to_owned(), 59).await,
        Err(FfiError::NotFound { .. })
    ));
    assert!(matches!(
        handle.generate_totp("not-a-uuid".to_owned(), 59).await,
        Err(FfiError::NotFound { .. })
    ));

    handle.close().await;
}

#[tokio::test]
async fn mobile_passkeys_pq_and_classical_with_monotone_sign_count() {
    let (_dir, vault, handle) = open_hermetic_mobile_vault().await;
    let base_ms = 1_767_053_000_000i64;

    // 1. PQ ML-DSA-65 (-49) preferred when RP offers both PQ and classical (or empty list).
    let pq65 = handle
        .passkey_make_credential(
            FfiPasskeyCreateRequest {
                origin: "https://id.pqbank.example".to_owned(),
                rp_id: "pqbank.example".to_owned(),
                rp_name: Some("PQ Bank".to_owned()),
                user_id: b"pq-user-65".to_vec(),
                user_name: "alice@pqbank.example".to_owned(),
                user_display_name: "Alice PQ".to_owned(),
                challenge: b"pq65-registration-challenge-0001".to_vec(),
                pub_key_cred_params: vec![-49, -7],
                user_verification_required: true,
                user_verified: true,
            },
            base_ms,
        )
        .await
        .expect("ML-DSA-65 passkey creation succeeds");
    assert_eq!(pq65.algorithm, -49);
    assert!(!pq65.credential_id.is_empty());
    assert!(!pq65.attestation_object.is_empty());
    let create_client_data =
        std::str::from_utf8(&pq65.client_data_json).expect("valid UTF-8 clientDataJSON");
    assert!(create_client_data.contains(r#""type":"webauthn.create""#));
    assert!(create_client_data.contains(r#""origin":"https://id.pqbank.example""#));

    // 2. PQ ML-DSA-44 (-48) selected when advertised.
    let pq44 = handle
        .passkey_make_credential(
            FfiPasskeyCreateRequest {
                origin: "https://auth.pq44.example".to_owned(),
                rp_id: "pq44.example".to_owned(),
                rp_name: Some("PQ44 RP".to_owned()),
                user_id: b"pq-user-44".to_vec(),
                user_name: "bob@pq44.example".to_owned(),
                user_display_name: "Bob PQ44".to_owned(),
                challenge: b"pq44-registration-challenge-0002".to_vec(),
                pub_key_cred_params: vec![-48, -7],
                user_verification_required: true,
                user_verified: true,
            },
            base_ms + 1_000,
        )
        .await
        .expect("ML-DSA-44 passkey creation succeeds");
    assert_eq!(pq44.algorithm, -48);

    // 3. Classical ES256 (-7) fallback when legacy RP only advertises ES256.
    let es256 = handle
        .passkey_make_credential(
            FfiPasskeyCreateRequest {
                origin: "https://signin.legacy.example".to_owned(),
                rp_id: "legacy.example".to_owned(),
                rp_name: Some("Legacy RP".to_owned()),
                user_id: b"es256-user-01".to_vec(),
                user_name: "carol@legacy.example".to_owned(),
                user_display_name: "Carol Legacy".to_owned(),
                challenge: b"es256-registration-challenge-0003".to_vec(),
                pub_key_cred_params: vec![-7],
                user_verification_required: true,
                user_verified: true,
            },
            base_ms + 2_000,
        )
        .await
        .expect("ES256 fallback passkey creation succeeds");
    assert_eq!(es256.algorithm, -7);

    // 4. Three consecutive assertions on ML-DSA-65 passkey verify signatures and monotone sign_count (1 -> 2 -> 3).
    for expected_count in 1u32..=3u32 {
        let allow_ids = if expected_count == 1 {
            vec![]
        } else {
            vec![pq65.credential_id.clone()]
        };
        let assertion = handle
            .passkey_get_assertion(FfiPasskeyAssertionRequest {
                origin: "https://mobile.pqbank.example".to_owned(),
                rp_id: "pqbank.example".to_owned(),
                challenge: format!("pq65-assert-challenge-{expected_count}").into_bytes(),
                allow_credential_ids: allow_ids,
                user_verification_required: true,
                user_verified: true,
            })
            .await
            .expect("ML-DSA-65 assertion succeeds");

        assert_eq!(assertion.credential_id, pq65.credential_id);
        assert_eq!(
            assertion.user_handle.as_deref(),
            Some(b"pq-user-65".as_slice())
        );

        let stored = vault
            .list_passkeys_for_rp("pqbank.example")
            .await
            .expect("list pqbank passkeys");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].sign_count, expected_count);

        let auth_data = AuthenticatorData::from_slice(&assertion.authenticator_data)
            .expect("parse PQ authenticatorData");
        let client_hash = RustCryptoSha2::sha256(&assertion.client_data_json);
        stored[0]
            .verify_assertion(&auth_data, &client_hash, &assertion.signature)
            .expect("ML-DSA-65 signature verifies");
    }

    // 5. Classical ES256 assertion verifies signature and advances sign_count to 1.
    let es256_assertion = handle
        .passkey_get_assertion(FfiPasskeyAssertionRequest {
            origin: "https://app.legacy.example".to_owned(),
            rp_id: "legacy.example".to_owned(),
            challenge: b"es256-assert-challenge-1".to_vec(),
            allow_credential_ids: vec![es256.credential_id.clone()],
            user_verification_required: true,
                user_verified: true,
        })
        .await
        .expect("ES256 assertion succeeds");
    let stored_legacy = vault
        .list_passkeys_for_rp("legacy.example")
        .await
        .expect("list legacy passkeys");
    assert_eq!(stored_legacy.len(), 1);
    assert_eq!(stored_legacy[0].sign_count, 1);
    let legacy_auth_data = AuthenticatorData::from_slice(&es256_assertion.authenticator_data)
        .expect("parse ES256 authenticatorData");
    let legacy_hash = RustCryptoSha2::sha256(&es256_assertion.client_data_json);
    stored_legacy[0]
        .verify_assertion(&legacy_auth_data, &legacy_hash, &es256_assertion.signature)
        .expect("ES256 signature verifies");

    // 6. Security rejections: public suffix RP ID, mismatched origin/RP ID, empty challenge,
    // oversized user_id, and unknown credential allow-list.
    let psl_err = handle
        .passkey_make_credential(
            FfiPasskeyCreateRequest {
                origin: "https://app.example.co.uk".to_owned(),
                rp_id: "co.uk".to_owned(),
                rp_name: None,
                user_id: b"u1".to_vec(),
                user_name: "u1".to_owned(),
                user_display_name: "U1".to_owned(),
                challenge: b"chal".to_vec(),
                pub_key_cred_params: vec![-49, -7],
                user_verification_required: true,
                user_verified: true,
            },
            base_ms + 3_000,
        )
        .await
        .expect_err("public suffix RP ID must be rejected");
    assert!(matches!(psl_err, FfiError::Passkey { .. }));

    let mismatch_err = handle
        .passkey_make_credential(
            FfiPasskeyCreateRequest {
                origin: "https://evil.example".to_owned(),
                rp_id: "pqbank.example".to_owned(),
                rp_name: None,
                user_id: b"u1".to_vec(),
                user_name: "u1".to_owned(),
                user_display_name: "U1".to_owned(),
                challenge: b"chal".to_vec(),
                pub_key_cred_params: vec![-49],
                user_verification_required: true,
                user_verified: true,
            },
            base_ms + 4_000,
        )
        .await
        .expect_err("mismatched origin/RP ID must be rejected");
    assert!(matches!(mismatch_err, FfiError::Passkey { .. }));

    let empty_chal_err = handle
        .passkey_get_assertion(FfiPasskeyAssertionRequest {
            origin: "https://id.pqbank.example".to_owned(),
            rp_id: "pqbank.example".to_owned(),
            challenge: vec![],
            allow_credential_ids: vec![],
            user_verification_required: true,
                user_verified: true,
        })
        .await
        .expect_err("empty challenge must be rejected");
    assert!(matches!(empty_chal_err, FfiError::Passkey { .. }));

    let oversized_user_err = handle
        .passkey_make_credential(
            FfiPasskeyCreateRequest {
                origin: "https://id.pqbank.example".to_owned(),
                rp_id: "pqbank.example".to_owned(),
                rp_name: None,
                user_id: vec![0x55; 65],
                user_name: "toolong".to_owned(),
                user_display_name: "Too Long".to_owned(),
                challenge: b"valid-chal".to_vec(),
                pub_key_cred_params: vec![-49],
                user_verification_required: true,
                user_verified: true,
            },
            base_ms + 5_000,
        )
        .await
        .expect_err("user_id > 64 bytes must be rejected");
    assert!(matches!(oversized_user_err, FfiError::Passkey { .. }));

    let unknown_cred_err = handle
        .passkey_get_assertion(FfiPasskeyAssertionRequest {
            origin: "https://id.pqbank.example".to_owned(),
            rp_id: "pqbank.example".to_owned(),
            challenge: b"valid-chal".to_vec(),
            allow_credential_ids: vec![b"nonexistent-cred-id".to_vec()],
            user_verification_required: true,
                user_verified: true,
        })
        .await
        .expect_err("unknown allow_credential_id must fail");
    assert!(matches!(
        unknown_cred_err,
        FfiError::Passkey { .. } | FfiError::NotFound { .. }
    ));

    handle.close().await;
}

#[test]
fn mobile_keychain_platform_store_and_client_config_invariants() {
    // 1. Public-only Private Base client configuration invariants (zero embedded secret keys).
    let cfg = default_client_config();
    assert_eq!(cfg.app_id, DEFAULT_PRIVATEBASE_APP_ID);
    assert_eq!(cfg.app_id, "16b298ce987a15b1100107555f7a8ca2");
    assert_eq!(cfg.publishable_key, DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY);
    assert_eq!(
        cfg.publishable_key,
        "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"
    );
    assert!(cfg.publishable_key.starts_with("pb_pub_"));
    assert!(!cfg.publishable_key.contains("pb_sec_"));
    assert_eq!(cfg.region, DEFAULT_PRIVATEBASE_REGION);
    assert_eq!(cfg.environment, DEFAULT_PRIVATEBASE_ENVIRONMENT);
    assert_eq!(cfg.link_host, "link.arxiph.com");
    assert_eq!(cfg.link_base_url, "https://link.arxiph.com/s/");

    let resolved = resolve_client_config();
    assert_eq!(resolved, cfg);

    // 2. Apple App Group & Keychain Access Group constants and validation.
    assert_eq!(APPLE_APP_GROUP_ID, "group.com.arxiph");
    assert_eq!(APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX, "com.arxiph.shared");

    for invalid_group in [
        "",
        "   ",
        "$(AppIdentifierPrefix)com.arxiph.shared",
        "$(TEAM_ID).com.arxiph.shared",
        "nodot",
        ".leading.dot",
        "trailing.dot.",
        "double..dot",
        "TEAM123456.com.basedatum.arxiph shared",
    ] {
        for role in [
            FfiKeychainSharingRole::Owner,
            FfiKeychainSharingRole::Reader,
        ] {
            let err = configure_apple_keychain_sharing(invalid_group.to_owned(), role)
                .expect_err("invalid or unexpanded Apple access group must fail");
            assert!(matches!(err, FfiError::Platform { .. }));
        }
    }

    // 3. Platform-gated Apple Keychain sharing configuration (single process-wide OnceLock test).
    let valid_group = format!("TEAM123456.{APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX}");
    #[cfg(target_vendor = "apple")]
    {
        configure_apple_keychain_sharing(valid_group.clone(), FfiKeychainSharingRole::Owner)
            .expect("valid Apple Keychain sharing config succeeds on Apple targets");
        assert_eq!(
            current_apple_keychain_sharing(),
            Some(FfiAppleKeychainSharing {
                access_group: valid_group.clone(),
                role: FfiKeychainSharingRole::Owner,
            })
        );
        // Idempotent repeat with identical group + role succeeds.
        configure_apple_keychain_sharing(valid_group.clone(), FfiKeychainSharingRole::Owner)
            .expect("identical Apple Keychain sharing reconfiguration is idempotent");
        // Conflicting role reconfiguration must be refused.
        let conflict_err =
            configure_apple_keychain_sharing(valid_group, FfiKeychainSharingRole::Reader)
                .expect_err("conflicting role reconfiguration must fail");
        assert!(matches!(conflict_err, FfiError::Platform { .. }));
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let non_apple_err =
            configure_apple_keychain_sharing(valid_group, FfiKeychainSharingRole::Owner)
                .expect_err("non-Apple targets must reject Apple Keychain sharing");
        assert!(matches!(non_apple_err, FfiError::Platform { .. }));
        let current: Option<FfiAppleKeychainSharing> = current_apple_keychain_sharing();
        assert_eq!(current, None);
    }

    // 4. Platform recovery key store registration and adapter round-trip.
    let backing = Arc::new(Mutex::new(HashMap::new()));
    let adapter = ForeignPlatformKeyStore::new(Box::new(InMemoryPlatformKeyStore {
        available: true,
        items: Arc::clone(&backing),
    }));
    assert_eq!(adapter.availability(), PlatformKeyAvailability::Available);
    assert!(!adapter.os_backup_eligible());
    adapter
        .store_item("recovery.mobile.v1", b"sealed-platform-recovery-key")
        .expect("store platform recovery key");
    assert_eq!(
        adapter
            .load_item("recovery.mobile.v1")
            .expect("load platform recovery key"),
        Some(b"sealed-platform-recovery-key".to_vec())
    );
    assert_eq!(
        adapter.list_labels().expect("list platform labels"),
        vec!["recovery.mobile.v1".to_owned()]
    );
    adapter
        .delete_item("recovery.mobile.v1")
        .expect("delete platform recovery key");
    assert_eq!(
        adapter
            .load_item("recovery.mobile.v1")
            .expect("load after delete"),
        None
    );

    register_platform_key_store(Some(Box::new(InMemoryPlatformKeyStore {
        available: true,
        items: backing,
    })));
    register_platform_key_store(None);
}

#[tokio::test]
async fn e2e_mobile_prehashed_client_data_hash_pq_classical_zero_prf_unlock_and_multicycle_lock() {
    let (_dir, vault, handle) = open_hermetic_mobile_vault().await;
    let master_pw = "w7-mobile-ffi-master-pass-2026!";
    let login_secret = "w7-mobile-login-secret-8841!";
    let now_ms = 1_798_588_900_000_i64;

    handle
        .configure_master_password_mobile(master_pw.to_owned())
        .expect("configure mobile 19 MiB master password");

    // Seed a login item for multi-cycle unlock -> lookup -> reveal -> lock verification.
    let item_id = ItemId::new_v7(now_ms as u64, [0x7Au8; 10]);
    let mut metadata = ItemMetadata::new(
        item_id,
        vault.vault_id(),
        ItemType::Login,
        "Mobile PQ Bank",
        now_ms as u64,
    );
    metadata.subtitle = Some("alice@pqbank.example".to_owned());
    metadata.uris = vec![LoginUri::new(
        "https://app.pqbank.example/login",
        Some(MatchMode::Domain),
    )];
    let login = LoginItem {
        username: Some("alice@pqbank.example".to_owned()),
        password: Some(SecretString::from(login_secret)),
        uris: metadata.uris.clone(),
        totp: None,
        ..LoginItem::default()
    };
    let item = VaultItem::new(
        metadata,
        ItemPayload::new(ItemContent::Login(Box::new(login))),
    )
    .expect("valid login item");
    vault
        .put_item(&item, now_ms as u64)
        .await
        .expect("put login item");

    // 1. Pre-hashed 32-byte clientDataHash creation prefers PQ ML-DSA-65 (-49) even when RP lists
    //    ES256 (-7) first, returns empty client_data_json, and signs directly over the 32 bytes.
    let create_hash_pq = vec![0xA5u8; 32];
    let pq_created = handle
        .passkey_make_credential_with_client_data_hash(
            FfiPasskeyCreateWithHashRequest {
                origin: "https://app.pqbank.example".to_owned(),
                rp_id: "pqbank.example".to_owned(),
                rp_name: Some("PQ Bank".to_owned()),
                user_id: b"pq-hash-user-01".to_vec(),
                user_name: "alice@pqbank.example".to_owned(),
                user_display_name: "Alice".to_owned(),
                client_data_hash: create_hash_pq,
                pub_key_cred_params: vec![-7, -49],
                user_verification_required: true,
                user_verified: true,
            },
            now_ms,
        )
        .await
        .expect("pre-hashed ML-DSA-65 passkey creation succeeds");
    assert_eq!(
        pq_created.algorithm, -49,
        "must prefer PQ ML-DSA-65 (-49) over ES256 (-7)"
    );
    assert!(
        pq_created.client_data_json.is_empty(),
        "pre-hashed creation must not synthesize clientDataJSON"
    );

    for expected_count in 1u32..=2u32 {
        let assert_hash = vec![0x30u8 + expected_count as u8; 32];
        let asserted = handle
            .passkey_get_assertion_with_client_data_hash(FfiPasskeyAssertionWithHashRequest {
                origin: "https://app.pqbank.example".to_owned(),
                rp_id: "pqbank.example".to_owned(),
                client_data_hash: assert_hash.clone(),
                allow_credential_ids: vec![pq_created.credential_id.clone()],
                user_verification_required: true,
                user_verified: true,
            })
            .await
            .expect("pre-hashed ML-DSA-65 assertion succeeds");
        assert!(asserted.client_data_json.is_empty());
        assert_eq!(asserted.credential_id, pq_created.credential_id);

        let stored = vault
            .list_passkeys_for_rp("pqbank.example")
            .await
            .expect("list pqbank passkeys");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].sign_count, expected_count);

        let auth_data = AuthenticatorData::from_slice(&asserted.authenticator_data)
            .expect("parse PQ authenticatorData");
        let exact_hash: [u8; 32] = assert_hash.as_slice().try_into().expect("32 bytes");
        stored[0]
            .verify_assertion(&auth_data, &exact_hash, &asserted.signature)
            .expect("ML-DSA-65 signature must verify over exact 32-byte clientDataHash");

        // Negative check: double-hashed digest MUST NOT verify.
        let double_hashed = RustCryptoSha2::sha256(&exact_hash);
        assert!(
            stored[0]
                .verify_assertion(&auth_data, &double_hashed, &asserted.signature)
                .is_err(),
            "pre-hashed assertion must not double-hash clientDataHash"
        );
    }

    // 2. Classical ES256 (-7) pre-hashed clientDataHash fallback round-trip.
    let es256_created = handle
        .passkey_make_credential_with_client_data_hash(
            FfiPasskeyCreateWithHashRequest {
                origin: "https://legacy.example".to_owned(),
                rp_id: "legacy.example".to_owned(),
                rp_name: Some("Legacy".to_owned()),
                user_id: b"es256-hash-user-01".to_vec(),
                user_name: "bob@legacy.example".to_owned(),
                user_display_name: "Bob".to_owned(),
                client_data_hash: vec![0x5Au8; 32],
                pub_key_cred_params: vec![-7],
                user_verification_required: true,
                user_verified: true,
            },
            now_ms + 1_000,
        )
        .await
        .expect("pre-hashed ES256 creation succeeds");
    assert_eq!(es256_created.algorithm, -7);
    assert!(es256_created.client_data_json.is_empty());

    let es256_hash = [0x6Cu8; 32];
    let es256_asserted = handle
        .passkey_get_assertion_with_client_data_hash(FfiPasskeyAssertionWithHashRequest {
            origin: "https://legacy.example".to_owned(),
            rp_id: "legacy.example".to_owned(),
            client_data_hash: es256_hash.to_vec(),
            allow_credential_ids: vec![es256_created.credential_id.clone()],
            user_verification_required: true,
                user_verified: true,
        })
        .await
        .expect("pre-hashed ES256 assertion succeeds");
    let stored_legacy = vault
        .list_passkeys_for_rp("legacy.example")
        .await
        .expect("list legacy passkeys");
    let legacy_auth_data = AuthenticatorData::from_slice(&es256_asserted.authenticator_data)
        .expect("parse ES256 authenticatorData");
    stored_legacy[0]
        .verify_assertion(&legacy_auth_data, &es256_hash, &es256_asserted.signature)
        .expect("ES256 pre-hashed signature must verify");

    // 3. Invalid clientDataHash lengths (0, 31, 33 bytes) are strictly rejected.
    for bad_len in [0usize, 31usize, 33usize] {
        let create_err = handle
            .passkey_make_credential_with_client_data_hash(
                FfiPasskeyCreateWithHashRequest {
                    origin: "https://app.pqbank.example".to_owned(),
                    rp_id: "pqbank.example".to_owned(),
                    rp_name: None,
                    user_id: b"u-bad".to_vec(),
                    user_name: "bad@pqbank.example".to_owned(),
                    user_display_name: "Bad".to_owned(),
                    client_data_hash: vec![0x11u8; bad_len],
                    pub_key_cred_params: vec![-49],
                    user_verification_required: true,
                user_verified: true,
                },
                now_ms + 2_000,
            )
            .await
            .expect_err("non-32-byte clientDataHash create must fail");
        assert!(matches!(create_err, FfiError::Passkey { .. }));

        let assert_err = handle
            .passkey_get_assertion_with_client_data_hash(FfiPasskeyAssertionWithHashRequest {
                origin: "https://app.pqbank.example".to_owned(),
                rp_id: "pqbank.example".to_owned(),
                client_data_hash: vec![0x22u8; bad_len],
                allow_credential_ids: vec![pq_created.credential_id.clone()],
                user_verification_required: true,
                user_verified: true,
            })
            .await
            .expect_err("non-32-byte clientDataHash assertion must fail");
        assert!(matches!(assert_err, FfiError::Passkey { .. }));
    }

    // 4. Enrolled passkey PRF gate rejects all-zero 32-byte PRF output on UNLOCK (E2006)
    //    and leaves the vault strictly locked.
    let cred_id = [0x44u8; 32];
    let prf_key = [0x77u8; 32];
    let (enroll_auth, _) = MockPasskeyPrfAuthenticator::new(
        true,
        &cred_id,
        prf_key,
        [PrfStep::Reproducible, PrfStep::Reproducible],
    );
    handle
        .enroll_passkey_prf(
            "pk-w7-unlock-check".to_owned(),
            "Mobile Passkey".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(enroll_auth),
            Some(master_pw.to_owned()),
        )
        .expect("enroll valid PRF gate");

    handle.lock().expect("lock vault");
    assert!(handle.is_locked());

    let (zero_unlock_auth, _) =
        MockPasskeyPrfAuthenticator::new(true, &cred_id, prf_key, [PrfStep::ZeroPrfOutput]);
    let zero_unlock_err = handle
        .unlock_with_passkey_prf(
            "pk-w7-unlock-check".to_owned(),
            "Mobile Passkey".to_owned(),
            "arxiph.com".to_owned(),
            Box::new(zero_unlock_auth),
        )
        .expect_err("all-zero PRF output during unlock must fail closed with E2006");
    assert!(
        matches!(zero_unlock_err, FfiError::Passkey { .. }),
        "expected FfiError::Passkey (E2006), got {zero_unlock_err:?}"
    );
    assert!(
        handle.is_locked(),
        "vault must remain locked after zero PRF unlock error"
    );

    // 5. Repeated unlock -> lookup -> reveal -> lock cycles leave zero leaked state when locked.
    for _cycle in 0..3 {
        handle
            .unlock_with_password(master_pw.to_owned())
            .expect("unlock cycle");
        assert!(!handle.is_locked());

        let matches = handle
            .lookup_for_uri("https://app.pqbank.example".to_owned())
            .await
            .expect("lookup unlocked");
        assert_eq!(
            matches.len(),
            2,
            "lookup must return both the seeded Login and standalone Passkey for app.pqbank.example"
        );
        assert!(matches.iter().any(|m| m.item_id == item_id.to_string()));
        assert!(matches.iter().any(|m| m.has_passkey));
        let revealed = handle
            .reveal_credential(item_id.to_string(), (now_ms / 1_000) as u64)
            .await
            .expect("reveal unlocked");
        assert_eq!(revealed.password.as_deref(), Some(login_secret));

        handle.lock().expect("lock cycle");
        assert!(handle.is_locked());
        let locked_lookup = handle
            .lookup_for_uri("https://app.pqbank.example".to_owned())
            .await
            .expect_err("locked lookup must fail closed");
        assert!(matches!(locked_lookup, FfiError::Locked));
    }

    handle.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_small_cache_size_wal_spill_roundtrips_without_corruption() {
    let dir = TempDir::new().expect("create tempdir");
    let db_path = dir.path().join("mobile-wal-spill.db");
    let now_ms = 1_760_100_000_000u64;
    let master_pw = "Mobile-Spill-Test!2026";
    let keystore: Arc<dyn privatebase::Keystore> = Arc::new(privatebase::InMemoryKeystore::new());

    // Open a brand-new Mobile profile vault (which applies PRAGMA cache_size = -64 immediately
    // before DDL), verify the pragma took effect during init, tighten cache_size even further to
    // -16 (16 KiB = 4 pages) to force encrypted SQLite WAL cache-spill mid-transaction, and write
    // enough rows to overflow the page cache several times over.
    {
        let mut lock_config = LockConfig::never();
        lock_config.scope = LockScope::WholeDatabase;
        lock_config.locked_sync_mode = LockedSyncMode::receive_and_park_default();

        let vault = Arc::new(
            ArxiphVault::open(
                &db_path,
                VaultOpenOptions {
                    profile: VaultProfile::Mobile,
                    vault_name: "mobile-wal-spill".to_owned(),
                    lock_config,
                    insecure_allow_unprotected: true,
                    privatebase_options: Options {
                        database_name: "mobile-wal-spill".to_owned(),
                        keystore: QuickstartKeystore::Custom(Arc::clone(&keystore)),
                        lan_discovery: false,
                        network_enabled: false,
                        ..Options::default()
                    },
                    ..VaultOpenOptions::default()
                },
            )
            .await
            .expect("open mobile vault with immediate cache_size = -64 before DDL"),
        );

        let initial_cache_rows = vault
            .privatebase()
            .query("PRAGMA cache_size", ())
            .expect("read PRAGMA cache_size after open");
        assert_eq!(
            initial_cache_rows.rows[0].as_i64(0),
            Some(-64),
            "Mobile profile must apply PRAGMA cache_size = -64 immediately"
        );

        vault
            .privatebase()
            .execute("PRAGMA cache_size = -16", ())
            .expect("tighten cache_size to 16 KiB to force WAL spill");

        let payload_padding = "0123456789abcdef".repeat(192);

        for idx in 0..48u64 {
            let mut rand_tail = [0u8; 10];
            rand_tail[0..8].copy_from_slice(&idx.to_be_bytes());
            let mut payload = ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
                username: Some(format!("user{idx:02}@spill.example")),
                password: Some(SecretString::from(format!("SpillPass#{idx:02}!"))),
                uris: vec![LoginUri {
                    uri: format!("https://site{idx:02}-spill.example/login"),
                    match_mode: Some(MatchMode::default()),
                }],
                totp: None,
                passkeys: Vec::new(),
                password_history: Vec::new(),
            })));
            payload.notes = Some(SecretString::from(format!("{payload_padding}-{idx:02}")));
            let item = VaultItem::new(
                ItemMetadata::new(
                    ItemId::new_v7(now_ms + idx, rand_tail),
                    vault.vault_id(),
                    ItemType::Login,
                    format!("Spill Site {idx:02}"),
                    now_ms + idx,
                ),
                payload,
            )
            .expect("valid spill login item");
            vault
                .put_item(&item, now_ms + idx)
                .await
                .expect("put item across forced WAL cache spill");
        }

        let seed_handle = FfiVaultHandle::from_vault(Arc::clone(&vault));
        seed_handle
            .configure_master_password_mobile(master_pw.to_owned())
            .expect("configure master password after spill writes");
        seed_handle.lock().expect("lock after spill writes");
        seed_handle.close().await;
    }

    // Reopen the spilled vault through FfiVaultHandle and verify every spilled item decrypts cleanly.
    let mut lock_config = LockConfig::never();
    lock_config.scope = LockScope::WholeDatabase;
    lock_config.locked_sync_mode = LockedSyncMode::receive_and_park_default();
    let reopened = Arc::new(
        ArxiphVault::open(
            &db_path,
            VaultOpenOptions {
                profile: VaultProfile::Mobile,
                vault_name: "mobile-wal-spill".to_owned(),
                lock_config,
                insecure_allow_unprotected: true,
                privatebase_options: Options {
                    database_name: "mobile-wal-spill".to_owned(),
                    keystore: QuickstartKeystore::Custom(Arc::clone(&keystore)),
                    lan_discovery: false,
                    network_enabled: false,
                    ..Options::default()
                },
                ..VaultOpenOptions::default()
            },
        )
        .await
        .expect("reopen mobile vault after WAL spill"),
    );
    let handle = FfiVaultHandle::from_vault(reopened);

    assert!(handle.is_locked());
    handle
        .unlock_with_password(master_pw.to_owned())
        .expect("unlock spilled vault");

    let all_matches = handle
        .lookup_for_uri("https://site47-spill.example/login".to_owned())
        .await
        .expect("lookup spilled item");
    assert_eq!(all_matches.len(), 1);
    assert_eq!(all_matches[0].title, "Spill Site 47");

    let revealed = handle
        .reveal_credential(all_matches[0].item_id.clone(), now_ms / 1_000)
        .await
        .expect("reveal spilled credential");
    assert_eq!(revealed.password.as_deref(), Some("SpillPass#47!"));

    let first_matches = handle
        .lookup_for_uri("https://site00-spill.example/login".to_owned())
        .await
        .expect("lookup first spilled item");
    assert_eq!(first_matches.len(), 1);
    assert_eq!(first_matches[0].title, "Spill Site 00");

    handle.close().await;
}
