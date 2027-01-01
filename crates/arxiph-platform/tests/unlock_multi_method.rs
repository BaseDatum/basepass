// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Wave 2 BP-16: multi-method unlock, Recovery Kit, M22 Passkey PRF rules,
//! desktop OS adapters, headless Linux degradation, and process hardening.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arxiph_crypto::{ExposeSecret, REDACTED, secret_string};
use arxiph_platform::hardening::harden_current_process;
use arxiph_platform::keychain::{
    APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX, configure_apple_keychain_group,
};
use arxiph_platform::recovery::RecoveryService;
use arxiph_platform::unlock::{
    KdfTargetProfile, KeystoreBackendStatus, KeystoreSelection, UnlockController, UnlockError,
    desktop_adapters, desktop_adapters_for_selection, keystore_selection_from_env,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use device_keys::passkey_factor::DEFAULT_RECOVERY_TEST_INTERVAL_SECS;
use privatebase::{
    BiometricPromptOptions, InMemoryKeystore, KdfProfile, KeyGateKind, KeychainSharingRole,
    Keystore, LockConfig, Options, PasskeyAuthenticator, PasskeyCapabilities, PasskeyError,
    PasskeyPrfKeyGate, PrfSupport, PrivateBase, QueryRowExt, QuickstartKeystore,
    TestBiometricOutcome, TestBiometricProvider, UnsupportedBiometricProvider,
};
use privatebase_native::provision_prf_credential;
use serde_json::{Value, json};
use tempfile::TempDir;

const MASTER_PW: &str = "faience-eclipse-vault-passphrase-2026!";
const WRONG_PW: &str = "definitely-not-the-master-password";
const RP_ID: &str = "vault.arxiph.com";

async fn open_hermetic_db(
    db_path: &Path,
    keystore: Arc<InMemoryKeystore>,
    key_slot: &str,
) -> PrivateBase {
    let ks: Arc<dyn Keystore> = keystore;
    let options = Options::new()
        .keystore(QuickstartKeystore::Custom(ks))
        .key_slot(key_slot)
        .lan_discovery(false)
        .relay_presence_discovery(false)
        .network_enabled(false);
    PrivateBase::open_with(db_path, options)
        .await
        .expect("open hermetic PrivateBase database")
}

#[derive(Clone, Copy)]
enum PrfBehavior {
    Reproducible,
    NonReproducible,
    AllZero,
    WrongCredentialOnGet,
    Unavailable,
}

struct ScriptedPrfAuthenticator {
    behavior: Mutex<PrfBehavior>,
    next_seq: AtomicU64,
    get_calls: AtomicU64,
    credentials: Mutex<HashMap<Vec<u8>, [u8; 32]>>,
}

impl ScriptedPrfAuthenticator {
    fn new(behavior: PrfBehavior) -> Self {
        Self {
            behavior: Mutex::new(behavior),
            next_seq: AtomicU64::new(1),
            get_calls: AtomicU64::new(0),
            credentials: Mutex::new(HashMap::new()),
        }
    }

    fn set_behavior(&self, behavior: PrfBehavior) {
        *self.behavior.lock().expect("lock behavior") = behavior;
    }

    fn get_call_count(&self) -> u64 {
        self.get_calls.load(Ordering::SeqCst)
    }

    fn derive_bytes(context: &str, seq: u64) -> [u8; 32] {
        blake3::derive_key(context, &seq.to_be_bytes())
    }
}

impl PasskeyAuthenticator for ScriptedPrfAuthenticator {
    fn capabilities(&self) -> PasskeyCapabilities {
        let mode = *self.behavior.lock().expect("lock behavior");
        match mode {
            PrfBehavior::Unavailable => PasskeyCapabilities {
                available: false,
                prf: PrfSupport::NotSupported,
            },
            _ => PasskeyCapabilities {
                available: true,
                prf: PrfSupport::Supported,
            },
        }
    }

    fn create(&self, request_json: &str) -> Result<String, PasskeyError> {
        let mode = *self.behavior.lock().expect("lock behavior");
        if matches!(mode, PrfBehavior::Unavailable) {
            return Err(PasskeyError::Unsupported(
                "authenticator unavailable".to_owned(),
            ));
        }

        let req: Value = serde_json::from_str(request_json)
            .map_err(|_| PasskeyError::Failed("invalid create json".to_owned()))?;
        let chosen_alg = req
            .get("pubKeyCredParams")
            .and_then(Value::as_array)
            .and_then(|params| params.first())
            .and_then(|first| first.get("alg"))
            .and_then(Value::as_i64)
            .unwrap_or(-7);
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let cred_id = Self::derive_bytes("arxiph.test.cred-id", seq).to_vec();
        let cred_key = Self::derive_bytes("arxiph.test.cred-key", seq);
        self.credentials
            .lock()
            .expect("lock creds")
            .insert(cred_id.clone(), cred_key);

        let id_b64 = URL_SAFE_NO_PAD.encode(&cred_id);
        Ok(json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(b"{}"),
                "publicKeyAlgorithm": chosen_alg,
            },
            "clientExtensionResults": {
                "prf": { "enabled": true },
            },
        })
        .to_string())
    }

    fn get(&self, request_json: &str) -> Result<String, PasskeyError> {
        let call_num = self.get_calls.fetch_add(1, Ordering::SeqCst);
        let mode = *self.behavior.lock().expect("lock behavior");
        if matches!(mode, PrfBehavior::Unavailable) {
            return Err(PasskeyError::Unsupported(
                "authenticator unavailable".to_owned(),
            ));
        }

        let req: Value = serde_json::from_str(request_json)
            .map_err(|_| PasskeyError::Failed("invalid get json".to_owned()))?;
        let allow = req
            .get("allowCredentials")
            .and_then(Value::as_array)
            .ok_or_else(|| PasskeyError::Failed("missing allowCredentials".to_owned()))?;

        let credentials = self.credentials.lock().expect("lock creds");
        let mut matched: Option<(Vec<u8>, [u8; 32])> = None;
        for entry in allow {
            let Some(id_str) = entry.get("id").and_then(Value::as_str) else {
                continue;
            };
            let Ok(id_bytes) = URL_SAFE_NO_PAD.decode(id_str) else {
                continue;
            };
            if let Some(&key) = credentials.get(&id_bytes) {
                matched = Some((id_bytes, key));
                break;
            }
        }
        drop(credentials);

        let (cred_id, cred_key) = matched
            .ok_or_else(|| PasskeyError::Failed("credential not found on authenticator".into()))?;

        let eval_first_b64 = req
            .get("extensions")
            .and_then(|e| e.get("prf"))
            .and_then(|p| p.get("eval"))
            .and_then(|ev| ev.get("first"))
            .and_then(Value::as_str)
            .ok_or_else(|| PasskeyError::Failed("missing prf eval.first".to_owned()))?;
        let eval_first = URL_SAFE_NO_PAD
            .decode(eval_first_b64)
            .map_err(|_| PasskeyError::Failed("invalid base64 eval.first".to_owned()))?;

        let prf_out: [u8; 32] = match mode {
            PrfBehavior::Reproducible | PrfBehavior::WrongCredentialOnGet => {
                *blake3::keyed_hash(&cred_key, &eval_first).as_bytes()
            }
            PrfBehavior::NonReproducible => {
                let mut salted = eval_first;
                salted.extend_from_slice(&call_num.to_be_bytes());
                *blake3::keyed_hash(&cred_key, &salted).as_bytes()
            }
            PrfBehavior::AllZero => [0u8; 32],
            PrfBehavior::Unavailable => unreachable!("handled above"),
        };

        let returned_id = if matches!(mode, PrfBehavior::WrongCredentialOnGet) {
            let mut wrong = cred_id;
            wrong[0] ^= 0xFF;
            wrong
        } else {
            cred_id
        };

        let id_b64 = URL_SAFE_NO_PAD.encode(&returned_id);
        Ok(json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(b"{}"),
                "authenticatorData": URL_SAFE_NO_PAD.encode([0u8; 37]),
                "signature": URL_SAFE_NO_PAD.encode([0u8; 64]),
            },
            "clientExtensionResults": {
                "prf": {
                    "results": {
                        "first": URL_SAFE_NO_PAD.encode(prf_out),
                    },
                },
            },
        })
        .to_string())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn master_password_desktop_and_mobile_profiles_lock_unlock_and_wrong_password() {
    let tmp = TempDir::new().expect("tempdir");
    let ks = Arc::new(InMemoryKeystore::new());
    let db = open_hermetic_db(&tmp.path().join("pw.db"), ks, "bp-pw-slot").await;
    let pw = secret_string(MASTER_PW.to_owned());
    let wrong = secret_string(WRONG_PW.to_owned());

    // 1. DesktopStandard (64 MiB, t=3, p=1)
    UnlockController::configure_master_password(&db, &pw, KdfTargetProfile::DesktopStandard)
        .expect("configure desktop master password");
    let status = db.unlock_status().expect("unlock status");
    assert!(status.has_master_password);
    assert_eq!(status.password_kdf, Some(KdfProfile::Standard.cost()));

    db.lock().expect("lock database");
    assert!(db.is_locked());

    let err =
        UnlockController::unlock_with_password(&db, &wrong).expect_err("wrong password must fail");
    assert!(matches!(err, UnlockError::WrongMasterPassword));
    assert_eq!(err.privatebase_code(), Some(7202));
    assert!(db.is_locked());

    UnlockController::unlock_with_password(&db, &pw).expect("unlock with desktop password");
    assert!(!db.is_locked());

    // 2. MobileLowMemory (19 MiB, t=4, p=1)
    UnlockController::configure_master_password(&db, &pw, KdfTargetProfile::MobileLowMemory)
        .expect("configure mobile master password");
    let mobile_status = db.unlock_status().expect("mobile unlock status");
    assert_eq!(
        mobile_status.password_kdf,
        Some(KdfProfile::MobileLowMemory.cost())
    );

    db.lock().expect("lock database again");
    assert!(db.is_locked());
    UnlockController::unlock_with_password(&db, &pw).expect("unlock with mobile password");
    assert!(!db.is_locked());

    db.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn biometric_unlock_roundtrip_and_failure_modes() {
    let tmp = TempDir::new().expect("tempdir");
    let ks = Arc::new(InMemoryKeystore::new());
    let db = open_hermetic_db(&tmp.path().join("bio.db"), ks, "bp-bio-slot").await;
    let pw = secret_string(MASTER_PW.to_owned());
    let prompt = BiometricPromptOptions::default();

    UnlockController::configure_master_password(&db, &pw, KdfTargetProfile::MobileLowMemory)
        .expect("configure master password");

    // Unsupported platform provider (Linux / headless) fails cleanly with BiometricUnavailable.
    let unsupported = UnsupportedBiometricProvider;
    let unsup_err = UnlockController::configure_biometric(&db, &pw, &prompt, &unsupported)
        .expect_err("unsupported biometric provider must fail");
    assert!(matches!(unsup_err, UnlockError::BiometricUnavailable(_)));
    assert_eq!(unsup_err.privatebase_code(), Some(7204));

    // Mocked TestBiometricProvider enrolls and unlocks cleanly.
    let bio = TestBiometricProvider::new();
    UnlockController::configure_biometric(&db, &pw, &prompt, &bio)
        .expect("configure biometric unlock");

    db.lock().expect("lock db");
    assert!(db.is_locked());

    bio.set_next_outcome(TestBiometricOutcome::UserCancelled);
    let cancel_err = UnlockController::unlock_with_biometric(&db, &prompt, &bio)
        .expect_err("cancelled biometric must fail");
    assert!(matches!(cancel_err, UnlockError::BiometricFailed(_)));
    assert_eq!(cancel_err.privatebase_code(), Some(7205));
    assert!(db.is_locked());

    bio.set_next_outcome(TestBiometricOutcome::Unavailable);
    let unavail_err = UnlockController::unlock_with_biometric(&db, &prompt, &bio)
        .expect_err("unavailable biometric must fail");
    assert!(matches!(unavail_err, UnlockError::BiometricUnavailable(_)));
    assert_eq!(unavail_err.privatebase_code(), Some(7204));
    assert!(db.is_locked());

    bio.set_next_outcome(TestBiometricOutcome::Allow);
    UnlockController::unlock_with_biometric(&db, &prompt, &bio).expect("biometric unlock succeeds");
    assert!(!db.is_locked());

    db.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_prf_enroll_unlock_and_m22_double_ceremony_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let ks = Arc::new(InMemoryKeystore::new());
    let db = open_hermetic_db(&tmp.path().join("pk.db"), ks, "bp-pk-slot").await;
    let pw = secret_string(MASTER_PW.to_owned());

    UnlockController::configure_master_password(&db, &pw, KdfTargetProfile::MobileLowMemory)
        .expect("configure master password");

    // 1. Non-reproducible PRF must be rejected with PasskeyPrfMismatch (E2006).
    let flaky_auth = Arc::new(ScriptedPrfAuthenticator::new(PrfBehavior::NonReproducible));
    let flaky_cred = provision_prf_credential(flaky_auth.as_ref(), RP_ID, "Flaky Key")
        .expect("provision flaky cred");
    let flaky_gate = PasskeyPrfKeyGate::new(
        "passkey-flaky",
        "Flaky Security Key",
        RP_ID,
        Arc::clone(&flaky_auth) as Arc<dyn PasskeyAuthenticator>,
    )
    .expect("construct flaky gate")
    .with_credential_id(flaky_cred);

    let flaky_err = UnlockController::enroll_passkey_prf(&db, &flaky_gate, Some(&pw))
        .expect_err("non-reproducible PRF must fail E2006");
    assert!(matches!(flaky_err, UnlockError::PasskeyPrfMismatch));
    assert_eq!(flaky_err.privatebase_code(), Some(2006));

    // 2. All-zero PRF output is rejected by Private Base (>= 9ad18789) with
    //    PasskeyPrfMismatch (E2006) so callers surface a clean passkey failure.
    let zero_auth = Arc::new(ScriptedPrfAuthenticator::new(PrfBehavior::AllZero));
    let zero_cred =
        provision_prf_credential(zero_auth.as_ref(), RP_ID, "Zero Key").expect("provision zero");
    let zero_gate = PasskeyPrfKeyGate::new(
        "passkey-zero",
        "Zero Security Key",
        RP_ID,
        Arc::clone(&zero_auth) as Arc<dyn PasskeyAuthenticator>,
    )
    .expect("construct zero gate")
    .with_credential_id(zero_cred);

    let zero_err = UnlockController::enroll_passkey_prf(&db, &zero_gate, Some(&pw))
        .expect_err("all-zero PRF must fail E2006");
    assert!(
        matches!(zero_err, UnlockError::PasskeyPrfMismatch),
        "expected PasskeyPrfMismatch (E2006), got {zero_err:?}"
    );
    assert_eq!(zero_err.privatebase_code(), Some(2006));

    // 3. Reproducible PRF enrolls cleanly and unlocks the locked vault.
    let good_auth = Arc::new(ScriptedPrfAuthenticator::new(PrfBehavior::Reproducible));
    let good_cred = provision_prf_credential(good_auth.as_ref(), RP_ID, "YubiKey 5")
        .expect("provision good cred");
    let good_gate = PasskeyPrfKeyGate::new(
        "passkey-1",
        "YubiKey 5",
        RP_ID,
        Arc::clone(&good_auth) as Arc<dyn PasskeyAuthenticator>,
    )
    .expect("construct good gate")
    .with_credential_id(good_cred);

    let summary = UnlockController::enroll_passkey_prf(&db, &good_gate, Some(&pw))
        .expect("enroll reproducible passkey PRF gate");
    assert_eq!(summary.gate_id, "passkey-1");
    assert_eq!(summary.kind, KeyGateKind::PasskeyPrf);

    db.lock().expect("lock database");
    assert!(db.is_locked());

    UnlockController::unlock_with_passkey_prf(&db, &good_gate)
        .expect("unlock with enrolled passkey PRF gate");
    assert!(!db.is_locked());

    db.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m22_forbids_passkey_as_sole_factor_on_enroll_and_removal() {
    let tmp = TempDir::new().expect("tempdir");
    let ks = Arc::new(InMemoryKeystore::new());
    let db = open_hermetic_db(&tmp.path().join("m22-sole.db"), ks, "bp-sole-slot").await;
    let pw = secret_string(MASTER_PW.to_owned());

    let auth = Arc::new(ScriptedPrfAuthenticator::new(PrfBehavior::Reproducible));
    let cred_id =
        provision_prf_credential(auth.as_ref(), RP_ID, "Sole Key").expect("provision cred");
    let gate = PasskeyPrfKeyGate::new(
        "passkey-sole",
        "Sole Key",
        RP_ID,
        Arc::clone(&auth) as Arc<dyn PasskeyAuthenticator>,
    )
    .expect("construct gate")
    .with_credential_id(cred_id);

    // 1. Enrolling passkey PRF when NO non-passkey gate exists is refused with E2007.
    let sole_enroll_err = UnlockController::enroll_passkey_prf(&db, &gate, None)
        .expect_err("sole-factor passkey enrollment must fail E2007");
    assert!(matches!(
        sole_enroll_err,
        UnlockError::PasskeySoleFactorForbidden
    ));
    assert_eq!(sole_enroll_err.privatebase_code(), Some(2007));
    assert_eq!(
        auth.get_call_count(),
        0,
        "must refuse before prompting authenticator"
    );

    // 2. Configure master password, then enroll passkey PRF.
    UnlockController::configure_master_password(&db, &pw, KdfTargetProfile::MobileLowMemory)
        .expect("configure master password");
    UnlockController::enroll_passkey_prf(&db, &gate, Some(&pw))
        .expect("enroll passkey alongside master password");

    // 3. Removing "password" while only passkey remains is refused with E2007.
    let remove_pw_err = UnlockController::remove_key_gate(&db, "password", None)
        .expect_err("removing last non-passkey gate must fail E2007");
    assert!(matches!(
        remove_pw_err,
        UnlockError::PasskeySoleFactorForbidden
    ));
    assert_eq!(remove_pw_err.privatebase_code(), Some(2007));

    let gates_after_refusal = db.list_key_gates().expect("list key gates");
    assert!(gates_after_refusal.iter().any(|g| g.gate_id == "password"));

    // 4. Add a biometric gate: now removing "password" leaves biometric + passkey (allowed),
    //    and subsequently trying to remove "biometric" is refused with E2007.
    let bio = TestBiometricProvider::new();
    UnlockController::configure_biometric(&db, &pw, &BiometricPromptOptions::default(), &bio)
        .expect("configure biometric");
    UnlockController::remove_key_gate(&db, "password", None)
        .expect("removing password allowed while biometric non-passkey gate remains");

    let remove_bio_err = UnlockController::remove_key_gate(&db, "biometric", None)
        .expect_err("removing final non-passkey biometric gate must fail E2007");
    assert!(matches!(
        remove_bio_err,
        UnlockError::PasskeySoleFactorForbidden
    ));
    assert_eq!(remove_bio_err.privatebase_code(), Some(2007));

    // 5. Removing the passkey gate itself is always allowed while biometric remains.
    UnlockController::remove_key_gate(&db, "passkey-sole", Some(&gate))
        .expect("removing passkey gate succeeds");

    let final_gates = db.list_key_gates().expect("list final gates");
    assert_eq!(final_gates.len(), 1);
    assert_eq!(final_gates[0].gate_id, "biometric");

    db.close().await;
}

#[test]
fn m22_passkey_90_day_self_test_schedule_and_live_verification() {
    let base_ts = 1_770_000_000u64;
    let status_fresh = UnlockController::passkey_self_test_status(Some(base_ts), base_ts + 3600);
    assert!(!status_fresh.is_due);
    assert_eq!(
        status_fresh.next_due_unix_secs,
        base_ts + DEFAULT_RECOVERY_TEST_INTERVAL_SECS
    );

    let status_due = UnlockController::passkey_self_test_status(
        Some(base_ts),
        base_ts + DEFAULT_RECOVERY_TEST_INTERVAL_SECS,
    );
    assert!(status_due.is_due);

    let auth = Arc::new(ScriptedPrfAuthenticator::new(PrfBehavior::Reproducible));
    let cred_id =
        provision_prf_credential(auth.as_ref(), RP_ID, "Self-Test Key").expect("provision cred");

    // Works even when gate was NOT pre-pinned with `with_credential_id`.
    let gate = PasskeyPrfKeyGate::new(
        "passkey-selftest",
        "Self-Test Key",
        RP_ID,
        Arc::clone(&auth) as Arc<dyn PasskeyAuthenticator>,
    )
    .expect("construct gate");

    UnlockController::run_passkey_self_test(&gate, &cred_id)
        .expect("reproducible authenticator passes live M22 self-test");
    assert_eq!(auth.get_call_count(), 2);

    // Empty credential ID rejected with PasskeyPrfMismatch.
    let empty_err = UnlockController::run_passkey_self_test(&gate, &[])
        .expect_err("empty credential id must fail");
    assert!(matches!(empty_err, UnlockError::PasskeyPrfMismatch));

    // Flaky/divergent PRF rejected with PasskeyPrfMismatch (E2006).
    auth.set_behavior(PrfBehavior::NonReproducible);
    let flaky_err = UnlockController::run_passkey_self_test(&gate, &cred_id)
        .expect_err("divergent PRF must fail self-test");
    assert!(matches!(flaky_err, UnlockError::PasskeyPrfMismatch));
    assert_eq!(flaky_err.privatebase_code(), Some(2006));

    // Credential mismatch fails cleanly.
    auth.set_behavior(PrfBehavior::WrongCredentialOnGet);
    let wrong_cred_err = UnlockController::run_passkey_self_test(&gate, &cred_id)
        .expect_err("mismatched credential must fail self-test");
    assert!(matches!(wrong_cred_err, UnlockError::BiometricFailed(_)));

    // Unavailable authenticator fails with BiometricUnavailable (E7204).
    auth.set_behavior(PrfBehavior::Unavailable);
    let unavail_err = UnlockController::run_passkey_self_test(&gate, &cred_id)
        .expect_err("unavailable authenticator must fail self-test");
    assert!(matches!(unavail_err, UnlockError::BiometricUnavailable(_)));
    assert_eq!(unavail_err.privatebase_code(), Some(7204));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_kit_prepare_confirm_redaction_and_offline_lock_reset() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("recovery.db");
    let ks = Arc::new(InMemoryKeystore::new());
    let slot = "bp-recovery-slot";
    let pw = secret_string(MASTER_PW.to_owned());

    let kit_words = {
        let db = open_hermetic_db(&db_path, Arc::clone(&ks), slot).await;
        db.execute(
            "CREATE TABLE items (id TEXT PRIMARY KEY NOT NULL, title TEXT NOT NULL DEFAULT '')",
            (),
        )
        .expect("create table");
        db.execute(
            "INSERT INTO items (id, title) VALUES (?1, ?2)",
            ("item-1", "Survives Offline Recovery Kit Reset"),
        )
        .expect("insert item");

        let (kit, mut artifact) = RecoveryService::prepare_kit(&db).expect("prepare recovery kit");

        let word_list: Vec<&str> = artifact.words.expose_secret().split_whitespace().collect();
        assert_eq!(
            word_list.len(),
            24,
            "BIP-39 recovery kit must have 24 words"
        );
        assert!(
            artifact
                .qr_text
                .expose_secret()
                .starts_with("privatebase-kit:v1:")
        );
        assert!(
            artifact.pdf_bytes.starts_with(b"%PDF-"),
            "rendered kit PDF must begin with %PDF- header"
        );
        assert!(!artifact.fingerprint.is_empty());

        // Redaction check: Debug must never leak any word or QR string.
        let dbg = format!("{artifact:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains(artifact.words.expose_secret()));
        assert!(!dbg.contains(artifact.qr_text.expose_secret()));

        // Wrong 3-word answers must be rejected.
        let pos = artifact.confirmation_positions;
        let wrong_answers = [(pos[0], "wrong"), (pos[1], "words"), (pos[2], "here")];
        assert!(
            RecoveryService::confirm_kit(&db, &kit, &wrong_answers).is_err(),
            "wrong confirmation words must be rejected"
        );

        // Correct 3-word answers confirm the kit cleanly.
        let good_answers: Vec<(u8, &str)> = pos
            .iter()
            .map(|&p| (p, word_list[usize::from(p - 1)]))
            .collect();
        RecoveryService::confirm_kit(&db, &kit, &good_answers)
            .expect("confirm kit with 3-word challenge");

        let saved_words = artifact.words.clone();
        artifact.zeroize_pdf_bytes();
        assert!(artifact.pdf_bytes.is_empty());

        // Configure master password and seal on close.
        UnlockController::configure_master_password(&db, &pw, KdfTargetProfile::MobileLowMemory)
            .expect("configure password");
        db.set_lock_config(LockConfig::never())
            .expect("set lock config");
        db.close().await;
        saved_words
    };

    // Reopen sealed database and reset forgotten password offline using the Recovery Kit.
    let db = open_hermetic_db(&db_path, ks, slot).await;
    assert!(db.is_locked(), "reopened database must start locked/sealed");

    RecoveryService::reset_lock_with_kit(&db, &kit_words)
        .expect("offline reset_lock_with_kit must unlock vault");
    assert!(!db.is_locked());

    let res = db
        .query("SELECT title FROM items WHERE id = ?1", ("item-1",))
        .expect("query surviving row");
    assert_eq!(res.rows.len(), 1);
    assert_eq!(
        res.rows[0].as_str(0),
        Some("Survives Offline Recovery Kit Reset")
    );

    // Delayed device removal & objection validate hex inputs cleanly without panicking.
    let bad_dev = RecoveryService::remove_device_delayed(&db, "not-valid-hex", None)
        .expect_err("invalid device_id_hex must fail cleanly");
    assert_eq!(bad_dev.privatebase_code(), Some(1000));

    let bad_req = RecoveryService::object_to_device_removal(&db, "short")
        .expect_err("invalid request_id_hex must fail cleanly");
    assert_eq!(bad_req.privatebase_code(), Some(1000));

    db.close().await;
}

#[test]
fn desktop_adapters_process_hardening_and_keychain_smoke() {
    // Explicit in-memory selection MUST NEVER reach a native OS keystore or ApplePlatformKeyStore.
    let mem_bundle = desktop_adapters_for_selection(
        "com.basedatum.arxiph.vault",
        Some(format!("TEAM123456.{APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX}")),
        KeystoreSelection::Memory,
    );
    let debug_text = format!("{mem_bundle:?}");
    assert!(debug_text.contains("DesktopAdapterBundle"));
    assert_eq!(
        mem_bundle.keystore_status,
        KeystoreBackendStatus::HeadlessPasswordOnly
    );
    assert!(mem_bundle.platform_key_store.is_none());

    // When ARXIPH_KEYSTORE=memory is active in the environment, desktop_adapters must obey it.
    if keystore_selection_from_env() == KeystoreSelection::Memory {
        let env_bundle = desktop_adapters(
            "com.basedatum.arxiph.vault",
            Some(format!("TEAM123456.{APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX}")),
        );
        assert_eq!(
            env_bundle.keystore_status,
            KeystoreBackendStatus::HeadlessPasswordOnly
        );
        assert!(env_bundle.platform_key_store.is_none());
    }

    let hardening = harden_current_process();
    let _ = &hardening;
    #[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
    assert!(hardening.core_dumps_disabled);
    #[cfg(windows)]
    assert!(hardening.error_dialogs_suppressed);

    // Keychain validation rejects unexpanded Xcode placeholders on every platform.
    let err = configure_apple_keychain_group(
        "$(AppIdentifierPrefix)com.arxiph.shared",
        KeychainSharingRole::Owner,
    )
    .expect_err("unexpanded Xcode placeholder must fail validation");
    assert_eq!(err.privatebase_code(), Some(1000));
}
