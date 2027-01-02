// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unit and test-vector coverage for the Arxiph passkey authenticator engine.

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use arxiph_crypto::secret::{ExposeSecret, secret_bytes};
use passkey_authenticator::CredentialStore;
use passkey_crypto::PublicKeyT;
use passkey_crypto::coset::cbor::Value as CborValue;
use passkey_crypto::coset::{CborSerializable, CoseKey, CoseKeyBuilder};
use passkey_crypto::hash::Sha256Backend;
use passkey_crypto::iana::{self, EnumI64};
use passkey_crypto::rust_crypto::{RustCryptoPublicKey, RustCryptoSha2};
use passkey_types::ctap2::extensions::{AuthenticatorPrfInputs, AuthenticatorPrfValues};
use passkey_types::ctap2::{Ctap2Error, Flags, StatusCode, get_assertion, make_credential};
use passkey_types::{Bytes, Passkey, StoredHmacSecret, webauthn};
use url::Url;

use super::{
    ArxiphCredentialStore, BackupFlags, InMemoryPasskeyStorage, PasskeyAlgorithm,
    PasskeyAuthenticator, PasskeyAuthenticatorConfig, PasskeyError, PrfSeeds, StaticUserValidation,
    StoredPasskey, VerifiedAndroidAssetLink, hash_prf_salt, prf_inputs_from_raw_salts,
    validate_rp_id,
};

/// Zero-dependency, runtime-agnostic future driver for synchronous in-memory futures.
/// Works identically on native targets and `wasm32-unknown-unknown`.
fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory passkey future unexpectedly returned Poll::Pending"),
    }
}

fn origin(s: &str) -> Url {
    Url::parse(s).expect("valid test origin URL")
}

fn sample_make_request(
    rp_id: &str,
    user_id: &[u8],
    algs: &[iana::Algorithm],
    extensions: Option<make_credential::ExtensionInputs>,
) -> make_credential::Request {
    make_credential::Request {
        client_data_hash: Bytes::from(vec![0xAB; 32]),
        rp: make_credential::PublicKeyCredentialRpEntity {
            id: rp_id.to_owned(),
            name: Some("Example Corp".to_owned()),
        },
        user: webauthn::PublicKeyCredentialUserEntity {
            id: Bytes::from(user_id),
            name: "alice@example.com".to_owned(),
            display_name: "Alice".to_owned(),
        },
        pub_key_cred_params: algs
            .iter()
            .copied()
            .map(webauthn::PublicKeyCredentialParameters::from)
            .collect(),
        exclude_list: None,
        extensions,
        options: make_credential::Options {
            rk: true,
            up: true,
            uv: true,
        },
        pin_auth: None,
        pin_protocol: None,
    }
}

fn sample_get_request(
    rp_id: &str,
    client_data_hash: [u8; 32],
    allow_list: Option<Vec<webauthn::PublicKeyCredentialDescriptor>>,
    extensions: Option<get_assertion::ExtensionInputs>,
    uv: bool,
) -> get_assertion::Request {
    get_assertion::Request {
        rp_id: rp_id.to_owned(),
        client_data_hash: Bytes::from(client_data_hash.as_slice()),
        allow_list,
        extensions,
        options: get_assertion::Options { up: true, uv },
        pin_auth: None,
        pin_protocol: None,
    }
}

fn make_authenticator() -> PasskeyAuthenticator<InMemoryPasskeyStorage, StaticUserValidation> {
    let store = ArxiphCredentialStore::new(InMemoryPasskeyStorage::new());
    PasskeyAuthenticator::new(
        store,
        StaticUserValidation::verified(),
        PasskeyAuthenticatorConfig::default(),
    )
    .expect("default authenticator config should succeed")
}

// RFC 6979 §A.2.5 P-256 test vector keypair.
const RFC6979_P256_D: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
];
const RFC6979_P256_X: [u8; 32] = [
    0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68,
    0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
];
const RFC6979_P256_Y: [u8; 32] = [
    0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64,
    0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
];

// RFC 8032 §7.1 test vector 2 Ed25519 keypair.
const RFC8032_ED25519_SEED: [u8; 32] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];
const RFC8032_ED25519_PUB: [u8; 32] = [
    0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
    0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
];

fn rfc6979_p256_cose_private() -> CoseKey {
    CoseKeyBuilder::new_ec2_priv_key(
        iana::EllipticCurve::P_256,
        RFC6979_P256_X.to_vec(),
        RFC6979_P256_Y.to_vec(),
        RFC6979_P256_D.to_vec(),
    )
    .algorithm(iana::Algorithm::ES256)
    .build()
}

fn rfc8032_ed25519_cose_private() -> CoseKey {
    CoseKeyBuilder::new_okp_key()
        .algorithm(iana::Algorithm::EdDSA)
        .param(
            iana::OkpKeyParameter::Crv.to_i64(),
            CborValue::from(iana::EllipticCurve::Ed25519.to_i64()),
        )
        .param(
            iana::OkpKeyParameter::X.to_i64(),
            CborValue::from(RFC8032_ED25519_PUB.as_slice()),
        )
        .param(
            iana::OkpKeyParameter::D.to_i64(),
            CborValue::from(RFC8032_ED25519_SEED.as_slice()),
        )
        .build()
}

#[test]
fn es256_registration_assertion_flags_and_sign_count() {
    let mut auth = make_authenticator();
    let orig = origin("https://login.example.com");

    let make_req = sample_make_request(
        "example.com",
        b"user-es256",
        &[iana::Algorithm::ES256],
        None,
    );
    let make_res = block_on(auth.make_credential(&orig, make_req, 1_735_000_000_000))
        .expect("ES256 make_credential should succeed");

    // Verify synced backup flags (BE=1, BS=1), UP=1, UV=1, AT=1, and initial sign_count=0.
    let flags = make_res.auth_data.flags;
    assert!(flags.contains(Flags::BE | Flags::BS | Flags::UP | Flags::UV | Flags::AT));
    assert_eq!(make_res.auth_data.counter, Some(0));
    assert_eq!(
        make_res.auth_data.rp_id_hash(),
        RustCryptoSha2::sha256(b"example.com").as_slice()
    );

    let acd = make_res
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("attested credential data must be present");
    let cred_id = acd.credential_id().to_vec();
    assert_eq!(cred_id.len(), 32);

    // Public key DER conversion works for RP interoperability.
    let spki_der =
        RustCryptoPublicKey::der_from_cose_key(&acd.key).expect("ES256 public key DER export");
    assert!(!spki_der.is_empty());

    let stored = auth
        .store()
        .backend()
        .get_by_id(&cred_id)
        .expect("credential saved in store")
        .clone();
    assert_eq!(stored.algorithm, PasskeyAlgorithm::Es256);
    assert_eq!(stored.sign_count, 0);
    assert_eq!(stored.backup_flags, BackupFlags::SYNCED_DEFAULT);
    assert_eq!(stored.created_at_ms, 1_735_000_000_000);
    assert_eq!(stored.public_key_cose().expect("pub cose"), acd.key);

    // First assertion: sign_count 0 -> 1.
    let hash1 = [0x11; 32];
    let get_res1 = block_on(auth.get_assertion(
        &orig,
        sample_get_request("example.com", hash1, None, None, true),
    ))
    .expect("first ES256 get_assertion should succeed");
    assert!(
        get_res1
            .auth_data
            .flags
            .contains(Flags::BE | Flags::BS | Flags::UP | Flags::UV)
    );
    assert_eq!(get_res1.auth_data.counter, Some(1));
    assert_eq!(
        get_res1.user.as_ref().map(|u| u.id.as_slice()),
        Some(b"user-es256".as_slice())
    );
    stored
        .verify_assertion(&get_res1.auth_data, &hash1, &get_res1.signature)
        .expect("ES256 assertion signature must verify");

    // Tampered client_data_hash must fail verification.
    let mut bad_hash = hash1;
    bad_hash[0] ^= 0xFF;
    assert!(matches!(
        stored.verify_assertion(&get_res1.auth_data, &bad_hash, &get_res1.signature),
        Err(PasskeyError::SignatureVerificationFailed)
    ));

    // Second assertion: sign_count 1 -> 2.
    let hash2 = [0x22; 32];
    let get_res2 = block_on(auth.get_assertion(
        &orig,
        sample_get_request("example.com", hash2, None, None, true),
    ))
    .expect("second ES256 get_assertion should succeed");
    assert_eq!(get_res2.auth_data.counter, Some(2));
    assert_eq!(
        auth.store()
            .backend()
            .get_by_id(&cred_id)
            .expect("cred exists")
            .sign_count,
        2
    );
    stored
        .verify_assertion(&get_res2.auth_data, &hash2, &get_res2.signature)
        .expect("second ES256 signature must verify");
}

#[test]
fn ed25519_registration_and_assertion_for_eddsa_and_ed25519_alg_ids() {
    for alg in [iana::Algorithm::EdDSA, iana::Algorithm::Ed25519] {
        let mut auth = make_authenticator();
        let orig = origin("https://example.org");

        let make_req = sample_make_request("example.org", b"user-ed25519", &[alg], None);
        let make_res = block_on(auth.make_credential(&orig, make_req, 1_735_000_000_100))
            .expect("Ed25519 make_credential should succeed");
        assert!(
            make_res
                .auth_data
                .flags
                .contains(Flags::BE | Flags::BS | Flags::UP | Flags::UV | Flags::AT)
        );
        let acd = make_res
            .auth_data
            .attested_credential_data
            .as_ref()
            .expect("ACD present");
        let cred_id = acd.credential_id().to_vec();
        let spki_der =
            RustCryptoPublicKey::der_from_cose_key(&acd.key).expect("Ed25519 DER export");
        assert!(!spki_der.is_empty());

        let stored = auth
            .store()
            .backend()
            .get_by_id(&cred_id)
            .expect("stored")
            .clone();
        assert_eq!(stored.algorithm, PasskeyAlgorithm::EdDsa);

        let challenge_hash = [0x44; 32];
        let assert_res = block_on(auth.get_assertion(
            &orig,
            sample_get_request("example.org", challenge_hash, None, None, true),
        ))
        .expect("Ed25519 assertion should succeed");

        assert_eq!(assert_res.signature.len(), 64);
        assert_eq!(assert_res.auth_data.counter, Some(1));
        assert!(
            assert_res
                .auth_data
                .flags
                .contains(Flags::BE | Flags::BS | Flags::UP | Flags::UV)
        );
        stored
            .verify_assertion(
                &assert_res.auth_data,
                &challenge_hash,
                &assert_res.signature,
            )
            .expect("Ed25519 assertion signature must verify");
    }
}

#[test]
fn rfc_test_vectors_es256_and_ed25519_assertions_verify() {
    let orig = origin("https://vectors.example.com");

    // RFC 6979 P-256 vector
    let p256_passkey = Passkey {
        key: rfc6979_p256_cose_private(),
        credential_id: Bytes::from(b"rfc6979-p256-cred".as_slice()),
        rp_id: "vectors.example.com".to_owned(),
        user_handle: Some(Bytes::from(b"rfc6979-user".as_slice())),
        username: Some("rfc6979@example.com".to_owned()),
        user_display_name: Some("RFC 6979".to_owned()),
        counter: Some(41),
        extensions: Default::default(),
    };
    let stored_p256 =
        StoredPasskey::from_passkey(p256_passkey, 1_000, None, BackupFlags::SYNCED_DEFAULT)
            .expect("RFC 6979 P-256 StoredPasskey");

    // RFC 8032 Ed25519 vector
    let ed_passkey = Passkey {
        key: rfc8032_ed25519_cose_private(),
        credential_id: Bytes::from(b"rfc8032-ed25519-cred".as_slice()),
        rp_id: "vectors.example.com".to_owned(),
        user_handle: Some(Bytes::from(b"rfc8032-user".as_slice())),
        username: Some("rfc8032@example.com".to_owned()),
        user_display_name: Some("RFC 8032".to_owned()),
        counter: Some(9),
        extensions: Default::default(),
    };
    let stored_ed =
        StoredPasskey::from_passkey(ed_passkey, 2_000, None, BackupFlags::SYNCED_DEFAULT)
            .expect("RFC 8032 Ed25519 StoredPasskey");

    let mut backend = InMemoryPasskeyStorage::new();
    backend.insert(stored_p256.clone()).expect("insert p256");
    backend.insert(stored_ed.clone()).expect("insert ed25519");

    let mut auth = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(backend),
        StaticUserValidation::verified(),
        PasskeyAuthenticatorConfig::default(),
    )
    .expect("authenticator");

    let p256_allow = vec![webauthn::PublicKeyCredentialDescriptor {
        ty: webauthn::PublicKeyCredentialType::PublicKey,
        id: Bytes::from(b"rfc6979-p256-cred".as_slice()),
        transports: None,
    }];
    let hash_a = RustCryptoSha2::sha256(b"rfc6979-challenge");
    let res_p256 = block_on(auth.get_assertion(
        &orig,
        sample_get_request("vectors.example.com", hash_a, Some(p256_allow), None, true),
    ))
    .expect("RFC 6979 assertion");
    assert_eq!(res_p256.auth_data.counter, Some(42));
    stored_p256
        .verify_assertion(&res_p256.auth_data, &hash_a, &res_p256.signature)
        .expect("RFC 6979 P-256 signature verifies");

    let ed_allow = vec![webauthn::PublicKeyCredentialDescriptor {
        ty: webauthn::PublicKeyCredentialType::PublicKey,
        id: Bytes::from(b"rfc8032-ed25519-cred".as_slice()),
        transports: None,
    }];
    let hash_b = RustCryptoSha2::sha256(b"rfc8032-challenge");
    let res_ed = block_on(auth.get_assertion(
        &orig,
        sample_get_request("vectors.example.com", hash_b, Some(ed_allow), None, true),
    ))
    .expect("RFC 8032 assertion");
    assert_eq!(res_ed.auth_data.counter, Some(10));
    assert_eq!(res_ed.signature.len(), 64);
    stored_ed
        .verify_assertion(&res_ed.auth_data, &hash_b, &res_ed.signature)
        .expect("RFC 8032 Ed25519 signature verifies");
}

#[test]
fn sign_count_monotonicity_and_overflow_guards() {
    let mut stored = StoredPasskey::from_passkey(
        Passkey {
            key: rfc8032_ed25519_cose_private(),
            credential_id: Bytes::from(b"counter-cred-1234".as_slice()),
            rp_id: "example.com".to_owned(),
            user_handle: Some(Bytes::from(b"u1".as_slice())),
            username: None,
            user_display_name: None,
            counter: Some(5),
            extensions: Default::default(),
        },
        1_000,
        None,
        BackupFlags::SYNCED_DEFAULT,
    )
    .expect("stored");

    assert_eq!(stored.increment_sign_count().expect("inc"), 6);
    assert_eq!(stored.advance_sign_count(10).expect("advance"), 10);
    assert!(matches!(
        stored.advance_sign_count(10),
        Err(PasskeyError::SignCountRegression {
            current: 10,
            attempted: 10
        })
    ));
    assert!(matches!(
        stored.advance_sign_count(3),
        Err(PasskeyError::SignCountRegression {
            current: 10,
            attempted: 3
        })
    ));

    // Store update_credential rejects sign_count regressions.
    let mut backend = InMemoryPasskeyStorage::new();
    backend.insert(stored.clone()).expect("insert");
    let mut store = ArxiphCredentialStore::new(backend);
    let mut regressed = stored.clone();
    regressed.sign_count = 9;
    let err = block_on(store.update_credential(&regressed))
        .expect_err("store must reject sign_count regression");
    assert_eq!(err, StatusCode::from(Ctap2Error::InvalidParameter));

    // Overflow guard at u32::MAX prevents wrap/panic during get_assertion.
    let mut maxed = stored;
    maxed.sign_count = u32::MAX;
    assert!(matches!(
        maxed.increment_sign_count(),
        Err(PasskeyError::SignCountOverflow)
    ));
    let mut max_backend = InMemoryPasskeyStorage::new();
    max_backend.insert(maxed).expect("insert maxed");
    let mut auth = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(max_backend),
        StaticUserValidation::verified(),
        PasskeyAuthenticatorConfig::default(),
    )
    .expect("authenticator");
    let err = block_on(auth.get_assertion(
        &origin("https://example.com"),
        sample_get_request("example.com", [0x55; 32], None, None, true),
    ))
    .expect_err("u32::MAX sign_count must fail with SignCountOverflow");
    assert!(matches!(err, PasskeyError::SignCountOverflow));
}

#[test]
fn backup_flags_invariant_enforced() {
    assert!(BackupFlags::SYNCED_DEFAULT.validate().is_ok());
    assert!(BackupFlags::DEVICE_BOUND.validate().is_ok());
    assert!(
        BackupFlags {
            eligible: true,
            backed_up: false,
        }
        .validate()
        .is_ok()
    );
    assert!(matches!(
        BackupFlags {
            eligible: false,
            backed_up: true,
        }
        .validate(),
        Err(PasskeyError::InvalidBackupFlags)
    ));
    assert_eq!(
        BackupFlags::SYNCED_DEFAULT.to_ctap2_flags(),
        Flags::BE | Flags::BS
    );
    assert_eq!(
        BackupFlags::from_ctap2_flags(Flags::UP | Flags::UV | Flags::BE | Flags::BS),
        BackupFlags::SYNCED_DEFAULT
    );
}

#[test]
fn prf_hmac_secret_deterministic_per_credential_and_salt() {
    let mut auth = make_authenticator();
    let orig = origin("https://vault.example.com");

    // Verify WebAuthn L3 PRF salt prefix hashing.
    let raw_salt1 = b"arxiph-prf-salt-one";
    let raw_salt2 = b"arxiph-prf-salt-two";
    let expected_salt1 =
        RustCryptoSha2::sha256(&[b"WebAuthn PRF\x00".as_slice(), raw_salt1].concat());
    assert_eq!(hash_prf_salt(raw_salt1), expected_salt1);

    // Registration with PRF + hmac-secret-mc evaluation.
    let prf_mc_input = prf_inputs_from_raw_salts(raw_salt1, Some(raw_salt2));
    let make_req = sample_make_request(
        "example.com",
        b"prf-user-1",
        &[iana::Algorithm::ES256],
        Some(make_credential::ExtensionInputs {
            hmac_secret: Some(true),
            hmac_secret_mc: None,
            prf: Some(prf_mc_input.clone()),
        }),
    );
    let make_res = block_on(auth.make_credential(&orig, make_req, 1_735_000_001_000))
        .expect("PRF registration should succeed");
    let mc_prf = make_res
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|u| u.prf.as_ref())
        .expect("PRF make outputs present");
    assert!(mc_prf.enabled);
    let mc_results = mc_prf
        .results
        .as_ref()
        .expect("hmac-secret-mc results present");

    let cred_id1 = make_res
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("ACD")
        .credential_id()
        .to_vec();
    let stored1 = auth
        .store()
        .backend()
        .get_by_id(&cred_id1)
        .expect("stored1")
        .clone();
    assert!(stored1.has_prf());

    // Assertion with the same salts must reproduce identical deterministic outputs.
    let get_res1 = block_on(auth.get_assertion(
        &orig,
        sample_get_request(
            "example.com",
            [0x31; 32],
            None,
            Some(get_assertion::ExtensionInputs {
                hmac_secret: None,
                prf: Some(prf_mc_input.clone()),
            }),
            true,
        ),
    ))
    .expect("PRF assertion 1");
    let out1 = &get_res1
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|u| u.prf.as_ref())
        .expect("PRF get outputs")
        .results;
    assert_eq!(out1.first, mc_results.first);
    assert_eq!(out1.second, mc_results.second);
    assert_ne!(Some(out1.first), out1.second);

    // Direct StoredPasskey::evaluate_prf matches authenticator output byte-for-byte.
    let hashed1 = hash_prf_salt(raw_salt1);
    let hashed2 = hash_prf_salt(raw_salt2);
    let direct = stored1
        .evaluate_prf(&hashed1, Some(&hashed2), true)
        .expect("direct PRF");
    assert_eq!(direct.first.expose_secret(), &out1.first);
    assert_eq!(
        direct.second.as_ref().map(|s| *s.expose_secret()),
        out1.second
    );

    // Default configuration enforces UV-only PRF (`prf_allow_without_uv == false`), so
    // unverified PRF evaluation fails closed with `PrfUserVerificationRequired`.
    assert!(!PasskeyAuthenticatorConfig::default().prf_allow_without_uv);
    assert!(
        stored1
            .prf_seeds
            .as_ref()
            .expect("prf")
            .cred_without_uv
            .is_none()
    );
    assert!(matches!(
        stored1.evaluate_prf(&hashed1, Some(&hashed2), false),
        Err(PasskeyError::PrfUserVerificationRequired)
    ));

    // `eval_by_credential` selects per-credential salts.
    let custom_salt = hash_prf_salt(b"per-cred-salt");
    let mut eval_by_cred = HashMap::new();
    eval_by_cred.insert(
        Bytes::from(cred_id1.as_slice()),
        AuthenticatorPrfValues {
            first: custom_salt,
            second: None,
        },
    );
    let get_res_by_cred = block_on(auth.get_assertion(
        &orig,
        sample_get_request(
            "example.com",
            [0x32; 32],
            None,
            Some(get_assertion::ExtensionInputs {
                hmac_secret: None,
                prf: Some(AuthenticatorPrfInputs {
                    eval: None,
                    eval_by_credential: Some(eval_by_cred),
                }),
            }),
            true,
        ),
    ))
    .expect("eval_by_credential assertion");
    let out_by_cred = &get_res_by_cred
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|u| u.prf.as_ref())
        .expect("PRF output")
        .results;
    assert_ne!(out_by_cred.first, out1.first);
    assert!(out_by_cred.second.is_none());

    // A second distinct credential must produce different PRF output for the same salt.
    let make_req2 = sample_make_request(
        "example.com",
        b"prf-user-2",
        &[iana::Algorithm::ES256],
        Some(make_credential::ExtensionInputs {
            hmac_secret: Some(true),
            hmac_secret_mc: None,
            prf: Some(prf_mc_input),
        }),
    );
    let make_res2 = block_on(auth.make_credential(&orig, make_req2, 1_735_000_002_000))
        .expect("second PRF credential");
    let mc_results2 = make_res2
        .unsigned_extension_outputs
        .as_ref()
        .and_then(|u| u.prf.as_ref())
        .and_then(|p| p.results.as_ref())
        .expect("second PRF results");
    assert_ne!(mc_results2.first, mc_results.first);
}

#[test]
fn prf_uv_only_blocks_unverified_assertion_while_up_only_uses_without_uv_seed() {
    let orig = origin("https://uv-prf.example.com");
    let salts = prf_inputs_from_raw_salts(b"salt-uv-check", None);

    // 1. UV-only PRF configuration rejects UV=false assertion with UserVerificationBlocked.
    let uv_only_cfg = PasskeyAuthenticatorConfig {
        prf_allow_without_uv: false,
        ..PasskeyAuthenticatorConfig::default()
    };
    let mut uv_auth = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(InMemoryPasskeyStorage::new()),
        StaticUserValidation::verified(),
        uv_only_cfg,
    )
    .expect("uv-only authenticator");
    let req = sample_make_request(
        "uv-prf.example.com",
        b"u-uv-only",
        &[iana::Algorithm::ES256],
        Some(make_credential::ExtensionInputs {
            hmac_secret: Some(true),
            hmac_secret_mc: None,
            prf: Some(salts.clone()),
        }),
    );
    let make_res = block_on(uv_auth.make_credential(&orig, req, 1_000)).expect("make");
    let cred_id = make_res
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("ACD")
        .credential_id()
        .to_vec();
    let stored = uv_auth
        .store()
        .backend()
        .get_by_id(&cred_id)
        .expect("stored")
        .clone();
    assert!(
        stored
            .prf_seeds
            .as_ref()
            .expect("prf")
            .cred_without_uv
            .is_none()
    );
    assert!(matches!(
        stored.evaluate_prf(&hash_prf_salt(b"salt-uv-check"), None, false),
        Err(PasskeyError::PrfUserVerificationRequired)
    ));

    // Re-wrap the same credential under a presence-only validator (UV=0).
    let mut up_backend = InMemoryPasskeyStorage::new();
    up_backend.insert(stored).expect("insert");
    let mut up_only_auth = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(up_backend),
        StaticUserValidation::presence_only(),
        PasskeyAuthenticatorConfig {
            prf_allow_without_uv: false,
            ..PasskeyAuthenticatorConfig::default()
        },
    )
    .expect("up-only auth");
    let err = block_on(up_only_auth.get_assertion(
        &orig,
        sample_get_request(
            "uv-prf.example.com",
            [0x77; 32],
            None,
            Some(get_assertion::ExtensionInputs {
                hmac_secret: None,
                prf: Some(salts),
            }),
            false,
        ),
    ))
    .expect_err("UV-only PRF must block unverified assertion");
    assert!(matches!(
        err,
        PasskeyError::Ctap2(StatusCode::Known(Ctap2Error::UserVerificationBlocked))
    ));
}

#[test]
fn rp_id_validation_enforces_origin_and_psl_rules() {
    assert!(validate_rp_id("example.com", &origin("https://example.com")).is_ok());
    assert!(validate_rp_id("example.com", &origin("https://app.example.com")).is_ok());
    assert!(validate_rp_id("localhost", &origin("http://localhost:8080")).is_ok());

    // Public suffixes and mismatched origins MUST be rejected.
    assert!(matches!(
        validate_rp_id("com", &origin("https://example.com")),
        Err(PasskeyError::InvalidRpId { .. })
    ));
    assert!(matches!(
        validate_rp_id("co.uk", &origin("https://example.co.uk")),
        Err(PasskeyError::InvalidRpId { .. })
    ));
    assert!(matches!(
        validate_rp_id("evil.com", &origin("https://example.com")),
        Err(PasskeyError::InvalidRpId { .. })
    ));
    assert!(matches!(
        validate_rp_id("example.com", &origin("http://example.com")),
        Err(PasskeyError::InvalidRpId { .. })
    ));
    assert!(matches!(
        validate_rp_id("a.example.com", &origin("https://b.example.com")),
        Err(PasskeyError::InvalidRpId { .. })
    ));

    // Unverified native Android origins MUST be rejected by `validate_rp_id`.
    let android_origin = origin("android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert!(matches!(
        validate_rp_id("example.com", &android_origin),
        Err(PasskeyError::InvalidRpId { .. })
    ));

    // Authenticator rejects invalid RP ID before persisting any credential.
    let mut auth = make_authenticator();
    let req = sample_make_request("evil.com", b"u1", &[iana::Algorithm::ES256], None);
    let err = block_on(auth.make_credential(&origin("https://example.com"), req, 1_000))
        .expect_err("mismatched RP ID must fail");
    assert!(matches!(err, PasskeyError::InvalidRpId { .. }));
    assert!(auth.store().backend().is_empty());

    // Unverified android:apk-key-hash origin MUST be rejected by make_credential too.
    let android_req = sample_make_request("example.com", b"u2", &[iana::Algorithm::ES256], None);
    let err = block_on(auth.make_credential(&android_origin, android_req, 1_000))
        .expect_err("unverified Android origin must fail");
    assert!(matches!(err, PasskeyError::InvalidRpId { .. }));
    assert!(auth.store().backend().is_empty());
}

#[test]
fn verified_android_asset_links_enforces_package_cert_relation_and_rp_id() {
    let cert_digest = [0xABu8; 32];
    let matching_fp = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
    let wrong_fp = (0..32).map(|_| "CD").collect::<Vec<_>>().join(":");
    let valid_dal = format!(
        r#"[{{
            "relation": ["delegate_permission/common.get_login_creds"],
            "target": {{
                "namespace": "android_app",
                "package_name": "com.example.mobile",
                "sha256_cert_fingerprints": ["{matching_fp}"]
            }}
        }}]"#
    );

    let verified = VerifiedAndroidAssetLink::verify(
        "Example.COM",
        "com.example.mobile",
        &cert_digest,
        &valid_dal,
    )
    .expect("matching DAL statement must verify");
    assert_eq!(verified.rp_id(), "example.com");
    assert_eq!(verified.package_name(), "com.example.mobile");
    assert!(
        verified
            .origin()
            .as_str()
            .starts_with("android:apk-key-hash:")
    );

    // Wrong package name, wrong cert fingerprint, wrong relation, localhost, and public suffix fail closed.
    assert!(matches!(
        VerifiedAndroidAssetLink::verify("example.com", "com.evil.app", &cert_digest, &valid_dal),
        Err(PasskeyError::AndroidAssetLinkFailed(_))
    ));
    let wrong_cert_dal = valid_dal.replace(&matching_fp, &wrong_fp);
    assert!(matches!(
        VerifiedAndroidAssetLink::verify(
            "example.com",
            "com.example.mobile",
            &cert_digest,
            &wrong_cert_dal
        ),
        Err(PasskeyError::AndroidAssetLinkFailed(_))
    ));
    let wrong_rel_dal = valid_dal.replace("common.get_login_creds", "common.handle_all_urls");
    assert!(matches!(
        VerifiedAndroidAssetLink::verify(
            "example.com",
            "com.example.mobile",
            &cert_digest,
            &wrong_rel_dal
        ),
        Err(PasskeyError::AndroidAssetLinkFailed(_))
    ));
    assert!(matches!(
        VerifiedAndroidAssetLink::verify(
            "localhost",
            "com.example.mobile",
            &cert_digest,
            &valid_dal
        ),
        Err(PasskeyError::AndroidAssetLinkFailed(_))
    ));
    assert!(matches!(
        VerifiedAndroidAssetLink::verify("co.uk", "com.example.mobile", &cert_digest, &valid_dal),
        Err(PasskeyError::AndroidAssetLinkFailed(_))
    ));
    assert!(matches!(
        VerifiedAndroidAssetLink::verify(
            "example.com",
            "com.example.mobile",
            &[0xAB; 16],
            &valid_dal
        ),
        Err(PasskeyError::AndroidAssetLinkFailed(_))
    ));

    // Verified Android link works for matching rp_id and rejects mismatched rp_id.
    let mut auth = make_authenticator();
    let bad_rp_req = sample_make_request("other.com", b"u3", &[iana::Algorithm::ES256], None);
    assert!(matches!(
        block_on(auth.make_credential_for_verified_android_app(&verified, bad_rp_req, 1_000)),
        Err(PasskeyError::InvalidRpId { .. })
    ));

    let ok_req = sample_make_request("example.com", b"u3", &[iana::Algorithm::ES256], None);
    let created = block_on(auth.make_credential_for_verified_android_app(&verified, ok_req, 1_000))
        .expect("DAL-verified make_credential must succeed");
    assert!(created.auth_data.attested_credential_data.is_some());

    let bad_get = sample_get_request("other.com", [0xCD; 32], None, None, true);
    assert!(matches!(
        block_on(auth.get_assertion_for_verified_android_app(&verified, bad_get)),
        Err(PasskeyError::InvalidRpId { .. })
    ));

    let ok_get = sample_get_request("example.com", [0xCD; 32], None, None, true);
    let asserted = block_on(auth.get_assertion_for_verified_android_app(&verified, ok_get))
        .expect("DAL-verified get_assertion must succeed");
    assert!(!asserted.signature.is_empty());
}

#[test]
fn secrets_redacted_in_debug_and_serde_round_trip_preserves_signing_and_prf() {
    let prf_secret = StoredHmacSecret {
        cred_with_uv: vec![0xDE; 32],
        cred_without_uv: Some(vec![0xAD; 32]),
    };
    let passkey = Passkey {
        key: rfc8032_ed25519_cose_private(),
        credential_id: Bytes::from(b"serde-test-cred-01".as_slice()),
        rp_id: "Example.COM".to_owned(),
        user_handle: Some(Bytes::from(b"secret-user-handle".as_slice())),
        username: Some("alice@example.com".to_owned()),
        user_display_name: Some("Alice".to_owned()),
        counter: Some(7),
        extensions: passkey_types::CredentialExtensions {
            hmac_secret: Some(prf_secret),
        },
    };
    let stored = StoredPasskey::from_passkey(
        passkey,
        1_735_000_123_456,
        Some("Example".to_owned()),
        BackupFlags::SYNCED_DEFAULT,
    )
    .expect("from_passkey");

    // Debug output must redact private key and PRF seeds.
    let dbg_str = format!("{stored:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains("222, 222")); // 0xDE decimal
    assert!(!dbg_str.contains("173, 173")); // 0xAD decimal
    assert!(!dbg_str.contains("secret-user-handle"));

    let prf_eval = stored
        .evaluate_prf(&[0x01; 32], Some(&[0x02; 32]), true)
        .expect("eval prf");
    let eval_dbg = format!("{prf_eval:?}");
    assert!(eval_dbg.contains("[REDACTED]"));

    // JSON round-trip (models serialization before `arxiph_crypto::seal_item`).
    let json = serde_json::to_vec(&stored).expect("serialize StoredPasskey");
    let restored: StoredPasskey = serde_json::from_slice(&json).expect("deserialize StoredPasskey");
    assert_eq!(restored.credential_id, stored.credential_id);
    assert_eq!(restored.rp_id, "example.com");
    assert_eq!(restored.algorithm, PasskeyAlgorithm::EdDsa);
    assert_eq!(restored.sign_count, 7);
    assert_eq!(restored.backup_flags, BackupFlags::SYNCED_DEFAULT);
    assert_eq!(restored.created_at_ms, 1_735_000_123_456);
    assert_eq!(
        restored.private_key.expose_secret(),
        stored.private_key.expose_secret()
    );

    // Restored credential produces identical PRF output and converts back to `Passkey`.
    let restored_eval = restored
        .evaluate_prf(&[0x01; 32], Some(&[0x02; 32]), true)
        .expect("restored prf");
    assert_eq!(
        restored_eval.first.expose_secret(),
        prf_eval.first.expose_secret()
    );
    let roundtripped_pk = restored.to_passkey().expect("to_passkey");
    assert_eq!(roundtripped_pk.rp_id, "example.com");
    assert_eq!(roundtripped_pk.counter, Some(7));
    assert_eq!(
        roundtripped_pk.key.to_vec().expect("cose").as_slice(),
        stored.private_key.expose_secret()
    );

    // Invalid PRF seed length is rejected.
    let bad_seeds = PrfSeeds::new(secret_bytes(vec![0x01; 16]), None);
    assert!(matches!(
        bad_seeds,
        Err(PasskeyError::InvalidPrfSeedLength(16))
    ));
}

#[test]
fn discoverable_overwrite_and_exclude_list_behavior() {
    let mut auth = make_authenticator();
    let orig = origin("https://example.com");

    // Create initial credential for user A.
    let req1 = sample_make_request("example.com", b"user-a", &[iana::Algorithm::ES256], None);
    let res1 = block_on(auth.make_credential(&orig, req1, 1_000)).expect("first create");
    let cred_id1 = res1
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("ACD")
        .credential_id()
        .to_vec();
    assert_eq!(auth.store().backend().len(), 1);

    // Re-registering with exclude_list containing cred_id1 fails with CredentialExcluded.
    let mut excluded_req =
        sample_make_request("example.com", b"user-a", &[iana::Algorithm::ES256], None);
    excluded_req.exclude_list = Some(vec![webauthn::PublicKeyCredentialDescriptor {
        ty: webauthn::PublicKeyCredentialType::PublicKey,
        id: Bytes::from(cred_id1.as_slice()),
        transports: None,
    }]);
    let err = block_on(auth.make_credential(&orig, excluded_req, 2_000))
        .expect_err("excluded credential must abort registration");
    assert!(matches!(
        err,
        PasskeyError::Ctap2(StatusCode::Known(Ctap2Error::CredentialExcluded))
    ));
    assert_eq!(auth.store().backend().len(), 1);

    // Without exclude_list, creating a new discoverable passkey for the same (rp_id, user_handle)
    // overwrites the previous one per CTAP2 step 10.1.
    let req2 = sample_make_request("example.com", b"user-a", &[iana::Algorithm::ES256], None);
    let res2 = block_on(auth.make_credential(&orig, req2, 3_000)).expect("overwrite create");
    let cred_id2 = res2
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("ACD")
        .credential_id()
        .to_vec();
    assert_ne!(cred_id1, cred_id2);
    assert_eq!(auth.store().backend().len(), 1);
    assert!(auth.store().backend().get_by_id(&cred_id1).is_none());
    assert!(auth.store().backend().get_by_id(&cred_id2).is_some());
}

#[cfg(not(feature = "pq-passkeys"))]
#[test]
fn pq_algorithms_disabled_by_default_and_fallback_to_es256() {
    let mut auth = make_authenticator();
    let orig = origin("https://example.com");

    // Pure ML-DSA request is rejected when `pq-passkeys` feature is off.
    let pq_only = sample_make_request(
        "example.com",
        b"pq-user",
        &[iana::Algorithm::ML_DSA_65, iana::Algorithm::ML_DSA_44],
        None,
    );
    let err = block_on(auth.make_credential(&orig, pq_only, 1_000))
        .expect_err("ML-DSA must be rejected without pq-passkeys feature");
    assert!(matches!(
        err,
        PasskeyError::Ctap2(StatusCode::Known(Ctap2Error::UnsupportedAlgorithm))
    ));

    // Mixed request cleanly falls back to ES256.
    let mixed = sample_make_request(
        "example.com",
        b"mixed-user",
        &[iana::Algorithm::ML_DSA_65, iana::Algorithm::ES256],
        None,
    );
    let res = block_on(auth.make_credential(&orig, mixed, 2_000)).expect("fallback to ES256");
    let cred_id = res
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("ACD")
        .credential_id()
        .to_vec();
    let stored = auth.store().backend().get_by_id(&cred_id).expect("stored");
    assert_eq!(stored.algorithm, PasskeyAlgorithm::Es256);
}

#[cfg(feature = "pq-passkeys")]
#[test]
fn pq_mldsa_44_and_65_registration_assertion_and_preference() {
    for (alg, expected) in [
        (iana::Algorithm::ML_DSA_44, PasskeyAlgorithm::MlDsa44),
        (iana::Algorithm::ML_DSA_65, PasskeyAlgorithm::MlDsa65),
    ] {
        let mut auth = make_authenticator();
        let orig = origin("https://pq.example.com");

        // Even if ES256 is listed first, `pq-passkeys` upgrades to ML-DSA when offered.
        let req = sample_make_request(
            "example.com",
            b"pq-user",
            &[iana::Algorithm::ES256, alg],
            None,
        );
        let make_res =
            block_on(auth.make_credential(&orig, req, 1_735_000_500_000)).expect("ML-DSA make");
        assert!(
            make_res
                .auth_data
                .flags
                .contains(Flags::BE | Flags::BS | Flags::UP | Flags::UV | Flags::AT)
        );
        let acd = make_res
            .auth_data
            .attested_credential_data
            .as_ref()
            .expect("ACD");
        let cred_id = acd.credential_id().to_vec();
        let stored = auth
            .store()
            .backend()
            .get_by_id(&cred_id)
            .expect("stored ML-DSA")
            .clone();
        assert_eq!(stored.algorithm, expected);
        assert!(stored.algorithm.is_post_quantum());

        let hash = [0x99; 32];
        let assert_res = block_on(auth.get_assertion(
            &orig,
            sample_get_request("example.com", hash, None, None, true),
        ))
        .expect("ML-DSA assertion");
        assert_eq!(assert_res.auth_data.counter, Some(1));
        stored
            .verify_assertion(&assert_res.auth_data, &hash, &assert_res.signature)
            .expect("ML-DSA signature verifies");
    }
}

#[test]
fn stored_passkey_rejects_public_suffix_rp_id_and_skips_poisoned_rows_without_rp_dos() {
    let mut auth = make_authenticator();
    let orig = origin("https://example.com");
    let make_res = block_on(auth.make_credential(
        &orig,
        sample_make_request(
            "example.com",
            b"legit-user",
            &[iana::Algorithm::ES256],
            None,
        ),
        1_735_000_100_000,
    ))
    .expect("create legit passkey");
    let legit_id = make_res
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("ACD")
        .credential_id()
        .to_vec();
    let legit = auth
        .store()
        .backend()
        .get_by_id(&legit_id)
        .expect("stored legit")
        .clone();

    // Public-suffix and malformed rp_id values MUST fail StoredPasskey::validate().
    for bad_rp in [
        "com",
        "co.uk",
        ".example.com",
        "example.com.",
        "127.0.0.1",
        "",
    ] {
        let mut bad = legit.clone();
        bad.rp_id = bad_rp.to_owned();
        assert!(
            matches!(bad.validate(), Err(PasskeyError::InvalidRpId { .. })),
            "expected InvalidRpId for '{bad_rp}'"
        );
    }

    // Poisoned credential (created_at_ms = i64::MAX, sign_count = u32::MAX) + corrupt row
    // alongside legitimate credential MUST NOT cause RP-wide login DoS.
    let mut poisoned = legit.clone();
    poisoned.credential_id = vec![0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4];
    poisoned.user_handle = Some(b"attacker-user".to_vec());
    poisoned.created_at_ms = i64::MAX;
    poisoned.sign_count = u32::MAX;

    let mut backend = InMemoryPasskeyStorage::new();
    backend.insert(legit.clone()).expect("insert legit");
    backend.insert(poisoned).expect("insert poisoned");

    let mut auth2 = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(backend),
        StaticUserValidation::verified(),
        PasskeyAuthenticatorConfig::default(),
    )
    .expect("authenticator");
    let hash = [0x44; 32];
    let res = block_on(auth2.get_assertion(
        &orig,
        sample_get_request("example.com", hash, None, None, true),
    ))
    .expect("legitimate credential must remain usable despite poisoned u32::MAX sibling");
    assert_eq!(
        res.credential.as_ref().map(|c| c.id.as_slice()),
        Some(legit_id.as_slice())
    );
    legit
        .verify_assertion(&res.auth_data, &hash, &res.signature)
        .expect("assertion verified under legitimate credential");
}
