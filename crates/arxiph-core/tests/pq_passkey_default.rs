// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests verifying that post-quantum passkeys (`pq-passkeys`) are enabled by default,
//! pick COSE `-49` (`ML-DSA-65`) whenever the Relying Party offers it (even when classical ES256
//! is listed first), record the negotiated algorithm on every stored passkey, and fall back to
//! classical algorithms only when the RP offers no PQ option.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use arxiph_core::passkey::{
    ArxiphCredentialStore, InMemoryPasskeyStorage, PasskeyAlgorithm, PasskeyAuthenticator,
    PasskeyAuthenticatorConfig, StaticUserValidation,
};
use passkey_crypto::iana;
use passkey_types::ctap2::{get_assertion, make_credential};
use passkey_types::{Bytes, webauthn};
use url::Url;

fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory passkey future unexpectedly returned Poll::Pending"),
    }
}

fn make_request(rp_id: &str, user_id: &[u8], algs: &[iana::Algorithm]) -> make_credential::Request {
    make_credential::Request {
        client_data_hash: Bytes::from(vec![0x5A; 32]),
        rp: make_credential::PublicKeyCredentialRpEntity {
            id: rp_id.to_owned(),
            name: Some("PQ Relying Party".to_owned()),
        },
        user: webauthn::PublicKeyCredentialUserEntity {
            id: Bytes::from(user_id),
            name: "alice@pq.example".to_owned(),
            display_name: "Alice".to_owned(),
        },
        pub_key_cred_params: algs
            .iter()
            .copied()
            .map(webauthn::PublicKeyCredentialParameters::from)
            .collect(),
        exclude_list: None,
        extensions: None,
        options: make_credential::Options {
            rk: true,
            up: true,
            uv: true,
        },
        pin_auth: None,
        pin_protocol: None,
    }
}

#[test]
fn pq_passkeys_enabled_by_default_and_picks_ml_dsa_65_when_rp_lists_es256_first() {
    let default_cfg = PasskeyAuthenticatorConfig::default();
    assert_eq!(
        default_cfg.algorithms.first().copied(),
        Some(iana::Algorithm::ML_DSA_65),
        "default passkey config must prioritize COSE -49 (ML-DSA-65)"
    );

    let mut auth = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(InMemoryPasskeyStorage::new()),
        StaticUserValidation::verified(),
        default_cfg,
    )
    .expect("construct default PasskeyAuthenticator");

    let origin = Url::parse("https://auth.pq-rp.example").expect("valid origin");
    // Relying Party offers ES256 (-7) and EdDSA (-8) BEFORE ML-DSA-65 (-49).
    let req = make_request(
        "pq-rp.example",
        b"user-pq-default",
        &[
            iana::Algorithm::ES256,
            iana::Algorithm::EdDSA,
            iana::Algorithm::ML_DSA_65,
        ],
    );

    let resp = block_on(auth.make_credential(&origin, req, 1_798_588_800_000))
        .expect("make_credential must pick ML-DSA-65");
    let cred_id = resp
        .auth_data
        .attested_credential_data
        .as_ref()
        .expect("attested credential data present")
        .credential_id()
        .to_vec();

    let stored = auth
        .store()
        .backend()
        .get_by_id(&cred_id)
        .expect("stored passkey exists")
        .clone();
    assert_eq!(stored.algorithm, PasskeyAlgorithm::MlDsa65);
    assert_eq!(stored.algorithm.to_cose_alg_id(), -49);
    assert!(stored.algorithm.is_post_quantum());

    // Assertion signed with ML-DSA-65 verifies cleanly.
    let challenge_hash = [0x33u8; 32];
    let assertion = block_on(auth.get_assertion(
        &origin,
        get_assertion::Request {
            rp_id: "pq-rp.example".to_owned(),
            client_data_hash: Bytes::from(challenge_hash.as_slice()),
            allow_list: None,
            extensions: None,
            options: get_assertion::Options { up: true, uv: true },
            pin_auth: None,
            pin_protocol: None,
        },
    ))
    .expect("ML-DSA-65 get_assertion succeeds");

    stored
        .verify_assertion(&assertion.auth_data, &challenge_hash, &assertion.signature)
        .expect("ML-DSA-65 assertion signature must verify");
}

#[test]
fn pq_passkey_supports_ml_dsa_87_and_records_classical_es256_fallback() {
    let mut auth = PasskeyAuthenticator::new(
        ArxiphCredentialStore::new(InMemoryPasskeyStorage::new()),
        StaticUserValidation::verified(),
        PasskeyAuthenticatorConfig::default(),
    )
    .expect("construct default PasskeyAuthenticator");

    // 1. RP offering [ES256, ML-DSA-87] selects ML-DSA-87 (-50).
    let origin_cnsa = Url::parse("https://cnsa.example").unwrap();
    let req_cnsa = make_request(
        "cnsa.example",
        b"user-mldsa87",
        &[iana::Algorithm::ES256, iana::Algorithm::ML_DSA_87],
    );
    let resp_cnsa = block_on(auth.make_credential(&origin_cnsa, req_cnsa, 1_798_588_800_000))
        .expect("make_credential selects ML-DSA-87");
    let cred_cnsa = resp_cnsa
        .auth_data
        .attested_credential_data
        .as_ref()
        .unwrap()
        .credential_id()
        .to_vec();
    let stored_cnsa = auth
        .store()
        .backend()
        .get_by_id(&cred_cnsa)
        .expect("stored ML-DSA-87 passkey");
    assert_eq!(stored_cnsa.algorithm, PasskeyAlgorithm::MlDsa87);
    assert_eq!(stored_cnsa.algorithm.to_cose_alg_id(), -50);
    assert!(stored_cnsa.algorithm.is_post_quantum());

    // 2. Classical-only RP offering [ES256] falls back to ES256 (-7) and records it as classical.
    let origin_legacy = Url::parse("https://legacy.example").unwrap();
    let req_legacy = make_request("legacy.example", b"user-legacy", &[iana::Algorithm::ES256]);
    let resp_legacy = block_on(auth.make_credential(&origin_legacy, req_legacy, 1_798_588_800_001))
        .expect("classical fallback succeeds");
    let cred_legacy = resp_legacy
        .auth_data
        .attested_credential_data
        .as_ref()
        .unwrap()
        .credential_id()
        .to_vec();
    let stored_legacy = auth
        .store()
        .backend()
        .get_by_id(&cred_legacy)
        .expect("stored ES256 passkey");
    assert_eq!(stored_legacy.algorithm, PasskeyAlgorithm::Es256);
    assert_eq!(stored_legacy.algorithm.to_cose_alg_id(), -7);
    assert!(!stored_legacy.algorithm.is_post_quantum());
}
