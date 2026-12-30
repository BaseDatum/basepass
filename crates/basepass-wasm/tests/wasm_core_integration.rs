// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests exercising 100% of `basepass-wasm` browser extension and web viewer logic
//! natively (and compatible with `wasm32` unit semantics).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use basepass_core::ItemType;
use basepass_core::ids::{ItemId, VaultId};
use basepass_core::item::{
    CardItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, VaultItem,
};
use basepass_core::passkey::PasskeyAlgorithm;
use basepass_crypto::recipient::{RecipientSecretKey, RecipientWrappedKey, unwrap_from_recipient};
use basepass_crypto::sealed_envelope::wrapping_key_from_seed_deterministic;
use basepass_crypto::secret::{ExposeSecret, SecretString};
use basepass_crypto::signature::{
    TaggedVerifyingKey, sign_composite, sign_tagged, signing_key_from_seeds_deterministic,
};
use basepass_crypto::{ItemKey, keyed_domain_digest};
use basepass_ipc::{
    DEFAULT_PAIRING_TTL_SECS, InMemoryPairedClientStore, IpcRequest, IpcResponse, PROTOCOL_VERSION,
    ServerHandshake, ServerPairing, WireFrame, XWingKeypair,
};
use basepass_watchtower::{WatchtowerIssueKind, WatchtowerReport};
use link_core::{
    CollectFieldKind, CollectFieldV1, CollectIntake, CollectManifestV1, LINK_FLAG_COLLECT,
    LINK_FLAG_PASSWORD, LINK_ROWS_FORMAT, LINK_ROWS_MIME, LinkCell, LinkContentKind,
    LinkFragmentV1, LinkHint, LinkKeys, LinkManifestV1, LinkRowsDocument, LinkRowsTable,
    LinkSecret, RelayHint, StoreHint, build_link_entry, content_fingerprint, encode_link_url,
    encode_rows_document, generate_link_signing_seed, link_key_fingerprint,
    link_signing_key_from_seed, open_collect_submission, seal_collect_manifest, seal_link_chunk,
    seal_link_manifest, stretch_link_password,
};
use serde_json::{Value, json};
use uuid::Uuid;

use basepass_wasm::{
    MAX_SUBMISSION_BYTES, WasmGetAssertionRequest, WasmGetAssertionResponse, WasmIpcClient,
    WasmMakeCredentialRequest, WasmMakeCredentialResponse, audit_items_offline_json,
    basepass_wasm_version, decode_wire_frame, digest_for_context, encode_wire_frame,
    estimate_strength_json, generate_secret_json, inspect_request_manifest_json,
    inspect_request_manifest_with_password_json, is_valid_rp_id, match_uri, open_item_payload,
    open_send_bundle_at_json, open_send_bundle_json, parse_link_fragment_json,
    passkey_get_assertion_json, passkey_make_credential_json, registrable_domain,
    seal_item_payload, seal_request_submission_from_sealed_json, seal_request_submission_json,
    supported_item_kind_count, totp_code_from_uri, verify_hybrid_signature,
    verify_hybrid_signature_with_context, wrap_for_recipient_xwing,
};

#[test]
fn diagnostics_preserve_wave_1_exports() {
    assert_eq!(basepass_wasm_version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(supported_item_kind_count(), 7);

    let d1 = digest_for_context("BasePass 2026 wasm test v1", b"payload");
    let d2 = digest_for_context("BasePass 2026 wasm test v2", b"payload");
    assert_eq!(d1.len(), 32);
    assert_eq!(
        d1.as_slice(),
        keyed_domain_digest("BasePass 2026 wasm test v1", b"payload").as_slice()
    );
    assert_ne!(d1, d2);
}

#[test]
fn uri_matching_psl_and_rp_id_validation() {
    assert!(
        match_uri(
            "https://login.bbc.co.uk/auth",
            "https://news.bbc.co.uk/",
            "domain"
        )
        .expect("domain match")
    );
    assert!(
        !match_uri(
            "https://alice.github.io/",
            "https://bob.github.io/",
            "domain"
        )
        .expect("private PSL boundary")
    );
    assert!(
        match_uri("https://example.com:443/a", "https://example.com/b", "host")
            .expect("host default port")
    );
    assert!(
        !match_uri(
            "https://example.com:8443/a",
            "https://example.com/b",
            "host"
        )
        .expect("host port mismatch")
    );
    assert!(
        match_uri(
            "https://example.com/admin",
            "https://example.com/admin/users",
            "starts_with",
        )
        .expect("starts_with")
    );
    assert!(match_uri("https://example.com/x", "https://example.com/x", "exact").expect("exact"));
    assert!(
        match_uri(
            r"^https://[a-z]+\.example\.com/login$",
            "https://app.example.com/login",
            "regular_expression",
        )
        .expect("regex")
    );
    assert!(!match_uri("https://example.com", "https://example.com", "never").expect("never"));
    assert!(match_uri("https://example.com", "https://example.com", "bogus").is_err());
    assert!(match_uri("[unclosed", "https://example.com", "regex").is_err());

    assert_eq!(
        registrable_domain("login.bbc.co.uk").as_deref(),
        Some("bbc.co.uk")
    );
    assert_eq!(
        registrable_domain("sub.münchen.de").as_deref(),
        Some("xn--mnchen-3ya.de")
    );
    assert_eq!(registrable_domain("co.uk"), None);
    assert_eq!(registrable_domain("127.0.0.1"), None);

    assert!(is_valid_rp_id(
        "example.com",
        "https://login.example.com/signin"
    ));
    assert!(is_valid_rp_id("localhost", "http://localhost:3000/login"));
    assert!(!is_valid_rp_id("example.com", "http://example.com/login"));
    assert!(!is_valid_rp_id("co.uk", "https://bbc.co.uk/"));
    assert!(!is_valid_rp_id("example.com", "https://evil-example.com/"));
    assert!(!is_valid_rp_id("example.com", "not-a-valid-url"));
}

#[test]
fn totp_generator_strength_and_offline_watchtower() {
    // RFC 6238 SHA-1 test secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ.
    let uri = "otpauth://totp/BasePass:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1&issuer=BasePass";
    let totp_json = totp_code_from_uri(uri, 59).expect("RFC 6238 SHA1 vector");
    let totp_val: Value = serde_json::from_str(&totp_json).expect("valid JSON");
    assert_eq!(totp_val["code"], "94287082");
    assert_eq!(totp_val["remaining_secs"], 1);
    assert_eq!(totp_val["period"], 30);

    // Invalid URI must fail without echoing secret.
    let bad_err = totp_code_from_uri("otpauth://totp/Test?secret=!!!BADSECRET!!!", 59)
        .expect_err("invalid base32 rejected");
    assert!(!bad_err.contains("BADSECRET"));

    // Generator: password (concise defaults), passphrase, PIN.
    let pw_json = generate_secret_json(r#"{"kind":"password","length":24}"#).expect("password");
    let pw_val: Value = serde_json::from_str(&pw_json).expect("pw JSON");
    assert_eq!(pw_val["value"].as_str().expect("str").len(), 24);
    assert!(pw_val["entropy_bits"].as_f64().expect("bits") > 120.0);

    let phrase_json = generate_secret_json(
        r#"{"kind":"passphrase","word_count":5,"separator":".","casing":"title_case","include_number":true}"#,
    )
    .expect("passphrase");
    let phrase_val: Value = serde_json::from_str(&phrase_json).expect("phrase JSON");
    assert_eq!(
        phrase_val["value"]
            .as_str()
            .expect("str")
            .split('.')
            .count(),
        5
    );

    let pin_json = generate_secret_json(r#"{"kind":"pin","length":8}"#).expect("pin");
    let pin_val: Value = serde_json::from_str(&pin_json).expect("pin JSON");
    let pin_str = pin_val["value"].as_str().expect("str");
    assert_eq!(pin_str.len(), 8);
    assert!(pin_str.bytes().all(|b| b.is_ascii_digit()));

    // Strength estimator: contextual penalty & zero secret leakage.
    let strong_candidate = "zx9Q!mKp7#vL2$wR4&nB8";
    let strong_json =
        estimate_strength_json(strong_candidate, r#"["example.com"]"#).expect("strength");
    assert!(!strong_json.contains(strong_candidate));
    let strong_val: Value = serde_json::from_str(&strong_json).expect("strength JSON");
    assert_eq!(strong_val["score"], "very_strong");

    let weak_json = estimate_strength_json("password", "").expect("weak strength");
    let weak_val: Value = serde_json::from_str(&weak_json).expect("weak JSON");
    assert_eq!(weak_val["score"], "very_weak");

    // Offline Watchtower audit over weak + reused + http + expired card items.
    let now_ms: u64 = 1_798_588_800_000; // 2026-12-30T00:00:00Z
    let vault_id = VaultId::new_v7(now_ms, [1; 10]);

    let make_item_json = |item: &VaultItem| -> Value {
        let payload_bytes = item.to_sealable_json().expect("sealable");
        let payload_val: Value =
            serde_json::from_slice(payload_bytes.expose_secret()).expect("payload val");
        json!({
            "metadata": item.metadata,
            "payload": payload_val,
        })
    };

    let login_a = {
        let meta = ItemMetadata::new(
            ItemId::new_v7(now_ms, [2; 10]),
            vault_id,
            ItemType::Login,
            "Legacy Portal",
            now_ms - 400 * 86_400_000,
        );
        let login = LoginItem {
            username: Some("alice".to_owned()),
            password: Some(SecretString::from("password")),
            uris: vec![LoginUri::new("http://legacy.example.com/login", None)],
            ..LoginItem::default()
        };
        VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).expect("a")
    };
    let login_b = {
        let meta = ItemMetadata::new(
            ItemId::new_v7(now_ms, [3; 10]),
            vault_id,
            ItemType::Login,
            "Duplicate Portal",
            now_ms,
        );
        let login = LoginItem {
            username: Some("bob".to_owned()),
            password: Some(SecretString::from("password")),
            uris: vec![LoginUri::new("https://github.com/login", None)],
            ..LoginItem::default()
        };
        VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).expect("b")
    };
    let card_expired = {
        let meta = ItemMetadata::new(
            ItemId::new_v7(now_ms, [4; 10]),
            vault_id,
            ItemType::Card,
            "Old Card",
            now_ms,
        );
        let card = CardItem {
            brand: Some("Visa".to_owned()),
            exp_month: Some(11),
            exp_year: Some(2026),
            ..CardItem::default()
        };
        VaultItem::new(meta, ItemPayload::new(ItemContent::Card(Box::new(card)))).expect("card")
    };

    let audit_input = serde_json::to_string(&vec![
        make_item_json(&login_a),
        make_item_json(&login_b),
        make_item_json(&card_expired),
    ])
    .expect("audit array JSON");

    let report_json = audit_items_offline_json(&audit_input, now_ms).expect("offline audit");
    let report: WatchtowerReport = serde_json::from_str(&report_json).expect("report");
    assert_eq!(report.summary.total_items_scanned, 3);
    assert_eq!(report.summary.weak_count, 2);
    assert_eq!(report.summary.reused_count, 2);
    assert_eq!(report.summary.aged_count, 1);
    assert_eq!(report.summary.insecure_uri_count, 1);
    assert_eq!(report.summary.expiring_card_count, 1);
    assert!(report.findings.iter().any(|f| matches!(
        f.issue,
        WatchtowerIssueKind::ExpiringCard { expired: true, .. }
    )));
}

#[test]
fn item_aead_xwing_wrap_and_hybrid_signature_verification() {
    // 1. Per-item XChaCha20-Poly1305 AEAD roundtrip & transplant rejection.
    let item_key = ItemKey::from_bytes([0x42u8; 32]);
    let item_key_b64 = STANDARD.encode(item_key.as_bytes());
    let vault_id = Uuid::from_bytes([0x01; 16]).to_string();
    let other_vault_id = Uuid::from_bytes([0x02; 16]).to_string();
    let item_id = Uuid::from_bytes([0x03; 16]).to_string();

    let plaintext = br#"{"username":"alice","password":"correct-horse-battery-staple"}"#;
    let sealed_json =
        seal_item_payload(&item_key_b64, &vault_id, &item_id, 1, 7, plaintext).expect("seal item");
    assert!(!sealed_json.contains("correct-horse-battery-staple"));

    let opened = open_item_payload(&item_key_b64, &vault_id, &item_id, 1, 7, &sealed_json)
        .expect("open item");
    assert_eq!(opened.as_slice(), plaintext.as_slice());

    // Wrong vault, wrong item_type, wrong rev must all fail closed.
    assert!(
        open_item_payload(&item_key_b64, &other_vault_id, &item_id, 1, 7, &sealed_json).is_err()
    );
    assert!(open_item_payload(&item_key_b64, &vault_id, &item_id, 2, 7, &sealed_json).is_err());
    assert!(open_item_payload(&item_key_b64, &vault_id, &item_id, 1, 8, &sealed_json).is_err());

    // 2. HPKE X-Wing recipient wrapping (both 1,217-byte tagged and 1,216-byte raw keys).
    let sk = RecipientSecretKey::from_seed_deterministic(&[0x55; 32]);
    let other_sk = RecipientSecretKey::from_seed_deterministic(&[0x66; 32]);
    let pk = sk.public_key();

    for pk_b64 in [
        URL_SAFE_NO_PAD.encode(pk.to_bytes()),
        STANDARD.encode(&pk.public_key),
    ] {
        let wrapped_json = wrap_for_recipient_xwing(&pk_b64, b"pq-wrapped-secret", b"aad-v1")
            .expect("wrap X-Wing");
        let wrapped: RecipientWrappedKey =
            serde_json::from_str(&wrapped_json).expect("deserialize wrapped");
        assert_eq!(wrapped.alg_id, 0x01);

        let unwrapped = unwrap_from_recipient(&sk, &wrapped, b"aad-v1").expect("unwrap");
        assert_eq!(unwrapped.expose_secret(), b"pq-wrapped-secret");
        assert!(unwrap_from_recipient(&other_sk, &wrapped, b"aad-v1").is_err());
        assert!(unwrap_from_recipient(&sk, &wrapped, b"wrong-aad").is_err());
    }
    assert!(wrap_for_recipient_xwing(&STANDARD.encode([0u8; 32]), b"x", b"").is_err());

    // 3. ML-DSA-65 + Ed25519 strict AND-gate composite signature verification.
    let signing_key =
        signing_key_from_seeds_deterministic([0x11; 32], [0x22; 32]).expect("hybrid signing key");
    let tagged_vk =
        TaggedVerifyingKey::from_hybrid(signing_key.verifying_key().clone()).expect("tagged vk");
    let tagged_vk_json = serde_json::to_string(&tagged_vk).expect("vk JSON");

    let msg = b"BasePass wave-3 attestation payload";
    let tagged_sig = sign_tagged(&signing_key, b"", msg).expect("sign tagged");
    let tagged_sig_json = serde_json::to_string(&tagged_sig).expect("sig JSON");

    assert!(verify_hybrid_signature(&tagged_vk_json, msg, &tagged_sig_json).expect("verify ok"));
    assert!(
        !verify_hybrid_signature(&tagged_vk_json, b"tampered", &tagged_sig_json)
            .expect("tampered msg returns false")
    );

    // Corrupting ONLY Ed25519 component must return Ok(false).
    let mut bad_ed = tagged_sig.clone();
    bad_ed.signature.ed25519[0] ^= 0x01;
    assert!(
        !verify_hybrid_signature(
            &tagged_vk_json,
            msg,
            &serde_json::to_string(&bad_ed).expect("bad ed json"),
        )
        .expect("AND-gate rejects corrupted Ed25519")
    );

    // Corrupting ONLY ML-DSA-65 component must return Ok(false).
    let mut bad_ml = tagged_sig.clone();
    bad_ml.signature.ml_dsa_65[0] ^= 0x01;
    assert!(
        !verify_hybrid_signature(
            &tagged_vk_json,
            msg,
            &serde_json::to_string(&bad_ml).expect("bad ml json"),
        )
        .expect("AND-gate rejects corrupted ML-DSA-65")
    );

    // Context-bound tagged signature & raw untagged HybridVerifyingKey/HybridSignature.
    let ctx_sig = sign_tagged(&signing_key, b"basepass.audit.v1", msg).expect("ctx sig");
    let ctx_sig_json = serde_json::to_string(&ctx_sig).expect("ctx sig json");
    assert!(
        verify_hybrid_signature_with_context(
            &tagged_vk_json,
            b"basepass.audit.v1",
            msg,
            &ctx_sig_json,
        )
        .expect("ctx verify")
    );
    let wrapped_ctx_json = json!({
        "context": "basepass.audit.v1",
        "signature": ctx_sig,
    })
    .to_string();
    assert!(
        verify_hybrid_signature(&tagged_vk_json, msg, &wrapped_ctx_json)
            .expect("embedded ctx verify")
    );

    let raw_vk_json = serde_json::to_string(signing_key.verifying_key()).expect("raw vk");
    let raw_sig = sign_composite(&signing_key, b"", msg).expect("raw composite");
    let raw_sig_json = serde_json::to_string(&raw_sig).expect("raw sig");
    assert!(verify_hybrid_signature(&raw_vk_json, msg, &raw_sig_json).expect("raw hybrid ok"));
}

#[test]
fn passkey_pq_mldsa_preference_classical_fallback_and_prf() {
    let origin = "https://login.example.com";
    let hash_b64 = URL_SAFE_NO_PAD.encode([0xAA; 32]);
    let user_id_b64 = URL_SAFE_NO_PAD.encode(b"user-pq-1");
    let prf_salt_b64 = URL_SAFE_NO_PAD.encode(b"basepass-prf-salt-v1");

    // 1. RP advertises ES256 (-7) and ML-DSA-65 (-49) -> pq-passkeys prefers ML-DSA-65!
    let pq_req = WasmMakeCredentialRequest {
        rp_id: "example.com".to_owned(),
        rp_name: Some("Example Corp".to_owned()),
        user_id_b64: user_id_b64.clone(),
        user_name: "alice@example.com".to_owned(),
        user_display_name: Some("Alice".to_owned()),
        client_data_hash_b64: hash_b64.clone(),
        pub_key_cred_params: vec![-7, -49],
        exclude_credential_ids_b64: Vec::new(),
        discoverable: true,
        user_verification: true,
        enable_prf: true,
        prf_eval_first_b64: Some(prf_salt_b64.clone()),
        prf_eval_second_b64: None,
    };
    let pq_resp_json = passkey_make_credential_json(
        "[]",
        &serde_json::to_string(&pq_req).expect("pq req"),
        origin,
        1_798_588_800_000,
    )
    .expect("PQ ML-DSA-65 registration");
    let pq_resp: WasmMakeCredentialResponse = serde_json::from_str(&pq_resp_json).expect("pq resp");
    assert_eq!(
        pq_resp.algorithm,
        PasskeyAlgorithm::MlDsa65.to_cose_alg_id()
    );
    assert!(pq_resp.is_post_quantum);
    assert!(pq_resp.prf_enabled);
    assert!(pq_resp.prf_first_b64.is_some());
    assert_eq!(pq_resp.sign_count, 0);
    // Synced flags: BE (0x08) | BS (0x10) | UP (0x01) | UV (0x04) | AT (0x40).
    assert_eq!(pq_resp.flags & 0x18, 0x18);
    assert!(!format!("{pq_resp:?}").contains(pq_resp.prf_first_b64.as_deref().expect("prf")));

    // Assert with the stored PQ passkey and verify monotone sign_count 0 -> 1 & deterministic PRF.
    let stored_json = serde_json::to_string(&pq_resp.updated_stored_passkeys).expect("stored json");
    let assert_req = WasmGetAssertionRequest {
        rp_id: "example.com".to_owned(),
        client_data_hash_b64: URL_SAFE_NO_PAD.encode([0xBB; 32]),
        allow_credential_ids_b64: vec![pq_resp.credential_id_b64.clone()],
        user_verification: true,
        prf_eval_first_b64: Some(prf_salt_b64.clone()),
        prf_eval_second_b64: None,
    };
    let assert_json = passkey_get_assertion_json(
        &stored_json,
        &serde_json::to_string(&assert_req).expect("assert req"),
        origin,
        1_798_588_801_000,
    )
    .expect("PQ ML-DSA-65 assertion");
    let assert_resp: WasmGetAssertionResponse =
        serde_json::from_str(&assert_json).expect("assert resp");
    assert_eq!(assert_resp.credential_id_b64, pq_resp.credential_id_b64);
    assert_eq!(assert_resp.sign_count, 1);
    assert_eq!(assert_resp.updated_passkey.sign_count, 1);
    assert_eq!(assert_resp.prf_first_b64, pq_resp.prf_first_b64);

    // 2. Classical RP only advertising ES256 (-7) falls back cleanly.
    let mut es256_req = pq_req.clone();
    es256_req.pub_key_cred_params = vec![-7];
    es256_req.user_id_b64 = URL_SAFE_NO_PAD.encode(b"user-es256-1");
    let es256_json = passkey_make_credential_json(
        "[]",
        &serde_json::to_string(&es256_req).expect("es256 req"),
        origin,
        1_798_588_802_000,
    )
    .expect("ES256 fallback");
    let es256_resp: WasmMakeCredentialResponse =
        serde_json::from_str(&es256_json).expect("es256 resp");
    assert_eq!(es256_resp.algorithm, -7);
    assert!(!es256_resp.is_post_quantum);
    assert!(es256_resp.public_key_spki_b64.is_some());

    // 3. Public suffix RP ID ("co.uk") fails closed.
    let mut bad_rp = es256_req;
    bad_rp.rp_id = "co.uk".to_owned();
    assert!(
        passkey_make_credential_json(
            "[]",
            &serde_json::to_string(&bad_rp).expect("bad rp"),
            "https://bbc.co.uk",
            1_798_588_803_000,
        )
        .is_err()
    );
}

#[test]
fn wasm_ipc_client_full_xwing_pairing_handshake_and_encrypted_rpc() {
    let server_identity = XWingKeypair::generate().expect("server X-Wing keypair");
    let now = 1_798_588_800u64;

    let mut client = WasmIpcClient::new();
    assert_eq!(client.state_name(), "idle");
    assert!(!client.is_connected());

    // 1. Pairing ceremony with SAS verification.
    let start_json = client
        .start_pairing("Firefox Extension MV3")
        .expect("start pairing");
    assert_eq!(client.state_name(), "pairing");
    let start_frame: WireFrame = serde_json::from_str(&start_json).expect("parse PairStart");

    // Verify binary wire framing helper roundtrip on PairStart.
    let framed_bytes = encode_wire_frame(&start_json).expect("encode frame");
    let decoded_json = decode_wire_frame(&framed_bytes).expect("decode frame");
    assert_eq!(
        serde_json::from_str::<WireFrame>(&decoded_json).expect("roundtrip"),
        start_frame
    );

    let (mut server_pairing, challenge_frame) = ServerPairing::handle_start(
        &server_identity,
        &start_frame,
        now,
        DEFAULT_PAIRING_TTL_SECS,
    )
    .expect("server handle_start");

    let challenge_result_json = client
        .handle_pair_challenge(&serde_json::to_string(&challenge_frame).expect("challenge json"))
        .expect("client handle_challenge");
    let challenge_val: Value = serde_json::from_str(&challenge_result_json).expect("result val");
    let client_sas = challenge_val["sas_code"].as_str().expect("sas_code");
    assert_eq!(client_sas, server_pairing.prompt().code.formatted());
    assert_eq!(client.pairing_code().as_deref(), Some(client_sas));

    let confirm_frame: WireFrame =
        serde_json::from_value(challenge_val["confirm_frame"].clone()).expect("confirm frame");
    server_pairing
        .approve(now + 2)
        .expect("desktop user approves");
    let (pinned_record, complete_frame) = server_pairing
        .handle_confirm(&confirm_frame, now + 3)
        .expect("server confirm");

    let creds_json = client
        .handle_pair_complete(&serde_json::to_string(&complete_frame).expect("complete json"))
        .expect("client complete");
    assert_eq!(client.state_name(), "idle");

    let mut store = InMemoryPairedClientStore::new();
    store.insert(pinned_record);

    // 2. Forward-secret X-Wing session handshake.
    let hello_json = client
        .start_handshake(&creds_json)
        .expect("start handshake");
    assert_eq!(client.state_name(), "handshaking");
    let hello_frame: WireFrame = serde_json::from_str(&hello_json).expect("hello frame");

    let (server_hs, server_hello_frame) =
        ServerHandshake::accept_hello(&store, &hello_frame).expect("server accept_hello");
    let finish_json = client
        .finish_handshake(&serde_json::to_string(&server_hello_frame).expect("server hello"))
        .expect("client finish_handshake");
    assert!(client.is_connected());
    assert_eq!(client.state_name(), "connected");

    let finish_frame: WireFrame = serde_json::from_str(&finish_json).expect("finish frame");
    let mut server_session = server_hs.finish(&finish_frame).expect("server finish");

    // 3. Encrypted RPC request & response roundtrip (ciphertext hides secret passphrase & TOTP).
    let unlock_req = IpcRequest::Unlock {
        vault_id: None,
        method: basepass_ipc::UnlockMethod::Passphrase {
            passphrase: SecretString::from("super-secret-ipc-passphrase-99"),
        },
    };
    let sealed_req_json = client
        .seal_request_json(&serde_json::to_string(&unlock_req).expect("unlock json"))
        .expect("seal request");
    assert_eq!(client.last_request_id(), 1);
    assert_eq!(client.next_send_seq(), Some(1));
    assert!(!sealed_req_json.contains("super-secret-ipc-passphrase-99"));

    let req_frame: WireFrame = serde_json::from_str(&sealed_req_json).expect("req wire frame");
    let opened_req = server_session
        .open_request(&req_frame)
        .expect("server open");
    assert_eq!(opened_req.id, 1);

    let resp = IpcResponse::TotpCode {
        code: SecretString::from("741852"),
        remaining_secs: 21,
        period_secs: 30,
    };
    let resp_frame = server_session
        .seal_response(1, &resp)
        .expect("server seal_response");
    let resp_wire_json = serde_json::to_string(&resp_frame).expect("resp wire json");
    assert!(!resp_wire_json.contains("741852"));

    let opened_resp_json = client
        .open_response_json(&resp_wire_json)
        .expect("client open_response");
    let opened_resp_val: Value = serde_json::from_str(&opened_resp_json).expect("resp val");
    assert_eq!(opened_resp_val["v"], PROTOCOL_VERSION);
    assert_eq!(opened_resp_val["id"], 1);
    assert_eq!(opened_resp_val["payload"]["op"], "totp_code");
    assert_eq!(opened_resp_val["payload"]["code"], "741852");
    assert_eq!(client.next_recv_seq(), Some(1));

    // Replaying the same response frame must fail closed (monotonic counter nonce).
    assert!(client.open_response_json(&resp_wire_json).is_err());

    // Closing zeroizes session keys and rejects subsequent operations.
    client.close();
    assert!(!client.is_connected());
    assert_eq!(client.state_name(), "idle");
    assert!(client.seal_request_json(r#"{"op":"ping"}"#).is_err());
}

#[test]
fn send_viewer_parses_fragment_verifies_pq_manifest_and_decrypts_payload() {
    let secret_bytes = [0x3Au8; 32];
    let secret = LinkSecret::from_bytes(secret_bytes);
    let signing_key =
        link_signing_key_from_seed(&generate_link_signing_seed()).expect("signing key");
    let fpr = link_key_fingerprint(signing_key.verifying_key());

    // Password-protected BasePass Send link.
    let raw_keys = LinkKeys::derive(&secret, None);
    let pw_stretch = stretch_link_password("correct horse battery staple", raw_keys.locator())
        .expect("stretch pw");
    let keys = LinkKeys::derive(&secret, Some(&pw_stretch));

    let fragment = LinkFragmentV1 {
        secret: secret_bytes,
        link_fpr: fpr,
        flags: LINK_FLAG_PASSWORD,
        expires_min: 30_000_000,
        hints: vec![
            LinkHint::Lan(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                47_474,
            ))
            .to_raw()
            .expect("lan hint"),
            LinkHint::Store(StoreHint {
                base_url: "https://vd.privatebase.io/l/v1".to_owned(),
            })
            .to_raw()
            .expect("store hint"),
        ],
    };
    let url = encode_link_url("https://send.basepass.app/", &fragment).expect("encode url");

    // 1. Parse fragment metadata without exposing bearer secret.
    let parsed_json = parse_link_fragment_json(&url).expect("parse fragment");
    assert!(!parsed_json.contains(&hex::encode(secret_bytes)));
    let parsed: Value = serde_json::from_str(&parsed_json).expect("parsed val");
    assert_eq!(parsed["kind"], "send");
    assert_eq!(parsed["is_collect"], false);
    assert_eq!(parsed["password_required"], true);
    assert_eq!(parsed["locator_hex"], keys.locator().to_hex());
    assert_eq!(parsed["hints"].as_array().expect("hints").len(), 2);

    // Also accepts bare `#1...` fragment.
    let bare_frag = url.split_once('#').expect("hash").1;
    assert_eq!(
        parse_link_fragment_json(bare_frag).expect("bare fragment"),
        parsed_json
    );

    // 2. Build signed Send manifest + encrypted rows.json chunk containing `send_payloads`.
    let send_payload_json = json!({
        "schema_version": 1,
        "kind": "credential",
        "hide_sender": true,
        "username": "deploy@example.com",
        "password": "ephemeral-send-password-77!",
        "notes": "Rotate after onboarding"
    })
    .to_string();

    let rows_doc = LinkRowsDocument {
        format: LINK_ROWS_FORMAT.to_owned(),
        database: "personal.db".to_owned(),
        root: Some("send_payloads".to_owned()),
        tables: vec![LinkRowsTable {
            name: "send_payloads".to_owned(),
            primary_key: vec!["id".to_owned()],
            columns: vec![
                "id".to_owned(),
                "send_kind".to_owned(),
                "title".to_owned(),
                "payload_json".to_owned(),
                "hide_sender".to_owned(),
                "created_at_ms".to_owned(),
            ],
            withheld: Vec::new(),
            rows: vec![vec![
                LinkCell::Text("01900000-0000-7000-8000-000000000001".to_owned()),
                LinkCell::Text("credential".to_owned()),
                LinkCell::Text("Staging Deploy Key".to_owned()),
                LinkCell::Text(send_payload_json),
                LinkCell::Integer(1),
                LinkCell::Integer(1_798_588_800_000),
            ]],
        }],
    };
    let rows_plain = encode_rows_document(&rows_doc).expect("encode rows");
    let (entry, chunks) = build_link_entry(&keys, "rows.json", LINK_ROWS_MIME, &rows_plain);
    let sealed_chunk = seal_link_chunk(&keys, chunks[0].0, &chunks[0].1).expect("seal chunk");

    let entries = vec![entry];
    let manifest = LinkManifestV1 {
        locator: keys.locator().0,
        app_id: [0x11; 16],
        kind: LinkContentKind::Rows,
        title: Some("Staging Deploy Key".to_owned()),
        live: false,
        edit: false,
        version: 1,
        built_at_ms: 1_798_588_800_000,
        expires_at_ms: 1_799_193_600_000,
        content_fingerprint: content_fingerprint(&entries),
        entries,
        join: None,
    };
    let sealed_manifest =
        seal_link_manifest(&keys, &manifest, &signing_key).expect("seal manifest");

    // 3. Missing password -> E7804; wrong password -> E7803; expired -> E7800.
    assert!(
        open_send_bundle_json(&url, &sealed_manifest, &sealed_chunk, None)
            .expect_err("password required")
            .starts_with("E7804:")
    );
    assert!(
        open_send_bundle_json(
            &url,
            &sealed_manifest,
            &sealed_chunk,
            Some("wrong horse battery staple".to_owned()),
        )
        .expect_err("wrong password")
        .starts_with("E7803:")
    );
    assert!(
        open_send_bundle_at_json(
            &url,
            &sealed_manifest,
            &sealed_chunk,
            Some("correct horse battery staple".to_owned()),
            1_799_193_600_000,
        )
        .expect_err("expired")
        .starts_with("E7800:")
    );

    // 4. Correct password opens and decodes SendPayloadView.
    let opened_json = open_send_bundle_json(
        &url,
        &sealed_manifest,
        &sealed_chunk,
        Some("correct horse battery staple".to_owned()),
    )
    .expect("open Send bundle");
    let opened: Value = serde_json::from_str(&opened_json).expect("opened val");
    assert_eq!(opened["title"], "Staging Deploy Key");
    assert_eq!(opened["send_payload"]["kind"], "credential");
    assert_eq!(opened["send_payload"]["username"], "deploy@example.com");
    assert_eq!(
        opened["send_payload"]["password"],
        "ephemeral-send-password-77!"
    );
    assert_eq!(opened["send_payload"]["hide_sender"], true);

    // 5. Tampered chunk fails closed.
    let mut bad_chunk = sealed_chunk.clone();
    let last_idx = bad_chunk.len() - 1;
    bad_chunk[last_idx] ^= 0xFF;
    assert!(
        open_send_bundle_json(
            &url,
            &sealed_manifest,
            &bad_chunk,
            Some("correct horse battery staple".to_owned()),
        )
        .is_err()
    );

    // 6. Opening a Send link as a Request manifest returns E7822 (kind mismatch).
    assert!(
        inspect_request_manifest_json(&url, &sealed_manifest)
            .expect_err("kind mismatch")
            .starts_with("E7822:")
    );
}

#[test]
fn request_viewer_inspects_manifest_and_seals_xwing_submission() {
    let secret_bytes = [0x7Bu8; 32];
    let secret = LinkSecret::from_bytes(secret_bytes);
    let keys = LinkKeys::derive(&secret, None);
    let signing_key =
        link_signing_key_from_seed(&generate_link_signing_seed()).expect("signing key");
    let fpr = link_key_fingerprint(signing_key.verifying_key());
    let req_sk = wrapping_key_from_seed_deterministic(&[0x91; 32]);

    let fragment = LinkFragmentV1 {
        secret: secret_bytes,
        link_fpr: fpr,
        flags: LINK_FLAG_COLLECT,
        expires_min: 30_000_000,
        hints: vec![
            LinkHint::Relay(RelayHint {
                ws_url: "wss://relay.privatebase.io/ws".to_owned(),
                inbox: [0xAB; 16],
            })
            .to_raw()
            .expect("relay hint"),
        ],
    };
    let url = encode_link_url("https://request.basepass.app/", &fragment).expect("encode url");

    // 1. Parse fragment recognizes Request link via LINK_FLAG_COLLECT.
    let parsed_json = parse_link_fragment_json(&url).expect("parse collect fragment");
    let parsed: Value = serde_json::from_str(&parsed_json).expect("parsed");
    assert_eq!(parsed["kind"], "request");
    assert_eq!(parsed["is_collect"], true);
    assert_eq!(parsed["password_required"], false);

    // 2. Build and seal CollectManifestV1 with ephemeral X-Wing pk_req.
    let manifest = CollectManifestV1 {
        locator: keys.locator().0,
        app_id: [0x22; 16],
        title: "Production API Key Request".to_owned(),
        message: Some("Please share the staging credentials securely.".to_owned()),
        requester_label: Some("Alice (Security)".to_owned()),
        fields: vec![
            CollectFieldV1 {
                name: "api_key".to_owned(),
                label: "API Key".to_owned(),
                kind: CollectFieldKind::Secret,
                required: true,
            },
            CollectFieldV1 {
                name: "cert".to_owned(),
                label: "TLS Client Cert".to_owned(),
                kind: CollectFieldKind::File,
                required: false,
            },
        ],
        request_key: req_sk.public_key().clone(),
        max_submissions: 3,
        intake: CollectIntake::Store,
        built_at_ms: 1_798_588_800_000,
        expires_at_ms: 1_799_193_600_000,
    };
    let sealed_manifest =
        seal_collect_manifest(&keys, &signing_key, &manifest).expect("seal collect manifest");

    // Opening a Request link with open_send_bundle_json must fail with E7822.
    assert!(
        open_send_bundle_json(&url, &sealed_manifest, &[], None)
            .expect_err("collect as send fails")
            .starts_with("E7822:")
    );

    // 3. Inspect request manifest -> verifies ML-DSA-65 + Ed25519 signature & returns fields + cap.
    let inspected_json =
        inspect_request_manifest_json(&url, &sealed_manifest).expect("inspect manifest");
    let inspected: Value = serde_json::from_str(&inspected_json).expect("inspected");
    assert_eq!(inspected["title"], "Production API Key Request");
    assert_eq!(inspected["max_submission_bytes"], MAX_SUBMISSION_BYTES);
    assert_eq!(MAX_SUBMISSION_BYTES, 32_764);
    assert_eq!(inspected["fields"].as_array().expect("fields").len(), 2);

    let verified_manifest_bytes = URL_SAFE_NO_PAD
        .decode(
            inspected["verified_manifest_b64"]
                .as_str()
                .expect("verified_manifest_b64"),
        )
        .expect("decode verified manifest");

    // 4. Seal responder answers to X-Wing pk_req -> zero plaintext on wire!
    let secret_answer = "sk_live_ultra_secret_987654321";
    let answers_json = json!([
        {
            "kind": "text",
            "name": "api_key",
            "value": secret_answer
        },
        {
            "kind": "file",
            "name": "cert",
            "file_name": "client.pem",
            "mime": "application/x-pem-file",
            "bytes_b64": URL_SAFE_NO_PAD.encode(b"-----BEGIN CERT-----\nDATA\n-----END CERT-----")
        }
    ])
    .to_string();

    let sealed_submission =
        seal_request_submission_json(&verified_manifest_bytes, &answers_json, 1_798_588_900)
            .expect("seal submission");
    assert!(
        !sealed_submission
            .windows(secret_answer.len())
            .any(|w| w == secret_answer.as_bytes()),
        "sealed submission wire bytes must contain zero plaintext secrets"
    );

    // Requester device unwraps submission with private X-Wing sk_req.
    let opened = open_collect_submission(&req_sk, &manifest, &sealed_submission)
        .expect("owner opens X-Wing submission");
    assert_eq!(opened.answers.len(), 2);
    assert_eq!(opened.answers[0].name, "api_key");
    assert_eq!(
        opened.answers[0].value,
        link_core::CollectValueV1::Text(secret_answer.to_owned())
    );

    // Single-shot helper from sealed manifest works identically.
    let sealed_direct = seal_request_submission_from_sealed_json(
        &url,
        &sealed_manifest,
        None,
        &answers_json,
        1_798_588_900,
    )
    .expect("direct seal from sealed manifest");
    let opened_direct =
        open_collect_submission(&req_sk, &manifest, &sealed_direct).expect("open direct");
    assert_eq!(opened_direct.answers.len(), 2);

    // Oversized submission (> 32,764 B) rejected with E7814.
    let huge_answers = json!([
        {
            "kind": "text",
            "name": "api_key",
            "value": "a".repeat(MAX_SUBMISSION_BYTES + 128)
        }
    ])
    .to_string();
    assert!(
        seal_request_submission_json(&verified_manifest_bytes, &huge_answers, 1_798_588_900)
            .expect_err("oversize submission rejected")
            .starts_with("E7814:")
    );

    // Missing required field rejected with E7823.
    assert!(
        seal_request_submission_json(&verified_manifest_bytes, "[]", 1_798_588_900)
            .expect_err("missing required field rejected")
            .starts_with("E7823:")
    );

    // Password-protected request link rejects missing password with E7804.
    let pw_frag = LinkFragmentV1 {
        secret: secret_bytes,
        link_fpr: fpr,
        flags: LINK_FLAG_COLLECT | LINK_FLAG_PASSWORD,
        expires_min: 30_000_000,
        hints: Vec::new(),
    };
    let pw_url = encode_link_url("https://request.basepass.app/", &pw_frag).expect("pw url");
    assert!(
        inspect_request_manifest_with_password_json(&pw_url, &sealed_manifest, None)
            .expect_err("password required")
            .starts_with("E7804:")
    );
}

#[cfg(feature = "standalone-sync")]
#[test]
fn standalone_sync_enforces_m22_passkey_prf_rules() {
    use basepass_wasm::{standalone_validate_key_mode_json, standalone_verify_passkey_prf_json};

    let prf_hex = "ab".repeat(32);
    let other_hex = "cd".repeat(32);

    // Matching two-ceremony PRF with companion factor succeeds and never leaks raw PRF hex.
    let receipt_json =
        standalone_verify_passkey_prf_json(&prf_hex, &prf_hex, true).expect("M22 pass");
    assert!(!receipt_json.contains(&prf_hex));
    let receipt: Value = serde_json::from_str(&receipt_json).expect("receipt val");
    assert_eq!(receipt["verified"], true);
    assert_eq!(receipt["mode"], "passkey-prf");

    // Sole-factor forbidden (M22 code 2007).
    assert!(standalone_verify_passkey_prf_json(&prf_hex, &prf_hex, false).is_err());
    // Mismatched second ceremony forbidden (M22 code 2006).
    assert!(standalone_verify_passkey_prf_json(&prf_hex, &other_hex, true).is_err());

    // BrowserKeyMode validation.
    let mode_json = r#"{"mode":"in-memory-test"}"#;
    let validated = standalone_validate_key_mode_json(mode_json).expect("valid mode");
    let val: Value = serde_json::from_str(&validated).expect("val");
    assert_eq!(val["valid"], true);
}
