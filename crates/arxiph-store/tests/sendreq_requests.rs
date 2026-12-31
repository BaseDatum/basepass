// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Arxiph Sensitive-Data Requests (BP-18) over Private Base Request Links
//! (`LINK_FLAG_COLLECT` + HPKE X-Wing `X25519 + ML-KEM-768` + ML-DSA-65 + Ed25519).
//!
//! Proves all BP-18 Done-When criteria:
//! 1. Simulated responder verifies `CollectManifestV1` and seals credentials + inline file
//!    (`<= 32,764` bytes) to `pk_req` via `link_core::seal_collect_submission`.
//! 2. Adversarial test proves possession of the COMPLETE request URL (`#1` fragment secret `S`
//!    included), derived `LinkKeys`, optional link password, AND the `SealedCollectSubmission`
//!    wire bytes CANNOT decrypt submissions without the requester's X-Wing `sk_req`.
//! 3. Oversized inline submissions exceeding `MAX_REQUEST_SUBMISSION_BYTES` (`32,764` bytes)
//!    are rejected cleanly (`LinkError::TooLarge`).
//! 4. Requester unwraps submission, stores answers inside `data_request_submissions.payload_secret`
//!    (Secret Column) with inline files sealed as `BlobRef` in `attachment_ref`, imports into
//!    `vault_items` cleanly (including attachments verified via `VaultStore::read_attachment`),
//!    and supports auto-revoke-on-fulfilled + manual `revoke(id, purge, now_ms)`.
//! 5. Secret values and URL fragments are strictly redacted in `Debug`.

use std::net::{IpAddr, Ipv4Addr};

use arxiph_core::ItemType;
use arxiph_core::item::ItemContent;
use arxiph_crypto::sealed_envelope::{
    DataKey, generate_wrapping_key, wrapping_key_from_seed_deterministic,
};
use arxiph_crypto::secret::{ExposeSecret, REDACTED, secret_bytes, secret_string};
use arxiph_store::requests::{
    CreateDataRequest, DEFAULT_REQUEST_LINK_BASE, MAX_REQUEST_SUBMISSION_BYTES,
    RequestFieldKindDto, RequestFieldSpec, RequestService, RequestStatus, SubmittedAnswer,
    SubmittedAnswerValue,
};
use arxiph_store::{
    ArxiphVault, DEFAULT_PRIVATEBASE_APP_ID, StoreError, VaultOpenOptions, VaultProfile,
    VaultStore as _,
};
use link_core::{
    CollectAnswerV1, CollectFieldKind, CollectFieldV1, CollectIntake, CollectManifestV1,
    CollectValueV1, LINK_COLLECT_MAX_FIELDS, LINK_FLAG_COLLECT, LINK_FLAG_PASSWORD, LinkError,
    LinkFragmentV1, LinkHint, LinkKeys, LinkSecret, StoreHint, decode_link_url,
    decode_sealed_collect_submission, derive_locator, encode_link_url, generate_link_signing_seed,
    link_key_fingerprint, link_signing_key_from_seed, open_collect_manifest,
    open_collect_submission, seal_collect_manifest, seal_collect_submission, stretch_link_password,
};
use privatebase::{Expiry, LinkPassword, QueryRowExt as _, blob_ref_from_sql_value};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_767_052_800_000;

fn arxiph_app_id_bytes() -> [u8; 16] {
    let mut app_id = [0u8; 16];
    hex::decode_to_slice(DEFAULT_PRIVATEBASE_APP_ID, &mut app_id)
        .expect("DEFAULT_PRIVATEBASE_APP_ID must be 32 hex chars");
    app_id
}

async fn open_test_vault() -> (TempDir, ArxiphVault) {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("personal.db");

    let pb_opts = privatebase::Options {
        keystore: privatebase::QuickstartKeystore::InMemoryTest,
        network_enabled: false,
        lan_discovery: false,
        relay_presence_discovery: false,
        ephemeral: true,
        ..privatebase::Options::default()
    };

    let opts = VaultOpenOptions {
        profile: VaultProfile::Desktop,
        vault_name: "Personal".to_owned(),
        lock_config: privatebase::LockConfig::default(),
        privatebase_options: pb_opts,
        ..VaultOpenOptions::default()
    };
    let vault = ArxiphVault::open(&db_path, opts)
        .await
        .expect("open ArxiphVault");
    // Configure loopback LAN serving on an ephemeral port so `create_request_link`
    // succeeds deterministically in airgapped/offline test environments without needing
    // a default network route or live Virtual Device.
    let link_cfg = privatebase::LinkConfig {
        lan: true,
        lan_host: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        lan_port: 0,
        ..privatebase::LinkConfig::default()
    };
    vault
        .privatebase()
        .set_link_config(link_cfg)
        .expect("set localhost LinkConfig");
    (dir, vault)
}

#[test]
fn responder_seals_credentials_and_file_to_pk_req_and_adversary_with_full_url_cannot_decrypt() {
    // 1. Requester creates ephemeral X-Wing (X25519 + ML-KEM-768) keypair (sk_req stays private).
    let wrap_seed = [0xA5u8; 32];
    let sk_req = wrapping_key_from_seed_deterministic(&wrap_seed);
    let pk_req = sk_req.public_key().clone();

    // 2. Requester creates link bearer secret S + password + ML-DSA-65/Ed25519 manifest signing key.
    let secret = LinkSecret::from_bytes([0x3Cu8; 32]);
    let locator = derive_locator(&secret);
    let link_password = "correct horse battery staple request";
    let stretched = stretch_link_password(link_password, locator).expect("stretch link password");
    let requester_keys = LinkKeys::derive(&secret, Some(&stretched));

    let signing_seed = generate_link_signing_seed();
    let signing_key = link_signing_key_from_seed(&signing_seed).expect("signing key");
    let link_fpr = link_key_fingerprint(signing_key.verifying_key());

    let manifest = CollectManifestV1 {
        locator: locator.0,
        app_id: arxiph_app_id_bytes(),
        title: "Share AWS Deploy Credentials".to_owned(),
        message: Some("Send the staging credentials and SSH pubkey.".to_owned()),
        requester_label: Some("Ops Team".to_owned()),
        fields: vec![
            CollectFieldV1 {
                name: "username".to_owned(),
                label: "Username".to_owned(),
                kind: CollectFieldKind::Text,
                required: true,
            },
            CollectFieldV1 {
                name: "password".to_owned(),
                label: "Password".to_owned(),
                kind: CollectFieldKind::Secret,
                required: true,
            },
            CollectFieldV1 {
                name: "cert_file".to_owned(),
                label: "Client Certificate".to_owned(),
                kind: CollectFieldKind::File,
                required: true,
            },
        ],
        request_key: pk_req,
        max_submissions: 1,
        intake: CollectIntake::Store,
        built_at_ms: TEST_NOW_MS,
        expires_at_ms: TEST_NOW_MS + 7 * 86_400 * 1_000,
    };

    let sealed_manifest =
        seal_collect_manifest(&requester_keys, &signing_key, &manifest).expect("seal manifest");

    let fragment = LinkFragmentV1 {
        secret: *secret.as_bytes(),
        link_fpr,
        flags: LINK_FLAG_COLLECT | LINK_FLAG_PASSWORD,
        expires_min: u32::try_from(manifest.expires_at_ms.div_ceil(60_000)).unwrap_or(u32::MAX),
        hints: vec![
            LinkHint::Store(StoreHint {
                base_url: "https://vd.mock.arxiph.test/l/v1".to_owned(),
            })
            .to_raw()
            .expect("raw hint"),
        ],
    };
    let full_request_url =
        encode_link_url(DEFAULT_REQUEST_LINK_BASE, &fragment).expect("encode request url");
    assert!(full_request_url.starts_with(DEFAULT_REQUEST_LINK_BASE));
    assert!(full_request_url.contains("#1"));

    // 3. Simulated responder parses the full URL, verifies the ML-DSA-65 + Ed25519 manifest,
    //    and seals credentials + inline file to `manifest.request_key` (pk_req).
    let decoded_frag = decode_link_url(&full_request_url).expect("decode url");
    assert!(decoded_frag.has_flag(LINK_FLAG_COLLECT));
    assert!(decoded_frag.has_flag(LINK_FLAG_PASSWORD));

    let resp_secret = decoded_frag.secret();
    let resp_locator = derive_locator(&resp_secret);
    let resp_stretched =
        stretch_link_password(link_password, resp_locator).expect("stretch password");
    let resp_keys = LinkKeys::derive(&resp_secret, Some(&resp_stretched));

    let opened_manifest = open_collect_manifest(
        &resp_keys,
        &decoded_frag.link_fpr,
        true,
        &sealed_manifest,
        TEST_NOW_MS + 1_000,
    )
    .expect("responder opens and verifies CollectManifestV1");
    assert_eq!(opened_manifest.title, "Share AWS Deploy Credentials");

    let cert_bytes = b"---CERT---\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n---END---".to_vec();
    let answers = vec![
        CollectAnswerV1 {
            name: "username".to_owned(),
            value: CollectValueV1::Text("deploy-bot".to_owned()),
        },
        CollectAnswerV1 {
            name: "password".to_owned(),
            value: CollectValueV1::Text("top-secret-deploy-pw-99!".to_owned()),
        },
        CollectAnswerV1 {
            name: "cert_file".to_owned(),
            value: CollectValueV1::File {
                name: "deploy.crt".to_owned(),
                mime: "application/x-x509-ca-cert".to_owned(),
                bytes: cert_bytes.clone(),
            },
        },
    ];

    let (sub_id, sealed_submission) =
        seal_collect_submission(&opened_manifest, answers, TEST_NOW_MS + 2_000)
            .expect("responder seals submission to pk_req");

    // 4. ADVERSARIAL TEST (BP-18 Done-When #2):
    //    Attacker possesses the FULL request URL (#1 fragment included), the link password,
    //    every key derivable from the URL (`resp_keys`), AND the captured `sealed_submission`.
    //    Attacker CANNOT decrypt the submission without `sk_req`.
    let decoded_wire = decode_sealed_collect_submission(&sealed_submission, resp_locator.0)
        .expect("wire structure parses");
    assert_eq!(decoded_wire.submission_id, sub_id);

    // 4a. Attempting to unwrap using any freshly generated X-Wing secret key fails.
    let attacker_sk = generate_wrapping_key().expect("attacker x-wing key");
    let err_wrong_sk = open_collect_submission(&attacker_sk, &opened_manifest, &sealed_submission)
        .expect_err("wrong X-Wing secret key must fail decryption");
    assert_eq!(err_wrong_sk.code(), 7823);

    // 4b. Attempting to derive a wrapping key from the URL fragment secret `S` also fails
    //     (`sk_req` is independent CSPRNG entropy never embedded in the URL).
    let url_derived_sk = wrapping_key_from_seed_deterministic(resp_secret.as_bytes());
    let err_url_sk = open_collect_submission(&url_derived_sk, &opened_manifest, &sealed_submission)
        .expect_err("URL fragment secret must never decrypt sealed submissions");
    assert_eq!(err_url_sk.code(), 7823);

    // 4c. Attempting to AEAD-open the submission payload directly with link keys from the URL fails.
    for candidate_key in [
        resp_keys.manifest_key().clone(),
        resp_keys.chunk_key().clone(),
        DataKey::from_bytes(*resp_secret.as_bytes()),
    ] {
        assert!(
            arxiph_crypto::sealed_envelope::open(&candidate_key, &decoded_wire.payload, &[])
                .is_err(),
            "link URL keys must not decrypt submission payload"
        );
    }

    // 5. Requester holding `sk_req` unwraps cleanly and verifies all answers + file bytes.
    let unwrapped = open_collect_submission(&sk_req, &manifest, &sealed_submission)
        .expect("requester with sk_req must decrypt submission cleanly");
    assert_eq!(unwrapped.submission_id, sub_id);
    assert_eq!(unwrapped.answers.len(), 3);
    assert_eq!(
        unwrapped.answers[0].value,
        CollectValueV1::Text("deploy-bot".to_owned())
    );
    assert_eq!(
        unwrapped.answers[1].value,
        CollectValueV1::Text("top-secret-deploy-pw-99!".to_owned())
    );
    assert_eq!(
        unwrapped.answers[2].value,
        CollectValueV1::File {
            name: "deploy.crt".to_owned(),
            mime: "application/x-x509-ca-cert".to_owned(),
            bytes: cert_bytes,
        }
    );

    // 6. Oversized inline submission (> MAX_REQUEST_SUBMISSION_BYTES = 32,764) is rejected.
    let oversized_answers = vec![
        CollectAnswerV1 {
            name: "username".to_owned(),
            value: CollectValueV1::Text("bot".to_owned()),
        },
        CollectAnswerV1 {
            name: "password".to_owned(),
            value: CollectValueV1::Text("pw".to_owned()),
        },
        CollectAnswerV1 {
            name: "cert_file".to_owned(),
            value: CollectValueV1::File {
                name: "too_big.bin".to_owned(),
                mime: "application/octet-stream".to_owned(),
                bytes: vec![0xAB; MAX_REQUEST_SUBMISSION_BYTES + 1],
            },
        },
    ];
    let size_err =
        seal_collect_submission(&opened_manifest, oversized_answers, TEST_NOW_MS + 3_000)
            .expect_err("submission exceeding 32,764 bytes must be rejected");
    assert!(matches!(size_err, LinkError::TooLarge(_)));
}

#[tokio::test]
async fn request_service_end_to_end_create_ingest_import_to_vault_item_and_revoke() {
    let (_dir, vault) = open_test_vault().await;
    let svc = RequestService::new(&vault);

    // Create a Request link with custom prompt fields (username, password, url, file).
    let created = svc
        .create(
            CreateDataRequest {
                title: "Vendor Portal Credentials".to_owned(),
                message: Some("Please share the sandbox login and API certificate.".to_owned()),
                requester_label: Some("Security Team".to_owned()),
                fields: vec![
                    RequestFieldSpec {
                        name: "username".to_owned(),
                        label: "Username".to_owned(),
                        kind: RequestFieldKindDto::Text,
                        required: true,
                    },
                    RequestFieldSpec {
                        name: "password".to_owned(),
                        label: "Password".to_owned(),
                        kind: RequestFieldKindDto::Secret,
                        required: true,
                    },
                    RequestFieldSpec {
                        name: "url".to_owned(),
                        label: "Portal URL".to_owned(),
                        kind: RequestFieldKindDto::Text,
                        required: false,
                    },
                    RequestFieldSpec {
                        name: "api_cert".to_owned(),
                        label: "API Certificate".to_owned(),
                        kind: RequestFieldKindDto::File,
                        required: false,
                    },
                ],
                target_folder_id: None,
                expires: Expiry::days(7),
                password_mode: LinkPassword::Generate,
                max_submissions: 1,
                auto_revoke_on_fulfilled: true,
                link_base: None,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create data request");

    assert!(created.record.pb_collect_link_id.starts_with("rl_"));
    assert_eq!(created.record.status, RequestStatus::Open);
    assert_eq!(created.record.submission_count, 0);
    assert!(created.record.auto_revoke_on_fulfilled);
    assert!(created.generated_password.is_some());

    // URL fragment must have LINK_FLAG_COLLECT set.
    let frag = decode_link_url(created.url.expose_secret()).expect("decode request url");
    assert!(frag.has_flag(LINK_FLAG_COLLECT));
    assert!(frag.has_flag(LINK_FLAG_PASSWORD));

    // Poll with no pending VD submissions succeeds cleanly.
    let initial_poll = svc
        .poll_submissions(TEST_NOW_MS + 1_000)
        .await
        .expect("poll with no submissions");
    assert!(initial_poll.is_empty());

    // Ingest an unwrapped submission (simulating X-Wing unwrap of credentials + inline file).
    let cert_payload = b"VENDOR-SANDBOX-CERT-BYTES".to_vec();
    let ingested = svc
        .ingest_decrypted_submission(
            created.record.id,
            "rs_0123456789abcdef0123456789abcdef",
            Some("Vendor Admin".to_owned()),
            vec![
                SubmittedAnswer {
                    name: "username".to_owned(),
                    value: SubmittedAnswerValue::Text(secret_string(
                        "vendor@sandbox.example".to_owned(),
                    )),
                },
                SubmittedAnswer {
                    name: "password".to_owned(),
                    value: SubmittedAnswerValue::Text(secret_string(
                        "v3nd0r-s3cr3t-pass!".to_owned(),
                    )),
                },
                SubmittedAnswer {
                    name: "url".to_owned(),
                    value: SubmittedAnswerValue::Text(secret_string(
                        "https://portal.sandbox.example/login".to_owned(),
                    )),
                },
                SubmittedAnswer {
                    name: "account_id".to_owned(),
                    value: SubmittedAnswerValue::Text(secret_string("ACCT-9988".to_owned())),
                },
                SubmittedAnswer {
                    name: "api_cert".to_owned(),
                    value: SubmittedAnswerValue::File {
                        name: "sandbox.pem".to_owned(),
                        mime: "application/x-pem-file".to_owned(),
                        bytes: secret_bytes(cert_payload.clone()),
                    },
                },
            ],
            TEST_NOW_MS + 5_000,
            TEST_NOW_MS + 5_000,
        )
        .await
        .expect("ingest decrypted submission");

    // Because max_submissions = 1 and auto_revoke_on_fulfilled = true, request is auto-revoked.
    let listed_reqs = svc.list().expect("list requests");
    assert_eq!(listed_reqs.len(), 1);
    assert_eq!(listed_reqs[0].submission_count, 1);
    assert_eq!(listed_reqs[0].status, RequestStatus::Revoked);
    assert!(listed_reqs[0].revoked_at_ms.is_some());

    // Verify attachment_ref column was populated with a valid sealed BlobRef.
    let sub_row = vault
        .privatebase()
        .query(
            "SELECT attachment_ref FROM data_request_submissions WHERE id = ?1",
            [ingested.id.to_string()],
        )
        .expect("query attachment_ref");
    assert!(
        sub_row.rows[0]
            .get(0)
            .and_then(blob_ref_from_sql_value)
            .is_some(),
        "file answer must be stored as a sealed BlobRef in attachment_ref"
    );

    // Listing submissions reads back from Secret Column + sealed BlobRef losslessly.
    let subs = svc
        .list_submissions(created.record.id)
        .expect("list submissions");
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].id, ingested.id);
    assert_eq!(subs[0].answers.len(), 5);

    // Import submission into `vault_items` as a typed Login item with attachment.
    let imported_meta = svc
        .import_submission_as_item(
            ingested.id,
            ItemType::Login,
            "Vendor Sandbox Portal".to_owned(),
            None,
            TEST_NOW_MS + 10_000,
        )
        .await
        .expect("import submission as Login item");

    assert_eq!(imported_meta.title, "Vendor Sandbox Portal");
    assert_eq!(imported_meta.item_type, ItemType::Login);
    assert_eq!(imported_meta.attachments.len(), 1);
    assert_eq!(imported_meta.attachments[0].file_name, "sandbox.pem");

    // Verify full round-trip through VaultStore::get_item and VaultStore::read_attachment.
    let item = vault
        .get_item(imported_meta.id)
        .await
        .expect("get imported item");
    match &item.payload.content {
        ItemContent::Login(login) => {
            assert_eq!(login.username.as_deref(), Some("vendor@sandbox.example"));
            assert_eq!(
                login.password.as_ref().map(ExposeSecret::expose_secret),
                Some("v3nd0r-s3cr3t-pass!")
            );
            assert_eq!(login.uris.len(), 1);
            assert_eq!(login.uris[0].uri, "https://portal.sandbox.example/login");
        }
        other => panic!("expected Login item, got {other:?}"),
    }
    assert_eq!(item.payload.custom_fields.len(), 1);
    assert_eq!(item.payload.custom_fields[0].name, "account_id");

    let att_bytes = vault
        .read_attachment(imported_meta.id, imported_meta.attachments[0].id)
        .await
        .expect("read imported attachment");
    assert_eq!(att_bytes.expose_secret(), cert_payload.as_slice());

    // Submission now records `imported_item_id`.
    let subs_after = svc
        .list_submissions(created.record.id)
        .expect("list submissions after import");
    assert_eq!(subs_after[0].imported_item_id, Some(imported_meta.id));

    // Revoking with purge = true deletes local submissions too.
    let revoke_report = svc
        .revoke(created.record.id, true, TEST_NOW_MS + 20_000)
        .await
        .expect("revoke with purge");
    assert!(revoke_report.stopped_intake);
    assert!(revoke_report.purged);
    assert!(
        svc.list_submissions(created.record.id)
            .expect("list submissions after purge")
            .is_empty()
    );
}

#[tokio::test]
async fn request_validation_and_secret_redaction() {
    let (_dir, vault) = open_test_vault().await;
    let svc = RequestService::new(&vault);

    let one_field = vec![RequestFieldSpec {
        name: "secret_token".to_owned(),
        label: "Token".to_owned(),
        kind: RequestFieldKindDto::Secret,
        required: true,
    }];

    // Expiry::Never must be rejected.
    let never_err = svc
        .create(
            CreateDataRequest {
                title: "Never Expiring".to_owned(),
                message: None,
                requester_label: None,
                fields: one_field.clone(),
                target_folder_id: None,
                expires: Expiry::Never,
                password_mode: LinkPassword::None,
                max_submissions: 1,
                auto_revoke_on_fulfilled: false,
                link_base: None,
            },
            TEST_NOW_MS,
        )
        .await
        .expect_err("Expiry::Never must fail");
    assert!(matches!(never_err, StoreError::Validation(_)));

    // Expiry > 30 days must be rejected.
    let too_long_err = svc
        .create(
            CreateDataRequest {
                title: "Too Long".to_owned(),
                message: None,
                requester_label: None,
                fields: one_field.clone(),
                target_folder_id: None,
                expires: Expiry::days(31),
                password_mode: LinkPassword::None,
                max_submissions: 1,
                auto_revoke_on_fulfilled: false,
                link_base: None,
            },
            TEST_NOW_MS,
        )
        .await
        .expect_err("expiry > 30 days must fail");
    assert!(matches!(too_long_err, StoreError::Validation(_)));

    // > 16 fields must be rejected.
    let too_many_fields: Vec<RequestFieldSpec> = (0..=LINK_COLLECT_MAX_FIELDS)
        .map(|i| RequestFieldSpec {
            name: format!("field_{i}"),
            label: format!("Field {i}"),
            kind: RequestFieldKindDto::Text,
            required: false,
        })
        .collect();
    let fields_err = svc
        .create(
            CreateDataRequest {
                title: "Too Many Fields".to_owned(),
                message: None,
                requester_label: None,
                fields: too_many_fields,
                target_folder_id: None,
                expires: Expiry::days(7),
                password_mode: LinkPassword::None,
                max_submissions: 1,
                auto_revoke_on_fulfilled: false,
                link_base: None,
            },
            TEST_NOW_MS,
        )
        .await
        .expect_err("> 16 fields must fail");
    assert!(matches!(fields_err, StoreError::Validation(_)));

    // Debug output of answers and created request must strictly redact secrets and URL fragments.
    let created = svc
        .create(
            CreateDataRequest {
                title: "Redaction Test".to_owned(),
                message: None,
                requester_label: None,
                fields: one_field,
                target_folder_id: None,
                expires: Expiry::days(1),
                password_mode: LinkPassword::Generate,
                max_submissions: 1,
                auto_revoke_on_fulfilled: false,
                link_base: None,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create request");

    let created_dbg = format!("{created:?}");
    let url_frag = created
        .url
        .expose_secret()
        .split_once('#')
        .expect("fragment")
        .1;
    assert!(!created_dbg.contains(url_frag));
    if let Some(ref pw) = created.generated_password {
        assert!(!created_dbg.contains(pw.expose_secret()));
    }
    assert!(created_dbg.contains(REDACTED));

    let answer = SubmittedAnswer {
        name: "secret_token".to_owned(),
        value: SubmittedAnswerValue::Text(secret_string("ultra-secret-answer-777".to_owned())),
    };
    let ans_dbg = format!("{answer:?}");
    assert!(!ans_dbg.contains("ultra-secret-answer-777"));
    assert!(ans_dbg.contains(REDACTED));

    let file_answer = SubmittedAnswer {
        name: "keyfile".to_owned(),
        value: SubmittedAnswerValue::File {
            name: "id_ed25519".to_owned(),
            mime: "application/octet-stream".to_owned(),
            bytes: secret_bytes(b"PRIVATE-KEY-SENTINEL-888".to_vec()),
        },
    };
    let file_dbg = format!("{file_answer:?}");
    assert!(!file_dbg.contains("PRIVATE-KEY-SENTINEL-888"));
    assert!(file_dbg.contains(REDACTED));
}
