// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Real end-to-end integration tests for vault security levels (`Standard` vs `CNSA 2.0`),
//! default-on CNSA 2.0 for new vaults, incompatible seat/device refusal until re-enrolled,
//! item re-wrapping, signed handoffs, signed vault export verification (`alg_id 0x02`/`0x12`),
//! and shared-vault stricter-level CRDT convergence.

use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, LoginItem, VaultItem};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use arxiph_crypto::{ItemType, RecipientSecretKey, SecurityLevel, VaultSigningKey};
use arxiph_store::privatebase::{LockConfig, Options, QuickstartKeystore};
use arxiph_store::schema::{merge_rules_for_table, validate_all_synced_tables};
use arxiph_store::{
    ActivityAction, ArxiphVault, EnrolledParticipant, ParticipantKind, StoreError,
    VaultOpenOptions, VaultProfile, VaultStore as _, effective_shared_vault_security_level,
    open_level_handoff_envelope, verify_signed_export,
};

fn test_options(name: &str, key_slot: &str, level: Option<SecurityLevel>) -> VaultOpenOptions {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    let mut opts = VaultOpenOptions::new(name)
        .with_profile(VaultProfile::Desktop)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(pb_opts);
    if let Some(level) = level {
        opts = opts.with_security_level(level);
    }
    opts
}

fn make_login_item(
    vault_id: VaultId,
    seed: u8,
    title: &str,
    username: &str,
    password: &str,
    now_ms: u64,
) -> VaultItem {
    let id = ItemId::new_v7(now_ms, [seed; 10]);
    let metadata = ItemMetadata::new(id, vault_id, ItemType::Login, title, now_ms);
    let payload = ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
        username: Some(username.to_owned()),
        password: Some(SecretString::from(password.to_owned())),
        ..LoginItem::default()
    })));
    let mut item = VaultItem::new(metadata, payload).expect("valid login item");
    item.sync_metadata_from_payload();
    item
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_vault_defaults_to_cnsa2_and_validates_crdt_schema() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("personal.db");

    let vault = ArxiphVault::open(&db_path, test_options("Personal", "cnsa-default", None))
        .await
        .expect("open new vault");

    assert_eq!(
        vault.security_level().expect("read security level"),
        SecurityLevel::Cnsa2
    );

    let validated =
        validate_all_synced_tables(vault.privatebase()).expect("validate all 14 synced tables");
    assert_eq!(validated.len(), 14);

    // Export immediately on the default CNSA 2.0 vault and verify alg_id 0x12.
    let signer = VaultSigningKey::generate(SecurityLevel::Cnsa2).expect("generate ML-DSA-87 key");
    let export = vault
        .export_signed_manifest(&signer, 1_798_588_800_000)
        .expect("export CNSA 2.0 manifest");
    assert_eq!(export.security_level, SecurityLevel::Cnsa2);
    assert_eq!(export.verifying_key.alg_id, 0x12);
    assert_eq!(export.signature.alg_id, 0x12);
    verify_signed_export(&export, &signer.verifying_key(), SecurityLevel::Cnsa2)
        .expect("verify CNSA 2.0 signed export");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn security_level_upgrade_refuses_legacy_participants_then_succeeds_after_reenrol() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("upgrade.db");
    let base_ms = 1_798_588_800_000_u64;

    // 1. Start with a pre-existing Standard vault and populate real items.
    let vault = ArxiphVault::open(
        &db_path,
        test_options(
            "Legacy Standard Vault",
            "cnsa-upgrade",
            Some(SecurityLevel::Standard),
        ),
    )
    .await
    .expect("open Standard vault");
    assert_eq!(vault.security_level().unwrap(), SecurityLevel::Standard);

    let vault_id = vault.vault_id();
    let secret_pw = "super-secret-cnsa2-migration-password-!99";
    let item1 = make_login_item(
        vault_id,
        1,
        "Production Root Login",
        "ops@arxiph.example",
        secret_pw,
        base_ms,
    );
    let item2 = make_login_item(
        vault_id,
        2,
        "Backup Admin",
        "backup@arxiph.example",
        "backup-pass-42",
        base_ms + 1,
    );
    let created = vault
        .put_item(&item1, base_ms)
        .await
        .expect("put first login item");
    let second = vault
        .put_item(&item2, base_ms + 1)
        .await
        .expect("put second login item");

    // 2. Enrol a Standard-only agent seat and a Standard-only secondary device.
    let legacy_seat_sk = RecipientSecretKey::generate().expect("legacy seat X-Wing key");
    let legacy_device_sk = RecipientSecretKey::generate().expect("legacy device X-Wing key");
    let legacy_participants = vec![
        EnrolledParticipant::new(
            "seat-claude-01",
            "Claude Code Seat",
            ParticipantKind::AgentSeat,
            legacy_seat_sk.public_key(),
        ),
        EnrolledParticipant::new(
            "dev-ipad-02",
            "Owner iPad",
            ParticipantKind::Device,
            legacy_device_sk.public_key(),
        ),
    ];

    let cnsa_signer =
        VaultSigningKey::generate(SecurityLevel::Cnsa2).expect("generate CNSA 2.0 signer");

    // 3. Switching to CNSA 2.0 MUST fail and list BOTH incompatible participants without mutating DB.
    let err = vault
        .set_security_level(
            SecurityLevel::Cnsa2,
            &legacy_participants,
            &cnsa_signer,
            base_ms + 100,
        )
        .expect_err("must refuse upgrade while legacy participants are enrolled");
    match err {
        StoreError::IncompatibleParticipants {
            target_level,
            participants,
        } => {
            assert_eq!(target_level, SecurityLevel::Cnsa2);
            assert_eq!(participants.len(), 2);
            assert!(participants.iter().any(|p| p.contains("Claude Code Seat")));
            assert!(participants.iter().any(|p| p.contains("Owner iPad")));
        }
        other => panic!("expected StoreError::IncompatibleParticipants, got {other:?}"),
    }
    assert_eq!(
        vault.security_level().unwrap(),
        SecurityLevel::Standard,
        "failed level change must leave vault on Standard"
    );

    // 4. Re-enrol both the agent seat and secondary device with CNSA 2.0 ML-KEM-1024 (0x02) keys.
    let cnsa_seat_sk = RecipientSecretKey::generate_cnsa2().expect("CNSA 2.0 seat key");
    let cnsa_device_sk = RecipientSecretKey::generate_cnsa2().expect("CNSA 2.0 device key");
    let upgraded_participants = vec![
        EnrolledParticipant::new(
            "seat-claude-01",
            "Claude Code Seat",
            ParticipantKind::AgentSeat,
            cnsa_seat_sk.public_key(),
        ),
        EnrolledParticipant::new(
            "dev-ipad-02",
            "Owner iPad",
            ParticipantKind::Device,
            cnsa_device_sk.public_key(),
        ),
    ];

    // 5. Switch to CNSA 2.0: re-wraps all items, seals ML-KEM-1024 + ML-DSA-87 handoffs.
    let report = vault
        .set_security_level(
            SecurityLevel::Cnsa2,
            &upgraded_participants,
            &cnsa_signer,
            base_ms + 200,
        )
        .expect("upgrade to CNSA 2.0 after re-enrol");

    assert_eq!(report.previous_level, SecurityLevel::Standard);
    assert_eq!(report.new_level, SecurityLevel::Cnsa2);
    assert_eq!(report.previous_key_version, 1);
    assert_eq!(report.new_key_version, 2);
    assert_eq!(report.items_rewrapped, 2);
    assert_eq!(report.wrap_alg_id, 0x02);
    assert_eq!(report.signature_alg_id, 0x12);
    assert_eq!(report.handoff_envelopes.len(), 2);

    assert_eq!(vault.security_level().unwrap(), SecurityLevel::Cnsa2);

    // 6. Both the agent seat and the enrolled device verify ML-DSA-87 and unwrap ML-KEM-1024.
    let seat_env = &report.handoff_envelopes[0];
    let device_env = &report.handoff_envelopes[1];
    assert_eq!(seat_env.alg_id, 0x02);
    assert_eq!(seat_env.signature_alg_id, 0x12);
    assert_eq!(device_env.alg_id, 0x02);
    assert_eq!(device_env.signature_alg_id, 0x12);

    let cnsa_issuer_vk = cnsa_signer.verifying_key();
    let seat_vik = open_level_handoff_envelope(
        seat_env,
        &cnsa_seat_sk,
        &cnsa_issuer_vk,
        SecurityLevel::Cnsa2,
    )
    .expect("seat unwraps CNSA 2.0 key");
    let device_vik = open_level_handoff_envelope(
        device_env,
        &cnsa_device_sk,
        &cnsa_issuer_vk,
        SecurityLevel::Cnsa2,
    )
    .expect("device unwraps CNSA 2.0 key");
    assert_eq!(seat_vik, device_vik);

    // Legacy X-Wing key cannot open CNSA 2.0 handoff; tampered handoff fails closed.
    assert!(
        open_level_handoff_envelope(
            seat_env,
            &legacy_seat_sk,
            &cnsa_issuer_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );
    let mut tampered_env = seat_env.clone();
    tampered_env.key_version = 99;
    assert!(
        open_level_handoff_envelope(
            &tampered_env,
            &cnsa_seat_sk,
            &cnsa_issuer_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );

    // 7. Re-wrapped items remain readable with exact decrypted secret values.
    let loaded = vault
        .get_item(created.id)
        .await
        .expect("read re-wrapped item");
    match loaded.payload.content {
        ItemContent::Login(login) => {
            assert_eq!(login.username.as_deref(), Some("ops@arxiph.example"));
            assert_eq!(
                login.password.as_ref().map(|p| p.expose_secret()),
                Some(secret_pw)
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }
    let loaded_second = vault
        .get_item(second.id)
        .await
        .expect("read second re-wrapped item");
    assert_eq!(loaded_second.metadata.title, "Backup Admin");

    // 8. Export signed manifest and verify alg_id == 0x12 (ML-DSA-87) + tamper rejection.
    let export = vault
        .export_signed_manifest(&cnsa_signer, base_ms + 300)
        .expect("export CNSA 2.0 manifest");
    assert_eq!(export.security_level, SecurityLevel::Cnsa2);
    assert_eq!(export.key_version, 2);
    assert_eq!(export.item_count, 2);
    assert_eq!(export.verifying_key.alg_id, 0x12);
    assert_eq!(export.signature.alg_id, 0x12);
    verify_signed_export(&export, &cnsa_issuer_vk, SecurityLevel::Cnsa2)
        .expect("verify CNSA 2.0 export signature");

    let mut tampered_export = export.clone();
    tampered_export.item_count = 999;
    assert!(verify_signed_export(&tampered_export, &cnsa_issuer_vk, SecurityLevel::Cnsa2).is_err());

    // Standard signer cannot sign a CNSA 2.0 vault export.
    let std_signer = VaultSigningKey::generate(SecurityLevel::Standard).unwrap();
    assert!(
        vault
            .export_signed_manifest(&std_signer, base_ms + 400)
            .is_err()
    );

    // 9. Activity event recorded cleanly with zero secret leakage.
    let events = vault.list_activity(20).await.expect("list activity");
    let level_event = events
        .iter()
        .find(|e| e.action == ActivityAction::SecurityLevelChanged)
        .expect("security_level_changed activity recorded");
    assert!(level_event.detail_json.contains("cnsa_2_0"));
    assert!(!level_event.detail_json.contains(secret_pw));
}

#[test]
fn shared_vault_resolves_to_stricter_security_level_and_crdt_rank_prefers_cnsa2() {
    assert_eq!(
        effective_shared_vault_security_level(&[]),
        SecurityLevel::Cnsa2
    );
    assert_eq!(
        effective_shared_vault_security_level(&[SecurityLevel::Standard]),
        SecurityLevel::Standard
    );
    assert_eq!(
        effective_shared_vault_security_level(&[SecurityLevel::Standard, SecurityLevel::Cnsa2]),
        SecurityLevel::Cnsa2
    );
    assert_eq!(
        effective_shared_vault_security_level(&[SecurityLevel::Cnsa2, SecurityLevel::Standard]),
        SecurityLevel::Cnsa2
    );

    // Verify `vault_meta.security_level` CRDT merge rule is declared as Ranked with `cnsa_2_0` > `standard`.
    let rules = merge_rules_for_table("vault_meta").expect("vault_meta merge rules");
    let debug_rules = format!("{rules:?}");
    assert!(
        debug_rules.contains("security_level") && debug_rules.contains("cnsa_2_0"),
        "expected Ranked security_level rule in vault_meta: {debug_rules}"
    );
}

#[test]
fn probe_private_base_pq_posture_reflects_pinned_sdk_capabilities() {
    let posture = arxiph_store::probe_private_base_pq_posture();
    assert_eq!(
        posture.ratchet_frame_pq,
        arxiph_crypto::sealed_envelope::message_frame::MESSAGE_FRAME_SIG_LEN
            > arxiph_crypto::ED25519_SIGNATURE_LEN
    );
    // At Private Base pin 054458ec:
    // - Share message ratchet per-frame signatures remain 64-byte Ed25519 (approved named exception).
    // - Relay wire v6 (HelloV6 hybrid peer proofs) + PQ-only X25519MLKEM768 TLS 1.3 on relay,
    //   Virtual Device, and first-party HTTP are active and probed live from the SDK.
    // - Peer-to-peer iroh transport enforces PQ-only X25519MLKEM768 QUIC TLS 1.3.
    assert!(!posture.ratchet_frame_pq);
    assert!(posture.relay_strict_pq_handshake);
    assert!(posture.iroh_strict_pq_transport);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cnsa2_and_require_pq_transport_refuse_plaintext_sync_endpoints() {
    use arxiph_store::validate_sync_transport_policy;

    // 1. CNSA 2.0 refuses non-loopback plaintext relay & Virtual Device URLs.
    let remote_plain_relay = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(true)
        .relay("tcp://relay.example.com:7443");
    assert!(
        validate_sync_transport_policy(SecurityLevel::Cnsa2, false, &remote_plain_relay).is_err(),
        "CNSA 2.0 must refuse non-loopback plaintext relay URLs"
    );

    let remote_plain_vd = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(true)
        .virtual_device("tcp://vd.example.com:7444");
    assert!(
        validate_sync_transport_policy(SecurityLevel::Cnsa2, false, &remote_plain_vd).is_err(),
        "CNSA 2.0 must refuse non-loopback plaintext Virtual Device URLs"
    );

    // 2. CNSA 2.0 accepts TLS relay & Virtual Device endpoints (and loopback dev plaintext unless
    //    `require_pq_transport` is enabled).
    let tls_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(true)
        .relay("tls://relay.example.com:7443")
        .virtual_device("tls://vd.example.com:7444");
    validate_sync_transport_policy(SecurityLevel::Cnsa2, true, &tls_opts)
        .expect("tls:// relay and VD endpoints satisfy strict PQ transport policy");

    let loopback_plain_relay = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(true)
        .relay("tcp://127.0.0.1:7443");
    validate_sync_transport_policy(SecurityLevel::Cnsa2, false, &loopback_plain_relay)
        .expect("loopback dev relay remains permitted when require_pq_transport is false");

    // 3. Explicit `require_pq_transport = true` refuses plaintext even on loopback, both directly
    //    and via `ArxiphVault::open` before any socket is dialed.
    assert!(
        validate_sync_transport_policy(SecurityLevel::Cnsa2, true, &loopback_plain_relay).is_err(),
        "require_pq_transport must refuse loopback plaintext relay URLs"
    );

    let loopback_plain_vd = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(true)
        .virtual_device("tcp://127.0.0.1:7444");
    assert!(
        validate_sync_transport_policy(SecurityLevel::Standard, true, &loopback_plain_vd).is_err(),
        "require_pq_transport must refuse loopback plaintext Virtual Device URLs"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("strict-pq-refuse.db");
    let opts = VaultOpenOptions::new("Strict PQ Vault")
        .with_profile(VaultProfile::Desktop)
        .with_security_level(SecurityLevel::Cnsa2)
        .with_require_pq_transport(true)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(
            Options::new()
                .keystore(QuickstartKeystore::InMemoryTest)
                .key_slot("strict-pq-refuse")
                .network_enabled(true)
                .lan_discovery(false)
                .ephemeral(true)
                .relay("tcp://127.0.0.1:17443"),
        );
    let open_err = ArxiphVault::open(&db_path, opts).await.expect_err(
        "ArxiphVault::open must fail closed on plaintext relay under require_pq_transport",
    );
    assert!(
        matches!(open_err, StoreError::Validation(_)),
        "expected StoreError::Validation, got {open_err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cnsa2_upgrade_blocks_downgrade_checks_unenrolled_persists_handoffs_and_is_atomic() {
    use arxiph_crypto::secret::secret_bytes;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("atomic-upgrade.db");
    let base_ms = 1_798_588_800_000_u64;

    let vault = ArxiphVault::open(
        &db_path,
        test_options("Upgrade", "cnsa-atomic", Some(SecurityLevel::Standard)),
    )
    .await
    .expect("open Standard vault");

    let item = make_login_item(
        vault.vault_id(),
        9,
        "Root SSH",
        "admin@example.com",
        "atomic-secret-pw",
        base_ms,
    );
    let meta = vault.put_item(&item, base_ms).await.expect("put item");
    let att_data = b"encrypted-ssh-cert-payload";
    let att = vault
        .put_attachment(
            meta.id,
            "id_ed25519.pub",
            Some("text/plain"),
            &secret_bytes(att_data.to_vec()),
            base_ms + 1,
        )
        .await
        .expect("put attachment");

    // 1. Desktop-style participant collection MUST fail closed for an unenrolled active seat
    //    instead of fabricating dummy target_level keys.
    let unenrolled = vault
        .collect_enrolled_participants(&[(
            "seat-unregistered".to_owned(),
            "Unregistered Seat".to_owned(),
        )])
        .expect("collect participants");
    let cnsa_signer = vault
        .load_or_create_signing_key(SecurityLevel::Cnsa2, base_ms + 5)
        .expect("load persistent CNSA 2.0 signer");
    let cnsa_signer_again = vault
        .load_or_create_signing_key(SecurityLevel::Cnsa2, base_ms + 6)
        .expect("reload identical persistent signer");
    assert_eq!(
        cnsa_signer.verifying_key(),
        cnsa_signer_again.verifying_key(),
        "signing key must persist across calls instead of being ephemeral"
    );

    assert!(matches!(
        vault.set_security_level(
            SecurityLevel::Cnsa2,
            &unenrolled,
            &cnsa_signer,
            base_ms + 10
        ),
        Err(StoreError::IncompatibleParticipants { .. })
    ));
    assert_eq!(vault.security_level().unwrap(), SecurityLevel::Standard);

    // 2. Register a real CNSA 2.0 participant key, then upgrade cleanly.
    let seat_sk = RecipientSecretKey::generate_cnsa2().expect("seat ML-KEM-1024 key");
    vault
        .register_participant(
            &EnrolledParticipant::new(
                "seat-unregistered",
                "Registered CNSA Seat",
                ParticipantKind::AgentSeat,
                seat_sk.public_key(),
            ),
            base_ms + 15,
        )
        .expect("register participant");
    let collected = vault
        .collect_enrolled_participants(&[(
            "seat-unregistered".to_owned(),
            "Registered CNSA Seat".to_owned(),
        )])
        .expect("collect registered participants");
    let report = vault
        .set_security_level(SecurityLevel::Cnsa2, &collected, &cnsa_signer, base_ms + 20)
        .expect("upgrade to CNSA 2.0");
    assert_eq!(report.new_level, SecurityLevel::Cnsa2);
    assert_eq!(report.new_key_version, 2);

    // 3. Handoff envelopes are persisted in vault_key_handoffs (not dropped) and open cleanly.
    let handoffs = vault
        .list_key_handoffs(Some(2))
        .expect("list persisted handoffs");
    assert_eq!(handoffs.len(), 1);
    assert_eq!(handoffs[0].security_level, SecurityLevel::Cnsa2);
    assert_eq!(handoffs[0].wrap_alg_id, 0x02);
    assert_eq!(handoffs[0].signature_alg_id, 0x12);
    let stored_env = vault
        .read_level_handoff_envelope(&handoffs[0].handoff_id)
        .expect("read persisted handoff");
    assert_eq!(stored_env, report.handoff_envelopes[0]);
    let _vik = open_level_handoff_envelope(
        &stored_env,
        &seat_sk,
        &cnsa_signer.verifying_key(),
        SecurityLevel::Cnsa2,
    )
    .expect("open persisted handoff");

    // 4. Attachments remain readable after VaultItemKey rotation (wrapped_file_key re-wrapped).
    let reopened_att = vault
        .read_attachment(meta.id, att.id)
        .await
        .expect("attachment readable after security-level upgrade");
    assert_eq!(reopened_att.expose_secret(), att_data);

    // 5. Downgrading CNSA 2.0 -> Standard MUST fail closed without mutating state.
    let std_signer = vault
        .load_or_create_signing_key(SecurityLevel::Standard, base_ms + 30)
        .expect("load Standard signer");
    assert!(matches!(
        vault.set_security_level(
            SecurityLevel::Standard,
            &collected,
            &std_signer,
            base_ms + 40
        ),
        Err(StoreError::Validation(_))
    ));
    assert_eq!(vault.security_level().unwrap(), SecurityLevel::Cnsa2);

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_security_level_is_atomic_and_rolls_back_all_items_on_mid_tx_failure() {
    use arxiph_crypto::secret::secret_bytes;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("atomic-rollback.db");
    let base_ms = 1_798_588_800_000_u64;

    let vault = ArxiphVault::open(
        &db_path,
        test_options(
            "Atomic Rollback",
            "cnsa-rollback",
            Some(SecurityLevel::Standard),
        ),
    )
    .await
    .expect("open Standard vault");

    let item1 = make_login_item(
        vault.vault_id(),
        11,
        "Primary Bank",
        "owner@bank.example",
        "rollback-secret-one",
        base_ms,
    );
    let item2 = make_login_item(
        vault.vault_id(),
        12,
        "Secondary Vault",
        "owner@second.example",
        "rollback-secret-two",
        base_ms + 1,
    );
    let m1 = vault.put_item(&item1, base_ms).await.expect("put item1");
    let m2 = vault
        .put_item(&item2, base_ms + 1)
        .await
        .expect("put item2");
    let att_bytes = b"rollback-attachment-content";
    let att = vault
        .put_attachment(
            m1.id,
            "recovery.txt",
            Some("text/plain"),
            &secret_bytes(att_bytes.to_vec()),
            base_ms + 2,
        )
        .await
        .expect("put attachment");

    let seat_sk = RecipientSecretKey::generate_cnsa2().expect("CNSA 2.0 seat key");
    let participants = vec![EnrolledParticipant::new(
        "seat-atomic",
        "Atomic Seat",
        ParticipantKind::AgentSeat,
        seat_sk.public_key(),
    )];
    let cnsa_signer =
        VaultSigningKey::generate(SecurityLevel::Cnsa2).expect("generate CNSA 2.0 signer");

    // Force an abort right as vault_meta is updated AFTER vault_items and item_attachments
    // have already been updated inside the transaction.
    vault
        .privatebase()
        .execute(
            "CREATE TRIGGER fail_vault_meta_update \
             BEFORE UPDATE ON vault_meta \
             BEGIN \
                 SELECT RAISE(ABORT, 'simulated mid-rotation crash'); \
             END",
            (),
        )
        .expect("install abort trigger");

    let err = vault
        .set_security_level(
            SecurityLevel::Cnsa2,
            &participants,
            &cnsa_signer,
            base_ms + 50,
        )
        .expect_err("mid-transaction failure must abort set_security_level");
    let _ = err;

    vault
        .privatebase()
        .execute("DROP TRIGGER fail_vault_meta_update", ())
        .expect("drop abort trigger");

    // Rollback invariant: vault_meta stays Standard, zero handoffs were persisted, and EVERY
    // item and attachment still decrypts cleanly under the original VaultItemKey.
    assert_eq!(vault.security_level().unwrap(), SecurityLevel::Standard);
    assert!(
        vault
            .list_key_handoffs(None)
            .expect("list handoffs")
            .is_empty(),
        "failed atomic transaction must not persist partial handoffs"
    );

    let loaded1 = vault.get_item(m1.id).await.expect("item1 still readable");
    let loaded2 = vault.get_item(m2.id).await.expect("item2 still readable");
    assert_eq!(loaded1.metadata.key_version, 1);
    assert_eq!(loaded2.metadata.key_version, 1);
    match loaded1.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(|p| p.expose_secret()),
                Some("rollback-secret-one")
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }
    match loaded2.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(|p| p.expose_secret()),
                Some("rollback-secret-two")
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }
    let att_reopened = vault
        .read_attachment(m1.id, att.id)
        .await
        .expect("attachment still readable after rollback");
    assert_eq!(att_reopened.expose_secret(), att_bytes);

    // Once the fault is cleared, the upgrade succeeds cleanly.
    let report = vault
        .set_security_level(
            SecurityLevel::Cnsa2,
            &participants,
            &cnsa_signer,
            base_ms + 60,
        )
        .expect("upgrade succeeds cleanly after rollback");
    assert_eq!(report.new_level, SecurityLevel::Cnsa2);
    assert_eq!(report.items_rewrapped, 2);

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_signed_handoff_and_export_and_level_downgrade_fail_closed() {
    use arxiph_crypto::{VaultKey, derive_vault_item_key};
    use arxiph_store::seal_level_handoff_envelope;

    let vault_id = VaultId::new_v7(1_798_588_800_000, [0x42; 10]);
    let legit_cnsa_signer = VaultSigningKey::generate(SecurityLevel::Cnsa2).unwrap();
    let legit_cnsa_vk = legit_cnsa_signer.verifying_key();
    let attacker_cnsa_signer = VaultSigningKey::generate(SecurityLevel::Cnsa2).unwrap();
    let victim_cnsa_sk = RecipientSecretKey::generate_cnsa2().unwrap();
    let attacker_vik = derive_vault_item_key(&VaultKey::from_bytes([0xde; 32]), vault_id.as_uuid());

    // 1. Forged self-signed CNSA 2.0 handoff envelope MUST fail closed against pinned issuer key.
    let forged_handoff = seal_level_handoff_envelope(
        SecurityLevel::Cnsa2,
        vault_id,
        2,
        "seat-victim-01",
        &victim_cnsa_sk.public_key(),
        &attacker_vik,
        &attacker_cnsa_signer,
    )
    .expect("attacker seals self-signed handoff");
    assert!(
        open_level_handoff_envelope(
            &forged_handoff,
            &victim_cnsa_sk,
            &legit_cnsa_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err(),
        "self-signed handoff from unpinned attacker key must fail closed"
    );

    // 2. Security-level downgrade (Standard handoff presented to a CNSA 2.0 verifier) MUST fail closed.
    let std_signer = VaultSigningKey::generate(SecurityLevel::Standard).unwrap();
    let std_vk = std_signer.verifying_key();
    let victim_std_sk = RecipientSecretKey::generate().unwrap();
    let std_handoff = seal_level_handoff_envelope(
        SecurityLevel::Standard,
        vault_id,
        2,
        "seat-victim-01",
        &victim_std_sk.public_key(),
        &attacker_vik,
        &std_signer,
    )
    .expect("seal Standard handoff");
    assert!(
        open_level_handoff_envelope(&std_handoff, &victim_std_sk, &std_vk, SecurityLevel::Cnsa2,)
            .is_err(),
        "Standard handoff must be rejected when expected_min_level is CNSA 2.0"
    );

    // 3. Forged self-signed SignedVaultExport and Standard-downgraded export MUST fail closed.
    let dir = tempfile::tempdir().expect("tempdir");
    let cnsa_vault = ArxiphVault::open(
        dir.path().join("cnsa.db"),
        test_options("CNSA Vault", "a5-cnsa", Some(SecurityLevel::Cnsa2)),
    )
    .await
    .expect("open CNSA vault");
    let forged_export = cnsa_vault
        .export_signed_manifest(&attacker_cnsa_signer, 1_798_588_800_500)
        .expect("attacker signs export");
    assert!(
        verify_signed_export(&forged_export, &legit_cnsa_vk, SecurityLevel::Cnsa2).is_err(),
        "self-signed export from unpinned attacker key must fail closed"
    );

    let std_vault = ArxiphVault::open(
        dir.path().join("std.db"),
        test_options("Standard Vault", "a5-std", Some(SecurityLevel::Standard)),
    )
    .await
    .expect("open Standard vault");
    let std_export = std_vault
        .export_signed_manifest(&std_signer, 1_798_588_800_600)
        .expect("sign Standard export");
    assert!(
        verify_signed_export(&std_export, &std_vk, SecurityLevel::Cnsa2).is_err(),
        "Standard export must be rejected when expected_min_level is CNSA 2.0"
    );
    verify_signed_export(&std_export, &std_vk, SecurityLevel::Standard)
        .expect("Standard export verifies when pinned key and Standard minimum match");

    std_vault.close().await;
    cnsa_vault.close().await;
}
