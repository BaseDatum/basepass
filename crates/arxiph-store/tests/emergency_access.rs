// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Post-Quantum Emergency Access (`T40`, Seam W4-S4):
//! - CRDT schema validation of `emergency_access_grants` + `Ranked` merge rule + secret column
//! - Wait-period bounds enforcement (`1h..=30d`), early release refusal, and wait-period expiry
//! - Owner early approval, owner rejection, and owner revocation (wiping stored envelopes)
//! - Level-polymorphic PQ envelopes (`ML-KEM-1024` + `ML-DSA-87` on CNSA 2.0, `X-Wing` +
//!   `ML-DSA-65 + Ed25519` on Standard) and refusal of classical/hybrid downgrade on CNSA 2.0
//! - Secret redaction in `Debug` output and metadata-only `activity_events`

use arxiph_crypto::recipient::RecipientSecretKey;
use arxiph_crypto::secret::{ExposeSecret, REDACTED, SecretString};
use arxiph_crypto::signature::{ML_DSA_65_SIGNATURE_LEN, VaultSigningKey};
use arxiph_crypto::{CryptoError, SecurityLevel, VaultKey, derive_vault_item_key};
use arxiph_store::emergency::{
    DEFAULT_EMERGENCY_WAIT_SECS, EMERGENCY_ACCESS_TABLE, EMERGENCY_GRANT_STATUS_RANK_ORDER,
    EMERGENCY_SEALED_ENVELOPE_COLUMN, EMERGENCY_WRAP_ALG_MLKEM1024_V2, EMERGENCY_WRAP_ALG_XWING_V1,
    EmergencyAccessLevel, EmergencyAccessManager, EmergencyGrantStatus, EmergencyRecoverySecret,
    MAX_EMERGENCY_WAIT_SECS, MIN_EMERGENCY_WAIT_SECS, emergency_access_merge_rules,
    sign_emergency_transition, validate_emergency_access_table, verify_emergency_transition,
};
use arxiph_store::{
    ActivityAction, ArxiphVault, StoreError, VaultOpenOptions, VaultProfile, VaultStore as _,
};
use crdt_merge::{ColumnMergeRule, RankTable, SqlValue};
use privatebase::{LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;

fn offline_options(name: &str, key_slot: &str) -> VaultOpenOptions {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot(key_slot)
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    VaultOpenOptions::new(name)
        .with_profile(VaultProfile::Desktop)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(pb_opts)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_access_schema_passes_crdt_validation_and_declares_secret_column() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "t40-schema"),
    )
    .await
    .expect("open personal vault");

    let mgr = EmergencyAccessManager::new(&vault);
    mgr.ensure_schema().expect("ensure emergency schema");
    mgr.ensure_schema()
        .expect("ensure emergency schema must be idempotent");

    // Core schema::SYNCED_TABLES remains untouched (14 tables).
    assert_eq!(ArxiphVault::schema_tables().len(), 14);

    // Table satisfies all 9 Private Base CRDT rules.
    let validated = validate_emergency_access_table(vault.privatebase())
        .expect("emergency_access_grants must satisfy validate_table_for_sync");
    assert_eq!(validated.table_name, EMERGENCY_ACCESS_TABLE);
    assert_eq!(validated.pk_columns, vec!["grant_id".to_owned()]);

    // Merge rules match contract (Ranked status + Max timestamps).
    let db = vault.privatebase().database().expect("database handle");
    let rules = db
        .column_merge_rules(EMERGENCY_ACCESS_TABLE)
        .expect("emergency_access_grants merge rules");
    let expected_rank = RankTable::new(EMERGENCY_GRANT_STATUS_RANK_ORDER).expect("rank table");
    assert_eq!(
        rules.rule_for("status"),
        ColumnMergeRule::Ranked(expected_rank)
    );
    assert_eq!(rules.rule_for("confirmed_at_ms"), ColumnMergeRule::Max);
    assert_eq!(rules.rule_for("requested_at_ms"), ColumnMergeRule::Max);
    assert_eq!(
        rules.rule_for("request_expires_at_ms"),
        ColumnMergeRule::Max
    );
    assert_eq!(rules.rule_for("resolved_at_ms"), ColumnMergeRule::Max);
    assert_eq!(rules.rule_for("has_sealed_envelope"), ColumnMergeRule::Lww);

    // sealed_envelope_secret is declared as a Private Base secret column.
    let secrets = vault
        .privatebase()
        .list_secret_columns()
        .expect("list secret columns");
    assert!(
        secrets
            .get(EMERGENCY_ACCESS_TABLE)
            .is_some_and(|cols| cols.contains(EMERGENCY_SEALED_ENVELOPE_COLUMN)),
        "sealed_envelope_secret must be declared as a secret column"
    );

    drop(db);
    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_access_wait_period_bounds_and_full_expiry_release_flow() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "t40-flow"),
    )
    .await
    .expect("open vault");

    let mgr = EmergencyAccessManager::new(&vault);
    mgr.ensure_schema().expect("ensure schema");

    let t0 = 1_767_052_800_000_u64;

    // Wait-period bounds enforcement (1h..=30d).
    assert!(matches!(
        mgr.invite_guardian(
            "alice@example.com",
            "Alice",
            EmergencyAccessLevel::Takeover,
            MIN_EMERGENCY_WAIT_SECS - 1,
            t0
        ),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        mgr.invite_guardian(
            "alice@example.com",
            "Alice",
            EmergencyAccessLevel::Takeover,
            MAX_EMERGENCY_WAIT_SECS + 1,
            t0
        ),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        mgr.invite_guardian(
            "   ",
            "Alice",
            EmergencyAccessLevel::Takeover,
            DEFAULT_EMERGENCY_WAIT_SECS,
            t0
        ),
        Err(StoreError::Validation(_))
    ));

    // Invite guardian with 1-hour waiting period.
    let invited = mgr
        .invite_guardian(
            "alice@example.com",
            "Alice (Spouse)",
            EmergencyAccessLevel::Takeover,
            MIN_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite guardian");
    assert_eq!(invited.status, EmergencyGrantStatus::Invited);
    assert!(!invited.has_sealed_envelope);
    assert_eq!(invited.wait_period_secs, MIN_EMERGENCY_WAIT_SECS);

    // Prepare CNSA 2.0 ML-KEM-1024 guardian keypair and ML-DSA-87 signing keys (default vault level).
    let guardian_sk = RecipientSecretKey::from_seed_cnsa2(&[0x11; 32]);
    let guardian_pk = guardian_sk.public_key();
    let grantor_sign_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x21; 32])
            .expect("grantor signing key");
    let grantor_vk = grantor_sign_sk.verifying_key();
    let guardian_sign_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x31; 32])
            .expect("guardian signing key");
    let guardian_vk = guardian_sign_sk.verifying_key();

    let vik = derive_vault_item_key(
        &VaultKey::from_bytes([0x5a; 32]),
        vault.vault_id().as_uuid(),
    );
    let kit_words =
        "abandon ability able about above absent absorb abstract absurd abuse access accident";
    let share_hint = "privatebase://share/v1/recovery-hint";
    let secret = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::Takeover,
        vault_item_key: vik.clone(),
        recovery_kit_words: Some(SecretString::from(kit_words)),
        vault_share_hint: Some(SecretString::from(share_hint)),
    };

    // Debug output of EmergencyRecoverySecret must redact all secret fields.
    let dbg = format!("{secret:?}");
    assert!(dbg.contains(REDACTED));
    assert!(!dbg.contains(kit_words));
    assert!(!dbg.contains(share_hint));

    // Confirm guardian and seal CNSA 2.0 ML-KEM-1024 envelope.
    let t_confirm = t0 + 5_000;
    let confirmed = mgr
        .confirm_guardian_and_seal(
            invited.grant_id,
            &guardian_pk,
            &guardian_vk,
            &secret,
            &grantor_sign_sk,
            t_confirm,
        )
        .expect("confirm and seal");
    assert_eq!(confirmed.status, EmergencyGrantStatus::Confirmed);
    assert_eq!(confirmed.confirmed_at_ms, Some(t_confirm));
    assert!(confirmed.has_sealed_envelope);

    // Release before recovery request MUST fail closed.
    assert!(matches!(
        mgr.release_envelope(invited.grant_id, t_confirm + 10_000),
        Err(StoreError::Validation(_))
    ));

    // Guardian signs and submits recovery request.
    let t_req = t_confirm + 10_000;
    let req_transition = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        invited.grant_id,
        "request",
        "alice@example.com",
        t_req,
        &guardian_sign_sk,
    )
    .expect("sign recovery request");
    verify_emergency_transition(&req_transition, SecurityLevel::Cnsa2)
        .expect("verify transition");

    let requested = mgr
        .submit_recovery_request(&req_transition, t_req)
        .expect("submit recovery request");
    assert_eq!(requested.status, EmergencyGrantStatus::RecoveryRequested);
    assert_eq!(requested.requested_at_ms, Some(t_req));
    let expires_at = t_req + MIN_EMERGENCY_WAIT_SECS * 1_000;
    assert_eq!(requested.request_expires_at_ms, Some(expires_at));

    // One millisecond before waiting period expiry: neither evaluate nor release approves.
    let before_expiry = expires_at - 1;
    assert!(
        mgr.evaluate_wait_periods(before_expiry)
            .expect("evaluate before expiry")
            .is_empty()
    );
    assert!(matches!(
        mgr.release_envelope(invited.grant_id, before_expiry),
        Err(StoreError::Validation(_))
    ));

    // At exact expiry: wait-period evaluation transitions to Approved.
    let approved = mgr
        .evaluate_wait_periods(expires_at)
        .expect("evaluate at expiry");
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0].grant_id, invited.grant_id);
    assert_eq!(approved[0].status, EmergencyGrantStatus::Approved);

    // Release PQ sealed envelope and mark grant Completed.
    let envelope = mgr
        .release_envelope(invited.grant_id, expires_at + 100)
        .expect("release approved envelope");
    assert_eq!(envelope.alg_id, EMERGENCY_WRAP_ALG_MLKEM1024_V2);
    assert_eq!(envelope.signature_alg_id, 0x12);
    assert_eq!(envelope.security_level, SecurityLevel::Cnsa2);
    assert_eq!(envelope.grant_id, invited.grant_id);
    assert_eq!(envelope.vault_id, vault.vault_id());

    let listed = mgr.list_grants().expect("list grants");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].status, EmergencyGrantStatus::Completed);

    // Offline guardian verification & ML-KEM-1024 decryption recovers exact secret material.
    let opened = EmergencyAccessManager::open_emergency_envelope(
        &envelope,
        &guardian_sk,
        &grantor_vk,
        SecurityLevel::Cnsa2,
    )
    .expect("guardian opens PQ envelope offline");
    assert_eq!(opened.vault_id, vault.vault_id());
    assert_eq!(opened.access_level, EmergencyAccessLevel::Takeover);
    assert_eq!(opened.vault_item_key, vik);
    assert_eq!(
        opened
            .recovery_kit_words
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some(kit_words)
    );
    assert_eq!(
        opened
            .vault_share_hint
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some(share_hint)
    );

    // Verify metadata-only activity events were recorded for all lifecycle milestones.
    let activity = vault.list_activity(20).await.expect("list activity");
    assert!(
        activity
            .iter()
            .any(|e| e.action == ActivityAction::EmergencyAccessRequested)
    );
    assert!(
        activity
            .iter()
            .any(|e| e.action == ActivityAction::EmergencyAccessResolved)
    );
    assert!(
        activity
            .iter()
            .any(|e| e.action == ActivityAction::EmergencyAccessCompleted)
    );
    for ev in &activity {
        assert!(!ev.detail_json.contains(kit_words));
        assert!(!ev.detail_json.contains(share_hint));
    }

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_access_early_approval_and_view_only_enforcement() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "t40-early"),
    )
    .await
    .expect("open vault");

    let mgr = EmergencyAccessManager::new(&vault);
    mgr.ensure_schema().expect("ensure schema");

    let t0 = 1_767_052_800_000_u64;
    let invited = mgr
        .invite_guardian(
            "bob@example.com",
            "Bob (Attorney)",
            EmergencyAccessLevel::ViewOnly,
            DEFAULT_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite view_only guardian");

    let guardian_sk = RecipientSecretKey::from_seed_cnsa2(&[0x41; 32]);
    let grantor_sign_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x42; 32])
            .expect("grantor key");
    let grantor_vk = grantor_sign_sk.verifying_key();
    let guardian_sign_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x44; 32])
            .expect("guardian key");
    let guardian_vk = guardian_sign_sk.verifying_key();

    let vik = derive_vault_item_key(
        &VaultKey::from_bytes([0x6b; 32]),
        vault.vault_id().as_uuid(),
    );

    // ViewOnly grant MUST reject takeover recovery_kit_words.
    let bad_view_secret = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::ViewOnly,
        vault_item_key: vik.clone(),
        recovery_kit_words: Some(SecretString::from("should not be allowed in view_only")),
        vault_share_hint: None,
    };
    assert!(matches!(
        mgr.confirm_guardian_and_seal(
            invited.grant_id,
            &guardian_sk.public_key(),
            &guardian_vk,
            &bad_view_secret,
            &grantor_sign_sk,
            t0 + 1_000,
        ),
        Err(StoreError::Validation(_))
    ));

    let view_secret = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::ViewOnly,
        vault_item_key: vik.clone(),
        recovery_kit_words: None,
        vault_share_hint: Some(SecretString::from("privatebase://share/v1/view-only")),
    };
    mgr.confirm_guardian_and_seal(
        invited.grant_id,
        &guardian_sk.public_key(),
        &guardian_vk,
        &view_secret,
        &grantor_sign_sk,
        t0 + 1_000,
    )
    .expect("confirm view_only");

    let req = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        invited.grant_id,
        "request",
        "bob@example.com",
        t0 + 2_000,
        &guardian_sign_sk,
    )
    .expect("sign request");
    mgr.submit_recovery_request(&req, t0 + 2_000)
        .expect("submit request");

    // Owner approves immediately, bypassing the 7-day wait period.
    let approved = mgr
        .approve_recovery_request_early(invited.grant_id, t0 + 3_000)
        .expect("approve early");
    assert_eq!(approved.status, EmergencyGrantStatus::Approved);
    assert_eq!(approved.resolved_at_ms, Some(t0 + 3_000));

    let env = mgr
        .release_envelope(invited.grant_id, t0 + 3_500)
        .expect("release immediately after early approval");
    let opened = EmergencyAccessManager::open_emergency_envelope(
        &env,
        &guardian_sk,
        &grantor_vk,
        SecurityLevel::Cnsa2,
    )
    .expect("open view_only envelope");
    assert_eq!(opened.access_level, EmergencyAccessLevel::ViewOnly);
    assert_eq!(opened.vault_item_key, vik);
    assert!(opened.recovery_kit_words.is_none());

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_access_reject_and_revoke_wipe_envelopes_and_block_release() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "t40-reject-revoke"),
    )
    .await
    .expect("open vault");

    let mgr = EmergencyAccessManager::new(&vault);
    mgr.ensure_schema().expect("ensure schema");

    let t0 = 1_767_052_800_000_u64;
    let grantor_sign_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x51; 32])
            .expect("grantor key");
    let guardian_sk = RecipientSecretKey::from_seed_cnsa2(&[0x53; 32]);
    let guardian_sign_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x54; 32])
            .expect("guardian key");
    let guardian_vk = guardian_sign_sk.verifying_key();
    let vik = derive_vault_item_key(
        &VaultKey::from_bytes([0x7c; 32]),
        vault.vault_id().as_uuid(),
    );

    // 1. Rejection path: invite -> confirm -> request -> owner rejects.
    let g1 = mgr
        .invite_guardian(
            "g1@example.com",
            "Guardian 1",
            EmergencyAccessLevel::Takeover,
            MIN_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite g1");
    let secret = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::Takeover,
        vault_item_key: vik.clone(),
        recovery_kit_words: Some(SecretString::from("test recovery kit words")),
        vault_share_hint: None,
    };
    mgr.confirm_guardian_and_seal(
        g1.grant_id,
        &guardian_sk.public_key(),
        &guardian_vk,
        &secret,
        &grantor_sign_sk,
        t0 + 100,
    )
    .expect("confirm g1");
    let req1 = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "g1@example.com",
        t0 + 200,
        &guardian_sign_sk,
    )
    .expect("sign req1");
    mgr.submit_recovery_request(&req1, t0 + 200)
        .expect("submit req1");

    let rejected = mgr
        .reject_recovery_request(g1.grant_id, t0 + 500)
        .expect("reject g1");
    assert_eq!(rejected.status, EmergencyGrantStatus::Rejected);
    assert!(!rejected.has_sealed_envelope);

    // Even far past the original expiry, evaluate_wait_periods never approves Rejected,
    // release_envelope fails closed, and the secret column is empty.
    let far_future = t0 + MAX_EMERGENCY_WAIT_SECS * 1_000 * 10;
    assert!(
        mgr.evaluate_wait_periods(far_future)
            .expect("evaluate far future")
            .is_empty()
    );
    assert!(matches!(
        mgr.release_envelope(g1.grant_id, far_future),
        Err(StoreError::Validation(_))
    ));
    let g1_id_str = g1.grant_id.to_string();
    let g1_cell = vault
        .privatebase()
        .get_secret(
            EMERGENCY_ACCESS_TABLE,
            (g1_id_str.as_str(),),
            EMERGENCY_SEALED_ENVELOPE_COLUMN,
        )
        .expect("read g1 secret column");
    if let Some(handle) = g1_cell {
        let bytes = handle.reveal_bytes().expect("reveal");
        assert!(bytes.is_empty(), "rejected envelope secret must be wiped");
        drop(bytes);
        handle.close();
    }

    // 2. Revocation path: invite -> confirm -> request -> early approve -> owner revokes.
    let g2 = mgr
        .invite_guardian(
            "g2@example.com",
            "Guardian 2",
            EmergencyAccessLevel::ViewOnly,
            MIN_EMERGENCY_WAIT_SECS,
            t0 + 1_000,
        )
        .expect("invite g2");
    let secret2 = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::ViewOnly,
        vault_item_key: vik,
        recovery_kit_words: None,
        vault_share_hint: None,
    };
    mgr.confirm_guardian_and_seal(
        g2.grant_id,
        &guardian_sk.public_key(),
        &guardian_vk,
        &secret2,
        &grantor_sign_sk,
        t0 + 1_100,
    )
    .expect("confirm g2");
    let req2 = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g2.grant_id,
        "request",
        "g2@example.com",
        t0 + 1_200,
        &guardian_sign_sk,
    )
    .expect("sign req2");
    mgr.submit_recovery_request(&req2, t0 + 1_200)
        .expect("submit req2");
    mgr.approve_recovery_request_early(g2.grant_id, t0 + 1_300)
        .expect("early approve g2");

    let revoked = mgr
        .revoke_grant(g2.grant_id, t0 + 1_400)
        .expect("revoke g2");
    assert_eq!(revoked.status, EmergencyGrantStatus::Revoked);
    assert!(!revoked.has_sealed_envelope);
    assert!(matches!(
        mgr.release_envelope(g2.grant_id, far_future),
        Err(StoreError::Validation(_))
    ));

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_access_independent_guardians_and_pq_tamper_resistance() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "t40-tamper"),
    )
    .await
    .expect("open vault");

    let mgr = EmergencyAccessManager::new(&vault);
    mgr.ensure_schema().expect("ensure schema");

    let t0 = 1_767_052_800_000_u64;
    let grantor_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x61; 32])
            .expect("grantor sk");
    let grantor_vk = grantor_sk.verifying_key();
    let wrong_grantor_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x63; 32])
            .expect("wrong grantor sk");
    let wrong_grantor_vk = wrong_grantor_sk.verifying_key();

    let guardian1_kem_sk = RecipientSecretKey::from_seed_cnsa2(&[0x71; 32]);
    let guardian2_kem_sk = RecipientSecretKey::from_seed_cnsa2(&[0x72; 32]);
    let guardian1_sig_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x73; 32])
            .expect("g1 sig sk");
    let guardian2_sig_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x75; 32])
            .expect("g2 sig sk");
    let guardian1_sig_vk = guardian1_sig_sk.verifying_key();
    let guardian2_sig_vk = guardian2_sig_sk.verifying_key();

    let vik = derive_vault_item_key(
        &VaultKey::from_bytes([0x8d; 32]),
        vault.vault_id().as_uuid(),
    );
    let secret = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::ViewOnly,
        vault_item_key: vik.clone(),
        recovery_kit_words: None,
        vault_share_hint: None,
    };

    // Create two independent grants for two guardians.
    let g1 = mgr
        .invite_guardian(
            "g1@example.com",
            "G1",
            EmergencyAccessLevel::ViewOnly,
            MIN_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite g1");
    let g2 = mgr
        .invite_guardian(
            "g2@example.com",
            "G2",
            EmergencyAccessLevel::ViewOnly,
            DEFAULT_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite g2");

    mgr.confirm_guardian_and_seal(
        g1.grant_id,
        &guardian1_kem_sk.public_key(),
        &guardian1_sig_vk,
        &secret,
        &grantor_sk,
        t0 + 100,
    )
    .expect("confirm g1");
    mgr.confirm_guardian_and_seal(
        g2.grant_id,
        &guardian2_kem_sk.public_key(),
        &guardian2_sig_vk,
        &secret,
        &grantor_sk,
        t0 + 100,
    )
    .expect("confirm g2");

    // Pin guardian 1's signing key and prove a different signing key is rejected.
    mgr.pin_guardian_verifying_key(g1.grant_id, &guardian1_sig_vk)
        .expect("pin g1 vk");

    let wrong_signer_req = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "g1@example.com",
        t0 + 500,
        &guardian2_sig_sk,
    )
    .expect("sign with wrong key");
    assert!(matches!(
        mgr.submit_recovery_request(&wrong_signer_req, t0 + 500),
        Err(StoreError::Validation(_))
    ));

    // Wrong actor_id (impersonation) rejected.
    let wrong_actor = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "g2@example.com",
        t0 + 500,
        &guardian1_sig_sk,
    )
    .expect("sign wrong actor");
    assert!(matches!(
        mgr.submit_recovery_request(&wrong_actor, t0 + 500),
        Err(StoreError::Validation(_))
    ));

    // Wrong action rejected.
    let wrong_action = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "approve",
        "g1@example.com",
        t0 + 500,
        &guardian1_sig_sk,
    )
    .expect("sign wrong action");
    assert!(matches!(
        mgr.submit_recovery_request(&wrong_action, t0 + 500),
        Err(StoreError::Validation(_))
    ));

    // Backdated request timestamp rejected.
    let backdated = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "g1@example.com",
        t0, // precedes t0 + 100 confirmation
        &guardian1_sig_sk,
    )
    .expect("sign backdated");
    assert!(matches!(
        mgr.submit_recovery_request(&backdated, t0 + 500),
        Err(StoreError::Validation(_))
    ));

    // Corrupting ML-DSA-87 signature on transition fails closed.
    let valid_req = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "g1@example.com",
        t0 + 500,
        &guardian1_sig_sk,
    )
    .expect("sign valid req");

    let mut bad_sig_req = valid_req.clone();
    bad_sig_req.signature.signature[0] ^= 0x01;
    assert!(mgr.submit_recovery_request(&bad_sig_req, t0 + 500).is_err());

    let mut bad_sig_tail_req = valid_req.clone();
    let last = bad_sig_tail_req.signature.signature.len() - 1;
    bad_sig_tail_req.signature.signature[last] ^= 0x01;
    assert!(mgr.submit_recovery_request(&bad_sig_tail_req, t0 + 500).is_err());

    // Submit valid request, approve early, release envelope.
    mgr.submit_recovery_request(&valid_req, t0 + 500)
        .expect("submit valid req");
    mgr.approve_recovery_request_early(g1.grant_id, t0 + 600)
        .expect("approve g1");
    let env1 = mgr
        .release_envelope(g1.grant_id, t0 + 700)
        .expect("release g1");

    // Guardian 1 decrypts cleanly.
    let opened = EmergencyAccessManager::open_emergency_envelope(
        &env1,
        &guardian1_kem_sk,
        &grantor_vk,
        SecurityLevel::Cnsa2,
    )
    .expect("g1 opens own envelope");
    assert_eq!(opened.vault_item_key, vik);

    // Guardian 2 CANNOT open Guardian 1's independent ML-KEM-1024 envelope.
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &env1,
            &guardian2_kem_sk,
            &grantor_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );

    // Wrong expected grantor verifying key fails closed.
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &env1,
            &guardian1_kem_sk,
            &wrong_grantor_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );

    // Corrupting manifest ML-DSA-87 signature fails closed.
    let mut bad_env_sig = env1.clone();
    bad_env_sig.manifest_signature.signature[0] ^= 0x01;
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &bad_env_sig,
            &guardian1_kem_sk,
            &grantor_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );

    // Escalating access_level in metadata fails closed (bound in both signature and HPKE AAD).
    let mut escalated = env1.clone();
    escalated.access_level = EmergencyAccessLevel::Takeover;
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &escalated,
            &guardian1_kem_sk,
            &grantor_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );

    // Algorithm downgrade / unknown alg_id fails closed.
    let mut bad_alg = env1;
    bad_alg.alg_id = 0x00;
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &bad_alg,
            &guardian1_kem_sk,
            &grantor_vk,
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cnsa2_emergency_access_uses_mlkem1024_mldsa87_and_refuses_xwing_ed25519() {
    let tmp = TempDir::new().expect("tempdir");
    let t0 = 1_767_052_800_000_u64;

    // 1. Default CNSA 2.0 vault MUST refuse X-Wing (0x01) guardian keys, Standard (0x01) signers,
    //    Standard (0x01) pinned verifying keys, and Standard (0x01) signed transitions.
    let cnsa_vault = ArxiphVault::open(
        tmp.path().join("cnsa.db"),
        offline_options("CNSA Personal", "t40-cnsa-refuse"),
    )
    .await
    .expect("open CNSA 2.0 vault");
    assert_eq!(cnsa_vault.security_level().unwrap(), SecurityLevel::Cnsa2);

    let cnsa_mgr = EmergencyAccessManager::new(&cnsa_vault);
    cnsa_mgr.ensure_schema().expect("ensure schema");
    let grant = cnsa_mgr
        .invite_guardian(
            "cnsa-guardian@example.com",
            "CNSA Guardian",
            EmergencyAccessLevel::ViewOnly,
            MIN_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite");

    let xwing_sk = RecipientSecretKey::from_seed_deterministic(&[0x91; 32]);
    let cnsa_kem_sk = RecipientSecretKey::from_seed_cnsa2(&[0x92; 32]);
    let std_signer =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Standard, [0x93; 32])
            .expect("Standard signer");
    let cnsa_signer =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x94; 32])
            .expect("CNSA 2.0 signer");
    let cnsa_guardian_signer =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x95; 32])
            .expect("CNSA 2.0 guardian signer");
    let cnsa_guardian_vk = cnsa_guardian_signer.verifying_key();

    let vik = derive_vault_item_key(
        &VaultKey::from_bytes([0x99; 32]),
        cnsa_vault.vault_id().as_uuid(),
    );
    let secret = EmergencyRecoverySecret {
        vault_id: cnsa_vault.vault_id(),
        access_level: EmergencyAccessLevel::ViewOnly,
        vault_item_key: vik.clone(),
        recovery_kit_words: None,
        vault_share_hint: None,
    };

    // Refuse X-Wing (0x01) guardian key on CNSA 2.0 vault.
    assert!(matches!(
        cnsa_mgr.confirm_guardian_and_seal(
            grant.grant_id,
            &xwing_sk.public_key(),
            &cnsa_guardian_vk,
            &secret,
            &cnsa_signer,
            t0 + 100,
        ),
        Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(0x01)))
    ));
    // Refuse Standard (0x01) grantor signer on CNSA 2.0 vault.
    assert!(matches!(
        cnsa_mgr.confirm_guardian_and_seal(
            grant.grant_id,
            &cnsa_kem_sk.public_key(),
            &cnsa_guardian_vk,
            &secret,
            &std_signer,
            t0 + 100,
        ),
        Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(0x01)))
    ));
    // Refuse confirming with a Standard (0x01) guardian verifying key on CNSA 2.0 vault.
    assert!(matches!(
        cnsa_mgr.confirm_guardian_and_seal(
            grant.grant_id,
            &cnsa_kem_sk.public_key(),
            &std_signer.verifying_key(),
            &secret,
            &cnsa_signer,
            t0 + 100,
        ),
        Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(0x01)))
    ));
    // Refuse pinning Standard (0x01) guardian verifying key on CNSA 2.0 vault.
    assert!(matches!(
        cnsa_mgr.pin_guardian_verifying_key(grant.grant_id, &std_signer.verifying_key()),
        Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(0x01)))
    ));

    // Confirm with valid CNSA 2.0 keys, then prove Standard (0x01) recovery request is refused.
    cnsa_mgr
        .confirm_guardian_and_seal(
            grant.grant_id,
            &cnsa_kem_sk.public_key(),
            &cnsa_guardian_vk,
            &secret,
            &cnsa_signer,
            t0 + 100,
        )
        .expect("confirm with CNSA 2.0 keys");
    let std_req = sign_emergency_transition(
        SecurityLevel::Standard,
        grant.grant_id,
        "request",
        "cnsa-guardian@example.com",
        t0 + 200,
        &std_signer,
    )
    .expect("sign standard transition");
    assert!(matches!(
        cnsa_mgr.submit_recovery_request(&std_req, t0 + 200),
        Err(StoreError::Crypto(CryptoError::UnsupportedAlgorithm(0x01)))
    ));
    cnsa_vault.close().await;

    // 2. Explicit Standard vault seals with X-Wing (0x01) + strict AND-gate ML-DSA-65/Ed25519
    //    (0x01), and open_emergency_envelope refuses Standard envelopes when CNSA 2.0 is required.
    let std_vault = ArxiphVault::open(
        tmp.path().join("standard.db"),
        offline_options("Standard Personal", "t40-std-compat")
            .with_security_level(SecurityLevel::Standard),
    )
    .await
    .expect("open Standard vault");
    assert_eq!(std_vault.security_level().unwrap(), SecurityLevel::Standard);

    let std_mgr = EmergencyAccessManager::new(&std_vault);
    std_mgr.ensure_schema().expect("ensure schema");
    let std_grant = std_mgr
        .invite_guardian(
            "std-guardian@example.com",
            "Standard Guardian",
            EmergencyAccessLevel::ViewOnly,
            MIN_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite std");
    let std_vik = derive_vault_item_key(
        &VaultKey::from_bytes([0xaa; 32]),
        std_vault.vault_id().as_uuid(),
    );
    let std_secret = EmergencyRecoverySecret {
        vault_id: std_vault.vault_id(),
        access_level: EmergencyAccessLevel::ViewOnly,
        vault_item_key: std_vik.clone(),
        recovery_kit_words: None,
        vault_share_hint: None,
    };
    std_mgr
        .confirm_guardian_and_seal(
            std_grant.grant_id,
            &xwing_sk.public_key(),
            &std_signer.verifying_key(),
            &std_secret,
            &std_signer,
            t0 + 100,
        )
        .expect("confirm Standard grant");
    let std_req_valid = sign_emergency_transition(
        SecurityLevel::Standard,
        std_grant.grant_id,
        "request",
        "std-guardian@example.com",
        t0 + 200,
        &std_signer,
    )
    .expect("sign std request");
    // Corrupting either ML-DSA-65 prefix or Ed25519 suffix fails closed (strict AND-gate).
    let mut bad_ml = std_req_valid.clone();
    bad_ml.signature.signature[0] ^= 0x01;
    assert!(std_mgr.submit_recovery_request(&bad_ml, t0 + 200).is_err());
    let mut bad_ed = std_req_valid.clone();
    bad_ed.signature.signature[ML_DSA_65_SIGNATURE_LEN] ^= 0x01;
    assert!(std_mgr.submit_recovery_request(&bad_ed, t0 + 200).is_err());

    std_mgr
        .submit_recovery_request(&std_req_valid, t0 + 200)
        .expect("submit std req");
    std_mgr
        .approve_recovery_request_early(std_grant.grant_id, t0 + 300)
        .expect("approve std");
    let std_env = std_mgr
        .release_envelope(std_grant.grant_id, t0 + 400)
        .expect("release std env");
    assert_eq!(std_env.alg_id, EMERGENCY_WRAP_ALG_XWING_V1);
    assert_eq!(std_env.signature_alg_id, 0x01);
    assert_eq!(std_env.security_level, SecurityLevel::Standard);

    // Downgrade check: Standard envelope MUST be refused when caller expects CNSA 2.0.
    assert!(
        EmergencyAccessManager::open_emergency_envelope(
            &std_env,
            &xwing_sk,
            &std_signer.verifying_key(),
            SecurityLevel::Cnsa2,
        )
        .is_err()
    );
    let opened_std = EmergencyAccessManager::open_emergency_envelope(
        &std_env,
        &xwing_sk,
        &std_signer.verifying_key(),
        SecurityLevel::Standard,
    )
    .expect("open Standard envelope when Standard is expected");
    assert_eq!(opened_std.vault_item_key, std_vik);

    std_vault.close().await;
}

#[test]
fn emergency_access_ranked_crdt_order_ensures_reject_and_revoke_outrank_approve() {
    let rules = emergency_access_merge_rules().expect("build merge rules");
    let ColumnMergeRule::Ranked(rank) = rules.rule_for("status") else {
        panic!("expected ColumnMergeRule::Ranked on emergency_access_grants.status");
    };

    let r = |state: &str| rank.rank_of(&SqlValue::Text(state.to_owned()));

    assert!(r("invited") > 0);
    assert!(r("invited") < r("confirmed"));
    assert!(r("confirmed") < r("recovery_requested"));
    assert!(r("recovery_requested") < r("approved"));
    assert!(r("approved") < r("completed"));
    assert!(
        r("completed") < r("rejected"),
        "owner rejection must outrank concurrent auto-approval/completion"
    );
    assert!(
        r("rejected") < r("revoked"),
        "owner revocation must be the highest irreversible rank"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_access_blocks_backdated_wait_bypass_and_unpinned_tofu() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = ArxiphVault::open(
        tmp.path().join("personal.db"),
        offline_options("Personal", "t40-a2-regression"),
    )
    .await
    .expect("open vault");

    let mgr = EmergencyAccessManager::new(&vault);
    mgr.ensure_schema().expect("ensure schema");

    let t0 = 1_767_052_800_000_u64;
    let wait_ms = MIN_EMERGENCY_WAIT_SECS * 1_000;
    let grantor_sk = VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x91; 32])
        .expect("grantor sk");
    let guardian_kem_sk = RecipientSecretKey::from_seed_cnsa2(&[0x93; 32]);
    let guardian_sig_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x94; 32])
            .expect("guardian sk");
    let guardian_sig_vk = guardian_sig_sk.verifying_key();
    let attacker_sig_sk =
        VaultSigningKey::from_seed_deterministic(SecurityLevel::Cnsa2, [0x96; 32])
            .expect("attacker sk");

    let vik = derive_vault_item_key(
        &VaultKey::from_bytes([0x9a; 32]),
        vault.vault_id().as_uuid(),
    );
    let secret = EmergencyRecoverySecret {
        vault_id: vault.vault_id(),
        access_level: EmergencyAccessLevel::Takeover,
        vault_item_key: vik,
        recovery_kit_words: Some(SecretString::from(
            "abandon ability able about above absent absorb abstract absurd abuse access accident",
        )),
        vault_share_hint: None,
    };

    // 1. Backdated `occurred_at_ms = confirmed_at_ms` after wait period has elapsed since
    //    confirmation MUST NOT bypass the waiting period.
    let g1 = mgr
        .invite_guardian(
            "malicious-guardian@example.com",
            "Malicious Guardian",
            EmergencyAccessLevel::Takeover,
            MIN_EMERGENCY_WAIT_SECS,
            t0,
        )
        .expect("invite g1");
    let t_confirm = t0 + 5_000;
    mgr.confirm_guardian_and_seal(
        g1.grant_id,
        &guardian_kem_sk.public_key(),
        &guardian_sig_vk,
        &secret,
        &grantor_sk,
        t_confirm,
    )
    .expect("confirm g1");

    let t_attack = t_confirm + wait_ms + 60_000;
    let backdated_attack = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "malicious-guardian@example.com",
        t_confirm, // backdated to confirmation time
        &guardian_sig_sk,
    )
    .expect("sign backdated attack");
    assert!(
        matches!(
            mgr.submit_recovery_request(&backdated_attack, t_attack),
            Err(StoreError::Validation(_))
        ),
        "backdated occurred_at_ms outside skew must be refused"
    );

    // Even when backdated within the allowed 5-minute skew window, expiry MUST be computed from
    // the owner's local receipt time `t_attack`, never from guardian-supplied `occurred_at_ms`.
    let skewed_ts = t_attack - 60_000;
    let skewed_req = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g1.grant_id,
        "request",
        "malicious-guardian@example.com",
        skewed_ts,
        &guardian_sig_sk,
    )
    .expect("sign skewed req");
    let rec = mgr
        .submit_recovery_request(&skewed_req, t_attack)
        .expect("submit within skew");
    assert_eq!(rec.requested_at_ms, Some(t_attack));
    assert_eq!(rec.request_expires_at_ms, Some(t_attack + wait_ms));
    // Guardian cannot shave 60s off the waiting period.
    assert!(
        mgr.evaluate_wait_periods(skewed_ts + wait_ms)
            .expect("eval at guardian-supplied expiry")
            .is_empty()
    );
    assert!(matches!(
        mgr.release_envelope(g1.grant_id, skewed_ts + wait_ms),
        Err(StoreError::Validation(_))
    ));

    // 2. Unpinned guardian key MUST fail closed (no TOFU self-signing).
    let g2 = mgr
        .invite_guardian(
            "unpinned@example.com",
            "Unpinned Guardian",
            EmergencyAccessLevel::Takeover,
            MIN_EMERGENCY_WAIT_SECS,
            t0 + 10_000,
        )
        .expect("invite g2");
    mgr.confirm_guardian_and_seal(
        g2.grant_id,
        &guardian_kem_sk.public_key(),
        &guardian_sig_vk,
        &secret,
        &grantor_sk,
        t0 + 11_000,
    )
    .expect("confirm g2");
    // Simulate a legacy or tampered row missing its pinned guardian verifying key.
    let g2_id_str = g2.grant_id.to_string();
    vault
        .privatebase()
        .execute(
            "UPDATE emergency_access_grants SET guardian_verifying_key_json = '' WHERE grant_id = ?1",
            (g2_id_str.as_str(),),
        )
        .expect("clear pinned key");

    let tofu_attack = sign_emergency_transition(
        SecurityLevel::Cnsa2,
        g2.grant_id,
        "request",
        "unpinned@example.com",
        t0 + 12_000,
        &attacker_sig_sk,
    )
    .expect("sign tofu attack");
    assert!(
        matches!(
            mgr.submit_recovery_request(&tofu_attack, t0 + 12_000),
            Err(StoreError::Validation(_))
        ),
        "unpinned guardian key must fail closed and refuse TOFU self-sign"
    );

    vault.close().await;
}
