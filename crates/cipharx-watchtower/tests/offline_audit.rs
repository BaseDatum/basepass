// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for offline Watchtower health analysis (all 6 checks, zero network calls).

#![forbid(unsafe_code)]

use cipharx_core::ItemType;
use cipharx_core::ids::{ItemId, VaultId};
use cipharx_core::item::{
    CardItem, ItemContent, ItemMetadata, ItemPayload, LoginItem, LoginUri, NoteFormat,
    SecureNoteItem, VaultItem,
};
use cipharx_core::passkey::{BackupFlags, PasskeyAlgorithm, StoredPasskey};
use cipharx_core::totp::TotpSecret;
use cipharx_crypto::secret::{SecretString, secret_bytes};
use cipharx_watchtower::{
    IssueSeverity, WatchtowerConfig, WatchtowerEngine, WatchtowerFinding, WatchtowerIssueKind,
    WatchtowerReport,
};

const MS_PER_DAY: u64 = 86_400_000;
const NOW_2026_12_30_MS: u64 = 1_798_588_800_000; // 2026-12-30T00:00:00Z

fn vault_id() -> VaultId {
    VaultId::new_v7(NOW_2026_12_30_MS, [7; 10])
}

fn login_item(
    seed: u8,
    title: &str,
    username: Option<&str>,
    password: Option<&str>,
    uris: Vec<&str>,
    created_at_ms: u64,
    with_totp: bool,
) -> VaultItem {
    let id = ItemId::new_v7(created_at_ms, [seed; 10]);
    let meta = ItemMetadata::new(id, vault_id(), ItemType::Login, title, created_at_ms);
    let totp = if with_totp {
        Some(
            TotpSecret::from_otpauth_uri(
                "otpauth://totp/CiphArx:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=CiphArx",
            )
            .unwrap(),
        )
    } else {
        None
    };

    let login = LoginItem {
        username: username.map(str::to_owned),
        password: password.map(SecretString::from),
        uris: uris.into_iter().map(|u| LoginUri::new(u, None)).collect(),
        totp,
        ..LoginItem::default()
    };

    let mut item =
        VaultItem::new(meta, ItemPayload::new(ItemContent::Login(Box::new(login)))).unwrap();
    item.sync_metadata_from_payload();
    item
}

fn card_item(seed: u8, title: &str, exp_month: u8, exp_year: u16) -> VaultItem {
    let id = ItemId::new_v7(NOW_2026_12_30_MS, [seed; 10]);
    let meta = ItemMetadata::new(id, vault_id(), ItemType::Card, title, NOW_2026_12_30_MS);
    let card = CardItem {
        cardholder_name: Some("Alice Example".to_owned()),
        brand: Some("Visa".to_owned()),
        number: Some(SecretString::from("4111-1111-1111-4242")),
        exp_month: Some(exp_month),
        exp_year: Some(exp_year),
        security_code: Some(SecretString::from("789")),
        ..CardItem::default()
    };
    VaultItem::new(meta, ItemPayload::new(ItemContent::Card(Box::new(card)))).unwrap()
}

#[test]
fn offline_audit_detects_all_six_hygiene_issues_with_zero_network_calls() {
    let engine = WatchtowerEngine::new();
    let old_ms = NOW_2026_12_30_MS - 420 * MS_PER_DAY;
    let shared_strong = "G7#mK9!vR4$pL2@wX8&cN5";

    let items = vec![
        // 1. Weak + Missing 2FA + Insecure HTTP URI
        login_item(
            1,
            "GitHub Legacy",
            Some("alice@example.com"),
            Some("password123"),
            vec!["http://github.com/login"],
            NOW_2026_12_30_MS,
            false,
        ),
        // 2 & 3. Reused strong passwords (one also aged > 365 days)
        login_item(
            2,
            "Intranet Alpha",
            Some("alice"),
            Some(shared_strong),
            vec!["https://alpha.internal.invalid/login"],
            old_ms,
            false,
        ),
        login_item(
            3,
            "Intranet Beta",
            Some("alice"),
            Some(shared_strong),
            vec!["https://beta.internal.invalid/login"],
            NOW_2026_12_30_MS,
            false,
        ),
        // 4. Expired card
        card_item(4, "Corporate Visa", 10, 2026),
        // 5. Expiring-soon card (Jan 2027, 33 days remaining <= 60-day default horizon)
        card_item(5, "Travel Amex", 1, 2027),
        // 6. Healthy login with TOTP on 2FA-capable domain (zero findings)
        login_item(
            6,
            "Cloudflare Prod",
            Some("ops@example.com"),
            Some("M4!qZ9#xV7$bN2@kW6&rT3"),
            vec!["https://dash.cloudflare.com/login"],
            NOW_2026_12_30_MS,
            true,
        ),
        // 7. Non-login/card item (counted in total_items_scanned, zero findings)
        VaultItem::new(
            ItemMetadata::new(
                ItemId::new_v7(NOW_2026_12_30_MS, [7; 10]),
                vault_id(),
                ItemType::SecureNote,
                "Recovery Checklist",
                NOW_2026_12_30_MS,
            ),
            ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
                body: SecretString::from("super-secret-note-content"),
                format: NoteFormat::Markdown,
            })),
        )
        .unwrap(),
    ];

    let report = engine.audit_offline(&items, NOW_2026_12_30_MS, &WatchtowerConfig::default());

    assert_eq!(report.generated_at_ms, NOW_2026_12_30_MS);
    assert_eq!(report.summary.total_items_scanned, 7);
    assert_eq!(report.summary.weak_count, 1);
    assert_eq!(report.summary.reused_count, 2);
    assert_eq!(report.summary.aged_count, 1);
    assert_eq!(report.summary.insecure_uri_count, 1);
    assert_eq!(report.summary.expiring_card_count, 2);
    assert_eq!(report.summary.missing_2fa_count, 1);
    assert_eq!(report.summary.breached_count, 0);
    assert!(report.summary.health_score < 100);

    // Findings are sorted with Critical before Warning before Info.
    for pair in report.findings.windows(2) {
        assert!(pair[0].severity <= pair[1].severity);
    }

    // JSON round-trip succeeds and never leaks any secret material.
    let encoded = serde_json::to_string(&report).unwrap();
    for secret in [
        "password123",
        shared_strong,
        "M4!qZ9#xV7$bN2@kW6&rT3",
        "4111-1111-1111-4242",
        "super-secret-note-content",
    ] {
        assert!(
            !encoded.contains(secret),
            "WatchtowerReport JSON leaked secret: {secret}"
        );
    }
    let decoded: WatchtowerReport = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded.summary, report.summary);
    assert_eq!(decoded.findings, report.findings);
}

#[test]
fn offline_audit_passkey_satisfies_two_factor_requirement() {
    let engine = WatchtowerEngine::new();
    let mut item = login_item(
        10,
        "GitHub Passkey",
        Some("alice"),
        Some("P9$kM2!wR7#vN4@xC8&tB5"),
        vec!["https://github.com/login"],
        NOW_2026_12_30_MS,
        false,
    );

    if let ItemContent::Login(login) = &mut item.payload.content {
        login.passkeys.push(StoredPasskey {
            credential_id: vec![1, 2, 3, 4],
            rp_id: "github.com".to_owned(),
            rp_name: Some("GitHub".to_owned()),
            user_handle: Some(vec![9, 8, 7]),
            user_name: Some("alice".to_owned()),
            display_name: Some("Alice".to_owned()),
            algorithm: PasskeyAlgorithm::MlDsa65,
            private_key: secret_bytes(vec![0xaa; 32]),
            sign_count: 1,
            backup_flags: BackupFlags::default(),
            created_at_ms: NOW_2026_12_30_MS as i64,
            prf_seeds: None,
        });
    }

    let report = engine.audit_offline(&[item], NOW_2026_12_30_MS, &WatchtowerConfig::default());
    assert_eq!(report.summary.missing_2fa_count, 0);
    assert!(report.findings.is_empty());
    assert_eq!(report.summary.health_score, 100);
}

#[test]
fn offline_audit_empty_and_healthy_vaults_score_100() {
    let engine = WatchtowerEngine::new();

    let empty = engine.audit_offline(&[], NOW_2026_12_30_MS, &WatchtowerConfig::default());
    assert_eq!(empty.summary.total_items_scanned, 0);
    assert_eq!(empty.summary.health_score, 100);
    assert!(empty.findings.is_empty());

    let mut healthy_login = login_item(
        20,
        "Healthy Login",
        Some("alice"),
        Some("X3#rP9!nV5$kL8@mW2&qZ7"),
        vec!["https://stripe.com/login"],
        NOW_2026_12_30_MS,
        true,
    );
    if let ItemContent::Login(login) = &mut healthy_login.payload.content {
        login.passkeys.push(StoredPasskey {
            credential_id: vec![5, 6, 7, 8],
            rp_id: "stripe.com".to_owned(),
            rp_name: Some("Stripe".to_owned()),
            user_handle: Some(vec![1, 2, 3]),
            user_name: Some("alice".to_owned()),
            display_name: Some("Alice".to_owned()),
            algorithm: PasskeyAlgorithm::MlDsa65,
            private_key: secret_bytes(vec![0xbb; 32]),
            sign_count: 1,
            backup_flags: BackupFlags::default(),
            created_at_ms: NOW_2026_12_30_MS as i64,
            prf_seeds: None,
        });
    }
    let healthy = vec![healthy_login, card_item(21, "Healthy Card", 12, 2030)];
    let report = engine.audit_offline(&healthy, NOW_2026_12_30_MS, &WatchtowerConfig::default());
    assert_eq!(report.summary.total_items_scanned, 2);
    assert!(report.findings.is_empty());
    assert_eq!(report.summary.health_score, 100);
}

#[test]
fn offline_audit_custom_thresholds_and_merge_findings() {
    let engine = WatchtowerEngine::new();
    let item = login_item(
        30,
        "Short Horizon Account",
        Some("alice"),
        Some("Q6#nK8!vR2$mL9@wX4&pC7"),
        vec!["https://custom.invalid/login"],
        NOW_2026_12_30_MS - 45 * MS_PER_DAY,
        false,
    );
    let item_id = item.metadata.id;

    // Default 365-day threshold does not flag a 45-day-old password.
    let default_report = engine.audit_offline(
        std::slice::from_ref(&item),
        NOW_2026_12_30_MS,
        &WatchtowerConfig::default(),
    );
    assert_eq!(default_report.summary.aged_count, 0);

    // Custom 30-day threshold flags it.
    let strict_cfg = WatchtowerConfig {
        aged_threshold_days: 30,
        card_expiring_horizon_days: 90,
        weak_score_max: 2,
    };
    let mut strict_report = engine.audit_offline(&[item], NOW_2026_12_30_MS, &strict_cfg);
    assert_eq!(strict_report.summary.aged_count, 1);
    let score_before_breach = strict_report.summary.health_score;

    // Merging a breached password finding increases breached_count and lowers health_score.
    strict_report.merge_findings(vec![WatchtowerFinding {
        item_id,
        item_title: "Short Horizon Account".to_owned(),
        severity: IssueSeverity::Critical,
        issue: WatchtowerIssueKind::BreachedPassword { prevalence: 99_123 },
    }]);
    assert_eq!(strict_report.summary.breached_count, 1);
    assert!(strict_report.summary.health_score < score_before_breach);
    assert_eq!(strict_report.findings[0].severity, IssueSeverity::Critical);
}

#[test]
fn reuse_group_ids_use_ephemeral_per_audit_salt() {
    let engine = WatchtowerEngine::new();
    let shared = "W5!kR9#pN2$vM7@xL4&qC8";
    let items = vec![
        login_item(
            40,
            "Dup 1",
            Some("alice"),
            Some(shared),
            vec!["https://one.invalid"],
            NOW_2026_12_30_MS,
            false,
        ),
        login_item(
            41,
            "Dup 2",
            Some("bob"),
            Some(shared),
            vec!["https://two.invalid"],
            NOW_2026_12_30_MS,
            false,
        ),
    ];

    let report_1 = engine.audit_offline(&items, NOW_2026_12_30_MS, &WatchtowerConfig::default());
    let report_2 = engine.audit_offline(&items, NOW_2026_12_30_MS, &WatchtowerConfig::default());

    let extract_group_ids = |r: &WatchtowerReport| -> Vec<String> {
        r.findings
            .iter()
            .filter_map(|f| match &f.issue {
                WatchtowerIssueKind::ReusedPassword { reuse_group_id, .. } => {
                    Some(reuse_group_id.clone())
                }
                _ => None,
            })
            .collect()
    };

    let ids_1 = extract_group_ids(&report_1);
    let ids_2 = extract_group_ids(&report_2);
    assert_eq!(ids_1.len(), 2);
    assert_eq!(ids_2.len(), 2);
    // Within each audit run, reused items share the same group ID.
    assert_eq!(ids_1[0], ids_1[1]);
    assert_eq!(ids_2[0], ids_2[1]);
    // Across separate audit runs, fresh CSPRNG salts produce distinct group IDs.
    assert_ne!(ids_1[0], ids_2[0]);
}
