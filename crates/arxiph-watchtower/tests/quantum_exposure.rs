// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for offline Quantum exposure auditing (`audit_quantum_exposure`).

use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, LoginItem, PasskeyItem, SecureNoteItem, SshKeyItem,
    SshKeyType, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, StoredPasskey};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_crypto::ItemType;
use arxiph_crypto::secret::{SecretString, secret_bytes};
use arxiph_watchtower::{
    ClassicalUpstreamTlsInfo, HardwareUnlockKeyInfo, PENDING_PRIVATE_BASE_LABEL,
    PrivateBasePqCapabilities, QUANTUM_EXPOSURE_CLASSICAL_BADGE, QUANTUM_EXPOSURE_EMPTY_STATE,
    QUANTUM_EXPOSURE_SECTION_TITLE, QUANTUM_EXPOSURE_TOOLTIP, QuantumExposureKind,
    audit_quantum_exposure, audit_quantum_exposure_with_capabilities,
    audit_quantum_exposure_with_upstream_tls,
};

fn vault_id() -> VaultId {
    VaultId::new_v7(1_798_588_800_000, [0x11; 10])
}

fn make_passkey_item(seed: u8, title: &str, rp_id: &str, alg: PasskeyAlgorithm) -> VaultItem {
    let now_ms = 1_798_588_800_000;
    let id = ItemId::new_v7(now_ms, [seed; 10]);
    let metadata = ItemMetadata::new(id, vault_id(), ItemType::Passkey, title, now_ms);
    let stored = StoredPasskey {
        credential_id: vec![seed; 16],
        rp_id: rp_id.to_owned(),
        rp_name: Some(title.to_owned()),
        user_handle: Some(vec![1, 2, 3, 4]),
        user_name: Some("alice@example.com".to_owned()),
        display_name: Some("Alice".to_owned()),
        algorithm: alg,
        private_key: secret_bytes(vec![0u8; 32]),
        sign_count: 0,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms: i64::try_from(now_ms).unwrap(),
        prf_seeds: None,
    };
    let payload = ItemPayload::new(ItemContent::Passkey(Box::new(PasskeyItem {
        passkey: stored,
        uris: Vec::new(),
    })));
    VaultItem::new(metadata, payload).expect("valid passkey item")
}

#[test]
fn totp_symmetric_items_and_pq_passkeys_yield_empty_vault_quantum_exposure() {
    let now_ms = 1_798_588_800_000;
    let totp = TotpSecret::new(
        secret_bytes(b"12345678901234567890".to_vec()),
        TotpAlgorithm::Sha1,
        6,
        30,
        Some("GitHub".to_owned()),
        Some("alice".to_owned()),
    )
    .expect("valid TOTP secret");

    let login = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(now_ms, [1; 10]),
            vault_id(),
            ItemType::Login,
            "GitHub with TOTP",
            now_ms,
        ),
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice".to_owned()),
            password: Some(SecretString::from("strong-random-password!".to_owned())),
            totp: Some(totp),
            ..LoginItem::default()
        }))),
    )
    .expect("valid login");

    let note = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(now_ms, [2; 10]),
            vault_id(),
            ItemType::SecureNote,
            "Recovery Notes",
            now_ms,
        ),
        ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
            body: SecretString::from("symmetric encrypted note".to_owned()),
            ..SecureNoteItem::default()
        })),
    )
    .expect("valid note");

    let pq_passkey = make_passkey_item(
        3,
        "PQ Corp Passkey",
        "pq.example",
        PasskeyAlgorithm::MlDsa65,
    );
    let pq87_passkey = make_passkey_item(
        4,
        "CNSA Corp Passkey",
        "cnsa.example",
        PasskeyAlgorithm::MlDsa87,
    );

    let report = audit_quantum_exposure(&[login, note, pq_passkey, pq87_passkey], &[]);
    assert!(
        report.is_vault_clear(),
        "TOTP, symmetric logins/notes, and ML-DSA passkeys must NOT be flagged: {:?}",
        report.vault_items
    );
    assert_eq!(report.vault_exposure_count(), 0);

    // Fixed copy constants match binding specification.
    assert_eq!(QUANTUM_EXPOSURE_SECTION_TITLE, "Quantum exposure");
    assert_eq!(QUANTUM_EXPOSURE_CLASSICAL_BADGE, "Classical");
    assert_eq!(
        QUANTUM_EXPOSURE_TOOLTIP,
        "This key uses an algorithm the US Government has asked to migrate away from. Arxiph can't change it until the site or device supports a post-quantum option."
    );
    assert_eq!(
        QUANTUM_EXPOSURE_EMPTY_STATE,
        "Nothing in this vault depends on classical public-key cryptography."
    );

    // Platform exceptions honestly surface ratchet Ed25519 + pending Private Base transport.
    assert_eq!(report.platform_exceptions.len(), 3);
    assert!(
        report
            .platform_exceptions
            .iter()
            .any(|e| matches!(e.kind, QuantumExposureKind::PrivateBaseRatchetFrame))
    );
    assert!(
        report
            .platform_exceptions
            .iter()
            .any(|e| e.algorithm_label == PENDING_PRIVATE_BASE_LABEL)
    );
}

#[test]
fn flags_classical_passkeys_ssh_keys_and_fido2_keys_with_rotate_actions() {
    let now_ms = 1_798_588_800_000;
    let legacy_passkey =
        make_passkey_item(10, "GitHub Passkey", "github.com", PasskeyAlgorithm::Es256);
    let rotatable_passkey =
        make_passkey_item(11, "Arxiph Account", "arxiph.com", PasskeyAlgorithm::Es256);
    let pq_passkey = make_passkey_item(12, "PQ Passkey", "pq.example", PasskeyAlgorithm::MlDsa65);

    let ssh_ed25519 = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(now_ms, [13; 10]),
            vault_id(),
            ItemType::SshKey,
            "Prod Bastion Ed25519",
            now_ms,
        ),
        ItemPayload::new(ItemContent::SshKey(SshKeyItem {
            private_key: SecretString::from("-----BEGIN OPENSSH PRIVATE KEY-----".to_owned()),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host".to_owned(),
            fingerprint: "SHA256:test".to_owned(),
            key_type: Some(SshKeyType::Ed25519),
            passphrase: None,
            comment: None,
        })),
    )
    .expect("valid SSH key");

    let hw_keys = vec![HardwareUnlockKeyInfo {
        id: "yubikey-5c".to_owned(),
        label: "YubiKey 5C NFC".to_owned(),
        rp_id: "unlock.arxiph.com".to_owned(),
    }];

    let report = audit_quantum_exposure(
        &[legacy_passkey, rotatable_passkey, pq_passkey, ssh_ed25519],
        &hw_keys,
    );

    assert!(!report.is_vault_clear());
    assert_eq!(report.vault_exposure_count(), 4);

    // Every entry carries the exact Classical badge.
    assert!(
        report
            .vault_items
            .iter()
            .all(|e| e.badge == QUANTUM_EXPOSURE_CLASSICAL_BADGE)
    );

    let ssh_entry = report
        .vault_items
        .iter()
        .find(|e| matches!(e.kind, QuantumExposureKind::ClassicalSshKey { .. }))
        .expect("SSH key flagged");
    assert!(ssh_entry.can_rotate);
    assert_eq!(ssh_entry.rotate_label.as_deref(), Some("Rotate"));

    let legacy_pk = report
        .vault_items
        .iter()
        .find(|e| e.title == "GitHub Passkey")
        .expect("GitHub classical passkey flagged");
    assert!(!legacy_pk.can_rotate);

    let rotatable_pk = report
        .vault_items
        .iter()
        .find(|e| e.title == "Arxiph Account")
        .expect("Arxiph classical passkey flagged");
    assert!(rotatable_pk.can_rotate);
    assert_eq!(rotatable_pk.rotate_label.as_deref(), Some("Rotate"));

    let fido_entry = report
        .vault_items
        .iter()
        .find(|e| matches!(e.kind, QuantumExposureKind::Fido2HardwareKey { .. }))
        .expect("FIDO2 hardware key flagged");
    assert_eq!(fido_entry.title, "YubiKey 5C NFC");
}

#[test]
fn platform_exceptions_are_driven_by_probed_private_base_capabilities() {
    let all_pq = PrivateBasePqCapabilities {
        ratchet_frame_pq: true,
        relay_strict_pq_handshake: true,
        iroh_strict_pq_transport: true,
    };
    let cleared = audit_quantum_exposure_with_capabilities(&[], &[], &all_pq);
    assert!(
        cleared.platform_exceptions.is_empty(),
        "when Private Base reports PQ across all three paths, pending exceptions must clear automatically"
    );

    let relay_only_pq = PrivateBasePqCapabilities {
        ratchet_frame_pq: false,
        relay_strict_pq_handshake: true,
        iroh_strict_pq_transport: false,
    };
    let partial = audit_quantum_exposure_with_capabilities(&[], &[], &relay_only_pq);
    assert_eq!(partial.platform_exceptions.len(), 2);
    assert!(
        !partial
            .platform_exceptions
            .iter()
            .any(|e| e.id == "platform/pb-relay-vd-transport"),
        "relay entry must clear once relay_strict_pq_handshake is true"
    );
    assert!(
        partial
            .platform_exceptions
            .iter()
            .any(|e| e.id == "platform/pb-ratchet-frame-ed25519")
    );
    assert!(
        partial
            .platform_exceptions
            .iter()
            .any(|e| e.id == "platform/pb-iroh-transport")
    );

    // Wave 16 posture (`privatebase@054458ec`): relay v6/PQ-TLS and iroh PQ-only transport are
    // both active while share message ratchet per-frame signatures stay Ed25519 (named exception).
    let w16_caps = PrivateBasePqCapabilities {
        ratchet_frame_pq: false,
        relay_strict_pq_handshake: true,
        iroh_strict_pq_transport: true,
    };
    let w16_report = audit_quantum_exposure_with_capabilities(&[], &[], &w16_caps);
    assert_eq!(w16_report.platform_exceptions.len(), 1);
    assert_eq!(
        w16_report.platform_exceptions[0].id,
        "platform/pb-ratchet-frame-ed25519"
    );
    assert!(
        !w16_report
            .platform_exceptions
            .iter()
            .any(|e| e.id == "platform/pb-relay-vd-transport"
                || e.id == "platform/pb-iroh-transport"),
        "both pending transport rows must clear automatically once relay + iroh report strict PQ"
    );
}

#[test]
fn classical_upstream_tls_observations_surface_in_quantum_exposure() {
    let obs = vec![ClassicalUpstreamTlsInfo {
        host: "api.legacy.example".to_owned(),
        negotiated_group: "X25519".to_owned(),
        source: "Outbound Proxy".to_owned(),
    }];
    let report = audit_quantum_exposure_with_upstream_tls(
        &[],
        &[],
        &PrivateBasePqCapabilities::default(),
        &obs,
    );
    let entry = report
        .platform_exceptions
        .iter()
        .find(|e| matches!(e.kind, QuantumExposureKind::ClassicalUpstreamTls { .. }))
        .expect("classical upstream TLS host must surface in Quantum exposure");
    assert_eq!(entry.badge, QUANTUM_EXPOSURE_CLASSICAL_BADGE);
    assert!(entry.title.contains("api.legacy.example"));
    assert!(entry.algorithm_label.contains("X25519"));
    assert!(entry.reason.contains("CNSA 2.0"));
}
