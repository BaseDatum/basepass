// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for `cipharx_platform::ipc` credential persistence (`S3`) and
//! encrypted OS-keystore-backed desktop IPC server store (`S1`).

#![forbid(unsafe_code)]
#![cfg(feature = "ipc")]

use std::fs;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use cipharx_ipc::{
    ClientCredentials, PairedClientRecord, PairedClientStore, PairingKey, generate_client_id,
};
use cipharx_platform::ipc::{
    CLI_PAIRING_FILENAME, DEFAULT_IPC_SERVER_STORE_FILENAME, DESKTOP_IPC_STORE_AAD,
    DESKTOP_IPC_STORE_KEYSTORE_SERVICE, DESKTOP_IPC_STORE_KEYSTORE_SLOT, IpcTransportError,
    MCP_PAIRING_FILENAME, NATIVE_HOST_PAIRING_FILENAME, PAIRING_CREDENTIALS_DIR_NAME,
    PairedClientSummary, PairedCredentialFile, PersistentIpcServerStore,
    SSH_AGENT_PAIRING_FILENAME, default_client_credentials_path, format_windows_acl_principal,
};
use encrypted_sqlite::{InMemoryKeystore, Keystore};
use uuid::Uuid;

fn sample_credentials(label: &str) -> ClientCredentials {
    ClientCredentials {
        client_id: generate_client_id().unwrap(),
        label: label.to_owned(),
        pairing_key: PairingKey::from_bytes([0x5a; 32]),
        server_ek_fingerprint: [0xa5; 32],
    }
}

fn sample_record(label: &str, paired_at_unix_secs: u64, fp: [u8; 32]) -> PairedClientRecord {
    PairedClientRecord {
        client_id: generate_client_id().unwrap(),
        label: label.to_owned(),
        pairing_key: PairingKey::generate().unwrap(),
        server_ek_fingerprint: fp,
        paired_at_unix_secs,
    }
}

#[test]
fn canonical_constants_match_contract() {
    assert_eq!(PAIRING_CREDENTIALS_DIR_NAME, "cipharx");
    assert_eq!(CLI_PAIRING_FILENAME, "cli-ipc-pairing.json");
    assert_eq!(NATIVE_HOST_PAIRING_FILENAME, "native-host-pairing.json");
    assert_eq!(MCP_PAIRING_FILENAME, "mcp-ipc-pairing.json");
    assert_eq!(SSH_AGENT_PAIRING_FILENAME, "ssh-agent-ipc-pairing.json");
    assert_eq!(DEFAULT_IPC_SERVER_STORE_FILENAME, "desktop-ipc-store.enc");
    assert_eq!(
        DESKTOP_IPC_STORE_KEYSTORE_SERVICE,
        "com.basedatum.cipharx.ipc"
    );
    assert_eq!(
        DESKTOP_IPC_STORE_KEYSTORE_SLOT,
        "desktop-ipc-server-wrap-key-v1"
    );
    assert_eq!(DESKTOP_IPC_STORE_AAD, b"Cipharx 2026 desktop-ipc-store v1");
}

#[test]
fn default_client_credentials_path_rejects_traversal() {
    assert!(matches!(
        default_client_credentials_path("../escape.json"),
        Err(IpcTransportError::Credentials(_))
    ));
    assert!(matches!(
        default_client_credentials_path(""),
        Err(IpcTransportError::Credentials(_))
    ));
    assert!(matches!(
        default_client_credentials_path("a/b.json"),
        Err(IpcTransportError::Credentials(_))
    ));
}

#[test]
fn paired_credential_file_round_trip_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let nested_path = dir.path().join("cfg").join(CLI_PAIRING_FILENAME);
    let file = PairedCredentialFile::new(&nested_path);

    assert_eq!(file.path(), nested_path.as_path());
    assert!(file.load().unwrap().is_none());

    let creds = sample_credentials("CiphArx CLI");
    file.save(&creds).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir_mode = fs::metadata(nested_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        let file_mode = fs::metadata(&nested_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }

    // Verify canonical JSON v1 schema on disk.
    let json_text = fs::read_to_string(&nested_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["v"], 1);
    assert_eq!(parsed["kem_alg_id"], 1);
    assert_eq!(parsed["client_id"], creds.client_id.to_string());
    assert_eq!(parsed["label"], "CiphArx CLI");
    assert_eq!(
        parsed["pairing_key_b64"],
        STANDARD_NO_PAD.encode(creds.pairing_key.expose_bytes())
    );
    assert_eq!(
        parsed["server_ek_fingerprint_b64"],
        STANDARD_NO_PAD.encode(creds.server_ek_fingerprint)
    );

    let loaded = file.load().unwrap().expect("saved credentials must load");
    assert_eq!(loaded.client_id, creds.client_id);
    assert_eq!(loaded.label, creds.label);
    assert_eq!(
        loaded.pairing_key.expose_bytes(),
        creds.pairing_key.expose_bytes()
    );
    assert_eq!(loaded.server_ek_fingerprint, creds.server_ek_fingerprint);

    // Overwrite atomically with updated credentials.
    let updated = sample_credentials("CiphArx CLI Updated");
    file.save(&updated).unwrap();
    let reloaded = file.load().unwrap().unwrap();
    assert_eq!(reloaded.client_id, updated.client_id);
    assert_eq!(reloaded.label, "CiphArx CLI Updated");

    // Delete is idempotent.
    file.delete().unwrap();
    assert!(!nested_path.exists());
    assert!(file.load().unwrap().is_none());
    file.delete().unwrap();
}

#[test]
fn paired_credential_file_rejects_invalid_schema_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(MCP_PAIRING_FILENAME);
    let file = PairedCredentialFile::new(&path);

    let creds = sample_credentials("CiphArx MCP");
    file.save(&creds).unwrap();

    let write_mutated = |mut val: serde_json::Value| {
        let bytes = serde_json::to_vec(&val).unwrap();
        fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        val.take();
    };

    let base_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();

    // Unsupported schema version
    let mut bad_v = base_val.clone();
    bad_v["v"] = serde_json::json!(2);
    write_mutated(bad_v);
    assert!(matches!(
        file.load(),
        Err(IpcTransportError::Credentials(_))
    ));

    // Classical/downgraded KEM algorithm id
    let mut bad_kem = base_val.clone();
    bad_kem["kem_alg_id"] = serde_json::json!(0);
    write_mutated(bad_kem);
    assert!(matches!(
        file.load(),
        Err(IpcTransportError::Credentials(_))
    ));

    // Wrong pairing key length
    let mut bad_key = base_val.clone();
    bad_key["pairing_key_b64"] = serde_json::json!(STANDARD_NO_PAD.encode([1u8; 16]));
    write_mutated(bad_key);
    assert!(matches!(
        file.load(),
        Err(IpcTransportError::Credentials(_))
    ));

    // Wrong fingerprint length
    let mut bad_fp = base_val.clone();
    bad_fp["server_ek_fingerprint_b64"] = serde_json::json!(STANDARD_NO_PAD.encode([2u8; 12]));
    write_mutated(bad_fp);
    assert!(matches!(
        file.load(),
        Err(IpcTransportError::Credentials(_))
    ));

    // Blank label
    let mut bad_label = base_val;
    bad_label["label"] = serde_json::json!("   ");
    write_mutated(bad_label);
    assert!(matches!(
        file.load(),
        Err(IpcTransportError::Credentials(_))
    ));

    // Saving an empty label is also rejected.
    let mut empty_creds = creds;
    empty_creds.label = "  ".into();
    assert!(matches!(
        file.save(&empty_creds),
        Err(IpcTransportError::Credentials(_))
    ));
}

#[cfg(unix)]
#[test]
fn paired_credential_file_rejects_world_or_group_readable_and_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(NATIVE_HOST_PAIRING_FILENAME);
    let file = PairedCredentialFile::new(&path);
    file.save(&sample_credentials("Browser Host")).unwrap();

    // Group-readable (0o640) must fail closed.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(
        file.load(),
        Err(IpcTransportError::Credentials(_))
    ));

    // World-readable (0o644) must fail closed.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        file.load(),
        Err(IpcTransportError::Credentials(_))
    ));

    // Restore 0o600 and confirm symlink target is rejected on both load and save.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link_path = dir.path().join("symlink-pairing.json");
    symlink(&path, &link_path).unwrap();
    let link_file = PairedCredentialFile::new(&link_path);
    assert!(matches!(
        link_file.load(),
        Err(IpcTransportError::Credentials(_))
    ));
    assert!(matches!(
        link_file.save(&sample_credentials("Attacker")),
        Err(IpcTransportError::Credentials(_))
    ));
    assert!(matches!(
        link_file.delete(),
        Err(IpcTransportError::Credentials(_))
    ));
}

#[test]
fn format_windows_acl_principal_handles_domain_and_local_users() {
    assert_eq!(
        format_windows_acl_principal(Some("CORP"), Some("alice")),
        Some("CORP\\alice".to_owned())
    );
    assert_eq!(
        format_windows_acl_principal(None, Some("alice")),
        Some("alice".to_owned())
    );
    assert_eq!(
        format_windows_acl_principal(Some("   "), Some("  bob  ")),
        Some("bob".to_owned())
    );
    assert_eq!(format_windows_acl_principal(Some("CORP"), Some("")), None);
    assert_eq!(format_windows_acl_principal(Some("CORP"), None), None);
}

#[test]
fn persistent_server_store_preserves_xwing_identity_and_clients_across_reload() {
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir
        .path()
        .join("ipc")
        .join(DEFAULT_IPC_SERVER_STORE_FILENAME);
    let keystore: Arc<dyn Keystore> = Arc::new(InMemoryKeystore::new());

    // First boot: creates encrypted file with fresh X-Wing server identity.
    let mut store =
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&keystore))
            .unwrap();
    assert_eq!(store.path(), store_path.as_path());
    assert!(store_path.exists());

    let initial_identity = store.server_identity();
    let initial_pk_bytes = initial_identity.public_key().to_bytes();
    let initial_fp = initial_identity.public_key().fingerprint();
    assert!(store.list_clients().is_empty());

    let rec_cli = sample_record("cx CLI", 1_750_000_001, initial_fp);
    let rec_mcp = sample_record("CiphArx MCP", 1_750_000_002, initial_fp);
    store.insert_and_persist(rec_cli.clone()).unwrap();
    store.insert_and_persist(rec_mcp.clone()).unwrap();

    // Debug formatting must never expose secret material.
    let dbg = format!("{store:?}");
    assert!(dbg.contains("<REDACTED>"));
    assert!(
        !dbg.contains(&STANDARD_NO_PAD.encode(rec_cli.pairing_key.expose_bytes())),
        "Debug must not leak pairing key"
    );

    // Ciphertext header must match `version (u16 BE = 1) || nonce (24 B) || AEAD(...)`
    // and contain zero plaintext labels or key bytes.
    let raw = fs::read(&store_path).unwrap();
    assert!(raw.len() > 2 + 24 + 16);
    assert_eq!(u16::from_be_bytes([raw[0], raw[1]]), 1);
    assert!(
        !raw.windows(b"CiphArx MCP".len())
            .any(|w| w == b"CiphArx MCP"),
        "store ciphertext must not contain plaintext client labels"
    );
    assert!(
        !raw.windows(b"cx CLI".len()).any(|w| w == b"cx CLI"),
        "store ciphertext must not contain plaintext client labels"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    drop(store);

    // Second boot: reload from disk using the same keystore.
    let mut reloaded =
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&keystore))
            .unwrap();
    assert_eq!(
        reloaded.server_identity().public_key().to_bytes(),
        initial_pk_bytes
    );
    assert_eq!(
        reloaded.server_identity().public_key().fingerprint(),
        initial_fp
    );

    let loaded_cli = reloaded
        .get_paired_client(rec_cli.client_id)
        .expect("CLI client must survive restart");
    assert_eq!(loaded_cli.label, "cx CLI");
    assert_eq!(
        loaded_cli.pairing_key.expose_bytes(),
        rec_cli.pairing_key.expose_bytes()
    );
    assert_eq!(loaded_cli.server_ek_fingerprint, initial_fp);

    let summaries = reloaded.list_clients();
    assert_eq!(
        summaries,
        vec![
            PairedClientSummary {
                client_id: rec_cli.client_id,
                label: "cx CLI".into(),
                paired_at_unix_secs: 1_750_000_001,
            },
            PairedClientSummary {
                client_id: rec_mcp.client_id,
                label: "CiphArx MCP".into(),
                paired_at_unix_secs: 1_750_000_002,
            },
        ]
    );

    // Snapshot exposes the same records for lock-free handshakes.
    let snap = reloaded.snapshot();
    assert!(snap.get_paired_client(rec_cli.client_id).is_some());
    assert!(snap.get_paired_client(rec_mcp.client_id).is_some());

    // Revoke one client and verify persistence across a third reload.
    assert!(reloaded.revoke_and_persist(rec_cli.client_id).unwrap());
    assert!(!reloaded.revoke_and_persist(Uuid::nil()).unwrap());
    drop(reloaded);

    let after_revoke =
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&keystore))
            .unwrap();
    assert!(after_revoke.get_paired_client(rec_cli.client_id).is_none());
    assert!(after_revoke.get_paired_client(rec_mcp.client_id).is_some());
    assert_eq!(after_revoke.list_clients().len(), 1);
}

#[test]
fn persistent_server_store_fails_closed_on_wrong_key_or_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join(DEFAULT_IPC_SERVER_STORE_FILENAME);
    let ks_a: Arc<dyn Keystore> = Arc::new(InMemoryKeystore::new());
    let ks_b: Arc<dyn Keystore> = Arc::new(InMemoryKeystore::new());

    let store =
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&ks_a))
            .unwrap();
    drop(store);

    // Wrong keystore key must fail closed.
    let wrong_key =
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&ks_b));
    assert!(matches!(wrong_key, Err(IpcTransportError::Credentials(_))));

    let original = fs::read(&store_path).unwrap();

    // Flip a byte in the AEAD ciphertext/tag.
    let mut tampered_ct = original.clone();
    let last = tampered_ct.len() - 1;
    tampered_ct[last] ^= 0x01;
    fs::write(&store_path, &tampered_ct).unwrap();
    assert!(matches!(
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&ks_a)),
        Err(IpcTransportError::Credentials(_))
    ));

    // Flip a byte in the 24-byte nonce.
    let mut tampered_nonce = original.clone();
    tampered_nonce[4] ^= 0x80;
    fs::write(&store_path, &tampered_nonce).unwrap();
    assert!(matches!(
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&ks_a)),
        Err(IpcTransportError::Credentials(_))
    ));

    // Unsupported ciphertext version.
    let mut bad_ver = original.clone();
    bad_ver[0] = 0;
    bad_ver[1] = 2;
    fs::write(&store_path, &bad_ver).unwrap();
    assert!(matches!(
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&ks_a)),
        Err(IpcTransportError::Credentials(_))
    ));

    // Truncated file.
    fs::write(&store_path, &original[..10]).unwrap();
    assert!(matches!(
        PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&ks_a)),
        Err(IpcTransportError::Credentials(_))
    ));

    // Restore original and verify Unix permission rejection.
    fs::write(&store_path, &original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            PersistentIpcServerStore::load_or_create_with_keystore(&store_path, Arc::clone(&ks_a)),
            Err(IpcTransportError::Credentials(_))
        ));
    }
}
