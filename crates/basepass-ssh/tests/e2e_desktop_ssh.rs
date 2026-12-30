// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop SSH Agent & Git `SSHSIG` E2E test suite (`W7-S6` / Board T34).
//!
//! Exercises the real `basepass-ssh` local OpenSSH agent (`SshAgentServerHandle`) and Git
//! `SSHSIG` signing helpers backed by an encrypted `BasePassVault`:
//! - Real OS transport (Unix domain socket with `0o700` dir / `0o600` socket permissions;
//!   Windows named pipe with owner DACL) and clean socket teardown on `stop()`.
//! - Vault-backed Ed25519, passphrase-protected ECDSA P-256, and RSA-3072 keys (while strictly
//!   omitting trashed SSH key items).
//! - RFC 8332 RSA SHA-256 (`RSA_SHA2_256`), RSA SHA-512 (`RSA_SHA2_512`), `flags = 0`
//!   defaulting to `rsa-sha2-512`, and hard rejection of legacy SHA-1 `ssh-rsa`.
//! - Per-use owner approval (`SshApprovalGate`), owner denial fail-closed, key-mutation command
//!   refusal (`add_identity`, `remove_identity`, `remove_all_identities`), and locked-vault
//!   fail-closed behavior (empty identity list + sign refused without prompting the owner,
//!   restored immediately after unlock).
//! - Git `SSHSIG` signing/verification, `allowed_signers` + `.gitconfig` rendering, and zero
//!   private-key/passphrase leakage in `Debug`, `Display`, error messages, or approval prompts.

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use basepass_core::ItemType;
use basepass_core::ids::ItemId;
use basepass_core::item::{
    ItemContent, ItemMetadata, ItemPayload, SshKeyItem, SshKeyType, VaultItem,
};
use basepass_crypto::secret::SecretString;
use basepass_ssh::ssh_agent_lib::agent::Session as _;
use basepass_ssh::ssh_agent_lib::proto::{
    AddIdentity, PrivateCredential, PublicCredential, RemoveIdentity, SignRequest,
    signature as agent_sig_flags,
};
use basepass_ssh::ssh_key::rand_core::UnwrapErr;
use basepass_ssh::ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey, Signature, SshSig,
};
use basepass_ssh::{
    SshAgentEndpoint, SshAgentError, SshAgentServerHandle, SshApprovalGate, SshSignApprovalRequest,
    SshSignPurpose, classify_ssh_sign_payload, compute_ssh_fingerprint, render_allowed_signers,
    render_git_ssh_signing_config, sign_git_sshsig, sign_ssh_payload, verify_git_sshsig,
};
use basepass_store::{BasePassVault, VaultOpenOptions, VaultProfile, VaultStore};
use getrandom::SysRng;
use privatebase::{LockConfig, Options, QuickstartKeystore};
use rsa::signature::{Signer as _, Verifier as _};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const MASTER_PASSWORD: &str = "correct-horse-w7-e2e-ssh-vault!";
const ECDSA_PASSPHRASE_SENTINEL: &str = "w7-e2e-ecdsa-passphrase-sentinel-991!";
const WRONG_PASSPHRASE_SENTINEL: &str = "w7-e2e-wrong-passphrase-sentinel-404!";

/// Non-secret RSA-3072 OpenSSH test vector from RustCrypto `ssh-key` (`user@example.com`).
const TEST_RSA_3072_PRIVATE_KEY: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEApo5HjJvJNyZDa39enm+aRuG3O+wejLd1TeLGpbbEVfLwEqclmvz5
QYHWnpXTmjSeTStIKlNysolDcx23XHPOe9nuyFAQyUv65WlgEYki+GqLNlWzV9JOemec2K
fZv26uZvf5pW/j0JDQYyIYpoKWDYqtk8AYmHgOrS2+/XD7RwNHF+QS5P2uaFKS7IkeJCP3
/kPfL1QymrCl11YeWC5C6G667gwenq9gPXznCFBdDuCQkS4fw3NetYBN30K2EzEHp26aWc
38a2X0PGMCz7yo56pvl0V/qW07Wibo9BIE0s1CvhGcaEsPAjcImaca48HnEzFUPMP7K0Jo
eAARrk6pNMD/B3CO4YPn6Qb+5Ino4eV/znocbfj7rvObvRlV29WtGr/74Sb1AgXLiErwgP
89cFSdMXS4W9f2Ykw3U88jW2UNDkIo8yvntUpZDYaft3hlWbt6TWb506acCF798IOpFdR6
HZFhoIdWsmOwbnOdmfKJA2KryWreQszo+TmkDa/5AAAFiD9lruM/Za7jAAAAB3NzaC1yc2
EAAAGBAKaOR4ybyTcmQ2t/Xp5vmkbhtzvsHoy3dU3ixqW2xFXy8BKnJZr8+UGB1p6V05o0
nk0rSCpTcrKJQ3Mdt1xzznvZ7shQEMlL+uVpYBGJIvhqizZVs1fSTnpnnNin2b9urmb3+a
Vv49CQ0GMiGKaClg2KrZPAGJh4Dq0tvv1w+0cDRxfkEuT9rmhSkuyJHiQj9/5D3y9UMpqw
pddWHlguQuhuuu4MHp6vYD185whQXQ7gkJEuH8NzXrWATd9CthMxB6dumlnN/Gtl9DxjAs
+8qOeqb5dFf6ltO1om6PQSBNLNQr4RnGhLDwI3CJmnGuPB5xMxVDzD+ytCaHgAEa5OqTTA
/wdwjuGD5+kG/uSJ6OHlf856HG34+67zm70ZVdvVrRq/++Em9QIFy4hK8ID/PXBUnTF0uF
vX9mJMN1PPI1tlDQ5CKPMr57VKWQ2Gn7d4ZVm7ek1m+dOmnAhe/fCDqRXUeh2RYaCHVrJj
sG5znZnyiQNiq8lq3kLM6Pk5pA2v+QAAAAMBAAEAAAGAa2MLEMaVCsDZ8WJzEDYmw5LewH
zyCYpz0J7ps4jOuBfl4DDy1yZKU4kyZpd1klRgyKKiad/Z8PD9kyhSxAJK3KHcCj1NRWx+
vRGfBk9kQ8T2Mzc4ZeRMAzHw9+PpSjtDqVIzHQ6yVRQ5t+ERAbLqqpqCZeQSN6QY2mHHZc
NF0Dh1yxqbcBd8Lvkmj+msjGLAj6kVKn/gDMrecqOs9vAE5bYXQkqAJ5ItvBdfIoYmKeRy
cZjKlAs7wkySaOOrX15ZZbg4fhRwZ5s+poCWX4FZPLFBMQ1MQVaeJbN2otxO2S+RSbdelw
6CJHMJRswg81H4EVsbv8uzj2vQbGIEcrdtZB01gCre8VIgq5sqV+NZGP4n4TgRnMpWqYzP
PA/Gg6GfJyGodm7N2cV2d2YmVvPT4FMl8/s3MmYj277GOz2YSDCy3Se+u2vS7VNF3/8Y3x
gGrevO2phFgElokwaBrD5SMTjFIWyxNZl+PhQ6eBasw9h0HqzsfhX1PaDwgQaRcI2dAAAA
wFRAWqZjrp4IADWnEAL0w1HX0ALDUgByXm3A/22QGjBLEDouoBZQeZbTGTWLW+pP60CY9T
BSjxK5jFDH3fyF/Er5JXuvmqcjXN9GdzSbd+UqQKXi9EEi0YzkCUGRTpkWnEi3CImNKYaW
VmB7fi62NUHgu9Vo5Pd0vsMTfQKlkcjHey4Yjdb3Lu9c/xknzeVzpMoNQ8K2xqlXIURRIu
HPaqXwW2XLnIYST595+inwXj8G87g+3KmUH1cWUOD7RoquTAAAAMEA0R564khkDTsgKTaR
iGVEzf4HeamqtWyPlia/HmZIv9mIvbCsfRGnPjQFYzbUrTkA/3GE7kBLhLrrEaKjAvmC2U
7vt1cDDsbXfZEV6u+Aq1dJoPW1kLKZ/96U+ZMN7bqyrzMwlbCKUEubMPERLc5R837QDQQz
Q9Qg0uL7iL1/iBt8iZDki5P9HShPzIwcB/vvwE0CklsvFZqan1Zwc+HJT9xuRy9IljvhbF
xUU4Vq0r95FuQsNudaUBiRDY2tA41zAAAAwQDL5Q5+zfXiyG52ypS+iwwFsJBB0rzd7rRn
LnEg6syDgOXWt3yFWDxQj47o1VfKvLbfroxyOF8PaTRevBWl3+yUnAdw0C15Rd01klYtpz
iGYuBTxUVNJpDeKmPMVV4aAQ4toK4wfRwR+FKpx1aOAvk9SbKo+Se3mUOykgytMhqiCEEJ
0TbQhcHQXDn0w2z4n9w8ZqdV5j9EbhYwKxNZlADwqDMhoua5FT3wLwPeMY6gkDkoKFPyAR
4JBdEVdmfK8eMAAAAQdXNlckBleGFtcGxlLmNvbQECAw==
-----END OPENSSH PRIVATE KEY-----";

const TEST_RSA_3072_PUBLIC_KEY: &str = "\
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCmjkeMm8k3JkNrf16eb5pG4bc77B6Mt3VN4saltsRV8vASpyWa/PlBgdaeldOaNJ5NK0gqU3KyiUNzHbdcc8572e7IUBDJS/rlaWARiSL4aos2VbNX0k56Z5zYp9m/bq5m9/mlb+PQkNBjIhimgpYNiq2TwBiYeA6tLb79cPtHA0cX5BLk/a5oUpLsiR4kI/f+Q98vVDKasKXXVh5YLkLobrruDB6er2A9fOcIUF0O4JCRLh/Dc161gE3fQrYTMQenbppZzfxrZfQ8YwLPvKjnqm+XRX+pbTtaJuj0EgTSzUK+EZxoSw8CNwiZpxrjwecTMVQ8w/srQmh4ABGuTqk0wP8HcI7hg+fpBv7kiejh5X/Oehxt+Puu85u9GVXb1a0av/vhJvUCBcuISvCA/z1wVJ0xdLhb1/ZiTDdTzyNbZQ0OQijzK+e1SlkNhp+3eGVZu3pNZvnTppwIXv3wg6kV1HodkWGgh1ayY7Buc52Z8okDYqvJat5CzOj5OaQNr/k= user@example.com";

fn make_ssh_item(
    private_key: &PrivateKey,
    key_type: SshKeyType,
    passphrase: Option<&str>,
    comment: &str,
) -> (SshKeyItem, String) {
    let public_key = private_key
        .public_key()
        .to_openssh()
        .expect("encode public key");
    let fingerprint = private_key.fingerprint(HashAlg::Sha256).to_string();
    let pem = match passphrase {
        Some(pass) => private_key
            .encrypt(&mut SysRng, pass)
            .expect("encrypt key")
            .to_openssh(LineEnding::LF)
            .expect("encode encrypted pem"),
        None => private_key
            .to_openssh(LineEnding::LF)
            .expect("encode plaintext pem"),
    };
    let pem_text = pem.to_string();
    let item = SshKeyItem {
        private_key: SecretString::from(pem_text.clone()),
        public_key,
        fingerprint,
        key_type: Some(key_type),
        passphrase: passphrase.map(SecretString::from),
        comment: Some(comment.to_owned()),
    };
    (item, pem_text)
}

fn build_userauth_payload(user: &str, alg: &str, pubkey_blob: &[u8]) -> Vec<u8> {
    fn push_ssh_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(bytes);
    }

    let mut data = Vec::new();
    push_ssh_bytes(&mut data, &[0xC7; 32]); // session_id
    data.push(50); // SSH_MSG_USERAUTH_REQUEST
    push_ssh_bytes(&mut data, user.as_bytes());
    push_ssh_bytes(&mut data, b"ssh-connection");
    push_ssh_bytes(&mut data, b"publickey");
    data.push(1); // TRUE
    push_ssh_bytes(&mut data, alg.as_bytes());
    push_ssh_bytes(&mut data, pubkey_blob);
    data
}

struct RecordingApprovalGate {
    allow: AtomicBool,
    requests: Mutex<Vec<SshSignApprovalRequest>>,
}

impl RecordingApprovalGate {
    fn new(allow: bool) -> Self {
        Self {
            allow: AtomicBool::new(allow),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn set_allow(&self, allow: bool) {
        self.allow.store(allow, Ordering::SeqCst);
    }

    fn recorded(&self) -> Vec<SshSignApprovalRequest> {
        self.requests.lock().expect("lock").clone()
    }
}

#[basepass_ssh::async_trait]
impl SshApprovalGate for RecordingApprovalGate {
    async fn request_sign_approval(&self, req: &SshSignApprovalRequest) -> bool {
        self.requests.lock().expect("lock").push(req.clone());
        self.allow.load(Ordering::SeqCst)
    }
}

#[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
async fn connect_agent_client(
    endpoint: &SshAgentEndpoint,
) -> basepass_ssh::ssh_agent_lib::client::Client<tokio::net::UnixStream> {
    let SshAgentEndpoint::UnixPath(path) = endpoint else {
        panic!("expected UnixPath on Unix");
    };
    let stream = tokio::net::UnixStream::connect(path)
        .await
        .expect("connect unix ssh-agent socket");
    basepass_ssh::ssh_agent_lib::client::Client::new(stream)
}

#[cfg(windows)]
async fn connect_agent_client(
    endpoint: &SshAgentEndpoint,
) -> basepass_ssh::ssh_agent_lib::client::Client<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let SshAgentEndpoint::NamedPipe(pipe) = endpoint else {
        panic!("expected NamedPipe on Windows");
    };
    let stream = ClientOptions::new()
        .open(pipe)
        .expect("connect windows ssh-agent named pipe");
    basepass_ssh::ssh_agent_lib::client::Client::new(stream)
}

#[cfg(any(all(unix, not(target_os = "ios"), not(target_os = "android")), windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_desktop_ssh_agent_ed25519_ecdsa_rsa_approval_denial_and_lock_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot("w7-e2e-ssh-slot")
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    let vault = Arc::new(
        BasePassVault::open(
            tmp.path().join("personal.db"),
            VaultOpenOptions::new("W7 SSH E2E Vault")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::never())
                .with_privatebase_options(pb_opts),
        )
        .await
        .expect("open test vault"),
    );
    vault
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure master password");

    // 1. Ed25519 key (unencrypted)
    let ed_priv =
        PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("ed25519 keygen");
    let (ed_ssh, ed_pem) = make_ssh_item(&ed_priv, SshKeyType::Ed25519, None, "dev@basepass.app");
    let ed_id = ItemId::new_v7(TEST_NOW_MS, [0x11; 10]);
    vault
        .put_item(
            &VaultItem::new(
                ItemMetadata::new(
                    ed_id,
                    vault.vault_id(),
                    ItemType::SshKey,
                    "Developer Ed25519",
                    TEST_NOW_MS,
                ),
                ItemPayload::new(ItemContent::SshKey(ed_ssh.clone())),
            )
            .expect("valid ed item"),
            TEST_NOW_MS,
        )
        .await
        .expect("put ed item");

    // 2. Passphrase-protected ECDSA P-256 key
    let ecdsa_priv = PrivateKey::random(
        &mut UnwrapErr(SysRng),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .expect("p256 keygen");
    let (ecdsa_ssh, ecdsa_pem) = make_ssh_item(
        &ecdsa_priv,
        SshKeyType::EcdsaP256,
        Some(ECDSA_PASSPHRASE_SENTINEL),
        "ops-ecdsa@basepass.app",
    );
    let ecdsa_id = ItemId::new_v7(TEST_NOW_MS + 1, [0x22; 10]);
    vault
        .put_item(
            &VaultItem::new(
                ItemMetadata::new(
                    ecdsa_id,
                    vault.vault_id(),
                    ItemType::SshKey,
                    "Ops ECDSA P-256",
                    TEST_NOW_MS + 1,
                ),
                ItemPayload::new(ItemContent::SshKey(ecdsa_ssh.clone())),
            )
            .expect("valid ecdsa item"),
            TEST_NOW_MS + 1,
        )
        .await
        .expect("put ecdsa item");

    // 3. RSA-3072 key (RFC 8332 SHA-256 / SHA-512; never legacy SHA-1 ssh-rsa)
    let rsa_fp = compute_ssh_fingerprint(TEST_RSA_3072_PUBLIC_KEY).expect("rsa fp");
    let rsa_ssh = SshKeyItem {
        private_key: SecretString::from(TEST_RSA_3072_PRIVATE_KEY),
        public_key: TEST_RSA_3072_PUBLIC_KEY.to_owned(),
        fingerprint: rsa_fp,
        key_type: Some(SshKeyType::Rsa),
        passphrase: None,
        comment: Some("release-rsa@basepass.app".to_owned()),
    };
    let rsa_pk = PublicKey::from_openssh(TEST_RSA_3072_PUBLIC_KEY).expect("rsa pk");
    let rsa_id = ItemId::new_v7(TEST_NOW_MS + 2, [0x33; 10]);
    vault
        .put_item(
            &VaultItem::new(
                ItemMetadata::new(
                    rsa_id,
                    vault.vault_id(),
                    ItemType::SshKey,
                    "Release RSA-3072",
                    TEST_NOW_MS + 2,
                ),
                ItemPayload::new(ItemContent::SshKey(rsa_ssh)),
            )
            .expect("valid rsa item"),
            TEST_NOW_MS + 2,
        )
        .await
        .expect("put rsa item");

    // 4. Trashed key must never be advertised or signed with
    let trashed_priv =
        PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("trashed keygen");
    let (trashed_ssh, _) = make_ssh_item(
        &trashed_priv,
        SshKeyType::Ed25519,
        None,
        "trashed@basepass.app",
    );
    let trashed_id = ItemId::new_v7(TEST_NOW_MS + 3, [0x44; 10]);
    vault
        .put_item(
            &VaultItem::new(
                ItemMetadata::new(
                    trashed_id,
                    vault.vault_id(),
                    ItemType::SshKey,
                    "Trashed SSH Key",
                    TEST_NOW_MS + 3,
                ),
                ItemPayload::new(ItemContent::SshKey(trashed_ssh)),
            )
            .expect("valid trashed item"),
            TEST_NOW_MS + 3,
        )
        .await
        .expect("put trashed item");
    vault
        .trash_item(trashed_id, TEST_NOW_MS + 4)
        .await
        .expect("trash item");

    let vault_slot = Arc::new(RwLock::new(Some(Arc::clone(&vault))));
    let gate = Arc::new(RecordingApprovalGate::new(true));

    #[cfg(unix)]
    let endpoint = SshAgentEndpoint::UnixPath(tmp.path().join("ssh-e2e").join("ssh-agent.sock"));
    #[cfg(windows)]
    let endpoint = SshAgentEndpoint::NamedPipe(format!(
        r"\\.\pipe\basepass-w7-e2e-ssh-{}",
        uuid::Uuid::now_v7()
    ));

    let mut server = SshAgentServerHandle::start(
        Some(endpoint.clone()),
        Arc::clone(&vault_slot),
        Arc::clone(&gate) as Arc<dyn SshApprovalGate>,
    )
    .expect("start ssh agent server");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let SshAgentEndpoint::UnixPath(ref sock_path) = endpoint else {
            panic!("expected unix path");
        };
        let dir_mode = std::fs::metadata(sock_path.parent().expect("parent"))
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = std::fs::metadata(sock_path)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "agent socket parent dir must be 0o700");
        assert_eq!(sock_mode, 0o600, "agent socket must be 0o600");
    }

    let mut client = connect_agent_client(server.endpoint()).await;

    // Unlocked vault lists exactly the 3 active keys (never the trashed key).
    let ids = client
        .request_identities()
        .await
        .expect("request identities");
    assert_eq!(ids.len(), 3);
    assert!(
        ids.iter()
            .any(|id| id.credential.key_data() == ed_priv.public_key().key_data())
    );
    assert!(
        ids.iter()
            .any(|id| id.credential.key_data() == ecdsa_priv.public_key().key_data())
    );
    assert!(
        ids.iter()
            .any(|id| id.credential.key_data() == rsa_pk.key_data())
    );
    assert!(
        !ids.iter()
            .any(|id| id.credential.key_data() == trashed_priv.public_key().key_data())
    );

    // Approved SSH userauth signing with Ed25519
    let ed_blob = ed_priv.public_key().to_bytes().expect("ed blob");
    let userauth_data = build_userauth_payload("git", "ssh-ed25519", &ed_blob);
    assert_eq!(
        classify_ssh_sign_payload(&userauth_data),
        SshSignPurpose::SshAuthentication
    );
    let expected_userauth_hash = hex::encode(Sha256::digest(&userauth_data));
    let ed_sig = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ed_priv.public_key().key_data().clone()),
            data: userauth_data.clone(),
            flags: 0,
        })
        .await
        .expect("approved ed25519 userauth sign");
    ed_priv
        .public_key()
        .key_data()
        .verify(&userauth_data, &ed_sig)
        .expect("verify ed25519 userauth signature");

    // Approved RSA-3072 signing over wire with RFC 8332 flags (SHA-256, SHA-512, and flags=0 -> SHA-512)
    let git_data = SshSig::signed_data("git", HashAlg::Sha512, b"tree 4b825dc\n\nWave 7 release")
        .expect("git signed data");
    let rsa_sig_256 = client
        .sign(SignRequest {
            credential: PublicCredential::Key(rsa_pk.key_data().clone()),
            data: git_data.clone(),
            flags: agent_sig_flags::RSA_SHA2_256,
        })
        .await
        .expect("approved rsa-sha2-256 sign");
    assert_eq!(
        rsa_sig_256.algorithm(),
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256)
        }
    );
    rsa_pk
        .key_data()
        .verify(&git_data, &rsa_sig_256)
        .expect("verify rsa-sha2-256");

    let rsa_sig_512 = client
        .sign(SignRequest {
            credential: PublicCredential::Key(rsa_pk.key_data().clone()),
            data: git_data.clone(),
            flags: agent_sig_flags::RSA_SHA2_512,
        })
        .await
        .expect("approved rsa-sha2-512 sign");
    assert_eq!(
        rsa_sig_512.algorithm(),
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }
    );
    rsa_pk
        .key_data()
        .verify(&git_data, &rsa_sig_512)
        .expect("verify rsa-sha2-512");

    let rsa_sig_default = client
        .sign(SignRequest {
            credential: PublicCredential::Key(rsa_pk.key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await
        .expect("approved rsa default sign");
    assert_eq!(
        rsa_sig_default.algorithm(),
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        },
        "flags=0 must upgrade to rsa-sha2-512 and never downgrade to legacy SHA-1 ssh-rsa"
    );
    rsa_pk
        .key_data()
        .verify(&git_data, &rsa_sig_default)
        .expect("verify rsa default");

    // Verify approval prompt audit metadata and zero private-key/passphrase leakage
    let recorded = gate.recorded();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0].item_id, ed_id);
    assert_eq!(recorded[0].purpose, SshSignPurpose::SshAuthentication);
    assert_eq!(recorded[0].peer_pid, Some(std::process::id()));
    assert_eq!(recorded[0].data_sha256_hex, expected_userauth_hash);
    assert_eq!(recorded[1].item_id, rsa_id);
    assert_eq!(recorded[1].purpose, SshSignPurpose::GitSigning);
    for req in &recorded {
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("OPENSSH PRIVATE KEY"));
        assert!(!dbg.contains(&ed_pem));
        assert!(!dbg.contains(&ecdsa_pem));
        assert!(!dbg.contains(ECDSA_PASSPHRASE_SENTINEL));
        assert!(!dbg.contains(MASTER_PASSWORD));
    }

    // Owner denial fails closed
    gate.set_allow(false);
    let denied = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ed_priv.public_key().key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await;
    assert!(denied.is_err(), "owner denial must fail closed");
    assert_eq!(gate.recorded().len(), 5);

    // Key mutation commands are permanently rejected (vault is the sole source of truth)
    assert!(
        client
            .add_identity(AddIdentity {
                credential: PrivateCredential::Key {
                    privkey: ed_priv.key_data().clone(),
                    comment: "untrusted-inject".to_owned(),
                },
            })
            .await
            .is_err()
    );
    assert!(
        client
            .remove_identity(RemoveIdentity {
                credential: PublicCredential::Key(ed_priv.public_key().key_data().clone()),
            })
            .await
            .is_err()
    );
    assert!(client.remove_all_identities().await.is_err());

    // Vault lock -> fail closed immediately: empty identities and sign refused BEFORE approval prompt
    gate.set_allow(true);
    vault.lock().expect("lock vault");
    let locked_ids = client
        .request_identities()
        .await
        .expect("locked request_identities");
    assert!(
        locked_ids.is_empty(),
        "locked vault must advertise zero identities"
    );

    let locked_sign = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ecdsa_priv.public_key().key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await;
    assert!(locked_sign.is_err(), "locked vault must refuse signing");
    assert_eq!(
        gate.recorded().len(),
        5,
        "locked vault must fail closed before invoking approval gate"
    );

    // Unlock restores identities and passphrase-protected ECDSA P-256 signing
    vault
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock vault");
    let unlocked_ids = client
        .request_identities()
        .await
        .expect("unlocked identities");
    assert_eq!(unlocked_ids.len(), 3);

    let ecdsa_sig = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ecdsa_priv.public_key().key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await
        .expect("approved passphrase-encrypted ecdsa sign after unlock");
    ecdsa_priv
        .public_key()
        .key_data()
        .verify(&git_data, &ecdsa_sig)
        .expect("verify ecdsa signature");

    drop(client);
    server.stop();

    #[cfg(unix)]
    if let SshAgentEndpoint::UnixPath(ref sock_path) = endpoint {
        assert!(
            !sock_path.exists(),
            "Unix ssh-agent socket must be removed on stop()"
        );
    }

    drop(vault_slot);
    if let Ok(v) = Arc::try_unwrap(vault) {
        v.close().await;
    }
}

#[test]
fn e2e_git_sshsig_armoring_allowed_signers_legacy_sha1_rejection_and_zero_secret_leakage() {
    let commit_payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nWave 7 signed commit\n";

    // 1. Ed25519 Git SSHSIG round-trip + allowed_signers + .gitconfig snippet
    let ed_priv =
        PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("ed25519 keygen");
    let (ed_item, ed_pem) = make_ssh_item(&ed_priv, SshKeyType::Ed25519, None, "dev@basepass.app");
    let armored_ed = sign_git_sshsig(&ed_item, commit_payload).expect("sign git sshsig ed25519");
    assert!(armored_ed.contains("-----BEGIN SSH SIGNATURE-----"));
    assert!(!armored_ed.contains(&ed_pem));
    verify_git_sshsig(&ed_item.public_key, &armored_ed, commit_payload)
        .expect("verify ed25519 git sshsig");
    assert!(
        verify_git_sshsig(&ed_item.public_key, &armored_ed, b"tampered commit body").is_err(),
        "tampered commit payload must fail SSHSIG verification"
    );

    let allowed = render_allowed_signers("dev@basepass.app", ed_item.public_key.as_str())
        .expect("render allowed_signers");
    assert!(allowed.contains("dev@basepass.app"));
    assert!(allowed.contains("ssh-ed25519"));
    assert!(!allowed.contains(&ed_pem));

    let gitconfig = render_git_ssh_signing_config(
        &ed_item.public_key,
        Path::new("/Users/example/.config/basepass/allowed_signers"),
        None,
    );
    assert!(gitconfig.contains("format = ssh"));
    assert!(gitconfig.contains("gpgsign = true"));
    assert!(!gitconfig.contains(&ed_pem));

    // 2. Passphrase-protected ECDSA P-256 Git SSHSIG + zero passphrase leakage on error
    let ecdsa_priv = PrivateKey::random(
        &mut UnwrapErr(SysRng),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .expect("p256 keygen");
    let (ecdsa_item, ecdsa_pem) = make_ssh_item(
        &ecdsa_priv,
        SshKeyType::EcdsaP256,
        Some(ECDSA_PASSPHRASE_SENTINEL),
        "ops@basepass.app",
    );
    let wrong_pass_item = SshKeyItem {
        passphrase: Some(SecretString::from(WRONG_PASSPHRASE_SENTINEL)),
        ..ecdsa_item.clone()
    };
    let wrong_err =
        sign_git_sshsig(&wrong_pass_item, commit_payload).expect_err("wrong passphrase must fail");
    let wrong_err_str = format!("{wrong_err} | {wrong_err:?}");
    assert!(!wrong_err_str.contains(WRONG_PASSPHRASE_SENTINEL));
    assert!(!wrong_err_str.contains(ECDSA_PASSPHRASE_SENTINEL));
    assert!(!wrong_err_str.contains(&ecdsa_pem));

    let missing_pass_item = SshKeyItem {
        passphrase: None,
        ..ecdsa_item.clone()
    };
    assert!(matches!(
        sign_ssh_payload(&missing_pass_item, commit_payload, 0),
        Err(SshAgentError::PassphraseRequired)
    ));

    let armored_ecdsa = sign_git_sshsig(&ecdsa_item, commit_payload).expect("ecdsa git sshsig");
    verify_git_sshsig(&ecdsa_item.public_key, &armored_ecdsa, commit_payload)
        .expect("verify ecdsa git sshsig");

    // 3. RSA-3072 Git SSHSIG succeeds with SHA-512 while legacy SHA-1 `ssh-rsa` is strictly banned
    let rsa_fp = compute_ssh_fingerprint(TEST_RSA_3072_PUBLIC_KEY).expect("rsa fp");
    let rsa_item = SshKeyItem {
        private_key: SecretString::from(TEST_RSA_3072_PRIVATE_KEY),
        public_key: TEST_RSA_3072_PUBLIC_KEY.to_owned(),
        fingerprint: rsa_fp,
        key_type: Some(SshKeyType::Rsa),
        passphrase: None,
        comment: Some("release@basepass.app".to_owned()),
    };
    let armored_rsa = sign_git_sshsig(&rsa_item, commit_payload).expect("rsa git sshsig");
    verify_git_sshsig(&rsa_item.public_key, &armored_rsa, commit_payload)
        .expect("verify rsa git sshsig");

    let rsa_priv = PrivateKey::from_openssh(TEST_RSA_3072_PRIVATE_KEY).expect("rsa priv");
    let rsa_kp = rsa_priv.key_data().rsa().expect("rsa keypair");
    assert!(
        (rsa_kp, Option::<HashAlg>::None)
            .try_sign(commit_payload)
            .is_err(),
        "legacy SHA-1 ssh-rsa signing must remain disabled"
    );
    let rsa_signed = sign_ssh_payload(&rsa_item, commit_payload, agent_sig_flags::RSA_SHA2_512)
        .expect("rsa-sha2-512");
    let legacy_sha1_sig = Signature::new(
        Algorithm::Rsa { hash: None },
        rsa_signed.signature_bytes.as_slice(),
    )
    .expect("legacy sha1 container");
    let rsa_pk = PublicKey::from_openssh(TEST_RSA_3072_PUBLIC_KEY).expect("rsa pk");
    assert!(
        rsa_pk
            .key_data()
            .verify(commit_payload, &legacy_sha1_sig)
            .is_err(),
        "legacy SHA-1 ssh-rsa verification must remain rejected"
    );
}
