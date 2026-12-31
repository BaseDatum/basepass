// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for `arxiph-ssh` (`Seam W4-S3` / T18):
//! - Key parsing, SHA-256 fingerprinting, passphrase-encrypted key decryption, and RFC 8332
//!   RSA SHA-256 / SHA-512 signing flags (Ed25519, ECDSA P-256, RSA-3072)
//! - Signing payload classification (`GitSigning`, generic `SshSig`, `SshAuthentication`, `Unknown`)
//! - Git `SSHSIG` armoring/verification, `allowed_signers`, and `.gitconfig` generation
//! - End-to-end local OpenSSH agent server over OS socket / named pipe with `0700`/`0600`
//!   permissions, per-use owner approval & denial, vault lock/unlock fail-closed enforcement,
//!   and rejection of key-mutation commands (`add_identity`, `remove_identity`, `remove_all`)

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use arxiph_core::ItemType;
use arxiph_core::ids::ItemId;
use arxiph_core::item::{
    ItemContent, ItemMetadata, ItemPayload, SshKeyItem, SshKeyType, VaultItem,
};
use arxiph_crypto::secret::SecretString;
use arxiph_ssh::ssh_agent_lib::agent::Session as _;
use arxiph_ssh::ssh_agent_lib::proto::{
    AddIdentity, PrivateCredential, PublicCredential, RemoveIdentity, SignRequest,
    signature as agent_sig_flags,
};
use arxiph_ssh::ssh_key::rand_core::UnwrapErr;
use arxiph_ssh::ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey, Signature, SshSig,
};
use arxiph_ssh::{
    DEFAULT_SSH_AGENT_SOCKET_FILENAME, SshAgentEndpoint, SshAgentError, SshAgentServerHandle,
    SshApprovalGate, SshSignApprovalRequest, SshSignPurpose, classify_ssh_sign_payload,
    compute_ssh_fingerprint, default_ssh_agent_endpoint, parse_vault_ssh_public_key,
    render_allowed_signers, render_git_ssh_signing_config, sign_git_sshsig, sign_ssh_payload,
    verify_git_sshsig,
};
use arxiph_store::{ArxiphVault, VaultOpenOptions, VaultProfile, VaultStore};
use getrandom::SysRng;
use privatebase::{LockConfig, Options, QuickstartKeystore};
use rsa::signature::{Signer as _, Verifier as _};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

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
) -> SshKeyItem {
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
    SshKeyItem {
        private_key: SecretString::from(pem.to_string()),
        public_key,
        fingerprint,
        key_type: Some(key_type),
        passphrase: passphrase.map(SecretString::from),
        comment: Some(comment.to_owned()),
    }
}

fn build_userauth_payload(user: &str, alg: &str, pubkey_blob: &[u8]) -> Vec<u8> {
    fn push_ssh_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(bytes);
    }

    let mut data = Vec::new();
    push_ssh_bytes(&mut data, &[0xAB; 32]); // session_id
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

#[arxiph_ssh::async_trait]
impl SshApprovalGate for RecordingApprovalGate {
    async fn request_sign_approval(&self, req: &SshSignApprovalRequest) -> bool {
        self.requests.lock().expect("lock").push(req.clone());
        self.allow.load(Ordering::SeqCst)
    }
}

#[test]
fn ed25519_ecdsa_and_rsa_keys_parse_fingerprint_and_sign_with_rfc8332_flags() {
    let payload = b"Arxiph Wave 4 SSH signing test payload";
    let item_id = ItemId::new_v7(1_767_052_800_000, [0x01; 10]);

    // 1. Ed25519 key (unencrypted)
    let ed_priv =
        PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("ed25519 keygen");
    let ed_item = make_ssh_item(&ed_priv, SshKeyType::Ed25519, None, "alice@basedatum.dev");
    let ed_entry = parse_vault_ssh_public_key(item_id, "Ed25519 Key", &ed_item).expect("parse");
    assert_eq!(ed_entry.algorithm, "ssh-ed25519");
    assert_eq!(
        ed_entry.fingerprint,
        compute_ssh_fingerprint(&ed_item.public_key).expect("fp")
    );
    assert!(ed_entry.fingerprint.starts_with("SHA256:"));
    assert_eq!(ed_entry.comment, "alice@basedatum.dev");
    assert_eq!(
        ed_entry.key_blob,
        ed_priv.public_key().to_bytes().expect("blob")
    );

    let ed_signed = sign_ssh_payload(&ed_item, payload, 0).expect("ed25519 sign");
    assert_eq!(ed_signed.algorithm, "ssh-ed25519");
    let ed_wire_sig = Signature::try_from(ed_signed.wire_signature.as_slice()).expect("decode sig");
    assert_eq!(ed_wire_sig.as_bytes(), ed_signed.signature_bytes.as_slice());
    ed_priv
        .public_key()
        .key_data()
        .verify(payload, &ed_wire_sig)
        .expect("verify ed25519 sig");

    // 2. ECDSA P-256 key (passphrase-encrypted OpenSSH PEM)
    let ecdsa_priv = PrivateKey::random(
        &mut UnwrapErr(SysRng),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .expect("p256 keygen");
    let mut ecdsa_item = make_ssh_item(
        &ecdsa_priv,
        SshKeyType::EcdsaP256,
        Some("super-secret-key-passphrase"),
        "ecdsa@basedatum.dev",
    );

    // Missing passphrase -> PassphraseRequired
    let no_pass = SshKeyItem {
        passphrase: None,
        ..ecdsa_item.clone()
    };
    assert!(matches!(
        sign_ssh_payload(&no_pass, payload, 0),
        Err(SshAgentError::PassphraseRequired)
    ));

    // Wrong passphrase -> InvalidKey (and error message never leaks the passphrase)
    let wrong_pass = SshKeyItem {
        passphrase: Some(SecretString::from("wrong-passphrase-sentinel")),
        ..ecdsa_item.clone()
    };
    let wrong_err = sign_ssh_payload(&wrong_pass, payload, 0).expect_err("wrong passphrase");
    assert!(matches!(wrong_err, SshAgentError::InvalidKey(_)));
    assert!(!wrong_err.to_string().contains("wrong-passphrase-sentinel"));

    // Correct passphrase -> succeeds and verifies
    let ecdsa_signed = sign_ssh_payload(&ecdsa_item, payload, 0).expect("ecdsa sign");
    assert_eq!(ecdsa_signed.algorithm, "ecdsa-sha2-nistp256");
    let ecdsa_sig =
        Signature::try_from(ecdsa_signed.wire_signature.as_slice()).expect("decode ecdsa sig");
    ecdsa_priv
        .public_key()
        .key_data()
        .verify(payload, &ecdsa_sig)
        .expect("verify ecdsa sig");

    // Fingerprint mismatch rejected
    ecdsa_item.fingerprint = "SHA256:tamperedfingerprint".to_owned();
    assert!(matches!(
        parse_vault_ssh_public_key(item_id, "Tampered", &ecdsa_item),
        Err(SshAgentError::InvalidKey(_))
    ));

    // 3. RSA-3072 key with RFC 8332 flags (SHA-256, SHA-512, and flags=0 defaulting to SHA-512)
    let rsa_fp = compute_ssh_fingerprint(TEST_RSA_3072_PUBLIC_KEY).expect("rsa fp");
    let rsa_item = SshKeyItem {
        private_key: SecretString::from(TEST_RSA_3072_PRIVATE_KEY),
        public_key: TEST_RSA_3072_PUBLIC_KEY.to_owned(),
        fingerprint: rsa_fp,
        key_type: Some(SshKeyType::Rsa),
        passphrase: None,
        comment: Some("rsa-test".to_owned()),
    };
    let rsa_pk = PublicKey::from_openssh(TEST_RSA_3072_PUBLIC_KEY).expect("rsa pk");

    let rsa_256 = sign_ssh_payload(&rsa_item, payload, agent_sig_flags::RSA_SHA2_256)
        .expect("rsa-sha2-256 sign");
    assert_eq!(rsa_256.algorithm, "rsa-sha2-256");
    let rsa_256_sig = Signature::try_from(rsa_256.wire_signature.as_slice()).expect("decode");
    rsa_pk
        .key_data()
        .verify(payload, &rsa_256_sig)
        .expect("verify rsa-sha2-256");

    let rsa_512 = sign_ssh_payload(&rsa_item, payload, agent_sig_flags::RSA_SHA2_512)
        .expect("rsa-sha2-512 sign");
    assert_eq!(rsa_512.algorithm, "rsa-sha2-512");
    let rsa_512_sig = Signature::try_from(rsa_512.wire_signature.as_slice()).expect("decode");
    rsa_pk
        .key_data()
        .verify(payload, &rsa_512_sig)
        .expect("verify rsa-sha2-512");

    // Default flags == 0 never downgrades to legacy SHA-1 `ssh-rsa`
    let rsa_default = sign_ssh_payload(&rsa_item, payload, 0).expect("rsa default sign");
    assert_eq!(rsa_default.algorithm, "rsa-sha2-512");
    let rsa_def_sig = Signature::try_from(rsa_default.wire_signature.as_slice()).expect("decode");
    rsa_pk
        .key_data()
        .verify(payload, &rsa_def_sig)
        .expect("verify rsa default");

    // Legacy SHA-1 `ssh-rsa` signing and verification are strictly rejected (`sha1` feature disabled)
    let rsa_priv = PrivateKey::from_openssh(TEST_RSA_3072_PRIVATE_KEY).expect("rsa priv");
    let rsa_kp = rsa_priv.key_data().rsa().expect("rsa keypair");
    assert!(
        (rsa_kp, Option::<HashAlg>::None).try_sign(payload).is_err(),
        "legacy SHA-1 ssh-rsa signing must be rejected"
    );
    let legacy_sha1_sig = Signature::new(Algorithm::Rsa { hash: None }, rsa_def_sig.as_bytes())
        .expect("build legacy sha1 signature container");
    assert!(
        rsa_pk.key_data().verify(payload, &legacy_sha1_sig).is_err(),
        "legacy SHA-1 ssh-rsa verification must be rejected"
    );
}

#[test]
fn classify_sign_payload_distinguishes_git_sshsig_other_sshsig_userauth_and_unknown() {
    let git_signed_data =
        SshSig::signed_data("git", HashAlg::Sha512, b"tree 4b825dc\n\nCommit").expect("git");
    assert_eq!(
        classify_ssh_sign_payload(&git_signed_data),
        SshSignPurpose::GitSigning
    );

    let file_signed_data =
        SshSig::signed_data("file", HashAlg::Sha256, b"release artifact").expect("file");
    assert_eq!(
        classify_ssh_sign_payload(&file_signed_data),
        SshSignPurpose::SshSig {
            namespace: "file".to_owned(),
        }
    );

    let ed_priv = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("ed25519");
    let blob = ed_priv.public_key().to_bytes().expect("blob");
    let userauth = build_userauth_payload("deploy", "ssh-ed25519", &blob);
    assert_eq!(
        classify_ssh_sign_payload(&userauth),
        SshSignPurpose::SshAuthentication
    );

    assert_eq!(classify_ssh_sign_payload(b""), SshSignPurpose::Unknown);
    assert_eq!(
        classify_ssh_sign_payload(b"SSHSIG\x00\x00"),
        SshSignPurpose::Unknown
    );
    assert_eq!(
        classify_ssh_sign_payload(b"arbitrary non-ssh bytes"),
        SshSignPurpose::Unknown
    );
}

#[test]
fn git_sshsig_sign_verify_and_config_helpers() {
    let commit_payload = concat!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n",
        "author Alice <alice@basedatum.dev> 1767052800 +0000\n\n",
        "feat: signed commit\n",
    )
    .as_bytes();

    // Ed25519 Git SSHSIG round-trip
    let ed_priv = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("ed25519");
    let ed_item = make_ssh_item(&ed_priv, SshKeyType::Ed25519, None, "alice@basedatum.dev");
    let pem = sign_git_sshsig(&ed_item, commit_payload).expect("sign git ed25519");
    assert!(pem.starts_with("-----BEGIN SSH SIGNATURE-----"));
    assert!(pem.trim_end().ends_with("-----END SSH SIGNATURE-----"));
    verify_git_sshsig(&ed_item.public_key, &pem, commit_payload).expect("verify git ed25519");
    assert!(verify_git_sshsig(&ed_item.public_key, &pem, b"tampered commit").is_err());

    // RSA-3072 Git SSHSIG round-trip (proves CRT [p, q] fix works for Git signing too)
    let rsa_item = SshKeyItem {
        private_key: SecretString::from(TEST_RSA_3072_PRIVATE_KEY),
        public_key: TEST_RSA_3072_PUBLIC_KEY.to_owned(),
        fingerprint: compute_ssh_fingerprint(TEST_RSA_3072_PUBLIC_KEY).expect("rsa fp"),
        key_type: Some(SshKeyType::Rsa),
        passphrase: None,
        comment: None,
    };
    let rsa_pem = sign_git_sshsig(&rsa_item, commit_payload).expect("sign git rsa");
    verify_git_sshsig(&rsa_item.public_key, &rsa_pem, commit_payload).expect("verify git rsa");
    assert!(verify_git_sshsig(&ed_item.public_key, &rsa_pem, commit_payload).is_err());

    // allowed_signers rendering + injection rejection
    let allowed = render_allowed_signers("alice@basedatum.dev", &ed_item.public_key)
        .expect("allowed_signers");
    assert!(allowed.starts_with("alice@basedatum.dev namespaces=\"git\" ssh-ed25519 "));
    assert!(allowed.ends_with('\n'));
    assert!(render_allowed_signers("alice\nevil@example.com", &ed_item.public_key).is_err());
    assert!(render_allowed_signers("alice \"injected\"", &ed_item.public_key).is_err());
    assert!(render_allowed_signers("", &ed_item.public_key).is_err());

    // .gitconfig snippet rendering
    let cfg = render_git_ssh_signing_config(
        &ed_item.public_key,
        Path::new("/home/alice/.ssh/allowed_signers"),
        Some("/run/user/1000/arxiph/ssh-agent.sock"),
    );
    assert!(cfg.contains("SSH_AUTH_SOCK=\"/run/user/1000/arxiph/ssh-agent.sock\""));
    assert!(cfg.contains("format = ssh"));
    assert!(cfg.contains(&format!("signingkey = key::{}", ed_item.public_key.trim())));
    assert!(cfg.contains("allowedSignersFile = /home/alice/.ssh/allowed_signers"));
    assert!(cfg.contains("gpgsign = true"));
}

#[cfg(any(all(unix, not(target_os = "ios"), not(target_os = "android")), windows))]
#[test]
fn default_ssh_agent_endpoint_resolves_for_desktop_os() {
    let ep = default_ssh_agent_endpoint().expect("default ssh agent endpoint");
    #[cfg(unix)]
    match ep {
        SshAgentEndpoint::UnixPath(path) => {
            assert!(path.ends_with(DEFAULT_SSH_AGENT_SOCKET_FILENAME));
        }
        SshAgentEndpoint::NamedPipe(_) => panic!("expected UnixPath on Unix"),
    }
    #[cfg(windows)]
    match ep {
        SshAgentEndpoint::NamedPipe(pipe) => {
            assert!(pipe.starts_with(r"\\.\pipe\arxiph-ssh-agent-S-"));
        }
        SshAgentEndpoint::UnixPath(_) => panic!("expected NamedPipe on Windows"),
    }
}

#[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]
async fn connect_test_agent_client(
    endpoint: &SshAgentEndpoint,
) -> arxiph_ssh::ssh_agent_lib::client::Client<tokio::net::UnixStream> {
    let SshAgentEndpoint::UnixPath(path) = endpoint else {
        panic!("expected UnixPath on Unix");
    };
    let stream = tokio::net::UnixStream::connect(path)
        .await
        .expect("connect unix ssh-agent socket");
    arxiph_ssh::ssh_agent_lib::client::Client::new(stream)
}

#[cfg(windows)]
async fn connect_test_agent_client(
    endpoint: &SshAgentEndpoint,
) -> arxiph_ssh::ssh_agent_lib::client::Client<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let SshAgentEndpoint::NamedPipe(pipe) = endpoint else {
        panic!("expected NamedPipe on Windows");
    };
    let stream = ClientOptions::new()
        .open(pipe)
        .expect("connect windows ssh-agent named pipe");
    arxiph_ssh::ssh_agent_lib::client::Client::new(stream)
}

#[cfg(any(all(unix, not(target_os = "ios"), not(target_os = "android")), windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_agent_server_end_to_end_approval_denial_lock_and_socket_permissions() {
    const MASTER_PASSWORD: &str = "correct-horse-ssh-agent-test!";
    let tmp = TempDir::new().expect("tempdir");

    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .key_slot("w4-ssh-e2e-slot")
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    let vault = Arc::new(
        ArxiphVault::open(
            tmp.path().join("vault.db"),
            VaultOpenOptions::new("SSH Agent Test Vault")
                .with_profile(VaultProfile::Desktop)
                .with_lock_config(LockConfig::never())
                .allow_unprotected_for_tests()
                .with_privatebase_options(pb_opts),
        )
        .await
        .expect("open test vault"),
    );
    vault
        .privatebase()
        .configure_master_password(MASTER_PASSWORD)
        .expect("configure master password");

    let now_ms = 1_767_052_800_000_u64;
    let ed_priv = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("ed25519");
    let ed_ssh = make_ssh_item(&ed_priv, SshKeyType::Ed25519, None, "work@basedatum.dev");
    let ed_id = ItemId::new_v7(now_ms, [0x11; 10]);
    let ed_vault_item = VaultItem::new(
        ItemMetadata::new(
            ed_id,
            vault.vault_id(),
            ItemType::SshKey,
            "Work Ed25519",
            now_ms,
        ),
        ItemPayload::new(ItemContent::SshKey(ed_ssh.clone())),
    )
    .expect("valid ed item");
    vault
        .put_item(&ed_vault_item, now_ms)
        .await
        .expect("put ed item");

    // Encrypted ECDSA key
    let ecdsa_priv = PrivateKey::random(
        &mut UnwrapErr(SysRng),
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .expect("p256");
    let ecdsa_ssh = make_ssh_item(
        &ecdsa_priv,
        SshKeyType::EcdsaP256,
        Some("ecdsa-pass-42!"),
        "prod-ecdsa",
    );
    let ecdsa_id = ItemId::new_v7(now_ms + 1, [0x22; 10]);
    let ecdsa_vault_item = VaultItem::new(
        ItemMetadata::new(
            ecdsa_id,
            vault.vault_id(),
            ItemType::SshKey,
            "Prod ECDSA",
            now_ms + 1,
        ),
        ItemPayload::new(ItemContent::SshKey(ecdsa_ssh)),
    )
    .expect("valid ecdsa item");
    vault
        .put_item(&ecdsa_vault_item, now_ms + 1)
        .await
        .expect("put ecdsa item");

    // Trashed SSH key MUST NEVER be listed or usable by the agent.
    let trashed_priv =
        PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("trashed");
    let trashed_ssh = make_ssh_item(&trashed_priv, SshKeyType::Ed25519, None, "deleted-key");
    let trashed_id = ItemId::new_v7(now_ms + 2, [0x33; 10]);
    let trashed_item = VaultItem::new(
        ItemMetadata::new(
            trashed_id,
            vault.vault_id(),
            ItemType::SshKey,
            "Trashed Key",
            now_ms + 2,
        ),
        ItemPayload::new(ItemContent::SshKey(trashed_ssh)),
    )
    .expect("valid trashed item");
    vault
        .put_item(&trashed_item, now_ms + 2)
        .await
        .expect("put trashed item");
    vault
        .trash_item(trashed_id, now_ms + 3)
        .await
        .expect("trash item");

    let vault_slot = Arc::new(RwLock::new(Some(Arc::clone(&vault))));
    let gate = Arc::new(RecordingApprovalGate::new(true));

    #[cfg(unix)]
    let endpoint = SshAgentEndpoint::UnixPath(tmp.path().join("agent-dir").join("ssh-agent.sock"));
    #[cfg(windows)]
    let endpoint = SshAgentEndpoint::NamedPipe(format!(
        r"\\.\pipe\arxiph-ssh-test-{}",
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
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);
    }

    let mut client = connect_test_agent_client(server.endpoint()).await;

    // 1. Unlocked vault exposes both active keys and omits trashed key.
    let ids = client
        .request_identities()
        .await
        .expect("request identities");
    assert_eq!(ids.len(), 2);
    assert!(
        ids.iter()
            .any(|id| id.credential.key_data() == ed_priv.public_key().key_data())
    );
    assert!(
        ids.iter()
            .any(|id| id.credential.key_data() == ecdsa_priv.public_key().key_data())
    );
    assert!(
        !ids.iter()
            .any(|id| id.credential.key_data() == trashed_priv.public_key().key_data())
    );

    // 2. Approved Git SSHSIG signing succeeds and records accurate approval prompt metadata.
    let git_data =
        SshSig::signed_data("git", HashAlg::Sha512, b"commit body").expect("git signed data");
    let expected_sha256 = hex::encode(Sha256::digest(&git_data));
    let sig = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ed_priv.public_key().key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await
        .expect("approved sign");
    ed_priv
        .public_key()
        .key_data()
        .verify(&git_data, &sig)
        .expect("signature must verify");

    let recorded = gate.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].item_id, ed_id);
    assert_eq!(recorded[0].key_title, "Work Ed25519");
    assert_eq!(recorded[0].fingerprint, ed_ssh.fingerprint);
    assert_eq!(recorded[0].algorithm, "ssh-ed25519");
    assert_eq!(recorded[0].purpose, SshSignPurpose::GitSigning);
    assert_eq!(recorded[0].peer_pid, Some(std::process::id()));
    assert_eq!(recorded[0].data_sha256_hex, expected_sha256);

    // 3. Denied per-use approval fails closed.
    gate.set_allow(false);
    let denied = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ed_priv.public_key().key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await;
    assert!(denied.is_err(), "denied sign request must fail closed");
    assert_eq!(gate.recorded().len(), 2);

    // 4. Key-mutation commands always fail closed (keys managed strictly inside vault).
    let add_res = client
        .add_identity(AddIdentity {
            credential: PrivateCredential::Key {
                privkey: ed_priv.key_data().clone(),
                comment: "injected".to_owned(),
            },
        })
        .await;
    assert!(add_res.is_err());

    let rm_res = client
        .remove_identity(RemoveIdentity {
            credential: PublicCredential::Key(ed_priv.public_key().key_data().clone()),
        })
        .await;
    assert!(rm_res.is_err());
    assert!(client.remove_all_identities().await.is_err());

    // 5. Locked vault returns empty identity list (zero spam) and refuses sign without prompting.
    gate.set_allow(true);
    vault.lock().expect("lock vault");
    let locked_ids = client
        .request_identities()
        .await
        .expect("locked request_identities");
    assert!(locked_ids.is_empty());

    let locked_sign = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ed_priv.public_key().key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await;
    assert!(locked_sign.is_err(), "locked vault must refuse signing");
    assert_eq!(
        gate.recorded().len(),
        2,
        "locked vault must fail closed before invoking approval gate"
    );

    // 6. Unlocking restores identities and encrypted ECDSA signing immediately.
    vault
        .unlock_with_password(&SecretString::from(MASTER_PASSWORD))
        .expect("unlock vault");
    let unlocked_ids = client
        .request_identities()
        .await
        .expect("unlocked identities");
    assert_eq!(unlocked_ids.len(), 2);

    let ecdsa_sig = client
        .sign(SignRequest {
            credential: PublicCredential::Key(ecdsa_priv.public_key().key_data().clone()),
            data: git_data.clone(),
            flags: 0,
        })
        .await
        .expect("approved encrypted ecdsa sign after unlock");
    ecdsa_priv
        .public_key()
        .key_data()
        .verify(&git_data, &ecdsa_sig)
        .expect("verify ecdsa agent signature");

    drop(client);
    server.stop();
    #[cfg(unix)]
    if let SshAgentEndpoint::UnixPath(ref sock_path) = endpoint {
        assert!(
            !sock_path.exists(),
            "Unix socket file should be cleaned up on stop()"
        );
    }
}
