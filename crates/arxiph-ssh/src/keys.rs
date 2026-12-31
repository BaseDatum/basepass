// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure SSH key parsing, fingerprinting, payload classification, and transient signing
//! (`Seam W4-S3`).
//!
//! Private keys are parsed and decrypted only transiently for a single signature operation
//! and zeroized on drop (`ssh_key::PrivateKey` and `rsa::PrivateKey` both wipe secret
//! buffers on drop). No private key bytes or passphrases are ever cached or logged.

use arxiph_core::ids::ItemId;
use arxiph_core::item::{SshKeyItem, SshKeyType};
use arxiph_crypto::secret::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use ssh_agent_lib::proto::signature as agent_sig_flags;
use ssh_agent_lib::ssh_encoding::Encode as _;
use ssh_key::private::{KeypairData, RsaKeypair};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey, Signature};

use crate::error::SshAgentError;
use crate::{GIT_SSHSIG_NAMESPACE, SSHSIG_MAGIC_PREAMBLE};

/// Seam-aligned error alias for SSH key generation and signing operations (`Seam W10-S3`).
pub type SshError = SshAgentError;

/// Supported algorithms for generating new SSH keypairs inside Arxiph (`Seam W10-S3` / `G26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeygenAlgorithm {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
}

/// OS CSPRNG adapter backed by [`arxiph_crypto::VaultKey::try_generate`] (`getrandom`) so
/// `ssh_key::PrivateKey::random` draws audited OS entropy without extra crate dependencies.
struct ArxiphCsprng;

impl ssh_key::rand_core::TryRng for ArxiphCsprng {
    type Error = arxiph_crypto::CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(arxiph_crypto::SYMMETRIC_KEY_LEN) {
            let block = arxiph_crypto::VaultKey::try_generate()?;
            chunk.copy_from_slice(&block.as_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

impl ssh_key::rand_core::TryCryptoRng for ArxiphCsprng {}

/// Generate a fresh Ed25519 or ECDSA NIST P-256 SSH keypair using audited `ssh-key` primitives
/// and OS CSPRNG entropy, returning a ready-to-save [`SshKeyItem`] (`Seam W10-S3` / `G26`).
pub fn generate_ssh_keypair(
    algorithm: SshKeygenAlgorithm,
    comment: Option<&str>,
) -> Result<SshKeyItem, SshError> {
    // Probe OS CSPRNG availability upfront so entropy failures return a typed error cleanly.
    let _probe = arxiph_crypto::VaultKey::try_generate()
        .map_err(|err| SshAgentError::SigningFailed(format!("OS CSPRNG unavailable: {err}")))?;

    let (ssh_alg, key_type) = match algorithm {
        SshKeygenAlgorithm::Ed25519 => (Algorithm::Ed25519, SshKeyType::Ed25519),
        SshKeygenAlgorithm::EcdsaP256 => (
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            SshKeyType::EcdsaP256,
        ),
        SshKeygenAlgorithm::EcdsaP384 => (
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            SshKeyType::EcdsaP384,
        ),
    };

    let mut rng = ssh_key::rand_core::UnwrapErr(ArxiphCsprng);
    let mut private_key = PrivateKey::random(&mut rng, ssh_alg).map_err(|err| {
        SshAgentError::SigningFailed(format!("failed to generate SSH keypair: {err}"))
    })?;

    let normalized_comment = comment
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_owned);
    if let Some(ref c) = normalized_comment {
        private_key.set_comment(c.as_str());
    }

    let mut pem = private_key.to_openssh(LineEnding::LF).map_err(|err| {
        SshAgentError::SigningFailed(format!("failed to encode OpenSSH private key: {err}"))
    })?;
    let public_key = private_key.public_key().to_openssh().map_err(|err| {
        SshAgentError::SigningFailed(format!("failed to encode OpenSSH public key: {err}"))
    })?;
    let fingerprint = private_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let private_key_secret = SecretString::from(std::mem::take(&mut *pem));
    drop(pem);
    drop(private_key);

    Ok(SshKeyItem {
        private_key: private_key_secret,
        public_key,
        fingerprint,
        key_type: Some(key_type),
        passphrase: None,
        comment: normalized_comment,
    })
}

/// Minimum allowed RSA modulus bit length for SSH signing.
const MIN_RSA_KEY_BITS: usize = 2048;

/// RFC 4252 §5 `SSH_MSG_USERAUTH_REQUEST` message number.
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;

/// Detected purpose of an incoming OpenSSH `SSH_AGENTC_SIGN_REQUEST` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshSignPurpose {
    /// OpenSSH `SSHSIG` payload with namespace `"git"` (Git commit or tag signature).
    GitSigning,
    /// OpenSSH `SSHSIG` payload with a non-git namespace.
    SshSig { namespace: String },
    /// Standard OpenSSH public-key userauth session signature.
    SshAuthentication,
    /// Unclassified raw signing payload (still presented honestly to the owner).
    Unknown,
}

/// Public-only descriptor of a vault SSH key exposed via `SSH_AGENTC_REQUEST_IDENTITIES`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshPublicKeyEntry {
    pub item_id: ItemId,
    pub title: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key_openssh: String,
    pub comment: String,
    /// Raw RFC 4253 public key wire blob (matches `SignRequest.credential` in `ssh-agent-lib`).
    pub key_blob: Vec<u8>,
}

/// Output of signing a payload with a vault SSH key (consumed by both `ArxiphSshAgent` and
/// `W4-HARDEN`'s S6 `IpcRequest::SshSign`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSignedBlob {
    /// OpenSSH algorithm name (e.g. `"ssh-ed25519"`, `"rsa-sha2-512"`, `"ecdsa-sha2-nistp256"`).
    pub algorithm: String,
    /// Raw signature bytes (as returned by `ssh_key::Signature::as_bytes()`).
    pub signature_bytes: Vec<u8>,
    /// Full RFC 4253 wire-encoded SSH signature (`ssh_key::Signature` encoded bytes).
    pub wire_signature: Vec<u8>,
}

/// Inspect `data` to classify whether an agent sign request is Git `SSHSIG`, generic `SSHSIG`,
/// or OpenSSH userauth (pure, allocation-minimal parser).
#[must_use]
pub fn classify_ssh_sign_payload(data: &[u8]) -> SshSignPurpose {
    if let Some(purpose) = try_parse_sshsig_purpose(data) {
        return purpose;
    }
    if is_ssh_publickey_userauth(data) {
        return SshSignPurpose::SshAuthentication;
    }
    SshSignPurpose::Unknown
}

fn read_ssh_bytes<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    if cursor.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
    *cursor = &cursor[4..];
    if cursor.len() < len {
        return None;
    }
    let (slice, rest) = cursor.split_at(len);
    *cursor = rest;
    Some(slice)
}

fn read_ssh_str<'a>(cursor: &mut &'a [u8]) -> Option<&'a str> {
    std::str::from_utf8(read_ssh_bytes(cursor)?).ok()
}

/// Parse OpenSSH `PROTOCOL.sshsig` `SignedData` wire layout:
/// `byte[6] "SSHSIG" || string namespace || string reserved || string hash_alg || string H(msg)`.
fn try_parse_sshsig_purpose(data: &[u8]) -> Option<SshSignPurpose> {
    let mut cursor = data.strip_prefix(SSHSIG_MAGIC_PREAMBLE)?;
    let namespace = read_ssh_str(&mut cursor)?;
    if namespace.is_empty() {
        return None;
    }
    let _reserved = read_ssh_bytes(&mut cursor)?;
    let hash_alg = read_ssh_str(&mut cursor)?;
    let expected_hash_len = match hash_alg {
        "sha256" => 32,
        "sha512" => 64,
        _ => return None,
    };
    let hash_bytes = read_ssh_bytes(&mut cursor)?;
    if hash_bytes.len() != expected_hash_len || !cursor.is_empty() {
        return None;
    }

    if namespace == GIT_SSHSIG_NAMESPACE {
        Some(SshSignPurpose::GitSigning)
    } else {
        Some(SshSignPurpose::SshSig {
            namespace: namespace.to_owned(),
        })
    }
}

/// Recognize RFC 4252 §7 `publickey` user authentication signing data:
/// `string session_id || byte 50 || string user || string "ssh-connection" || string "publickey" || byte 1 || string alg || string pubkey_blob`.
fn is_ssh_publickey_userauth(data: &[u8]) -> bool {
    let mut cursor = data;
    let Some(session_id) = read_ssh_bytes(&mut cursor) else {
        return false;
    };
    if session_id.is_empty() || session_id.len() > 128 {
        return false;
    }
    let Some((&msg_type, rest)) = cursor.split_first() else {
        return false;
    };
    if msg_type != SSH_MSG_USERAUTH_REQUEST {
        return false;
    }
    cursor = rest;

    let Some(user_name) = read_ssh_str(&mut cursor) else {
        return false;
    };
    if user_name.is_empty() {
        return false;
    }

    let Some(service_name) = read_ssh_str(&mut cursor) else {
        return false;
    };
    if service_name != "ssh-connection" {
        return false;
    }

    let Some(method_name) = read_ssh_str(&mut cursor) else {
        return false;
    };
    if method_name != "publickey" {
        return false;
    }

    let Some((&has_signature, rest)) = cursor.split_first() else {
        return false;
    };
    if has_signature != 1 {
        return false;
    }
    cursor = rest;

    let Some(alg_name) = read_ssh_str(&mut cursor) else {
        return false;
    };
    if alg_name.is_empty() {
        return false;
    }

    let Some(pubkey_blob) = read_ssh_bytes(&mut cursor) else {
        return false;
    };
    !pubkey_blob.is_empty() && cursor.is_empty()
}

/// Parse and validate the public key + SHA-256 fingerprint of a vault [`SshKeyItem`] using `ssh-key 0.7`.
pub fn parse_vault_ssh_public_key(
    item_id: ItemId,
    title: &str,
    item: &SshKeyItem,
) -> Result<SshPublicKeyEntry, SshAgentError> {
    let raw_pub = item.public_key.trim();
    if raw_pub.is_empty() {
        return Err(SshAgentError::InvalidKey(
            "SSH key item has an empty public key".to_owned(),
        ));
    }

    let pk = PublicKey::from_openssh(raw_pub)
        .map_err(|e| SshAgentError::InvalidKey(format!("invalid OpenSSH public key: {e}")))?;

    let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
    let stored_fp = item.fingerprint.trim();
    if stored_fp.starts_with("SHA256:") && stored_fp != fingerprint {
        return Err(SshAgentError::InvalidKey(
            "stored SHA-256 fingerprint does not match public key".to_owned(),
        ));
    }

    let algorithm = pk.algorithm().as_str().to_owned();
    let public_key_openssh = pk.to_openssh().map_err(|e| {
        SshAgentError::InvalidKey(format!("failed to encode OpenSSH public key: {e}"))
    })?;
    let key_blob = pk.to_bytes().map_err(|e| {
        SshAgentError::InvalidKey(format!("failed to encode SSH public key wire blob: {e}"))
    })?;

    let comment = item
        .comment
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .or_else(|| {
            let pk_comment = pk.comment().as_str_lossy().trim();
            (!pk_comment.is_empty()).then_some(pk_comment)
        })
        .unwrap_or_else(|| title.trim())
        .to_owned();

    Ok(SshPublicKeyEntry {
        item_id,
        title: title.to_owned(),
        algorithm,
        fingerprint,
        public_key_openssh,
        comment,
        key_blob,
    })
}

/// Compute the canonical OpenSSH `SHA256:...` fingerprint of an OpenSSH public key line.
pub fn compute_ssh_fingerprint(public_key_openssh: &str) -> Result<String, SshAgentError> {
    let raw = public_key_openssh.trim();
    if raw.is_empty() {
        return Err(SshAgentError::InvalidKey(
            "SSH public key must not be empty".to_owned(),
        ));
    }
    let pk = PublicKey::from_openssh(raw)
        .map_err(|e| SshAgentError::InvalidKey(format!("invalid OpenSSH public key: {e}")))?;
    Ok(pk.fingerprint(HashAlg::Sha256).to_string())
}

/// Parse and transiently decrypt a vault item's OpenSSH private key.
///
/// The returned [`PrivateKey`] zeroizes its underlying Ed25519/ECDSA/RSA private key material
/// on drop. Error messages never contain private key bytes or passphrases.
pub(crate) fn decrypt_vault_private_key(item: &SshKeyItem) -> Result<PrivateKey, SshAgentError> {
    let raw_pem = item.private_key.expose_secret().trim();
    if raw_pem.is_empty() {
        return Err(SshAgentError::InvalidKey(
            "SSH private key material is empty".to_owned(),
        ));
    }

    let parsed = PrivateKey::from_openssh(raw_pem).map_err(|e| {
        SshAgentError::InvalidKey(format!("failed to parse OpenSSH private key: {e}"))
    })?;

    let decrypted = if parsed.is_encrypted() {
        let Some(passphrase) = item.passphrase.as_ref() else {
            return Err(SshAgentError::PassphraseRequired);
        };
        if passphrase.expose_secret().is_empty() {
            return Err(SshAgentError::PassphraseRequired);
        }
        parsed
            .decrypt(passphrase.expose_secret().as_bytes())
            .map_err(|_| {
                SshAgentError::InvalidKey(
                    "failed to decrypt SSH private key with stored passphrase".to_owned(),
                )
            })?
    } else {
        parsed
    };

    let raw_pub = item.public_key.trim();
    if !raw_pub.is_empty() {
        let expected_pk = PublicKey::from_openssh(raw_pub)
            .map_err(|e| SshAgentError::InvalidKey(format!("invalid OpenSSH public key: {e}")))?;
        if decrypted.public_key().key_data() != expected_pk.key_data() {
            return Err(SshAgentError::InvalidKey(
                "SSH private key does not match item public key".to_owned(),
            ));
        }
    }

    Ok(decrypted)
}

/// Sign `data` with an [`RsaKeypair`] using `rsa 0.10` / `ssh-key 0.7` while enforcing the
/// 2048-bit minimum modulus floor and honoring RFC 8332 `rsa-sha2-256` / `rsa-sha2-512` flags.
///
/// Legacy SHA-1 `ssh-rsa` is never emitted (`ssh-key`'s `sha1` feature is disabled and any
/// non-SHA-2 hash is rejected).
pub(crate) fn sign_rsa_with_hash(
    key: &RsaKeypair,
    data: &[u8],
    hash: HashAlg,
) -> Result<Signature, SshAgentError> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding as _, Signer as _};
    use rsa::traits::PublicKeyParts as _;

    let private_key = rsa::PrivateKey::try_from(key)
        .map_err(|_| SshAgentError::InvalidKey("RSA private key failed validation".to_owned()))?;

    if private_key.size().saturating_mul(8) < MIN_RSA_KEY_BITS {
        return Err(SshAgentError::InvalidKey(
            "RSA keys smaller than 2048 bits are not supported".to_owned(),
        ));
    }

    let sig_bytes = match hash {
        HashAlg::Sha256 => SigningKey::<sha2::Sha256>::new(private_key)
            .try_sign(data)
            .map_err(|_| SshAgentError::SigningFailed("RSA-SHA256 signing failed".to_owned()))?
            .to_bytes()
            .into_vec(),
        HashAlg::Sha512 => SigningKey::<sha2::Sha512>::new(private_key)
            .try_sign(data)
            .map_err(|_| SshAgentError::SigningFailed("RSA-SHA512 signing failed".to_owned()))?
            .to_bytes()
            .into_vec(),
        _ => {
            return Err(SshAgentError::SigningFailed(
                "unsupported RSA hash algorithm".to_owned(),
            ));
        }
    };

    Signature::new(Algorithm::Rsa { hash: Some(hash) }, sig_bytes)
        .map_err(|e| SshAgentError::SigningFailed(format!("failed to build RSA signature: {e}")))
}

/// Sign `data` transiently with `item` and return the structured [`ssh_key::Signature`].
pub(crate) fn sign_ssh_payload_signature(
    item: &SshKeyItem,
    data: &[u8],
    flags: u32,
) -> Result<Signature, SshAgentError> {
    use rsa::signature::Signer as _;

    let private_key = decrypt_vault_private_key(item)?;
    let signature = match private_key.key_data() {
        KeypairData::Ed25519(kp) => kp
            .try_sign(data)
            .map_err(|_| SshAgentError::SigningFailed("Ed25519 signing failed".to_owned()))?,
        KeypairData::Ecdsa(kp) => kp
            .try_sign(data)
            .map_err(|_| SshAgentError::SigningFailed("ECDSA signing failed".to_owned()))?,
        KeypairData::Rsa(kp) => {
            // Respect RFC 8332 flags; default to SHA-512 when flags == 0
            // (never downgrade to legacy SHA-1 `ssh-rsa`).
            let hash = if flags & agent_sig_flags::RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if flags & agent_sig_flags::RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                HashAlg::Sha512
            };
            sign_rsa_with_hash(kp, data, hash)?
        }
        KeypairData::Dsa(_) => {
            return Err(SshAgentError::InvalidKey(
                "deprecated DSA keys are not supported".to_owned(),
            ));
        }
        KeypairData::SkEd25519(_) | KeypairData::SkEcdsaSha2NistP256(_) => {
            return Err(SshAgentError::InvalidKey(
                "FIDO2 security-key SSH keys require hardware token signing".to_owned(),
            ));
        }
        _ => {
            return Err(SshAgentError::InvalidKey(
                "unsupported SSH key algorithm".to_owned(),
            ));
        }
    };
    drop(private_key);
    Ok(signature)
}

/// Sign `data` using `item`'s stored OpenSSH private key (decrypting with `item.passphrase` if
/// encrypted, respecting RFC 8332 `SSH_AGENT_RSA_SHA2_256 (0x02)` / `SSH_AGENT_RSA_SHA2_512 (0x04)`
/// flags, and zeroizing decoded private key material immediately on return).
///
/// Consumed directly by BOTH `ArxiphSshAgent` (`W4-SSH`) AND `IpcRequest::SshSign` (`W4-HARDEN`).
pub fn sign_ssh_payload(
    item: &SshKeyItem,
    data: &[u8],
    flags: u32,
) -> Result<SshSignedBlob, SshAgentError> {
    let signature = sign_ssh_payload_signature(item, data, flags)?;
    let mut wire_signature = Vec::new();
    signature.encode(&mut wire_signature).map_err(|e| {
        SshAgentError::SigningFailed(format!("failed to encode SSH signature wire blob: {e}"))
    })?;

    Ok(SshSignedBlob {
        algorithm: signature.algorithm().as_str().to_owned(),
        signature_bytes: signature.as_bytes().to_vec(),
        wire_signature,
    })
}

#[cfg(test)]
mod keygen_tests {
    use super::*;

    #[test]
    fn generate_ed25519_keypair_roundtrips_with_parser_and_signer() {
        let item = generate_ssh_keypair(SshKeygenAlgorithm::Ed25519, Some("alice@arxiph.test"))
            .expect("ed25519 keygen succeeds");
        assert_eq!(item.key_type, Some(SshKeyType::Ed25519));
        assert!(item.public_key.starts_with("ssh-ed25519 "));
        assert!(item.public_key.ends_with("alice@arxiph.test"));
        assert!(item.fingerprint.starts_with("SHA256:"));
        assert!(
            item.private_key
                .expose_secret()
                .contains("BEGIN OPENSSH PRIVATE KEY")
        );

        let entry = parse_vault_ssh_public_key(
            ItemId::new_v7(1_798_588_800_000, [1; 10]),
            "Test Ed25519",
            &item,
        )
        .expect("generated public key parses cleanly");
        assert_eq!(entry.algorithm, "ssh-ed25519");
        assert_eq!(entry.fingerprint, item.fingerprint);

        let signed = sign_ssh_payload(&item, b"arxiph-test-payload", 0)
            .expect("generated key signs payloads");
        assert_eq!(signed.algorithm, "ssh-ed25519");
        assert!(!signed.signature_bytes.is_empty());
    }

    #[test]
    fn generate_ecdsa_p256_keypair_roundtrips_with_parser_and_signer() {
        let item = generate_ssh_keypair(SshKeygenAlgorithm::EcdsaP256, None)
            .expect("ecdsa p256 keygen succeeds");
        assert_eq!(item.key_type, Some(SshKeyType::EcdsaP256));
        assert!(item.public_key.starts_with("ecdsa-sha2-nistp256 "));
        assert!(item.fingerprint.starts_with("SHA256:"));
        assert_eq!(item.comment, None);

        let signed = sign_ssh_payload(&item, b"arxiph-ecdsa-payload", 0)
            .expect("generated ecdsa key signs payloads");
        assert_eq!(signed.algorithm, "ecdsa-sha2-nistp256");
        assert!(!signed.wire_signature.is_empty());
    }

    #[test]
    fn generate_ecdsa_p384_keypair_roundtrips_with_parser_and_signer() {
        let item = generate_ssh_keypair(SshKeygenAlgorithm::EcdsaP384, Some("p384@arxiph.test"))
            .expect("ecdsa p384 keygen succeeds");
        assert_eq!(item.key_type, Some(SshKeyType::EcdsaP384));
        assert!(item.public_key.starts_with("ecdsa-sha2-nistp384 "));
        assert!(item.public_key.ends_with("p384@arxiph.test"));
        assert!(item.fingerprint.starts_with("SHA256:"));

        let entry = parse_vault_ssh_public_key(
            ItemId::new_v7(1_798_588_800_000, [2; 10]),
            "Test ECDSA P-384",
            &item,
        )
        .expect("generated P-384 public key parses cleanly");
        assert_eq!(entry.algorithm, "ecdsa-sha2-nistp384");
        assert_eq!(entry.fingerprint, item.fingerprint);

        let signed = sign_ssh_payload(&item, b"arxiph-p384-payload", 0)
            .expect("generated P-384 key signs payloads");
        assert_eq!(signed.algorithm, "ecdsa-sha2-nistp384");
        assert!(!signed.wire_signature.is_empty());
    }
}
