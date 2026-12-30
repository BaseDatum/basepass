// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Git commit/tag signing helpers (`gpg.format = ssh`, `allowed_signers`, and armored
//! `-----BEGIN SSH SIGNATURE-----` `SSHSIG` signing & verification) (`Seam W4-S3`).

use std::fmt::Write as _;
use std::path::Path;

use basepass_core::item::SshKeyItem;
use ssh_key::private::KeypairData;
use ssh_key::{HashAlg, LineEnding, PublicKey, SshSig};

use crate::GIT_SSHSIG_NAMESPACE;
use crate::error::SshAgentError;
use crate::keys::{decrypt_vault_private_key, sign_rsa_with_hash};

/// Render a ready-to-use `~/.gitconfig` snippet configuring Git SSH commit and tag signing
/// with `gpg.format = ssh`, literal `key::` signing key, and `gpg.ssh.allowedSignersFile`.
#[must_use]
pub fn render_git_ssh_signing_config(
    public_key_openssh: &str,
    allowed_signers_path: &Path,
    ssh_auth_sock: Option<&str>,
) -> String {
    let clean_key = public_key_openssh
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let signers_display = allowed_signers_path.display();

    let mut out = String::new();
    if let Some(sock) = ssh_auth_sock.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str("# BasePass OpenSSH Agent\n");
        let _ = writeln!(out, "# export SSH_AUTH_SOCK=\"{sock}\"\n");
    }
    out.push_str("[user]\n");
    let _ = writeln!(out, "\tsigningkey = key::{clean_key}\n");
    out.push_str("[gpg]\n");
    out.push_str("\tformat = ssh\n\n");
    out.push_str("[gpg \"ssh\"]\n");
    let _ = writeln!(out, "\tallowedSignersFile = {signers_display}\n");
    out.push_str("[commit]\n");
    out.push_str("\tgpgsign = true\n\n");
    out.push_str("[tag]\n");
    out.push_str("\tgpgsign = true\n");
    out
}

/// Render an OpenSSH `allowed_signers` file mapping `principal_email` + `namespaces="git"`
/// to `public_key_openssh`.
pub fn render_allowed_signers(
    principal_email: &str,
    public_key_openssh: &str,
) -> Result<String, SshAgentError> {
    let principal = principal_email.trim();
    if principal.is_empty()
        || principal
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == ',')
    {
        return Err(SshAgentError::InvalidKey(
            "invalid principal email for OpenSSH allowed_signers".to_owned(),
        ));
    }

    let raw_pub = public_key_openssh.trim();
    if raw_pub.is_empty() {
        return Err(SshAgentError::InvalidKey(
            "SSH public key must not be empty".to_owned(),
        ));
    }
    let pk = PublicKey::from_openssh(raw_pub)
        .map_err(|e| SshAgentError::InvalidKey(format!("invalid OpenSSH public key: {e}")))?;
    let canonical_pub = pk.to_openssh().map_err(|e| {
        SshAgentError::InvalidKey(format!("failed to encode OpenSSH public key: {e}"))
    })?;

    Ok(format!(
        "{principal} namespaces=\"{GIT_SSHSIG_NAMESPACE}\" {canonical_pub}\n"
    ))
}

/// Sign arbitrary Git commit/tag payload bytes into an armored `-----BEGIN SSH SIGNATURE-----`
/// `SSHSIG` block using `ssh_key::SshSig::sign` (`namespace = "git"`).
pub fn sign_git_sshsig(item: &SshKeyItem, payload: &[u8]) -> Result<String, SshAgentError> {
    let private_key = decrypt_vault_private_key(item)?;
    let sshsig = match private_key.key_data() {
        KeypairData::Rsa(rsa_kp) => {
            // Use `SshSig::signed_data` + `sign_rsa_with_hash` to enforce the 2048-bit RSA floor
            // and explicit RFC 8332 `rsa-sha2-512` (never legacy SHA-1 `ssh-rsa`).
            let signed_data = SshSig::signed_data(GIT_SSHSIG_NAMESPACE, HashAlg::Sha512, payload)
                .map_err(|e| {
                SshAgentError::SigningFailed(format!("failed to build SSHSIG payload: {e}"))
            })?;
            let signature = sign_rsa_with_hash(rsa_kp, &signed_data, HashAlg::Sha512)?;
            SshSig::new(
                private_key.public_key().key_data().clone(),
                GIT_SSHSIG_NAMESPACE,
                HashAlg::Sha512,
                signature,
            )
            .map_err(|e| {
                SshAgentError::SigningFailed(format!("failed to assemble RSA SSHSIG block: {e}"))
            })?
        }
        KeypairData::Ed25519(_) | KeypairData::Ecdsa(_) => {
            SshSig::sign(&private_key, GIT_SSHSIG_NAMESPACE, HashAlg::Sha512, payload).map_err(
                |e| SshAgentError::SigningFailed(format!("failed to compute Git SSHSIG: {e}")),
            )?
        }
        KeypairData::Dsa(_) => {
            return Err(SshAgentError::InvalidKey(
                "deprecated DSA keys are not supported for Git signing".to_owned(),
            ));
        }
        KeypairData::SkEd25519(_) | KeypairData::SkEcdsaSha2NistP256(_) => {
            return Err(SshAgentError::InvalidKey(
                "FIDO2 security-key SSH keys require hardware token signing".to_owned(),
            ));
        }
        _ => {
            return Err(SshAgentError::InvalidKey(
                "unsupported SSH key algorithm for Git signing".to_owned(),
            ));
        }
    };
    drop(private_key);

    sshsig
        .to_pem(LineEnding::LF)
        .map_err(|e| SshAgentError::SigningFailed(format!("failed to armor Git SSHSIG PEM: {e}")))
}

/// Verify an armored `SSHSIG` block against `public_key_openssh`, `"git"` namespace, and `payload`.
pub fn verify_git_sshsig(
    public_key_openssh: &str,
    sshsig_pem: &str,
    payload: &[u8],
) -> Result<(), SshAgentError> {
    let pk = PublicKey::from_openssh(public_key_openssh.trim())
        .map_err(|e| SshAgentError::InvalidKey(format!("invalid OpenSSH public key: {e}")))?;
    let sig = SshSig::from_pem(sshsig_pem.trim())
        .map_err(|e| SshAgentError::SigningFailed(format!("invalid SSHSIG PEM block: {e}")))?;
    pk.verify(GIT_SSHSIG_NAMESPACE, payload, &sig)
        .map_err(|e| SshAgentError::SigningFailed(format!("Git SSHSIG verification failed: {e}")))
}
