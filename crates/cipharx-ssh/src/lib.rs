// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Local desktop OpenSSH agent and Git commit signing (`Seam W4-S3` / T18).
//!
//! Security model:
//! - **Zero server component:** Strictly local Unix domain socket (`0700` dir / `0600` socket)
//!   or Windows named pipe (`\\.\pipe\cipharx-ssh-agent-<SID>` with protected user-only DACL).
//! - **OS peer authentication:** Verifies peer UID/PID (`SO_PEERCRED` / `LOCAL_PEERCRED` +
//!   `LOCAL_PEERPID`) or Windows SID (`GetNamedPipeClientProcessId` + `EqualSid`) before reading
//!   wire byte 0.
//! - **Per-use owner approval:** Every `SSH_AGENTC_SIGN_REQUEST` invokes [`SshApprovalGate`]
//!   with non-secret key metadata, detected [`SshSignPurpose`] (Git commit/tag signing vs SSH
//!   authentication), peer PID, and payload SHA-256 digest. Denials and timeouts fail closed.
//! - **Zero cached private keys:** Locked vaults return an empty identity list (`Ok(vec![])`)
//!   and reject signing. Unlocked signing decrypts the single requested `SshKeyItem` transiently,
//!   signs, and drops/zeroizes key material immediately.

#![forbid(unsafe_code)]

pub mod agent;
pub mod error;
pub mod git;
pub mod keys;
pub mod transport;

/// Default OpenSSH agent socket filename inside CiphArx runtime / App Group dir (Unix).
pub const DEFAULT_SSH_AGENT_SOCKET_FILENAME: &str = "ssh-agent.sock";

/// OpenSSH `SSHSIG` 6-byte magic preamble used by Git commit/tag signing (`git config gpg.format ssh`).
pub const SSHSIG_MAGIC_PREAMBLE: &[u8; 6] = b"SSHSIG";

/// Default Git SSH signing namespace (`"git"`).
pub const GIT_SSHSIG_NAMESPACE: &str = "git";

pub use agent::{CipharxSshAgent, SshApprovalGate, SshSignApprovalRequest};
pub use async_trait::async_trait;
pub use error::SshAgentError;
pub use git::{
    render_allowed_signers, render_git_ssh_signing_config, sign_git_sshsig, verify_git_sshsig,
};
pub use keys::{
    SshError, SshKeygenAlgorithm, SshPublicKeyEntry, SshSignPurpose, SshSignedBlob,
    classify_ssh_sign_payload, compute_ssh_fingerprint, generate_ssh_keypair,
    parse_vault_ssh_public_key, sign_ssh_payload,
};
pub use ssh_agent_lib;
pub use ssh_key;
pub use transport::{SshAgentEndpoint, SshAgentServerHandle, default_ssh_agent_endpoint};
