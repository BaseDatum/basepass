// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop OpenSSH agent adapter (`Seam W4-S3` / T18).
//!
//! Pure Rust adapter (zero Rune widgets) bridging [`arxiph_ssh::SshAgentServerHandle`] onto
//! `arxiph-app`'s existing [`IpcApprovalBridge`] and [`WorkerInbox`] so every SSH authentication
//! or Git commit/tag signing request requires explicit per-use owner confirmation in the desktop
//! approval modal and fails closed on denial, timeout, or vault lock.

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arxiph_ipc::generate_client_id;
use arxiph_ssh::{
    SshAgentEndpoint, SshAgentError, SshAgentServerHandle, SshApprovalGate, SshSignApprovalRequest,
    SshSignPurpose,
};
use arxiph_store::ArxiphVault;
use uuid::Uuid;

use crate::desktop::ipc_server::{IpcApprovalBridge, SECRET_APPROVAL_TIMEOUT_SECS};
use crate::desktop_state::{DesktopEvent, IpcApprovalPrompt};
use crate::worker::{WorkerEvent, WorkerInbox};

/// Format a metadata-only [`IpcApprovalPrompt`] for an incoming OpenSSH agent signing request.
///
/// Never includes private key bytes, passphrases, or raw signing payloads.
#[must_use]
pub fn format_ssh_approval_prompt(
    request_id: Uuid,
    req: &SshSignApprovalRequest,
) -> IpcApprovalPrompt {
    let client_label = match req.peer_pid {
        Some(pid) => format!("OpenSSH Agent (PID {pid})"),
        None => "OpenSSH Agent".to_owned(),
    };

    let purpose_desc = match &req.purpose {
        SshSignPurpose::GitSigning => "Sign Git commit/tag".to_owned(),
        SshSignPurpose::SshSig { namespace } => {
            format!("Sign SSHSIG payload (namespace \"{namespace}\")")
        }
        SshSignPurpose::SshAuthentication => "Authenticate SSH session".to_owned(),
        SshSignPurpose::Unknown => "Sign raw SSH payload".to_owned(),
    };

    let short_digest: String = req.data_sha256_hex.chars().take(16).collect();
    let action_summary = format!(
        "{purpose_desc} with \"{}\" ({}, {}, payload sha256:{short_digest}…)",
        req.key_title, req.algorithm, req.fingerprint
    );

    let requester_id = match req.peer_pid {
        Some(pid) => format!("ssh:pid:{pid}"),
        None => format!("ssh:req:{request_id}"),
    };

    IpcApprovalPrompt::for_secret_access(request_id, requester_id, client_label, action_summary)
}

/// Fail-closed [`SshApprovalGate`] routing every OpenSSH signing request through the desktop
/// app's [`IpcApprovalBridge`] and [`WorkerInbox`].
struct DesktopSshApprovalGate {
    inbox: WorkerInbox,
    approvals: Arc<IpcApprovalBridge>,
    timeout: Duration,
}

impl DesktopSshApprovalGate {
    fn new(inbox: WorkerInbox, approvals: Arc<IpcApprovalBridge>) -> Self {
        Self {
            inbox,
            approvals,
            timeout: Duration::from_secs(SECRET_APPROVAL_TIMEOUT_SECS),
        }
    }
}

#[arxiph_ssh::async_trait]
impl SshApprovalGate for DesktopSshApprovalGate {
    async fn request_sign_approval(&self, req: &SshSignApprovalRequest) -> bool {
        let Ok(request_id) = generate_client_id() else {
            return false;
        };
        let prompt = format_ssh_approval_prompt(request_id, req);
        let decision_rx = self
            .approvals
            .register_for_requester(request_id, prompt.requester_id.clone());

        self.inbox
            .push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalRequested(
                prompt,
            )));

        let approved = matches!(
            tokio::time::timeout(self.timeout, decision_rx).await,
            Ok(Ok(decision)) if decision.approved
        );

        self.approvals.cancel(request_id);
        self.inbox
            .push(WorkerEvent::Desktop(DesktopEvent::IpcApprovalCleared {
                request_id,
            }));
        approved
    }
}

/// Handle to the running desktop OpenSSH agent server bridged onto [`WorkerInbox`] and
/// [`IpcApprovalBridge`].
pub struct DesktopSshAgentHandle {
    inner: SshAgentServerHandle,
}

impl fmt::Debug for DesktopSshAgentHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopSshAgentHandle")
            .field("endpoint", self.inner.endpoint())
            .finish()
    }
}

impl DesktopSshAgentHandle {
    /// Start the desktop OpenSSH agent listener and announce its active endpoint via
    /// [`DesktopEvent::SshAgentStatus`].
    pub fn start(
        endpoint: Option<SshAgentEndpoint>,
        vault_slot: Arc<RwLock<Option<Arc<ArxiphVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<IpcApprovalBridge>,
    ) -> Result<Self, SshAgentError> {
        let gate: Arc<dyn SshApprovalGate> =
            Arc::new(DesktopSshApprovalGate::new(inbox.clone(), approvals));
        let inner = SshAgentServerHandle::start(endpoint, vault_slot, gate)?;
        let endpoint_display = inner.endpoint().ssh_auth_sock_value();

        inbox.push(WorkerEvent::Desktop(DesktopEvent::SshAgentStatus {
            listening: true,
            endpoint_display: Some(endpoint_display),
            detail: None,
        }));

        Ok(Self { inner })
    }

    /// Borrow the bound [`SshAgentEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> &SshAgentEndpoint {
        self.inner.endpoint()
    }

    /// Stop the desktop OpenSSH agent cleanly and emit [`DesktopEvent::SshAgentStatus`].
    pub fn stop(&mut self, inbox: &WorkerInbox) {
        self.inner.stop();
        inbox.push(WorkerEvent::Desktop(DesktopEvent::SshAgentStatus {
            listening: false,
            endpoint_display: None,
            detail: Some("OpenSSH agent stopped".to_owned()),
        }));
    }
}

#[cfg(test)]
mod tests {
    use arxiph_core::ids::ItemId;
    use arxiph_ssh::{SshSignApprovalRequest, SshSignPurpose};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn approval_prompt_formats_git_signing_with_pid_and_fingerprint() {
        let req = SshSignApprovalRequest {
            item_id: ItemId::from_uuid(Uuid::from_bytes([0x11; 16])),
            key_title: "GitHub Signing Key".to_owned(),
            fingerprint: "SHA256:Nh0Me49Zh9fDw/VYUfq43IJmI1T+XrjiYONPND8GzaM".to_owned(),
            algorithm: "ssh-ed25519".to_owned(),
            purpose: SshSignPurpose::GitSigning,
            peer_pid: Some(4242),
            data_sha256_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
        };
        let prompt = format_ssh_approval_prompt(Uuid::from_bytes([0x22; 16]), &req);
        assert_eq!(prompt.client_label, "OpenSSH Agent (PID 4242)");
        assert!(prompt.action_summary.contains("Sign Git commit/tag"));
        assert!(prompt.action_summary.contains("GitHub Signing Key"));
        assert!(prompt.action_summary.contains("ssh-ed25519"));
        assert!(prompt.action_summary.contains("SHA256:Nh0Me49Zh9fDw"));
        assert!(prompt.action_summary.contains("sha256:0123456789abcdef"));
        assert!(prompt.sas_code.is_none());
    }

    #[test]
    fn approval_prompt_formats_ssh_auth_without_pid() {
        let req = SshSignApprovalRequest {
            item_id: ItemId::from_uuid(Uuid::from_bytes([0x33; 16])),
            key_title: "Prod Bastion".to_owned(),
            fingerprint: "SHA256:abc123".to_owned(),
            algorithm: "ecdsa-sha2-nistp256".to_owned(),
            purpose: SshSignPurpose::SshAuthentication,
            peer_pid: None,
            data_sha256_hex: "deadbeefcafebabe".to_owned(),
        };
        let prompt = format_ssh_approval_prompt(Uuid::from_bytes([0x44; 16]), &req);
        assert_eq!(prompt.client_label, "OpenSSH Agent");
        assert!(prompt.action_summary.contains("Authenticate SSH session"));
        assert!(prompt.action_summary.contains("Prod Bastion"));
    }
}
