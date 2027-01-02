// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Frozen CLI exit codes and structured, secret-free error types for `arx` (Seam W3-S2).

use std::fmt;
use std::process::ExitCode;

use arxiph_agent::AgentError;
use arxiph_platform::ipc::IpcTransportError;
use arxiph_store::StoreError;

use crate::clipboard::ClipboardError;

/// Frozen numeric exit codes for the `arx` / `arxiph` CLI (Wave 3 Seam W3-S2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CliExitCode {
    Success = 0,
    GeneralError = 1,
    UsageOrValidation = 2,
    VaultLockedOrAuth = 3,
    NotFound = 4,
    ClipboardOrIpcUnavailable = 5,
    PlanOrPolicyDenied = 6,
}

impl CliExitCode {
    /// Return the raw POSIX/Windows exit code byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Return the exit code as `i32` for `std::process::exit` or test assertions.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

impl From<CliExitCode> for ExitCode {
    fn from(code: CliExitCode) -> Self {
        Self::from(code.as_u8())
    }
}

/// Structured, secret-free output produced by a CLI command handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Primary text written to stdout (omitted if empty).
    pub stdout: String,
    /// Optional advisory notice or cloud-model warning written to stderr.
    pub stderr_notice: Option<String>,
}

impl CommandOutput {
    /// Construct a command output carrying only stdout text.
    #[must_use]
    pub fn stdout(text: impl Into<String>) -> Self {
        Self {
            stdout: text.into(),
            stderr_notice: None,
        }
    }

    /// Construct a command output carrying both stdout text and a stderr notice.
    #[must_use]
    pub fn with_notice(stdout: impl Into<String>, notice: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            stderr_notice: Some(notice.into()),
        }
    }

    /// Construct a command output carrying only a stderr notice (nothing on stdout).
    #[must_use]
    pub fn notice_only(notice: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr_notice: Some(notice.into()),
        }
    }
}

/// Structured, secret-free CLI error carrying a frozen [`CliExitCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub exit_code: CliExitCode,
    pub message: String,
    pub stderr_warning: Option<String>,
}

impl CliError {
    /// Construct a [`CliError`] with an explicit [`CliExitCode`].
    #[must_use]
    pub fn new(exit_code: CliExitCode, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
            stderr_warning: None,
        }
    }

    /// Attach a standalone warning message printed to stderr ahead of the error line.
    #[must_use]
    pub fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.stderr_warning = Some(warning.into());
        self
    }

    /// General runtime failure (`CliExitCode::GeneralError = 1`).
    #[must_use]
    pub fn general(message: impl Into<String>) -> Self {
        Self::new(CliExitCode::GeneralError, message)
    }

    /// Usage or input validation failure (`CliExitCode::UsageOrValidation = 2`).
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(CliExitCode::UsageOrValidation, message)
    }

    /// Vault locked or authentication failure (`CliExitCode::VaultLockedOrAuth = 3`).
    #[must_use]
    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(CliExitCode::VaultLockedOrAuth, message)
    }

    /// Resource not found (`CliExitCode::NotFound = 4`).
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(CliExitCode::NotFound, message)
    }

    /// Clipboard or desktop IPC unavailable (`CliExitCode::ClipboardOrIpcUnavailable = 5`).
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(CliExitCode::ClipboardOrIpcUnavailable, message)
    }

    /// Plan entitlement or policy refusal (`CliExitCode::PlanOrPolicyDenied = 6`).
    #[must_use]
    pub fn policy_denied(message: impl Into<String>) -> Self {
        Self::new(CliExitCode::PlanOrPolicyDenied, message)
    }

    /// Map a [`StoreError`] into a [`CliError`] with the frozen Wave 3 exit code.
    #[must_use]
    pub fn from_store(err: StoreError) -> Self {
        match err {
            StoreError::Locked | StoreError::SecretHandleInvalidated => {
                Self::auth(format!("{err}; unlock the vault with `arx unlock` first"))
            }
            StoreError::UnlockMethodNotConfigured => Self::auth(format!(
                "{err}; run `arx unlock` interactively or set ARXIPH_MASTER_PASSWORD to create one"
            )),
            StoreError::NotFound { kind, id } => {
                Self::not_found(format!("{kind} '{id}' was not found"))
            }
            StoreError::Validation(msg) => Self::usage(msg),
            StoreError::IncompatibleParticipants { .. } | StoreError::ContactOwnerChanged => {
                Self::policy_denied(err.to_string())
            }
            StoreError::Item(err) => Self::usage(err.to_string()),
            StoreError::Uri(err) => Self::usage(err.to_string()),
            StoreError::SendPlanRequired { code, .. } => Self::policy_denied(format!(
                "Offline Sends stored on a Private Base Virtual Device require a paid plan \
                 (E{code}). Drop `--offline` to send from your own devices for free, or upgrade \
                 your Private Base Virtual Device plan."
            )),
            StoreError::PrivateBase { code, message } if code == 7200 || code == 7201 => {
                Self::auth(format!("vault is locked (E{code}): {message}"))
            }
            other => Self::general(other.to_string()),
        }
    }

    /// Map an [`AgentError`] into a [`CliError`] with the frozen Wave 3 exit code.
    #[must_use]
    pub fn from_agent(err: AgentError) -> Self {
        match err {
            AgentError::CloudDisclosureNotAcknowledged => Self::policy_denied(err.to_string()),
            AgentError::InvalidScope(msg) => Self::usage(msg),
            AgentError::Store(store_err) => Self::from_store(store_err),
            AgentError::PrivateBase { code, message } if code == 7200 || code == 7201 => {
                Self::auth(format!("vault is locked (E{code}): {message}"))
            }
            other => Self::general(other.to_string()),
        }
    }

    /// Map a [`ClipboardError`] into `CliExitCode::ClipboardOrIpcUnavailable` (`5`).
    #[must_use]
    pub fn from_clipboard(err: ClipboardError) -> Self {
        Self::unavailable(err.to_string())
    }

    /// Map an [`IpcTransportError`] into a [`CliError`].
    #[must_use]
    pub fn from_ipc(err: IpcTransportError) -> Self {
        Self::unavailable(err.to_string())
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl From<StoreError> for CliError {
    fn from(err: StoreError) -> Self {
        Self::from_store(err)
    }
}

impl From<AgentError> for CliError {
    fn from(err: AgentError) -> Self {
        Self::from_agent(err)
    }
}

impl From<ClipboardError> for CliError {
    fn from(err: ClipboardError) -> Self {
        Self::from_clipboard(err)
    }
}

impl From<IpcTransportError> for CliError {
    fn from(err: IpcTransportError) -> Self {
        Self::from_ipc(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_discriminants_match_frozen_contract() {
        assert_eq!(CliExitCode::Success as u8, 0);
        assert_eq!(CliExitCode::GeneralError as u8, 1);
        assert_eq!(CliExitCode::UsageOrValidation as u8, 2);
        assert_eq!(CliExitCode::VaultLockedOrAuth as u8, 3);
        assert_eq!(CliExitCode::NotFound as u8, 4);
        assert_eq!(CliExitCode::ClipboardOrIpcUnavailable as u8, 5);
        assert_eq!(CliExitCode::PlanOrPolicyDenied as u8, 6);
    }

    #[test]
    fn store_errors_map_to_expected_exit_codes() {
        assert_eq!(
            CliError::from_store(StoreError::Locked).exit_code,
            CliExitCode::VaultLockedOrAuth
        );
        assert_eq!(
            CliError::from_store(StoreError::NotFound {
                kind: "item",
                id: "123".to_owned(),
            })
            .exit_code,
            CliExitCode::NotFound
        );
        assert_eq!(
            CliError::from_store(StoreError::Validation("bad".to_owned())).exit_code,
            CliExitCode::UsageOrValidation
        );
        let plan = CliError::from_store(StoreError::SendPlanRequired {
            code: 6012,
            message: "payment required".to_owned(),
        });
        assert_eq!(plan.exit_code, CliExitCode::PlanOrPolicyDenied);
        assert!(plan.message.contains("E6012"));
        assert!(plan.message.contains("paid plan"));
        assert!(plan.message.contains("--offline"));
    }
}
