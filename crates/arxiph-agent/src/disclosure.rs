// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Plain-language cloud model disclosure and per-seat secret access mode helpers for Arxiph
//! agent seat grants.
//!
//! By default, Arxiph agent seats run in [`SeatAccessMode::UseOnly`] mode: the agent can use
//! credentials through Arxiph's local outbound proxy (`arxiph-proxy`) or local OpenSSH agent
//! (`arxiph-ssh`) without ever seeing raw secret values.
//!
//! Both GUI (`arxiph-app`) and CLI (`arxiph-cli`) grant screens MUST display
//! [`cloud_model_warning`] prominently whenever [`SeatAccessMode::Reveal`] is chosen together
//! with an agent whose AI model runs in the cloud, whose model location is unknown, or whose
//! seat is hosted by a third-party operator.

use std::fmt;

use device_keys::agent_types::{AgentModelDisclosure, AgentPlacement};
use serde::{Deserialize, Serialize};

/// Frozen prefix required on every cloud-model disclosure warning rendered in GUI and CLI.
pub const CLOUD_MODEL_DISCLOSURE_PREFIX: &str = "CLOUD MODEL WARNING:";

/// Short calm note shown in place of the cloud-model warning when a seat is granted in
/// [`SeatAccessMode::UseOnly`] mode.
pub const USE_ONLY_CALM_NOTE: &str = "This agent can sign in and call APIs with these items \
    through Arxiph's local proxy or SSH agent; the model and its provider never see the values.";

/// Per-seat secret access policy controlling whether an AI agent may read plaintext secret values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[serde(rename_all = "snake_case")]
pub enum SeatAccessMode {
    /// Default: the agent can use credentials through Arxiph's local proxy or SSH agent without
    /// ever receiving raw secret values.
    #[default]
    UseOnly,
    /// The agent may request plaintext secret values (subject to scope, cloud disclosure, and
    /// owner approval).
    Reveal,
}

impl SeatAccessMode {
    /// Return the canonical `snake_case` wire/storage identifier (`"use_only"` or `"reveal"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UseOnly => "use_only",
            Self::Reveal => "reveal",
        }
    }

    /// Parse a persisted or user-supplied access mode string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "use_only" | "use-only" | "useonly" => Some(Self::UseOnly),
            "reveal" => Some(Self::Reveal),
            _ => None,
        }
    }

    /// Short human-readable badge label for GUI seat lists, details, and CLI tables.
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::UseOnly => "Use-only",
            Self::Reveal => "Reveal",
        }
    }

    /// Return `true` when this seat is restricted to proxy/SSH use without revealing values.
    #[must_use]
    pub const fn is_use_only(self) -> bool {
        matches!(self, Self::UseOnly)
    }

    /// Return `true` when this seat is permitted to request plaintext secret values.
    #[must_use]
    pub const fn allows_reveal(self) -> bool {
        matches!(self, Self::Reveal)
    }
}

impl fmt::Display for SeatAccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Build an actionable refusal message returned when a [`SeatAccessMode::UseOnly`] seat asks for
/// a raw secret value over MCP, CLI, or IPC.
#[must_use]
pub fn use_only_refusal_message(seat_label: &str, field_hint: Option<&str>) -> String {
    let label = seat_label.trim();
    let seat_desc = if label.is_empty() {
        "This agent seat".to_owned()
    } else {
        format!("Agent seat '{label}'")
    };
    let target = field_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|f| format!(" (requested '{f}')"))
        .unwrap_or_default();
    format!(
        "{seat_desc} is configured in use-only mode and cannot reveal raw secret values{target}. \
         Use the credential without revealing it via a proxy reference (cx://<vault>/<item>/<field> \
         through Arxiph's local proxy / HTTPS_PROXY) or through the Arxiph SSH agent (SSH_AUTH_SOCK)."
    )
}

/// Return `true` when granting a seat with `access_mode`, `placement`, and `disclosure` requires
/// displaying and acknowledging a cloud-model disclosure warning.
///
/// Only [`SeatAccessMode::Reveal`] seats backed by a remote cloud model, hosted operator, or
/// unknown model location send secret values to a cloud provider.
#[must_use]
pub const fn requires_cloud_disclosure(
    access_mode: SeatAccessMode,
    placement: &AgentPlacement,
    disclosure: &AgentModelDisclosure,
) -> bool {
    access_mode.allows_reveal() && is_cloud_model(placement, disclosure)
}

/// Return the cloud-model disclosure warning for `(access_mode, placement, disclosure)`, or
/// `None` when `access_mode` is [`SeatAccessMode::UseOnly`] or the model is strictly local.
#[must_use]
pub fn cloud_model_warning_for_mode(
    access_mode: SeatAccessMode,
    placement: &AgentPlacement,
    disclosure: &AgentModelDisclosure,
    provider_display_name: Option<&str>,
) -> Option<String> {
    if !access_mode.allows_reveal() {
        return None;
    }
    cloud_model_warning(placement, disclosure, provider_display_name)
}

/// BLAKE3 KDF domain context for deriving pseudonymous 32-byte provider/operator label hashes.
const PROVIDER_LABEL_HASH_CONTEXT: &str = "Arxiph 2026 agent provider label v1";

/// Derive a deterministic, pseudonymous 32-byte BLAKE3 digest for a cloud model provider or
/// hosted operator display name, suitable for [`AgentModelDisclosure::Remote`] or
/// [`AgentPlacement::Hosted`].
#[must_use]
pub fn provider_label_hash(display_name: &str) -> [u8; 32] {
    let normalized = display_name.trim().to_ascii_lowercase();
    arxiph_crypto::keyed_domain_digest(PROVIDER_LABEL_HASH_CONTEXT, normalized.as_bytes())
}

/// Construct an [`AgentModelDisclosure::Remote`] tagged with a BLAKE3 hash of `provider_name`.
#[must_use]
pub fn remote_model_disclosure(provider_name: &str) -> AgentModelDisclosure {
    AgentModelDisclosure::Remote {
        provider_label_hash: provider_label_hash(provider_name),
    }
}

/// Construct an [`AgentPlacement::Hosted`] tagged with a BLAKE3 hash of `operator_name`.
#[must_use]
pub fn hosted_placement(operator_name: &str) -> AgentPlacement {
    AgentPlacement::Hosted {
        operator_label_hash: provider_label_hash(operator_name),
    }
}

/// Return `true` when granting this seat requires displaying and acknowledging a cloud-model
/// disclosure warning.
#[must_use]
pub const fn is_cloud_model(placement: &AgentPlacement, disclosure: &AgentModelDisclosure) -> bool {
    matches!(placement, AgentPlacement::Hosted { .. })
        || matches!(
            disclosure,
            AgentModelDisclosure::Remote { .. } | AgentModelDisclosure::Unknown
        )
}

/// Return a plain-language warning string whenever `disclosure` is `Remote` or `Unknown`,
/// or `placement` is `Hosted`.
///
/// Both GUI and CLI grant screens MUST display this string verbatim when `Some(...)` is
/// returned, and require explicit user acknowledgment before issuing the grant.
#[must_use]
pub fn cloud_model_warning(
    placement: &AgentPlacement,
    disclosure: &AgentModelDisclosure,
    provider_display_name: Option<&str>,
) -> Option<String> {
    if !is_cloud_model(placement, disclosure) {
        return None;
    }

    let provider = provider_display_name
        .map(str::trim)
        .filter(|name| !name.is_empty());

    let message = match (placement, disclosure) {
        (AgentPlacement::Hosted { .. }, AgentModelDisclosure::Remote { .. }) => match provider {
            Some(name) => format!(
                "{CLOUD_MODEL_DISCLOSURE_PREFIX} This agent seat runs on a hosted third-party \
                 service and uses a remote cloud-hosted model provider ({name}). Secrets and \
                 vault data read by this agent will be sent to a cloud-hosted model provider \
                 and processed outside your device."
            ),
            None => format!(
                "{CLOUD_MODEL_DISCLOSURE_PREFIX} This agent seat runs on a hosted third-party \
                 service and uses a remote cloud-hosted model provider. Secrets and vault data \
                 read by this agent will be sent to a cloud-hosted model provider and processed \
                 outside your device."
            ),
        },
        (AgentPlacement::Hosted { .. }, _) => match provider {
            Some(name) => format!(
                "{CLOUD_MODEL_DISCLOSURE_PREFIX} This agent seat is hosted remotely ({name}). \
                 Secrets and vault data read by this agent will leave your device and may be \
                 sent to a cloud-hosted model provider."
            ),
            None => format!(
                "{CLOUD_MODEL_DISCLOSURE_PREFIX} This agent seat is hosted remotely. Secrets \
                 and vault data read by this agent will leave your device and may be sent to \
                 a cloud-hosted model provider."
            ),
        },
        (_, AgentModelDisclosure::Remote { .. }) => match provider {
            Some(name) => format!(
                "{CLOUD_MODEL_DISCLOSURE_PREFIX} This agent's AI model runs in the cloud \
                 ({name}). Secrets and vault data read by this agent will be sent to a \
                 cloud-hosted model provider ({name}) outside your device."
            ),
            None => format!(
                "{CLOUD_MODEL_DISCLOSURE_PREFIX} This agent's AI model runs in the cloud. \
                 Secrets and vault data read by this agent will be sent to a cloud-hosted \
                 model provider outside your device."
            ),
        },
        (_, AgentModelDisclosure::Unknown) => format!(
            "{CLOUD_MODEL_DISCLOSURE_PREFIX} This agent has not disclosed whether its AI model \
             runs locally. Treat it as remote: secrets and vault data read by this agent may \
             be sent to a cloud-hosted model provider outside your device."
        ),
        (_, AgentModelDisclosure::Local) => return None,
    };

    Some(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_on_device_and_user_machine_need_no_warning() {
        assert_eq!(
            cloud_model_warning(
                &AgentPlacement::OnDevice,
                &AgentModelDisclosure::Local,
                None
            ),
            None
        );
        assert_eq!(
            cloud_model_warning(
                &AgentPlacement::UserMachine,
                &AgentModelDisclosure::Local,
                Some("Ignored Local Name"),
            ),
            None
        );
        assert!(!is_cloud_model(
            &AgentPlacement::OnDevice,
            &AgentModelDisclosure::Local
        ));
    }

    #[test]
    fn remote_model_always_warns_with_required_prefix_and_provider() {
        let disclosure = remote_model_disclosure("Anthropic");
        let warning =
            cloud_model_warning(&AgentPlacement::OnDevice, &disclosure, Some("Anthropic"))
                .expect("remote model must emit cloud warning");

        assert!(warning.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX));
        assert!(warning.contains("Anthropic"));
        assert!(warning.contains("cloud-hosted model provider"));
        assert!(is_cloud_model(&AgentPlacement::OnDevice, &disclosure));
    }

    #[test]
    fn unknown_model_and_hosted_placement_always_warn() {
        let unknown = cloud_model_warning(
            &AgentPlacement::UserMachine,
            &AgentModelDisclosure::Unknown,
            None,
        )
        .expect("unknown model must warn");
        assert!(unknown.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX));
        assert!(unknown.contains("cloud-hosted model provider"));

        let hosted = cloud_model_warning(
            &hosted_placement("Cloud Runner"),
            &AgentModelDisclosure::Local,
            Some("Cloud Runner"),
        )
        .expect("hosted placement must warn even with Local model");
        assert!(hosted.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX));
        assert!(hosted.contains("Cloud Runner"));
        assert!(hosted.contains("cloud-hosted model provider"));
    }

    #[test]
    fn provider_label_hash_normalizes_case_and_whitespace() {
        assert_eq!(
            provider_label_hash("  Anthropic "),
            provider_label_hash("anthropic")
        );
        assert_ne!(
            provider_label_hash("Anthropic"),
            provider_label_hash("OpenAI")
        );
    }

    #[test]
    fn seat_access_mode_defaults_to_use_only_and_gates_cloud_warning() {
        assert_eq!(SeatAccessMode::default(), SeatAccessMode::UseOnly);
        assert!(SeatAccessMode::UseOnly.is_use_only());
        assert!(!SeatAccessMode::UseOnly.allows_reveal());
        assert!(SeatAccessMode::Reveal.allows_reveal());
        assert_eq!(
            SeatAccessMode::parse_str("use-only"),
            Some(SeatAccessMode::UseOnly)
        );
        assert_eq!(
            SeatAccessMode::parse_str("use_only"),
            Some(SeatAccessMode::UseOnly)
        );
        assert_eq!(
            SeatAccessMode::parse_str("reveal"),
            Some(SeatAccessMode::Reveal)
        );

        let remote = remote_model_disclosure("Anthropic");
        // UseOnly never triggers cloud warning even with Remote, Hosted, or Unknown.
        assert_eq!(
            cloud_model_warning_for_mode(
                SeatAccessMode::UseOnly,
                &AgentPlacement::OnDevice,
                &remote,
                Some("Anthropic"),
            ),
            None
        );
        assert_eq!(
            cloud_model_warning_for_mode(
                SeatAccessMode::UseOnly,
                &hosted_placement("Cloud Runner"),
                &AgentModelDisclosure::Unknown,
                Some("Cloud Runner"),
            ),
            None
        );
        assert!(!requires_cloud_disclosure(
            SeatAccessMode::UseOnly,
            &AgentPlacement::UserMachine,
            &AgentModelDisclosure::Unknown,
        ));

        // Reveal + Cloud/Hosted/Unknown triggers the canonical warning; Reveal + Local does not.
        let warn = cloud_model_warning_for_mode(
            SeatAccessMode::Reveal,
            &AgentPlacement::OnDevice,
            &remote,
            Some("Anthropic"),
        )
        .expect("Reveal + Remote must warn");
        assert!(warn.starts_with(CLOUD_MODEL_DISCLOSURE_PREFIX));
        assert!(requires_cloud_disclosure(
            SeatAccessMode::Reveal,
            &AgentPlacement::OnDevice,
            &remote,
        ));
        assert_eq!(
            cloud_model_warning_for_mode(
                SeatAccessMode::Reveal,
                &AgentPlacement::OnDevice,
                &AgentModelDisclosure::Local,
                None,
            ),
            None
        );

        let refusal = use_only_refusal_message("Claude Code", Some("password"));
        assert!(refusal.contains("use-only"));
        assert!(refusal.contains("proxy"));
        assert!(refusal.contains("SSH agent"));
    }
}
