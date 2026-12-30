// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Plain-language cloud model disclosure helpers for BasePass agent seat grants.
//!
//! Both GUI (`basepass-app`) and CLI (`basepass-cli`) grant screens MUST display
//! [`cloud_model_warning`] prominently whenever an agent's AI model runs in the cloud,
//! its model location is unknown, or the seat itself is hosted by a third-party operator.

use device_keys::agent_types::{AgentModelDisclosure, AgentPlacement};

/// Frozen prefix required on every cloud-model disclosure warning rendered in GUI and CLI.
pub const CLOUD_MODEL_DISCLOSURE_PREFIX: &str = "CLOUD MODEL WARNING:";

/// BLAKE3 KDF domain context for deriving pseudonymous 32-byte provider/operator label hashes.
const PROVIDER_LABEL_HASH_CONTEXT: &str = "BasePass 2026 agent provider label v1";

/// Derive a deterministic, pseudonymous 32-byte BLAKE3 digest for a cloud model provider or
/// hosted operator display name, suitable for [`AgentModelDisclosure::Remote`] or
/// [`AgentPlacement::Hosted`].
#[must_use]
pub fn provider_label_hash(display_name: &str) -> [u8; 32] {
    let normalized = display_name.trim().to_ascii_lowercase();
    basepass_crypto::keyed_domain_digest(PROVIDER_LABEL_HASH_CONTEXT, normalized.as_bytes())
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
}
