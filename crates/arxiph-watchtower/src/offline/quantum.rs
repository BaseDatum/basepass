// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Offline Quantum exposure analyzer (zero network calls, `wasm32`-clean).
//!
//! Identifies vault credentials, keys, hardware unlock factors, and named Private Base
//! transport/protocol exceptions that still rely on classical public-key cryptography:
//! - Flags classical passkeys (`ES256`, `EdDSA`, `Ed25519`, `ES384`, `ES512`, `RS256`),
//!   SSH keys (`Ed25519`, `ECDSA`, `RSA`), and FIDO2/CTAP2 hardware unlock keys.
//! - Does **not** flag symmetric credentials (passwords, TOTP/HMAC secrets, notes, cards,
//!   API keys, identities) or post-quantum passkeys (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).
//! - Surfaces named Private Base exceptions (ratchet per-frame Ed25519 signatures) and
//!   transport paths pending strict hybrid-only enforcement (`"classical (pending Private Base)"`).

use arxiph_core::ids::ItemId;
use arxiph_core::item::{ItemContent, SshKeyItem, SshKeyType, VaultItem};
use arxiph_core::passkey::PasskeyAlgorithm;
use serde::{Deserialize, Serialize};

/// Canonical section heading for the Quantum exposure view.
pub const QUANTUM_EXPOSURE_SECTION_TITLE: &str = "Quantum exposure";

/// Canonical badge label displayed next to classical public-key dependencies.
pub const QUANTUM_EXPOSURE_CLASSICAL_BADGE: &str = "Classical";

/// Canonical tooltip copy attached to every classical public-key badge.
pub const QUANTUM_EXPOSURE_TOOLTIP: &str = "This key uses an algorithm the US Government has asked to migrate away from. Arxiph can't change it until the site or device supports a post-quantum option.";

/// Canonical empty-state message shown when no vault items depend on classical public-key crypto.
pub const QUANTUM_EXPOSURE_EMPTY_STATE: &str =
    "Nothing in this vault depends on classical public-key cryptography.";

/// Canonical status string for transport paths awaiting upstream Private Base hybrid-only support.
pub const PENDING_PRIVATE_BASE_LABEL: &str = "classical (pending Private Base)";

/// Category of a [`QuantumExposureEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuantumExposureKind {
    /// Passkey credential registered with a classical public-key COSE algorithm.
    ClassicalPasskey {
        rp_id: String,
        algorithm: PasskeyAlgorithm,
    },
    /// OpenSSH user keypair using classical public-key cryptography.
    ClassicalSshKey {
        algorithm: String,
        key_type: Option<SshKeyType>,
    },
    /// Hardware FIDO2/CTAP2 security key enrolled for vault unlock or recovery.
    Fido2HardwareKey { rp_id: String },
    /// Named owner-ruled Private Base exception: ratchet per-frame Ed25519 signatures.
    PrivateBaseRatchetFrame,
    /// Private Base transport path awaiting strict hybrid-only enforcement upstream.
    PendingPrivateBaseTransport { path: String },
    /// Third-party upstream HTTPS / TLS host that negotiated classical key exchange under Standard
    /// mode (server did not offer ML-KEM).
    ClassicalUpstreamTls {
        host: String,
        negotiated_group: String,
        source: String,
    },
}

/// One classical public-key dependency surfaced in the Quantum exposure section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuantumExposureEntry {
    /// Stable deterministic key for UI rendering.
    pub id: String,
    /// Linked vault item ID when this entry originates from a vault item.
    pub item_id: Option<ItemId>,
    /// Human-readable item or subsystem name.
    pub title: String,
    /// Classical algorithm or pending-status descriptor.
    pub algorithm_label: String,
    /// Badge text (`"Classical"`).
    pub badge: String,
    /// Concise explanation of why this dependency is classical.
    pub reason: String,
    /// `true` when Arxiph can help rotate this key to a stronger or post-quantum option.
    pub can_rotate: bool,
    /// Optional button label for the rotation action (e.g. `"Rotate"`).
    pub rotate_label: Option<String>,
    /// Structured kind for programmatic inspection and navigation.
    pub kind: QuantumExposureKind,
}

/// Metadata for an enrolled FIDO2 / CTAP2 hardware security key unlock factor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareUnlockKeyInfo {
    pub id: String,
    pub label: String,
    pub rp_id: String,
}

/// Metadata for an upstream TLS host observed negotiating classical-only key exchange under
/// `Standard` mode (e.g., from `arxiph-proxy` or `HibpClient`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicalUpstreamTlsInfo {
    pub host: String,
    pub negotiated_group: String,
    pub source: String,
}

/// Runtime/compile-time capabilities reported by the pinned Private Base SDK.
///
/// Populated by probing the pinned `privatebase` / `sealed-envelope` crates (never hard-coded in
/// the UI), so re-pinning Private Base once upstream PQ features land turns the corresponding
/// `"classical (pending Private Base)"` entries post-quantum automatically.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateBasePqCapabilities {
    /// `true` when Private Base's share message ratchet signs per-frame envelopes with a
    /// post-quantum or hybrid signature algorithm (rather than 64-byte Ed25519).
    pub ratchet_frame_pq: bool,
    /// `true` when Private Base's relay / Virtual Device transport enforces a strict hybrid/PQ
    /// handshake (relay wire v6+ and zero classical TLS fallback).
    pub relay_strict_pq_handshake: bool,
    /// `true` when Private Base's peer-to-peer (`iroh`) transport exposes and enforces strict
    /// hybrid/PQ-only key exchange and PQ peer identity.
    pub iroh_strict_pq_transport: bool,
}

/// Output of [`audit_quantum_exposure`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuantumExposureReport {
    /// Classical public-key dependencies stored in the vault or enrolled as hardware unlock keys.
    ///
    /// Empty when every vault credential uses symmetric cryptography or post-quantum algorithms
    /// (in which case the UI displays [`QUANTUM_EXPOSURE_EMPTY_STATE`]).
    pub vault_items: Vec<QuantumExposureEntry>,
    /// Named Private Base protocol exceptions and transport paths pending upstream PQ enforcement.
    pub platform_exceptions: Vec<QuantumExposureEntry>,
}

impl QuantumExposureReport {
    /// Return `true` when no vault items or enrolled hardware keys rely on classical public-key crypto.
    #[must_use]
    pub fn is_vault_clear(&self) -> bool {
        self.vault_items.is_empty()
    }

    /// Count of classical public-key dependencies inside the vault (excluding platform exceptions).
    #[must_use]
    pub fn vault_exposure_count(&self) -> usize {
        self.vault_items.len()
    }

    /// Total count of vault exposures plus named Private Base platform exceptions.
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.vault_items.len() + self.platform_exceptions.len()
    }
}

/// Audit `items` and enrolled `hardware_keys` for classical public-key dependencies using the
/// conservative default [`PrivateBasePqCapabilities`].
///
/// Callers with access to `arxiph-store` should prefer
/// [`audit_quantum_exposure_with_capabilities`] with the live probed capabilities from the pinned
/// Private Base SDK.
#[must_use]
pub fn audit_quantum_exposure(
    items: &[VaultItem],
    hardware_keys: &[HardwareUnlockKeyInfo],
) -> QuantumExposureReport {
    audit_quantum_exposure_with_capabilities(
        items,
        hardware_keys,
        &PrivateBasePqCapabilities::default(),
    )
}

/// Audit `items` and enrolled `hardware_keys` for classical public-key dependencies, driving
/// Private Base platform exception entries directly from probed [`PrivateBasePqCapabilities`].
///
/// Explicitly skips symmetric items (passwords, TOTP/HMAC secrets, notes, cards, API tokens,
/// identities) and post-quantum passkeys (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).
#[must_use]
pub fn audit_quantum_exposure_with_capabilities(
    items: &[VaultItem],
    hardware_keys: &[HardwareUnlockKeyInfo],
    capabilities: &PrivateBasePqCapabilities,
) -> QuantumExposureReport {
    audit_quantum_exposure_with_upstream_tls(items, hardware_keys, capabilities, &[])
}

/// Audit `items`, enrolled `hardware_keys`, probed [`PrivateBasePqCapabilities`], and any
/// observed classical-only upstream TLS hosts (from `arxiph-proxy` or `HibpClient`) so they
/// appear as warnings in the Quantum exposure section.
#[must_use]
pub fn audit_quantum_exposure_with_upstream_tls(
    items: &[VaultItem],
    hardware_keys: &[HardwareUnlockKeyInfo],
    capabilities: &PrivateBasePqCapabilities,
    classical_upstream_tls: &[ClassicalUpstreamTlsInfo],
) -> QuantumExposureReport {
    let mut vault_items = Vec::new();

    for item in items {
        if item.metadata.is_deleted() {
            continue;
        }
        let item_id = item.metadata.id;
        let title = item.metadata.title.clone();

        match &item.payload.content {
            ItemContent::Passkey(pk) => {
                let alg = pk.passkey.algorithm;
                if !alg.is_post_quantum() {
                    vault_items.push(build_passkey_exposure(
                        format!("passkey/{item_id}"),
                        item_id,
                        title,
                        &pk.passkey.rp_id,
                        alg,
                    ));
                }
            }
            ItemContent::Login(login) => {
                // Explicitly ignore `login.password` and `login.totp` (symmetric / HMAC — safe).
                for (idx, pk) in login.passkeys.iter().enumerate() {
                    if !pk.algorithm.is_post_quantum() {
                        vault_items.push(build_passkey_exposure(
                            format!("login-passkey/{item_id}/{idx}"),
                            item_id,
                            format!("{title} ({})", pk.rp_id),
                            &pk.rp_id,
                            pk.algorithm,
                        ));
                    }
                }
            }
            ItemContent::SshKey(ssh) => {
                vault_items.push(build_ssh_exposure(item_id, title, ssh));
            }
            ItemContent::SecureNote(_)
            | ItemContent::Card(_)
            | ItemContent::Identity(_)
            | ItemContent::ApiCredential(_) => {
                // Symmetric AEAD only — zero classical public-key dependency.
            }
        }
    }

    for hw in hardware_keys {
        vault_items.push(QuantumExposureEntry {
            id: format!("fido2/{}", hw.id),
            item_id: None,
            title: hw.label.clone(),
            algorithm_label: "FIDO2 / CTAP2 (ECDSA P-256)".to_owned(),
            badge: QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
            reason: format!(
                "Hardware security key factor for {} uses classical CTAP2 signing until FIDO2 hardware supports ML-DSA.",
                hw.rp_id
            ),
            can_rotate: false,
            rotate_label: None,
            kind: QuantumExposureKind::Fido2HardwareKey {
                rp_id: hw.rp_id.clone(),
            },
        });
    }

    // Stable deterministic ordering: rotatable entries first, then alphabetical by title.
    vault_items.sort_by(|a, b| {
        b.can_rotate
            .cmp(&a.can_rotate)
            .then_with(|| {
                a.title
                    .to_ascii_lowercase()
                    .cmp(&b.title.to_ascii_lowercase())
            })
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut platform_exceptions = private_base_platform_exceptions_for(capabilities);
    for tls in classical_upstream_tls {
        let host = tls.host.trim();
        if host.is_empty() {
            continue;
        }
        platform_exceptions.push(QuantumExposureEntry {
            id: format!("upstream-tls/{}", host.to_ascii_lowercase()),
            item_id: None,
            title: format!("Upstream TLS: {host} ({})", tls.source),
            algorithm_label: format!("TLS 1.3 {} (classical fallback)", tls.negotiated_group),
            badge: QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
            reason: format!(
                "Server '{host}' did not offer ML-KEM key exchange; connected using classical {} under Standard mode. Switch to CNSA 2.0 or enable per-endpoint require_pq to refuse classical peers.",
                tls.negotiated_group
            ),
            can_rotate: false,
            rotate_label: None,
            kind: QuantumExposureKind::ClassicalUpstreamTls {
                host: host.to_owned(),
                negotiated_group: tls.negotiated_group.clone(),
                source: tls.source.clone(),
            },
        });
    }

    QuantumExposureReport {
        vault_items,
        platform_exceptions,
    }
}

fn build_passkey_exposure(
    id: String,
    item_id: ItemId,
    title: String,
    rp_id: &str,
    algorithm: PasskeyAlgorithm,
) -> QuantumExposureEntry {
    let alg_label = passkey_algorithm_label(algorithm);
    let pq_capable_rp = is_known_pq_passkey_rp(rp_id);
    let reason = if pq_capable_rp {
        format!(
            "Passkey for {rp_id} uses {alg_label}. This site supports post-quantum ML-DSA-65 passkeys — rotate to upgrade."
        )
    } else {
        format!(
            "Passkey for {rp_id} uses {alg_label} because the site did not offer a post-quantum ML-DSA algorithm at registration."
        )
    };

    QuantumExposureEntry {
        id,
        item_id: Some(item_id),
        title,
        algorithm_label: alg_label.to_owned(),
        badge: QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
        reason,
        can_rotate: pq_capable_rp,
        rotate_label: pq_capable_rp.then(|| "Rotate".to_owned()),
        kind: QuantumExposureKind::ClassicalPasskey {
            rp_id: rp_id.to_owned(),
            algorithm,
        },
    }
}

fn build_ssh_exposure(item_id: ItemId, title: String, ssh: &SshKeyItem) -> QuantumExposureEntry {
    let key_type = ssh
        .key_type
        .clone()
        .or_else(|| detect_ssh_key_type(&ssh.public_key));
    let (alg_label, can_rotate, reason) = match key_type {
        Some(SshKeyType::Ed25519) => (
            "SSH Ed25519".to_owned(),
            true,
            "OpenSSH Ed25519 is on the accelerated migration list; rotate to ECDSA P-384 or wait for standardized PQ OpenSSH user keys.".to_owned(),
        ),
        Some(SshKeyType::EcdsaP256) => (
            "SSH ECDSA P-256".to_owned(),
            true,
            "OpenSSH ECDSA P-256 is on the accelerated migration list; rotate to ECDSA P-384 or wait for standardized PQ OpenSSH user keys.".to_owned(),
        ),
        Some(SshKeyType::Rsa) => (
            "SSH RSA".to_owned(),
            true,
            "OpenSSH RSA is a classical key type slated for migration; rotate to ECDSA P-384 or wait for standardized PQ OpenSSH user keys.".to_owned(),
        ),
        Some(SshKeyType::EcdsaP384) => (
            "SSH ECDSA P-384".to_owned(),
            false,
            "OpenSSH does not yet standardize post-quantum user signing keys; ECDSA P-384 avoids the accelerated P-256/Ed25519 deprecation window.".to_owned(),
        ),
        Some(SshKeyType::EcdsaP521) => (
            "SSH ECDSA P-521".to_owned(),
            false,
            "OpenSSH does not yet standardize post-quantum user signing keys; ECDSA P-521 avoids the accelerated P-256/Ed25519 deprecation window.".to_owned(),
        ),
        Some(SshKeyType::SkEd25519) => (
            "SSH FIDO2 Ed25519 (sk-ssh-ed25519)".to_owned(),
            false,
            "Hardware FIDO2 SSH key uses classical Ed25519 until security keys support post-quantum OpenSSH signing.".to_owned(),
        ),
        Some(SshKeyType::SkEcdsaP256) => (
            "SSH FIDO2 ECDSA P-256 (sk-ecdsa-sha2-nistp256)".to_owned(),
            false,
            "Hardware FIDO2 SSH key uses classical ECDSA P-256 until security keys support post-quantum OpenSSH signing.".to_owned(),
        ),
        Some(SshKeyType::Other(ref raw)) => (
            format!("SSH {raw}"),
            true,
            "OpenSSH key uses classical public-key cryptography; inspect or rotate to ECDSA P-384.".to_owned(),
        ),
        None => (
            "SSH Classical Key".to_owned(),
            true,
            "OpenSSH key uses classical public-key cryptography; inspect or rotate to ECDSA P-384.".to_owned(),
        ),
    };

    QuantumExposureEntry {
        id: format!("ssh/{item_id}"),
        item_id: Some(item_id),
        title,
        algorithm_label: alg_label.clone(),
        badge: QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
        reason,
        can_rotate,
        rotate_label: can_rotate.then(|| "Rotate".to_owned()),
        kind: QuantumExposureKind::ClassicalSshKey {
            algorithm: alg_label,
            key_type,
        },
    }
}

fn detect_ssh_key_type(public_key: &str) -> Option<SshKeyType> {
    let trimmed = public_key.trim();
    if trimmed.starts_with("ssh-ed25519") || trimmed.starts_with("sk-ssh-ed25519") {
        Some(SshKeyType::Ed25519)
    } else if trimmed.starts_with("ecdsa-sha2-nistp256")
        || trimmed.starts_with("sk-ecdsa-sha2-nistp256")
    {
        Some(SshKeyType::EcdsaP256)
    } else if trimmed.starts_with("ecdsa-sha2-nistp384") {
        Some(SshKeyType::EcdsaP384)
    } else if trimmed.starts_with("ecdsa-sha2-nistp521") {
        Some(SshKeyType::EcdsaP521)
    } else if trimmed.starts_with("ssh-rsa") {
        Some(SshKeyType::Rsa)
    } else {
        None
    }
}

fn passkey_algorithm_label(alg: PasskeyAlgorithm) -> &'static str {
    match alg {
        PasskeyAlgorithm::Es256 => "Passkey ES256 (P-256, COSE -7)",
        PasskeyAlgorithm::EdDsa => "Passkey EdDSA (Ed25519, COSE -8)",
        PasskeyAlgorithm::Ed25519 => "Passkey Ed25519 (COSE -19)",
        PasskeyAlgorithm::Es384 => "Passkey ES384 (P-384, COSE -35)",
        PasskeyAlgorithm::Es512 => "Passkey ES512 (P-521, COSE -36)",
        PasskeyAlgorithm::Rs256 => "Passkey RS256 (RSA, COSE -257)",
        PasskeyAlgorithm::MlDsa44 => "Passkey ML-DSA-44 (COSE -48)",
        PasskeyAlgorithm::MlDsa65 => "Passkey ML-DSA-65 (COSE -49)",
        PasskeyAlgorithm::MlDsa87 => "Passkey ML-DSA-87 (COSE -50)",
        PasskeyAlgorithm::Other(_) => "Passkey Classical (Unknown COSE)",
    }
}

fn is_known_pq_passkey_rp(rp_id: &str) -> bool {
    let lower = rp_id.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "arxiph.com" | "basedatum.com" | "pq-passkey.example"
    ) || lower.ends_with(".arxiph.com")
        || lower.ends_with(".basedatum.com")
}

/// Honest Private Base named exceptions and transport paths pending upstream PQ-only enforcement,
/// using default (conservative) [`PrivateBasePqCapabilities`].
#[must_use]
pub fn private_base_platform_exceptions() -> Vec<QuantumExposureEntry> {
    private_base_platform_exceptions_for(&PrivateBasePqCapabilities::default())
}

/// Derive Private Base platform exception entries directly from probed [`PrivateBasePqCapabilities`].
///
/// Never hides or fakes PQ-only status while a capability is reported false; automatically clears
/// each entry as soon as the pinned Private Base SDK reports post-quantum enforcement for that path.
#[must_use]
pub fn private_base_platform_exceptions_for(
    capabilities: &PrivateBasePqCapabilities,
) -> Vec<QuantumExposureEntry> {
    let mut entries = Vec::new();
    if !capabilities.ratchet_frame_pq {
        entries.push(QuantumExposureEntry {
            id: "platform/pb-ratchet-frame-ed25519".to_owned(),
            item_id: None,
            title: "Share message frames (Private Base ratchet)".to_owned(),
            algorithm_label: "Ed25519 (named exception)".to_owned(),
            badge: QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
            reason: "Named exception: per-frame ratchet signatures stay Ed25519 while chain certificates use hybrid ML-DSA-65 + Ed25519.".to_owned(),
            can_rotate: false,
            rotate_label: None,
            kind: QuantumExposureKind::PrivateBaseRatchetFrame,
        });
    }
    if !capabilities.relay_strict_pq_handshake {
        entries.push(QuantumExposureEntry {
            id: "platform/pb-relay-vd-transport".to_owned(),
            item_id: None,
            title: "Private Base relay & Virtual Device transport".to_owned(),
            algorithm_label: PENDING_PRIVATE_BASE_LABEL.to_owned(),
            badge: QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
            reason: "Relay and Virtual Device TLS 1.3 prefer X25519MLKEM768 but still permit classical fallback, and HelloV4 / Virtual Device proofs use Ed25519 until Private Base ships strict hybrid-only handshakes.".to_owned(),
            can_rotate: false,
            rotate_label: None,
            kind: QuantumExposureKind::PendingPrivateBaseTransport {
                path: "relay_and_virtual_device".to_owned(),
            },
        });
    }
    if !capabilities.iroh_strict_pq_transport {
        entries.push(QuantumExposureEntry {
            id: "platform/pb-iroh-transport".to_owned(),
            item_id: None,
            title: "Private Base peer-to-peer (iroh) transport".to_owned(),
            algorithm_label: PENDING_PRIVATE_BASE_LABEL.to_owned(),
            badge: QUANTUM_EXPOSURE_CLASSICAL_BADGE.to_owned(),
            reason: "iroh QUIC TLS 1.3 prefers X25519MLKEM768 with Ed25519 PeerId and does not yet expose a strict hybrid-only refusal toggle.".to_owned(),
            can_rotate: false,
            rotate_label: None,
            kind: QuantumExposureKind::PendingPrivateBaseTransport {
                path: "iroh_p2p".to_owned(),
            },
        });
    }
    entries
}
