// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! LAN discovery: the per-platform on/off switch and the plain-language "Local network" status
//! shown on Settings › Devices & sync (from Private Base `lan_discovery_status()`).
//!
//! Private Base runs discovery itself (system DNS-SD on Apple targets, raw mDNS elsewhere);
//! Arxiph only decides whether it is on and words the status for people.

use serde::{Deserialize, Serialize};

/// LAN discovery in the iOS / iPadOS app. The one place to turn it off for iOS: build with
/// `ARXIPH_IOS_LAN_DISCOVERY=0` (or `off`) if real devices report `advertise_refused` or the
/// Local Network prompt misbehaves. Default on. The AutoFill extension never enables it (it
/// opens with networking off).
pub const IOS_LAN_DISCOVERY: bool = match option_env!("ARXIPH_IOS_LAN_DISCOVERY") {
    Some(v) => !(const_str_eq(v, "0") || const_str_eq(v, "off") || const_str_eq(v, "false")),
    None => true,
};

const fn const_str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether the Arxiph app turns LAN discovery on for `target_os` (`std::env::consts::OS`
/// spelling: `"macos"`, `"ios"`, `"android"`, `"windows"`, `"linux"`, ...).
#[must_use]
pub fn lan_discovery_for_os(target_os: &str) -> bool {
    match target_os {
        "ios" => IOS_LAN_DISCOVERY,
        _ => true,
    }
}

/// Whether the Arxiph app turns LAN discovery on for the platform it was built for.
#[must_use]
pub fn lan_discovery_enabled() -> bool {
    lan_discovery_for_os(std::env::consts::OS)
}

/// Discovery health (Private Base `LanHealth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanHealthState {
    #[default]
    Off,
    Starting,
    Active,
    Degraded,
}

/// Why discovery is off or limited (Private Base `LanStatusReason`, same snake_case names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanReason {
    Disabled,
    NotStarted,
    Unsupported,
    LocalNetworkDenied,
    BonjourServiceNotDeclared,
    LocalNetworkUsageDescriptionMissing,
    AdvertiseRefused,
    LocalNetworkPermissionRequired,
    MulticastPermissionMissing,
    MulticastLockUnavailable,
    AppInBackground,
    SystemServiceUnavailable,
    SocketUnavailable,
}

impl LanReason {
    /// Every reason, in Private Base's order.
    pub const ALL: [Self; 13] = [
        Self::Disabled,
        Self::NotStarted,
        Self::Unsupported,
        Self::LocalNetworkDenied,
        Self::BonjourServiceNotDeclared,
        Self::LocalNetworkUsageDescriptionMissing,
        Self::AdvertiseRefused,
        Self::LocalNetworkPermissionRequired,
        Self::MulticastPermissionMissing,
        Self::MulticastLockUnavailable,
        Self::AppInBackground,
        Self::SystemServiceUnavailable,
        Self::SocketUnavailable,
    ];

    /// One plain sentence for the owner: what is going on and, where they can fix it, what to
    /// do. Never an engine name.
    #[must_use]
    pub const fn sentence(self) -> &'static str {
        match self {
            Self::Disabled => "Finding devices on this network is turned off in this version.",
            Self::NotStarted => "Starts when sync is running.",
            Self::Unsupported => {
                "This device can't look for others on the network. Your devices still sync over the internet."
            }
            Self::LocalNetworkDenied => LOCAL_NETWORK_DENIED,
            Self::BonjourServiceNotDeclared | Self::LocalNetworkUsageDescriptionMissing => {
                "This build of Arxiph can't use the local network. Your devices still sync over the internet."
            }
            Self::AdvertiseRefused => {
                "This device finds your other devices, but they can't find it. Syncing still works."
            }
            Self::LocalNetworkPermissionRequired => {
                "Allow Arxiph to find devices on your local network in Settings > Apps > Arxiph > Permissions."
            }
            Self::MulticastPermissionMissing | Self::MulticastLockUnavailable => {
                "This device may miss your other devices on the network. Syncing still works over the internet."
            }
            Self::AppInBackground => "Paused while Arxiph is in the background.",
            Self::SystemServiceUnavailable => {
                "The system's network discovery is restarting. This fixes itself in a moment."
            }
            Self::SocketUnavailable => {
                "Your firewall blocks finding devices on this network. Allow Arxiph (UDP port 5353) in your firewall settings."
            }
        }
    }
}

#[cfg(target_os = "macos")]
const LOCAL_NETWORK_DENIED: &str =
    "Allow Arxiph under System Settings > Privacy & Security > Local Network.";
#[cfg(not(target_os = "macos"))]
const LOCAL_NETWORK_DENIED: &str =
    "Allow Arxiph under Settings > Privacy & Security > Local Network.";

/// Non-secret LAN discovery status for one vault, as Private Base reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDiscoverySummary {
    pub health: LanHealthState,
    pub reason: Option<LanReason>,
    /// Devices of this account seen on the local network.
    pub peers_seen: u32,
    pub updated_unix_ms: u64,
}

impl Default for LanDiscoverySummary {
    fn default() -> Self {
        Self {
            health: LanHealthState::Off,
            reason: Some(LanReason::NotStarted),
            peers_seen: 0,
            updated_unix_ms: 0,
        }
    }
}

impl LanDiscoverySummary {
    /// The state in plain words: "On, finding devices", "On, 2 devices nearby", "Limited", "Off".
    #[must_use]
    pub fn headline(&self) -> String {
        match self.health {
            LanHealthState::Starting => "On, finding devices".to_owned(),
            LanHealthState::Active => match self.peers_seen {
                0 => "On, finding devices".to_owned(),
                1 => "On, 1 device nearby".to_owned(),
                n => format!("On, {n} devices nearby"),
            },
            LanHealthState::Degraded => "Limited".to_owned(),
            LanHealthState::Off => "Off".to_owned(),
        }
    }

    /// One plain sentence under the state, when there is something to say.
    #[must_use]
    pub fn explanation(&self) -> Option<&'static str> {
        match (self.health, self.reason) {
            (LanHealthState::Active | LanHealthState::Starting, None) => None,
            (_, Some(reason)) => Some(reason.sentence()),
            (LanHealthState::Degraded, None) => {
                Some("Finding devices on this network isn't fully working. Syncing still works.")
            }
            (LanHealthState::Off, None) => None,
        }
    }

    /// `true` when the status needs the owner's attention (limited, or off for a fixable reason).
    #[must_use]
    pub fn needs_attention(&self) -> bool {
        self.health == LanHealthState::Degraded
            || matches!(
                self.reason,
                Some(
                    LanReason::LocalNetworkDenied
                        | LanReason::LocalNetworkPermissionRequired
                        | LanReason::SocketUnavailable
                )
            )
    }
}

#[cfg(feature = "sync")]
impl From<&privatebase::LanDiscoveryStatus> for LanDiscoverySummary {
    fn from(status: &privatebase::LanDiscoveryStatus) -> Self {
        use privatebase::{LanHealth as H, LanStatusReason as R};
        Self {
            health: match status.health {
                H::Off => LanHealthState::Off,
                H::Starting => LanHealthState::Starting,
                H::Active => LanHealthState::Active,
                H::Degraded => LanHealthState::Degraded,
            },
            reason: status.reason.map(|r| match r {
                R::Disabled => LanReason::Disabled,
                R::NotStarted => LanReason::NotStarted,
                R::Unsupported => LanReason::Unsupported,
                R::LocalNetworkDenied => LanReason::LocalNetworkDenied,
                R::BonjourServiceNotDeclared => LanReason::BonjourServiceNotDeclared,
                R::LocalNetworkUsageDescriptionMissing => {
                    LanReason::LocalNetworkUsageDescriptionMissing
                }
                R::AdvertiseRefused => LanReason::AdvertiseRefused,
                R::LocalNetworkPermissionRequired => LanReason::LocalNetworkPermissionRequired,
                R::MulticastPermissionMissing => LanReason::MulticastPermissionMissing,
                R::MulticastLockUnavailable => LanReason::MulticastLockUnavailable,
                R::AppInBackground => LanReason::AppInBackground,
                R::SystemServiceUnavailable => LanReason::SystemServiceUnavailable,
                R::SocketUnavailable => LanReason::SocketUnavailable,
            }),
            peers_seen: status.peers_seen,
            updated_unix_ms: status.updated_unix_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_discovery_is_on_for_every_app_platform() {
        for os in ["macos", "windows", "linux", "android", "ios"] {
            assert!(lan_discovery_for_os(os), "{os}");
        }
    }

    #[test]
    fn every_reason_has_plain_wording_without_engine_names() {
        for reason in LanReason::ALL {
            let sentence = reason.sentence();
            let raw = serde_json::to_string(&reason).unwrap();
            let raw = raw.trim_matches('"');
            assert!(!sentence.contains(raw), "{raw} leaks into {sentence:?}");
            assert!(!sentence.contains('_'), "{sentence:?}");
            assert!(sentence.ends_with('.'), "{sentence:?}");
            let degraded = LanDiscoverySummary {
                health: LanHealthState::Degraded,
                reason: Some(reason),
                peers_seen: 0,
                updated_unix_ms: 1,
            };
            assert_eq!(degraded.headline(), "Limited");
            assert_eq!(degraded.explanation(), Some(sentence));
        }
    }

    #[test]
    fn fixable_reasons_say_what_to_do() {
        assert!(
            LanReason::LocalNetworkDenied
                .sentence()
                .contains("Privacy & Security > Local Network")
        );
        assert!(LanReason::SocketUnavailable.sentence().contains("5353"));
        assert!(
            LanReason::LocalNetworkPermissionRequired
                .sentence()
                .contains("Permissions")
        );
    }

    #[test]
    fn headline_follows_health_and_peer_count() {
        let mut s = LanDiscoverySummary {
            health: LanHealthState::Starting,
            reason: None,
            peers_seen: 0,
            updated_unix_ms: 1,
        };
        assert_eq!(s.headline(), "On, finding devices");
        assert_eq!(s.explanation(), None);
        s.health = LanHealthState::Active;
        assert_eq!(s.headline(), "On, finding devices");
        s.peers_seen = 1;
        assert_eq!(s.headline(), "On, 1 device nearby");
        s.peers_seen = 3;
        assert_eq!(s.headline(), "On, 3 devices nearby");
        assert!(!s.needs_attention());
        let off = LanDiscoverySummary::default();
        assert_eq!(off.headline(), "Off");
        assert_eq!(off.explanation(), Some("Starts when sync is running."));
        assert!(!off.needs_attention());
    }

    #[cfg(feature = "sync")]
    #[test]
    fn private_base_status_maps_every_reason() {
        use privatebase::{LanBackendKind, LanDiscoveryStatus, LanHealth, LanStatusReason as R};
        let pb = [
            R::Disabled,
            R::NotStarted,
            R::Unsupported,
            R::LocalNetworkDenied,
            R::BonjourServiceNotDeclared,
            R::LocalNetworkUsageDescriptionMissing,
            R::AdvertiseRefused,
            R::LocalNetworkPermissionRequired,
            R::MulticastPermissionMissing,
            R::MulticastLockUnavailable,
            R::AppInBackground,
            R::SystemServiceUnavailable,
            R::SocketUnavailable,
        ];
        for (pb_reason, ours) in pb.into_iter().zip(LanReason::ALL) {
            let status = LanDiscoveryStatus {
                backend: LanBackendKind::System,
                health: LanHealth::Degraded,
                reason: Some(pb_reason),
                detail: None,
                peers_seen: 2,
                updated_unix_ms: 9,
            };
            let summary = LanDiscoverySummary::from(&status);
            assert_eq!(summary.reason, Some(ours));
            assert_eq!(summary.health, LanHealthState::Degraded);
            assert_eq!(summary.peers_seen, 2);
            // Same snake_case name as Private Base's `as_str`.
            assert_eq!(
                serde_json::to_string(&ours).unwrap().trim_matches('"'),
                pb_reason.as_str()
            );
        }
    }
}
