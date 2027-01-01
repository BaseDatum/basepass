// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Private Base hosted Virtual Device access (`pb.virtual_device()`).
//!
//! Arxiph drives the connection explicitly (hosted sign-in is configured with
//! `auto_virtual_device = false`): after every unlock, after sign-in or sign-out, and on
//! "Sync now", so the status shown in Sync & Devices always comes from a real `connect()`.
//! Business states (not enabled, signed out, unverified contact, cap reached, …) are plain
//! [`VirtualDeviceAccess`] values, never errors: peer-to-peer sync is the normal free setup and
//! a missing Virtual Device is neutral.

use serde::{Deserialize, Serialize};

#[cfg(feature = "sync")]
use crate::error::StoreError;
#[cfg(feature = "sync")]
use crate::traits::VaultStore as _;
#[cfg(feature = "sync")]
use crate::vault::ArxiphVault;

/// Plain notice shown wherever sign-in or the Virtual Device is offered, on every platform (the
/// desktop/iOS Rune UI and the Android shell read this one string). No price or date is set.
pub const VIRTUAL_DEVICE_PRICING_NOTICE: &str = "The Virtual Device (always-on sync and offline Sends) is free for now and will become a paid feature later.";

/// Arxiph's view of Private Base's `VirtualDeviceState`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualDeviceAccess {
    /// No status yet (vault locked, or no `connect()` ran on this handle).
    #[default]
    Unknown,
    /// Attached and paid (or payment enforcement off): sync backs up to the Virtual Device.
    Connected,
    /// Paid period lapsed; the Virtual Device copy is read-only during its 14-day grace window.
    GracePeriod,
    /// The Arxiph app has no hosted Virtual Device (console mode `off`, `E5010`).
    NotEnabled,
    /// Signed out of Private Base, or signed in without a verified contact (`E5011`).
    SignInRequired,
    /// Entitlement mode without a purchase (`E5012`); Arxiph has no purchase flow.
    NeedsPurchase,
    /// The developer revoked this account's Virtual Device (`E5016`).
    Revoked,
    /// Temporarily unreachable: network, user cap (`E5014`), developer funds (`E5015`), key list.
    Unavailable,
}

/// Non-secret hosted Virtual Device status snapshot (never carries tokens or subject ids).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDeviceAccessStatus {
    pub access: VirtualDeviceAccess,
    /// Virtual Device endpoint the engine resolved, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Private Base detail code (`5010`..`5027`), when the engine reported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u32>,
}

/// Neutral detail shown when no (optional) Virtual Device is set up.
pub const VIRTUAL_DEVICE_NOT_SET_UP_DETAIL: &str = "Peer-to-peer sync · no off-device copy. A Virtual Device is an optional extra for offline, always-on storage.";

/// `SignInRequired` while signed in: the account has no verified contact (passkey-only).
pub const VIRTUAL_DEVICE_NEEDS_VERIFIED_EMAIL_DETAIL: &str = "Peer-to-peer sync · no off-device copy. Your account has no verified email: sign out, then sign in with your email.";

impl VirtualDeviceAccess {
    /// Headline and one-line detail for the Virtual Device row, identical on every platform.
    ///
    /// Only `Connected` and `GracePeriod` describe an attached copy; every other state is neutral
    /// (peer-to-peer sync is the normal free setup, and Arxiph has no purchase flow).
    /// `signed_in` separates "signed out" from "signed in without a verified email" for
    /// `SignInRequired`.
    #[must_use]
    pub const fn status_text(self, signed_in: bool) -> (&'static str, &'static str) {
        match self {
            Self::SignInRequired if signed_in => {
                ("Not set up", VIRTUAL_DEVICE_NEEDS_VERIFIED_EMAIL_DETAIL)
            }
            Self::Connected => (
                "Connected",
                "Always-on encrypted copy on your Private Base Virtual Device.",
            ),
            Self::GracePeriod => (
                "Read-only",
                "Your Virtual Device copy is read-only for now. Peer-to-peer sync continues.",
            ),
            Self::NotEnabled => (
                "Not set up",
                "Peer-to-peer sync · no off-device copy. Arxiph's Virtual Device isn't switched on yet.",
            ),
            Self::SignInRequired => (
                "Not set up",
                "Peer-to-peer sync · no off-device copy. Sign in with your email to add one.",
            ),
            Self::Unavailable => (
                "Not connected",
                "Peer-to-peer sync · the Virtual Device isn't available right now.",
            ),
            Self::Revoked => (
                "Not set up",
                "Peer-to-peer sync · Virtual Device access is turned off for this account.",
            ),
            Self::Unknown | Self::NeedsPurchase => ("Not set up", VIRTUAL_DEVICE_NOT_SET_UP_DETAIL),
        }
    }
}

impl VirtualDeviceAccessStatus {
    /// `true` when sync is attached to the hosted Virtual Device (connected or read-only grace).
    #[must_use]
    pub const fn is_attached(&self) -> bool {
        matches!(
            self.access,
            VirtualDeviceAccess::Connected | VirtualDeviceAccess::GracePeriod
        )
    }
}

#[cfg(feature = "sync")]
impl From<&privatebase::VirtualDeviceStatus> for VirtualDeviceAccessStatus {
    fn from(status: &privatebase::VirtualDeviceStatus) -> Self {
        use privatebase::VirtualDeviceState as S;
        let access = match status.state {
            S::Connected => VirtualDeviceAccess::Connected,
            S::GracePeriod => VirtualDeviceAccess::GracePeriod,
            S::NotEnabled => VirtualDeviceAccess::NotEnabled,
            S::SignInRequired => VirtualDeviceAccess::SignInRequired,
            S::NeedsPurchase => VirtualDeviceAccess::NeedsPurchase,
            S::Revoked => VirtualDeviceAccess::Revoked,
            S::Unavailable => VirtualDeviceAccess::Unavailable,
        };
        Self {
            access,
            endpoint: status.endpoint.clone(),
            code: status.code,
        }
    }
}

#[cfg(feature = "sync")]
impl ArxiphVault {
    /// Connect this vault to Arxiph's hosted Private Base Virtual Device and return the resulting
    /// status. Endpoints come from Private Base (option → `PRIVATEBASE_VD_ADDR` →
    /// `privatebase.json` → hint cached at sign-in); Arxiph never hardcodes one.
    ///
    /// Business states are `Ok`; errors only for a locked or closed vault.
    pub async fn connect_virtual_device(&self) -> Result<VirtualDeviceAccessStatus, StoreError> {
        self.ensure_unlocked()?;
        let status = self
            .privatebase()
            .virtual_device()
            .connect()
            .await
            .map_err(StoreError::from_privatebase)?;
        Ok(VirtualDeviceAccessStatus::from(&status))
    }

    /// Detach the hosted Virtual Device (after sign-out) and stop its renewal loop.
    pub async fn disconnect_virtual_device(&self) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        self.privatebase()
            .virtual_device()
            .disconnect()
            .await
            .map_err(StoreError::from_privatebase)
    }

    /// Last hosted Virtual Device status without network I/O ([`VirtualDeviceAccess::Unknown`]
    /// while locked or before any `connect()`).
    #[must_use]
    pub fn virtual_device_status(&self) -> VirtualDeviceAccessStatus {
        if self.is_locked() {
            return VirtualDeviceAccessStatus::default();
        }
        // `Err` only for a closed/sealed handle (`E1003`/`E7200`): no status to show.
        self.privatebase().virtual_device().status().map_or_else(
            |_| VirtualDeviceAccessStatus::default(),
            |status| VirtualDeviceAccessStatus::from(&status),
        )
    }
}

#[cfg(all(test, feature = "sync"))]
mod tests {
    use privatebase::{VirtualDeviceState, VirtualDeviceStatus};

    use super::*;

    fn engine_status(state: VirtualDeviceState, code: Option<u32>) -> VirtualDeviceStatus {
        VirtualDeviceStatus {
            state,
            endpoint: Some("tls://vd.example.invalid:443".to_owned()),
            paid_until_unix_secs: None,
            renew_after_unix_secs: None,
            purchase: None,
            code,
        }
    }

    #[test]
    fn maps_every_engine_state() {
        let cases = [
            (
                VirtualDeviceState::Connected,
                VirtualDeviceAccess::Connected,
            ),
            (
                VirtualDeviceState::GracePeriod,
                VirtualDeviceAccess::GracePeriod,
            ),
            (
                VirtualDeviceState::NotEnabled,
                VirtualDeviceAccess::NotEnabled,
            ),
            (
                VirtualDeviceState::SignInRequired,
                VirtualDeviceAccess::SignInRequired,
            ),
            (
                VirtualDeviceState::NeedsPurchase,
                VirtualDeviceAccess::NeedsPurchase,
            ),
            (VirtualDeviceState::Revoked, VirtualDeviceAccess::Revoked),
            (
                VirtualDeviceState::Unavailable,
                VirtualDeviceAccess::Unavailable,
            ),
        ];
        for (state, expected) in cases {
            let mapped = VirtualDeviceAccessStatus::from(&engine_status(state, Some(5010)));
            assert_eq!(mapped.access, expected, "{state:?}");
            assert_eq!(mapped.code, Some(5010));
            assert_eq!(
                mapped.endpoint.as_deref(),
                Some("tls://vd.example.invalid:443")
            );
        }
    }

    #[test]
    fn only_connected_and_grace_count_as_attached() {
        for access in [
            VirtualDeviceAccess::Unknown,
            VirtualDeviceAccess::NotEnabled,
            VirtualDeviceAccess::SignInRequired,
            VirtualDeviceAccess::NeedsPurchase,
            VirtualDeviceAccess::Revoked,
            VirtualDeviceAccess::Unavailable,
        ] {
            let status = VirtualDeviceAccessStatus {
                access,
                ..VirtualDeviceAccessStatus::default()
            };
            assert!(!status.is_attached(), "{access:?}");
        }
        for access in [
            VirtualDeviceAccess::Connected,
            VirtualDeviceAccess::GracePeriod,
        ] {
            let status = VirtualDeviceAccessStatus {
                access,
                ..VirtualDeviceAccessStatus::default()
            };
            assert!(status.is_attached(), "{access:?}");
        }
    }

    #[test]
    fn decodes_snake_case_wire_format_without_optional_fields() {
        let status: VirtualDeviceAccessStatus =
            serde_json::from_str(r#"{"access":"sign_in_required"}"#).expect("decode");
        assert_eq!(status.access, VirtualDeviceAccess::SignInRequired);
        assert_eq!(status.endpoint, None);
        assert_eq!(status.code, None);
    }
}
