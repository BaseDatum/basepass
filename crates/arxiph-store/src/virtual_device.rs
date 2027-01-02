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
    /// Private Base detail code (`5010`..`5029`), when the engine reported one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u32>,
    /// Earliest time (Unix seconds) Arxiph asks Private Base to connect again
    /// ([`VdConnectGate`]); `None` when a connect may run now, and always `None` for
    /// [`VD_CODE_CLAIMED_BY_OTHER_STORAGE`] (no date to wait for, so no countdown is shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_unix_secs: Option<u64>,
}

/// Private Base `E5013` (`PB_VD_RENEWAL_NOT_DUE`): already provisioned, wait for the window.
pub const VD_CODE_RENEWAL_NOT_DUE: u32 = 5013;
/// Private Base `E5017` (`PB_VD_RATE_LIMITED`): token issuance rate limit (10 an hour per user).
pub const VD_CODE_RATE_LIMITED: u32 = 5017;
/// Private Base `E5029` (`PB_VD_CLAIMED_BY_OTHER_STORAGE`): this storage is unpaid while the
/// account's current month is held by another storage (vault) of the same account. Reported as
/// `Unavailable` with no `renew_after`: nothing to count down to.
pub const VD_CODE_CLAIMED_BY_OTHER_STORAGE: u32 = 5029;

/// First wait after a rate limit (`E5017`): the control plane allows 10 token calls an hour per
/// user, and the engine does not pass `retry_after_ms` through, so wait one slot (6 min).
const RATE_LIMIT_BASE_SECS: u64 = 360;
/// First wait after any other failed connect (network, service).
const FAILURE_BASE_SECS: u64 = 30;
/// Cap for both backoffs.
const BACKOFF_CAP_SECS: u64 = 3_600;

/// When this process may next call Private Base `virtual_device().connect()`.
///
/// Every connect can ask the control plane for a storage token (`POST .../virtual-device/tokens`),
/// so unlocks, sign-ins, "Sync now" and "Retry" all go through this gate: it honours
/// `renew_after_unix_secs` (renewal not due), backs off exponentially after a rate limit or a
/// failure (capped at an hour), and does not reconnect while this process is attached (the
/// engine renews on its own).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VdConnectGate {
    failures: u32,
    not_before_unix_secs: u64,
    attached: bool,
}

impl VdConnectGate {
    /// `true` when a connect may run at `now_unix_secs`.
    #[must_use]
    pub const fn allows(&self, now_unix_secs: u64) -> bool {
        !self.attached && now_unix_secs >= self.not_before_unix_secs
    }

    /// Earliest next connect, when one is being held back.
    #[must_use]
    pub const fn retry_after(&self, now_unix_secs: u64) -> Option<u64> {
        if !self.attached && self.not_before_unix_secs > now_unix_secs {
            Some(self.not_before_unix_secs)
        } else {
            None
        }
    }

    /// The engine reports the Virtual Device detached (revoked, lapsed): connects may run again.
    pub fn note_detached(&mut self) {
        self.attached = false;
    }

    /// Forget the backoff (new sign-in, sign-out, lock): the next connect runs at once.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Record the outcome of a connect that ran at `now_unix_secs`.
    pub fn record(
        &mut self,
        access: VirtualDeviceAccess,
        code: Option<u32>,
        renew_after_unix_secs: Option<u64>,
        now_unix_secs: u64,
    ) {
        let renew_after = renew_after_unix_secs.filter(|t| *t > now_unix_secs);
        match access {
            VirtualDeviceAccess::Connected | VirtualDeviceAccess::GracePeriod => {
                self.failures = 0;
                self.attached = true;
                self.not_before_unix_secs = 0;
            }
            VirtualDeviceAccess::Unavailable => {
                self.attached = false;
                self.failures = self.failures.saturating_add(1);
                let wait = match code {
                    Some(VD_CODE_RENEWAL_NOT_DUE) => 0,
                    // Asking again is refused the same way until the month or plan changes;
                    // hold quietly for the cap (no growing backoff, no countdown shown).
                    Some(VD_CODE_CLAIMED_BY_OTHER_STORAGE) => {
                        self.failures = 0;
                        BACKOFF_CAP_SECS
                    }
                    Some(VD_CODE_RATE_LIMITED) => backoff(RATE_LIMIT_BASE_SECS, self.failures),
                    _ => backoff(FAILURE_BASE_SECS, self.failures),
                };
                let by_backoff = now_unix_secs.saturating_add(wait);
                self.not_before_unix_secs = renew_after.map_or(by_backoff, |t| t.max(by_backoff));
            }
            // Business states change on a user action (sign-in, plan, developer settings);
            // asking again is a plain read, not a token request.
            _ => {
                self.attached = false;
                self.failures = 0;
                self.not_before_unix_secs = renew_after.unwrap_or(0);
            }
        }
    }
}

const fn backoff(base_secs: u64, failures: u32) -> u64 {
    let shift = if failures == 0 { 0 } else { failures - 1 };
    let shift = if shift > 16 { 16 } else { shift };
    let secs = base_secs.saturating_mul(1u64 << shift);
    if secs > BACKOFF_CAP_SECS {
        BACKOFF_CAP_SECS
    } else {
        secs
    }
}

/// Neutral detail shown when no (optional) Virtual Device is set up.
pub const VIRTUAL_DEVICE_NOT_SET_UP_DETAIL: &str = "Peer-to-peer sync · no off-device copy. A Virtual Device is an optional extra for offline, always-on storage.";

/// `SignInRequired` while signed in: the account has no verified contact (passkey-only).
pub const VIRTUAL_DEVICE_NEEDS_VERIFIED_EMAIL_DETAIL: &str = "Peer-to-peer sync · no off-device copy. Your account has no verified email: sign out, then sign in with your email.";

/// `Unavailable` with [`VD_CODE_CLAIMED_BY_OTHER_STORAGE`] (`E5029`).
pub const VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL: &str =
    "The included month for this account is in use by another vault.";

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

    /// `true` for `Unavailable` / `E5029`: the account's month is held by another vault, so
    /// there is no date to wait for and retrying does not help.
    #[must_use]
    pub const fn is_claimed_by_other_storage(&self) -> bool {
        matches!(self.access, VirtualDeviceAccess::Unavailable)
            && matches!(self.code, Some(VD_CODE_CLAIMED_BY_OTHER_STORAGE))
    }

    /// Headline and detail for the Virtual Device row ([`VirtualDeviceAccess::status_text`],
    /// refined by the Private Base code where the code changes what the user should know).
    #[must_use]
    pub const fn status_text(&self, signed_in: bool) -> (&'static str, &'static str) {
        if self.is_claimed_by_other_storage() {
            return (
                "Not connected",
                VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL,
            );
        }
        self.access.status_text(signed_in)
    }

    /// This status with the gate's next-connect time, dropped for `E5029` (no countdown).
    #[cfg(feature = "sync")]
    fn with_retry_after(self, retry_after_unix_secs: Option<u64>) -> Self {
        let retry_after_unix_secs =
            retry_after_unix_secs.filter(|_| !self.is_claimed_by_other_storage());
        Self {
            retry_after_unix_secs,
            ..self
        }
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
            // Ephemeral storage without virtual-device credit (`E5028`, client-side only):
            // Arxiph opens ephemeral storage only in tests; no copy is possible on it.
            S::Unavailable | S::EphemeralStorage => VirtualDeviceAccess::Unavailable,
        };
        Self {
            access,
            endpoint: status.endpoint.clone(),
            code: status.code,
            retry_after_unix_secs: None,
        }
    }
}

#[cfg(feature = "sync")]
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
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
        let now = unix_now_secs();
        let held_until = {
            let gate = self.vd_gate();
            (!gate.allows(now)).then(|| gate.retry_after(now))
        };
        if let Some(retry_after) = held_until {
            // Attached, or backing off after a rate limit / failure: no new token request.
            tracing::info!(
                retry_after_unix_secs = ?retry_after,
                "hosted virtual device connect held back"
            );
            return Ok(self.virtual_device_status());
        }
        let status = self
            .privatebase()
            .virtual_device()
            .connect()
            .await
            .map_err(StoreError::from_privatebase)?;
        let mapped = VirtualDeviceAccessStatus::from(&status);
        let retry_after = {
            let mut gate = self.vd_gate();
            gate.record(
                mapped.access,
                mapped.code,
                status.renew_after_unix_secs,
                now,
            );
            gate.retry_after(now)
        };
        let storage = self
            .privatebase()
            .account()
            .storage_id_hex()
            .ok()
            .map(|hex| hex.chars().take(12).collect::<String>());
        tracing::info!(
            access = ?mapped.access,
            code = ?status.code,
            endpoint = status.endpoint.as_deref().unwrap_or("-"),
            renew_after_unix_secs = ?status.renew_after_unix_secs,
            paid_until_unix_secs = ?status.paid_until_unix_secs,
            next_connect_after_unix_secs = ?retry_after,
            storage_id_prefix = storage.as_deref().unwrap_or("-"),
            "hosted virtual device connect"
        );
        Ok(mapped.with_retry_after(retry_after))
    }

    /// Let the next Virtual Device connect run at once (after a new sign-in).
    pub fn reset_virtual_device_backoff(&self) {
        self.vd_gate().reset();
    }

    /// Detach the hosted Virtual Device (after sign-out) and stop its renewal loop.
    pub async fn disconnect_virtual_device(&self) -> Result<(), StoreError> {
        self.ensure_unlocked()?;
        self.vd_gate().reset();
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
        let Ok(status) = self.privatebase().virtual_device().status() else {
            return VirtualDeviceAccessStatus::default();
        };
        let mapped = VirtualDeviceAccessStatus::from(&status);
        let retry_after = {
            let mut gate = self.vd_gate();
            if !mapped.is_attached() {
                gate.note_detached();
            }
            gate.retry_after(unix_now_secs())
        };
        mapped.with_retry_after(retry_after)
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
            (
                VirtualDeviceState::EphemeralStorage,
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
    fn claimed_by_other_storage_has_its_own_text_and_no_countdown() {
        let mapped = VirtualDeviceAccessStatus::from(&engine_status(
            VirtualDeviceState::Unavailable,
            Some(VD_CODE_CLAIMED_BY_OTHER_STORAGE),
        ))
        .with_retry_after(Some(u64::MAX));
        assert!(mapped.is_claimed_by_other_storage());
        assert_eq!(mapped.retry_after_unix_secs, None);
        assert_eq!(
            mapped.status_text(true),
            (
                "Not connected",
                VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL
            )
        );

        // E5013 keeps the generic unavailable line and its renew countdown.
        let not_due = VirtualDeviceAccessStatus::from(&engine_status(
            VirtualDeviceState::Unavailable,
            Some(VD_CODE_RENEWAL_NOT_DUE),
        ))
        .with_retry_after(Some(42));
        assert!(!not_due.is_claimed_by_other_storage());
        assert_eq!(not_due.retry_after_unix_secs, Some(42));
        assert_eq!(
            not_due.status_text(true),
            VirtualDeviceAccess::Unavailable.status_text(true)
        );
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

#[cfg(test)]
mod gate_tests {
    use super::*;

    const T: u64 = 1_790_000_000;

    #[test]
    fn rate_limit_is_never_retried_immediately_and_backs_off_to_a_cap() {
        let mut gate = VdConnectGate::default();
        assert!(gate.allows(T));
        gate.record(
            VirtualDeviceAccess::Unavailable,
            Some(VD_CODE_RATE_LIMITED),
            None,
            T,
        );
        assert!(!gate.allows(T), "a 429 must not be re-requested at once");
        assert!(!gate.allows(T + RATE_LIMIT_BASE_SECS - 1));
        assert_eq!(gate.retry_after(T), Some(T + RATE_LIMIT_BASE_SECS));
        assert!(gate.allows(T + RATE_LIMIT_BASE_SECS));

        let t2 = T + RATE_LIMIT_BASE_SECS;
        gate.record(
            VirtualDeviceAccess::Unavailable,
            Some(VD_CODE_RATE_LIMITED),
            None,
            t2,
        );
        assert_eq!(gate.retry_after(t2), Some(t2 + 2 * RATE_LIMIT_BASE_SECS));
        for _ in 0..10 {
            gate.record(
                VirtualDeviceAccess::Unavailable,
                Some(VD_CODE_RATE_LIMITED),
                None,
                t2,
            );
        }
        assert_eq!(gate.retry_after(t2), Some(t2 + BACKOFF_CAP_SECS));
    }

    #[test]
    fn renewal_not_due_waits_for_renew_after() {
        let mut gate = VdConnectGate::default();
        gate.record(
            VirtualDeviceAccess::Unavailable,
            Some(VD_CODE_RENEWAL_NOT_DUE),
            Some(T + 86_400),
            T,
        );
        assert!(!gate.allows(T + 86_399));
        assert!(gate.allows(T + 86_400));
    }

    #[test]
    fn other_failures_back_off_from_thirty_seconds_and_success_resets() {
        let mut gate = VdConnectGate::default();
        gate.record(VirtualDeviceAccess::Unavailable, None, None, T);
        assert_eq!(gate.retry_after(T), Some(T + FAILURE_BASE_SECS));
        gate.record(VirtualDeviceAccess::Unavailable, None, None, T);
        assert_eq!(gate.retry_after(T), Some(T + 2 * FAILURE_BASE_SECS));

        // Attached: the engine renews on its own; no reconnect from this process.
        gate.record(VirtualDeviceAccess::Connected, None, Some(T + 10), T);
        assert!(!gate.allows(T + 100_000));
        assert_eq!(gate.retry_after(T), None);

        // A new sign-in or sign-out starts clean.
        gate.reset();
        assert!(gate.allows(T));
    }

    #[test]
    fn claimed_by_other_storage_holds_for_the_cap_without_growing() {
        let mut gate = VdConnectGate::default();
        for _ in 0..5 {
            gate.record(
                VirtualDeviceAccess::Unavailable,
                Some(VD_CODE_CLAIMED_BY_OTHER_STORAGE),
                None,
                T,
            );
            assert_eq!(gate.retry_after(T), Some(T + BACKOFF_CAP_SECS));
        }
        assert!(gate.allows(T + BACKOFF_CAP_SECS));
        gate.reset();
        assert!(gate.allows(T));
    }

    #[test]
    fn business_states_do_not_back_off() {
        let mut gate = VdConnectGate::default();
        gate.record(VirtualDeviceAccess::SignInRequired, Some(5011), None, T);
        assert!(gate.allows(T));
        gate.record(VirtualDeviceAccess::NotEnabled, Some(5010), None, T);
        assert!(gate.allows(T));
    }
}
