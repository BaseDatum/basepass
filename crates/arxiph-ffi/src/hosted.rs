// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional Private Base sign-in (email code) and hosted Virtual Device status for the native
//! mobile shells (Android), with the same strings the Rune app shows.
//!
//! Sign-in never gates the vault; it is offered only where the Virtual Device is needed.

// UniFFI 0.31 `#[uniffi::export]` expands to sibling `unsafe extern "C" fn` items; this module
// contains no handwritten `unsafe`.
#![allow(unsafe_code)]

use arxiph_store::{VIRTUAL_DEVICE_PRICING_NOTICE, VirtualDeviceAccess, VirtualDeviceAccessStatus};

use crate::error::{FfiError, map_store_error};
use crate::vault::FfiVaultHandle;

/// Hosted Virtual Device state (mirrors Private Base `VirtualDeviceState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiVirtualDeviceAccess {
    Unknown,
    Connected,
    GracePeriod,
    NotEnabled,
    SignInRequired,
    NeedsPurchase,
    Revoked,
    Unavailable,
}

impl From<VirtualDeviceAccess> for FfiVirtualDeviceAccess {
    fn from(access: VirtualDeviceAccess) -> Self {
        match access {
            VirtualDeviceAccess::Unknown => Self::Unknown,
            VirtualDeviceAccess::Connected => Self::Connected,
            VirtualDeviceAccess::GracePeriod => Self::GracePeriod,
            VirtualDeviceAccess::NotEnabled => Self::NotEnabled,
            VirtualDeviceAccess::SignInRequired => Self::SignInRequired,
            VirtualDeviceAccess::NeedsPurchase => Self::NeedsPurchase,
            VirtualDeviceAccess::Revoked => Self::Revoked,
            VirtualDeviceAccess::Unavailable => Self::Unavailable,
        }
    }
}

/// Virtual Device status with the display strings every platform shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiVirtualDeviceStatus {
    pub access: FfiVirtualDeviceAccess,
    /// `true` while this device holds a Private Base session.
    pub signed_in: bool,
    /// `true` when sign-in is what the Virtual Device waits on (offer the email sign-in).
    pub offer_sign_in: bool,
    /// Row headline (`Connected`, `Not set up`, …).
    pub headline: String,
    /// One plain line explaining the state (never an error).
    pub detail: String,
    /// Private Base detail code (`5010`..`5027`), when reported.
    pub code: Option<u32>,
}

fn map_status(status: &VirtualDeviceAccessStatus, signed_in: bool) -> FfiVirtualDeviceStatus {
    let (headline, detail) = status.access.status_text(signed_in);
    FfiVirtualDeviceStatus {
        access: status.access.into(),
        signed_in,
        offer_sign_in: !signed_in && status.access == VirtualDeviceAccess::SignInRequired,
        headline: headline.to_owned(),
        detail: detail.to_owned(),
        code: status.code,
    }
}

/// The shared "free for now, paid later" notice shown wherever sign-in or the Virtual Device is
/// offered.
#[uniffi::export]
#[must_use]
pub fn virtual_device_pricing_notice() -> String {
    VIRTUAL_DEVICE_PRICING_NOTICE.to_owned()
}

#[uniffi::export(async_runtime = "tokio")]
impl FfiVaultHandle {
    /// Configure optional Private Base sign-in for Arxiph's app on this (unlocked) handle and
    /// connect the hosted Virtual Device; idempotent. Call after every unlock.
    pub async fn connect_virtual_device(&self) -> Result<FfiVirtualDeviceStatus, FfiError> {
        let vault = self.vault_arc()?;
        let project = arxiph_store::PrivateBaseProjectConfig::from_env();
        vault
            .configure_hosted_sign_in(&project.app_id, &project.publishable_key)
            .map_err(map_store_error)?;
        let status = vault
            .connect_virtual_device()
            .await
            .map_err(map_store_error)?;
        Ok(map_status(&status, vault.is_signed_in()))
    }

    /// Last Virtual Device status without network I/O.
    pub fn virtual_device_status(&self) -> Result<FfiVirtualDeviceStatus, FfiError> {
        let vault = self.vault_arc()?;
        Ok(map_status(
            &vault.virtual_device_status(),
            vault.is_signed_in(),
        ))
    }

    /// Email a one-time sign-in code (creating the account if needed); returns the `otp_id` for
    /// [`Self::verify_email_sign_in`]. Requires [`Self::connect_virtual_device`] to have run.
    pub async fn start_email_sign_in(&self, email: String) -> Result<String, FfiError> {
        let vault = self.vault_arc()?;
        vault
            .start_email_sign_in(&email)
            .await
            .map(|started| started.otp_id)
            .map_err(map_store_error)
    }

    /// Finish email sign-in with the code from the email, then reconnect the Virtual Device.
    pub async fn verify_email_sign_in(
        &self,
        otp_id: String,
        code: String,
    ) -> Result<FfiVirtualDeviceStatus, FfiError> {
        let vault = self.vault_arc()?;
        let code = arxiph_crypto::secret::SecretString::from(code);
        vault
            .verify_email_sign_in(&otp_id, &code)
            .await
            .map_err(map_store_error)?;
        let status = vault
            .connect_virtual_device()
            .await
            .map_err(map_store_error)?;
        Ok(map_status(&status, vault.is_signed_in()))
    }

    /// Sign out on this device; the vault and peer-to-peer sync keep working.
    pub async fn sign_out_hosted(&self) -> Result<FfiVirtualDeviceStatus, FfiError> {
        let vault = self.vault_arc()?;
        vault.sign_out_hosted().await.map_err(map_store_error)?;
        let status = vault
            .connect_virtual_device()
            .await
            .map_err(map_store_error)?;
        Ok(map_status(&status, vault.is_signed_in()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_sign_in_only_when_signed_out_and_sign_in_is_required() {
        let required = VirtualDeviceAccessStatus {
            access: VirtualDeviceAccess::SignInRequired,
            endpoint: None,
            code: Some(5011),
            retry_after_unix_secs: None,
        };
        let signed_out = map_status(&required, false);
        assert!(signed_out.offer_sign_in);
        assert_eq!(signed_out.access, FfiVirtualDeviceAccess::SignInRequired);
        assert_eq!(signed_out.code, Some(5011));
        assert_eq!(
            signed_out.detail,
            VirtualDeviceAccess::SignInRequired.status_text(false).1
        );

        let signed_in = map_status(&required, true);
        assert!(!signed_in.offer_sign_in);
        assert_eq!(
            signed_in.detail,
            arxiph_store::VIRTUAL_DEVICE_NEEDS_VERIFIED_EMAIL_DETAIL
        );

        let connected = map_status(
            &VirtualDeviceAccessStatus {
                access: VirtualDeviceAccess::Connected,
                endpoint: None,
                code: None,
                retry_after_unix_secs: None,
            },
            true,
        );
        assert!(!connected.offer_sign_in);
        assert_eq!(connected.headline, "Connected");
    }
}
