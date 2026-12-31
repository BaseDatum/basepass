// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Virtual Device share-link backend seam binding Arxiph Sends to Private Base
//! **SQ-321** (VD-stored share links).
//!
//! Under SQ-321 (`privatebase@e8e67b90`), the Virtual Device is the sole payment authority:
//! - Arxiph Sends never set any client-side offline-share entitlement flag.
//! - Default free Sends pass `LinkReach::Devices`, which serves directly from the user's own
//!   devices without requiring a Virtual Device or mutating `LinkConfig::store`.
//! - [`PrivateBaseVdShareLinkBackend`] uses `LinkStoreConfig::VirtualDevice` only when
//!   `LinkReach::Auto` (opt-in offline storage) is requested, maps VD `payment_required` /
//!   `storage_expired_and_deleted` refusals (`E6012` / `SHARE_OFFLINE_ENTITLEMENT_REQUIRED`) to
//!   [`StoreError::SendPlanRequired`], and maps all other VD store failures (`E7817` /
//!   `LINK_STORE_FAILED`) to [`StoreError::Link`].
//! - All Send link creation, resolution, and revocation pass through [`VdShareLinkBackend`].

use std::fmt;
use std::sync::Arc;

use crate::StoreError;

/// Private Base error code returned by the Virtual Device when an unpaid account requests a
/// VD-stored share link (Private Base SQ-321 / `SHARE_OFFLINE_ENTITLEMENT_REQUIRED`, `E6012`).
pub const VD_PLAN_REQUIRED_ERROR_CODE: u32 =
    privatebase::error_codes::SHARE_OFFLINE_ENTITLEMENT_REQUIRED;

/// Narrow seam isolating VD-stored share-link creation, resolution, and revocation.
///
/// Implementations never set any client-side offline-share entitlement flag and map the VD
/// server's paid-plan refusal (`E6012`) to [`StoreError::SendPlanRequired`].
#[async_trait::async_trait]
pub trait VdShareLinkBackend: Send + Sync {
    /// Create a share link stored on the Virtual Device (or fallback reach when requested).
    async fn create_vd_stored_link(
        &self,
        target: privatebase::LinkTarget,
        options: privatebase::LinkOptions,
    ) -> Result<privatebase::ShareLink, StoreError>;

    /// Resolve and verify a VD-stored share link URL.
    async fn resolve_vd_stored_link(
        &self,
        url: &str,
        options: privatebase::OpenLinkOptions,
    ) -> Result<privatebase::OpenedLink, StoreError>;

    /// Revoke a VD-stored share link by public id (`lk_...`) or URL and delete its remote objects.
    async fn revoke_vd_stored_link(
        &self,
        id_or_url: &str,
        options: privatebase::RevokeLinkOptions,
    ) -> Result<privatebase::RevokeLinkReport, StoreError>;
}

/// Map a [`privatebase::Error`] returned by VD-stored link operations into [`StoreError`],
/// guaranteeing `E6012` (`SHARE_OFFLINE_ENTITLEMENT_REQUIRED`) maps to
/// [`StoreError::SendPlanRequired`] and `E7817` (`LINK_STORE_FAILED`) maps to
/// [`StoreError::Link`].
#[must_use]
pub fn map_vd_link_error(err: privatebase::Error) -> StoreError {
    let code = privatebase::error_code(&err);
    if code == VD_PLAN_REQUIRED_ERROR_CODE {
        return StoreError::SendPlanRequired {
            code,
            message: err.to_string(),
        };
    }
    StoreError::from_privatebase(err)
}

/// Concrete [`VdShareLinkBackend`] adapter over `&PrivateBase` bound to Private Base SQ-321.
///
/// Uses [`privatebase::LinkStoreConfig::VirtualDevice`] when `options.reach` is
/// [`privatebase::LinkReach::Auto`] and no explicit non-default store backend is configured,
/// letting the Virtual Device act as the sole payment authority (`E6012` ->
/// [`StoreError::SendPlanRequired`], `E7817` -> [`StoreError::Link`]).
pub struct PrivateBaseVdShareLinkBackend<'a> {
    pb: &'a privatebase::PrivateBase,
}

impl<'a> PrivateBaseVdShareLinkBackend<'a> {
    /// Construct a concrete [`VdShareLinkBackend`] over an unlocked [`privatebase::PrivateBase`].
    #[must_use]
    pub const fn new(pb: &'a privatebase::PrivateBase) -> Self {
        Self { pb }
    }

    /// Borrow the underlying [`privatebase::PrivateBase`] handle.
    #[must_use]
    pub const fn privatebase(&self) -> &'a privatebase::PrivateBase {
        self.pb
    }
}

impl fmt::Debug for PrivateBaseVdShareLinkBackend<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateBaseVdShareLinkBackend")
            .field("database_name", &self.pb.database_name())
            .finish()
    }
}

#[async_trait::async_trait]
impl VdShareLinkBackend for PrivateBaseVdShareLinkBackend<'_> {
    async fn create_vd_stored_link(
        &self,
        target: privatebase::LinkTarget,
        options: privatebase::LinkOptions,
    ) -> Result<privatebase::ShareLink, StoreError> {
        if options.reach == privatebase::LinkReach::Auto {
            let mut cfg = self.pb.link_config().map_err(map_vd_link_error)?;
            if matches!(cfg.store, privatebase::LinkStoreConfig::Auto) {
                cfg.store = privatebase::LinkStoreConfig::VirtualDevice;
                self.pb.set_link_config(cfg).map_err(map_vd_link_error)?;
            }
        }
        self.pb
            .share_link_with(target, options)
            .await
            .map_err(map_vd_link_error)
    }

    async fn resolve_vd_stored_link(
        &self,
        url: &str,
        options: privatebase::OpenLinkOptions,
    ) -> Result<privatebase::OpenedLink, StoreError> {
        self.pb
            .open_link_with(url, options)
            .await
            .map_err(map_vd_link_error)
    }

    async fn revoke_vd_stored_link(
        &self,
        id_or_url: &str,
        options: privatebase::RevokeLinkOptions,
    ) -> Result<privatebase::RevokeLinkReport, StoreError> {
        self.pb
            .revoke_link_with(id_or_url, options)
            .await
            .map_err(map_vd_link_error)
    }
}

/// Owned `Arc<PrivateBase>` adapter used internally by [`super::SendService::new`] so that
/// `SendService<'a>` can store `Arc<dyn VdShareLinkBackend + 'static>` while borrowing
/// `&'a ArxiphVault` for any lifetime `'a`.
pub(crate) struct OwnedPrivateBaseVdShareLinkBackend {
    pb: Arc<privatebase::PrivateBase>,
}

impl OwnedPrivateBaseVdShareLinkBackend {
    pub(crate) fn new(pb: Arc<privatebase::PrivateBase>) -> Self {
        Self { pb }
    }
}

impl fmt::Debug for OwnedPrivateBaseVdShareLinkBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedPrivateBaseVdShareLinkBackend")
            .field("database_name", &self.pb.database_name())
            .finish()
    }
}

#[async_trait::async_trait]
impl VdShareLinkBackend for OwnedPrivateBaseVdShareLinkBackend {
    async fn create_vd_stored_link(
        &self,
        target: privatebase::LinkTarget,
        options: privatebase::LinkOptions,
    ) -> Result<privatebase::ShareLink, StoreError> {
        PrivateBaseVdShareLinkBackend::new(self.pb.as_ref())
            .create_vd_stored_link(target, options)
            .await
    }

    async fn resolve_vd_stored_link(
        &self,
        url: &str,
        options: privatebase::OpenLinkOptions,
    ) -> Result<privatebase::OpenedLink, StoreError> {
        PrivateBaseVdShareLinkBackend::new(self.pb.as_ref())
            .resolve_vd_stored_link(url, options)
            .await
    }

    async fn revoke_vd_stored_link(
        &self,
        id_or_url: &str,
        options: privatebase::RevokeLinkOptions,
    ) -> Result<privatebase::RevokeLinkReport, StoreError> {
        PrivateBaseVdShareLinkBackend::new(self.pb.as_ref())
            .revoke_vd_stored_link(id_or_url, options)
            .await
    }
}
