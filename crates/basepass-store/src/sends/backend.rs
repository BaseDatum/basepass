// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Narrow Virtual Device share-link backend seam isolating BasePass Sends from Private Base
//! **SQ-321** (conformance case 220).
//!
//! ## Pending SQ-321 Binding
//! Private Base is finalizing VD-stored share-link reachability in **SQ-321** (where the Virtual
//! Device server determines paid status directly with **no** manual `"entitled"` setter in the
//! SDK/FFI, and unpaid accounts receive a typed server error, expected **`E6012`**).
//!
//! - BasePass Sends MUST **never** set `offline_shares_entitled`.
//! - All VD-stored link creation, resolution, and revocation pass through [`VdShareLinkBackend`].
//! - [`PrivateBaseVdShareLinkBackend`] maps `E6012` (`SHARE_OFFLINE_ENTITLEMENT_REQUIRED`) to
//!   [`StoreError::SendPlanRequired`] and is marked pending final binding to the `privatebase`
//!   `main` revision containing SQ-321.

use std::fmt;
use std::sync::Arc;

use crate::StoreError;

/// Expected Private Base error code returned by the Virtual Device server when an unpaid account
/// requests a VD-stored share link (Private Base SQ-321 / conformance case 220).
pub const VD_PLAN_REQUIRED_ERROR_CODE: u32 =
    privatebase::error_codes::SHARE_OFFLINE_ENTITLEMENT_REQUIRED;

/// Narrow seam isolating VD-stored share-link creation, resolution, and revocation from
/// the pending SQ-321 Private Base facade binding.
///
/// Implementations MUST never set `offline_shares_entitled` and MUST map the VD server's
/// paid-plan refusal (expected `E6012`) to [`StoreError::SendPlanRequired`].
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
/// guaranteeing `E6012` maps to [`StoreError::SendPlanRequired`].
pub(crate) fn map_vd_link_error(err: privatebase::Error) -> StoreError {
    let code = privatebase::error_code(&err);
    if code == VD_PLAN_REQUIRED_ERROR_CODE {
        return StoreError::SendPlanRequired {
            code,
            message: err.to_string(),
        };
    }
    StoreError::from_privatebase(err)
}

/// Concrete adapter over `&PrivateBase` (`store = LinkStoreConfig::VirtualDevice`, no entitlement
/// flag).
///
/// **Pending SQ-321 binding:** The underlying [`privatebase::PrivateBase::share_link_with`],
/// [`privatebase::PrivateBase::open_link_with`], and [`privatebase::PrivateBase::revoke_link_with`]
/// calls will bind to the final server-enforced VD entitlement path once Private Base SQ-321 lands
/// on `privatebase` `main`. This adapter intentionally never sets `offline_shares_entitled`.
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
        // PENDING(SQ-321): Final VD-stored link reachability binding once SQ-321 lands on
        // `privatebase` `main`. Never sets `offline_shares_entitled`; server refusal E6012 maps
        // directly to `StoreError::SendPlanRequired`.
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
        // PENDING(SQ-321): Final VD-stored link resolution binding once SQ-321 lands on
        // `privatebase` `main`.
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
        // PENDING(SQ-321): Final VD-stored link revocation binding once SQ-321 lands on
        // `privatebase` `main`.
        self.pb
            .revoke_link_with(id_or_url, options)
            .await
            .map_err(map_vd_link_error)
    }
}

/// Owned `Arc<PrivateBase>` adapter used internally by [`super::SendService::new`] so that
/// `SendService<'a>` can store `Arc<dyn VdShareLinkBackend + 'static>` while borrowing
/// `&'a BasePassVault` for any lifetime `'a`.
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
