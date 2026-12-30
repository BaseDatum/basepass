// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client-side Private Base project configuration for CiphArx.
//!
//! Re-exports the single canonical public configuration defined in `cipharx-store`
//! (`PrivateBaseProjectConfig` and `DEFAULT_PRIVATEBASE_*` / `ENV_PRIVATEBASE_*` constants).
//! Never embeds any secret key and never calls Private Base control-plane APIs.

pub use cipharx_store::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_AUTH_ISSUER,
    DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_PRIVATEBASE_JWKS_URL,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_LINK_HOST,
    ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_AUTH_ISSUER, ENV_PRIVATEBASE_ENVIRONMENT,
    ENV_PRIVATEBASE_JWKS_URL, ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION,
    PrivateBaseProjectConfig,
};

/// Alias for [`PrivateBaseProjectConfig`] preserved for `cipharx-app` callers.
pub type PrivateBaseClientConfig = PrivateBaseProjectConfig;
