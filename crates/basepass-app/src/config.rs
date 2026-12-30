// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client-side Private Base project configuration for BasePass.
//!
//! Re-exports the single canonical public configuration defined in `basepass-store`
//! (`PrivateBaseProjectConfig` and `DEFAULT_PRIVATEBASE_*` / `ENV_PRIVATEBASE_*` constants).
//! Never embeds any secret key and never calls Private Base control-plane APIs.

pub use basepass_store::{
    DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_AUTH_ISSUER,
    DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_PRIVATEBASE_JWKS_URL,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_PRIVATEBASE_APP_ID,
    ENV_PRIVATEBASE_AUTH_ISSUER, ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_JWKS_URL,
    ENV_PRIVATEBASE_PUBLISHABLE_KEY, ENV_PRIVATEBASE_REGION, PrivateBaseProjectConfig,
};

/// Alias for [`PrivateBaseProjectConfig`] preserved for `basepass-app` callers.
pub type PrivateBaseClientConfig = PrivateBaseProjectConfig;
