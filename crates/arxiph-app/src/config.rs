// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Client-side Private Base project configuration for Arxiph.
//!
//! Re-exports the single canonical public configuration defined in `arxiph-store`
//! (`PrivateBaseProjectConfig` and `DEFAULT_PRIVATEBASE_*` / `ENV_PRIVATEBASE_*` constants).
//! Never embeds any secret key and never calls Private Base control-plane APIs.

pub use arxiph_store::{
    DEFAULT_LINK_BASE_URL, DEFAULT_LINK_HOST, DEFAULT_LINK_ORIGIN, DEFAULT_PRIVATEBASE_APP_ID,
    DEFAULT_PRIVATEBASE_APP_ID_BYTES, DEFAULT_PRIVATEBASE_ENVIRONMENT,
    DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION, ENV_LINK_HOST,
    ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_ENVIRONMENT, ENV_PRIVATEBASE_PUBLISHABLE_KEY,
    ENV_PRIVATEBASE_REGION, ENV_PRIVATEBASE_RELAY_URL, ENV_PRIVATEBASE_VD_ADDR,
    PrivateBaseProjectConfig,
};

/// Alias for [`PrivateBaseProjectConfig`] preserved for `arxiph-app` callers.
pub type PrivateBaseClientConfig = PrivateBaseProjectConfig;
