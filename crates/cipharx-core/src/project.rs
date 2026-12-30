// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Public, client-safe Private Base project identifiers and environment variable names
//! shared across all CiphArx crates (including `wasm32` and mobile FFI).
//!
//! Never place secret keys here. Only the public publishable key (`pb_pub_*`) and public
//! project identifiers belong in client code.

/// Canonical production Private Base project ID (hex) for CiphArx.
pub const DEFAULT_PRIVATEBASE_APP_ID: &str = "16b298ce987a15b1100107555f7a8ca2";

/// Canonical production Private Base project ID as 16 raw bytes.
pub const DEFAULT_PRIVATEBASE_APP_ID_BYTES: [u8; 16] = [
    0x16, 0xb2, 0x98, 0xce, 0x98, 0x7a, 0x15, 0xb1, 0x10, 0x01, 0x07, 0x55, 0x5f, 0x7a, 0x8c, 0xa2,
];

/// Canonical production Private Base publishable key for CiphArx (public, client-safe).
pub const DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY: &str =
    "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e";

/// Canonical Private Base region for CiphArx production.
pub const DEFAULT_PRIVATEBASE_REGION: &str = "eu-central";

/// Canonical Private Base deployment environment for CiphArx.
pub const DEFAULT_PRIVATEBASE_ENVIRONMENT: &str = "production";

/// Canonical Private Base hosted-auth issuer URL for CiphArx.
pub const DEFAULT_PRIVATEBASE_AUTH_ISSUER: &str =
    "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2";

/// Canonical Private Base hosted-auth JWKS endpoint URL for CiphArx.
pub const DEFAULT_PRIVATEBASE_JWKS_URL: &str = "https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2/.well-known/jwks.json";

/// Canonical default Send and Request link hostname for CiphArx (`https://link.cipharx.com`).
///
/// `cipharx.com` is the separate marketing website; all Send and Request links resolve through
/// `link.cipharx.com` unless explicitly overridden in config or via [`ENV_LINK_HOST`] for tests.
pub const DEFAULT_LINK_HOST: &str = "link.cipharx.com";

/// Canonical default Send and Request link origin for CiphArx.
pub const DEFAULT_LINK_ORIGIN: &str = "https://link.cipharx.com";

/// Canonical default Send and Request link viewer base URL for CiphArx (`https://link.cipharx.com/s/`).
pub const DEFAULT_LINK_BASE_URL: &str = "https://link.cipharx.com/s/";

/// Environment variable overriding [`DEFAULT_LINK_HOST`] (bare hostname, e.g. `staging.example.test`).
pub const ENV_LINK_HOST: &str = "CIPHARX_LINK_HOST";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_APP_ID`].
pub const ENV_PRIVATEBASE_APP_ID: &str = "CIPHARX_PRIVATEBASE_APP_ID";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`].
pub const ENV_PRIVATEBASE_PUBLISHABLE_KEY: &str = "CIPHARX_PRIVATEBASE_PUBLISHABLE_KEY";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_REGION`].
pub const ENV_PRIVATEBASE_REGION: &str = "CIPHARX_PRIVATEBASE_REGION";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_ENVIRONMENT`].
pub const ENV_PRIVATEBASE_ENVIRONMENT: &str = "CIPHARX_PRIVATEBASE_ENVIRONMENT";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_AUTH_ISSUER`].
pub const ENV_PRIVATEBASE_AUTH_ISSUER: &str = "CIPHARX_PRIVATEBASE_AUTH_ISSUER";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_JWKS_URL`].
pub const ENV_PRIVATEBASE_JWKS_URL: &str = "CIPHARX_PRIVATEBASE_JWKS_URL";
