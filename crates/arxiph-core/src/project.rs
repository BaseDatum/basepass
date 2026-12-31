// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Public, client-safe Private Base project identifiers and environment variable names
//! shared across all Arxiph crates (including `wasm32` and mobile FFI).
//!
//! Never place secret keys here. Only the public publishable key (`pb_pub_*`) and public
//! project identifiers belong in client code.

/// Canonical production Private Base project ID (hex) for Arxiph.
pub const DEFAULT_PRIVATEBASE_APP_ID: &str = "16b298ce987a15b1100107555f7a8ca2";

/// Canonical production Private Base project ID as 16 raw bytes.
pub const DEFAULT_PRIVATEBASE_APP_ID_BYTES: [u8; 16] = [
    0x16, 0xb2, 0x98, 0xce, 0x98, 0x7a, 0x15, 0xb1, 0x10, 0x01, 0x07, 0x55, 0x5f, 0x7a, 0x8c, 0xa2,
];

/// Canonical production Private Base publishable key for Arxiph (public, client-safe).
pub const DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY: &str =
    "pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e";

/// Canonical Private Base region for Arxiph production.
pub const DEFAULT_PRIVATEBASE_REGION: &str = "eu-central";

/// Canonical Private Base production relay (wire v6, TLS on port 7443).
///
/// Production relays reject legacy hellos and plaintext `tcp://` links; without an explicit
/// relay the client has no relay path at all (LAN only).
pub const DEFAULT_PRIVATEBASE_RELAY_URL: &str = "tls://relay-0.fra1.relay.privatebase.io:7443";

/// Canonical Private Base deployment environment for Arxiph.
pub const DEFAULT_PRIVATEBASE_ENVIRONMENT: &str = "production";

/// Canonical default Send and Request link hostname for Arxiph (`https://link.arxiph.com`).
///
/// `arxiph.com` is the separate marketing website; all Send and Request links resolve through
/// `link.arxiph.com` unless explicitly overridden in config or via [`ENV_LINK_HOST`] for tests.
pub const DEFAULT_LINK_HOST: &str = "link.arxiph.com";

/// Canonical default Send and Request link origin for Arxiph.
pub const DEFAULT_LINK_ORIGIN: &str = "https://link.arxiph.com";

/// Canonical default Send and Request link viewer base URL for Arxiph (`https://link.arxiph.com/s/`).
pub const DEFAULT_LINK_BASE_URL: &str = "https://link.arxiph.com/s/";

/// Environment variable overriding [`DEFAULT_LINK_HOST`] (bare hostname, e.g. `staging.example.test`).
pub const ENV_LINK_HOST: &str = "ARXIPH_LINK_HOST";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_APP_ID`].
pub const ENV_PRIVATEBASE_APP_ID: &str = "ARXIPH_PRIVATEBASE_APP_ID";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`].
pub const ENV_PRIVATEBASE_PUBLISHABLE_KEY: &str = "ARXIPH_PRIVATEBASE_PUBLISHABLE_KEY";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_REGION`].
pub const ENV_PRIVATEBASE_REGION: &str = "ARXIPH_PRIVATEBASE_REGION";

/// Environment variable overriding [`DEFAULT_PRIVATEBASE_ENVIRONMENT`].
pub const ENV_PRIVATEBASE_ENVIRONMENT: &str = "ARXIPH_PRIVATEBASE_ENVIRONMENT";

/// Environment variable overriding the Private Base relay endpoint URL.
pub const ENV_PRIVATEBASE_RELAY_URL: &str = "ARXIPH_PRIVATEBASE_RELAY_URL";

/// Environment variable overriding the Private Base Virtual Device endpoint address.
pub const ENV_PRIVATEBASE_VD_ADDR: &str = "ARXIPH_PRIVATEBASE_VD_ADDR";
