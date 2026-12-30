// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! URI matching, Public Suffix List eTLD+1 extraction, and WebAuthn RP ID validation
//! exported for browser extension autofill and passkey gating.

use basepass_core::uri::MatchMode;
use url::Url;

/// Parse a URI match mode string into [`MatchMode`].
fn parse_match_mode(mode: &str) -> Result<MatchMode, String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "domain" => Ok(MatchMode::Domain),
        "host" => Ok(MatchMode::Host),
        "starts_with" => Ok(MatchMode::StartsWith),
        "exact" => Ok(MatchMode::Exact),
        "regular_expression" | "regex" => Ok(MatchMode::RegularExpression),
        "never" => Ok(MatchMode::Never),
        other => Err(format!("unknown URI match mode: '{other}'")),
    }
}

/// Evaluate whether `stored_uri` matches `target_uri` under `mode`.
///
/// Accepted `mode` values: `"domain"`, `"host"`, `"starts_with"`, `"exact"`,
/// `"regular_expression"` (or `"regex"`), and `"never"`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn match_uri(stored_uri: &str, target_uri: &str, mode: &str) -> Result<bool, String> {
    let parsed_mode = parse_match_mode(mode)?;
    basepass_core::uri::matches(stored_uri, target_uri, parsed_mode).map_err(|err| err.to_string())
}

/// Extract the registrable domain (eTLD+1) for `host` using the bundled Mozilla Public
/// Suffix List (`psl`), normalized to lowercase ASCII punycode.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn registrable_domain(host: &str) -> Option<String> {
    basepass_core::uri::registrable_domain(host)
}

/// Validate a WebAuthn Relying Party ID (`rp_id`) against a caller `origin` URL string.
///
/// Fails closed (`false`) if `origin` cannot be parsed as a valid URL or violates WebAuthn
/// Level 2/3 HTTPS / localhost / Public Suffix List rules.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn is_valid_rp_id(rp_id: &str, origin: &str) -> bool {
    let Ok(parsed_origin) = Url::parse(origin) else {
        return false;
    };
    basepass_core::uri::is_valid_rp_id(rp_id, &parsed_origin)
}
