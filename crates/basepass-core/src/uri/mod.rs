// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! URI matching, Public Suffix List eTLD+1 extraction, and WebAuthn RP ID validation.
//!
//! Uses `url` for WHATWG URL/IDNA parsing, `psl` for offline Mozilla Public Suffix List
//! lookups, and `regex` with explicit length, compiled-size, DFA, and nesting limits to
//! prevent ReDoS or memory-exhaustion attacks from untrusted vault URIs.

mod domain;
mod matcher;

pub use domain::{is_public_suffix, is_valid_rp_id, is_valid_rp_id_syntax, registrable_domain};
pub use matcher::{
    MAX_REGEX_COMPILED_BYTES, MAX_REGEX_DFA_BYTES, MAX_REGEX_NEST_LIMIT, MAX_REGEX_PATTERN_BYTES,
    MatchMode, UriError, compile_regex, extract_primary_domain, matches,
};
