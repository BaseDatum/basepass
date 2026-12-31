// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Complete Bitwarden vault importers (Frozen Seam W2-S5, BP-20).
//!
//! Supports every Bitwarden export format strictly in memory (never writing decrypted
//! data to disk):
//! - Unencrypted `.json` (personal and organization exports)
//! - Password-protected encrypted `.json` (PBKDF2-SHA256 `kdfType=0` and Argon2id `kdfType=1`,
//!   HKDF-SHA256 key stretching, and `EncString` type 2 AES-256-CBC + HMAC-SHA256)
//! - Account-restricted encrypted `.json` detection with actionable re-export guidance
//! - Personal and organization `.csv` exports
//! - `.zip` exports with `data.json` (unencrypted or password-protected) and `attachments/`

pub(crate) mod crypto;
mod csv;
mod json;
mod zip;

pub use crate::error::BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE;
pub use crypto::{
    MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_MIB, MAX_ARGON2_PARALLELISM, MAX_PBKDF2_ITERATIONS,
};
pub use csv::parse_bitwarden_csv;
#[cfg(test)]
pub(crate) use csv::parse_bitwarden_csv_with_limits;
pub use json::{parse_bitwarden_encrypted_json, parse_bitwarden_json};
#[cfg(test)]
pub(crate) use json::{
    parse_bitwarden_encrypted_json_with_source_map_and_limits,
    parse_bitwarden_json_with_source_map_and_limits,
};
pub use zip::parse_bitwarden_zip;
#[cfg(test)]
pub(crate) use zip::parse_bitwarden_zip_with_import_limits;
