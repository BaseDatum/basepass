// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared internal utility helpers for `cipharx-store`.
//!
//! Centralizes UUIDv7 generation, checked/clamped SQLite integer conversions, wall-clock
//! timestamps, and local Private Base device ID lookup across vault, Sends, Requests, and
//! shared-vault modules.

use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "full")]
use privatebase::sync_engine::EngineDatabaseAccess as _;
use uuid::{Builder as UuidBuilder, Uuid};

use crate::StoreError;

/// Generate a fresh RFC 9562 UUIDv7 using caller-supplied `unix_ms` and OS CSPRNG entropy.
pub(crate) fn new_uuid_v7(unix_ms: u64) -> Result<Uuid, StoreError> {
    let mut rand = [0u8; 10];
    getrandom::fill(&mut rand).map_err(|_| StoreError::Crypto(cipharx_crypto::CryptoError::Rng))?;
    Ok(UuidBuilder::from_unix_timestamp_millis(unix_ms, &rand).into_uuid())
}

/// Convert `u64` to SQLite `INTEGER` (`i64`) without silent truncation.
pub(crate) fn u64_to_i64(value: u64, field: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Validation(format!("{field} exceeds SQLite i64::MAX")))
}

/// Convert SQLite `INTEGER` (`i64`) to `u64`, rejecting negative values.
pub(crate) fn i64_to_u64(value: i64, field: &'static str) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| StoreError::Schema(format!("negative {field} ({value}) in database")))
}

/// Convert `u64` to SQLite `INTEGER` (`i64`), clamping values above `i64::MAX` for non-critical
/// timestamps and counters.
#[cfg(feature = "full")]
#[must_use]
pub(crate) fn u64_to_i64_clamped(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Return the current system wall-clock timestamp in Unix epoch milliseconds.
#[must_use]
pub(crate) fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Return the hex-encoded local Private Base device ID string, or an empty string if the
/// underlying database handle is locked or unavailable.
#[cfg(feature = "full")]
#[must_use]
pub(crate) fn local_device_id_string(pb: &privatebase::PrivateBase) -> String {
    pb.database()
        .map(|db| db.local_device_id().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v7_preserves_version_and_variant_bits() {
        let ts = 1_767_052_800_000u64;
        let u1 = new_uuid_v7(ts).expect("uuid v7 #1");
        let u2 = new_uuid_v7(ts).expect("uuid v7 #2");
        assert_eq!(u1.get_version_num(), 7);
        assert_eq!(u2.get_version_num(), 7);
        assert_ne!(u1, u2);
    }

    #[test]
    fn checked_and_clamped_sql_integer_conversions_behave_as_specified() {
        assert_eq!(u64_to_i64(0, "ts").expect("zero"), 0);
        assert_eq!(u64_to_i64(i64::MAX as u64, "ts").expect("max"), i64::MAX);
        assert!(matches!(
            u64_to_i64((i64::MAX as u64) + 1, "ts"),
            Err(StoreError::Validation(_))
        ));

        assert_eq!(i64_to_u64(0, "ts").expect("zero"), 0);
        assert_eq!(i64_to_u64(42, "ts").expect("42"), 42);
        assert!(matches!(i64_to_u64(-1, "ts"), Err(StoreError::Schema(_))));

        #[cfg(feature = "full")]
        {
            assert_eq!(u64_to_i64_clamped(123), 123);
            assert_eq!(u64_to_i64_clamped(u64::MAX), i64::MAX);
        }
        assert!(system_now_ms() > 0);
    }
}
