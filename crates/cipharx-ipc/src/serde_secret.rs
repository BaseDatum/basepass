// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Serde helpers for base64-encoded binary fields inside IPC wire frames.

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use serde::{Deserialize, Deserializer, Serializer, de};

/// Serde adapter for non-secret `Vec<u8>` encoded as unpadded standard base64.
pub(crate) mod bytes_b64 {
    use super::*;

    pub(crate) fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = STANDARD_NO_PAD.encode(value);
        serializer.serialize_str(&encoded)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        STANDARD_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| de::Error::custom("invalid base64 byte field"))
    }
}

/// Serde adapter for fixed 32-byte non-secret arrays (nonces, MACs, fingerprints) as base64.
pub(crate) mod array32_b64 {
    use super::*;

    pub(crate) fn serialize<S>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = STANDARD_NO_PAD.encode(value);
        serializer.serialize_str(&encoded)
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        let decoded = STANDARD_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| de::Error::custom("invalid base64 32-byte field"))?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| de::Error::custom("expected exactly 32 bytes"))?;
        Ok(arr)
    }
}
