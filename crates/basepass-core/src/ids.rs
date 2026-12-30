// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Strongly-typed UUIDv7 identifiers for BasePass vaults, items, folders, and attachments.
//!
//! All constructors accept timestamps and randomness explicitly so `basepass-core` never
//! reads the system clock or performs OS I/O.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::{Builder, Uuid, Version};

macro_rules! define_uuid_v7_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(
            Debug,
            Clone,
            Copy,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            /// Construct a deterministic RFC 9562 UUIDv7 from a Unix millisecond timestamp
            /// and 10 caller-supplied random bytes.
            ///
            /// Only the lower 48 bits of `unix_ms` are encoded per RFC 9562 §5.7.
            #[must_use]
            pub const fn new_v7(unix_ms: u64, rand: [u8; 10]) -> Self {
                Self(Builder::from_unix_timestamp_millis(unix_ms, &rand).into_uuid())
            }

            /// Wrap an existing [`Uuid`].
            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Return the underlying [`Uuid`].
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// Extract the 48-bit Unix millisecond timestamp if this identifier is UUIDv7.
            #[must_use]
            pub fn timestamp_ms(&self) -> Option<u64> {
                if self.0.get_version() != Some(Version::SortRand) {
                    return None;
                }
                let b = self.0.as_bytes();
                Some(u64::from_be_bytes([0, 0, b[0], b[1], b[2], b[3], b[4], b[5]]))
            }

            /// Parse a hyphenated (or other standard) UUID string.
            pub fn parse_str(input: &str) -> Result<Self, uuid::Error> {
                Uuid::parse_str(input).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.hyphenated().fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse_str(s)
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl AsRef<Uuid> for $name {
            fn as_ref(&self) -> &Uuid {
                &self.0
            }
        }
    };
}

define_uuid_v7_id!(
    /// Stable identifier for a BasePass vault (UUIDv7).
    VaultId
);

define_uuid_v7_id!(
    /// Stable identifier for an encrypted vault item (UUIDv7).
    ItemId
);

define_uuid_v7_id!(
    /// Stable identifier for a vault folder (UUIDv7).
    FolderId
);

define_uuid_v7_id!(
    /// Stable identifier for an item file attachment (UUIDv7).
    AttachmentId
);

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use uuid::{Variant, Version};

    use super::{AttachmentId, FolderId, ItemId, VaultId};

    const MAX_UUID_V7_MS: u64 = (1u64 << 48) - 1;

    #[test]
    fn new_v7_sets_version_variant_and_timestamp() {
        let ts_ms = 1_767_052_800_123u64; // 2025-12-30T00:00:00.123Z
        let rand = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa];

        let vault_id = VaultId::new_v7(ts_ms, rand);
        let item_id = ItemId::new_v7(ts_ms, rand);
        let folder_id = FolderId::new_v7(ts_ms, rand);
        let attachment_id = AttachmentId::new_v7(ts_ms, rand);

        for uuid in [
            vault_id.as_uuid(),
            item_id.as_uuid(),
            folder_id.as_uuid(),
            attachment_id.as_uuid(),
        ] {
            assert_eq!(uuid.get_version(), Some(Version::SortRand));
            assert_eq!(uuid.get_variant(), Variant::RFC4122);
        }

        assert_eq!(vault_id.timestamp_ms(), Some(ts_ms));
        assert_eq!(item_id.timestamp_ms(), Some(ts_ms));
        assert_eq!(folder_id.timestamp_ms(), Some(ts_ms));
        assert_eq!(attachment_id.timestamp_ms(), Some(ts_ms));
    }

    #[test]
    fn ids_sort_chronologically_by_timestamp() {
        let rand = [0u8; 10];
        let earlier = ItemId::new_v7(1_700_000_000_000, rand);
        let later = ItemId::new_v7(1_700_000_000_001, rand);

        assert!(earlier < later);
        assert!(earlier.to_string() < later.to_string());
    }

    #[test]
    fn serde_roundtrips_as_hyphenated_strings() {
        let id = ItemId::new_v7(1_645_557_742_000, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let json = serde_json::to_string(&id).unwrap();

        // Quoted 36-char lowercase hyphenated UUID string
        assert_eq!(json.len(), 38);
        assert!(json.starts_with("\"017f22e2-79b0-7"));
        assert!(json.ends_with('"'));

        let decoded: ItemId = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, id);

        let parsed: ItemId = id.to_string().parse().unwrap();
        assert_eq!(parsed, id);
    }

    #[test]
    fn invalid_uuid_string_fails_to_parse() {
        assert!(VaultId::parse_str("not-a-uuid").is_err());
        assert!(serde_json::from_str::<FolderId>("\"not-a-uuid\"").is_err());
    }

    #[test]
    fn non_v7_uuid_returns_none_for_timestamp_ms() {
        let nil = AttachmentId::from_uuid(uuid::Uuid::nil());
        assert_eq!(nil.timestamp_ms(), None);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_v7_timestamp_and_json_roundtrip(
            raw_ms in any::<u64>(),
            rand in any::<[u8; 10]>(),
        ) {
            let unix_ms = raw_ms & MAX_UUID_V7_MS;
            let id = ItemId::new_v7(unix_ms, rand);
            prop_assert_eq!(id.as_uuid().get_version(), Some(Version::SortRand));
            prop_assert_eq!(id.as_uuid().get_variant(), Variant::RFC4122);
            prop_assert_eq!(id.timestamp_ms(), Some(unix_ms));

            let json = serde_json::to_string(&id).unwrap();
            let roundtripped: ItemId = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(roundtripped, id);
        }
    }
}
