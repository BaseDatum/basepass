// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Redacted, zeroize-on-drop secret container types (Frozen Seam S1).
//!
//! Re-exports [`secrecy`] primitives alongside Arxiph's canonical [`SecretBytes`]
//! alias and move-only [`secret_bytes`] constructor. All secret types redact their
//! [`fmt::Debug`] output and zeroize backing memory on drop.

use core::fmt;

use zeroize::Zeroize as _;

pub use secrecy::{
    CloneableSecret, ExposeSecret, ExposeSecretMut, SecretBox, SecretSlice, SecretString,
    SerializableSecret,
};

/// Canonical placeholder emitted when formatting redacted secrets.
pub const REDACTED: &str = "[REDACTED]";

/// Heap-allocated, zeroize-on-drop secret byte slice (`SecretBox<[u8]>`).
pub type SecretBytes = SecretBox<[u8]>;

/// Move `v` directly into a [`SecretBytes`] container without leaving a plaintext copy behind.
///
/// If `v.len() == v.capacity()`, conversion into the boxed slice reuses the existing heap
/// allocation in place. When `v` has spare capacity, copies into an exact-sized boxed slice and
/// zeroizes the oversized source allocation before dropping it so `Vec::into_boxed_slice` cannot
/// free an unzeroized plaintext copy.
#[must_use]
pub fn secret_bytes(mut v: Vec<u8>) -> SecretBytes {
    if v.len() == v.capacity() {
        SecretBytes::from(v)
    } else {
        let mut exact = vec![0u8; v.len()].into_boxed_slice();
        exact.copy_from_slice(&v);
        v.zeroize();
        SecretBox::new(exact)
    }
}

/// Move `s` directly into a [`SecretString`] container without leaving a plaintext copy behind.
///
/// When `s` has spare capacity, copies into an exact-sized `Box<str>` and zeroizes the oversized
/// source `String` before dropping it so `String::into_boxed_str` cannot free an unzeroized copy.
#[must_use]
pub fn secret_string(mut s: String) -> SecretString {
    if s.len() == s.capacity() {
        SecretString::from(s)
    } else {
        let exact: Box<str> = Box::from(s.as_str());
        s.zeroize();
        SecretBox::new(exact)
    }
}

/// Redacted debug helper for optional secret values, emitting `Some("[REDACTED]")` or `None`.
#[must_use]
pub fn redacted_opt<T>(opt: &Option<T>) -> Option<&'static str> {
    opt.as_ref().map(|_| REDACTED)
}

/// Shared `serde` helpers for [`SecretString`] and [`SecretBytes`] values serialized inside
/// payloads that are immediately sealed or encrypted.
pub mod serde_helpers {
    use core::fmt;

    use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
    use serde::ser::Serializer;
    use zeroize::Zeroize;

    use super::{
        ExposeSecret, SecretBytes, SecretString, secret_bytes as into_secret_bytes,
        secret_string as into_secret_string,
    };

    /// `serde` adapter for [`SecretString`].
    pub mod secret_string {
        use super::*;

        /// Serialize a [`SecretString`] as a UTF-8 string.
        pub fn serialize<S>(value: &SecretString, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_str(value.expose_secret())
        }

        /// Deserialize a UTF-8 string directly into a [`SecretString`].
        pub fn deserialize<'de, D>(deserializer: D) -> Result<SecretString, D::Error>
        where
            D: Deserializer<'de>,
        {
            String::deserialize(deserializer).map(into_secret_string)
        }
    }

    /// `serde` adapter for `Option<SecretString>`.
    pub mod opt_secret_string {
        use super::*;

        /// Serialize an `Option<SecretString>`.
        pub fn serialize<S>(value: &Option<SecretString>, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            match value {
                Some(secret) => serializer.serialize_some(secret.expose_secret()),
                None => serializer.serialize_none(),
            }
        }

        /// Deserialize an `Option<SecretString>`.
        pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SecretString>, D::Error>
        where
            D: Deserializer<'de>,
        {
            Option::<String>::deserialize(deserializer).map(|opt| opt.map(into_secret_string))
        }
    }

    struct SecretBytesVisitor;

    impl<'de> Visitor<'de> for SecretBytesVisitor {
        type Value = SecretBytes;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a byte array or sequence of bytes")
        }

        fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(into_secret_bytes(v.to_vec()))
        }

        fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(into_secret_bytes(v))
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut buf = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
            loop {
                match seq.next_element::<u8>() {
                    Ok(Some(byte)) => buf.push(byte),
                    Ok(None) => return Ok(into_secret_bytes(buf)),
                    Err(err) => {
                        buf.zeroize();
                        return Err(err);
                    }
                }
            }
        }
    }

    /// `serde` adapter for [`SecretBytes`] as raw bytes or byte sequence.
    pub mod secret_bytes {
        use super::*;

        /// Serialize [`SecretBytes`] as raw bytes.
        pub fn serialize<S>(bytes: &SecretBytes, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_bytes(bytes.expose_secret())
        }

        /// Deserialize raw bytes or a byte sequence directly into [`SecretBytes`].
        pub fn deserialize<'de, D>(deserializer: D) -> Result<SecretBytes, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_byte_buf(SecretBytesVisitor)
        }
    }

    /// `serde` adapter for `Option<SecretBytes>` as optional raw bytes or byte sequence.
    pub mod opt_secret_bytes {
        use super::*;

        struct SecretBytesDe(SecretBytes);

        impl<'de> Deserialize<'de> for SecretBytesDe {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                deserializer
                    .deserialize_byte_buf(SecretBytesVisitor)
                    .map(Self)
            }
        }

        struct SecretBytesSer<'a>(&'a [u8]);

        impl serde::Serialize for SecretBytesSer<'_> {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_bytes(self.0)
            }
        }

        /// Serialize `Option<SecretBytes>` as optional raw bytes.
        pub fn serialize<S>(bytes: &Option<SecretBytes>, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            match bytes {
                Some(b) => serializer.serialize_some(&SecretBytesSer(b.expose_secret())),
                None => serializer.serialize_none(),
            }
        }

        /// Deserialize `Option<SecretBytes>` from optional raw bytes or a byte sequence.
        pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SecretBytes>, D::Error>
        where
            D: Deserializer<'de>,
        {
            Option::<SecretBytesDe>::deserialize(deserializer).map(|opt| opt.map(|v| v.0))
        }
    }
}

/// Display adapter that always renders [`REDACTED`] for any secret value in `{}` formatting.
///
/// `secrecy::SecretBox` and `secrecy::SecretString` intentionally omit [`fmt::Display`] so
/// secrets cannot be interpolated into format strings by accident. When an explicit redacted
/// display representation is needed (for example in diagnostics or UI audit views), wrap a
/// reference in [`Redacted`].
pub struct Redacted<'a, T: ?Sized>(#[allow(dead_code)] &'a T);

impl<T: ?Sized> Clone for Redacted<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: ?Sized> Copy for Redacted<'_, T> {}

impl<'a, T: ?Sized> Redacted<'a, T> {
    /// Wrap a reference to a secret value so both [`fmt::Debug`] and [`fmt::Display`] emit
    /// [`REDACTED`].
    #[must_use]
    pub const fn new(secret: &'a T) -> Self {
        Self(secret)
    }
}

impl<T: ?Sized> fmt::Debug for Redacted<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T: ?Sized> fmt::Display for Redacted<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    fn assert_no_secret_leak(formatted: &str, raw: &[u8]) {
        assert!(
            formatted.contains(REDACTED),
            "formatted output must contain redaction marker: {formatted}"
        );
        if let Ok(text) = core::str::from_utf8(raw)
            && !text.is_empty()
        {
            assert!(
                !formatted.contains(text),
                "formatted output leaked UTF-8 secret: {formatted}"
            );
        }
        let hex_lower: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let hex_upper: String = raw.iter().map(|b| format!("{b:02X}")).collect();
        if !hex_lower.is_empty() {
            assert!(
                !formatted.contains(&hex_lower),
                "formatted output leaked lowercase hex secret: {formatted}"
            );
            assert!(
                !formatted.contains(&hex_upper),
                "formatted output leaked uppercase hex secret: {formatted}"
            );
        }
    }

    #[test]
    fn secret_bytes_roundtrip_and_redaction() {
        let raw = b"super-secret-vault-payload-9f2a".to_vec();
        let sentinel = raw.clone();
        let secret = secret_bytes(raw);

        assert_eq!(secret.expose_secret(), sentinel.as_slice());

        let debug = format!("{secret:?}");
        assert_no_secret_leak(&debug, &sentinel);

        let display = format!("{}", Redacted::new(&secret));
        assert_eq!(display, REDACTED);
        assert_no_secret_leak(&display, &sentinel);

        let mut cloned = secret.clone();
        assert_eq!(cloned.expose_secret(), sentinel.as_slice());
        cloned.zeroize();
        assert!(cloned.expose_secret().iter().all(|&b| b == 0));
    }

    #[test]
    fn secret_string_roundtrip_and_redaction() {
        let raw = "correct-horse-battery-staple-42!".to_owned();
        let sentinel = raw.clone();
        let secret = secret_string(raw);

        assert_eq!(secret.expose_secret(), sentinel.as_str());

        let debug = format!("{secret:?}");
        assert_no_secret_leak(&debug, sentinel.as_bytes());

        let display = format!("{}", Redacted::new(&secret));
        assert_eq!(display, REDACTED);
        assert_no_secret_leak(&display, sentinel.as_bytes());
    }

    #[test]
    fn secret_box_array_redaction_and_zeroize() {
        let raw = [0xdeu8, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe];
        let mut boxed = SecretBox::new(Box::new(raw));

        let debug = format!("{boxed:?}");
        assert_no_secret_leak(&debug, &raw);

        let display = format!("{}", Redacted::new(&boxed));
        assert_eq!(display, REDACTED);

        boxed.expose_secret_mut()[0] ^= 0x01;
        assert_eq!(boxed.expose_secret()[0], 0xdf);

        boxed.zeroize();
        assert_eq!(boxed.expose_secret(), &[0u8; 8]);
    }

    #[test]
    fn serde_helpers_json_roundtrip_and_redacted_opt() {
        use serde::{Deserialize, Serialize};

        #[derive(Serialize, Deserialize)]
        struct Envelope {
            #[serde(with = "serde_helpers::secret_string")]
            req_str: SecretString,
            #[serde(default, with = "serde_helpers::opt_secret_string")]
            opt_str: Option<SecretString>,
            #[serde(with = "serde_helpers::secret_bytes")]
            req_bytes: SecretBytes,
            #[serde(default, with = "serde_helpers::opt_secret_bytes")]
            opt_bytes: Option<SecretBytes>,
        }

        assert_eq!(redacted_opt(&Option::<SecretString>::None), None);
        assert_eq!(
            redacted_opt(&Some(secret_string("top-secret".into()))),
            Some(REDACTED)
        );

        let env = Envelope {
            req_str: secret_string("pass".into()),
            opt_str: Some(secret_string("note".into())),
            req_bytes: secret_bytes(vec![1, 2, 3, 255]),
            opt_bytes: Some(secret_bytes(vec![9, 8, 7])),
        };
        let json = serde_json::to_string(&env).unwrap();
        let decoded: Envelope = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.req_str.expose_secret(), "pass");
        assert_eq!(
            decoded.opt_str.as_ref().map(ExposeSecret::expose_secret),
            Some("note")
        );
        assert_eq!(decoded.req_bytes.expose_secret(), &[1, 2, 3, 255]);
        assert_eq!(
            decoded.opt_bytes.as_ref().map(ExposeSecret::expose_secret),
            Some(&[9, 8, 7][..])
        );

        let minimal: Envelope =
            serde_json::from_str(r#"{"req_str":"x","req_bytes":[42]}"#).unwrap();
        assert_eq!(minimal.req_str.expose_secret(), "x");
        assert!(minimal.opt_str.is_none());
        assert_eq!(minimal.req_bytes.expose_secret(), &[42]);
        assert!(minimal.opt_bytes.is_none());
    }

    #[test]
    fn secret_constructors_handle_spare_capacity_cleanly() {
        let mut oversized_vec = Vec::with_capacity(512);
        oversized_vec.extend_from_slice(b"spare-cap-secret-bytes");
        assert!(oversized_vec.capacity() > oversized_vec.len());
        let sb = secret_bytes(oversized_vec);
        assert_eq!(sb.expose_secret(), b"spare-cap-secret-bytes");

        let mut oversized_str = String::with_capacity(512);
        oversized_str.push_str("spare-cap-secret-string");
        assert!(oversized_str.capacity() > oversized_str.len());
        let ss = secret_string(oversized_str);
        assert_eq!(ss.expose_secret(), "spare-cap-secret-string");

        let empty_oversized = Vec::with_capacity(128);
        assert!(secret_bytes(empty_oversized).expose_secret().is_empty());
        let empty_str_oversized = String::with_capacity(128);
        assert!(
            secret_string(empty_str_oversized)
                .expose_secret()
                .is_empty()
        );
    }
}
