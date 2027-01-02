// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zeroize-on-drop helpers for intermediate deserialized JSON import structures.

use std::ops::Deref;

use serde_json::Value as JsonValue;
use zeroize::Zeroize as _;

/// Recursively zeroize every string value inside a `serde_json::Value` tree in place.
pub(crate) fn zeroize_json_value(val: &mut JsonValue) {
    match val {
        JsonValue::String(s) => s.zeroize(),
        JsonValue::Array(arr) => {
            for elem in arr {
                zeroize_json_value(elem);
            }
        }
        JsonValue::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}

/// Zeroize an optional heap `String` in place if present.
pub(crate) fn zeroize_opt_string(opt: &mut Option<String>) {
    if let Some(s) = opt.as_mut() {
        s.zeroize();
    }
}

/// Wrapper around [`JsonValue`] that recursively zeroizes all contained strings on drop.
pub(crate) struct ZeroizingJsonValue(pub JsonValue);

impl Deref for ZeroizingJsonValue {
    type Target = JsonValue;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingJsonValue {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_json_value_wipes_nested_strings() {
        let mut val = serde_json::json!({
            "password": "hunter2-secret-password",
            "nested": [
                { "totp": "JBSWY3DPEHPK3PXP" },
                "inline-secret",
                42,
                true,
                null
            ]
        });

        zeroize_json_value(&mut val);

        assert_eq!(val["password"].as_str(), Some(""));
        assert_eq!(val["nested"][0]["totp"].as_str(), Some(""));
        assert_eq!(val["nested"][1].as_str(), Some(""));
    }

    #[test]
    fn zeroize_opt_string_wipes_some_and_ignores_none() {
        let mut present = Some("secret-value".to_owned());
        zeroize_opt_string(&mut present);
        assert_eq!(present.as_deref(), Some(""));

        let mut absent: Option<String> = None;
        zeroize_opt_string(&mut absent);
        assert!(absent.is_none());
    }
}
