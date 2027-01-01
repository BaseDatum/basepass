// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Human device names ("Sky's iPhone", "MacBook Pro"): the single interface the app, worker,
//! and CLI use to read and rename devices.
//!
//! Names are stored by Private Base itself in its engine-synced `_privatebase_device_names`
//! table (one row per device, each device writes only its own row). They travel end-to-end
//! encrypted over every sync path, so neither a relay nor the Virtual Device learns them.
//! Private Base gives a never-named device the operating system's computer name when sync starts
//! (where the OS offers one without a prompt); a name the user cleared is never overwritten.
//!
//! Arxiph keeps no copy: every read goes to Private Base ([`ArxiphVault::device_names`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::sync_control::short_device_label;
use crate::vault::ArxiphVault;

/// Longest device name in characters (Private Base `MAX_DEVICE_NAME_CHARS`).
pub const MAX_DEVICE_NAME_CHARS: usize = privatebase::MAX_DEVICE_NAME_CHARS;

/// Device name shown for one device: its name when it has one, its short id always.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLabel {
    /// Name the device was given, if any.
    pub name: Option<String>,
    /// Short device id ("3f2a9c01").
    pub short_id: String,
}

impl DeviceLabel {
    /// Label for `device_hex` named `name` (`None` or blank: unnamed).
    #[must_use]
    pub fn new(device_hex: &str, name: Option<&str>) -> Self {
        Self {
            name: name
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_owned),
            short_id: short_id(device_hex).to_ascii_lowercase(),
        }
    }

    /// Main line: the name, or "device 3f2a9c01" for a device without a name.
    #[must_use]
    pub fn primary(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| short_device_label(&self.short_id))
    }

    /// Secondary line: the short id, only when [`Self::primary`] shows a name.
    #[must_use]
    pub fn secondary(&self) -> Option<&str> {
        self.name.as_ref().map(|_| self.short_id.as_str())
    }

    /// One-line form for messages and lists: "MacBook Pro (3f2a9c01)" or "device 3f2a9c01".
    #[must_use]
    pub fn inline(&self) -> String {
        match &self.name {
            Some(name) => format!("{name} ({})", self.short_id),
            None => short_device_label(&self.short_id),
        }
    }
}

/// First 8 hex characters of a device id.
#[must_use]
pub fn short_id(device_hex: &str) -> &str {
    &device_hex[..device_hex.len().min(8)]
}

/// Every known device name of the account plus this device's id, read from Private Base.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceNames {
    /// This device's id (lowercase hex); empty while unavailable.
    pub own_device_hex: String,
    /// Device id (lowercase hex) to cleaned name, for every named device.
    pub by_device: BTreeMap<String, String>,
}

impl DeviceNames {
    /// Name of `device_hex`, if it has one.
    #[must_use]
    pub fn name_for(&self, device_hex: &str) -> Option<&str> {
        self.by_device
            .get(&device_hex.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Display label for `device_hex`.
    #[must_use]
    pub fn label_for(&self, device_hex: &str) -> DeviceLabel {
        DeviceLabel::new(device_hex, self.name_for(device_hex))
    }

    /// This device's name, if it has one.
    #[must_use]
    pub fn own_name(&self) -> Option<&str> {
        if self.own_device_hex.is_empty() {
            return None;
        }
        self.name_for(&self.own_device_hex)
    }
}

/// Reject a name longer than [`MAX_DEVICE_NAME_CHARS`] after trimming (Private Base cleans the
/// rest: whitespace runs, control and invisible characters).
pub fn validate_device_name(raw: &str) -> Result<(), StoreError> {
    let chars = raw.trim().chars().count();
    if chars > MAX_DEVICE_NAME_CHARS {
        return Err(StoreError::Validation(format!(
            "Device name is {chars} characters; the limit is {MAX_DEVICE_NAME_CHARS}."
        )));
    }
    Ok(())
}

impl ArxiphVault {
    /// Every device name of the account as Private Base stores it. Empty while locked or before
    /// any device was named.
    pub fn device_names(&self) -> Result<DeviceNames, StoreError> {
        use privatebase::sync_engine::EngineDatabaseAccess as _;
        let pb = self.privatebase();
        if pb.is_locked() {
            return Ok(DeviceNames::default());
        }
        let db = pb.database().map_err(StoreError::from_privatebase)?;
        let own_device_hex = db.local_device_id().to_string();
        let names = db
            .with_connection(privatebase::sync_engine::device_names::read_device_names)
            .map_err(StoreError::from_privatebase)?;
        Ok(DeviceNames {
            own_device_hex,
            by_device: names
                .into_iter()
                .map(|(id, name)| (id.to_string(), name))
                .collect(),
        })
    }

    /// This device's name, if it has one.
    pub fn own_device_name(&self) -> Result<Option<String>, StoreError> {
        self.privatebase()
            .device_name()
            .map_err(StoreError::from_privatebase)
    }

    /// Rename this device (blank clears the name). The name syncs to the account's other
    /// devices end-to-end encrypted. Returns the name as stored (cleaned by Private Base).
    pub fn set_own_device_name(&self, raw: &str) -> Result<Option<String>, StoreError> {
        self.ensure_unlocked()?;
        validate_device_name(raw)?;
        let trimmed = raw.trim();
        self.privatebase()
            .set_device_name((!trimmed.is_empty()).then_some(trimmed))
            .map_err(StoreError::from_privatebase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "3f2a9c01d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5";
    const B: &str = "9b07e4aa11c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f809112";

    #[test]
    fn named_devices_show_name_then_short_id_unnamed_keep_short_id() {
        let names = DeviceNames {
            own_device_hex: A.to_owned(),
            by_device: BTreeMap::from([(A.to_owned(), "Sky's iPhone".to_owned())]),
        };
        let a = names.label_for(&A.to_ascii_uppercase());
        assert_eq!(a.primary(), "Sky's iPhone");
        assert_eq!(a.secondary(), Some("3f2a9c01"));
        assert_eq!(a.inline(), "Sky's iPhone (3f2a9c01)");
        assert_eq!(names.own_name(), Some("Sky's iPhone"));

        let b = names.label_for(B);
        assert_eq!(b.primary(), "device 9b07e4aa");
        assert_eq!(b.secondary(), None);
        assert_eq!(b.inline(), "device 9b07e4aa");
        assert_eq!(DeviceLabel::new(B, Some("   ")).name, None);
    }

    #[test]
    fn names_over_the_limit_are_refused() {
        assert!(validate_device_name(&"é".repeat(MAX_DEVICE_NAME_CHARS)).is_ok());
        assert!(
            validate_device_name(&format!("  {}  ", "a".repeat(MAX_DEVICE_NAME_CHARS))).is_ok()
        );
        assert!(matches!(
            validate_device_name(&"a".repeat(MAX_DEVICE_NAME_CHARS + 1)),
            Err(StoreError::Validation(_))
        ));
    }
}
