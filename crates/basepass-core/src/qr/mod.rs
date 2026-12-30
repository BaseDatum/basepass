// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! QR code matrix generation built on [`fast_qr`].
//!
//! Produces compact, zero-I/O, `wasm32`-clean QR matrices suitable for:
//! - Exporting `otpauth://` TOTP credentials via [`QrMatrix::encode_totp`]
//! - Rendering BasePass Send / Secret Request links in Rune GPU quads or CLI
//! - Center-mark cutout calculation at `ErrorCorrection::High`
//!
//! Matrix buffers are zeroized on drop and `Debug` output is redacted so
//! encoding sensitive payloads (such as `otpauth://` URIs) does not leave
//! matrix bits in freed memory or debug logs.

use core::fmt;

use basepass_crypto::secret::{ExposeSecret, SecretString};
use fast_qr::qr::QRCodeError;
use fast_qr::{ECL, ModuleType, QRBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::totp::TotpSecret;

/// QR code error-correction level (ISO/IEC 18004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCorrection {
    /// Low (~7% codeword recovery).
    Low,
    /// Medium (~15% codeword recovery, good default for `otpauth://` URIs).
    #[default]
    Medium,
    /// Quartile (~25% codeword recovery).
    Quartile,
    /// High (~30% codeword recovery; required when overlaying a center logo cutout).
    High,
}

impl ErrorCorrection {
    const fn to_fast_qr(self) -> ECL {
        match self {
            Self::Low => ECL::L,
            Self::Medium => ECL::M,
            Self::Quartile => ECL::Q,
            Self::High => ECL::H,
        }
    }
}

/// Functional classification of a module inside a QR matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum QrModuleKind {
    /// Encoded payload and error-correction codeword bits.
    Data = 0,
    /// Corner 7x7 finder pattern.
    FinderPattern = 1,
    /// Interior 5x5 alignment pattern (QR version >= 2).
    Alignment = 2,
    /// Alternating dark/light timing lines.
    Timing = 3,
    /// Format information bits.
    Format = 4,
    /// Version information bits (QR version >= 7).
    Version = 5,
    /// Fixed dark module required by the QR specification.
    DarkModule = 6,
    /// Quiet/separator module around finder patterns.
    Empty = 7,
}

impl QrModuleKind {
    const fn from_fast_qr(kind: ModuleType) -> Self {
        match kind {
            ModuleType::Data => Self::Data,
            ModuleType::FinderPattern => Self::FinderPattern,
            ModuleType::Alignment => Self::Alignment,
            ModuleType::Timing => Self::Timing,
            ModuleType::Format => Self::Format,
            ModuleType::Version => Self::Version,
            ModuleType::DarkModule => Self::DarkModule,
            ModuleType::Empty => Self::Empty,
        }
    }

    const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::Data,
            1 => Self::FinderPattern,
            2 => Self::Alignment,
            3 => Self::Timing,
            4 => Self::Format,
            5 => Self::Version,
            6 => Self::DarkModule,
            _ => Self::Empty,
        }
    }
}

/// Errors produced during QR code matrix encoding.
///
/// Error messages never include the encoded payload.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum QrError {
    /// Payload was empty.
    #[error("QR payload cannot be empty")]
    EmptyInput,
    /// Payload exceeded the maximum QR capacity at the requested error-correction level.
    #[error("QR payload exceeds maximum capacity for the selected error-correction level")]
    DataTooLarge,
    /// A fixed QR version was too small for the payload.
    #[error("specified QR version is too small for the payload")]
    VersionTooSmall,
    /// Payload could not be encoded in the requested QR encoding mode.
    #[error("QR payload is incompatible with the specified encoding mode")]
    IncompatibleMode,
}

impl From<QRCodeError> for QrError {
    fn from(err: QRCodeError) -> Self {
        match err {
            QRCodeError::EncodedData => Self::DataTooLarge,
            QRCodeError::SpecifiedVersion => Self::VersionTooSmall,
            QRCodeError::SpecifiedMode => Self::IncompatibleMode,
        }
    }
}

/// Square QR code matrix (`size x size` modules).
///
/// Packed 1 byte per module (`bit 0` = dark/light, `bits 1..=3` = [`QrModuleKind`])
/// and zeroized on drop.
#[derive(Clone)]
pub struct QrMatrix {
    size: usize,
    ecc: ErrorCorrection,
    modules: Vec<u8>,
}

impl Drop for QrMatrix {
    fn drop(&mut self) {
        self.modules.zeroize();
    }
}

impl ZeroizeOnDrop for QrMatrix {}

impl fmt::Debug for QrMatrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrMatrix")
            .field("size", &self.size)
            .field("ecc", &self.ecc)
            .field("modules", &basepass_crypto::secret::REDACTED)
            .finish()
    }
}

impl QrMatrix {
    /// Encode raw bytes into a QR matrix at the specified error-correction level.
    pub fn encode(data: &[u8], ecc: ErrorCorrection) -> Result<Self, QrError> {
        if data.is_empty() {
            return Err(QrError::EmptyInput);
        }

        let mut builder = QRBuilder::new(data);
        builder.ecl(ecc.to_fast_qr());
        let qr = builder.build()?;

        let size = qr.size;
        let mut modules = Vec::with_capacity(size.saturating_mul(size));
        for row in 0..size {
            let line = &qr[row];
            for module in line.iter().take(size) {
                let dark = u8::from(module.value());
                let kind = QrModuleKind::from_fast_qr(module.module_type()) as u8;
                modules.push(dark | (kind << 1));
            }
        }

        Ok(Self { size, ecc, modules })
    }

    /// Encode a UTF-8 string into a QR matrix.
    pub fn encode_str(data: &str, ecc: ErrorCorrection) -> Result<Self, QrError> {
        Self::encode(data.as_bytes(), ecc)
    }

    /// Encode a [`SecretString`] (such as a Send URL or `otpauth://` URI) into a QR matrix.
    pub fn encode_secret(data: &SecretString, ecc: ErrorCorrection) -> Result<Self, QrError> {
        Self::encode(data.expose_secret().as_bytes(), ecc)
    }

    /// Export a [`TotpSecret`] as an `otpauth://` QR matrix.
    pub fn encode_totp(totp: &TotpSecret, ecc: ErrorCorrection) -> Result<Self, QrError> {
        let uri = totp.to_otpauth_uri();
        Self::encode_secret(&uri, ecc)
    }

    /// Width and height of the square QR matrix in modules (without quiet zone).
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Error-correction level used to build this QR matrix.
    pub const fn ecc(&self) -> ErrorCorrection {
        self.ecc
    }

    /// Returns `true` if the module at `(row, col)` is dark, or `false` if light or out of bounds.
    pub fn is_dark(&self, row: usize, col: usize) -> bool {
        self.module_byte(row, col)
            .is_some_and(|byte| (byte & 1) == 1)
    }

    /// Returns the functional [`QrModuleKind`] at `(row, col)`, or `None` if out of bounds.
    pub fn module_kind(&self, row: usize, col: usize) -> Option<QrModuleKind> {
        self.module_byte(row, col)
            .map(|byte| QrModuleKind::from_bits((byte >> 1) & 0x07))
    }

    /// Iterate over `(row, col)` coordinates of every dark module in row-major order.
    ///
    /// Designed for zero-allocation quad emission in GPU UI renderers (e.g. Rune).
    pub fn dark_modules(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        let size = self.size;
        self.modules
            .iter()
            .enumerate()
            .filter(|(_, byte)| (**byte & 1) == 1)
            .map(move |(idx, _)| (idx / size, idx % size))
    }

    /// Returns `true` if `(row, col)` lies inside a centered square cutout of
    /// `cutout_modules x cutout_modules` (useful for brand mark overlays at `ErrorCorrection::High`).
    pub const fn in_center_cutout(&self, row: usize, col: usize, cutout_modules: usize) -> bool {
        if cutout_modules == 0 || cutout_modules >= self.size {
            return false;
        }
        let start = (self.size - cutout_modules) / 2;
        let end = start + cutout_modules;
        row >= start && row < end && col >= start && col < end
    }

    /// Expand the QR matrix into `size` rows of `size` booleans (`true` = dark).
    pub fn to_bool_rows(&self) -> Vec<Vec<bool>> {
        let mut rows = Vec::with_capacity(self.size);
        for row in 0..self.size {
            let mut line = Vec::with_capacity(self.size);
            for col in 0..self.size {
                line.push(self.is_dark(row, col));
            }
            rows.push(line);
        }
        rows
    }

    /// Render the QR matrix using Unicode half-block characters (`█`, `▀`, `▄`, ` `)
    /// with `quiet_zone` light modules on every side.
    ///
    /// Pure Rust with zero I/O or environment-variable reads (identical on native and `wasm32`).
    pub fn to_unicode_half_blocks(&self, quiet_zone: usize) -> String {
        let total = self.size.saturating_add(quiet_zone.saturating_mul(2));
        let mut out = String::new();

        let dark_at = |r: usize, c: usize| -> bool {
            if r < quiet_zone || c < quiet_zone {
                return false;
            }
            let mr = r - quiet_zone;
            let mc = c - quiet_zone;
            if mr >= self.size || mc >= self.size {
                return false;
            }
            self.is_dark(mr, mc)
        };

        let mut r = 0;
        while r < total {
            if r > 0 {
                out.push('\n');
            }
            for c in 0..total {
                let top = dark_at(r, c);
                let bot = if r + 1 < total {
                    dark_at(r + 1, c)
                } else {
                    false
                };
                let ch = match (top, bot) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            r += 2;
        }

        out
    }

    /// Render the QR matrix using pure ASCII (`"##"` dark, `"  "` light) with
    /// `quiet_zone` light modules on every side.
    pub fn to_ascii(&self, quiet_zone: usize) -> String {
        let total = self.size.saturating_add(quiet_zone.saturating_mul(2));
        let mut out = String::with_capacity(total * (total * 2 + 1));

        for r in 0..total {
            if r > 0 {
                out.push('\n');
            }
            for c in 0..total {
                let dark = r >= quiet_zone
                    && c >= quiet_zone
                    && (r - quiet_zone) < self.size
                    && (c - quiet_zone) < self.size
                    && self.is_dark(r - quiet_zone, c - quiet_zone);
                out.push_str(if dark { "##" } else { "  " });
            }
        }

        out
    }

    fn module_byte(&self, row: usize, col: usize) -> Option<u8> {
        if row >= self.size || col >= self.size {
            return None;
        }
        self.modules.get(row * self.size + col).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::totp::{TotpAlgorithm, TotpSecret};
    use basepass_crypto::secret::secret_bytes;

    fn assert_finder_pattern(qr: &QrMatrix, top: usize, left: usize) {
        for r in 0..7 {
            for c in 0..7 {
                let on_outer = r == 0 || r == 6 || c == 0 || c == 6;
                let in_center = (2..=4).contains(&r) && (2..=4).contains(&c);
                let expected_dark = on_outer || in_center;
                assert_eq!(
                    qr.is_dark(top + r, left + c),
                    expected_dark,
                    "finder mismatch at ({}, {})",
                    top + r,
                    left + c
                );
                assert_eq!(
                    qr.module_kind(top + r, left + c),
                    Some(QrModuleKind::FinderPattern)
                );
            }
        }
    }

    #[test]
    fn encodes_payload_with_valid_dimensions_and_finder_patterns() {
        for ecc in [
            ErrorCorrection::Low,
            ErrorCorrection::Medium,
            ErrorCorrection::Quartile,
            ErrorCorrection::High,
        ] {
            let qr = QrMatrix::encode_str("https://basepass.app", ecc).expect("encodes URL");
            let size = qr.size();
            assert!(size >= 21);
            assert_eq!((size - 17) % 4, 0);
            assert_eq!(qr.ecc(), ecc);

            // All three 7x7 corner finder patterns must be valid.
            assert_finder_pattern(&qr, 0, 0);
            assert_finder_pattern(&qr, 0, size - 7);
            assert_finder_pattern(&qr, size - 7, 0);

            // Out-of-bounds queries are safe and non-panicking.
            assert!(!qr.is_dark(size, 0));
            assert!(!qr.is_dark(0, size));
            assert_eq!(qr.module_kind(size, size), None);

            // dark_modules iterator matches bool matrix.
            let rows = qr.to_bool_rows();
            assert_eq!(rows.len(), size);
            let manual_dark: usize = rows.iter().flatten().filter(|&&b| b).count();
            assert_eq!(qr.dark_modules().count(), manual_dark);
            assert!(manual_dark > 0);
        }
    }

    #[test]
    fn encodes_totp_otpauth_uris_across_algorithms() {
        let sha1 = TotpSecret::new(
            secret_bytes(b"12345678901234567890".to_vec()),
            TotpAlgorithm::Sha1,
            6,
            30,
            Some("BasePass".to_owned()),
            Some("alice@example.com".to_owned()),
        )
        .expect("valid TOTP");
        let qr = QrMatrix::encode_totp(&sha1, ErrorCorrection::Medium).expect("encodes TOTP QR");
        assert!(qr.size() >= 29);
        assert_finder_pattern(&qr, 0, 0);

        let steam = TotpSecret::steam(
            secret_bytes(b"12345678901234567890".to_vec()),
            Some("gamer".to_owned()),
        )
        .expect("valid Steam TOTP");
        let steam_qr =
            QrMatrix::encode_totp(&steam, ErrorCorrection::High).expect("encodes Steam QR");
        assert!(steam_qr.size() >= 29);
        assert_finder_pattern(&steam_qr, 0, 0);
    }

    #[test]
    fn rejects_empty_and_oversized_payloads() {
        assert_eq!(
            QrMatrix::encode(&[], ErrorCorrection::Medium).unwrap_err(),
            QrError::EmptyInput
        );

        let huge = vec![b'A'; 4096];
        assert_eq!(
            QrMatrix::encode(&huge, ErrorCorrection::High).unwrap_err(),
            QrError::DataTooLarge
        );
    }

    #[test]
    fn center_cutout_is_centered_and_avoids_finder_patterns() {
        let qr = QrMatrix::encode_str(
            "otpauth://totp/BasePass:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=BasePass",
            ErrorCorrection::High,
        )
        .expect("encodes QR");

        let cutout = 5;
        let mut count = 0;
        for r in 0..qr.size() {
            for c in 0..qr.size() {
                if qr.in_center_cutout(r, c, cutout) {
                    count += 1;
                    assert_ne!(qr.module_kind(r, c), Some(QrModuleKind::FinderPattern));
                }
            }
        }
        assert_eq!(count, cutout * cutout);
        assert!(!qr.in_center_cutout(0, 0, 0));
    }

    #[test]
    fn ascii_and_unicode_renderers_preserve_dimensions_and_quiet_zone() {
        let qr = QrMatrix::encode_str("BASEPASS", ErrorCorrection::Low).expect("encodes QR");
        let quiet = 2;
        let total = qr.size() + 2 * quiet;

        let ascii = qr.to_ascii(quiet);
        let ascii_lines: Vec<&str> = ascii.lines().collect();
        assert_eq!(ascii_lines.len(), total);
        assert!(ascii_lines.iter().all(|l| l.len() == total * 2));
        // Top and bottom quiet-zone rows are blank spaces.
        assert!(ascii_lines[0].bytes().all(|b| b == b' '));
        assert!(ascii_lines[total - 1].bytes().all(|b| b == b' '));

        let unicode = qr.to_unicode_half_blocks(quiet);
        let uni_lines: Vec<&str> = unicode.lines().collect();
        assert_eq!(uni_lines.len(), total.div_ceil(2));
        assert!(uni_lines.iter().all(|l| l.chars().count() == total));
    }

    #[test]
    fn qr_matrix_debug_is_redacted() {
        let qr = QrMatrix::encode_str("secret-uri", ErrorCorrection::Medium).expect("encodes");
        let debug = format!("{qr:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("secret-uri"));
    }
}
