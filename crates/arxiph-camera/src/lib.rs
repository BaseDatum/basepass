// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop camera capture and QR decoding for Arxiph's device-invite scanner.
//!
//! - [`cameras`] lists video capture devices (default first) without opening them and without
//!   any OS permission prompt.
//! - [`open`] starts capture on one device and calls a [`FrameSink`] with the 8-bit luma plane
//!   of every frame, on a backend thread, until the returned [`Capture`] is dropped. Dropping it
//!   stops the stream and releases the device (the camera indicator turns off).
//! - [`decode_qr`] finds and decodes every QR symbol in one luma frame, returning each symbol's
//!   data bytes (the same bytes the iOS scanner extracts from a symbol's data codewords).
//!
//! Backends: AVFoundation (`AVCaptureVideoDataOutput`, `420v`) on macOS, Media Foundation
//! (`IMFSourceReader`, NV12 / YUY2 / RGB32) on Windows, V4L2 memory-mapped streaming (YUYV / GREY
//! / NV12 / YU12) on Linux. Other targets report [`CameraError::NoCamera`].
//!
//! Frames live only in memory for the duration of the sink call; nothing here writes them to
//! disk or logs them.

#![deny(unsafe_code)]

use std::fmt;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use linux as backend;
#[cfg(target_os = "macos")]
use macos as backend;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod unsupported;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
use unsupported as backend;
#[cfg(target_os = "windows")]
use windows as backend;

/// `true` on targets with a camera backend (macOS, Windows, Linux).
pub const SUPPORTED: bool = cfg!(any(
    target_os = "macos",
    target_os = "windows",
    target_os = "linux"
));

/// One video capture device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraInfo {
    /// Stable platform identifier passed back to [`open`].
    pub id: String,
    /// Human-readable device name.
    pub name: String,
}

/// Why a camera could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CameraError {
    /// No camera is connected (or the requested one is gone).
    NoCamera,
    /// The OS or the user denied camera access (macOS privacy consent, Windows camera privacy
    /// setting, Linux device permissions), or the app bundle lacks a camera usage description.
    PermissionDenied,
    /// Another application holds the camera.
    Busy,
    /// The camera could not be started for another reason.
    Failed(String),
}

impl fmt::Display for CameraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCamera => f.write_str("no camera is connected"),
            Self::PermissionDenied => f.write_str("camera access is not allowed"),
            Self::Busy => f.write_str("the camera is in use by another application"),
            Self::Failed(msg) => write!(f, "the camera could not be started: {msg}"),
        }
    }
}

impl std::error::Error for CameraError {}

/// A borrowed 8-bit luma (grey) image: `height` rows of `width` samples, rows `stride` bytes
/// apart, top row first.
#[derive(Clone, Copy)]
pub struct LumaFrame<'a> {
    width: usize,
    height: usize,
    stride: usize,
    data: &'a [u8],
}

impl fmt::Debug for LumaFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print pixel data.
        f.debug_struct("LumaFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("stride", &self.stride)
            .finish_non_exhaustive()
    }
}

impl<'a> LumaFrame<'a> {
    /// Wrap `data`; `None` unless `width`/`height` are non-zero, `stride >= width`, and `data`
    /// holds every row.
    #[must_use]
    pub fn new(width: usize, height: usize, stride: usize, data: &'a [u8]) -> Option<Self> {
        if width == 0 || height == 0 || stride < width {
            return None;
        }
        let needed = stride.checked_mul(height - 1)?.checked_add(width)?;
        (data.len() >= needed).then_some(Self {
            width,
            height,
            stride,
            data,
        })
    }

    /// Width in samples.
    #[must_use]
    pub const fn width(&self) -> usize {
        self.width
    }

    /// Height in rows.
    #[must_use]
    pub const fn height(&self) -> usize {
        self.height
    }

    /// Row `y` (`width` samples).
    ///
    /// # Panics
    /// Panics when `y >= height`.
    #[must_use]
    pub fn row(&self, y: usize) -> &'a [u8] {
        assert!(y < self.height, "row {y} out of range");
        let start = y * self.stride;
        &self.data[start..start + self.width]
    }

    /// Sample at `(x, y)`.
    #[must_use]
    pub fn at(&self, x: usize, y: usize) -> u8 {
        self.data[y * self.stride + x]
    }
}

/// Receives every captured frame on a backend thread. Keep it cheap (copy and return): a slow
/// sink makes the backend drop frames.
pub type FrameSink = Box<dyn FnMut(LumaFrame<'_>) + Send + 'static>;

/// A running capture. Dropping it stops the stream and releases the device; after the drop
/// returns the sink is never called again.
pub struct Capture {
    _session: backend::Session,
}

impl fmt::Debug for Capture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Capture").finish_non_exhaustive()
    }
}

/// List the video capture devices, the system default first. Never prompts for permission and
/// never opens a device. Call off the UI thread (device discovery can take tens of ms).
#[must_use]
pub fn cameras() -> Vec<CameraInfo> {
    backend::cameras()
}

/// Open `device_id` (or the default camera when `None`) and stream luma frames into `sink`.
///
/// Blocking: call off the UI thread. On macOS this may show the system camera consent prompt
/// and waits for the answer.
///
/// # Errors
/// [`CameraError`] when there is no camera, access is denied, the device is busy, or capture
/// fails to start.
pub fn open(device_id: Option<&str>, sink: FrameSink) -> Result<Capture, CameraError> {
    backend::open(device_id, sink).map(|session| Capture { _session: session })
}

/// Decode every QR symbol in `frame`, returning each symbol's data bytes (byte-mode segments
/// verbatim, numeric / alphanumeric segments as their ASCII characters). Symbols that fail
/// error correction are skipped.
#[must_use]
pub fn decode_qr(frame: &LumaFrame<'_>) -> Vec<Vec<u8>> {
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(frame.width, frame.height, |x, y| {
        frame.at(x, y)
    });
    img.detect_grids()
        .into_iter()
        .filter_map(|grid| {
            let mut out = Vec::new();
            grid.decode_to(&mut out).ok()?;
            (!out.is_empty()).then_some(out)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arxiph_core::qr::{ErrorCorrection, QrMatrix};

    /// Rasterize `matrix` as a grey camera-like image: `scale` pixels per module, a quiet zone,
    /// and a mid-grey background with a soft brightness ramp.
    fn render(matrix: &QrMatrix, scale: usize, margin: usize, width: usize) -> (usize, Vec<u8>) {
        let n = matrix.size();
        let side = n * scale;
        let height = side + 2 * margin;
        let mut img = vec![0u8; width * height];
        for y in 0..height {
            for x in 0..width {
                img[y * width + x] = 150 + u8::try_from((x * 40) / width).unwrap_or(0);
            }
        }
        let left = (width - side) / 2;
        let quiet = 4 * scale;
        for y in margin.saturating_sub(quiet)..(margin + side + quiet).min(height) {
            for x in left.saturating_sub(quiet)..(left + side + quiet).min(width) {
                img[y * width + x] = 235;
            }
        }
        for r in 0..n {
            for c in 0..n {
                if matrix.is_dark(r, c) {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img[(margin + r * scale + dy) * width + left + c * scale + dx] = 20;
                        }
                    }
                }
            }
        }
        (height, img)
    }

    #[test]
    fn decodes_binary_payload_bytes_verbatim() {
        let payload: Vec<u8> = (0..700u32).map(|i| (i * 37 % 256) as u8).collect();
        let matrix = QrMatrix::encode(&payload, ErrorCorrection::Low).expect("encode");
        let width = matrix.size() * 4 + 200;
        let (height, img) = render(&matrix, 4, 40, width);
        let frame = LumaFrame::new(width, height, width, &img).expect("frame");
        assert_eq!(decode_qr(&frame), vec![payload]);
    }

    #[test]
    fn honours_row_stride() {
        let matrix = QrMatrix::encode(b"privatebase-lan-pair://v1/AQID", ErrorCorrection::Low)
            .expect("encode");
        let width = matrix.size() * 5 + 100;
        let (height, img) = render(&matrix, 5, 30, width);
        let stride = width + 64;
        let mut padded = vec![0xAAu8; stride * height];
        for y in 0..height {
            padded[y * stride..y * stride + width].copy_from_slice(&img[y * width..][..width]);
        }
        let frame = LumaFrame::new(width, height, stride, &padded).expect("frame");
        assert_eq!(
            decode_qr(&frame),
            vec![b"privatebase-lan-pair://v1/AQID".to_vec()]
        );
    }

    #[test]
    fn empty_scene_decodes_nothing() {
        let img = vec![128u8; 320 * 240];
        let frame = LumaFrame::new(320, 240, 320, &img).expect("frame");
        assert!(decode_qr(&frame).is_empty());
    }

    #[test]
    fn rejects_short_buffers() {
        assert!(LumaFrame::new(10, 10, 10, &[0; 99]).is_none());
        assert!(LumaFrame::new(10, 10, 9, &[0; 100]).is_none());
        assert!(LumaFrame::new(0, 10, 10, &[0; 100]).is_none());
        assert!(LumaFrame::new(10, 10, 12, &[0; 118]).is_some());
    }
}
