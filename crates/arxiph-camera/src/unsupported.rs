// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Targets without a camera backend: no devices, every open fails with `NoCamera`.

use crate::{CameraError, CameraInfo, FrameSink};

pub(crate) struct Session;

pub(crate) fn cameras() -> Vec<CameraInfo> {
    Vec::new()
}

pub(crate) fn open(_device_id: Option<&str>, _sink: FrameSink) -> Result<Session, CameraError> {
    Err(CameraError::NoCamera)
}
