// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Windows backend: Media Foundation `MFEnumDeviceSources` + a synchronous `IMFSourceReader`
//! on a dedicated MTA thread, asking for NV12 (then YUY2, then RGB32) output and handing the
//! luma plane to the sink.
//!
//! Errors map to [`CameraError`]: `E_ACCESSDENIED` (Settings > Privacy & security > Camera off)
//! is `PermissionDenied`; the device-in-use / preempted codes are `Busy`.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use windows::Win32::Foundation::{E_ACCESSDENIED, E_FAIL, RPC_E_CHANGED_MODE};
use windows::Win32::Media::MediaFoundation::{
    IMF2DBuffer, IMFActivate, IMFAttributes, IMFMediaBuffer, IMFMediaSource, IMFMediaType,
    IMFSample, IMFSourceReader, MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME,
    MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE, MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
    MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK, MF_E_HW_MFT_FAILED_START_STREAMING,
    MF_E_VIDEO_RECORDING_DEVICE_INVALIDATED, MF_E_VIDEO_RECORDING_DEVICE_PREEMPTED,
    MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE,
    MF_SOURCE_READER_ALL_STREAMS, MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING,
    MF_SOURCE_READER_FIRST_VIDEO_STREAM, MF_SOURCE_READERF_ENDOFSTREAM, MF_SOURCE_READERF_ERROR,
    MF_VERSION, MFCreateAttributes, MFCreateMediaType, MFCreateSourceReaderFromMediaSource,
    MFEnumDeviceSources, MFMediaType_Video, MFSTARTUP_NOSOCKET, MFShutdown, MFStartup,
    MFVideoFormat_NV12, MFVideoFormat_RGB32, MFVideoFormat_YUY2,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::core::{GUID, HRESULT, Interface, PWSTR};

use crate::{CameraError, CameraInfo, FrameSink, LumaFrame};

/// `HRESULT_FROM_WIN32(ERROR_BUSY)` and `HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION)`.
const HR_BUSY: HRESULT = HRESULT(0x8007_00AA_u32 as i32);
const HR_SHARING_VIOLATION: HRESULT = HRESULT(0x8007_0020_u32 as i32);

fn map_err(err: &windows::core::Error) -> CameraError {
    let code = err.code();
    if code == E_ACCESSDENIED {
        CameraError::PermissionDenied
    } else if code == MF_E_HW_MFT_FAILED_START_STREAMING
        || code == MF_E_VIDEO_RECORDING_DEVICE_PREEMPTED
        || code == HR_BUSY
        || code == HR_SHARING_VIOLATION
    {
        CameraError::Busy
    } else if code == MF_E_VIDEO_RECORDING_DEVICE_INVALIDATED {
        CameraError::NoCamera
    } else {
        CameraError::Failed(format!("Media Foundation error {:#010x}", code.0))
    }
}

/// COM (MTA) + Media Foundation for the current thread, torn down on drop.
struct MfScope {
    com: bool,
    mf: bool,
}

impl MfScope {
    fn enter() -> Result<Self, CameraError> {
        // SAFETY: per-thread COM initialization; balanced in `Drop` when it succeeded.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_err() && hr != RPC_E_CHANGED_MODE {
            return Err(map_err(&hr.into()));
        }
        let mut scope = Self {
            com: hr.is_ok(),
            mf: false,
        };
        // SAFETY: Media Foundation startup; balanced by `MFShutdown` in `Drop`.
        unsafe { MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET) }.map_err(|e| map_err(&e))?;
        scope.mf = true;
        Ok(scope)
    }
}

impl Drop for MfScope {
    fn drop(&mut self) {
        // SAFETY: balances the successful `MFStartup` / `CoInitializeEx` in `enter`.
        unsafe {
            if self.mf {
                let _ = MFShutdown();
            }
            if self.com {
                CoUninitialize();
            }
        }
    }
}

fn video_sources() -> windows::core::Result<Vec<IMFActivate>> {
    let mut attrs: Option<IMFAttributes> = None;
    // SAFETY: valid out-pointer.
    unsafe { MFCreateAttributes(&mut attrs, 1)? };
    let attrs = attrs.ok_or_else(|| windows::core::Error::from(E_FAIL))?;
    // SAFETY: valid attribute store and GUIDs.
    unsafe {
        attrs.SetGUID(
            &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
            &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
        )?;
    }
    let mut raw: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: valid out-pointers; MF allocates the array with `CoTaskMemAlloc`.
    unsafe { MFEnumDeviceSources(&attrs, &mut raw, &mut count)? };
    let mut out = Vec::with_capacity(count as usize);
    if !raw.is_null() {
        for i in 0..count as usize {
            // SAFETY: MF returned `count` activation references; each `read` moves one out.
            if let Some(activate) = unsafe { raw.add(i).read() } {
                out.push(activate);
            }
        }
        // SAFETY: frees the array MF allocated (its references were moved out above).
        unsafe { CoTaskMemFree(Some(raw.cast_const().cast())) };
    }
    Ok(out)
}

fn string_attr(activate: &IMFActivate, key: &GUID) -> Option<String> {
    let mut value = PWSTR::null();
    let mut len = 0u32;
    // SAFETY: valid out-pointers; MF allocates the string with `CoTaskMemAlloc`.
    unsafe { activate.GetAllocatedString(key, &mut value, &mut len) }.ok()?;
    // SAFETY: `value` is a NUL-terminated wide string from MF.
    let text = unsafe { value.to_string() }.ok();
    // SAFETY: frees the string MF allocated.
    unsafe { CoTaskMemFree(Some(value.0.cast_const().cast())) };
    text
}

pub(crate) fn cameras() -> Vec<CameraInfo> {
    let Ok(_scope) = MfScope::enter() else {
        return Vec::new();
    };
    let Ok(sources) = video_sources() else {
        return Vec::new();
    };
    sources
        .iter()
        .filter_map(|a| {
            let id = string_attr(a, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK)?;
            let name = string_attr(a, &MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME)
                .unwrap_or_else(|| "Camera".to_owned());
            Some(CameraInfo { id, name })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pixel {
    Nv12,
    Yuy2,
    Rgb32,
}

struct Reader {
    reader: IMFSourceReader,
    source: IMFMediaSource,
    pixel: Pixel,
    width: usize,
    height: usize,
    default_stride: i32,
}

impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: shutting down the live media source releases the camera.
        let _ = unsafe { self.source.Shutdown() };
    }
}

const VIDEO_STREAM: u32 = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;

fn frame_size(t: &IMFMediaType) -> Option<(u32, u32)> {
    // SAFETY: valid media type and GUID.
    let packed = unsafe { t.GetUINT64(&MF_MT_FRAME_SIZE) }.ok()?;
    Some(((packed >> 32) as u32, packed as u32))
}

fn frame_rate(t: &IMFMediaType) -> u32 {
    // SAFETY: valid media type and GUID.
    let Ok(packed) = (unsafe { t.GetUINT64(&MF_MT_FRAME_RATE) }) else {
        return 0;
    };
    let (num, den) = ((packed >> 32) as u32, packed as u32);
    num.checked_div(den).unwrap_or(0)
}

/// Largest native mode up to 1920 wide at 15 fps or more (QR modules need pixels, the
/// animated invite needs frames).
fn pick_native(reader: &IMFSourceReader) -> Option<(IMFMediaType, u32, u32)> {
    let mut best: Option<(u64, IMFMediaType, u32, u32)> = None;
    for index in 0..512 {
        // SAFETY: valid reader; an out-of-range index returns an error and ends the scan.
        let Ok(t) = (unsafe { reader.GetNativeMediaType(VIDEO_STREAM, index) }) else {
            break;
        };
        let Some((w, h)) = frame_size(&t) else {
            continue;
        };
        let fps = frame_rate(&t);
        if w == 0 || h == 0 || w > 1920 || fps < 15 {
            continue;
        }
        let score = (u64::from(w) << 16) | u64::from(fps.min(0xFFFF));
        if best.as_ref().is_none_or(|(s, ..)| score > *s) {
            best = Some((score, t, w, h));
        }
    }
    best.map(|(_, t, w, h)| (t, w, h))
}

fn start_reader(device_id: Option<&str>) -> Result<Reader, CameraError> {
    let sources = video_sources().map_err(|e| map_err(&e))?;
    let activate = match device_id {
        Some(id) => sources.iter().find(|a| {
            string_attr(a, &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK).as_deref()
                == Some(id)
        }),
        None => sources.first(),
    }
    .ok_or(CameraError::NoCamera)?;
    // SAFETY: valid activation object; activation opens the device.
    let source: IMFMediaSource = unsafe { activate.ActivateObject() }.map_err(|e| map_err(&e))?;

    let configure = || -> windows::core::Result<Option<(IMFSourceReader, Pixel)>> {
        let mut attrs: Option<IMFAttributes> = None;
        // SAFETY: valid out-pointer.
        unsafe { MFCreateAttributes(&mut attrs, 1)? };
        let attrs = attrs.ok_or_else(|| windows::core::Error::from(E_FAIL))?;
        // SAFETY: valid attribute store; enables YUV -> RGB conversion in the reader.
        unsafe { attrs.SetUINT32(&MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1)? };
        // SAFETY: valid source and attributes.
        let reader = unsafe { MFCreateSourceReaderFromMediaSource(&source, &attrs)? };
        let native = pick_native(&reader);
        if let Some((t, ..)) = &native {
            // SAFETY: valid reader and a media type it enumerated.
            unsafe { reader.SetCurrentMediaType(VIDEO_STREAM, None, t)? };
        }
        for (subtype, pixel) in [
            (MFVideoFormat_NV12, Pixel::Nv12),
            (MFVideoFormat_YUY2, Pixel::Yuy2),
            (MFVideoFormat_RGB32, Pixel::Rgb32),
        ] {
            // SAFETY: fresh media type configured with valid GUIDs.
            let wanted = unsafe { MFCreateMediaType()? };
            // SAFETY: as above.
            unsafe {
                wanted.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                wanted.SetGUID(&MF_MT_SUBTYPE, &subtype)?;
                if let Some((_, w, h)) = &native {
                    wanted.SetUINT64(&MF_MT_FRAME_SIZE, (u64::from(*w) << 32) | u64::from(*h))?;
                }
            }
            // SAFETY: valid reader and media type.
            if unsafe { reader.SetCurrentMediaType(VIDEO_STREAM, None, &wanted) }.is_ok() {
                // SAFETY: valid reader and stream indexes.
                unsafe {
                    reader.SetStreamSelection(MF_SOURCE_READER_ALL_STREAMS.0 as u32, false)?;
                    reader.SetStreamSelection(VIDEO_STREAM, true)?;
                }
                return Ok(Some((reader, pixel)));
            }
        }
        Ok(None)
    };
    let configured = configure();
    let (reader, pixel) = match configured {
        Ok(Some(found)) => found,
        Ok(None) => {
            // SAFETY: release the device we activated.
            let _ = unsafe { source.Shutdown() };
            return Err(CameraError::Failed(
                "the camera's picture format is not supported".to_owned(),
            ));
        }
        Err(err) => {
            // SAFETY: release the device we activated.
            let _ = unsafe { source.Shutdown() };
            return Err(map_err(&err));
        }
    };
    let mut out = Reader {
        reader,
        source,
        pixel,
        width: 0,
        height: 0,
        default_stride: 0,
    };
    // SAFETY: valid reader.
    let current =
        unsafe { out.reader.GetCurrentMediaType(VIDEO_STREAM) }.map_err(|e| map_err(&e))?;
    let (w, h) = frame_size(&current)
        .ok_or_else(|| CameraError::Failed("the camera did not report a frame size".to_owned()))?;
    out.width = w as usize;
    out.height = h as usize;
    let bytes_per_pixel = match pixel {
        Pixel::Nv12 => 1,
        Pixel::Yuy2 => 2,
        Pixel::Rgb32 => 4,
    };
    // SAFETY: valid media type and GUID. `MF_MT_DEFAULT_STRIDE` is a signed value stored as
    // `UINT32` (negative for bottom-up RGB).
    out.default_stride = unsafe { current.GetUINT32(&MF_MT_DEFAULT_STRIDE) }
        .map(|v| v as i32)
        .unwrap_or_else(|_| {
            let packed = w as i32 * bytes_per_pixel;
            if pixel == Pixel::Rgb32 {
                -packed
            } else {
                packed
            }
        });
    if out.width == 0 || out.height == 0 {
        return Err(CameraError::Failed(
            "the camera reported an empty frame".to_owned(),
        ));
    }
    Ok(out)
}

/// Rows of one locked buffer, top row first, regardless of the buffer's vertical direction.
struct Rows<'a> {
    data: &'a [u8],
    pitch: usize,
    height: usize,
    bottom_up: bool,
}

impl Rows<'_> {
    fn row(&self, y: usize) -> &[u8] {
        let index = if self.bottom_up {
            self.height - 1 - y
        } else {
            y
        };
        &self.data[index * self.pitch..][..self.pitch]
    }
}

fn emit(r: &Reader, rows: &Rows<'_>, luma: &mut Vec<u8>, sink: &mut FrameSink) {
    let (w, h) = (r.width, r.height);
    let row_bytes = match r.pixel {
        Pixel::Nv12 => w,
        Pixel::Yuy2 => w * 2,
        Pixel::Rgb32 => w * 4,
    };
    if rows.pitch < row_bytes {
        return;
    }
    luma.clear();
    luma.reserve(w * h);
    for y in 0..h {
        let row = &rows.row(y)[..row_bytes];
        match r.pixel {
            Pixel::Nv12 => luma.extend_from_slice(row),
            Pixel::Yuy2 => luma.extend(row.as_chunks::<2>().0.iter().map(|p| p[0])),
            Pixel::Rgb32 => luma.extend(row.as_chunks::<4>().0.iter().map(|p| {
                let (b, g, rr) = (u32::from(p[0]), u32::from(p[1]), u32::from(p[2]));
                ((rr * 77 + g * 150 + b * 29) >> 8) as u8
            })),
        }
    }
    if let Some(frame) = LumaFrame::new(w, h, w, luma) {
        sink(frame);
    }
}

fn deliver(r: &Reader, buffer: &IMFMediaBuffer, luma: &mut Vec<u8>, sink: &mut FrameSink) {
    if let Ok(two_d) = buffer.cast::<IMF2DBuffer>() {
        let mut scan0: *mut u8 = std::ptr::null_mut();
        let mut pitch = 0i32;
        // SAFETY: valid buffer and out-pointers; balanced by `Unlock2D` below.
        if unsafe { two_d.Lock2D(&mut scan0, &mut pitch) }.is_err() || scan0.is_null() {
            return;
        }
        let abs = pitch.unsigned_abs() as usize;
        let bottom_up = pitch < 0;
        let lowest = if bottom_up {
            // SAFETY: for a negative pitch, scan line 0 is the highest address and the buffer
            // extends `(height - 1) * |pitch|` bytes below it.
            unsafe { scan0.sub(abs * (r.height - 1)) }
        } else {
            scan0
        };
        // SAFETY: a locked 2-D buffer spans `|pitch| * height` bytes from its lowest row.
        let data = unsafe { std::slice::from_raw_parts(lowest.cast_const(), abs * r.height) };
        emit(
            r,
            &Rows {
                data,
                pitch: abs,
                height: r.height,
                bottom_up,
            },
            luma,
            sink,
        );
        // SAFETY: balances the successful `Lock2D`.
        let _ = unsafe { two_d.Unlock2D() };
        return;
    }
    let mut base: *mut u8 = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: valid buffer and out-pointers; balanced by `Unlock` below.
    if unsafe { buffer.Lock(&mut base, None, Some(&mut len)) }.is_err() || base.is_null() {
        return;
    }
    let abs = r.default_stride.unsigned_abs() as usize;
    if abs * r.height <= len as usize {
        // SAFETY: the locked buffer holds `len` bytes; only the first `|stride| * height` are
        // read (the luma / packed plane).
        let data = unsafe { std::slice::from_raw_parts(base.cast_const(), abs * r.height) };
        emit(
            r,
            &Rows {
                data,
                pitch: abs,
                height: r.height,
                bottom_up: r.default_stride < 0,
            },
            luma,
            sink,
        );
    }
    // SAFETY: balances the successful `Lock`.
    let _ = unsafe { buffer.Unlock() };
}

fn read_loop(r: &Reader, sink: &mut FrameSink, stop: &AtomicBool) {
    let mut luma = Vec::new();
    let end_flags = (MF_SOURCE_READERF_ERROR.0 | MF_SOURCE_READERF_ENDOFSTREAM.0) as u32;
    while !stop.load(Ordering::Acquire) {
        let mut flags = 0u32;
        let mut sample: Option<IMFSample> = None;
        // SAFETY: valid reader and out-pointers; blocks until the next frame.
        let read = unsafe {
            r.reader.ReadSample(
                VIDEO_STREAM,
                0,
                None,
                Some(&mut flags),
                None,
                Some(&mut sample),
            )
        };
        if read.is_err() || flags & end_flags != 0 {
            break;
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(sample) = sample else {
            continue;
        };
        // SAFETY: valid sample.
        if let Ok(buffer) = unsafe { sample.ConvertToContiguousBuffer() } {
            deliver(r, &buffer, &mut luma, sink);
        }
    }
    luma.iter_mut().for_each(|b| *b = 0);
}

pub(crate) struct Session {
    stop: Arc<AtomicBool>,
    done: mpsc::Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // `ReadSample` returns within one frame interval; a wedged driver is detached rather
        // than blocking the caller forever.
        if self.done.recv_timeout(Duration::from_secs(3)).is_ok()
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}

pub(crate) fn open(device_id: Option<&str>, sink: FrameSink) -> Result<Session, CameraError> {
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), CameraError>>();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let device = device_id.map(str::to_owned);
    let thread = std::thread::Builder::new()
        .name("arxiph-camera-mf".to_owned())
        .spawn(move || {
            let mut sink = sink;
            match MfScope::enter() {
                Ok(scope) => {
                    match start_reader(device.as_deref()) {
                        Ok(reader) => {
                            let _ = ready_tx.send(Ok(()));
                            read_loop(&reader, &mut sink, &thread_stop);
                            drop(reader);
                        }
                        Err(err) => {
                            let _ = ready_tx.send(Err(err));
                        }
                    }
                    drop(scope);
                }
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                }
            }
            let _ = done_tx.send(());
        })
        .map_err(|e| CameraError::Failed(e.to_string()))?;
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(Session {
            stop,
            done: done_rx,
            thread: Some(thread),
        }),
        Ok(Err(err)) => {
            let _ = thread.join();
            Err(err)
        }
        Err(_) => {
            let _ = thread.join();
            Err(CameraError::Failed("the camera thread exited".to_owned()))
        }
    }
}
