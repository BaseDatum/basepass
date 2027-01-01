// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Linux backend: V4L2 video-capture nodes (`/sys/class/video4linux/video*`), memory-mapped
//! streaming on a dedicated thread, YUYV / GREY / NV12 / YU12 luma handed to the sink.
//!
//! `EACCES` / `EPERM` on open (user not in the `video` group, sandbox) is `PermissionDenied`;
//! `EBUSY` while configuring or starting the stream is `Busy`.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::{CameraError, CameraInfo, FrameSink, LumaFrame};

const fn fourcc(code: &[u8; 4]) -> u32 {
    (code[0] as u32) | ((code[1] as u32) << 8) | ((code[2] as u32) << 16) | ((code[3] as u32) << 24)
}

const PIX_YUYV: u32 = fourcc(b"YUYV");
const PIX_GREY: u32 = fourcc(b"GREY");
const PIX_NV12: u32 = fourcc(b"NV12");
const PIX_YU12: u32 = fourcc(b"YU12");

const BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
const MEMORY_MMAP: u32 = 1;
const FIELD_ANY: u32 = 0;
const CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
const CAP_STREAMING: u32 = 0x0400_0000;
const CAP_DEVICE_CAPS: u32 = 0x8000_0000;
const BUFFER_COUNT: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Capability {
    driver: [u8; 16],
    card: [u8; 32],
    bus_info: [u8; 32],
    version: u32,
    capabilities: u32,
    device_caps: u32,
    reserved: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PixFormat {
    width: u32,
    height: u32,
    pixelformat: u32,
    field: u32,
    bytesperline: u32,
    sizeimage: u32,
    colorspace: u32,
    private: u32,
    flags: u32,
    ycbcr_enc: u32,
    quantization: u32,
    xfer_func: u32,
}

/// `struct v4l2_format` (64-bit layout: the union is 8-byte aligned and 200 bytes long).
#[repr(C)]
#[derive(Clone, Copy)]
struct Format {
    kind: u32,
    _pad: u32,
    pix: PixFormat,
    _raw: [u8; 200 - size_of::<PixFormat>()],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RequestBuffers {
    count: u32,
    kind: u32,
    memory: u32,
    capabilities: u32,
    flags: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Timecode {
    kind: u32,
    flags: u32,
    frames: u8,
    seconds: u8,
    minutes: u8,
    hours: u8,
    userbits: [u8; 4],
}

/// `struct v4l2_buffer` (64-bit layout).
#[repr(C)]
#[derive(Clone, Copy)]
struct Buffer {
    index: u32,
    kind: u32,
    bytesused: u32,
    flags: u32,
    field: u32,
    timestamp: libc::timeval,
    timecode: Timecode,
    sequence: u32,
    memory: u32,
    /// `m.offset` for `V4L2_MEMORY_MMAP` (every union member starts at the union's first byte).
    offset: u32,
    /// Rest of the 8-byte `m` union.
    _m_rest: u32,
    length: u32,
    reserved2: u32,
    request_fd: u32,
}

const _: () = {
    assert!(size_of::<Capability>() == 104);
    assert!(size_of::<Format>() == 208);
    assert!(size_of::<RequestBuffers>() == 20);
    assert!(size_of::<Buffer>() == 88);
};

const fn ioc(dir: u64, nr: u64, size: usize) -> u64 {
    (dir << 30) | ((size as u64) << 16) | ((b'V' as u64) << 8) | nr
}
const IOC_WRITE: u64 = 1;
const IOC_READ: u64 = 2;
const VIDIOC_QUERYCAP: u64 = ioc(IOC_READ, 0, size_of::<Capability>());
const VIDIOC_S_FMT: u64 = ioc(IOC_READ | IOC_WRITE, 5, size_of::<Format>());
const VIDIOC_REQBUFS: u64 = ioc(IOC_READ | IOC_WRITE, 8, size_of::<RequestBuffers>());
const VIDIOC_QUERYBUF: u64 = ioc(IOC_READ | IOC_WRITE, 9, size_of::<Buffer>());
const VIDIOC_QBUF: u64 = ioc(IOC_READ | IOC_WRITE, 15, size_of::<Buffer>());
const VIDIOC_DQBUF: u64 = ioc(IOC_READ | IOC_WRITE, 17, size_of::<Buffer>());
const VIDIOC_STREAMON: u64 = ioc(IOC_WRITE, 18, size_of::<i32>());
const VIDIOC_STREAMOFF: u64 = ioc(IOC_WRITE, 19, size_of::<i32>());

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `ioctl` retried on `EINTR`; `Err(errno)` on failure.
///
/// # Safety
/// `arg` must point to the structure `request` expects.
unsafe fn xioctl<T>(fd: i32, request: u64, arg: *mut T) -> Result<(), i32> {
    loop {
        // SAFETY: caller guarantees `arg` matches `request`; `fd` is an open descriptor.
        let rc = unsafe { libc::ioctl(fd, request as _, arg) };
        if rc != -1 {
            return Ok(());
        }
        let e = errno();
        if e != libc::EINTR {
            return Err(e);
        }
    }
}

fn zeroed<T: Copy>() -> T {
    // SAFETY: only used for the plain-old-data V4L2 structs above, for which all-zero is valid.
    unsafe { std::mem::zeroed() }
}

fn open_node(path: &str) -> Result<OwnedFd, i32> {
    let c = CString::new(path).map_err(|_| libc::EINVAL)?;
    // SAFETY: valid NUL-terminated path; the returned descriptor is owned below.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: `fd` is a freshly opened descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn query_capture(fd: &OwnedFd) -> Option<String> {
    let mut cap: Capability = zeroed();
    // SAFETY: `cap` is a `v4l2_capability`.
    unsafe { xioctl(fd.as_raw_fd(), VIDIOC_QUERYCAP, &mut cap) }.ok()?;
    let caps = if cap.capabilities & CAP_DEVICE_CAPS != 0 {
        cap.device_caps
    } else {
        cap.capabilities
    };
    if caps & CAP_VIDEO_CAPTURE == 0 || caps & CAP_STREAMING == 0 {
        return None;
    }
    let end = cap
        .card
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(cap.card.len());
    let name = String::from_utf8_lossy(&cap.card[..end]).trim().to_owned();
    Some(if name.is_empty() {
        "Camera".to_owned()
    } else {
        name
    })
}

fn node_paths() -> Vec<String> {
    let Ok(dir) = std::fs::read_dir("/sys/class/video4linux") else {
        return Vec::new();
    };
    let mut nodes: Vec<u32> = dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("video"))
                .and_then(|n| n.parse().ok())
        })
        .collect();
    nodes.sort_unstable();
    nodes
        .into_iter()
        .map(|n| format!("/dev/video{n}"))
        .collect()
}

pub(crate) fn cameras() -> Vec<CameraInfo> {
    node_paths()
        .into_iter()
        .filter_map(|path| match open_node(&path) {
            Ok(fd) => query_capture(&fd).map(|name| CameraInfo { id: path, name }),
            // Listed so opening it reports the permission problem instead of "no camera".
            Err(libc::EACCES | libc::EPERM) => Some(CameraInfo {
                name: path.trim_start_matches("/dev/").to_owned(),
                id: path,
            }),
            Err(_) => None,
        })
        .collect()
}

fn map_errno(e: i32) -> CameraError {
    match e {
        libc::EACCES | libc::EPERM => CameraError::PermissionDenied,
        libc::EBUSY => CameraError::Busy,
        libc::ENOENT | libc::ENODEV | libc::ENXIO => CameraError::NoCamera,
        other => CameraError::Failed(format!("V4L2 error {other}")),
    }
}

struct Mapping {
    ptr: *mut libc::c_void,
    len: usize,
}

struct Stream {
    fd: OwnedFd,
    maps: Vec<Mapping>,
    pixel: u32,
    width: usize,
    height: usize,
    bytes_per_line: usize,
    streaming: bool,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.streaming {
            let mut kind = BUF_TYPE_VIDEO_CAPTURE as i32;
            // SAFETY: `kind` is the `int` buffer type STREAMOFF expects.
            let _ = unsafe { xioctl(self.fd.as_raw_fd(), VIDIOC_STREAMOFF, &mut kind) };
        }
        for m in &self.maps {
            // SAFETY: each mapping came from a successful `mmap` of `len` bytes.
            unsafe { libc::munmap(m.ptr, m.len) };
        }
        // `fd` closes on drop, releasing the device.
    }
}

fn set_format(fd: i32) -> Result<Format, CameraError> {
    for pixel in [PIX_YUYV, PIX_NV12, PIX_YU12, PIX_GREY] {
        let mut fmt: Format = zeroed();
        fmt.kind = BUF_TYPE_VIDEO_CAPTURE;
        fmt.pix.width = 1280;
        fmt.pix.height = 720;
        fmt.pix.pixelformat = pixel;
        fmt.pix.field = FIELD_ANY;
        // SAFETY: `fmt` is a `v4l2_format`.
        match unsafe { xioctl(fd, VIDIOC_S_FMT, &mut fmt) } {
            Ok(()) if fmt.pix.pixelformat == pixel => return Ok(fmt),
            Ok(()) => {}
            Err(libc::EBUSY) => return Err(CameraError::Busy),
            Err(libc::EINVAL) => {}
            Err(e) => return Err(map_errno(e)),
        }
    }
    Err(CameraError::Failed(
        "the camera's picture format is not supported".to_owned(),
    ))
}

fn start_stream(path: &str) -> Result<Stream, CameraError> {
    let fd = open_node(path).map_err(map_errno)?;
    if query_capture(&fd).is_none() {
        return Err(CameraError::NoCamera);
    }
    let raw = fd.as_raw_fd();
    let fmt = set_format(raw)?;
    let width = fmt.pix.width as usize;
    let height = fmt.pix.height as usize;
    let min_line = if fmt.pix.pixelformat == PIX_YUYV {
        width * 2
    } else {
        width
    };
    let bytes_per_line = (fmt.pix.bytesperline as usize).max(min_line);
    let mut stream = Stream {
        fd,
        maps: Vec::new(),
        pixel: fmt.pix.pixelformat,
        width,
        height,
        bytes_per_line,
        streaming: false,
    };

    let mut req: RequestBuffers = zeroed();
    req.count = BUFFER_COUNT;
    req.kind = BUF_TYPE_VIDEO_CAPTURE;
    req.memory = MEMORY_MMAP;
    // SAFETY: `req` is a `v4l2_requestbuffers`.
    unsafe { xioctl(raw, VIDIOC_REQBUFS, &mut req) }.map_err(map_errno)?;
    if req.count == 0 {
        return Err(CameraError::Failed("the camera gave no buffers".to_owned()));
    }
    for index in 0..req.count {
        let mut buf: Buffer = zeroed();
        buf.index = index;
        buf.kind = BUF_TYPE_VIDEO_CAPTURE;
        buf.memory = MEMORY_MMAP;
        // SAFETY: `buf` is a `v4l2_buffer`.
        unsafe { xioctl(raw, VIDIOC_QUERYBUF, &mut buf) }.map_err(map_errno)?;
        let len = buf.length as usize;
        // SAFETY: maps the driver buffer at the offset QUERYBUF reported.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                raw,
                libc::off_t::from(buf.offset),
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(map_errno(errno()));
        }
        stream.maps.push(Mapping { ptr, len });
        // SAFETY: `buf` is a `v4l2_buffer` for a mapped buffer.
        unsafe { xioctl(raw, VIDIOC_QBUF, &mut buf) }.map_err(map_errno)?;
    }
    if stream.height * stream.bytes_per_line > stream.maps.iter().map(|m| m.len).min().unwrap_or(0)
    {
        return Err(CameraError::Failed(
            "the camera buffers are smaller than one frame".to_owned(),
        ));
    }
    let mut kind = BUF_TYPE_VIDEO_CAPTURE as i32;
    // SAFETY: `kind` is the `int` buffer type STREAMON expects.
    unsafe { xioctl(raw, VIDIOC_STREAMON, &mut kind) }.map_err(map_errno)?;
    stream.streaming = true;
    Ok(stream)
}

fn read_loop(stream: &Stream, sink: &mut FrameSink, stop: &AtomicBool) {
    let raw = stream.fd.as_raw_fd();
    let mut luma = vec![0u8; stream.width * stream.height];
    while !stop.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`.
        let ready = unsafe { libc::poll(&mut pfd, 1, 200) };
        if ready < 0 && errno() != libc::EINTR {
            break;
        }
        if ready <= 0 {
            continue;
        }
        if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
        let mut buf: Buffer = zeroed();
        buf.kind = BUF_TYPE_VIDEO_CAPTURE;
        buf.memory = MEMORY_MMAP;
        // SAFETY: `buf` is a `v4l2_buffer`.
        match unsafe { xioctl(raw, VIDIOC_DQBUF, &mut buf) } {
            Ok(()) => {}
            Err(libc::EAGAIN) => continue,
            Err(_) => break,
        }
        if let Some(map) = stream.maps.get(buf.index as usize) {
            // SAFETY: a dequeued buffer belongs to us until it is queued again; the mapping is
            // `len` bytes long.
            let data =
                unsafe { std::slice::from_raw_parts(map.ptr.cast::<u8>().cast_const(), map.len) };
            let (w, h, line) = (stream.width, stream.height, stream.bytes_per_line);
            if stream.pixel == PIX_YUYV {
                for y in 0..h {
                    let row = &data[y * line..][..w * 2];
                    for (dst, px) in luma[y * w..][..w].iter_mut().zip(row.as_chunks::<2>().0) {
                        *dst = px[0];
                    }
                }
                if let Some(frame) = LumaFrame::new(w, h, w, &luma) {
                    sink(frame);
                }
            } else if let Some(frame) = LumaFrame::new(w, h, line, data) {
                // GREY, NV12, and YU12 start with the full-resolution luma plane.
                sink(frame);
            }
        }
        // SAFETY: requeue the buffer we dequeued.
        if unsafe { xioctl(raw, VIDIOC_QBUF, &mut buf) }.is_err() {
            break;
        }
    }
    luma.iter_mut().for_each(|b| *b = 0);
}

pub(crate) struct Session {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // The capture loop polls with a 200 ms timeout, then drops the stream (STREAMOFF,
        // unmap, close).
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(crate) fn open(device_id: Option<&str>, sink: FrameSink) -> Result<Session, CameraError> {
    let path = match device_id {
        Some(id) => id.to_owned(),
        None => cameras()
            .into_iter()
            .next()
            .map(|c| c.id)
            .ok_or(CameraError::NoCamera)?,
    };
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), CameraError>>();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("arxiph-camera-v4l2".to_owned())
        .spawn(move || {
            let mut sink = sink;
            match start_stream(&path) {
                Ok(stream) => {
                    let _ = ready_tx.send(Ok(()));
                    read_loop(&stream, &mut sink, &thread_stop);
                }
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                }
            }
        })
        .map_err(|e| CameraError::Failed(e.to_string()))?;
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => Ok(Session {
            stop,
            thread: Some(thread),
        }),
        Ok(Err(err)) => {
            let _ = thread.join();
            Err(err)
        }
        Err(_) => {
            stop.store(true, Ordering::Release);
            Err(CameraError::Failed("the camera did not start".to_owned()))
        }
    }
}
