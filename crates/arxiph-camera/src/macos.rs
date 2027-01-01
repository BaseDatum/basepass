// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! macOS backend: `AVCaptureSession` + `AVCaptureVideoDataOutput` (`420v` / `420f`), plane 0
//! (luma) handed to the sink from a private serial dispatch queue.
//!
//! Camera consent: the main bundle must carry a non-empty `NSCameraUsageDescription` (without
//! one macOS terminates the process on first camera use, so an unbundled binary reports
//! [`CameraError::PermissionDenied`] instead); an undetermined consent is requested and awaited.

#![allow(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::{Mutex, mpsc};

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyObject, Bool, ProtocolObject};
use objc2::{AnyThread, DefinedClass, define_class, msg_send};
use objc2_av_foundation::{
    AVAuthorizationStatus, AVCaptureConnection, AVCaptureDevice, AVCaptureDeviceDiscoverySession,
    AVCaptureDeviceInput, AVCaptureDevicePosition, AVCaptureDeviceTypeBuiltInWideAngleCamera,
    AVCaptureDeviceTypeContinuityCamera, AVCaptureDeviceTypeExternal, AVCaptureOutput,
    AVCaptureSession, AVCaptureSessionPreset1280x720, AVCaptureSessionPreset1920x1080,
    AVCaptureVideoDataOutput, AVCaptureVideoDataOutputSampleBufferDelegate, AVMediaType,
    AVMediaTypeVideo,
};
use objc2_core_foundation::CFString;
use objc2_core_media::CMSampleBuffer;
use objc2_core_video::{
    CVPixelBuffer, CVPixelBufferGetBaseAddressOfPlane, CVPixelBufferGetBytesPerRowOfPlane,
    CVPixelBufferGetHeightOfPlane, CVPixelBufferGetPixelFormatType, CVPixelBufferGetWidthOfPlane,
    CVPixelBufferLockBaseAddress, CVPixelBufferLockFlags, CVPixelBufferUnlockBaseAddress,
    kCVPixelBufferPixelFormatTypeKey, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange,
    kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, kCVReturnSuccess,
};
use objc2_foundation::{
    NSArray, NSBundle, NSDictionary, NSNumber, NSObject, NSObjectProtocol, NSString,
};

use crate::{CameraError, CameraInfo, FrameSink, LumaFrame};

struct DelegateIvars {
    sink: Mutex<FrameSink>,
}

define_class!(
    // SAFETY: `NSObject` has no subclassing requirements and `FrameDelegate` does not implement
    // `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "ArxiphCameraFrameDelegate"]
    #[ivars = DelegateIvars]
    struct FrameDelegate;

    // SAFETY: `NSObjectProtocol` has no extra requirements.
    unsafe impl NSObjectProtocol for FrameDelegate {}

    // SAFETY: the method below has the protocol's exact selector and argument types.
    unsafe impl AVCaptureVideoDataOutputSampleBufferDelegate for FrameDelegate {
        #[unsafe(method(captureOutput:didOutputSampleBuffer:fromConnection:))]
        fn capture_output(
            &self,
            _output: &AVCaptureOutput,
            sample_buffer: &CMSampleBuffer,
            _connection: &AVCaptureConnection,
        ) {
            deliver(&self.ivars().sink, sample_buffer);
        }
    }
);

impl FrameDelegate {
    fn new(sink: FrameSink) -> Retained<Self> {
        let this = Self::alloc().set_ivars(DelegateIvars {
            sink: Mutex::new(sink),
        });
        // SAFETY: `NSObject`'s designated initializer on a freshly allocated instance.
        unsafe { msg_send![super(this), init] }
    }
}

/// Hand plane 0 (luma) of one `420v` / `420f` frame to the sink.
fn deliver(sink: &Mutex<FrameSink>, sample: &CMSampleBuffer) {
    // SAFETY: `sample` is the live sample buffer AVFoundation passed to the delegate.
    let Some(image) = (unsafe { sample.image_buffer() }) else {
        return;
    };
    let pb: &CVPixelBuffer = &image;
    let format = CVPixelBufferGetPixelFormatType(pb);
    if format != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        && format != kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
    {
        return;
    }
    // SAFETY: `pb` is live for this call; the read-only lock is balanced below.
    if unsafe { CVPixelBufferLockBaseAddress(pb, CVPixelBufferLockFlags::ReadOnly) }
        != kCVReturnSuccess
    {
        return;
    }
    let base = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
    let stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
    let width = CVPixelBufferGetWidthOfPlane(pb, 0);
    let height = CVPixelBufferGetHeightOfPlane(pb, 0);
    if !base.is_null()
        && let Some(len) = stride.checked_mul(height)
    {
        // SAFETY: while the base address is locked, plane 0 spans `stride * height` readable
        // bytes starting at `base`.
        let data = unsafe { std::slice::from_raw_parts(base.cast::<u8>().cast_const(), len) };
        if let Some(frame) = LumaFrame::new(width, height, stride, data) {
            let guard = sink.lock();
            if let Ok(mut sink) = guard {
                // A panicking sink must not unwind into AVFoundation.
                let _ = catch_unwind(AssertUnwindSafe(|| (sink)(frame)));
            }
        }
    }
    // SAFETY: balances the successful lock above.
    unsafe { CVPixelBufferUnlockBaseAddress(pb, CVPixelBufferLockFlags::ReadOnly) };
}

fn video_media_type() -> Option<&'static AVMediaType> {
    // SAFETY: reading an immutable AVFoundation constant.
    unsafe { AVMediaTypeVideo }
}

pub(crate) fn cameras() -> Vec<CameraInfo> {
    autoreleasepool(|_| {
        let Some(media) = video_media_type() else {
            return Vec::new();
        };
        // SAFETY: immutable AVFoundation constants (macOS 14+, the app's minimum).
        let types = unsafe {
            NSArray::from_slice(&[
                AVCaptureDeviceTypeBuiltInWideAngleCamera,
                AVCaptureDeviceTypeExternal,
                AVCaptureDeviceTypeContinuityCamera,
            ])
        };
        // SAFETY: valid device-type array and media type; discovery never opens a device or
        // prompts for consent.
        let discovery = unsafe {
            AVCaptureDeviceDiscoverySession::discoverySessionWithDeviceTypes_mediaType_position(
                &types,
                Some(media),
                AVCaptureDevicePosition::Unspecified,
            )
        };
        // SAFETY: plain AVFoundation queries on live objects.
        let default_id = unsafe { AVCaptureDevice::defaultDeviceWithMediaType(media) }
            .map(|d| unsafe { d.uniqueID() }.to_string());
        // SAFETY: plain AVFoundation queries on live objects.
        let mut out: Vec<CameraInfo> = unsafe { discovery.devices() }
            .iter()
            .map(|d| CameraInfo {
                // SAFETY: `d` is a live `AVCaptureDevice`.
                id: unsafe { d.uniqueID() }.to_string(),
                // SAFETY: `d` is a live `AVCaptureDevice`.
                name: unsafe { d.localizedName() }.to_string(),
            })
            .collect();
        if let Some(id) = default_id
            && let Some(pos) = out.iter().position(|c| c.id == id)
        {
            let dev = out.remove(pos);
            out.insert(0, dev);
        }
        out
    })
}

fn has_usage_description() -> bool {
    let key = NSString::from_str("NSCameraUsageDescription");
    NSBundle::mainBundle()
        .objectForInfoDictionaryKey(&key)
        .and_then(|value| value.downcast::<NSString>().ok())
        .is_some_and(|text| !text.to_string().trim().is_empty())
}

fn ensure_access(media: &AVMediaType) -> Result<(), CameraError> {
    if !has_usage_description() {
        return Err(CameraError::PermissionDenied);
    }
    // SAFETY: valid media type; this query never prompts.
    let status = unsafe { AVCaptureDevice::authorizationStatusForMediaType(media) };
    if status == AVAuthorizationStatus::Authorized {
        return Ok(());
    }
    if status != AVAuthorizationStatus::NotDetermined {
        return Err(CameraError::PermissionDenied);
    }
    let (tx, rx) = mpsc::channel::<bool>();
    let handler = RcBlock::new(move |granted: Bool| {
        let _ = tx.send(granted.as_bool());
    });
    // SAFETY: valid media type; the handler may run on any thread and only sends on a channel.
    unsafe { AVCaptureDevice::requestAccessForMediaType_completionHandler(media, &handler) };
    if rx.recv().unwrap_or(false) {
        Ok(())
    } else {
        Err(CameraError::PermissionDenied)
    }
}

/// `AVError` codes for device open failures.
fn classify(code: isize) -> CameraError {
    match code {
        // AVErrorApplicationIsNotAuthorized, AVErrorApplicationIsNotAuthorizedToUseDevice.
        -11836 | -11852 => CameraError::PermissionDenied,
        // AVErrorDeviceWasDisconnected, AVErrorDeviceNotConnected.
        -11808 | -11814 => CameraError::NoCamera,
        // AVErrorDeviceAlreadyUsedByAnotherSession, AVErrorDeviceInUseByAnotherApplication,
        // AVErrorDeviceLockedForConfigurationByAnotherProcess.
        -11804 | -11815 | -11817 => CameraError::Busy,
        other => CameraError::Failed(format!("AVFoundation error {other}")),
    }
}

pub(crate) struct Session {
    session: Retained<AVCaptureSession>,
    output: Retained<AVCaptureVideoDataOutput>,
    queue: DispatchRetained<DispatchQueue>,
    _delegate: Retained<FrameDelegate>,
}

impl Drop for Session {
    fn drop(&mut self) {
        autoreleasepool(|_| {
            // SAFETY: live session/output; stopping releases the device and turns the camera
            // indicator off; clearing the delegate stops further deliveries.
            unsafe {
                self.session.stopRunning();
                self.output.setSampleBufferDelegate_queue(None, None);
            }
        });
        // Drain a delivery already running on the queue so the sink is never used after drop.
        self.queue.exec_sync(|| {});
    }
}

pub(crate) fn open(device_id: Option<&str>, sink: FrameSink) -> Result<Session, CameraError> {
    autoreleasepool(|_| open_inner(device_id, sink))
}

fn open_inner(device_id: Option<&str>, sink: FrameSink) -> Result<Session, CameraError> {
    let media = video_media_type().ok_or(CameraError::NoCamera)?;
    ensure_access(media)?;

    let device = match device_id {
        // SAFETY: plain lookup; returns `None` for an unknown or unplugged device.
        Some(id) => unsafe { AVCaptureDevice::deviceWithUniqueID(&NSString::from_str(id)) },
        // SAFETY: plain lookup of the system default camera.
        None => unsafe { AVCaptureDevice::defaultDeviceWithMediaType(media) },
    }
    .ok_or(CameraError::NoCamera)?;
    // SAFETY: `device` is live.
    if !unsafe { device.isConnected() } {
        return Err(CameraError::NoCamera);
    }
    // SAFETY: `device` is live; failure returns the AVFoundation error.
    let input = unsafe { AVCaptureDeviceInput::deviceInputWithDevice_error(&device) }
        .map_err(|err| classify(err.code()))?;

    // SAFETY: fresh objects configured before the session starts.
    unsafe {
        let session = AVCaptureSession::new();
        session.beginConfiguration();
        for preset in [
            AVCaptureSessionPreset1920x1080,
            AVCaptureSessionPreset1280x720,
        ] {
            if session.canSetSessionPreset(preset) {
                session.setSessionPreset(preset);
                break;
            }
        }
        if !session.canAddInput(&input) {
            session.commitConfiguration();
            return Err(CameraError::Busy);
        }
        session.addInput(&input);

        let output = AVCaptureVideoDataOutput::new();
        output.setAlwaysDiscardsLateVideoFrames(true);
        // `kCVPixelBufferPixelFormatTypeKey` is a `CFString`, toll-free bridged to `NSString`.
        let key: &NSString =
            &*ptr::from_ref::<CFString>(kCVPixelBufferPixelFormatTypeKey).cast::<NSString>();
        let format = NSNumber::new_u32(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange);
        let format_obj: &AnyObject = &format;
        let settings = NSDictionary::from_slices(&[key], &[format_obj]);
        output.setVideoSettings(Some(&settings));

        let queue = DispatchQueue::new("com.arxiph.camera-scan", DispatchQueueAttr::SERIAL);
        let delegate = FrameDelegate::new(sink);
        output.setSampleBufferDelegate_queue(
            Some(ProtocolObject::from_ref(&*delegate)),
            Some(&queue),
        );
        if !session.canAddOutput(&output) {
            session.commitConfiguration();
            output.setSampleBufferDelegate_queue(None, None);
            return Err(CameraError::Failed(
                "the camera output could not be added".to_owned(),
            ));
        }
        session.addOutput(&output);
        session.commitConfiguration();

        // Blocking: runs on the caller's (scanner) thread, never the UI thread.
        session.startRunning();
        let running = Session {
            session,
            output,
            queue,
            _delegate: delegate,
        };
        if !running.session.isRunning() {
            return Err(CameraError::Busy);
        }
        Ok(running)
    }
}
