//! iOS camera for QR scanning: an `AVCaptureSession` with an `AVCaptureVideoDataOutput`. Its
//! default pixel format is bi-planar 4:2:0, and plane 0 is the greyscale (Y) image.
//!
//! All AVFoundation objects are created, run and released on one thread per scan; frames
//! arrive on a private dispatch queue through a small delegate class. Camera permission uses
//! `requestAccessForMediaType:` and the `NSCameraUsageDescription` in `ios/Info.plist`.
//!
//! Compile-checked only: this hasn't run on a device yet.

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool, NSObject};
use objc2::{ClassType, DeclaredClass, declare_class, msg_send, msg_send_id, mutability};
use objc2_foundation::NSString;
use xcr_mobile::core::{Camera, CameraEvents, FrameSink, GrayFrame};

#[allow(unsafe_code)]
#[link(name = "AVFoundation", kind = "framework")]
unsafe extern "C" {}

#[allow(unsafe_code)]
#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMSampleBufferGetImageBuffer(sbuf: *mut c_void) -> *mut c_void;
}

#[allow(unsafe_code)]
#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    fn CVPixelBufferLockBaseAddress(pb: *mut c_void, flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(pb: *mut c_void, flags: u64) -> i32;
    fn CVPixelBufferIsPlanar(pb: *mut c_void) -> u8;
    fn CVPixelBufferGetBaseAddressOfPlane(pb: *mut c_void, plane: usize) -> *mut c_void;
    fn CVPixelBufferGetWidthOfPlane(pb: *mut c_void, plane: usize) -> usize;
    fn CVPixelBufferGetHeightOfPlane(pb: *mut c_void, plane: usize) -> usize;
    fn CVPixelBufferGetBytesPerRowOfPlane(pb: *mut c_void, plane: usize) -> usize;
}

#[allow(unsafe_code)]
unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *mut c_void) -> *mut AnyObject;
}

const READ_ONLY: u64 = 1; // kCVPixelBufferLock_ReadOnly
const DENIED: &str =
    "Camera access is off. Allow it in Settings › Credits › Camera, then try again.";

pub struct IosCamera {
    stop: Mutex<Option<mpsc::Sender<()>>>,
}

impl IosCamera {
    pub fn new() -> Self {
        Self {
            stop: Mutex::new(None),
        }
    }
}

impl Camera for IosCamera {
    fn start(&self, events: CameraEvents) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        if let Some(old) = self.stop.lock().unwrap().replace(tx) {
            let _ = old.send(());
        }
        thread::Builder::new()
            .name("xcr-camera".into())
            .spawn(move || {
                // SAFETY: AVFoundation objects are created, used and released on this thread;
                // the delegate only reads the frames it is handed.
                #[allow(unsafe_code)]
                let res = unsafe { run(&events, &rx) };
                if let Err(msg) = res {
                    (events.error)(msg);
                }
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn stop(&self) {
        if let Some(tx) = self.stop.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

pub struct Ivars {
    sink: FrameSink,
}

declare_class!(
    struct FrameDelegate;

    // SAFETY: NSObject has no subclassing requirements, and this class has no `Drop`.
    unsafe impl ClassType for FrameDelegate {
        type Super = NSObject;
        type Mutability = mutability::InteriorMutable;
        const NAME: &'static str = "XcrQrFrameDelegate";
    }

    impl DeclaredClass for FrameDelegate {
        type Ivars = Ivars;
    }

    // SAFETY: the signature matches
    // `AVCaptureVideoDataOutputSampleBufferDelegate.captureOutput:didOutputSampleBuffer:fromConnection:`.
    unsafe impl FrameDelegate {
        #[method(captureOutput:didOutputSampleBuffer:fromConnection:)]
        fn did_output(&self, _output: *mut AnyObject, buffer: *mut c_void, _conn: *mut AnyObject) {
            // SAFETY: AVFoundation passes a valid sample buffer for the duration of this call;
            // the pixel buffer is locked while its plane is copied.
            #[allow(unsafe_code)]
            let frame = unsafe { y_plane(buffer) };
            if let Some(f) = frame {
                (self.ivars().sink)(f);
            }
        }
    }
);

impl FrameDelegate {
    fn new(sink: FrameSink) -> Retained<Self> {
        let this = Self::alloc().set_ivars(Ivars { sink });
        // SAFETY: plain `-[NSObject init]`.
        #[allow(unsafe_code)]
        unsafe {
            msg_send_id![super(this), init]
        }
    }
}

/// Copies plane 0 (luma) of the sample buffer. The back camera's buffers are landscape, so
/// the frame is marked to turn 90° for the portrait app.
#[allow(unsafe_code)]
unsafe fn y_plane(sample: *mut c_void) -> Option<GrayFrame> {
    unsafe {
        let pb = CMSampleBufferGetImageBuffer(sample);
        if pb.is_null() || CVPixelBufferIsPlanar(pb) == 0 {
            return None;
        }
        if CVPixelBufferLockBaseAddress(pb, READ_ONLY) != 0 {
            return None;
        }
        let base = CVPixelBufferGetBaseAddressOfPlane(pb, 0).cast::<u8>();
        let w = CVPixelBufferGetWidthOfPlane(pb, 0);
        let h = CVPixelBufferGetHeightOfPlane(pb, 0);
        let stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
        let frame = (!base.is_null() && h > 0).then(|| {
            let plane = std::slice::from_raw_parts(base, stride * h);
            GrayFrame::from_plane(w, h, stride, plane, 90)
        });
        CVPixelBufferUnlockBaseAddress(pb, READ_ONLY);
        frame.flatten()
    }
}

fn class(name: &str) -> Result<&'static AnyClass, String> {
    AnyClass::get(name).ok_or_else(|| format!("This iPhone has no {name}."))
}

/// Asks for camera access if needed. `Ok(false)` if the scan was stopped while asking.
#[allow(unsafe_code)]
unsafe fn camera_permission(media: &NSString, stop: &mpsc::Receiver<()>) -> Result<bool, String> {
    let device_cls = class("AVCaptureDevice")?;
    // 0 not asked yet, 1 restricted, 2 denied, 3 allowed.
    let status: isize = unsafe { msg_send![device_cls, authorizationStatusForMediaType: media] };
    match status {
        3 => return Ok(true),
        1 | 2 => return Err(DENIED.into()),
        _ => {}
    }
    let (tx, rx) = mpsc::channel::<bool>();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let block = RcBlock::new(move |granted: Bool| {
        if let Some(tx) = tx.lock().unwrap().take() {
            let _ = tx.send(granted.as_bool());
        }
    });
    unsafe {
        let _: () =
            msg_send![device_cls, requestAccessForMediaType: media, completionHandler: &*block];
    }
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(true) => return Ok(true),
            Ok(false) => return Err(DENIED.into()),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err(DENIED.into()),
        }
        if !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            return Ok(false);
        }
    }
}

#[allow(unsafe_code)]
unsafe fn run(events: &CameraEvents, stop: &mpsc::Receiver<()>) -> Result<(), String> {
    let media = NSString::from_str("vide"); // AVMediaTypeVideo
    if !unsafe { camera_permission(&media, stop) }? {
        return Ok(());
    }
    let start_err = || String::from("Couldn't start the camera. Try again.");
    unsafe {
        let device: Option<Retained<AnyObject>> =
            msg_send_id![class("AVCaptureDevice")?, defaultDeviceWithMediaType: &*media];
        let device = device.ok_or("This iPhone has no camera.")?;
        let mut err: *mut AnyObject = ptr::null_mut();
        let input: Option<Retained<AnyObject>> = msg_send_id![
            class("AVCaptureDeviceInput")?,
            deviceInputWithDevice: &*device,
            error: &mut err
        ];
        let input = input.ok_or_else(start_err)?;

        let session: Retained<AnyObject> = msg_send_id![class("AVCaptureSession")?, new];
        let preset = NSString::from_str("AVCaptureSessionPreset640x480");
        let can_preset: bool = msg_send![&session, canSetSessionPreset: &*preset];
        if can_preset {
            let _: () = msg_send![&session, setSessionPreset: &*preset];
        }
        let can_input: bool = msg_send![&session, canAddInput: &*input];
        if !can_input {
            return Err(start_err());
        }
        let _: () = msg_send![&session, addInput: &*input];

        let output: Retained<AnyObject> = msg_send_id![class("AVCaptureVideoDataOutput")?, new];
        let _: () = msg_send![&output, setAlwaysDiscardsLateVideoFrames: true];
        let delegate = FrameDelegate::new(Arc::clone(&events.frame));
        let queue = Retained::from_raw(dispatch_queue_create(
            c"org.credits.qr".as_ptr(),
            ptr::null_mut(),
        ))
        .ok_or_else(start_err)?;
        let _: () = msg_send![&output, setSampleBufferDelegate: &*delegate, queue: &*queue];
        let can_output: bool = msg_send![&session, canAddOutput: &*output];
        if !can_output {
            return Err(start_err());
        }
        let _: () = msg_send![&session, addOutput: &*output];

        // Blocks until the camera is running.
        let _: () = msg_send![&session, startRunning];
        let _ = stop.recv();
        let _: () = msg_send![&session, stopRunning];
        let none: *mut AnyObject = ptr::null_mut();
        let _: () = msg_send![&output, setSampleBufferDelegate: none, queue: none];
    }
    Ok(())
}
