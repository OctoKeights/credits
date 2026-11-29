//! Android camera for QR scanning: the NDK Camera2 API (`libcamera2ndk`) streaming 640×480
//! YUV frames into an `AImageReader`. Only the Y (brightness) plane is used.
//!
//! Everything native is created, used and torn down on one thread per scan, so no NDK object
//! crosses threads. Camera permission is asked for over JNI (`Activity.requestPermissions`);
//! NativeActivity can't receive the answer, so the thread polls `checkSelfPermission`.
//!
//! Compile-checked only: this hasn't run on a device yet.

use std::ffi::{CStr, c_int, c_void};
use std::ptr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use jni::JavaVM;
use jni::objects::{JObject, JValue};
use ndk::media::image_reader::{AcquireResult, ImageFormat, ImageReader};
use ndk_sys as ffi;
use winit::platform::android::activity::AndroidApp;
use xcr_mobile::core::{Camera, CameraEvents, GrayFrame};

// `libcamera2ndk.so` isn't linked by ndk-sys.
#[allow(unsafe_code)]
#[link(name = "camera2ndk")]
unsafe extern "C" {}

const WIDTH: i32 = 640;
const HEIGHT: i32 = 480;
const PERMISSION: &str = "android.permission.CAMERA";
const DENIED: &str =
    "Camera access is off. Allow it in Settings › Apps › Credits › Permissions, then try again.";

pub struct AndroidCamera {
    app: AndroidApp,
    stop: Mutex<Option<mpsc::Sender<()>>>,
}

impl AndroidCamera {
    pub fn new(app: AndroidApp) -> Self {
        Self {
            app,
            stop: Mutex::new(None),
        }
    }
}

impl Camera for AndroidCamera {
    fn start(&self, events: CameraEvents) -> Result<(), String> {
        let (tx, rx) = mpsc::channel();
        if let Some(old) = self.stop.lock().unwrap().replace(tx) {
            let _ = old.send(());
        }
        let app = self.app.clone();
        thread::Builder::new()
            .name("xcr-camera".into())
            .spawn(move || {
                if let Err(msg) = run(&app, &events, &rx) {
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

/// Waits for permission, streams until `stop` fires, then releases the camera.
fn run(app: &AndroidApp, events: &CameraEvents, stop: &mpsc::Receiver<()>) -> Result<(), String> {
    if !camera_permission(app, stop)? {
        return Ok(()); // stopped while waiting
    }
    // SAFETY: every pointer below comes from the NDK call before it, is checked for success,
    // and is released exactly once in `Session::drop`, on this same thread.
    #[allow(unsafe_code)]
    let session = unsafe { Session::open(events)? };
    // Block until the scanner stops us (code found, Cancel, or app closing).
    let _ = stop.recv();
    drop(session);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Permission
// ---------------------------------------------------------------------------------------------

/// True once the camera may be used, false if the scan was stopped first.
fn camera_permission(app: &AndroidApp, stop: &mpsc::Receiver<()>) -> Result<bool, String> {
    let jerr = |e: jni::errors::Error| format!("Couldn't check camera access: {e}");
    // SAFETY: the live `JavaVM*` and the Activity's global reference, as in `android.rs`.
    #[allow(unsafe_code)]
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }.map_err(jerr)?;
    let mut env = vm.attach_current_thread().map_err(jerr)?;
    #[allow(unsafe_code)]
    let activity = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };

    let granted = |env: &mut jni::JNIEnv<'_>| -> jni::errors::Result<bool> {
        let p = env.new_string(PERMISSION)?;
        let r = env
            .call_method(
                &activity,
                "checkSelfPermission",
                "(Ljava/lang/String;)I",
                &[JValue::Object(&p)],
            )?
            .i()?;
        Ok(r == 0) // PackageManager.PERMISSION_GRANTED
    };
    if granted(&mut env).map_err(jerr)? {
        return Ok(true);
    }
    let ask = (|| -> jni::errors::Result<()> {
        let p = env.new_string(PERMISSION)?;
        let arr = env.new_object_array(1, "java/lang/String", &p)?;
        env.call_method(
            &activity,
            "requestPermissions",
            "([Ljava/lang/String;I)V",
            &[JValue::Object(&arr), JValue::Int(7)],
        )?;
        Ok(())
    })();
    if ask.is_err() && env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    ask.map_err(jerr)?;

    // The system dialog is up; NativeActivity can't receive its answer, so poll.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match stop.recv_timeout(Duration::from_millis(300)) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => return Ok(false),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if granted(&mut env).map_err(jerr)? {
            return Ok(true);
        }
        if Instant::now() > deadline {
            return Err(DENIED.into());
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Camera2 session
// ---------------------------------------------------------------------------------------------

struct Session {
    manager: *mut ffi::ACameraManager,
    device: *mut ffi::ACameraDevice,
    container: *mut ffi::ACaptureSessionOutputContainer,
    output: *mut ffi::ACaptureSessionOutput,
    target: *mut ffi::ACameraOutputTarget,
    request: *mut ffi::ACaptureRequest,
    session: *mut ffi::ACameraCaptureSession,
    // Kept alive while the camera writes into its window.
    _reader: ImageReader,
    // Read by the device callbacks through their context pointer.
    _context: Box<CameraEvents>,
    // Signalled by the session's `onClosed`, so the device is only closed after it.
    closed_tx: Box<mpsc::SyncSender<()>>,
    closed_rx: mpsc::Receiver<()>,
}

fn ok(status: ffi::camera_status_t, what: &str) -> Result<(), String> {
    if status == ffi::camera_status_t::ACAMERA_OK {
        Ok(())
    } else {
        Err(format!("Couldn't start the camera ({what}: {}).", status.0))
    }
}

#[allow(unsafe_code)]
unsafe extern "C" fn on_disconnected(ctx: *mut c_void, _device: *mut ffi::ACameraDevice) {
    // SAFETY: `ctx` is the `Box<CameraEvents>` held by the live `Session`.
    let events = unsafe { &*ctx.cast::<CameraEvents>() };
    (events.error)("Another app is using the camera.".into());
}

#[allow(unsafe_code)]
unsafe extern "C" fn on_error(ctx: *mut c_void, _device: *mut ffi::ACameraDevice, _code: c_int) {
    // SAFETY: as above.
    let events = unsafe { &*ctx.cast::<CameraEvents>() };
    (events.error)("The camera stopped working. Try again.".into());
}

#[allow(unsafe_code)]
unsafe extern "C" fn on_session_state(_ctx: *mut c_void, _s: *mut ffi::ACameraCaptureSession) {}

#[allow(unsafe_code)]
unsafe extern "C" fn on_session_closed(ctx: *mut c_void, _s: *mut ffi::ACameraCaptureSession) {
    // SAFETY: `ctx` is the `Box<SyncSender>` held by the `Session` waiting for this call.
    let tx = unsafe { &*ctx.cast::<mpsc::SyncSender<()>>() };
    let _ = tx.try_send(());
}

#[allow(unsafe_code)]
impl Session {
    /// # Safety
    /// Must be dropped on the thread that called it.
    unsafe fn open(events: &CameraEvents) -> Result<Self, String> {
        let (closed_tx, closed_rx) = mpsc::sync_channel(1);
        let mut s = Self {
            manager: unsafe { ffi::ACameraManager_create() },
            device: ptr::null_mut(),
            container: ptr::null_mut(),
            output: ptr::null_mut(),
            target: ptr::null_mut(),
            request: ptr::null_mut(),
            session: ptr::null_mut(),
            _reader: ImageReader::new(WIDTH, HEIGHT, ImageFormat::YUV_420_888, 3)
                .map_err(|e| format!("Couldn't start the camera ({e})."))?,
            _context: Box::new(events.clone()),
            closed_tx: Box::new(closed_tx),
            closed_rx,
        };
        let (id, rotation) = unsafe { back_camera(s.manager) }?;

        // Frames: copy the Y plane of the newest image and hand it to the scanner.
        let sink = Arc::clone(&events.frame);
        s._reader
            .set_image_listener(Box::new(move |reader: &ImageReader| {
                let Ok(AcquireResult::Image(img)) = reader.acquire_latest_image() else {
                    return;
                };
                let (Ok(w), Ok(h), Ok(stride), Ok(y)) = (
                    img.width(),
                    img.height(),
                    img.plane_row_stride(0),
                    img.plane_data(0),
                ) else {
                    return;
                };
                if let Some(f) =
                    GrayFrame::from_plane(w as usize, h as usize, stride as usize, y, rotation)
                {
                    sink(f);
                }
            }))
            .map_err(|e| format!("Couldn't start the camera ({e})."))?;
        let window = s
            ._reader
            .window()
            .map_err(|e| format!("Couldn't start the camera ({e})."))?
            .ptr()
            .as_ptr();

        let mut device_cb = ffi::ACameraDevice_StateCallbacks {
            context: (&*s._context as *const CameraEvents).cast_mut().cast(),
            onDisconnected: Some(on_disconnected),
            onError: Some(on_error),
        };
        unsafe {
            ok(
                ffi::ACameraManager_openCamera(
                    s.manager,
                    id.as_ptr(),
                    &mut device_cb,
                    &mut s.device,
                ),
                "open",
            )?;
            ok(
                ffi::ACaptureSessionOutputContainer_create(&mut s.container),
                "outputs",
            )?;
            ok(
                ffi::ACaptureSessionOutput_create(window, &mut s.output),
                "output",
            )?;
            ok(
                ffi::ACaptureSessionOutputContainer_add(s.container, s.output),
                "add output",
            )?;
            ok(
                ffi::ACameraOutputTarget_create(window, &mut s.target),
                "target",
            )?;
            ok(
                ffi::ACameraDevice_createCaptureRequest(
                    s.device,
                    ffi::ACameraDevice_request_template::TEMPLATE_PREVIEW,
                    &mut s.request,
                ),
                "request",
            )?;
            ok(
                ffi::ACaptureRequest_addTarget(s.request, s.target),
                "add target",
            )?;
            let session_cb = ffi::ACameraCaptureSession_stateCallbacks {
                context: (&*s.closed_tx as *const mpsc::SyncSender<()>)
                    .cast_mut()
                    .cast(),
                onClosed: Some(on_session_closed),
                onReady: Some(on_session_state),
                onActive: Some(on_session_state),
            };
            ok(
                ffi::ACameraDevice_createCaptureSession(
                    s.device,
                    s.container,
                    &session_cb,
                    &mut s.session,
                ),
                "session",
            )?;
            let mut requests = [s.request];
            ok(
                ffi::ACameraCaptureSession_setRepeatingRequest(
                    s.session,
                    ptr::null_mut(),
                    1,
                    requests.as_mut_ptr(),
                    ptr::null_mut(),
                ),
                "repeat",
            )?;
        }
        Ok(s)
    }
}

/// The first back-facing camera's id and how far its sensor is rotated.
///
/// # Safety
/// `manager` must be a live `ACameraManager`.
#[allow(unsafe_code)]
unsafe fn back_camera(
    manager: *mut ffi::ACameraManager,
) -> Result<(std::ffi::CString, u16), String> {
    let mut list: *mut ffi::ACameraIdList = ptr::null_mut();
    ok(
        unsafe { ffi::ACameraManager_getCameraIdList(manager, &mut list) },
        "list",
    )?;
    let mut found = None;
    // SAFETY: `list` is valid until `deleteCameraIdList`; ids are NUL-terminated strings.
    unsafe {
        let ids = std::slice::from_raw_parts((*list).cameraIds, (*list).numCameras.max(0) as usize);
        for &id in ids {
            let mut meta: *mut ffi::ACameraMetadata = ptr::null_mut();
            if ffi::ACameraManager_getCameraCharacteristics(manager, id, &mut meta)
                != ffi::camera_status_t::ACAMERA_OK
            {
                continue;
            }
            let mut e: ffi::ACameraMetadata_const_entry = std::mem::zeroed();
            let back = ffi::ACameraMetadata_getConstEntry(
                meta,
                ffi::acamera_metadata_tag::ACAMERA_LENS_FACING.0,
                &mut e,
            ) == ffi::camera_status_t::ACAMERA_OK
                && e.count > 0
                && u32::from(*e.data.u8_)
                    == ffi::acamera_metadata_enum_acamera_lens_facing::ACAMERA_LENS_FACING_BACK.0;
            let mut rotation = 90u16;
            if ffi::ACameraMetadata_getConstEntry(
                meta,
                ffi::acamera_metadata_tag::ACAMERA_SENSOR_ORIENTATION.0,
                &mut e,
            ) == ffi::camera_status_t::ACAMERA_OK
                && e.count > 0
            {
                rotation = (*e.data.i32_).rem_euclid(360) as u16;
            }
            ffi::ACameraMetadata_free(meta);
            if back {
                found = Some((CStr::from_ptr(id).to_owned(), rotation));
                break;
            }
        }
        ffi::ACameraManager_deleteCameraIdList(list);
    }
    found.ok_or_else(|| String::from("This phone has no back camera."))
}

#[allow(unsafe_code)]
impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: each pointer is null or was created by the matching NDK call in `open`, and
        // is released once, in reverse order of creation.
        unsafe {
            if !self.session.is_null() {
                // Stop, drop in-flight frames, and wait for the session to finish closing
                // before the device goes; closing the device first makes the camera
                // service error every pending frame.
                ffi::ACameraCaptureSession_stopRepeating(self.session);
                ffi::ACameraCaptureSession_abortCaptures(self.session);
                ffi::ACameraCaptureSession_close(self.session);
                let _ = self.closed_rx.recv_timeout(Duration::from_secs(2));
            }
            if !self.request.is_null() {
                ffi::ACaptureRequest_free(self.request);
            }
            if !self.target.is_null() {
                ffi::ACameraOutputTarget_free(self.target);
            }
            if !self.output.is_null() {
                ffi::ACaptureSessionOutput_free(self.output);
            }
            if !self.container.is_null() {
                ffi::ACaptureSessionOutputContainer_free(self.container);
            }
            if !self.device.is_null() {
                ffi::ACameraDevice_close(self.device);
            }
            if !self.manager.is_null() {
                ffi::ACameraManager_delete(self.manager);
            }
        }
    }
}
