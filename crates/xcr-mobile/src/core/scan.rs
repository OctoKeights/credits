//! QR scanning: camera frames in, text out.
//!
//! Each platform implements [`Camera`] and hands over plain greyscale frames (the Y plane of
//! the camera's YUV output). Decoding (`rqrr`, pure Rust) and the preview the user sees are
//! shared, so scanning looks and behaves the same on every phone. The decoded text goes into
//! the Send screen's recipient field, where `xcr_sdk::parse_recipient` already understands
//! addresses, `@handles`, private addresses and payment links with an amount and memo.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use xcr_sdk::text_parts::{PartCollector, PartProgress};

/// One camera frame in 8-bit greyscale, row by row with no padding.
#[derive(Clone)]
pub struct GrayFrame {
    pub width: usize,
    pub height: usize,
    pub data: Arc<Vec<u8>>,
    /// Clockwise rotation, in degrees (0, 90, 180, 270), that shows the frame upright.
    /// Phone camera sensors are usually mounted sideways.
    pub rotation: u16,
}

impl GrayFrame {
    /// Copies a frame out of a camera buffer whose rows are `stride` bytes apart.
    pub fn from_plane(
        width: usize,
        height: usize,
        stride: usize,
        plane: &[u8],
        rotation: u16,
    ) -> Option<Self> {
        if width == 0
            || height == 0
            || stride < width
            || plane.len() < stride * (height - 1) + width
        {
            return None;
        }
        let mut data = Vec::with_capacity(width * height);
        for row in 0..height {
            data.extend_from_slice(&plane[row * stride..row * stride + width]);
        }
        Some(Self {
            width,
            height,
            data: Arc::new(data),
            rotation,
        })
    }

    /// The size the frame shows at once rotated upright.
    pub fn upright_size(&self) -> (usize, usize) {
        if self.rotation % 180 == 90 {
            (self.height, self.width)
        } else {
            (self.width, self.height)
        }
    }
}

/// Finds and decodes the first QR code in `frame`.
pub fn decode(frame: &GrayFrame) -> Option<String> {
    let w = frame.width;
    let mut img =
        rqrr::PreparedImage::prepare_from_greyscale(w, frame.height, |x, y| frame.data[y * w + x]);
    img.detect_grids()
        .into_iter()
        .find_map(|g| g.decode().ok().map(|(_, text)| text))
        .filter(|t| !t.trim().is_empty())
}

/// Receives frames from a [`Camera`]. Called on the camera's own thread.
pub type FrameSink = Arc<dyn Fn(GrayFrame) + Send + Sync>;

/// Where a [`Camera`] sends frames, and a problem that happens after `start` returned (the
/// user said no to camera access, the camera was taken by another app). Messages are
/// sentences to show the user.
#[derive(Clone)]
pub struct CameraEvents {
    pub frame: FrameSink,
    pub error: Arc<dyn Fn(String) + Send + Sync>,
}

/// A platform camera that streams greyscale frames.
pub trait Camera: Send + Sync {
    /// Starts streaming, asking for camera permission first if the OS needs it. Returns
    /// quickly; slow work (permission prompts, opening the camera) happens in the background.
    fn start(&self, events: CameraEvents) -> Result<(), String>;
    fn stop(&self);
}

/// A running scan: keeps the latest frame for the preview and decodes frames on a background
/// thread, skipping any that arrive while one is still being decoded.
pub struct Scanner {
    camera: Arc<dyn Camera>,
    latest: Mutex<Option<GrayFrame>>,
    /// Bumped on every frame so the preview knows when to upload a new texture.
    frame_no: AtomicU64,
    result: Mutex<Option<String>>,
    error: Mutex<Option<String>>,
    /// A long code shown as a sequence of QR codes (`xcrpart1_…`): the parts read so far.
    parts: Mutex<PartCollector>,
    stopped: AtomicBool,
}

impl Scanner {
    /// Starts the camera. `repaint` is called for each new frame and when a code is found.
    pub fn start(
        camera: Arc<dyn Camera>,
        repaint: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Arc<Self>, String> {
        let me = Arc::new(Self {
            camera: Arc::clone(&camera),
            latest: Mutex::new(None),
            frame_no: AtomicU64::new(0),
            result: Mutex::new(None),
            error: Mutex::new(None),
            parts: Mutex::new(PartCollector::new()),
            stopped: AtomicBool::new(false),
        });
        // Capacity 1: while a frame is being decoded, newer ones only update the preview.
        let (tx, rx) = mpsc::sync_channel::<GrayFrame>(1);
        {
            let me = Arc::downgrade(&me);
            let repaint = Arc::clone(&repaint);
            thread::Builder::new()
                .name("xcr-qr-decode".into())
                .spawn(move || {
                    while let Ok(frame) = rx.recv() {
                        let Some(s) = me.upgrade() else { return };
                        if s.stopped.load(Ordering::Relaxed) {
                            return;
                        }
                        if let Some(text) = decode(&frame) {
                            // One part of a longer code: keep scanning until all are in.
                            let progress = s.parts.lock().unwrap().add(&text);
                            let text = match progress {
                                PartProgress::Partial { .. } => {
                                    repaint();
                                    continue;
                                }
                                PartProgress::Whole(t) | PartProgress::Complete(t) => t,
                            };
                            *s.result.lock().unwrap() = Some(text);
                            s.stop();
                            repaint();
                            return;
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
        }
        let sink: FrameSink = {
            let me = Arc::downgrade(&me);
            let repaint = Arc::clone(&repaint);
            Arc::new(move |frame: GrayFrame| {
                let Some(s) = me.upgrade() else { return };
                if s.stopped.load(Ordering::Relaxed) {
                    return;
                }
                let _ = tx.try_send(frame.clone());
                *s.latest.lock().unwrap() = Some(frame);
                s.frame_no.fetch_add(1, Ordering::Relaxed);
                repaint();
            })
        };
        let error = {
            let me = Arc::downgrade(&me);
            Arc::new(move |msg: String| {
                if let Some(s) = me.upgrade() {
                    *s.error.lock().unwrap() = Some(msg);
                    s.stop();
                    repaint();
                }
            })
        };
        camera.start(CameraEvents { frame: sink, error })?;
        Ok(me)
    }

    /// A problem the camera reported after starting, as a sentence for the user.
    pub fn error(&self) -> Option<String> {
        self.error.lock().unwrap().clone()
    }

    /// The newest frame and its number, for the preview.
    pub fn latest(&self) -> Option<(u64, GrayFrame)> {
        let f = self.latest.lock().unwrap().clone()?;
        Some((self.frame_no.load(Ordering::Relaxed), f))
    }

    /// For a code shown as a sequence of QR codes: parts read so far, and how many it has
    /// (`(0, 0)` until the first part).
    pub fn part_progress(&self) -> (usize, usize) {
        self.parts.lock().unwrap().progress()
    }

    /// The decoded text, once, after a code was found.
    pub fn take_result(&self) -> Option<String> {
        self.result.lock().unwrap().take()
    }

    pub fn stop(&self) {
        if !self.stopped.swap(true, Ordering::Relaxed) {
            self.camera.stop();
        }
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A camera that shows one still image, for tests and the desktop preview
/// (`XCR_MOBILE_FAKE_CAMERA=<text>` shows a QR code of that text).
pub struct StillCamera {
    frame: GrayFrame,
    running: Arc<AtomicBool>,
}

impl StillCamera {
    /// The frame this camera shows.
    pub fn frame(&self) -> GrayFrame {
        self.frame.clone()
    }

    pub fn new(frame: GrayFrame) -> Self {
        Self {
            frame,
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// A camera pointed at a QR code of `text`, on a grey background, mounted sideways like a
    /// phone sensor so the preview's rotation is exercised too.
    pub fn showing_qr(text: &str) -> Option<Self> {
        let qr = xcr_sdk::QrCode::encode_str(text).ok()?;
        let (w, h, module) = (480usize, 360usize, 6usize);
        let side = qr.size() * module;
        let (x0, y0) = ((w - side) / 2, (h - side) / 2);
        let mut data = vec![170u8; w * h];
        for y in 0..h {
            for x in 0..w {
                if (x0..x0 + side).contains(&x) && (y0..y0 + side).contains(&y) {
                    let dark = qr.is_dark((y - y0) / module, (x - x0) / module);
                    data[y * w + x] = if dark { 20 } else { 235 };
                }
            }
        }
        Some(Self::new(GrayFrame {
            width: w,
            height: h,
            data: Arc::new(data),
            rotation: 90,
        }))
    }
}

impl Camera for StillCamera {
    fn start(&self, events: CameraEvents) -> Result<(), String> {
        self.running.store(true, Ordering::Relaxed);
        let running = Arc::clone(&self.running);
        let frame = self.frame.clone();
        thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                (events.frame)(frame.clone());
                thread::sleep(Duration::from_millis(100));
            }
        });
        Ok(())
    }

    fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "xcr:@maya.xcr?chips=2500&memo=Lunch";

    #[test]
    fn a_generated_code_decodes_back() {
        let cam = StillCamera::showing_qr(LINK).unwrap();
        assert_eq!(decode(&cam.frame).as_deref(), Some(LINK));
    }

    #[test]
    fn a_blank_frame_has_no_code() {
        let f = GrayFrame {
            width: 64,
            height: 48,
            data: Arc::new(vec![128; 64 * 48]),
            rotation: 0,
        };
        assert_eq!(decode(&f), None);
    }

    #[test]
    fn strided_planes_are_copied_row_by_row() {
        let plane = [1, 2, 9, 3, 4, 9];
        let f = GrayFrame::from_plane(2, 2, 3, &plane, 90).unwrap();
        assert_eq!(*f.data, vec![1, 2, 3, 4]);
        assert_eq!(f.upright_size(), (2, 2));
        assert!(GrayFrame::from_plane(2, 2, 1, &plane, 0).is_none());
        assert!(GrayFrame::from_plane(4, 2, 4, &plane, 0).is_none());
    }

    #[test]
    fn the_scanner_finds_the_code_and_stops_the_camera() {
        let cam = Arc::new(StillCamera::showing_qr(LINK).unwrap());
        let running = Arc::clone(&cam.running);
        let scanner = Scanner::start(cam, Arc::new(|| {})).unwrap();
        let start = std::time::Instant::now();
        let text = loop {
            if let Some(t) = scanner.take_result() {
                break t;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "no code found");
            thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(text, LINK);
        assert!(!running.load(Ordering::Relaxed), "camera still running");
        assert!(scanner.latest().is_some());
    }

    /// A camera the user refused access to.
    struct Refused;

    impl Camera for Refused {
        fn start(&self, events: CameraEvents) -> Result<(), String> {
            let error = events.error;
            thread::spawn(move || error("Camera access is off.".into()));
            Ok(())
        }
        fn stop(&self) {}
    }

    #[test]
    fn a_late_camera_error_reaches_the_scanner() {
        let scanner = Scanner::start(Arc::new(Refused), Arc::new(|| {})).unwrap();
        let start = std::time::Instant::now();
        while scanner.error().is_none() {
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(scanner.error().as_deref(), Some("Camera access is off."));
    }
}
