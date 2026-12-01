//! Phone-sized preview window for developing the mobile UI without a device.
//!
//! It runs the exact same `xcr-mobile` code as the phone builds, against its own data
//! directory, so it never touches the Credits Desktop wallet.

use std::path::PathBuf;

use winit::dpi::LogicalSize;
use winit::event_loop::EventLoop;
use winit::window::{Window, WindowAttributes};
use xcr_mobile::Platform;
use xcr_mobile::runner::Wake;

struct Desktop;

impl Platform for Desktop {
    fn data_dir(&self) -> PathBuf {
        if let Ok(dir) = std::env::var("XCR_MOBILE_DATA_DIR")
            && !dir.is_empty()
        {
            return PathBuf::from(dir);
        }
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share"))
            })
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("Credits").join("mobile-preview")
    }

    fn demo(&self) -> bool {
        std::env::var("XCR_MOBILE_DEMO").is_ok_and(|v| v == "1")
    }

    fn get_clipboard(&self) -> Option<String> {
        arboard::Clipboard::new().ok()?.get_text().ok()
    }

    /// No secure store by default: the preview has no Keychain or Keystore. With
    /// `XCR_MOBILE_FAKE_FACE_ID=1` it uses an in-memory store so the Face ID flows can be tried.
    /// That store is gone when the window closes, and a wallet created with it is bound to
    /// it, so use a throwaway `XCR_MOBILE_DATA_DIR` and restore from the recovery phrase.
    fn secure_store(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::SecureStore>> {
        std::env::var("XCR_MOBILE_FAKE_FACE_ID")
            .is_ok_and(|v| v == "1")
            .then(|| {
                std::sync::Arc::new(xcr_mobile::core::MemoryStore::new(Some(
                    xcr_mobile::core::Biometric::FaceId,
                ))) as std::sync::Arc<dyn xcr_mobile::core::SecureStore>
            })
    }

    /// No camera by default. `XCR_MOBILE_FAKE_CAMERA=<text>` shows a QR code of `<text>` to
    /// the scanner, for trying the Scan flow, e.g. `xcr:@maya.xcr?chips=2500&memo=Lunch`.
    fn camera(&self) -> Option<std::sync::Arc<dyn xcr_mobile::core::Camera>> {
        let text = std::env::var("XCR_MOBILE_FAKE_CAMERA")
            .ok()
            .filter(|t| !t.is_empty())?;
        let cam = xcr_mobile::core::StillCamera::showing_qr(&text)?;
        Some(std::sync::Arc::new(cam))
    }

    /// `XCR_MOBILE_TEXT_SCALE=1.5` previews a larger system text size (up to 2).
    fn text_scale(&self) -> f32 {
        std::env::var("XCR_MOBILE_TEXT_SCALE")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .filter(|s| s.is_finite())
            .unwrap_or(1.0)
    }

    /// `XCR_MOBILE_REDUCE_MOTION=1` previews the system's reduce-motion setting.
    fn reduce_motion(&self) -> bool {
        std::env::var("XCR_MOBILE_REDUCE_MOTION").is_ok_and(|v| v == "1")
    }

    /// A phone on its charger and on Wi-Fi, so phone mining can be tried in the preview.
    /// `XCR_MOBILE_DEVICE` changes the readings, e.g. `charging=0` or `battery=60,temp=40`
    /// (see `FixedSensors::from_spec`).
    fn device_sensors(
        &self,
    ) -> Option<std::sync::Arc<dyn xcr_mobile::core::mining::DeviceSensors>> {
        let spec = std::env::var("XCR_MOBILE_DEVICE").unwrap_or_default();
        Some(std::sync::Arc::new(
            xcr_mobile::core::mining::FixedSensors::from_spec(&spec),
        ))
    }

    fn window_attributes(&self) -> WindowAttributes {
        Window::default_attributes()
            .with_title("Credits Mobile (preview)")
            .with_inner_size(LogicalSize::new(400.0, 860.0))
            .with_min_inner_size(LogicalSize::new(320.0, 560.0))
    }
}

pub fn start() {
    let event_loop = EventLoop::<Wake>::with_user_event()
        .build()
        .expect("create event loop");
    xcr_mobile::run(event_loop, Desktop);
}
