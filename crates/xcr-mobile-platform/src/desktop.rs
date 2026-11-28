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
