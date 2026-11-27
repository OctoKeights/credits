//! iOS: UIKit app via winit, sandboxed storage, safe-area insets and the pasteboard.

use std::path::PathBuf;

use objc2_foundation::NSString;
use objc2_ui_kit::UIPasteboard;
use winit::event_loop::EventLoop;
use winit::window::Window;
use xcr_mobile::runner::{Wake, insets_from_inner_rect};
use xcr_mobile::{Insets, Platform};

struct Ios;

impl Platform for Ios {
    fn data_dir(&self) -> PathBuf {
        // `HOME` is the app's sandbox container. Application Support is private to the app
        // and isn't shown in the Files app.
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Library")
            .join("Application Support")
            .join("Credits")
    }

    fn safe_area(&self, window: &Window) -> Insets {
        // winit reports `UIView.safeAreaInsets` as the window's inner rectangle.
        insets_from_inner_rect(window)
    }

    fn set_clipboard(&self, text: &str) {
        let s = NSString::from_str(text);
        // SAFETY: `generalPasteboard` and `setString:` may be called from any thread; we pass
        // a valid, retained NSString.
        #[allow(unsafe_code)]
        unsafe {
            UIPasteboard::generalPasteboard().setString(Some(&s));
        }
    }

    fn backends(&self) -> xcr_mobile::runner::Backends {
        xcr_mobile::runner::Backends::METAL
    }
}

pub fn start() {
    let event_loop = EventLoop::<Wake>::with_user_event()
        .build()
        .expect("create event loop");
    xcr_mobile::run(event_loop, Ios);
}
