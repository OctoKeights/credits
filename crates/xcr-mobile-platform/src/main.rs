//! iOS app executable, and a phone-sized preview window on Windows, macOS and Linux.
//! Android has no `main`: it loads the library and calls `android_main`.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

fn main() {
    #[cfg(not(target_os = "android"))]
    xcr_mobile_platform::start();
}
