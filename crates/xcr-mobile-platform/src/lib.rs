//! **Credits Mobile platform layer.** The app itself is `xcr-mobile`; this crate only supplies
//! what really differs between operating systems:
//!
//! | | Android | iOS | Desktop preview |
//! |---|---|---|---|
//! | Entry point | `android_main` (NativeActivity) | `main` → UIKit via winit | `main` |
//! | Data directory | `Context.getFilesDir()` | `~/Library/Application Support` in the sandbox | `%APPDATA%` / `~/.local/share` |
//! | Safe area | NativeActivity content rect | `UIView.safeAreaInsets` via winit | none |
//! | Clipboard | `ClipboardManager` over JNI | `UIPasteboard` via objc2 | egui-winit / arboard |
//! | Secure storage | Android Keystore (AES-GCM key) over JNI | Keychain, with Face ID / Touch ID access control | in-memory, for trying the flows |
//! | QR camera | NDK Camera2 + `AImageReader` | AVFoundation video output | `XCR_MOBILE_FAKE_CAMERA` |
//!
//! Rendering goes through wgpu: Vulkan with a GLES fallback on Android, Metal on iOS.

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
mod android_camera;
#[cfg(target_os = "android")]
mod android_device;
#[cfg(target_os = "android")]
mod android_keystore;
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod desktop;
#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "ios")]
mod ios_camera;
#[cfg(target_os = "ios")]
mod ios_device;
#[cfg(target_os = "ios")]
mod ios_keychain;

/// Starts the app on platforms with a normal `main` (iOS and the desktop preview).
/// Android starts from [`android::android_main`] instead.
#[cfg(not(target_os = "android"))]
pub fn start() {
    #[cfg(target_os = "ios")]
    ios::start();
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    desktop::start();
}
