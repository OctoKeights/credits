//! **Credits Mobile (`xcr-mobile`)** — the shared, platform-independent half of the Credits
//! mobile wallet.
//!
//! The mobile app is a wallet, not a node. It doesn't mine, it doesn't prove on the GPU and it
//! doesn't run a mesh peer. It talks to the public seed nodes over the same RPC that
//! `xcr-desktop` uses, and it signs everything locally with the seed kept in this process.
//!
//! Everything that can be shared between Android and iOS lives here:
//!
//! - [`core`]: wallet keystore, network light client, market maths and the background
//!   controller. It has no UI dependencies, so it's unit tested on the host.
//! - [`ui`]: the touch-first egui screens (Home, Pay, Trade, Grow, You), built from `xcr-ui`.
//! - [`runner`]: the `winit` + `wgpu` + `egui` event loop, including surface teardown and
//!   recreation across `Suspended` / `Resumed`.
//!
//! The thin `xcr-mobile-platform` crate supplies the entry points (`android_main` on Android,
//! `main` on iOS) and the few things that really differ per OS through the [`runner::Platform`]
//! trait: where the app's data directory is, safe-area insets and the clipboard.

#![forbid(unsafe_code)]

pub mod core;
pub mod licences;
pub mod runner;
pub mod ui;

pub use runner::{Haptic, Insets, Platform, run};
