// SPDX-License-Identifier: Apache-2.0

//! The app update manifest and its checks live in [`xcr_release::desktop_update`], a crate the node uses too. They are re-exported here so
//! wallet code keeps one import path.

pub use xcr_release::desktop_update::*;
