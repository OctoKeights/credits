// SPDX-License-Identifier: Apache-2.0

//! The node's admin token and where it is kept live in [`xcr_secrets::admin_cookie`], a crate the node uses too. They are re-exported here so
//! wallet code keeps one import path.

pub use xcr_secrets::admin_cookie::*;
