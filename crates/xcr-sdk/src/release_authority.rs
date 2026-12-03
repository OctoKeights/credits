// SPDX-License-Identifier: Apache-2.0

//! The keys a release must be signed with live in [`xcr_release::release_authority`], a crate the node uses too. They are re-exported here so
//! wallet code keeps one import path.

pub use xcr_release::release_authority::*;
