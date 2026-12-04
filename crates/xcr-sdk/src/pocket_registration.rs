// SPDX-License-Identifier: Apache-2.0

//! The rules for this feature live in [`xcr_contracts::pocket_registration`], a crate that cannot
//! reach files, sockets, clocks or randomness. They are re-exported here so wallet code keeps one
//! import path.

pub use xcr_contracts::pocket_registration::*;
