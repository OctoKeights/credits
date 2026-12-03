// SPDX-License-Identifier: Apache-2.0

//! The rules for this feature live in [`xcr_contracts::held_payments_and_drops`], a crate that cannot reach files,
//! sockets, clocks or randomness. They are re-exported here so wallet code keeps one import path.

pub use xcr_contracts::held_payments_and_drops::*;
