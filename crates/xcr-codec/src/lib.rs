// SPDX-License-Identifier: Apache-2.0

//! Text and byte codecs with no dependencies (`xcr-codec`).
//!
//! Everything here is a pure function of its input: no files, sockets, clocks or randomness.
//! Consensus-critical crates may depend on it freely.

pub mod base64url;
pub mod hex;
pub mod wire;
