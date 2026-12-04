// SPDX-License-Identifier: Apache-2.0

//! The client <-> daemon RPC: the message formats from `xcr_wire::rpc`, and the client that
//! sends them over `UdpQuicEndpoint` (`XQ01` + `XCR1` framing).

mod client;

pub use client::*;
pub use xcr_wire::rpc::*;
