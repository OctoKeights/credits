// SPDX-License-Identifier: Apache-2.0

//! Real OS `std::net::UdpSocket` QUIC-style Multiplexed Datagram & Reliable Stream Transport.
//!
//! Provides two concurrent delivery modes over UDP without head-of-line blocking:
//! 1. **Unreliable 1-RTT Datagrams (`FLAG_DATAGRAM_1RTT`):** Zero-handshake-overhead quorum fanout
//!    for `FastPathRequest` and `FastPathVote` packets (~150-250 ms WAN target) on an independent
//!    1-RTT packet number space.
//! 2. **SACK-Tracked Reliable Frames (`FLAG_RELIABLE` + `FLAG_ACK_ONLY` + `FLAG_SACK`):** Dedicated
//!    monotonic reliable sequence numbers, contiguous cumulative ACK watermarks, 64-bit selective
//!    ACK (`SACK`) bitmasks, and connection-ID-authenticated ACKs so dropped reliable frames are
//!    never prematurely evicted by subsequent 1-RTT or out-of-order packets.

use std::time::Duration;

mod endpoint;
mod fragments;
mod packet;
mod retry_cookie;
mod session;

pub use endpoint::*;
pub use fragments::*;
pub use packet::*;
pub use retry_cookie::*;

/// 4-byte transport header magic (`"XQ01"`).
pub const QUIC_UDP_MAGIC: [u8; 4] = *b"XQ01";

const FLAG_DATAGRAM_1RTT: u8 = 0x01;
const FLAG_RELIABLE: u8 = 0x02;
const FLAG_ACK_ONLY: u8 = 0x04;
const FLAG_SACK: u8 = 0x08;
const VALID_FLAGS_MASK: u8 = FLAG_DATAGRAM_1RTT | FLAG_RELIABLE | FLAG_ACK_ONLY | FLAG_SACK;

const HEADER_LEN: usize = 29; // 4 magic + 1 flags + 8 conn_id + 8 pkt_num + 8 ack_largest
const SACK_EXT_LEN: usize = 8; // optional 64-bit selective ACK bitmask when `FLAG_SACK` is set

/// Maximum peer sessions tracked concurrently by [`UdpQuicEndpoint`] before idle entries with no
/// unacknowledged reliable packets are evicted.
pub const MAX_TRACKED_PEERS: usize = 4_096;

/// Rotation window (`60s`) for [`StatelessCookieGuard`] return-routability secrets.
pub const COOKIE_ROTATION_WINDOW: Duration = Duration::from_secs(60);

/// Maximum unacknowledged outbound reliable frames buffered for any single peer.
pub const MAX_UNACKED_RELIABLE_PER_PEER: usize = 128;

/// Maximum retransmission attempts for an unacknowledged reliable frame before it is dropped.
pub const MAX_RELIABLE_RETRIES: usize = 10;

const MAX_OUT_OF_ORDER_RELIABLE_PER_PEER: usize = 256;

#[cfg(test)]
mod tests;
