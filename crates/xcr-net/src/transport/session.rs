// SPDX-License-Identifier: Apache-2.0

//! Per-peer session state: the packet number and whether the peer is authenticated or protected.

use std::time::Instant;

pub(crate) struct PeerSession {
    pub(super) next_1rtt_seq: u64,
    pub(super) established: bool,
    /// Never evicted to make room for another peer: a long-standing peer the node keeps as an
    /// anchor ([`super::UdpQuicEndpoint::set_peer_protected`]).
    pub(super) protected: bool,
    pub(super) last_active: Instant,
}

impl PeerSession {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            next_1rtt_seq: 0,
            established: false,
            protected: false,
            last_active: now,
        }
    }
}
