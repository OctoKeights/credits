// SPDX-License-Identifier: Apache-2.0

//! Per-peer session state: packet numbers, acknowledgements and the reliable-frame retransmit queue.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

pub(crate) struct UnackedReliableFrame {
    pub(super) encoded_frame: Vec<u8>,
    pub(super) retries: usize,
}

pub(crate) struct PeerSession {
    pub(super) next_1rtt_seq: u64,
    pub(super) next_reliable_seq: u64,
    pub(super) contiguous_reliable_received: u64,
    pub(super) out_of_order_reliable: BTreeSet<u64>,
    /// Unacknowledged outbound reliable `WireFrame` payloads keyed by `reliable_seq`.
    pub(super) unacked_reliable: BTreeMap<u64, UnackedReliableFrame>,
    pub(super) remote_connection_id: Option<u64>,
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
            next_reliable_seq: 0,
            contiguous_reliable_received: 0,
            out_of_order_reliable: BTreeSet::new(),
            unacked_reliable: BTreeMap::new(),
            remote_connection_id: None,
            established: false,
            protected: false,
            last_active: now,
        }
    }

    #[inline]
    pub(super) fn sack_state(&self) -> (u64, u64) {
        let base = self.contiguous_reliable_received;
        let mut mask = 0u64;
        if !self.out_of_order_reliable.is_empty() {
            let lo = base.saturating_add(2);
            let hi = base.saturating_add(65);
            for &seq in self.out_of_order_reliable.range(lo..=hi) {
                mask |= 1u64 << (seq - lo);
            }
        }
        (base, mask)
    }

    /// Applies a peer's cumulative `ack_largest` watermark and 64-bit `sack_bitmask`.
    /// Rejects ghost ACKs claiming sequence numbers beyond `self.next_reliable_seq`.
    pub(super) fn apply_peer_ack(&mut self, ack_largest: u64, sack_bitmask: u64) -> bool {
        if ack_largest > self.next_reliable_seq {
            return false;
        }
        if sack_bitmask != 0 {
            let max_bit = 63 - sack_bitmask.leading_zeros() as u64;
            let Some(highest_sacked) = ack_largest.checked_add(2 + max_bit) else {
                return false;
            };
            if highest_sacked > self.next_reliable_seq {
                return false;
            }
        }

        if let Some((&first_num, _)) = self.unacked_reliable.first_key_value()
            && first_num <= ack_largest
        {
            if self
                .unacked_reliable
                .last_key_value()
                .is_some_and(|(&last_num, _)| last_num <= ack_largest)
            {
                self.unacked_reliable.clear();
            } else {
                self.unacked_reliable = self.unacked_reliable.split_off(&(ack_largest + 1));
            }
        }

        if sack_bitmask != 0 && !self.unacked_reliable.is_empty() {
            let mut rem = sack_bitmask;
            while rem != 0 {
                let bit = rem.trailing_zeros() as u64;
                rem &= rem - 1;
                let sacked_seq = ack_largest + 2 + bit;
                self.unacked_reliable.remove(&sacked_seq);
            }
        }
        true
    }
}
